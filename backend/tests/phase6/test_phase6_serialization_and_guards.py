"""Canonical serialization, projections, decimal-context, mutation & zero-IO tests (Task 6.2-S1)."""

from __future__ import annotations

import json
import socket
from datetime import datetime, timedelta, timezone
from decimal import (
    ROUND_CEILING,
    ROUND_FLOOR,
    ROUND_UP,
    Clamped,
    Context,
    Decimal,
    DivisionByZero,
    Inexact,
    InvalidOperation,
    Overflow,
    Rounded,
    Subnormal,
    getcontext,
    localcontext,
)
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError

from app.agents.contracts import (
    MAX_TOOL_REQUEST_BYTES,
    ROLE_CAPABILITIES,
    AgentEventProjectionContract,
    AgentEventType,
    AllowlistedReadToolName,
    AttemptKind,
    AttemptOutcome,
    ExecutionAttemptIdentity,
    InvestigationCheckpointContract,
    InvestigationDeliveryIdentity,
    InvestigationGraphNode,
    InvestigationLifecycleState,
    InvestigationMessageContract,
    InvestigationRecommendationContract,
    InvestigationRequestIdentity,
    InvestigationSemanticIdentity,
    LLMTokenUsageContract,
    MessageRole,
    Phase6AuthorityBoundaryError,
    Phase6LimitError,
    Phase6Role,
    Phase6SerializationError,
    Phase6TrustMechanism,
    Phase7InvestigationHandoffContract,
    ThreadIdentity,
    ToolCallRequestContract,
    ToolCallResultContract,
    ToolEvidenceAuthority,
    ToolEvidenceValueContract,
    ToolResultStatus,
    TrustedPhase6Principal,
    compute_checkpoint_fingerprint,
    compute_message_content_sha256,
    derive_investigation_id,
    derive_request_id,
    derive_thread_id,
    deserialize_agent_contract,
    project_agent_contract,
    serialize_agent_contract,
)
from app.agents.validation import validate_phase5_handoff_for_investigation
from app.knowledge.contracts import (
    MAX_KNOWLEDGE_SOURCE_BYTES,
    CorpusGenerationContract,
    CorpusGenerationState,
    DistanceMetric,
    ExcludedHitCount,
    ExcludedHitReason,
    KnowledgeChunkContract,
    KnowledgeCitationContract,
    KnowledgeDocumentRevisionContract,
    KnowledgeLimitError,
    KnowledgeSerializationError,
    KnowledgeSourceContract,
    KnowledgeSourceType,
    RetrievalDisposition,
    RetrievalFilterScope,
    RetrievalHitContract,
    RetrievalRequestContract,
    RetrievalResultContract,
    WarmColdState,
    deserialize_knowledge_contract,
    project_knowledge_contract,
    serialize_knowledge_contract,
)
from app.knowledge.identity import (
    compute_chunk_text_sha256,
    derive_chunk_id,
    derive_corpus_generation_id,
    derive_document_revision_id,
    derive_knowledge_source_id,
)
from tests.phase6.conftest import (
    build_recommendation_and_phase7_handoff,
    load_frozen_phase5_case,
    make_principal_for_pins,
)

TENANT_1 = UUID("11111111-1111-4111-8111-111111111111")
SVC_1 = UUID("22222222-2222-4222-8222-222222222222")
SVC_2 = UUID("33333333-3333-4333-8333-333333333333")
REQ_1 = UUID("44444444-4444-4444-8444-444444444444")
TOOL_1 = UUID("55555555-5555-4555-8555-555555555555")
TOOL_ATT_1 = UUID("66666666-6666-4666-8666-666666666666")
CLAIM_1 = UUID("77777777-7777-4777-8777-777777777777")
TR_1 = UUID("88888888-8888-4888-8888-888888888888")
MSG_1 = UUID("99999999-9999-4999-8999-999999999999")
EVT_1 = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
DEL_1 = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
ATT_1 = UUID("cccccccc-cccc-4ccc-8ccc-cccccccccccc")

T0 = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)
T1 = datetime(2026, 12, 21, 10, 5, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 12, 21, 10, 10, 0, tzinfo=timezone.utc)


def _fp(ch: str) -> str:
    return ch * 64


def _build_kb_bundle() -> dict[str, Any]:
    src_id = derive_knowledge_source_id(
        TENANT_1, KnowledgeSourceType.REVIEWED_RUNBOOK.value, "runbook:db-pool"
    )
    src = KnowledgeSourceContract(
        source_id=src_id,
        tenant_id=TENANT_1,
        source_type=KnowledgeSourceType.REVIEWED_RUNBOOK,
        canonical_source_key="runbook:db-pool",
        title="DB Pool Diagnostics",
        created_at=T0,
        updated_at=T0,
    )
    doc_rev_id = derive_document_revision_id(src_id, "rev-1", _fp("1"), _fp("2"))
    doc_rev = KnowledgeDocumentRevisionContract(
        document_revision_id=doc_rev_id,
        tenant_id=TENANT_1,
        source_id=src_id,
        source_revision="rev-1",
        content_sha256=_fp("1"),
        redaction_policy_fingerprint=_fp("2"),
        byte_length=128,
        tokenizer_revision="bge-m3-tok:1.0",
        created_at=T0,
    )
    chunk_text = "Inspect connection wait latency metrics for pool exhaustion."
    chunk_sha = compute_chunk_text_sha256(chunk_text)
    chunk_id = derive_chunk_id(doc_rev_id, _fp("3"), 0, 0, len(chunk_text), chunk_sha)
    chunk = KnowledgeChunkContract(
        chunk_id=chunk_id,
        tenant_id=TENANT_1,
        source_id=src_id,
        document_revision_id=doc_rev_id,
        chunk_index=0,
        char_start=0,
        char_end=len(chunk_text),
        section_path="Diagnostics/Pool",
        chunk_text=chunk_text,
        chunk_text_sha256=chunk_sha,
        token_count=10,
        chunk_policy_fingerprint=_fp("3"),
        tokenizer_revision="bge-m3-tok:1.0",
        embedding_revision="bge-m3:5617a9f6",
    )
    gen_id = derive_corpus_generation_id(
        TENANT_1, (doc_rev_id,), "bge-m3:5617a9f6", _fp("4"), _fp("5"), 1
    )
    gen = CorpusGenerationContract(
        corpus_generation_id=gen_id,
        tenant_id=TENANT_1,
        state=CorpusGenerationState.ACTIVE,
        activation_epoch=1,
        eligible_document_revision_ids=(doc_rev_id,),
        eligible_chunk_count=1,
        corpus_manifest_fingerprint=_fp("6"),
        embedding_model_id="bge-m3:5617a9f6",
        embedding_artifact_sha256=_fp("4"),
        embedding_dimension=1024,
        index_config_fingerprint=_fp("5"),
        created_at=T0,
        activated_at=T1,
    )
    citation = KnowledgeCitationContract(
        tenant_id=TENANT_1,
        corpus_generation_id=gen_id,
        source_id=src_id,
        source_type=KnowledgeSourceType.REVIEWED_RUNBOOK,
        source_revision="rev-1",
        document_revision_id=doc_rev_id,
        chunk_id=chunk_id,
        content_sha256=_fp("1"),
        chunk_text_sha256=chunk_sha,
        char_start=0,
        char_end=len(chunk_text),
        section_path="Diagnostics/Pool",
        excerpt="connection wait latency metrics",
    )
    scope = RetrievalFilterScope(
        trusted_tenant_id=TENANT_1,
        trusted_environment="prod",
        corpus_generation_id=gen_id,
        allowed_source_types=(
            KnowledgeSourceType.REVIEWED_RUNBOOK,
            KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
        ),
    )
    req = RetrievalRequestContract(
        request_id=REQ_1,
        scope=scope,
        query_text="connection wait latency",
        top_k=5,
        min_relevance_score=Decimal("0.5000"),
        max_response_bytes=65_536,
    )
    hit = RetrievalHitContract(
        rank=1,
        citation=citation,
        similarity_score=Decimal("0.8750"),
        distance_metric=DistanceMetric.COSINE,
        raw_distance=Decimal("0.1250"),
    )
    res = RetrievalResultContract(
        request_id=REQ_1,
        trusted_tenant_id=TENANT_1,
        corpus_generation_id=gen_id,
        corpus_manifest_fingerprint=_fp("6"),
        embedding_model_id="bge-m3:5617a9f6",
        embedding_artifact_sha256=_fp("4"),
        embedding_dimension=1024,
        index_config_fingerprint=_fp("5"),
        disposition=RetrievalDisposition.HIT,
        hits=(hit,),
        excluded_reason_counts=(
            ExcludedHitCount(reason=ExcludedHitReason.BELOW_RELEVANCE_THRESHOLD, count=2),
            ExcludedHitCount(reason=ExcludedHitReason.SOFT_DELETED_SOURCE, count=1),
        ),
        truncated=False,
        warm_cold_state=WarmColdState.WARM,
        attempt_count=1,
        query_elapsed_ms=Decimal("12.3456"),
        queried_at=T1,
    )
    return {
        "source": src,
        "doc_rev": doc_rev,
        "chunk": chunk,
        "gen": gen,
        "citation": citation,
        "scope": scope,
        "req": req,
        "hit": hit,
        "res": res,
    }


# ============================================================================
# EXIT GATE 1: FULL-FIELD ROUND TRIPS & DETACHED PROJECTIONS PRESERVE QUALIFIERS
# ============================================================================


def test_exit_gate_1_full_field_roundtrips_and_detached_projections() -> None:
    kb = _build_kb_bundle()
    for obj, cls in (
        (kb["source"], KnowledgeSourceContract),
        (kb["doc_rev"], KnowledgeDocumentRevisionContract),
        (kb["chunk"], KnowledgeChunkContract),
        (kb["citation"], KnowledgeCitationContract),
        (kb["gen"], CorpusGenerationContract),
        (kb["scope"], RetrievalFilterScope),
        (kb["req"], RetrievalRequestContract),
        (kb["hit"], RetrievalHitContract),
        (kb["res"], RetrievalResultContract),
    ):
        raw = serialize_knowledge_contract(obj)
        decoded = deserialize_knowledge_contract(raw, cls)
        assert decoded == obj
        proj = project_knowledge_contract(obj)
        assert set(proj.keys()) == set(cls.model_fields.keys())
        # Mutating detached projection dict never mutates original model
        proj["__mutated__"] = True
        assert serialize_knowledge_contract(obj) == raw

    assert project_knowledge_contract(kb["citation"])["evidence_authority"] == "HISTORICAL_ANALOGY"

    # Agent & Phase 7 contracts full-field round-trip + detached projection
    case = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    adm = validate_phase5_handoff_for_investigation(case.raw_handoff, pins=case.pins, principal=sre)
    sem, rec, p7, _chunk, _t1 = build_recommendation_and_phase7_handoff(adm)
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(sem.tenant_id, inv_id)

    req_id = InvestigationRequestIdentity(
        request_id=derive_request_id(sem.tenant_id, sem.environment, "idem-s1"),
        tenant_id=sem.tenant_id,
        environment=sem.environment,
        idempotency_key="idem-s1",
        request_payload_fingerprint=_fp("a"),
        principal_id=sre.principal_id,
        authorization_ref=sre.authorization_ref,
        bound_investigation_id=inv_id,
        bound_thread_id=tid,
    )
    thread = ThreadIdentity(
        thread_id=tid,
        tenant_id=sem.tenant_id,
        environment=sem.environment,
        investigation_id=inv_id,
        incident_id=sem.incident_id,
        incident_revision=sem.incident_revision,
        analysis_id=sem.analysis_id,
        state_revision=1,
        lifecycle_state=InvestigationLifecycleState.ADMITTED,
    )
    delivery = InvestigationDeliveryIdentity(
        delivery_id=DEL_1,
        http_request_id="http-1",
        correlation_id="corr-1",
        agent_event_id=EVT_1,
        received_at_utc=T0,
    )
    attempt = ExecutionAttemptIdentity(
        attempt_id=ATT_1,
        attempt_number=1,
        attempt_kind=AttemptKind.LLM_CALL,
        claim_token=CLAIM_1,
        lease_expires_at_utc=T2,
        llm_call_id=REQ_1,
        provider_request_id="prov-1",
        token_usage=LLMTokenUsageContract(input_tokens=100, output_tokens=50),
        attempt_outcome=AttemptOutcome.COMMITTED,
        started_at_utc=T0,
        finished_at_utc=T1,
        duration_seconds=Decimal("12.5000"),
    )
    tool_req = ToolCallRequestContract(
        tool_call_id=TOOL_1,
        tool_attempt_id=TOOL_ATT_1,
        thread_id=tid,
        investigation_id=inv_id,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=sem.tenant_id,
        trusted_environment=sem.environment,
        allowed_service_ids=(SVC_1, SVC_2),
        window_start_utc=T0,
        window_end_utc=T2,
        max_items=25,
        max_response_bytes=65_536,
        query_parameters={"metric": "http_5xx", "step": 30, "zero_fill": True},
    )
    tool_res = ToolCallResultContract(
        tool_call_id=TOOL_1,
        tool_attempt_id=TOOL_ATT_1,
        thread_id=tid,
        investigation_id=inv_id,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=sem.tenant_id,
        trusted_environment=sem.environment,
        status=ToolResultStatus.OBSERVED,
        evidence_authority=ToolEvidenceAuthority.CURRENT_OPERATIONAL_EVIDENCE,
        native_source_refs=("prom:s1",),
        captured_values=(
            ToolEvidenceValueContract(
                metric_or_field="http_5xx",
                service_id=SVC_1,
                observed_value=Decimal("0.0000"),
                unit="errors_per_sec",
                missing_reason=None,
                source_ref="prom:s1",
            ),
        ),
        event_time_utc=T1,
        queried_at_utc=T2,
        freshness_seconds=Decimal("300.0000"),
    )
    chk_base: dict[str, Any] = {
        "thread_id": tid,
        "investigation_id": inv_id,
        "tenant_id": sem.tenant_id,
        "environment": sem.environment,
        "state_revision": 1,
        "graph_transition_id": TR_1,
        "node_name": InvestigationGraphNode.INITIALIZE,
        "lifecycle_state": InvestigationLifecycleState.ADMITTED,
        "claim_token": CLAIM_1,
        "historical_non_current": False,
        "committed_tool_call_ids": (),
        "validated_summary_text": "Initialized.",
        "checkpoint_fingerprint": _fp("0"),
        "committed_at_utc": T0,
    }
    chk_base["checkpoint_fingerprint"] = compute_checkpoint_fingerprint(
        InvestigationCheckpointContract.model_construct(**chk_base)
    )
    chk = InvestigationCheckpointContract(**chk_base)
    msg = InvestigationMessageContract(
        message_id=MSG_1,
        thread_id=tid,
        tenant_id=sem.tenant_id,
        message_seq=1,
        state_revision=1,
        role=MessageRole.AGENT,
        content_text="Diagnostic note.",
        content_sha256=compute_message_content_sha256("Diagnostic note."),
        created_at_utc=T0,
    )
    evt = AgentEventProjectionContract(
        event_id=EVT_1,
        tenant_id=sem.tenant_id,
        environment=sem.environment,
        thread_id=tid,
        investigation_id=inv_id,
        state_revision=1,
        lifecycle_state=InvestigationLifecycleState.ADMITTED,
        event_type=AgentEventType.THREAD_ADMITTED,
        correlation_id="corr-1",
        cursor_token="cur-1",
        occurred_at_utc=T0,
    )

    for obj, cls in (
        (sre, TrustedPhase6Principal),
        (sem, InvestigationSemanticIdentity),
        (thread, ThreadIdentity),
        (req_id, InvestigationRequestIdentity),
        (delivery, InvestigationDeliveryIdentity),
        (attempt, ExecutionAttemptIdentity),
        (tool_req, ToolCallRequestContract),
        (tool_res, ToolCallResultContract),
        (chk, InvestigationCheckpointContract),
        (msg, InvestigationMessageContract),
        (evt, AgentEventProjectionContract),
        (rec, InvestigationRecommendationContract),
        (p7, Phase7InvestigationHandoffContract),
    ):
        raw = serialize_agent_contract(obj)
        assert deserialize_agent_contract(raw, cls) == obj
        proj = project_agent_contract(obj)
        assert set(proj.keys()) == set(cls.model_fields.keys())

    p7_proj = project_agent_contract(p7)
    assert p7_proj["upstream_confidence_method"] == "HEURISTIC_UNCALIBRATED"
    assert p7_proj["upstream_validation_status"] == "EVIDENCE_CHECKED"
    assert p7_proj["affected_scope_semantics"] == "POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"
    assert p7_proj["risk_assessment_status"] == "NOT_ASSESSED"
    assert p7_proj["approval_status"] == "NOT_GRANTED"
    assert p7_proj["execution_authority"] == "NONE"
    assert p7_proj["requires_phase7_governance"] is True


# ============================================================================
# EXIT GATE 2: NUMERICAL, TEMPORAL, STRUCTURAL & SIZE BOUNDARIES REJECT
# ============================================================================


def test_exit_gate_2_numerical_temporal_structural_and_size_boundaries() -> None:
    kb = _build_kb_bundle()
    hit_raw = json.loads(serialize_knowledge_contract(kb["hit"]).decode("utf-8"))
    src_raw = json.loads(serialize_knowledge_contract(kb["source"]).decode("utf-8"))

    # Numerical: bool-as-number, float, NaN, Inf, -0.0000, scientific notation, excess places
    for bad_score in (True, False, 0.5, "NaN", "Infinity", "-0.0000", "1e-1", "0.12345", "1.0001"):
        poisoned = dict(hit_raw)
        poisoned["similarity_score"] = bad_score
        with pytest.raises(KnowledgeSerializationError):
            deserialize_knowledge_contract(
                json.dumps(poisoned).encode("utf-8"), RetrievalHitContract
            )

    # Raw JSON NaN / Infinity token rejected
    raw_nan = serialize_knowledge_contract(kb["hit"]).replace(b'"0.8750"', b"NaN")
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_contract(raw_nan, RetrievalHitContract)

    # Boolean-as-int in JSON for LLMTokenUsageContract
    with pytest.raises(Phase6SerializationError):
        deserialize_agent_contract(
            b'{"cache_read_tokens":0,"cache_write_tokens":0,"input_tokens":true,"output_tokens":1}',
            LLMTokenUsageContract,
        )

    # Temporal: naive datetime, non-UTC offset, non-Z JSON timestamps rejected
    with pytest.raises(ValidationError):
        KnowledgeSourceContract(
            **{**dict(kb["source"].__dict__), "created_at": datetime(2026, 12, 21, 10, 0, 0)}
        )
    with pytest.raises(ValidationError):
        KnowledgeSourceContract(
            **{
                **dict(kb["source"].__dict__),
                "created_at": datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone(timedelta(hours=5))),
            }
        )
    for bad_ts in ("2026-12-21T10:00:00", "2026-12-21T10:00:00+00:00", "2026-12-21T10:00:00+05:30"):
        poisoned_ts = dict(src_raw)
        poisoned_ts["created_at"] = bad_ts
        with pytest.raises(KnowledgeSerializationError):
            deserialize_knowledge_contract(
                json.dumps(poisoned_ts).encode("utf-8"), KnowledgeSourceContract
            )

    # Structural: unknown field, duplicate key, non-object JSON, bad UTF-8, non-bytes, forged subclass
    unknown_field = dict(src_raw)
    unknown_field["unexpected_extra"] = "nope"
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_contract(
            json.dumps(unknown_field).encode("utf-8"), KnowledgeSourceContract
        )
    dup_key = serialize_knowledge_contract(kb["source"])[:-1] + b',"title":"Dup"}'
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_contract(dup_key, KnowledgeSourceContract)
    for bad_wire in (b"[]", b"123", b'"hello"', b"null", b"\xff\xfe"):
        with pytest.raises(KnowledgeSerializationError):
            deserialize_knowledge_contract(bad_wire, KnowledgeSourceContract)
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_contract("{}", KnowledgeSourceContract)  # type: ignore[arg-type]

    class ForgedSub(KnowledgeSourceContract):
        pass

    sub_inst = ForgedSub(**dict(kb["source"].__dict__))
    with pytest.raises(KnowledgeSerializationError):
        serialize_knowledge_contract(sub_inst)

    # Size limits rejected with typed LimitError before full parse
    oversized_kb = b'{"x":"' + (b"a" * (MAX_KNOWLEDGE_SOURCE_BYTES + 32)) + b'"}'
    with pytest.raises(KnowledgeLimitError):
        deserialize_knowledge_contract(oversized_kb, KnowledgeSourceContract)
    oversized_agent = b'{"x":"' + (b"a" * (MAX_TOOL_REQUEST_BYTES + 32)) + b'"}'
    with pytest.raises(Phase6LimitError):
        deserialize_agent_contract(oversized_agent, ToolCallRequestContract)


# ============================================================================
# EXIT GATE 3: FORGED OR MUTATED MODEL OBJECTS REVALIDATED RATHER THAN TRUSTED
# ============================================================================


def test_exit_gate_3_forged_mutated_nested_and_cyclic_objects_rejected() -> None:
    kb = _build_kb_bundle()

    # 1) Mutate nested citation authority inside RetrievalResultContract via object.__setattr__
    forged_cit = KnowledgeCitationContract.model_construct(
        **{**dict(kb["citation"].__dict__), "evidence_authority": "CURRENT_OBSERVATIONAL_FACT"}
    )
    forged_hit = RetrievalHitContract.model_construct(
        **{**dict(kb["hit"].__dict__), "citation": forged_cit}
    )
    forged_res = RetrievalResultContract.model_construct(
        **{**dict(kb["res"].__dict__), "hits": (forged_hit,)}
    )
    with pytest.raises(KnowledgeSerializationError):
        serialize_knowledge_contract(forged_res)

    # 2) Inject undeclared __pydantic_extra__ on an existing contract
    src_copy = KnowledgeSourceContract(**dict(kb["source"].__dict__))
    object.__setattr__(src_copy, "__pydantic_extra__", {"smuggled": True})
    with pytest.raises(KnowledgeSerializationError):
        serialize_knowledge_contract(src_copy)

    # 3) In-place mutation of mutable dict inside ToolCallRequestContract caught on serialize/project
    case = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    adm = validate_phase5_handoff_for_investigation(case.raw_handoff, pins=case.pins, principal=sre)
    sem, _rec, p7, _chunk, _t1 = build_recommendation_and_phase7_handoff(adm)
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(sem.tenant_id, inv_id)

    tool_req = ToolCallRequestContract(
        tool_call_id=TOOL_1,
        tool_attempt_id=TOOL_ATT_1,
        thread_id=tid,
        investigation_id=inv_id,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=sem.tenant_id,
        trusted_environment=sem.environment,
        window_start_utc=T0,
        window_end_utc=T2,
        max_items=5,
        max_response_bytes=8192,
        query_parameters={"metric": "http_5xx"},
    )
    tool_req.query_parameters["api_key"] = "leaked-secret"
    with pytest.raises((Phase6SerializationError, Phase6AuthorityBoundaryError)):
        serialize_agent_contract(tool_req)
    with pytest.raises((Phase6SerializationError, Phase6AuthorityBoundaryError)):
        project_agent_contract(tool_req)

    # 4) Nested forged claim inside Phase7InvestigationHandoffContract caught before encode
    forged_claim = p7.recommendation.claims[0].model_construct(
        **{**dict(p7.recommendation.claims[0].__dict__), "supporting_tier1_refs": ()}
    )
    forged_rec = InvestigationRecommendationContract.model_construct(
        **{**dict(p7.recommendation.__dict__), "claims": (forged_claim,)}
    )
    forged_p7 = Phase7InvestigationHandoffContract.model_construct(
        **{**dict(p7.__dict__), "recommendation": forged_rec}
    )
    with pytest.raises(Phase6SerializationError):
        serialize_agent_contract(forged_p7)

    # 5) Cyclic object graph rejected by _fresh cycle detector
    cyclic = LLMTokenUsageContract(input_tokens=1, output_tokens=1)
    object.__setattr__(cyclic, "input_tokens", cyclic)
    with pytest.raises(Phase6SerializationError):
        serialize_agent_contract(cyclic)


# ============================================================================
# EXIT GATE 4: STABLE UNDER INPUT PERMUTATIONS & HOSTILE CALLER DECIMAL CONTEXT
# ============================================================================


def test_exit_gate_4_permutation_and_caller_decimal_context_stability() -> None:
    kb = _build_kb_bundle()

    # 1) Input collection permutations yield byte-identical canonical JSON
    scope_a = RetrievalFilterScope(
        trusted_tenant_id=TENANT_1,
        trusted_environment="prod",
        corpus_generation_id=kb["gen"].corpus_generation_id,
        allowed_source_types=(
            KnowledgeSourceType.REVIEWED_RUNBOOK,
            KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
            KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
        ),
    )
    scope_b = RetrievalFilterScope(
        trusted_tenant_id=TENANT_1,
        trusted_environment="prod",
        corpus_generation_id=kb["gen"].corpus_generation_id,
        allowed_source_types=(
            KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
            KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
            KnowledgeSourceType.REVIEWED_RUNBOOK,
        ),
    )
    assert serialize_knowledge_contract(scope_a) == serialize_knowledge_contract(scope_b)

    caps = list(ROLE_CAPABILITIES[Phase6Role.SRE])
    p_a = TrustedPhase6Principal(
        principal_id="sre-1",
        role=Phase6Role.SRE,
        trusted_tenant_id=TENANT_1,
        trusted_environment="prod",
        allowed_capabilities=tuple(caps),
        authorization_ref="auth-1",
        source_trust_mechanism=Phase6TrustMechanism.OPERATOR_VALIDATED_RUNTIME,
        authorized=True,
    )
    p_b = TrustedPhase6Principal(
        principal_id="sre-1",
        role=Phase6Role.SRE,
        trusted_tenant_id=TENANT_1,
        trusted_environment="prod",
        allowed_capabilities=tuple(reversed(caps)),
        authorization_ref="auth-1",
        source_trust_mechanism=Phase6TrustMechanism.OPERATOR_VALIDATED_RUNTIME,
        authorized=True,
    )
    assert serialize_agent_contract(p_a) == serialize_agent_contract(p_b)

    # Decimal representation equivalence: Decimal("0.5") vs Decimal("0.5000")
    req_short = RetrievalRequestContract(
        **{**dict(kb["req"].__dict__), "min_relevance_score": Decimal("0.5")}
    )
    req_full = RetrievalRequestContract(
        **{**dict(kb["req"].__dict__), "min_relevance_score": Decimal("0.5000")}
    )
    assert serialize_knowledge_contract(req_short) == serialize_knowledge_contract(req_full)

    # 2) Hostile caller decimal contexts produce byte-identical encodings & preserve caller context
    baseline_kb_bytes = serialize_knowledge_contract(kb["res"])
    tool_val = ToolEvidenceValueContract(
        metric_or_field="latency_ms",
        service_id=SVC_1,
        observed_value=Decimal("12345.6789"),
        unit="ms",
        missing_reason=None,
        source_ref="prom:s1",
    )
    baseline_agent_bytes = serialize_agent_contract(tool_val)

    hostile_contexts = [
        Context(
            prec=1,
            rounding=ROUND_FLOOR,
            Emin=-1,
            Emax=1,
            traps=[Inexact, Rounded, Clamped, Subnormal, InvalidOperation, DivisionByZero, Overflow],
        ),
        Context(prec=2, rounding=ROUND_UP, Emin=-2, Emax=2, traps=[Inexact, Rounded]),
        Context(prec=50, rounding=ROUND_CEILING),
    ]
    for ctx in hostile_contexts:
        with localcontext(ctx.copy()):
            assert serialize_knowledge_contract(kb["res"]) == baseline_kb_bytes
            assert deserialize_knowledge_contract(baseline_kb_bytes, RetrievalResultContract) == kb["res"]
            assert serialize_agent_contract(tool_val) == baseline_agent_bytes
            assert deserialize_agent_contract(baseline_agent_bytes, ToolEvidenceValueContract) == tool_val
            # Verify caller's own decimal context was not overwritten
            assert getcontext().prec == ctx.prec
            assert getcontext().rounding == ctx.rounding


# ============================================================================
# EXIT GATE 5: ALL SUCCESSES AND FAILURES OCCUR WITH ZERO EXTERNAL I/O
# ============================================================================


def test_exit_gate_5_zero_external_io_on_all_validation_and_codec_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_io(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("External I/O attempted during pure contract validation/codec")

    monkeypatch.setattr(socket, "socket", _forbid_io)
    monkeypatch.setattr(socket, "create_connection", _forbid_io)

    kb = _build_kb_bundle()
    assert deserialize_knowledge_contract(
        serialize_knowledge_contract(kb["res"]), RetrievalResultContract
    ) == kb["res"]

    with pytest.raises(KnowledgeLimitError):
        deserialize_knowledge_contract(b"{" + b"a" * (MAX_KNOWLEDGE_SOURCE_BYTES + 10), KnowledgeSourceContract)
    with pytest.raises(Phase6SerializationError):
        deserialize_agent_contract(b'{"bad": NaN}', LLMTokenUsageContract)
    with pytest.raises(Phase6AuthorityBoundaryError):
        deserialize_agent_contract(
            b'{"chain_of_thought":"secret","input_tokens":1,"output_tokens":1}',
            LLMTokenUsageContract,
        )
