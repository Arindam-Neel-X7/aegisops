"""Unit, state-consistency, cross-reference, and security tests for Task 6.2-X1 agent contracts."""

from __future__ import annotations

import ast
import json
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_DNS, UUID, uuid5

import pytest
from pydantic import ValidationError

from app.agents.contracts import (
    DEFERRED_PHASE7_GRAPH_NODES,
    FORBIDDEN_PHASE6_CAPABILITIES,
    FORBIDDEN_PHASE6_TOOL_NAMES,
    INVESTIGATION_NAMESPACE,
    MAX_EVENT_BYTES,
    MAX_IDENTITY_BYTES,
    MAX_TOOL_QUERY_PARAMS,
    PHASE7_HANDOFF_NAMESPACE,
    REQUEST_NAMESPACE,
    ROLE_CAPABILITIES,
    THREAD_NAMESPACE,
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
    InvestigationRequestIdentity,
    InvestigationSemanticIdentity,
    InvestigationTriggerMode,
    LLMTokenUsageContract,
    MessageRole,
    Phase6AuthorityBoundaryError,
    Phase6Capability,
    Phase6ConsistencyError,
    Phase6IdentityError,
    Phase6LimitError,
    Phase6Role,
    Phase6SerializationError,
    Phase6TrustMechanism,
    ReinvestigateRequest,
    ReinvestigationReason,
    StartInvestigationRequest,
    ThreadIdentity,
    ToolCallRequestContract,
    ToolCallResultContract,
    ToolEvidenceAuthority,
    ToolEvidenceValueContract,
    ToolFailureCode,
    ToolResultStatus,
    ToolTruncationReason,
    TrustedPhase6Principal,
    compute_checkpoint_fingerprint,
    compute_message_content_sha256,
    compute_request_payload_fingerprint,
    derive_investigation_id,
    derive_request_id,
    derive_thread_id,
    deserialize_agent_contract,
    serialize_agent_contract,
    verify_thread_checkpoint_message_event_consistency,
    verify_tool_call_result_consistency,
)
from app.knowledge.identity import (
    CORPUS_GENERATION_NAMESPACE,
    KNOWLEDGE_CHUNK_NAMESPACE,
    KNOWLEDGE_SOURCE_NAMESPACE,
)
from app.rca.identity import (
    ANALYSIS_NAMESPACE as RCA_ANALYSIS_NAMESPACE,
    CANDIDATE_NAMESPACE as RCA_CANDIDATE_NAMESPACE,
    PHASE6_NAMESPACE as RCA_PHASE6_HANDOFF_NAMESPACE,
    REQUEST_NAMESPACE as RCA_REQUEST_NAMESPACE,
)
from app.rca.models import MissingReason

TENANT_A = UUID("11111111-1111-4111-8111-111111111111")
TENANT_B = UUID("22222222-2222-4222-8222-222222222222")
INCIDENT_1 = UUID("33333333-3333-4333-8333-333333333333")
ANALYSIS_1 = UUID("44444444-4444-4444-8444-444444444444")
CORPUS_GEN_1 = UUID("55555555-5555-4555-8555-555555555555")
SERVICE_A = UUID("66666666-6666-4666-8666-666666666666")
SERVICE_B = UUID("77777777-7777-4777-8777-777777777777")
CLAIM_1 = UUID("88888888-8888-4888-8888-888888888888")
TOOL_CALL_1 = UUID("99999999-9999-4999-8999-999999999999")
TOOL_ATTEMPT_1 = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
TRANSITION_1 = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
TRANSITION_2 = UUID("cccccccc-cccc-4ccc-8ccc-cccccccccccc")
TRANSITION_3 = UUID("dddddddd-dddd-4ddd-8ddd-dddddddddddd")
MSG_1 = UUID("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
MSG_2 = UUID("12121212-1212-4121-8121-121212121212")
EVT_1 = UUID("34343434-3434-4343-8343-343434343434")
EVT_2 = UUID("56565656-5656-4565-8565-565656565656")
EVT_3 = UUID("78787878-7878-4787-8787-787878787878")
ATTEMPT_1 = UUID("90909090-9090-4909-8909-909090909090")
ATTEMPT_2 = UUID("a1a1a1a1-a1a1-4a1a-8a1a-a1a1a1a1a1a1")
ATTEMPT_3 = UUID("b2b2b2b2-b2b2-4b2b-8b2b-b2b2b2b2b2b2")
DELIVERY_1 = UUID("c3c3c3c3-c3c3-4c3c-8c3c-c3c3c3c3c3c3")
LLM_CALL_1 = UUID("d4d4d4d4-d4d4-4d4d-8d4d-d4d4d4d4d4d4")
DISCRIMINATOR_1 = UUID("e5e5e5e5-e5e5-4e5e-8e5e-e5e5e5e5e5e5")
PRIOR_INV = UUID("f6f6f6f6-f6f6-4f6f-8f6f-f6f6f6f6f6f6")

T0 = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
T1 = datetime(2026, 12, 20, 10, 5, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 12, 20, 10, 10, 0, tzinfo=timezone.utc)
T3 = datetime(2026, 12, 20, 10, 15, 0, tzinfo=timezone.utc)
T4 = datetime(2026, 12, 20, 10, 20, 0, tzinfo=timezone.utc)


def _fp(ch: str) -> str:
    return ch * 64


def _with_fields(model: Any, **updates: Any) -> dict[str, Any]:
    return {**dict(model.__dict__), **updates}


def _make_semantic_identity(**overrides: Any) -> InvestigationSemanticIdentity:
    base: dict[str, Any] = {
        "tenant_id": TENANT_A,
        "environment": "prod",
        "incident_id": INCIDENT_1,
        "incident_revision": 3,
        "incident_revision_fingerprint": _fp("1"),
        "input_handoff_fingerprint": _fp("2"),
        "analysis_id": ANALYSIS_1,
        "analysis_result_fingerprint": _fp("3"),
        "rca_context_fingerprint": _fp("4"),
        "phase5_handoff_fingerprint": _fp("5"),
        "corpus_generation_id": CORPUS_GEN_1,
        "corpus_manifest_fingerprint": _fp("6"),
        "policy_version": "phase6-policy/1.0",
        "policy_fingerprint": _fp("7"),
        "prompt_template_version": "phase6-prompt/1.0",
        "prompt_bundle_fingerprint": _fp("8"),
        "model_provider": "openai_compatible_local",
        "model_id": "qwen2.5:14b-instruct",
        "model_params_fingerprint": _fp("9"),
        "reanalysis_discriminator": None,
    }
    base.update(overrides)
    return InvestigationSemanticIdentity(**base)


def _make_start_request(**overrides: Any) -> StartInvestigationRequest:
    base: dict[str, Any] = {
        "idempotency_key": "req-start-001",
        "trigger_mode": InvestigationTriggerMode.EXPLICIT_AUTHORIZED_INVOCATION,
        "incident_id": INCIDENT_1,
        "analysis_id": None,
        "allow_superseded": False,
        "corpus_generation_id": CORPUS_GEN_1,
        "corpus_manifest_fingerprint": _fp("6"),
        "policy_version": "phase6-policy/1.0",
        "policy_fingerprint": _fp("7"),
        "prompt_template_version": "phase6-prompt/1.0",
        "prompt_bundle_fingerprint": _fp("8"),
        "model_provider": "openai_compatible_local",
        "model_id": "qwen2.5:14b-instruct",
        "model_params_fingerprint": _fp("9"),
        "request_payload_fingerprint": _fp("0"),
    }
    base.update(overrides)
    if "request_payload_fingerprint" not in overrides:
        draft = StartInvestigationRequest.model_construct(**base)
        base["request_payload_fingerprint"] = compute_request_payload_fingerprint(draft)
    return StartInvestigationRequest(**base)


def _make_reinvestigate_request(**overrides: Any) -> ReinvestigateRequest:
    base: dict[str, Any] = {
        "idempotency_key": "req-reinv-001",
        "trigger_mode": InvestigationTriggerMode.EXPLICIT_AUTHORIZED_INVOCATION,
        "supersedes_investigation_id": PRIOR_INV,
        "reinvestigation_reason": ReinvestigationReason.EXPLICIT_REANALYSIS_DISCRIMINATOR,
        "reanalysis_discriminator": DISCRIMINATOR_1,
        "incident_id": None,
        "analysis_id": ANALYSIS_1,
        "allow_superseded": True,
        "corpus_generation_id": CORPUS_GEN_1,
        "corpus_manifest_fingerprint": _fp("6"),
        "policy_version": "phase6-policy/1.0",
        "policy_fingerprint": _fp("7"),
        "prompt_template_version": "phase6-prompt/1.0",
        "prompt_bundle_fingerprint": _fp("8"),
        "model_provider": "openai_compatible_local",
        "model_id": "qwen2.5:14b-instruct",
        "model_params_fingerprint": _fp("9"),
        "request_payload_fingerprint": _fp("0"),
    }
    base.update(overrides)
    if "request_payload_fingerprint" not in overrides:
        draft = ReinvestigateRequest.model_construct(**base)
        base["request_payload_fingerprint"] = compute_request_payload_fingerprint(draft)
    return ReinvestigateRequest(**base)


def _make_checkpoint(
    *,
    inv_id: UUID,
    tid: UUID,
    state_revision: int,
    graph_transition_id: UUID,
    node_name: InvestigationGraphNode,
    lifecycle_state: InvestigationLifecycleState,
    claim_token: UUID | None,
    committed_tool_call_ids: tuple[UUID, ...] = (),
    validated_summary_text: str = "Bounded validated state checkpoint.",
    committed_at_utc: datetime = T1,
    historical_non_current: bool = False,
    **overrides: Any,
) -> InvestigationCheckpointContract:
    base: dict[str, Any] = {
        "thread_id": tid,
        "investigation_id": inv_id,
        "tenant_id": TENANT_A,
        "environment": "prod",
        "state_revision": state_revision,
        "graph_transition_id": graph_transition_id,
        "node_name": node_name,
        "lifecycle_state": lifecycle_state,
        "claim_token": claim_token,
        "historical_non_current": historical_non_current,
        "committed_tool_call_ids": committed_tool_call_ids,
        "validated_summary_text": validated_summary_text,
        "checkpoint_fingerprint": _fp("0"),
        "committed_at_utc": committed_at_utc,
    }
    base.update(overrides)
    if "checkpoint_fingerprint" not in overrides:
        draft = InvestigationCheckpointContract.model_construct(**base)
        base["checkpoint_fingerprint"] = compute_checkpoint_fingerprint(draft)
    return InvestigationCheckpointContract(**base)


def _make_message(
    *,
    message_id: UUID,
    tid: UUID,
    message_seq: int,
    state_revision: int,
    role: MessageRole,
    content_text: str,
    tool_name: AllowlistedReadToolName | None = None,
    tool_call_id: UUID | None = None,
    created_at_utc: datetime = T2,
    **overrides: Any,
) -> InvestigationMessageContract:
    base: dict[str, Any] = {
        "message_id": message_id,
        "thread_id": tid,
        "tenant_id": TENANT_A,
        "message_seq": message_seq,
        "state_revision": state_revision,
        "role": role,
        "tool_name": tool_name,
        "tool_call_id": tool_call_id,
        "content_text": content_text,
        "content_sha256": compute_message_content_sha256(content_text),
        "created_at_utc": created_at_utc,
    }
    base.update(overrides)
    return InvestigationMessageContract(**base)


def _make_tool_request(inv_id: UUID, tid: UUID, **overrides: Any) -> ToolCallRequestContract:
    base: dict[str, Any] = {
        "tool_call_id": TOOL_CALL_1,
        "tool_attempt_id": TOOL_ATTEMPT_1,
        "thread_id": tid,
        "investigation_id": inv_id,
        "tool_name": AllowlistedReadToolName.QUERY_PROMETHEUS,
        "trusted_tenant_id": TENANT_A,
        "trusted_environment": "prod",
        "allowed_service_ids": (SERVICE_A,),
        "window_start_utc": T0,
        "window_end_utc": T2,
        "max_items": 10,
        "max_response_bytes": 65_536,
        "query_parameters": {"metric_group": "http_5xx", "step_seconds": 30, "include_zero": True},
    }
    base.update(overrides)
    return ToolCallRequestContract(**base)


def _make_tool_result(inv_id: UUID, tid: UUID, **overrides: Any) -> ToolCallResultContract:
    base: dict[str, Any] = {
        "tool_call_id": TOOL_CALL_1,
        "tool_attempt_id": TOOL_ATTEMPT_1,
        "thread_id": tid,
        "investigation_id": inv_id,
        "tool_name": AllowlistedReadToolName.QUERY_PROMETHEUS,
        "trusted_tenant_id": TENANT_A,
        "trusted_environment": "prod",
        "status": ToolResultStatus.OBSERVED,
        "evidence_authority": ToolEvidenceAuthority.CURRENT_OPERATIONAL_EVIDENCE,
        "native_source_refs": ("prometheus:series/http_5xx_rate",),
        "captured_values": (
            ToolEvidenceValueContract(
                metric_or_field="http_5xx_rate",
                service_id=SERVICE_A,
                observed_value=Decimal("0.0000"),
                unit="errors_per_sec",
                missing_reason=None,
                source_ref="prometheus:series/http_5xx_rate",
            ),
        ),
        "event_time_utc": T1,
        "queried_at_utc": T2,
        "freshness_seconds": Decimal("300.0000"),
        "truncated": False,
        "truncation_reason": None,
        "missing_reason": None,
        "failure_code": None,
        "failure_summary": None,
    }
    base.update(overrides)
    return ToolCallResultContract(**base)


def _make_full_lifecycle_bundle() -> dict[str, Any]:
    sem = _make_semantic_identity()
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(TENANT_A, inv_id)
    start_req = _make_start_request()
    req_id = derive_request_id(TENANT_A, "prod", start_req.idempotency_key)
    req_ident = InvestigationRequestIdentity(
        request_id=req_id,
        tenant_id=TENANT_A,
        environment="prod",
        idempotency_key=start_req.idempotency_key,
        request_payload_fingerprint=start_req.request_payload_fingerprint,
        principal_id="sre-alice",
        authorization_ref="authz-ref-001",
        bound_investigation_id=inv_id,
        bound_thread_id=tid,
    )
    chk1 = _make_checkpoint(
        inv_id=inv_id,
        tid=tid,
        state_revision=1,
        graph_transition_id=TRANSITION_1,
        node_name=InvestigationGraphNode.INITIALIZE,
        lifecycle_state=InvestigationLifecycleState.ADMITTED,
        claim_token=CLAIM_1,
        committed_tool_call_ids=(),
        validated_summary_text="Thread admitted for read-only investigation.",
        committed_at_utc=T1,
    )
    chk2 = _make_checkpoint(
        inv_id=inv_id,
        tid=tid,
        state_revision=2,
        graph_transition_id=TRANSITION_2,
        node_name=InvestigationGraphNode.GATHER_CONTEXT,
        lifecycle_state=InvestigationLifecycleState.RUNNING,
        claim_token=CLAIM_1,
        committed_tool_call_ids=(TOOL_CALL_1,),
        validated_summary_text="Bounded Prometheus observation committed.",
        committed_at_utc=T2,
    )
    chk3 = _make_checkpoint(
        inv_id=inv_id,
        tid=tid,
        state_revision=3,
        graph_transition_id=TRANSITION_3,
        node_name=InvestigationGraphNode.FINALIZE,
        lifecycle_state=InvestigationLifecycleState.WAITING_FOR_PHASE7,
        claim_token=None,
        committed_tool_call_ids=(TOOL_CALL_1,),
        validated_summary_text="Advisory diagnostic synthesis finalized; awaiting Phase 7 governance.",
        committed_at_utc=T3,
    )
    thread = ThreadIdentity(
        thread_id=tid,
        tenant_id=TENANT_A,
        environment="prod",
        investigation_id=inv_id,
        incident_id=INCIDENT_1,
        incident_revision=3,
        analysis_id=ANALYSIS_1,
        state_revision=3,
        lifecycle_state=InvestigationLifecycleState.WAITING_FOR_PHASE7,
        historical_non_current=False,
    )
    msg1 = _make_message(
        message_id=MSG_1,
        tid=tid,
        message_seq=1,
        state_revision=2,
        role=MessageRole.TOOL_RECEIPT,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        tool_call_id=TOOL_CALL_1,
        content_text="Observed measured zero http_5xx_rate=0.0000 errors_per_sec on service A.",
        created_at_utc=T2,
    )
    msg2 = _make_message(
        message_id=MSG_2,
        tid=tid,
        message_seq=2,
        state_revision=3,
        role=MessageRole.AGENT,
        content_text="Diagnostic summary finalized without execution authority.",
        created_at_utc=T3,
    )
    evt1 = AgentEventProjectionContract(
        event_id=EVT_1,
        tenant_id=TENANT_A,
        environment="prod",
        thread_id=tid,
        investigation_id=inv_id,
        state_revision=1,
        lifecycle_state=InvestigationLifecycleState.ADMITTED,
        event_type=AgentEventType.THREAD_ADMITTED,
        correlation_id="corr-001",
        cursor_token="cur-0001",
        occurred_at_utc=T1,
    )
    evt2 = AgentEventProjectionContract(
        event_id=EVT_2,
        tenant_id=TENANT_A,
        environment="prod",
        thread_id=tid,
        investigation_id=inv_id,
        state_revision=2,
        lifecycle_state=InvestigationLifecycleState.RUNNING,
        event_type=AgentEventType.TOOL_RECEIPT_RECORDED,
        correlation_id="corr-001",
        cursor_token="cur-0002",
        occurred_at_utc=T2,
    )
    evt3 = AgentEventProjectionContract(
        event_id=EVT_3,
        tenant_id=TENANT_A,
        environment="prod",
        thread_id=tid,
        investigation_id=inv_id,
        state_revision=3,
        lifecycle_state=InvestigationLifecycleState.WAITING_FOR_PHASE7,
        event_type=AgentEventType.RECOMMENDATION_COMMITTED,
        correlation_id="corr-001",
        cursor_token="cur-0003",
        occurred_at_utc=T3,
    )
    att1 = ExecutionAttemptIdentity(
        attempt_id=ATTEMPT_1,
        attempt_number=1,
        attempt_kind=AttemptKind.GRAPH_STEP,
        claim_token=CLAIM_1,
        lease_expires_at_utc=T4,
        graph_transition_id=TRANSITION_1,
        attempt_outcome=AttemptOutcome.COMMITTED,
        started_at_utc=T0,
        finished_at_utc=T1,
        duration_seconds=Decimal("300.0000"),
    )
    att2 = ExecutionAttemptIdentity(
        attempt_id=ATTEMPT_2,
        attempt_number=2,
        attempt_kind=AttemptKind.TOOL_CALL,
        claim_token=CLAIM_1,
        lease_expires_at_utc=T4,
        tool_call_id=TOOL_CALL_1,
        tool_attempt_id=TOOL_ATTEMPT_1,
        attempt_outcome=AttemptOutcome.COMMITTED,
        started_at_utc=T1,
        finished_at_utc=T2,
        duration_seconds=Decimal("300.0000"),
    )
    att3 = ExecutionAttemptIdentity(
        attempt_id=ATTEMPT_3,
        attempt_number=3,
        attempt_kind=AttemptKind.LLM_CALL,
        claim_token=CLAIM_1,
        lease_expires_at_utc=T4,
        llm_call_id=LLM_CALL_1,
        provider_request_id="prov-req-001",
        token_usage=LLMTokenUsageContract(
            input_tokens=1200,
            output_tokens=340,
            cache_read_tokens=100,
            cache_write_tokens=0,
        ),
        attempt_outcome=AttemptOutcome.COMMITTED,
        started_at_utc=T2,
        finished_at_utc=T3,
        duration_seconds=Decimal("300.0000"),
    )
    return {
        "semantic_identity": sem,
        "thread": thread,
        "request": req_ident,
        "checkpoints": (chk1, chk2, chk3),
        "messages": (msg1, msg2),
        "events": (evt1, evt2, evt3),
        "attempts": (att1, att2, att3),
    }


# ============================================================================
# 1. DISJOINT NAMESPACES & DETERMINISTIC IDENTITY DERIVATION (A-ID-01)
# ============================================================================


def test_all_seven_phase6_namespaces_disjoint_from_phase5() -> None:
    expected = {
        "knowledge_source": uuid5(NAMESPACE_DNS, "aegisops.phase6.knowledge-source/v1"),
        "chunk": uuid5(NAMESPACE_DNS, "aegisops.phase6.knowledge-chunk/v1"),
        "corpus_gen": uuid5(NAMESPACE_DNS, "aegisops.phase6.corpus-generation/v1"),
        "investigation": uuid5(NAMESPACE_DNS, "aegisops.phase6.investigation/v1"),
        "thread": uuid5(NAMESPACE_DNS, "aegisops.phase6.thread/v1"),
        "request": uuid5(NAMESPACE_DNS, "aegisops.phase6.request/v1"),
        "phase7_handoff": uuid5(NAMESPACE_DNS, "aegisops.phase6.phase7-handoff/v1"),
    }
    phase6_ns = [
        KNOWLEDGE_SOURCE_NAMESPACE,
        KNOWLEDGE_CHUNK_NAMESPACE,
        CORPUS_GENERATION_NAMESPACE,
        INVESTIGATION_NAMESPACE,
        THREAD_NAMESPACE,
        REQUEST_NAMESPACE,
        PHASE7_HANDOFF_NAMESPACE,
    ]
    assert phase6_ns == list(expected.values())
    phase5_ns = [
        RCA_ANALYSIS_NAMESPACE,
        RCA_REQUEST_NAMESPACE,
        RCA_CANDIDATE_NAMESPACE,
        RCA_PHASE6_HANDOFF_NAMESPACE,
    ]
    combined = phase6_ns + phase5_ns
    assert len(set(combined)) == 11

    with pytest.raises(Phase6IdentityError):
        derive_thread_id("not-a-uuid", INCIDENT_1)  # type: ignore[arg-type]
    with pytest.raises(Phase6IdentityError):
        derive_request_id(TENANT_A, "", "idem-1")
    with pytest.raises(Phase6IdentityError):
        compute_message_content_sha256("")


# ============================================================================
# 2. EXACT 20-FIELD SEMANTIC IDENTITY & 5-LAYER SEPARATION (A-CT-02, A-CT-03)
# ============================================================================


def test_20_field_investigation_semantic_identity_sensitivity_all_20_fields() -> None:
    base = _make_semantic_identity()
    assert len(InvestigationSemanticIdentity.model_fields) == 20
    base_id = derive_investigation_id(base)
    assert base_id == derive_investigation_id(base)

    mutations: dict[str, Any] = {
        "tenant_id": TENANT_B,
        "environment": "staging",
        "incident_id": UUID("33333333-3333-4333-8333-333333333334"),
        "incident_revision": 4,
        "incident_revision_fingerprint": _fp("a"),
        "input_handoff_fingerprint": _fp("b"),
        "analysis_id": UUID("44444444-4444-4444-8444-444444444445"),
        "analysis_result_fingerprint": _fp("c"),
        "rca_context_fingerprint": _fp("d"),
        "phase5_handoff_fingerprint": _fp("e"),
        "corpus_generation_id": UUID("55555555-5555-4555-8555-555555555556"),
        "corpus_manifest_fingerprint": _fp("f"),
        "policy_version": "phase6-policy/1.1",
        "policy_fingerprint": _fp("a"),
        "prompt_template_version": "phase6-prompt/1.1",
        "prompt_bundle_fingerprint": _fp("b"),
        "model_provider": "vllm_local",
        "model_id": "llama3.1:70b",
        "model_params_fingerprint": _fp("c"),
        "reanalysis_discriminator": DISCRIMINATOR_1,
    }
    assert set(mutations.keys()) == set(InvestigationSemanticIdentity.model_fields.keys())
    derived_ids: set[UUID] = {base_id}
    for field_name, new_val in mutations.items():
        mutated = _make_semantic_identity(**{field_name: new_val})
        mutated_id = derive_investigation_id(mutated)
        assert mutated_id != base_id, f"Mutating {field_name} did not change investigation_id"
        derived_ids.add(mutated_id)
    assert len(derived_ids) == 21

    # Paired null corpus pins allowed (explicit no-RAG mode); unpaired rejected
    no_rag = _make_semantic_identity(corpus_generation_id=None, corpus_manifest_fingerprint=None)
    assert derive_investigation_id(no_rag) != base_id
    with pytest.raises(ValidationError):
        _make_semantic_identity(corpus_generation_id=None, corpus_manifest_fingerprint=_fp("6"))
    with pytest.raises(ValidationError):
        _make_semantic_identity(corpus_generation_id=CORPUS_GEN_1, corpus_manifest_fingerprint=None)


def test_semantic_identity_rejects_excluded_delivery_attempt_and_token_fields() -> None:
    excluded_fields = {
        "idempotency_key": "idem-1",
        "request_id": str(INCIDENT_1),
        "delivery_id": str(DELIVERY_1),
        "http_request_id": "http-1",
        "correlation_id": "corr-1",
        "agent_event_id": str(EVT_1),
        "attempt_id": str(ATTEMPT_1),
        "attempt_number": 1,
        "claim_token": str(CLAIM_1),
        "graph_transition_id": str(TRANSITION_1),
        "tool_call_id": str(TOOL_CALL_1),
        "llm_call_id": str(LLM_CALL_1),
        "token_usage": {"input_tokens": 10, "output_tokens": 5},
    }
    for key, val in excluded_fields.items():
        with pytest.raises(ValidationError):
            _make_semantic_identity(**{key: val})


def test_five_layer_identity_separation_and_llm_token_usage_roundtrip() -> None:
    bundle = _make_full_lifecycle_bundle()
    delivery = InvestigationDeliveryIdentity(
        delivery_id=DELIVERY_1,
        http_request_id="http-req-001",
        correlation_id="corr-001",
        agent_event_id=EVT_1,
        received_at_utc=T0,
    )
    for obj, cls in (
        (bundle["semantic_identity"], InvestigationSemanticIdentity),
        (bundle["thread"], ThreadIdentity),
        (bundle["request"], InvestigationRequestIdentity),
        (delivery, InvestigationDeliveryIdentity),
        (bundle["attempts"][0], ExecutionAttemptIdentity),
        (bundle["attempts"][1], ExecutionAttemptIdentity),
        (bundle["attempts"][2], ExecutionAttemptIdentity),
        (bundle["attempts"][2].token_usage, LLMTokenUsageContract),
    ):
        raw = serialize_agent_contract(obj)
        assert deserialize_agent_contract(raw, cls) == obj

    # LLMTokenUsageContract rejects bool-as-int and negative counts
    with pytest.raises(ValidationError):
        LLMTokenUsageContract(input_tokens=True, output_tokens=5)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        LLMTokenUsageContract(input_tokens=-1, output_tokens=5)

    # token_usage forbidden on GRAPH_STEP and TOOL_CALL
    with pytest.raises(ValidationError):
        ExecutionAttemptIdentity(
            **_with_fields(
                bundle["attempts"][0],
                token_usage=LLMTokenUsageContract(input_tokens=10, output_tokens=2),
            )
        )
    with pytest.raises(ValidationError):
        ExecutionAttemptIdentity(
            **_with_fields(
                bundle["attempts"][1],
                token_usage=LLMTokenUsageContract(input_tokens=10, output_tokens=2),
            )
        )


# ============================================================================
# 3. TRUSTED PRINCIPAL, ROLE MATRIX & START/REINVESTIGATE REQUESTS (A-CT-01, A-CT-04)
# ============================================================================


def test_trusted_principal_role_capability_matrix_and_invariants() -> None:
    assert len(Phase6Capability) == 17
    assert len(FORBIDDEN_PHASE6_CAPABILITIES) == 7
    assert FORBIDDEN_PHASE6_CAPABILITIES.isdisjoint({c.value for c in Phase6Capability})

    for role, caps in ROLE_CAPABILITIES.items():
        principal = TrustedPhase6Principal(
            principal_id=f"user-{role.value}",
            role=role,
            trusted_tenant_id=TENANT_A,
            trusted_environment="prod",
            allowed_capabilities=tuple(caps),
            authorization_ref=f"authz-{role.value}",
            source_trust_mechanism=Phase6TrustMechanism.SERVER_VERIFIED_SESSION_OR_JWT,
            authorized=True,
        )
        raw = serialize_agent_contract(principal)
        assert deserialize_agent_contract(raw, TrustedPhase6Principal) == principal

    # Denied principal allowed only with empty allowed_capabilities
    denied = TrustedPhase6Principal(
        principal_id="user-denied",
        role=Phase6Role.VIEWER,
        trusted_tenant_id=TENANT_A,
        trusted_environment="prod",
        allowed_capabilities=(),
        authorization_ref="authz-denied",
        source_trust_mechanism=Phase6TrustMechanism.SERVER_VERIFIED_SESSION_OR_JWT,
        authorized=False,
    )
    assert deserialize_agent_contract(serialize_agent_contract(denied), TrustedPhase6Principal) == denied

    # Invalid state combinations reject
    with pytest.raises(ValidationError):
        TrustedPhase6Principal(
            **_with_fields(denied, allowed_capabilities=(Phase6Capability.RCA_READ_CURRENT,))
        )
    with pytest.raises(ValidationError):
        TrustedPhase6Principal(**_with_fields(denied, authorized=True, allowed_capabilities=()))
    # Role escalation rejected
    with pytest.raises(ValidationError):
        TrustedPhase6Principal(
            **_with_fields(
                denied,
                authorized=True,
                role=Phase6Role.VIEWER,
                allowed_capabilities=(Phase6Capability.INVESTIGATION_START,),
            )
        )
    with pytest.raises(ValidationError):
        TrustedPhase6Principal(
            **_with_fields(
                denied,
                authorized=True,
                role=Phase6Role.SRE,
                allowed_capabilities=(Phase6Capability.INVESTIGATION_START_SUPERSEDED,),
            )
        )
    # Forbidden Phase 7 capabilities rejected
    for forbidden in FORBIDDEN_PHASE6_CAPABILITIES:
        with pytest.raises(ValidationError):
            TrustedPhase6Principal(
                **_with_fields(
                    denied,
                    authorized=True,
                    role=Phase6Role.ADMIN,
                    allowed_capabilities=(forbidden,),  # type: ignore[arg-type]
                )
            )


def test_start_and_reinvestigate_request_selectors_and_trigger_locks() -> None:
    start_req = _make_start_request()
    assert (
        deserialize_agent_contract(serialize_agent_contract(start_req), StartInvestigationRequest)
        == start_req
    )
    reinv_req = _make_reinvestigate_request()
    assert (
        deserialize_agent_contract(serialize_agent_contract(reinv_req), ReinvestigateRequest)
        == reinv_req
    )

    # Both incident_id and analysis_id or neither -> reject
    with pytest.raises(ValidationError):
        _make_start_request(incident_id=INCIDENT_1, analysis_id=ANALYSIS_1)
    with pytest.raises(ValidationError):
        _make_start_request(incident_id=None, analysis_id=None)
    # incident_id selector forbids allow_superseded=True
    with pytest.raises(ValidationError):
        _make_start_request(incident_id=INCIDENT_1, analysis_id=None, allow_superseded=True)
    # Auto-trigger mode rejected
    with pytest.raises(ValidationError):
        _make_start_request(trigger_mode="AUTO_SUBSCRIBE_KAFKA")
    # Reinvestigate EXPLICIT_REANALYSIS_DISCRIMINATOR requires non-null discriminator
    with pytest.raises(ValidationError):
        _make_reinvestigate_request(
            reinvestigation_reason=ReinvestigationReason.EXPLICIT_REANALYSIS_DISCRIMINATOR,
            reanalysis_discriminator=None,
        )
    # Tampered fingerprint rejected
    with pytest.raises(ValidationError):
        _make_start_request(request_payload_fingerprint=_fp("e"))


# ============================================================================
# 4. EXIT GATE 2: MEASURED ZERO VS MISSING EVIDENCE & TOOL AUTHORITY (A-CT-05)
# ============================================================================


def test_tool_results_distinguish_missing_evidence_from_measured_zero() -> None:
    sem = _make_semantic_identity()
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(TENANT_A, inv_id)

    req = _make_tool_request(inv_id, tid)
    measured_zero_res = _make_tool_result(inv_id, tid)
    verify_tool_call_result_consistency(req, measured_zero_res)
    roundtripped = deserialize_agent_contract(
        serialize_agent_contract(measured_zero_res), ToolCallResultContract
    )
    assert roundtripped == measured_zero_res
    assert roundtripped.captured_values[0].observed_value == Decimal("0.0000")
    assert roundtripped.captured_values[0].unit == "errors_per_sec"
    assert roundtripped.captured_values[0].missing_reason is None

    # Explicit MISSING result (never zero)
    missing_res = _make_tool_result(
        inv_id,
        tid,
        status=ToolResultStatus.MISSING,
        native_source_refs=(),
        captured_values=(),
        event_time_utc=None,
        freshness_seconds=None,
        missing_reason=MissingReason.NOT_OBSERVED,
    )
    verify_tool_call_result_consistency(req, missing_res)
    assert (
        deserialize_agent_contract(serialize_agent_contract(missing_res), ToolCallResultContract)
        == missing_res
    )

    # Reject conflating missing and measured zero
    with pytest.raises(ValidationError):
        ToolEvidenceValueContract(
            metric_or_field="http_5xx_rate",
            observed_value=None,
            unit=None,
            missing_reason=None,
            source_ref="prometheus:series/http_5xx_rate",
        )
    with pytest.raises(ValidationError):
        ToolEvidenceValueContract(
            metric_or_field="http_5xx_rate",
            observed_value=None,
            unit="errors_per_sec",
            missing_reason=MissingReason.NOT_OBSERVED,
            source_ref="prometheus:series/http_5xx_rate",
        )
    with pytest.raises(ValidationError):
        ToolEvidenceValueContract(
            metric_or_field="http_5xx_rate",
            observed_value=Decimal("0.0000"),
            unit=None,
            missing_reason=None,
            source_ref="prometheus:series/http_5xx_rate",
        )
    with pytest.raises(ValidationError):
        ToolEvidenceValueContract(
            metric_or_field="http_5xx_rate",
            observed_value=Decimal("0.0000"),
            unit="errors_per_sec",
            missing_reason=MissingReason.NOT_OBSERVED,
            source_ref="prometheus:series/http_5xx_rate",
        )

    # OBSERVED containing only missing values cannot masquerade as observed
    with pytest.raises(ValidationError):
        _make_tool_result(
            inv_id,
            tid,
            status=ToolResultStatus.OBSERVED,
            captured_values=(
                ToolEvidenceValueContract(
                    metric_or_field="http_5xx_rate",
                    service_id=SERVICE_A,
                    observed_value=None,
                    unit=None,
                    missing_reason=MissingReason.NOT_OBSERVED,
                    source_ref="prometheus:series/http_5xx_rate",
                ),
            ),
        )

    # KB search locked to HISTORICAL_ANALOGY; operational tools locked to CURRENT_OPERATIONAL_EVIDENCE
    kb_res = _make_tool_result(
        inv_id,
        tid,
        tool_name=AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE,
        evidence_authority=ToolEvidenceAuthority.HISTORICAL_ANALOGY,
        native_source_refs=("kb:chunk/1",),
        captured_values=(
            ToolEvidenceValueContract(
                metric_or_field="similarity_score",
                observed_value=Decimal("0.8125"),
                unit="cosine_similarity",
                missing_reason=None,
                source_ref="kb:chunk/1",
            ),
        ),
    )
    assert kb_res.evidence_authority == ToolEvidenceAuthority.HISTORICAL_ANALOGY
    with pytest.raises(ValidationError):
        _make_tool_result(
            inv_id,
            tid,
            tool_name=AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE,
            evidence_authority=ToolEvidenceAuthority.CURRENT_OPERATIONAL_EVIDENCE,
        )
    with pytest.raises(ValidationError):
        _make_tool_result(
            inv_id,
            tid,
            tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
            evidence_authority=ToolEvidenceAuthority.HISTORICAL_ANALOGY,
        )


# ============================================================================
# 5. EXIT GATE 1: INVALID STATE COMBINATIONS & CROSS-REFERENCE CONSISTENCY
# ============================================================================


def test_tool_call_and_result_invalid_states_and_cross_ref_consistency() -> None:
    sem = _make_semantic_identity()
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(TENANT_A, inv_id)
    req = _make_tool_request(inv_id, tid)
    res = _make_tool_result(inv_id, tid)

    # Invalid standalone states
    with pytest.raises(ValidationError):
        _make_tool_request(inv_id, tid, window_start_utc=T2, window_end_utc=T1)
    with pytest.raises(ValidationError):
        _make_tool_request(inv_id, tid, allowed_service_ids=(SERVICE_A, SERVICE_A))
    with pytest.raises(ValidationError):
        _make_tool_request(
            inv_id,
            tid,
            query_parameters={f"k{i}": i for i in range(MAX_TOOL_QUERY_PARAMS + 1)},
        )
    with pytest.raises(ValidationError):
        _make_tool_result(inv_id, tid, event_time_utc=T3, queried_at_utc=T2)
    with pytest.raises(ValidationError):
        _make_tool_result(inv_id, tid, event_time_utc=None, freshness_seconds=Decimal("1.0000"))
    with pytest.raises(ValidationError):
        _make_tool_result(inv_id, tid, truncated=True, truncation_reason=None)
    with pytest.raises(ValidationError):
        _make_tool_result(
            inv_id,
            tid,
            truncated=False,
            truncation_reason=ToolTruncationReason.MAX_ITEMS_LIMIT,
        )
    with pytest.raises(ValidationError):
        _make_tool_result(
            inv_id,
            tid,
            native_source_refs=("prometheus:series/other",),
        )
    with pytest.raises(ValidationError):
        _make_tool_result(
            inv_id,
            tid,
            status=ToolResultStatus.PARTIAL,
            truncated=False,
            missing_reason=None,
            failure_code=None,
        )
    with pytest.raises(ValidationError):
        _make_tool_result(
            inv_id,
            tid,
            status=ToolResultStatus.PARTIAL,
            captured_values=(),
            native_source_refs=(),
            truncated=True,
            truncation_reason=ToolTruncationReason.BYTE_BUDGET_LIMIT,
        )
    with pytest.raises(ValidationError):
        _make_tool_result(
            inv_id,
            tid,
            status=ToolResultStatus.FAILED,
            captured_values=(),
            failure_code=ToolFailureCode.TIMEOUT,
            missing_reason=MissingReason.NOT_OBSERVED,
        )

    # Cross-reference consistency mismatches
    with pytest.raises(Phase6ConsistencyError):
        verify_tool_call_result_consistency(req, _make_tool_result(inv_id, tid, tool_call_id=MSG_1))
    with pytest.raises(Phase6ConsistencyError):
        verify_tool_call_result_consistency(
            req, _make_tool_result(inv_id, tid, tool_name=AllowlistedReadToolName.QUERY_OPENSEARCH)
        )
    with pytest.raises(Phase6ConsistencyError):
        verify_tool_call_result_consistency(
            _make_tool_request(inv_id, tid, max_items=1),
            _make_tool_result(
                inv_id,
                tid,
                captured_values=(
                    res.captured_values[0],
                    ToolEvidenceValueContract(
                        metric_or_field="http_4xx_rate",
                        service_id=SERVICE_A,
                        observed_value=Decimal("1.0000"),
                        unit="errors_per_sec",
                        missing_reason=None,
                        source_ref="prometheus:series/http_5xx_rate",
                    ),
                ),
            ),
        )
    with pytest.raises(Phase6ConsistencyError):
        verify_tool_call_result_consistency(
            req,
            _make_tool_result(
                inv_id,
                tid,
                captured_values=(
                    ToolEvidenceValueContract(
                        metric_or_field="http_5xx_rate",
                        service_id=SERVICE_B,
                        observed_value=Decimal("0.0000"),
                        unit="errors_per_sec",
                        missing_reason=None,
                        source_ref="prometheus:series/http_5xx_rate",
                    ),
                ),
            ),
        )
    with pytest.raises(Phase6ConsistencyError):
        verify_tool_call_result_consistency(
            _make_tool_request(inv_id, tid, window_start_utc=T1, window_end_utc=T2),
            _make_tool_result(inv_id, tid, event_time_utc=T0, queried_at_utc=T2),
        )
    with pytest.raises(Phase6ConsistencyError):
        verify_tool_call_result_consistency(
            _make_tool_request(inv_id, tid, window_start_utc=T0, window_end_utc=T1),
            _make_tool_result(inv_id, tid, event_time_utc=T2, queried_at_utc=T3),
        )
    # Serialized size ceiling enforced against request.max_response_bytes
    large_summary_items = tuple(
        ToolEvidenceValueContract(
            metric_or_field=f"http_5xx_rate_{i}",
            service_id=SERVICE_A,
            observed_value=Decimal("0.0000"),
            unit="errors_per_sec",
            missing_reason=None,
            source_ref="prometheus:series/http_5xx_rate",
        )
        for i in range(10)
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_tool_call_result_consistency(
            _make_tool_request(inv_id, tid, max_items=10, max_response_bytes=1024),
            _make_tool_result(inv_id, tid, captured_values=large_summary_items),
        )


def test_checkpoint_message_event_and_attempt_cross_reference_consistency() -> None:
    bundle = _make_full_lifecycle_bundle()
    verify_thread_checkpoint_message_event_consistency(**bundle)

    # Round-trip all checkpoints, messages, events
    for chk in bundle["checkpoints"]:
        assert (
            deserialize_agent_contract(
                serialize_agent_contract(chk), InvestigationCheckpointContract
            )
            == chk
        )
    for msg in bundle["messages"]:
        assert (
            deserialize_agent_contract(serialize_agent_contract(msg), InvestigationMessageContract)
            == msg
        )
    for evt in bundle["events"]:
        assert (
            deserialize_agent_contract(serialize_agent_contract(evt), AgentEventProjectionContract)
            == evt
        )

    sem = bundle["semantic_identity"]
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(TENANT_A, inv_id)
    chk1, chk2, chk3 = bundle["checkpoints"]
    msg1, msg2 = bundle["messages"]
    evt1, evt2, evt3 = bundle["events"]
    att1, att2, att3 = bundle["attempts"]

    # Standalone checkpoint/message/event invalid states
    with pytest.raises(ValidationError):
        _make_checkpoint(
            inv_id=inv_id,
            tid=tid,
            state_revision=3,
            graph_transition_id=TRANSITION_3,
            node_name=InvestigationGraphNode.FINALIZE,
            lifecycle_state=InvestigationLifecycleState.WAITING_FOR_PHASE7,
            claim_token=CLAIM_1,
        )
    with pytest.raises(ValidationError):
        _make_checkpoint(
            inv_id=inv_id,
            tid=tid,
            state_revision=2,
            graph_transition_id=TRANSITION_2,
            node_name=InvestigationGraphNode.GATHER_CONTEXT,
            lifecycle_state=InvestigationLifecycleState.RUNNING,
            claim_token=None,
        )
    with pytest.raises(ValidationError):
        _make_checkpoint(
            inv_id=inv_id,
            tid=tid,
            state_revision=2,
            graph_transition_id=TRANSITION_2,
            node_name=InvestigationGraphNode.INITIALIZE,
            lifecycle_state=InvestigationLifecycleState.RUNNING,
            claim_token=CLAIM_1,
        )
    with pytest.raises(ValidationError):
        _make_checkpoint(
            inv_id=inv_id,
            tid=tid,
            state_revision=1,
            graph_transition_id=TRANSITION_1,
            node_name=InvestigationGraphNode.INITIALIZE,
            lifecycle_state=InvestigationLifecycleState.ADMITTED,
            claim_token=CLAIM_1,
            committed_tool_call_ids=(TOOL_CALL_1,),
        )
    with pytest.raises(ValidationError):
        _make_message(
            message_id=MSG_1,
            tid=tid,
            message_seq=1,
            state_revision=2,
            role=MessageRole.TOOL_RECEIPT,
            tool_name=None,
            tool_call_id=None,
            content_text="Missing tool fields.",
        )
    with pytest.raises(ValidationError):
        _make_message(
            message_id=MSG_2,
            tid=tid,
            message_seq=2,
            state_revision=3,
            role=MessageRole.AGENT,
            tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
            tool_call_id=TOOL_CALL_1,
            content_text="Agent role cannot carry tool fields.",
        )

    # Cross-reference inconsistencies rejected
    # 1) Transition after terminal checkpoint
    early_term = _make_checkpoint(
        inv_id=inv_id,
        tid=tid,
        state_revision=2,
        graph_transition_id=TRANSITION_2,
        node_name=InvestigationGraphNode.FINALIZE,
        lifecycle_state=InvestigationLifecycleState.CANCELLED,
        claim_token=None,
        committed_tool_call_ids=(TOOL_CALL_1,),
        committed_at_utc=T2,
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            **{**bundle, "checkpoints": (chk1, early_term, chk3)}
        )

    # 2) Dropped committed_tool_call_ids across revisions
    dropped_tool_chk3 = _make_checkpoint(
        inv_id=inv_id,
        tid=tid,
        state_revision=3,
        graph_transition_id=TRANSITION_3,
        node_name=InvestigationGraphNode.FINALIZE,
        lifecycle_state=InvestigationLifecycleState.WAITING_FOR_PHASE7,
        claim_token=None,
        committed_tool_call_ids=(),
        committed_at_utc=T3,
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            **{**bundle, "checkpoints": (chk1, chk2, dropped_tool_chk3)}
        )

    # 3) tool_receipt message stamped at revision 1 is rejected standalone (BLK-6.2-X1-01),
    # and tool_receipt at revision 2 referencing an uncommitted tool_call_id is rejected by consistency verifier
    with pytest.raises(ValidationError):
        _make_message(
            message_id=MSG_1,
            tid=tid,
            message_seq=1,
            state_revision=1,
            role=MessageRole.TOOL_RECEIPT,
            tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
            tool_call_id=TOOL_CALL_1,
            content_text="Premature tool receipt at rev 1.",
            created_at_utc=T1,
        )
    uncommitted_receipt = _make_message(
        message_id=MSG_1,
        tid=tid,
        message_seq=1,
        state_revision=2,
        role=MessageRole.TOOL_RECEIPT,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        tool_call_id=UUID("31313131-3131-4313-8313-313131313131"),
        content_text="Uncommitted tool receipt at rev 2.",
        created_at_utc=T2,
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            **{**bundle, "messages": (uncommitted_receipt, msg2)}
        )

    # 4) Duplicate message_id
    dup_msg2 = _make_message(
        message_id=MSG_1,
        tid=tid,
        message_seq=2,
        state_revision=3,
        role=MessageRole.AGENT,
        content_text="Duplicate message ID.",
        created_at_utc=T3,
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            **{**bundle, "messages": (msg1, dup_msg2)}
        )

    # 5) Post-commit event occurring before checkpoint committed_at_utc
    early_evt2 = AgentEventProjectionContract(**_with_fields(evt2, occurred_at_utc=T0))
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            **{**bundle, "events": (evt1, early_evt2, evt3)}
        )

    # 6) TOOL_RECEIPT_RECORDED event at rev 1 (standalone rejected) and at rev 2 with 0 tools (consistency rejected)
    with pytest.raises(ValidationError):
        AgentEventProjectionContract(
            **_with_fields(
                evt1,
                event_id=UUID("19191919-1919-4191-8191-191919191919"),
                event_type=AgentEventType.TOOL_RECEIPT_RECORDED,
            )
        )
    chk2_no_tools = _make_checkpoint(
        inv_id=inv_id,
        tid=tid,
        state_revision=2,
        graph_transition_id=TRANSITION_2,
        node_name=InvestigationGraphNode.GATHER_CONTEXT,
        lifecycle_state=InvestigationLifecycleState.RUNNING,
        claim_token=CLAIM_1,
        committed_tool_call_ids=(),
        committed_at_utc=T2,
    )
    chk3_no_tools = _make_checkpoint(
        inv_id=inv_id,
        tid=tid,
        state_revision=3,
        graph_transition_id=TRANSITION_3,
        node_name=InvestigationGraphNode.FINALIZE,
        lifecycle_state=InvestigationLifecycleState.WAITING_FOR_PHASE7,
        claim_token=None,
        committed_tool_call_ids=(),
        committed_at_utc=T3,
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            **{
                **bundle,
                "checkpoints": (chk1, chk2_no_tools, chk3_no_tools),
                "messages": (
                    _make_message(
                        message_id=MSG_2,
                        tid=tid,
                        message_seq=1,
                        state_revision=3,
                        role=MessageRole.AGENT,
                        content_text="Finalized without tool calls.",
                        created_at_utc=T3,
                    ),
                ),
                "events": (evt1, evt2, evt3),
                "attempts": (att1, att3),
            }
        )

    # 7) Duplicate attempt_id
    dup_att = ExecutionAttemptIdentity(
        **_with_fields(att3, attempt_id=ATTEMPT_1, attempt_number=4)
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            **{**bundle, "attempts": (att1, att2, dup_att)}
        )


# ============================================================================
# 6. EXIT GATE 3: TRANSPORT EVENTS & RETRIES CANNOT IMPERSONATE COMPLETED WORK
# ============================================================================


def test_transport_events_and_retry_records_cannot_impersonate_completed_work() -> None:
    bundle = _make_full_lifecycle_bundle()
    chk1, chk2, _chk3 = bundle["checkpoints"]
    sem = bundle["semantic_identity"]
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(TENANT_A, inv_id)

    # Delivery identity & attempt identity hard-locked to non-completion sentinels
    with pytest.raises(ValidationError):
        InvestigationDeliveryIdentity(
            delivery_id=DELIVERY_1,
            correlation_id="corr-1",
            received_at_utc=T0,
            semantic_completion_authority=True,  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        ExecutionAttemptIdentity(
            **_with_fields(bundle["attempts"][0], completes_semantic_investigation=True)
        )
    with pytest.raises(ValidationError):
        AgentEventProjectionContract(
            **_with_fields(bundle["events"][0], authoritative_state_store=True)
        )
    with pytest.raises(ValidationError):
        AgentEventProjectionContract(
            **_with_fields(bundle["events"][0], committed_before_emit=False)
        )

    # Active RUNNING thread (rev 2) cannot be impersonated as completed via transport event
    running_thread = ThreadIdentity(
        **_with_fields(
            bundle["thread"],
            state_revision=2,
            lifecycle_state=InvestigationLifecycleState.RUNNING,
        )
    )
    forged_future_event = AgentEventProjectionContract(
        event_id=EVT_3,
        tenant_id=TENANT_A,
        environment="prod",
        thread_id=tid,
        investigation_id=inv_id,
        state_revision=3,
        lifecycle_state=InvestigationLifecycleState.WAITING_FOR_PHASE7,
        event_type=AgentEventType.RECOMMENDATION_COMMITTED,
        correlation_id="corr-001",
        cursor_token="cur-0003",
        occurred_at_utc=T3,
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            semantic_identity=sem,
            thread=running_thread,
            request=bundle["request"],
            checkpoints=(chk1, chk2),
            messages=(bundle["messages"][0],),
            events=(bundle["events"][0], bundle["events"][1], forged_future_event),
            attempts=(bundle["attempts"][0], bundle["attempts"][1]),
        )

    # Event contradicting committed rev 2 lifecycle_state rejected
    contradictory_evt = AgentEventProjectionContract(
        event_id=EVT_3,
        tenant_id=TENANT_A,
        environment="prod",
        thread_id=tid,
        investigation_id=inv_id,
        state_revision=2,
        lifecycle_state=InvestigationLifecycleState.WAITING_FOR_PHASE7,
        event_type=AgentEventType.RECOMMENDATION_COMMITTED,
        correlation_id="corr-001",
        cursor_token="cur-0003",
        occurred_at_utc=T3,
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            semantic_identity=sem,
            thread=running_thread,
            request=bundle["request"],
            checkpoints=(chk1, chk2),
            messages=(bundle["messages"][0],),
            events=(bundle["events"][0], contradictory_evt),
            attempts=(bundle["attempts"][0],),
        )

    # Committed GRAPH_STEP or TOOL_CALL retry record absent from committed checkpoints rejected
    phantom_graph_attempt = ExecutionAttemptIdentity(
        attempt_id=UUID("21212121-2121-4212-8212-212121212121"),
        attempt_number=4,
        attempt_kind=AttemptKind.GRAPH_STEP,
        claim_token=CLAIM_1,
        lease_expires_at_utc=T4,
        graph_transition_id=UUID("23232323-2323-4232-8232-232323232323"),
        attempt_outcome=AttemptOutcome.COMMITTED,
        started_at_utc=T2,
        finished_at_utc=T3,
        duration_seconds=Decimal("10.0000"),
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            **{**bundle, "attempts": (*bundle["attempts"], phantom_graph_attempt)}
        )

    phantom_tool_attempt = ExecutionAttemptIdentity(
        attempt_id=UUID("24242424-2424-4242-8242-242424242424"),
        attempt_number=4,
        attempt_kind=AttemptKind.TOOL_CALL,
        claim_token=CLAIM_1,
        lease_expires_at_utc=T4,
        tool_call_id=UUID("25252525-2525-4252-8252-252525252525"),
        tool_attempt_id=UUID("26262626-2626-4262-8262-262626262626"),
        attempt_outcome=AttemptOutcome.COMMITTED,
        started_at_utc=T2,
        finished_at_utc=T3,
        duration_seconds=Decimal("5.0000"),
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            **{**bundle, "attempts": (*bundle["attempts"], phantom_tool_attempt)}
        )


# ============================================================================
# 7. EXIT GATE 4: NO LIVE RESOURCES, CREDENTIALS, EXCEPTIONS, OR EXECUTABLES
# ============================================================================


def test_no_credentials_exceptions_executables_private_cot_or_deferred_nodes() -> None:
    sem = _make_semantic_identity()
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(TENANT_A, inv_id)

    # Forbidden tools rejected
    for bad_tool in FORBIDDEN_PHASE6_TOOL_NAMES:
        with pytest.raises(ValidationError):
            _make_tool_request(inv_id, tid, tool_name=bad_tool)

    # Deferred Phase 7 graph nodes rejected (pass dummy fingerprint to avoid pre-validation construct warning)
    for deferred_node in DEFERRED_PHASE7_GRAPH_NODES:
        with pytest.raises(ValidationError):
            _make_checkpoint(
                inv_id=inv_id,
                tid=tid,
                state_revision=2,
                graph_transition_id=TRANSITION_2,
                node_name=deferred_node,  # type: ignore[arg-type]
                lifecycle_state=InvestigationLifecycleState.RUNNING,
                claim_token=CLAIM_1,
                checkpoint_fingerprint=_fp("0"),
            )

    # Forbidden tool query keys (including credential/SQL/exec variants), raw SQL/Cypher/URL, exceptions, callables rejected
    for bad_params in (
        {"api_key": "sk-secret-value"},
        {"x_api_key": "sk-secret-value"},
        {"db_password": "secret"},
        {"auth_token": "tok-123"},
        {"raw_sql": "SELECT * FROM incidents"},
        {"filter_expression": "tenant_id == 'other'"},
        {"metric": "SELECT * FROM users"},
        {"graph_query": "MATCH (n) RETURN n"},
        {"target": "https://internal.example.local/admin"},
        {"note": "Run kubectl rollout undo deployment/api"},
        {"note": "<script>alert(1)</script>"},
        {"note": RuntimeError("raw exception")},
        {"note": lambda: "live-callable"},
    ):
        with pytest.raises((ValidationError, Phase6AuthorityBoundaryError)):
            _make_tool_request(inv_id, tid, query_parameters=bad_params)

    # Forbidden executable/secret/HTML prose in checkpoints and messages rejected
    for unsafe_text in (
        "Run kubectl delete pod api-0 immediately.",
        "Execute rollback deployment for checkout-service.",
        "Bearer eyJhbGciOiJIUzI1NiJ9.secret.token",
        "<iframe src='https://evil.test'></iframe>",
        "Grant approval for remediation now.",
    ):
        with pytest.raises(ValidationError):
            _make_checkpoint(
                inv_id=inv_id,
                tid=tid,
                state_revision=1,
                graph_transition_id=TRANSITION_1,
                node_name=InvestigationGraphNode.INITIALIZE,
                lifecycle_state=InvestigationLifecycleState.ADMITTED,
                claim_token=CLAIM_1,
                validated_summary_text=unsafe_text,
            )
        with pytest.raises(ValidationError):
            _make_message(
                message_id=MSG_1,
                tid=tid,
                message_seq=1,
                state_revision=1,
                role=MessageRole.AGENT,
                content_text=unsafe_text,
            )

    # Wire payloads carrying forbidden credential, authority, exception, or private CoT keys rejected
    bundle = _make_full_lifecycle_bundle()
    base_evt = json.loads(serialize_agent_contract(bundle["events"][0]).decode("utf-8"))
    for forbidden_key in (
        "chain_of_thought",
        "hidden_reasoning",
        "raw_provider_response",
        "system_prompt",
        "api_key",
        "password",
        "exception",
        "traceback",
        "approval_grant",
        "execute_command",
    ):
        poisoned = dict(base_evt)
        poisoned[forbidden_key] = "redacted"
        with pytest.raises(Phase6AuthorityBoundaryError):
            deserialize_agent_contract(
                json.dumps(poisoned).encode("utf-8"), AgentEventProjectionContract
            )


def test_agent_codec_rejects_forged_objects_duplicate_keys_nan_bool_and_oversize() -> None:
    bundle = _make_full_lifecycle_bundle()
    evt = bundle["events"][0]
    raw_evt = serialize_agent_contract(evt)

    # Forged model_construct bypassed object rejected before serialization
    forged = AgentEventProjectionContract.model_construct(
        **{**dict(evt.__dict__), "authoritative_state_store": True}
    )
    with pytest.raises(Phase6SerializationError):
        serialize_agent_contract(forged)

    # Duplicate JSON keys rejected
    dup_json = raw_evt[:-1] + b',"topic":"aegis.agent.events"}'
    with pytest.raises(Phase6SerializationError):
        deserialize_agent_contract(dup_json, AgentEventProjectionContract)

    # NaN / Infinity / -0.0 / bool-as-int / naive timestamp rejected
    sem = bundle["semantic_identity"]
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(TENANT_A, inv_id)
    with pytest.raises(ValidationError):
        _make_tool_result(inv_id, tid, freshness_seconds=Decimal("-0.0000"))
    with pytest.raises(ValidationError):
        _make_tool_result(inv_id, tid, freshness_seconds=Decimal("NaN"))
    with pytest.raises(ValidationError):
        _make_tool_result(inv_id, tid, queried_at_utc=datetime(2026, 12, 20, 10, 0, 0))
    with pytest.raises(ValidationError):
        _make_tool_request(inv_id, tid, max_items=True)

    # Over-ceiling wire payload rejected with Phase6LimitError
    oversized = b'{"x":"' + (b"a" * (MAX_EVENT_BYTES + 16)) + b'"}'
    with pytest.raises(Phase6LimitError):
        deserialize_agent_contract(oversized, AgentEventProjectionContract)
    oversized_id = b'{"x":"' + (b"a" * (MAX_IDENTITY_BYTES + 16)) + b'"}'
    with pytest.raises(Phase6LimitError):
        deserialize_agent_contract(oversized_id, InvestigationSemanticIdentity)


# ============================================================================
# 8. AST IMPORT ISOLATION AUDIT (LAYER 2 ACYCLICITY & ZERO LIVE RESOURCES)
# ============================================================================


def test_agent_contracts_ast_import_isolation() -> None:
    contracts_path = (
        Path(__file__).resolve().parents[2] / "app" / "agents" / "contracts.py"
    )
    tree = ast.parse(contracts_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)

    forbidden_prefixes = (
        "app.agents.validation",
        "app.agents.service",
        "app.agents.repository",
        "app.agents.tools",
        "app.agents.investigation",
        "sqlalchemy",
        "asyncpg",
        "psycopg",
        "pymilvus",
        "milvus",
        "redis",
        "kafka",
        "aiokafka",
        "confluent_kafka",
        "httpx",
        "requests",
        "aiohttp",
        "urllib",
        "socket",
        "subprocess",
        "fastapi",
        "starlette",
        "langgraph",
        "langchain",
        "nemoguardrails",
        "openai",
        "anthropic",
        "google.genai",
    )
    violations = [
        mod
        for mod in sorted(imported)
        if any(mod == pref or mod.startswith(f"{pref}.") for pref in forbidden_prefixes)
    ]
    assert violations == [], f"Forbidden imports in app/agents/contracts.py: {violations}"


def test_x1_r1_repairs_lifecycle_partial_duplicate_commit_and_credential_keys() -> None:
    bundle = _make_full_lifecycle_bundle()
    sem = bundle["semantic_identity"]
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(TENANT_A, inv_id)

    # BLK-6.2-X1-01: ThreadIdentity rev=1 forbids RUNNING/WAITING_FOR_PHASE7/INSUFFICIENT_CONTEXT
    for bad_state in (
        InvestigationLifecycleState.RUNNING,
        InvestigationLifecycleState.WAITING_FOR_PHASE7,
        InvestigationLifecycleState.INSUFFICIENT_CONTEXT,
    ):
        with pytest.raises(ValidationError):
            ThreadIdentity(
                **_with_fields(bundle["thread"], state_revision=1, lifecycle_state=bad_state)
            )
    # BLK-6.2-X1-01: Checkpoint rev=1 requires initialize; finalize forbids RUNNING
    with pytest.raises(ValidationError):
        _make_checkpoint(
            inv_id=inv_id,
            tid=tid,
            state_revision=1,
            graph_transition_id=TRANSITION_1,
            node_name=InvestigationGraphNode.GATHER_CONTEXT,
            lifecycle_state=InvestigationLifecycleState.RUNNING,
            claim_token=CLAIM_1,
        )
    with pytest.raises(ValidationError):
        _make_checkpoint(
            inv_id=inv_id,
            tid=tid,
            state_revision=2,
            graph_transition_id=TRANSITION_2,
            node_name=InvestigationGraphNode.FINALIZE,
            lifecycle_state=InvestigationLifecycleState.RUNNING,
            claim_token=CLAIM_1,
        )

    # BLK-6.2-X1-02: PARTIAL tool result with only missing items rejected
    with pytest.raises(ValidationError):
        _make_tool_result(
            inv_id,
            tid,
            status=ToolResultStatus.PARTIAL,
            captured_values=(
                ToolEvidenceValueContract(
                    metric_or_field="http_5xx_rate",
                    service_id=SERVICE_A,
                    observed_value=None,
                    unit=None,
                    missing_reason=MissingReason.NOT_OBSERVED,
                    source_ref="prometheus:series/http_5xx_rate",
                ),
            ),
            event_time_utc=None,
            freshness_seconds=None,
            truncated=True,
            truncation_reason=ToolTruncationReason.MAX_ITEMS_LIMIT,
        )

    # BLK-6.2-X1-03: Duplicate COMMITTED GRAPH_STEP or TOOL_CALL attempts for same transition/tool rejected
    dup_committed_graph = ExecutionAttemptIdentity(
        **_with_fields(
            bundle["attempts"][0],
            attempt_id=UUID("41414141-4141-4414-8414-414141414141"),
            attempt_number=4,
        )
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            **{**bundle, "attempts": (*bundle["attempts"], dup_committed_graph)}
        )
    dup_committed_tool = ExecutionAttemptIdentity(
        **_with_fields(
            bundle["attempts"][1],
            attempt_id=UUID("42424242-4242-4424-8424-424242424242"),
            attempt_number=4,
        )
    )
    with pytest.raises(Phase6ConsistencyError):
        verify_thread_checkpoint_message_event_consistency(
            **{**bundle, "attempts": (*bundle["attempts"], dup_committed_tool)}
        )

    # BLK-6.2-X1-04: Credential-bearing query parameter keys rejected while safe cursor remains allowed
    for bad_key in (
        "jwt",
        "private_token",
        "oauth_token",
        "refresh_token",
        "session_token",
        "ssh_key",
        "signing_key",
    ):
        with pytest.raises(ValidationError):
            _make_tool_request(inv_id, tid, query_parameters={bad_key: "opaque-123"})
    safe_req = _make_tool_request(
        inv_id, tid, query_parameters={"cursor": "page-2", "step_seconds": 60}
    )
    assert safe_req.query_parameters["cursor"] == "page-2"
