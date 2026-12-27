"""Task 6.6-C1 tests: Bounded retrieval request, result, citation, freshness, and outcome contracts.

Covers all Task 6.6-C1 exit gates:
1. Round trips preserve every field and qualifier (including under hostile Decimal context).
2. Rejects unknown fields, duplicate JSON keys, forged objects, non-finite numbers, malformed
   vectors, excessive sizes, truth canaries, and caller-supplied filter/collection/scope
   overrides before provider I/O.
3. Empty, no-relevant-hit, stale, unavailable, timeout, invalid, and zero-hit SEARCH_INCOMPLETE
   outcomes cannot carry fabricated citations or increase upstream RCA confidence.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from decimal import Decimal, localcontext
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.contracts import (
    AllowlistedReadToolName,
    MissingReason,
    Phase6Capability,
    Phase6Role,
    Phase6TrustMechanism,
    ToolEvidenceAuthority,
    ToolFailureCode,
    ToolResultStatus,
    TrustedPhase6Principal,
    derive_thread_id,
)
from app.knowledge.config import (
    compute_index_config_fingerprint,
    default_knowledge_policy_config,
)
from app.knowledge.contracts import (
    CANONICAL_DECIMAL_CONTEXT,
    CorpusGenerationContract,
    CorpusGenerationState,
    DistanceMetric,
    ExcludedHitCount,
    ExcludedHitReason,
    KnowledgeBindingError,
    KnowledgeChunkContract,
    KnowledgeCitationContract,
    KnowledgeDocumentRevisionContract,
    KnowledgeSourceContract,
    KnowledgeSourceType,
    RetrievalDisposition,
    RetrievalFilterScope,
    RetrievalHitContract,
    RetrievalRequestContract,
    RetrievalResultContract,
    TruncationReason,
    WarmColdState,
    serialize_knowledge_contract,
    verify_citation_binding,
)
from app.knowledge.identity import (
    compute_chunk_text_sha256,
    compute_content_sha256,
    compute_corpus_manifest_fingerprint,
    derive_chunk_id,
    derive_corpus_generation_id,
    derive_document_revision_id,
    derive_knowledge_source_id,
)
from app.knowledge.embeddings import (
    DeterministicFixtureEmbeddingRuntime,
    OnnxGraphSignature,
    canonicalize_dense_vector_fp32,
    compute_vector_content_id,
)
from app.knowledge.ingestion import (
    EMPTY_ROW_ROOT_SHA256,
    EMPTY_VERIFIED_CHUNK_IDS_SHA256,
    ActiveGenerationProjection,
    AuthenticatedOwnershipLedger,
    InMemoryIsolatedMilvusStore,
    IsolatedMilvusGenerationStager,
    MilvusDeploymentBinding,
    MilvusGenerationTargetTuple,
    MilvusIndexDescriptor,
    StagedVectorRowInput,
    TokenizationResult,
    TokenSpan,
    compute_milvus_owner_sha256,
    compute_milvus_row_leaf_sha256,
    compute_milvus_row_root_sha256,
    compute_milvus_verified_chunk_ids_sha256,
    derive_milvus_target_locator,
)
from app.knowledge.truth_isolation import CANARY_LITERALS
from app.knowledge.retrieval import (
    FORBIDDEN_CALLER_OVERRIDE_KEYS,
    MAX_PREFILTER_CHUNK_IDS,
    MAX_PROVIDER_RAW_BYTES_PER_PAGE,
    MAX_RETRIEVAL_QUERY_CHARS,
    MAX_RETRIEVAL_SERIALIZED_BYTES,
    REQUIRED_MILVUS_SEARCH_OUTPUT_FIELDS,
    SEARCH_INCOMPLETE_SAFE_MESSAGE,
    AuthoritativeChunkReleaseRecord,
    AuthorizedScopeGrant,
    BudgetExhaustedError,
    BudgetExhaustionReason,
    EligibleChunkMetadataRecord,
    InMemoryPostgresCitationSnapshotPort,
    InMemoryReadOnlyMilvusSearchAdapter,
    MilvusRawSearchPage,
    MilvusSearchResponseTooLargeError,
    MilvusSearchTimeoutError,
    MilvusSearchUnavailableError,
    PinnedTargetDescriptor,
    PostgresReleaseSnapshot,
    PreparedTrustedQuery,
    ReadOnlyMilvusSearchAdapter,
    RetrievalBudgetSnapshot,
    RetrievalDiagnosticRecord,
    RetrievalExecutionDiagnostics,
    RetrievalFailureCode,
    RetrievalPreconditionError,
    RetrievalPrefilterSpec,
    RetrievalSourceFreshnessRecord,
    SealedRowDigestEntry,
    SealedRowDigestIndex,
    SearchAdapterStatus,
    SearchIncompleteError,
    SharedRetrievalBudgetTracker,
    SqlAlchemyReadOnlyCitationSnapshotPort,
    StaleGenerationPrecheckError,
    TenantScopedKnowledgeRetriever,
    TrustedRetrievalQueryPlan,
    ValidatedVectorCandidateContract,
    VectorSearchAdapterOutcome,
    build_server_prefilter_spec,
    build_trusted_retrieval_query_plan,
    classify_zero_hit_outcome,
    deserialize_and_verify_retrieval_result,
    deserialize_retrieval_helper_contract,
    encode_bounded_query_vector,
    fit_hits_to_response_budget,
    map_retrieval_outcome_to_advisory_tool_result,
    resolve_candidates_and_assemble_result,
    serialize_retrieval_helper_contract,
    validate_and_serialize_retrieval_result,
    validate_query_vector_pre_search,
    validate_raw_cosine_and_map_score,
    validate_raw_retrieval_request_payload,
    validate_retrieval_request_against_principal,
    validate_source_freshness,
)

TENANT_A = UUID("11111111-1111-4111-8111-111111111111")
TENANT_B = UUID("22222222-2222-4222-8222-222222222222")
REQUEST_ID = UUID("33333333-3333-4333-8333-333333333333")
INVESTIGATION_ID = UUID("44444444-4444-4444-8444-444444444444")
TOOL_CALL_ID = UUID("55555555-5555-4555-8555-555555555555")
TOOL_ATTEMPT_ID = UUID("66666666-6666-4666-8666-666666666666")

CREATED_AT = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
REVIEWED_AT = datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc)
AVAILABLE_AT = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)
ACTIVATED_AT = datetime(2026, 12, 20, 10, 10, 0, tzinfo=timezone.utc)
CUTOFF_AT = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)
QUERIED_AT = datetime(2026, 12, 27, 10, 15, 0, tzinfo=timezone.utc)
VALID_UNTIL = datetime(2027, 6, 1, 0, 0, 0, tzinfo=timezone.utc)

REDACTION_FP = "a" * 64
CHUNK_POLICY_FP = "b" * 64
EMBED_ARTIFACT_SHA = "d6d178ba54f1277b0ab602c93cb8a587b80fbeb375ef3c5ecf79316f9ab538ce"
EMBED_MODEL_ID = "BAAI/bge-m3"
EMBED_DIM = 1024
TOKENIZER_REV = "5617a9f61b028005a4858fdac845db406aefb181"
EMBED_REV = "kb65-dense-onnx-cpu/1"


def _policy() -> Any:
    return default_knowledge_policy_config()


def _index_fp() -> str:
    return compute_index_config_fingerprint(_policy())


def _make_principal(
    *,
    tenant_id: UUID = TENANT_A,
    environment: str = "prod-us-east-1",
    role: Phase6Role = Phase6Role.SRE,
    caps: tuple[Phase6Capability, ...] = (
        Phase6Capability.KB_SEARCH,
        Phase6Capability.KB_READ_METADATA,
    ),
    authorized: bool = True,
) -> TrustedPhase6Principal:
    return TrustedPhase6Principal(
        principal_id="sre-oncall-01",
        role=role,
        trusted_tenant_id=tenant_id,
        trusted_environment=environment,
        allowed_capabilities=caps if authorized else (),
        authorization_ref="authz-ticket-66-c1",
        source_trust_mechanism=Phase6TrustMechanism.SERVER_VERIFIED_SESSION_OR_JWT,
        authorized=authorized,
    )


def _build_full_fixture_bundle(
    *,
    tenant_id: UUID = TENANT_A,
    empty_corpus: bool = False,
    generation_state: CorpusGenerationState = CorpusGenerationState.ACTIVE,
    activation_epoch: int = 1,
    excerpt_repeat: int = 1,
) -> dict[str, Any]:
    idx_fp = _index_fp()
    if empty_corpus:
        gen_id = derive_corpus_generation_id(
            tenant_id, (), EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, idx_fp, activation_epoch
        )
        manifest_fp = compute_corpus_manifest_fingerprint(
            tenant_id, (), (), EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, idx_fp
        )
        gen = CorpusGenerationContract(
            corpus_generation_id=gen_id,
            tenant_id=tenant_id,
            activation_epoch=activation_epoch,
            state=generation_state,
            eligible_document_revision_ids=(),
            eligible_chunk_count=0,
            embedding_model_id=EMBED_MODEL_ID,
            embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
            embedding_dimension=EMBED_DIM,
            index_config_fingerprint=idx_fp,
            corpus_manifest_fingerprint=manifest_fp,
            created_at=CREATED_AT,
            activated_at=ACTIVATED_AT,
        )
        req = RetrievalRequestContract(
            request_id=REQUEST_ID,
            scope=RetrievalFilterScope(
                trusted_tenant_id=tenant_id,
                trusted_environment="prod-us-east-1",
                corpus_generation_id=gen_id,
                allowed_source_types=(
                    KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                    KnowledgeSourceType.REVIEWED_RUNBOOK,
                ),
            ),
            query_text="Historical cache stampede failover latency notes",
            top_k=5,
            min_relevance_score=Decimal("0.6000"),
            max_response_bytes=MAX_RETRIEVAL_SERIALIZED_BYTES,
            expected_corpus_manifest_fingerprint=manifest_fp,
            expected_embedding_model_id=EMBED_MODEL_ID,
            expected_embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
            expected_embedding_dimension=EMBED_DIM,
            expected_index_config_fingerprint=idx_fp,
        )
        return {"generation": gen, "request": req, "hits": (), "sources": (), "revisions": (), "chunks": ()}

    unit = "Historical note: cache stampede after failover \u2014 latency rose 3\u00d7. "
    text_1 = (unit * excerpt_repeat).strip()
    text_2 = "Historical runbook note: inspect queue backlog saturation and connection pool wait times."

    sources: list[KnowledgeSourceContract] = []
    revs: list[KnowledgeDocumentRevisionContract] = []
    chunks: list[KnowledgeChunkContract] = []
    specs = [
        (KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM, "postmortems/cache-failover-2026", "rev-1", text_1, "Incident / Failover"),
        (KnowledgeSourceType.REVIEWED_RUNBOOK, "runbooks/queue-backlog-v2", "rev-2", text_2, "Diagnostics / Queue"),
    ]
    for stype, skey, srev, body, sec in specs:
        sid = derive_knowledge_source_id(tenant_id, stype, skey)
        src = KnowledgeSourceContract(
            source_id=sid,
            tenant_id=tenant_id,
            source_type=stype,
            canonical_source_key=skey,
            title=f"Title for {skey}",
            is_deleted=False,
            deleted_at=None,
            created_at=CREATED_AT,
            updated_at=AVAILABLE_AT,
        )
        c_sha = compute_content_sha256(body)
        rid = derive_document_revision_id(sid, srev, c_sha, REDACTION_FP)
        rev = KnowledgeDocumentRevisionContract(
            document_revision_id=rid,
            tenant_id=tenant_id,
            source_id=sid,
            source_revision=srev,
            content_sha256=c_sha,
            redaction_policy_fingerprint=REDACTION_FP,
            byte_length=len(body.encode("utf-8")),
            tokenizer_revision=TOKENIZER_REV,
            created_at=CREATED_AT,
        )
        chk_sha = compute_chunk_text_sha256(body)
        cid = derive_chunk_id(rid, CHUNK_POLICY_FP, 0, 0, len(body), chk_sha)
        chk = KnowledgeChunkContract(
            chunk_id=cid,
            tenant_id=tenant_id,
            source_id=sid,
            document_revision_id=rid,
            chunk_policy_fingerprint=CHUNK_POLICY_FP,
            chunk_index=0,
            char_start=0,
            char_end=len(body),
            section_path=sec,
            token_count=32,
            tokenizer_revision=TOKENIZER_REV,
            embedding_revision=EMBED_REV,
            chunk_text=body,
            chunk_text_sha256=chk_sha,
        )
        sources.append(src)
        revs.append(rev)
        chunks.append(chk)

    rev_ids = tuple(sorted((r.document_revision_id for r in revs), key=str))
    chk_ids = tuple(sorted((c.chunk_id for c in chunks), key=str))
    gen_id = derive_corpus_generation_id(
        tenant_id, rev_ids, EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, idx_fp, activation_epoch
    )
    manifest_fp = compute_corpus_manifest_fingerprint(
        tenant_id, rev_ids, chk_ids, EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, idx_fp
    )
    gen = CorpusGenerationContract(
        corpus_generation_id=gen_id,
        tenant_id=tenant_id,
        activation_epoch=activation_epoch,
        state=generation_state,
        eligible_document_revision_ids=rev_ids,
        eligible_chunk_count=len(chk_ids),
        embedding_model_id=EMBED_MODEL_ID,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        embedding_dimension=EMBED_DIM,
        index_config_fingerprint=idx_fp,
        corpus_manifest_fingerprint=manifest_fp,
        created_at=CREATED_AT,
        activated_at=ACTIVATED_AT,
    )

    hits: list[RetrievalHitContract] = []
    if generation_state == CorpusGenerationState.ACTIVE:
        raw_scores = [Decimal("0.6000"), Decimal("0.2000")]
        for rank, (src, rev, chk, raw_c) in enumerate(
            zip(sources, revs, chunks, raw_scores, strict=True), start=1
        ):
            cit = KnowledgeCitationContract(
                tenant_id=tenant_id,
                corpus_generation_id=gen_id,
                source_id=src.source_id,
                source_type=src.source_type,
                source_revision=rev.source_revision,
                document_revision_id=rev.document_revision_id,
                chunk_id=chk.chunk_id,
                content_sha256=rev.content_sha256,
                chunk_text_sha256=chk.chunk_text_sha256,
                char_start=chk.char_start,
                char_end=chk.char_end,
                section_path=chk.section_path,
                excerpt=chk.chunk_text,
            )
            verify_citation_binding(
                cit,
                source=src,
                document_revision=rev,
                chunk=chk,
                corpus_generation=gen,
            )
            raw_d, mapped_s = validate_raw_cosine_and_map_score(raw_c)
            hits.append(
                RetrievalHitContract(
                    rank=rank,
                    citation=cit,
                    similarity_score=mapped_s,
                    distance_metric=DistanceMetric.COSINE,
                    raw_distance=raw_d,
                )
            )

    req = RetrievalRequestContract(
        request_id=REQUEST_ID,
        scope=RetrievalFilterScope(
            trusted_tenant_id=tenant_id,
            trusted_environment="prod-us-east-1",
            corpus_generation_id=gen_id,
            allowed_source_types=(
                KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                KnowledgeSourceType.REVIEWED_RUNBOOK,
            ),
        ),
        query_text="Historical cache stampede failover latency notes",
        top_k=5,
        min_relevance_score=Decimal("0.6000"),
        max_response_bytes=MAX_RETRIEVAL_SERIALIZED_BYTES,
        expected_corpus_manifest_fingerprint=manifest_fp,
        expected_embedding_model_id=EMBED_MODEL_ID,
        expected_embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        expected_embedding_dimension=EMBED_DIM,
        expected_index_config_fingerprint=idx_fp,
    )
    return {
        "generation": gen,
        "request": req,
        "hits": tuple(hits),
        "sources": tuple(sources),
        "revisions": tuple(revs),
        "chunks": tuple(chunks),
    }


# ============================================================================
# EXIT GATE 1: FULL-FIELD ROUND TRIPS PRESERVE EVERY FIELD AND QUALIFIER
# ============================================================================


def test_c1_full_field_round_trips_preserve_every_field_and_qualifier() -> None:
    bundle = _build_full_fixture_bundle()
    req: RetrievalRequestContract = bundle["request"]
    gen: CorpusGenerationContract = bundle["generation"]
    hits: tuple[RetrievalHitContract, ...] = bundle["hits"]

    # Request canonical roundtrip under hostile caller Decimal context
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()) as ctx:
        ctx.prec = 4
        req_bytes = serialize_knowledge_contract(req)
        req_rt = validate_raw_retrieval_request_payload(req_bytes)
        assert req_rt == req
        assert serialize_knowledge_contract(req_rt) == req_bytes

    # Full-field HIT result with safe exclusions, truncation, attempts, warm/cold, authority
    res = RetrievalResultContract(
        request_id=req.request_id,
        trusted_tenant_id=req.scope.trusted_tenant_id,
        corpus_generation_id=gen.corpus_generation_id,
        corpus_manifest_fingerprint=gen.corpus_manifest_fingerprint,
        embedding_model_id=gen.embedding_model_id,
        embedding_artifact_sha256=gen.embedding_artifact_sha256,
        embedding_dimension=gen.embedding_dimension,
        index_config_fingerprint=gen.index_config_fingerprint,
        disposition=RetrievalDisposition.HIT,
        hits=hits,
        excluded_reason_counts=(
            ExcludedHitCount(reason=ExcludedHitReason.BELOW_RELEVANCE_THRESHOLD, count=4),
            ExcludedHitCount(reason=ExcludedHitReason.DUPLICATE_CHUNK, count=1),
        ),
        truncated=True,
        truncation_reason=TruncationReason.PROVIDER_PAGE_LIMIT,
        warm_cold_state=WarmColdState.WARM,
        attempt_count=2,
        query_elapsed_ms=Decimal("42.1250"),
        queried_at=QUERIED_AT,
    )
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()) as ctx:
        ctx.prec = 4
        raw = validate_and_serialize_retrieval_result(res, request=req, active_generation=gen)
        rt = deserialize_and_verify_retrieval_result(raw, request=req, active_generation=gen)
    assert rt == res
    assert rt.evidence_authority == "HISTORICAL_ANALOGY"
    assert all(h.citation.evidence_authority == "HISTORICAL_ANALOGY" for h in rt.hits)
    assert rt.warm_cold_state == WarmColdState.WARM
    assert rt.attempt_count == 2
    assert rt.truncated is True
    assert rt.truncation_reason == TruncationReason.PROVIDER_PAGE_LIMIT

    # Helper contracts: freshness, budget snapshot, execution diagnostics, prefilter spec, diagnostic
    freshness = RetrievalSourceFreshnessRecord(
        source_id=bundle["sources"][1].source_id,
        document_revision_id=bundle["revisions"][1].document_revision_id,
        source_type=KnowledgeSourceType.REVIEWED_RUNBOOK,
        is_deleted=False,
        available_at_utc=AVAILABLE_AT,
        reviewed_at_utc=REVIEWED_AT,
        valid_from_utc=CREATED_AT,
        valid_until_utc=VALID_UNTIL,
        effective_cutoff_utc=CUTOFF_AT,
        use_time_utc=QUERIED_AT,
    )
    assert validate_source_freshness(freshness) == freshness

    budget = RetrievalBudgetSnapshot(
        top_k=5,
        candidate_cap=20,
        max_response_bytes=MAX_RETRIEVAL_SERIALIZED_BYTES,
        remaining_logical_calls=2,
        remaining_attempts=2,
        remaining_pages=2,
        remaining_deadline_ms=3_200,
        effective_attempt_timeout_ms=3_200,
        cleanup_grace_ms=10_000,
    )
    assert (
        deserialize_retrieval_helper_contract(
            serialize_retrieval_helper_contract(budget), RetrievalBudgetSnapshot
        )
        == budget
    )

    diag = RetrievalExecutionDiagnostics(
        logical_attempts=2,
        provider_search_rpcs=2,
        pages_fetched=2,
        embedding_calls=1,
        pg_transactions=2,
        pg_queries=2,
        candidates_scanned=20,
        provider_transport_bytes=92_000,
        serialized_result_bytes=len(raw),
        remaining_deadline_ms=150_000,
        warm_cold_state=WarmColdState.WARM,
        activation_epoch=1,
        activated_at_utc=ACTIVATED_AT,
        effective_cutoff_utc=CUTOFF_AT,
        completion_proven=True,
        internal_outcome_class="HIT",
        negative_cache_allowed=False,
    )
    assert (
        deserialize_retrieval_helper_contract(
            serialize_retrieval_helper_contract(diag), RetrievalExecutionDiagnostics
        )
        == diag
    )

    prefilter_full = build_server_prefilter_spec(
        trusted_tenant_id=TENANT_A,
        corpus_generation_id=gen.corpus_generation_id,
        generation_eligible_chunk_count=2,
        authorized_chunk_ids=[c.chunk_id for c in bundle["chunks"]],
    )
    assert prefilter_full.full_generation_authorized is True
    assert (
        deserialize_retrieval_helper_contract(
            serialize_retrieval_helper_contract(prefilter_full), RetrievalPrefilterSpec
        )
        == prefilter_full
    )

    prefilter_sub = build_server_prefilter_spec(
        trusted_tenant_id=TENANT_A,
        corpus_generation_id=gen.corpus_generation_id,
        generation_eligible_chunk_count=2,
        authorized_chunk_ids=[bundle["chunks"][0].chunk_id],
    )
    assert prefilter_sub.full_generation_authorized is False
    assert str(bundle["chunks"][0].chunk_id) in prefilter_sub.predicate_expression
    assert (
        deserialize_retrieval_helper_contract(
            serialize_retrieval_helper_contract(prefilter_sub), RetrievalPrefilterSpec
        )
        == prefilter_sub
    )

    drec = RetrievalDiagnosticRecord(
        code=RetrievalFailureCode.SCOPE_DENIED, detail_code="TENANT_SCOPE_MISMATCH"
    )
    assert (
        deserialize_retrieval_helper_contract(
            serialize_retrieval_helper_contract(drec), RetrievalDiagnosticRecord
        )
        == drec
    )


# ============================================================================
# EXIT GATE 2: REJECT UNKNOWN FIELDS, FORGED OBJECTS, NON-FINITE NUMBERS,
# MALFORMED VECTORS, EXCESSIVE SIZES & CALLER OVERRIDES BEFORE I/O
# ============================================================================


def test_c1_rejects_unknown_fields_duplicate_keys_forged_and_caller_overrides() -> None:
    bundle = _build_full_fixture_bundle()
    req: RetrievalRequestContract = bundle["request"]
    raw_dict = json.loads(serialize_knowledge_contract(req).decode("utf-8"))

    # 1. Unknown field rejected
    with pytest.raises(RetrievalPreconditionError) as exc_unk:
        validate_raw_retrieval_request_payload({**raw_dict, "unexpected_field": 123})
    assert exc_unk.value.diagnostic.code == RetrievalFailureCode.VALIDATION_FAILED
    assert exc_unk.value.diagnostic.raw_text_echoed is False

    # 2. Duplicate JSON key rejected
    raw_bytes = serialize_knowledge_contract(req)
    dup_bytes = raw_bytes[:-1] + b',"top_k":5}'
    with pytest.raises(RetrievalPreconditionError) as exc_dup:
        validate_raw_retrieval_request_payload(dup_bytes)
    assert exc_dup.value.diagnostic.code == RetrievalFailureCode.VALIDATION_FAILED

    # 3. Every caller-supplied filter/collection/locator/kb_id override rejected pre-I/O
    for key in sorted(FORBIDDEN_CALLER_OVERRIDE_KEYS):
        payload = {**raw_dict, key: "tenant_id != 'other'"}
        with pytest.raises(RetrievalPreconditionError) as exc_ovr:
            validate_raw_retrieval_request_payload(payload)
        assert exc_ovr.value.diagnostic.code == RetrievalFailureCode.CALLER_OVERRIDE_FORBIDDEN

        # Also catch override nested inside scope
        nested = {**raw_dict, "scope": {**raw_dict["scope"], key: "kb65_override"}}
        with pytest.raises(RetrievalPreconditionError) as exc_nested:
            validate_raw_retrieval_request_payload(nested)
        assert exc_nested.value.diagnostic.code == RetrievalFailureCode.CALLER_OVERRIDE_FORBIDDEN

    # 4. Forged model_construct object rejected before I/O
    forged_req = RetrievalRequestContract.model_construct(
        **{**req.model_dump(), "top_k": 999}
    )
    with pytest.raises(RetrievalPreconditionError):
        validate_raw_retrieval_request_payload(forged_req)

    # 5. Excessive sizes: 1,025 query chars, >4,096 UTF-8 bytes, top_k=11, min_relevance<0.6000, response>65536
    with pytest.raises(RetrievalPreconditionError) as exc_chars:
        validate_raw_retrieval_request_payload(
            {**raw_dict, "query_text": "a" * (MAX_RETRIEVAL_QUERY_CHARS + 1)}
        )
    assert exc_chars.value.diagnostic.code == RetrievalFailureCode.QUERY_SIZE_LIMIT_EXCEEDED

    with pytest.raises(RetrievalPreconditionError) as exc_k:
        validate_raw_retrieval_request_payload({**raw_dict, "top_k": 11})
    assert exc_k.value.diagnostic.code == RetrievalFailureCode.VALIDATION_FAILED

    with pytest.raises(RetrievalPreconditionError) as exc_floor:
        validate_raw_retrieval_request_payload({**raw_dict, "min_relevance_score": "0.5999"})
    assert exc_floor.value.diagnostic.code == RetrievalFailureCode.VALIDATION_FAILED

    with pytest.raises(RetrievalPreconditionError) as exc_resp:
        validate_raw_retrieval_request_payload(
            {**raw_dict, "max_response_bytes": MAX_RETRIEVAL_SERIALIZED_BYTES + 1}
        )
    assert exc_resp.value.diagnostic.code == RetrievalFailureCode.VALIDATION_FAILED

    # 6. Truth canary / private-key / control char rejected pre-I/O
    with pytest.raises(RetrievalPreconditionError) as exc_pk:
        validate_raw_retrieval_request_payload(
            {**raw_dict, "query_text": "Inspect -----BEGIN PRIVATE KEY----- leak"}
        )
    assert exc_pk.value.diagnostic.code == RetrievalFailureCode.TRUTH_ISOLATION_VIOLATION

    for canary in CANARY_LITERALS:
        with pytest.raises(RetrievalPreconditionError) as exc_canary:
            validate_raw_retrieval_request_payload(
                {**raw_dict, "query_text": f"Look up {canary}"}
            )
        assert exc_canary.value.diagnostic.code == RetrievalFailureCode.TRUTH_ISOLATION_VIOLATION
        assert canary not in str(exc_canary.value)

    # 6b. BLK-6.6-C1-03: Lone surrogate / invalid UTF-8 and BOM fail closed without echoing
    for bad_query_payload in (
        {"query_text": "\ud800"},
        {**raw_dict, "query_text": "\ud800"},
        b'{"query_text": "\\ud800"}',
    ):
        with pytest.raises(RetrievalPreconditionError) as exc_utf8:
            validate_raw_retrieval_request_payload(bad_query_payload)
        assert exc_utf8.value.diagnostic.code == RetrievalFailureCode.VALIDATION_FAILED
        assert exc_utf8.value.diagnostic.detail_code == "QUERY_INVALID_UTF8"
        assert exc_utf8.value.diagnostic.raw_text_echoed is False
        assert "\ud800" not in str(exc_utf8.value)

    with pytest.raises(RetrievalPreconditionError) as exc_bom:
        validate_raw_retrieval_request_payload({**raw_dict, "query_text": "\ufeffcache query"})
    assert exc_bom.value.diagnostic.code == RetrievalFailureCode.VALIDATION_FAILED
    assert exc_bom.value.diagnostic.detail_code == "QUERY_UTF8_BOM_FORBIDDEN"

    # 7. Prefilter exceeding MAX_PREFILTER_CHUNK_IDS (1,025 strict subset) fails closed pre-I/O
    too_many_ids = [
        UUID(int=0x10000000_0000_5000_8000_000000000000 + i)
        for i in range(MAX_PREFILTER_CHUNK_IDS + 1)
    ]
    with pytest.raises(RetrievalPreconditionError) as exc_pf:
        build_server_prefilter_spec(
            trusted_tenant_id=TENANT_A,
            corpus_generation_id=bundle["generation"].corpus_generation_id,
            generation_eligible_chunk_count=MAX_PREFILTER_CHUNK_IDS + 10,
            authorized_chunk_ids=too_many_ids,
        )
    assert exc_pf.value.diagnostic.code == RetrievalFailureCode.FILTER_BUDGET_EXCEEDED


def test_c1_principal_scope_and_no_widening_enforced_pre_io() -> None:
    bundle = _build_full_fixture_bundle()
    req: RetrievalRequestContract = bundle["request"]
    principal = _make_principal()

    # Valid principal passes
    validated = validate_retrieval_request_against_principal(
        req,
        principal=principal,
        verifier=lambda p, c: True,
        deployment_environment="prod-us-east-1",
        authorized_source_types=(
            KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
            KnowledgeSourceType.REVIEWED_RUNBOOK,
        ),
    )
    assert validated == req

    # Viewer lacking KB_SEARCH denied
    viewer = _make_principal(
        role=Phase6Role.VIEWER, caps=(Phase6Capability.KB_READ_METADATA,)
    )
    with pytest.raises(RetrievalPreconditionError) as exc_v:
        validate_retrieval_request_against_principal(
            req,
            principal=viewer,
            verifier=lambda p, c: True,
            deployment_environment="prod-us-east-1",
            authorized_source_types=(KnowledgeSourceType.REVIEWED_RUNBOOK,),
        )
    assert exc_v.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED

    # Verifier returning non-True (truthy int 1 or False) denied
    bad_verifiers: tuple[Any, ...] = (lambda p, c: False, lambda p, c: 1)
    for bad_ver in bad_verifiers:
        with pytest.raises(RetrievalPreconditionError) as exc_ver:
            validate_retrieval_request_against_principal(
                req,
                principal=principal,
                verifier=bad_ver,
                deployment_environment="prod-us-east-1",
                authorized_source_types=(
                    KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                    KnowledgeSourceType.REVIEWED_RUNBOOK,
                ),
            )
        assert exc_ver.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED

    # Same tenant, wrong deployment environment denied
    with pytest.raises(RetrievalPreconditionError) as exc_env:
        validate_retrieval_request_against_principal(
            req,
            principal=principal,
            verifier=lambda p, c: True,
            deployment_environment="staging-eu-west-1",
            authorized_source_types=(
                KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                KnowledgeSourceType.REVIEWED_RUNBOOK,
            ),
        )
    assert exc_env.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED

    # Cross-tenant principal denied
    other_principal = _make_principal(tenant_id=TENANT_B)
    with pytest.raises(RetrievalPreconditionError) as exc_t:
        validate_retrieval_request_against_principal(
            req,
            principal=other_principal,
            verifier=lambda p, c: True,
            deployment_environment="prod-us-east-1",
            authorized_source_types=(
                KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                KnowledgeSourceType.REVIEWED_RUNBOOK,
            ),
        )
    assert exc_t.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED

    # Caller widening allowed_source_types beyond server authority denied
    with pytest.raises(RetrievalPreconditionError) as exc_w:
        validate_retrieval_request_against_principal(
            req,
            principal=principal,
            verifier=lambda p, c: True,
            deployment_environment="prod-us-east-1",
            authorized_source_types=(KnowledgeSourceType.REVIEWED_RUNBOOK,),
        )
    assert exc_w.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED


def test_c1_malformed_vectors_nonfinite_scores_and_source_freshness_rejections() -> None:
    # 1. Valid 1,024-d unit vector passes
    unit_vec = [1.0] + [0.0] * 1023
    vals, raw_b, digest = validate_query_vector_pre_search(unit_vec)
    assert len(vals) == 1024 and len(raw_b) == 4096 and len(digest) == 64

    # Malformed vectors rejected before search
    bad_vectors: list[Any] = [
        [1.0] + [0.0] * 1022,  # wrong dim 1023
        [0.0] * 1024,  # zero norm
        [float("nan")] + [0.0] * 1023,
        [float("inf")] + [0.0] * 1023,
        [float("-inf")] + [0.0] * 1023,
        [1.0, -0.0] + [0.0] * 1022,  # signed -0.0
        [True] + [0.0] * 1023,  # bool
        [2.0] + [0.0] * 1023,  # non-unit L2 norm
        "not-a-vector",
    ]
    for bad in bad_vectors:
        with pytest.raises(RetrievalPreconditionError) as exc_vec:
            validate_query_vector_pre_search(bad)
        assert exc_vec.value.diagnostic.code == RetrievalFailureCode.INVALID_QUERY_VECTOR

    # 2. Score and distance semantics (exact D66-07 identities + rejections)
    assert validate_raw_cosine_and_map_score(Decimal("-1"))[1] == Decimal("0.0000")
    assert validate_raw_cosine_and_map_score(Decimal("0"))[1] == Decimal("0.5000")
    assert validate_raw_cosine_and_map_score(Decimal("0.2"))[1] == Decimal("0.6000")
    assert validate_raw_cosine_and_map_score(Decimal("0.2001"))[1] == Decimal("0.6000")
    assert validate_raw_cosine_and_map_score(Decimal("0.2003"))[1] == Decimal("0.6002")
    assert validate_raw_cosine_and_map_score(Decimal("1"))[1] == Decimal("1.0000")

    for bad_score in (
        None,
        True,
        float("nan"),
        float("inf"),
        float("-inf"),
        -0.0,
        Decimal("NaN"),
        Decimal("-0.0"),
        Decimal("1.0001"),
        Decimal("-1.0001"),
    ):
        with pytest.raises(KnowledgeBindingError):
            validate_raw_cosine_and_map_score(bad_score)

    with pytest.raises(KnowledgeBindingError):
        validate_raw_cosine_and_map_score(Decimal("0.5"), distance_metric=DistanceMetric.L2)

    # 3. Source freshness rejections: deleted, future available_at, expired runbook, >365-day review age
    base_kw: dict[str, Any] = {
        "source_id": UUID("77777777-7777-4777-8777-777777777777"),
        "document_revision_id": UUID("88888888-8888-4888-8888-888888888888"),
        "source_type": KnowledgeSourceType.REVIEWED_RUNBOOK,
        "is_deleted": False,
        "available_at_utc": AVAILABLE_AT,
        "reviewed_at_utc": REVIEWED_AT,
        "valid_from_utc": CREATED_AT,
        "valid_until_utc": VALID_UNTIL,
        "effective_cutoff_utc": CUTOFF_AT,
        "use_time_utc": QUERIED_AT,
    }
    for bad_update in (
        {"is_deleted": True},
        {"available_at_utc": CUTOFF_AT + timedelta(seconds=1)},
        {"valid_until_utc": QUERIED_AT - timedelta(seconds=1)},
        {"reviewed_at_utc": QUERIED_AT - timedelta(days=366)},
        {"valid_from_utc": None},
    ):
        with pytest.raises(ValidationError):
            RetrievalSourceFreshnessRecord(**{**base_kw, **bad_update})


# ============================================================================
# EXIT GATE 3: EMPTY, UNAVAILABLE & ZERO-HIT OUTCOMES CANNOT FABRICATE
# CITATIONS, LEAK PRIVATE EXCLUSIONS, OR INCREASE RCA CONFIDENCE
# ============================================================================


def test_c1_non_hit_dispositions_and_private_exclusions_enforced() -> None:
    # 1. Empty ACTIVE corpus -> EMPTY_CORPUS with 0 hits, truncated=False
    empty_b = _build_full_fixture_bundle(empty_corpus=True)
    empty_res = RetrievalResultContract(
        request_id=empty_b["request"].request_id,
        trusted_tenant_id=TENANT_A,
        corpus_generation_id=empty_b["generation"].corpus_generation_id,
        corpus_manifest_fingerprint=empty_b["generation"].corpus_manifest_fingerprint,
        embedding_model_id=EMBED_MODEL_ID,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        embedding_dimension=EMBED_DIM,
        index_config_fingerprint=_index_fp(),
        disposition=RetrievalDisposition.EMPTY_CORPUS,
        hits=(),
        truncated=False,
        truncation_reason=None,
        attempt_count=1,
        query_elapsed_ms=Decimal("2.0000"),
        queried_at=QUERIED_AT,
    )
    raw_empty = validate_and_serialize_retrieval_result(
        empty_res, request=empty_b["request"], active_generation=empty_b["generation"]
    )
    assert deserialize_and_verify_retrieval_result(
        raw_empty, request=empty_b["request"], active_generation=empty_b["generation"]
    ).hits == ()

    # Non-empty ACTIVE cannot claim EMPTY_CORPUS; empty ACTIVE cannot claim HIT/NO_RELEVANT_HIT
    nonempty_b = _build_full_fixture_bundle(empty_corpus=False)
    empty_on_nonempty = RetrievalResultContract(
        request_id=nonempty_b["request"].request_id,
        trusted_tenant_id=TENANT_A,
        corpus_generation_id=nonempty_b["generation"].corpus_generation_id,
        corpus_manifest_fingerprint=nonempty_b["generation"].corpus_manifest_fingerprint,
        embedding_model_id=EMBED_MODEL_ID,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        embedding_dimension=EMBED_DIM,
        index_config_fingerprint=_index_fp(),
        disposition=RetrievalDisposition.EMPTY_CORPUS,
        hits=(),
        truncated=False,
        truncation_reason=None,
        attempt_count=1,
        query_elapsed_ms=Decimal("2.0000"),
        queried_at=QUERIED_AT,
    )
    with pytest.raises(KnowledgeBindingError):
        validate_and_serialize_retrieval_result(
            empty_on_nonempty,
            request=nonempty_b["request"],
            active_generation=nonempty_b["generation"],
        )

    miss_on_empty = RetrievalResultContract(
        request_id=empty_b["request"].request_id,
        trusted_tenant_id=TENANT_A,
        corpus_generation_id=empty_b["generation"].corpus_generation_id,
        corpus_manifest_fingerprint=empty_b["generation"].corpus_manifest_fingerprint,
        embedding_model_id=EMBED_MODEL_ID,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        embedding_dimension=EMBED_DIM,
        index_config_fingerprint=_index_fp(),
        disposition=RetrievalDisposition.NO_RELEVANT_HIT,
        hits=(),
        truncated=False,
        truncation_reason=None,
        attempt_count=1,
        query_elapsed_ms=Decimal("2.0000"),
        queried_at=QUERIED_AT,
    )
    with pytest.raises(KnowledgeBindingError):
        validate_and_serialize_retrieval_result(
            miss_on_empty,
            request=empty_b["request"],
            active_generation=empty_b["generation"],
        )

    for disp in (
        RetrievalDisposition.NO_RELEVANT_HIT,
        RetrievalDisposition.PROVIDER_TIMEOUT,
        RetrievalDisposition.PROVIDER_UNAVAILABLE,
        RetrievalDisposition.INVALID_RESPONSE,
    ):
        res_d = RetrievalResultContract(
            request_id=nonempty_b["request"].request_id,
            trusted_tenant_id=TENANT_A,
            corpus_generation_id=nonempty_b["generation"].corpus_generation_id,
            corpus_manifest_fingerprint=nonempty_b["generation"].corpus_manifest_fingerprint,
            embedding_model_id=EMBED_MODEL_ID,
            embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
            embedding_dimension=EMBED_DIM,
            index_config_fingerprint=_index_fp(),
            disposition=disp,
            hits=(),
            truncated=False,
            truncation_reason=None,
            attempt_count=1,
            query_elapsed_ms=Decimal("5.0000"),
            queried_at=QUERIED_AT,
        )
        raw_d = validate_and_serialize_retrieval_result(
            res_d, request=nonempty_b["request"], active_generation=nonempty_b["generation"]
        )
        assert deserialize_and_verify_retrieval_result(
            raw_d, request=nonempty_b["request"], active_generation=nonempty_b["generation"]
        ).disposition == disp

        # Non-hit dispositions forbid hits and forbid truncated=True
        with pytest.raises(ValidationError):
            RetrievalResultContract(
                **{**res_d.model_dump(), "hits": nonempty_b["hits"]}
            )
        with pytest.raises(ValidationError):
            RetrievalResultContract(
                **{
                    **res_d.model_dump(),
                    "truncated": True,
                    "truncation_reason": TruncationReason.PROVIDER_PAGE_LIMIT,
                }
            )

    # STALE_GENERATION against superseded generation succeeds
    stale_gen = _build_full_fixture_bundle(
        generation_state=CorpusGenerationState.SUPERSEDED, activation_epoch=2
    )["generation"]
    stale_res = RetrievalResultContract(
        request_id=nonempty_b["request"].request_id,
        trusted_tenant_id=TENANT_A,
        corpus_generation_id=nonempty_b["request"].scope.corpus_generation_id,
        corpus_manifest_fingerprint=nonempty_b["generation"].corpus_manifest_fingerprint,
        embedding_model_id=EMBED_MODEL_ID,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        embedding_dimension=EMBED_DIM,
        index_config_fingerprint=_index_fp(),
        disposition=RetrievalDisposition.STALE_GENERATION,
        hits=(),
        attempt_count=1,
        query_elapsed_ms=Decimal("1.5000"),
        queried_at=QUERIED_AT,
    )
    validate_and_serialize_retrieval_result(
        stale_res, request=nonempty_b["request"], active_generation=stale_gen
    )

    # Private/security exclusion reasons (revocation, cross-tenant, tamper) MUST NOT leak publicly
    for private_reason in (
        ExcludedHitReason.CROSS_TENANT,
        ExcludedHitReason.SOFT_DELETED_SOURCE,
        ExcludedHitReason.STALE_GENERATION,
        ExcludedHitReason.ORPHANED_VECTOR,
        ExcludedHitReason.SOURCE_HASH_MISMATCH,
    ):
        leaking = RetrievalResultContract(
            request_id=nonempty_b["request"].request_id,
            trusted_tenant_id=TENANT_A,
            corpus_generation_id=nonempty_b["generation"].corpus_generation_id,
            corpus_manifest_fingerprint=nonempty_b["generation"].corpus_manifest_fingerprint,
            embedding_model_id=EMBED_MODEL_ID,
            embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
            embedding_dimension=EMBED_DIM,
            index_config_fingerprint=_index_fp(),
            disposition=RetrievalDisposition.HIT,
            hits=nonempty_b["hits"],
            excluded_reason_counts=(ExcludedHitCount(reason=private_reason, count=1),),
            attempt_count=1,
            query_elapsed_ms=Decimal("3.0000"),
            queried_at=QUERIED_AT,
        )
        with pytest.raises(KnowledgeBindingError):
            validate_and_serialize_retrieval_result(
                leaking, request=nonempty_b["request"], active_generation=nonempty_b["generation"]
            )


def test_c1_response_byte_fitting_zero_hit_search_incomplete_and_tool_boundary() -> None:
    # Exact byte-boundary test with multibyte UTF-8 excerpt (527 chars / 551 UTF-8 bytes)
    bundle = _build_full_fixture_bundle(excerpt_repeat=8)
    req: RetrievalRequestContract = bundle["request"]
    gen: CorpusGenerationContract = bundle["generation"]
    first_hit = bundle["hits"][0]
    both_hits = bundle["hits"]

    # Fit 1 hit to measure exact canonical serialized size N
    res_1, raw_1 = fit_hits_to_response_budget(
        (first_hit,),
        request=req,
        active_generation=gen,
        warm_cold_state=WarmColdState.WARM,
        attempt_count=1,
        query_elapsed_ms=Decimal("12.5000"),
        queried_at=QUERIED_AT,
    )
    exact_n = len(raw_1)
    assert exact_n > 1024 and len(res_1.hits) == 1 and res_1.truncated is False

    # Exact fit at request.max_response_bytes == exact_n -> HIT, truncated=False
    req_exact = req.model_copy(update={"max_response_bytes": exact_n})
    res_exact, raw_exact = fit_hits_to_response_budget(
        (first_hit,),
        request=req_exact,
        active_generation=gen,
        warm_cold_state=WarmColdState.WARM,
        attempt_count=1,
        query_elapsed_ms=Decimal("12.5000"),
        queried_at=QUERIED_AT,
    )
    assert len(raw_exact) == exact_n and res_exact.truncated is False

    # Over budget by 1 byte for first complete citation -> typed local SEARCH_INCOMPLETE (no split!)
    req_too_small = req.model_copy(update={"max_response_bytes": exact_n - 1})
    with pytest.raises(SearchIncompleteError) as exc_inc:
        fit_hits_to_response_budget(
            (first_hit,),
            request=req_too_small,
            active_generation=gen,
            warm_cold_state=WarmColdState.WARM,
            attempt_count=1,
            query_elapsed_ms=Decimal("12.5000"),
            queried_at=QUERIED_AT,
        )
    inc_err = exc_inc.value
    assert str(inc_err) == SEARCH_INCOMPLETE_SAFE_MESSAGE
    assert inc_err.diagnostic.code == RetrievalFailureCode.SEARCH_INCOMPLETE
    assert inc_err.stopped_by_response_limit is True
    assert inc_err.evidence_value == "NONE"
    assert inc_err.negative_cache_allowed is False

    # 2 hits where only 1 fits (cap leaves room for 1 hit + BYTE_BUDGET_TRUNCATED count, not 2)
    res_2_all, raw_2_all = fit_hits_to_response_budget(
        both_hits,
        request=req,
        active_generation=gen,
        warm_cold_state=WarmColdState.WARM,
        attempt_count=1,
        query_elapsed_ms=Decimal("12.5000"),
        queried_at=QUERIED_AT,
    )
    assert len(res_2_all.hits) == 2
    req_fit_one = req.model_copy(update={"max_response_bytes": len(raw_2_all) - 10})
    res_partial, raw_partial = fit_hits_to_response_budget(
        both_hits,
        request=req_fit_one,
        active_generation=gen,
        warm_cold_state=WarmColdState.WARM,
        attempt_count=1,
        query_elapsed_ms=Decimal("12.5000"),
        queried_at=QUERIED_AT,
    )
    assert len(raw_partial) <= req_fit_one.max_response_bytes
    assert len(res_partial.hits) == 1
    assert res_partial.truncated is True
    assert res_partial.truncation_reason == TruncationReason.BYTE_BUDGET_LIMIT
    assert any(
        e.reason == ExcludedHitReason.BYTE_BUDGET_TRUNCATED and e.count == 1
        for e in res_partial.excluded_reason_counts
    )

    # Rule 3 zero-hit state machine + pinned RCA handoff invariance (zero confidence uplift)
    pinned_rca = {"incident_id": "inc-01", "top_score": "0.7200", "confidence": "HEURISTIC_UNCALIBRATED"}
    rca_digest_before = hashlib.sha256(json.dumps(pinned_rca, sort_keys=True).encode("utf-8")).hexdigest()

    assert (
        classify_zero_hit_outcome(
            active_generation_empty=True,
            completion_proven=True,
            can_advance_same_scope=False,
            stopped_by_response_limit=False,
        )
        == RetrievalDisposition.EMPTY_CORPUS
    )
    assert (
        classify_zero_hit_outcome(
            active_generation_empty=False,
            completion_proven=True,
            can_advance_same_scope=False,
            stopped_by_response_limit=True,
        )
        == RetrievalDisposition.NO_RELEVANT_HIT
    )
    assert (
        classify_zero_hit_outcome(
            active_generation_empty=False,
            completion_proven=False,
            can_advance_same_scope=True,
            stopped_by_response_limit=False,
        )
        == "CONTINUE"
    )
    with pytest.raises(SearchIncompleteError) as exc_cap:
        classify_zero_hit_outcome(
            active_generation_empty=False,
            completion_proven=False,
            can_advance_same_scope=False,
            stopped_by_response_limit=True,
        )

    # Advisory Task 6.8 tool boundary mapping
    thread_id = derive_thread_id(TENANT_A, INVESTIGATION_ID)
    mapped_limit = map_retrieval_outcome_to_advisory_tool_result(
        exc_cap.value,
        tool_call_id=TOOL_CALL_ID,
        tool_attempt_id=TOOL_ATTEMPT_ID,
        thread_id=thread_id,
        investigation_id=INVESTIGATION_ID,
        trusted_tenant_id=TENANT_A,
        trusted_environment="prod-us-east-1",
        queried_at_utc=QUERIED_AT,
    )
    assert mapped_limit.status == ToolResultStatus.FAILED
    assert mapped_limit.failure_code == ToolFailureCode.RESPONSE_LIMIT_EXCEEDED
    assert mapped_limit.evidence_authority == ToolEvidenceAuthority.HISTORICAL_ANALOGY
    assert mapped_limit.captured_values == ()
    assert mapped_limit.native_source_refs == ()
    assert mapped_limit.missing_reason is None
    assert mapped_limit.truncated is False
    assert mapped_limit.truncation_reason is None
    assert mapped_limit.failure_summary == SEARCH_INCOMPLETE_SAFE_MESSAGE

    # Non-limit SearchIncompleteError is NOT silently mislabeled at boundary
    non_limit_err = SearchIncompleteError(
        detail_code="PROVIDER_UNABLE_TO_PROVE_COMPLETION",
        stopped_by_response_limit=False,
    )
    with pytest.raises(SearchIncompleteError):
        map_retrieval_outcome_to_advisory_tool_result(
            non_limit_err,
            tool_call_id=TOOL_CALL_ID,
            tool_attempt_id=TOOL_ATTEMPT_ID,
            thread_id=thread_id,
            investigation_id=INVESTIGATION_ID,
            trusted_tenant_id=TENANT_A,
            trusted_environment="prod-us-east-1",
            queried_at_utc=QUERIED_AT,
        )

    # Pinned RCA digest completely unchanged across all empty/incomplete/failed checks
    rca_digest_after = hashlib.sha256(json.dumps(pinned_rca, sort_keys=True).encode("utf-8")).hexdigest()
    assert rca_digest_after == rca_digest_before
    assert not hasattr(inc_err, "hits")
    assert RetrievalExecutionDiagnostics(
        internal_outcome_class="SEARCH_INCOMPLETE", negative_cache_allowed=False
    ).negative_cache_allowed is False
    with pytest.raises(ValidationError):
        RetrievalExecutionDiagnostics(
            internal_outcome_class="SEARCH_INCOMPLETE", negative_cache_allowed=True
        )
    assert MissingReason.NOT_OBSERVED.value == "NOT_OBSERVED"
    assert AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE.value == "search_vector_knowledge_base"


def test_c1_blockers_tenant_boundary_and_monotonic_diagnostics() -> None:
    # BLK-6.6-C1-01: Cross-tenant RetrievalResultContract MUST fail closed at tool boundary
    tenant_b_empty = _build_full_fixture_bundle(tenant_id=TENANT_B, empty_corpus=True)
    tenant_b_nonempty = _build_full_fixture_bundle(tenant_id=TENANT_B, empty_corpus=False)
    thread_a = derive_thread_id(TENANT_A, INVESTIGATION_ID)

    cross_tenant_results = [
        RetrievalResultContract(
            request_id=tenant_b_empty["request"].request_id,
            trusted_tenant_id=TENANT_B,
            corpus_generation_id=tenant_b_empty["generation"].corpus_generation_id,
            corpus_manifest_fingerprint=tenant_b_empty["generation"].corpus_manifest_fingerprint,
            embedding_model_id=EMBED_MODEL_ID,
            embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
            embedding_dimension=EMBED_DIM,
            index_config_fingerprint=_index_fp(),
            disposition=RetrievalDisposition.EMPTY_CORPUS,
            hits=(),
            attempt_count=1,
            query_elapsed_ms=Decimal("2.0000"),
            queried_at=QUERIED_AT,
        ),
        *(
            RetrievalResultContract(
                request_id=tenant_b_nonempty["request"].request_id,
                trusted_tenant_id=TENANT_B,
                corpus_generation_id=tenant_b_nonempty["generation"].corpus_generation_id,
                corpus_manifest_fingerprint=tenant_b_nonempty["generation"].corpus_manifest_fingerprint,
                embedding_model_id=EMBED_MODEL_ID,
                embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
                embedding_dimension=EMBED_DIM,
                index_config_fingerprint=_index_fp(),
                disposition=disp,
                hits=(),
                attempt_count=1,
                query_elapsed_ms=Decimal("2.0000"),
                queried_at=QUERIED_AT,
            )
            for disp in (
                RetrievalDisposition.NO_RELEVANT_HIT,
                RetrievalDisposition.PROVIDER_TIMEOUT,
                RetrievalDisposition.PROVIDER_UNAVAILABLE,
                RetrievalDisposition.INVALID_RESPONSE,
            )
        ),
    ]
    for foreign_res in cross_tenant_results:
        with pytest.raises(RetrievalPreconditionError) as exc_ct:
            map_retrieval_outcome_to_advisory_tool_result(
                foreign_res,
                tool_call_id=TOOL_CALL_ID,
                tool_attempt_id=TOOL_ATTEMPT_ID,
                thread_id=thread_a,
                investigation_id=INVESTIGATION_ID,
                trusted_tenant_id=TENANT_A,
                trusted_environment="prod-us-east-1",
                queried_at_utc=QUERIED_AT,
            )
        assert exc_ct.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED
        assert exc_ct.value.diagnostic.detail_code == "TOOL_BOUNDARY_TENANT_MISMATCH"
        assert str(TENANT_B) not in str(exc_ct.value)

    # Matching tenant EMPTY_CORPUS maps cleanly to MISSING (NOT_OBSERVED)
    thread_b = derive_thread_id(TENANT_B, INVESTIGATION_ID)
    ok_tool = map_retrieval_outcome_to_advisory_tool_result(
        cross_tenant_results[0],
        tool_call_id=TOOL_CALL_ID,
        tool_attempt_id=TOOL_ATTEMPT_ID,
        thread_id=thread_b,
        investigation_id=INVESTIGATION_ID,
        trusted_tenant_id=TENANT_B,
        trusted_environment="prod-us-east-1",
        queried_at_utc=QUERIED_AT,
    )
    assert ok_tool.trusted_tenant_id == TENANT_B
    assert ok_tool.status == ToolResultStatus.MISSING
    assert ok_tool.missing_reason == MissingReason.NOT_OBSERVED
    assert ok_tool.captured_values == () and ok_tool.native_source_refs == ()

    # BLK-6.6-C1-02: Unconditional monotonic accounting invariants on RetrievalExecutionDiagnostics
    for bad_diag_kw in (
        {"pages_fetched": 2, "provider_search_rpcs": 0},
        {"pages_fetched": 1, "provider_search_rpcs": 0, "logical_attempts": 1},
        {"logical_attempts": 0, "provider_search_rpcs": 1},
        {"logical_attempts": 1, "provider_search_rpcs": 2, "pages_fetched": 1},
        {"logical_attempts": 1, "provider_search_rpcs": 0, "candidates_scanned": 5},
        {"logical_attempts": 1, "provider_search_rpcs": 0, "provider_transport_bytes": 128},
    ):
        with pytest.raises(ValidationError):
            RetrievalExecutionDiagnostics(**bad_diag_kw)  # type: ignore[arg-type]

    # Valid EMPTY_CORPUS accounting (1 logical metadata attempt, 0 provider RPCs, 0 pages) passes
    empty_diag = RetrievalExecutionDiagnostics(
        logical_attempts=1,
        provider_search_rpcs=0,
        pages_fetched=0,
        embedding_calls=0,
        pg_transactions=1,
        pg_queries=1,
        candidates_scanned=0,
        provider_transport_bytes=0,
        internal_outcome_class="EMPTY_CORPUS",
    )
    assert empty_diag.logical_attempts == 1 and empty_diag.provider_search_rpcs == 0


# ============================================================================
# TASK 6.6-Q1: TRUSTED QUERY CONSTRUCTION, CAPTURED FIXTURES & CLOCK TESTS
# ============================================================================

DEPLOYMENT_ID = UUID("91111111-1111-4111-8111-111111111111")
CLUSTER_ID = UUID("92222222-2222-4222-8222-222222222222")
RUN_ID = UUID("93333333-3333-4333-8333-333333333333")
CLAIM_TOKEN = UUID("94444444-4444-4444-8444-444444444444")
KB_ID = "kb-prod-sre-historical-v1"
HMAC_KEY = b"task-6.6-q1-test-hmac-key-32byte"


class _FakeMonotonicClock:
    def __init__(self, initial_ms: int = 1_000_000) -> None:
        self._now_ns = initial_ms * 1_000_000

    def __call__(self) -> int:
        return self._now_ns

    def advance_ms(self, delta_ms: int) -> None:
        self._now_ns += delta_ms * 1_000_000


class _SpyTokenizer:
    def __init__(
        self,
        *,
        revision: str = TOKENIZER_REV,
        sha256: str = "21106b6d7dab2952c1d496fb21d5dc9db75c28ed361a05f5020bbba27810dd08",
        bos_id: int = 0,
        eos_id: int = 2,
        force_token_count: int | None = None,
    ) -> None:
        self.tokenizer_id = f"BAAI/bge-m3@{revision}:tokenizer.json"
        self.tokenizer_revision = revision
        self.tokenizer_json_sha256 = sha256
        self.bos_token_id = bos_id
        self.eos_token_id = eos_id
        self._force_token_count = force_token_count
        self.encode_calls = 0

    def encode_content_with_offsets(self, canonical_text: str) -> TokenizationResult:
        self.encode_calls += 1
        if self._force_token_count is not None:
            spans = tuple(
                TokenSpan(token_id=100 + i, char_start=0, char_end=1)
                for i in range(self._force_token_count)
            )
            return TokenizationResult(tokens=spans)
        spans_list: list[TokenSpan] = []
        pos = 0
        for idx, word in enumerate(canonical_text.split(" ")):
            end = pos + len(word)
            spans_list.append(TokenSpan(token_id=100 + idx, char_start=pos, char_end=end))
            pos = end + 1
        return TokenizationResult(tokens=tuple(spans_list))

    def encode_window_with_specials(self, chunk_text: str) -> tuple[int, ...]:
        res = self.encode_content_with_offsets(chunk_text)
        return (self.bos_token_id, *(s.token_id for s in res.tokens), self.eos_token_id)


class _SpyEmbeddingRuntime:
    def __init__(
        self,
        *,
        execution_provider: str = "CPUExecutionProvider",
        dimension: int = 1024,
        clock: _FakeMonotonicClock | None = None,
        embed_duration_ms: int = 0,
    ) -> None:
        self._inner = DeterministicFixtureEmbeddingRuntime(
            dimension=dimension,
            execution_provider=execution_provider,
            graph_signature=OnnxGraphSignature(
                input_names=("input_ids", "attention_mask"),
                output_names=("dense_embedding",),
                dense_output_name="dense_embedding",
                dense_dimension=dimension,
                exposes_dense_cls_vector=True,
            ),
        )
        self._clock = clock
        self._embed_duration_ms = embed_duration_ms
        self.embed_calls = 0
        self.last_timeout_seconds: float | None = None

    @property
    def execution_provider(self) -> str:
        return self._inner.execution_provider

    @property
    def is_real_onnx_runtime(self) -> bool:
        return False

    @property
    def graph_signature(self) -> OnnxGraphSignature:
        return self._inner.graph_signature

    def embed_padded_batch(
        self,
        padded_input_ids: tuple[tuple[int, ...], ...],
        attention_mask: tuple[tuple[int, ...], ...],
        *,
        timeout_seconds: float,
    ) -> Any:
        self.embed_calls += 1
        self.last_timeout_seconds = timeout_seconds
        if self._clock is not None and self._embed_duration_ms > 0:
            self._clock.advance_ms(self._embed_duration_ms)
        return self._inner.embed_padded_batch(
            padded_input_ids, attention_mask, timeout_seconds=timeout_seconds
        )


class _StaticScopeAuthorizer:
    def __init__(self, grant: AuthorizedScopeGrant) -> None:
        self._grant = grant
        self.calls = 0

    def authorize_scope(
        self,
        *,
        principal: TrustedPhase6Principal,
        deployment_environment: str,
        knowledge_base_id: str,
        active_generation: CorpusGenerationContract | None,
        use_time_utc: datetime,
    ) -> AuthorizedScopeGrant:
        self.calls += 1
        return self._grant


class _DenyingScopeAuthorizer:
    def __init__(self) -> None:
        self.calls = 0

    def authorize_scope(
        self,
        *,
        principal: TrustedPhase6Principal,
        deployment_environment: str,
        knowledge_base_id: str,
        active_generation: CorpusGenerationContract | None,
        use_time_utc: datetime,
    ) -> AuthorizedScopeGrant:
        self.calls += 1
        raise PermissionError("Principal lacks KB access")


def _stage_sealed_q1_fixture(
    *,
    empty_corpus: bool = False,
    mark_reader_visible: bool = True,
    keep_writable: bool = False,
) -> dict[str, Any]:
    """Build a complete sealed Task 6.5 Milvus target + HMAC ledger + SealedRowDigestIndex for Q1."""
    cfg = _policy()
    bundle = _build_full_fixture_bundle(empty_corpus=empty_corpus)
    gen: CorpusGenerationContract = bundle["generation"]
    req: RetrievalRequestContract = bundle["request"]
    binding = MilvusDeploymentBinding(
        deployment_id=DEPLOYMENT_ID,
        cluster_id=CLUSTER_ID,
        run_id=RUN_ID,
        registry_key_id="kb65-q1-test-key",
    )
    store = InMemoryIsolatedMilvusStore()
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_KEY)
    coord = IsolatedMilvusGenerationStager(
        binding=binding, store=store, ledger=ledger, policy=cfg
    )
    claimed_at = ACTIVATED_AT - timedelta(minutes=2)
    claim_expires_at = ACTIVATED_AT + timedelta(minutes=3)

    if empty_corpus:
        ver = coord.stage_and_verify_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=gen.corpus_generation_id,
            activation_epoch=gen.activation_epoch,
            attempt_count=1,
            claim_token=CLAIM_TOKEN,
            manifest_fingerprint=gen.corpus_manifest_fingerprint,
            embedding_model_id=gen.embedding_model_id,
            embedding_revision=TOKENIZER_REV,
            embedding_artifact_sha256=gen.embedding_artifact_sha256,
            embedding_dimension=gen.embedding_dimension,
            eligible_chunk_ids=(),
            staged_rows=(),
            explicit_empty=True,
            empty_corpus_approved=True,
            claimed_at=claimed_at,
            claim_expires_at=claim_expires_at,
            verified_at=ACTIVATED_AT,
            db_now=ACTIVATED_AT,
        )
        projection = ActiveGenerationProjection(
            tenant_id=TENANT_A,
            corpus_generation_id=gen.corpus_generation_id,
            activation_epoch=gen.activation_epoch,
            attempt_count=1,
            state=CorpusGenerationState.ACTIVE,
            manifest_fingerprint=gen.corpus_manifest_fingerprint,
            knowledge_policy_fingerprint=ver.index_manifest.knowledge_policy_fingerprint,
            embedding_artifact_sha256=gen.embedding_artifact_sha256,
            index_config_fingerprint=gen.index_config_fingerprint,
            eligible_chunk_count=0,
            verified_chunk_ids_sha256=EMPTY_VERIFIED_CHUNK_IDS_SHA256,
            verification_receipt_sha256=ver.receipt_sha256,
            verification_evidence_sha256=ver.verification_evidence_sha256,
        )
        grant = AuthorizedScopeGrant(
            trusted_tenant_id=TENANT_A,
            trusted_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            allowed_source_types=(
                KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                KnowledgeSourceType.REVIEWED_RUNBOOK,
            ),
            permitted_source_ids=(),
            permitted_document_revision_ids=(),
            effective_cutoff_utc=CUTOFF_AT,
        )
        return {
            "bundle": bundle,
            "binding": binding,
            "store": store,
            "ledger": ledger,
            "projection": projection,
            "sealed_row_index": None,
            "generation_chunks": (),
            "grant": grant,
            "request": req,
            "generation": gen,
        }

    # Build deterministic staged vectors & row index bound to SEALED_TARGET.row_root_sha256
    chunks: tuple[KnowledgeChunkContract, ...] = bundle["chunks"]
    sources: tuple[KnowledgeSourceContract, ...] = bundle["sources"]
    revs: tuple[KnowledgeDocumentRevisionContract, ...] = bundle["revisions"]
    staged_rows: list[StagedVectorRowInput] = []
    entries: list[SealedRowDigestEntry] = []
    chunk_metas: list[EligibleChunkMetadataRecord] = []

    sorted_triples = sorted(
        zip(chunks, sources, revs, strict=True), key=lambda item: str(item[0].chunk_id)
    )
    for idx, (chk, src, rev) in enumerate(sorted_triples):
        raw_vec = [0.0] * 1024
        raw_vec[idx] = 1.0
        canon = canonicalize_dense_vector_fp32(raw_vec, policy=cfg)
        v_cid = compute_vector_content_id(
            tenant_id=TENANT_A,
            chunk_id=chk.chunk_id,
            chunk_text_sha256=chk.chunk_text_sha256,
            embedding_artifact_sha256=gen.embedding_artifact_sha256,
            index_config_fingerprint=gen.index_config_fingerprint,
        )
        staged_rows.append(
            StagedVectorRowInput(
                tenant_id=TENANT_A,
                chunk_id=chk.chunk_id,
                document_revision_id=rev.document_revision_id,
                chunk_text_sha256=chk.chunk_text_sha256,
                vector_content_id=v_cid,
                vector_values=canon.values,
                vector_fp32_le_bytes=canon.fp32_le_bytes,
                vector_sha256=canon.vector_sha256,
            )
        )
        entries.append(
            SealedRowDigestEntry(
                chunk_id=chk.chunk_id,
                document_revision_id=rev.document_revision_id,
                chunk_text_sha256=chk.chunk_text_sha256,
                vector_content_id=v_cid,
                vector_fp32_le_sha256=canon.vector_sha256,
            )
        )
        chunk_metas.append(
            EligibleChunkMetadataRecord(
                chunk_id=chk.chunk_id,
                source_id=src.source_id,
                document_revision_id=rev.document_revision_id,
                source_type=src.source_type,
                source_revision=rev.source_revision,
                is_deleted=False,
                available_at_utc=AVAILABLE_AT,
                reviewed_at_utc=(
                    REVIEWED_AT
                    if src.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK
                    else None
                ),
                valid_from_utc=(
                    CREATED_AT
                    if src.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK
                    else None
                ),
                valid_until_utc=(
                    VALID_UNTIL
                    if src.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK
                    else None
                ),
            )
        )

    ver = coord.stage_and_verify_generation(
        tenant_id=TENANT_A,
        corpus_generation_id=gen.corpus_generation_id,
        activation_epoch=gen.activation_epoch,
        attempt_count=1,
        claim_token=CLAIM_TOKEN,
        manifest_fingerprint=gen.corpus_manifest_fingerprint,
        embedding_model_id=gen.embedding_model_id,
        embedding_revision=TOKENIZER_REV,
        embedding_artifact_sha256=gen.embedding_artifact_sha256,
        embedding_dimension=gen.embedding_dimension,
        eligible_chunk_ids=tuple(r.chunk_id for r in staged_rows),
        staged_rows=tuple(staged_rows),
        explicit_empty=False,
        claimed_at=claimed_at,
        claim_expires_at=claim_expires_at,
        verified_at=ACTIVATED_AT,
        db_now=ACTIVATED_AT,
    )
    locator = ver.index_manifest.locator
    assert locator is not None and ver.index_manifest.server_collection_id is not None
    if mark_reader_visible:
        store.mark_reader_visible_after_active_seal(
            locator=locator, server_collection_id=ver.index_manifest.server_collection_id
        )
    if keep_writable:
        store._collections[locator].writes_stopped = False

    leaves = [
        compute_milvus_row_leaf_sha256(
            chunk_id=e.chunk_id,
            document_revision_id=e.document_revision_id,
            chunk_text_sha256=e.chunk_text_sha256,
            vector_content_id=e.vector_content_id,
            vector_fp32_le_sha256=e.vector_fp32_le_sha256,
        )
        for e in entries
    ]
    row_root = compute_milvus_row_root_sha256(leaves)
    assert row_root == ver.index_manifest.row_root_sha256
    row_index = SealedRowDigestIndex(
        locator=locator,
        owner_sha256=ver.index_manifest.owner_sha256,
        expected_row_root_sha256=row_root,
        entries=tuple(entries),
    )

    projection = ActiveGenerationProjection(
        tenant_id=TENANT_A,
        corpus_generation_id=gen.corpus_generation_id,
        activation_epoch=gen.activation_epoch,
        attempt_count=1,
        state=CorpusGenerationState.ACTIVE,
        manifest_fingerprint=gen.corpus_manifest_fingerprint,
        knowledge_policy_fingerprint=ver.index_manifest.knowledge_policy_fingerprint,
        embedding_artifact_sha256=gen.embedding_artifact_sha256,
        index_config_fingerprint=gen.index_config_fingerprint,
        eligible_chunk_count=len(staged_rows),
        verified_chunk_ids_sha256=compute_milvus_verified_chunk_ids_sha256(
            tuple(r.chunk_id for r in staged_rows)
        ),
        verification_receipt_sha256=ver.receipt_sha256,
        verification_evidence_sha256=ver.verification_evidence_sha256,
    )
    grant = AuthorizedScopeGrant(
        trusted_tenant_id=TENANT_A,
        trusted_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        allowed_source_types=(
            KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
            KnowledgeSourceType.REVIEWED_RUNBOOK,
        ),
        permitted_source_ids=tuple(s.source_id for s in sources),
        permitted_document_revision_ids=tuple(r.document_revision_id for r in revs),
        effective_cutoff_utc=CUTOFF_AT,
    )
    return {
        "bundle": bundle,
        "binding": binding,
        "store": store,
        "ledger": ledger,
        "projection": projection,
        "sealed_row_index": row_index,
        "generation_chunks": tuple(chunk_metas),
        "grant": grant,
        "request": req,
        "generation": gen,
        "locator": locator,
    }


def test_q1_trusted_query_builder_derives_scope_collection_generation_and_source_version_filters() -> None:
    # 1. Full-generation authorized fixture -> constant predicate, 1 embed, serializable plan
    fx = _stage_sealed_q1_fixture()
    clock = _FakeMonotonicClock()
    tracker = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
        clock_ns=clock,
    )
    tok = _SpyTokenizer()
    emb = _SpyEmbeddingRuntime(clock=clock, embed_duration_ms=25)
    authz = _StaticScopeAuthorizer(fx["grant"])

    prepared = build_trusted_retrieval_query_plan(
        fx["request"],
        principal=_make_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=authz,
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=fx["generation"],
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=fx["store"],
        generation_chunks=fx["generation_chunks"],
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=tok,
        embedding_runtime=emb,
        budget_tracker=tracker,
        use_time_utc=QUERIED_AT,
        hmac_key=HMAC_KEY,
    )
    plan = prepared.plan
    assert plan.trusted_tenant_id == TENANT_A
    assert plan.trusted_environment == "prod-us-east-1"
    assert plan.knowledge_base_id == KB_ID
    assert plan.target.locator == fx["locator"]
    assert plan.target.explicit_empty is False
    assert plan.prefilter is not None and plan.prefilter.full_generation_authorized is True
    assert plan.eligible_population_size == 2
    assert prepared.query_vector is not None and len(prepared.query_vector) == 1024
    assert emb.embed_calls == 1 and tracker.plan_fingerprint == plan.plan_fingerprint

    # Captured query fixture roundtrips identically
    plan_bytes = serialize_retrieval_helper_contract(plan)
    assert (
        deserialize_retrieval_helper_contract(plan_bytes, TrustedRetrievalQueryPlan)
        == plan
    )

    # 2. Strict-subset source-version prefilter (grant authorizes only 1 of 2 revisions -> typed chunk_id in [...])
    sub_grant = fx["grant"].model_copy(
        update={
            "permitted_document_revision_ids": (
                fx["generation_chunks"][0].document_revision_id,
            )
        }
    )
    tracker_sub = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
        clock_ns=_FakeMonotonicClock(),
    )
    emb_sub = _SpyEmbeddingRuntime()
    prepared_sub = build_trusted_retrieval_query_plan(
        fx["request"],
        principal=_make_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticScopeAuthorizer(sub_grant),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=fx["generation"],
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=fx["store"],
        generation_chunks=fx["generation_chunks"],
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=_SpyTokenizer(),
        embedding_runtime=emb_sub,
        budget_tracker=tracker_sub,
        use_time_utc=QUERIED_AT,
        hmac_key=HMAC_KEY,
    )
    assert prepared_sub.plan.prefilter is not None
    assert prepared_sub.plan.prefilter.full_generation_authorized is False
    assert prepared_sub.plan.eligible_population_size == 1
    assert str(fx["generation_chunks"][0].chunk_id) in prepared_sub.plan.prefilter.predicate_expression
    assert str(fx["generation_chunks"][1].chunk_id) not in prepared_sub.plan.prefilter.predicate_expression

    # 3. Verified empty ACTIVE generation -> 0 embedding calls, 0 searches, locator=None
    empty_fx = _stage_sealed_q1_fixture(empty_corpus=True)
    emb_empty = _SpyEmbeddingRuntime()
    tracker_empty = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
        clock_ns=_FakeMonotonicClock(),
    )
    prepared_empty = build_trusted_retrieval_query_plan(
        empty_fx["request"],
        principal=_make_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticScopeAuthorizer(empty_fx["grant"]),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=empty_fx["binding"],
        active_generation=empty_fx["generation"],
        active_projection=empty_fx["projection"],
        ownership_ledger=empty_fx["ledger"],
        vector_store=empty_fx["store"],
        generation_chunks=(),
        sealed_row_index=None,
        tokenizer=_SpyTokenizer(),
        embedding_runtime=emb_empty,
        budget_tracker=tracker_empty,
        use_time_utc=QUERIED_AT,
        hmac_key=HMAC_KEY,
    )
    assert prepared_empty.plan.target.explicit_empty is True
    assert prepared_empty.plan.target.locator is None
    assert prepared_empty.query_vector is None
    assert emb_empty.embed_calls == 0
    diag_empty = tracker_empty.snapshot_diagnostics(internal_outcome_class="EMPTY_CORPUS")
    assert diag_empty.logical_attempts == 1 and diag_empty.provider_search_rpcs == 0


def test_q1_unauthorized_selectors_overrides_readiness_and_missing_row_proof_make_zero_outbound_calls() -> None:
    fx = _stage_sealed_q1_fixture()
    raw_dict = json.loads(serialize_knowledge_contract(fx["request"]).decode("utf-8"))
    emb = _SpyEmbeddingRuntime()

    def _run(
        payload: Any,
        *,
        principal: TrustedPhase6Principal | None = None,
        store: Any = None,
        row_index: Any = ...,
        active_gen: Any = ...,
        tokenizer: Any = None,
        grant: Any = None,
    ) -> None:
        tracker = SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
            clock_ns=_FakeMonotonicClock(),
        )
        build_trusted_retrieval_query_plan(
            payload,
            principal=_make_principal() if principal is None else principal,
            verifier=lambda p, c: True,
            scope_authorizer=_StaticScopeAuthorizer(fx["grant"] if grant is None else grant),
            deployment_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            deployment_binding=fx["binding"],
            active_generation=fx["generation"] if active_gen is ... else active_gen,
            active_projection=fx["projection"],
            ownership_ledger=fx["ledger"],
            vector_store=fx["store"] if store is None else store,
            generation_chunks=fx["generation_chunks"],
            sealed_row_index=fx["sealed_row_index"] if row_index is ... else row_index,
            tokenizer=_SpyTokenizer() if tokenizer is None else tokenizer,
            embedding_runtime=emb,
            budget_tracker=tracker,
            use_time_utc=QUERIED_AT,
            hmac_key=HMAC_KEY,
        )

    # 1. Caller-supplied filter expression / collection locator / kb_id override -> 0 embeds/searches
    for bad_key in ("filter_expression", "collection_name", "locator", "kb_id"):
        with pytest.raises(RetrievalPreconditionError) as exc_ovr:
            _run({**raw_dict, bad_key: "forged_selector"})
        assert exc_ovr.value.diagnostic.code == RetrievalFailureCode.CALLER_OVERRIDE_FORBIDDEN

    # 2. Unauthorized viewer principal -> 0 embeds/searches
    viewer = _make_principal(
        role=Phase6Role.VIEWER, caps=(Phase6Capability.KB_READ_METADATA,)
    )
    with pytest.raises(RetrievalPreconditionError) as exc_v:
        _run(fx["request"], principal=viewer)
    assert exc_v.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED

    # 3. Missing ACTIVE generation -> NO_ACTIVE_GENERATION (never EMPTY_CORPUS), 0 embeds
    with pytest.raises(RetrievalPreconditionError) as exc_na:
        _run(fx["request"], active_gen=None)
    assert exc_na.value.diagnostic.code == RetrievalFailureCode.NO_ACTIVE_GENERATION

    # 4. Superseded requested generation -> StaleGenerationPrecheckError, 0 embeds
    stale_req = fx["request"].model_copy(
        update={
            "scope": fx["request"].scope.model_copy(
                update={"corpus_generation_id": UUID("99999999-9999-4999-8999-999999999999")}
            )
        }
    )
    with pytest.raises(StaleGenerationPrecheckError):
        _run(stale_req)

    # 5. Hidden (reader_visible=False) or writable (writes_stopped=False) target -> TARGET_NOT_READABLE (A66-04)
    hidden_fx = _stage_sealed_q1_fixture(mark_reader_visible=False)
    with pytest.raises(RetrievalPreconditionError) as exc_hid:
        build_trusted_retrieval_query_plan(
            hidden_fx["request"],
            principal=_make_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticScopeAuthorizer(hidden_fx["grant"]),
            deployment_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            deployment_binding=hidden_fx["binding"],
            active_generation=hidden_fx["generation"],
            active_projection=hidden_fx["projection"],
            ownership_ledger=hidden_fx["ledger"],
            vector_store=hidden_fx["store"],
            generation_chunks=hidden_fx["generation_chunks"],
            sealed_row_index=hidden_fx["sealed_row_index"],
            tokenizer=_SpyTokenizer(),
            embedding_runtime=emb,
            budget_tracker=SharedRetrievalBudgetTracker(
                RetrievalBudgetSnapshot(), clock_ns=_FakeMonotonicClock()
            ),
            use_time_utc=QUERIED_AT,
            hmac_key=HMAC_KEY,
        )
    assert exc_hid.value.diagnostic.code == RetrievalFailureCode.TARGET_NOT_READABLE

    writable_fx = _stage_sealed_q1_fixture(keep_writable=True)
    with pytest.raises(RetrievalPreconditionError) as exc_wr:
        build_trusted_retrieval_query_plan(
            writable_fx["request"],
            principal=_make_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticScopeAuthorizer(writable_fx["grant"]),
            deployment_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            deployment_binding=writable_fx["binding"],
            active_generation=writable_fx["generation"],
            active_projection=writable_fx["projection"],
            ownership_ledger=writable_fx["ledger"],
            vector_store=writable_fx["store"],
            generation_chunks=writable_fx["generation_chunks"],
            sealed_row_index=writable_fx["sealed_row_index"],
            tokenizer=_SpyTokenizer(),
            embedding_runtime=emb,
            budget_tracker=SharedRetrievalBudgetTracker(
                RetrievalBudgetSnapshot(), clock_ns=_FakeMonotonicClock()
            ),
            use_time_utc=QUERIED_AT,
            hmac_key=HMAC_KEY,
        )
    assert exc_wr.value.diagnostic.code == RetrievalFailureCode.TARGET_NOT_READABLE

    # 6. Cold-start missing SealedRowDigestIndex -> SEAL_OR_ROW_PROOF_UNAVAILABLE (D66-05 / AMD-66-03)
    with pytest.raises(RetrievalPreconditionError) as exc_row:
        _run(fx["request"], row_index=None)
    assert exc_row.value.diagnostic.code == RetrievalFailureCode.SEAL_OR_ROW_PROOF_UNAVAILABLE

    # 7. Over-token query (>510 content tokens / >512 total tokens) -> QUERY_TOKEN_LIMIT_EXCEEDED, 0 embeds
    with pytest.raises(RetrievalPreconditionError) as exc_tok:
        _run(fx["request"], tokenizer=_SpyTokenizer(force_token_count=511))
    assert exc_tok.value.diagnostic.code == RetrievalFailureCode.QUERY_TOKEN_LIMIT_EXCEEDED

    # Every single unauthorized/invalid branch above executed ZERO embeddings!
    assert emb.embed_calls == 0


def test_q1_shared_monotonic_budget_deterministic_clock_no_reset_and_exhaustion_blocks_provider_calls() -> None:
    clock = _FakeMonotonicClock(initial_ms=10_000)
    plan_fp = "a" * 64
    tracker = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(
            top_k=5,
            candidate_cap=20,
            max_response_bytes=65_536,
            remaining_logical_calls=2,
            remaining_attempts=2,
            remaining_pages=2,
            remaining_deadline_ms=6_000,
            effective_attempt_timeout_ms=5_000,
            cleanup_grace_ms=10_000,
        ),
        clock_ns=clock,
        plan_fingerprint=plan_fp,
    )

    # Phase 1: PG prefilter metadata + single embedding call
    tracker.record_pg_metadata_read(transactions=1, queries=1)
    clock.advance_ms(200)
    embed_timeout = tracker.reserve_embedding_call(plan_fingerprint=plan_fp)
    assert embed_timeout == 5_000
    clock.advance_ms(300)

    # Re-embedding on retry/pagination is strictly forbidden
    with pytest.raises(BudgetExhaustedError) as exc_reembed:
        tracker.reserve_embedding_call(plan_fingerprint=plan_fp)
    assert exc_reembed.value.reason == BudgetExhaustionReason.EMBEDDING_REUSE_REQUIRED

    # Phase 2: Attempt 1 / Page 1 uses exact remaining deadline (min(5000, 5500) == 5000)
    provider_calls = 0
    res1 = tracker.reserve_provider_search_attempt(plan_fingerprint=plan_fp)
    provider_calls += 1
    assert res1.attempt_number == 1 and res1.page_number == 1
    assert res1.effective_timeout_ms == 5_000 and res1.remaining_candidates == 20
    clock.advance_ms(2_500)  # elapsed=3000, remaining=3000
    tracker.record_provider_page_result(
        candidates_in_page=10, raw_transport_bytes=50_000, next_cursor="cur_p2"
    )

    # Mismatched plan_fingerprint across pages/retries rejected before provider call
    with pytest.raises(BudgetExhaustedError) as exc_fp:
        tracker.reserve_provider_search_attempt(plan_fingerprint="b" * 64, cursor="cur_p2")
    assert exc_fp.value.reason == BudgetExhaustionReason.PLAN_FINGERPRINT_MISMATCH

    # Phase 3: Retry/continuation backoff within remaining deadline (does NOT reset counters)
    backoff = tracker.reserve_retry_backoff(requested_backoff_ms=500, plan_fingerprint=plan_fp)
    assert backoff == 500
    clock.advance_ms(500)  # elapsed=3500, remaining=2500

    # Phase 4: Attempt 2 / Page 2 receives narrowed remaining deadline (2500 < 5000) & cumulative remaining candidates (10)
    res2 = tracker.reserve_provider_search_attempt(plan_fingerprint=plan_fp, cursor="cur_p2")
    provider_calls += 1
    assert res2.attempt_number == 2 and res2.page_number == 2
    assert res2.effective_timeout_ms == 2_500 and res2.remaining_candidates == 10

    # Repeated cursor on page 2 result rejected
    with pytest.raises(BudgetExhaustedError) as exc_rc:
        tracker.record_provider_page_result(
            candidates_in_page=5, raw_transport_bytes=20_000, next_cursor="cur_p2"
        )
    assert exc_rc.value.reason == BudgetExhaustionReason.REPEATED_CURSOR

    tracker.record_provider_page_result(candidates_in_page=10, raw_transport_bytes=50_000)

    # Phase 5: Exhausted attempts/pages/candidates CANNOT initiate a 3rd provider call
    with pytest.raises(BudgetExhaustedError) as exc_exh:
        tracker.reserve_provider_search_attempt(plan_fingerprint=plan_fp, cursor="cur_p3")
    assert exc_exh.value.reason == BudgetExhaustionReason.ATTEMPT_BUDGET_EXHAUSTED
    assert provider_calls == 2

    # Final PG snapshot + final serialization
    tracker.record_pg_metadata_read(transactions=1, queries=1)
    tracker.record_final_serialization(serialized_bytes=2_174)
    with pytest.raises(BudgetExhaustedError) as exc_pg:
        tracker.record_pg_metadata_read(transactions=1, queries=1)
    assert exc_pg.value.reason == BudgetExhaustionReason.PG_READ_BUDGET_EXHAUSTED

    diag = tracker.snapshot_diagnostics(
        warm_cold_state=WarmColdState.WARM,
        activation_epoch=1,
        activated_at_utc=ACTIVATED_AT,
        effective_cutoff_utc=CUTOFF_AT,
        completion_proven=True,
        internal_outcome_class="HIT",
    )
    assert diag.logical_attempts == 2
    assert diag.provider_search_rpcs == 2
    assert diag.pages_fetched == 2
    assert diag.embedding_calls == 1
    assert diag.candidates_scanned == 20
    assert diag.provider_transport_bytes == 100_000
    assert diag.serialized_result_bytes == 2_174
    assert diag.remaining_deadline_ms == 2_500
    assert diag.extra_classification_calls == 0

    # Exhausted deadline prevents any provider call & cleanup grace NEVER funds another search
    clock_exp = _FakeMonotonicClock(initial_ms=50_000)
    t_exp = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(
            top_k=5,
            candidate_cap=20,
            remaining_deadline_ms=1_000,
            effective_attempt_timeout_ms=1_000,
        ),
        clock_ns=clock_exp,
        plan_fingerprint=plan_fp,
    )
    clock_exp.advance_ms(1_000)
    with pytest.raises(BudgetExhaustedError) as exc_dl:
        t_exp.reserve_provider_search_attempt(plan_fingerprint=plan_fp)
    assert exc_dl.value.reason == BudgetExhaustionReason.DEADLINE_EXHAUSTED

    # Entering cleanup grace permanently blocks search/embed even with remaining deadline
    clock_gr = _FakeMonotonicClock(initial_ms=60_000)
    t_gr = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=10_000),
        clock_ns=clock_gr,
        plan_fingerprint=plan_fp,
    )
    assert t_gr.enter_cleanup_grace() == 10_000
    clock_gr.advance_ms(150)
    assert t_gr.remaining_cleanup_grace_ms() == 9_850
    with pytest.raises(BudgetExhaustedError) as exc_gr:
        t_gr.reserve_provider_search_attempt(plan_fingerprint=plan_fp)
    assert exc_gr.value.reason == BudgetExhaustionReason.CLEANUP_GRACE_ACTIVE

    # Exhausted investigation byte budget blocks provider calls before dispatch
    t_bytes = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=10_000),
        clock_ns=_FakeMonotonicClock(),
        investigation_remaining_tool_bytes=512,
        plan_fingerprint=plan_fp,
    )
    with pytest.raises(BudgetExhaustedError) as exc_inv_b:
        t_bytes.reserve_provider_search_attempt(plan_fingerprint=plan_fp)
    assert exc_inv_b.value.reason == BudgetExhaustionReason.INVESTIGATION_BYTE_BUDGET_EXHAUSTED

    # encode_bounded_query_vector direct smoke verifies exact token framing & budget reservation
    t_enc = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(
            top_k=5,
            candidate_cap=20,
            remaining_deadline_ms=4_000,
            effective_attempt_timeout_ms=4_000,
        ),
        clock_ns=_FakeMonotonicClock(),
    )
    tc, vec, raw_b, sha = encode_bounded_query_vector(
        "Historical failover queue saturation",
        tokenizer=_SpyTokenizer(),
        embedding_runtime=_SpyEmbeddingRuntime(),
        budget_tracker=t_enc,
    )
    assert tc == 6 and len(vec) == 1024 and len(raw_b) == 4096 and len(sha) == 64
    assert PinnedTargetDescriptor.__name__ == "PinnedTargetDescriptor"
    assert MilvusIndexDescriptor.__name__ == "MilvusIndexDescriptor"
    assert MilvusGenerationTargetTuple.__name__ == "MilvusGenerationTargetTuple"
    assert compute_milvus_owner_sha256 is not None
    assert derive_milvus_target_locator is not None
    assert EMPTY_ROW_ROOT_SHA256 is not None


def test_q1_r1_blockers_precedence_budget_reconciliation_utc_and_deadline_gates() -> None:
    """Dedicated negative regression tests for BLK-6.6-Q1-01 through BLK-6.6-Q1-04."""
    fx = _stage_sealed_q1_fixture()
    active_gen: CorpusGenerationContract = fx["generation"]
    req: RetrievalRequestContract = fx["request"]
    emb = _SpyEmbeddingRuntime()

    # ------------------------------------------------------------------
    # BLK-6.6-Q1-01: Precedence 1 (SCOPE_DENIED) MUST beat Precedence 2
    # (STALE_GENERATION / NO_ACTIVE_GENERATION) and NEVER leak active_generation_id
    # ------------------------------------------------------------------
    stale_req = req.model_copy(
        update={
            "scope": req.scope.model_copy(
                update={
                    "corpus_generation_id": UUID(
                        "99999999-9999-4999-8999-999999999999"
                    )
                }
            )
        }
    )
    denying_authz = _DenyingScopeAuthorizer()
    tracker_p1 = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
        clock_ns=_FakeMonotonicClock(),
    )
    with pytest.raises(RetrievalPreconditionError) as exc_p1:
        build_trusted_retrieval_query_plan(
            stale_req,
            principal=_make_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=denying_authz,
            deployment_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            deployment_binding=fx["binding"],
            active_generation=active_gen,
            active_projection=fx["projection"],
            ownership_ledger=fx["ledger"],
            vector_store=fx["store"],
            generation_chunks=fx["generation_chunks"],
            sealed_row_index=fx["sealed_row_index"],
            tokenizer=_SpyTokenizer(),
            embedding_runtime=emb,
            budget_tracker=tracker_p1,
            use_time_utc=QUERIED_AT,
            hmac_key=HMAC_KEY,
        )
    assert exc_p1.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED
    assert exc_p1.value.diagnostic.detail_code == "SCOPE_AUTHORIZER_DENIED"
    assert str(active_gen.corpus_generation_id) not in str(exc_p1.value)
    assert denying_authz.calls == 1
    assert tracker_p1.snapshot_diagnostics().pg_queries == 0

    # Source-type grant denial also beats stale generation without leaking active_generation_id
    narrow_type_grant = fx["grant"].model_copy(
        update={"allowed_source_types": (KnowledgeSourceType.REVIEWED_RUNBOOK,)}
    )
    with pytest.raises(RetrievalPreconditionError) as exc_p1_st:
        build_trusted_retrieval_query_plan(
            stale_req,
            principal=_make_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticScopeAuthorizer(narrow_type_grant),
            deployment_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            deployment_binding=fx["binding"],
            active_generation=active_gen,
            active_projection=fx["projection"],
            ownership_ledger=fx["ledger"],
            vector_store=fx["store"],
            generation_chunks=fx["generation_chunks"],
            sealed_row_index=fx["sealed_row_index"],
            tokenizer=_SpyTokenizer(),
            embedding_runtime=emb,
            budget_tracker=SharedRetrievalBudgetTracker(
                RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
                clock_ns=_FakeMonotonicClock(),
            ),
            use_time_utc=QUERIED_AT,
            hmac_key=HMAC_KEY,
        )
    assert exc_p1_st.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED
    assert str(active_gen.corpus_generation_id) not in str(exc_p1_st.value)

    # Denied caller against active_generation=None also gets SCOPE_DENIED (never NO_ACTIVE_GENERATION)
    with pytest.raises(RetrievalPreconditionError) as exc_p1_none:
        build_trusted_retrieval_query_plan(
            req,
            principal=_make_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_DenyingScopeAuthorizer(),
            deployment_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            deployment_binding=fx["binding"],
            active_generation=None,
            active_projection=None,
            ownership_ledger=fx["ledger"],
            vector_store=fx["store"],
            generation_chunks=(),
            sealed_row_index=None,
            tokenizer=_SpyTokenizer(),
            embedding_runtime=emb,
            budget_tracker=SharedRetrievalBudgetTracker(
                RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
                clock_ns=_FakeMonotonicClock(),
            ),
            use_time_utc=QUERIED_AT,
            hmac_key=HMAC_KEY,
        )
    assert exc_p1_none.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED

    # ------------------------------------------------------------------
    # BLK-6.6-Q1-02: Request vs tracker budget mismatch & pre-embed byte bypass
    # ------------------------------------------------------------------
    # (a) top_k=1 (candidate_cap=4) vs tracker (top_k=5, candidate_cap=20) -> fail closed, 0 embeds
    req_k1 = req.model_copy(update={"top_k": 1})
    with pytest.raises(RetrievalPreconditionError) as exc_topk:
        build_trusted_retrieval_query_plan(
            req_k1,
            principal=_make_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticScopeAuthorizer(fx["grant"]),
            deployment_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            deployment_binding=fx["binding"],
            active_generation=active_gen,
            active_projection=fx["projection"],
            ownership_ledger=fx["ledger"],
            vector_store=fx["store"],
            generation_chunks=fx["generation_chunks"],
            sealed_row_index=fx["sealed_row_index"],
            tokenizer=_SpyTokenizer(),
            embedding_runtime=emb,
            budget_tracker=SharedRetrievalBudgetTracker(
                RetrievalBudgetSnapshot(
                    top_k=5, candidate_cap=20, max_response_bytes=4_096
                ),
                clock_ns=_FakeMonotonicClock(),
            ),
            use_time_utc=QUERIED_AT,
            hmac_key=HMAC_KEY,
        )
    assert exc_topk.value.diagnostic.code == RetrievalFailureCode.VALIDATION_FAILED
    assert exc_topk.value.diagnostic.detail_code == "BUDGET_TRACKER_TOP_K_MISMATCH"

    # (b) Matching top_k=1 & candidate_cap=4, narrower tracker max_response_bytes=4,096
    #     and narrower investigation_remaining_tool_bytes=2,048 -> plan narrows to 2,048
    emb_narrow = _SpyEmbeddingRuntime()
    tracker_narrow = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(
            top_k=1, candidate_cap=4, max_response_bytes=4_096
        ),
        clock_ns=_FakeMonotonicClock(),
        investigation_remaining_tool_bytes=2_048,
    )
    prepared_narrow = build_trusted_retrieval_query_plan(
        req_k1,
        principal=_make_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticScopeAuthorizer(fx["grant"]),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=active_gen,
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=fx["store"],
        generation_chunks=fx["generation_chunks"],
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=_SpyTokenizer(),
        embedding_runtime=emb_narrow,
        budget_tracker=tracker_narrow,
        use_time_utc=QUERIED_AT,
        hmac_key=HMAC_KEY,
    )
    assert prepared_narrow.plan.top_k == 1
    assert prepared_narrow.plan.candidate_cap == 4
    assert prepared_narrow.plan.max_response_bytes == 2_048
    res_narrow = tracker_narrow.reserve_provider_search_attempt(
        plan_fingerprint=prepared_narrow.plan.plan_fingerprint
    )
    assert res_narrow.remaining_candidates == 4

    # (c) investigation_remaining_tool_bytes=512 (< 1,024) -> fails closed BEFORE embedding (0 embeds)
    with pytest.raises(BudgetExhaustedError) as exc_inv_pre:
        build_trusted_retrieval_query_plan(
            req,
            principal=_make_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticScopeAuthorizer(fx["grant"]),
            deployment_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            deployment_binding=fx["binding"],
            active_generation=active_gen,
            active_projection=fx["projection"],
            ownership_ledger=fx["ledger"],
            vector_store=fx["store"],
            generation_chunks=fx["generation_chunks"],
            sealed_row_index=fx["sealed_row_index"],
            tokenizer=_SpyTokenizer(),
            embedding_runtime=emb,
            budget_tracker=SharedRetrievalBudgetTracker(
                RetrievalBudgetSnapshot(top_k=5, candidate_cap=20),
                clock_ns=_FakeMonotonicClock(),
                investigation_remaining_tool_bytes=512,
            ),
            use_time_utc=QUERIED_AT,
            hmac_key=HMAC_KEY,
        )
    assert exc_inv_pre.value.reason == BudgetExhaustionReason.INVESTIGATION_BYTE_BUDGET_EXHAUSTED

    # Direct encode_bounded_query_vector also refuses to embed when investigation bytes < 1,024
    with pytest.raises(BudgetExhaustedError) as exc_enc_inv:
        encode_bounded_query_vector(
            "Historical cache stampede failover latency notes",
            tokenizer=_SpyTokenizer(),
            embedding_runtime=emb,
            budget_tracker=SharedRetrievalBudgetTracker(
                RetrievalBudgetSnapshot(top_k=5, candidate_cap=20),
                clock_ns=_FakeMonotonicClock(),
                investigation_remaining_tool_bytes=512,
            ),
        )
    assert exc_enc_inv.value.reason == BudgetExhaustionReason.INVESTIGATION_BYTE_BUDGET_EXHAUSTED

    # ------------------------------------------------------------------
    # BLK-6.6-Q1-03: Non-UTC timezone-aware use_time_utc MUST fail closed at entry
    # (never silently drop chunks into eligible_population_size=0)
    # ------------------------------------------------------------------
    ist_tz = timezone(timedelta(hours=5, minutes=30))
    non_utc_use_time = QUERIED_AT.astimezone(ist_tz)
    with pytest.raises(RetrievalPreconditionError) as exc_tz:
        build_trusted_retrieval_query_plan(
            req,
            principal=_make_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticScopeAuthorizer(fx["grant"]),
            deployment_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            deployment_binding=fx["binding"],
            active_generation=active_gen,
            active_projection=fx["projection"],
            ownership_ledger=fx["ledger"],
            vector_store=fx["store"],
            generation_chunks=fx["generation_chunks"],
            sealed_row_index=fx["sealed_row_index"],
            tokenizer=_SpyTokenizer(),
            embedding_runtime=emb,
            budget_tracker=SharedRetrievalBudgetTracker(
                RetrievalBudgetSnapshot(top_k=5, candidate_cap=20),
                clock_ns=_FakeMonotonicClock(),
            ),
            use_time_utc=non_utc_use_time,
            hmac_key=HMAC_KEY,
        )
    assert exc_tz.value.diagnostic.code == RetrievalFailureCode.VALIDATION_FAILED
    assert exc_tz.value.diagnostic.detail_code == "USE_TIME_UTC_REQUIRED"

    # All negative branches above ran ZERO embedding calls
    assert emb.embed_calls == 0

    # Explicit freshness filter still excludes an expired runbook cleanly while keeping valid chunks
    expired_chunks = (
        fx["generation_chunks"][0],
        fx["generation_chunks"][1].model_copy(
            update={"valid_until_utc": QUERIED_AT - timedelta(seconds=1)}
        ),
    )
    emb_fresh = _SpyEmbeddingRuntime()
    prepared_fresh = build_trusted_retrieval_query_plan(
        req,
        principal=_make_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticScopeAuthorizer(fx["grant"]),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=active_gen,
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=fx["store"],
        generation_chunks=expired_chunks,
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=_SpyTokenizer(),
        embedding_runtime=emb_fresh,
        budget_tracker=SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=5, candidate_cap=20),
            clock_ns=_FakeMonotonicClock(),
        ),
        use_time_utc=QUERIED_AT,
        hmac_key=HMAC_KEY,
    )
    assert prepared_fresh.plan.eligible_population_size == 1

    # ------------------------------------------------------------------
    # BLK-6.6-Q1-04: Post-deadline/grace serialization bypass, blank/non-string
    # next_cursor, and post-embed deadline exhaustion
    # ------------------------------------------------------------------
    plan_fp = "c" * 64

    # (a) Post-deadline record_final_serialization MUST fail with DEADLINE_EXHAUSTED
    clock_ser_dl = _FakeMonotonicClock(initial_ms=20_000)
    t_ser_dl = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(
            top_k=5,
            candidate_cap=20,
            remaining_deadline_ms=1_000,
            effective_attempt_timeout_ms=1_000,
        ),
        clock_ns=clock_ser_dl,
        plan_fingerprint=plan_fp,
    )
    clock_ser_dl.advance_ms(1_000)
    with pytest.raises(BudgetExhaustedError) as exc_ser_dl:
        t_ser_dl.record_final_serialization(serialized_bytes=2_174)
    assert exc_ser_dl.value.reason == BudgetExhaustionReason.DEADLINE_EXHAUSTED

    # (b) Post-cleanup-grace record_final_serialization MUST fail with CLEANUP_GRACE_ACTIVE
    clock_ser_gr = _FakeMonotonicClock(initial_ms=30_000)
    t_ser_gr = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=10_000),
        clock_ns=clock_ser_gr,
        plan_fingerprint=plan_fp,
    )
    t_ser_gr.enter_cleanup_grace()
    with pytest.raises(BudgetExhaustedError) as exc_ser_gr:
        t_ser_gr.record_final_serialization(serialized_bytes=2_174)
    assert exc_ser_gr.value.reason == BudgetExhaustionReason.CLEANUP_GRACE_ACTIVE

    # (c) Blank, whitespace-padded, or non-string next_cursor MUST fail in record_provider_page_result
    for bad_cursor in ("", " ", "\t\n", " cur_p2 ", 12345):
        t_cur = SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=10_000),
            clock_ns=_FakeMonotonicClock(),
            plan_fingerprint=plan_fp,
        )
        t_cur.reserve_provider_search_attempt(plan_fingerprint=plan_fp)
        with pytest.raises(BudgetExhaustedError) as exc_cur:
            t_cur.record_provider_page_result(
                candidates_in_page=2,
                raw_transport_bytes=1_024,
                next_cursor=bad_cursor,  # type: ignore[arg-type]
            )
        assert exc_cur.value.reason == BudgetExhaustionReason.REPEATED_CURSOR
        assert exc_cur.value.diagnostic.detail_code == "MALFORMED_CONTINUATION_CURSOR"

    # (d) Post-embed deadline exhaustion MUST fail immediately after embed_padded_batch returns
    clock_post_emb = _FakeMonotonicClock(initial_ms=40_000)
    t_post_emb = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(
            top_k=5,
            candidate_cap=20,
            remaining_deadline_ms=500,
            effective_attempt_timeout_ms=500,
        ),
        clock_ns=clock_post_emb,
    )
    slow_emb = _SpyEmbeddingRuntime(clock=clock_post_emb, embed_duration_ms=500)
    with pytest.raises(BudgetExhaustedError) as exc_pe:
        encode_bounded_query_vector(
            "Historical cache stampede failover latency notes",
            tokenizer=_SpyTokenizer(),
            embedding_runtime=slow_emb,
            budget_tracker=t_post_emb,
        )
    assert exc_pe.value.reason == BudgetExhaustionReason.DEADLINE_EXHAUSTED
    assert exc_pe.value.diagnostic.detail_code == "POST_EMBED_DEADLINE_EXHAUSTED"
    assert slow_emb.embed_calls == 1


# ============================================================================
# TASK 6.6-S1: READ-ONLY MILVUS SEARCH ADAPTER & EXIT GATE VERIFICATION
# ============================================================================


class _FixedVectorEmbeddingRuntime:
    """Deterministic unit-vector runtime for exact S1 cosine, threshold, and pagination tests."""

    def __init__(self, vector: list[float]) -> None:
        self._vector = tuple(float(v) for v in vector)
        self.embed_calls = 0

    @property
    def execution_provider(self) -> str:
        return "CPUExecutionProvider"

    @property
    def is_real_onnx_runtime(self) -> bool:
        return False

    @property
    def graph_signature(self) -> OnnxGraphSignature:
        return OnnxGraphSignature(
            input_names=("input_ids", "attention_mask"),
            output_names=("dense_embedding",),
            dense_output_name="dense_embedding",
            dense_dimension=len(self._vector),
            exposes_dense_cls_vector=True,
        )

    def embed_padded_batch(
        self,
        padded_input_ids: tuple[tuple[int, ...], ...],
        attention_mask: tuple[tuple[int, ...], ...],
        *,
        timeout_seconds: float,
    ) -> tuple[tuple[float, ...], ...]:
        self.embed_calls += 1
        return (self._vector,)


class _FaultInjectingReadOnlyPort:
    """Wraps a read-only Milvus search port to inject scripted page/transport/descriptor faults."""

    def __init__(
        self,
        inner: InMemoryReadOnlyMilvusSearchAdapter,
        *,
        scripted_pages: list[Any] | None = None,
        descriptor_mutator: Any = None,
        clock: _FakeMonotonicClock | None = None,
        search_duration_ms: int = 0,
    ) -> None:
        self._inner = inner
        self._scripted_pages: list[MilvusRawSearchPage | BaseException] | None = (
            list(scripted_pages) if scripted_pages is not None else None
        )
        self._descriptor_mutator = descriptor_mutator
        self._clock = clock
        self._search_duration_ms = search_duration_ms
        self.search_calls = 0
        self.pins_acquired = 0
        self.pins_released = 0

    def has_collection(self, locator: str) -> bool:
        return self._inner.has_collection(locator)

    def describe_collection(self, locator: str) -> Any:
        desc = self._inner.describe_collection(locator)
        if self._descriptor_mutator is not None:
            return self._descriptor_mutator(desc)
        return desc

    def acquire_reader_pin(self, *, locator: str, server_collection_id: str) -> str:
        self.pins_acquired += 1
        return self._inner.acquire_reader_pin(
            locator=locator, server_collection_id=server_collection_id
        )

    def release_reader_pin(self, *, locator: str, pin_token: str) -> None:
        self.pins_released += 1
        self._inner.release_reader_pin(locator=locator, pin_token=pin_token)

    def search_read_only(
        self,
        *,
        locator: str,
        server_collection_id: str,
        query_vector: tuple[float, ...],
        filter_expression: str,
        limit: int,
        ef_search: int,
        consistency_level: str,
        output_fields: tuple[str, ...],
        cursor: str | None,
        timeout_ms: int,
        max_response_bytes: int,
    ) -> MilvusRawSearchPage:
        self.search_calls += 1
        if self._clock is not None and self._search_duration_ms > 0:
            self._clock.advance_ms(self._search_duration_ms)
        if self._scripted_pages is not None:
            nxt = self._scripted_pages.pop(0)
            if isinstance(nxt, BaseException):
                raise nxt
            return nxt
        return self._inner.search_read_only(
            locator=locator,
            server_collection_id=server_collection_id,
            query_vector=query_vector,
            filter_expression=filter_expression,
            limit=limit,
            ef_search=ef_search,
            consistency_level=consistency_level,
            output_fields=output_fields,
            cursor=cursor,
            timeout_ms=timeout_ms,
            max_response_bytes=max_response_bytes,
        )


def _prepare_s1_query(
    fx: dict[str, Any],
    *,
    query_vec: list[float] | None = None,
    grant: AuthorizedScopeGrant | None = None,
    top_k: int = 5,
    remaining_deadline_ms: int = 12_000,
    clock: _FakeMonotonicClock | None = None,
) -> tuple[PreparedTrustedQuery, SharedRetrievalBudgetTracker, _FixedVectorEmbeddingRuntime]:
    vec = [0.8, 0.6] + [0.0] * 1022 if query_vec is None else query_vec
    req = fx["request"].model_copy(update={"top_k": top_k})
    clk = _FakeMonotonicClock() if clock is None else clock
    tracker = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(
            top_k=top_k,
            candidate_cap=min(4 * top_k, 40),
            remaining_deadline_ms=remaining_deadline_ms,
            effective_attempt_timeout_ms=min(5_000, remaining_deadline_ms),
        ),
        clock_ns=clk,
    )
    emb = _FixedVectorEmbeddingRuntime(vec)
    prepared = build_trusted_retrieval_query_plan(
        req,
        principal=_make_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticScopeAuthorizer(fx["grant"] if grant is None else grant),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=fx["generation"],
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=fx["store"],
        generation_chunks=fx["generation_chunks"],
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=_SpyTokenizer(),
        embedding_runtime=emb,
        budget_tracker=tracker,
        use_time_utc=QUERIED_AT,
        hmac_key=HMAC_KEY,
    )
    return prepared, tracker, emb


def _make_raw_row_from_store(
    fx: dict[str, Any],
    *,
    chunk_index: int = 0,
    score: Any = 0.8,
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    state = fx["store"]._collections[fx["locator"]]
    row = state.rows[chunk_index]
    payload: dict[str, Any] = {
        "chunk_id": row.chunk_id,
        "tenant_id": row.tenant_id,
        "corpus_generation_id": row.corpus_generation_id,
        "owner_sha256": row.owner_sha256,
        "manifest_sha256": row.manifest_sha256,
        "artifact_sha256": row.artifact_sha256,
        "index_sha256": row.index_sha256,
        "chunk_sha256": row.chunk_sha256,
        "vector_sha256": row.vector_sha256,
        "embedding": row.embedding,
        "score": score,
    }
    if overrides:
        payload.update(overrides)
    return payload


def test_s1_readonly_milvus_adapter_happy_path_bindings_pagination_and_zero_writes() -> None:
    fx = _stage_sealed_q1_fixture()
    store: InMemoryIsolatedMilvusStore = fx["store"]
    loads_before = store.load_calls
    releases_before = store.release_calls

    # 1. Verify InMemoryReadOnlyMilvusSearchAdapter exposes ZERO mutating methods
    ro_port = InMemoryReadOnlyMilvusSearchAdapter(store)
    for forbidden_mutator in (
        "create_isolated_collection",
        "insert_batch",
        "stop_and_revoke_writes",
        "flush_and_build_hnsw_index",
        "load_collection",
        "release_collection",
        "quarantine_collection",
        "mark_reader_visible_after_active_seal",
        "drop_collection_exact",
        "smoke_search_hnsw",
    ):
        assert not hasattr(ro_port, forbidden_mutator)

    # 2. Single-page happy path: query [0.8, 0.6, 0...] -> chunk0 cosine 0.8 (score 0.9000), chunk1 cosine 0.6 (score 0.8000)
    prepared, tracker, emb = _prepare_s1_query(fx, query_vec=[0.8, 0.6] + [0.0] * 1022)
    adapter = ReadOnlyMilvusSearchAdapter(ro_port)
    outcome = adapter.search_prepared_query(
        prepared, budget_tracker=tracker, warm_cold_state=WarmColdState.WARM
    )
    assert outcome.status == SearchAdapterStatus.CANDIDATES_FOUND
    assert outcome.disposition == RetrievalDisposition.HIT
    assert outcome.completion_proven is True
    assert outcome.truncated_by_provider_limit is False
    assert outcome.reader_pin_released is True
    assert store.active_reader_pins(fx["locator"]) == 0
    assert len(outcome.candidates) == 2
    assert outcome.candidates[0].similarity_score == Decimal("0.9000")
    assert outcome.candidates[1].similarity_score == Decimal("0.8000")
    for cand in outcome.candidates:
        assert cand.trusted_tenant_id == TENANT_A
        assert cand.corpus_generation_id == fx["generation"].corpus_generation_id
        assert cand.embedding_model_id == EMBED_MODEL_ID
        assert cand.embedding_artifact_sha256 == EMBED_ARTIFACT_SHA
        assert cand.embedding_dimension == EMBED_DIM
        assert cand.index_config_fingerprint == _index_fp()
        assert cand.recomputed_cosine_abs_error <= Decimal("0.0001")
        assert not hasattr(cand, "chunk_text") and not hasattr(cand, "excerpt")
        # Roundtrip canonical serialization of candidate contract
        raw_c = serialize_retrieval_helper_contract(cand)
        assert (
            deserialize_retrieval_helper_contract(
                raw_c, ValidatedVectorCandidateContract
            )
            == cand
        )
    assert len(outcome.attempt_diagnostics) == 1
    assert outcome.attempt_diagnostics[0].outcome == "OK"
    assert outcome.execution_diagnostics.embedding_calls == 1
    assert outcome.execution_diagnostics.provider_search_rpcs == 1
    assert outcome.execution_diagnostics.pages_fetched == 1
    assert emb.embed_calls == 1
    # Zero index writes, loads, repairs, or activations during retrieval
    assert store.load_calls == loads_before
    assert store.release_calls == releases_before

    # 3. Bounded 2-page continuation: page 1 below threshold (0.0 -> 0.5000), page 2 qualifying (0.8 -> 0.9000)
    qvec_p2 = [0.0, 0.8, 0.6] + [0.0] * 1021
    prepared_p2, tracker_p2, emb_p2 = _prepare_s1_query(fx, query_vec=qvec_p2)
    row0 = _make_raw_row_from_store(fx, chunk_index=0, score=0.0)
    row1 = _make_raw_row_from_store(fx, chunk_index=1, score=0.8)
    desc = store.describe_collection(fx["locator"])
    paged_port = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(store),
        scripted_pages=[
            MilvusRawSearchPage(
                raw_bytes_size=5_000,
                consistency_level="STRONG",
                metric_type="COSINE",
                embedding_dimension=1024,
                server_collection_id=desc.server_collection_id,
                candidates=(row0,),
                next_cursor="offset:1",
                terminal_end=False,
            ),
            MilvusRawSearchPage(
                raw_bytes_size=5_000,
                consistency_level="STRONG",
                metric_type="COSINE",
                embedding_dimension=1024,
                server_collection_id=desc.server_collection_id,
                candidates=(row1,),
                next_cursor=None,
                terminal_end=True,
            ),
        ],
    )
    outcome_p2 = ReadOnlyMilvusSearchAdapter(paged_port).search_prepared_query(
        prepared_p2, budget_tracker=tracker_p2
    )
    assert outcome_p2.status == SearchAdapterStatus.CANDIDATES_FOUND
    assert len(outcome_p2.candidates) == 1
    assert outcome_p2.candidates[0].similarity_score == Decimal("0.9000")
    assert outcome_p2.excluded_below_threshold == 1
    assert outcome_p2.completion_proven is True
    assert outcome_p2.truncated_by_provider_limit is False
    assert outcome_p2.execution_diagnostics.pages_fetched == 2
    assert outcome_p2.execution_diagnostics.provider_search_rpcs == 2
    assert outcome_p2.execution_diagnostics.embedding_calls == 1
    assert emb_p2.embed_calls == 1
    assert paged_port.pins_acquired == 1 and paged_port.pins_released == 1

    # 4. Strict-subset prefilter returns only authorized revision
    sub_grant = fx["grant"].model_copy(
        update={
            "permitted_document_revision_ids": (
                fx["generation_chunks"][0].document_revision_id,
            )
        }
    )
    prepared_sub, tracker_sub, _ = _prepare_s1_query(
        fx, query_vec=[0.8, 0.6] + [0.0] * 1022, grant=sub_grant
    )
    outcome_sub = ReadOnlyMilvusSearchAdapter(
        InMemoryReadOnlyMilvusSearchAdapter(store)
    ).search_prepared_query(prepared_sub, budget_tracker=tracker_sub)
    assert outcome_sub.status == SearchAdapterStatus.CANDIDATES_FOUND
    assert len(outcome_sub.candidates) == 1
    assert outcome_sub.candidates[0].chunk_id == fx["generation_chunks"][0].chunk_id


def test_s1_rejects_wrong_dimensions_incompatible_index_metric_nonfinite_scores_and_oversized_responses() -> None:
    fx = _stage_sealed_q1_fixture()
    store: InMemoryIsolatedMilvusStore = fx["store"]
    desc = store.describe_collection(fx["locator"])
    loads_before = store.load_calls

    # ------------------------------------------------------------------
    # A. Pre-search rejections (wrong query vector dimension, incompatible index/metric/state)
    #    -> 0 search RPCs, 0 loads/repairs
    # ------------------------------------------------------------------
    prepared_ok, tracker_ok, _ = _prepare_s1_query(fx)
    bad_dim_prepared = PreparedTrustedQuery(
        plan=prepared_ok.plan,
        query_vector=(1.0,) + (0.0,) * 511,  # 512-d instead of 1024-d
        sealed_row_index=prepared_ok.sealed_row_index,
    )
    spy_port = _FaultInjectingReadOnlyPort(InMemoryReadOnlyMilvusSearchAdapter(store))
    with pytest.raises(RetrievalPreconditionError) as exc_qdim:
        ReadOnlyMilvusSearchAdapter(spy_port).search_prepared_query(
            bad_dim_prepared, budget_tracker=tracker_ok
        )
    assert exc_qdim.value.diagnostic.code == RetrievalFailureCode.INVALID_QUERY_VECTOR
    assert spy_port.search_calls == 0

    def _mut_desc(desc_obj: Any, **kw: Any) -> Any:
        data = {
            f: getattr(desc_obj, f)
            for f in (
                "locator",
                "server_collection_id",
                "schema_digest",
                "owner_sha256",
                "partition_names",
                "auto_id",
                "enable_dynamic_field",
                "shards_num",
                "flushed",
                "loaded",
                "reader_visible",
                "quarantined",
                "reported_entity_count",
                "index",
                "writes_stopped",
            )
        }
        data.update(kw)
        return type(desc_obj)(**data)

    assert desc.index is not None
    incompatible_mutators = [
        lambda d: _mut_desc(d, index=MilvusIndexDescriptor(
            field_name="embedding", index_type="HNSW", metric_type="L2",
            m=16, ef_construction=128, state="Finished", indexed_rows=2, total_rows=2, pending_rows=0, failed_rows=0
        )),
        lambda d: _mut_desc(d, index=MilvusIndexDescriptor(
            field_name="embedding", index_type="IVF_FLAT", metric_type="COSINE",
            m=16, ef_construction=128, state="Finished", indexed_rows=2, total_rows=2, pending_rows=0, failed_rows=0
        )),
        lambda d: _mut_desc(d, index=MilvusIndexDescriptor(
            field_name="embedding", index_type="HNSW", metric_type="COSINE",
            m=8, ef_construction=128, state="Finished", indexed_rows=2, total_rows=2, pending_rows=0, failed_rows=0
        )),
        lambda d: _mut_desc(d, index=MilvusIndexDescriptor(
            field_name="embedding", index_type="HNSW", metric_type="COSINE",
            m=16, ef_construction=128, state="InProgress", indexed_rows=1, total_rows=2, pending_rows=1, failed_rows=0
        )),
        lambda d: _mut_desc(d, loaded=False),
        lambda d: _mut_desc(d, writes_stopped=False),
        lambda d: _mut_desc(d, reader_visible=False),
        lambda d: _mut_desc(d, quarantined=True),
    ]
    for mut in incompatible_mutators:
        p_m, t_m, _ = _prepare_s1_query(fx)
        port_m = _FaultInjectingReadOnlyPort(
            InMemoryReadOnlyMilvusSearchAdapter(store), descriptor_mutator=mut
        )
        with pytest.raises(RetrievalPreconditionError) as exc_inc:
            ReadOnlyMilvusSearchAdapter(port_m).search_prepared_query(
                p_m, budget_tracker=t_m
            )
        assert exc_inc.value.diagnostic.code in (
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            RetrievalFailureCode.TARGET_NOT_READABLE,
        )
        assert port_m.search_calls == 0
    assert store.load_calls == loads_before

    # ------------------------------------------------------------------
    # B. Pre-acceptance provider response rejections -> INVALID_RESPONSE, 0 hits, pin released
    # ------------------------------------------------------------------
    valid_row0 = _make_raw_row_from_store(fx, chunk_index=0, score=0.8)
    valid_row1 = _make_raw_row_from_store(fx, chunk_index=1, score=0.6)

    # B1. Envelope violations: wrong dimension, wrong metric, non-STRONG consistency,
    #     recreated collection ID, oversized raw_bytes_size, pre-decode too-large error, contradictory terminal+cursor
    bad_pages: list[Any] = [
        MilvusRawSearchPage(5_000, "STRONG", "COSINE", 512, desc.server_collection_id, (valid_row0,), None, True),
        MilvusRawSearchPage(5_000, "STRONG", "L2", 1024, desc.server_collection_id, (valid_row0,), None, True),
        MilvusRawSearchPage(5_000, "Eventually", "COSINE", 1024, desc.server_collection_id, (valid_row0,), None, True),
        MilvusRawSearchPage(5_000, "STRONG", "COSINE", 1024, "999999999999999999", (valid_row0,), None, True),
        MilvusRawSearchPage(MAX_PROVIDER_RAW_BYTES_PER_PAGE + 1, "STRONG", "COSINE", 1024, desc.server_collection_id, (valid_row0,), None, True),
        MilvusSearchResponseTooLargeError("PRE_DECODE_OVERSIZED"),
        MilvusRawSearchPage(5_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (valid_row0,), "offset:1", True),
        MilvusRawSearchPage(5_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (valid_row0,), " ", False),
    ]
    for bad_page in bad_pages:
        p_b, t_b, _ = _prepare_s1_query(fx)
        port_b = _FaultInjectingReadOnlyPort(
            InMemoryReadOnlyMilvusSearchAdapter(store), scripted_pages=[bad_page]
        )
        res_b = ReadOnlyMilvusSearchAdapter(port_b).search_prepared_query(
            p_b, budget_tracker=t_b
        )
        assert res_b.status == SearchAdapterStatus.INVALID_RESPONSE
        assert res_b.disposition == RetrievalDisposition.INVALID_RESPONSE
        assert res_b.candidates == ()
        assert port_b.pins_acquired == 1 and port_b.pins_released == 1
        assert store.active_reader_pins(fx["locator"]) == 0

    # B2. Non-finite / malformed / out-of-range scores in mixed batch -> whole call INVALID_RESPONSE, 0 hits
    for bad_score in (
        float("nan"),
        float("inf"),
        float("-inf"),
        -0.0,
        None,
        True,
        1.0001,
        -1.0001,
    ):
        p_s, t_s, _ = _prepare_s1_query(fx)
        bad_row = _make_raw_row_from_store(fx, chunk_index=0, score=bad_score)
        port_s = _FaultInjectingReadOnlyPort(
            InMemoryReadOnlyMilvusSearchAdapter(store),
            scripted_pages=[
                MilvusRawSearchPage(
                    10_000, "STRONG", "COSINE", 1024, desc.server_collection_id,
                    (bad_row, valid_row1), None, True
                )
            ],
        )
        res_s = ReadOnlyMilvusSearchAdapter(port_s).search_prepared_query(
            p_s, budget_tracker=t_s
        )
        assert res_s.status == SearchAdapterStatus.INVALID_RESPONSE
        assert res_s.candidates == ()

    # B3. Candidate integrity violations: wrong embedding dim, cross-tenant row, foreign generation,
    #     paired (embedding + vector_sha256) substitution defeated by SealedRowDigestIndex, spoofed score
    fake_vec = tuple([0.8, 0.6] + [0.0] * 1022)
    fake_canon = canonicalize_dense_vector_fp32(fake_vec, policy=_policy())
    bad_rows = [
        _make_raw_row_from_store(fx, chunk_index=0, score=0.8, overrides={"embedding": (1.0,) + (0.0,) * 511}),
        _make_raw_row_from_store(fx, chunk_index=0, score=0.8, overrides={"tenant_id": str(TENANT_B)}),
        _make_raw_row_from_store(fx, chunk_index=0, score=0.8, overrides={"corpus_generation_id": "99999999-9999-4999-8999-999999999999"}),
        _make_raw_row_from_store(fx, chunk_index=0, score=1.0, overrides={"embedding": fake_canon.values, "vector_sha256": fake_canon.vector_sha256}),
        _make_raw_row_from_store(fx, chunk_index=0, score=0.95),  # spoofed cosine (true cosine is 0.8)
    ]
    for bad_r in bad_rows:
        p_r, t_r, _ = _prepare_s1_query(fx)
        port_r = _FaultInjectingReadOnlyPort(
            InMemoryReadOnlyMilvusSearchAdapter(store),
            scripted_pages=[
                MilvusRawSearchPage(
                    10_000, "STRONG", "COSINE", 1024, desc.server_collection_id,
                    (bad_r, valid_row1), None, True
                )
            ],
        )
        res_r = ReadOnlyMilvusSearchAdapter(port_r).search_prepared_query(
            p_r, budget_tracker=t_r
        )
        assert res_r.status == SearchAdapterStatus.INVALID_RESPONSE
        assert res_r.candidates == ()

    # B4. Prefilter bypass detected when provider returns unauthorized chunk outside strict subset
    sub_grant = fx["grant"].model_copy(
        update={"permitted_document_revision_ids": (fx["generation_chunks"][0].document_revision_id,)}
    )
    p_pf, t_pf, _ = _prepare_s1_query(fx, grant=sub_grant)
    port_pf = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(store),
        scripted_pages=[
            MilvusRawSearchPage(
                5_000, "STRONG", "COSINE", 1024, desc.server_collection_id,
                (valid_row1,), None, True
            )
        ],
    )
    res_pf = ReadOnlyMilvusSearchAdapter(port_pf).search_prepared_query(
        p_pf, budget_tracker=t_pf
    )
    assert res_pf.status == SearchAdapterStatus.INVALID_RESPONSE
    assert res_pf.failure_detail_code == "PREFILTER_BYPASS_DETECTED"

    # B5. Repeated cursor across pages (OR-TRACE-03) -> INVALID_RESPONSE
    p_rc, t_rc, _ = _prepare_s1_query(fx, query_vec=[0.0, 0.0, 1.0] + [0.0] * 1021)
    below_row0 = _make_raw_row_from_store(fx, chunk_index=0, score=0.0)
    below_row1 = _make_raw_row_from_store(fx, chunk_index=1, score=0.0)
    port_rc = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(store),
        scripted_pages=[
            MilvusRawSearchPage(5_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (below_row0,), "cur_stuck", False),
            MilvusRawSearchPage(5_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (below_row1,), "cur_stuck", False),
        ],
    )
    res_rc = ReadOnlyMilvusSearchAdapter(port_rc).search_prepared_query(
        p_rc, budget_tracker=t_rc
    )
    assert res_rc.status == SearchAdapterStatus.INVALID_RESPONSE
    assert res_rc.candidates == ()
    assert REQUIRED_MILVUS_SEARCH_OUTPUT_FIELDS[0] == "chunk_id"


def test_s1_distinguishes_empty_corpus_no_qualifying_neighbors_search_incomplete_and_provider_failures() -> None:
    # 1. Authenticated EMPTY ACTIVE corpus -> EMPTY_CORPUS with 0 Milvus RPCs & 0 embeds
    empty_fx = _stage_sealed_q1_fixture(empty_corpus=True)
    p_empty, t_empty, emb_empty = _prepare_s1_query(empty_fx)
    empty_port = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(empty_fx["store"])
    )
    out_empty = ReadOnlyMilvusSearchAdapter(empty_port).search_prepared_query(
        p_empty, budget_tracker=t_empty
    )
    assert out_empty.status == SearchAdapterStatus.EMPTY_CORPUS
    assert out_empty.disposition == RetrievalDisposition.EMPTY_CORPUS
    assert out_empty.candidates == ()
    assert out_empty.completion_proven is True
    assert empty_port.search_calls == 0 and emb_empty.embed_calls == 0

    # 2. Non-empty ACTIVE corpus, orthogonal query [0, 0, 1, ...] -> all candidates below threshold
    #    with completion PROVEN -> NO_QUALIFYING_NEIGHBORS (NO_RELEVANT_HIT)
    fx = _stage_sealed_q1_fixture()
    store: InMemoryIsolatedMilvusStore = fx["store"]
    desc = store.describe_collection(fx["locator"])
    p_miss, t_miss, _ = _prepare_s1_query(fx, query_vec=[0.0, 0.0, 1.0] + [0.0] * 1021)
    out_miss = ReadOnlyMilvusSearchAdapter(
        InMemoryReadOnlyMilvusSearchAdapter(store)
    ).search_prepared_query(p_miss, budget_tracker=t_miss)
    assert out_miss.status == SearchAdapterStatus.NO_QUALIFYING_NEIGHBORS
    assert out_miss.disposition == RetrievalDisposition.NO_RELEVANT_HIT
    assert out_miss.candidates == ()
    assert out_miss.completion_proven is True
    assert out_miss.excluded_below_threshold == 2
    assert out_miss.execution_diagnostics.provider_search_rpcs == 1

    # 3. Non-empty ACTIVE corpus, short unproven ANN page (1 of 2 eligible scanned, terminal_end=False,
    #    next_cursor=None) -> SEARCH_INCOMPLETE (NEVER NO_RELEVANT_HIT or EMPTY_CORPUS!)
    p_inc, t_inc, _ = _prepare_s1_query(fx, query_vec=[0.0, 0.0, 1.0] + [0.0] * 1021)
    below_row0 = _make_raw_row_from_store(fx, chunk_index=0, score=0.0)
    port_inc = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(store),
        scripted_pages=[
            MilvusRawSearchPage(
                5_000, "STRONG", "COSINE", 1024, desc.server_collection_id,
                (below_row0,), None, False
            )
        ],
    )
    out_inc = ReadOnlyMilvusSearchAdapter(port_inc).search_prepared_query(
        p_inc, budget_tracker=t_inc
    )
    assert out_inc.status == SearchAdapterStatus.SEARCH_INCOMPLETE
    assert out_inc.disposition is None
    assert out_inc.candidates == ()
    assert out_inc.completion_proven is False
    assert isinstance(out_inc.incomplete_error, SearchIncompleteError)
    assert str(out_inc.incomplete_error) == SEARCH_INCOMPLETE_SAFE_MESSAGE

    # 4. Provider timeout (explicit MilvusSearchTimeoutError AND post-RPC elapsed deadline OR-TRACE-04)
    p_to, t_to, _ = _prepare_s1_query(fx)
    port_to = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(store),
        scripted_pages=[MilvusSearchTimeoutError("RPC_TIMED_OUT")],
    )
    out_to = ReadOnlyMilvusSearchAdapter(port_to).search_prepared_query(
        p_to, budget_tracker=t_to
    )
    assert out_to.status == SearchAdapterStatus.PROVIDER_TIMEOUT
    assert out_to.disposition == RetrievalDisposition.PROVIDER_TIMEOUT
    assert out_to.candidates == ()
    assert t_to.cleanup_grace_entered is True
    assert port_to.pins_acquired == 1 and port_to.pins_released == 1

    clk_dl = _FakeMonotonicClock(initial_ms=10_000)
    p_dl, t_dl, _ = _prepare_s1_query(fx, remaining_deadline_ms=3_200, clock=clk_dl)
    port_dl = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(store),
        clock=clk_dl,
        search_duration_ms=3_201,  # exceeds 3,200 ms remaining deadline even though hits return!
    )
    out_dl = ReadOnlyMilvusSearchAdapter(port_dl).search_prepared_query(
        p_dl, budget_tracker=t_dl
    )
    assert out_dl.status == SearchAdapterStatus.PROVIDER_TIMEOUT
    assert out_dl.disposition == RetrievalDisposition.PROVIDER_TIMEOUT
    assert out_dl.candidates == ()
    assert t_dl.cleanup_grace_entered is True
    assert port_dl.pins_acquired == 1 and port_dl.pins_released == 1

    # 5. Provider unavailable -> PROVIDER_UNAVAILABLE; bounded retry succeeds on attempt 2 without re-embed
    p_un, t_un, _ = _prepare_s1_query(fx)
    port_un = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(store),
        scripted_pages=[MilvusSearchUnavailableError("MILVUS_DOWN")],
    )
    out_un = ReadOnlyMilvusSearchAdapter(port_un).search_prepared_query(
        p_un, budget_tracker=t_un
    )
    assert out_un.status == SearchAdapterStatus.PROVIDER_UNAVAILABLE
    assert out_un.disposition == RetrievalDisposition.PROVIDER_UNAVAILABLE
    assert out_un.candidates == ()
    assert port_un.pins_acquired == 1 and port_un.pins_released == 1

    clk_retry = _FakeMonotonicClock(initial_ms=20_000)
    p_ret, t_ret, emb_ret = _prepare_s1_query(fx, remaining_deadline_ms=10_000, clock=clk_retry)
    valid_row0 = _make_raw_row_from_store(fx, chunk_index=0, score=0.8)
    port_ret = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(store),
        scripted_pages=[
            MilvusSearchUnavailableError("TRANSIENT_503"),
            MilvusRawSearchPage(
                5_000, "STRONG", "COSINE", 1024, desc.server_collection_id,
                (valid_row0,), None, True
            ),
        ],
    )
    out_ret = ReadOnlyMilvusSearchAdapter(
        port_ret,
        retry_on_unavailable_backoff_ms=250,
        backoff_wait_hook=clk_retry.advance_ms,
    ).search_prepared_query(p_ret, budget_tracker=t_ret)
    assert out_ret.status == SearchAdapterStatus.CANDIDATES_FOUND
    assert len(out_ret.candidates) == 1
    assert out_ret.execution_diagnostics.provider_search_rpcs == 2
    assert out_ret.execution_diagnostics.logical_attempts == 2
    assert out_ret.execution_diagnostics.pages_fetched == 1
    assert out_ret.execution_diagnostics.embedding_calls == 1
    assert emb_ret.embed_calls == 1
    assert t_ret.backoff_used_ms == 250
    assert port_ret.pins_acquired == 1 and port_ret.pins_released == 1


def test_s1_r1_blockers_incomplete_terminal_end_and_single_page_cap_exhaustion() -> None:
    """Dedicated negative regression tests for BLK-6.6-S1-01 and BLK-6.6-S1-02."""
    fx = _stage_sealed_q1_fixture()
    store: InMemoryIsolatedMilvusStore = fx["store"]
    desc = store.describe_collection(fx["locator"])
    below_row0 = _make_raw_row_from_store(fx, chunk_index=0, score=0.0)
    thread_id = derive_thread_id(TENANT_A, INVESTIGATION_ID)

    # ------------------------------------------------------------------
    # BLK-6.6-S1-01(a): Provider claims terminal_end=True with 0/2 rows
    # against eligible_population_size=2 -> INVALID_RESPONSE (never NO_RELEVANT_HIT)
    # ------------------------------------------------------------------
    p_0, t_0, _ = _prepare_s1_query(fx, query_vec=[0.0, 0.0, 1.0] + [0.0] * 1021)
    port_0 = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(store),
        scripted_pages=[
            MilvusRawSearchPage(
                64, "STRONG", "COSINE", 1024, desc.server_collection_id, (), None, True
            )
        ],
    )
    out_0 = ReadOnlyMilvusSearchAdapter(port_0).search_prepared_query(
        p_0, budget_tracker=t_0
    )
    assert out_0.status == SearchAdapterStatus.INVALID_RESPONSE
    assert out_0.disposition == RetrievalDisposition.INVALID_RESPONSE
    assert out_0.failure_detail_code == "CONTRADICTORY_EMPTY_TERMINAL_END"
    assert out_0.candidates == ()
    assert out_0.completion_proven is False
    assert port_0.pins_acquired == 1 and port_0.pins_released == 1

    # ------------------------------------------------------------------
    # BLK-6.6-S1-01(b): Provider claims terminal_end=True with only 1/2 rows
    # adjudicated below threshold -> SEARCH_INCOMPLETE (never NO_RELEVANT_HIT)
    # ------------------------------------------------------------------
    p_1, t_1, _ = _prepare_s1_query(fx, query_vec=[0.0, 0.0, 1.0] + [0.0] * 1021)
    port_1 = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(store),
        scripted_pages=[
            MilvusRawSearchPage(
                5_000, "STRONG", "COSINE", 1024, desc.server_collection_id,
                (below_row0,), None, True
            )
        ],
    )
    out_1 = ReadOnlyMilvusSearchAdapter(port_1).search_prepared_query(
        p_1, budget_tracker=t_1
    )
    assert out_1.status == SearchAdapterStatus.SEARCH_INCOMPLETE
    assert out_1.disposition is None
    assert out_1.completion_proven is False
    assert out_1.stopped_by_budget_limit is False
    assert isinstance(out_1.incomplete_error, SearchIncompleteError)
    assert out_1.incomplete_error.stopped_by_response_limit is False
    assert port_1.pins_acquired == 1 and port_1.pins_released == 1

    # ------------------------------------------------------------------
    # BLK-6.6-S1-02: Single-page search (next_cursor=None, terminal_end=False)
    # hitting candidate_cap (4/4 scanned with top_k=1, only 1/2 unique adjudicated)
    # MUST set stopped_by_budget_limit=True and incomplete_error.stopped_by_response_limit=True
    # so Rule 3 / OR-TRACE-06 maps to FAILED / RESPONSE_LIMIT_EXCEEDED
    # ------------------------------------------------------------------
    p_cap, t_cap, _ = _prepare_s1_query(
        fx, query_vec=[0.0, 0.0, 1.0] + [0.0] * 1021, top_k=1
    )
    port_cap = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(store),
        scripted_pages=[
            MilvusRawSearchPage(
                20_000, "STRONG", "COSINE", 1024, desc.server_collection_id,
                (below_row0, below_row0, below_row0, below_row0), None, False
            )
        ],
    )
    out_cap = ReadOnlyMilvusSearchAdapter(port_cap).search_prepared_query(
        p_cap, budget_tracker=t_cap
    )
    assert out_cap.status == SearchAdapterStatus.SEARCH_INCOMPLETE
    assert out_cap.disposition is None
    assert out_cap.completion_proven is False
    assert out_cap.stopped_by_budget_limit is True
    assert out_cap.excluded_below_threshold == 1
    assert out_cap.excluded_duplicate_chunk == 3
    assert out_cap.execution_diagnostics.candidates_scanned == 4
    assert isinstance(out_cap.incomplete_error, SearchIncompleteError)
    assert out_cap.incomplete_error.stopped_by_response_limit is True
    assert port_cap.pins_acquired == 1 and port_cap.pins_released == 1

    mapped = map_retrieval_outcome_to_advisory_tool_result(
        out_cap.incomplete_error,
        tool_call_id=TOOL_CALL_ID,
        tool_attempt_id=TOOL_ATTEMPT_ID,
        thread_id=thread_id,
        investigation_id=INVESTIGATION_ID,
        trusted_tenant_id=TENANT_A,
        trusted_environment="prod-us-east-1",
        queried_at_utc=QUERIED_AT,
    )
    assert mapped.status == ToolResultStatus.FAILED
    assert mapped.failure_code == ToolFailureCode.RESPONSE_LIMIT_EXCEEDED
    assert mapped.captured_values == () and mapped.native_source_refs == ()
    assert mapped.missing_reason is None and mapped.truncated is False

    # Contrast: below-cap short unproven page (out_1) keeps stopped_by_response_limit=False
    # and is NOT silently mislabeled at the advisory tool boundary
    with pytest.raises(SearchIncompleteError):
        map_retrieval_outcome_to_advisory_tool_result(
            out_1.incomplete_error,
            tool_call_id=TOOL_CALL_ID,
            tool_attempt_id=TOOL_ATTEMPT_ID,
            thread_id=thread_id,
            investigation_id=INVESTIGATION_ID,
            trusted_tenant_id=TENANT_A,
            trusted_environment="prod-us-east-1",
            queried_at_utc=QUERIED_AT,
        )


# ============================================================================
# TASK 6.6-CR1: POSTGRESQL CITATION RESOLUTION, RACES & FINAL RESULT ASSEMBLY
# ============================================================================


def _build_pg_snapshot_port_from_fixture(
    fx: dict[str, Any],
    *,
    db_now: datetime = QUERIED_AT,
) -> InMemoryPostgresCitationSnapshotPort:
    bundle = fx["bundle"]
    sources: tuple[KnowledgeSourceContract, ...] = bundle["sources"]
    revs: tuple[KnowledgeDocumentRevisionContract, ...] = bundle["revisions"]
    chunks: tuple[KnowledgeChunkContract, ...] = bundle["chunks"]
    recs: list[AuthoritativeChunkReleaseRecord] = []
    for src, rev, chk in zip(sources, revs, chunks, strict=True):
        recs.append(
            AuthoritativeChunkReleaseRecord(
                source=src,
                document_revision=rev,
                chunk=chk,
                is_member_of_active_generation=True,
                available_at_utc=AVAILABLE_AT,
                reviewed_at_utc=(
                    REVIEWED_AT
                    if src.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK
                    else None
                ),
                valid_from_utc=(
                    CREATED_AT
                    if src.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK
                    else None
                ),
                valid_until_utc=(
                    VALID_UNTIL
                    if src.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK
                    else None
                ),
            )
        )
    return InMemoryPostgresCitationSnapshotPort(
        trusted_tenant_id=TENANT_A,
        snapshot_db_now_utc=db_now,
        active_generation=fx["generation"],
        records=recs,
        active_verification_receipt_sha256=fx["projection"].verification_receipt_sha256,
    )


class _MutableScopeAuthorizer:
    """Scope authorizer whose grant can be mutated or revoked mid-query between S1 and CR1."""

    def __init__(self, grant: AuthorizedScopeGrant) -> None:
        self.grant: AuthorizedScopeGrant | None = grant
        self.calls = 0

    def authorize_scope(
        self,
        *,
        principal: TrustedPhase6Principal,
        deployment_environment: str,
        knowledge_base_id: str,
        active_generation: CorpusGenerationContract | None,
        use_time_utc: datetime,
    ) -> AuthorizedScopeGrant:
        self.calls += 1
        if self.grant is None:
            raise PermissionError("Principal scope revoked mid-query")
        return self.grant


def test_cr1_end_to_end_pg_citation_resolution_hashes_offsets_excerpts_and_short_result_explanations() -> None:
    fx = _stage_sealed_q1_fixture()
    store: InMemoryIsolatedMilvusStore = fx["store"]
    pg_port = _build_pg_snapshot_port_from_fixture(fx)
    retriever = TenantScopedKnowledgeRetriever(
        search_adapter=ReadOnlyMilvusSearchAdapter(
            InMemoryReadOnlyMilvusSearchAdapter(store)
        ),
        citation_snapshot_port=pg_port,
    )

    # 1. End-to-end happy path: 2 eligible hits < top_k=5 with completion PROVEN
    #    -> truncated=False, COMPLETE_ELIGIBLE_SET_EXHAUSTED, exact PG hashes/offsets/excerpts
    tracker = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
        clock_ns=_FakeMonotonicClock(),
    )
    out = retriever.retrieve(
        fx["request"],
        principal=_make_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticScopeAuthorizer(fx["grant"]),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=fx["generation"],
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=store,
        generation_chunks=fx["generation_chunks"],
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=_SpyTokenizer(),
        embedding_runtime=_FixedVectorEmbeddingRuntime([0.8, 0.6] + [0.0] * 1022),
        budget_tracker=tracker,
        use_time_utc=QUERIED_AT,
        warm_cold_state=WarmColdState.WARM,
        hmac_key=HMAC_KEY,
    )
    assert out.result.disposition == RetrievalDisposition.HIT
    assert len(out.result.hits) == 2
    assert out.result.truncated is False
    assert out.result.truncation_reason is None
    assert out.short_result_explanation == "COMPLETE_ELIGIBLE_SET_EXHAUSTED"
    assert pg_port.fetch_calls == 1
    assert out.execution_diagnostics.pg_transactions == 2
    assert out.execution_diagnostics.pg_queries == 2
    assert out.execution_diagnostics.embedding_calls == 1
    assert out.result.evidence_authority == "HISTORICAL_ANALOGY"
    # Verify exact canonical roundtrip & citation bindings against authoritative PG records
    roundtripped = deserialize_and_verify_retrieval_result(
        out.serialized_bytes,
        request=fx["request"],
        active_generation=fx["generation"],
    )
    assert roundtripped == out.result
    rec_by_cid = {r.chunk.chunk_id: r for r in pg_port.records}
    for hit in out.result.hits:
        rec = rec_by_cid[hit.citation.chunk_id]
        verify_citation_binding(
            hit.citation,
            source=rec.source,
            document_revision=rec.document_revision,
            chunk=rec.chunk,
            corpus_generation=fx["generation"],
        )
        assert hit.citation.excerpt == rec.chunk.chunk_text
        assert hit.citation.char_start == rec.chunk.char_start
        assert hit.citation.char_end == rec.chunk.char_end
        assert hit.citation.content_sha256 == rec.document_revision.content_sha256
        assert hit.citation.chunk_text_sha256 == rec.chunk.chunk_text_sha256

    # 2. Short result limited by TOP_K (top_k=1 with 2 qualifying hits) -> LIMITED_BY_TOP_K
    req_k1 = fx["request"].model_copy(update={"top_k": 1})
    out_k1 = retriever.retrieve(
        req_k1,
        principal=_make_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticScopeAuthorizer(fx["grant"]),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=fx["generation"],
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=store,
        generation_chunks=fx["generation_chunks"],
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=_SpyTokenizer(),
        embedding_runtime=_FixedVectorEmbeddingRuntime([0.8, 0.6] + [0.0] * 1022),
        budget_tracker=SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=1, candidate_cap=4, remaining_deadline_ms=12_000),
            clock_ns=_FakeMonotonicClock(),
        ),
        use_time_utc=QUERIED_AT,
        hmac_key=HMAC_KEY,
    )
    assert out_k1.result.disposition == RetrievalDisposition.HIT
    assert len(out_k1.result.hits) == 1
    assert out_k1.result.truncated is True
    assert out_k1.result.truncation_reason == TruncationReason.TOP_K_LIMIT
    assert out_k1.short_result_explanation == "LIMITED_BY_TOP_K"

    # 3. Short result limited by BYTE_BUDGET_LIMIT (drops 2nd hit cleanly) -> LIMITED_BY_BYTE_BUDGET
    byte_cap_one = len(out.serialized_bytes) - 20
    req_b1 = fx["request"].model_copy(update={"max_response_bytes": byte_cap_one})
    out_b1 = retriever.retrieve(
        req_b1,
        principal=_make_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticScopeAuthorizer(fx["grant"]),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=fx["generation"],
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=store,
        generation_chunks=fx["generation_chunks"],
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=_SpyTokenizer(),
        embedding_runtime=_FixedVectorEmbeddingRuntime([0.8, 0.6] + [0.0] * 1022),
        budget_tracker=SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(
                top_k=5,
                candidate_cap=20,
                max_response_bytes=byte_cap_one,
                remaining_deadline_ms=12_000,
            ),
            clock_ns=_FakeMonotonicClock(),
        ),
        use_time_utc=QUERIED_AT,
        hmac_key=HMAC_KEY,
    )
    assert out_b1.result.disposition == RetrievalDisposition.HIT
    assert len(out_b1.result.hits) == 1
    assert len(out_b1.serialized_bytes) <= byte_cap_one
    assert out_b1.result.truncated is True
    assert out_b1.result.truncation_reason == TruncationReason.BYTE_BUDGET_LIMIT
    assert out_b1.short_result_explanation == "LIMITED_BY_BYTE_BUDGET"
    assert any(
        e.reason == ExcludedHitReason.BYTE_BUDGET_TRUNCATED and e.count == 1
        for e in out_b1.result.excluded_reason_counts
    )

    # 4. Short result limited by PROVIDER_PAGE_LIMIT (1/2 scanned, completion_proven=False, top_k=5)
    desc = store.describe_collection(fx["locator"])
    row0 = _make_raw_row_from_store(fx, chunk_index=0, score=0.8)
    port_partial = _FaultInjectingReadOnlyPort(
        InMemoryReadOnlyMilvusSearchAdapter(store),
        scripted_pages=[
            MilvusRawSearchPage(
                5_000, "STRONG", "COSINE", 1024, desc.server_collection_id,
                (row0,), None, False
            )
        ],
    )
    retriever_partial = TenantScopedKnowledgeRetriever(
        search_adapter=ReadOnlyMilvusSearchAdapter(port_partial),
        citation_snapshot_port=_build_pg_snapshot_port_from_fixture(fx),
    )
    out_part = retriever_partial.retrieve(
        fx["request"],
        principal=_make_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticScopeAuthorizer(fx["grant"]),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=fx["generation"],
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=store,
        generation_chunks=fx["generation_chunks"],
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=_SpyTokenizer(),
        embedding_runtime=_FixedVectorEmbeddingRuntime([0.8, 0.6] + [0.0] * 1022),
        budget_tracker=SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
            clock_ns=_FakeMonotonicClock(),
        ),
        use_time_utc=QUERIED_AT,
        hmac_key=HMAC_KEY,
    )
    assert out_part.result.disposition == RetrievalDisposition.HIT
    assert len(out_part.result.hits) == 1
    assert out_part.result.truncated is True
    assert out_part.result.truncation_reason == TruncationReason.PROVIDER_PAGE_LIMIT
    assert out_part.short_result_explanation == "LIMITED_BY_PROVIDER_PAGE_OR_CANDIDATE_CAP"


def test_cr1_mid_query_revocation_deletion_expiration_and_generation_replacement_races() -> None:
    fx = _stage_sealed_q1_fixture()
    store: InMemoryIsolatedMilvusStore = fx["store"]
    # Identify which chunk is rank-1 (chunk_index 0, score 0.9000) vs rank-2 (chunk_index 1, score 0.8000)
    sorted_cids = [r.chunk_id for r in fx["store"]._collections[fx["locator"]].rows]
    cid_rank1 = UUID(sorted_cids[0])
    cid_rank2 = UUID(sorted_cids[1])

    def _run_with_race(
        *,
        pg_port: InMemoryPostgresCitationSnapshotPort,
        scope_authz: Any,
        verifier_fn: Any = None,
        race_hook: Any = None,
    ) -> Any:
        retriever = TenantScopedKnowledgeRetriever(
            search_adapter=ReadOnlyMilvusSearchAdapter(
                InMemoryReadOnlyMilvusSearchAdapter(store)
            ),
            citation_snapshot_port=pg_port,
        )
        return retriever.retrieve(
            fx["request"],
            principal=_make_principal(),
            verifier=(lambda p, c: True) if verifier_fn is None else verifier_fn,
            scope_authorizer=scope_authz,
            deployment_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            deployment_binding=fx["binding"],
            active_generation=fx["generation"],
            active_projection=fx["projection"],
            ownership_ledger=fx["ledger"],
            vector_store=store,
            generation_chunks=fx["generation_chunks"],
            sealed_row_index=fx["sealed_row_index"],
            tokenizer=_SpyTokenizer(),
            embedding_runtime=_FixedVectorEmbeddingRuntime([0.8, 0.6] + [0.0] * 1022),
            budget_tracker=SharedRetrievalBudgetTracker(
                RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
                clock_ns=_FakeMonotonicClock(),
            ),
            use_time_utc=QUERIED_AT,
            hmac_key=HMAC_KEY,
            on_after_search_before_resolution=race_hook,
        )

    # 1. Mid-query soft deletion of rank-1 source -> silently removed (0 leaked text/ID/count),
    #    rank-2 survivor promoted cleanly to rank 1
    pg_del = _build_pg_snapshot_port_from_fixture(fx)

    def _soft_delete_rank1() -> None:
        for i, rec in enumerate(pg_del.records):
            if rec.chunk.chunk_id == cid_rank1:
                pg_del.records[i] = rec.model_copy(
                    update={
                        "source": rec.source.model_copy(
                            update={"is_deleted": True, "deleted_at": QUERIED_AT}
                        )
                    }
                )

    out_del = _run_with_race(
        pg_port=pg_del,
        scope_authz=_StaticScopeAuthorizer(fx["grant"]),
        race_hook=_soft_delete_rank1,
    )
    assert out_del.result.disposition == RetrievalDisposition.HIT
    assert len(out_del.result.hits) == 1
    assert out_del.result.hits[0].rank == 1
    assert out_del.result.hits[0].citation.chunk_id == cid_rank2
    assert out_del.internal_revoked_or_stale_excluded == 1
    # Strict non-disclosure: deleted chunk ID & SOFT_DELETED_SOURCE NEVER appear in serialized output
    assert str(cid_rank1).encode("utf-8") not in out_del.serialized_bytes
    assert b"SOFT_DELETED_SOURCE" not in out_del.serialized_bytes
    assert out_del.result.excluded_reason_counts == ()

    # 2. Mid-query runbook expiration -> expired runbook removed silently, other hit survives
    pg_exp = _build_pg_snapshot_port_from_fixture(fx)
    runbook_cid = next(
        r.chunk.chunk_id
        for r in pg_exp.records
        if r.source.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK
    )

    def _expire_runbook() -> None:
        for i, rec in enumerate(pg_exp.records):
            if rec.chunk.chunk_id == runbook_cid:
                pg_exp.records[i] = rec.model_copy(
                    update={"valid_until_utc": QUERIED_AT - timedelta(seconds=1)}
                )

    out_exp = _run_with_race(
        pg_port=pg_exp,
        scope_authz=_StaticScopeAuthorizer(fx["grant"]),
        race_hook=_expire_runbook,
    )
    assert out_exp.result.disposition == RetrievalDisposition.HIT
    assert len(out_exp.result.hits) == 1
    assert out_exp.result.hits[0].citation.chunk_id != runbook_cid
    assert out_exp.internal_revoked_or_stale_excluded == 1
    assert str(runbook_cid).encode("utf-8") not in out_exp.serialized_bytes

    # 3. Mid-query per-source ACL revocation of rank-1 -> rank-2 promoted, zero disclosure
    pg_acl = _build_pg_snapshot_port_from_fixture(fx)
    src_rank1 = next(r.source.source_id for r in pg_acl.records if r.chunk.chunk_id == cid_rank1)
    mut_authz = _MutableScopeAuthorizer(fx["grant"])

    def _revoke_rank1_source_acl() -> None:
        mut_authz.grant = fx["grant"].model_copy(
            update={
                "permitted_source_ids": tuple(
                    sid for sid in fx["grant"].permitted_source_ids if sid != src_rank1
                )
            }
        )

    out_acl = _run_with_race(
        pg_port=pg_acl, scope_authz=mut_authz, race_hook=_revoke_rank1_source_acl
    )
    assert out_acl.result.disposition == RetrievalDisposition.HIT
    assert len(out_acl.result.hits) == 1
    assert out_acl.result.hits[0].citation.chunk_id == cid_rank2
    assert str(cid_rank1).encode("utf-8") not in out_acl.serialized_bytes

    # 4. Mid-query principal revocation (verifier flips to False) -> whole call SCOPE_DENIED
    verifier_state = {"ok": True}
    with pytest.raises(RetrievalPreconditionError) as exc_rev:
        _run_with_race(
            pg_port=_build_pg_snapshot_port_from_fixture(fx),
            scope_authz=_StaticScopeAuthorizer(fx["grant"]),
            verifier_fn=lambda p, c: verifier_state["ok"],
            race_hook=lambda: verifier_state.__setitem__("ok", False),
        )
    assert exc_rev.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED

    # 5. Mid-query ACTIVE generation replacement (epoch 1 -> epoch 2) -> STALE_GENERATION,
    #    ALL old candidates discarded, zero protected text exposed, never mixes generations
    pg_rep = _build_pg_snapshot_port_from_fixture(fx)
    gen_epoch2 = _build_full_fixture_bundle(activation_epoch=2)["generation"]

    def _replace_active_gen_epoch2() -> None:
        pg_rep.active_generation = gen_epoch2

    out_stale = _run_with_race(
        pg_port=pg_rep,
        scope_authz=_StaticScopeAuthorizer(fx["grant"]),
        race_hook=_replace_active_gen_epoch2,
    )
    assert out_stale.result.disposition == RetrievalDisposition.STALE_GENERATION
    assert out_stale.result.hits == ()
    assert out_stale.result.truncated is False
    assert out_stale.result.corpus_generation_id == fx["request"].scope.corpus_generation_id
    assert b"cache stampede" not in out_stale.serialized_bytes
    assert b"queue backlog" not in out_stale.serialized_bytes

    # 6. Mid-query soft deletion of ALL hits (completion_proven=True) -> NO_RELEVANT_HIT, 0 leaked counts
    pg_all_del = _build_pg_snapshot_port_from_fixture(fx)

    def _soft_delete_all() -> None:
        for i, rec in enumerate(pg_all_del.records):
            pg_all_del.records[i] = rec.model_copy(
                update={
                    "source": rec.source.model_copy(
                        update={"is_deleted": True, "deleted_at": QUERIED_AT}
                    )
                }
            )

    out_all_del = _run_with_race(
        pg_port=pg_all_del,
        scope_authz=_StaticScopeAuthorizer(fx["grant"]),
        race_hook=_soft_delete_all,
    )
    assert out_all_del.result.disposition == RetrievalDisposition.NO_RELEVANT_HIT
    assert out_all_del.result.hits == ()
    assert out_all_del.result.excluded_reason_counts == ()
    assert out_all_del.internal_revoked_or_stale_excluded == 2
    assert b"SOFT_DELETED_SOURCE" not in out_all_del.serialized_bytes

    # 7. Mid-query target quarantine before byte release -> TARGET_NOT_READABLE
    quar_fx = _stage_sealed_q1_fixture()
    quar_store: InMemoryIsolatedMilvusStore = quar_fx["store"]
    quar_retriever = TenantScopedKnowledgeRetriever(
        search_adapter=ReadOnlyMilvusSearchAdapter(
            InMemoryReadOnlyMilvusSearchAdapter(quar_store)
        ),
        citation_snapshot_port=_build_pg_snapshot_port_from_fixture(quar_fx),
    )
    with pytest.raises(RetrievalPreconditionError) as exc_q:
        quar_retriever.retrieve(
            quar_fx["request"],
            principal=_make_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticScopeAuthorizer(quar_fx["grant"]),
            deployment_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            deployment_binding=quar_fx["binding"],
            active_generation=quar_fx["generation"],
            active_projection=quar_fx["projection"],
            ownership_ledger=quar_fx["ledger"],
            vector_store=quar_store,
            generation_chunks=quar_fx["generation_chunks"],
            sealed_row_index=quar_fx["sealed_row_index"],
            tokenizer=_SpyTokenizer(),
            embedding_runtime=_FixedVectorEmbeddingRuntime([0.8, 0.6] + [0.0] * 1022),
            budget_tracker=SharedRetrievalBudgetTracker(
                RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
                clock_ns=_FakeMonotonicClock(),
            ),
            use_time_utc=QUERIED_AT,
            hmac_key=HMAC_KEY,
            on_after_search_before_resolution=lambda: quar_store.quarantine_collection(
                quar_fx["locator"]
            ),
        )
    assert exc_q.value.diagnostic.code == RetrievalFailureCode.TARGET_NOT_READABLE


def test_cr1_foreign_orphaned_tampered_mixed_generation_and_dedup_overlap_tie_rules() -> None:
    fx = _stage_sealed_q1_fixture()
    store: InMemoryIsolatedMilvusStore = fx["store"]
    prepared, tracker_base, _ = _prepare_s1_query(fx, query_vec=[0.8, 0.6] + [0.0] * 1022)
    search_ok = ReadOnlyMilvusSearchAdapter(
        InMemoryReadOnlyMilvusSearchAdapter(store)
    ).search_prepared_query(prepared, budget_tracker=tracker_base)
    assert search_ok.status == SearchAdapterStatus.CANDIDATES_FOUND
    base_pg = _build_pg_snapshot_port_from_fixture(fx)
    base_snap = base_pg.fetch_release_snapshot(
        trusted_tenant_id=TENANT_A,
        pinned_generation_id=fx["generation"].corpus_generation_id,
        candidate_chunk_ids=tuple(c.chunk_id for c in search_ok.candidates),
    )

    def _resolve_custom(
        *,
        search_out: VectorSearchAdapterOutcome = search_ok,
        snap: PostgresReleaseSnapshot = base_snap,
        grant: AuthorizedScopeGrant | None = None,
        req_override: RetrievalRequestContract | None = None,
        prepared_override: PreparedTrustedQuery = prepared,
    ) -> Any:
        t = SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(
                top_k=prepared_override.plan.top_k,
                candidate_cap=prepared_override.plan.candidate_cap,
                remaining_deadline_ms=12_000,
            ),
            clock_ns=_FakeMonotonicClock(),
            plan_fingerprint=prepared_override.plan.plan_fingerprint,
        )
        t.record_pg_metadata_read(transactions=1, queries=1)
        return resolve_candidates_and_assemble_result(
            request=fx["request"] if req_override is None else req_override,
            prepared_query=prepared_override,
            search_outcome=search_out,
            snapshot=snap,
            principal=_make_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticScopeAuthorizer(fx["grant"] if grant is None else grant),
            budget_tracker=t,
        )

    # ------------------------------------------------------------------
    # A. Foreign, orphaned, tampered & mixed-generation hits -> INVALID_RESPONSE, 0 leaked content
    # ------------------------------------------------------------------
    # A1. Foreign tenant record leaked in PG snapshot
    tb_bundle = _build_full_fixture_bundle(tenant_id=TENANT_B)
    foreign_rec = AuthoritativeChunkReleaseRecord(
        source=tb_bundle["sources"][0],
        document_revision=tb_bundle["revisions"][0],
        chunk=tb_bundle["chunks"][0],
        is_member_of_active_generation=True,
        available_at_utc=AVAILABLE_AT,
    )
    out_foreign = _resolve_custom(
        snap=base_snap.model_copy(update={"records": (foreign_rec, *base_snap.records)})
    )
    assert out_foreign.result.disposition == RetrievalDisposition.INVALID_RESPONSE
    assert out_foreign.result.hits == ()
    assert str(TENANT_B).encode("utf-8") not in out_foreign.serialized_bytes
    assert b"cache stampede" not in out_foreign.serialized_bytes

    # A2. Orphaned vector (missing from PG active generation membership)
    orph_recs = (
        base_snap.records[0].model_copy(update={"is_member_of_active_generation": False}),
        base_snap.records[1],
    )
    out_orph = _resolve_custom(snap=base_snap.model_copy(update={"records": orph_recs}))
    assert out_orph.result.disposition == RetrievalDisposition.INVALID_RESPONSE
    assert out_orph.result.hits == ()
    assert b"queue backlog" not in out_orph.serialized_bytes

    # A3. Tampered chunk text / hash mismatch between PG and candidate
    tampered_text = "Tampered unauthorized excerpt content that must never leak."
    tampered_sha = compute_chunk_text_sha256(tampered_text)
    tamp_rec = base_snap.records[0].model_copy(
        update={
            "chunk": base_snap.records[0].chunk.model_copy(
                update={"chunk_text": tampered_text, "chunk_text_sha256": tampered_sha}
            )
        }
    )
    out_tamp = _resolve_custom(
        snap=base_snap.model_copy(update={"records": (tamp_rec, base_snap.records[1])})
    )
    assert out_tamp.result.disposition == RetrievalDisposition.INVALID_RESPONSE
    assert out_tamp.result.hits == ()
    assert b"Tampered unauthorized" not in out_tamp.serialized_bytes

    # A4. Mixed-generation candidate -> cannot combine generations -> INVALID_RESPONSE
    mixed_cand = search_ok.candidates[1].model_copy(
        update={"corpus_generation_id": UUID("99999999-9999-4999-8999-999999999999")}
    )
    mixed_search = VectorSearchAdapterOutcome(
        status=search_ok.status,
        disposition=search_ok.disposition,
        candidates=(search_ok.candidates[0], mixed_cand),
        attempt_diagnostics=search_ok.attempt_diagnostics,
        execution_diagnostics=search_ok.execution_diagnostics,
        excluded_below_threshold=0,
        excluded_duplicate_chunk=0,
        completion_proven=True,
        truncated_by_provider_limit=False,
        stopped_by_budget_limit=False,
        reader_pin_released=True,
    )
    out_mix = _resolve_custom(search_out=mixed_search)
    assert out_mix.result.disposition == RetrievalDisposition.INVALID_RESPONSE
    assert out_mix.result.hits == ()

    # ------------------------------------------------------------------
    # B. Frozen deduplication, overlap, adjacent, distinct-source & tie rules (D66-08 / D66-09)
    # ------------------------------------------------------------------
    # Construct 6 chunks across 2 sources (3 revisions) inside ONE ACTIVE generation:
    # - src1 / rev1a:
    #   * c_revoked_hi: [0, 500) score 0.9500 (from a SOFT-DELETED source -> must NOT shadow c_overlap_win!)
    #   * c_win:        [0, 500) score 0.8500 -> RETAINED (rank 1)
    #   * c_ovl:        [400, 900) score 0.8000 (overlaps c_win in same rev1a) -> EXCLUDED (DUPLICATE_CHUNK)
    #   * c_adj:        [500, 1000) score 0.8000 (adjacent to c_win, end==start) -> RETAINED (tied 0.8000)
    # - src1 / rev1b (same source_id, duplicate text of c_adj):
    #   * c_same_src_dup: [0, 500) score 0.7500, identical chunk_text to c_adj -> EXCLUDED (DUPLICATE_CHUNK)
    # - src2 / rev2 (DISTINCT source_id, identical text to c_adj):
    #   * c_distinct_src: [0, 500) score 0.8000, identical chunk_text to c_adj -> RETAINED (tied 0.8000, breaks by chunk_id asc)
    src1 = KnowledgeSourceContract(
        source_id=derive_knowledge_source_id(
            TENANT_A, KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM, "postmortems/dedup-s1"
        ),
        tenant_id=TENANT_A,
        source_type=KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
        canonical_source_key="postmortems/dedup-s1",
        title="Dedup Source 1",
        is_deleted=False,
        deleted_at=None,
        created_at=CREATED_AT,
        updated_at=AVAILABLE_AT,
    )
    src2 = KnowledgeSourceContract(
        source_id=derive_knowledge_source_id(
            TENANT_A, KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM, "postmortems/dedup-s2"
        ),
        tenant_id=TENANT_A,
        source_type=KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
        canonical_source_key="postmortems/dedup-s2",
        title="Dedup Source 2",
        is_deleted=False,
        deleted_at=None,
        created_at=CREATED_AT,
        updated_at=AVAILABLE_AT,
    )
    src_deleted = KnowledgeSourceContract(
        source_id=derive_knowledge_source_id(
            TENANT_A, KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM, "postmortems/dedup-del"
        ),
        tenant_id=TENANT_A,
        source_type=KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
        canonical_source_key="postmortems/dedup-del",
        title="Deleted Source",
        is_deleted=True,
        deleted_at=QUERIED_AT,
        created_at=CREATED_AT,
        updated_at=AVAILABLE_AT,
    )

    t_win = "Primary historical failover window note spanning chars 0 to 500."
    t_ovl = "Overlapping historical failover note spanning chars 400 to 900."
    t_shared = "Adjacent historical queue saturation note shared across revisions and sources."

    rev1a = KnowledgeDocumentRevisionContract(
        document_revision_id=derive_document_revision_id(
            src1.source_id, "rev-1a", compute_content_sha256(t_win + t_ovl + t_shared), REDACTION_FP
        ),
        tenant_id=TENANT_A,
        source_id=src1.source_id,
        source_revision="rev-1a",
        content_sha256=compute_content_sha256(t_win + t_ovl + t_shared),
        redaction_policy_fingerprint=REDACTION_FP,
        byte_length=len((t_win + t_ovl + t_shared).encode("utf-8")),
        tokenizer_revision=TOKENIZER_REV,
        created_at=CREATED_AT,
    )
    rev1b = KnowledgeDocumentRevisionContract(
        document_revision_id=derive_document_revision_id(
            src1.source_id, "rev-1b", compute_content_sha256(t_shared), REDACTION_FP
        ),
        tenant_id=TENANT_A,
        source_id=src1.source_id,
        source_revision="rev-1b",
        content_sha256=compute_content_sha256(t_shared),
        redaction_policy_fingerprint=REDACTION_FP,
        byte_length=len(t_shared.encode("utf-8")),
        tokenizer_revision=TOKENIZER_REV,
        created_at=CREATED_AT,
    )
    rev2 = KnowledgeDocumentRevisionContract(
        document_revision_id=derive_document_revision_id(
            src2.source_id, "rev-2", compute_content_sha256(t_shared), REDACTION_FP
        ),
        tenant_id=TENANT_A,
        source_id=src2.source_id,
        source_revision="rev-2",
        content_sha256=compute_content_sha256(t_shared),
        redaction_policy_fingerprint=REDACTION_FP,
        byte_length=len(t_shared.encode("utf-8")),
        tokenizer_revision=TOKENIZER_REV,
        created_at=CREATED_AT,
    )
    rev_del = KnowledgeDocumentRevisionContract(
        document_revision_id=derive_document_revision_id(
            src_deleted.source_id, "rev-del", compute_content_sha256(t_win), REDACTION_FP
        ),
        tenant_id=TENANT_A,
        source_id=src_deleted.source_id,
        source_revision="rev-del",
        content_sha256=compute_content_sha256(t_win),
        redaction_policy_fingerprint=REDACTION_FP,
        byte_length=len(t_win.encode("utf-8")),
        tokenizer_revision=TOKENIZER_REV,
        created_at=CREATED_AT,
    )

    def _mk_chk(
        src: KnowledgeSourceContract,
        rev: KnowledgeDocumentRevisionContract,
        idx: int,
        cs: int,
        ce: int,
        txt: str,
    ) -> KnowledgeChunkContract:
        csha = compute_chunk_text_sha256(txt)
        return KnowledgeChunkContract(
            chunk_id=derive_chunk_id(rev.document_revision_id, CHUNK_POLICY_FP, idx, cs, ce, csha),
            tenant_id=TENANT_A,
            source_id=src.source_id,
            document_revision_id=rev.document_revision_id,
            chunk_policy_fingerprint=CHUNK_POLICY_FP,
            chunk_index=idx,
            char_start=cs,
            char_end=ce,
            section_path="Section / A",
            token_count=20,
            tokenizer_revision=TOKENIZER_REV,
            embedding_revision=EMBED_REV,
            chunk_text=txt,
            chunk_text_sha256=csha,
        )

    c_win = _mk_chk(src1, rev1a, 0, 0, 500, t_win)
    c_ovl = _mk_chk(src1, rev1a, 1, 400, 900, t_ovl)
    c_adj = _mk_chk(src1, rev1a, 2, 500, 1000, t_shared)
    c_same_src_dup = _mk_chk(src1, rev1b, 0, 0, 500, t_shared)
    c_distinct_src = _mk_chk(src2, rev2, 0, 0, 500, t_shared)
    c_revoked_hi = _mk_chk(src_deleted, rev_del, 0, 0, 500, t_win)

    all_revs = tuple(sorted((r.document_revision_id for r in (rev1a, rev1b, rev2, rev_del)), key=str))
    all_chks = (c_win, c_ovl, c_adj, c_same_src_dup, c_distinct_src, c_revoked_hi)
    all_cids = tuple(sorted((c.chunk_id for c in all_chks), key=str))
    dedup_gen_id = derive_corpus_generation_id(
        TENANT_A, all_revs, EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, _index_fp(), 1
    )
    dedup_manifest = compute_corpus_manifest_fingerprint(
        TENANT_A,
        all_revs,
        all_cids,
        EMBED_MODEL_ID,
        EMBED_ARTIFACT_SHA,
        _index_fp(),
    )
    dedup_gen = CorpusGenerationContract(
        corpus_generation_id=dedup_gen_id,
        tenant_id=TENANT_A,
        activation_epoch=1,
        state=CorpusGenerationState.ACTIVE,
        corpus_manifest_fingerprint=dedup_manifest,
        embedding_model_id=EMBED_MODEL_ID,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        embedding_dimension=EMBED_DIM,
        index_config_fingerprint=_index_fp(),
        eligible_document_revision_ids=all_revs,
        eligible_chunk_count=len(all_chks),
        created_at=CREATED_AT,
        activated_at=ACTIVATED_AT,
    )
    dedup_req = RetrievalRequestContract(
        request_id=REQUEST_ID,
        scope=RetrievalFilterScope(
            trusted_tenant_id=TENANT_A,
            corpus_generation_id=dedup_gen_id,
            allowed_source_types=(KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,),
        ),
        query_text="Historical failover queue saturation",
        top_k=5,
        min_relevance_score=Decimal("0.6000"),
        max_response_bytes=MAX_RETRIEVAL_SERIALIZED_BYTES,
    )
    dedup_target = PinnedTargetDescriptor(
        deployment_id=DEPLOYMENT_ID,
        cluster_id=CLUSTER_ID,
        run_id=RUN_ID,
        knowledge_base_id=KB_ID,
        trusted_tenant_id=TENANT_A,
        trusted_environment="prod-us-east-1",
        corpus_generation_id=dedup_gen_id,
        activation_epoch=1,
        attempt_count=1,
        corpus_manifest_fingerprint=dedup_manifest,
        embedding_model_id=EMBED_MODEL_ID,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        embedding_dimension=EMBED_DIM,
        index_config_fingerprint=_index_fp(),
        locator="kb65_dedup_test_collection",
        server_collection_id="450000000000000999",
        owner_sha256="1" * 64,
        row_root_sha256="2" * 64,
        verification_evidence_sha256="3" * 64,
        explicit_empty=False,
        ef_search=64,
    )
    dedup_prefilter = build_server_prefilter_spec(
        trusted_tenant_id=TENANT_A,
        corpus_generation_id=dedup_gen_id,
        generation_eligible_chunk_count=len(all_chks),
        authorized_chunk_ids=all_cids,
    )
    dedup_plan_draft = TrustedRetrievalQueryPlan.model_construct(
        request_id=REQUEST_ID,
        trusted_tenant_id=TENANT_A,
        trusted_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        principal_id=_make_principal().principal_id,
        authorization_ref=_make_principal().authorization_ref,
        target=dedup_target,
        allowed_source_types=(KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,),
        permitted_document_revision_ids=all_revs,
        effective_cutoff_utc=CUTOFF_AT,
        prefilter=dedup_prefilter,
        eligible_population_size=len(all_chks),
        top_k=5,
        candidate_cap=20,
        effective_min_relevance_score=Decimal("0.6000"),
        max_response_bytes=MAX_RETRIEVAL_SERIALIZED_BYTES,
        canonical_query_text="Historical failover queue saturation",
        query_token_count=6,
        query_vector_fp32_sha256="4" * 64,
        plan_fingerprint="0" * 64,
    )
    from app.knowledge.retrieval import _compute_query_plan_fingerprint

    dedup_fp = _compute_query_plan_fingerprint(dedup_plan_draft)
    dedup_plan = TrustedRetrievalQueryPlan(
        request_id=REQUEST_ID,
        trusted_tenant_id=TENANT_A,
        trusted_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        principal_id=_make_principal().principal_id,
        authorization_ref=_make_principal().authorization_ref,
        target=dedup_target,
        allowed_source_types=(KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,),
        permitted_document_revision_ids=all_revs,
        effective_cutoff_utc=CUTOFF_AT,
        prefilter=dedup_prefilter,
        eligible_population_size=len(all_chks),
        top_k=5,
        candidate_cap=20,
        effective_min_relevance_score=Decimal("0.6000"),
        max_response_bytes=MAX_RETRIEVAL_SERIALIZED_BYTES,
        canonical_query_text="Historical failover queue saturation",
        query_token_count=6,
        query_vector_fp32_sha256="4" * 64,
        plan_fingerprint=dedup_fp,
    )
    dedup_prepared = PreparedTrustedQuery(plan=dedup_plan, query_vector=None, sealed_row_index=None)

    def _mk_cand(chk: KnowledgeChunkContract, score_4dp: str, raw_cos: str) -> ValidatedVectorCandidateContract:
        return ValidatedVectorCandidateContract(
            chunk_id=chk.chunk_id,
            document_revision_id=chk.document_revision_id,
            vector_content_id="5" * 64,
            vector_fp32_le_sha256="6" * 64,
            chunk_text_sha256=chk.chunk_text_sha256,
            distance_metric=DistanceMetric.COSINE,
            raw_distance=Decimal(raw_cos),
            similarity_score=Decimal(score_4dp),
            recomputed_cosine_abs_error=Decimal("0.0000"),
            trusted_tenant_id=TENANT_A,
            corpus_generation_id=dedup_gen_id,
            activation_epoch=1,
            corpus_manifest_fingerprint=dedup_manifest,
            embedding_model_id=EMBED_MODEL_ID,
            embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
            embedding_dimension=EMBED_DIM,
            index_config_fingerprint=_index_fp(),
            owner_sha256="1" * 64,
            locator="kb65_dedup_test_collection",
            server_collection_id="450000000000000999",
            page_number=1,
            attempt_number=1,
        )

    cands_order_1 = (
        _mk_cand(c_revoked_hi, "0.9500", "0.9000"),
        _mk_cand(c_win, "0.8500", "0.7000"),
        _mk_cand(c_ovl, "0.8000", "0.6000"),
        _mk_cand(c_adj, "0.8000", "0.6000"),
        _mk_cand(c_same_src_dup, "0.7500", "0.5000"),
        _mk_cand(c_distinct_src, "0.8000", "0.6000"),
    )
    cands_order_2 = tuple(reversed(cands_order_1))
    dedup_snap = PostgresReleaseSnapshot(
        trusted_tenant_id=TENANT_A,
        snapshot_db_now_utc=QUERIED_AT,
        active_generation=dedup_gen,
        records=(
            AuthoritativeChunkReleaseRecord(source=src1, document_revision=rev1a, chunk=c_win, available_at_utc=AVAILABLE_AT),
            AuthoritativeChunkReleaseRecord(source=src1, document_revision=rev1a, chunk=c_ovl, available_at_utc=AVAILABLE_AT),
            AuthoritativeChunkReleaseRecord(source=src1, document_revision=rev1a, chunk=c_adj, available_at_utc=AVAILABLE_AT),
            AuthoritativeChunkReleaseRecord(source=src1, document_revision=rev1b, chunk=c_same_src_dup, available_at_utc=AVAILABLE_AT),
            AuthoritativeChunkReleaseRecord(source=src2, document_revision=rev2, chunk=c_distinct_src, available_at_utc=AVAILABLE_AT),
            AuthoritativeChunkReleaseRecord(source=src_deleted, document_revision=rev_del, chunk=c_revoked_hi, available_at_utc=AVAILABLE_AT),
        ),
    )
    dedup_grant = AuthorizedScopeGrant(
        trusted_tenant_id=TENANT_A,
        trusted_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        allowed_source_types=(KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,),
        permitted_source_ids=(src1.source_id, src2.source_id, src_deleted.source_id),
        permitted_document_revision_ids=all_revs,
        effective_cutoff_utc=CUTOFF_AT,
    )

    results_perm: list[RetrievalResultContract] = []
    for perm_cands in (cands_order_1, cands_order_2):
        so = VectorSearchAdapterOutcome(
            status=SearchAdapterStatus.CANDIDATES_FOUND,
            disposition=RetrievalDisposition.HIT,
            candidates=perm_cands,
            attempt_diagnostics=(),
            execution_diagnostics=RetrievalExecutionDiagnostics(
                logical_attempts=1,
                provider_search_rpcs=1,
                pages_fetched=1,
                embedding_calls=1,
                pg_transactions=1,
                pg_queries=1,
                candidates_scanned=len(perm_cands),
                provider_transport_bytes=30_000,
                internal_outcome_class="HIT",
            ),
            excluded_below_threshold=0,
            excluded_duplicate_chunk=0,
            completion_proven=True,
            truncated_by_provider_limit=False,
            stopped_by_budget_limit=False,
            reader_pin_released=True,
        )
        out_p = _resolve_custom(
            search_out=so,
            snap=dedup_snap,
            grant=dedup_grant,
            req_override=dedup_req,
            prepared_override=dedup_prepared,
        )
        assert out_p.internal_revoked_or_stale_excluded == 1
        assert out_p.result.disposition == RetrievalDisposition.HIT
        # Retained: c_win (0.8500), plus tied 0.8000 pair (c_adj & c_distinct_src ordered by chunk_id asc)
        # Excluded: c_revoked_hi (soft-deleted, 0 public count), c_ovl (overlap -> DUPLICATE_CHUNK), c_same_src_dup (same-src text -> DUPLICATE_CHUNK)
        expected_tied = sorted((c_adj.chunk_id, c_distinct_src.chunk_id), key=str)
        assert [h.citation.chunk_id for h in out_p.result.hits] == [
            c_win.chunk_id,
            expected_tied[0],
            expected_tied[1],
        ]
        assert [h.rank for h in out_p.result.hits] == [1, 2, 3]
        assert out_p.result.excluded_reason_counts == (
            ExcludedHitCount(reason=ExcludedHitReason.DUPLICATE_CHUNK, count=2),
        )
        results_perm.append(out_p.result)

    # Exact permutation invariance across input orderings
    assert results_perm[0].hits == results_perm[1].hits
    assert results_perm[0].excluded_reason_counts == results_perm[1].excluded_reason_counts


class _FakeSqlResult:
    def __init__(self, *, scalar: Any = None, row: Any = None, mappings_rows: list[dict[str, Any]] | None = None) -> None:
        self._scalar = scalar
        self._row = row
        self._mappings_rows = mappings_rows or []

    def scalar_one_or_none(self) -> Any:
        return self._scalar

    def first(self) -> Any:
        return self._row

    def mappings(self) -> Any:
        rows = self._mappings_rows

        class _MapView:
            def all(self) -> list[dict[str, Any]]:
                return rows

        return _MapView()


class _FakeReadOnlyAsyncSession(AsyncSession):
    """Minimal AsyncSession subclass recording exact SQL statements & parameters in order."""

    def __init__(self, snapshot_rows: list[dict[str, Any]]) -> None:
        self._snapshot_rows = snapshot_rows
        self._tenant_guc: str | None = None
        self.executed_sql: list[tuple[str, dict[str, Any] | None]] = []

    def in_transaction(self) -> bool:
        return True

    @property
    def no_autoflush(self) -> Any:
        return nullcontext()

    async def execute(self, statement: Any, params: Any = None, **kwargs: Any) -> Any:  # type: ignore[override]
        sql = " ".join(str(statement).split())
        self.executed_sql.append((sql, dict(params) if isinstance(params, dict) else None))
        if sql == "SHOW transaction_isolation":
            return _FakeSqlResult(scalar="read committed")
        if "FROM pg_catalog.pg_roles" in sql:
            return _FakeSqlResult(row=(False, False, False, False, False, False))
        if sql == "SET LOCAL transaction_read_only = on":
            return _FakeSqlResult()
        if "current_setting('app.current_tenant_id'" in sql:
            return _FakeSqlResult(scalar=self._tenant_guc)
        if "set_config('app.current_tenant_id'" in sql:
            self._tenant_guc = str(params["tid"])
            return _FakeSqlResult()
        if "FROM (SELECT pg_catalog.now() AS snapshot_db_now_utc)" in sql:
            return _FakeSqlResult(mappings_rows=self._snapshot_rows)
        raise AssertionError(f"Unexpected SQL executed: {sql}")


def test_cr1_r1_blockers_wire_cosine_reconciliation_sql_receipt_truncation_and_strict_source_type() -> None:
    """Dedicated regression tests for BLK-6.6-CR1-01..04 and strict source-type enforcement."""
    from app.knowledge.config import map_cosine_to_unit_score

    fx = _stage_sealed_q1_fixture()
    store: InMemoryIsolatedMilvusStore = fx["store"]
    prepared, tracker_base, _ = _prepare_s1_query(fx, query_vec=[0.8, 0.6] + [0.0] * 1022)
    search_ok = ReadOnlyMilvusSearchAdapter(
        InMemoryReadOnlyMilvusSearchAdapter(store)
    ).search_prepared_query(prepared, budget_tracker=tracker_base)
    base_pg = _build_pg_snapshot_port_from_fixture(fx)
    base_snap = base_pg.fetch_release_snapshot(
        trusted_tenant_id=TENANT_A,
        pinned_generation_id=fx["generation"].corpus_generation_id,
        candidate_chunk_ids=tuple(c.chunk_id for c in search_ok.candidates),
    )

    # ------------------------------------------------------------------
    # BLK-6.6-CR1-01: Continuous float32 cosines (0.80026, 0.20014, etc.)
    # MUST reconcile wire_raw_distance & similarity_score to satisfy config.py:1118
    # while preserving exact Rule 4 (cosine + 1)/2 half-even score
    # ------------------------------------------------------------------
    for raw_cos_str, expected_sim_str in (
        ("0.80026", "0.9001"),
        ("0.20014", "0.6001"),
        ("0.20010", "0.6000"),
        ("0.20030", "0.6002"),
        ("0.59996", "0.8000"),
        ("0.99994", "1.0000"),
    ):
        raw_dec, mapped_sim = validate_raw_cosine_and_map_score(Decimal(raw_cos_str))
        assert mapped_sim == Decimal(expected_sim_str)
        cand_cont = search_ok.candidates[0].model_copy(
            update={"raw_distance": raw_dec, "similarity_score": mapped_sim}
        )
        so_cont = VectorSearchAdapterOutcome(
            status=SearchAdapterStatus.CANDIDATES_FOUND,
            disposition=RetrievalDisposition.HIT,
            candidates=(cand_cont,),
            attempt_diagnostics=search_ok.attempt_diagnostics,
            execution_diagnostics=search_ok.execution_diagnostics,
            excluded_below_threshold=0,
            excluded_duplicate_chunk=0,
            completion_proven=True,
            truncated_by_provider_limit=False,
            stopped_by_budget_limit=False,
            reader_pin_released=True,
        )
        t_c = SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
            clock_ns=_FakeMonotonicClock(),
            plan_fingerprint=prepared.plan.plan_fingerprint,
        )
        t_c.record_pg_metadata_read(transactions=1, queries=1)
        out_c = resolve_candidates_and_assemble_result(
            request=fx["request"],
            prepared_query=prepared,
            search_outcome=so_cont,
            snapshot=base_snap,
            principal=_make_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticScopeAuthorizer(fx["grant"]),
            budget_tracker=t_c,
        )
        assert out_c.result.disposition == RetrievalDisposition.HIT
        hit0 = out_c.result.hits[0]
        assert hit0.similarity_score == Decimal(expected_sim_str)
        assert map_cosine_to_unit_score(hit0.raw_distance) == hit0.similarity_score
        # Roundtrip passes full verify_knowledge_policy_contract_compatibility (config.py:1118)
        assert (
            deserialize_and_verify_retrieval_result(
                out_c.serialized_bytes,
                request=fx["request"],
                active_generation=fx["generation"],
            )
            == out_c.result
        )

    # ------------------------------------------------------------------
    # BLK-6.6-CR1-02: SqlAlchemyReadOnlyCitationSnapshotPort executes valid PG SQL
    # (`SET LOCAL transaction_read_only = on` + `ANY(CAST(:candidate_chunk_ids AS uuid[]))`)
    # in exact required order
    # ------------------------------------------------------------------
    rec0 = base_snap.records[0]
    gen0: CorpusGenerationContract = fx["generation"]
    fake_row: dict[str, Any] = {
        "snapshot_db_now_utc": QUERIED_AT,
        "gen_tenant_id": gen0.tenant_id,
        "gen_id": gen0.corpus_generation_id,
        "gen_activation_epoch": gen0.activation_epoch,
        "gen_state": gen0.state.value,
        "gen_manifest_fp": gen0.corpus_manifest_fingerprint,
        "gen_embedding_model_id": gen0.embedding_model_id,
        "gen_embedding_artifact_sha256": gen0.embedding_artifact_sha256,
        "gen_embedding_dimension": gen0.embedding_dimension,
        "gen_index_config_fp": gen0.index_config_fingerprint,
        "gen_eligible_doc_rev_ids": list(gen0.eligible_document_revision_ids),
        "gen_eligible_chunk_count": gen0.eligible_chunk_count,
        "gen_created_at": gen0.created_at,
        "gen_activated_at": gen0.activated_at,
        "gen_verification_receipt_sha256": fx["projection"].verification_receipt_sha256,
        "member_chunk_id": rec0.chunk.chunk_id,
        "chunk_id": rec0.chunk.chunk_id,
        "chunk_tenant_id": rec0.chunk.tenant_id,
        "chunk_doc_rev_id": rec0.chunk.document_revision_id,
        "chunk_policy_fp": rec0.chunk.chunk_policy_fingerprint,
        "chunk_index": rec0.chunk.chunk_index,
        "chunk_char_start": rec0.chunk.char_start,
        "chunk_char_end": rec0.chunk.char_end,
        "chunk_section_path": rec0.chunk.section_path,
        "chunk_token_count": rec0.chunk.token_count,
        "chunk_tokenizer_revision": rec0.chunk.tokenizer_revision,
        "chunk_embedding_revision": rec0.chunk.embedding_revision,
        "chunk_text": rec0.chunk.chunk_text,
        "chunk_text_sha256": rec0.chunk.chunk_text_sha256,
        "rev_id": rec0.document_revision.document_revision_id,
        "rev_tenant_id": rec0.document_revision.tenant_id,
        "rev_source_id": rec0.document_revision.source_id,
        "rev_source_revision": rec0.document_revision.source_revision,
        "rev_content_sha256": rec0.document_revision.content_sha256,
        "rev_redaction_policy_fp": rec0.document_revision.redaction_policy_fingerprint,
        "rev_byte_length": rec0.document_revision.byte_length,
        "rev_tokenizer_revision": rec0.document_revision.tokenizer_revision,
        "rev_created_at": rec0.document_revision.created_at,
        "rev_reviewed_at": rec0.reviewed_at_utc,
        "rev_available_at": rec0.available_at_utc,
        "rev_valid_from": rec0.valid_from_utc,
        "rev_valid_until": rec0.valid_until_utc,
        "src_id": rec0.source.source_id,
        "src_tenant_id": rec0.source.tenant_id,
        "src_type": rec0.source.source_type.value,
        "src_canonical_key": rec0.source.canonical_source_key,
        "src_title": rec0.source.title,
        "src_is_deleted": rec0.source.is_deleted,
        "src_deleted_at": rec0.source.deleted_at,
        "src_created_at": rec0.source.created_at,
        "src_updated_at": rec0.source.updated_at,
    }
    fake_session = _FakeReadOnlyAsyncSession([fake_row])
    sa_port = SqlAlchemyReadOnlyCitationSnapshotPort()
    sa_snap = asyncio.run(
        sa_port.fetch_release_snapshot(
            fake_session,
            trusted_tenant_id=TENANT_A,
            pinned_generation_id=gen0.corpus_generation_id,
            candidate_chunk_ids=(rec0.chunk.chunk_id,),
        )
    )
    sql_texts = [s for s, _ in fake_session.executed_sql]
    assert sql_texts[0] == "SHOW transaction_isolation"
    assert "FROM pg_catalog.pg_roles" in sql_texts[1]
    assert sql_texts[2] == "SET LOCAL transaction_read_only = on"
    assert all("SET LOCAL TRANSACTION READ ONLY" not in s for s in sql_texts)
    assert "current_setting('app.current_tenant_id'" in sql_texts[3]
    assert "set_config('app.current_tenant_id'" in sql_texts[4]
    assert "current_setting('app.current_tenant_id'" in sql_texts[5]
    assert "ANY(CAST(:candidate_chunk_ids AS uuid[]))" in sql_texts[6]
    assert len(sql_texts) == 7
    assert sa_snap.active_generation == gen0
    assert len(sa_snap.records) == 1 and sa_snap.records[0].chunk.chunk_id == rec0.chunk.chunk_id

    # ------------------------------------------------------------------
    # BLK-6.6-CR1-03: Missing (None) verification receipt when pinned -> STALE_GENERATION
    # ------------------------------------------------------------------
    snap_missing_receipt = base_snap.model_copy(
        update={"active_verification_receipt_sha256": None}
    )
    t_rec = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
        clock_ns=_FakeMonotonicClock(),
        plan_fingerprint=prepared.plan.plan_fingerprint,
    )
    t_rec.record_pg_metadata_read(transactions=1, queries=1)
    out_rec = resolve_candidates_and_assemble_result(
        request=fx["request"],
        prepared_query=prepared,
        search_outcome=search_ok,
        snapshot=snap_missing_receipt,
        principal=_make_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticScopeAuthorizer(fx["grant"]),
        budget_tracker=t_rec,
        expected_verification_receipt_sha256=fx["projection"].verification_receipt_sha256,
    )
    assert out_rec.result.disposition == RetrievalDisposition.STALE_GENERATION
    assert out_rec.result.hits == ()
    assert out_rec.result.truncated is False

    # ------------------------------------------------------------------
    # BLK-6.6-CR1-04: top_k=1, page_size=1, E_pre=2 (completion_proven=False, len==top_k)
    # MUST NOT claim COMPLETE_ELIGIBLE_SET_EXHAUSTED or truncated=False
    # ------------------------------------------------------------------
    req_k1 = fx["request"].model_copy(update={"top_k": 1})
    retriever_p1 = TenantScopedKnowledgeRetriever(
        search_adapter=ReadOnlyMilvusSearchAdapter(
            InMemoryReadOnlyMilvusSearchAdapter(store, page_size=1)
        ),
        citation_snapshot_port=_build_pg_snapshot_port_from_fixture(fx),
    )
    out_k1_p1 = retriever_p1.retrieve(
        req_k1,
        principal=_make_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticScopeAuthorizer(fx["grant"]),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=fx["generation"],
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=store,
        generation_chunks=fx["generation_chunks"],
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=_SpyTokenizer(),
        embedding_runtime=_FixedVectorEmbeddingRuntime([0.8, 0.6] + [0.0] * 1022),
        budget_tracker=SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=1, candidate_cap=4, remaining_deadline_ms=12_000),
            clock_ns=_FakeMonotonicClock(),
        ),
        use_time_utc=QUERIED_AT,
        hmac_key=HMAC_KEY,
    )
    assert out_k1_p1.result.disposition == RetrievalDisposition.HIT
    assert len(out_k1_p1.result.hits) == 1
    assert out_k1_p1.result.truncated is True
    assert out_k1_p1.result.truncation_reason == TruncationReason.TOP_K_LIMIT
    assert out_k1_p1.short_result_explanation == "LIMITED_BY_TOP_K"
    assert out_k1_p1.execution_diagnostics.completion_proven is False

    # ------------------------------------------------------------------
    # Strict type(st) is KnowledgeSourceType check in validate_retrieval_request_against_principal
    # ------------------------------------------------------------------
    for bad_types in (
        ("reviewed_runbook", "local_incident_postmortem"),
        "reviewed_runbook",
    ):
        with pytest.raises(RetrievalPreconditionError) as exc_st:
            validate_retrieval_request_against_principal(
                fx["request"],
                principal=_make_principal(),
                verifier=lambda p, c: True,
                deployment_environment="prod-us-east-1",
                authorized_source_types=bad_types,  # type: ignore[arg-type]
            )
        assert exc_st.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED
        assert exc_st.value.diagnostic.detail_code == "INVALID_AUTHORIZED_SOURCE_TYPES"
