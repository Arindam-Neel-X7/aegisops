"""Bounded tenant-scoped retrieval contracts, trusted query builder, shared budget, read-only Milvus search adapter, and PostgreSQL citation resolver (Tasks 6.6-C1, 6.6-Q1, 6.6-S1 & 6.6-CR1).

Implements Tasks 6.6-C1, 6.6-Q1, 6.6-S1, and 6.6-CR1 per frozen Task 6.6-D1-R1 (`D66-01`..`D66-14`):
1. Reuses frozen Task 6.2/6.3/6.4/6.5 knowledge and agent contracts (`app.knowledge.contracts`,
   `app.knowledge.config`, `app.knowledge.identity`, `app.knowledge.repository`,
   `app.knowledge.ingestion`, `app.knowledge.embeddings`, `app.agents.contracts`,
   `app.agents.validation`, `app.knowledge.truth_isolation`) without modifying any
   published 1.0 wire schema.
2. Enforces fail-closed pre-I/O validation for requests, server-derived principals,
   caller override/filter/collection-selector rejections, UTF-8 byte & query bounds,
   float32 L2 unit vectors, raw COSINE distance & 4dp half-even scoring, source
   freshness/runbook validity, bounded server prefilters, non-leaking exclusions,
   exact response byte fitting, and the Rule 3 zero-hit `SEARCH_INCOMPLETE` boundary.
3. Provides the Q1 trusted query builder (deriving tenant, environment, knowledge base,
   sealed physical collection, pinned generation, and source-version/chunk-ID prefilter
   strictly from trusted server authority & approved metadata) and the shared monotonic
   request budget covering embedding, metadata resolution, search attempts, pagination,
   retries/backoff, final serialization, and cleanup grace.
4. Provides the S1 least-privilege read-only Milvus search adapter authenticating live
   collection/index descriptors, reader pins, pre-decode transport byte caps, all 9
   scalar pins + float32 vector digest against `SealedRowDigestIndex`, exact float64
   cosine anti-spoofing, bounded pagination, and distinct empty/miss/incomplete/failure
   outcomes with zero writes, loads, repairs, or generation activations.
5. Provides the CR1 tenant-scoped, read-only single-snapshot PostgreSQL citation
   resolver and end-to-end retriever rechecking principal authorization, soft deletion,
   source freshness/version, active generation, and target seal after search; performing
   post-authorization deterministic deduplication, overlap resolution, tie ordering,
   canonical PG excerpt derivation, bounded byte fitting, and sanitized exclusion accounting.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import math
import re
import struct
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, localcontext
from enum import StrEnum
from typing import Annotated, Any, Literal, Protocol, cast
from uuid import UUID, uuid4

from pydantic import Field, StrictBool, StrictInt, field_validator, model_validator
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.contracts import (
    AllowlistedReadToolName,
    MissingReason,
    Phase6AuthorizationError,
    Phase6Capability,
    ToolCallResultContract,
    ToolEvidenceAuthority,
    ToolFailureCode,
    ToolResultStatus,
    TrustedPhase6Principal,
)
from app.agents.validation import (
    Phase6AuthorizationVerifier,
    authorize_phase6_principal,
)
from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _canonical_bytes,
    _decode_object,
    _fresh,
)
from app.knowledge.config import (
    KnowledgeConfigError,
    KnowledgePolicyConfig,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    default_knowledge_policy_config,
    has_private_key_boundary_marker,
    map_cosine_to_unit_score,
    retrieval_hit_sort_key,
    validate_knowledge_policy_before_execution,
    verify_knowledge_policy_contract_compatibility,
    verify_l2_unit_norm,
)
from app.knowledge.contracts import (
    CANONICAL_DECIMAL_CONTEXT,
    MAX_RETRIEVAL_REQUEST_BYTES,
    CorpusGenerationContract,
    CorpusGenerationState,
    DistanceMetric,
    ExcludedHitCount,
    ExcludedHitReason,
    KnowledgeBindingError,
    KnowledgeChunkContract,
    KnowledgeCitationContract,
    KnowledgeContractError,
    KnowledgeDocumentRevisionContract,
    KnowledgeLimitError,
    KnowledgeSerializationError,
    KnowledgeSourceContract,
    KnowledgeSourceType,
    RetrievalDisposition,
    RetrievalHitContract,
    RetrievalRequestContract,
    RetrievalResultContract,
    TruncationReason,
    UnitScore,
    WarmColdState,
    deserialize_knowledge_contract,
    serialize_knowledge_contract,
    verify_citation_binding,
    verify_retrieval_corpus_compatibility,
)
from app.knowledge.embeddings import (
    ALLOWED_EXECUTION_PROVIDER,
    EmbeddingAdapterError,
    EmbeddingRuntimePort,
    canonicalize_dense_vector_fp32,
)
from app.knowledge.identity import compute_chunk_text_sha256
from app.knowledge.ingestion import (
    EMPTY_ROW_ROOT_SHA256,
    MILVUS_PHYSICAL_SCHEMA_DIGEST,
    ActiveGenerationProjection,
    AuthenticatedOwnershipLedger,
    ColdStartMilvusTargetResolver,
    InMemoryIsolatedMilvusStore,
    MilvusCollectionDescriptor,
    MilvusDeploymentBinding,
    MilvusGenerationTargetTuple,
    MilvusIndexDescriptor,
    MilvusStagingError,
    MilvusVectorStorePort,
    TokenizerPort,
    compute_milvus_owner_sha256,
    compute_milvus_row_leaf_sha256,
    compute_milvus_row_root_sha256,
)
from app.knowledge.repository import (
    bind_tenant_context,
    verify_caller_transaction_and_runtime_role,
)
from app.knowledge.truth_isolation import (
    TruthIsolationViolation,
    assert_clean_runtime_tool_arguments,
)
from app.rca.config import contains_unsafe_rca_text
from app.rca.models import CanonicalUUID, Contract, Fingerprint, Identifier, UTC

__all__ = [
    "MAX_RETRIEVAL_QUERY_CHARS",
    "MAX_RETRIEVAL_QUERY_UTF8_BYTES",
    "MAX_RETRIEVAL_QUERY_TOKENS",
    "MAX_RETRIEVAL_QUERY_CONTENT_TOKENS",
    "MAX_RETRIEVAL_EXCERPT_CHARS",
    "MAX_RETRIEVAL_EXCERPT_UTF8_BYTES",
    "DEFAULT_RETRIEVAL_TOP_K",
    "MIN_RETRIEVAL_TOP_K",
    "MAX_RETRIEVAL_POLICY_TOP_K",
    "RETRIEVAL_CANDIDATE_MULTIPLIER",
    "MAX_RETRIEVAL_CANDIDATES",
    "MAX_PREFILTER_CHUNK_IDS",
    "MAX_PREFILTER_EXPR_BYTES",
    "MAX_FULL_GEN_PREDICATE_BYTES",
    "MAX_RETRIEVAL_LOGICAL_CALLS",
    "MAX_RETRIEVAL_ATTEMPTS_PER_CALL",
    "MAX_RETRIEVAL_PAGES_PER_CALL",
    "MAX_PROVIDER_RAW_BYTES_PER_PAGE",
    "MAX_PROVIDER_RAW_BYTES_PER_CALL",
    "MAX_RETRIEVAL_SERIALIZED_BYTES",
    "MIN_RETRIEVAL_SERIALIZED_BYTES",
    "RETRIEVAL_ATTEMPT_TIMEOUT_MS",
    "INVESTIGATION_DEADLINE_MS",
    "LOCAL_PROCESSING_RESERVE_MS",
    "CLEANUP_GRACE_MS",
    "MAX_RUNBOOK_REVIEW_AGE_DAYS",
    "SEARCH_INCOMPLETE_SAFE_MESSAGE",
    "PUBLIC_SAFE_EXCLUDED_REASONS",
    "FORBIDDEN_CALLER_OVERRIDE_KEYS",
    "RetrievalFailureCode",
    "RetrievalDiagnosticRecord",
    "RetrievalError",
    "RetrievalPreconditionError",
    "SearchIncompleteError",
    "RetrievalSourceFreshnessRecord",
    "RetrievalBudgetSnapshot",
    "RetrievalExecutionDiagnostics",
    "RetrievalPrefilterSpec",
    "serialize_retrieval_helper_contract",
    "deserialize_retrieval_helper_contract",
    "validate_raw_retrieval_request_payload",
    "validate_retrieval_request_against_principal",
    "validate_query_vector_pre_search",
    "validate_raw_cosine_and_map_score",
    "validate_source_freshness",
    "build_server_prefilter_spec",
    "validate_and_serialize_retrieval_result",
    "deserialize_and_verify_retrieval_result",
    "fit_hits_to_response_budget",
    "classify_zero_hit_outcome",
    "map_retrieval_outcome_to_advisory_tool_result",
    "MAX_RETRY_BACKOFF_MS",
    "MAX_TOTAL_BACKOFF_MS",
    "MAX_INVESTIGATION_TOOL_RESPONSE_BYTES",
    "MAX_ITEMS_PER_PAGE",
    "MAX_ITEMS_PER_LOGICAL_CALL",
    "BudgetExhaustionReason",
    "BudgetExhaustedError",
    "StaleGenerationPrecheckError",
    "AuthorizedScopeGrant",
    "RetrievalScopeAuthorizer",
    "EligibleChunkMetadataRecord",
    "SealedRowDigestEntry",
    "SealedRowDigestIndex",
    "PinnedTargetDescriptor",
    "TrustedRetrievalQueryPlan",
    "PreparedTrustedQuery",
    "ProviderAttemptReservation",
    "SharedRetrievalBudgetTracker",
    "encode_bounded_query_vector",
    "build_trusted_retrieval_query_plan",
]

# ============================================================================
# FROZEN D1-R1 RETRIEVAL BOUNDS (RECONCILED WITH TASK 6.3 & TASK 6.5)
# ============================================================================

MAX_RETRIEVAL_QUERY_CHARS: int = 1_024
MAX_RETRIEVAL_QUERY_UTF8_BYTES: int = 4_096
MAX_RETRIEVAL_QUERY_TOKENS: int = 512
MAX_RETRIEVAL_QUERY_CONTENT_TOKENS: int = 510
MAX_RETRIEVAL_EXCERPT_CHARS: int = 1_024
MAX_RETRIEVAL_EXCERPT_UTF8_BYTES: int = 4_096

DEFAULT_RETRIEVAL_TOP_K: int = 5
MIN_RETRIEVAL_TOP_K: int = 1
MAX_RETRIEVAL_POLICY_TOP_K: int = 10
RETRIEVAL_CANDIDATE_MULTIPLIER: int = 4
MAX_RETRIEVAL_CANDIDATES: int = 40

MAX_PREFILTER_CHUNK_IDS: int = 1_024
MAX_PREFILTER_EXPR_BYTES: int = 49_152
MAX_FULL_GEN_PREDICATE_BYTES: int = 160

MAX_RETRIEVAL_LOGICAL_CALLS: int = 2
MAX_RETRIEVAL_ATTEMPTS_PER_CALL: int = 2
MAX_RETRIEVAL_PAGES_PER_CALL: int = 2
MAX_PROVIDER_RAW_BYTES_PER_PAGE: int = 262_144
MAX_PROVIDER_RAW_BYTES_PER_CALL: int = 393_216
MAX_RETRIEVAL_SERIALIZED_BYTES: int = 65_536
MIN_RETRIEVAL_SERIALIZED_BYTES: int = 1_024

RETRIEVAL_ATTEMPT_TIMEOUT_MS: int = 5_000
INVESTIGATION_DEADLINE_MS: int = 180_000
LOCAL_PROCESSING_RESERVE_MS: int = 20_000
CLEANUP_GRACE_MS: int = 10_000
MAX_RUNBOOK_REVIEW_AGE_DAYS: int = 365

SEARCH_INCOMPLETE_SAFE_MESSAGE: Literal[
    "Search stopped before relevance could be determined."
] = "Search stopped before relevance could be determined."

PUBLIC_SAFE_EXCLUDED_REASONS: frozenset[ExcludedHitReason] = frozenset(
    {
        ExcludedHitReason.BELOW_RELEVANCE_THRESHOLD,
        ExcludedHitReason.DUPLICATE_CHUNK,
        ExcludedHitReason.BYTE_BUDGET_TRUNCATED,
    }
)

FORBIDDEN_CALLER_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "filter",
        "filter_expr",
        "filter_expression",
        "milvus_filter",
        "where",
        "expr",
        "collection",
        "collection_name",
        "collection_selector",
        "locator",
        "target_locator",
        "server_collection_id",
        "kb_id",
        "knowledge_base_id",
        "partition_name",
        "partition_names",
        "allowed_chunk_ids",
        "chunk_ids",
        "document_revision_ids",
        "source_ids",
        "tenant_override",
        "bypass_rls",
        "owner_sha256",
        "consistency_level",
        "ef_search",
        "model_override",
        "index_override",
        "principal",
        "headers",
        "x_tenant_id",
    }
)

_NEGATIVE_ZERO_F32_BYTES: bytes = b"\x00\x00\x00\x80"
_MAX_HELPER_CONTRACT_BYTES: int = 65_536


# ============================================================================
# TYPED LOCAL FAILURES & SAFE NON-ECHOING DIAGNOSTICS (RULE 3)
# ============================================================================


class RetrievalFailureCode(StrEnum):
    """Closed local failure codes for pre-I/O refusals and zero-hit SEARCH_INCOMPLETE."""

    SCOPE_DENIED = "SCOPE_DENIED"
    VALIDATION_FAILED = "VALIDATION_FAILED"
    CALLER_OVERRIDE_FORBIDDEN = "CALLER_OVERRIDE_FORBIDDEN"
    TRUTH_ISOLATION_VIOLATION = "TRUTH_ISOLATION_VIOLATION"
    QUERY_SIZE_LIMIT_EXCEEDED = "QUERY_SIZE_LIMIT_EXCEEDED"
    QUERY_TOKEN_LIMIT_EXCEEDED = "QUERY_TOKEN_LIMIT_EXCEEDED"
    INVALID_QUERY_VECTOR = "INVALID_QUERY_VECTOR"
    FILTER_BUDGET_EXCEEDED = "FILTER_BUDGET_EXCEEDED"
    NO_ACTIVE_GENERATION = "NO_ACTIVE_GENERATION"
    ARTIFACT_PIN_MISMATCH = "ARTIFACT_PIN_MISMATCH"
    TARGET_NOT_READABLE = "TARGET_NOT_READABLE"
    SEAL_OR_ROW_PROOF_UNAVAILABLE = "SEAL_OR_ROW_PROOF_UNAVAILABLE"
    SEARCH_INCOMPLETE = "SEARCH_INCOMPLETE"


class RetrievalDiagnosticRecord(Contract):
    """Secret-free, non-echoing typed diagnostic record for local retrieval failures."""

    schema_version: Literal["phase6-retrieval-diagnostic/1.0"] = (
        "phase6-retrieval-diagnostic/1.0"
    )
    code: RetrievalFailureCode
    detail_code: Identifier
    raw_text_echoed: Literal[False] = False


class RetrievalError(KnowledgeContractError):
    """Base fail-closed exception carrying a structured non-echoing diagnostic record."""

    def __init__(
        self,
        code: RetrievalFailureCode,
        detail_code: str,
        message: str | None = None,
    ) -> None:
        self.diagnostic = RetrievalDiagnosticRecord(
            code=code,
            detail_code=detail_code,
        )
        super().__init__(
            message
            if message is not None
            else f"Retrieval rejected [{code.value}] ({detail_code})"
        )


class RetrievalPreconditionError(RetrievalError):
    """Pre-I/O or pre-result refusal outside `RetrievalResultContract` (0 provider RPCs)."""


class SearchIncompleteError(RetrievalError):
    """Typed local zero-hit unproven-completion failure OUTSIDE `RetrievalResultContract` (Rule 3).

    Carries zero evidence value, must never enter a negative cache, and must never
    be coerced into `NO_RELEVANT_HIT`, `EMPTY_CORPUS`, bare `None`, or a truncated non-hit.
    """

    def __init__(
        self,
        *,
        detail_code: str,
        stopped_by_response_limit: bool,
        diagnostics: RetrievalExecutionDiagnostics | None = None,
    ) -> None:
        if type(stopped_by_response_limit) is not bool:  # noqa: E721
            raise ValueError("stopped_by_response_limit must be a strict bool")
        self.stopped_by_response_limit: bool = stopped_by_response_limit
        self.safe_message: Literal[
            "Search stopped before relevance could be determined."
        ] = SEARCH_INCOMPLETE_SAFE_MESSAGE
        self.evidence_value: Literal["NONE"] = "NONE"
        self.negative_cache_allowed: Literal[False] = False
        self.execution_diagnostics: RetrievalExecutionDiagnostics | None = (
            None
            if diagnostics is None
            else _fresh(diagnostics, RetrievalExecutionDiagnostics)
        )
        super().__init__(
            RetrievalFailureCode.SEARCH_INCOMPLETE,
            detail_code,
            message=SEARCH_INCOMPLETE_SAFE_MESSAGE,
        )


# ============================================================================
# ADDITIONAL BOUNDED RETRIEVAL HELPER CONTRACTS (REUSING FROZEN 1.0 CORE)
# ============================================================================


class RetrievalSourceFreshnessRecord(Contract):
    """Use-time source freshness & runbook validity metadata checked at release (D66-06)."""

    schema_version: Literal["phase6-retrieval-source-freshness/1.0"] = (
        "phase6-retrieval-source-freshness/1.0"
    )
    source_id: CanonicalUUID
    document_revision_id: CanonicalUUID
    source_type: KnowledgeSourceType
    is_deleted: StrictBool = False
    available_at_utc: UTC
    reviewed_at_utc: UTC | None = None
    valid_from_utc: UTC | None = None
    valid_until_utc: UTC | None = None
    effective_cutoff_utc: UTC
    use_time_utc: UTC

    @model_validator(mode="after")
    def _check_freshness_invariants(self) -> RetrievalSourceFreshnessRecord:
        if self.effective_cutoff_utc > self.use_time_utc:
            raise ValueError("effective_cutoff_utc cannot exceed use_time_utc")
        if self.is_deleted:
            raise ValueError("Soft-deleted source is ineligible for retrieval disclosure")
        if self.available_at_utc > self.effective_cutoff_utc:
            raise ValueError(
                "Document revision available_at_utc exceeds effective_cutoff_utc"
            )
        if self.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK:
            if (
                self.reviewed_at_utc is None
                or self.valid_from_utc is None
                or self.valid_until_utc is None
            ):
                raise ValueError(
                    "Reviewed runbook requires established reviewed_at_utc, valid_from_utc, and valid_until_utc"
                )
            if self.valid_until_utc < self.valid_from_utc:
                raise ValueError("Runbook valid_until_utc cannot precede valid_from_utc")
            if not (self.valid_from_utc <= self.use_time_utc <= self.valid_until_utc):
                raise ValueError("Reviewed runbook validity interval expired at use time")
            if self.reviewed_at_utc > self.use_time_utc:
                raise ValueError("Runbook reviewed_at_utc cannot be in the future")
            if (self.use_time_utc - self.reviewed_at_utc) > timedelta(
                days=MAX_RUNBOOK_REVIEW_AGE_DAYS
            ):
                raise ValueError(
                    "Reviewed runbook exceeds 365-day review age at use time"
                )
        return self


class RetrievalBudgetSnapshot(Contract):
    """Immutable validated per-search budget envelope reconciled with Task 6.3 policy."""

    schema_version: Literal["phase6-retrieval-budget-snapshot/1.0"] = (
        "phase6-retrieval-budget-snapshot/1.0"
    )
    top_k: Annotated[
        StrictInt, Field(ge=MIN_RETRIEVAL_TOP_K, le=MAX_RETRIEVAL_POLICY_TOP_K)
    ] = DEFAULT_RETRIEVAL_TOP_K
    candidate_cap: Annotated[StrictInt, Field(ge=4, le=MAX_RETRIEVAL_CANDIDATES)] = 20
    max_response_bytes: Annotated[
        StrictInt,
        Field(ge=MIN_RETRIEVAL_SERIALIZED_BYTES, le=MAX_RETRIEVAL_SERIALIZED_BYTES),
    ] = MAX_RETRIEVAL_SERIALIZED_BYTES
    remaining_logical_calls: Annotated[
        StrictInt, Field(ge=1, le=MAX_RETRIEVAL_LOGICAL_CALLS)
    ] = MAX_RETRIEVAL_LOGICAL_CALLS
    remaining_attempts: Annotated[
        StrictInt, Field(ge=1, le=MAX_RETRIEVAL_ATTEMPTS_PER_CALL)
    ] = MAX_RETRIEVAL_ATTEMPTS_PER_CALL
    remaining_pages: Annotated[
        StrictInt, Field(ge=1, le=MAX_RETRIEVAL_PAGES_PER_CALL)
    ] = MAX_RETRIEVAL_PAGES_PER_CALL
    remaining_deadline_ms: Annotated[
        StrictInt, Field(ge=1, le=INVESTIGATION_DEADLINE_MS)
    ] = INVESTIGATION_DEADLINE_MS
    effective_attempt_timeout_ms: Annotated[
        StrictInt, Field(ge=1, le=RETRIEVAL_ATTEMPT_TIMEOUT_MS)
    ] = RETRIEVAL_ATTEMPT_TIMEOUT_MS
    cleanup_grace_ms: Annotated[
        StrictInt, Field(ge=1, le=CLEANUP_GRACE_MS)
    ] = CLEANUP_GRACE_MS

    @model_validator(mode="after")
    def _check_budget_invariants(self) -> RetrievalBudgetSnapshot:
        expected_cap = min(
            self.top_k * RETRIEVAL_CANDIDATE_MULTIPLIER, MAX_RETRIEVAL_CANDIDATES
        )
        if self.candidate_cap != expected_cap:
            raise ValueError(
                f"candidate_cap ({self.candidate_cap}) must equal min(4 * top_k, 40) ({expected_cap})"
            )
        expected_timeout = min(RETRIEVAL_ATTEMPT_TIMEOUT_MS, self.remaining_deadline_ms)
        if self.effective_attempt_timeout_ms > expected_timeout:
            raise ValueError(
                "effective_attempt_timeout_ms cannot exceed min(5000, remaining_deadline_ms)"
            )
        return self


class RetrievalExecutionDiagnostics(Contract):
    """Internal bounded operational diagnostics (NEVER serialized into `RetrievalResultContract`)."""

    schema_version: Literal["phase6-retrieval-execution-diagnostics/1.0"] = (
        "phase6-retrieval-execution-diagnostics/1.0"
    )
    logical_attempts: Annotated[
        StrictInt, Field(ge=0, le=MAX_RETRIEVAL_ATTEMPTS_PER_CALL)
    ] = 0
    provider_search_rpcs: Annotated[
        StrictInt, Field(ge=0, le=MAX_RETRIEVAL_ATTEMPTS_PER_CALL)
    ] = 0
    pages_fetched: Annotated[
        StrictInt, Field(ge=0, le=MAX_RETRIEVAL_PAGES_PER_CALL)
    ] = 0
    embedding_calls: Annotated[StrictInt, Field(ge=0, le=1)] = 0
    pg_transactions: Annotated[StrictInt, Field(ge=0, le=2)] = 0
    pg_queries: Annotated[StrictInt, Field(ge=0, le=2)] = 0
    candidates_scanned: Annotated[
        StrictInt, Field(ge=0, le=MAX_RETRIEVAL_CANDIDATES)
    ] = 0
    provider_transport_bytes: Annotated[
        StrictInt, Field(ge=0, le=MAX_PROVIDER_RAW_BYTES_PER_CALL)
    ] = 0
    serialized_result_bytes: Annotated[
        StrictInt, Field(ge=0, le=MAX_RETRIEVAL_SERIALIZED_BYTES)
    ] = 0
    remaining_deadline_ms: Annotated[
        StrictInt, Field(ge=0, le=INVESTIGATION_DEADLINE_MS)
    ] = INVESTIGATION_DEADLINE_MS
    warm_cold_state: WarmColdState = WarmColdState.UNKNOWN
    activation_epoch: Annotated[StrictInt, Field(ge=1)] | None = None
    activated_at_utc: UTC | None = None
    effective_cutoff_utc: UTC | None = None
    completion_proven: StrictBool = False
    internal_outcome_class: Identifier = "UNCLASSIFIED"
    negative_cache_allowed: StrictBool = False
    extra_classification_calls: Literal[0] = 0

    @model_validator(mode="after")
    def _check_diagnostics_invariants(self) -> RetrievalExecutionDiagnostics:
        if self.internal_outcome_class == "SEARCH_INCOMPLETE" and self.negative_cache_allowed:
            raise ValueError("SEARCH_INCOMPLETE must never set negative_cache_allowed=True")
        if self.pages_fetched > self.provider_search_rpcs:
            raise ValueError("pages_fetched cannot exceed provider_search_rpcs")
        if self.provider_search_rpcs > self.logical_attempts:
            raise ValueError("provider_search_rpcs cannot exceed logical_attempts")
        if self.pages_fetched > self.logical_attempts:
            raise ValueError("pages_fetched cannot exceed logical_attempts")
        if self.candidates_scanned > 0 and self.provider_search_rpcs == 0:
            raise ValueError("candidates_scanned > 0 requires provider_search_rpcs >= 1")
        if self.provider_transport_bytes > 0 and self.provider_search_rpcs == 0:
            raise ValueError(
                "provider_transport_bytes > 0 requires provider_search_rpcs >= 1"
            )
        return self


class RetrievalPrefilterSpec(Contract):
    """Server-constructed typed Milvus prefilter specification (D66-02; never caller-supplied)."""

    schema_version: Literal["phase6-retrieval-prefilter-spec/1.0"] = (
        "phase6-retrieval-prefilter-spec/1.0"
    )
    trusted_tenant_id: CanonicalUUID
    corpus_generation_id: CanonicalUUID
    full_generation_authorized: StrictBool
    eligible_chunk_ids: Annotated[
        tuple[CanonicalUUID, ...], Field(max_length=MAX_PREFILTER_CHUNK_IDS)
    ] = ()
    predicate_expression: str
    predicate_utf8_bytes: Annotated[
        StrictInt, Field(ge=1, le=MAX_PREFILTER_EXPR_BYTES)
    ]

    @field_validator("eligible_chunk_ids")
    @classmethod
    def _unique_sorted_chunk_ids(
        cls, values: tuple[CanonicalUUID, ...]
    ) -> tuple[CanonicalUUID, ...]:
        rendered = [str(v) for v in values]
        if len(rendered) != len(set(rendered)):
            raise ValueError("eligible_chunk_ids must be unique")
        return tuple(sorted(values, key=str))

    @model_validator(mode="after")
    def _check_prefilter_invariants(self) -> RetrievalPrefilterSpec:
        expected_base = (
            f'tenant_id == "{self.trusted_tenant_id}" '
            f'and corpus_generation_id == "{self.corpus_generation_id}"'
        )
        if self.full_generation_authorized:
            if self.eligible_chunk_ids:
                raise ValueError(
                    "full_generation_authorized=True uses constant predicate without explicit chunk_id list"
                )
            expected_expr = expected_base
            if len(expected_expr.encode("utf-8")) > MAX_FULL_GEN_PREDICATE_BYTES:
                raise ValueError("Full-generation predicate exceeds 160-byte cap")
        else:
            if not self.eligible_chunk_ids:
                raise ValueError(
                    "Strict-subset prefilter requires at least one eligible_chunk_id"
                )
            id_list = ",".join(f'"{cid}"' for cid in self.eligible_chunk_ids)
            expected_expr = f"{expected_base} and chunk_id in [{id_list}]"
        actual_bytes = len(expected_expr.encode("utf-8"))
        if self.predicate_expression != expected_expr:
            raise ValueError(
                "predicate_expression does not match canonical server-derived predicate"
            )
        if self.predicate_utf8_bytes != actual_bytes:
            raise ValueError("predicate_utf8_bytes mismatches UTF-8 byte length")
        return self


_HELPER_LIMITS: dict[type[Contract], int] = {
    RetrievalDiagnosticRecord: 4_096,
    RetrievalSourceFreshnessRecord: 8_192,
    RetrievalBudgetSnapshot: 4_096,
    RetrievalExecutionDiagnostics: 8_192,
    RetrievalPrefilterSpec: _MAX_HELPER_CONTRACT_BYTES,
}


def serialize_retrieval_helper_contract(value: Contract) -> bytes:
    """Revalidate and canonically serialize a C1 retrieval helper contract."""
    cls = type(value)
    if cls not in _HELPER_LIMITS:
        raise KnowledgeSerializationError("Unsupported retrieval helper contract type")
    try:
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            fresh = _fresh(value, cls)
            return _canonical_bytes(fresh.model_dump(mode="json"), _HELPER_LIMITS[cls])
    except BlastRadiusLimitError as exc:
        raise KnowledgeLimitError("Retrieval helper contract exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, KnowledgeLimitError):
            raise
        raise KnowledgeSerializationError("Invalid retrieval helper contract") from exc


def deserialize_retrieval_helper_contract(
    raw: bytes, cls: type[Contract]
) -> Any:
    """Decode and strictly revalidate canonical UTF-8 JSON bytes for a C1 helper contract."""
    if cls not in _HELPER_LIMITS or type(raw) is not bytes:  # noqa: E721
        raise KnowledgeSerializationError("Unsupported retrieval helper wire type")
    try:
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            payload = _decode_object(raw, _HELPER_LIMITS[cls])
            model = cls.model_validate_json(
                _canonical_bytes(payload, _HELPER_LIMITS[cls])
            )
            serialize_retrieval_helper_contract(model)
            return model
    except BlastRadiusLimitError as exc:
        raise KnowledgeLimitError("Retrieval helper payload exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, KnowledgeLimitError):
            raise
        raise KnowledgeSerializationError("Invalid retrieval helper wire payload") from exc


# ============================================================================
# PRE-I/O REQUEST, SCOPE, VECTOR & SCORE VALIDATION (D66-01..D66-08)
# ============================================================================


def _scan_forbidden_caller_override_keys(node: Any) -> str | None:
    if isinstance(node, Mapping):
        for key, val in node.items():
            if type(key) is not str:  # noqa: E721
                return "NON_STRING_KEY"
            normalized = key.strip().lower()
            if normalized in FORBIDDEN_CALLER_OVERRIDE_KEYS:
                return normalized
            nested = _scan_forbidden_caller_override_keys(val)
            if nested is not None:
                return nested
    elif isinstance(node, (list, tuple)):
        for item in node:
            nested = _scan_forbidden_caller_override_keys(item)
            if nested is not None:
                return nested
    return None


def _screen_query_text_pre_io(query_text: str, policy: KnowledgePolicyConfig) -> None:
    if type(query_text) is not str:  # noqa: E721
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "QUERY_TEXT_NOT_STR"
        )
    if query_text.startswith("\ufeff"):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "QUERY_UTF8_BOM_FORBIDDEN"
        )
    if len(query_text) > policy.ingestion.max_query_chars:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.QUERY_SIZE_LIMIT_EXCEEDED,
            "QUERY_CHARS_LIMIT_EXCEEDED",
        )
    try:
        encoded = query_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "QUERY_INVALID_UTF8"
        ) from exc
    if len(encoded) == 0 or not query_text.strip():
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "QUERY_EMPTY_OR_BLANK"
        )
    if len(encoded) > MAX_RETRIEVAL_QUERY_UTF8_BYTES:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.QUERY_SIZE_LIMIT_EXCEEDED,
            "QUERY_UTF8_BYTES_LIMIT_EXCEEDED",
        )
    norm = unicodedata.normalize("NFC", query_text)
    if any(
        ord(ch) < 32
        or 127 <= ord(ch) <= 159
        or unicodedata.category(ch) in {"Cf", "Zl", "Zp"}
        for ch in norm
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "QUERY_FORBIDDEN_CONTROL_CHAR"
        )
    if has_private_key_boundary_marker(norm):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.TRUTH_ISOLATION_VIOLATION,
            "QUERY_PRIVATE_KEY_BOUNDARY",
        )
    if contains_unsafe_rca_text(norm) is not None:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.TRUTH_ISOLATION_VIOLATION,
            "QUERY_UNSAFE_SECRET_OR_PATTERN",
        )
    try:
        assert_clean_runtime_tool_arguments(
            {
                "tool_name": AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE.value,
                "query_parameters": {"query_text": norm},
            }
        )
    except TruthIsolationViolation as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.TRUTH_ISOLATION_VIOLATION,
            "QUERY_TRUTH_CANARY_OR_INJECTION",
        ) from exc


def validate_raw_retrieval_request_payload(
    raw_or_request: bytes | Mapping[str, Any] | RetrievalRequestContract,
    *,
    policy: KnowledgePolicyConfig | None = None,
) -> RetrievalRequestContract:
    """Fail-closed pre-I/O validator for raw bytes, mappings, or preconstructed requests.

    Rejects unknown fields, duplicate JSON keys, forged objects, caller-supplied filter
    expressions / collection selectors, non-finite numbers, oversized queries/budgets,
    and truth-isolation canaries before any embedding or provider I/O.
    """
    cfg = (
        default_knowledge_policy_config()
        if policy is None
        else validate_knowledge_policy_before_execution(policy)
    )

    if type(raw_or_request) is bytes:  # noqa: E721
        if len(raw_or_request) > MAX_RETRIEVAL_REQUEST_BYTES:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.QUERY_SIZE_LIMIT_EXCEEDED,
                "REQUEST_BYTES_EXCEEDED",
            )
        try:
            decoded_obj = _decode_object(raw_or_request, MAX_RETRIEVAL_REQUEST_BYTES)
        except BlastRadiusLimitError as exc:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.QUERY_SIZE_LIMIT_EXCEEDED,
                "REQUEST_BYTES_EXCEEDED",
            ) from exc
        except Exception as exc:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED, "REQUEST_JSON_DECODE_FAILED"
            ) from exc
        bad_key = _scan_forbidden_caller_override_keys(decoded_obj)
        if bad_key is not None:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.CALLER_OVERRIDE_FORBIDDEN,
                f"FORBIDDEN_CALLER_KEY_{bad_key.upper()}",
            )
        if isinstance(decoded_obj, Mapping) and type(decoded_obj.get("query_text")) is str:  # noqa: E721
            _screen_query_text_pre_io(decoded_obj["query_text"], cfg)
        try:
            req = deserialize_knowledge_contract(raw_or_request, RetrievalRequestContract)
        except KnowledgeLimitError as exc:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.QUERY_SIZE_LIMIT_EXCEEDED,
                "REQUEST_BYTES_EXCEEDED",
            ) from exc
        except Exception as exc:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED, "REQUEST_SCHEMA_INVALID"
            ) from exc
    elif isinstance(raw_or_request, Mapping):
        bad_key = _scan_forbidden_caller_override_keys(raw_or_request)
        if bad_key is not None:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.CALLER_OVERRIDE_FORBIDDEN,
                f"FORBIDDEN_CALLER_KEY_{bad_key.upper()}",
            )
        if type(raw_or_request.get("query_text")) is str:  # noqa: E721
            _screen_query_text_pre_io(raw_or_request["query_text"], cfg)
        try:
            with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
                raw_bytes = _canonical_bytes(
                    dict(raw_or_request), MAX_RETRIEVAL_REQUEST_BYTES
                )
            req = deserialize_knowledge_contract(raw_bytes, RetrievalRequestContract)
        except (BlastRadiusLimitError, KnowledgeLimitError) as exc:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.QUERY_SIZE_LIMIT_EXCEEDED,
                "REQUEST_BYTES_EXCEEDED",
            ) from exc
        except Exception as exc:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED, "REQUEST_MAPPING_INVALID"
            ) from exc
    elif type(raw_or_request) is RetrievalRequestContract:
        # Always re-validate detached copy + canonical roundtrip to defeat model_construct forgery
        try:
            raw_bytes = serialize_knowledge_contract(raw_or_request)
            req = deserialize_knowledge_contract(raw_bytes, RetrievalRequestContract)
        except KnowledgeLimitError as exc:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.QUERY_SIZE_LIMIT_EXCEEDED,
                "REQUEST_BYTES_EXCEEDED",
            ) from exc
        except Exception as exc:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED, "FORGED_REQUEST_REJECTED"
            ) from exc
    else:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "UNSUPPORTED_REQUEST_TYPE"
        )

    _screen_query_text_pre_io(req.query_text, cfg)

    try:
        verify_knowledge_policy_contract_compatibility(cfg, retrieval_request=req)
    except KnowledgeBindingError as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "REQUEST_POLICY_INCOMPATIBLE"
        ) from exc

    return req


def validate_retrieval_request_against_principal(
    request: RetrievalRequestContract,
    *,
    principal: TrustedPhase6Principal,
    verifier: Phase6AuthorizationVerifier,
    deployment_environment: str,
    authorized_source_types: Sequence[KnowledgeSourceType],
    policy: KnowledgePolicyConfig | None = None,
) -> RetrievalRequestContract:
    """Enforce `D66-01` server principal, `KB_SEARCH`, tenant, environment, and no-widening checks."""
    if type(deployment_environment) is not str or not deployment_environment.strip():  # noqa: E721
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "DEPLOYMENT_ENVIRONMENT_UNCONFIGURED"
        )
    try:
        verified_principal = authorize_phase6_principal(
            principal,
            required_capability=Phase6Capability.KB_SEARCH,
            verifier=verifier,
        )
    except (Phase6AuthorizationError, Exception) as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "PRINCIPAL_AUTHORIZATION_DENIED"
        ) from exc

    req = validate_raw_retrieval_request_payload(request, policy=policy)

    if req.scope.trusted_tenant_id != verified_principal.trusted_tenant_id:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "TENANT_SCOPE_MISMATCH"
        )
    if verified_principal.trusted_environment != deployment_environment:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "PRINCIPAL_ENVIRONMENT_MISMATCH"
        )
    if (
        req.scope.trusted_environment is not None
        and req.scope.trusted_environment != verified_principal.trusted_environment
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "REQUEST_ENVIRONMENT_MISMATCH"
        )

    if isinstance(authorized_source_types, (str, bytes)):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "INVALID_AUTHORIZED_SOURCE_TYPES"
        )
    allowed_set: set[KnowledgeSourceType] = set()
    for st in authorized_source_types:
        if type(st) is not KnowledgeSourceType:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.SCOPE_DENIED, "INVALID_AUTHORIZED_SOURCE_TYPES"
            )
        allowed_set.add(st)
    if not allowed_set:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "EMPTY_AUTHORIZED_SOURCE_TYPES"
        )
    if not set(req.scope.allowed_source_types).issubset(allowed_set):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "CALLER_SOURCE_TYPE_WIDENING"
        )

    return req


def validate_query_vector_pre_search(
    vector: Sequence[float],
    *,
    policy: KnowledgePolicyConfig | None = None,
) -> tuple[tuple[float, ...], bytes, str]:
    """Validate finite 1,024-d float32 LE unit-L2 query vector before Milvus search (D66-03)."""
    cfg = (
        default_knowledge_policy_config()
        if policy is None
        else validate_knowledge_policy_before_execution(policy)
    )
    dim = cfg.embedding.dimension
    if isinstance(vector, (str, bytes)) or not isinstance(vector, Sequence):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.INVALID_QUERY_VECTOR, "VECTOR_NOT_SEQUENCE"
        )
    if len(vector) != dim:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.INVALID_QUERY_VECTOR, "VECTOR_DIMENSION_MISMATCH"
        )

    packed: list[bytes] = []
    f32_vals: list[float] = []
    for elem in vector:
        if isinstance(elem, bool) or not isinstance(elem, (int, float)):
            raise RetrievalPreconditionError(
                RetrievalFailureCode.INVALID_QUERY_VECTOR,
                "VECTOR_ELEMENT_NON_NUMERIC_OR_BOOL",
            )
        fval = float(elem)
        if not math.isfinite(fval):
            raise RetrievalPreconditionError(
                RetrievalFailureCode.INVALID_QUERY_VECTOR, "VECTOR_ELEMENT_NONFINITE"
            )
        try:
            raw_b = struct.pack("<f", fval)
        except OverflowError as exc:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.INVALID_QUERY_VECTOR, "VECTOR_FLOAT32_OVERFLOW"
            ) from exc
        if raw_b == _NEGATIVE_ZERO_F32_BYTES:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.INVALID_QUERY_VECTOR,
                "VECTOR_NONCANONICAL_NEGATIVE_ZERO",
            )
        f32 = struct.unpack("<f", raw_b)[0]
        if not math.isfinite(f32):
            raise RetrievalPreconditionError(
                RetrievalFailureCode.INVALID_QUERY_VECTOR,
                "VECTOR_NONFINITE_AFTER_FP32",
            )
        packed.append(raw_b)
        f32_vals.append(f32)

    try:
        verify_l2_unit_norm(f32_vals, cfg)
    except KnowledgeConfigError as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.INVALID_QUERY_VECTOR,
            "VECTOR_L2_NORM_OUT_OF_TOLERANCE",
        ) from exc

    raw_bytes = b"".join(packed)
    return tuple(f32_vals), raw_bytes, hashlib.sha256(raw_bytes).hexdigest()


def validate_raw_cosine_and_map_score(
    raw_distance: Any,
    *,
    distance_metric: DistanceMetric = DistanceMetric.COSINE,
) -> tuple[Decimal, Decimal]:
    """Validate raw COSINE score in [-1, 1] and map via `(c + 1) / 2`, ROUND_HALF_EVEN 4dp (D66-07)."""
    if distance_metric != DistanceMetric.COSINE:
        raise KnowledgeBindingError("Only COSINE distance metric is permitted")
    if raw_distance is None or isinstance(raw_distance, bool):
        raise KnowledgeBindingError("Absent or boolean raw_distance is forbidden")

    if type(raw_distance) is Decimal:
        raw_dec = raw_distance
    elif type(raw_distance) is int:  # noqa: E721
        raw_dec = Decimal(raw_distance)
    elif type(raw_distance) is float:  # noqa: E721
        if not math.isfinite(raw_distance):
            raise KnowledgeBindingError("Non-finite float raw_distance is forbidden")
        if raw_distance == 0.0 and math.copysign(1.0, raw_distance) < 0:
            raise KnowledgeBindingError("Negative zero float raw_distance is forbidden")
        raw_dec = Decimal(str(raw_distance))
    elif type(raw_distance) is str:  # noqa: E721
        stripped = raw_distance.strip()
        if not stripped or stripped != raw_distance:
            raise KnowledgeBindingError("Padded or empty raw_distance string is forbidden")
        try:
            raw_dec = Decimal(raw_distance)
        except InvalidOperation as exc:
            raise KnowledgeBindingError("Malformed decimal raw_distance string") from exc
    else:
        raise KnowledgeBindingError("Unsupported raw_distance type")

    try:
        mapped = map_cosine_to_unit_score(raw_dec)
    except KnowledgeConfigError as exc:
        raise KnowledgeBindingError(str(exc)) from exc
    return raw_dec, mapped


def validate_source_freshness(
    record: RetrievalSourceFreshnessRecord,
) -> RetrievalSourceFreshnessRecord:
    """Revalidate a source freshness & runbook validity record fail-closed."""
    if type(record) is not RetrievalSourceFreshnessRecord:
        raise KnowledgeBindingError("Exact RetrievalSourceFreshnessRecord required")
    raw = serialize_retrieval_helper_contract(record)
    validated: RetrievalSourceFreshnessRecord = deserialize_retrieval_helper_contract(
        raw, RetrievalSourceFreshnessRecord
    )
    return validated


def build_server_prefilter_spec(
    *,
    trusted_tenant_id: UUID,
    corpus_generation_id: UUID,
    generation_eligible_chunk_count: int,
    authorized_chunk_ids: Sequence[UUID],
) -> RetrievalPrefilterSpec:
    """Build bounded server-derived Milvus predicate or fail closed if `> 1,024` strict subset (D66-02)."""
    if type(trusted_tenant_id) is not UUID or type(corpus_generation_id) is not UUID:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "PREFILTER_INVALID_UUID"
        )
    if (
        isinstance(generation_eligible_chunk_count, bool)
        or not isinstance(generation_eligible_chunk_count, int)
        or generation_eligible_chunk_count < 1
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "PREFILTER_INVALID_GEN_CHUNK_COUNT"
        )

    unique_ids: list[UUID] = []
    seen: set[str] = set()
    for cid in authorized_chunk_ids:
        if type(cid) is not UUID:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED, "PREFILTER_INVALID_CHUNK_UUID"
            )
        s = str(cid)
        if s not in seen:
            seen.add(s)
            unique_ids.append(cid)

    if len(unique_ids) == 0:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "PREFILTER_EMPTY_ELIGIBLE_SET"
        )
    if len(unique_ids) > generation_eligible_chunk_count:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED,
            "PREFILTER_EXCEEDS_GENERATION_CHUNK_COUNT",
        )

    base = (
        f'tenant_id == "{trusted_tenant_id}" '
        f'and corpus_generation_id == "{corpus_generation_id}"'
    )
    if len(unique_ids) == generation_eligible_chunk_count:
        expr = base
        expr_bytes = len(expr.encode("utf-8"))
        if expr_bytes > MAX_FULL_GEN_PREDICATE_BYTES:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.FILTER_BUDGET_EXCEEDED,
                "FULL_GEN_PREDICATE_BYTES_EXCEEDED",
            )
        return RetrievalPrefilterSpec(
            trusted_tenant_id=trusted_tenant_id,
            corpus_generation_id=corpus_generation_id,
            full_generation_authorized=True,
            eligible_chunk_ids=(),
            predicate_expression=expr,
            predicate_utf8_bytes=expr_bytes,
        )

    if len(unique_ids) > MAX_PREFILTER_CHUNK_IDS:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.FILTER_BUDGET_EXCEEDED,
            "PREFILTER_CHUNK_ID_LIMIT_EXCEEDED",
        )
    sorted_ids = tuple(sorted(unique_ids, key=str))
    id_list = ",".join(f'"{cid}"' for cid in sorted_ids)
    expr = f"{base} and chunk_id in [{id_list}]"
    expr_bytes = len(expr.encode("utf-8"))
    if expr_bytes > MAX_PREFILTER_EXPR_BYTES:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.FILTER_BUDGET_EXCEEDED,
            "PREFILTER_EXPRESSION_BYTES_EXCEEDED",
        )
    return RetrievalPrefilterSpec(
        trusted_tenant_id=trusted_tenant_id,
        corpus_generation_id=corpus_generation_id,
        full_generation_authorized=False,
        eligible_chunk_ids=sorted_ids,
        predicate_expression=expr,
        predicate_utf8_bytes=expr_bytes,
    )


# ============================================================================
# RESULT VALIDATION, NON-LEAKING EXCLUSIONS, RESPONSE FITTING & ZERO-HIT (C1)
# ============================================================================


def _assert_non_leaking_public_exclusions(
    excluded_reason_counts: tuple[ExcludedHitCount, ...],
) -> None:
    for item in excluded_reason_counts:
        if item.reason not in PUBLIC_SAFE_EXCLUDED_REASONS:
            raise KnowledgeBindingError(
                f"Private/security exclusion reason {item.reason.value} cannot be exposed in public excluded_reason_counts"
            )


def validate_and_serialize_retrieval_result(
    result: RetrievalResultContract,
    *,
    request: RetrievalRequestContract,
    active_generation: CorpusGenerationContract,
    policy: KnowledgePolicyConfig | None = None,
    require_non_leaking_exclusions: bool = True,
) -> bytes:
    """Revalidate a `RetrievalResultContract` against request, generation, policy, and byte caps."""
    if type(result) is not RetrievalResultContract:
        raise KnowledgeSerializationError("Exact RetrievalResultContract required")
    cfg = (
        default_knowledge_policy_config()
        if policy is None
        else validate_knowledge_policy_before_execution(policy)
    )
    req = validate_raw_retrieval_request_payload(request, policy=cfg)

    # Revalidate detached copy + canonical bytes first (defeats model_construct forgery)
    raw_bytes = serialize_knowledge_contract(result)
    fresh_res = deserialize_knowledge_contract(raw_bytes, RetrievalResultContract)

    if require_non_leaking_exclusions:
        _assert_non_leaking_public_exclusions(fresh_res.excluded_reason_counts)

    verify_retrieval_corpus_compatibility(
        req, fresh_res, active_generation=active_generation
    )
    verify_knowledge_policy_contract_compatibility(
        cfg,
        corpus_generation=(
            None
            if fresh_res.disposition == RetrievalDisposition.STALE_GENERATION
            else active_generation
        ),
        retrieval_request=req,
        retrieval_result=fresh_res,
    )

    effective_byte_cap = min(req.max_response_bytes, cfg.retrieval.max_response_bytes)
    if len(raw_bytes) > effective_byte_cap:
        raise KnowledgeLimitError(
            f"Serialized retrieval result ({len(raw_bytes)} B) exceeds effective cap ({effective_byte_cap} B)"
        )
    return raw_bytes


def deserialize_and_verify_retrieval_result(
    raw: bytes,
    *,
    request: RetrievalRequestContract,
    active_generation: CorpusGenerationContract,
    policy: KnowledgePolicyConfig | None = None,
    require_non_leaking_exclusions: bool = True,
) -> RetrievalResultContract:
    """Decode canonical UTF-8 JSON bytes and enforce full C1 retrieval invariants."""
    decoded = deserialize_knowledge_contract(raw, RetrievalResultContract)
    validate_and_serialize_retrieval_result(
        decoded,
        request=request,
        active_generation=active_generation,
        policy=policy,
        require_non_leaking_exclusions=require_non_leaking_exclusions,
    )
    return decoded


def fit_hits_to_response_budget(
    hits: Sequence[RetrievalHitContract],
    *,
    request: RetrievalRequestContract,
    active_generation: CorpusGenerationContract,
    warm_cold_state: WarmColdState,
    attempt_count: int,
    query_elapsed_ms: Decimal,
    queried_at: datetime,
    base_excluded_counts: Mapping[ExcludedHitReason, int] | None = None,
    other_truncation_reason: TruncationReason | None = None,
    diagnostics: RetrievalExecutionDiagnostics | None = None,
    max_response_bytes_override: int | None = None,
    policy: KnowledgePolicyConfig | None = None,
) -> tuple[RetrievalResultContract, bytes]:
    """Pack verified, canonically ordered hits into `min(req.max_response_bytes, 65536)` without cutting citations.

    If even the first complete citation cannot fit, raises `SearchIncompleteError(stopped_by_response_limit=True)`
    outside `RetrievalResultContract` (Rule 2 & Rule 3).
    """
    cfg = (
        default_knowledge_policy_config()
        if policy is None
        else validate_knowledge_policy_before_execution(policy)
    )
    req = validate_raw_retrieval_request_payload(request, policy=cfg)
    effective_cap = min(req.max_response_bytes, cfg.retrieval.max_response_bytes)
    if max_response_bytes_override is not None:
        if (
            isinstance(max_response_bytes_override, bool)
            or not isinstance(max_response_bytes_override, int)
            or max_response_bytes_override < MIN_RETRIEVAL_SERIALIZED_BYTES
        ):
            raise BudgetExhaustedError(
                BudgetExhaustionReason.INVESTIGATION_BYTE_BUDGET_EXHAUSTED,
                detail_code="EFFECTIVE_MAX_RESPONSE_BYTES_BELOW_MINIMUM",
            )
        effective_cap = min(effective_cap, max_response_bytes_override)

    if not hits:
        raise ValueError("fit_hits_to_response_budget requires at least one verified hit")

    # Sort deterministically using policy tie keys and re-rank contiguously 1..n
    ordered = sorted(
        (_fresh(h, RetrievalHitContract) for h in hits),
        key=retrieval_hit_sort_key,
    )
    top_k_truncated = len(ordered) > req.top_k
    candidate_hits = ordered[: req.top_k]

    safe_counts: dict[ExcludedHitReason, int] = {}
    if base_excluded_counts:
        for reason, cnt in base_excluded_counts.items():
            if reason not in PUBLIC_SAFE_EXCLUDED_REASONS:
                raise KnowledgeBindingError(
                    f"Private exclusion reason {reason.value} cannot enter public result counts"
                )
            if isinstance(cnt, bool) or not isinstance(cnt, int) or cnt < 1:
                raise KnowledgeBindingError("Excluded hit count must be a positive int")
            safe_counts[reason] = cnt

    def _build(
        selected: list[RetrievalHitContract],
        dropped_for_bytes: int,
    ) -> tuple[RetrievalResultContract, bytes]:
        counts = dict(safe_counts)
        if dropped_for_bytes > 0:
            counts[ExcludedHitReason.BYTE_BUDGET_TRUNCATED] = (
                counts.get(ExcludedHitReason.BYTE_BUDGET_TRUNCATED, 0)
                + dropped_for_bytes
            )
            truncated = True
            trunc_reason: TruncationReason | None = TruncationReason.BYTE_BUDGET_LIMIT
        elif top_k_truncated:
            truncated = True
            trunc_reason = TruncationReason.TOP_K_LIMIT
        elif other_truncation_reason is not None:
            truncated = True
            trunc_reason = other_truncation_reason
        else:
            truncated = False
            trunc_reason = None

        ranked = tuple(
            RetrievalHitContract(
                rank=idx,
                citation=h.citation,
                similarity_score=h.similarity_score,
                distance_metric=h.distance_metric,
                raw_distance=h.raw_distance,
            )
            for idx, h in enumerate(selected, start=1)
        )
        excl_tuple = tuple(
            ExcludedHitCount(reason=r, count=c)
            for r, c in sorted(counts.items(), key=lambda kv: kv[0].value)
        )
        res = RetrievalResultContract(
            request_id=req.request_id,
            trusted_tenant_id=req.scope.trusted_tenant_id,
            corpus_generation_id=active_generation.corpus_generation_id,
            corpus_manifest_fingerprint=active_generation.corpus_manifest_fingerprint,
            embedding_model_id=active_generation.embedding_model_id,
            embedding_artifact_sha256=active_generation.embedding_artifact_sha256,
            embedding_dimension=active_generation.embedding_dimension,
            index_config_fingerprint=active_generation.index_config_fingerprint,
            disposition=RetrievalDisposition.HIT,
            hits=ranked,
            excluded_reason_counts=excl_tuple,
            truncated=truncated,
            truncation_reason=trunc_reason,
            warm_cold_state=warm_cold_state,
            attempt_count=attempt_count,
            query_elapsed_ms=query_elapsed_ms,
            queried_at=queried_at,
        )
        return res, serialize_knowledge_contract(res)

    # Greedily admit complete hits while canonical serialized bytes <= effective_cap
    admitted: list[RetrievalHitContract] = []
    best_pair: tuple[RetrievalResultContract, bytes] | None = None
    for idx, hit in enumerate(candidate_hits):
        trial = [*admitted, hit]
        remaining_after = len(candidate_hits) - (idx + 1)
        # First check exact fit assuming remaining hits are dropped for bytes if needed
        res_exact, raw_exact = _build(trial, dropped_for_bytes=0 if remaining_after == 0 else remaining_after)
        if len(raw_exact) <= effective_cap:
            admitted = trial
            best_pair = (res_exact, raw_exact)
        else:
            # Cannot fit this complete citation; stop admitting further hits (preserving canonical rank prefix)
            break

    if best_pair is None:
        # Even the first complete citation exceeded effective_cap -> Rule 3 SEARCH_INCOMPLETE
        raise SearchIncompleteError(
            detail_code="FIRST_CITATION_EXCEEDS_RESPONSE_BYTE_CAP",
            stopped_by_response_limit=True,
            diagnostics=diagnostics,
        )

    final_res, final_raw = _build(
        admitted, dropped_for_bytes=len(candidate_hits) - len(admitted)
    )
    # Re-verify full contract + policy + effective byte cap
    verified_raw = validate_and_serialize_retrieval_result(
        final_res,
        request=req,
        active_generation=active_generation,
        policy=cfg,
    )
    if verified_raw != final_raw:
        raise KnowledgeSerializationError(
            "Canonical serialization mismatch during response budget fitting"
        )
    if len(verified_raw) > effective_cap:
        raise KnowledgeLimitError(
            f"Serialized retrieval result ({len(verified_raw)} B) exceeds effective cap ({effective_cap} B)"
        )
    return final_res, verified_raw


def classify_zero_hit_outcome(
    *,
    active_generation_empty: bool,
    completion_proven: bool,
    can_advance_same_scope: bool,
    stopped_by_response_limit: bool,
    diagnostics: RetrievalExecutionDiagnostics | None = None,
) -> RetrievalDisposition | Literal["CONTINUE"]:
    """Evaluate the frozen Rule 3 zero-hit state machine (zero extra provider/DB/embed calls)."""
    if active_generation_empty:
        return RetrievalDisposition.EMPTY_CORPUS
    if completion_proven:
        return RetrievalDisposition.NO_RELEVANT_HIT
    if can_advance_same_scope:
        return "CONTINUE"
    raise SearchIncompleteError(
        detail_code=(
            "RESPONSE_LIMIT_EXHAUSTED_WITHOUT_COMPLETION"
            if stopped_by_response_limit
            else "SEARCH_STOPPED_WITHOUT_COMPLETION_PROOF"
        ),
        stopped_by_response_limit=stopped_by_response_limit,
        diagnostics=diagnostics,
    )


def map_retrieval_outcome_to_advisory_tool_result(
    outcome: RetrievalResultContract | SearchIncompleteError,
    *,
    tool_call_id: UUID,
    tool_attempt_id: UUID,
    thread_id: UUID,
    investigation_id: UUID,
    trusted_tenant_id: UUID,
    trusted_environment: str,
    queried_at_utc: datetime,
) -> ToolCallResultContract:
    """Advisory Task 6.8 boundary mapping preserving frozen `phase6-tool-call-result/1.0` invariants.

    - Real attempt stopped by response limit (`SearchIncompleteError(stopped_by_response_limit=True)`)
      maps to `FAILED` + `RESPONSE_LIMIT_EXCEEDED`, `captured_values=()`, `native_source_refs=()`,
      `missing_reason=None`, `truncated=False`, `truncation_reason=None`.
    - Non-limit `SearchIncompleteError` is re-raised to block unreviewed boundary exposure.
    - Non-HIT retrieval outcomes never emit fabricated citations or observed values.
    """
    if type(trusted_tenant_id) is not UUID:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "TOOL_BOUNDARY_INVALID_TENANT_ID"
        )
    if isinstance(outcome, SearchIncompleteError):
        if not outcome.stopped_by_response_limit:
            raise outcome
        return ToolCallResultContract(
            tool_call_id=tool_call_id,
            tool_attempt_id=tool_attempt_id,
            thread_id=thread_id,
            investigation_id=investigation_id,
            tool_name=AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE,
            trusted_tenant_id=trusted_tenant_id,
            trusted_environment=trusted_environment,
            status=ToolResultStatus.FAILED,
            evidence_authority=ToolEvidenceAuthority.HISTORICAL_ANALOGY,
            native_source_refs=(),
            captured_values=(),
            event_time_utc=None,
            queried_at_utc=queried_at_utc,
            freshness_seconds=None,
            truncated=False,
            truncation_reason=None,
            missing_reason=None,
            failure_code=ToolFailureCode.RESPONSE_LIMIT_EXCEEDED,
            failure_summary=SEARCH_INCOMPLETE_SAFE_MESSAGE,
        )

    res = _fresh(outcome, RetrievalResultContract)
    if res.trusted_tenant_id != trusted_tenant_id:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "TOOL_BOUNDARY_TENANT_MISMATCH"
        )
    if any(hit.citation.tenant_id != trusted_tenant_id for hit in res.hits):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "TOOL_BOUNDARY_HIT_TENANT_MISMATCH"
        )
    if res.disposition in (
        RetrievalDisposition.EMPTY_CORPUS,
        RetrievalDisposition.NO_RELEVANT_HIT,
    ):
        return ToolCallResultContract(
            tool_call_id=tool_call_id,
            tool_attempt_id=tool_attempt_id,
            thread_id=thread_id,
            investigation_id=investigation_id,
            tool_name=AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE,
            trusted_tenant_id=trusted_tenant_id,
            trusted_environment=trusted_environment,
            status=ToolResultStatus.MISSING,
            evidence_authority=ToolEvidenceAuthority.HISTORICAL_ANALOGY,
            native_source_refs=(),
            captured_values=(),
            event_time_utc=None,
            queried_at_utc=queried_at_utc,
            freshness_seconds=None,
            truncated=False,
            truncation_reason=None,
            missing_reason=MissingReason.NOT_OBSERVED,
            failure_code=None,
            failure_summary=None,
        )

    failure_map: dict[RetrievalDisposition, tuple[ToolFailureCode, str]] = {
        RetrievalDisposition.PROVIDER_TIMEOUT: (
            ToolFailureCode.TIMEOUT,
            "Knowledge search timed out within permitted attempt budget.",
        ),
        RetrievalDisposition.PROVIDER_UNAVAILABLE: (
            ToolFailureCode.PROVIDER_UNAVAILABLE,
            "Knowledge search provider is currently unavailable.",
        ),
        RetrievalDisposition.INVALID_RESPONSE: (
            ToolFailureCode.INVALID_RESPONSE,
            "Knowledge search received an invalid provider response.",
        ),
    }
    if res.disposition in failure_map:
        code, summary = failure_map[res.disposition]
        return ToolCallResultContract(
            tool_call_id=tool_call_id,
            tool_attempt_id=tool_attempt_id,
            thread_id=thread_id,
            investigation_id=investigation_id,
            tool_name=AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE,
            trusted_tenant_id=trusted_tenant_id,
            trusted_environment=trusted_environment,
            status=ToolResultStatus.FAILED,
            evidence_authority=ToolEvidenceAuthority.HISTORICAL_ANALOGY,
            native_source_refs=(),
            captured_values=(),
            event_time_utc=None,
            queried_at_utc=queried_at_utc,
            freshness_seconds=None,
            truncated=False,
            truncation_reason=None,
            missing_reason=None,
            failure_code=code,
            failure_summary=summary,
        )

    raise RetrievalPreconditionError(
        RetrievalFailureCode.VALIDATION_FAILED,
        f"UNMAPPED_TOOL_BOUNDARY_DISPOSITION_{res.disposition.value}",
    )


# ============================================================================
# TASK 6.6-Q1: TRUSTED QUERY CONSTRUCTION, ENCODING & SHARED MONOTONIC BUDGET
# ============================================================================

MAX_RETRY_BACKOFF_MS: int = 2_000
MAX_TOTAL_BACKOFF_MS: int = 10_000
MAX_INVESTIGATION_TOOL_RESPONSE_BYTES: int = 524_288
MAX_ITEMS_PER_PAGE: int = 50
MAX_ITEMS_PER_LOGICAL_CALL: int = 100


class BudgetExhaustionReason(StrEnum):
    """Closed monotonic budget exhaustion / protocol violation codes for Q1."""

    DEADLINE_EXHAUSTED = "DEADLINE_EXHAUSTED"
    ATTEMPT_BUDGET_EXHAUSTED = "ATTEMPT_BUDGET_EXHAUSTED"
    PAGE_BUDGET_EXHAUSTED = "PAGE_BUDGET_EXHAUSTED"
    CANDIDATE_BUDGET_EXHAUSTED = "CANDIDATE_BUDGET_EXHAUSTED"
    TRANSPORT_BYTE_BUDGET_EXHAUSTED = "TRANSPORT_BYTE_BUDGET_EXHAUSTED"
    RESPONSE_BYTE_BUDGET_EXHAUSTED = "RESPONSE_BYTE_BUDGET_EXHAUSTED"
    INVESTIGATION_BYTE_BUDGET_EXHAUSTED = "INVESTIGATION_BYTE_BUDGET_EXHAUSTED"
    BACKOFF_BUDGET_EXHAUSTED = "BACKOFF_BUDGET_EXHAUSTED"
    EMBEDDING_REUSE_REQUIRED = "EMBEDDING_REUSE_REQUIRED"
    PG_READ_BUDGET_EXHAUSTED = "PG_READ_BUDGET_EXHAUSTED"
    CLEANUP_GRACE_ACTIVE = "CLEANUP_GRACE_ACTIVE"
    REPEATED_CURSOR = "REPEATED_CURSOR"
    PLAN_FINGERPRINT_MISMATCH = "PLAN_FINGERPRINT_MISMATCH"
    MONOTONIC_CLOCK_REGRESSION = "MONOTONIC_CLOCK_REGRESSION"


class BudgetExhaustedError(RetrievalError):
    """Raised before any disallowed provider, embedding, retry, or metadata call."""

    def __init__(
        self,
        reason: BudgetExhaustionReason,
        *,
        detail_code: str | None = None,
    ) -> None:
        self.reason = reason
        super().__init__(
            RetrievalFailureCode.VALIDATION_FAILED,
            detail_code if detail_code is not None else reason.value,
        )


class StaleGenerationPrecheckError(RetrievalError):
    """Raised pre-search when requested generation mismatches or is superseded vs ACTIVE."""

    def __init__(
        self,
        *,
        requested_generation_id: UUID,
        active_generation_id: UUID,
        detail_code: str = "REQUESTED_GENERATION_SUPERSEDED",
    ) -> None:
        self.requested_generation_id = requested_generation_id
        self.active_generation_id = active_generation_id
        super().__init__(RetrievalFailureCode.ARTIFACT_PIN_MISMATCH, detail_code)


class AuthorizedScopeGrant(Contract):
    """Server-side entitlement grant returned by `RetrievalScopeAuthorizer` (D66-01)."""

    schema_version: Literal["phase6-retrieval-scope-grant/1.0"] = (
        "phase6-retrieval-scope-grant/1.0"
    )
    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier
    knowledge_base_id: Identifier
    allowed_source_types: Annotated[
        tuple[KnowledgeSourceType, ...], Field(min_length=1, max_length=3)
    ]
    permitted_source_ids: tuple[CanonicalUUID, ...] = ()
    permitted_document_revision_ids: tuple[CanonicalUUID, ...] = ()
    effective_cutoff_utc: UTC

    @field_validator("allowed_source_types")
    @classmethod
    def _unique_sorted_types(
        cls, values: tuple[KnowledgeSourceType, ...]
    ) -> tuple[KnowledgeSourceType, ...]:
        if len(values) != len(set(values)):
            raise ValueError("allowed_source_types must be unique")
        return tuple(sorted(values, key=lambda item: item.value))

    @field_validator("permitted_source_ids", "permitted_document_revision_ids")
    @classmethod
    def _unique_sorted_uuids(
        cls, values: tuple[CanonicalUUID, ...]
    ) -> tuple[CanonicalUUID, ...]:
        rendered = [str(v) for v in values]
        if len(rendered) != len(set(rendered)):
            raise ValueError("Permitted UUID sets must not contain duplicates")
        return tuple(sorted(values, key=str))


class RetrievalScopeAuthorizer(Protocol):
    """Mandatory composition-root entitlement callback deriving server scope & KB access."""

    def authorize_scope(
        self,
        *,
        principal: TrustedPhase6Principal,
        deployment_environment: str,
        knowledge_base_id: str,
        active_generation: CorpusGenerationContract | None,
        use_time_utc: datetime,
    ) -> AuthorizedScopeGrant: ...


class EligibleChunkMetadataRecord(Contract):
    """Server-materialized PG chunk/revision/source metadata row for prefilter derivation."""

    schema_version: Literal["phase6-retrieval-eligible-chunk-meta/1.0"] = (
        "phase6-retrieval-eligible-chunk-meta/1.0"
    )
    chunk_id: CanonicalUUID
    source_id: CanonicalUUID
    document_revision_id: CanonicalUUID
    source_type: KnowledgeSourceType
    source_revision: Identifier
    is_deleted: StrictBool = False
    available_at_utc: UTC
    reviewed_at_utc: UTC | None = None
    valid_from_utc: UTC | None = None
    valid_until_utc: UTC | None = None


class SealedRowDigestEntry(Contract):
    """Single sealed row leaf binding `(chunk_id, rev, chunk_sha, vector_content_id, vector_sha)`."""

    chunk_id: CanonicalUUID
    document_revision_id: CanonicalUUID
    chunk_text_sha256: Fingerprint
    vector_content_id: Fingerprint
    vector_fp32_le_sha256: Fingerprint


class SealedRowDigestIndex(Contract):
    """Per-generation sealed row leaf index authenticated against `SEALED_TARGET.row_root_sha256` (D66-05)."""

    schema_version: Literal["phase6-retrieval-sealed-row-index/1.0"] = (
        "phase6-retrieval-sealed-row-index/1.0"
    )
    locator: Identifier
    owner_sha256: Fingerprint
    expected_row_root_sha256: Fingerprint
    entries: tuple[SealedRowDigestEntry, ...]

    @model_validator(mode="after")
    def _authenticate_row_root(self) -> SealedRowDigestIndex:
        prev: str | None = None
        leaves: list[str] = []
        for entry in self.entries:
            cid_s = str(entry.chunk_id)
            if prev is not None and prev >= cid_s:
                raise ValueError(
                    "SealedRowDigestIndex entries must be strictly sorted by unique chunk_id"
                )
            prev = cid_s
            leaves.append(
                compute_milvus_row_leaf_sha256(
                    chunk_id=entry.chunk_id,
                    document_revision_id=entry.document_revision_id,
                    chunk_text_sha256=entry.chunk_text_sha256,
                    vector_content_id=entry.vector_content_id,
                    vector_fp32_le_sha256=entry.vector_fp32_le_sha256,
                )
            )
        actual_root = compute_milvus_row_root_sha256(leaves)
        if actual_root != self.expected_row_root_sha256:
            raise ValueError(
                "SealedRowDigestIndex leaves do not authenticate against expected_row_root_sha256"
            )
        return self


class PinnedTargetDescriptor(Contract):
    """Immutable authenticated physical collection, generation, model, and index target pin (D66-04)."""

    schema_version: Literal["phase6-retrieval-pinned-target/1.0"] = (
        "phase6-retrieval-pinned-target/1.0"
    )
    deployment_id: CanonicalUUID
    cluster_id: CanonicalUUID
    run_id: CanonicalUUID
    knowledge_base_id: Identifier
    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier
    corpus_generation_id: CanonicalUUID
    activation_epoch: Annotated[StrictInt, Field(ge=1)]
    attempt_count: Annotated[StrictInt, Field(ge=1)]
    corpus_manifest_fingerprint: Fingerprint
    embedding_model_id: Identifier
    embedding_artifact_sha256: Fingerprint
    embedding_dimension: Annotated[StrictInt, Field(ge=64, le=4096)]
    index_config_fingerprint: Fingerprint
    locator: Identifier | None = None
    server_collection_id: Identifier | None = None
    owner_sha256: Fingerprint
    row_root_sha256: Fingerprint
    verification_evidence_sha256: Fingerprint
    explicit_empty: StrictBool
    ef_search: Annotated[StrictInt, Field(ge=1, le=2048)] = 64
    consistency_level: Literal["STRONG"] = "STRONG"

    @model_validator(mode="after")
    def _check_empty_vs_physical(self) -> PinnedTargetDescriptor:
        if self.explicit_empty:
            if self.locator is not None or self.server_collection_id is not None:
                raise ValueError(
                    "Explicit empty target must not bind a physical collection locator or server_collection_id"
                )
            if self.row_root_sha256 != EMPTY_ROW_ROOT_SHA256:
                raise ValueError(
                    "Explicit empty target requires EMPTY_ROW_ROOT_SHA256"
                )
        else:
            if self.locator is None or self.server_collection_id is None:
                raise ValueError(
                    "Non-empty target requires authenticated physical locator and server_collection_id"
                )
        return self


class TrustedRetrievalQueryPlan(Contract):
    """Immutable, serializable Q1 query plan derived strictly from server authority & metadata."""

    schema_version: Literal["phase6-trusted-retrieval-query-plan/1.0"] = (
        "phase6-trusted-retrieval-query-plan/1.0"
    )
    request_id: CanonicalUUID
    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier
    knowledge_base_id: Identifier
    principal_id: Identifier
    authorization_ref: Identifier
    target: PinnedTargetDescriptor
    allowed_source_types: Annotated[
        tuple[KnowledgeSourceType, ...], Field(min_length=1, max_length=3)
    ]
    permitted_document_revision_ids: tuple[CanonicalUUID, ...] = ()
    effective_cutoff_utc: UTC
    prefilter: RetrievalPrefilterSpec | None = None
    eligible_population_size: Annotated[StrictInt, Field(ge=0, le=4096)]
    top_k: Annotated[
        StrictInt, Field(ge=MIN_RETRIEVAL_TOP_K, le=MAX_RETRIEVAL_POLICY_TOP_K)
    ]
    candidate_cap: Annotated[StrictInt, Field(ge=4, le=MAX_RETRIEVAL_CANDIDATES)]
    effective_min_relevance_score: UnitScore
    max_response_bytes: Annotated[
        StrictInt,
        Field(ge=MIN_RETRIEVAL_SERIALIZED_BYTES, le=MAX_RETRIEVAL_SERIALIZED_BYTES),
    ]
    canonical_query_text: str
    query_token_count: Annotated[StrictInt, Field(ge=0, le=MAX_RETRIEVAL_QUERY_TOKENS)]
    query_vector_fp32_sha256: Fingerprint | None = None
    plan_fingerprint: Fingerprint

    @model_validator(mode="after")
    def _check_plan_invariants(self) -> TrustedRetrievalQueryPlan:
        expected_cap = min(
            self.top_k * RETRIEVAL_CANDIDATE_MULTIPLIER, MAX_RETRIEVAL_CANDIDATES
        )
        if self.candidate_cap != expected_cap:
            raise ValueError("candidate_cap must equal min(4 * top_k, 40)")
        if self.target.trusted_tenant_id != self.trusted_tenant_id:
            raise ValueError("target tenant mismatches plan trusted_tenant_id")
        if self.target.trusted_environment != self.trusted_environment:
            raise ValueError("target environment mismatches plan trusted_environment")
        if self.target.knowledge_base_id != self.knowledge_base_id:
            raise ValueError("target knowledge_base_id mismatches plan")
        if self.eligible_population_size == 0 or self.target.explicit_empty:
            if self.prefilter is not None or self.query_vector_fp32_sha256 is not None:
                raise ValueError(
                    "Empty or zero-eligible plan must not attach a prefilter or query vector"
                )
            if self.query_token_count != 0:
                raise ValueError(
                    "Empty or zero-eligible plan must record query_token_count=0"
                )
        else:
            if self.prefilter is None or self.query_vector_fp32_sha256 is None:
                raise ValueError(
                    "Searchable plan requires authenticated prefilter and query_vector_fp32_sha256"
                )
            if not (3 <= self.query_token_count <= MAX_RETRIEVAL_QUERY_TOKENS):
                raise ValueError(
                    "Searchable plan requires 3..512 query tokens (including BOS/EOS)"
                )
        expected_fp = _compute_query_plan_fingerprint(self)
        if self.plan_fingerprint != expected_fp:
            raise ValueError("plan_fingerprint does not match canonical query plan pins")
        return self


def _compute_query_plan_fingerprint(plan: TrustedRetrievalQueryPlan) -> str:
    payload = {
        "request_id": str(plan.request_id),
        "trusted_tenant_id": str(plan.trusted_tenant_id),
        "trusted_environment": plan.trusted_environment,
        "knowledge_base_id": plan.knowledge_base_id,
        "corpus_generation_id": str(plan.target.corpus_generation_id),
        "activation_epoch": plan.target.activation_epoch,
        "locator": plan.target.locator,
        "server_collection_id": plan.target.server_collection_id,
        "owner_sha256": plan.target.owner_sha256,
        "row_root_sha256": plan.target.row_root_sha256,
        "allowed_source_types": [st.value for st in plan.allowed_source_types],
        "permitted_document_revision_ids": [
            str(r) for r in plan.permitted_document_revision_ids
        ],
        "predicate_expression": (
            None if plan.prefilter is None else plan.prefilter.predicate_expression
        ),
        "eligible_population_size": plan.eligible_population_size,
        "top_k": plan.top_k,
        "candidate_cap": plan.candidate_cap,
        "effective_min_relevance_score": format(
            plan.effective_min_relevance_score, ".4f"
        ),
        "max_response_bytes": plan.max_response_bytes,
        "query_vector_fp32_sha256": plan.query_vector_fp32_sha256,
    }
    raw = _canonical_bytes(payload, 131_072)
    return hashlib.sha256(raw).hexdigest()


def _build_validated_query_plan(
    *,
    request_id: UUID,
    trusted_tenant_id: UUID,
    trusted_environment: str,
    knowledge_base_id: str,
    principal_id: str,
    authorization_ref: str,
    target: PinnedTargetDescriptor,
    allowed_source_types: tuple[KnowledgeSourceType, ...],
    permitted_document_revision_ids: tuple[UUID, ...],
    effective_cutoff_utc: datetime,
    prefilter: RetrievalPrefilterSpec | None,
    eligible_population_size: int,
    top_k: int,
    candidate_cap: int,
    effective_min_relevance_score: Decimal,
    max_response_bytes: int,
    canonical_query_text: str,
    query_token_count: int,
    query_vector_fp32_sha256: str | None,
) -> TrustedRetrievalQueryPlan:
    draft = TrustedRetrievalQueryPlan.model_construct(
        request_id=request_id,
        trusted_tenant_id=trusted_tenant_id,
        trusted_environment=trusted_environment,
        knowledge_base_id=knowledge_base_id,
        principal_id=principal_id,
        authorization_ref=authorization_ref,
        target=target,
        allowed_source_types=allowed_source_types,
        permitted_document_revision_ids=permitted_document_revision_ids,
        effective_cutoff_utc=effective_cutoff_utc,
        prefilter=prefilter,
        eligible_population_size=eligible_population_size,
        top_k=top_k,
        candidate_cap=candidate_cap,
        effective_min_relevance_score=effective_min_relevance_score,
        max_response_bytes=max_response_bytes,
        canonical_query_text=canonical_query_text,
        query_token_count=query_token_count,
        query_vector_fp32_sha256=query_vector_fp32_sha256,
        plan_fingerprint="0" * 64,
    )
    fp = _compute_query_plan_fingerprint(draft)
    return TrustedRetrievalQueryPlan(
        request_id=request_id,
        trusted_tenant_id=trusted_tenant_id,
        trusted_environment=trusted_environment,
        knowledge_base_id=knowledge_base_id,
        principal_id=principal_id,
        authorization_ref=authorization_ref,
        target=target,
        allowed_source_types=allowed_source_types,
        permitted_document_revision_ids=permitted_document_revision_ids,
        effective_cutoff_utc=effective_cutoff_utc,
        prefilter=prefilter,
        eligible_population_size=eligible_population_size,
        top_k=top_k,
        candidate_cap=candidate_cap,
        effective_min_relevance_score=effective_min_relevance_score,
        max_response_bytes=max_response_bytes,
        canonical_query_text=canonical_query_text,
        query_token_count=query_token_count,
        query_vector_fp32_sha256=query_vector_fp32_sha256,
        plan_fingerprint=fp,
    )


# Register Q1 helper contracts for canonical serialization/deserialization roundtrips
_HELPER_LIMITS.update(
    {
        AuthorizedScopeGrant: 65_536,
        EligibleChunkMetadataRecord: 8_192,
        PinnedTargetDescriptor: 16_384,
        TrustedRetrievalQueryPlan: 131_072,
    }
)


@dataclass(frozen=True, slots=True)
class PreparedTrustedQuery:
    """Detached runtime bundle pairing the immutable query plan with the validated query vector."""

    plan: TrustedRetrievalQueryPlan
    query_vector: tuple[float, ...] | None
    sealed_row_index: SealedRowDigestIndex | None


@dataclass(frozen=True, slots=True)
class ProviderAttemptReservation:
    """Immutable per-attempt reservation issued by `SharedRetrievalBudgetTracker`."""

    attempt_number: int
    page_number: int
    effective_timeout_ms: int
    remaining_candidates: int
    remaining_transport_bytes: int
    plan_fingerprint: str
    cursor: str | None


class SharedRetrievalBudgetTracker:
    """Monotonic shared budget across embedding, PG reads, search attempts, pagination, retries, and serialization.

    Never resets counters on retries or pagination. Enforces deterministic monotonic clock
    deadlines and blocks any provider/embedding/retry call once time, bytes, attempts,
    pages, candidates, or cleanup-grace gates are exhausted.
    """

    def __init__(
        self,
        budget_snapshot: RetrievalBudgetSnapshot,
        *,
        clock_ns: Callable[[], int] = time.monotonic_ns,
        max_backoff_per_retry_ms: int = MAX_RETRY_BACKOFF_MS,
        total_backoff_budget_ms: int = MAX_TOTAL_BACKOFF_MS,
        investigation_remaining_tool_bytes: int = MAX_INVESTIGATION_TOOL_RESPONSE_BYTES,
        plan_fingerprint: str | None = None,
    ) -> None:
        if type(budget_snapshot) is not RetrievalBudgetSnapshot:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.DEADLINE_EXHAUSTED,
                detail_code="INVALID_BUDGET_SNAPSHOT",
            )
        if not callable(clock_ns):
            raise BudgetExhaustedError(
                BudgetExhaustionReason.MONOTONIC_CLOCK_REGRESSION,
                detail_code="CALLABLE_MONOTONIC_CLOCK_REQUIRED",
            )
        if (
            isinstance(max_backoff_per_retry_ms, bool)
            or not isinstance(max_backoff_per_retry_ms, int)
            or not (0 <= max_backoff_per_retry_ms <= MAX_RETRY_BACKOFF_MS)
        ):
            raise BudgetExhaustedError(
                BudgetExhaustionReason.BACKOFF_BUDGET_EXHAUSTED,
                detail_code="INVALID_MAX_BACKOFF_PER_RETRY",
            )
        if (
            isinstance(total_backoff_budget_ms, bool)
            or not isinstance(total_backoff_budget_ms, int)
            or not (0 <= total_backoff_budget_ms <= MAX_TOTAL_BACKOFF_MS)
        ):
            raise BudgetExhaustedError(
                BudgetExhaustionReason.BACKOFF_BUDGET_EXHAUSTED,
                detail_code="INVALID_TOTAL_BACKOFF_BUDGET",
            )
        if (
            isinstance(investigation_remaining_tool_bytes, bool)
            or not isinstance(investigation_remaining_tool_bytes, int)
            or not (
                0
                <= investigation_remaining_tool_bytes
                <= MAX_INVESTIGATION_TOOL_RESPONSE_BYTES
            )
        ):
            raise BudgetExhaustedError(
                BudgetExhaustionReason.INVESTIGATION_BYTE_BUDGET_EXHAUSTED,
                detail_code="INVALID_INVESTIGATION_REMAINING_BYTES",
            )

        self._budget = _fresh(budget_snapshot, RetrievalBudgetSnapshot)
        self._clock_ns = clock_ns
        start_ns = int(clock_ns())
        self._start_ns: int = start_ns
        self._last_clock_ns: int = start_ns
        self._max_backoff_per_retry_ms: int = max_backoff_per_retry_ms
        self._total_backoff_budget_ms: int = total_backoff_budget_ms
        self._investigation_remaining_tool_bytes: int = (
            investigation_remaining_tool_bytes
        )
        self._plan_fingerprint: str | None = plan_fingerprint

        # Strictly monotonic non-resetting counters
        self._logical_attempts: int = 0
        self._provider_search_rpcs: int = 0
        self._pages_fetched: int = 0
        self._embedding_calls: int = 0
        self._pg_transactions: int = 0
        self._pg_queries: int = 0
        self._candidates_scanned: int = 0
        self._provider_transport_bytes: int = 0
        self._serialized_result_bytes: int = 0
        self._backoff_used_ms: int = 0
        self._seen_cursors: set[str] = set()
        self._cleanup_grace_entered: bool = False
        self._cleanup_grace_start_ns: int | None = None

    @property
    def budget(self) -> RetrievalBudgetSnapshot:
        return self._budget

    @property
    def plan_fingerprint(self) -> str | None:
        return self._plan_fingerprint

    @property
    def cleanup_grace_entered(self) -> bool:
        return self._cleanup_grace_entered

    @property
    def backoff_used_ms(self) -> int:
        return self._backoff_used_ms

    @property
    def investigation_remaining_tool_bytes(self) -> int:
        return self._investigation_remaining_tool_bytes

    def bind_plan_fingerprint(self, plan_fingerprint: str) -> None:
        if type(plan_fingerprint) is not str or len(plan_fingerprint) != 64:  # noqa: E721
            raise BudgetExhaustedError(
                BudgetExhaustionReason.PLAN_FINGERPRINT_MISMATCH,
                detail_code="INVALID_PLAN_FINGERPRINT",
            )
        if self._plan_fingerprint is not None and self._plan_fingerprint != plan_fingerprint:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.PLAN_FINGERPRINT_MISMATCH
            )
        self._plan_fingerprint = plan_fingerprint

    def _require_plan_match(self, plan_fingerprint: str) -> None:
        if self._plan_fingerprint is None:
            self.bind_plan_fingerprint(plan_fingerprint)
        elif self._plan_fingerprint != plan_fingerprint:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.PLAN_FINGERPRINT_MISMATCH
            )

    def _read_monotonic_ns(self) -> int:
        now = int(self._clock_ns())
        if now < self._last_clock_ns:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.MONOTONIC_CLOCK_REGRESSION
            )
        self._last_clock_ns = now
        return now

    def elapsed_ms(self) -> int:
        now = self._read_monotonic_ns()
        return (now - self._start_ns) // 1_000_000

    def remaining_deadline_ms(self) -> int:
        rem = self._budget.remaining_deadline_ms - self.elapsed_ms()
        return rem if rem > 0 else 0

    def _assert_not_in_cleanup_grace(self) -> None:
        if self._cleanup_grace_entered:
            raise BudgetExhaustedError(BudgetExhaustionReason.CLEANUP_GRACE_ACTIVE)

    def reserve_embedding_call(self, *, plan_fingerprint: str | None = None) -> int:
        """Reserve the single query embedding call (never re-embedded on retry/page)."""
        self._assert_not_in_cleanup_grace()
        if plan_fingerprint is not None:
            self._require_plan_match(plan_fingerprint)
        if self._embedding_calls >= 1:
            raise BudgetExhaustedError(BudgetExhaustionReason.EMBEDDING_REUSE_REQUIRED)
        if self._investigation_remaining_tool_bytes < MIN_RETRIEVAL_SERIALIZED_BYTES:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.INVESTIGATION_BYTE_BUDGET_EXHAUSTED
            )
        rem = self.remaining_deadline_ms()
        if rem <= 0:
            raise BudgetExhaustedError(BudgetExhaustionReason.DEADLINE_EXHAUSTED)
        self._embedding_calls += 1
        return min(self._budget.effective_attempt_timeout_ms, rem)

    def record_pg_metadata_read(
        self, *, transactions: int = 1, queries: int = 1
    ) -> int:
        """Charge a read-only PostgreSQL metadata transaction & SQL query."""
        self._assert_not_in_cleanup_grace()
        rem = self.remaining_deadline_ms()
        if rem <= 0:
            raise BudgetExhaustedError(BudgetExhaustionReason.DEADLINE_EXHAUSTED)
        if (
            isinstance(transactions, bool)
            or isinstance(queries, bool)
            or not isinstance(transactions, int)
            or not isinstance(queries, int)
            or transactions < 0
            or queries < 0
        ):
            raise BudgetExhaustedError(
                BudgetExhaustionReason.PG_READ_BUDGET_EXHAUSTED,
                detail_code="INVALID_PG_READ_INCREMENT",
            )
        if self._pg_transactions + transactions > 2 or self._pg_queries + queries > 2:
            raise BudgetExhaustedError(BudgetExhaustionReason.PG_READ_BUDGET_EXHAUSTED)
        self._pg_transactions += transactions
        self._pg_queries += queries
        return rem

    def record_metadata_only_logical_attempt(self) -> None:
        """Charge 1 logical resolution attempt for verified EMPTY_CORPUS / |E_pre|==0 (0 Milvus RPCs)."""
        self._assert_not_in_cleanup_grace()
        if self._logical_attempts >= self._budget.remaining_attempts:
            raise BudgetExhaustedError(BudgetExhaustionReason.ATTEMPT_BUDGET_EXHAUSTED)
        self._logical_attempts += 1

    def check_can_initiate_provider_call(self) -> int:
        """Verify ALL time, attempt, page, candidate, and byte budgets before ANY provider RPC."""
        self._assert_not_in_cleanup_grace()
        rem = self.remaining_deadline_ms()
        if rem <= 0:
            raise BudgetExhaustedError(BudgetExhaustionReason.DEADLINE_EXHAUSTED)
        if (
            self._provider_search_rpcs >= self._budget.remaining_attempts
            or self._logical_attempts >= self._budget.remaining_attempts
        ):
            raise BudgetExhaustedError(BudgetExhaustionReason.ATTEMPT_BUDGET_EXHAUSTED)
        if self._pages_fetched >= self._budget.remaining_pages:
            raise BudgetExhaustedError(BudgetExhaustionReason.PAGE_BUDGET_EXHAUSTED)
        if self._candidates_scanned >= self._budget.candidate_cap:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.CANDIDATE_BUDGET_EXHAUSTED
            )
        if self._provider_transport_bytes >= MAX_PROVIDER_RAW_BYTES_PER_CALL:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.TRANSPORT_BYTE_BUDGET_EXHAUSTED
            )
        if self._investigation_remaining_tool_bytes < MIN_RETRIEVAL_SERIALIZED_BYTES:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.INVESTIGATION_BYTE_BUDGET_EXHAUSTED
            )
        return min(self._budget.effective_attempt_timeout_ms, rem)

    def reserve_provider_search_attempt(
        self,
        *,
        plan_fingerprint: str,
        cursor: str | None = None,
    ) -> ProviderAttemptReservation:
        """Reserve a single provider search attempt locked to the approved query plan."""
        self._require_plan_match(plan_fingerprint)
        if cursor is not None:
            if (
                type(cursor) is not str  # noqa: E721
                or not cursor.strip()
                or cursor != cursor.strip()
            ):
                raise BudgetExhaustedError(
                    BudgetExhaustionReason.REPEATED_CURSOR,
                    detail_code="MALFORMED_CONTINUATION_CURSOR",
                )
            if cursor in self._seen_cursors:
                raise BudgetExhaustedError(BudgetExhaustionReason.REPEATED_CURSOR)
        timeout_ms = self.check_can_initiate_provider_call()
        self._logical_attempts += 1
        self._provider_search_rpcs += 1
        if cursor is not None:
            self._seen_cursors.add(cursor)
        return ProviderAttemptReservation(
            attempt_number=self._provider_search_rpcs,
            page_number=self._pages_fetched + 1,
            effective_timeout_ms=timeout_ms,
            remaining_candidates=self._budget.candidate_cap - self._candidates_scanned,
            remaining_transport_bytes=(
                MAX_PROVIDER_RAW_BYTES_PER_CALL - self._provider_transport_bytes
            ),
            plan_fingerprint=plan_fingerprint,
            cursor=cursor,
        )

    def record_provider_page_result(
        self,
        *,
        candidates_in_page: int,
        raw_transport_bytes: int,
        next_cursor: str | None = None,
    ) -> None:
        """Account for one returned provider page (charging duplicates and excluded candidates)."""
        if (
            isinstance(candidates_in_page, bool)
            or not isinstance(candidates_in_page, int)
            or candidates_in_page < 0
            or candidates_in_page > MAX_ITEMS_PER_PAGE
        ):
            raise BudgetExhaustedError(
                BudgetExhaustionReason.CANDIDATE_BUDGET_EXHAUSTED,
                detail_code="INVALID_PAGE_CANDIDATE_COUNT",
            )
        if (
            isinstance(raw_transport_bytes, bool)
            or not isinstance(raw_transport_bytes, int)
            or raw_transport_bytes < 0
            or raw_transport_bytes > MAX_PROVIDER_RAW_BYTES_PER_PAGE
        ):
            raise BudgetExhaustedError(
                BudgetExhaustionReason.TRANSPORT_BYTE_BUDGET_EXHAUSTED,
                detail_code="PAGE_TRANSPORT_BYTES_EXCEEDED",
            )
        if self._pages_fetched + 1 > self._budget.remaining_pages:
            raise BudgetExhaustedError(BudgetExhaustionReason.PAGE_BUDGET_EXHAUSTED)
        if self._pages_fetched + 1 > self._provider_search_rpcs:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.PAGE_BUDGET_EXHAUSTED,
                detail_code="PAGE_WITHOUT_RESERVED_RPC",
            )
        if self._candidates_scanned + candidates_in_page > self._budget.candidate_cap:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.CANDIDATE_BUDGET_EXHAUSTED
            )
        if (
            self._provider_transport_bytes + raw_transport_bytes
            > MAX_PROVIDER_RAW_BYTES_PER_CALL
        ):
            raise BudgetExhaustedError(
                BudgetExhaustionReason.TRANSPORT_BYTE_BUDGET_EXHAUSTED
            )
        if next_cursor is not None:
            if (
                type(next_cursor) is not str  # noqa: E721
                or not next_cursor.strip()
                or next_cursor != next_cursor.strip()
            ):
                raise BudgetExhaustedError(
                    BudgetExhaustionReason.REPEATED_CURSOR,
                    detail_code="MALFORMED_CONTINUATION_CURSOR",
                )
            if next_cursor in self._seen_cursors:
                raise BudgetExhaustedError(BudgetExhaustionReason.REPEATED_CURSOR)

        self._pages_fetched += 1
        self._candidates_scanned += candidates_in_page
        self._provider_transport_bytes += raw_transport_bytes

    def reserve_retry_backoff(
        self,
        *,
        requested_backoff_ms: int,
        plan_fingerprint: str,
    ) -> int:
        """Admit bounded retry backoff strictly within remaining deadline and retry/backoff caps."""
        self._assert_not_in_cleanup_grace()
        self._require_plan_match(plan_fingerprint)
        if (
            isinstance(requested_backoff_ms, bool)
            or not isinstance(requested_backoff_ms, int)
            or requested_backoff_ms <= 0
            or requested_backoff_ms > self._max_backoff_per_retry_ms
        ):
            raise BudgetExhaustedError(
                BudgetExhaustionReason.BACKOFF_BUDGET_EXHAUSTED,
                detail_code="BACKOFF_PER_RETRY_EXCEEDED",
            )
        if (
            self._backoff_used_ms + requested_backoff_ms
            > self._total_backoff_budget_ms
        ):
            raise BudgetExhaustedError(BudgetExhaustionReason.BACKOFF_BUDGET_EXHAUSTED)
        if (
            self._provider_search_rpcs >= self._budget.remaining_attempts
            or self._logical_attempts >= self._budget.remaining_attempts
        ):
            raise BudgetExhaustedError(BudgetExhaustionReason.ATTEMPT_BUDGET_EXHAUSTED)
        rem = self.remaining_deadline_ms()
        if rem <= requested_backoff_ms:
            raise BudgetExhaustedError(BudgetExhaustionReason.DEADLINE_EXHAUSTED)
        self._backoff_used_ms += requested_backoff_ms
        return requested_backoff_ms

    def record_final_serialization(self, *, serialized_bytes: int) -> None:
        """Enforce monotonic deadline, cleanup grace, response byte cap, and investigation tool byte cap."""
        self._assert_not_in_cleanup_grace()
        if self.remaining_deadline_ms() <= 0:
            raise BudgetExhaustedError(BudgetExhaustionReason.DEADLINE_EXHAUSTED)
        if self._serialized_result_bytes > 0:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.RESPONSE_BYTE_BUDGET_EXHAUSTED,
                detail_code="FINAL_SERIALIZATION_ALREADY_RECORDED",
            )
        if (
            isinstance(serialized_bytes, bool)
            or not isinstance(serialized_bytes, int)
            or serialized_bytes < 0
        ):
            raise BudgetExhaustedError(
                BudgetExhaustionReason.RESPONSE_BYTE_BUDGET_EXHAUSTED,
                detail_code="INVALID_SERIALIZED_BYTE_COUNT",
            )
        if serialized_bytes > self._budget.max_response_bytes:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.RESPONSE_BYTE_BUDGET_EXHAUSTED
            )
        if serialized_bytes > self._investigation_remaining_tool_bytes:
            raise BudgetExhaustedError(
                BudgetExhaustionReason.INVESTIGATION_BYTE_BUDGET_EXHAUSTED
            )
        self._serialized_result_bytes = serialized_bytes
        self._investigation_remaining_tool_bytes -= serialized_bytes

    def enter_cleanup_grace(self) -> int:
        """Enter cleanup grace strictly for handle/pin teardown; permanently blocks further searches."""
        now = self._read_monotonic_ns()
        if not self._cleanup_grace_entered:
            self._cleanup_grace_entered = True
            self._cleanup_grace_start_ns = now
        return self._budget.cleanup_grace_ms

    def remaining_cleanup_grace_ms(self) -> int:
        if not self._cleanup_grace_entered or self._cleanup_grace_start_ns is None:
            return self._budget.cleanup_grace_ms
        elapsed_grace = (self._read_monotonic_ns() - self._cleanup_grace_start_ns) // 1_000_000
        rem = self._budget.cleanup_grace_ms - elapsed_grace
        return rem if rem > 0 else 0

    def snapshot_diagnostics(
        self,
        *,
        warm_cold_state: WarmColdState = WarmColdState.UNKNOWN,
        activation_epoch: int | None = None,
        activated_at_utc: datetime | None = None,
        effective_cutoff_utc: datetime | None = None,
        completion_proven: bool = False,
        internal_outcome_class: str = "UNCLASSIFIED",
        negative_cache_allowed: bool = False,
    ) -> RetrievalExecutionDiagnostics:
        """Return a validated, immutable `RetrievalExecutionDiagnostics` snapshot."""
        return RetrievalExecutionDiagnostics(
            logical_attempts=self._logical_attempts,
            provider_search_rpcs=self._provider_search_rpcs,
            pages_fetched=self._pages_fetched,
            embedding_calls=self._embedding_calls,
            pg_transactions=self._pg_transactions,
            pg_queries=self._pg_queries,
            candidates_scanned=self._candidates_scanned,
            provider_transport_bytes=self._provider_transport_bytes,
            serialized_result_bytes=self._serialized_result_bytes,
            remaining_deadline_ms=self.remaining_deadline_ms(),
            warm_cold_state=warm_cold_state,
            activation_epoch=activation_epoch,
            activated_at_utc=activated_at_utc,
            effective_cutoff_utc=effective_cutoff_utc,
            completion_proven=completion_proven,
            internal_outcome_class=internal_outcome_class,
            negative_cache_allowed=(
                False
                if internal_outcome_class == "SEARCH_INCOMPLETE"
                else negative_cache_allowed
            ),
        )


def encode_bounded_query_vector(
    canonical_query_text: str,
    *,
    tokenizer: TokenizerPort,
    embedding_runtime: EmbeddingRuntimePort,
    budget_tracker: SharedRetrievalBudgetTracker,
    policy: KnowledgePolicyConfig | None = None,
) -> tuple[int, tuple[float, ...], bytes, str]:
    """Encode a validated query text once via pinned BGE-M3 tokenizer + CPU runtime (D66-03).

    Enforces tokenizer & runtime pin compatibility, exact BOS/EOS framing, zero silent
    truncation (`<= 512` total tokens / `1..510` content tokens), shared monotonic budget
    reservation, and canonical float32 LE unit-L2 output validation.
    """
    cfg = (
        default_knowledge_policy_config()
        if policy is None
        else validate_knowledge_policy_before_execution(policy)
    )
    _screen_query_text_pre_io(canonical_query_text, cfg)

    # Authenticate pinned tokenizer metadata before tokenizing
    if (
        getattr(tokenizer, "tokenizer_revision", None) != cfg.chunking.tokenizer_revision
        or getattr(tokenizer, "tokenizer_json_sha256", None)
        != cfg.chunking.tokenizer_json_sha256
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "QUERY_TOKENIZER_PIN_MISMATCH",
        )
    bos_id = getattr(tokenizer, "bos_token_id", None)
    eos_id = getattr(tokenizer, "eos_token_id", None)
    if bos_id != 0 or eos_id != 2:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "QUERY_SPECIAL_TOKEN_ENVELOPE_MISMATCH",
        )

    # Authenticate pinned CPU dense runtime metadata before reserving budget/running inference
    if getattr(embedding_runtime, "execution_provider", None) != ALLOWED_EXECUTION_PROVIDER:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "QUERY_EXECUTION_PROVIDER_MISMATCH",
        )
    sig = getattr(embedding_runtime, "graph_signature", None)
    if (
        sig is None
        or getattr(sig, "dense_dimension", None) != cfg.embedding.dimension
        or getattr(sig, "exposes_dense_cls_vector", None) is not True
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "QUERY_EMBEDDING_GRAPH_SIGNATURE_MISMATCH",
        )

    # Tokenize with zero silent truncation (verify exact 2 special tokens BOS + EOS)
    tok_res = tokenizer.encode_content_with_offsets(canonical_query_text)
    content_ids = tuple(int(span.token_id) for span in tok_res.tokens)
    if len(content_ids) < 1:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "QUERY_ZERO_CONTENT_TOKENS"
        )
    if len(content_ids) > MAX_RETRIEVAL_QUERY_CONTENT_TOKENS:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.QUERY_TOKEN_LIMIT_EXCEEDED,
            "QUERY_EXCEEDS_510_CONTENT_TOKENS",
        )
    full_ids = tokenizer.encode_window_with_specials(canonical_query_text)
    if (
        len(full_ids) != len(content_ids) + 2
        or full_ids[0] != bos_id
        or full_ids[-1] != eos_id
        or tuple(full_ids[1:-1]) != content_ids
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "QUERY_SPECIAL_TOKEN_FRAMING_MISMATCH",
        )
    if len(full_ids) > MAX_RETRIEVAL_QUERY_TOKENS:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.QUERY_TOKEN_LIMIT_EXCEEDED,
            "QUERY_EXCEEDS_512_TOTAL_TOKENS",
        )

    # Reserve single embedding call against shared monotonic budget
    timeout_ms = budget_tracker.reserve_embedding_call()
    attention_mask = tuple(1 for _ in full_ids)
    try:
        raw_batch = embedding_runtime.embed_padded_batch(
            (full_ids,),
            (attention_mask,),
            timeout_seconds=timeout_ms / 1000.0,
        )
    except EmbeddingAdapterError as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.INVALID_QUERY_VECTOR,
            f"QUERY_EMBEDDING_FAILED_{exc.record.rejection_code.value}",
        ) from exc
    except Exception as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.INVALID_QUERY_VECTOR,
            "QUERY_EMBEDDING_RUNTIME_ERROR",
        ) from exc

    if budget_tracker.remaining_deadline_ms() <= 0:
        raise BudgetExhaustedError(
            BudgetExhaustionReason.DEADLINE_EXHAUSTED,
            detail_code="POST_EMBED_DEADLINE_EXHAUSTED",
        )

    if len(raw_batch) != 1:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.INVALID_QUERY_VECTOR,
            "QUERY_EMBEDDING_UNEXPECTED_BATCH_SIZE",
        )
    try:
        canonical_vec = canonicalize_dense_vector_fp32(raw_batch[0], policy=cfg)
    except EmbeddingAdapterError as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.INVALID_QUERY_VECTOR,
            f"QUERY_VECTOR_CANONICALIZATION_FAILED_{exc.record.rejection_code.value}",
        ) from exc

    f32_vals, fp32_bytes, vec_sha = validate_query_vector_pre_search(
        canonical_vec.values, policy=cfg
    )
    return len(full_ids), f32_vals, fp32_bytes, vec_sha


def _is_chunk_fresh_at_use_time(
    meta: EligibleChunkMetadataRecord,
    *,
    effective_cutoff_utc: datetime,
    use_time_utc: datetime,
) -> bool:
    """Explicit domain freshness predicate matching `RetrievalSourceFreshnessRecord` (D66-06)."""
    if meta.is_deleted:
        return False
    if meta.available_at_utc > effective_cutoff_utc:
        return False
    if meta.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK:
        if (
            meta.reviewed_at_utc is None
            or meta.valid_from_utc is None
            or meta.valid_until_utc is None
        ):
            return False
        if meta.valid_until_utc < meta.valid_from_utc:
            return False
        if not (meta.valid_from_utc <= use_time_utc <= meta.valid_until_utc):
            return False
        if meta.reviewed_at_utc > use_time_utc:
            return False
        if (use_time_utc - meta.reviewed_at_utc) > timedelta(
            days=MAX_RUNBOOK_REVIEW_AGE_DAYS
        ):
            return False
    return True


def build_trusted_retrieval_query_plan(
    raw_or_request: bytes | Mapping[str, Any] | RetrievalRequestContract,
    *,
    principal: TrustedPhase6Principal,
    verifier: Phase6AuthorizationVerifier,
    scope_authorizer: RetrievalScopeAuthorizer,
    deployment_environment: str,
    knowledge_base_id: str,
    deployment_binding: MilvusDeploymentBinding,
    active_generation: CorpusGenerationContract | None,
    active_projection: ActiveGenerationProjection | None,
    ownership_ledger: AuthenticatedOwnershipLedger,
    vector_store: MilvusVectorStorePort | MilvusReadOnlySearchPort,
    generation_chunks: Sequence[EligibleChunkMetadataRecord],
    sealed_row_index: SealedRowDigestIndex | None,
    tokenizer: TokenizerPort,
    embedding_runtime: EmbeddingRuntimePort,
    budget_tracker: SharedRetrievalBudgetTracker,
    use_time_utc: datetime,
    hmac_key: bytes | None = None,
    policy: KnowledgePolicyConfig | None = None,
) -> PreparedTrustedQuery:
    """Build an immutable Q1 trusted query plan strictly from server authority and approved metadata.

    Enforces fail-closed denial BEFORE any embedding or Milvus search for:
    - invalid/forged requests, unknown fields, and caller-supplied filter/collection overrides;
    - unauthorized principal, wrong tenant/environment/KB, or source-type widening (Precedence 1);
    - missing or superseded ACTIVE generation and model/artifact/index pin mismatches (Precedence 2);
    - request vs shared budget tracker mismatches and exhausted investigation byte budgets;
    - unsealed, hidden (`reader_visible=False`), writable (`writes_stopped=False`), unloaded,
      quarantined, or recreated physical collections;
    - absent/tampered `SealedRowDigestIndex` (`SEAL_OR_ROW_PROOF_UNAVAILABLE`, `AMD-66-03`);
    - strict-subset prefilters exceeding `1,024` IDs or `49,152` bytes (`FILTER_BUDGET_EXCEEDED`);
    - exhausted shared monotonic budget or invalid/over-token query encoding.
    """
    cfg = (
        default_knowledge_policy_config()
        if policy is None
        else validate_knowledge_policy_before_execution(policy)
    )
    if type(knowledge_base_id) is not str or not knowledge_base_id.strip():  # noqa: E721
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "KNOWLEDGE_BASE_ID_UNCONFIGURED"
        )
    if (
        not isinstance(use_time_utc, datetime)
        or use_time_utc.tzinfo is None
        or use_time_utc.utcoffset() != timedelta(0)
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "USE_TIME_UTC_REQUIRED"
        )
    if type(budget_tracker) is not SharedRetrievalBudgetTracker:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "INVALID_BUDGET_TRACKER"
        )

    # 1. Validate raw request payload & principal BEFORE any metadata/embedding/vector I/O
    req = validate_raw_retrieval_request_payload(raw_or_request, policy=cfg)
    req = validate_retrieval_request_against_principal(
        req,
        principal=principal,
        verifier=verifier,
        deployment_environment=deployment_environment,
        authorized_source_types=cfg.ingestion.allowed_source_types,
        policy=cfg,
    )
    verified_principal = _fresh(principal, TrustedPhase6Principal)

    # 2. Precedence 1: Derive & enforce server-side KB / source / revision entitlement BEFORE
    #    inspecting generation existence, staleness, or pins (prevents active generation ID leak)
    gen_for_auth: CorpusGenerationContract | None = None
    if active_generation is not None:
        gen_candidate = _fresh(active_generation, CorpusGenerationContract)
        if gen_candidate.tenant_id != req.scope.trusted_tenant_id:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.SCOPE_DENIED, "ACTIVE_GENERATION_TENANT_MISMATCH"
            )
        gen_for_auth = gen_candidate

    try:
        grant = _fresh(
            scope_authorizer.authorize_scope(
                principal=verified_principal,
                deployment_environment=deployment_environment,
                knowledge_base_id=knowledge_base_id,
                active_generation=gen_for_auth,
                use_time_utc=use_time_utc,
            ),
            AuthorizedScopeGrant,
        )
    except RetrievalError:
        raise
    except Exception as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "SCOPE_AUTHORIZER_DENIED"
        ) from exc

    if (
        grant.trusted_tenant_id != req.scope.trusted_tenant_id
        or grant.trusted_environment != deployment_environment
        or grant.knowledge_base_id != knowledge_base_id
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "SCOPE_GRANT_IDENTITY_MISMATCH"
        )
    if not set(req.scope.allowed_source_types).issubset(set(grant.allowed_source_types)):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED,
            "CALLER_SOURCE_TYPE_EXCEEDS_SERVER_GRANT",
        )

    # 3. Precedence 2: Authenticate ACTIVE generation existence, freshness & optional caller pins
    budget_tracker.record_pg_metadata_read(transactions=1, queries=1)
    if gen_for_auth is None or active_projection is None:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.NO_ACTIVE_GENERATION,
            "NO_ACTIVE_GENERATION_FOR_TENANT",
        )
    gen = gen_for_auth
    if (
        gen.state != CorpusGenerationState.ACTIVE
        or gen.corpus_generation_id != req.scope.corpus_generation_id
    ):
        raise StaleGenerationPrecheckError(
            requested_generation_id=req.scope.corpus_generation_id,
            active_generation_id=gen.corpus_generation_id,
        )
    if (
        active_projection.tenant_id != gen.tenant_id
        or active_projection.corpus_generation_id != gen.corpus_generation_id
        or active_projection.activation_epoch != gen.activation_epoch
        or active_projection.manifest_fingerprint != gen.corpus_manifest_fingerprint
        or active_projection.embedding_artifact_sha256 != gen.embedding_artifact_sha256
        or active_projection.index_config_fingerprint != gen.index_config_fingerprint
        or active_projection.eligible_chunk_count != gen.eligible_chunk_count
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "ACTIVE_PROJECTION_GENERATION_MISMATCH",
        )

    try:
        verify_knowledge_policy_contract_compatibility(
            cfg, corpus_generation=gen, retrieval_request=req
        )
    except KnowledgeBindingError as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "GENERATION_POLICY_INCOMPATIBLE",
        ) from exc

    # Verify all optional caller pins match ACTIVE generation
    if (
        req.expected_corpus_manifest_fingerprint is not None
        and req.expected_corpus_manifest_fingerprint != gen.corpus_manifest_fingerprint
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH, "MANIFEST_PIN_MISMATCH"
        )
    if (
        req.expected_embedding_model_id is not None
        and req.expected_embedding_model_id != gen.embedding_model_id
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH, "EMBEDDING_MODEL_PIN_MISMATCH"
        )
    if (
        req.expected_embedding_artifact_sha256 is not None
        and req.expected_embedding_artifact_sha256 != gen.embedding_artifact_sha256
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "EMBEDDING_ARTIFACT_PIN_MISMATCH",
        )
    if (
        req.expected_embedding_dimension is not None
        and req.expected_embedding_dimension != gen.embedding_dimension
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "EMBEDDING_DIMENSION_PIN_MISMATCH",
        )
    if (
        req.expected_index_config_fingerprint is not None
        and req.expected_index_config_fingerprint != gen.index_config_fingerprint
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "INDEX_CONFIG_PIN_MISMATCH",
        )

    # 3b. Reconcile request parameters against SharedRetrievalBudgetTracker BEFORE target/embed I/O
    effective_min_score = max(cfg.retrieval.min_relevance_score, req.min_relevance_score)
    candidate_cap = min(
        req.top_k * RETRIEVAL_CANDIDATE_MULTIPLIER, MAX_RETRIEVAL_CANDIDATES
    )
    if budget_tracker.budget.top_k != req.top_k:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED,
            "BUDGET_TRACKER_TOP_K_MISMATCH",
        )
    if budget_tracker.budget.candidate_cap != candidate_cap:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED,
            "BUDGET_TRACKER_CANDIDATE_CAP_MISMATCH",
        )
    effective_max_bytes = min(
        req.max_response_bytes,
        cfg.retrieval.max_response_bytes,
        budget_tracker.budget.max_response_bytes,
        budget_tracker.investigation_remaining_tool_bytes,
    )
    if effective_max_bytes < MIN_RETRIEVAL_SERIALIZED_BYTES:
        raise BudgetExhaustedError(
            BudgetExhaustionReason.INVESTIGATION_BYTE_BUDGET_EXHAUSTED,
            detail_code="EFFECTIVE_MAX_RESPONSE_BYTES_BELOW_MINIMUM",
        )

    # 4. Authenticate target seal & read-only readiness (including writes_stopped & reader_visible)
    try:
        resolver = ColdStartMilvusTargetResolver(
            binding=deployment_binding,
            store=cast(MilvusVectorStorePort, vector_store),
            ledger=ownership_ledger,
            policy=cfg,
        )
        cap = resolver.resolve_active_target(active_projection, hmac_key=hmac_key)
    except MilvusStagingError as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.TARGET_NOT_READABLE,
            f"TARGET_SEAL_FAILED_{exc.record.rejection_code.value}",
        ) from exc

    target_tuple = MilvusGenerationTargetTuple(
        deployment_id=deployment_binding.deployment_id,
        cluster_id=deployment_binding.cluster_id,
        tenant_id=gen.tenant_id,
        corpus_generation_id=gen.corpus_generation_id,
        activation_epoch=gen.activation_epoch,
        attempt_count=active_projection.attempt_count,
    )
    owner_sha = compute_milvus_owner_sha256(
        target=target_tuple,
        run_id=deployment_binding.run_id,
        manifest_fingerprint=gen.corpus_manifest_fingerprint,
        embedding_artifact_sha256=gen.embedding_artifact_sha256,
        index_config_fingerprint=gen.index_config_fingerprint,
    )
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)
    if (
        active_projection.knowledge_policy_fingerprint != kp_fp
        or active_projection.index_config_fingerprint != idx_fp
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "PROJECTION_POLICY_FINGERPRINT_MISMATCH",
        )

    if cap is None:
        # Authenticated explicit empty ACTIVE generation -> 0 embeds, 0 Milvus searches
        budget_tracker.record_metadata_only_logical_attempt()
        empty_target = PinnedTargetDescriptor(
            deployment_id=deployment_binding.deployment_id,
            cluster_id=deployment_binding.cluster_id,
            run_id=deployment_binding.run_id,
            knowledge_base_id=knowledge_base_id,
            trusted_tenant_id=gen.tenant_id,
            trusted_environment=deployment_environment,
            corpus_generation_id=gen.corpus_generation_id,
            activation_epoch=gen.activation_epoch,
            attempt_count=active_projection.attempt_count,
            corpus_manifest_fingerprint=gen.corpus_manifest_fingerprint,
            embedding_model_id=gen.embedding_model_id,
            embedding_artifact_sha256=gen.embedding_artifact_sha256,
            embedding_dimension=gen.embedding_dimension,
            index_config_fingerprint=gen.index_config_fingerprint,
            locator=None,
            server_collection_id=None,
            owner_sha256=owner_sha,
            row_root_sha256=EMPTY_ROW_ROOT_SHA256,
            verification_evidence_sha256=active_projection.verification_evidence_sha256,
            explicit_empty=True,
            ef_search=int(cfg.index.ef_search or 64),
        )
        plan = _build_validated_query_plan(
            request_id=req.request_id,
            trusted_tenant_id=gen.tenant_id,
            trusted_environment=deployment_environment,
            knowledge_base_id=knowledge_base_id,
            principal_id=verified_principal.principal_id,
            authorization_ref=verified_principal.authorization_ref,
            target=empty_target,
            allowed_source_types=req.scope.allowed_source_types,
            permitted_document_revision_ids=(),
            effective_cutoff_utc=min(grant.effective_cutoff_utc, use_time_utc),
            prefilter=None,
            eligible_population_size=0,
            top_k=req.top_k,
            candidate_cap=candidate_cap,
            effective_min_relevance_score=effective_min_score,
            max_response_bytes=effective_max_bytes,
            canonical_query_text=unicodedata.normalize("NFC", req.query_text),
            query_token_count=0,
            query_vector_fp32_sha256=None,
        )
        budget_tracker.bind_plan_fingerprint(plan.plan_fingerprint)
        return PreparedTrustedQuery(plan=plan, query_vector=None, sealed_row_index=None)

    # Non-empty ACTIVE: close A66-04 gap by explicitly verifying writes_stopped & reader_visible
    desc = vector_store.describe_collection(cap.locator)
    if (
        desc.server_collection_id != cap.server_collection_id
        or desc.owner_sha256 != owner_sha
        or not desc.writes_stopped
        or not desc.reader_visible
        or desc.quarantined
        or not desc.loaded
        or not desc.flushed
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.TARGET_NOT_READABLE,
            "TARGET_WRITABLE_HIDDEN_OR_UNREADY",
        )

    # Authenticate sealed row leaf index against SEALED_TARGET.row_root_sha256 (D66-05 / AMD-66-03)
    try:
        seal_rec = ownership_ledger.find_sealed_record(
            locator=cap.locator, owner_sha256=owner_sha, hmac_key=hmac_key
        )
    except MilvusStagingError as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SEAL_OR_ROW_PROOF_UNAVAILABLE,
            "SEAL_RECORD_UNAVAILABLE",
        ) from exc

    sealed_row_root = str(seal_rec.get("row_root_sha256", ""))
    if sealed_row_index is None or type(sealed_row_index) is not SealedRowDigestIndex:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SEAL_OR_ROW_PROOF_UNAVAILABLE,
            "SEALED_ROW_DIGEST_INDEX_MISSING",
        )
    try:
        verified_row_index = _fresh(sealed_row_index, SealedRowDigestIndex)
    except Exception as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SEAL_OR_ROW_PROOF_UNAVAILABLE,
            "SEALED_ROW_DIGEST_INDEX_INVALID",
        ) from exc
    if (
        verified_row_index.locator != cap.locator
        or verified_row_index.owner_sha256 != owner_sha
        or verified_row_index.expected_row_root_sha256 != sealed_row_root
        or len(verified_row_index.entries) != gen.eligible_chunk_count
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SEAL_OR_ROW_PROOF_UNAVAILABLE,
            "SEALED_ROW_DIGEST_INDEX_ROOT_OR_PIN_MISMATCH",
        )

    # 5. Derive server-side eligible chunk set E_pre (source, revision, ACL, sealed membership, freshness)
    allowed_types = set(req.scope.allowed_source_types)
    permitted_sources = set(grant.permitted_source_ids)
    permitted_revs = set(grant.permitted_document_revision_ids) & set(
        gen.eligible_document_revision_ids
    )
    sealed_entry_by_cid = {
        entry.chunk_id: entry for entry in verified_row_index.entries
    }
    effective_cutoff = min(grant.effective_cutoff_utc, use_time_utc)

    eligible_chunk_ids: list[UUID] = []
    used_revs: set[UUID] = set()
    for raw_meta in generation_chunks:
        meta = _fresh(raw_meta, EligibleChunkMetadataRecord)
        sealed_entry = sealed_entry_by_cid.get(meta.chunk_id)
        if (
            sealed_entry is None
            or sealed_entry.document_revision_id != meta.document_revision_id
        ):
            continue
        if meta.is_deleted:
            continue
        if meta.source_type not in allowed_types:
            continue
        if meta.source_id not in permitted_sources:
            continue
        if meta.document_revision_id not in permitted_revs:
            continue
        if not _is_chunk_fresh_at_use_time(
            meta,
            effective_cutoff_utc=effective_cutoff,
            use_time_utc=use_time_utc,
        ):
            continue
        RetrievalSourceFreshnessRecord(
            source_id=meta.source_id,
            document_revision_id=meta.document_revision_id,
            source_type=meta.source_type,
            is_deleted=meta.is_deleted,
            available_at_utc=meta.available_at_utc,
            reviewed_at_utc=meta.reviewed_at_utc,
            valid_from_utc=meta.valid_from_utc,
            valid_until_utc=meta.valid_until_utc,
            effective_cutoff_utc=effective_cutoff,
            use_time_utc=use_time_utc,
        )
        eligible_chunk_ids.append(meta.chunk_id)
        used_revs.add(meta.document_revision_id)

    pinned_target = PinnedTargetDescriptor(
        deployment_id=deployment_binding.deployment_id,
        cluster_id=deployment_binding.cluster_id,
        run_id=deployment_binding.run_id,
        knowledge_base_id=knowledge_base_id,
        trusted_tenant_id=gen.tenant_id,
        trusted_environment=deployment_environment,
        corpus_generation_id=gen.corpus_generation_id,
        activation_epoch=gen.activation_epoch,
        attempt_count=active_projection.attempt_count,
        corpus_manifest_fingerprint=gen.corpus_manifest_fingerprint,
        embedding_model_id=gen.embedding_model_id,
        embedding_artifact_sha256=gen.embedding_artifact_sha256,
        embedding_dimension=gen.embedding_dimension,
        index_config_fingerprint=gen.index_config_fingerprint,
        locator=cap.locator,
        server_collection_id=cap.server_collection_id,
        owner_sha256=owner_sha,
        row_root_sha256=sealed_row_root,
        verification_evidence_sha256=cap.verification_evidence_sha256,
        explicit_empty=False,
        ef_search=int(cfg.index.ef_search or 64),
    )

    canonical_query = unicodedata.normalize("NFC", req.query_text)
    if not eligible_chunk_ids:
        # Non-empty ACTIVE corpus but 0 eligible chunks for this principal/scope -> 0 embeds/searches
        budget_tracker.record_metadata_only_logical_attempt()
        plan = _build_validated_query_plan(
            request_id=req.request_id,
            trusted_tenant_id=gen.tenant_id,
            trusted_environment=deployment_environment,
            knowledge_base_id=knowledge_base_id,
            principal_id=verified_principal.principal_id,
            authorization_ref=verified_principal.authorization_ref,
            target=pinned_target,
            allowed_source_types=req.scope.allowed_source_types,
            permitted_document_revision_ids=(),
            effective_cutoff_utc=effective_cutoff,
            prefilter=None,
            eligible_population_size=0,
            top_k=req.top_k,
            candidate_cap=candidate_cap,
            effective_min_relevance_score=effective_min_score,
            max_response_bytes=effective_max_bytes,
            canonical_query_text=canonical_query,
            query_token_count=0,
            query_vector_fp32_sha256=None,
        )
        budget_tracker.bind_plan_fingerprint(plan.plan_fingerprint)
        return PreparedTrustedQuery(
            plan=plan, query_vector=None, sealed_row_index=verified_row_index
        )

    # Build bounded server prefilter BEFORE invoking embedding runtime
    prefilter = build_server_prefilter_spec(
        trusted_tenant_id=gen.tenant_id,
        corpus_generation_id=gen.corpus_generation_id,
        generation_eligible_chunk_count=gen.eligible_chunk_count,
        authorized_chunk_ids=eligible_chunk_ids,
    )

    # 6. Encode bounded query vector ONCE charging SharedRetrievalBudgetTracker
    token_count, query_vec, _fp32_bytes, vec_sha = encode_bounded_query_vector(
        canonical_query,
        tokenizer=tokenizer,
        embedding_runtime=embedding_runtime,
        budget_tracker=budget_tracker,
        policy=cfg,
    )

    sorted_used_revs = tuple(sorted(used_revs, key=str))
    plan = _build_validated_query_plan(
        request_id=req.request_id,
        trusted_tenant_id=gen.tenant_id,
        trusted_environment=deployment_environment,
        knowledge_base_id=knowledge_base_id,
        principal_id=verified_principal.principal_id,
        authorization_ref=verified_principal.authorization_ref,
        target=pinned_target,
        allowed_source_types=req.scope.allowed_source_types,
        permitted_document_revision_ids=sorted_used_revs,
        effective_cutoff_utc=effective_cutoff,
        prefilter=prefilter,
        eligible_population_size=len(set(eligible_chunk_ids)),
        top_k=req.top_k,
        candidate_cap=candidate_cap,
        effective_min_relevance_score=effective_min_score,
        max_response_bytes=effective_max_bytes,
        canonical_query_text=canonical_query,
        query_token_count=token_count,
        query_vector_fp32_sha256=vec_sha,
    )
    budget_tracker.bind_plan_fingerprint(plan.plan_fingerprint)
    return PreparedTrustedQuery(
        plan=plan, query_vector=query_vec, sealed_row_index=verified_row_index
    )


# ============================================================================
# TASK 6.6-S1: LEAST-PRIVILEGE READ-ONLY MILVUS SEARCH ADAPTER
# ============================================================================

REQUIRED_MILVUS_SEARCH_OUTPUT_FIELDS: tuple[str, ...] = (
    "chunk_id",
    "tenant_id",
    "corpus_generation_id",
    "owner_sha256",
    "manifest_sha256",
    "artifact_sha256",
    "index_sha256",
    "chunk_sha256",
    "vector_sha256",
    "embedding",
)
REQUIRED_RAW_CANDIDATE_KEYS: frozenset[str] = frozenset(
    (*REQUIRED_MILVUS_SEARCH_OUTPUT_FIELDS, "score")
)
SCORE_RECOMPUTATION_MAX_ABS_ERROR: Decimal = Decimal("0.0001")
MIN_RAW_CANDIDATE_WIRE_BYTES: int = 3 * 36 + 6 * 64 + 1024 * 4  # 4,588 B floor per row


class MilvusSearchTimeoutError(Exception):
    """Raised by a read-only Milvus search port when an RPC times out."""


class MilvusSearchUnavailableError(Exception):
    """Raised by a read-only Milvus search port when the vector provider is unreachable."""


class MilvusSearchResponseTooLargeError(Exception):
    """Raised pre-decode when a provider payload exceeds permitted transport byte caps."""


class MilvusSearchProtocolError(Exception):
    """Raised when a provider returns a syntactically or structurally invalid response."""


class SearchAdapterStatus(StrEnum):
    """Closed S1 search adapter outcome classes separating empty, miss, incomplete, and failure."""

    CANDIDATES_FOUND = "CANDIDATES_FOUND"
    EMPTY_CORPUS = "EMPTY_CORPUS"
    NO_QUALIFYING_NEIGHBORS = "NO_QUALIFYING_NEIGHBORS"
    SEARCH_INCOMPLETE = "SEARCH_INCOMPLETE"
    PROVIDER_TIMEOUT = "PROVIDER_TIMEOUT"
    PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
    INVALID_RESPONSE = "INVALID_RESPONSE"


@dataclass(frozen=True, slots=True)
class MilvusRawSearchPage:
    """Raw read-only search page returned by `MilvusReadOnlySearchPort` prior to validation."""

    raw_bytes_size: int
    consistency_level: str
    metric_type: str
    embedding_dimension: int
    server_collection_id: str
    candidates: tuple[Mapping[str, Any], ...]
    next_cursor: str | None = None
    terminal_end: bool = False


class MilvusReadOnlySearchPort(Protocol):
    """Least-privilege read-only Milvus search port (D66-05 / D66-12).

    Exposes ZERO mutating, loading, flushing, indexing, quarantine, or activation methods.
    """

    def has_collection(self, locator: str) -> bool: ...

    def describe_collection(self, locator: str) -> MilvusCollectionDescriptor: ...

    def acquire_reader_pin(
        self, *, locator: str, server_collection_id: str
    ) -> str: ...

    def release_reader_pin(self, *, locator: str, pin_token: str) -> None: ...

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
    ) -> MilvusRawSearchPage: ...


class ValidatedVectorCandidateContract(Contract):
    """Authenticated, text-free vector candidate reference returned by S1 for CR1 PG resolution."""

    schema_version: Literal["phase6-retrieval-vector-candidate/1.0"] = (
        "phase6-retrieval-vector-candidate/1.0"
    )
    chunk_id: CanonicalUUID
    document_revision_id: CanonicalUUID
    vector_content_id: Fingerprint
    vector_fp32_le_sha256: Fingerprint
    chunk_text_sha256: Fingerprint
    distance_metric: Literal[DistanceMetric.COSINE] = DistanceMetric.COSINE
    raw_distance: Decimal
    similarity_score: UnitScore
    recomputed_cosine_abs_error: UnitScore
    trusted_tenant_id: CanonicalUUID
    corpus_generation_id: CanonicalUUID
    activation_epoch: Annotated[StrictInt, Field(ge=1)]
    corpus_manifest_fingerprint: Fingerprint
    embedding_model_id: Identifier
    embedding_artifact_sha256: Fingerprint
    embedding_dimension: Annotated[StrictInt, Field(ge=64, le=4096)]
    index_config_fingerprint: Fingerprint
    owner_sha256: Fingerprint
    locator: Identifier
    server_collection_id: Identifier
    page_number: Annotated[StrictInt, Field(ge=1, le=MAX_RETRIEVAL_PAGES_PER_CALL)]
    attempt_number: Annotated[StrictInt, Field(ge=1, le=MAX_RETRIEVAL_ATTEMPTS_PER_CALL)]

    @field_validator("raw_distance")
    @classmethod
    def _validate_raw_distance(cls, value: Decimal) -> Decimal:
        if not value.is_finite() or value.is_signed() and value == 0:
            raise ValueError("raw_distance must be finite and must not be signed -0.0")
        if value < Decimal("-1") or value > Decimal("1"):
            raise ValueError("raw_distance must lie in [-1, 1]")
        return value


class SearchAttemptDiagnostic(Contract):
    """Sanitized per-attempt diagnostic emitted by the S1 read-only Milvus search adapter."""

    schema_version: Literal["phase6-retrieval-search-attempt/1.0"] = (
        "phase6-retrieval-search-attempt/1.0"
    )
    attempt_number: Annotated[StrictInt, Field(ge=1, le=MAX_RETRIEVAL_ATTEMPTS_PER_CALL)]
    page_number: Annotated[StrictInt, Field(ge=1, le=MAX_RETRIEVAL_PAGES_PER_CALL)]
    effective_timeout_ms: Annotated[StrictInt, Field(ge=1, le=RETRIEVAL_ATTEMPT_TIMEOUT_MS)]
    elapsed_ms: Annotated[StrictInt, Field(ge=0)]
    requested_limit: Annotated[StrictInt, Field(ge=1, le=MAX_RETRIEVAL_CANDIDATES)]
    candidates_returned: Annotated[StrictInt, Field(ge=0, le=MAX_ITEMS_PER_PAGE)]
    raw_transport_bytes: Annotated[StrictInt, Field(ge=0, le=MAX_PROVIDER_RAW_BYTES_PER_PAGE)]
    cursor_supplied: StrictBool
    next_cursor_present: StrictBool
    terminal_end: StrictBool
    outcome: Literal[
        "OK",
        "PROVIDER_TIMEOUT",
        "PROVIDER_UNAVAILABLE",
        "INVALID_RESPONSE",
    ]
    detail_code: str | None = None


_HELPER_LIMITS.update(
    {
        ValidatedVectorCandidateContract: 8_192,
        SearchAttemptDiagnostic: 4_096,
    }
)


@dataclass(frozen=True, slots=True)
class VectorSearchAdapterOutcome:
    """Complete typed result of executing a bounded S1 read-only Milvus search."""

    status: SearchAdapterStatus
    disposition: RetrievalDisposition | None
    candidates: tuple[ValidatedVectorCandidateContract, ...]
    attempt_diagnostics: tuple[SearchAttemptDiagnostic, ...]
    execution_diagnostics: RetrievalExecutionDiagnostics
    excluded_below_threshold: int
    excluded_duplicate_chunk: int
    completion_proven: bool
    truncated_by_provider_limit: bool
    stopped_by_budget_limit: bool
    reader_pin_released: bool
    failure_detail_code: str | None = None
    incomplete_error: SearchIncompleteError | None = None


def _exact_f64_cosine(
    vec_a: Sequence[float],
    vec_b: Sequence[float],
) -> float:
    """Compute exact float64 cosine similarity between two equal-length finite vectors."""
    dot = math.fsum(float(a) * float(b) for a, b in zip(vec_a, vec_b, strict=True))
    norm_a = math.sqrt(math.fsum(float(a) * float(a) for a in vec_a))
    norm_b = math.sqrt(math.fsum(float(b) * float(b) for b in vec_b))
    if not (
        math.isfinite(dot)
        and math.isfinite(norm_a)
        and math.isfinite(norm_b)
        and norm_a > 0.0
        and norm_b > 0.0
    ):
        raise ValueError("NON_FINITE_OR_ZERO_NORM_COSINE")
    cos_val = dot / (norm_a * norm_b)
    if not math.isfinite(cos_val):
        raise ValueError("NON_FINITE_COSINE_VALUE")
    # Clamp only tiny float64 rounding overshoot at exact +/-1.0 within 1e-12
    if 1.0 < cos_val <= 1.0 + 1e-12:
        cos_val = 1.0
    elif -1.0 - 1e-12 <= cos_val < -1.0:
        cos_val = -1.0
    if cos_val == 0.0:
        cos_val = 0.0
    return cos_val


def _parse_strict_uuid_field(raw_value: Any) -> UUID:
    if isinstance(raw_value, UUID) and type(raw_value) is UUID:
        return raw_value
    if type(raw_value) is not str:  # noqa: E721
        raise ValueError("NON_STRING_UUID")
    parsed = UUID(raw_value)
    if str(parsed) != raw_value:
        raise ValueError("NON_CANONICAL_UUID")
    return parsed


def _parse_strict_sha256_field(raw_value: Any) -> str:
    if (
        type(raw_value) is not str  # noqa: E721
        or len(raw_value) != 64
        or any(ch not in "0123456789abcdef" for ch in raw_value)
    ):
        raise ValueError("INVALID_SHA256_FIELD")
    return raw_value


def _validate_live_collection_descriptor_for_search(
    desc: MilvusCollectionDescriptor,
    *,
    plan: TrustedRetrievalQueryPlan,
    expected_entity_count: int,
    cfg: KnowledgePolicyConfig,
) -> None:
    """Verify read-only collection & HNSW index compatibility BEFORE initiating any search RPC."""
    target = plan.target
    if (
        desc.locator != target.locator
        or desc.server_collection_id != target.server_collection_id
        or desc.owner_sha256 != target.owner_sha256
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.TARGET_NOT_READABLE,
            "LIVE_COLLECTION_IDENTITY_MISMATCH",
        )
    if (
        desc.schema_digest != MILVUS_PHYSICAL_SCHEMA_DIGEST
        or desc.auto_id is not False
        or desc.enable_dynamic_field is not False
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "LIVE_COLLECTION_SCHEMA_INCOMPATIBLE",
        )
    if (
        not desc.flushed
        or not desc.loaded
        or not desc.writes_stopped
        or not desc.reader_visible
        or desc.quarantined
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.TARGET_NOT_READABLE,
            "LIVE_COLLECTION_NOT_READ_ONLY_READY",
        )
    idx = desc.index
    if idx is None:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "LIVE_COLLECTION_INDEX_MISSING",
        )
    if (
        idx.field_name != "embedding"
        or idx.index_type != str(cfg.index.index_type)
        or idx.metric_type != str(cfg.index.metric)
        or idx.m != int(cfg.index.m or 0)
        or idx.ef_construction != int(cfg.index.ef_construction or 0)
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
            "LIVE_COLLECTION_INDEX_INCOMPATIBLE",
        )
    if (
        idx.state != "Finished"
        or idx.pending_rows != 0
        or idx.failed_rows != 0
        or idx.indexed_rows != idx.total_rows
        or idx.total_rows != expected_entity_count
        or desc.reported_entity_count != expected_entity_count
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.TARGET_NOT_READABLE,
            "LIVE_COLLECTION_INDEX_NOT_COMPLETE",
        )


def _validate_and_authenticate_candidate_row(
    raw_row: Mapping[str, Any],
    *,
    plan: TrustedRetrievalQueryPlan,
    query_vector: tuple[float, ...],
    sealed_by_chunk_id: Mapping[UUID, SealedRowDigestEntry],
    allowed_subset_chunk_ids: frozenset[UUID] | None,
    page_number: int,
    attempt_number: int,
    cfg: KnowledgePolicyConfig,
) -> tuple[ValidatedVectorCandidateContract | None, str | None]:
    """Authenticate 1 raw Milvus row against pinned target, `SealedRowDigestIndex`, and exact cosine."""
    if not isinstance(raw_row, Mapping):
        return None, "MALFORMED_CANDIDATE_ROW_TYPE"
    if set(raw_row.keys()) != REQUIRED_RAW_CANDIDATE_KEYS:
        return None, "MALFORMED_CANDIDATE_FIELD_SET"

    try:
        chunk_id = _parse_strict_uuid_field(raw_row["chunk_id"])
        row_tenant_id = _parse_strict_uuid_field(raw_row["tenant_id"])
        row_gen_id = _parse_strict_uuid_field(raw_row["corpus_generation_id"])
        row_owner_sha = _parse_strict_sha256_field(raw_row["owner_sha256"])
        row_manifest_sha = _parse_strict_sha256_field(raw_row["manifest_sha256"])
        row_artifact_sha = _parse_strict_sha256_field(raw_row["artifact_sha256"])
        row_index_sha = _parse_strict_sha256_field(raw_row["index_sha256"])
        row_chunk_sha = _parse_strict_sha256_field(raw_row["chunk_sha256"])
        row_vector_sha = _parse_strict_sha256_field(raw_row["vector_sha256"])
    except ValueError:
        return None, "MALFORMED_CANDIDATE_SCALAR_FIELD"

    target = plan.target
    if row_tenant_id != plan.trusted_tenant_id:
        return None, "CROSS_TENANT_CANDIDATE_ROW"
    if row_gen_id != target.corpus_generation_id:
        return None, "FOREIGN_GENERATION_CANDIDATE_ROW"
    if (
        row_owner_sha != target.owner_sha256
        or row_manifest_sha != target.corpus_manifest_fingerprint
        or row_artifact_sha != target.embedding_artifact_sha256
        or row_index_sha != target.index_config_fingerprint
    ):
        return None, "CANDIDATE_TARGET_PIN_MISMATCH"

    if allowed_subset_chunk_ids is not None and chunk_id not in allowed_subset_chunk_ids:
        return None, "PREFILTER_BYPASS_DETECTED"

    sealed_entry = sealed_by_chunk_id.get(chunk_id)
    if sealed_entry is None:
        return None, "ORPHANED_OR_UNSEALED_VECTOR"
    if row_chunk_sha != sealed_entry.chunk_text_sha256:
        return None, "CANDIDATE_CHUNK_SHA_MISMATCH"
    if row_vector_sha != sealed_entry.vector_fp32_le_sha256:
        return None, "CANDIDATE_VECTOR_SHA_MISMATCH"

    try:
        row_vec_vals, _row_fp32_bytes, actual_row_vec_sha = validate_query_vector_pre_search(
            raw_row["embedding"], policy=cfg
        )
    except RetrievalPreconditionError:
        return None, "CANDIDATE_EMBEDDING_INVALID"

    if actual_row_vec_sha != sealed_entry.vector_fp32_le_sha256:
        return None, "CANDIDATE_VECTOR_DIGEST_TAMPERED"

    try:
        raw_dec, mapped_score = validate_raw_cosine_and_map_score(
            raw_row["score"], distance_metric=DistanceMetric.COSINE
        )
    except KnowledgeBindingError:
        return None, "CANDIDATE_SCORE_INVALID"

    try:
        exact_cos = _exact_f64_cosine(query_vector, row_vec_vals)
        with localcontext(CANONICAL_DECIMAL_CONTEXT):
            abs_err_exact = abs(Decimal.from_float(exact_cos) - raw_dec)
    except Exception:
        return None, "CANDIDATE_COSINE_RECOMPUTATION_FAILED"

    if abs_err_exact > SCORE_RECOMPUTATION_MAX_ABS_ERROR:
        return None, "SPOOFED_CANDIDATE_SCORE"

    with localcontext(CANONICAL_DECIMAL_CONTEXT):
        abs_err_4dp = abs_err_exact.quantize(Decimal("0.0001"))
        if abs_err_4dp == 0:
            abs_err_4dp = Decimal("0.0000")

    if target.locator is None or target.server_collection_id is None:
        return None, "TARGET_LOCATOR_OR_COLLECTION_ID_MISSING"
    candidate = ValidatedVectorCandidateContract(
        chunk_id=chunk_id,
        document_revision_id=sealed_entry.document_revision_id,
        vector_content_id=sealed_entry.vector_content_id,
        vector_fp32_le_sha256=sealed_entry.vector_fp32_le_sha256,
        chunk_text_sha256=sealed_entry.chunk_text_sha256,
        distance_metric=DistanceMetric.COSINE,
        raw_distance=raw_dec,
        similarity_score=mapped_score,
        recomputed_cosine_abs_error=abs_err_4dp,
        trusted_tenant_id=plan.trusted_tenant_id,
        corpus_generation_id=target.corpus_generation_id,
        activation_epoch=target.activation_epoch,
        corpus_manifest_fingerprint=target.corpus_manifest_fingerprint,
        embedding_model_id=target.embedding_model_id,
        embedding_artifact_sha256=target.embedding_artifact_sha256,
        embedding_dimension=target.embedding_dimension,
        index_config_fingerprint=target.index_config_fingerprint,
        owner_sha256=target.owner_sha256,
        locator=target.locator,
        server_collection_id=target.server_collection_id,
        page_number=page_number,
        attempt_number=attempt_number,
    )
    return candidate, None


class ReadOnlyMilvusSearchAdapter:
    """Bounded, read-only Milvus search adapter (Task 6.6-S1).

    Executes strictly against a verified `PreparedTrustedQuery` and `SharedRetrievalBudgetTracker`:
    - Performs ZERO collection creation, writes, index builds, loads, repairs, or activations.
    - Rejects wrong dimensions, incompatible model/index/metric, non-finite/spoofed scores,
      tampered rows/hashes/vectors, repeated/malformed cursors, and oversized responses BEFORE
      accepting hits.
    - Explicitly distinguishes `EMPTY_CORPUS`, `CANDIDATES_FOUND`, `NO_QUALIFYING_NEIGHBORS`,
      `SEARCH_INCOMPLETE`, `PROVIDER_TIMEOUT`, `PROVIDER_UNAVAILABLE`, and `INVALID_RESPONSE`.
    """

    def __init__(
        self,
        search_port: MilvusReadOnlySearchPort,
        *,
        policy: KnowledgePolicyConfig | None = None,
        retry_on_unavailable_backoff_ms: int | None = None,
        backoff_wait_hook: Callable[[int], None] | None = None,
    ) -> None:
        self._port = search_port
        self._cfg = (
            default_knowledge_policy_config()
            if policy is None
            else validate_knowledge_policy_before_execution(policy)
        )
        if retry_on_unavailable_backoff_ms is not None and (
            isinstance(retry_on_unavailable_backoff_ms, bool)
            or not isinstance(retry_on_unavailable_backoff_ms, int)
            or not (1 <= retry_on_unavailable_backoff_ms <= MAX_RETRY_BACKOFF_MS)
        ):
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED,
                "INVALID_RETRY_BACKOFF_MS",
            )
        self._retry_backoff_ms = retry_on_unavailable_backoff_ms
        self._backoff_wait_hook = backoff_wait_hook

    def _classify_next_page_budget_state(
        self, budget_tracker: SharedRetrievalBudgetTracker
    ) -> BudgetExhaustionReason | None:
        try:
            budget_tracker.check_can_initiate_provider_call()
            return None
        except BudgetExhaustedError as exc:
            return exc.reason

    def search_prepared_query(
        self,
        prepared_query: PreparedTrustedQuery,
        *,
        budget_tracker: SharedRetrievalBudgetTracker,
        warm_cold_state: WarmColdState = WarmColdState.UNKNOWN,
        activated_at_utc: datetime | None = None,
    ) -> VectorSearchAdapterOutcome:
        """Execute a bounded read-only search for an already-built `PreparedTrustedQuery`."""
        if not isinstance(prepared_query, PreparedTrustedQuery):
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED, "INVALID_PREPARED_QUERY"
            )
        if type(budget_tracker) is not SharedRetrievalBudgetTracker:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED, "INVALID_BUDGET_TRACKER"
            )

        plan = _fresh(prepared_query.plan, TrustedRetrievalQueryPlan)
        target = plan.target
        cfg = self._cfg

        # Re-verify policy/model/dimension/index pins & tracker binding BEFORE any Milvus I/O
        expected_idx_fp = compute_index_config_fingerprint(cfg)
        if (
            target.embedding_model_id != cfg.embedding.model_id
            or target.embedding_dimension != cfg.embedding.dimension
            or target.index_config_fingerprint != expected_idx_fp
        ):
            raise RetrievalPreconditionError(
                RetrievalFailureCode.ARTIFACT_PIN_MISMATCH,
                "PLAN_POLICY_MODEL_OR_INDEX_INCOMPATIBLE",
            )
        if budget_tracker.plan_fingerprint != plan.plan_fingerprint:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED,
                "BUDGET_TRACKER_PLAN_FINGERPRINT_MISMATCH",
            )
        if budget_tracker.budget.top_k != plan.top_k:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED,
                "BUDGET_TRACKER_TOP_K_MISMATCH",
            )
        if budget_tracker.budget.candidate_cap != plan.candidate_cap:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED,
                "BUDGET_TRACKER_CANDIDATE_CAP_MISMATCH",
            )
        effective_budget_bytes = min(
            cfg.retrieval.max_response_bytes,
            budget_tracker.budget.max_response_bytes,
            budget_tracker.investigation_remaining_tool_bytes,
        )
        if plan.max_response_bytes > effective_budget_bytes:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED,
                "PLAN_MAX_RESPONSE_BYTES_EXCEEDS_BUDGET",
            )

        # Case 1: Authenticated explicit empty ACTIVE generation -> 0 Milvus RPCs
        if target.explicit_empty:
            diag_empty = budget_tracker.snapshot_diagnostics(
                warm_cold_state=warm_cold_state,
                activation_epoch=target.activation_epoch,
                activated_at_utc=activated_at_utc,
                effective_cutoff_utc=plan.effective_cutoff_utc,
                completion_proven=True,
                internal_outcome_class="EMPTY_CORPUS",
                negative_cache_allowed=True,
            )
            return VectorSearchAdapterOutcome(
                status=SearchAdapterStatus.EMPTY_CORPUS,
                disposition=RetrievalDisposition.EMPTY_CORPUS,
                candidates=(),
                attempt_diagnostics=(),
                execution_diagnostics=diag_empty,
                excluded_below_threshold=0,
                excluded_duplicate_chunk=0,
                completion_proven=True,
                truncated_by_provider_limit=False,
                stopped_by_budget_limit=False,
                reader_pin_released=True,
            )

        # Case 2: Non-empty ACTIVE generation with 0 eligible chunks in scope -> 0 Milvus RPCs
        if plan.eligible_population_size == 0:
            diag_zero = budget_tracker.snapshot_diagnostics(
                warm_cold_state=warm_cold_state,
                activation_epoch=target.activation_epoch,
                activated_at_utc=activated_at_utc,
                effective_cutoff_utc=plan.effective_cutoff_utc,
                completion_proven=True,
                internal_outcome_class="NO_RELEVANT_HIT",
                negative_cache_allowed=True,
            )
            return VectorSearchAdapterOutcome(
                status=SearchAdapterStatus.NO_QUALIFYING_NEIGHBORS,
                disposition=RetrievalDisposition.NO_RELEVANT_HIT,
                candidates=(),
                attempt_diagnostics=(),
                execution_diagnostics=diag_zero,
                excluded_below_threshold=0,
                excluded_duplicate_chunk=0,
                completion_proven=True,
                truncated_by_provider_limit=False,
                stopped_by_budget_limit=False,
                reader_pin_released=True,
            )

        # Non-empty searchable plan: re-verify query vector, prefilter, and SealedRowDigestIndex pre-I/O
        if (
            target.locator is None
            or target.server_collection_id is None
            or plan.prefilter is None
            or plan.query_vector_fp32_sha256 is None
            or prepared_query.query_vector is None
        ):
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED,
                "SEARCHABLE_PLAN_MISSING_REQUIRED_BINDINGS",
            )
        qvec_vals, _qvec_bytes, qvec_sha = validate_query_vector_pre_search(
            prepared_query.query_vector, policy=cfg
        )
        if qvec_sha != plan.query_vector_fp32_sha256:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.INVALID_QUERY_VECTOR,
                "QUERY_VECTOR_SHA256_MISMATCH",
            )
        if (
            prepared_query.sealed_row_index is None
            or type(prepared_query.sealed_row_index) is not SealedRowDigestIndex
        ):
            raise RetrievalPreconditionError(
                RetrievalFailureCode.SEAL_OR_ROW_PROOF_UNAVAILABLE,
                "SEALED_ROW_DIGEST_INDEX_MISSING",
            )
        verified_row_index = _fresh(
            prepared_query.sealed_row_index, SealedRowDigestIndex
        )
        if (
            verified_row_index.locator != target.locator
            or verified_row_index.owner_sha256 != target.owner_sha256
            or verified_row_index.expected_row_root_sha256 != target.row_root_sha256
        ):
            raise RetrievalPreconditionError(
                RetrievalFailureCode.SEAL_OR_ROW_PROOF_UNAVAILABLE,
                "SEALED_ROW_DIGEST_INDEX_PIN_MISMATCH",
            )

        sealed_by_chunk_id: dict[UUID, SealedRowDigestEntry] = {
            entry.chunk_id: entry for entry in verified_row_index.entries
        }
        allowed_subset_ids: frozenset[UUID] | None = (
            None
            if plan.prefilter.full_generation_authorized
            else frozenset(plan.prefilter.eligible_chunk_ids)
        )

        # Check remaining monotonic deadline before read-only metadata / pin checks
        if budget_tracker.cleanup_grace_entered or budget_tracker.remaining_deadline_ms() <= 0:
            budget_tracker.enter_cleanup_grace()
            return VectorSearchAdapterOutcome(
                status=SearchAdapterStatus.PROVIDER_TIMEOUT,
                disposition=RetrievalDisposition.PROVIDER_TIMEOUT,
                candidates=(),
                attempt_diagnostics=(),
                execution_diagnostics=budget_tracker.snapshot_diagnostics(
                    warm_cold_state=warm_cold_state,
                    activation_epoch=target.activation_epoch,
                    activated_at_utc=activated_at_utc,
                    effective_cutoff_utc=plan.effective_cutoff_utc,
                    completion_proven=False,
                    internal_outcome_class="PROVIDER_TIMEOUT",
                    negative_cache_allowed=False,
                ),
                excluded_below_threshold=0,
                excluded_duplicate_chunk=0,
                completion_proven=False,
                truncated_by_provider_limit=False,
                stopped_by_budget_limit=False,
                reader_pin_released=True,
                failure_detail_code="DEADLINE_EXHAUSTED_BEFORE_DESCRIBE",
            )

        # Read-only collection & index compatibility verification (0 mutations/loads/repairs)
        try:
            exists = self._port.has_collection(target.locator)
        except (MilvusSearchTimeoutError, TimeoutError):
            budget_tracker.enter_cleanup_grace()
            return self._failure_outcome(
                status=SearchAdapterStatus.PROVIDER_TIMEOUT,
                disposition=RetrievalDisposition.PROVIDER_TIMEOUT,
                detail_code="HAS_COLLECTION_TIMEOUT",
                attempt_diags=(),
                budget_tracker=budget_tracker,
                plan=plan,
                warm_cold_state=warm_cold_state,
                activated_at_utc=activated_at_utc,
                reader_pin_released=True,
            )
        except (MilvusSearchUnavailableError, ConnectionError):
            return self._failure_outcome(
                status=SearchAdapterStatus.PROVIDER_UNAVAILABLE,
                disposition=RetrievalDisposition.PROVIDER_UNAVAILABLE,
                detail_code="HAS_COLLECTION_UNAVAILABLE",
                attempt_diags=(),
                budget_tracker=budget_tracker,
                plan=plan,
                warm_cold_state=warm_cold_state,
                activated_at_utc=activated_at_utc,
                reader_pin_released=True,
            )
        if exists is not True:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.TARGET_NOT_READABLE,
                "TARGET_COLLECTION_MISSING",
            )

        try:
            desc = self._port.describe_collection(target.locator)
        except (MilvusSearchTimeoutError, TimeoutError):
            budget_tracker.enter_cleanup_grace()
            return self._failure_outcome(
                status=SearchAdapterStatus.PROVIDER_TIMEOUT,
                disposition=RetrievalDisposition.PROVIDER_TIMEOUT,
                detail_code="DESCRIBE_COLLECTION_TIMEOUT",
                attempt_diags=(),
                budget_tracker=budget_tracker,
                plan=plan,
                warm_cold_state=warm_cold_state,
                activated_at_utc=activated_at_utc,
                reader_pin_released=True,
            )
        except (MilvusSearchUnavailableError, ConnectionError):
            return self._failure_outcome(
                status=SearchAdapterStatus.PROVIDER_UNAVAILABLE,
                disposition=RetrievalDisposition.PROVIDER_UNAVAILABLE,
                detail_code="DESCRIBE_COLLECTION_UNAVAILABLE",
                attempt_diags=(),
                budget_tracker=budget_tracker,
                plan=plan,
                warm_cold_state=warm_cold_state,
                activated_at_utc=activated_at_utc,
                reader_pin_released=True,
            )
        except MilvusStagingError as exc:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.TARGET_NOT_READABLE,
                f"DESCRIBE_COLLECTION_FAILED_{exc.record.rejection_code.value}",
            ) from exc

        _validate_live_collection_descriptor_for_search(
            desc,
            plan=plan,
            expected_entity_count=len(verified_row_index.entries),
            cfg=cfg,
        )

        # Acquire scoped reader pin and guarantee release in finally within cleanup grace
        pin_token: str | None = None
        pin_released = True
        try:
            pin_token = self._port.acquire_reader_pin(
                locator=target.locator,
                server_collection_id=target.server_collection_id,
            )
            pin_released = False
        except (MilvusSearchTimeoutError, TimeoutError):
            budget_tracker.enter_cleanup_grace()
            return self._failure_outcome(
                status=SearchAdapterStatus.PROVIDER_TIMEOUT,
                disposition=RetrievalDisposition.PROVIDER_TIMEOUT,
                detail_code="READER_PIN_TIMEOUT",
                attempt_diags=(),
                budget_tracker=budget_tracker,
                plan=plan,
                warm_cold_state=warm_cold_state,
                activated_at_utc=activated_at_utc,
                reader_pin_released=True,
            )
        except (MilvusSearchUnavailableError, ConnectionError):
            return self._failure_outcome(
                status=SearchAdapterStatus.PROVIDER_UNAVAILABLE,
                disposition=RetrievalDisposition.PROVIDER_UNAVAILABLE,
                detail_code="READER_PIN_UNAVAILABLE",
                attempt_diags=(),
                budget_tracker=budget_tracker,
                plan=plan,
                warm_cold_state=warm_cold_state,
                activated_at_utc=activated_at_utc,
                reader_pin_released=True,
            )

        attempt_diags: list[SearchAttemptDiagnostic] = []
        seen_by_chunk_id: dict[UUID, ValidatedVectorCandidateContract] = {}
        qualifying_by_chunk_id: dict[UUID, ValidatedVectorCandidateContract] = {}
        adjudicated_chunk_ids: set[UUID] = set()
        excluded_below_threshold = 0
        excluded_duplicate_chunk = 0
        completion_proven = False
        stopped_by_budget_limit = False
        next_cursor: str | None = None

        try:
            while True:
                try:
                    reservation = budget_tracker.reserve_provider_search_attempt(
                        plan_fingerprint=plan.plan_fingerprint,
                        cursor=next_cursor,
                    )
                except BudgetExhaustedError as exc:
                    if exc.reason in (
                        BudgetExhaustionReason.DEADLINE_EXHAUSTED,
                        BudgetExhaustionReason.CLEANUP_GRACE_ACTIVE,
                    ):
                        budget_tracker.enter_cleanup_grace()
                        return self._failure_outcome(
                            status=SearchAdapterStatus.PROVIDER_TIMEOUT,
                            disposition=RetrievalDisposition.PROVIDER_TIMEOUT,
                            detail_code=exc.diagnostic.detail_code,
                            attempt_diags=tuple(attempt_diags),
                            budget_tracker=budget_tracker,
                            plan=plan,
                            warm_cold_state=warm_cold_state,
                            activated_at_utc=activated_at_utc,
                            reader_pin_released=True,
                        )
                    if exc.reason == BudgetExhaustionReason.REPEATED_CURSOR:
                        return self._failure_outcome(
                            status=SearchAdapterStatus.INVALID_RESPONSE,
                            disposition=RetrievalDisposition.INVALID_RESPONSE,
                            detail_code=exc.diagnostic.detail_code,
                            attempt_diags=tuple(attempt_diags),
                            budget_tracker=budget_tracker,
                            plan=plan,
                            warm_cold_state=warm_cold_state,
                            activated_at_utc=activated_at_utc,
                            reader_pin_released=True,
                        )
                    stopped_by_budget_limit = True
                    break

                page_limit = min(reservation.remaining_candidates, MAX_ITEMS_PER_PAGE)
                max_page_bytes = min(
                    MAX_PROVIDER_RAW_BYTES_PER_PAGE,
                    reservation.remaining_transport_bytes,
                )
                elapsed_before = budget_tracker.elapsed_ms()

                try:
                    raw_page = self._port.search_read_only(
                        locator=target.locator,
                        server_collection_id=target.server_collection_id,
                        query_vector=qvec_vals,
                        filter_expression=plan.prefilter.predicate_expression,
                        limit=page_limit,
                        ef_search=target.ef_search,
                        consistency_level="STRONG",
                        output_fields=REQUIRED_MILVUS_SEARCH_OUTPUT_FIELDS,
                        cursor=next_cursor,
                        timeout_ms=reservation.effective_timeout_ms,
                        max_response_bytes=max_page_bytes,
                    )
                except (MilvusSearchTimeoutError, TimeoutError):
                    call_elapsed = max(0, budget_tracker.elapsed_ms() - elapsed_before)
                    attempt_diags.append(
                        SearchAttemptDiagnostic(
                            attempt_number=reservation.attempt_number,
                            page_number=reservation.page_number,
                            effective_timeout_ms=reservation.effective_timeout_ms,
                            elapsed_ms=call_elapsed,
                            requested_limit=page_limit,
                            candidates_returned=0,
                            raw_transport_bytes=0,
                            cursor_supplied=next_cursor is not None,
                            next_cursor_present=False,
                            terminal_end=False,
                            outcome="PROVIDER_TIMEOUT",
                            detail_code="PROVIDER_RPC_TIMEOUT",
                        )
                    )
                    budget_tracker.enter_cleanup_grace()
                    return self._failure_outcome(
                        status=SearchAdapterStatus.PROVIDER_TIMEOUT,
                        disposition=RetrievalDisposition.PROVIDER_TIMEOUT,
                        detail_code="PROVIDER_RPC_TIMEOUT",
                        attempt_diags=tuple(attempt_diags),
                        budget_tracker=budget_tracker,
                        plan=plan,
                        warm_cold_state=warm_cold_state,
                        activated_at_utc=activated_at_utc,
                        reader_pin_released=True,
                    )
                except (MilvusSearchUnavailableError, ConnectionError):
                    call_elapsed = max(0, budget_tracker.elapsed_ms() - elapsed_before)
                    attempt_diags.append(
                        SearchAttemptDiagnostic(
                            attempt_number=reservation.attempt_number,
                            page_number=reservation.page_number,
                            effective_timeout_ms=reservation.effective_timeout_ms,
                            elapsed_ms=call_elapsed,
                            requested_limit=page_limit,
                            candidates_returned=0,
                            raw_transport_bytes=0,
                            cursor_supplied=next_cursor is not None,
                            next_cursor_present=False,
                            terminal_end=False,
                            outcome="PROVIDER_UNAVAILABLE",
                            detail_code="PROVIDER_RPC_UNAVAILABLE",
                        )
                    )
                    if self._retry_backoff_ms is not None:
                        try:
                            backoff_ms = budget_tracker.reserve_retry_backoff(
                                requested_backoff_ms=self._retry_backoff_ms,
                                plan_fingerprint=plan.plan_fingerprint,
                            )
                        except BudgetExhaustedError:
                            return self._failure_outcome(
                                status=SearchAdapterStatus.PROVIDER_UNAVAILABLE,
                                disposition=RetrievalDisposition.PROVIDER_UNAVAILABLE,
                                detail_code="PROVIDER_RPC_UNAVAILABLE",
                                attempt_diags=tuple(attempt_diags),
                                budget_tracker=budget_tracker,
                                plan=plan,
                                warm_cold_state=warm_cold_state,
                                activated_at_utc=activated_at_utc,
                                reader_pin_released=True,
                            )
                        if self._backoff_wait_hook is not None:
                            self._backoff_wait_hook(backoff_ms)
                        continue
                    return self._failure_outcome(
                        status=SearchAdapterStatus.PROVIDER_UNAVAILABLE,
                        disposition=RetrievalDisposition.PROVIDER_UNAVAILABLE,
                        detail_code="PROVIDER_RPC_UNAVAILABLE",
                        attempt_diags=tuple(attempt_diags),
                        budget_tracker=budget_tracker,
                        plan=plan,
                        warm_cold_state=warm_cold_state,
                        activated_at_utc=activated_at_utc,
                        reader_pin_released=True,
                    )
                except (MilvusSearchResponseTooLargeError, MilvusSearchProtocolError) as exc:
                    call_elapsed = max(0, budget_tracker.elapsed_ms() - elapsed_before)
                    code = (
                        "PROVIDER_RESPONSE_EXCEEDS_TRANSPORT_CAP"
                        if isinstance(exc, MilvusSearchResponseTooLargeError)
                        else "PROVIDER_PROTOCOL_ERROR"
                    )
                    attempt_diags.append(
                        SearchAttemptDiagnostic(
                            attempt_number=reservation.attempt_number,
                            page_number=reservation.page_number,
                            effective_timeout_ms=reservation.effective_timeout_ms,
                            elapsed_ms=call_elapsed,
                            requested_limit=page_limit,
                            candidates_returned=0,
                            raw_transport_bytes=0,
                            cursor_supplied=next_cursor is not None,
                            next_cursor_present=False,
                            terminal_end=False,
                            outcome="INVALID_RESPONSE",
                            detail_code=code,
                        )
                    )
                    return self._failure_outcome(
                        status=SearchAdapterStatus.INVALID_RESPONSE,
                        disposition=RetrievalDisposition.INVALID_RESPONSE,
                        detail_code=code,
                        attempt_diags=tuple(attempt_diags),
                        budget_tracker=budget_tracker,
                        plan=plan,
                        warm_cold_state=warm_cold_state,
                        activated_at_utc=activated_at_utc,
                        reader_pin_released=True,
                    )

                call_elapsed = max(0, budget_tracker.elapsed_ms() - elapsed_before)

                # Post-call monotonic deadline check (OR-TRACE-04: PROVIDER_TIMEOUT beats cap/hits)
                if (
                    call_elapsed > reservation.effective_timeout_ms
                    or budget_tracker.remaining_deadline_ms() <= 0
                ):
                    attempt_diags.append(
                        SearchAttemptDiagnostic(
                            attempt_number=reservation.attempt_number,
                            page_number=reservation.page_number,
                            effective_timeout_ms=reservation.effective_timeout_ms,
                            elapsed_ms=call_elapsed,
                            requested_limit=page_limit,
                            candidates_returned=0,
                            raw_transport_bytes=0,
                            cursor_supplied=next_cursor is not None,
                            next_cursor_present=False,
                            terminal_end=False,
                            outcome="PROVIDER_TIMEOUT",
                            detail_code="POST_RPC_DEADLINE_EXHAUSTED",
                        )
                    )
                    budget_tracker.enter_cleanup_grace()
                    return self._failure_outcome(
                        status=SearchAdapterStatus.PROVIDER_TIMEOUT,
                        disposition=RetrievalDisposition.PROVIDER_TIMEOUT,
                        detail_code="POST_RPC_DEADLINE_EXHAUSTED",
                        attempt_diags=tuple(attempt_diags),
                        budget_tracker=budget_tracker,
                        plan=plan,
                        warm_cold_state=warm_cold_state,
                        activated_at_utc=activated_at_utc,
                        reader_pin_released=True,
                    )

                # Pre-acceptance envelope validation (dimensions, metric, consistency, transport bytes, item count)
                env_err = self._validate_raw_page_envelope(
                    raw_page,
                    plan=plan,
                    cfg=cfg,
                    page_limit=page_limit,
                    max_page_bytes=max_page_bytes,
                )
                if env_err is not None:
                    attempt_diags.append(
                        SearchAttemptDiagnostic(
                            attempt_number=reservation.attempt_number,
                            page_number=reservation.page_number,
                            effective_timeout_ms=reservation.effective_timeout_ms,
                            elapsed_ms=call_elapsed,
                            requested_limit=page_limit,
                            candidates_returned=0,
                            raw_transport_bytes=0,
                            cursor_supplied=next_cursor is not None,
                            next_cursor_present=False,
                            terminal_end=False,
                            outcome="INVALID_RESPONSE",
                            detail_code=env_err,
                        )
                    )
                    return self._failure_outcome(
                        status=SearchAdapterStatus.INVALID_RESPONSE,
                        disposition=RetrievalDisposition.INVALID_RESPONSE,
                        detail_code=env_err,
                        attempt_diags=tuple(attempt_diags),
                        budget_tracker=budget_tracker,
                        plan=plan,
                        warm_cold_state=warm_cold_state,
                        activated_at_utc=activated_at_utc,
                        reader_pin_released=True,
                    )

                effective_raw_bytes = max(
                    raw_page.raw_bytes_size,
                    len(raw_page.candidates) * MIN_RAW_CANDIDATE_WIRE_BYTES,
                )
                if effective_raw_bytes > max_page_bytes:
                    attempt_diags.append(
                        SearchAttemptDiagnostic(
                            attempt_number=reservation.attempt_number,
                            page_number=reservation.page_number,
                            effective_timeout_ms=reservation.effective_timeout_ms,
                            elapsed_ms=call_elapsed,
                            requested_limit=page_limit,
                            candidates_returned=0,
                            raw_transport_bytes=0,
                            cursor_supplied=next_cursor is not None,
                            next_cursor_present=False,
                            terminal_end=False,
                            outcome="INVALID_RESPONSE",
                            detail_code="PROVIDER_RESPONSE_EXCEEDS_TRANSPORT_CAP",
                        )
                    )
                    return self._failure_outcome(
                        status=SearchAdapterStatus.INVALID_RESPONSE,
                        disposition=RetrievalDisposition.INVALID_RESPONSE,
                        detail_code="PROVIDER_RESPONSE_EXCEEDS_TRANSPORT_CAP",
                        attempt_diags=tuple(attempt_diags),
                        budget_tracker=budget_tracker,
                        plan=plan,
                        warm_cold_state=warm_cold_state,
                        activated_at_utc=activated_at_utc,
                        reader_pin_released=True,
                    )

                # Charge shared monotonic tracker (validates non-blank non-repeated cursor & caps)
                try:
                    budget_tracker.record_provider_page_result(
                        candidates_in_page=len(raw_page.candidates),
                        raw_transport_bytes=effective_raw_bytes,
                        next_cursor=raw_page.next_cursor,
                    )
                except BudgetExhaustedError as exc:
                    attempt_diags.append(
                        SearchAttemptDiagnostic(
                            attempt_number=reservation.attempt_number,
                            page_number=reservation.page_number,
                            effective_timeout_ms=reservation.effective_timeout_ms,
                            elapsed_ms=call_elapsed,
                            requested_limit=page_limit,
                            candidates_returned=len(raw_page.candidates),
                            raw_transport_bytes=min(
                                effective_raw_bytes, MAX_PROVIDER_RAW_BYTES_PER_PAGE
                            ),
                            cursor_supplied=next_cursor is not None,
                            next_cursor_present=raw_page.next_cursor is not None,
                            terminal_end=raw_page.terminal_end,
                            outcome="INVALID_RESPONSE",
                            detail_code=exc.diagnostic.detail_code,
                        )
                    )
                    return self._failure_outcome(
                        status=SearchAdapterStatus.INVALID_RESPONSE,
                        disposition=RetrievalDisposition.INVALID_RESPONSE,
                        detail_code=exc.diagnostic.detail_code,
                        attempt_diags=tuple(attempt_diags),
                        budget_tracker=budget_tracker,
                        plan=plan,
                        warm_cold_state=warm_cold_state,
                        activated_at_utc=activated_at_utc,
                        reader_pin_released=True,
                    )

                # Authenticate EVERY candidate on the page BEFORE accepting ANY hit
                page_candidates: list[ValidatedVectorCandidateContract] = []
                for raw_row in raw_page.candidates:
                    cand, row_err = _validate_and_authenticate_candidate_row(
                        raw_row,
                        plan=plan,
                        query_vector=qvec_vals,
                        sealed_by_chunk_id=sealed_by_chunk_id,
                        allowed_subset_chunk_ids=allowed_subset_ids,
                        page_number=reservation.page_number,
                        attempt_number=reservation.attempt_number,
                        cfg=cfg,
                    )
                    if row_err is not None or cand is None:
                        attempt_diags.append(
                            SearchAttemptDiagnostic(
                                attempt_number=reservation.attempt_number,
                                page_number=reservation.page_number,
                                effective_timeout_ms=reservation.effective_timeout_ms,
                                elapsed_ms=call_elapsed,
                                requested_limit=page_limit,
                                candidates_returned=len(raw_page.candidates),
                                raw_transport_bytes=effective_raw_bytes,
                                cursor_supplied=next_cursor is not None,
                                next_cursor_present=raw_page.next_cursor is not None,
                                terminal_end=raw_page.terminal_end,
                                outcome="INVALID_RESPONSE",
                                detail_code=row_err or "CANDIDATE_VALIDATION_FAILED",
                            )
                        )
                        return self._failure_outcome(
                            status=SearchAdapterStatus.INVALID_RESPONSE,
                            disposition=RetrievalDisposition.INVALID_RESPONSE,
                            detail_code=row_err or "CANDIDATE_VALIDATION_FAILED",
                            attempt_diags=tuple(attempt_diags),
                            budget_tracker=budget_tracker,
                            plan=plan,
                            warm_cold_state=warm_cold_state,
                            activated_at_utc=activated_at_utc,
                            reader_pin_released=True,
                        )
                    page_candidates.append(cand)

                # Check duplicate consistency & apply inclusive 4dp relevance threshold
                for cand in page_candidates:
                    prev = seen_by_chunk_id.get(cand.chunk_id)
                    if prev is not None:
                        if (
                            prev.raw_distance != cand.raw_distance
                            or prev.similarity_score != cand.similarity_score
                            or prev.document_revision_id != cand.document_revision_id
                            or prev.vector_content_id != cand.vector_content_id
                            or prev.vector_fp32_le_sha256 != cand.vector_fp32_le_sha256
                            or prev.chunk_text_sha256 != cand.chunk_text_sha256
                        ):
                            attempt_diags.append(
                                SearchAttemptDiagnostic(
                                    attempt_number=reservation.attempt_number,
                                    page_number=reservation.page_number,
                                    effective_timeout_ms=reservation.effective_timeout_ms,
                                    elapsed_ms=call_elapsed,
                                    requested_limit=page_limit,
                                    candidates_returned=len(raw_page.candidates),
                                    raw_transport_bytes=effective_raw_bytes,
                                    cursor_supplied=next_cursor is not None,
                                    next_cursor_present=raw_page.next_cursor is not None,
                                    terminal_end=raw_page.terminal_end,
                                    outcome="INVALID_RESPONSE",
                                    detail_code="CONFLICTING_DUPLICATE_CHUNK",
                                )
                            )
                            return self._failure_outcome(
                                status=SearchAdapterStatus.INVALID_RESPONSE,
                                disposition=RetrievalDisposition.INVALID_RESPONSE,
                                detail_code="CONFLICTING_DUPLICATE_CHUNK",
                                attempt_diags=tuple(attempt_diags),
                                budget_tracker=budget_tracker,
                                plan=plan,
                                warm_cold_state=warm_cold_state,
                                activated_at_utc=activated_at_utc,
                                reader_pin_released=True,
                            )
                        excluded_duplicate_chunk += 1
                        continue

                    seen_by_chunk_id[cand.chunk_id] = cand
                    adjudicated_chunk_ids.add(cand.chunk_id)
                    if cand.similarity_score < plan.effective_min_relevance_score:
                        excluded_below_threshold += 1
                    else:
                        qualifying_by_chunk_id[cand.chunk_id] = cand

                # Positive completion proof requires adjudicating ALL members of the
                # authenticated eligible set E_pre (BLK-6.6-S1-01).
                all_eligible_adjudicated = (
                    len(adjudicated_chunk_ids) == plan.eligible_population_size
                )
                if (
                    raw_page.terminal_end
                    and len(adjudicated_chunk_ids) == 0
                    and plan.eligible_population_size > 0
                ):
                    attempt_diags.append(
                        SearchAttemptDiagnostic(
                            attempt_number=reservation.attempt_number,
                            page_number=reservation.page_number,
                            effective_timeout_ms=reservation.effective_timeout_ms,
                            elapsed_ms=call_elapsed,
                            requested_limit=page_limit,
                            candidates_returned=len(raw_page.candidates),
                            raw_transport_bytes=effective_raw_bytes,
                            cursor_supplied=next_cursor is not None,
                            next_cursor_present=raw_page.next_cursor is not None,
                            terminal_end=raw_page.terminal_end,
                            outcome="INVALID_RESPONSE",
                            detail_code="CONTRADICTORY_EMPTY_TERMINAL_END",
                        )
                    )
                    return self._failure_outcome(
                        status=SearchAdapterStatus.INVALID_RESPONSE,
                        disposition=RetrievalDisposition.INVALID_RESPONSE,
                        detail_code="CONTRADICTORY_EMPTY_TERMINAL_END",
                        attempt_diags=tuple(attempt_diags),
                        budget_tracker=budget_tracker,
                        plan=plan,
                        warm_cold_state=warm_cold_state,
                        activated_at_utc=activated_at_utc,
                        reader_pin_released=True,
                    )

                attempt_diags.append(
                    SearchAttemptDiagnostic(
                        attempt_number=reservation.attempt_number,
                        page_number=reservation.page_number,
                        effective_timeout_ms=reservation.effective_timeout_ms,
                        elapsed_ms=call_elapsed,
                        requested_limit=page_limit,
                        candidates_returned=len(raw_page.candidates),
                        raw_transport_bytes=effective_raw_bytes,
                        cursor_supplied=next_cursor is not None,
                        next_cursor_present=raw_page.next_cursor is not None,
                        terminal_end=raw_page.terminal_end,
                        outcome="OK",
                    )
                )

                completion_proven = all_eligible_adjudicated

                if completion_proven:
                    break
                if len(qualifying_by_chunk_id) >= plan.top_k:
                    break

                # Check budget/response cap exhaustion BEFORE checking next_cursor is None
                # so single-page searches hitting candidate/page/attempt/byte caps truthfully
                # set stopped_by_budget_limit=True (BLK-6.6-S1-02).
                next_budget_block = self._classify_next_page_budget_state(budget_tracker)
                if next_budget_block in (
                    BudgetExhaustionReason.DEADLINE_EXHAUSTED,
                    BudgetExhaustionReason.CLEANUP_GRACE_ACTIVE,
                ):
                    budget_tracker.enter_cleanup_grace()
                    return self._failure_outcome(
                        status=SearchAdapterStatus.PROVIDER_TIMEOUT,
                        disposition=RetrievalDisposition.PROVIDER_TIMEOUT,
                        detail_code=next_budget_block.value,
                        attempt_diags=tuple(attempt_diags),
                        budget_tracker=budget_tracker,
                        plan=plan,
                        warm_cold_state=warm_cold_state,
                        activated_at_utc=activated_at_utc,
                        reader_pin_released=True,
                    )
                if next_budget_block is not None:
                    stopped_by_budget_limit = True
                    break
                if raw_page.next_cursor is None:
                    # Stopped strictly below all caps with unproven completion (short unproven ANN page)
                    break

                next_cursor = raw_page.next_cursor
        finally:
            if pin_token is not None and not pin_released:
                self._port.release_reader_pin(
                    locator=target.locator, pin_token=pin_token
                )
                pin_released = True

        # Post-loop outcome classification (D66-11)
        if qualifying_by_chunk_id:
            ordered = tuple(
                sorted(
                    qualifying_by_chunk_id.values(),
                    key=lambda c: (
                        -c.similarity_score,
                        str(c.chunk_id),
                        str(c.document_revision_id),
                    ),
                )
            )
            truncated_by_provider = (not completion_proven) and (
                len(ordered) < plan.top_k
            )
            diag_hit = budget_tracker.snapshot_diagnostics(
                warm_cold_state=warm_cold_state,
                activation_epoch=target.activation_epoch,
                activated_at_utc=activated_at_utc,
                effective_cutoff_utc=plan.effective_cutoff_utc,
                completion_proven=completion_proven,
                internal_outcome_class="HIT",
                negative_cache_allowed=False,
            )
            return VectorSearchAdapterOutcome(
                status=SearchAdapterStatus.CANDIDATES_FOUND,
                disposition=RetrievalDisposition.HIT,
                candidates=ordered,
                attempt_diagnostics=tuple(attempt_diags),
                execution_diagnostics=diag_hit,
                excluded_below_threshold=excluded_below_threshold,
                excluded_duplicate_chunk=excluded_duplicate_chunk,
                completion_proven=completion_proven,
                truncated_by_provider_limit=truncated_by_provider,
                stopped_by_budget_limit=stopped_by_budget_limit,
                reader_pin_released=pin_released,
            )

        # Zero qualifying candidates: strictly enforce Rule 3 zero-hit state machine
        diag_zero_res = budget_tracker.snapshot_diagnostics(
            warm_cold_state=warm_cold_state,
            activation_epoch=target.activation_epoch,
            activated_at_utc=activated_at_utc,
            effective_cutoff_utc=plan.effective_cutoff_utc,
            completion_proven=completion_proven,
            internal_outcome_class=(
                "NO_RELEVANT_HIT" if completion_proven else "SEARCH_INCOMPLETE"
            ),
            negative_cache_allowed=completion_proven,
        )
        try:
            zero_disp = classify_zero_hit_outcome(
                active_generation_empty=False,
                completion_proven=completion_proven,
                can_advance_same_scope=False,
                stopped_by_response_limit=stopped_by_budget_limit,
                diagnostics=diag_zero_res,
            )
        except SearchIncompleteError as inc_err:
            return VectorSearchAdapterOutcome(
                status=SearchAdapterStatus.SEARCH_INCOMPLETE,
                disposition=None,
                candidates=(),
                attempt_diagnostics=tuple(attempt_diags),
                execution_diagnostics=diag_zero_res,
                excluded_below_threshold=excluded_below_threshold,
                excluded_duplicate_chunk=excluded_duplicate_chunk,
                completion_proven=False,
                truncated_by_provider_limit=False,
                stopped_by_budget_limit=stopped_by_budget_limit,
                reader_pin_released=pin_released,
                failure_detail_code=inc_err.diagnostic.detail_code,
                incomplete_error=inc_err,
            )

        if zero_disp != RetrievalDisposition.NO_RELEVANT_HIT:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED,
                "UNEXPECTED_ZERO_HIT_CLASSIFICATION",
            )
        return VectorSearchAdapterOutcome(
            status=SearchAdapterStatus.NO_QUALIFYING_NEIGHBORS,
            disposition=RetrievalDisposition.NO_RELEVANT_HIT,
            candidates=(),
            attempt_diagnostics=tuple(attempt_diags),
            execution_diagnostics=diag_zero_res,
            excluded_below_threshold=excluded_below_threshold,
            excluded_duplicate_chunk=excluded_duplicate_chunk,
            completion_proven=True,
            truncated_by_provider_limit=False,
            stopped_by_budget_limit=False,
            reader_pin_released=pin_released,
        )

    def _validate_raw_page_envelope(
        self,
        raw_page: Any,
        *,
        plan: TrustedRetrievalQueryPlan,
        cfg: KnowledgePolicyConfig,
        page_limit: int,
        max_page_bytes: int,
    ) -> str | None:
        if not isinstance(raw_page, MilvusRawSearchPage):
            return "MALFORMED_PAGE_TYPE"
        if (
            isinstance(raw_page.raw_bytes_size, bool)
            or not isinstance(raw_page.raw_bytes_size, int)
            or raw_page.raw_bytes_size < 0
        ):
            return "INVALID_PAGE_BYTE_SIZE"
        if raw_page.raw_bytes_size > max_page_bytes:
            return "PROVIDER_RESPONSE_EXCEEDS_TRANSPORT_CAP"
        if (
            type(raw_page.consistency_level) is not str  # noqa: E721
            or raw_page.consistency_level.upper() != "STRONG"
        ):
            return "INCOMPATIBLE_CONSISTENCY_LEVEL"
        if (
            type(raw_page.metric_type) is not str  # noqa: E721
            or raw_page.metric_type != str(cfg.index.metric)
        ):
            return "INCOMPATIBLE_DISTANCE_METRIC"
        if (
            isinstance(raw_page.embedding_dimension, bool)
            or not isinstance(raw_page.embedding_dimension, int)
            or raw_page.embedding_dimension != plan.target.embedding_dimension
        ):
            return "INCOMPATIBLE_EMBEDDING_DIMENSION"
        if raw_page.server_collection_id != plan.target.server_collection_id:
            return "SERVER_COLLECTION_ID_CHANGED"
        if not isinstance(raw_page.candidates, tuple):
            return "MALFORMED_CANDIDATES_CONTAINER"
        if len(raw_page.candidates) > page_limit:
            return "PAGE_CANDIDATE_COUNT_EXCEEDS_LIMIT"
        if type(raw_page.terminal_end) is not bool:  # noqa: E721
            return "INVALID_TERMINAL_END_FLAG"
        if raw_page.terminal_end and raw_page.next_cursor is not None:
            return "CONTRADICTORY_TERMINAL_END_AND_CURSOR"
        return None

    def _failure_outcome(
        self,
        *,
        status: SearchAdapterStatus,
        disposition: RetrievalDisposition,
        detail_code: str,
        attempt_diags: tuple[SearchAttemptDiagnostic, ...],
        budget_tracker: SharedRetrievalBudgetTracker,
        plan: TrustedRetrievalQueryPlan,
        warm_cold_state: WarmColdState,
        activated_at_utc: datetime | None,
        reader_pin_released: bool,
    ) -> VectorSearchAdapterOutcome:
        return VectorSearchAdapterOutcome(
            status=status,
            disposition=disposition,
            candidates=(),
            attempt_diagnostics=attempt_diags,
            execution_diagnostics=budget_tracker.snapshot_diagnostics(
                warm_cold_state=warm_cold_state,
                activation_epoch=plan.target.activation_epoch,
                activated_at_utc=activated_at_utc,
                effective_cutoff_utc=plan.effective_cutoff_utc,
                completion_proven=False,
                internal_outcome_class=disposition.value,
                negative_cache_allowed=False,
            ),
            excluded_below_threshold=0,
            excluded_duplicate_chunk=0,
            completion_proven=False,
            truncated_by_provider_limit=False,
            stopped_by_budget_limit=False,
            reader_pin_released=reader_pin_released,
            failure_detail_code=detail_code,
        )


_FULL_GEN_PREDICATE_RE = re.compile(
    r'^tenant_id == "([0-9a-f-]{36})" and corpus_generation_id == "([0-9a-f-]{36})"$'
)
_SUBSET_PREDICATE_RE = re.compile(
    r'^tenant_id == "([0-9a-f-]{36})" and corpus_generation_id == "([0-9a-f-]{36})" and chunk_id in \[([^\]]+)\]$'
)
_PAGE_CURSOR_RE = re.compile(r"^offset:([0-9]+)$")


class InMemoryReadOnlyMilvusSearchAdapter:
    """Strictly read-only offline `MilvusReadOnlySearchPort` backed by `InMemoryIsolatedMilvusStore`.

    Exposes ONLY the 5 read-only methods of `MilvusReadOnlySearchPort` and performs zero writes,
    loads, index builds, flushes, or collection state mutations.
    """

    def __init__(
        self,
        store: InMemoryIsolatedMilvusStore,
        *,
        page_size: int | None = None,
    ) -> None:
        self._store = store
        self._page_size = page_size
        self._active_pins: dict[str, str] = {}
        self.search_calls: int = 0

    def has_collection(self, locator: str) -> bool:
        return self._store.has_collection(locator)

    def describe_collection(self, locator: str) -> MilvusCollectionDescriptor:
        return self._store.describe_collection(locator)

    def acquire_reader_pin(
        self, *, locator: str, server_collection_id: str
    ) -> str:
        state = self._store._collections.get(locator)
        if state is None or state.server_collection_id != server_collection_id:
            raise MilvusSearchUnavailableError("TARGET_COLLECTION_UNAVAILABLE")
        token = f"pin-{uuid4()}"
        self._active_pins[token] = locator
        state.reader_pins += 1
        return token

    def release_reader_pin(self, *, locator: str, pin_token: str) -> None:
        bound_locator = self._active_pins.pop(pin_token, None)
        if bound_locator == locator:
            state = self._store._collections.get(locator)
            if state is not None and state.reader_pins > 0:
                state.reader_pins -= 1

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
        if consistency_level.upper() != "STRONG":
            raise MilvusSearchProtocolError("STRONG_CONSISTENCY_REQUIRED")
        if output_fields != REQUIRED_MILVUS_SEARCH_OUTPUT_FIELDS:
            raise MilvusSearchProtocolError("OUTPUT_FIELDS_MISMATCH")
        if ef_search < 1 or limit < 1 or timeout_ms < 1:
            raise MilvusSearchProtocolError("INVALID_SEARCH_PARAMETERS")

        state = self._store._collections.get(locator)
        if state is None or state.server_collection_id != server_collection_id:
            raise MilvusSearchUnavailableError("COLLECTION_MISSING_OR_RECREATED")
        if not state.loaded or state.index is None or state.quarantined:
            raise MilvusSearchUnavailableError("COLLECTION_NOT_SEARCHABLE")

        # Strictly parse server-constructed predicate expression
        allowed_chunk_ids: set[str] | None = None
        m_full = _FULL_GEN_PREDICATE_RE.fullmatch(filter_expression)
        if m_full is not None:
            pred_tid, pred_gid = m_full.group(1), m_full.group(2)
        else:
            m_sub = _SUBSET_PREDICATE_RE.fullmatch(filter_expression)
            if m_sub is None:
                raise MilvusSearchProtocolError("UNRECOGNIZED_FILTER_EXPRESSION")
            pred_tid, pred_gid = m_sub.group(1), m_sub.group(2)
            raw_ids = [item.strip() for item in m_sub.group(3).split(",")]
            allowed_chunk_ids = set()
            for item in raw_ids:
                if len(item) != 38 or not (item.startswith('"') and item.endswith('"')):
                    raise MilvusSearchProtocolError("MALFORMED_CHUNK_ID_PREDICATE")
                allowed_chunk_ids.add(item[1:-1])

        offset = 0
        if cursor is not None:
            m_cur = _PAGE_CURSOR_RE.fullmatch(cursor)
            if m_cur is None:
                raise MilvusSearchProtocolError("MALFORMED_OFFSET_CURSOR")
            offset = int(m_cur.group(1))

        scored: list[tuple[float, str, dict[str, Any], int]] = []
        for row in state.rows:
            if row.tenant_id != pred_tid or row.corpus_generation_id != pred_gid:
                continue
            if allowed_chunk_ids is not None and row.chunk_id not in allowed_chunk_ids:
                continue
            cos_val = _exact_f64_cosine(query_vector, row.embedding)
            scored.append(
                (
                    cos_val,
                    row.chunk_id,
                    {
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
                        "score": cos_val,
                    },
                    row.estimated_rpc_bytes(),
                )
            )
        scored.sort(key=lambda item: (-item[0], item[1]))

        effective_limit = (
            limit if self._page_size is None else min(limit, self._page_size)
        )
        page_slice = scored[offset : offset + effective_limit]
        next_offset = offset + len(page_slice)
        has_more = next_offset < len(scored)
        raw_bytes = sum(item[3] for item in page_slice) + 64
        if raw_bytes > max_response_bytes:
            raise MilvusSearchResponseTooLargeError(
                "PAGE_TRANSPORT_BYTES_EXCEEDED_PRE_DECODE"
            )

        return MilvusRawSearchPage(
            raw_bytes_size=raw_bytes,
            consistency_level="STRONG",
            metric_type=state.index.metric_type,
            embedding_dimension=len(query_vector),
            server_collection_id=state.server_collection_id,
            candidates=tuple(item[2] for item in page_slice),
            next_cursor=f"offset:{next_offset}" if has_more else None,
            terminal_end=not has_more,
        )


# ============================================================================
# TASK 6.6-CR1: SINGLE-SNAPSHOT POSTGRESQL CITATION RESOLUTION & RESULT ASSEMBLY
# ============================================================================

ShortResultExplanation = Literal[
    "COMPLETE_ELIGIBLE_SET_EXHAUSTED",
    "LIMITED_BY_TOP_K",
    "LIMITED_BY_BYTE_BUDGET",
    "LIMITED_BY_PROVIDER_PAGE_OR_CANDIDATE_CAP",
    "NON_HIT_OUTCOME",
]


class AuthoritativeChunkReleaseRecord(Contract):
    """Authoritative PostgreSQL row joining source, revision, chunk, and active membership (D66-06)."""

    schema_version: Literal["phase6-retrieval-pg-release-record/1.0"] = (
        "phase6-retrieval-pg-release-record/1.0"
    )
    source: KnowledgeSourceContract
    document_revision: KnowledgeDocumentRevisionContract
    chunk: KnowledgeChunkContract
    is_member_of_active_generation: StrictBool = True
    available_at_utc: UTC
    reviewed_at_utc: UTC | None = None
    valid_from_utc: UTC | None = None
    valid_until_utc: UTC | None = None


class PostgresReleaseSnapshot(Contract):
    """Single-statement read-only MVCC PostgreSQL release snapshot across the 5 forced-RLS KB tables."""

    schema_version: Literal["phase6-retrieval-pg-release-snapshot/1.0"] = (
        "phase6-retrieval-pg-release-snapshot/1.0"
    )
    trusted_tenant_id: CanonicalUUID
    snapshot_db_now_utc: UTC
    active_generation: CorpusGenerationContract | None = None
    active_verification_receipt_sha256: Fingerprint | None = None
    records: Annotated[
        tuple[AuthoritativeChunkReleaseRecord, ...],
        Field(max_length=MAX_RETRIEVAL_CANDIDATES),
    ] = ()


_HELPER_LIMITS.update(
    {
        AuthoritativeChunkReleaseRecord: 32_768,
        PostgresReleaseSnapshot: 524_288,
    }
)


class PostgresCitationSnapshotPort(Protocol):
    """Strictly read-only tenant-scoped PostgreSQL release snapshot port (D66-06 / D66-12)."""

    def fetch_release_snapshot(
        self,
        *,
        trusted_tenant_id: UUID,
        pinned_generation_id: UUID,
        candidate_chunk_ids: tuple[UUID, ...],
    ) -> PostgresReleaseSnapshot: ...


class AsyncPostgresCitationSnapshotPort(Protocol):
    """Async read-only PostgreSQL release snapshot port for caller-owned AsyncSession execution."""

    async def fetch_release_snapshot(
        self,
        session: AsyncSession,
        *,
        trusted_tenant_id: UUID,
        pinned_generation_id: UUID,
        candidate_chunk_ids: tuple[UUID, ...],
    ) -> PostgresReleaseSnapshot: ...


_PG_SINGLE_SNAPSHOT_RELEASE_SQL = text(
    """
    SELECT
        clk.snapshot_db_now_utc AS snapshot_db_now_utc,
        g.tenant_id AS gen_tenant_id,
        g.corpus_generation_id AS gen_id,
        g.activation_epoch AS gen_activation_epoch,
        g.state AS gen_state,
        g.corpus_manifest_fingerprint AS gen_manifest_fp,
        g.embedding_model_id AS gen_embedding_model_id,
        g.embedding_artifact_sha256 AS gen_embedding_artifact_sha256,
        g.embedding_dimension AS gen_embedding_dimension,
        g.index_config_fingerprint AS gen_index_config_fp,
        g.eligible_document_revision_ids AS gen_eligible_doc_rev_ids,
        g.eligible_chunk_count AS gen_eligible_chunk_count,
        g.created_at AS gen_created_at,
        g.activated_at AS gen_activated_at,
        g.verification_receipt_sha256 AS gen_verification_receipt_sha256,
        gc.chunk_id AS member_chunk_id,
        c.chunk_id AS chunk_id,
        c.tenant_id AS chunk_tenant_id,
        c.document_revision_id AS chunk_doc_rev_id,
        c.chunk_policy_fingerprint AS chunk_policy_fp,
        c.chunk_index AS chunk_index,
        c.char_start AS chunk_char_start,
        c.char_end AS chunk_char_end,
        c.section_path AS chunk_section_path,
        c.token_count AS chunk_token_count,
        c.tokenizer_revision AS chunk_tokenizer_revision,
        c.embedding_revision AS chunk_embedding_revision,
        c.chunk_text AS chunk_text,
        c.chunk_text_sha256 AS chunk_text_sha256,
        r.document_revision_id AS rev_id,
        r.tenant_id AS rev_tenant_id,
        r.source_id AS rev_source_id,
        r.source_revision AS rev_source_revision,
        r.content_sha256 AS rev_content_sha256,
        r.redaction_policy_fingerprint AS rev_redaction_policy_fp,
        r.byte_length AS rev_byte_length,
        r.tokenizer_revision AS rev_tokenizer_revision,
        r.created_at AS rev_created_at,
        r.reviewed_at AS rev_reviewed_at,
        r.available_at AS rev_available_at,
        r.valid_from AS rev_valid_from,
        r.valid_until AS rev_valid_until,
        s.source_id AS src_id,
        s.tenant_id AS src_tenant_id,
        s.source_type AS src_type,
        s.canonical_source_key AS src_canonical_key,
        s.title AS src_title,
        s.is_deleted AS src_is_deleted,
        s.deleted_at AS src_deleted_at,
        s.created_at AS src_created_at,
        s.updated_at AS src_updated_at
    FROM (SELECT pg_catalog.now() AS snapshot_db_now_utc) AS clk
    LEFT JOIN kb_corpus_generations g
        ON g.tenant_id = :trusted_tenant_id
        AND g.state = 'ACTIVE'
    LEFT JOIN kb_generation_chunks gc
        ON gc.tenant_id = g.tenant_id
        AND gc.corpus_generation_id = g.corpus_generation_id
        AND gc.chunk_id = ANY(CAST(:candidate_chunk_ids AS uuid[]))
    LEFT JOIN kb_chunks c
        ON c.tenant_id = gc.tenant_id
        AND c.chunk_id = gc.chunk_id
    LEFT JOIN kb_document_revisions r
        ON r.tenant_id = c.tenant_id
        AND r.document_revision_id = c.document_revision_id
    LEFT JOIN kb_sources s
        ON s.tenant_id = r.tenant_id
        AND s.source_id = r.source_id
    ORDER BY c.chunk_id ASC NULLS LAST
    """
)


def _normalize_db_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class SqlAlchemyReadOnlyCitationSnapshotPort:
    """Least-privilege PostgreSQL single-snapshot resolver enforcing NOBYPASSRLS + READ ONLY + RLS."""

    async def fetch_release_snapshot(
        self,
        session: AsyncSession,
        *,
        trusted_tenant_id: UUID,
        pinned_generation_id: UUID,
        candidate_chunk_ids: tuple[UUID, ...],
    ) -> PostgresReleaseSnapshot:
        if type(trusted_tenant_id) is not UUID or type(pinned_generation_id) is not UUID:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.SCOPE_DENIED, "INVALID_SNAPSHOT_TENANT_OR_GEN_ID"
            )
        if len(candidate_chunk_ids) > MAX_RETRIEVAL_CANDIDATES:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED,
                "CANDIDATE_SNAPSHOT_EXCEEDS_40_ROW_CAP",
            )
        dedup_ids = tuple(sorted(set(candidate_chunk_ids), key=str))
        await verify_caller_transaction_and_runtime_role(session)
        await session.execute(text("SET LOCAL transaction_read_only = on"))
        await bind_tenant_context(session, trusted_tenant_id)

        with session.no_autoflush:
            result = await session.execute(
                _PG_SINGLE_SNAPSHOT_RELEASE_SQL,
                {
                    "trusted_tenant_id": trusted_tenant_id,
                    "candidate_chunk_ids": list(dedup_ids),
                },
            )
            rows = result.mappings().all()

        if not rows:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED,
                "EMPTY_PG_CLOCK_SNAPSHOT",
            )

        db_now = _normalize_db_utc(rows[0]["snapshot_db_now_utc"])
        if db_now is None:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED, "MISSING_PG_CLOCK_SNAPSHOT"
            )

        first = rows[0]
        if first["gen_id"] is None:
            return PostgresReleaseSnapshot(
                trusted_tenant_id=trusted_tenant_id,
                snapshot_db_now_utc=db_now,
                active_generation=None,
                active_verification_receipt_sha256=None,
                records=(),
            )

        raw_rev_ids = tuple(
            UUID(str(rid)) for rid in (first["gen_eligible_doc_rev_ids"] or ())
        )
        gen_created = _normalize_db_utc(first["gen_created_at"])
        gen_activated = _normalize_db_utc(first["gen_activated_at"])
        if gen_created is None:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED, "MISSING_GENERATION_CREATED_AT"
            )
        active_gen = CorpusGenerationContract(
            corpus_generation_id=UUID(str(first["gen_id"])),
            tenant_id=UUID(str(first["gen_tenant_id"])),
            activation_epoch=int(first["gen_activation_epoch"]),
            state=CorpusGenerationState(str(first["gen_state"])),
            corpus_manifest_fingerprint=str(first["gen_manifest_fp"]),
            embedding_model_id=str(first["gen_embedding_model_id"]),
            embedding_artifact_sha256=str(first["gen_embedding_artifact_sha256"]),
            embedding_dimension=int(first["gen_embedding_dimension"]),
            index_config_fingerprint=str(first["gen_index_config_fp"]),
            eligible_document_revision_ids=raw_rev_ids,
            eligible_chunk_count=int(first["gen_eligible_chunk_count"]),
            created_at=gen_created,
            activated_at=gen_activated,
        )
        receipt_sha = (
            None
            if first["gen_verification_receipt_sha256"] is None
            else str(first["gen_verification_receipt_sha256"])
        )

        records: list[AuthoritativeChunkReleaseRecord] = []
        for row in rows:
            if row["chunk_id"] is None:
                continue
            src_created = _normalize_db_utc(row["src_created_at"])
            src_updated = _normalize_db_utc(row["src_updated_at"])
            rev_created = _normalize_db_utc(row["rev_created_at"])
            rev_avail = _normalize_db_utc(row["rev_available_at"])
            if (
                src_created is None
                or src_updated is None
                or rev_created is None
                or rev_avail is None
            ):
                raise RetrievalPreconditionError(
                    RetrievalFailureCode.VALIDATION_FAILED,
                    "MISSING_AUTHORITATIVE_ROW_TIMESTAMPS",
                )
            src_contract = KnowledgeSourceContract(
                source_id=UUID(str(row["src_id"])),
                tenant_id=UUID(str(row["src_tenant_id"])),
                source_type=KnowledgeSourceType(str(row["src_type"])),
                canonical_source_key=str(row["src_canonical_key"]),
                title=str(row["src_title"]),
                is_deleted=bool(row["src_is_deleted"]),
                deleted_at=_normalize_db_utc(row["src_deleted_at"]),
                created_at=src_created,
                updated_at=src_updated,
            )
            rev_contract = KnowledgeDocumentRevisionContract(
                document_revision_id=UUID(str(row["rev_id"])),
                tenant_id=UUID(str(row["rev_tenant_id"])),
                source_id=UUID(str(row["rev_source_id"])),
                source_revision=str(row["rev_source_revision"]),
                content_sha256=str(row["rev_content_sha256"]),
                redaction_policy_fingerprint=str(row["rev_redaction_policy_fp"]),
                byte_length=int(row["rev_byte_length"]),
                tokenizer_revision=str(row["rev_tokenizer_revision"]),
                created_at=rev_created,
            )
            chk_contract = KnowledgeChunkContract(
                chunk_id=UUID(str(row["chunk_id"])),
                tenant_id=UUID(str(row["chunk_tenant_id"])),
                source_id=src_contract.source_id,
                document_revision_id=UUID(str(row["chunk_doc_rev_id"])),
                chunk_policy_fingerprint=str(row["chunk_policy_fp"]),
                chunk_index=int(row["chunk_index"]),
                char_start=int(row["chunk_char_start"]),
                char_end=int(row["chunk_char_end"]),
                section_path=(
                    None
                    if row["chunk_section_path"] is None
                    else str(row["chunk_section_path"])
                ),
                token_count=int(row["chunk_token_count"]),
                tokenizer_revision=str(row["chunk_tokenizer_revision"]),
                embedding_revision=str(row["chunk_embedding_revision"]),
                chunk_text=str(row["chunk_text"]),
                chunk_text_sha256=str(row["chunk_text_sha256"]),
            )
            records.append(
                AuthoritativeChunkReleaseRecord(
                    source=src_contract,
                    document_revision=rev_contract,
                    chunk=chk_contract,
                    is_member_of_active_generation=row["member_chunk_id"] is not None,
                    available_at_utc=rev_avail,
                    reviewed_at_utc=_normalize_db_utc(row["rev_reviewed_at"]),
                    valid_from_utc=_normalize_db_utc(row["rev_valid_from"]),
                    valid_until_utc=_normalize_db_utc(row["rev_valid_until"]),
                )
            )

        return PostgresReleaseSnapshot(
            trusted_tenant_id=trusted_tenant_id,
            snapshot_db_now_utc=db_now,
            active_generation=active_gen,
            active_verification_receipt_sha256=receipt_sha,
            records=tuple(records),
        )


class InMemoryPostgresCitationSnapshotPort:
    """Deterministic in-memory read-only PG snapshot port for unit & mid-query race testing."""

    def __init__(
        self,
        *,
        trusted_tenant_id: UUID,
        snapshot_db_now_utc: datetime,
        active_generation: CorpusGenerationContract | None,
        records: Sequence[AuthoritativeChunkReleaseRecord],
        active_verification_receipt_sha256: str | None = None,
    ) -> None:
        self.trusted_tenant_id = trusted_tenant_id
        self.snapshot_db_now_utc = snapshot_db_now_utc
        self.active_generation = active_generation
        self.active_verification_receipt_sha256 = active_verification_receipt_sha256
        self.records: list[AuthoritativeChunkReleaseRecord] = list(records)
        self.fetch_calls: int = 0
        self.last_requested_chunk_ids: tuple[UUID, ...] = ()

    def fetch_release_snapshot(
        self,
        *,
        trusted_tenant_id: UUID,
        pinned_generation_id: UUID,
        candidate_chunk_ids: tuple[UUID, ...],
    ) -> PostgresReleaseSnapshot:
        self.fetch_calls += 1
        self.last_requested_chunk_ids = tuple(candidate_chunk_ids)
        wanted = set(candidate_chunk_ids)
        matched = tuple(
            rec for rec in self.records if rec.chunk.chunk_id in wanted
        )
        return PostgresReleaseSnapshot(
            trusted_tenant_id=self.trusted_tenant_id,
            snapshot_db_now_utc=self.snapshot_db_now_utc,
            active_generation=self.active_generation,
            active_verification_receipt_sha256=self.active_verification_receipt_sha256,
            records=matched,
        )


def _derive_canonical_bounded_excerpt(
    chunk_text: str,
    *,
    max_excerpt_chars: int,
) -> str:
    """Derive exact approved bounded excerpt strictly from authoritative PG `chunk_text` (D66-09)."""
    if len(chunk_text) <= max_excerpt_chars:
        return chunk_text
    sliced = chunk_text[:max_excerpt_chars]
    if not sliced.strip():
        stripped = chunk_text.lstrip()
        sliced = stripped[:max_excerpt_chars]
    return sliced


def _is_release_record_fresh_at_use_time(
    rec: AuthoritativeChunkReleaseRecord,
    *,
    effective_cutoff_utc: datetime,
    use_time_utc: datetime,
) -> bool:
    """Explicit domain freshness predicate checked at PG release snapshot (D66-06)."""
    if rec.source.is_deleted:
        return False
    if rec.available_at_utc > effective_cutoff_utc:
        return False
    if rec.source.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK:
        if (
            rec.reviewed_at_utc is None
            or rec.valid_from_utc is None
            or rec.valid_until_utc is None
        ):
            return False
        if rec.valid_until_utc < rec.valid_from_utc:
            return False
        if not (rec.valid_from_utc <= use_time_utc <= rec.valid_until_utc):
            return False
        if rec.reviewed_at_utc > use_time_utc:
            return False
        if (use_time_utc - rec.reviewed_at_utc) > timedelta(
            days=MAX_RUNBOOK_REVIEW_AGE_DAYS
        ):
            return False
    return True


def _spans_overlap(start_a: int, end_a: int, start_b: int, end_b: int) -> bool:
    """Frozen half-open span overlap rule (D66-09): adjacent [0,500) & [500,1000) do NOT overlap."""
    return max(start_a, start_b) < min(end_a, end_b)


def _deduplicate_authorized_hits(
    authorized_hits: Sequence[RetrievalHitContract],
) -> tuple[list[RetrievalHitContract], int, bool]:
    """Apply frozen D66-08/D66-09 post-authorization ordering, overlap, and duplicate rules.

    Returns `(retained_hits, duplicate_chunk_excluded_count, conflicting_duplicate_detected)`.
    """
    ordered = sorted(
        (_fresh(h, RetrievalHitContract) for h in authorized_hits),
        key=retrieval_hit_sort_key,
    )
    retained: list[RetrievalHitContract] = []
    seen_by_chunk_id: dict[UUID, RetrievalHitContract] = {}
    retained_spans_by_rev: dict[tuple[UUID, UUID], list[tuple[int, int]]] = {}
    retained_text_by_source: set[tuple[UUID, str]] = set()
    dup_excluded = 0

    for hit in ordered:
        cit = hit.citation
        # 1. Exact duplicate chunk_id check
        prev = seen_by_chunk_id.get(cit.chunk_id)
        if prev is not None:
            if (
                prev.similarity_score != hit.similarity_score
                or prev.raw_distance != hit.raw_distance
                or prev.citation != cit
            ):
                return [], dup_excluded, True
            dup_excluded += 1
            continue
        seen_by_chunk_id[cit.chunk_id] = hit

        # 2. Overlapping span within same (source_id, document_revision_id)
        rev_key = (cit.source_id, cit.document_revision_id)
        existing_spans = retained_spans_by_rev.get(rev_key, ())
        if any(
            _spans_overlap(cit.char_start, cit.char_end, s_start, s_end)
            for s_start, s_end in existing_spans
        ):
            dup_excluded += 1
            continue

        # 3. Identical text within same source_id (e.g., duplicate revision text) collapses;
        #    identical text across DISTINCT source_ids is retained as independent provenance.
        src_text_key = (cit.source_id, cit.chunk_text_sha256)
        if src_text_key in retained_text_by_source:
            dup_excluded += 1
            continue

        retained.append(hit)
        retained_spans_by_rev.setdefault(rev_key, []).append(
            (cit.char_start, cit.char_end)
        )
        retained_text_by_source.add(src_text_key)

    return retained, dup_excluded, False


def _format_elapsed_ms_decimal(elapsed_ms: int) -> Decimal:
    val = Decimal(max(0, elapsed_ms))
    with localcontext(CANONICAL_DECIMAL_CONTEXT):
        return val.quantize(Decimal("0.0001"))


def _canonical_wire_raw_distance(
    raw_distance: Decimal, similarity_score: Decimal
) -> Decimal:
    """Reconcile 4dp wire `raw_distance` with exact Rule 4 `similarity_score` (BLK-6.6-CR1-01).

    Preserves exact `(cosine + 1) / 2` half-even `similarity_score` while guaranteeing
    `map_cosine_to_unit_score(wire_raw_distance) == similarity_score` for 100% of continuous
    float32 cosine values in `[-1, 1]`.
    """
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        quantized = raw_distance.quantize(Decimal("0.0001"))
        if quantized == 0:
            quantized = Decimal("0.0000")
        if map_cosine_to_unit_score(quantized) == similarity_score:
            return quantized
        reconciled = (similarity_score * Decimal("2") - Decimal("1")).quantize(
            Decimal("0.0001")
        )
        if reconciled == 0:
            reconciled = Decimal("0.0000")
        return reconciled


def _build_non_hit_result(
    *,
    request: RetrievalRequestContract,
    disposition: RetrievalDisposition,
    corpus_manifest_fingerprint: str,
    embedding_model_id: str,
    embedding_artifact_sha256: str,
    embedding_dimension: int,
    index_config_fingerprint: str,
    warm_cold_state: WarmColdState,
    attempt_count: int,
    query_elapsed_ms: Decimal,
    queried_at: datetime,
    excluded_counts: Mapping[ExcludedHitReason, int] | None = None,
) -> tuple[RetrievalResultContract, bytes]:
    safe_excl: list[ExcludedHitCount] = []
    if excluded_counts:
        for reason, cnt in sorted(excluded_counts.items(), key=lambda kv: kv[0].value):
            if reason not in PUBLIC_SAFE_EXCLUDED_REASONS:
                raise KnowledgeBindingError(
                    f"Private exclusion reason {reason.value} forbidden in public result"
                )
            if cnt > 0:
                safe_excl.append(ExcludedHitCount(reason=reason, count=cnt))
    res = RetrievalResultContract(
        request_id=request.request_id,
        trusted_tenant_id=request.scope.trusted_tenant_id,
        corpus_generation_id=request.scope.corpus_generation_id,
        corpus_manifest_fingerprint=corpus_manifest_fingerprint,
        embedding_model_id=embedding_model_id,
        embedding_artifact_sha256=embedding_artifact_sha256,
        embedding_dimension=embedding_dimension,
        index_config_fingerprint=index_config_fingerprint,
        disposition=disposition,
        hits=(),
        excluded_reason_counts=tuple(safe_excl),
        truncated=False,
        truncation_reason=None,
        warm_cold_state=warm_cold_state,
        attempt_count=max(1, attempt_count),
        query_elapsed_ms=query_elapsed_ms,
        queried_at=queried_at,
    )
    return res, serialize_knowledge_contract(res)


@dataclass(frozen=True, slots=True)
class EndToEndRetrievalOutcome:
    """Complete CR1 verified retrieval output pairing canonical result contract and internal diagnostics."""

    result: RetrievalResultContract
    serialized_bytes: bytes
    execution_diagnostics: RetrievalExecutionDiagnostics
    attempt_diagnostics: tuple[SearchAttemptDiagnostic, ...]
    internal_revoked_or_stale_excluded: int
    short_result_explanation: ShortResultExplanation


def _explain_result_completeness(
    result: RetrievalResultContract,
) -> ShortResultExplanation:
    if result.disposition != RetrievalDisposition.HIT:
        return "NON_HIT_OUTCOME"
    if not result.truncated:
        return "COMPLETE_ELIGIBLE_SET_EXHAUSTED"
    if result.truncation_reason == TruncationReason.BYTE_BUDGET_LIMIT:
        return "LIMITED_BY_BYTE_BUDGET"
    if result.truncation_reason == TruncationReason.TOP_K_LIMIT:
        return "LIMITED_BY_TOP_K"
    return "LIMITED_BY_PROVIDER_PAGE_OR_CANDIDATE_CAP"


def resolve_candidates_and_assemble_result(
    *,
    request: RetrievalRequestContract,
    prepared_query: PreparedTrustedQuery,
    search_outcome: VectorSearchAdapterOutcome,
    snapshot: PostgresReleaseSnapshot,
    principal: TrustedPhase6Principal,
    verifier: Phase6AuthorizationVerifier,
    scope_authorizer: RetrievalScopeAuthorizer,
    budget_tracker: SharedRetrievalBudgetTracker,
    warm_cold_state: WarmColdState = WarmColdState.UNKNOWN,
    expected_verification_receipt_sha256: str | None = None,
    reverify_target_seal: Callable[[], None] | None = None,
    policy: KnowledgePolicyConfig | None = None,
) -> EndToEndRetrievalOutcome:
    """Resolve S1 vector candidates against ONE authoritative PostgreSQL snapshot and assemble final result (CR1).

    Enforces frozen D66-06, D66-08, D66-09, D66-10, D66-11 invariants:
    - Precedence 1: Re-verifies principal capability, tenant, environment, and KB/source grant at release.
    - Precedence 2: Re-verifies ACTIVE generation pins; discards all candidates and emits `STALE_GENERATION`
      if superseded/replaced/missing (never combines generations).
    - Precedence 3: Fails closed whole call (`INVALID_RESPONSE`, 0 hits, 0 leaked fields) on foreign tenant,
      mixed generation, orphaned vector, or tampered source/chunk hash.
    - Post-search visibility/deletion/freshness/ACL recheck runs BEFORE deduplication so revoked hits
      cannot shadow valid hits and never leak text, titles, identifiers, or revocation counts.
    - Deterministic dedup (identical chunk, overlapping span, same-source duplicate text; adjacent spans
      and distinct-source identical text retained) + multi-key tie ordering + bounded canonical byte fitting.
    """
    cfg = (
        default_knowledge_policy_config()
        if policy is None
        else validate_knowledge_policy_before_execution(policy)
    )
    req = validate_raw_retrieval_request_payload(request, policy=cfg)
    plan = _fresh(prepared_query.plan, TrustedRetrievalQueryPlan)
    if type(snapshot) is not PostgresReleaseSnapshot:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "INVALID_RELEASE_SNAPSHOT"
        )
    if (
        not isinstance(snapshot.snapshot_db_now_utc, datetime)
        or snapshot.snapshot_db_now_utc.tzinfo is None
        or snapshot.snapshot_db_now_utc.utcoffset() != timedelta(0)
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "RELEASE_SNAPSHOT_UTC_REQUIRED"
        )
    snap = snapshot
    target = plan.target

    if type(budget_tracker) is not SharedRetrievalBudgetTracker:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.VALIDATION_FAILED, "INVALID_BUDGET_TRACKER"
        )
    if req.request_id != plan.request_id or req.scope.trusted_tenant_id != plan.trusted_tenant_id:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "REQUEST_PLAN_IDENTITY_MISMATCH"
        )

    # Pre-release deadline / cleanup-grace gate
    if budget_tracker.cleanup_grace_entered or budget_tracker.remaining_deadline_ms() <= 0:
        budget_tracker.enter_cleanup_grace()
        res_to, raw_to = _build_non_hit_result(
            request=req,
            disposition=RetrievalDisposition.PROVIDER_TIMEOUT,
            corpus_manifest_fingerprint=target.corpus_manifest_fingerprint,
            embedding_model_id=target.embedding_model_id,
            embedding_artifact_sha256=target.embedding_artifact_sha256,
            embedding_dimension=target.embedding_dimension,
            index_config_fingerprint=target.index_config_fingerprint,
            warm_cold_state=warm_cold_state,
            attempt_count=max(1, search_outcome.execution_diagnostics.logical_attempts),
            query_elapsed_ms=_format_elapsed_ms_decimal(budget_tracker.elapsed_ms()),
            queried_at=snap.snapshot_db_now_utc,
        )
        return EndToEndRetrievalOutcome(
            result=res_to,
            serialized_bytes=raw_to,
            execution_diagnostics=budget_tracker.snapshot_diagnostics(
                warm_cold_state=warm_cold_state,
                activation_epoch=target.activation_epoch,
                effective_cutoff_utc=plan.effective_cutoff_utc,
                completion_proven=False,
                internal_outcome_class="PROVIDER_TIMEOUT",
                negative_cache_allowed=False,
            ),
            attempt_diagnostics=search_outcome.attempt_diagnostics,
            internal_revoked_or_stale_excluded=0,
            short_result_explanation="NON_HIT_OUTCOME",
        )

    # Precedence 1: Re-verify principal & server-side scope grant at release snapshot
    req = validate_retrieval_request_against_principal(
        req,
        principal=principal,
        verifier=verifier,
        deployment_environment=plan.trusted_environment,
        authorized_source_types=cfg.ingestion.allowed_source_types,
        policy=cfg,
    )
    verified_principal = _fresh(principal, TrustedPhase6Principal)
    if snap.trusted_tenant_id != plan.trusted_tenant_id:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "RELEASE_SNAPSHOT_TENANT_MISMATCH"
        )

    snap_gen_for_auth: CorpusGenerationContract | None = None
    if snap.active_generation is not None:
        snap_gen_cand = _fresh(snap.active_generation, CorpusGenerationContract)
        if snap_gen_cand.tenant_id != plan.trusted_tenant_id:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.SCOPE_DENIED,
                "RELEASE_GENERATION_TENANT_MISMATCH",
            )
        snap_gen_for_auth = snap_gen_cand

    try:
        release_grant = _fresh(
            scope_authorizer.authorize_scope(
                principal=verified_principal,
                deployment_environment=plan.trusted_environment,
                knowledge_base_id=plan.knowledge_base_id,
                active_generation=snap_gen_for_auth,
                use_time_utc=snap.snapshot_db_now_utc,
            ),
            AuthorizedScopeGrant,
        )
    except RetrievalError:
        raise
    except Exception as exc:
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "RELEASE_SCOPE_AUTHORIZER_DENIED"
        ) from exc

    if (
        release_grant.trusted_tenant_id != plan.trusted_tenant_id
        or release_grant.trusted_environment != plan.trusted_environment
        or release_grant.knowledge_base_id != plan.knowledge_base_id
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED, "RELEASE_SCOPE_GRANT_IDENTITY_MISMATCH"
        )
    if not set(req.scope.allowed_source_types).issubset(
        set(release_grant.allowed_source_types)
    ):
        raise RetrievalPreconditionError(
            RetrievalFailureCode.SCOPE_DENIED,
            "RELEASE_SOURCE_TYPE_EXCEEDS_SERVER_GRANT",
        )

    # Charge PG release transaction & query (cap <= 2 tx / 2 queries total)
    try:
        budget_tracker.record_pg_metadata_read(transactions=1, queries=1)
    except BudgetExhaustedError as exc:
        if exc.reason in (
            BudgetExhaustionReason.DEADLINE_EXHAUSTED,
            BudgetExhaustionReason.CLEANUP_GRACE_ACTIVE,
        ):
            budget_tracker.enter_cleanup_grace()
            res_to2, raw_to2 = _build_non_hit_result(
                request=req,
                disposition=RetrievalDisposition.PROVIDER_TIMEOUT,
                corpus_manifest_fingerprint=target.corpus_manifest_fingerprint,
                embedding_model_id=target.embedding_model_id,
                embedding_artifact_sha256=target.embedding_artifact_sha256,
                embedding_dimension=target.embedding_dimension,
                index_config_fingerprint=target.index_config_fingerprint,
                warm_cold_state=warm_cold_state,
                attempt_count=max(1, search_outcome.execution_diagnostics.logical_attempts),
                query_elapsed_ms=_format_elapsed_ms_decimal(budget_tracker.elapsed_ms()),
                queried_at=snap.snapshot_db_now_utc,
            )
            return EndToEndRetrievalOutcome(
                result=res_to2,
                serialized_bytes=raw_to2,
                execution_diagnostics=budget_tracker.snapshot_diagnostics(
                    warm_cold_state=warm_cold_state,
                    activation_epoch=target.activation_epoch,
                    effective_cutoff_utc=plan.effective_cutoff_utc,
                    completion_proven=False,
                    internal_outcome_class="PROVIDER_TIMEOUT",
                    negative_cache_allowed=False,
                ),
                attempt_diagnostics=search_outcome.attempt_diagnostics,
                internal_revoked_or_stale_excluded=0,
                short_result_explanation="NON_HIT_OUTCOME",
            )
        raise

    # Precedence 2: Re-verify ACTIVE generation identity & pins at release snapshot
    generation_stale = False
    if snap_gen_for_auth is None:
        generation_stale = True
    elif (
        snap_gen_for_auth.state != CorpusGenerationState.ACTIVE
        or snap_gen_for_auth.corpus_generation_id != target.corpus_generation_id
        or snap_gen_for_auth.activation_epoch != target.activation_epoch
        or snap_gen_for_auth.corpus_manifest_fingerprint != target.corpus_manifest_fingerprint
        or snap_gen_for_auth.embedding_model_id != target.embedding_model_id
        or snap_gen_for_auth.embedding_artifact_sha256 != target.embedding_artifact_sha256
        or snap_gen_for_auth.embedding_dimension != target.embedding_dimension
        or snap_gen_for_auth.index_config_fingerprint != target.index_config_fingerprint
        or (
            expected_verification_receipt_sha256 is not None
            and snap.active_verification_receipt_sha256
            != expected_verification_receipt_sha256
        )
    ):
        generation_stale = True

    if generation_stale or snap_gen_for_auth is None:
        res_stale, raw_stale = _build_non_hit_result(
            request=req,
            disposition=RetrievalDisposition.STALE_GENERATION,
            corpus_manifest_fingerprint=target.corpus_manifest_fingerprint,
            embedding_model_id=target.embedding_model_id,
            embedding_artifact_sha256=target.embedding_artifact_sha256,
            embedding_dimension=target.embedding_dimension,
            index_config_fingerprint=target.index_config_fingerprint,
            warm_cold_state=warm_cold_state,
            attempt_count=max(1, search_outcome.execution_diagnostics.logical_attempts),
            query_elapsed_ms=_format_elapsed_ms_decimal(budget_tracker.elapsed_ms()),
            queried_at=snap.snapshot_db_now_utc,
        )
        if snap_gen_for_auth is not None and not (
            snap_gen_for_auth.state == CorpusGenerationState.ACTIVE
            and snap_gen_for_auth.corpus_generation_id == res_stale.corpus_generation_id
        ):
            validate_and_serialize_retrieval_result(
                res_stale, request=req, active_generation=snap_gen_for_auth, policy=cfg
            )
        else:
            verify_knowledge_policy_contract_compatibility(
                cfg, retrieval_request=req, retrieval_result=res_stale
            )
        budget_tracker.record_final_serialization(serialized_bytes=len(raw_stale))
        return EndToEndRetrievalOutcome(
            result=res_stale,
            serialized_bytes=raw_stale,
            execution_diagnostics=budget_tracker.snapshot_diagnostics(
                warm_cold_state=warm_cold_state,
                activation_epoch=target.activation_epoch,
                effective_cutoff_utc=plan.effective_cutoff_utc,
                completion_proven=False,
                internal_outcome_class="STALE_GENERATION",
                negative_cache_allowed=False,
            ),
            attempt_diagnostics=search_outcome.attempt_diagnostics,
            internal_revoked_or_stale_excluded=0,
            short_result_explanation="NON_HIT_OUTCOME",
        )

    active_gen = snap_gen_for_auth

    def _invalid_response_outcome() -> EndToEndRetrievalOutcome:
        res_inv, raw_inv = _build_non_hit_result(
            request=req,
            disposition=RetrievalDisposition.INVALID_RESPONSE,
            corpus_manifest_fingerprint=active_gen.corpus_manifest_fingerprint,
            embedding_model_id=active_gen.embedding_model_id,
            embedding_artifact_sha256=active_gen.embedding_artifact_sha256,
            embedding_dimension=active_gen.embedding_dimension,
            index_config_fingerprint=active_gen.index_config_fingerprint,
            warm_cold_state=warm_cold_state,
            attempt_count=max(1, search_outcome.execution_diagnostics.logical_attempts),
            query_elapsed_ms=_format_elapsed_ms_decimal(budget_tracker.elapsed_ms()),
            queried_at=snap.snapshot_db_now_utc,
        )
        validate_and_serialize_retrieval_result(
            res_inv, request=req, active_generation=active_gen, policy=cfg
        )
        budget_tracker.record_final_serialization(serialized_bytes=len(raw_inv))
        return EndToEndRetrievalOutcome(
            result=res_inv,
            serialized_bytes=raw_inv,
            execution_diagnostics=budget_tracker.snapshot_diagnostics(
                warm_cold_state=warm_cold_state,
                activation_epoch=active_gen.activation_epoch,
                activated_at_utc=active_gen.activated_at,
                effective_cutoff_utc=plan.effective_cutoff_utc,
                completion_proven=False,
                internal_outcome_class="INVALID_RESPONSE",
                negative_cache_allowed=False,
            ),
            attempt_diagnostics=search_outcome.attempt_diagnostics,
            internal_revoked_or_stale_excluded=0,
            short_result_explanation="NON_HIT_OUTCOME",
        )

    # Precedence 3: Index & authenticate ALL PG snapshot records and EVERY Milvus candidate
    if not isinstance(snap.records, tuple) or len(snap.records) > MAX_RETRIEVAL_CANDIDATES:
        return _invalid_response_outcome()
    pg_by_chunk_id: dict[UUID, AuthoritativeChunkReleaseRecord] = {}
    for raw_rec in snap.records:
        try:
            rec = _fresh(raw_rec, AuthoritativeChunkReleaseRecord)
        except Exception:
            return _invalid_response_outcome()
        if (
            rec.source.tenant_id != plan.trusted_tenant_id
            or rec.document_revision.tenant_id != plan.trusted_tenant_id
            or rec.chunk.tenant_id != plan.trusted_tenant_id
        ):
            return _invalid_response_outcome()
        if rec.chunk.chunk_id in pg_by_chunk_id:
            return _invalid_response_outcome()
        pg_by_chunk_id[rec.chunk.chunk_id] = rec

    release_use_time = snap.snapshot_db_now_utc
    release_cutoff = min(release_grant.effective_cutoff_utc, release_use_time)
    permitted_sources = set(release_grant.permitted_source_ids)
    permitted_revs = set(release_grant.permitted_document_revision_ids) & set(
        active_gen.eligible_document_revision_ids
    )
    allowed_types = set(req.scope.allowed_source_types)

    authorized_hits: list[RetrievalHitContract] = []
    internal_revoked_or_stale = 0
    seen_candidate_ids: set[UUID] = set()

    for raw_cand in search_outcome.candidates:
        cand = _fresh(raw_cand, ValidatedVectorCandidateContract)
        # Cross-tenant or mixed-generation candidate fails whole call closed
        if (
            cand.trusted_tenant_id != plan.trusted_tenant_id
            or cand.corpus_generation_id != active_gen.corpus_generation_id
            or cand.activation_epoch != active_gen.activation_epoch
            or cand.corpus_manifest_fingerprint != active_gen.corpus_manifest_fingerprint
            or cand.embedding_model_id != active_gen.embedding_model_id
            or cand.embedding_artifact_sha256 != active_gen.embedding_artifact_sha256
            or cand.embedding_dimension != active_gen.embedding_dimension
            or cand.index_config_fingerprint != active_gen.index_config_fingerprint
        ):
            return _invalid_response_outcome()

        rec_opt = pg_by_chunk_id.get(cand.chunk_id)
        if rec_opt is None or not rec_opt.is_member_of_active_generation:
            # Orphaned vector (absent from authoritative PG active generation membership)
            return _invalid_response_outcome()
        rec = rec_opt

        # Verify cryptographic provenance chain & source/chunk hashes
        if (
            rec.document_revision.source_id != rec.source.source_id
            or rec.chunk.source_id != rec.source.source_id
            or rec.chunk.document_revision_id != rec.document_revision.document_revision_id
            or rec.chunk.document_revision_id != cand.document_revision_id
            or rec.chunk.document_revision_id not in active_gen.eligible_document_revision_ids
            or rec.chunk.chunk_text_sha256 != cand.chunk_text_sha256
            or compute_chunk_text_sha256(rec.chunk.chunk_text) != rec.chunk.chunk_text_sha256
        ):
            return _invalid_response_outcome()

        if cand.similarity_score < plan.effective_min_relevance_score:
            return _invalid_response_outcome()

        if cand.chunk_id in seen_candidate_ids:
            # Duplicate candidate passed into CR1 -> keep for dedup consistency check below
            pass
        seen_candidate_ids.add(cand.chunk_id)

        # Post-search visibility, deletion, runbook validity & per-source ACL recheck (BEFORE dedup)
        if (
            rec.source.source_type not in allowed_types
            or rec.source.source_id not in permitted_sources
            or rec.document_revision.document_revision_id not in permitted_revs
            or not _is_release_record_fresh_at_use_time(
                rec,
                effective_cutoff_utc=release_cutoff,
                use_time_utc=release_use_time,
            )
        ):
            internal_revoked_or_stale += 1
            continue

        # Unguarded freshness verification confirms domain predicates match contract invariants
        RetrievalSourceFreshnessRecord(
            source_id=rec.source.source_id,
            document_revision_id=rec.document_revision.document_revision_id,
            source_type=rec.source.source_type,
            is_deleted=rec.source.is_deleted,
            available_at_utc=rec.available_at_utc,
            reviewed_at_utc=rec.reviewed_at_utc,
            valid_from_utc=rec.valid_from_utc,
            valid_until_utc=rec.valid_until_utc,
            effective_cutoff_utc=release_cutoff,
            use_time_utc=release_use_time,
        )

        # Derive exact approved bounded excerpt strictly from authoritative PG chunk_text
        excerpt = _derive_canonical_bounded_excerpt(
            rec.chunk.chunk_text,
            max_excerpt_chars=cfg.ingestion.max_excerpt_chars,
        )
        citation = KnowledgeCitationContract(
            tenant_id=plan.trusted_tenant_id,
            source_id=rec.source.source_id,
            document_revision_id=rec.document_revision.document_revision_id,
            chunk_id=rec.chunk.chunk_id,
            corpus_generation_id=active_gen.corpus_generation_id,
            source_type=rec.source.source_type,
            source_revision=rec.document_revision.source_revision,
            content_sha256=rec.document_revision.content_sha256,
            chunk_text_sha256=rec.chunk.chunk_text_sha256,
            char_start=rec.chunk.char_start,
            char_end=rec.chunk.char_end,
            section_path=rec.chunk.section_path,
            excerpt=excerpt,
        )
        try:
            verify_citation_binding(
                citation,
                source=rec.source,
                document_revision=rec.document_revision,
                chunk=rec.chunk,
                corpus_generation=active_gen,
            )
        except KnowledgeBindingError:
            return _invalid_response_outcome()

        wire_raw_distance = _canonical_wire_raw_distance(
            cand.raw_distance, cand.similarity_score
        )

        authorized_hits.append(
            RetrievalHitContract(
                rank=1,
                citation=citation,
                similarity_score=cand.similarity_score,
                distance_metric=DistanceMetric.COSINE,
                raw_distance=wire_raw_distance,
            )
        )

    # Optional pre-release seal & descriptor re-check (D66-06 step 5)
    if reverify_target_seal is not None:
        reverify_target_seal()

    # Post-authorization deterministic deduplication, overlap resolution & tie ordering (D66-08/09)
    deduped_hits, dedup_excluded, conflicting_dup = _deduplicate_authorized_hits(
        authorized_hits
    )
    if conflicting_dup:
        return _invalid_response_outcome()

    safe_base_exclusions: dict[ExcludedHitReason, int] = {}
    if search_outcome.excluded_below_threshold > 0:
        safe_base_exclusions[ExcludedHitReason.BELOW_RELEVANCE_THRESHOLD] = (
            search_outcome.excluded_below_threshold
        )
    total_dup_excluded = search_outcome.excluded_duplicate_chunk + dedup_excluded
    if total_dup_excluded > 0:
        safe_base_exclusions[ExcludedHitReason.DUPLICATE_CHUNK] = total_dup_excluded

    attempt_count = max(1, search_outcome.execution_diagnostics.logical_attempts)
    elapsed_dec = _format_elapsed_ms_decimal(budget_tracker.elapsed_ms())

    # Zero authorized survivors after post-search recheck -> Rule 3 zero-hit state machine
    if not deduped_hits:
        diag_zero = budget_tracker.snapshot_diagnostics(
            warm_cold_state=warm_cold_state,
            activation_epoch=active_gen.activation_epoch,
            activated_at_utc=active_gen.activated_at,
            effective_cutoff_utc=release_cutoff,
            completion_proven=search_outcome.completion_proven,
            internal_outcome_class=(
                "NO_RELEVANT_HIT"
                if search_outcome.completion_proven
                else "SEARCH_INCOMPLETE"
            ),
            negative_cache_allowed=search_outcome.completion_proven,
        )
        zero_disp = classify_zero_hit_outcome(
            active_generation_empty=False,
            completion_proven=search_outcome.completion_proven,
            can_advance_same_scope=False,
            stopped_by_response_limit=search_outcome.stopped_by_budget_limit,
            diagnostics=diag_zero,
        )
        if zero_disp != RetrievalDisposition.NO_RELEVANT_HIT:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED,
                "UNEXPECTED_ZERO_HIT_CLASSIFICATION",
            )
        res_miss, raw_miss = _build_non_hit_result(
            request=req,
            disposition=RetrievalDisposition.NO_RELEVANT_HIT,
            corpus_manifest_fingerprint=active_gen.corpus_manifest_fingerprint,
            embedding_model_id=active_gen.embedding_model_id,
            embedding_artifact_sha256=active_gen.embedding_artifact_sha256,
            embedding_dimension=active_gen.embedding_dimension,
            index_config_fingerprint=active_gen.index_config_fingerprint,
            warm_cold_state=warm_cold_state,
            attempt_count=attempt_count,
            query_elapsed_ms=elapsed_dec,
            queried_at=release_use_time,
            excluded_counts=safe_base_exclusions,
        )
        validate_and_serialize_retrieval_result(
            res_miss, request=req, active_generation=active_gen, policy=cfg
        )
        budget_tracker.record_final_serialization(serialized_bytes=len(raw_miss))
        return EndToEndRetrievalOutcome(
            result=res_miss,
            serialized_bytes=raw_miss,
            execution_diagnostics=budget_tracker.snapshot_diagnostics(
                warm_cold_state=warm_cold_state,
                activation_epoch=active_gen.activation_epoch,
                activated_at_utc=active_gen.activated_at,
                effective_cutoff_utc=release_cutoff,
                completion_proven=True,
                internal_outcome_class="NO_RELEVANT_HIT",
                negative_cache_allowed=True,
            ),
            attempt_diagnostics=search_outcome.attempt_diagnostics,
            internal_revoked_or_stale_excluded=internal_revoked_or_stale,
            short_result_explanation="NON_HIT_OUTCOME",
        )

    # >= 1 verified, authorized, deduplicated hit -> pack within narrowed byte budget
    other_trunc: TruncationReason | None = None
    if not search_outcome.completion_proven:
        if len(deduped_hits) == req.top_k and not search_outcome.stopped_by_budget_limit:
            other_trunc = TruncationReason.TOP_K_LIMIT
        else:
            other_trunc = TruncationReason.PROVIDER_PAGE_LIMIT
    diag_pre_fit = budget_tracker.snapshot_diagnostics(
        warm_cold_state=warm_cold_state,
        activation_epoch=active_gen.activation_epoch,
        activated_at_utc=active_gen.activated_at,
        effective_cutoff_utc=release_cutoff,
        completion_proven=search_outcome.completion_proven,
        internal_outcome_class="HIT",
        negative_cache_allowed=False,
    )
    final_res, final_raw = fit_hits_to_response_budget(
        deduped_hits,
        request=req,
        active_generation=active_gen,
        warm_cold_state=warm_cold_state,
        attempt_count=attempt_count,
        query_elapsed_ms=elapsed_dec,
        queried_at=release_use_time,
        base_excluded_counts=safe_base_exclusions if safe_base_exclusions else None,
        other_truncation_reason=other_trunc,
        diagnostics=diag_pre_fit,
        max_response_bytes_override=plan.max_response_bytes,
        policy=cfg,
    )

    try:
        budget_tracker.record_final_serialization(serialized_bytes=len(final_raw))
    except BudgetExhaustedError as exc:
        if exc.reason in (
            BudgetExhaustionReason.DEADLINE_EXHAUSTED,
            BudgetExhaustionReason.CLEANUP_GRACE_ACTIVE,
        ):
            budget_tracker.enter_cleanup_grace()
            res_to3, raw_to3 = _build_non_hit_result(
                request=req,
                disposition=RetrievalDisposition.PROVIDER_TIMEOUT,
                corpus_manifest_fingerprint=active_gen.corpus_manifest_fingerprint,
                embedding_model_id=active_gen.embedding_model_id,
                embedding_artifact_sha256=active_gen.embedding_artifact_sha256,
                embedding_dimension=active_gen.embedding_dimension,
                index_config_fingerprint=active_gen.index_config_fingerprint,
                warm_cold_state=warm_cold_state,
                attempt_count=attempt_count,
                query_elapsed_ms=_format_elapsed_ms_decimal(budget_tracker.elapsed_ms()),
                queried_at=release_use_time,
            )
            return EndToEndRetrievalOutcome(
                result=res_to3,
                serialized_bytes=raw_to3,
                execution_diagnostics=budget_tracker.snapshot_diagnostics(
                    warm_cold_state=warm_cold_state,
                    activation_epoch=active_gen.activation_epoch,
                    activated_at_utc=active_gen.activated_at,
                    effective_cutoff_utc=release_cutoff,
                    completion_proven=False,
                    internal_outcome_class="PROVIDER_TIMEOUT",
                    negative_cache_allowed=False,
                ),
                attempt_diagnostics=search_outcome.attempt_diagnostics,
                internal_revoked_or_stale_excluded=internal_revoked_or_stale,
                short_result_explanation="NON_HIT_OUTCOME",
            )
        raise

    return EndToEndRetrievalOutcome(
        result=final_res,
        serialized_bytes=final_raw,
        execution_diagnostics=budget_tracker.snapshot_diagnostics(
            warm_cold_state=warm_cold_state,
            activation_epoch=active_gen.activation_epoch,
            activated_at_utc=active_gen.activated_at,
            effective_cutoff_utc=release_cutoff,
            completion_proven=search_outcome.completion_proven,
            internal_outcome_class="HIT",
            negative_cache_allowed=False,
        ),
        attempt_diagnostics=search_outcome.attempt_diagnostics,
        internal_revoked_or_stale_excluded=internal_revoked_or_stale,
        short_result_explanation=_explain_result_completeness(final_res),
    )


class TenantScopedKnowledgeRetriever:
    """End-to-end read-only Phase 6 retriever orchestrating Q1 + S1 + CR1 (zero writes/mutations)."""

    def __init__(
        self,
        *,
        search_adapter: ReadOnlyMilvusSearchAdapter,
        citation_snapshot_port: PostgresCitationSnapshotPort,
        policy: KnowledgePolicyConfig | None = None,
    ) -> None:
        self._search_adapter = search_adapter
        self._snapshot_port = citation_snapshot_port
        self._cfg = (
            default_knowledge_policy_config()
            if policy is None
            else validate_knowledge_policy_before_execution(policy)
        )

    def retrieve(
        self,
        raw_or_request: bytes | Mapping[str, Any] | RetrievalRequestContract,
        *,
        principal: TrustedPhase6Principal,
        verifier: Phase6AuthorizationVerifier,
        scope_authorizer: RetrievalScopeAuthorizer,
        deployment_environment: str,
        knowledge_base_id: str,
        deployment_binding: MilvusDeploymentBinding,
        active_generation: CorpusGenerationContract | None,
        active_projection: ActiveGenerationProjection | None,
        ownership_ledger: AuthenticatedOwnershipLedger,
        vector_store: MilvusVectorStorePort | MilvusReadOnlySearchPort,
        generation_chunks: Sequence[EligibleChunkMetadataRecord],
        sealed_row_index: SealedRowDigestIndex | None,
        tokenizer: TokenizerPort,
        embedding_runtime: EmbeddingRuntimePort,
        budget_tracker: SharedRetrievalBudgetTracker,
        use_time_utc: datetime,
        warm_cold_state: WarmColdState = WarmColdState.UNKNOWN,
        hmac_key: bytes | None = None,
        on_after_search_before_resolution: Callable[[], None] | None = None,
    ) -> EndToEndRetrievalOutcome:
        """Execute full Q1 -> S1 -> CR1 tenant-scoped read-only retrieval."""
        cfg = self._cfg
        req = validate_raw_retrieval_request_payload(raw_or_request, policy=cfg)

        # 1. Q1: Trusted query construction, prefilter derivation, and single bounded query embed
        try:
            prepared = build_trusted_retrieval_query_plan(
                raw_or_request,
                principal=principal,
                verifier=verifier,
                scope_authorizer=scope_authorizer,
                deployment_environment=deployment_environment,
                knowledge_base_id=knowledge_base_id,
                deployment_binding=deployment_binding,
                active_generation=active_generation,
                active_projection=active_projection,
                ownership_ledger=ownership_ledger,
                vector_store=vector_store,
                generation_chunks=generation_chunks,
                sealed_row_index=sealed_row_index,
                tokenizer=tokenizer,
                embedding_runtime=embedding_runtime,
                budget_tracker=budget_tracker,
                use_time_utc=use_time_utc,
                hmac_key=hmac_key,
                policy=cfg,
            )
        except StaleGenerationPrecheckError:
            if active_generation is None:
                raise RetrievalPreconditionError(
                    RetrievalFailureCode.NO_ACTIVE_GENERATION,
                    "NO_ACTIVE_GENERATION_FOR_TENANT",
                ) from None
            gen_stale = _fresh(active_generation, CorpusGenerationContract)
            res_stale, raw_stale = _build_non_hit_result(
                request=req,
                disposition=RetrievalDisposition.STALE_GENERATION,
                corpus_manifest_fingerprint=(
                    req.expected_corpus_manifest_fingerprint
                    or gen_stale.corpus_manifest_fingerprint
                ),
                embedding_model_id=(
                    req.expected_embedding_model_id or gen_stale.embedding_model_id
                ),
                embedding_artifact_sha256=(
                    req.expected_embedding_artifact_sha256
                    or gen_stale.embedding_artifact_sha256
                ),
                embedding_dimension=(
                    req.expected_embedding_dimension or gen_stale.embedding_dimension
                ),
                index_config_fingerprint=(
                    req.expected_index_config_fingerprint
                    or gen_stale.index_config_fingerprint
                ),
                warm_cold_state=warm_cold_state,
                attempt_count=1,
                query_elapsed_ms=_format_elapsed_ms_decimal(budget_tracker.elapsed_ms()),
                queried_at=use_time_utc,
            )
            validate_and_serialize_retrieval_result(
                res_stale, request=req, active_generation=gen_stale, policy=cfg
            )
            budget_tracker.record_final_serialization(serialized_bytes=len(raw_stale))
            return EndToEndRetrievalOutcome(
                result=res_stale,
                serialized_bytes=raw_stale,
                execution_diagnostics=budget_tracker.snapshot_diagnostics(
                    warm_cold_state=warm_cold_state,
                    activation_epoch=gen_stale.activation_epoch,
                    effective_cutoff_utc=use_time_utc,
                    completion_proven=False,
                    internal_outcome_class="STALE_GENERATION",
                    negative_cache_allowed=False,
                ),
                attempt_diagnostics=(),
                internal_revoked_or_stale_excluded=0,
                short_result_explanation="NON_HIT_OUTCOME",
            )

        # 2. S1: Bounded read-only Milvus search
        plan = prepared.plan
        target = plan.target
        search_out = self._search_adapter.search_prepared_query(
            prepared,
            budget_tracker=budget_tracker,
            warm_cold_state=warm_cold_state,
            activated_at_utc=(
                None if active_generation is None else active_generation.activated_at
            ),
        )

        # Route S1 non-candidate outcomes cleanly (0 extra PG reads for empty/failure/incomplete)
        if search_out.status == SearchAdapterStatus.SEARCH_INCOMPLETE:
            if search_out.incomplete_error is not None:
                raise search_out.incomplete_error
            raise SearchIncompleteError(
                detail_code="SEARCH_STOPPED_WITHOUT_COMPLETION_PROOF",
                stopped_by_response_limit=search_out.stopped_by_budget_limit,
                diagnostics=search_out.execution_diagnostics,
            )

        if search_out.status != SearchAdapterStatus.CANDIDATES_FOUND:
            if search_out.disposition is None:
                raise RetrievalPreconditionError(
                    RetrievalFailureCode.VALIDATION_FAILED,
                    "UNEXPECTED_NON_CANDIDATE_WITHOUT_DISPOSITION",
                )
            excl_map: dict[ExcludedHitReason, int] = {}
            if search_out.status == SearchAdapterStatus.NO_QUALIFYING_NEIGHBORS:
                if search_out.excluded_below_threshold > 0:
                    excl_map[ExcludedHitReason.BELOW_RELEVANCE_THRESHOLD] = (
                        search_out.excluded_below_threshold
                    )
                if search_out.excluded_duplicate_chunk > 0:
                    excl_map[ExcludedHitReason.DUPLICATE_CHUNK] = (
                        search_out.excluded_duplicate_chunk
                    )
            res_nh, raw_nh = _build_non_hit_result(
                request=req,
                disposition=search_out.disposition,
                corpus_manifest_fingerprint=target.corpus_manifest_fingerprint,
                embedding_model_id=target.embedding_model_id,
                embedding_artifact_sha256=target.embedding_artifact_sha256,
                embedding_dimension=target.embedding_dimension,
                index_config_fingerprint=target.index_config_fingerprint,
                warm_cold_state=warm_cold_state,
                attempt_count=max(1, search_out.execution_diagnostics.logical_attempts),
                query_elapsed_ms=_format_elapsed_ms_decimal(budget_tracker.elapsed_ms()),
                queried_at=use_time_utc,
                excluded_counts=excl_map if excl_map else None,
            )
            if active_generation is not None:
                validate_and_serialize_retrieval_result(
                    res_nh, request=req, active_generation=active_generation, policy=cfg
                )
            if search_out.disposition != RetrievalDisposition.PROVIDER_TIMEOUT:
                budget_tracker.record_final_serialization(serialized_bytes=len(raw_nh))
            return EndToEndRetrievalOutcome(
                result=res_nh,
                serialized_bytes=raw_nh,
                execution_diagnostics=budget_tracker.snapshot_diagnostics(
                    warm_cold_state=warm_cold_state,
                    activation_epoch=target.activation_epoch,
                    effective_cutoff_utc=plan.effective_cutoff_utc,
                    completion_proven=search_out.completion_proven,
                    internal_outcome_class=search_out.disposition.value,
                    negative_cache_allowed=search_out.disposition
                    in (
                        RetrievalDisposition.EMPTY_CORPUS,
                        RetrievalDisposition.NO_RELEVANT_HIT,
                    ),
                ),
                attempt_diagnostics=search_out.attempt_diagnostics,
                internal_revoked_or_stale_excluded=0,
                short_result_explanation="NON_HIT_OUTCOME",
            )

        # Deterministic test hook for mid-query race injection strictly between S1 and CR1
        if on_after_search_before_resolution is not None:
            on_after_search_before_resolution()

        # 3. CR1: Fetch ONE single authoritative PostgreSQL snapshot & re-verify everything
        cand_ids = tuple(cand.chunk_id for cand in search_out.candidates)
        snapshot = self._snapshot_port.fetch_release_snapshot(
            trusted_tenant_id=plan.trusted_tenant_id,
            pinned_generation_id=target.corpus_generation_id,
            candidate_chunk_ids=cand_ids,
        )

        def _reverify_seal() -> None:
            if active_projection is None or target.locator is None:
                raise RetrievalPreconditionError(
                    RetrievalFailureCode.TARGET_NOT_READABLE,
                    "RELEASE_TARGET_PROJECTION_MISSING",
                )
            try:
                resolver = ColdStartMilvusTargetResolver(
                    binding=deployment_binding,
                    store=cast(MilvusVectorStorePort, vector_store),
                    ledger=ownership_ledger,
                    policy=cfg,
                )
                cap = resolver.resolve_active_target(
                    active_projection, hmac_key=hmac_key
                )
                if cap is None or cap.locator != target.locator or cap.server_collection_id != target.server_collection_id:
                    raise RetrievalPreconditionError(
                        RetrievalFailureCode.TARGET_NOT_READABLE,
                        "RELEASE_TARGET_SEAL_CHANGED",
                    )
                desc = vector_store.describe_collection(target.locator)
            except MilvusStagingError as exc:
                raise RetrievalPreconditionError(
                    RetrievalFailureCode.TARGET_NOT_READABLE,
                    f"RELEASE_TARGET_SEAL_FAILED_{exc.record.rejection_code.value}",
                ) from exc
            if (
                desc.server_collection_id != target.server_collection_id
                or desc.owner_sha256 != target.owner_sha256
                or not desc.writes_stopped
                or not desc.reader_visible
                or desc.quarantined
                or not desc.loaded
                or not desc.flushed
            ):
                raise RetrievalPreconditionError(
                    RetrievalFailureCode.TARGET_NOT_READABLE,
                    "RELEASE_TARGET_NOT_READ_ONLY_READY",
                )

        return resolve_candidates_and_assemble_result(
            request=req,
            prepared_query=prepared,
            search_outcome=search_out,
            snapshot=snapshot,
            principal=principal,
            verifier=verifier,
            scope_authorizer=scope_authorizer,
            budget_tracker=budget_tracker,
            warm_cold_state=warm_cold_state,
            expected_verification_receipt_sha256=(
                None
                if active_projection is None
                else active_projection.verification_receipt_sha256
            ),
            reverify_target_seal=_reverify_seal,
            policy=cfg,
        )


# ============================================================================
# TASK 6.6-I1: LIVE READ-ONLY PYMILVUS & POSTGRESQL PREFILTER ADAPTERS
# ============================================================================

_LIVE_MILVUS_LOCATOR_RE = re.compile(r"^kb65_[0-9a-f]{64}$")
_LIVE_MILVUS_DECIMAL_ID_RE = re.compile(r"^[0-9]{1,38}$")
_LIVE_MILVUS_INDEX_NAME: Literal["kb65_embedding_hnsw"] = "kb65_embedding_hnsw"


def _ro_normalize_dtype_name(raw_dtype: Any) -> str:
    if isinstance(raw_dtype, str):
        up = raw_dtype.strip().upper()
        if "FLOAT_VECTOR" in up or up == "101":
            return "FLOAT_VECTOR"
        if "VARCHAR" in up or up == "21":
            return "VARCHAR"
        return up
    name = getattr(raw_dtype, "name", None)
    if isinstance(name, str):
        up_name = name.upper()
        if "FLOAT_VECTOR" in up_name:
            return "FLOAT_VECTOR"
        if "VARCHAR" in up_name:
            return "VARCHAR"
        return up_name
    if isinstance(raw_dtype, int) and not isinstance(raw_dtype, bool):
        if raw_dtype == 21:
            return "VARCHAR"
        if raw_dtype == 101:
            return "FLOAT_VECTOR"
    return str(raw_dtype)


def _ro_normalize_consistency_code(raw_level: Any) -> int:
    if isinstance(raw_level, int) and not isinstance(raw_level, bool):
        return raw_level
    lvl_text = str(getattr(raw_level, "name", raw_level)).strip().lower()
    return {
        "strong": 0,
        "session": 1,
        "bounded": 2,
        "eventually": 3,
        "customized": 4,
    }.get(lvl_text, -1)


def _ro_kb65_schema_digest(preimage: list[Any]) -> str:
    encoded = json.dumps(
        ["kb65/1/schema", preimage],
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _is_milvus_timeout_exception(exc: BaseException) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    msg = f"{type(exc).__name__}:{exc}".lower()
    return any(
        tok in msg
        for tok in ("deadline_exceeded", "timed out", "timeout", "deadline exceeded")
    )


class LazyPymilvusReadOnlySearchAdapter:
    """Least-privilege live PyMilvus 2.4 read-only search port (D66-05 / D66-12).

    Exposes ONLY read-only operations (`has_collection`, `describe_collection`,
    `acquire_reader_pin`, `release_reader_pin`, `search_read_only`, `close`).
    Performs ZERO creates, inserts, flushes, index builds, loads, releases, drops,
    quarantines, or `smoke_search_hnsw` calls.
    """

    def __init__(
        self,
        *,
        uri: str,
        token: str = "",
        db_name: str = "default",
        timeout_seconds: float = 10.0,
        page_size: int | None = None,
        on_pin_change: Callable[[str, int], None] | None = None,
    ) -> None:
        self._uri = uri
        self._token = token
        self._db_name = db_name
        self._timeout = float(timeout_seconds)
        self._page_size = page_size
        self._on_pin_change = on_pin_change
        self._client: Any = None
        self._active_pins: dict[str, str] = {}
        self._pin_counts: dict[str, int] = {}
        self.search_calls: int = 0

    def _get_client(self) -> Any:
        if self._client is None:
            try:
                pymilvus = importlib.import_module("pymilvus")
            except ImportError as exc:
                raise MilvusSearchUnavailableError("PYMILVUS_NOT_INSTALLED") from exc
            try:
                self._client = pymilvus.MilvusClient(
                    uri=self._uri,
                    token=self._token,
                    db_name=self._db_name,
                    timeout=self._timeout,
                )
            except Exception as exc:
                if _is_milvus_timeout_exception(exc):
                    raise MilvusSearchTimeoutError("MILVUS_CONNECT_TIMEOUT") from exc
                raise MilvusSearchUnavailableError("MILVUS_CONNECT_FAILED") from exc
        return self._client

    def close(self) -> None:
        if self._client is not None and hasattr(self._client, "close"):
            self._client.close()
        self._client = None

    def active_reader_pins(self, locator: str) -> int:
        return self._pin_counts.get(locator, 0)

    def _require_locator(self, locator: str) -> None:
        if type(locator) is not str or _LIVE_MILVUS_LOCATOR_RE.fullmatch(locator) is None:  # noqa: E721
            raise RetrievalPreconditionError(
                RetrievalFailureCode.TARGET_NOT_READABLE,
                "INVALID_MILVUS_COLLECTION_LOCATOR",
            )

    def has_collection(self, locator: str) -> bool:
        self._require_locator(locator)
        client = self._get_client()
        try:
            return bool(
                client.has_collection(collection_name=locator, timeout=self._timeout)
            )
        except Exception as exc:
            if _is_milvus_timeout_exception(exc):
                raise MilvusSearchTimeoutError("HAS_COLLECTION_TIMEOUT") from exc
            raise MilvusSearchUnavailableError("HAS_COLLECTION_UNAVAILABLE") from exc

    def describe_collection(self, locator: str) -> MilvusCollectionDescriptor:
        self._require_locator(locator)
        client = self._get_client()
        try:
            if not client.has_collection(collection_name=locator, timeout=self._timeout):
                raise RetrievalPreconditionError(
                    RetrievalFailureCode.TARGET_NOT_READABLE,
                    "TARGET_COLLECTION_MISSING",
                )
            raw = client.describe_collection(
                collection_name=locator, timeout=self._timeout
            )
            part_names = tuple(
                str(p)
                for p in client.list_partitions(
                    collection_name=locator, timeout=self._timeout
                )
            )
            load_info = client.get_load_state(
                collection_name=locator, timeout=self._timeout
            )
            stats = client.get_collection_stats(
                collection_name=locator, timeout=self._timeout
            )
            idx_names = list(
                client.list_indexes(collection_name=locator, timeout=self._timeout)
            )
            raw_idx: Any = None
            if idx_names:
                target_idx_name = (
                    _LIVE_MILVUS_INDEX_NAME
                    if _LIVE_MILVUS_INDEX_NAME in idx_names
                    else str(idx_names[0])
                )
                raw_idx = client.describe_index(
                    collection_name=locator,
                    index_name=target_idx_name,
                    timeout=self._timeout,
                )
        except RetrievalPreconditionError:
            raise
        except Exception as exc:
            if _is_milvus_timeout_exception(exc):
                raise MilvusSearchTimeoutError("DESCRIBE_COLLECTION_TIMEOUT") from exc
            raise MilvusSearchUnavailableError("DESCRIBE_COLLECTION_UNAVAILABLE") from exc

        server_cid = str(raw.get("collection_id", ""))
        if _LIVE_MILVUS_DECIMAL_ID_RE.fullmatch(server_cid) is None:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.TARGET_NOT_READABLE,
                "INVALID_MILVUS_SERVER_COLLECTION_ID",
            )

        raw_fields = raw.get("fields", ())
        cols_preimage: list[list[Any]] = []
        primary_field = ""
        partition_key_enabled = False
        for fld in raw_fields:
            fname = str(fld.get("name", ""))
            dtype_str = _ro_normalize_dtype_name(fld.get("type"))
            params = fld.get("params") if isinstance(fld.get("params"), dict) else {}
            if dtype_str == "VARCHAR":
                width = int(params.get("max_length", fld.get("max_length", 0)))
            elif dtype_str == "FLOAT_VECTOR":
                width = int(params.get("dim", fld.get("dim", 0)))
            else:
                width = 0
            if bool(fld.get("is_primary", False)):
                primary_field = fname
            if bool(fld.get("is_partition_key", False)):
                partition_key_enabled = True
            cols_preimage.append([fname, dtype_str, width])

        auto_id = bool(raw.get("auto_id", False))
        enable_dynamic_field = bool(raw.get("enable_dynamic_field", False))
        shards_num = int(raw.get("num_shards", raw.get("shards_num", 0)))
        default_part = part_names[0] if len(part_names) == 1 else ",".join(part_names)
        consistency_code = _ro_normalize_consistency_code(
            raw.get("consistency_level", 0)
        )
        computed_schema_digest = _ro_kb65_schema_digest(
            [
                cols_preimage,
                primary_field,
                auto_id,
                enable_dynamic_field,
                partition_key_enabled,
                shards_num,
                default_part,
                consistency_code,
            ]
        )

        owner_sha256 = ""
        raw_desc_text = raw.get("description", "")
        if isinstance(raw_desc_text, str) and raw_desc_text.strip().startswith("{"):
            try:
                parsed_meta = json.loads(raw_desc_text)
                if isinstance(parsed_meta, dict) and isinstance(
                    parsed_meta.get("kb65_owner_sha256"), str
                ):
                    owner_sha256 = parsed_meta["kb65_owner_sha256"]
            except json.JSONDecodeError:
                owner_sha256 = ""

        load_state_val = (
            load_info.get("state") if isinstance(load_info, dict) else load_info
        )
        loaded = (
            str(getattr(load_state_val, "name", load_state_val)).strip().lower()
            == "loaded"
        )
        reported_count = int(stats.get("row_count", 0))

        idx_desc: MilvusIndexDescriptor | None = None
        if isinstance(raw_idx, dict) and raw_idx:
            raw_params = raw_idx.get("params")
            params_d: dict[str, Any] = (
                raw_params if isinstance(raw_params, dict) else {}
            )
            raw_m = raw_idx.get("M", params_d.get("M"))
            raw_ef = raw_idx.get("efConstruction", params_d.get("efConstruction"))
            m_val = int(raw_m) if raw_m is not None else -1
            ef_val = int(raw_ef) if raw_ef is not None else -1
            total_rows = int(raw_idx.get("total_rows", reported_count))
            raw_pending = raw_idx.get(
                "pending_index_rows", raw_idx.get("pending_rows", 0)
            )
            raw_failed = raw_idx.get("failed_rows", 0)
            idx_desc = MilvusIndexDescriptor(
                field_name=str(raw_idx.get("field_name", "embedding")),
                index_type=str(raw_idx.get("index_type", params_d.get("index_type", ""))),
                metric_type=str(raw_idx.get("metric_type", params_d.get("metric_type", ""))),
                m=m_val,
                ef_construction=ef_val,
                state=str(raw_idx.get("state", "Finished")),
                indexed_rows=int(raw_idx.get("indexed_rows", total_rows)),
                total_rows=total_rows,
                pending_rows=int(raw_pending) if raw_pending is not None else 0,
                failed_rows=int(raw_failed) if raw_failed is not None else 0,
            )

        props = raw.get("properties") if isinstance(raw.get("properties"), dict) else {}
        writes_stopped = str(props.get("kb65.writes_stopped", "")).lower() == "true"
        quarantined = str(props.get("kb65.quarantined", "")).lower() == "true"
        reader_visible = str(props.get("kb65.reader_visible", "")).lower() == "true"
        flushed = str(props.get("kb65.flushed", "")).lower() == "true" or (
            idx_desc is not None and idx_desc.state == "Finished"
        )

        return MilvusCollectionDescriptor(
            locator=locator,
            server_collection_id=server_cid,
            schema_digest=computed_schema_digest,
            owner_sha256=owner_sha256,
            partition_names=part_names,
            auto_id=auto_id,
            enable_dynamic_field=enable_dynamic_field,
            shards_num=shards_num,
            flushed=flushed,
            loaded=loaded,
            reader_visible=reader_visible,
            quarantined=quarantined,
            reported_entity_count=reported_count,
            index=idx_desc,
            writes_stopped=writes_stopped,
        )

    def acquire_reader_pin(
        self, *, locator: str, server_collection_id: str
    ) -> str:
        self._require_locator(locator)
        token = f"ro-pin-{uuid4()}"
        self._active_pins[token] = locator
        self._pin_counts[locator] = self._pin_counts.get(locator, 0) + 1
        if self._on_pin_change is not None:
            self._on_pin_change(locator, self._pin_counts[locator])
        return token

    def release_reader_pin(self, *, locator: str, pin_token: str) -> None:
        bound = self._active_pins.pop(pin_token, None)
        if bound == locator:
            cur = self._pin_counts.get(locator, 0)
            nxt = cur - 1 if cur > 0 else 0
            self._pin_counts[locator] = nxt
            if self._on_pin_change is not None:
                self._on_pin_change(locator, nxt)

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
        self._require_locator(locator)
        self.search_calls += 1
        if consistency_level.upper() != "STRONG":
            raise MilvusSearchProtocolError("STRONG_CONSISTENCY_REQUIRED")
        if output_fields != REQUIRED_MILVUS_SEARCH_OUTPUT_FIELDS:
            raise MilvusSearchProtocolError("OUTPUT_FIELDS_MISMATCH")
        if ef_search < 1 or limit < 1 or timeout_ms < 1:
            raise MilvusSearchProtocolError("INVALID_SEARCH_PARAMETERS")

        offset = 0
        if cursor is not None:
            m_cur = _PAGE_CURSOR_RE.fullmatch(cursor)
            if m_cur is None:
                raise MilvusSearchProtocolError("MALFORMED_OFFSET_CURSOR")
            offset = int(m_cur.group(1))

        effective_limit = (
            limit if self._page_size is None else min(limit, self._page_size)
        )
        client = self._get_client()
        try:
            results = client.search(
                collection_name=locator,
                data=[[float(v) for v in query_vector]],
                anns_field="embedding",
                search_params={
                    "metric_type": "COSINE",
                    "params": {"ef": int(ef_search)},
                },
                limit=int(effective_limit),
                offset=int(offset),
                filter=filter_expression,
                output_fields=list(output_fields),
                consistency_level="Strong",
                timeout=max(0.001, timeout_ms / 1000.0),
            )
        except Exception as exc:
            if _is_milvus_timeout_exception(exc):
                raise MilvusSearchTimeoutError("MILVUS_SEARCH_TIMEOUT") from exc
            raise MilvusSearchUnavailableError("MILVUS_SEARCH_UNAVAILABLE") from exc

        raw_hits = list(results[0]) if results else []
        candidates: list[dict[str, Any]] = []
        raw_bytes = 64
        for hit in raw_hits:
            if isinstance(hit, dict):
                raw_ent = hit.get("entity")
                ent: Mapping[str, Any] = raw_ent if isinstance(raw_ent, Mapping) else {}
                raw_score = hit.get("distance", hit.get("score"))
            else:
                ent_obj = getattr(hit, "entity", None)
                ent = ent_obj if isinstance(ent_obj, Mapping) else {}
                raw_score = getattr(hit, "distance", getattr(hit, "score", None))

            raw_emb = ent.get("embedding")
            emb_tuple: Any = (
                tuple(float(x) for x in raw_emb)
                if isinstance(raw_emb, (list, tuple))
                else raw_emb
            )
            row_dict: dict[str, Any] = {
                "chunk_id": ent.get("chunk_id"),
                "tenant_id": ent.get("tenant_id"),
                "corpus_generation_id": ent.get("corpus_generation_id"),
                "owner_sha256": ent.get("owner_sha256"),
                "manifest_sha256": ent.get("manifest_sha256"),
                "artifact_sha256": ent.get("artifact_sha256"),
                "index_sha256": ent.get("index_sha256"),
                "chunk_sha256": ent.get("chunk_sha256"),
                "vector_sha256": ent.get("vector_sha256"),
                "embedding": emb_tuple,
                "score": raw_score,
            }
            for k in REQUIRED_MILVUS_SEARCH_OUTPUT_FIELDS[:-1]:
                v = row_dict[k]
                if isinstance(v, str):
                    raw_bytes += len(v.encode("utf-8"))
            if isinstance(emb_tuple, tuple):
                raw_bytes += len(emb_tuple) * 4
            raw_bytes += 128
            if raw_bytes > max_response_bytes:
                raise MilvusSearchResponseTooLargeError(
                    "LIVE_MILVUS_PAGE_EXCEEDS_TRANSPORT_CAP"
                )
            candidates.append(row_dict)

        next_cursor: str | None = None
        if (
            self._page_size is not None
            and len(candidates) == effective_limit
            and effective_limit < limit
        ):
            next_cursor = f"offset:{offset + len(candidates)}"

        return MilvusRawSearchPage(
            raw_bytes_size=raw_bytes,
            consistency_level="STRONG",
            metric_type="COSINE",
            embedding_dimension=len(query_vector),
            server_collection_id=server_collection_id,
            candidates=tuple(candidates),
            next_cursor=next_cursor,
            terminal_end=False,
        )


_PG_PREFILTER_METADATA_SQL = text(
    """
    SELECT
        clk.snapshot_db_now_utc AS snapshot_db_now_utc,
        g.tenant_id AS gen_tenant_id,
        g.corpus_generation_id AS gen_id,
        g.activation_epoch AS gen_activation_epoch,
        g.attempt_count AS gen_attempt_count,
        g.state AS gen_state,
        g.corpus_manifest_fingerprint AS gen_manifest_fp,
        g.knowledge_policy_fingerprint AS gen_kp_fp,
        g.embedding_model_id AS gen_embedding_model_id,
        g.embedding_artifact_sha256 AS gen_embedding_artifact_sha256,
        g.embedding_dimension AS gen_embedding_dimension,
        g.index_config_fingerprint AS gen_index_config_fp,
        g.eligible_document_revision_ids AS gen_eligible_doc_rev_ids,
        g.eligible_chunk_count AS gen_eligible_chunk_count,
        g.created_at AS gen_created_at,
        g.activated_at AS gen_activated_at,
        g.verification_receipt_bytes AS gen_verification_receipt_bytes,
        g.verification_receipt_sha256 AS gen_verification_receipt_sha256,
        c.chunk_id AS chunk_id,
        r.document_revision_id AS rev_id,
        r.source_id AS rev_source_id,
        r.source_revision AS rev_source_revision,
        r.available_at AS rev_available_at,
        r.reviewed_at AS rev_reviewed_at,
        r.valid_from AS rev_valid_from,
        r.valid_until AS rev_valid_until,
        s.source_type AS src_type,
        s.is_deleted AS src_is_deleted
    FROM (SELECT pg_catalog.now() AS snapshot_db_now_utc) AS clk
    LEFT JOIN kb_corpus_generations g
        ON g.tenant_id = :trusted_tenant_id
        AND g.state = 'ACTIVE'
    LEFT JOIN kb_generation_chunks gc
        ON gc.tenant_id = g.tenant_id
        AND gc.corpus_generation_id = g.corpus_generation_id
    LEFT JOIN kb_chunks c
        ON c.tenant_id = gc.tenant_id
        AND c.chunk_id = gc.chunk_id
    LEFT JOIN kb_document_revisions r
        ON r.tenant_id = c.tenant_id
        AND r.document_revision_id = c.document_revision_id
    LEFT JOIN kb_sources s
        ON s.tenant_id = r.tenant_id
        AND s.source_id = r.source_id
    ORDER BY c.chunk_id ASC NULLS LAST
    """
)


@dataclass(frozen=True, slots=True)
class PostgresPrefilterMetadataSnapshot:
    """Single-query read-only PostgreSQL prefilter snapshot (BG-10 Transaction 1)."""

    snapshot_db_now_utc: datetime
    active_generation: CorpusGenerationContract | None
    active_projection: ActiveGenerationProjection | None
    generation_chunks: tuple[EligibleChunkMetadataRecord, ...]


class SqlAlchemyReadOnlyPrefilterMetadataPort:
    """Least-privilege PostgreSQL single-query prefilter reader (BG-10 Transaction 1)."""

    async def fetch_prefilter_metadata(
        self,
        session: AsyncSession,
        *,
        trusted_tenant_id: UUID,
    ) -> PostgresPrefilterMetadataSnapshot:
        if type(trusted_tenant_id) is not UUID:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.SCOPE_DENIED, "INVALID_PREFILTER_TENANT_ID"
            )
        await verify_caller_transaction_and_runtime_role(session)
        await session.execute(text("SET LOCAL transaction_read_only = on"))
        await bind_tenant_context(session, trusted_tenant_id)

        with session.no_autoflush:
            result = await session.execute(
                _PG_PREFILTER_METADATA_SQL,
                {"trusted_tenant_id": trusted_tenant_id},
            )
            rows = result.mappings().all()

        if not rows:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED, "EMPTY_PG_PREFILTER_SNAPSHOT"
            )
        db_now = _normalize_db_utc(rows[0]["snapshot_db_now_utc"])
        if db_now is None:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED, "MISSING_PG_PREFILTER_CLOCK"
            )
        first = rows[0]
        if first["gen_id"] is None:
            return PostgresPrefilterMetadataSnapshot(
                snapshot_db_now_utc=db_now,
                active_generation=None,
                active_projection=None,
                generation_chunks=(),
            )

        raw_rev_ids = tuple(
            UUID(str(rid)) for rid in (first["gen_eligible_doc_rev_ids"] or ())
        )
        gen_created = _normalize_db_utc(first["gen_created_at"])
        gen_activated = _normalize_db_utc(first["gen_activated_at"])
        if gen_created is None:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.VALIDATION_FAILED, "MISSING_GEN_CREATED_AT"
            )
        active_gen = CorpusGenerationContract(
            corpus_generation_id=UUID(str(first["gen_id"])),
            tenant_id=UUID(str(first["gen_tenant_id"])),
            activation_epoch=int(first["gen_activation_epoch"]),
            state=CorpusGenerationState(str(first["gen_state"])),
            corpus_manifest_fingerprint=str(first["gen_manifest_fp"]),
            embedding_model_id=str(first["gen_embedding_model_id"]),
            embedding_artifact_sha256=str(first["gen_embedding_artifact_sha256"]),
            embedding_dimension=int(first["gen_embedding_dimension"]),
            index_config_fingerprint=str(first["gen_index_config_fp"]),
            eligible_document_revision_ids=raw_rev_ids,
            eligible_chunk_count=int(first["gen_eligible_chunk_count"]),
            created_at=gen_created,
            activated_at=gen_activated,
        )

        receipt_bytes = first["gen_verification_receipt_bytes"]
        receipt_sha = str(first["gen_verification_receipt_sha256"] or "")
        if not isinstance(receipt_bytes, (bytes, bytearray)) or not receipt_sha:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.SEAL_OR_ROW_PROOF_UNAVAILABLE,
                "MISSING_GENERATION_VERIFICATION_RECEIPT",
            )
        try:
            receipt_obj = json.loads(bytes(receipt_bytes).decode("utf-8"))
        except Exception as exc:
            raise RetrievalPreconditionError(
                RetrievalFailureCode.SEAL_OR_ROW_PROOF_UNAVAILABLE,
                "INVALID_GENERATION_VERIFICATION_RECEIPT",
            ) from exc

        projection = ActiveGenerationProjection(
            tenant_id=active_gen.tenant_id,
            corpus_generation_id=active_gen.corpus_generation_id,
            activation_epoch=active_gen.activation_epoch,
            attempt_count=int(first["gen_attempt_count"]),
            state=active_gen.state,
            manifest_fingerprint=active_gen.corpus_manifest_fingerprint,
            knowledge_policy_fingerprint=str(first["gen_kp_fp"]),
            embedding_artifact_sha256=active_gen.embedding_artifact_sha256,
            index_config_fingerprint=active_gen.index_config_fingerprint,
            eligible_chunk_count=active_gen.eligible_chunk_count,
            verified_chunk_ids_sha256=str(receipt_obj.get("verified_chunk_ids_sha256", "")),
            verification_receipt_sha256=receipt_sha,
            verification_evidence_sha256=str(
                receipt_obj.get("verification_evidence_sha256", "")
            ),
        )

        metas: list[EligibleChunkMetadataRecord] = []
        for row in rows:
            if row["chunk_id"] is None:
                continue
            avail = _normalize_db_utc(row["rev_available_at"])
            if avail is None:
                raise RetrievalPreconditionError(
                    RetrievalFailureCode.VALIDATION_FAILED, "MISSING_CHUNK_AVAILABLE_AT"
                )
            metas.append(
                EligibleChunkMetadataRecord(
                    chunk_id=UUID(str(row["chunk_id"])),
                    source_id=UUID(str(row["rev_source_id"])),
                    document_revision_id=UUID(str(row["rev_id"])),
                    source_type=KnowledgeSourceType(str(row["src_type"])),
                    source_revision=str(row["rev_source_revision"]),
                    is_deleted=bool(row["src_is_deleted"]),
                    available_at_utc=avail,
                    reviewed_at_utc=_normalize_db_utc(row["rev_reviewed_at"]),
                    valid_from_utc=_normalize_db_utc(row["rev_valid_from"]),
                    valid_until_utc=_normalize_db_utc(row["rev_valid_until"]),
                )
            )

        return PostgresPrefilterMetadataSnapshot(
            snapshot_db_now_utc=db_now,
            active_generation=active_gen,
            active_projection=projection,
            generation_chunks=tuple(metas),
        )
