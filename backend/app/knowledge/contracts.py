"""Immutable Phase 6 knowledge and retrieval contracts and canonical codecs (Layer 1).

Implements Task 6.2-C1 (K-CT-01..K-CT-08) per frozen Task 6.2-A1-R1:
1. Pure domain contracts, binding verifiers, and canonical codecs only: zero
   database, Milvus, embedding, LLM, broker, or network imports/activation.
2. Enforces strict typing (rejects bool-as-int, NaN/Inf, negative zero, naive
   timestamps, unknown fields, duplicate JSON keys, oversized payloads, and
   forged model instances before I/O).
3. Enforces cryptographic provenance binding across sources, document revisions,
   chunks, citations, and corpus/index generations; preserves explicit empty,
   stale, failed, and truncated retrieval states; and locks historical knowledge
   to `HISTORICAL_ANALOGY` (never current operational observation).
"""

from __future__ import annotations

import json
import re
from decimal import (
    ROUND_HALF_EVEN,
    Context,
    Decimal,
    DivisionByZero,
    InvalidOperation,
    Overflow,
    localcontext,
)
from enum import StrEnum
from typing import Annotated, Any, Literal, TypeVar

from pydantic import (
    AfterValidator,
    BeforeValidator,
    Field,
    PlainSerializer,
    StrictBool,
    StrictInt,
    StringConstraints,
    ValidationInfo,
    ValidatorFunctionWrapHandler,
    WrapValidator,
    field_validator,
    model_validator,
)

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _canonical_bytes,
    _decode_object,
    _fresh,
)
from app.knowledge.identity import (
    CORPUS_GENERATION_NAMESPACE,
    KNOWLEDGE_CHUNK_NAMESPACE,
    KNOWLEDGE_SOURCE_NAMESPACE,
    MAX_CHUNK_INDEX,
    MAX_ELIGIBLE_CHUNKS,
    MAX_ELIGIBLE_REVISIONS,
    KnowledgeContractError,
    KnowledgeIdentityError,
    compute_chunk_text_sha256,
    derive_chunk_id,
    derive_corpus_generation_id,
    derive_document_revision_id,
    derive_knowledge_source_id,
)
from app.rca.config import contains_unsafe_rca_text
from app.rca.models import (
    MAX_UINT64,
    CanonicalUUID,
    Contract,
    Fingerprint,
    Identifier,
    UTC,
)

__all__ = [
    "CORPUS_GENERATION_NAMESPACE",
    "KNOWLEDGE_CHUNK_NAMESPACE",
    "KNOWLEDGE_SOURCE_NAMESPACE",
    "KnowledgeContractError",
    "KnowledgeIdentityError",
    "KnowledgeLimitError",
    "KnowledgeSerializationError",
    "KnowledgeBindingError",
    "KnowledgeSourceType",
    "CorpusGenerationState",
    "RetrievalDisposition",
    "ExcludedHitReason",
    "EvidenceAuthorityTier",
    "DistanceMetric",
    "TruncationReason",
    "WarmColdState",
    "KnowledgeSourceContract",
    "KnowledgeDocumentRevisionContract",
    "KnowledgeChunkContract",
    "KnowledgeCitationContract",
    "CorpusGenerationContract",
    "RetrievalFilterScope",
    "RetrievalRequestContract",
    "RetrievalHitContract",
    "ExcludedHitCount",
    "RetrievalResultContract",
    "verify_citation_binding",
    "verify_retrieval_corpus_compatibility",
    "serialize_knowledge_contract",
    "deserialize_knowledge_contract",
    "project_knowledge_contract",
    "CANONICAL_DECIMAL_CONTEXT",
]

MAX_KNOWLEDGE_SOURCE_BYTES = 8 * 1024
MAX_DOCUMENT_REVISION_BYTES = 16 * 1024
MAX_CHUNK_CONTRACT_BYTES = 64 * 1024
MAX_CITATION_CONTRACT_BYTES = 16 * 1024
MAX_CORPUS_GENERATION_BYTES = 1 * 1024 * 1024
MAX_RETRIEVAL_REQUEST_BYTES = 16 * 1024
MAX_RETRIEVAL_RESULT_BYTES = 1 * 1024 * 1024
MAX_SOURCE_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_RETRIEVAL_TOP_K = 50
MAX_RETRIEVAL_ATTEMPTS = 16

_FORBIDDEN_AUTHORITY_TEXT_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:kubectl|helm|terraform|ansible|systemctl|docker|podman|ssh|scp|curl|wget|bash|sh\s+-c|powershell|cmd\.exe)\b"
    r"|\b(?:remediation_action|execute_command|auto_remediate|runbook_action|approval_grant|approval_id|tool_calls?)\b"
    r"|\b(?:restart\s+(?:the\s+)?(?:pod|service|deployment|container|node)|rollback\s+(?:the\s+)?(?:deployment|release)|scale\s+(?:up|down|replicas)|drain\s+node|delete\s+pod|execute\s+remediation|grant\s+approval|approve\s+remediation)\b"
    r")"
)

_FORBIDDEN_HTML_SCRIPT_RE = re.compile(
    r"(?i)(?:"
    r"<\s*/?\s*(?:script|iframe|object|embed|svg|img|style|link|meta|form|input|body|a)\b"
    r"|\bon(?:error|load|click|mouseover|focus|submit)\s*="
    r"|\bjavascript\s*:"
    r")"
)


class KnowledgeLimitError(KnowledgeContractError):
    """A knowledge or retrieval contract exceeded its hard byte or collection ceiling."""


class KnowledgeSerializationError(KnowledgeContractError):
    """A knowledge or retrieval payload failed canonical serialization or wire decode."""


class KnowledgeBindingError(KnowledgeContractError):
    """Citation provenance or corpus/index/model compatibility failed verification."""


CANONICAL_DECIMAL_CONTEXT = Context(
    prec=28,
    rounding=ROUND_HALF_EVEN,
    Emin=-999999,
    Emax=999999,
    capitals=1,
    clamp=0,
    flags=[],
    traps=[InvalidOperation, DivisionByZero, Overflow],
)


def _validate_decimal_context(
    value: Any, handler: ValidatorFunctionWrapHandler
) -> Any:
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        return handler(value)


def _format_decimal_canonical(value: Decimal, places: int) -> str:
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        return format(value, f".{places}f")


def _decimal_nonneg(value: Any, info: ValidationInfo, places: int) -> Any:
    if isinstance(value, bool):
        raise ValueError("Boolean is not a valid decimal number")
    if info.mode == "json":
        if (
            type(value) is not str  # noqa: E721
            or re.fullmatch(r"(?:0|[1-9]\d*)\.\d{" + str(places) + r"}", value) is None
        ):
            raise ValueError("Canonical non-negative decimal string required")
        return Decimal(value)
    if type(value) is not Decimal:
        raise ValueError("Strict Decimal value required")
    if not value.is_finite():
        raise ValueError("Non-finite Decimal is forbidden")
    if value.is_zero() and value.is_signed():
        raise ValueError("Negative zero is not canonical")
    return value


def _decimal_signed(value: Any, info: ValidationInfo, places: int) -> Any:
    if isinstance(value, bool):
        raise ValueError("Boolean is not a valid decimal number")
    if info.mode == "json":
        if (
            type(value) is not str  # noqa: E721
            or re.fullmatch(r"-?(?:0|[1-9]\d*)\.\d{" + str(places) + r"}", value) is None
            or value == f"-0.{'0' * places}"
        ):
            raise ValueError("Canonical finite decimal string required")
        return Decimal(value)
    if type(value) is not Decimal:
        raise ValueError("Strict Decimal value required")
    if not value.is_finite():
        raise ValueError("Non-finite Decimal is forbidden")
    if value.is_zero() and value.is_signed():
        raise ValueError("Negative zero is not canonical")
    return value


def _single_line_safe_text(value: str) -> str:
    if value != value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Unpadded single-line text without control characters required")
    if (
        contains_unsafe_rca_text(value) is not None
        or _FORBIDDEN_HTML_SCRIPT_RE.search(value) is not None
    ):
        raise ValueError("Unsafe or forbidden HTML/secret text rejected")
    return value


def _multiline_chunk_text(value: str) -> str:
    if value != value.strip():
        raise ValueError("Chunk text must not have leading or trailing whitespace")
    if any((ord(c) < 32 and c not in ("\n", "\t")) or ord(c) == 127 for c in value):
        raise ValueError("Chunk text contains forbidden control characters or CR")
    if (
        contains_unsafe_rca_text(value) is not None
        or _FORBIDDEN_HTML_SCRIPT_RE.search(value) is not None
    ):
        raise ValueError("Chunk text failed safety validation")
    return value


def _safe_excerpt_text(value: str) -> str:
    validated = _multiline_chunk_text(value)
    if _FORBIDDEN_AUTHORITY_TEXT_RE.search(validated) is not None:
        raise ValueError("Citation excerpt contains forbidden command or action text")
    return validated


UnitScore = Annotated[
    Decimal,
    BeforeValidator(
        lambda v, info: _decimal_nonneg(v, info, 4), json_schema_input_type=str
    ),
    Field(strict=True, ge=0, le=1, max_digits=5, decimal_places=4, allow_inf_nan=False),
    PlainSerializer(lambda d: _format_decimal_canonical(d, 4), return_type=str),
    WrapValidator(_validate_decimal_context),
]

FiniteNonNegativeDecimal = Annotated[
    Decimal,
    BeforeValidator(
        lambda v, info: _decimal_nonneg(v, info, 4), json_schema_input_type=str
    ),
    Field(
        strict=True,
        ge=0,
        le=Decimal("1000000000.0000"),
        max_digits=14,
        decimal_places=4,
        allow_inf_nan=False,
    ),
    PlainSerializer(lambda d: _format_decimal_canonical(d, 4), return_type=str),
    WrapValidator(_validate_decimal_context),
]

FiniteSignedDecimal = Annotated[
    Decimal,
    BeforeValidator(
        lambda v, info: _decimal_signed(v, info, 4), json_schema_input_type=str
    ),
    Field(
        strict=True,
        ge=Decimal("-1000000.0000"),
        le=Decimal("1000000.0000"),
        max_digits=11,
        decimal_places=4,
        allow_inf_nan=False,
    ),
    PlainSerializer(lambda d: _format_decimal_canonical(d, 4), return_type=str),
    WrapValidator(_validate_decimal_context),
]

BoundedTitle = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=256),
    AfterValidator(_single_line_safe_text),
]

BoundedSectionPath = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=256),
    AfterValidator(_single_line_safe_text),
]

BoundedChunkText = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=16_384),
    AfterValidator(_multiline_chunk_text),
]

BoundedExcerpt = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=1024),
    AfterValidator(_safe_excerpt_text),
]

BoundedQueryText = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=2048),
    AfterValidator(_single_line_safe_text),
]


# ============================================================================
# CLOSED KNOWLEDGE & RETRIEVAL ENUMS (K-CT-01)
# ============================================================================


class KnowledgeSourceType(StrEnum):
    LOCAL_INCIDENT_POSTMORTEM = "local_incident_postmortem"
    REVIEWED_RUNBOOK = "reviewed_runbook"
    SANITIZED_OPERATIONAL_NOTE = "sanitized_operational_note"


class CorpusGenerationState(StrEnum):
    STAGING = "STAGING"
    VERIFYING = "VERIFYING"
    ACTIVE = "ACTIVE"
    SUPERSEDED = "SUPERSEDED"
    FAILED = "FAILED"
    RETIRED = "RETIRED"


class RetrievalDisposition(StrEnum):
    HIT = "HIT"
    NO_RELEVANT_HIT = "NO_RELEVANT_HIT"
    EMPTY_CORPUS = "EMPTY_CORPUS"
    STALE_GENERATION = "STALE_GENERATION"
    PROVIDER_TIMEOUT = "PROVIDER_TIMEOUT"
    PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
    INVALID_RESPONSE = "INVALID_RESPONSE"


class ExcludedHitReason(StrEnum):
    CROSS_TENANT = "CROSS_TENANT"
    SOFT_DELETED_SOURCE = "SOFT_DELETED_SOURCE"
    STALE_GENERATION = "STALE_GENERATION"
    ORPHANED_VECTOR = "ORPHANED_VECTOR"
    SOURCE_HASH_MISMATCH = "SOURCE_HASH_MISMATCH"
    BELOW_RELEVANCE_THRESHOLD = "BELOW_RELEVANCE_THRESHOLD"
    DUPLICATE_CHUNK = "DUPLICATE_CHUNK"
    BYTE_BUDGET_TRUNCATED = "BYTE_BUDGET_TRUNCATED"


class EvidenceAuthorityTier(StrEnum):
    TIER_0_SECURITY_CONTEXT = "TIER_0_SECURITY_CONTEXT"
    TIER_1_CURRENT_OPERATIONAL_EVIDENCE = "TIER_1_CURRENT_OPERATIONAL_EVIDENCE"
    TIER_2_HISTORICAL_ANALOGY = "TIER_2_HISTORICAL_ANALOGY"
    TIER_3_UNTRUSTED_SYNTHESIS = "TIER_3_UNTRUSTED_SYNTHESIS"


class DistanceMetric(StrEnum):
    COSINE = "COSINE"
    IP = "IP"
    L2 = "L2"


class TruncationReason(StrEnum):
    TOP_K_LIMIT = "TOP_K_LIMIT"
    BYTE_BUDGET_LIMIT = "BYTE_BUDGET_LIMIT"
    PROVIDER_PAGE_LIMIT = "PROVIDER_PAGE_LIMIT"


class WarmColdState(StrEnum):
    WARM = "WARM"
    COLD = "COLD"
    UNKNOWN = "UNKNOWN"


_ACTIVATED_GENERATION_STATES: frozenset[CorpusGenerationState] = frozenset(
    {
        CorpusGenerationState.ACTIVE,
        CorpusGenerationState.SUPERSEDED,
        CorpusGenerationState.RETIRED,
    }
)


# ============================================================================
# VERSIONED KNOWLEDGE CONTRACTS (K-CT-02..K-CT-06)
# ============================================================================


class KnowledgeSourceContract(Contract):
    """Canonical tenant-owned approved knowledge source metadata (K-CT-02)."""

    schema_version: Literal["phase6-knowledge-source/1.0"] = (
        "phase6-knowledge-source/1.0"
    )
    source_id: CanonicalUUID
    tenant_id: CanonicalUUID
    source_type: KnowledgeSourceType
    canonical_source_key: Identifier
    title: BoundedTitle
    is_deleted: StrictBool = False
    deleted_at: UTC | None = None
    created_at: UTC
    updated_at: UTC

    @model_validator(mode="after")
    def _check_source_invariants(self) -> KnowledgeSourceContract:
        expected_id = derive_knowledge_source_id(
            self.tenant_id, self.source_type, self.canonical_source_key
        )
        if self.source_id != expected_id:
            raise ValueError("source_id does not match canonical derived UUIDv5")
        if self.updated_at < self.created_at:
            raise ValueError("updated_at must be >= created_at")
        if self.is_deleted:
            if self.deleted_at is None:
                raise ValueError("Soft-deleted source requires non-null deleted_at")
            if self.deleted_at < self.created_at:
                raise ValueError("deleted_at must be >= created_at")
        elif self.deleted_at is not None:
            raise ValueError("Active source must have deleted_at=None")
        return self


class KnowledgeDocumentRevisionContract(Contract):
    """Immutable redacted source document revision (K-CT-03)."""

    schema_version: Literal["phase6-knowledge-document-revision/1.0"] = (
        "phase6-knowledge-document-revision/1.0"
    )
    document_revision_id: CanonicalUUID
    tenant_id: CanonicalUUID
    source_id: CanonicalUUID
    source_revision: Identifier
    content_sha256: Fingerprint
    redaction_policy_fingerprint: Fingerprint
    byte_length: Annotated[
        StrictInt, Field(ge=1, le=MAX_SOURCE_DOCUMENT_BYTES)
    ]
    tokenizer_revision: Identifier
    created_at: UTC

    @model_validator(mode="after")
    def _check_revision_id(self) -> KnowledgeDocumentRevisionContract:
        expected_id = derive_document_revision_id(
            self.source_id,
            self.source_revision,
            self.content_sha256,
            self.redaction_policy_fingerprint,
        )
        if self.document_revision_id != expected_id:
            raise ValueError(
                "document_revision_id does not match canonical derived UUIDv5"
            )
        return self


class KnowledgeChunkContract(Contract):
    """Immutable canonical chunk with offsets, tokenizer/embedding refs, and hash (K-CT-04)."""

    schema_version: Literal["phase6-knowledge-chunk/1.0"] = (
        "phase6-knowledge-chunk/1.0"
    )
    chunk_id: CanonicalUUID
    tenant_id: CanonicalUUID
    source_id: CanonicalUUID
    document_revision_id: CanonicalUUID
    chunk_policy_fingerprint: Fingerprint
    chunk_index: Annotated[StrictInt, Field(ge=0, le=MAX_CHUNK_INDEX)]
    char_start: Annotated[StrictInt, Field(ge=0, le=MAX_UINT64 - 1)]
    char_end: Annotated[StrictInt, Field(ge=1, le=MAX_UINT64)]
    section_path: BoundedSectionPath | None = None
    token_count: Annotated[StrictInt, Field(ge=1, le=8192)]
    tokenizer_revision: Identifier
    embedding_revision: Identifier
    chunk_text: BoundedChunkText
    chunk_text_sha256: Fingerprint

    @model_validator(mode="after")
    def _check_chunk_invariants(self) -> KnowledgeChunkContract:
        if self.char_end <= self.char_start:
            raise ValueError("char_end must be strictly greater than char_start")
        if self.char_end - self.char_start < len(self.chunk_text):
            raise ValueError(
                "char_end - char_start cannot be smaller than len(chunk_text)"
            )
        expected_hash = compute_chunk_text_sha256(self.chunk_text)
        if self.chunk_text_sha256 != expected_hash:
            raise ValueError("chunk_text_sha256 does not match chunk_text digest")
        expected_id = derive_chunk_id(
            self.document_revision_id,
            self.chunk_policy_fingerprint,
            self.chunk_index,
            self.char_start,
            self.char_end,
            self.chunk_text_sha256,
        )
        if self.chunk_id != expected_id:
            raise ValueError("chunk_id does not match canonical derived UUIDv5")
        return self


class KnowledgeCitationContract(Contract):
    """Historical citation bound to exact revision/chunk hashes; always HISTORICAL_ANALOGY (K-CT-05)."""

    schema_version: Literal["phase6-knowledge-citation/1.0"] = (
        "phase6-knowledge-citation/1.0"
    )
    tenant_id: CanonicalUUID
    corpus_generation_id: CanonicalUUID
    source_id: CanonicalUUID
    source_type: KnowledgeSourceType
    source_revision: Identifier
    document_revision_id: CanonicalUUID
    chunk_id: CanonicalUUID
    content_sha256: Fingerprint
    chunk_text_sha256: Fingerprint
    char_start: Annotated[StrictInt, Field(ge=0, le=MAX_UINT64 - 1)]
    char_end: Annotated[StrictInt, Field(ge=1, le=MAX_UINT64)]
    section_path: BoundedSectionPath | None = None
    excerpt: BoundedExcerpt
    evidence_authority: Literal["HISTORICAL_ANALOGY"] = "HISTORICAL_ANALOGY"

    @model_validator(mode="after")
    def _check_offsets(self) -> KnowledgeCitationContract:
        if self.char_end <= self.char_start:
            raise ValueError("char_end must be strictly greater than char_start")
        if self.char_end - self.char_start < len(self.excerpt):
            raise ValueError(
                "char_end - char_start cannot be smaller than len(excerpt)"
            )
        return self


class CorpusGenerationContract(Contract):
    """Immutable corpus/index generation with explicit model/index compatibility (K-CT-06)."""

    schema_version: Literal["phase6-corpus-generation/1.0"] = (
        "phase6-corpus-generation/1.0"
    )
    corpus_generation_id: CanonicalUUID
    tenant_id: CanonicalUUID
    activation_epoch: Annotated[StrictInt, Field(ge=1, le=MAX_UINT64)]
    state: CorpusGenerationState
    eligible_document_revision_ids: Annotated[
        tuple[CanonicalUUID, ...], Field(max_length=MAX_ELIGIBLE_REVISIONS)
    ]
    eligible_chunk_count: Annotated[
        StrictInt, Field(ge=0, le=MAX_ELIGIBLE_CHUNKS)
    ]
    embedding_model_id: Identifier
    embedding_artifact_sha256: Fingerprint
    embedding_dimension: Annotated[StrictInt, Field(ge=64, le=4096)]
    index_config_fingerprint: Fingerprint
    corpus_manifest_fingerprint: Fingerprint
    created_at: UTC
    activated_at: UTC | None = None

    @field_validator("eligible_document_revision_ids")
    @classmethod
    def _unique_sorted_revisions(
        cls, values: tuple[CanonicalUUID, ...]
    ) -> tuple[CanonicalUUID, ...]:
        rendered = [str(v) for v in values]
        if len(rendered) != len(set(rendered)):
            raise ValueError("eligible_document_revision_ids must be unique")
        return tuple(sorted(values, key=str))

    @model_validator(mode="after")
    def _check_generation_invariants(self) -> CorpusGenerationContract:
        expected_id = derive_corpus_generation_id(
            self.tenant_id,
            self.eligible_document_revision_ids,
            self.embedding_model_id,
            self.embedding_artifact_sha256,
            self.index_config_fingerprint,
            self.activation_epoch,
        )
        if self.corpus_generation_id != expected_id:
            raise ValueError(
                "corpus_generation_id does not match canonical derived UUIDv5"
            )
        if not self.eligible_document_revision_ids and self.eligible_chunk_count > 0:
            raise ValueError(
                "Empty eligible_document_revision_ids cannot report positive eligible_chunk_count"
            )
        if self.state in _ACTIVATED_GENERATION_STATES:
            if self.activated_at is None:
                raise ValueError(
                    f"Generation state {self.state.value} requires non-null activated_at"
                )
            if self.activated_at < self.created_at:
                raise ValueError("activated_at must be >= created_at")
        elif self.activated_at is not None:
            raise ValueError(
                f"Non-activated generation state {self.state.value} must have activated_at=None"
            )
        return self


# ============================================================================
# VERSIONED RETRIEVAL REQUEST & RESULT CONTRACTS (K-CT-07)
# ============================================================================


class RetrievalFilterScope(Contract):
    """Server-bound retrieval scope; raw filter expression strings are forbidden."""

    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier | None = None
    corpus_generation_id: CanonicalUUID
    allowed_source_types: Annotated[
        tuple[KnowledgeSourceType, ...], Field(min_length=1, max_length=3)
    ]

    @field_validator("allowed_source_types")
    @classmethod
    def _unique_sorted_types(
        cls, values: tuple[KnowledgeSourceType, ...]
    ) -> tuple[KnowledgeSourceType, ...]:
        if len(values) != len(set(values)):
            raise ValueError("allowed_source_types must be unique")
        return tuple(sorted(values, key=lambda x: x.value))


class RetrievalRequestContract(Contract):
    """Bounded, server-scoped knowledge retrieval request with optional model/index pins."""

    schema_version: Literal["phase6-retrieval-request/1.0"] = (
        "phase6-retrieval-request/1.0"
    )
    request_id: CanonicalUUID
    scope: RetrievalFilterScope
    query_text: BoundedQueryText
    top_k: Annotated[StrictInt, Field(ge=1, le=MAX_RETRIEVAL_TOP_K)]
    min_relevance_score: UnitScore
    max_response_bytes: Annotated[
        StrictInt, Field(ge=1024, le=MAX_RETRIEVAL_RESULT_BYTES)
    ]
    expected_corpus_manifest_fingerprint: Fingerprint | None = None
    expected_embedding_model_id: Identifier | None = None
    expected_embedding_artifact_sha256: Fingerprint | None = None
    expected_embedding_dimension: Annotated[
        StrictInt, Field(ge=64, le=4096)
    ] | None = None
    expected_index_config_fingerprint: Fingerprint | None = None


class RetrievalHitContract(Contract):
    """Single ranked, PG-reauthorized historical analogy hit."""

    rank: Annotated[StrictInt, Field(ge=1, le=MAX_RETRIEVAL_TOP_K)]
    citation: KnowledgeCitationContract
    similarity_score: UnitScore
    distance_metric: DistanceMetric
    raw_distance: FiniteSignedDecimal


class ExcludedHitCount(Contract):
    """Bounded count of excluded candidate vector hits by typed reason."""

    reason: ExcludedHitReason
    count: Annotated[StrictInt, Field(ge=1, le=MAX_ELIGIBLE_CHUNKS)]


class RetrievalResultContract(Contract):
    """Bounded retrieval result with explicit empty/stale/failed/truncated states (K-CT-07)."""

    schema_version: Literal["phase6-retrieval-result/1.0"] = (
        "phase6-retrieval-result/1.0"
    )
    request_id: CanonicalUUID
    trusted_tenant_id: CanonicalUUID
    corpus_generation_id: CanonicalUUID
    corpus_manifest_fingerprint: Fingerprint
    embedding_model_id: Identifier
    embedding_artifact_sha256: Fingerprint
    embedding_dimension: Annotated[StrictInt, Field(ge=64, le=4096)]
    index_config_fingerprint: Fingerprint
    disposition: RetrievalDisposition
    hits: Annotated[
        tuple[RetrievalHitContract, ...], Field(max_length=MAX_RETRIEVAL_TOP_K)
    ] = ()
    excluded_reason_counts: Annotated[
        tuple[ExcludedHitCount, ...], Field(max_length=8)
    ] = ()
    truncated: StrictBool = False
    truncation_reason: TruncationReason | None = None
    warm_cold_state: WarmColdState = WarmColdState.UNKNOWN
    attempt_count: Annotated[StrictInt, Field(ge=1, le=MAX_RETRIEVAL_ATTEMPTS)] = 1
    query_elapsed_ms: FiniteNonNegativeDecimal
    queried_at: UTC
    evidence_authority: Literal["HISTORICAL_ANALOGY"] = "HISTORICAL_ANALOGY"

    @field_validator("excluded_reason_counts")
    @classmethod
    def _unique_sorted_excluded(
        cls, values: tuple[ExcludedHitCount, ...]
    ) -> tuple[ExcludedHitCount, ...]:
        reasons = [item.reason for item in values]
        if len(reasons) != len(set(reasons)):
            raise ValueError("Duplicate excluded hit reason")
        return tuple(sorted(values, key=lambda item: item.reason.value))

    @model_validator(mode="after")
    def _check_retrieval_result_invariants(self) -> RetrievalResultContract:
        if self.disposition == RetrievalDisposition.HIT:
            if not self.hits:
                raise ValueError("HIT disposition requires at least one verified hit")
        else:
            if self.hits:
                raise ValueError(
                    f"Disposition {self.disposition.value} must return empty hits"
                )
            if self.truncated or self.truncation_reason is not None:
                raise ValueError(
                    f"Disposition {self.disposition.value} cannot set truncated=True"
                )

        if self.truncated and self.truncation_reason is None:
            raise ValueError("truncated=True requires explicit truncation_reason")
        if not self.truncated and self.truncation_reason is not None:
            raise ValueError("truncated=False forbids setting truncation_reason")

        seen_chunks: set[str] = set()
        for idx, hit in enumerate(self.hits, start=1):
            if hit.rank != idx:
                raise ValueError("Retrieval hits must have contiguous 1-based ranks")
            if hit.citation.tenant_id != self.trusted_tenant_id:
                raise ValueError("Cross-tenant hit detected in retrieval result")
            if hit.citation.corpus_generation_id != self.corpus_generation_id:
                raise ValueError("Mixed-generation hit detected in retrieval result")
            chunk_key = str(hit.citation.chunk_id)
            if chunk_key in seen_chunks:
                raise ValueError("Duplicate chunk_id detected in retrieval hits")
            seen_chunks.add(chunk_key)
            if idx > 1:
                prev = self.hits[idx - 2]
                if hit.similarity_score > prev.similarity_score:
                    raise ValueError(
                        "Retrieval hits must be ordered by non-increasing similarity_score"
                    )
                if (
                    hit.similarity_score == prev.similarity_score
                    and chunk_key <= str(prev.citation.chunk_id)
                ):
                    raise ValueError(
                        "Tied similarity_score hits must break ties by ascending chunk_id"
                    )
        return self


# ============================================================================
# PURE PROVENANCE BINDING & CORPUS COMPATIBILITY VERIFIERS
# ============================================================================


def verify_citation_binding(
    citation: KnowledgeCitationContract,
    *,
    source: KnowledgeSourceContract,
    document_revision: KnowledgeDocumentRevisionContract,
    chunk: KnowledgeChunkContract,
    corpus_generation: CorpusGenerationContract,
) -> None:
    """Verify a citation binds cryptographically to an active, non-deleted source/revision/chunk."""
    cit = _fresh(citation, KnowledgeCitationContract)
    src = _fresh(source, KnowledgeSourceContract)
    rev = _fresh(document_revision, KnowledgeDocumentRevisionContract)
    chk = _fresh(chunk, KnowledgeChunkContract)
    gen = _fresh(corpus_generation, CorpusGenerationContract)

    if len({cit.tenant_id, src.tenant_id, rev.tenant_id, chk.tenant_id, gen.tenant_id}) != 1:
        raise KnowledgeBindingError("Cross-tenant mismatch in citation provenance chain")
    if src.is_deleted:
        raise KnowledgeBindingError("Soft-deleted source cannot support an active citation")
    if gen.state != CorpusGenerationState.ACTIVE:
        raise KnowledgeBindingError(
            f"Non-ACTIVE corpus generation ({gen.state.value}) cannot support an active citation"
        )
    if gen.eligible_chunk_count < 1:
        raise KnowledgeBindingError(
            "Empty corpus generation (eligible_chunk_count == 0) cannot support a citation"
        )
    if cit.corpus_generation_id != gen.corpus_generation_id:
        raise KnowledgeBindingError("Citation corpus_generation_id mismatches active generation")
    if rev.document_revision_id not in gen.eligible_document_revision_ids:
        raise KnowledgeBindingError("Document revision is not eligible in the cited corpus generation")
    if rev.source_id != src.source_id or chk.source_id != src.source_id or cit.source_id != src.source_id:
        raise KnowledgeBindingError("Citation source_id mismatches source/revision/chunk")
    if cit.source_type != src.source_type:
        raise KnowledgeBindingError("Citation source_type mismatches source metadata")
    if cit.source_revision != rev.source_revision:
        raise KnowledgeBindingError("Citation source_revision mismatches document revision")
    if chk.document_revision_id != rev.document_revision_id or cit.document_revision_id != rev.document_revision_id:
        raise KnowledgeBindingError("Citation document_revision_id mismatches chunk/revision")
    if cit.chunk_id != chk.chunk_id:
        raise KnowledgeBindingError("Citation chunk_id mismatches chunk record")
    if cit.content_sha256 != rev.content_sha256:
        raise KnowledgeBindingError("Citation content_sha256 mismatches document revision hash")
    if cit.chunk_text_sha256 != chk.chunk_text_sha256:
        raise KnowledgeBindingError("Citation chunk_text_sha256 mismatches chunk text hash")
    if cit.char_start != chk.char_start or cit.char_end != chk.char_end:
        raise KnowledgeBindingError("Citation offsets mismatch chunk offsets")
    if cit.section_path != chk.section_path:
        raise KnowledgeBindingError("Citation section_path mismatches chunk metadata")
    if cit.excerpt not in chk.chunk_text:
        raise KnowledgeBindingError("Citation excerpt is not an exact substring of chunk_text")


def verify_retrieval_corpus_compatibility(
    request: RetrievalRequestContract,
    result: RetrievalResultContract,
    *,
    active_generation: CorpusGenerationContract,
) -> None:
    """Verify retrieval request/result strictly match active corpus, model, and index pins."""
    req = _fresh(request, RetrievalRequestContract)
    res = _fresh(result, RetrievalResultContract)
    gen = _fresh(active_generation, CorpusGenerationContract)

    if res.request_id != req.request_id:
        raise KnowledgeBindingError("Retrieval result request_id mismatches request")
    if res.trusted_tenant_id != req.scope.trusted_tenant_id or gen.tenant_id != req.scope.trusted_tenant_id:
        raise KnowledgeBindingError("Tenant mismatch across retrieval request, result, and generation")
    if res.corpus_generation_id != req.scope.corpus_generation_id:
        raise KnowledgeBindingError("Result corpus_generation_id mismatches requested generation")

    if res.disposition == RetrievalDisposition.STALE_GENERATION:
        if gen.state == CorpusGenerationState.ACTIVE and gen.corpus_generation_id == res.corpus_generation_id:
            raise KnowledgeBindingError("STALE_GENERATION disposition contradicts matching ACTIVE generation")
        return

    if gen.state != CorpusGenerationState.ACTIVE:
        raise KnowledgeBindingError(
            f"Non-ACTIVE generation ({gen.state.value}) requires STALE_GENERATION disposition"
        )
    if res.corpus_generation_id != gen.corpus_generation_id:
        raise KnowledgeBindingError("Result generation does not match active corpus generation")
    if res.corpus_manifest_fingerprint != gen.corpus_manifest_fingerprint:
        raise KnowledgeBindingError("Result corpus_manifest_fingerprint mismatches active generation")
    if res.embedding_model_id != gen.embedding_model_id:
        raise KnowledgeBindingError("Result embedding_model_id mismatches active generation")
    if res.embedding_artifact_sha256 != gen.embedding_artifact_sha256:
        raise KnowledgeBindingError("Result embedding_artifact_sha256 mismatches active generation")
    if res.embedding_dimension != gen.embedding_dimension:
        raise KnowledgeBindingError("Result embedding_dimension mismatches active generation")
    if res.index_config_fingerprint != gen.index_config_fingerprint:
        raise KnowledgeBindingError("Result index_config_fingerprint mismatches active generation")

    if (
        req.expected_corpus_manifest_fingerprint is not None
        and res.corpus_manifest_fingerprint != req.expected_corpus_manifest_fingerprint
    ):
        raise KnowledgeBindingError("Result manifest mismatches request expected_corpus_manifest_fingerprint")
    if (
        req.expected_embedding_model_id is not None
        and res.embedding_model_id != req.expected_embedding_model_id
    ):
        raise KnowledgeBindingError("Result embedding model mismatches request pin")
    if (
        req.expected_embedding_artifact_sha256 is not None
        and res.embedding_artifact_sha256 != req.expected_embedding_artifact_sha256
    ):
        raise KnowledgeBindingError("Result embedding artifact SHA-256 mismatches request pin")
    if (
        req.expected_embedding_dimension is not None
        and res.embedding_dimension != req.expected_embedding_dimension
    ):
        raise KnowledgeBindingError("Result embedding dimension mismatches request pin")
    if (
        req.expected_index_config_fingerprint is not None
        and res.index_config_fingerprint != req.expected_index_config_fingerprint
    ):
        raise KnowledgeBindingError("Result index config fingerprint mismatches request pin")

    if res.disposition == RetrievalDisposition.EMPTY_CORPUS and gen.eligible_chunk_count > 0:
        raise KnowledgeBindingError("EMPTY_CORPUS disposition contradicts non-empty active generation")
    if gen.eligible_chunk_count == 0 and res.disposition in (
        RetrievalDisposition.HIT,
        RetrievalDisposition.NO_RELEVANT_HIT,
    ):
        raise KnowledgeBindingError(
            f"Empty active generation (eligible_chunk_count == 0) cannot report {res.disposition.value}"
        )
    if len(res.hits) > gen.eligible_chunk_count:
        raise KnowledgeBindingError(
            "Result hit count exceeds active generation eligible_chunk_count"
        )
    if len(res.hits) > req.top_k:
        raise KnowledgeBindingError("Result hit count exceeds request top_k")

    serialized_bytes = len(serialize_knowledge_contract(res))
    if serialized_bytes > req.max_response_bytes:
        raise KnowledgeBindingError(
            "Serialized retrieval result exceeds request max_response_bytes"
        )

    allowed_types = set(req.scope.allowed_source_types)
    for hit in res.hits:
        if hit.similarity_score < req.min_relevance_score:
            raise KnowledgeBindingError("Hit similarity_score falls below request min_relevance_score")
        if hit.citation.source_type not in allowed_types:
            raise KnowledgeBindingError("Hit source_type is outside request allowed_source_types")


# ============================================================================
# CANONICAL BOUNDED CODECS (K-CT-08)
# ============================================================================

KT = TypeVar("KT", bound=Contract)

_KNOWLEDGE_LIMITS: dict[type[Contract], int] = {
    KnowledgeSourceContract: MAX_KNOWLEDGE_SOURCE_BYTES,
    KnowledgeDocumentRevisionContract: MAX_DOCUMENT_REVISION_BYTES,
    KnowledgeChunkContract: MAX_CHUNK_CONTRACT_BYTES,
    KnowledgeCitationContract: MAX_CITATION_CONTRACT_BYTES,
    CorpusGenerationContract: MAX_CORPUS_GENERATION_BYTES,
    RetrievalFilterScope: 4096,
    RetrievalRequestContract: MAX_RETRIEVAL_REQUEST_BYTES,
    RetrievalHitContract: MAX_CITATION_CONTRACT_BYTES,
    ExcludedHitCount: 1024,
    RetrievalResultContract: MAX_RETRIEVAL_RESULT_BYTES,
}


def serialize_knowledge_contract(value: Contract) -> bytes:
    """Revalidate Python types & forged copies under an owned decimal context before canonical JSON encoding."""
    try:
        cls = type(value)
        if cls not in _KNOWLEDGE_LIMITS:
            raise ValueError("Unsupported knowledge contract type")
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            fresh = _fresh(value, cls)
            return _canonical_bytes(fresh.model_dump(mode="json"), _KNOWLEDGE_LIMITS[cls])
    except BlastRadiusLimitError as exc:
        raise KnowledgeLimitError("Knowledge payload exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, KnowledgeLimitError):
            raise
        raise KnowledgeSerializationError("Invalid knowledge contract") from exc


def deserialize_knowledge_contract(raw: bytes, cls: type[KT]) -> KT:
    """Decode strict canonical UTF-8 JSON under an owned decimal context without external I/O."""
    try:
        if cls not in _KNOWLEDGE_LIMITS or type(raw) is not bytes:  # noqa: E721
            raise ValueError("Unsupported knowledge wire type")
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            payload = _decode_object(raw, _KNOWLEDGE_LIMITS[cls])
            model = cls.model_validate_json(
                _canonical_bytes(payload, _KNOWLEDGE_LIMITS[cls])
            )
            serialize_knowledge_contract(model)
            return model
    except BlastRadiusLimitError as exc:
        raise KnowledgeLimitError("Knowledge payload exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, KnowledgeLimitError):
            raise
        raise KnowledgeSerializationError("Invalid knowledge wire payload") from exc


def project_knowledge_contract(value: Contract) -> dict[str, Any]:
    """Produce a detached canonical full-field JSON projection dict after strict revalidation."""
    raw = serialize_knowledge_contract(value)
    projected: dict[str, Any] = json.loads(raw.decode("utf-8"))
    return projected
