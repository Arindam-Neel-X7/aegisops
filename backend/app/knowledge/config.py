"""Versioned Phase 6 knowledge and retrieval configuration (Layer 2a pure module).

Implements Task 6.3-C1 per approved Task 6.2 contracts (`app.knowledge.identity`,
`app.knowledge.contracts`) and approved Task 6.3-D1-R3 policy design (`D63-01`..`D63-05`):
1. Strictly Layer 2a pure module: imports stdlib, pydantic, read-only Phase 4/5
   primitives, `app.knowledge.identity` (L0), and `app.knowledge.contracts` (L1);
   zero imports from `app.knowledge.truth_isolation`, `app.agents.*`, DB, Milvus,
   embedding, LLM, guardrails, NER, HTTP, broker, or FastAPI libraries.
2. Freezes permitted source types & strict UTF-8 no-BOM encoding, whole-unit
   normalization & 2-stage split private-key marker redaction rules, chunk size/
   overlap/corpus capacity, pinned BGE-M3 tokenizer & L2 embedding normalization,
   index/distance/search parameters, top-k/relevance/weights/deterministic tie
   ordering, and source freshness & truncation policies.
3. Provides canonical JSON codecs, deterministic SHA-256 fingerprints (policy and
   component digests), fail-closed pre-execution validation, and Task 6.2 corpus
   & retrieval contract compatibility verification.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import struct
import unicodedata
from collections.abc import Sequence
from decimal import Decimal, localcontext
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    BeforeValidator,
    Field,
    PlainSerializer,
    StrictBool,
    StrictInt,
    StringConstraints,
    TypeAdapter,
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
from app.knowledge.contracts import (
    CANONICAL_DECIMAL_CONTEXT,
    MAX_RETRIEVAL_ATTEMPTS,
    MAX_RETRIEVAL_RESULT_BYTES,
    MAX_RETRIEVAL_TOP_K,
    MAX_SOURCE_DOCUMENT_BYTES,
    CorpusGenerationContract,
    CorpusGenerationState,
    DistanceMetric,
    KnowledgeBindingError,
    KnowledgeLimitError,
    KnowledgeSerializationError,
    KnowledgeSourceType,
    RetrievalDisposition,
    RetrievalHitContract,
    RetrievalRequestContract,
    RetrievalResultContract,
    TruncationReason,
    UnitScore,
    _decimal_nonneg,
    _format_decimal_canonical,
    _validate_decimal_context,
    serialize_knowledge_contract,
)
from app.knowledge.identity import (
    MAX_CHUNK_INDEX,
    MAX_ELIGIBLE_CHUNKS,
    MAX_ELIGIBLE_REVISIONS,
    KnowledgeContractError,
)
from app.rca.config import contains_unsafe_rca_text
from app.rca.models import Contract, Fingerprint, Identifier

__all__ = [
    "SUPPORTED_KNOWLEDGE_POLICY_SCHEMA_VERSION",
    "DEFAULT_KNOWLEDGE_POLICY_VERSION",
    "MAX_KNOWLEDGE_POLICY_BYTES",
    "MAX_CONFIG_CHUNK_CHARS",
    "MAX_CONFIG_CHUNK_TOKENS",
    "MAX_CONFIG_EXCERPT_CHARS",
    "MAX_CONFIG_QUERY_CHARS",
    "MAX_CONFIG_CORPUS_BYTES",
    "PINNED_BGE_M3_MODEL_ID",
    "PINNED_BGE_M3_REVISION",
    "PINNED_BGE_M3_TOKENIZER_JSON_SHA256",
    "PINNED_BGE_M3_DIMENSION",
    "PRIVATE_KEY_BOUNDARY_PATTERN",
    "MANDATORY_INHERITED_REDACTION_FAMILIES",
    "DEFAULT_ADDITIONAL_PII_FAMILIES",
    "REQUIRED_DETERMINISTIC_TIE_KEYS",
    "KnowledgeConfigError",
    "SourceEncodingMode",
    "NewlinePolicyMode",
    "OffsetCoordinateMode",
    "RedactionDisposition",
    "PrivateKeyBoundaryDiagnostic",
    "ChunkBoundaryPreferredPolicy",
    "ChunkBoundaryFallbackPolicy",
    "EmbeddingDtype",
    "EmbeddingRuntimeProfile",
    "VectorIndexType",
    "ScoreMappingMode",
    "RetrievalTieKey",
    "CorpusOverflowAction",
    "KnowledgeIngestionPolicyConfig",
    "KnowledgeNormalizationPolicyConfig",
    "PrivateKeyBoundaryRuleConfig",
    "KnowledgeRedactionPolicyConfig",
    "ChunkBoundaryTiePolicyConfig",
    "KnowledgeChunkingPolicyConfig",
    "EmbeddingPolicyConfig",
    "VectorIndexSearchPolicyConfig",
    "RetrievalScoreWeightsConfig",
    "RetrievalPolicyConfig",
    "SourceFreshnessPolicyConfig",
    "TruncationPolicyConfig",
    "KnowledgePolicyConfig",
    "default_knowledge_policy_config",
    "serialize_knowledge_policy",
    "deserialize_knowledge_policy",
    "project_knowledge_policy",
    "compute_redaction_policy_fingerprint",
    "compute_chunk_policy_fingerprint",
    "compute_index_config_fingerprint",
    "compute_retrieval_policy_fingerprint",
    "compute_knowledge_policy_fingerprint",
    "validate_knowledge_policy_before_execution",
    "verify_knowledge_policy_contract_compatibility",
    "has_private_key_boundary_marker",
    "normalize_and_screen_source_text",
    "map_cosine_to_unit_score",
    "map_raw_distance_to_unit_score",
    "verify_l2_unit_norm",
    "retrieval_hit_sort_key",
]

SUPPORTED_KNOWLEDGE_POLICY_SCHEMA_VERSION: Literal["phase6-knowledge-policy/1.0"] = (
    "phase6-knowledge-policy/1.0"
)
DEFAULT_KNOWLEDGE_POLICY_VERSION: str = "phase6-knowledge-policy/1.0-baseline"

MAX_KNOWLEDGE_POLICY_BYTES: int = 128 * 1024
MAX_CONFIG_CHUNK_CHARS: int = 16_384
MAX_CONFIG_CHUNK_TOKENS: int = 8_192
MAX_CONFIG_EXCERPT_CHARS: int = 1_024
MAX_CONFIG_QUERY_CHARS: int = 2_048
MAX_CONFIG_CORPUS_BYTES: int = 256 * 1024 * 1024

PINNED_BGE_M3_MODEL_ID: str = "BAAI/bge-m3"
PINNED_BGE_M3_REVISION: str = "5617a9f61b028005a4858fdac845db406aefb181"
PINNED_BGE_M3_TOKENIZER_JSON_SHA256: str = (
    "21106b6d7dab2952c1d496fb21d5dc9db75c28ed361a05f5020bbba27810dd08"
)
PINNED_BGE_M3_DIMENSION: int = 1024

PRIVATE_KEY_BOUNDARY_PATTERN: Literal[
    r"\b(?:begin|end)\s+(?:[a-z0-9]+\s+)*private\s+key\b"
] = r"\b(?:begin|end)\s+(?:[a-z0-9]+\s+)*private\s+key\b"
_PRIVATE_KEY_BOUNDARY_RE: re.Pattern[str] = re.compile(PRIVATE_KEY_BOUNDARY_PATTERN)
_OPAQUE_LINE_RE: re.Pattern[str] = re.compile(
    r"[A-Za-z0-9+/_-]{16,}={0,2}|[A-Fa-f0-9]{32,}"
)
_GIT_COMMIT_SHA_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{40}$")
_RED_FAMILY_RE: re.Pattern[str] = re.compile(r"^RED-0[1-8]$")

MANDATORY_INHERITED_REDACTION_FAMILIES: tuple[str, ...] = (
    "RED-01",
    "RED-02",
    "RED-03",
    "RED-04",
    "RED-05",
    "RED-06",
    "RED-07",
    "RED-08",
)
DEFAULT_ADDITIONAL_PII_FAMILIES: tuple[str, ...] = (
    "CREDIT_CARD_LUHN",
    "EMAIL",
    "EXPLICIT_PERSON_OR_ADDRESS_FIELD",
    "IP_ADDRESS",
    "PHONE",
)
_ALLOWED_ADDITIONAL_PII_FAMILIES: frozenset[str] = frozenset(
    DEFAULT_ADDITIONAL_PII_FAMILIES
)


class KnowledgeConfigError(KnowledgeContractError):
    """Invalid or incompatible Phase 6 knowledge and retrieval configuration."""


def _validate_git_commit_sha(value: str) -> str:
    if _GIT_COMMIT_SHA_RE.fullmatch(value) is None:
        raise ValueError(
            "Pinned revision must be a 40-char lowercase hex commit SHA (floating tags forbidden)"
        )
    return value


PinnedCommitSha = Annotated[
    str,
    StringConstraints(strict=True, min_length=40, max_length=40),
    AfterValidator(_validate_git_commit_sha),
]

NormTolerance = Annotated[
    Decimal,
    BeforeValidator(
        lambda v, info: _decimal_nonneg(v, info, 4), json_schema_input_type=str
    ),
    Field(
        strict=True,
        gt=Decimal("0.0000"),
        le=Decimal("0.0100"),
        max_digits=5,
        decimal_places=4,
        allow_inf_nan=False,
    ),
    PlainSerializer(lambda d: _format_decimal_canonical(d, 4), return_type=str),
    WrapValidator(_validate_decimal_context),
]


# ============================================================================
# CLOSED CONFIGURATION ENUMS
# ============================================================================


class SourceEncodingMode(StrEnum):
    UTF8_STRICT_NO_BOM = "UTF8_STRICT_NO_BOM"


class NewlinePolicyMode(StrEnum):
    FLATTEN_LF_RUNS_TO_ONE_ASCII_SPACE_AFTER_WHOLE_UNIT_SCAN = (
        "FLATTEN_LF_RUNS_TO_ONE_ASCII_SPACE_AFTER_WHOLE_UNIT_SCAN"
    )


class OffsetCoordinateMode(StrEnum):
    SANITIZED_SINGLE_LINE_UNICODE_CODEPOINT = "SANITIZED_SINGLE_LINE_UNICODE_CODEPOINT"


class RedactionDisposition(StrEnum):
    QUARANTINE_COMPLETE_UNIT = "QUARANTINE_COMPLETE_UNIT"
    ACCEPT_CANONICAL_TEXT = "ACCEPT_CANONICAL_TEXT"


class PrivateKeyBoundaryDiagnostic(StrEnum):
    PRIVATE_KEY_BOUNDARY = "PRIVATE_KEY_BOUNDARY"


class ChunkBoundaryPreferredPolicy(StrEnum):
    GREATEST_FITTING_SPACE_BOUNDARY_INDEX_IN_FINAL_QUARTER = (
        "GREATEST_FITTING_SPACE_BOUNDARY_INDEX_IN_FINAL_QUARTER"
    )


class ChunkBoundaryFallbackPolicy(StrEnum):
    GREATEST_FITTING_TOKEN_BOUNDARY_INDEX = "GREATEST_FITTING_TOKEN_BOUNDARY_INDEX"


class EmbeddingDtype(StrEnum):
    FLOAT32 = "float32"


class EmbeddingRuntimeProfile(StrEnum):
    DEFERRED_AMD_P1_04_BEFORE_6_5 = "DEFERRED_AMD-P1-04_BEFORE_6.5"


class VectorIndexType(StrEnum):
    HNSW = "HNSW"
    IVF_FLAT = "IVF_FLAT"
    FLAT = "FLAT"


class ScoreMappingMode(StrEnum):
    COSINE_AFFINE_UNIT_HALF_EVEN_4DP = "COSINE_AFFINE_UNIT_HALF_EVEN_4DP"
    IP_UNIT_CLAMPED_HALF_EVEN_4DP = "IP_UNIT_CLAMPED_HALF_EVEN_4DP"
    L2_INVERSE_UNIT_HALF_EVEN_4DP = "L2_INVERSE_UNIT_HALF_EVEN_4DP"


class RetrievalTieKey(StrEnum):
    SIMILARITY_SCORE_DESC = "similarity_score_desc"
    CANONICAL_CHUNK_ID_ASC = "canonical_chunk_id_asc"
    DOCUMENT_REVISION_ID_ASC = "document_revision_id_asc"


REQUIRED_DETERMINISTIC_TIE_KEYS: tuple[RetrievalTieKey, ...] = (
    RetrievalTieKey.SIMILARITY_SCORE_DESC,
    RetrievalTieKey.CANONICAL_CHUNK_ID_ASC,
    RetrievalTieKey.DOCUMENT_REVISION_ID_ASC,
)


class CorpusOverflowAction(StrEnum):
    REJECT_WHOLE_GENERATION_BEFORE_ACTIVATION = (
        "REJECT_WHOLE_GENERATION_BEFORE_ACTIVATION"
    )


# ============================================================================
# VERSIONED KNOWLEDGE & RETRIEVAL CONFIGURATION SECTIONS (D63-01..D63-05)
# ============================================================================


class KnowledgeIngestionPolicyConfig(Contract):
    """Permitted source types, strict UTF-8 encoding, and finite corpus capacity (D63-01)."""

    allowed_source_types: Annotated[
        tuple[KnowledgeSourceType, ...], Field(min_length=1, max_length=3)
    ] = (
        KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
        KnowledgeSourceType.REVIEWED_RUNBOOK,
        KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
    )
    encoding: SourceEncodingMode = SourceEncodingMode.UTF8_STRICT_NO_BOM
    allow_remote_fetch_urls: Literal[False] = False
    allow_symlinks_or_reparse_points: Literal[False] = False
    allow_archive_expansion: Literal[False] = False
    reject_path_traversal: Literal[True] = True
    reject_binary_or_nul: Literal[True] = True
    max_document_bytes: Annotated[
        StrictInt, Field(ge=1, le=MAX_SOURCE_DOCUMENT_BYTES)
    ] = 262_144
    max_documents_per_generation: Annotated[
        StrictInt, Field(ge=1, le=MAX_ELIGIBLE_REVISIONS)
    ] = 256
    max_chunks_per_document: Annotated[
        StrictInt, Field(ge=1, le=MAX_CHUNK_INDEX)
    ] = 512
    max_chunks_per_generation: Annotated[
        StrictInt, Field(ge=1, le=MAX_ELIGIBLE_CHUNKS)
    ] = 4_096
    max_corpus_bytes: Annotated[
        StrictInt, Field(ge=1, le=MAX_CONFIG_CORPUS_BYTES)
    ] = 16_777_216
    max_excerpt_chars: Annotated[
        StrictInt, Field(ge=1, le=MAX_CONFIG_EXCERPT_CHARS)
    ] = 1_024
    max_query_chars: Annotated[
        StrictInt, Field(ge=1, le=MAX_CONFIG_QUERY_CHARS)
    ] = 1_024

    @field_validator("allowed_source_types")
    @classmethod
    def _canonical_source_types(
        cls, values: tuple[KnowledgeSourceType, ...]
    ) -> tuple[KnowledgeSourceType, ...]:
        if len(values) != len(set(values)):
            raise ValueError("allowed_source_types must not contain duplicates")
        return tuple(sorted(values, key=lambda item: item.value))

    @model_validator(mode="after")
    def _check_capacity_coherence(self) -> KnowledgeIngestionPolicyConfig:
        if self.max_corpus_bytes < self.max_document_bytes:
            raise ValueError(
                "max_corpus_bytes must be >= max_document_bytes"
            )
        if self.max_chunks_per_generation < self.max_chunks_per_document:
            raise ValueError(
                "max_chunks_per_generation must be >= max_chunks_per_document"
            )
        if (
            self.max_chunks_per_generation
            > self.max_documents_per_generation * self.max_chunks_per_document
        ):
            raise ValueError(
                "max_chunks_per_generation exceeds max_documents_per_generation * max_chunks_per_document"
            )
        return self


class KnowledgeNormalizationPolicyConfig(Contract):
    """Canonical single-line NFC normalization and exact code-point offset policy (D63-01)."""

    unicode_normalization: Literal["NFC"] = "NFC"
    normalize_crlf_to_lf: Literal[True] = True
    reject_bare_cr: Literal[True] = True
    reject_control_and_format_chars: Literal[True] = True
    reject_unicode_line_separators: Literal[True] = True
    newline_policy: NewlinePolicyMode = (
        NewlinePolicyMode.FLATTEN_LF_RUNS_TO_ONE_ASCII_SPACE_AFTER_WHOLE_UNIT_SCAN
    )
    offset_coordinate: OffsetCoordinateMode = (
        OffsetCoordinateMode.SANITIZED_SINGLE_LINE_UNICODE_CODEPOINT
    )
    hash_scope: Literal["canonical_sanitized_utf8"] = "canonical_sanitized_utf8"
    original_source_hash_retained: Literal[True] = True
    trim_updates_offsets: Literal[True] = True
    chunk_equals_source_slice: Literal[True] = True
    citation_offsets_equal_chunk_offsets: Literal[True] = True
    excerpt_is_exact_chunk_substring: Literal[True] = True
    persist_excerpt_span_as_new_field: Literal[False] = False


class PrivateKeyBoundaryRuleConfig(Contract):
    """Two-stage full-unit and final-canonical split private-key marker rule (D63-02/R3)."""

    pattern: Literal[r"\b(?:begin|end)\s+(?:[a-z0-9]+\s+)*private\s+key\b"] = (
        PRIVATE_KEY_BOUNDARY_PATTERN
    )
    comparison_normalization: Literal[
        "NFKC_CASEFOLD_FULL_ORIGINAL_NFC_UNIT_AND_FINAL_CANONICAL_TEXT_FOR_COMPARISON_ONLY"
    ] = "NFKC_CASEFOLD_FULL_ORIGINAL_NFC_UNIT_AND_FINAL_CANONICAL_TEXT_FOR_COMPARISON_ONLY"
    disposition: Literal[RedactionDisposition.QUARANTINE_COMPLETE_UNIT] = (
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT
    )
    diagnostic: PrivateKeyBoundaryDiagnostic = (
        PrivateKeyBoundaryDiagnostic.PRIVATE_KEY_BOUNDARY
    )
    require_matching_pair: Literal[False] = False
    retained_payload: Literal[False] = False
    source_scan_stage: Literal["AFTER_CONTROL_REJECTION_BEFORE_FLATTENING"] = (
        "AFTER_CONTROL_REJECTION_BEFORE_FLATTENING"
    )
    final_scan_stage: Literal["AFTER_FLATTENING_BEFORE_PAYLOAD_RELEASE"] = (
        "AFTER_FLATTENING_BEFORE_PAYLOAD_RELEASE"
    )
    same_detector_both_stages: Literal[True] = True
    comparison_text_persisted: Literal[False] = False


class KnowledgeRedactionPolicyConfig(Contract):
    """Deterministic secret/PII redaction policy; Presidio/spaCy explicitly deferred (D63-02)."""

    inherited_families: Annotated[
        tuple[str, ...], Field(min_length=8, max_length=8)
    ] = MANDATORY_INHERITED_REDACTION_FAMILIES
    additional_pii_families: Annotated[
        tuple[str, ...], Field(min_length=1, max_length=5)
    ] = DEFAULT_ADDITIONAL_PII_FAMILIES
    credential_marker_disposition: Literal[
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT
    ] = RedactionDisposition.QUARANTINE_COMPLETE_UNIT
    header_continuation_disposition: Literal[
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT
    ] = RedactionDisposition.QUARANTINE_COMPLETE_UNIT
    unknown_encoded_disposition: Literal[
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT
    ] = RedactionDisposition.QUARANTINE_COMPLETE_UNIT
    unknown_sensitive_free_text_disposition: Literal[
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT
    ] = RedactionDisposition.QUARANTINE_COMPLETE_UNIT
    partial_line_replacement_allowed: Literal[False] = False
    scan_before_flattening: Literal[True] = True
    revalidate_after_redaction: Literal[True] = True
    opaque_base64_min_length: Annotated[StrictInt, Field(ge=8, le=128)] = 16
    opaque_hex_min_length: Annotated[StrictInt, Field(ge=16, le=256)] = 32
    simple_reviewed_pii_scalar_replacement: Literal["REDACTED_CONTENT"] = (
        "REDACTED_CONTENT"
    )
    private_key_boundary_rule: PrivateKeyBoundaryRuleConfig = Field(
        default_factory=PrivateKeyBoundaryRuleConfig
    )
    presidio_enabled: Literal[False] = False
    spacy_enabled: Literal[False] = False

    @field_validator("inherited_families")
    @classmethod
    def _validate_inherited_families(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for item in values:
            if type(item) is not str or _RED_FAMILY_RE.fullmatch(item) is None:  # noqa: E721
                raise ValueError(f"Invalid inherited redaction family: {item!r}")
        if len(values) != len(set(values)):
            raise ValueError("inherited_families must not contain duplicates")
        canonical = tuple(sorted(values))
        if canonical != MANDATORY_INHERITED_REDACTION_FAMILIES:
            raise ValueError(
                "All 8 inherited redaction families (RED-01..RED-08) are mandatory"
            )
        return canonical

    @field_validator("additional_pii_families")
    @classmethod
    def _validate_pii_families(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for item in values:
            if type(item) is not str or item not in _ALLOWED_ADDITIONAL_PII_FAMILIES:  # noqa: E721
                raise ValueError(f"Unsupported additional PII family: {item!r}")
        if len(values) != len(set(values)):
            raise ValueError("additional_pii_families must not contain duplicates")
        return tuple(sorted(values))


class ChunkBoundaryTiePolicyConfig(Contract):
    """Deterministic final-quarter space boundary preference and fallback (D63-03/R2)."""

    preferred_boundary: ChunkBoundaryPreferredPolicy = (
        ChunkBoundaryPreferredPolicy.GREATEST_FITTING_SPACE_BOUNDARY_INDEX_IN_FINAL_QUARTER
    )
    fallback: ChunkBoundaryFallbackPolicy = (
        ChunkBoundaryFallbackPolicy.GREATEST_FITTING_TOKEN_BOUNDARY_INDEX
    )
    quarter_start: Literal["CEIL_3N_OVER_4"] = "CEIL_3N_OVER_4"
    space_definition: Literal["ASCII_SPACE_AT_BOUNDARY_BEFORE_RIGHT_TOKEN"] = (
        "ASCII_SPACE_AT_BOUNDARY_BEFORE_RIGHT_TOKEN"
    )
    window_coordinate: Literal["CONTENT_TOKEN_BOUNDARY_INDEX"] = (
        "CONTENT_TOKEN_BOUNDARY_INDEX"
    )


class KnowledgeChunkingPolicyConfig(Contract):
    """Bounded chunk size, strict overlap invariant, and pinned tokenizer revision (D63-03)."""

    chunk_tokens_min: Annotated[
        StrictInt, Field(ge=1, le=MAX_CONFIG_CHUNK_TOKENS)
    ] = 1
    chunk_tokens_max: Annotated[
        StrictInt, Field(ge=1, le=MAX_CONFIG_CHUNK_TOKENS)
    ] = 512
    chunk_overlap_tokens: Annotated[
        StrictInt, Field(ge=0, le=MAX_CONFIG_CHUNK_TOKENS - 1)
    ] = 64
    max_chunk_chars: Annotated[
        StrictInt, Field(ge=1, le=MAX_CONFIG_CHUNK_CHARS)
    ] = 4_096
    character_limit_includes_overlap: Literal[True] = True
    include_special_tokens_in_count: Literal[True] = True
    retain_short_final_chunk: StrictBool = True
    allow_cross_document_chunks: Literal[False] = False
    allow_cross_tenant_chunks: Literal[False] = False
    tokenizer_model: Identifier = PINNED_BGE_M3_MODEL_ID
    tokenizer_revision: PinnedCommitSha = PINNED_BGE_M3_REVISION
    tokenizer_json_sha256: Fingerprint = PINNED_BGE_M3_TOKENIZER_JSON_SHA256
    boundary_tie_policy: ChunkBoundaryTiePolicyConfig = Field(
        default_factory=ChunkBoundaryTiePolicyConfig
    )

    @model_validator(mode="after")
    def _check_chunk_bounds(self) -> KnowledgeChunkingPolicyConfig:
        if self.chunk_tokens_min > self.chunk_tokens_max:
            raise ValueError("chunk_tokens_min must be <= chunk_tokens_max")
        if self.chunk_overlap_tokens >= self.chunk_tokens_max:
            raise ValueError(
                "chunk_overlap_tokens must be strictly less than chunk_tokens_max"
            )
        if self.max_chunk_chars < self.chunk_tokens_max:
            raise ValueError(
                "max_chunk_chars must be >= chunk_tokens_max to prevent impossible windows"
            )
        return self


class EmbeddingPolicyConfig(Contract):
    """Pinned embedding model, dimension, dtype, and L2 normalization policy (D63-04)."""

    model_id: Identifier = PINNED_BGE_M3_MODEL_ID
    revision: PinnedCommitSha = PINNED_BGE_M3_REVISION
    dimension: Annotated[StrictInt, Field(ge=64, le=4096)] = PINNED_BGE_M3_DIMENSION
    dtype: EmbeddingDtype = EmbeddingDtype.FLOAT32
    dense_only: StrictBool = True
    l2_normalize: StrictBool = True
    l2_norm_tolerance: NormTolerance = Decimal("0.0001")
    reject_zero_or_non_finite_vectors: Literal[True] = True
    runtime_profile: EmbeddingRuntimeProfile = (
        EmbeddingRuntimeProfile.DEFERRED_AMD_P1_04_BEFORE_6_5
    )

    @model_validator(mode="after")
    def _check_bge_m3_pin(self) -> EmbeddingPolicyConfig:
        if (
            self.model_id == PINNED_BGE_M3_MODEL_ID
            and self.dimension != PINNED_BGE_M3_DIMENSION
        ):
            raise ValueError(
                f"{PINNED_BGE_M3_MODEL_ID} requires embedding dimension {PINNED_BGE_M3_DIMENSION}"
            )
        return self


class VectorIndexSearchPolicyConfig(Contract):
    """Bounded vector index, distance metric, and search parameters (D63-04)."""

    index_type: VectorIndexType = VectorIndexType.HNSW
    metric: DistanceMetric = DistanceMetric.COSINE
    m: Annotated[StrictInt, Field(ge=4, le=64)] | None = 16
    ef_construction: Annotated[StrictInt, Field(ge=16, le=512)] | None = 128
    ef_search: Annotated[StrictInt, Field(ge=1, le=2048)] | None = 64
    nlist: Annotated[StrictInt, Field(ge=1, le=65_536)] | None = None
    nprobe: Annotated[StrictInt, Field(ge=1, le=65_536)] | None = None
    max_candidates: Annotated[StrictInt, Field(ge=1, le=2048)] = 40

    @model_validator(mode="after")
    def _check_index_parameter_compatibility(self) -> VectorIndexSearchPolicyConfig:
        if self.index_type == VectorIndexType.HNSW:
            if self.m is None or self.ef_construction is None or self.ef_search is None:
                raise ValueError(
                    "HNSW index requires non-null m, ef_construction, and ef_search"
                )
            if self.nlist is not None or self.nprobe is not None:
                raise ValueError(
                    "HNSW index forbids inapplicable IVF parameters nlist/nprobe"
                )
            if self.ef_construction < self.m:
                raise ValueError(
                    "HNSW ef_construction must be >= m"
                )
            if self.ef_search < self.max_candidates:
                raise ValueError(
                    "HNSW ef_search must be >= max_candidates"
                )
        elif self.index_type == VectorIndexType.IVF_FLAT:
            if self.nlist is None or self.nprobe is None:
                raise ValueError(
                    "IVF_FLAT index requires non-null nlist and nprobe"
                )
            if self.m is not None or self.ef_construction is not None or self.ef_search is not None:
                raise ValueError(
                    "IVF_FLAT index forbids inapplicable HNSW parameters m/ef_construction/ef_search"
                )
            if self.nprobe > self.nlist:
                raise ValueError("IVF_FLAT nprobe must be <= nlist")
        elif self.index_type == VectorIndexType.FLAT:
            if any(
                v is not None
                for v in (self.m, self.ef_construction, self.ef_search, self.nlist, self.nprobe)
            ):
                raise ValueError(
                    "FLAT index forbids HNSW/IVF parameters (m, ef_construction, ef_search, nlist, nprobe)"
                )
        return self


class RetrievalScoreWeightsConfig(Contract):
    """Finite non-negative retrieval score weights summing strictly to 1.0000 (D63-05)."""

    dense_similarity: UnitScore = Decimal("1.0000")
    lexical: UnitScore = Decimal("0.0000")
    recency: UnitScore = Decimal("0.0000")

    @model_validator(mode="after")
    def _check_weight_sum(self) -> RetrievalScoreWeightsConfig:
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            total = self.dense_similarity + self.lexical + self.recency
            if total != Decimal("1.0000"):
                raise ValueError(
                    f"Retrieval weights must sum strictly to 1.0000, got {total}"
                )
        return self


class RetrievalPolicyConfig(Contract):
    """Top-k, minimum relevance, score mapping, weights, and deterministic tie ordering (D63-05)."""

    top_k_default: Annotated[StrictInt, Field(ge=1, le=MAX_RETRIEVAL_TOP_K)] = 5
    top_k_max: Annotated[StrictInt, Field(ge=1, le=MAX_RETRIEVAL_TOP_K)] = 10
    candidate_multiplier: Annotated[StrictInt, Field(ge=1, le=20)] = 4
    min_relevance_score: UnitScore = Decimal("0.6000")
    max_response_bytes: Annotated[
        StrictInt, Field(ge=1024, le=MAX_RETRIEVAL_RESULT_BYTES)
    ] = 65_536
    max_attempts_per_logical_search: Annotated[
        StrictInt, Field(ge=1, le=MAX_RETRIEVAL_ATTEMPTS)
    ] = 2
    score_mapping: ScoreMappingMode = ScoreMappingMode.COSINE_AFFINE_UNIT_HALF_EVEN_4DP
    weights: RetrievalScoreWeightsConfig = Field(
        default_factory=RetrievalScoreWeightsConfig
    )
    tie_keys: Annotated[
        tuple[RetrievalTieKey, ...], Field(min_length=3, max_length=3)
    ] = REQUIRED_DETERMINISTIC_TIE_KEYS

    @model_validator(mode="after")
    def _check_retrieval_invariants(self) -> RetrievalPolicyConfig:
        if self.top_k_default > self.top_k_max:
            raise ValueError("top_k_default must be <= top_k_max")
        if self.tie_keys != REQUIRED_DETERMINISTIC_TIE_KEYS:
            raise ValueError(
                "tie_keys must preserve deterministic order "
                "(similarity_score_desc, canonical_chunk_id_asc, document_revision_id_asc)"
            )
        return self


class SourceFreshnessPolicyConfig(Contract):
    """Active generation, validity interval, and non-substitution freshness rules (D63-05)."""

    require_active_generation: Literal[True] = True
    require_non_deleted_source: Literal[True] = True
    require_verified_metadata_and_pins: Literal[True] = True
    forbid_stale_generation_substitution: Literal[True] = True
    require_source_availability_before_cutoff: Literal[True] = True
    enforce_runbook_validity_interval: Literal[True] = True
    exclude_if_validity_unestablished: Literal[True] = True
    historical_age_alone_invalidates_analogue: Literal[False] = False
    max_runbook_review_age_days: Annotated[StrictInt, Field(ge=1, le=3_650)] = 365


class TruncationPolicyConfig(Contract):
    """Explicit bounded response truncation and whole-generation overflow policy (D63-01/D63-05)."""

    implicit_source_truncation_allowed: Literal[False] = False
    overflow_action: CorpusOverflowAction = (
        CorpusOverflowAction.REJECT_WHOLE_GENERATION_BEFORE_ACTIVATION
    )
    allowed_truncation_reasons: Annotated[
        tuple[TruncationReason, ...], Field(min_length=1, max_length=3)
    ] = (
        TruncationReason.BYTE_BUDGET_LIMIT,
        TruncationReason.PROVIDER_PAGE_LIMIT,
        TruncationReason.TOP_K_LIMIT,
    )
    preserve_empty_no_hit_unavailable_distinction: Literal[True] = True
    reject_on_hostile_scope_mismatch: Literal[True] = True

    @field_validator("allowed_truncation_reasons")
    @classmethod
    def _canonical_truncation_reasons(
        cls, values: tuple[TruncationReason, ...]
    ) -> tuple[TruncationReason, ...]:
        if len(values) != len(set(values)):
            raise ValueError("allowed_truncation_reasons must not contain duplicates")
        return tuple(sorted(values, key=lambda item: item.value))


class KnowledgePolicyConfig(Contract):
    """Complete versioned Phase 6 knowledge and retrieval configuration (Layer 2a)."""

    schema_version: Literal["phase6-knowledge-policy/1.0"] = (
        SUPPORTED_KNOWLEDGE_POLICY_SCHEMA_VERSION
    )
    policy_version: Identifier = DEFAULT_KNOWLEDGE_POLICY_VERSION
    ingestion: KnowledgeIngestionPolicyConfig = Field(
        default_factory=KnowledgeIngestionPolicyConfig
    )
    normalization: KnowledgeNormalizationPolicyConfig = Field(
        default_factory=KnowledgeNormalizationPolicyConfig
    )
    redaction: KnowledgeRedactionPolicyConfig = Field(
        default_factory=KnowledgeRedactionPolicyConfig
    )
    chunking: KnowledgeChunkingPolicyConfig = Field(
        default_factory=KnowledgeChunkingPolicyConfig
    )
    embedding: EmbeddingPolicyConfig = Field(default_factory=EmbeddingPolicyConfig)
    index: VectorIndexSearchPolicyConfig = Field(
        default_factory=VectorIndexSearchPolicyConfig
    )
    retrieval: RetrievalPolicyConfig = Field(default_factory=RetrievalPolicyConfig)
    freshness: SourceFreshnessPolicyConfig = Field(
        default_factory=SourceFreshnessPolicyConfig
    )
    truncation: TruncationPolicyConfig = Field(default_factory=TruncationPolicyConfig)

    @model_validator(mode="after")
    def _check_cross_section_compatibility(self) -> KnowledgePolicyConfig:
        # 1. Tokenizer and embedding model/revision alignment
        if self.chunking.tokenizer_model != self.embedding.model_id:
            raise ValueError(
                "chunking.tokenizer_model must match embedding.model_id"
            )
        if self.chunking.tokenizer_revision != self.embedding.revision:
            raise ValueError(
                "chunking.tokenizer_revision must match embedding.revision"
            )

        # 2. Excerpt cap cannot exceed chunk char cap
        if self.ingestion.max_excerpt_chars > self.chunking.max_chunk_chars:
            raise ValueError(
                "ingestion.max_excerpt_chars must be <= chunking.max_chunk_chars"
            )

        # 3. Embedding normalization vs distance metric compatibility
        if (
            self.index.metric in (DistanceMetric.COSINE, DistanceMetric.IP)
            and not self.embedding.l2_normalize
        ):
            raise ValueError(
                f"Distance metric {self.index.metric.value} requires embedding.l2_normalize=True"
            )

        # 4. Score mapping vs distance metric compatibility
        expected_mapping = {
            DistanceMetric.COSINE: ScoreMappingMode.COSINE_AFFINE_UNIT_HALF_EVEN_4DP,
            DistanceMetric.IP: ScoreMappingMode.IP_UNIT_CLAMPED_HALF_EVEN_4DP,
            DistanceMetric.L2: ScoreMappingMode.L2_INVERSE_UNIT_HALF_EVEN_4DP,
        }[self.index.metric]
        if self.retrieval.score_mapping != expected_mapping:
            raise ValueError(
                f"retrieval.score_mapping {self.retrieval.score_mapping.value} is "
                f"incompatible with index.metric {self.index.metric.value}"
            )

        # 5. Dense-only mode forbids non-zero lexical or recency weights
        if self.embedding.dense_only and (
            self.retrieval.weights.lexical != Decimal("0.0000")
            or self.retrieval.weights.recency != Decimal("0.0000")
        ):
            raise ValueError(
                "embedding.dense_only=True requires lexical=0.0000 and recency=0.0000"
            )

        # 6. Search candidate budget must cover top_k_max * candidate_multiplier
        required_candidates = (
            self.retrieval.top_k_max * self.retrieval.candidate_multiplier
        )
        if self.index.max_candidates < required_candidates:
            raise ValueError(
                f"index.max_candidates ({self.index.max_candidates}) must be >= "
                f"retrieval.top_k_max * retrieval.candidate_multiplier ({required_candidates})"
            )

        # 7. Max candidates cannot exceed corpus chunk capacity
        if self.index.max_candidates > self.ingestion.max_chunks_per_generation:
            raise ValueError(
                "index.max_candidates cannot exceed ingestion.max_chunks_per_generation"
            )

        return self


def default_knowledge_policy_config() -> KnowledgePolicyConfig:
    """Return the approved Task 6.3-D1-R3 baseline knowledge and retrieval configuration."""
    return KnowledgePolicyConfig()


# ============================================================================
# CANONICAL CODECS & DETERMINISTIC FINGERPRINTS
# ============================================================================


def _canonical_component_bytes(component: Contract, limit: int = MAX_KNOWLEDGE_POLICY_BYTES) -> bytes:
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        fresh = _fresh(component, type(component))
        return _canonical_bytes(fresh.model_dump(mode="json"), limit)


def serialize_knowledge_policy(policy: KnowledgePolicyConfig) -> bytes:
    """Revalidate Python types & forged copies under an owned decimal context before encoding."""
    try:
        if type(policy) is not KnowledgePolicyConfig:
            raise ValueError("KnowledgePolicyConfig instance required")
        return _canonical_component_bytes(policy, MAX_KNOWLEDGE_POLICY_BYTES)
    except BlastRadiusLimitError as exc:
        raise KnowledgeLimitError("Knowledge policy exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, KnowledgeLimitError):
            raise
        raise KnowledgeSerializationError("Invalid knowledge policy configuration") from exc


def deserialize_knowledge_policy(raw: bytes) -> KnowledgePolicyConfig:
    """Decode and strictly revalidate canonical UTF-8 JSON knowledge policy bytes."""
    try:
        if type(raw) is not bytes:  # noqa: E721
            raise ValueError("Knowledge policy wire payload must be strict bytes")
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            payload = _decode_object(raw, MAX_KNOWLEDGE_POLICY_BYTES)
            model = KnowledgePolicyConfig.model_validate_json(
                _canonical_bytes(payload, MAX_KNOWLEDGE_POLICY_BYTES)
            )
            serialize_knowledge_policy(model)
            return model
    except BlastRadiusLimitError as exc:
        raise KnowledgeLimitError("Knowledge policy exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, KnowledgeLimitError):
            raise
        raise KnowledgeSerializationError("Invalid knowledge policy wire payload") from exc


def project_knowledge_policy(policy: KnowledgePolicyConfig) -> dict[str, Any]:
    """Produce a detached canonical JSON projection dict after strict revalidation."""
    raw = serialize_knowledge_policy(policy)
    projected: dict[str, Any] = json.loads(raw.decode("utf-8"))
    return projected


def compute_redaction_policy_fingerprint(
    policy: KnowledgePolicyConfig,
) -> str:
    """Compute canonical 64-hex SHA-256 fingerprint for the redaction policy."""
    if type(policy) is not KnowledgePolicyConfig:
        raise KnowledgeConfigError("KnowledgePolicyConfig instance required")
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        section = _fresh(policy, KnowledgePolicyConfig).redaction
        raw = _canonical_bytes(section.model_dump(mode="json"), MAX_KNOWLEDGE_POLICY_BYTES)
    return hashlib.sha256(raw).hexdigest()


def compute_chunk_policy_fingerprint(
    policy: KnowledgePolicyConfig,
) -> str:
    """Compute canonical 64-hex SHA-256 fingerprint for chunking + normalization rules."""
    if type(policy) is not KnowledgePolicyConfig:
        raise KnowledgeConfigError("KnowledgePolicyConfig instance required")
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        fresh = _fresh(policy, KnowledgePolicyConfig)
        payload = {
            "chunking": fresh.chunking.model_dump(mode="json"),
            "normalization": fresh.normalization.model_dump(mode="json"),
        }
        raw = _canonical_bytes(payload, MAX_KNOWLEDGE_POLICY_BYTES)
    return hashlib.sha256(raw).hexdigest()


def compute_index_config_fingerprint(
    policy: KnowledgePolicyConfig,
) -> str:
    """Compute canonical 64-hex SHA-256 fingerprint for vector index + embedding compatibility."""
    if type(policy) is not KnowledgePolicyConfig:
        raise KnowledgeConfigError("KnowledgePolicyConfig instance required")
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        fresh = _fresh(policy, KnowledgePolicyConfig)
        payload = {
            "embedding": fresh.embedding.model_dump(mode="json"),
            "index": fresh.index.model_dump(mode="json"),
        }
        raw = _canonical_bytes(payload, MAX_KNOWLEDGE_POLICY_BYTES)
    return hashlib.sha256(raw).hexdigest()


def compute_retrieval_policy_fingerprint(
    policy: KnowledgePolicyConfig,
) -> str:
    """Compute canonical 64-hex SHA-256 fingerprint for retrieval, freshness, and truncation rules."""
    if type(policy) is not KnowledgePolicyConfig:
        raise KnowledgeConfigError("KnowledgePolicyConfig instance required")
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        fresh = _fresh(policy, KnowledgePolicyConfig)
        payload = {
            "freshness": fresh.freshness.model_dump(mode="json"),
            "retrieval": fresh.retrieval.model_dump(mode="json"),
            "truncation": fresh.truncation.model_dump(mode="json"),
        }
        raw = _canonical_bytes(payload, MAX_KNOWLEDGE_POLICY_BYTES)
    return hashlib.sha256(raw).hexdigest()


def compute_knowledge_policy_fingerprint(policy: KnowledgePolicyConfig) -> str:
    """Return lowercase 64-hex SHA-256 fingerprint over canonical KnowledgePolicyConfig bytes."""
    return hashlib.sha256(serialize_knowledge_policy(policy)).hexdigest()


def validate_knowledge_policy_before_execution(
    policy: KnowledgePolicyConfig | bytes,
    *,
    expected_fingerprint: str | None = None,
) -> KnowledgePolicyConfig:
    """Fail-closed pre-execution validator rejecting forged instances, invalid bounds, or pin drift."""
    if type(policy) is bytes:  # noqa: E721
        validated = deserialize_knowledge_policy(policy)
    elif type(policy) is KnowledgePolicyConfig:
        serialize_knowledge_policy(policy)
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            validated = _fresh(policy, KnowledgePolicyConfig)
    else:
        raise KnowledgeConfigError(
            "KnowledgePolicyConfig instance or canonical bytes required"
        )

    if expected_fingerprint is not None:
        if type(expected_fingerprint) is not str:  # noqa: E721
            raise KnowledgeConfigError("expected_fingerprint must be a 64-hex string")
        try:
            pinned = TypeAdapter(Fingerprint).validate_python(expected_fingerprint)
        except Exception as exc:
            raise KnowledgeConfigError("Malformed expected knowledge policy fingerprint") from exc
        actual = compute_knowledge_policy_fingerprint(validated)
        if actual != pinned:
            raise KnowledgeConfigError(
                "Knowledge policy fingerprint mismatch before execution"
            )
    return validated


# ============================================================================
# TASK 6.2 CORPUS & RETRIEVAL CONTRACT COMPATIBILITY VERIFIER
# ============================================================================


def verify_knowledge_policy_contract_compatibility(
    policy: KnowledgePolicyConfig,
    *,
    corpus_generation: CorpusGenerationContract | None = None,
    retrieval_request: RetrievalRequestContract | None = None,
    retrieval_result: RetrievalResultContract | None = None,
) -> None:
    """Verify frozen Task 6.2 corpus and retrieval contracts comply with KnowledgePolicyConfig."""
    cfg = validate_knowledge_policy_before_execution(policy)
    expected_idx_fp = compute_index_config_fingerprint(cfg)
    allowed_sources = set(cfg.ingestion.allowed_source_types)
    allowed_truncations = set(cfg.truncation.allowed_truncation_reasons)

    if corpus_generation is not None:
        gen = _fresh(corpus_generation, CorpusGenerationContract)
        if cfg.freshness.require_active_generation and gen.state != CorpusGenerationState.ACTIVE:
            raise KnowledgeBindingError(
                f"Corpus generation state {gen.state.value} is not ACTIVE under freshness policy"
            )
        if gen.embedding_model_id != cfg.embedding.model_id:
            raise KnowledgeBindingError(
                f"Corpus embedding_model_id {gen.embedding_model_id!r} mismatches policy {cfg.embedding.model_id!r}"
            )
        if gen.embedding_dimension != cfg.embedding.dimension:
            raise KnowledgeBindingError(
                f"Corpus embedding_dimension {gen.embedding_dimension} mismatches policy {cfg.embedding.dimension}"
            )
        if gen.index_config_fingerprint != expected_idx_fp:
            raise KnowledgeBindingError(
                "Corpus index_config_fingerprint mismatches policy index_config_fingerprint"
            )
        if len(gen.eligible_document_revision_ids) > cfg.ingestion.max_documents_per_generation:
            raise KnowledgeBindingError(
                "Corpus eligible_document_revision_ids exceeds policy max_documents_per_generation"
            )
        if gen.eligible_chunk_count > cfg.ingestion.max_chunks_per_generation:
            raise KnowledgeBindingError(
                "Corpus eligible_chunk_count exceeds policy max_chunks_per_generation"
            )

    if retrieval_request is not None:
        req = _fresh(retrieval_request, RetrievalRequestContract)
        if len(req.query_text) > cfg.ingestion.max_query_chars:
            raise KnowledgeBindingError(
                "Retrieval request query_text exceeds policy max_query_chars"
            )
        if req.top_k > cfg.retrieval.top_k_max:
            raise KnowledgeBindingError(
                f"Retrieval request top_k {req.top_k} exceeds policy top_k_max {cfg.retrieval.top_k_max}"
            )
        if req.min_relevance_score < cfg.retrieval.min_relevance_score:
            raise KnowledgeBindingError(
                "Retrieval request min_relevance_score falls below policy min_relevance_score"
            )
        if req.max_response_bytes > cfg.retrieval.max_response_bytes:
            raise KnowledgeBindingError(
                "Retrieval request max_response_bytes exceeds policy max_response_bytes"
            )
        if not set(req.scope.allowed_source_types).issubset(allowed_sources):
            raise KnowledgeBindingError(
                "Retrieval request allowed_source_types contains source types forbidden by policy"
            )
        if (
            req.expected_embedding_model_id is not None
            and req.expected_embedding_model_id != cfg.embedding.model_id
        ):
            raise KnowledgeBindingError(
                "Retrieval request expected_embedding_model_id mismatches policy"
            )
        if (
            req.expected_embedding_dimension is not None
            and req.expected_embedding_dimension != cfg.embedding.dimension
        ):
            raise KnowledgeBindingError(
                "Retrieval request expected_embedding_dimension mismatches policy"
            )
        if (
            req.expected_index_config_fingerprint is not None
            and req.expected_index_config_fingerprint != expected_idx_fp
        ):
            raise KnowledgeBindingError(
                "Retrieval request expected_index_config_fingerprint mismatches policy"
            )

    if retrieval_result is not None:
        res = _fresh(retrieval_result, RetrievalResultContract)
        if res.embedding_model_id != cfg.embedding.model_id:
            raise KnowledgeBindingError(
                "Retrieval result embedding_model_id mismatches policy"
            )
        if res.embedding_dimension != cfg.embedding.dimension:
            raise KnowledgeBindingError(
                "Retrieval result embedding_dimension mismatches policy"
            )
        if res.index_config_fingerprint != expected_idx_fp:
            raise KnowledgeBindingError(
                "Retrieval result index_config_fingerprint mismatches policy"
            )
        if res.attempt_count > cfg.retrieval.max_attempts_per_logical_search:
            raise KnowledgeBindingError(
                "Retrieval result attempt_count exceeds policy max_attempts_per_logical_search"
            )
        if len(res.hits) > cfg.retrieval.top_k_max:
            raise KnowledgeBindingError(
                "Retrieval result hit count exceeds policy top_k_max"
            )
        if res.truncated and res.truncation_reason not in allowed_truncations:
            raise KnowledgeBindingError(
                "Retrieval result truncation_reason is not allowed by policy"
            )
        serialized_result_bytes = len(serialize_knowledge_contract(res))
        if serialized_result_bytes > cfg.retrieval.max_response_bytes:
            raise KnowledgeBindingError(
                f"Serialized retrieval result ({serialized_result_bytes} bytes) exceeds "
                f"policy max_response_bytes ({cfg.retrieval.max_response_bytes})"
            )
        if res.disposition == RetrievalDisposition.HIT:
            prev_key: tuple[Decimal, str, str] | None = None
            for hit in res.hits:
                if hit.distance_metric != cfg.index.metric:
                    raise KnowledgeBindingError(
                        f"Hit distance_metric {hit.distance_metric.value} mismatches policy {cfg.index.metric.value}"
                    )
                try:
                    expected_score = map_raw_distance_to_unit_score(
                        cfg.index.metric,
                        hit.raw_distance,
                        l2_normalized=cfg.embedding.l2_normalize,
                    )
                except KnowledgeConfigError as exc:
                    raise KnowledgeBindingError(
                        f"Hit raw_distance outside valid {cfg.index.metric.value} range: {exc}"
                    ) from exc
                if hit.similarity_score != expected_score:
                    raise KnowledgeBindingError(
                        f"Hit similarity_score {hit.similarity_score} does not match "
                        f"canonical {cfg.retrieval.score_mapping.value} mapping {expected_score}"
                    )
                if hit.similarity_score < cfg.retrieval.min_relevance_score:
                    raise KnowledgeBindingError(
                        "Hit similarity_score falls below policy min_relevance_score"
                    )
                if hit.citation.source_type not in allowed_sources:
                    raise KnowledgeBindingError(
                        "Hit source_type is not permitted by policy"
                    )
                if len(hit.citation.excerpt) > cfg.ingestion.max_excerpt_chars:
                    raise KnowledgeBindingError(
                        "Hit citation excerpt exceeds policy max_excerpt_chars"
                    )
                cur_key = retrieval_hit_sort_key(hit)
                if prev_key is not None and cur_key <= prev_key:
                    raise KnowledgeBindingError(
                        "Retrieval result hits violate deterministic tie-ordering policy"
                    )
                prev_key = cur_key


# ============================================================================
# PURE DETERMINISTIC RULE HELPERS (D63-01..D63-05, ZERO I/O)
# ============================================================================


def has_private_key_boundary_marker(text: str) -> bool:
    """Comparison-only NFKC/casefold detector for BEGIN/END private-key markers (D63-02/R3)."""
    if type(text) is not str:  # noqa: E721
        raise KnowledgeConfigError("Input text must be a strict str")
    comparable = unicodedata.normalize("NFKC", text).casefold()
    return _PRIVATE_KEY_BOUNDARY_RE.search(comparable) is not None


def normalize_and_screen_source_text(
    raw: bytes | str,
    policy: KnowledgePolicyConfig | None = None,
) -> tuple[RedactionDisposition, str, str | None]:
    """Apply frozen D1-R3 UTF-8/NFC normalization and 2-stage whole-unit quarantine screening.

    Returns `(disposition, reason, canonical_text_or_none)`:
    - Never persists NFKC comparison text or quarantined payloads.
    - Enforces strict UTF-8 no-BOM decode, byte cap, control/format/separator rejection,
      whole-unit split private-key boundary detection BEFORE line scan, opaque base64/hex
      and inherited RED-01..08 checks per line, LF/space flattening, and a second
      full-unit private-key boundary + canonical safety check BEFORE payload release.
    """
    cfg = (
        default_knowledge_policy_config()
        if policy is None
        else validate_knowledge_policy_before_execution(policy)
    )

    if type(raw) is bytes:  # noqa: E721
        if len(raw) == 0:
            return (RedactionDisposition.QUARANTINE_COMPLETE_UNIT, "EMPTY_SOURCE", None)
        if len(raw) > cfg.ingestion.max_document_bytes:
            return (
                RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
                "DOCUMENT_BYTES_LIMIT_EXCEEDED",
                None,
            )
        if raw.startswith(b"\xef\xbb\xbf"):
            return (
                RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
                "UTF8_BOM_FORBIDDEN",
                None,
            )
        try:
            decoded = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return (
                RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
                "INVALID_UTF8_ENCODING",
                None,
            )
    elif type(raw) is str:  # noqa: E721
        encoded = raw.encode("utf-8")
        if len(encoded) == 0:
            return (RedactionDisposition.QUARANTINE_COMPLETE_UNIT, "EMPTY_SOURCE", None)
        if len(encoded) > cfg.ingestion.max_document_bytes:
            return (
                RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
                "DOCUMENT_BYTES_LIMIT_EXCEEDED",
                None,
            )
        if raw.startswith("\ufeff"):
            return (
                RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
                "UTF8_BOM_FORBIDDEN",
                None,
            )
        decoded = raw
    else:
        raise KnowledgeConfigError("Source payload must be strict bytes or str")

    norm = unicodedata.normalize("NFC", decoded.replace("\r\n", "\n"))
    if any(
        (ord(ch) < 32 and ch != "\n")
        or 127 <= ord(ch) <= 159
        or unicodedata.category(ch) in {"Cf", "Zl", "Zp"}
        for ch in norm
    ):
        return (RedactionDisposition.QUARANTINE_COMPLETE_UNIT, "FORBIDDEN_CONTROL", None)

    # Stage 1: whole-unit private-key boundary scan BEFORE line processing or flattening
    if has_private_key_boundary_marker(norm):
        return (
            RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
            PrivateKeyBoundaryDiagnostic.PRIVATE_KEY_BOUNDARY.value,
            None,
        )

    b64_min = cfg.redaction.opaque_base64_min_length
    hex_min = cfg.redaction.opaque_hex_min_length
    opaque_re = (
        _OPAQUE_LINE_RE
        if (b64_min == 16 and hex_min == 32)
        else re.compile(
            rf"[A-Za-z0-9+/_-]{{{b64_min},}}={{0,2}}|[A-Fa-f0-9]{{{hex_min},}}"
        )
    )
    for line in norm.split("\n"):
        trimmed = line.strip()
        if not trimmed:
            continue
        if opaque_re.fullmatch(trimmed) is not None:
            return (
                RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
                "UNAPPROVED_OPAQUE_LINE",
                None,
            )
        if contains_unsafe_rca_text(trimmed) is not None:
            return (
                RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
                "INHERITED_REDACTION",
                None,
            )

    canonical = re.sub(r"[\n ]+", " ", norm).strip(" ")
    # Stage 2: same explicit private-key marker detector on final prospective canonical text
    if has_private_key_boundary_marker(canonical):
        return (
            RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
            PrivateKeyBoundaryDiagnostic.PRIVATE_KEY_BOUNDARY.value,
            None,
        )
    if not canonical or contains_unsafe_rca_text(canonical) is not None:
        return (
            RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
            "UNSAFE_CANONICAL_TEXT",
            None,
        )
    return (RedactionDisposition.ACCEPT_CANONICAL_TEXT, "NONE", canonical)


def map_cosine_to_unit_score(raw_cosine: Decimal) -> Decimal:
    """Map raw COSINE similarity in [-1, 1] via (cosine + 1) / 2, ROUND_HALF_EVEN 4dp (D63-05)."""
    if type(raw_cosine) is not Decimal:
        raise KnowledgeConfigError("raw_cosine must be a strict Decimal")
    if not raw_cosine.is_finite():
        raise KnowledgeConfigError("Non-finite cosine score is forbidden")
    if raw_cosine.is_zero() and raw_cosine.is_signed():
        raise KnowledgeConfigError("Negative zero cosine score is not canonical")
    if raw_cosine < Decimal("-1") or raw_cosine > Decimal("1"):
        raise KnowledgeConfigError(
            f"raw_cosine {raw_cosine} lies outside valid COSINE range [-1, 1]"
        )
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        mapped = ((raw_cosine + Decimal("1")) / Decimal("2")).quantize(
            Decimal("0.0001")
        )
        if mapped == Decimal("0.0000") and mapped.is_signed():
            mapped = Decimal("0.0000")
        return mapped


def map_raw_distance_to_unit_score(
    metric: DistanceMetric,
    raw_distance: Decimal,
    *,
    l2_normalized: bool = True,
) -> Decimal:
    """Map raw metric distance to canonical [0, 1] unit score (ROUND_HALF_EVEN 4dp)."""
    if type(raw_distance) is not Decimal:
        raise KnowledgeConfigError("raw_distance must be a strict Decimal")
    if not raw_distance.is_finite():
        raise KnowledgeConfigError("Non-finite raw_distance is forbidden")
    if raw_distance.is_zero() and raw_distance.is_signed():
        raise KnowledgeConfigError("Negative zero raw_distance is not canonical")

    if metric == DistanceMetric.COSINE:
        return map_cosine_to_unit_score(raw_distance)

    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        if metric == DistanceMetric.IP:
            if l2_normalized and (raw_distance < Decimal("-1") or raw_distance > Decimal("1")):
                raise KnowledgeConfigError(
                    f"raw_distance {raw_distance} lies outside unit-normalized IP range [-1, 1]"
                )
            clamped = min(max(raw_distance, Decimal("0")), Decimal("1"))
            mapped = clamped.quantize(Decimal("0.0001"))
        elif metric == DistanceMetric.L2:
            if raw_distance < Decimal("0"):
                raise KnowledgeConfigError(
                    f"Negative L2 raw_distance {raw_distance} is invalid"
                )
            mapped = (Decimal("1") / (Decimal("1") + raw_distance)).quantize(
                Decimal("0.0001")
            )
        else:
            raise KnowledgeConfigError(f"Unsupported distance metric: {metric!r}")
        if mapped == Decimal("0.0000") and mapped.is_signed():
            mapped = Decimal("0.0000")
        return mapped


def verify_l2_unit_norm(
    vector: Sequence[float],
    policy: EmbeddingPolicyConfig | KnowledgePolicyConfig | None = None,
) -> float:
    """Verify embedding vector dimension, finiteness, and float32 L2 unit norm (D63-04)."""
    if policy is None:
        emb = default_knowledge_policy_config().embedding
    elif type(policy) is KnowledgePolicyConfig:
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            emb = _fresh(policy, KnowledgePolicyConfig).embedding
    elif type(policy) is EmbeddingPolicyConfig:
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            emb = _fresh(policy, EmbeddingPolicyConfig)
    else:
        raise KnowledgeConfigError(
            "EmbeddingPolicyConfig or KnowledgePolicyConfig required"
        )

    if isinstance(vector, (str, bytes)) or not isinstance(vector, Sequence):
        raise KnowledgeConfigError("Embedding vector must be a numeric sequence")
    if len(vector) != emb.dimension:
        raise KnowledgeConfigError(
            f"Vector dimension {len(vector)} does not match policy dimension {emb.dimension}"
        )
    sq_sum = 0.0
    for val in vector:
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise KnowledgeConfigError("Vector elements must be finite numeric values (not bool)")
        fval = float(val)
        if not math.isfinite(fval):
            raise KnowledgeConfigError("Non-finite vector component is forbidden")
        try:
            f32 = struct.unpack("<f", struct.pack("<f", fval))[0]
        except OverflowError as exc:
            raise KnowledgeConfigError("Vector component overflows float32") from exc
        if not math.isfinite(f32):
            raise KnowledgeConfigError("Non-finite vector component after float32 conversion")
        sq_sum += f32 * f32
    norm = math.sqrt(sq_sum)
    if norm == 0.0 or not math.isfinite(norm):
        raise KnowledgeConfigError("Zero or non-finite embedding vector after float32 conversion")
    if emb.l2_normalize and abs(norm - 1.0) > float(emb.l2_norm_tolerance):
        raise KnowledgeConfigError(
            f"Embedding float32 L2 norm {norm:.6f} exceeds tolerance {emb.l2_norm_tolerance}"
        )
    return norm


def retrieval_hit_sort_key(hit: RetrievalHitContract) -> tuple[Decimal, str, str]:
    """Deterministic tie-breaking key: (-similarity_score, chunk_id, document_revision_id)."""
    fresh = _fresh(hit, RetrievalHitContract)
    chunk_id: UUID = fresh.citation.chunk_id
    doc_rev_id: UUID = fresh.citation.document_revision_id
    return (-fresh.similarity_score, str(chunk_id), str(doc_rev_id))
