"""Bounded local/manual knowledge source admission adapter (Task 6.5-C1).

Implements approved Task 6.5-D1 decision D65-04 and Task 6.5-C1 exit gates:
1. Local/manual source admission strictly inside an operator-approved local root:
   - Enforces closed relative path grammar (plain `.txt` / `.md`, strict ASCII
     segments `1..64` chars, `<= 8` segments, `<= 240` bytes, zero traversal,
     zero absolute/drive/UNC/colon/backslash/dot/DOS-reserved names, zero
     case-fold collisions).
   - Enforces OS no-follow / reparse-point / hardlink / regular-file /
     same-volume handle checks (Windows `CreateFileW` with `FILE_SHARE_READ`
     and `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` +
     `GetFinalPathNameByHandleW`; POSIX component-wise `O_NOFOLLOW` + `fstat`),
     streaming fixed 8 KiB blocks with 1-byte overflow probe and EOF file-ID
     verification (zero check-then-reopen TOCTOU).
2. Preserves Task 6.3's archive-expansion prohibition (rejects compressed
   extensions AND archive magic headers BEFORE any decode/decompression;
   imports zero decompression libraries).
3. Blocks arbitrary URLs, external Git/Confluence connectors, and raw telemetry
   before any filesystem or downstream I/O.
4. Enforces strict UTF-8 no-BOM decoding, NUL/binary/bare-CR/control rejection,
   line/scalar/byte/manifest depth & size caps, whole-unit NFC normalization and
   2-stage redaction screening (`normalize_and_screen_source_text`), 4-surface
   truth isolation (`assert_clean_runtime_document` & temporal causality),
   trusted-caller tenant binding, review record verification, runbook validity
   and review-age freshness checks, canonical 16-key source eligibility receipt
   binding, and whole-manifest fail-closed preflight (any rejected unit fails
   the complete intent without partial publication or raw-text diagnostic echo).

Zero network, database, Milvus, embedding, LLM, broker, decompression, or
import-time side effects.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
import copy
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import errno
import hashlib
import hmac
import importlib
import json
import math
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time
from typing import Any, Literal, Protocol
import unicodedata
from uuid import UUID, uuid4

from app.knowledge.config import (
    PINNED_BGE_M3_DIMENSION,
    PINNED_BGE_M3_MODEL_ID,
    PINNED_BGE_M3_REVISION,
    PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
    KnowledgeConfigError,
    KnowledgePolicyConfig,
    RedactionDisposition,
    compute_chunk_policy_fingerprint,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    compute_redaction_policy_fingerprint,
    default_knowledge_policy_config,
    normalize_and_screen_source_text,
    validate_knowledge_policy_before_execution,
    verify_l2_unit_norm,
)
from app.knowledge.contracts import (
    CorpusGenerationContract,
    CorpusGenerationState,
    EvidenceAuthorityTier,
    KnowledgeBindingError,
    KnowledgeChunkContract,
    KnowledgeCitationContract,
    KnowledgeDocumentRevisionContract,
    KnowledgeSourceContract,
    KnowledgeSourceType,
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
from app.knowledge.repository import (
    MAX_DOCUMENT_BYTES,
    MAX_ELIGIBILITY_RECEIPT_BYTES,
    MAX_RUNBOOK_REVIEW_AGE_DAYS,
    SOURCE_ELIGIBILITY_RECEIPT_SCHEMA,
    KnowledgeProvenanceError,
    validate_source_eligibility_receipt,
)
from app.knowledge.truth_isolation import (
    MAX_SCALAR_TEXT_BYTES,
    RuntimeSurface,
    TruthIsolationViolation,
    assert_clean_runtime_document,
    assert_temporal_causality_no_future_resolution,
    scan_for_truth_canaries_and_fault_instructions,
)

__all__ = [
    "ADMISSION_MANIFEST_SCHEMA_VERSION",
    "ALLOWED_SOURCE_EXTENSIONS",
    "MAX_MANIFEST_BYTES",
    "MAX_MANIFEST_JSON_DEPTH",
    "MAX_DOCUMENTS_PER_MANIFEST",
    "MAX_RAW_CORPUS_BYTES",
    "MAX_RAW_LINES",
    "MAX_RAW_LINE_CODEPOINTS",
    "MAX_DECODED_CODEPOINTS",
    "MAX_NORMALIZATION_BUFFER_BYTES",
    "MAX_RELATIVE_PATH_BYTES",
    "MAX_RELATIVE_PATH_SEGMENTS",
    "MAX_SEGMENT_CHARS",
    "READ_BLOCK_BYTES",
    "LIVE_RUNBOOK_VALIDITY_BUFFER_SECONDS",
    "SourceAdmissionRejectionCode",
    "SourceAdmissionError",
    "SourceRejectionRecord",
    "TrustedAdmissionAuthority",
    "SourceReviewRecordInput",
    "SourceManifestEntryInput",
    "ParsedAdmissionManifest",
    "BoundedFileReadResult",
    "LocalFileReaderPort",
    "AdmittedSourceUnit",
    "BatchAdmissionResult",
    "validate_relative_source_path",
    "detect_compressed_archive_magic",
    "parse_and_validate_admission_manifest",
    "read_bounded_local_file",
    "LocalSourceAdmissionAdapter",
    "MAX_CHUNKS_PER_DOCUMENT",
    "MAX_CHUNKS_PER_GENERATION",
    "MAX_CHUNK_UTF8_BYTES",
    "DEFAULT_SPECIAL_TOKEN_ENVELOPE",
    "CHUNKING_PROVENANCE_LEDGER_SCHEMA_VERSION",
    "REFERENCE_ORACLE_TOKENIZER_ID",
    "ChunkBoundaryRuleApplied",
    "TokenSpan",
    "TokenizationResult",
    "TokenizerPort",
    "DeterministicWhitespaceReferenceTokenizer",
    "OfflineBgeM3TokenizerAdapter",
    "ProvenanceChunkRecord",
    "ChunkedDocumentUnit",
    "SourceChunkProvenanceEntry",
    "SourceToChunkProvenanceLedger",
    "compute_vector_content_id",
    "build_verified_chunk_citation",
    "CanonicalChunkingAdapter",
    "MILVUS_SEAL_VERSION",
    "MILVUS_CONSISTENCY_LEVEL",
    "MILVUS_MAX_INSERT_ROWS_PER_RPC",
    "MILVUS_MAX_INSERT_BYTES_PER_RPC",
    "MILVUS_MAX_READBACK_PAGE_ROWS",
    "MILVUS_MAX_READBACK_PAGES",
    "MILVUS_MAX_READBACK_BYTES_PER_PASS",
    "MILVUS_REQUIRED_READBACK_PASSES",
    "MILVUS_MAX_READBACK_PASS_SECONDS",
    "MILVUS_MAX_SMOKE_CANDIDATES",
    "MILVUS_VERIFICATION_RECEIPT_SCHEMA",
    "MILVUS_INDEX_MANIFEST_SCHEMA_VERSION",
    "MILVUS_PHYSICAL_SCHEMA_COLUMNS",
    "MILVUS_PHYSICAL_SCHEMA_PREIMAGE",
    "MILVUS_PHYSICAL_SCHEMA_DIGEST",
    "EMPTY_ROW_ROOT_SHA256",
    "EMPTY_VERIFIED_CHUNK_IDS_SHA256",
    "MilvusStagingRejectionCode",
    "MilvusStagingRejectionRecord",
    "MilvusStagingError",
    "MilvusDeploymentBinding",
    "MilvusGenerationTargetTuple",
    "StagedVectorRowInput",
    "MilvusPhysicalRow",
    "MilvusCollectionDescriptor",
    "MilvusIndexDescriptor",
    "MilvusReadbackPage",
    "MilvusSmokeQueryHit",
    "WriterCapabilityToken",
    "ReaderCapabilityToken",
    "OwnershipLedgerEntry",
    "AuthenticatedOwnershipLedger",
    "MilvusIndexManifest",
    "MilvusStagingVerificationResult",
    "ActiveGenerationProjection",
    "MilvusVectorStorePort",
    "InMemoryIsolatedMilvusStore",
    "LazyPymilvusVectorStoreAdapter",
    "derive_milvus_target_locator",
    "compute_milvus_owner_sha256",
    "compute_milvus_row_leaf_sha256",
    "compute_milvus_row_root_sha256",
    "compute_milvus_verified_chunk_ids_sha256",
    "compute_milvus_verification_evidence_sha256",
    "build_milvus_verification_receipt",
    "staged_rows_from_embedding_capture",
    "IsolatedMilvusGenerationStager",
    "ColdStartMilvusTargetResolver",
    "S1_MAX_RECOVERY_BATCH",
    "S1_MAX_ATTEMPTS",
    "S1_LEASE_SECONDS",
    "S1_PUBLICATION_FRESHNESS_BUFFER_SECONDS",
    "S1_MAX_ORPHAN_MANIFESTS_PER_PASS",
    "S1_MAX_ORPHAN_LOCATOR_LOOKUPS_PER_PASS",
    "S1_MAX_ORPHAN_CLEANUP_SECONDS",
    "S1_MAX_DIAGNOSTIC_EVENTS_PER_JOB",
    "S1_MAX_DIAGNOSTIC_EVENT_BYTES",
    "S1FailureClassification",
    "LifecycleDiagnosticRecord",
    "LifecycleCoordinatorError",
    "DurableDiagnosticJournal",
    "SourceLifecycleMetadata",
    "GenerationStateSnapshot",
    "RecoveryOutcomeEntry",
    "LifecyclePersistencePort",
    "InMemoryLifecyclePersistenceStore",
    "PromotionExecutionOutcome",
    "TrustedLifecycleCoordinator",
    "OrphanCleanupCandidate",
    "OrphanCleanupDisposition",
    "OrphanCleanupEntryResult",
    "OrphanReconciliationReport",
    "BoundedOrphanReconciler",
]

ADMISSION_MANIFEST_SCHEMA_VERSION: Literal["phase6-kb65-admission-manifest/1.0"] = (
    "phase6-kb65-admission-manifest/1.0"
)
CHUNKING_PROVENANCE_LEDGER_SCHEMA_VERSION: Literal[
    "phase6-kb65-source-chunk-ledger/1.0"
] = "phase6-kb65-source-chunk-ledger/1.0"
REFERENCE_ORACLE_TOKENIZER_ID: Literal[
    "deterministic_whitespace_reference_tokenizer/1.0"
] = "deterministic_whitespace_reference_tokenizer/1.0"
ALLOWED_SOURCE_EXTENSIONS: frozenset[str] = frozenset({".txt", ".md"})

MAX_MANIFEST_BYTES: int = 1 * 1024 * 1024
MAX_MANIFEST_JSON_DEPTH: int = 8
MAX_DOCUMENTS_PER_MANIFEST: int = 256
MAX_RAW_CORPUS_BYTES: int = 16 * 1024 * 1024
MAX_CHUNKS_PER_DOCUMENT: int = 512
MAX_CHUNKS_PER_GENERATION: int = 4_096
MAX_CHUNK_UTF8_BYTES: int = 16_384
MAX_OFFLINE_TOKENIZER_JSON_BYTES: int = 64 * 1024 * 1024
DEFAULT_SPECIAL_TOKEN_ENVELOPE: tuple[int, int] = (0, 2)
MAX_RAW_LINES: int = 4_096
MAX_RAW_LINE_CODEPOINTS: int = 16_384
MAX_DECODED_CODEPOINTS: int = 262_144
MAX_NORMALIZATION_BUFFER_BYTES: int = 1 * 1024 * 1024
MAX_RELATIVE_PATH_BYTES: int = 240
MAX_RELATIVE_PATH_SEGMENTS: int = 8
MAX_SEGMENT_CHARS: int = 64
READ_BLOCK_BYTES: int = 8_192
LIVE_RUNBOOK_VALIDITY_BUFFER_SECONDS: int = 60

_SHA256_HEX_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")
_SAFE_SEGMENT_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DOS_RESERVED_STEM_RE: re.Pattern[str] = re.compile(
    r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$", re.IGNORECASE
)
_URI_SCHEME_RE: re.Pattern[str] = re.compile(
    r"^(?:[A-Za-z][A-Za-z0-9+.-]{1,31}):(?://|/)", re.IGNORECASE
)
_CONNECTOR_HINT_RE: re.Pattern[str] = re.compile(
    r"(?i)(?:^|/)(?:github\.com|gitlab\.com|bitbucket\.org|atlassian\.net|git\+https?|ssh://|s3://|gs://|confluence://)|(?:^|/)git@"
)

# Deterministic policy-driven PII detectors (KnowledgeRedactionPolicyConfig.additional_pii_families)
_PII_EMAIL_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?![A-Za-z0-9.-])"
)
_PII_IPV4_RE: re.Pattern[str] = re.compile(
    r"(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![0-9.])"
)
_PII_IPV6_CANDIDATE_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![A-Za-z0-9:])"
)
_PII_PHONE_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9+])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?![A-Za-z0-9])"
)
_PII_CARD_CANDIDATE_RE: re.Pattern[str] = re.compile(
    r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)"
)
_PII_EXPLICIT_FIELD_RE: re.Pattern[str] = re.compile(
    r"(?i)\b((?:full|person|customer|user|employee|contact|owner|reporter|caller)[_\s-]?name"
    r"|(?:home|street|mailing|billing|shipping|postal|residential)[_\s-]?address)\s*([:=])\s*(?!\s)"
    r"(?!REDACTED_CONTENT(?:\s|$|[.,;]))([^,;\n]+)"
)
_ARCHIVE_EXTENSIONS: tuple[str, ...] = (
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.zst",
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".tbz2",
    ".txz",
    ".7z",
    ".rar",
    ".bz2",
    ".xz",
    ".zst",
    ".lz4",
    ".cab",
    ".jar",
    ".war",
    ".whl",
)

_ARCHIVE_MAGIC_PREFIXES: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "ZIP_LOCAL_HEADER"),
    (b"PK\x05\x06", "ZIP_EOCD"),
    (b"PK\x07\x08", "ZIP_SPANNED"),
    (b"\x1f\x8b", "GZIP_MAGIC"),
    (b"BZh", "BZIP2_MAGIC"),
    (b"\xfd7zXZ\x00", "XZ_MAGIC"),
    (b"7z\xbc\xaf\x27\x1c", "SEVEN_ZIP_MAGIC"),
    (b"\x28\xb5\x2f\xfd", "ZSTD_MAGIC"),
    (b"Rar!\x1a\x07", "RAR_MAGIC"),
    (b"\x04\x22\x4d\x18", "LZ4_MAGIC"),
    (b"MSCF", "CAB_MAGIC"),
)

_FORBIDDEN_CONNECTOR_FIELDS: frozenset[str] = frozenset(
    {
        "url",
        "uri",
        "source_url",
        "remote_url",
        "remote_uri",
        "external_url",
        "git_url",
        "git_repo",
        "git_remote",
        "git_branch",
        "git_commit_url",
        "confluence_url",
        "confluence_space",
        "confluence_page_id",
        "connector",
        "connector_type",
        "crawler_url",
        "fetch_url",
        "webhook_url",
    }
)

_FORBIDDEN_TELEMETRY_FIELDS: frozenset[str] = frozenset(
    {
        "raw_telemetry",
        "telemetry",
        "telemetry_payload",
        "prometheus",
        "promql",
        "metric_samples",
        "metrics_batch",
        "opensearch",
        "log_events",
        "raw_logs",
        "otlp",
        "otlp_spans",
        "trace_id",
        "span_id",
        "kafka_event",
        "kafka_topic",
        "alert_stream",
    }
)

_FORBIDDEN_TELEMETRY_SOURCE_TYPES: frozenset[str] = frozenset(
    {
        "raw_telemetry",
        "telemetry",
        "prometheus",
        "prometheus_metric",
        "prometheus_metrics",
        "opensearch",
        "opensearch_log",
        "opensearch_logs",
        "otlp",
        "otlp_trace",
        "raw_logs",
        "metric_stream",
        "alert_event",
        "kafka_telemetry",
    }
)

_FORBIDDEN_CONNECTOR_SOURCE_TYPES: frozenset[str] = frozenset(
    {
        "remote_url",
        "web_url",
        "http_url",
        "git",
        "git_repo",
        "git_connector",
        "github",
        "gitlab",
        "confluence",
        "confluence_page",
        "confluence_connector",
        "external_connector",
        "crawler",
    }
)

_ALLOWED_MANIFEST_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "manifest_version",
        "tenant_id",
        "availability_cutoff_utc",
        "review_register_version",
        "review_register_sha256",
        "explicit_empty",
        "documents",
    }
)

_ALLOWED_MANIFEST_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "relative_file",
        "source_type",
        "canonical_source_key",
        "source_revision",
        "title",
        "section_path",
        "evidence_authority",
        "created_at_utc",
        "resolved_at_utc",
        "reviewed_at_utc",
        "available_at_utc",
        "valid_from_utc",
        "valid_until_utc",
        "review_record",
        "expected_raw_source_sha256",
        "expected_canonical_content_sha256",
        "external_source_uri",
        "is_deleted",
    }
)

_ALLOWED_REVIEW_RECORD_KEYS: frozenset[str] = frozenset(
    {
        "review_id",
        "reviewer_id",
        "reviewed_at_utc",
        "review_decision",
        "review_register_version",
        "review_register_sha256",
        "review_decision_sha256",
    }
)


class SourceAdmissionRejectionCode(StrEnum):
    """Closed deterministic rejection codes for bounded local source admission."""

    UNAPPROVED_SOURCE_TYPE = "UNAPPROVED_SOURCE_TYPE"
    REMOTE_OR_CONNECTOR_FORBIDDEN = "REMOTE_OR_CONNECTOR_FORBIDDEN"
    RAW_TELEMETRY_FORBIDDEN = "RAW_TELEMETRY_FORBIDDEN"
    ARCHIVE_EXPANSION_FORBIDDEN = "ARCHIVE_EXPANSION_FORBIDDEN"
    INVALID_ROOT_HANDLE = "INVALID_ROOT_HANDLE"
    PATH_TRAVERSAL_FORBIDDEN = "PATH_TRAVERSAL_FORBIDDEN"
    UNSAFE_RELATIVE_PATH = "UNSAFE_RELATIVE_PATH"
    SYMLINK_OR_REPARSE_FORBIDDEN = "SYMLINK_OR_REPARSE_FORBIDDEN"
    HARDLINK_OR_SPECIAL_FILE_FORBIDDEN = "HARDLINK_OR_SPECIAL_FILE_FORBIDDEN"
    CROSS_VOLUME_FORBIDDEN = "CROSS_VOLUME_FORBIDDEN"
    FILE_IDENTITY_CHANGED = "FILE_IDENTITY_CHANGED"
    CASE_FOLD_COLLISION = "CASE_FOLD_COLLISION"
    MANIFEST_INVALID = "MANIFEST_INVALID"
    MANIFEST_SIZE_EXCEEDED = "MANIFEST_SIZE_EXCEEDED"
    MANIFEST_DEPTH_EXCEEDED = "MANIFEST_DEPTH_EXCEEDED"
    DOCUMENT_COUNT_LIMIT_EXCEEDED = "DOCUMENT_COUNT_LIMIT_EXCEEDED"
    DOCUMENT_BYTES_LIMIT_EXCEEDED = "DOCUMENT_BYTES_LIMIT_EXCEEDED"
    CORPUS_BYTES_LIMIT_EXCEEDED = "CORPUS_BYTES_LIMIT_EXCEEDED"
    LINE_COUNT_LIMIT_EXCEEDED = "LINE_COUNT_LIMIT_EXCEEDED"
    LINE_LENGTH_LIMIT_EXCEEDED = "LINE_LENGTH_LIMIT_EXCEEDED"
    SCALAR_LIMIT_EXCEEDED = "SCALAR_LIMIT_EXCEEDED"
    EMPTY_SOURCE = "EMPTY_SOURCE"
    UTF8_BOM_FORBIDDEN = "UTF8_BOM_FORBIDDEN"
    INVALID_UTF8_ENCODING = "INVALID_UTF8_ENCODING"
    BINARY_OR_NUL_FORBIDDEN = "BINARY_OR_NUL_FORBIDDEN"
    BARE_CR_OR_CONTROL_FORBIDDEN = "BARE_CR_OR_CONTROL_FORBIDDEN"
    UNSAFE_OR_SECRET_CONTENT = "UNSAFE_OR_SECRET_CONTENT"
    TRUTH_ISOLATION_VIOLATION = "TRUTH_ISOLATION_VIOLATION"
    TENANT_MISMATCH = "TENANT_MISMATCH"
    PROVENANCE_INVALID = "PROVENANCE_INVALID"
    REVIEW_RECORD_INVALID = "REVIEW_RECORD_INVALID"
    TEMPORAL_CUTOFF_VIOLATION = "TEMPORAL_CUTOFF_VIOLATION"
    RUNBOOK_EXPIRED_OR_STALE = "RUNBOOK_EXPIRED_OR_STALE"
    SOURCE_REVOKED = "SOURCE_REVOKED"
    RAW_HASH_MISMATCH = "RAW_HASH_MISMATCH"
    CANONICAL_HASH_MISMATCH = "CANONICAL_HASH_MISMATCH"
    DUPLICATE_SOURCE_OR_PATH = "DUPLICATE_SOURCE_OR_PATH"
    UNSUPPORTED_FILESYSTEM = "UNSUPPORTED_FILESYSTEM"
    MISSING_FILE = "MISSING_FILE"
    TOKENIZER_INVALID = "TOKENIZER_INVALID"
    CHUNKING_PROGRESS_STALLED = "CHUNKING_PROGRESS_STALLED"
    CHUNK_COUNT_LIMIT_EXCEEDED = "CHUNK_COUNT_LIMIT_EXCEEDED"
    CHUNK_SIZE_LIMIT_EXCEEDED = "CHUNK_SIZE_LIMIT_EXCEEDED"
    CITATION_BINDING_INVALID = "CITATION_BINDING_INVALID"


@dataclass(frozen=True, slots=True)
class SourceRejectionRecord:
    """Secret-free, non-echoing deterministic diagnostic for a rejected unit or manifest."""

    rejection_code: SourceAdmissionRejectionCode
    detail_code: str
    entry_index: int | None = None
    source_key_sha256: str | None = None
    raw_source_sha256: str | None = None
    raw_text_echoed: Literal[False] = False


class SourceAdmissionError(ValueError):
    """Fail-closed error carrying a structured non-echoing SourceRejectionRecord."""

    def __init__(self, record: SourceRejectionRecord) -> None:
        self.record = record
        super().__init__(
            f"Source admission rejected [{record.rejection_code.value}] "
            f"(detail={record.detail_code}, entry_index={record.entry_index})"
        )


@dataclass(frozen=True, slots=True)
class TrustedAdmissionAuthority:
    """Operator-bound local admission authority capsule (never parsed from untrusted files)."""

    trusted_tenant_id: UUID
    approved_root: Path
    eligibility_cutoff_utc: datetime
    approved_manifest_sha256: str
    review_register_version: str
    review_register_sha256: str
    live_clock_utc: datetime | None = None
    enforce_live_runbook_freshness: bool = True


@dataclass(frozen=True, slots=True)
class SourceReviewRecordInput:
    """Validated operator review metadata for a single local source document."""

    review_id: str
    reviewer_id: str
    reviewed_at_utc: datetime
    review_decision: str
    review_register_version: str
    review_register_sha256: str
    review_decision_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class SourceManifestEntryInput:
    """Closed validated manifest entry for one local source file."""

    relative_file: str
    source_type: KnowledgeSourceType
    canonical_source_key: str
    source_revision: str
    title: str
    section_path: str | None
    created_at_utc: datetime
    reviewed_at_utc: datetime
    available_at_utc: datetime
    resolved_at_utc: datetime | None
    valid_from_utc: datetime | None
    valid_until_utc: datetime | None
    review_record: SourceReviewRecordInput
    expected_raw_source_sha256: str | None = None
    expected_canonical_content_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class ParsedAdmissionManifest:
    """Validated closed-schema admission manifest bound to its raw SHA-256."""

    manifest_sha256: str
    tenant_id: UUID
    availability_cutoff_utc: datetime
    review_register_version: str
    review_register_sha256: str
    explicit_empty: bool
    entries: tuple[SourceManifestEntryInput, ...]


@dataclass(frozen=True, slots=True)
class BoundedFileReadResult:
    """Immutable result of a bounded no-follow regular-file read."""

    relative_file: str
    raw_bytes: bytes
    raw_sha256: str
    byte_length: int
    volume_id: int
    file_id: int


class LocalFileReaderPort(Protocol):
    """Typed seam for bounded no-follow local file reading (default uses OS handle checks)."""

    def verify_root(self, approved_root: Path) -> None: ...

    def read_regular_file(
        self,
        approved_root: Path,
        relative_file: str,
        *,
        max_bytes: int,
    ) -> BoundedFileReadResult: ...


@dataclass(frozen=True, slots=True)
class AdmittedSourceUnit:
    """Sanitized, reviewed, contract-verified source unit ready for persistence/chunking.

    Contains ONLY canonical sanitized UTF-8 bytes (never raw unnormalized text).
    """

    relative_file: str
    source_contract: KnowledgeSourceContract
    document_revision_contract: KnowledgeDocumentRevisionContract
    canonical_text: str
    sanitized_content_bytes: bytes
    raw_source_sha256: str
    raw_source_byte_length: int
    canonical_content_sha256: str
    canonical_byte_length: int
    canonical_codepoint_length: int
    canonical_metadata_sha256: str
    section_path: str | None
    reviewed_at_utc: datetime
    available_at_utc: datetime
    resolved_at_utc: datetime | None
    valid_from_utc: datetime | None
    valid_until_utc: datetime | None
    review_id: str
    reviewer_id: str
    review_decision_sha256: str
    eligibility_evidence_sha256: str
    eligibility_receipt_bytes: bytes
    eligibility_receipt_sha256: str


@dataclass(frozen=True, slots=True)
class BatchAdmissionResult:
    """Whole-manifest preflight result; fail-closed guarantees zero partial admission on error."""

    tenant_id: UUID
    manifest_sha256: str
    availability_cutoff_utc: datetime
    knowledge_policy_fingerprint: str
    redaction_policy_fingerprint: str
    explicit_empty: bool
    total_raw_bytes: int
    total_canonical_bytes: int
    admitted_units: tuple[AdmittedSourceUnit, ...]


def _reject(
    code: SourceAdmissionRejectionCode,
    detail: str,
    *,
    entry_index: int | None = None,
    source_key: str | None = None,
    raw_sha256: str | None = None,
) -> SourceAdmissionError:
    key_sha = (
        hashlib.sha256(source_key.encode("utf-8", errors="replace")).hexdigest()
        if source_key
        else None
    )
    return SourceAdmissionError(
        SourceRejectionRecord(
            rejection_code=code,
            detail_code=detail,
            entry_index=entry_index,
            source_key_sha256=key_sha,
            raw_source_sha256=raw_sha256,
        )
    )


def _codec_k_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _kb65_hash(tag: str, body: Any) -> str:
    return hashlib.sha256(_codec_k_bytes([f"kb65/1/{tag}", body])).hexdigest()


def _fmt_utc_z(dt: datetime) -> str:
    utc = dt.astimezone(timezone.utc)
    if utc.microsecond:
        return utc.isoformat().replace("+00:00", "Z")
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_utc(
    raw: Any,
    field_name: str,
    *,
    entry_index: int | None = None,
    source_key: str | None = None,
) -> datetime:
    if type(raw) is not str or not raw:  # noqa: E721
        raise _reject(
            SourceAdmissionRejectionCode.PROVENANCE_INVALID,
            f"INVALID_TIMESTAMP_{field_name.upper()}",
            entry_index=entry_index,
            source_key=source_key,
        )
    val = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(val)
    except ValueError as exc:
        raise _reject(
            SourceAdmissionRejectionCode.PROVENANCE_INVALID,
            f"MALFORMED_TIMESTAMP_{field_name.upper()}",
            entry_index=entry_index,
            source_key=source_key,
        ) from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise _reject(
            SourceAdmissionRejectionCode.PROVENANCE_INVALID,
            f"NAIVE_TIMESTAMP_{field_name.upper()}",
            entry_index=entry_index,
            source_key=source_key,
        )
    return dt.astimezone(timezone.utc)


def _parse_optional_iso_utc(
    raw: Any,
    field_name: str,
    *,
    entry_index: int | None = None,
    source_key: str | None = None,
) -> datetime | None:
    if raw is None:
        return None
    return _parse_iso_utc(
        raw, field_name, entry_index=entry_index, source_key=source_key
    )


def _require_sha256_hex(
    value: Any,
    detail: str,
    *,
    code: SourceAdmissionRejectionCode = SourceAdmissionRejectionCode.MANIFEST_INVALID,
    entry_index: int | None = None,
    source_key: str | None = None,
) -> str:
    if type(value) is not str or _SHA256_HEX_RE.fullmatch(value) is None:  # noqa: E721
        raise _reject(code, detail, entry_index=entry_index, source_key=source_key)
    return value


def _require_aware_utc(
    dt: Any,
    detail: str,
    *,
    entry_index: int | None = None,
    source_key: str | None = None,
) -> datetime:
    if not isinstance(dt, datetime) or dt.tzinfo is None or dt.utcoffset() is None:
        raise _reject(
            SourceAdmissionRejectionCode.PROVENANCE_INVALID,
            detail,
            entry_index=entry_index,
            source_key=source_key,
        )
    return dt.astimezone(timezone.utc)


def _validate_safe_single_line_token(
    value: Any,
    detail: str,
    *,
    code: SourceAdmissionRejectionCode = SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
    max_len: int = 128,
    entry_index: int | None = None,
    source_key: str | None = None,
) -> str:
    if (
        type(value) is not str  # noqa: E721
        or not value
        or value != value.strip()
        or len(value) > max_len
    ):
        raise _reject(code, detail, entry_index=entry_index, source_key=source_key)
    for ch in value:
        o = ord(ch)
        if o < 32 or 127 <= o <= 159 or unicodedata.category(ch) in {"Cf", "Zl", "Zp"}:
            raise _reject(code, detail, entry_index=entry_index, source_key=source_key)
    return value


def _is_valid_ipv6_token(token: str) -> bool:
    if not token or token.count("::") > 1:
        return False
    if "::" in token:
        left_s, right_s = token.split("::", 1)
        left = [g for g in left_s.split(":") if g] if left_s else []
        right = [g for g in right_s.split(":") if g] if right_s else []
        groups = left + right
        if not groups or len(groups) > 7:
            return False
        if not any(ch.isdigit() for ch in token):
            return False
    else:
        groups = token.split(":")
        if len(groups) != 8:
            return False
    return all(
        1 <= len(g) <= 4 and all(c in "0123456789abcdefABCDEF" for c in g)
        for g in groups
    )


def _passes_luhn(candidate: str) -> bool:
    digits = "".join(ch for ch in candidate if ch.isdigit())
    if not (13 <= len(digits) <= 19) or len(set(digits)) <= 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _apply_deterministic_pii_redaction(
    text: str,
    *,
    families: tuple[str, ...],
    scalar: str,
) -> tuple[str, int]:
    """Deterministically replace configured simple PII families with `scalar`."""
    family_set = frozenset(families)
    out = text
    total_replacements = 0

    if "EXPLICIT_PERSON_OR_ADDRESS_FIELD" in family_set:

        def _repl_field(match: re.Match[str]) -> str:
            nonlocal total_replacements
            total_replacements += 1
            return f"{match.group(1)}{match.group(2)} {scalar}"

        out = _PII_EXPLICIT_FIELD_RE.sub(_repl_field, out)

    if "EMAIL" in family_set:
        out, n = _PII_EMAIL_RE.subn(scalar, out)
        total_replacements += n

    if "IP_ADDRESS" in family_set:
        out, n4 = _PII_IPV4_RE.subn(scalar, out)
        total_replacements += n4

        def _repl_ipv6(match: re.Match[str]) -> str:
            nonlocal total_replacements
            tok = match.group(0)
            if _is_valid_ipv6_token(tok):
                total_replacements += 1
                return scalar
            return tok

        out = _PII_IPV6_CANDIDATE_RE.sub(_repl_ipv6, out)

    if "CREDIT_CARD_LUHN" in family_set:

        def _repl_card(match: re.Match[str]) -> str:
            nonlocal total_replacements
            tok = match.group(0)
            if _passes_luhn(tok):
                total_replacements += 1
                return scalar
            return tok

        out = _PII_CARD_CANDIDATE_RE.sub(_repl_card, out)

    if "PHONE" in family_set:
        out, n_phone = _PII_PHONE_RE.subn(scalar, out)
        total_replacements += n_phone

    return out, total_replacements


def _check_json_depth(node: Any, *, max_depth: int, current: int = 1) -> None:
    if current > max_depth:
        raise _reject(
            SourceAdmissionRejectionCode.MANIFEST_DEPTH_EXCEEDED,
            "JSON_DEPTH_EXCEEDED",
        )
    if isinstance(node, dict):
        for v in node.values():
            if isinstance(v, (dict, list)):
                _check_json_depth(v, max_depth=max_depth, current=current + 1)
    elif isinstance(node, list):
        for item in node:
            if isinstance(item, (dict, list)):
                _check_json_depth(item, max_depth=max_depth, current=current + 1)


def _validate_authority(
    authority: TrustedAdmissionAuthority,
) -> tuple[datetime, datetime]:
    if not isinstance(authority, TrustedAdmissionAuthority):
        raise _reject(
            SourceAdmissionRejectionCode.PROVENANCE_INVALID,
            "INVALID_AUTHORITY_CAPSULE",
        )
    if type(authority.trusted_tenant_id) is not UUID:  # noqa: E721
        raise _reject(
            SourceAdmissionRejectionCode.TENANT_MISMATCH,
            "TRUSTED_TENANT_UUID_REQUIRED",
        )
    if not isinstance(authority.approved_root, Path):
        raise _reject(
            SourceAdmissionRejectionCode.INVALID_ROOT_HANDLE,
            "APPROVED_ROOT_PATH_REQUIRED",
        )
    cutoff = _require_aware_utc(
        authority.eligibility_cutoff_utc, "INVALID_AUTHORITY_CUTOFF"
    )
    live_clock = (
        datetime.now(timezone.utc)
        if authority.live_clock_utc is None
        else _require_aware_utc(authority.live_clock_utc, "INVALID_LIVE_CLOCK")
    )
    _require_sha256_hex(
        authority.approved_manifest_sha256,
        "INVALID_APPROVED_MANIFEST_SHA256",
        code=SourceAdmissionRejectionCode.MANIFEST_INVALID,
    )
    if (
        type(authority.review_register_version) is not str  # noqa: E721
        or not authority.review_register_version.strip()
        or len(authority.review_register_version) > 128
    ):
        raise _reject(
            SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
            "INVALID_REVIEW_REGISTER_VERSION",
        )
    _require_sha256_hex(
        authority.review_register_sha256,
        "INVALID_REVIEW_REGISTER_SHA256",
        code=SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
    )
    return cutoff, live_clock


# ============================================================================
# PATH, ARCHIVE, URL/CONNECTOR & RAW-TELEMETRY VALIDATORS (D65-04)
# ============================================================================


def validate_relative_source_path(
    relative_file: Any,
    *,
    entry_index: int | None = None,
    source_key: str | None = None,
) -> str:
    """Strictly validate a relative local `.txt`/`.md` path under the approved root."""
    if type(relative_file) is not str or not relative_file:  # noqa: E721
        raise _reject(
            SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH,
            "EMPTY_OR_NON_STRING_PATH",
            entry_index=entry_index,
            source_key=source_key,
        )
    if relative_file != relative_file.strip():
        raise _reject(
            SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH,
            "PADDED_PATH_FORBIDDEN",
            entry_index=entry_index,
            source_key=source_key,
        )
    if "\x00" in relative_file or any(
        ord(ch) < 32 or ord(ch) > 126 for ch in relative_file
    ):
        raise _reject(
            SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH,
            "NON_ASCII_OR_CONTROL_PATH_FORBIDDEN",
            entry_index=entry_index,
            source_key=source_key,
        )
    if _URI_SCHEME_RE.match(relative_file) or _CONNECTOR_HINT_RE.search(relative_file):
        raise _reject(
            SourceAdmissionRejectionCode.REMOTE_OR_CONNECTOR_FORBIDDEN,
            "URI_OR_CONNECTOR_PATH_FORBIDDEN",
            entry_index=entry_index,
            source_key=source_key,
        )
    lowered = relative_file.lower()
    if any(lowered.endswith(ext) for ext in _ARCHIVE_EXTENSIONS):
        raise _reject(
            SourceAdmissionRejectionCode.ARCHIVE_EXPANSION_FORBIDDEN,
            "ARCHIVE_EXTENSION_FORBIDDEN",
            entry_index=entry_index,
            source_key=source_key,
        )
    if (
        relative_file.startswith(("/", "\\"))
        or "\\" in relative_file
        or ":" in relative_file
        or "*" in relative_file
        or "?" in relative_file
    ):
        raise _reject(
            SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN,
            "ABSOLUTE_DRIVE_BACKSLASH_OR_WILDCARD_FORBIDDEN",
            entry_index=entry_index,
            source_key=source_key,
        )
    if len(relative_file.encode("ascii")) > MAX_RELATIVE_PATH_BYTES:
        raise _reject(
            SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH,
            "RELATIVE_PATH_BYTES_EXCEEDED",
            entry_index=entry_index,
            source_key=source_key,
        )

    segments = relative_file.split("/")
    if not (1 <= len(segments) <= MAX_RELATIVE_PATH_SEGMENTS):
        raise _reject(
            SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH,
            "RELATIVE_PATH_SEGMENT_COUNT_EXCEEDED",
            entry_index=entry_index,
            source_key=source_key,
        )

    for seg in segments:
        if seg in ("", ".", ".."):
            raise _reject(
                SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN,
                "DOT_OR_EMPTY_SEGMENT_FORBIDDEN",
                entry_index=entry_index,
                source_key=source_key,
            )
        if len(seg) > MAX_SEGMENT_CHARS or seg.endswith((".", " ")):
            raise _reject(
                SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH,
                "INVALID_PATH_SEGMENT_BOUNDARY",
                entry_index=entry_index,
                source_key=source_key,
            )
        if _SAFE_SEGMENT_RE.fullmatch(seg) is None:
            raise _reject(
                SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH,
                "INVALID_PATH_SEGMENT_CHARS",
                entry_index=entry_index,
                source_key=source_key,
            )
        stem = seg.split(".", 1)[0]
        if _DOS_RESERVED_STEM_RE.fullmatch(stem) is not None:
            raise _reject(
                SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN,
                "RESERVED_DOS_DEVICE_NAME_FORBIDDEN",
                entry_index=entry_index,
                source_key=source_key,
            )

    ext = Path(segments[-1]).suffix.lower()
    if ext not in ALLOWED_SOURCE_EXTENSIONS:
        raise _reject(
            SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH,
            "UNAPPROVED_FILE_EXTENSION",
            entry_index=entry_index,
            source_key=source_key,
        )
    return relative_file


def detect_compressed_archive_magic(raw_bytes: bytes) -> str | None:
    """Detect compressed/archive container magic headers before any decode or decompression."""
    for magic, label in _ARCHIVE_MAGIC_PREFIXES:
        if raw_bytes.startswith(magic):
            return label
    # POSIX ustar TAR header magic at byte offset 257..262
    if len(raw_bytes) >= 263 and raw_bytes[257:262] == b"ustar":
        return "TAR_USTAR_MAGIC"
    return None


# ============================================================================
# OS HANDLE-BASED NO-FOLLOW BOUNDED FILE READER (WINDOWS + POSIX)
# ============================================================================


if sys.platform == "win32":
    _FILE_ATTRIBUTE_DIRECTORY = 0x00000010
    _FILE_ATTRIBUTE_DEVICE = 0x00000040
    _FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
    _GENERIC_READ = 0x80000000
    _FILE_SHARE_READ = 0x00000001
    _OPEN_EXISTING = 3
    _FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _FILE_TYPE_DISK = 0x0001
    _INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    _VOLUME_NAME_DOS = 0x0

    class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    _kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    _kernel32.GetFileType.argtypes = [wintypes.HANDLE]
    _kernel32.GetFileType.restype = wintypes.DWORD
    _kernel32.ReadFile.argtypes = [
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    _kernel32.ReadFile.restype = wintypes.BOOL
    _kernel32.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    _kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    def _win_final_path(handle: Any) -> Path:
        buf = ctypes.create_unicode_buffer(32768)
        length = int(
            _kernel32.GetFinalPathNameByHandleW(handle, buf, len(buf), _VOLUME_NAME_DOS)
        )
        if length <= 0 or length >= len(buf):
            raise _reject(
                SourceAdmissionRejectionCode.UNSUPPORTED_FILESYSTEM,
                "FINAL_PATH_RESOLUTION_FAILED",
            )
        return Path(buf.value)

    def _win_file_info(handle: Any) -> _BY_HANDLE_FILE_INFORMATION:
        info = _BY_HANDLE_FILE_INFORMATION()
        if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise _reject(
                SourceAdmissionRejectionCode.UNSUPPORTED_FILESYSTEM,
                "GET_FILE_INFO_FAILED",
            )
        return info

    def _win_open_dir_nofollow(
        path: Path, *, is_root: bool = True
    ) -> tuple[Any, _BY_HANDLE_FILE_INFORMATION, Path]:
        handle = _kernel32.CreateFileW(
            str(path),
            0,
            _FILE_SHARE_READ | 0x00000002 | 0x00000004,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle == _INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            if not is_root and err in (2, 3):
                raise _reject(
                    SourceAdmissionRejectionCode.MISSING_FILE,
                    "INTERMEDIATE_DIR_NOT_FOUND",
                )
            raise _reject(
                SourceAdmissionRejectionCode.INVALID_ROOT_HANDLE,
                "ROOT_OR_DIR_OPEN_FAILED",
            )
        try:
            if int(_kernel32.GetFileType(handle)) != _FILE_TYPE_DISK:
                raise _reject(
                    SourceAdmissionRejectionCode.INVALID_ROOT_HANDLE,
                    "NON_DISK_DIRECTORY_HANDLE",
                )
            info = _win_file_info(handle)
            attrs = int(info.dwFileAttributes)
            if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                raise _reject(
                    SourceAdmissionRejectionCode.SYMLINK_OR_REPARSE_FORBIDDEN,
                    "DIRECTORY_REPARSE_POINT_FORBIDDEN",
                )
            if not (attrs & _FILE_ATTRIBUTE_DIRECTORY):
                raise _reject(
                    SourceAdmissionRejectionCode.INVALID_ROOT_HANDLE,
                    "PATH_COMPONENT_NOT_DIRECTORY",
                )
            final_path = _win_final_path(handle)
            return handle, info, final_path
        except Exception:
            _kernel32.CloseHandle(handle)
            raise

    def _win_read_regular_file(
        approved_root: Path,
        relative_file: str,
        *,
        max_bytes: int,
    ) -> BoundedFileReadResult:
        root_handle, root_info, root_final = _win_open_dir_nofollow(approved_root)
        try:
            root_vol = int(root_info.dwVolumeSerialNumber)
            segments = relative_file.split("/")
            cur_dir = approved_root
            # Verify every intermediate directory segment is non-reparse, same-volume, inside root_final
            for seg_idx, seg in enumerate(segments[:-1]):
                cur_dir = cur_dir / seg
                dh, dinfo, dfinal = _win_open_dir_nofollow(cur_dir, is_root=False)
                try:
                    if int(dinfo.dwVolumeSerialNumber) != root_vol:
                        raise _reject(
                            SourceAdmissionRejectionCode.CROSS_VOLUME_FORBIDDEN,
                            "INTERMEDIATE_DIR_CROSS_VOLUME",
                        )
                    if not dfinal.is_relative_to(root_final):
                        raise _reject(
                            SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN,
                            "INTERMEDIATE_DIR_ESCAPED_ROOT",
                        )
                    expected_dir_rel = "/".join(segments[: seg_idx + 1])
                    actual_dir_rel = dfinal.relative_to(root_final).as_posix()
                    if actual_dir_rel.casefold() != expected_dir_rel.casefold():
                        raise _reject(
                            SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN,
                            "INTERMEDIATE_DIR_TARGET_MISMATCH",
                        )
                    if actual_dir_rel != expected_dir_rel:
                        raise _reject(
                            SourceAdmissionRejectionCode.CASE_FOLD_COLLISION,
                            "INTERMEDIATE_DIR_EXACT_CASE_MISMATCH",
                        )
                finally:
                    _kernel32.CloseHandle(dh)

            target_path = cur_dir / segments[-1]
            # Open target denying writes and deletes while reading, and opening reparse points directly
            fhandle = _kernel32.CreateFileW(
                str(target_path),
                _GENERIC_READ,
                _FILE_SHARE_READ,
                None,
                _OPEN_EXISTING,
                _FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
            if fhandle == _INVALID_HANDLE_VALUE:
                err = ctypes.get_last_error()
                if err in (2, 3):  # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
                    raise _reject(
                        SourceAdmissionRejectionCode.MISSING_FILE,
                        "SOURCE_FILE_NOT_FOUND",
                    )
                raise _reject(
                    SourceAdmissionRejectionCode.HARDLINK_OR_SPECIAL_FILE_FORBIDDEN,
                    f"WIN32_OPEN_FAILED_{err}",
                )
            try:
                if int(_kernel32.GetFileType(fhandle)) != _FILE_TYPE_DISK:
                    raise _reject(
                        SourceAdmissionRejectionCode.HARDLINK_OR_SPECIAL_FILE_FORBIDDEN,
                        "NON_DISK_FILE_HANDLE",
                    )
                finfo = _win_file_info(fhandle)
                attrs = int(finfo.dwFileAttributes)
                if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                    raise _reject(
                        SourceAdmissionRejectionCode.SYMLINK_OR_REPARSE_FORBIDDEN,
                        "FILE_REPARSE_POINT_FORBIDDEN",
                    )
                if attrs & (_FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_DEVICE):
                    raise _reject(
                        SourceAdmissionRejectionCode.HARDLINK_OR_SPECIAL_FILE_FORBIDDEN,
                        "DIRECTORY_OR_DEVICE_TARGET_FORBIDDEN",
                    )
                if int(finfo.nNumberOfLinks) != 1:
                    raise _reject(
                        SourceAdmissionRejectionCode.HARDLINK_OR_SPECIAL_FILE_FORBIDDEN,
                        "HARDLINK_COUNT_EXCEEDS_ONE",
                    )
                fvol = int(finfo.dwVolumeSerialNumber)
                if fvol != root_vol:
                    raise _reject(
                        SourceAdmissionRejectionCode.CROSS_VOLUME_FORBIDDEN,
                        "FILE_CROSS_VOLUME_FORBIDDEN",
                    )
                ffinal = _win_final_path(fhandle)
                if not ffinal.is_relative_to(root_final):
                    raise _reject(
                        SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN,
                        "FINAL_HANDLE_ESCAPED_ROOT",
                    )
                actual_rel = ffinal.relative_to(root_final).as_posix()
                if actual_rel.casefold() != relative_file.casefold():
                    raise _reject(
                        SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN,
                        "FINAL_HANDLE_TARGET_MISMATCH",
                    )
                if actual_rel != relative_file:
                    raise _reject(
                        SourceAdmissionRejectionCode.CASE_FOLD_COLLISION,
                        "EXACT_CASE_PATH_MISMATCH",
                    )

                initial_size = (int(finfo.nFileSizeHigh) << 32) | int(
                    finfo.nFileSizeLow
                )
                initial_fid = (int(finfo.nFileIndexHigh) << 32) | int(
                    finfo.nFileIndexLow
                )
                if initial_size > max_bytes:
                    raise _reject(
                        SourceAdmissionRejectionCode.DOCUMENT_BYTES_LIMIT_EXCEEDED,
                        "FILE_SIZE_EXCEEDS_LIMIT_BEFORE_READ",
                    )

                # Stream in fixed 8 KiB blocks with 1-byte overflow probe
                chunks: list[bytes] = []
                total_read = 0
                buf = ctypes.create_string_buffer(READ_BLOCK_BYTES)
                bytes_read = wintypes.DWORD(0)
                while True:
                    remaining_with_probe = (max_bytes - total_read) + 1
                    to_read = min(READ_BLOCK_BYTES, remaining_with_probe)
                    if not _kernel32.ReadFile(
                        fhandle, buf, to_read, ctypes.byref(bytes_read), None
                    ):
                        raise _reject(
                            SourceAdmissionRejectionCode.UNSUPPORTED_FILESYSTEM,
                            "WIN32_READ_FAILED",
                        )
                    n = int(bytes_read.value)
                    if n == 0:
                        break
                    total_read += n
                    if total_read > max_bytes:
                        raise _reject(
                            SourceAdmissionRejectionCode.DOCUMENT_BYTES_LIMIT_EXCEEDED,
                            "STREAM_OVERFLOW_DETECTED",
                        )
                    chunks.append(buf.raw[:n])

                # Re-verify file identity & byte size at EOF on the open handle
                eof_info = _win_file_info(fhandle)
                eof_size = (int(eof_info.nFileSizeHigh) << 32) | int(
                    eof_info.nFileSizeLow
                )
                eof_fid = (int(eof_info.nFileIndexHigh) << 32) | int(
                    eof_info.nFileIndexLow
                )
                if (
                    eof_fid != initial_fid
                    or int(eof_info.dwVolumeSerialNumber) != fvol
                    or eof_size != total_read
                    or int(eof_info.nNumberOfLinks) != 1
                ):
                    raise _reject(
                        SourceAdmissionRejectionCode.FILE_IDENTITY_CHANGED,
                        "HANDLE_IDENTITY_CHANGED_DURING_READ",
                    )
                raw_bytes = b"".join(chunks)
                return BoundedFileReadResult(
                    relative_file=relative_file,
                    raw_bytes=raw_bytes,
                    raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
                    byte_length=len(raw_bytes),
                    volume_id=fvol,
                    file_id=eof_fid,
                )
            finally:
                _kernel32.CloseHandle(fhandle)
        finally:
            _kernel32.CloseHandle(root_handle)


def _posix_verify_root(approved_root: Path) -> os.stat_result:
    try:
        lst = os.lstat(approved_root)
    except OSError as exc:
        raise _reject(
            SourceAdmissionRejectionCode.INVALID_ROOT_HANDLE,
            "ROOT_LSTAT_FAILED",
        ) from exc
    if stat.S_ISLNK(lst.st_mode):
        raise _reject(
            SourceAdmissionRejectionCode.SYMLINK_OR_REPARSE_FORBIDDEN,
            "ROOT_SYMLINK_FORBIDDEN",
        )
    if not stat.S_ISDIR(lst.st_mode):
        raise _reject(
            SourceAdmissionRejectionCode.INVALID_ROOT_HANDLE,
            "ROOT_NOT_DIRECTORY",
        )
    return lst


def _posix_read_regular_file(
    approved_root: Path,
    relative_file: str,
    *,
    max_bytes: int,
) -> BoundedFileReadResult:
    root_lst = _posix_verify_root(approved_root)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_dir = getattr(os, "O_DIRECTORY", 0)

    segments = relative_file.split("/")
    dir_fd = os.open(str(approved_root), os.O_RDONLY | o_nofollow | o_cloexec | o_dir)
    try:
        root_st = os.fstat(dir_fd)
        if root_st.st_dev != root_lst.st_dev or root_st.st_ino != root_lst.st_ino:
            raise _reject(
                SourceAdmissionRejectionCode.FILE_IDENTITY_CHANGED,
                "ROOT_IDENTITY_CHANGED",
            )
        cur_fd = dir_fd
        opened_fds: list[int] = []
        try:
            for seg in segments[:-1]:
                try:
                    nxt = os.open(
                        seg, os.O_RDONLY | o_nofollow | o_cloexec | o_dir, dir_fd=cur_fd
                    )
                except OSError as exc:
                    is_link = exc.errno == errno.ELOOP
                    if exc.errno == errno.ENOTDIR:
                        # Linux may report ENOTDIR for O_DIRECTORY | O_NOFOLLOW
                        # on a symlink. Inspect only to classify this rejected open.
                        try:
                            is_link = stat.S_ISLNK(os.lstat(seg, dir_fd=cur_fd).st_mode)
                        except OSError:
                            # The entry may have disappeared since the failed open.
                            pass
                    if is_link:
                        raise _reject(
                            SourceAdmissionRejectionCode.SYMLINK_OR_REPARSE_FORBIDDEN,
                            "POSIX_DIR_SYMLINK_FORBIDDEN",
                        ) from exc
                    raise _reject(
                        SourceAdmissionRejectionCode.MISSING_FILE,
                        "INTERMEDIATE_DIR_OPEN_FAILED",
                    ) from exc
                opened_fds.append(nxt)
                nst = os.fstat(nxt)
                if nst.st_dev != root_st.st_dev:
                    raise _reject(
                        SourceAdmissionRejectionCode.CROSS_VOLUME_FORBIDDEN,
                        "INTERMEDIATE_DIR_CROSS_VOLUME",
                    )
                cur_fd = nxt

            try:
                ffd = os.open(
                    segments[-1], os.O_RDONLY | o_nofollow | o_cloexec, dir_fd=cur_fd
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise _reject(
                        SourceAdmissionRejectionCode.SYMLINK_OR_REPARSE_FORBIDDEN,
                        "POSIX_FILE_SYMLINK_FORBIDDEN",
                    ) from exc
                if exc.errno == errno.ENOENT:
                    raise _reject(
                        SourceAdmissionRejectionCode.MISSING_FILE,
                        "SOURCE_FILE_NOT_FOUND",
                    ) from exc
                raise _reject(
                    SourceAdmissionRejectionCode.HARDLINK_OR_SPECIAL_FILE_FORBIDDEN,
                    "POSIX_FILE_OPEN_FAILED",
                ) from exc
            try:
                fst = os.fstat(ffd)
                if not stat.S_ISREG(fst.st_mode):
                    raise _reject(
                        SourceAdmissionRejectionCode.HARDLINK_OR_SPECIAL_FILE_FORBIDDEN,
                        "NON_REGULAR_FILE_FORBIDDEN",
                    )
                if fst.st_nlink != 1:
                    raise _reject(
                        SourceAdmissionRejectionCode.HARDLINK_OR_SPECIAL_FILE_FORBIDDEN,
                        "HARDLINK_COUNT_EXCEEDS_ONE",
                    )
                if fst.st_dev != root_st.st_dev:
                    raise _reject(
                        SourceAdmissionRejectionCode.CROSS_VOLUME_FORBIDDEN,
                        "FILE_CROSS_VOLUME_FORBIDDEN",
                    )
                if fst.st_size > max_bytes:
                    raise _reject(
                        SourceAdmissionRejectionCode.DOCUMENT_BYTES_LIMIT_EXCEEDED,
                        "FILE_SIZE_EXCEEDS_LIMIT_BEFORE_READ",
                    )

                chunks: list[bytes] = []
                total_read = 0
                while True:
                    to_read = min(READ_BLOCK_BYTES, (max_bytes - total_read) + 1)
                    block = os.read(ffd, to_read)
                    if not block:
                        break
                    total_read += len(block)
                    if total_read > max_bytes:
                        raise _reject(
                            SourceAdmissionRejectionCode.DOCUMENT_BYTES_LIMIT_EXCEEDED,
                            "STREAM_OVERFLOW_DETECTED",
                        )
                    chunks.append(block)

                eof_st = os.fstat(ffd)
                if (
                    eof_st.st_ino != fst.st_ino
                    or eof_st.st_dev != fst.st_dev
                    or eof_st.st_size != total_read
                    or eof_st.st_nlink != 1
                ):
                    raise _reject(
                        SourceAdmissionRejectionCode.FILE_IDENTITY_CHANGED,
                        "HANDLE_IDENTITY_CHANGED_DURING_READ",
                    )
                raw_bytes = b"".join(chunks)
                return BoundedFileReadResult(
                    relative_file=relative_file,
                    raw_bytes=raw_bytes,
                    raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
                    byte_length=len(raw_bytes),
                    volume_id=int(eof_st.st_dev),
                    file_id=int(eof_st.st_ino),
                )
            finally:
                os.close(ffd)
        finally:
            for fd in reversed(opened_fds):
                os.close(fd)
    finally:
        os.close(dir_fd)


class OSLocalFileReader:
    """Default OS no-follow bounded file reader enforcing root, handle, and link invariants."""

    def verify_root(self, approved_root: Path) -> None:
        if sys.platform == "win32":
            handle, _info, _final = _win_open_dir_nofollow(approved_root)
            _kernel32.CloseHandle(handle)
        else:
            _posix_verify_root(approved_root)

    def read_regular_file(
        self,
        approved_root: Path,
        relative_file: str,
        *,
        max_bytes: int,
    ) -> BoundedFileReadResult:
        validated = validate_relative_source_path(relative_file)
        if sys.platform == "win32":
            return _win_read_regular_file(approved_root, validated, max_bytes=max_bytes)
        return _posix_read_regular_file(approved_root, validated, max_bytes=max_bytes)


def read_bounded_local_file(
    approved_root: Path,
    relative_file: str,
    *,
    max_bytes: int = MAX_DOCUMENT_BYTES,
    file_reader: LocalFileReaderPort | None = None,
) -> BoundedFileReadResult:
    """Validate path and read a bounded regular file strictly inside `approved_root`."""
    if type(max_bytes) is not int or not (1 <= max_bytes <= MAX_DOCUMENT_BYTES):  # noqa: E721
        raise _reject(
            SourceAdmissionRejectionCode.DOCUMENT_BYTES_LIMIT_EXCEEDED,
            "INVALID_MAX_BYTES_CEILING",
        )
    reader = OSLocalFileReader() if file_reader is None else file_reader
    validated_rel = validate_relative_source_path(relative_file)
    return reader.read_regular_file(approved_root, validated_rel, max_bytes=max_bytes)


# ============================================================================
# STRICT MANIFEST PARSER (SIZE, DEPTH, NO DUPLICATES, NO NAN, CLOSED SCHEMA)
# ============================================================================


def _scan_forbidden_keys(
    obj: dict[str, Any],
    *,
    entry_index: int | None = None,
    source_key: str | None = None,
) -> None:
    for raw_k in obj:
        norm = raw_k.strip().lower()
        if norm in _FORBIDDEN_TELEMETRY_FIELDS:
            raise _reject(
                SourceAdmissionRejectionCode.RAW_TELEMETRY_FORBIDDEN,
                f"FORBIDDEN_TELEMETRY_FIELD_{norm.upper()}",
                entry_index=entry_index,
                source_key=source_key,
            )
        if norm in _FORBIDDEN_CONNECTOR_FIELDS:
            raise _reject(
                SourceAdmissionRejectionCode.REMOTE_OR_CONNECTOR_FORBIDDEN,
                f"FORBIDDEN_CONNECTOR_FIELD_{norm.upper()}",
                entry_index=entry_index,
                source_key=source_key,
            )


def parse_and_validate_admission_manifest(
    manifest_bytes: bytes,
    authority: TrustedAdmissionAuthority,
    *,
    policy: KnowledgePolicyConfig | None = None,
) -> ParsedAdmissionManifest:
    """Strictly parse and authenticate an operator-pinned local admission manifest."""
    cfg = (
        default_knowledge_policy_config()
        if policy is None
        else validate_knowledge_policy_before_execution(policy)
    )
    auth_cutoff, _ = _validate_authority(authority)

    if type(manifest_bytes) is not bytes or len(manifest_bytes) == 0:  # noqa: E721
        raise _reject(
            SourceAdmissionRejectionCode.MANIFEST_INVALID,
            "EMPTY_OR_NON_BYTES_MANIFEST",
        )
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise _reject(
            SourceAdmissionRejectionCode.MANIFEST_SIZE_EXCEEDED,
            "MANIFEST_EXCEEDS_1MIB",
        )
    if manifest_bytes.startswith(b"\xef\xbb\xbf"):
        raise _reject(
            SourceAdmissionRejectionCode.UTF8_BOM_FORBIDDEN,
            "MANIFEST_UTF8_BOM_FORBIDDEN",
        )
    if b"\x00" in manifest_bytes:
        raise _reject(
            SourceAdmissionRejectionCode.BINARY_OR_NUL_FORBIDDEN,
            "MANIFEST_NUL_FORBIDDEN",
        )

    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    if manifest_sha != authority.approved_manifest_sha256:
        raise _reject(
            SourceAdmissionRejectionCode.MANIFEST_INVALID,
            "MANIFEST_SHA256_NOT_APPROVED_BY_AUTHORITY",
        )

    try:
        manifest_text = manifest_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise _reject(
            SourceAdmissionRejectionCode.INVALID_UTF8_ENCODING,
            "MANIFEST_INVALID_UTF8",
        ) from exc

    def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise _reject(
                    SourceAdmissionRejectionCode.MANIFEST_INVALID,
                    "MANIFEST_DUPLICATE_JSON_KEY",
                )
            out[k] = v
        return out

    def _reject_nonfinite(token: str) -> Any:
        raise _reject(
            SourceAdmissionRejectionCode.MANIFEST_INVALID,
            "MANIFEST_NONFINITE_JSON_CONSTANT",
        )

    try:
        parsed = json.loads(
            manifest_text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_nonfinite,
        )
    except SourceAdmissionError:
        raise
    except Exception as exc:
        raise _reject(
            SourceAdmissionRejectionCode.MANIFEST_INVALID,
            "MANIFEST_JSON_PARSE_FAILED",
        ) from exc

    if not isinstance(parsed, dict):
        raise _reject(
            SourceAdmissionRejectionCode.MANIFEST_INVALID,
            "MANIFEST_ROOT_NOT_OBJECT",
        )
    _check_json_depth(parsed, max_depth=MAX_MANIFEST_JSON_DEPTH)
    _scan_forbidden_keys(parsed)

    unknown_top = set(parsed.keys()) - _ALLOWED_MANIFEST_TOP_KEYS
    if unknown_top:
        raise _reject(
            SourceAdmissionRejectionCode.MANIFEST_INVALID,
            "MANIFEST_UNKNOWN_TOP_LEVEL_KEY",
        )
    if parsed.get("schema_version") != ADMISSION_MANIFEST_SCHEMA_VERSION:
        raise _reject(
            SourceAdmissionRejectionCode.MANIFEST_INVALID,
            "MANIFEST_SCHEMA_VERSION_MISMATCH",
        )

    raw_tenant = parsed.get("tenant_id")
    if type(raw_tenant) is not str:  # noqa: E721
        raise _reject(
            SourceAdmissionRejectionCode.TENANT_MISMATCH,
            "MANIFEST_TENANT_ID_REQUIRED",
        )
    try:
        manifest_tenant = UUID(raw_tenant)
    except ValueError as exc:
        raise _reject(
            SourceAdmissionRejectionCode.TENANT_MISMATCH,
            "MANIFEST_TENANT_ID_INVALID_UUID",
        ) from exc
    if manifest_tenant != authority.trusted_tenant_id:
        raise _reject(
            SourceAdmissionRejectionCode.TENANT_MISMATCH,
            "MANIFEST_TENANT_MISMATCHES_TRUSTED_CALLER",
        )

    manifest_cutoff = _parse_iso_utc(
        parsed.get("availability_cutoff_utc"), "availability_cutoff_utc"
    )
    if manifest_cutoff != auth_cutoff:
        raise _reject(
            SourceAdmissionRejectionCode.TEMPORAL_CUTOFF_VIOLATION,
            "MANIFEST_CUTOFF_MISMATCHES_TRUSTED_AUTHORITY",
        )

    if parsed.get("review_register_version") != authority.review_register_version:
        raise _reject(
            SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
            "MANIFEST_REVIEW_REGISTER_VERSION_MISMATCH",
        )
    if parsed.get("review_register_sha256") != authority.review_register_sha256:
        raise _reject(
            SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
            "MANIFEST_REVIEW_REGISTER_SHA256_MISMATCH",
        )

    explicit_empty = parsed.get("explicit_empty", False)
    if type(explicit_empty) is not bool:  # noqa: E721
        raise _reject(
            SourceAdmissionRejectionCode.MANIFEST_INVALID,
            "EXPLICIT_EMPTY_MUST_BE_BOOL",
        )

    raw_docs = parsed.get("documents")
    if not isinstance(raw_docs, list):
        raise _reject(
            SourceAdmissionRejectionCode.MANIFEST_INVALID,
            "MANIFEST_DOCUMENTS_MUST_BE_LIST",
        )

    max_docs = min(
        MAX_DOCUMENTS_PER_MANIFEST, cfg.ingestion.max_documents_per_generation
    )
    if len(raw_docs) > max_docs:
        raise _reject(
            SourceAdmissionRejectionCode.DOCUMENT_COUNT_LIMIT_EXCEEDED,
            "MANIFEST_DOCUMENT_COUNT_EXCEEDED",
        )
    if explicit_empty and len(raw_docs) != 0:
        raise _reject(
            SourceAdmissionRejectionCode.MANIFEST_INVALID,
            "EXPLICIT_EMPTY_WITH_NONEMPTY_DOCUMENTS",
        )
    if not explicit_empty and len(raw_docs) == 0:
        raise _reject(
            SourceAdmissionRejectionCode.EMPTY_SOURCE,
            "EMPTY_DOCUMENTS_WITHOUT_EXPLICIT_EMPTY_FLAG",
        )

    allowed_types = frozenset(t.value for t in cfg.ingestion.allowed_source_types)
    seen_casefold_paths: set[str] = set()
    entries: list[SourceManifestEntryInput] = []

    for idx, item in enumerate(raw_docs):
        if not isinstance(item, dict):
            raise _reject(
                SourceAdmissionRejectionCode.MANIFEST_INVALID,
                "MANIFEST_ENTRY_NOT_OBJECT",
                entry_index=idx,
            )
        raw_key = item.get("canonical_source_key")
        src_key_hint = raw_key if isinstance(raw_key, str) else None
        _scan_forbidden_keys(item, entry_index=idx, source_key=src_key_hint)

        unknown_entry = set(item.keys()) - _ALLOWED_MANIFEST_ENTRY_KEYS
        if unknown_entry:
            raise _reject(
                SourceAdmissionRejectionCode.MANIFEST_INVALID,
                "MANIFEST_ENTRY_UNKNOWN_KEY",
                entry_index=idx,
                source_key=src_key_hint,
            )

        if item.get("external_source_uri") is not None:
            raise _reject(
                SourceAdmissionRejectionCode.REMOTE_OR_CONNECTOR_FORBIDDEN,
                "EXTERNAL_SOURCE_URI_FORBIDDEN",
                entry_index=idx,
                source_key=src_key_hint,
            )

        is_deleted = item.get("is_deleted", False)
        if type(is_deleted) is not bool:  # noqa: E721
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "IS_DELETED_MUST_BE_BOOL",
                entry_index=idx,
                source_key=src_key_hint,
            )
        if is_deleted:
            raise _reject(
                SourceAdmissionRejectionCode.SOURCE_REVOKED,
                "SOFT_DELETED_SOURCE_FORBIDDEN",
                entry_index=idx,
                source_key=src_key_hint,
            )

        # Source type enforcement (explicitly distinguishing telemetry and remote connectors)
        raw_st = item.get("source_type")
        if type(raw_st) is not str:  # noqa: E721
            raise _reject(
                SourceAdmissionRejectionCode.UNAPPROVED_SOURCE_TYPE,
                "SOURCE_TYPE_NOT_STRING",
                entry_index=idx,
                source_key=src_key_hint,
            )
        norm_st = raw_st.strip().lower()
        if norm_st in _FORBIDDEN_TELEMETRY_SOURCE_TYPES:
            raise _reject(
                SourceAdmissionRejectionCode.RAW_TELEMETRY_FORBIDDEN,
                "TELEMETRY_SOURCE_TYPE_FORBIDDEN",
                entry_index=idx,
                source_key=src_key_hint,
            )
        if norm_st in _FORBIDDEN_CONNECTOR_SOURCE_TYPES:
            raise _reject(
                SourceAdmissionRejectionCode.REMOTE_OR_CONNECTOR_FORBIDDEN,
                "CONNECTOR_SOURCE_TYPE_FORBIDDEN",
                entry_index=idx,
                source_key=src_key_hint,
            )
        if raw_st not in allowed_types:
            raise _reject(
                SourceAdmissionRejectionCode.UNAPPROVED_SOURCE_TYPE,
                "SOURCE_TYPE_NOT_IN_ALLOWLIST",
                entry_index=idx,
                source_key=src_key_hint,
            )
        source_type = KnowledgeSourceType(raw_st)

        # Authority tier lock
        if (
            item.get("evidence_authority")
            != EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value
        ):
            raise _reject(
                SourceAdmissionRejectionCode.TRUTH_ISOLATION_VIOLATION,
                "EVIDENCE_AUTHORITY_MUST_BE_TIER_2_HISTORICAL_ANALOGY",
                entry_index=idx,
                source_key=src_key_hint,
            )

        rel_file = validate_relative_source_path(
            item.get("relative_file"), entry_index=idx, source_key=src_key_hint
        )
        cf_path = rel_file.casefold()
        if cf_path in seen_casefold_paths:
            raise _reject(
                SourceAdmissionRejectionCode.CASE_FOLD_COLLISION,
                "DUPLICATE_OR_CASE_FOLD_PATH_COLLISION",
                entry_index=idx,
                source_key=src_key_hint,
            )
        seen_casefold_paths.add(cf_path)

        canonical_source_key = item.get("canonical_source_key")
        source_revision = item.get("source_revision")
        title = item.get("title")
        section_path = item.get("section_path")
        if (
            type(canonical_source_key) is not str  # noqa: E721
            or not canonical_source_key
            or type(source_revision) is not str  # noqa: E721
            or not source_revision
            or type(title) is not str  # noqa: E721
            or not title
        ):
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "MISSING_REQUIRED_SOURCE_IDENTIFIERS",
                entry_index=idx,
                source_key=src_key_hint,
            )
        if section_path is not None and type(section_path) is not str:  # noqa: E721
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "INVALID_SECTION_PATH_TYPE",
                entry_index=idx,
                source_key=canonical_source_key,
            )

        created_at = _parse_iso_utc(
            item.get("created_at_utc"),
            "created_at_utc",
            entry_index=idx,
            source_key=canonical_source_key,
        )
        reviewed_at = _parse_iso_utc(
            item.get("reviewed_at_utc"),
            "reviewed_at_utc",
            entry_index=idx,
            source_key=canonical_source_key,
        )
        available_at = _parse_iso_utc(
            item.get("available_at_utc"),
            "available_at_utc",
            entry_index=idx,
            source_key=canonical_source_key,
        )
        resolved_at = _parse_optional_iso_utc(
            item.get("resolved_at_utc"),
            "resolved_at_utc",
            entry_index=idx,
            source_key=canonical_source_key,
        )
        valid_from = _parse_optional_iso_utc(
            item.get("valid_from_utc"),
            "valid_from_utc",
            entry_index=idx,
            source_key=canonical_source_key,
        )
        valid_until = _parse_optional_iso_utc(
            item.get("valid_until_utc"),
            "valid_until_utc",
            entry_index=idx,
            source_key=canonical_source_key,
        )

        # Review record validation
        raw_rr = item.get("review_record")
        if not isinstance(raw_rr, dict):
            raise _reject(
                SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
                "MISSING_REVIEW_RECORD",
                entry_index=idx,
                source_key=canonical_source_key,
            )
        if set(raw_rr.keys()) - _ALLOWED_REVIEW_RECORD_KEYS:
            raise _reject(
                SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
                "REVIEW_RECORD_UNKNOWN_KEY",
                entry_index=idx,
                source_key=canonical_source_key,
            )
        rr_id = _validate_safe_single_line_token(
            raw_rr.get("review_id"),
            "REVIEW_ID_INVALID",
            code=SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
            entry_index=idx,
            source_key=canonical_source_key,
        )
        rr_reviewer = _validate_safe_single_line_token(
            raw_rr.get("reviewer_id"),
            "REVIEWER_ID_INVALID",
            code=SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
            entry_index=idx,
            source_key=canonical_source_key,
        )
        rr_decision = raw_rr.get("review_decision")
        rr_reg_ver = raw_rr.get("review_register_version")
        rr_reg_sha = raw_rr.get("review_register_sha256")
        rr_dec_sha = raw_rr.get("review_decision_sha256")
        if (
            rr_decision != "APPROVED"
            or rr_reg_ver != authority.review_register_version
            or rr_reg_sha != authority.review_register_sha256
        ):
            raise _reject(
                SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
                "REVIEW_RECORD_UNAPPROVED_OR_MISMATCHED",
                entry_index=idx,
                source_key=canonical_source_key,
            )
        rr_reviewed_at = _parse_iso_utc(
            raw_rr.get("reviewed_at_utc"),
            "review_record.reviewed_at_utc",
            entry_index=idx,
            source_key=canonical_source_key,
        )
        if rr_reviewed_at != reviewed_at:
            raise _reject(
                SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
                "REVIEW_RECORD_TIMESTAMP_MISMATCH",
                entry_index=idx,
                source_key=canonical_source_key,
            )
        if rr_dec_sha is not None:
            _require_sha256_hex(
                rr_dec_sha,
                "INVALID_REVIEW_DECISION_SHA256",
                code=SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
                entry_index=idx,
                source_key=canonical_source_key,
            )

        exp_raw = item.get("expected_raw_source_sha256")
        if exp_raw is not None:
            _require_sha256_hex(
                exp_raw,
                "INVALID_EXPECTED_RAW_SHA256",
                code=SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                entry_index=idx,
                source_key=canonical_source_key,
            )
        exp_canon = item.get("expected_canonical_content_sha256")
        if exp_canon is not None:
            _require_sha256_hex(
                exp_canon,
                "INVALID_EXPECTED_CANONICAL_SHA256",
                code=SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                entry_index=idx,
                source_key=canonical_source_key,
            )

        entries.append(
            SourceManifestEntryInput(
                relative_file=rel_file,
                source_type=source_type,
                canonical_source_key=canonical_source_key,
                source_revision=source_revision,
                title=title,
                section_path=section_path,
                created_at_utc=created_at,
                reviewed_at_utc=reviewed_at,
                available_at_utc=available_at,
                resolved_at_utc=resolved_at,
                valid_from_utc=valid_from,
                valid_until_utc=valid_until,
                review_record=SourceReviewRecordInput(
                    review_id=rr_id,
                    reviewer_id=rr_reviewer,
                    reviewed_at_utc=rr_reviewed_at,
                    review_decision="APPROVED",
                    review_register_version=rr_reg_ver,
                    review_register_sha256=rr_reg_sha,
                    review_decision_sha256=rr_dec_sha,
                ),
                expected_raw_source_sha256=exp_raw,
                expected_canonical_content_sha256=exp_canon,
            )
        )

    return ParsedAdmissionManifest(
        manifest_sha256=manifest_sha,
        tenant_id=manifest_tenant,
        availability_cutoff_utc=manifest_cutoff,
        review_register_version=authority.review_register_version,
        review_register_sha256=authority.review_register_sha256,
        explicit_empty=explicit_empty,
        entries=tuple(entries),
    )


# ============================================================================
# BOUNDED LOCAL SOURCE ADMISSION ADAPTER (D65-04 / TASK 6.5-C1)
# ============================================================================


class LocalSourceAdmissionAdapter:
    """Bounded, fail-closed local/manual source admission adapter.

    Accepts ONLY reviewed local postmortems, runbooks, and sanitized operational
    notes from an operator-approved local root directory. Performs whole-manifest
    preflight so any rejected unit aborts the entire batch without partial
    admission or secret/content leakage in diagnostics.
    """

    def __init__(
        self,
        *,
        policy: KnowledgePolicyConfig | None = None,
        file_reader: LocalFileReaderPort | None = None,
    ) -> None:
        self._policy = (
            default_knowledge_policy_config()
            if policy is None
            else validate_knowledge_policy_before_execution(policy)
        )
        self._kp_fp = compute_knowledge_policy_fingerprint(self._policy)
        self._red_fp = compute_redaction_policy_fingerprint(self._policy)
        self._reader: LocalFileReaderPort = (
            OSLocalFileReader() if file_reader is None else file_reader
        )

    @property
    def policy(self) -> KnowledgePolicyConfig:
        return self._policy

    def admit_local_source_unit(
        self,
        entry: SourceManifestEntryInput,
        authority: TrustedAdmissionAuthority,
        *,
        entry_index: int | None = None,
    ) -> AdmittedSourceUnit:
        """Admit, decode, screen, and cryptographically bind one local source file."""
        cutoff, live_clock = _validate_authority(authority)
        self._reader.verify_root(authority.approved_root)
        return self._admit_entry_with_verified_root(
            entry,
            authority=authority,
            cutoff=cutoff,
            live_clock=live_clock,
            entry_index=entry_index,
        )

    def admit_local_manifest(
        self,
        manifest_bytes: bytes,
        authority: TrustedAdmissionAuthority,
    ) -> BatchAdmissionResult:
        """Preflight and admit a complete operator-approved local manifest atomically."""
        cutoff, live_clock = _validate_authority(authority)
        manifest = parse_and_validate_admission_manifest(
            manifest_bytes, authority, policy=self._policy
        )
        self._reader.verify_root(authority.approved_root)

        if manifest.explicit_empty:
            return BatchAdmissionResult(
                tenant_id=authority.trusted_tenant_id,
                manifest_sha256=manifest.manifest_sha256,
                availability_cutoff_utc=cutoff,
                knowledge_policy_fingerprint=self._kp_fp,
                redaction_policy_fingerprint=self._red_fp,
                explicit_empty=True,
                total_raw_bytes=0,
                total_canonical_bytes=0,
                admitted_units=(),
            )

        max_corpus_bytes = min(
            MAX_RAW_CORPUS_BYTES, self._policy.ingestion.max_corpus_bytes
        )
        total_raw_bytes = 0
        total_canonical_bytes = 0
        seen_source_ids: set[UUID] = set()
        admitted: list[AdmittedSourceUnit] = []

        for idx, entry in enumerate(manifest.entries):
            unit = self._admit_entry_with_verified_root(
                entry,
                authority=authority,
                cutoff=cutoff,
                live_clock=live_clock,
                entry_index=idx,
            )
            if unit.source_contract.source_id in seen_source_ids:
                raise _reject(
                    SourceAdmissionRejectionCode.DUPLICATE_SOURCE_OR_PATH,
                    "DUPLICATE_SOURCE_ID_IN_MANIFEST",
                    entry_index=idx,
                    source_key=entry.canonical_source_key,
                    raw_sha256=unit.raw_source_sha256,
                )
            seen_source_ids.add(unit.source_contract.source_id)

            total_raw_bytes += unit.raw_source_byte_length
            total_canonical_bytes += unit.canonical_byte_length
            if (
                total_raw_bytes > max_corpus_bytes
                or total_canonical_bytes > max_corpus_bytes
            ):
                raise _reject(
                    SourceAdmissionRejectionCode.CORPUS_BYTES_LIMIT_EXCEEDED,
                    "CORPUS_RAW_OR_CANONICAL_BYTES_EXCEEDED",
                    entry_index=idx,
                    source_key=entry.canonical_source_key,
                    raw_sha256=unit.raw_source_sha256,
                )
            admitted.append(unit)

        # Canonical deterministic order by (source_type, canonical_source_key, source_revision)
        admitted_sorted = tuple(
            sorted(
                admitted,
                key=lambda u: (
                    u.source_contract.source_type.value,
                    u.source_contract.canonical_source_key,
                    u.document_revision_contract.source_revision,
                ),
            )
        )
        return BatchAdmissionResult(
            tenant_id=authority.trusted_tenant_id,
            manifest_sha256=manifest.manifest_sha256,
            availability_cutoff_utc=cutoff,
            knowledge_policy_fingerprint=self._kp_fp,
            redaction_policy_fingerprint=self._red_fp,
            explicit_empty=False,
            total_raw_bytes=total_raw_bytes,
            total_canonical_bytes=total_canonical_bytes,
            admitted_units=admitted_sorted,
        )

    def _admit_entry_with_verified_root(
        self,
        entry: SourceManifestEntryInput,
        *,
        authority: TrustedAdmissionAuthority,
        cutoff: datetime,
        live_clock: datetime,
        entry_index: int | None,
    ) -> AdmittedSourceUnit:
        if not isinstance(entry, SourceManifestEntryInput):
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "INVALID_MANIFEST_ENTRY_OBJECT",
                entry_index=entry_index,
            )
        src_key = (
            entry.canonical_source_key
            if type(entry.canonical_source_key) is str  # noqa: E721
            else None
        )
        if (
            not src_key
            or type(entry.source_revision) is not str  # noqa: E721
            or not entry.source_revision
            or type(entry.title) is not str  # noqa: E721
            or not entry.title
        ):
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "MISSING_REQUIRED_SOURCE_IDENTIFIERS",
                entry_index=entry_index,
                source_key=src_key,
            )
        if entry.section_path is not None and type(entry.section_path) is not str:  # noqa: E721
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "INVALID_SECTION_PATH_TYPE",
                entry_index=entry_index,
                source_key=src_key,
            )
        rel_file = validate_relative_source_path(
            entry.relative_file, entry_index=entry_index, source_key=src_key
        )

        # 1. Pre-I/O source type, review record, UTC timestamp, and temporal/freshness validation
        if entry.source_type not in self._policy.ingestion.allowed_source_types:
            raise _reject(
                SourceAdmissionRejectionCode.UNAPPROVED_SOURCE_TYPE,
                "SOURCE_TYPE_NOT_PERMITTED_BY_POLICY",
                entry_index=entry_index,
                source_key=src_key,
            )
        rr = entry.review_record
        if not isinstance(rr, SourceReviewRecordInput):
            raise _reject(
                SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
                "INVALID_REVIEW_RECORD_OBJECT",
                entry_index=entry_index,
                source_key=src_key,
            )
        _validate_safe_single_line_token(
            rr.review_id,
            "REVIEW_ID_INVALID",
            code=SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
            entry_index=entry_index,
            source_key=src_key,
        )
        _validate_safe_single_line_token(
            rr.reviewer_id,
            "REVIEWER_ID_INVALID",
            code=SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
            entry_index=entry_index,
            source_key=src_key,
        )
        created_at = _require_aware_utc(
            entry.created_at_utc,
            "NAIVE_OR_INVALID_CREATED_AT",
            entry_index=entry_index,
            source_key=src_key,
        )
        reviewed_at = _require_aware_utc(
            entry.reviewed_at_utc,
            "NAIVE_OR_INVALID_REVIEWED_AT",
            entry_index=entry_index,
            source_key=src_key,
        )
        available_at = _require_aware_utc(
            entry.available_at_utc,
            "NAIVE_OR_INVALID_AVAILABLE_AT",
            entry_index=entry_index,
            source_key=src_key,
        )
        resolved_at = (
            None
            if entry.resolved_at_utc is None
            else _require_aware_utc(
                entry.resolved_at_utc,
                "NAIVE_OR_INVALID_RESOLVED_AT",
                entry_index=entry_index,
                source_key=src_key,
            )
        )
        valid_from = (
            None
            if entry.valid_from_utc is None
            else _require_aware_utc(
                entry.valid_from_utc,
                "NAIVE_OR_INVALID_VALID_FROM",
                entry_index=entry_index,
                source_key=src_key,
            )
        )
        valid_until = (
            None
            if entry.valid_until_utc is None
            else _require_aware_utc(
                entry.valid_until_utc,
                "NAIVE_OR_INVALID_VALID_UNTIL",
                entry_index=entry_index,
                source_key=src_key,
            )
        )
        rr_reviewed_at = _require_aware_utc(
            rr.reviewed_at_utc,
            "NAIVE_OR_INVALID_REVIEW_RECORD_TIMESTAMP",
            entry_index=entry_index,
            source_key=src_key,
        )
        if rr.review_decision_sha256 is not None:
            _require_sha256_hex(
                rr.review_decision_sha256,
                "INVALID_REVIEW_DECISION_SHA256",
                code=SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
                entry_index=entry_index,
                source_key=src_key,
            )
        if entry.expected_raw_source_sha256 is not None:
            _require_sha256_hex(
                entry.expected_raw_source_sha256,
                "INVALID_EXPECTED_RAW_SHA256",
                code=SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                entry_index=entry_index,
                source_key=src_key,
            )
        if entry.expected_canonical_content_sha256 is not None:
            _require_sha256_hex(
                entry.expected_canonical_content_sha256,
                "INVALID_EXPECTED_CANONICAL_SHA256",
                code=SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                entry_index=entry_index,
                source_key=src_key,
            )
        if (
            rr.review_decision != "APPROVED"
            or rr.review_register_version != authority.review_register_version
            or rr.review_register_sha256 != authority.review_register_sha256
            or rr_reviewed_at != reviewed_at
        ):
            raise _reject(
                SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
                "REVIEW_RECORD_AUTHORITY_MISMATCH",
                entry_index=entry_index,
                source_key=src_key,
            )

        normalized_entry = SourceManifestEntryInput(
            relative_file=rel_file,
            source_type=entry.source_type,
            canonical_source_key=src_key,
            source_revision=entry.source_revision,
            title=entry.title,
            section_path=entry.section_path,
            created_at_utc=created_at,
            reviewed_at_utc=reviewed_at,
            available_at_utc=available_at,
            resolved_at_utc=resolved_at,
            valid_from_utc=valid_from,
            valid_until_utc=valid_until,
            review_record=SourceReviewRecordInput(
                review_id=rr.review_id,
                reviewer_id=rr.reviewer_id,
                reviewed_at_utc=rr_reviewed_at,
                review_decision=rr.review_decision,
                review_register_version=rr.review_register_version,
                review_register_sha256=rr.review_register_sha256,
                review_decision_sha256=rr.review_decision_sha256,
            ),
            expected_raw_source_sha256=entry.expected_raw_source_sha256,
            expected_canonical_content_sha256=entry.expected_canonical_content_sha256,
        )
        entry = normalized_entry

        self._validate_temporal_and_freshness(
            entry,
            cutoff=cutoff,
            live_clock=live_clock,
            enforce_live_runbook_freshness=authority.enforce_live_runbook_freshness,
            entry_index=entry_index,
        )

        # 2. Bounded OS no-follow regular-file read (max 262,144 bytes, 8 KiB blocks)
        max_doc_bytes = min(
            MAX_DOCUMENT_BYTES, self._policy.ingestion.max_document_bytes
        )
        try:
            read_res = self._reader.read_regular_file(
                authority.approved_root, rel_file, max_bytes=max_doc_bytes
            )
        except SourceAdmissionError as exc:
            raise _reject(
                exc.record.rejection_code,
                exc.record.detail_code,
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=exc.record.raw_source_sha256,
            ) from exc

        raw_bytes = read_res.raw_bytes
        raw_sha = read_res.raw_sha256

        if len(raw_bytes) == 0:
            raise _reject(
                SourceAdmissionRejectionCode.EMPTY_SOURCE,
                "EMPTY_SOURCE_FILE",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )

        # 3. Archive-expansion prohibition on magic bytes BEFORE decode/decompression
        archive_magic = detect_compressed_archive_magic(raw_bytes)
        if archive_magic is not None:
            raise _reject(
                SourceAdmissionRejectionCode.ARCHIVE_EXPANSION_FORBIDDEN,
                archive_magic,
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )

        # 4. Strict encoding, BOM, NUL, bare-CR, line/scalar/buffer ceilings
        if raw_bytes.startswith(b"\xef\xbb\xbf"):
            raise _reject(
                SourceAdmissionRejectionCode.UTF8_BOM_FORBIDDEN,
                "SOURCE_UTF8_BOM_FORBIDDEN",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )
        if b"\x00" in raw_bytes:
            raise _reject(
                SourceAdmissionRejectionCode.BINARY_OR_NUL_FORBIDDEN,
                "SOURCE_NUL_BYTE_FORBIDDEN",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )

        try:
            decoded = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise _reject(
                SourceAdmissionRejectionCode.INVALID_UTF8_ENCODING,
                "SOURCE_INVALID_UTF8",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            ) from exc

        if len(decoded) > MAX_DECODED_CODEPOINTS:
            raise _reject(
                SourceAdmissionRejectionCode.SCALAR_LIMIT_EXCEEDED,
                "DECODED_SCALARS_EXCEEDED",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )

        lf_text = decoded.replace("\r\n", "\n")
        if "\r" in lf_text:
            raise _reject(
                SourceAdmissionRejectionCode.BARE_CR_OR_CONTROL_FORBIDDEN,
                "BARE_CR_FORBIDDEN",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )

        raw_lines = lf_text.split("\n")
        if len(raw_lines) > MAX_RAW_LINES:
            raise _reject(
                SourceAdmissionRejectionCode.LINE_COUNT_LIMIT_EXCEEDED,
                "RAW_LINE_COUNT_EXCEEDED",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )
        for line in raw_lines:
            if len(line) > MAX_RAW_LINE_CODEPOINTS:
                raise _reject(
                    SourceAdmissionRejectionCode.LINE_LENGTH_LIMIT_EXCEEDED,
                    "RAW_LINE_CODEPOINTS_EXCEEDED",
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                )

        nfc_probe = unicodedata.normalize("NFC", lf_text)
        if len(nfc_probe.encode("utf-8")) > MAX_NORMALIZATION_BUFFER_BYTES:
            raise _reject(
                SourceAdmissionRejectionCode.DOCUMENT_BYTES_LIMIT_EXCEEDED,
                "NORMALIZATION_BUFFER_EXCEEDED",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )

        # 5. Mandatory inherited 2-stage normalization & secret/PII quarantine screening
        disp, reason, canonical_text = normalize_and_screen_source_text(
            raw_bytes, self._policy
        )
        if disp != RedactionDisposition.ACCEPT_CANONICAL_TEXT or canonical_text is None:
            mapped_code = self._map_redaction_reason(reason)
            raise _reject(
                mapped_code,
                reason,
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )

        # 5b. Deterministic policy-configured simple PII replacement + mandatory re-screen (D65-04 / KB65-04-04)
        redacted_multiline, pii_replacements = _apply_deterministic_pii_redaction(
            nfc_probe,
            families=self._policy.redaction.additional_pii_families,
            scalar=self._policy.redaction.simple_reviewed_pii_scalar_replacement,
        )
        if pii_replacements > 0:
            disp2, reason2, canonical_rescreened = normalize_and_screen_source_text(
                redacted_multiline, self._policy
            )
            if (
                disp2 != RedactionDisposition.ACCEPT_CANONICAL_TEXT
                or canonical_rescreened is None
            ):
                mapped_code2 = self._map_redaction_reason(reason2)
                raise _reject(
                    mapped_code2,
                    reason2,
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                )
            _, residual_pii = _apply_deterministic_pii_redaction(
                canonical_rescreened,
                families=self._policy.redaction.additional_pii_families,
                scalar=self._policy.redaction.simple_reviewed_pii_scalar_replacement,
            )
            if residual_pii > 0:
                raise _reject(
                    SourceAdmissionRejectionCode.UNSAFE_OR_SECRET_CONTENT,
                    "PII_REDACTION_RESIDUAL_DETECTED",
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                )
            canonical_text = canonical_rescreened

        sanitized_bytes = canonical_text.encode("utf-8")
        if len(sanitized_bytes) > max_doc_bytes:
            raise _reject(
                SourceAdmissionRejectionCode.DOCUMENT_BYTES_LIMIT_EXCEEDED,
                "SANITIZED_BYTES_EXCEEDED",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )

        canonical_sha = compute_content_sha256(sanitized_bytes)

        # Verify optional operator manifest hash pins
        if (
            entry.expected_raw_source_sha256 is not None
            and raw_sha != entry.expected_raw_source_sha256
        ):
            raise _reject(
                SourceAdmissionRejectionCode.RAW_HASH_MISMATCH,
                "EXPECTED_RAW_SHA256_MISMATCH",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )
        if (
            entry.expected_canonical_content_sha256 is not None
            and canonical_sha != entry.expected_canonical_content_sha256
        ):
            raise _reject(
                SourceAdmissionRejectionCode.CANONICAL_HASH_MISMATCH,
                "EXPECTED_CANONICAL_SHA256_MISMATCH",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )

        # 6. Derive canonical UUIDv5 identities & validate Layer 1 contracts
        try:
            source_id = derive_knowledge_source_id(
                authority.trusted_tenant_id, entry.source_type.value, src_key
            )
            doc_rev_id = derive_document_revision_id(
                source_id, entry.source_revision, canonical_sha, self._red_fp
            )
            source_contract = KnowledgeSourceContract(
                source_id=source_id,
                tenant_id=authority.trusted_tenant_id,
                source_type=entry.source_type,
                canonical_source_key=src_key,
                title=entry.title,
                is_deleted=False,
                deleted_at=None,
                created_at=entry.created_at_utc,
                updated_at=entry.available_at_utc,
            )
            doc_rev_contract = KnowledgeDocumentRevisionContract(
                document_revision_id=doc_rev_id,
                tenant_id=authority.trusted_tenant_id,
                source_id=source_id,
                source_revision=entry.source_revision,
                content_sha256=canonical_sha,
                redaction_policy_fingerprint=self._red_fp,
                byte_length=len(sanitized_bytes),
                tokenizer_revision=PINNED_BGE_M3_REVISION,
                created_at=entry.created_at_utc,
            )
        except Exception as exc:
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "LAYER1_CONTRACT_VALIDATION_FAILED",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            ) from exc

        # 7. Four-surface truth isolation screening (metadata + sanitized body)
        runtime_doc_metadata: dict[str, Any] = {
            "source_id": str(source_id),
            "document_revision_id": str(doc_rev_id),
            "source_ref": src_key,
            "tenant_id": str(authority.trusted_tenant_id),
            "source_type": entry.source_type.value,
            "evidence_authority": EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value,
            "title": entry.title,
            "revision_tag": entry.source_revision,
            "section_path": entry.section_path,
            "created_at_utc": _fmt_utc_z(entry.created_at_utc),
            "reviewed_at_utc": _fmt_utc_z(entry.reviewed_at_utc),
            "available_at_utc": _fmt_utc_z(entry.available_at_utc),
            "canonical_sanitized_sha256": canonical_sha,
            "canonical_byte_size": len(sanitized_bytes),
        }
        if entry.resolved_at_utc is not None:
            runtime_doc_metadata["resolved_at_utc"] = _fmt_utc_z(entry.resolved_at_utc)
        if entry.valid_from_utc is not None and entry.valid_until_utc is not None:
            runtime_doc_metadata["valid_from_utc"] = _fmt_utc_z(entry.valid_from_utc)
            runtime_doc_metadata["valid_until_utc"] = _fmt_utc_z(entry.valid_until_utc)

        try:
            if len(sanitized_bytes) <= MAX_SCALAR_TEXT_BYTES:
                runtime_doc_payload = dict(runtime_doc_metadata)
                runtime_doc_payload["canonical_text"] = canonical_text
                clean_scan = assert_clean_runtime_document(
                    runtime_doc_payload, require_historical_authority=True
                )
                if not clean_scan.searchable_content_admitted:
                    raise _reject(
                        SourceAdmissionRejectionCode.TRUTH_ISOLATION_VIOLATION,
                        "TRUTH_ISOLATION_NOT_ADMITTED",
                        entry_index=entry_index,
                        source_key=src_key,
                        raw_sha256=raw_sha,
                    )
            else:
                meta_scan = assert_clean_runtime_document(
                    runtime_doc_metadata, require_historical_authority=True
                )
                if not meta_scan.searchable_content_admitted:
                    raise _reject(
                        SourceAdmissionRejectionCode.TRUTH_ISOLATION_VIOLATION,
                        "TRUTH_ISOLATION_NOT_ADMITTED",
                        entry_index=entry_index,
                        source_key=src_key,
                        raw_sha256=raw_sha,
                    )
                # Sweep >64 KiB canonical text in overlapping <=48 KiB UTF-8 windows
                # (12,000 codepoints, 4,000-codepoint overlap) so no canary, instruction,
                # or encoded carrier can straddle a scalar scan boundary.
                window_cp = 12_000
                step_cp = 8_000
                text_len = len(canonical_text)
                pos = 0
                while pos < text_len:
                    window = canonical_text[pos : pos + window_cp]
                    text_scan = scan_for_truth_canaries_and_fault_instructions(
                        {"canonical_text": window},
                        surface=RuntimeSurface.DOCUMENT_TEXT,
                        allowed_top_level_keys=frozenset({"canonical_text"}),
                        source_id=source_id,
                        document_revision_id=doc_rev_id,
                        evidence_authority=EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY,
                    )
                    if text_scan.violation_records:
                        raise TruthIsolationViolation(text_scan.violation_records[0])
                    if pos + window_cp >= text_len:
                        break
                    pos += step_cp
        except TruthIsolationViolation as exc:
            reason_val = exc.quarantine_record.reason_code.value
            rej_code = (
                SourceAdmissionRejectionCode.UNSAFE_OR_SECRET_CONTENT
                if reason_val == "UNSAFE_OR_EXECUTABLE_TEXT"
                else SourceAdmissionRejectionCode.TRUTH_ISOLATION_VIOLATION
            )
            raise _reject(
                rej_code,
                reason_val,
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            ) from exc

        # 8. Compute KB65/1 review decision, metadata, source evidence & 16-key canonical receipt
        created_s = _fmt_utc_z(entry.created_at_utc)
        reviewed_s = _fmt_utc_z(entry.reviewed_at_utc)
        available_s = _fmt_utc_z(entry.available_at_utc)
        resolved_s = (
            _fmt_utc_z(entry.resolved_at_utc)
            if entry.resolved_at_utc is not None
            else None
        )
        valid_from_s = (
            _fmt_utc_z(entry.valid_from_utc)
            if entry.valid_from_utc is not None
            else None
        )
        valid_until_s = (
            _fmt_utc_z(entry.valid_until_utc)
            if entry.valid_until_utc is not None
            else None
        )

        review_decision_sha = _kb65_hash(
            "review-decision",
            [
                rr.review_id,
                rr.reviewer_id,
                reviewed_s,
                rr.review_decision,
                entry.source_type.value,
                src_key,
                entry.source_revision,
                raw_sha,
                canonical_sha,
            ],
        )
        if (
            rr.review_decision_sha256 is not None
            and rr.review_decision_sha256 != review_decision_sha
        ):
            raise _reject(
                SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID,
                "REVIEW_DECISION_SHA256_MISMATCH",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )

        metadata_sha = _kb65_hash(
            "metadata",
            [
                entry.title,
                created_s,
                reviewed_s,
                available_s,
                resolved_s,
                valid_from_s,
                valid_until_s,
                entry.section_path,
            ],
        )
        source_evidence_sha = _kb65_hash(
            "source",
            [
                str(authority.trusted_tenant_id),
                str(source_id),
                str(doc_rev_id),
                raw_sha,
                canonical_sha,
                authority.review_register_sha256,
                review_decision_sha,
                self._red_fp,
                created_s,
                reviewed_s,
                available_s,
                resolved_s,
                valid_from_s,
                valid_until_s,
            ],
        )
        receipt_obj: dict[str, Any] = {
            "available_at_utc": available_s,
            "content_sha256": canonical_sha,
            "created_at_utc": created_s,
            "document_revision_id": str(doc_rev_id),
            "eligibility_evidence_sha256": source_evidence_sha,
            "evidence_authority": EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value,
            "knowledge_policy_fingerprint": self._kp_fp,
            "redaction_policy_fingerprint": self._red_fp,
            "resolved_at_utc": resolved_s,
            "reviewed_at_utc": reviewed_s,
            "schema_version": SOURCE_ELIGIBILITY_RECEIPT_SCHEMA,
            "source_id": str(source_id),
            "source_revision": entry.source_revision,
            "tenant_id": str(authority.trusted_tenant_id),
            "valid_from_utc": valid_from_s,
            "valid_until_utc": valid_until_s,
        }
        receipt_bytes = _codec_k_bytes(receipt_obj)
        receipt_sha = hashlib.sha256(receipt_bytes).hexdigest()

        try:
            validate_source_eligibility_receipt(
                receipt_bytes=receipt_bytes,
                receipt_sha256=receipt_sha,
                contract=doc_rev_contract,
                knowledge_policy_fingerprint=self._kp_fp,
                reviewed_at=entry.reviewed_at_utc,
                available_at=entry.available_at_utc,
                resolved_at=entry.resolved_at_utc,
                valid_from=entry.valid_from_utc,
                valid_until=entry.valid_until_utc,
            )
        except KnowledgeProvenanceError as exc:
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "SOURCE_ELIGIBILITY_RECEIPT_VALIDATION_FAILED",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            ) from exc

        return AdmittedSourceUnit(
            relative_file=rel_file,
            source_contract=source_contract,
            document_revision_contract=doc_rev_contract,
            canonical_text=canonical_text,
            sanitized_content_bytes=sanitized_bytes,
            raw_source_sha256=raw_sha,
            raw_source_byte_length=read_res.byte_length,
            canonical_content_sha256=canonical_sha,
            canonical_byte_length=len(sanitized_bytes),
            canonical_codepoint_length=len(canonical_text),
            canonical_metadata_sha256=metadata_sha,
            section_path=entry.section_path,
            reviewed_at_utc=entry.reviewed_at_utc,
            available_at_utc=entry.available_at_utc,
            resolved_at_utc=entry.resolved_at_utc,
            valid_from_utc=entry.valid_from_utc,
            valid_until_utc=entry.valid_until_utc,
            review_id=rr.review_id,
            reviewer_id=rr.reviewer_id,
            review_decision_sha256=review_decision_sha,
            eligibility_evidence_sha256=source_evidence_sha,
            eligibility_receipt_bytes=receipt_bytes,
            eligibility_receipt_sha256=receipt_sha,
        )

    def _validate_temporal_and_freshness(
        self,
        entry: SourceManifestEntryInput,
        *,
        cutoff: datetime,
        live_clock: datetime,
        enforce_live_runbook_freshness: bool,
        entry_index: int | None,
    ) -> None:
        src_key = entry.canonical_source_key
        if not (
            entry.created_at_utc <= entry.reviewed_at_utc <= entry.available_at_utc
        ):
            raise _reject(
                SourceAdmissionRejectionCode.TEMPORAL_CUTOFF_VIOLATION,
                "TIMESTAMP_ORDER_VIOLATED",
                entry_index=entry_index,
                source_key=src_key,
            )
        if entry.available_at_utc > cutoff:
            raise _reject(
                SourceAdmissionRejectionCode.TEMPORAL_CUTOFF_VIOLATION,
                "POST_CUTOFF_AVAILABILITY",
                entry_index=entry_index,
                source_key=src_key,
            )
        if (entry.valid_from_utc is None) != (entry.valid_until_utc is None):
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "PARTIAL_VALIDITY_WINDOW",
                entry_index=entry_index,
                source_key=src_key,
            )
        if (
            entry.valid_from_utc is not None
            and entry.valid_until_utc is not None
            and entry.valid_from_utc > entry.valid_until_utc
        ):
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "REVERSED_VALIDITY_WINDOW",
                entry_index=entry_index,
                source_key=src_key,
            )

        if entry.source_type == KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM:
            if entry.resolved_at_utc is None:
                raise _reject(
                    SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                    "POSTMORTEM_MISSING_RESOLVED_AT",
                    entry_index=entry_index,
                    source_key=src_key,
                )
            if not (
                entry.created_at_utc <= entry.resolved_at_utc <= entry.available_at_utc
            ):
                raise _reject(
                    SourceAdmissionRejectionCode.TEMPORAL_CUTOFF_VIOLATION,
                    "POSTMORTEM_RESOLVED_AT_OUT_OF_ORDER",
                    entry_index=entry_index,
                    source_key=src_key,
                )
            if entry.resolved_at_utc >= cutoff:
                raise _reject(
                    SourceAdmissionRejectionCode.TEMPORAL_CUTOFF_VIOLATION,
                    "FUTURE_OR_AT_CUTOFF_RESOLUTION",
                    entry_index=entry_index,
                    source_key=src_key,
                )

        try:
            assert_temporal_causality_no_future_resolution(
                source_type=entry.source_type,
                created_at_utc=entry.created_at_utc,
                reviewed_at_utc=entry.reviewed_at_utc,
                available_at_utc=entry.available_at_utc,
                corpus_availability_cutoff_utc=cutoff,
                resolved_at_utc=entry.resolved_at_utc,
                valid_from_utc=entry.valid_from_utc,
                valid_until_utc=entry.valid_until_utc,
            )
        except TruthIsolationViolation as exc:
            rsn = exc.quarantine_record.reason_code.value
            code = (
                SourceAdmissionRejectionCode.RUNBOOK_EXPIRED_OR_STALE
                if rsn == "EXPIRED_OR_INACTIVE_SOURCE"
                else SourceAdmissionRejectionCode.TEMPORAL_CUTOFF_VIOLATION
            )
            raise _reject(
                code, rsn, entry_index=entry_index, source_key=src_key
            ) from exc

        if entry.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK:
            vf = entry.valid_from_utc
            vu = entry.valid_until_utc
            if vf is None or vu is None or not (vf <= cutoff <= vu):
                raise _reject(
                    SourceAdmissionRejectionCode.RUNBOOK_EXPIRED_OR_STALE,
                    "RUNBOOK_OUTSIDE_CUTOFF_VALIDITY",
                    entry_index=entry_index,
                    source_key=src_key,
                )
            max_age = timedelta(
                days=min(
                    MAX_RUNBOOK_REVIEW_AGE_DAYS,
                    self._policy.freshness.max_runbook_review_age_days,
                )
            )
            if (cutoff - entry.reviewed_at_utc) > max_age:
                raise _reject(
                    SourceAdmissionRejectionCode.RUNBOOK_EXPIRED_OR_STALE,
                    "RUNBOOK_REVIEW_AGE_EXCEEDED_AT_CUTOFF",
                    entry_index=entry_index,
                    source_key=src_key,
                )
            if enforce_live_runbook_freshness:
                min_buffer = timedelta(seconds=LIVE_RUNBOOK_VALIDITY_BUFFER_SECONDS)
                if not (vf <= live_clock) or (vu - live_clock) < min_buffer:
                    raise _reject(
                        SourceAdmissionRejectionCode.RUNBOOK_EXPIRED_OR_STALE,
                        "RUNBOOK_EXPIRED_AT_LIVE_CLOCK",
                        entry_index=entry_index,
                        source_key=src_key,
                    )
                if (live_clock - entry.reviewed_at_utc) > max_age:
                    raise _reject(
                        SourceAdmissionRejectionCode.RUNBOOK_EXPIRED_OR_STALE,
                        "RUNBOOK_REVIEW_AGE_EXCEEDED_AT_LIVE_CLOCK",
                        entry_index=entry_index,
                        source_key=src_key,
                    )

    @staticmethod
    def _map_redaction_reason(reason: str) -> SourceAdmissionRejectionCode:
        mapping = {
            "EMPTY_SOURCE": SourceAdmissionRejectionCode.EMPTY_SOURCE,
            "DOCUMENT_BYTES_LIMIT_EXCEEDED": SourceAdmissionRejectionCode.DOCUMENT_BYTES_LIMIT_EXCEEDED,
            "UTF8_BOM_FORBIDDEN": SourceAdmissionRejectionCode.UTF8_BOM_FORBIDDEN,
            "INVALID_UTF8_ENCODING": SourceAdmissionRejectionCode.INVALID_UTF8_ENCODING,
            "FORBIDDEN_CONTROL": SourceAdmissionRejectionCode.BARE_CR_OR_CONTROL_FORBIDDEN,
        }
        return mapping.get(
            reason, SourceAdmissionRejectionCode.UNSAFE_OR_SECRET_CONTENT
        )


# ============================================================================
# TASK 6.5-CH1: CANONICAL CHUNKING, TOKENIZER PORT, PROVENANCE LEDGER & CITATIONS
# ============================================================================


class ChunkBoundaryRuleApplied(StrEnum):
    """Closed deterministic D65-05 chunk boundary rule classification."""

    FULL_REMAINDER_FITS = "FULL_REMAINDER_FITS"
    PREFERRED_FINAL_QUARTER_ASCII_SPACE = "PREFERRED_FINAL_QUARTER_ASCII_SPACE"
    FALLBACK_GREATEST_FITTING_TOKEN_BOUNDARY = (
        "FALLBACK_GREATEST_FITTING_TOKEN_BOUNDARY"
    )


@dataclass(frozen=True, slots=True)
class TokenSpan:
    """Single content token bound to zero-based half-open Unicode codepoint offsets."""

    token_id: int
    char_start: int
    char_end: int


@dataclass(frozen=True, slots=True)
class TokenizationResult:
    """Ordered sequence of content token spans with specials/padding/truncation disabled."""

    tokens: tuple[TokenSpan, ...]


class TokenizerPort(Protocol):
    """Typed tokenizer port for offline D65-05 canonical chunking (zero network egress)."""

    @property
    def tokenizer_id(self) -> str: ...

    @property
    def tokenizer_revision(self) -> str: ...

    @property
    def tokenizer_json_sha256(self) -> str: ...

    @property
    def bos_token_id(self) -> int: ...

    @property
    def eos_token_id(self) -> int: ...

    def encode_content_with_offsets(
        self, canonical_text: str
    ) -> TokenizationResult: ...

    def encode_window_with_specials(self, chunk_text: str) -> tuple[int, ...]: ...


class DeterministicWhitespaceReferenceTokenizer:
    """Frozen Task 6.5-F1-R1 reference tokenizer oracle (`deterministic_whitespace_reference_tokenizer/1.0`).

    Produces deterministic non-special token IDs and exact zero-based Unicode
    codepoint offsets over canonical single-line NFC text, with exact `[0, ..., 2]`
    special-token envelope round-trip verification.
    """

    def __init__(
        self,
        *,
        tokenizer_revision: str = PINNED_BGE_M3_REVISION,
        tokenizer_json_sha256: str = PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
        bos_token_id: int = DEFAULT_SPECIAL_TOKEN_ENVELOPE[0],
        eos_token_id: int = DEFAULT_SPECIAL_TOKEN_ENVELOPE[1],
    ) -> None:
        self._tokenizer_id = REFERENCE_ORACLE_TOKENIZER_ID
        self._tokenizer_revision = tokenizer_revision
        self._tokenizer_json_sha256 = tokenizer_json_sha256
        self._bos_token_id = bos_token_id
        self._eos_token_id = eos_token_id

    @property
    def tokenizer_id(self) -> str:
        return self._tokenizer_id

    @property
    def tokenizer_revision(self) -> str:
        return self._tokenizer_revision

    @property
    def tokenizer_json_sha256(self) -> str:
        return self._tokenizer_json_sha256

    @property
    def bos_token_id(self) -> int:
        return self._bos_token_id

    @property
    def eos_token_id(self) -> int:
        return self._eos_token_id

    @staticmethod
    def _token_id_for_surface(surface: str) -> int:
        digest = hashlib.sha256(surface.encode("utf-8")).digest()
        return 10 + (int.from_bytes(digest[:4], "big") % 200_000)

    def encode_content_with_offsets(self, canonical_text: str) -> TokenizationResult:
        if type(canonical_text) is not str or not canonical_text:  # noqa: E721
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "EMPTY_OR_NON_STRING_TOKENIZER_INPUT",
            )
        spans: list[TokenSpan] = []
        n = len(canonical_text)
        i = 0
        while i < n:
            while i < n and canonical_text[i] == " ":
                i += 1
            if i >= n:
                break
            start = i
            while i < n and canonical_text[i] != " ":
                i += 1
            surface = canonical_text[start:i]
            spans.append(
                TokenSpan(
                    token_id=self._token_id_for_surface(surface),
                    char_start=start,
                    char_end=i,
                )
            )
        return TokenizationResult(tokens=tuple(spans))

    def encode_window_with_specials(self, chunk_text: str) -> tuple[int, ...]:
        res = self.encode_content_with_offsets(chunk_text)
        return (
            self._bos_token_id,
            *(t.token_id for t in res.tokens),
            self._eos_token_id,
        )


class OfflineBgeM3TokenizerAdapter:
    """Lazy offline adapter for pinned BAAI/bge-m3 root `tokenizer.json` (qualified in E1).

    Verifies the exact local file SHA-256 against `PINNED_BGE_M3_TOKENIZER_JSON_SHA256`
    BEFORE lazy-importing `tokenizers` via `importlib.import_module`. Never performs
    network downloads, remote code execution, or import-time dependency loading.
    """

    def __init__(
        self,
        tokenizer_json_path: Path,
        *,
        expected_sha256: str = PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
        tokenizer_revision: str = PINNED_BGE_M3_REVISION,
        bos_token_id: int = DEFAULT_SPECIAL_TOKEN_ENVELOPE[0],
        eos_token_id: int = DEFAULT_SPECIAL_TOKEN_ENVELOPE[1],
        max_bytes: int = MAX_OFFLINE_TOKENIZER_JSON_BYTES,
    ) -> None:
        if not isinstance(tokenizer_json_path, Path) or not tokenizer_json_path.name:
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "OFFLINE_TOKENIZER_JSON_MISSING",
            )
        if (
            isinstance(max_bytes, bool)
            or not isinstance(max_bytes, int)
            or not (1 <= max_bytes <= MAX_OFFLINE_TOKENIZER_JSON_BYTES)
        ):
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "INVALID_OFFLINE_TOKENIZER_MAX_BYTES",
            )
        parent_dir = tokenizer_json_path.parent
        file_name = tokenizer_json_path.name
        try:
            if sys.platform == "win32":
                read_res = _win_read_regular_file(
                    parent_dir, file_name, max_bytes=max_bytes
                )
            else:
                read_res = _posix_read_regular_file(
                    parent_dir, file_name, max_bytes=max_bytes
                )
        except SourceAdmissionError as exc:
            if exc.record.rejection_code in {
                SourceAdmissionRejectionCode.MISSING_FILE,
                SourceAdmissionRejectionCode.INVALID_ROOT_HANDLE,
            }:
                raise _reject(
                    SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                    "OFFLINE_TOKENIZER_JSON_MISSING",
                ) from exc
            raise
        actual_sha = read_res.raw_sha256
        if actual_sha != expected_sha256:
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "TOKENIZER_JSON_SHA256_MISMATCH",
            )
        try:
            tk_mod = importlib.import_module("tokenizers")
        except ImportError as exc:
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "TOKENIZERS_PACKAGE_NOT_INSTALLED_DEFERRED_TO_E1",
            ) from exc
        tokenizer_cls = getattr(tk_mod, "Tokenizer", None)
        if tokenizer_cls is None:
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "TOKENIZERS_CLASS_UNAVAILABLE",
            )
        tok = tokenizer_cls.from_file(str(tokenizer_json_path))
        tok.no_truncation()
        tok.no_padding()
        self._tokenizer: Any = tok
        self._tokenizer_id = f"BAAI/bge-m3@{tokenizer_revision}:tokenizer.json"
        self._tokenizer_revision = tokenizer_revision
        self._tokenizer_json_sha256 = actual_sha
        self._bos_token_id = bos_token_id
        self._eos_token_id = eos_token_id

    @property
    def tokenizer_id(self) -> str:
        return self._tokenizer_id

    @property
    def tokenizer_revision(self) -> str:
        return self._tokenizer_revision

    @property
    def tokenizer_json_sha256(self) -> str:
        return self._tokenizer_json_sha256

    @property
    def bos_token_id(self) -> int:
        return self._bos_token_id

    @property
    def eos_token_id(self) -> int:
        return self._eos_token_id

    @property
    def allows_sentencepiece_space_token(self) -> bool:
        """SentencePiece BGE-M3 emits standalone single-space `▁` tokens before emoji/digits."""
        return True

    def encode_content_with_offsets(self, canonical_text: str) -> TokenizationResult:
        enc = self._tokenizer.encode(canonical_text, add_special_tokens=False)
        ids = enc.ids
        offsets = enc.offsets
        if len(ids) != len(offsets):
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "TOKENIZER_IDS_OFFSETS_LENGTH_MISMATCH",
            )
        spans = tuple(
            TokenSpan(token_id=int(tid), char_start=int(cs), char_end=int(ce))
            for tid, (cs, ce) in zip(ids, offsets, strict=True)
        )
        return TokenizationResult(tokens=spans)

    def encode_window_with_specials(self, chunk_text: str) -> tuple[int, ...]:
        enc = self._tokenizer.encode(chunk_text, add_special_tokens=True)
        return tuple(int(tid) for tid in enc.ids)


@dataclass(frozen=True, slots=True)
class ProvenanceChunkRecord:
    """Contract-verified canonical chunk bound to its D65-05 window & tokenizer coordinates."""

    chunk_contract: KnowledgeChunkContract
    boundary_rule_applied: ChunkBoundaryRuleApplied
    content_token_start: int
    content_token_end: int
    content_token_count: int
    chunk_utf8_bytes: int
    chunk_codepoint_length: int
    tokenizer_id: str
    tokenizer_json_sha256: str


@dataclass(frozen=True, slots=True)
class ChunkedDocumentUnit:
    """Single admitted document bound to its complete ordered canonical chunks."""

    admitted_unit: AdmittedSourceUnit
    chunks: tuple[ProvenanceChunkRecord, ...]
    total_chunk_utf8_bytes: int
    combined_document_and_chunk_bytes: int


@dataclass(frozen=True, slots=True)
class SourceChunkProvenanceEntry:
    """Immutable source-to-chunk provenance ledger row binding raw, canonical, and chunk digests."""

    tenant_id: UUID
    source_id: UUID
    document_revision_id: UUID
    chunk_id: UUID
    source_type: KnowledgeSourceType
    canonical_source_key: str
    source_revision: str
    relative_file: str
    raw_source_sha256: str
    canonical_content_sha256: str
    chunk_text_sha256: str
    section_path: str | None
    chunk_index: int
    char_start: int
    char_end: int
    token_count: int
    content_token_count: int
    boundary_rule_applied: ChunkBoundaryRuleApplied
    chunk_policy_fingerprint: str
    tokenizer_id: str
    tokenizer_revision: str
    tokenizer_json_sha256: str
    embedding_revision: str
    eligibility_receipt_sha256: str


@dataclass(frozen=True, slots=True)
class SourceToChunkProvenanceLedger:
    """Deterministic, reorder-invariant source-to-chunk provenance ledger for an admitted batch."""

    schema_version: Literal["phase6-kb65-source-chunk-ledger/1.0"]
    tenant_id: UUID
    manifest_sha256: str
    availability_cutoff_utc: datetime
    knowledge_policy_fingerprint: str
    redaction_policy_fingerprint: str
    chunk_policy_fingerprint: str
    tokenizer_id: str
    tokenizer_revision: str
    tokenizer_json_sha256: str
    explicit_empty: bool
    document_count: int
    chunk_count: int
    total_document_canonical_bytes: int
    total_chunk_utf8_bytes: int
    combined_corpus_bytes: int
    chunked_documents: tuple[ChunkedDocumentUnit, ...]
    entries: tuple[SourceChunkProvenanceEntry, ...]
    ordered_document_revision_ids: tuple[UUID, ...]
    ordered_chunk_ids: tuple[UUID, ...]
    ledger_sha256: str


def compute_vector_content_id(
    *,
    tenant_id: UUID,
    chunk_id: UUID,
    chunk_text_sha256: str,
    embedding_artifact_sha256: str,
    index_config_fingerprint: str,
) -> str:
    """Compute portable KB65/1 vector content digest matching frozen Task 6.5-F1-R1 oracles."""
    if type(tenant_id) is not UUID or type(chunk_id) is not UUID:  # noqa: E721
        raise _reject(
            SourceAdmissionRejectionCode.PROVENANCE_INVALID,
            "VECTOR_CONTENT_ID_UUID_REQUIRED",
        )
    _require_sha256_hex(
        chunk_text_sha256,
        "INVALID_CHUNK_TEXT_SHA256",
        code=SourceAdmissionRejectionCode.PROVENANCE_INVALID,
    )
    _require_sha256_hex(
        embedding_artifact_sha256,
        "INVALID_EMBEDDING_ARTIFACT_SHA256",
        code=SourceAdmissionRejectionCode.PROVENANCE_INVALID,
    )
    _require_sha256_hex(
        index_config_fingerprint,
        "INVALID_INDEX_CONFIG_FINGERPRINT",
        code=SourceAdmissionRejectionCode.PROVENANCE_INVALID,
    )
    return _kb65_hash(
        "vector",
        [
            str(tenant_id),
            str(chunk_id),
            chunk_text_sha256,
            embedding_artifact_sha256,
            index_config_fingerprint,
        ],
    )


def build_verified_chunk_citation(
    *,
    admitted_unit: AdmittedSourceUnit,
    chunk_record: ProvenanceChunkRecord,
    corpus_generation: CorpusGenerationContract,
    excerpt: str,
) -> KnowledgeCitationContract:
    """Construct and cryptographically verify a HISTORICAL_ANALOGY citation bound to its chunk.

    Enforces:
    - Chunk text equals exact canonical source slice `canonical_text[char_start:char_end]`.
    - Excerpt is a non-empty exact substring of `chunk_contract.chunk_text`.
    - Citation offsets equal the enclosing chunk's `char_start` and `char_end`.
    - Full Layer 1 `verify_citation_binding(...)` check against ACTIVE `corpus_generation`.
    """
    if type(excerpt) is not str or not excerpt:  # noqa: E721
        raise _reject(
            SourceAdmissionRejectionCode.CITATION_BINDING_INVALID,
            "EMPTY_OR_NON_STRING_EXCERPT",
        )
    chk = chunk_record.chunk_contract
    src = admitted_unit.source_contract
    rev = admitted_unit.document_revision_contract

    canonical_slice = admitted_unit.canonical_text[chk.char_start : chk.char_end]
    if canonical_slice != chk.chunk_text:
        raise _reject(
            SourceAdmissionRejectionCode.CITATION_BINDING_INVALID,
            "CHUNK_TEXT_MISMATCHES_CANONICAL_SOURCE_SLICE",
            source_key=src.canonical_source_key,
            raw_sha256=admitted_unit.raw_source_sha256,
        )
    if excerpt not in chk.chunk_text:
        raise _reject(
            SourceAdmissionRejectionCode.CITATION_BINDING_INVALID,
            "EXCERPT_NOT_SUBSTRING_OF_CHUNK",
            source_key=src.canonical_source_key,
            raw_sha256=admitted_unit.raw_source_sha256,
        )
    try:
        citation = KnowledgeCitationContract(
            tenant_id=src.tenant_id,
            corpus_generation_id=corpus_generation.corpus_generation_id,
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
            excerpt=excerpt,
            evidence_authority="HISTORICAL_ANALOGY",
        )
        verify_citation_binding(
            citation,
            source=src,
            document_revision=rev,
            chunk=chk,
            corpus_generation=corpus_generation,
        )
    except (KnowledgeBindingError, ValueError) as exc:
        raise _reject(
            SourceAdmissionRejectionCode.CITATION_BINDING_INVALID,
            "CITATION_BINDING_VERIFICATION_FAILED",
            source_key=src.canonical_source_key,
            raw_sha256=admitted_unit.raw_source_sha256,
        ) from exc
    return citation


class CanonicalChunkingAdapter:
    """Deterministic D65-05 canonical chunking & source-to-chunk provenance adapter (Task 6.5-CH1).

    Consumes ONLY sanitized `AdmittedSourceUnit`s (never raw unscreened text),
    enforces exact Unicode codepoint offsets, `[ceil(3N/4), N]` final-quarter
    ASCII-space tie-breaking, exact slice round-trip retokenization, strict
    forward progress > overlap, per-document/per-generation chunk & combined-byte
    caps, post-slice safety/truth-isolation re-screening, and reorder-invariant
    provenance ledger sealing.
    """

    def __init__(
        self,
        *,
        policy: KnowledgePolicyConfig | None = None,
        tokenizer: TokenizerPort | None = None,
    ) -> None:
        self._policy = (
            default_knowledge_policy_config()
            if policy is None
            else validate_knowledge_policy_before_execution(policy)
        )
        self._kp_fp = compute_knowledge_policy_fingerprint(self._policy)
        self._red_fp = compute_redaction_policy_fingerprint(self._policy)
        self._chk_fp = compute_chunk_policy_fingerprint(self._policy)
        self._tokenizer: TokenizerPort = (
            DeterministicWhitespaceReferenceTokenizer(
                tokenizer_revision=self._policy.chunking.tokenizer_revision,
                tokenizer_json_sha256=self._policy.chunking.tokenizer_json_sha256,
            )
            if tokenizer is None
            else tokenizer
        )
        self._validate_tokenizer_pins(self._tokenizer)

    @property
    def policy(self) -> KnowledgePolicyConfig:
        return self._policy

    @property
    def tokenizer(self) -> TokenizerPort:
        return self._tokenizer

    @property
    def chunk_policy_fingerprint(self) -> str:
        return self._chk_fp

    def _validate_tokenizer_pins(self, tokenizer: TokenizerPort) -> None:
        if (
            type(tokenizer.tokenizer_id) is not str  # noqa: E721
            or not tokenizer.tokenizer_id.strip()
        ):
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "TOKENIZER_ID_INVALID",
            )
        if tokenizer.tokenizer_revision != self._policy.chunking.tokenizer_revision:
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "TOKENIZER_REVISION_MISMATCH",
            )
        if (
            tokenizer.tokenizer_json_sha256
            != self._policy.chunking.tokenizer_json_sha256
        ):
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "TOKENIZER_JSON_SHA256_MISMATCH",
            )
        if (
            type(tokenizer.bos_token_id) is not int  # noqa: E721
            or type(tokenizer.eos_token_id) is not int  # noqa: E721
            or (tokenizer.bos_token_id, tokenizer.eos_token_id)
            != DEFAULT_SPECIAL_TOKEN_ENVELOPE
        ):
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "TOKENIZER_SPECIAL_ENVELOPE_MISMATCH",
            )

    def _validate_token_spans(
        self,
        canonical_text: str,
        res: TokenizationResult,
        *,
        source_key: str,
        raw_sha256: str,
    ) -> tuple[TokenSpan, ...]:
        if not isinstance(res, TokenizationResult) or not res.tokens:
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "EMPTY_TOKEN_STREAM",
                source_key=source_key,
                raw_sha256=raw_sha256,
            )
        text_len = len(canonical_text)
        allow_sp_space = bool(
            getattr(self._tokenizer, "allows_sentencepiece_space_token", False)
        )
        prev_end = 0
        for tok in res.tokens:
            if (
                not isinstance(tok, TokenSpan)
                or type(tok.token_id) is not int  # noqa: E721
                or type(tok.char_start) is not int  # noqa: E721
                or type(tok.char_end) is not int  # noqa: E721
            ):
                raise _reject(
                    SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                    "INVALID_TOKEN_SPAN_TYPES",
                    source_key=source_key,
                    raw_sha256=raw_sha256,
                )
            if not (0 <= tok.char_start < tok.char_end <= text_len):
                raise _reject(
                    SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                    "TOKEN_SPAN_OUT_OF_BOUNDS_OR_EMPTY",
                    source_key=source_key,
                    raw_sha256=raw_sha256,
                )
            if tok.char_start < prev_end:
                raise _reject(
                    SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                    "TOKEN_SPANS_NON_MONOTONIC_OR_OVERLAPPING",
                    source_key=source_key,
                    raw_sha256=raw_sha256,
                )
            span_text = canonical_text[tok.char_start : tok.char_end]
            if span_text.strip(" ") == "" and not (allow_sp_space and span_text == " "):
                raise _reject(
                    SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                    "WHITESPACE_ONLY_TOKEN_SPAN_FORBIDDEN",
                    source_key=source_key,
                    raw_sha256=raw_sha256,
                )
            gap = canonical_text[prev_end : tok.char_start]
            if gap and gap.replace(" ", "") != "":
                raise _reject(
                    SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                    "UNCOVERED_NON_SPACE_CHARACTERS",
                    source_key=source_key,
                    raw_sha256=raw_sha256,
                )
            prev_end = tok.char_end

        tail_gap = canonical_text[prev_end:text_len]
        if tail_gap and tail_gap.replace(" ", "") != "":
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "UNCOVERED_TRAILING_NON_SPACE_CHARACTERS",
                source_key=source_key,
                raw_sha256=raw_sha256,
            )
        return res.tokens

    @staticmethod
    def _trimmed_slice_bounds(
        canonical_text: str,
        tokens: tuple[TokenSpan, ...],
        start_tok: int,
        end_tok: int,
    ) -> tuple[int, int, str]:
        cs = tokens[start_tok].char_start
        ce = tokens[end_tok - 1].char_end
        while cs < ce and canonical_text[cs] == " ":
            cs += 1
        while ce > cs and canonical_text[ce - 1] == " ":
            ce -= 1
        return cs, ce, canonical_text[cs:ce]

    @staticmethod
    def _is_legal_ascii_space_cut(
        canonical_text: str,
        tokens: tuple[TokenSpan, ...],
        cand_end: int,
    ) -> bool:
        total = len(tokens)
        if not (0 < cand_end < total):
            return False
        left_end = tokens[cand_end - 1].char_end
        right_start = tokens[cand_end].char_start
        if right_start > left_end:
            gap = canonical_text[left_end:right_start]
            return len(gap) > 0 and gap.replace(" ", "") == ""
        # Handle subword tokenizers that attach a leading/trailing ASCII space to a token
        return (
            right_start > 0 and canonical_text[right_start - 1] == " "
        ) or canonical_text[right_start] == " "

    def _window_round_trip_matches(
        self,
        chunk_text: str,
        expected_content_ids: tuple[int, ...],
    ) -> bool:
        try:
            rt_ids = self._tokenizer.encode_window_with_specials(chunk_text)
        except Exception:
            return False
        expected = (
            self._tokenizer.bos_token_id,
            *expected_content_ids,
            self._tokenizer.eos_token_id,
        )
        return rt_ids == expected

    def chunk_admitted_unit(
        self,
        unit: AdmittedSourceUnit,
        *,
        entry_index: int | None = None,
    ) -> ChunkedDocumentUnit:
        """Deterministically chunk one sanitized AdmittedSourceUnit per D65-05."""
        if not isinstance(unit, AdmittedSourceUnit):
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "INVALID_ADMITTED_SOURCE_UNIT",
                entry_index=entry_index,
            )
        src = unit.source_contract
        rev = unit.document_revision_contract
        src_key = src.canonical_source_key
        raw_sha = unit.raw_source_sha256
        canonical_text = unit.canonical_text

        # Verify unit canonical integrity before chunking
        expected_bytes = canonical_text.encode("utf-8")
        if (
            expected_bytes != unit.sanitized_content_bytes
            or compute_content_sha256(expected_bytes) != unit.canonical_content_sha256
            or unit.canonical_content_sha256 != rev.content_sha256
        ):
            raise _reject(
                SourceAdmissionRejectionCode.CANONICAL_HASH_MISMATCH,
                "ADMITTED_UNIT_CANONICAL_INTEGRITY_MISMATCH",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )

        tok_res = self._tokenizer.encode_content_with_offsets(canonical_text)
        tokens = self._validate_token_spans(
            canonical_text, tok_res, source_key=src_key, raw_sha256=raw_sha
        )
        total_tokens = len(tokens)

        max_content_tokens = self._policy.chunking.chunk_tokens_max - 2
        overlap_tokens = self._policy.chunking.chunk_overlap_tokens
        max_chunk_chars = self._policy.chunking.max_chunk_chars
        max_chunk_bytes = MAX_CHUNK_UTF8_BYTES
        max_chunks_doc = min(
            MAX_CHUNKS_PER_DOCUMENT, self._policy.ingestion.max_chunks_per_document
        )
        if max_content_tokens < 1:
            raise _reject(
                SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                "INVALID_MAX_CONTENT_TOKENS",
                entry_index=entry_index,
                source_key=src_key,
                raw_sha256=raw_sha,
            )

        chunk_records: list[ProvenanceChunkRecord] = []
        total_chunk_bytes = 0
        start_tok = 0
        prev_end_tok = 0
        chunk_index = 0

        while start_tok < total_tokens:
            if chunk_index >= max_chunks_doc:
                raise _reject(
                    SourceAdmissionRejectionCode.CHUNK_COUNT_LIMIT_EXCEEDED,
                    "DOCUMENT_CHUNK_COUNT_EXCEEDED",
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                )

            max_possible_end = min(total_tokens, start_tok + max_content_tokens)
            # 1. Determine geometric char/UTF-8-byte upper fitting bound
            geo_fit_end = start_tok
            for cand_end in range(start_tok + 1, max_possible_end + 1):
                cs, ce, sub = self._trimmed_slice_bounds(
                    canonical_text, tokens, start_tok, cand_end
                )
                if (
                    cs < ce
                    and len(sub) <= max_chunk_chars
                    and len(sub.encode("utf-8")) <= max_chunk_bytes
                ):
                    geo_fit_end = cand_end
                else:
                    break

            if geo_fit_end <= start_tok:
                raise _reject(
                    SourceAdmissionRejectionCode.CHUNK_SIZE_LIMIT_EXCEEDED,
                    "SINGLE_TOKEN_EXCEEDS_CHUNK_LIMIT",
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                )

            # 2. Verify exact round-trip retokenization on greatest fitting end (stepping down if boundary drifts)
            best_fit_end = start_tok
            for cand_end in range(geo_fit_end, start_tok, -1):
                _cs, _ce, sub = self._trimmed_slice_bounds(
                    canonical_text, tokens, start_tok, cand_end
                )
                expected_ids = tuple(t.token_id for t in tokens[start_tok:cand_end])
                if self._window_round_trip_matches(sub, expected_ids):
                    best_fit_end = cand_end
                    break

            if best_fit_end <= start_tok:
                raise _reject(
                    SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                    "NO_ROUND_TRIP_EXACT_WINDOW_CANDIDATE",
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                )

            # 3. Apply D65-05 boundary selection rules
            if best_fit_end == total_tokens:
                chosen_end = total_tokens
                rule_applied = ChunkBoundaryRuleApplied.FULL_REMAINDER_FITS
            else:
                window_n = best_fit_end - start_tok
                quarter_start_rel = (3 * window_n + 3) // 4  # exact ceil(3N/4)
                chosen_end_opt: int | None = None
                for rel in range(window_n, quarter_start_rel - 1, -1):
                    cand_end = start_tok + rel
                    if not self._is_legal_ascii_space_cut(
                        canonical_text, tokens, cand_end
                    ):
                        continue
                    _cs, _ce, sub = self._trimmed_slice_bounds(
                        canonical_text, tokens, start_tok, cand_end
                    )
                    expected_ids = tuple(t.token_id for t in tokens[start_tok:cand_end])
                    if self._window_round_trip_matches(sub, expected_ids):
                        chosen_end_opt = cand_end
                        break
                if chosen_end_opt is not None:
                    chosen_end = chosen_end_opt
                    rule_applied = (
                        ChunkBoundaryRuleApplied.PREFERRED_FINAL_QUARTER_ASCII_SPACE
                    )
                else:
                    chosen_end = best_fit_end
                    rule_applied = ChunkBoundaryRuleApplied.FALLBACK_GREATEST_FITTING_TOKEN_BOUNDARY

                if (
                    chosen_end <= prev_end_tok
                    or (chosen_end - start_tok) <= overlap_tokens
                ):
                    raise _reject(
                        SourceAdmissionRejectionCode.CHUNKING_PROGRESS_STALLED,
                        "NON_FINAL_WINDOW_NO_FORWARD_PROGRESS",
                        entry_index=entry_index,
                        source_key=src_key,
                        raw_sha256=raw_sha,
                    )

            if chosen_end <= prev_end_tok:
                raise _reject(
                    SourceAdmissionRejectionCode.CHUNKING_PROGRESS_STALLED,
                    "FINAL_OVERLAP_ONLY_WINDOW_FORBIDDEN",
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                )

            char_start, char_end, chunk_text = self._trimmed_slice_bounds(
                canonical_text, tokens, start_tok, chosen_end
            )
            if (
                not chunk_text
                or chunk_text != chunk_text.strip(" ")
                or canonical_text[char_start:char_end] != chunk_text
            ):
                raise _reject(
                    SourceAdmissionRejectionCode.TOKENIZER_INVALID,
                    "CHUNK_SLICE_INVARIANT_VIOLATED",
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                )

            chunk_utf8 = chunk_text.encode("utf-8")
            if len(chunk_text) > max_chunk_chars or len(chunk_utf8) > max_chunk_bytes:
                raise _reject(
                    SourceAdmissionRejectionCode.CHUNK_SIZE_LIMIT_EXCEEDED,
                    "CHUNK_EXCEEDS_CHAR_OR_BYTE_LIMIT",
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                )

            # 4. Post-slice safety, PII, and truth-isolation re-screen (D65-04)
            disp_slice, reason_slice, screened_slice = normalize_and_screen_source_text(
                chunk_text, self._policy
            )
            if (
                disp_slice != RedactionDisposition.ACCEPT_CANONICAL_TEXT
                or screened_slice != chunk_text
            ):
                raise _reject(
                    SourceAdmissionRejectionCode.UNSAFE_OR_SECRET_CONTENT,
                    f"CHUNK_SLICE_RESCREEN_FAILED_{reason_slice}",
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                )
            _, slice_pii = _apply_deterministic_pii_redaction(
                chunk_text,
                families=self._policy.redaction.additional_pii_families,
                scalar=self._policy.redaction.simple_reviewed_pii_scalar_replacement,
            )
            if slice_pii > 0:
                raise _reject(
                    SourceAdmissionRejectionCode.UNSAFE_OR_SECRET_CONTENT,
                    "CHUNK_SLICE_PII_DETECTED",
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                )
            try:
                slice_scan = scan_for_truth_canaries_and_fault_instructions(
                    {"canonical_text": chunk_text},
                    surface=RuntimeSurface.DOCUMENT_TEXT,
                    allowed_top_level_keys=frozenset({"canonical_text"}),
                    source_id=src.source_id,
                    document_revision_id=rev.document_revision_id,
                    evidence_authority=EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY,
                )
                if slice_scan.violation_records:
                    raise TruthIsolationViolation(slice_scan.violation_records[0])
            except TruthIsolationViolation as exc:
                reason_val = exc.quarantine_record.reason_code.value
                rej_code = (
                    SourceAdmissionRejectionCode.UNSAFE_OR_SECRET_CONTENT
                    if reason_val == "UNSAFE_OR_EXECUTABLE_TEXT"
                    else SourceAdmissionRejectionCode.TRUTH_ISOLATION_VIOLATION
                )
                raise _reject(
                    rej_code,
                    reason_val,
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                ) from exc

            # 5. Derive canonical chunk UUIDv5 and build Layer 1 KnowledgeChunkContract
            chunk_text_sha = compute_chunk_text_sha256(chunk_text)
            chunk_id = derive_chunk_id(
                rev.document_revision_id,
                self._chk_fp,
                chunk_index,
                char_start,
                char_end,
                chunk_text_sha,
            )
            content_tok_count = chosen_end - start_tok
            special_inclusive_tok_count = content_tok_count + 2
            try:
                chunk_contract = KnowledgeChunkContract(
                    chunk_id=chunk_id,
                    tenant_id=src.tenant_id,
                    source_id=src.source_id,
                    document_revision_id=rev.document_revision_id,
                    chunk_policy_fingerprint=self._chk_fp,
                    chunk_index=chunk_index,
                    char_start=char_start,
                    char_end=char_end,
                    section_path=unit.section_path,
                    token_count=special_inclusive_tok_count,
                    tokenizer_revision=self._tokenizer.tokenizer_revision,
                    embedding_revision=self._policy.embedding.revision,
                    chunk_text=chunk_text,
                    chunk_text_sha256=chunk_text_sha,
                )
            except Exception as exc:
                raise _reject(
                    SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                    "CHUNK_CONTRACT_VALIDATION_FAILED",
                    entry_index=entry_index,
                    source_key=src_key,
                    raw_sha256=raw_sha,
                ) from exc

            chunk_records.append(
                ProvenanceChunkRecord(
                    chunk_contract=chunk_contract,
                    boundary_rule_applied=rule_applied,
                    content_token_start=start_tok,
                    content_token_end=chosen_end,
                    content_token_count=content_tok_count,
                    chunk_utf8_bytes=len(chunk_utf8),
                    chunk_codepoint_length=len(chunk_text),
                    tokenizer_id=self._tokenizer.tokenizer_id,
                    tokenizer_json_sha256=self._tokenizer.tokenizer_json_sha256,
                )
            )
            total_chunk_bytes += len(chunk_utf8)
            prev_end_tok = chosen_end
            chunk_index += 1
            if chosen_end == total_tokens:
                break
            start_tok = chosen_end - overlap_tokens
            if bool(
                getattr(self._tokenizer, "allows_sentencepiece_space_token", False)
            ):
                while (
                    start_tok < chosen_end
                    and canonical_text[
                        tokens[start_tok].char_start : tokens[start_tok].char_end
                    ]
                    == " "
                ):
                    start_tok += 1

        return ChunkedDocumentUnit(
            admitted_unit=unit,
            chunks=tuple(chunk_records),
            total_chunk_utf8_bytes=total_chunk_bytes,
            combined_document_and_chunk_bytes=(
                unit.canonical_byte_length + total_chunk_bytes
            ),
        )

    def chunk_admitted_batch(
        self,
        batch: BatchAdmissionResult,
    ) -> SourceToChunkProvenanceLedger:
        """Chunk an admitted batch and emit a deterministic, reorder-invariant provenance ledger."""
        if not isinstance(batch, BatchAdmissionResult):
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "INVALID_BATCH_ADMISSION_RESULT",
            )
        if (
            batch.knowledge_policy_fingerprint != self._kp_fp
            or batch.redaction_policy_fingerprint != self._red_fp
        ):
            raise _reject(
                SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                "BATCH_POLICY_FINGERPRINT_MISMATCH",
            )

        if batch.explicit_empty:
            if batch.admitted_units:
                raise _reject(
                    SourceAdmissionRejectionCode.MANIFEST_INVALID,
                    "EXPLICIT_EMPTY_BATCH_HAS_UNITS",
                )
            empty_ledger_sha = _kb65_hash(
                "chunk-ledger",
                [
                    str(batch.tenant_id),
                    self._kp_fp,
                    self._red_fp,
                    self._chk_fp,
                    self._tokenizer.tokenizer_id,
                    self._tokenizer.tokenizer_revision,
                    self._tokenizer.tokenizer_json_sha256,
                    True,
                    [],
                ],
            )
            return SourceToChunkProvenanceLedger(
                schema_version=CHUNKING_PROVENANCE_LEDGER_SCHEMA_VERSION,
                tenant_id=batch.tenant_id,
                manifest_sha256=batch.manifest_sha256,
                availability_cutoff_utc=batch.availability_cutoff_utc,
                knowledge_policy_fingerprint=self._kp_fp,
                redaction_policy_fingerprint=self._red_fp,
                chunk_policy_fingerprint=self._chk_fp,
                tokenizer_id=self._tokenizer.tokenizer_id,
                tokenizer_revision=self._tokenizer.tokenizer_revision,
                tokenizer_json_sha256=self._tokenizer.tokenizer_json_sha256,
                explicit_empty=True,
                document_count=0,
                chunk_count=0,
                total_document_canonical_bytes=0,
                total_chunk_utf8_bytes=0,
                combined_corpus_bytes=0,
                chunked_documents=(),
                entries=(),
                ordered_document_revision_ids=(),
                ordered_chunk_ids=(),
                ledger_sha256=empty_ledger_sha,
            )

        if not batch.admitted_units:
            raise _reject(
                SourceAdmissionRejectionCode.EMPTY_SOURCE,
                "EMPTY_BATCH_WITHOUT_EXPLICIT_EMPTY_FLAG",
            )

        max_docs = min(
            MAX_DOCUMENTS_PER_MANIFEST,
            self._policy.ingestion.max_documents_per_generation,
        )
        if len(batch.admitted_units) > max_docs:
            raise _reject(
                SourceAdmissionRejectionCode.DOCUMENT_COUNT_LIMIT_EXCEEDED,
                "BATCH_DOCUMENT_COUNT_EXCEEDED",
            )

        seen_source_ids: set[UUID] = set()
        seen_revision_ids: set[UUID] = set()
        for raw_idx, unit in enumerate(batch.admitted_units):
            if not isinstance(unit, AdmittedSourceUnit):
                raise _reject(
                    SourceAdmissionRejectionCode.PROVENANCE_INVALID,
                    "INVALID_ADMITTED_SOURCE_UNIT",
                    entry_index=raw_idx,
                )
            sid = unit.source_contract.source_id
            rid = unit.document_revision_contract.document_revision_id
            if sid in seen_source_ids or rid in seen_revision_ids:
                raise _reject(
                    SourceAdmissionRejectionCode.DUPLICATE_SOURCE_OR_PATH,
                    "DUPLICATE_SOURCE_OR_REVISION_IN_BATCH",
                    entry_index=raw_idx,
                    source_key=unit.source_contract.canonical_source_key,
                    raw_sha256=unit.raw_source_sha256,
                )
            seen_source_ids.add(sid)
            seen_revision_ids.add(rid)

        max_chunks_gen = min(
            MAX_CHUNKS_PER_GENERATION, self._policy.ingestion.max_chunks_per_generation
        )
        max_corpus_bytes = min(
            MAX_RAW_CORPUS_BYTES, self._policy.ingestion.max_corpus_bytes
        )

        # Canonical deterministic order independent of caller input permutation
        ordered_units = sorted(
            batch.admitted_units,
            key=lambda u: (
                u.source_contract.source_type.value,
                u.source_contract.canonical_source_key,
                u.document_revision_contract.source_revision,
            ),
        )

        chunked_docs: list[ChunkedDocumentUnit] = []
        entries: list[SourceChunkProvenanceEntry] = []
        total_doc_bytes = 0
        total_chunk_bytes = 0
        total_chunks = 0

        for idx, unit in enumerate(ordered_units):
            if unit.source_contract.tenant_id != batch.tenant_id:
                raise _reject(
                    SourceAdmissionRejectionCode.TENANT_MISMATCH,
                    "UNIT_TENANT_MISMATCHES_BATCH",
                    entry_index=idx,
                    source_key=unit.source_contract.canonical_source_key,
                    raw_sha256=unit.raw_source_sha256,
                )
            chunked = self.chunk_admitted_unit(unit, entry_index=idx)
            total_doc_bytes += unit.canonical_byte_length
            total_chunk_bytes += chunked.total_chunk_utf8_bytes
            total_chunks += len(chunked.chunks)

            if total_chunks > max_chunks_gen:
                raise _reject(
                    SourceAdmissionRejectionCode.CHUNK_COUNT_LIMIT_EXCEEDED,
                    "GENERATION_CHUNK_COUNT_EXCEEDED",
                    entry_index=idx,
                    source_key=unit.source_contract.canonical_source_key,
                    raw_sha256=unit.raw_source_sha256,
                )
            if (total_doc_bytes + total_chunk_bytes) > max_corpus_bytes:
                raise _reject(
                    SourceAdmissionRejectionCode.CORPUS_BYTES_LIMIT_EXCEEDED,
                    "COMBINED_DOCUMENT_AND_CHUNK_BYTES_EXCEEDED",
                    entry_index=idx,
                    source_key=unit.source_contract.canonical_source_key,
                    raw_sha256=unit.raw_source_sha256,
                )
            chunked_docs.append(chunked)
            for rec in chunked.chunks:
                chk = rec.chunk_contract
                entries.append(
                    SourceChunkProvenanceEntry(
                        tenant_id=unit.source_contract.tenant_id,
                        source_id=unit.source_contract.source_id,
                        document_revision_id=unit.document_revision_contract.document_revision_id,
                        chunk_id=chk.chunk_id,
                        source_type=unit.source_contract.source_type,
                        canonical_source_key=unit.source_contract.canonical_source_key,
                        source_revision=unit.document_revision_contract.source_revision,
                        relative_file=unit.relative_file,
                        raw_source_sha256=unit.raw_source_sha256,
                        canonical_content_sha256=unit.canonical_content_sha256,
                        chunk_text_sha256=chk.chunk_text_sha256,
                        section_path=chk.section_path,
                        chunk_index=chk.chunk_index,
                        char_start=chk.char_start,
                        char_end=chk.char_end,
                        token_count=chk.token_count,
                        content_token_count=rec.content_token_count,
                        boundary_rule_applied=rec.boundary_rule_applied,
                        chunk_policy_fingerprint=chk.chunk_policy_fingerprint,
                        tokenizer_id=rec.tokenizer_id,
                        tokenizer_revision=chk.tokenizer_revision,
                        tokenizer_json_sha256=rec.tokenizer_json_sha256,
                        embedding_revision=chk.embedding_revision,
                        eligibility_receipt_sha256=unit.eligibility_receipt_sha256,
                    )
                )

        ordered_rev_ids = tuple(
            sorted(
                (
                    d.admitted_unit.document_revision_contract.document_revision_id
                    for d in chunked_docs
                ),
                key=str,
            )
        )
        ordered_chunk_ids = tuple(sorted((e.chunk_id for e in entries), key=str))
        canonical_entry_rows = [
            [
                str(e.source_id),
                str(e.document_revision_id),
                str(e.chunk_id),
                e.raw_source_sha256,
                e.canonical_content_sha256,
                e.chunk_text_sha256,
                e.source_revision,
                e.section_path,
                e.chunk_index,
                e.char_start,
                e.char_end,
                e.token_count,
                e.boundary_rule_applied.value,
                e.tokenizer_revision,
                e.eligibility_receipt_sha256,
            ]
            for e in entries
        ]
        ledger_sha = _kb65_hash(
            "chunk-ledger",
            [
                str(batch.tenant_id),
                self._kp_fp,
                self._red_fp,
                self._chk_fp,
                self._tokenizer.tokenizer_id,
                self._tokenizer.tokenizer_revision,
                self._tokenizer.tokenizer_json_sha256,
                False,
                canonical_entry_rows,
            ],
        )
        return SourceToChunkProvenanceLedger(
            schema_version=CHUNKING_PROVENANCE_LEDGER_SCHEMA_VERSION,
            tenant_id=batch.tenant_id,
            manifest_sha256=batch.manifest_sha256,
            availability_cutoff_utc=batch.availability_cutoff_utc,
            knowledge_policy_fingerprint=self._kp_fp,
            redaction_policy_fingerprint=self._red_fp,
            chunk_policy_fingerprint=self._chk_fp,
            tokenizer_id=self._tokenizer.tokenizer_id,
            tokenizer_revision=self._tokenizer.tokenizer_revision,
            tokenizer_json_sha256=self._tokenizer.tokenizer_json_sha256,
            explicit_empty=False,
            document_count=len(chunked_docs),
            chunk_count=total_chunks,
            total_document_canonical_bytes=total_doc_bytes,
            total_chunk_utf8_bytes=total_chunk_bytes,
            combined_corpus_bytes=total_doc_bytes + total_chunk_bytes,
            chunked_documents=tuple(chunked_docs),
            entries=tuple(entries),
            ordered_document_revision_ids=ordered_rev_ids,
            ordered_chunk_ids=ordered_chunk_ids,
            ledger_sha256=ledger_sha,
        )

    def admit_and_chunk_local_manifest(
        self,
        manifest_bytes: bytes,
        authority: TrustedAdmissionAuthority,
        *,
        admission_adapter: LocalSourceAdmissionAdapter | None = None,
    ) -> SourceToChunkProvenanceLedger:
        """Execute full CH1 local admission -> normalization/quarantine -> chunking -> ledger pipeline."""
        admitter = (
            LocalSourceAdmissionAdapter(policy=self._policy)
            if admission_adapter is None
            else admission_adapter
        )
        batch = admitter.admit_local_manifest(manifest_bytes, authority)
        return self.chunk_admitted_batch(batch)


# ============================================================================
# TASK 6.5-MI1 — ISOLATED MILVUS GENERATION STAGING, STRONG READBACK & SEALING
# ============================================================================

MILVUS_SEAL_VERSION: Literal[1] = 1
MILVUS_CONSISTENCY_LEVEL: Literal["Strong"] = "Strong"
MILVUS_MAX_INSERT_ROWS_PER_RPC: int = 64
MILVUS_MAX_INSERT_BYTES_PER_RPC: int = 1_048_576
MILVUS_MAX_READBACK_PAGE_ROWS: int = 64
MILVUS_MAX_READBACK_PAGES: int = 65
MILVUS_MAX_READBACK_BYTES_PER_PASS: int = 32 * 1024 * 1024
MILVUS_REQUIRED_READBACK_PASSES: int = 2
MILVUS_MAX_READBACK_PASS_SECONDS: float = 90.0
MILVUS_MAX_SMOKE_CANDIDATES: int = 40
MILVUS_MAX_ATTEMPTS: int = 3

MILVUS_VERIFICATION_RECEIPT_SCHEMA: Literal["phase6-kb-verification-receipt/1.0"] = (
    "phase6-kb-verification-receipt/1.0"
)
MILVUS_INDEX_MANIFEST_SCHEMA_VERSION: Literal[
    "phase6-kb65-milvus-index-manifest/1.0"
] = "phase6-kb65-milvus-index-manifest/1.0"

MILVUS_PHYSICAL_SCHEMA_COLUMNS: tuple[tuple[str, str, int], ...] = (
    ("chunk_id", "VARCHAR", 36),
    ("tenant_id", "VARCHAR", 36),
    ("corpus_generation_id", "VARCHAR", 36),
    ("owner_sha256", "VARCHAR", 64),
    ("manifest_sha256", "VARCHAR", 64),
    ("artifact_sha256", "VARCHAR", 64),
    ("index_sha256", "VARCHAR", 64),
    ("chunk_sha256", "VARCHAR", 64),
    ("vector_sha256", "VARCHAR", 64),
    ("embedding", "FLOAT_VECTOR", PINNED_BGE_M3_DIMENSION),
)
MILVUS_PHYSICAL_SCHEMA_PREIMAGE: list[Any] = [
    [[name, dtype, width] for name, dtype, width in MILVUS_PHYSICAL_SCHEMA_COLUMNS],
    "chunk_id",
    False,
    False,
    False,
    1,
    "_default",
    0,
]
MILVUS_PHYSICAL_SCHEMA_DIGEST: str = _kb65_hash(
    "schema", MILVUS_PHYSICAL_SCHEMA_PREIMAGE
)
EMPTY_ROW_ROOT_SHA256: str = _kb65_hash("rows", [])
EMPTY_VERIFIED_CHUNK_IDS_SHA256: str = hashlib.sha256(b"[]").hexdigest()

_MI1_NEGATIVE_ZERO_F32: bytes = b"\x00\x00\x00\x80"
_MI1_LOCATOR_RE: re.Pattern[str] = re.compile(r"^kb65_[0-9a-f]{64}$")
_MI1_DECIMAL_ID_RE: re.Pattern[str] = re.compile(r"^[0-9]{1,38}$")
_MI1_SENTINEL_ABSENT_UUID: UUID = UUID("ffffffff-ffff-5fff-bfff-ffffffffffff")


class MilvusStagingRejectionCode(StrEnum):
    """Closed deterministic failure outcomes for Task 6.5-MI1 staging & verification."""

    DEPLOYMENT_BINDING_INVALID = "DEPLOYMENT_BINDING_INVALID"
    LOCATOR_OR_TARGET_MISMATCH = "LOCATOR_OR_TARGET_MISMATCH"
    SCHEMA_OR_INDEX_MISMATCH = "SCHEMA_OR_INDEX_MISMATCH"
    WRITER_CAPABILITY_REVOKED_OR_STALE = "WRITER_CAPABILITY_REVOKED_OR_STALE"
    CONCURRENT_OR_DUPLICATE_WRITER_CONFLICT = "CONCURRENT_OR_DUPLICATE_WRITER_CONFLICT"
    WRITE_BATCH_BUDGET_EXCEEDED = "WRITE_BATCH_BUDGET_EXCEEDED"
    CONSISTENCY_OR_INDEX_NOT_READY = "CONSISTENCY_OR_INDEX_NOT_READY"
    READBACK_MEMBERSHIP_MISMATCH = "READBACK_MEMBERSHIP_MISMATCH"
    READBACK_VECTOR_OR_METADATA_MISMATCH = "READBACK_VECTOR_OR_METADATA_MISMATCH"
    READBACK_BUDGET_EXCEEDED = "READBACK_BUDGET_EXCEEDED"
    SEAL_OR_OWNERSHIP_INVALID = "SEAL_OR_OWNERSHIP_INVALID"
    RECEIPT_VALIDATION_FAILED = "RECEIPT_VALIDATION_FAILED"
    EXPLICIT_EMPTY_VIOLATION = "EXPLICIT_EMPTY_VIOLATION"
    TARGET_NOT_VISIBLE_TO_READERS = "TARGET_NOT_VISIBLE_TO_READERS"
    RUNTIME_DEPENDENCY_DEFERRED = "RUNTIME_DEPENDENCY_DEFERRED"


@dataclass(frozen=True, slots=True)
class MilvusStagingRejectionRecord:
    """Secret-free, non-echoing diagnostic record for Task 6.5-MI1 failures."""

    rejection_code: MilvusStagingRejectionCode
    detail_code: str
    locator: str | None = None
    chunk_id: str | None = None
    raw_text_echoed: Literal[False] = False


class MilvusStagingError(ValueError):
    """Fail-closed exception carrying a structured non-echoing MilvusStagingRejectionRecord."""

    def __init__(self, record: MilvusStagingRejectionRecord) -> None:
        self.record = record
        super().__init__(
            f"Milvus staging rejected [{record.rejection_code.value}] "
            f"(detail={record.detail_code}, locator={record.locator}, "
            f"chunk_id={record.chunk_id})"
        )


def _mi1_reject(
    code: MilvusStagingRejectionCode,
    detail: str,
    *,
    locator: str | None = None,
    chunk_id: str | None = None,
) -> MilvusStagingError:
    return MilvusStagingError(
        MilvusStagingRejectionRecord(
            rejection_code=code,
            detail_code=detail,
            locator=locator,
            chunk_id=chunk_id,
        )
    )


def _mi1_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _mi1_finite_number(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(float(value))
    )


def _mi1_require_uuid(
    value: Any,
    detail: str,
    *,
    code: MilvusStagingRejectionCode = MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
) -> UUID:
    if type(value) is not UUID:  # noqa: E721
        raise _mi1_reject(code, detail)
    return value


def _mi1_require_sha256(
    value: Any,
    detail: str,
    *,
    code: MilvusStagingRejectionCode = MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
    allow_zero: bool = False,
) -> str:
    if type(value) is not str or _SHA256_HEX_RE.fullmatch(value) is None:  # noqa: E721
        raise _mi1_reject(code, detail)
    if not allow_zero and value == "0" * 64:
        raise _mi1_reject(code, detail)
    return value


def _mi1_require_utc_dt(
    value: Any,
    detail: str,
    *,
    code: MilvusStagingRejectionCode = MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise _mi1_reject(code, detail)
    return value.astimezone(timezone.utc)


def _mi1_fmt_utc_z(dt: datetime) -> str:
    utc = dt.astimezone(timezone.utc)
    return utc.isoformat().replace("+00:00", "Z")


def _mi1_pack_and_verify_fp32_vector(
    values: Sequence[float],
    policy: KnowledgePolicyConfig,
    *,
    locator: str | None = None,
    chunk_id: str | None = None,
) -> tuple[bytes, str]:
    """Validate finite 1024-d unit-L2 float32 LE vector (zero -0.0 bytes) and return (bytes, sha256)."""
    dim = policy.embedding.dimension
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence):
        raise _mi1_reject(
            MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
            "VECTOR_NOT_SEQUENCE",
            locator=locator,
            chunk_id=chunk_id,
        )
    if len(values) != dim:
        raise _mi1_reject(
            MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
            f"VECTOR_DIM_EXPECTED_{dim}_GOT_{len(values)}",
            locator=locator,
            chunk_id=chunk_id,
        )
    packed_parts: list[bytes] = []
    f32_vals: list[float] = []
    for elem in values:
        if not _mi1_finite_number(elem):
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                "VECTOR_CONTAINS_NONFINITE_OR_BOOL",
                locator=locator,
                chunk_id=chunk_id,
            )
        try:
            raw_b = struct.pack("<f", float(elem))
        except OverflowError as exc:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                "VECTOR_FLOAT32_OVERFLOW",
                locator=locator,
                chunk_id=chunk_id,
            ) from exc
        if raw_b == _MI1_NEGATIVE_ZERO_F32:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                "VECTOR_CONTAINS_NONCANONICAL_NEG_ZERO",
                locator=locator,
                chunk_id=chunk_id,
            )
        f32 = struct.unpack("<f", raw_b)[0]
        if not math.isfinite(f32):
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                "VECTOR_NONFINITE_AFTER_FP32",
                locator=locator,
                chunk_id=chunk_id,
            )
        packed_parts.append(raw_b)
        f32_vals.append(f32)

    try:
        verify_l2_unit_norm(f32_vals, policy)
    except KnowledgeConfigError as exc:
        raise _mi1_reject(
            MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
            "VECTOR_L2_NORM_OUT_OF_TOLERANCE",
            locator=locator,
            chunk_id=chunk_id,
        ) from exc

    raw_bytes = b"".join(packed_parts)
    return raw_bytes, hashlib.sha256(raw_bytes).hexdigest()


# ============================================================================
# D65-06 / D65-07 LOCATOR, OWNERSHIP, ROW ROOT & 17-KEY RECEIPT PRIMITIVES
# ============================================================================


@dataclass(frozen=True, slots=True)
class MilvusDeploymentBinding:
    """Trusted out-of-band deployment & vector cluster incarnation identity."""

    deployment_id: UUID
    cluster_id: UUID
    run_id: UUID
    registry_key_id: str
    namespace_version: int = 1

    def validate(self) -> None:
        _mi1_require_uuid(self.deployment_id, "INVALID_DEPLOYMENT_ID")
        _mi1_require_uuid(self.cluster_id, "INVALID_CLUSTER_ID")
        _mi1_require_uuid(self.run_id, "INVALID_RUN_ID")
        if type(self.registry_key_id) is not str or not self.registry_key_id.strip():  # noqa: E721
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "EMPTY_REGISTRY_KEY_ID",
            )
        if not _mi1_strict_int(self.namespace_version) or self.namespace_version != 1:
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "UNSUPPORTED_NAMESPACE_VERSION",
            )


@dataclass(frozen=True, slots=True)
class MilvusGenerationTargetTuple:
    """Immutable durable tuple uniquely locating one isolated Milvus build attempt."""

    deployment_id: UUID
    cluster_id: UUID
    tenant_id: UUID
    corpus_generation_id: UUID
    activation_epoch: int
    attempt_count: int

    def validate(self) -> None:
        _mi1_require_uuid(
            self.deployment_id,
            "INVALID_TARGET_DEPLOYMENT_ID",
            code=MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
        )
        _mi1_require_uuid(
            self.cluster_id,
            "INVALID_TARGET_CLUSTER_ID",
            code=MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
        )
        _mi1_require_uuid(
            self.tenant_id,
            "INVALID_TARGET_TENANT_ID",
            code=MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
        )
        _mi1_require_uuid(
            self.corpus_generation_id,
            "INVALID_TARGET_GENERATION_ID",
            code=MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
        )
        if not _mi1_strict_int(self.activation_epoch) or self.activation_epoch < 1:
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "INVALID_ACTIVATION_EPOCH",
            )
        if not _mi1_strict_int(self.attempt_count) or not (
            1 <= self.attempt_count <= MILVUS_MAX_ATTEMPTS
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "INVALID_ATTEMPT_COUNT",
            )


def derive_milvus_target_locator(target: MilvusGenerationTargetTuple) -> str:
    """Derive exact D65-06 locator `kb65_<H(target, [deployment, cluster, tenant, gen, epoch, attempt])>`."""
    if not isinstance(target, MilvusGenerationTargetTuple):
        raise _mi1_reject(
            MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
            "INVALID_TARGET_TUPLE_OBJECT",
        )
    target.validate()
    digest = _kb65_hash(
        "target",
        [
            str(target.deployment_id),
            str(target.cluster_id),
            str(target.tenant_id),
            str(target.corpus_generation_id),
            target.activation_epoch,
            target.attempt_count,
        ],
    )
    return f"kb65_{digest}"


def compute_milvus_owner_sha256(
    *,
    target: MilvusGenerationTargetTuple,
    run_id: UUID,
    manifest_fingerprint: str,
    embedding_artifact_sha256: str,
    index_config_fingerprint: str,
) -> str:
    """Compute canonical D65-06 `owner_sha256 = H(owner, [...])`."""
    if not isinstance(target, MilvusGenerationTargetTuple):
        raise _mi1_reject(
            MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
            "INVALID_TARGET_TUPLE_OBJECT",
        )
    target.validate()
    _mi1_require_uuid(run_id, "INVALID_OWNER_RUN_ID")
    _mi1_require_sha256(manifest_fingerprint, "INVALID_OWNER_MANIFEST_FINGERPRINT")
    _mi1_require_sha256(embedding_artifact_sha256, "INVALID_OWNER_ARTIFACT_SHA256")
    _mi1_require_sha256(index_config_fingerprint, "INVALID_OWNER_INDEX_FINGERPRINT")
    return _kb65_hash(
        "owner",
        [
            str(target.deployment_id),
            str(target.cluster_id),
            str(target.tenant_id),
            str(target.corpus_generation_id),
            target.activation_epoch,
            target.attempt_count,
            str(run_id),
            manifest_fingerprint,
            embedding_artifact_sha256,
            index_config_fingerprint,
        ],
    )


def compute_milvus_row_leaf_sha256(
    *,
    chunk_id: UUID,
    document_revision_id: UUID,
    chunk_text_sha256: str,
    vector_content_id: str,
    vector_fp32_le_sha256: str,
) -> str:
    """Compute canonical D65-07 row leaf digest `H(row, [...])`."""
    _mi1_require_uuid(
        chunk_id,
        "INVALID_ROW_CHUNK_ID",
        code=MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
    )
    _mi1_require_uuid(
        document_revision_id,
        "INVALID_ROW_DOCUMENT_REVISION_ID",
        code=MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
    )
    _mi1_require_sha256(
        chunk_text_sha256,
        "INVALID_ROW_CHUNK_TEXT_SHA256",
        code=MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
    )
    _mi1_require_sha256(
        vector_content_id,
        "INVALID_ROW_VECTOR_CONTENT_ID",
        code=MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
    )
    _mi1_require_sha256(
        vector_fp32_le_sha256,
        "INVALID_ROW_VECTOR_FP32_SHA256",
        code=MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
    )
    return _kb65_hash(
        "row",
        [
            str(chunk_id),
            str(document_revision_id),
            chunk_text_sha256,
            vector_content_id,
            vector_fp32_le_sha256,
        ],
    )


def compute_milvus_row_root_sha256(ordered_row_leaves: Sequence[str]) -> str:
    """Compute canonical D65-07 ordered row root `H(rows, [...])` (empty -> EMPTY_ROW_ROOT_SHA256)."""
    leaves: list[str] = []
    for leaf in ordered_row_leaves:
        leaves.append(
            _mi1_require_sha256(
                leaf,
                "INVALID_ROW_LEAF_SHA256",
                code=MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
            )
        )
    return _kb65_hash("rows", leaves)


def compute_milvus_verified_chunk_ids_sha256(chunk_ids: Sequence[UUID]) -> str:
    """Compute exact SHA-256 of compact JSON array of sorted UUID strings (matches service.py & SQL guard)."""
    strs: list[str] = []
    prev: str | None = None
    for cid in chunk_ids:
        _mi1_require_uuid(
            cid,
            "INVALID_VERIFIED_CHUNK_UUID",
            code=MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
        )
        s = str(cid)
        if prev is not None and prev >= s:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                "VERIFIED_CHUNK_IDS_NOT_STRICTLY_SORTED_UNIQUE",
            )
        prev = s
        strs.append(s)
    canonical = json.dumps(
        strs,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_milvus_verification_evidence_sha256(
    *,
    target: MilvusGenerationTargetTuple,
    run_id: UUID,
    locator: str | None,
    server_collection_id: str | None,
    owner_sha256: str,
    manifest_fingerprint: str,
    embedding_artifact_sha256: str,
    index_config_fingerprint: str,
    knowledge_policy_fingerprint: str,
    schema_digest: str | None,
    row_root_sha256: str,
    verified_chunk_ids_sha256: str,
    verified_count: int,
    seal_version: int = MILVUS_SEAL_VERSION,
) -> str:
    """Compute exact D65-07 `verification_evidence_sha256 = H(seal, [...])`."""
    target.validate()
    _mi1_require_uuid(run_id, "INVALID_SEAL_RUN_ID")
    _mi1_require_sha256(owner_sha256, "INVALID_SEAL_OWNER_SHA256")
    _mi1_require_sha256(manifest_fingerprint, "INVALID_SEAL_MANIFEST_FINGERPRINT")
    _mi1_require_sha256(embedding_artifact_sha256, "INVALID_SEAL_ARTIFACT_SHA256")
    _mi1_require_sha256(index_config_fingerprint, "INVALID_SEAL_INDEX_FINGERPRINT")
    _mi1_require_sha256(
        knowledge_policy_fingerprint, "INVALID_SEAL_KNOWLEDGE_FINGERPRINT"
    )
    _mi1_require_sha256(row_root_sha256, "INVALID_SEAL_ROW_ROOT_SHA256")
    _mi1_require_sha256(
        verified_chunk_ids_sha256, "INVALID_SEAL_VERIFIED_CHUNK_IDS_SHA256"
    )
    if not _mi1_strict_int(verified_count) or verified_count < 0:
        raise _mi1_reject(
            MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
            "INVALID_SEAL_VERIFIED_COUNT",
        )
    if not _mi1_strict_int(seal_version) or seal_version != MILVUS_SEAL_VERSION:
        raise _mi1_reject(
            MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
            "UNSUPPORTED_SEAL_VERSION",
        )

    if verified_count == 0:
        if (
            locator is not None
            or server_collection_id is not None
            or schema_digest is not None
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.EXPLICIT_EMPTY_VIOLATION,
                "EMPTY_SEAL_MUST_HAVE_NULL_PHYSICAL_FIELDS",
            )
    else:
        if (
            type(locator) is not str  # noqa: E721
            or _MI1_LOCATOR_RE.fullmatch(locator) is None
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "INVALID_SEAL_LOCATOR",
            )
        if (
            type(server_collection_id) is not str  # noqa: E721
            or _MI1_DECIMAL_ID_RE.fullmatch(server_collection_id) is None
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "INVALID_SERVER_COLLECTION_ID",
            )
        _mi1_require_sha256(schema_digest, "INVALID_SEAL_SCHEMA_DIGEST")

    return _kb65_hash(
        "seal",
        [
            str(target.deployment_id),
            str(target.cluster_id),
            str(target.tenant_id),
            str(target.corpus_generation_id),
            target.activation_epoch,
            target.attempt_count,
            str(run_id),
            locator,
            server_collection_id,
            owner_sha256,
            manifest_fingerprint,
            embedding_artifact_sha256,
            index_config_fingerprint,
            knowledge_policy_fingerprint,
            schema_digest,
            row_root_sha256,
            verified_chunk_ids_sha256,
            verified_count,
            seal_version,
        ],
    )


def build_milvus_verification_receipt(
    *,
    tenant_id: UUID,
    corpus_generation_id: UUID,
    activation_epoch: int,
    claim_token: UUID,
    attempt_count: int,
    manifest_fingerprint: str,
    knowledge_policy_fingerprint: str,
    embedding_model_id: str,
    embedding_revision: str,
    embedding_artifact_sha256: str,
    embedding_dimension: int,
    index_config_fingerprint: str,
    verified_chunk_count: int,
    verified_chunk_ids_sha256: str,
    verified_at: datetime,
    verification_evidence_sha256: str,
    claimed_at: datetime,
    claim_expires_at: datetime,
    db_now: datetime,
) -> tuple[bytes, str]:
    """Build exact canonical 17-key `phase6-kb-verification-receipt/1.0` bytes & SHA-256."""
    _mi1_require_uuid(
        tenant_id,
        "INVALID_RECEIPT_TENANT_ID",
        code=MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
    )
    _mi1_require_uuid(
        corpus_generation_id,
        "INVALID_RECEIPT_GENERATION_ID",
        code=MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
    )
    _mi1_require_uuid(
        claim_token,
        "INVALID_RECEIPT_CLAIM_TOKEN",
        code=MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
    )
    for val, detail in (
        (activation_epoch, "INVALID_RECEIPT_EPOCH"),
        (attempt_count, "INVALID_RECEIPT_ATTEMPT"),
        (embedding_dimension, "INVALID_RECEIPT_DIM"),
    ):
        if not _mi1_strict_int(val) or val < 1:
            raise _mi1_reject(
                MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED, detail
            )
    if not _mi1_strict_int(verified_chunk_count) or verified_chunk_count < 0:
        raise _mi1_reject(
            MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
            "INVALID_RECEIPT_CHUNK_COUNT",
        )
    if embedding_model_id != PINNED_BGE_M3_MODEL_ID:
        raise _mi1_reject(
            MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
            "UNAPPROVED_EMBEDDING_MODEL_ID",
        )
    if embedding_revision != PINNED_BGE_M3_REVISION:
        raise _mi1_reject(
            MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
            "UNAPPROVED_EMBEDDING_REVISION",
        )
    if embedding_dimension != PINNED_BGE_M3_DIMENSION:
        raise _mi1_reject(
            MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
            "UNAPPROVED_EMBEDDING_DIMENSION",
        )
    for sha_val, detail in (
        (manifest_fingerprint, "INVALID_RECEIPT_MANIFEST_FP"),
        (knowledge_policy_fingerprint, "INVALID_RECEIPT_KNOWLEDGE_FP"),
        (embedding_artifact_sha256, "INVALID_RECEIPT_ARTIFACT_SHA256"),
        (index_config_fingerprint, "INVALID_RECEIPT_INDEX_FP"),
        (verified_chunk_ids_sha256, "INVALID_RECEIPT_CHUNK_IDS_SHA256"),
        (verification_evidence_sha256, "INVALID_RECEIPT_EVIDENCE_SHA256"),
    ):
        _mi1_require_sha256(
            sha_val,
            detail,
            code=MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
        )

    ver_utc = _mi1_require_utc_dt(verified_at, "INVALID_VERIFIED_AT")
    clm_utc = _mi1_require_utc_dt(claimed_at, "INVALID_CLAIMED_AT")
    exp_utc = _mi1_require_utc_dt(claim_expires_at, "INVALID_CLAIM_EXPIRES_AT")
    now_utc = _mi1_require_utc_dt(db_now, "INVALID_DB_NOW")
    if ver_utc < clm_utc or ver_utc > now_utc or ver_utc >= exp_utc:
        raise _mi1_reject(
            MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
            "VERIFIED_AT_OUTSIDE_CLAIM_WINDOW",
        )

    payload = {
        "schema_version": MILVUS_VERIFICATION_RECEIPT_SCHEMA,
        "tenant_id": str(tenant_id),
        "corpus_generation_id": str(corpus_generation_id),
        "activation_epoch": activation_epoch,
        "claim_token": str(claim_token),
        "attempt_count": attempt_count,
        "manifest_fingerprint": manifest_fingerprint,
        "knowledge_policy_fingerprint": knowledge_policy_fingerprint,
        "embedding_model_id": embedding_model_id,
        "embedding_revision": embedding_revision,
        "embedding_artifact_sha256": embedding_artifact_sha256,
        "embedding_dimension": embedding_dimension,
        "index_config_fingerprint": index_config_fingerprint,
        "verified_chunk_count": verified_chunk_count,
        "verified_chunk_ids_sha256": verified_chunk_ids_sha256,
        "verified_at_utc": _mi1_fmt_utc_z(ver_utc),
        "verification_evidence_sha256": verification_evidence_sha256,
    }
    raw = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if not (1 <= len(raw) <= MAX_ELIGIBILITY_RECEIPT_BYTES):
        raise _mi1_reject(
            MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
            "VERIFICATION_RECEIPT_EXCEEDS_64KIB_CAP",
        )
    return raw, hashlib.sha256(raw).hexdigest()


# ============================================================================
# AUTHENTICATED APPEND-ONLY OWNERSHIP & SEAL LEDGER (D65-06)
# ============================================================================


@dataclass(frozen=True, slots=True)
class OwnershipLedgerEntry:
    """Single HMAC-SHA256 chained record in the deployment ownership & seal ledger."""

    seq: int
    event_type: Literal[
        "CREATE_INTENT",
        "COLLECTION_CREATED",
        "STOP_WRITES",
        "SEALED_TARGET",
        "QUARANTINED_TARGET",
        "DESTROYED_TOMBSTONE",
    ]
    key_id: str
    run_id: str
    previous_digest: str
    record: dict[str, Any]
    entry_hmac_sha256: str


class AuthenticatedOwnershipLedger:
    """Append-only keyed HMAC-SHA256 ownership & anti-rollback seal ledger (D65-06)."""

    def __init__(
        self,
        *,
        binding: MilvusDeploymentBinding,
        hmac_key: bytes,
    ) -> None:
        if not isinstance(binding, MilvusDeploymentBinding):
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "INVALID_DEPLOYMENT_BINDING",
            )
        binding.validate()
        if type(hmac_key) is not bytes or len(hmac_key) < 32:  # noqa: E721
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "HMAC_KEY_MUST_BE_AT_LEAST_32_BYTES",
            )
        self._binding = binding
        self._hmac_key = hmac_key
        self._entries: list[OwnershipLedgerEntry] = []
        self._anchor_head_hmac: str = "0" * 64
        self._anchor_seq: int = 0

    @property
    def binding(self) -> MilvusDeploymentBinding:
        return self._binding

    @property
    def entries(self) -> tuple[OwnershipLedgerEntry, ...]:
        return tuple(
            OwnershipLedgerEntry(
                seq=e.seq,
                event_type=e.event_type,
                key_id=e.key_id,
                run_id=e.run_id,
                previous_digest=e.previous_digest,
                record=copy.deepcopy(e.record),
                entry_hmac_sha256=e.entry_hmac_sha256,
            )
            for e in self._entries
        )

    @property
    def anchor_head_hmac(self) -> str:
        return self._anchor_head_hmac

    @property
    def anchor_seq(self) -> int:
        return self._anchor_seq

    def _compute_entry_hmac(
        self,
        *,
        seq: int,
        previous_digest: str,
        record: dict[str, Any],
    ) -> str:
        body = _codec_k_bytes(
            [
                self._binding.registry_key_id,
                str(self._binding.run_id),
                seq,
                previous_digest,
                record,
            ]
        )
        return hmac.new(self._hmac_key, body, hashlib.sha256).hexdigest()

    def verify_integrity(self, *, hmac_key: bytes | None = None) -> None:
        """Verify full monotone sequence, hash chain, HMAC tags, and anti-rollback anchor."""
        key = self._hmac_key if hmac_key is None else hmac_key
        if type(key) is not bytes or len(key) < 32:  # noqa: E721
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "INVALID_VERIFICATION_HMAC_KEY",
            )
        prev = "0" * 64
        for idx, entry in enumerate(self._entries, start=1):
            if entry.seq != idx:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                    "LEDGER_SEQUENCE_NON_MONOTONE",
                )
            if (
                entry.key_id != self._binding.registry_key_id
                or entry.run_id != str(self._binding.run_id)
                or entry.previous_digest != prev
            ):
                raise _mi1_reject(
                    MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                    "LEDGER_CHAIN_BROKEN",
                )
            body = _codec_k_bytes(
                [
                    entry.key_id,
                    entry.run_id,
                    entry.seq,
                    entry.previous_digest,
                    entry.record,
                ]
            )
            expected_hmac = hmac.new(key, body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(entry.entry_hmac_sha256, expected_hmac):
                raise _mi1_reject(
                    MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                    "LEDGER_HMAC_MISMATCH",
                )
            prev = entry.entry_hmac_sha256

        if self._anchor_seq != len(self._entries) or not hmac.compare_digest(
            self._anchor_head_hmac, prev
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "LEDGER_ANTI_ROLLBACK_ANCHOR_MISMATCH",
            )

    def append(
        self,
        event_type: Literal[
            "CREATE_INTENT",
            "COLLECTION_CREATED",
            "STOP_WRITES",
            "SEALED_TARGET",
            "QUARANTINED_TARGET",
            "DESTROYED_TOMBSTONE",
        ],
        record: dict[str, Any],
    ) -> OwnershipLedgerEntry:
        """Append an HMAC-authenticated entry under CAS anti-rollback anchor verification."""
        self.verify_integrity()
        expected_prev = self._anchor_head_hmac
        next_seq = self._anchor_seq + 1
        envelope = {"event_type": event_type, **copy.deepcopy(record)}
        tag = self._compute_entry_hmac(
            seq=next_seq,
            previous_digest=expected_prev,
            record=envelope,
        )
        entry = OwnershipLedgerEntry(
            seq=next_seq,
            event_type=event_type,
            key_id=self._binding.registry_key_id,
            run_id=str(self._binding.run_id),
            previous_digest=expected_prev,
            record=envelope,
            entry_hmac_sha256=tag,
        )
        self._entries.append(entry)
        self._anchor_seq = next_seq
        self._anchor_head_hmac = tag
        return OwnershipLedgerEntry(
            seq=entry.seq,
            event_type=entry.event_type,
            key_id=entry.key_id,
            run_id=entry.run_id,
            previous_digest=entry.previous_digest,
            record=copy.deepcopy(entry.record),
            entry_hmac_sha256=entry.entry_hmac_sha256,
        )

    def find_sealed_record(
        self,
        *,
        locator: str | None,
        owner_sha256: str,
        hmac_key: bytes | None = None,
    ) -> dict[str, Any]:
        """Verify full ledger integrity and locate the unique non-quarantined seal for (locator, owner)."""
        self.verify_integrity(hmac_key=hmac_key)
        sealed_matches: list[dict[str, Any]] = []
        for entry in self._entries:
            rec = entry.record
            if (
                entry.event_type == "QUARANTINED_TARGET"
                and rec.get("locator") == locator
                and rec.get("owner_sha256") == owner_sha256
            ):
                raise _mi1_reject(
                    MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                    "TARGET_IS_QUARANTINED",
                    locator=locator,
                )
            if (
                entry.event_type == "SEALED_TARGET"
                and rec.get("locator") == locator
                and rec.get("owner_sha256") == owner_sha256
            ):
                sealed_matches.append(rec)
        if len(sealed_matches) != 1:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "SEAL_RECORD_MISSING_OR_AMBIGUOUS",
                locator=locator,
            )
        return copy.deepcopy(sealed_matches[0])


# ============================================================================
# STAGED VECTOR INPUT, CAPABILITIES & MILVUS VECTOR STORE PORT (D65-06/07)
# ============================================================================


@dataclass(frozen=True, slots=True)
class StagedVectorRowInput:
    """Canonical dense vector row prepared for isolated Milvus generation staging."""

    tenant_id: UUID
    chunk_id: UUID
    document_revision_id: UUID
    chunk_text_sha256: str
    vector_content_id: str
    vector_values: tuple[float, ...]
    vector_fp32_le_bytes: bytes
    vector_sha256: str


def staged_rows_from_embedding_capture(
    capture: Any,
    *,
    policy: KnowledgePolicyConfig | None = None,
) -> tuple[StagedVectorRowInput, ...]:
    """Convert an E1 `EmbeddingBatchCapture`-shaped object into validated MI1 rows without circular imports."""
    cfg = (
        default_knowledge_policy_config()
        if policy is None
        else validate_knowledge_policy_before_execution(policy)
    )
    records = getattr(capture, "records", None)
    if records is None or not isinstance(records, Sequence):
        raise _mi1_reject(
            MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
            "INVALID_EMBEDDING_CAPTURE_RECORDS",
        )
    out: list[StagedVectorRowInput] = []
    for rec in records:
        vec_obj = getattr(rec, "vector", None)
        if vec_obj is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                "MISSING_VECTOR_ON_CAPTURE_RECORD",
            )
        cid = _mi1_require_uuid(
            getattr(rec, "chunk_id", None),
            "INVALID_CAPTURE_CHUNK_ID",
            code=MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
        )
        tid = _mi1_require_uuid(
            getattr(rec, "tenant_id", None),
            "INVALID_CAPTURE_TENANT_ID",
            code=MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
        )
        rev_id = _mi1_require_uuid(
            getattr(rec, "document_revision_id", None),
            "INVALID_CAPTURE_REVISION_ID",
            code=MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
        )
        vals = tuple(getattr(vec_obj, "values", ()))
        fp32_bytes, actual_sha = _mi1_pack_and_verify_fp32_vector(
            vals, cfg, chunk_id=str(cid)
        )
        declared_bytes = getattr(vec_obj, "fp32_le_bytes", None)
        declared_sha = getattr(vec_obj, "vector_sha256", None)
        if declared_bytes != fp32_bytes or declared_sha != actual_sha:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                "CAPTURE_VECTOR_BYTES_OR_SHA256_MISMATCH",
                chunk_id=str(cid),
            )
        out.append(
            StagedVectorRowInput(
                tenant_id=tid,
                chunk_id=cid,
                document_revision_id=rev_id,
                chunk_text_sha256=_mi1_require_sha256(
                    getattr(rec, "chunk_text_sha256", None),
                    "INVALID_CAPTURE_CHUNK_TEXT_SHA256",
                    code=MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                ),
                vector_content_id=_mi1_require_sha256(
                    getattr(rec, "vector_content_id", None),
                    "INVALID_CAPTURE_VECTOR_CONTENT_ID",
                    code=MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                ),
                vector_values=vals,
                vector_fp32_le_bytes=fp32_bytes,
                vector_sha256=actual_sha,
            )
        )
    return tuple(out)


@dataclass(frozen=True, slots=True)
class MilvusPhysicalRow:
    """Exact 10-field physical row stored inside an isolated Milvus target collection."""

    chunk_id: str
    tenant_id: str
    corpus_generation_id: str
    owner_sha256: str
    manifest_sha256: str
    artifact_sha256: str
    index_sha256: str
    chunk_sha256: str
    vector_sha256: str
    embedding: tuple[float, ...]

    def estimated_rpc_bytes(self) -> int:
        # 3x36 + 6x64 ASCII strings + 1024*4 float32 vector + field overhead
        return 3 * 36 + 6 * 64 + len(self.embedding) * 4 + 128


@dataclass(frozen=True, slots=True)
class MilvusIndexDescriptor:
    """Observed HNSW index readiness metadata from Milvus."""

    field_name: str
    index_type: str
    metric_type: str
    m: int
    ef_construction: int
    state: str
    indexed_rows: int
    total_rows: int
    pending_rows: int
    failed_rows: int


@dataclass(frozen=True, slots=True)
class MilvusCollectionDescriptor:
    """Observed physical collection metadata from Milvus."""

    locator: str
    server_collection_id: str
    schema_digest: str
    owner_sha256: str
    partition_names: tuple[str, ...]
    auto_id: bool
    enable_dynamic_field: bool
    shards_num: int
    flushed: bool
    loaded: bool
    reader_visible: bool
    quarantined: bool
    reported_entity_count: int
    index: MilvusIndexDescriptor | None
    writes_stopped: bool = False


@dataclass(frozen=True, slots=True)
class MilvusReadbackPage:
    """Single bounded Strong-consistency pagination response from a read-only client."""

    page_index: int
    consistency_level: str
    rows: tuple[MilvusPhysicalRow, ...]
    exhausted: bool


@dataclass(frozen=True, slots=True)
class MilvusSmokeQueryHit:
    """Single candidate hit returned by the bounded HNSW smoke query."""

    chunk_id: str
    tenant_id: str
    score: float


@dataclass(frozen=True, slots=True)
class WriterCapabilityToken:
    """Opaque per-target, per-attempt write token (revoked irreversibly on STOP_WRITES)."""

    capability_id: UUID
    locator: str
    server_collection_id: str
    owner_sha256: str
    attempt_count: int


@dataclass(frozen=True, slots=True)
class ReaderCapabilityToken:
    """Scoped opaque read-only capability issued ONLY for verified ACTIVE sealed targets."""

    capability_id: UUID
    locator: str
    server_collection_id: str
    tenant_id: UUID
    corpus_generation_id: UUID
    activation_epoch: int
    attempt_count: int
    verification_evidence_sha256: str


@dataclass(frozen=True, slots=True)
class MilvusIndexManifest:
    """Immutable index & readback manifest binding exact target, membership, model, artifact, and index."""

    schema_version: Literal["phase6-kb65-milvus-index-manifest/1.0"]
    deployment_id: UUID
    cluster_id: UUID
    run_id: UUID
    tenant_id: UUID
    corpus_generation_id: UUID
    activation_epoch: int
    attempt_count: int
    locator: str | None
    server_collection_id: str | None
    owner_sha256: str
    schema_digest: str | None
    embedding_model_id: str
    embedding_revision: str
    embedding_artifact_sha256: str
    embedding_dimension: int
    index_config_fingerprint: str
    knowledge_policy_fingerprint: str
    manifest_fingerprint: str
    index_type: str
    metric_type: str
    hnsw_m: int
    hnsw_ef_construction: int
    hnsw_ef_search: int
    consistency_level: Literal["Strong"]
    explicit_empty: bool
    verified_chunk_count: int
    verified_chunk_ids_sha256: str
    row_root_sha256: str
    verification_evidence_sha256: str
    readback_passes_completed: int
    manifest_sha256: str


@dataclass(frozen=True, slots=True)
class MilvusStagingVerificationResult:
    """Complete verified MI1 staging outcome: index manifest + native 17-key receipt."""

    index_manifest: MilvusIndexManifest
    receipt_bytes: bytes
    receipt_sha256: str
    verified_at: datetime
    verified_chunk_count: int
    verified_chunk_ids_sha256: str
    verification_evidence_sha256: str
    explicit_empty: bool


@dataclass(frozen=True, slots=True)
class ActiveGenerationProjection:
    """Durable PostgreSQL generation projection consumed by ColdStartMilvusTargetResolver (zero claim secret)."""

    tenant_id: UUID
    corpus_generation_id: UUID
    activation_epoch: int
    attempt_count: int
    state: CorpusGenerationState
    manifest_fingerprint: str
    knowledge_policy_fingerprint: str
    embedding_artifact_sha256: str
    index_config_fingerprint: str
    eligible_chunk_count: int
    verified_chunk_ids_sha256: str
    verification_receipt_sha256: str
    verification_evidence_sha256: str


class MilvusVectorStorePort(Protocol):
    """Typed capability-fenced vector store port isolating writer, verifier, and reader paths."""

    @property
    def is_real_milvus_client(self) -> bool: ...

    def has_collection(self, locator: str) -> bool: ...

    def create_isolated_collection(
        self,
        *,
        locator: str,
        owner_sha256: str,
        schema_digest: str,
        attempt_count: int,
    ) -> tuple[str, WriterCapabilityToken]: ...

    def insert_batch(
        self,
        writer: WriterCapabilityToken,
        rows: tuple[MilvusPhysicalRow, ...],
    ) -> tuple[int, tuple[str, ...]]: ...

    def stop_and_revoke_writes(self, writer: WriterCapabilityToken) -> None: ...

    def flush_and_build_hnsw_index(
        self,
        *,
        locator: str,
        policy: KnowledgePolicyConfig,
    ) -> MilvusIndexDescriptor: ...

    def load_collection(self, locator: str) -> None: ...

    def release_collection(self, locator: str) -> None: ...

    def describe_collection(self, locator: str) -> MilvusCollectionDescriptor: ...

    def readback_page(
        self,
        *,
        locator: str,
        page_index: int,
        page_size: int,
        consistency_level: str,
    ) -> MilvusReadbackPage: ...

    def lookup_by_chunk_id(
        self,
        *,
        locator: str,
        chunk_id: str,
        consistency_level: str,
    ) -> tuple[MilvusPhysicalRow, ...]: ...

    def smoke_search_hnsw(
        self,
        *,
        locator: str,
        tenant_id: str,
        query_vector: tuple[float, ...],
        limit: int,
        ef_search: int,
        consistency_level: str,
    ) -> tuple[MilvusSmokeQueryHit, ...]: ...

    def quarantine_collection(self, locator: str) -> None: ...

    def mark_reader_visible_after_active_seal(
        self,
        *,
        locator: str,
        server_collection_id: str,
    ) -> None: ...

    def active_reader_pins(self, locator: str) -> int: ...

    def drop_collection_exact(
        self,
        *,
        locator: str,
        server_collection_id: str,
    ) -> bool: ...


class _InMemoryCollectionState:
    __slots__ = (
        "locator",
        "server_collection_id",
        "owner_sha256",
        "schema_digest",
        "attempt_count",
        "active_writer_id",
        "writes_stopped",
        "flushed",
        "loaded",
        "reader_visible",
        "quarantined",
        "index",
        "rows",
        "consistency_override",
        "omit_exhaustion_page",
        "reader_pins",
    )

    def __init__(
        self,
        *,
        locator: str,
        server_collection_id: str,
        owner_sha256: str,
        schema_digest: str,
        attempt_count: int,
        active_writer_id: UUID,
    ) -> None:
        self.locator = locator
        self.server_collection_id = server_collection_id
        self.owner_sha256 = owner_sha256
        self.schema_digest = schema_digest
        self.attempt_count = attempt_count
        self.active_writer_id: UUID | None = active_writer_id
        self.writes_stopped = False
        self.flushed = False
        self.loaded = False
        self.reader_visible = False
        self.quarantined = False
        self.index: MilvusIndexDescriptor | None = None
        self.rows: list[MilvusPhysicalRow] = []
        self.consistency_override: str | None = None
        self.omit_exhaustion_page: bool = False
        self.reader_pins: int = 0


class InMemoryIsolatedMilvusStore:
    """Deterministic offline isolated Milvus store implementing strict D65-06/D65-07 semantics."""

    def __init__(self) -> None:
        self._collections: dict[str, _InMemoryCollectionState] = {}
        self._next_collection_id: int = 450000000000000001
        self.release_calls: int = 0
        self.load_calls: int = 0

    @property
    def is_real_milvus_client(self) -> bool:
        return False

    def has_collection(self, locator: str) -> bool:
        return locator in self._collections

    def create_isolated_collection(
        self,
        *,
        locator: str,
        owner_sha256: str,
        schema_digest: str,
        attempt_count: int,
    ) -> tuple[str, WriterCapabilityToken]:
        if _MI1_LOCATOR_RE.fullmatch(locator) is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "INVALID_COLLECTION_LOCATOR",
                locator=locator,
            )
        if locator in self._collections:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONCURRENT_OR_DUPLICATE_WRITER_CONFLICT,
                "COLLECTION_ALREADY_EXISTS_FOR_ATTEMPT",
                locator=locator,
            )
        if schema_digest != MILVUS_PHYSICAL_SCHEMA_DIGEST:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "SCHEMA_DIGEST_MISMATCH_ON_CREATE",
                locator=locator,
            )
        cid_str = str(self._next_collection_id)
        self._next_collection_id += 1
        cap_id = uuid4()
        self._collections[locator] = _InMemoryCollectionState(
            locator=locator,
            server_collection_id=cid_str,
            owner_sha256=owner_sha256,
            schema_digest=schema_digest,
            attempt_count=attempt_count,
            active_writer_id=cap_id,
        )
        token = WriterCapabilityToken(
            capability_id=cap_id,
            locator=locator,
            server_collection_id=cid_str,
            owner_sha256=owner_sha256,
            attempt_count=attempt_count,
        )
        return cid_str, token

    def insert_batch(
        self,
        writer: WriterCapabilityToken,
        rows: tuple[MilvusPhysicalRow, ...],
    ) -> tuple[int, tuple[str, ...]]:
        if not isinstance(writer, WriterCapabilityToken):
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE,
                "INVALID_WRITER_CAPABILITY",
            )
        state = self._collections.get(writer.locator)
        if state is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "TARGET_COLLECTION_NOT_FOUND",
                locator=writer.locator,
            )
        if (
            state.quarantined
            or state.writes_stopped
            or state.active_writer_id != writer.capability_id
            or state.server_collection_id != writer.server_collection_id
            or state.owner_sha256 != writer.owner_sha256
            or state.attempt_count != writer.attempt_count
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE,
                "STALE_OR_REVOKED_WRITER_REJECTED",
                locator=writer.locator,
            )
        if len(rows) > MILVUS_MAX_INSERT_ROWS_PER_RPC:
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITE_BATCH_BUDGET_EXCEEDED,
                "INSERT_BATCH_EXCEEDS_64_ROWS",
                locator=writer.locator,
            )
        est_bytes = sum(r.estimated_rpc_bytes() for r in rows)
        if est_bytes > MILVUS_MAX_INSERT_BYTES_PER_RPC:
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITE_BATCH_BUDGET_EXCEEDED,
                "INSERT_BATCH_EXCEEDS_1MIB",
                locator=writer.locator,
            )
        if len(state.rows) + len(rows) > MAX_CHUNKS_PER_GENERATION:
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITE_BATCH_BUDGET_EXCEEDED,
                "TOTAL_ROWS_EXCEEDS_4096_CAP",
                locator=writer.locator,
            )
        pks: list[str] = []
        for row in rows:
            state.rows.append(row)
            pks.append(row.chunk_id)
        return len(rows), tuple(pks)

    def stop_and_revoke_writes(self, writer: WriterCapabilityToken) -> None:
        state = self._collections.get(writer.locator)
        if state is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "TARGET_COLLECTION_NOT_FOUND",
                locator=writer.locator,
            )
        if (
            state.active_writer_id != writer.capability_id
            or state.server_collection_id != writer.server_collection_id
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE,
                "CANNOT_STOP_WITH_STALE_WRITER",
                locator=writer.locator,
            )
        state.writes_stopped = True
        state.active_writer_id = None

    def flush_and_build_hnsw_index(
        self,
        *,
        locator: str,
        policy: KnowledgePolicyConfig,
    ) -> MilvusIndexDescriptor:
        state = self._collections.get(locator)
        if state is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "TARGET_COLLECTION_NOT_FOUND",
                locator=locator,
            )
        if not state.writes_stopped:
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE,
                "MUST_STOP_WRITES_BEFORE_INDEX_BUILD",
                locator=locator,
            )
        state.flushed = True
        total = len(state.rows)
        if (
            policy.index.m is None
            or policy.index.ef_construction is None
            or policy.index.ef_search is None
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "HNSW_INDEX_PARAMS_REQUIRED",
                locator=locator,
            )
        idx = MilvusIndexDescriptor(
            field_name="embedding",
            index_type=str(policy.index.index_type),
            metric_type=str(policy.index.metric),
            m=int(policy.index.m),
            ef_construction=int(policy.index.ef_construction),
            state="Finished",
            indexed_rows=total,
            total_rows=total,
            pending_rows=0,
            failed_rows=0,
        )
        state.index = idx
        return idx

    def load_collection(self, locator: str) -> None:
        state = self._collections.get(locator)
        if state is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "TARGET_COLLECTION_NOT_FOUND",
                locator=locator,
            )
        if not state.flushed or state.index is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "COLLECTION_NOT_FLUSHED_OR_INDEXED",
                locator=locator,
            )
        state.loaded = True
        self.load_calls += 1

    def release_collection(self, locator: str) -> None:
        state = self._collections.get(locator)
        if state is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "TARGET_COLLECTION_NOT_FOUND",
                locator=locator,
            )
        state.loaded = False
        self.release_calls += 1

    def describe_collection(self, locator: str) -> MilvusCollectionDescriptor:
        state = self._collections.get(locator)
        if state is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "TARGET_COLLECTION_NOT_FOUND",
                locator=locator,
            )
        return MilvusCollectionDescriptor(
            locator=state.locator,
            server_collection_id=state.server_collection_id,
            schema_digest=state.schema_digest,
            owner_sha256=state.owner_sha256,
            partition_names=("_default",),
            auto_id=False,
            enable_dynamic_field=False,
            shards_num=1,
            flushed=state.flushed,
            loaded=state.loaded,
            reader_visible=state.reader_visible,
            quarantined=state.quarantined,
            reported_entity_count=len(state.rows),
            index=state.index,
            writes_stopped=state.writes_stopped,
        )

    def readback_page(
        self,
        *,
        locator: str,
        page_index: int,
        page_size: int,
        consistency_level: str,
    ) -> MilvusReadbackPage:
        if consistency_level != MILVUS_CONSISTENCY_LEVEL:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "READBACK_REQUIRES_STRONG_CONSISTENCY",
                locator=locator,
            )
        state = self._collections.get(locator)
        if state is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "TARGET_COLLECTION_NOT_FOUND",
                locator=locator,
            )
        if not state.loaded:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "COLLECTION_NOT_LOADED_FOR_READBACK",
                locator=locator,
            )
        start = page_index * page_size
        end = start + page_size
        slice_rows = tuple(state.rows[start:end])
        eff_consistency = (
            state.consistency_override
            if state.consistency_override is not None
            else MILVUS_CONSISTENCY_LEVEL
        )
        # Explicit empty exhaustion page follows the last data page unless fault-injected
        if state.omit_exhaustion_page and len(slice_rows) == 0:
            return MilvusReadbackPage(
                page_index=page_index,
                consistency_level=eff_consistency,
                rows=(),
                exhausted=False,
            )
        return MilvusReadbackPage(
            page_index=page_index,
            consistency_level=eff_consistency,
            rows=slice_rows,
            exhausted=len(slice_rows) == 0,
        )

    def lookup_by_chunk_id(
        self,
        *,
        locator: str,
        chunk_id: str,
        consistency_level: str,
    ) -> tuple[MilvusPhysicalRow, ...]:
        if consistency_level != MILVUS_CONSISTENCY_LEVEL:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "LOOKUP_REQUIRES_STRONG_CONSISTENCY",
                locator=locator,
            )
        state = self._collections.get(locator)
        if state is None or not state.loaded:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "COLLECTION_UNAVAILABLE_FOR_LOOKUP",
                locator=locator,
            )
        return tuple(r for r in state.rows if r.chunk_id == chunk_id)

    def smoke_search_hnsw(
        self,
        *,
        locator: str,
        tenant_id: str,
        query_vector: tuple[float, ...],
        limit: int,
        ef_search: int,
        consistency_level: str,
    ) -> tuple[MilvusSmokeQueryHit, ...]:
        if consistency_level != MILVUS_CONSISTENCY_LEVEL:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "SMOKE_SEARCH_REQUIRES_STRONG_CONSISTENCY",
                locator=locator,
            )
        if not _mi1_strict_int(limit) or not (
            1 <= limit <= MILVUS_MAX_SMOKE_CANDIDATES
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "SMOKE_LIMIT_OUT_OF_BOUNDS",
                locator=locator,
            )
        state = self._collections.get(locator)
        if state is None or not state.loaded or state.index is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "COLLECTION_NOT_READY_FOR_SMOKE_SEARCH",
                locator=locator,
            )
        scored: list[MilvusSmokeQueryHit] = []
        for row in state.rows:
            if row.tenant_id != tenant_id:
                continue
            dot = sum(a * b for a, b in zip(query_vector, row.embedding, strict=True))
            scored.append(
                MilvusSmokeQueryHit(
                    chunk_id=row.chunk_id,
                    tenant_id=row.tenant_id,
                    score=float(dot),
                )
            )
        scored.sort(key=lambda h: (-h.score, h.chunk_id))
        return tuple(scored[:limit])

    def quarantine_collection(self, locator: str) -> None:
        state = self._collections.get(locator)
        if state is not None:
            state.quarantined = True
            state.writes_stopped = True
            state.active_writer_id = None
            state.reader_visible = False

    def mark_reader_visible_after_active_seal(
        self,
        *,
        locator: str,
        server_collection_id: str,
    ) -> None:
        state = self._collections.get(locator)
        if state is None or state.server_collection_id != server_collection_id:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "CANNOT_EXPOSE_MISMATCHED_OR_MISSING_TARGET",
                locator=locator,
            )
        if state.quarantined or not state.writes_stopped or not state.loaded:
            raise _mi1_reject(
                MilvusStagingRejectionCode.TARGET_NOT_VISIBLE_TO_READERS,
                "CANNOT_EXPOSE_UNSEALED_OR_QUARANTINED_TARGET",
                locator=locator,
            )
        state.reader_visible = True

    def acquire_reader_pin(self, locator: str) -> None:
        state = self._collections.get(locator)
        if state is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "TARGET_COLLECTION_NOT_FOUND",
                locator=locator,
            )
        state.reader_pins += 1

    def release_reader_pin(self, locator: str) -> None:
        state = self._collections.get(locator)
        if state is not None and state.reader_pins > 0:
            state.reader_pins -= 1

    def active_reader_pins(self, locator: str) -> int:
        state = self._collections.get(locator)
        return 0 if state is None else state.reader_pins

    def drop_collection_exact(
        self,
        *,
        locator: str,
        server_collection_id: str,
    ) -> bool:
        state = self._collections.get(locator)
        if state is None:
            return False
        if state.server_collection_id != server_collection_id:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "DROP_SERVER_COLLECTION_ID_MISMATCH",
                locator=locator,
            )
        if state.reader_pins > 0:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "CANNOT_DROP_PINNED_COLLECTION",
                locator=locator,
            )
        del self._collections[locator]
        return True


class _LiveMilvusLocalState:
    __slots__ = (
        "server_collection_id",
        "owner_sha256",
        "attempt_count",
        "active_writer_id",
        "writes_stopped",
        "flushed",
        "quarantined",
        "reader_visible",
        "inserted_rows_count",
        "reader_pins",
        "active_iterator",
        "iterator_next_page",
    )

    def __init__(
        self,
        *,
        server_collection_id: str,
        owner_sha256: str,
        attempt_count: int,
        active_writer_id: UUID | None,
    ) -> None:
        self.server_collection_id = server_collection_id
        self.owner_sha256 = owner_sha256
        self.attempt_count = attempt_count
        self.active_writer_id = active_writer_id
        self.writes_stopped = False
        self.flushed = False
        self.quarantined = False
        self.reader_visible = False
        self.inserted_rows_count = 0
        self.reader_pins = 0
        self.active_iterator: Any = None
        self.iterator_next_page: int = 0


_MI1_DB_NAME_RE: re.Pattern[str] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_MI1_OUTPUT_FIELDS: tuple[str, ...] = tuple(
    col[0] for col in MILVUS_PHYSICAL_SCHEMA_COLUMNS
)
_MI1_INDEX_NAME: Literal["kb65_embedding_hnsw"] = "kb65_embedding_hnsw"


def _mi1_normalize_dtype_name(raw_dtype: Any) -> str:
    """Normalize pymilvus DataType enum/int/str into canonical schema preimage dtype string."""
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


def _mi1_normalize_consistency_code(raw_level: Any) -> int:
    """Map Milvus consistency level (int or str/enum) to numeric code (Strong == 0)."""
    if isinstance(raw_level, int) and not isinstance(raw_level, bool):
        return raw_level
    text = str(getattr(raw_level, "name", raw_level)).strip().lower()
    mapping = {
        "strong": 0,
        "session": 1,
        "bounded": 2,
        "eventually": 3,
        "customized": 4,
    }
    return mapping.get(text, -1)


def _mi1_parse_row_dict(
    raw: Any,
    *,
    locator: str,
) -> MilvusPhysicalRow:
    """Strictly parse a Milvus returned row dict into a 10-field MilvusPhysicalRow."""
    if not isinstance(raw, dict):
        raise _mi1_reject(
            MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
            "MILVUS_ROW_NOT_A_DICT",
            locator=locator,
        )
    str_fields: dict[str, str] = {}
    for fname in _MI1_OUTPUT_FIELDS[:-1]:
        val = raw.get(fname)
        if type(val) is not str:  # noqa: E721
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                f"MILVUS_ROW_INVALID_FIELD_{fname.upper()}",
                locator=locator,
            )
        str_fields[fname] = val
    raw_emb = raw.get("embedding")
    if raw_emb is None or isinstance(raw_emb, (str, bytes)):
        raise _mi1_reject(
            MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
            "MILVUS_ROW_MISSING_EMBEDDING",
            locator=locator,
            chunk_id=str_fields.get("chunk_id"),
        )
    try:
        emb_tuple = tuple(float(v) for v in raw_emb)
    except (TypeError, ValueError) as exc:
        raise _mi1_reject(
            MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
            "MILVUS_ROW_EMBEDDING_NOT_FLOAT_SEQUENCE",
            locator=locator,
            chunk_id=str_fields.get("chunk_id"),
        ) from exc
    return MilvusPhysicalRow(
        chunk_id=str_fields["chunk_id"],
        tenant_id=str_fields["tenant_id"],
        corpus_generation_id=str_fields["corpus_generation_id"],
        owner_sha256=str_fields["owner_sha256"],
        manifest_sha256=str_fields["manifest_sha256"],
        artifact_sha256=str_fields["artifact_sha256"],
        index_sha256=str_fields["index_sha256"],
        chunk_sha256=str_fields["chunk_sha256"],
        vector_sha256=str_fields["vector_sha256"],
        embedding=emb_tuple,
    )


class LazyPymilvusVectorStoreAdapter:
    """Real Milvus 2.4.5 `MilvusVectorStorePort` adapter with lazy `pymilvus` import.

    Never imports `pymilvus` at module load time. Rejects embedded Milvus Lite,
    non-loopback remote endpoints, invalid database names, and default/anonymous
    credentials BEFORE attempting `importlib.import_module("pymilvus")`.
    Implements the full D65-06/D65-07 capability-fenced, Strong-consistency
    staging, HNSW indexing, readback, cold-start describe, and exact drop protocol.
    """

    _STRICT_LOOPBACK_URI_RE: re.Pattern[str] = re.compile(
        r"^https?://(?:127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})/?$",
        re.IGNORECASE,
    )
    _FORBIDDEN_DEFAULT_TOKENS_LOWER: frozenset[str] = frozenset(
        {"", "root:milvus", "milvus:milvus", "admin:admin", "default:default"}
    )

    def __init__(
        self,
        *,
        uri: str,
        auth_token: str,
        binding: MilvusDeploymentBinding,
        db_name: str = "default",
        timeout_seconds: float = 15.0,
        client_factory: Any = None,
    ) -> None:
        if not isinstance(binding, MilvusDeploymentBinding):
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "INVALID_DEPLOYMENT_BINDING",
            )
        binding.validate()
        if type(uri) is not str or not uri.strip():  # noqa: E721
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "EMPTY_MILVUS_URI",
            )
        clean_uri = uri.strip()
        low_uri = clean_uri.lower()
        if low_uri.endswith(".db") or "milvus_lite" in low_uri or "://" not in low_uri:
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "EMBEDDED_MILVUS_LITE_FORBIDDEN",
            )
        if any(ch in clean_uri for ch in ("@", "?", "#", "\\")) or any(
            ord(ch) < 32 or ch.isspace() for ch in clean_uri
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "UNSAFE_OR_USERINFO_MILVUS_URI_FORBIDDEN",
            )
        match = self._STRICT_LOOPBACK_URI_RE.fullmatch(clean_uri)
        if match is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "NON_LOOPBACK_MILVUS_ENDPOINT_FORBIDDEN",
            )
        port = int(match.group(1))
        if not (1 <= port <= 65_535):
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "INVALID_MILVUS_LOOPBACK_PORT",
            )
        if type(auth_token) is not str:  # noqa: E721
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "ANONYMOUS_OR_DEFAULT_MILVUS_CREDENTIALS_FORBIDDEN",
            )
        stripped_tok = auth_token.strip()
        if (
            stripped_tok.lower() in self._FORBIDDEN_DEFAULT_TOKENS_LOWER
            or len(stripped_tok) < 16
            or any(ch.isspace() or ord(ch) < 32 for ch in stripped_tok)
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "ANONYMOUS_OR_DEFAULT_MILVUS_CREDENTIALS_FORBIDDEN",
            )
        if type(db_name) is not str or _MI1_DB_NAME_RE.fullmatch(db_name) is None:  # noqa: E721
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "INVALID_MILVUS_DB_NAME",
            )
        if (
            not _mi1_finite_number(timeout_seconds)
            or float(timeout_seconds) <= 0.0
            or float(timeout_seconds) > 60.0
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "INVALID_MILVUS_TIMEOUT_SECONDS",
            )
        try:
            self._pymilvus: Any = importlib.import_module("pymilvus")
        except ImportError as exc:
            raise _mi1_reject(
                MilvusStagingRejectionCode.RUNTIME_DEPENDENCY_DEFERRED,
                "PYMILVUS_NOT_INSTALLED_DEFERRED_TO_AMD_P1_02",
            ) from exc
        self._uri = clean_uri
        self._auth_token = stripped_tok
        self._binding = binding
        self._db_name = db_name
        self._timeout = float(timeout_seconds)
        self._client_factory = client_factory
        self._client: Any = None
        self._states: dict[str, _LiveMilvusLocalState] = {}

    @property
    def is_real_milvus_client(self) -> bool:
        return True

    @property
    def uri(self) -> str:
        return self._uri

    @property
    def db_name(self) -> str:
        return self._db_name

    @property
    def binding(self) -> MilvusDeploymentBinding:
        return self._binding

    def _get_client(self) -> Any:
        if self._client is None:
            if self._client_factory is not None:
                self._client = self._client_factory(
                    self._pymilvus,
                    self._uri,
                    self._auth_token,
                    self._db_name,
                    self._timeout,
                )
            else:
                self._client = self._pymilvus.MilvusClient(
                    uri=self._uri,
                    token=self._auth_token,
                    db_name=self._db_name,
                    timeout=self._timeout,
                )
        return self._client

    def close(self) -> None:
        """Close any active query iterators and the underlying MilvusClient connection."""
        for st in self._states.values():
            if st.active_iterator is not None and hasattr(st.active_iterator, "close"):
                st.active_iterator.close()
            st.active_iterator = None
        if self._client is not None and hasattr(self._client, "close"):
            self._client.close()
        self._client = None

    def _set_server_properties(self, locator: str, props: dict[str, str]) -> None:
        client = self._get_client()
        alter_fn = getattr(client, "alter_collection_properties", None)
        if alter_fn is not None:
            try:
                alter_fn(
                    collection_name=locator,
                    properties=props,
                    timeout=self._timeout,
                )
            except TypeError:
                alter_fn(collection_name=locator, properties=props)

    def _require_valid_locator(self, locator: str) -> None:
        if type(locator) is not str or _MI1_LOCATOR_RE.fullmatch(locator) is None:  # noqa: E721
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "INVALID_COLLECTION_LOCATOR",
                locator=locator if isinstance(locator, str) else None,
            )

    def has_collection(self, locator: str) -> bool:
        self._require_valid_locator(locator)
        client = self._get_client()
        return bool(
            client.has_collection(collection_name=locator, timeout=self._timeout)
        )

    def create_isolated_collection(
        self,
        *,
        locator: str,
        owner_sha256: str,
        schema_digest: str,
        attempt_count: int,
    ) -> tuple[str, WriterCapabilityToken]:
        self._require_valid_locator(locator)
        _mi1_require_sha256(owner_sha256, "INVALID_OWNER_SHA256_ON_CREATE")
        if schema_digest != MILVUS_PHYSICAL_SCHEMA_DIGEST:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "SCHEMA_DIGEST_MISMATCH_ON_CREATE",
                locator=locator,
            )
        if not _mi1_strict_int(attempt_count) or not (
            1 <= attempt_count <= MILVUS_MAX_ATTEMPTS
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "INVALID_ATTEMPT_COUNT_ON_CREATE",
                locator=locator,
            )
        client = self._get_client()
        if client.has_collection(collection_name=locator, timeout=self._timeout):
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONCURRENT_OR_DUPLICATE_WRITER_CONFLICT,
                "COLLECTION_ALREADY_EXISTS_FOR_ATTEMPT",
                locator=locator,
            )
        desc_meta = json.dumps(
            {
                "kb65_attempt_count": attempt_count,
                "kb65_cluster_id": str(self._binding.cluster_id),
                "kb65_deployment_id": str(self._binding.deployment_id),
                "kb65_owner_sha256": owner_sha256,
                "kb65_run_id": str(self._binding.run_id),
            },
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        schema = client.create_schema(
            auto_id=False,
            enable_dynamic_field=False,
            description=desc_meta,
        )
        dt = self._pymilvus.DataType
        for col_name, col_dtype, col_width in MILVUS_PHYSICAL_SCHEMA_COLUMNS:
            if col_dtype == "VARCHAR":
                schema.add_field(
                    field_name=col_name,
                    datatype=dt.VARCHAR,
                    max_length=col_width,
                    is_primary=(col_name == "chunk_id"),
                )
            elif col_dtype == "FLOAT_VECTOR":
                schema.add_field(
                    field_name=col_name,
                    datatype=dt.FLOAT_VECTOR,
                    dim=col_width,
                )
            else:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                    "UNSUPPORTED_PHYSICAL_SCHEMA_DTYPE",
                    locator=locator,
                )

        client.create_collection(
            collection_name=locator,
            schema=schema,
            shards_num=1,
            consistency_level=MILVUS_CONSISTENCY_LEVEL,
            timeout=self._timeout,
        )
        raw_desc = client.describe_collection(
            collection_name=locator, timeout=self._timeout
        )
        server_cid = str(raw_desc.get("collection_id", ""))
        if _MI1_DECIMAL_ID_RE.fullmatch(server_cid) is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "INVALID_MILVUS_SERVER_COLLECTION_ID",
                locator=locator,
            )
        cap_id = uuid4()
        self._states[locator] = _LiveMilvusLocalState(
            server_collection_id=server_cid,
            owner_sha256=owner_sha256,
            attempt_count=attempt_count,
            active_writer_id=cap_id,
        )
        token = WriterCapabilityToken(
            capability_id=cap_id,
            locator=locator,
            server_collection_id=server_cid,
            owner_sha256=owner_sha256,
            attempt_count=attempt_count,
        )
        return server_cid, token

    def insert_batch(
        self,
        writer: WriterCapabilityToken,
        rows: tuple[MilvusPhysicalRow, ...],
    ) -> tuple[int, tuple[str, ...]]:
        if not isinstance(writer, WriterCapabilityToken):
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE,
                "INVALID_WRITER_CAPABILITY",
            )
        state = self._states.get(writer.locator)
        if state is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE,
                "UNKNOWN_OR_UNOWNED_WRITER_TARGET",
                locator=writer.locator,
            )
        if (
            state.quarantined
            or state.writes_stopped
            or state.active_writer_id != writer.capability_id
            or state.server_collection_id != writer.server_collection_id
            or state.owner_sha256 != writer.owner_sha256
            or state.attempt_count != writer.attempt_count
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE,
                "STALE_OR_REVOKED_WRITER_REJECTED",
                locator=writer.locator,
            )
        if len(rows) > MILVUS_MAX_INSERT_ROWS_PER_RPC:
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITE_BATCH_BUDGET_EXCEEDED,
                "INSERT_BATCH_EXCEEDS_64_ROWS",
                locator=writer.locator,
            )
        est_bytes = sum(r.estimated_rpc_bytes() for r in rows)
        if est_bytes > MILVUS_MAX_INSERT_BYTES_PER_RPC:
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITE_BATCH_BUDGET_EXCEEDED,
                "INSERT_BATCH_EXCEEDS_1MIB",
                locator=writer.locator,
            )
        if state.inserted_rows_count + len(rows) > MAX_CHUNKS_PER_GENERATION:
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITE_BATCH_BUDGET_EXCEEDED,
                "TOTAL_ROWS_EXCEEDS_4096_CAP",
                locator=writer.locator,
            )
        payload = [
            {
                "chunk_id": r.chunk_id,
                "tenant_id": r.tenant_id,
                "corpus_generation_id": r.corpus_generation_id,
                "owner_sha256": r.owner_sha256,
                "manifest_sha256": r.manifest_sha256,
                "artifact_sha256": r.artifact_sha256,
                "index_sha256": r.index_sha256,
                "chunk_sha256": r.chunk_sha256,
                "vector_sha256": r.vector_sha256,
                "embedding": [float(v) for v in r.embedding],
            }
            for r in rows
        ]
        client = self._get_client()
        resp = client.insert(
            collection_name=writer.locator,
            data=payload,
            timeout=self._timeout,
        )
        if isinstance(resp, dict):
            ins_count = int(resp.get("insert_count", -1))
            raw_ids = resp.get("ids", ())
        else:
            ins_count = int(getattr(resp, "insert_count", -1))
            raw_ids = getattr(resp, "primary_keys", getattr(resp, "ids", ()))
        pks = tuple(str(pk) for pk in raw_ids)
        expected_pks = tuple(r.chunk_id for r in rows)
        if ins_count != len(rows) or pks != expected_pks:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                "MILVUS_INSERT_ACK_MISMATCH",
                locator=writer.locator,
            )
        state.inserted_rows_count += ins_count
        return ins_count, pks

    def stop_and_revoke_writes(self, writer: WriterCapabilityToken) -> None:
        if not isinstance(writer, WriterCapabilityToken):
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE,
                "INVALID_WRITER_CAPABILITY",
            )
        state = self._states.get(writer.locator)
        if state is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "TARGET_COLLECTION_NOT_FOUND",
                locator=writer.locator,
            )
        if (
            state.active_writer_id != writer.capability_id
            or state.server_collection_id != writer.server_collection_id
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE,
                "CANNOT_STOP_WITH_STALE_WRITER",
                locator=writer.locator,
            )
        state.writes_stopped = True
        state.active_writer_id = None
        self._set_server_properties(writer.locator, {"kb65.writes_stopped": "true"})

    def _parse_index_descriptor(
        self,
        raw_idx: dict[str, Any],
        *,
        locator: str,
        fallback_total_rows: int | None = None,
    ) -> MilvusIndexDescriptor:
        raw_params = raw_idx.get("params")
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
        idx_type = str(raw_idx.get("index_type", params.get("index_type", "")))
        metric = str(raw_idx.get("metric_type", params.get("metric_type", "")))
        raw_m = raw_idx.get("M", params.get("M"))
        raw_ef = raw_idx.get("efConstruction", params.get("efConstruction"))
        try:
            m_val = int(raw_m) if raw_m is not None else -1
            ef_val = int(raw_ef) if raw_ef is not None else -1
        except (TypeError, ValueError) as exc:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "INVALID_MILVUS_INDEX_PARAMS",
                locator=locator,
            ) from exc
        state_val = str(raw_idx.get("state", "Finished"))
        total_rows = int(
            raw_idx.get(
                "total_rows",
                fallback_total_rows if fallback_total_rows is not None else 0,
            )
        )
        indexed_rows = int(raw_idx.get("indexed_rows", total_rows))
        pending_rows = int(
            raw_idx.get("pending_index_rows", raw_idx.get("pending_rows", 0))
        )
        failed_rows = int(raw_idx.get("failed_rows", 0))
        return MilvusIndexDescriptor(
            field_name=str(raw_idx.get("field_name", "embedding")),
            index_type=idx_type,
            metric_type=metric,
            m=m_val,
            ef_construction=ef_val,
            state=state_val,
            indexed_rows=indexed_rows,
            total_rows=total_rows,
            pending_rows=pending_rows,
            failed_rows=failed_rows,
        )

    def flush_and_build_hnsw_index(
        self,
        *,
        locator: str,
        policy: KnowledgePolicyConfig,
    ) -> MilvusIndexDescriptor:
        self._require_valid_locator(locator)
        state = self._states.get(locator)
        if state is None or not state.writes_stopped:
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE,
                "MUST_STOP_WRITES_BEFORE_INDEX_BUILD",
                locator=locator,
            )
        if (
            policy.index.m is None
            or policy.index.ef_construction is None
            or policy.index.ef_search is None
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "HNSW_INDEX_PARAMS_REQUIRED",
                locator=locator,
            )
        client = self._get_client()
        client.flush(collection_name=locator, timeout=self._timeout)
        state.flushed = True
        self._set_server_properties(locator, {"kb65.flushed": "true"})

        idx_params = client.prepare_index_params()
        idx_params.add_index(
            field_name="embedding",
            index_type=str(policy.index.index_type),
            metric_type=str(policy.index.metric),
            index_name=_MI1_INDEX_NAME,
            params={
                "M": int(policy.index.m),
                "efConstruction": int(policy.index.ef_construction),
            },
        )
        client.create_index(
            collection_name=locator,
            index_params=idx_params,
            timeout=self._timeout,
        )

        deadline = time.monotonic() + MILVUS_MAX_READBACK_PASS_SECONDS
        stats = client.get_collection_stats(
            collection_name=locator, timeout=self._timeout
        )
        reported_count = int(stats.get("row_count", 0))
        while True:
            raw_idx = client.describe_index(
                collection_name=locator,
                index_name=_MI1_INDEX_NAME,
                timeout=self._timeout,
            )
            desc_idx = self._parse_index_descriptor(
                raw_idx if isinstance(raw_idx, dict) else {},
                locator=locator,
                fallback_total_rows=reported_count,
            )
            if desc_idx.failed_rows > 0:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                    "MILVUS_HNSW_INDEX_BUILD_FAILED_ROWS",
                    locator=locator,
                )
            if (
                desc_idx.state == "Finished"
                and desc_idx.pending_rows == 0
                and desc_idx.indexed_rows == desc_idx.total_rows
            ):
                return desc_idx
            if time.monotonic() >= deadline:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                    "MILVUS_HNSW_INDEX_BUILD_TIMEOUT",
                    locator=locator,
                )
            time.sleep(0.1)

    def load_collection(self, locator: str) -> None:
        self._require_valid_locator(locator)
        client = self._get_client()
        client.load_collection(collection_name=locator, timeout=self._timeout)
        load_info = client.get_load_state(
            collection_name=locator, timeout=self._timeout
        )
        state_val = load_info.get("state") if isinstance(load_info, dict) else load_info
        if str(getattr(state_val, "name", state_val)).strip().lower() != "loaded":
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "MILVUS_COLLECTION_NOT_LOADED",
                locator=locator,
            )

    def release_collection(self, locator: str) -> None:
        self._require_valid_locator(locator)
        client = self._get_client()
        client.release_collection(collection_name=locator, timeout=self._timeout)

    def describe_collection(self, locator: str) -> MilvusCollectionDescriptor:
        self._require_valid_locator(locator)
        client = self._get_client()
        if not client.has_collection(collection_name=locator, timeout=self._timeout):
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "TARGET_COLLECTION_NOT_FOUND",
                locator=locator,
            )
        raw = client.describe_collection(collection_name=locator, timeout=self._timeout)
        server_cid = str(raw.get("collection_id", ""))
        if _MI1_DECIMAL_ID_RE.fullmatch(server_cid) is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "INVALID_MILVUS_SERVER_COLLECTION_ID",
                locator=locator,
            )
        raw_fields = raw.get("fields", ())
        cols_preimage: list[list[Any]] = []
        primary_field = ""
        partition_key_enabled = False
        for fld in raw_fields:
            fname = str(fld.get("name", ""))
            dtype_str = _mi1_normalize_dtype_name(fld.get("type"))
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
        part_names = tuple(
            str(p)
            for p in client.list_partitions(
                collection_name=locator, timeout=self._timeout
            )
        )
        default_part = part_names[0] if len(part_names) == 1 else ",".join(part_names)
        consistency_code = _mi1_normalize_consistency_code(
            raw.get("consistency_level", 0)
        )
        computed_schema_digest = _kb65_hash(
            "schema",
            [
                cols_preimage,
                primary_field,
                auto_id,
                enable_dynamic_field,
                partition_key_enabled,
                shards_num,
                default_part,
                consistency_code,
            ],
        )

        # Parse owner_sha256 durably from server description JSON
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

        props = raw.get("properties") if isinstance(raw.get("properties"), dict) else {}
        local = self._states.get(locator)
        if not owner_sha256 and local is not None:
            owner_sha256 = local.owner_sha256

        load_info = client.get_load_state(
            collection_name=locator, timeout=self._timeout
        )
        load_state_val = (
            load_info.get("state") if isinstance(load_info, dict) else load_info
        )
        loaded = (
            str(getattr(load_state_val, "name", load_state_val)).strip().lower()
            == "loaded"
        )

        stats = client.get_collection_stats(
            collection_name=locator, timeout=self._timeout
        )
        reported_count = int(stats.get("row_count", 0))

        idx_desc: MilvusIndexDescriptor | None = None
        idx_names = list(
            client.list_indexes(collection_name=locator, timeout=self._timeout)
        )
        if idx_names:
            target_idx_name = (
                _MI1_INDEX_NAME if _MI1_INDEX_NAME in idx_names else str(idx_names[0])
            )
            raw_idx = client.describe_index(
                collection_name=locator,
                index_name=target_idx_name,
                timeout=self._timeout,
            )
            if isinstance(raw_idx, dict) and raw_idx:
                idx_desc = self._parse_index_descriptor(
                    raw_idx,
                    locator=locator,
                    fallback_total_rows=reported_count,
                )

        writes_stopped = str(
            props.get("kb65.writes_stopped", "")
        ).lower() == "true" or (local is not None and local.writes_stopped)
        quarantined = str(props.get("kb65.quarantined", "")).lower() == "true" or (
            local is not None and local.quarantined
        )
        reader_visible = str(
            props.get("kb65.reader_visible", "")
        ).lower() == "true" or (local is not None and local.reader_visible)
        flushed = (
            str(props.get("kb65.flushed", "")).lower() == "true"
            or (local is not None and local.flushed)
            or (idx_desc is not None and idx_desc.state == "Finished")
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

    def readback_page(
        self,
        *,
        locator: str,
        page_index: int,
        page_size: int,
        consistency_level: str,
    ) -> MilvusReadbackPage:
        self._require_valid_locator(locator)
        if consistency_level != MILVUS_CONSISTENCY_LEVEL:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "READBACK_REQUIRES_STRONG_CONSISTENCY",
                locator=locator,
            )
        if not _mi1_strict_int(page_index) or page_index < 0:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_BUDGET_EXCEEDED,
                "INVALID_READBACK_PAGE_INDEX",
                locator=locator,
            )
        if not _mi1_strict_int(page_size) or not (
            1 <= page_size <= MILVUS_MAX_READBACK_PAGE_ROWS
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_BUDGET_EXCEEDED,
                "INVALID_READBACK_PAGE_SIZE",
                locator=locator,
            )
        client = self._get_client()
        state = self._states.get(locator)
        raw_rows: list[Any]
        if hasattr(client, "query_iterator") and state is not None:
            if page_index == 0:
                if state.active_iterator is not None and hasattr(
                    state.active_iterator, "close"
                ):
                    state.active_iterator.close()
                state.active_iterator = client.query_iterator(
                    collection_name=locator,
                    batch_size=page_size,
                    filter="",
                    output_fields=list(_MI1_OUTPUT_FIELDS),
                    consistency_level=MILVUS_CONSISTENCY_LEVEL,
                )
                state.iterator_next_page = 0
            if state.active_iterator is None or page_index != state.iterator_next_page:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.READBACK_BUDGET_EXCEEDED,
                    "NON_SEQUENTIAL_READBACK_PAGE_INDEX",
                    locator=locator,
                )
            batch = state.active_iterator.next()
            state.iterator_next_page += 1
            raw_rows = list(batch) if batch else []
            if not raw_rows:
                if hasattr(state.active_iterator, "close"):
                    state.active_iterator.close()
                state.active_iterator = None
        else:
            raw_rows = list(
                client.query(
                    collection_name=locator,
                    filter="",
                    output_fields=list(_MI1_OUTPUT_FIELDS),
                    offset=page_index * page_size,
                    limit=page_size,
                    consistency_level=MILVUS_CONSISTENCY_LEVEL,
                    timeout=self._timeout,
                )
            )
        parsed = tuple(_mi1_parse_row_dict(r, locator=locator) for r in raw_rows)
        return MilvusReadbackPage(
            page_index=page_index,
            consistency_level=MILVUS_CONSISTENCY_LEVEL,
            rows=parsed,
            exhausted=len(parsed) == 0,
        )

    def lookup_by_chunk_id(
        self,
        *,
        locator: str,
        chunk_id: str,
        consistency_level: str,
    ) -> tuple[MilvusPhysicalRow, ...]:
        self._require_valid_locator(locator)
        if consistency_level != MILVUS_CONSISTENCY_LEVEL:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "LOOKUP_REQUIRES_STRONG_CONSISTENCY",
                locator=locator,
            )
        try:
            canon_cid = str(UUID(chunk_id))
        except (TypeError, ValueError) as exc:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                "INVALID_LOOKUP_CHUNK_UUID",
                locator=locator,
            ) from exc
        client = self._get_client()
        raw_rows = client.query(
            collection_name=locator,
            filter=f'chunk_id == "{canon_cid}"',
            output_fields=list(_MI1_OUTPUT_FIELDS),
            consistency_level=MILVUS_CONSISTENCY_LEVEL,
            timeout=self._timeout,
        )
        return tuple(_mi1_parse_row_dict(r, locator=locator) for r in raw_rows)

    def smoke_search_hnsw(
        self,
        *,
        locator: str,
        tenant_id: str,
        query_vector: tuple[float, ...],
        limit: int,
        ef_search: int,
        consistency_level: str,
    ) -> tuple[MilvusSmokeQueryHit, ...]:
        self._require_valid_locator(locator)
        if consistency_level != MILVUS_CONSISTENCY_LEVEL:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "SMOKE_SEARCH_REQUIRES_STRONG_CONSISTENCY",
                locator=locator,
            )
        if not _mi1_strict_int(limit) or not (
            1 <= limit <= MILVUS_MAX_SMOKE_CANDIDATES
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "SMOKE_LIMIT_OUT_OF_BOUNDS",
                locator=locator,
            )
        if not _mi1_strict_int(ef_search) or ef_search < 1:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "SMOKE_EF_SEARCH_INVALID",
                locator=locator,
            )
        if len(query_vector) != PINNED_BGE_M3_DIMENSION:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                "SMOKE_QUERY_VECTOR_DIMENSION_MISMATCH",
                locator=locator,
            )
        try:
            canon_tid = str(UUID(tenant_id))
        except (TypeError, ValueError) as exc:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                "INVALID_SMOKE_TENANT_UUID",
                locator=locator,
            ) from exc
        client = self._get_client()
        results = client.search(
            collection_name=locator,
            data=[[float(v) for v in query_vector]],
            anns_field="embedding",
            search_params={"metric_type": "COSINE", "params": {"ef": ef_search}},
            limit=limit,
            filter=f'tenant_id == "{canon_tid}"',
            output_fields=["chunk_id", "tenant_id"],
            consistency_level=MILVUS_CONSISTENCY_LEVEL,
            timeout=self._timeout,
        )
        if not results:
            return ()
        hits: list[MilvusSmokeQueryHit] = []
        for hit in results[0]:
            if isinstance(hit, dict):
                raw_ent = hit.get("entity")
                ent_dict: dict[str, Any] = raw_ent if isinstance(raw_ent, dict) else {}
                cid_val = str(ent_dict.get("chunk_id", hit.get("id", "")))
                tid_val = str(ent_dict.get("tenant_id", ""))
                raw_score = hit.get("distance", hit.get("score", 0.0))
                score_val = float(raw_score) if raw_score is not None else 0.0
            else:
                entity = getattr(hit, "entity", None)
                cid_val = str(
                    entity.get("chunk_id")
                    if isinstance(entity, dict)
                    else getattr(hit, "id", "")
                )
                tid_val = str(
                    entity.get("tenant_id") if isinstance(entity, dict) else ""
                )
                raw_score_obj = getattr(hit, "distance", getattr(hit, "score", 0.0))
                score_val = float(raw_score_obj) if raw_score_obj is not None else 0.0
            hits.append(
                MilvusSmokeQueryHit(
                    chunk_id=cid_val,
                    tenant_id=tid_val,
                    score=score_val,
                )
            )
        return tuple(hits)

    def quarantine_collection(self, locator: str) -> None:
        self._require_valid_locator(locator)
        state = self._states.get(locator)
        if state is not None:
            state.quarantined = True
            state.writes_stopped = True
            state.active_writer_id = None
            state.reader_visible = False
        if self.has_collection(locator):
            self._set_server_properties(
                locator,
                {
                    "kb65.quarantined": "true",
                    "kb65.writes_stopped": "true",
                    "kb65.reader_visible": "false",
                },
            )

    def mark_reader_visible_after_active_seal(
        self,
        *,
        locator: str,
        server_collection_id: str,
    ) -> None:
        desc = self.describe_collection(locator)
        if desc.server_collection_id != server_collection_id:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "CANNOT_EXPOSE_MISMATCHED_OR_MISSING_TARGET",
                locator=locator,
            )
        if desc.quarantined or not desc.writes_stopped or not desc.loaded:
            raise _mi1_reject(
                MilvusStagingRejectionCode.TARGET_NOT_VISIBLE_TO_READERS,
                "CANNOT_EXPOSE_UNSEALED_OR_QUARANTINED_TARGET",
                locator=locator,
            )
        state = self._states.get(locator)
        if state is not None:
            state.reader_visible = True
        self._set_server_properties(locator, {"kb65.reader_visible": "true"})

    def acquire_reader_pin(self, locator: str) -> None:
        self._require_valid_locator(locator)
        state = self._states.get(locator)
        if state is None:
            desc = self.describe_collection(locator)
            state = _LiveMilvusLocalState(
                server_collection_id=desc.server_collection_id,
                owner_sha256=desc.owner_sha256,
                attempt_count=1,
                active_writer_id=None,
            )
            state.writes_stopped = desc.writes_stopped
            state.flushed = desc.flushed
            state.quarantined = desc.quarantined
            state.reader_visible = desc.reader_visible
            self._states[locator] = state
        state.reader_pins += 1

    def release_reader_pin(self, locator: str) -> None:
        state = self._states.get(locator)
        if state is not None and state.reader_pins > 0:
            state.reader_pins -= 1

    def active_reader_pins(self, locator: str) -> int:
        state = self._states.get(locator)
        return 0 if state is None else state.reader_pins

    def drop_collection_exact(
        self,
        *,
        locator: str,
        server_collection_id: str,
    ) -> bool:
        self._require_valid_locator(locator)
        if not self.has_collection(locator):
            self._states.pop(locator, None)
            return False
        if self.active_reader_pins(locator) > 0:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "CANNOT_DROP_PINNED_COLLECTION",
                locator=locator,
            )
        desc = self.describe_collection(locator)
        if desc.server_collection_id != server_collection_id:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "DROP_SERVER_COLLECTION_ID_MISMATCH",
                locator=locator,
            )
        client = self._get_client()
        client.drop_collection(collection_name=locator, timeout=self._timeout)
        state = self._states.pop(locator, None)
        if (
            state is not None
            and state.active_iterator is not None
            and hasattr(state.active_iterator, "close")
        ):
            state.active_iterator.close()
        return True


# ============================================================================
# ISOLATED MILVUS GENERATION STAGER & COLD-START RESOLVER (D65-06 / D65-07)
# ============================================================================


class IsolatedMilvusGenerationStager:
    """Tenant-, generation-, and attempt-scoped Milvus staging and Strong readback verifier."""

    def __init__(
        self,
        *,
        binding: MilvusDeploymentBinding,
        store: MilvusVectorStorePort,
        ledger: AuthenticatedOwnershipLedger,
        policy: KnowledgePolicyConfig | None = None,
        clock_monotonic: Any = None,
    ) -> None:
        if not isinstance(binding, MilvusDeploymentBinding):
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "INVALID_DEPLOYMENT_BINDING",
            )
        binding.validate()
        if not isinstance(ledger, AuthenticatedOwnershipLedger):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "INVALID_OWNERSHIP_LEDGER",
            )
        if ledger.binding != binding:
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "LEDGER_DEPLOYMENT_BINDING_MISMATCH",
            )
        self._policy = (
            default_knowledge_policy_config()
            if policy is None
            else validate_knowledge_policy_before_execution(policy)
        )
        self._kp_fp = compute_knowledge_policy_fingerprint(self._policy)
        self._idx_fp = compute_index_config_fingerprint(self._policy)
        self._binding = binding
        self._store = store
        self._ledger = ledger
        self._clock = time.monotonic if clock_monotonic is None else clock_monotonic

    def _validate_descriptor_and_index(
        self,
        desc: MilvusCollectionDescriptor,
        *,
        expected_locator: str,
        expected_server_id: str,
        expected_owner_sha256: str,
        expected_count: int,
    ) -> MilvusIndexDescriptor:
        if desc.locator != expected_locator:
            raise _mi1_reject(
                MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH,
                "DESCRIBE_LOCATOR_MISMATCH",
                locator=expected_locator,
            )
        if desc.server_collection_id != expected_server_id:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "SERVER_COLLECTION_ID_MUTATED",
                locator=expected_locator,
            )
        if desc.owner_sha256 != expected_owner_sha256:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "COLLECTION_OWNER_SHA256_MISMATCH",
                locator=expected_locator,
            )
        if (
            desc.schema_digest != MILVUS_PHYSICAL_SCHEMA_DIGEST
            or desc.partition_names != ("_default",)
            or desc.auto_id is not False
            or desc.enable_dynamic_field is not False
            or desc.shards_num != 1
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "PHYSICAL_SCHEMA_OR_COLLECTION_FLAGS_MISMATCH",
                locator=expected_locator,
            )
        if desc.quarantined:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "COLLECTION_IS_QUARANTINED",
                locator=expected_locator,
            )
        if not desc.flushed or not desc.loaded:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "COLLECTION_NOT_FLUSHED_AND_LOADED",
                locator=expected_locator,
            )
        idx = desc.index
        if idx is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "INDEX_DESCRIPTOR_MISSING",
                locator=expected_locator,
            )
        if (
            idx.field_name != "embedding"
            or idx.index_type != str(self._policy.index.index_type)
            or idx.metric_type != str(self._policy.index.metric)
            or self._policy.index.m is None
            or self._policy.index.ef_construction is None
            or not _mi1_strict_int(idx.m)
            or idx.m != int(self._policy.index.m)
            or not _mi1_strict_int(idx.ef_construction)
            or idx.ef_construction != int(self._policy.index.ef_construction)
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "INDEX_CONFIGURATION_MISMATCH",
                locator=expected_locator,
            )
        if (
            idx.state != "Finished"
            or not _mi1_strict_int(idx.pending_rows)
            or idx.pending_rows != 0
            or not _mi1_strict_int(idx.failed_rows)
            or idx.failed_rows != 0
            or not _mi1_strict_int(idx.indexed_rows)
            or not _mi1_strict_int(idx.total_rows)
            or idx.indexed_rows != idx.total_rows
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "HNSW_INDEX_NOT_FINISHED_OR_HAS_PENDING_ROWS",
                locator=expected_locator,
            )
        if (
            not _mi1_strict_int(desc.reported_entity_count)
            or desc.reported_entity_count != expected_count
            or idx.total_rows != expected_count
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                "REPORTED_ENTITY_COUNT_MISMATCH",
                locator=expected_locator,
            )
        return idx

    def _run_strong_readback_pass(
        self,
        *,
        locator: str,
        server_collection_id: str,
        owner_sha256: str,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        manifest_fingerprint: str,
        embedding_artifact_sha256: str,
        expected_rows_by_cid: dict[str, StagedVectorRowInput],
        ordered_cids: list[str],
    ) -> str:
        """Execute one complete Strong-consistency paginated readback pass and return ordered row_root."""
        raw_start = self._clock()
        if not _mi1_finite_number(raw_start):
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_BUDGET_EXCEEDED,
                "NONFINITE_READBACK_START_CLOCK",
                locator=locator,
            )
        pass_start = float(raw_start)
        expected_count = len(ordered_cids)
        self._validate_descriptor_and_index(
            self._store.describe_collection(locator),
            expected_locator=locator,
            expected_server_id=server_collection_id,
            expected_owner_sha256=owner_sha256,
            expected_count=expected_count,
        )

        seen_rows: dict[str, MilvusPhysicalRow] = {}
        bytes_read = 0
        saw_exhausted = False

        for page_idx in range(MILVUS_MAX_READBACK_PAGES):
            raw_now = self._clock()
            if (
                not _mi1_finite_number(raw_now)
                or float(raw_now) < pass_start
                or (float(raw_now) - pass_start) > MILVUS_MAX_READBACK_PASS_SECONDS
            ):
                raise _mi1_reject(
                    MilvusStagingRejectionCode.READBACK_BUDGET_EXCEEDED,
                    "READBACK_PASS_EXCEEDED_90S_BUDGET",
                    locator=locator,
                )
            page = self._store.readback_page(
                locator=locator,
                page_index=page_idx,
                page_size=MILVUS_MAX_READBACK_PAGE_ROWS,
                consistency_level=MILVUS_CONSISTENCY_LEVEL,
            )
            if page.consistency_level != MILVUS_CONSISTENCY_LEVEL:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                    "READBACK_PAGE_NOT_STRONG_CONSISTENCY",
                    locator=locator,
                )
            if len(page.rows) > MILVUS_MAX_READBACK_PAGE_ROWS:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.READBACK_BUDGET_EXCEEDED,
                    "READBACK_PAGE_EXCEEDED_64_ROWS",
                    locator=locator,
                )
            if not page.rows:
                if not page.exhausted:
                    raise _mi1_reject(
                        MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                        "READBACK_EMPTY_PAGE_NOT_EXHAUSTED",
                        locator=locator,
                    )
                saw_exhausted = True
                break

            for row in page.rows:
                bytes_read += row.estimated_rpc_bytes()
                if bytes_read > MILVUS_MAX_READBACK_BYTES_PER_PASS:
                    raise _mi1_reject(
                        MilvusStagingRejectionCode.READBACK_BUDGET_EXCEEDED,
                        "READBACK_PASS_EXCEEDED_32MIB_BUDGET",
                        locator=locator,
                    )
                if row.chunk_id in seen_rows:
                    raise _mi1_reject(
                        MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                        "DUPLICATE_PRIMARY_KEY_IN_READBACK",
                        locator=locator,
                        chunk_id=row.chunk_id,
                    )
                if row.chunk_id not in expected_rows_by_cid:
                    raise _mi1_reject(
                        MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                        "UNEXPECTED_OR_FOREIGN_CHUNK_ID_IN_READBACK",
                        locator=locator,
                        chunk_id=row.chunk_id,
                    )
                seen_rows[row.chunk_id] = row

        if not saw_exhausted:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_BUDGET_EXCEEDED,
                "READBACK_EXHAUSTION_PAGE_OMITTED",
                locator=locator,
            )

        if set(seen_rows.keys()) != set(ordered_cids):
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                "MISSING_OR_EXTRA_CHUNKS_IN_READBACK",
                locator=locator,
            )

        # Verify every row's metadata + exact float32 LE vector bytes in ascending canonical UUID order
        leaves: list[str] = []
        for cid_str in ordered_cids:
            exp = expected_rows_by_cid[cid_str]
            actual = seen_rows[cid_str]
            if (
                actual.tenant_id != str(tenant_id)
                or actual.corpus_generation_id != str(corpus_generation_id)
                or actual.owner_sha256 != owner_sha256
                or actual.manifest_sha256 != manifest_fingerprint
                or actual.artifact_sha256 != embedding_artifact_sha256
                or actual.index_sha256 != self._idx_fp
                or actual.chunk_sha256 != exp.chunk_text_sha256
                or actual.vector_sha256 != exp.vector_sha256
            ):
                raise _mi1_reject(
                    MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                    "READBACK_ROW_METADATA_MISMATCH",
                    locator=locator,
                    chunk_id=cid_str,
                )
            read_bytes, read_sha = _mi1_pack_and_verify_fp32_vector(
                actual.embedding,
                self._policy,
                locator=locator,
                chunk_id=cid_str,
            )
            if read_bytes != exp.vector_fp32_le_bytes or read_sha != exp.vector_sha256:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                    "READBACK_VECTOR_FP32_BYTES_MISMATCH",
                    locator=locator,
                    chunk_id=cid_str,
                )
            leaves.append(
                compute_milvus_row_leaf_sha256(
                    chunk_id=exp.chunk_id,
                    document_revision_id=exp.document_revision_id,
                    chunk_text_sha256=exp.chunk_text_sha256,
                    vector_content_id=exp.vector_content_id,
                    vector_fp32_le_sha256=read_sha,
                )
            )

        # Point lookup of first known member + confirmed absence of sentinel key
        known_cid = ordered_cids[0]
        found_known = self._store.lookup_by_chunk_id(
            locator=locator,
            chunk_id=known_cid,
            consistency_level=MILVUS_CONSISTENCY_LEVEL,
        )
        if len(found_known) != 1 or found_known[0].chunk_id != known_cid:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                "STRONG_POINT_LOOKUP_KNOWN_MEMBER_FAILED",
                locator=locator,
                chunk_id=known_cid,
            )
        sentinel_str = str(_MI1_SENTINEL_ABSENT_UUID)
        if sentinel_str not in expected_rows_by_cid:
            found_absent = self._store.lookup_by_chunk_id(
                locator=locator,
                chunk_id=sentinel_str,
                consistency_level=MILVUS_CONSISTENCY_LEVEL,
            )
            if found_absent:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                    "STRONG_POINT_LOOKUP_ABSENT_SENTINEL_PRESENT",
                    locator=locator,
                )

        # Bounded HNSW smoke search with frozen ef_search and tenant filter
        first_exp = expected_rows_by_cid[known_cid]
        smoke_limit = min(
            self._policy.index.max_candidates, MILVUS_MAX_SMOKE_CANDIDATES
        )
        if self._policy.index.ef_search is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "HNSW_EF_SEARCH_REQUIRED",
                locator=locator,
            )
        hits = self._store.smoke_search_hnsw(
            locator=locator,
            tenant_id=str(tenant_id),
            query_vector=first_exp.vector_values,
            limit=smoke_limit,
            ef_search=int(self._policy.index.ef_search),
            consistency_level=MILVUS_CONSISTENCY_LEVEL,
        )
        if not hits or len(hits) > smoke_limit:
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                "HNSW_SMOKE_QUERY_INVALID_RESULT_COUNT",
                locator=locator,
            )
        if any(
            not _mi1_finite_number(h.score)
            or h.tenant_id != str(tenant_id)
            or h.chunk_id not in expected_rows_by_cid
            for h in hits
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                "HNSW_SMOKE_QUERY_TENANT_SCORE_OR_MEMBER_VIOLATION",
                locator=locator,
            )

        # End-of-pass 90 s budget recheck and descriptor/physical-ID recheck
        raw_end = self._clock()
        if (
            not _mi1_finite_number(raw_end)
            or float(raw_end) < pass_start
            or (float(raw_end) - pass_start) > MILVUS_MAX_READBACK_PASS_SECONDS
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_BUDGET_EXCEEDED,
                "READBACK_PASS_EXCEEDED_90S_BUDGET",
                locator=locator,
            )
        self._validate_descriptor_and_index(
            self._store.describe_collection(locator),
            expected_locator=locator,
            expected_server_id=server_collection_id,
            expected_owner_sha256=owner_sha256,
            expected_count=expected_count,
        )
        return compute_milvus_row_root_sha256(leaves)

    def stage_and_verify_generation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        activation_epoch: int,
        attempt_count: int,
        claim_token: UUID,
        manifest_fingerprint: str,
        embedding_artifact_sha256: str,
        eligible_chunk_ids: tuple[UUID, ...],
        staged_rows: Sequence[StagedVectorRowInput],
        claimed_at: datetime,
        claim_expires_at: datetime,
        verified_at: datetime,
        db_now: datetime,
        explicit_empty: bool = False,
        empty_corpus_approved: bool = False,
        embedding_model_id: str = PINNED_BGE_M3_MODEL_ID,
        embedding_revision: str = PINNED_BGE_M3_REVISION,
        embedding_dimension: int = PINNED_BGE_M3_DIMENSION,
        index_config_fingerprint: str | None = None,
        knowledge_policy_fingerprint: str | None = None,
    ) -> MilvusStagingVerificationResult:
        """Stage one isolated Milvus generation attempt, revoke writer, run 2x Strong readback, seal & issue receipt."""
        target = MilvusGenerationTargetTuple(
            deployment_id=self._binding.deployment_id,
            cluster_id=self._binding.cluster_id,
            tenant_id=tenant_id,
            corpus_generation_id=corpus_generation_id,
            activation_epoch=activation_epoch,
            attempt_count=attempt_count,
        )
        target.validate()
        _mi1_require_uuid(
            claim_token,
            "INVALID_STAGING_CLAIM_TOKEN",
            code=MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
        )
        eff_idx_fp = (
            self._idx_fp
            if index_config_fingerprint is None
            else index_config_fingerprint
        )
        eff_kp_fp = (
            self._kp_fp
            if knowledge_policy_fingerprint is None
            else knowledge_policy_fingerprint
        )
        if eff_idx_fp != self._idx_fp:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "INDEX_CONFIG_FINGERPRINT_MISMATCHES_POLICY",
            )
        if eff_kp_fp != self._kp_fp:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "KNOWLEDGE_POLICY_FINGERPRINT_MISMATCHES_POLICY",
            )
        if embedding_model_id != PINNED_BGE_M3_MODEL_ID:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "UNAPPROVED_EMBEDDING_MODEL_ID",
            )
        if embedding_revision != PINNED_BGE_M3_REVISION:
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "UNAPPROVED_EMBEDDING_REVISION",
            )
        if (
            not _mi1_strict_int(embedding_dimension)
            or embedding_dimension != PINNED_BGE_M3_DIMENSION
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "UNAPPROVED_EMBEDDING_DIMENSION",
            )
        _mi1_require_sha256(manifest_fingerprint, "INVALID_MANIFEST_FINGERPRINT")
        _mi1_require_sha256(embedding_artifact_sha256, "INVALID_ARTIFACT_SHA256")
        if type(explicit_empty) is not bool or type(empty_corpus_approved) is not bool:  # noqa: E721
            raise _mi1_reject(
                MilvusStagingRejectionCode.EXPLICIT_EMPTY_VIOLATION,
                "EXPLICIT_EMPTY_FLAGS_MUST_BE_BOOL",
            )
        if not isinstance(eligible_chunk_ids, tuple):
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                "ELIGIBLE_CHUNK_IDS_MUST_BE_TUPLE",
            )

        derived_locator = derive_milvus_target_locator(target)
        owner_sha = compute_milvus_owner_sha256(
            target=target,
            run_id=self._binding.run_id,
            manifest_fingerprint=manifest_fingerprint,
            embedding_artifact_sha256=embedding_artifact_sha256,
            index_config_fingerprint=eff_idx_fp,
        )

        # ---- Explicit Empty Generation Path (KB65-07-07) ----
        if explicit_empty or len(eligible_chunk_ids) == 0 or len(staged_rows) == 0:
            if not (
                explicit_empty
                and empty_corpus_approved
                and len(eligible_chunk_ids) == 0
                and len(staged_rows) == 0
            ):
                raise _mi1_reject(
                    MilvusStagingRejectionCode.EXPLICIT_EMPTY_VIOLATION,
                    "EMPTY_GENERATION_REQUIRES_APPROVED_EMPTY_PAIR",
                )
            if self._store.has_collection(derived_locator):
                raise _mi1_reject(
                    MilvusStagingRejectionCode.EXPLICIT_EMPTY_VIOLATION,
                    "PHYSICAL_COLLECTION_EXISTS_FOR_EMPTY_GENERATION",
                    locator=derived_locator,
                )
            ev_sha = compute_milvus_verification_evidence_sha256(
                target=target,
                run_id=self._binding.run_id,
                locator=None,
                server_collection_id=None,
                owner_sha256=owner_sha,
                manifest_fingerprint=manifest_fingerprint,
                embedding_artifact_sha256=embedding_artifact_sha256,
                index_config_fingerprint=eff_idx_fp,
                knowledge_policy_fingerprint=eff_kp_fp,
                schema_digest=None,
                row_root_sha256=EMPTY_ROW_ROOT_SHA256,
                verified_chunk_ids_sha256=EMPTY_VERIFIED_CHUNK_IDS_SHA256,
                verified_count=0,
            )
            receipt_bytes, receipt_sha = build_milvus_verification_receipt(
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
                activation_epoch=activation_epoch,
                claim_token=claim_token,
                attempt_count=attempt_count,
                manifest_fingerprint=manifest_fingerprint,
                knowledge_policy_fingerprint=eff_kp_fp,
                embedding_model_id=embedding_model_id,
                embedding_revision=embedding_revision,
                embedding_artifact_sha256=embedding_artifact_sha256,
                embedding_dimension=embedding_dimension,
                index_config_fingerprint=eff_idx_fp,
                verified_chunk_count=0,
                verified_chunk_ids_sha256=EMPTY_VERIFIED_CHUNK_IDS_SHA256,
                verified_at=verified_at,
                verification_evidence_sha256=ev_sha,
                claimed_at=claimed_at,
                claim_expires_at=claim_expires_at,
                db_now=db_now,
            )
            manifest_sha = _kb65_hash(
                "index-manifest",
                [
                    str(target.deployment_id),
                    str(target.cluster_id),
                    str(self._binding.run_id),
                    str(tenant_id),
                    str(corpus_generation_id),
                    activation_epoch,
                    attempt_count,
                    None,
                    None,
                    owner_sha,
                    None,
                    ev_sha,
                    receipt_sha,
                    True,
                    0,
                ],
            )
            manifest = MilvusIndexManifest(
                schema_version=MILVUS_INDEX_MANIFEST_SCHEMA_VERSION,
                deployment_id=target.deployment_id,
                cluster_id=target.cluster_id,
                run_id=self._binding.run_id,
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
                activation_epoch=activation_epoch,
                attempt_count=attempt_count,
                locator=None,
                server_collection_id=None,
                owner_sha256=owner_sha,
                schema_digest=None,
                embedding_model_id=embedding_model_id,
                embedding_revision=embedding_revision,
                embedding_artifact_sha256=embedding_artifact_sha256,
                embedding_dimension=embedding_dimension,
                index_config_fingerprint=eff_idx_fp,
                knowledge_policy_fingerprint=eff_kp_fp,
                manifest_fingerprint=manifest_fingerprint,
                index_type=str(self._policy.index.index_type),
                metric_type=str(self._policy.index.metric),
                hnsw_m=int(self._policy.index.m or 0),
                hnsw_ef_construction=int(self._policy.index.ef_construction or 0),
                hnsw_ef_search=int(self._policy.index.ef_search or 0),
                consistency_level=MILVUS_CONSISTENCY_LEVEL,
                explicit_empty=True,
                verified_chunk_count=0,
                verified_chunk_ids_sha256=EMPTY_VERIFIED_CHUNK_IDS_SHA256,
                row_root_sha256=EMPTY_ROW_ROOT_SHA256,
                verification_evidence_sha256=ev_sha,
                readback_passes_completed=0,
                manifest_sha256=manifest_sha,
            )
            self._ledger.append(
                "SEALED_TARGET",
                {
                    "locator": None,
                    "server_collection_id": None,
                    "owner_sha256": owner_sha,
                    "schema_digest": None,
                    "row_root_sha256": EMPTY_ROW_ROOT_SHA256,
                    "verified_chunk_ids_sha256": EMPTY_VERIFIED_CHUNK_IDS_SHA256,
                    "verified_chunk_count": 0,
                    "verification_evidence_sha256": ev_sha,
                    "receipt_sha256": receipt_sha,
                    "manifest_sha256": manifest_sha,
                    "explicit_empty": True,
                },
            )
            return MilvusStagingVerificationResult(
                index_manifest=manifest,
                receipt_bytes=receipt_bytes,
                receipt_sha256=receipt_sha,
                verified_at=_mi1_require_utc_dt(verified_at, "INVALID_VERIFIED_AT"),
                verified_chunk_count=0,
                verified_chunk_ids_sha256=EMPTY_VERIFIED_CHUNK_IDS_SHA256,
                verification_evidence_sha256=ev_sha,
                explicit_empty=True,
            )

        # ---- Non-Empty Isolated Staging Path (KB65-07-01..06) ----
        if len(eligible_chunk_ids) > MAX_CHUNKS_PER_GENERATION:
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITE_BATCH_BUDGET_EXCEEDED,
                "ELIGIBLE_CHUNKS_EXCEED_4096_CAP",
                locator=derived_locator,
            )
        verified_ids_sha = compute_milvus_verified_chunk_ids_sha256(eligible_chunk_ids)
        ordered_cids = [str(u) for u in eligible_chunk_ids]

        # Validate exact 1:1 membership & vector integrity BEFORE creating external collection
        expected_by_cid: dict[str, StagedVectorRowInput] = {}
        for row_in in staged_rows:
            if not isinstance(row_in, StagedVectorRowInput):
                raise _mi1_reject(
                    MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                    "INVALID_STAGED_VECTOR_ROW_INPUT",
                    locator=derived_locator,
                )
            cid_s = str(
                _mi1_require_uuid(
                    row_in.chunk_id,
                    "INVALID_STAGED_CHUNK_ID",
                    code=MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                )
            )
            if row_in.tenant_id != tenant_id:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                    "STAGED_ROW_TENANT_MISMATCH",
                    locator=derived_locator,
                    chunk_id=cid_s,
                )
            if cid_s in expected_by_cid:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                    "DUPLICATE_STAGED_ROW_CHUNK_ID",
                    locator=derived_locator,
                    chunk_id=cid_s,
                )
            pack_b, pack_sha = _mi1_pack_and_verify_fp32_vector(
                row_in.vector_values,
                self._policy,
                locator=derived_locator,
                chunk_id=cid_s,
            )
            if (
                pack_b != row_in.vector_fp32_le_bytes
                or pack_sha != row_in.vector_sha256
            ):
                raise _mi1_reject(
                    MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                    "STAGED_ROW_VECTOR_DIGEST_MISMATCH",
                    locator=derived_locator,
                    chunk_id=cid_s,
                )
            expected_vcid = compute_vector_content_id(
                tenant_id=tenant_id,
                chunk_id=row_in.chunk_id,
                chunk_text_sha256=row_in.chunk_text_sha256,
                embedding_artifact_sha256=embedding_artifact_sha256,
                index_config_fingerprint=eff_idx_fp,
            )
            if row_in.vector_content_id != expected_vcid:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                    "STAGED_ROW_VECTOR_CONTENT_ID_MISMATCH",
                    locator=derived_locator,
                    chunk_id=cid_s,
                )
            expected_by_cid[cid_s] = row_in

        if set(expected_by_cid.keys()) != set(ordered_cids):
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                "STAGED_ROWS_MISMATCH_ELIGIBLE_CHUNK_IDS",
                locator=derived_locator,
            )

        # Persist authenticated CREATE_INTENT before external collection creation
        self._ledger.append(
            "CREATE_INTENT",
            {
                "locator": derived_locator,
                "owner_sha256": owner_sha,
                "tenant_id": str(tenant_id),
                "corpus_generation_id": str(corpus_generation_id),
                "activation_epoch": activation_epoch,
                "attempt_count": attempt_count,
                "schema_digest": MILVUS_PHYSICAL_SCHEMA_DIGEST,
                "expected_count": len(ordered_cids),
            },
        )

        server_collection_id, writer_token = self._store.create_isolated_collection(
            locator=derived_locator,
            owner_sha256=owner_sha,
            schema_digest=MILVUS_PHYSICAL_SCHEMA_DIGEST,
            attempt_count=attempt_count,
        )
        if _MI1_DECIMAL_ID_RE.fullmatch(server_collection_id) is None:
            self._quarantine_on_fault(derived_locator, owner_sha, "INVALID_SERVER_ID")
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "SERVER_COLLECTION_ID_NOT_DECIMAL_STRING",
                locator=derived_locator,
            )

        self._ledger.append(
            "COLLECTION_CREATED",
            {
                "locator": derived_locator,
                "server_collection_id": server_collection_id,
                "owner_sha256": owner_sha,
            },
        )

        try:
            # Build exact 10-field physical rows in ascending canonical chunk UUID order
            physical_rows = [
                MilvusPhysicalRow(
                    chunk_id=cid_s,
                    tenant_id=str(tenant_id),
                    corpus_generation_id=str(corpus_generation_id),
                    owner_sha256=owner_sha,
                    manifest_sha256=manifest_fingerprint,
                    artifact_sha256=embedding_artifact_sha256,
                    index_sha256=eff_idx_fp,
                    chunk_sha256=expected_by_cid[cid_s].chunk_text_sha256,
                    vector_sha256=expected_by_cid[cid_s].vector_sha256,
                    embedding=expected_by_cid[cid_s].vector_values,
                )
                for cid_s in ordered_cids
            ]

            # Dispatch bounded sequential insert RPCs (<= 64 rows AND <= 1 MiB per RPC)
            batch_buf: list[MilvusPhysicalRow] = []
            batch_bytes = 0
            for prow in physical_rows:
                row_b = prow.estimated_rpc_bytes()
                if batch_buf and (
                    len(batch_buf) >= MILVUS_MAX_INSERT_ROWS_PER_RPC
                    or (batch_bytes + row_b) > MILVUS_MAX_INSERT_BYTES_PER_RPC
                ):
                    self._dispatch_insert_batch(writer_token, tuple(batch_buf))
                    batch_buf = [prow]
                    batch_bytes = row_b
                else:
                    batch_buf.append(prow)
                    batch_bytes += row_b
            if batch_buf:
                self._dispatch_insert_batch(writer_token, tuple(batch_buf))

            # Irreversible STOP_WRITES + writer capability revocation + active rejection probe
            self._ledger.append(
                "STOP_WRITES",
                {
                    "locator": derived_locator,
                    "server_collection_id": server_collection_id,
                    "owner_sha256": owner_sha,
                },
            )
            self._store.stop_and_revoke_writes(writer_token)
            self._verify_post_revoke_write_rejected(writer_token, physical_rows[0])

            # Flush, build HNSW index, verify finished with 0 pending/failed, and load
            self._store.flush_and_build_hnsw_index(
                locator=derived_locator, policy=self._policy
            )
            self._store.load_collection(derived_locator)

            # Pass 1 Strong complete readback
            row_root_1 = self._run_strong_readback_pass(
                locator=derived_locator,
                server_collection_id=server_collection_id,
                owner_sha256=owner_sha,
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
                manifest_fingerprint=manifest_fingerprint,
                embedding_artifact_sha256=embedding_artifact_sha256,
                expected_rows_by_cid=expected_by_cid,
                ordered_cids=ordered_cids,
            )

            # Release & reload collection, then Pass 2 independent Strong complete readback
            self._store.release_collection(derived_locator)
            self._store.load_collection(derived_locator)
            row_root_2 = self._run_strong_readback_pass(
                locator=derived_locator,
                server_collection_id=server_collection_id,
                owner_sha256=owner_sha,
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
                manifest_fingerprint=manifest_fingerprint,
                embedding_artifact_sha256=embedding_artifact_sha256,
                expected_rows_by_cid=expected_by_cid,
                ordered_cids=ordered_cids,
            )
            if row_root_1 != row_root_2:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
                    "READBACK_PASS_1_AND_2_ROW_ROOT_DIVERGED",
                    locator=derived_locator,
                )

            ev_sha = compute_milvus_verification_evidence_sha256(
                target=target,
                run_id=self._binding.run_id,
                locator=derived_locator,
                server_collection_id=server_collection_id,
                owner_sha256=owner_sha,
                manifest_fingerprint=manifest_fingerprint,
                embedding_artifact_sha256=embedding_artifact_sha256,
                index_config_fingerprint=eff_idx_fp,
                knowledge_policy_fingerprint=eff_kp_fp,
                schema_digest=MILVUS_PHYSICAL_SCHEMA_DIGEST,
                row_root_sha256=row_root_2,
                verified_chunk_ids_sha256=verified_ids_sha,
                verified_count=len(ordered_cids),
            )
            receipt_bytes, receipt_sha = build_milvus_verification_receipt(
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
                activation_epoch=activation_epoch,
                claim_token=claim_token,
                attempt_count=attempt_count,
                manifest_fingerprint=manifest_fingerprint,
                knowledge_policy_fingerprint=eff_kp_fp,
                embedding_model_id=embedding_model_id,
                embedding_revision=embedding_revision,
                embedding_artifact_sha256=embedding_artifact_sha256,
                embedding_dimension=embedding_dimension,
                index_config_fingerprint=eff_idx_fp,
                verified_chunk_count=len(ordered_cids),
                verified_chunk_ids_sha256=verified_ids_sha,
                verified_at=verified_at,
                verification_evidence_sha256=ev_sha,
                claimed_at=claimed_at,
                claim_expires_at=claim_expires_at,
                db_now=db_now,
            )
            manifest_sha = _kb65_hash(
                "index-manifest",
                [
                    str(target.deployment_id),
                    str(target.cluster_id),
                    str(self._binding.run_id),
                    str(tenant_id),
                    str(corpus_generation_id),
                    activation_epoch,
                    attempt_count,
                    derived_locator,
                    server_collection_id,
                    owner_sha,
                    MILVUS_PHYSICAL_SCHEMA_DIGEST,
                    ev_sha,
                    receipt_sha,
                    False,
                    len(ordered_cids),
                ],
            )
            manifest = MilvusIndexManifest(
                schema_version=MILVUS_INDEX_MANIFEST_SCHEMA_VERSION,
                deployment_id=target.deployment_id,
                cluster_id=target.cluster_id,
                run_id=self._binding.run_id,
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
                activation_epoch=activation_epoch,
                attempt_count=attempt_count,
                locator=derived_locator,
                server_collection_id=server_collection_id,
                owner_sha256=owner_sha,
                schema_digest=MILVUS_PHYSICAL_SCHEMA_DIGEST,
                embedding_model_id=embedding_model_id,
                embedding_revision=embedding_revision,
                embedding_artifact_sha256=embedding_artifact_sha256,
                embedding_dimension=embedding_dimension,
                index_config_fingerprint=eff_idx_fp,
                knowledge_policy_fingerprint=eff_kp_fp,
                manifest_fingerprint=manifest_fingerprint,
                index_type=str(self._policy.index.index_type),
                metric_type=str(self._policy.index.metric),
                hnsw_m=int(self._policy.index.m or 0),
                hnsw_ef_construction=int(self._policy.index.ef_construction or 0),
                hnsw_ef_search=int(self._policy.index.ef_search or 0),
                consistency_level=MILVUS_CONSISTENCY_LEVEL,
                explicit_empty=False,
                verified_chunk_count=len(ordered_cids),
                verified_chunk_ids_sha256=verified_ids_sha,
                row_root_sha256=row_root_2,
                verification_evidence_sha256=ev_sha,
                readback_passes_completed=MILVUS_REQUIRED_READBACK_PASSES,
                manifest_sha256=manifest_sha,
            )
            self._ledger.append(
                "SEALED_TARGET",
                {
                    "locator": derived_locator,
                    "server_collection_id": server_collection_id,
                    "owner_sha256": owner_sha,
                    "schema_digest": MILVUS_PHYSICAL_SCHEMA_DIGEST,
                    "row_root_sha256": row_root_2,
                    "verified_chunk_ids_sha256": verified_ids_sha,
                    "verified_chunk_count": len(ordered_cids),
                    "verification_evidence_sha256": ev_sha,
                    "receipt_sha256": receipt_sha,
                    "manifest_sha256": manifest_sha,
                    "explicit_empty": False,
                },
            )
            return MilvusStagingVerificationResult(
                index_manifest=manifest,
                receipt_bytes=receipt_bytes,
                receipt_sha256=receipt_sha,
                verified_at=_mi1_require_utc_dt(verified_at, "INVALID_VERIFIED_AT"),
                verified_chunk_count=len(ordered_cids),
                verified_chunk_ids_sha256=verified_ids_sha,
                verification_evidence_sha256=ev_sha,
                explicit_empty=False,
            )
        except MilvusStagingError as exc:
            self._quarantine_on_fault(
                derived_locator, owner_sha, exc.record.rejection_code.value
            )
            raise
        except Exception as exc:
            self._quarantine_on_fault(
                derived_locator, owner_sha, type(exc).__name__.upper()
            )
            raise _mi1_reject(
                MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
                f"STAGING_UNEXPECTED_ERROR_{type(exc).__name__.upper()}",
                locator=derived_locator,
            ) from exc

    def _dispatch_insert_batch(
        self,
        writer_token: WriterCapabilityToken,
        batch: tuple[MilvusPhysicalRow, ...],
    ) -> None:
        expected_pks = tuple(r.chunk_id for r in batch)
        affected, reported_pks = self._store.insert_batch(writer_token, batch)
        if (
            not _mi1_strict_int(affected)
            or affected != len(batch)
            or tuple(reported_pks) != expected_pks
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                "INSERT_BATCH_REPORTED_KEYS_MISMATCH",
                locator=writer_token.locator,
            )

    def _verify_post_revoke_write_rejected(
        self,
        revoked_writer: WriterCapabilityToken,
        sample_row: MilvusPhysicalRow,
    ) -> None:
        rejected = False
        try:
            self._store.insert_batch(revoked_writer, (sample_row,))
        except MilvusStagingError as exc:
            rejected = (
                exc.record.rejection_code
                == MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE
            )
        if not rejected:
            raise _mi1_reject(
                MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE,
                "POST_REVOKE_WRITE_FENCE_NOT_ENFORCED",
                locator=revoked_writer.locator,
            )

    def _quarantine_on_fault(
        self, locator: str, owner_sha256: str, reason_code: str
    ) -> None:
        self._store.quarantine_collection(locator)
        try:
            self._ledger.append(
                "QUARANTINED_TARGET",
                {
                    "locator": locator,
                    "owner_sha256": owner_sha256,
                    "reason_code": reason_code,
                },
            )
        except Exception:
            pass


class ColdStartMilvusTargetResolver:
    """Stateless cold-start target resolver authenticating ACTIVE projections without claim tokens (D65-06)."""

    def __init__(
        self,
        *,
        binding: MilvusDeploymentBinding,
        store: MilvusVectorStorePort,
        ledger: AuthenticatedOwnershipLedger,
        policy: KnowledgePolicyConfig | None = None,
    ) -> None:
        binding.validate()
        if ledger.binding != binding:
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "RESOLVER_LEDGER_BINDING_MISMATCH",
            )
        self._binding = binding
        self._store = store
        self._ledger = ledger
        self._policy = (
            default_knowledge_policy_config()
            if policy is None
            else validate_knowledge_policy_before_execution(policy)
        )
        self._kp_fp = compute_knowledge_policy_fingerprint(self._policy)
        self._idx_fp = compute_index_config_fingerprint(self._policy)

    def resolve_active_target(
        self,
        projection: ActiveGenerationProjection,
        *,
        hmac_key: bytes | None = None,
    ) -> ReaderCapabilityToken | None:
        """Resolve an ACTIVE generation into a scoped read-only capability (returns None for verified empty ACTIVE)."""
        if not isinstance(projection, ActiveGenerationProjection):
            raise _mi1_reject(
                MilvusStagingRejectionCode.TARGET_NOT_VISIBLE_TO_READERS,
                "INVALID_GENERATION_PROJECTION",
            )
        if projection.state != CorpusGenerationState.ACTIVE:
            raise _mi1_reject(
                MilvusStagingRejectionCode.TARGET_NOT_VISIBLE_TO_READERS,
                "INCOMPLETE_OR_NON_ACTIVE_GENERATION_INVISIBLE",
            )
        if (
            projection.knowledge_policy_fingerprint != self._kp_fp
            or projection.index_config_fingerprint != self._idx_fp
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
                "ACTIVE_PROJECTION_POLICY_OR_INDEX_FINGERPRINT_MISMATCH",
            )
        if (
            not _mi1_strict_int(projection.eligible_chunk_count)
            or projection.eligible_chunk_count < 0
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "INVALID_ELIGIBLE_CHUNK_COUNT",
            )
        target = MilvusGenerationTargetTuple(
            deployment_id=self._binding.deployment_id,
            cluster_id=self._binding.cluster_id,
            tenant_id=projection.tenant_id,
            corpus_generation_id=projection.corpus_generation_id,
            activation_epoch=projection.activation_epoch,
            attempt_count=projection.attempt_count,
        )
        target.validate()
        owner_sha = compute_milvus_owner_sha256(
            target=target,
            run_id=self._binding.run_id,
            manifest_fingerprint=projection.manifest_fingerprint,
            embedding_artifact_sha256=projection.embedding_artifact_sha256,
            index_config_fingerprint=projection.index_config_fingerprint,
        )

        # Explicit empty ACTIVE generation
        if projection.eligible_chunk_count == 0:
            if projection.verified_chunk_ids_sha256 != EMPTY_VERIFIED_CHUNK_IDS_SHA256:
                raise _mi1_reject(
                    MilvusStagingRejectionCode.EXPLICIT_EMPTY_VIOLATION,
                    "EMPTY_ACTIVE_VERIFIED_CHUNK_IDS_MISMATCH",
                )
            empty_locator = derive_milvus_target_locator(target)
            if self._store.has_collection(empty_locator):
                raise _mi1_reject(
                    MilvusStagingRejectionCode.EXPLICIT_EMPTY_VIOLATION,
                    "PHYSICAL_COLLECTION_EXISTS_FOR_EMPTY_ACTIVE",
                    locator=empty_locator,
                )
            seal = self._ledger.find_sealed_record(
                locator=None, owner_sha256=owner_sha, hmac_key=hmac_key
            )
            recomputed_ev = compute_milvus_verification_evidence_sha256(
                target=target,
                run_id=self._binding.run_id,
                locator=None,
                server_collection_id=None,
                owner_sha256=owner_sha,
                manifest_fingerprint=projection.manifest_fingerprint,
                embedding_artifact_sha256=projection.embedding_artifact_sha256,
                index_config_fingerprint=projection.index_config_fingerprint,
                knowledge_policy_fingerprint=projection.knowledge_policy_fingerprint,
                schema_digest=None,
                row_root_sha256=EMPTY_ROW_ROOT_SHA256,
                verified_chunk_ids_sha256=EMPTY_VERIFIED_CHUNK_IDS_SHA256,
                verified_count=0,
            )
            if (
                seal.get("explicit_empty") is not True
                or seal.get("receipt_sha256") != projection.verification_receipt_sha256
                or seal.get("verification_evidence_sha256") != recomputed_ev
                or recomputed_ev != projection.verification_evidence_sha256
            ):
                raise _mi1_reject(
                    MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                    "EMPTY_ACTIVE_SEAL_EVIDENCE_MISMATCH",
                )
            return None

        # Non-empty ACTIVE generation: derive exact locator from durable tuple (zero cache!)
        locator = derive_milvus_target_locator(target)
        seal = self._ledger.find_sealed_record(
            locator=locator, owner_sha256=owner_sha, hmac_key=hmac_key
        )
        sealed_server_id = seal.get("server_collection_id")
        sealed_row_root = seal.get("row_root_sha256")
        sealed_schema_digest = seal.get("schema_digest")
        if (
            type(sealed_server_id) is not str  # noqa: E721
            or type(sealed_row_root) is not str  # noqa: E721
            or sealed_schema_digest != MILVUS_PHYSICAL_SCHEMA_DIGEST
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "CORRUPT_SEAL_RECORD",
                locator=locator,
            )

        recomputed_ev = compute_milvus_verification_evidence_sha256(
            target=target,
            run_id=self._binding.run_id,
            locator=locator,
            server_collection_id=sealed_server_id,
            owner_sha256=owner_sha,
            manifest_fingerprint=projection.manifest_fingerprint,
            embedding_artifact_sha256=projection.embedding_artifact_sha256,
            index_config_fingerprint=projection.index_config_fingerprint,
            knowledge_policy_fingerprint=projection.knowledge_policy_fingerprint,
            schema_digest=MILVUS_PHYSICAL_SCHEMA_DIGEST,
            row_root_sha256=sealed_row_root,
            verified_chunk_ids_sha256=projection.verified_chunk_ids_sha256,
            verified_count=projection.eligible_chunk_count,
        )
        if (
            seal.get("receipt_sha256") != projection.verification_receipt_sha256
            or seal.get("verification_evidence_sha256") != recomputed_ev
            or recomputed_ev != projection.verification_evidence_sha256
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "ACTIVE_SEAL_OR_RECEIPT_DIGEST_MISMATCH",
                locator=locator,
            )

        # Authenticate live physical collection ID, full schema/flags, and pinned HNSW index
        desc = self._store.describe_collection(locator)
        if (
            desc.server_collection_id != sealed_server_id
            or desc.owner_sha256 != owner_sha
            or desc.schema_digest != MILVUS_PHYSICAL_SCHEMA_DIGEST
            or desc.partition_names != ("_default",)
            or desc.auto_id is not False
            or desc.enable_dynamic_field is not False
            or desc.shards_num != 1
            or desc.quarantined
            or not desc.flushed
            or not desc.loaded
            or not _mi1_strict_int(desc.reported_entity_count)
            or desc.reported_entity_count != projection.eligible_chunk_count
            or desc.index is None
            or desc.index.field_name != "embedding"
            or desc.index.state != "Finished"
            or not _mi1_strict_int(desc.index.pending_rows)
            or desc.index.pending_rows != 0
            or not _mi1_strict_int(desc.index.failed_rows)
            or desc.index.failed_rows != 0
            or not _mi1_strict_int(desc.index.indexed_rows)
            or desc.index.indexed_rows != projection.eligible_chunk_count
            or not _mi1_strict_int(desc.index.total_rows)
            or desc.index.total_rows != projection.eligible_chunk_count
            or desc.index.index_type != str(self._policy.index.index_type)
            or desc.index.metric_type != str(self._policy.index.metric)
            or self._policy.index.m is None
            or self._policy.index.ef_construction is None
            or not _mi1_strict_int(desc.index.m)
            or desc.index.m != int(self._policy.index.m)
            or not _mi1_strict_int(desc.index.ef_construction)
            or desc.index.ef_construction != int(self._policy.index.ef_construction)
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
                "PHYSICAL_COLLECTION_FAILED_SEAL_AUTHENTICATION",
                locator=locator,
            )

        return ReaderCapabilityToken(
            capability_id=uuid4(),
            locator=locator,
            server_collection_id=sealed_server_id,
            tenant_id=projection.tenant_id,
            corpus_generation_id=projection.corpus_generation_id,
            activation_epoch=projection.activation_epoch,
            attempt_count=projection.attempt_count,
            verification_evidence_sha256=recomputed_ev,
        )


# ============================================================================
# TASK 6.5-S1 — POSTGRESQL ACTIVATION, RECOVERY, REVOCATION & RECONCILIATION
# ============================================================================

S1_MAX_RECOVERY_BATCH: int = 16
S1_MAX_ATTEMPTS: int = 3
S1_LEASE_SECONDS: int = 300
S1_PUBLICATION_FRESHNESS_BUFFER_SECONDS: int = 60
S1_MAX_ORPHAN_MANIFESTS_PER_PASS: int = 16
S1_MAX_ORPHAN_LOCATOR_LOOKUPS_PER_PASS: int = 48
S1_MAX_ORPHAN_CLEANUP_SECONDS: float = 60.0
S1_MAX_DIAGNOSTIC_EVENTS_PER_JOB: int = 4_096
S1_MAX_DIAGNOSTIC_EVENT_BYTES: int = 2_048
S1_MAX_DIAGNOSTIC_JOURNAL_BYTES: int = 64 * 1024 * 1024
S1_MAX_RECEIPT_BYTES: int = 65_536
S1_MAX_DOCUMENTS_PER_GENERATION: int = 256
S1_MAX_CHUNKS_PER_GENERATION: int = 4_096
S1_VERIFICATION_RECEIPT_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "tenant_id",
        "corpus_generation_id",
        "activation_epoch",
        "claim_token",
        "attempt_count",
        "manifest_fingerprint",
        "knowledge_policy_fingerprint",
        "embedding_model_id",
        "embedding_revision",
        "embedding_artifact_sha256",
        "embedding_dimension",
        "index_config_fingerprint",
        "verified_chunk_count",
        "verified_chunk_ids_sha256",
        "verified_at_utc",
        "verification_evidence_sha256",
    }
)


class S1FailureClassification(StrEnum):
    """Closed Task 6.4 / D65-08 / D65-09 lifecycle & reconciliation failure codes."""

    INDEX_WORK_FAILED = "INDEX_WORK_FAILED"
    INDEX_PROOF_INVALID = "INDEX_PROOF_INVALID"
    SOURCE_REVOKED = "SOURCE_REVOKED"
    MANIFEST_INVALID = "MANIFEST_INVALID"
    LEASE_EXPIRED = "LEASE_EXPIRED"
    ATTEMPT_EXHAUSTED = "ATTEMPT_EXHAUSTED"
    CANCELLED = "CANCELLED"
    UNKNOWN_INTERRUPTION = "UNKNOWN_INTERRUPTION"
    CLAIM_LOST = "CLAIM_LOST"
    STALE_GENERATION = "STALE_GENERATION"
    FRESHNESS_EXPIRED = "FRESHNESS_EXPIRED"
    CLEANUP_BLOCKED_UNSAFE = "CLEANUP_BLOCKED_UNSAFE"


@dataclass(frozen=True, slots=True)
class LifecycleDiagnosticRecord:
    """Secret-free, non-echoing durable diagnostic record for S1 lifecycle & cleanup events."""

    classification: S1FailureClassification
    detail_code: str
    phase: str
    tenant_digest: str
    ingestion_job_id: str | None = None
    corpus_generation_id: str | None = None
    attempt_count: int | None = None
    locator: str | None = None
    raw_text_echoed: Literal[False] = False
    claim_token_echoed: Literal[False] = False


class LifecycleCoordinatorError(ValueError):
    """Fail-closed exception carrying a sanitized non-echoing LifecycleDiagnosticRecord."""

    def __init__(self, record: LifecycleDiagnosticRecord) -> None:
        self.record = record
        super().__init__(
            f"Lifecycle rejected [{record.classification.value}] "
            f"(detail={record.detail_code}, phase={record.phase}, "
            f"generation={record.corpus_generation_id}, attempt={record.attempt_count})"
        )


def _s1_tenant_digest(tenant_id: UUID) -> str:
    return hashlib.sha256(str(tenant_id).encode("ascii")).hexdigest()[:16]


def _s1_reject(
    classification: S1FailureClassification,
    detail: str,
    *,
    phase: str,
    tenant_id: UUID,
    ingestion_job_id: UUID | None = None,
    corpus_generation_id: UUID | None = None,
    attempt_count: int | None = None,
    locator: str | None = None,
) -> LifecycleCoordinatorError:
    return LifecycleCoordinatorError(
        LifecycleDiagnosticRecord(
            classification=classification,
            detail_code=detail,
            phase=phase,
            tenant_digest=_s1_tenant_digest(tenant_id),
            ingestion_job_id=(
                None if ingestion_job_id is None else str(ingestion_job_id)
            ),
            corpus_generation_id=(
                None if corpus_generation_id is None else str(corpus_generation_id)
            ),
            attempt_count=attempt_count,
            locator=locator,
        )
    )


class DurableDiagnosticJournal:
    """Bounded diagnostic journal preserving immutable primary failure cause and separate cleanup cause."""

    def __init__(self) -> None:
        self._events_by_job: dict[tuple[UUID, UUID], list[dict[str, Any]]] = {}
        self._primary_failure_by_job: dict[
            tuple[UUID, UUID], LifecycleDiagnosticRecord
        ] = {}
        self._secondary_cleanup_by_job: dict[
            tuple[UUID, UUID], list[LifecycleDiagnosticRecord]
        ] = {}
        self._last_confirmed_phase: dict[tuple[UUID, UUID], str] = {}
        self._total_bytes: int = 0

    def _append_bounded_event(
        self,
        *,
        tenant_id: UUID,
        ingestion_job_id: UUID,
        phase: str,
        ev: dict[str, Any],
        corpus_generation_id: UUID | None = None,
        attempt_count: int | None = None,
    ) -> None:
        key = (tenant_id, ingestion_job_id)
        bucket = self._events_by_job.setdefault(key, [])
        if len(bucket) >= S1_MAX_DIAGNOSTIC_EVENTS_PER_JOB:
            raise _s1_reject(
                S1FailureClassification.INDEX_WORK_FAILED,
                "DIAGNOSTIC_JOURNAL_EVENT_CAP_EXCEEDED",
                phase=phase,
                tenant_id=tenant_id,
                ingestion_job_id=ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
                attempt_count=attempt_count,
            )
        raw = _codec_k_bytes(ev)
        if len(raw) > S1_MAX_DIAGNOSTIC_EVENT_BYTES:
            raise _s1_reject(
                S1FailureClassification.INDEX_WORK_FAILED,
                "DIAGNOSTIC_EVENT_EXCEEDS_2KIB",
                phase=phase,
                tenant_id=tenant_id,
                ingestion_job_id=ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
                attempt_count=attempt_count,
            )
        if self._total_bytes + len(raw) > S1_MAX_DIAGNOSTIC_JOURNAL_BYTES:
            raise _s1_reject(
                S1FailureClassification.INDEX_WORK_FAILED,
                "DIAGNOSTIC_JOURNAL_64MIB_CAP_EXCEEDED",
                phase=phase,
                tenant_id=tenant_id,
                ingestion_job_id=ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
                attempt_count=attempt_count,
            )
        bucket.append(ev)
        self._total_bytes += len(raw)

    def record_phase(
        self,
        *,
        tenant_id: UUID,
        ingestion_job_id: UUID,
        phase: str,
        corpus_generation_id: UUID | None = None,
        attempt_count: int | None = None,
    ) -> None:
        key = (tenant_id, ingestion_job_id)
        seq = len(self._events_by_job.get(key, [])) + 1
        ev = {
            "seq": seq,
            "kind": "PHASE_CONFIRMED",
            "phase": phase,
            "tenant_digest": _s1_tenant_digest(tenant_id),
            "generation_id": (
                None if corpus_generation_id is None else str(corpus_generation_id)
            ),
            "attempt": attempt_count,
        }
        self._append_bounded_event(
            tenant_id=tenant_id,
            ingestion_job_id=ingestion_job_id,
            phase=phase,
            ev=ev,
            corpus_generation_id=corpus_generation_id,
            attempt_count=attempt_count,
        )
        self._last_confirmed_phase[key] = phase

    def record_primary_failure(
        self,
        *,
        tenant_id: UUID,
        ingestion_job_id: UUID,
        record: LifecycleDiagnosticRecord,
    ) -> LifecycleDiagnosticRecord:
        """Persist immutable first-failure record; subsequent calls preserve original cause."""
        key = (tenant_id, ingestion_job_id)
        existing = self._primary_failure_by_job.get(key)
        if existing is not None:
            return existing
        seq = len(self._events_by_job.get(key, [])) + 1
        ev = {
            "seq": seq,
            "kind": "PRIMARY_FAILURE",
            "classification": record.classification.value,
            "detail_code": record.detail_code,
            "phase": record.phase,
            "tenant_digest": record.tenant_digest,
        }
        self._append_bounded_event(
            tenant_id=tenant_id,
            ingestion_job_id=ingestion_job_id,
            phase=record.phase,
            ev=ev,
        )
        self._primary_failure_by_job[key] = record
        return record

    def record_secondary_cleanup_failure(
        self,
        *,
        tenant_id: UUID,
        ingestion_job_id: UUID,
        record: LifecycleDiagnosticRecord,
    ) -> None:
        """Record cleanup failure separately without ever overwriting immutable primary cause."""
        key = (tenant_id, ingestion_job_id)
        sec_list = self._secondary_cleanup_by_job.setdefault(key, [])
        if len(sec_list) >= S1_MAX_DIAGNOSTIC_EVENTS_PER_JOB:
            raise _s1_reject(
                S1FailureClassification.CLEANUP_BLOCKED_UNSAFE,
                "SECONDARY_CLEANUP_DIAGNOSTIC_CAP_EXCEEDED",
                phase=record.phase,
                tenant_id=tenant_id,
                ingestion_job_id=ingestion_job_id,
            )
        seq = len(self._events_by_job.get(key, [])) + 1
        ev = {
            "seq": seq,
            "kind": "SECONDARY_CLEANUP_FAILURE",
            "classification": record.classification.value,
            "detail_code": record.detail_code,
            "phase": record.phase,
            "tenant_digest": record.tenant_digest,
            "linked_primary": (
                None
                if key not in self._primary_failure_by_job
                else self._primary_failure_by_job[key].classification.value
            ),
        }
        self._append_bounded_event(
            tenant_id=tenant_id,
            ingestion_job_id=ingestion_job_id,
            phase=record.phase,
            ev=ev,
        )
        sec_list.append(record)

    def get_primary_failure(
        self, *, tenant_id: UUID, ingestion_job_id: UUID
    ) -> LifecycleDiagnosticRecord | None:
        return self._primary_failure_by_job.get((tenant_id, ingestion_job_id))

    def get_secondary_cleanup_failures(
        self, *, tenant_id: UUID, ingestion_job_id: UUID
    ) -> tuple[LifecycleDiagnosticRecord, ...]:
        return tuple(
            self._secondary_cleanup_by_job.get((tenant_id, ingestion_job_id), [])
        )

    def diagnose_interrupted_job(
        self, *, tenant_id: UUID, ingestion_job_id: UUID
    ) -> LifecycleDiagnosticRecord:
        """Return committed primary cause if present, else UNKNOWN_INTERRUPTION + last confirmed phase."""
        key = (tenant_id, ingestion_job_id)
        existing = self._primary_failure_by_job.get(key)
        if existing is not None:
            return existing
        last_phase = self._last_confirmed_phase.get(key, "UNCONFIRMED_START")
        return LifecycleDiagnosticRecord(
            classification=S1FailureClassification.UNKNOWN_INTERRUPTION,
            detail_code=f"CRASH_AFTER_{last_phase}",
            phase=last_phase,
            tenant_digest=_s1_tenant_digest(tenant_id),
            ingestion_job_id=str(ingestion_job_id),
        )


@dataclass(frozen=True, slots=True)
class SourceLifecycleMetadata:
    """Authoritative PostgreSQL source & revision freshness/tombstone state."""

    tenant_id: UUID
    source_id: UUID
    document_revision_id: UUID
    source_type: KnowledgeSourceType
    is_deleted: bool
    reviewed_at_utc: datetime
    available_at_utc: datetime
    valid_from_utc: datetime | None
    valid_until_utc: datetime | None
    canonical_content_sha256: str


@dataclass(frozen=True, slots=True)
class GenerationStateSnapshot:
    """Immutable PostgreSQL generation snapshot matching Task 6.4 PersistedCorpusGenerationMetadata."""

    tenant_id: UUID
    corpus_generation_id: UUID
    ingestion_job_id: UUID
    activation_epoch: int
    attempt_count: int
    state: CorpusGenerationState
    state_revision: int
    claim_token: UUID | None
    claimed_by: str | None
    claimed_at: datetime | None
    claim_expires_at: datetime | None
    manifest_fingerprint: str
    knowledge_policy_fingerprint: str
    embedding_model_id: str
    embedding_revision: str
    embedding_artifact_sha256: str
    embedding_dimension: int
    index_config_fingerprint: str
    eligibility_cutoff_utc: datetime
    eligible_document_revision_ids: tuple[UUID, ...]
    eligible_chunk_ids: tuple[UUID, ...]
    verified_at: datetime | None
    verified_chunk_count: int | None
    verified_chunk_ids_sha256: str | None
    verification_receipt_bytes: bytes | None
    verification_receipt_sha256: str | None
    verification_evidence_sha256: str | None
    activated_at: datetime | None
    failed_at: datetime | None
    failure_code: str | None
    explicit_empty: bool


@dataclass(frozen=True, slots=True)
class RecoveryOutcomeEntry:
    """Single bounded recovery action from recover_expired_generations."""

    action: Literal["RECLAIMED", "EXHAUSTED"]
    generation: GenerationStateSnapshot


class LifecyclePersistencePort(Protocol):
    """Typed short-transaction PostgreSQL persistence port aligned 1:1 with Task 6.4 service.py."""

    def db_now(self) -> datetime: ...

    def register_source_revision(self, meta: SourceLifecycleMetadata) -> None: ...

    def register_chunk_membership(
        self,
        *,
        tenant_id: UUID,
        document_revision_id: UUID,
        chunk_id: UUID,
    ) -> None: ...

    def stage_generation(
        self,
        *,
        tenant_id: UUID,
        ingestion_job_id: UUID,
        claimed_by: str,
        lease_seconds: int,
        manifest_fingerprint: str,
        knowledge_policy_fingerprint: str,
        embedding_model_id: str,
        embedding_revision: str,
        embedding_artifact_sha256: str,
        embedding_dimension: int,
        index_config_fingerprint: str,
        eligibility_cutoff_utc: datetime,
        eligible_document_revision_ids: tuple[UUID, ...],
        eligible_chunk_ids: tuple[UUID, ...],
        explicit_empty: bool,
    ) -> tuple[Literal["INSERTED", "REPLAYED"], GenerationStateSnapshot]: ...

    def record_verification_proof(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        expected_claim_token: UUID,
        expected_state_revision: int,
        receipt_bytes: bytes,
        receipt_sha256: str,
        verified_at: datetime,
        verified_chunk_count: int,
        verified_chunk_ids_sha256: str,
        verification_evidence_sha256: str,
    ) -> GenerationStateSnapshot: ...

    def activate_generation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        expected_claim_token: UUID,
        expected_state_revision: int,
    ) -> tuple[GenerationStateSnapshot, UUID | None]: ...

    def recover_expired_generations(
        self,
        *,
        tenant_id: UUID,
        claimed_by: str,
        lease_seconds: int,
        max_batch: int,
    ) -> tuple[RecoveryOutcomeEntry, ...]: ...

    def fail_generation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        expected_claim_token: UUID,
        expected_state_revision: int,
        failure_code: S1FailureClassification,
    ) -> GenerationStateSnapshot: ...

    def retire_generation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        expected_state_revision: int,
    ) -> GenerationStateSnapshot: ...

    def soft_delete_source(self, *, tenant_id: UUID, source_id: UUID) -> bool: ...

    def check_generation_sources_fresh_and_active(
        self,
        *,
        tenant_id: UUID,
        document_revision_ids: tuple[UUID, ...],
        as_of_utc: datetime,
        require_buffer_seconds: int,
    ) -> None: ...

    def reauthorize_active_citation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        chunk_id: UUID,
        as_of_utc: datetime | None = None,
    ) -> bool: ...

    def get_active_generation(
        self, *, tenant_id: UUID
    ) -> GenerationStateSnapshot | None: ...

    def get_generation(
        self, *, tenant_id: UUID, corpus_generation_id: UUID
    ) -> GenerationStateSnapshot | None: ...

    def get_generation_by_job(
        self, *, tenant_id: UUID, ingestion_job_id: UUID
    ) -> GenerationStateSnapshot | None: ...


class InMemoryLifecyclePersistenceStore:
    """Deterministic reference PostgreSQL lifecycle store modeling Task 6.4 CAS, RLS, high-water & tombstones."""

    def __init__(
        self,
        *,
        initial_clock_utc: datetime | None = None,
        policy: KnowledgePolicyConfig | None = None,
    ) -> None:
        self._now: datetime = (
            datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
            if initial_clock_utc is None
            else _mi1_require_utc_dt(initial_clock_utc, "INVALID_INITIAL_CLOCK")
        )
        self._policy = (
            default_knowledge_policy_config()
            if policy is None
            else validate_knowledge_policy_before_execution(policy)
        )
        self._sources_by_rev: dict[tuple[UUID, UUID], SourceLifecycleMetadata] = {}
        self._deleted_sources: set[tuple[UUID, UUID]] = set()
        self._chunk_to_rev: dict[tuple[UUID, UUID], UUID] = {}
        self._generations: dict[tuple[UUID, UUID], GenerationStateSnapshot] = {}
        self._job_to_gen: dict[tuple[UUID, UUID], UUID] = {}
        self._tenant_max_epoch: dict[UUID, int] = {}
        self._tenant_high_water_activated_epoch: dict[UUID, int] = {}
        self.db_unavailable: bool = False
        self.activation_tx_count: int = 0

    def _require_db_online(self, tenant_id: UUID, phase: str) -> None:
        if self.db_unavailable:
            raise _s1_reject(
                S1FailureClassification.CLEANUP_BLOCKED_UNSAFE,
                "POSTGRESQL_UNAVAILABLE",
                phase=phase,
                tenant_id=tenant_id,
            )

    def advance_clock(self, delta: timedelta) -> datetime:
        if not isinstance(delta, timedelta) or delta.total_seconds() < 0:
            raise ValueError("Clock cannot move backwards")
        self._now = self._now + delta
        return self._now

    def set_clock(self, dt_utc: datetime) -> datetime:
        next_dt = _mi1_require_utc_dt(dt_utc, "INVALID_CLOCK_UTC")
        if next_dt < self._now:
            raise ValueError("Clock cannot move backwards")
        self._now = next_dt
        return self._now

    def _require_nonempty_claimed_by(
        self, claimed_by: Any, *, tenant_id: UUID, phase: str
    ) -> str:
        if (
            type(claimed_by) is not str  # noqa: E721
            or not claimed_by
            or claimed_by != claimed_by.strip()
            or len(claimed_by) > 128
        ):
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                "INVALID_CLAIMED_BY",
                phase=phase,
                tenant_id=tenant_id,
            )
        return claimed_by

    def _validate_sorted_unique_uuids(
        self,
        values: Any,
        *,
        label: str,
        max_len: int,
        tenant_id: UUID,
        ingestion_job_id: UUID,
    ) -> tuple[UUID, ...]:
        if not isinstance(values, tuple) or len(values) > max_len:
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                f"INVALID_{label}_CONTAINER_OR_CAP",
                phase="STAGE",
                tenant_id=tenant_id,
                ingestion_job_id=ingestion_job_id,
            )
        prev: str | None = None
        for item in values:
            if type(item) is not UUID:  # noqa: E721
                raise _s1_reject(
                    S1FailureClassification.MANIFEST_INVALID,
                    f"INVALID_{label}_UUID_TYPE",
                    phase="STAGE",
                    tenant_id=tenant_id,
                    ingestion_job_id=ingestion_job_id,
                )
            text_val = str(item)
            if prev is not None and prev >= text_val:
                raise _s1_reject(
                    S1FailureClassification.MANIFEST_INVALID,
                    f"UNSORTED_OR_DUPLICATE_{label}",
                    phase="STAGE",
                    tenant_id=tenant_id,
                    ingestion_job_id=ingestion_job_id,
                )
            prev = text_val
        return values

    def _validate_canonical_receipt(
        self,
        *,
        cur: GenerationStateSnapshot,
        expected_claim_token: UUID,
        receipt_bytes: bytes,
        receipt_sha256: str,
        verified_at: datetime,
        verified_chunk_count: int,
        verified_chunk_ids_sha256: str,
        verification_evidence_sha256: str,
        phase: str,
    ) -> datetime:
        if (
            type(receipt_bytes) is not bytes  # noqa: E721
            or len(receipt_bytes) == 0
            or len(receipt_bytes) > S1_MAX_RECEIPT_BYTES
            or type(receipt_sha256) is not str  # noqa: E721
            or hashlib.sha256(receipt_bytes).hexdigest() != receipt_sha256
        ):
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "RECEIPT_DIGEST_OR_SIZE_MISMATCH",
                phase=phase,
                tenant_id=cur.tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=cur.corpus_generation_id,
                attempt_count=cur.attempt_count,
            )
        if not _mi1_strict_int(verified_chunk_count) or verified_chunk_count != len(
            cur.eligible_chunk_ids
        ):
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "VERIFIED_COUNT_MISMATCHES_ELIGIBLE",
                phase=phase,
                tenant_id=cur.tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=cur.corpus_generation_id,
                attempt_count=cur.attempt_count,
            )
        expected_ids_sha = compute_milvus_verified_chunk_ids_sha256(
            cur.eligible_chunk_ids
        )
        if verified_chunk_ids_sha256 != expected_ids_sha:
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "VERIFIED_CHUNK_IDS_SHA256_MISMATCH",
                phase=phase,
                tenant_id=cur.tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=cur.corpus_generation_id,
                attempt_count=cur.attempt_count,
            )

        def _reject_dup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            out: dict[str, Any] = {}
            for k, v in pairs:
                if k in out:
                    raise ValueError("duplicate key")
                out[k] = v
            return out

        def _reject_const(val: str) -> Any:
            raise ValueError(f"forbidden json constant: {val}")

        try:
            text_json = receipt_bytes.decode("utf-8", errors="strict")
            parsed = json.loads(
                text_json,
                object_pairs_hook=_reject_dup,
                parse_constant=_reject_const,
            )
        except Exception as exc:
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "RECEIPT_JSON_INVALID",
                phase=phase,
                tenant_id=cur.tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=cur.corpus_generation_id,
                attempt_count=cur.attempt_count,
            ) from exc

        if (
            not isinstance(parsed, dict)
            or frozenset(parsed.keys()) != S1_VERIFICATION_RECEIPT_FIELDS
        ):
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "RECEIPT_FIELD_SET_MISMATCH",
                phase=phase,
                tenant_id=cur.tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=cur.corpus_generation_id,
                attempt_count=cur.attempt_count,
            )
        canonical = json.dumps(
            parsed,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        if canonical != receipt_bytes:
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "RECEIPT_NOT_CANONICAL_JSON",
                phase=phase,
                tenant_id=cur.tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=cur.corpus_generation_id,
                attempt_count=cur.attempt_count,
            )
        if (
            parsed["schema_version"] != MILVUS_VERIFICATION_RECEIPT_SCHEMA
            or parsed["tenant_id"] != str(cur.tenant_id)
            or parsed["corpus_generation_id"] != str(cur.corpus_generation_id)
            or not _mi1_strict_int(parsed["activation_epoch"])
            or parsed["activation_epoch"] != cur.activation_epoch
            or parsed["claim_token"] != str(expected_claim_token)
            or not _mi1_strict_int(parsed["attempt_count"])
            or parsed["attempt_count"] != cur.attempt_count
            or parsed["manifest_fingerprint"] != cur.manifest_fingerprint
            or parsed["knowledge_policy_fingerprint"]
            != cur.knowledge_policy_fingerprint
            or parsed["embedding_model_id"] != cur.embedding_model_id
            or parsed["embedding_revision"] != cur.embedding_revision
            or parsed["embedding_artifact_sha256"] != cur.embedding_artifact_sha256
            or not _mi1_strict_int(parsed["embedding_dimension"])
            or parsed["embedding_dimension"] != cur.embedding_dimension
            or parsed["index_config_fingerprint"] != cur.index_config_fingerprint
            or not _mi1_strict_int(parsed["verified_chunk_count"])
            or parsed["verified_chunk_count"] != verified_chunk_count
            or parsed["verified_chunk_ids_sha256"] != expected_ids_sha
            or parsed["verification_evidence_sha256"] != verification_evidence_sha256
        ):
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "RECEIPT_PAYLOAD_BINDING_MISMATCH",
                phase=phase,
                tenant_id=cur.tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=cur.corpus_generation_id,
                attempt_count=cur.attempt_count,
            )
        raw_vat = parsed["verified_at_utc"]
        if type(raw_vat) is not str or not raw_vat:  # noqa: E721
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "RECEIPT_VERIFIED_AT_INVALID",
                phase=phase,
                tenant_id=cur.tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=cur.corpus_generation_id,
                attempt_count=cur.attempt_count,
            )
        try:
            iso_s = raw_vat[:-1] + "+00:00" if raw_vat.endswith("Z") else raw_vat
            parsed_vat = datetime.fromisoformat(iso_s)
            if parsed_vat.tzinfo is None:
                raise ValueError("naive verified_at_utc")
            parsed_vat_utc = parsed_vat.astimezone(timezone.utc)
            arg_vat_utc = _mi1_require_utc_dt(verified_at, "INVALID_VERIFIED_AT")
        except Exception as exc:
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "RECEIPT_VERIFIED_AT_PARSE_FAILED",
                phase=phase,
                tenant_id=cur.tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=cur.corpus_generation_id,
                attempt_count=cur.attempt_count,
            ) from exc
        if parsed_vat_utc != arg_vat_utc:
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "RECEIPT_VERIFIED_AT_MISMATCH",
                phase=phase,
                tenant_id=cur.tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=cur.corpus_generation_id,
                attempt_count=cur.attempt_count,
            )
        if (
            cur.claimed_at is None
            or cur.claim_expires_at is None
            or not (cur.claimed_at <= arg_vat_utc <= self._now < cur.claim_expires_at)
        ):
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "RECEIPT_VERIFIED_AT_OUTSIDE_CLAIM_WINDOW",
                phase=phase,
                tenant_id=cur.tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=cur.corpus_generation_id,
                attempt_count=cur.attempt_count,
            )
        return arg_vat_utc

    def db_now(self) -> datetime:
        return self._now

    def register_source_revision(self, meta: SourceLifecycleMetadata) -> None:
        key = (meta.tenant_id, meta.document_revision_id)
        if (meta.tenant_id, meta.source_id) in self._deleted_sources:
            meta = SourceLifecycleMetadata(
                tenant_id=meta.tenant_id,
                source_id=meta.source_id,
                document_revision_id=meta.document_revision_id,
                source_type=meta.source_type,
                is_deleted=True,
                reviewed_at_utc=meta.reviewed_at_utc,
                available_at_utc=meta.available_at_utc,
                valid_from_utc=meta.valid_from_utc,
                valid_until_utc=meta.valid_until_utc,
                canonical_content_sha256=meta.canonical_content_sha256,
            )
        elif meta.is_deleted:
            self._deleted_sources.add((meta.tenant_id, meta.source_id))
        self._sources_by_rev[key] = meta

    def register_chunk_membership(
        self,
        *,
        tenant_id: UUID,
        document_revision_id: UUID,
        chunk_id: UUID,
    ) -> None:
        self._chunk_to_rev[(tenant_id, chunk_id)] = document_revision_id

    def check_generation_sources_fresh_and_active(
        self,
        *,
        tenant_id: UUID,
        document_revision_ids: tuple[UUID, ...],
        as_of_utc: datetime,
        require_buffer_seconds: int,
    ) -> None:
        self._require_db_online(tenant_id, "FRESHNESS_RECHECK")
        now_u = _mi1_require_utc_dt(as_of_utc, "INVALID_AS_OF_UTC")
        buf = timedelta(seconds=require_buffer_seconds)
        seen_sources: set[UUID] = set()
        for rev_id in document_revision_ids:
            meta = self._sources_by_rev.get((tenant_id, rev_id))
            if meta is None:
                raise _s1_reject(
                    S1FailureClassification.MANIFEST_INVALID,
                    "DOCUMENT_REVISION_MISSING_FOR_TENANT",
                    phase="FRESHNESS_RECHECK",
                    tenant_id=tenant_id,
                )
            if meta.is_deleted or (tenant_id, meta.source_id) in self._deleted_sources:
                raise _s1_reject(
                    S1FailureClassification.SOURCE_REVOKED,
                    "SOURCE_SOFT_DELETED",
                    phase="FRESHNESS_RECHECK",
                    tenant_id=tenant_id,
                )
            if meta.source_id in seen_sources:
                raise _s1_reject(
                    S1FailureClassification.MANIFEST_INVALID,
                    "DUPLICATE_SOURCE_IN_GENERATION",
                    phase="FRESHNESS_RECHECK",
                    tenant_id=tenant_id,
                )
            seen_sources.add(meta.source_id)
            if meta.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK:
                if meta.valid_from_utc is None or meta.valid_until_utc is None:
                    raise _s1_reject(
                        S1FailureClassification.FRESHNESS_EXPIRED,
                        "RUNBOOK_VALIDITY_INTERVAL_UNESTABLISHED",
                        phase="FRESHNESS_RECHECK",
                        tenant_id=tenant_id,
                    )
                if now_u < meta.valid_from_utc:
                    raise _s1_reject(
                        S1FailureClassification.FRESHNESS_EXPIRED,
                        "RUNBOOK_NOT_YET_VALID",
                        phase="FRESHNESS_RECHECK",
                        tenant_id=tenant_id,
                    )
                if (
                    now_u + buf
                ) > meta.valid_until_utc or now_u >= meta.valid_until_utc:
                    raise _s1_reject(
                        S1FailureClassification.FRESHNESS_EXPIRED,
                        "RUNBOOK_VALID_UNTIL_EXPIRED_OR_WITHIN_BUFFER",
                        phase="FRESHNESS_RECHECK",
                        tenant_id=tenant_id,
                    )
                review_deadline = meta.reviewed_at_utc + timedelta(
                    days=MAX_RUNBOOK_REVIEW_AGE_DAYS
                )
                if (now_u + buf) > review_deadline or now_u >= review_deadline:
                    raise _s1_reject(
                        S1FailureClassification.FRESHNESS_EXPIRED,
                        "RUNBOOK_REVIEW_AGE_EXPIRED_OR_WITHIN_BUFFER",
                        phase="FRESHNESS_RECHECK",
                        tenant_id=tenant_id,
                    )

    def stage_generation(
        self,
        *,
        tenant_id: UUID,
        ingestion_job_id: UUID,
        claimed_by: str,
        lease_seconds: int,
        manifest_fingerprint: str,
        knowledge_policy_fingerprint: str,
        embedding_model_id: str,
        embedding_revision: str,
        embedding_artifact_sha256: str,
        embedding_dimension: int,
        index_config_fingerprint: str,
        eligibility_cutoff_utc: datetime,
        eligible_document_revision_ids: tuple[UUID, ...],
        eligible_chunk_ids: tuple[UUID, ...],
        explicit_empty: bool,
    ) -> tuple[Literal["INSERTED", "REPLAYED"], GenerationStateSnapshot]:
        self._require_db_online(tenant_id, "STAGE")
        claimed_by = self._require_nonempty_claimed_by(
            claimed_by, tenant_id=tenant_id, phase="STAGE"
        )
        if not _mi1_strict_int(lease_seconds) or not (
            1 <= lease_seconds <= S1_LEASE_SECONDS
        ):
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                "INVALID_LEASE_SECONDS",
                phase="STAGE",
                tenant_id=tenant_id,
                ingestion_job_id=ingestion_job_id,
            )
        eligible_document_revision_ids = self._validate_sorted_unique_uuids(
            eligible_document_revision_ids,
            label="DOCUMENT_REVISIONS",
            max_len=S1_MAX_DOCUMENTS_PER_GENERATION,
            tenant_id=tenant_id,
            ingestion_job_id=ingestion_job_id,
        )
        eligible_chunk_ids = self._validate_sorted_unique_uuids(
            eligible_chunk_ids,
            label="CHUNKS",
            max_len=S1_MAX_CHUNKS_PER_GENERATION,
            tenant_id=tenant_id,
            ingestion_job_id=ingestion_job_id,
        )
        cutoff = _mi1_require_utc_dt(eligibility_cutoff_utc, "INVALID_CUTOFF_UTC")
        try:
            expected_manifest_fp = compute_corpus_manifest_fingerprint(
                tenant_id=tenant_id,
                eligible_document_revision_ids=eligible_document_revision_ids,
                eligible_chunk_ids=eligible_chunk_ids,
                embedding_model_id=embedding_model_id,
                embedding_artifact_sha256=embedding_artifact_sha256,
                index_config_fingerprint=index_config_fingerprint,
            )
        except Exception as exc:
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                "MANIFEST_FINGERPRINT_DERIVATION_FAILED",
                phase="STAGE",
                tenant_id=tenant_id,
                ingestion_job_id=ingestion_job_id,
            ) from exc
        if manifest_fingerprint != expected_manifest_fp:
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                "MANIFEST_FINGERPRINT_MISMATCH",
                phase="STAGE",
                tenant_id=tenant_id,
                ingestion_job_id=ingestion_job_id,
            )

        # Immutable job intent replay / conflict check (KB65-08-01)
        existing_gid = self._job_to_gen.get((tenant_id, ingestion_job_id))
        if existing_gid is not None:
            existing = self._generations[(tenant_id, existing_gid)]
            same_intent = (
                existing.manifest_fingerprint == manifest_fingerprint
                and existing.knowledge_policy_fingerprint
                == knowledge_policy_fingerprint
                and existing.embedding_model_id == embedding_model_id
                and existing.embedding_revision == embedding_revision
                and existing.embedding_artifact_sha256 == embedding_artifact_sha256
                and existing.embedding_dimension == embedding_dimension
                and existing.index_config_fingerprint == index_config_fingerprint
                and existing.eligibility_cutoff_utc == cutoff
                and existing.eligible_document_revision_ids
                == eligible_document_revision_ids
                and existing.eligible_chunk_ids == eligible_chunk_ids
                and existing.explicit_empty is explicit_empty
            )
            if not same_intent:
                raise _s1_reject(
                    S1FailureClassification.MANIFEST_INVALID,
                    "JOB_INTENT_CONFLICT",
                    phase="STAGE",
                    tenant_id=tenant_id,
                    ingestion_job_id=ingestion_job_id,
                    corpus_generation_id=existing_gid,
                )
            return "REPLAYED", existing

        if explicit_empty:
            if eligible_document_revision_ids or eligible_chunk_ids:
                raise _s1_reject(
                    S1FailureClassification.MANIFEST_INVALID,
                    "EXPLICIT_EMPTY_WITH_NONEMPTY_IDS",
                    phase="STAGE",
                    tenant_id=tenant_id,
                    ingestion_job_id=ingestion_job_id,
                )
        else:
            if not eligible_document_revision_ids or not eligible_chunk_ids:
                raise _s1_reject(
                    S1FailureClassification.MANIFEST_INVALID,
                    "NONEMPTY_STAGE_REQUIRES_DOCS_AND_CHUNKS",
                    phase="STAGE",
                    tenant_id=tenant_id,
                    ingestion_job_id=ingestion_job_id,
                )
            self.check_generation_sources_fresh_and_active(
                tenant_id=tenant_id,
                document_revision_ids=eligible_document_revision_ids,
                as_of_utc=cutoff,
                require_buffer_seconds=0,
            )
            allowed_revs = set(eligible_document_revision_ids)
            for cid in eligible_chunk_ids:
                owner_rev = self._chunk_to_rev.get((tenant_id, cid))
                if owner_rev is None or owner_rev not in allowed_revs:
                    raise _s1_reject(
                        S1FailureClassification.MANIFEST_INVALID,
                        "CHUNK_NOT_BOUND_TO_ELIGIBLE_DOCUMENT_REVISION",
                        phase="STAGE",
                        tenant_id=tenant_id,
                        ingestion_job_id=ingestion_job_id,
                    )

        next_epoch = self._tenant_max_epoch.get(tenant_id, 0) + 1
        self._tenant_max_epoch[tenant_id] = next_epoch
        gid = derive_corpus_generation_id(
            tenant_id=tenant_id,
            eligible_document_revision_ids=eligible_document_revision_ids,
            embedding_model_id=embedding_model_id,
            embedding_artifact_sha256=embedding_artifact_sha256,
            index_config_fingerprint=index_config_fingerprint,
            activation_epoch=next_epoch,
        )
        now = self._now
        snap = GenerationStateSnapshot(
            tenant_id=tenant_id,
            corpus_generation_id=gid,
            ingestion_job_id=ingestion_job_id,
            activation_epoch=next_epoch,
            attempt_count=1,
            state=CorpusGenerationState.STAGING,
            state_revision=0,
            claim_token=uuid4(),
            claimed_by=claimed_by,
            claimed_at=now,
            claim_expires_at=now + timedelta(seconds=lease_seconds),
            manifest_fingerprint=manifest_fingerprint,
            knowledge_policy_fingerprint=knowledge_policy_fingerprint,
            embedding_model_id=embedding_model_id,
            embedding_revision=embedding_revision,
            embedding_artifact_sha256=embedding_artifact_sha256,
            embedding_dimension=embedding_dimension,
            index_config_fingerprint=index_config_fingerprint,
            eligibility_cutoff_utc=cutoff,
            eligible_document_revision_ids=eligible_document_revision_ids,
            eligible_chunk_ids=eligible_chunk_ids,
            verified_at=None,
            verified_chunk_count=None,
            verified_chunk_ids_sha256=None,
            verification_receipt_bytes=None,
            verification_receipt_sha256=None,
            verification_evidence_sha256=None,
            activated_at=None,
            failed_at=None,
            failure_code=None,
            explicit_empty=explicit_empty,
        )
        self._generations[(tenant_id, gid)] = snap
        self._job_to_gen[(tenant_id, ingestion_job_id)] = gid
        return "INSERTED", snap

    def record_verification_proof(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        expected_claim_token: UUID,
        expected_state_revision: int,
        receipt_bytes: bytes,
        receipt_sha256: str,
        verified_at: datetime,
        verified_chunk_count: int,
        verified_chunk_ids_sha256: str,
        verification_evidence_sha256: str,
    ) -> GenerationStateSnapshot:
        self._require_db_online(tenant_id, "RECORD_PROOF")
        cur = self._generations.get((tenant_id, corpus_generation_id))
        if cur is None:
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                "GENERATION_NOT_FOUND",
                phase="RECORD_PROOF",
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
            )
        if (
            not _mi1_strict_int(expected_state_revision)
            or cur.claim_token != expected_claim_token
            or cur.state_revision != expected_state_revision
            or cur.claim_expires_at is None
            or self._now >= cur.claim_expires_at
        ):
            raise _s1_reject(
                S1FailureClassification.CLAIM_LOST,
                "CLAIM_TOKEN_REVISION_OR_LEASE_INVALID",
                phase="RECORD_PROOF",
                tenant_id=tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
                attempt_count=cur.attempt_count,
            )
        if cur.state not in (
            CorpusGenerationState.STAGING,
            CorpusGenerationState.VERIFYING,
        ):
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "GENERATION_NOT_VERIFIABLE",
                phase="RECORD_PROOF",
                tenant_id=tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
            )
        if cur.state == CorpusGenerationState.VERIFYING and cur.verified_at is not None:
            if (
                cur.verification_receipt_sha256 == receipt_sha256
                and cur.verification_receipt_bytes == receipt_bytes
                and cur.verified_at == verified_at
                and cur.verified_chunk_count == verified_chunk_count
            ):
                return cur
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "VERIFYING_ALREADY_HOLDS_DIFFERENT_PROOF",
                phase="RECORD_PROOF",
                tenant_id=tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
            )

        verified_at_utc = self._validate_canonical_receipt(
            cur=cur,
            expected_claim_token=expected_claim_token,
            receipt_bytes=receipt_bytes,
            receipt_sha256=receipt_sha256,
            verified_at=verified_at,
            verified_chunk_count=verified_chunk_count,
            verified_chunk_ids_sha256=verified_chunk_ids_sha256,
            verification_evidence_sha256=verification_evidence_sha256,
            phase="RECORD_PROOF",
        )
        if not cur.explicit_empty:
            self.check_generation_sources_fresh_and_active(
                tenant_id=tenant_id,
                document_revision_ids=cur.eligible_document_revision_ids,
                as_of_utc=self._now,
                require_buffer_seconds=0,
            )
        updated = GenerationStateSnapshot(
            tenant_id=cur.tenant_id,
            corpus_generation_id=cur.corpus_generation_id,
            ingestion_job_id=cur.ingestion_job_id,
            activation_epoch=cur.activation_epoch,
            attempt_count=cur.attempt_count,
            state=CorpusGenerationState.VERIFYING,
            state_revision=cur.state_revision + 1,
            claim_token=cur.claim_token,
            claimed_by=cur.claimed_by,
            claimed_at=cur.claimed_at,
            claim_expires_at=cur.claim_expires_at,
            manifest_fingerprint=cur.manifest_fingerprint,
            knowledge_policy_fingerprint=cur.knowledge_policy_fingerprint,
            embedding_model_id=cur.embedding_model_id,
            embedding_revision=cur.embedding_revision,
            embedding_artifact_sha256=cur.embedding_artifact_sha256,
            embedding_dimension=cur.embedding_dimension,
            index_config_fingerprint=cur.index_config_fingerprint,
            eligibility_cutoff_utc=cur.eligibility_cutoff_utc,
            eligible_document_revision_ids=cur.eligible_document_revision_ids,
            eligible_chunk_ids=cur.eligible_chunk_ids,
            verified_at=verified_at_utc,
            verified_chunk_count=verified_chunk_count,
            verified_chunk_ids_sha256=verified_chunk_ids_sha256,
            verification_receipt_bytes=receipt_bytes,
            verification_receipt_sha256=receipt_sha256,
            verification_evidence_sha256=verification_evidence_sha256,
            activated_at=None,
            failed_at=None,
            failure_code=None,
            explicit_empty=cur.explicit_empty,
        )
        self._generations[(tenant_id, corpus_generation_id)] = updated
        return updated

    def activate_generation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        expected_claim_token: UUID,
        expected_state_revision: int,
    ) -> tuple[GenerationStateSnapshot, UUID | None]:
        """Single atomic PostgreSQL transaction promoting VERIFYING -> ACTIVE with CAS, lease, high-water & freshness checks."""
        self._require_db_online(tenant_id, "ACTIVATE")
        cur = self._generations.get((tenant_id, corpus_generation_id))
        if cur is None:
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                "GENERATION_NOT_FOUND",
                phase="ACTIVATE",
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
            )
        # 1. Claim token, state_revision & live lease CAS fence
        if (
            not _mi1_strict_int(expected_state_revision)
            or cur.claim_token != expected_claim_token
            or cur.state_revision != expected_state_revision
            or cur.claim_expires_at is None
            or self._now >= cur.claim_expires_at
        ):
            raise _s1_reject(
                S1FailureClassification.CLAIM_LOST,
                "CLAIM_TOKEN_REVISION_OR_LEASE_INVALID_AT_ACTIVATE",
                phase="ACTIVATE",
                tenant_id=tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
                attempt_count=cur.attempt_count,
            )
        # 2. Must be VERIFYING with complete retained proof (re-validated inside activation tx!)
        if (
            cur.state != CorpusGenerationState.VERIFYING
            or cur.verified_at is None
            or cur.verified_chunk_count is None
            or cur.verified_chunk_ids_sha256 is None
            or cur.verification_receipt_bytes is None
            or cur.verification_receipt_sha256 is None
            or cur.verification_evidence_sha256 is None
        ):
            raise _s1_reject(
                S1FailureClassification.INDEX_PROOF_INVALID,
                "CANNOT_ACTIVATE_WITHOUT_VERIFICATION_PROOF",
                phase="ACTIVATE",
                tenant_id=tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
            )
        self._validate_canonical_receipt(
            cur=cur,
            expected_claim_token=expected_claim_token,
            receipt_bytes=cur.verification_receipt_bytes,
            receipt_sha256=cur.verification_receipt_sha256,
            verified_at=cur.verified_at,
            verified_chunk_count=cur.verified_chunk_count,
            verified_chunk_ids_sha256=cur.verified_chunk_ids_sha256,
            verification_evidence_sha256=cur.verification_evidence_sha256,
            phase="ACTIVATE",
        )
        # 3. Historical activated high-water check (includes SUPERSEDED & RETIRED!)
        high_water = self._tenant_high_water_activated_epoch.get(tenant_id, 0)
        if cur.activation_epoch <= high_water:
            raise _s1_reject(
                S1FailureClassification.STALE_GENERATION,
                "ACTIVATION_EPOCH_NOT_STRICTLY_ABOVE_HIGH_WATER",
                phase="ACTIVATE",
                tenant_id=tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
            )
        # 4. Use-time revocation & 60 s freshness barrier recheck before commit
        if not cur.explicit_empty:
            self.check_generation_sources_fresh_and_active(
                tenant_id=tenant_id,
                document_revision_ids=cur.eligible_document_revision_ids,
                as_of_utc=self._now,
                require_buffer_seconds=S1_PUBLICATION_FRESHNESS_BUFFER_SECONDS,
            )

        # 5. Atomic old ACTIVE -> SUPERSEDED + target VERIFYING -> ACTIVE in ONE transaction
        old_active = self.get_active_generation(tenant_id=tenant_id)
        superseded_id: UUID | None = None
        if old_active is not None:
            superseded_id = old_active.corpus_generation_id
            self._generations[(tenant_id, superseded_id)] = GenerationStateSnapshot(
                tenant_id=old_active.tenant_id,
                corpus_generation_id=old_active.corpus_generation_id,
                ingestion_job_id=old_active.ingestion_job_id,
                activation_epoch=old_active.activation_epoch,
                attempt_count=old_active.attempt_count,
                state=CorpusGenerationState.SUPERSEDED,
                state_revision=old_active.state_revision + 1,
                claim_token=None,
                claimed_by=None,
                claimed_at=None,
                claim_expires_at=None,
                manifest_fingerprint=old_active.manifest_fingerprint,
                knowledge_policy_fingerprint=old_active.knowledge_policy_fingerprint,
                embedding_model_id=old_active.embedding_model_id,
                embedding_revision=old_active.embedding_revision,
                embedding_artifact_sha256=old_active.embedding_artifact_sha256,
                embedding_dimension=old_active.embedding_dimension,
                index_config_fingerprint=old_active.index_config_fingerprint,
                eligibility_cutoff_utc=old_active.eligibility_cutoff_utc,
                eligible_document_revision_ids=old_active.eligible_document_revision_ids,
                eligible_chunk_ids=old_active.eligible_chunk_ids,
                verified_at=old_active.verified_at,
                verified_chunk_count=old_active.verified_chunk_count,
                verified_chunk_ids_sha256=old_active.verified_chunk_ids_sha256,
                verification_receipt_bytes=old_active.verification_receipt_bytes,
                verification_receipt_sha256=old_active.verification_receipt_sha256,
                verification_evidence_sha256=old_active.verification_evidence_sha256,
                activated_at=old_active.activated_at,
                failed_at=None,
                failure_code=None,
                explicit_empty=old_active.explicit_empty,
            )

        activated = GenerationStateSnapshot(
            tenant_id=cur.tenant_id,
            corpus_generation_id=cur.corpus_generation_id,
            ingestion_job_id=cur.ingestion_job_id,
            activation_epoch=cur.activation_epoch,
            attempt_count=cur.attempt_count,
            state=CorpusGenerationState.ACTIVE,
            state_revision=cur.state_revision + 1,
            claim_token=None,
            claimed_by=None,
            claimed_at=None,
            claim_expires_at=None,
            manifest_fingerprint=cur.manifest_fingerprint,
            knowledge_policy_fingerprint=cur.knowledge_policy_fingerprint,
            embedding_model_id=cur.embedding_model_id,
            embedding_revision=cur.embedding_revision,
            embedding_artifact_sha256=cur.embedding_artifact_sha256,
            embedding_dimension=cur.embedding_dimension,
            index_config_fingerprint=cur.index_config_fingerprint,
            eligibility_cutoff_utc=cur.eligibility_cutoff_utc,
            eligible_document_revision_ids=cur.eligible_document_revision_ids,
            eligible_chunk_ids=cur.eligible_chunk_ids,
            verified_at=cur.verified_at,
            verified_chunk_count=cur.verified_chunk_count,
            verified_chunk_ids_sha256=cur.verified_chunk_ids_sha256,
            verification_receipt_bytes=cur.verification_receipt_bytes,
            verification_receipt_sha256=cur.verification_receipt_sha256,
            verification_evidence_sha256=cur.verification_evidence_sha256,
            activated_at=self._now,
            failed_at=None,
            failure_code=None,
            explicit_empty=cur.explicit_empty,
        )
        self._generations[(tenant_id, corpus_generation_id)] = activated
        self._tenant_high_water_activated_epoch[tenant_id] = cur.activation_epoch
        self.activation_tx_count += 1
        return activated, superseded_id

    def recover_expired_generations(
        self,
        *,
        tenant_id: UUID,
        claimed_by: str,
        lease_seconds: int,
        max_batch: int,
    ) -> tuple[RecoveryOutcomeEntry, ...]:
        self._require_db_online(tenant_id, "RECOVER")
        claimed_by = self._require_nonempty_claimed_by(
            claimed_by, tenant_id=tenant_id, phase="RECOVER"
        )
        if not _mi1_strict_int(max_batch) or not (
            1 <= max_batch <= S1_MAX_RECOVERY_BATCH
        ):
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                "RECOVERY_BATCH_OUT_OF_BOUNDS",
                phase="RECOVER",
                tenant_id=tenant_id,
            )
        if not _mi1_strict_int(lease_seconds) or not (
            1 <= lease_seconds <= S1_LEASE_SECONDS
        ):
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                "INVALID_RECOVERY_LEASE_SECONDS",
                phase="RECOVER",
                tenant_id=tenant_id,
            )
        expired = [
            g
            for (tid, _gid), g in self._generations.items()
            if tid == tenant_id
            and g.state
            in (CorpusGenerationState.STAGING, CorpusGenerationState.VERIFYING)
            and g.claim_expires_at is not None
            and g.claim_expires_at <= self._now
        ]
        expired.sort(key=lambda g: g.activation_epoch)
        outcomes: list[RecoveryOutcomeEntry] = []
        for cur in expired[:max_batch]:
            if cur.attempt_count < S1_MAX_ATTEMPTS:
                reclaimed = GenerationStateSnapshot(
                    tenant_id=cur.tenant_id,
                    corpus_generation_id=cur.corpus_generation_id,
                    ingestion_job_id=cur.ingestion_job_id,
                    activation_epoch=cur.activation_epoch,
                    attempt_count=cur.attempt_count + 1,
                    state=cur.state,
                    state_revision=cur.state_revision + 1,
                    claim_token=uuid4(),
                    claimed_by=claimed_by,
                    claimed_at=self._now,
                    claim_expires_at=self._now + timedelta(seconds=lease_seconds),
                    manifest_fingerprint=cur.manifest_fingerprint,
                    knowledge_policy_fingerprint=cur.knowledge_policy_fingerprint,
                    embedding_model_id=cur.embedding_model_id,
                    embedding_revision=cur.embedding_revision,
                    embedding_artifact_sha256=cur.embedding_artifact_sha256,
                    embedding_dimension=cur.embedding_dimension,
                    index_config_fingerprint=cur.index_config_fingerprint,
                    eligibility_cutoff_utc=cur.eligibility_cutoff_utc,
                    eligible_document_revision_ids=cur.eligible_document_revision_ids,
                    eligible_chunk_ids=cur.eligible_chunk_ids,
                    verified_at=None,
                    verified_chunk_count=None,
                    verified_chunk_ids_sha256=None,
                    verification_receipt_bytes=None,
                    verification_receipt_sha256=None,
                    verification_evidence_sha256=None,
                    activated_at=None,
                    failed_at=None,
                    failure_code=None,
                    explicit_empty=cur.explicit_empty,
                )
                self._generations[(tenant_id, cur.corpus_generation_id)] = reclaimed
                outcomes.append(
                    RecoveryOutcomeEntry(action="RECLAIMED", generation=reclaimed)
                )
            else:
                exhausted = GenerationStateSnapshot(
                    tenant_id=cur.tenant_id,
                    corpus_generation_id=cur.corpus_generation_id,
                    ingestion_job_id=cur.ingestion_job_id,
                    activation_epoch=cur.activation_epoch,
                    attempt_count=cur.attempt_count,
                    state=CorpusGenerationState.FAILED,
                    state_revision=cur.state_revision + 1,
                    claim_token=None,
                    claimed_by=None,
                    claimed_at=None,
                    claim_expires_at=None,
                    manifest_fingerprint=cur.manifest_fingerprint,
                    knowledge_policy_fingerprint=cur.knowledge_policy_fingerprint,
                    embedding_model_id=cur.embedding_model_id,
                    embedding_revision=cur.embedding_revision,
                    embedding_artifact_sha256=cur.embedding_artifact_sha256,
                    embedding_dimension=cur.embedding_dimension,
                    index_config_fingerprint=cur.index_config_fingerprint,
                    eligibility_cutoff_utc=cur.eligibility_cutoff_utc,
                    eligible_document_revision_ids=cur.eligible_document_revision_ids,
                    eligible_chunk_ids=cur.eligible_chunk_ids,
                    verified_at=None,
                    verified_chunk_count=None,
                    verified_chunk_ids_sha256=None,
                    verification_receipt_bytes=None,
                    verification_receipt_sha256=None,
                    verification_evidence_sha256=None,
                    activated_at=None,
                    failed_at=self._now,
                    failure_code=S1FailureClassification.ATTEMPT_EXHAUSTED.value,
                    explicit_empty=cur.explicit_empty,
                )
                self._generations[(tenant_id, cur.corpus_generation_id)] = exhausted
                outcomes.append(
                    RecoveryOutcomeEntry(action="EXHAUSTED", generation=exhausted)
                )
        return tuple(outcomes)

    def fail_generation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        expected_claim_token: UUID,
        expected_state_revision: int,
        failure_code: S1FailureClassification,
    ) -> GenerationStateSnapshot:
        self._require_db_online(tenant_id, "FAIL")
        cur = self._generations.get((tenant_id, corpus_generation_id))
        if cur is None:
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                "GENERATION_NOT_FOUND",
                phase="FAIL",
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
            )
        if (
            not _mi1_strict_int(expected_state_revision)
            or cur.claim_token != expected_claim_token
            or cur.state_revision != expected_state_revision
            or cur.claim_expires_at is None
            or self._now >= cur.claim_expires_at
        ):
            raise _s1_reject(
                S1FailureClassification.CLAIM_LOST,
                "EXPIRED_OR_STALE_OWNER_CANNOT_FAIL",
                phase="FAIL",
                tenant_id=tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
            )
        if cur.state not in (
            CorpusGenerationState.STAGING,
            CorpusGenerationState.VERIFYING,
        ):
            raise _s1_reject(
                S1FailureClassification.CLAIM_LOST,
                "ONLY_STAGING_OR_VERIFYING_CAN_FAIL",
                phase="FAIL",
                tenant_id=tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
            )
        failed = GenerationStateSnapshot(
            tenant_id=cur.tenant_id,
            corpus_generation_id=cur.corpus_generation_id,
            ingestion_job_id=cur.ingestion_job_id,
            activation_epoch=cur.activation_epoch,
            attempt_count=cur.attempt_count,
            state=CorpusGenerationState.FAILED,
            state_revision=cur.state_revision + 1,
            claim_token=None,
            claimed_by=None,
            claimed_at=None,
            claim_expires_at=None,
            manifest_fingerprint=cur.manifest_fingerprint,
            knowledge_policy_fingerprint=cur.knowledge_policy_fingerprint,
            embedding_model_id=cur.embedding_model_id,
            embedding_revision=cur.embedding_revision,
            embedding_artifact_sha256=cur.embedding_artifact_sha256,
            embedding_dimension=cur.embedding_dimension,
            index_config_fingerprint=cur.index_config_fingerprint,
            eligibility_cutoff_utc=cur.eligibility_cutoff_utc,
            eligible_document_revision_ids=cur.eligible_document_revision_ids,
            eligible_chunk_ids=cur.eligible_chunk_ids,
            verified_at=None,
            verified_chunk_count=None,
            verified_chunk_ids_sha256=None,
            verification_receipt_bytes=None,
            verification_receipt_sha256=None,
            verification_evidence_sha256=None,
            activated_at=None,
            failed_at=self._now,
            failure_code=failure_code.value,
            explicit_empty=cur.explicit_empty,
        )
        self._generations[(tenant_id, corpus_generation_id)] = failed
        return failed

    def retire_generation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        expected_state_revision: int,
    ) -> GenerationStateSnapshot:
        self._require_db_online(tenant_id, "RETIRE")
        cur = self._generations.get((tenant_id, corpus_generation_id))
        if cur is None:
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                "GENERATION_NOT_FOUND",
                phase="RETIRE",
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
            )
        if not _mi1_strict_int(expected_state_revision) or (
            cur.state_revision != expected_state_revision
        ):
            raise _s1_reject(
                S1FailureClassification.CLAIM_LOST,
                "RETIRE_STATE_REVISION_CAS_MISMATCH",
                phase="RETIRE",
                tenant_id=tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
            )
        if cur.state not in (
            CorpusGenerationState.ACTIVE,
            CorpusGenerationState.SUPERSEDED,
        ):
            raise _s1_reject(
                S1FailureClassification.CLAIM_LOST,
                "ONLY_ACTIVE_OR_SUPERSEDED_CAN_RETIRE",
                phase="RETIRE",
                tenant_id=tenant_id,
                ingestion_job_id=cur.ingestion_job_id,
                corpus_generation_id=corpus_generation_id,
            )
        retired = GenerationStateSnapshot(
            tenant_id=cur.tenant_id,
            corpus_generation_id=cur.corpus_generation_id,
            ingestion_job_id=cur.ingestion_job_id,
            activation_epoch=cur.activation_epoch,
            attempt_count=cur.attempt_count,
            state=CorpusGenerationState.RETIRED,
            state_revision=cur.state_revision + 1,
            claim_token=None,
            claimed_by=None,
            claimed_at=None,
            claim_expires_at=None,
            manifest_fingerprint=cur.manifest_fingerprint,
            knowledge_policy_fingerprint=cur.knowledge_policy_fingerprint,
            embedding_model_id=cur.embedding_model_id,
            embedding_revision=cur.embedding_revision,
            embedding_artifact_sha256=cur.embedding_artifact_sha256,
            embedding_dimension=cur.embedding_dimension,
            index_config_fingerprint=cur.index_config_fingerprint,
            eligibility_cutoff_utc=cur.eligibility_cutoff_utc,
            eligible_document_revision_ids=cur.eligible_document_revision_ids,
            eligible_chunk_ids=cur.eligible_chunk_ids,
            verified_at=cur.verified_at,
            verified_chunk_count=cur.verified_chunk_count,
            verified_chunk_ids_sha256=cur.verified_chunk_ids_sha256,
            verification_receipt_bytes=cur.verification_receipt_bytes,
            verification_receipt_sha256=cur.verification_receipt_sha256,
            verification_evidence_sha256=cur.verification_evidence_sha256,
            activated_at=cur.activated_at,
            failed_at=None,
            failure_code=None,
            explicit_empty=cur.explicit_empty,
        )
        self._generations[(tenant_id, corpus_generation_id)] = retired
        return retired

    def soft_delete_source(self, *, tenant_id: UUID, source_id: UUID) -> bool:
        """One-way idempotent tombstone immediately revoking eligibility."""
        self._require_db_online(tenant_id, "SOFT_DELETE")
        already = (tenant_id, source_id) in self._deleted_sources
        self._deleted_sources.add((tenant_id, source_id))
        for key, meta in list(self._sources_by_rev.items()):
            if (
                meta.tenant_id == tenant_id
                and meta.source_id == source_id
                and not meta.is_deleted
            ):
                self._sources_by_rev[key] = SourceLifecycleMetadata(
                    tenant_id=meta.tenant_id,
                    source_id=meta.source_id,
                    document_revision_id=meta.document_revision_id,
                    source_type=meta.source_type,
                    is_deleted=True,
                    reviewed_at_utc=meta.reviewed_at_utc,
                    available_at_utc=meta.available_at_utc,
                    valid_from_utc=meta.valid_from_utc,
                    valid_until_utc=meta.valid_until_utc,
                    canonical_content_sha256=meta.canonical_content_sha256,
                )
        return not already

    def reauthorize_active_citation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        chunk_id: UUID,
        as_of_utc: datetime | None = None,
    ) -> bool:
        """Authoritative PostgreSQL citation recheck; soft deletion or freshness lapse revokes immediately."""
        self._require_db_online(tenant_id, "REAUTHORIZE_CITATION")
        active = self.get_active_generation(tenant_id=tenant_id)
        if active is None or active.corpus_generation_id != corpus_generation_id:
            raise _s1_reject(
                S1FailureClassification.STALE_GENERATION,
                "GENERATION_IS_NOT_CURRENT_ACTIVE",
                phase="REAUTHORIZE_CITATION",
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
            )
        if chunk_id not in active.eligible_chunk_ids:
            raise _s1_reject(
                S1FailureClassification.SOURCE_REVOKED,
                "CHUNK_NOT_IN_ACTIVE_GENERATION",
                phase="REAUTHORIZE_CITATION",
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
            )
        rev_id = self._chunk_to_rev.get((tenant_id, chunk_id))
        if rev_id is None:
            raise _s1_reject(
                S1FailureClassification.SOURCE_REVOKED,
                "CHUNK_REVISION_UNREGISTERED",
                phase="REAUTHORIZE_CITATION",
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
            )
        check_now = (
            self._now
            if as_of_utc is None
            else _mi1_require_utc_dt(as_of_utc, "INVALID_AS_OF")
        )
        self.check_generation_sources_fresh_and_active(
            tenant_id=tenant_id,
            document_revision_ids=(rev_id,),
            as_of_utc=check_now,
            require_buffer_seconds=0,
        )
        return True

    def get_active_generation(
        self, *, tenant_id: UUID
    ) -> GenerationStateSnapshot | None:
        self._require_db_online(tenant_id, "GET_ACTIVE")
        for (tid, _gid), g in self._generations.items():
            if tid == tenant_id and g.state == CorpusGenerationState.ACTIVE:
                return g
        return None

    def get_generation(
        self, *, tenant_id: UUID, corpus_generation_id: UUID
    ) -> GenerationStateSnapshot | None:
        self._require_db_online(tenant_id, "GET_GENERATION")
        return self._generations.get((tenant_id, corpus_generation_id))

    def get_generation_by_job(
        self, *, tenant_id: UUID, ingestion_job_id: UUID
    ) -> GenerationStateSnapshot | None:
        self._require_db_online(tenant_id, "GET_BY_JOB")
        gid = self._job_to_gen.get((tenant_id, ingestion_job_id))
        if gid is None:
            return None
        return self._generations.get((tenant_id, gid))


@dataclass(frozen=True, slots=True)
class PromotionExecutionOutcome:
    """Result of executing or resuming an immutable ingestion job through S1."""

    disposition: Literal[
        "ACTIVATED",
        "REPLAYED_COMMITTED_ACTIVE",
        "REPLAYED_HISTORICAL_TERMINAL",
        "REPLAYED_TERMINAL_FAILED",
        "OBSERVED_LIVE_FOREIGN_OWNER",
    ]
    generation: GenerationStateSnapshot
    superseded_generation_id: UUID | None
    verification_result: MilvusStagingVerificationResult | None


class TrustedLifecycleCoordinator:
    """D65-08 coordinator binding short PG transactions, trusted MI1 receipt issuance, crash recovery & reauth."""

    def __init__(
        self,
        *,
        binding: MilvusDeploymentBinding,
        persistence: LifecyclePersistencePort,
        vector_store: MilvusVectorStorePort,
        ownership_ledger: AuthenticatedOwnershipLedger,
        diagnostic_journal: DurableDiagnosticJournal,
        policy: KnowledgePolicyConfig | None = None,
        clock_monotonic: Any = None,
    ) -> None:
        binding.validate()
        if ownership_ledger.binding != binding:
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "COORDINATOR_LEDGER_BINDING_MISMATCH",
            )
        self._policy = (
            default_knowledge_policy_config()
            if policy is None
            else validate_knowledge_policy_before_execution(policy)
        )
        self._kp_fp = compute_knowledge_policy_fingerprint(self._policy)
        self._idx_fp = compute_index_config_fingerprint(self._policy)
        self._binding = binding
        self._pg = persistence
        self._store = vector_store
        self._ledger = ownership_ledger
        self._journal = diagnostic_journal
        self._stager = IsolatedMilvusGenerationStager(
            binding=binding,
            store=vector_store,
            ledger=ownership_ledger,
            policy=self._policy,
            clock_monotonic=clock_monotonic,
        )
        self._resolver = ColdStartMilvusTargetResolver(
            binding=binding,
            store=vector_store,
            ledger=ownership_ledger,
            policy=self._policy,
        )

    def _classify_milvus_error(
        self, exc: MilvusStagingError
    ) -> S1FailureClassification:
        code = exc.record.rejection_code
        if code in (
            MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
            MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
            MilvusStagingRejectionCode.READBACK_BUDGET_EXCEEDED,
            MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID,
            MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
            MilvusStagingRejectionCode.EXPLICIT_EMPTY_VIOLATION,
        ):
            return S1FailureClassification.INDEX_PROOF_INVALID
        return S1FailureClassification.INDEX_WORK_FAILED

    def execute_or_resume_job(
        self,
        *,
        tenant_id: UUID,
        ingestion_job_id: UUID,
        claimed_by: str,
        eligibility_cutoff_utc: datetime,
        eligible_document_revision_ids: tuple[UUID, ...],
        eligible_chunk_ids: tuple[UUID, ...],
        staged_rows: Sequence[StagedVectorRowInput],
        embedding_artifact_sha256: str,
        explicit_empty: bool = False,
        empty_corpus_approved: bool = False,
        lease_seconds: int = S1_LEASE_SECONDS,
        expected_claim_token: UUID | None = None,
        crash_hook_phase: str | None = None,
    ) -> PromotionExecutionOutcome:
        """Execute or resume a tenant job through stage -> verify -> atomic PG activate."""
        manifest_fp = compute_corpus_manifest_fingerprint(
            tenant_id=tenant_id,
            eligible_document_revision_ids=eligible_document_revision_ids,
            eligible_chunk_ids=eligible_chunk_ids,
            embedding_model_id=PINNED_BGE_M3_MODEL_ID,
            embedding_artifact_sha256=embedding_artifact_sha256,
            index_config_fingerprint=self._idx_fp,
        )

        # Short TX 1: Stage or replay immutable job intent
        stage_disp, snap = self._pg.stage_generation(
            tenant_id=tenant_id,
            ingestion_job_id=ingestion_job_id,
            claimed_by=claimed_by,
            lease_seconds=lease_seconds,
            manifest_fingerprint=manifest_fp,
            knowledge_policy_fingerprint=self._kp_fp,
            embedding_model_id=PINNED_BGE_M3_MODEL_ID,
            embedding_revision=PINNED_BGE_M3_REVISION,
            embedding_artifact_sha256=embedding_artifact_sha256,
            embedding_dimension=PINNED_BGE_M3_DIMENSION,
            index_config_fingerprint=self._idx_fp,
            eligibility_cutoff_utc=eligibility_cutoff_utc,
            eligible_document_revision_ids=eligible_document_revision_ids,
            eligible_chunk_ids=eligible_chunk_ids,
            explicit_empty=explicit_empty,
        )
        self._journal.record_phase(
            tenant_id=tenant_id,
            ingestion_job_id=ingestion_job_id,
            phase="STAGED",
            corpus_generation_id=snap.corpus_generation_id,
            attempt_count=snap.attempt_count,
        )

        # Duplicate job replay / post-commit restart recognition (KB65-08-01 / KB65-08-08)
        if snap.state == CorpusGenerationState.ACTIVE:
            return PromotionExecutionOutcome(
                disposition="REPLAYED_COMMITTED_ACTIVE",
                generation=snap,
                superseded_generation_id=None,
                verification_result=None,
            )
        if snap.state in (
            CorpusGenerationState.SUPERSEDED,
            CorpusGenerationState.RETIRED,
        ):
            return PromotionExecutionOutcome(
                disposition="REPLAYED_HISTORICAL_TERMINAL",
                generation=snap,
                superseded_generation_id=None,
                verification_result=None,
            )
        if snap.state == CorpusGenerationState.FAILED:
            return PromotionExecutionOutcome(
                disposition="REPLAYED_TERMINAL_FAILED",
                generation=snap,
                superseded_generation_id=None,
                verification_result=None,
            )

        # Live STAGING/VERIFYING replay requires explicit matching claim_token;
        # a caller without a matching token may only observe a live owner (never hijack it),
        # and an expired lease requires bounded recovery reclaim before continuing.
        if stage_disp == "REPLAYED":
            if expected_claim_token is None or snap.claim_token != expected_claim_token:
                if (
                    snap.claim_expires_at is not None
                    and self._pg.db_now() < snap.claim_expires_at
                ):
                    return PromotionExecutionOutcome(
                        disposition="OBSERVED_LIVE_FOREIGN_OWNER",
                        generation=snap,
                        superseded_generation_id=None,
                        verification_result=None,
                    )
                raise _s1_reject(
                    S1FailureClassification.CLAIM_LOST,
                    "EXPIRED_LEASE_REQUIRES_RECOVERY_RECLAIM",
                    phase="STAGE",
                    tenant_id=tenant_id,
                    ingestion_job_id=ingestion_job_id,
                    corpus_generation_id=snap.corpus_generation_id,
                    attempt_count=snap.attempt_count,
                )

        assert snap.claim_token is not None
        assert snap.claimed_at is not None
        assert snap.claim_expires_at is not None
        active_claim = snap.claim_token

        # External Milvus staging + 2x Strong readback + seal OUTSIDE any DB transaction
        ver_res: MilvusStagingVerificationResult | None = None
        if snap.state == CorpusGenerationState.STAGING or snap.verified_at is None:
            try:
                db_now = self._pg.db_now()
                ver_res = self._stager.stage_and_verify_generation(
                    tenant_id=tenant_id,
                    corpus_generation_id=snap.corpus_generation_id,
                    activation_epoch=snap.activation_epoch,
                    attempt_count=snap.attempt_count,
                    claim_token=active_claim,
                    manifest_fingerprint=snap.manifest_fingerprint,
                    embedding_artifact_sha256=snap.embedding_artifact_sha256,
                    eligible_chunk_ids=snap.eligible_chunk_ids,
                    staged_rows=staged_rows,
                    claimed_at=snap.claimed_at,
                    claim_expires_at=snap.claim_expires_at,
                    verified_at=db_now,
                    db_now=db_now,
                    explicit_empty=explicit_empty,
                    empty_corpus_approved=empty_corpus_approved,
                )
            except MilvusStagingError as exc:
                cls = self._classify_milvus_error(exc)
                diag = LifecycleDiagnosticRecord(
                    classification=cls,
                    detail_code=exc.record.detail_code,
                    phase="MILVUS_STAGE_AND_VERIFY",
                    tenant_digest=_s1_tenant_digest(tenant_id),
                    ingestion_job_id=str(ingestion_job_id),
                    corpus_generation_id=str(snap.corpus_generation_id),
                    attempt_count=snap.attempt_count,
                    locator=exc.record.locator,
                )
                self._journal.record_primary_failure(
                    tenant_id=tenant_id,
                    ingestion_job_id=ingestion_job_id,
                    record=diag,
                )
                raise LifecycleCoordinatorError(diag) from exc

            self._journal.record_phase(
                tenant_id=tenant_id,
                ingestion_job_id=ingestion_job_id,
                phase="MILVUS_SEALED",
                corpus_generation_id=snap.corpus_generation_id,
                attempt_count=snap.attempt_count,
            )
            if crash_hook_phase == "BEFORE_PG_PROOF":
                raise RuntimeError("SIMULATED_CRASH_BEFORE_PG_PROOF")

            # Short TX 2: Record native verification proof in PostgreSQL under CAS
            snap = self._pg.record_verification_proof(
                tenant_id=tenant_id,
                corpus_generation_id=snap.corpus_generation_id,
                expected_claim_token=active_claim,
                expected_state_revision=snap.state_revision,
                receipt_bytes=ver_res.receipt_bytes,
                receipt_sha256=ver_res.receipt_sha256,
                verified_at=ver_res.verified_at,
                verified_chunk_count=ver_res.verified_chunk_count,
                verified_chunk_ids_sha256=ver_res.verified_chunk_ids_sha256,
                verification_evidence_sha256=ver_res.verification_evidence_sha256,
            )
            self._journal.record_phase(
                tenant_id=tenant_id,
                ingestion_job_id=ingestion_job_id,
                phase="PROOF_RECORDED",
                corpus_generation_id=snap.corpus_generation_id,
                attempt_count=snap.attempt_count,
            )
            if crash_hook_phase == "AFTER_PG_PROOF_BEFORE_ACTIVATE":
                raise RuntimeError("SIMULATED_CRASH_AFTER_PG_PROOF")

        # Short TX 3: Pre-activation seal/target integrity + freshness/revocation barrier + atomic PG activation
        pre_act_loc: str | None = None
        pre_act_sid: str | None = None
        try:
            if not snap.explicit_empty:
                # Re-verify authenticated seal & physical collection integrity BEFORE PG commit!
                try:
                    self._ledger.verify_integrity()
                    target = MilvusGenerationTargetTuple(
                        deployment_id=self._binding.deployment_id,
                        cluster_id=self._binding.cluster_id,
                        tenant_id=snap.tenant_id,
                        corpus_generation_id=snap.corpus_generation_id,
                        activation_epoch=snap.activation_epoch,
                        attempt_count=snap.attempt_count,
                    )
                    pre_act_loc = derive_milvus_target_locator(target)
                    owner_sha = compute_milvus_owner_sha256(
                        target=target,
                        run_id=self._binding.run_id,
                        manifest_fingerprint=snap.manifest_fingerprint,
                        embedding_artifact_sha256=snap.embedding_artifact_sha256,
                        index_config_fingerprint=snap.index_config_fingerprint,
                    )
                    seal = self._ledger.find_sealed_record(
                        locator=pre_act_loc, owner_sha256=owner_sha
                    )
                    pre_act_sid = seal["server_collection_id"]
                    if (
                        seal.get("verification_evidence_sha256")
                        != snap.verification_evidence_sha256
                        or seal.get("receipt_sha256")
                        != snap.verification_receipt_sha256
                    ):
                        raise _s1_reject(
                            S1FailureClassification.INDEX_PROOF_INVALID,
                            "PRE_ACTIVATE_SEAL_DIGEST_MISMATCH",
                            phase="PRE_ACTIVATE_SEAL_CHECK",
                            tenant_id=tenant_id,
                            ingestion_job_id=ingestion_job_id,
                            corpus_generation_id=snap.corpus_generation_id,
                            attempt_count=snap.attempt_count,
                            locator=pre_act_loc,
                        )
                    if not self._store.has_collection(pre_act_loc):
                        raise _s1_reject(
                            S1FailureClassification.INDEX_PROOF_INVALID,
                            "PRE_ACTIVATE_PHYSICAL_COLLECTION_MISSING",
                            phase="PRE_ACTIVATE_SEAL_CHECK",
                            tenant_id=tenant_id,
                            ingestion_job_id=ingestion_job_id,
                            corpus_generation_id=snap.corpus_generation_id,
                            attempt_count=snap.attempt_count,
                            locator=pre_act_loc,
                        )
                    desc = self._store.describe_collection(pre_act_loc)
                    if (
                        desc.server_collection_id != pre_act_sid
                        or desc.owner_sha256 != owner_sha
                        or not desc.writes_stopped
                        or desc.quarantined
                        or not desc.loaded
                    ):
                        raise _s1_reject(
                            S1FailureClassification.INDEX_PROOF_INVALID,
                            "PRE_ACTIVATE_PHYSICAL_TARGET_NOT_SEALED",
                            phase="PRE_ACTIVATE_SEAL_CHECK",
                            tenant_id=tenant_id,
                            ingestion_job_id=ingestion_job_id,
                            corpus_generation_id=snap.corpus_generation_id,
                            attempt_count=snap.attempt_count,
                            locator=pre_act_loc,
                        )
                except MilvusStagingError as exc:
                    raise _s1_reject(
                        S1FailureClassification.INDEX_PROOF_INVALID,
                        exc.record.detail_code,
                        phase="PRE_ACTIVATE_SEAL_CHECK",
                        tenant_id=tenant_id,
                        ingestion_job_id=ingestion_job_id,
                        corpus_generation_id=snap.corpus_generation_id,
                        attempt_count=snap.attempt_count,
                        locator=pre_act_loc,
                    ) from exc

                self._pg.check_generation_sources_fresh_and_active(
                    tenant_id=tenant_id,
                    document_revision_ids=snap.eligible_document_revision_ids,
                    as_of_utc=self._pg.db_now(),
                    require_buffer_seconds=S1_PUBLICATION_FRESHNESS_BUFFER_SECONDS,
                )
            activated, superseded_id = self._pg.activate_generation(
                tenant_id=tenant_id,
                corpus_generation_id=snap.corpus_generation_id,
                expected_claim_token=active_claim,
                expected_state_revision=snap.state_revision,
            )
        except LifecycleCoordinatorError as exc:
            self._journal.record_primary_failure(
                tenant_id=tenant_id,
                ingestion_job_id=ingestion_job_id,
                record=exc.record,
            )
            raise

        # Expose sealed physical target to readers ONLY AFTER PostgreSQL commit
        if not activated.explicit_empty:
            assert pre_act_loc is not None and pre_act_sid is not None
            self._store.mark_reader_visible_after_active_seal(
                locator=pre_act_loc, server_collection_id=pre_act_sid
            )

        self._journal.record_phase(
            tenant_id=tenant_id,
            ingestion_job_id=ingestion_job_id,
            phase="ACTIVATED",
            corpus_generation_id=activated.corpus_generation_id,
            attempt_count=activated.attempt_count,
        )
        if crash_hook_phase == "AFTER_PG_ACTIVATE_LOST_ACK":
            raise RuntimeError("SIMULATED_LOST_ACK_AFTER_COMMIT")

        return PromotionExecutionOutcome(
            disposition="ACTIVATED",
            generation=activated,
            superseded_generation_id=superseded_id,
            verification_result=ver_res,
        )

    def authorize_and_resolve_active_read(
        self,
        *,
        tenant_id: UUID,
        chunk_id: UUID,
        as_of_utc: datetime | None = None,
    ) -> ReaderCapabilityToken:
        """Reauthorize chunk eligibility in PostgreSQL + resolve sealed physical ACTIVE target (no fallback)."""
        active = self._pg.get_active_generation(tenant_id=tenant_id)
        if active is None:
            raise _s1_reject(
                S1FailureClassification.STALE_GENERATION,
                "NO_ACTIVE_GENERATION_FOR_TENANT",
                phase="READ_AUTHORIZATION",
                tenant_id=tenant_id,
            )
        self._pg.reauthorize_active_citation(
            tenant_id=tenant_id,
            corpus_generation_id=active.corpus_generation_id,
            chunk_id=chunk_id,
            as_of_utc=as_of_utc,
        )
        assert active.verified_chunk_ids_sha256 is not None
        assert active.verification_receipt_sha256 is not None
        assert active.verification_evidence_sha256 is not None
        proj = ActiveGenerationProjection(
            tenant_id=active.tenant_id,
            corpus_generation_id=active.corpus_generation_id,
            activation_epoch=active.activation_epoch,
            attempt_count=active.attempt_count,
            state=active.state,
            manifest_fingerprint=active.manifest_fingerprint,
            knowledge_policy_fingerprint=active.knowledge_policy_fingerprint,
            embedding_artifact_sha256=active.embedding_artifact_sha256,
            index_config_fingerprint=active.index_config_fingerprint,
            eligible_chunk_count=len(active.eligible_chunk_ids),
            verified_chunk_ids_sha256=active.verified_chunk_ids_sha256,
            verification_receipt_sha256=active.verification_receipt_sha256,
            verification_evidence_sha256=active.verification_evidence_sha256,
        )
        cap = self._resolver.resolve_active_target(proj)
        if cap is None:
            raise _s1_reject(
                S1FailureClassification.SOURCE_REVOKED,
                "ACTIVE_GENERATION_IS_EMPTY",
                phase="READ_AUTHORIZATION",
                tenant_id=tenant_id,
                corpus_generation_id=active.corpus_generation_id,
            )
        return cap


# ============================================================================
# BOUNDED SAFE ORPHAN RECONCILIATION & CLEANUP (D65-09 / KB65-09-01..07)
# ============================================================================


@dataclass(frozen=True, slots=True)
class OrphanCleanupCandidate:
    """Explicit bounded candidate for safe owned-target physical drop."""

    tenant_id: UUID
    corpus_generation_id: UUID
    activation_epoch: int
    attempt_count: int
    locator: str
    expected_server_collection_id: str
    expected_owner_sha256: str
    ingestion_job_id: UUID | None = None


class OrphanCleanupDisposition(StrEnum):
    DROPPED_AND_TOMBSTONED = "DROPPED_AND_TOMBSTONED"
    NOOP_ALREADY_ABSENT = "NOOP_ALREADY_ABSENT"
    SKIPPED_UNOWNED_OR_FOREIGN = "SKIPPED_UNOWNED_OR_FOREIGN"
    BLOCKED_ACTIVE_TARGET = "BLOCKED_ACTIVE_TARGET"
    BLOCKED_CURRENT_IN_FLIGHT_ATTEMPT = "BLOCKED_CURRENT_IN_FLIGHT_ATTEMPT"
    BLOCKED_UNQUIESCED_TARGET = "BLOCKED_UNQUIESCED_TARGET"
    DEFERRED_READER_PIN_ACTIVE = "DEFERRED_READER_PIN_ACTIVE"
    ABORTED_SERVER_ID_MISMATCH = "ABORTED_SERVER_ID_MISMATCH"
    ABORTED_AMBIGUOUS_DB_STATE = "ABORTED_AMBIGUOUS_DB_STATE"
    ABORTED_CLEANUP_BUDGET_EXCEEDED = "ABORTED_CLEANUP_BUDGET_EXCEEDED"
    FAILED_DROP_RECORDED_SEPARATELY = "FAILED_DROP_RECORDED_SEPARATELY"


@dataclass(frozen=True, slots=True)
class OrphanCleanupEntryResult:
    locator: str
    disposition: OrphanCleanupDisposition
    detail_code: str


@dataclass(frozen=True, slots=True)
class OrphanReconciliationReport:
    candidates_evaluated: int
    lookups_performed: int
    dropped_count: int
    results: tuple[OrphanCleanupEntryResult, ...]


class BoundedOrphanReconciler:
    """D65-09 bounded, exact-ownership orphan cleanup denying unsafe, foreign, active, or pinned drops."""

    def __init__(
        self,
        *,
        binding: MilvusDeploymentBinding,
        persistence: LifecyclePersistencePort,
        vector_store: MilvusVectorStorePort,
        ownership_ledger: AuthenticatedOwnershipLedger,
        diagnostic_journal: DurableDiagnosticJournal,
        clock_monotonic: Any = None,
    ) -> None:
        binding.validate()
        if ownership_ledger.binding != binding:
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "RECONCILER_LEDGER_BINDING_MISMATCH",
            )
        self._binding = binding
        self._pg = persistence
        self._store = vector_store
        self._ledger = ownership_ledger
        self._journal = diagnostic_journal
        self._clock = time.monotonic if clock_monotonic is None else clock_monotonic

    def _has_authenticated_create_intent(
        self,
        *,
        locator: str,
        owner_sha256: str,
        server_collection_id: str,
    ) -> bool:
        has_intent = False
        has_created_sid = False
        for entry in self._ledger.entries:
            rec = entry.record
            if rec.get("locator") != locator or rec.get("owner_sha256") != owner_sha256:
                continue
            if entry.event_type == "CREATE_INTENT":
                has_intent = True
            elif (
                entry.event_type == "COLLECTION_CREATED"
                and rec.get("server_collection_id") == server_collection_id
            ):
                has_created_sid = True
        return has_intent and has_created_sid

    def _has_authenticated_quiescence_proof(
        self,
        *,
        locator: str,
        owner_sha256: str,
    ) -> bool:
        for entry in self._ledger.entries:
            rec = entry.record
            if rec.get("locator") != locator or rec.get("owner_sha256") != owner_sha256:
                continue
            if entry.event_type in (
                "STOP_WRITES",
                "SEALED_TARGET",
                "QUARANTINED_TARGET",
            ):
                return True
        return False

    def _check_pg_drop_eligibility(
        self,
        *,
        cand: OrphanCleanupCandidate,
        target: MilvusGenerationTargetTuple,
    ) -> OrphanCleanupEntryResult | None:
        try:
            gen = self._pg.get_generation(
                tenant_id=cand.tenant_id,
                corpus_generation_id=cand.corpus_generation_id,
            )
            active_gen = self._pg.get_active_generation(tenant_id=cand.tenant_id)
        except LifecycleCoordinatorError:
            return OrphanCleanupEntryResult(
                locator=cand.locator,
                disposition=OrphanCleanupDisposition.ABORTED_AMBIGUOUS_DB_STATE,
                detail_code="POSTGRESQL_UNAVAILABLE_FOR_CLEANUP",
            )
        if gen is None:
            return OrphanCleanupEntryResult(
                locator=cand.locator,
                disposition=OrphanCleanupDisposition.ABORTED_AMBIGUOUS_DB_STATE,
                detail_code="GENERATION_ROW_MISSING_IN_PG",
            )
        # Verify PG authoritative epoch & owner digest match candidate!
        if gen.activation_epoch != cand.activation_epoch:
            return OrphanCleanupEntryResult(
                locator=cand.locator,
                disposition=OrphanCleanupDisposition.SKIPPED_UNOWNED_OR_FOREIGN,
                detail_code="PG_ACTIVATION_EPOCH_MISMATCH",
            )
        pg_owner = compute_milvus_owner_sha256(
            target=target,
            run_id=self._binding.run_id,
            manifest_fingerprint=gen.manifest_fingerprint,
            embedding_artifact_sha256=gen.embedding_artifact_sha256,
            index_config_fingerprint=gen.index_config_fingerprint,
        )
        if pg_owner != cand.expected_owner_sha256:
            return OrphanCleanupEntryResult(
                locator=cand.locator,
                disposition=OrphanCleanupDisposition.SKIPPED_UNOWNED_OR_FOREIGN,
                detail_code="PG_OWNER_DIGEST_MISMATCH",
            )
        # NEVER drop ACTIVE target (allow strictly older failed attempt_count < gen.attempt_count)
        if (
            gen.state == CorpusGenerationState.ACTIVE
            and cand.attempt_count >= gen.attempt_count
        ) or (
            active_gen is not None
            and active_gen.corpus_generation_id == cand.corpus_generation_id
            and cand.attempt_count >= active_gen.attempt_count
        ):
            return OrphanCleanupEntryResult(
                locator=cand.locator,
                disposition=OrphanCleanupDisposition.BLOCKED_ACTIVE_TARGET,
                detail_code="CANNOT_DROP_ACTIVE_GENERATION",
            )
        # NEVER drop current attempt of STAGING or VERIFYING even if lease expired! (KB65-09-03)
        if (
            gen.state
            in (CorpusGenerationState.STAGING, CorpusGenerationState.VERIFYING)
            and cand.attempt_count >= gen.attempt_count
        ):
            return OrphanCleanupEntryResult(
                locator=cand.locator,
                disposition=OrphanCleanupDisposition.BLOCKED_CURRENT_IN_FLIGHT_ATTEMPT,
                detail_code="EXPIRED_LEASE_ALONE_DOES_NOT_AUTHORIZE_DROP",
            )
        return None

    def reconcile_orphans(
        self,
        candidates: Sequence[OrphanCleanupCandidate],
        *,
        hmac_key: bytes | None = None,
    ) -> OrphanReconciliationReport:
        """Safely drop ONLY verified own, terminal/superseded-attempt, unreferenced, unpinned targets."""
        if len(candidates) > S1_MAX_ORPHAN_MANIFESTS_PER_PASS:
            raise _s1_reject(
                S1FailureClassification.CLEANUP_BLOCKED_UNSAFE,
                "ORPHAN_PASS_EXCEEDS_16_CANDIDATES",
                phase="ORPHAN_RECONCILE",
                tenant_id=self._binding.deployment_id,
            )
        raw_start = self._clock()
        if not _mi1_finite_number(raw_start):
            raise _s1_reject(
                S1FailureClassification.CLEANUP_BLOCKED_UNSAFE,
                "NONFINITE_RECONCILER_CLOCK",
                phase="ORPHAN_RECONCILE",
                tenant_id=self._binding.deployment_id,
            )
        pass_start = float(raw_start)

        # Authenticate full ledger integrity before evaluating any cleanup target
        try:
            self._ledger.verify_integrity(hmac_key=hmac_key)
        except MilvusStagingError as exc:
            raise _s1_reject(
                S1FailureClassification.CLEANUP_BLOCKED_UNSAFE,
                "OWNERSHIP_LEDGER_INTEGRITY_FAILED",
                phase="ORPHAN_RECONCILE",
                tenant_id=self._binding.deployment_id,
            ) from exc

        results: list[OrphanCleanupEntryResult] = []
        lookups = 0
        dropped = 0

        for cand in candidates:
            raw_now = self._clock()
            if (
                not _mi1_finite_number(raw_now)
                or float(raw_now) < pass_start
                or (float(raw_now) - pass_start) > S1_MAX_ORPHAN_CLEANUP_SECONDS
            ):
                results.append(
                    OrphanCleanupEntryResult(
                        locator=cand.locator,
                        disposition=OrphanCleanupDisposition.ABORTED_CLEANUP_BUDGET_EXCEEDED,
                        detail_code="MAINTENANCE_60S_BUDGET_EXCEEDED",
                    )
                )
                break

            if lookups + 3 > S1_MAX_ORPHAN_LOCATOR_LOOKUPS_PER_PASS:
                results.append(
                    OrphanCleanupEntryResult(
                        locator=cand.locator,
                        disposition=OrphanCleanupDisposition.ABORTED_CLEANUP_BUDGET_EXCEEDED,
                        detail_code="MAINTENANCE_48_LOOKUP_CAP_EXCEEDED",
                    )
                )
                break

            # 1. Verify exact derived locator & authenticated pre-create ownership in THIS run ledger
            target = MilvusGenerationTargetTuple(
                deployment_id=self._binding.deployment_id,
                cluster_id=self._binding.cluster_id,
                tenant_id=cand.tenant_id,
                corpus_generation_id=cand.corpus_generation_id,
                activation_epoch=cand.activation_epoch,
                attempt_count=cand.attempt_count,
            )
            if derive_milvus_target_locator(
                target
            ) != cand.locator or not self._has_authenticated_create_intent(
                locator=cand.locator,
                owner_sha256=cand.expected_owner_sha256,
                server_collection_id=cand.expected_server_collection_id,
            ):
                results.append(
                    OrphanCleanupEntryResult(
                        locator=cand.locator,
                        disposition=OrphanCleanupDisposition.SKIPPED_UNOWNED_OR_FOREIGN,
                        detail_code="NO_AUTHENTICATED_OWN_CREATE_INTENT",
                    )
                )
                continue

            # 2. Check active reader pins BEFORE any drop (KB65-09-06)
            if self._store.active_reader_pins(cand.locator) > 0:
                results.append(
                    OrphanCleanupEntryResult(
                        locator=cand.locator,
                        disposition=OrphanCleanupDisposition.DEFERRED_READER_PIN_ACTIVE,
                        detail_code="ACTIVE_READER_PIN_HELD",
                    )
                )
                continue

            # 3. Pre-observation PG tenant rebind & epoch/owner/state eligibility check
            pre_block = self._check_pg_drop_eligibility(cand=cand, target=target)
            if pre_block is not None:
                results.append(pre_block)
                continue

            # 4. Require positive quiescence proof in authenticated ledger (STOP_WRITES / SEALED / QUARANTINED)
            if not self._has_authenticated_quiescence_proof(
                locator=cand.locator,
                owner_sha256=cand.expected_owner_sha256,
            ):
                results.append(
                    OrphanCleanupEntryResult(
                        locator=cand.locator,
                        disposition=OrphanCleanupDisposition.BLOCKED_UNQUIESCED_TARGET,
                        detail_code="NO_AUTHENTICATED_QUIESCENCE_PROOF",
                    )
                )
                continue

            # Eligible: terminal (FAILED/RETIRED/SUPERSEDED) OR strictly older attempt_count < gen.attempt_count
            lookups += 1
            if not self._store.has_collection(cand.locator):
                results.append(
                    OrphanCleanupEntryResult(
                        locator=cand.locator,
                        disposition=OrphanCleanupDisposition.NOOP_ALREADY_ABSENT,
                        detail_code="TARGET_ALREADY_ABSENT",
                    )
                )
                continue

            # 5. Verify live server_collection_id, owner_sha256 & writer quiescence match
            lookups += 1
            desc = self._store.describe_collection(cand.locator)
            if (
                desc.server_collection_id != cand.expected_server_collection_id
                or desc.owner_sha256 != cand.expected_owner_sha256
            ):
                results.append(
                    OrphanCleanupEntryResult(
                        locator=cand.locator,
                        disposition=OrphanCleanupDisposition.ABORTED_SERVER_ID_MISMATCH,
                        detail_code="LIVE_SERVER_ID_OR_OWNER_MISMATCH",
                    )
                )
                continue
            if not desc.writes_stopped:
                results.append(
                    OrphanCleanupEntryResult(
                        locator=cand.locator,
                        disposition=OrphanCleanupDisposition.BLOCKED_UNQUIESCED_TARGET,
                        detail_code="LIVE_WRITER_NOT_QUIESCED",
                    )
                )
                continue

            # 6. Post-observation fresh PG rebind & reader-pin recheck immediately before drop
            if self._store.active_reader_pins(cand.locator) > 0:
                results.append(
                    OrphanCleanupEntryResult(
                        locator=cand.locator,
                        disposition=OrphanCleanupDisposition.DEFERRED_READER_PIN_ACTIVE,
                        detail_code="ACTIVE_READER_PIN_HELD_BEFORE_DROP",
                    )
                )
                continue
            post_block = self._check_pg_drop_eligibility(cand=cand, target=target)
            if post_block is not None:
                results.append(post_block)
                continue

            # 7. Exact drop + separate absence confirmation + signed DESTROYED_TOMBSTONE
            try:
                self._store.drop_collection_exact(
                    locator=cand.locator,
                    server_collection_id=cand.expected_server_collection_id,
                )
                lookups += 1
                if self._store.has_collection(cand.locator):
                    raise _s1_reject(
                        S1FailureClassification.CLEANUP_BLOCKED_UNSAFE,
                        "DROP_ABSENCE_RECHECK_FAILED",
                        phase="ORPHAN_RECONCILE",
                        tenant_id=cand.tenant_id,
                        ingestion_job_id=cand.ingestion_job_id,
                        corpus_generation_id=cand.corpus_generation_id,
                        attempt_count=cand.attempt_count,
                        locator=cand.locator,
                    )
                self._ledger.append(
                    "DESTROYED_TOMBSTONE",
                    {
                        "locator": cand.locator,
                        "server_collection_id": cand.expected_server_collection_id,
                        "owner_sha256": cand.expected_owner_sha256,
                        "corpus_generation_id": str(cand.corpus_generation_id),
                        "attempt_count": cand.attempt_count,
                    },
                )
                dropped += 1
                results.append(
                    OrphanCleanupEntryResult(
                        locator=cand.locator,
                        disposition=OrphanCleanupDisposition.DROPPED_AND_TOMBSTONED,
                        detail_code="EXACT_DROP_AND_TOMBSTONE_CONFIRMED",
                    )
                )
            except Exception:
                # Preserve original primary failure cause; record secondary cleanup failure separately!
                if cand.ingestion_job_id is not None:
                    self._journal.record_secondary_cleanup_failure(
                        tenant_id=cand.tenant_id,
                        ingestion_job_id=cand.ingestion_job_id,
                        record=LifecycleDiagnosticRecord(
                            classification=S1FailureClassification.CLEANUP_BLOCKED_UNSAFE,
                            detail_code="SECONDARY_DROP_FAILURE",
                            phase="ORPHAN_RECONCILE",
                            tenant_digest=_s1_tenant_digest(cand.tenant_id),
                            ingestion_job_id=str(cand.ingestion_job_id),
                            corpus_generation_id=str(cand.corpus_generation_id),
                            attempt_count=cand.attempt_count,
                            locator=cand.locator,
                        ),
                    )
                results.append(
                    OrphanCleanupEntryResult(
                        locator=cand.locator,
                        disposition=OrphanCleanupDisposition.FAILED_DROP_RECORDED_SEPARATELY,
                        detail_code="DROP_RPC_FAILED_PRIMARY_CAUSE_PRESERVED",
                    )
                )

        return OrphanReconciliationReport(
            candidates_evaluated=len(results),
            lookups_performed=lookups,
            dropped_count=dropped,
            results=tuple(results),
        )


# ============================================================================
# TASK 6.4 SERVICE & GENERATION VERIFICATION PORT BRIDGE (BLK-6.5-S1-01)
# ============================================================================


@dataclass(frozen=True, slots=True)
class MilvusVerificationProofRecord:
    """Default GenerationVerificationProof-compatible return record (zero sqlalchemy import)."""

    receipt_bytes: bytes
    receipt_sha256: str
    verified_at: datetime
    verified_chunk_count: int


class MilvusGenerationVerificationIssuer:
    """Concrete trusted `GenerationVerificationPort` issuer binding Task 6.4 `service.py` to MI1.

    Satisfies `@runtime_checkable GenerationVerificationPort` (`async def verify_generation(request)`).
    Inject `proof_factory=GenerationVerificationProof` when wiring directly into
    `KnowledgeMetadataService`, preserving zero static `sqlalchemy` or `service.py` imports in
    `ingestion.py`.
    """

    def __init__(
        self,
        *,
        binding: MilvusDeploymentBinding,
        store: MilvusVectorStorePort,
        ledger: AuthenticatedOwnershipLedger,
        policy: KnowledgePolicyConfig | None = None,
        proof_factory: Callable[..., Any] | None = None,
        db_clock_fn: Callable[[], datetime] | None = None,
        clock_monotonic: Any = None,
    ) -> None:
        binding.validate()
        if ledger.binding != binding:
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "ISSUER_LEDGER_BINDING_MISMATCH",
            )
        self._binding = binding
        self._store = store
        self._ledger = ledger
        self._policy = (
            default_knowledge_policy_config()
            if policy is None
            else validate_knowledge_policy_before_execution(policy)
        )
        self._kp_fp = compute_knowledge_policy_fingerprint(self._policy)
        self._idx_fp = compute_index_config_fingerprint(self._policy)
        self._proof_factory: Callable[..., Any] = (
            MilvusVerificationProofRecord if proof_factory is None else proof_factory
        )
        self._db_clock_fn = db_clock_fn
        self._stager = IsolatedMilvusGenerationStager(
            binding=binding,
            store=store,
            ledger=ledger,
            policy=self._policy,
            clock_monotonic=clock_monotonic,
        )
        self._prepared_rows: dict[
            tuple[UUID, UUID, int], tuple[tuple[StagedVectorRowInput, ...], bool]
        ] = {}
        self._last_results: dict[
            tuple[UUID, UUID, int], MilvusStagingVerificationResult
        ] = {}

    def register_prepared_rows(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        attempt_count: int,
        staged_rows: Sequence[StagedVectorRowInput],
        empty_corpus_approved: bool = False,
    ) -> None:
        """Bind pre-computed canonical dense rows for one exact (tenant, generation, attempt)."""
        self._prepared_rows[(tenant_id, corpus_generation_id, attempt_count)] = (
            tuple(staged_rows),
            empty_corpus_approved,
        )

    def get_last_verification_result(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        attempt_count: int,
    ) -> MilvusStagingVerificationResult | None:
        return self._last_results.get((tenant_id, corpus_generation_id, attempt_count))

    async def verify_generation(self, request: Any) -> Any:
        """Execute isolated Milvus staging + 2x Strong readback + seal OUTSIDE any DB transaction."""
        tenant_id = _mi1_require_uuid(
            getattr(request, "tenant_id", None), "INVALID_REQUEST_TENANT_ID"
        )
        gid = _mi1_require_uuid(
            getattr(request, "corpus_generation_id", None),
            "INVALID_REQUEST_GENERATION_ID",
        )
        epoch = getattr(request, "activation_epoch", None)
        attempt = getattr(request, "attempt_count", None)
        claim_token = _mi1_require_uuid(
            getattr(request, "claim_token", None), "INVALID_REQUEST_CLAIM_TOKEN"
        )
        if not _mi1_strict_int(epoch) or not _mi1_strict_int(attempt):
            raise _mi1_reject(
                MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
                "INVALID_REQUEST_EPOCH_OR_ATTEMPT",
            )
        assert isinstance(epoch, int) and isinstance(attempt, int)
        if (
            getattr(request, "knowledge_policy_fingerprint", None) != self._kp_fp
            or getattr(request, "index_config_fingerprint", None) != self._idx_fp
            or getattr(request, "embedding_model_id", None) != PINNED_BGE_M3_MODEL_ID
            or getattr(request, "embedding_revision", None) != PINNED_BGE_M3_REVISION
            or getattr(request, "embedding_dimension", None) != PINNED_BGE_M3_DIMENSION
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
                "REQUEST_POLICY_OR_MODEL_PIN_MISMATCH",
            )
        eligible_chunk_ids = getattr(request, "eligible_chunk_ids", None)
        eligible_count = getattr(request, "eligible_chunk_count", None)
        if (
            not isinstance(eligible_chunk_ids, tuple)
            or not _mi1_strict_int(eligible_count)
            or len(eligible_chunk_ids) != eligible_count
        ):
            raise _mi1_reject(
                MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED,
                "REQUEST_ELIGIBLE_CHUNK_COUNT_MISMATCH",
            )
        prepared = self._prepared_rows.get((tenant_id, gid, attempt))
        if prepared is None:
            raise _mi1_reject(
                MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
                "NO_PREPARED_VECTOR_BUNDLE_FOR_ATTEMPT",
            )
        staged_rows, empty_approved = prepared
        explicit_empty = eligible_count == 0
        claimed_at = _mi1_require_utc_dt(
            getattr(request, "claimed_at", None), "INVALID_REQUEST_CLAIMED_AT"
        )
        claim_expires_at = _mi1_require_utc_dt(
            getattr(request, "claim_expires_at", None),
            "INVALID_REQUEST_CLAIM_EXPIRES_AT",
        )
        db_now = (
            claimed_at
            if self._db_clock_fn is None
            else _mi1_require_utc_dt(self._db_clock_fn(), "INVALID_DB_CLOCK")
        )
        res = self._stager.stage_and_verify_generation(
            tenant_id=tenant_id,
            corpus_generation_id=gid,
            activation_epoch=epoch,
            attempt_count=attempt,
            claim_token=claim_token,
            manifest_fingerprint=getattr(request, "manifest_fingerprint"),
            embedding_artifact_sha256=getattr(request, "embedding_artifact_sha256"),
            eligible_chunk_ids=eligible_chunk_ids,
            staged_rows=staged_rows,
            claimed_at=claimed_at,
            claim_expires_at=claim_expires_at,
            verified_at=db_now,
            db_now=db_now,
            explicit_empty=explicit_empty,
            empty_corpus_approved=empty_approved,
        )
        self._last_results[(tenant_id, gid, attempt)] = res
        return self._proof_factory(
            receipt_bytes=res.receipt_bytes,
            receipt_sha256=res.receipt_sha256,
            verified_at=res.verified_at,
            verified_chunk_count=res.verified_chunk_count,
        )


class Task64MetadataServicePort(Protocol):
    """Typed structural protocol matching approved Task 6.4 `KnowledgeMetadataService` (09_service_bindings.json)."""

    def stage_generation(self, *, tenant_id: UUID, request: Any) -> Awaitable[Any]: ...

    def verify_and_record_generation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        expected_claim_token: UUID,
        expected_state_revision: int,
    ) -> Awaitable[Any]: ...

    def activate_generation(
        self, *, tenant_id: UUID, request: Any
    ) -> Awaitable[Any]: ...

    def recover_expired_generations(
        self, *, tenant_id: UUID, request: Any
    ) -> Awaitable[Any]: ...

    def fail_generation(self, *, tenant_id: UUID, request: Any) -> Awaitable[Any]: ...

    def retire_generation(self, *, tenant_id: UUID, request: Any) -> Awaitable[Any]: ...

    def soft_delete_source(
        self, *, tenant_id: UUID, source_id: UUID
    ) -> Awaitable[Any]: ...

    def get_active_generation(self, *, tenant_id: UUID) -> Awaitable[Any]: ...

    def get_generation(
        self, *, tenant_id: UUID, corpus_generation_id: UUID
    ) -> Awaitable[Any]: ...

    def reconstruct_active_citation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        chunk_id: UUID,
        excerpt: str,
        as_of: datetime | None = None,
    ) -> Awaitable[Any]: ...


class Task64ServiceLifecycleCoordinator:
    """Async S1 lifecycle coordinator wired directly to approved Task 6.4 `KnowledgeMetadataService`."""

    def __init__(
        self,
        *,
        binding: MilvusDeploymentBinding,
        service: Task64MetadataServicePort,
        issuer: MilvusGenerationVerificationIssuer,
        store: MilvusVectorStorePort,
        ledger: AuthenticatedOwnershipLedger,
        journal: DurableDiagnosticJournal,
        policy: KnowledgePolicyConfig | None = None,
    ) -> None:
        binding.validate()
        if ledger.binding != binding:
            raise _mi1_reject(
                MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID,
                "TASK64_COORDINATOR_LEDGER_BINDING_MISMATCH",
            )
        self._binding = binding
        self._service = service
        self._issuer = issuer
        self._store = store
        self._ledger = ledger
        self._journal = journal
        self._policy = (
            default_knowledge_policy_config()
            if policy is None
            else validate_knowledge_policy_before_execution(policy)
        )
        self._resolver = ColdStartMilvusTargetResolver(
            binding=binding,
            store=store,
            ledger=ledger,
            policy=self._policy,
        )

    async def stage_and_promote(
        self,
        *,
        tenant_id: UUID,
        stage_request: Any,
        activate_input_factory: Callable[..., Any],
        staged_rows: Sequence[StagedVectorRowInput],
        empty_corpus_approved: bool = False,
        expected_claim_token: UUID | None = None,
        freshness_recheck_fn: Callable[[Any], None] | None = None,
    ) -> tuple[str, Any]:
        """Coordinate Task 6.4 short-tx stage -> external MI1 verify -> pre-activate seal check -> atomic PG activate."""
        job_id = getattr(stage_request, "ingestion_job_id")
        stage_out = await self._service.stage_generation(
            tenant_id=tenant_id, request=stage_request
        )
        meta = stage_out.generation
        contract = meta.contract
        state = contract.state
        self._journal.record_phase(
            tenant_id=tenant_id,
            ingestion_job_id=job_id,
            phase="STAGED",
            corpus_generation_id=contract.corpus_generation_id,
            attempt_count=meta.attempt_count,
        )
        if state == CorpusGenerationState.ACTIVE:
            return "REPLAYED_COMMITTED_ACTIVE", meta
        if state in (
            CorpusGenerationState.SUPERSEDED,
            CorpusGenerationState.RETIRED,
        ):
            return "REPLAYED_HISTORICAL_TERMINAL", meta
        if state == CorpusGenerationState.FAILED:
            return "REPLAYED_TERMINAL_FAILED", meta

        disp_val = str(getattr(stage_out.disposition, "value", stage_out.disposition))
        if disp_val == "REPLAYED" and (
            expected_claim_token is None or meta.claim_token != expected_claim_token
        ):
            return "OBSERVED_LIVE_FOREIGN_OWNER", meta

        assert meta.claim_token is not None
        active_claim = meta.claim_token
        gid = contract.corpus_generation_id

        if state == CorpusGenerationState.STAGING or meta.verified_at is None:
            self._issuer.register_prepared_rows(
                tenant_id=tenant_id,
                corpus_generation_id=gid,
                attempt_count=meta.attempt_count,
                staged_rows=staged_rows,
                empty_corpus_approved=empty_corpus_approved,
            )
            ver_out = await self._service.verify_and_record_generation(
                tenant_id=tenant_id,
                corpus_generation_id=gid,
                expected_claim_token=active_claim,
                expected_state_revision=meta.state_revision,
            )
            meta = ver_out.generation
            contract = meta.contract
            self._journal.record_phase(
                tenant_id=tenant_id,
                ingestion_job_id=job_id,
                phase="PROOF_RECORDED",
                corpus_generation_id=gid,
                attempt_count=meta.attempt_count,
            )

        # Pre-activation seal + physical collection + freshness check BEFORE PG commit
        pre_loc: str | None = None
        pre_sid: str | None = None
        if contract.eligible_chunk_count > 0:
            self._ledger.verify_integrity()
            target = MilvusGenerationTargetTuple(
                deployment_id=self._binding.deployment_id,
                cluster_id=self._binding.cluster_id,
                tenant_id=tenant_id,
                corpus_generation_id=gid,
                activation_epoch=contract.activation_epoch,
                attempt_count=meta.attempt_count,
            )
            pre_loc = derive_milvus_target_locator(target)
            owner_sha = compute_milvus_owner_sha256(
                target=target,
                run_id=self._binding.run_id,
                manifest_fingerprint=contract.corpus_manifest_fingerprint,
                embedding_artifact_sha256=contract.embedding_artifact_sha256,
                index_config_fingerprint=contract.index_config_fingerprint,
            )
            seal = self._ledger.find_sealed_record(
                locator=pre_loc, owner_sha256=owner_sha
            )
            pre_sid = seal["server_collection_id"]
            if seal.get(
                "receipt_sha256"
            ) != meta.verification_receipt_sha256 or not self._store.has_collection(
                pre_loc
            ):
                raise _s1_reject(
                    S1FailureClassification.INDEX_PROOF_INVALID,
                    "TASK64_PRE_ACTIVATE_SEAL_OR_COLLECTION_INVALID",
                    phase="PRE_ACTIVATE_SEAL_CHECK",
                    tenant_id=tenant_id,
                    ingestion_job_id=job_id,
                    corpus_generation_id=gid,
                    attempt_count=meta.attempt_count,
                    locator=pre_loc,
                )
            desc = self._store.describe_collection(pre_loc)
            if (
                desc.server_collection_id != pre_sid
                or desc.owner_sha256 != owner_sha
                or not desc.writes_stopped
                or desc.quarantined
                or not desc.loaded
            ):
                raise _s1_reject(
                    S1FailureClassification.INDEX_PROOF_INVALID,
                    "TASK64_PRE_ACTIVATE_TARGET_NOT_SEALED",
                    phase="PRE_ACTIVATE_SEAL_CHECK",
                    tenant_id=tenant_id,
                    ingestion_job_id=job_id,
                    corpus_generation_id=gid,
                    attempt_count=meta.attempt_count,
                    locator=pre_loc,
                )
            if freshness_recheck_fn is not None:
                freshness_recheck_fn(meta)

        act_req = activate_input_factory(
            corpus_generation_id=gid,
            expected_claim_token=active_claim,
            expected_state_revision=meta.state_revision,
        )
        act_out = await self._service.activate_generation(
            tenant_id=tenant_id, request=act_req
        )
        if pre_loc is not None and pre_sid is not None:
            self._store.mark_reader_visible_after_active_seal(
                locator=pre_loc, server_collection_id=pre_sid
            )
        self._journal.record_phase(
            tenant_id=tenant_id,
            ingestion_job_id=job_id,
            phase="ACTIVATED",
            corpus_generation_id=gid,
            attempt_count=act_out.activated.attempt_count,
        )
        return "ACTIVATED", act_out

    async def recover_expired(self, *, tenant_id: UUID, request: Any) -> Any:
        max_batch = getattr(request, "max_batch", None)
        if not _mi1_strict_int(max_batch):
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                "TASK64_RECOVERY_BATCH_OUT_OF_BOUNDS",
                phase="RECOVER",
                tenant_id=tenant_id,
            )
        assert isinstance(max_batch, int)
        if not (1 <= max_batch <= S1_MAX_RECOVERY_BATCH):
            raise _s1_reject(
                S1FailureClassification.MANIFEST_INVALID,
                "TASK64_RECOVERY_BATCH_OUT_OF_BOUNDS",
                phase="RECOVER",
                tenant_id=tenant_id,
            )
        return await self._service.recover_expired_generations(
            tenant_id=tenant_id, request=request
        )

    async def fail_generation(self, *, tenant_id: UUID, request: Any) -> Any:
        return await self._service.fail_generation(tenant_id=tenant_id, request=request)

    async def retire_generation(self, *, tenant_id: UUID, request: Any) -> Any:
        return await self._service.retire_generation(
            tenant_id=tenant_id, request=request
        )

    async def soft_delete_source(self, *, tenant_id: UUID, source_id: UUID) -> Any:
        return await self._service.soft_delete_source(
            tenant_id=tenant_id, source_id=source_id
        )

    async def authorize_and_reconstruct_citation(
        self,
        *,
        tenant_id: UUID,
        chunk_id: UUID,
        excerpt: str,
        corpus_generation_id: UUID | None = None,
        as_of: datetime | None = None,
    ) -> tuple[Any, ReaderCapabilityToken]:
        """Reauthorize & reconstruct citation via Task 6.4 service + cold-resolve sealed Milvus target."""
        active = await self._service.get_active_generation(tenant_id=tenant_id)
        if active is None:
            raise _s1_reject(
                S1FailureClassification.STALE_GENERATION,
                "NO_ACTIVE_GENERATION_FOR_TENANT",
                phase="READ_AUTHORIZATION",
                tenant_id=tenant_id,
            )
        c = active.contract
        if (
            corpus_generation_id is not None
            and corpus_generation_id != c.corpus_generation_id
        ):
            raise _s1_reject(
                S1FailureClassification.STALE_GENERATION,
                "REQUESTED_GENERATION_NOT_ACTIVE",
                phase="READ_AUTHORIZATION",
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
            )
        citation = await self._service.reconstruct_active_citation(
            tenant_id=tenant_id,
            corpus_generation_id=c.corpus_generation_id,
            chunk_id=chunk_id,
            excerpt=excerpt,
            as_of=as_of,
        )
        target = MilvusGenerationTargetTuple(
            deployment_id=self._binding.deployment_id,
            cluster_id=self._binding.cluster_id,
            tenant_id=tenant_id,
            corpus_generation_id=c.corpus_generation_id,
            activation_epoch=c.activation_epoch,
            attempt_count=active.attempt_count,
        )
        loc = derive_milvus_target_locator(target)
        owner_sha = compute_milvus_owner_sha256(
            target=target,
            run_id=self._binding.run_id,
            manifest_fingerprint=c.corpus_manifest_fingerprint,
            embedding_artifact_sha256=c.embedding_artifact_sha256,
            index_config_fingerprint=c.index_config_fingerprint,
        )
        seal = self._ledger.find_sealed_record(locator=loc, owner_sha256=owner_sha)
        proj = ActiveGenerationProjection(
            tenant_id=tenant_id,
            corpus_generation_id=c.corpus_generation_id,
            activation_epoch=c.activation_epoch,
            attempt_count=active.attempt_count,
            state=c.state,
            manifest_fingerprint=c.corpus_manifest_fingerprint,
            knowledge_policy_fingerprint=active.knowledge_policy_fingerprint,
            embedding_artifact_sha256=c.embedding_artifact_sha256,
            index_config_fingerprint=c.index_config_fingerprint,
            eligible_chunk_count=c.eligible_chunk_count,
            verified_chunk_ids_sha256=compute_milvus_verified_chunk_ids_sha256(
                active.eligible_chunk_ids
            ),
            verification_receipt_sha256=active.verification_receipt_sha256,
            verification_evidence_sha256=seal["verification_evidence_sha256"],
        )
        cap = self._resolver.resolve_active_target(proj)
        if cap is None:
            raise _s1_reject(
                S1FailureClassification.SOURCE_REVOKED,
                "ACTIVE_GENERATION_IS_EMPTY",
                phase="READ_AUTHORIZATION",
                tenant_id=tenant_id,
                corpus_generation_id=c.corpus_generation_id,
            )
        return citation, cap
