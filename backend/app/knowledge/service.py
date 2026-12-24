"""Generation lifecycle, claim fencing, recovery, and atomic PostgreSQL activation service.

Implements Task 6.4-S1 against approved Task 6.4-D1-R1, M1, C1-R1, and P1-R1:
1. Owns short caller-bounded PostgreSQL READ COMMITTED transactions via an injected
   AsyncSession factory; never holds a DB transaction or advisory lock open across
   external verification I/O.
2. Enforces staged visibility (only ACTIVE generations are visible for retrieval),
   tenant-wide transaction advisory locking, strict claim-token & state_revision
   CAS fencing, bounded lease recovery (max 3 attempts, epoch ascending, batch <= 16),
   and monotonic high-water activation across ALL historically activated epochs
   (including SUPERSEDED and RETIRED).
3. Performs atomic PostgreSQL activation (conditional old ACTIVE -> SUPERSEDED plus
   target VERIFYING -> ACTIVE inside one locked transaction backed by the partial
   unique index and deferred supersession commit trigger).
4. Defines the injectable GenerationVerificationPort protocol with ZERO concrete
   live Milvus issuer, ZERO default-success verifier, ZERO provider SDK imports,
   and ZERO vector readiness claims (actual Milvus qualification belongs to Task 6.5).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from enum import StrEnum
import hashlib
import json
import re
from typing import Any, Protocol, runtime_checkable
from uuid import UUID, uuid4

from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.knowledge.config import (
    KnowledgePolicyConfig,
    compute_chunk_policy_fingerprint,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    compute_redaction_policy_fingerprint,
    default_knowledge_policy_config,
)
from app.knowledge.contracts import (
    CorpusGenerationState,
    KnowledgeCitationContract,
    KnowledgeSourceContract,
    KnowledgeSourceType,
)
from app.knowledge.identity import (
    MAX_UINT64,
    KnowledgeContractError,
    compute_chunk_text_sha256,
    compute_content_sha256,
    compute_corpus_manifest_fingerprint,
    derive_corpus_generation_id,
)
from app.knowledge.repository import (
    MAX_CHUNKS_PER_DOCUMENT,
    MAX_ELIGIBILITY_RECEIPT_BYTES,
    MAX_RUNBOOK_REVIEW_AGE_DAYS,
    ChunkPersistOutcome,
    DocumentRevisionPersistOutcome,
    KnowledgeClaimLostError,
    KnowledgeContractValidationError,
    KnowledgeFailureCode,
    KnowledgeLifecycleError,
    KnowledgeManifestConflictError,
    KnowledgeMetadataRepository,
    KnowledgePersistenceError,
    KnowledgeProvenanceError,
    KnowledgeSourceDeletedError,
    PersistChunkInput,
    PersistDisposition,
    PersistDocumentRevisionInput,
    PersistedCorpusGenerationMetadata,
    PersistSourceInput,
    SourcePersistOutcome,
    SourceSoftDeleteOutcome,
    StageGenerationChunkInput,
    acquire_tenant_xact_lock,
    bind_tenant_context,
    capture_db_clock,
    set_generation_fencing_context,
    translate_kb_db_error,
    validate_source_eligibility_receipt,
    verify_caller_transaction_and_runtime_role,
)
from app.models.knowledge import (
    KBChunkRecord,
    KBCorpusGenerationRecord,
    KBDocumentRevisionRecord,
    KBGenerationChunkRecord,
    KBSourceRecord,
    project_corpus_generation_record,
    project_document_revision_record,
)

__all__ = [
    "GENERATION_ELIGIBILITY_RECEIPT_SCHEMA",
    "GENERATION_ELIGIBILITY_RECEIPT_FIELDS",
    "VERIFICATION_RECEIPT_SCHEMA",
    "VERIFICATION_RECEIPT_FIELDS",
    "MAX_DOCUMENTS_PER_GENERATION",
    "MAX_CHUNKS_PER_GENERATION",
    "MAX_CORPUS_BYTES",
    "MIN_LEASE_SECONDS",
    "DEFAULT_LEASE_SECONDS",
    "MAX_LEASE_SECONDS",
    "MAX_GENERATION_ATTEMPTS",
    "MAX_RECOVERY_BATCH",
    "GenerationFailureReason",
    "GenerationTransitionOp",
    "GenerationTransitionRule",
    "GENERATION_TRANSITION_MATRIX",
    "GenerationVerificationRequest",
    "GenerationVerificationProof",
    "GenerationVerificationPort",
    "StageGenerationInput",
    "VerifyGenerationInput",
    "ActivateGenerationInput",
    "RecoverGenerationsInput",
    "FailGenerationInput",
    "RetireGenerationInput",
    "GenerationStageOutcome",
    "GenerationTransitionOutcome",
    "GenerationActivationOutcome",
    "RecoveredGenerationEntry",
    "GenerationRecoveryOutcome",
    "compute_verified_chunk_ids_sha256",
    "build_corpus_eligibility_receipt",
    "validate_corpus_eligibility_receipt",
    "validate_verification_receipt",
    "KnowledgeMetadataService",
]

GENERATION_ELIGIBILITY_RECEIPT_SCHEMA: str = "phase6-kb-corpus-eligibility/1.0"
GENERATION_ELIGIBILITY_RECEIPT_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "tenant_id",
        "ingestion_job_id",
        "eligible_document_revision_ids",
        "source_eligibility_receipt_sha256s",
        "manifest_fingerprint",
        "knowledge_policy_fingerprint",
        "eligibility_cutoff_utc",
        "eligibility_evidence_sha256",
    }
)

VERIFICATION_RECEIPT_SCHEMA: str = "phase6-kb-verification-receipt/1.0"
VERIFICATION_RECEIPT_FIELDS: frozenset[str] = frozenset(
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

MAX_DOCUMENTS_PER_GENERATION: int = 256
MAX_CHUNKS_PER_GENERATION: int = 4_096
MAX_CORPUS_BYTES: int = 16_777_216
MIN_LEASE_SECONDS: int = 1
DEFAULT_LEASE_SECONDS: int = 300
MAX_LEASE_SECONDS: int = 300
MAX_GENERATION_ATTEMPTS: int = 3
MAX_RECOVERY_BATCH: int = 16

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


# ============================================================================
# CLOSED FAILURE CODES & MACHINE-READABLE GENERATION TRANSITION MATRIX
# ============================================================================


class GenerationFailureReason(StrEnum):
    INDEX_WORK_FAILED = "INDEX_WORK_FAILED"
    INDEX_PROOF_INVALID = "INDEX_PROOF_INVALID"
    SOURCE_REVOKED = "SOURCE_REVOKED"
    MANIFEST_INVALID = "MANIFEST_INVALID"
    LEASE_EXPIRED = "LEASE_EXPIRED"
    ATTEMPT_EXHAUSTED = "ATTEMPT_EXHAUSTED"
    CANCELLED = "CANCELLED"


class GenerationTransitionOp(StrEnum):
    STAGE = "STAGE"
    RECLAIM_STAGING = "RECLAIM_STAGING"
    RECLAIM_VERIFYING = "RECLAIM_VERIFYING"
    VERIFY_INITIAL = "VERIFY_INITIAL"
    VERIFY_REFRESH = "VERIFY_REFRESH"
    ACTIVATE = "ACTIVATE"
    SUPERSEDE = "SUPERSEDE"
    RETIRE_ACTIVE = "RETIRE_ACTIVE"
    RETIRE_SUPERSEDED = "RETIRE_SUPERSEDED"
    FAIL_LIVE = "FAIL_LIVE"
    EXHAUST_EXPIRED = "EXHAUST_EXPIRED"


@dataclass(frozen=True, slots=True)
class GenerationTransitionRule:
    op: GenerationTransitionOp
    from_state: CorpusGenerationState | None
    to_state: CorpusGenerationState
    claim_mode: str
    clears_claim: bool
    clears_proof: bool
    increments_attempt: bool


GENERATION_TRANSITION_MATRIX: tuple[GenerationTransitionRule, ...] = (
    GenerationTransitionRule(
        op=GenerationTransitionOp.STAGE,
        from_state=None,
        to_state=CorpusGenerationState.STAGING,
        claim_mode="new",
        clears_claim=False,
        clears_proof=False,
        increments_attempt=False,
    ),
    GenerationTransitionRule(
        op=GenerationTransitionOp.RECLAIM_STAGING,
        from_state=CorpusGenerationState.STAGING,
        to_state=CorpusGenerationState.STAGING,
        claim_mode="expired_replace",
        clears_claim=False,
        clears_proof=True,
        increments_attempt=True,
    ),
    GenerationTransitionRule(
        op=GenerationTransitionOp.RECLAIM_VERIFYING,
        from_state=CorpusGenerationState.VERIFYING,
        to_state=CorpusGenerationState.VERIFYING,
        claim_mode="expired_replace",
        clears_claim=False,
        clears_proof=True,
        increments_attempt=True,
    ),
    GenerationTransitionRule(
        op=GenerationTransitionOp.VERIFY_INITIAL,
        from_state=CorpusGenerationState.STAGING,
        to_state=CorpusGenerationState.VERIFYING,
        claim_mode="live_same",
        clears_claim=False,
        clears_proof=False,
        increments_attempt=False,
    ),
    GenerationTransitionRule(
        op=GenerationTransitionOp.VERIFY_REFRESH,
        from_state=CorpusGenerationState.VERIFYING,
        to_state=CorpusGenerationState.VERIFYING,
        claim_mode="live_same",
        clears_claim=False,
        clears_proof=False,
        increments_attempt=False,
    ),
    GenerationTransitionRule(
        op=GenerationTransitionOp.ACTIVATE,
        from_state=CorpusGenerationState.VERIFYING,
        to_state=CorpusGenerationState.ACTIVE,
        claim_mode="live_same",
        clears_claim=True,
        clears_proof=False,
        increments_attempt=False,
    ),
    GenerationTransitionRule(
        op=GenerationTransitionOp.SUPERSEDE,
        from_state=CorpusGenerationState.ACTIVE,
        to_state=CorpusGenerationState.SUPERSEDED,
        claim_mode="none",
        clears_claim=False,
        clears_proof=False,
        increments_attempt=False,
    ),
    GenerationTransitionRule(
        op=GenerationTransitionOp.RETIRE_ACTIVE,
        from_state=CorpusGenerationState.ACTIVE,
        to_state=CorpusGenerationState.RETIRED,
        claim_mode="none",
        clears_claim=False,
        clears_proof=False,
        increments_attempt=False,
    ),
    GenerationTransitionRule(
        op=GenerationTransitionOp.RETIRE_SUPERSEDED,
        from_state=CorpusGenerationState.SUPERSEDED,
        to_state=CorpusGenerationState.RETIRED,
        claim_mode="none",
        clears_claim=False,
        clears_proof=False,
        increments_attempt=False,
    ),
    GenerationTransitionRule(
        op=GenerationTransitionOp.FAIL_LIVE,
        from_state=CorpusGenerationState.STAGING,
        to_state=CorpusGenerationState.FAILED,
        claim_mode="live_same",
        clears_claim=True,
        clears_proof=True,
        increments_attempt=False,
    ),
    GenerationTransitionRule(
        op=GenerationTransitionOp.EXHAUST_EXPIRED,
        from_state=CorpusGenerationState.STAGING,
        to_state=CorpusGenerationState.FAILED,
        claim_mode="expired_same",
        clears_claim=True,
        clears_proof=True,
        increments_attempt=False,
    ),
    GenerationTransitionRule(
        op=GenerationTransitionOp.FAIL_LIVE,
        from_state=CorpusGenerationState.VERIFYING,
        to_state=CorpusGenerationState.FAILED,
        claim_mode="live_same",
        clears_claim=True,
        clears_proof=True,
        increments_attempt=False,
    ),
    GenerationTransitionRule(
        op=GenerationTransitionOp.EXHAUST_EXPIRED,
        from_state=CorpusGenerationState.VERIFYING,
        to_state=CorpusGenerationState.FAILED,
        claim_mode="expired_same",
        clears_claim=True,
        clears_proof=True,
        increments_attempt=False,
    ),
)


# ============================================================================
# INJECTABLE VERIFICATION PORT & SERVICE COMMAND / OUTCOME TYPES
# ============================================================================


@dataclass(frozen=True, slots=True)
class GenerationVerificationRequest:
    tenant_id: UUID
    corpus_generation_id: UUID
    activation_epoch: int
    claim_token: UUID
    attempt_count: int
    manifest_fingerprint: str
    knowledge_policy_fingerprint: str
    embedding_model_id: str
    embedding_revision: str
    embedding_artifact_sha256: str
    embedding_dimension: int
    index_config_fingerprint: str
    eligible_chunk_ids: tuple[UUID, ...]
    eligible_chunk_count: int
    claimed_at: datetime
    claim_expires_at: datetime


@dataclass(frozen=True, slots=True)
class GenerationVerificationProof:
    receipt_bytes: bytes
    receipt_sha256: str
    verified_at: datetime
    verified_chunk_count: int


@runtime_checkable
class GenerationVerificationPort(Protocol):
    """Trusted internal verification issuer boundary (Task 6.5 supplies real Milvus adapter)."""

    async def verify_generation(
        self, request: GenerationVerificationRequest
    ) -> GenerationVerificationProof: ...


@dataclass(frozen=True, slots=True)
class StageGenerationInput:
    ingestion_job_id: UUID
    eligible_document_revision_ids: tuple[UUID, ...]
    eligible_chunk_ids: tuple[UUID, ...]
    embedding_artifact_sha256: str
    eligibility_cutoff: datetime
    eligibility_evidence_sha256: str
    claimed_by: str
    lease_seconds: int = DEFAULT_LEASE_SECONDS


@dataclass(frozen=True, slots=True)
class VerifyGenerationInput:
    corpus_generation_id: UUID
    expected_claim_token: UUID
    expected_state_revision: int
    proof: GenerationVerificationProof


@dataclass(frozen=True, slots=True)
class ActivateGenerationInput:
    corpus_generation_id: UUID
    expected_claim_token: UUID
    expected_state_revision: int


@dataclass(frozen=True, slots=True)
class RecoverGenerationsInput:
    claimed_by: str
    lease_seconds: int = DEFAULT_LEASE_SECONDS
    max_batch: int = MAX_RECOVERY_BATCH


@dataclass(frozen=True, slots=True)
class FailGenerationInput:
    corpus_generation_id: UUID
    expected_claim_token: UUID
    expected_state_revision: int
    failure_code: GenerationFailureReason


@dataclass(frozen=True, slots=True)
class RetireGenerationInput:
    corpus_generation_id: UUID
    expected_state_revision: int


@dataclass(frozen=True, slots=True)
class GenerationStageOutcome:
    disposition: PersistDisposition
    generation: PersistedCorpusGenerationMetadata


@dataclass(frozen=True, slots=True)
class GenerationTransitionOutcome:
    disposition: PersistDisposition
    op: GenerationTransitionOp
    generation: PersistedCorpusGenerationMetadata


@dataclass(frozen=True, slots=True)
class GenerationActivationOutcome:
    activated: PersistedCorpusGenerationMetadata
    superseded_generation_id: UUID | None


@dataclass(frozen=True, slots=True)
class RecoveredGenerationEntry:
    op: GenerationTransitionOp
    generation: PersistedCorpusGenerationMetadata


@dataclass(frozen=True, slots=True)
class GenerationRecoveryOutcome:
    entries: tuple[RecoveredGenerationEntry, ...]


# ============================================================================
# CANONICAL RECEIPT BUILDERS & VALIDATORS
# ============================================================================


def _require_strict_uuid(value: object, label: str) -> UUID:
    if type(value) is not UUID:  # noqa: E721
        raise KnowledgeContractValidationError(f"{label} must be an exact stdlib UUID")
    return value


def _to_stdlib_uuid(value: object, label: str) -> UUID:
    if type(value) is UUID:  # noqa: E721
        return value
    if (
        isinstance(value, UUID)
        and type(value).__module__ == "asyncpg.pgproto.pgproto"
        and type(value).__name__ == "UUID"
    ):
        return UUID(bytes=value.bytes)
    raise KnowledgePersistenceError(
        KnowledgeFailureCode.PERSISTENCE_FAILURE,
        f"Persisted {label} failed strict UUID validation",
    )


def _to_optional_stdlib_uuid(value: object, label: str) -> UUID | None:
    return None if value is None else _to_stdlib_uuid(value, label)


def _require_sha256_hex(value: object, label: str) -> str:
    if type(value) is not str or _SHA256_HEX_RE.fullmatch(value) is None:  # noqa: E721
        raise KnowledgeContractValidationError(
            f"{label} must be a 64-character lowercase hex SHA-256 digest"
        )
    return value


def _require_identifier(value: object, label: str) -> str:
    if type(value) is not str or _IDENTIFIER_RE.fullmatch(value) is None:  # noqa: E721
        raise KnowledgeContractValidationError(
            f"{label} must match closed identifier pattern"
        )
    return value


def _require_utc_datetime(value: object, label: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise KnowledgeProvenanceError(f"{label} must be a timezone-aware UTC datetime")
    return value.astimezone(timezone.utc)


def _require_optional_utc_datetime(value: object, label: str) -> datetime | None:
    return None if value is None else _require_utc_datetime(value, label)


def _require_lease_seconds(value: object) -> int:
    if type(value) is not int or isinstance(value, bool):  # noqa: E721
        raise KnowledgeContractValidationError("lease_seconds must be an integer")
    if not (MIN_LEASE_SECONDS <= value <= MAX_LEASE_SECONDS):
        raise KnowledgeContractValidationError(
            f"lease_seconds must be in [{MIN_LEASE_SECONDS}, {MAX_LEASE_SECONDS}]"
        )
    return value


def _require_uint64_int(value: object, label: str, *, minimum: int) -> int:
    if type(value) is not int or isinstance(value, bool):  # noqa: E721
        raise KnowledgeContractValidationError(f"{label} must be an exact integer")
    if value < minimum or value > MAX_UINT64:
        code = (
            KnowledgeFailureCode.REVISION_EXHAUSTED
            if "revision" in label
            else KnowledgeFailureCode.EPOCH_EXHAUSTED
        )
        raise KnowledgeLifecycleError(code, f"{label} out of uint64 bounds")
    return value


def _decimal_to_uint64(value: object, label: str, *, minimum: int) -> int:
    if isinstance(value, Decimal) and not isinstance(value, bool):
        if (
            value.is_finite()
            and value == value.to_integral_value()
            and value.as_tuple().exponent == 0
        ):
            parsed = int(value)
            if minimum <= parsed <= MAX_UINT64:
                return parsed
    raise KnowledgePersistenceError(
        KnowledgeFailureCode.PERSISTENCE_FAILURE,
        f"Persisted {label} failed exact uint64 validation",
    )


def _fmt_utc_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso_utc(raw: object, label: str) -> datetime:
    if type(raw) is not str or not raw:  # noqa: E721
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            f"{label} must be an ISO-8601 UTC timestamp string",
        )
    text_val = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(text_val)
    except ValueError as exc:
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            f"{label} is not a valid ISO-8601 timestamp",
        ) from exc
    if dt.tzinfo is None:
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            f"{label} must include timezone offset",
        )
    return dt.astimezone(timezone.utc)


def _same_utc_instant(a: datetime | None, b: datetime | None) -> bool:
    if a is None or b is None:
        return a is None and b is None
    return a.astimezone(timezone.utc) == b.astimezone(timezone.utc)


def _validate_sorted_unique_uuids(
    values: object, label: str, *, max_len: int
) -> tuple[UUID, ...]:
    if not isinstance(values, tuple):
        raise KnowledgeManifestConflictError(
            f"{label} must be an immutable tuple of UUIDs"
        )
    if len(values) > max_len:
        raise KnowledgeManifestConflictError(f"{label} exceeds policy cap {max_len}")
    result: list[UUID] = []
    prev_text: str | None = None
    for item in values:
        if type(item) is not UUID:  # noqa: E721
            raise KnowledgeManifestConflictError(
                f"{label} must contain exact stdlib UUIDs"
            )
        item_text = str(item)
        if prev_text is not None and prev_text >= item_text:
            raise KnowledgeManifestConflictError(
                f"{label} must be strictly sorted and duplicate-free in canonical UUID text order"
            )
        prev_text = item_text
        result.append(item)
    return tuple(result)


def compute_verified_chunk_ids_sha256(chunk_ids: tuple[UUID, ...]) -> str:
    """Compute canonical SHA-256 of compact JSON array of sorted UUID strings (matches SQL guard)."""
    canonical = json.dumps(
        [str(u) for u in chunk_ids],
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_corpus_eligibility_receipt(
    *,
    tenant_id: UUID,
    ingestion_job_id: UUID,
    eligible_document_revision_ids: tuple[UUID, ...],
    source_eligibility_receipt_sha256s: tuple[str, ...],
    manifest_fingerprint: str,
    knowledge_policy_fingerprint: str,
    eligibility_cutoff: datetime,
    eligibility_evidence_sha256: str,
) -> tuple[bytes, str]:
    """Build canonical UTF-8 9-key phase6-kb-corpus-eligibility/1.0 receipt bytes and SHA-256."""
    if len(eligible_document_revision_ids) != len(source_eligibility_receipt_sha256s):
        raise KnowledgeManifestConflictError(
            "source_eligibility_receipt_sha256s must pair 1:1 with eligible_document_revision_ids"
        )
    payload = {
        "schema_version": GENERATION_ELIGIBILITY_RECEIPT_SCHEMA,
        "tenant_id": str(tenant_id),
        "ingestion_job_id": str(ingestion_job_id),
        "eligible_document_revision_ids": [
            str(u) for u in eligible_document_revision_ids
        ],
        "source_eligibility_receipt_sha256s": list(source_eligibility_receipt_sha256s),
        "manifest_fingerprint": manifest_fingerprint,
        "knowledge_policy_fingerprint": knowledge_policy_fingerprint,
        "eligibility_cutoff_utc": _fmt_utc_z(eligibility_cutoff),
        "eligibility_evidence_sha256": eligibility_evidence_sha256,
    }
    raw = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if not (1 <= len(raw) <= MAX_ELIGIBILITY_RECEIPT_BYTES):
        raise KnowledgeManifestConflictError(
            "Corpus eligibility receipt exceeds 65536-byte limit"
        )
    return raw, hashlib.sha256(raw).hexdigest()


def _parse_iso_utc_provenance(raw: object, label: str) -> datetime:
    if type(raw) is not str or not raw:  # noqa: E721
        raise KnowledgeProvenanceError(
            f"{label} must be an ISO-8601 UTC timestamp string"
        )
    text_val = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(text_val)
    except ValueError as exc:
        raise KnowledgeProvenanceError(
            f"{label} is not a valid ISO-8601 timestamp"
        ) from exc
    if dt.tzinfo is None:
        raise KnowledgeProvenanceError(f"{label} must include timezone offset")
    return dt.astimezone(timezone.utc)


def validate_corpus_eligibility_receipt(
    *,
    receipt_bytes: bytes,
    receipt_sha256: str,
    tenant_id: UUID,
    ingestion_job_id: UUID,
    eligible_document_revision_ids: tuple[UUID, ...],
    source_eligibility_receipt_sha256s: tuple[str, ...] | None,
    manifest_fingerprint: str,
    knowledge_policy_fingerprint: str,
    eligibility_cutoff: datetime,
) -> dict[str, Any]:
    """Strictly verify canonical 9-key phase6-kb-corpus-eligibility/1.0 immutable receipt bytes."""
    if type(receipt_bytes) is not bytes or not (  # noqa: E721
        1 <= len(receipt_bytes) <= MAX_ELIGIBILITY_RECEIPT_BYTES
    ):
        raise KnowledgeProvenanceError(
            "eligibility_receipt_bytes must be 1..65536 raw UTF-8 bytes"
        )
    if (
        type(receipt_sha256) is not str  # noqa: E721
        or _SHA256_HEX_RE.fullmatch(receipt_sha256) is None
    ):
        raise KnowledgeProvenanceError(
            "eligibility_receipt_sha256 must be 64-char lowercase hex"
        )
    if hashlib.sha256(receipt_bytes).hexdigest() != receipt_sha256:
        raise KnowledgeProvenanceError(
            "eligibility_receipt_sha256 mismatches eligibility_receipt_bytes"
        )

    try:
        text_json = receipt_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise KnowledgeProvenanceError(
            "eligibility_receipt_bytes is not valid UTF-8"
        ) from exc

    def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("Duplicate JSON key in corpus eligibility receipt")
            out[k] = v
        return out

    def _reject_bad_const(val: str) -> Any:
        raise ValueError(f"Non-finite JSON constant forbidden: {val}")

    try:
        parsed = json.loads(
            text_json,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_bad_const,
        )
    except Exception as exc:
        raise KnowledgeProvenanceError(
            "eligibility_receipt_bytes failed strict JSON parsing"
        ) from exc

    if (
        not isinstance(parsed, dict)
        or frozenset(parsed.keys()) != GENERATION_ELIGIBILITY_RECEIPT_FIELDS
    ):
        raise KnowledgeProvenanceError(
            "eligibility_receipt_bytes keys do not match phase6-kb-corpus-eligibility/1.0"
        )

    canonical_bytes = json.dumps(
        parsed,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if canonical_bytes != receipt_bytes:
        raise KnowledgeProvenanceError(
            "eligibility_receipt_bytes must be canonically encoded UTF-8 JSON"
        )

    if parsed["schema_version"] != GENERATION_ELIGIBILITY_RECEIPT_SCHEMA:
        raise KnowledgeProvenanceError(
            "corpus eligibility receipt schema_version mismatch"
        )
    if parsed["tenant_id"] != str(tenant_id):
        raise KnowledgeProvenanceError("corpus eligibility receipt tenant_id mismatch")
    if parsed["ingestion_job_id"] != str(ingestion_job_id):
        raise KnowledgeProvenanceError(
            "corpus eligibility receipt ingestion_job_id mismatch"
        )
    expected_doc_strs = [str(u) for u in eligible_document_revision_ids]
    if parsed["eligible_document_revision_ids"] != expected_doc_strs:
        raise KnowledgeProvenanceError(
            "corpus eligibility receipt eligible_document_revision_ids mismatch"
        )

    raw_src_shas = parsed["source_eligibility_receipt_sha256s"]
    if not isinstance(raw_src_shas, list) or len(raw_src_shas) != len(
        expected_doc_strs
    ):
        raise KnowledgeProvenanceError(
            "corpus eligibility receipt source_eligibility_receipt_sha256s length mismatch"
        )
    for digest in raw_src_shas:
        if type(digest) is not str or _SHA256_HEX_RE.fullmatch(digest) is None:  # noqa: E721
            raise KnowledgeProvenanceError(
                "corpus eligibility receipt source_eligibility_receipt_sha256s must contain 64-char hex digests"
            )
    if source_eligibility_receipt_sha256s is not None and raw_src_shas != list(
        source_eligibility_receipt_sha256s
    ):
        raise KnowledgeProvenanceError(
            "corpus eligibility receipt source_eligibility_receipt_sha256s mismatches authoritative revisions"
        )

    if parsed["manifest_fingerprint"] != manifest_fingerprint:
        raise KnowledgeProvenanceError(
            "corpus eligibility receipt manifest_fingerprint mismatch"
        )
    if parsed["knowledge_policy_fingerprint"] != knowledge_policy_fingerprint:
        raise KnowledgeProvenanceError(
            "corpus eligibility receipt knowledge_policy_fingerprint mismatch"
        )
    ev_sha = parsed["eligibility_evidence_sha256"]
    if type(ev_sha) is not str or _SHA256_HEX_RE.fullmatch(ev_sha) is None:  # noqa: E721
        raise KnowledgeProvenanceError(
            "corpus eligibility receipt eligibility_evidence_sha256 must be 64-char lowercase hex"
        )

    parsed_cutoff = _parse_iso_utc_provenance(
        parsed["eligibility_cutoff_utc"], "eligibility_cutoff_utc"
    )
    if not _same_utc_instant(parsed_cutoff, eligibility_cutoff):
        raise KnowledgeProvenanceError(
            "corpus eligibility receipt eligibility_cutoff_utc mismatch"
        )

    return parsed


def validate_verification_receipt(
    *,
    receipt_bytes: bytes,
    receipt_sha256: str,
    verified_at: datetime,
    verified_chunk_count: int,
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
    eligible_chunk_ids: tuple[UUID, ...],
    claimed_at: datetime,
    claim_expires_at: datetime,
    db_now: datetime,
) -> dict[str, Any]:
    """Strictly verify canonical 17-key phase6-kb-verification-receipt/1.0 proof bindings."""
    if type(receipt_bytes) is not bytes or not (  # noqa: E721
        1 <= len(receipt_bytes) <= MAX_ELIGIBILITY_RECEIPT_BYTES
    ):
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            "verification_receipt_bytes must be 1..65536 raw UTF-8 bytes",
        )
    if (
        type(receipt_sha256) is not str  # noqa: E721
        or _SHA256_HEX_RE.fullmatch(receipt_sha256) is None
    ):
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            "verification_receipt_sha256 must be 64-char lowercase hex",
        )
    if hashlib.sha256(receipt_bytes).hexdigest() != receipt_sha256:
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            "verification_receipt_sha256 mismatches verification_receipt_bytes",
        )
    if type(verified_chunk_count) is not int or isinstance(verified_chunk_count, bool):  # noqa: E721
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            "verified_chunk_count must be an exact integer",
        )
    if verified_chunk_count != len(eligible_chunk_ids):
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            "verified_chunk_count does not equal eligible_chunk_count",
        )
    ver_utc = _require_utc_datetime(verified_at, "verified_at")
    if ver_utc < claimed_at or ver_utc > db_now or ver_utc >= claim_expires_at:
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            "verified_at must satisfy claimed_at <= verified_at <= db_now and verified_at < claim_expires_at",
        )

    try:
        text_json = receipt_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            "verification_receipt_bytes is not valid UTF-8",
        ) from exc

    def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("Duplicate JSON key in verification receipt")
            out[k] = v
        return out

    def _reject_bad_const(val: str) -> Any:
        raise ValueError(f"Non-finite JSON constant forbidden: {val}")

    try:
        parsed = json.loads(
            text_json,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_bad_const,
        )
    except Exception as exc:
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            "verification_receipt_bytes failed strict JSON parsing",
        ) from exc

    if (
        not isinstance(parsed, dict)
        or frozenset(parsed.keys()) != VERIFICATION_RECEIPT_FIELDS
    ):
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            "verification_receipt_bytes keys do not match phase6-kb-verification-receipt/1.0",
        )

    canonical_bytes = json.dumps(
        parsed,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if canonical_bytes != receipt_bytes:
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            "verification_receipt_bytes must be canonically encoded UTF-8 JSON",
        )

    for int_field, expected_int in (
        ("activation_epoch", activation_epoch),
        ("attempt_count", attempt_count),
        ("embedding_dimension", embedding_dimension),
        ("verified_chunk_count", len(eligible_chunk_ids)),
    ):
        val = parsed[int_field]
        if type(val) is not int or isinstance(val, bool) or val != expected_int:  # noqa: E721
            raise KnowledgeLifecycleError(
                KnowledgeFailureCode.UNVERIFIED_GENERATION,
                f"verification receipt {int_field} mismatch",
            )

    expected_chunk_ids_sha = compute_verified_chunk_ids_sha256(eligible_chunk_ids)
    expected_strings = {
        "schema_version": VERIFICATION_RECEIPT_SCHEMA,
        "tenant_id": str(tenant_id),
        "corpus_generation_id": str(corpus_generation_id),
        "claim_token": str(claim_token),
        "manifest_fingerprint": manifest_fingerprint,
        "knowledge_policy_fingerprint": knowledge_policy_fingerprint,
        "embedding_model_id": embedding_model_id,
        "embedding_revision": embedding_revision,
        "embedding_artifact_sha256": embedding_artifact_sha256,
        "index_config_fingerprint": index_config_fingerprint,
        "verified_chunk_ids_sha256": expected_chunk_ids_sha,
    }
    for key, exp in expected_strings.items():
        if parsed[key] != exp:
            raise KnowledgeLifecycleError(
                KnowledgeFailureCode.UNVERIFIED_GENERATION,
                f"verification receipt {key} mismatch",
            )

    ev_sha = parsed["verification_evidence_sha256"]
    if type(ev_sha) is not str or _SHA256_HEX_RE.fullmatch(ev_sha) is None:  # noqa: E721
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            "verification_evidence_sha256 must be 64-char lowercase hex",
        )

    parsed_verified_at = _parse_iso_utc(parsed["verified_at_utc"], "verified_at_utc")
    if not _same_utc_instant(parsed_verified_at, ver_utc):
        raise KnowledgeLifecycleError(
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            "verification receipt verified_at_utc does not match verified_at",
        )

    return parsed


def _project_generation_metadata(
    row: KBCorpusGenerationRecord,
) -> PersistedCorpusGenerationMetadata:
    contract = project_corpus_generation_record(row)
    return PersistedCorpusGenerationMetadata(
        contract=contract,
        ingestion_job_id=_to_stdlib_uuid(row.ingestion_job_id, "ingestion_job_id"),
        state_revision=_decimal_to_uint64(
            row.state_revision, "state_revision", minimum=0
        ),
        eligible_chunk_ids=tuple(
            _to_stdlib_uuid(u, "eligible_chunk_ids") for u in row.eligible_chunk_ids
        ),
        corpus_document_bytes=int(row.corpus_document_bytes),
        corpus_chunk_bytes=int(row.corpus_chunk_bytes),
        knowledge_policy_fingerprint=row.knowledge_policy_fingerprint,
        chunk_policy_fingerprint=row.chunk_policy_fingerprint,
        tokenizer_revision=row.tokenizer_revision,
        embedding_revision=row.embedding_revision,
        eligibility_cutoff=_require_utc_datetime(
            row.eligibility_cutoff, "eligibility_cutoff"
        ),
        eligibility_receipt_sha256=row.eligibility_receipt_sha256,
        updated_at=_require_utc_datetime(row.updated_at, "updated_at"),
        attempt_count=int(row.attempt_count),
        claim_token=_to_optional_stdlib_uuid(row.claim_token, "claim_token"),
        claimed_by=row.claimed_by,
        claimed_at=_require_optional_utc_datetime(row.claimed_at, "claimed_at"),
        claim_expires_at=_require_optional_utc_datetime(
            row.claim_expires_at, "claim_expires_at"
        ),
        verified_at=_require_optional_utc_datetime(row.verified_at, "verified_at"),
        verified_chunk_count=(
            int(row.verified_chunk_count)
            if row.verified_chunk_count is not None
            else None
        ),
        verification_receipt_sha256=row.verification_receipt_sha256,
        failed_at=_require_optional_utc_datetime(row.failed_at, "failed_at"),
        failure_code=row.failure_code,
    )


# ============================================================================
# KNOWLEDGE METADATA & GENERATION LIFECYCLE SERVICE
# ============================================================================


class KnowledgeMetadataService:
    """Service owning short PostgreSQL transactions for Phase 6 metadata & generation lifecycle."""

    def __init__(
        self,
        session_factory: Callable[[], AsyncSession],
        *,
        repository: KnowledgeMetadataRepository | None = None,
        verification_port: GenerationVerificationPort | None = None,
        policy: KnowledgePolicyConfig | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._policy = (
            policy if policy is not None else default_knowledge_policy_config()
        )
        self._repo = (
            repository
            if repository is not None
            else KnowledgeMetadataRepository(policy=self._policy)
        )
        self._verification_port = verification_port
        self._kp_fp = compute_knowledge_policy_fingerprint(self._policy)
        self._red_fp = compute_redaction_policy_fingerprint(self._policy)
        self._chk_fp = compute_chunk_policy_fingerprint(self._policy)
        self._idx_fp = compute_index_config_fingerprint(self._policy)

    @property
    def policy(self) -> KnowledgePolicyConfig:
        return self._policy

    # ------------------------------------------------------------------
    # METADATA ADMISSION & ACTIVE READS (SHORT SERVICE-OWNED TX)
    # ------------------------------------------------------------------

    async def admit_source(
        self, *, tenant_id: UUID, request: PersistSourceInput
    ) -> SourcePersistOutcome:
        async with self._session_factory() as session:
            async with session.begin():
                return await self._repo.persist_source(
                    session, tenant_id=tenant_id, request=request
                )

    async def admit_document_revision(
        self, *, tenant_id: UUID, request: PersistDocumentRevisionInput
    ) -> DocumentRevisionPersistOutcome:
        async with self._session_factory() as session:
            async with session.begin():
                return await self._repo.persist_document_revision(
                    session, tenant_id=tenant_id, request=request
                )

    async def admit_chunk(
        self, *, tenant_id: UUID, request: PersistChunkInput
    ) -> ChunkPersistOutcome:
        async with self._session_factory() as session:
            async with session.begin():
                return await self._repo.persist_chunk(
                    session, tenant_id=tenant_id, request=request
                )

    async def soft_delete_source(
        self, *, tenant_id: UUID, source_id: UUID
    ) -> SourceSoftDeleteOutcome:
        async with self._session_factory() as session:
            async with session.begin():
                return await self._repo.soft_delete_source(
                    session, tenant_id=tenant_id, source_id=source_id
                )

    async def get_source(
        self, *, tenant_id: UUID, source_id: UUID
    ) -> KnowledgeSourceContract | None:
        async with self._session_factory() as session:
            async with session.begin():
                return await self._repo.get_source(
                    session, tenant_id=tenant_id, source_id=source_id
                )

    async def get_active_generation(
        self, *, tenant_id: UUID
    ) -> PersistedCorpusGenerationMetadata | None:
        async with self._session_factory() as session:
            async with session.begin():
                return await self._repo.get_active_generation(
                    session, tenant_id=tenant_id
                )

    async def get_generation(
        self, *, tenant_id: UUID, corpus_generation_id: UUID
    ) -> PersistedCorpusGenerationMetadata | None:
        trusted = _require_strict_uuid(tenant_id, "tenant_id")
        gid = _require_strict_uuid(corpus_generation_id, "corpus_generation_id")
        async with self._session_factory() as session:
            async with session.begin():
                await verify_caller_transaction_and_runtime_role(session)
                await bind_tenant_context(session, trusted)
                row = (
                    await session.execute(
                        select(KBCorpusGenerationRecord).where(
                            KBCorpusGenerationRecord.tenant_id == trusted,
                            KBCorpusGenerationRecord.corpus_generation_id == gid,
                        )
                    )
                ).scalar_one_or_none()
                return None if row is None else _project_generation_metadata(row)

    async def reconstruct_active_citation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        chunk_id: UUID,
        excerpt: str,
        as_of: datetime | None = None,
    ) -> KnowledgeCitationContract:
        async with self._session_factory() as session:
            async with session.begin():
                return await self._repo.reconstruct_active_citation(
                    session,
                    tenant_id=tenant_id,
                    corpus_generation_id=corpus_generation_id,
                    chunk_id=chunk_id,
                    excerpt=excerpt,
                    as_of=as_of,
                )

    # ------------------------------------------------------------------
    # INTERNAL MANIFEST & MEMBERSHIP RE-VERIFICATION HELPERS
    # ------------------------------------------------------------------

    async def _validate_manifest_against_db(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        eligible_doc_ids: tuple[UUID, ...],
        eligible_chunk_ids: tuple[UUID, ...],
        eligibility_cutoff: datetime,
        check_chunk_slices: bool,
    ) -> tuple[int, int, tuple[str, ...]]:
        """Recompute authoritative doc/chunk totals, active sources, pins, and receipt hashes."""
        if len(eligible_doc_ids) == 0:
            if len(eligible_chunk_ids) != 0:
                raise KnowledgeManifestConflictError(
                    "Empty document list must pair with empty chunk list"
                )
            return 0, 0, ()

        if len(eligible_chunk_ids) == 0:
            raise KnowledgeManifestConflictError(
                "Non-empty document list must have at least one eligible chunk"
            )

        with session.no_autoflush:
            doc_rows = (
                await session.execute(
                    select(KBDocumentRevisionRecord, KBSourceRecord)
                    .join(
                        KBSourceRecord,
                        (KBSourceRecord.tenant_id == KBDocumentRevisionRecord.tenant_id)
                        & (
                            KBSourceRecord.source_id
                            == KBDocumentRevisionRecord.source_id
                        ),
                    )
                    .where(
                        KBDocumentRevisionRecord.tenant_id == tenant_id,
                        KBDocumentRevisionRecord.document_revision_id.in_(
                            eligible_doc_ids
                        ),
                    )
                )
            ).all()

        if len(doc_rows) != len(eligible_doc_ids):
            raise KnowledgeManifestConflictError(
                "All eligible_document_revision_ids must resolve to same-tenant document revisions"
            )

        doc_by_id: dict[UUID, tuple[KBDocumentRevisionRecord, KBSourceRecord]] = {}
        seen_sources: set[UUID] = set()
        total_doc_bytes = 0
        for doc_row, src_row in doc_rows:
            if src_row.is_deleted:
                raise KnowledgeSourceDeletedError(
                    "Manifest references a soft-deleted knowledge source"
                )
            did = _to_stdlib_uuid(doc_row.document_revision_id, "document_revision_id")
            sid = _to_stdlib_uuid(doc_row.source_id, "source_id")
            if sid in seen_sources:
                raise KnowledgeManifestConflictError(
                    "Generation manifest permits at most one document revision per source"
                )
            seen_sources.add(sid)

            if (
                doc_row.knowledge_policy_fingerprint != self._kp_fp
                or doc_row.redaction_policy_fingerprint != self._red_fp
                or doc_row.tokenizer_revision
                != self._policy.chunking.tokenizer_revision
            ):
                raise KnowledgeManifestConflictError(
                    "Document revision policy or tokenizer pins do not match active policy"
                )
            avail = _require_utc_datetime(doc_row.available_at, "available_at")
            rev_at = _require_utc_datetime(doc_row.reviewed_at, "reviewed_at")
            if avail > eligibility_cutoff:
                raise KnowledgeProvenanceError(
                    "Document revision available_at exceeds generation eligibility_cutoff"
                )
            if (
                src_row.source_type
                == KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM.value
            ):
                if doc_row.resolved_at is None:
                    raise KnowledgeProvenanceError(
                        "Postmortem document revision missing resolved_at"
                    )
            if src_row.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK.value:
                vf = _require_optional_utc_datetime(doc_row.valid_from, "valid_from")
                vu = _require_optional_utc_datetime(doc_row.valid_until, "valid_until")
                if vf is None or vu is None or not (vf <= eligibility_cutoff <= vu):
                    raise KnowledgeProvenanceError(
                        "Reviewed runbook is outside validity window at eligibility_cutoff"
                    )
                if (eligibility_cutoff - rev_at) > timedelta(
                    days=MAX_RUNBOOK_REVIEW_AGE_DAYS
                ):
                    raise KnowledgeProvenanceError(
                        "Reviewed runbook exceeds 365-day review age at eligibility_cutoff"
                    )

            doc_bytes = bytes(doc_row.sanitized_content_bytes)
            if (
                len(doc_bytes) != int(doc_row.byte_length)
                or compute_content_sha256(doc_bytes) != doc_row.content_sha256
            ):
                raise KnowledgeProvenanceError(
                    "Persisted document revision bytes failed SHA-256 verification"
                )
            try:
                doc_contract = project_document_revision_record(doc_row)
            except KnowledgeContractError as exc:
                raise KnowledgeProvenanceError(
                    "Persisted document revision failed contract projection"
                ) from exc
            validate_source_eligibility_receipt(
                receipt_bytes=bytes(doc_row.eligibility_receipt_bytes),
                receipt_sha256=doc_row.eligibility_receipt_sha256,
                contract=doc_contract,
                knowledge_policy_fingerprint=doc_row.knowledge_policy_fingerprint,
                reviewed_at=rev_at,
                available_at=avail,
                resolved_at=_require_optional_utc_datetime(
                    doc_row.resolved_at, "resolved_at"
                ),
                valid_from=_require_optional_utc_datetime(
                    doc_row.valid_from, "valid_from"
                ),
                valid_until=_require_optional_utc_datetime(
                    doc_row.valid_until, "valid_until"
                ),
            )
            total_doc_bytes += int(doc_row.byte_length)
            doc_by_id[did] = (doc_row, src_row)

        with session.no_autoflush:
            chunk_rows = (
                (
                    await session.execute(
                        select(KBChunkRecord).where(
                            KBChunkRecord.tenant_id == tenant_id,
                            KBChunkRecord.chunk_id.in_(eligible_chunk_ids),
                        )
                    )
                )
                .scalars()
                .all()
            )

        if len(chunk_rows) != len(eligible_chunk_ids):
            raise KnowledgeManifestConflictError(
                "All eligible_chunk_ids must resolve to same-tenant chunks"
            )

        doc_chunk_counts: dict[UUID, int] = {did: 0 for did in eligible_doc_ids}
        doc_texts: dict[UUID, str] = {}
        total_chunk_bytes = 0
        for chk in chunk_rows:
            parent_did = _to_stdlib_uuid(
                chk.document_revision_id, "document_revision_id"
            )
            if parent_did not in doc_by_id:
                raise KnowledgeManifestConflictError(
                    "Chunk parent document_revision_id is not in eligible_document_revision_ids"
                )
            if (
                chk.chunk_policy_fingerprint != self._chk_fp
                or chk.tokenizer_revision != self._policy.chunking.tokenizer_revision
                or chk.embedding_revision != self._policy.embedding.revision
            ):
                raise KnowledgeManifestConflictError(
                    "Chunk policy, tokenizer, or embedding pins do not match active policy"
                )
            doc_chunk_counts[parent_did] += 1
            if doc_chunk_counts[parent_did] > MAX_CHUNKS_PER_DOCUMENT:
                raise KnowledgeManifestConflictError(
                    "Document exceeds maximum 512 chunks per generation"
                )
            if check_chunk_slices:
                if parent_did not in doc_texts:
                    doc_texts[parent_did] = bytes(
                        doc_by_id[parent_did][0].sanitized_content_bytes
                    ).decode("utf-8", errors="strict")
                parent_text = doc_texts[parent_did]
                if (
                    chk.char_start < 0
                    or chk.char_end <= chk.char_start
                    or chk.char_end > len(parent_text)
                    or parent_text[chk.char_start : chk.char_end] != chk.chunk_text
                    or compute_chunk_text_sha256(chk.chunk_text)
                    != chk.chunk_text_sha256
                ):
                    raise KnowledgeProvenanceError(
                        "Persisted chunk slice or digest failed verification"
                    )
            total_chunk_bytes += len(chk.chunk_text.encode("utf-8"))

        if any(cnt == 0 for cnt in doc_chunk_counts.values()):
            raise KnowledgeManifestConflictError(
                "Every selected document revision must have at least one eligible chunk"
            )

        if total_doc_bytes + total_chunk_bytes > MAX_CORPUS_BYTES:
            raise KnowledgeManifestConflictError(
                "Combined document and chunk bytes exceed 16 MiB corpus cap"
            )

        paired_receipt_shas = tuple(
            doc_by_id[did][0].eligibility_receipt_sha256 for did in eligible_doc_ids
        )
        return total_doc_bytes, total_chunk_bytes, paired_receipt_shas

    async def _assert_sealed_membership_exact(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        expected_chunk_ids: tuple[UUID, ...],
    ) -> None:
        with session.no_autoflush:
            actual_raw = (
                (
                    await session.execute(
                        select(KBGenerationChunkRecord.chunk_id)
                        .where(
                            KBGenerationChunkRecord.tenant_id == tenant_id,
                            KBGenerationChunkRecord.corpus_generation_id
                            == corpus_generation_id,
                        )
                        .order_by(text("chunk_id::text ASC"))
                    )
                )
                .scalars()
                .all()
            )
        actual = tuple(_to_stdlib_uuid(u, "chunk_id") for u in actual_raw)
        if actual != expected_chunk_ids:
            raise KnowledgeManifestConflictError(
                "Sealed kb_generation_chunks membership does not match pinned eligible_chunk_ids"
            )

    # ------------------------------------------------------------------
    # 1. STAGE GENERATION (None -> STAGING, atomic manifest + bridge)
    # ------------------------------------------------------------------

    async def stage_generation(
        self, *, tenant_id: UUID, request: StageGenerationInput
    ) -> GenerationStageOutcome:
        if not isinstance(request, StageGenerationInput):
            raise KnowledgeContractValidationError("Expected StageGenerationInput")
        trusted = _require_strict_uuid(tenant_id, "tenant_id")
        job_id = _require_strict_uuid(request.ingestion_job_id, "ingestion_job_id")
        claimed_by = _require_identifier(request.claimed_by, "claimed_by")
        lease_seconds = _require_lease_seconds(request.lease_seconds)
        emb_art_sha = _require_sha256_hex(
            request.embedding_artifact_sha256, "embedding_artifact_sha256"
        )
        ev_sha = _require_sha256_hex(
            request.eligibility_evidence_sha256, "eligibility_evidence_sha256"
        )
        cutoff = _require_utc_datetime(request.eligibility_cutoff, "eligibility_cutoff")
        doc_ids = _validate_sorted_unique_uuids(
            request.eligible_document_revision_ids,
            "eligible_document_revision_ids",
            max_len=MAX_DOCUMENTS_PER_GENERATION,
        )
        chunk_ids = _validate_sorted_unique_uuids(
            request.eligible_chunk_ids,
            "eligible_chunk_ids",
            max_len=MAX_CHUNKS_PER_GENERATION,
        )
        if (len(doc_ids) == 0) != (len(chunk_ids) == 0):
            raise KnowledgeManifestConflictError(
                "eligible_document_revision_ids and eligible_chunk_ids must both be empty or both non-empty"
            )

        manifest_fp = compute_corpus_manifest_fingerprint(
            trusted,
            doc_ids,
            chunk_ids,
            self._policy.embedding.model_id,
            emb_art_sha,
            self._idx_fp,
        )

        async with self._session_factory() as session:
            async with session.begin():
                await verify_caller_transaction_and_runtime_role(session)
                await bind_tenant_context(session, trusted)
                await acquire_tenant_xact_lock(session, trusted)

                try:
                    # Exact job replay check BEFORE mutating or allocating a new epoch (F25)
                    with session.no_autoflush:
                        existing = (
                            await session.execute(
                                select(KBCorpusGenerationRecord).where(
                                    KBCorpusGenerationRecord.tenant_id == trusted,
                                    KBCorpusGenerationRecord.ingestion_job_id == job_id,
                                )
                            )
                        ).scalar_one_or_none()

                    if existing is not None:
                        stored = _project_generation_metadata(existing)
                        # Check immutable job intent matches stored generation exactly
                        if (
                            stored.contract.eligible_document_revision_ids == doc_ids
                            and stored.eligible_chunk_ids == chunk_ids
                            and stored.knowledge_policy_fingerprint == self._kp_fp
                            and stored.chunk_policy_fingerprint == self._chk_fp
                            and stored.tokenizer_revision
                            == self._policy.chunking.tokenizer_revision
                            and stored.contract.embedding_model_id
                            == self._policy.embedding.model_id
                            and stored.embedding_revision
                            == self._policy.embedding.revision
                            and stored.contract.embedding_artifact_sha256 == emb_art_sha
                            and stored.contract.embedding_dimension
                            == self._policy.embedding.dimension
                            and stored.contract.index_config_fingerprint == self._idx_fp
                            and stored.contract.corpus_manifest_fingerprint
                            == manifest_fp
                            and _same_utc_instant(stored.eligibility_cutoff, cutoff)
                        ):
                            # Also re-validate immutable corpus eligibility receipt and confirm evidence digest matches
                            stored_receipt = validate_corpus_eligibility_receipt(
                                receipt_bytes=bytes(existing.eligibility_receipt_bytes),
                                receipt_sha256=stored.eligibility_receipt_sha256,
                                tenant_id=trusted,
                                ingestion_job_id=job_id,
                                eligible_document_revision_ids=doc_ids,
                                source_eligibility_receipt_sha256s=None,
                                manifest_fingerprint=manifest_fp,
                                knowledge_policy_fingerprint=self._kp_fp,
                                eligibility_cutoff=cutoff,
                            )
                            if (
                                stored_receipt.get("eligibility_evidence_sha256")
                                == ev_sha
                            ):
                                return GenerationStageOutcome(
                                    disposition=PersistDisposition.REPLAYED,
                                    generation=stored,
                                )
                        raise KnowledgeManifestConflictError(
                            "Existing ingestion_job_id conflicts with requested generation manifest or pins"
                        )

                    db_now = await capture_db_clock(session)
                    if cutoff > db_now:
                        raise KnowledgeProvenanceError(
                            "eligibility_cutoff cannot exceed authoritative database time"
                        )

                    # Validate authoritative DB documents, chunks, sources, slices, caps
                    (
                        doc_bytes,
                        chunk_bytes,
                        source_receipt_shas,
                    ) = await self._validate_manifest_against_db(
                        session,
                        tenant_id=trusted,
                        eligible_doc_ids=doc_ids,
                        eligible_chunk_ids=chunk_ids,
                        eligibility_cutoff=cutoff,
                        check_chunk_slices=True,
                    )

                    elig_bytes, elig_sha = build_corpus_eligibility_receipt(
                        tenant_id=trusted,
                        ingestion_job_id=job_id,
                        eligible_document_revision_ids=doc_ids,
                        source_eligibility_receipt_sha256s=source_receipt_shas,
                        manifest_fingerprint=manifest_fp,
                        knowledge_policy_fingerprint=self._kp_fp,
                        eligibility_cutoff=cutoff,
                        eligibility_evidence_sha256=ev_sha,
                    )

                    # Allocate monotonic activation_epoch = MAX(all epochs) + 1 (F24, F26, F30)
                    max_epoch_raw = (
                        await session.execute(
                            select(
                                func.coalesce(
                                    func.max(KBCorpusGenerationRecord.activation_epoch),
                                    Decimal(0),
                                )
                            ).where(KBCorpusGenerationRecord.tenant_id == trusted)
                        )
                    ).scalar_one()
                    max_epoch = _decimal_to_uint64(
                        max_epoch_raw, "activation_epoch", minimum=0
                    )
                    if max_epoch >= MAX_UINT64:
                        raise KnowledgeLifecycleError(
                            KnowledgeFailureCode.EPOCH_EXHAUSTED,
                            "Tenant activation_epoch reached UINT64_MAX",
                        )
                    next_epoch = max_epoch + 1

                    gen_id = derive_corpus_generation_id(
                        trusted,
                        doc_ids,
                        self._policy.embedding.model_id,
                        emb_art_sha,
                        self._idx_fp,
                        next_epoch,
                    )
                    created_at = db_now
                    claim_token = uuid4()
                    claim_expires_at = created_at + timedelta(seconds=lease_seconds)

                    gen_row = KBCorpusGenerationRecord(
                        tenant_id=trusted,
                        corpus_generation_id=gen_id,
                        ingestion_job_id=job_id,
                        schema_version="phase6-corpus-generation/1.0",
                        activation_epoch=Decimal(next_epoch),
                        state=CorpusGenerationState.STAGING.value,
                        state_revision=Decimal(0),
                        eligible_document_revision_ids=list(doc_ids),
                        eligible_chunk_ids=list(chunk_ids),
                        eligible_chunk_count=len(chunk_ids),
                        corpus_document_bytes=doc_bytes,
                        corpus_chunk_bytes=chunk_bytes,
                        knowledge_policy_fingerprint=self._kp_fp,
                        chunk_policy_fingerprint=self._chk_fp,
                        tokenizer_revision=self._policy.chunking.tokenizer_revision,
                        embedding_model_id=self._policy.embedding.model_id,
                        embedding_revision=self._policy.embedding.revision,
                        embedding_artifact_sha256=emb_art_sha,
                        embedding_dimension=self._policy.embedding.dimension,
                        index_config_fingerprint=self._idx_fp,
                        corpus_manifest_fingerprint=manifest_fp,
                        eligibility_cutoff=cutoff,
                        eligibility_receipt_bytes=elig_bytes,
                        eligibility_receipt_sha256=elig_sha,
                        created_at=created_at,
                        updated_at=created_at,
                        attempt_count=1,
                        claim_token=claim_token,
                        claimed_by=claimed_by,
                        claimed_at=created_at,
                        claim_expires_at=claim_expires_at,
                        verified_at=None,
                        verified_chunk_count=None,
                        verification_receipt_bytes=None,
                        verification_receipt_sha256=None,
                        activated_at=None,
                        failed_at=None,
                        failure_code=None,
                    )
                    session.add(gen_row)
                    await session.flush()

                    # Atomically stage sealed membership bridge in the same transaction
                    for cid in chunk_ids:
                        await self._repo.persist_generation_chunk(
                            session,
                            tenant_id=trusted,
                            request=StageGenerationChunkInput(
                                corpus_generation_id=gen_id,
                                chunk_id=cid,
                                expected_claim_token=claim_token,
                                expected_state_revision=0,
                                created_at=created_at,
                            ),
                        )

                    return GenerationStageOutcome(
                        disposition=PersistDisposition.CREATED,
                        generation=_project_generation_metadata(gen_row),
                    )
                except KnowledgePersistenceError:
                    raise
                except Exception as exc:
                    raise translate_kb_db_error(exc) from exc

    # ------------------------------------------------------------------
    # 2. VERIFY GENERATION (STAGING -> VERIFYING / VERIFY_REFRESH)
    # ------------------------------------------------------------------

    async def verify_and_record_generation(
        self,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        expected_claim_token: UUID,
        expected_state_revision: int,
    ) -> GenerationTransitionOutcome:
        """Invoke injected GenerationVerificationPort OUTSIDE DB tx, then persist proof under CAS."""
        if self._verification_port is None:
            raise KnowledgeLifecycleError(
                KnowledgeFailureCode.UNVERIFIED_GENERATION,
                "No trusted GenerationVerificationPort configured",
            )
        trusted = _require_strict_uuid(tenant_id, "tenant_id")
        gid = _require_strict_uuid(corpus_generation_id, "corpus_generation_id")
        tok = _require_strict_uuid(expected_claim_token, "expected_claim_token")
        exp_rev = _require_uint64_int(
            expected_state_revision, "expected_state_revision", minimum=0
        )

        # Phase A: Short read-only transaction to snapshot claim and build verification request
        async with self._session_factory() as session:
            async with session.begin():
                await verify_caller_transaction_and_runtime_role(session)
                await bind_tenant_context(session, trusted)
                row = (
                    await session.execute(
                        select(KBCorpusGenerationRecord).where(
                            KBCorpusGenerationRecord.tenant_id == trusted,
                            KBCorpusGenerationRecord.corpus_generation_id == gid,
                        )
                    )
                ).scalar_one_or_none()
                if row is None:
                    raise KnowledgeManifestConflictError(
                        "Target corpus generation not found for tenant"
                    )
                db_now = await capture_db_clock(session)
                meta = _project_generation_metadata(row)
                if (
                    meta.claim_token != tok
                    or meta.state_revision != exp_rev
                    or meta.claim_expires_at is None
                    or db_now >= meta.claim_expires_at
                ):
                    raise KnowledgeClaimLostError(
                        "Generation claim token, revision, or lease invalid prior to verification"
                    )
                if meta.contract.state not in (
                    CorpusGenerationState.STAGING,
                    CorpusGenerationState.VERIFYING,
                ):
                    raise KnowledgeLifecycleError(
                        KnowledgeFailureCode.INVALID_TRANSITION,
                        "Generation is not in a verifiable state",
                    )
                if (
                    meta.contract.state == CorpusGenerationState.VERIFYING
                    and meta.verified_at is not None
                ):
                    raise KnowledgeLifecycleError(
                        KnowledgeFailureCode.INVALID_TRANSITION,
                        "VERIFYING generation already holds an accepted verification proof",
                    )
                assert meta.claimed_at is not None
                ver_req = GenerationVerificationRequest(
                    tenant_id=trusted,
                    corpus_generation_id=gid,
                    activation_epoch=meta.contract.activation_epoch,
                    claim_token=tok,
                    attempt_count=meta.attempt_count,
                    manifest_fingerprint=meta.contract.corpus_manifest_fingerprint,
                    knowledge_policy_fingerprint=meta.knowledge_policy_fingerprint,
                    embedding_model_id=meta.contract.embedding_model_id,
                    embedding_revision=meta.embedding_revision,
                    embedding_artifact_sha256=meta.contract.embedding_artifact_sha256,
                    embedding_dimension=meta.contract.embedding_dimension,
                    index_config_fingerprint=meta.contract.index_config_fingerprint,
                    eligible_chunk_ids=meta.eligible_chunk_ids,
                    eligible_chunk_count=meta.contract.eligible_chunk_count,
                    claimed_at=meta.claimed_at,
                    claim_expires_at=meta.claim_expires_at,
                )

        # Phase B: External verification port call with ZERO open DB transaction!
        try:
            proof = await self._verification_port.verify_generation(ver_req)
        except KnowledgePersistenceError:
            raise
        except Exception as exc:
            raise KnowledgeLifecycleError(
                KnowledgeFailureCode.UNVERIFIED_GENERATION,
                "Trusted verification issuer failed to verify generation",
            ) from exc

        if not isinstance(proof, GenerationVerificationProof):
            raise KnowledgeLifecycleError(
                KnowledgeFailureCode.UNVERIFIED_GENERATION,
                "Verification issuer did not return GenerationVerificationProof",
            )

        # Phase C: Short write transaction to validate and persist proof under CAS fence
        return await self.record_verification_proof(
            tenant_id=trusted,
            request=VerifyGenerationInput(
                corpus_generation_id=gid,
                expected_claim_token=tok,
                expected_state_revision=exp_rev,
                proof=proof,
            ),
        )

    async def record_verification_proof(
        self, *, tenant_id: UUID, request: VerifyGenerationInput
    ) -> GenerationTransitionOutcome:
        if not isinstance(request, VerifyGenerationInput):
            raise KnowledgeContractValidationError("Expected VerifyGenerationInput")
        if not isinstance(request.proof, GenerationVerificationProof):
            raise KnowledgeLifecycleError(
                KnowledgeFailureCode.UNVERIFIED_GENERATION,
                "Expected GenerationVerificationProof",
            )
        trusted = _require_strict_uuid(tenant_id, "tenant_id")
        gid = _require_strict_uuid(request.corpus_generation_id, "corpus_generation_id")
        tok = _require_strict_uuid(request.expected_claim_token, "expected_claim_token")
        exp_rev = _require_uint64_int(
            request.expected_state_revision, "expected_state_revision", minimum=0
        )

        async with self._session_factory() as session:
            async with session.begin():
                await verify_caller_transaction_and_runtime_role(session)
                await bind_tenant_context(session, trusted)
                await acquire_tenant_xact_lock(session, trusted)

                try:
                    with session.no_autoflush:
                        row = (
                            await session.execute(
                                select(KBCorpusGenerationRecord).where(
                                    KBCorpusGenerationRecord.tenant_id == trusted,
                                    KBCorpusGenerationRecord.corpus_generation_id
                                    == gid,
                                )
                            )
                        ).scalar_one_or_none()
                    if row is None:
                        raise KnowledgeManifestConflictError(
                            "Target corpus generation not found for tenant"
                        )

                    db_now = await capture_db_clock(session)
                    meta = _project_generation_metadata(row)

                    # F34/F35/F39: Check claim ownership & live lease FIRST so stale owners get CLAIM_LOST
                    if (
                        meta.claim_token != tok
                        or meta.state_revision != exp_rev
                        or meta.claim_expires_at is None
                        or db_now >= meta.claim_expires_at
                    ):
                        raise KnowledgeClaimLostError(
                            "Generation claim token, state_revision, or lease is no longer valid"
                        )

                    if meta.contract.state == CorpusGenerationState.STAGING:
                        op = GenerationTransitionOp.VERIFY_INITIAL
                    elif meta.contract.state == CorpusGenerationState.VERIFYING:
                        if meta.verified_at is not None:
                            # Idempotent replay of already-accepted identical proof without bumping revision
                            if (
                                meta.verification_receipt_sha256
                                == request.proof.receipt_sha256
                                and bytes(row.verification_receipt_bytes or b"")
                                == request.proof.receipt_bytes
                                and _same_utc_instant(
                                    meta.verified_at, request.proof.verified_at
                                )
                                and meta.verified_chunk_count
                                == request.proof.verified_chunk_count
                            ):
                                return GenerationTransitionOutcome(
                                    disposition=PersistDisposition.REPLAYED,
                                    op=GenerationTransitionOp.VERIFY_REFRESH,
                                    generation=meta,
                                )
                            raise KnowledgeLifecycleError(
                                KnowledgeFailureCode.INVALID_TRANSITION,
                                "VERIFYING generation already holds an accepted verification proof",
                            )
                        op = GenerationTransitionOp.VERIFY_REFRESH
                    else:
                        raise KnowledgeLifecycleError(
                            KnowledgeFailureCode.INVALID_TRANSITION,
                            "Generation state does not accept verification proof",
                        )

                    if meta.state_revision >= MAX_UINT64:
                        raise KnowledgeLifecycleError(
                            KnowledgeFailureCode.REVISION_EXHAUSTED,
                            "Generation state_revision reached UINT64_MAX",
                        )

                    # Verify sealed membership, active manifest, and immutable eligibility receipts before accepting proof
                    await self._assert_sealed_membership_exact(
                        session,
                        tenant_id=trusted,
                        corpus_generation_id=gid,
                        expected_chunk_ids=meta.eligible_chunk_ids,
                    )
                    (
                        doc_bytes,
                        chunk_bytes,
                        paired_receipt_shas,
                    ) = await self._validate_manifest_against_db(
                        session,
                        tenant_id=trusted,
                        eligible_doc_ids=meta.contract.eligible_document_revision_ids,
                        eligible_chunk_ids=meta.eligible_chunk_ids,
                        eligibility_cutoff=meta.eligibility_cutoff,
                        check_chunk_slices=True,
                    )
                    if (
                        doc_bytes != meta.corpus_document_bytes
                        or chunk_bytes != meta.corpus_chunk_bytes
                    ):
                        raise KnowledgeManifestConflictError(
                            "Persisted corpus byte totals do not match authoritative manifest rows"
                        )
                    validate_corpus_eligibility_receipt(
                        receipt_bytes=bytes(row.eligibility_receipt_bytes),
                        receipt_sha256=meta.eligibility_receipt_sha256,
                        tenant_id=trusted,
                        ingestion_job_id=meta.ingestion_job_id,
                        eligible_document_revision_ids=meta.contract.eligible_document_revision_ids,
                        source_eligibility_receipt_sha256s=paired_receipt_shas,
                        manifest_fingerprint=meta.contract.corpus_manifest_fingerprint,
                        knowledge_policy_fingerprint=meta.knowledge_policy_fingerprint,
                        eligibility_cutoff=meta.eligibility_cutoff,
                    )

                    assert meta.claimed_at is not None
                    validate_verification_receipt(
                        receipt_bytes=request.proof.receipt_bytes,
                        receipt_sha256=request.proof.receipt_sha256,
                        verified_at=request.proof.verified_at,
                        verified_chunk_count=request.proof.verified_chunk_count,
                        tenant_id=trusted,
                        corpus_generation_id=gid,
                        activation_epoch=meta.contract.activation_epoch,
                        claim_token=tok,
                        attempt_count=meta.attempt_count,
                        manifest_fingerprint=meta.contract.corpus_manifest_fingerprint,
                        knowledge_policy_fingerprint=meta.knowledge_policy_fingerprint,
                        embedding_model_id=meta.contract.embedding_model_id,
                        embedding_revision=meta.embedding_revision,
                        embedding_artifact_sha256=meta.contract.embedding_artifact_sha256,
                        embedding_dimension=meta.contract.embedding_dimension,
                        index_config_fingerprint=meta.contract.index_config_fingerprint,
                        eligible_chunk_ids=meta.eligible_chunk_ids,
                        claimed_at=meta.claimed_at,
                        claim_expires_at=meta.claim_expires_at,
                        db_now=db_now,
                    )

                    verified_at_utc = _require_utc_datetime(
                        request.proof.verified_at, "verified_at"
                    )
                    new_updated_at = max(meta.updated_at, verified_at_utc, db_now)
                    new_rev = meta.state_revision + 1

                    await set_generation_fencing_context(
                        session,
                        expected_state_revision=meta.state_revision,
                        expected_claim_token=tok,
                    )
                    updated_gid = (
                        await session.execute(
                            update(KBCorpusGenerationRecord)
                            .where(
                                KBCorpusGenerationRecord.tenant_id == trusted,
                                KBCorpusGenerationRecord.corpus_generation_id == gid,
                                KBCorpusGenerationRecord.state == row.state,
                                KBCorpusGenerationRecord.state_revision
                                == Decimal(meta.state_revision),
                                KBCorpusGenerationRecord.claim_token == tok,
                            )
                            .values(
                                state=CorpusGenerationState.VERIFYING.value,
                                state_revision=Decimal(new_rev),
                                verified_at=verified_at_utc,
                                verified_chunk_count=request.proof.verified_chunk_count,
                                verification_receipt_bytes=request.proof.receipt_bytes,
                                verification_receipt_sha256=request.proof.receipt_sha256,
                                updated_at=new_updated_at,
                            )
                            .returning(KBCorpusGenerationRecord.corpus_generation_id)
                        )
                    ).scalar_one_or_none()
                    if updated_gid is None:
                        raise KnowledgeClaimLostError(
                            "CAS update lost generation claim during verification proof persistence"
                        )
                    await session.refresh(row)
                    return GenerationTransitionOutcome(
                        disposition=PersistDisposition.UPDATED,
                        op=op,
                        generation=_project_generation_metadata(row),
                    )
                except KnowledgePersistenceError:
                    raise
                except Exception as exc:
                    raise translate_kb_db_error(exc) from exc

    # ------------------------------------------------------------------
    # 3. ATOMIC ACTIVATION (VERIFYING -> ACTIVE + old ACTIVE -> SUPERSEDED)
    # ------------------------------------------------------------------

    async def activate_generation(
        self, *, tenant_id: UUID, request: ActivateGenerationInput
    ) -> GenerationActivationOutcome:
        if not isinstance(request, ActivateGenerationInput):
            raise KnowledgeContractValidationError("Expected ActivateGenerationInput")
        trusted = _require_strict_uuid(tenant_id, "tenant_id")
        gid = _require_strict_uuid(request.corpus_generation_id, "corpus_generation_id")
        tok = _require_strict_uuid(request.expected_claim_token, "expected_claim_token")
        exp_rev = _require_uint64_int(
            request.expected_state_revision, "expected_state_revision", minimum=0
        )

        async with self._session_factory() as session:
            async with session.begin():
                await verify_caller_transaction_and_runtime_role(session)
                await bind_tenant_context(session, trusted)
                await acquire_tenant_xact_lock(session, trusted)

                try:
                    # 1. Read target generation (separate statement)
                    with session.no_autoflush:
                        target = (
                            await session.execute(
                                select(KBCorpusGenerationRecord).where(
                                    KBCorpusGenerationRecord.tenant_id == trusted,
                                    KBCorpusGenerationRecord.corpus_generation_id
                                    == gid,
                                )
                            )
                        ).scalar_one_or_none()
                    if target is None:
                        raise KnowledgeManifestConflictError(
                            "Target corpus generation not found for tenant"
                        )

                    db_now = await capture_db_clock(session)
                    meta = _project_generation_metadata(target)

                    # Claim ownership & live lease fence checked FIRST (F34, F35, F39)
                    if (
                        meta.claim_token != tok
                        or meta.state_revision != exp_rev
                        or meta.claim_expires_at is None
                        or db_now >= meta.claim_expires_at
                    ):
                        raise KnowledgeClaimLostError(
                            "Generation claim token, state_revision, or lease is no longer valid"
                        )

                    # Proof must exist & state must be VERIFYING (F33, F36)
                    if (
                        meta.contract.state != CorpusGenerationState.VERIFYING
                        or meta.verified_at is None
                        or meta.verified_chunk_count is None
                        or target.verification_receipt_bytes is None
                        or meta.verification_receipt_sha256 is None
                    ):
                        raise KnowledgeLifecycleError(
                            KnowledgeFailureCode.UNVERIFIED_GENERATION,
                            "Generation cannot activate without an accepted current verification proof",
                        )

                    if meta.state_revision >= MAX_UINT64:
                        raise KnowledgeLifecycleError(
                            KnowledgeFailureCode.REVISION_EXHAUSTED,
                            "Target generation state_revision reached UINT64_MAX",
                        )

                    # 2. Read historical activated high-water (separate statement — includes RETIRED/SUPERSEDED!)
                    high_water_raw = (
                        await session.execute(
                            select(
                                func.coalesce(
                                    func.max(KBCorpusGenerationRecord.activation_epoch),
                                    Decimal(0),
                                )
                            ).where(
                                KBCorpusGenerationRecord.tenant_id == trusted,
                                KBCorpusGenerationRecord.activated_at.is_not(None),
                            )
                        )
                    ).scalar_one()
                    high_water = _decimal_to_uint64(
                        high_water_raw, "activation_epoch", minimum=0
                    )
                    if meta.contract.activation_epoch <= high_water:
                        raise KnowledgeLifecycleError(
                            KnowledgeFailureCode.STALE_GENERATION,
                            "Candidate activation_epoch does not strictly exceed historical activated high-water",
                        )

                    # 3. Re-verify retained proof bytes, sealed membership, active sources & slices
                    assert meta.claimed_at is not None
                    validate_verification_receipt(
                        receipt_bytes=bytes(target.verification_receipt_bytes),
                        receipt_sha256=meta.verification_receipt_sha256,
                        verified_at=meta.verified_at,
                        verified_chunk_count=meta.verified_chunk_count,
                        tenant_id=trusted,
                        corpus_generation_id=gid,
                        activation_epoch=meta.contract.activation_epoch,
                        claim_token=tok,
                        attempt_count=meta.attempt_count,
                        manifest_fingerprint=meta.contract.corpus_manifest_fingerprint,
                        knowledge_policy_fingerprint=meta.knowledge_policy_fingerprint,
                        embedding_model_id=meta.contract.embedding_model_id,
                        embedding_revision=meta.embedding_revision,
                        embedding_artifact_sha256=meta.contract.embedding_artifact_sha256,
                        embedding_dimension=meta.contract.embedding_dimension,
                        index_config_fingerprint=meta.contract.index_config_fingerprint,
                        eligible_chunk_ids=meta.eligible_chunk_ids,
                        claimed_at=meta.claimed_at,
                        claim_expires_at=meta.claim_expires_at,
                        db_now=db_now,
                    )
                    await self._assert_sealed_membership_exact(
                        session,
                        tenant_id=trusted,
                        corpus_generation_id=gid,
                        expected_chunk_ids=meta.eligible_chunk_ids,
                    )
                    (
                        doc_bytes,
                        chunk_bytes,
                        paired_receipt_shas,
                    ) = await self._validate_manifest_against_db(
                        session,
                        tenant_id=trusted,
                        eligible_doc_ids=meta.contract.eligible_document_revision_ids,
                        eligible_chunk_ids=meta.eligible_chunk_ids,
                        eligibility_cutoff=meta.eligibility_cutoff,
                        check_chunk_slices=True,
                    )
                    if (
                        doc_bytes != meta.corpus_document_bytes
                        or chunk_bytes != meta.corpus_chunk_bytes
                    ):
                        raise KnowledgeManifestConflictError(
                            "Persisted corpus byte totals do not match authoritative manifest rows"
                        )
                    validate_corpus_eligibility_receipt(
                        receipt_bytes=bytes(target.eligibility_receipt_bytes),
                        receipt_sha256=meta.eligibility_receipt_sha256,
                        tenant_id=trusted,
                        ingestion_job_id=meta.ingestion_job_id,
                        eligible_document_revision_ids=meta.contract.eligible_document_revision_ids,
                        source_eligibility_receipt_sha256s=paired_receipt_shas,
                        manifest_fingerprint=meta.contract.corpus_manifest_fingerprint,
                        knowledge_policy_fingerprint=meta.knowledge_policy_fingerprint,
                        eligibility_cutoff=meta.eligibility_cutoff,
                    )

                    # 4. Conditional old ACTIVE -> SUPERSEDED (with its own CAS fencing GUC)
                    with session.no_autoflush:
                        old_active = (
                            await session.execute(
                                select(KBCorpusGenerationRecord).where(
                                    KBCorpusGenerationRecord.tenant_id == trusted,
                                    KBCorpusGenerationRecord.state
                                    == CorpusGenerationState.ACTIVE.value,
                                )
                            )
                        ).scalar_one_or_none()

                    superseded_id: UUID | None = None
                    if old_active is not None:
                        old_meta = _project_generation_metadata(old_active)
                        if old_meta.state_revision >= MAX_UINT64:
                            raise KnowledgeLifecycleError(
                                KnowledgeFailureCode.REVISION_EXHAUSTED,
                                "Current ACTIVE generation state_revision reached UINT64_MAX",
                            )
                        old_updated_at = max(old_meta.updated_at, db_now)
                        await set_generation_fencing_context(
                            session,
                            expected_state_revision=old_meta.state_revision,
                            expected_claim_token=None,
                        )
                        sup_gid = (
                            await session.execute(
                                update(KBCorpusGenerationRecord)
                                .where(
                                    KBCorpusGenerationRecord.tenant_id == trusted,
                                    KBCorpusGenerationRecord.corpus_generation_id
                                    == old_meta.contract.corpus_generation_id,
                                    KBCorpusGenerationRecord.state
                                    == CorpusGenerationState.ACTIVE.value,
                                    KBCorpusGenerationRecord.state_revision
                                    == Decimal(old_meta.state_revision),
                                )
                                .values(
                                    state=CorpusGenerationState.SUPERSEDED.value,
                                    state_revision=Decimal(old_meta.state_revision + 1),
                                    updated_at=old_updated_at,
                                )
                                .returning(
                                    KBCorpusGenerationRecord.corpus_generation_id
                                )
                            )
                        ).scalar_one_or_none()
                        if sup_gid is None:
                            raise KnowledgeClaimLostError(
                                "CAS failed while superseding previous ACTIVE generation"
                            )
                        superseded_id = _to_stdlib_uuid(sup_gid, "corpus_generation_id")

                    # 5. Conditional winner VERIFYING -> ACTIVE (with target CAS fencing GUC)
                    activated_at = max(meta.updated_at, meta.verified_at, db_now)
                    await set_generation_fencing_context(
                        session,
                        expected_state_revision=meta.state_revision,
                        expected_claim_token=tok,
                    )
                    act_gid = (
                        await session.execute(
                            update(KBCorpusGenerationRecord)
                            .where(
                                KBCorpusGenerationRecord.tenant_id == trusted,
                                KBCorpusGenerationRecord.corpus_generation_id == gid,
                                KBCorpusGenerationRecord.state
                                == CorpusGenerationState.VERIFYING.value,
                                KBCorpusGenerationRecord.state_revision
                                == Decimal(meta.state_revision),
                                KBCorpusGenerationRecord.claim_token == tok,
                            )
                            .values(
                                state=CorpusGenerationState.ACTIVE.value,
                                state_revision=Decimal(meta.state_revision + 1),
                                claim_token=None,
                                claimed_by=None,
                                claimed_at=None,
                                claim_expires_at=None,
                                activated_at=activated_at,
                                updated_at=activated_at,
                            )
                            .returning(KBCorpusGenerationRecord.corpus_generation_id)
                        )
                    ).scalar_one_or_none()
                    if act_gid is None:
                        raise KnowledgeClaimLostError(
                            "CAS failed while promoting VERIFYING generation to ACTIVE"
                        )
                    await session.refresh(target)
                    return GenerationActivationOutcome(
                        activated=_project_generation_metadata(target),
                        superseded_generation_id=superseded_id,
                    )
                except KnowledgePersistenceError:
                    raise
                except Exception as exc:
                    raise translate_kb_db_error(exc) from exc

    # ------------------------------------------------------------------
    # 4. BOUNDED RECOVERY OF EXPIRED CLAIMS (RECLAIM / EXHAUST_EXPIRED)
    # ------------------------------------------------------------------

    async def recover_expired_generations(
        self, *, tenant_id: UUID, request: RecoverGenerationsInput
    ) -> GenerationRecoveryOutcome:
        if not isinstance(request, RecoverGenerationsInput):
            raise KnowledgeContractValidationError("Expected RecoverGenerationsInput")
        trusted = _require_strict_uuid(tenant_id, "tenant_id")
        claimed_by = _require_identifier(request.claimed_by, "claimed_by")
        lease_seconds = _require_lease_seconds(request.lease_seconds)
        if type(request.max_batch) is not int or isinstance(request.max_batch, bool):  # noqa: E721
            raise KnowledgeContractValidationError("max_batch must be an integer")
        if not (1 <= request.max_batch <= MAX_RECOVERY_BATCH):
            raise KnowledgeContractValidationError(
                f"max_batch must be in [1, {MAX_RECOVERY_BATCH}]"
            )

        async with self._session_factory() as session:
            async with session.begin():
                await verify_caller_transaction_and_runtime_role(session)
                await bind_tenant_context(session, trusted)
                await acquire_tenant_xact_lock(session, trusted)

                try:
                    db_now = await capture_db_clock(session)
                    with session.no_autoflush:
                        expired_rows = (
                            (
                                await session.execute(
                                    select(KBCorpusGenerationRecord)
                                    .where(
                                        KBCorpusGenerationRecord.tenant_id == trusted,
                                        KBCorpusGenerationRecord.state.in_(
                                            (
                                                CorpusGenerationState.STAGING.value,
                                                CorpusGenerationState.VERIFYING.value,
                                            )
                                        ),
                                        KBCorpusGenerationRecord.claim_expires_at
                                        <= db_now,
                                    )
                                    .order_by(
                                        KBCorpusGenerationRecord.activation_epoch.asc()
                                    )
                                    .limit(request.max_batch)
                                )
                            )
                            .scalars()
                            .all()
                        )

                    entries: list[RecoveredGenerationEntry] = []
                    for row in expired_rows:
                        meta = _project_generation_metadata(row)
                        if meta.state_revision >= MAX_UINT64:
                            raise KnowledgeLifecycleError(
                                KnowledgeFailureCode.REVISION_EXHAUSTED,
                                "Recoverable generation state_revision reached UINT64_MAX",
                            )
                        paired_doc_shas: tuple[str, ...] = ()
                        if meta.contract.eligible_document_revision_ids:
                            with session.no_autoflush:
                                rev_shas_rows = (
                                    await session.execute(
                                        select(
                                            KBDocumentRevisionRecord.document_revision_id,
                                            KBDocumentRevisionRecord.eligibility_receipt_sha256,
                                        ).where(
                                            KBDocumentRevisionRecord.tenant_id
                                            == trusted,
                                            KBDocumentRevisionRecord.document_revision_id.in_(
                                                meta.contract.eligible_document_revision_ids
                                            ),
                                        )
                                    )
                                ).all()
                            sha_by_did = {
                                _to_stdlib_uuid(did, "document_revision_id"): sha
                                for did, sha in rev_shas_rows
                            }
                            if len(sha_by_did) != len(
                                meta.contract.eligible_document_revision_ids
                            ):
                                raise KnowledgeManifestConflictError(
                                    "Recoverable generation references missing document revisions"
                                )
                            paired_doc_shas = tuple(
                                sha_by_did[did]
                                for did in meta.contract.eligible_document_revision_ids
                            )
                        validate_corpus_eligibility_receipt(
                            receipt_bytes=bytes(row.eligibility_receipt_bytes),
                            receipt_sha256=meta.eligibility_receipt_sha256,
                            tenant_id=trusted,
                            ingestion_job_id=meta.ingestion_job_id,
                            eligible_document_revision_ids=meta.contract.eligible_document_revision_ids,
                            source_eligibility_receipt_sha256s=paired_doc_shas,
                            manifest_fingerprint=meta.contract.corpus_manifest_fingerprint,
                            knowledge_policy_fingerprint=meta.knowledge_policy_fingerprint,
                            eligibility_cutoff=meta.eligibility_cutoff,
                        )
                        old_tok = meta.claim_token
                        assert old_tok is not None
                        assert meta.claimed_at is not None

                        await set_generation_fencing_context(
                            session,
                            expected_state_revision=meta.state_revision,
                            expected_claim_token=old_tok,
                        )
                        new_rev = meta.state_revision + 1

                        if meta.attempt_count < MAX_GENERATION_ATTEMPTS:
                            new_tok = uuid4()
                            while new_tok == old_tok:
                                new_tok = uuid4()
                            new_claimed_at = max(
                                meta.contract.created_at,
                                meta.claimed_at,
                                meta.updated_at,
                                db_now,
                            )
                            new_expires_at = new_claimed_at + timedelta(
                                seconds=lease_seconds
                            )
                            op = (
                                GenerationTransitionOp.RECLAIM_STAGING
                                if meta.contract.state == CorpusGenerationState.STAGING
                                else GenerationTransitionOp.RECLAIM_VERIFYING
                            )
                            updated_gid = (
                                await session.execute(
                                    update(KBCorpusGenerationRecord)
                                    .where(
                                        KBCorpusGenerationRecord.tenant_id == trusted,
                                        KBCorpusGenerationRecord.corpus_generation_id
                                        == meta.contract.corpus_generation_id,
                                        KBCorpusGenerationRecord.state == row.state,
                                        KBCorpusGenerationRecord.state_revision
                                        == Decimal(meta.state_revision),
                                        KBCorpusGenerationRecord.claim_token == old_tok,
                                    )
                                    .values(
                                        state_revision=Decimal(new_rev),
                                        attempt_count=meta.attempt_count + 1,
                                        claim_token=new_tok,
                                        claimed_by=claimed_by,
                                        claimed_at=new_claimed_at,
                                        claim_expires_at=new_expires_at,
                                        verified_at=None,
                                        verified_chunk_count=None,
                                        verification_receipt_bytes=None,
                                        verification_receipt_sha256=None,
                                        updated_at=new_claimed_at,
                                    )
                                    .returning(
                                        KBCorpusGenerationRecord.corpus_generation_id
                                    )
                                )
                            ).scalar_one_or_none()
                            if updated_gid is None:
                                raise KnowledgeClaimLostError(
                                    "CAS failed during expired generation reclaim"
                                )
                        else:
                            op = GenerationTransitionOp.EXHAUST_EXPIRED
                            failed_at = max(
                                meta.contract.created_at, meta.updated_at, db_now
                            )
                            updated_gid = (
                                await session.execute(
                                    update(KBCorpusGenerationRecord)
                                    .where(
                                        KBCorpusGenerationRecord.tenant_id == trusted,
                                        KBCorpusGenerationRecord.corpus_generation_id
                                        == meta.contract.corpus_generation_id,
                                        KBCorpusGenerationRecord.state == row.state,
                                        KBCorpusGenerationRecord.state_revision
                                        == Decimal(meta.state_revision),
                                        KBCorpusGenerationRecord.claim_token == old_tok,
                                    )
                                    .values(
                                        state=CorpusGenerationState.FAILED.value,
                                        state_revision=Decimal(new_rev),
                                        claim_token=None,
                                        claimed_by=None,
                                        claimed_at=None,
                                        claim_expires_at=None,
                                        verified_at=None,
                                        verified_chunk_count=None,
                                        verification_receipt_bytes=None,
                                        verification_receipt_sha256=None,
                                        failed_at=failed_at,
                                        failure_code=GenerationFailureReason.ATTEMPT_EXHAUSTED.value,
                                        updated_at=failed_at,
                                    )
                                    .returning(
                                        KBCorpusGenerationRecord.corpus_generation_id
                                    )
                                )
                            ).scalar_one_or_none()
                            if updated_gid is None:
                                raise KnowledgeClaimLostError(
                                    "CAS failed during attempt-exhausted generation failure"
                                )

                        await session.refresh(row)
                        entries.append(
                            RecoveredGenerationEntry(
                                op=op, generation=_project_generation_metadata(row)
                            )
                        )

                    return GenerationRecoveryOutcome(entries=tuple(entries))
                except KnowledgePersistenceError:
                    raise
                except Exception as exc:
                    raise translate_kb_db_error(exc) from exc

    # ------------------------------------------------------------------
    # 5. EXPLICIT LIVE FAILURE (STAGING|VERIFYING -> FAILED)
    # ------------------------------------------------------------------

    async def fail_generation(
        self, *, tenant_id: UUID, request: FailGenerationInput
    ) -> GenerationTransitionOutcome:
        if not isinstance(request, FailGenerationInput):
            raise KnowledgeContractValidationError("Expected FailGenerationInput")
        if not isinstance(request.failure_code, GenerationFailureReason):
            raise KnowledgeContractValidationError(
                "failure_code must be a closed GenerationFailureReason"
            )
        trusted = _require_strict_uuid(tenant_id, "tenant_id")
        gid = _require_strict_uuid(request.corpus_generation_id, "corpus_generation_id")
        tok = _require_strict_uuid(request.expected_claim_token, "expected_claim_token")
        exp_rev = _require_uint64_int(
            request.expected_state_revision, "expected_state_revision", minimum=0
        )

        async with self._session_factory() as session:
            async with session.begin():
                await verify_caller_transaction_and_runtime_role(session)
                await bind_tenant_context(session, trusted)
                await acquire_tenant_xact_lock(session, trusted)

                try:
                    with session.no_autoflush:
                        row = (
                            await session.execute(
                                select(KBCorpusGenerationRecord).where(
                                    KBCorpusGenerationRecord.tenant_id == trusted,
                                    KBCorpusGenerationRecord.corpus_generation_id
                                    == gid,
                                )
                            )
                        ).scalar_one_or_none()
                    if row is None:
                        raise KnowledgeManifestConflictError(
                            "Target corpus generation not found for tenant"
                        )
                    db_now = await capture_db_clock(session)
                    meta = _project_generation_metadata(row)

                    if (
                        meta.claim_token != tok
                        or meta.state_revision != exp_rev
                        or meta.claim_expires_at is None
                        or db_now >= meta.claim_expires_at
                    ):
                        raise KnowledgeClaimLostError(
                            "Generation claim token, state_revision, or lease invalid for fail_generation"
                        )
                    if meta.contract.state not in (
                        CorpusGenerationState.STAGING,
                        CorpusGenerationState.VERIFYING,
                    ):
                        raise KnowledgeLifecycleError(
                            KnowledgeFailureCode.INVALID_TRANSITION,
                            "Only STAGING or VERIFYING generations can transition to FAILED",
                        )
                    if meta.state_revision >= MAX_UINT64:
                        raise KnowledgeLifecycleError(
                            KnowledgeFailureCode.REVISION_EXHAUSTED,
                            "Generation state_revision reached UINT64_MAX",
                        )

                    failed_at = max(meta.contract.created_at, meta.updated_at, db_now)
                    await set_generation_fencing_context(
                        session,
                        expected_state_revision=meta.state_revision,
                        expected_claim_token=tok,
                    )
                    updated_gid = (
                        await session.execute(
                            update(KBCorpusGenerationRecord)
                            .where(
                                KBCorpusGenerationRecord.tenant_id == trusted,
                                KBCorpusGenerationRecord.corpus_generation_id == gid,
                                KBCorpusGenerationRecord.state == row.state,
                                KBCorpusGenerationRecord.state_revision
                                == Decimal(meta.state_revision),
                                KBCorpusGenerationRecord.claim_token == tok,
                            )
                            .values(
                                state=CorpusGenerationState.FAILED.value,
                                state_revision=Decimal(meta.state_revision + 1),
                                claim_token=None,
                                claimed_by=None,
                                claimed_at=None,
                                claim_expires_at=None,
                                verified_at=None,
                                verified_chunk_count=None,
                                verification_receipt_bytes=None,
                                verification_receipt_sha256=None,
                                failed_at=failed_at,
                                failure_code=request.failure_code.value,
                                updated_at=failed_at,
                            )
                            .returning(KBCorpusGenerationRecord.corpus_generation_id)
                        )
                    ).scalar_one_or_none()
                    if updated_gid is None:
                        raise KnowledgeClaimLostError(
                            "CAS failed during fail_generation transition"
                        )
                    await session.refresh(row)
                    return GenerationTransitionOutcome(
                        disposition=PersistDisposition.UPDATED,
                        op=GenerationTransitionOp.FAIL_LIVE,
                        generation=_project_generation_metadata(row),
                    )
                except KnowledgePersistenceError:
                    raise
                except Exception as exc:
                    raise translate_kb_db_error(exc) from exc

    # ------------------------------------------------------------------
    # 6. EXPLICIT MAINTENANCE RETIREMENT (ACTIVE|SUPERSEDED -> RETIRED)
    # ------------------------------------------------------------------

    async def retire_generation(
        self, *, tenant_id: UUID, request: RetireGenerationInput
    ) -> GenerationTransitionOutcome:
        if not isinstance(request, RetireGenerationInput):
            raise KnowledgeContractValidationError("Expected RetireGenerationInput")
        trusted = _require_strict_uuid(tenant_id, "tenant_id")
        gid = _require_strict_uuid(request.corpus_generation_id, "corpus_generation_id")
        exp_rev = _require_uint64_int(
            request.expected_state_revision, "expected_state_revision", minimum=0
        )

        async with self._session_factory() as session:
            async with session.begin():
                await verify_caller_transaction_and_runtime_role(session)
                await bind_tenant_context(session, trusted)
                await acquire_tenant_xact_lock(session, trusted)

                try:
                    with session.no_autoflush:
                        row = (
                            await session.execute(
                                select(KBCorpusGenerationRecord).where(
                                    KBCorpusGenerationRecord.tenant_id == trusted,
                                    KBCorpusGenerationRecord.corpus_generation_id
                                    == gid,
                                )
                            )
                        ).scalar_one_or_none()
                    if row is None:
                        raise KnowledgeManifestConflictError(
                            "Target corpus generation not found for tenant"
                        )
                    db_now = await capture_db_clock(session)
                    meta = _project_generation_metadata(row)

                    if meta.state_revision != exp_rev:
                        raise KnowledgeClaimLostError(
                            "Generation state_revision CAS mismatch during retirement"
                        )
                    if meta.contract.state == CorpusGenerationState.ACTIVE:
                        op = GenerationTransitionOp.RETIRE_ACTIVE
                    elif meta.contract.state == CorpusGenerationState.SUPERSEDED:
                        op = GenerationTransitionOp.RETIRE_SUPERSEDED
                    else:
                        raise KnowledgeLifecycleError(
                            KnowledgeFailureCode.INVALID_TRANSITION,
                            "Only ACTIVE or SUPERSEDED generations can be retired",
                        )
                    if meta.state_revision >= MAX_UINT64:
                        raise KnowledgeLifecycleError(
                            KnowledgeFailureCode.REVISION_EXHAUSTED,
                            "Generation state_revision reached UINT64_MAX",
                        )

                    new_updated_at = max(
                        meta.updated_at,
                        meta.contract.activated_at or meta.updated_at,
                        db_now,
                    )
                    await set_generation_fencing_context(
                        session,
                        expected_state_revision=meta.state_revision,
                        expected_claim_token=None,
                    )
                    updated_gid = (
                        await session.execute(
                            update(KBCorpusGenerationRecord)
                            .where(
                                KBCorpusGenerationRecord.tenant_id == trusted,
                                KBCorpusGenerationRecord.corpus_generation_id == gid,
                                KBCorpusGenerationRecord.state == row.state,
                                KBCorpusGenerationRecord.state_revision
                                == Decimal(meta.state_revision),
                            )
                            .values(
                                state=CorpusGenerationState.RETIRED.value,
                                state_revision=Decimal(meta.state_revision + 1),
                                updated_at=new_updated_at,
                            )
                            .returning(KBCorpusGenerationRecord.corpus_generation_id)
                        )
                    ).scalar_one_or_none()
                    if updated_gid is None:
                        raise KnowledgeClaimLostError(
                            "CAS failed during generation retirement"
                        )
                    await session.refresh(row)
                    return GenerationTransitionOutcome(
                        disposition=PersistDisposition.UPDATED,
                        op=op,
                        generation=_project_generation_metadata(row),
                    )
                except KnowledgePersistenceError:
                    raise
                except Exception as exc:
                    raise translate_kb_db_error(exc) from exc
