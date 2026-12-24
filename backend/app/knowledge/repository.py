"""Tenant-isolated, caller-transaction-owned async persistence repository for Phase 6 KB metadata.

Implements Task 6.4-P1 against approved Task 6.4-D1-R1, Task 6.4-M1, and Task 6.4-C1-R1:
1. Caller-owned transactions: requires an active READ COMMITTED caller AsyncSession
   transaction and NEVER begins, nests, commits, or rolls back transactions.
2. Enforces non-superuser, NOBYPASSRLS least-privilege runtime role access and
   transaction-local tenant GUC binding (`app.current_tenant_id`) with readback.
3. Serializes all tenant metadata mutations under the approved transaction-scoped
   two-integer PostgreSQL advisory lock (`aegisops:phase6:kb:tenant/v1`) before reading
   or mutating mutable state.
4. Revalidates contracts via approved Task 6.2/6.3 canonical codecs, deterministic
   identities, source-text normalization/screening, truth-isolation guards, temporal
   provenance, and exact-key eligibility receipts prior to any SQL mutation.
5. Enforces exact idempotent logical replay (zero writes), fail-closed identity/manifest
   conflict rejection (zero overwrites), one-way soft delete, append-only immutability,
   and strict tenant-isolated citation reconstruction without leaking raw SQL, DSNs,
   ORM instances, or unsafe text payloads.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from enum import StrEnum
import hashlib
import json
import math
import re
from typing import Any
from uuid import UUID

from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.knowledge.config import (
    KnowledgePolicyConfig,
    RedactionDisposition,
    compute_knowledge_policy_fingerprint,
    compute_redaction_policy_fingerprint,
    default_knowledge_policy_config,
    normalize_and_screen_source_text,
)
from app.knowledge.contracts import (
    CorpusGenerationContract,
    EvidenceAuthorityTier,
    KnowledgeBindingError,
    KnowledgeChunkContract,
    KnowledgeCitationContract,
    KnowledgeDocumentRevisionContract,
    KnowledgeSourceContract,
    KnowledgeSourceType,
    deserialize_knowledge_contract,
    serialize_knowledge_contract,
    verify_citation_binding,
)
from app.knowledge.identity import (
    MAX_UINT64,
    KnowledgeContractError,
    compute_chunk_text_sha256,
    compute_content_sha256,
    derive_chunk_id,
    derive_document_revision_id,
    derive_knowledge_source_id,
)
from app.knowledge.truth_isolation import (
    RuntimeSurface,
    TruthIsolationViolation,
    assert_clean_runtime_document,
    scan_for_truth_canaries_and_fault_instructions,
)
from app.models.knowledge import (
    KBChunkRecord,
    KBCorpusGenerationRecord,
    KBDocumentRevisionRecord,
    KBGenerationChunkRecord,
    KBSourceRecord,
    project_chunk_record,
    project_corpus_generation_record,
    project_document_revision_record,
    project_source_record,
    reconstruct_citation_from_records,
)

__all__ = [
    "KB_TENANT_LOCK_NAMESPACE",
    "SOURCE_ELIGIBILITY_RECEIPT_SCHEMA",
    "SOURCE_ELIGIBILITY_RECEIPT_FIELDS",
    "MAX_DOCUMENT_BYTES",
    "MAX_ELIGIBILITY_RECEIPT_BYTES",
    "MAX_CHUNK_CHARS",
    "MAX_CHUNK_UTF8_BYTES",
    "MAX_CHUNK_TOKENS",
    "MAX_CHUNKS_PER_DOCUMENT",
    "MAX_RUNBOOK_REVIEW_AGE_DAYS",
    "KnowledgeFailureCode",
    "PersistDisposition",
    "KnowledgePersistenceError",
    "KnowledgeContractValidationError",
    "KnowledgeTenantError",
    "KnowledgeTransactionError",
    "KnowledgeRuntimeRoleError",
    "KnowledgeIdentityConflictError",
    "KnowledgeSourceDeletedError",
    "KnowledgeManifestConflictError",
    "KnowledgeClaimLostError",
    "KnowledgeLifecycleError",
    "KnowledgeProvenanceError",
    "PersistSourceInput",
    "PersistDocumentRevisionInput",
    "PersistChunkInput",
    "StageGenerationChunkInput",
    "SourcePersistOutcome",
    "SourceSoftDeleteOutcome",
    "DocumentRevisionPersistOutcome",
    "ChunkPersistOutcome",
    "GenerationChunkPersistOutcome",
    "PersistedDocumentRevisionMetadata",
    "PersistedCorpusGenerationMetadata",
    "PersistedGenerationChunkMetadata",
    "verify_caller_transaction_and_runtime_role",
    "bind_tenant_context",
    "acquire_tenant_xact_lock",
    "capture_db_clock",
    "set_generation_fencing_context",
    "validate_source_eligibility_receipt",
    "translate_kb_db_error",
    "KnowledgeMetadataRepository",
]

KB_TENANT_LOCK_NAMESPACE: str = "aegisops:phase6:kb:tenant/v1"
SOURCE_ELIGIBILITY_RECEIPT_SCHEMA: str = "phase6-kb-source-eligibility/1.0"
SOURCE_ELIGIBILITY_RECEIPT_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "tenant_id",
        "source_id",
        "document_revision_id",
        "source_revision",
        "content_sha256",
        "knowledge_policy_fingerprint",
        "redaction_policy_fingerprint",
        "created_at_utc",
        "reviewed_at_utc",
        "available_at_utc",
        "resolved_at_utc",
        "valid_from_utc",
        "valid_until_utc",
        "evidence_authority",
        "eligibility_evidence_sha256",
    }
)

MAX_DOCUMENT_BYTES: int = 262_144
MAX_ELIGIBILITY_RECEIPT_BYTES: int = 65_536
MAX_CHUNK_CHARS: int = 4_096
MAX_CHUNK_UTF8_BYTES: int = 16_384
MAX_CHUNK_TOKENS: int = 512
MAX_CHUNKS_PER_DOCUMENT: int = 512
MAX_RUNBOOK_REVIEW_AGE_DAYS: int = 365

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


# ============================================================================
# CLOSED TYPED FAILURE CODES & EXCEPTION HIERARCHY (17 FROZEN D1-R1 CODES)
# ============================================================================


class KnowledgeFailureCode(StrEnum):
    INVALID_CONTRACT = "INVALID_CONTRACT"
    TENANT_MISMATCH = "TENANT_MISMATCH"
    TENANT_CONTEXT_REQUIRED = "TENANT_CONTEXT_REQUIRED"
    RUNTIME_ROLE_REJECTED = "RUNTIME_ROLE_REJECTED"
    TRANSACTION_REQUIRED = "TRANSACTION_REQUIRED"
    ISOLATION_REJECTED = "ISOLATION_REJECTED"
    SOURCE_DELETED = "SOURCE_DELETED"
    IDENTITY_CONFLICT = "IDENTITY_CONFLICT"
    MANIFEST_CONFLICT = "MANIFEST_CONFLICT"
    CLAIM_LOST = "CLAIM_LOST"
    EPOCH_EXHAUSTED = "EPOCH_EXHAUSTED"
    REVISION_EXHAUSTED = "REVISION_EXHAUSTED"
    INVALID_TRANSITION = "INVALID_TRANSITION"
    UNVERIFIED_GENERATION = "UNVERIFIED_GENERATION"
    STALE_GENERATION = "STALE_GENERATION"
    PROVENANCE_INVALID = "PROVENANCE_INVALID"
    PERSISTENCE_FAILURE = "PERSISTENCE_FAILURE"


class PersistDisposition(StrEnum):
    CREATED = "CREATED"
    REPLAYED = "REPLAYED"
    UPDATED = "UPDATED"
    ALREADY_DELETED = "ALREADY_DELETED"


class KnowledgePersistenceError(Exception):
    """Sanitized, bounded typed failure for Phase 6 knowledge metadata persistence."""

    def __init__(self, code: KnowledgeFailureCode, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code.value}: {message}")


class KnowledgeContractValidationError(KnowledgePersistenceError):
    def __init__(self, message: str) -> None:
        super().__init__(KnowledgeFailureCode.INVALID_CONTRACT, message)


class KnowledgeTenantError(KnowledgePersistenceError):
    def __init__(self, code: KnowledgeFailureCode, message: str) -> None:
        if code not in (
            KnowledgeFailureCode.TENANT_MISMATCH,
            KnowledgeFailureCode.TENANT_CONTEXT_REQUIRED,
        ):
            raise ValueError("Invalid tenant error code")
        super().__init__(code, message)


class KnowledgeTransactionError(KnowledgePersistenceError):
    def __init__(self, code: KnowledgeFailureCode, message: str) -> None:
        if code not in (
            KnowledgeFailureCode.TRANSACTION_REQUIRED,
            KnowledgeFailureCode.ISOLATION_REJECTED,
        ):
            raise ValueError("Invalid transaction error code")
        super().__init__(code, message)


class KnowledgeRuntimeRoleError(KnowledgePersistenceError):
    def __init__(self, message: str) -> None:
        super().__init__(KnowledgeFailureCode.RUNTIME_ROLE_REJECTED, message)


class KnowledgeIdentityConflictError(KnowledgePersistenceError):
    def __init__(self, message: str) -> None:
        super().__init__(KnowledgeFailureCode.IDENTITY_CONFLICT, message)


class KnowledgeSourceDeletedError(KnowledgePersistenceError):
    def __init__(self, message: str) -> None:
        super().__init__(KnowledgeFailureCode.SOURCE_DELETED, message)


class KnowledgeManifestConflictError(KnowledgePersistenceError):
    def __init__(self, message: str) -> None:
        super().__init__(KnowledgeFailureCode.MANIFEST_CONFLICT, message)


class KnowledgeClaimLostError(KnowledgePersistenceError):
    def __init__(self, message: str) -> None:
        super().__init__(KnowledgeFailureCode.CLAIM_LOST, message)


class KnowledgeLifecycleError(KnowledgePersistenceError):
    def __init__(self, code: KnowledgeFailureCode, message: str) -> None:
        if code not in (
            KnowledgeFailureCode.EPOCH_EXHAUSTED,
            KnowledgeFailureCode.REVISION_EXHAUSTED,
            KnowledgeFailureCode.INVALID_TRANSITION,
            KnowledgeFailureCode.UNVERIFIED_GENERATION,
            KnowledgeFailureCode.STALE_GENERATION,
        ):
            raise ValueError("Invalid lifecycle error code")
        super().__init__(code, message)


class KnowledgeProvenanceError(KnowledgePersistenceError):
    def __init__(self, message: str) -> None:
        super().__init__(KnowledgeFailureCode.PROVENANCE_INVALID, message)


# ============================================================================
# TYPED INPUTS & IMMUTABLE PERSISTENCE OUTCOMES (ZERO ORM LEAKS)
# ============================================================================


@dataclass(frozen=True, slots=True)
class PersistSourceInput:
    contract: KnowledgeSourceContract


@dataclass(frozen=True, slots=True)
class PersistDocumentRevisionInput:
    contract: KnowledgeDocumentRevisionContract
    sanitized_content_bytes: bytes
    raw_source_sha256: str
    knowledge_policy_fingerprint: str
    reviewed_at: datetime
    available_at: datetime
    eligibility_receipt_bytes: bytes
    eligibility_receipt_sha256: str
    resolved_at: datetime | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None


@dataclass(frozen=True, slots=True)
class PersistChunkInput:
    contract: KnowledgeChunkContract


@dataclass(frozen=True, slots=True)
class StageGenerationChunkInput:
    corpus_generation_id: UUID
    chunk_id: UUID
    expected_claim_token: UUID
    expected_state_revision: int
    created_at: datetime


@dataclass(frozen=True, slots=True)
class SourcePersistOutcome:
    disposition: PersistDisposition
    contract: KnowledgeSourceContract


@dataclass(frozen=True, slots=True)
class SourceSoftDeleteOutcome:
    disposition: PersistDisposition
    contract: KnowledgeSourceContract


@dataclass(frozen=True, slots=True)
class PersistedDocumentRevisionMetadata:
    contract: KnowledgeDocumentRevisionContract
    raw_source_sha256: str
    knowledge_policy_fingerprint: str
    sanitized_content_bytes: bytes
    reviewed_at: datetime
    available_at: datetime
    resolved_at: datetime | None
    valid_from: datetime | None
    valid_until: datetime | None
    eligibility_receipt_bytes: bytes
    eligibility_receipt_sha256: str


@dataclass(frozen=True, slots=True)
class DocumentRevisionPersistOutcome:
    disposition: PersistDisposition
    metadata: PersistedDocumentRevisionMetadata


@dataclass(frozen=True, slots=True)
class ChunkPersistOutcome:
    disposition: PersistDisposition
    contract: KnowledgeChunkContract


@dataclass(frozen=True, slots=True)
class PersistedGenerationChunkMetadata:
    tenant_id: UUID
    corpus_generation_id: UUID
    chunk_id: UUID
    created_at: datetime
    vector_indexed_at: datetime | None


@dataclass(frozen=True, slots=True)
class GenerationChunkPersistOutcome:
    disposition: PersistDisposition
    membership: PersistedGenerationChunkMetadata


@dataclass(frozen=True, slots=True)
class PersistedCorpusGenerationMetadata:
    contract: CorpusGenerationContract
    ingestion_job_id: UUID
    state_revision: int
    eligible_chunk_ids: tuple[UUID, ...]
    corpus_document_bytes: int
    corpus_chunk_bytes: int
    knowledge_policy_fingerprint: str
    chunk_policy_fingerprint: str
    tokenizer_revision: str
    embedding_revision: str
    eligibility_cutoff: datetime
    eligibility_receipt_sha256: str
    updated_at: datetime
    attempt_count: int
    claim_token: UUID | None
    claimed_by: str | None
    claimed_at: datetime | None
    claim_expires_at: datetime | None
    verified_at: datetime | None
    verified_chunk_count: int | None
    verification_receipt_sha256: str | None
    failed_at: datetime | None
    failure_code: str | None


# ============================================================================
# SANITIZED DB ERROR TRANSLATION & LOW-LEVEL STRICT COERCION HELPERS
# ============================================================================


def _extract_sqlstate(exc: BaseException | None) -> str | None:
    curr = exc
    visited: set[int] = set()
    while curr is not None and id(curr) not in visited:
        visited.add(id(curr))
        orig = getattr(curr, "orig", None)
        if orig is not None:
            code = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
            if code:
                return str(code)
        code = getattr(curr, "pgcode", None) or getattr(curr, "sqlstate", None)
        if code:
            return str(code)
        curr = curr.__cause__ or curr.__context__
    return None


def _extract_constraint_name(exc: BaseException | None) -> str | None:
    curr = exc
    visited: set[int] = set()
    while curr is not None and id(curr) not in visited:
        visited.add(id(curr))
        orig = getattr(curr, "orig", None)
        for obj in (orig, curr):
            if obj is None:
                continue
            cname = getattr(obj, "constraint_name", None)
            if cname:
                return str(cname)
            diag = getattr(obj, "diag", None)
            if diag is not None and getattr(diag, "constraint_name", None):
                return str(diag.constraint_name)
        curr = curr.__cause__ or curr.__context__
    return None


def translate_kb_db_error(exc: Exception) -> KnowledgePersistenceError:
    """Map PostgreSQL SQLSTATE & named constraints to bounded typed errors without leaks."""
    if isinstance(exc, KnowledgePersistenceError):
        return exc

    sqlstate = _extract_sqlstate(exc)
    constraint = _extract_constraint_name(exc) or ""

    if sqlstate == "42501":
        return KnowledgeTenantError(
            KnowledgeFailureCode.TENANT_MISMATCH,
            "Database tenant RLS or runtime permission boundary rejected operation",
        )
    if sqlstate == "23505":
        if constraint in (
            "uq_kb_corpus_gen_tenant_job",
            "uq_kb_corpus_gen_tenant_epoch",
            "uq_kb_corpus_gen_one_active_per_tenant",
            "pk_kb_corpus_generations",
            "pk_kb_generation_chunks",
        ):
            return KnowledgeManifestConflictError(
                "Corpus generation or membership uniqueness conflict"
            )
        return KnowledgeIdentityConflictError(
            "Knowledge metadata uniqueness constraint conflict"
        )
    if sqlstate == "23503":
        if "gen" in constraint:
            return KnowledgeManifestConflictError(
                "Corpus generation foreign-key reference violation"
            )
        return KnowledgeProvenanceError(
            "Knowledge metadata tenant-scoped foreign-key reference violation"
        )
    if sqlstate in ("23514", "23502"):
        if "gen" in constraint:
            return KnowledgeManifestConflictError(
                "Corpus generation structural check constraint violation"
            )
        return KnowledgeContractValidationError(
            "Knowledge metadata structural check or not-null constraint violation"
        )
    if sqlstate == "55000":
        return KnowledgePersistenceError(
            KnowledgeFailureCode.PERSISTENCE_FAILURE,
            "Database immutability or lifecycle guard trigger rejected mutation",
        )
    if isinstance(exc, (IntegrityError, DBAPIError, SQLAlchemyError)):
        return KnowledgePersistenceError(
            KnowledgeFailureCode.PERSISTENCE_FAILURE,
            "Knowledge metadata database persistence operation failed",
        )
    return KnowledgePersistenceError(
        KnowledgeFailureCode.PERSISTENCE_FAILURE,
        "Unexpected knowledge metadata persistence failure",
    )


def _require_trusted_uuid(
    value: object, label: str, *, missing_code: KnowledgeFailureCode
) -> UUID:
    if value is None:
        raise KnowledgePersistenceError(missing_code, f"{label} is required")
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
    if value is None:
        return None
    return _to_stdlib_uuid(value, label)


def _require_utc_datetime(value: object, label: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise KnowledgeProvenanceError(f"{label} must be a timezone-aware UTC datetime")
    return value.astimezone(timezone.utc)


def _require_optional_utc_datetime(value: object, label: str) -> datetime | None:
    if value is None:
        return None
    return _require_utc_datetime(value, label)


def _require_sha256_hex(value: object, label: str) -> str:
    if type(value) is not str or _SHA256_HEX_RE.fullmatch(value) is None:  # noqa: E721
        raise KnowledgeContractValidationError(
            f"{label} must be a 64-character lowercase hex SHA-256 digest"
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


def _parse_iso_utc(raw: object, label: str) -> datetime:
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


def _format_utc_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _same_utc_instant(a: datetime | None, b: datetime | None) -> bool:
    if a is None or b is None:
        return a is None and b is None
    return a.astimezone(timezone.utc) == b.astimezone(timezone.utc)


# ============================================================================
# CALLER TRANSACTION, RUNTIME ROLE, TENANT GUC & ADVISORY LOCK ENFORCEMENT
# ============================================================================


async def verify_caller_transaction_and_runtime_role(session: AsyncSession) -> None:
    """Enforce caller-owned active READ COMMITTED transaction and NOBYPASSRLS runtime role."""
    if not isinstance(session, AsyncSession):
        raise KnowledgeContractValidationError("AsyncSession instance required")
    if not session.in_transaction():
        raise KnowledgeTransactionError(
            KnowledgeFailureCode.TRANSACTION_REQUIRED,
            "Repository requires an active caller-owned transaction",
        )
    try:
        iso_res = await session.execute(text("SHOW transaction_isolation"))
        iso = iso_res.scalar_one_or_none()
        if iso is None or str(iso).strip().lower() != "read committed":
            raise KnowledgeTransactionError(
                KnowledgeFailureCode.ISOLATION_REJECTED,
                "Knowledge metadata persistence requires READ COMMITTED isolation",
            )

        role_res = await session.execute(
            text(
                "SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, "
                "rolinherit, rolreplication "
                "FROM pg_catalog.pg_roles WHERE rolname = current_user"
            )
        )
        row = role_res.first()
        if row is None:
            raise KnowledgeRuntimeRoleError(
                "Unable to verify runtime database role privileges"
            )
        (
            rolsuper,
            rolbypassrls,
            rolcreatedb,
            rolcreaterole,
            rolinherit,
            rolreplication,
        ) = (
            bool(row[0]),
            bool(row[1]),
            bool(row[2]),
            bool(row[3]),
            bool(row[4]),
            bool(row[5]),
        )
        if (
            rolsuper
            or rolbypassrls
            or rolcreatedb
            or rolcreaterole
            or rolinherit
            or rolreplication
        ):
            raise KnowledgeRuntimeRoleError(
                "Runtime database role must be non-superuser, NOBYPASSRLS, NOCREATEDB, NOCREATEROLE, NOINHERIT, NOREPLICATION"
            )
    except KnowledgePersistenceError:
        raise
    except Exception as exc:
        raise translate_kb_db_error(exc) from exc


async def bind_tenant_context(session: AsyncSession, tenant_id: UUID) -> UUID:
    """Bind transaction-local app.current_tenant_id with cross-tenant switch guard and readback."""
    trusted = _require_trusted_uuid(
        tenant_id,
        "tenant_id",
        missing_code=KnowledgeFailureCode.TENANT_CONTEXT_REQUIRED,
    )
    try:
        existing_raw = (
            await session.execute(
                text(
                    "SELECT NULLIF(pg_catalog.current_setting('app.current_tenant_id', true), '')"
                )
            )
        ).scalar_one_or_none()
        if existing_raw is not None:
            try:
                existing_uuid = UUID(str(existing_raw))
            except ValueError as exc:
                raise KnowledgeTenantError(
                    KnowledgeFailureCode.TENANT_CONTEXT_REQUIRED,
                    "Active transaction carries malformed tenant context",
                ) from exc
            if existing_uuid != trusted:
                raise KnowledgeTenantError(
                    KnowledgeFailureCode.TENANT_MISMATCH,
                    "Cross-tenant context rebinding inside one transaction is forbidden",
                )

        await session.execute(
            text("SELECT pg_catalog.set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(trusted)},
        )
        readback_raw = (
            await session.execute(
                text(
                    "SELECT NULLIF(pg_catalog.current_setting('app.current_tenant_id', true), '')"
                )
            )
        ).scalar_one_or_none()
        if readback_raw is None:
            raise KnowledgeTenantError(
                KnowledgeFailureCode.TENANT_CONTEXT_REQUIRED,
                "Failed to read back transaction-local tenant context",
            )
        try:
            readback_uuid = UUID(str(readback_raw))
        except ValueError as exc:
            raise KnowledgeTenantError(
                KnowledgeFailureCode.TENANT_CONTEXT_REQUIRED,
                "Readback tenant context is not a valid UUID",
            ) from exc
        if readback_uuid != trusted:
            raise KnowledgeTenantError(
                KnowledgeFailureCode.TENANT_MISMATCH,
                "Readback tenant context does not match trusted tenant_id",
            )
        return trusted
    except KnowledgePersistenceError:
        raise
    except Exception as exc:
        raise translate_kb_db_error(exc) from exc


async def acquire_tenant_xact_lock(session: AsyncSession, tenant_id: UUID) -> None:
    """Acquire the tenant-scoped two-integer transaction advisory lock before mutable reads/writes."""
    trusted = _require_trusted_uuid(
        tenant_id,
        "tenant_id",
        missing_code=KnowledgeFailureCode.TENANT_CONTEXT_REQUIRED,
    )
    try:
        await session.execute(
            text(
                "SELECT pg_catalog.pg_advisory_xact_lock("
                "pg_catalog.hashtext(:lock_ns), "
                "pg_catalog.hashtext(CAST(:tenant_id AS text)))"
            ),
            {"lock_ns": KB_TENANT_LOCK_NAMESPACE, "tenant_id": str(trusted)},
        )
    except KnowledgePersistenceError:
        raise
    except Exception as exc:
        raise translate_kb_db_error(exc) from exc


async def capture_db_clock(session: AsyncSession) -> datetime:
    """Capture authoritative PostgreSQL clock_timestamp() normalized to UTC."""
    try:
        raw = (
            await session.execute(text("SELECT pg_catalog.clock_timestamp()"))
        ).scalar_one()
        return _require_utc_datetime(raw, "clock_timestamp")
    except KnowledgePersistenceError:
        raise
    except Exception as exc:
        raise translate_kb_db_error(exc) from exc


async def set_generation_fencing_context(
    session: AsyncSession,
    *,
    expected_state_revision: int,
    expected_claim_token: UUID | None,
) -> None:
    """Set transaction-local CAS fencing GUCs required by generation/bridge guard triggers."""
    rev = _require_uint64_int(
        expected_state_revision, "expected_state_revision", minimum=0
    )
    tok_str = (
        ""
        if expected_claim_token is None
        else str(
            _require_trusted_uuid(
                expected_claim_token,
                "expected_claim_token",
                missing_code=KnowledgeFailureCode.INVALID_CONTRACT,
            )
        )
    )
    try:
        await session.execute(
            text(
                "SELECT pg_catalog.set_config('app.kb_expected_state_revision', :rev, true)"
            ),
            {"rev": str(rev)},
        )
        await session.execute(
            text(
                "SELECT pg_catalog.set_config('app.kb_expected_claim_token', :tok, true)"
            ),
            {"tok": tok_str},
        )
    except KnowledgePersistenceError:
        raise
    except Exception as exc:
        raise translate_kb_db_error(exc) from exc


# ============================================================================
# PRE-I/O RECEIPT, PROVENANCE & CONTRACT VALIDATORS
# ============================================================================


def validate_source_eligibility_receipt(
    *,
    receipt_bytes: bytes,
    receipt_sha256: str,
    contract: KnowledgeDocumentRevisionContract,
    knowledge_policy_fingerprint: str,
    reviewed_at: datetime,
    available_at: datetime,
    resolved_at: datetime | None,
    valid_from: datetime | None,
    valid_until: datetime | None,
) -> dict[str, Any]:
    """Validate canonical UTF-8 exact-16-key phase6-kb-source-eligibility/1.0 receipt."""
    if type(receipt_bytes) is not bytes or not (  # noqa: E721
        1 <= len(receipt_bytes) <= MAX_ELIGIBILITY_RECEIPT_BYTES
    ):
        raise KnowledgeProvenanceError(
            "eligibility_receipt_bytes must be 1..65536 raw UTF-8 bytes"
        )
    _require_sha256_hex(receipt_sha256, "eligibility_receipt_sha256")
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
                raise ValueError("Duplicate JSON key in eligibility receipt")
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

    if not isinstance(parsed, dict):
        raise KnowledgeProvenanceError(
            "Eligibility receipt must decode to a JSON object"
        )

    if frozenset(parsed.keys()) != SOURCE_ELIGIBILITY_RECEIPT_FIELDS:
        raise KnowledgeProvenanceError(
            "Eligibility receipt keys do not match phase6-kb-source-eligibility/1.0"
        )

    # Canonical serialization check (reject non-canonical whitespace / unsorted keys)
    canonical_bytes = json.dumps(
        parsed,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if canonical_bytes != receipt_bytes:
        raise KnowledgeProvenanceError(
            "Eligibility receipt bytes must be canonically encoded UTF-8 JSON"
        )

    if parsed["schema_version"] != SOURCE_ELIGIBILITY_RECEIPT_SCHEMA:
        raise KnowledgeProvenanceError(
            "Unsupported source eligibility receipt schema_version"
        )
    if parsed["tenant_id"] != str(contract.tenant_id):
        raise KnowledgeProvenanceError("Eligibility receipt tenant_id mismatch")
    if parsed["source_id"] != str(contract.source_id):
        raise KnowledgeProvenanceError("Eligibility receipt source_id mismatch")
    if parsed["document_revision_id"] != str(contract.document_revision_id):
        raise KnowledgeProvenanceError(
            "Eligibility receipt document_revision_id mismatch"
        )
    if parsed["source_revision"] != contract.source_revision:
        raise KnowledgeProvenanceError("Eligibility receipt source_revision mismatch")
    if parsed["content_sha256"] != contract.content_sha256:
        raise KnowledgeProvenanceError("Eligibility receipt content_sha256 mismatch")
    if parsed["knowledge_policy_fingerprint"] != knowledge_policy_fingerprint:
        raise KnowledgeProvenanceError(
            "Eligibility receipt knowledge_policy_fingerprint mismatch"
        )
    if parsed["redaction_policy_fingerprint"] != contract.redaction_policy_fingerprint:
        raise KnowledgeProvenanceError(
            "Eligibility receipt redaction_policy_fingerprint mismatch"
        )
    if (
        parsed["evidence_authority"]
        != EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value
    ):
        raise KnowledgeProvenanceError(
            "Eligibility receipt evidence_authority must be TIER_2_HISTORICAL_ANALOGY"
        )
    _require_sha256_hex(
        parsed["eligibility_evidence_sha256"], "eligibility_evidence_sha256"
    )

    if not _same_utc_instant(
        _parse_iso_utc(parsed["created_at_utc"], "created_at_utc"), contract.created_at
    ):
        raise KnowledgeProvenanceError("Eligibility receipt created_at_utc mismatch")
    if not _same_utc_instant(
        _parse_iso_utc(parsed["reviewed_at_utc"], "reviewed_at_utc"), reviewed_at
    ):
        raise KnowledgeProvenanceError("Eligibility receipt reviewed_at_utc mismatch")
    if not _same_utc_instant(
        _parse_iso_utc(parsed["available_at_utc"], "available_at_utc"), available_at
    ):
        raise KnowledgeProvenanceError("Eligibility receipt available_at_utc mismatch")

    for field_name, expected_dt in (
        ("resolved_at_utc", resolved_at),
        ("valid_from_utc", valid_from),
        ("valid_until_utc", valid_until),
    ):
        raw_val = parsed[field_name]
        if expected_dt is None:
            if raw_val is not None:
                raise KnowledgeProvenanceError(
                    f"Eligibility receipt {field_name} must be null"
                )
        else:
            if raw_val is None or not _same_utc_instant(
                _parse_iso_utc(raw_val, field_name), expected_dt
            ):
                raise KnowledgeProvenanceError(
                    f"Eligibility receipt {field_name} mismatch"
                )

    # Scan free-form identifier field only; all other 15 receipt fields are strictly
    # validated closed schemas, UUIDs, UTC timestamps, authority literal, or 64-hex digests
    # (passing raw 64-hex digests to encoded-carrier heuristics causes false positives).
    receipt_scan = scan_for_truth_canaries_and_fault_instructions(
        {"revision_tag": contract.source_revision},
        surface=RuntimeSurface.DOCUMENT_METADATA,
        allowed_top_level_keys=frozenset({"revision_tag"}),
        source_id=contract.source_id,
        document_revision_id=contract.document_revision_id,
        evidence_authority=EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY,
    )
    if receipt_scan.violation_records:
        raise KnowledgeContractValidationError(
            "Eligibility receipt failed truth-isolation screening"
        )

    return parsed


def _revalidate_source_contract(contract: object) -> KnowledgeSourceContract:
    if not isinstance(contract, KnowledgeSourceContract):
        raise KnowledgeContractValidationError("Expected KnowledgeSourceContract")
    try:
        wire = serialize_knowledge_contract(contract)
        revalidated = deserialize_knowledge_contract(wire, KnowledgeSourceContract)
    except Exception as exc:
        raise KnowledgeContractValidationError(
            "KnowledgeSourceContract failed canonical codec validation"
        ) from exc
    expected_id = derive_knowledge_source_id(
        revalidated.tenant_id,
        revalidated.source_type,
        revalidated.canonical_source_key,
    )
    if revalidated.source_id != expected_id:
        raise KnowledgeContractValidationError(
            "KnowledgeSourceContract source_id does not match canonical derivation"
        )
    if revalidated.is_deleted or revalidated.deleted_at is not None:
        raise KnowledgeContractValidationError(
            "New source admission must be active (is_deleted=False, deleted_at=None)"
        )
    return revalidated


def _revalidate_document_revision_contract(
    contract: object,
) -> KnowledgeDocumentRevisionContract:
    if not isinstance(contract, KnowledgeDocumentRevisionContract):
        raise KnowledgeContractValidationError(
            "Expected KnowledgeDocumentRevisionContract"
        )
    try:
        wire = serialize_knowledge_contract(contract)
        revalidated = deserialize_knowledge_contract(
            wire, KnowledgeDocumentRevisionContract
        )
    except Exception as exc:
        raise KnowledgeContractValidationError(
            "KnowledgeDocumentRevisionContract failed canonical codec validation"
        ) from exc
    expected_id = derive_document_revision_id(
        revalidated.source_id,
        revalidated.source_revision,
        revalidated.content_sha256,
        revalidated.redaction_policy_fingerprint,
    )
    if revalidated.document_revision_id != expected_id:
        raise KnowledgeContractValidationError(
            "KnowledgeDocumentRevisionContract document_revision_id does not match canonical derivation"
        )
    if not (1 <= revalidated.byte_length <= MAX_DOCUMENT_BYTES):
        raise KnowledgeContractValidationError(
            "Document revision byte_length exceeds approved policy limit"
        )
    return revalidated


def _revalidate_chunk_contract(contract: object) -> KnowledgeChunkContract:
    if not isinstance(contract, KnowledgeChunkContract):
        raise KnowledgeContractValidationError("Expected KnowledgeChunkContract")
    try:
        wire = serialize_knowledge_contract(contract)
        revalidated = deserialize_knowledge_contract(wire, KnowledgeChunkContract)
    except Exception as exc:
        raise KnowledgeContractValidationError(
            "KnowledgeChunkContract failed canonical codec validation"
        ) from exc
    if not (0 <= revalidated.chunk_index < MAX_CHUNKS_PER_DOCUMENT):
        raise KnowledgeContractValidationError(
            "Chunk index out of approved policy bounds"
        )
    if not (1 <= len(revalidated.chunk_text) <= MAX_CHUNK_CHARS):
        raise KnowledgeContractValidationError(
            "Chunk text exceeds approved character bound"
        )
    if len(revalidated.chunk_text.encode("utf-8")) > MAX_CHUNK_UTF8_BYTES:
        raise KnowledgeContractValidationError(
            "Chunk text exceeds approved UTF-8 byte bound"
        )
    if not (1 <= revalidated.token_count <= MAX_CHUNK_TOKENS):
        raise KnowledgeContractValidationError(
            "Chunk token_count out of approved policy bounds"
        )
    expected_sha = compute_chunk_text_sha256(revalidated.chunk_text)
    if revalidated.chunk_text_sha256 != expected_sha:
        raise KnowledgeContractValidationError(
            "Chunk chunk_text_sha256 mismatches chunk_text"
        )
    expected_id = derive_chunk_id(
        revalidated.document_revision_id,
        revalidated.chunk_policy_fingerprint,
        revalidated.chunk_index,
        revalidated.char_start,
        revalidated.char_end,
        revalidated.chunk_text_sha256,
    )
    if revalidated.chunk_id != expected_id:
        raise KnowledgeContractValidationError(
            "KnowledgeChunkContract chunk_id does not match canonical derivation"
        )
    return revalidated


def _build_doc_metadata(
    row: KBDocumentRevisionRecord,
) -> PersistedDocumentRevisionMetadata:
    contract = project_document_revision_record(row)
    return PersistedDocumentRevisionMetadata(
        contract=contract,
        raw_source_sha256=row.raw_source_sha256,
        knowledge_policy_fingerprint=row.knowledge_policy_fingerprint,
        sanitized_content_bytes=bytes(row.sanitized_content_bytes),
        reviewed_at=_require_utc_datetime(row.reviewed_at, "reviewed_at"),
        available_at=_require_utc_datetime(row.available_at, "available_at"),
        resolved_at=_require_optional_utc_datetime(row.resolved_at, "resolved_at"),
        valid_from=_require_optional_utc_datetime(row.valid_from, "valid_from"),
        valid_until=_require_optional_utc_datetime(row.valid_until, "valid_until"),
        eligibility_receipt_bytes=bytes(row.eligibility_receipt_bytes),
        eligibility_receipt_sha256=row.eligibility_receipt_sha256,
    )


def _build_generation_metadata(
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


def _build_membership_metadata(
    row: KBGenerationChunkRecord,
) -> PersistedGenerationChunkMetadata:
    return PersistedGenerationChunkMetadata(
        tenant_id=_to_stdlib_uuid(row.tenant_id, "tenant_id"),
        corpus_generation_id=_to_stdlib_uuid(
            row.corpus_generation_id, "corpus_generation_id"
        ),
        chunk_id=_to_stdlib_uuid(row.chunk_id, "chunk_id"),
        created_at=_require_utc_datetime(row.created_at, "created_at"),
        vector_indexed_at=_require_optional_utc_datetime(
            row.vector_indexed_at, "vector_indexed_at"
        ),
    )


# ============================================================================
# TENANT-ISOLATED KNOWLEDGE METADATA REPOSITORY
# ============================================================================


class KnowledgeMetadataRepository:
    """Caller-transaction-owned async repository for the 5 Phase 6 KB metadata tables."""

    def __init__(self, *, policy: KnowledgePolicyConfig | None = None) -> None:
        self._policy = (
            policy if policy is not None else default_knowledge_policy_config()
        )
        self._expected_knowledge_policy_fp = compute_knowledge_policy_fingerprint(
            self._policy
        )
        self._expected_redaction_policy_fp = compute_redaction_policy_fingerprint(
            self._policy
        )

    @property
    def policy(self) -> KnowledgePolicyConfig:
        return self._policy

    async def _enter_read_scope(self, session: AsyncSession, tenant_id: UUID) -> UUID:
        await verify_caller_transaction_and_runtime_role(session)
        return await bind_tenant_context(session, tenant_id)

    async def _enter_write_scope(self, session: AsyncSession, tenant_id: UUID) -> UUID:
        await verify_caller_transaction_and_runtime_role(session)
        trusted = await bind_tenant_context(session, tenant_id)
        await acquire_tenant_xact_lock(session, trusted)
        return trusted

    # ------------------------------------------------------------------
    # SOURCES: IDEMPOTENT ADMISSION & ONE-WAY SOFT DELETE
    # ------------------------------------------------------------------

    async def persist_source(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        request: PersistSourceInput,
    ) -> SourcePersistOutcome:
        """Persist or idempotently replay a tenant-scoped KBSourceRecord."""
        if not isinstance(request, PersistSourceInput):
            raise KnowledgeContractValidationError("Expected PersistSourceInput")

        # 1. Pre-I/O canonical contract validation & truth-isolation check
        contract = _revalidate_source_contract(request.contract)
        trusted = _require_trusted_uuid(
            tenant_id,
            "tenant_id",
            missing_code=KnowledgeFailureCode.TENANT_CONTEXT_REQUIRED,
        )
        if contract.tenant_id != trusted:
            raise KnowledgeTenantError(
                KnowledgeFailureCode.TENANT_MISMATCH,
                "Source contract tenant_id does not match trusted tenant context",
            )

        title_scan = scan_for_truth_canaries_and_fault_instructions(
            {
                "source_id": str(contract.source_id),
                "tenant_id": str(contract.tenant_id),
                "source_type": contract.source_type.value,
                "title": contract.title,
                "evidence_authority": EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value,
            },
            surface=RuntimeSurface.DOCUMENT_METADATA,
            allowed_top_level_keys=frozenset(
                {"source_id", "tenant_id", "source_type", "title", "evidence_authority"}
            ),
            source_id=contract.source_id,
            evidence_authority=EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY,
        )
        if title_scan.violation_records:
            raise KnowledgeContractValidationError(
                "Source title failed truth-isolation screening"
            )

        # 2. Enter write scope (verify tx/role -> bind tenant -> acquire xact lock)
        await self._enter_write_scope(session, trusted)

        try:
            with session.no_autoflush:
                existing = (
                    await session.execute(
                        select(KBSourceRecord).where(
                            KBSourceRecord.tenant_id == trusted,
                            KBSourceRecord.source_type == contract.source_type.value,
                            KBSourceRecord.canonical_source_key
                            == contract.canonical_source_key,
                        )
                    )
                ).scalar_one_or_none()
                if existing is None:
                    existing = (
                        await session.execute(
                            select(KBSourceRecord).where(
                                KBSourceRecord.tenant_id == trusted,
                                KBSourceRecord.source_id == contract.source_id,
                            )
                        )
                    ).scalar_one_or_none()

            if existing is not None:
                if existing.is_deleted:
                    raise KnowledgeSourceDeletedError(
                        "Cannot admit or replay a soft-deleted knowledge source"
                    )
                stored = project_source_record(existing)
                if (
                    stored.source_id == contract.source_id
                    and stored.tenant_id == contract.tenant_id
                    and stored.schema_version == contract.schema_version
                    and stored.source_type == contract.source_type
                    and stored.canonical_source_key == contract.canonical_source_key
                    and stored.title == contract.title
                    and _same_utc_instant(stored.created_at, contract.created_at)
                    and _same_utc_instant(stored.updated_at, contract.updated_at)
                ):
                    return SourcePersistOutcome(
                        disposition=PersistDisposition.REPLAYED,
                        contract=stored,
                    )
                raise KnowledgeIdentityConflictError(
                    "Existing active knowledge source conflicts with immutable metadata"
                )

            row = KBSourceRecord(
                tenant_id=contract.tenant_id,
                source_id=contract.source_id,
                schema_version=contract.schema_version,
                source_type=contract.source_type.value,
                canonical_source_key=contract.canonical_source_key,
                title=contract.title,
                is_deleted=False,
                deleted_at=None,
                created_at=contract.created_at,
                updated_at=contract.updated_at,
            )
            session.add(row)
            await session.flush()
            return SourcePersistOutcome(
                disposition=PersistDisposition.CREATED,
                contract=project_source_record(row),
            )
        except KnowledgePersistenceError:
            raise
        except KnowledgeContractError as exc:
            raise KnowledgeContractValidationError(
                "Persisted source failed contract projection"
            ) from exc
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc

    async def soft_delete_source(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        source_id: UUID,
    ) -> SourceSoftDeleteOutcome:
        """One-way soft delete of a tenant-owned source; retries are idempotent with zero writes."""
        trusted = _require_trusted_uuid(
            tenant_id,
            "tenant_id",
            missing_code=KnowledgeFailureCode.TENANT_CONTEXT_REQUIRED,
        )
        sid = _require_trusted_uuid(
            source_id,
            "source_id",
            missing_code=KnowledgeFailureCode.INVALID_CONTRACT,
        )
        await self._enter_write_scope(session, trusted)

        try:
            with session.no_autoflush:
                existing = (
                    await session.execute(
                        select(KBSourceRecord).where(
                            KBSourceRecord.tenant_id == trusted,
                            KBSourceRecord.source_id == sid,
                        )
                    )
                ).scalar_one_or_none()
            if existing is None:
                raise KnowledgeProvenanceError("Knowledge source not found for tenant")
            if existing.is_deleted:
                return SourceSoftDeleteOutcome(
                    disposition=PersistDisposition.ALREADY_DELETED,
                    contract=project_source_record(existing),
                )

            db_now = await capture_db_clock(session)
            created_utc = _require_utc_datetime(existing.created_at, "created_at")
            updated_utc = _require_utc_datetime(existing.updated_at, "updated_at")
            tombstone_at = max(created_utc, updated_utc, db_now)

            # Column-scoped UPDATE restricted strictly to granted deletion columns
            updated_sid = (
                await session.execute(
                    update(KBSourceRecord)
                    .where(
                        KBSourceRecord.tenant_id == trusted,
                        KBSourceRecord.source_id == sid,
                        KBSourceRecord.is_deleted.is_(False),
                    )
                    .values(
                        is_deleted=True,
                        deleted_at=tombstone_at,
                        updated_at=tombstone_at,
                    )
                    .returning(KBSourceRecord.source_id)
                )
            ).scalar_one_or_none()
            if updated_sid is None:
                raise KnowledgePersistenceError(
                    KnowledgeFailureCode.PERSISTENCE_FAILURE,
                    "Unexpected rowcount during source soft deletion",
                )
            await session.refresh(existing)
            return SourceSoftDeleteOutcome(
                disposition=PersistDisposition.UPDATED,
                contract=project_source_record(existing),
            )
        except KnowledgePersistenceError:
            raise
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc

    # ------------------------------------------------------------------
    # DOCUMENT REVISIONS: APPEND-ONLY IMMUTABLE ADMISSION & REPLAY
    # ------------------------------------------------------------------

    async def persist_document_revision(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        request: PersistDocumentRevisionInput,
    ) -> DocumentRevisionPersistOutcome:
        """Persist or idempotently replay an append-only KBDocumentRevisionRecord."""
        if not isinstance(request, PersistDocumentRevisionInput):
            raise KnowledgeContractValidationError(
                "Expected PersistDocumentRevisionInput"
            )

        # 1. Pre-I/O canonical contract, bytes, hash, redaction, truth-isolation & receipt validation
        contract = _revalidate_document_revision_contract(request.contract)
        trusted = _require_trusted_uuid(
            tenant_id,
            "tenant_id",
            missing_code=KnowledgeFailureCode.TENANT_CONTEXT_REQUIRED,
        )
        if contract.tenant_id != trusted:
            raise KnowledgeTenantError(
                KnowledgeFailureCode.TENANT_MISMATCH,
                "Document revision tenant_id does not match trusted tenant context",
            )

        raw_bytes = request.sanitized_content_bytes
        if type(raw_bytes) is not bytes or not (  # noqa: E721
            1 <= len(raw_bytes) <= MAX_DOCUMENT_BYTES
        ):
            raise KnowledgeContractValidationError(
                "sanitized_content_bytes must be 1..262144 bytes"
            )
        if len(raw_bytes) != contract.byte_length:
            raise KnowledgeContractValidationError(
                "sanitized_content_bytes length mismatches contract byte_length"
            )
        if compute_content_sha256(raw_bytes) != contract.content_sha256:
            raise KnowledgeContractValidationError(
                "sanitized_content_bytes SHA-256 mismatches contract content_sha256"
            )
        try:
            canonical_text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise KnowledgeContractValidationError(
                "sanitized_content_bytes is not valid UTF-8"
            ) from exc

        disp, _reason, screened_text = normalize_and_screen_source_text(
            canonical_text, self._policy
        )
        if (
            disp != RedactionDisposition.ACCEPT_CANONICAL_TEXT
            or screened_text != canonical_text
        ):
            raise KnowledgeContractValidationError(
                "Document text failed canonical normalization or safety screening"
            )

        raw_source_sha = _require_sha256_hex(
            request.raw_source_sha256, "raw_source_sha256"
        )
        kp_fp = _require_sha256_hex(
            request.knowledge_policy_fingerprint, "knowledge_policy_fingerprint"
        )

        reviewed_at = _require_utc_datetime(request.reviewed_at, "reviewed_at")
        available_at = _require_utc_datetime(request.available_at, "available_at")
        resolved_at = _require_optional_utc_datetime(request.resolved_at, "resolved_at")
        valid_from = _require_optional_utc_datetime(request.valid_from, "valid_from")
        valid_until = _require_optional_utc_datetime(request.valid_until, "valid_until")

        if not (contract.created_at <= reviewed_at <= available_at):
            raise KnowledgeProvenanceError(
                "Document revision timestamps violate created_at <= reviewed_at <= available_at"
            )
        if resolved_at is not None and not (
            contract.created_at <= resolved_at <= available_at
        ):
            raise KnowledgeProvenanceError(
                "Document revision resolved_at outside [created_at, available_at]"
            )
        if (valid_from is None) != (valid_until is None):
            raise KnowledgeProvenanceError(
                "Document revision valid_from and valid_until must both be set or both null"
            )
        if (
            valid_from is not None
            and valid_until is not None
            and valid_from > valid_until
        ):
            raise KnowledgeProvenanceError(
                "Document revision valid_from cannot exceed valid_until"
            )

        validate_source_eligibility_receipt(
            receipt_bytes=request.eligibility_receipt_bytes,
            receipt_sha256=request.eligibility_receipt_sha256,
            contract=contract,
            knowledge_policy_fingerprint=kp_fp,
            reviewed_at=reviewed_at,
            available_at=available_at,
            resolved_at=resolved_at,
            valid_from=valid_from,
            valid_until=valid_until,
        )

        # 2. Enter write scope & verify parent source active + source-type temporal rules
        await self._enter_write_scope(session, trusted)

        try:
            with session.no_autoflush:
                parent_source = (
                    await session.execute(
                        select(KBSourceRecord).where(
                            KBSourceRecord.tenant_id == trusted,
                            KBSourceRecord.source_id == contract.source_id,
                        )
                    )
                ).scalar_one_or_none()
            if parent_source is None:
                raise KnowledgeProvenanceError(
                    "Parent knowledge source not found for tenant"
                )
            if parent_source.is_deleted:
                raise KnowledgeSourceDeletedError(
                    "Cannot persist document revision for soft-deleted source"
                )

            # Closed runtime document truth-isolation guard (canaries, fault instructions, authority)
            runtime_doc_payload: dict[str, Any] = {
                "source_id": str(contract.source_id),
                "document_revision_id": str(contract.document_revision_id),
                "tenant_id": str(contract.tenant_id),
                "source_type": parent_source.source_type,
                "evidence_authority": EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value,
                "title": parent_source.title,
                "revision_tag": contract.source_revision,
                "created_at_utc": _format_utc_z(contract.created_at),
                "reviewed_at_utc": _format_utc_z(reviewed_at),
                "available_at_utc": _format_utc_z(available_at),
                "canonical_text": canonical_text,
                "canonical_sanitized_sha256": contract.content_sha256,
                "canonical_byte_size": contract.byte_length,
            }
            if resolved_at is not None:
                runtime_doc_payload["resolved_at_utc"] = _format_utc_z(resolved_at)
            if valid_from is not None and valid_until is not None:
                runtime_doc_payload["valid_from_utc"] = _format_utc_z(valid_from)
                runtime_doc_payload["valid_until_utc"] = _format_utc_z(valid_until)
            try:
                assert_clean_runtime_document(
                    runtime_doc_payload, require_historical_authority=True
                )
            except TruthIsolationViolation as exc:
                raise KnowledgeContractValidationError(
                    "Document failed truth-isolation canary or safety guard"
                ) from exc

            # Source-type temporal eligibility (F45)
            db_now = await capture_db_clock(session)
            if available_at > db_now:
                raise KnowledgeProvenanceError(
                    "Document revision available_at cannot be in the future"
                )
            if (
                parent_source.source_type
                == KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM.value
            ):
                if resolved_at is None:
                    raise KnowledgeProvenanceError(
                        "local_incident_postmortem requires non-null resolved_at"
                    )
            if parent_source.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK.value:
                if valid_from is None or valid_until is None:
                    raise KnowledgeProvenanceError(
                        "reviewed_runbook requires valid_from and valid_until"
                    )
                if not (valid_from <= available_at <= valid_until):
                    raise KnowledgeProvenanceError(
                        "reviewed_runbook available_at is outside [valid_from, valid_until]"
                    )
                if (available_at - reviewed_at) > timedelta(
                    days=MAX_RUNBOOK_REVIEW_AGE_DAYS
                ):
                    raise KnowledgeProvenanceError(
                        "reviewed_runbook review age exceeds 365-day policy limit"
                    )

            with session.no_autoflush:
                existing = (
                    await session.execute(
                        select(KBDocumentRevisionRecord).where(
                            KBDocumentRevisionRecord.tenant_id == trusted,
                            KBDocumentRevisionRecord.source_id == contract.source_id,
                            KBDocumentRevisionRecord.source_revision
                            == contract.source_revision,
                        )
                    )
                ).scalar_one_or_none()
                if existing is None:
                    existing = (
                        await session.execute(
                            select(KBDocumentRevisionRecord).where(
                                KBDocumentRevisionRecord.tenant_id == trusted,
                                KBDocumentRevisionRecord.document_revision_id
                                == contract.document_revision_id,
                            )
                        )
                    ).scalar_one_or_none()

            if existing is not None:
                stored = _build_doc_metadata(existing)
                if (
                    stored.contract.document_revision_id
                    == contract.document_revision_id
                    and stored.contract.tenant_id == contract.tenant_id
                    and stored.contract.source_id == contract.source_id
                    and stored.contract.schema_version == contract.schema_version
                    and stored.contract.source_revision == contract.source_revision
                    and stored.contract.content_sha256 == contract.content_sha256
                    and stored.raw_source_sha256 == raw_source_sha
                    and stored.contract.redaction_policy_fingerprint
                    == contract.redaction_policy_fingerprint
                    and stored.knowledge_policy_fingerprint == kp_fp
                    and stored.contract.byte_length == contract.byte_length
                    and stored.sanitized_content_bytes == raw_bytes
                    and stored.contract.tokenizer_revision
                    == contract.tokenizer_revision
                    and _same_utc_instant(
                        stored.contract.created_at, contract.created_at
                    )
                    and _same_utc_instant(stored.reviewed_at, reviewed_at)
                    and _same_utc_instant(stored.available_at, available_at)
                    and _same_utc_instant(stored.resolved_at, resolved_at)
                    and _same_utc_instant(stored.valid_from, valid_from)
                    and _same_utc_instant(stored.valid_until, valid_until)
                    and stored.eligibility_receipt_bytes
                    == request.eligibility_receipt_bytes
                    and stored.eligibility_receipt_sha256
                    == request.eligibility_receipt_sha256
                ):
                    return DocumentRevisionPersistOutcome(
                        disposition=PersistDisposition.REPLAYED,
                        metadata=stored,
                    )
                raise KnowledgeIdentityConflictError(
                    "Existing immutable document revision conflicts with request metadata or content"
                )

            # Active policy pin enforcement for new admissions (after existing-row conflict check)
            if kp_fp != self._expected_knowledge_policy_fp:
                raise KnowledgeProvenanceError(
                    "knowledge_policy_fingerprint does not match active approved policy"
                )
            if (
                contract.redaction_policy_fingerprint
                != self._expected_redaction_policy_fp
            ):
                raise KnowledgeProvenanceError(
                    "redaction_policy_fingerprint does not match active approved policy"
                )
            if contract.tokenizer_revision != self._policy.chunking.tokenizer_revision:
                raise KnowledgeProvenanceError(
                    "tokenizer_revision does not match active approved policy"
                )

            row = KBDocumentRevisionRecord(
                tenant_id=contract.tenant_id,
                document_revision_id=contract.document_revision_id,
                source_id=contract.source_id,
                schema_version=contract.schema_version,
                source_revision=contract.source_revision,
                content_sha256=contract.content_sha256,
                raw_source_sha256=raw_source_sha,
                redaction_policy_fingerprint=contract.redaction_policy_fingerprint,
                knowledge_policy_fingerprint=kp_fp,
                byte_length=contract.byte_length,
                sanitized_content_bytes=raw_bytes,
                tokenizer_revision=contract.tokenizer_revision,
                created_at=contract.created_at,
                reviewed_at=reviewed_at,
                available_at=available_at,
                resolved_at=resolved_at,
                valid_from=valid_from,
                valid_until=valid_until,
                eligibility_receipt_bytes=request.eligibility_receipt_bytes,
                eligibility_receipt_sha256=request.eligibility_receipt_sha256,
            )
            session.add(row)
            await session.flush()
            return DocumentRevisionPersistOutcome(
                disposition=PersistDisposition.CREATED,
                metadata=_build_doc_metadata(row),
            )
        except KnowledgePersistenceError:
            raise
        except KnowledgeBindingError as exc:
            raise KnowledgeProvenanceError(
                "Persisted document revision failed cryptographic binding verification"
            ) from exc
        except KnowledgeContractError as exc:
            raise KnowledgeContractValidationError(
                "Persisted document revision failed contract validation"
            ) from exc
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc

    # ------------------------------------------------------------------
    # CHUNKS: APPEND-ONLY IMMUTABLE ADMISSION, SLICE CHECK & REPLAY
    # ------------------------------------------------------------------

    async def persist_chunk(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        request: PersistChunkInput,
    ) -> ChunkPersistOutcome:
        """Persist or idempotently replay an append-only KBChunkRecord."""
        if not isinstance(request, PersistChunkInput):
            raise KnowledgeContractValidationError("Expected PersistChunkInput")

        contract = _revalidate_chunk_contract(request.contract)
        trusted = _require_trusted_uuid(
            tenant_id,
            "tenant_id",
            missing_code=KnowledgeFailureCode.TENANT_CONTEXT_REQUIRED,
        )
        if contract.tenant_id != trusted:
            raise KnowledgeTenantError(
                KnowledgeFailureCode.TENANT_MISMATCH,
                "Chunk contract tenant_id does not match trusted tenant context",
            )

        disp, _reason, screened = normalize_and_screen_source_text(
            contract.chunk_text, self._policy
        )
        if (
            disp != RedactionDisposition.ACCEPT_CANONICAL_TEXT
            or screened != contract.chunk_text
        ):
            raise KnowledgeContractValidationError(
                "Chunk text failed canonical normalization or safety screening"
            )
        chunk_scan = scan_for_truth_canaries_and_fault_instructions(
            {"canonical_text": contract.chunk_text},
            surface=RuntimeSurface.DOCUMENT_TEXT,
            allowed_top_level_keys=frozenset({"canonical_text"}),
            source_id=contract.source_id,
            document_revision_id=contract.document_revision_id,
            evidence_authority=EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY,
        )
        if chunk_scan.violation_records:
            raise KnowledgeContractValidationError(
                "Chunk text failed truth-isolation screening"
            )
        if contract.section_path is not None:
            sp_disp, _sp_reason, sp_screened = normalize_and_screen_source_text(
                contract.section_path, self._policy
            )
            if (
                sp_disp != RedactionDisposition.ACCEPT_CANONICAL_TEXT
                or sp_screened != contract.section_path
            ):
                raise KnowledgeContractValidationError(
                    "Chunk section_path failed canonical normalization or safety screening"
                )
            sp_scan = scan_for_truth_canaries_and_fault_instructions(
                {"section_path": contract.section_path},
                surface=RuntimeSurface.DOCUMENT_METADATA,
                allowed_top_level_keys=frozenset({"section_path"}),
                source_id=contract.source_id,
                document_revision_id=contract.document_revision_id,
                evidence_authority=EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY,
            )
            if sp_scan.violation_records:
                raise KnowledgeContractValidationError(
                    "Chunk section_path failed truth-isolation screening"
                )

        await self._enter_write_scope(session, trusted)

        try:
            with session.no_autoflush:
                parent_doc = (
                    await session.execute(
                        select(KBDocumentRevisionRecord).where(
                            KBDocumentRevisionRecord.tenant_id == trusted,
                            KBDocumentRevisionRecord.document_revision_id
                            == contract.document_revision_id,
                        )
                    )
                ).scalar_one_or_none()
            if parent_doc is None:
                raise KnowledgeProvenanceError(
                    "Parent document revision not found for tenant"
                )
            with session.no_autoflush:
                parent_source = (
                    await session.execute(
                        select(KBSourceRecord).where(
                            KBSourceRecord.tenant_id == trusted,
                            KBSourceRecord.source_id == parent_doc.source_id,
                        )
                    )
                ).scalar_one_or_none()
            if parent_source is None:
                raise KnowledgeProvenanceError(
                    "Parent knowledge source not found for tenant"
                )
            if parent_source.is_deleted:
                raise KnowledgeSourceDeletedError(
                    "Cannot persist chunk for soft-deleted source"
                )
            if _to_stdlib_uuid(parent_doc.source_id, "source_id") != contract.source_id:
                raise KnowledgeProvenanceError(
                    "Chunk source_id does not match parent document revision source_id"
                )
            if parent_doc.tokenizer_revision != contract.tokenizer_revision:
                raise KnowledgeProvenanceError(
                    "Chunk tokenizer_revision does not match parent document revision"
                )

            parent_text = bytes(parent_doc.sanitized_content_bytes).decode(
                "utf-8", errors="strict"
            )
            if (
                contract.char_start < 0
                or contract.char_end <= contract.char_start
                or contract.char_end > len(parent_text)
                or parent_text[contract.char_start : contract.char_end]
                != contract.chunk_text
            ):
                raise KnowledgeProvenanceError(
                    "Chunk coordinates do not match exact parent document Unicode codepoint slice"
                )

            with session.no_autoflush:
                existing = (
                    await session.execute(
                        select(KBChunkRecord).where(
                            KBChunkRecord.tenant_id == trusted,
                            KBChunkRecord.document_revision_id
                            == contract.document_revision_id,
                            KBChunkRecord.chunk_policy_fingerprint
                            == contract.chunk_policy_fingerprint,
                            KBChunkRecord.chunk_index == contract.chunk_index,
                        )
                    )
                ).scalar_one_or_none()
                if existing is None:
                    existing = (
                        await session.execute(
                            select(KBChunkRecord).where(
                                KBChunkRecord.tenant_id == trusted,
                                KBChunkRecord.chunk_id == contract.chunk_id,
                            )
                        )
                    ).scalar_one_or_none()

            if existing is not None:
                stored = project_chunk_record(existing, document_revision=parent_doc)
                if (
                    stored.chunk_id == contract.chunk_id
                    and stored.tenant_id == contract.tenant_id
                    and stored.source_id == contract.source_id
                    and stored.document_revision_id == contract.document_revision_id
                    and stored.schema_version == contract.schema_version
                    and stored.chunk_policy_fingerprint
                    == contract.chunk_policy_fingerprint
                    and stored.chunk_index == contract.chunk_index
                    and stored.char_start == contract.char_start
                    and stored.char_end == contract.char_end
                    and stored.section_path == contract.section_path
                    and stored.token_count == contract.token_count
                    and stored.tokenizer_revision == contract.tokenizer_revision
                    and stored.embedding_revision == contract.embedding_revision
                    and stored.chunk_text == contract.chunk_text
                    and stored.chunk_text_sha256 == contract.chunk_text_sha256
                ):
                    return ChunkPersistOutcome(
                        disposition=PersistDisposition.REPLAYED,
                        contract=stored,
                    )
                raise KnowledgeIdentityConflictError(
                    "Existing immutable chunk conflicts with request text, offsets, or metadata"
                )

            row = KBChunkRecord(
                tenant_id=contract.tenant_id,
                chunk_id=contract.chunk_id,
                document_revision_id=contract.document_revision_id,
                schema_version=contract.schema_version,
                chunk_policy_fingerprint=contract.chunk_policy_fingerprint,
                chunk_index=contract.chunk_index,
                char_start=contract.char_start,
                char_end=contract.char_end,
                section_path=contract.section_path,
                token_count=contract.token_count,
                tokenizer_revision=contract.tokenizer_revision,
                embedding_revision=contract.embedding_revision,
                chunk_text=contract.chunk_text,
                chunk_text_sha256=contract.chunk_text_sha256,
            )
            session.add(row)
            await session.flush()
            return ChunkPersistOutcome(
                disposition=PersistDisposition.CREATED,
                contract=project_chunk_record(row, document_revision=parent_doc),
            )
        except KnowledgePersistenceError:
            raise
        except KnowledgeBindingError as exc:
            raise KnowledgeProvenanceError(
                "Persisted chunk failed provenance binding verification"
            ) from exc
        except KnowledgeContractError as exc:
            raise KnowledgeContractValidationError(
                "Persisted chunk failed contract validation"
            ) from exc
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc

    # ------------------------------------------------------------------
    # GENERATION MEMBERSHIP BRIDGE: APPEND-ONLY STAGING ADMISSION
    # ------------------------------------------------------------------

    async def persist_generation_chunk(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        request: StageGenerationChunkInput,
    ) -> GenerationChunkPersistOutcome:
        """Insert or idempotently replay a STAGING generation membership bridge row."""
        if not isinstance(request, StageGenerationChunkInput):
            raise KnowledgeContractValidationError("Expected StageGenerationChunkInput")
        trusted = _require_trusted_uuid(
            tenant_id,
            "tenant_id",
            missing_code=KnowledgeFailureCode.TENANT_CONTEXT_REQUIRED,
        )
        gen_id = _require_trusted_uuid(
            request.corpus_generation_id,
            "corpus_generation_id",
            missing_code=KnowledgeFailureCode.INVALID_CONTRACT,
        )
        chunk_id = _require_trusted_uuid(
            request.chunk_id,
            "chunk_id",
            missing_code=KnowledgeFailureCode.INVALID_CONTRACT,
        )
        claim_tok = _require_trusted_uuid(
            request.expected_claim_token,
            "expected_claim_token",
            missing_code=KnowledgeFailureCode.INVALID_CONTRACT,
        )
        exp_rev = _require_uint64_int(
            request.expected_state_revision, "expected_state_revision", minimum=0
        )
        created_at = _require_utc_datetime(request.created_at, "created_at")

        await self._enter_write_scope(session, trusted)

        try:
            with session.no_autoflush:
                gen_row = (
                    await session.execute(
                        select(KBCorpusGenerationRecord).where(
                            KBCorpusGenerationRecord.tenant_id == trusted,
                            KBCorpusGenerationRecord.corpus_generation_id == gen_id,
                        )
                    )
                ).scalar_one_or_none()
            if gen_row is None:
                raise KnowledgeManifestConflictError(
                    "Target corpus generation not found for tenant"
                )
            if gen_row.state != "STAGING":
                raise KnowledgeLifecycleError(
                    KnowledgeFailureCode.INVALID_TRANSITION,
                    "Generation membership inserts are only permitted while generation is STAGING",
                )

            db_now = await capture_db_clock(session)
            stored_rev = _decimal_to_uint64(
                gen_row.state_revision, "state_revision", minimum=0
            )
            stored_tok = _to_optional_stdlib_uuid(gen_row.claim_token, "claim_token")
            stored_exp = _require_optional_utc_datetime(
                gen_row.claim_expires_at, "claim_expires_at"
            )
            if (
                stored_rev != exp_rev
                or stored_tok != claim_tok
                or stored_exp is None
                or db_now >= stored_exp
            ):
                raise KnowledgeClaimLostError(
                    "Generation claim token, revision, or lease expired before membership insert"
                )

            eligible_chunks = tuple(
                _to_stdlib_uuid(u, "eligible_chunk_ids")
                for u in gen_row.eligible_chunk_ids
            )
            if chunk_id not in eligible_chunks:
                raise KnowledgeManifestConflictError(
                    "Chunk is not part of generation pinned eligible_chunk_ids"
                )

            with session.no_autoflush:
                existing = (
                    await session.execute(
                        select(KBGenerationChunkRecord).where(
                            KBGenerationChunkRecord.tenant_id == trusted,
                            KBGenerationChunkRecord.corpus_generation_id == gen_id,
                            KBGenerationChunkRecord.chunk_id == chunk_id,
                        )
                    )
                ).scalar_one_or_none()
            if existing is not None:
                return GenerationChunkPersistOutcome(
                    disposition=PersistDisposition.REPLAYED,
                    membership=_build_membership_metadata(existing),
                )

            await set_generation_fencing_context(
                session,
                expected_state_revision=exp_rev,
                expected_claim_token=claim_tok,
            )
            row = KBGenerationChunkRecord(
                tenant_id=trusted,
                corpus_generation_id=gen_id,
                chunk_id=chunk_id,
                created_at=created_at,
                vector_indexed_at=None,
            )
            session.add(row)
            await session.flush()
            return GenerationChunkPersistOutcome(
                disposition=PersistDisposition.CREATED,
                membership=_build_membership_metadata(row),
            )
        except KnowledgePersistenceError:
            raise
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc

    # ------------------------------------------------------------------
    # TENANT-ISOLATED READS & ACTIVE CITATION RECONSTRUCTION
    # ------------------------------------------------------------------

    async def get_source(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        source_id: UUID,
    ) -> KnowledgeSourceContract | None:
        trusted = await self._enter_read_scope(session, tenant_id)
        sid = _require_trusted_uuid(
            source_id, "source_id", missing_code=KnowledgeFailureCode.INVALID_CONTRACT
        )
        try:
            row = (
                await session.execute(
                    select(KBSourceRecord).where(
                        KBSourceRecord.tenant_id == trusted,
                        KBSourceRecord.source_id == sid,
                    )
                )
            ).scalar_one_or_none()
            return None if row is None else project_source_record(row)
        except KnowledgePersistenceError:
            raise
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc

    async def get_source_by_natural_key(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        source_type: KnowledgeSourceType,
        canonical_source_key: str,
    ) -> KnowledgeSourceContract | None:
        trusted = await self._enter_read_scope(session, tenant_id)
        if not isinstance(source_type, KnowledgeSourceType):
            raise KnowledgeContractValidationError("Expected KnowledgeSourceType")
        if type(canonical_source_key) is not str or not canonical_source_key:  # noqa: E721
            raise KnowledgeContractValidationError(
                "canonical_source_key must be non-empty str"
            )
        try:
            row = (
                await session.execute(
                    select(KBSourceRecord).where(
                        KBSourceRecord.tenant_id == trusted,
                        KBSourceRecord.source_type == source_type.value,
                        KBSourceRecord.canonical_source_key == canonical_source_key,
                    )
                )
            ).scalar_one_or_none()
            return None if row is None else project_source_record(row)
        except KnowledgePersistenceError:
            raise
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc

    async def get_document_revision(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        document_revision_id: UUID,
    ) -> PersistedDocumentRevisionMetadata | None:
        trusted = await self._enter_read_scope(session, tenant_id)
        doc_id = _require_trusted_uuid(
            document_revision_id,
            "document_revision_id",
            missing_code=KnowledgeFailureCode.INVALID_CONTRACT,
        )
        try:
            row = (
                await session.execute(
                    select(KBDocumentRevisionRecord).where(
                        KBDocumentRevisionRecord.tenant_id == trusted,
                        KBDocumentRevisionRecord.document_revision_id == doc_id,
                    )
                )
            ).scalar_one_or_none()
            return None if row is None else _build_doc_metadata(row)
        except KnowledgePersistenceError:
            raise
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc

    async def get_chunk(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        chunk_id: UUID,
    ) -> KnowledgeChunkContract | None:
        trusted = await self._enter_read_scope(session, tenant_id)
        cid = _require_trusted_uuid(
            chunk_id, "chunk_id", missing_code=KnowledgeFailureCode.INVALID_CONTRACT
        )
        try:
            row = (
                await session.execute(
                    select(KBChunkRecord).where(
                        KBChunkRecord.tenant_id == trusted,
                        KBChunkRecord.chunk_id == cid,
                    )
                )
            ).scalar_one_or_none()
            if row is None:
                return None
            doc_row = (
                await session.execute(
                    select(KBDocumentRevisionRecord).where(
                        KBDocumentRevisionRecord.tenant_id == trusted,
                        KBDocumentRevisionRecord.document_revision_id
                        == row.document_revision_id,
                    )
                )
            ).scalar_one_or_none()
            if doc_row is None:
                raise KnowledgeProvenanceError(
                    "Parent document revision missing for persisted chunk"
                )
            return project_chunk_record(row, document_revision=doc_row)
        except KnowledgePersistenceError:
            raise
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc

    async def list_chunks_for_document(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        document_revision_id: UUID,
        chunk_policy_fingerprint: str | None = None,
    ) -> tuple[KnowledgeChunkContract, ...]:
        trusted = await self._enter_read_scope(session, tenant_id)
        doc_id = _require_trusted_uuid(
            document_revision_id,
            "document_revision_id",
            missing_code=KnowledgeFailureCode.INVALID_CONTRACT,
        )
        if chunk_policy_fingerprint is not None:
            _require_sha256_hex(chunk_policy_fingerprint, "chunk_policy_fingerprint")
        try:
            doc_row = (
                await session.execute(
                    select(KBDocumentRevisionRecord).where(
                        KBDocumentRevisionRecord.tenant_id == trusted,
                        KBDocumentRevisionRecord.document_revision_id == doc_id,
                    )
                )
            ).scalar_one_or_none()
            if doc_row is None:
                return ()
            stmt = select(KBChunkRecord).where(
                KBChunkRecord.tenant_id == trusted,
                KBChunkRecord.document_revision_id == doc_id,
            )
            if chunk_policy_fingerprint is not None:
                stmt = stmt.where(
                    KBChunkRecord.chunk_policy_fingerprint == chunk_policy_fingerprint
                )
            stmt = stmt.order_by(
                KBChunkRecord.chunk_policy_fingerprint.asc(),
                KBChunkRecord.chunk_index.asc(),
            )
            rows = (await session.execute(stmt)).scalars().all()
            return tuple(
                project_chunk_record(r, document_revision=doc_row) for r in rows
            )
        except KnowledgePersistenceError:
            raise
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc

    async def list_generation_chunk_ids(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
    ) -> tuple[UUID, ...]:
        trusted = await self._enter_read_scope(session, tenant_id)
        gen_id = _require_trusted_uuid(
            corpus_generation_id,
            "corpus_generation_id",
            missing_code=KnowledgeFailureCode.INVALID_CONTRACT,
        )
        try:
            rows = (
                (
                    await session.execute(
                        select(KBGenerationChunkRecord.chunk_id)
                        .where(
                            KBGenerationChunkRecord.tenant_id == trusted,
                            KBGenerationChunkRecord.corpus_generation_id == gen_id,
                        )
                        .order_by(text("chunk_id::text ASC"))
                    )
                )
                .scalars()
                .all()
            )
            return tuple(_to_stdlib_uuid(u, "chunk_id") for u in rows)
        except KnowledgePersistenceError:
            raise
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc

    async def get_active_generation(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
    ) -> PersistedCorpusGenerationMetadata | None:
        trusted = await self._enter_read_scope(session, tenant_id)
        try:
            row = (
                await session.execute(
                    select(KBCorpusGenerationRecord).where(
                        KBCorpusGenerationRecord.tenant_id == trusted,
                        KBCorpusGenerationRecord.state == "ACTIVE",
                    )
                )
            ).scalar_one_or_none()
            return None if row is None else _build_generation_metadata(row)
        except KnowledgePersistenceError:
            raise
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc

    async def reconstruct_active_citation(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        corpus_generation_id: UUID,
        chunk_id: UUID,
        excerpt: str,
        as_of: datetime | None = None,
    ) -> KnowledgeCitationContract:
        """Reconstruct and cryptographically bind a citation from an ACTIVE tenant generation."""
        trusted = await self._enter_read_scope(session, tenant_id)
        gen_id = _require_trusted_uuid(
            corpus_generation_id,
            "corpus_generation_id",
            missing_code=KnowledgeFailureCode.INVALID_CONTRACT,
        )
        cid = _require_trusted_uuid(
            chunk_id,
            "chunk_id",
            missing_code=KnowledgeFailureCode.INVALID_CONTRACT,
        )
        if type(excerpt) is not str or not excerpt.strip():  # noqa: E721
            raise KnowledgeProvenanceError(
                "Citation excerpt must be a non-empty string"
            )
        use_time = (
            await capture_db_clock(session)
            if as_of is None
            else _require_utc_datetime(as_of, "as_of")
        )
        if not math.isfinite(use_time.timestamp()):
            raise KnowledgeProvenanceError("Invalid citation use_time")

        try:
            gen_row = (
                await session.execute(
                    select(KBCorpusGenerationRecord).where(
                        KBCorpusGenerationRecord.tenant_id == trusted,
                        KBCorpusGenerationRecord.corpus_generation_id == gen_id,
                    )
                )
            ).scalar_one_or_none()
            if gen_row is None:
                raise KnowledgeProvenanceError("Corpus generation not found for tenant")
            if gen_row.state != "ACTIVE":
                raise KnowledgeLifecycleError(
                    KnowledgeFailureCode.STALE_GENERATION,
                    "Non-ACTIVE corpus generation cannot authorize a current citation",
                )

            mem_row = (
                await session.execute(
                    select(KBGenerationChunkRecord).where(
                        KBGenerationChunkRecord.tenant_id == trusted,
                        KBGenerationChunkRecord.corpus_generation_id == gen_id,
                        KBGenerationChunkRecord.chunk_id == cid,
                    )
                )
            ).scalar_one_or_none()
            if mem_row is None:
                raise KnowledgeProvenanceError(
                    "Chunk is not a member of the active corpus generation"
                )

            chunk_row = (
                await session.execute(
                    select(KBChunkRecord).where(
                        KBChunkRecord.tenant_id == trusted,
                        KBChunkRecord.chunk_id == cid,
                    )
                )
            ).scalar_one_or_none()
            if chunk_row is None:
                raise KnowledgeProvenanceError("Chunk not found for tenant")

            doc_row = (
                await session.execute(
                    select(KBDocumentRevisionRecord).where(
                        KBDocumentRevisionRecord.tenant_id == trusted,
                        KBDocumentRevisionRecord.document_revision_id
                        == chunk_row.document_revision_id,
                    )
                )
            ).scalar_one_or_none()
            if doc_row is None:
                raise KnowledgeProvenanceError("Parent document revision not found")

            source_row = (
                await session.execute(
                    select(KBSourceRecord).where(
                        KBSourceRecord.tenant_id == trusted,
                        KBSourceRecord.source_id == doc_row.source_id,
                    )
                )
            ).scalar_one_or_none()
            if source_row is None:
                raise KnowledgeProvenanceError("Parent knowledge source not found")
            if source_row.is_deleted:
                raise KnowledgeSourceDeletedError(
                    "Soft-deleted knowledge source cannot authorize a current citation"
                )

            # Use-time temporal freshness & runbook validity recheck
            available_at = _require_utc_datetime(doc_row.available_at, "available_at")
            if available_at > use_time:
                raise KnowledgeProvenanceError(
                    "Document revision is not yet available at citation use time"
                )
            if source_row.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK.value:
                vf = _require_optional_utc_datetime(doc_row.valid_from, "valid_from")
                vu = _require_optional_utc_datetime(doc_row.valid_until, "valid_until")
                rev_at = _require_utc_datetime(doc_row.reviewed_at, "reviewed_at")
                if vf is None or vu is None or not (vf <= use_time <= vu):
                    raise KnowledgeProvenanceError(
                        "Reviewed runbook validity window expired at citation use time"
                    )
                if (use_time - rev_at) > timedelta(days=MAX_RUNBOOK_REVIEW_AGE_DAYS):
                    raise KnowledgeProvenanceError(
                        "Reviewed runbook exceeds 365-day review age at citation use time"
                    )

            citation = reconstruct_citation_from_records(
                source=source_row,
                document_revision=doc_row,
                chunk=chunk_row,
                corpus_generation=gen_row,
                membership=mem_row,
                excerpt=excerpt,
            )
            # Re-verify native citation binding explicitly (preserves KnowledgeBindingError cause)
            verify_citation_binding(
                citation,
                source=project_source_record(source_row),
                document_revision=project_document_revision_record(doc_row),
                chunk=project_chunk_record(chunk_row, document_revision=doc_row),
                corpus_generation=project_corpus_generation_record(gen_row),
            )
            return citation
        except KnowledgePersistenceError:
            raise
        except KnowledgeBindingError as exc:
            raise KnowledgeProvenanceError(
                "Citation failed cryptographic provenance binding verification"
            ) from exc
        except KnowledgeContractError as exc:
            raise KnowledgeProvenanceError(
                "Citation failed contract validation"
            ) from exc
        except Exception as exc:
            raise translate_kb_db_error(exc) from exc
