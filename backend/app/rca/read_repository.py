"""Strictly read-only caller-session-owned async repository for Phase 5 RCA reads.

Implements Task 5.10-RQ1 against approved Task 5.10-A1-R1 (`D510-01`..`D510-16`):
1. Caller-session-owned: requires an active caller transaction and NEVER begins,
   begins nested savepoints, flushes, commits, or rolls back transactions.
2. Strictly read-only (`D510-12` / `BLOCKING-01` startup order):
   (a) ``SET TRANSACTION READ ONLY`` as the first statement before any query;
   (b) ``SHOW transaction_read_only == 'on'`` readback verification;
   (c) ``verify_runtime_role_and_isolation(session)`` (``READ COMMITTED``,
       non-superuser, ``NOBYPASSRLS``);
   (d) ``SET LOCAL app.current_tenant_id = <trusted_tenant_id>`` + readback;
   (e) explicit SQL ``environment = <trusted_environment>`` predicates on every
       read query plus post-decode tenant/environment/integrity verification.
3. Queries ONLY the six approved read tables (``incidents``,
   ``incident_publication_intents``, ``rca_analyses``, ``rca_analysis_results``,
   ``rca_analysis_supersessions``, ``rca_incident_targets``). Never touches
   ``rca_requests``, ``rca_run_attempts``, or ``rca_context_snapshots``, and
   executes zero writes or row locks (``FOR UPDATE``).
4. Atomic MVCC-snapshot queries: every read method executes a single SQL
   ``SELECT`` statement so concurrent writers under ``READ COMMITTED`` cannot
   produce a torn or unlabeled mixture of revisions or generations.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Protocol, runtime_checkable
from uuid import UUID

from sqlalchemy import and_, desc, func, literal, or_, select, text
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.correlation.blast_radius import BlastRadiusLimitError
from app.correlation.models import MAX_UINT64
from app.models.incident import (
    IncidentPublicationIntentRecord,
    IncidentRecord,
)
from app.models.rca import (
    RCAAnalysisRecord,
    RCAAnalysisResultRecord,
    RCAAnalysisSupersessionRecord,
    RCAIncidentTargetRecord,
)
from app.rca.config import contains_unsafe_rca_text
from app.rca.errors import RCALimitError
from app.rca.identity import compute_result_fingerprint, derive_analysis_id
from app.rca.models import (
    AnalysisStatus,
    RCAAnalysis,
    RCAAnalysisIdentity,
    RCAInput,
)
from app.rca.persistence_contracts import (
    PersistedAnalysisRecord,
    PersistedAnalysisResultRecord,
    PersistedIncidentTargetRecord,
    PersistedSupersessionRecord,
    RCAPersistenceCorruptionError,
    RCAPersistenceError,
    RCAPersistenceInputError,
    RCAPersistenceLimitError,
    RCAPersistenceTenantError,
    SupersessionReason,
    TargetLifecycleState,
)
from app.rca.read_contracts import (
    MAX_HISTORY_PAGE_SIZE,
    MIN_HISTORY_PAGE_SIZE,
    STORED_TERMINAL_STATUSES,
    IncidentRCAHistoryQuery,
    RCAReadCorruptionError,
    RCAReadCursorError,
    RCAReadError,
    RCAReadInputError,
    RCAReadLimitError,
    RCAReadStoreError,
    RCAReadTenantError,
    ReadCursorKind,
    ReadErrorCode,
    ReadQueryCursor,
    compute_history_cursor_binding,
    decode_and_verify_read_cursor,
    validate_read_query,
)
from app.rca.repository import (
    translate_rca_db_error,
    verify_runtime_role_and_isolation,
)
from app.rca.serialization import (
    deserialize_rca_contract,
    serialize_rca_contract,
)

# ============================================================================
# IMMUTABLE READ-SNAPSHOT VALUE OBJECTS (ZERO ORM LEAKAGE)
# ============================================================================


@dataclass(frozen=True)
class CurrentIncidentReadSnapshot:
    """Atomic MVCC snapshot for reconciled current incident RCA (D510-01)."""

    incident_found: bool
    authoritative_incident_revision: int | None
    target: PersistedIncidentTargetRecord | None
    registration: PersistedAnalysisRecord | None
    result_record: PersistedAnalysisResultRecord | None
    supersession: PersistedSupersessionRecord | None
    is_latest_for_revision: bool


@dataclass(frozen=True)
class ExactRevisionReadSnapshot:
    """Atomic MVCC snapshot for exact revision or (revision, generation) (D510-02/03)."""

    incident_found: bool
    revision_found: bool
    authoritative_incident_revision: int | None
    target: PersistedIncidentTargetRecord | None
    registration: PersistedAnalysisRecord | None
    result_record: PersistedAnalysisResultRecord | None
    supersession: PersistedSupersessionRecord | None
    is_latest_for_revision: bool


@dataclass(frozen=True)
class AnalysisByIdReadSnapshot:
    """Atomic MVCC snapshot for historical by-ID analysis lookup (D510-03)."""

    found: bool
    authoritative_incident_revision: int | None
    target: PersistedIncidentTargetRecord | None
    registration: PersistedAnalysisRecord | None
    result_record: PersistedAnalysisResultRecord | None
    supersession: PersistedSupersessionRecord | None
    is_latest_for_revision: bool


@dataclass(frozen=True)
class HistoryPageEntrySnapshot:
    """One verified analysis entry inside an atomic history page snapshot."""

    registration: PersistedAnalysisRecord
    result_record: PersistedAnalysisResultRecord | None
    supersession: PersistedSupersessionRecord | None
    is_latest_for_revision: bool


@dataclass(frozen=True)
class HistoryPageReadSnapshot:
    """Atomic MVCC snapshot for keyset-paginated incident RCA history (D510-04/13)."""

    incident_found: bool
    authoritative_incident_revision: int | None
    target: PersistedIncidentTargetRecord | None
    entries: tuple[HistoryPageEntrySnapshot, ...]
    has_more: bool


@dataclass(frozen=True)
class EvidenceSourceReadSnapshot:
    """Atomic MVCC snapshot for bounded evidence page projection (D510-14)."""

    analysis_found: bool
    registration: PersistedAnalysisRecord | None
    result_record: PersistedAnalysisResultRecord | None


# ============================================================================
# READ REPOSITORY PROTOCOL
# ============================================================================


@runtime_checkable
class RCAReadRepository(Protocol):
    """Caller-session-owned strictly read-only RCA repository protocol."""

    @property
    def tenant_id(self) -> UUID: ...

    @property
    def trusted_environment(self) -> str: ...

    async def enforce_read_only_transaction(self) -> None: ...

    async def load_current_incident_rca(
        self,
        *,
        incident_id: UUID,
    ) -> CurrentIncidentReadSnapshot: ...

    async def load_incident_revision_rca(
        self,
        *,
        incident_id: UUID,
        incident_revision: int,
        generation: int | None = None,
    ) -> ExactRevisionReadSnapshot: ...

    async def load_analysis_by_id(
        self,
        *,
        analysis_id: UUID,
        expected_incident_id: UUID | None = None,
    ) -> AnalysisByIdReadSnapshot: ...

    async def list_incident_analyses_page(
        self,
        *,
        query: IncidentRCAHistoryQuery,
        decoded_cursor: ReadQueryCursor | None = None,
    ) -> HistoryPageReadSnapshot: ...

    async def load_analysis_for_evidence_page(
        self,
        *,
        analysis_id: UUID,
        expected_incident_id: UUID | None = None,
    ) -> EvidenceSourceReadSnapshot: ...

    async def load_analysis_for_handoff(
        self,
        *,
        analysis_id: UUID,
        expected_incident_id: UUID | None = None,
    ) -> AnalysisByIdReadSnapshot: ...


# ============================================================================
# SANITIZED READ-STORE ERROR TRANSLATION & LOW-LEVEL RECONSTRUCTION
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


def translate_rca_read_db_error(exc: Exception) -> RCAReadError:
    """Translate DB or persistence exceptions into sanitized RCAReadError types."""
    if isinstance(exc, RCAReadError):
        return exc
    if isinstance(
        exc, (BlastRadiusLimitError, RCALimitError, RCAPersistenceLimitError)
    ):
        return RCAReadLimitError()
    if isinstance(exc, RCAPersistenceTenantError):
        return RCAReadTenantError(
            "RCA read tenant isolation, isolation level, or runtime role violation",
            reason=exc.reason,
        )
    if isinstance(exc, RCAPersistenceCorruptionError):
        return RCAReadCorruptionError(
            "Persisted RCA read state violated canonical integrity invariants",
            reason=exc.reason,
        )
    if isinstance(exc, RCAPersistenceInputError):
        return RCAReadInputError(
            "Invalid RCA read input or transaction parameter",
            reason=exc.reason,
        )
    if isinstance(exc, RCAPersistenceError):
        return RCAReadStoreError(
            "RCA read store operation failed",
            reason=exc.reason,
        )

    sqlstate = _extract_sqlstate(exc)
    if sqlstate == "42501":
        return RCAReadTenantError(
            "RCA read database tenant isolation or permission violation",
            reason="DB_PERMISSION_OR_RLS_DENIED",
        )
    if sqlstate == "25006":
        return RCAReadTenantError(
            "RCA read transaction rejected write operation in READ ONLY mode",
            reason="READ_ONLY_TRANSACTION_VIOLATION",
        )
    if sqlstate == "25001":
        return RCAReadStoreError(
            "RCA read transaction mode must be established before any query",
            reason="INVALID_TRANSACTION_STATE",
        )

    translated = translate_rca_db_error(exc)
    if isinstance(translated, RCAPersistenceTenantError):
        return RCAReadTenantError(reason=translated.reason)
    if isinstance(translated, RCAPersistenceCorruptionError):
        return RCAReadCorruptionError(reason=translated.reason)
    if isinstance(translated, RCAPersistenceLimitError):
        return RCAReadLimitError(reason=translated.reason)
    if isinstance(exc, (DBAPIError, SQLAlchemyError)):
        return RCAReadStoreError("RCA read store operation failed")
    return RCAReadStoreError("Unexpected RCA read store failure")


def _require_uuid(value: Any, label: str) -> UUID:
    if type(value) is not UUID:  # noqa: E721
        raise RCAReadInputError(f"Exact UUID required for {label}")
    return value


def _require_uint64_positive(value: Any, label: str) -> int:
    if type(value) is not int or not (1 <= value <= MAX_UINT64):  # noqa: E721
        raise RCAReadInputError(f"Positive uint64 required for {label}")
    return value


def _require_environment(value: Any) -> str:
    if (
        type(value) is not str  # noqa: E721
        or not value
        or len(value) > 128
        or value != value.strip()
        or contains_unsafe_rca_text(value) is not None
    ):
        raise RCAReadInputError("Valid trusted_environment identifier required")
    return value


def _decimal_to_uint64(val: Any, *, allow_zero: bool = False) -> int:
    min_val = 0 if allow_zero else 1
    if (
        isinstance(val, Decimal)
        and not isinstance(val, bool)
        and val.is_finite()
        and val == val.to_integral_value()
    ):
        int_val = int(val)
        if min_val <= int_val <= MAX_UINT64:
            return int_val
    raise RCAReadCorruptionError("Stored uint64 column failed read integrity check")


def _to_native_uuid(val: Any) -> UUID:
    if isinstance(val, UUID):
        return val if type(val) is UUID else UUID(bytes=val.bytes)  # noqa: E721
    raise RCAReadCorruptionError("Stored UUID column failed read integrity check")


def _to_optional_native_uuid(val: Any) -> UUID | None:
    if val is None:
        return None
    return _to_native_uuid(val)


def _normalize_db_utc(dt: Any) -> datetime:
    if not isinstance(dt, datetime) or dt.tzinfo is None:
        raise RCAReadCorruptionError("Stored timestamp is missing timezone awareness")
    return dt.astimezone(timezone.utc)


def _reconstruct_target(
    row: RCAIncidentTargetRecord,
    *,
    expected_tenant_id: UUID,
    expected_incident_id: UUID,
) -> PersistedIncidentTargetRecord:
    try:
        tenant_id = _to_native_uuid(row.tenant_id)
        incident_id = _to_native_uuid(row.incident_id)
        if tenant_id != expected_tenant_id:
            raise RCAReadTenantError("Stored incident target tenant mismatch")
        if incident_id != expected_incident_id:
            raise RCAReadCorruptionError("Stored incident target incident mismatch")
        return PersistedIncidentTargetRecord(
            tenant_id=tenant_id,
            incident_id=incident_id,
            created_at=_normalize_db_utc(row.created_at),
            last_allocated_generation=_decimal_to_uint64(
                row.last_allocated_generation, allow_zero=True
            ),
            current_incident_revision=(
                _decimal_to_uint64(row.current_incident_revision)
                if row.current_incident_revision is not None
                else None
            ),
            current_generation=(
                _decimal_to_uint64(row.current_generation)
                if row.current_generation is not None
                else None
            ),
            current_analysis_id=_to_optional_native_uuid(row.current_analysis_id),
            current_lifecycle_state=TargetLifecycleState(row.current_lifecycle_state),
            updated_at=_normalize_db_utc(row.updated_at),
        )
    except RCAReadError:
        raise
    except Exception as exc:
        raise RCAReadCorruptionError(
            "Stored incident target row violated canonical read integrity"
        ) from exc


def _reconstruct_analysis(
    row: RCAAnalysisRecord,
    *,
    expected_tenant_id: UUID,
    expected_environment: str,
) -> PersistedAnalysisRecord:
    try:
        raw_bytes = bytes(row.input_payload)
        decoded_input = deserialize_rca_contract(raw_bytes, RCAInput)
        if serialize_rca_contract(decoded_input) != raw_bytes:
            raise RCAReadCorruptionError(
                "Stored analysis input payload bytes are not canonical"
            )
        tenant_id = _to_native_uuid(row.tenant_id)
        incident_id = _to_native_uuid(row.incident_id)
        analysis_id = _to_native_uuid(row.analysis_id)
        handoff_id = _to_native_uuid(row.handoff_id)
        rev = _decimal_to_uint64(row.incident_revision)
        gen = _decimal_to_uint64(row.generation)
        registered_at = _normalize_db_utc(row.registered_at)
        if tenant_id != expected_tenant_id:
            raise RCAReadTenantError("Stored analysis tenant mismatch")
        if row.environment != expected_environment:
            raise RCAReadCorruptionError("Stored analysis environment mismatch")
        if (
            handoff_id != decoded_input.source.handoff_id
            or row.policy_version != decoded_input.execution.policy_version
            or row.code_revision != decoded_input.execution.code_revision
            or row.input_schema_version != decoded_input.schema_version
        ):
            raise RCAReadCorruptionError(
                "Stored analysis provenance columns mismatch decoded RCAInput"
            )
        identity = RCAAnalysisIdentity(
            tenant_id=tenant_id,
            environment=row.environment,
            incident_id=incident_id,
            incident_revision=rev,
            incident_revision_fingerprint=row.incident_revision_fingerprint,
            handoff_fingerprint=row.handoff_fingerprint,
            context_fingerprint=row.context_fingerprint,
            policy_fingerprint=row.policy_fingerprint,
            algorithm_version=row.algorithm_version,
            executed_source_bundle_sha256=row.executed_source_bundle_sha256,
        )
        if derive_analysis_id(identity) != analysis_id:
            raise RCAReadCorruptionError("Stored analysis_id disagrees with identity")
        return PersistedAnalysisRecord(
            analysis_id=analysis_id,
            identity=identity,
            generation=gen,
            rca_input=decoded_input,
            registered_at=registered_at,
        )
    except RCAReadError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAReadCorruptionError(
            "Stored analysis registration violated canonical read integrity"
        ) from exc


def _reconstruct_result(
    row: RCAAnalysisResultRecord,
    *,
    expected_tenant_id: UUID,
    expected_analysis: PersistedAnalysisRecord,
) -> PersistedAnalysisResultRecord:
    try:
        raw_bytes = bytes(row.analysis_payload)
        decoded = deserialize_rca_contract(raw_bytes, RCAAnalysis)
        canonical_bytes = serialize_rca_contract(decoded)
        if canonical_bytes != raw_bytes:
            raise RCAReadCorruptionError(
                "Stored analysis result payload bytes are not canonical"
            )
        committed_at = _normalize_db_utc(row.committed_at)
        tenant_id = _to_native_uuid(row.tenant_id)
        analysis_id = _to_native_uuid(row.analysis_id)
        if tenant_id != expected_tenant_id:
            raise RCAReadTenantError("Stored analysis result tenant mismatch")
        expected_reason = decoded.reason.value if decoded.reason is not None else None
        if (
            decoded.status is AnalysisStatus.SUPERSEDED
            or decoded.status not in STORED_TERMINAL_STATUSES
            or analysis_id != decoded.analysis_id
            or analysis_id != expected_analysis.analysis_id
            or decoded.identity != expected_analysis.identity
            or decoded.generation != expected_analysis.generation
            or decoded.result_fingerprint != compute_result_fingerprint(decoded)
            or row.schema_version != decoded.schema_version
            or row.status != decoded.status.value
            or row.reason != expected_reason
            or bool(row.truncated) != decoded.truncated
            or int(row.hypothesis_count) != len(decoded.hypotheses)
            or row.result_fingerprint != decoded.result_fingerprint
            or committed_at < expected_analysis.registered_at
        ):
            raise RCAReadCorruptionError(
                "Stored analysis result disagrees with canonical mirror or registration"
            )
        return PersistedAnalysisResultRecord(
            analysis=decoded,
            committed_at=committed_at,
        )
    except RCAReadError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAReadCorruptionError(
            "Stored analysis result violated canonical read integrity"
        ) from exc


def _reconstruct_supersession(
    row: RCAAnalysisSupersessionRecord,
    *,
    expected_tenant_id: UUID,
    expected_analysis: PersistedAnalysisRecord,
) -> PersistedSupersessionRecord:
    try:
        tenant_id = _to_native_uuid(row.tenant_id)
        if tenant_id != expected_tenant_id:
            raise RCAReadTenantError("Stored supersession tenant mismatch")
        record = PersistedSupersessionRecord(
            tenant_id=tenant_id,
            incident_id=_to_native_uuid(row.incident_id),
            superseded_analysis_id=_to_native_uuid(row.superseded_analysis_id),
            superseded_incident_revision=_decimal_to_uint64(
                row.superseded_incident_revision
            ),
            superseded_generation=_decimal_to_uint64(row.superseded_generation),
            superseded_by_analysis_id=_to_native_uuid(row.superseded_by_analysis_id),
            superseding_incident_revision=_decimal_to_uint64(
                row.superseding_incident_revision
            ),
            superseding_generation=_decimal_to_uint64(row.superseding_generation),
            supersession_reason=SupersessionReason(row.supersession_reason),
            superseded_at=_normalize_db_utc(row.superseded_at),
        )
        if (
            record.incident_id != expected_analysis.identity.incident_id
            or record.superseded_analysis_id != expected_analysis.analysis_id
            or record.superseded_incident_revision
            != expected_analysis.identity.incident_revision
            or record.superseded_generation != expected_analysis.generation
        ):
            raise RCAReadCorruptionError(
                "Stored supersession row disagrees with registered analysis"
            )
        return record
    except RCAReadError:
        raise
    except Exception as exc:
        raise RCAReadCorruptionError(
            "Stored supersession row violated canonical read integrity"
        ) from exc


# ============================================================================
# CONCRETE STRICTLY READ-ONLY SQLALCHEMY REPOSITORY
# ============================================================================


class SqlAlchemyRCAReadRepository(RCAReadRepository):
    """Caller-session-owned strictly read-only async SQLAlchemy RCA repository."""

    def __init__(
        self,
        session: AsyncSession,
        tenant_id: UUID,
        trusted_environment: str,
    ) -> None:
        if not isinstance(session, AsyncSession):
            raise RCAReadInputError("session must be an AsyncSession instance")
        if type(tenant_id) is not UUID:  # noqa: E721
            raise RCAReadTenantError("tenant_id must be an exact UUID instance")
        self._session = session
        self._tenant_id = tenant_id
        self._trusted_environment = _require_environment(trusted_environment)

    @property
    def tenant_id(self) -> UUID:
        return self._tenant_id

    @property
    def trusted_environment(self) -> str:
        return self._trusted_environment

    @property
    def session(self) -> AsyncSession:
        return self._session

    def _ensure_active_transaction(self) -> None:
        if not self._session.in_transaction():
            raise RCAReadStoreError(
                "AsyncSession must be in an active caller-owned transaction"
            )

    async def enforce_read_only_transaction(self) -> None:
        """Enforce D510-12 / BLOCKING-01 strict read-transaction startup sequence.

        Exact order inside active caller-owned transaction:
        1. ``SET TRANSACTION READ ONLY`` (first statement before any query/snapshot)
        2. ``SHOW transaction_read_only`` == ``'on'`` readback
        3. ``verify_runtime_role_and_isolation(session)`` (READ COMMITTED, NOBYPASSRLS)
        4. ``SET LOCAL app.current_tenant_id`` + immediate readback verification
        """
        self._ensure_active_transaction()
        expected = str(self._tenant_id)
        try:
            # Step 1: MUST execute first before any query or snapshot (avoids SQLSTATE 25001)
            await self._session.execute(text("SET TRANSACTION READ ONLY"))
            # Step 2: Readback verification of READ ONLY mode
            ro_val = await self._session.scalar(text("SHOW transaction_read_only"))
            if ro_val is None or str(ro_val).strip().lower() != "on":
                raise RCAReadTenantError(
                    "RCA read transaction failed to enter READ ONLY mode",
                    reason="READ_ONLY_MODE_REQUIRED",
                )
            # Step 3: Verify READ COMMITTED isolation and non-superuser NOBYPASSRLS role
            await verify_runtime_role_and_isolation(self._session)
            # Step 4: Bind transaction-local tenant GUC and verify readback
            await self._session.execute(
                select(func.set_config("app.current_tenant_id", expected, True))
            )
            observed = await self._session.scalar(
                select(func.current_setting("app.current_tenant_id", True))
            )
            if observed != expected:
                raise RCAReadTenantError(
                    "Transaction-local tenant context readback verification failed",
                    reason="TENANT_CONTEXT_BIND_FAILED",
                )
        except Exception as exc:
            raise translate_rca_read_db_error(exc) from exc

    async def _verify_read_only_and_tenant_context(self) -> None:
        """Verify READ ONLY mode, READ COMMITTED isolation, NOBYPASSRLS role, and tenant GUC."""
        self._ensure_active_transaction()
        try:
            row = (
                await self._session.execute(
                    text(
                        "SELECT "
                        "current_setting('transaction_read_only', true), "
                        "current_setting('transaction_isolation', true), "
                        "current_setting('app.current_tenant_id', true), "
                        "r.rolsuper, "
                        "r.rolbypassrls "
                        "FROM pg_roles r WHERE r.rolname = current_user"
                    )
                )
            ).first()
        except Exception as exc:
            raise translate_rca_read_db_error(exc) from exc
        if row is None:
            raise RCAReadTenantError(
                "Failed to verify read-only transaction, role, and tenant context"
            )
        ro_val, iso_val, tenant_val, rolsuper, rolbypassrls = (
            row[0],
            row[1],
            row[2],
            bool(row[3]),
            bool(row[4]),
        )
        if ro_val is None or str(ro_val).strip().lower() != "on":
            raise RCAReadTenantError(
                "RCA read queries require an active READ ONLY transaction",
                reason="READ_ONLY_MODE_REQUIRED",
            )
        if iso_val is None or str(iso_val).strip().lower() != "read committed":
            raise RCAReadTenantError(
                "RCA read queries require READ COMMITTED transaction isolation",
                reason="INVALID_ISOLATION_LEVEL",
            )
        if rolsuper or rolbypassrls:
            raise RCAReadTenantError(
                "RCA read runtime role must be non-superuser and NOBYPASSRLS",
                reason="PRIVILEGED_RUNTIME_ROLE",
            )
        if not tenant_val:
            raise RCAReadTenantError(
                "Transaction-local tenant context is not bound",
                reason="TENANT_CONTEXT_MISSING",
            )
        try:
            bound_uuid = UUID(str(tenant_val))
        except (ValueError, TypeError) as exc:
            raise RCAReadTenantError(
                "Transaction-local tenant context is invalid",
                reason="TENANT_CONTEXT_INVALID",
            ) from exc
        if bound_uuid != self._tenant_id:
            raise RCAReadTenantError(
                "Transaction-local tenant context does not match repository tenant",
                reason="TENANT_CONTEXT_MISMATCH",
            )

    def _validate_target_revision_bound(
        self,
        target: PersistedIncidentTargetRecord | None,
        *,
        auth_rev: int,
    ) -> None:
        if (
            target is not None
            and target.current_incident_revision is not None
            and target.current_incident_revision > auth_rev
        ):
            raise RCAReadCorruptionError(
                "Current incident target revision exceeds authoritative Phase 4 revision"
            )

    # ------------------------------------------------------------------------
    # ATOMIC SINGLE-STATEMENT READ QUERIES (D510-01 .. D510-04, D510-13/14)
    # ------------------------------------------------------------------------

    async def load_current_incident_rca(
        self,
        *,
        incident_id: UUID,
    ) -> CurrentIncidentReadSnapshot:
        """D510-01: Single-statement MVCC reconciliation of current incident RCA."""
        inc_id = _require_uuid(incident_id, "incident_id")
        await self._verify_read_only_and_tenant_context()

        a_max = RCAAnalysisRecord.__table__.alias("a_max_gen")
        max_gen_sq = (
            select(func.max(a_max.c.generation))
            .where(
                a_max.c.tenant_id == self._tenant_id,
                a_max.c.environment == self._trusted_environment,
                a_max.c.incident_id == inc_id,
                a_max.c.incident_revision
                == RCAIncidentTargetRecord.current_incident_revision,
            )
            .correlate(RCAIncidentTargetRecord)
            .scalar_subquery()
        )

        stmt = (
            select(
                IncidentRecord.revision,
                IncidentRecord.environment,
                RCAIncidentTargetRecord,
                RCAAnalysisRecord,
                RCAAnalysisResultRecord,
                RCAAnalysisSupersessionRecord,
                max_gen_sq.label("max_gen_for_rev"),
            )
            .select_from(IncidentRecord)
            .outerjoin(
                RCAIncidentTargetRecord,
                and_(
                    RCAIncidentTargetRecord.tenant_id == IncidentRecord.tenant_id,
                    RCAIncidentTargetRecord.incident_id == IncidentRecord.incident_id,
                ),
            )
            .outerjoin(
                RCAAnalysisRecord,
                and_(
                    RCAAnalysisRecord.tenant_id == RCAIncidentTargetRecord.tenant_id,
                    RCAAnalysisRecord.analysis_id
                    == RCAIncidentTargetRecord.current_analysis_id,
                ),
            )
            .outerjoin(
                RCAAnalysisResultRecord,
                and_(
                    RCAAnalysisResultRecord.tenant_id == RCAAnalysisRecord.tenant_id,
                    RCAAnalysisResultRecord.analysis_id
                    == RCAAnalysisRecord.analysis_id,
                ),
            )
            .outerjoin(
                RCAAnalysisSupersessionRecord,
                and_(
                    RCAAnalysisSupersessionRecord.tenant_id
                    == RCAAnalysisRecord.tenant_id,
                    RCAAnalysisSupersessionRecord.superseded_analysis_id
                    == RCAAnalysisRecord.analysis_id,
                ),
            )
            .where(
                IncidentRecord.tenant_id == self._tenant_id,
                IncidentRecord.incident_id == inc_id,
                IncidentRecord.environment == self._trusted_environment,
            )
        )

        try:
            row = (await self._session.execute(stmt)).first()
        except Exception as exc:
            raise translate_rca_read_db_error(exc) from exc

        if row is None:
            return CurrentIncidentReadSnapshot(
                incident_found=False,
                authoritative_incident_revision=None,
                target=None,
                registration=None,
                result_record=None,
                supersession=None,
                is_latest_for_revision=False,
            )

        auth_rev = _decimal_to_uint64(row[0])
        if str(row[1]) != self._trusted_environment:
            raise RCAReadCorruptionError("Loaded incident environment mismatch")

        target_row: RCAIncidentTargetRecord | None = row[2]
        analysis_row: RCAAnalysisRecord | None = row[3]
        result_row: RCAAnalysisResultRecord | None = row[4]
        sup_row: RCAAnalysisSupersessionRecord | None = row[5]
        max_gen_raw = row[6]

        target = (
            _reconstruct_target(
                target_row,
                expected_tenant_id=self._tenant_id,
                expected_incident_id=inc_id,
            )
            if target_row is not None
            else None
        )
        self._validate_target_revision_bound(target, auth_rev=auth_rev)

        if (
            target is None
            or target.current_lifecycle_state is TargetLifecycleState.UNREGISTERED
            or target.current_incident_revision is None
            or target.current_generation is None
            or target.current_analysis_id is None
        ):
            return CurrentIncidentReadSnapshot(
                incident_found=True,
                authoritative_incident_revision=auth_rev,
                target=target,
                registration=None,
                result_record=None,
                supersession=None,
                is_latest_for_revision=False,
            )

        # Older completed revision NEVER returned as current (D510-01, D510-06, N510-01)
        if auth_rev > target.current_incident_revision:
            return CurrentIncidentReadSnapshot(
                incident_found=True,
                authoritative_incident_revision=auth_rev,
                target=target,
                registration=None,
                result_record=None,
                supersession=None,
                is_latest_for_revision=False,
            )

        if analysis_row is None:
            raise RCAReadCorruptionError(
                "Current incident target references missing analysis registration"
            )
        reg = _reconstruct_analysis(
            analysis_row,
            expected_tenant_id=self._tenant_id,
            expected_environment=self._trusted_environment,
        )
        if (
            reg.identity.incident_id != inc_id
            or reg.identity.incident_revision != target.current_incident_revision
            or reg.generation != target.current_generation
            or reg.analysis_id != target.current_analysis_id
        ):
            raise RCAReadCorruptionError(
                "Current incident target metadata disagrees with analysis registration"
            )

        if sup_row is not None:
            raise RCAReadCorruptionError(
                "Current incident target cannot point to a superseded analysis"
            )

        is_latest = (
            max_gen_raw is not None
            and _decimal_to_uint64(max_gen_raw) == reg.generation
        )

        if target.current_lifecycle_state is TargetLifecycleState.PENDING_RESULT:
            if result_row is not None:
                raise RCAReadCorruptionError(
                    "Pending incident target unexpectedly has a committed result"
                )
            return CurrentIncidentReadSnapshot(
                incident_found=True,
                authoritative_incident_revision=auth_rev,
                target=target,
                registration=reg,
                result_record=None,
                supersession=None,
                is_latest_for_revision=is_latest,
            )

        if result_row is None:
            raise RCAReadCorruptionError(
                "Settled incident target is missing its committed analysis result"
            )
        res = _reconstruct_result(
            result_row,
            expected_tenant_id=self._tenant_id,
            expected_analysis=reg,
        )
        expected_lc = (
            TargetLifecycleState.TERMINAL_FAILED
            if res.analysis.status is AnalysisStatus.FAILED
            else TargetLifecycleState.COMPLETED
        )
        if target.current_lifecycle_state is not expected_lc:
            raise RCAReadCorruptionError(
                "Current incident target lifecycle disagrees with committed analysis status"
            )

        return CurrentIncidentReadSnapshot(
            incident_found=True,
            authoritative_incident_revision=auth_rev,
            target=target,
            registration=reg,
            result_record=res,
            supersession=None,
            is_latest_for_revision=is_latest,
        )

    async def load_incident_revision_rca(
        self,
        *,
        incident_id: UUID,
        incident_revision: int,
        generation: int | None = None,
    ) -> ExactRevisionReadSnapshot:
        """D510-02/03: Single-statement MVCC lookup for exact revision or (rev, gen)."""
        inc_id = _require_uuid(incident_id, "incident_id")
        req_rev = _require_uint64_positive(incident_revision, "incident_revision")
        req_gen = (
            _require_uint64_positive(generation, "generation")
            if generation is not None
            else None
        )
        await self._verify_read_only_and_tenant_context()

        rev_dec = Decimal(req_rev)

        sel_filters = [
            RCAAnalysisRecord.tenant_id == self._tenant_id,
            RCAAnalysisRecord.environment == self._trusted_environment,
            RCAAnalysisRecord.incident_id == inc_id,
            RCAAnalysisRecord.incident_revision == rev_dec,
        ]
        if req_gen is not None:
            sel_filters.append(RCAAnalysisRecord.generation == Decimal(req_gen))

        sel_cte = (
            select(RCAAnalysisRecord.analysis_id.label("selected_analysis_id"))
            .where(*sel_filters)
            .order_by(
                desc(RCAAnalysisRecord.generation),
                RCAAnalysisRecord.analysis_id.asc(),
            )
            .limit(1)
            .cte("selected_rev_analysis")
        )

        a_max = RCAAnalysisRecord.__table__.alias("a_max_gen")
        max_gen_sq = (
            select(func.max(a_max.c.generation))
            .where(
                a_max.c.tenant_id == self._tenant_id,
                a_max.c.environment == self._trusted_environment,
                a_max.c.incident_id == inc_id,
                a_max.c.incident_revision == rev_dec,
            )
            .scalar_subquery()
        )

        stmt = (
            select(
                IncidentRecord.revision,
                IncidentRecord.environment,
                IncidentPublicationIntentRecord.revision.label("intent_revision"),
                RCAIncidentTargetRecord,
                RCAAnalysisRecord,
                RCAAnalysisResultRecord,
                RCAAnalysisSupersessionRecord,
                max_gen_sq.label("max_gen_for_rev"),
            )
            .select_from(IncidentRecord)
            .outerjoin(
                IncidentPublicationIntentRecord,
                and_(
                    IncidentPublicationIntentRecord.tenant_id
                    == IncidentRecord.tenant_id,
                    IncidentPublicationIntentRecord.incident_id
                    == IncidentRecord.incident_id,
                    IncidentPublicationIntentRecord.revision == rev_dec,
                ),
            )
            .outerjoin(
                RCAIncidentTargetRecord,
                and_(
                    RCAIncidentTargetRecord.tenant_id == IncidentRecord.tenant_id,
                    RCAIncidentTargetRecord.incident_id == IncidentRecord.incident_id,
                ),
            )
            .outerjoin(sel_cte, literal(True))
            .outerjoin(
                RCAAnalysisRecord,
                and_(
                    RCAAnalysisRecord.tenant_id == self._tenant_id,
                    RCAAnalysisRecord.analysis_id == sel_cte.c.selected_analysis_id,
                ),
            )
            .outerjoin(
                RCAAnalysisResultRecord,
                and_(
                    RCAAnalysisResultRecord.tenant_id == RCAAnalysisRecord.tenant_id,
                    RCAAnalysisResultRecord.analysis_id
                    == RCAAnalysisRecord.analysis_id,
                ),
            )
            .outerjoin(
                RCAAnalysisSupersessionRecord,
                and_(
                    RCAAnalysisSupersessionRecord.tenant_id
                    == RCAAnalysisRecord.tenant_id,
                    RCAAnalysisSupersessionRecord.superseded_analysis_id
                    == RCAAnalysisRecord.analysis_id,
                ),
            )
            .where(
                IncidentRecord.tenant_id == self._tenant_id,
                IncidentRecord.incident_id == inc_id,
                IncidentRecord.environment == self._trusted_environment,
            )
        )

        try:
            row = (await self._session.execute(stmt)).first()
        except Exception as exc:
            raise translate_rca_read_db_error(exc) from exc

        if row is None:
            return ExactRevisionReadSnapshot(
                incident_found=False,
                revision_found=False,
                authoritative_incident_revision=None,
                target=None,
                registration=None,
                result_record=None,
                supersession=None,
                is_latest_for_revision=False,
            )

        auth_rev = _decimal_to_uint64(row[0])
        if str(row[1]) != self._trusted_environment:
            raise RCAReadCorruptionError("Loaded incident environment mismatch")

        intent_rev_raw = row[2]
        target_row: RCAIncidentTargetRecord | None = row[3]
        analysis_row: RCAAnalysisRecord | None = row[4]
        result_row: RCAAnalysisResultRecord | None = row[5]
        sup_row: RCAAnalysisSupersessionRecord | None = row[6]
        max_gen_raw = row[7]

        target = (
            _reconstruct_target(
                target_row,
                expected_tenant_id=self._tenant_id,
                expected_incident_id=inc_id,
            )
            if target_row is not None
            else None
        )
        self._validate_target_revision_bound(target, auth_rev=auth_rev)

        if req_rev > auth_rev:
            if analysis_row is not None or max_gen_raw is not None:
                raise RCAReadCorruptionError(
                    "Stored RCA analysis revision exceeds authoritative Phase 4 revision"
                )
            return ExactRevisionReadSnapshot(
                incident_found=True,
                revision_found=False,
                authoritative_incident_revision=auth_rev,
                target=target,
                registration=None,
                result_record=None,
                supersession=None,
                is_latest_for_revision=False,
            )

        has_anchor_or_analysis = (
            intent_rev_raw is not None or max_gen_raw is not None or req_rev == auth_rev
        )
        if not has_anchor_or_analysis:
            return ExactRevisionReadSnapshot(
                incident_found=True,
                revision_found=False,
                authoritative_incident_revision=auth_rev,
                target=target,
                registration=None,
                result_record=None,
                supersession=None,
                is_latest_for_revision=False,
            )

        if analysis_row is None:
            return ExactRevisionReadSnapshot(
                incident_found=True,
                revision_found=True,
                authoritative_incident_revision=auth_rev,
                target=target,
                registration=None,
                result_record=None,
                supersession=None,
                is_latest_for_revision=False,
            )

        reg = _reconstruct_analysis(
            analysis_row,
            expected_tenant_id=self._tenant_id,
            expected_environment=self._trusted_environment,
        )
        res = (
            _reconstruct_result(
                result_row,
                expected_tenant_id=self._tenant_id,
                expected_analysis=reg,
            )
            if result_row is not None
            else None
        )
        sup = (
            _reconstruct_supersession(
                sup_row,
                expected_tenant_id=self._tenant_id,
                expected_analysis=reg,
            )
            if sup_row is not None
            else None
        )
        is_latest = (
            max_gen_raw is not None
            and _decimal_to_uint64(max_gen_raw) == reg.generation
        )
        return ExactRevisionReadSnapshot(
            incident_found=True,
            revision_found=True,
            authoritative_incident_revision=auth_rev,
            target=target,
            registration=reg,
            result_record=res,
            supersession=sup,
            is_latest_for_revision=is_latest,
        )

    async def load_analysis_by_id(
        self,
        *,
        analysis_id: UUID,
        expected_incident_id: UUID | None = None,
    ) -> AnalysisByIdReadSnapshot:
        """D510-03: Single-statement MVCC historical analysis lookup by ID."""
        aid = _require_uuid(analysis_id, "analysis_id")
        exp_inc = (
            _require_uuid(expected_incident_id, "expected_incident_id")
            if expected_incident_id is not None
            else None
        )
        await self._verify_read_only_and_tenant_context()

        a_alias = RCAAnalysisRecord.__table__.alias("a_max_gen")
        max_gen_sq = (
            select(func.max(a_alias.c.generation))
            .where(
                a_alias.c.tenant_id == self._tenant_id,
                a_alias.c.environment == self._trusted_environment,
                a_alias.c.incident_id == RCAAnalysisRecord.incident_id,
                a_alias.c.incident_revision == RCAAnalysisRecord.incident_revision,
            )
            .correlate(RCAAnalysisRecord)
            .scalar_subquery()
        )

        stmt = (
            select(
                RCAAnalysisRecord,
                IncidentRecord.revision,
                IncidentRecord.environment,
                RCAIncidentTargetRecord,
                RCAAnalysisResultRecord,
                RCAAnalysisSupersessionRecord,
                max_gen_sq.label("max_gen_for_rev"),
            )
            .select_from(RCAAnalysisRecord)
            .outerjoin(
                IncidentRecord,
                and_(
                    IncidentRecord.tenant_id == RCAAnalysisRecord.tenant_id,
                    IncidentRecord.incident_id == RCAAnalysisRecord.incident_id,
                ),
            )
            .outerjoin(
                RCAIncidentTargetRecord,
                and_(
                    RCAIncidentTargetRecord.tenant_id == RCAAnalysisRecord.tenant_id,
                    RCAIncidentTargetRecord.incident_id
                    == RCAAnalysisRecord.incident_id,
                ),
            )
            .outerjoin(
                RCAAnalysisResultRecord,
                and_(
                    RCAAnalysisResultRecord.tenant_id == RCAAnalysisRecord.tenant_id,
                    RCAAnalysisResultRecord.analysis_id
                    == RCAAnalysisRecord.analysis_id,
                ),
            )
            .outerjoin(
                RCAAnalysisSupersessionRecord,
                and_(
                    RCAAnalysisSupersessionRecord.tenant_id
                    == RCAAnalysisRecord.tenant_id,
                    RCAAnalysisSupersessionRecord.superseded_analysis_id
                    == RCAAnalysisRecord.analysis_id,
                ),
            )
            .where(
                RCAAnalysisRecord.tenant_id == self._tenant_id,
                RCAAnalysisRecord.analysis_id == aid,
                RCAAnalysisRecord.environment == self._trusted_environment,
            )
        )

        try:
            row = (await self._session.execute(stmt)).first()
        except Exception as exc:
            raise translate_rca_read_db_error(exc) from exc

        if row is None:
            return AnalysisByIdReadSnapshot(
                found=False,
                authoritative_incident_revision=None,
                target=None,
                registration=None,
                result_record=None,
                supersession=None,
                is_latest_for_revision=False,
            )

        analysis_row: RCAAnalysisRecord = row[0]
        inc_rev_raw = row[1]
        inc_env_raw = row[2]
        target_row: RCAIncidentTargetRecord | None = row[3]
        result_row: RCAAnalysisResultRecord | None = row[4]
        sup_row: RCAAnalysisSupersessionRecord | None = row[5]
        max_gen_raw = row[6]

        reg = _reconstruct_analysis(
            analysis_row,
            expected_tenant_id=self._tenant_id,
            expected_environment=self._trusted_environment,
        )
        if inc_rev_raw is None or str(inc_env_raw) != self._trusted_environment:
            raise RCAReadCorruptionError(
                "Analysis registration lacks matching Phase 4 incident anchor"
            )
        auth_rev = _decimal_to_uint64(inc_rev_raw)
        if reg.identity.incident_revision > auth_rev:
            raise RCAReadCorruptionError(
                "Stored analysis revision exceeds authoritative Phase 4 revision"
            )

        if exp_inc is not None and reg.identity.incident_id != exp_inc:
            raise RCAReadInputError(
                "Requested analysis does not belong to expected incident",
                reason="INCIDENT_MISMATCH",
            )

        target = (
            _reconstruct_target(
                target_row,
                expected_tenant_id=self._tenant_id,
                expected_incident_id=reg.identity.incident_id,
            )
            if target_row is not None
            else None
        )
        self._validate_target_revision_bound(target, auth_rev=auth_rev)

        res = (
            _reconstruct_result(
                result_row,
                expected_tenant_id=self._tenant_id,
                expected_analysis=reg,
            )
            if result_row is not None
            else None
        )
        sup = (
            _reconstruct_supersession(
                sup_row,
                expected_tenant_id=self._tenant_id,
                expected_analysis=reg,
            )
            if sup_row is not None
            else None
        )
        is_latest = (
            max_gen_raw is not None
            and _decimal_to_uint64(max_gen_raw) == reg.generation
        )
        return AnalysisByIdReadSnapshot(
            found=True,
            authoritative_incident_revision=auth_rev,
            target=target,
            registration=reg,
            result_record=res,
            supersession=sup,
            is_latest_for_revision=is_latest,
        )

    async def list_incident_analyses_page(
        self,
        *,
        query: IncidentRCAHistoryQuery,
        decoded_cursor: ReadQueryCursor | None = None,
    ) -> HistoryPageReadSnapshot:
        """D510-04/13: Single-statement MVCC keyset-paginated incident history."""
        owned_query = validate_read_query(query, IncidentRCAHistoryQuery)
        if not (
            MIN_HISTORY_PAGE_SIZE <= owned_query.page_size <= MAX_HISTORY_PAGE_SIZE
        ):
            raise RCAReadInputError("History page_size out of allowed bounds")
        expected_binding = compute_history_cursor_binding(
            trusted_tenant_id=self._tenant_id,
            trusted_environment=self._trusted_environment,
            query=owned_query,
        )
        effective_cursor: ReadQueryCursor | None = None
        if owned_query.cursor is not None:
            verified_from_query = decode_and_verify_read_cursor(
                token=owned_query.cursor,
                expected_kind=ReadCursorKind.HISTORY,
                expected_binding_sha256=expected_binding,
            )
            if decoded_cursor is not None and (
                type(decoded_cursor) is not ReadQueryCursor  # noqa: E721
                or decoded_cursor != verified_from_query
            ):
                raise RCAReadCursorError(
                    "Decoded cursor disagrees with query cursor binding",
                    error_code=ReadErrorCode.CURSOR_BINDING_MISMATCH,
                    reason="CURSOR_BINDING_MISMATCH",
                )
            effective_cursor = verified_from_query
        elif decoded_cursor is not None:
            if (
                type(decoded_cursor) is not ReadQueryCursor  # noqa: E721
                or decoded_cursor.kind is not ReadCursorKind.HISTORY
                or decoded_cursor.last_incident_revision is None
                or decoded_cursor.last_generation is None
                or decoded_cursor.last_analysis_id is None
            ):
                raise RCAReadCursorError("Valid HISTORY ReadQueryCursor required")
            if decoded_cursor.query_binding_sha256 != expected_binding:
                raise RCAReadCursorError(
                    "Cursor does not match trusted scope or query filters",
                    error_code=ReadErrorCode.CURSOR_BINDING_MISMATCH,
                    reason="CURSOR_BINDING_MISMATCH",
                )
            effective_cursor = decoded_cursor

        await self._verify_read_only_and_tenant_context()

        inc_id = owned_query.incident_id

        inc_cte = (
            select(
                IncidentRecord.tenant_id.label("tenant_id"),
                IncidentRecord.incident_id.label("incident_id"),
                IncidentRecord.revision.label("auth_rev"),
                IncidentRecord.environment.label("environment"),
            )
            .where(
                IncidentRecord.tenant_id == self._tenant_id,
                IncidentRecord.incident_id == inc_id,
                IncidentRecord.environment == self._trusted_environment,
            )
            .cte("scoped_incident")
        )

        max_gen_cte = (
            select(
                RCAAnalysisRecord.incident_revision.label("incident_revision"),
                func.max(RCAAnalysisRecord.generation).label("max_gen"),
            )
            .where(
                RCAAnalysisRecord.tenant_id == self._tenant_id,
                RCAAnalysisRecord.incident_id == inc_id,
                RCAAnalysisRecord.environment == self._trusted_environment,
            )
            .group_by(RCAAnalysisRecord.incident_revision)
            .cte("max_gen_by_rev")
        )

        filt_where: list[Any] = [
            RCAAnalysisRecord.tenant_id == self._tenant_id,
            RCAAnalysisRecord.incident_id == inc_id,
            RCAAnalysisRecord.environment == self._trusted_environment,
        ]
        if owned_query.incident_revision is not None:
            filt_where.append(
                RCAAnalysisRecord.incident_revision
                == Decimal(owned_query.incident_revision)
            )
        if not owned_query.include_superseded:
            filt_where.append(
                RCAAnalysisSupersessionRecord.superseded_analysis_id.is_(None)
            )
        if owned_query.status_filter is not None:
            filt_where.append(
                RCAAnalysisResultRecord.status.in_(
                    [s.value for s in owned_query.status_filter]
                )
            )
        elif not owned_query.include_pending:
            filt_where.append(RCAAnalysisResultRecord.analysis_id.is_not(None))

        if effective_cursor is not None:
            assert effective_cursor.last_incident_revision is not None
            assert effective_cursor.last_generation is not None
            assert effective_cursor.last_analysis_id is not None
            c_rev = Decimal(effective_cursor.last_incident_revision)
            c_gen = Decimal(effective_cursor.last_generation)
            c_aid = effective_cursor.last_analysis_id
            filt_where.append(
                or_(
                    RCAAnalysisRecord.incident_revision < c_rev,
                    and_(
                        RCAAnalysisRecord.incident_revision == c_rev,
                        RCAAnalysisRecord.generation < c_gen,
                    ),
                    and_(
                        RCAAnalysisRecord.incident_revision == c_rev,
                        RCAAnalysisRecord.generation == c_gen,
                        RCAAnalysisRecord.analysis_id > c_aid,
                    ),
                )
            )

        page_cte = (
            select(
                RCAAnalysisRecord.analysis_id.label("analysis_id"),
                RCAAnalysisRecord.incident_revision.label("incident_revision"),
                RCAAnalysisRecord.generation.label("generation"),
            )
            .select_from(RCAAnalysisRecord)
            .outerjoin(
                RCAAnalysisResultRecord,
                and_(
                    RCAAnalysisResultRecord.tenant_id == RCAAnalysisRecord.tenant_id,
                    RCAAnalysisResultRecord.analysis_id
                    == RCAAnalysisRecord.analysis_id,
                ),
            )
            .outerjoin(
                RCAAnalysisSupersessionRecord,
                and_(
                    RCAAnalysisSupersessionRecord.tenant_id
                    == RCAAnalysisRecord.tenant_id,
                    RCAAnalysisSupersessionRecord.superseded_analysis_id
                    == RCAAnalysisRecord.analysis_id,
                ),
            )
            .where(*filt_where)
            .order_by(
                desc(RCAAnalysisRecord.incident_revision),
                desc(RCAAnalysisRecord.generation),
                RCAAnalysisRecord.analysis_id.asc(),
            )
            .limit(owned_query.page_size + 1)
            .cte("history_page_keys")
        )

        stmt = (
            select(
                inc_cte.c.auth_rev,
                inc_cte.c.environment,
                RCAIncidentTargetRecord,
                RCAAnalysisRecord,
                RCAAnalysisResultRecord,
                RCAAnalysisSupersessionRecord,
                max_gen_cte.c.max_gen,
            )
            .select_from(inc_cte)
            .outerjoin(
                RCAIncidentTargetRecord,
                and_(
                    RCAIncidentTargetRecord.tenant_id == inc_cte.c.tenant_id,
                    RCAIncidentTargetRecord.incident_id == inc_cte.c.incident_id,
                ),
            )
            .outerjoin(page_cte, literal(True))
            .outerjoin(
                RCAAnalysisRecord,
                and_(
                    RCAAnalysisRecord.tenant_id == self._tenant_id,
                    RCAAnalysisRecord.analysis_id == page_cte.c.analysis_id,
                ),
            )
            .outerjoin(
                RCAAnalysisResultRecord,
                and_(
                    RCAAnalysisResultRecord.tenant_id == RCAAnalysisRecord.tenant_id,
                    RCAAnalysisResultRecord.analysis_id
                    == RCAAnalysisRecord.analysis_id,
                ),
            )
            .outerjoin(
                RCAAnalysisSupersessionRecord,
                and_(
                    RCAAnalysisSupersessionRecord.tenant_id
                    == RCAAnalysisRecord.tenant_id,
                    RCAAnalysisSupersessionRecord.superseded_analysis_id
                    == RCAAnalysisRecord.analysis_id,
                ),
            )
            .outerjoin(
                max_gen_cte,
                max_gen_cte.c.incident_revision == RCAAnalysisRecord.incident_revision,
            )
            .order_by(
                desc(RCAAnalysisRecord.incident_revision),
                desc(RCAAnalysisRecord.generation),
                RCAAnalysisRecord.analysis_id.asc(),
            )
        )

        try:
            rows = list((await self._session.execute(stmt)).all())
        except Exception as exc:
            raise translate_rca_read_db_error(exc) from exc

        if not rows:
            return HistoryPageReadSnapshot(
                incident_found=False,
                authoritative_incident_revision=None,
                target=None,
                entries=(),
                has_more=False,
            )

        first_row = rows[0]
        auth_rev = _decimal_to_uint64(first_row[0])
        if str(first_row[1]) != self._trusted_environment:
            raise RCAReadCorruptionError("Loaded incident environment mismatch")

        target_row: RCAIncidentTargetRecord | None = first_row[2]
        target = (
            _reconstruct_target(
                target_row,
                expected_tenant_id=self._tenant_id,
                expected_incident_id=inc_id,
            )
            if target_row is not None
            else None
        )
        self._validate_target_revision_bound(target, auth_rev=auth_rev)

        if first_row[3] is None:
            return HistoryPageReadSnapshot(
                incident_found=True,
                authoritative_incident_revision=auth_rev,
                target=target,
                entries=(),
                has_more=False,
            )

        has_more = len(rows) > owned_query.page_size
        sliced_rows = rows[: owned_query.page_size]
        entries: list[HistoryPageEntrySnapshot] = []
        for r in sliced_rows:
            analysis_row: RCAAnalysisRecord | None = r[3]
            if analysis_row is None:
                raise RCAReadCorruptionError("History page row missing analysis")
            reg = _reconstruct_analysis(
                analysis_row,
                expected_tenant_id=self._tenant_id,
                expected_environment=self._trusted_environment,
            )
            if reg.identity.incident_revision > auth_rev:
                raise RCAReadCorruptionError(
                    "History item revision exceeds authoritative Phase 4 revision"
                )
            res = (
                _reconstruct_result(
                    r[4],
                    expected_tenant_id=self._tenant_id,
                    expected_analysis=reg,
                )
                if r[4] is not None
                else None
            )
            sup = (
                _reconstruct_supersession(
                    r[5],
                    expected_tenant_id=self._tenant_id,
                    expected_analysis=reg,
                )
                if r[5] is not None
                else None
            )
            max_gen_raw = r[6]
            is_latest = (
                max_gen_raw is not None
                and _decimal_to_uint64(max_gen_raw) == reg.generation
            )
            entries.append(
                HistoryPageEntrySnapshot(
                    registration=reg,
                    result_record=res,
                    supersession=sup,
                    is_latest_for_revision=is_latest,
                )
            )

        return HistoryPageReadSnapshot(
            incident_found=True,
            authoritative_incident_revision=auth_rev,
            target=target,
            entries=tuple(entries),
            has_more=has_more,
        )

    async def load_analysis_for_evidence_page(
        self,
        *,
        analysis_id: UUID,
        expected_incident_id: UUID | None = None,
    ) -> EvidenceSourceReadSnapshot:
        """D510-14: Single-statement MVCC load for bounded evidence pagination."""
        aid = _require_uuid(analysis_id, "analysis_id")
        exp_inc = (
            _require_uuid(expected_incident_id, "expected_incident_id")
            if expected_incident_id is not None
            else None
        )
        await self._verify_read_only_and_tenant_context()

        stmt = (
            select(
                RCAAnalysisRecord,
                IncidentRecord.environment,
                RCAAnalysisResultRecord,
            )
            .select_from(RCAAnalysisRecord)
            .outerjoin(
                IncidentRecord,
                and_(
                    IncidentRecord.tenant_id == RCAAnalysisRecord.tenant_id,
                    IncidentRecord.incident_id == RCAAnalysisRecord.incident_id,
                ),
            )
            .outerjoin(
                RCAAnalysisResultRecord,
                and_(
                    RCAAnalysisResultRecord.tenant_id == RCAAnalysisRecord.tenant_id,
                    RCAAnalysisResultRecord.analysis_id
                    == RCAAnalysisRecord.analysis_id,
                ),
            )
            .where(
                RCAAnalysisRecord.tenant_id == self._tenant_id,
                RCAAnalysisRecord.analysis_id == aid,
                RCAAnalysisRecord.environment == self._trusted_environment,
            )
        )

        try:
            row = (await self._session.execute(stmt)).first()
        except Exception as exc:
            raise translate_rca_read_db_error(exc) from exc

        if row is None:
            return EvidenceSourceReadSnapshot(
                analysis_found=False,
                registration=None,
                result_record=None,
            )

        analysis_row: RCAAnalysisRecord = row[0]
        inc_env_raw = row[1]
        result_row: RCAAnalysisResultRecord | None = row[2]

        reg = _reconstruct_analysis(
            analysis_row,
            expected_tenant_id=self._tenant_id,
            expected_environment=self._trusted_environment,
        )
        if inc_env_raw is None or str(inc_env_raw) != self._trusted_environment:
            raise RCAReadCorruptionError(
                "Analysis registration lacks matching Phase 4 incident anchor"
            )
        if exp_inc is not None and reg.identity.incident_id != exp_inc:
            raise RCAReadInputError(
                "Requested analysis does not belong to expected incident",
                reason="INCIDENT_MISMATCH",
            )
        res = (
            _reconstruct_result(
                result_row,
                expected_tenant_id=self._tenant_id,
                expected_analysis=reg,
            )
            if result_row is not None
            else None
        )
        return EvidenceSourceReadSnapshot(
            analysis_found=True,
            registration=reg,
            result_record=res,
        )

    async def load_analysis_for_handoff(
        self,
        *,
        analysis_id: UUID,
        expected_incident_id: UUID | None = None,
    ) -> AnalysisByIdReadSnapshot:
        """Read-only snapshot loader reserved for Phase 6 handoff eligibility."""
        return await self.load_analysis_by_id(
            analysis_id=analysis_id,
            expected_incident_id=expected_incident_id,
        )


__all__ = [
    "AnalysisByIdReadSnapshot",
    "CurrentIncidentReadSnapshot",
    "EvidenceSourceReadSnapshot",
    "ExactRevisionReadSnapshot",
    "HistoryPageEntrySnapshot",
    "HistoryPageReadSnapshot",
    "RCAReadRepository",
    "SqlAlchemyRCAReadRepository",
    "translate_rca_read_db_error",
]
