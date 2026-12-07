"""Tenant-scoped caller-session-owned async repository for Phase 5 RCA persistence.

Implements Task 5.9-RP1 against approved Task 5.9-A1-R1, C1-R1, and M1-R1:
1. Caller-session-owned: requires an active caller transaction and NEVER begins,
   begins nested savepoints, commits, or rolls back transactions.
2. Enforces READ COMMITTED isolation, non-superuser / NOBYPASSRLS runtime role,
   and transaction-local tenant context (``app.current_tenant_id``) with readback.
3. Enforces strict deadlock-free lock order (``rca_incident_targets FOR UPDATE``
   always before ``rca_requests FOR UPDATE``) and server-clock (``clock_timestamp()``)
   fencing with monotonic ``updated_at = GREATEST(updated_at, clock_timestamp())``.
4. Performs atomic admission, fenced context binding, full 10-field identity
   registration/deduplication, monotonic generation allocation & supersession,
   fenced terminal result completion, recoverable attempt release, and read-only
   current/historical reconciliation.
5. Validates all retrieved payloads and relational mirror columns against
   independent bindings; never leaks SQLAlchemy ORM instances or raw SQL/DSN text.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Protocol, runtime_checkable
from uuid import UUID, uuid4

from sqlalchemy import and_, func, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError, IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.correlation.models import MAX_UINT64
from app.models.incident import (
    IncidentPublicationIntentRecord,
    IncidentRecord,
)
from app.models.rca import (
    RCAAnalysisRecord,
    RCAAnalysisResultRecord,
    RCAAnalysisSupersessionRecord,
    RCAContextSnapshotRecord,
    RCAIncidentTargetRecord,
    RCARequestRecord,
    RCARunAttemptRecord,
)
from app.rca.models import (
    AnalysisStatus,
    FailureCode,
    RCAAnalysis,
    RCAAnalysisIdentity,
    RCAContextSnapshot,
    RCAInput,
    RCARunAttempt,
)
from app.rca.persistence_contracts import (
    MAX_INT32,
    TERMINAL_REQUEST_STATES,
    AdmissionDisposition,
    AdmitDeliveryCommand,
    AdmitReanalysisCommand,
    AnalysisRegistrationResult,
    AttemptOutcome,
    BindContextCommand,
    BindContextResult,
    CallerScopeBinding,
    ClaimDisposition,
    ClaimLease,
    ClaimRequestCommand,
    ClaimRequestResult,
    CommandKind,
    CommitAnalysisResultCommand,
    CommitAnalysisResultOutcome,
    CompletionDisposition,
    ContextBindDisposition,
    ContextMode,
    CurrentIncidentRCAResolution,
    CurrentResolutionState,
    ExplanationValidationBundle,
    HistoricalAnalysisView,
    PersistedAnalysisRecord,
    PersistedAnalysisResultRecord,
    PersistedContextSnapshotRecord,
    PersistedIncidentTargetRecord,
    PersistedRequestRecord,
    PersistedRunAttemptRecord,
    PersistedSupersessionRecord,
    RCAAnalysisIdentityConflictError,
    RCAClaimLostError,
    RCAExecutionPinMismatchError,
    RCAPersistenceCorruptionError,
    RCAPersistenceError,
    RCAPersistenceInputError,
    RCAPersistenceLimitError,
    RCAPersistenceStoreError,
    RCAPersistenceTenantError,
    RCAReanalysisUnauthorizedError,
    RCARequestIdentityConflictError,
    ReanalysisAuthorization,
    RecordRecoverableAttemptFailureCommand,
    RegisterAnalysisCommand,
    RegistrationDisposition,
    RequestAdmissionResult,
    RequestState,
    SupersessionReason,
    TargetLifecycleState,
    classify_delivery_replay,
    classify_reanalysis_replay,
    classify_result_settlement_conflict,
    derive_analysis_identity_from_bound,
    validate_analysis_completion,
    validate_analysis_registration,
    validate_claim_request,
    validate_context_binding,
    validate_delivery_admission,
    validate_reanalysis_admission,
    validate_recoverable_attempt_failure,
)
from app.rca.serialization import (
    deserialize_rca_contract,
    serialize_rca_contract,
)

_UTC_ZERO = timedelta(0)


# ============================================================================
# IMMUTABLE REPOSITORY-FACING VALUE TYPES
# ============================================================================


@dataclass(frozen=True)
class Phase4IncidentAnchor:
    """Read-only verified Phase 4 incident and publication intent anchor."""

    tenant_id: UUID
    incident_id: UUID
    environment: str
    authoritative_revision: int
    anchored_revision: int
    anchored_revision_fingerprint: str


@dataclass(frozen=True)
class RecordAttemptFailureResult:
    """Outcome of T09 recoverable attempt recording and claim release."""

    attempt: PersistedRunAttemptRecord
    request: PersistedRequestRecord


# ============================================================================
# REPOSITORY PROTOCOL
# ============================================================================


@runtime_checkable
class RCAPersistenceRepository(Protocol):
    """Caller-session-owned tenant-bound RCA persistence repository contract."""

    @property
    def tenant_id(self) -> UUID: ...

    async def bind_tenant_context(self) -> None: ...

    async def verify_runtime_role_and_isolation(self) -> None: ...

    async def get_server_utc_time(self) -> datetime: ...

    async def verify_phase4_anchor(
        self, caller_scope: CallerScopeBinding
    ) -> Phase4IncidentAnchor: ...

    async def admit_delivery_request(
        self,
        *,
        command: AdmitDeliveryCommand,
        caller_scope: CallerScopeBinding,
    ) -> RequestAdmissionResult: ...

    async def admit_reanalysis_request(
        self,
        *,
        command: AdmitReanalysisCommand,
        caller_scope: CallerScopeBinding,
        authorization_verifier: Callable[[ReanalysisAuthorization], bool],
    ) -> RequestAdmissionResult: ...

    async def claim_request(
        self,
        *,
        command: ClaimRequestCommand,
        caller_scope: CallerScopeBinding,
    ) -> ClaimRequestResult: ...

    async def bind_context_snapshot(
        self,
        *,
        command: BindContextCommand,
        caller_scope: CallerScopeBinding,
    ) -> BindContextResult: ...

    async def register_or_link_analysis(
        self,
        *,
        command: RegisterAnalysisCommand,
        caller_scope: CallerScopeBinding,
    ) -> AnalysisRegistrationResult: ...

    async def commit_analysis_result(
        self,
        *,
        command: CommitAnalysisResultCommand,
        caller_scope: CallerScopeBinding,
        explanation_bundle: ExplanationValidationBundle | None = None,
    ) -> CommitAnalysisResultOutcome: ...

    async def record_attempt_failure(
        self,
        *,
        command: RecordRecoverableAttemptFailureCommand,
        caller_scope: CallerScopeBinding,
    ) -> RecordAttemptFailureResult: ...

    async def load_context_snapshot(
        self,
        *,
        incident_id: UUID,
        incident_revision: int,
        context_fingerprint: str,
        caller_scope: CallerScopeBinding | None = None,
    ) -> PersistedContextSnapshotRecord | None: ...

    async def load_request(
        self,
        *,
        request_id: UUID,
        caller_scope: CallerScopeBinding | None = None,
        for_update: bool = False,
    ) -> PersistedRequestRecord | None: ...

    async def load_analysis(
        self,
        *,
        analysis_id: UUID,
        caller_scope: CallerScopeBinding | None = None,
    ) -> PersistedAnalysisRecord | None: ...

    async def load_analysis_by_identity(
        self,
        identity: RCAAnalysisIdentity,
        *,
        caller_scope: CallerScopeBinding | None = None,
    ) -> PersistedAnalysisRecord | None: ...

    async def load_analysis_result(
        self,
        *,
        analysis_id: UUID,
        expected_analysis: PersistedAnalysisRecord | None = None,
        caller_scope: CallerScopeBinding | None = None,
    ) -> PersistedAnalysisResultRecord | None: ...

    async def load_supersession(
        self,
        *,
        superseded_analysis_id: UUID,
    ) -> PersistedSupersessionRecord | None: ...

    async def load_incident_target(
        self,
        *,
        incident_id: UUID,
        for_update: bool = False,
    ) -> PersistedIncidentTargetRecord | None: ...

    async def list_run_attempts(
        self,
        *,
        request_id: UUID,
    ) -> tuple[PersistedRunAttemptRecord, ...]: ...

    async def reconcile_current_incident_rca(
        self,
        *,
        incident_id: UUID,
        trusted_environment: str | None = None,
    ) -> CurrentIncidentRCAResolution: ...

    async def load_historical_analysis(
        self,
        *,
        analysis_id: UUID,
        expected_incident_id: UUID | None = None,
    ) -> HistoricalAnalysisView | None: ...


# ============================================================================
# SANITIZED DATABASE ERROR TRANSLATION & LOW-LEVEL CONVERSION HELPERS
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


def translate_rca_db_error(exc: Exception) -> RCAPersistenceError:
    """Translate DB exceptions into bounded typed errors with zero SQL/credential leaks."""
    if isinstance(exc, RCAPersistenceError):
        return exc

    sqlstate = _extract_sqlstate(exc)
    if sqlstate == "42501":
        return RCAPersistenceTenantError(
            "RCA database tenant isolation or permission violation"
        )
    if sqlstate == "55000":
        return RCAPersistenceInputError(
            "RCA database immutability or lifecycle guard rejected mutation",
            code=FailureCode.PERSISTENCE_FAILURE,
            reason="IMMUTABILITY_GUARD_VIOLATION",
        )
    if isinstance(exc, IntegrityError) or sqlstate in (
        "23505",
        "23503",
        "23514",
        "23502",
    ):
        if sqlstate == "23505":
            return RCARequestIdentityConflictError(
                "RCA database uniqueness constraint conflict"
            )
        if sqlstate in ("23503", "23514", "23502"):
            return RCAPersistenceInputError(
                "RCA database referential or check constraint violation",
                code=FailureCode.PERSISTENCE_FAILURE,
                reason="CONSTRAINT_VIOLATION",
            )
        return RCAPersistenceStoreError("RCA persistence integrity failure")

    if isinstance(exc, (DBAPIError, SQLAlchemyError)):
        return RCAPersistenceStoreError("RCA persistence store operation failed")

    return RCAPersistenceStoreError("Unexpected RCA persistence store failure")


async def verify_runtime_role_and_isolation(session: AsyncSession) -> None:
    """Enforce READ COMMITTED isolation and non-superuser, NOBYPASSRLS runtime role."""
    if not isinstance(session, AsyncSession):
        raise RCAPersistenceInputError("AsyncSession instance required")
    if not session.in_transaction():
        raise RCAPersistenceStoreError(
            "AsyncSession must be in an active caller-owned transaction"
        )
    try:
        iso_res = await session.execute(text("SHOW transaction_isolation"))
        iso = iso_res.scalar_one_or_none()
        if iso is None or str(iso).lower() != "read committed":
            raise RCAPersistenceTenantError(
                "RCA persistence requires READ COMMITTED transaction isolation",
                reason="INVALID_ISOLATION_LEVEL",
            )

        role_res = await session.execute(
            text(
                "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
            )
        )
        role_row = role_res.first()
        if role_row is None:
            raise RCAPersistenceTenantError(
                "Failed to verify RCA runtime database role privileges"
            )
        rolsuper, rolbypassrls = bool(role_row[0]), bool(role_row[1])
        if rolsuper or rolbypassrls:
            raise RCAPersistenceTenantError(
                "RCA runtime role must be non-superuser and NOBYPASSRLS",
                reason="PRIVILEGED_RUNTIME_ROLE",
            )
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise translate_rca_db_error(exc) from exc


def _require_uuid(value: Any, label: str) -> UUID:
    if type(value) is not UUID:  # noqa: E721
        raise RCAPersistenceInputError(f"Exact UUID required for {label}")
    return value


def _require_uint64_positive(value: Any, label: str) -> int:
    if type(value) is not int or not (1 <= value <= MAX_UINT64):  # noqa: E721
        raise RCAPersistenceInputError(f"Positive uint64 required for {label}")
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
    raise RCAPersistenceCorruptionError("Stored uint64 column failed integrity check")


def _to_native_uuid(val: Any) -> UUID:
    if isinstance(val, UUID):
        return val if type(val) is UUID else UUID(bytes=val.bytes)  # noqa: E721
    raise RCAPersistenceCorruptionError("Stored UUID column failed integrity check")


def _to_optional_native_uuid(val: Any) -> UUID | None:
    if val is None:
        return None
    return _to_native_uuid(val)


def _normalize_db_utc(dt: Any) -> datetime:
    if not isinstance(dt, datetime) or dt.tzinfo is None:
        raise RCAPersistenceCorruptionError(
            "Stored timestamp is missing timezone awareness"
        )
    return dt.astimezone(timezone.utc)


def _check_input_matches_scope(
    rca_input: RCAInput,
    scope: CallerScopeBinding,
) -> None:
    src = rca_input.source
    if src.tenant_id != scope.trusted_tenant_id:
        raise RCAPersistenceTenantError(
            "Persisted RCA tenant_id does not match caller scope"
        )
    if (
        src.environment != scope.trusted_environment
        or src.incident_id != scope.expected_incident_id
        or src.incident_revision != scope.expected_incident_revision
        or src.incident_revision_fingerprint
        != scope.expected_incident_revision_fingerprint
        or src.handoff_fingerprint != scope.expected_handoff_fingerprint
    ):
        raise RCAPersistenceInputError(
            "Persisted RCA record does not match independent CallerScopeBinding",
            stage="INPUT",
            reason="CALLER_SCOPE_MISMATCH",
        )


def _reconstruct_context_record(
    row: RCAContextSnapshotRecord,
    *,
    expected_tenant_id: UUID,
) -> tuple[PersistedContextSnapshotRecord, bytes]:
    try:
        raw_bytes = bytes(row.context_payload)
        decoded = deserialize_rca_contract(raw_bytes, RCAContextSnapshot)
        canonical_bytes = serialize_rca_contract(decoded)
        if canonical_bytes != raw_bytes:
            raise RCAPersistenceCorruptionError(
                "Stored context snapshot bytes are not canonical"
            )
        rev = _decimal_to_uint64(row.incident_revision)
        created_at = _normalize_db_utc(row.created_at)
        tenant_id = _to_native_uuid(row.tenant_id)
        incident_id = _to_native_uuid(row.incident_id)
        if (
            tenant_id != expected_tenant_id
            or row.schema_version != decoded.schema_version
        ):
            raise RCAPersistenceCorruptionError(
                "Stored context snapshot tenant or schema_version mismatch"
            )
        record = PersistedContextSnapshotRecord(
            tenant_id=tenant_id,
            incident_id=incident_id,
            incident_revision=rev,
            context_fingerprint=row.context_fingerprint,
            environment=row.environment,
            incident_revision_fingerprint=row.incident_revision_fingerprint,
            handoff_fingerprint=row.handoff_fingerprint,
            evidence_count=int(row.evidence_count),
            provider_count=int(row.provider_count),
            context=decoded,
            created_at=created_at,
        )
        return record, canonical_bytes
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceCorruptionError(
            "Stored context snapshot violated canonical integrity invariants"
        ) from exc


def _reconstruct_analysis_record(
    row: RCAAnalysisRecord,
    *,
    expected_tenant_id: UUID,
) -> PersistedAnalysisRecord:
    try:
        raw_bytes = bytes(row.input_payload)
        decoded_input = deserialize_rca_contract(raw_bytes, RCAInput)
        if serialize_rca_contract(decoded_input) != raw_bytes:
            raise RCAPersistenceCorruptionError(
                "Stored analysis input_payload bytes are not canonical"
            )
        rev = _decimal_to_uint64(row.incident_revision)
        gen = _decimal_to_uint64(row.generation)
        registered_at = _normalize_db_utc(row.registered_at)
        tenant_id = _to_native_uuid(row.tenant_id)
        incident_id = _to_native_uuid(row.incident_id)
        analysis_id = _to_native_uuid(row.analysis_id)
        handoff_id = _to_native_uuid(row.handoff_id)
        if (
            tenant_id != expected_tenant_id
            or handoff_id != decoded_input.source.handoff_id
            or row.policy_version != decoded_input.execution.policy_version
            or row.code_revision != decoded_input.execution.code_revision
            or row.input_schema_version != decoded_input.schema_version
        ):
            raise RCAPersistenceCorruptionError(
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
        return PersistedAnalysisRecord(
            analysis_id=analysis_id,
            identity=identity,
            generation=gen,
            rca_input=decoded_input,
            registered_at=registered_at,
        )
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceCorruptionError(
            "Stored analysis registration violated canonical integrity invariants"
        ) from exc


def _reconstruct_result_record(
    row: RCAAnalysisResultRecord,
    *,
    expected_tenant_id: UUID,
) -> tuple[PersistedAnalysisResultRecord, bytes]:
    try:
        raw_bytes = bytes(row.analysis_payload)
        decoded = deserialize_rca_contract(raw_bytes, RCAAnalysis)
        canonical_bytes = serialize_rca_contract(decoded)
        if canonical_bytes != raw_bytes:
            raise RCAPersistenceCorruptionError(
                "Stored analysis_payload bytes are not canonical"
            )
        committed_at = _normalize_db_utc(row.committed_at)
        expected_reason = decoded.reason.value if decoded.reason is not None else None
        tenant_id = _to_native_uuid(row.tenant_id)
        analysis_id = _to_native_uuid(row.analysis_id)
        if (
            tenant_id != expected_tenant_id
            or analysis_id != decoded.analysis_id
            or tenant_id != decoded.identity.tenant_id
            or row.schema_version != decoded.schema_version
            or row.status != decoded.status.value
            or row.reason != expected_reason
            or bool(row.truncated) != decoded.truncated
            or int(row.hypothesis_count) != len(decoded.hypotheses)
            or row.result_fingerprint != decoded.result_fingerprint
        ):
            raise RCAPersistenceCorruptionError(
                "Stored analysis result mirror columns mismatch decoded RCAAnalysis"
            )
        record = PersistedAnalysisResultRecord(
            analysis=decoded,
            committed_at=committed_at,
        )
        return record, canonical_bytes
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceCorruptionError(
            "Stored analysis result violated canonical integrity invariants"
        ) from exc


def _reconstruct_supersession_record(
    row: RCAAnalysisSupersessionRecord,
    *,
    expected_tenant_id: UUID,
) -> PersistedSupersessionRecord:
    try:
        tenant_id = _to_native_uuid(row.tenant_id)
        if tenant_id != expected_tenant_id:
            raise RCAPersistenceCorruptionError("Stored supersession tenant mismatch")
        return PersistedSupersessionRecord(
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
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceCorruptionError(
            "Stored supersession row violated canonical integrity invariants"
        ) from exc


def _reconstruct_target_record(
    row: RCAIncidentTargetRecord,
    *,
    expected_tenant_id: UUID,
) -> PersistedIncidentTargetRecord:
    try:
        tenant_id = _to_native_uuid(row.tenant_id)
        if tenant_id != expected_tenant_id:
            raise RCAPersistenceCorruptionError(
                "Stored incident target tenant mismatch"
            )
        return PersistedIncidentTargetRecord(
            tenant_id=tenant_id,
            incident_id=_to_native_uuid(row.incident_id),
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
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceCorruptionError(
            "Stored incident target row violated canonical integrity invariants"
        ) from exc


def _reconstruct_request_record(
    row: RCARequestRecord,
    *,
    expected_tenant_id: UUID,
) -> PersistedRequestRecord:
    try:
        raw_bytes = bytes(row.input_payload)
        decoded_input = deserialize_rca_contract(raw_bytes, RCAInput)
        if serialize_rca_contract(decoded_input) != raw_bytes:
            raise RCAPersistenceCorruptionError(
                "Stored request input_payload bytes are not canonical"
            )
        rev = _decimal_to_uint64(row.incident_revision)
        tenant_id = _to_native_uuid(row.tenant_id)
        request_id = _to_native_uuid(row.request_id)
        incident_id = _to_native_uuid(row.incident_id)
        handoff_id = _to_native_uuid(row.handoff_id)
        if (
            tenant_id != expected_tenant_id
            or handoff_id != decoded_input.source.handoff_id
            or row.handoff_fingerprint != decoded_input.source.handoff_fingerprint
            or row.policy_version != decoded_input.execution.policy_version
            or row.policy_fingerprint != decoded_input.execution.policy_fingerprint
            or row.algorithm_version != decoded_input.execution.algorithm_version
            or row.executed_source_bundle_sha256
            != decoded_input.execution.executed_source_bundle_sha256
            or row.code_revision != decoded_input.execution.code_revision
        ):
            raise RCAPersistenceCorruptionError(
                "Stored request columns mismatch decoded RCAInput"
            )
        lease: ClaimLease | None = None
        if (
            row.claim_token is not None
            or row.claimed_by is not None
            or row.claimed_at is not None
            or row.claim_expires_at is not None
        ):
            if (
                row.claim_token is None
                or row.claimed_by is None
                or row.claimed_at is None
                or row.claim_expires_at is None
            ):
                raise RCAPersistenceCorruptionError("Stored request has partial lease")
            lease = ClaimLease(
                claim_token=_to_native_uuid(row.claim_token),
                claimed_by=row.claimed_by,
                claimed_at=_normalize_db_utc(row.claimed_at),
                claim_expires_at=_normalize_db_utc(row.claim_expires_at),
            )
        return PersistedRequestRecord(
            tenant_id=tenant_id,
            request_id=request_id,
            command_kind=CommandKind(row.command_kind),
            environment=row.environment,
            incident_id=incident_id,
            incident_revision=rev,
            incident_revision_fingerprint=row.incident_revision_fingerprint,
            publication_event_id=_to_optional_native_uuid(row.publication_event_id),
            request_token=_to_optional_native_uuid(row.request_token),
            context_mode=ContextMode(row.context_mode),
            reused_context_fingerprint=row.reused_context_fingerprint,
            authorized_actor_id=row.authorized_actor_id,
            authorization_ref=row.authorization_ref,
            rca_input=decoded_input,
            request_payload_sha256=row.request_payload_sha256,
            created_at=_normalize_db_utc(row.created_at),
            bound_context_fingerprint=row.bound_context_fingerprint,
            context_bound_at=(
                _normalize_db_utc(row.context_bound_at)
                if row.context_bound_at is not None
                else None
            ),
            analysis_id=_to_optional_native_uuid(row.analysis_id),
            analysis_linked_at=(
                _normalize_db_utc(row.analysis_linked_at)
                if row.analysis_linked_at is not None
                else None
            ),
            request_state=RequestState(row.request_state),
            attempt_count=int(row.attempt_count),
            lease=lease,
            last_error_code=row.last_error_code,
            updated_at=_normalize_db_utc(row.updated_at),
        )
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceCorruptionError(
            "Stored request row violated canonical integrity invariants"
        ) from exc


def _reconstruct_attempt_record(
    row: RCARunAttemptRecord,
    *,
    expected_tenant_id: UUID,
) -> PersistedRunAttemptRecord:
    try:
        raw_bytes = bytes(row.attempt_payload)
        decoded = deserialize_rca_contract(raw_bytes, RCARunAttempt)
        if serialize_rca_contract(decoded) != raw_bytes:
            raise RCAPersistenceCorruptionError(
                "Stored attempt_payload bytes are not canonical"
            )
        started_at = _normalize_db_utc(row.started_at)
        finished_at = _normalize_db_utc(row.finished_at)
        tenant_id = _to_native_uuid(row.tenant_id)
        if (
            tenant_id != expected_tenant_id
            or started_at != decoded.started_at
            or finished_at != decoded.finished_at
            or float(row.duration_seconds) != decoded.duration_seconds
        ):
            raise RCAPersistenceCorruptionError(
                "Stored run attempt timing columns mismatch decoded RCARunAttempt"
            )
        reason: Any = row.identity_unavailable_reason
        stage: Any = row.failure_stage
        failure_code = (
            FailureCode(row.failure_code) if row.failure_code is not None else None
        )
        return PersistedRunAttemptRecord(
            tenant_id=tenant_id,
            attempt_id=_to_native_uuid(row.attempt_id),
            request_id=_to_native_uuid(row.request_id),
            attempt_number=int(row.attempt_number),
            claim_token=_to_native_uuid(row.claim_token),
            worker_id=row.worker_id,
            analysis_id=_to_optional_native_uuid(row.analysis_id),
            identity_unavailable_reason=reason,
            outcome=AttemptOutcome(row.outcome),
            failure_stage=stage,
            failure_code=failure_code,
            attempt=decoded,
            recorded_at=_normalize_db_utc(row.recorded_at),
        )
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceCorruptionError(
            "Stored run attempt row violated canonical integrity invariants"
        ) from exc


# ============================================================================
# CONCRETE CALLER-SESSION-OWNED SQLALCHEMY REPOSITORY
# ============================================================================


class SqlAlchemyRCARepository(RCAPersistenceRepository):
    """Caller-session-owned async SQLAlchemy repository for Phase 5 RCA persistence."""

    def __init__(self, session: AsyncSession, tenant_id: UUID) -> None:
        if not isinstance(session, AsyncSession):
            raise RCAPersistenceInputError("session must be an AsyncSession instance")
        if type(tenant_id) is not UUID:  # noqa: E721
            raise RCAPersistenceTenantError("tenant_id must be an exact UUID instance")
        self._session = session
        self._tenant_id = tenant_id

    @property
    def tenant_id(self) -> UUID:
        return self._tenant_id

    @property
    def session(self) -> AsyncSession:
        return self._session

    def _ensure_active_transaction(self) -> None:
        if not self._session.in_transaction():
            raise RCAPersistenceStoreError(
                "AsyncSession must be in an active caller-owned transaction"
            )

    async def verify_runtime_role_and_isolation(self) -> None:
        await verify_runtime_role_and_isolation(self._session)

    async def bind_tenant_context(self) -> None:
        """Bind transaction-local app.current_tenant_id GUC and verify readback."""
        self._ensure_active_transaction()
        expected = str(self._tenant_id)
        try:
            await self._session.execute(
                select(func.set_config("app.current_tenant_id", expected, True))
            )
            observed = await self._session.scalar(
                select(func.current_setting("app.current_tenant_id", True))
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if observed != expected:
            raise RCAPersistenceTenantError(
                "Transaction-local tenant context readback verification failed"
            )

    async def _verify_tenant_context(self) -> None:
        self._ensure_active_transaction()
        try:
            val = await self._session.scalar(
                select(func.current_setting("app.current_tenant_id", True))
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if not val:
            raise RCAPersistenceTenantError(
                "Transaction-local tenant context is not bound"
            )
        try:
            ctx_uuid = UUID(str(val))
        except (ValueError, TypeError) as exc:
            raise RCAPersistenceTenantError(
                "Transaction-local tenant context is invalid"
            ) from exc
        if ctx_uuid != self._tenant_id:
            raise RCAPersistenceTenantError(
                "Transaction-local tenant context does not match repository tenant"
            )

    async def get_server_utc_time(self) -> datetime:
        """Return PostgreSQL server clock_timestamp() in UTC."""
        self._ensure_active_transaction()
        try:
            now_val = await self._session.scalar(select(func.clock_timestamp()))
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        return _normalize_db_utc(now_val)

    async def verify_phase4_anchor(
        self, caller_scope: CallerScopeBinding
    ) -> Phase4IncidentAnchor:
        """Read-only verification of Phase 4 incidents & publication intent anchor."""
        if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
            raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
        if caller_scope.trusted_tenant_id != self._tenant_id:
            raise RCAPersistenceTenantError(
                "CallerScopeBinding tenant does not match repository tenant"
            )
        await self._verify_tenant_context()
        try:
            inc_row = (
                await self._session.execute(
                    select(
                        IncidentRecord.environment,
                        IncidentRecord.revision,
                    ).where(
                        IncidentRecord.tenant_id == self._tenant_id,
                        IncidentRecord.incident_id == caller_scope.expected_incident_id,
                    )
                )
            ).first()
            intent_row = (
                await self._session.execute(
                    select(
                        IncidentPublicationIntentRecord.revision_fingerprint,
                    ).where(
                        IncidentPublicationIntentRecord.tenant_id == self._tenant_id,
                        IncidentPublicationIntentRecord.incident_id
                        == caller_scope.expected_incident_id,
                        IncidentPublicationIntentRecord.revision
                        == Decimal(caller_scope.expected_incident_revision),
                    )
                )
            ).first()
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc

        if inc_row is None or intent_row is None:
            raise RCAPersistenceInputError(
                "Authoritative Phase 4 incident or publication intent anchor not found",
                stage="INPUT",
                reason="MISSING_PHASE4_ANCHOR",
            )
        inc_env = str(inc_row[0])
        auth_rev = _decimal_to_uint64(inc_row[1])
        intent_fp = str(intent_row[0])
        if (
            inc_env != caller_scope.trusted_environment
            or intent_fp != caller_scope.expected_incident_revision_fingerprint
        ):
            raise RCAPersistenceInputError(
                "Phase 4 incident anchor does not match CallerScopeBinding",
                stage="INPUT",
                reason="PHASE4_ANCHOR_MISMATCH",
            )
        return Phase4IncidentAnchor(
            tenant_id=self._tenant_id,
            incident_id=caller_scope.expected_incident_id,
            environment=inc_env,
            authoritative_revision=auth_rev,
            anchored_revision=caller_scope.expected_incident_revision,
            anchored_revision_fingerprint=intent_fp,
        )

    # ------------------------------------------------------------------------
    # INTERNAL VALIDATED RETRIEVAL PRIMITIVES
    # ------------------------------------------------------------------------

    async def _load_context_row_and_bytes(
        self,
        *,
        incident_id: UUID,
        incident_revision: int,
        context_fingerprint: str,
    ) -> tuple[PersistedContextSnapshotRecord, bytes] | None:
        try:
            row = await self._session.scalar(
                select(RCAContextSnapshotRecord).where(
                    RCAContextSnapshotRecord.tenant_id == self._tenant_id,
                    RCAContextSnapshotRecord.incident_id == incident_id,
                    RCAContextSnapshotRecord.incident_revision
                    == Decimal(incident_revision),
                    RCAContextSnapshotRecord.context_fingerprint == context_fingerprint,
                )
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if row is None:
            return None
        return _reconstruct_context_record(row, expected_tenant_id=self._tenant_id)

    async def load_context_snapshot(
        self,
        *,
        incident_id: UUID,
        incident_revision: int,
        context_fingerprint: str,
        caller_scope: CallerScopeBinding | None = None,
    ) -> PersistedContextSnapshotRecord | None:
        _require_uuid(incident_id, "incident_id")
        _require_uint64_positive(incident_revision, "incident_revision")
        if type(context_fingerprint) is not str or len(context_fingerprint) != 64:  # noqa: E721
            raise RCAPersistenceInputError("Invalid context_fingerprint")
        if caller_scope is not None:
            if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
                raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
            if caller_scope.trusted_tenant_id != self._tenant_id:
                raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")
        await self._verify_tenant_context()
        loaded = await self._load_context_row_and_bytes(
            incident_id=incident_id,
            incident_revision=incident_revision,
            context_fingerprint=context_fingerprint,
        )
        if loaded is None:
            return None
        record, _ = loaded
        if caller_scope is not None:
            src = record.context.source
            if src.tenant_id != caller_scope.trusted_tenant_id:
                raise RCAPersistenceTenantError(
                    "Stored context snapshot tenant does not match CallerScopeBinding"
                )
            if (
                src.environment != caller_scope.trusted_environment
                or src.incident_id != caller_scope.expected_incident_id
                or src.incident_revision != caller_scope.expected_incident_revision
                or src.incident_revision_fingerprint
                != caller_scope.expected_incident_revision_fingerprint
                or src.handoff_fingerprint != caller_scope.expected_handoff_fingerprint
            ):
                raise RCAPersistenceInputError(
                    "Stored context snapshot does not match CallerScopeBinding",
                    stage="CONTEXT",
                    reason="CALLER_SCOPE_MISMATCH",
                )
        return record

    async def load_request(
        self,
        *,
        request_id: UUID,
        caller_scope: CallerScopeBinding | None = None,
        for_update: bool = False,
    ) -> PersistedRequestRecord | None:
        _require_uuid(request_id, "request_id")
        if caller_scope is not None:
            if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
                raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
            if caller_scope.trusted_tenant_id != self._tenant_id:
                raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")
        await self._verify_tenant_context()
        stmt = select(RCARequestRecord).where(
            RCARequestRecord.tenant_id == self._tenant_id,
            RCARequestRecord.request_id == request_id,
        )
        if for_update:
            stmt = stmt.with_for_update()
        try:
            row = await self._session.scalar(stmt)
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if row is None:
            return None
        record = _reconstruct_request_record(row, expected_tenant_id=self._tenant_id)
        if caller_scope is not None:
            _check_input_matches_scope(record.rca_input, caller_scope)
        return record

    async def load_analysis(
        self,
        *,
        analysis_id: UUID,
        caller_scope: CallerScopeBinding | None = None,
    ) -> PersistedAnalysisRecord | None:
        _require_uuid(analysis_id, "analysis_id")
        if caller_scope is not None:
            if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
                raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
            if caller_scope.trusted_tenant_id != self._tenant_id:
                raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")
        await self._verify_tenant_context()
        try:
            row = await self._session.scalar(
                select(RCAAnalysisRecord).where(
                    RCAAnalysisRecord.tenant_id == self._tenant_id,
                    RCAAnalysisRecord.analysis_id == analysis_id,
                )
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if row is None:
            return None
        record = _reconstruct_analysis_record(row, expected_tenant_id=self._tenant_id)
        if caller_scope is not None:
            _check_input_matches_scope(record.rca_input, caller_scope)
        return record

    async def load_analysis_by_identity(
        self,
        identity: RCAAnalysisIdentity,
        *,
        caller_scope: CallerScopeBinding | None = None,
    ) -> PersistedAnalysisRecord | None:
        if type(identity) is not RCAAnalysisIdentity:  # noqa: E721
            raise RCAPersistenceInputError("Exact RCAAnalysisIdentity required")
        if identity.tenant_id != self._tenant_id:
            raise RCAPersistenceTenantError(
                "RCAAnalysisIdentity tenant does not match repository tenant"
            )
        if caller_scope is not None:
            if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
                raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
            if caller_scope.trusted_tenant_id != self._tenant_id:
                raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")
        await self._verify_tenant_context()
        try:
            row = await self._session.scalar(
                select(RCAAnalysisRecord).where(
                    and_(
                        RCAAnalysisRecord.tenant_id == identity.tenant_id,
                        RCAAnalysisRecord.environment == identity.environment,
                        RCAAnalysisRecord.incident_id == identity.incident_id,
                        RCAAnalysisRecord.incident_revision
                        == Decimal(identity.incident_revision),
                        RCAAnalysisRecord.incident_revision_fingerprint
                        == identity.incident_revision_fingerprint,
                        RCAAnalysisRecord.handoff_fingerprint
                        == identity.handoff_fingerprint,
                        RCAAnalysisRecord.context_fingerprint
                        == identity.context_fingerprint,
                        RCAAnalysisRecord.policy_fingerprint
                        == identity.policy_fingerprint,
                        RCAAnalysisRecord.algorithm_version
                        == identity.algorithm_version,
                        RCAAnalysisRecord.executed_source_bundle_sha256
                        == identity.executed_source_bundle_sha256,
                    )
                )
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if row is None:
            return None
        record = _reconstruct_analysis_record(row, expected_tenant_id=self._tenant_id)
        if record.identity != identity:
            raise RCAPersistenceCorruptionError(
                "Stored analysis row does not match queried 10-field identity"
            )
        if caller_scope is not None:
            _check_input_matches_scope(record.rca_input, caller_scope)
        return record

    async def _load_result_row_and_bytes(
        self,
        *,
        analysis_id: UUID,
    ) -> tuple[PersistedAnalysisResultRecord, bytes] | None:
        try:
            row = await self._session.scalar(
                select(RCAAnalysisResultRecord).where(
                    RCAAnalysisResultRecord.tenant_id == self._tenant_id,
                    RCAAnalysisResultRecord.analysis_id == analysis_id,
                )
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if row is None:
            return None
        return _reconstruct_result_record(row, expected_tenant_id=self._tenant_id)

    async def load_analysis_result(
        self,
        *,
        analysis_id: UUID,
        expected_analysis: PersistedAnalysisRecord | None = None,
        caller_scope: CallerScopeBinding | None = None,
    ) -> PersistedAnalysisResultRecord | None:
        _require_uuid(analysis_id, "analysis_id")
        if expected_analysis is not None:
            if type(expected_analysis) is not PersistedAnalysisRecord:  # noqa: E721
                raise RCAPersistenceInputError("Exact PersistedAnalysisRecord required")
            if expected_analysis.analysis_id != analysis_id:
                raise RCAPersistenceInputError("expected_analysis analysis_id mismatch")
        if caller_scope is not None:
            if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
                raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
            if caller_scope.trusted_tenant_id != self._tenant_id:
                raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")
        await self._verify_tenant_context()
        loaded = await self._load_result_row_and_bytes(analysis_id=analysis_id)
        if loaded is None:
            return None
        record, _ = loaded
        if expected_analysis is not None:
            if (
                record.analysis.analysis_id != expected_analysis.analysis_id
                or record.analysis.identity != expected_analysis.identity
                or record.analysis.generation != expected_analysis.generation
                or record.analysis.input != expected_analysis.rca_input
            ):
                raise RCAPersistenceCorruptionError(
                    "Stored analysis result does not match registered analysis record"
                )
        if caller_scope is not None:
            _check_input_matches_scope(record.analysis.input, caller_scope)
        return record

    async def load_supersession(
        self,
        *,
        superseded_analysis_id: UUID,
    ) -> PersistedSupersessionRecord | None:
        _require_uuid(superseded_analysis_id, "superseded_analysis_id")
        await self._verify_tenant_context()
        try:
            row = await self._session.scalar(
                select(RCAAnalysisSupersessionRecord).where(
                    RCAAnalysisSupersessionRecord.tenant_id == self._tenant_id,
                    RCAAnalysisSupersessionRecord.superseded_analysis_id
                    == superseded_analysis_id,
                )
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if row is None:
            return None
        return _reconstruct_supersession_record(row, expected_tenant_id=self._tenant_id)

    async def load_incident_target(
        self,
        *,
        incident_id: UUID,
        for_update: bool = False,
    ) -> PersistedIncidentTargetRecord | None:
        _require_uuid(incident_id, "incident_id")
        await self._verify_tenant_context()
        stmt = select(RCAIncidentTargetRecord).where(
            RCAIncidentTargetRecord.tenant_id == self._tenant_id,
            RCAIncidentTargetRecord.incident_id == incident_id,
        )
        if for_update:
            stmt = stmt.with_for_update()
        try:
            row = await self._session.scalar(stmt)
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if row is None:
            return None
        return _reconstruct_target_record(row, expected_tenant_id=self._tenant_id)

    async def list_run_attempts(
        self,
        *,
        request_id: UUID,
    ) -> tuple[PersistedRunAttemptRecord, ...]:
        _require_uuid(request_id, "request_id")
        await self._verify_tenant_context()
        try:
            rows = (
                await self._session.scalars(
                    select(RCARunAttemptRecord)
                    .where(
                        RCARunAttemptRecord.tenant_id == self._tenant_id,
                        RCARunAttemptRecord.request_id == request_id,
                    )
                    .order_by(RCARunAttemptRecord.attempt_number.asc())
                )
            ).all()
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        return tuple(
            _reconstruct_attempt_record(row, expected_tenant_id=self._tenant_id)
            for row in rows
        )

    # ------------------------------------------------------------------------
    # T01 / T02 / T03: ATOMIC DELIVERY ADMISSION & REPLAY CLASSIFICATION
    # ------------------------------------------------------------------------

    async def admit_delivery_request(
        self,
        *,
        command: AdmitDeliveryCommand,
        caller_scope: CallerScopeBinding,
    ) -> RequestAdmissionResult:
        owned = validate_delivery_admission(command=command, caller_scope=caller_scope)
        if caller_scope.trusted_tenant_id != self._tenant_id:
            raise RCAPersistenceTenantError(
                "CallerScopeBinding tenant does not match repository tenant"
            )
        await self.verify_phase4_anchor(caller_scope)
        server_now = await self.get_server_utc_time()
        input_bytes = serialize_rca_contract(owned.rca_input)
        src = owned.rca_input.source
        exe = owned.rca_input.execution

        insert_stmt = (
            pg_insert(RCARequestRecord)
            .values(
                tenant_id=self._tenant_id,
                request_id=owned.request_id,
                command_kind=CommandKind.DELIVERY.value,
                environment=src.environment,
                incident_id=src.incident_id,
                incident_revision=Decimal(src.incident_revision),
                incident_revision_fingerprint=src.incident_revision_fingerprint,
                publication_event_id=owned.identity.publication_event_id,
                request_token=None,
                context_mode=ContextMode.DELIVERY_BIND.value,
                reused_context_fingerprint=None,
                authorized_actor_id=None,
                authorization_ref=None,
                handoff_id=src.handoff_id,
                handoff_fingerprint=src.handoff_fingerprint,
                policy_version=exe.policy_version,
                policy_fingerprint=exe.policy_fingerprint,
                algorithm_version=exe.algorithm_version,
                executed_source_bundle_sha256=exe.executed_source_bundle_sha256,
                code_revision=exe.code_revision,
                input_payload=input_bytes,
                request_payload_sha256=owned.request_payload_sha256,
                created_at=server_now,
                bound_context_fingerprint=None,
                context_bound_at=None,
                analysis_id=None,
                analysis_linked_at=None,
                request_state=RequestState.ADMITTED.value,
                attempt_count=0,
                claim_token=None,
                claimed_by=None,
                claimed_at=None,
                claim_expires_at=None,
                last_error_code=None,
                updated_at=server_now,
            )
            .on_conflict_do_nothing()
            .returning(RCARequestRecord)
        )
        try:
            inserted_row = await self._session.scalar(insert_stmt)
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc

        if inserted_row is not None:
            record = _reconstruct_request_record(
                inserted_row, expected_tenant_id=self._tenant_id
            )
            return RequestAdmissionResult(
                disposition=AdmissionDisposition.ADMITTED,
                request=record,
                retained_analysis=None,
            )

        # Conflict occurred on pk_rca_requests, uq_rca_requests_one_delivery_per_revision,
        # or uq_rca_requests_delivery_event: load conflicting row and classify via C1-R1.
        existing = await self.load_request(request_id=owned.request_id)
        if existing is None:
            try:
                conflict_row = await self._session.scalar(
                    select(RCARequestRecord).where(
                        RCARequestRecord.tenant_id == self._tenant_id,
                        RCARequestRecord.command_kind == CommandKind.DELIVERY.value,
                        RCARequestRecord.environment == src.environment,
                        RCARequestRecord.incident_id == src.incident_id,
                        RCARequestRecord.incident_revision
                        == Decimal(src.incident_revision),
                    )
                )
                if conflict_row is None:
                    conflict_row = await self._session.scalar(
                        select(RCARequestRecord).where(
                            RCARequestRecord.tenant_id == self._tenant_id,
                            RCARequestRecord.command_kind == CommandKind.DELIVERY.value,
                            RCARequestRecord.environment == src.environment,
                            RCARequestRecord.publication_event_id
                            == owned.identity.publication_event_id,
                        )
                    )
            except Exception as exc:
                raise translate_rca_db_error(exc) from exc
            if conflict_row is None:
                raise RCAPersistenceStoreError(
                    "Conflicting delivery request could not be reloaded"
                )
            existing = _reconstruct_request_record(
                conflict_row, expected_tenant_id=self._tenant_id
            )

        retained: RCAAnalysis | None = None
        delivery_matches_existing = (
            existing.command_kind is CommandKind.DELIVERY
            and existing.request_id == owned.request_id
            and existing.request_payload_sha256 == owned.request_payload_sha256
            and existing.rca_input.source == owned.rca_input.source
        )
        if (
            delivery_matches_existing
            and existing.request_state in TERMINAL_REQUEST_STATES
        ):
            if existing.analysis_id is None:
                raise RCAPersistenceCorruptionError(
                    "Terminal delivery request has null analysis_id"
                )
            reg = await self.load_analysis(analysis_id=existing.analysis_id)
            if reg is None:
                raise RCAPersistenceCorruptionError(
                    "Terminal delivery request references missing analysis registration"
                )
            res_record = await self.load_analysis_result(
                analysis_id=existing.analysis_id,
                expected_analysis=reg,
            )
            if res_record is None:
                raise RCAPersistenceCorruptionError(
                    "Terminal delivery request is missing its committed result"
                )
            retained = res_record.analysis

        return classify_delivery_replay(
            existing=existing,
            incoming=owned,
            retained_analysis=retained,
        )

    # ------------------------------------------------------------------------
    # T04: ATOMIC AUTHORIZED REANALYSE ADMISSION & REPLAY CLASSIFICATION
    # ------------------------------------------------------------------------

    async def admit_reanalysis_request(
        self,
        *,
        command: AdmitReanalysisCommand,
        caller_scope: CallerScopeBinding,
        authorization_verifier: Callable[[ReanalysisAuthorization], bool],
    ) -> RequestAdmissionResult:
        # Pre-SQL authorization gate: 0 DB queries on denial (R1-F14)
        owned = validate_reanalysis_admission(
            command=command,
            caller_scope=caller_scope,
            authorization_verifier=authorization_verifier,
        )
        if caller_scope.trusted_tenant_id != self._tenant_id:
            raise RCAPersistenceTenantError(
                "CallerScopeBinding tenant does not match repository tenant"
            )
        await self.verify_phase4_anchor(caller_scope)

        src = owned.rca_input.source
        exe = owned.rca_input.execution
        server_now = await self.get_server_utc_time()

        bound_fp: str | None = None
        bound_at: datetime | None = None
        initial_state = RequestState.ADMITTED
        if owned.context_mode is ContextMode.REUSE_BOUND:
            assert owned.reused_context_fingerprint is not None
            snap = await self.load_context_snapshot(
                incident_id=src.incident_id,
                incident_revision=src.incident_revision,
                context_fingerprint=owned.reused_context_fingerprint,
                caller_scope=caller_scope,
            )
            if snap is None:
                # Preserve R1-F11 precedence if request_token already exists with altered fields
                existing_reused = await self.load_request(request_id=owned.request_id)
                if existing_reused is not None:
                    classify_reanalysis_replay(
                        existing=existing_reused,
                        incoming=owned,
                        retained_analysis=None,
                    )
                raise RCAPersistenceInputError(
                    "REUSE_BOUND target context snapshot does not exist",
                    stage="CONTEXT",
                    reason="MISSING_REUSE_CONTEXT",
                )
            bound_fp = snap.context_fingerprint
            bound_at = server_now
            initial_state = RequestState.CONTEXT_BOUND

        input_bytes = serialize_rca_contract(owned.rca_input)
        insert_stmt = (
            pg_insert(RCARequestRecord)
            .values(
                tenant_id=self._tenant_id,
                request_id=owned.request_id,
                command_kind=CommandKind.REANALYSE.value,
                environment=src.environment,
                incident_id=src.incident_id,
                incident_revision=Decimal(src.incident_revision),
                incident_revision_fingerprint=src.incident_revision_fingerprint,
                publication_event_id=None,
                request_token=owned.identity.request_token,
                context_mode=owned.context_mode.value,
                reused_context_fingerprint=owned.reused_context_fingerprint,
                authorized_actor_id=owned.authorization.authorized_actor_id,
                authorization_ref=owned.authorization.authorization_ref,
                handoff_id=src.handoff_id,
                handoff_fingerprint=src.handoff_fingerprint,
                policy_version=exe.policy_version,
                policy_fingerprint=exe.policy_fingerprint,
                algorithm_version=exe.algorithm_version,
                executed_source_bundle_sha256=exe.executed_source_bundle_sha256,
                code_revision=exe.code_revision,
                input_payload=input_bytes,
                request_payload_sha256=owned.request_payload_sha256,
                created_at=server_now,
                bound_context_fingerprint=bound_fp,
                context_bound_at=bound_at,
                analysis_id=None,
                analysis_linked_at=None,
                request_state=initial_state.value,
                attempt_count=0,
                claim_token=None,
                claimed_by=None,
                claimed_at=None,
                claim_expires_at=None,
                last_error_code=None,
                updated_at=server_now,
            )
            .on_conflict_do_nothing()
            .returning(RCARequestRecord)
        )
        try:
            inserted_row = await self._session.scalar(insert_stmt)
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc

        if inserted_row is not None:
            record = _reconstruct_request_record(
                inserted_row, expected_tenant_id=self._tenant_id
            )
            return RequestAdmissionResult(
                disposition=AdmissionDisposition.ADMITTED,
                request=record,
                retained_analysis=None,
            )

        existing = await self.load_request(request_id=owned.request_id)
        if existing is None:
            try:
                conflict_row = await self._session.scalar(
                    select(RCARequestRecord).where(
                        RCARequestRecord.tenant_id == self._tenant_id,
                        RCARequestRecord.command_kind == CommandKind.REANALYSE.value,
                        RCARequestRecord.environment == src.environment,
                        RCARequestRecord.request_token == owned.identity.request_token,
                    )
                )
            except Exception as exc:
                raise translate_rca_db_error(exc) from exc
            if conflict_row is None:
                raise RCAPersistenceStoreError(
                    "Conflicting reanalysis request could not be reloaded"
                )
            existing = _reconstruct_request_record(
                conflict_row, expected_tenant_id=self._tenant_id
            )

        retained: RCAAnalysis | None = None
        reanalysis_matches_existing = (
            existing.command_kind is CommandKind.REANALYSE
            and existing.request_id == owned.request_id
            and existing.request_payload_sha256 == owned.request_payload_sha256
            and existing.rca_input == owned.rca_input
        )
        if (
            reanalysis_matches_existing
            and existing.request_state in TERMINAL_REQUEST_STATES
        ):
            if existing.analysis_id is None:
                raise RCAPersistenceCorruptionError(
                    "Terminal reanalysis request has null analysis_id"
                )
            reg = await self.load_analysis(analysis_id=existing.analysis_id)
            if reg is None:
                raise RCAPersistenceCorruptionError(
                    "Terminal reanalysis request references missing analysis registration"
                )
            res_record = await self.load_analysis_result(
                analysis_id=existing.analysis_id,
                expected_analysis=reg,
            )
            if res_record is None:
                raise RCAPersistenceCorruptionError(
                    "Terminal reanalysis request is missing its committed result"
                )
            retained = res_record.analysis

        return classify_reanalysis_replay(
            existing=existing,
            incoming=owned,
            retained_analysis=retained,
        )

    # ------------------------------------------------------------------------
    # T05: SERVER-CLOCK CLAIM ACQUISITION / EXPIRED LEASE TAKEOVER
    # ------------------------------------------------------------------------

    async def claim_request(
        self,
        *,
        command: ClaimRequestCommand,
        caller_scope: CallerScopeBinding,
    ) -> ClaimRequestResult:
        if type(command) is not ClaimRequestCommand:  # noqa: E721
            raise RCAPersistenceInputError("Exact ClaimRequestCommand required")
        if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
            raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
        if caller_scope.trusted_tenant_id != self._tenant_id:
            raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")

        req = await self.load_request(
            request_id=command.request_id,
            caller_scope=caller_scope,
            for_update=True,
        )
        if req is None:
            raise RCAPersistenceInputError(
                "RCA request not found for claim acquisition",
                reason="REQUEST_NOT_FOUND",
            )
        owned = validate_claim_request(
            command=command,
            caller_scope=caller_scope,
            expected_request=req,
        )
        server_now = await self.get_server_utc_time()
        if req.lease is not None and req.lease.claim_expires_at > server_now:
            return ClaimRequestResult(
                disposition=ClaimDisposition.ALREADY_CLAIMED,
                request=req,
                lease=None,
            )

        if req.attempt_count >= MAX_INT32:
            raise RCAPersistenceInputError(
                "RCA request attempt_count reached int32 ceiling",
                reason="ATTEMPT_COUNT_EXHAUSTED",
            )

        new_claim_token = uuid4()
        expires_at = server_now + timedelta(seconds=owned.lease_seconds)
        update_stmt = (
            update(RCARequestRecord)
            .where(
                RCARequestRecord.tenant_id == self._tenant_id,
                RCARequestRecord.request_id == owned.request_id,
            )
            .values(
                claim_token=new_claim_token,
                claimed_by=owned.worker_id,
                claimed_at=server_now,
                claim_expires_at=expires_at,
                attempt_count=RCARequestRecord.attempt_count + 1,
                updated_at=func.greatest(
                    RCARequestRecord.updated_at,
                    server_now,
                    func.clock_timestamp(),
                ),
            )
            .returning(RCARequestRecord)
        )
        try:
            updated_row = await self._session.scalar(update_stmt)
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if updated_row is None:
            raise RCAPersistenceStoreError("Failed to update claimed RCA request")
        updated_req = _reconstruct_request_record(
            updated_row, expected_tenant_id=self._tenant_id
        )
        return ClaimRequestResult(
            disposition=ClaimDisposition.CLAIMED,
            request=updated_req,
            lease=updated_req.lease,
        )

    # ------------------------------------------------------------------------
    # T06: FENCED DURABLE CONTEXT BINDING (PRE-SCORING)
    # ------------------------------------------------------------------------

    async def bind_context_snapshot(
        self,
        *,
        command: BindContextCommand,
        caller_scope: CallerScopeBinding,
    ) -> BindContextResult:
        if type(command) is not BindContextCommand:  # noqa: E721
            raise RCAPersistenceInputError("Exact BindContextCommand required")
        if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
            raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
        if caller_scope.trusted_tenant_id != self._tenant_id:
            raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")

        req = await self.load_request(
            request_id=command.request_id,
            caller_scope=caller_scope,
            for_update=True,
        )
        if req is None:
            raise RCAPersistenceInputError(
                "RCA request not found for context binding",
                reason="REQUEST_NOT_FOUND",
            )
        server_now = await self.get_server_utc_time()
        owned = validate_context_binding(
            command=command,
            caller_scope=caller_scope,
            expected_request=req,
            reference_utc=server_now,
        )
        ctx = owned.context
        src = ctx.source
        incoming_bytes = serialize_rca_contract(ctx)

        if req.bound_context_fingerprint is not None:
            # Already bound with identical fingerprint (divergent fingerprint already
            # rejected by validate_context_binding with RCARequestIdentityConflictError).
            loaded = await self._load_context_row_and_bytes(
                incident_id=src.incident_id,
                incident_revision=src.incident_revision,
                context_fingerprint=ctx.context_fingerprint,
            )
            if loaded is None:
                raise RCAPersistenceCorruptionError(
                    "Bound context snapshot missing for context_bound request"
                )
            stored_snap, stored_bytes = loaded
            if stored_bytes != incoming_bytes:
                raise RCAPersistenceCorruptionError(
                    "Stored context snapshot bytes diverge from identical fingerprint"
                )
            return BindContextResult(
                disposition=ContextBindDisposition.ALREADY_BOUND_IDENTICAL,
                request=req,
                snapshot=stored_snap,
            )

        insert_ctx = (
            pg_insert(RCAContextSnapshotRecord)
            .values(
                tenant_id=self._tenant_id,
                incident_id=src.incident_id,
                incident_revision=Decimal(src.incident_revision),
                context_fingerprint=ctx.context_fingerprint,
                schema_version=ctx.schema_version,
                environment=src.environment,
                incident_revision_fingerprint=src.incident_revision_fingerprint,
                handoff_fingerprint=src.handoff_fingerprint,
                evidence_count=len(ctx.evidence),
                provider_count=len(ctx.providers),
                context_payload=incoming_bytes,
                created_at=server_now,
            )
            .on_conflict_do_nothing(
                index_elements=[
                    "tenant_id",
                    "incident_id",
                    "incident_revision",
                    "context_fingerprint",
                ]
            )
        )
        try:
            await self._session.execute(insert_ctx)
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc

        loaded = await self._load_context_row_and_bytes(
            incident_id=src.incident_id,
            incident_revision=src.incident_revision,
            context_fingerprint=ctx.context_fingerprint,
        )
        if loaded is None:
            raise RCAPersistenceStoreError("Failed to reload bound context snapshot")
        stored_snap, stored_bytes = loaded
        if stored_bytes != incoming_bytes:
            raise RCAPersistenceCorruptionError(
                "Existing context snapshot bytes diverge for identical fingerprint"
            )

        bound_ts = max(req.created_at, server_now)
        update_req = (
            update(RCARequestRecord)
            .where(
                RCARequestRecord.tenant_id == self._tenant_id,
                RCARequestRecord.request_id == owned.request_id,
                RCARequestRecord.claim_token == owned.claim_token,
            )
            .values(
                bound_context_fingerprint=ctx.context_fingerprint,
                context_bound_at=bound_ts,
                request_state=RequestState.CONTEXT_BOUND.value,
                updated_at=func.greatest(
                    RCARequestRecord.updated_at,
                    bound_ts,
                    func.clock_timestamp(),
                ),
            )
            .returning(RCARequestRecord)
        )
        try:
            updated_row = await self._session.scalar(update_req)
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if updated_row is None:
            raise RCAClaimLostError()
        updated_req = _reconstruct_request_record(
            updated_row, expected_tenant_id=self._tenant_id
        )
        return BindContextResult(
            disposition=ContextBindDisposition.BOUND,
            request=updated_req,
            snapshot=stored_snap,
        )

    # ------------------------------------------------------------------------
    # T07: ATOMIC 10-FIELD REGISTRATION, GENERATION ALLOCATION & SUPERSESSION
    # ------------------------------------------------------------------------

    async def register_or_link_analysis(
        self,
        *,
        command: RegisterAnalysisCommand,
        caller_scope: CallerScopeBinding,
    ) -> AnalysisRegistrationResult:
        if type(command) is not RegisterAnalysisCommand:  # noqa: E721
            raise RCAPersistenceInputError("Exact RegisterAnalysisCommand required")
        if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
            raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
        if caller_scope.trusted_tenant_id != self._tenant_id:
            raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")
        if command.incident_id != caller_scope.expected_incident_id:
            raise RCAPersistenceInputError(
                "RegisterAnalysisCommand incident_id does not match CallerScopeBinding"
            )

        # Verify Phase 4 anchor before ensuring lock anchor row on rca_incident_targets
        await self.verify_phase4_anchor(caller_scope)

        # STRICT GLOBAL LOCK ORDER:
        # 1. rca_incident_targets (tenant_id, incident_id) FOR UPDATE
        # 2. rca_requests (tenant_id, request_id) FOR UPDATE
        init_ts = await self.get_server_utc_time()
        try:
            await self._session.execute(
                pg_insert(RCAIncidentTargetRecord)
                .values(
                    tenant_id=self._tenant_id,
                    incident_id=command.incident_id,
                    created_at=init_ts,
                    last_allocated_generation=Decimal(0),
                    current_incident_revision=None,
                    current_generation=None,
                    current_analysis_id=None,
                    current_lifecycle_state=TargetLifecycleState.UNREGISTERED.value,
                    updated_at=init_ts,
                )
                .on_conflict_do_nothing(index_elements=["tenant_id", "incident_id"])
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc

        target = await self.load_incident_target(
            incident_id=command.incident_id, for_update=True
        )
        if target is None:
            raise RCAPersistenceStoreError("Failed to lock RCA incident target row")

        req = await self.load_request(
            request_id=command.request_id,
            caller_scope=caller_scope,
            for_update=True,
        )
        if req is None:
            raise RCAPersistenceInputError(
                "RCA request not found for analysis registration",
                reason="REQUEST_NOT_FOUND",
            )
        if req.bound_context_fingerprint is None or req.context_bound_at is None:
            raise RCAPersistenceInputError(
                "Cannot register analysis before durable context binding",
                reason="CONTEXT_NOT_BOUND",
            )
        bound_ctx = await self.load_context_snapshot(
            incident_id=req.incident_id,
            incident_revision=req.incident_revision,
            context_fingerprint=req.bound_context_fingerprint,
            caller_scope=caller_scope,
        )
        if bound_ctx is None:
            raise RCAPersistenceCorruptionError(
                "Request bound_context_fingerprint references missing snapshot"
            )

        server_now = await self.get_server_utc_time()
        owned = validate_analysis_registration(
            command=command,
            caller_scope=caller_scope,
            expected_request=req,
            bound_context=bound_ctx,
            reference_utc=server_now,
        )

        # Look up existing complete 10-field identity (exact deduplication)
        existing_analysis = await self.load_analysis_by_identity(
            owned.expected_identity,
            caller_scope=caller_scope,
        )
        if existing_analysis is not None:
            if existing_analysis.analysis_id != owned.expected_analysis_id:
                raise RCAPersistenceCorruptionError(
                    "Stored 10-field analysis identity has mismatched analysis_id"
                )
            existing_result = await self.load_analysis_result(
                analysis_id=existing_analysis.analysis_id,
                expected_analysis=existing_analysis,
                caller_scope=caller_scope,
            )
            linked_ts = max(req.context_bound_at, server_now)
            if existing_result is not None:
                terminal_state = (
                    RequestState.TERMINAL_FAILED
                    if existing_result.analysis.status is AnalysisStatus.FAILED
                    else RequestState.COMPLETED
                )
                upd_req = (
                    update(RCARequestRecord)
                    .where(
                        RCARequestRecord.tenant_id == self._tenant_id,
                        RCARequestRecord.request_id == owned.request_id,
                        RCARequestRecord.claim_token == owned.claim_token,
                    )
                    .values(
                        analysis_id=existing_analysis.analysis_id,
                        analysis_linked_at=linked_ts,
                        request_state=terminal_state.value,
                        claim_token=None,
                        claimed_by=None,
                        claimed_at=None,
                        claim_expires_at=None,
                        updated_at=func.greatest(
                            RCARequestRecord.updated_at,
                            linked_ts,
                            func.clock_timestamp(),
                        ),
                    )
                    .returning(RCARequestRecord)
                )
                try:
                    updated_req_row = await self._session.scalar(upd_req)
                except Exception as exc:
                    raise translate_rca_db_error(exc) from exc
                if updated_req_row is None:
                    raise RCAClaimLostError()
                updated_req = _reconstruct_request_record(
                    updated_req_row, expected_tenant_id=self._tenant_id
                )
                return AnalysisRegistrationResult(
                    disposition=RegistrationDisposition.LINKED_EXISTING_TERMINAL,
                    request=updated_req,
                    analysis=existing_analysis,
                    target=target,
                    supersession=None,
                    retained_result=existing_result.analysis,
                )

            upd_req = (
                update(RCARequestRecord)
                .where(
                    RCARequestRecord.tenant_id == self._tenant_id,
                    RCARequestRecord.request_id == owned.request_id,
                    RCARequestRecord.claim_token == owned.claim_token,
                )
                .values(
                    analysis_id=existing_analysis.analysis_id,
                    analysis_linked_at=linked_ts,
                    request_state=RequestState.ANALYSIS_LINKED.value,
                    updated_at=func.greatest(
                        RCARequestRecord.updated_at,
                        linked_ts,
                        func.clock_timestamp(),
                    ),
                )
                .returning(RCARequestRecord)
            )
            try:
                updated_req_row = await self._session.scalar(upd_req)
            except Exception as exc:
                raise translate_rca_db_error(exc) from exc
            if updated_req_row is None:
                raise RCAClaimLostError()
            updated_req = _reconstruct_request_record(
                updated_req_row, expected_tenant_id=self._tenant_id
            )
            return AnalysisRegistrationResult(
                disposition=RegistrationDisposition.LINKED_EXISTING_PENDING,
                request=updated_req,
                analysis=existing_analysis,
                target=target,
                supersession=None,
                retained_result=None,
            )

        # Branch B — 10-field identity absent: allocate next generation atomically
        if target.last_allocated_generation >= MAX_UINT64:
            raise RCAPersistenceInputError(
                "Incident generation counter reached uint64 ceiling",
                reason="GENERATION_EXHAUSTED",
            )
        next_gen = target.last_allocated_generation + 1
        ident = owned.expected_identity
        inp = req.rca_input
        input_bytes = serialize_rca_contract(inp)

        try:
            inserted_analysis_row = await self._session.scalar(
                pg_insert(RCAAnalysisRecord)
                .values(
                    tenant_id=self._tenant_id,
                    environment=ident.environment,
                    incident_id=ident.incident_id,
                    incident_revision=Decimal(ident.incident_revision),
                    incident_revision_fingerprint=ident.incident_revision_fingerprint,
                    handoff_fingerprint=ident.handoff_fingerprint,
                    context_fingerprint=ident.context_fingerprint,
                    policy_fingerprint=ident.policy_fingerprint,
                    algorithm_version=ident.algorithm_version,
                    executed_source_bundle_sha256=ident.executed_source_bundle_sha256,
                    analysis_id=owned.expected_analysis_id,
                    generation=Decimal(next_gen),
                    handoff_id=inp.source.handoff_id,
                    policy_version=inp.execution.policy_version,
                    code_revision=inp.execution.code_revision,
                    input_schema_version=inp.schema_version,
                    input_payload=input_bytes,
                    registered_at=server_now,
                )
                .returning(RCAAnalysisRecord)
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if inserted_analysis_row is None:
            raise RCAPersistenceStoreError("Failed to insert new RCA analysis row")
        new_analysis = _reconstruct_analysis_record(
            inserted_analysis_row, expected_tenant_id=self._tenant_id
        )

        # Decide target advancement (Subbranch 2a) vs late lower-revision (Subbranch 2b)
        supersession: PersistedSupersessionRecord | None = None
        advances_target = (
            target.current_analysis_id is None
            or target.current_incident_revision is None
            or target.current_generation is None
            or (ident.incident_revision, next_gen)
            > (target.current_incident_revision, target.current_generation)
        )

        if advances_target:
            if target.current_analysis_id is not None:
                assert target.current_incident_revision is not None
                assert target.current_generation is not None
                sup_reason = (
                    SupersessionReason.NEWER_INCIDENT_REVISION
                    if ident.incident_revision > target.current_incident_revision
                    else SupersessionReason.AUTHORIZED_REANALYSIS
                )
                try:
                    sup_row = await self._session.scalar(
                        pg_insert(RCAAnalysisSupersessionRecord)
                        .values(
                            tenant_id=self._tenant_id,
                            incident_id=ident.incident_id,
                            superseded_analysis_id=target.current_analysis_id,
                            superseded_incident_revision=Decimal(
                                target.current_incident_revision
                            ),
                            superseded_generation=Decimal(target.current_generation),
                            superseded_by_analysis_id=new_analysis.analysis_id,
                            superseding_incident_revision=Decimal(
                                ident.incident_revision
                            ),
                            superseding_generation=Decimal(next_gen),
                            supersession_reason=sup_reason.value,
                            superseded_at=server_now,
                        )
                        .returning(RCAAnalysisSupersessionRecord)
                    )
                except Exception as exc:
                    raise translate_rca_db_error(exc) from exc
                if sup_row is None:
                    raise RCAPersistenceStoreError(
                        "Failed to insert RCA supersession edge"
                    )
                supersession = _reconstruct_supersession_record(
                    sup_row, expected_tenant_id=self._tenant_id
                )

            upd_target = (
                update(RCAIncidentTargetRecord)
                .where(
                    RCAIncidentTargetRecord.tenant_id == self._tenant_id,
                    RCAIncidentTargetRecord.incident_id == ident.incident_id,
                )
                .values(
                    last_allocated_generation=Decimal(next_gen),
                    current_incident_revision=Decimal(ident.incident_revision),
                    current_generation=Decimal(next_gen),
                    current_analysis_id=new_analysis.analysis_id,
                    current_lifecycle_state=TargetLifecycleState.PENDING_RESULT.value,
                    updated_at=func.greatest(
                        RCAIncidentTargetRecord.updated_at,
                        func.clock_timestamp(),
                    ),
                )
                .returning(RCAIncidentTargetRecord)
            )
        else:
            # Late lower-revision registration: superseded immediately by current target
            assert target.current_analysis_id is not None
            assert target.current_incident_revision is not None
            assert target.current_generation is not None
            try:
                sup_row = await self._session.scalar(
                    pg_insert(RCAAnalysisSupersessionRecord)
                    .values(
                        tenant_id=self._tenant_id,
                        incident_id=ident.incident_id,
                        superseded_analysis_id=new_analysis.analysis_id,
                        superseded_incident_revision=Decimal(ident.incident_revision),
                        superseded_generation=Decimal(next_gen),
                        superseded_by_analysis_id=target.current_analysis_id,
                        superseding_incident_revision=Decimal(
                            target.current_incident_revision
                        ),
                        superseding_generation=Decimal(target.current_generation),
                        supersession_reason=SupersessionReason.NEWER_INCIDENT_REVISION.value,
                        superseded_at=server_now,
                    )
                    .returning(RCAAnalysisSupersessionRecord)
                )
            except Exception as exc:
                raise translate_rca_db_error(exc) from exc
            if sup_row is None:
                raise RCAPersistenceStoreError(
                    "Failed to insert late-revision RCA supersession edge"
                )
            supersession = _reconstruct_supersession_record(
                sup_row, expected_tenant_id=self._tenant_id
            )

            upd_target = (
                update(RCAIncidentTargetRecord)
                .where(
                    RCAIncidentTargetRecord.tenant_id == self._tenant_id,
                    RCAIncidentTargetRecord.incident_id == ident.incident_id,
                )
                .values(
                    last_allocated_generation=Decimal(next_gen),
                    updated_at=func.greatest(
                        RCAIncidentTargetRecord.updated_at,
                        func.clock_timestamp(),
                    ),
                )
                .returning(RCAIncidentTargetRecord)
            )

        try:
            updated_target_row = await self._session.scalar(upd_target)
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if updated_target_row is None:
            raise RCAPersistenceStoreError("Failed to update RCA incident target")
        updated_target = _reconstruct_target_record(
            updated_target_row, expected_tenant_id=self._tenant_id
        )

        linked_ts = max(req.context_bound_at, server_now)
        upd_req = (
            update(RCARequestRecord)
            .where(
                RCARequestRecord.tenant_id == self._tenant_id,
                RCARequestRecord.request_id == owned.request_id,
                RCARequestRecord.claim_token == owned.claim_token,
            )
            .values(
                analysis_id=new_analysis.analysis_id,
                analysis_linked_at=linked_ts,
                request_state=RequestState.ANALYSIS_LINKED.value,
                updated_at=func.greatest(
                    RCARequestRecord.updated_at,
                    linked_ts,
                    func.clock_timestamp(),
                ),
            )
            .returning(RCARequestRecord)
        )
        try:
            updated_req_row = await self._session.scalar(upd_req)
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if updated_req_row is None:
            raise RCAClaimLostError()
        updated_req = _reconstruct_request_record(
            updated_req_row, expected_tenant_id=self._tenant_id
        )

        return AnalysisRegistrationResult(
            disposition=RegistrationDisposition.REGISTERED_NEW,
            request=updated_req,
            analysis=new_analysis,
            target=updated_target,
            supersession=supersession,
            retained_result=None,
        )

    # ------------------------------------------------------------------------
    # T08: FENCED TERMINAL ANALYSIS RESULT COMMIT
    # ------------------------------------------------------------------------

    async def commit_analysis_result(
        self,
        *,
        command: CommitAnalysisResultCommand,
        caller_scope: CallerScopeBinding,
        explanation_bundle: ExplanationValidationBundle | None = None,
    ) -> CommitAnalysisResultOutcome:
        if type(command) is not CommitAnalysisResultCommand:  # noqa: E721
            raise RCAPersistenceInputError("Exact CommitAnalysisResultCommand required")
        if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
            raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
        if caller_scope.trusted_tenant_id != self._tenant_id:
            raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")
        if command.incident_id != caller_scope.expected_incident_id:
            raise RCAPersistenceInputError(
                "CommitAnalysisResultCommand incident_id does not match CallerScopeBinding"
            )

        # STRICT GLOBAL LOCK ORDER:
        # 1. rca_incident_targets (tenant_id, incident_id) FOR UPDATE
        # 2. rca_requests (tenant_id, request_id) FOR UPDATE
        target = await self.load_incident_target(
            incident_id=command.incident_id, for_update=True
        )
        if target is None:
            raise RCAPersistenceInputError(
                "Incident target does not exist for result completion",
                reason="TARGET_NOT_FOUND",
            )
        req = await self.load_request(
            request_id=command.request_id,
            caller_scope=caller_scope,
            for_update=True,
        )
        if req is None:
            raise RCAPersistenceInputError(
                "RCA request not found for result completion",
                reason="REQUEST_NOT_FOUND",
            )
        if req.analysis_id is None:
            raise RCAPersistenceInputError(
                "Completion requires a linked analysis_id on request",
                reason="INVALID_REQUEST_STATE",
            )
        reg = await self.load_analysis(
            analysis_id=req.analysis_id,
            caller_scope=caller_scope,
        )
        if reg is None:
            raise RCAPersistenceCorruptionError(
                "Linked request references missing analysis registration"
            )

        server_now = await self.get_server_utc_time()
        owned = validate_analysis_completion(
            command=command,
            caller_scope=caller_scope,
            expected_request=req,
            expected_registration=reg,
            explanation_bundle=explanation_bundle,
            reference_utc=server_now,
        )
        analysis = owned.analysis
        analysis_bytes = serialize_rca_contract(analysis)
        reason_str = analysis.reason.value if analysis.reason is not None else None

        insert_res = (
            pg_insert(RCAAnalysisResultRecord)
            .values(
                tenant_id=self._tenant_id,
                analysis_id=analysis.analysis_id,
                schema_version=analysis.schema_version,
                status=analysis.status.value,
                reason=reason_str,
                truncated=analysis.truncated,
                hypothesis_count=len(analysis.hypotheses),
                result_fingerprint=analysis.result_fingerprint,
                analysis_payload=analysis_bytes,
                committed_at=server_now,
            )
            .on_conflict_do_nothing(index_elements=["tenant_id", "analysis_id"])
            .returning(RCAAnalysisResultRecord)
        )
        try:
            inserted_res_row = await self._session.scalar(insert_res)
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc

        if inserted_res_row is not None:
            persisted_result, _ = _reconstruct_result_record(
                inserted_res_row, expected_tenant_id=self._tenant_id
            )
            disposition = CompletionDisposition.COMMITTED_NEW
        else:
            existing_res = await self.load_analysis_result(
                analysis_id=analysis.analysis_id,
                expected_analysis=reg,
                caller_scope=caller_scope,
            )
            if existing_res is None:
                raise RCAPersistenceStoreError(
                    "Conflicting analysis result could not be reloaded"
                )
            disposition = classify_result_settlement_conflict(
                existing=existing_res,
                incoming=analysis,
            )
            persisted_result = existing_res

        is_failed = analysis.status is AnalysisStatus.FAILED
        updated_target = target
        if (
            target.current_analysis_id == analysis.analysis_id
            and target.current_lifecycle_state is TargetLifecycleState.PENDING_RESULT
        ):
            target_state = (
                TargetLifecycleState.TERMINAL_FAILED
                if is_failed
                else TargetLifecycleState.COMPLETED
            )
            upd_target = (
                update(RCAIncidentTargetRecord)
                .where(
                    RCAIncidentTargetRecord.tenant_id == self._tenant_id,
                    RCAIncidentTargetRecord.incident_id == command.incident_id,
                )
                .values(
                    current_lifecycle_state=target_state.value,
                    updated_at=func.greatest(
                        RCAIncidentTargetRecord.updated_at,
                        func.clock_timestamp(),
                    ),
                )
                .returning(RCAIncidentTargetRecord)
            )
            try:
                updated_target_row = await self._session.scalar(upd_target)
            except Exception as exc:
                raise translate_rca_db_error(exc) from exc
            if updated_target_row is None:
                raise RCAPersistenceStoreError(
                    "Failed to settle RCA incident target state"
                )
            updated_target = _reconstruct_target_record(
                updated_target_row, expected_tenant_id=self._tenant_id
            )

        req_terminal_state = (
            RequestState.TERMINAL_FAILED if is_failed else RequestState.COMPLETED
        )
        upd_req = (
            update(RCARequestRecord)
            .where(
                RCARequestRecord.tenant_id == self._tenant_id,
                RCARequestRecord.request_id == owned.request_id,
                RCARequestRecord.claim_token == owned.claim_token,
            )
            .values(
                request_state=req_terminal_state.value,
                claim_token=None,
                claimed_by=None,
                claimed_at=None,
                claim_expires_at=None,
                updated_at=func.greatest(
                    RCARequestRecord.updated_at,
                    func.clock_timestamp(),
                ),
            )
            .returning(RCARequestRecord)
        )
        try:
            updated_req_row = await self._session.scalar(upd_req)
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if updated_req_row is None:
            raise RCAClaimLostError()
        updated_req = _reconstruct_request_record(
            updated_req_row, expected_tenant_id=self._tenant_id
        )

        if owned.attempt is not None:
            assert req.lease is not None
            attempt_bytes = serialize_rca_contract(owned.attempt)
            try:
                await self._session.execute(
                    pg_insert(RCARunAttemptRecord).values(
                        tenant_id=self._tenant_id,
                        attempt_id=owned.attempt.attempt_id,
                        request_id=owned.request_id,
                        attempt_number=req.attempt_count,
                        claim_token=owned.claim_token,
                        worker_id=req.lease.claimed_by,
                        analysis_id=analysis.analysis_id,
                        identity_unavailable_reason=None,
                        outcome=AttemptOutcome.TERMINAL_COMMITTED.value,
                        failure_stage=None,
                        failure_code=None,
                        started_at=owned.attempt.started_at,
                        finished_at=owned.attempt.finished_at,
                        duration_seconds=owned.attempt.duration_seconds,
                        attempt_payload=attempt_bytes,
                        recorded_at=server_now,
                    )
                )
            except Exception as exc:
                raise translate_rca_db_error(exc) from exc

        return CommitAnalysisResultOutcome(
            disposition=disposition,
            request=updated_req,
            result=persisted_result,
            target=updated_target,
        )

    # ------------------------------------------------------------------------
    # T09: FENCED RECOVERABLE ATTEMPT FAILURE & LEASE RELEASE
    # ------------------------------------------------------------------------

    async def record_attempt_failure(
        self,
        *,
        command: RecordRecoverableAttemptFailureCommand,
        caller_scope: CallerScopeBinding,
    ) -> RecordAttemptFailureResult:
        if type(command) is not RecordRecoverableAttemptFailureCommand:  # noqa: E721
            raise RCAPersistenceInputError(
                "Exact RecordRecoverableAttemptFailureCommand required"
            )
        if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
            raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
        if caller_scope.trusted_tenant_id != self._tenant_id:
            raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")

        req = await self.load_request(
            request_id=command.request_id,
            caller_scope=caller_scope,
            for_update=True,
        )
        if req is None:
            raise RCAPersistenceInputError(
                "RCA request not found for recoverable attempt failure",
                reason="REQUEST_NOT_FOUND",
            )
        server_now = await self.get_server_utc_time()
        owned = validate_recoverable_attempt_failure(
            command=command,
            caller_scope=caller_scope,
            expected_request=req,
            reference_utc=server_now,
        )
        if req.lease is None or owned.worker_id != req.lease.claimed_by:
            raise RCAPersistenceInputError(
                "Attempt failure worker_id does not match active lease owner",
                reason="WORKER_ID_MISMATCH",
            )
        primary_failure = owned.attempt.failures[0]
        attempt_bytes = serialize_rca_contract(owned.attempt)

        try:
            inserted_attempt_row = await self._session.scalar(
                pg_insert(RCARunAttemptRecord)
                .values(
                    tenant_id=self._tenant_id,
                    attempt_id=owned.attempt.attempt_id,
                    request_id=owned.request_id,
                    attempt_number=owned.attempt_number,
                    claim_token=owned.claim_token,
                    worker_id=owned.worker_id,
                    analysis_id=owned.attempt.analysis_id,
                    identity_unavailable_reason=owned.attempt.identity_unavailable_reason,
                    outcome=AttemptOutcome.RECOVERABLE_FAILURE.value,
                    failure_stage=primary_failure.stage,
                    failure_code=primary_failure.code.value,
                    started_at=owned.attempt.started_at,
                    finished_at=owned.attempt.finished_at,
                    duration_seconds=owned.attempt.duration_seconds,
                    attempt_payload=attempt_bytes,
                    recorded_at=server_now,
                )
                .returning(RCARunAttemptRecord)
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if inserted_attempt_row is None:
            raise RCAPersistenceStoreError("Failed to insert RCA run attempt row")
        persisted_attempt = _reconstruct_attempt_record(
            inserted_attempt_row, expected_tenant_id=self._tenant_id
        )

        upd_req = (
            update(RCARequestRecord)
            .where(
                RCARequestRecord.tenant_id == self._tenant_id,
                RCARequestRecord.request_id == owned.request_id,
                RCARequestRecord.claim_token == owned.claim_token,
            )
            .values(
                claim_token=None,
                claimed_by=None,
                claimed_at=None,
                claim_expires_at=None,
                last_error_code=primary_failure.code.value,
                updated_at=func.greatest(
                    RCARequestRecord.updated_at,
                    func.clock_timestamp(),
                ),
            )
            .returning(RCARequestRecord)
        )
        try:
            updated_req_row = await self._session.scalar(upd_req)
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        if updated_req_row is None:
            raise RCAClaimLostError()
        updated_req = _reconstruct_request_record(
            updated_req_row, expected_tenant_id=self._tenant_id
        )
        return RecordAttemptFailureResult(
            attempt=persisted_attempt,
            request=updated_req,
        )

    # ------------------------------------------------------------------------
    # T10: READ-ONLY CURRENT & HISTORICAL RECONCILIATION
    # ------------------------------------------------------------------------

    async def reconcile_current_incident_rca(
        self,
        *,
        incident_id: UUID,
        trusted_environment: str | None = None,
    ) -> CurrentIncidentRCAResolution:
        _require_uuid(incident_id, "incident_id")
        if trusted_environment is not None and type(trusted_environment) is not str:  # noqa: E721
            raise RCAPersistenceInputError("trusted_environment must be a string")
        await self._verify_tenant_context()

        try:
            inc_row = (
                await self._session.execute(
                    select(
                        IncidentRecord.revision,
                        IncidentRecord.environment,
                    ).where(
                        IncidentRecord.tenant_id == self._tenant_id,
                        IncidentRecord.incident_id == incident_id,
                    )
                )
            ).first()
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc

        if inc_row is None:
            return CurrentIncidentRCAResolution(
                tenant_id=self._tenant_id,
                incident_id=incident_id,
                state=CurrentResolutionState.INCIDENT_NOT_FOUND,
                authoritative_incident_revision=None,
                current_analysis_id=None,
                current_generation=None,
                current_result=None,
            )

        auth_rev = _decimal_to_uint64(inc_row[0])
        inc_env = str(inc_row[1])
        if trusted_environment is not None and inc_env != trusted_environment:
            raise RCAPersistenceInputError(
                "Authoritative Phase 4 incident environment mismatch",
                stage="INPUT",
                reason="PHASE4_ANCHOR_MISMATCH",
            )

        target = await self.load_incident_target(
            incident_id=incident_id, for_update=False
        )
        if (
            target is None
            or target.current_lifecycle_state is TargetLifecycleState.UNREGISTERED
            or target.current_incident_revision is None
            or target.current_generation is None
            or target.current_analysis_id is None
        ):
            return CurrentIncidentRCAResolution(
                tenant_id=self._tenant_id,
                incident_id=incident_id,
                state=CurrentResolutionState.PENDING_ANALYSIS,
                authoritative_incident_revision=auth_rev,
                current_analysis_id=None,
                current_generation=None,
                current_result=None,
            )

        if target.current_incident_revision > auth_rev:
            raise RCAPersistenceCorruptionError(
                "Current incident target revision exceeds authoritative Phase 4 revision"
            )
        if auth_rev > target.current_incident_revision:
            return CurrentIncidentRCAResolution(
                tenant_id=self._tenant_id,
                incident_id=incident_id,
                state=CurrentResolutionState.PENDING_ANALYSIS,
                authoritative_incident_revision=auth_rev,
                current_analysis_id=None,
                current_generation=None,
                current_result=None,
            )

        if target.current_lifecycle_state is TargetLifecycleState.PENDING_RESULT:
            return CurrentIncidentRCAResolution(
                tenant_id=self._tenant_id,
                incident_id=incident_id,
                state=CurrentResolutionState.PENDING_ANALYSIS,
                authoritative_incident_revision=auth_rev,
                current_analysis_id=target.current_analysis_id,
                current_generation=target.current_generation,
                current_result=None,
            )

        reg = await self.load_analysis(analysis_id=target.current_analysis_id)
        if reg is None:
            raise RCAPersistenceCorruptionError(
                "Current incident target references missing analysis registration"
            )
        if (
            reg.identity.incident_id != incident_id
            or reg.identity.incident_revision != target.current_incident_revision
            or reg.generation != target.current_generation
        ):
            raise RCAPersistenceCorruptionError(
                "Current incident target metadata disagrees with analysis registration"
            )
        res_record = await self.load_analysis_result(
            analysis_id=target.current_analysis_id,
            expected_analysis=reg,
        )
        if res_record is None:
            raise RCAPersistenceCorruptionError(
                "Settled incident target is missing its committed result"
            )

        if target.current_lifecycle_state is TargetLifecycleState.TERMINAL_FAILED:
            if res_record.analysis.status is not AnalysisStatus.FAILED:
                raise RCAPersistenceCorruptionError(
                    "terminal_failed target points to non-FAILED result"
                )
            return CurrentIncidentRCAResolution(
                tenant_id=self._tenant_id,
                incident_id=incident_id,
                state=CurrentResolutionState.TERMINAL_FAILED,
                authoritative_incident_revision=auth_rev,
                current_analysis_id=target.current_analysis_id,
                current_generation=target.current_generation,
                current_result=res_record.analysis,
            )

        if res_record.analysis.status in (
            AnalysisStatus.FAILED,
            AnalysisStatus.SUPERSEDED,
        ):
            raise RCAPersistenceCorruptionError(
                "completed target points to FAILED or SUPERSEDED result"
            )
        return CurrentIncidentRCAResolution(
            tenant_id=self._tenant_id,
            incident_id=incident_id,
            state=CurrentResolutionState.AVAILABLE,
            authoritative_incident_revision=auth_rev,
            current_analysis_id=target.current_analysis_id,
            current_generation=target.current_generation,
            current_result=res_record.analysis,
        )

    async def load_historical_analysis(
        self,
        *,
        analysis_id: UUID,
        expected_incident_id: UUID | None = None,
    ) -> HistoricalAnalysisView | None:
        _require_uuid(analysis_id, "analysis_id")
        if expected_incident_id is not None:
            _require_uuid(expected_incident_id, "expected_incident_id")
        await self._verify_tenant_context()

        reg = await self.load_analysis(analysis_id=analysis_id)
        if reg is None:
            return None
        if (
            expected_incident_id is not None
            and reg.identity.incident_id != expected_incident_id
        ):
            raise RCAPersistenceInputError(
                "Requested analysis does not belong to expected incident",
                reason="INCIDENT_MISMATCH",
            )
        res_record = await self.load_analysis_result(
            analysis_id=analysis_id,
            expected_analysis=reg,
        )
        supersession = await self.load_supersession(superseded_analysis_id=analysis_id)
        target = await self.load_incident_target(
            incident_id=reg.identity.incident_id, for_update=False
        )
        try:
            auth_rev_raw = await self._session.scalar(
                select(IncidentRecord.revision).where(
                    IncidentRecord.tenant_id == self._tenant_id,
                    IncidentRecord.incident_id == reg.identity.incident_id,
                )
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from exc
        auth_rev = (
            _decimal_to_uint64(auth_rev_raw) if auth_rev_raw is not None else None
        )
        if (
            auth_rev is not None
            and target is not None
            and target.current_incident_revision is not None
            and target.current_incident_revision > auth_rev
        ):
            raise RCAPersistenceCorruptionError(
                "Current incident target revision exceeds authoritative Phase 4 revision"
            )
        is_current = (
            auth_rev is not None
            and target is not None
            and target.current_incident_revision == auth_rev
            and target.current_analysis_id == analysis_id
            and supersession is None
        )
        return HistoricalAnalysisView(
            analysis=reg,
            result=res_record,
            supersession=supersession,
            is_current=is_current,
        )


__all__ = [
    "AdmissionDisposition",
    "AdmitDeliveryCommand",
    "AdmitReanalysisCommand",
    "AnalysisRegistrationResult",
    "AttemptOutcome",
    "BindContextCommand",
    "BindContextResult",
    "CallerScopeBinding",
    "ClaimDisposition",
    "ClaimLease",
    "ClaimRequestCommand",
    "ClaimRequestResult",
    "CommandKind",
    "CommitAnalysisResultCommand",
    "CommitAnalysisResultOutcome",
    "CompletionDisposition",
    "ContextBindDisposition",
    "ContextMode",
    "CurrentIncidentRCAResolution",
    "CurrentResolutionState",
    "ExplanationValidationBundle",
    "HistoricalAnalysisView",
    "PersistedAnalysisRecord",
    "PersistedAnalysisResultRecord",
    "PersistedContextSnapshotRecord",
    "PersistedIncidentTargetRecord",
    "PersistedRequestRecord",
    "PersistedRunAttemptRecord",
    "PersistedSupersessionRecord",
    "Phase4IncidentAnchor",
    "RCAAnalysisIdentityConflictError",
    "RCAClaimLostError",
    "RCAExecutionPinMismatchError",
    "RCAPersistenceCorruptionError",
    "RCAPersistenceError",
    "RCAPersistenceInputError",
    "RCAPersistenceLimitError",
    "RCAPersistenceRepository",
    "RCAPersistenceStoreError",
    "RCAPersistenceTenantError",
    "RCAReanalysisUnauthorizedError",
    "RCARequestIdentityConflictError",
    "ReanalysisAuthorization",
    "RecordAttemptFailureResult",
    "RecordRecoverableAttemptFailureCommand",
    "RegisterAnalysisCommand",
    "RegistrationDisposition",
    "RequestAdmissionResult",
    "RequestState",
    "SqlAlchemyRCARepository",
    "SupersessionReason",
    "TargetLifecycleState",
    "derive_analysis_identity_from_bound",
    "translate_rca_db_error",
    "verify_runtime_role_and_isolation",
]
