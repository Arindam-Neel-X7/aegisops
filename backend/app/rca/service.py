"""Short-transaction RCA persistence lifecycle service for Phase 5.

Implements Task 5.9-S1 against approved Task 5.9-A1-R1, C1-R1, M1-R1, and RP1:
1. Owns each short ``READ COMMITTED`` database transaction via ``async_sessionmaker``,
   enforcing ``verify_runtime_role_and_isolation()`` (non-superuser, ``NOBYPASSRLS``)
   and transaction-local tenant binding (``app.current_tenant_id``) on every call.
2. Exposes all 9 atomic lifecycle transitions (T01–T10) both on
   ``RCAPersistenceService`` and as module-level functions matching A1-R1 Table 3.2.
3. Composes repository operations into the approved replay, authorized reanalysis,
   recoverable-failure, and terminal-result lifecycle:
       admission -> claim -> durable context binding -> registration/generation -> immutable result
4. Keeps all external context-provider queries and RCA scoring/explanation computation
   strictly OUTSIDE any database session, transaction, or row lock.
5. Guarantees zero context queries after durable context binding or on completed replay,
   returns retained immutable results despite changed worker defaults, fences unfinished
   work on incompatible pins with ``EXECUTION_PIN_MISMATCH``, preserves context/identity/
   generation across recoverable failures, and never mutates Phase 4 or agent-owned state.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import math
from typing import TYPE_CHECKING, Any, Literal, Protocol, TypeVar, runtime_checkable
from uuid import UUID, uuid4

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

if TYPE_CHECKING:
    from app.rca.observability import RCAObserver
    from app.rca.observability_contracts import RCAObservationProvenance

from app.correlation.models import MAX_UINT64
from app.rca.config import contains_unsafe_rca_text
from app.rca.context import RCAContextAssemblyError, RCAContextLimitError
from app.rca.identity import derive_request_id
from app.rca.models import (
    DeliveryRequestIdentity,
    ExecutionPins,
    FailureCode,
    Fingerprint,
    Identifier,
    RCAAnalysis,
    RCAAnalysisIdentity,
    RCAContextSnapshot,
    RCAFailure,
    RCAInput,
    RCARunAttempt,
    ReanalysisRequestIdentity,
)
from app.rca.persistence_contracts import (
    DEFAULT_CLAIM_LEASE_SECONDS,
    MAX_CLAIM_LEASE_SECONDS,
    MIN_CLAIM_LEASE_SECONDS,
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
    ReanalysisAuthorization,
    RecordRecoverableAttemptFailureCommand,
    RegisterAnalysisCommand,
    RegistrationDisposition,
    RequestAdmissionResult,
    RequestState,
    SupersessionReason,
    TargetLifecycleState,
    TransportCoordinates,
    compute_delivery_admission_digest,
    compute_reanalysis_admission_digest,
    derive_analysis_identity_from_bound,
    serialize_persistence_contract,
    validate_delivery_admission,
    validate_reanalysis_admission,
)
from app.rca.repository import (
    Phase4IncidentAnchor,
    RCAAnalysisIdentityConflictError,
    RCAClaimLostError,
    RCAExecutionPinMismatchError,
    RCAPersistenceCorruptionError,
    RCAPersistenceError,
    RCAPersistenceInputError,
    RCAPersistenceLimitError,
    RCAPersistenceRepository,
    RCAPersistenceStoreError,
    RCAPersistenceTenantError,
    RCAReanalysisUnauthorizedError,
    RCARequestIdentityConflictError,
    RecordAttemptFailureResult,
    SqlAlchemyRCARepository,
    translate_rca_db_error,
    verify_runtime_role_and_isolation,
)
from pydantic import TypeAdapter

_IDENTIFIER_ADAPTER: TypeAdapter[str] = TypeAdapter(Identifier)
_FINGERPRINT_ADAPTER: TypeAdapter[str] = TypeAdapter(Fingerprint)
_T = TypeVar("_T")

DEFAULT_WORKER_ID: str = "phase5-rca-persistence-worker"

FailureStage = Literal[
    "INPUT", "CONTEXT", "CANDIDATES", "SCORING", "PERSISTENCE", "HANDOFF"
]


# ============================================================================
# LIFECYCLE OUTCOME, PORTS & RECOVERABLE EXECUTION SIGNAL
# ============================================================================


class LifecycleOutcome(StrEnum):
    """Closed outcome taxonomy for composed RCA persistence lifecycle execution."""

    RETURNED_RETAINED_RESULT = "RETURNED_RETAINED_RESULT"
    LINKED_EXISTING_RESULT = "LINKED_EXISTING_RESULT"
    COMMITTED_RESULT = "COMMITTED_RESULT"
    ALREADY_CLAIMED = "ALREADY_CLAIMED"
    RECOVERABLE_FAILURE_RECORDED = "RECOVERABLE_FAILURE_RECORDED"


class RCALifecycleExecutionError(RCAPersistenceError):
    """Typed error raised by external context-provider or computation ports.

    When ``recoverable=True``, the composed lifecycle records an immutable
    ``RECOVERABLE_FAILURE`` row in ``rca_run_attempts``, releases the claim lease,
    and preserves the request's bound context, analysis identity, and generation.
    """

    def __init__(
        self,
        message: str = "RCA lifecycle execution stage failed",
        *,
        stage: FailureStage = "SCORING",
        code: FailureCode = FailureCode.SCORING_FAILURE,
        recoverable: bool = True,
        reason: str = "LIFECYCLE_EXECUTION_FAILURE",
    ) -> None:
        super().__init__(
            message,
            code=code,
            recoverable=recoverable,
            stage=stage,
            reason=reason,
        )


@dataclass(frozen=True)
class AnalysisComputationInput:
    """Immutable inputs handed to pure computation strictly outside DB locks."""

    request: PersistedRequestRecord
    analysis_registration: PersistedAnalysisRecord
    bound_context: PersistedContextSnapshotRecord


@dataclass(frozen=True)
class AnalysisComputationOutput:
    """Immutable computation result plus optional Task 5.8 explanation bundle."""

    analysis: RCAAnalysis
    explanation_bundle: ExplanationValidationBundle | None = None


@runtime_checkable
class ContextProviderPort(Protocol):
    """Read-only external context assembly port invoked outside DB locks."""

    async def __call__(self, rca_input: RCAInput) -> RCAContextSnapshot: ...


@runtime_checkable
class AnalysisComputationPort(Protocol):
    """Pure RCA computation port invoked outside DB locks after registration."""

    async def __call__(
        self, computation_input: AnalysisComputationInput
    ) -> AnalysisComputationOutput | RCAAnalysis: ...


RepositoryFactory = Callable[[AsyncSession, UUID], RCAPersistenceRepository]
AuthorizationVerifier = Callable[[ReanalysisAuthorization], bool]


@dataclass(frozen=True)
class LifecycleExecutionResult:
    """Structured outcome of composed RCA persistence lifecycle orchestration."""

    outcome: LifecycleOutcome
    request: PersistedRequestRecord
    admission_disposition: AdmissionDisposition | None = None
    bound_context: PersistedContextSnapshotRecord | None = None
    registration: PersistedAnalysisRecord | None = None
    registration_disposition: RegistrationDisposition | None = None
    analysis: RCAAnalysis | None = None
    completion_disposition: CompletionDisposition | None = None
    target: PersistedIncidentTargetRecord | None = None
    supersession: PersistedSupersessionRecord | None = None
    recorded_attempt: PersistedRunAttemptRecord | None = None
    failure: RCAFailure | None = None
    context_queries: int = 0
    computation_invocations: int = 0


# ============================================================================
# PRE-SQL VALIDATION & ADMISSION COMMAND BUILDERS
# ============================================================================


def _require_uuid(value: object, label: str) -> UUID:
    if type(value) is not UUID:  # noqa: E721
        raise RCAPersistenceInputError(f"Exact UUID required for {label}")
    return value


def _require_uint64_positive(value: object, label: str) -> int:
    if type(value) is not int or not (1 <= value <= MAX_UINT64):  # noqa: E721
        raise RCAPersistenceInputError(f"Positive uint64 required for {label}")
    return value


def _require_fingerprint(value: object, label: str) -> str:
    if type(value) is not str:  # noqa: E721
        raise RCAPersistenceInputError(f"Exact 64-hex fingerprint required for {label}")
    try:
        return _FINGERPRINT_ADAPTER.validate_python(value)
    except Exception as exc:
        raise RCAPersistenceInputError(
            f"Invalid 64-hex fingerprint for {label}"
        ) from exc


def _require_safe_identifier(value: object, label: str) -> str:
    if type(value) is not str:  # noqa: E721
        raise RCAPersistenceInputError(f"Exact string required for {label}")
    try:
        validated = _IDENTIFIER_ADAPTER.validate_python(value)
    except Exception as exc:
        raise RCAPersistenceInputError(f"Invalid identifier for {label}") from exc
    if contains_unsafe_rca_text(validated):
        raise RCAPersistenceInputError(f"Unsafe text rejected for {label}")
    return validated


def _require_lease_seconds(value: object) -> int:
    if (
        type(value) is not int  # noqa: E721
        or not (MIN_CLAIM_LEASE_SECONDS <= value <= MAX_CLAIM_LEASE_SECONDS)
    ):
        raise RCAPersistenceInputError(
            f"lease_seconds must be an int in [{MIN_CLAIM_LEASE_SECONDS}, {MAX_CLAIM_LEASE_SECONDS}]"
        )
    return value


def _require_caller_scope(caller_scope: CallerScopeBinding) -> CallerScopeBinding:
    if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
        raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
    try:
        serialize_persistence_contract(caller_scope)
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceTenantError("Invalid CallerScopeBinding") from exc
    return caller_scope


def _build_attempt_record_model(
    *,
    request_id: UUID,
    analysis_id: UUID | None,
    started_at: datetime,
    failures: tuple[RCAFailure, ...] = (),
) -> RCARunAttempt:
    now_utc = datetime.now(timezone.utc)
    finished_at = now_utc if now_utc >= started_at else started_at
    duration_seconds = float((finished_at - started_at).total_seconds())
    if not math.isfinite(duration_seconds) or duration_seconds < 0.0:
        duration_seconds = 0.0
    unavailable_reason: Literal["CONTEXT_NOT_BOUND"] | None = (
        "CONTEXT_NOT_BOUND" if analysis_id is None else None
    )
    return RCARunAttempt(
        attempt_id=uuid4(),
        request_id=request_id,
        analysis_id=analysis_id,
        identity_unavailable_reason=unavailable_reason,
        started_at=started_at,
        finished_at=finished_at,
        duration_seconds=duration_seconds,
        failures=failures,
    )


def _extract_recoverable_failure(
    exc: Exception,
    *,
    allow_unbound_only: bool,
    store_error_stage: FailureStage,
) -> RCAFailure | None:
    """Return a recoverable RCAFailure if exc represents a recordable attempt failure."""
    failure: RCAFailure | None = None
    if isinstance(exc, RCALifecycleExecutionError):
        if exc.recoverable:
            failure = exc.failure
    elif isinstance(exc, (RCAContextAssemblyError, RCAContextLimitError)):
        if exc.failure.recoverable:
            failure = exc.failure
    elif isinstance(exc, RCAPersistenceStoreError):
        failure = RCAFailure(
            stage=store_error_stage,
            code=FailureCode.PERSISTENCE_FAILURE,
            recoverable=True,
        )
    if failure is None:
        return None
    if allow_unbound_only and failure.stage not in ("INPUT", "CONTEXT"):
        return None
    return failure


def build_delivery_admission_command(
    *,
    publication_event_id: UUID,
    rca_input: RCAInput,
    transport: TransportCoordinates | None = None,
) -> AdmitDeliveryCommand:
    """Build a canonical DELIVERY admission command with frozen A1-R1 digest."""
    peid = _require_uuid(publication_event_id, "publication_event_id")
    if type(rca_input) is not RCAInput:  # noqa: E721
        raise RCAPersistenceInputError("Exact RCAInput required")
    if transport is not None and type(transport) is not TransportCoordinates:  # noqa: E721
        raise RCAPersistenceInputError("Exact TransportCoordinates required")
    try:
        identity = DeliveryRequestIdentity(
            tenant_id=rca_input.source.tenant_id,
            environment=rca_input.source.environment,
            publication_event_id=peid,
        )
        digest = compute_delivery_admission_digest(
            publication_event_id=peid,
            rca_input=rca_input,
        )
        return AdmitDeliveryCommand(
            request_id=derive_request_id(identity),
            identity=identity,
            rca_input=rca_input,
            request_payload_sha256=digest,
            transport=transport,
        )
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceInputError("Cannot construct AdmitDeliveryCommand") from exc


def build_reanalysis_admission_command(
    *,
    request_token: UUID,
    context_mode: Literal[ContextMode.REUSE_BOUND, ContextMode.REFRESH],
    authorization: ReanalysisAuthorization,
    rca_input: RCAInput,
    reused_context_fingerprint: str | None = None,
) -> AdmitReanalysisCommand:
    """Build a canonical authorized REANALYSE admission command with A1-R1 digest."""
    token = _require_uuid(request_token, "request_token")
    if context_mode not in (ContextMode.REUSE_BOUND, ContextMode.REFRESH):
        raise RCAPersistenceInputError("Invalid REANALYSE context_mode")
    if type(authorization) is not ReanalysisAuthorization:  # noqa: E721
        raise RCAPersistenceInputError("Exact ReanalysisAuthorization required")
    if type(rca_input) is not RCAInput:  # noqa: E721
        raise RCAPersistenceInputError("Exact RCAInput required")
    try:
        identity = ReanalysisRequestIdentity(
            tenant_id=rca_input.source.tenant_id,
            environment=rca_input.source.environment,
            request_token=token,
        )
        digest = compute_reanalysis_admission_digest(
            request_token=token,
            context_mode=context_mode,
            reused_context_fingerprint=reused_context_fingerprint,
            authorization=authorization,
            rca_input=rca_input,
        )
        return AdmitReanalysisCommand(
            request_id=derive_request_id(identity),
            identity=identity,
            context_mode=context_mode,
            reused_context_fingerprint=reused_context_fingerprint,
            authorization=authorization,
            rca_input=rca_input,
            request_payload_sha256=digest,
        )
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceInputError(
            "Cannot construct AdmitReanalysisCommand"
        ) from exc


# ============================================================================
# PERSISTENCE LIFECYCLE SERVICE
# ============================================================================


def _classify_persistence_exception(exc: BaseException) -> tuple[str, bool | None]:
    """Map an existing persistence/lifecycle exception to a closed failure_code and bool recoverability."""
    rec: bool | None = None
    try:
        if isinstance(exc, (RCAPersistenceError, RCALifecycleExecutionError)):
            p_rec = exc.recoverable
            if type(p_rec) is bool:  # noqa: E721
                rec = p_rec
        else:
            failure = getattr(exc, "failure", None)
            if failure is not None:
                f_rec = getattr(failure, "recoverable", None)
                if type(f_rec) is bool:  # noqa: E721
                    rec = f_rec
    except Exception:
        rec = None

    if isinstance(
        exc,
        (
            RCARequestIdentityConflictError,
            RCAAnalysisIdentityConflictError,
            RCAClaimLostError,
        ),
    ):
        return "PERSISTENCE_CONFLICT", rec
    if isinstance(exc, RCAReanalysisUnauthorizedError):
        return "READ_DENIED", rec
    if isinstance(exc, (RCAPersistenceTenantError, RCAExecutionPinMismatchError)):
        return "TENANT_OR_VERSION_MISMATCH", rec
    if isinstance(exc, RCAPersistenceInputError):
        return "INVALID_HANDOFF", rec
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return "QUERY_TIMEOUT", rec
    return "PERSISTENCE_FAILURE", rec


def _provenance_from_scope(
    scope: CallerScopeBinding,
    base: RCAObservationProvenance | None = None,
) -> RCAObservationProvenance:
    from app.rca.observability import safe_merge_provenance

    return safe_merge_provenance(
        base,
        tenant_id=str(scope.trusted_tenant_id),
        environment=scope.trusted_environment,
        incident_id=str(scope.expected_incident_id),
        incident_revision=scope.expected_incident_revision,
        incident_revision_fingerprint=scope.expected_incident_revision_fingerprint,
        handoff_fingerprint=scope.expected_handoff_fingerprint,
    )


def _provenance_from_request(
    req: PersistedRequestRecord,
    base: RCAObservationProvenance | None = None,
) -> RCAObservationProvenance:
    from app.rca.observability import (
        provenance_from_validated_input,
        safe_merge_provenance,
    )

    merged = provenance_from_validated_input(req.rca_input, base=base)
    extra: dict[str, Any] = {"request_id": str(req.request_id)}
    if req.bound_context_fingerprint is not None:
        extra["context_fingerprint"] = req.bound_context_fingerprint
    if req.analysis_id is not None:
        extra["analysis_id"] = str(req.analysis_id)
    return safe_merge_provenance(merged, **extra)


class RCAPersistenceService:
    """Short-transaction RCA persistence lifecycle service.

    Owns every short ``READ COMMITTED`` transaction via ``session_factory`` and
    guarantees that external context-provider calls and pure RCA computation
    never run inside a database session, transaction, or row lock.
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        default_worker_id: str = DEFAULT_WORKER_ID,
        default_lease_seconds: int = DEFAULT_CLAIM_LEASE_SECONDS,
        repository_factory: RepositoryFactory = SqlAlchemyRCARepository,
        observer: RCAObserver | None = None,
    ) -> None:
        if not callable(session_factory):
            raise RCAPersistenceInputError(
                "session_factory must be a callable async_sessionmaker"
            )
        if not callable(repository_factory):
            raise RCAPersistenceInputError("repository_factory must be callable")
        self._session_factory = session_factory
        self._default_worker_id = _require_safe_identifier(
            default_worker_id, "default_worker_id"
        )
        self._default_lease_seconds = _require_lease_seconds(default_lease_seconds)
        self._repository_factory = repository_factory
        self._observer = observer

    @property
    def default_worker_id(self) -> str:
        return self._default_worker_id

    @property
    def default_lease_seconds(self) -> int:
        return self._default_lease_seconds

    def _resolve_observer(
        self, observer: RCAObserver | None = None
    ) -> RCAObserver | None:
        from app.rca.observability import active_observer

        return active_observer(observer if observer is not None else self._observer)

    async def _run_in_transaction(
        self,
        *,
        tenant_id: UUID,
        op: Callable[[RCAPersistenceRepository], Awaitable[_T]],
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> _T:
        """Execute one short READ COMMITTED transaction with role + tenant binding."""
        tid = _require_uuid(tenant_id, "tenant_id")
        obs = self._resolve_observer(observer)
        if obs is None:
            try:
                async with self._session_factory() as session:
                    async with session.begin():
                        repo = self._repository_factory(session, tid)
                        await repo.verify_runtime_role_and_isolation()
                        await repo.bind_tenant_context()
                        return await op(repo)
            except RCAPersistenceError:
                raise
            except Exception as exc:
                raise translate_rca_db_error(exc) from exc

        from app.rca.observability import safe_merge_provenance

        tx_prov = safe_merge_provenance(observation_provenance, tenant_id=str(tid))
        with obs.operation(
            "persistence.transaction",
            route="PERSISTENCE_TRANSACTION",
            provenance=tx_prov,
            parent_operation_id=parent_operation_id,
        ) as span:
            try:
                async with self._session_factory() as session:
                    async with session.begin():
                        repo = self._repository_factory(session, tid)
                        await repo.verify_runtime_role_and_isolation()
                        await repo.bind_tenant_context()
                        return await op(repo)
            except RCAPersistenceError as exc:
                try:
                    code, rec = _classify_persistence_exception(exc)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise
            except Exception as exc:
                translated = translate_rca_db_error(exc)
                try:
                    code, rec = _classify_persistence_exception(translated)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise translated from exc

    # ------------------------------------------------------------------------
    # ATOMIC SHORT-TRANSACTION TRANSITIONS (T01–T10)
    # ------------------------------------------------------------------------

    async def admit_delivery_request(
        self,
        *,
        command: AdmitDeliveryCommand,
        caller_scope: CallerScopeBinding,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> RequestAdmissionResult:
        """T01/T02/T03: Admit DELIVERY request or classify completed/unfinished replay."""
        owned = validate_delivery_admission(command=command, caller_scope=caller_scope)
        scope = _require_caller_scope(caller_scope)
        obs = self._resolve_observer(observer)
        tx_prov = (
            _provenance_from_scope(scope, observation_provenance)
            if obs is not None
            else None
        )
        return await self._run_in_transaction(
            tenant_id=scope.trusted_tenant_id,
            op=lambda repo: repo.admit_delivery_request(
                command=owned, caller_scope=scope
            ),
            observer=obs,
            parent_operation_id=parent_operation_id,
            observation_provenance=tx_prov,
        )

    async def admit_reanalysis_request(
        self,
        *,
        command: AdmitReanalysisCommand,
        caller_scope: CallerScopeBinding,
        authorization_verifier: AuthorizationVerifier,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> RequestAdmissionResult:
        """T04: Pre-SQL authorize and admit REANALYSE (REUSE_BOUND or REFRESH)."""
        # Pre-SQL authorization gate: guarantees 0 DB sessions/queries on denial (R1-F14)
        owned = validate_reanalysis_admission(
            command=command,
            caller_scope=caller_scope,
            authorization_verifier=authorization_verifier,
        )
        scope = _require_caller_scope(caller_scope)
        authenticated_auth = owned.authorization
        obs = self._resolve_observer(observer)
        tx_prov = (
            _provenance_from_scope(scope, observation_provenance)
            if obs is not None
            else None
        )
        return await self._run_in_transaction(
            tenant_id=scope.trusted_tenant_id,
            op=lambda repo: repo.admit_reanalysis_request(
                command=owned,
                caller_scope=scope,
                authorization_verifier=lambda candidate: (
                    candidate == authenticated_auth
                ),
            ),
            observer=obs,
            parent_operation_id=parent_operation_id,
            observation_provenance=tx_prov,
        )

    async def claim_rca_request(
        self,
        *,
        command: ClaimRequestCommand,
        caller_scope: CallerScopeBinding,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> ClaimRequestResult:
        """T05: Acquire or take over an expired server-clock claim lease."""
        obs = self._resolve_observer(observer)
        if obs is None:
            scope = _require_caller_scope(caller_scope)
            if type(command) is not ClaimRequestCommand:  # noqa: E721
                raise RCAPersistenceInputError("Exact ClaimRequestCommand required")
            serialize_persistence_contract(command)
            if command.tenant_id != scope.trusted_tenant_id:
                raise RCAPersistenceTenantError("Claim tenant mismatch")
            return await self._run_in_transaction(
                tenant_id=scope.trusted_tenant_id,
                op=lambda repo: repo.claim_request(command=command, caller_scope=scope),
            )

        from app.rca.observability import safe_merge_provenance

        op_prov = safe_merge_provenance(observation_provenance)
        with obs.operation(
            "persistence.claim_rca_request",
            route="PERSISTENCE_CLAIM_RCA_REQUEST",
            provenance=op_prov,
            parent_operation_id=parent_operation_id,
        ) as span:
            try:
                scope = _require_caller_scope(caller_scope)
                op_prov = _provenance_from_scope(scope, op_prov)
                span.bind(op_prov)
                if type(command) is not ClaimRequestCommand:  # noqa: E721
                    raise RCAPersistenceInputError("Exact ClaimRequestCommand required")
                serialize_persistence_contract(command)
                if command.tenant_id != scope.trusted_tenant_id:
                    raise RCAPersistenceTenantError("Claim tenant mismatch")
                op_prov = safe_merge_provenance(
                    op_prov, request_id=str(command.request_id)
                )
                span.bind(op_prov)
                result = await self._run_in_transaction(
                    tenant_id=scope.trusted_tenant_id,
                    op=lambda repo: repo.claim_request(
                        command=command, caller_scope=scope
                    ),
                    observer=obs,
                    parent_operation_id=span.operation_id,
                    observation_provenance=op_prov,
                )
            except BaseException as exc:
                try:
                    code, rec = _classify_persistence_exception(exc)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise
            try:
                span.bind(_provenance_from_request(result.request, op_prov))
                span.set_fields(
                    business_reason=result.disposition.value,
                    reported_failure_count=0,
                )
            except Exception:
                pass
            return result

    async def bind_request_context(
        self,
        *,
        command: BindContextCommand,
        caller_scope: CallerScopeBinding,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> BindContextResult:
        """T06: Durably bind validated RCAContextSnapshot before registration/scoring."""
        obs = self._resolve_observer(observer)
        if obs is None:
            scope = _require_caller_scope(caller_scope)
            if type(command) is not BindContextCommand:  # noqa: E721
                raise RCAPersistenceInputError("Exact BindContextCommand required")
            serialize_persistence_contract(command)
            if command.tenant_id != scope.trusted_tenant_id:
                raise RCAPersistenceTenantError("Context binding tenant mismatch")
            return await self._run_in_transaction(
                tenant_id=scope.trusted_tenant_id,
                op=lambda repo: repo.bind_context_snapshot(
                    command=command, caller_scope=scope
                ),
            )

        from app.rca.observability import safe_merge_provenance

        op_prov = safe_merge_provenance(observation_provenance)
        with obs.operation(
            "persistence.bind_request_context",
            route="PERSISTENCE_BIND_REQUEST_CONTEXT",
            provenance=op_prov,
            parent_operation_id=parent_operation_id,
        ) as span:
            try:
                scope = _require_caller_scope(caller_scope)
                op_prov = _provenance_from_scope(scope, op_prov)
                span.bind(op_prov)
                if type(command) is not BindContextCommand:  # noqa: E721
                    raise RCAPersistenceInputError("Exact BindContextCommand required")
                serialize_persistence_contract(command)
                if command.tenant_id != scope.trusted_tenant_id:
                    raise RCAPersistenceTenantError("Context binding tenant mismatch")
                op_prov = safe_merge_provenance(
                    op_prov,
                    request_id=str(command.request_id),
                    context_fingerprint=command.context.context_fingerprint,
                )
                span.bind(op_prov)
                result = await self._run_in_transaction(
                    tenant_id=scope.trusted_tenant_id,
                    op=lambda repo: repo.bind_context_snapshot(
                        command=command, caller_scope=scope
                    ),
                    observer=obs,
                    parent_operation_id=span.operation_id,
                    observation_provenance=op_prov,
                )
            except BaseException as exc:
                try:
                    code, rec = _classify_persistence_exception(exc)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise
            try:
                span.bind(_provenance_from_request(result.request, op_prov))
                span.set_fields(
                    business_reason=result.disposition.value,
                    reported_failure_count=0,
                )
            except Exception:
                pass
            return result

    async def register_or_link_analysis(
        self,
        *,
        command: RegisterAnalysisCommand,
        caller_scope: CallerScopeBinding,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> AnalysisRegistrationResult:
        """T07: Atomically deduplicate or register 10-field identity, generation, supersession."""
        obs = self._resolve_observer(observer)
        if obs is None:
            scope = _require_caller_scope(caller_scope)
            if type(command) is not RegisterAnalysisCommand:  # noqa: E721
                raise RCAPersistenceInputError("Exact RegisterAnalysisCommand required")
            serialize_persistence_contract(command)
            if command.tenant_id != scope.trusted_tenant_id:
                raise RCAPersistenceTenantError("Registration tenant mismatch")
            if command.incident_id != scope.expected_incident_id:
                raise RCAPersistenceInputError(
                    "RegisterAnalysisCommand incident_id does not match CallerScopeBinding"
                )
            return await self._run_in_transaction(
                tenant_id=scope.trusted_tenant_id,
                op=lambda repo: repo.register_or_link_analysis(
                    command=command, caller_scope=scope
                ),
            )

        from app.rca.observability import safe_merge_provenance

        op_prov = safe_merge_provenance(observation_provenance)
        with obs.operation(
            "persistence.register_or_link_analysis",
            route="PERSISTENCE_REGISTER_OR_LINK_ANALYSIS",
            provenance=op_prov,
            parent_operation_id=parent_operation_id,
        ) as span:
            try:
                scope = _require_caller_scope(caller_scope)
                op_prov = _provenance_from_scope(scope, op_prov)
                span.bind(op_prov)
                if type(command) is not RegisterAnalysisCommand:  # noqa: E721
                    raise RCAPersistenceInputError(
                        "Exact RegisterAnalysisCommand required"
                    )
                serialize_persistence_contract(command)
                if command.tenant_id != scope.trusted_tenant_id:
                    raise RCAPersistenceTenantError("Registration tenant mismatch")
                if command.incident_id != scope.expected_incident_id:
                    raise RCAPersistenceInputError(
                        "RegisterAnalysisCommand incident_id does not match CallerScopeBinding"
                    )
                op_prov = safe_merge_provenance(
                    op_prov,
                    request_id=str(command.request_id),
                    analysis_id=str(command.expected_analysis_id),
                    context_fingerprint=command.expected_identity.context_fingerprint,
                )
                span.bind(op_prov)
                result = await self._run_in_transaction(
                    tenant_id=scope.trusted_tenant_id,
                    op=lambda repo: repo.register_or_link_analysis(
                        command=command, caller_scope=scope
                    ),
                    observer=obs,
                    parent_operation_id=span.operation_id,
                    observation_provenance=op_prov,
                )
            except BaseException as exc:
                try:
                    code, rec = _classify_persistence_exception(exc)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise
            try:
                span.bind(_provenance_from_request(result.request, op_prov))
                span.set_fields(
                    business_reason=result.disposition.value,
                    reported_failure_count=0,
                )
            except Exception:
                pass
            return result

    async def commit_analysis_result(
        self,
        *,
        command: CommitAnalysisResultCommand,
        caller_scope: CallerScopeBinding,
        explanation_bundle: ExplanationValidationBundle | None = None,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> CommitAnalysisResultOutcome:
        """T08: Atomically commit immutable terminal RCAAnalysis snapshot & settle state."""
        obs = self._resolve_observer(observer)
        if obs is None:
            scope = _require_caller_scope(caller_scope)
            if type(command) is not CommitAnalysisResultCommand:  # noqa: E721
                raise RCAPersistenceInputError(
                    "Exact CommitAnalysisResultCommand required"
                )
            serialize_persistence_contract(command)
            if command.tenant_id != scope.trusted_tenant_id:
                raise RCAPersistenceTenantError("Completion tenant mismatch")
            if command.incident_id != scope.expected_incident_id:
                raise RCAPersistenceInputError(
                    "CommitAnalysisResultCommand incident_id does not match CallerScopeBinding"
                )
            if explanation_bundle is None:
                if command.analysis.hypotheses:
                    raise RCAPersistenceInputError(
                        "ExplanationValidationBundle is required to commit non-empty hypotheses",
                        stage="HANDOFF",
                        reason="EXPLANATION_VALIDATION_REQUIRED",
                    )
            elif type(explanation_bundle) is not ExplanationValidationBundle:  # noqa: E721
                raise RCAPersistenceInputError(
                    "Exact ExplanationValidationBundle required",
                    stage="HANDOFF",
                    reason="INVALID_EXPLANATION_BUNDLE",
                )
            return await self._run_in_transaction(
                tenant_id=scope.trusted_tenant_id,
                op=lambda repo: repo.commit_analysis_result(
                    command=command,
                    caller_scope=scope,
                    explanation_bundle=explanation_bundle,
                ),
            )

        from app.rca.observability import safe_merge_provenance

        op_prov = safe_merge_provenance(observation_provenance)
        with obs.operation(
            "persistence.commit_analysis_result",
            route="PERSISTENCE_COMMIT_ANALYSIS_RESULT",
            provenance=op_prov,
            parent_operation_id=parent_operation_id,
        ) as span:
            try:
                scope = _require_caller_scope(caller_scope)
                op_prov = _provenance_from_scope(scope, op_prov)
                span.bind(op_prov)
                if type(command) is not CommitAnalysisResultCommand:  # noqa: E721
                    raise RCAPersistenceInputError(
                        "Exact CommitAnalysisResultCommand required"
                    )
                serialize_persistence_contract(command)
                if command.tenant_id != scope.trusted_tenant_id:
                    raise RCAPersistenceTenantError("Completion tenant mismatch")
                if command.incident_id != scope.expected_incident_id:
                    raise RCAPersistenceInputError(
                        "CommitAnalysisResultCommand incident_id does not match CallerScopeBinding"
                    )
                if explanation_bundle is None:
                    if command.analysis.hypotheses:
                        raise RCAPersistenceInputError(
                            "ExplanationValidationBundle is required to commit non-empty hypotheses",
                            stage="HANDOFF",
                            reason="EXPLANATION_VALIDATION_REQUIRED",
                        )
                elif type(explanation_bundle) is not ExplanationValidationBundle:  # noqa: E721
                    raise RCAPersistenceInputError(
                        "Exact ExplanationValidationBundle required",
                        stage="HANDOFF",
                        reason="INVALID_EXPLANATION_BUNDLE",
                    )
                op_prov = safe_merge_provenance(
                    op_prov,
                    request_id=str(command.request_id),
                    analysis_id=str(command.analysis.analysis_id),
                    context_fingerprint=command.analysis.identity.context_fingerprint,
                )
                span.bind(op_prov)
                result = await self._run_in_transaction(
                    tenant_id=scope.trusted_tenant_id,
                    op=lambda repo: repo.commit_analysis_result(
                        command=command,
                        caller_scope=scope,
                        explanation_bundle=explanation_bundle,
                    ),
                    observer=obs,
                    parent_operation_id=span.operation_id,
                    observation_provenance=op_prov,
                )
            except BaseException as exc:
                try:
                    code, rec = _classify_persistence_exception(exc)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise
            try:
                bound = _provenance_from_request(result.request, op_prov)
                if command.attempt is not None:
                    bound = safe_merge_provenance(
                        bound, native_attempt_id=str(command.attempt.attempt_id)
                    )
                span.bind(bound)
                span.set_fields(
                    business_reason=result.disposition.value,
                    reported_failure_count=len(result.result.analysis.failures),
                )
            except Exception:
                pass
            return result

    async def record_recoverable_attempt_failure(
        self,
        *,
        command: RecordRecoverableAttemptFailureCommand,
        caller_scope: CallerScopeBinding,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> RecordAttemptFailureResult:
        """T09: Record immutable RECOVERABLE_FAILURE attempt and release claim lease."""
        obs = self._resolve_observer(observer)
        if obs is None:
            scope = _require_caller_scope(caller_scope)
            if type(command) is not RecordRecoverableAttemptFailureCommand:  # noqa: E721
                raise RCAPersistenceInputError(
                    "Exact RecordRecoverableAttemptFailureCommand required"
                )
            serialize_persistence_contract(command)
            if command.tenant_id != scope.trusted_tenant_id:
                raise RCAPersistenceTenantError("Attempt failure tenant mismatch")
            return await self._run_in_transaction(
                tenant_id=scope.trusted_tenant_id,
                op=lambda repo: repo.record_attempt_failure(
                    command=command, caller_scope=scope
                ),
            )

        from app.rca.observability import safe_merge_provenance

        op_prov = safe_merge_provenance(observation_provenance)
        with obs.operation(
            "persistence.record_recoverable_attempt_failure",
            route="PERSISTENCE_RECORD_RECOVERABLE_ATTEMPT_FAILURE",
            provenance=op_prov,
            parent_operation_id=parent_operation_id,
        ) as span:
            try:
                scope = _require_caller_scope(caller_scope)
                op_prov = _provenance_from_scope(scope, op_prov)
                span.bind(op_prov)
                if type(command) is not RecordRecoverableAttemptFailureCommand:  # noqa: E721
                    raise RCAPersistenceInputError(
                        "Exact RecordRecoverableAttemptFailureCommand required"
                    )
                serialize_persistence_contract(command)
                if command.tenant_id != scope.trusted_tenant_id:
                    raise RCAPersistenceTenantError("Attempt failure tenant mismatch")
                extra_prov: dict[str, Any] = {
                    "request_id": str(command.request_id),
                    "native_attempt_id": str(command.attempt.attempt_id),
                }
                if command.attempt.analysis_id is not None:
                    extra_prov["analysis_id"] = str(command.attempt.analysis_id)
                op_prov = safe_merge_provenance(op_prov, **extra_prov)
                span.bind(op_prov)
                result = await self._run_in_transaction(
                    tenant_id=scope.trusted_tenant_id,
                    op=lambda repo: repo.record_attempt_failure(
                        command=command, caller_scope=scope
                    ),
                    observer=obs,
                    parent_operation_id=span.operation_id,
                    observation_provenance=op_prov,
                )
            except BaseException as exc:
                try:
                    code, rec = _classify_persistence_exception(exc)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise
            try:
                bound = _provenance_from_request(result.request, op_prov)
                bound = safe_merge_provenance(
                    bound, native_attempt_id=str(result.attempt.attempt_id)
                )
                span.bind(bound)
                span.set_fields(
                    reported_failure_count=len(result.attempt.attempt.failures),
                )
            except Exception:
                pass
            return result

    async def reconcile_current_incident_rca(
        self,
        *,
        tenant_id: UUID,
        incident_id: UUID,
        trusted_environment: str | None = None,
    ) -> CurrentIncidentRCAResolution:
        """T10a: Read-only reconciliation against authoritative Phase 4 incident revision."""
        tid = _require_uuid(tenant_id, "tenant_id")
        iid = _require_uuid(incident_id, "incident_id")
        env = (
            _require_safe_identifier(trusted_environment, "trusted_environment")
            if trusted_environment is not None
            else None
        )
        return await self._run_in_transaction(
            tenant_id=tid,
            op=lambda repo: repo.reconcile_current_incident_rca(
                incident_id=iid, trusted_environment=env
            ),
        )

    async def load_historical_analysis(
        self,
        *,
        tenant_id: UUID,
        analysis_id: UUID,
        expected_incident_id: UUID | None = None,
    ) -> HistoricalAnalysisView | None:
        """T10b: Read-only historical analysis + separate supersession bookkeeping view."""
        tid = _require_uuid(tenant_id, "tenant_id")
        aid = _require_uuid(analysis_id, "analysis_id")
        exp_iid = (
            _require_uuid(expected_incident_id, "expected_incident_id")
            if expected_incident_id is not None
            else None
        )
        return await self._run_in_transaction(
            tenant_id=tid,
            op=lambda repo: repo.load_historical_analysis(
                analysis_id=aid, expected_incident_id=exp_iid
            ),
        )

    # ------------------------------------------------------------------------
    # READ-ONLY INSPECTION HELPERS (SHORT TRANSACTIONS)
    # ------------------------------------------------------------------------

    async def load_request(
        self,
        *,
        tenant_id: UUID,
        request_id: UUID,
        caller_scope: CallerScopeBinding | None = None,
    ) -> PersistedRequestRecord | None:
        tid = _require_uuid(tenant_id, "tenant_id")
        rid = _require_uuid(request_id, "request_id")
        scope = (
            _require_caller_scope(caller_scope) if caller_scope is not None else None
        )
        if scope is not None and scope.trusted_tenant_id != tid:
            raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")
        return await self._run_in_transaction(
            tenant_id=tid,
            op=lambda repo: repo.load_request(
                request_id=rid, caller_scope=scope, for_update=False
            ),
        )

    async def load_context_snapshot(
        self,
        *,
        tenant_id: UUID,
        incident_id: UUID,
        incident_revision: int,
        context_fingerprint: str,
        caller_scope: CallerScopeBinding | None = None,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> PersistedContextSnapshotRecord | None:
        tid = _require_uuid(tenant_id, "tenant_id")
        iid = _require_uuid(incident_id, "incident_id")
        rev = _require_uint64_positive(incident_revision, "incident_revision")
        ctx_fp = _require_fingerprint(context_fingerprint, "context_fingerprint")
        scope = (
            _require_caller_scope(caller_scope) if caller_scope is not None else None
        )
        if scope is not None and scope.trusted_tenant_id != tid:
            raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")
        return await self._run_in_transaction(
            tenant_id=tid,
            op=lambda repo: repo.load_context_snapshot(
                incident_id=iid,
                incident_revision=rev,
                context_fingerprint=ctx_fp,
                caller_scope=scope,
            ),
            observer=observer,
            parent_operation_id=parent_operation_id,
            observation_provenance=observation_provenance,
        )

    async def load_analysis(
        self,
        *,
        tenant_id: UUID,
        analysis_id: UUID,
        caller_scope: CallerScopeBinding | None = None,
    ) -> PersistedAnalysisRecord | None:
        tid = _require_uuid(tenant_id, "tenant_id")
        aid = _require_uuid(analysis_id, "analysis_id")
        scope = (
            _require_caller_scope(caller_scope) if caller_scope is not None else None
        )
        if scope is not None and scope.trusted_tenant_id != tid:
            raise RCAPersistenceTenantError("CallerScopeBinding tenant mismatch")
        return await self._run_in_transaction(
            tenant_id=tid,
            op=lambda repo: repo.load_analysis(analysis_id=aid, caller_scope=scope),
        )

    async def load_incident_target(
        self,
        *,
        tenant_id: UUID,
        incident_id: UUID,
    ) -> PersistedIncidentTargetRecord | None:
        tid = _require_uuid(tenant_id, "tenant_id")
        iid = _require_uuid(incident_id, "incident_id")
        return await self._run_in_transaction(
            tenant_id=tid,
            op=lambda repo: repo.load_incident_target(
                incident_id=iid, for_update=False
            ),
        )

    async def list_run_attempts(
        self,
        *,
        tenant_id: UUID,
        request_id: UUID,
    ) -> tuple[PersistedRunAttemptRecord, ...]:
        tid = _require_uuid(tenant_id, "tenant_id")
        rid = _require_uuid(request_id, "request_id")
        return await self._run_in_transaction(
            tenant_id=tid,
            op=lambda repo: repo.list_run_attempts(request_id=rid),
        )

    # ------------------------------------------------------------------------
    # COMPOSED PERSISTENCE LIFECYCLE ORCHESTRATION
    # admission -> durable context binding -> registration/generation -> immutable result
    # ------------------------------------------------------------------------

    def _bind_lifecycle_outcome(
        self,
        span: Any,
        base: RCAObservationProvenance,
        result: LifecycleExecutionResult,
    ) -> None:
        from app.rca.observability import safe_merge_provenance

        try:
            bound = _provenance_from_request(result.request, base)
            extra: dict[str, Any] = {}
            if result.bound_context is not None:
                extra["context_fingerprint"] = result.bound_context.context_fingerprint
            if result.analysis is not None:
                extra["analysis_id"] = str(result.analysis.analysis_id)
            elif result.registration is not None:
                extra["analysis_id"] = str(result.registration.analysis_id)
            if result.recorded_attempt is not None:
                extra["native_attempt_id"] = str(result.recorded_attempt.attempt_id)
            if extra:
                bound = safe_merge_provenance(bound, **extra)
            span.bind(bound)
            span.set_fields(
                business_reason=result.outcome.value,
                reported_failure_count=1 if result.failure is not None else 0,
            )
        except Exception:
            pass

    async def execute_delivery_lifecycle(
        self,
        *,
        command: AdmitDeliveryCommand,
        caller_scope: CallerScopeBinding,
        analysis_computer: AnalysisComputationPort,
        context_provider: ContextProviderPort | None = None,
        worker_id: str | None = None,
        lease_seconds: int | None = None,
        record_terminal_attempt: bool = True,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> LifecycleExecutionResult:
        """Execute full DELIVERY replay/recovery lifecycle with lock-free external calls.

        1. Tx 1 (T01/T02/T03): Commits admission pins BEFORE any context query.
           - Completed/terminal replay returns the retained immutable result even when
             current worker defaults differ (0 context queries, 0 claims, 0 compute).
           - Unfinished replay with incompatible execution pins raises
             ``RCAExecutionPinMismatchError`` (0 context queries, 0 DB mutations).
        2. Delegates unfinished work to ``_drive_unfinished_request``:
           - Tx 2 (T05) claim -> lock-free context query (ONLY if unbound) ->
             Tx 3 (T06) durable context commit -> Tx 4 (T07) registration/generation/
             supersession -> lock-free computation -> Tx 5 (T08) immutable result commit.
        """
        obs = self._resolve_observer(observer)

        async def _body(
            span: Any | None,
            op_prov: RCAObservationProvenance | None,
        ) -> LifecycleExecutionResult:
            if not callable(analysis_computer):
                raise RCAPersistenceInputError("analysis_computer must be callable")
            if context_provider is not None and not callable(context_provider):
                raise RCAPersistenceInputError(
                    "context_provider must be callable when provided"
                )
            if type(record_terminal_attempt) is not bool:  # noqa: E721
                raise RCAPersistenceInputError("record_terminal_attempt must be a bool")
            eff_worker_id = (
                _require_safe_identifier(worker_id, "worker_id")
                if worker_id is not None
                else self._default_worker_id
            )
            eff_lease_seconds = (
                _require_lease_seconds(lease_seconds)
                if lease_seconds is not None
                else self._default_lease_seconds
            )

            # Tx 1: Admission commits BEFORE any context query or computation
            admission = await self.admit_delivery_request(
                command=command,
                caller_scope=caller_scope,
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )
            if span is not None and op_prov is not None:
                try:
                    op_prov = _provenance_from_request(admission.request, op_prov)
                    span.bind(op_prov)
                except Exception:
                    pass
            if admission.disposition is AdmissionDisposition.RETURN_RETAINED_RESULT:
                assert admission.retained_analysis is not None
                return LifecycleExecutionResult(
                    outcome=LifecycleOutcome.RETURNED_RETAINED_RESULT,
                    request=admission.request,
                    admission_disposition=admission.disposition,
                    analysis=admission.retained_analysis,
                    context_queries=0,
                    computation_invocations=0,
                )

            return await self._drive_unfinished_request(
                admitted_request=admission.request,
                admission_disposition=admission.disposition,
                caller_scope=caller_scope,
                worker_id=eff_worker_id,
                lease_seconds=eff_lease_seconds,
                worker_execution=command.rca_input.execution,
                context_provider=context_provider,
                analysis_computer=analysis_computer,
                record_terminal_attempt=record_terminal_attempt,
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )

        if obs is None:
            return await _body(None, None)

        from app.rca.observability import safe_merge_provenance

        op_prov = safe_merge_provenance(observation_provenance)
        with obs.operation(
            "lifecycle.execute_delivery_lifecycle",
            route="DELIVERY_LIFECYCLE",
            provenance=op_prov,
            parent_operation_id=parent_operation_id,
        ) as span:
            try:
                result = await _body(span, op_prov)
            except BaseException as exc:
                try:
                    code, rec = _classify_persistence_exception(exc)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise
            self._bind_lifecycle_outcome(span, op_prov, result)
            return result

    async def execute_reanalysis_lifecycle(
        self,
        *,
        command: AdmitReanalysisCommand,
        caller_scope: CallerScopeBinding,
        authorization_verifier: AuthorizationVerifier,
        analysis_computer: AnalysisComputationPort,
        context_provider: ContextProviderPort | None = None,
        worker_execution: ExecutionPins | None = None,
        worker_id: str | None = None,
        lease_seconds: int | None = None,
        record_terminal_attempt: bool = True,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> LifecycleExecutionResult:
        """Execute full authorized REANALYSE (REUSE_BOUND or REFRESH) lifecycle.

        Pre-SQL authorization gate rejects unauthorized commands with 0 DB queries
        and 0 context queries (R1-F14). ``REUSE_BOUND`` performs 0 context queries;
        ``REFRESH`` performs 1 lock-free context query after admission and claim.
        """
        obs = self._resolve_observer(observer)

        async def _body(
            span: Any | None,
            op_prov: RCAObservationProvenance | None,
        ) -> LifecycleExecutionResult:
            if not callable(analysis_computer):
                raise RCAPersistenceInputError("analysis_computer must be callable")
            if context_provider is not None and not callable(context_provider):
                raise RCAPersistenceInputError(
                    "context_provider must be callable when provided"
                )
            if type(record_terminal_attempt) is not bool:  # noqa: E721
                raise RCAPersistenceInputError("record_terminal_attempt must be a bool")
            if (
                worker_execution is not None
                and type(worker_execution) is not ExecutionPins
            ):  # noqa: E721
                raise RCAPersistenceInputError("Exact ExecutionPins required")
            eff_worker_id = (
                _require_safe_identifier(worker_id, "worker_id")
                if worker_id is not None
                else self._default_worker_id
            )
            eff_lease_seconds = (
                _require_lease_seconds(lease_seconds)
                if lease_seconds is not None
                else self._default_lease_seconds
            )

            # Tx 1 (with pre-SQL authorization gate): Admission commits BEFORE context queries
            admission = await self.admit_reanalysis_request(
                command=command,
                caller_scope=caller_scope,
                authorization_verifier=authorization_verifier,
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )
            if span is not None and op_prov is not None:
                try:
                    op_prov = _provenance_from_request(admission.request, op_prov)
                    span.bind(op_prov)
                except Exception:
                    pass
            if admission.disposition is AdmissionDisposition.RETURN_RETAINED_RESULT:
                assert admission.retained_analysis is not None
                return LifecycleExecutionResult(
                    outcome=LifecycleOutcome.RETURNED_RETAINED_RESULT,
                    request=admission.request,
                    admission_disposition=admission.disposition,
                    analysis=admission.retained_analysis,
                    context_queries=0,
                    computation_invocations=0,
                )

            eff_execution = (
                worker_execution
                if worker_execution is not None
                else command.rca_input.execution
            )
            return await self._drive_unfinished_request(
                admitted_request=admission.request,
                admission_disposition=admission.disposition,
                caller_scope=caller_scope,
                worker_id=eff_worker_id,
                lease_seconds=eff_lease_seconds,
                worker_execution=eff_execution,
                context_provider=context_provider,
                analysis_computer=analysis_computer,
                record_terminal_attempt=record_terminal_attempt,
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )

        if obs is None:
            return await _body(None, None)

        from app.rca.observability import safe_merge_provenance

        op_prov = safe_merge_provenance(observation_provenance)
        with obs.operation(
            "lifecycle.execute_reanalysis_lifecycle",
            route="PERSISTENCE_REANALYSIS",
            provenance=op_prov,
            parent_operation_id=parent_operation_id,
        ) as span:
            try:
                result = await _body(span, op_prov)
            except BaseException as exc:
                try:
                    code, rec = _classify_persistence_exception(exc)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise
            self._bind_lifecycle_outcome(span, op_prov, result)
            return result

    async def resume_request_lifecycle(
        self,
        *,
        request_id: UUID,
        caller_scope: CallerScopeBinding,
        worker_execution: ExecutionPins,
        analysis_computer: AnalysisComputationPort,
        context_provider: ContextProviderPort | None = None,
        worker_id: str | None = None,
        lease_seconds: int | None = None,
        record_terminal_attempt: bool = True,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> LifecycleExecutionResult:
        """Resume an already-admitted request from its last durable checkpoint.

        - Terminal request returns its retained immutable result regardless of
          ``worker_execution`` (0 context queries, 0 claims, 0 compute).
        - Unfinished request with mismatched ``worker_execution`` raises
          ``RCAExecutionPinMismatchError`` (0 context queries, 0 registrations).
        - Already context-bound request performs 0 context queries.
        - Already analysis-linked request performs 0 context queries and 0 registrations.
        """
        obs = self._resolve_observer(observer)

        async def _body(
            span: Any | None,
            op_prov: RCAObservationProvenance | None,
        ) -> LifecycleExecutionResult:
            from app.rca.observability import safe_merge_provenance

            rid = _require_uuid(request_id, "request_id")
            scope = _require_caller_scope(caller_scope)
            if span is not None and op_prov is not None:
                try:
                    op_prov = _provenance_from_scope(scope, op_prov)
                    op_prov = safe_merge_provenance(op_prov, request_id=str(rid))
                    span.bind(op_prov)
                except Exception:
                    pass
            if type(worker_execution) is not ExecutionPins:  # noqa: E721
                raise RCAPersistenceInputError("Exact ExecutionPins required")
            if not callable(analysis_computer):
                raise RCAPersistenceInputError("analysis_computer must be callable")
            if context_provider is not None and not callable(context_provider):
                raise RCAPersistenceInputError(
                    "context_provider must be callable when provided"
                )
            if type(record_terminal_attempt) is not bool:  # noqa: E721
                raise RCAPersistenceInputError("record_terminal_attempt must be a bool")
            eff_worker_id = (
                _require_safe_identifier(worker_id, "worker_id")
                if worker_id is not None
                else self._default_worker_id
            )
            eff_lease_seconds = (
                _require_lease_seconds(lease_seconds)
                if lease_seconds is not None
                else self._default_lease_seconds
            )

            (
                loaded_req,
                retained,
            ) = await self._load_request_and_optional_terminal_result(
                request_id=rid,
                caller_scope=scope,
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )
            if loaded_req is None:
                raise RCAPersistenceInputError(
                    "RCA request not found for lifecycle resume",
                    reason="REQUEST_NOT_FOUND",
                )
            if span is not None and op_prov is not None:
                try:
                    op_prov = _provenance_from_request(loaded_req, op_prov)
                    span.bind(op_prov)
                except Exception:
                    pass
            if loaded_req.request_state in TERMINAL_REQUEST_STATES:
                assert retained is not None
                return LifecycleExecutionResult(
                    outcome=LifecycleOutcome.RETURNED_RETAINED_RESULT,
                    request=loaded_req,
                    admission_disposition=AdmissionDisposition.RETURN_RETAINED_RESULT,
                    analysis=retained,
                    context_queries=0,
                    computation_invocations=0,
                )

            return await self._drive_unfinished_request(
                admitted_request=loaded_req,
                admission_disposition=AdmissionDisposition.EXISTING_UNFINISHED,
                caller_scope=scope,
                worker_id=eff_worker_id,
                lease_seconds=eff_lease_seconds,
                worker_execution=worker_execution,
                context_provider=context_provider,
                analysis_computer=analysis_computer,
                record_terminal_attempt=record_terminal_attempt,
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )

        if obs is None:
            return await _body(None, None)

        from app.rca.observability import safe_merge_provenance

        op_prov = safe_merge_provenance(observation_provenance)
        with obs.operation(
            "lifecycle.resume_request_lifecycle",
            route="PERSISTENCE_RESUME",
            provenance=op_prov,
            parent_operation_id=parent_operation_id,
        ) as span:
            try:
                result = await _body(span, op_prov)
            except BaseException as exc:
                try:
                    code, rec = _classify_persistence_exception(exc)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise
            self._bind_lifecycle_outcome(span, op_prov, result)
            return result

    # ------------------------------------------------------------------------
    # INTERNAL SHORT-TRANSACTION READ HELPERS & COMPOSED STATE MACHINE
    # ------------------------------------------------------------------------

    async def _load_request_and_optional_terminal_result(
        self,
        *,
        request_id: UUID,
        caller_scope: CallerScopeBinding,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> tuple[PersistedRequestRecord | None, RCAAnalysis | None]:
        async def _op(
            repo: RCAPersistenceRepository,
        ) -> tuple[PersistedRequestRecord | None, RCAAnalysis | None]:
            req = await repo.load_request(
                request_id=request_id,
                caller_scope=caller_scope,
                for_update=False,
            )
            if req is None:
                return None, None
            if req.request_state not in TERMINAL_REQUEST_STATES:
                return req, None
            if req.analysis_id is None:
                raise RCAPersistenceCorruptionError(
                    "Terminal request has null analysis_id"
                )
            reg = await repo.load_analysis(
                analysis_id=req.analysis_id, caller_scope=caller_scope
            )
            if reg is None:
                raise RCAPersistenceCorruptionError(
                    "Terminal request references missing analysis registration"
                )
            res = await repo.load_analysis_result(
                analysis_id=req.analysis_id,
                expected_analysis=reg,
                caller_scope=caller_scope,
            )
            if res is None:
                raise RCAPersistenceCorruptionError(
                    "Terminal request is missing its committed result"
                )
            return req, res.analysis

        return await self._run_in_transaction(
            tenant_id=caller_scope.trusted_tenant_id,
            op=_op,
            observer=observer,
            parent_operation_id=parent_operation_id,
            observation_provenance=observation_provenance,
        )

    async def _load_linked_registration_and_target(
        self,
        *,
        analysis_id: UUID,
        incident_id: UUID,
        caller_scope: CallerScopeBinding,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> tuple[PersistedAnalysisRecord, PersistedIncidentTargetRecord | None]:
        async def _op(
            repo: RCAPersistenceRepository,
        ) -> tuple[PersistedAnalysisRecord, PersistedIncidentTargetRecord | None]:
            reg = await repo.load_analysis(
                analysis_id=analysis_id, caller_scope=caller_scope
            )
            if reg is None:
                raise RCAPersistenceCorruptionError(
                    "Linked request references missing analysis registration"
                )
            target = await repo.load_incident_target(
                incident_id=incident_id, for_update=False
            )
            return reg, target

        return await self._run_in_transaction(
            tenant_id=caller_scope.trusted_tenant_id,
            op=_op,
            observer=observer,
            parent_operation_id=parent_operation_id,
            observation_provenance=observation_provenance,
        )

    async def _record_failure_and_release_lease(
        self,
        *,
        active_request: PersistedRequestRecord,
        lease: ClaimLease,
        worker_id: str,
        analysis_id: UUID | None,
        failure: RCAFailure,
        caller_scope: CallerScopeBinding,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> RecordAttemptFailureResult:
        attempt_model = _build_attempt_record_model(
            request_id=active_request.request_id,
            analysis_id=analysis_id,
            started_at=lease.claimed_at,
            failures=(failure,),
        )
        cmd = RecordRecoverableAttemptFailureCommand(
            tenant_id=caller_scope.trusted_tenant_id,
            request_id=active_request.request_id,
            claim_token=lease.claim_token,
            attempt_number=active_request.attempt_count,
            worker_id=worker_id,
            attempt=attempt_model,
        )
        return await self.record_recoverable_attempt_failure(
            command=cmd,
            caller_scope=caller_scope,
            observer=observer,
            parent_operation_id=parent_operation_id,
            observation_provenance=observation_provenance,
        )

    async def _drive_unfinished_request(
        self,
        *,
        admitted_request: PersistedRequestRecord,
        admission_disposition: AdmissionDisposition,
        caller_scope: CallerScopeBinding,
        worker_id: str,
        lease_seconds: int,
        worker_execution: ExecutionPins,
        context_provider: ContextProviderPort | None,
        analysis_computer: AnalysisComputationPort,
        record_terminal_attempt: bool,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> LifecycleExecutionResult:
        obs_prov = observation_provenance
        # Pre-check execution pins before requiring context_provider or opening Tx 2
        if admitted_request.rca_input.execution != worker_execution:
            raise RCAExecutionPinMismatchError()
        if (
            admitted_request.bound_context_fingerprint is None
            and context_provider is None
        ):
            raise RCAPersistenceInputError(
                "context_provider is required when request context is not yet bound",
                stage="CONTEXT",
                reason="MISSING_CONTEXT_PROVIDER",
            )

        # Tx 2 (T05): Acquire fenced server-clock claim lease
        try:
            claim_result = await self.claim_rca_request(
                command=ClaimRequestCommand(
                    tenant_id=caller_scope.trusted_tenant_id,
                    request_id=admitted_request.request_id,
                    worker_id=worker_id,
                    lease_seconds=lease_seconds,
                    worker_execution=worker_execution,
                ),
                caller_scope=caller_scope,
                observer=observer,
                parent_operation_id=parent_operation_id,
                observation_provenance=obs_prov,
            )
        except RCAPersistenceInputError as exc:
            if exc.reason == "TERMINAL_REQUEST":
                # Concurrent worker settled request between admission and claim
                (
                    terminal_req,
                    retained,
                ) = await self._load_request_and_optional_terminal_result(
                    request_id=admitted_request.request_id,
                    caller_scope=caller_scope,
                    observer=observer,
                    parent_operation_id=parent_operation_id,
                    observation_provenance=obs_prov,
                )
                if terminal_req is not None and retained is not None:
                    return LifecycleExecutionResult(
                        outcome=LifecycleOutcome.RETURNED_RETAINED_RESULT,
                        request=terminal_req,
                        admission_disposition=AdmissionDisposition.RETURN_RETAINED_RESULT,
                        analysis=retained,
                        context_queries=0,
                        computation_invocations=0,
                    )
            raise

        if claim_result.disposition is ClaimDisposition.ALREADY_CLAIMED:
            return LifecycleExecutionResult(
                outcome=LifecycleOutcome.ALREADY_CLAIMED,
                request=claim_result.request,
                admission_disposition=admission_disposition,
                context_queries=0,
                computation_invocations=0,
            )

        assert claim_result.lease is not None
        lease = claim_result.lease
        active_request = claim_result.request
        if observer is not None and obs_prov is not None:
            try:
                obs_prov = _provenance_from_request(active_request, obs_prov)
            except Exception:
                pass
        context_queries = 0
        computation_invocations = 0

        # Stage 3: Durable context binding (ONLY if unbound; 0 queries if already bound)
        bound_snapshot: PersistedContextSnapshotRecord
        if active_request.bound_context_fingerprint is None:
            if context_provider is None:
                raise RCAPersistenceInputError(
                    "context_provider is required when request context is not yet bound",
                    stage="CONTEXT",
                    reason="MISSING_CONTEXT_PROVIDER",
                )
            # STRICTLY OUTSIDE ANY DB SESSION / TRANSACTION / LOCK
            context_queries += 1
            try:
                fetched_context = await context_provider(active_request.rca_input)
            except Exception as exc:
                rec_failure = _extract_recoverable_failure(
                    exc, allow_unbound_only=True, store_error_stage="CONTEXT"
                )
                if rec_failure is None:
                    raise
                fail_res = await self._record_failure_and_release_lease(
                    active_request=active_request,
                    lease=lease,
                    worker_id=worker_id,
                    analysis_id=None,
                    failure=rec_failure,
                    caller_scope=caller_scope,
                    observer=observer,
                    parent_operation_id=parent_operation_id,
                    observation_provenance=obs_prov,
                )
                return LifecycleExecutionResult(
                    outcome=LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED,
                    request=fail_res.request,
                    admission_disposition=admission_disposition,
                    recorded_attempt=fail_res.attempt,
                    failure=rec_failure,
                    context_queries=context_queries,
                    computation_invocations=0,
                )

            if type(fetched_context) is not RCAContextSnapshot:  # noqa: E721
                raise RCAPersistenceInputError(
                    "context_provider must return an exact RCAContextSnapshot",
                    stage="CONTEXT",
                    reason="INVALID_CONTEXT_SNAPSHOT",
                )
            if fetched_context.source.tenant_id != caller_scope.trusted_tenant_id:
                raise RCAPersistenceTenantError(
                    "Context snapshot tenant does not match trusted caller scope"
                )
            try:
                bind_cmd = BindContextCommand(
                    tenant_id=caller_scope.trusted_tenant_id,
                    request_id=active_request.request_id,
                    claim_token=lease.claim_token,
                    context=fetched_context,
                )
            except RCAPersistenceError:
                raise
            except Exception as exc:
                raise RCAPersistenceInputError(
                    "Invalid RCAContextSnapshot returned by context_provider",
                    stage="CONTEXT",
                    reason="INVALID_CONTEXT_SNAPSHOT",
                ) from exc

            # Tx 3 (T06): Commit durable context snapshot BEFORE registration & compute
            try:
                bind_res = await self.bind_request_context(
                    command=bind_cmd,
                    caller_scope=caller_scope,
                    observer=observer,
                    parent_operation_id=parent_operation_id,
                    observation_provenance=obs_prov,
                )
            except RCAPersistenceStoreError as exc:
                rec_failure = _extract_recoverable_failure(
                    exc, allow_unbound_only=True, store_error_stage="CONTEXT"
                )
                if rec_failure is None:
                    raise
                try:
                    fail_res = await self._record_failure_and_release_lease(
                        active_request=active_request,
                        lease=lease,
                        worker_id=worker_id,
                        analysis_id=None,
                        failure=rec_failure,
                        caller_scope=caller_scope,
                        observer=observer,
                        parent_operation_id=parent_operation_id,
                        observation_provenance=obs_prov,
                    )
                except RCAPersistenceError:
                    raise exc from None
                return LifecycleExecutionResult(
                    outcome=LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED,
                    request=fail_res.request,
                    admission_disposition=admission_disposition,
                    recorded_attempt=fail_res.attempt,
                    failure=rec_failure,
                    context_queries=context_queries,
                    computation_invocations=0,
                )

            active_request = bind_res.request
            bound_snapshot = bind_res.snapshot
            if observer is not None and obs_prov is not None:
                try:
                    obs_prov = _provenance_from_request(active_request, obs_prov)
                except Exception:
                    pass
        else:
            # Already context-bound (REUSE_BOUND or post-context retry): 0 context queries
            loaded_ctx = await self.load_context_snapshot(
                tenant_id=caller_scope.trusted_tenant_id,
                incident_id=active_request.incident_id,
                incident_revision=active_request.incident_revision,
                context_fingerprint=active_request.bound_context_fingerprint,
                caller_scope=caller_scope,
                observer=observer,
                parent_operation_id=parent_operation_id,
                observation_provenance=obs_prov,
            )
            if loaded_ctx is None:
                raise RCAPersistenceCorruptionError(
                    "Request bound_context_fingerprint references missing snapshot"
                )
            bound_snapshot = loaded_ctx

        # Stage 4: Analysis registration / generation / supersession (ONLY if unlinked)
        registration: PersistedAnalysisRecord
        registration_disposition: RegistrationDisposition | None = None
        target: PersistedIncidentTargetRecord | None = None
        supersession: PersistedSupersessionRecord | None = None

        if active_request.analysis_id is None:
            derived_identity, derived_aid = derive_analysis_identity_from_bound(
                rca_input=active_request.rca_input,
                context_fingerprint=bound_snapshot.context_fingerprint,
            )
            # Tx 4 (T07): Atomic 10-field dedup or registration + generation + supersession
            try:
                reg_res = await self.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=caller_scope.trusted_tenant_id,
                        incident_id=active_request.incident_id,
                        request_id=active_request.request_id,
                        claim_token=lease.claim_token,
                        expected_analysis_id=derived_aid,
                        expected_identity=derived_identity,
                        expected_execution=active_request.rca_input.execution,
                    ),
                    caller_scope=caller_scope,
                    observer=observer,
                    parent_operation_id=parent_operation_id,
                    observation_provenance=obs_prov,
                )
            except RCAPersistenceStoreError as exc:
                # BLOCKING-01 / P59-17: context bound, registration rolled back ->
                # record recoverable PERSISTENCE failure with derived 10-field analysis_id
                rec_failure = _extract_recoverable_failure(
                    exc, allow_unbound_only=False, store_error_stage="PERSISTENCE"
                )
                if rec_failure is None:
                    raise
                try:
                    fail_res = await self._record_failure_and_release_lease(
                        active_request=active_request,
                        lease=lease,
                        worker_id=worker_id,
                        analysis_id=derived_aid,
                        failure=rec_failure,
                        caller_scope=caller_scope,
                        observer=observer,
                        parent_operation_id=parent_operation_id,
                        observation_provenance=obs_prov,
                    )
                except RCAPersistenceError:
                    raise exc from None
                return LifecycleExecutionResult(
                    outcome=LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED,
                    request=fail_res.request,
                    admission_disposition=admission_disposition,
                    bound_context=bound_snapshot,
                    recorded_attempt=fail_res.attempt,
                    failure=rec_failure,
                    context_queries=context_queries,
                    computation_invocations=0,
                )

            active_request = reg_res.request
            registration = reg_res.analysis
            registration_disposition = reg_res.disposition
            target = reg_res.target
            supersession = reg_res.supersession
            if observer is not None and obs_prov is not None:
                try:
                    obs_prov = _provenance_from_request(active_request, obs_prov)
                except Exception:
                    pass

            if reg_res.disposition is RegistrationDisposition.LINKED_EXISTING_TERMINAL:
                assert reg_res.retained_result is not None
                return LifecycleExecutionResult(
                    outcome=LifecycleOutcome.LINKED_EXISTING_RESULT,
                    request=active_request,
                    admission_disposition=admission_disposition,
                    bound_context=bound_snapshot,
                    registration=registration,
                    registration_disposition=registration_disposition,
                    analysis=reg_res.retained_result,
                    target=target,
                    supersession=None,
                    context_queries=context_queries,
                    computation_invocations=0,
                )
        else:
            # Already linked (e.g., retry after post-registration recoverable failure R1-F18):
            # 0 context queries, 0 new registrations, same identity & generation
            registration, target = await self._load_linked_registration_and_target(
                analysis_id=active_request.analysis_id,
                incident_id=active_request.incident_id,
                caller_scope=caller_scope,
                observer=observer,
                parent_operation_id=parent_operation_id,
                observation_provenance=obs_prov,
            )

        # Stage 5: Pure computation STRICTLY OUTSIDE ANY DB SESSION / TRANSACTION / LOCK
        comp_input = AnalysisComputationInput(
            request=active_request,
            analysis_registration=registration,
            bound_context=bound_snapshot,
        )
        computation_invocations += 1
        try:
            raw_comp_out = await analysis_computer(comp_input)
        except Exception as exc:
            rec_failure = _extract_recoverable_failure(
                exc, allow_unbound_only=False, store_error_stage="SCORING"
            )
            if rec_failure is None:
                raise
            fail_res = await self._record_failure_and_release_lease(
                active_request=active_request,
                lease=lease,
                worker_id=worker_id,
                analysis_id=registration.analysis_id,
                failure=rec_failure,
                caller_scope=caller_scope,
                observer=observer,
                parent_operation_id=parent_operation_id,
                observation_provenance=obs_prov,
            )
            return LifecycleExecutionResult(
                outcome=LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED,
                request=fail_res.request,
                admission_disposition=admission_disposition,
                bound_context=bound_snapshot,
                registration=registration,
                registration_disposition=registration_disposition,
                target=target,
                supersession=supersession,
                recorded_attempt=fail_res.attempt,
                failure=rec_failure,
                context_queries=context_queries,
                computation_invocations=computation_invocations,
            )

        if type(raw_comp_out) is AnalysisComputationOutput:  # noqa: E721
            comp_output = raw_comp_out
        elif type(raw_comp_out) is RCAAnalysis:  # noqa: E721
            comp_output = AnalysisComputationOutput(
                analysis=raw_comp_out,
                explanation_bundle=None,
            )
        else:
            raise RCAPersistenceInputError(
                "analysis_computer must return AnalysisComputationOutput or RCAAnalysis",
                stage="SCORING",
                reason="INVALID_COMPUTATION_OUTPUT",
            )

        # Stage 6: Tx 5 (T08) Commit immutable terminal result & settle request/target
        terminal_attempt: RCARunAttempt | None = (
            _build_attempt_record_model(
                request_id=active_request.request_id,
                analysis_id=registration.analysis_id,
                started_at=lease.claimed_at,
                failures=(),
            )
            if record_terminal_attempt
            else None
        )
        if comp_output.analysis.identity.tenant_id != caller_scope.trusted_tenant_id:
            raise RCAPersistenceTenantError(
                "Computed RCAAnalysis tenant does not match trusted caller scope"
            )
        try:
            commit_cmd = CommitAnalysisResultCommand(
                tenant_id=caller_scope.trusted_tenant_id,
                incident_id=active_request.incident_id,
                request_id=active_request.request_id,
                claim_token=lease.claim_token,
                analysis=comp_output.analysis,
                attempt=terminal_attempt,
            )
        except RCAPersistenceError:
            raise
        except Exception as exc:
            raise RCAPersistenceInputError(
                "Invalid terminal RCAAnalysis returned by analysis_computer",
                stage="HANDOFF",
                reason="INVALID_TERMINAL_ANALYSIS",
            ) from exc
        try:
            commit_outcome = await self.commit_analysis_result(
                command=commit_cmd,
                caller_scope=caller_scope,
                explanation_bundle=comp_output.explanation_bundle,
                observer=observer,
                parent_operation_id=parent_operation_id,
                observation_provenance=obs_prov,
            )
        except RCAPersistenceStoreError as exc:
            rec_failure = _extract_recoverable_failure(
                exc, allow_unbound_only=False, store_error_stage="PERSISTENCE"
            )
            if rec_failure is None:
                raise
            try:
                fail_res = await self._record_failure_and_release_lease(
                    active_request=active_request,
                    lease=lease,
                    worker_id=worker_id,
                    analysis_id=registration.analysis_id,
                    failure=rec_failure,
                    caller_scope=caller_scope,
                    observer=observer,
                    parent_operation_id=parent_operation_id,
                    observation_provenance=obs_prov,
                )
            except RCAPersistenceError:
                raise exc from None
            return LifecycleExecutionResult(
                outcome=LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED,
                request=fail_res.request,
                admission_disposition=admission_disposition,
                bound_context=bound_snapshot,
                registration=registration,
                registration_disposition=registration_disposition,
                target=target,
                supersession=supersession,
                recorded_attempt=fail_res.attempt,
                failure=rec_failure,
                context_queries=context_queries,
                computation_invocations=computation_invocations,
            )

        return LifecycleExecutionResult(
            outcome=LifecycleOutcome.COMMITTED_RESULT,
            request=commit_outcome.request,
            admission_disposition=admission_disposition,
            bound_context=bound_snapshot,
            registration=registration,
            registration_disposition=registration_disposition,
            analysis=commit_outcome.result.analysis,
            completion_disposition=commit_outcome.disposition,
            target=commit_outcome.target,
            supersession=supersession,
            context_queries=context_queries,
            computation_invocations=computation_invocations,
        )


# ============================================================================
# MODULE-LEVEL FUNCTION WRAPPERS MATCHING A1-R1 TABLE 3.2 NAMED CALLERS
# ============================================================================


async def admit_delivery_request(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    command: AdmitDeliveryCommand,
    caller_scope: CallerScopeBinding,
    repository_factory: RepositoryFactory = SqlAlchemyRCARepository,
    observer: RCAObserver | None = None,
) -> RequestAdmissionResult:
    """Module-level T01/T02/T03 short-transaction entry point."""
    service = RCAPersistenceService(
        session_factory, repository_factory=repository_factory, observer=observer
    )
    return await service.admit_delivery_request(
        command=command, caller_scope=caller_scope
    )


async def admit_reanalysis_request(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    command: AdmitReanalysisCommand,
    caller_scope: CallerScopeBinding,
    authorization_verifier: AuthorizationVerifier,
    repository_factory: RepositoryFactory = SqlAlchemyRCARepository,
    observer: RCAObserver | None = None,
) -> RequestAdmissionResult:
    """Module-level T04 short-transaction entry point."""
    service = RCAPersistenceService(
        session_factory, repository_factory=repository_factory, observer=observer
    )
    return await service.admit_reanalysis_request(
        command=command,
        caller_scope=caller_scope,
        authorization_verifier=authorization_verifier,
    )


async def claim_rca_request(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    command: ClaimRequestCommand,
    caller_scope: CallerScopeBinding,
    repository_factory: RepositoryFactory = SqlAlchemyRCARepository,
    observer: RCAObserver | None = None,
) -> ClaimRequestResult:
    """Module-level T05 short-transaction entry point."""
    service = RCAPersistenceService(
        session_factory, repository_factory=repository_factory, observer=observer
    )
    return await service.claim_rca_request(command=command, caller_scope=caller_scope)


async def bind_request_context(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    command: BindContextCommand,
    caller_scope: CallerScopeBinding,
    repository_factory: RepositoryFactory = SqlAlchemyRCARepository,
    observer: RCAObserver | None = None,
) -> BindContextResult:
    """Module-level T06 short-transaction entry point."""
    service = RCAPersistenceService(
        session_factory, repository_factory=repository_factory, observer=observer
    )
    return await service.bind_request_context(
        command=command, caller_scope=caller_scope
    )


async def register_or_link_analysis(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    command: RegisterAnalysisCommand,
    caller_scope: CallerScopeBinding,
    repository_factory: RepositoryFactory = SqlAlchemyRCARepository,
    observer: RCAObserver | None = None,
) -> AnalysisRegistrationResult:
    """Module-level T07 short-transaction entry point."""
    service = RCAPersistenceService(
        session_factory, repository_factory=repository_factory, observer=observer
    )
    return await service.register_or_link_analysis(
        command=command, caller_scope=caller_scope
    )


async def commit_analysis_result(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    command: CommitAnalysisResultCommand,
    caller_scope: CallerScopeBinding,
    explanation_bundle: ExplanationValidationBundle | None = None,
    repository_factory: RepositoryFactory = SqlAlchemyRCARepository,
    observer: RCAObserver | None = None,
) -> CommitAnalysisResultOutcome:
    """Module-level T08 short-transaction entry point."""
    service = RCAPersistenceService(
        session_factory, repository_factory=repository_factory, observer=observer
    )
    return await service.commit_analysis_result(
        command=command,
        caller_scope=caller_scope,
        explanation_bundle=explanation_bundle,
    )


async def record_recoverable_attempt_failure(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    command: RecordRecoverableAttemptFailureCommand,
    caller_scope: CallerScopeBinding,
    repository_factory: RepositoryFactory = SqlAlchemyRCARepository,
    observer: RCAObserver | None = None,
) -> RecordAttemptFailureResult:
    """Module-level T09 short-transaction entry point."""
    service = RCAPersistenceService(
        session_factory, repository_factory=repository_factory, observer=observer
    )
    return await service.record_recoverable_attempt_failure(
        command=command, caller_scope=caller_scope
    )


async def reconcile_current_incident_rca(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    tenant_id: UUID,
    incident_id: UUID,
    trusted_environment: str | None = None,
    repository_factory: RepositoryFactory = SqlAlchemyRCARepository,
    observer: RCAObserver | None = None,
) -> CurrentIncidentRCAResolution:
    """Module-level T10a read-only short-transaction entry point."""
    service = RCAPersistenceService(
        session_factory, repository_factory=repository_factory, observer=observer
    )
    return await service.reconcile_current_incident_rca(
        tenant_id=tenant_id,
        incident_id=incident_id,
        trusted_environment=trusted_environment,
    )


async def load_historical_analysis(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    tenant_id: UUID,
    analysis_id: UUID,
    expected_incident_id: UUID | None = None,
    repository_factory: RepositoryFactory = SqlAlchemyRCARepository,
    observer: RCAObserver | None = None,
) -> HistoricalAnalysisView | None:
    """Module-level T10b read-only short-transaction entry point."""
    service = RCAPersistenceService(
        session_factory, repository_factory=repository_factory, observer=observer
    )
    return await service.load_historical_analysis(
        tenant_id=tenant_id,
        analysis_id=analysis_id,
        expected_incident_id=expected_incident_id,
    )


__all__ = [
    "AdmissionDisposition",
    "AdmitDeliveryCommand",
    "AdmitReanalysisCommand",
    "AnalysisComputationInput",
    "AnalysisComputationOutput",
    "AnalysisComputationPort",
    "AnalysisRegistrationResult",
    "AttemptOutcome",
    "AuthorizationVerifier",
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
    "ContextProviderPort",
    "CurrentIncidentRCAResolution",
    "CurrentResolutionState",
    "DEFAULT_CLAIM_LEASE_SECONDS",
    "DEFAULT_WORKER_ID",
    "ExplanationValidationBundle",
    "HistoricalAnalysisView",
    "LifecycleExecutionResult",
    "LifecycleOutcome",
    "PersistedAnalysisRecord",
    "PersistedAnalysisResultRecord",
    "PersistedContextSnapshotRecord",
    "PersistedIncidentTargetRecord",
    "PersistedRequestRecord",
    "PersistedRunAttemptRecord",
    "PersistedSupersessionRecord",
    "Phase4IncidentAnchor",
    "RCAAnalysisIdentity",
    "RCAAnalysisIdentityConflictError",
    "RCAClaimLostError",
    "RCAExecutionPinMismatchError",
    "RCALifecycleExecutionError",
    "RCAPersistenceCorruptionError",
    "RCAPersistenceError",
    "RCAPersistenceInputError",
    "RCAPersistenceLimitError",
    "RCAPersistenceRepository",
    "RCAPersistenceService",
    "RCAPersistenceStoreError",
    "RCAPersistenceTenantError",
    "RCAReanalysisUnauthorizedError",
    "RCARequestIdentityConflictError",
    "ReanalysisAuthorization",
    "RecordAttemptFailureResult",
    "RecordRecoverableAttemptFailureCommand",
    "RegisterAnalysisCommand",
    "RegistrationDisposition",
    "RepositoryFactory",
    "RequestAdmissionResult",
    "RequestState",
    "SqlAlchemyRCARepository",
    "SupersessionReason",
    "TargetLifecycleState",
    "TransportCoordinates",
    "admit_delivery_request",
    "admit_reanalysis_request",
    "bind_request_context",
    "build_delivery_admission_command",
    "build_reanalysis_admission_command",
    "claim_rca_request",
    "commit_analysis_result",
    "compute_delivery_admission_digest",
    "compute_reanalysis_admission_digest",
    "derive_analysis_identity_from_bound",
    "load_historical_analysis",
    "reconcile_current_incident_rca",
    "record_recoverable_attempt_failure",
    "register_or_link_analysis",
    "translate_rca_db_error",
    "verify_runtime_role_and_isolation",
]
