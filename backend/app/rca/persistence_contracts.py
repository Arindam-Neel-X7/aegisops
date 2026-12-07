"""Repository-facing RCA persistence contracts, typed errors, and pre-SQL validation.

Implements Task 5.9-C1 against approved Task 5.9-A1-R1 before introducing SQLAlchemy
models, Alembic migrations, or database storage. Pure contract, identity, conflict,
and validation boundary: zero SQLAlchemy imports, zero DB calls, zero runtime state.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
import hashlib
from typing import Annotated, Any, Literal, Self, TypeVar
from uuid import UUID

from pydantic import Field, TypeAdapter, model_validator

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _canonical_bytes,
    _decode_object,
    _fresh,
)
from app.correlation.models import MAX_UINT64
from app.rca.candidates import CandidateGenerationResult
from app.rca.config import contains_unsafe_rca_text
from app.rca.context import RCAContextAssemblyResult
from app.rca.errors import RCALimitError
from app.rca.explanation import (
    ExplanationResult,
    ExplanationSourcePins,
    RCAExplanationError,
    RCAExplanationLimitError,
    validate_hypothesis_explanations,
)
from app.rca.identity import (
    compute_context_fingerprint,
    compute_result_fingerprint,
    derive_analysis_id,
    derive_request_id,
)
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    MAX_CONTEXT_BYTES,
    MAX_INPUT_BYTES,
    MAX_PHASE6_BYTES,
    UTC,
    AnalysisStatus,
    CanonicalUUID,
    Contract,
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
    Revision,
)
from app.rca.serialization import serialize_rca_contract

DELIVERY_ADMISSION_SCHEMA: Literal["rca-delivery-admission/1.0"] = (
    "rca-delivery-admission/1.0"
)
REANALYSIS_ADMISSION_SCHEMA: Literal["rca-reanalysis-admission/1.0"] = (
    "rca-reanalysis-admission/1.0"
)

MIN_CLAIM_LEASE_SECONDS: int = 5
MAX_CLAIM_LEASE_SECONDS: int = 600
DEFAULT_CLAIM_LEASE_SECONDS: int = 30

MAX_INT32: int = 2_147_483_647
MAX_INT64: int = 9_223_372_036_854_775_807

MAX_SMALL_PERSISTENCE_CONTRACT_BYTES: int = 16 * 1024
MAX_ADMISSION_COMMAND_BYTES: int = MAX_INPUT_BYTES + 16 * 1024
MAX_CONTEXT_COMMAND_BYTES: int = MAX_CONTEXT_BYTES + 16 * 1024
MAX_COMPLETION_COMMAND_BYTES: int = MAX_ANALYSIS_BYTES + 16 * 1024
MAX_PERSISTENCE_RESULT_BYTES: int = MAX_PHASE6_BYTES + 64 * 1024

_IDENTIFIER_ADAPTER = TypeAdapter(Identifier)
_FINGERPRINT_ADAPTER = TypeAdapter(Fingerprint)


# ============================================================================
# CLOSED LIFECYCLE & DISPOSITION ENUMS (A1-R1)
# ============================================================================


class CommandKind(StrEnum):
    DELIVERY = "DELIVERY"
    REANALYSE = "REANALYSE"


class ContextMode(StrEnum):
    DELIVERY_BIND = "DELIVERY_BIND"
    REUSE_BOUND = "REUSE_BOUND"
    REFRESH = "REFRESH"


class RequestState(StrEnum):
    ADMITTED = "admitted"
    CONTEXT_BOUND = "context_bound"
    ANALYSIS_LINKED = "analysis_linked"
    COMPLETED = "completed"
    TERMINAL_FAILED = "terminal_failed"


TERMINAL_REQUEST_STATES: frozenset[RequestState] = frozenset(
    {RequestState.COMPLETED, RequestState.TERMINAL_FAILED}
)


class TargetLifecycleState(StrEnum):
    UNREGISTERED = "unregistered"
    PENDING_RESULT = "pending_result"
    COMPLETED = "completed"
    TERMINAL_FAILED = "terminal_failed"


class SupersessionReason(StrEnum):
    NEWER_INCIDENT_REVISION = "NEWER_INCIDENT_REVISION"
    AUTHORIZED_REANALYSIS = "AUTHORIZED_REANALYSIS"


class AttemptOutcome(StrEnum):
    RECOVERABLE_FAILURE = "RECOVERABLE_FAILURE"
    TERMINAL_COMMITTED = "TERMINAL_COMMITTED"


class AdmissionDisposition(StrEnum):
    ADMITTED = "ADMITTED"
    EXISTING_UNFINISHED = "EXISTING_UNFINISHED"
    RETURN_RETAINED_RESULT = "RETURN_RETAINED_RESULT"


class ClaimDisposition(StrEnum):
    CLAIMED = "CLAIMED"
    ALREADY_CLAIMED = "ALREADY_CLAIMED"


class ContextBindDisposition(StrEnum):
    BOUND = "BOUND"
    ALREADY_BOUND_IDENTICAL = "ALREADY_BOUND_IDENTICAL"


class RegistrationDisposition(StrEnum):
    REGISTERED_NEW = "REGISTERED_NEW"
    LINKED_EXISTING_PENDING = "LINKED_EXISTING_PENDING"
    LINKED_EXISTING_TERMINAL = "LINKED_EXISTING_TERMINAL"


class CompletionDisposition(StrEnum):
    COMMITTED_NEW = "COMMITTED_NEW"
    IDEMPOTENT_IDENTICAL = "IDEMPOTENT_IDENTICAL"


class CurrentResolutionState(StrEnum):
    INCIDENT_NOT_FOUND = "INCIDENT_NOT_FOUND"
    PENDING_ANALYSIS = "PENDING_ANALYSIS"
    AVAILABLE = "AVAILABLE"
    TERMINAL_FAILED = "TERMINAL_FAILED"


# ============================================================================
# TYPED PERSISTENCE ERROR HIERARCHY (SANITIZED, CLOSED CODES)
# ============================================================================


class RCAPersistenceError(Exception):
    """Base typed error for RCA persistence contracts, validation, and storage."""

    _code: FailureCode
    _recoverable: bool
    _reason: str
    _failure: RCAFailure

    def __init__(
        self,
        message: str,
        *,
        code: FailureCode = FailureCode.PERSISTENCE_FAILURE,
        recoverable: bool = False,
        stage: Literal[
            "INPUT", "CONTEXT", "CANDIDATES", "SCORING", "PERSISTENCE", "HANDOFF"
        ] = "PERSISTENCE",
        reason: str = "PERSISTENCE_ERROR",
    ) -> None:
        if type(message) is not str or not message.strip():  # noqa: E721
            raise ValueError("Sanitized persistence error message required")
        super().__init__(message)
        self._code = code
        self._recoverable = bool(recoverable)
        self._reason = reason
        self._failure = RCAFailure(
            stage=stage, code=code, recoverable=self._recoverable
        )

    @property
    def code(self) -> FailureCode:
        return self._code

    @property
    def recoverable(self) -> bool:
        return self._recoverable

    @property
    def reason(self) -> str:
        return self._reason

    @property
    def failure(self) -> RCAFailure:
        return self._failure


class RCAPersistenceInputError(RCAPersistenceError):
    """Malformed contract, invalid scope/pins, fingerprint mismatch, or precondition error."""

    def __init__(
        self,
        message: str = "Invalid RCA persistence contract or precondition",
        *,
        code: FailureCode = FailureCode.INVALID_HANDOFF,
        stage: Literal[
            "INPUT", "CONTEXT", "CANDIDATES", "SCORING", "PERSISTENCE", "HANDOFF"
        ] = "PERSISTENCE",
        reason: str = "INVALID_PERSISTENCE_INPUT",
    ) -> None:
        super().__init__(
            message, code=code, recoverable=False, stage=stage, reason=reason
        )


class RCAPersistenceLimitError(RCAPersistenceError, RCALimitError):
    """Persistence contract or embedded payload exceeds hard byte ceiling."""

    def __init__(
        self,
        message: str = "RCA persistence payload exceeds hard byte ceiling",
        *,
        stage: Literal[
            "INPUT", "CONTEXT", "CANDIDATES", "SCORING", "PERSISTENCE", "HANDOFF"
        ] = "PERSISTENCE",
        reason: str = "LIMIT_EXCEEDED",
    ) -> None:
        RCAPersistenceError.__init__(
            self,
            message,
            code=FailureCode.LIMIT_EXCEEDED,
            recoverable=False,
            stage=stage,
            reason=reason,
        )


class RCAPersistenceTenantError(RCAPersistenceError):
    """Missing/mismatched trusted tenant scope or runtime isolation violation."""

    def __init__(
        self,
        message: str = "RCA persistence tenant scope mismatch or isolation violation",
        *,
        reason: str = "TENANT_ISOLATION_VIOLATION",
    ) -> None:
        super().__init__(
            message,
            code=FailureCode.PERSISTENCE_FAILURE,
            recoverable=False,
            stage="PERSISTENCE",
            reason=reason,
        )


class RCAReanalysisUnauthorizedError(RCAPersistenceError):
    """Explicit reanalysis command lacked trusted verified actor authorization."""

    def __init__(
        self,
        message: str = "Explicit RCA reanalysis is not authorized",
        *,
        reason: str = "REANALYSIS_NOT_AUTHORIZED",
    ) -> None:
        super().__init__(
            message,
            code=FailureCode.REANALYSIS_NOT_AUTHORIZED,
            recoverable=False,
            stage="INPUT",
            reason=reason,
        )


class RCARequestIdentityConflictError(RCAPersistenceError):
    """Reused request identity with altered immutable payload/pins or duplicate delivery."""

    def __init__(
        self,
        message: str = "RCA request identity conflicts with admitted request",
        *,
        reason: str = "REQUEST_IDENTITY_CONFLICT",
    ) -> None:
        super().__init__(
            message,
            code=FailureCode.REQUEST_IDENTITY_CONFLICT,
            recoverable=False,
            stage="PERSISTENCE",
            reason=reason,
        )


class RCAExecutionPinMismatchError(RCAPersistenceError):
    """Unfinished request cannot run on mismatched worker execution pins (recoverable)."""

    def __init__(
        self,
        message: str = "Worker execution pins do not match admitted unfinished request",
        *,
        reason: str = "EXECUTION_PIN_MISMATCH",
    ) -> None:
        super().__init__(
            message,
            code=FailureCode.EXECUTION_PIN_MISMATCH,
            recoverable=True,
            stage="PERSISTENCE",
            reason=reason,
        )


class RCAAnalysisIdentityConflictError(RCAPersistenceError):
    """Attempted settlement with divergent canonical result bytes for existing analysis_id."""

    def __init__(
        self,
        message: str = "RCA analysis result conflicts with existing immutable outcome",
        *,
        reason: str = "ANALYSIS_IDENTITY_CONFLICT",
    ) -> None:
        super().__init__(
            message,
            code=FailureCode.ANALYSIS_IDENTITY_CONFLICT,
            recoverable=False,
            stage="PERSISTENCE",
            reason=reason,
        )


class RCAClaimLostError(RCAPersistenceError):
    """Stale or expired claim_token lost fenced ownership (recoverable)."""

    def __init__(
        self,
        message: str = "RCA request claim lease is stale, expired, or lost",
        *,
        reason: str = "CLAIM_LOST",
    ) -> None:
        super().__init__(
            message,
            code=FailureCode.PERSISTENCE_FAILURE,
            recoverable=True,
            stage="PERSISTENCE",
            reason=reason,
        )


class RCAPersistenceCorruptionError(RCAPersistenceError):
    """Persisted payload or mirror fields violate canonical integrity invariants."""

    def __init__(
        self,
        message: str = "Persisted RCA state violates canonical integrity invariants",
        *,
        reason: str = "PERSISTENCE_CORRUPTION",
    ) -> None:
        super().__init__(
            message,
            code=FailureCode.PERSISTENCE_FAILURE,
            recoverable=False,
            stage="PERSISTENCE",
            reason=reason,
        )


class RCAPersistenceStoreError(RCAPersistenceError):
    """Sanitized transient database or transaction failure (recoverable)."""

    def __init__(
        self,
        message: str = "RCA persistence store operation failed",
        *,
        reason: str = "PERSISTENCE_STORE_ERROR",
    ) -> None:
        super().__init__(
            message,
            code=FailureCode.PERSISTENCE_FAILURE,
            recoverable=True,
            stage="PERSISTENCE",
            reason=reason,
        )


# ============================================================================
# HELPER VALIDATORS & CANONICAL DIGEST FUNCTIONS (A1-R1 BLOCKING-03)
# ============================================================================


def _require_safe_identifier(value: str, label: str) -> str:
    if type(value) is not str:  # noqa: E721
        raise ValueError(f"{label} must be a strict string")
    validated = _IDENTIFIER_ADAPTER.validate_python(value)
    if contains_unsafe_rca_text(validated):
        raise ValueError(f"{label} contains unsafe text")
    return validated


def _validate_reference_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if (
        type(value) is not datetime  # noqa: E721
        or value.tzinfo is None
        or value.utcoffset() != timedelta(0)
    ):
        raise RCAPersistenceInputError(
            "reference_utc must be a timezone-aware UTC datetime"
        )
    return value


def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def compute_input_source_sha256(rca_input: RCAInput) -> str:
    """Compute canonical lowercase SHA-256 of the frozen RCAInputReference bytes."""
    if type(rca_input) is not RCAInput:  # noqa: E721
        raise RCAPersistenceInputError("Exact RCAInput required")
    try:
        owned = _fresh(rca_input, RCAInput)
        return _sha256_hex(serialize_rca_contract(owned.source))
    except RCALimitError as exc:
        raise RCAPersistenceLimitError() from exc
    except Exception as exc:
        raise RCAPersistenceInputError("Invalid RCAInput source payload") from exc


def compute_delivery_admission_digest(
    *,
    publication_event_id: UUID,
    rca_input: RCAInput,
) -> str:
    """Compute canonical A1-R1 DELIVERY admission digest (wire/source only; pins excluded).

    Excludes worker ExecutionPins, Kafka transport coordinates, lease metadata, and
    attempt timing so completed replay on newer defaults (R1-F17) and unfinished pin
    drift (R1-F12) stay strictly distinct from wire-payload conflict (R1-F11).
    """
    if type(publication_event_id) is not UUID:  # noqa: E721
        raise RCAPersistenceInputError("Exact UUID required for publication_event_id")
    if type(rca_input) is not RCAInput:  # noqa: E721
        raise RCAPersistenceInputError("Exact RCAInput required")
    try:
        owned = _fresh(rca_input, RCAInput)
        src = owned.source
        input_source_sha256 = _sha256_hex(serialize_rca_contract(src))
        projection: dict[str, Any] = {
            "schema": DELIVERY_ADMISSION_SCHEMA,
            "command_kind": CommandKind.DELIVERY.value,
            "tenant_id": str(src.tenant_id),
            "environment": src.environment,
            "publication_event_id": str(publication_event_id),
            "incident_id": str(src.incident_id),
            "incident_revision": src.incident_revision,
            "incident_revision_fingerprint": src.incident_revision_fingerprint,
            "handoff_id": str(src.handoff_id),
            "handoff_fingerprint": src.handoff_fingerprint,
            "input_source_sha256": input_source_sha256,
        }
        return _sha256_hex(_canonical_bytes(projection, 4096))
    except (RCAPersistenceError, RCALimitError) as exc:
        if isinstance(exc, RCAPersistenceError):
            raise
        raise RCAPersistenceLimitError() from exc
    except BlastRadiusLimitError as exc:
        raise RCAPersistenceLimitError() from exc
    except Exception as exc:
        raise RCAPersistenceInputError("Invalid DELIVERY admission projection") from exc


def compute_reanalysis_admission_digest(
    *,
    request_token: UUID,
    context_mode: Literal[ContextMode.REUSE_BOUND, ContextMode.REFRESH],
    reused_context_fingerprint: str | None,
    authorization: ReanalysisAuthorization,
    rca_input: RCAInput,
) -> str:
    """Compute canonical A1-R1 REANALYSE admission digest (full command incl. pins & auth).

    Reusing the same request_token with any changed field (including execution pins,
    context_mode, reused_context_fingerprint, or authorization fields) yields a
    distinct digest and triggers REQUEST_IDENTITY_CONFLICT (R1-F11).
    """
    if type(request_token) is not UUID:  # noqa: E721
        raise RCAPersistenceInputError("Exact UUID required for request_token")
    if context_mode not in (ContextMode.REUSE_BOUND, ContextMode.REFRESH):
        raise RCAPersistenceInputError("Invalid REANALYSE context_mode")
    if type(authorization) is not ReanalysisAuthorization:  # noqa: E721
        raise RCAPersistenceInputError("Exact ReanalysisAuthorization required")
    if type(rca_input) is not RCAInput:  # noqa: E721
        raise RCAPersistenceInputError("Exact RCAInput required")
    try:
        if context_mode is ContextMode.REUSE_BOUND:
            if type(reused_context_fingerprint) is not str:  # noqa: E721
                raise RCAPersistenceInputError(
                    "REUSE_BOUND requires reused_context_fingerprint"
                )
            reused_fp: str | None = _FINGERPRINT_ADAPTER.validate_python(
                reused_context_fingerprint
            )
        else:
            if reused_context_fingerprint is not None:
                raise RCAPersistenceInputError(
                    "REFRESH must not carry reused_context_fingerprint"
                )
            reused_fp = None
        owned_auth = _fresh(authorization, ReanalysisAuthorization)
        owned_input = _fresh(rca_input, RCAInput)
        src = owned_input.source
        exe = owned_input.execution
        input_source_sha256 = _sha256_hex(serialize_rca_contract(src))
        projection: dict[str, Any] = {
            "schema": REANALYSIS_ADMISSION_SCHEMA,
            "command_kind": CommandKind.REANALYSE.value,
            "tenant_id": str(src.tenant_id),
            "environment": src.environment,
            "request_token": str(request_token),
            "context_mode": context_mode.value,
            "reused_context_fingerprint": reused_fp,
            "authorized_actor_id": owned_auth.authorized_actor_id,
            "authorization_ref": owned_auth.authorization_ref,
            "incident_id": str(src.incident_id),
            "incident_revision": src.incident_revision,
            "incident_revision_fingerprint": src.incident_revision_fingerprint,
            "handoff_id": str(src.handoff_id),
            "handoff_fingerprint": src.handoff_fingerprint,
            "input_source_sha256": input_source_sha256,
            "policy_version": exe.policy_version,
            "policy_fingerprint": exe.policy_fingerprint,
            "algorithm_version": exe.algorithm_version,
            "executed_source_bundle_sha256": exe.executed_source_bundle_sha256,
            "code_revision": exe.code_revision,
        }
        return _sha256_hex(_canonical_bytes(projection, 4096))
    except (RCAPersistenceError, RCALimitError) as exc:
        if isinstance(exc, RCAPersistenceError):
            raise
        raise RCAPersistenceLimitError() from exc
    except BlastRadiusLimitError as exc:
        raise RCAPersistenceLimitError() from exc
    except Exception as exc:
        raise RCAPersistenceInputError(
            "Invalid REANALYSE admission projection"
        ) from exc


def derive_analysis_identity_from_bound(
    *,
    rca_input: RCAInput,
    context_fingerprint: str,
) -> tuple[RCAAnalysisIdentity, UUID]:
    """Derive complete 10-field RCAAnalysisIdentity and UUIDv5 via frozen identity.py."""
    if type(rca_input) is not RCAInput:  # noqa: E721
        raise RCAPersistenceInputError("Exact RCAInput required")
    if type(context_fingerprint) is not str:  # noqa: E721
        raise RCAPersistenceInputError("Exact context_fingerprint string required")
    try:
        owned = _fresh(rca_input, RCAInput)
        fp = _FINGERPRINT_ADAPTER.validate_python(context_fingerprint)
        src = owned.source
        exe = owned.execution
        identity = RCAAnalysisIdentity(
            tenant_id=src.tenant_id,
            environment=src.environment,
            incident_id=src.incident_id,
            incident_revision=src.incident_revision,
            incident_revision_fingerprint=src.incident_revision_fingerprint,
            handoff_fingerprint=src.handoff_fingerprint,
            context_fingerprint=fp,
            policy_fingerprint=exe.policy_fingerprint,
            algorithm_version=exe.algorithm_version,
            executed_source_bundle_sha256=exe.executed_source_bundle_sha256,
        )
        return identity, derive_analysis_id(identity)
    except RCALimitError as exc:
        raise RCAPersistenceLimitError() from exc
    except Exception as exc:
        raise RCAPersistenceInputError(
            "Cannot derive 10-field RCA analysis identity"
        ) from exc


# ============================================================================
# INDEPENDENT CALLER AUTHORITY & NON-IDENTITY OPERATIONAL METADATA
# ============================================================================


class CallerScopeBinding(Contract):
    """Independent caller-owned tenant, environment, and incident-revision anchor."""

    schema_version: Literal["rca-caller-scope/1.0"] = "rca-caller-scope/1.0"
    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier
    expected_incident_id: CanonicalUUID
    expected_incident_revision: Revision
    expected_incident_revision_fingerprint: Fingerprint
    expected_handoff_fingerprint: Fingerprint

    @model_validator(mode="after")
    def _safe_scope(self) -> Self:
        _require_safe_identifier(self.trusted_environment, "trusted_environment")
        return self


class ReanalysisAuthorization(Contract):
    """Independent actor/operator authorization record required for REANALYSE."""

    schema_version: Literal["rca-reanalysis-auth/1.0"] = "rca-reanalysis-auth/1.0"
    authorized_actor_id: Identifier
    authorization_ref: Identifier
    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier
    authorized: bool

    @model_validator(mode="after")
    def _safe_fields(self) -> Self:
        _require_safe_identifier(self.authorized_actor_id, "authorized_actor_id")
        _require_safe_identifier(self.authorization_ref, "authorization_ref")
        _require_safe_identifier(self.trusted_environment, "trusted_environment")
        return self


class TransportCoordinates(Contract):
    """Non-identity transport metadata strictly excluded from logical identity."""

    schema_version: Literal["rca-transport-coords/1.0"] = "rca-transport-coords/1.0"
    topic: Identifier
    partition: Annotated[int, Field(strict=True, ge=0, le=MAX_INT32)]
    offset: Annotated[int, Field(strict=True, ge=0, le=MAX_INT64)]
    received_at: UTC

    @model_validator(mode="after")
    def _safe_topic(self) -> Self:
        _require_safe_identifier(self.topic, "topic")
        return self


class ClaimLease(Contract):
    """Server-clock fenced lease metadata strictly excluded from logical identity."""

    schema_version: Literal["rca-claim-lease/1.0"] = "rca-claim-lease/1.0"
    claim_token: CanonicalUUID
    claimed_by: Identifier
    claimed_at: UTC
    claim_expires_at: UTC

    @model_validator(mode="after")
    def _lease_order(self) -> Self:
        _require_safe_identifier(self.claimed_by, "claimed_by")
        if self.claim_expires_at <= self.claimed_at:
            raise ValueError("claim_expires_at must be strictly after claimed_at")
        return self


# ============================================================================
# PERSISTED RECORD MIRROR CONTRACTS (MATCHING A1-R1 TABLES 1-7)
# ============================================================================


class PersistedContextSnapshotRecord(Contract):
    """Immutable mirror of one rca_context_snapshots row."""

    schema_version: Literal["rca-persisted-context/1.0"] = "rca-persisted-context/1.0"
    tenant_id: CanonicalUUID
    incident_id: CanonicalUUID
    incident_revision: Revision
    context_fingerprint: Fingerprint
    environment: Identifier
    incident_revision_fingerprint: Fingerprint
    handoff_fingerprint: Fingerprint
    evidence_count: Annotated[int, Field(strict=True, ge=0, le=256)]
    provider_count: Annotated[int, Field(strict=True, ge=1, le=8)]
    context: RCAContextSnapshot
    created_at: UTC

    @model_validator(mode="after")
    def _mirror(self) -> Self:
        src = self.context.source
        if (
            self.tenant_id != src.tenant_id
            or self.incident_id != src.incident_id
            or self.incident_revision != src.incident_revision
            or self.environment != src.environment
            or self.incident_revision_fingerprint != src.incident_revision_fingerprint
            or self.handoff_fingerprint != src.handoff_fingerprint
            or self.context_fingerprint != self.context.context_fingerprint
            or self.context_fingerprint != compute_context_fingerprint(self.context)
            or self.evidence_count != len(self.context.evidence)
            or self.provider_count != len(self.context.providers)
        ):
            raise ValueError("PersistedContextSnapshotRecord mirror mismatch")
        return self


class PersistedRequestRecord(Contract):
    """Mirror of one rca_requests row enforcing A1-R1 command and state invariants."""

    schema_version: Literal["rca-persisted-request/1.0"] = "rca-persisted-request/1.0"
    tenant_id: CanonicalUUID
    request_id: CanonicalUUID
    command_kind: CommandKind
    environment: Identifier
    incident_id: CanonicalUUID
    incident_revision: Revision
    incident_revision_fingerprint: Fingerprint
    publication_event_id: CanonicalUUID | None
    request_token: CanonicalUUID | None
    context_mode: ContextMode
    reused_context_fingerprint: Fingerprint | None
    authorized_actor_id: Identifier | None
    authorization_ref: Identifier | None
    rca_input: RCAInput
    request_payload_sha256: Fingerprint
    created_at: UTC
    bound_context_fingerprint: Fingerprint | None
    context_bound_at: UTC | None
    analysis_id: CanonicalUUID | None
    analysis_linked_at: UTC | None
    request_state: RequestState
    attempt_count: Annotated[int, Field(strict=True, ge=0, le=MAX_INT32)]
    lease: ClaimLease | None
    last_error_code: Identifier | None
    updated_at: UTC

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        src = self.rca_input.source
        if (
            self.tenant_id != src.tenant_id
            or self.environment != src.environment
            or self.incident_id != src.incident_id
            or self.incident_revision != src.incident_revision
            or self.incident_revision_fingerprint != src.incident_revision_fingerprint
        ):
            raise ValueError("PersistedRequestRecord source scope mismatch")
        if self.updated_at < self.created_at:
            raise ValueError("updated_at cannot precede created_at")
        if self.lease is not None and self.attempt_count < 1:
            raise ValueError("Active lease requires attempt_count >= 1")
        if self.last_error_code is not None:
            _require_safe_identifier(self.last_error_code, "last_error_code")

        if self.command_kind is CommandKind.DELIVERY:
            if (
                self.publication_event_id is None
                or self.request_token is not None
                or self.context_mode is not ContextMode.DELIVERY_BIND
                or self.reused_context_fingerprint is not None
                or self.authorized_actor_id is not None
                or self.authorization_ref is not None
            ):
                raise ValueError("Invalid DELIVERY request column shape")
            expected_req_id = derive_request_id(
                DeliveryRequestIdentity(
                    tenant_id=self.tenant_id,
                    environment=self.environment,
                    publication_event_id=self.publication_event_id,
                )
            )
            expected_digest = compute_delivery_admission_digest(
                publication_event_id=self.publication_event_id,
                rca_input=self.rca_input,
            )
        else:
            if (
                self.publication_event_id is not None
                or self.request_token is None
                or self.context_mode
                not in (ContextMode.REUSE_BOUND, ContextMode.REFRESH)
                or self.authorized_actor_id is None
                or self.authorization_ref is None
            ):
                raise ValueError("Invalid REANALYSE request column shape")
            _require_safe_identifier(self.authorized_actor_id, "authorized_actor_id")
            _require_safe_identifier(self.authorization_ref, "authorization_ref")
            if self.context_mode is ContextMode.REUSE_BOUND:
                if (
                    self.reused_context_fingerprint is None
                    or self.bound_context_fingerprint != self.reused_context_fingerprint
                    or self.context_bound_at is None
                ):
                    raise ValueError(
                        "REUSE_BOUND requires bound_context_fingerprint == reused_context_fingerprint"
                    )
            elif self.reused_context_fingerprint is not None:
                raise ValueError("REFRESH cannot specify reused_context_fingerprint")
            expected_req_id = derive_request_id(
                ReanalysisRequestIdentity(
                    tenant_id=self.tenant_id,
                    environment=self.environment,
                    request_token=self.request_token,
                )
            )
            auth = ReanalysisAuthorization(
                authorized_actor_id=self.authorized_actor_id,
                authorization_ref=self.authorization_ref,
                trusted_tenant_id=self.tenant_id,
                trusted_environment=self.environment,
                authorized=True,
            )
            expected_digest = compute_reanalysis_admission_digest(
                request_token=self.request_token,
                context_mode=self.context_mode,
                reused_context_fingerprint=self.reused_context_fingerprint,
                authorization=auth,
                rca_input=self.rca_input,
            )

        if self.request_id != expected_req_id:
            raise ValueError("PersistedRequestRecord request_id mismatch")
        if self.request_payload_sha256 != expected_digest:
            raise ValueError("PersistedRequestRecord request_payload_sha256 mismatch")

        if (self.bound_context_fingerprint is None) != (self.context_bound_at is None):
            raise ValueError("bound_context_fingerprint/context_bound_at mismatch")
        if (self.analysis_id is None) != (self.analysis_linked_at is None):
            raise ValueError("analysis_id/analysis_linked_at mismatch")
        if self.context_bound_at is not None and (
            self.context_bound_at < self.created_at
            or self.context_bound_at > self.updated_at
        ):
            raise ValueError(
                "context_bound_at must lie within [created_at, updated_at]"
            )
        if self.analysis_linked_at is not None and (
            self.context_bound_at is None
            or self.analysis_linked_at < self.context_bound_at
            or self.analysis_linked_at > self.updated_at
        ):
            raise ValueError(
                "analysis_linked_at must lie within [context_bound_at, updated_at]"
            )

        if self.request_state is RequestState.ADMITTED:
            if (
                self.bound_context_fingerprint is not None
                or self.analysis_id is not None
            ):
                raise ValueError("admitted state must have unbound context/analysis")
        elif self.request_state is RequestState.CONTEXT_BOUND:
            if self.bound_context_fingerprint is None or self.analysis_id is not None:
                raise ValueError(
                    "context_bound state requires bound context and null analysis_id"
                )
        elif self.request_state is RequestState.ANALYSIS_LINKED:
            if self.bound_context_fingerprint is None or self.analysis_id is None:
                raise ValueError(
                    "analysis_linked state requires bound context and analysis_id"
                )
        else:
            if (
                self.bound_context_fingerprint is None
                or self.analysis_id is None
                or self.lease is not None
            ):
                raise ValueError(
                    "Terminal request state requires context/analysis links and null lease"
                )

        if self.analysis_id is not None and self.bound_context_fingerprint is not None:
            _, derived_aid = derive_analysis_identity_from_bound(
                rca_input=self.rca_input,
                context_fingerprint=self.bound_context_fingerprint,
            )
            if self.analysis_id != derived_aid:
                raise ValueError("PersistedRequestRecord analysis_id mirror mismatch")
        return self


class PersistedAnalysisRecord(Contract):
    """Immutable mirror of one rca_analyses registration row."""

    schema_version: Literal["rca-persisted-analysis/1.0"] = "rca-persisted-analysis/1.0"
    analysis_id: CanonicalUUID
    identity: RCAAnalysisIdentity
    generation: Revision
    rca_input: RCAInput
    registered_at: UTC

    @model_validator(mode="after")
    def _mirror(self) -> Self:
        expected_identity, expected_aid = derive_analysis_identity_from_bound(
            rca_input=self.rca_input,
            context_fingerprint=self.identity.context_fingerprint,
        )
        if self.identity != expected_identity or self.analysis_id != expected_aid:
            raise ValueError("PersistedAnalysisRecord 10-field identity mismatch")
        return self


class PersistedAnalysisResultRecord(Contract):
    """Immutable mirror of one rca_analysis_results terminal snapshot row."""

    schema_version: Literal["rca-persisted-result/1.0"] = "rca-persisted-result/1.0"
    analysis: RCAAnalysis
    committed_at: UTC

    @model_validator(mode="after")
    def _immutable_terminal(self) -> Self:
        if self.analysis.status is AnalysisStatus.SUPERSEDED:
            raise ValueError(
                "SUPERSEDED cannot be stored as an immutable result snapshot"
            )
        if any(f.recoverable for f in self.analysis.failures):
            raise ValueError(
                "Recoverable failures cannot be stored in terminal results"
            )
        if self.analysis.result_fingerprint != compute_result_fingerprint(
            self.analysis
        ):
            raise ValueError(
                "PersistedAnalysisResultRecord result_fingerprint mismatch"
            )
        return self


class PersistedSupersessionRecord(Contract):
    """Immutable mirror of one rca_analysis_supersessions bookkeeping row."""

    schema_version: Literal["rca-persisted-supersession/1.0"] = (
        "rca-persisted-supersession/1.0"
    )
    tenant_id: CanonicalUUID
    incident_id: CanonicalUUID
    superseded_analysis_id: CanonicalUUID
    superseded_incident_revision: Revision
    superseded_generation: Revision
    superseded_by_analysis_id: CanonicalUUID
    superseding_incident_revision: Revision
    superseding_generation: Revision
    supersession_reason: SupersessionReason
    superseded_at: UTC

    @model_validator(mode="after")
    def _lexicographic_order(self) -> Self:
        if self.superseded_analysis_id == self.superseded_by_analysis_id:
            raise ValueError("Analysis cannot supersede itself")
        newer_rev = (
            self.superseding_incident_revision > self.superseded_incident_revision
        )
        same_rev_newer_gen = (
            self.superseding_incident_revision == self.superseded_incident_revision
            and self.superseding_generation > self.superseded_generation
        )
        if not (newer_rev or same_rev_newer_gen):
            raise ValueError(
                "Superseding analysis must strictly dominate (incident_revision, generation)"
            )
        if (
            self.supersession_reason is SupersessionReason.NEWER_INCIDENT_REVISION
            and not newer_rev
        ):
            raise ValueError(
                "NEWER_INCIDENT_REVISION requires superseding_incident_revision > superseded"
            )
        if (
            self.supersession_reason is SupersessionReason.AUTHORIZED_REANALYSIS
            and not same_rev_newer_gen
        ):
            raise ValueError(
                "AUTHORIZED_REANALYSIS requires equal revision and strictly greater generation"
            )
        return self


class PersistedIncidentTargetRecord(Contract):
    """Mirror of one rca_incident_targets row enforcing A1-R1 target invariants."""

    schema_version: Literal["rca-persisted-target/1.0"] = "rca-persisted-target/1.0"
    tenant_id: CanonicalUUID
    incident_id: CanonicalUUID
    created_at: UTC
    last_allocated_generation: Annotated[int, Field(strict=True, ge=0, le=MAX_UINT64)]
    current_incident_revision: Revision | None
    current_generation: Revision | None
    current_analysis_id: CanonicalUUID | None
    current_lifecycle_state: TargetLifecycleState
    updated_at: UTC

    @model_validator(mode="after")
    def _target_invariants(self) -> Self:
        if self.updated_at < self.created_at:
            raise ValueError("updated_at cannot precede created_at")
        if self.current_lifecycle_state is TargetLifecycleState.UNREGISTERED:
            if (
                self.last_allocated_generation != 0
                or self.current_incident_revision is not None
                or self.current_generation is not None
                or self.current_analysis_id is not None
            ):
                raise ValueError(
                    "unregistered target must have generation 0 and null current pointers"
                )
        else:
            if (
                self.last_allocated_generation < 1
                or self.current_incident_revision is None
                or self.current_generation is None
                or self.current_analysis_id is None
                or self.current_generation > self.last_allocated_generation
            ):
                raise ValueError(
                    "Registered target requires non-null current pointers within last_allocated_generation"
                )
        return self


class PersistedRunAttemptRecord(Contract):
    """Immutable mirror of one rca_run_attempts row (A1-R1 BLOCKING-01 / NON-BLOCKING-01)."""

    schema_version: Literal["rca-persisted-attempt/1.0"] = "rca-persisted-attempt/1.0"
    tenant_id: CanonicalUUID
    attempt_id: CanonicalUUID
    request_id: CanonicalUUID
    attempt_number: Annotated[int, Field(strict=True, ge=1, le=MAX_INT32)]
    claim_token: CanonicalUUID
    worker_id: Identifier
    analysis_id: CanonicalUUID | None
    identity_unavailable_reason: Literal["CONTEXT_NOT_BOUND"] | None
    outcome: AttemptOutcome
    failure_stage: (
        Literal["INPUT", "CONTEXT", "CANDIDATES", "SCORING", "PERSISTENCE", "HANDOFF"]
        | None
    )
    failure_code: FailureCode | None
    attempt: RCARunAttempt
    recorded_at: UTC

    @model_validator(mode="after")
    def _attempt_invariants(self) -> Self:
        _require_safe_identifier(self.worker_id, "worker_id")
        if (
            self.attempt_id != self.attempt.attempt_id
            or self.request_id != self.attempt.request_id
            or self.analysis_id != self.attempt.analysis_id
            or self.identity_unavailable_reason
            != self.attempt.identity_unavailable_reason
        ):
            raise ValueError("PersistedRunAttemptRecord attempt mirror mismatch")
        if (self.analysis_id is None) != (
            self.identity_unavailable_reason == "CONTEXT_NOT_BOUND"
        ):
            raise ValueError("Attempt identity availability/reason mismatch")
        if self.outcome is AttemptOutcome.TERMINAL_COMMITTED:
            if (
                self.failure_stage is not None
                or self.failure_code is not None
                or self.attempt.failures
            ):
                raise ValueError(
                    "TERMINAL_COMMITTED attempt must have null failure fields"
                )
        else:
            if (
                self.failure_stage is None
                or self.failure_code is None
                or not self.attempt.failures
                or any(not f.recoverable for f in self.attempt.failures)
            ):
                raise ValueError(
                    "RECOVERABLE_FAILURE attempt requires recoverable failures and stage/code"
                )
            if self.analysis_id is None and self.failure_stage not in (
                "INPUT",
                "CONTEXT",
            ):
                raise ValueError(
                    "Unbound attempt cannot carry post-context failure_stage"
                )
        return self


# ============================================================================
# REPOSITORY-FACING COMMAND & RESULT CONTRACTS
# ============================================================================


class AdmitDeliveryCommand(Contract):
    """Command to admit an ordinary DELIVERY request before context queries."""

    schema_version: Literal["rca-admit-delivery-cmd/1.0"] = "rca-admit-delivery-cmd/1.0"
    request_id: CanonicalUUID
    identity: DeliveryRequestIdentity
    rca_input: RCAInput
    request_payload_sha256: Fingerprint
    transport: TransportCoordinates | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        src = self.rca_input.source
        if (self.identity.tenant_id, self.identity.environment) != (
            src.tenant_id,
            src.environment,
        ):
            raise ValueError("DeliveryRequestIdentity scope differs from RCAInput")
        if self.request_id != derive_request_id(self.identity):
            raise ValueError("AdmitDeliveryCommand request_id mismatch")
        expected_digest = compute_delivery_admission_digest(
            publication_event_id=self.identity.publication_event_id,
            rca_input=self.rca_input,
        )
        if self.request_payload_sha256 != expected_digest:
            raise ValueError("AdmitDeliveryCommand request_payload_sha256 mismatch")
        return self


class AdmitReanalysisCommand(Contract):
    """Command to admit an explicitly authorized REANALYSE request."""

    schema_version: Literal["rca-admit-reanalysis-cmd/1.0"] = (
        "rca-admit-reanalysis-cmd/1.0"
    )
    request_id: CanonicalUUID
    identity: ReanalysisRequestIdentity
    context_mode: Literal[ContextMode.REUSE_BOUND, ContextMode.REFRESH]
    reused_context_fingerprint: Fingerprint | None
    authorization: ReanalysisAuthorization
    rca_input: RCAInput
    request_payload_sha256: Fingerprint

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        src = self.rca_input.source
        if (self.identity.tenant_id, self.identity.environment) != (
            src.tenant_id,
            src.environment,
        ):
            raise ValueError("ReanalysisRequestIdentity scope differs from RCAInput")
        if self.request_id != derive_request_id(self.identity):
            raise ValueError("AdmitReanalysisCommand request_id mismatch")
        if self.context_mode is ContextMode.REUSE_BOUND:
            if self.reused_context_fingerprint is None:
                raise ValueError("REUSE_BOUND requires reused_context_fingerprint")
        elif self.reused_context_fingerprint is not None:
            raise ValueError("REFRESH must not set reused_context_fingerprint")
        expected_digest = compute_reanalysis_admission_digest(
            request_token=self.identity.request_token,
            context_mode=self.context_mode,
            reused_context_fingerprint=self.reused_context_fingerprint,
            authorization=self.authorization,
            rca_input=self.rca_input,
        )
        if self.request_payload_sha256 != expected_digest:
            raise ValueError("AdmitReanalysisCommand request_payload_sha256 mismatch")
        return self


class RequestAdmissionResult(Contract):
    """Outcome of T01-T04 admission."""

    schema_version: Literal["rca-admission-result/1.0"] = "rca-admission-result/1.0"
    disposition: AdmissionDisposition
    request: PersistedRequestRecord
    retained_analysis: RCAAnalysis | None = None

    @model_validator(mode="after")
    def _consistency(self) -> Self:
        if self.disposition is AdmissionDisposition.RETURN_RETAINED_RESULT:
            if (
                self.retained_analysis is None
                or self.request.request_state not in TERMINAL_REQUEST_STATES
                or self.request.analysis_id != self.retained_analysis.analysis_id
            ):
                raise ValueError(
                    "RETURN_RETAINED_RESULT requires terminal request and matching analysis"
                )
        elif self.retained_analysis is not None:
            raise ValueError(
                "Only RETURN_RETAINED_RESULT may include retained_analysis"
            )
        return self


class ClaimRequestCommand(Contract):
    """Command to acquire or take over an expired server-clock claim lease (T05)."""

    schema_version: Literal["rca-claim-request-cmd/1.0"] = "rca-claim-request-cmd/1.0"
    tenant_id: CanonicalUUID
    request_id: CanonicalUUID
    worker_id: Identifier
    lease_seconds: Annotated[
        int,
        Field(strict=True, ge=MIN_CLAIM_LEASE_SECONDS, le=MAX_CLAIM_LEASE_SECONDS),
    ] = DEFAULT_CLAIM_LEASE_SECONDS
    worker_execution: ExecutionPins

    @model_validator(mode="after")
    def _safe_worker(self) -> Self:
        _require_safe_identifier(self.worker_id, "worker_id")
        return self


class ClaimRequestResult(Contract):
    """Outcome of T05 claim acquisition."""

    schema_version: Literal["rca-claim-result/1.0"] = "rca-claim-result/1.0"
    disposition: ClaimDisposition
    request: PersistedRequestRecord
    lease: ClaimLease | None

    @model_validator(mode="after")
    def _consistency(self) -> Self:
        if self.disposition is ClaimDisposition.CLAIMED:
            if self.lease is None or self.request.lease != self.lease:
                raise ValueError("CLAIMED requires matching active lease")
        elif self.lease is not None:
            raise ValueError("ALREADY_CLAIMED must return lease=None to loser")
        return self


class BindContextCommand(Contract):
    """Command to durably bind one validated RCAContextSnapshot before scoring (T06)."""

    schema_version: Literal["rca-bind-context-cmd/1.0"] = "rca-bind-context-cmd/1.0"
    tenant_id: CanonicalUUID
    request_id: CanonicalUUID
    claim_token: CanonicalUUID
    context: RCAContextSnapshot

    @model_validator(mode="after")
    def _scope(self) -> Self:
        if self.context.source.tenant_id != self.tenant_id:
            raise ValueError("BindContextCommand tenant mismatch")
        if self.context.context_fingerprint != compute_context_fingerprint(
            self.context
        ):
            raise ValueError("BindContextCommand context_fingerprint mismatch")
        return self


class BindContextResult(Contract):
    """Outcome of T06 durable context binding."""

    schema_version: Literal["rca-bind-context-result/1.0"] = (
        "rca-bind-context-result/1.0"
    )
    disposition: ContextBindDisposition
    request: PersistedRequestRecord
    snapshot: PersistedContextSnapshotRecord

    @model_validator(mode="after")
    def _consistency(self) -> Self:
        if (
            self.request.tenant_id != self.snapshot.tenant_id
            or self.request.incident_id != self.snapshot.incident_id
            or self.request.incident_revision != self.snapshot.incident_revision
            or self.request.bound_context_fingerprint
            != self.snapshot.context_fingerprint
        ):
            raise ValueError("BindContextResult request/snapshot mismatch")
        return self


class RegisterAnalysisCommand(Contract):
    """Command to atomically look up or reserve a 10-field analysis registration (T07)."""

    schema_version: Literal["rca-register-analysis-cmd/1.0"] = (
        "rca-register-analysis-cmd/1.0"
    )
    tenant_id: CanonicalUUID
    incident_id: CanonicalUUID
    request_id: CanonicalUUID
    claim_token: CanonicalUUID
    expected_analysis_id: CanonicalUUID
    expected_identity: RCAAnalysisIdentity
    expected_execution: ExecutionPins

    @model_validator(mode="after")
    def _identity(self) -> Self:
        i = self.expected_identity
        e = self.expected_execution
        if i.tenant_id != self.tenant_id or i.incident_id != self.incident_id:
            raise ValueError("RegisterAnalysisCommand tenant/incident mismatch")
        if (
            i.policy_fingerprint != e.policy_fingerprint
            or i.algorithm_version != e.algorithm_version
            or i.executed_source_bundle_sha256 != e.executed_source_bundle_sha256
        ):
            raise ValueError("RegisterAnalysisCommand identity/execution pin mismatch")
        if self.expected_analysis_id != derive_analysis_id(i):
            raise ValueError("RegisterAnalysisCommand analysis_id mismatch")
        return self


class AnalysisRegistrationResult(Contract):
    """Outcome of T07 lookup/reservation/generation/supersession transaction."""

    schema_version: Literal["rca-registration-result/1.0"] = (
        "rca-registration-result/1.0"
    )
    disposition: RegistrationDisposition
    request: PersistedRequestRecord
    analysis: PersistedAnalysisRecord
    target: PersistedIncidentTargetRecord
    supersession: PersistedSupersessionRecord | None = None
    retained_result: RCAAnalysis | None = None

    @model_validator(mode="after")
    def _consistency(self) -> Self:
        if (
            self.request.analysis_id != self.analysis.analysis_id
            or self.request.tenant_id != self.analysis.identity.tenant_id
            or self.target.tenant_id != self.analysis.identity.tenant_id
            or self.target.incident_id != self.analysis.identity.incident_id
        ):
            raise ValueError("AnalysisRegistrationResult entity link mismatch")
        if self.disposition is RegistrationDisposition.LINKED_EXISTING_TERMINAL:
            if (
                self.retained_result is None
                or self.retained_result.analysis_id != self.analysis.analysis_id
                or self.request.request_state not in TERMINAL_REQUEST_STATES
                or self.supersession is not None
            ):
                raise ValueError(
                    "LINKED_EXISTING_TERMINAL requires matching retained_result and no supersession"
                )
        elif self.disposition is RegistrationDisposition.LINKED_EXISTING_PENDING:
            if (
                self.retained_result is not None
                or self.supersession is not None
                or self.request.request_state is not RequestState.ANALYSIS_LINKED
            ):
                raise ValueError(
                    "LINKED_EXISTING_PENDING must have null retained_result/supersession"
                )
        else:
            if (
                self.retained_result is not None
                or self.request.request_state is not RequestState.ANALYSIS_LINKED
            ):
                raise ValueError(
                    "REGISTERED_NEW must have null retained_result and analysis_linked state"
                )
        return self


class CommitAnalysisResultCommand(Contract):
    """Command to commit one immutable terminal RCAAnalysis outcome snapshot (T08)."""

    schema_version: Literal["rca-commit-result-cmd/1.0"] = "rca-commit-result-cmd/1.0"
    tenant_id: CanonicalUUID
    incident_id: CanonicalUUID
    request_id: CanonicalUUID
    claim_token: CanonicalUUID
    analysis: RCAAnalysis
    attempt: RCARunAttempt | None = None

    @model_validator(mode="after")
    def _terminal_outcome(self) -> Self:
        if self.analysis.status is AnalysisStatus.SUPERSEDED:
            raise ValueError("SUPERSEDED is not a committable terminal result")
        if any(f.recoverable for f in self.analysis.failures):
            raise ValueError(
                "Recoverable failures belong to attempt lifecycle, not terminal results"
            )
        if (
            self.analysis.identity.tenant_id != self.tenant_id
            or self.analysis.identity.incident_id != self.incident_id
        ):
            raise ValueError("CommitAnalysisResultCommand tenant/incident mismatch")
        if self.analysis.analysis_id != derive_analysis_id(self.analysis.identity):
            raise ValueError("CommitAnalysisResultCommand analysis_id mismatch")
        if self.analysis.result_fingerprint != compute_result_fingerprint(
            self.analysis
        ):
            raise ValueError("CommitAnalysisResultCommand result_fingerprint mismatch")
        if self.attempt is not None:
            if (
                self.attempt.request_id != self.request_id
                or self.attempt.analysis_id != self.analysis.analysis_id
                or self.attempt.failures
            ):
                raise ValueError(
                    "CommitAnalysisResultCommand attempt metadata mismatch"
                )
        return self


class CommitAnalysisResultOutcome(Contract):
    """Outcome of T08 terminal result commit."""

    schema_version: Literal["rca-commit-result-outcome/1.0"] = (
        "rca-commit-result-outcome/1.0"
    )
    disposition: CompletionDisposition
    request: PersistedRequestRecord
    result: PersistedAnalysisResultRecord
    target: PersistedIncidentTargetRecord

    @model_validator(mode="after")
    def _consistency(self) -> Self:
        if (
            self.request.request_state not in TERMINAL_REQUEST_STATES
            or self.request.analysis_id != self.result.analysis.analysis_id
            or self.target.tenant_id != self.request.tenant_id
            or self.target.incident_id != self.request.incident_id
        ):
            raise ValueError("CommitAnalysisResultOutcome state/link mismatch")
        return self


class RecordRecoverableAttemptFailureCommand(Contract):
    """Command to record a recoverable attempt failure and release lease (T09)."""

    schema_version: Literal["rca-record-attempt-failure-cmd/1.0"] = (
        "rca-record-attempt-failure-cmd/1.0"
    )
    tenant_id: CanonicalUUID
    request_id: CanonicalUUID
    claim_token: CanonicalUUID
    attempt_number: Annotated[int, Field(strict=True, ge=1, le=MAX_INT32)]
    worker_id: Identifier
    attempt: RCARunAttempt

    @model_validator(mode="after")
    def _recoverable_only(self) -> Self:
        _require_safe_identifier(self.worker_id, "worker_id")
        if self.attempt.request_id != self.request_id:
            raise ValueError("Attempt request_id does not match command request_id")
        if not self.attempt.failures or any(
            not f.recoverable for f in self.attempt.failures
        ):
            raise ValueError(
                "RecordRecoverableAttemptFailureCommand requires >= 1 recoverable failure"
            )
        return self


class CurrentIncidentRCAResolution(Contract):
    """Reconciled current RCA state against authoritative Phase 4 incident revision (T10)."""

    schema_version: Literal["rca-current-resolution/1.0"] = "rca-current-resolution/1.0"
    tenant_id: CanonicalUUID
    incident_id: CanonicalUUID
    state: CurrentResolutionState
    authoritative_incident_revision: Revision | None
    current_analysis_id: CanonicalUUID | None
    current_generation: Revision | None
    current_result: RCAAnalysis | None

    @model_validator(mode="after")
    def _resolution_rules(self) -> Self:
        if self.state is CurrentResolutionState.INCIDENT_NOT_FOUND:
            if (
                self.authoritative_incident_revision is not None
                or self.current_analysis_id is not None
                or self.current_generation is not None
                or self.current_result is not None
            ):
                raise ValueError("INCIDENT_NOT_FOUND must carry all-null pointers")
        elif self.state is CurrentResolutionState.PENDING_ANALYSIS:
            if (
                self.authoritative_incident_revision is None
                or self.current_result is not None
            ):
                raise ValueError(
                    "PENDING_ANALYSIS requires authoritative revision and null current_result"
                )
        elif self.state is CurrentResolutionState.AVAILABLE:
            if (
                self.authoritative_incident_revision is None
                or self.current_analysis_id is None
                or self.current_generation is None
                or self.current_result is None
                or self.current_result.analysis_id != self.current_analysis_id
                or self.current_result.status
                in (AnalysisStatus.FAILED, AnalysisStatus.SUPERSEDED)
            ):
                raise ValueError(
                    "AVAILABLE requires matching non-FAILED/non-SUPERSEDED current_result"
                )
        else:
            if (
                self.authoritative_incident_revision is None
                or self.current_analysis_id is None
                or self.current_generation is None
                or self.current_result is None
                or self.current_result.analysis_id != self.current_analysis_id
                or self.current_result.status is not AnalysisStatus.FAILED
            ):
                raise ValueError(
                    "TERMINAL_FAILED requires matching FAILED current_result"
                )
        return self


class HistoricalAnalysisView(Contract):
    """Explicit historical read projection keeping immutable result separate from supersession."""

    schema_version: Literal["rca-historical-view/1.0"] = "rca-historical-view/1.0"
    analysis: PersistedAnalysisRecord
    result: PersistedAnalysisResultRecord | None
    supersession: PersistedSupersessionRecord | None
    is_current: bool

    @model_validator(mode="after")
    def _consistency(self) -> Self:
        if self.result is not None and (
            self.result.analysis.analysis_id != self.analysis.analysis_id
        ):
            raise ValueError("HistoricalAnalysisView result/analysis mismatch")
        if self.supersession is not None:
            if (
                self.supersession.superseded_analysis_id != self.analysis.analysis_id
                or self.is_current
            ):
                raise ValueError(
                    "Superseded analysis must match superseded_analysis_id and have is_current=False"
                )
        return self


@dataclass(frozen=True)
class ExplanationValidationBundle:
    """Caller-owned Task 5.8 retained inputs for pre-SQL completion authentication."""

    result: ExplanationResult
    generation: CandidateGenerationResult
    assembly: RCAContextAssemblyResult
    expected_pins: ExplanationSourcePins


# ============================================================================
# BOUNDED CANONICAL CODECS FOR PERSISTENCE CONTRACTS
# ============================================================================

T = TypeVar("T", bound=Contract)

_PERSISTENCE_LIMITS: dict[type[Contract], int] = {
    CallerScopeBinding: MAX_SMALL_PERSISTENCE_CONTRACT_BYTES,
    ReanalysisAuthorization: MAX_SMALL_PERSISTENCE_CONTRACT_BYTES,
    TransportCoordinates: MAX_SMALL_PERSISTENCE_CONTRACT_BYTES,
    ClaimLease: MAX_SMALL_PERSISTENCE_CONTRACT_BYTES,
    PersistedContextSnapshotRecord: MAX_CONTEXT_COMMAND_BYTES,
    PersistedRequestRecord: MAX_ADMISSION_COMMAND_BYTES,
    PersistedAnalysisRecord: MAX_ADMISSION_COMMAND_BYTES,
    PersistedAnalysisResultRecord: MAX_COMPLETION_COMMAND_BYTES,
    PersistedSupersessionRecord: MAX_SMALL_PERSISTENCE_CONTRACT_BYTES,
    PersistedIncidentTargetRecord: MAX_SMALL_PERSISTENCE_CONTRACT_BYTES,
    PersistedRunAttemptRecord: MAX_SMALL_PERSISTENCE_CONTRACT_BYTES,
    AdmitDeliveryCommand: MAX_ADMISSION_COMMAND_BYTES,
    AdmitReanalysisCommand: MAX_ADMISSION_COMMAND_BYTES,
    RequestAdmissionResult: MAX_PERSISTENCE_RESULT_BYTES,
    ClaimRequestCommand: MAX_SMALL_PERSISTENCE_CONTRACT_BYTES,
    ClaimRequestResult: MAX_ADMISSION_COMMAND_BYTES,
    BindContextCommand: MAX_CONTEXT_COMMAND_BYTES,
    BindContextResult: MAX_PERSISTENCE_RESULT_BYTES,
    RegisterAnalysisCommand: MAX_SMALL_PERSISTENCE_CONTRACT_BYTES,
    AnalysisRegistrationResult: MAX_PERSISTENCE_RESULT_BYTES,
    CommitAnalysisResultCommand: MAX_COMPLETION_COMMAND_BYTES,
    CommitAnalysisResultOutcome: MAX_PERSISTENCE_RESULT_BYTES,
    RecordRecoverableAttemptFailureCommand: MAX_SMALL_PERSISTENCE_CONTRACT_BYTES,
    CurrentIncidentRCAResolution: MAX_COMPLETION_COMMAND_BYTES,
    HistoricalAnalysisView: MAX_PERSISTENCE_RESULT_BYTES,
}


def serialize_persistence_contract(value: Contract) -> bytes:
    """Revalidate fresh native instance and enforce hard byte limits before SQL."""
    try:
        cls = type(value)
        if cls not in _PERSISTENCE_LIMITS:
            raise RCAPersistenceInputError("Unsupported RCA persistence contract type")
        fresh = _fresh(value, cls)
        if isinstance(fresh, (AdmitDeliveryCommand, AdmitReanalysisCommand)):
            serialize_rca_contract(fresh.rca_input)
        elif isinstance(fresh, PersistedRequestRecord):
            serialize_rca_contract(fresh.rca_input)
        elif isinstance(fresh, PersistedAnalysisRecord):
            serialize_rca_contract(fresh.rca_input)
        elif isinstance(fresh, (BindContextCommand, PersistedContextSnapshotRecord)):
            serialize_rca_contract(fresh.context)
        elif isinstance(
            fresh, (CommitAnalysisResultCommand, PersistedAnalysisResultRecord)
        ):
            serialize_rca_contract(fresh.analysis)
            if isinstance(fresh, CommitAnalysisResultCommand) and fresh.attempt:
                serialize_rca_contract(fresh.attempt)
        elif isinstance(
            fresh,
            (RecordRecoverableAttemptFailureCommand, PersistedRunAttemptRecord),
        ):
            serialize_rca_contract(fresh.attempt)
        elif isinstance(fresh, RequestAdmissionResult):
            serialize_rca_contract(fresh.request.rca_input)
            if fresh.retained_analysis is not None:
                serialize_rca_contract(fresh.retained_analysis)
        elif isinstance(fresh, ClaimRequestResult):
            serialize_rca_contract(fresh.request.rca_input)
        elif isinstance(fresh, BindContextResult):
            serialize_rca_contract(fresh.request.rca_input)
            serialize_rca_contract(fresh.snapshot.context)
        elif isinstance(fresh, AnalysisRegistrationResult):
            serialize_rca_contract(fresh.request.rca_input)
            serialize_rca_contract(fresh.analysis.rca_input)
            if fresh.retained_result is not None:
                serialize_rca_contract(fresh.retained_result)
        elif isinstance(fresh, CommitAnalysisResultOutcome):
            serialize_rca_contract(fresh.request.rca_input)
            serialize_rca_contract(fresh.result.analysis)
        elif isinstance(fresh, CurrentIncidentRCAResolution):
            if fresh.current_result is not None:
                serialize_rca_contract(fresh.current_result)
        elif isinstance(fresh, HistoricalAnalysisView):
            serialize_rca_contract(fresh.analysis.rca_input)
            if fresh.result is not None:
                serialize_rca_contract(fresh.result.analysis)
        return _canonical_bytes(fresh.model_dump(mode="json"), _PERSISTENCE_LIMITS[cls])
    except RCAPersistenceError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAPersistenceLimitError() from exc
    except Exception as exc:
        raise RCAPersistenceInputError("Invalid RCA persistence contract") from exc


def deserialize_persistence_contract(raw: bytes, cls: type[T]) -> T:
    """Bounded structural decode; callers still must authenticate independent bindings."""
    try:
        if cls not in _PERSISTENCE_LIMITS or type(raw) is not bytes:  # noqa: E721
            raise RCAPersistenceInputError("Unsupported persistence wire type")
        limit = _PERSISTENCE_LIMITS[cls]
        payload = _decode_object(raw, limit)
        model = cls.model_validate_json(_canonical_bytes(payload, limit))
        serialize_persistence_contract(model)
        return model
    except RCAPersistenceError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAPersistenceLimitError() from exc
    except Exception as exc:
        raise RCAPersistenceInputError(
            "Malformed RCA persistence wire payload"
        ) from exc


# ============================================================================
# PRE-SQL VALIDATORS & CONFLICT CLASSIFIERS (EXIT GATES 1-4)
# ============================================================================


def _own_scope(caller_scope: CallerScopeBinding) -> CallerScopeBinding:
    if type(caller_scope) is not CallerScopeBinding:  # noqa: E721
        raise RCAPersistenceTenantError("Exact CallerScopeBinding required")
    try:
        return _fresh(caller_scope, CallerScopeBinding)
    except Exception as exc:
        raise RCAPersistenceTenantError("Invalid CallerScopeBinding") from exc


def _check_input_against_scope(rca_input: RCAInput, scope: CallerScopeBinding) -> None:
    src = rca_input.source
    if src.tenant_id != scope.trusted_tenant_id:
        raise RCAPersistenceTenantError(
            "RCAInput tenant_id does not match trusted caller scope"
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
            "RCAInput anchor does not match independent CallerScopeBinding",
            stage="INPUT",
            reason="CALLER_SCOPE_MISMATCH",
        )


def validate_delivery_admission(
    *,
    command: AdmitDeliveryCommand,
    caller_scope: CallerScopeBinding,
) -> AdmitDeliveryCommand:
    """Authenticate DELIVERY admission command against independent caller bindings."""
    scope = _own_scope(caller_scope)
    if type(command) is not AdmitDeliveryCommand:  # noqa: E721
        raise RCAPersistenceInputError("Exact AdmitDeliveryCommand required")
    try:
        owned = _fresh(command, AdmitDeliveryCommand)
        serialize_persistence_contract(owned)
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceInputError("Invalid AdmitDeliveryCommand") from exc
    _check_input_against_scope(owned.rca_input, scope)
    return owned


def validate_reanalysis_admission(
    *,
    command: AdmitReanalysisCommand,
    caller_scope: CallerScopeBinding,
    authorization_verifier: Callable[[ReanalysisAuthorization], bool],
) -> AdmitReanalysisCommand:
    """Authenticate REANALYSE admission command and trusted actor authorization pre-SQL."""
    scope = _own_scope(caller_scope)
    if not callable(authorization_verifier):
        raise RCAReanalysisUnauthorizedError(
            "Callable authorization_verifier is required for REANALYSE"
        )
    if type(command) is not AdmitReanalysisCommand:  # noqa: E721
        raise RCAPersistenceInputError("Exact AdmitReanalysisCommand required")
    try:
        owned = _fresh(command, AdmitReanalysisCommand)
        serialize_persistence_contract(owned)
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceInputError("Invalid AdmitReanalysisCommand") from exc

    auth = owned.authorization
    if (
        auth.authorized is not True
        or auth.trusted_tenant_id != scope.trusted_tenant_id
        or auth.trusted_environment != scope.trusted_environment
    ):
        raise RCAReanalysisUnauthorizedError()
    try:
        verified = authorization_verifier(auth)
    except Exception as exc:
        raise RCAReanalysisUnauthorizedError() from exc
    if verified is not True:
        raise RCAReanalysisUnauthorizedError()

    _check_input_against_scope(owned.rca_input, scope)
    return owned


def _check_active_claim(
    req: PersistedRequestRecord,
    claim_token: UUID,
    reference_utc: datetime | None,
) -> None:
    ref = _validate_reference_utc(reference_utc)
    if req.lease is None or req.lease.claim_token != claim_token:
        raise RCAClaimLostError()
    if ref is not None and req.lease.claim_expires_at <= ref:
        raise RCAClaimLostError()


def classify_delivery_replay(
    *,
    existing: PersistedRequestRecord,
    incoming: AdmitDeliveryCommand,
    retained_analysis: RCAAnalysis | None = None,
) -> RequestAdmissionResult:
    """Apply exact A1-R1 T02/T03 conflict precedence for replayed DELIVERY commands."""
    if (
        type(existing) is not PersistedRequestRecord  # noqa: E721
        or type(incoming) is not AdmitDeliveryCommand  # noqa: E721
    ):
        raise RCAPersistenceInputError(
            "Exact existing request and delivery command required"
        )
    try:
        owned_existing = _fresh(existing, PersistedRequestRecord)
        serialize_persistence_contract(owned_existing)
    except RCAPersistenceLimitError:
        raise
    except Exception as exc:
        raise RCAPersistenceCorruptionError(
            "Stored DELIVERY request record failed canonical validation"
        ) from exc
    try:
        owned_incoming = _fresh(incoming, AdmitDeliveryCommand)
        serialize_persistence_contract(owned_incoming)
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceInputError("Invalid incoming AdmitDeliveryCommand") from exc

    if owned_existing.tenant_id != owned_incoming.identity.tenant_id:
        raise RCAPersistenceTenantError("Tenant mismatch during delivery replay check")
    if (
        owned_existing.command_kind is not CommandKind.DELIVERY
        or owned_existing.request_id != owned_incoming.request_id
        or owned_existing.request_payload_sha256
        != owned_incoming.request_payload_sha256
        or owned_existing.rca_input.source != owned_incoming.rca_input.source
    ):
        raise RCARequestIdentityConflictError()

    if owned_existing.request_state in TERMINAL_REQUEST_STATES:
        if type(retained_analysis) is not RCAAnalysis:  # noqa: E721
            raise RCAPersistenceCorruptionError(
                "Terminal request is missing its committed immutable result"
            )
        try:
            owned_result = _fresh(retained_analysis, RCAAnalysis)
            serialize_rca_contract(owned_result)
        except (BlastRadiusLimitError, RCALimitError) as exc:
            raise RCAPersistenceLimitError() from exc
        except Exception as exc:
            raise RCAPersistenceCorruptionError(
                "Stored terminal RCAAnalysis failed canonical validation"
            ) from exc
        if owned_result.analysis_id != owned_existing.analysis_id:
            raise RCAPersistenceCorruptionError(
                "Retained result analysis_id does not match terminal request"
            )
        return RequestAdmissionResult(
            disposition=AdmissionDisposition.RETURN_RETAINED_RESULT,
            request=owned_existing,
            retained_analysis=owned_result,
        )

    if owned_existing.rca_input.execution != owned_incoming.rca_input.execution:
        raise RCAExecutionPinMismatchError()

    return RequestAdmissionResult(
        disposition=AdmissionDisposition.EXISTING_UNFINISHED,
        request=owned_existing,
        retained_analysis=None,
    )


def classify_reanalysis_replay(
    *,
    existing: PersistedRequestRecord,
    incoming: AdmitReanalysisCommand,
    retained_analysis: RCAAnalysis | None = None,
) -> RequestAdmissionResult:
    """Apply exact A1-R1 T04 conflict precedence for replayed REANALYSE tokens."""
    if (
        type(existing) is not PersistedRequestRecord  # noqa: E721
        or type(incoming) is not AdmitReanalysisCommand  # noqa: E721
    ):
        raise RCAPersistenceInputError(
            "Exact existing request and reanalysis command required"
        )
    try:
        owned_existing = _fresh(existing, PersistedRequestRecord)
        serialize_persistence_contract(owned_existing)
    except RCAPersistenceLimitError:
        raise
    except Exception as exc:
        raise RCAPersistenceCorruptionError(
            "Stored REANALYSE request record failed canonical validation"
        ) from exc
    try:
        owned_incoming = _fresh(incoming, AdmitReanalysisCommand)
        serialize_persistence_contract(owned_incoming)
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceInputError(
            "Invalid incoming AdmitReanalysisCommand"
        ) from exc

    if owned_existing.tenant_id != owned_incoming.identity.tenant_id:
        raise RCAPersistenceTenantError(
            "Tenant mismatch during reanalysis replay check"
        )
    if (
        owned_existing.command_kind is not CommandKind.REANALYSE
        or owned_existing.request_id != owned_incoming.request_id
        or owned_existing.request_payload_sha256
        != owned_incoming.request_payload_sha256
        or owned_existing.rca_input != owned_incoming.rca_input
    ):
        raise RCARequestIdentityConflictError()

    if owned_existing.request_state in TERMINAL_REQUEST_STATES:
        if type(retained_analysis) is not RCAAnalysis:  # noqa: E721
            raise RCAPersistenceCorruptionError(
                "Terminal reanalysis request is missing its committed immutable result"
            )
        try:
            owned_result = _fresh(retained_analysis, RCAAnalysis)
            serialize_rca_contract(owned_result)
        except (BlastRadiusLimitError, RCALimitError) as exc:
            raise RCAPersistenceLimitError() from exc
        except Exception as exc:
            raise RCAPersistenceCorruptionError(
                "Stored terminal RCAAnalysis failed canonical validation"
            ) from exc
        if owned_result.analysis_id != owned_existing.analysis_id:
            raise RCAPersistenceCorruptionError(
                "Retained result analysis_id does not match terminal request"
            )
        return RequestAdmissionResult(
            disposition=AdmissionDisposition.RETURN_RETAINED_RESULT,
            request=owned_existing,
            retained_analysis=owned_result,
        )

    return RequestAdmissionResult(
        disposition=AdmissionDisposition.EXISTING_UNFINISHED,
        request=owned_existing,
        retained_analysis=None,
    )


def validate_claim_request(
    *,
    command: ClaimRequestCommand,
    caller_scope: CallerScopeBinding,
    expected_request: PersistedRequestRecord,
) -> ClaimRequestCommand:
    """Validate claim command against trusted scope and admitted execution pins."""
    scope = _own_scope(caller_scope)
    if type(command) is not ClaimRequestCommand:  # noqa: E721
        raise RCAPersistenceInputError("Exact ClaimRequestCommand required")
    if type(expected_request) is not PersistedRequestRecord:  # noqa: E721
        raise RCAPersistenceInputError("Exact PersistedRequestRecord required")
    try:
        owned = _fresh(command, ClaimRequestCommand)
        req = _fresh(expected_request, PersistedRequestRecord)
        serialize_persistence_contract(owned)
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceInputError("Invalid ClaimRequestCommand") from exc

    if (
        owned.tenant_id != scope.trusted_tenant_id
        or req.tenant_id != scope.trusted_tenant_id
    ):
        raise RCAPersistenceTenantError("Claim tenant mismatch")
    _check_input_against_scope(req.rca_input, scope)
    if owned.request_id != req.request_id:
        raise RCAPersistenceInputError("Claim request_id mismatch")
    if req.request_state in TERMINAL_REQUEST_STATES:
        raise RCAPersistenceInputError(
            "Cannot claim a terminal request", reason="TERMINAL_REQUEST"
        )
    if owned.worker_execution != req.rca_input.execution:
        raise RCAExecutionPinMismatchError()
    return owned


def validate_context_binding(
    *,
    command: BindContextCommand,
    caller_scope: CallerScopeBinding,
    expected_request: PersistedRequestRecord,
    reference_utc: datetime | None = None,
) -> BindContextCommand:
    """Validate durable context binding against scope, state, claim token, and source."""
    scope = _own_scope(caller_scope)
    if type(command) is not BindContextCommand:  # noqa: E721
        raise RCAPersistenceInputError("Exact BindContextCommand required")
    if type(expected_request) is not PersistedRequestRecord:  # noqa: E721
        raise RCAPersistenceInputError("Exact PersistedRequestRecord required")
    try:
        owned = _fresh(command, BindContextCommand)
        req = _fresh(expected_request, PersistedRequestRecord)
        serialize_persistence_contract(owned)
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceInputError("Invalid BindContextCommand") from exc

    if (
        owned.tenant_id != scope.trusted_tenant_id
        or req.tenant_id != scope.trusted_tenant_id
    ):
        raise RCAPersistenceTenantError("Context binding tenant mismatch")
    _check_input_against_scope(req.rca_input, scope)
    if owned.request_id != req.request_id:
        raise RCAPersistenceInputError("Context binding request_id mismatch")
    if req.request_state not in (RequestState.ADMITTED, RequestState.CONTEXT_BOUND):
        raise RCAPersistenceInputError(
            "Context binding requires request in admitted or context_bound state",
            reason="INVALID_REQUEST_STATE",
        )
    _check_active_claim(req, owned.claim_token, reference_utc)
    if owned.context.source != req.rca_input.source:
        raise RCAPersistenceInputError(
            "Context snapshot source does not match admitted RCAInput source",
            stage="CONTEXT",
            reason="CONTEXT_SOURCE_MISMATCH",
        )
    if req.bound_context_fingerprint is not None and (
        req.bound_context_fingerprint != owned.context.context_fingerprint
    ):
        raise RCARequestIdentityConflictError(
            "Cannot overwrite an already-bound context snapshot with different fingerprint",
            reason="BOUND_CONTEXT_IMMUTABLE",
        )
    return owned


def validate_analysis_registration(
    *,
    command: RegisterAnalysisCommand,
    caller_scope: CallerScopeBinding,
    expected_request: PersistedRequestRecord,
    bound_context: PersistedContextSnapshotRecord,
    reference_utc: datetime | None = None,
) -> RegisterAnalysisCommand:
    """Re-derive complete 10-field identity and verify registration command pre-SQL."""
    scope = _own_scope(caller_scope)
    if type(command) is not RegisterAnalysisCommand:  # noqa: E721
        raise RCAPersistenceInputError("Exact RegisterAnalysisCommand required")
    if type(expected_request) is not PersistedRequestRecord:  # noqa: E721
        raise RCAPersistenceInputError("Exact PersistedRequestRecord required")
    if type(bound_context) is not PersistedContextSnapshotRecord:  # noqa: E721
        raise RCAPersistenceInputError("Exact PersistedContextSnapshotRecord required")
    try:
        owned = _fresh(command, RegisterAnalysisCommand)
        req = _fresh(expected_request, PersistedRequestRecord)
        ctx = _fresh(bound_context, PersistedContextSnapshotRecord)
        serialize_persistence_contract(owned)
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceInputError("Invalid RegisterAnalysisCommand") from exc

    if (
        owned.tenant_id != scope.trusted_tenant_id
        or req.tenant_id != scope.trusted_tenant_id
        or ctx.tenant_id != scope.trusted_tenant_id
    ):
        raise RCAPersistenceTenantError("Registration tenant mismatch")
    _check_input_against_scope(req.rca_input, scope)
    if owned.request_id != req.request_id or owned.incident_id != req.incident_id:
        raise RCAPersistenceInputError("Registration request/incident mismatch")
    if req.bound_context_fingerprint is None:
        raise RCAPersistenceInputError(
            "Cannot register analysis before durable context binding",
            reason="CONTEXT_NOT_BOUND",
        )
    if (
        req.request_state is not RequestState.CONTEXT_BOUND
        or req.analysis_id is not None
    ):
        raise RCAPersistenceInputError(
            "Analysis registration requires context_bound state with null analysis_id",
            reason="INVALID_REQUEST_STATE",
        )
    _check_active_claim(req, owned.claim_token, reference_utc)
    if (
        ctx.context_fingerprint != req.bound_context_fingerprint
        or ctx.incident_id != req.incident_id
        or ctx.incident_revision != req.incident_revision
        or ctx.context.source != req.rca_input.source
    ):
        raise RCAPersistenceInputError(
            "Bound context record does not match request binding",
            reason="BOUND_CONTEXT_MISMATCH",
        )
    derived_identity, derived_aid = derive_analysis_identity_from_bound(
        rca_input=req.rca_input,
        context_fingerprint=ctx.context_fingerprint,
    )
    if (
        owned.expected_identity != derived_identity
        or owned.expected_analysis_id != derived_aid
        or owned.expected_execution != req.rca_input.execution
    ):
        raise RCAPersistenceInputError(
            "Registration 10-field identity or pins do not match bound request",
            reason="REGISTRATION_IDENTITY_MISMATCH",
        )
    return owned


def classify_result_settlement_conflict(
    *,
    existing: PersistedAnalysisResultRecord,
    incoming: RCAAnalysis,
) -> CompletionDisposition:
    """Return IDEMPOTENT_IDENTICAL or raise ANALYSIS_IDENTITY_CONFLICT (R1-F13)."""
    if (
        type(existing) is not PersistedAnalysisResultRecord  # noqa: E721
        or type(incoming) is not RCAAnalysis  # noqa: E721
    ):
        raise RCAPersistenceInputError(
            "Exact existing result record and incoming RCAAnalysis required"
        )
    try:
        owned_existing = _fresh(existing, PersistedAnalysisResultRecord)
        existing_bytes = serialize_rca_contract(owned_existing.analysis)
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAPersistenceLimitError() from exc
    except Exception as exc:
        raise RCAPersistenceCorruptionError(
            "Stored RCAAnalysis result record failed canonical validation"
        ) from exc
    try:
        owned_incoming = _fresh(incoming, RCAAnalysis)
        incoming_bytes = serialize_rca_contract(owned_incoming)
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAPersistenceLimitError() from exc
    except Exception as exc:
        raise RCAPersistenceInputError("Invalid incoming RCAAnalysis payload") from exc

    if owned_existing.analysis.analysis_id != owned_incoming.analysis_id:
        raise RCAPersistenceInputError("Analysis ID mismatch in settlement comparison")
    if (
        owned_existing.analysis.result_fingerprint != owned_incoming.result_fingerprint
        or existing_bytes != incoming_bytes
    ):
        raise RCAAnalysisIdentityConflictError()
    return CompletionDisposition.IDEMPOTENT_IDENTICAL


def _verify_explanation_alignment(
    *,
    analysis: RCAAnalysis,
    registration: PersistedAnalysisRecord,
    explanation_bundle: ExplanationValidationBundle,
) -> ExplanationResult:
    """Invoke unchanged Task 5.8 validate_hypothesis_explanations and verify parity."""
    if type(explanation_bundle) is not ExplanationValidationBundle:  # noqa: E721
        raise RCAPersistenceInputError("Exact ExplanationValidationBundle required")
    pins = explanation_bundle.expected_pins
    if type(pins) is not ExplanationSourcePins:  # noqa: E721
        raise RCAPersistenceInputError("Exact ExplanationSourcePins required")
    if (
        pins.input != registration.rca_input
        or pins.context_fingerprint != registration.identity.context_fingerprint
    ):
        raise RCAPersistenceInputError(
            "ExplanationSourcePins do not match registered analysis pins",
            stage="HANDOFF",
            reason="EXPLANATION_PIN_MISMATCH",
        )
    try:
        validated = validate_hypothesis_explanations(
            result=explanation_bundle.result,
            generation=explanation_bundle.generation,
            assembly=explanation_bundle.assembly,
            expected=pins,
        )
    except RCAExplanationLimitError as exc:
        raise RCAPersistenceLimitError(
            "Explanation validation exceeded byte limit", stage="HANDOFF"
        ) from exc
    except RCAExplanationError as exc:
        if exc.reason == "EXECUTION_PIN_MISMATCH":
            raise RCAExecutionPinMismatchError() from exc
        raise RCAPersistenceInputError(
            "Task 5.8 hypothesis explanation validation failed",
            code=exc.failure.code,
            stage="HANDOFF",
            reason=exc.reason,
        ) from exc

    expected_truncated = (
        bool(validated.ranking.coverage.providers.truncated_ids)
        or validated.ranking.coverage.candidates.truncated
        or analysis.input.source.topology_truncated
    )
    expected_candidates = tuple(
        sorted(
            explanation_bundle.generation.candidates,
            key=lambda c: (str(c.service_id), c.category),
        )
    )
    expected_scores = tuple(
        sorted(
            (
                ledger.components
                for ledger in validated.ranking.scoring_result.candidate_ledgers
            ),
            key=lambda s: str(s.candidate_id),
        )
    )
    if (
        analysis.context != explanation_bundle.assembly.context
        or analysis.candidates != expected_candidates
        or analysis.scores != expected_scores
        or analysis.hypotheses != validated.hypotheses
        or analysis.status != validated.ranking.status
        or analysis.reason != validated.ranking.reason
        or analysis.truncated != expected_truncated
        or analysis.runner_up_candidate_id != validated.ranking.runner_up.candidate_id
        or analysis.runner_up_score != validated.ranking.runner_up.score
        or analysis.runner_up_reason != validated.ranking.runner_up.reason
        or analysis.failures != validated.ranking.failures
    ):
        raise RCAPersistenceInputError(
            "RCAAnalysis does not match Task 5.8 validated explanations and ranking",
            stage="HANDOFF",
            reason="EXPLANATION_ANALYSIS_MISMATCH",
        )
    return validated


def validate_analysis_completion(
    *,
    command: CommitAnalysisResultCommand,
    caller_scope: CallerScopeBinding,
    expected_request: PersistedRequestRecord,
    expected_registration: PersistedAnalysisRecord,
    explanation_bundle: ExplanationValidationBundle | None = None,
    reference_utc: datetime | None = None,
) -> CommitAnalysisResultCommand:
    """Authenticate terminal result commit pre-SQL with fail-closed Task 5.8 validation."""
    scope = _own_scope(caller_scope)
    if type(command) is not CommitAnalysisResultCommand:  # noqa: E721
        raise RCAPersistenceInputError("Exact CommitAnalysisResultCommand required")
    if type(expected_request) is not PersistedRequestRecord:  # noqa: E721
        raise RCAPersistenceInputError("Exact PersistedRequestRecord required")
    if type(expected_registration) is not PersistedAnalysisRecord:  # noqa: E721
        raise RCAPersistenceInputError("Exact PersistedAnalysisRecord required")
    try:
        owned = _fresh(command, CommitAnalysisResultCommand)
        req = _fresh(expected_request, PersistedRequestRecord)
        reg = _fresh(expected_registration, PersistedAnalysisRecord)
        serialize_persistence_contract(owned)
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceInputError("Invalid CommitAnalysisResultCommand") from exc

    if (
        owned.tenant_id != scope.trusted_tenant_id
        or req.tenant_id != scope.trusted_tenant_id
        or reg.identity.tenant_id != scope.trusted_tenant_id
    ):
        raise RCAPersistenceTenantError("Completion tenant mismatch")
    _check_input_against_scope(req.rca_input, scope)
    if req.request_state is not RequestState.ANALYSIS_LINKED:
        raise RCAPersistenceInputError(
            "Completion requires request in analysis_linked state",
            reason="INVALID_REQUEST_STATE",
        )
    _check_active_claim(req, owned.claim_token, reference_utc)
    if (
        owned.request_id != req.request_id
        or req.analysis_id != reg.analysis_id
        or owned.analysis.analysis_id != reg.analysis_id
        or owned.analysis.identity != reg.identity
        or owned.analysis.generation != reg.generation
        or owned.analysis.input != reg.rca_input
    ):
        raise RCAPersistenceInputError(
            "Completion analysis does not match registered analysis identity or generation",
            reason="COMPLETION_REGISTRATION_MISMATCH",
        )
    if explanation_bundle is None:
        if owned.analysis.hypotheses:
            raise RCAPersistenceInputError(
                "ExplanationValidationBundle is required to commit non-empty hypotheses",
                stage="HANDOFF",
                reason="EXPLANATION_VALIDATION_REQUIRED",
            )
    else:
        _verify_explanation_alignment(
            analysis=owned.analysis,
            registration=reg,
            explanation_bundle=explanation_bundle,
        )
    return owned


def validate_recoverable_attempt_failure(
    *,
    command: RecordRecoverableAttemptFailureCommand,
    caller_scope: CallerScopeBinding,
    expected_request: PersistedRequestRecord,
    reference_utc: datetime | None = None,
) -> RecordRecoverableAttemptFailureCommand:
    """Validate recoverable attempt failure with A1-R1 BLOCKING-01 3-way analysis_id parity."""
    scope = _own_scope(caller_scope)
    if type(command) is not RecordRecoverableAttemptFailureCommand:  # noqa: E721
        raise RCAPersistenceInputError(
            "Exact RecordRecoverableAttemptFailureCommand required"
        )
    if type(expected_request) is not PersistedRequestRecord:  # noqa: E721
        raise RCAPersistenceInputError("Exact PersistedRequestRecord required")
    try:
        owned = _fresh(command, RecordRecoverableAttemptFailureCommand)
        req = _fresh(expected_request, PersistedRequestRecord)
        serialize_persistence_contract(owned)
    except RCAPersistenceError:
        raise
    except Exception as exc:
        raise RCAPersistenceInputError(
            "Invalid RecordRecoverableAttemptFailureCommand"
        ) from exc

    if (
        owned.tenant_id != scope.trusted_tenant_id
        or req.tenant_id != scope.trusted_tenant_id
    ):
        raise RCAPersistenceTenantError("Attempt failure tenant mismatch")
    _check_input_against_scope(req.rca_input, scope)
    if owned.request_id != req.request_id:
        raise RCAPersistenceInputError("Attempt failure request_id mismatch")
    if req.request_state in TERMINAL_REQUEST_STATES:
        raise RCAPersistenceInputError(
            "Cannot record attempt failure on terminal request",
            reason="TERMINAL_REQUEST",
        )
    _check_active_claim(req, owned.claim_token, reference_utc)
    if owned.attempt_number != req.attempt_count:
        raise RCAPersistenceInputError(
            "Attempt number must match active request attempt_count",
            reason="ATTEMPT_NUMBER_MISMATCH",
        )

    # Exact A1-R1 BLOCKING-01 3-way analysis_id parity check
    if req.bound_context_fingerprint is None:
        if (
            owned.attempt.analysis_id is not None
            or owned.attempt.identity_unavailable_reason != "CONTEXT_NOT_BOUND"
        ):
            raise RCAPersistenceInputError(
                "Unbound request attempt must have analysis_id=None and CONTEXT_NOT_BOUND",
                reason="ATTEMPT_IDENTITY_MISMATCH",
            )
    elif req.analysis_id is None:
        _, derived_aid = derive_analysis_identity_from_bound(
            rca_input=req.rca_input,
            context_fingerprint=req.bound_context_fingerprint,
        )
        if (
            owned.attempt.analysis_id != derived_aid
            or owned.attempt.identity_unavailable_reason is not None
        ):
            raise RCAPersistenceInputError(
                "Context-bound unregistered attempt must carry derived 10-field analysis_id",
                reason="ATTEMPT_IDENTITY_MISMATCH",
            )
    else:
        if (
            owned.attempt.analysis_id != req.analysis_id
            or owned.attempt.identity_unavailable_reason is not None
        ):
            raise RCAPersistenceInputError(
                "Linked request attempt must match request.analysis_id",
                reason="ATTEMPT_IDENTITY_MISMATCH",
            )
    return owned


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
    "DEFAULT_CLAIM_LEASE_SECONDS",
    "DELIVERY_ADMISSION_SCHEMA",
    "ExplanationValidationBundle",
    "HistoricalAnalysisView",
    "MAX_ADMISSION_COMMAND_BYTES",
    "MAX_CLAIM_LEASE_SECONDS",
    "MAX_COMPLETION_COMMAND_BYTES",
    "MAX_CONTEXT_COMMAND_BYTES",
    "MAX_INT32",
    "MAX_INT64",
    "MAX_PERSISTENCE_RESULT_BYTES",
    "MAX_SMALL_PERSISTENCE_CONTRACT_BYTES",
    "MIN_CLAIM_LEASE_SECONDS",
    "PersistedAnalysisRecord",
    "PersistedAnalysisResultRecord",
    "PersistedContextSnapshotRecord",
    "PersistedIncidentTargetRecord",
    "PersistedRequestRecord",
    "PersistedRunAttemptRecord",
    "PersistedSupersessionRecord",
    "RCAAnalysisIdentityConflictError",
    "RCAClaimLostError",
    "RCAExecutionPinMismatchError",
    "RCAPersistenceCorruptionError",
    "RCAPersistenceError",
    "RCAPersistenceInputError",
    "RCAPersistenceLimitError",
    "RCAPersistenceStoreError",
    "RCAPersistenceTenantError",
    "RCAReanalysisUnauthorizedError",
    "RCARequestIdentityConflictError",
    "REANALYSIS_ADMISSION_SCHEMA",
    "RecordRecoverableAttemptFailureCommand",
    "RegisterAnalysisCommand",
    "RegistrationDisposition",
    "ReanalysisAuthorization",
    "RequestAdmissionResult",
    "RequestState",
    "SupersessionReason",
    "TERMINAL_REQUEST_STATES",
    "TargetLifecycleState",
    "TransportCoordinates",
    "classify_delivery_replay",
    "classify_reanalysis_replay",
    "classify_result_settlement_conflict",
    "compute_delivery_admission_digest",
    "compute_input_source_sha256",
    "compute_reanalysis_admission_digest",
    "derive_analysis_identity_from_bound",
    "deserialize_persistence_contract",
    "serialize_persistence_contract",
    "validate_analysis_completion",
    "validate_analysis_registration",
    "validate_claim_request",
    "validate_context_binding",
    "validate_delivery_admission",
    "validate_reanalysis_admission",
    "validate_recoverable_attempt_failure",
]
