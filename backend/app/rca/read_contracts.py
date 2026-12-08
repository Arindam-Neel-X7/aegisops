"""Pure read and handoff-facing RCA contracts, bound cursors, and error semantics.

Implements Task 5.10-C1 against approved Task 5.10-A1-R1 before introducing
read-only repository queries, read services, or Phase 6 handoff builders.
Pure contract, authorization-scope, cursor, projection, and bounded codec
layer: zero SQLAlchemy imports, zero DB calls, zero mounted HTTP routes.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
from enum import StrEnum
from fractions import Fraction
import hashlib
import re
from typing import Annotated, Any, Literal, Self, TypeVar
from uuid import UUID

from pydantic import Field, TypeAdapter, field_validator, model_validator

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _canonical_bytes,
    _decode_object,
    _fresh,
)
from app.rca.config import contains_unsafe_rca_text
from app.rca.errors import RCALimitError
from app.rca.identity import compute_result_fingerprint, derive_analysis_id
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    MAX_CONTEXT_BYTES,
    MAX_PHASE6_BYTES,
    UTC,
    AnalysisStatus,
    CanonicalUUID,
    Confidence,
    Contract,
    DispositionReason,
    ExecutionPins,
    FailureCode,
    Fingerprint,
    Identifier,
    MissingReason,
    ProviderCoverage,
    RCAAnalysis,
    RCAAnalysisIdentity,
    RCAFailure,
    RCAPath,
    Revision,
    Score,
    ScoreComponents,
    Text,
    TopologyReference,
    UUIDs,
    _ordered,
)
from app.rca.persistence_contracts import (
    PersistedAnalysisRecord,
    PersistedAnalysisResultRecord,
    PersistedIncidentTargetRecord,
    PersistedSupersessionRecord,
    SupersessionReason,
    TargetLifecycleState,
)
from app.rca.serialization import serialize_rca_contract

DEFAULT_HISTORY_PAGE_SIZE: int = 20
MIN_HISTORY_PAGE_SIZE: int = 1
MAX_HISTORY_PAGE_SIZE: int = 50

DEFAULT_EVIDENCE_PAGE_SIZE: int = 25
MIN_EVIDENCE_PAGE_SIZE: int = 1
MAX_EVIDENCE_PAGE_SIZE: int = 64

MAX_CURSOR_ENCODED_BYTES: int = 1024
MAX_CURSOR_JSON_BYTES: int = 768

MAX_SMALL_READ_CONTRACT_BYTES: int = 16 * 1024
MAX_HISTORY_PAGE_BYTES: int = 1024 * 1024
MAX_EVIDENCE_PAGE_BYTES: int = MAX_CONTEXT_BYTES
MAX_READ_VIEW_BYTES: int = MAX_ANALYSIS_BYTES

HISTORY_CURSOR_BINDING_SCHEMA: Literal["rca-history-cursor-binding/1.0"] = (
    "rca-history-cursor-binding/1.0"
)
EVIDENCE_CURSOR_BINDING_SCHEMA: Literal["rca-evidence-cursor-binding/1.0"] = (
    "rca-evidence-cursor-binding/1.0"
)

STORED_TERMINAL_STATUSES: frozenset[AnalysisStatus] = frozenset(
    {
        AnalysisStatus.COMPLETE,
        AnalysisStatus.INSUFFICIENT_CONTEXT,
        AnalysisStatus.AMBIGUOUS,
        AnalysisStatus.PARTIAL_FAILURE,
        AnalysisStatus.FAILED,
    }
)

PHASE6_ELIGIBLE_STATUSES: frozenset[AnalysisStatus] = frozenset(
    {
        AnalysisStatus.COMPLETE,
        AnalysisStatus.AMBIGUOUS,
        AnalysisStatus.INSUFFICIENT_CONTEXT,
    }
)

_ALLOWED_DISPOSITION_REASONS: Mapping[AnalysisStatus, frozenset[DispositionReason]] = {
    AnalysisStatus.INSUFFICIENT_CONTEXT: frozenset(
        {
            DispositionReason.MISSING_CONTEXT,
            DispositionReason.NO_DIRECT_SUPPORT,
            DispositionReason.NO_CANDIDATES,
            DispositionReason.BELOW_THRESHOLD,
            DispositionReason.TRUNCATED,
        }
    ),
    AnalysisStatus.AMBIGUOUS: frozenset({DispositionReason.TIE_OR_MARGIN}),
    AnalysisStatus.PARTIAL_FAILURE: frozenset(
        {
            DispositionReason.PROVIDER_FAILURE,
            DispositionReason.PROCESSING_FAILURE,
        }
    ),
    AnalysisStatus.FAILED: frozenset(
        {
            DispositionReason.PROVIDER_FAILURE,
            DispositionReason.PROCESSING_FAILURE,
        }
    ),
}

UNTRUSTED_IDENTITY_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "tenant-id",
        "x-actor-id",
        "x-aegisops-actor",
        "x-aegisops-tenant",
        "x-env",
        "x-environment",
        "x-forwarded-tenant",
        "x-forwarded-user",
        "x-principal-id",
        "x-tenant",
        "x-tenant-id",
        "x-trusted-environment",
        "x-trusted-tenant-id",
        "x-user-id",
    }
)

_UNTRUSTED_HEADER_PREFIXES: tuple[str, ...] = (
    "x-tenant",
    "x-actor",
    "x-principal",
    "x-environment",
)

_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_IDENTIFIER_ADAPTER: TypeAdapter[str] = TypeAdapter(Identifier)
_FINGERPRINT_ADAPTER: TypeAdapter[str] = TypeAdapter(Fingerprint)
_TEXT_ADAPTER: TypeAdapter[str] = TypeAdapter(Text)


# ============================================================================
# CLOSED READ & HANDOFF-FACING ENUMS (A1-R1)
# ============================================================================


class ReadCapability(StrEnum):
    RCA_READ_CURRENT = "RCA_READ_CURRENT"
    RCA_READ_HISTORY = "RCA_READ_HISTORY"
    RCA_READ_EVIDENCE = "RCA_READ_EVIDENCE"
    RCA_EXPORT_PHASE6_HANDOFF = "RCA_EXPORT_PHASE6_HANDOFF"


class ReadPrincipalKind(StrEnum):
    OPERATOR_CONTROLLED = "OPERATOR_CONTROLLED"
    INTERNAL_SERVICE = "INTERNAL_SERVICE"
    PHASE6_HANDOFF_CONSUMER = "PHASE6_HANDOFF_CONSUMER"


class ReadTrustMechanism(StrEnum):
    """Explicitly excludes client headers, unverified UUIDs, and nonexistent HTTP JWT."""

    OPERATOR_VALIDATED_RUNTIME = "OPERATOR_VALIDATED_RUNTIME"
    INTERNAL_TRUSTED_CALLER = "INTERNAL_TRUSTED_CALLER"


class ReadSelectionMode(StrEnum):
    CURRENT = "CURRENT"
    EXACT_REVISION = "EXACT_REVISION"
    HISTORICAL_BY_ID = "HISTORICAL_BY_ID"


class ReadResolutionState(StrEnum):
    INCIDENT_NOT_FOUND = "INCIDENT_NOT_FOUND"
    REVISION_NOT_FOUND = "REVISION_NOT_FOUND"
    ANALYSIS_NOT_FOUND = "ANALYSIS_NOT_FOUND"
    PENDING_ANALYSIS = "PENDING_ANALYSIS"
    AVAILABLE = "AVAILABLE"
    TERMINAL_FAILED = "TERMINAL_FAILED"


class PendingAnalysisReason(StrEnum):
    NO_ANALYSIS_REGISTERED = "NO_ANALYSIS_REGISTERED"
    NEWER_REVISION_PENDING = "NEWER_REVISION_PENDING"
    RESULT_NOT_COMMITTED = "RESULT_NOT_COMMITTED"


class EvidenceRoleFilter(StrEnum):
    ALL = "ALL"
    SUPPORTING = "SUPPORTING"
    CONTRADICTORY = "CONTRADICTORY"
    REFERENCED_BY_HYPOTHESES = "REFERENCED_BY_HYPOTHESES"
    UNREFERENCED = "UNREFERENCED"


class EvidenceSourceKind(StrEnum):
    METRIC = "METRIC"
    LOG = "LOG"
    OPERATIONAL_CHANGE = "OPERATIONAL_CHANGE"
    TOPOLOGY = "TOPOLOGY"


class Phase6HandoffIneligibleReason(StrEnum):
    ANALYSIS_NOT_FOUND = "ANALYSIS_NOT_FOUND"
    ANALYSIS_PENDING = "ANALYSIS_PENDING"
    FAILURE_OUTCOME_INELIGIBLE = "FAILURE_OUTCOME_INELIGIBLE"
    ANALYSIS_SUPERSEDED_OR_STALE = "ANALYSIS_SUPERSEDED_OR_STALE"
    INVALID_STATUS = "INVALID_STATUS"


class ReadCursorKind(StrEnum):
    HISTORY = "HISTORY"
    EVIDENCE = "EVIDENCE"


class ReadErrorCode(StrEnum):
    READ_UNAUTHORIZED = "READ_UNAUTHORIZED"
    UNTRUSTED_IDENTITY_SOURCE = "UNTRUSTED_IDENTITY_SOURCE"
    READ_INVALID_INPUT = "READ_INVALID_INPUT"
    READ_INVALID_CURSOR = "READ_INVALID_CURSOR"
    CURSOR_BINDING_MISMATCH = "CURSOR_BINDING_MISMATCH"
    READ_LIMIT_EXCEEDED = "READ_LIMIT_EXCEEDED"
    READ_TENANT_ISOLATION = "READ_TENANT_ISOLATION"
    READ_CORRUPTION = "READ_CORRUPTION"
    READ_STORE_ERROR = "READ_STORE_ERROR"
    HANDOFF_INELIGIBLE = "HANDOFF_INELIGIBLE"
    HANDOFF_VALIDATION_FAILED = "HANDOFF_VALIDATION_FAILED"


# ============================================================================
# HELPER VALIDATORS
# ============================================================================


def _require_safe_identifier(value: str, label: str) -> str:
    if type(value) is not str:  # noqa: E721
        raise ValueError(f"{label} must be a strict string")
    validated = _IDENTIFIER_ADAPTER.validate_python(value)
    if contains_unsafe_rca_text(validated) is not None:
        raise ValueError(f"{label} contains unsafe text")
    return validated


def _require_safe_text(value: str, label: str) -> str:
    if type(value) is not str:  # noqa: E721
        raise ValueError(f"{label} must be a strict string")
    validated = _TEXT_ADAPTER.validate_python(value)
    if contains_unsafe_rca_text(validated) is not None:
        raise ValueError(f"{label} contains unsafe text")
    return validated


def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


# ============================================================================
# SANITIZED ERROR ENVELOPE & TYPED READ ERROR HIERARCHY
# ============================================================================


class ReadErrorEnvelope(Contract):
    """Sanitized machine-readable error response shape (zero SQL/DSN/secrets)."""

    schema_version: Literal["rca-read-error/1.0"] = "rca-read-error/1.0"
    error_code: ReadErrorCode
    failure_code: FailureCode
    reason: Identifier
    recoverable: bool
    message: Text

    @model_validator(mode="after")
    def _safe_error(self) -> Self:
        _require_safe_identifier(self.reason, "reason")
        _require_safe_text(self.message, "message")
        return self


class RCAReadError(Exception):
    """Base typed error for RCA read, cursor, authorization, and handoff boundaries."""

    _error_code: ReadErrorCode
    _code: FailureCode
    _recoverable: bool
    _reason: str
    _failure: RCAFailure

    def __init__(
        self,
        message: str,
        *,
        error_code: ReadErrorCode = ReadErrorCode.READ_STORE_ERROR,
        code: FailureCode = FailureCode.PERSISTENCE_FAILURE,
        recoverable: bool = False,
        stage: Literal[
            "INPUT", "CONTEXT", "CANDIDATES", "SCORING", "PERSISTENCE", "HANDOFF"
        ] = "HANDOFF",
        reason: str = "READ_ERROR",
    ) -> None:
        safe_msg = _require_safe_text(message, "message")
        safe_reason = _require_safe_identifier(reason, "reason")
        super().__init__(safe_msg)
        self._error_code = error_code
        self._code = code
        self._recoverable = bool(recoverable)
        self._reason = safe_reason
        self._failure = RCAFailure(
            stage=stage, code=code, recoverable=self._recoverable
        )

    @property
    def error_code(self) -> ReadErrorCode:
        return self._error_code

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

    def to_error_envelope(self) -> ReadErrorEnvelope:
        return ReadErrorEnvelope(
            error_code=self._error_code,
            failure_code=self._code,
            reason=self._reason,
            recoverable=self._recoverable,
            message=str(self),
        )


class RCAReadAuthorizationError(RCAReadError):
    """Caller lacked trusted verified read authorization or supplied spoofed identity."""

    def __init__(
        self,
        message: str = "RCA read operation is not authorized",
        *,
        error_code: ReadErrorCode = ReadErrorCode.READ_UNAUTHORIZED,
        reason: str = "READ_NOT_AUTHORIZED",
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            code=FailureCode.INVALID_HANDOFF,
            recoverable=False,
            stage="INPUT",
            reason=reason,
        )


class RCAReadInputError(RCAReadError):
    """Invalid selector, filter, pagination bound, or contract input rejected pre-SQL."""

    def __init__(
        self,
        message: str = "Invalid RCA read query or contract input",
        *,
        reason: str = "INVALID_READ_INPUT",
    ) -> None:
        super().__init__(
            message,
            error_code=ReadErrorCode.READ_INVALID_INPUT,
            code=FailureCode.INVALID_HANDOFF,
            recoverable=False,
            stage="INPUT",
            reason=reason,
        )


class RCAReadCursorError(RCAReadError):
    """Malformed, oversized, tampered, or mismatched opaque keyset cursor."""

    def __init__(
        self,
        message: str = "Invalid or mismatched RCA read pagination cursor",
        *,
        error_code: ReadErrorCode = ReadErrorCode.READ_INVALID_CURSOR,
        reason: str = "INVALID_CURSOR",
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            code=FailureCode.INVALID_HANDOFF,
            recoverable=False,
            stage="INPUT",
            reason=reason,
        )


class RCAReadLimitError(RCAReadError, RCALimitError):
    """Projected read response or handoff exceeds hard canonical byte ceiling."""

    def __init__(
        self,
        message: str = "RCA read payload exceeds hard byte ceiling",
        *,
        reason: str = "LIMIT_EXCEEDED",
    ) -> None:
        RCAReadError.__init__(
            self,
            message,
            error_code=ReadErrorCode.READ_LIMIT_EXCEEDED,
            code=FailureCode.LIMIT_EXCEEDED,
            recoverable=False,
            stage="HANDOFF",
            reason=reason,
        )


class RCAReadTenantError(RCAReadError):
    """Tenant RLS, read-only transaction mode, or runtime DB role violation."""

    def __init__(
        self,
        message: str = "RCA read tenant isolation or read-only role violation",
        *,
        reason: str = "TENANT_ISOLATION_VIOLATION",
    ) -> None:
        super().__init__(
            message,
            error_code=ReadErrorCode.READ_TENANT_ISOLATION,
            code=FailureCode.PERSISTENCE_FAILURE,
            recoverable=False,
            stage="PERSISTENCE",
            reason=reason,
        )


class RCAReadCorruptionError(RCAReadError):
    """Persisted RCA rows or canonical bytes violate read integrity invariants."""

    def __init__(
        self,
        message: str = "Persisted RCA read state violates canonical integrity invariants",
        *,
        reason: str = "READ_CORRUPTION",
    ) -> None:
        super().__init__(
            message,
            error_code=ReadErrorCode.READ_CORRUPTION,
            code=FailureCode.PERSISTENCE_FAILURE,
            recoverable=False,
            stage="PERSISTENCE",
            reason=reason,
        )


class RCAReadStoreError(RCAReadError):
    """Sanitized transient read-store failure (recoverable)."""

    def __init__(
        self,
        message: str = "RCA read store operation failed",
        *,
        reason: str = "READ_STORE_ERROR",
    ) -> None:
        super().__init__(
            message,
            error_code=ReadErrorCode.READ_STORE_ERROR,
            code=FailureCode.PERSISTENCE_FAILURE,
            recoverable=True,
            stage="PERSISTENCE",
            reason=reason,
        )


class RCAPhase6HandoffError(RCAReadError):
    """Base typed error for Phase 6 handoff eligibility and trust validation."""

    def __init__(
        self,
        message: str = "Phase 6 RCA handoff error",
        *,
        error_code: ReadErrorCode = ReadErrorCode.HANDOFF_VALIDATION_FAILED,
        code: FailureCode = FailureCode.INVALID_HANDOFF,
        reason: str = "PHASE6_HANDOFF_ERROR",
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            code=code,
            recoverable=False,
            stage="HANDOFF",
            reason=reason,
        )


class RCAPhase6HandoffIneligibleError(RCAPhase6HandoffError):
    """Retained analysis state or outcome is ineligible to produce a Phase 6 handoff."""

    _ineligible_reason: Phase6HandoffIneligibleReason

    def __init__(
        self,
        ineligible_reason: Phase6HandoffIneligibleReason,
        message: str = "Retained RCA analysis is ineligible for Phase 6 handoff",
    ) -> None:
        if type(ineligible_reason) is not Phase6HandoffIneligibleReason:  # noqa: E721
            raise ValueError("Exact Phase6HandoffIneligibleReason required")
        self._ineligible_reason = ineligible_reason
        super().__init__(
            message,
            error_code=ReadErrorCode.HANDOFF_INELIGIBLE,
            code=FailureCode.INVALID_HANDOFF,
            reason=ineligible_reason.value,
        )

    @property
    def ineligible_reason(self) -> Phase6HandoffIneligibleReason:
        return self._ineligible_reason


class RCAPhase6HandoffValidationError(RCAPhase6HandoffError):
    """Phase 6 handoff payload failed independent pin, limitation, or authority checks."""

    def __init__(
        self,
        message: str = "Phase 6 RCA handoff failed trust validation",
        *,
        reason: str = "PHASE6_HANDOFF_INVALID",
    ) -> None:
        super().__init__(
            message,
            error_code=ReadErrorCode.HANDOFF_VALIDATION_FAILED,
            code=FailureCode.INVALID_HANDOFF,
            reason=reason,
        )


# ============================================================================
# TRUSTED READ AUTHORIZATION CONTEXT & ANTI-SPOOFING GUARDS (D510-10, D510-11)
# ============================================================================


class ReadAuthorizationContext(Contract):
    """Trusted internal caller principal and scope (never client headers/UUIDs)."""

    schema_version: Literal["rca-read-auth/1.0"] = "rca-read-auth/1.0"
    principal_id: Identifier
    principal_kind: ReadPrincipalKind
    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier
    allowed_capabilities: Annotated[
        tuple[ReadCapability, ...], Field(min_length=1, max_length=4)
    ]
    authorization_ref: Identifier
    authorized: bool
    source_trust_mechanism: ReadTrustMechanism

    @field_validator("allowed_capabilities")
    @classmethod
    def _ordered_caps(
        cls, value: tuple[ReadCapability, ...]
    ) -> tuple[ReadCapability, ...]:
        return _ordered(value, lambda c: c.value)

    @model_validator(mode="after")
    def _safe_fields(self) -> Self:
        _require_safe_identifier(self.principal_id, "principal_id")
        _require_safe_identifier(self.trusted_environment, "trusted_environment")
        _require_safe_identifier(self.authorization_ref, "authorization_ref")
        return self


ReadAuthorizationVerifier = Callable[[ReadAuthorizationContext, ReadCapability], bool]


def authorize_read_context(
    *,
    auth_context: ReadAuthorizationContext,
    required_capability: ReadCapability,
    authorization_verifier: ReadAuthorizationVerifier,
) -> ReadAuthorizationContext:
    """Fail-closed pre-SQL authorization gate; guarantees 0 DB sessions on denial."""
    if type(required_capability) is not ReadCapability:  # noqa: E721
        raise RCAReadAuthorizationError(
            "Valid ReadCapability required", reason="INVALID_CAPABILITY"
        )
    if not callable(authorization_verifier):
        raise RCAReadAuthorizationError(
            "Callable authorization_verifier is required",
            reason="MISSING_AUTH_VERIFIER",
        )
    if type(auth_context) is not ReadAuthorizationContext:  # noqa: E721
        raise RCAReadAuthorizationError(
            "Exact ReadAuthorizationContext required", reason="INVALID_AUTH_CONTEXT"
        )
    try:
        owned = _fresh(auth_context, ReadAuthorizationContext)
        _canonical_bytes(owned.model_dump(mode="json"), MAX_SMALL_READ_CONTRACT_BYTES)
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAReadAuthorizationError(
            "Invalid ReadAuthorizationContext", reason="INVALID_AUTH_CONTEXT"
        ) from exc

    if owned.authorized is not True:
        raise RCAReadAuthorizationError(reason="PRINCIPAL_NOT_AUTHORIZED")
    if required_capability not in owned.allowed_capabilities:
        raise RCAReadAuthorizationError(
            "Principal lacks required RCA read capability",
            reason="MISSING_READ_CAPABILITY",
        )
    try:
        verified = authorization_verifier(owned, required_capability)
    except Exception as exc:
        raise RCAReadAuthorizationError(reason="AUTH_VERIFIER_FAILED") from exc
    if verified is not True:
        raise RCAReadAuthorizationError(reason="AUTH_VERIFIER_DENIED")
    return owned


def reject_untrusted_identity_headers(headers: Mapping[str, str]) -> None:
    """Reject any client-supplied tenant/environment/actor/auth header (Exit Gate 2)."""
    if not isinstance(headers, Mapping):
        raise RCAReadAuthorizationError(
            "Headers mapping required for anti-spoofing validation",
            error_code=ReadErrorCode.UNTRUSTED_IDENTITY_SOURCE,
            reason="UNTRUSTED_IDENTITY_SOURCE",
        )
    for raw_key, raw_val in headers.items():
        if type(raw_key) is not str or type(raw_val) is not str:  # noqa: E721
            raise RCAReadAuthorizationError(
                "Header names and values must be strict strings",
                error_code=ReadErrorCode.UNTRUSTED_IDENTITY_SOURCE,
                reason="UNTRUSTED_IDENTITY_SOURCE",
            )
        norm = raw_key.strip().lower()
        if norm in UNTRUSTED_IDENTITY_HEADERS or any(
            norm.startswith(prefix) for prefix in _UNTRUSTED_HEADER_PREFIXES
        ):
            raise RCAReadAuthorizationError(
                "Client-supplied identity or tenant header cannot establish trusted scope",
                error_code=ReadErrorCode.UNTRUSTED_IDENTITY_SOURCE,
                reason="UNTRUSTED_IDENTITY_SOURCE",
            )


# ============================================================================
# QUERY SELECTOR & FILTER CONTRACTS (ZERO CLIENT TENANT OVERRIDE)
# ============================================================================


class CurrentIncidentRCAQuery(Contract):
    """Query contract for current reconciled incident RCA (D510-01)."""

    schema_version: Literal["rca-query-current/1.0"] = "rca-query-current/1.0"
    incident_id: CanonicalUUID
    include_evidence: bool = True
    evidence_page_size: Annotated[
        int,
        Field(strict=True, ge=MIN_EVIDENCE_PAGE_SIZE, le=MAX_EVIDENCE_PAGE_SIZE),
    ] = DEFAULT_EVIDENCE_PAGE_SIZE


class ExactRevisionRCAQuery(Contract):
    """Query contract for exact incident revision or (revision, generation) (D510-02/03)."""

    schema_version: Literal["rca-query-revision/1.0"] = "rca-query-revision/1.0"
    incident_id: CanonicalUUID
    incident_revision: Revision
    generation: Revision | None = None
    include_evidence: bool = True
    evidence_page_size: Annotated[
        int,
        Field(strict=True, ge=MIN_EVIDENCE_PAGE_SIZE, le=MAX_EVIDENCE_PAGE_SIZE),
    ] = DEFAULT_EVIDENCE_PAGE_SIZE


class HistoricalAnalysisQuery(Contract):
    """Query contract for historical by-ID analysis inspection (D510-03)."""

    schema_version: Literal["rca-query-analysis/1.0"] = "rca-query-analysis/1.0"
    analysis_id: CanonicalUUID
    expected_incident_id: CanonicalUUID | None = None
    include_evidence: bool = True
    evidence_page_size: Annotated[
        int,
        Field(strict=True, ge=MIN_EVIDENCE_PAGE_SIZE, le=MAX_EVIDENCE_PAGE_SIZE),
    ] = DEFAULT_EVIDENCE_PAGE_SIZE


class IncidentRCAHistoryQuery(Contract):
    """Paginated incident RCA history query contract (D510-04, D510-13)."""

    schema_version: Literal["rca-query-history/1.0"] = "rca-query-history/1.0"
    incident_id: CanonicalUUID
    incident_revision: Revision | None = None
    status_filter: Annotated[
        tuple[AnalysisStatus, ...] | None, Field(min_length=1, max_length=5)
    ] = None
    include_pending: bool = True
    include_superseded: bool = True
    page_size: Annotated[
        int, Field(strict=True, ge=MIN_HISTORY_PAGE_SIZE, le=MAX_HISTORY_PAGE_SIZE)
    ] = DEFAULT_HISTORY_PAGE_SIZE
    cursor: Annotated[
        str | None,
        Field(strict=True, min_length=1, max_length=MAX_CURSOR_ENCODED_BYTES),
    ] = None

    @field_validator("status_filter")
    @classmethod
    def _validate_statuses(
        cls, value: tuple[AnalysisStatus, ...] | None
    ) -> tuple[AnalysisStatus, ...] | None:
        if value is None:
            return None
        if len(value) == 0:
            raise ValueError("status_filter must be None or non-empty")
        for status in value:
            if status not in STORED_TERMINAL_STATUSES:
                raise ValueError(
                    "SUPERSEDED is not a stored analysis status; use include_superseded"
                )
        return _ordered(value, lambda s: s.value)


class AnalysisEvidencePageQuery(Contract):
    """Paginated evidence projection query contract (D510-14)."""

    schema_version: Literal["rca-query-evidence/1.0"] = "rca-query-evidence/1.0"
    analysis_id: CanonicalUUID
    expected_incident_id: CanonicalUUID | None = None
    role_filter: EvidenceRoleFilter = EvidenceRoleFilter.ALL
    candidate_id: CanonicalUUID | None = None
    source_filter: Annotated[
        tuple[EvidenceSourceKind, ...] | None, Field(min_length=1, max_length=4)
    ] = None
    page_size: Annotated[
        int,
        Field(strict=True, ge=MIN_EVIDENCE_PAGE_SIZE, le=MAX_EVIDENCE_PAGE_SIZE),
    ] = DEFAULT_EVIDENCE_PAGE_SIZE
    cursor: Annotated[
        str | None,
        Field(strict=True, min_length=1, max_length=MAX_CURSOR_ENCODED_BYTES),
    ] = None

    @field_validator("source_filter")
    @classmethod
    def _validate_sources(
        cls, value: tuple[EvidenceSourceKind, ...] | None
    ) -> tuple[EvidenceSourceKind, ...] | None:
        if value is None:
            return None
        if len(value) == 0:
            raise ValueError("source_filter must be None or non-empty")
        return _ordered(value, lambda s: s.value)


class Phase6HandoffExportQuery(Contract):
    """Selector for current or explicitly historical Phase 6 handoff export (D510-17)."""

    schema_version: Literal["rca-query-phase6-export/1.0"] = (
        "rca-query-phase6-export/1.0"
    )
    incident_id: CanonicalUUID | None = None
    analysis_id: CanonicalUUID | None = None
    allow_superseded: bool = False

    @model_validator(mode="after")
    def _exclusive_target(self) -> Self:
        if (self.incident_id is None) == (self.analysis_id is None):
            raise ValueError("Exactly one of incident_id or analysis_id is required")
        if self.incident_id is not None and self.allow_superseded:
            raise ValueError("Current incident export cannot set allow_superseded=True")
        return self


class Phase6HandoffValidationPins(Contract):
    """Independent caller-owned pins required for Phase 6 consumer trust (D510-19)."""

    schema_version: Literal["rca-phase6-validation-pins/1.0"] = (
        "rca-phase6-validation-pins/1.0"
    )
    expected_tenant_id: CanonicalUUID
    expected_environment: Identifier
    expected_incident_id: CanonicalUUID
    expected_incident_revision: Revision
    expected_incident_revision_fingerprint: Fingerprint
    expected_input_handoff_fingerprint: Fingerprint
    expected_analysis_id: CanonicalUUID
    expected_generation: Revision
    expected_result_fingerprint: Fingerprint
    expected_handoff_fingerprint: Fingerprint | None = None
    expected_superseded_by_analysis_id: CanonicalUUID | None = None
    expected_supersession_reason: SupersessionReason | None = None
    expected_authoritative_incident_revision: Revision | None = None

    @model_validator(mode="after")
    def _consistent_pins(self) -> Self:
        _require_safe_identifier(self.expected_environment, "expected_environment")
        if (self.expected_superseded_by_analysis_id is None) != (
            self.expected_supersession_reason is None
        ):
            raise ValueError(
                "expected_superseded_by_analysis_id and expected_supersession_reason must pair"
            )
        if self.expected_superseded_by_analysis_id == self.expected_analysis_id:
            raise ValueError("Analysis cannot supersede itself")
        if (
            self.expected_authoritative_incident_revision is not None
            and self.expected_authoritative_incident_revision
            < self.expected_incident_revision
        ):
            raise ValueError(
                "expected_authoritative_incident_revision cannot precede expected_incident_revision"
            )
        return self


# ============================================================================
# OPAQUE BOUND KEYSET CURSOR CONTRACT & CODEC (D510-15)
# ============================================================================


class ReadQueryCursor(Contract):
    """Versioned keyset cursor binding tenant/env/filters via SHA-256 only."""

    schema_version: Literal["rca-read-cursor/1.0"] = "rca-read-cursor/1.0"
    kind: ReadCursorKind
    query_binding_sha256: Fingerprint
    last_incident_revision: Revision | None = None
    last_generation: Revision | None = None
    last_analysis_id: CanonicalUUID | None = None
    last_evidence_id: CanonicalUUID | None = None

    @model_validator(mode="after")
    def _kind_shape(self) -> Self:
        if self.kind is ReadCursorKind.HISTORY:
            if (
                self.last_incident_revision is None
                or self.last_generation is None
                or self.last_analysis_id is None
                or self.last_evidence_id is not None
            ):
                raise ValueError(
                    "HISTORY cursor requires revision, generation, analysis_id and null evidence_id"
                )
        else:
            if (
                self.last_evidence_id is None
                or self.last_incident_revision is not None
                or self.last_generation is not None
                or self.last_analysis_id is not None
            ):
                raise ValueError(
                    "EVIDENCE cursor requires last_evidence_id and null history coordinates"
                )
        return self


def compute_history_cursor_binding(
    *,
    trusted_tenant_id: UUID,
    trusted_environment: str,
    query: IncidentRCAHistoryQuery,
) -> str:
    """Compute canonical SHA-256 binding for history cursor (excludes page_size)."""
    if type(trusted_tenant_id) is not UUID:  # noqa: E721
        raise RCAReadInputError("Exact UUID required for trusted_tenant_id")
    if type(query) is not IncidentRCAHistoryQuery:  # noqa: E721
        raise RCAReadInputError("Exact IncidentRCAHistoryQuery required")
    try:
        env = _require_safe_identifier(trusted_environment, "trusted_environment")
        owned = _fresh(query, IncidentRCAHistoryQuery)
        projection: dict[str, Any] = {
            "schema": HISTORY_CURSOR_BINDING_SCHEMA,
            "tenant_id": str(trusted_tenant_id),
            "environment": env,
            "incident_id": str(owned.incident_id),
            "incident_revision": owned.incident_revision,
            "status_filter": (
                [s.value for s in owned.status_filter]
                if owned.status_filter is not None
                else None
            ),
            "include_pending": owned.include_pending,
            "include_superseded": owned.include_superseded,
        }
        return _sha256_hex(_canonical_bytes(projection, 4096))
    except RCAReadError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAReadInputError("Invalid history cursor binding inputs") from exc


def compute_evidence_cursor_binding(
    *,
    trusted_tenant_id: UUID,
    trusted_environment: str,
    incident_id: UUID,
    analysis_id: UUID,
    result_fingerprint: str,
    query: AnalysisEvidencePageQuery,
) -> str:
    """Compute canonical SHA-256 binding for evidence cursor (excludes page_size)."""
    if type(trusted_tenant_id) is not UUID:  # noqa: E721
        raise RCAReadInputError("Exact UUID required for trusted_tenant_id")
    if type(incident_id) is not UUID or type(analysis_id) is not UUID:  # noqa: E721
        raise RCAReadInputError("Exact UUIDs required for incident_id and analysis_id")
    if type(result_fingerprint) is not str:  # noqa: E721
        raise RCAReadInputError("Exact 64-hex result_fingerprint required")
    if type(query) is not AnalysisEvidencePageQuery:  # noqa: E721
        raise RCAReadInputError("Exact AnalysisEvidencePageQuery required")
    try:
        env = _require_safe_identifier(trusted_environment, "trusted_environment")
        fp = _FINGERPRINT_ADAPTER.validate_python(result_fingerprint)
        owned = _fresh(query, AnalysisEvidencePageQuery)
        if owned.analysis_id != analysis_id:
            raise RCAReadInputError(
                "Query analysis_id does not match cursor binding analysis_id"
            )
        projection: dict[str, Any] = {
            "schema": EVIDENCE_CURSOR_BINDING_SCHEMA,
            "tenant_id": str(trusted_tenant_id),
            "environment": env,
            "incident_id": str(incident_id),
            "analysis_id": str(analysis_id),
            "result_fingerprint": fp,
            "role_filter": owned.role_filter.value,
            "candidate_id": (
                str(owned.candidate_id) if owned.candidate_id is not None else None
            ),
            "source_filter": (
                [s.value for s in owned.source_filter]
                if owned.source_filter is not None
                else None
            ),
        }
        return _sha256_hex(_canonical_bytes(projection, 4096))
    except RCAReadError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAReadInputError("Invalid evidence cursor binding inputs") from exc


def encode_read_cursor(cursor: ReadQueryCursor) -> str:
    """Encode ReadQueryCursor as unpadded base64url canonical UTF-8 JSON (<= 1024 B)."""
    if type(cursor) is not ReadQueryCursor:  # noqa: E721
        raise RCAReadCursorError("Exact ReadQueryCursor required")
    try:
        owned = _fresh(cursor, ReadQueryCursor)
        raw_json = _canonical_bytes(
            owned.model_dump(mode="json"), MAX_CURSOR_JSON_BYTES
        )
        token = base64.urlsafe_b64encode(raw_json).rstrip(b"=").decode("ascii")
        if len(token.encode("ascii")) > MAX_CURSOR_ENCODED_BYTES:
            raise RCAReadCursorError("Encoded cursor exceeds 1024-byte ceiling")
        return token
    except RCAReadCursorError:
        raise
    except Exception as exc:
        raise RCAReadCursorError("Failed to encode RCA read cursor") from exc


def decode_and_verify_read_cursor(
    *,
    token: str,
    expected_kind: ReadCursorKind,
    expected_binding_sha256: str,
) -> ReadQueryCursor:
    """Decode and strictly verify an opaque keyset cursor pre-SQL (D510-15)."""
    if type(expected_kind) is not ReadCursorKind:  # noqa: E721
        raise RCAReadCursorError("Exact ReadCursorKind required")
    if type(expected_binding_sha256) is not str:  # noqa: E721
        raise RCAReadCursorError("Exact 64-hex expected_binding_sha256 required")
    try:
        expected_fp = _FINGERPRINT_ADAPTER.validate_python(expected_binding_sha256)
    except Exception as exc:
        raise RCAReadCursorError("Invalid expected_binding_sha256") from exc

    if (
        type(token) is not str  # noqa: E721
        or not token
        or len(token.encode("utf-8", errors="replace")) > MAX_CURSOR_ENCODED_BYTES
        or _BASE64URL_RE.fullmatch(token) is None
    ):
        raise RCAReadCursorError("Malformed or oversized RCA read cursor")

    pad_len = (-len(token)) % 4
    if pad_len == 3:
        raise RCAReadCursorError("Invalid base64url cursor length")
    try:
        raw_json = base64.urlsafe_b64decode((token + ("=" * pad_len)).encode("ascii"))
    except Exception as exc:
        raise RCAReadCursorError("Corrupted base64url cursor encoding") from exc
    if len(raw_json) > MAX_CURSOR_JSON_BYTES:
        raise RCAReadCursorError("Decoded cursor exceeds 768-byte ceiling")

    # Reject non-canonical base64url trailing bit malleability
    canonical_token = base64.urlsafe_b64encode(raw_json).rstrip(b"=").decode("ascii")
    if canonical_token != token:
        raise RCAReadCursorError("Non-canonical base64url cursor encoding rejected")

    try:
        payload = _decode_object(raw_json, MAX_CURSOR_JSON_BYTES)
        cursor = ReadQueryCursor.model_validate_json(
            _canonical_bytes(payload, MAX_CURSOR_JSON_BYTES)
        )
    except Exception as exc:
        raise RCAReadCursorError("Malformed RCA read cursor structure") from exc

    if encode_read_cursor(cursor) != token:
        raise RCAReadCursorError("Non-canonical cursor JSON payload rejected")
    if cursor.kind is not expected_kind:
        raise RCAReadCursorError(
            "Cursor kind does not match requested read operation",
            error_code=ReadErrorCode.CURSOR_BINDING_MISMATCH,
            reason="CURSOR_KIND_MISMATCH",
        )
    if cursor.query_binding_sha256 != expected_fp:
        raise RCAReadCursorError(
            "Cursor does not match trusted scope or query filters",
            error_code=ReadErrorCode.CURSOR_BINDING_MISMATCH,
            reason="CURSOR_BINDING_MISMATCH",
        )
    return cursor


# ============================================================================
# BOUNDED READ PROJECTION VIEWS (SECTION 5.1.1 & 5.1.2)
# ============================================================================


class SupersessionLinkView(Contract):
    """Separate lifecycle supersession metadata (never mutates immutable status)."""

    schema_version: Literal["rca-supersession-link/1.0"] = "rca-supersession-link/1.0"
    superseded_by_analysis_id: CanonicalUUID
    superseding_incident_revision: Revision
    superseding_generation: Revision
    supersession_reason: SupersessionReason
    superseded_at: UTC


class ConfidenceSemanticsView(Contract):
    """Explicit confidence, calibration, scope, and causality qualifiers."""

    schema_version: Literal["rca-confidence-semantics/1.0"] = (
        "rca-confidence-semantics/1.0"
    )
    confidence_method: Literal["score_div_100"] = "score_div_100"
    confidence_semantics: Literal["HEURISTIC_UNCALIBRATED"] = "HEURISTIC_UNCALIBRATED"
    calibration_status: Literal["NOT_CALIBRATED"] = "NOT_CALIBRATED"
    validation_status: Literal["EVIDENCE_CHECKED"] = "EVIDENCE_CHECKED"
    affected_scope_semantics: Literal["POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"] = (
        "POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"
    )
    signal_attribution_reason: Literal[
        "NO_RETAINED_EVIDENCE_SIGNAL_LINK", "SIGNALS_ATTRIBUTED"
    ] = "NO_RETAINED_EVIDENCE_SIGNAL_LINK"
    causality_claim: Literal[
        "CORRELATION_AND_TOPOLOGY_EVIDENCE_ONLY_NOT_CAUSAL_PROOF"
    ] = "CORRELATION_AND_TOPOLOGY_EVIDENCE_ONLY_NOT_CAUSAL_PROOF"


class RCAHypothesisReadView(Contract):
    """Projected kickoff section 11.4 hypothesis with retained score/evidence mirrors."""

    schema_version: Literal["rca-hypothesis-read/1.0"] = "rca-hypothesis-read/1.0"
    rank: Annotated[int, Field(strict=True, ge=1, le=3)]
    candidate_id: CanonicalUUID
    service_id: CanonicalUUID
    category: Identifier
    origin: Literal["MEMBER", "DEPENDENCY"]
    root_cause: Text
    score: Score
    score_components: ScoreComponents
    confidence: Confidence
    confidence_semantics: Literal["HEURISTIC_UNCALIBRATED"] = "HEURISTIC_UNCALIBRATED"
    validation_status: Literal["EVIDENCE_CHECKED"] = "EVIDENCE_CHECKED"
    affected_services: Annotated[
        tuple[CanonicalUUID, ...], Field(min_length=1, max_length=512)
    ]
    affected_scope_semantics: Literal["POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"] = (
        "POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"
    )
    evidence: UUIDs
    supporting_evidence: UUIDs
    contradictory_evidence: UUIDs
    supporting_signals: Annotated[tuple[CanonicalUUID, ...], Field(max_length=1024)]
    contradictory_signals: Annotated[tuple[CanonicalUUID, ...], Field(max_length=1024)]
    signal_attribution_reason: Literal[
        "NO_RETAINED_EVIDENCE_SIGNAL_LINK", "SIGNALS_ATTRIBUTED"
    ] = "NO_RETAINED_EVIDENCE_SIGNAL_LINK"
    topology_path: Annotated[tuple[RCAPath, ...], Field(max_length=128)]
    explanation: Text

    @field_validator(
        "affected_services",
        "evidence",
        "supporting_evidence",
        "contradictory_evidence",
        "supporting_signals",
        "contradictory_signals",
    )
    @classmethod
    def _ordered_uuids(cls, value: tuple[UUID, ...]) -> tuple[UUID, ...]:
        return _ordered(value)

    @field_validator("topology_path")
    @classmethod
    def _ordered_paths(cls, value: tuple[RCAPath, ...]) -> tuple[RCAPath, ...]:
        return _ordered(
            value,
            lambda p: (
                tuple(map(str, p.nodes)),
                tuple(e.value for e in p.edge_types),
                p.direction,
            ),
        )

    @model_validator(mode="after")
    def _hypothesis_mirrors(self) -> Self:
        _require_safe_identifier(self.category, "category")
        _require_safe_text(self.root_cause, "root_cause")
        _require_safe_text(self.explanation, "explanation")
        if self.score_components.candidate_id != self.candidate_id:
            raise ValueError("Hypothesis score_components candidate_id mismatch")
        if self.score != self.score_components.score:
            raise ValueError("Hypothesis score/score_components mismatch")
        if Fraction(self.confidence) != Fraction(self.score) / 100:
            raise ValueError("Hypothesis heuristic confidence/score mismatch")
        if set(self.supporting_evidence) & set(self.contradictory_evidence):
            raise ValueError("Evidence cannot both support and contradict")
        if set(self.evidence) != (
            set(self.supporting_evidence) | set(self.contradictory_evidence)
        ):
            raise ValueError("Hypothesis evidence union mismatch")
        if set(self.supporting_signals) & set(self.contradictory_signals):
            raise ValueError("Conflicting signal roles")
        has_signals = bool(self.supporting_signals or self.contradictory_signals)
        expected_sig_reason = (
            "SIGNALS_ATTRIBUTED" if has_signals else "NO_RETAINED_EVIDENCE_SIGNAL_LINK"
        )
        if self.signal_attribution_reason != expected_sig_reason:
            raise ValueError("Hypothesis signal_attribution_reason mismatch")
        return self


class RCACandidateSummaryView(Contract):
    """Ranked bounded candidate summary preserving score components & assumptions."""

    schema_version: Literal["rca-candidate-summary/1.0"] = "rca-candidate-summary/1.0"
    rank_position: Annotated[int, Field(strict=True, ge=1, le=64)]
    candidate_id: CanonicalUUID
    service_id: CanonicalUUID
    category: Identifier
    origin: Literal["MEMBER", "DEPENDENCY"]
    score: Score
    score_components: ScoreComponents
    supporting_evidence_count: Annotated[int, Field(strict=True, ge=0, le=256)]
    contradictory_evidence_count: Annotated[int, Field(strict=True, ge=0, le=256)]
    topology_path_count: Annotated[int, Field(strict=True, ge=0, le=128)]
    unresolved_assumptions: Annotated[tuple[Text, ...], Field(max_length=16)]

    @field_validator("unresolved_assumptions")
    @classmethod
    def _ordered_assumptions(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _ordered(value)

    @model_validator(mode="after")
    def _candidate_mirrors(self) -> Self:
        _require_safe_identifier(self.category, "category")
        for assumption in self.unresolved_assumptions:
            _require_safe_text(assumption, "unresolved_assumptions")
        if self.score_components.candidate_id != self.candidate_id:
            raise ValueError("Candidate score_components candidate_id mismatch")
        if self.score != self.score_components.score:
            raise ValueError("Candidate score/score_components mismatch")
        return self


class RCAEvidenceItemView(Contract):
    """Projected evidence item preserving missing units/redaction & candidate links."""

    schema_version: Literal["rca-evidence-read/1.0"] = "rca-evidence-read/1.0"
    evidence_id: CanonicalUUID
    tenant_id: CanonicalUUID
    environment: Identifier
    service_id: CanonicalUUID
    source: EvidenceSourceKind
    provider: Identifier
    source_version: Identifier
    source_record_id: Identifier
    provenance_fingerprint: Fingerprint
    category: Identifier
    start_at: UTC
    end_at: UTC
    observed_value: Annotated[float, Field(strict=True, allow_inf_nan=False)] | None
    unit: Identifier | None
    missing_reason: MissingReason | None
    redacted: bool
    referenced_by_candidate_ids: Annotated[
        tuple[CanonicalUUID, ...], Field(max_length=64)
    ]
    supporting_candidate_ids: Annotated[tuple[CanonicalUUID, ...], Field(max_length=64)]
    contradictory_candidate_ids: Annotated[
        tuple[CanonicalUUID, ...], Field(max_length=64)
    ]

    @field_validator(
        "referenced_by_candidate_ids",
        "supporting_candidate_ids",
        "contradictory_candidate_ids",
    )
    @classmethod
    def _ordered_cids(cls, value: tuple[UUID, ...]) -> tuple[UUID, ...]:
        return _ordered(value)

    @model_validator(mode="after")
    def _evidence_mirrors(self) -> Self:
        _require_safe_identifier(self.environment, "environment")
        _require_safe_identifier(self.provider, "provider")
        _require_safe_identifier(self.source_version, "source_version")
        _require_safe_identifier(self.source_record_id, "source_record_id")
        _require_safe_identifier(self.category, "category")
        if self.unit is not None:
            _require_safe_identifier(self.unit, "unit")
        if self.end_at < self.start_at:
            raise ValueError("Reversed evidence interval")
        if self.observed_value is None:
            if self.missing_reason is None:
                raise ValueError("Unavailable measurement requires missing_reason")
        elif self.missing_reason is not None or self.unit is None or self.redacted:
            raise ValueError(
                "Observed measurement requires unit and no missing/redacted claim"
            )
        if self.redacted != (self.missing_reason == MissingReason.REDACTED):
            raise ValueError("Redaction mirror mismatch")
        if set(self.referenced_by_candidate_ids) != (
            set(self.supporting_candidate_ids) | set(self.contradictory_candidate_ids)
        ):
            raise ValueError("referenced_by_candidate_ids union mismatch")
        return self


class RCAEvidenceSlice(Contract):
    """Bounded initial evidence slice embedded in settled RCAAnalysisReadView."""

    schema_version: Literal["rca-evidence-slice/1.0"] = "rca-evidence-slice/1.0"
    items: Annotated[
        tuple[RCAEvidenceItemView, ...], Field(max_length=MAX_EVIDENCE_PAGE_SIZE)
    ]
    total_evidence_count: Annotated[int, Field(strict=True, ge=0, le=256)]
    page_size: Annotated[
        int,
        Field(strict=True, ge=MIN_EVIDENCE_PAGE_SIZE, le=MAX_EVIDENCE_PAGE_SIZE),
    ]
    has_more_evidence: bool
    next_evidence_cursor: Annotated[
        str | None,
        Field(strict=True, min_length=1, max_length=MAX_CURSOR_ENCODED_BYTES),
    ] = None

    @model_validator(mode="after")
    def _slice_order(self) -> Self:
        ids = [str(item.evidence_id) for item in self.items]
        if ids != sorted(set(ids)):
            raise ValueError(
                "Evidence slice must be strictly sorted by evidence_id ASC"
            )
        if len(self.items) > self.page_size:
            raise ValueError("Evidence slice exceeds page_size")
        if len(self.items) > self.total_evidence_count:
            raise ValueError("Evidence slice length exceeds total_evidence_count")
        if not self.has_more_evidence and self.next_evidence_cursor is not None:
            raise ValueError("next_evidence_cursor must be None when has_more is False")
        if self.has_more_evidence and self.items and self.next_evidence_cursor is None:
            raise ValueError(
                "Non-empty slice with has_more_evidence=True requires next_evidence_cursor"
            )
        if not self.items and self.next_evidence_cursor is not None:
            raise ValueError("Empty slice cannot carry next_evidence_cursor")
        return self


class RCAAnalysisReadView(Contract):
    """Unified read projection enforcing A1-R1 Section 5.1.1 7-state matrix."""

    schema_version: Literal["rca-analysis-read/1.0"] = "rca-analysis-read/1.0"
    selection_mode: ReadSelectionMode
    resolution_state: ReadResolutionState
    pending_reason: PendingAnalysisReason | None = None
    tenant_id: CanonicalUUID
    environment: Identifier
    incident_id: CanonicalUUID | None = None
    authoritative_incident_revision: Revision | None = None
    selected_incident_revision: Revision | None = None
    selected_generation: Revision | None = None
    selected_analysis_id: CanonicalUUID | None = None
    is_current: bool = False
    is_latest_for_revision: bool = False
    stale_due_to_newer_incident_revision: bool = False
    is_superseded: bool = False
    supersession: SupersessionLinkView | None = None
    identity: RCAAnalysisIdentity | None = None
    execution_pins: ExecutionPins | None = None
    topology: TopologyReference | None = None
    registered_at: UTC | None = None
    analysis_status: AnalysisStatus | None = None
    disposition_reason: DispositionReason | None = None
    truncated: bool | None = None
    result_fingerprint: Fingerprint | None = None
    committed_at: UTC | None = None
    confidence_semantics: ConfidenceSemanticsView | None = None
    hypotheses: Annotated[tuple[RCAHypothesisReadView, ...], Field(max_length=3)] = ()
    runner_up_candidate_id: CanonicalUUID | None = None
    runner_up_score: Score | None = None
    runner_up_reason: Literal["NO_ALTERNATIVE"] | None = None
    candidates: Annotated[
        tuple[RCACandidateSummaryView, ...], Field(max_length=64)
    ] = ()
    providers: Annotated[tuple[ProviderCoverage, ...], Field(max_length=8)] = ()
    failures: Annotated[tuple[RCAFailure, ...], Field(max_length=8)] = ()
    evidence_slice: RCAEvidenceSlice | None = None
    phase6_handoff_eligible: bool = False
    phase6_handoff_ineligible_reason: Phase6HandoffIneligibleReason | None = None

    @model_validator(mode="after")
    def _state_invariants(self) -> Self:
        _require_safe_identifier(self.environment, "environment")
        if self.analysis_status is AnalysisStatus.SUPERSEDED:
            raise ValueError("analysis_status can never equal SUPERSEDED")
        if self.is_superseded != (self.supersession is not None):
            raise ValueError("is_superseded/supersession mirror mismatch")
        if self.is_superseded and self.is_current:
            raise ValueError("Superseded analysis cannot have is_current=True")
        if self.stale_due_to_newer_incident_revision and self.is_current:
            raise ValueError(
                "Stale lower-revision analysis cannot have is_current=True"
            )
        if self.phase6_handoff_eligible != (
            self.phase6_handoff_ineligible_reason is None
        ):
            raise ValueError(
                "phase6_handoff_eligible/ineligible_reason mirror mismatch"
            )

        # Validate staleness flag arithmetic
        expected_stale = (
            self.selected_incident_revision is not None
            and self.authoritative_incident_revision is not None
            and self.selected_incident_revision < self.authoritative_incident_revision
        )
        if self.resolution_state in (
            ReadResolutionState.INCIDENT_NOT_FOUND,
            ReadResolutionState.REVISION_NOT_FOUND,
            ReadResolutionState.ANALYSIS_NOT_FOUND,
        ):
            if self.stale_due_to_newer_incident_revision:
                raise ValueError(
                    "Absence states must set stale_due_to_newer_incident_revision=False"
                )
        elif self.stale_due_to_newer_incident_revision != expected_stale:
            raise ValueError("stale_due_to_newer_incident_revision arithmetic mismatch")

        # Strict BLOCKING-02 rule: unregistered states never claim is_current/is_latest
        if self.selected_analysis_id is None:
            if (
                self.selected_generation is not None
                or self.is_current
                or self.is_latest_for_revision
                or self.identity is not None
                or self.execution_pins is not None
                or self.topology is not None
                or self.registered_at is not None
                or self.supersession is not None
            ):
                raise ValueError(
                    "Unregistered read state cannot carry analysis metadata or current flags"
                )
        else:
            if (
                self.selected_generation is None
                or self.selected_incident_revision is None
                or self.incident_id is None
                or self.identity is None
                or self.execution_pins is None
                or self.topology is None
                or self.registered_at is None
            ):
                raise ValueError(
                    "Registered read state requires generation, revision, identity, pins, topology, registered_at"
                )
            if (
                self.identity.tenant_id != self.tenant_id
                or self.identity.environment != self.environment
                or self.identity.incident_id != self.incident_id
                or self.identity.incident_revision != self.selected_incident_revision
                or self.selected_analysis_id != derive_analysis_id(self.identity)
                or self.identity.policy_fingerprint
                != self.execution_pins.policy_fingerprint
                or self.identity.algorithm_version
                != self.execution_pins.algorithm_version
                or self.identity.executed_source_bundle_sha256
                != self.execution_pins.executed_source_bundle_sha256
            ):
                raise ValueError("Registered read view identity/pin mirror mismatch")

        non_settled = self.resolution_state in (
            ReadResolutionState.INCIDENT_NOT_FOUND,
            ReadResolutionState.REVISION_NOT_FOUND,
            ReadResolutionState.ANALYSIS_NOT_FOUND,
            ReadResolutionState.PENDING_ANALYSIS,
        )
        if non_settled:
            if (
                self.analysis_status is not None
                or self.disposition_reason is not None
                or self.truncated is not None
                or self.result_fingerprint is not None
                or self.committed_at is not None
                or self.confidence_semantics is not None
                or self.hypotheses
                or self.runner_up_candidate_id is not None
                or self.runner_up_score is not None
                or self.runner_up_reason is not None
                or self.candidates
                or self.providers
                or self.failures
                or self.evidence_slice is not None
            ):
                raise ValueError(
                    "Non-settled read state must have null result fields and empty collections"
                )

        # Per-state bucket checks (S1..S7)
        if self.resolution_state is ReadResolutionState.INCIDENT_NOT_FOUND:
            if (
                self.pending_reason is not None
                or self.authoritative_incident_revision is not None
                or self.selected_incident_revision is not None
                or self.selected_analysis_id is not None
                or self.phase6_handoff_ineligible_reason
                is not Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND
            ):
                raise ValueError("S1 INCIDENT_NOT_FOUND invariant violation")
        elif self.resolution_state is ReadResolutionState.REVISION_NOT_FOUND:
            if (
                self.pending_reason is not None
                or self.incident_id is None
                or self.authoritative_incident_revision is None
                or self.selected_incident_revision is None
                or self.selected_analysis_id is not None
                or self.phase6_handoff_ineligible_reason
                is not Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND
            ):
                raise ValueError("S2 REVISION_NOT_FOUND invariant violation")
        elif self.resolution_state is ReadResolutionState.ANALYSIS_NOT_FOUND:
            if (
                self.pending_reason is not None
                or self.selected_analysis_id is not None
                or self.phase6_handoff_ineligible_reason
                is not Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND
            ):
                raise ValueError("S3 ANALYSIS_NOT_FOUND invariant violation")
        elif self.resolution_state is ReadResolutionState.PENDING_ANALYSIS:
            if (
                self.pending_reason is None
                or self.incident_id is None
                or self.authoritative_incident_revision is None
                or self.selected_incident_revision is None
                or self.phase6_handoff_ineligible_reason
                is not Phase6HandoffIneligibleReason.ANALYSIS_PENDING
            ):
                raise ValueError("S4/S5 PENDING_ANALYSIS invariant violation")
            if self.pending_reason in (
                PendingAnalysisReason.NO_ANALYSIS_REGISTERED,
                PendingAnalysisReason.NEWER_REVISION_PENDING,
            ):
                if self.selected_analysis_id is not None:
                    raise ValueError(
                        "S4 unregistered pending state must have selected_analysis_id=None"
                    )
            elif self.selected_analysis_id is None:
                raise ValueError(
                    "S5 RESULT_NOT_COMMITTED requires non-None selected_analysis_id"
                )
        else:
            # S6 AVAILABLE or S7 TERMINAL_FAILED
            if (
                self.pending_reason is not None
                or self.incident_id is None
                or self.authoritative_incident_revision is None
                or self.selected_analysis_id is None
                or self.analysis_status is None
                or self.truncated is None
                or self.result_fingerprint is None
                or self.committed_at is None
                or self.confidence_semantics is None
                or not self.providers
                or self.evidence_slice is None
            ):
                raise ValueError(
                    "S6/S7 settled state requires complete result, providers, semantics, and evidence_slice"
                )
            if (self.analysis_status is AnalysisStatus.COMPLETE) != (
                self.disposition_reason is None
            ):
                raise ValueError("Settled analysis_status/disposition_reason mismatch")
            if (
                self.analysis_status is not AnalysisStatus.COMPLETE
                and self.disposition_reason
                not in _ALLOWED_DISPOSITION_REASONS[self.analysis_status]
            ):
                raise ValueError("Incompatible analysis_status and disposition_reason")
            if (
                self.registered_at is not None
                and self.committed_at < self.registered_at
            ):
                raise ValueError("committed_at cannot precede registered_at")
            provider_names = [p.provider for p in self.providers]
            if provider_names != sorted(set(provider_names)):
                raise ValueError(
                    "Providers must be distinct and deterministically sorted"
                )
            if any(p.truncated for p in self.providers) and not self.truncated:
                raise ValueError("Truncation mirror mismatch with providers")
            if any(f.recoverable for f in self.failures):
                raise ValueError("Settled read view cannot carry recoverable failures")
            if [h.rank for h in self.hypotheses] != list(
                range(1, len(self.hypotheses) + 1)
            ):
                raise ValueError("Hypothesis ranks must be contiguous 1..k")
            if [c.rank_position for c in self.candidates] != list(
                range(1, len(self.candidates) + 1)
            ):
                raise ValueError("Candidate rank_position must be contiguous 1..n")
            cand_ids = [c.candidate_id for c in self.candidates]
            if len(cand_ids) != len(set(cand_ids)):
                raise ValueError("Duplicate candidate_id in candidates")
            expected_cands = sorted(
                self.candidates,
                key=lambda c: (-Fraction(c.score), str(c.service_id), c.category),
            )
            if list(self.candidates) != expected_cands:
                raise ValueError(
                    "Candidates must follow deterministic score/service/category ranking order"
                )
            if len(self.hypotheses) > len(self.candidates):
                raise ValueError("Hypotheses cannot exceed candidates")
            for h, c in zip(self.hypotheses, self.candidates):
                if (
                    h.candidate_id != c.candidate_id
                    or h.service_id != c.service_id
                    or h.category != c.category
                    or h.origin != c.origin
                    or h.score != c.score
                    or h.score_components != c.score_components
                ):
                    raise ValueError(
                        "Hypothesis must match top ranked candidate prefix and score"
                    )
            if self.analysis_status is AnalysisStatus.COMPLETE:
                if (
                    not self.hypotheses
                    or self.truncated
                    or self.failures
                    or any(not p.available or p.truncated for p in self.providers)
                ):
                    raise ValueError(
                        "COMPLETE read view requires hypotheses, no failures, and non-truncated available providers"
                    )
                if Fraction(self.candidates[0].score) < 60:
                    raise ValueError("COMPLETE read view requires top score >= 60")
                if (
                    len(self.candidates) > 1
                    and Fraction(self.candidates[0].score)
                    - Fraction(self.candidates[1].score)
                    < 10
                ):
                    raise ValueError("COMPLETE read view requires a ten-point margin")
            if self.analysis_status is AnalysisStatus.AMBIGUOUS:
                if (
                    len(self.candidates) < 2
                    or (
                        Fraction(self.candidates[0].score)
                        - Fraction(self.candidates[1].score)
                    )
                    >= 10
                ):
                    raise ValueError(
                        "AMBIGUOUS read view requires at least two candidates within a ten-point margin"
                    )
            if len(self.candidates) < 2:
                if (
                    self.runner_up_candidate_id,
                    self.runner_up_score,
                    self.runner_up_reason,
                ) != (None, None, "NO_ALTERNATIVE"):
                    raise ValueError(
                        "Settled view with < 2 candidates requires runner_up_reason=NO_ALTERNATIVE"
                    )
            elif (
                self.runner_up_candidate_id != self.candidates[1].candidate_id
                or self.runner_up_score != self.candidates[1].score
                or self.runner_up_reason is not None
            ):
                raise ValueError("Settled view runner_up mirror mismatch")
            for item in self.evidence_slice.items:
                if (item.tenant_id, item.environment) != (
                    self.tenant_id,
                    self.environment,
                ):
                    raise ValueError("Evidence slice item scope mismatch")

            if self.resolution_state is ReadResolutionState.TERMINAL_FAILED:
                if (
                    self.analysis_status is not AnalysisStatus.FAILED
                    or not self.failures
                    or self.phase6_handoff_eligible
                    or self.phase6_handoff_ineligible_reason
                    is not Phase6HandoffIneligibleReason.FAILURE_OUTCOME_INELIGIBLE
                ):
                    raise ValueError("S7 TERMINAL_FAILED invariant violation")
            else:
                if self.analysis_status not in (
                    AnalysisStatus.COMPLETE,
                    AnalysisStatus.INSUFFICIENT_CONTEXT,
                    AnalysisStatus.AMBIGUOUS,
                    AnalysisStatus.PARTIAL_FAILURE,
                ):
                    raise ValueError(
                        "S6 AVAILABLE requires COMPLETE, INSUFFICIENT_CONTEXT, AMBIGUOUS, or PARTIAL_FAILURE"
                    )
                if self.analysis_status is AnalysisStatus.PARTIAL_FAILURE:
                    if (
                        not self.failures
                        or self.phase6_handoff_eligible
                        or self.phase6_handoff_ineligible_reason
                        is not Phase6HandoffIneligibleReason.FAILURE_OUTCOME_INELIGIBLE
                    ):
                        raise ValueError(
                            "S6 PARTIAL_FAILURE requires failures and FAILURE_OUTCOME_INELIGIBLE"
                        )
                else:
                    if self.is_current:
                        if not self.phase6_handoff_eligible:
                            raise ValueError(
                                "Current non-failing settled analysis must be phase6_handoff_eligible"
                            )
                    elif (
                        self.phase6_handoff_eligible
                        or self.phase6_handoff_ineligible_reason
                        is not Phase6HandoffIneligibleReason.ANALYSIS_SUPERSEDED_OR_STALE
                    ):
                        raise ValueError(
                            "Non-current settled analysis must report ANALYSIS_SUPERSEDED_OR_STALE"
                        )
        return self


class RCAHistoryItemView(Contract):
    """Bounded historical summary item for paginated incident RCA listing."""

    schema_version: Literal["rca-history-item/1.0"] = "rca-history-item/1.0"
    analysis_id: CanonicalUUID
    incident_revision: Revision
    generation: Revision
    resolution_state: Literal[
        ReadResolutionState.PENDING_ANALYSIS,
        ReadResolutionState.AVAILABLE,
        ReadResolutionState.TERMINAL_FAILED,
    ]
    analysis_status: AnalysisStatus | None = None
    disposition_reason: DispositionReason | None = None
    truncated: bool | None = None
    hypothesis_count: Annotated[int, Field(strict=True, ge=0, le=3)] = 0
    top_hypothesis_root_cause: Text | None = None
    top_hypothesis_confidence: Confidence | None = None
    result_fingerprint: Fingerprint | None = None
    registered_at: UTC
    committed_at: UTC | None = None
    is_current: bool
    is_latest_for_revision: bool
    stale_due_to_newer_incident_revision: bool
    is_superseded: bool
    supersession: SupersessionLinkView | None = None
    phase6_handoff_eligible: bool

    @model_validator(mode="after")
    def _history_item_invariants(self) -> Self:
        if self.analysis_status is AnalysisStatus.SUPERSEDED:
            raise ValueError("History item analysis_status cannot be SUPERSEDED")
        if self.is_superseded != (self.supersession is not None):
            raise ValueError("is_superseded/supersession mismatch")
        if (self.is_superseded or self.stale_due_to_newer_incident_revision) and (
            self.is_current
        ):
            raise ValueError("Superseded or stale history item cannot be current")
        if self.top_hypothesis_root_cause is not None:
            _require_safe_text(
                self.top_hypothesis_root_cause, "top_hypothesis_root_cause"
            )
        if self.resolution_state is ReadResolutionState.PENDING_ANALYSIS:
            if (
                self.analysis_status is not None
                or self.disposition_reason is not None
                or self.truncated is not None
                or self.hypothesis_count != 0
                or self.top_hypothesis_root_cause is not None
                or self.top_hypothesis_confidence is not None
                or self.result_fingerprint is not None
                or self.committed_at is not None
                or self.phase6_handoff_eligible
            ):
                raise ValueError("Pending history item must carry null result fields")
        else:
            if (
                self.analysis_status is None
                or self.truncated is None
                or self.result_fingerprint is None
                or self.committed_at is None
            ):
                raise ValueError("Settled history item requires status/fp/committed_at")
            if self.committed_at < self.registered_at:
                raise ValueError(
                    "History item committed_at cannot precede registered_at"
                )
            if (self.analysis_status is AnalysisStatus.COMPLETE) != (
                self.disposition_reason is None
            ):
                raise ValueError(
                    "History item analysis_status/disposition_reason mismatch"
                )
            if (
                self.analysis_status is not AnalysisStatus.COMPLETE
                and self.disposition_reason
                not in _ALLOWED_DISPOSITION_REASONS[self.analysis_status]
            ):
                raise ValueError(
                    "History item incompatible analysis_status and disposition_reason"
                )
            if self.analysis_status is AnalysisStatus.COMPLETE and (
                self.truncated or self.hypothesis_count < 1
            ):
                raise ValueError(
                    "COMPLETE history item requires non-truncated result with at least one hypothesis"
                )
            if self.hypothesis_count == 0:
                if (
                    self.top_hypothesis_root_cause is not None
                    or self.top_hypothesis_confidence is not None
                ):
                    raise ValueError(
                        "History item top hypothesis summary mirror mismatch"
                    )
            elif (
                self.top_hypothesis_root_cause is None
                or self.top_hypothesis_confidence is None
            ):
                raise ValueError("History item top hypothesis summary mirror mismatch")
            if (
                self.resolution_state is ReadResolutionState.TERMINAL_FAILED
                and self.analysis_status is not AnalysisStatus.FAILED
            ):
                raise ValueError("TERMINAL_FAILED history item requires FAILED status")
            if (
                self.resolution_state is ReadResolutionState.AVAILABLE
                and self.analysis_status is AnalysisStatus.FAILED
            ):
                raise ValueError("AVAILABLE history item cannot have FAILED status")
            expected_eligible = (
                self.is_current and self.analysis_status in PHASE6_ELIGIBLE_STATUSES
            )
            if self.phase6_handoff_eligible != expected_eligible:
                raise ValueError("History item phase6_handoff_eligible mismatch")
        return self


class RCAHistoryPage(Contract):
    """Keyset-paginated incident RCA history response (D510-04, D510-13)."""

    schema_version: Literal["rca-history-page/1.0"] = "rca-history-page/1.0"
    resolution_state: Literal[
        ReadResolutionState.INCIDENT_NOT_FOUND, ReadResolutionState.AVAILABLE
    ]
    tenant_id: CanonicalUUID
    environment: Identifier
    incident_id: CanonicalUUID
    authoritative_incident_revision: Revision | None = None
    items: Annotated[
        tuple[RCAHistoryItemView, ...], Field(max_length=MAX_HISTORY_PAGE_SIZE)
    ] = ()
    page_size: Annotated[
        int, Field(strict=True, ge=MIN_HISTORY_PAGE_SIZE, le=MAX_HISTORY_PAGE_SIZE)
    ]
    has_more: bool = False
    next_cursor: Annotated[
        str | None,
        Field(strict=True, min_length=1, max_length=MAX_CURSOR_ENCODED_BYTES),
    ] = None

    @model_validator(mode="after")
    def _page_invariants(self) -> Self:
        _require_safe_identifier(self.environment, "environment")
        if self.resolution_state is ReadResolutionState.INCIDENT_NOT_FOUND:
            if (
                self.authoritative_incident_revision is not None
                or self.items
                or self.has_more
                or self.next_cursor is not None
            ):
                raise ValueError("INCIDENT_NOT_FOUND history page must be empty")
            return self
        if self.authoritative_incident_revision is None:
            raise ValueError(
                "AVAILABLE history page requires authoritative_incident_revision"
            )
        if len(self.items) > self.page_size:
            raise ValueError("History page item count exceeds page_size")
        # Enforce strict total ordering (rev DESC, gen DESC, analysis_id ASC)
        seen_ids: set[UUID] = set()
        for idx, item in enumerate(self.items):
            if item.analysis_id in seen_ids:
                raise ValueError("Duplicate analysis_id in history page")
            seen_ids.add(item.analysis_id)
            if idx > 0:
                prev = self.items[idx - 1]
                prev_key = (
                    -prev.incident_revision,
                    -prev.generation,
                    str(prev.analysis_id),
                )
                curr_key = (
                    -item.incident_revision,
                    -item.generation,
                    str(item.analysis_id),
                )
                if not (prev_key < curr_key):
                    raise ValueError(
                        "History page violates strict (rev DESC, gen DESC, analysis_id ASC) order"
                    )
        if self.has_more != (self.next_cursor is not None):
            raise ValueError("has_more/next_cursor mirror mismatch")
        if self.has_more and not self.items:
            raise ValueError("has_more=True requires non-empty items")
        return self


class RCAEvidencePage(Contract):
    """Keyset-paginated evidence projection response (D510-14, NON-BLOCKING-01)."""

    schema_version: Literal["rca-evidence-page/1.0"] = "rca-evidence-page/1.0"
    resolution_state: Literal[
        ReadResolutionState.ANALYSIS_NOT_FOUND,
        ReadResolutionState.PENDING_ANALYSIS,
        ReadResolutionState.AVAILABLE,
        ReadResolutionState.TERMINAL_FAILED,
    ]
    tenant_id: CanonicalUUID
    environment: Identifier
    incident_id: CanonicalUUID | None = None
    analysis_id: CanonicalUUID
    result_fingerprint: Fingerprint | None = None
    role_filter: EvidenceRoleFilter = EvidenceRoleFilter.ALL
    candidate_id: CanonicalUUID | None = None
    source_filter: Annotated[
        tuple[EvidenceSourceKind, ...] | None, Field(min_length=1, max_length=4)
    ] = None
    items: Annotated[
        tuple[RCAEvidenceItemView, ...], Field(max_length=MAX_EVIDENCE_PAGE_SIZE)
    ] = ()
    total_count: Annotated[int, Field(strict=True, ge=0, le=256)] = 0
    page_size: Annotated[
        int,
        Field(strict=True, ge=MIN_EVIDENCE_PAGE_SIZE, le=MAX_EVIDENCE_PAGE_SIZE),
    ]
    has_more: bool = False
    next_cursor: Annotated[
        str | None,
        Field(strict=True, min_length=1, max_length=MAX_CURSOR_ENCODED_BYTES),
    ] = None

    @field_validator("source_filter")
    @classmethod
    def _ordered_sources(
        cls, value: tuple[EvidenceSourceKind, ...] | None
    ) -> tuple[EvidenceSourceKind, ...] | None:
        if value is None:
            return None
        return _ordered(value, lambda s: s.value)

    @model_validator(mode="after")
    def _evidence_page_invariants(self) -> Self:
        _require_safe_identifier(self.environment, "environment")
        if self.resolution_state in (
            ReadResolutionState.ANALYSIS_NOT_FOUND,
            ReadResolutionState.PENDING_ANALYSIS,
        ):
            if (
                self.result_fingerprint is not None
                or self.items
                or self.total_count != 0
                or self.has_more
                or self.next_cursor is not None
            ):
                raise ValueError(
                    "Absent or pending RCAEvidencePage must carry empty items and null result_fingerprint"
                )
            return self
        if self.incident_id is None or self.result_fingerprint is None:
            raise ValueError(
                "Settled RCAEvidencePage requires incident_id and result_fingerprint"
            )
        if len(self.items) > self.page_size:
            raise ValueError("Evidence page item count exceeds page_size")
        if len(self.items) > self.total_count:
            raise ValueError("Evidence page item count exceeds total_count")
        ids = [str(item.evidence_id) for item in self.items]
        if ids != sorted(set(ids)):
            raise ValueError("Evidence page must be strictly sorted by evidence_id ASC")
        for item in self.items:
            if (item.tenant_id, item.environment) != (self.tenant_id, self.environment):
                raise ValueError("Evidence page item scope mismatch")
        if self.has_more != (self.next_cursor is not None):
            raise ValueError("has_more/next_cursor mirror mismatch")
        if self.has_more and not self.items:
            raise ValueError("has_more=True requires non-empty items")
        return self


# ============================================================================
# DETERMINISTIC PROJECTION BUILDERS (RETAINED DATA -> READ VIEWS)
# ============================================================================


def evaluate_phase6_handoff_eligibility(
    *,
    resolution_state: ReadResolutionState,
    analysis_status: AnalysisStatus | None,
    is_current: bool,
    has_failures: bool = False,
) -> tuple[bool, Phase6HandoffIneligibleReason | None]:
    """Evaluate default Phase 6 handoff eligibility per approved D510-17."""
    if type(resolution_state) is not ReadResolutionState:  # noqa: E721
        raise RCAReadInputError("Exact ReadResolutionState required")
    if (
        analysis_status is not None and type(analysis_status) is not AnalysisStatus  # noqa: E721
    ):
        raise RCAReadInputError("Exact AnalysisStatus required")
    if type(is_current) is not bool or type(has_failures) is not bool:  # noqa: E721
        raise RCAReadInputError("Boolean flags required")
    if resolution_state in (
        ReadResolutionState.INCIDENT_NOT_FOUND,
        ReadResolutionState.REVISION_NOT_FOUND,
        ReadResolutionState.ANALYSIS_NOT_FOUND,
    ):
        return False, Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND
    if resolution_state is ReadResolutionState.PENDING_ANALYSIS:
        return False, Phase6HandoffIneligibleReason.ANALYSIS_PENDING
    if analysis_status is AnalysisStatus.SUPERSEDED:
        return False, Phase6HandoffIneligibleReason.INVALID_STATUS
    if (
        resolution_state is ReadResolutionState.TERMINAL_FAILED
        or analysis_status in (AnalysisStatus.PARTIAL_FAILURE, AnalysisStatus.FAILED)
        or has_failures
    ):
        return False, Phase6HandoffIneligibleReason.FAILURE_OUTCOME_INELIGIBLE
    if analysis_status not in PHASE6_ELIGIBLE_STATUSES:
        return False, Phase6HandoffIneligibleReason.INVALID_STATUS
    if not is_current:
        return False, Phase6HandoffIneligibleReason.ANALYSIS_SUPERSEDED_OR_STALE
    return True, None


def _build_evidence_item_views(
    analysis: RCAAnalysis,
) -> tuple[RCAEvidenceItemView, ...]:
    supporting_map: dict[UUID, list[UUID]] = {}
    contradictory_map: dict[UUID, list[UUID]] = {}
    for cand in analysis.candidates:
        for eid in cand.supporting_evidence:
            supporting_map.setdefault(eid, []).append(cand.candidate_id)
        for eid in cand.contradictory_evidence:
            contradictory_map.setdefault(eid, []).append(cand.candidate_id)

    views: list[RCAEvidenceItemView] = []
    for item in analysis.context.evidence:
        sup = tuple(sorted(set(supporting_map.get(item.evidence_id, ())), key=str))
        con = tuple(sorted(set(contradictory_map.get(item.evidence_id, ())), key=str))
        ref = tuple(sorted(set(sup) | set(con), key=str))
        views.append(
            RCAEvidenceItemView(
                evidence_id=item.evidence_id,
                tenant_id=item.tenant_id,
                environment=item.environment,
                service_id=item.service_id,
                source=EvidenceSourceKind(item.source),
                provider=item.provider,
                source_version=item.source_version,
                source_record_id=item.source_record_id,
                provenance_fingerprint=item.provenance_fingerprint,
                category=item.category,
                start_at=item.start_at,
                end_at=item.end_at,
                observed_value=item.observed_value,
                unit=item.unit,
                missing_reason=item.missing_reason,
                redacted=item.redacted,
                referenced_by_candidate_ids=ref,
                supporting_candidate_ids=sup,
                contradictory_candidate_ids=con,
            )
        )
    return tuple(views)


def _to_supersession_link(
    supersession: PersistedSupersessionRecord | None,
) -> SupersessionLinkView | None:
    if supersession is None:
        return None
    return SupersessionLinkView(
        superseded_by_analysis_id=supersession.superseded_by_analysis_id,
        superseding_incident_revision=supersession.superseding_incident_revision,
        superseding_generation=supersession.superseding_generation,
        supersession_reason=supersession.supersession_reason,
        superseded_at=supersession.superseded_at,
    )


def _validate_target_and_supersession(
    *,
    trusted_tenant_id: UUID,
    authoritative_incident_revision: int,
    reg: PersistedAnalysisRecord,
    result_record: PersistedAnalysisResultRecord | None,
    target: PersistedIncidentTargetRecord | None,
    supersession: PersistedSupersessionRecord | None,
) -> tuple[PersistedIncidentTargetRecord | None, PersistedSupersessionRecord | None]:
    owned_target: PersistedIncidentTargetRecord | None = None
    if target is not None:
        owned_target = _fresh(target, PersistedIncidentTargetRecord)
        if owned_target.tenant_id != trusted_tenant_id:
            raise RCAReadTenantError(
                "Incident target tenant scope does not match trusted caller scope"
            )
        if owned_target.incident_id != reg.identity.incident_id:
            raise RCAReadCorruptionError(
                "Incident target does not match registered analysis incident"
            )
        if (
            owned_target.current_incident_revision is not None
            and owned_target.current_incident_revision > authoritative_incident_revision
        ):
            raise RCAReadCorruptionError(
                "Incident target revision exceeds authoritative incident revision"
            )
        if owned_target.current_analysis_id == reg.analysis_id:
            if (
                owned_target.current_incident_revision != reg.identity.incident_revision
                or owned_target.current_generation != reg.generation
            ):
                raise RCAReadCorruptionError(
                    "Incident target revision or generation disagrees with registered analysis"
                )
            if result_record is None:
                if (
                    owned_target.current_lifecycle_state
                    is not TargetLifecycleState.PENDING_RESULT
                ):
                    raise RCAReadCorruptionError(
                        "Incident target lifecycle disagrees with pending result state"
                    )
            else:
                expected_lc = (
                    TargetLifecycleState.TERMINAL_FAILED
                    if result_record.analysis.status is AnalysisStatus.FAILED
                    else TargetLifecycleState.COMPLETED
                )
                if owned_target.current_lifecycle_state is not expected_lc:
                    raise RCAReadCorruptionError(
                        "Incident target lifecycle disagrees with committed analysis status"
                    )

    sup: PersistedSupersessionRecord | None = None
    if supersession is not None:
        sup = _fresh(supersession, PersistedSupersessionRecord)
        if sup.tenant_id != trusted_tenant_id:
            raise RCAReadTenantError(
                "Supersession record tenant scope does not match trusted caller scope"
            )
        if (
            sup.incident_id != reg.identity.incident_id
            or sup.superseded_analysis_id != reg.analysis_id
            or sup.superseded_incident_revision != reg.identity.incident_revision
            or sup.superseded_generation != reg.generation
        ):
            raise RCAReadCorruptionError(
                "Supersession record does not match registered analysis identity"
            )
        if (
            owned_target is not None
            and owned_target.current_analysis_id == reg.analysis_id
        ):
            raise RCAReadCorruptionError(
                "Superseded analysis cannot match incident target current_analysis_id"
            )

    return owned_target, sup


def project_persisted_analysis_to_read_view(
    *,
    selection_mode: ReadSelectionMode,
    trusted_tenant_id: UUID,
    trusted_environment: str,
    authoritative_incident_revision: int,
    registration: PersistedAnalysisRecord,
    result_record: PersistedAnalysisResultRecord | None,
    target: PersistedIncidentTargetRecord | None,
    supersession: PersistedSupersessionRecord | None,
    is_latest_for_revision: bool,
    include_evidence: bool = True,
    evidence_page_size: int = DEFAULT_EVIDENCE_PAGE_SIZE,
) -> RCAAnalysisReadView:
    """Deterministically project verified persisted RCA records into RCAAnalysisReadView."""
    if type(selection_mode) is not ReadSelectionMode:  # noqa: E721
        raise RCAReadInputError("Exact ReadSelectionMode required")
    if type(trusted_tenant_id) is not UUID:  # noqa: E721
        raise RCAReadInputError("Exact UUID required for trusted_tenant_id")
    if type(registration) is not PersistedAnalysisRecord:  # noqa: E721
        raise RCAReadInputError("Exact PersistedAnalysisRecord required")
    if (
        result_record is not None
        and type(result_record) is not PersistedAnalysisResultRecord  # noqa: E721
    ):
        raise RCAReadInputError("Exact PersistedAnalysisResultRecord required")
    if (
        target is not None and type(target) is not PersistedIncidentTargetRecord  # noqa: E721
    ):
        raise RCAReadInputError("Exact PersistedIncidentTargetRecord required")
    if (
        supersession is not None
        and type(supersession) is not PersistedSupersessionRecord  # noqa: E721
    ):
        raise RCAReadInputError("Exact PersistedSupersessionRecord required")
    if type(is_latest_for_revision) is not bool or type(include_evidence) is not bool:  # noqa: E721
        raise RCAReadInputError("Boolean flags required")
    if (
        type(evidence_page_size) is not int  # noqa: E721
        or not (MIN_EVIDENCE_PAGE_SIZE <= evidence_page_size <= MAX_EVIDENCE_PAGE_SIZE)
    ):
        raise RCAReadInputError("evidence_page_size out of allowed 1 to 64 bounds")

    try:
        env = _require_safe_identifier(trusted_environment, "trusted_environment")
        reg = _fresh(registration, PersistedAnalysisRecord)
        if (reg.identity.tenant_id, reg.identity.environment) != (
            trusted_tenant_id,
            env,
        ):
            raise RCAReadTenantError(
                "Persisted analysis scope does not match trusted caller scope"
            )
        if (
            type(authoritative_incident_revision) is not int  # noqa: E721
            or authoritative_incident_revision < reg.identity.incident_revision
        ):
            raise RCAReadCorruptionError(
                "Authoritative incident revision is invalid or trails registered analysis"
            )
        res = (
            _fresh(result_record, PersistedAnalysisResultRecord)
            if result_record is not None
            else None
        )
        if res is not None:
            analysis = res.analysis
            if (
                analysis.analysis_id != reg.analysis_id
                or analysis.identity != reg.identity
                or analysis.generation != reg.generation
                or analysis.result_fingerprint != compute_result_fingerprint(analysis)
            ):
                raise RCAReadCorruptionError(
                    "Committed result record disagrees with registered analysis identity"
                )
            serialize_rca_contract(analysis)

        owned_target, sup = _validate_target_and_supersession(
            trusted_tenant_id=trusted_tenant_id,
            authoritative_incident_revision=authoritative_incident_revision,
            reg=reg,
            result_record=res,
            target=target,
            supersession=supersession,
        )

        sup_link = _to_supersession_link(sup)
        stale = reg.identity.incident_revision < authoritative_incident_revision
        is_current = (
            not stale
            and sup_link is None
            and owned_target is not None
            and owned_target.current_incident_revision
            == authoritative_incident_revision
            and owned_target.current_analysis_id == reg.analysis_id
        )

        if res is None:
            view = RCAAnalysisReadView(
                selection_mode=selection_mode,
                resolution_state=ReadResolutionState.PENDING_ANALYSIS,
                pending_reason=PendingAnalysisReason.RESULT_NOT_COMMITTED,
                tenant_id=trusted_tenant_id,
                environment=env,
                incident_id=reg.identity.incident_id,
                authoritative_incident_revision=authoritative_incident_revision,
                selected_incident_revision=reg.identity.incident_revision,
                selected_generation=reg.generation,
                selected_analysis_id=reg.analysis_id,
                is_current=is_current,
                is_latest_for_revision=is_latest_for_revision,
                stale_due_to_newer_incident_revision=stale,
                is_superseded=sup_link is not None,
                supersession=sup_link,
                identity=reg.identity,
                execution_pins=reg.rca_input.execution,
                topology=reg.rca_input.source.topology,
                registered_at=reg.registered_at,
                phase6_handoff_eligible=False,
                phase6_handoff_ineligible_reason=Phase6HandoffIneligibleReason.ANALYSIS_PENDING,
            )
            serialize_read_contract(view)
            return view

        analysis = res.analysis

        resolution_state = (
            ReadResolutionState.TERMINAL_FAILED
            if analysis.status is AnalysisStatus.FAILED
            else ReadResolutionState.AVAILABLE
        )
        score_map = {s.candidate_id: s for s in analysis.scores}
        cand_map = {c.candidate_id: c for c in analysis.candidates}
        ordered_cands = sorted(
            analysis.candidates,
            key=lambda c: (
                -Fraction(score_map[c.candidate_id].score),
                str(c.service_id),
                c.category,
            ),
        )
        candidate_views = tuple(
            RCACandidateSummaryView(
                rank_position=idx,
                candidate_id=c.candidate_id,
                service_id=c.service_id,
                category=c.category,
                origin=c.origin,
                score=score_map[c.candidate_id].score,
                score_components=score_map[c.candidate_id],
                supporting_evidence_count=len(c.supporting_evidence),
                contradictory_evidence_count=len(c.contradictory_evidence),
                topology_path_count=len(c.topology_paths),
                unresolved_assumptions=c.unresolved_assumptions,
            )
            for idx, c in enumerate(ordered_cands, start=1)
        )

        any_signals = any(
            bool(h.supporting_signals or h.contradictory_signals)
            for h in analysis.hypotheses
        )
        sig_reason: Literal[
            "NO_RETAINED_EVIDENCE_SIGNAL_LINK", "SIGNALS_ATTRIBUTED"
        ] = "SIGNALS_ATTRIBUTED" if any_signals else "NO_RETAINED_EVIDENCE_SIGNAL_LINK"
        hypothesis_views = tuple(
            RCAHypothesisReadView(
                rank=h.rank,
                candidate_id=h.candidate_id,
                service_id=cand_map[h.candidate_id].service_id,
                category=cand_map[h.candidate_id].category,
                origin=cand_map[h.candidate_id].origin,
                root_cause=h.root_cause,
                score=score_map[h.candidate_id].score,
                score_components=score_map[h.candidate_id],
                confidence=h.confidence,
                affected_services=h.affected_services,
                evidence=h.evidence,
                supporting_evidence=cand_map[h.candidate_id].supporting_evidence,
                contradictory_evidence=cand_map[h.candidate_id].contradictory_evidence,
                supporting_signals=h.supporting_signals,
                contradictory_signals=h.contradictory_signals,
                signal_attribution_reason=(
                    "SIGNALS_ATTRIBUTED"
                    if (h.supporting_signals or h.contradictory_signals)
                    else "NO_RETAINED_EVIDENCE_SIGNAL_LINK"
                ),
                topology_path=h.topology_path,
                explanation=h.explanation,
            )
            for h in analysis.hypotheses
        )

        all_ev = _build_evidence_item_views(analysis)
        total_ev = len(all_ev)
        if include_evidence:
            sliced = all_ev[:evidence_page_size]
            has_more_ev = total_ev > len(sliced)
            next_ev_cursor: str | None = None
            if has_more_ev and sliced:
                ev_query = AnalysisEvidencePageQuery(
                    analysis_id=reg.analysis_id,
                    page_size=evidence_page_size,
                )
                binding = compute_evidence_cursor_binding(
                    trusted_tenant_id=trusted_tenant_id,
                    trusted_environment=env,
                    incident_id=reg.identity.incident_id,
                    analysis_id=reg.analysis_id,
                    result_fingerprint=analysis.result_fingerprint,
                    query=ev_query,
                )
                next_ev_cursor = encode_read_cursor(
                    ReadQueryCursor(
                        kind=ReadCursorKind.EVIDENCE,
                        query_binding_sha256=binding,
                        last_evidence_id=sliced[-1].evidence_id,
                    )
                )
        else:
            sliced = ()
            has_more_ev = total_ev > 0
            next_ev_cursor = None

        evidence_slice = RCAEvidenceSlice(
            items=sliced,
            total_evidence_count=total_ev,
            page_size=evidence_page_size,
            has_more_evidence=has_more_ev,
            next_evidence_cursor=next_ev_cursor,
        )

        eligible, ineligible_reason = evaluate_phase6_handoff_eligibility(
            resolution_state=resolution_state,
            analysis_status=analysis.status,
            is_current=is_current,
            has_failures=bool(analysis.failures),
        )

        view = RCAAnalysisReadView(
            selection_mode=selection_mode,
            resolution_state=resolution_state,
            pending_reason=None,
            tenant_id=trusted_tenant_id,
            environment=env,
            incident_id=reg.identity.incident_id,
            authoritative_incident_revision=authoritative_incident_revision,
            selected_incident_revision=reg.identity.incident_revision,
            selected_generation=reg.generation,
            selected_analysis_id=reg.analysis_id,
            is_current=is_current,
            is_latest_for_revision=is_latest_for_revision,
            stale_due_to_newer_incident_revision=stale,
            is_superseded=sup_link is not None,
            supersession=sup_link,
            identity=reg.identity,
            execution_pins=reg.rca_input.execution,
            topology=reg.rca_input.source.topology,
            registered_at=reg.registered_at,
            analysis_status=analysis.status,
            disposition_reason=analysis.reason,
            truncated=analysis.truncated,
            result_fingerprint=analysis.result_fingerprint,
            committed_at=res.committed_at,
            confidence_semantics=ConfidenceSemanticsView(
                signal_attribution_reason=sig_reason
            ),
            hypotheses=hypothesis_views,
            runner_up_candidate_id=analysis.runner_up_candidate_id,
            runner_up_score=analysis.runner_up_score,
            runner_up_reason=analysis.runner_up_reason,
            candidates=candidate_views,
            providers=analysis.context.providers,
            failures=analysis.failures,
            evidence_slice=evidence_slice,
            phase6_handoff_eligible=eligible,
            phase6_handoff_ineligible_reason=ineligible_reason,
        )
        serialize_read_contract(view)
        return view
    except RCAReadError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAReadCorruptionError(
            "Failed to project persisted RCA analysis into read view"
        ) from exc


def project_history_item(
    *,
    trusted_tenant_id: UUID,
    trusted_environment: str,
    authoritative_incident_revision: int,
    registration: PersistedAnalysisRecord,
    result_record: PersistedAnalysisResultRecord | None,
    target: PersistedIncidentTargetRecord | None,
    supersession: PersistedSupersessionRecord | None,
    is_latest_for_revision: bool,
) -> RCAHistoryItemView:
    """Deterministically project one registered analysis into bounded RCAHistoryItemView."""
    if type(trusted_tenant_id) is not UUID:  # noqa: E721
        raise RCAReadInputError("Exact UUID required for trusted_tenant_id")
    if type(registration) is not PersistedAnalysisRecord:  # noqa: E721
        raise RCAReadInputError("Exact PersistedAnalysisRecord required")
    if (
        result_record is not None
        and type(result_record) is not PersistedAnalysisResultRecord  # noqa: E721
    ):
        raise RCAReadInputError("Exact PersistedAnalysisResultRecord required")
    if (
        target is not None and type(target) is not PersistedIncidentTargetRecord  # noqa: E721
    ):
        raise RCAReadInputError("Exact PersistedIncidentTargetRecord required")
    if (
        supersession is not None
        and type(supersession) is not PersistedSupersessionRecord  # noqa: E721
    ):
        raise RCAReadInputError("Exact PersistedSupersessionRecord required")
    if type(is_latest_for_revision) is not bool:  # noqa: E721
        raise RCAReadInputError("Boolean is_latest_for_revision required")
    try:
        env = _require_safe_identifier(trusted_environment, "trusted_environment")
        reg = _fresh(registration, PersistedAnalysisRecord)
        if (reg.identity.tenant_id, reg.identity.environment) != (
            trusted_tenant_id,
            env,
        ):
            raise RCAReadTenantError("History item scope mismatch")
        if (
            type(authoritative_incident_revision) is not int  # noqa: E721
            or authoritative_incident_revision < reg.identity.incident_revision
        ):
            raise RCAReadCorruptionError(
                "Authoritative incident revision invalid for history item"
            )
        res = (
            _fresh(result_record, PersistedAnalysisResultRecord)
            if result_record is not None
            else None
        )
        if res is not None:
            analysis = res.analysis
            if (
                analysis.analysis_id != reg.analysis_id
                or analysis.identity != reg.identity
                or analysis.generation != reg.generation
                or analysis.result_fingerprint != compute_result_fingerprint(analysis)
            ):
                raise RCAReadCorruptionError(
                    "History item committed result disagrees with registered analysis identity"
                )
            serialize_rca_contract(analysis)

        owned_target, sup = _validate_target_and_supersession(
            trusted_tenant_id=trusted_tenant_id,
            authoritative_incident_revision=authoritative_incident_revision,
            reg=reg,
            result_record=res,
            target=target,
            supersession=supersession,
        )
        sup_link = _to_supersession_link(sup)
        stale = reg.identity.incident_revision < authoritative_incident_revision
        is_current = (
            not stale
            and sup_link is None
            and owned_target is not None
            and owned_target.current_incident_revision
            == authoritative_incident_revision
            and owned_target.current_analysis_id == reg.analysis_id
        )
        if res is None:
            pending_item = RCAHistoryItemView(
                analysis_id=reg.analysis_id,
                incident_revision=reg.identity.incident_revision,
                generation=reg.generation,
                resolution_state=ReadResolutionState.PENDING_ANALYSIS,
                registered_at=reg.registered_at,
                is_current=is_current,
                is_latest_for_revision=is_latest_for_revision,
                stale_due_to_newer_incident_revision=stale,
                is_superseded=sup_link is not None,
                supersession=sup_link,
                phase6_handoff_eligible=False,
            )
            serialize_read_contract(pending_item)
            return pending_item
        analysis = res.analysis
        resolution_state: Literal[
            ReadResolutionState.AVAILABLE, ReadResolutionState.TERMINAL_FAILED
        ] = (
            ReadResolutionState.TERMINAL_FAILED
            if analysis.status is AnalysisStatus.FAILED
            else ReadResolutionState.AVAILABLE
        )
        eligible, _ = evaluate_phase6_handoff_eligibility(
            resolution_state=resolution_state,
            analysis_status=analysis.status,
            is_current=is_current,
            has_failures=bool(analysis.failures),
        )
        top_h = analysis.hypotheses[0] if analysis.hypotheses else None
        item = RCAHistoryItemView(
            analysis_id=reg.analysis_id,
            incident_revision=reg.identity.incident_revision,
            generation=reg.generation,
            resolution_state=resolution_state,
            analysis_status=analysis.status,
            disposition_reason=analysis.reason,
            truncated=analysis.truncated,
            hypothesis_count=len(analysis.hypotheses),
            top_hypothesis_root_cause=top_h.root_cause if top_h is not None else None,
            top_hypothesis_confidence=top_h.confidence if top_h is not None else None,
            result_fingerprint=analysis.result_fingerprint,
            registered_at=reg.registered_at,
            committed_at=res.committed_at,
            is_current=is_current,
            is_latest_for_revision=is_latest_for_revision,
            stale_due_to_newer_incident_revision=stale,
            is_superseded=sup_link is not None,
            supersession=sup_link,
            phase6_handoff_eligible=eligible,
        )
        serialize_read_contract(item)
        return item
    except RCAReadError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAReadCorruptionError("Failed to project RCAHistoryItemView") from exc


def project_evidence_page(
    *,
    trusted_tenant_id: UUID,
    trusted_environment: str,
    analysis: RCAAnalysis,
    query: AnalysisEvidencePageQuery,
) -> RCAEvidencePage:
    """Filter and keyset-paginate committed RCAAnalysis evidence (D510-14, D510-15)."""
    if type(trusted_tenant_id) is not UUID:  # noqa: E721
        raise RCAReadInputError("Exact UUID required for trusted_tenant_id")
    if type(analysis) is not RCAAnalysis:  # noqa: E721
        raise RCAReadInputError("Exact RCAAnalysis required")
    if type(query) is not AnalysisEvidencePageQuery:  # noqa: E721
        raise RCAReadInputError("Exact AnalysisEvidencePageQuery required")
    try:
        env = _require_safe_identifier(trusted_environment, "trusted_environment")
        owned_analysis = _fresh(analysis, RCAAnalysis)
        owned_query = _fresh(query, AnalysisEvidencePageQuery)
        if (owned_analysis.identity.tenant_id, owned_analysis.identity.environment) != (
            trusted_tenant_id,
            env,
        ):
            raise RCAReadTenantError("Analysis scope does not match trusted scope")
        if (
            owned_analysis.status is AnalysisStatus.SUPERSEDED
            or owned_analysis.status not in STORED_TERMINAL_STATUSES
        ):
            raise RCAReadCorruptionError(
                "Evidence page requires a stored terminal analysis status"
            )
        if owned_analysis.result_fingerprint != compute_result_fingerprint(
            owned_analysis
        ):
            raise RCAReadCorruptionError("Analysis result fingerprint mismatch")
        serialize_rca_contract(owned_analysis)
        if owned_query.analysis_id != owned_analysis.analysis_id:
            raise RCAReadInputError("Query analysis_id mismatch")
        if (
            owned_query.expected_incident_id is not None
            and owned_query.expected_incident_id != owned_analysis.identity.incident_id
        ):
            raise RCAReadInputError(
                "Requested analysis does not belong to expected incident",
                reason="INCIDENT_MISMATCH",
            )

        binding = compute_evidence_cursor_binding(
            trusted_tenant_id=trusted_tenant_id,
            trusted_environment=env,
            incident_id=owned_analysis.identity.incident_id,
            analysis_id=owned_analysis.analysis_id,
            result_fingerprint=owned_analysis.result_fingerprint,
            query=owned_query,
        )
        after_id: str | None = None
        if owned_query.cursor is not None:
            decoded = decode_and_verify_read_cursor(
                token=owned_query.cursor,
                expected_kind=ReadCursorKind.EVIDENCE,
                expected_binding_sha256=binding,
            )
            assert decoded.last_evidence_id is not None
            after_id = str(decoded.last_evidence_id)

        hyp_evidence_ids: set[UUID] = {
            eid for h in owned_analysis.hypotheses for eid in h.evidence
        }
        all_views = _build_evidence_item_views(owned_analysis)

        filtered: list[RCAEvidenceItemView] = []
        for item in all_views:
            if (
                owned_query.source_filter is not None
                and item.source not in owned_query.source_filter
            ):
                continue
            if owned_query.candidate_id is not None:
                cid = owned_query.candidate_id
                if owned_query.role_filter is EvidenceRoleFilter.SUPPORTING:
                    if cid not in item.supporting_candidate_ids:
                        continue
                elif owned_query.role_filter is EvidenceRoleFilter.CONTRADICTORY:
                    if cid not in item.contradictory_candidate_ids:
                        continue
                elif (
                    owned_query.role_filter
                    is EvidenceRoleFilter.REFERENCED_BY_HYPOTHESES
                ):
                    if (
                        cid not in item.referenced_by_candidate_ids
                        or item.evidence_id not in hyp_evidence_ids
                    ):
                        continue
                elif owned_query.role_filter is EvidenceRoleFilter.UNREFERENCED:
                    if cid in item.referenced_by_candidate_ids:
                        continue
                else:
                    if cid not in item.referenced_by_candidate_ids:
                        continue
            else:
                if owned_query.role_filter is EvidenceRoleFilter.SUPPORTING:
                    if not item.supporting_candidate_ids:
                        continue
                elif owned_query.role_filter is EvidenceRoleFilter.CONTRADICTORY:
                    if not item.contradictory_candidate_ids:
                        continue
                elif (
                    owned_query.role_filter
                    is EvidenceRoleFilter.REFERENCED_BY_HYPOTHESES
                ):
                    if item.evidence_id not in hyp_evidence_ids:
                        continue
                elif owned_query.role_filter is EvidenceRoleFilter.UNREFERENCED:
                    if item.referenced_by_candidate_ids:
                        continue
            filtered.append(item)

        total_count = len(filtered)
        remaining = (
            [item for item in filtered if str(item.evidence_id) > after_id]
            if after_id is not None
            else filtered
        )
        page_items = tuple(remaining[: owned_query.page_size])
        has_more = len(remaining) > len(page_items)
        next_cursor: str | None = None
        if has_more and page_items:
            next_cursor = encode_read_cursor(
                ReadQueryCursor(
                    kind=ReadCursorKind.EVIDENCE,
                    query_binding_sha256=binding,
                    last_evidence_id=page_items[-1].evidence_id,
                )
            )
        resolution_state: Literal[
            ReadResolutionState.AVAILABLE, ReadResolutionState.TERMINAL_FAILED
        ] = (
            ReadResolutionState.TERMINAL_FAILED
            if owned_analysis.status is AnalysisStatus.FAILED
            else ReadResolutionState.AVAILABLE
        )
        page = RCAEvidencePage(
            resolution_state=resolution_state,
            tenant_id=trusted_tenant_id,
            environment=env,
            incident_id=owned_analysis.identity.incident_id,
            analysis_id=owned_analysis.analysis_id,
            result_fingerprint=owned_analysis.result_fingerprint,
            role_filter=owned_query.role_filter,
            candidate_id=owned_query.candidate_id,
            source_filter=owned_query.source_filter,
            items=page_items,
            total_count=total_count,
            page_size=owned_query.page_size,
            has_more=has_more,
            next_cursor=next_cursor,
        )
        serialize_read_contract(page)
        return page
    except RCAReadError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAReadCorruptionError("Failed to project RCAEvidencePage") from exc


# ============================================================================
# BOUNDED CANONICAL CODECS FOR READ & HANDOFF-FACING CONTRACTS
# ============================================================================

T = TypeVar("T", bound=Contract)

_READ_LIMITS: dict[type[Contract], int] = {
    ReadErrorEnvelope: MAX_SMALL_READ_CONTRACT_BYTES,
    ReadAuthorizationContext: MAX_SMALL_READ_CONTRACT_BYTES,
    CurrentIncidentRCAQuery: MAX_SMALL_READ_CONTRACT_BYTES,
    ExactRevisionRCAQuery: MAX_SMALL_READ_CONTRACT_BYTES,
    HistoricalAnalysisQuery: MAX_SMALL_READ_CONTRACT_BYTES,
    IncidentRCAHistoryQuery: MAX_SMALL_READ_CONTRACT_BYTES,
    AnalysisEvidencePageQuery: MAX_SMALL_READ_CONTRACT_BYTES,
    Phase6HandoffExportQuery: MAX_SMALL_READ_CONTRACT_BYTES,
    Phase6HandoffValidationPins: MAX_SMALL_READ_CONTRACT_BYTES,
    ReadQueryCursor: MAX_CURSOR_JSON_BYTES,
    SupersessionLinkView: MAX_SMALL_READ_CONTRACT_BYTES,
    ConfidenceSemanticsView: MAX_SMALL_READ_CONTRACT_BYTES,
    RCAHypothesisReadView: MAX_READ_VIEW_BYTES,
    RCACandidateSummaryView: MAX_SMALL_READ_CONTRACT_BYTES,
    RCAEvidenceItemView: MAX_EVIDENCE_PAGE_BYTES,
    RCAEvidenceSlice: MAX_EVIDENCE_PAGE_BYTES,
    RCAAnalysisReadView: MAX_READ_VIEW_BYTES,
    RCAHistoryItemView: MAX_SMALL_READ_CONTRACT_BYTES,
    RCAHistoryPage: MAX_HISTORY_PAGE_BYTES,
    RCAEvidencePage: MAX_EVIDENCE_PAGE_BYTES,
}


def serialize_read_contract(value: Contract) -> bytes:
    """Revalidate fresh native read contract and enforce hard byte limits."""
    try:
        cls = type(value)
        if cls not in _READ_LIMITS:
            raise RCAReadInputError("Unsupported RCA read contract type")
        fresh = _fresh(value, cls)
        if isinstance(fresh, RCAAnalysisReadView) and fresh.evidence_slice is not None:
            _canonical_bytes(
                fresh.evidence_slice.model_dump(mode="json"), MAX_EVIDENCE_PAGE_BYTES
            )
        return _canonical_bytes(fresh.model_dump(mode="json"), _READ_LIMITS[cls])
    except RCAReadError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAReadInputError("Invalid RCA read contract") from exc


def deserialize_read_contract(raw: bytes, cls: type[T]) -> T:
    """Bounded structural decode for read contracts (never establishes trust)."""
    try:
        if cls not in _READ_LIMITS or type(raw) is not bytes:  # noqa: E721
            raise RCAReadInputError("Unsupported RCA read wire type")
        limit = _READ_LIMITS[cls]
        payload = _decode_object(raw, limit)
        model = cls.model_validate_json(_canonical_bytes(payload, limit))
        serialize_read_contract(model)
        return model
    except RCAReadError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAReadInputError("Malformed RCA read wire payload") from exc


def validate_read_query(query: T, expected_cls: type[T]) -> T:
    """Validate and detach a pre-SQL query selector contract, raising RCAReadInputError."""
    if expected_cls not in (
        CurrentIncidentRCAQuery,
        ExactRevisionRCAQuery,
        HistoricalAnalysisQuery,
        IncidentRCAHistoryQuery,
        AnalysisEvidencePageQuery,
        Phase6HandoffExportQuery,
    ):
        raise RCAReadInputError("Unsupported RCA read query type")
    if type(query) is not expected_cls:  # noqa: E721
        raise RCAReadInputError(f"Exact {expected_cls.__name__} required")
    try:
        owned = _fresh(query, expected_cls)
        serialize_read_contract(owned)
        return owned
    except RCAReadError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAReadInputError(f"Invalid {expected_cls.__name__}") from exc


__all__ = [
    "DEFAULT_EVIDENCE_PAGE_SIZE",
    "DEFAULT_HISTORY_PAGE_SIZE",
    "EVIDENCE_CURSOR_BINDING_SCHEMA",
    "HISTORY_CURSOR_BINDING_SCHEMA",
    "MAX_CURSOR_ENCODED_BYTES",
    "MAX_CURSOR_JSON_BYTES",
    "MAX_EVIDENCE_PAGE_BYTES",
    "MAX_EVIDENCE_PAGE_SIZE",
    "MAX_HISTORY_PAGE_BYTES",
    "MAX_HISTORY_PAGE_SIZE",
    "MAX_PHASE6_BYTES",
    "MAX_READ_VIEW_BYTES",
    "MAX_SMALL_READ_CONTRACT_BYTES",
    "MIN_EVIDENCE_PAGE_SIZE",
    "MIN_HISTORY_PAGE_SIZE",
    "PHASE6_ELIGIBLE_STATUSES",
    "STORED_TERMINAL_STATUSES",
    "UNTRUSTED_IDENTITY_HEADERS",
    "AnalysisEvidencePageQuery",
    "ConfidenceSemanticsView",
    "CurrentIncidentRCAQuery",
    "EvidenceRoleFilter",
    "EvidenceSourceKind",
    "ExactRevisionRCAQuery",
    "HistoricalAnalysisQuery",
    "IncidentRCAHistoryQuery",
    "PendingAnalysisReason",
    "Phase6HandoffExportQuery",
    "Phase6HandoffIneligibleReason",
    "Phase6HandoffValidationPins",
    "RCAAnalysisReadView",
    "RCACandidateSummaryView",
    "RCAEvidenceItemView",
    "RCAEvidencePage",
    "RCAEvidenceSlice",
    "RCAHistoryItemView",
    "RCAHistoryPage",
    "RCAHypothesisReadView",
    "RCAPhase6HandoffError",
    "RCAPhase6HandoffIneligibleError",
    "RCAPhase6HandoffValidationError",
    "RCAReadAuthorizationError",
    "RCAReadCorruptionError",
    "RCAReadCursorError",
    "RCAReadError",
    "RCAReadInputError",
    "RCAReadLimitError",
    "RCAReadStoreError",
    "RCAReadTenantError",
    "ReadAuthorizationContext",
    "ReadAuthorizationVerifier",
    "ReadCapability",
    "ReadCursorKind",
    "ReadErrorCode",
    "ReadErrorEnvelope",
    "ReadPrincipalKind",
    "ReadQueryCursor",
    "ReadResolutionState",
    "ReadSelectionMode",
    "ReadTrustMechanism",
    "SupersessionLinkView",
    "authorize_read_context",
    "compute_evidence_cursor_binding",
    "compute_history_cursor_binding",
    "decode_and_verify_read_cursor",
    "deserialize_read_contract",
    "encode_read_cursor",
    "evaluate_phase6_handoff_eligibility",
    "project_evidence_page",
    "project_history_item",
    "project_persisted_analysis_to_read_view",
    "reject_untrusted_identity_headers",
    "serialize_read_contract",
    "validate_read_query",
]
