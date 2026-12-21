"""Pure Phase 6 trust-boundary, authority, anti-spoofing, and recommendation validators (Layer 3).

Implements Task 6.2-Y1 (A-VL-01..A-VL-06) per frozen Task 6.2-A1-R1:
1. Top-level pure validation leaf (Layer 3): imports stdlib, pydantic, read-only
   Phase 4/5 trust primitives, `app.knowledge.contracts`, and `app.agents.contracts`;
   zero DB, Milvus, LLM, LangGraph, NeMo, broker, FastAPI, or network imports.
2. Enforces D61-03 anti-spoofing (18 untrusted headers + 7 prefixes), D61-02/D61-05
   pre-I/O fail-closed capability checks, D61-06/D61-07 independent-pin Phase 5
   handoff authentication, D61-09/D61-10 idempotency/reinvestigation conflict rules,
   D61-14 30-incoming / 29-outgoing forbidden authority keys + top-level sentinel
   carve-outs, and D61-11/D61-12 recommendation grounding, citation binding, and
   full-field Phase 5 -> Phase 7 preservation.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import StrictBool

from app.agents.contracts import (
    FORBIDDEN_PHASE6_CAPABILITIES,
    LIMITATION_PHASE6_NOT_ASSESSED_NOT_GRANTED,
    MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS,
    ClaimKind,
    InvestigationCheckpointContract,
    InvestigationLifecycleState,
    InvestigationRecommendationContract,
    InvestigationRequestIdentity,
    InvestigationSemanticIdentity,
    Phase6AuthorityBoundaryError,
    Phase6AuthorizationError,
    Phase6Capability,
    Phase6ClaimValidationError,
    Phase6ConflictError,
    Phase6ConsistencyError,
    Phase6LimitError,
    Phase7InvestigationHandoffContract,
    ReinvestigateRequest,
    ReinvestigationReason,
    StartInvestigationRequest,
    ThreadIdentity,
    TrustedPhase6Principal,
    _FORBIDDEN_AUTHORITY_TEXT_RE as _PHASE6_FORBIDDEN_AUTHORITY_TEXT_RE,
    derive_investigation_id,
    derive_request_id,
    derive_thread_id,
)
from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _decode_object,
    _fresh,
)
from app.knowledge.contracts import KnowledgeChunkContract
from app.rca.config import contains_unsafe_rca_text
from app.rca.handoff import (
    LIMITATION_ZERO_EXECUTION_AUTHORITY,
    _FORBIDDEN_AUTHORITY_KEYS as _PHASE5_FORBIDDEN_AUTHORITY_KEYS,
    _FORBIDDEN_AUTHORITY_TEXT_RE,
    _FORBIDDEN_HTML_SCRIPT_RE,
    validate_phase6_handoff,
)
from app.rca.models import (
    MAX_PHASE6_BYTES,
    AnalysisStatus,
    CanonicalUUID,
    CodeRevision,
    Contract,
    DispositionReason,
    Fingerprint,
    Identifier,
    Phase6RCAHandoff,
    Revision,
)
from app.rca.persistence_contracts import SupersessionReason
from app.rca.read_contracts import (
    Phase6HandoffValidationPins,
    RCAPhase6HandoffValidationError,
    RCAReadLimitError,
    UNTRUSTED_IDENTITY_HEADERS,
    reject_untrusted_identity_headers,
)

__all__ = [
    "PHASE6_UNTRUSTED_IDENTITY_HEADERS",
    "PHASE6_UNTRUSTED_HEADER_PREFIXES",
    "INCOMING_PHASE5_FORBIDDEN_AUTHORITY_KEYS",
    "OUTGOING_PHASE6_FORBIDDEN_AUTHORITY_KEYS",
    "OUTGOING_TOP_LEVEL_SENTINEL_CARVEOUTS",
    "Phase6AuthorizationVerifier",
    "HandoffUncertaintyMode",
    "ValidatedPhase5HandoffAdmission",
    "ReplayOrReinvestigationDisposition",
    "reject_phase6_untrusted_identity_headers",
    "authorize_phase6_principal",
    "validate_phase5_handoff_for_investigation",
    "classify_semantic_identity_diff",
    "validate_idempotency_and_reinvestigation",
    "bind_investigation_request_and_thread",
    "validate_fenced_checkpoint_commit",
    "evaluate_mid_flight_staleness",
    "assert_non_executable_text",
    "validate_outgoing_authority_boundary",
    "validate_recommendation_grounding_and_limitations",
    "validate_phase7_handoff_preservation",
]

# ============================================================================
# FROZEN ANTI-SPOOFING & AUTHORITY CONSTANTS (A-VL-01, A-VL-05)
# ============================================================================

PHASE6_UNTRUSTED_IDENTITY_HEADERS: frozenset[str] = UNTRUSTED_IDENTITY_HEADERS | frozenset(
    {
        "x-capability",
        "x-role",
        "x-scope",
    }
)

PHASE6_UNTRUSTED_HEADER_PREFIXES: tuple[str, ...] = (
    "x-actor",
    "x-capability",
    "x-environment",
    "x-principal",
    "x-role",
    "x-scope",
    "x-tenant",
)

# Exact 30 incoming Phase 5 forbidden authority keys (zero carve-outs)
INCOMING_PHASE5_FORBIDDEN_AUTHORITY_KEYS: frozenset[str] = _PHASE5_FORBIDDEN_AUTHORITY_KEYS

# Exact 29 outgoing Phase 6 forbidden authority keys (28 non-sentinel Phase 5 keys + risk_score)
OUTGOING_PHASE6_FORBIDDEN_AUTHORITY_KEYS: frozenset[str] = (
    _PHASE5_FORBIDDEN_AUTHORITY_KEYS - frozenset({"approval_status", "execution_authority"})
) | frozenset({"risk_score"})

OUTGOING_TOP_LEVEL_SENTINEL_CARVEOUTS: Mapping[str, str] = {
    "approval_status": "NOT_GRANTED",
    "execution_authority": "NONE",
    "risk_assessment_status": "NOT_ASSESSED",
}

_ALLOWED_MANDATORY_NEGATION_LIMITATIONS: frozenset[str] = frozenset(
    {
        LIMITATION_ZERO_EXECUTION_AUTHORITY,
        LIMITATION_PHASE6_NOT_ASSESSED_NOT_GRANTED,
    }
)

Phase6AuthorizationVerifier = Callable[
    [TrustedPhase6Principal, Phase6Capability], bool
]


class HandoffUncertaintyMode(StrEnum):
    COMPLETE_DIAGNOSTIC = "COMPLETE_DIAGNOSTIC"
    DISAMBIGUATING_AMBIGUOUS = "DISAMBIGUATING_AMBIGUOUS"
    INSUFFICIENT_CONTEXT_GATHERING = "INSUFFICIENT_CONTEXT_GATHERING"


class ReplayOrReinvestigationDisposition(StrEnum):
    ADMIT_NEW_INVESTIGATION = "ADMIT_NEW_INVESTIGATION"
    IDEMPOTENT_REPLAY_RETURN_RETAINED = "IDEMPOTENT_REPLAY_RETURN_RETAINED"
    RESUME_EXISTING_UNFINISHED = "RESUME_EXISTING_UNFINISHED"
    ADMIT_DELIBERATE_REINVESTIGATION = "ADMIT_DELIBERATE_REINVESTIGATION"


_ACTIVE_THREAD_STATES: frozenset[InvestigationLifecycleState] = frozenset(
    {
        InvestigationLifecycleState.ADMITTED,
        InvestigationLifecycleState.RUNNING,
    }
)


class ValidatedPhase5HandoffAdmission(Contract):
    """Detached, pin-authenticated Phase 5 handoff admission preserving full provenance."""

    handoff: Phase6RCAHandoff
    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier
    phase5_handoff_id: CanonicalUUID
    phase5_handoff_fingerprint: Fingerprint
    phase5_input_handoff_id: CanonicalUUID
    analysis_id: CanonicalUUID
    incident_id: CanonicalUUID
    incident_revision: Revision
    incident_revision_fingerprint: Fingerprint
    input_handoff_fingerprint: Fingerprint
    analysis_result_fingerprint: Fingerprint
    rca_context_fingerprint: Fingerprint
    rca_policy_fingerprint: Fingerprint
    rca_executed_source_bundle_sha256: Fingerprint
    rca_code_revision: CodeRevision
    phase5_analysis_status: AnalysisStatus
    phase5_abstention_reason: DispositionReason | None
    uncertainty_mode: HandoffUncertaintyMode
    historical_non_current: StrictBool
    stale_against_latest_incident_revision: StrictBool
    superseded_by_analysis_id: CanonicalUUID | None
    supersession_reason: SupersessionReason | None
    authoritative_incident_revision: Revision | None
    mandatory_limitations: tuple[str, ...]


# ============================================================================
# A-VL-01: UNTRUSTED IDENTITY HEADER ANTI-SPOOFING
# ============================================================================


def reject_phase6_untrusted_identity_headers(headers: Mapping[str, str]) -> None:
    """Reject all 18 frozen untrusted headers and 7 header prefixes before any I/O."""
    if not isinstance(headers, Mapping):
        raise Phase6AuthorizationError(
            "Headers must be a mapping", code="UNTRUSTED_IDENTITY_SOURCE"
        )
    for raw_key in headers:
        if type(raw_key) is not str:  # noqa: E721
            raise Phase6AuthorizationError(
                "Non-string header key rejected", code="UNTRUSTED_IDENTITY_SOURCE"
            )
        normalized = raw_key.strip().lower()
        if normalized in PHASE6_UNTRUSTED_IDENTITY_HEADERS or any(
            normalized.startswith(prefix)
            for prefix in PHASE6_UNTRUSTED_HEADER_PREFIXES
        ):
            raise Phase6AuthorizationError(
                f"Untrusted identity/authority header rejected: {raw_key}",
                code="UNTRUSTED_IDENTITY_SOURCE",
            )
    try:
        reject_untrusted_identity_headers(headers)
    except Exception as exc:
        raise Phase6AuthorizationError(
            "Untrusted identity header rejected by Phase 5 baseline guard",
            code="UNTRUSTED_IDENTITY_SOURCE",
        ) from exc


# ============================================================================
# A-VL-02: PRE-I/O PRINCIPAL AUTHORIZATION GATE
# ============================================================================


def authorize_phase6_principal(
    principal: TrustedPhase6Principal,
    *,
    required_capability: Phase6Capability,
    verifier: Phase6AuthorizationVerifier,
) -> TrustedPhase6Principal:
    """Revalidate principal fail-closed, check capability, invoke verifier once, return detached copy."""
    if type(principal) is not TrustedPhase6Principal:
        raise Phase6AuthorizationError(
            "Exact TrustedPhase6Principal required", code="PRINCIPAL_INVALID"
        )
    if type(required_capability) is not Phase6Capability:
        raise Phase6AuthorizationError(
            "Exact Phase6Capability required", code="CAPABILITY_INVALID"
        )
    if required_capability.value in FORBIDDEN_PHASE6_CAPABILITIES:
        raise Phase6AuthorityBoundaryError(
            f"Forbidden Phase 6 capability requested: {required_capability.value}",
            code="FORBIDDEN_PHASE6_CAPABILITY",
        )
    if not callable(verifier):
        raise Phase6AuthorizationError(
            "Callable Phase6AuthorizationVerifier required", code="VERIFIER_INVALID"
        )
    try:
        fresh = _fresh(principal, TrustedPhase6Principal)
    except Exception as exc:
        raise Phase6AuthorizationError(
            "Forged or invalid TrustedPhase6Principal rejected",
            code="PRINCIPAL_INVALID",
        ) from exc

    if not fresh.authorized:
        raise Phase6AuthorizationError(
            "Unauthorized principal rejected before I/O", code="PRINCIPAL_UNAUTHORIZED"
        )
    if required_capability not in fresh.allowed_capabilities:
        raise Phase6AuthorizationError(
            f"Principal lacks required capability {required_capability.value}",
            code="CAPABILITY_DENIED",
        )
    try:
        verified = verifier(fresh, required_capability)
    except Phase6AuthorizationError:
        raise
    except Exception as exc:
        raise Phase6AuthorizationError(
            "Authorization verifier raised an exception (fail-closed)",
            code="VERIFIER_FAILED",
        ) from exc
    if verified is not True:
        raise Phase6AuthorizationError(
            "Authorization verifier denied principal (strict True required)",
            code="VERIFIER_DENIED",
        )
    return _fresh(fresh, TrustedPhase6Principal)


# ============================================================================
# A-VL-05: AUTHORITY BOUNDARY & NON-EXECUTABLE TEXT GUARDS
# ============================================================================


def assert_non_executable_text(
    text: str, *, allow_mandatory_limitation_text: bool = False
) -> str:
    """Reject unsafe, secret-bearing, HTML/script, or executable/approval text."""
    if type(text) is not str or not text or text != text.strip():  # noqa: E721
        raise Phase6AuthorityBoundaryError(
            "Non-empty unpadded string required for text safety validation",
            code="INVALID_TEXT",
        )
    if (
        contains_unsafe_rca_text(text) is not None
        or _FORBIDDEN_HTML_SCRIPT_RE.search(text) is not None
    ):
        raise Phase6AuthorityBoundaryError(
            "Unsafe, secret-bearing, or HTML/script text rejected",
            code="UNSAFE_TEXT",
        )
    if (
        allow_mandatory_limitation_text
        and text in _ALLOWED_MANDATORY_NEGATION_LIMITATIONS
    ):
        return text
    if (
        _FORBIDDEN_AUTHORITY_TEXT_RE.search(text) is not None
        or _PHASE6_FORBIDDEN_AUTHORITY_TEXT_RE.search(text) is not None
    ):
        raise Phase6AuthorityBoundaryError(
            "Executable command, remediation instruction, or approval language rejected",
            code="FORBIDDEN_EXECUTABLE_TEXT",
        )
    return text


def _scan_incoming_forbidden_authority_keys(obj: Any) -> None:
    if isinstance(obj, dict):
        for key, val in obj.items():
            if (
                type(key) is str  # noqa: E721
                and key.strip().lower() in INCOMING_PHASE5_FORBIDDEN_AUTHORITY_KEYS
            ):
                raise Phase6AuthorityBoundaryError(
                    f"Incoming Phase 5 handoff contains forbidden authority key: {key}",
                    code="FORBIDDEN_INCOMING_AUTHORITY_KEY",
                )
            _scan_incoming_forbidden_authority_keys(val)
    elif isinstance(obj, list):
        for item in obj:
            _scan_incoming_forbidden_authority_keys(item)


def validate_outgoing_authority_boundary(payload: Mapping[str, Any]) -> None:
    """Enforce exact 29 outgoing forbidden keys at all depths + top-level Literal sentinel carve-outs."""
    if not isinstance(payload, Mapping):
        raise Phase6AuthorityBoundaryError(
            "Outgoing payload must be a mapping", code="INVALID_PAYLOAD"
        )

    def _walk(node: Any, path: tuple[str, ...]) -> None:
        if isinstance(node, Mapping):
            for key, val in node.items():
                if type(key) is not str:  # noqa: E721
                    raise Phase6AuthorityBoundaryError(
                        "Non-string key rejected in outgoing payload",
                        code="INVALID_PAYLOAD_KEY",
                    )
                lowered = key.strip().lower()
                if lowered in OUTGOING_PHASE6_FORBIDDEN_AUTHORITY_KEYS:
                    raise Phase6AuthorityBoundaryError(
                        f"Outgoing payload contains forbidden authority key '{key}' at path {path}",
                        code="FORBIDDEN_OUTGOING_AUTHORITY_KEY",
                    )
                if lowered in OUTGOING_TOP_LEVEL_SENTINEL_CARVEOUTS:
                    if (
                        path not in ((), ("recommendation",))
                        or type(val) is not str  # noqa: E721
                        or val != OUTGOING_TOP_LEVEL_SENTINEL_CARVEOUTS[lowered]
                    ):
                        raise Phase6AuthorityBoundaryError(
                            f"Sentinel key '{key}' requires exact top-level Literal '{OUTGOING_TOP_LEVEL_SENTINEL_CARVEOUTS[lowered]}'",
                            code="FORBIDDEN_SENTINEL_MUTATION",
                        )
                _walk(val, (*path, lowered))
        elif isinstance(node, (list, tuple)):
            for item in node:
                _walk(item, (*path, "[]"))
        elif type(node) is str:  # noqa: E721
            in_limitations = len(path) >= 2 and path[-2] == "limitations"
            assert_non_executable_text(
                node, allow_mandatory_limitation_text=in_limitations
            )

    _walk(payload, ())


# ============================================================================
# A-VL-03: PHASE 5 DETACHED HANDOFF RECEIVING-BOUNDARY AUTHENTICATION
# ============================================================================


def validate_phase5_handoff_for_investigation(
    raw_handoff: bytes,
    *,
    pins: Phase6HandoffValidationPins,
    principal: TrustedPhase6Principal,
    allow_superseded: bool = False,
) -> ValidatedPhase5HandoffAdmission:
    """Authenticate raw Phase 5 detached handoff bytes strictly against independent server pins (D61-06/07)."""
    if type(raw_handoff) is not bytes:  # noqa: E721
        raise Phase6ConsistencyError(
            "Exact bytes required for Phase 5 handoff validation",
            code="INVALID_WIRE_TYPE",
        )
    if type(pins) is not Phase6HandoffValidationPins:
        raise Phase6ConsistencyError(
            "Independent caller-owned Phase6HandoffValidationPins required",
            code="INVALID_VALIDATION_PINS",
        )
    if type(principal) is not TrustedPhase6Principal:
        raise Phase6AuthorizationError(
            "Exact TrustedPhase6Principal required", code="PRINCIPAL_INVALID"
        )
    if type(allow_superseded) is not bool:  # noqa: E721
        raise Phase6ConsistencyError(
            "Strict bool required for allow_superseded", code="INVALID_FLAG"
        )

    try:
        fresh_pins = _fresh(pins, Phase6HandoffValidationPins)
    except Exception as exc:
        raise Phase6ConsistencyError(
            "Forged or invalid Phase6HandoffValidationPins rejected",
            code="INVALID_VALIDATION_PINS",
        ) from exc

    try:
        fresh_principal = _fresh(principal, TrustedPhase6Principal)
    except Exception as exc:
        raise Phase6AuthorizationError(
            "Forged or invalid TrustedPhase6Principal rejected",
            code="PRINCIPAL_INVALID",
        ) from exc

    if not fresh_principal.authorized:
        raise Phase6AuthorizationError(
            "Unauthorized principal cannot admit Phase 5 handoff",
            code="PRINCIPAL_UNAUTHORIZED",
        )
    if Phase6Capability.INVESTIGATION_START not in fresh_principal.allowed_capabilities:
        raise Phase6AuthorizationError(
            "Principal lacks INVESTIGATION_START capability",
            code="CAPABILITY_DENIED",
        )

    # Independent server principal MUST agree with independent pins on tenant & environment
    if (
        fresh_pins.expected_tenant_id != fresh_principal.trusted_tenant_id
        or fresh_pins.expected_environment != fresh_principal.trusted_environment
    ):
        raise Phase6AuthorizationError(
            "Validation pins tenant/environment conflict with trusted principal scope",
            code="TENANT_SCOPE_MISMATCH",
        )

    # Strict pre-decode 30-key incoming authority scan (zero carve-outs)
    try:
        raw_obj = _decode_object(raw_handoff, MAX_PHASE6_BYTES)
    except BlastRadiusLimitError as exc:
        raise Phase6LimitError(
            "Phase 5 handoff exceeds 8 MiB hard ceiling", code="HANDOFF_LIMIT_EXCEEDED"
        ) from exc
    except Exception as exc:
        raise Phase6ConsistencyError(
            "Malformed JSON object in Phase 5 handoff payload",
            code="STRUCTURAL_DECODE_FAILED",
        ) from exc
    _scan_incoming_forbidden_authority_keys(raw_obj)

    # Delegate full cryptographic identity chain & pin verification to frozen Phase 5 boundary
    try:
        handoff = validate_phase6_handoff(raw_handoff, pins=fresh_pins)
    except RCAReadLimitError as exc:
        raise Phase6LimitError(str(exc), code="HANDOFF_LIMIT_EXCEEDED") from exc
    except RCAPhase6HandoffValidationError as exc:
        if exc.reason in ("FORBIDDEN_EXECUTION_AUTHORITY", "UNSAFE_HANDOFF_TEXT"):
            raise Phase6AuthorityBoundaryError(str(exc), code=exc.reason) from exc
        raise Phase6ConsistencyError(str(exc), code=exc.reason) from exc

    analysis = handoff.analysis
    ident = analysis.identity
    src = analysis.input.source

    # Enforce D61-07 superseded / stale non-current admission policy
    has_superseded_pin = (
        fresh_pins.expected_superseded_by_analysis_id is not None
        or fresh_pins.expected_supersession_reason is not None
    )
    if (fresh_pins.expected_superseded_by_analysis_id is None) != (
        fresh_pins.expected_supersession_reason is None
    ):
        raise Phase6ConsistencyError(
            "Superseded pins must provide paired expected_superseded_by_analysis_id and expected_supersession_reason",
            code="UNPAIRED_SUPERSESSION_PINS",
        )
    if (
        fresh_pins.expected_superseded_by_analysis_id is not None
        and fresh_pins.expected_superseded_by_analysis_id == analysis.analysis_id
    ):
        raise Phase6ConsistencyError(
            "expected_superseded_by_analysis_id cannot equal analysis_id",
            code="SELF_SUPERSESSION_INVALID",
        )
    if (
        fresh_pins.expected_authoritative_incident_revision is not None
        and fresh_pins.expected_authoritative_incident_revision
        < ident.incident_revision
    ):
        raise Phase6ConsistencyError(
            "expected_authoritative_incident_revision cannot precede handoff incident_revision",
            code="INVALID_AUTHORITATIVE_REVISION",
        )
    is_stale = (
        fresh_pins.expected_authoritative_incident_revision is not None
        and fresh_pins.expected_authoritative_incident_revision
        > ident.incident_revision
    )
    has_non_current_limitation = any(
        ("non-current" in lim.lower() or "superseded" in lim.lower())
        for lim in handoff.limitations
    )
    if has_non_current_limitation and not (has_superseded_pin or is_stale):
        raise Phase6ConsistencyError(
            "Handoff carries non-current/superseded limitation without matching non-current pins",
            code="UNDECLARED_NON_CURRENT_HANDOFF",
        )

    historical_non_current = has_superseded_pin or is_stale
    if historical_non_current:
        if not allow_superseded:
            raise Phase6AuthorizationError(
                "Superseded or stale Phase 5 handoff requires explicit allow_superseded=True opt-in",
                code="SUPERSEDED_OPT_IN_REQUIRED",
            )
        if (
            Phase6Capability.INVESTIGATION_START_SUPERSEDED
            not in fresh_principal.allowed_capabilities
        ):
            raise Phase6AuthorizationError(
                "Superseded Phase 5 handoff requires INVESTIGATION_START_SUPERSEDED capability",
                code="CAPABILITY_DENIED",
            )

    uncertainty_map: Mapping[AnalysisStatus, HandoffUncertaintyMode] = {
        AnalysisStatus.COMPLETE: HandoffUncertaintyMode.COMPLETE_DIAGNOSTIC,
        AnalysisStatus.AMBIGUOUS: HandoffUncertaintyMode.DISAMBIGUATING_AMBIGUOUS,
        AnalysisStatus.INSUFFICIENT_CONTEXT: HandoffUncertaintyMode.INSUFFICIENT_CONTEXT_GATHERING,
    }
    uncertainty_mode = uncertainty_map[analysis.status]

    return ValidatedPhase5HandoffAdmission(
        handoff=handoff,
        trusted_tenant_id=fresh_principal.trusted_tenant_id,
        trusted_environment=fresh_principal.trusted_environment,
        phase5_handoff_id=handoff.handoff_id,
        phase5_handoff_fingerprint=handoff.handoff_fingerprint,
        phase5_input_handoff_id=src.handoff_id,
        analysis_id=analysis.analysis_id,
        incident_id=ident.incident_id,
        incident_revision=ident.incident_revision,
        incident_revision_fingerprint=ident.incident_revision_fingerprint,
        input_handoff_fingerprint=ident.handoff_fingerprint,
        analysis_result_fingerprint=analysis.result_fingerprint,
        rca_context_fingerprint=ident.context_fingerprint,
        rca_policy_fingerprint=ident.policy_fingerprint,
        rca_executed_source_bundle_sha256=ident.executed_source_bundle_sha256,
        rca_code_revision=analysis.input.execution.code_revision,
        phase5_analysis_status=analysis.status,
        phase5_abstention_reason=analysis.reason,
        uncertainty_mode=uncertainty_mode,
        historical_non_current=historical_non_current,
        stale_against_latest_incident_revision=is_stale,
        superseded_by_analysis_id=fresh_pins.expected_superseded_by_analysis_id,
        supersession_reason=fresh_pins.expected_supersession_reason,
        authoritative_incident_revision=fresh_pins.expected_authoritative_incident_revision,
        mandatory_limitations=tuple(handoff.limitations),
    )


# ============================================================================
# A-VL-04: IDEMPOTENCY, BINDING, REINVESTIGATION & FENCING VALIDATORS (6.2-I1)
# ============================================================================

_CONTEXT_FIELDS: tuple[str, ...] = (
    "incident_revision",
    "incident_revision_fingerprint",
    "input_handoff_fingerprint",
    "analysis_id",
    "analysis_result_fingerprint",
    "rca_context_fingerprint",
    "phase5_handoff_fingerprint",
)
_CORPUS_FIELDS: tuple[str, ...] = (
    "corpus_generation_id",
    "corpus_manifest_fingerprint",
)
_POLICY_FIELDS: tuple[str, ...] = ("policy_version", "policy_fingerprint")
_PROMPT_FIELDS: tuple[str, ...] = (
    "prompt_template_version",
    "prompt_bundle_fingerprint",
)
_MODEL_FIELDS: tuple[str, ...] = (
    "model_provider",
    "model_id",
    "model_params_fingerprint",
)


def classify_semantic_identity_diff(
    prior: InvestigationSemanticIdentity,
    incoming: InvestigationSemanticIdentity,
) -> frozenset[ReinvestigationReason]:
    """Classify exact semantic differences between two identities for the same incident (D61-10)."""
    if (
        type(prior) is not InvestigationSemanticIdentity
        or type(incoming) is not InvestigationSemanticIdentity
    ):
        raise Phase6ConsistencyError("Exact InvestigationSemanticIdentity pair required")
    p = _fresh(prior, InvestigationSemanticIdentity)
    inc = _fresh(incoming, InvestigationSemanticIdentity)
    if p.tenant_id != inc.tenant_id or p.environment != inc.environment:
        raise Phase6AuthorizationError(
            "Cannot compare semantic identities across different tenant/environment scopes",
            code="TENANT_SCOPE_MISMATCH",
        )
    if p.incident_id != inc.incident_id:
        raise Phase6ConsistencyError(
            "Existing investigation belongs to a different incident_id",
            code="EXISTING_INVESTIGATION_INCIDENT_MISMATCH",
        )

    reasons: set[ReinvestigationReason] = set()
    if any(getattr(p, f) != getattr(inc, f) for f in _CONTEXT_FIELDS):
        reasons.add(ReinvestigationReason.CHANGED_CONTEXT)
    if any(getattr(p, f) != getattr(inc, f) for f in _CORPUS_FIELDS):
        reasons.add(ReinvestigationReason.CHANGED_CORPUS_GENERATION)
    if any(getattr(p, f) != getattr(inc, f) for f in _POLICY_FIELDS):
        reasons.add(ReinvestigationReason.CHANGED_POLICY)
    if any(getattr(p, f) != getattr(inc, f) for f in _PROMPT_FIELDS):
        reasons.add(ReinvestigationReason.CHANGED_PROMPT)
    if any(getattr(p, f) != getattr(inc, f) for f in _MODEL_FIELDS):
        reasons.add(ReinvestigationReason.CHANGED_MODEL)
    if (
        inc.reanalysis_discriminator is not None
        and inc.reanalysis_discriminator != p.reanalysis_discriminator
    ):
        reasons.add(ReinvestigationReason.EXPLICIT_REANALYSIS_DISCRIMINATOR)
    return frozenset(reasons)


def validate_idempotency_and_reinvestigation(
    incoming_identity: InvestigationSemanticIdentity,
    *,
    idempotency_key: str,
    incoming_payload_fingerprint: str,
    principal: TrustedPhase6Principal,
    existing_request_for_key: InvestigationRequestIdentity | None,
    existing_investigation_for_incident: InvestigationSemanticIdentity | None,
    explicit_reinvestigate: bool = False,
    reinvestigation_reason: ReinvestigationReason | None = None,
    existing_thread_state: InvestigationLifecycleState | None = None,
) -> ReplayOrReinvestigationDisposition:
    """Resolve same-input replay/resume vs deliberate reinvestigation vs idempotency conflict (D61-09/10)."""
    if type(incoming_identity) is not InvestigationSemanticIdentity:
        raise Phase6ConsistencyError("Exact InvestigationSemanticIdentity required")
    if type(principal) is not TrustedPhase6Principal:
        raise Phase6AuthorizationError("Exact TrustedPhase6Principal required")
    if type(idempotency_key) is not str or not idempotency_key:  # noqa: E721
        raise Phase6ConsistencyError("Non-empty idempotency_key required")
    if (
        type(incoming_payload_fingerprint) is not str  # noqa: E721
        or len(incoming_payload_fingerprint) != 64
        or any(c not in "0123456789abcdef" for c in incoming_payload_fingerprint)
    ):
        raise Phase6ConsistencyError("64-char lowercase hex incoming_payload_fingerprint required")
    if type(explicit_reinvestigate) is not bool:  # noqa: E721
        raise Phase6ConsistencyError("Strict bool required for explicit_reinvestigate")
    if (
        existing_thread_state is not None
        and type(existing_thread_state) is not InvestigationLifecycleState
    ):
        raise Phase6ConsistencyError("Exact InvestigationLifecycleState required")

    sem = _fresh(incoming_identity, InvestigationSemanticIdentity)
    fresh_principal = _fresh(principal, TrustedPhase6Principal)
    if not fresh_principal.authorized:
        raise Phase6AuthorizationError(
            "Unauthorized principal rejected", code="PRINCIPAL_UNAUTHORIZED"
        )
    if (
        sem.tenant_id != fresh_principal.trusted_tenant_id
        or sem.environment != fresh_principal.trusted_environment
    ):
        raise Phase6AuthorizationError(
            "Semantic identity scope mismatches trusted principal",
            code="TENANT_SCOPE_MISMATCH",
        )

    incoming_id = derive_investigation_id(sem)
    incoming_tid = derive_thread_id(sem.tenant_id, incoming_id)
    replay_disposition = (
        ReplayOrReinvestigationDisposition.RESUME_EXISTING_UNFINISHED
        if existing_thread_state in _ACTIVE_THREAD_STATES
        else ReplayOrReinvestigationDisposition.IDEMPOTENT_REPLAY_RETURN_RETAINED
    )

    if existing_request_for_key is not None:
        existing_req = _fresh(existing_request_for_key, InvestigationRequestIdentity)
        if (
            existing_req.tenant_id != sem.tenant_id
            or existing_req.environment != sem.environment
            or existing_req.idempotency_key != idempotency_key
        ):
            raise Phase6ConsistencyError(
                "Existing request record mismatches idempotency scope"
            )
        if (
            existing_req.request_payload_fingerprint != incoming_payload_fingerprint
            or existing_req.bound_investigation_id != incoming_id
            or existing_req.bound_thread_id != incoming_tid
        ):
            raise Phase6ConflictError(
                "Idempotency key already bound to a conflicting request payload or investigation/thread",
                code="REQUEST_IDENTITY_CONFLICT",
            )
        return replay_disposition

    if existing_investigation_for_incident is not None:
        existing_sem = _fresh(
            existing_investigation_for_incident, InvestigationSemanticIdentity
        )
        changed_reasons = classify_semantic_identity_diff(existing_sem, sem)
        existing_id = derive_investigation_id(existing_sem)
        if incoming_id == existing_id:
            if explicit_reinvestigate:
                raise Phase6ConflictError(
                    "Deliberate reinvestigation requires changed semantic inputs or explicit reanalysis_discriminator",
                    code="REINVESTIGATION_IDENTITY_UNCHANGED",
                )
            return replay_disposition

        # Semantic identity changed -> requires explicit reinvestigation authorization + matching reason
        if not explicit_reinvestigate or reinvestigation_reason is None:
            raise Phase6ConflictError(
                "Changed semantic inputs require explicit_reinvestigate=True and reinvestigation_reason",
                code="EXPLICIT_REINVESTIGATION_REQUIRED",
            )
        if (
            Phase6Capability.INVESTIGATION_REINVESTIGATE
            not in fresh_principal.allowed_capabilities
        ):
            raise Phase6AuthorizationError(
                "Principal lacks INVESTIGATION_REINVESTIGATE capability",
                code="CAPABILITY_DENIED",
            )
        if (
            reinvestigation_reason
            == ReinvestigationReason.EXPLICIT_REANALYSIS_DISCRIMINATOR
            and (
                sem.reanalysis_discriminator is None
                or sem.reanalysis_discriminator == existing_sem.reanalysis_discriminator
            )
        ):
            raise Phase6ConflictError(
                "EXPLICIT_REANALYSIS_DISCRIMINATOR requires a fresh non-null reanalysis_discriminator",
                code="MISSING_REANALYSIS_DISCRIMINATOR",
            )
        if reinvestigation_reason not in changed_reasons:
            raise Phase6ConflictError(
                f"Declared reinvestigation_reason '{reinvestigation_reason.value}' does not match actual changed semantic factors {sorted(r.value for r in changed_reasons)}",
                code="REINVESTIGATION_REASON_MISMATCH",
            )
        if (
            ReinvestigationReason.CHANGED_MODEL in changed_reasons
            and reinvestigation_reason != ReinvestigationReason.CHANGED_MODEL
        ):
            raise Phase6ConflictError(
                "Model or provider switch cannot occur silently under a non-CHANGED_MODEL reinvestigation reason",
                code="MODEL_PROVENANCE_MISMATCH",
            )
        return ReplayOrReinvestigationDisposition.ADMIT_DELIBERATE_REINVESTIGATION

    if explicit_reinvestigate:
        if reinvestigation_reason is None:
            raise Phase6ConsistencyError(
                "explicit_reinvestigate=True requires reinvestigation_reason"
            )
        if (
            Phase6Capability.INVESTIGATION_REINVESTIGATE
            not in fresh_principal.allowed_capabilities
        ):
            raise Phase6AuthorizationError(
                "Principal lacks INVESTIGATION_REINVESTIGATE capability",
                code="CAPABILITY_DENIED",
            )
        if (
            reinvestigation_reason
            == ReinvestigationReason.EXPLICIT_REANALYSIS_DISCRIMINATOR
            and sem.reanalysis_discriminator is None
        ):
            raise Phase6ConflictError(
                "EXPLICIT_REANALYSIS_DISCRIMINATOR requires a non-null reanalysis_discriminator",
                code="MISSING_REANALYSIS_DISCRIMINATOR",
            )
        return ReplayOrReinvestigationDisposition.ADMIT_DELIBERATE_REINVESTIGATION

    if Phase6Capability.INVESTIGATION_START not in fresh_principal.allowed_capabilities:
        raise Phase6AuthorizationError(
            "Principal lacks INVESTIGATION_START capability",
            code="CAPABILITY_DENIED",
        )
    return ReplayOrReinvestigationDisposition.ADMIT_NEW_INVESTIGATION


def bind_investigation_request_and_thread(
    request: StartInvestigationRequest | ReinvestigateRequest,
    *,
    admission: ValidatedPhase5HandoffAdmission,
    principal: TrustedPhase6Principal,
    semantic_identity: InvestigationSemanticIdentity,
) -> tuple[InvestigationRequestIdentity, ThreadIdentity]:
    """Bind validated start/reinvestigate request, Phase 5 admission, and 20-field semantic identity to canonical IDs."""
    if type(request) not in (StartInvestigationRequest, ReinvestigateRequest):
        raise Phase6ConsistencyError(
            "StartInvestigationRequest or ReinvestigateRequest required"
        )
    if type(admission) is not ValidatedPhase5HandoffAdmission:
        raise Phase6ConsistencyError("Exact ValidatedPhase5HandoffAdmission required")
    if type(principal) is not TrustedPhase6Principal:
        raise Phase6AuthorizationError("Exact TrustedPhase6Principal required")
    if type(semantic_identity) is not InvestigationSemanticIdentity:
        raise Phase6ConsistencyError("Exact InvestigationSemanticIdentity required")

    req = _fresh(request, type(request))
    adm = _fresh(admission, ValidatedPhase5HandoffAdmission)
    fresh_principal = _fresh(principal, TrustedPhase6Principal)
    sem = _fresh(semantic_identity, InvestigationSemanticIdentity)

    if not fresh_principal.authorized:
        raise Phase6AuthorizationError(
            "Unauthorized principal cannot bind investigation",
            code="PRINCIPAL_UNAUTHORIZED",
        )
    if (
        sem.tenant_id != fresh_principal.trusted_tenant_id
        or sem.environment != fresh_principal.trusted_environment
        or adm.trusted_tenant_id != fresh_principal.trusted_tenant_id
        or adm.trusted_environment != fresh_principal.trusted_environment
    ):
        raise Phase6AuthorizationError(
            "Principal, admission, and semantic identity scopes must match",
            code="TENANT_SCOPE_MISMATCH",
        )

    # Verify semantic_identity binds faithfully to authenticated Phase 5 admission
    if (
        sem.incident_id != adm.incident_id
        or sem.incident_revision != adm.incident_revision
        or sem.incident_revision_fingerprint != adm.incident_revision_fingerprint
        or sem.input_handoff_fingerprint != adm.input_handoff_fingerprint
        or sem.analysis_id != adm.analysis_id
        or sem.analysis_result_fingerprint != adm.analysis_result_fingerprint
        or sem.rca_context_fingerprint != adm.rca_context_fingerprint
        or sem.phase5_handoff_fingerprint != adm.phase5_handoff_fingerprint
    ):
        raise Phase6ConsistencyError(
            "InvestigationSemanticIdentity diverges from authenticated Phase 5 admission",
            code="ADMISSION_SEMANTIC_MISMATCH",
        )

    # Verify request target selector & pinned corpus/policy/prompt/model match semantic_identity
    if req.incident_id is not None and req.incident_id != sem.incident_id:
        raise Phase6ConsistencyError(
            "Request incident_id mismatches semantic_identity",
            code="REQUEST_TARGET_MISMATCH",
        )
    if req.analysis_id is not None and req.analysis_id != sem.analysis_id:
        raise Phase6ConsistencyError(
            "Request analysis_id mismatches semantic_identity",
            code="REQUEST_TARGET_MISMATCH",
        )
    if adm.historical_non_current:
        if not req.allow_superseded:
            raise Phase6AuthorizationError(
                "Historical non-current admission requires request allow_superseded=True",
                code="SUPERSEDED_OPT_IN_REQUIRED",
            )
        if (
            Phase6Capability.INVESTIGATION_START_SUPERSEDED
            not in fresh_principal.allowed_capabilities
        ):
            raise Phase6AuthorizationError(
                "Historical non-current admission requires INVESTIGATION_START_SUPERSEDED capability",
                code="CAPABILITY_DENIED",
            )
    if (
        req.corpus_generation_id != sem.corpus_generation_id
        or req.corpus_manifest_fingerprint != sem.corpus_manifest_fingerprint
        or req.policy_version != sem.policy_version
        or req.policy_fingerprint != sem.policy_fingerprint
        or req.prompt_template_version != sem.prompt_template_version
        or req.prompt_bundle_fingerprint != sem.prompt_bundle_fingerprint
        or req.model_provider != sem.model_provider
        or req.model_id != sem.model_id
        or req.model_params_fingerprint != sem.model_params_fingerprint
    ):
        raise Phase6ConsistencyError(
            "Request corpus/policy/prompt/model pins conflict with semantic_identity",
            code="REQUEST_SEMANTIC_MISMATCH",
        )

    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(sem.tenant_id, inv_id)
    rid = derive_request_id(sem.tenant_id, sem.environment, req.idempotency_key)

    supersedes_id: UUID | None = None
    reinv_reason: ReinvestigationReason | None = None
    if isinstance(req, ReinvestigateRequest):
        if (
            Phase6Capability.INVESTIGATION_REINVESTIGATE
            not in fresh_principal.allowed_capabilities
        ):
            raise Phase6AuthorizationError(
                "ReinvestigateRequest requires INVESTIGATION_REINVESTIGATE capability",
                code="CAPABILITY_DENIED",
            )
        if req.reanalysis_discriminator != sem.reanalysis_discriminator:
            raise Phase6ConsistencyError(
                "ReinvestigateRequest reanalysis_discriminator mismatches semantic_identity",
                code="REQUEST_SEMANTIC_MISMATCH",
            )
        if req.supersedes_investigation_id == inv_id:
            raise Phase6ConflictError(
                "Reinvestigation must produce a distinct investigation_id from supersedes_investigation_id",
                code="REINVESTIGATION_IDENTITY_UNCHANGED",
            )
        supersedes_id = req.supersedes_investigation_id
        reinv_reason = req.reinvestigation_reason
    else:
        if (
            Phase6Capability.INVESTIGATION_START
            not in fresh_principal.allowed_capabilities
        ):
            raise Phase6AuthorizationError(
                "StartInvestigationRequest requires INVESTIGATION_START capability",
                code="CAPABILITY_DENIED",
            )
        if sem.reanalysis_discriminator is not None:
            raise Phase6ConsistencyError(
                "StartInvestigationRequest forbids non-null reanalysis_discriminator",
                code="UNEXPECTED_REANALYSIS_DISCRIMINATOR",
            )

    req_identity = InvestigationRequestIdentity(
        request_id=rid,
        tenant_id=sem.tenant_id,
        environment=sem.environment,
        idempotency_key=req.idempotency_key,
        request_payload_fingerprint=req.request_payload_fingerprint,
        principal_id=fresh_principal.principal_id,
        authorization_ref=fresh_principal.authorization_ref,
        bound_investigation_id=inv_id,
        bound_thread_id=tid,
    )
    thread_identity = ThreadIdentity(
        thread_id=tid,
        tenant_id=sem.tenant_id,
        environment=sem.environment,
        investigation_id=inv_id,
        incident_id=sem.incident_id,
        incident_revision=sem.incident_revision,
        analysis_id=sem.analysis_id,
        state_revision=1,
        lifecycle_state=InvestigationLifecycleState.ADMITTED,
        historical_non_current=adm.historical_non_current,
        supersedes_investigation_id=supersedes_id,
        reinvestigation_reason=reinv_reason,
    )
    return req_identity, thread_identity


def validate_fenced_checkpoint_commit(
    current_thread: ThreadIdentity,
    *,
    active_claim_token: UUID,
    attempt_claim_token: UUID,
    expected_state_revision: int,
    next_checkpoint: InvestigationCheckpointContract,
) -> None:
    """Enforce claim_token + state_revision lease fencing so stale writers reject fail-closed (FIX-ID-02)."""
    if type(current_thread) is not ThreadIdentity:
        raise Phase6ConsistencyError("Exact ThreadIdentity required")
    if type(next_checkpoint) is not InvestigationCheckpointContract:
        raise Phase6ConsistencyError("Exact InvestigationCheckpointContract required")
    if type(active_claim_token) is not UUID or type(attempt_claim_token) is not UUID:
        raise Phase6ConsistencyError("Strict UUID claim tokens required")
    if type(expected_state_revision) is not int:  # noqa: E721
        raise Phase6ConsistencyError("Strict int expected_state_revision required")

    thr = _fresh(current_thread, ThreadIdentity)
    chk = _fresh(next_checkpoint, InvestigationCheckpointContract)

    if thr.lifecycle_state not in _ACTIVE_THREAD_STATES:
        raise Phase6ConflictError(
            f"Cannot commit checkpoint onto terminal thread state {thr.lifecycle_state.value}",
            code="THREAD_ALREADY_TERMINAL",
        )
    if (
        attempt_claim_token != active_claim_token
        or expected_state_revision != thr.state_revision
        or chk.state_revision != thr.state_revision + 1
    ):
        raise Phase6ConflictError(
            "Stale claim_token or state_revision rejected by lease fence",
            code="FENCED_STALE_WRITER_REJECTED",
        )
    if (
        chk.thread_id != thr.thread_id
        or chk.investigation_id != thr.investigation_id
        or chk.tenant_id != thr.tenant_id
        or chk.environment != thr.environment
        or chk.historical_non_current != thr.historical_non_current
    ):
        raise Phase6ConsistencyError(
            "Next checkpoint thread/investigation/scope or historical_non_current mismatches thread",
            code="CHECKPOINT_THREAD_MISMATCH",
        )
    if chk.lifecycle_state in _ACTIVE_THREAD_STATES and chk.claim_token != active_claim_token:
        raise Phase6ConflictError(
            "Active next checkpoint claim_token does not match active lease holder",
            code="FENCED_STALE_WRITER_REJECTED",
        )


def evaluate_mid_flight_staleness(
    thread: ThreadIdentity,
    *,
    latest_authoritative_incident_revision: int,
) -> bool:
    """Evaluate read/export staleness when incident advances mid-flight without mutating pinned thread."""
    if type(thread) is not ThreadIdentity:
        raise Phase6ConsistencyError("Exact ThreadIdentity required")
    if (
        type(latest_authoritative_incident_revision) is not int  # noqa: E721
        or latest_authoritative_incident_revision < 1
    ):
        raise Phase6ConsistencyError("Positive strict int revision required")
    thr = _fresh(thread, ThreadIdentity)
    if latest_authoritative_incident_revision < thr.incident_revision:
        raise Phase6ConsistencyError(
            "Authoritative incident revision cannot precede pinned thread incident_revision",
            code="INVALID_AUTHORITATIVE_REVISION",
        )
    return latest_authoritative_incident_revision > thr.incident_revision


# ============================================================================
# A-VL-06: RECOMMENDATION GROUNDING, CITATION BINDING & PHASE 7 PRESERVATION
# ============================================================================


def validate_recommendation_grounding_and_limitations(
    recommendation: InvestigationRecommendationContract,
    *,
    phase5_handoff: Phase6RCAHandoff,
    verified_tier1_ref_ids: frozenset[str],
    verified_tier2_chunks: Mapping[UUID, KnowledgeChunkContract],
    expected_historical_non_current: bool,
) -> None:
    """Verify recommendation lineage, limitations, Tier 1/Tier 2 grounding, and zero execution authority."""
    if type(recommendation) is not InvestigationRecommendationContract:
        raise Phase6ClaimValidationError("Exact InvestigationRecommendationContract required")
    if type(phase5_handoff) is not Phase6RCAHandoff:
        raise Phase6ClaimValidationError("Exact Phase6RCAHandoff required")
    if type(expected_historical_non_current) is not bool:  # noqa: E721
        raise Phase6ClaimValidationError("Strict bool required for expected_historical_non_current")

    rec = _fresh(recommendation, InvestigationRecommendationContract)
    p5 = _fresh(phase5_handoff, Phase6RCAHandoff)
    ident = p5.analysis.identity

    # 1. Exact lineage binding to authenticated Phase 5 handoff
    if (
        rec.tenant_id != ident.tenant_id
        or rec.environment != ident.environment
        or rec.incident_id != ident.incident_id
        or rec.incident_revision != ident.incident_revision
        or rec.analysis_id != p5.analysis.analysis_id
    ):
        raise Phase6ClaimValidationError(
            "Recommendation tenant, environment, incident, revision, or analysis_id conflicts with authenticated Phase 5 handoff",
            code="LINEAGE_MISMATCH",
        )

    # 2. Non-current flag preservation (FIX-REV-02-NEG)
    if rec.historical_non_current != expected_historical_non_current:
        raise Phase6ClaimValidationError(
            "Recommendation historical_non_current conflicts with expected_historical_non_current",
            code="NON_CURRENT_MUTATION",
        )

    # 3. Verbatim mandatory Phase 5 + Phase 6 limitations preservation
    required_limitations = (
        set(p5.limitations)
        | set(MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS)
    )
    if not required_limitations.issubset(set(rec.limitations)):
        raise Phase6ClaimValidationError(
            "Recommendation dropped one or more mandatory Phase 5/6 limitations",
            code="MISSING_MANDATORY_LIMITATIONS",
        )

    # 4. Hypothesis links must bind to retained Phase 5 candidate IDs
    valid_candidate_ids = {
        c.candidate_id for c in p5.analysis.candidates
    } | {h.candidate_id for h in p5.analysis.hypotheses}
    for link_id in rec.hypothesis_links:
        if link_id not in valid_candidate_ids:
            raise Phase6ClaimValidationError(
                f"Recommendation hypothesis_link {link_id} does not exist in authenticated Phase 5 handoff",
                code="UNKNOWN_HYPOTHESIS_LINK",
            )

    # 5. Every Tier 1 evidence reference must belong to verified_tier1_ref_ids
    all_tier1_refs = (
        set(rec.observed_current_evidence_refs)
        | set(rec.contradictory_evidence_refs)
    )
    for claim in rec.claims:
        all_tier1_refs.update(claim.supporting_tier1_refs)
        all_tier1_refs.update(claim.contradictory_tier1_refs)
    for alt in rec.competing_alternatives:
        all_tier1_refs.update(alt.supporting_tier1_refs)
        all_tier1_refs.update(alt.contradictory_tier1_refs)

    unverified_tier1 = all_tier1_refs - verified_tier1_ref_ids
    if unverified_tier1:
        raise Phase6ClaimValidationError(
            f"Recommendation references unverified or altered Tier 1 evidence refs: {sorted(unverified_tier1)}",
            code="UNVERIFIED_TIER1_EVIDENCE",
        )

    # 6. Every Tier 2 citation must resolve to a verified KnowledgeChunkContract with exact hash/span/excerpt
    for cit in rec.historical_citations:
        chunk = verified_tier2_chunks.get(cit.chunk_id)
        if chunk is None:
            raise Phase6ClaimValidationError(
                f"Historical citation chunk_id {cit.chunk_id} not found in verified_tier2_chunks",
                code="UNVERIFIED_TIER2_CITATION",
            )
        verified_chunk = _fresh(chunk, KnowledgeChunkContract)
        if (
            cit.tenant_id != verified_chunk.tenant_id
            or cit.source_id != verified_chunk.source_id
            or cit.document_revision_id != verified_chunk.document_revision_id
            or cit.chunk_id != verified_chunk.chunk_id
            or cit.chunk_text_sha256 != verified_chunk.chunk_text_sha256
            or cit.char_start != verified_chunk.char_start
            or cit.char_end != verified_chunk.char_end
            or cit.section_path != verified_chunk.section_path
        ):
            raise Phase6ClaimValidationError(
                "Historical citation provenance/hash/span conflicts with verified KnowledgeChunkContract",
                code="CITATION_PROVENANCE_MISMATCH",
            )
        if cit.excerpt not in verified_chunk.chunk_text:
            raise Phase6ClaimValidationError(
                "Historical citation excerpt is not an exact substring of verified chunk_text",
                code="CITATION_EXCERPT_MISMATCH",
            )

    # 7. Epistemic precedence: historical analogies cannot override INSUFFICIENT_CONTEXT without Tier 1 facts
    has_verified_diagnostic_fact = any(
        c.claim_kind == ClaimKind.DIAGNOSTIC_FACT
        and bool(c.supporting_tier1_refs)
        and set(c.supporting_tier1_refs).issubset(verified_tier1_ref_ids)
        for c in rec.claims
    )
    if (
        p5.analysis.status == AnalysisStatus.INSUFFICIENT_CONTEXT
        and rec.outcome_state == "WAITING_FOR_PHASE7"
        and not has_verified_diagnostic_fact
    ):
        raise Phase6ClaimValidationError(
            "INSUFFICIENT_CONTEXT cannot advance to WAITING_FOR_PHASE7 without verified Tier 1 DIAGNOSTIC_FACT support",
            code="EPISTEMIC_INVERSION",
        )

    # 8. Outgoing authority boundary check (29 forbidden keys + exact top-level sentinels + non-executable text)
    validate_outgoing_authority_boundary(rec.model_dump(mode="json"))


def validate_phase7_handoff_preservation(
    handoff: Phase7InvestigationHandoffContract,
    *,
    admission: ValidatedPhase5HandoffAdmission,
    verified_tier1_ref_ids: frozenset[str],
    verified_tier2_chunks: Mapping[UUID, KnowledgeChunkContract],
) -> None:
    """Verify detached Phase 7 handoff preserves every Phase 5 field, limitation, and authority sentinel."""
    if type(handoff) is not Phase7InvestigationHandoffContract:
        raise Phase6ConsistencyError("Exact Phase7InvestigationHandoffContract required")
    if type(admission) is not ValidatedPhase5HandoffAdmission:
        raise Phase6ConsistencyError("Exact ValidatedPhase5HandoffAdmission required")

    h = _fresh(handoff, Phase7InvestigationHandoffContract)
    adm = _fresh(admission, ValidatedPhase5HandoffAdmission)
    sem = h.semantic_identity

    if (
        sem.tenant_id != adm.trusted_tenant_id
        or sem.environment != adm.trusted_environment
        or sem.incident_id != adm.incident_id
        or sem.incident_revision != adm.incident_revision
        or sem.incident_revision_fingerprint != adm.incident_revision_fingerprint
        or sem.input_handoff_fingerprint != adm.input_handoff_fingerprint
        or sem.analysis_id != adm.analysis_id
        or sem.analysis_result_fingerprint != adm.analysis_result_fingerprint
        or sem.rca_context_fingerprint != adm.rca_context_fingerprint
        or sem.phase5_handoff_fingerprint != adm.phase5_handoff_fingerprint
        or h.phase5_handoff_id != adm.phase5_handoff_id
        or h.phase5_input_handoff_id != adm.phase5_input_handoff_id
        or h.rca_policy_fingerprint != adm.rca_policy_fingerprint
        or h.rca_executed_source_bundle_sha256 != adm.rca_executed_source_bundle_sha256
        or h.rca_code_revision != adm.rca_code_revision
        or h.phase5_analysis_status != adm.phase5_analysis_status
        or h.phase5_abstention_reason != adm.phase5_abstention_reason
        or h.historical_non_current != adm.historical_non_current
        or h.stale_against_latest_incident_revision
        != adm.stale_against_latest_incident_revision
        or h.superseded_by_analysis_id != adm.superseded_by_analysis_id
        or h.supersession_reason != adm.supersession_reason
    ):
        raise Phase6ConsistencyError(
            "Phase 7 handoff altered one or more retained Phase 5 provenance, config, code, abstention, or supersession fields",
            code="PHASE5_PRESERVATION_MISMATCH",
        )

    if not set(adm.mandatory_limitations).issubset(set(h.limitations)):
        raise Phase6ConsistencyError(
            "Phase 7 handoff dropped mandatory Phase 5 limitations",
            code="MISSING_MANDATORY_LIMITATIONS",
        )

    validate_recommendation_grounding_and_limitations(
        h.recommendation,
        phase5_handoff=adm.handoff,
        verified_tier1_ref_ids=verified_tier1_ref_ids,
        verified_tier2_chunks=verified_tier2_chunks,
        expected_historical_non_current=adm.historical_non_current,
    )
    validate_outgoing_authority_boundary(h.model_dump(mode="json"))
