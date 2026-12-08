"""Pure detached Phase 6 RCA handoff adapter, limitation synthesizer, and trust boundary.

Implements Task 5.10-H1 against approved Task 5.10-A1-R1 (`D510-17`, `D510-18`,
`D510-19`, `BLOCKING-03`) using the frozen ``Phase6RCAHandoff`` contract and
canonical codecs from Task 5.2:
1. Pure contract & trust layer: zero SQLAlchemy imports, zero DB calls, zero
   mounted HTTP routes, zero Phase 6 consumer/RAG/Milvus/LangGraph activation.
2. Uses the complete validated retained ``RCAAnalysis`` result (never an
   incomplete evidence slice or summary view) and detaches every output from
   persistence or caller objects (zero mutation).
3. Enforces exact eligibility (`COMPLETE`, `AMBIGUOUS`, `INSUFFICIENT_CONTEXT`
   with zero `failures`; denies absent, pending, `PARTIAL_FAILURE`, `FAILED`,
   `SUPERSEDED`, and non-current analyses unless explicitly opted-in via
   ``allow_superseded=True`` with mandatory non-current provenance notice).
4. Synthesizes deterministic mandatory limitations (4 unconditional baseline
   items + conditional `NO_RETAINED_EVIDENCE_SIGNAL_LINK` + status-specific
   notices + non-current notices) and strictly forbids credentials, tool
   commands, approval grants, remediation instructions, or execution authority.
5. Separates structural decode (``decode_phase6_handoff_structural``) from
   independent-pin receiving trust validation (``validate_phase6_handoff``).
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import Field, TypeAdapter, model_validator

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _decode_object,
    _fresh,
)
from app.rca.config import contains_unsafe_rca_text
from app.rca.errors import RCALimitError
from app.rca.identity import (
    compute_context_fingerprint,
    compute_phase6_fingerprint,
    compute_result_fingerprint,
    derive_analysis_id,
    derive_phase6_handoff_id,
)
from app.rca.models import (
    MAX_PHASE6_BYTES,
    AnalysisStatus,
    CanonicalUUID,
    Contract,
    Identifier,
    Phase6RCAHandoff,
    RCAAnalysis,
    Revision,
    Text,
)
from app.rca.persistence_contracts import SupersessionReason
from app.rca.read_contracts import (
    PHASE6_ELIGIBLE_STATUSES,
    Phase6HandoffIneligibleReason,
    Phase6HandoffValidationPins,
    RCAPhase6HandoffError,
    RCAPhase6HandoffIneligibleError,
    RCAPhase6HandoffValidationError,
    RCAReadLimitError,
    ReadResolutionState,
)
from app.rca.serialization import (
    deserialize_rca_contract,
    serialize_rca_contract,
)

# ============================================================================
# FROZEN MANDATORY PHASE 6 LIMITATION CATALOG (D510-18 / BLOCKING-03)
# ============================================================================

LIMITATION_CONFIDENCE_UNCALIBRATED: str = (
    "Confidence is HEURISTIC_UNCALIBRATED (score/100), not calibrated probability."
)
LIMITATION_VALIDATION_NON_CAUSAL: str = (
    "Validation status is EVIDENCE_CHECKED; graph reachability and temporal precedence "
    "do not prove causation."
)
LIMITATION_AFFECTED_SCOPE_POTENTIAL: str = (
    "Affected services denote POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT."
)
LIMITATION_ZERO_EXECUTION_AUTHORITY: str = (
    "Read-only diagnostic handoff: carries zero tool-execution, approval, or "
    "remediation authority."
)
NO_SIGNAL_ATTRIBUTION_LIMITATION: str = (
    "Signal attribution is unavailable (NO_RETAINED_EVIDENCE_SIGNAL_LINK)."
)

BASELINE_PHASE6_LIMITATIONS: tuple[str, ...] = tuple(
    sorted(
        (
            LIMITATION_CONFIDENCE_UNCALIBRATED,
            LIMITATION_VALIDATION_NON_CAUSAL,
            LIMITATION_AFFECTED_SCOPE_POTENTIAL,
            LIMITATION_ZERO_EXECUTION_AUTHORITY,
        )
    )
)

_IDENTIFIER_ADAPTER: TypeAdapter[str] = TypeAdapter(Identifier)
_TEXT_ADAPTER: TypeAdapter[str] = TypeAdapter(Text)

_FORBIDDEN_AUTHORITY_KEYS: frozenset[str] = frozenset(
    {
        "action",
        "actions",
        "approval",
        "approval_grant",
        "approval_id",
        "approval_status",
        "approval_token",
        "approve",
        "approved",
        "auto_remediate",
        "command",
        "commands",
        "credential",
        "credentials",
        "exec",
        "execute",
        "execute_command",
        "execution_authority",
        "remediate",
        "remediation",
        "remediation_action",
        "remediation_actions",
        "remediation_command",
        "remediation_plan",
        "runbook_action",
        "runbook_command",
        "shell_command",
        "tool_call",
        "tool_calls",
        "tool_execution",
    }
)

_FORBIDDEN_AUTHORITY_TEXT_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:kubectl|helm|terraform|ansible|systemctl|docker|podman|ssh|scp|curl|wget|bash|sh\s+-c|powershell|cmd\.exe)\b"
    r"|\b(?:remediation_action|execute_command|auto_remediate|runbook_action|approval_grant|approval_id|tool_calls?)\b"
    r"|\b(?:restart\s+(?:the\s+)?(?:pod|service|deployment|container|node)|rollback\s+(?:the\s+)?(?:deployment|release)|scale\s+(?:up|down|replicas)|drain\s+node|delete\s+pod|execute\s+remediation|grant\s+approval|approve\s+remediation)\b"
    r")"
)

_FORBIDDEN_HTML_SCRIPT_RE = re.compile(
    r"(?i)(?:"
    r"<\s*/?\s*(?:script|iframe|object|embed|svg|img|style|link|meta|form|input|body|a)\b"
    r"|\bon(?:error|load|click|mouseover|focus|submit)\s*="
    r"|\bjavascript\s*:"
    r")"
)


def _require_safe_identifier(value: str, label: str) -> str:
    if type(value) is not str:  # noqa: E721
        raise ValueError(f"{label} must be a strict string")
    validated = _IDENTIFIER_ADAPTER.validate_python(value)
    if contains_unsafe_rca_text(validated) is not None:
        raise ValueError(f"{label} contains unsafe text")
    return validated


def _check_safe_limitation_text(value: str) -> str:
    if type(value) is not str:  # noqa: E721
        raise RCAPhase6HandoffValidationError(
            "Handoff limitation entry must be a strict string",
            reason="INVALID_LIMITATION_TEXT",
        )
    try:
        validated = _TEXT_ADAPTER.validate_python(value)
    except Exception as exc:
        raise RCAPhase6HandoffValidationError(
            "Handoff limitation entry violates text bounds",
            reason="INVALID_LIMITATION_TEXT",
        ) from exc
    if (
        contains_unsafe_rca_text(validated) is not None
        or _FORBIDDEN_HTML_SCRIPT_RE.search(validated) is not None
    ):
        raise RCAPhase6HandoffValidationError(
            "Handoff limitation contains unsafe or redacted-pattern text",
            reason="UNSAFE_HANDOFF_TEXT",
        )
    if validated != LIMITATION_ZERO_EXECUTION_AUTHORITY and (
        _FORBIDDEN_AUTHORITY_TEXT_RE.search(validated) is not None
    ):
        raise RCAPhase6HandoffValidationError(
            "Handoff limitation contains forbidden command or remediation instruction",
            reason="FORBIDDEN_EXECUTION_AUTHORITY",
        )
    return validated


def _assert_no_forbidden_authority_keys(obj: Any) -> None:
    """Recursively reject any action, remediation, approval, or command JSON keys."""
    if isinstance(obj, dict):
        for key, val in obj.items():
            if type(key) is str and key.strip().lower() in _FORBIDDEN_AUTHORITY_KEYS:  # noqa: E721
                raise RCAPhase6HandoffValidationError(
                    "Phase 6 handoff payload contains forbidden execution or approval key",
                    reason="FORBIDDEN_EXECUTION_AUTHORITY",
                )
            _assert_no_forbidden_authority_keys(val)
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_forbidden_authority_keys(item)


def _assert_analysis_text_safe(analysis: RCAAnalysis) -> None:
    """Ensure every retained text field projected into the handoff is safe and non-executable."""
    for h in analysis.hypotheses:
        for txt in (h.root_cause, h.explanation):
            if (
                contains_unsafe_rca_text(txt) is not None
                or _FORBIDDEN_HTML_SCRIPT_RE.search(txt) is not None
            ):
                raise RCAPhase6HandoffValidationError(
                    "Handoff hypothesis text failed safety verification",
                    reason="UNSAFE_HANDOFF_TEXT",
                )
            if _FORBIDDEN_AUTHORITY_TEXT_RE.search(txt) is not None:
                raise RCAPhase6HandoffValidationError(
                    "Handoff hypothesis text contains forbidden command or remediation instruction",
                    reason="FORBIDDEN_EXECUTION_AUTHORITY",
                )
    for c in analysis.candidates:
        for assumption in c.unresolved_assumptions:
            if (
                contains_unsafe_rca_text(assumption) is not None
                or _FORBIDDEN_HTML_SCRIPT_RE.search(assumption) is not None
            ):
                raise RCAPhase6HandoffValidationError(
                    "Handoff candidate assumption failed safety verification",
                    reason="UNSAFE_HANDOFF_TEXT",
                )
            if _FORBIDDEN_AUTHORITY_TEXT_RE.search(assumption) is not None:
                raise RCAPhase6HandoffValidationError(
                    "Handoff candidate assumption contains forbidden command or remediation instruction",
                    reason="FORBIDDEN_EXECUTION_AUTHORITY",
                )


# ============================================================================
# BUILD CONTEXT CONTRACT
# ============================================================================


class Phase6HandoffBuildContext(Contract):
    """Caller-owned trusted scope and lifecycle provenance for building a handoff."""

    schema_version: Literal["rca-phase6-build-context/1.0"] = (
        "rca-phase6-build-context/1.0"
    )
    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier
    authoritative_incident_revision: Revision
    is_current: bool
    allow_superseded: bool = False
    superseded_by_analysis_id: CanonicalUUID | None = None
    supersession_reason: SupersessionReason | None = None
    extra_limitations: Annotated[tuple[Text, ...], Field(max_length=16)] = ()

    @model_validator(mode="after")
    def _validate_build_context(self) -> Self:
        _require_safe_identifier(self.trusted_environment, "trusted_environment")
        if (self.superseded_by_analysis_id is None) != (
            self.supersession_reason is None
        ):
            raise ValueError(
                "superseded_by_analysis_id and supersession_reason must be paired"
            )
        if self.is_current and self.superseded_by_analysis_id is not None:
            raise ValueError("Current analysis cannot carry supersession metadata")
        for item in self.extra_limitations:
            _check_safe_limitation_text(item)
        return self


# ============================================================================
# MANDATORY LIMITATION SYNTHESIZER (D510-18 / BLOCKING-03)
# ============================================================================


def compute_required_phase6_limitations(
    analysis: RCAAnalysis,
    *,
    superseded_by_analysis_id: UUID | None = None,
    supersession_reason: SupersessionReason | None = None,
    authoritative_incident_revision: int | None = None,
) -> tuple[str, ...]:
    """Deterministically compute the complete required Phase 6 limitation tuple."""
    if type(analysis) is not RCAAnalysis:  # noqa: E721
        raise RCAPhase6HandoffValidationError(
            "Exact RCAAnalysis required for limitation synthesis",
            reason="INVALID_ANALYSIS_TYPE",
        )
    if (superseded_by_analysis_id is None) != (supersession_reason is None):
        raise RCAPhase6HandoffValidationError(
            "superseded_by_analysis_id and supersession_reason must be paired",
            reason="INVALID_NON_CURRENT_METADATA",
        )
    if (
        superseded_by_analysis_id is not None
        and type(superseded_by_analysis_id) is not UUID
    ):  # noqa: E721
        raise RCAPhase6HandoffValidationError(
            "Exact UUID required for superseded_by_analysis_id",
            reason="INVALID_NON_CURRENT_METADATA",
        )
    if (
        supersession_reason is not None
        and type(supersession_reason) is not SupersessionReason
    ):  # noqa: E721
        raise RCAPhase6HandoffValidationError(
            "Exact SupersessionReason required for supersession_reason",
            reason="INVALID_NON_CURRENT_METADATA",
        )
    if authoritative_incident_revision is not None and (
        type(authoritative_incident_revision) is not int  # noqa: E721
        or authoritative_incident_revision < analysis.identity.incident_revision
    ):
        raise RCAPhase6HandoffValidationError(
            "authoritative_incident_revision is invalid or precedes analysis revision",
            reason="INVALID_NON_CURRENT_METADATA",
        )
    if superseded_by_analysis_id == analysis.analysis_id:
        raise RCAPhase6HandoffValidationError(
            "Analysis cannot supersede itself",
            reason="SELF_SUPERSESSION",
        )

    items: list[str] = list(BASELINE_PHASE6_LIMITATIONS)

    # Conditional signal-attribution limitation (BLOCKING-03):
    # required iff every hypothesis has empty supporting_signals & contradictory_signals
    has_attributed_signals = any(
        bool(h.supporting_signals or h.contradictory_signals)
        for h in analysis.hypotheses
    )
    if not has_attributed_signals:
        items.append(NO_SIGNAL_ATTRIBUTION_LIMITATION)

    # Status-specific mandatory limitations
    if analysis.status is AnalysisStatus.AMBIGUOUS:
        items.append(
            "Outcome is AMBIGUOUS (TIE_OR_MARGIN); unresolved competing candidates remain."
        )
    elif analysis.status is AnalysisStatus.INSUFFICIENT_CONTEXT:
        reason_label = (
            analysis.reason.value if analysis.reason is not None else "UNSPECIFIED"
        )
        items.append(
            f"Outcome is INSUFFICIENT_CONTEXT ({reason_label}); no accepted deterministic root cause."
        )

    # Non-current supersession / staleness mandatory limitations
    if superseded_by_analysis_id is not None and supersession_reason is not None:
        items.append(
            f"Historical superseded analysis: superseded by analysis "
            f"{superseded_by_analysis_id} (reason {supersession_reason.value}); not current."
        )
    elif (
        authoritative_incident_revision is not None
        and analysis.identity.incident_revision < authoritative_incident_revision
    ):
        items.append(
            f"Historical stale analysis: incident advanced to revision "
            f"{authoritative_incident_revision}; not current."
        )

    return tuple(sorted(set(items)))


# ============================================================================
# DETACHED HANDOFF BUILDER, CODECS & INDEPENDENT-PIN TRUST VALIDATOR
# ============================================================================


def build_phase6_handoff(
    *,
    analysis: RCAAnalysis | None,
    build_context: Phase6HandoffBuildContext,
    resolution_state: ReadResolutionState = ReadResolutionState.AVAILABLE,
) -> Phase6RCAHandoff:
    """Build a detached, immutable Phase6RCAHandoff from a complete retained RCAAnalysis."""
    if type(build_context) is not Phase6HandoffBuildContext:  # noqa: E721
        raise RCAPhase6HandoffValidationError(
            "Exact Phase6HandoffBuildContext required",
            reason="INVALID_BUILD_CONTEXT",
        )
    if type(resolution_state) is not ReadResolutionState:  # noqa: E721
        raise RCAPhase6HandoffValidationError(
            "Exact ReadResolutionState required",
            reason="INVALID_RESOLUTION_STATE",
        )
    if analysis is not None and type(analysis) is not RCAAnalysis:  # noqa: E721
        raise RCAPhase6HandoffValidationError(
            "Complete validated RCAAnalysis required; partial slices are forbidden",
            reason="INVALID_ANALYSIS_TYPE",
        )

    try:
        owned_ctx = _fresh(build_context, Phase6HandoffBuildContext)
    except Exception as exc:
        raise RCAPhase6HandoffValidationError(
            "Invalid Phase6HandoffBuildContext",
            reason="INVALID_BUILD_CONTEXT",
        ) from exc

    # Explicit eligibility gate for absent / pending / terminal-failed resolution states
    if resolution_state in (
        ReadResolutionState.INCIDENT_NOT_FOUND,
        ReadResolutionState.REVISION_NOT_FOUND,
        ReadResolutionState.ANALYSIS_NOT_FOUND,
    ):
        raise RCAPhase6HandoffIneligibleError(
            Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND
        )
    if resolution_state is ReadResolutionState.PENDING_ANALYSIS:
        raise RCAPhase6HandoffIneligibleError(
            Phase6HandoffIneligibleReason.ANALYSIS_PENDING
        )
    if resolution_state is ReadResolutionState.TERMINAL_FAILED:
        raise RCAPhase6HandoffIneligibleError(
            Phase6HandoffIneligibleReason.FAILURE_OUTCOME_INELIGIBLE
        )
    if analysis is None:
        raise RCAPhase6HandoffIneligibleError(
            Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND
        )

    # Full canonical round-trip detaches analysis from persistence/caller references
    # and authenticates all internal fingerprints, paths, scores, and evidence bindings
    try:
        analysis_bytes = serialize_rca_contract(_fresh(analysis, RCAAnalysis))
        owned_analysis = deserialize_rca_contract(analysis_bytes, RCAAnalysis)
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAPhase6HandoffValidationError(
            "Retained RCAAnalysis failed canonical detachment and integrity checks",
            reason="ANALYSIS_INTEGRITY_FAILED",
        ) from exc

    if (
        owned_analysis.analysis_id != derive_analysis_id(owned_analysis.identity)
        or owned_analysis.result_fingerprint
        != compute_result_fingerprint(owned_analysis)
        or owned_analysis.context.context_fingerprint
        != compute_context_fingerprint(owned_analysis.context)
    ):
        raise RCAPhase6HandoffValidationError(
            "Retained RCAAnalysis identity or fingerprint mismatch",
            reason="FINGERPRINT_MISMATCH",
        )

    if (owned_analysis.identity.tenant_id, owned_analysis.identity.environment) != (
        owned_ctx.trusted_tenant_id,
        owned_ctx.trusted_environment,
    ):
        raise RCAPhase6HandoffValidationError(
            "Retained RCAAnalysis scope does not match trusted build context",
            reason="SCOPE_MISMATCH",
        )

    if (
        owned_analysis.identity.incident_revision
        > owned_ctx.authoritative_incident_revision
    ):
        raise RCAPhase6HandoffValidationError(
            "Retained RCAAnalysis revision exceeds authoritative incident revision",
            reason="REVISION_MISMATCH",
        )

    if owned_ctx.superseded_by_analysis_id == owned_analysis.analysis_id:
        raise RCAPhase6HandoffValidationError(
            "Analysis cannot supersede itself",
            reason="SELF_SUPERSESSION",
        )

    # Outcome eligibility gate (D510-17)
    if owned_analysis.status is AnalysisStatus.SUPERSEDED:
        raise RCAPhase6HandoffIneligibleError(
            Phase6HandoffIneligibleReason.INVALID_STATUS
        )
    if owned_analysis.status in (
        AnalysisStatus.PARTIAL_FAILURE,
        AnalysisStatus.FAILED,
    ) or bool(owned_analysis.failures):
        raise RCAPhase6HandoffIneligibleError(
            Phase6HandoffIneligibleReason.FAILURE_OUTCOME_INELIGIBLE
        )
    if owned_analysis.status not in PHASE6_ELIGIBLE_STATUSES:
        raise RCAPhase6HandoffIneligibleError(
            Phase6HandoffIneligibleReason.INVALID_STATUS
        )

    is_stale = (
        owned_analysis.identity.incident_revision
        < owned_ctx.authoritative_incident_revision
    )
    is_superseded = owned_ctx.superseded_by_analysis_id is not None
    if owned_ctx.is_current and (is_stale or is_superseded):
        raise RCAPhase6HandoffValidationError(
            "Stale or superseded analysis cannot be flagged current",
            reason="STALE_CURRENT_CONTRADICTION",
        )

    non_current = (not owned_ctx.is_current) or is_stale or is_superseded
    if non_current:
        if not owned_ctx.allow_superseded:
            raise RCAPhase6HandoffIneligibleError(
                Phase6HandoffIneligibleReason.ANALYSIS_SUPERSEDED_OR_STALE
            )
        if not is_superseded and not is_stale:
            raise RCAPhase6HandoffValidationError(
                "Non-current handoff requires supersession metadata or newer authoritative revision",
                reason="MISSING_NON_CURRENT_PROVENANCE",
            )

    _assert_analysis_text_safe(owned_analysis)

    required_limitations = compute_required_phase6_limitations(
        owned_analysis,
        superseded_by_analysis_id=owned_ctx.superseded_by_analysis_id,
        supersession_reason=owned_ctx.supersession_reason,
        authoritative_incident_revision=(
            owned_ctx.authoritative_incident_revision if is_stale else None
        ),
    )
    extra_checked = tuple(
        _check_safe_limitation_text(item) for item in owned_ctx.extra_limitations
    )
    all_limitations = tuple(sorted(set(required_limitations) | set(extra_checked)))
    if not (1 <= len(all_limitations) <= 32):
        raise RCAPhase6HandoffValidationError(
            "Combined Phase 6 handoff limitations exceed 32-item ceiling",
            reason="LIMITATION_COUNT_EXCEEDED",
        )

    draft = Phase6RCAHandoff.model_construct(
        schema_version="phase6-rca-handoff/1.0",
        handoff_id=owned_analysis.analysis_id,
        handoff_fingerprint=owned_analysis.result_fingerprint,
        analysis=owned_analysis,
        limitations=all_limitations,
    )
    try:
        hfp = compute_phase6_fingerprint(draft)
        hid = derive_phase6_handoff_id(hfp)
        handoff = Phase6RCAHandoff(
            handoff_id=hid,
            handoff_fingerprint=hfp,
            analysis=owned_analysis,
            limitations=all_limitations,
        )
        canonical = serialize_phase6_handoff(handoff)
        return decode_phase6_handoff_structural(canonical)
    except RCAPhase6HandoffError:
        raise
    except RCAReadLimitError:
        raise
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAPhase6HandoffValidationError(
            "Failed to construct canonical Phase6RCAHandoff",
            reason="HANDOFF_CONSTRUCTION_FAILED",
        ) from exc


def serialize_phase6_handoff(handoff: Phase6RCAHandoff) -> bytes:
    """Serialize Phase6RCAHandoff to deterministic canonical UTF-8 JSON (<= 8 MiB)."""
    if type(handoff) is not Phase6RCAHandoff:  # noqa: E721
        raise RCAPhase6HandoffValidationError(
            "Exact Phase6RCAHandoff required",
            reason="INVALID_HANDOFF_TYPE",
        )
    for item in handoff.limitations:
        _check_safe_limitation_text(item)
    _assert_analysis_text_safe(handoff.analysis)
    try:
        return serialize_rca_contract(handoff)
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError() from exc
    except Exception as exc:
        raise RCAPhase6HandoffValidationError(
            "Failed to serialize Phase6RCAHandoff",
            reason="HANDOFF_SERIALIZATION_FAILED",
        ) from exc


def decode_phase6_handoff_structural(raw: bytes) -> Phase6RCAHandoff:
    """Structural-only bounded decode of Phase6RCAHandoff (NEVER establishes trust)."""
    if type(raw) is not bytes:  # noqa: E721
        raise RCAPhase6HandoffValidationError(
            "Exact bytes required for Phase 6 handoff decode",
            reason="INVALID_WIRE_TYPE",
        )
    if len(raw) > MAX_PHASE6_BYTES:
        raise RCAReadLimitError("Phase 6 handoff exceeds 8 MiB hard ceiling")
    try:
        return deserialize_rca_contract(raw, Phase6RCAHandoff)
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError("Phase 6 handoff exceeds 8 MiB hard ceiling") from exc
    except Exception as exc:
        raise RCAPhase6HandoffValidationError(
            "Malformed or structurally invalid Phase 6 handoff payload",
            reason="STRUCTURAL_DECODE_FAILED",
        ) from exc


def validate_phase6_handoff(
    raw: bytes,
    *,
    pins: Phase6HandoffValidationPins,
) -> Phase6RCAHandoff:
    """Authenticate raw Phase 6 handoff bytes against independent caller-owned pins (D510-19)."""
    if type(raw) is not bytes:  # noqa: E721
        raise RCAPhase6HandoffValidationError(
            "Exact bytes required for Phase 6 handoff validation",
            reason="INVALID_WIRE_TYPE",
        )
    if type(pins) is not Phase6HandoffValidationPins:  # noqa: E721
        raise RCAPhase6HandoffValidationError(
            "Exact Phase6HandoffValidationPins required",
            reason="INVALID_VALIDATION_PINS",
        )
    if len(raw) > MAX_PHASE6_BYTES:
        raise RCAReadLimitError("Phase 6 handoff exceeds 8 MiB hard ceiling")

    try:
        owned_pins = _fresh(pins, Phase6HandoffValidationPins)
    except Exception as exc:
        raise RCAPhase6HandoffValidationError(
            "Invalid Phase6HandoffValidationPins",
            reason="INVALID_VALIDATION_PINS",
        ) from exc

    # Inspect raw JSON object before structural decode to catch duplicate keys
    # and forbidden action/remediation/approval/command keys explicitly
    try:
        raw_obj = _decode_object(raw, MAX_PHASE6_BYTES)
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadLimitError("Phase 6 handoff exceeds 8 MiB hard ceiling") from exc
    except Exception as exc:
        raise RCAPhase6HandoffValidationError(
            "Malformed JSON object in Phase 6 handoff payload",
            reason="STRUCTURAL_DECODE_FAILED",
        ) from exc

    _assert_no_forbidden_authority_keys(raw_obj)

    handoff = decode_phase6_handoff_structural(raw)
    analysis = handoff.analysis

    # Re-verify cryptographic identity chain
    recomputed_hfp = compute_phase6_fingerprint(handoff)
    if (
        handoff.handoff_fingerprint != recomputed_hfp
        or handoff.handoff_id != derive_phase6_handoff_id(recomputed_hfp)
        or analysis.analysis_id != derive_analysis_id(analysis.identity)
        or analysis.result_fingerprint != compute_result_fingerprint(analysis)
        or analysis.context.context_fingerprint
        != compute_context_fingerprint(analysis.context)
    ):
        raise RCAPhase6HandoffValidationError(
            "Phase 6 handoff identity or fingerprint verification failed",
            reason="FINGERPRINT_MISMATCH",
        )

    # Re-verify outcome eligibility
    if analysis.status not in PHASE6_ELIGIBLE_STATUSES or bool(analysis.failures):
        raise RCAPhase6HandoffValidationError(
            "Phase 6 handoff carries an ineligible analysis status or failures",
            reason="INELIGIBLE_HANDOFF_OUTCOME",
        )

    # Re-verify EVERY independent caller pin against both durable identity and original input
    ident = analysis.identity
    src = analysis.input.source
    if (
        ident.tenant_id != owned_pins.expected_tenant_id
        or ident.environment != owned_pins.expected_environment
        or ident.incident_id != owned_pins.expected_incident_id
        or ident.incident_revision != owned_pins.expected_incident_revision
        or ident.incident_revision_fingerprint
        != owned_pins.expected_incident_revision_fingerprint
        or ident.handoff_fingerprint != owned_pins.expected_input_handoff_fingerprint
        or src.tenant_id != owned_pins.expected_tenant_id
        or src.environment != owned_pins.expected_environment
        or src.incident_id != owned_pins.expected_incident_id
        or src.incident_revision != owned_pins.expected_incident_revision
        or src.incident_revision_fingerprint
        != owned_pins.expected_incident_revision_fingerprint
        or src.handoff_fingerprint != owned_pins.expected_input_handoff_fingerprint
        or analysis.analysis_id != owned_pins.expected_analysis_id
        or analysis.generation != owned_pins.expected_generation
        or analysis.result_fingerprint != owned_pins.expected_result_fingerprint
        or analysis.context.context_fingerprint != ident.context_fingerprint
    ):
        raise RCAPhase6HandoffValidationError(
            "Phase 6 handoff does not match independent caller validation pins",
            reason="PIN_MISMATCH",
        )

    if (
        owned_pins.expected_handoff_fingerprint is not None
        and handoff.handoff_fingerprint != owned_pins.expected_handoff_fingerprint
    ):
        raise RCAPhase6HandoffValidationError(
            "Phase 6 handoff_fingerprint does not match expected pin",
            reason="HANDOFF_FINGERPRINT_MISMATCH",
        )

    # Enforce RED-01..08 and zero-execution-authority text safety across all limitations & text
    for item in handoff.limitations:
        _check_safe_limitation_text(item)
    _assert_analysis_text_safe(analysis)

    # Recompute and enforce the COMPLETE required limitation set (BLOCKING-03 / N510-21)
    required = set(
        compute_required_phase6_limitations(
            analysis,
            superseded_by_analysis_id=owned_pins.expected_superseded_by_analysis_id,
            supersession_reason=owned_pins.expected_supersession_reason,
            authoritative_incident_revision=owned_pins.expected_authoritative_incident_revision,
        )
    )
    if not (required <= set(handoff.limitations)):
        raise RCAPhase6HandoffValidationError(
            "Phase 6 handoff is missing one or more mandatory limitations",
            reason="MISSING_MANDATORY_LIMITATIONS",
        )

    return handoff


__all__ = [
    "BASELINE_PHASE6_LIMITATIONS",
    "LIMITATION_AFFECTED_SCOPE_POTENTIAL",
    "LIMITATION_CONFIDENCE_UNCALIBRATED",
    "LIMITATION_VALIDATION_NON_CAUSAL",
    "LIMITATION_ZERO_EXECUTION_AUTHORITY",
    "NO_SIGNAL_ATTRIBUTION_LIMITATION",
    "PHASE6_ELIGIBLE_STATUSES",
    "Phase6HandoffBuildContext",
    "Phase6HandoffValidationPins",
    "RCAPhase6HandoffError",
    "RCAPhase6HandoffIneligibleError",
    "RCAPhase6HandoffValidationError",
    "build_phase6_handoff",
    "compute_required_phase6_limitations",
    "decode_phase6_handoff_structural",
    "serialize_phase6_handoff",
    "validate_phase6_handoff",
]
