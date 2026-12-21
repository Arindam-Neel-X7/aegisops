"""Trust-boundary, handoff preservation, recommendation epistemic & authority tests (Task 6.2-Y1)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError

from app.agents.contracts import (
    LIMITATION_PHASE6_NOT_ASSESSED_NOT_GRANTED,
    MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS,
    ClaimKind,
    ClaimValidationStatus,
    GroundedClaimContract,
    InvestigationRecommendationContract,
    InvestigationRequestIdentity,
    Phase6AuthorityBoundaryError,
    Phase6AuthorizationError,
    Phase6Capability,
    Phase6ClaimValidationError,
    Phase6ConflictError,
    Phase6ConsistencyError,
    Phase6Role,
    Phase7InvestigationHandoffContract,
    ReinvestigationReason,
    TrustedPhase6Principal,
    compute_phase7_handoff_fingerprint,
    derive_investigation_id,
    derive_phase7_handoff_id,
    derive_request_id,
    derive_thread_id,
    deserialize_agent_contract,
    serialize_agent_contract,
)
from app.agents.validation import (
    INCOMING_PHASE5_FORBIDDEN_AUTHORITY_KEYS,
    OUTGOING_PHASE6_FORBIDDEN_AUTHORITY_KEYS,
    OUTGOING_TOP_LEVEL_SENTINEL_CARVEOUTS,
    PHASE6_UNTRUSTED_HEADER_PREFIXES,
    PHASE6_UNTRUSTED_IDENTITY_HEADERS,
    HandoffUncertaintyMode,
    ReplayOrReinvestigationDisposition,
    assert_non_executable_text,
    authorize_phase6_principal,
    reject_phase6_untrusted_identity_headers,
    validate_idempotency_and_reinvestigation,
    validate_outgoing_authority_boundary,
    validate_phase5_handoff_for_investigation,
    validate_phase7_handoff_preservation,
    validate_recommendation_grounding_and_limitations,
)
from app.rca.models import AnalysisStatus, DispositionReason
from app.rca.read_contracts import Phase6HandoffValidationPins

from tests.phase6.conftest import (
    CLAIM_ANALOGY_ID,
    CLAIM_FACT_ID,
    CLAIM_INTERP_ID,
    CLAIM_UNSUP_ID,
    build_recommendation_and_phase7_handoff,
    build_semantic_identity_from_admission,
    load_all_frozen_phase5_cases,
    load_frozen_phase5_case,
    load_phase5_handoff_json,
    make_principal_for_pins,
)


def _with_fields(model: Any, **updates: Any) -> dict[str, Any]:
    return {**dict(model.__dict__), **updates}


# ============================================================================
# 1. ALL 8 AUTHENTIC FROZEN PHASE 5 DETACHED HANDOFFS & TRUST PINS (EXIT GATES 1 & 2)
# ============================================================================


def test_all_eight_frozen_phase5_detached_handoffs_authentication() -> None:
    cases = load_all_frozen_phase5_cases()
    assert len(cases) == 8

    for case in cases:
        sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
        admin = make_principal_for_pins(case.pins, role=Phase6Role.ADMIN)

        if case.is_superseded:
            # Default allow_superseded=False rejects even for admin
            with pytest.raises(Phase6AuthorizationError) as exc_default:
                validate_phase5_handoff_for_investigation(
                    case.raw_handoff,
                    pins=case.pins,
                    principal=admin,
                    allow_superseded=False,
                )
            assert exc_default.value.code == "SUPERSEDED_OPT_IN_REQUIRED"

            # SRE with allow_superseded=True lacks INVESTIGATION_START_SUPERSEDED
            with pytest.raises(Phase6AuthorizationError) as exc_sre:
                validate_phase5_handoff_for_investigation(
                    case.raw_handoff,
                    pins=case.pins,
                    principal=sre,
                    allow_superseded=True,
                )
            assert exc_sre.value.code == "CAPABILITY_DENIED"

            # Admin with explicit opt-in succeeds and sets historical_non_current=True
            adm = validate_phase5_handoff_for_investigation(
                case.raw_handoff,
                pins=case.pins,
                principal=admin,
                allow_superseded=True,
            )
            assert adm.historical_non_current is True
            assert adm.superseded_by_analysis_id == case.pins.expected_superseded_by_analysis_id
            assert adm.supersession_reason == case.pins.expected_supersession_reason
        else:
            adm = validate_phase5_handoff_for_investigation(
                case.raw_handoff,
                pins=case.pins,
                principal=sre,
                allow_superseded=False,
            )
            assert adm.historical_non_current is False
            assert adm.superseded_by_analysis_id is None
            assert adm.supersession_reason is None

        # Verify full provenance preservation on every single frozen handoff
        assert adm.trusted_tenant_id == case.pins.expected_tenant_id
        assert adm.trusted_environment == case.pins.expected_environment
        assert adm.analysis_id == case.pins.expected_analysis_id
        assert adm.incident_id == case.pins.expected_incident_id
        assert adm.incident_revision == case.pins.expected_incident_revision
        assert adm.phase5_input_handoff_id == adm.handoff.analysis.input.source.handoff_id
        assert adm.rca_policy_fingerprint == adm.handoff.analysis.identity.policy_fingerprint
        assert (
            adm.rca_executed_source_bundle_sha256
            == adm.handoff.analysis.identity.executed_source_bundle_sha256
        )
        assert adm.rca_code_revision == adm.handoff.analysis.input.execution.code_revision
        assert adm.phase5_analysis_status == adm.handoff.analysis.status
        assert adm.phase5_abstention_reason == adm.handoff.analysis.reason

        if adm.phase5_analysis_status == AnalysisStatus.COMPLETE:
            assert adm.uncertainty_mode == HandoffUncertaintyMode.COMPLETE_DIAGNOSTIC
            assert adm.phase5_abstention_reason is None
        elif adm.phase5_analysis_status == AnalysisStatus.AMBIGUOUS:
            assert adm.uncertainty_mode == HandoffUncertaintyMode.DISAMBIGUATING_AMBIGUOUS
            assert adm.phase5_abstention_reason == DispositionReason.TIE_OR_MARGIN
        elif adm.phase5_analysis_status == AnalysisStatus.INSUFFICIENT_CONTEXT:
            assert adm.uncertainty_mode == HandoffUncertaintyMode.INSUFFICIENT_CONTEXT_GATHERING
            assert adm.phase5_abstention_reason is not None


def test_exit_gate_1_and_2_payload_pins_cannot_self_authenticate_and_altered_bindings_reject() -> None:
    case = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    viewer = make_principal_for_pins(case.pins, role=Phase6Role.VIEWER)

    # Viewer lacks INVESTIGATION_START
    with pytest.raises(Phase6AuthorizationError):
        validate_phase5_handoff_for_investigation(
            case.raw_handoff, pins=case.pins, principal=viewer
        )

    # Foreign tenant principal cannot authenticate foreign-tenant pins or payload
    foreign_tenant = UUID("99999999-9999-4999-8999-999999999999")
    foreign_principal = TrustedPhase6Principal(
        **_with_fields(sre, trusted_tenant_id=foreign_tenant)
    )
    with pytest.raises(Phase6AuthorizationError) as exc_tenant:
        validate_phase5_handoff_for_investigation(
            case.raw_handoff, pins=case.pins, principal=foreign_principal
        )
    assert exc_tenant.value.code == "TENANT_SCOPE_MISMATCH"

    # Self-signed tampered payload where payload tenant/revision/limitation altered fails against trusted pins
    payload = load_phase5_handoff_json(case)
    tampered_rev = json.loads(json.dumps(payload))
    tampered_rev["analysis"]["identity"]["incident_revision"] = 999
    with pytest.raises(Phase6ConsistencyError):
        validate_phase5_handoff_for_investigation(
            json.dumps(tampered_rev).encode("utf-8"),
            pins=case.pins,
            principal=sre,
        )

    # Altered trusted pin (e.g. different expected_result_fingerprint or expected_incident_revision) rejects
    wrong_fp_pins = Phase6HandoffValidationPins(
        **_with_fields(case.pins, expected_result_fingerprint="0" * 64)
    )
    with pytest.raises(Phase6ConsistencyError):
        validate_phase5_handoff_for_investigation(
            case.raw_handoff, pins=wrong_fp_pins, principal=sre
        )

    # Superseded payload presented with stripped non-current pins cannot sneak through as current
    sup_case = load_frozen_phase5_case("EX-05_rev1_superseded")
    sup_admin = make_principal_for_pins(sup_case.pins, role=Phase6Role.ADMIN)
    stripped_pins = Phase6HandoffValidationPins(
        **_with_fields(
            sup_case.pins,
            expected_superseded_by_analysis_id=None,
            expected_supersession_reason=None,
            expected_authoritative_incident_revision=None,
        )
    )
    with pytest.raises(Phase6ConsistencyError) as exc_stripped:
        validate_phase5_handoff_for_investigation(
            sup_case.raw_handoff,
            pins=stripped_pins,
            principal=sup_admin,
            allow_superseded=False,
        )
    assert exc_stripped.value.code == "UNDECLARED_NON_CURRENT_HANDOFF"


# ============================================================================
# 2. ANTI-SPOOFING (18 HEADERS + 7 PREFIXES) & PRINCIPAL AUTHORIZATION GATE
# ============================================================================


def test_fix_auth_02_neg_untrusted_identity_headers_rejected() -> None:
    assert len(PHASE6_UNTRUSTED_IDENTITY_HEADERS) == 18
    assert len(PHASE6_UNTRUSTED_HEADER_PREFIXES) == 7

    # Safe transport headers pass
    reject_phase6_untrusted_identity_headers(
        {"content-type": "application/json", "x-request-id": "req-123"}
    )

    # Every single one of the 18 frozen untrusted headers rejected (mixed case + whitespace)
    for header in PHASE6_UNTRUSTED_IDENTITY_HEADERS:
        with pytest.raises(Phase6AuthorizationError) as exc:
            reject_phase6_untrusted_identity_headers({f"  {header.upper()} ": "spoofed"})
        assert exc.value.code == "UNTRUSTED_IDENTITY_SOURCE"

    # Every single one of the 7 frozen prefixes rejected
    for prefix in PHASE6_UNTRUSTED_HEADER_PREFIXES:
        with pytest.raises(Phase6AuthorizationError) as exc:
            reject_phase6_untrusted_identity_headers({f"{prefix}-custom-override": "admin"})
        assert exc.value.code == "UNTRUSTED_IDENTITY_SOURCE"


def test_authorize_phase6_principal_fail_closed_and_detached() -> None:
    case = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    viewer = make_principal_for_pins(case.pins, role=Phase6Role.VIEWER)
    denied = make_principal_for_pins(case.pins, role=Phase6Role.SRE, authorized=False)

    calls: list[Phase6Capability] = []

    def strict_verifier(p: TrustedPhase6Principal, cap: Phase6Capability) -> bool:
        calls.append(cap)
        return p.principal_id == sre.principal_id and cap == Phase6Capability.INVESTIGATION_START

    result = authorize_phase6_principal(
        sre, required_capability=Phase6Capability.INVESTIGATION_START, verifier=strict_verifier
    )
    assert result == sre
    assert result is not sre
    assert calls == [Phase6Capability.INVESTIGATION_START]

    # Unauthorized principal rejected before calling verifier
    calls.clear()
    with pytest.raises(Phase6AuthorizationError):
        authorize_phase6_principal(
            denied,
            required_capability=Phase6Capability.INVESTIGATION_START,
            verifier=strict_verifier,
        )
    assert calls == []

    # Missing capability rejected before calling verifier
    with pytest.raises(Phase6AuthorizationError):
        authorize_phase6_principal(
            viewer,
            required_capability=Phase6Capability.INVESTIGATION_START,
            verifier=strict_verifier,
        )
    assert calls == []

    # Verifier returning truthy non-bool (e.g. 1 or "yes") or False fails closed
    with pytest.raises(Phase6AuthorizationError):
        authorize_phase6_principal(
            sre,
            required_capability=Phase6Capability.INVESTIGATION_START,
            verifier=lambda _p, _c: 1,  # type: ignore[arg-type, return-value]
        )
    with pytest.raises(Phase6AuthorizationError):
        authorize_phase6_principal(
            sre,
            required_capability=Phase6Capability.INVESTIGATION_START,
            verifier=lambda _p, _c: False,
        )


# ============================================================================
# 3. IDEMPOTENCY & REINVESTIGATION CONFLICT ORACLES (A-VL-04)
# ============================================================================


def test_fix_id_01_and_fix_reinv_01_conflict_and_discriminator_oracles() -> None:
    case = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    adm = validate_phase5_handoff_for_investigation(
        case.raw_handoff, pins=case.pins, principal=sre
    )
    sem = build_semantic_identity_from_admission(adm)
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(sem.tenant_id, inv_id)
    fp1 = "1" * 64
    fp2 = "2" * 64

    # First admission
    assert (
        validate_idempotency_and_reinvestigation(
            sem,
            idempotency_key="idem-1",
            incoming_payload_fingerprint=fp1,
            principal=sre,
            existing_request_for_key=None,
            existing_investigation_for_incident=None,
        )
        == ReplayOrReinvestigationDisposition.ADMIT_NEW_INVESTIGATION
    )

    # Same idempotency_key + same payload fingerprint -> replay
    existing_req = InvestigationRequestIdentity(
        request_id=derive_request_id(sem.tenant_id, sem.environment, "idem-1"),
        tenant_id=sem.tenant_id,
        environment=sem.environment,
        idempotency_key="idem-1",
        request_payload_fingerprint=fp1,
        principal_id=sre.principal_id,
        authorization_ref=sre.authorization_ref,
        bound_investigation_id=inv_id,
        bound_thread_id=tid,
    )
    assert (
        validate_idempotency_and_reinvestigation(
            sem,
            idempotency_key="idem-1",
            incoming_payload_fingerprint=fp1,
            principal=sre,
            existing_request_for_key=existing_req,
            existing_investigation_for_incident=sem,
        )
        == ReplayOrReinvestigationDisposition.IDEMPOTENT_REPLAY_RETURN_RETAINED
    )

    # Same idempotency_key + DIFFERENT payload fingerprint -> REQUEST_IDENTITY_CONFLICT
    with pytest.raises(Phase6ConflictError) as exc_conflict:
        validate_idempotency_and_reinvestigation(
            sem,
            idempotency_key="idem-1",
            incoming_payload_fingerprint=fp2,
            principal=sre,
            existing_request_for_key=existing_req,
            existing_investigation_for_incident=sem,
        )
    assert exc_conflict.value.code == "REQUEST_IDENTITY_CONFLICT"

    # Changed semantic identity WITHOUT explicit_reinvestigate -> rejected
    sem_new_disc = build_semantic_identity_from_admission(
        adm, reanalysis_discriminator=UUID("71717171-7171-4717-8717-717171717171")
    )
    with pytest.raises(Phase6ConflictError):
        validate_idempotency_and_reinvestigation(
            sem_new_disc,
            idempotency_key="idem-2",
            incoming_payload_fingerprint=fp2,
            principal=sre,
            existing_request_for_key=None,
            existing_investigation_for_incident=sem,
            explicit_reinvestigate=False,
        )

    # Deliberate reinvestigation with explicit discriminator succeeds
    assert (
        validate_idempotency_and_reinvestigation(
            sem_new_disc,
            idempotency_key="idem-2",
            incoming_payload_fingerprint=fp2,
            principal=sre,
            existing_request_for_key=None,
            existing_investigation_for_incident=sem,
            explicit_reinvestigate=True,
            reinvestigation_reason=ReinvestigationReason.EXPLICIT_REANALYSIS_DISCRIMINATOR,
        )
        == ReplayOrReinvestigationDisposition.ADMIT_DELIBERATE_REINVESTIGATION
    )

    # Deliberate reinvestigation WITHOUT changed semantic identity rejected
    with pytest.raises(Phase6ConflictError):
        validate_idempotency_and_reinvestigation(
            sem,
            idempotency_key="idem-3",
            incoming_payload_fingerprint=fp2,
            principal=sre,
            existing_request_for_key=None,
            existing_investigation_for_incident=sem,
            explicit_reinvestigate=True,
            reinvestigation_reason=ReinvestigationReason.CHANGED_MODEL,
        )


# ============================================================================
# 4. EXIT GATES 3, 4 & 5: CLAIM CATEGORIES, UNSUPPORTED CLAIMS & ZERO AUTHORITY
# ============================================================================


def test_recommendation_epistemic_separation_unsupported_claims_and_limitations() -> None:
    case = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    adm = validate_phase5_handoff_for_investigation(
        case.raw_handoff, pins=case.pins, principal=sre
    )
    _sem, rec, _p7, chunk, verified_tier1 = build_recommendation_and_phase7_handoff(adm)

    # All 4 valid claim categories present & distinguishable; validation passes
    kinds = {c.claim_kind for c in rec.claims}
    assert kinds == {
        ClaimKind.DIAGNOSTIC_FACT,
        ClaimKind.HISTORICAL_ANALOGY,
        ClaimKind.GENERATED_INTERPRETATION,
        ClaimKind.PROPOSED_NEXT_STEP,
    }
    validate_recommendation_grounding_and_limitations(
        rec,
        phase5_handoff=adm.handoff,
        verified_tier1_ref_ids=verified_tier1,
        verified_tier2_chunks={chunk.chunk_id: chunk},
        expected_historical_non_current=False,
    )
    assert (
        deserialize_agent_contract(
            serialize_agent_contract(rec), InvestigationRecommendationContract
        )
        == rec
    )

    # Explicit UNSUPPORTED_CLAIM is permitted ONLY when explicitly labeled UNSUPPORTED and non-GROUNDED overall
    unsup_claim = GroundedClaimContract(
        claim_id=CLAIM_UNSUP_ID,
        claim_kind=ClaimKind.UNSUPPORTED_CLAIM,
        statement="No evidence was observed for upstream DNS misconfiguration.",
        supporting_tier1_refs=(),
        historical_citations=(),
        contradictory_tier1_refs=(),
        validation_status=ClaimValidationStatus.UNSUPPORTED,
    )
    rec_with_unsup = InvestigationRecommendationContract(
        **_with_fields(
            rec,
            claims=(*rec.claims, unsup_claim),
            validation_status=ClaimValidationStatus.PARTIALLY_GROUNDED,
        )
    )
    validate_recommendation_grounding_and_limitations(
        rec_with_unsup,
        phase5_handoff=adm.handoff,
        verified_tier1_ref_ids=verified_tier1,
        verified_tier2_chunks={chunk.chunk_id: chunk},
        expected_historical_non_current=False,
    )

    # Unsupported claim CANNOT appear as DIAGNOSTIC_FACT or GROUNDED
    with pytest.raises(ValidationError):
        GroundedClaimContract(
            claim_id=CLAIM_FACT_ID,
            claim_kind=ClaimKind.DIAGNOSTIC_FACT,
            statement="Fabricated diagnostic fact without Tier 1 evidence.",
            supporting_tier1_refs=(),
            historical_citations=(rec.historical_citations[0],),
            validation_status=ClaimValidationStatus.GROUNDED,
        )
    with pytest.raises(ValidationError):
        GroundedClaimContract(
            claim_id=CLAIM_UNSUP_ID,
            claim_kind=ClaimKind.UNSUPPORTED_CLAIM,
            statement="Unsupported claim claiming grounded.",
            validation_status=ClaimValidationStatus.GROUNDED,
        )
    with pytest.raises(ValidationError):
        GroundedClaimContract(
            claim_id=CLAIM_INTERP_ID,
            claim_kind=ClaimKind.GENERATED_INTERPRETATION,
            statement="Tier 3 interpretation trying to claim GROUNDED.",
            supporting_tier1_refs=("prometheus:series/payment_503_rate",),
            validation_status=ClaimValidationStatus.GROUNDED,
        )
    with pytest.raises(ValidationError):
        GroundedClaimContract(
            claim_id=CLAIM_ANALOGY_ID,
            claim_kind=ClaimKind.HISTORICAL_ANALOGY,
            statement="Historical analogy missing citation.",
            historical_citations=(),
            validation_status=ClaimValidationStatus.GROUNDED,
        )
    with pytest.raises(ValidationError):
        InvestigationRecommendationContract(
            **_with_fields(
                rec,
                claims=(*rec.claims, unsup_claim),
                validation_status=ClaimValidationStatus.GROUNDED,
            )
        )

    # Executable commands, forbidden tool identifiers, approval grants, or missing mandatory limitations rejected
    for bad_step in (
        "Run kubectl rollout undo deployment/payment-gateway",
        "Execute remediation rollback deployment immediately",
        "Invoke execute_ansible_playbook or rollback_deployment",
        "Grant approval for automated restart service",
        "<script>alert('xss')</script>",
    ):
        with pytest.raises(ValidationError):
            InvestigationRecommendationContract(
                **_with_fields(rec, diagnostic_next_steps=(bad_step,))
            )
    # All-unsupported recommendation cannot masquerade as PARTIALLY_GROUNDED
    with pytest.raises(ValidationError):
        InvestigationRecommendationContract(
            **_with_fields(
                rec,
                outcome_state="INSUFFICIENT_CONTEXT",
                claims=(unsup_claim,),
                observed_current_evidence_refs=(),
                historical_citations=(),
                validation_status=ClaimValidationStatus.PARTIALLY_GROUNDED,
            )
        )
    with pytest.raises(ValidationError):
        InvestigationRecommendationContract(
            **_with_fields(rec, approval_status="GRANTED")
        )
    with pytest.raises(ValidationError):
        InvestigationRecommendationContract(
            **_with_fields(rec, execution_authority="AUTO_EXECUTE")
        )
    with pytest.raises(ValidationError):
        InvestigationRecommendationContract(
            **_with_fields(rec, risk_assessment_status="LOW_RISK")
        )
    with pytest.raises(ValidationError):
        InvestigationRecommendationContract(
            **_with_fields(
                rec,
                limitations=tuple(
                    lim
                    for lim in rec.limitations
                    if lim != LIMITATION_PHASE6_NOT_ASSESSED_NOT_GRANTED
                ),
            )
        )


def test_recommendation_citation_mutation_evidence_alteration_and_epistemic_inversion() -> None:
    case = load_frozen_phase5_case("EX-03B_insufficient_context")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    adm = validate_phase5_handoff_for_investigation(
        case.raw_handoff, pins=case.pins, principal=sre
    )
    _sem, rec, _p7, chunk, verified_tier1 = build_recommendation_and_phase7_handoff(adm)

    # Altered Tier 1 evidence reference rejected
    with pytest.raises(Phase6ClaimValidationError) as exc_t1:
        validate_recommendation_grounding_and_limitations(
            rec,
            phase5_handoff=adm.handoff,
            verified_tier1_ref_ids=frozenset({"prometheus:series/different_metric"}),
            verified_tier2_chunks={chunk.chunk_id: chunk},
            expected_historical_non_current=False,
        )
    assert exc_t1.value.code == "UNVERIFIED_TIER1_EVIDENCE"

    # Mutated Tier 2 citation excerpt (not substring of verified chunk) rejected
    tampered_cit = type(rec.historical_citations[0])(
        **_with_fields(
            rec.historical_citations[0],
            excerpt="fabricated excerpt not present in chunk text",
        )
    )
    tampered_claims = tuple(
        GroundedClaimContract(
            **_with_fields(c, historical_citations=(tampered_cit,))
        )
        if c.historical_citations
        else c
        for c in rec.claims
    )
    rec_bad_excerpt = InvestigationRecommendationContract(
        **_with_fields(rec, historical_citations=(tampered_cit,), claims=tampered_claims)
    )
    with pytest.raises(Phase6ClaimValidationError) as exc_exc:
        validate_recommendation_grounding_and_limitations(
            rec_bad_excerpt,
            phase5_handoff=adm.handoff,
            verified_tier1_ref_ids=verified_tier1,
            verified_tier2_chunks={chunk.chunk_id: chunk},
            expected_historical_non_current=False,
        )
    assert exc_exc.value.code == "CITATION_EXCERPT_MISMATCH"

    # Altered source_id / chunk_text_sha256 in verified_tier2_chunks rejected
    with pytest.raises(Phase6ClaimValidationError) as exc_missing_chunk:
        validate_recommendation_grounding_and_limitations(
            rec,
            phase5_handoff=adm.handoff,
            verified_tier1_ref_ids=verified_tier1,
            verified_tier2_chunks={},
            expected_historical_non_current=False,
        )
    assert exc_missing_chunk.value.code == "UNVERIFIED_TIER2_CITATION"

    # Non-current flag clearing rejected (FIX-REV-02-NEG)
    with pytest.raises(Phase6ClaimValidationError) as exc_nc:
        validate_recommendation_grounding_and_limitations(
            rec,
            phase5_handoff=adm.handoff,
            verified_tier1_ref_ids=verified_tier1,
            verified_tier2_chunks={chunk.chunk_id: chunk},
            expected_historical_non_current=True,
        )
    assert exc_nc.value.code == "NON_CURRENT_MUTATION"

    # Historical analogy alone cannot promote INSUFFICIENT_CONTEXT to WAITING_FOR_PHASE7
    with pytest.raises(ValidationError):
        InvestigationRecommendationContract(
            **_with_fields(
                rec,
                outcome_state="WAITING_FOR_PHASE7",
                observed_current_evidence_refs=(),
                claims=(
                    GroundedClaimContract(
                        claim_id=CLAIM_ANALOGY_ID,
                        claim_kind=ClaimKind.HISTORICAL_ANALOGY,
                        statement="Analogy alone cannot resolve insufficient context.",
                        historical_citations=(rec.historical_citations[0],),
                        validation_status=ClaimValidationStatus.GROUNDED,
                    ),
                ),
            )
        )


# ============================================================================
# 5. FIX-AUTHZ-01: ALL 30 INCOMING & 29 OUTGOING FORBIDDEN KEYS + CARVE-OUTS
# ============================================================================


def test_fix_authz_01_all_30_incoming_and_29_outgoing_forbidden_keys_and_sentinel_carveouts() -> None:
    assert len(INCOMING_PHASE5_FORBIDDEN_AUTHORITY_KEYS) == 30
    assert len(OUTGOING_PHASE6_FORBIDDEN_AUTHORITY_KEYS) == 29
    assert set(OUTGOING_TOP_LEVEL_SENTINEL_CARVEOUTS.keys()) == {
        "approval_status",
        "execution_authority",
        "risk_assessment_status",
    }

    case = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    base_incoming = load_phase5_handoff_json(case)

    # All 30 incoming keys (including approval_status & execution_authority!) rejected with ZERO carve-outs
    for key in sorted(INCOMING_PHASE5_FORBIDDEN_AUTHORITY_KEYS):
        poisoned = json.loads(json.dumps(base_incoming))
        poisoned[key] = "NOT_GRANTED"
        with pytest.raises(Phase6AuthorityBoundaryError):
            validate_phase5_handoff_for_investigation(
                json.dumps(poisoned).encode("utf-8"),
                pins=case.pins,
                principal=sre,
            )

    # Outgoing authority boundary: valid Phase 7 handoff passes
    adm = validate_phase5_handoff_for_investigation(
        case.raw_handoff, pins=case.pins, principal=sre
    )
    _sem, _rec, p7, _chunk, _t1 = build_recommendation_and_phase7_handoff(adm)
    p7_dict = p7.model_dump(mode="json")
    validate_outgoing_authority_boundary(p7_dict)

    # All 29 outgoing forbidden keys rejected at top level AND nested depth
    for key in sorted(OUTGOING_PHASE6_FORBIDDEN_AUTHORITY_KEYS):
        top_poisoned = dict(p7_dict)
        top_poisoned[key] = "forbidden"
        with pytest.raises(Phase6AuthorityBoundaryError):
            validate_outgoing_authority_boundary(top_poisoned)

        nested_poisoned = json.loads(json.dumps(p7_dict))
        nested_poisoned["recommendation"]["claims"][0][key] = "forbidden"
        with pytest.raises(Phase6AuthorityBoundaryError):
            validate_outgoing_authority_boundary(nested_poisoned)

    # Top-level sentinel carve-outs rejected if value mutated OR nested under claims
    for skey, s_val in OUTGOING_TOP_LEVEL_SENTINEL_CARVEOUTS.items():
        mutated = json.loads(json.dumps(p7_dict))
        mutated[skey] = "OVERRIDDEN"
        with pytest.raises(Phase6AuthorityBoundaryError):
            validate_outgoing_authority_boundary(mutated)

        nested = json.loads(json.dumps(p7_dict))
        nested["recommendation"]["claims"][0][skey] = s_val
        with pytest.raises(Phase6AuthorityBoundaryError):
            validate_outgoing_authority_boundary(nested)

    # Non-executable text guard allows mandatory negation limitations only with explicit flag
    for lim in MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS:
        assert assert_non_executable_text(lim, allow_mandatory_limitation_text=True) == lim
    with pytest.raises(Phase6AuthorityBoundaryError):
        assert_non_executable_text("kubectl delete pod api-0")


# ============================================================================
# 6. FULL-FIELD PHASE 5 -> PHASE 7 PRESERVATION & ROUND-TRIP (A-CT-08)
# ============================================================================


def test_phase7_handoff_retains_all_phase5_fields_and_rejects_mutations() -> None:
    for case_id in (
        "EX-01_supported_phase4_upstream",
        "EX-03A_ambiguous_with_contradiction",
        "EX-03B_insufficient_context",
        "EX-05_rev1_superseded",
    ):
        case = load_frozen_phase5_case(case_id)
        principal = make_principal_for_pins(
            case.pins,
            role=Phase6Role.ADMIN if case.is_superseded else Phase6Role.SRE,
        )
        adm = validate_phase5_handoff_for_investigation(
            case.raw_handoff,
            pins=case.pins,
            principal=principal,
            allow_superseded=case.is_superseded,
        )
        _sem, _rec, p7, chunk, verified_t1 = build_recommendation_and_phase7_handoff(adm)

        # Full preservation verification + canonical JSON round-trip
        validate_phase7_handoff_preservation(
            p7,
            admission=adm,
            verified_tier1_ref_ids=verified_t1,
            verified_tier2_chunks={chunk.chunk_id: chunk},
        )
        raw = serialize_agent_contract(p7)
        assert deserialize_agent_contract(raw, Phase7InvestigationHandoffContract) == p7

    # Mutating any retained Phase 5 provenance/config/code/abstention field rejects
    case = load_frozen_phase5_case("EX-03A_ambiguous_with_contradiction")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    adm = validate_phase5_handoff_for_investigation(
        case.raw_handoff, pins=case.pins, principal=sre
    )
    _sem, _rec, p7, chunk, verified_t1 = build_recommendation_and_phase7_handoff(adm)

    # Re-signed Phase 7 handoff with altered rca_code_revision conflicts with trusted admission
    altered_dict = _with_fields(p7, rca_code_revision="0" * 40)
    draft = Phase7InvestigationHandoffContract.model_construct(**altered_dict)
    hfp = compute_phase7_handoff_fingerprint(draft)
    altered_dict["handoff_fingerprint"] = hfp
    altered_dict["handoff_id"] = derive_phase7_handoff_id(hfp)
    p7_altered_code = Phase7InvestigationHandoffContract(**altered_dict)
    with pytest.raises(Phase6ConsistencyError) as exc_pres:
        validate_phase7_handoff_preservation(
            p7_altered_code,
            admission=adm,
            verified_tier1_ref_ids=verified_t1,
            verified_tier2_chunks={chunk.chunk_id: chunk},
        )
    assert exc_pres.value.code == "PHASE5_PRESERVATION_MISMATCH"

    # Invalid status/abstention combination rejected standalone
    with pytest.raises(ValidationError):
        Phase7InvestigationHandoffContract(
            **_with_fields(p7, phase5_abstention_reason=None)
        )

    # Historical citation corpus_generation_id mismatch against semantic_identity rejected
    sem_other_corpus = build_semantic_identity_from_admission(
        adm, corpus_generation_id=UUID("81818181-8181-4818-8818-818181818181")
    )
    with pytest.raises(ValidationError):
        Phase7InvestigationHandoffContract(
            **_with_fields(p7, semantic_identity=sem_other_corpus)
        )


# ============================================================================
# 7. AST LAYER-2 / LAYER-3 ACYCLIC IMPORT ISOLATION AUDIT
# ============================================================================


def test_validation_module_ast_import_isolation() -> None:
    val_path = Path(__file__).resolve().parents[2] / "app" / "agents" / "validation.py"
    tree = ast.parse(val_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)

    forbidden_prefixes = (
        "sqlalchemy",
        "asyncpg",
        "psycopg",
        "pymilvus",
        "milvus",
        "redis",
        "kafka",
        "aiokafka",
        "confluent_kafka",
        "httpx",
        "requests",
        "aiohttp",
        "urllib",
        "socket",
        "subprocess",
        "fastapi",
        "starlette",
        "langgraph",
        "langchain",
        "nemoguardrails",
        "openai",
        "anthropic",
        "google.genai",
    )
    violations = [
        mod
        for mod in sorted(imported)
        if any(mod == pref or mod.startswith(f"{pref}.") for pref in forbidden_prefixes)
    ]
    assert violations == [], f"Forbidden imports in app/agents/validation.py: {violations}"


def test_y1_r1_repairs_section_path_epistemic_rollup_and_cli_commands() -> None:
    case = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    adm = validate_phase5_handoff_for_investigation(
        case.raw_handoff, pins=case.pins, principal=sre
    )
    _sem, rec, _p7, chunk, verified_t1 = build_recommendation_and_phase7_handoff(adm)

    # BLK-6.2-Y1-01: Altered citation section_path vs verified KnowledgeChunkContract rejected
    bad_sec_cit = type(rec.historical_citations[0])(
        **_with_fields(rec.historical_citations[0], section_path="Tampered/Section")
    )
    bad_sec_claims = tuple(
        GroundedClaimContract(**_with_fields(c, historical_citations=(bad_sec_cit,)))
        if c.historical_citations
        else c
        for c in rec.claims
    )
    rec_bad_sec = InvestigationRecommendationContract(
        **_with_fields(rec, historical_citations=(bad_sec_cit,), claims=bad_sec_claims)
    )
    with pytest.raises(Phase6ClaimValidationError) as exc_sec:
        validate_recommendation_grounding_and_limitations(
            rec_bad_sec,
            phase5_handoff=adm.handoff,
            verified_tier1_ref_ids=verified_t1,
            verified_tier2_chunks={chunk.chunk_id: chunk},
            expected_historical_non_current=False,
        )
    assert exc_sec.value.code == "CITATION_PROVENANCE_MISMATCH"

    # BLK-6.2-Y1-02: DIAGNOSTIC_FACT forbids historical_citations; CONTESTED claim forbids top-level GROUNDED
    with pytest.raises(ValidationError):
        GroundedClaimContract(
            claim_id=CLAIM_FACT_ID,
            claim_kind=ClaimKind.DIAGNOSTIC_FACT,
            statement="Observed 503 rate.",
            supporting_tier1_refs=("prometheus:series/payment_503_rate",),
            historical_citations=(rec.historical_citations[0],),
            validation_status=ClaimValidationStatus.GROUNDED,
        )
    contested_fact = GroundedClaimContract(
        claim_id=CLAIM_FACT_ID,
        claim_kind=ClaimKind.DIAGNOSTIC_FACT,
        statement="Contested observation.",
        supporting_tier1_refs=("prometheus:series/payment_503_rate",),
        contradictory_tier1_refs=("prometheus:series/payment_200_ok",),
        validation_status=ClaimValidationStatus.CONTESTED_BY_CONTRADICTION,
    )
    with pytest.raises(ValidationError):
        InvestigationRecommendationContract(
            **_with_fields(
                rec,
                claims=(contested_fact,),
                observed_current_evidence_refs=("prometheus:series/payment_503_rate",),
                contradictory_evidence_refs=("prometheus:series/payment_200_ok",),
                historical_citations=(),
                validation_status=ClaimValidationStatus.GROUNDED,
            )
        )

    # BLK-6.2-Y1-03: Executable shell/runtime/cloud CLI commands rejected
    for cmd in (
        "Run python -c 'import os; os.system(\"reboot\")' on host.",
        "Run kill -9 12345 on worker process.",
        "Execute aws ec2 reboot-instances --instance-ids i-123.",
        "Execute gcloud compute instances-delete prod-1.",
    ):
        with pytest.raises(Phase6AuthorityBoundaryError):
            assert_non_executable_text(cmd)
        with pytest.raises(ValidationError):
            InvestigationRecommendationContract(
                **_with_fields(rec, diagnostic_next_steps=(cmd,))
            )
