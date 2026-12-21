"""Semantic identity, replay, conflict, reinvestigation & fencing fixtures (Task 6.2-I1)."""

from __future__ import annotations

import ast
import json
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError

from app.agents.contracts import (
    AttemptKind,
    AttemptOutcome,
    ClaimKind,
    ClaimValidationStatus,
    ExecutionAttemptIdentity,
    GroundedClaimContract,
    InvestigationCheckpointContract,
    InvestigationDeliveryIdentity,
    InvestigationGraphNode,
    InvestigationLifecycleState,
    InvestigationRecommendationContract,
    InvestigationSemanticIdentity,
    InvestigationTriggerMode,
    LLMTokenUsageContract,
    Phase6AuthorityBoundaryError,
    Phase6AuthorizationError,
    Phase6ClaimValidationError,
    Phase6ConflictError,
    Phase6ConsistencyError,
    Phase6Role,
    Phase6SerializationError,
    Phase7InvestigationHandoffContract,
    ReinvestigateRequest,
    ReinvestigationReason,
    StartInvestigationRequest,
    ThreadIdentity,
    compute_checkpoint_fingerprint,
    compute_phase7_handoff_fingerprint,
    compute_request_payload_fingerprint,
    derive_investigation_id,
    derive_phase7_handoff_id,
    derive_request_id,
    derive_thread_id,
    deserialize_agent_contract,
    project_agent_contract,
    serialize_agent_contract,
)
from app.agents.validation import (
    ReplayOrReinvestigationDisposition,
    assert_non_executable_text,
    bind_investigation_request_and_thread,
    classify_semantic_identity_diff,
    evaluate_mid_flight_staleness,
    validate_fenced_checkpoint_commit,
    validate_idempotency_and_reinvestigation,
    validate_outgoing_authority_boundary,
    validate_phase5_handoff_for_investigation,
    validate_phase7_handoff_preservation,
    validate_recommendation_grounding_and_limitations,
)
from app.knowledge.contracts import (
    DistanceMetric,
    KnowledgeCitationContract,
    RetrievalHitContract,
)
from tests.phase6.conftest import (
    CLAIM_ANALOGY_ID,
    build_recommendation_and_phase7_handoff,
    build_semantic_identity_from_admission,
    load_all_frozen_phase5_cases,
    load_frozen_phase5_case,
    make_principal_for_pins,
)

T0 = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)
T1 = datetime(2026, 12, 21, 10, 5, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 12, 21, 10, 10, 0, tzinfo=timezone.utc)
T3 = datetime(2026, 12, 21, 10, 20, 0, tzinfo=timezone.utc)

CLAIM_W1 = UUID("81818181-8181-4818-8818-818181818181")
CLAIM_W2 = UUID("82828282-8282-4828-8828-828282828282")
TR_1 = UUID("83838383-8383-4838-8838-838383838383")
TR_2 = UUID("84848484-8484-4848-8848-848484848484")
DISC_1 = UUID("85858585-8585-4858-8858-858585858585")
DISC_2 = UUID("86868686-8686-4868-8868-868686868686")
CORPUS_GEN_2 = UUID("87878787-8787-4878-8878-878787878787")


def _with_fields(model: Any, **updates: Any) -> dict[str, Any]:
    return {**dict(model.__dict__), **updates}


def _make_start_req_from_sem(
    sem: InvestigationSemanticIdentity,
    *,
    idempotency_key: str,
    use_analysis_selector: bool = False,
    allow_superseded: bool = False,
) -> StartInvestigationRequest:
    base: dict[str, Any] = {
        "idempotency_key": idempotency_key,
        "trigger_mode": InvestigationTriggerMode.EXPLICIT_AUTHORIZED_INVOCATION,
        "incident_id": None if use_analysis_selector else sem.incident_id,
        "analysis_id": sem.analysis_id if use_analysis_selector else None,
        "allow_superseded": allow_superseded,
        "corpus_generation_id": sem.corpus_generation_id,
        "corpus_manifest_fingerprint": sem.corpus_manifest_fingerprint,
        "policy_version": sem.policy_version,
        "policy_fingerprint": sem.policy_fingerprint,
        "prompt_template_version": sem.prompt_template_version,
        "prompt_bundle_fingerprint": sem.prompt_bundle_fingerprint,
        "model_provider": sem.model_provider,
        "model_id": sem.model_id,
        "model_params_fingerprint": sem.model_params_fingerprint,
        "request_payload_fingerprint": "0" * 64,
    }
    base["request_payload_fingerprint"] = compute_request_payload_fingerprint(
        StartInvestigationRequest.model_construct(**base)
    )
    return StartInvestigationRequest(**base)


def _make_reinv_req_from_sem(
    sem: InvestigationSemanticIdentity,
    *,
    idempotency_key: str,
    supersedes_investigation_id: UUID,
    reason: ReinvestigationReason,
    use_analysis_selector: bool = False,
    allow_superseded: bool = False,
) -> ReinvestigateRequest:
    base: dict[str, Any] = {
        "idempotency_key": idempotency_key,
        "trigger_mode": InvestigationTriggerMode.EXPLICIT_AUTHORIZED_INVOCATION,
        "supersedes_investigation_id": supersedes_investigation_id,
        "reinvestigation_reason": reason,
        "reanalysis_discriminator": sem.reanalysis_discriminator,
        "incident_id": None if use_analysis_selector else sem.incident_id,
        "analysis_id": sem.analysis_id if use_analysis_selector else None,
        "allow_superseded": allow_superseded,
        "corpus_generation_id": sem.corpus_generation_id,
        "corpus_manifest_fingerprint": sem.corpus_manifest_fingerprint,
        "policy_version": sem.policy_version,
        "policy_fingerprint": sem.policy_fingerprint,
        "prompt_template_version": sem.prompt_template_version,
        "prompt_bundle_fingerprint": sem.prompt_bundle_fingerprint,
        "model_provider": sem.model_provider,
        "model_id": sem.model_id,
        "model_params_fingerprint": sem.model_params_fingerprint,
        "request_payload_fingerprint": "0" * 64,
    }
    base["request_payload_fingerprint"] = compute_request_payload_fingerprint(
        ReinvestigateRequest.model_construct(**base)
    )
    return ReinvestigateRequest(**base)


# ============================================================================
# EXIT GATE 1: EQUIVALENT SEMANTIC INPUTS PRODUCE IDENTICAL IDENTITIES
# ============================================================================


def test_exit_gate_1_equivalent_semantic_inputs_produce_identical_identities() -> None:
    case = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    adm = validate_phase5_handoff_for_investigation(
        case.raw_handoff, pins=case.pins, principal=sre
    )
    sem_a = build_semantic_identity_from_admission(adm)

    # Reconstruct from reversed dict key order and from wire JSON round-trip
    raw_dict = sem_a.model_dump(mode="json")
    reversed_json = json.dumps(dict(reversed(list(raw_dict.items())))).encode("utf-8")
    sem_b = deserialize_agent_contract(reversed_json, InvestigationSemanticIdentity)
    sem_c = InvestigationSemanticIdentity(**dict(reversed(list(sem_a.__dict__.items()))))

    assert sem_a == sem_b == sem_c
    assert derive_investigation_id(sem_a) == derive_investigation_id(sem_b) == derive_investigation_id(sem_c)
    assert (
        derive_thread_id(sem_a.tenant_id, derive_investigation_id(sem_a))
        == derive_thread_id(sem_b.tenant_id, derive_investigation_id(sem_b))
    )
    assert serialize_agent_contract(sem_a) == serialize_agent_contract(sem_b)

    # Request payload fingerprint ignores idempotency_key so identical payloads yield equal fingerprints
    r1 = _make_start_req_from_sem(sem_a, idempotency_key="idem-k1")
    r2 = _make_start_req_from_sem(sem_a, idempotency_key="idem-k2")
    assert r1.request_payload_fingerprint == r2.request_payload_fingerprint
    assert derive_request_id(sem_a.tenant_id, sem_a.environment, "idem-k1") != derive_request_id(
        sem_a.tenant_id, sem_a.environment, "idem-k2"
    )


# ============================================================================
# EXIT GATE 2: DELIVERY, ATTEMPTS, AND TOKEN USAGE NEVER ALTER SEMANTIC IDENTITY
# ============================================================================


def test_exit_gate_2_delivery_attempts_and_token_usage_do_not_change_semantic_identity() -> None:
    case = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    adm = validate_phase5_handoff_for_investigation(
        case.raw_handoff, pins=case.pins, principal=sre
    )
    sem = build_semantic_identity_from_admission(adm)
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(sem.tenant_id, inv_id)

    # Multiple distinct transport deliveries & retries with varying provider IDs and token counts
    deliveries = [
        InvestigationDeliveryIdentity(
            delivery_id=UUID(f"10000000-0000-4000-8000-00000000000{i}"),
            http_request_id=f"http-req-{i}",
            correlation_id=f"corr-{i}",
            agent_event_id=UUID(f"20000000-0000-4000-8000-00000000000{i}"),
            received_at_utc=T0 if i == 1 else T1,
        )
        for i in (1, 2, 3)
    ]
    attempts = [
        ExecutionAttemptIdentity(
            attempt_id=UUID(f"30000000-0000-4000-8000-00000000000{i}"),
            attempt_number=i,
            attempt_kind=AttemptKind.LLM_CALL,
            claim_token=CLAIM_W1 if i == 1 else CLAIM_W2,
            lease_expires_at_utc=T3,
            llm_call_id=UUID(f"40000000-0000-4000-8000-00000000000{i}"),
            provider_request_id=f"prov-req-{i}",
            token_usage=LLMTokenUsageContract(
                input_tokens=1000 * i,
                output_tokens=200 * i,
                cache_read_tokens=50 * i,
                cache_write_tokens=10 * i,
            ),
            attempt_outcome=(
                AttemptOutcome.RECOVERABLE_FAILURE if i == 1 else AttemptOutcome.COMMITTED
            ),
            started_at_utc=T0,
            finished_at_utc=T1 if i == 1 else T2,
            duration_seconds=Decimal(f"{15 * i}.0000"),
        )
        for i in (1, 2)
    ]
    assert len({d.delivery_id for d in deliveries}) == 3
    assert len({a.attempt_id for a in attempts}) == 2
    assert attempts[0].token_usage != attempts[1].token_usage
    # Semantic identity and thread identity remain strictly invariant
    assert derive_investigation_id(sem) == inv_id
    assert derive_thread_id(sem.tenant_id, derive_investigation_id(sem)) == tid

    # All 13 frozen excluded fields rejected by InvestigationSemanticIdentity
    for excluded_key, excluded_val in (
        ("idempotency_key", "k1"),
        ("request_id", str(inv_id)),
        ("delivery_id", str(deliveries[0].delivery_id)),
        ("http_request_id", "http-1"),
        ("correlation_id", "corr-1"),
        ("attempt_id", str(attempts[0].attempt_id)),
        ("attempt_number", 1),
        ("claim_token", str(CLAIM_W1)),
        ("worker_id", "worker-1"),
        ("wall_clock_timestamp", "2026-12-21T10:00:00Z"),
        ("llm_provider_request_id", "prov-1"),
        ("token_usage", {"input_tokens": 1, "output_tokens": 1}),
        ("elapsed_ms", 123),
    ):
        with pytest.raises(ValidationError):
            InvestigationSemanticIdentity(**_with_fields(sem, **{excluded_key: excluded_val}))


# ============================================================================
# EXIT GATE 3: CONFLICTING REUSE OF REQUEST BINDINGS & LEASE FENCING REJECT
# ============================================================================


def test_exit_gate_3_replay_resume_conflict_and_fenced_writer_oracles() -> None:
    case = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    adm = validate_phase5_handoff_for_investigation(
        case.raw_handoff, pins=case.pins, principal=sre
    )
    sem = build_semantic_identity_from_admission(adm)
    start_req = _make_start_req_from_sem(sem, idempotency_key="idem-fixed-1")
    req_binding, thread_binding = bind_investigation_request_and_thread(
        start_req, admission=adm, principal=sre, semantic_identity=sem
    )

    # 1) Replay on terminal thread -> IDEMPOTENT_REPLAY_RETURN_RETAINED
    assert (
        validate_idempotency_and_reinvestigation(
            sem,
            idempotency_key="idem-fixed-1",
            incoming_payload_fingerprint=start_req.request_payload_fingerprint,
            principal=sre,
            existing_request_for_key=req_binding,
            existing_investigation_for_incident=sem,
            existing_thread_state=InvestigationLifecycleState.WAITING_FOR_PHASE7,
        )
        == ReplayOrReinvestigationDisposition.IDEMPOTENT_REPLAY_RETURN_RETAINED
    )

    # 2) Replay on unfinished RUNNING/ADMITTED thread -> RESUME_EXISTING_UNFINISHED
    assert (
        validate_idempotency_and_reinvestigation(
            sem,
            idempotency_key="idem-fixed-1",
            incoming_payload_fingerprint=start_req.request_payload_fingerprint,
            principal=sre,
            existing_request_for_key=req_binding,
            existing_investigation_for_incident=sem,
            existing_thread_state=InvestigationLifecycleState.RUNNING,
        )
        == ReplayOrReinvestigationDisposition.RESUME_EXISTING_UNFINISHED
    )

    # 3) Conflicting reuse of idempotency_key with different payload fingerprint -> 409 conflict
    sem_diff_model = InvestigationSemanticIdentity(**_with_fields(sem, model_id="llama3.1:70b"))
    req_diff = _make_start_req_from_sem(sem_diff_model, idempotency_key="idem-fixed-1")
    with pytest.raises(Phase6ConflictError) as exc_fp:
        validate_idempotency_and_reinvestigation(
            sem_diff_model,
            idempotency_key="idem-fixed-1",
            incoming_payload_fingerprint=req_diff.request_payload_fingerprint,
            principal=sre,
            existing_request_for_key=req_binding,
            existing_investigation_for_incident=sem,
        )
    assert exc_fp.value.code == "REQUEST_IDENTITY_CONFLICT"

    # 4) Conflicting reuse where bound_investigation_id mismatches incoming semantic identity -> 409 conflict
    with pytest.raises(Phase6ConflictError) as exc_bind:
        validate_idempotency_and_reinvestigation(
            sem_diff_model,
            idempotency_key="idem-fixed-1",
            incoming_payload_fingerprint=start_req.request_payload_fingerprint,
            principal=sre,
            existing_request_for_key=req_binding,
            existing_investigation_for_incident=sem,
        )
    assert exc_bind.value.code == "REQUEST_IDENTITY_CONFLICT"

    # 5) Lease fencing (FIX-ID-02): active claim_token succeeds, stale claim_token / rev rejects
    chk2_base: dict[str, Any] = {
        "thread_id": thread_binding.thread_id,
        "investigation_id": thread_binding.investigation_id,
        "tenant_id": thread_binding.tenant_id,
        "environment": thread_binding.environment,
        "state_revision": 2,
        "graph_transition_id": TR_2,
        "node_name": InvestigationGraphNode.GATHER_CONTEXT,
        "lifecycle_state": InvestigationLifecycleState.RUNNING,
        "claim_token": CLAIM_W2,
        "historical_non_current": False,
        "committed_tool_call_ids": (),
        "validated_summary_text": "Worker 2 valid fenced commit.",
        "checkpoint_fingerprint": "0" * 64,
        "committed_at_utc": T1,
    }
    chk2_base["checkpoint_fingerprint"] = compute_checkpoint_fingerprint(
        InvestigationCheckpointContract.model_construct(**chk2_base)
    )
    chk2 = InvestigationCheckpointContract(**chk2_base)

    # Valid current lease holder W2 commits cleanly
    validate_fenced_checkpoint_commit(
        thread_binding,
        active_claim_token=CLAIM_W2,
        attempt_claim_token=CLAIM_W2,
        expected_state_revision=1,
        next_checkpoint=chk2,
    )
    # Stale worker W1 holding superseded CLAIM_W1 rejected
    with pytest.raises(Phase6ConflictError) as exc_stale_writer:
        validate_fenced_checkpoint_commit(
            thread_binding,
            active_claim_token=CLAIM_W2,
            attempt_claim_token=CLAIM_W1,
            expected_state_revision=1,
            next_checkpoint=chk2,
        )
    assert exc_stale_writer.value.code == "FENCED_STALE_WRITER_REJECTED"

    # Stale expected_state_revision rejected
    with pytest.raises(Phase6ConflictError) as exc_stale_rev:
        validate_fenced_checkpoint_commit(
            thread_binding,
            active_claim_token=CLAIM_W2,
            attempt_claim_token=CLAIM_W2,
            expected_state_revision=2,
            next_checkpoint=chk2,
        )
    assert exc_stale_rev.value.code == "FENCED_STALE_WRITER_REJECTED"

    # Terminal thread rejects any further checkpoint commit
    term_thread = ThreadIdentity(
        **_with_fields(
            thread_binding,
            state_revision=2,
            lifecycle_state=InvestigationLifecycleState.WAITING_FOR_PHASE7,
        )
    )
    with pytest.raises(Phase6ConflictError) as exc_term:
        validate_fenced_checkpoint_commit(
            term_thread,
            active_claim_token=CLAIM_W2,
            attempt_claim_token=CLAIM_W2,
            expected_state_revision=2,
            next_checkpoint=chk2,
        )
    assert exc_term.value.code == "THREAD_ALREADY_TERMINAL"


# ============================================================================
# EXIT GATE 4: ALL 6 APPROVED REINVESTIGATION FACTORS FOLLOW FROZEN RULES
# ============================================================================


def test_exit_gate_4_all_six_approved_reinvestigation_factors_and_negative_oracles() -> None:
    case = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    viewer = make_principal_for_pins(case.pins, role=Phase6Role.VIEWER)
    adm = validate_phase5_handoff_for_investigation(
        case.raw_handoff, pins=case.pins, principal=sre
    )
    sem_1 = build_semantic_identity_from_admission(adm)
    inv_1 = derive_investigation_id(sem_1)
    tid_1 = derive_thread_id(sem_1.tenant_id, inv_1)

    factor_mutations: tuple[tuple[ReinvestigationReason, dict[str, Any]], ...] = (
        (
            ReinvestigationReason.CHANGED_CONTEXT,
            {"incident_revision": sem_1.incident_revision + 1},
        ),
        (
            ReinvestigationReason.CHANGED_CORPUS_GENERATION,
            {"corpus_generation_id": CORPUS_GEN_2, "corpus_manifest_fingerprint": "1" * 64},
        ),
        (
            ReinvestigationReason.CHANGED_POLICY,
            {"policy_version": "phase6-policy/2.0", "policy_fingerprint": "2" * 64},
        ),
        (
            ReinvestigationReason.CHANGED_PROMPT,
            {"prompt_template_version": "phase6-prompt/2.0", "prompt_bundle_fingerprint": "3" * 64},
        ),
        (
            ReinvestigationReason.CHANGED_MODEL,
            {"model_id": "qwen2.5:32b-instruct", "model_params_fingerprint": "4" * 64},
        ),
        (
            ReinvestigationReason.EXPLICIT_REANALYSIS_DISCRIMINATOR,
            {"reanalysis_discriminator": DISC_1},
        ),
    )

    for idx, (reason, updates) in enumerate(factor_mutations, start=1):
        sem_2 = InvestigationSemanticIdentity(**_with_fields(sem_1, **updates))
        inv_2 = derive_investigation_id(sem_2)
        tid_2 = derive_thread_id(sem_2.tenant_id, inv_2)
        assert inv_2 != inv_1
        assert tid_2 != tid_1
        assert classify_semantic_identity_diff(sem_1, sem_2) == frozenset({reason})

        # Approved reinvestigation by SRE with matching reason succeeds
        reinv_req = _make_reinv_req_from_sem(
            sem_2,
            idempotency_key=f"idem-reinv-{idx}",
            supersedes_investigation_id=inv_1,
            reason=reason,
        )
        disp = validate_idempotency_and_reinvestigation(
            sem_2,
            idempotency_key=reinv_req.idempotency_key,
            incoming_payload_fingerprint=reinv_req.request_payload_fingerprint,
            principal=sre,
            existing_request_for_key=None,
            existing_investigation_for_incident=sem_1,
            explicit_reinvestigate=True,
            reinvestigation_reason=reason,
        )
        assert disp == ReplayOrReinvestigationDisposition.ADMIT_DELIBERATE_REINVESTIGATION

        # Viewer lacking INVESTIGATION_REINVESTIGATE denied
        with pytest.raises(Phase6AuthorizationError) as exc_viewer:
            validate_idempotency_and_reinvestigation(
                sem_2,
                idempotency_key=reinv_req.idempotency_key,
                incoming_payload_fingerprint=reinv_req.request_payload_fingerprint,
                principal=viewer,
                existing_request_for_key=None,
                existing_investigation_for_incident=sem_1,
                explicit_reinvestigate=True,
                reinvestigation_reason=reason,
            )
        assert exc_viewer.value.code == "CAPABILITY_DENIED"

        # Mismatched declared reason rejected (cannot hide one change behind another)
        wrong_reason = (
            ReinvestigationReason.CHANGED_POLICY
            if reason != ReinvestigationReason.CHANGED_POLICY
            else ReinvestigationReason.CHANGED_PROMPT
        )
        with pytest.raises(Phase6ConflictError) as exc_wrong:
            validate_idempotency_and_reinvestigation(
                sem_2,
                idempotency_key=f"idem-wrong-{idx}",
                incoming_payload_fingerprint=reinv_req.request_payload_fingerprint,
                principal=sre,
                existing_request_for_key=None,
                existing_investigation_for_incident=sem_1,
                explicit_reinvestigate=True,
                reinvestigation_reason=wrong_reason,
            )
        assert exc_wrong.value.code == "REINVESTIGATION_REASON_MISMATCH"

    # Silent model switch alongside corpus change rejected under CHANGED_CORPUS_GENERATION
    sem_silent_model = InvestigationSemanticIdentity(
        **_with_fields(
            sem_1,
            corpus_generation_id=CORPUS_GEN_2,
            model_id="stealth-fallback-model",
        )
    )
    with pytest.raises(Phase6ConflictError) as exc_model:
        validate_idempotency_and_reinvestigation(
            sem_silent_model,
            idempotency_key="idem-stealth-model",
            incoming_payload_fingerprint="a" * 64,
            principal=sre,
            existing_request_for_key=None,
            existing_investigation_for_incident=sem_1,
            explicit_reinvestigate=True,
            reinvestigation_reason=ReinvestigationReason.CHANGED_CORPUS_GENERATION,
        )
    assert exc_model.value.code == "MODEL_PROVENANCE_MISMATCH"


# ============================================================================
# EXIT GATE 5: LEGITIMATE NEW INPUTS RECEIVE NEW BINDINGS (NOT TAMPERING)
# ============================================================================


def test_exit_gate_5_legitimate_new_inputs_receive_new_bindings_and_mid_flight_staleness() -> None:
    # 1) Two distinct legitimate incidents (EX-01 and EX-02) receive distinct valid bindings
    case1 = load_frozen_phase5_case("EX-01_supported_phase4_upstream")
    case2 = load_frozen_phase5_case("EX-02_supported_multihop_propagation")
    sre1 = make_principal_for_pins(case1.pins, role=Phase6Role.SRE)
    sre2 = make_principal_for_pins(case2.pins, role=Phase6Role.SRE)
    adm1 = validate_phase5_handoff_for_investigation(case1.raw_handoff, pins=case1.pins, principal=sre1)
    adm2 = validate_phase5_handoff_for_investigation(case2.raw_handoff, pins=case2.pins, principal=sre2)

    sem1 = build_semantic_identity_from_admission(adm1)
    sem2 = build_semantic_identity_from_admission(adm2)
    req1 = _make_start_req_from_sem(sem1, idempotency_key="idem-inc-1")
    req2 = _make_start_req_from_sem(sem2, idempotency_key="idem-inc-2")

    req_id_1, thr_1 = bind_investigation_request_and_thread(
        req1, admission=adm1, principal=sre1, semantic_identity=sem1
    )
    req_id_2, thr_2 = bind_investigation_request_and_thread(
        req2, admission=adm2, principal=sre2, semantic_identity=sem2
    )
    assert req_id_1.bound_investigation_id != req_id_2.bound_investigation_id
    assert thr_1.thread_id != thr_2.thread_id
    assert thr_1.supersedes_investigation_id is None
    assert thr_2.supersedes_investigation_id is None

    # 2) Real Phase 5 incident advancing rev1 (superseded) -> rev2 (current) yields linked distinct bindings
    rev1_case = load_frozen_phase5_case("EX-05_rev1_superseded")
    rev2_case = load_frozen_phase5_case("EX-05_rev2_current")
    admin5 = make_principal_for_pins(rev1_case.pins, role=Phase6Role.ADMIN)
    adm_r1 = validate_phase5_handoff_for_investigation(
        rev1_case.raw_handoff, pins=rev1_case.pins, principal=admin5, allow_superseded=True
    )
    adm_r2 = validate_phase5_handoff_for_investigation(
        rev2_case.raw_handoff, pins=rev2_case.pins, principal=admin5, allow_superseded=False
    )
    sem_r1 = build_semantic_identity_from_admission(adm_r1)
    sem_r2 = build_semantic_identity_from_admission(adm_r2)

    req_r1 = _make_start_req_from_sem(
        sem_r1,
        idempotency_key="idem-ex05-r1",
        use_analysis_selector=True,
        allow_superseded=True,
    )
    _rid_r1, thr_r1 = bind_investigation_request_and_thread(
        req_r1, admission=adm_r1, principal=admin5, semantic_identity=sem_r1
    )
    assert thr_r1.historical_non_current is True

    # Mid-flight staleness check on rev1 thread when authoritative revision advances to rev2
    assert evaluate_mid_flight_staleness(thr_r1, latest_authoritative_incident_revision=1) is False
    assert evaluate_mid_flight_staleness(thr_r1, latest_authoritative_incident_revision=2) is True
    assert thr_r1.incident_revision == 1  # pinned thread never mutated

    # Legitimate rev2 reinvestigation superseding rev1 thread
    req_r2 = _make_reinv_req_from_sem(
        sem_r2,
        idempotency_key="idem-ex05-r2",
        supersedes_investigation_id=thr_r1.investigation_id,
        reason=ReinvestigationReason.CHANGED_CONTEXT,
    )
    _rid_r2, thr_r2 = bind_investigation_request_and_thread(
        req_r2, admission=adm_r2, principal=admin5, semantic_identity=sem_r2
    )
    assert thr_r2.investigation_id != thr_r1.investigation_id
    assert thr_r2.thread_id != thr_r1.thread_id
    assert thr_r2.supersedes_investigation_id == thr_r1.investigation_id
    assert thr_r2.reinvestigation_reason == ReinvestigationReason.CHANGED_CONTEXT
    assert thr_r2.historical_non_current is False

    # 3) Tampered request/semantic mismatch rejected (distinct from legitimate new input)
    tampered_sem = InvestigationSemanticIdentity(**_with_fields(sem1, policy_version="tampered/9.9"))
    with pytest.raises(Phase6ConsistencyError) as exc_tamper:
        bind_investigation_request_and_thread(
            req1, admission=adm1, principal=sre1, semantic_identity=tampered_sem
        )
    assert exc_tamper.value.code == "REQUEST_SEMANTIC_MISMATCH"

    # Cross-incident comparison rejected (not confused with reinvestigation)
    if sem1.tenant_id == sem2.tenant_id and sem1.environment == sem2.environment:
        with pytest.raises(Phase6ConsistencyError) as exc_inc:
            classify_semantic_identity_diff(sem1, sem2)
        assert exc_inc.value.code == "EXISTING_INVESTIGATION_INCIDENT_MISMATCH"
    else:
        with pytest.raises(Phase6AuthorizationError) as exc_ten:
            classify_semantic_identity_diff(sem1, sem2)
        assert exc_ten.value.code == "TENANT_SCOPE_MISMATCH"

    # Reject bool-as-int or regressed revision in mid-flight staleness check
    with pytest.raises(Phase6ConsistencyError):
        evaluate_mid_flight_staleness(thr_r2, latest_authoritative_incident_revision=True)  # type: ignore[arg-type]
    with pytest.raises(Phase6ConsistencyError):
        evaluate_mid_flight_staleness(thr_r2, latest_authoritative_incident_revision=1)


# ============================================================================
# TASK 6.2-T1 QUALIFICATION: FULL-FIELD EQUALITY, 8 MUTATION DIMENSIONS & DAG
# ============================================================================


def test_t1_qualification_full_field_equality_uncertainty_and_limitations() -> None:
    """Every one of the 8 authentic frozen Phase 5 handoffs preserves all fields, uncertainty & limitations."""
    for case in load_all_frozen_phase5_cases():
        role = Phase6Role.ADMIN if case.is_superseded else Phase6Role.SRE
        principal = make_principal_for_pins(case.pins, role=role)
        adm = validate_phase5_handoff_for_investigation(
            case.raw_handoff,
            pins=case.pins,
            principal=principal,
            allow_superseded=case.is_superseded,
        )
        _sem, rec, p7, chunk, verified_t1 = build_recommendation_and_phase7_handoff(adm)
        validate_phase7_handoff_preservation(
            p7,
            admission=adm,
            verified_tier1_ref_ids=verified_t1,
            verified_tier2_chunks={chunk.chunk_id: chunk},
        )
        raw = serialize_agent_contract(p7)
        roundtripped = deserialize_agent_contract(raw, Phase7InvestigationHandoffContract)
        assert roundtripped == p7
        proj = project_agent_contract(p7)
        assert proj["phase5_analysis_status"] == adm.phase5_analysis_status.value
        assert proj["phase5_abstention_reason"] == (
            adm.phase5_abstention_reason.value if adm.phase5_abstention_reason else None
        )
        assert proj["historical_non_current"] is adm.historical_non_current
        assert proj["upstream_confidence_method"] == "HEURISTIC_UNCALIBRATED"
        assert proj["upstream_validation_status"] == "EVIDENCE_CHECKED"
        assert proj["affected_scope_semantics"] == "POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"
        assert proj["risk_assessment_status"] == "NOT_ASSESSED"
        assert proj["approval_status"] == "NOT_GRANTED"
        assert proj["execution_authority"] == "NONE"
        assert proj["requires_phase7_governance"] is True
        assert set(adm.mandatory_limitations).issubset(set(proj["limitations"]))
        assert set(rec.limitations).issubset(set(proj["limitations"]))


def test_t1_qualification_all_eight_mutation_dimensions_and_benign_diagnostic_acceptance() -> None:
    """Qualify all 8 required mutation dimensions + historical-similarity non-rewriting + benign diagnostic text."""
    case = load_frozen_phase5_case("EX-03B_insufficient_context")
    sre = make_principal_for_pins(case.pins, role=Phase6Role.SRE)
    adm = validate_phase5_handoff_for_investigation(
        case.raw_handoff, pins=case.pins, principal=sre
    )
    sem, rec, p7, chunk, verified_t1 = build_recommendation_and_phase7_handoff(adm)

    # 1) Evidence IDs mutation
    with pytest.raises(Phase6ClaimValidationError):
        validate_recommendation_grounding_and_limitations(
            rec,
            phase5_handoff=adm.handoff,
            verified_tier1_ref_ids=frozenset({"prometheus:series/altered_ref"}),
            verified_tier2_chunks={chunk.chunk_id: chunk},
            expected_historical_non_current=False,
        )

    # 2) Source revision / chunk provenance mutation
    mutated_cit = KnowledgeCitationContract(
        **_with_fields(rec.historical_citations[0], document_revision_id=CLAIM_W1)
    )
    mutated_claims = tuple(
        GroundedClaimContract(**_with_fields(c, historical_citations=(mutated_cit,)))
        if c.historical_citations
        else c
        for c in rec.claims
    )
    rec_bad_rev = InvestigationRecommendationContract(
        **_with_fields(rec, historical_citations=(mutated_cit,), claims=mutated_claims)
    )
    with pytest.raises(Phase6ClaimValidationError):
        validate_recommendation_grounding_and_limitations(
            rec_bad_rev,
            phase5_handoff=adm.handoff,
            verified_tier1_ref_ids=verified_t1,
            verified_tier2_chunks={chunk.chunk_id: chunk},
            expected_historical_non_current=False,
        )

    # 3) Tenant mutation
    rec_bad_tenant = InvestigationRecommendationContract.model_construct(
        **_with_fields(rec, tenant_id=CLAIM_W2)
    )
    with pytest.raises((Phase6ClaimValidationError, ValidationError)):
        validate_recommendation_grounding_and_limitations(
            rec_bad_tenant,
            phase5_handoff=adm.handoff,
            verified_tier1_ref_ids=verified_t1,
            verified_tier2_chunks={chunk.chunk_id: chunk},
            expected_historical_non_current=False,
        )

    # 4) Identity & 5) Fingerprint mutations (re-signed handoff with altered rca_policy_fingerprint)
    bad_fp_dict = _with_fields(p7, rca_policy_fingerprint="0" * 64)
    hfp = compute_phase7_handoff_fingerprint(
        Phase7InvestigationHandoffContract.model_construct(**bad_fp_dict)
    )
    bad_fp_dict["handoff_fingerprint"] = hfp
    bad_fp_dict["handoff_id"] = derive_phase7_handoff_id(hfp)
    with pytest.raises(Phase6ConsistencyError):
        validate_phase7_handoff_preservation(
            Phase7InvestigationHandoffContract(**bad_fp_dict),
            admission=adm,
            verified_tier1_ref_ids=verified_t1,
            verified_tier2_chunks={chunk.chunk_id: chunk},
        )

    # 6) Confidence qualifiers & historical similarity cannot rewrite RCA probability or causal status
    high_sim_hit = RetrievalHitContract(
        rank=1,
        citation=rec.historical_citations[0],
        similarity_score=Decimal("0.9999"),
        distance_metric=DistanceMetric.COSINE,
        raw_distance=Decimal("0.0001"),
    )
    assert high_sim_hit.citation.evidence_authority == "HISTORICAL_ANALOGY"
    # Even 0.9999 similarity cannot promote INSUFFICIENT_CONTEXT or alter HEURISTIC_UNCALIBRATED / EVIDENCE_CHECKED
    with pytest.raises(ValidationError):
        InvestigationRecommendationContract(
            **_with_fields(rec, upstream_confidence_method="CALIBRATED_PROBABILITY")
        )
    with pytest.raises(ValidationError):
        InvestigationRecommendationContract(
            **_with_fields(rec, upstream_validation_status="CAUSALLY_PROVEN")
        )
    with pytest.raises(ValidationError):
        InvestigationRecommendationContract(
            **_with_fields(rec, affected_scope_semantics="CONFIRMED_IMPACT")
        )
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
                        statement="High similarity 0.9999 analogy cannot override insufficient context.",
                        historical_citations=(high_sim_hit.citation,),
                        validation_status=ClaimValidationStatus.GROUNDED,
                    ),
                ),
            )
        )

    # 7) Checkpoint reference mutation (mismatched thread_id in fenced commit)
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(sem.tenant_id, inv_id)
    thr = ThreadIdentity(
        thread_id=tid,
        tenant_id=sem.tenant_id,
        environment=sem.environment,
        investigation_id=inv_id,
        incident_id=sem.incident_id,
        incident_revision=sem.incident_revision,
        analysis_id=sem.analysis_id,
        state_revision=1,
        lifecycle_state=InvestigationLifecycleState.ADMITTED,
    )
    other_tid = derive_thread_id(sem.tenant_id, CLAIM_W1)
    bad_chk_base: dict[str, Any] = {
        "thread_id": other_tid,
        "investigation_id": CLAIM_W1,
        "tenant_id": sem.tenant_id,
        "environment": sem.environment,
        "state_revision": 2,
        "graph_transition_id": TR_2,
        "node_name": InvestigationGraphNode.GATHER_CONTEXT,
        "lifecycle_state": InvestigationLifecycleState.RUNNING,
        "claim_token": CLAIM_W2,
        "historical_non_current": False,
        "committed_tool_call_ids": (),
        "validated_summary_text": "Mismatched thread checkpoint.",
        "checkpoint_fingerprint": "0" * 64,
        "committed_at_utc": T1,
    }
    bad_chk_base["checkpoint_fingerprint"] = compute_checkpoint_fingerprint(
        InvestigationCheckpointContract.model_construct(**bad_chk_base)
    )
    with pytest.raises(Phase6ConsistencyError):
        validate_fenced_checkpoint_commit(
            thr,
            active_claim_token=CLAIM_W2,
            attempt_claim_token=CLAIM_W2,
            expected_state_revision=1,
            next_checkpoint=InvestigationCheckpointContract(**bad_chk_base),
        )

    # 8) Recommendation authority injections fail while valid diagnostic content remains accepted
    p7_json = project_agent_contract(p7)
    for injected_key in ("risk_score", "approval_token", "remediation_command", "tool_calls"):
        poisoned = dict(p7_json)
        poisoned[injected_key] = "injected"
        with pytest.raises(Phase6AuthorityBoundaryError):
            validate_outgoing_authority_boundary(poisoned)
        with pytest.raises((Phase6AuthorityBoundaryError, Phase6SerializationError)):
            deserialize_agent_contract(
                json.dumps(poisoned).encode("utf-8"), Phase7InvestigationHandoffContract
            )

    benign_diagnostic_notes = (
        "Inspect payment-gateway connection pool wait latency in VictoriaMetrics.",
        "Compare deployment history for checkout-service v2.4.1 against HTTP 503 trends.",
        "Review pod crash-loop counts and container memory saturation metrics.",
        "Check whether upstream database lock contention preceded the alert window.",
        "Examine historical postmortem inc-2025-441 as an analogy while gathering Tier 1 logs.",
        "Verify service topology neighborhood dependencies in Neo4j for potential blast scope.",
    )
    for note in benign_diagnostic_notes:
        assert assert_non_executable_text(note) == note
    rec_benign = InvestigationRecommendationContract(
        **_with_fields(rec, diagnostic_next_steps=benign_diagnostic_notes)
    )
    assert rec_benign.diagnostic_next_steps == benign_diagnostic_notes


def test_task_6_2_pure_module_import_isolation_ast_audit() -> None:
    """Audit all 4 Task 6.2 production modules for strict 4-layer acyclicity and zero runtime/IO imports."""
    backend_root = Path(__file__).resolve().parents[2]
    layer_specs = (
        (backend_root / "app" / "knowledge" / "identity.py", ("app.knowledge.contracts", "app.agents")),
        (backend_root / "app" / "knowledge" / "contracts.py", ("app.agents",)),
        (backend_root / "app" / "agents" / "contracts.py", ("app.agents.validation",)),
        (backend_root / "app" / "agents" / "validation.py", ()),
    )
    forbidden_runtime = (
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
        "torch",
        "onnxruntime",
        "FlagEmbedding",
    )
    for mod_path, forbidden_dag in layer_specs:
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        all_forbidden = forbidden_dag + forbidden_runtime
        violations = [
            m
            for m in sorted(imported)
            if any(m == pref or m.startswith(f"{pref}.") for pref in all_forbidden)
        ]
        assert violations == [], f"Import isolation violation in {mod_path}: {violations}"
