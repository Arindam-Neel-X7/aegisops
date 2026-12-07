"""Task 5.9-C1 verification suite: repository-facing persistence contracts, codecs,
independent caller bindings, conflict precedence, Task 5.8 validation reuse, and
pre-SQL negative controls. Pure contract layer (zero SQLAlchemy / zero DB calls).
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import json
from pathlib import Path
from uuid import UUID

from pydantic import ValidationError
import pytest

from app.correlation.blast_radius import _canonical_bytes
from app.correlation.models import MAX_UINT64
from app.rca import explanation as exp
from app.rca import persistence_contracts as pc
from app.rca.candidates import CandidateGenerationResult
from app.rca.context import RCAContextAssemblyResult
from app.rca.errors import RCALimitError
from app.rca.identity import (
    compute_context_fingerprint,
    compute_result_fingerprint,
    derive_analysis_id,
    derive_candidate_id,
    derive_request_id,
)
from app.rca.models import (
    AnalysisStatus,
    CandidateCause,
    DeliveryRequestIdentity,
    DispositionReason,
    EvidenceItem,
    ExecutionPins,
    FailureCode,
    ProviderCoverage,
    RCAAnalysis,
    RCAContextSnapshot,
    RCAFailure,
    RCAHypothesis,
    RCAInput,
    RCAInputReference,
    RCAPath,
    RCARunAttempt,
    ReanalysisRequestIdentity,
    ScoreComponents,
    TopologyReference,
)
from app.rca.ranking import RankingDecision
from app.rca.serialization import serialize_rca_contract
from app.simulator.interfaces import DependencyType

BACKEND_DIR = Path(__file__).resolve().parents[1]
ORACLES_PATH = BACKEND_DIR / "tests" / "fixtures" / "rca_explanation_oracles.json"

TENANT_A = UUID("11111111-1111-4111-8111-111111111111")
TENANT_B = UUID("99999999-9999-4999-8999-999999999999")
INCIDENT_1 = UUID("22222222-2222-4222-8222-222222222222")
PUB_EVENT_1 = UUID("33333333-3333-4333-8333-333333333333")
PUB_EVENT_2 = UUID("33333333-3333-4333-8333-333333333334")
REQ_TOKEN_1 = UUID("44444444-4444-4444-8444-444444444444")
HANDOFF_1 = UUID("55555555-5555-4555-8555-555555555555")
TOPO_1 = UUID("66666666-6666-4666-8666-666666666666")
SVC_ORDER = UUID("77777777-7777-4777-8777-777777777771")
SVC_DB = UUID("77777777-7777-4777-8777-777777777772")
SIG_1 = UUID("88888888-8888-4888-8888-888888888881")
EVID_1 = UUID("88888888-8888-4888-8888-888888888891")
CLAIM_1 = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
CLAIM_2 = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2")
ATTEMPT_1 = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1")

T0 = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
T1 = T0 + timedelta(seconds=10)
T2 = T0 + timedelta(seconds=30)
T3 = T0 + timedelta(seconds=60)


def _fp(ch: str) -> str:
    return ch * 64


def _make_pins(
    *,
    policy_version: str = "rca-policy/1.0",
    policy_fp: str = _fp("d"),
    algorithm_version: str = "rca-baseline/1.0",
    source_sha: str = _fp("e"),
    code_revision: str = "07e38752c61b6a3e695029add50f87a71843b4a3",
) -> ExecutionPins:
    return ExecutionPins(
        policy_version=policy_version,
        policy_fingerprint=policy_fp,
        algorithm_version=algorithm_version,
        executed_source_bundle_sha256=source_sha,
        code_revision=code_revision,
    )


def _make_input(
    *,
    tenant_id: UUID = TENANT_A,
    environment: str = "evaluation",
    incident_id: UUID = INCIDENT_1,
    incident_revision: int = 1,
    rev_fp: str = _fp("a"),
    handoff_fp: str = _fp("b"),
    execution: ExecutionPins | None = None,
) -> RCAInput:
    source = RCAInputReference(
        tenant_id=tenant_id,
        environment=environment,
        incident_id=incident_id,
        incident_revision=incident_revision,
        incident_revision_fingerprint=rev_fp,
        handoff_id=HANDOFF_1,
        handoff_fingerprint=handoff_fp,
        membership_fingerprint=_fp("1"),
        topology_context_fingerprint=_fp("2"),
        topology_truncated=False,
        topology_truncation_reasons=(),
        signal_ids=(SIG_1,),
        member_service_ids=(SVC_ORDER,),
        started_at=T0,
        last_seen_at=T1,
        topology=TopologyReference(
            topology_id=TOPO_1,
            topology_version="topo/1.0",
            snapshot_fingerprint=_fp("3"),
            captured_at=T0,
        ),
    )
    return RCAInput(source=source, execution=execution or _make_pins())


def _make_scope(rca_input: RCAInput) -> pc.CallerScopeBinding:
    src = rca_input.source
    return pc.CallerScopeBinding(
        trusted_tenant_id=src.tenant_id,
        trusted_environment=src.environment,
        expected_incident_id=src.incident_id,
        expected_incident_revision=src.incident_revision,
        expected_incident_revision_fingerprint=src.incident_revision_fingerprint,
        expected_handoff_fingerprint=src.handoff_fingerprint,
    )


def _make_context(
    rca_input: RCAInput,
    *,
    observed_value: float = 95.0,
) -> RCAContextSnapshot:
    src = rca_input.source
    ev = EvidenceItem(
        evidence_id=EVID_1,
        tenant_id=src.tenant_id,
        environment=src.environment,
        service_id=SVC_DB,
        source="METRIC",
        provider="victoriametrics",
        source_version="vm/1.0",
        source_record_id="rec-1",
        provenance_fingerprint=_fp("4"),
        category="metric.cpu_saturation",
        start_at=T0,
        end_at=T1,
        observed_value=observed_value,
        unit="percent",
        missing_reason=None,
        redacted=False,
    )
    prov = ProviderCoverage(
        provider="victoriametrics",
        available=True,
        reason=None,
        truncated=False,
    )
    placeholder = RCAContextSnapshot.model_construct(
        schema_version="rca-context/1.0",
        source=src,
        evidence=(ev,),
        providers=(prov,),
        context_fingerprint=_fp("0"),
    )
    fp = compute_context_fingerprint(placeholder)
    return RCAContextSnapshot(
        source=src,
        evidence=(ev,),
        providers=(prov,),
        context_fingerprint=fp,
    )


def _make_analysis(
    rca_input: RCAInput,
    context: RCAContextSnapshot,
    *,
    generation: int = 1,
    status: AnalysisStatus = AnalysisStatus.COMPLETE,
    reason: DispositionReason | None = None,
    explanation_text: str = "Heuristic support 100.00/100.",
    failures: tuple[RCAFailure, ...] = (),
) -> RCAAnalysis:
    identity, analysis_id = pc.derive_analysis_identity_from_bound(
        rca_input=rca_input,
        context_fingerprint=context.context_fingerprint,
    )
    cand_id = derive_candidate_id(SVC_DB, "cpu_saturation")
    path_down = RCAPath(
        nodes=(SVC_ORDER, SVC_DB),
        edge_types=(DependencyType.DATA,),
        direction="DOWNSTREAM",
    )
    path_up = RCAPath(
        nodes=(SVC_DB, SVC_ORDER),
        edge_types=(DependencyType.DATA,),
        direction="UPSTREAM",
    )
    candidate = CandidateCause(
        candidate_id=cand_id,
        service_id=SVC_DB,
        category="cpu_saturation",
        origin="DEPENDENCY",
        supporting_evidence=(EVID_1,),
        contradictory_evidence=(),
        unresolved_assumptions=(),
        topology_paths=(path_down, path_up),
    )
    score = ScoreComponents(
        candidate_id=cand_id,
        temporal=(1, 1),
        graph=(1, 1),
        symptom=(1, 1),
        contradiction=(0, 1),
        unavailable=(),
        score=Decimal("100.00"),
    )
    hyp = RCAHypothesis(
        rank=1,
        candidate_id=cand_id,
        root_cause=f"Hypothesis: CPU saturation at service {SVC_DB}.",
        confidence=Decimal("1.0000"),
        affected_services=(SVC_ORDER, SVC_DB),
        evidence=(EVID_1,),
        supporting_signals=(),
        contradictory_signals=(),
        topology_path=candidate.topology_paths,
        explanation=explanation_text,
    )
    hyps = (hyp,) if status is not AnalysisStatus.FAILED else ()
    placeholder = RCAAnalysis.model_construct(
        schema_version="rca-analysis/1.0",
        analysis_id=analysis_id,
        identity=identity,
        generation=generation,
        input=rca_input,
        context=context,
        candidates=(candidate,),
        scores=(score,),
        hypotheses=hyps,
        runner_up_candidate_id=None,
        runner_up_score=None,
        runner_up_reason="NO_ALTERNATIVE",
        status=status,
        reason=reason,
        truncated=False,
        failures=failures,
        result_fingerprint=_fp("0"),
    )
    rfp = compute_result_fingerprint(placeholder)
    return RCAAnalysis(
        analysis_id=analysis_id,
        identity=identity,
        generation=generation,
        input=rca_input,
        context=context,
        candidates=(candidate,),
        scores=(score,),
        hypotheses=hyps,
        runner_up_candidate_id=None,
        runner_up_score=None,
        runner_up_reason="NO_ALTERNATIVE",
        status=status,
        reason=reason,
        truncated=False,
        failures=failures,
        result_fingerprint=rfp,
    )


def _make_delivery_cmd(
    rca_input: RCAInput,
    *,
    publication_event_id: UUID = PUB_EVENT_1,
    transport: pc.TransportCoordinates | None = None,
) -> pc.AdmitDeliveryCommand:
    ident = DeliveryRequestIdentity(
        tenant_id=rca_input.source.tenant_id,
        environment=rca_input.source.environment,
        publication_event_id=publication_event_id,
    )
    return pc.AdmitDeliveryCommand(
        request_id=derive_request_id(ident),
        identity=ident,
        rca_input=rca_input,
        request_payload_sha256=pc.compute_delivery_admission_digest(
            publication_event_id=publication_event_id,
            rca_input=rca_input,
        ),
        transport=transport,
    )


def _make_auth(
    *,
    tenant_id: UUID = TENANT_A,
    environment: str = "evaluation",
    actor: str = "sre-operator-1",
    ref: str = "chg-ticket-42",
    authorized: bool = True,
) -> pc.ReanalysisAuthorization:
    return pc.ReanalysisAuthorization(
        authorized_actor_id=actor,
        authorization_ref=ref,
        trusted_tenant_id=tenant_id,
        trusted_environment=environment,
        authorized=authorized,
    )


def _make_reanalysis_cmd(
    rca_input: RCAInput,
    *,
    request_token: UUID = REQ_TOKEN_1,
    context_mode: pc.ContextMode = pc.ContextMode.REFRESH,
    reused_context_fingerprint: str | None = None,
    auth: pc.ReanalysisAuthorization | None = None,
) -> pc.AdmitReanalysisCommand:
    auth_obj = auth or _make_auth(
        tenant_id=rca_input.source.tenant_id,
        environment=rca_input.source.environment,
    )
    ident = ReanalysisRequestIdentity(
        tenant_id=rca_input.source.tenant_id,
        environment=rca_input.source.environment,
        request_token=request_token,
    )
    mode_lit = (
        pc.ContextMode.REUSE_BOUND
        if context_mode is pc.ContextMode.REUSE_BOUND
        else pc.ContextMode.REFRESH
    )
    return pc.AdmitReanalysisCommand(
        request_id=derive_request_id(ident),
        identity=ident,
        context_mode=mode_lit,
        reused_context_fingerprint=reused_context_fingerprint,
        authorization=auth_obj,
        rca_input=rca_input,
        request_payload_sha256=pc.compute_reanalysis_admission_digest(
            request_token=request_token,
            context_mode=mode_lit,
            reused_context_fingerprint=reused_context_fingerprint,
            authorization=auth_obj,
            rca_input=rca_input,
        ),
    )


def _make_persisted_request(
    cmd: pc.AdmitDeliveryCommand | pc.AdmitReanalysisCommand,
    *,
    state: pc.RequestState = pc.RequestState.ADMITTED,
    bound_context_fingerprint: str | None = None,
    analysis_id: UUID | None = None,
    attempt_count: int = 0,
    lease: pc.ClaimLease | None = None,
    last_error_code: str | None = None,
) -> pc.PersistedRequestRecord:
    src = cmd.rca_input.source
    if isinstance(cmd, pc.AdmitDeliveryCommand):
        return pc.PersistedRequestRecord(
            tenant_id=src.tenant_id,
            request_id=cmd.request_id,
            command_kind=pc.CommandKind.DELIVERY,
            environment=src.environment,
            incident_id=src.incident_id,
            incident_revision=src.incident_revision,
            incident_revision_fingerprint=src.incident_revision_fingerprint,
            publication_event_id=cmd.identity.publication_event_id,
            request_token=None,
            context_mode=pc.ContextMode.DELIVERY_BIND,
            reused_context_fingerprint=None,
            authorized_actor_id=None,
            authorization_ref=None,
            rca_input=cmd.rca_input,
            request_payload_sha256=cmd.request_payload_sha256,
            created_at=T0,
            bound_context_fingerprint=bound_context_fingerprint,
            context_bound_at=T1 if bound_context_fingerprint is not None else None,
            analysis_id=analysis_id,
            analysis_linked_at=T2 if analysis_id is not None else None,
            request_state=state,
            attempt_count=attempt_count,
            lease=lease,
            last_error_code=last_error_code,
            updated_at=T2,
        )
    return pc.PersistedRequestRecord(
        tenant_id=src.tenant_id,
        request_id=cmd.request_id,
        command_kind=pc.CommandKind.REANALYSE,
        environment=src.environment,
        incident_id=src.incident_id,
        incident_revision=src.incident_revision,
        incident_revision_fingerprint=src.incident_revision_fingerprint,
        publication_event_id=None,
        request_token=cmd.identity.request_token,
        context_mode=cmd.context_mode,
        reused_context_fingerprint=cmd.reused_context_fingerprint,
        authorized_actor_id=cmd.authorization.authorized_actor_id,
        authorization_ref=cmd.authorization.authorization_ref,
        rca_input=cmd.rca_input,
        request_payload_sha256=cmd.request_payload_sha256,
        created_at=T0,
        bound_context_fingerprint=bound_context_fingerprint,
        context_bound_at=T1 if bound_context_fingerprint is not None else None,
        analysis_id=analysis_id,
        analysis_linked_at=T2 if analysis_id is not None else None,
        request_state=state,
        attempt_count=attempt_count,
        lease=lease,
        last_error_code=last_error_code,
        updated_at=T2,
    )


def _make_lease(
    claim_token: UUID = CLAIM_1,
    claimed_by: str = "rca-worker-1",
    claimed_at: datetime = T1,
    expires_at: datetime = T2,
) -> pc.ClaimLease:
    return pc.ClaimLease(
        claim_token=claim_token,
        claimed_by=claimed_by,
        claimed_at=claimed_at,
        claim_expires_at=expires_at,
    )


# ============================================================================
# 1. BOUNDARY GUARD & TYPED ERROR HIERARCHY
# ============================================================================


def test_c1_pure_contract_boundary_has_zero_storage_imports_and_no_engine() -> None:
    """Exit gate 5: C1 defines pure repository-facing contracts before storage."""
    src_path = BACKEND_DIR / "app" / "rca" / "persistence_contracts.py"
    tree = ast.parse(src_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
            imported.add(node.module.split(".")[0])

    forbidden = {
        "sqlalchemy",
        "asyncpg",
        "alembic",
        "app.models",
        "app.core.database",
        "app.rca.repository",
        "app.rca.service",
    }
    assert not (imported & forbidden)
    assert not (BACKEND_DIR / "app" / "rca" / "engine.py").exists()


def test_typed_persistence_error_hierarchy_codes_and_recoverability() -> None:
    """Typed persistence errors carry closed FailureCode, recoverability, and sanitized text."""
    cases = [
        (pc.RCAPersistenceInputError(), FailureCode.INVALID_HANDOFF, False),
        (pc.RCAPersistenceLimitError(), FailureCode.LIMIT_EXCEEDED, False),
        (pc.RCAPersistenceTenantError(), FailureCode.PERSISTENCE_FAILURE, False),
        (
            pc.RCAReanalysisUnauthorizedError(),
            FailureCode.REANALYSIS_NOT_AUTHORIZED,
            False,
        ),
        (
            pc.RCARequestIdentityConflictError(),
            FailureCode.REQUEST_IDENTITY_CONFLICT,
            False,
        ),
        (pc.RCAExecutionPinMismatchError(), FailureCode.EXECUTION_PIN_MISMATCH, True),
        (
            pc.RCAAnalysisIdentityConflictError(),
            FailureCode.ANALYSIS_IDENTITY_CONFLICT,
            False,
        ),
        (pc.RCAClaimLostError(), FailureCode.PERSISTENCE_FAILURE, True),
        (pc.RCAPersistenceCorruptionError(), FailureCode.PERSISTENCE_FAILURE, False),
        (pc.RCAPersistenceStoreError(), FailureCode.PERSISTENCE_FAILURE, True),
    ]
    for err, expected_code, expected_recoverable in cases:
        assert isinstance(err, pc.RCAPersistenceError)
        assert err.code is expected_code
        assert err.recoverable is expected_recoverable
        assert err.failure.code is expected_code
        assert err.failure.recoverable is expected_recoverable
        assert str(err).strip()

    assert isinstance(pc.RCAPersistenceLimitError(), RCALimitError)
    with pytest.raises(ValueError, match="Sanitized"):
        pc.RCAPersistenceError("   ")


# ============================================================================
# 2. CANONICAL ADMISSION DIGESTS, 10-FIELD IDENTITY & NON-IDENTITY INVARIANCE
# ============================================================================


def test_delivery_and_reanalysis_admission_digests_match_independent_stdlib_oracle() -> (
    None
):
    """BLOCKING-03: independent stdlib SHA-256 recomputation of both admission schemas."""
    rca_input = _make_input()
    src = rca_input.source
    exe = rca_input.execution
    src_sha = hashlib.sha256(serialize_rca_contract(src)).hexdigest()

    expected_delivery_proj = {
        "schema": "rca-delivery-admission/1.0",
        "command_kind": "DELIVERY",
        "tenant_id": str(src.tenant_id),
        "environment": src.environment,
        "publication_event_id": str(PUB_EVENT_1),
        "incident_id": str(src.incident_id),
        "incident_revision": src.incident_revision,
        "incident_revision_fingerprint": src.incident_revision_fingerprint,
        "handoff_id": str(src.handoff_id),
        "handoff_fingerprint": src.handoff_fingerprint,
        "input_source_sha256": src_sha,
    }
    expected_delivery_sha = hashlib.sha256(
        json.dumps(
            expected_delivery_proj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()
    assert (
        pc.compute_delivery_admission_digest(
            publication_event_id=PUB_EVENT_1, rca_input=rca_input
        )
        == expected_delivery_sha
    )

    # Worker pin changes DO NOT alter DELIVERY admission digest (R1-F12 / R1-F17)
    newer_pins_input = _make_input(
        execution=_make_pins(policy_fp=_fp("f"), source_sha=_fp("9"))
    )
    assert (
        pc.compute_delivery_admission_digest(
            publication_event_id=PUB_EVENT_1, rca_input=newer_pins_input
        )
        == expected_delivery_sha
    )

    # REANALYSE admission digest hashes all command, auth, mode, and explicit pin fields
    auth = _make_auth()
    reused_fp = _fp("c")
    expected_reanalysis_proj = {
        "schema": "rca-reanalysis-admission/1.0",
        "command_kind": "REANALYSE",
        "tenant_id": str(src.tenant_id),
        "environment": src.environment,
        "request_token": str(REQ_TOKEN_1),
        "context_mode": "REUSE_BOUND",
        "reused_context_fingerprint": reused_fp,
        "authorized_actor_id": auth.authorized_actor_id,
        "authorization_ref": auth.authorization_ref,
        "incident_id": str(src.incident_id),
        "incident_revision": src.incident_revision,
        "incident_revision_fingerprint": src.incident_revision_fingerprint,
        "handoff_id": str(src.handoff_id),
        "handoff_fingerprint": src.handoff_fingerprint,
        "input_source_sha256": src_sha,
        "policy_version": exe.policy_version,
        "policy_fingerprint": exe.policy_fingerprint,
        "algorithm_version": exe.algorithm_version,
        "executed_source_bundle_sha256": exe.executed_source_bundle_sha256,
        "code_revision": exe.code_revision,
    }
    expected_reanalysis_sha = hashlib.sha256(
        json.dumps(
            expected_reanalysis_proj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()
    actual_reanalysis_sha = pc.compute_reanalysis_admission_digest(
        request_token=REQ_TOKEN_1,
        context_mode=pc.ContextMode.REUSE_BOUND,
        reused_context_fingerprint=reused_fp,
        authorization=auth,
        rca_input=rca_input,
    )
    assert actual_reanalysis_sha == expected_reanalysis_sha

    # Changing ANY pin on REANALYSE changes the digest (R1-F11)
    assert (
        pc.compute_reanalysis_admission_digest(
            request_token=REQ_TOKEN_1,
            context_mode=pc.ContextMode.REUSE_BOUND,
            reused_context_fingerprint=reused_fp,
            authorization=auth,
            rca_input=newer_pins_input,
        )
        != expected_reanalysis_sha
    )


def test_ten_field_analysis_identity_sensitivity_and_non_identity_invariance() -> None:
    """Exit gates 2 & 4: all 10 fields matter; transport/lease/timing cannot alter identity."""
    rca_input = _make_input()
    ctx = _make_context(rca_input)
    base_ident, base_aid = pc.derive_analysis_identity_from_bound(
        rca_input=rca_input,
        context_fingerprint=ctx.context_fingerprint,
    )
    assert base_aid == derive_analysis_id(base_ident)

    # Every single one of the 10 D10 fields produces a distinct analysis_id
    mutated_variants: list[tuple[str, RCAInput, str]] = [
        ("tenant_id", _make_input(tenant_id=TENANT_B), ctx.context_fingerprint),
        ("environment", _make_input(environment="staging"), ctx.context_fingerprint),
        (
            "incident_id",
            _make_input(incident_id=UUID("22222222-2222-4222-8222-222222222229")),
            ctx.context_fingerprint,
        ),
        (
            "incident_revision",
            _make_input(incident_revision=2),
            ctx.context_fingerprint,
        ),
        (
            "incident_revision_fingerprint",
            _make_input(rev_fp=_fp("f")),
            ctx.context_fingerprint,
        ),
        (
            "handoff_fingerprint",
            _make_input(handoff_fp=_fp("f")),
            ctx.context_fingerprint,
        ),
        ("context_fingerprint", rca_input, _fp("f")),
        (
            "policy_fingerprint",
            _make_input(execution=_make_pins(policy_fp=_fp("f"))),
            ctx.context_fingerprint,
        ),
        (
            "algorithm_version",
            _make_input(execution=_make_pins(algorithm_version="rca-baseline/2.0")),
            ctx.context_fingerprint,
        ),
        (
            "executed_source_bundle_sha256",
            _make_input(execution=_make_pins(source_sha=_fp("f"))),
            ctx.context_fingerprint,
        ),
    ]
    seen_ids = {base_aid}
    for label, inp_v, fp_v in mutated_variants:
        _, aid = pc.derive_analysis_identity_from_bound(
            rca_input=inp_v, context_fingerprint=fp_v
        )
        assert aid not in seen_ids, f"Field {label} failed to alter analysis_id"
        seen_ids.add(aid)

    # Varying transport coordinates, claim leases, and attempt timing leaves logical identity identical
    cmd_a = _make_delivery_cmd(
        rca_input,
        transport=pc.TransportCoordinates(
            topic="aegis.incidents", partition=0, offset=10, received_at=T0
        ),
    )
    cmd_b = _make_delivery_cmd(
        rca_input,
        transport=pc.TransportCoordinates(
            topic="aegis.incidents", partition=7, offset=99999, received_at=T3
        ),
    )
    assert cmd_a.request_id == cmd_b.request_id
    assert cmd_a.request_payload_sha256 == cmd_b.request_payload_sha256

    analysis_a = _make_analysis(rca_input, ctx)
    commit_a = pc.CommitAnalysisResultCommand(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_1,
        request_id=cmd_a.request_id,
        claim_token=CLAIM_1,
        analysis=analysis_a,
        attempt=RCARunAttempt(
            attempt_id=ATTEMPT_1,
            request_id=cmd_a.request_id,
            analysis_id=base_aid,
            identity_unavailable_reason=None,
            started_at=T0,
            finished_at=T1,
            duration_seconds=10.0,
            failures=(),
        ),
    )
    commit_b = pc.CommitAnalysisResultCommand(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_1,
        request_id=cmd_b.request_id,
        claim_token=CLAIM_2,
        analysis=analysis_a,
        attempt=RCARunAttempt(
            attempt_id=UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2"),
            request_id=cmd_b.request_id,
            analysis_id=base_aid,
            identity_unavailable_reason=None,
            started_at=T2,
            finished_at=T3,
            duration_seconds=30.5,
            failures=(),
        ),
    )
    assert commit_a.analysis.analysis_id == commit_b.analysis.analysis_id == base_aid
    assert (
        commit_a.analysis.result_fingerprint
        == commit_b.analysis.result_fingerprint
        == analysis_a.result_fingerprint
    )


# ============================================================================
# 3. COMPLETE ROUND-TRIP SERIALIZATION FIXTURES (ALL 25 CONTRACT TYPES)
# ============================================================================


def test_all_persistence_contracts_round_trip_canonical_bytes_without_mutation() -> (
    None
):
    """Every persistence command, record mirror, and result round-trips identically."""
    rca_input = _make_input()
    scope = _make_scope(rca_input)
    ctx = _make_context(rca_input)
    ident, aid = pc.derive_analysis_identity_from_bound(
        rca_input=rca_input, context_fingerprint=ctx.context_fingerprint
    )
    analysis = _make_analysis(rca_input, ctx, generation=1)
    auth = _make_auth()
    transport = pc.TransportCoordinates(
        topic="aegis.incidents", partition=2, offset=42, received_at=T0
    )
    lease = _make_lease()
    delivery_cmd = _make_delivery_cmd(rca_input, transport=transport)
    reanalysis_cmd = _make_reanalysis_cmd(
        rca_input,
        context_mode=pc.ContextMode.REUSE_BOUND,
        reused_context_fingerprint=ctx.context_fingerprint,
        auth=auth,
    )
    snap_rec = pc.PersistedContextSnapshotRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_1,
        incident_revision=1,
        context_fingerprint=ctx.context_fingerprint,
        environment="evaluation",
        incident_revision_fingerprint=rca_input.source.incident_revision_fingerprint,
        handoff_fingerprint=rca_input.source.handoff_fingerprint,
        evidence_count=len(ctx.evidence),
        provider_count=len(ctx.providers),
        context=ctx,
        created_at=T1,
    )
    req_linked = _make_persisted_request(
        delivery_cmd,
        state=pc.RequestState.ANALYSIS_LINKED,
        bound_context_fingerprint=ctx.context_fingerprint,
        analysis_id=aid,
        attempt_count=1,
        lease=lease,
    )
    req_completed = _make_persisted_request(
        delivery_cmd,
        state=pc.RequestState.COMPLETED,
        bound_context_fingerprint=ctx.context_fingerprint,
        analysis_id=aid,
        attempt_count=1,
        lease=None,
    )
    reg_rec = pc.PersistedAnalysisRecord(
        analysis_id=aid,
        identity=ident,
        generation=1,
        rca_input=rca_input,
        registered_at=T2,
    )
    res_rec = pc.PersistedAnalysisResultRecord(analysis=analysis, committed_at=T3)
    target_rec = pc.PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_1,
        created_at=T0,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_generation=1,
        current_analysis_id=aid,
        current_lifecycle_state=pc.TargetLifecycleState.COMPLETED,
        updated_at=T3,
    )
    rca_input_gen2 = _make_input(execution=_make_pins(policy_fp=_fp("f")))
    _, aid_gen2 = pc.derive_analysis_identity_from_bound(
        rca_input=rca_input_gen2, context_fingerprint=ctx.context_fingerprint
    )
    sup_rec = pc.PersistedSupersessionRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_1,
        superseded_analysis_id=aid,
        superseded_incident_revision=1,
        superseded_generation=1,
        superseded_by_analysis_id=aid_gen2,
        superseding_incident_revision=1,
        superseding_generation=2,
        supersession_reason=pc.SupersessionReason.AUTHORIZED_REANALYSIS,
        superseded_at=T3,
    )
    recov_attempt = RCARunAttempt(
        attempt_id=ATTEMPT_1,
        request_id=delivery_cmd.request_id,
        analysis_id=aid,
        identity_unavailable_reason=None,
        started_at=T1,
        finished_at=T2,
        duration_seconds=20.0,
        failures=(
            RCAFailure(
                stage="PERSISTENCE",
                code=FailureCode.PERSISTENCE_FAILURE,
                recoverable=True,
            ),
        ),
    )
    attempt_rec = pc.PersistedRunAttemptRecord(
        tenant_id=TENANT_A,
        attempt_id=ATTEMPT_1,
        request_id=delivery_cmd.request_id,
        attempt_number=1,
        claim_token=CLAIM_1,
        worker_id="rca-worker-1",
        analysis_id=aid,
        identity_unavailable_reason=None,
        outcome=pc.AttemptOutcome.RECOVERABLE_FAILURE,
        failure_stage="PERSISTENCE",
        failure_code=FailureCode.PERSISTENCE_FAILURE,
        attempt=recov_attempt,
        recorded_at=T2,
    )

    instances = [
        scope,
        auth,
        transport,
        lease,
        snap_rec,
        req_linked,
        reg_rec,
        res_rec,
        sup_rec,
        target_rec,
        attempt_rec,
        delivery_cmd,
        reanalysis_cmd,
        pc.RequestAdmissionResult(
            disposition=pc.AdmissionDisposition.RETURN_RETAINED_RESULT,
            request=req_completed,
            retained_analysis=analysis,
        ),
        pc.ClaimRequestCommand(
            tenant_id=TENANT_A,
            request_id=delivery_cmd.request_id,
            worker_id="rca-worker-1",
            lease_seconds=30,
            worker_execution=rca_input.execution,
        ),
        pc.ClaimRequestResult(
            disposition=pc.ClaimDisposition.CLAIMED,
            request=req_linked,
            lease=lease,
        ),
        pc.BindContextCommand(
            tenant_id=TENANT_A,
            request_id=delivery_cmd.request_id,
            claim_token=CLAIM_1,
            context=ctx,
        ),
        pc.BindContextResult(
            disposition=pc.ContextBindDisposition.BOUND,
            request=req_linked,
            snapshot=snap_rec,
        ),
        pc.RegisterAnalysisCommand(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_1,
            request_id=delivery_cmd.request_id,
            claim_token=CLAIM_1,
            expected_analysis_id=aid,
            expected_identity=ident,
            expected_execution=rca_input.execution,
        ),
        pc.AnalysisRegistrationResult(
            disposition=pc.RegistrationDisposition.REGISTERED_NEW,
            request=req_linked,
            analysis=reg_rec,
            target=target_rec.model_copy(
                update={
                    "current_lifecycle_state": pc.TargetLifecycleState.PENDING_RESULT
                }
            ),
            supersession=None,
            retained_result=None,
        ),
        pc.CommitAnalysisResultCommand(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_1,
            request_id=delivery_cmd.request_id,
            claim_token=CLAIM_1,
            analysis=analysis,
            attempt=None,
        ),
        pc.CommitAnalysisResultOutcome(
            disposition=pc.CompletionDisposition.COMMITTED_NEW,
            request=req_completed,
            result=res_rec,
            target=target_rec,
        ),
        pc.RecordRecoverableAttemptFailureCommand(
            tenant_id=TENANT_A,
            request_id=delivery_cmd.request_id,
            claim_token=CLAIM_1,
            attempt_number=1,
            worker_id="rca-worker-1",
            attempt=recov_attempt,
        ),
        pc.CurrentIncidentRCAResolution(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_1,
            state=pc.CurrentResolutionState.AVAILABLE,
            authoritative_incident_revision=1,
            current_analysis_id=aid,
            current_generation=1,
            current_result=analysis,
        ),
        pc.HistoricalAnalysisView(
            analysis=reg_rec,
            result=res_rec,
            supersession=sup_rec,
            is_current=False,
        ),
    ]

    assert len(instances) == 25
    for obj in instances:
        before = obj.model_dump(mode="json")
        raw = pc.serialize_persistence_contract(obj)
        decoded = pc.deserialize_persistence_contract(raw, type(obj))
        assert decoded == obj
        assert pc.serialize_persistence_contract(decoded) == raw
        assert obj.model_dump(mode="json") == before


# ============================================================================
# 4. PRE-SQL REJECTION: TYPES, OVERSIZED PAYLOADS, SCOPE, AUTH, FINGERPRINTS
# ============================================================================


def test_oversized_and_malformed_wire_payloads_reject_before_sql() -> None:
    """Exit gate 1: oversized wire payloads reject before JSON parse with LimitError."""
    oversized_small = b"{" + b" " * pc.MAX_SMALL_PERSISTENCE_CONTRACT_BYTES + b"}"
    with pytest.raises(pc.RCAPersistenceLimitError) as exc_lim:
        pc.deserialize_persistence_contract(oversized_small, pc.CallerScopeBinding)
    assert exc_lim.value.code is FailureCode.LIMIT_EXCEEDED
    assert isinstance(exc_lim.value, RCALimitError)

    with pytest.raises(pc.RCAPersistenceInputError):
        pc.deserialize_persistence_contract(b'{"extra":1}', pc.CallerScopeBinding)

    with pytest.raises(pc.RCAPersistenceInputError):
        pc.deserialize_persistence_contract("not-bytes", pc.CallerScopeBinding)  # type: ignore[arg-type]

    # model_construct bypass with tampered fingerprint rejected by serialize/validate
    rca_input = _make_input()
    scope = _make_scope(rca_input)
    forged_cmd = pc.AdmitDeliveryCommand.model_construct(
        schema_version="rca-admit-delivery-cmd/1.0",
        request_id=UUID("00000000-0000-4000-8000-000000000000"),
        identity=DeliveryRequestIdentity(
            tenant_id=TENANT_A,
            environment="evaluation",
            publication_event_id=PUB_EVENT_1,
        ),
        rca_input=rca_input,
        request_payload_sha256=_fp("0"),
        transport=None,
    )
    with pytest.raises(pc.RCAPersistenceInputError):
        pc.validate_delivery_admission(command=forged_cmd, caller_scope=scope)

    # Dict masquerading as contract rejected
    with pytest.raises(pc.RCAPersistenceInputError):
        pc.validate_delivery_admission(
            command=_make_delivery_cmd(rca_input).model_dump(mode="json"),  # type: ignore[arg-type]
            caller_scope=scope,
        )


def test_caller_scope_and_reanalysis_authorization_enforced_pre_sql() -> None:
    """Exit gate 3 & R1-F14: independent caller bindings and verifier gate every write."""
    rca_input = _make_input()
    scope = _make_scope(rca_input)
    cmd = _make_delivery_cmd(rca_input)
    assert pc.validate_delivery_admission(command=cmd, caller_scope=scope) == cmd

    # Cross-tenant caller scope rejects with RCAPersistenceTenantError
    wrong_tenant_scope = scope.model_copy(update={"trusted_tenant_id": TENANT_B})
    with pytest.raises(pc.RCAPersistenceTenantError):
        pc.validate_delivery_admission(command=cmd, caller_scope=wrong_tenant_scope)

    # Mismatched expected handoff fingerprint rejects with RCAPersistenceInputError
    wrong_fp_scope = scope.model_copy(update={"expected_handoff_fingerprint": _fp("f")})
    with pytest.raises(pc.RCAPersistenceInputError):
        pc.validate_delivery_admission(command=cmd, caller_scope=wrong_fp_scope)

    # Authorized REANALYSE passes only when authorized=True AND verifier returns True
    re_cmd = _make_reanalysis_cmd(rca_input)
    assert (
        pc.validate_reanalysis_admission(
            command=re_cmd,
            caller_scope=scope,
            authorization_verifier=lambda a: a.authorized_actor_id == "sre-operator-1",
        )
        == re_cmd
    )

    # R1-F14: verifier returning False -> REANALYSIS_NOT_AUTHORIZED
    with pytest.raises(pc.RCAReanalysisUnauthorizedError) as exc_denied:
        pc.validate_reanalysis_admission(
            command=re_cmd,
            caller_scope=scope,
            authorization_verifier=lambda _a: False,
        )
    assert exc_denied.value.code is FailureCode.REANALYSIS_NOT_AUTHORIZED

    # R1-F14: authorized=False -> REANALYSIS_NOT_AUTHORIZED (verifier never called)
    called = False

    def _never_call(_a: pc.ReanalysisAuthorization) -> bool:
        nonlocal called
        called = True
        return True

    unauth_cmd = _make_reanalysis_cmd(rca_input, auth=_make_auth(authorized=False))
    with pytest.raises(pc.RCAReanalysisUnauthorizedError):
        pc.validate_reanalysis_admission(
            command=unauth_cmd,
            caller_scope=scope,
            authorization_verifier=_never_call,
        )
    assert called is False

    # R1-F14: cross-tenant authorization record -> REANALYSIS_NOT_AUTHORIZED
    foreign_auth_cmd = _make_reanalysis_cmd(
        rca_input, auth=_make_auth(tenant_id=TENANT_B, authorized=True)
    )
    with pytest.raises(pc.RCAReanalysisUnauthorizedError):
        pc.validate_reanalysis_admission(
            command=foreign_auth_cmd,
            caller_scope=scope,
            authorization_verifier=lambda _a: True,
        )

    # Unsafe secret-like identifier rejected by RED-01..RED-08 reuse
    with pytest.raises(ValidationError):
        _make_auth(actor="AKIAIOSFODNN7EXAMPLE")


# ============================================================================
# 5. IDENTITY CONFLICT, PIN MISMATCH, SETTLEMENT & SUPERSESSION FIXTURES
# ============================================================================


def test_delivery_and_reanalysis_conflict_precedence_r1_f11_f12_f17() -> None:
    """Exact A1-R1 T02/T03/T04 precedence across R1-F11, R1-F12, R1-F17."""
    rca_input = _make_input()
    ctx = _make_context(rca_input)
    _, aid = pc.derive_analysis_identity_from_bound(
        rca_input=rca_input, context_fingerprint=ctx.context_fingerprint
    )
    analysis = _make_analysis(rca_input, ctx)
    delivery_cmd = _make_delivery_cmd(rca_input)

    # R1-F17: completed DELIVERY replayed on newer worker defaults -> RETURN_RETAINED_RESULT
    completed_req = _make_persisted_request(
        delivery_cmd,
        state=pc.RequestState.COMPLETED,
        bound_context_fingerprint=ctx.context_fingerprint,
        analysis_id=aid,
        attempt_count=1,
    )
    newer_worker_input = _make_input(
        execution=_make_pins(policy_fp=_fp("f"), source_sha=_fp("9"))
    )
    newer_delivery_cmd = _make_delivery_cmd(newer_worker_input)
    res_f17 = pc.classify_delivery_replay(
        existing=completed_req,
        incoming=newer_delivery_cmd,
        retained_analysis=analysis,
    )
    assert res_f17.disposition is pc.AdmissionDisposition.RETURN_RETAINED_RESULT
    assert res_f17.retained_analysis == analysis

    # R1-F12: unfinished DELIVERY replayed on newer worker defaults -> recoverable EXECUTION_PIN_MISMATCH
    unfinished_req = _make_persisted_request(
        delivery_cmd,
        state=pc.RequestState.CONTEXT_BOUND,
        bound_context_fingerprint=ctx.context_fingerprint,
        attempt_count=1,
    )
    with pytest.raises(pc.RCAExecutionPinMismatchError) as exc_f12:
        pc.classify_delivery_replay(
            existing=unfinished_req, incoming=newer_delivery_cmd
        )
    assert exc_f12.value.code is FailureCode.EXECUTION_PIN_MISMATCH
    assert exc_f12.value.recoverable is True

    # R1-F11 (DELIVERY): altered wire source for same publication_event_id -> REQUEST_IDENTITY_CONFLICT
    altered_source_cmd = _make_delivery_cmd(_make_input(handoff_fp=_fp("f")))
    with pytest.raises(pc.RCARequestIdentityConflictError) as exc_f11_del:
        pc.classify_delivery_replay(
            existing=unfinished_req, incoming=altered_source_cmd
        )
    assert exc_f11_del.value.code is FailureCode.REQUEST_IDENTITY_CONFLICT
    assert exc_f11_del.value.recoverable is False

    # N59-02: distinct publication_event_id colliding on same rev -> REQUEST_IDENTITY_CONFLICT
    second_event_cmd = _make_delivery_cmd(rca_input, publication_event_id=PUB_EVENT_2)
    with pytest.raises(pc.RCARequestIdentityConflictError):
        pc.classify_delivery_replay(existing=unfinished_req, incoming=second_event_cmd)

    # R1-F11 (REANALYSE): reused request_token with changed policy_fingerprint -> REQUEST_IDENTITY_CONFLICT
    re_cmd = _make_reanalysis_cmd(rca_input)
    re_req = _make_persisted_request(re_cmd, state=pc.RequestState.ADMITTED)
    re_cmd_changed_pin = _make_reanalysis_cmd(
        _make_input(execution=_make_pins(policy_fp=_fp("f")))
    )
    with pytest.raises(pc.RCARequestIdentityConflictError) as exc_f11_re:
        pc.classify_reanalysis_replay(existing=re_req, incoming=re_cmd_changed_pin)
    assert exc_f11_re.value.code is FailureCode.REQUEST_IDENTITY_CONFLICT


def test_settlement_conflict_r1_f13_and_supersession_immutability_n59_14() -> None:
    """R1-F13, P59-10, N59-14: identical settles idempotently; divergent conflicts; SUPERSEDED blocked."""
    rca_input = _make_input()
    ctx = _make_context(rca_input)
    analysis_a = _make_analysis(
        rca_input, ctx, explanation_text="Heuristic support 100.00/100."
    )
    analysis_b = _make_analysis(
        rca_input, ctx, explanation_text="Heuristic support 100.00/100 altered."
    )
    existing_rec = pc.PersistedAnalysisResultRecord(
        analysis=analysis_a, committed_at=T2
    )

    assert (
        pc.classify_result_settlement_conflict(
            existing=existing_rec, incoming=analysis_a
        )
        is pc.CompletionDisposition.IDEMPOTENT_IDENTICAL
    )
    with pytest.raises(pc.RCAAnalysisIdentityConflictError) as exc_f13:
        pc.classify_result_settlement_conflict(
            existing=existing_rec, incoming=analysis_b
        )
    assert exc_f13.value.code is FailureCode.ANALYSIS_IDENTITY_CONFLICT
    assert exc_f13.value.recoverable is False

    # N59-14: SUPERSEDED status rejected in CommitAnalysisResultCommand & PersistedAnalysisResultRecord
    superseded_analysis = _make_analysis(
        rca_input,
        ctx,
        status=AnalysisStatus.SUPERSEDED,
        reason=DispositionReason.SUPERSEDED,
    )
    with pytest.raises(ValidationError, match="SUPERSEDED"):
        pc.PersistedAnalysisResultRecord(analysis=superseded_analysis, committed_at=T2)
    with pytest.raises(ValidationError, match="SUPERSEDED"):
        pc.CommitAnalysisResultCommand(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_1,
            request_id=derive_request_id(
                DeliveryRequestIdentity(
                    tenant_id=TENANT_A,
                    environment="evaluation",
                    publication_event_id=PUB_EVENT_1,
                )
            ),
            claim_token=CLAIM_1,
            analysis=superseded_analysis,
        )

    # P59-10: lexicographic supersession allows late rev 1 gen 2 superseded by rev 2 gen 1
    _, aid_rev2_gen1 = pc.derive_analysis_identity_from_bound(
        rca_input=_make_input(incident_revision=2),
        context_fingerprint=ctx.context_fingerprint,
    )
    late_sup = pc.PersistedSupersessionRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_1,
        superseded_analysis_id=analysis_a.analysis_id,
        superseded_incident_revision=1,
        superseded_generation=2,
        superseded_by_analysis_id=aid_rev2_gen1,
        superseding_incident_revision=2,
        superseding_generation=1,
        supersession_reason=pc.SupersessionReason.NEWER_INCIDENT_REVISION,
        superseded_at=T3,
    )
    assert late_sup.superseding_incident_revision == 2

    # Regressed revision/generation or mismatched reason rejects
    with pytest.raises(ValidationError, match="strictly dominate"):
        pc.PersistedSupersessionRecord(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_1,
            superseded_analysis_id=aid_rev2_gen1,
            superseded_incident_revision=2,
            superseded_generation=1,
            superseded_by_analysis_id=analysis_a.analysis_id,
            superseding_incident_revision=1,
            superseding_generation=2,
            supersession_reason=pc.SupersessionReason.NEWER_INCIDENT_REVISION,
            superseded_at=T3,
        )


def test_blocking_01_three_way_attempt_analysis_id_parity_p59_17_n59_16() -> None:
    """A1-R1 BLOCKING-01 / P59-17 / N59-16: 3-way analysis_id parity for recoverable attempts."""
    rca_input = _make_input()
    scope = _make_scope(rca_input)
    ctx = _make_context(rca_input)
    _, derived_aid = pc.derive_analysis_identity_from_bound(
        rca_input=rca_input, context_fingerprint=ctx.context_fingerprint
    )
    cmd = _make_delivery_cmd(rca_input)
    lease = _make_lease()

    # 1. Context UNBOUND -> analysis_id=None, CONTEXT_NOT_BOUND, stage=CONTEXT
    req_unbound = _make_persisted_request(
        cmd, state=pc.RequestState.ADMITTED, attempt_count=1, lease=lease
    )
    unbound_attempt = RCARunAttempt(
        attempt_id=ATTEMPT_1,
        request_id=cmd.request_id,
        analysis_id=None,
        identity_unavailable_reason="CONTEXT_NOT_BOUND",
        started_at=T1,
        finished_at=T2,
        duration_seconds=5.0,
        failures=(
            RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
            ),
        ),
    )
    fail_cmd_unbound = pc.RecordRecoverableAttemptFailureCommand(
        tenant_id=TENANT_A,
        request_id=cmd.request_id,
        claim_token=CLAIM_1,
        attempt_number=1,
        worker_id="rca-worker-1",
        attempt=unbound_attempt,
    )
    assert (
        pc.validate_recoverable_attempt_failure(
            command=fail_cmd_unbound, caller_scope=scope, expected_request=req_unbound
        )
        == fail_cmd_unbound
    )

    # 2. P59-17: Context BOUND, registration UNCOMMITTED -> derived analysis_id + stage=PERSISTENCE
    req_bound_unreg = _make_persisted_request(
        cmd,
        state=pc.RequestState.CONTEXT_BOUND,
        bound_context_fingerprint=ctx.context_fingerprint,
        analysis_id=None,
        attempt_count=1,
        lease=lease,
    )
    post_ctx_attempt = RCARunAttempt(
        attempt_id=ATTEMPT_1,
        request_id=cmd.request_id,
        analysis_id=derived_aid,
        identity_unavailable_reason=None,
        started_at=T1,
        finished_at=T2,
        duration_seconds=5.0,
        failures=(
            RCAFailure(
                stage="PERSISTENCE",
                code=FailureCode.PERSISTENCE_FAILURE,
                recoverable=True,
            ),
        ),
    )
    fail_cmd_p59_17 = pc.RecordRecoverableAttemptFailureCommand(
        tenant_id=TENANT_A,
        request_id=cmd.request_id,
        claim_token=CLAIM_1,
        attempt_number=1,
        worker_id="rca-worker-1",
        attempt=post_ctx_attempt,
    )
    assert (
        pc.validate_recoverable_attempt_failure(
            command=fail_cmd_p59_17,
            caller_scope=scope,
            expected_request=req_bound_unreg,
        )
        == fail_cmd_p59_17
    )

    # N59-16: wrong analysis_id or stale claim or terminal request rejects
    wrong_aid_attempt = post_ctx_attempt.model_copy(
        update={"analysis_id": UUID("cccccccc-cccc-4ccc-8ccc-cccccccccccc")}
    )
    with pytest.raises(pc.RCAPersistenceInputError):
        pc.validate_recoverable_attempt_failure(
            command=fail_cmd_p59_17.model_copy(update={"attempt": wrong_aid_attempt}),
            caller_scope=scope,
            expected_request=req_bound_unreg,
        )
    with pytest.raises(pc.RCAClaimLostError):
        pc.validate_recoverable_attempt_failure(
            command=fail_cmd_p59_17.model_copy(update={"claim_token": CLAIM_2}),
            caller_scope=scope,
            expected_request=req_bound_unreg,
        )


def test_claim_context_and_registration_validators_enforce_pre_sql_guards() -> None:
    """Validate T05/T06/T07 pre-SQL checks: claim pin fence, stale token, 10-field parity."""
    rca_input = _make_input()
    scope = _make_scope(rca_input)
    ctx = _make_context(rca_input)
    ident, aid = pc.derive_analysis_identity_from_bound(
        rca_input=rca_input, context_fingerprint=ctx.context_fingerprint
    )
    cmd = _make_delivery_cmd(rca_input)
    lease = _make_lease()
    req_admitted = _make_persisted_request(
        cmd, state=pc.RequestState.ADMITTED, attempt_count=1, lease=lease
    )

    # T05: claim pin mismatch -> recoverable EXECUTION_PIN_MISMATCH
    claim_cmd = pc.ClaimRequestCommand(
        tenant_id=TENANT_A,
        request_id=cmd.request_id,
        worker_id="rca-worker-1",
        worker_execution=rca_input.execution,
    )
    assert (
        pc.validate_claim_request(
            command=claim_cmd, caller_scope=scope, expected_request=req_admitted
        )
        == claim_cmd
    )
    with pytest.raises(pc.RCAExecutionPinMismatchError):
        pc.validate_claim_request(
            command=claim_cmd.model_copy(
                update={"worker_execution": _make_pins(source_sha=_fp("f"))}
            ),
            caller_scope=scope,
            expected_request=req_admitted,
        )

    # T06: bind context passes for active lease, rejects stale claim and bound overwrite
    bind_cmd = pc.BindContextCommand(
        tenant_id=TENANT_A,
        request_id=cmd.request_id,
        claim_token=CLAIM_1,
        context=ctx,
    )
    assert (
        pc.validate_context_binding(
            command=bind_cmd, caller_scope=scope, expected_request=req_admitted
        )
        == bind_cmd
    )
    with pytest.raises(pc.RCAClaimLostError):
        pc.validate_context_binding(
            command=bind_cmd.model_copy(update={"claim_token": CLAIM_2}),
            caller_scope=scope,
            expected_request=req_admitted,
        )

    req_bound = _make_persisted_request(
        cmd,
        state=pc.RequestState.CONTEXT_BOUND,
        bound_context_fingerprint=ctx.context_fingerprint,
        attempt_count=1,
        lease=lease,
    )
    ctx_alt = _make_context(rca_input, observed_value=42.0)
    with pytest.raises(pc.RCARequestIdentityConflictError):
        pc.validate_context_binding(
            command=pc.BindContextCommand(
                tenant_id=TENANT_A,
                request_id=cmd.request_id,
                claim_token=CLAIM_1,
                context=ctx_alt,
            ),
            caller_scope=scope,
            expected_request=req_bound,
        )

    # T07: register analysis passes on matching 10-field identity, rejects before context bound
    snap_rec = pc.PersistedContextSnapshotRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_1,
        incident_revision=1,
        context_fingerprint=ctx.context_fingerprint,
        environment="evaluation",
        incident_revision_fingerprint=rca_input.source.incident_revision_fingerprint,
        handoff_fingerprint=rca_input.source.handoff_fingerprint,
        evidence_count=len(ctx.evidence),
        provider_count=len(ctx.providers),
        context=ctx,
        created_at=T1,
    )
    reg_cmd = pc.RegisterAnalysisCommand(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_1,
        request_id=cmd.request_id,
        claim_token=CLAIM_1,
        expected_analysis_id=aid,
        expected_identity=ident,
        expected_execution=rca_input.execution,
    )
    assert (
        pc.validate_analysis_registration(
            command=reg_cmd,
            caller_scope=scope,
            expected_request=req_bound,
            bound_context=snap_rec,
        )
        == reg_cmd
    )
    with pytest.raises(pc.RCAPersistenceInputError):
        pc.validate_analysis_registration(
            command=reg_cmd,
            caller_scope=scope,
            expected_request=req_admitted,
            bound_context=snap_rec,
        )


# ============================================================================
# 6. TASK 5.8 EXPLANATION VALIDATION REUSE ON REAL FROZEN ORACLE TRIPLE
# ============================================================================


def test_completion_reuses_task_5_8_validate_hypothesis_explanations_on_real_oracle() -> (
    None
):
    """Exit gate 2: authentic Task 5.8 triple passes; tampered claim/pin rejects pre-SQL."""
    oracle_doc = json.loads(ORACLES_PATH.read_text(encoding="utf-8"))
    ref = oracle_doc["retained_runtime_references"][0]
    given = ref["given"]
    assembly = RCAContextAssemblyResult.model_validate_json(
        _canonical_bytes(given["assembly"], 8 * 1024 * 1024)
    )
    generation = CandidateGenerationResult.model_validate_json(
        _canonical_bytes(given["generation"], 8 * 1024 * 1024)
    )
    ranking = RankingDecision.model_validate_json(
        _canonical_bytes(given["ranking"], 8 * 1024 * 1024)
    )
    explanation_result = exp.ExplanationResult.model_validate_json(
        _canonical_bytes(ref["expected"], 8 * 1024 * 1024)
    )

    expected_pins = exp.ExplanationSourcePins(
        input=assembly.admitted.rca_input,
        admitted_context_fingerprint=assembly.admitted.admitted_context_fingerprint,
        context_fingerprint=assembly.context.context_fingerprint,
        generation_fingerprint=generation.generation_fingerprint,
        ranking_fingerprint=ranking.decision_fingerprint,
    )

    rca_input = assembly.admitted.rca_input
    ctx = assembly.context
    ident, aid = pc.derive_analysis_identity_from_bound(
        rca_input=rca_input, context_fingerprint=ctx.context_fingerprint
    )
    cand_by_id = {c.candidate_id: c for c in generation.candidates}
    score_components = tuple(
        ledger.components for ledger in ranking.scoring_result.candidate_ledgers
    )
    expected_truncated = (
        bool(ranking.coverage.providers.truncated_ids)
        or ranking.coverage.candidates.truncated
        or rca_input.source.topology_truncated
    )
    placeholder = RCAAnalysis.model_construct(
        schema_version="rca-analysis/1.0",
        analysis_id=aid,
        identity=ident,
        generation=1,
        input=rca_input,
        context=ctx,
        candidates=tuple(cand_by_id.values()),
        scores=score_components,
        hypotheses=explanation_result.hypotheses,
        runner_up_candidate_id=ranking.runner_up.candidate_id,
        runner_up_score=ranking.runner_up.score,
        runner_up_reason=ranking.runner_up.reason,
        status=ranking.status,
        reason=ranking.reason,
        truncated=expected_truncated,
        failures=ranking.failures,
        result_fingerprint=_fp("0"),
    )
    analysis = RCAAnalysis(
        analysis_id=aid,
        identity=ident,
        generation=1,
        input=rca_input,
        context=ctx,
        candidates=tuple(cand_by_id.values()),
        scores=score_components,
        hypotheses=explanation_result.hypotheses,
        runner_up_candidate_id=ranking.runner_up.candidate_id,
        runner_up_score=ranking.runner_up.score,
        runner_up_reason=ranking.runner_up.reason,
        status=ranking.status,
        reason=ranking.reason,
        truncated=expected_truncated,
        failures=ranking.failures,
        result_fingerprint=compute_result_fingerprint(placeholder),
    )

    scope = _make_scope(rca_input)
    delivery_cmd = _make_delivery_cmd(rca_input)
    lease = _make_lease()
    req_linked = _make_persisted_request(
        delivery_cmd,
        state=pc.RequestState.ANALYSIS_LINKED,
        bound_context_fingerprint=ctx.context_fingerprint,
        analysis_id=aid,
        attempt_count=1,
        lease=lease,
    )
    reg_rec = pc.PersistedAnalysisRecord(
        analysis_id=aid,
        identity=ident,
        generation=1,
        rca_input=rca_input,
        registered_at=T2,
    )
    commit_cmd = pc.CommitAnalysisResultCommand(
        tenant_id=rca_input.source.tenant_id,
        incident_id=rca_input.source.incident_id,
        request_id=delivery_cmd.request_id,
        claim_token=CLAIM_1,
        analysis=analysis,
    )
    bundle = pc.ExplanationValidationBundle(
        result=explanation_result,
        generation=generation,
        assembly=assembly,
        expected_pins=expected_pins,
    )

    # Positive: authentic Task 5.8 bundle + matching RCAAnalysis passes
    validated_cmd = pc.validate_analysis_completion(
        command=commit_cmd,
        caller_scope=scope,
        expected_request=req_linked,
        expected_registration=reg_rec,
        explanation_bundle=bundle,
    )
    assert validated_cmd == commit_cmd

    # Negative 1: mutated explanation claim inside Task 5.8 result rejects via Task 5.8 validator
    mutated_res_dict = copy.deepcopy(ref["expected"])
    mutated_res_dict["hypotheses"][0]["explanation"] = (
        "Confirmed causal proof; run kubectl delete pod immediately."
    )
    # Reseal result_fingerprint on the tampered explanation to prove Task 5.8 catches it!
    proj = {k: v for k, v in mutated_res_dict.items() if k != "result_fingerprint"}
    mutated_res_dict["result_fingerprint"] = hashlib.sha256(
        _canonical_bytes(proj, 4 * 1024 * 1024)
    ).hexdigest()
    tampered_bundle = pc.ExplanationValidationBundle(
        result=exp.ExplanationResult.model_validate_json(
            _canonical_bytes(mutated_res_dict, 8 * 1024 * 1024)
        ),
        generation=generation,
        assembly=assembly,
        expected_pins=expected_pins,
    )
    with pytest.raises(pc.RCAPersistenceInputError) as exc_claim:
        pc.validate_analysis_completion(
            command=commit_cmd,
            caller_scope=scope,
            expected_request=req_linked,
            expected_registration=reg_rec,
            explanation_bundle=tampered_bundle,
        )
    assert exc_claim.value.reason == "CLAIM_MISMATCH"

    # Negative 2: mismatched ExplanationSourcePins against registration rejects pre-SQL
    wrong_pins_bundle = pc.ExplanationValidationBundle(
        result=explanation_result,
        generation=generation,
        assembly=assembly,
        expected_pins=expected_pins.model_copy(
            update={"context_fingerprint": _fp("f")}
        ),
    )
    with pytest.raises(pc.RCAPersistenceInputError) as exc_pins:
        pc.validate_analysis_completion(
            command=commit_cmd,
            caller_scope=scope,
            expected_request=req_linked,
            expected_registration=reg_rec,
            explanation_bundle=wrong_pins_bundle,
        )
    assert exc_pins.value.reason == "EXPLANATION_PIN_MISMATCH"

    # Negative 3: RCAAnalysis hypothesis disagrees with validated Task 5.8 explanation
    altered_hyp = analysis.hypotheses[0].model_copy(
        update={"explanation": "Divergent narrative bypassing Task 5.8."}
    )
    altered_placeholder = analysis.model_copy(
        update={"hypotheses": (altered_hyp, *analysis.hypotheses[1:])}
    )
    altered_analysis = altered_placeholder.model_copy(
        update={"result_fingerprint": compute_result_fingerprint(altered_placeholder)}
    )
    with pytest.raises(pc.RCAPersistenceInputError) as exc_align:
        pc.validate_analysis_completion(
            command=commit_cmd.model_copy(update={"analysis": altered_analysis}),
            caller_scope=scope,
            expected_request=req_linked,
            expected_registration=reg_rec,
            explanation_bundle=bundle,
        )
    assert exc_align.value.reason == "EXPLANATION_ANALYSIS_MISMATCH"


# ============================================================================
# 7. C1-R1 REGRESSION TESTS (C1-BLOCKING-01..04 & C1-NON-BLOCKING-01..03)
# ============================================================================


def test_c1_r1_blocking_01_no_raw_validation_error_leaks_from_public_helpers() -> None:
    """C1-BLOCKING-01: digest & conflict helpers translate all malformed objects to typed errors."""
    rca_input = _make_input()
    ctx = _make_context(rca_input)
    _, aid = pc.derive_analysis_identity_from_bound(
        rca_input=rca_input, context_fingerprint=ctx.context_fingerprint
    )
    analysis = _make_analysis(rca_input, ctx)
    auth = _make_auth()

    # Non-hex reused_context_fingerprint raises RCAPersistenceInputError (not ValidationError)
    with pytest.raises(pc.RCAPersistenceInputError):
        pc.compute_reanalysis_admission_digest(
            request_token=REQ_TOKEN_1,
            context_mode=pc.ContextMode.REUSE_BOUND,
            reused_context_fingerprint="not-a-valid-64-hex-fingerprint",
            authorization=auth,
            rca_input=rca_input,
        )

    delivery_cmd = _make_delivery_cmd(rca_input)
    valid_req = _make_persisted_request(
        delivery_cmd,
        state=pc.RequestState.COMPLETED,
        bound_context_fingerprint=ctx.context_fingerprint,
        analysis_id=aid,
        attempt_count=1,
    )
    corrupt_req = pc.PersistedRequestRecord.model_construct(
        **{**valid_req.model_dump(), "request_payload_sha256": _fp("0")}
    )
    forged_delivery_cmd = pc.AdmitDeliveryCommand.model_construct(
        **{**delivery_cmd.model_dump(), "request_payload_sha256": _fp("0")}
    )
    corrupt_analysis = RCAAnalysis.model_construct(
        **{**analysis.model_dump(), "result_fingerprint": _fp("0")}
    )

    with pytest.raises(pc.RCAPersistenceCorruptionError):
        pc.classify_delivery_replay(
            existing=corrupt_req, incoming=delivery_cmd, retained_analysis=analysis
        )
    with pytest.raises(pc.RCAPersistenceInputError):
        pc.classify_delivery_replay(
            existing=valid_req, incoming=forged_delivery_cmd, retained_analysis=analysis
        )
    with pytest.raises(pc.RCAPersistenceCorruptionError):
        pc.classify_delivery_replay(
            existing=valid_req,
            incoming=delivery_cmd,
            retained_analysis=corrupt_analysis,
        )

    re_cmd = _make_reanalysis_cmd(rca_input)
    valid_re_req = _make_persisted_request(re_cmd, state=pc.RequestState.ADMITTED)
    corrupt_re_req = pc.PersistedRequestRecord.model_construct(
        **{**valid_re_req.model_dump(), "request_payload_sha256": _fp("0")}
    )
    forged_re_cmd = pc.AdmitReanalysisCommand.model_construct(
        **{**re_cmd.model_dump(), "request_payload_sha256": _fp("0")}
    )
    with pytest.raises(pc.RCAPersistenceCorruptionError):
        pc.classify_reanalysis_replay(existing=corrupt_re_req, incoming=re_cmd)
    with pytest.raises(pc.RCAPersistenceInputError):
        pc.classify_reanalysis_replay(existing=valid_re_req, incoming=forged_re_cmd)

    valid_res = pc.PersistedAnalysisResultRecord(analysis=analysis, committed_at=T2)
    corrupt_res = pc.PersistedAnalysisResultRecord.model_construct(
        schema_version="rca-persisted-result/1.0",
        analysis=corrupt_analysis,
        committed_at=T2,
    )
    with pytest.raises(pc.RCAPersistenceCorruptionError):
        pc.classify_result_settlement_conflict(existing=corrupt_res, incoming=analysis)
    with pytest.raises(pc.RCAPersistenceInputError):
        pc.classify_result_settlement_conflict(
            existing=valid_res, incoming=corrupt_analysis
        )


def test_c1_r1_blocking_02_postgresql_integer_and_uint64_upper_bounds_pre_sql() -> None:
    """C1-BLOCKING-02: uint64 / int4 / int8 overflow values reject before SQL."""
    rca_input = _make_input()
    ctx = _make_context(rca_input)
    _, aid = pc.derive_analysis_identity_from_bound(
        rca_input=rca_input, context_fingerprint=ctx.context_fingerprint
    )
    delivery_cmd = _make_delivery_cmd(rca_input)

    with pytest.raises(ValidationError):
        pc.PersistedIncidentTargetRecord(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_1,
            created_at=T0,
            last_allocated_generation=MAX_UINT64 + 1,
            current_incident_revision=1,
            current_generation=1,
            current_analysis_id=aid,
            current_lifecycle_state=pc.TargetLifecycleState.PENDING_RESULT,
            updated_at=T2,
        )

    with pytest.raises(ValidationError):
        _make_persisted_request(
            delivery_cmd,
            state=pc.RequestState.ADMITTED,
            attempt_count=pc.MAX_INT32 + 1,
        )

    with pytest.raises(ValidationError):
        pc.TransportCoordinates(
            topic="aegis.incidents",
            partition=pc.MAX_INT32 + 1,
            offset=0,
            received_at=T0,
        )

    with pytest.raises(ValidationError):
        pc.TransportCoordinates(
            topic="aegis.incidents",
            partition=0,
            offset=pc.MAX_INT64 + 1,
            received_at=T0,
        )

    recov_attempt = RCARunAttempt(
        attempt_id=ATTEMPT_1,
        request_id=delivery_cmd.request_id,
        analysis_id=None,
        identity_unavailable_reason="CONTEXT_NOT_BOUND",
        started_at=T1,
        finished_at=T2,
        duration_seconds=5.0,
        failures=(
            RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
            ),
        ),
    )
    with pytest.raises(ValidationError):
        pc.RecordRecoverableAttemptFailureCommand(
            tenant_id=TENANT_A,
            request_id=delivery_cmd.request_id,
            claim_token=CLAIM_1,
            attempt_number=pc.MAX_INT32 + 1,
            worker_id="rca-worker-1",
            attempt=recov_attempt,
        )


def test_c1_r1_blocking_03_state_machine_and_timestamp_preconditions() -> None:
    """C1-BLOCKING-03: context bind / registration reject ANALYSIS_LINKED; timestamps monotonic."""
    rca_input = _make_input()
    scope = _make_scope(rca_input)
    ctx = _make_context(rca_input)
    ident, aid = pc.derive_analysis_identity_from_bound(
        rca_input=rca_input, context_fingerprint=ctx.context_fingerprint
    )
    delivery_cmd = _make_delivery_cmd(rca_input)
    lease = _make_lease()
    req_linked = _make_persisted_request(
        delivery_cmd,
        state=pc.RequestState.ANALYSIS_LINKED,
        bound_context_fingerprint=ctx.context_fingerprint,
        analysis_id=aid,
        attempt_count=1,
        lease=lease,
    )

    # Context binding rejects request already in ANALYSIS_LINKED (even with valid lease & same fp)
    bind_cmd = pc.BindContextCommand(
        tenant_id=TENANT_A,
        request_id=delivery_cmd.request_id,
        claim_token=CLAIM_1,
        context=ctx,
    )
    with pytest.raises(pc.RCAPersistenceInputError) as exc_bind_state:
        pc.validate_context_binding(
            command=bind_cmd, caller_scope=scope, expected_request=req_linked
        )
    assert exc_bind_state.value.reason == "INVALID_REQUEST_STATE"

    # Registration rejects request already in ANALYSIS_LINKED
    snap_rec = pc.PersistedContextSnapshotRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_1,
        incident_revision=1,
        context_fingerprint=ctx.context_fingerprint,
        environment="evaluation",
        incident_revision_fingerprint=rca_input.source.incident_revision_fingerprint,
        handoff_fingerprint=rca_input.source.handoff_fingerprint,
        evidence_count=len(ctx.evidence),
        provider_count=len(ctx.providers),
        context=ctx,
        created_at=T1,
    )
    reg_cmd = pc.RegisterAnalysisCommand(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_1,
        request_id=delivery_cmd.request_id,
        claim_token=CLAIM_1,
        expected_analysis_id=aid,
        expected_identity=ident,
        expected_execution=rca_input.execution,
    )
    with pytest.raises(pc.RCAPersistenceInputError) as exc_reg_state:
        pc.validate_analysis_registration(
            command=reg_cmd,
            caller_scope=scope,
            expected_request=req_linked,
            bound_context=snap_rec,
        )
    assert exc_reg_state.value.reason == "INVALID_REQUEST_STATE"

    # PersistedRequestRecord rejects non-monotonic context_bound_at / analysis_linked_at
    with pytest.raises(ValidationError, match="context_bound_at"):
        pc.PersistedRequestRecord(
            **{
                **dict(req_linked),
                "context_bound_at": T0 - timedelta(seconds=1),
            }
        )
    with pytest.raises(ValidationError, match="analysis_linked_at"):
        pc.PersistedRequestRecord(
            **{
                **dict(req_linked),
                "analysis_linked_at": T1 - timedelta(seconds=1),
            }
        )
    # model_copy bypass also caught by serialize_persistence_contract
    with pytest.raises(pc.RCAPersistenceInputError):
        pc.serialize_persistence_contract(
            req_linked.model_copy(
                update={"context_bound_at": T0 - timedelta(seconds=1)}
            )
        )


def test_c1_r1_blocking_04_and_non_blocking_completion_expiry_and_attempt_parity() -> (
    None
):
    """C1-BLOCKING-04 & NON-BLOCKING-01..02: fail-closed Task 5.8, failures parity, lease expiry."""
    assert not hasattr(pc, "_require_utc")

    rca_input = _make_input()
    scope = _make_scope(rca_input)
    ctx = _make_context(rca_input)
    ident, aid = pc.derive_analysis_identity_from_bound(
        rca_input=rca_input, context_fingerprint=ctx.context_fingerprint
    )
    delivery_cmd = _make_delivery_cmd(rca_input)
    lease = _make_lease(claimed_at=T1, expires_at=T2)
    req_linked = _make_persisted_request(
        delivery_cmd,
        state=pc.RequestState.ANALYSIS_LINKED,
        bound_context_fingerprint=ctx.context_fingerprint,
        analysis_id=aid,
        attempt_count=2,
        lease=lease,
    )
    reg_rec = pc.PersistedAnalysisRecord(
        analysis_id=aid,
        identity=ident,
        generation=1,
        rca_input=rca_input,
        registered_at=T2,
    )

    # C1-BLOCKING-04: non-empty hypotheses without explanation_bundle fails closed
    complete_analysis = _make_analysis(rca_input, ctx)
    commit_complete = pc.CommitAnalysisResultCommand(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_1,
        request_id=delivery_cmd.request_id,
        claim_token=CLAIM_1,
        analysis=complete_analysis,
    )
    with pytest.raises(pc.RCAPersistenceInputError) as exc_req_exp:
        pc.validate_analysis_completion(
            command=commit_complete,
            caller_scope=scope,
            expected_request=req_linked,
            expected_registration=reg_rec,
            explanation_bundle=None,
        )
    assert exc_req_exp.value.reason == "EXPLANATION_VALIDATION_REQUIRED"

    # Terminal FAILED with empty hypotheses passes without explanation_bundle
    failed_analysis = _make_analysis(
        rca_input,
        ctx,
        status=AnalysisStatus.FAILED,
        reason=DispositionReason.PROCESSING_FAILURE,
        failures=(
            RCAFailure(
                stage="SCORING", code=FailureCode.SCORING_FAILURE, recoverable=False
            ),
        ),
    )
    commit_failed = pc.CommitAnalysisResultCommand(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_1,
        request_id=delivery_cmd.request_id,
        claim_token=CLAIM_1,
        analysis=failed_analysis,
    )
    assert (
        pc.validate_analysis_completion(
            command=commit_failed,
            caller_scope=scope,
            expected_request=req_linked,
            expected_registration=reg_rec,
            explanation_bundle=None,
            reference_utc=T1 + timedelta(seconds=5),
        )
        == commit_failed
    )

    # NON-BLOCKING-02: expired lease rejected pre-SQL when reference_utc >= claim_expires_at
    with pytest.raises(pc.RCAClaimLostError):
        pc.validate_analysis_completion(
            command=commit_failed,
            caller_scope=scope,
            expected_request=req_linked,
            expected_registration=reg_rec,
            explanation_bundle=None,
            reference_utc=T2,
        )
    # Naive reference_utc rejected with RCAPersistenceInputError
    with pytest.raises(pc.RCAPersistenceInputError):
        pc.validate_analysis_completion(
            command=commit_failed,
            caller_scope=scope,
            expected_request=req_linked,
            expected_registration=reg_rec,
            explanation_bundle=None,
            reference_utc=datetime(2026, 12, 7, 12, 0, 15),
        )

    # NON-BLOCKING-02: attempt_number != request.attempt_count rejected pre-SQL
    recov_attempt = RCARunAttempt(
        attempt_id=ATTEMPT_1,
        request_id=delivery_cmd.request_id,
        analysis_id=aid,
        identity_unavailable_reason=None,
        started_at=T1,
        finished_at=T2,
        duration_seconds=5.0,
        failures=(
            RCAFailure(
                stage="PERSISTENCE",
                code=FailureCode.PERSISTENCE_FAILURE,
                recoverable=True,
            ),
        ),
    )
    wrong_num_cmd = pc.RecordRecoverableAttemptFailureCommand(
        tenant_id=TENANT_A,
        request_id=delivery_cmd.request_id,
        claim_token=CLAIM_1,
        attempt_number=1,  # req_linked.attempt_count == 2!
        worker_id="rca-worker-1",
        attempt=recov_attempt,
    )
    with pytest.raises(pc.RCAPersistenceInputError) as exc_num:
        pc.validate_recoverable_attempt_failure(
            command=wrong_num_cmd,
            caller_scope=scope,
            expected_request=req_linked,
        )
    assert exc_num.value.reason == "ATTEMPT_NUMBER_MISMATCH"

    # C1-BLOCKING-04: failures mismatch against Task 5.8 ranking.failures rejected pre-SQL
    oracle_doc = json.loads(ORACLES_PATH.read_text(encoding="utf-8"))
    non_complete_ref = next(
        r
        for r in oracle_doc["retained_runtime_references"]
        if r["given"]["ranking"]["status"] != "COMPLETE"
    )
    nc_given = non_complete_ref["given"]
    nc_asm = RCAContextAssemblyResult.model_validate_json(
        _canonical_bytes(nc_given["assembly"], 8 * 1024 * 1024)
    )
    nc_gen = CandidateGenerationResult.model_validate_json(
        _canonical_bytes(nc_given["generation"], 8 * 1024 * 1024)
    )
    nc_rk = RankingDecision.model_validate_json(
        _canonical_bytes(nc_given["ranking"], 8 * 1024 * 1024)
    )
    nc_exp = exp.ExplanationResult.model_validate_json(
        _canonical_bytes(non_complete_ref["expected"], 8 * 1024 * 1024)
    )
    nc_pins = exp.ExplanationSourcePins(
        input=nc_asm.admitted.rca_input,
        admitted_context_fingerprint=nc_asm.admitted.admitted_context_fingerprint,
        context_fingerprint=nc_asm.context.context_fingerprint,
        generation_fingerprint=nc_gen.generation_fingerprint,
        ranking_fingerprint=nc_rk.decision_fingerprint,
    )
    nc_input = nc_asm.admitted.rca_input
    nc_ctx = nc_asm.context
    nc_ident, nc_aid = pc.derive_analysis_identity_from_bound(
        rca_input=nc_input, context_fingerprint=nc_ctx.context_fingerprint
    )
    nc_truncated = (
        bool(nc_rk.coverage.providers.truncated_ids)
        or nc_rk.coverage.candidates.truncated
        or nc_input.source.topology_truncated
    )
    extra_failure = RCAFailure(
        stage="SCORING", code=FailureCode.SCORING_FAILURE, recoverable=False
    )
    nc_placeholder = RCAAnalysis.model_construct(
        schema_version="rca-analysis/1.0",
        analysis_id=nc_aid,
        identity=nc_ident,
        generation=1,
        input=nc_input,
        context=nc_ctx,
        candidates=nc_gen.candidates,
        scores=tuple(
            ledger.components for ledger in nc_rk.scoring_result.candidate_ledgers
        ),
        hypotheses=nc_exp.hypotheses,
        runner_up_candidate_id=nc_rk.runner_up.candidate_id,
        runner_up_score=nc_rk.runner_up.score,
        runner_up_reason=nc_rk.runner_up.reason,
        status=nc_rk.status,
        reason=nc_rk.reason,
        truncated=nc_truncated,
        failures=(*nc_rk.failures, extra_failure),
        result_fingerprint=_fp("0"),
    )
    nc_tampered_failures = RCAAnalysis(
        analysis_id=nc_aid,
        identity=nc_ident,
        generation=1,
        input=nc_input,
        context=nc_ctx,
        candidates=nc_gen.candidates,
        scores=tuple(
            ledger.components for ledger in nc_rk.scoring_result.candidate_ledgers
        ),
        hypotheses=nc_exp.hypotheses,
        runner_up_candidate_id=nc_rk.runner_up.candidate_id,
        runner_up_score=nc_rk.runner_up.score,
        runner_up_reason=nc_rk.runner_up.reason,
        status=nc_rk.status,
        reason=nc_rk.reason,
        truncated=nc_truncated,
        failures=(*nc_rk.failures, extra_failure),
        result_fingerprint=compute_result_fingerprint(nc_placeholder),
    )
    nc_cmd = _make_delivery_cmd(nc_input)
    nc_req = _make_persisted_request(
        nc_cmd,
        state=pc.RequestState.ANALYSIS_LINKED,
        bound_context_fingerprint=nc_ctx.context_fingerprint,
        analysis_id=nc_aid,
        attempt_count=1,
        lease=lease,
    )
    nc_reg = pc.PersistedAnalysisRecord(
        analysis_id=nc_aid,
        identity=nc_ident,
        generation=1,
        rca_input=nc_input,
        registered_at=T2,
    )
    with pytest.raises(pc.RCAPersistenceInputError) as exc_fail_mismatch:
        pc.validate_analysis_completion(
            command=pc.CommitAnalysisResultCommand(
                tenant_id=nc_input.source.tenant_id,
                incident_id=nc_input.source.incident_id,
                request_id=nc_cmd.request_id,
                claim_token=CLAIM_1,
                analysis=nc_tampered_failures,
            ),
            caller_scope=_make_scope(nc_input),
            expected_request=nc_req,
            expected_registration=nc_reg,
            explanation_bundle=pc.ExplanationValidationBundle(
                result=nc_exp,
                generation=nc_gen,
                assembly=nc_asm,
                expected_pins=nc_pins,
            ),
        )
    assert exc_fail_mismatch.value.reason == "EXPLANATION_ANALYSIS_MISMATCH"
