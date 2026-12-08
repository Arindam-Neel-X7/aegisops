"""Pure unit tests for Task 5.10-C1 read/handoff-facing contracts & OpenAPI fixture."""

from __future__ import annotations

import ast
import base64
import copy
from datetime import datetime, timezone
from decimal import Decimal
from fractions import Fraction
import hashlib
import json
from pathlib import Path
from typing import Any
from uuid import UUID

from pydantic import ValidationError
import pytest

from app import main
from app.api.api_router import api_router
from app.correlation.models import MAX_UINT64
from app.rca import read_contracts as rc
from app.rca.errors import RCALimitError
from app.rca.identity import (
    compute_context_fingerprint,
    compute_result_fingerprint,
    derive_analysis_id,
    derive_candidate_id,
)
from app.rca.models import (
    AnalysisStatus,
    CandidateCause,
    DispositionReason,
    EvidenceItem,
    ExecutionPins,
    FailureCode,
    MissingReason,
    Phase6RCAHandoff,
    ProviderCoverage,
    RCAAnalysis,
    RCAAnalysisIdentity,
    RCAContextSnapshot,
    RCAFailure,
    RCAHypothesis,
    RCAInput,
    RCAInputReference,
    RCAPath,
    ScoreComponents,
    TopologyReference,
)
from app.rca.persistence_contracts import (
    PersistedAnalysisRecord,
    PersistedAnalysisResultRecord,
    PersistedIncidentTargetRecord,
    PersistedSupersessionRecord,
    SupersessionReason,
    TargetLifecycleState,
)
from app.rca.serialization import deserialize_rca_contract
from app.simulator.interfaces import DependencyType

BACKEND_DIR = Path(__file__).resolve().parents[1]
OPENAPI_FIXTURE = BACKEND_DIR / "tests" / "fixtures" / "rca_read_openapi_design.json"

TENANT_A = UUID("11111111-1111-4111-8111-111111111111")
TENANT_B = UUID("11111111-1111-4111-8111-111111111112")
ENV_PROD = "production"
ENV_STAGING = "staging"
INC_1 = UUID("22222222-2222-4222-8222-222222222221")
INC_2 = UUID("22222222-2222-4222-8222-222222222222")
HANDOFF_1 = UUID("33333333-3333-4333-8333-333333333333")
TOPO_1 = UUID("44444444-4444-4444-8444-444444444444")
SVC_ORDER = UUID("55555555-5555-4555-8555-555555555551")
SVC_DB = UUID("55555555-5555-4555-8555-555555555552")
SIG_1 = UUID("66666666-6666-4666-8666-666666666661")
EV_1 = UUID("77777777-7777-4777-8777-777777777771")
EV_2 = UUID("77777777-7777-4777-8777-777777777772")
EV_3 = UUID("77777777-7777-4777-8777-777777777773")
EV_4 = UUID("77777777-7777-4777-8777-777777777774")

T0 = datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc)
T1 = datetime(2026, 12, 8, 10, 1, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 12, 8, 10, 2, 0, tzinfo=timezone.utc)
T3 = datetime(2026, 12, 8, 10, 3, 0, tzinfo=timezone.utc)
T4 = datetime(2026, 12, 8, 10, 4, 0, tzinfo=timezone.utc)

FP_A = "a" * 64
FP_B = "b" * 64
FP_C = "c" * 64
FP_D = "d" * 64
FP_E = "e" * 64
FP_F = "f" * 64
CODE_REV = "1" * 40


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _make_auth(
    *,
    tenant_id: UUID = TENANT_A,
    environment: str = ENV_PROD,
    capabilities: tuple[rc.ReadCapability, ...] = (
        rc.ReadCapability.RCA_READ_CURRENT,
        rc.ReadCapability.RCA_READ_HISTORY,
        rc.ReadCapability.RCA_READ_EVIDENCE,
        rc.ReadCapability.RCA_EXPORT_PHASE6_HANDOFF,
    ),
    authorized: bool = True,
    mechanism: rc.ReadTrustMechanism = rc.ReadTrustMechanism.OPERATOR_VALIDATED_RUNTIME,
) -> rc.ReadAuthorizationContext:
    return rc.ReadAuthorizationContext(
        principal_id="sre-operator-01",
        principal_kind=rc.ReadPrincipalKind.OPERATOR_CONTROLLED,
        trusted_tenant_id=tenant_id,
        trusted_environment=environment,
        allowed_capabilities=capabilities,
        authorization_ref="op-ticket-510",
        authorized=authorized,
        source_trust_mechanism=mechanism,
    )


def _make_bundle(
    *,
    rev: int = 1,
    generation: int = 1,
    status: AnalysisStatus = AnalysisStatus.COMPLETE,
    reason: DispositionReason | None = None,
    policy_fp: str = FP_D,
    truncated: bool = False,
    ambiguous: bool = False,
    with_signals: bool = False,
    failures: tuple[RCAFailure, ...] = (),
) -> tuple[PersistedAnalysisRecord, PersistedAnalysisResultRecord]:
    rca_input = RCAInput(
        source=RCAInputReference(
            tenant_id=TENANT_A,
            environment=ENV_PROD,
            incident_id=INC_1,
            incident_revision=rev,
            incident_revision_fingerprint=FP_A if rev == 1 else FP_F,
            handoff_id=HANDOFF_1,
            handoff_fingerprint=FP_B,
            membership_fingerprint=FP_C,
            topology_context_fingerprint=FP_C,
            topology_truncated=False,
            topology_truncation_reasons=(),
            signal_ids=(SIG_1,),
            member_service_ids=(SVC_ORDER,),
            started_at=T1,
            last_seen_at=T2,
            topology=TopologyReference(
                topology_id=TOPO_1,
                topology_version="topology/1.0",
                snapshot_fingerprint=FP_C,
                captured_at=T0,
            ),
        ),
        execution=ExecutionPins(
            policy_version="rca-policy/1.0",
            policy_fingerprint=policy_fp,
            algorithm_version="rca-baseline/1.0",
            executed_source_bundle_sha256=FP_E,
            code_revision=CODE_REV,
        ),
    )
    ev1 = EvidenceItem(
        evidence_id=EV_1,
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        service_id=SVC_DB,
        source="METRIC",
        provider="victoriametrics",
        source_version="vm/1.0",
        source_record_id="vm-001",
        provenance_fingerprint=FP_A,
        category="connection_exhaustion",
        start_at=T0,
        end_at=T1,
        observed_value=99.0,
        unit="percent",
        missing_reason=None,
        redacted=False,
    )
    ev2 = EvidenceItem(
        evidence_id=EV_2,
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        service_id=SVC_ORDER,
        source="LOG",
        provider="opensearch",
        source_version="os/1.0",
        source_record_id="os-002",
        provenance_fingerprint=FP_B,
        category="dependency_timeout",
        start_at=T1,
        end_at=T2,
        observed_value=None,
        unit=None,
        missing_reason=MissingReason.NOT_OBSERVED,
        redacted=False,
    )
    ev3 = EvidenceItem(
        evidence_id=EV_3,
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        service_id=SVC_DB,
        source="LOG",
        provider="opensearch",
        source_version="os/1.0",
        source_record_id="os-003",
        provenance_fingerprint=FP_C,
        category="healthy_probe",
        start_at=T1,
        end_at=T2,
        observed_value=None,
        unit=None,
        missing_reason=MissingReason.REDACTED,
        redacted=True,
    )
    ev4 = EvidenceItem(
        evidence_id=EV_4,
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        service_id=SVC_ORDER,
        source="METRIC",
        provider="victoriametrics",
        source_version="vm/1.0",
        source_record_id="vm-004",
        provenance_fingerprint=FP_D,
        category="background_cpu",
        start_at=T1,
        end_at=T2,
        observed_value=12.5,
        unit="percent",
        missing_reason=None,
        redacted=False,
    )
    providers = (
        ProviderCoverage(
            provider="opensearch", available=True, reason=None, truncated=truncated
        ),
        ProviderCoverage(
            provider="victoriametrics", available=True, reason=None, truncated=False
        ),
    )
    ctx_draft = RCAContextSnapshot.model_construct(
        schema_version="rca-context/1.0",
        source=rca_input.source,
        evidence=(ev1, ev2, ev3, ev4),
        providers=providers,
        context_fingerprint=FP_A,
    )
    ctx = RCAContextSnapshot(
        source=rca_input.source,
        evidence=(ev1, ev2, ev3, ev4),
        providers=providers,
        context_fingerprint=compute_context_fingerprint(ctx_draft),
    )
    src = rca_input.source
    exe = rca_input.execution
    identity = RCAAnalysisIdentity(
        tenant_id=src.tenant_id,
        environment=src.environment,
        incident_id=src.incident_id,
        incident_revision=src.incident_revision,
        incident_revision_fingerprint=src.incident_revision_fingerprint,
        handoff_fingerprint=src.handoff_fingerprint,
        context_fingerprint=ctx.context_fingerprint,
        policy_fingerprint=exe.policy_fingerprint,
        algorithm_version=exe.algorithm_version,
        executed_source_bundle_sha256=exe.executed_source_bundle_sha256,
    )
    aid = derive_analysis_id(identity)
    cid_db = derive_candidate_id(SVC_DB, "connection_exhaustion")
    cid_ord = derive_candidate_id(SVC_ORDER, "dependency_timeout")
    down = RCAPath(
        nodes=(SVC_ORDER, SVC_DB),
        edge_types=(DependencyType.SYNC,),
        direction="DOWNSTREAM",
    )
    up = RCAPath(
        nodes=(SVC_DB, SVC_ORDER),
        edge_types=(DependencyType.SYNC,),
        direction="UPSTREAM",
    )
    c_db = CandidateCause(
        candidate_id=cid_db,
        service_id=SVC_DB,
        category="connection_exhaustion",
        origin="DEPENDENCY",
        supporting_evidence=(EV_1,),
        contradictory_evidence=(EV_3,),
        unresolved_assumptions=("Pool limit inferred from saturation metric",),
        topology_paths=(down, up),
    )
    c_ord = CandidateCause(
        candidate_id=cid_ord,
        service_id=SVC_ORDER,
        category="dependency_timeout",
        origin="MEMBER",
        supporting_evidence=(EV_2,),
        contradictory_evidence=(),
        unresolved_assumptions=(),
        topology_paths=(),
    )
    s_db = ScoreComponents(
        candidate_id=cid_db,
        temporal=(1, 1),
        graph=(1, 1),
        symptom=(1, 1),
        contradiction=(1, 1) if status is AnalysisStatus.COMPLETE else (0, 1),
        unavailable=(),
        score=Decimal("70.00")
        if status is AnalysisStatus.COMPLETE
        else Decimal("100.00"),
    )
    s_ord = ScoreComponents(
        candidate_id=cid_ord,
        temporal=(1, 1) if ambiguous else (0, 1),
        graph=(1, 1),
        symptom=(0, 1) if status is AnalysisStatus.COMPLETE else (1, 1),
        contradiction=(0, 1),
        unavailable=(),
        score=(
            Decimal("30.00")
            if status is AnalysisStatus.COMPLETE
            else (Decimal("100.00") if ambiguous else Decimal("60.00"))
        ),
    )

    if status in (AnalysisStatus.FAILED, AnalysisStatus.INSUFFICIENT_CONTEXT):
        cands: tuple[CandidateCause, ...] = ()
        scores: tuple[ScoreComponents, ...] = ()
        hyps: tuple[RCAHypothesis, ...] = ()
        ru_cid = None
        ru_score = None
        ru_reason: Any = "NO_ALTERNATIVE"
    else:
        cands = (c_ord, c_db)
        scores = tuple(sorted((s_db, s_ord), key=lambda s: str(s.candidate_id)))
        smap = {s.candidate_id: s.score for s in scores}
        ordered = sorted(
            cands,
            key=lambda c: (
                -Fraction(smap[c.candidate_id]),
                str(c.service_id),
                c.category,
            ),
        )
        ru_cid = ordered[1].candidate_id
        ru_score = smap[ru_cid]
        ru_reason = None
        top_score = smap[ordered[0].candidate_id]
        top_conf = (top_score / Decimal(100)).quantize(Decimal("0.0001"))
        hyps = (
            RCAHypothesis(
                rank=1,
                candidate_id=ordered[0].candidate_id,
                root_cause=f"Hypothesis: {ordered[0].category} at service {ordered[0].service_id}.",
                confidence=top_conf,
                affected_services=(SVC_ORDER, SVC_DB),
                evidence=tuple(
                    sorted(
                        set(ordered[0].supporting_evidence)
                        | set(ordered[0].contradictory_evidence),
                        key=str,
                    )
                ),
                supporting_signals=(SIG_1,) if with_signals else (),
                contradictory_signals=(),
                topology_path=ordered[0].topology_paths,
                explanation=(
                    f"Heuristic support {top_score}/100; uncalibrated confidence {top_conf}. "
                    f"Status {status.value}."
                ),
            ),
        )

    draft = RCAAnalysis.model_construct(
        schema_version="rca-analysis/1.0",
        analysis_id=aid,
        identity=identity,
        generation=generation,
        input=rca_input,
        context=ctx,
        candidates=tuple(sorted(cands, key=lambda c: (str(c.service_id), c.category))),
        scores=scores,
        hypotheses=hyps,
        runner_up_candidate_id=ru_cid,
        runner_up_score=ru_score,
        runner_up_reason=ru_reason,
        status=status,
        reason=reason,
        truncated=truncated,
        failures=failures,
        result_fingerprint=FP_A,
    )
    analysis = RCAAnalysis(
        analysis_id=aid,
        identity=identity,
        generation=generation,
        input=rca_input,
        context=ctx,
        candidates=cands,
        scores=scores,
        hypotheses=hyps,
        runner_up_candidate_id=ru_cid,
        runner_up_score=ru_score,
        runner_up_reason=ru_reason,
        status=status,
        reason=reason,
        truncated=truncated,
        failures=failures,
        result_fingerprint=compute_result_fingerprint(draft),
    )
    reg = PersistedAnalysisRecord(
        analysis_id=aid,
        identity=identity,
        generation=generation,
        rca_input=rca_input,
        registered_at=T3,
    )
    res = PersistedAnalysisResultRecord(analysis=analysis, committed_at=T4)
    return reg, res


def test_read_contracts_ast_purity_and_deferred_modules_absent() -> None:
    """Task 5.10-C1 purity: zero SQLAlchemy/FastAPI/storage imports; deferred modules absent."""
    path = BACKEND_DIR / "app" / "rca" / "read_contracts.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
            imported.add(node.module.split(".")[0])

    forbidden = {
        "sqlalchemy",
        "asyncpg",
        "alembic",
        "fastapi",
        "starlette",
        "app.models",
        "app.core.database",
        "app.rca.repository",
        "app.rca.service",
        "app.rca.read_repository",
        "app.rca.read_service",
    }
    assert not (imported & forbidden), f"Forbidden imports: {imported & forbidden}"
    for deferred in (
        "engine.py",
        "confidence.py",
        "runtime.py",
        "evaluation.py",
        "observability.py",
    ):
        assert not (BACKEND_DIR / "app" / "rca" / deferred).exists()


def test_read_error_hierarchy_codes_envelopes_and_text_safety() -> None:
    """Every typed read error maps to a sanitized envelope and rejects unsafe text."""
    cases = [
        (
            rc.RCAReadAuthorizationError(),
            rc.ReadErrorCode.READ_UNAUTHORIZED,
            FailureCode.INVALID_HANDOFF,
            False,
        ),
        (
            rc.RCAReadInputError(),
            rc.ReadErrorCode.READ_INVALID_INPUT,
            FailureCode.INVALID_HANDOFF,
            False,
        ),
        (
            rc.RCAReadCursorError(),
            rc.ReadErrorCode.READ_INVALID_CURSOR,
            FailureCode.INVALID_HANDOFF,
            False,
        ),
        (
            rc.RCAReadLimitError(),
            rc.ReadErrorCode.READ_LIMIT_EXCEEDED,
            FailureCode.LIMIT_EXCEEDED,
            False,
        ),
        (
            rc.RCAReadTenantError(),
            rc.ReadErrorCode.READ_TENANT_ISOLATION,
            FailureCode.PERSISTENCE_FAILURE,
            False,
        ),
        (
            rc.RCAReadCorruptionError(),
            rc.ReadErrorCode.READ_CORRUPTION,
            FailureCode.PERSISTENCE_FAILURE,
            False,
        ),
        (
            rc.RCAReadStoreError(),
            rc.ReadErrorCode.READ_STORE_ERROR,
            FailureCode.PERSISTENCE_FAILURE,
            True,
        ),
        (
            rc.RCAPhase6HandoffIneligibleError(
                rc.Phase6HandoffIneligibleReason.ANALYSIS_PENDING
            ),
            rc.ReadErrorCode.HANDOFF_INELIGIBLE,
            FailureCode.INVALID_HANDOFF,
            False,
        ),
        (
            rc.RCAPhase6HandoffValidationError(),
            rc.ReadErrorCode.HANDOFF_VALIDATION_FAILED,
            FailureCode.INVALID_HANDOFF,
            False,
        ),
    ]
    for err, expected_ec, expected_fc, expected_rec in cases:
        assert err.error_code is expected_ec
        assert err.code is expected_fc
        assert err.recoverable is expected_rec
        env = err.to_error_envelope()
        assert env.error_code is expected_ec
        assert env.failure_code is expected_fc
        assert env.recoverable is expected_rec
        raw = rc.serialize_read_contract(env)
        assert rc.deserialize_read_contract(raw, rc.ReadErrorEnvelope) == env

    assert isinstance(rc.RCAReadLimitError(), RCALimitError)
    with pytest.raises(ValueError):
        rc.RCAReadError("leaked postgresql://user:pass@localhost/db")
    with pytest.raises(ValueError):
        rc.RCAReadError("leaked secret=abc")


def test_pre_sql_read_authorization_and_anti_spoofing_n510_08_09_10() -> None:
    """P510-12 positive auth; N510-08/09/10 fail-closed denial & header/tenant rejection."""
    # P510-12: all 4 capabilities and both valid trust mechanisms succeed
    for mech in (
        rc.ReadTrustMechanism.OPERATOR_VALIDATED_RUNTIME,
        rc.ReadTrustMechanism.INTERNAL_TRUSTED_CALLER,
    ):
        auth = _make_auth(mechanism=mech)
        for cap in rc.ReadCapability:
            seen: list[tuple[rc.ReadAuthorizationContext, rc.ReadCapability]] = []

            def _verify(
                ctx: rc.ReadAuthorizationContext, req_cap: rc.ReadCapability
            ) -> bool:
                seen.append((ctx, req_cap))
                return True

            verified = rc.authorize_read_context(
                auth_context=auth,
                required_capability=cap,
                authorization_verifier=_verify,
            )
            assert verified == auth
            assert seen == [(auth, cap)]

    # N510-08: unauthorized, missing capability, non-True / raising verifier all reject
    with pytest.raises(rc.RCAReadAuthorizationError):
        rc.authorize_read_context(
            auth_context=_make_auth(authorized=False),
            required_capability=rc.ReadCapability.RCA_READ_CURRENT,
            authorization_verifier=lambda _c, _k: True,
        )
    with pytest.raises(rc.RCAReadAuthorizationError):
        rc.authorize_read_context(
            auth_context=_make_auth(capabilities=(rc.ReadCapability.RCA_READ_CURRENT,)),
            required_capability=rc.ReadCapability.RCA_EXPORT_PHASE6_HANDOFF,
            authorization_verifier=lambda _c, _k: True,
        )
    for bad_verifier in (
        lambda _c, _k: False,
        lambda _c, _k: 1,  # type: ignore[return-value]
        lambda _c, _k: "yes",  # type: ignore[return-value]
        lambda _c, _k: (_ for _ in ()).throw(RuntimeError("boom")),
        None,
    ):
        with pytest.raises(rc.RCAReadAuthorizationError):
            rc.authorize_read_context(
                auth_context=_make_auth(),
                required_capability=rc.ReadCapability.RCA_READ_CURRENT,
                authorization_verifier=bad_verifier,  # type: ignore[arg-type]
            )
    with pytest.raises(rc.RCAReadAuthorizationError):
        rc.authorize_read_context(
            auth_context="not-auth",  # type: ignore[arg-type]
            required_capability=rc.ReadCapability.RCA_READ_CURRENT,
            authorization_verifier=lambda _c, _k: True,
        )

    # N510-09: nonexistent HTTP_JWT / CLIENT_HEADER trust mechanisms & unsafe text rejected
    for bogus_mech in ("HTTP_JWT", "CLIENT_HEADER", "UNVERIFIED_UUID"):
        with pytest.raises(ValidationError):
            rc.ReadAuthorizationContext(
                principal_id="op-1",
                principal_kind=rc.ReadPrincipalKind.OPERATOR_CONTROLLED,
                trusted_tenant_id=TENANT_A,
                trusted_environment=ENV_PROD,
                allowed_capabilities=(rc.ReadCapability.RCA_READ_CURRENT,),
                authorization_ref="ref-1",
                authorized=True,
                source_trust_mechanism=bogus_mech,  # type: ignore[arg-type]
            )
    with pytest.raises(ValidationError):
        rc.ReadAuthorizationContext(
            principal_id="bearer-token-leaked",
            principal_kind=rc.ReadPrincipalKind.OPERATOR_CONTROLLED,
            trusted_tenant_id=TENANT_A,
            trusted_environment=ENV_PROD,
            allowed_capabilities=(rc.ReadCapability.RCA_READ_CURRENT,),
            authorization_ref="ref-1",
            authorized=True,
            source_trust_mechanism=rc.ReadTrustMechanism.OPERATOR_VALIDATED_RUNTIME,
        )

    # N510-10: client-supplied headers and tenant_id query overrides rejected
    rc.reject_untrusted_identity_headers(
        {"X-Correlation-ID": "corr-123", "Accept": "application/json"}
    )
    for bad_headers in (
        {"X-Tenant-ID": str(TENANT_A)},
        {"x-tenant-id": str(TENANT_A)},
        {"X-Environment": ENV_PROD},
        {"x-actor-id": "admin"},
        {"X-Principal-ID": "root"},
        {"Authorization": "Bearer fake.jwt.token"},
        {"X-Tenant-Override": str(TENANT_B)},
        {123: "bad"},  # type: ignore[dict-item]
    ):
        with pytest.raises(rc.RCAReadAuthorizationError) as exc_info:
            rc.reject_untrusted_identity_headers(bad_headers)  # type: ignore[arg-type]
        assert exc_info.value.error_code is rc.ReadErrorCode.UNTRUSTED_IDENTITY_SOURCE

    # Every query selector uses extra="forbid" and never accepts tenant_id/environment
    with pytest.raises(ValidationError):
        rc.CurrentIncidentRCAQuery.model_validate(
            {"incident_id": INC_1, "tenant_id": TENANT_A}
        )
    with pytest.raises(ValidationError):
        rc.ExactRevisionRCAQuery.model_validate(
            {"incident_id": INC_1, "incident_revision": 1, "environment": ENV_PROD}
        )
    with pytest.raises(ValidationError):
        rc.IncidentRCAHistoryQuery.model_validate(
            {"incident_id": INC_1, "tenant_id": TENANT_B}
        )


def test_query_selectors_reject_invalid_types_limits_and_superseded_n510_11() -> None:
    """Exit gate 4 & N510-11: invalid types, limits, and selectors reject pre-SQL."""
    for bad_page in (0, -1, True, 51):
        with pytest.raises(ValidationError):
            rc.IncidentRCAHistoryQuery(incident_id=INC_1, page_size=bad_page)
    for bad_ev_page in (0, -5, True, 65):
        with pytest.raises(ValidationError):
            rc.AnalysisEvidencePageQuery(analysis_id=INC_1, page_size=bad_ev_page)
        with pytest.raises(ValidationError):
            rc.CurrentIncidentRCAQuery(
                incident_id=INC_1, evidence_page_size=bad_ev_page
            )
    for bad_rev in (0, -1, True, MAX_UINT64 + 1):
        with pytest.raises(ValidationError):
            rc.ExactRevisionRCAQuery(incident_id=INC_1, incident_revision=bad_rev)
    with pytest.raises(ValidationError):
        rc.IncidentRCAHistoryQuery(
            incident_id=INC_1, status_filter=(AnalysisStatus.SUPERSEDED,)
        )
    with pytest.raises(ValidationError):
        rc.IncidentRCAHistoryQuery(incident_id=INC_1, status_filter=())
    with pytest.raises(ValidationError):
        rc.AnalysisEvidencePageQuery(analysis_id=INC_1, source_filter=())
    with pytest.raises(ValidationError):
        rc.Phase6HandoffExportQuery()
    with pytest.raises(ValidationError):
        rc.Phase6HandoffExportQuery(incident_id=INC_1, analysis_id=INC_2)
    with pytest.raises(ValidationError):
        rc.Phase6HandoffExportQuery(incident_id=INC_1, allow_superseded=True)

    # validate_read_query translates bad instances to typed RCAReadInputError (no ValidationError leak)
    with pytest.raises(rc.RCAReadInputError):
        rc.validate_read_query(
            rc.CurrentIncidentRCAQuery(incident_id=INC_1),  # type: ignore[type-var]
            rc.HistoricalAnalysisQuery,
        )
    bad_constructed = rc.IncidentRCAHistoryQuery.model_construct(
        schema_version="rca-query-history/1.0",
        incident_id=INC_1,
        page_size=999,
    )
    with pytest.raises(rc.RCAReadInputError):
        rc.validate_read_query(bad_constructed, rc.IncidentRCAHistoryQuery)


def test_bound_keyset_cursor_roundtrip_tampering_and_replay_n510_12_13() -> None:
    """D510-15, N510-12, N510-13: opaque SHA-256 bound cursor codec & anti-replay."""
    q_hist = rc.IncidentRCAHistoryQuery(
        incident_id=INC_1,
        incident_revision=1,
        status_filter=(AnalysisStatus.COMPLETE, AnalysisStatus.AMBIGUOUS),
        include_pending=False,
        include_superseded=True,
        page_size=20,
    )
    binding = rc.compute_history_cursor_binding(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        query=q_hist,
    )
    # Independent stdlib SHA-256 verification
    expected_digest = hashlib.sha256(
        _canonical_json(
            {
                "schema": "rca-history-cursor-binding/1.0",
                "tenant_id": str(TENANT_A),
                "environment": ENV_PROD,
                "incident_id": str(INC_1),
                "incident_revision": 1,
                "status_filter": ["AMBIGUOUS", "COMPLETE"],
                "include_pending": False,
                "include_superseded": True,
            }
        )
    ).hexdigest()
    assert binding == expected_digest

    # Changing page_size preserves binding (D510-15)
    q_hist_smaller = q_hist.model_copy(update={"page_size": 5})
    assert (
        rc.compute_history_cursor_binding(
            trusted_tenant_id=TENANT_A,
            trusted_environment=ENV_PROD,
            query=q_hist_smaller,
        )
        == binding
    )

    cur = rc.ReadQueryCursor(
        kind=rc.ReadCursorKind.HISTORY,
        query_binding_sha256=binding,
        last_incident_revision=1,
        last_generation=2,
        last_analysis_id=HANDOFF_1,
    )
    token = rc.encode_read_cursor(cur)
    assert len(token) <= rc.MAX_CURSOR_ENCODED_BYTES
    assert "=" not in token
    # Zero raw tenant/environment strings inside decoded cursor JSON
    raw_decoded = base64.urlsafe_b64decode(token + "=" * ((-len(token)) % 4)).decode(
        "utf-8"
    )
    assert str(TENANT_A) not in raw_decoded
    assert ENV_PROD not in raw_decoded

    assert (
        rc.decode_and_verify_read_cursor(
            token=token,
            expected_kind=rc.ReadCursorKind.HISTORY,
            expected_binding_sha256=binding,
        )
        == cur
    )

    # N510-13: cross-tenant, cross-environment, cross-incident, and filter-change replay reject
    for altered_binding in (
        rc.compute_history_cursor_binding(
            trusted_tenant_id=TENANT_B, trusted_environment=ENV_PROD, query=q_hist
        ),
        rc.compute_history_cursor_binding(
            trusted_tenant_id=TENANT_A, trusted_environment=ENV_STAGING, query=q_hist
        ),
        rc.compute_history_cursor_binding(
            trusted_tenant_id=TENANT_A,
            trusted_environment=ENV_PROD,
            query=q_hist.model_copy(update={"incident_id": INC_2}),
        ),
        rc.compute_history_cursor_binding(
            trusted_tenant_id=TENANT_A,
            trusted_environment=ENV_PROD,
            query=q_hist.model_copy(update={"include_superseded": False}),
        ),
    ):
        assert altered_binding != binding
        with pytest.raises(rc.RCAReadCursorError) as exc_info:
            rc.decode_and_verify_read_cursor(
                token=token,
                expected_kind=rc.ReadCursorKind.HISTORY,
                expected_binding_sha256=altered_binding,
            )
        assert exc_info.value.error_code is rc.ReadErrorCode.CURSOR_BINDING_MISMATCH

    # Wrong kind rejects
    with pytest.raises(rc.RCAReadCursorError) as kind_exc:
        rc.decode_and_verify_read_cursor(
            token=token,
            expected_kind=rc.ReadCursorKind.EVIDENCE,
            expected_binding_sha256=binding,
        )
    assert kind_exc.value.error_code is rc.ReadErrorCode.CURSOR_BINDING_MISMATCH

    # N510-12: malformed, padded, extra-key, duplicate-key, non-UTF8, oversized tokens reject
    extra_tok = (
        base64.urlsafe_b64encode(
            _canonical_json({**cur.model_dump(mode="json"), "extra": 1})
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    non_canon_ws = (
        base64.urlsafe_b64encode(
            json.dumps(cur.model_dump(mode="json"), indent=2).encode("utf-8")
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    non_utf8 = base64.urlsafe_b64encode(b"\xff\xfe\xfd").rstrip(b"=").decode("ascii")
    for bad_token in (
        "",
        "not!valid@base64",
        token + "=",
        "a" * (rc.MAX_CURSOR_ENCODED_BYTES + 1),
        extra_tok,
        non_canon_ws,
        non_utf8,
    ):
        with pytest.raises(rc.RCAReadCursorError):
            rc.decode_and_verify_read_cursor(
                token=bad_token,
                expected_kind=rc.ReadCursorKind.HISTORY,
                expected_binding_sha256=binding,
            )


def test_seven_state_read_view_nullability_and_separation_s1_to_s7() -> None:
    """BLOCKING-02 & Exit Gate 2: enforce exact S1..S7 nullability & status separation."""
    # S1 INCIDENT_NOT_FOUND
    s1 = rc.RCAAnalysisReadView(
        selection_mode=rc.ReadSelectionMode.CURRENT,
        resolution_state=rc.ReadResolutionState.INCIDENT_NOT_FOUND,
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=INC_1,
        phase6_handoff_eligible=False,
        phase6_handoff_ineligible_reason=rc.Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND,
    )
    assert s1.is_current is False and s1.providers == ()

    # S2 REVISION_NOT_FOUND
    s2 = rc.RCAAnalysisReadView(
        selection_mode=rc.ReadSelectionMode.EXACT_REVISION,
        resolution_state=rc.ReadResolutionState.REVISION_NOT_FOUND,
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=INC_1,
        authoritative_incident_revision=2,
        selected_incident_revision=3,
        phase6_handoff_eligible=False,
        phase6_handoff_ineligible_reason=rc.Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND,
    )
    assert s2.stale_due_to_newer_incident_revision is False

    # S3 ANALYSIS_NOT_FOUND
    s3 = rc.RCAAnalysisReadView(
        selection_mode=rc.ReadSelectionMode.HISTORICAL_BY_ID,
        resolution_state=rc.ReadResolutionState.ANALYSIS_NOT_FOUND,
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        phase6_handoff_eligible=False,
        phase6_handoff_ineligible_reason=rc.Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND,
    )
    assert s3.incident_id is None and s3.selected_analysis_id is None

    # S4 PENDING_ANALYSIS (unregistered: NO_ANALYSIS_REGISTERED & NEWER_REVISION_PENDING)
    s4 = rc.RCAAnalysisReadView(
        selection_mode=rc.ReadSelectionMode.CURRENT,
        resolution_state=rc.ReadResolutionState.PENDING_ANALYSIS,
        pending_reason=rc.PendingAnalysisReason.NEWER_REVISION_PENDING,
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=INC_1,
        authoritative_incident_revision=2,
        selected_incident_revision=2,
        phase6_handoff_eligible=False,
        phase6_handoff_ineligible_reason=rc.Phase6HandoffIneligibleReason.ANALYSIS_PENDING,
    )
    assert s4.is_current is False and s4.selected_analysis_id is None

    # Negative N510-17: unregistered S4 cannot claim is_current=True
    with pytest.raises(ValidationError):
        rc.RCAAnalysisReadView(
            selection_mode=rc.ReadSelectionMode.CURRENT,
            resolution_state=rc.ReadResolutionState.PENDING_ANALYSIS,
            pending_reason=rc.PendingAnalysisReason.NO_ANALYSIS_REGISTERED,
            tenant_id=TENANT_A,
            environment=ENV_PROD,
            incident_id=INC_1,
            authoritative_incident_revision=1,
            selected_incident_revision=1,
            is_current=True,
            phase6_handoff_eligible=False,
            phase6_handoff_ineligible_reason=rc.Phase6HandoffIneligibleReason.ANALYSIS_PENDING,
        )

    # S5 PENDING_ANALYSIS (registered, RESULT_NOT_COMMITTED)
    reg1, res1 = _make_bundle(rev=1, generation=1, status=AnalysisStatus.COMPLETE)
    target_pending = PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        created_at=T3,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_generation=1,
        current_analysis_id=reg1.analysis_id,
        current_lifecycle_state=TargetLifecycleState.PENDING_RESULT,
        updated_at=T3,
    )
    s5 = rc.project_persisted_analysis_to_read_view(
        selection_mode=rc.ReadSelectionMode.CURRENT,
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=1,
        registration=reg1,
        result_record=None,
        target=target_pending,
        supersession=None,
        is_latest_for_revision=True,
    )
    assert s5.resolution_state is rc.ReadResolutionState.PENDING_ANALYSIS
    assert s5.pending_reason is rc.PendingAnalysisReason.RESULT_NOT_COMMITTED
    assert s5.is_current is True
    assert s5.identity == reg1.identity
    assert (
        s5.analysis_status is None and s5.providers == () and s5.evidence_slice is None
    )

    # S6 AVAILABLE (COMPLETE, AMBIGUOUS, INSUFFICIENT_CONTEXT, PARTIAL_FAILURE) + S7 TERMINAL_FAILED
    for status, reason, amb, trunc, fails, exp_state, exp_elig, exp_inelig in (
        (
            AnalysisStatus.COMPLETE,
            None,
            False,
            False,
            (),
            rc.ReadResolutionState.AVAILABLE,
            True,
            None,
        ),
        (
            AnalysisStatus.AMBIGUOUS,
            DispositionReason.TIE_OR_MARGIN,
            True,
            False,
            (),
            rc.ReadResolutionState.AVAILABLE,
            True,
            None,
        ),
        (
            AnalysisStatus.INSUFFICIENT_CONTEXT,
            DispositionReason.TRUNCATED,
            False,
            True,
            (),
            rc.ReadResolutionState.AVAILABLE,
            True,
            None,
        ),
        (
            AnalysisStatus.PARTIAL_FAILURE,
            DispositionReason.PROVIDER_FAILURE,
            False,
            False,
            (
                RCAFailure(
                    stage="CONTEXT",
                    code=FailureCode.CONTEXT_FAILURE,
                    recoverable=False,
                ),
            ),
            rc.ReadResolutionState.AVAILABLE,
            False,
            rc.Phase6HandoffIneligibleReason.FAILURE_OUTCOME_INELIGIBLE,
        ),
        (
            AnalysisStatus.FAILED,
            DispositionReason.PROCESSING_FAILURE,
            False,
            False,
            (
                RCAFailure(
                    stage="SCORING",
                    code=FailureCode.SCORING_FAILURE,
                    recoverable=False,
                ),
            ),
            rc.ReadResolutionState.TERMINAL_FAILED,
            False,
            rc.Phase6HandoffIneligibleReason.FAILURE_OUTCOME_INELIGIBLE,
        ),
    ):
        reg_i, res_i = _make_bundle(
            status=status,
            reason=reason,
            ambiguous=amb,
            truncated=trunc,
            failures=fails,
        )
        t_i = PersistedIncidentTargetRecord(
            tenant_id=TENANT_A,
            incident_id=INC_1,
            created_at=T3,
            last_allocated_generation=1,
            current_incident_revision=1,
            current_generation=1,
            current_analysis_id=reg_i.analysis_id,
            current_lifecycle_state=(
                TargetLifecycleState.TERMINAL_FAILED
                if status is AnalysisStatus.FAILED
                else TargetLifecycleState.COMPLETED
            ),
            updated_at=T4,
        )
        view = rc.project_persisted_analysis_to_read_view(
            selection_mode=rc.ReadSelectionMode.CURRENT,
            trusted_tenant_id=TENANT_A,
            trusted_environment=ENV_PROD,
            authoritative_incident_revision=1,
            registration=reg_i,
            result_record=res_i,
            target=t_i,
            supersession=None,
            is_latest_for_revision=True,
        )
        assert view.resolution_state is exp_state
        assert view.analysis_status is status
        assert view.truncated is trunc
        assert view.phase6_handoff_eligible is exp_elig
        assert view.phase6_handoff_ineligible_reason is exp_inelig
        assert view.confidence_semantics is not None
        assert view.confidence_semantics.confidence_method == "score_div_100"
        assert view.confidence_semantics.calibration_status == "NOT_CALIBRATED"
        assert (
            view.confidence_semantics.confidence_semantics == "HEURISTIC_UNCALIBRATED"
        )
        assert view.confidence_semantics.validation_status == "EVIDENCE_CHECKED"

    # Superseded COMPLETE keeps immutable analysis_status=COMPLETE while is_current=False
    reg2, _ = _make_bundle(rev=1, generation=2, policy_fp=FP_F)
    sup = PersistedSupersessionRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        superseded_analysis_id=reg1.analysis_id,
        superseded_incident_revision=1,
        superseded_generation=1,
        superseded_by_analysis_id=reg2.analysis_id,
        superseding_incident_revision=1,
        superseding_generation=2,
        supersession_reason=SupersessionReason.AUTHORIZED_REANALYSIS,
        superseded_at=T4,
    )
    t_gen2 = PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        created_at=T3,
        last_allocated_generation=2,
        current_incident_revision=1,
        current_generation=2,
        current_analysis_id=reg2.analysis_id,
        current_lifecycle_state=TargetLifecycleState.COMPLETED,
        updated_at=T4,
    )
    sup_view = rc.project_persisted_analysis_to_read_view(
        selection_mode=rc.ReadSelectionMode.HISTORICAL_BY_ID,
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=2,
        registration=reg1,
        result_record=res1,
        target=t_gen2,
        supersession=sup,
        is_latest_for_revision=False,
    )
    assert sup_view.analysis_status is AnalysisStatus.COMPLETE
    assert sup_view.is_current is False
    assert sup_view.is_superseded is True
    assert sup_view.stale_due_to_newer_incident_revision is True
    assert sup_view.supersession is not None
    assert sup_view.supersession.superseded_by_analysis_id == reg2.analysis_id
    assert sup_view.phase6_handoff_eligible is False
    assert (
        sup_view.phase6_handoff_ineligible_reason
        is rc.Phase6HandoffIneligibleReason.ANALYSIS_SUPERSEDED_OR_STALE
    )

    # Cannot forge SUPERSEDED as analysis_status
    bad_dict = sup_view.model_dump(mode="json")
    bad_dict["analysis_status"] = "SUPERSEDED"
    with pytest.raises(rc.RCAReadInputError):
        rc.deserialize_read_contract(_canonical_json(bad_dict), rc.RCAAnalysisReadView)


def test_deterministic_projections_preserve_retained_data_missing_units_and_pagination() -> (
    None
):
    """Exit gates 1 & 3: missing units, redaction, evidence pagination, and history ordering."""
    reg1, res1 = _make_bundle(rev=1, generation=1, status=AnalysisStatus.COMPLETE)
    before_analysis = copy.deepcopy(res1.analysis.model_dump(mode="json"))
    target1 = PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        created_at=T3,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_generation=1,
        current_analysis_id=reg1.analysis_id,
        current_lifecycle_state=TargetLifecycleState.COMPLETED,
        updated_at=T4,
    )
    view_no_ev = rc.project_persisted_analysis_to_read_view(
        selection_mode=rc.ReadSelectionMode.CURRENT,
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=1,
        registration=reg1,
        result_record=res1,
        target=target1,
        supersession=None,
        is_latest_for_revision=True,
        include_evidence=False,
        evidence_page_size=2,
    )
    assert view_no_ev.evidence_slice is not None
    assert view_no_ev.evidence_slice.items == ()
    assert view_no_ev.evidence_slice.total_evidence_count == 4
    assert view_no_ev.evidence_slice.has_more_evidence is True
    assert view_no_ev.evidence_slice.next_evidence_cursor is None

    # Full evidence pagination across 4 items (page_size=2 -> 2 pages), verifying missing units
    p1 = rc.project_evidence_page(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        analysis=res1.analysis,
        query=rc.AnalysisEvidencePageQuery(analysis_id=reg1.analysis_id, page_size=2),
    )
    assert p1.total_count == 4 and len(p1.items) == 2 and p1.has_more is True
    assert p1.next_cursor is not None
    # Verify EV_2 preserves missing unit & NOT_OBSERVED explicitly
    assert p1.items[1].evidence_id == EV_2
    assert p1.items[1].observed_value is None
    assert p1.items[1].unit is None
    assert p1.items[1].missing_reason is MissingReason.NOT_OBSERVED
    assert p1.items[1].redacted is False

    p2 = rc.project_evidence_page(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        analysis=res1.analysis,
        query=rc.AnalysisEvidencePageQuery(
            analysis_id=reg1.analysis_id, page_size=2, cursor=p1.next_cursor
        ),
    )
    assert p2.total_count == 4 and len(p2.items) == 2 and p2.has_more is False
    assert p2.next_cursor is None
    assert p2.items[0].evidence_id == EV_3 and p2.items[0].redacted is True
    assert p2.items[0].missing_reason is MissingReason.REDACTED

    # Role filters: SUPPORTING, CONTRADICTORY, REFERENCED_BY_HYPOTHESES, UNREFERENCED
    sup_p = rc.project_evidence_page(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        analysis=res1.analysis,
        query=rc.AnalysisEvidencePageQuery(
            analysis_id=reg1.analysis_id,
            role_filter=rc.EvidenceRoleFilter.SUPPORTING,
        ),
    )
    assert [i.evidence_id for i in sup_p.items] == [EV_1, EV_2]
    con_p = rc.project_evidence_page(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        analysis=res1.analysis,
        query=rc.AnalysisEvidencePageQuery(
            analysis_id=reg1.analysis_id,
            role_filter=rc.EvidenceRoleFilter.CONTRADICTORY,
        ),
    )
    assert [i.evidence_id for i in con_p.items] == [EV_3]
    unr_p = rc.project_evidence_page(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        analysis=res1.analysis,
        query=rc.AnalysisEvidencePageQuery(
            analysis_id=reg1.analysis_id,
            role_filter=rc.EvidenceRoleFilter.UNREFERENCED,
        ),
    )
    assert [i.evidence_id for i in unr_p.items] == [EV_4]

    # Signal-attribution qualifier reflects populated signals when present
    reg_sig, res_sig = _make_bundle(
        rev=1, generation=1, status=AnalysisStatus.COMPLETE, with_signals=True
    )
    sig_view = rc.project_persisted_analysis_to_read_view(
        selection_mode=rc.ReadSelectionMode.CURRENT,
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=1,
        registration=reg_sig,
        result_record=res_sig,
        target=PersistedIncidentTargetRecord(
            tenant_id=TENANT_A,
            incident_id=INC_1,
            created_at=T3,
            last_allocated_generation=1,
            current_incident_revision=1,
            current_generation=1,
            current_analysis_id=reg_sig.analysis_id,
            current_lifecycle_state=TargetLifecycleState.COMPLETED,
            updated_at=T4,
        ),
        supersession=None,
        is_latest_for_revision=True,
    )
    assert sig_view.confidence_semantics is not None
    assert (
        sig_view.confidence_semantics.signal_attribution_reason == "SIGNALS_ATTRIBUTED"
    )
    assert sig_view.hypotheses[0].signal_attribution_reason == "SIGNALS_ATTRIBUTED"

    # Zero mutation of original retained analysis
    assert res1.analysis.model_dump(mode="json") == before_analysis

    # RCAHistoryPage enforces strict (rev DESC, gen DESC, analysis_id ASC)
    reg2, res2 = _make_bundle(rev=2, generation=2, status=AnalysisStatus.COMPLETE)
    t2 = PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        created_at=T3,
        last_allocated_generation=2,
        current_incident_revision=2,
        current_generation=2,
        current_analysis_id=reg2.analysis_id,
        current_lifecycle_state=TargetLifecycleState.COMPLETED,
        updated_at=T4,
    )
    h1 = rc.project_history_item(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=2,
        registration=reg1,
        result_record=res1,
        target=t2,
        supersession=None,
        is_latest_for_revision=True,
    )
    h2 = rc.project_history_item(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=2,
        registration=reg2,
        result_record=res2,
        target=t2,
        supersession=None,
        is_latest_for_revision=True,
    )
    assert h1.stale_due_to_newer_incident_revision is True and h1.is_current is False
    assert h2.stale_due_to_newer_incident_revision is False and h2.is_current is True
    page_ok = rc.RCAHistoryPage(
        resolution_state=rc.ReadResolutionState.AVAILABLE,
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=INC_1,
        authoritative_incident_revision=2,
        items=(h2, h1),
        page_size=20,
        has_more=False,
    )
    assert len(page_ok.items) == 2
    with pytest.raises(ValidationError):
        rc.RCAHistoryPage(
            resolution_state=rc.ReadResolutionState.AVAILABLE,
            tenant_id=TENANT_A,
            environment=ENV_PROD,
            incident_id=INC_1,
            authoritative_incident_revision=2,
            items=(h1, h2),  # reversed order forbidden
            page_size=20,
            has_more=False,
        )


def test_canonical_roundtrips_uint64_max_and_byte_ceilings_p510_17() -> None:
    """P510-17: exact uint64 preservation, duplicate-key rejection, and byte ceilings."""
    q_max = rc.ExactRevisionRCAQuery(
        incident_id=INC_1, incident_revision=MAX_UINT64, generation=MAX_UINT64
    )
    raw = rc.serialize_read_contract(q_max)
    rt = rc.deserialize_read_contract(raw, rc.ExactRevisionRCAQuery)
    assert rt.incident_revision == MAX_UINT64 and rt.generation == MAX_UINT64

    # Duplicate JSON key rejected
    dup_raw = (
        b'{"incident_id":"22222222-2222-4222-8222-222222222221",'
        b'"incident_id":"22222222-2222-4222-8222-222222222221",'
        b'"schema_version":"rca-query-current/1.0"}'
    )
    with pytest.raises(rc.RCAReadInputError):
        rc.deserialize_read_contract(dup_raw, rc.CurrentIncidentRCAQuery)

    # Hard byte ceiling rejection raises RCAReadLimitError
    oversize = b"{" + b" " * (rc.MAX_SMALL_READ_CONTRACT_BYTES + 16) + b"}"
    with pytest.raises(rc.RCAReadLimitError):
        rc.deserialize_read_contract(oversize, rc.CurrentIncidentRCAQuery)

    # Phase6HandoffValidationPins round-trip & self-supersession rejection
    pins = rc.Phase6HandoffValidationPins(
        expected_tenant_id=TENANT_A,
        expected_environment=ENV_PROD,
        expected_incident_id=INC_1,
        expected_incident_revision=1,
        expected_incident_revision_fingerprint=FP_A,
        expected_input_handoff_fingerprint=FP_B,
        expected_analysis_id=HANDOFF_1,
        expected_generation=1,
        expected_result_fingerprint=FP_C,
        expected_authoritative_incident_revision=2,
    )
    assert (
        rc.deserialize_read_contract(
            rc.serialize_read_contract(pins), rc.Phase6HandoffValidationPins
        )
        == pins
    )
    with pytest.raises(ValidationError):
        rc.Phase6HandoffValidationPins(
            expected_tenant_id=TENANT_A,
            expected_environment=ENV_PROD,
            expected_incident_id=INC_1,
            expected_incident_revision=2,
            expected_incident_revision_fingerprint=FP_A,
            expected_input_handoff_fingerprint=FP_B,
            expected_analysis_id=HANDOFF_1,
            expected_generation=1,
            expected_result_fingerprint=FP_C,
            expected_authoritative_incident_revision=1,  # cannot precede incident_revision
        )


def test_d12_unmounted_routes_and_openapi_design_fixture_p510_18_n510_05() -> None:
    """D12 / Exit Gate 5 / P510-18 / N510-05: zero mounted RCA routes & OpenAPI parity."""
    # N510-05 & F23: live app mounts ZERO RCA routes and empty api_router
    app = main.create_app()
    assert api_router.routes == []
    assert set(app.openapi()["paths"].keys()) == {
        "/health",
        "/ready",
        "/ready/telemetry",
        "/telemetry/metrics",
    }

    # P510-18: verify unmounted OpenAPI 3.1.0 design fixture
    spec = json.loads(OPENAPI_FIXTURE.read_text(encoding="utf-8"))
    assert spec["openapi"] == "3.1.0"
    assert spec["x-aegisops-mount-status"] == "UNMOUNTED_BLOCKED_ON_HTTP_AUTH"
    assert spec["x-aegisops-d12-decision"] == "INTERNAL_QUERY_ONLY_NO_MOUNTED_ROUTES"
    bearer = spec["components"]["securitySchemes"]["bearerAuth"]
    assert bearer["x-aegisops-implementation-status"] == "PROPOSED_NOT_IMPLEMENTED"
    assert bearer["x-aegisops-forbids-client-tenant-override"] is True

    expected_paths = {
        "/api/v1/incidents/{incident_id}/rca/current",
        "/api/v1/incidents/{incident_id}/rca/revisions/{incident_revision}",
        "/api/v1/incidents/{incident_id}/rca/analyses",
        "/api/v1/incidents/{incident_id}/rca/analyses/{analysis_id}",
        "/api/v1/incidents/{incident_id}/rca/analyses/{analysis_id}/evidence",
        "/api/v1/incidents/{incident_id}/rca/analyses/{analysis_id}/phase6-handoff",
    }
    assert set(spec["paths"].keys()) == expected_paths

    forbidden_param_names = {
        "tenant_id",
        "environment",
        "x-tenant-id",
        "x-environment",
        "x-actor-id",
        "x-principal-id",
    }
    for path_key, path_item in spec["paths"].items():
        # Strictly read-only GET operations
        assert set(path_item.keys()) == {"get"}, f"Non-GET method on {path_key}"
        op = path_item["get"]
        assert op["x-aegisops-mount-status"] == "UNMOUNTED_BLOCKED_ON_HTTP_AUTH"
        for param in op["parameters"]:
            assert param["in"] != "header", f"Header parameter forbidden on {path_key}"
            assert param["name"].lower() not in forbidden_param_names

    # Exact schema parity with live Pydantic models
    for name, cls in (
        ("RCAAnalysisReadView", rc.RCAAnalysisReadView),
        ("RCAHistoryPage", rc.RCAHistoryPage),
        ("RCAEvidencePage", rc.RCAEvidencePage),
        ("Phase6RCAHandoff", Phase6RCAHandoff),
        ("ReadErrorEnvelope", rc.ReadErrorEnvelope),
    ):
        live = cls.model_json_schema(ref_template="#/components/schemas/{model}")
        live_defs = live.pop("$defs", {})
        assert spec["components"]["schemas"][name] == live
        for d_name, d_schema in live_defs.items():
            assert spec["components"]["schemas"][d_name] == d_schema

    # Deserialize EVERY embedded response, error, and query example through strict codecs
    current_examples = spec["paths"]["/api/v1/incidents/{incident_id}/rca/current"][
        "get"
    ]["responses"]["200"]["content"]["application/json"]["examples"]
    assert set(current_examples.keys()) == {
        "complete",
        "pending_newer_revision",
        "ambiguous",
        "terminal_failed",
    }
    for ex_obj in current_examples.values():
        rc.deserialize_read_contract(
            _canonical_json(ex_obj["value"]), rc.RCAAnalysisReadView
        )

    for path_key, cls in (
        (
            "/api/v1/incidents/{incident_id}/rca/revisions/{incident_revision}",
            rc.RCAAnalysisReadView,
        ),
        ("/api/v1/incidents/{incident_id}/rca/analyses", rc.RCAHistoryPage),
        (
            "/api/v1/incidents/{incident_id}/rca/analyses/{analysis_id}",
            rc.RCAAnalysisReadView,
        ),
        (
            "/api/v1/incidents/{incident_id}/rca/analyses/{analysis_id}/evidence",
            rc.RCAEvidencePage,
        ),
    ):
        ex = spec["paths"][path_key]["get"]["responses"]["200"]["content"][
            "application/json"
        ]["example"]
        rc.deserialize_read_contract(_canonical_json(ex), cls)

    h_ex = spec["paths"][
        "/api/v1/incidents/{incident_id}/rca/analyses/{analysis_id}/phase6-handoff"
    ]["get"]["responses"]["200"]["content"]["application/json"]["example"]
    deserialize_rca_contract(_canonical_json(h_ex), Phase6RCAHandoff)

    # Error examples deserialize via ReadErrorEnvelope
    for path_item in spec["paths"].values():
        for status_code, resp in path_item["get"]["responses"].items():
            if status_code != "200":
                err_ex = resp["content"]["application/json"]["example"]
                rc.deserialize_read_contract(
                    _canonical_json(err_ex), rc.ReadErrorEnvelope
                )

    # Internal query examples deserialize via strict query contracts
    q_examples = spec["x-aegisops-internal-query-examples"]
    for key, q_cls in (
        ("current", rc.CurrentIncidentRCAQuery),
        ("exact_revision", rc.ExactRevisionRCAQuery),
        ("historical_by_id", rc.HistoricalAnalysisQuery),
        ("history_page", rc.IncidentRCAHistoryQuery),
        ("evidence_page", rc.AnalysisEvidencePageQuery),
        ("phase6_export_current", rc.Phase6HandoffExportQuery),
        ("phase6_export_historical", rc.Phase6HandoffExportQuery),
    ):
        rc.deserialize_read_contract(_canonical_json(q_examples[key]), q_cls)


def test_c1_r1_blocking_01_read_view_and_history_item_domain_invariants() -> None:
    """C1-R1 / C1-BLOCKING-01: enforce status/reason matrix, COMPLETE/AMBIGUOUS guards, ranking, and timestamps."""
    reg1, res1 = _make_bundle(rev=1, generation=1, status=AnalysisStatus.COMPLETE)
    target1 = PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        created_at=T3,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_generation=1,
        current_analysis_id=reg1.analysis_id,
        current_lifecycle_state=TargetLifecycleState.COMPLETED,
        updated_at=T4,
    )
    base_view = rc.project_persisted_analysis_to_read_view(
        selection_mode=rc.ReadSelectionMode.CURRENT,
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=1,
        registration=reg1,
        result_record=res1,
        target=target1,
        supersession=None,
        is_latest_for_revision=True,
    )
    base_dict = base_view.model_dump(mode="json")

    def _assert_view_rejected(mutator: Any) -> None:
        mutated = copy.deepcopy(base_dict)
        mutator(mutated)
        with pytest.raises(rc.RCAReadInputError):
            rc.deserialize_read_contract(
                _canonical_json(mutated), rc.RCAAnalysisReadView
            )

    # 1. COMPLETE cannot be truncated, have 0 hypotheses, or have unavailable provider
    _assert_view_rejected(lambda d: d.update(truncated=True))
    _assert_view_rejected(lambda d: d.update(hypotheses=[]))
    _assert_view_rejected(
        lambda d: d["providers"][0].update(available=False, reason="UNAVAILABLE")
    )
    # 2. committed_at cannot precede registered_at
    _assert_view_rejected(lambda d: d.update(committed_at="2026-12-08T10:02:00Z"))
    # 3. Exact AnalysisStatus <-> DispositionReason matrix + AMBIGUOUS margin guard
    _assert_view_rejected(
        lambda d: d.update(
            analysis_status="AMBIGUOUS", disposition_reason="NO_CANDIDATES"
        )
    )
    _assert_view_rejected(
        lambda d: d.update(
            analysis_status="AMBIGUOUS", disposition_reason="TIE_OR_MARGIN"
        )
    )  # margin is 100 - 60 = 40 >= 10, so invalid for AMBIGUOUS
    _assert_view_rejected(
        lambda d: d.update(
            analysis_status="INSUFFICIENT_CONTEXT",
            disposition_reason="PROVIDER_FAILURE",
        )
    )
    # 4. Sorted distinct providers + provider truncation mirror
    _assert_view_rejected(lambda d: d.update(providers=list(reversed(d["providers"]))))
    _assert_view_rejected(
        lambda d: d.update(providers=[d["providers"][0], d["providers"][0]])
    )
    _assert_view_rejected(lambda d: d["providers"][0].update(truncated=True))

    # 5. Deterministic candidate ranking order
    def _swap_candidates(d: dict[str, Any]) -> None:
        c = list(reversed(d["candidates"]))
        c[0]["rank_position"] = 1
        c[1]["rank_position"] = 2
        d["candidates"] = c
        d["runner_up_candidate_id"] = c[1]["candidate_id"]
        d["runner_up_score"] = c[1]["score"]

    _assert_view_rejected(_swap_candidates)

    # 6. Hypothesis must match top ranked candidate prefix & score
    def _mismatch_hypothesis_candidate(d: dict[str, Any]) -> None:
        second = d["candidates"][1]
        d["hypotheses"][0]["candidate_id"] = second["candidate_id"]
        d["hypotheses"][0]["service_id"] = second["service_id"]
        d["hypotheses"][0]["category"] = second["category"]
        d["hypotheses"][0]["origin"] = second["origin"]
        d["hypotheses"][0]["score"] = second["score"]
        d["hypotheses"][0]["score_components"] = second["score_components"]

    _assert_view_rejected(_mismatch_hypothesis_candidate)

    # RCAHistoryItemView invariants
    base_item = rc.project_history_item(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=1,
        registration=reg1,
        result_record=res1,
        target=target1,
        supersession=None,
        is_latest_for_revision=True,
    )
    item_dict = base_item.model_dump(mode="json")

    def _assert_item_rejected(mutator: Any) -> None:
        mutated = copy.deepcopy(item_dict)
        mutator(mutated)
        with pytest.raises(rc.RCAReadInputError):
            rc.deserialize_read_contract(
                _canonical_json(mutated), rc.RCAHistoryItemView
            )

    _assert_item_rejected(lambda d: d.update(truncated=True))
    _assert_item_rejected(
        lambda d: d.update(
            hypothesis_count=0,
            top_hypothesis_root_cause=None,
            top_hypothesis_confidence=None,
        )
    )
    _assert_item_rejected(lambda d: d.update(disposition_reason="TRUNCATED"))
    _assert_item_rejected(
        lambda d: d.update(
            analysis_status="INSUFFICIENT_CONTEXT",
            disposition_reason="PROVIDER_FAILURE",
        )
    )
    _assert_item_rejected(lambda d: d.update(committed_at="2026-12-08T10:02:00Z"))
    _assert_item_rejected(lambda d: d.update(top_hypothesis_confidence=None))


def test_c1_r1_blocking_02_projection_target_and_supersession_scope_and_corruption() -> (
    None
):
    """C1-R1 / C1-BLOCKING-02: validate target & supersession tenant/incident/lifecycle coherence in both projections."""
    reg1, res1 = _make_bundle(rev=1, generation=1, status=AnalysisStatus.COMPLETE)
    reg2, _ = _make_bundle(rev=1, generation=2, policy_fp=FP_F)

    def _call_both(
        *,
        result_record: Any = res1,
        target: Any = None,
        supersession: Any = None,
        authoritative_incident_revision: int = 1,
        exc_type: type[Exception],
    ) -> None:
        with pytest.raises(exc_type):
            rc.project_persisted_analysis_to_read_view(
                selection_mode=rc.ReadSelectionMode.CURRENT,
                trusted_tenant_id=TENANT_A,
                trusted_environment=ENV_PROD,
                authoritative_incident_revision=authoritative_incident_revision,
                registration=reg1,
                result_record=result_record,
                target=target,
                supersession=supersession,
                is_latest_for_revision=True,
            )
        with pytest.raises(exc_type):
            rc.project_history_item(
                trusted_tenant_id=TENANT_A,
                trusted_environment=ENV_PROD,
                authoritative_incident_revision=authoritative_incident_revision,
                registration=reg1,
                result_record=result_record,
                target=target,
                supersession=supersession,
                is_latest_for_revision=True,
            )

    # Foreign-tenant target -> RCAReadTenantError
    _call_both(
        target=PersistedIncidentTargetRecord(
            tenant_id=TENANT_B,
            incident_id=INC_1,
            created_at=T3,
            last_allocated_generation=1,
            current_incident_revision=1,
            current_generation=1,
            current_analysis_id=reg1.analysis_id,
            current_lifecycle_state=TargetLifecycleState.COMPLETED,
            updated_at=T4,
        ),
        exc_type=rc.RCAReadTenantError,
    )
    # Foreign-incident target -> RCAReadCorruptionError
    _call_both(
        target=PersistedIncidentTargetRecord(
            tenant_id=TENANT_A,
            incident_id=INC_2,
            created_at=T3,
            last_allocated_generation=1,
            current_incident_revision=1,
            current_generation=1,
            current_analysis_id=reg1.analysis_id,
            current_lifecycle_state=TargetLifecycleState.COMPLETED,
            updated_at=T4,
        ),
        exc_type=rc.RCAReadCorruptionError,
    )
    # Target revision exceeds authoritative_incident_revision -> RCAReadCorruptionError
    _call_both(
        target=PersistedIncidentTargetRecord(
            tenant_id=TENANT_A,
            incident_id=INC_1,
            created_at=T3,
            last_allocated_generation=2,
            current_incident_revision=2,
            current_generation=2,
            current_analysis_id=reg2.analysis_id,
            current_lifecycle_state=TargetLifecycleState.COMPLETED,
            updated_at=T4,
        ),
        authoritative_incident_revision=1,
        exc_type=rc.RCAReadCorruptionError,
    )
    # Target lifecycle contradicts pending / committed states -> RCAReadCorruptionError
    _call_both(
        result_record=None,
        target=PersistedIncidentTargetRecord(
            tenant_id=TENANT_A,
            incident_id=INC_1,
            created_at=T3,
            last_allocated_generation=1,
            current_incident_revision=1,
            current_generation=1,
            current_analysis_id=reg1.analysis_id,
            current_lifecycle_state=TargetLifecycleState.COMPLETED,
            updated_at=T4,
        ),
        exc_type=rc.RCAReadCorruptionError,
    )
    _call_both(
        result_record=res1,
        target=PersistedIncidentTargetRecord(
            tenant_id=TENANT_A,
            incident_id=INC_1,
            created_at=T3,
            last_allocated_generation=1,
            current_incident_revision=1,
            current_generation=1,
            current_analysis_id=reg1.analysis_id,
            current_lifecycle_state=TargetLifecycleState.TERMINAL_FAILED,
            updated_at=T4,
        ),
        exc_type=rc.RCAReadCorruptionError,
    )
    # Foreign-tenant supersession -> RCAReadTenantError
    _call_both(
        supersession=PersistedSupersessionRecord(
            tenant_id=TENANT_B,
            incident_id=INC_1,
            superseded_analysis_id=reg1.analysis_id,
            superseded_incident_revision=1,
            superseded_generation=1,
            superseded_by_analysis_id=reg2.analysis_id,
            superseding_incident_revision=1,
            superseding_generation=2,
            supersession_reason=SupersessionReason.AUTHORIZED_REANALYSIS,
            superseded_at=T4,
        ),
        exc_type=rc.RCAReadTenantError,
    )
    # Foreign-incident supersession -> RCAReadCorruptionError
    _call_both(
        supersession=PersistedSupersessionRecord(
            tenant_id=TENANT_A,
            incident_id=INC_2,
            superseded_analysis_id=reg1.analysis_id,
            superseded_incident_revision=1,
            superseded_generation=1,
            superseded_by_analysis_id=reg2.analysis_id,
            superseding_incident_revision=1,
            superseding_generation=2,
            supersession_reason=SupersessionReason.AUTHORIZED_REANALYSIS,
            superseded_at=T4,
        ),
        exc_type=rc.RCAReadCorruptionError,
    )
    # Superseded analysis cannot simultaneously be target.current_analysis_id -> RCAReadCorruptionError
    _call_both(
        target=PersistedIncidentTargetRecord(
            tenant_id=TENANT_A,
            incident_id=INC_1,
            created_at=T3,
            last_allocated_generation=1,
            current_incident_revision=1,
            current_generation=1,
            current_analysis_id=reg1.analysis_id,
            current_lifecycle_state=TargetLifecycleState.COMPLETED,
            updated_at=T4,
        ),
        supersession=PersistedSupersessionRecord(
            tenant_id=TENANT_A,
            incident_id=INC_1,
            superseded_analysis_id=reg1.analysis_id,
            superseded_incident_revision=1,
            superseded_generation=1,
            superseded_by_analysis_id=reg2.analysis_id,
            superseding_incident_revision=1,
            superseding_generation=2,
            supersession_reason=SupersessionReason.AUTHORIZED_REANALYSIS,
            superseded_at=T4,
        ),
        exc_type=rc.RCAReadCorruptionError,
    )
    # Exact type enforcement on optional arguments in project_history_item
    for bad_kwargs in (
        {"result_record": "not-a-result"},
        {"target": "not-a-target"},
        {"supersession": "not-a-supersession"},
    ):
        with pytest.raises(rc.RCAReadInputError):
            rc.project_history_item(
                trusted_tenant_id=TENANT_A,
                trusted_environment=ENV_PROD,
                authoritative_incident_revision=1,
                registration=reg1,
                result_record=bad_kwargs.get("result_record", res1),  # type: ignore[arg-type]
                target=bad_kwargs.get("target", None),  # type: ignore[arg-type]
                supersession=bad_kwargs.get("supersession", None),  # type: ignore[arg-type]
                is_latest_for_revision=True,
            )


def test_c1_r1_blocking_03_and_non_blocking_02_openapi_selection_mode_and_param_bounds() -> (
    None
):
    """C1-R1 / C1-BLOCKING-03 & C1-NON-BLOCKING-02: exact selection_mode examples and uint64/array bounds."""
    spec = json.loads(OPENAPI_FIXTURE.read_text(encoding="utf-8"))

    # Selection modes match each endpoint's contract exactly
    curr_examples = spec["paths"]["/api/v1/incidents/{incident_id}/rca/current"]["get"][
        "responses"
    ]["200"]["content"]["application/json"]["examples"]
    for ex_obj in curr_examples.values():
        assert ex_obj["value"]["selection_mode"] == "CURRENT"

    rev_ex = spec["paths"][
        "/api/v1/incidents/{incident_id}/rca/revisions/{incident_revision}"
    ]["get"]["responses"]["200"]["content"]["application/json"]["example"]
    assert rev_ex["selection_mode"] == "EXACT_REVISION"

    hist_ex = spec["paths"][
        "/api/v1/incidents/{incident_id}/rca/analyses/{analysis_id}"
    ]["get"]["responses"]["200"]["content"]["application/json"]["example"]
    assert hist_ex["selection_mode"] == "HISTORICAL_BY_ID"

    # uint64 maximum on revision & generation parameters
    rev_params = {
        p["name"]: p["schema"]
        for p in spec["paths"][
            "/api/v1/incidents/{incident_id}/rca/revisions/{incident_revision}"
        ]["get"]["parameters"]
    }
    assert rev_params["incident_revision"]["maximum"] == MAX_UINT64
    assert rev_params["generation"]["maximum"] == MAX_UINT64

    hist_params = {
        p["name"]: p["schema"]
        for p in spec["paths"]["/api/v1/incidents/{incident_id}/rca/analyses"]["get"][
            "parameters"
        ]
    }
    assert hist_params["incident_revision"]["maximum"] == MAX_UINT64
    assert hist_params["status_filter"]["minItems"] == 1
    assert hist_params["status_filter"]["maxItems"] == 5
    assert hist_params["status_filter"]["uniqueItems"] is True

    ev_params = {
        p["name"]: p["schema"]
        for p in spec["paths"][
            "/api/v1/incidents/{incident_id}/rca/analyses/{analysis_id}/evidence"
        ]["get"]["parameters"]
    }
    assert ev_params["source_filter"]["minItems"] == 1
    assert ev_params["source_filter"]["maxItems"] == 4
    assert ev_params["source_filter"]["uniqueItems"] is True


def test_c1_r1_blocking_04_and_non_blocking_01_evidence_page_and_eligibility_types() -> (
    None
):
    """C1-R1 / C1-BLOCKING-04 & C1-NON-BLOCKING-01: evidence page integrity checks and strict enum/bool types."""
    reg1, res1 = _make_bundle(rev=1, generation=1, status=AnalysisStatus.COMPLETE)

    # C1-BLOCKING-04a: project_evidence_page rejects SUPERSEDED analysis status
    sup_draft = RCAAnalysis.model_construct(
        schema_version="rca-analysis/1.0",
        analysis_id=res1.analysis.analysis_id,
        identity=res1.analysis.identity,
        generation=res1.analysis.generation,
        input=res1.analysis.input,
        context=res1.analysis.context,
        candidates=res1.analysis.candidates,
        scores=res1.analysis.scores,
        hypotheses=res1.analysis.hypotheses,
        runner_up_candidate_id=res1.analysis.runner_up_candidate_id,
        runner_up_score=res1.analysis.runner_up_score,
        runner_up_reason=res1.analysis.runner_up_reason,
        status=AnalysisStatus.SUPERSEDED,
        reason=DispositionReason.SUPERSEDED,
        truncated=res1.analysis.truncated,
        failures=res1.analysis.failures,
        result_fingerprint=FP_A,
    )
    sup_analysis = RCAAnalysis(
        analysis_id=res1.analysis.analysis_id,
        identity=res1.analysis.identity,
        generation=res1.analysis.generation,
        input=res1.analysis.input,
        context=res1.analysis.context,
        candidates=res1.analysis.candidates,
        scores=res1.analysis.scores,
        hypotheses=res1.analysis.hypotheses,
        runner_up_candidate_id=res1.analysis.runner_up_candidate_id,
        runner_up_score=res1.analysis.runner_up_score,
        runner_up_reason=res1.analysis.runner_up_reason,
        status=AnalysisStatus.SUPERSEDED,
        reason=DispositionReason.SUPERSEDED,
        truncated=res1.analysis.truncated,
        failures=res1.analysis.failures,
        result_fingerprint=compute_result_fingerprint(sup_draft),
    )
    with pytest.raises(rc.RCAReadCorruptionError):
        rc.project_evidence_page(
            trusted_tenant_id=TENANT_A,
            trusted_environment=ENV_PROD,
            analysis=sup_analysis,
            query=rc.AnalysisEvidencePageQuery(analysis_id=reg1.analysis_id),
        )

    # C1-BLOCKING-04b: project_evidence_page rejects tampered result_fingerprint
    tampered = res1.analysis.model_copy(update={"result_fingerprint": FP_F})
    with pytest.raises(rc.RCAReadCorruptionError):
        rc.project_evidence_page(
            trusted_tenant_id=TENANT_A,
            trusted_environment=ENV_PROD,
            analysis=tampered,
            query=rc.AnalysisEvidencePageQuery(analysis_id=reg1.analysis_id),
        )

    # C1-NON-BLOCKING-01: evaluate_phase6_handoff_eligibility rejects raw strings and non-bool flags
    with pytest.raises(rc.RCAReadInputError):
        rc.evaluate_phase6_handoff_eligibility(
            resolution_state="AVAILABLE",  # type: ignore[arg-type]
            analysis_status=AnalysisStatus.COMPLETE,
            is_current=True,
        )
    with pytest.raises(rc.RCAReadInputError):
        rc.evaluate_phase6_handoff_eligibility(
            resolution_state=rc.ReadResolutionState.AVAILABLE,
            analysis_status="COMPLETE",  # type: ignore[arg-type]
            is_current=True,
        )
    with pytest.raises(rc.RCAReadInputError):
        rc.evaluate_phase6_handoff_eligibility(
            resolution_state=rc.ReadResolutionState.AVAILABLE,
            analysis_status=AnalysisStatus.COMPLETE,
            is_current=1,  # type: ignore[arg-type]
        )
    with pytest.raises(rc.RCAReadInputError):
        rc.evaluate_phase6_handoff_eligibility(
            resolution_state=rc.ReadResolutionState.AVAILABLE,
            analysis_status=AnalysisStatus.COMPLETE,
            is_current=True,
            has_failures=0,  # type: ignore[arg-type]
        )
