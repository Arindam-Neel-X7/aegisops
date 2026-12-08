"""Pure unit tests for Task 5.10-H1 detached Phase 6 RCA handoff adapter."""

from __future__ import annotations

import ast
from contextlib import asynccontextmanager
import copy
import json
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from app.rca import handoff as hf
from app.rca import read_contracts as rc
from app.rca import read_repository as rr
from app.rca import read_service as rs
from app.rca.config import contains_unsafe_rca_text
from app.rca.errors import RCALimitError
from app.rca.identity import (
    compute_phase6_fingerprint,
    compute_result_fingerprint,
    derive_phase6_handoff_id,
)
from app.rca.models import (
    MAX_PHASE6_BYTES,
    AnalysisStatus,
    DispositionReason,
    FailureCode,
    Phase6RCAHandoff,
    RCAAnalysis,
    RCAFailure,
)
from app.rca.persistence_contracts import (
    PersistedIncidentTargetRecord,
    PersistedSupersessionRecord,
    SupersessionReason,
    TargetLifecycleState,
)
from tests.test_rca_read_contracts import (
    ENV_PROD,
    ENV_STAGING,
    FP_A,
    FP_F,
    INC_1,
    INC_2,
    T3,
    T4,
    TENANT_A,
    TENANT_B,
    _make_auth,
    _make_bundle,
)
from tests.test_rca_read_service_unit import _SpySessionFactory

BACKEND_DIR = Path(__file__).resolve().parents[1]
HANDOFF_PATH = BACKEND_DIR / "app" / "rca" / "handoff.py"


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _pins_for(
    analysis: RCAAnalysis,
    *,
    expected_handoff_fingerprint: str | None = None,
    expected_superseded_by_analysis_id: UUID | None = None,
    expected_supersession_reason: SupersessionReason | None = None,
    expected_authoritative_incident_revision: int | None = None,
) -> rc.Phase6HandoffValidationPins:
    ident = analysis.identity
    return rc.Phase6HandoffValidationPins(
        expected_tenant_id=ident.tenant_id,
        expected_environment=ident.environment,
        expected_incident_id=ident.incident_id,
        expected_incident_revision=ident.incident_revision,
        expected_incident_revision_fingerprint=ident.incident_revision_fingerprint,
        expected_input_handoff_fingerprint=ident.handoff_fingerprint,
        expected_analysis_id=analysis.analysis_id,
        expected_generation=analysis.generation,
        expected_result_fingerprint=analysis.result_fingerprint,
        expected_handoff_fingerprint=expected_handoff_fingerprint,
        expected_superseded_by_analysis_id=expected_superseded_by_analysis_id,
        expected_supersession_reason=expected_supersession_reason,
        expected_authoritative_incident_revision=expected_authoritative_incident_revision,
    )


def test_handoff_module_ast_purity_and_red_safety() -> None:
    """H1 purity: zero SQLAlchemy/FastAPI/DB imports, remaining 5 deferred modules absent, 0 RED hits."""
    src = HANDOFF_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src)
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

    error_classes = {
        "RCAPhase6HandoffError",
        "RCAPhase6HandoffIneligibleError",
        "RCAPhase6HandoffValidationError",
        "RCAReadLimitError",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func.id if isinstance(node.func, ast.Name) else None
            if fn in error_classes:
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        assert (
                            contains_unsafe_rca_text(arg.value) is None
                        ), f"Unsafe error string at line {node.lineno}: {arg.value!r}"
                for kw in node.keywords:
                    if isinstance(kw.value, ast.Constant) and isinstance(
                        kw.value.value, str
                    ):
                        assert (
                            contains_unsafe_rca_text(kw.value.value) is None
                        ), f"Unsafe error kw at line {node.lineno}: {kw.value.value!r}"


def test_p510_15_build_roundtrip_determinism_detachment_and_qualifiers() -> None:
    """P510-15 & Exit Gates 1/3/5: COMPLETE/AMBIGUOUS/INSUFFICIENT_CONTEXT + populated-signal control."""
    for status, reason, amb, trunc, with_signals, expect_sig_lim in (
        (AnalysisStatus.COMPLETE, None, False, False, False, True),
        (AnalysisStatus.COMPLETE, None, False, False, True, False),
        (
            AnalysisStatus.AMBIGUOUS,
            DispositionReason.TIE_OR_MARGIN,
            True,
            False,
            False,
            True,
        ),
        (
            AnalysisStatus.INSUFFICIENT_CONTEXT,
            DispositionReason.TRUNCATED,
            False,
            True,
            False,
            True,
        ),
    ):
        _, res = _make_bundle(
            rev=1,
            generation=1,
            status=status,
            reason=reason,
            ambiguous=amb,
            truncated=trunc,
            with_signals=with_signals,
        )
        analysis_orig = res.analysis
        snapshot_before = copy.deepcopy(analysis_orig.model_dump(mode="json"))

        ctx = hf.Phase6HandoffBuildContext(
            trusted_tenant_id=TENANT_A,
            trusted_environment=ENV_PROD,
            authoritative_incident_revision=1,
            is_current=True,
            allow_superseded=False,
        )
        h1 = hf.build_phase6_handoff(analysis=analysis_orig, build_context=ctx)
        h2 = hf.build_phase6_handoff(analysis=analysis_orig, build_context=ctx)

        # Exit Gate 3: Identical deterministic bytes & fingerprints on repeated construction
        b1 = hf.serialize_phase6_handoff(h1)
        b2 = hf.serialize_phase6_handoff(h2)
        assert b1 == b2
        assert h1 == h2
        assert h1.handoff_fingerprint == compute_phase6_fingerprint(h1)
        assert h1.handoff_id == derive_phase6_handoff_id(h1.handoff_fingerprint)

        # Exit Gate 5: Detached from original persistence/caller objects & zero mutation
        assert h1.analysis is not analysis_orig
        assert analysis_orig.model_dump(mode="json") == snapshot_before

        # Links to original incident/input identity, durable analysis identity, generation, fingerprints
        assert h1.analysis.input.source.incident_id == INC_1
        assert h1.analysis.input.source.incident_revision == 1
        assert h1.analysis.identity == analysis_orig.identity
        assert h1.analysis.analysis_id == analysis_orig.analysis_id
        assert h1.analysis.generation == 1
        assert (
            h1.analysis.context.context_fingerprint
            == analysis_orig.identity.context_fingerprint
        )
        assert h1.analysis.result_fingerprint == analysis_orig.result_fingerprint
        # Complete retained evidence preserved (all 4 items, never an incomplete slice)
        assert len(h1.analysis.context.evidence) == 4

        # Mandatory limitations & BLOCKING-03 conditional signal-attribution check
        lims = set(h1.limitations)
        assert set(hf.BASELINE_PHASE6_LIMITATIONS) <= lims
        assert (hf.NO_SIGNAL_ATTRIBUTION_LIMITATION in lims) is expect_sig_lim
        if status is AnalysisStatus.AMBIGUOUS:
            assert (
                "Outcome is AMBIGUOUS (TIE_OR_MARGIN); unresolved competing candidates remain."
                in lims
            )
        if status is AnalysisStatus.INSUFFICIENT_CONTEXT:
            assert (
                "Outcome is INSUFFICIENT_CONTEXT (TRUNCATED); no accepted deterministic root cause."
                in lims
            )

        # Independent-pin receiving validation passes with exact pins
        pins = _pins_for(
            analysis_orig,
            expected_handoff_fingerprint=h1.handoff_fingerprint,
        )
        validated = hf.validate_phase6_handoff(b1, pins=pins)
        assert validated == h1
        assert hf.decode_phase6_handoff_structural(b1) == h1


def test_p510_16_and_n510_18_20_eligibility_matrix_and_opt_in_historical() -> None:
    """P510-16, N510-18, N510-20 & Exit Gate 1/2: explicit ineligible reasons + opt-in non-current notices."""
    reg1, res1 = _make_bundle(rev=1, generation=1, status=AnalysisStatus.COMPLETE)
    reg2, _ = _make_bundle(rev=1, generation=2, policy_fp=FP_F)
    ctx_curr = hf.Phase6HandoffBuildContext(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=1,
        is_current=True,
        allow_superseded=False,
    )

    # Exit Gate 1: Rejects incomplete evidence page / non-RCAAnalysis objects
    ev_page = rc.project_evidence_page(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        analysis=res1.analysis,
        query=rc.AnalysisEvidencePageQuery(analysis_id=reg1.analysis_id, page_size=2),
    )
    with pytest.raises(hf.RCAPhase6HandoffValidationError):
        hf.build_phase6_handoff(analysis=ev_page, build_context=ctx_curr)  # type: ignore[arg-type]

    # Exit Gate 2 / N510-18: Absent & pending produce explicit RCAPhase6HandoffIneligibleError
    for absent_state in (
        rc.ReadResolutionState.INCIDENT_NOT_FOUND,
        rc.ReadResolutionState.REVISION_NOT_FOUND,
        rc.ReadResolutionState.ANALYSIS_NOT_FOUND,
    ):
        with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_abs:
            hf.build_phase6_handoff(
                analysis=None, build_context=ctx_curr, resolution_state=absent_state
            )
        assert (
            exc_abs.value.ineligible_reason
            is rc.Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND
        )

    with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_pend:
        hf.build_phase6_handoff(
            analysis=None,
            build_context=ctx_curr,
            resolution_state=rc.ReadResolutionState.PENDING_ANALYSIS,
        )
    assert (
        exc_pend.value.ineligible_reason
        is rc.Phase6HandoffIneligibleReason.ANALYSIS_PENDING
    )

    # PARTIAL_FAILURE & FAILED denied with FAILURE_OUTCOME_INELIGIBLE
    _, res_partial = _make_bundle(
        status=AnalysisStatus.PARTIAL_FAILURE,
        reason=DispositionReason.PROVIDER_FAILURE,
        failures=(
            RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
            ),
        ),
    )
    with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_pf:
        hf.build_phase6_handoff(analysis=res_partial.analysis, build_context=ctx_curr)
    assert (
        exc_pf.value.ineligible_reason
        is rc.Phase6HandoffIneligibleReason.FAILURE_OUTCOME_INELIGIBLE
    )

    _, res_failed = _make_bundle(
        status=AnalysisStatus.FAILED,
        reason=DispositionReason.PROCESSING_FAILURE,
        failures=(
            RCAFailure(
                stage="SCORING", code=FailureCode.SCORING_FAILURE, recoverable=False
            ),
        ),
    )
    with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_f:
        hf.build_phase6_handoff(
            analysis=res_failed.analysis,
            build_context=ctx_curr,
            resolution_state=rc.ReadResolutionState.TERMINAL_FAILED,
        )
    assert (
        exc_f.value.ineligible_reason
        is rc.Phase6HandoffIneligibleReason.FAILURE_OUTCOME_INELIGIBLE
    )

    # SUPERSEDED AnalysisStatus denied with INVALID_STATUS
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
    sup_status_analysis = RCAAnalysis(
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
    with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_sup_st:
        hf.build_phase6_handoff(analysis=sup_status_analysis, build_context=ctx_curr)
    assert (
        exc_sup_st.value.ineligible_reason
        is rc.Phase6HandoffIneligibleReason.INVALID_STATUS
    )

    # N510-20: Superseded or stale denied when allow_superseded=False
    ctx_sup_deny = hf.Phase6HandoffBuildContext(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=1,
        is_current=False,
        allow_superseded=False,
        superseded_by_analysis_id=reg2.analysis_id,
        supersession_reason=SupersessionReason.AUTHORIZED_REANALYSIS,
    )
    with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_sd:
        hf.build_phase6_handoff(analysis=res1.analysis, build_context=ctx_sup_deny)
    assert (
        exc_sd.value.ineligible_reason
        is rc.Phase6HandoffIneligibleReason.ANALYSIS_SUPERSEDED_OR_STALE
    )

    ctx_stale_deny = hf.Phase6HandoffBuildContext(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=2,
        is_current=False,
        allow_superseded=False,
    )
    with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_st:
        hf.build_phase6_handoff(analysis=res1.analysis, build_context=ctx_stale_deny)
    assert (
        exc_st.value.ineligible_reason
        is rc.Phase6HandoffIneligibleReason.ANALYSIS_SUPERSEDED_OR_STALE
    )

    # P510-16(a): Opt-in superseded handoff carries distinct fingerprint & mandatory notice
    h_curr = hf.build_phase6_handoff(analysis=res1.analysis, build_context=ctx_curr)
    ctx_sup_allow = hf.Phase6HandoffBuildContext(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=1,
        is_current=False,
        allow_superseded=True,
        superseded_by_analysis_id=reg2.analysis_id,
        supersession_reason=SupersessionReason.AUTHORIZED_REANALYSIS,
    )
    h_sup = hf.build_phase6_handoff(analysis=res1.analysis, build_context=ctx_sup_allow)
    assert h_sup.handoff_fingerprint != h_curr.handoff_fingerprint
    assert h_sup.handoff_id != h_curr.handoff_id
    assert (
        f"Historical superseded analysis: superseded by analysis {reg2.analysis_id} "
        f"(reason AUTHORIZED_REANALYSIS); not current." in h_sup.limitations
    )
    pins_sup = _pins_for(
        res1.analysis,
        expected_superseded_by_analysis_id=reg2.analysis_id,
        expected_supersession_reason=SupersessionReason.AUTHORIZED_REANALYSIS,
    )
    assert (
        hf.validate_phase6_handoff(hf.serialize_phase6_handoff(h_sup), pins=pins_sup)
        == h_sup
    )

    # P510-16(b): Opt-in stale handoff (Phase 4 advanced to Rev 2, 0 supersession rows)
    ctx_stale_allow = hf.Phase6HandoffBuildContext(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=2,
        is_current=False,
        allow_superseded=True,
    )
    h_stale = hf.build_phase6_handoff(
        analysis=res1.analysis, build_context=ctx_stale_allow
    )
    assert h_stale.handoff_fingerprint != h_curr.handoff_fingerprint
    assert (
        "Historical stale analysis: incident advanced to revision 2; not current."
        in h_stale.limitations
    )
    pins_stale = _pins_for(res1.analysis, expected_authoritative_incident_revision=2)
    assert (
        hf.validate_phase6_handoff(
            hf.serialize_phase6_handoff(h_stale), pins=pins_stale
        )
        == h_stale
    )


def test_n510_21_22_mutations_stripped_limitations_authority_and_size_limits() -> None:
    """N510-21/22 & Exit Gates 4/6: tampered fields, pins, stripped limitations, authority keys, 8 MiB ceiling."""
    _, res = _make_bundle(
        rev=1,
        generation=1,
        status=AnalysisStatus.AMBIGUOUS,
        reason=DispositionReason.TIE_OR_MARGIN,
        ambiguous=True,
    )
    ctx = hf.Phase6HandoffBuildContext(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=1,
        is_current=True,
        allow_superseded=False,
    )
    handoff = hf.build_phase6_handoff(analysis=res.analysis, build_context=ctx)
    raw = hf.serialize_phase6_handoff(handoff)
    base_dict = json.loads(raw.decode("utf-8"))
    pins = _pins_for(res.analysis)

    def _resign_handoff_dict(d: dict[str, Any]) -> bytes:
        proj = {
            k: v for k, v in d.items() if k not in ("handoff_id", "handoff_fingerprint")
        }
        import hashlib

        hfp = hashlib.sha256(_canonical_json(proj)).hexdigest()
        d["handoff_fingerprint"] = hfp
        d["handoff_id"] = str(derive_phase6_handoff_id(hfp))
        return _canonical_json(d)

    # 1. Tampered observed evidence value, score, topology paths, result_fingerprint, handoff_fingerprint
    assert base_dict["analysis"]["candidates"][1]["topology_paths"] != []
    for mut in (
        lambda d: d["analysis"]["context"]["evidence"][0].update(observed_value=42.0),
        lambda d: d["analysis"]["scores"][0].update(score="50.00"),
        lambda d: d["analysis"]["candidates"][1].update(topology_paths=[]),
        lambda d: d["analysis"].update(result_fingerprint=FP_F),
        lambda d: d.update(handoff_fingerprint=FP_F),
        lambda d: d.update(handoff_id=str(INC_2)),
    ):
        d = copy.deepcopy(base_dict)
        mut(d)
        with pytest.raises(hf.RCAPhase6HandoffValidationError):
            hf.validate_phase6_handoff(_canonical_json(d), pins=pins)

    # 2. Independent pin mismatches (tenant, env, incident, rev, generation, result_fp, handoff_fp)
    for bad_pin_kwargs in (
        {"expected_tenant_id": TENANT_B},
        {"expected_environment": ENV_STAGING},
        {"expected_incident_id": INC_2},
        {"expected_incident_revision": 2},
        {"expected_generation": 2},
        {"expected_result_fingerprint": FP_F},
        {"expected_handoff_fingerprint": FP_F},
    ):
        bad_pins = pins.model_copy(update=bad_pin_kwargs)
        with pytest.raises(hf.RCAPhase6HandoffValidationError) as exc_pin:
            hf.validate_phase6_handoff(raw, pins=bad_pins)
        assert exc_pin.value.reason in ("PIN_MISMATCH", "HANDOFF_FINGERPRINT_MISMATCH")

    # 3. BLOCKING-03: Stripped baseline OR stripped AMBIGUOUS limitation (even with recomputed fingerprint!)
    for drop_lim in (
        hf.LIMITATION_ZERO_EXECUTION_AUTHORITY,
        hf.NO_SIGNAL_ATTRIBUTION_LIMITATION,
        "Outcome is AMBIGUOUS (TIE_OR_MARGIN); unresolved competing candidates remain.",
    ):
        d = copy.deepcopy(base_dict)
        d["limitations"] = [x for x in d["limitations"] if x != drop_lim]
        resigned = _resign_handoff_dict(d)
        # Structural decode succeeds, proving structural decode alone is NOT trust authority
        assert (
            hf.decode_phase6_handoff_structural(resigned).handoff_fingerprint
            == json.loads(resigned.decode("utf-8"))["handoff_fingerprint"]
        )
        # Independent-pin validate_phase6_handoff MUST reject!
        with pytest.raises(hf.RCAPhase6HandoffValidationError) as exc_lim:
            hf.validate_phase6_handoff(resigned, pins=pins)
        assert exc_lim.value.reason == "MISSING_MANDATORY_LIMITATIONS"

    # 4. Exit Gate 6 / N510-21(d) & N510-22: Forbidden authority keys & unsafe commands/credentials
    for bad_key in (
        "remediation_action",
        "execute_command",
        "approve",
        "approval_token",
        "tool_calls",
    ):
        d = copy.deepcopy(base_dict)
        d[bad_key] = "restart-payments"
        with pytest.raises(hf.RCAPhase6HandoffValidationError) as exc_key:
            hf.validate_phase6_handoff(_canonical_json(d), pins=pins)
        assert exc_key.value.reason == "FORBIDDEN_EXECUTION_AUTHORITY"

    for bad_lim_text in (
        "Run kubectl delete pod payments-0 immediately.",
        "Execute remediation by running restart service checkout.",
        "Use Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig to authenticate.",
        "Connect using postgres://admin:secretpassword@db.internal/prod",
    ):
        # Rejected at build time
        with pytest.raises(Exception):
            hf.Phase6HandoffBuildContext(
                trusted_tenant_id=TENANT_A,
                trusted_environment=ENV_PROD,
                authoritative_incident_revision=1,
                is_current=True,
                extra_limitations=(bad_lim_text,),
            )
        # Rejected at validate_phase6_handoff even if re-signed
        d = copy.deepcopy(base_dict)
        d["limitations"] = sorted(d["limitations"] + [bad_lim_text])
        resigned = _resign_handoff_dict(d)
        with pytest.raises(hf.RCAPhase6HandoffValidationError) as exc_txt:
            hf.validate_phase6_handoff(resigned, pins=pins)
        assert exc_txt.value.reason in (
            "FORBIDDEN_EXECUTION_AUTHORITY",
            "UNSAFE_HANDOFF_TEXT",
        )

    # 5. Payload > 8 MiB rejected with RCAReadLimitError (subclass of RCALimitError)
    oversize = b"{" + b" " * (MAX_PHASE6_BYTES + 16) + b"}"
    with pytest.raises(RCALimitError):
        hf.validate_phase6_handoff(oversize, pins=pins)
    with pytest.raises(rc.RCAReadLimitError):
        hf.decode_phase6_handoff_structural(oversize)


@pytest.mark.asyncio
async def test_service_export_phase6_pre_sql_auth_denial_opens_zero_sessions() -> None:
    """Export methods enforce RCA_EXPORT_PHASE6_HANDOFF capability pre-SQL with 0 DB sessions."""
    spy = _SpySessionFactory(allow_open=False)
    service = rs.RCAReadService(spy)  # type: ignore[arg-type]
    reg1, _ = _make_bundle(rev=1, generation=1)

    no_export_auth = _make_auth(
        capabilities=(
            rc.ReadCapability.RCA_READ_CURRENT,
            rc.ReadCapability.RCA_READ_HISTORY,
            rc.ReadCapability.RCA_READ_EVIDENCE,
        )
    )
    with pytest.raises(rc.RCAReadAuthorizationError) as exc_cur:
        await service.export_current_phase6_handoff(
            query=rc.Phase6HandoffExportQuery(incident_id=INC_1),
            auth_context=no_export_auth,
            authorization_verifier=lambda _c, _k: True,
        )
    assert exc_cur.value.reason == "MISSING_READ_CAPABILITY"

    with pytest.raises(rc.RCAReadAuthorizationError) as exc_an:
        await service.export_phase6_handoff_for_analysis(
            query=rc.Phase6HandoffExportQuery(analysis_id=reg1.analysis_id),
            auth_context=no_export_auth,
            authorization_verifier=lambda _c, _k: True,
        )
    assert exc_an.value.reason == "MISSING_READ_CAPABILITY"

    # Wrong selector for current vs analysis export rejected pre-SQL
    full_auth = _make_auth()
    with pytest.raises(rc.RCAReadInputError):
        await service.export_current_phase6_handoff(
            query=rc.Phase6HandoffExportQuery(analysis_id=reg1.analysis_id),
            auth_context=full_auth,
            authorization_verifier=lambda _c, _k: True,
        )
    with pytest.raises(rc.RCAReadInputError):
        await service.export_phase6_handoff_for_analysis(
            query=rc.Phase6HandoffExportQuery(incident_id=INC_1),
            auth_context=full_auth,
            authorization_verifier=lambda _c, _k: True,
        )

    assert spy.open_count == 0
    assert spy.begin_count == 0


@pytest.mark.asyncio
async def test_h1_r1_command_html_target_corruption_and_openapi_parity() -> None:
    """Task 5.10-H1-R1 regressions: H1-BLOCKING-01..03 and H1-NON-BLOCKING-01."""
    reg1, res1 = _make_bundle(rev=1, generation=1, status=AnalysisStatus.COMPLETE)
    reg2, _ = _make_bundle(rev=1, generation=2, policy_fp=FP_F)
    ctx = hf.Phase6HandoffBuildContext(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authoritative_incident_revision=1,
        is_current=True,
        allow_superseded=False,
    )

    def _rebuild_analysis(
        *,
        hypotheses: Any = None,
        candidates: Any = None,
    ) -> RCAAnalysis:
        updates: dict[str, Any] = {}
        if hypotheses is not None:
            updates["hypotheses"] = hypotheses
        if candidates is not None:
            updates["candidates"] = candidates
        draft = RCAAnalysis.model_construct(
            **{**res1.analysis.__dict__, **updates, "result_fingerprint": FP_A}
        )
        return RCAAnalysis(
            **{
                **res1.analysis.__dict__,
                **updates,
                "result_fingerprint": compute_result_fingerprint(draft),
            }
        )

    def _forge_handoff(analysis: RCAAnalysis) -> tuple[Phase6RCAHandoff, bytes]:
        lims = hf.compute_required_phase6_limitations(analysis)
        draft = Phase6RCAHandoff.model_construct(
            schema_version="phase6-rca-handoff/1.0",
            handoff_id=analysis.analysis_id,
            analysis=analysis,
            limitations=lims,
            handoff_fingerprint=analysis.result_fingerprint,
        )
        fp = compute_phase6_fingerprint(draft)
        hid = derive_phase6_handoff_id(fp)
        forged = Phase6RCAHandoff(
            handoff_id=hid,
            analysis=analysis,
            limitations=lims,
            handoff_fingerprint=fp,
        )
        raw = _canonical_json(forged.model_dump(mode="json"))
        return forged, raw

    # H1-BLOCKING-01: Command/remediation text in hypothesis.explanation & unresolved_assumptions
    bad_h = res1.analysis.hypotheses[0].model_copy(
        update={
            "explanation": "Heuristic 100/100; Run kubectl delete pod payments-0 now."
        }
    )
    bad_analysis_h = _rebuild_analysis(hypotheses=(bad_h,))
    with pytest.raises(rc.RCAPhase6HandoffValidationError) as exc_bh:
        hf.build_phase6_handoff(analysis=bad_analysis_h, build_context=ctx)
    assert exc_bh.value.reason == "FORBIDDEN_EXECUTION_AUTHORITY"

    forged_h, raw_h = _forge_handoff(bad_analysis_h)
    with pytest.raises(rc.RCAPhase6HandoffValidationError) as exc_sh:
        hf.serialize_phase6_handoff(forged_h)
    assert exc_sh.value.reason == "FORBIDDEN_EXECUTION_AUTHORITY"
    with pytest.raises(rc.RCAPhase6HandoffValidationError) as exc_vh:
        hf.validate_phase6_handoff(
            raw_h,
            pins=_pins_for(
                bad_analysis_h,
                expected_handoff_fingerprint=forged_h.handoff_fingerprint,
            ),
        )
    assert exc_vh.value.reason == "FORBIDDEN_EXECUTION_AUTHORITY"

    bad_c0 = res1.analysis.candidates[0].model_copy(
        update={
            "unresolved_assumptions": (
                "Action: restart service checkout-api immediately.",
            )
        }
    )
    bad_analysis_c = _rebuild_analysis(candidates=(bad_c0, res1.analysis.candidates[1]))
    with pytest.raises(rc.RCAPhase6HandoffValidationError) as exc_bc:
        hf.build_phase6_handoff(analysis=bad_analysis_c, build_context=ctx)
    assert exc_bc.value.reason == "FORBIDDEN_EXECUTION_AUTHORITY"

    forged_c, raw_c = _forge_handoff(bad_analysis_c)
    with pytest.raises(rc.RCAPhase6HandoffValidationError) as exc_sc:
        hf.serialize_phase6_handoff(forged_c)
    assert exc_sc.value.reason == "FORBIDDEN_EXECUTION_AUTHORITY"
    with pytest.raises(rc.RCAPhase6HandoffValidationError) as exc_vc:
        hf.validate_phase6_handoff(
            raw_c,
            pins=_pins_for(
                bad_analysis_c,
                expected_handoff_fingerprint=forged_c.handoff_fingerprint,
            ),
        )
    assert exc_vc.value.reason == "FORBIDDEN_EXECUTION_AUTHORITY"

    # H1-BLOCKING-03: Slashless HTML/script payloads rejected in limitations & analysis text
    for payload in (
        "<script>alert(1)",
        "<img src=x onerror=alert(1)>",
        "<script>alert(1)</script>",
        "javascript:alert(1)",
    ):
        with pytest.raises(rc.RCAPhase6HandoffValidationError) as exc_lim:
            hf.Phase6HandoffBuildContext(
                trusted_tenant_id=TENANT_A,
                trusted_environment=ENV_PROD,
                authoritative_incident_revision=1,
                is_current=True,
                extra_limitations=(payload,),
            )
        assert exc_lim.value.reason == "UNSAFE_HANDOFF_TEXT"

        xss_h = res1.analysis.hypotheses[0].model_copy(
            update={"explanation": f"Heuristic 100/100 note {payload}"}
        )
        xss_analysis = _rebuild_analysis(hypotheses=(xss_h,))
        with pytest.raises(rc.RCAPhase6HandoffValidationError) as exc_xh:
            hf.build_phase6_handoff(analysis=xss_analysis, build_context=ctx)
        assert exc_xh.value.reason == "UNSAFE_HANDOFF_TEXT"

        forged_x, raw_x = _forge_handoff(xss_analysis)
        with pytest.raises(rc.RCAPhase6HandoffValidationError) as exc_sx:
            hf.serialize_phase6_handoff(forged_x)
        assert exc_sx.value.reason == "UNSAFE_HANDOFF_TEXT"
        with pytest.raises(rc.RCAPhase6HandoffValidationError) as exc_vx:
            hf.validate_phase6_handoff(
                raw_x,
                pins=_pins_for(
                    xss_analysis,
                    expected_handoff_fingerprint=forged_x.handoff_fingerprint,
                ),
            )
        assert exc_vx.value.reason == "UNSAFE_HANDOFF_TEXT"

    # H1-BLOCKING-02: Corrupted target / supersession rejected in both export service methods
    class _FakeSessionFactory:
        def __call__(self) -> Any:
            @asynccontextmanager
            async def _cm() -> Any:
                class _S:
                    @asynccontextmanager
                    async def begin(self) -> Any:
                        yield

                yield _S()

            return _cm()

    class _CorruptExportRepo:
        def __init__(
            self,
            *,
            current_snap: rr.CurrentIncidentReadSnapshot | None = None,
            analysis_snap: rr.AnalysisByIdReadSnapshot | None = None,
        ) -> None:
            self._current_snap = current_snap
            self._analysis_snap = analysis_snap

        @property
        def tenant_id(self) -> UUID:
            return TENANT_A

        @property
        def trusted_environment(self) -> str:
            return ENV_PROD

        async def enforce_read_only_transaction(self) -> None:
            return None

        async def load_current_incident_rca(
            self, *, incident_id: UUID
        ) -> rr.CurrentIncidentReadSnapshot:
            assert self._current_snap is not None
            return self._current_snap

        async def load_analysis_for_handoff(
            self,
            *,
            analysis_id: UUID,
            expected_incident_id: UUID | None = None,
        ) -> rr.AnalysisByIdReadSnapshot:
            assert self._analysis_snap is not None
            return self._analysis_snap

    # Case A: Foreign-tenant target rejected with RCAReadTenantError
    foreign_target = PersistedIncidentTargetRecord(
        tenant_id=TENANT_B,
        incident_id=INC_1,
        created_at=T3,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_generation=1,
        current_analysis_id=reg1.analysis_id,
        current_lifecycle_state=TargetLifecycleState.COMPLETED,
        updated_at=T4,
    )
    snap_an_foreign = rr.AnalysisByIdReadSnapshot(
        found=True,
        authoritative_incident_revision=1,
        target=foreign_target,
        registration=reg1,
        result_record=res1,
        supersession=None,
        is_latest_for_revision=True,
    )
    snap_cur_foreign = rr.CurrentIncidentReadSnapshot(
        incident_found=True,
        authoritative_incident_revision=1,
        target=foreign_target,
        registration=reg1,
        result_record=res1,
        supersession=None,
        is_latest_for_revision=True,
    )
    svc_foreign = rs.RCAReadService(
        _FakeSessionFactory(),  # type: ignore[arg-type]
        repository_factory=lambda _s, _t, _e: _CorruptExportRepo(  # type: ignore[arg-type,return-value]
            current_snap=snap_cur_foreign, analysis_snap=snap_an_foreign
        ),
    )
    with pytest.raises(rc.RCAReadTenantError):
        await svc_foreign.export_phase6_handoff_for_analysis(
            query=rc.Phase6HandoffExportQuery(analysis_id=reg1.analysis_id),
            auth_context=_make_auth(),
            authorization_verifier=lambda _c, _k: True,
        )
    with pytest.raises(rc.RCAReadTenantError):
        await svc_foreign.export_current_phase6_handoff(
            query=rc.Phase6HandoffExportQuery(incident_id=INC_1),
            auth_context=_make_auth(),
            authorization_verifier=lambda _c, _k: True,
        )

    # Case B: Target says PENDING_RESULT while result_record is committed
    pending_target = PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        created_at=T3,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_generation=1,
        current_analysis_id=reg1.analysis_id,
        current_lifecycle_state=TargetLifecycleState.PENDING_RESULT,
        updated_at=T4,
    )
    snap_an_pending = rr.AnalysisByIdReadSnapshot(
        found=True,
        authoritative_incident_revision=1,
        target=pending_target,
        registration=reg1,
        result_record=res1,
        supersession=None,
        is_latest_for_revision=True,
    )
    snap_cur_pending = rr.CurrentIncidentReadSnapshot(
        incident_found=True,
        authoritative_incident_revision=1,
        target=pending_target,
        registration=reg1,
        result_record=res1,
        supersession=None,
        is_latest_for_revision=True,
    )
    svc_pending = rs.RCAReadService(
        _FakeSessionFactory(),  # type: ignore[arg-type]
        repository_factory=lambda _s, _t, _e: _CorruptExportRepo(  # type: ignore[arg-type,return-value]
            current_snap=snap_cur_pending, analysis_snap=snap_an_pending
        ),
    )
    with pytest.raises(rc.RCAReadCorruptionError):
        await svc_pending.export_phase6_handoff_for_analysis(
            query=rc.Phase6HandoffExportQuery(analysis_id=reg1.analysis_id),
            auth_context=_make_auth(),
            authorization_verifier=lambda _c, _k: True,
        )
    with pytest.raises(rc.RCAReadCorruptionError):
        await svc_pending.export_current_phase6_handoff(
            query=rc.Phase6HandoffExportQuery(incident_id=INC_1),
            auth_context=_make_auth(),
            authorization_verifier=lambda _c, _k: True,
        )

    # Case C: Superseded analysis simultaneously pointed to by target.current_analysis_id
    sup_rec = PersistedSupersessionRecord(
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
    contradictory_target = PersistedIncidentTargetRecord(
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
    snap_an_sup_conflict = rr.AnalysisByIdReadSnapshot(
        found=True,
        authoritative_incident_revision=1,
        target=contradictory_target,
        registration=reg1,
        result_record=res1,
        supersession=sup_rec,
        is_latest_for_revision=False,
    )
    snap_cur_sup_conflict = rr.CurrentIncidentReadSnapshot(
        incident_found=True,
        authoritative_incident_revision=1,
        target=contradictory_target,
        registration=reg1,
        result_record=res1,
        supersession=sup_rec,
        is_latest_for_revision=False,
    )
    svc_sup_conflict = rs.RCAReadService(
        _FakeSessionFactory(),  # type: ignore[arg-type]
        repository_factory=lambda _s, _t, _e: _CorruptExportRepo(  # type: ignore[arg-type,return-value]
            current_snap=snap_cur_sup_conflict, analysis_snap=snap_an_sup_conflict
        ),
    )
    with pytest.raises(rc.RCAReadCorruptionError):
        await svc_sup_conflict.export_phase6_handoff_for_analysis(
            query=rc.Phase6HandoffExportQuery(
                analysis_id=reg1.analysis_id, allow_superseded=True
            ),
            auth_context=_make_auth(),
            authorization_verifier=lambda _c, _k: True,
        )
    with pytest.raises(rc.RCAReadCorruptionError):
        await svc_sup_conflict.export_current_phase6_handoff(
            query=rc.Phase6HandoffExportQuery(incident_id=INC_1),
            auth_context=_make_auth(),
            authorization_verifier=lambda _c, _k: True,
        )

    # H1-NON-BLOCKING-01: OpenAPI fixture Phase6RCAHandoff example validates via validate_phase6_handoff
    spec_path = BACKEND_DIR / "tests" / "fixtures" / "rca_read_openapi_design.json"
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    example_obj = spec["paths"][
        "/api/v1/incidents/{incident_id}/rca/analyses/{analysis_id}/phase6-handoff"
    ]["get"]["responses"]["200"]["content"]["application/json"]["example"]
    example_raw = _canonical_json(example_obj)
    struct_ex = hf.decode_phase6_handoff_structural(example_raw)
    validated_ex = hf.validate_phase6_handoff(
        example_raw,
        pins=_pins_for(
            struct_ex.analysis,
            expected_handoff_fingerprint=struct_ex.handoff_fingerprint,
        ),
    )
    assert validated_ex.handoff_id == struct_ex.handoff_id
    assert validated_ex.handoff_fingerprint == struct_ex.handoff_fingerprint
