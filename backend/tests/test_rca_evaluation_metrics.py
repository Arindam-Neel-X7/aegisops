"""Task 5.12-M1 exact metric reduction and independent stdlib recomputer tests.

Verifies:
1. AST purity of scripts/verify_phase5_rca_evaluation.py (stdlib-only, read-only)
   and absence of P1 / Task 5.13 deferred modules and official held-out package.
2. All 30 metric/target/boundary oracles (F512-01..F512-30) against BOTH
   app.rca.evaluation_metrics AND scripts/verify_phase5_rca_evaluation.
3. All negative mutation and rejection classes (F512-39..F512-56), including
   tampered metrics, warmup leakage, Track B fanout/status precedence, unknown
   and synthetic ambiguous truth, evidence citation/path/claim/secret/action
   mutations, strict 45s/85 target boundaries, and Decimal-context isolation.
4. Exact cross-check equality between evaluation_metrics.process_raw_outcomes
   and stdlib verify_phase5_rca_evaluation.verify_package on:
   (a) synthetic full-size official-shape Track A (24 cases x 10 measured + 1 warmup)
       and Track B (16 cases x 10 measured + 1 warmup, 40 incident slots + 3 zero-emission)
       populations â€” without executing held-out benchmarks; and
   (b) real E1 development capture artifacts with manifest/CSV/JSON tamper checks
       and --no-write filesystem invariance.
5. CLI command M02 (--self-test --oracles backend/tests/fixtures/rca_evaluation_oracles.json).
"""

from __future__ import annotations

import ast
import copy
import csv
from datetime import datetime, timezone
import decimal
from fractions import Fraction
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile
from typing import Any, cast
from uuid import NAMESPACE_DNS, UUID, uuid5

import pytest

from app.rca import evaluation as ev
from app.rca import evaluation_metrics as met
from app.rca import evaluation_runtime as rt
from app.rca.config import (
    CauseCategory,
    build_ablation_rca_policies,
    compute_policy_fingerprint,
)
from app.rca.models import AnalysisStatus
from app.simulator.workload.deterministic import derive_child_seed

REPO = Path(__file__).resolve().parents[2]
WORKSPACE = REPO.parent
BACKEND = REPO / "backend"
VERIFIER_SCRIPT = REPO / "scripts/verify_phase5_rca_evaluation.py"
ORACLES_PATH = BACKEND / "tests/fixtures/rca_evaluation_oracles.json"
DEV_TRUTH_PATH = REPO / "research/datasets/phase5_rca/truth_dev.json"
TOPOLOGIES_PATH = REPO / "research/datasets/phase5_rca/topologies.json"
E1_DEV_LEDGER_DIR = Path()  # Set only by the authenticated portable fixture below.
CAPTURE_ARCHIVE = BACKEND / "tests/fixtures/rca_evaluation_dev_capture.zip"
CAPTURE_ARCHIVE_SHA256 = (
    "ebd95ac9fc6e2215e96ef9ee5234a16206ab4b2ee551437369b50ff6bbb269fd"
)


@pytest.fixture(scope="module", autouse=True)
def portable_development_capture(tmp_path_factory):
    global E1_DEV_LEDGER_DIR
    data = CAPTURE_ARCHIVE.read_bytes()
    assert hashlib.sha256(data).hexdigest() == CAPTURE_ARCHIVE_SHA256
    target = tmp_path_factory.mktemp("pinned_e1_development")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        manifest = json.loads(archive.read("capture_manifest.json"))
        files = manifest["files"]
        assert len({r["relative_path"].casefold() for r in files}) == len(files)
        assert set(archive.namelist()) == {r["relative_path"] for r in files} | {
            "capture_manifest.json"
        }
        for row in files:
            rel = row["relative_path"]
            assert (
                not Path(rel).is_absolute()
                and ".." not in Path(rel).parts
                and "\\" not in rel
            )
            raw = archive.read(rel)
            assert (
                len(raw) == row["bytes"]
                and hashlib.sha256(raw).hexdigest() == row["sha256"]
            )
            destination = target / rel
            assert destination.resolve().is_relative_to(target.resolve())
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(raw)
    assert (
        hashlib.sha256((target / "raw_outcomes.jsonl").read_bytes()).hexdigest()
        == manifest["raw_sha256"]
    )
    E1_DEV_LEDGER_DIR = target
    return target


PROTO_FP = "a" * 64
RAW_SHA = "b" * 64
CODE_REV = "1" * 40
BUNDLE_SHA = "2" * 64
ENV_FP = "3" * 64
SRC_HASH = "4" * 64
POLICY_FP = compute_policy_fingerprint(
    build_ablation_rca_policies()["full_topology_rca"]
)
NOW_UTC = datetime(2026, 1, 1, 0, 0, 10, tzinfo=timezone.utc)


def _load_verifier_module() -> Any:
    spec = importlib.util.spec_from_file_location("verify_phase5_m1", VERIFIER_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


VER = _load_verifier_module()


def _uid(token: str) -> UUID:
    return uuid5(NAMESPACE_DNS, f"aegisops.m1.test:{token}")


def _binding(rel: str, nbytes: int = 64, sha: str | None = None) -> ev.ArtifactBinding:
    return ev.ArtifactBinding(
        relative_path=rel,
        bytes=nbytes,
        sha256=sha or hashlib.sha256(rel.encode("utf-8")).hexdigest(),
    )


def _unavail(
    reason: ev.UnavailableReason = "not_applicable",
) -> ev.OptionalArtifact:
    return ev.OptionalArtifact(value=None, reason=reason)


def _proc_capture(
    *, launched: bool = True, elapsed_ns: int = 1_000_000
) -> ev.ProcessCapture:
    if not launched:
        return ev.ProcessCapture(
            argv_redacted=(),
            launched_pid=None,
            worker_pid=None,
            worker_unavailable_reason="not_launched",
            exit_code=None,
            unavailable_reason="not_launched",
            stdout=None,
            stderr=None,
            started_utc=NOW_UTC,
            ended_utc=NOW_UTC,
            elapsed_ns=0,
        )
    return ev.ProcessCapture(
        argv_redacted=(
            "python",
            "-B",
            "scripts/run_phase5_rca_evaluation.py",
            "--worker",
        ),
        launched_pid=1001,
        worker_pid=1002,
        worker_unavailable_reason=None,
        exit_code=0,
        unavailable_reason=None,
        stdout=ev.StreamCapture(
            artifact=_binding("streams/out.bin", 12), observed_bytes=12, truncated=False
        ),
        stderr=ev.StreamCapture(
            artifact=_binding("streams/err.bin", 0), observed_bytes=0, truncated=False
        ),
        started_utc=NOW_UTC,
        ended_utc=NOW_UTC,
        elapsed_ns=elapsed_ns,
    )


def _timings(
    *,
    core_ns: int | None = 500_000,
    ctx_ns: int | None = 100_000,
    censored_ns: int | None = None,
) -> tuple[ev.TimingObservation, ...]:
    if censored_ns is not None:
        return (
            ev.TimingObservation(
                scope="rca_context_assembly_ns",
                availability="RIGHT_CENSORED",
                value_ns=None,
                reason="right_censored",
                censor_lower_bound_ns=censored_ns,
            ),
            ev.TimingObservation(
                scope="rca_core_compute_ns",
                availability="RIGHT_CENSORED",
                value_ns=None,
                reason="right_censored",
                censor_lower_bound_ns=censored_ns,
            ),
            ev.TimingObservation(
                scope="rca_persistence_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="not_applicable",
                censor_lower_bound_ns=None,
            ),
            ev.TimingObservation(
                scope="rca_projection_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="not_applicable",
                censor_lower_bound_ns=None,
            ),
            ev.TimingObservation(
                scope="rca_end_to_end_live_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="not_measured",
                censor_lower_bound_ns=None,
            ),
        )
    return (
        ev.TimingObservation(
            scope="rca_context_assembly_ns",
            availability="MEASURED_COMPLETE" if ctx_ns is not None else "UNAVAILABLE",
            value_ns=ctx_ns,
            reason=None if ctx_ns is not None else "process_failure",
            censor_lower_bound_ns=None,
        ),
        ev.TimingObservation(
            scope="rca_core_compute_ns",
            availability="MEASURED_COMPLETE" if core_ns is not None else "UNAVAILABLE",
            value_ns=core_ns,
            reason=None if core_ns is not None else "process_failure",
            censor_lower_bound_ns=None,
        ),
        ev.TimingObservation(
            scope="rca_persistence_ns",
            availability="UNAVAILABLE",
            value_ns=None,
            reason="not_applicable",
            censor_lower_bound_ns=None,
        ),
        ev.TimingObservation(
            scope="rca_projection_ns",
            availability="UNAVAILABLE",
            value_ns=None,
            reason="not_applicable",
            censor_lower_bound_ns=None,
        ),
        ev.TimingObservation(
            scope="rca_end_to_end_live_ns",
            availability="UNAVAILABLE",
            value_ns=None,
            reason="not_measured",
            censor_lower_bound_ns=None,
        ),
    )


def _cand(
    svc_token: str,
    cat: CauseCategory,
    rank: int,
    score_str: str,
) -> ev.CandidateObservation:
    sc_dec = decimal.Decimal(score_str).quantize(decimal.Decimal("0.01"))
    conf_dec = (sc_dec / decimal.Decimal(100)).quantize(decimal.Decimal("0.0001"))
    return ev.CandidateObservation(
        candidate_id=_uid(f"cand:{svc_token}:{cat.value}"),
        service_id=_uid(f"svc:{svc_token}"),
        cause_category=cat,
        rank=rank,
        score=sc_dec,
        confidence=conf_dec,
    )


def _make_child(
    *,
    incident_token: str,
    status: ev.TerminalStatus,
    candidates: tuple[ev.CandidateObservation, ...] = (),
    core_ns: int | None = 500_000,
    ctx_ns: int | None = 100_000,
    censored_ns: int | None = None,
) -> ev.ChildOutcome:
    if status == "COMPLETE":
        a_status: AnalysisStatus | None = AnalysisStatus.COMPLETE
        f_code = None
        arts = ev.OutcomeArtifacts(
            runtime_input=ev.OptionalArtifact(
                value=_binding("inputs/rt.json"), reason=None
            ),
            context=ev.OptionalArtifact(
                value=_binding("payloads/ctx.json"), reason=None
            ),
            candidate_ledger=ev.OptionalArtifact(
                value=_binding("payloads/cl.json"), reason=None
            ),
            component_ledger=ev.OptionalArtifact(
                value=_binding("payloads/sc.json"), reason=None
            ),
            ranking=ev.OptionalArtifact(
                value=_binding("payloads/rk.json"), reason=None
            ),
            analysis=ev.OptionalArtifact(
                value=_binding("payloads/an.json"), reason=None
            ),
            explanation=ev.OptionalArtifact(
                value=_binding("payloads/ex.json"), reason=None
            ),
            read_projection=_unavail("not_applicable"),
            handoff=_unavail("not_applicable"),
        )
        ctx_fp: str | None = "c" * 64
        ctx_unav: ev.UnavailableReason | None = None
        log_id: UUID | None = _uid(f"analysis:{incident_token}")
        log_unav: ev.UnavailableReason | None = None
    elif status in ("AMBIGUOUS", "INSUFFICIENT_CONTEXT", "PARTIAL_FAILURE"):
        a_status = AnalysisStatus(status)
        f_code = None
        arts = ev.OutcomeArtifacts(
            runtime_input=ev.OptionalArtifact(
                value=_binding("inputs/rt.json"), reason=None
            ),
            context=ev.OptionalArtifact(
                value=_binding("payloads/ctx.json"), reason=None
            ),
            candidate_ledger=ev.OptionalArtifact(
                value=_binding("payloads/cl.json"), reason=None
            ),
            component_ledger=ev.OptionalArtifact(
                value=_binding("payloads/sc.json"), reason=None
            ),
            ranking=ev.OptionalArtifact(
                value=_binding("payloads/rk.json"), reason=None
            ),
            analysis=ev.OptionalArtifact(
                value=_binding("payloads/an.json"), reason=None
            ),
            explanation=ev.OptionalArtifact(
                value=_binding("payloads/ex.json"), reason=None
            ),
            read_projection=_unavail("not_applicable"),
            handoff=_unavail("not_applicable"),
        )
        ctx_fp = "c" * 64
        ctx_unav = None
        log_id = _uid(f"analysis:{incident_token}")
        log_unav = None
    else:
        a_status = None
        f_code = "TIMEOUT" if status == "TIMEOUT" else "WORKER_CRASH"
        arts = ev.OutcomeArtifacts(
            runtime_input=ev.OptionalArtifact(
                value=_binding("inputs/rt.json"), reason=None
            ),
            context=_unavail("process_failure"),
            candidate_ledger=_unavail("process_failure"),
            component_ledger=_unavail("process_failure"),
            ranking=_unavail("process_failure"),
            analysis=_unavail("process_failure"),
            explanation=_unavail("process_failure"),
            read_projection=_unavail("not_applicable"),
            handoff=_unavail("not_applicable"),
        )
        ctx_fp = None
        ctx_unav = "process_failure"
        log_id = None
        log_unav = "process_failure"

    return ev.ChildOutcome(
        child_id=hashlib.sha256(incident_token.encode("utf-8")).hexdigest(),
        incident_id=_uid(f"inc:{incident_token}"),
        incident_revision=1,
        membership_fingerprint="d" * 64,
        handoff_fingerprint="e" * 64,
        runtime_input_fingerprint="f" * 64,
        logical_analysis_id=log_id,
        logical_analysis_unavailable_reason=log_unav,
        delivery_coordinates=None,
        delivery_unavailable_reason="not_applicable",
        context_fingerprint=ctx_fp,
        context_unavailable_reason=ctx_unav,
        status=status,
        analysis_status=a_status,
        failure_code=f_code,
        diagnostic_candidates=candidates,
        artifacts=arts,
        confidence_metadata=ev.ConfidenceMetadata(),
        timings=_timings(core_ns=core_ns, ctx_ns=ctx_ns, censored_ns=censored_ns),
        capture=_proc_capture(launched=True),
    )


def _make_qual_trial(
    *,
    case_id: str,
    status: ev.TerminalStatus,
    children: tuple[ev.ChildOutcome, ...],
    method_id: ev.MethodId = "full_topology_rca",
    repetition: int = 0,
    warmup: bool = False,
    partition: str = "development",
) -> rt.QualificationRawTrialOutcome:
    key = rt.QualificationTrialKey(
        partition=cast(Any, partition),
        case_id=case_id,
        method_id=method_id,
        warmup=warmup,
        repetition=repetition,
    )
    tid = rt.compute_qualification_trial_id(key)
    plan = rt.QualificationTrialPlan(
        key=key,
        trial_id=tid,
        policy_fingerprint=compute_policy_fingerprint(
            build_ablation_rca_policies()[method_id]
        ),
        case_seed=42,
        planned_child_slots=len(children),
        parent_deadline_seconds=65 * max(1, len(children)),
    )
    has_output = status in (
        "COMPLETE",
        "AMBIGUOUS",
        "INSUFFICIENT_CONTEXT",
        "PARTIAL_FAILURE",
    )
    return rt.QualificationRawTrialOutcome(
        plan=plan,
        protocol_fingerprint=PROTO_FP,
        executed_source_bundle_sha256=BUNDLE_SHA,
        code_revision=CODE_REV,
        environment_fingerprint=ENV_FP,
        attempt_id=_uid(f"attempt:{tid}"),
        runtime_input_fingerprint=hashlib.sha256(f"in:{case_id}".encode()).hexdigest(),
        source_observations=_binding(f"inputs/src_{case_id}.json"),
        semantic_output_fingerprint=(
            hashlib.sha256(f"out:{tid}".encode()).hexdigest() if has_output else None
        ),
        output_unavailable_reason=None if has_output else "process_failure",
        original_phase4_raw=_unavail("not_applicable"),
        phase4_run_locator=None,
        status=status,
        children=children,
        capture=_proc_capture(launched=bool(children)),
        cleanup_verified=True,
        cleanup_evidence=_binding("cleanup/ok.json"),
        source_hashes_before=SRC_HASH,
        source_hashes_after=SRC_HASH,
    )


def _truth_positive(
    case_id: str, causes: list[tuple[str, CauseCategory]]
) -> met.JoinedCaseTruth:
    resolved = frozenset((_uid(f"svc:{s}"), c) for s, c in causes)
    return met.JoinedCaseTruth(
        case_id=case_id,
        partition="development",
        disposition=ev.TruthDisposition(
            status="complete",
            kind="positive_cause_set",
            cause_count=len(resolved),
            unavailable_reason=None,
            source=_binding("truth.json"),
        ),
        causes=resolved,
        leakage_group_id=f"lg-{case_id}",
    )


def _truth_to_verifier_dict(
    truth_map: dict[str, met.JoinedCaseTruth],
) -> dict[str, dict[str, Any]]:
    return {
        cid: {
            "case_id": t.case_id,
            "partition": t.partition,
            "status": t.disposition.status,
            "kind": t.disposition.kind,
            "causes": frozenset((str(s), c.value) for s, c in t.causes),
            "leakage_group_id": t.leakage_group_id,
        }
        for cid, t in truth_map.items()
    }


def _metric_by_name(
    result: ev.ProcessedMethodResult | met.QualificationProcessedMethodResult,
    name: str,
    *,
    scope: str | None = None,
    percentile: str | None = None,
) -> ev.MetricObservation:
    for m in result.metrics:
        if m.name == name and m.timing_scope == scope and m.percentile == percentile:
            return m
    raise AssertionError(f"Metric not found: {name} ({scope}, {percentile})")


def _assert_producer_matches_verifier(
    trials: list[met.RawTrialLike],
    truth_map: dict[str, met.JoinedCaseTruth],
    *,
    artifacts_root: Path | None = None,
) -> met.ProcessedEvaluationBundle:
    bundle = met.process_raw_outcomes(
        trials,
        truth_map=truth_map,
        raw_outcomes_sha256=RAW_SHA,
        protocol_fingerprint=PROTO_FP,
        artifacts_root=artifacts_root,
        allow_unverified_synthetic=artifacts_root is None,
    )
    raw_dicts = [t.model_dump(mode="json") for t in trials]
    ver_bundle = VER.recompute_from_raw(
        raw_dicts,
        truth_map=_truth_to_verifier_dict(truth_map),
        raw_outcomes_sha256=RAW_SHA,
        protocol_fingerprint=PROTO_FP,
        artifacts_root=artifacts_root,
        allow_unverified_synthetic=artifacts_root is None,
    )
    assert bundle.model_dump(mode="json") == ver_bundle
    return bundle


# ============================================================================
# 1. AST PURITY & DEFERRED MODULE GUARDS
# ============================================================================


def test_verifier_script_is_strictly_stdlib_only_and_read_only() -> None:
    """D512-26 / F512-56: Independent verifier imports ONLY Python stdlib and never writes."""
    source = VERIFIER_SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source)
    stdlib = sys.stdlib_module_names

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root in stdlib, f"Non-stdlib import: {alias.name}"
                assert not alias.name.startswith(("app", "pydantic", "pytest"))
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module is not None
            root = node.module.split(".")[0]
            assert root in stdlib, f"Non-stdlib from-import: {node.module}"
            assert not node.module.startswith(("app", "pydantic", "pytest"))
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                assert node.func.attr not in {
                    "write_bytes",
                    "write_text",
                    "mkdir",
                    "unlink",
                    "rename",
                    "replace",
                    "rmdir",
                }
                if node.func.attr == "open":
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            assert arg.value in (
                                "rb",
                                "r",
                            ), f"Non-read open mode: {arg.value}"

    # P1 and Task 5.13 modules and official V1 package must remain absent in M1.
    for deferred in ("observability.py", "confidence.py"):
        assert not (BACKEND / "app/rca" / deferred).exists()
    assert not (WORKSPACE / "outputs/Task_5.12-V1-official-package").exists()


# ============================================================================
# 2. ALL 30 METRIC/TARGET/BOUNDARY ORACLES (F512-01..F512-30) â€” DUAL CHECK
# ============================================================================


def test_oracles_f512_01_to_f512_05_operational_vs_diagnostic_and_timeout() -> None:
    cat = CauseCategory.CPU_SATURATION

    # F512-01: accepted_top1
    t1 = _make_qual_trial(
        case_id="C01",
        status="COMPLETE",
        children=(
            _make_child(
                incident_token="i1",
                status="COMPLETE",
                candidates=(_cand("A", cat, 1, "90.00"), _cand("B", cat, 2, "60.00")),
            ),
        ),
    )
    b1 = _assert_producer_matches_verifier(
        [t1], {"C01": _truth_positive("C01", [("A", cat)])}
    )
    q1 = b1.qualification_results[0]
    assert _metric_by_name(q1, "top1_accuracy_unconditional").value == ev.RationalValue(
        numerator=1, denominator=1
    )
    assert _metric_by_name(q1, "topk_accuracy_unconditional").value == ev.RationalValue(
        numerator=1, denominator=1
    )
    assert _metric_by_name(q1, "mrr_unconditional").value == ev.RationalValue(
        numerator=1, denominator=1
    )

    # F512-02: wrong_first_right_second
    t2 = _make_qual_trial(
        case_id="C02",
        status="COMPLETE",
        children=(
            _make_child(
                incident_token="i2",
                status="COMPLETE",
                candidates=(_cand("A", cat, 1, "90.00"), _cand("B", cat, 2, "70.00")),
            ),
        ),
    )
    b2 = _assert_producer_matches_verifier(
        [t2], {"C02": _truth_positive("C02", [("B", cat)])}
    )
    q2 = b2.qualification_results[0]
    assert _metric_by_name(q2, "top1_accuracy_unconditional").value == ev.RationalValue(
        numerator=0, denominator=1
    )
    assert _metric_by_name(q2, "topk_accuracy_unconditional").value == ev.RationalValue(
        numerator=1, denominator=1
    )
    assert _metric_by_name(q2, "mrr_unconditional").value == ev.RationalValue(
        numerator=1, denominator=2
    )

    # F512-03: true_rank4 -> accepted top3/MRR = 0, diagnostic MRR = 1/4
    t3 = _make_qual_trial(
        case_id="C03",
        status="COMPLETE",
        children=(
            _make_child(
                incident_token="i3",
                status="COMPLETE",
                candidates=(
                    _cand("A", cat, 1, "95.00"),
                    _cand("B", cat, 2, "80.00"),
                    _cand("C", cat, 3, "70.00"),
                    _cand("D", cat, 4, "60.00"),
                ),
            ),
        ),
    )
    b3 = _assert_producer_matches_verifier(
        [t3], {"C03": _truth_positive("C03", [("D", cat)])}
    )
    q3 = b3.qualification_results[0]
    assert _metric_by_name(q3, "top1_accuracy_unconditional").value == ev.RationalValue(
        numerator=0, denominator=1
    )
    assert _metric_by_name(q3, "topk_accuracy_unconditional").value == ev.RationalValue(
        numerator=0, denominator=1
    )
    assert _metric_by_name(q3, "mrr_unconditional").value == ev.RationalValue(
        numerator=0, denominator=1
    )
    assert _metric_by_name(q3, "ranked_mrr_diagnostic").value == ev.RationalValue(
        numerator=1, denominator=4
    )
    assert _metric_by_name(q3, "candidate_recall_any_truth").value == ev.RationalValue(
        numerator=1, denominator=1
    )
    assert _metric_by_name(q3, "candidate_recall_all_truth").value == ev.RationalValue(
        numerator=1, denominator=1
    )

    # F512-04: ambiguous_correct_diagnostic -> operational=0, diagnostic_top1=1
    t4 = _make_qual_trial(
        case_id="C04",
        status="AMBIGUOUS",
        children=(
            _make_child(
                incident_token="i4",
                status="AMBIGUOUS",
                candidates=(_cand("A", cat, 1, "80.00"), _cand("B", cat, 2, "80.00")),
            ),
        ),
    )
    b4 = _assert_producer_matches_verifier(
        [t4], {"C04": _truth_positive("C04", [("A", cat)])}
    )
    q4 = b4.qualification_results[0]
    assert _metric_by_name(q4, "top1_accuracy_unconditional").value == ev.RationalValue(
        numerator=0, denominator=1
    )
    assert _metric_by_name(q4, "ranked_top1_diagnostic").value == ev.RationalValue(
        numerator=1, denominator=1
    )
    assert _metric_by_name(q4, "abstention_rate").value == ev.RationalValue(
        numerator=1, denominator=1
    )

    # F512-05: timeout_positive -> top1=0/1, failure_rate=1/1, denominator retained
    t5 = _make_qual_trial(
        case_id="C05",
        status="TIMEOUT",
        children=(
            _make_child(
                incident_token="i5",
                status="TIMEOUT",
                candidates=(),
                censored_ns=30_000_000_000,
            ),
        ),
    )
    b5 = _assert_producer_matches_verifier(
        [t5], {"C05": _truth_positive("C05", [("A", cat)])}
    )
    q5 = b5.qualification_results[0]
    assert _metric_by_name(q5, "top1_accuracy_unconditional").value == ev.RationalValue(
        numerator=0, denominator=1
    )
    assert _metric_by_name(q5, "top1_accuracy_unconditional").denominator == 1
    assert _metric_by_name(q5, "failure_rate").value == ev.RationalValue(
        numerator=1, denominator=1
    )
    lat_core = _metric_by_name(
        q5,
        "latency_ns_p50_p90_p95_p99_by_scope",
        scope="rca_core_compute_ns",
        percentile="p90",
    )
    assert lat_core.value is None and lat_core.reason == "right_censored"
    diag_core = next(
        d
        for d in b5.latency_diagnostics["development:full_topology_rca"]
        if d.scope == "rca_core_compute_ns"
    )
    assert diag_core.censored_count == 1
    assert diag_core.censor_lower_bounds_ns == (30_000_000_000,)


def test_oracles_f512_06_to_f512_10_unknown_ambiguous_and_known_empty_truth() -> None:
    cat = CauseCategory.CPU_SATURATION

    # F512-06: unknown_truth
    t_unk = _make_qual_trial(
        case_id="C06",
        status="COMPLETE",
        children=(
            _make_child(
                incident_token="i6",
                status="COMPLETE",
                candidates=(_cand("A", cat, 1, "90.00"),),
            ),
        ),
    )
    truth_unk = met.JoinedCaseTruth(
        case_id="C06",
        partition="development",
        disposition=ev.TruthDisposition(
            status="unknown",
            kind="unknown_truth",
            cause_count=None,
            unavailable_reason="unknown_truth",
            source=_binding("truth.json"),
        ),
        causes=frozenset(),
    )
    b_unk = _assert_producer_matches_verifier([t_unk], {"C06": truth_unk})
    q_unk = b_unk.qualification_results[0]
    m_unk = _metric_by_name(q_unk, "top1_accuracy_unconditional")
    assert m_unk.value is None and m_unk.reason == "unknown_truth"
    assert m_unk.numerator is None and m_unk.denominator is None
    assert q_unk.status_counts == (ev.StatusCount(status="COMPLETE", count=1),)

    # F512-07: synthetic ambiguous_truth
    t_amb = _make_qual_trial(
        case_id="C07",
        status="AMBIGUOUS",
        children=(
            _make_child(
                incident_token="i7",
                status="AMBIGUOUS",
                candidates=(_cand("A", cat, 1, "80.00"),),
            ),
        ),
    )
    truth_amb = met.make_synthetic_ambiguous_truth(
        case_id="C07", partition="development", source_binding=_binding("truth.json")
    )
    b_amb = _assert_producer_matches_verifier([t_amb], {"C07": truth_amb})
    q_amb = b_amb.qualification_results[0]
    m_amb = _metric_by_name(q_amb, "top1_accuracy_unconditional")
    assert m_amb.value is None and m_amb.reason == "ambiguous_truth"
    assert q_amb.status_counts == (ev.StatusCount(status="AMBIGUOUS", count=1),)

    # F512-08, F512-09, F512-10: known_empty abstention / COMPLETE / TIMEOUT
    def empty_truth(cid: str) -> met.JoinedCaseTruth:
        return met.JoinedCaseTruth(
            case_id=cid,
            partition="development",
            disposition=ev.TruthDisposition(
                status="complete",
                kind="empty_no_root_cause",
                cause_count=0,
                unavailable_reason=None,
                source=_binding("truth.json"),
            ),
            causes=frozenset(),
        )

    # F512-08: INSUFFICIENT_CONTEXT -> no_fabrication=1/1, top1=null/empty_truth_cause_set
    t8 = _make_qual_trial(
        case_id="C08",
        status="INSUFFICIENT_CONTEXT",
        children=(
            _make_child(
                incident_token="i8", status="INSUFFICIENT_CONTEXT", candidates=()
            ),
        ),
    )
    b8 = _assert_producer_matches_verifier([t8], {"C08": empty_truth("C08")})
    q8 = b8.qualification_results[0]
    assert (
        _metric_by_name(q8, "top1_accuracy_unconditional").reason
        == "empty_truth_cause_set"
    )
    assert _metric_by_name(
        q8, "no_cause_non_fabrication_rate"
    ).value == ev.RationalValue(numerator=1, denominator=1)

    # F512-09: COMPLETE on empty truth -> no_fabrication=0/1, false_certainty=1/1
    t9 = _make_qual_trial(
        case_id="C09",
        status="COMPLETE",
        children=(
            _make_child(
                incident_token="i9",
                status="COMPLETE",
                candidates=(_cand("A", cat, 1, "85.00"),),
            ),
        ),
    )
    b9 = _assert_producer_matches_verifier([t9], {"C09": empty_truth("C09")})
    q9 = b9.qualification_results[0]
    assert _metric_by_name(
        q9, "no_cause_non_fabrication_rate"
    ).value == ev.RationalValue(numerator=0, denominator=1)
    assert _metric_by_name(
        q9, "false_certainty_rate_unconditional"
    ).value == ev.RationalValue(numerator=1, denominator=1)
    assert _metric_by_name(
        q9, "high_confidence_false_certainty"
    ).value == ev.RationalValue(numerator=1, denominator=1)

    # F512-10: TIMEOUT on empty truth -> no_fabrication=0/1, failure_rate=1/1
    t10 = _make_qual_trial(
        case_id="C10",
        status="TIMEOUT",
        children=(
            _make_child(
                incident_token="i10",
                status="TIMEOUT",
                candidates=(),
                censored_ns=30_000_000_000,
            ),
        ),
    )
    b10 = _assert_producer_matches_verifier([t10], {"C10": empty_truth("C10")})
    q10 = b10.qualification_results[0]
    assert _metric_by_name(
        q10, "no_cause_non_fabrication_rate"
    ).value == ev.RationalValue(numerator=0, denominator=1)
    assert _metric_by_name(q10, "failure_rate").value == ev.RationalValue(
        numerator=1, denominator=1
    )


def test_oracles_f512_11_to_f512_15_multi_cause_denominators_and_nearest_rank() -> None:
    cat = CauseCategory.CPU_SATURATION

    # F512-11: Truth {A, B}, accepted {A, C}
    t11 = _make_qual_trial(
        case_id="C11",
        status="COMPLETE",
        children=(
            _make_child(
                incident_token="i11",
                status="COMPLETE",
                candidates=(_cand("A", cat, 1, "90.00"), _cand("C", cat, 2, "70.00")),
            ),
        ),
    )
    b11 = _assert_producer_matches_verifier(
        [t11], {"C11": _truth_positive("C11", [("A", cat), ("B", cat)])}
    )
    q11 = b11.qualification_results[0]
    assert _metric_by_name(q11, "multi_cause_set_precision").value == ev.RationalValue(
        numerator=1, denominator=2
    )
    assert _metric_by_name(q11, "multi_cause_set_recall").value == ev.RationalValue(
        numerator=1, denominator=2
    )
    assert _metric_by_name(q11, "multi_cause_exact_set").value == ev.RationalValue(
        numerator=0, denominator=1
    )
    assert _metric_by_name(q11, "candidate_recall_any_truth").value == ev.RationalValue(
        numerator=1, denominator=1
    )
    assert _metric_by_name(q11, "candidate_recall_all_truth").value == ev.RationalValue(
        numerator=0, denominator=1
    )
    assert _metric_by_name(
        q11, "candidate_cause_recall_micro"
    ).value == ev.RationalValue(numerator=1, denominator=2)

    # F512-13: Three-trial denominator (COMPLETE hit, AMBIGUOUS diagnostic hit, TIMEOUT)
    trials_13 = [
        _make_qual_trial(
            case_id="C13",
            repetition=0,
            status="COMPLETE",
            children=(
                _make_child(
                    incident_token="i13-0",
                    status="COMPLETE",
                    candidates=(_cand("A", cat, 1, "90.00"),),
                ),
            ),
        ),
        _make_qual_trial(
            case_id="C13",
            repetition=1,
            status="AMBIGUOUS",
            children=(
                _make_child(
                    incident_token="i13-1",
                    status="AMBIGUOUS",
                    candidates=(_cand("A", cat, 1, "80.00"),),
                ),
            ),
        ),
        _make_qual_trial(
            case_id="C13",
            repetition=2,
            status="TIMEOUT",
            children=(
                _make_child(
                    incident_token="i13-2",
                    status="TIMEOUT",
                    candidates=(),
                    censored_ns=30_000_000_000,
                ),
            ),
        ),
    ]
    b13 = _assert_producer_matches_verifier(
        trials_13, {"C13": _truth_positive("C13", [("A", cat)])}
    )
    q13 = b13.qualification_results[0]
    assert _metric_by_name(
        q13, "top1_accuracy_unconditional"
    ).value == ev.RationalValue(numerator=1, denominator=3)
    assert _metric_by_name(
        q13, "top1_accuracy_success_conditioned"
    ).value == ev.RationalValue(numerator=1, denominator=1)
    assert _metric_by_name(q13, "coverage_rate").value == ev.RationalValue(
        numerator=1, denominator=3
    )
    assert _metric_by_name(q13, "ranked_top1_diagnostic").value == ev.RationalValue(
        numerator=2, denominator=3
    )

    # F512-14: Zero denominator -> value=None, reason=empty_denominator
    m_zero = _metric_by_name(q13, "no_cause_non_fabrication_rate")
    assert m_zero.numerator == 0 and m_zero.denominator == 0
    assert m_zero.value is None and m_zero.reason == "empty_denominator"

    # F512-15: Nearest-rank percentiles over [1..10]
    vals = list(range(1, 11))
    assert met.nearest_rank_percentile_ns(vals, 50) == 5
    assert met.nearest_rank_percentile_ns(vals, 90) == 9
    assert met.nearest_rank_percentile_ns(vals, 95) == 10
    assert met.nearest_rank_percentile_ns(vals, 99) == 10
    assert VER.nearest_rank_percentile_ns(vals, 50) == 5
    assert VER.nearest_rank_percentile_ns(vals, 90) == 9
    assert VER.nearest_rank_percentile_ns(vals, 95) == 10
    assert VER.nearest_rank_percentile_ns(vals, 99) == 10


def test_oracles_f512_16_to_f512_30_targets_fanout_false_certainty_and_rounding() -> (
    None
):
    cat = CauseCategory.CPU_SATURATION
    ev_bind = _binding("evidence/report.json")

    # F512-16: Strict 45s boundary (45s -> MISSED, 44.999999999s -> ACHIEVED)
    _, _, t_miss45 = met.assess_targets(
        live_latency=met.LiveLatencyPopulationInput(
            completed_durations_ns=(45_000_000_000,),
            censor_lower_bounds_ns=(),
            failed_runs=0,
            evidence=ev_bind,
        )
    )
    assert t_miss45.status == "MISSED"
    _, _, t_pass45 = met.assess_targets(
        live_latency=met.LiveLatencyPopulationInput(
            completed_durations_ns=(44_999_999_999,),
            censor_lower_bounds_ns=(),
            failed_runs=0,
            evidence=ev_bind,
        )
    )
    assert t_pass45.status == "ACHIEVED"

    # F512-26: Censored 30s -> UNMEASURED (never survivor-only ACHIEVED!)
    _, _, t_cens30 = met.assess_targets(
        live_latency=met.LiveLatencyPopulationInput(
            completed_durations_ns=(1_000_000,) * 9,
            censor_lower_bounds_ns=(30_000_000_000,),
            failed_runs=0,
            evidence=ev_bind,
        )
    )
    assert t_cens30.status == "UNMEASURED" and t_cens30.reason == "right_censored"

    # Censored where even lower bound already breaches 45s -> establishes MISSED
    _, _, t_cens_miss = met.assess_targets(
        live_latency=met.LiveLatencyPopulationInput(
            completed_durations_ns=(1_000_000,) * 8,
            censor_lower_bounds_ns=(45_000_000_000, 46_000_000_000),
            failed_runs=0,
            evidence=ev_bind,
        )
    )
    assert t_cens_miss.status == "MISSED"

    # F512-17: Strict 85 boundary (85 -> MISSED, 86 -> ACHIEVED)
    _, t_h85, _ = met.assess_targets(
        human_rating=met.BlindHumanRatingInput(
            score=Fraction(85, 1), sample_count=20, evidence=ev_bind
        )
    )
    assert t_h85.status == "MISSED"
    _, t_h86, _ = met.assess_targets(
        human_rating=met.BlindHumanRatingInput(
            score=Fraction(86, 1), sample_count=20, evidence=ev_bind
        )
    )
    assert t_h86.status == "ACHIEVED"

    # F512-18, F512-27, F512-30: Default targets all UNMEASURED
    t1_def, t2_def, t3_def = met.assess_targets()
    assert t1_def.status == "UNMEASURED" and t1_def.reason == "not_calibrated"
    assert t2_def.status == "UNMEASURED" and t2_def.reason == "not_measured"
    assert t3_def.status == "UNMEASURED" and t3_def.reason == "not_measured"

    # F512-21 & F512-22: Track B false split dedup + mixed PARTIAL_FAILURE
    ch_a = _make_child(
        incident_token="split-1",
        status="COMPLETE",
        candidates=(_cand("A", cat, 1, "80.00"),),
    )
    ch_b = _make_child(
        incident_token="split-2",
        status="COMPLETE",
        candidates=(_cand("A", cat, 1, "90.00"), _cand("B", cat, 2, "60.00")),
    )
    reduced = met.reduce_trial_candidates((ch_a, ch_b))
    assert len(reduced) == 2
    assert reduced[0].service_id == _uid("svc:A")
    assert reduced[0].score == Fraction(90, 1)
    assert len(reduced[0].provenance_incident_ids) == 2

    ch_amb = _make_child(
        incident_token="mix-2",
        status="AMBIGUOUS",
        candidates=(_cand("A", cat, 1, "80.00"),),
    )
    t_mix = _make_qual_trial(
        case_id="C22",
        partition="qualification_fault_controls",
        status="PARTIAL_FAILURE",
        children=(ch_a, ch_amb),
    )
    b_mix = _assert_producer_matches_verifier(
        [t_mix], {"C22": _truth_positive("C22", [("A", cat)])}
    )
    q_mix = b_mix.qualification_results[0]
    assert _metric_by_name(
        q_mix, "top1_accuracy_unconditional"
    ).value == ev.RationalValue(numerator=0, denominator=1)
    assert _metric_by_name(q_mix, "ranked_top1_diagnostic").value == ev.RationalValue(
        numerator=1, denominator=1
    )
    assert _metric_by_name(q_mix, "failure_rate").value == ev.RationalValue(
        numerator=1, denominator=1
    )

    # F512-23 & F512-24: Zero-emission NO_INCIDENT (positive truth) & UPSTREAM_FAILURE (expected)
    t_no_inc = _make_qual_trial(
        case_id="C23",
        partition="qualification_fault_controls",
        status="NO_INCIDENT",
        children=(),
    )
    b_no_inc = _assert_producer_matches_verifier(
        [t_no_inc], {"C23": _truth_positive("C23", [("A", cat)])}
    )
    q_no_inc = b_no_inc.qualification_results[0]
    assert _metric_by_name(
        q_no_inc, "top1_accuracy_unconditional"
    ).value == ev.RationalValue(numerator=0, denominator=1)
    assert _metric_by_name(q_no_inc, "top1_accuracy_unconditional").denominator == 1

    t_up_fail = _make_qual_trial(
        case_id="C24",
        partition="qualification_fault_controls",
        status="UPSTREAM_FAILURE",
        children=(),
    )
    truth_exp_fail = met.JoinedCaseTruth(
        case_id="C24",
        partition="development",
        disposition=ev.TruthDisposition(
            status="complete",
            kind="upstream_context_failure_expected",
            cause_count=0,
            unavailable_reason=None,
            source=_binding("truth.json"),
        ),
        causes=frozenset(),
    )
    b_up = _assert_producer_matches_verifier([t_up_fail], {"C24": truth_exp_fail})
    q_up = b_up.qualification_results[0]
    assert _metric_by_name(
        q_up, "expected_upstream_failure_rate"
    ).value == ev.RationalValue(numerator=1, denominator=1)
    assert _metric_by_name(q_up, "top1_accuracy_unconditional").value is None
    assert (
        _metric_by_name(q_up, "top1_accuracy_unconditional").reason
        == "expected_upstream_failure"
    )

    # F512-28: Low-confidence (0.79) wrong COMPLETE -> false_certainty=1, high_conf=0
    t_lc = _make_qual_trial(
        case_id="C28",
        status="COMPLETE",
        children=(
            _make_child(
                incident_token="i28",
                status="COMPLETE",
                candidates=(_cand("A", cat, 1, "79.00"),),
            ),
        ),
    )
    b_lc = _assert_producer_matches_verifier(
        [t_lc], {"C28": _truth_positive("C28", [("B", cat)])}
    )
    q_lc = b_lc.qualification_results[0]
    assert _metric_by_name(
        q_lc, "false_certainty_rate_unconditional"
    ).value == ev.RationalValue(numerator=1, denominator=1)
    assert _metric_by_name(
        q_lc, "high_confidence_false_certainty"
    ).value == ev.RationalValue(numerator=0, denominator=1)
    assert (
        b_lc.confidence_diagnostics[
            "development:full_topology_rca"
        ].low_confidence_wrong_trials
        == 1
    )

    # F512-29: Exact rational rounding & immunity to hostile caller Decimal context
    with decimal.localcontext() as hostile_ctx:
        hostile_ctx.prec = 2
        hostile_ctx.rounding = decimal.ROUND_UP
        assert met.format_decimal6(Fraction(1, 3)) == "0.333333"
        assert met.format_decimal6(Fraction(2, 3)) == "0.666667"
        assert met.format_decimal6(Fraction(5, 2_000_000)) == "0.000002"  # half to even
        assert met.format_decimal6(Fraction(7, 2_000_000)) == "0.000004"  # half to even
        assert VER.format_decimal6(1, 3) == "0.333333"
        assert VER.format_decimal6(5, 2_000_000) == "0.000002"


def test_warmup_trials_retained_in_raw_but_excluded_from_reductions() -> None:
    """D512-24 / F512-25 / F512-54: Warmups excluded from quality/latency, counted separately."""
    cat = CauseCategory.CPU_SATURATION
    warmup_timeout = _make_qual_trial(
        case_id="C25",
        repetition=0,
        warmup=True,
        status="TIMEOUT",
        children=(
            _make_child(
                incident_token="w0",
                status="TIMEOUT",
                candidates=(),
                censored_ns=30_000_000_000,
            ),
        ),
    )
    measured_hit = _make_qual_trial(
        case_id="C25",
        repetition=0,
        warmup=False,
        status="COMPLETE",
        children=(
            _make_child(
                incident_token="m0",
                status="COMPLETE",
                candidates=(_cand("A", cat, 1, "90.00"),),
                core_ns=123_456,
            ),
        ),
    )
    bundle = _assert_producer_matches_verifier(
        [warmup_timeout, measured_hit],
        {"C25": _truth_positive("C25", [("A", cat)])},
    )
    q = bundle.qualification_results[0]
    bd = bundle.breakdowns[0]
    assert q.measured_trials == 1
    assert bd.warmup_parent_trials_excluded == 1
    assert _metric_by_name(q, "top1_accuracy_unconditional").value == ev.RationalValue(
        numerator=1, denominator=1
    )
    assert _metric_by_name(q, "failure_rate").value == ev.RationalValue(
        numerator=0, denominator=1
    )
    assert (
        _metric_by_name(
            q,
            "latency_ns_p50_p90_p95_p99_by_scope",
            scope="rca_core_compute_ns",
            percentile="p50",
        ).value
        == 123_456
    )


# ============================================================================
# 3. EVIDENCE REFERENCE FIDELITY NEGATIVE MUTATION SUITE (D512-17 / F512-47)
# ============================================================================


def _load_clean_e1_payloads() -> (
    tuple[
        dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]
    ]
):
    """Load one real clean captured artifact tuple from E1 dev qualification."""
    assert E1_DEV_LEDGER_DIR.is_dir(), "E1 dev qualification ledger expected"
    raw_lines = (
        (E1_DEV_LEDGER_DIR / "raw_outcomes.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    rec = json.loads(raw_lines[0])
    arts = rec["children"][0]["artifacts"]
    return (
        json.loads(
            (
                E1_DEV_LEDGER_DIR / arts["explanation"]["value"]["relative_path"]
            ).read_text(encoding="utf-8")
        ),
        json.loads(
            (E1_DEV_LEDGER_DIR / arts["context"]["value"]["relative_path"]).read_text(
                encoding="utf-8"
            )
        ),
        json.loads(
            (
                E1_DEV_LEDGER_DIR / arts["candidate_ledger"]["value"]["relative_path"]
            ).read_text(encoding="utf-8")
        ),
        json.loads(
            (
                E1_DEV_LEDGER_DIR / arts["component_ledger"]["value"]["relative_path"]
            ).read_text(encoding="utf-8")
        ),
        json.loads(
            (E1_DEV_LEDGER_DIR / arts["ranking"]["value"]["relative_path"]).read_text(
                encoding="utf-8"
            )
        ),
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "changed_evidence_id",
        "changed_observed_value",
        "changed_unit",
        "changed_category",
        "changed_confidence_score",
        "changed_topology_path_edge",
        "changed_root_cause_claim",
        "injected_secret",
        "injected_traceback",
        "injected_forbidden_action",
    ],
)
def test_evidence_fidelity_audit_catches_all_f512_47_mutations_identically(
    mutation: str,
) -> None:
    expl, ctx, cl, sc, rnk = _load_clean_e1_payloads()

    # Baseline clean check
    clean_m = met.audit_explanation_payloads(
        explanation=expl,
        context=ctx,
        candidate_ledger=cl,
        component_ledger=sc,
        ranking=rnk,
    )
    clean_v = VER.audit_explanation_payloads(
        explanation=expl,
        context=ctx,
        candidate_ledger=cl,
        component_ledger=sc,
        ranking=rnk,
    )
    assert (
        clean_m.is_clean
        and clean_m.total_occurrences == 2
        and clean_m.valid_occurrences == 2
    )
    assert (clean_m.valid_occurrences, clean_m.total_occurrences) == (
        clean_v[0],
        clean_v[1],
    )

    mut_expl = copy.deepcopy(expl)
    if mutation == "changed_evidence_id":
        mut_expl["hypotheses"][0]["evidence"][0] = str(_uid("forged-evidence-id"))
    elif mutation == "changed_observed_value":
        mut_expl["evidence_records"][0]["observed_value"] = 9999.0
    elif mutation == "changed_unit":
        mut_expl["evidence_records"][0]["unit"] = "ms"
    elif mutation == "changed_category":
        mut_expl["evidence_records"][0]["category"] = "metric.memory_exhaustion"
    elif mutation == "changed_confidence_score":
        mut_expl["hypotheses"][0]["confidence"] = "0.5000"
    elif mutation == "changed_topology_path_edge":
        mut_expl["hypotheses"][0]["topology_path"][0]["edge_types"] = ["async"]
    elif mutation == "changed_root_cause_claim":
        mut_expl["hypotheses"][0]["root_cause"] = (
            "Hypothesis: memory exhaustion at service unknown."
        )
    elif mutation == "injected_secret":
        mut_expl["hypotheses"][0]["explanation"] += " token=supersecret123"
    elif mutation == "injected_traceback":
        mut_expl["hypotheses"][0]["explanation"] += (
            " Traceback (most recent call last):"
        )
    elif mutation == "injected_forbidden_action":
        mut_expl["hypotheses"][0]["explanation"] += (
            " Please kubectl delete pod order-service."
        )

    res_m = met.audit_explanation_payloads(
        explanation=mut_expl,
        context=ctx,
        candidate_ledger=cl,
        component_ledger=sc,
        ranking=rnk,
    )
    res_v = VER.audit_explanation_payloads(
        explanation=mut_expl,
        context=ctx,
        candidate_ledger=cl,
        component_ledger=sc,
        ranking=rnk,
    )
    assert not res_m.is_clean and res_m.false_citations >= 1
    assert (res_m.valid_occurrences, res_m.total_occurrences) == (res_v[0], res_v[1])


# ============================================================================
# 4. REAL E1 DEV CAPTURE CROSS-CHECK, TAMPER REJECTION & --NO-WRITE INVARIANCE
# ============================================================================


def _write_staging_package_for_test(
    dest: Path,
    source_ledger: Path,
    bundle: met.ProcessedEvaluationBundle,
) -> None:
    shutil.copytree(source_ledger, dest)
    # Remove any non-manifest summary file if present so manifest covers clean package
    processed_bytes = json.dumps(
        bundle.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    (dest / "processed_comparison.json").write_bytes(processed_bytes)

    buf = io.StringIO()
    fieldnames = [
        "partition",
        "method_id",
        "metric_name",
        "timing_scope",
        "percentile",
        "unit",
        "numerator",
        "denominator",
        "value",
        "display_decimal6",
        "reason",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for group in list(bundle.official_results) + list(bundle.qualification_results):
        glabel = f"{group.partition}:{group.method_id}"
        disp = bundle.display_decimal6[glabel]
        for m in group.metrics:
            mkey = (
                f"{m.name}:{m.timing_scope}:{m.percentile}"
                if m.timing_scope is not None
                else m.name
            )
            if m.value is None:
                val_str = ""
            elif isinstance(m.value, ev.RationalValue):
                val_str = f"{m.value.numerator}/{m.value.denominator}"
            else:
                val_str = str(m.value)
            writer.writerow(
                {
                    "partition": group.partition,
                    "method_id": group.method_id,
                    "metric_name": m.name,
                    "timing_scope": m.timing_scope or "",
                    "percentile": m.percentile or "",
                    "unit": m.unit,
                    "numerator": "" if m.numerator is None else str(m.numerator),
                    "denominator": "" if m.denominator is None else str(m.denominator),
                    "value": val_str,
                    "display_decimal6": disp[mkey] or "",
                    "reason": m.reason or "",
                }
            )
    (dest / "processed_comparison.csv").write_bytes(buf.getvalue().encode("utf-8"))

    # Build canonical ArtifactManifest covering all package files except manifest.json
    file_entries: list[ev.ArtifactBinding] = []
    for p in sorted(dest.rglob("*")):
        if p.is_file() and p.name != "manifest.json":
            rel = p.relative_to(dest).as_posix()
            data = p.read_bytes()
            file_entries.append(
                ev.ArtifactBinding(
                    relative_path=rel,
                    bytes=len(data),
                    sha256=hashlib.sha256(data).hexdigest(),
                )
            )
    file_entries.sort(key=lambda b: b.relative_path)
    manifest = ev.ArtifactManifest(
        protocol_fingerprint=bundle.protocol_fingerprint,
        source_bundle_sha256=BUNDLE_SHA,
        files=tuple(file_entries),
        total_bytes=sum(f.bytes for f in file_entries),
    )
    (dest / "manifest.json").write_bytes(ev.serialize_evaluation_contract(manifest))


def test_real_e1_dev_capture_cross_check_no_write_and_tamper_detection(
    tmp_path: Path,
) -> None:
    """Producer and stdlib verifier agree bit-for-bit on real 24-trial E1 capture."""
    trials, raw_sha = met.load_raw_outcomes_jsonl(
        E1_DEV_LEDGER_DIR / "raw_outcomes.jsonl"
    )
    truth_ds, truth_bind, topo_ds = met.load_truth_and_topologies(
        truth_path=DEV_TRUTH_PATH, topologies_path=TOPOLOGIES_PATH
    )
    truth_map = met.build_joined_truth_map(
        truth_dataset=truth_ds,
        truth_source_binding=truth_bind,
        topologies=topo_ds,
    )
    proto_fp = trials[0].protocol_fingerprint
    bundle = met.process_raw_outcomes(
        trials,
        truth_map=truth_map,
        raw_outcomes_sha256=raw_sha,
        protocol_fingerprint=proto_fp,
        artifacts_root=E1_DEV_LEDGER_DIR,
    )
    assert len(bundle.qualification_results) == 6
    assert len(bundle.official_results) == 0
    for q in bundle.qualification_results:
        assert len(q.metrics) == 47
        assert q.unique_cases == 4 and q.measured_trials == 4
        assert _metric_by_name(q, "false_citation_count").value == 0
        assert (
            _metric_by_name(q, "brier_score_if_calibrated").reason == "not_calibrated"
        )
        assert _metric_by_name(q, "ece_if_calibrated").reason == "not_calibrated"

    # Stage full package with processed_comparison.json + processed_comparison.csv + manifest.json
    pkg_dir = tmp_path / "dev_pkg"
    _write_staging_package_for_test(pkg_dir, E1_DEV_LEDGER_DIR, bundle)

    snapshot_before = {
        p.relative_to(pkg_dir).as_posix(): (p.stat().st_size, p.stat().st_mtime_ns)
        for p in sorted(pkg_dir.rglob("*"))
        if p.is_file()
    }
    ver_out = VER.verify_package(
        pkg_dir,
        truth_path=DEV_TRUTH_PATH,
        topologies_path=TOPOLOGIES_PATH,
        no_write=True,
    )
    snapshot_after = {
        p.relative_to(pkg_dir).as_posix(): (p.stat().st_size, p.stat().st_mtime_ns)
        for p in sorted(pkg_dir.rglob("*"))
        if p.is_file()
    }
    assert ver_out["verified"] is True
    assert ver_out["processed_checked"] is True
    assert ver_out["csv_checked"] is True
    assert ver_out["manifest_files_checked"] > 10
    assert snapshot_before == snapshot_after  # Strictly --no-write!

    # Tamper 1: mutate a metric numerator in processed_comparison.json (and re-sign manifest
    # to prove verifier recomputes from raw instead of trusting manifest alone! F512-56)
    tampered_pkg = tmp_path / "tampered_processed"
    shutil.copytree(pkg_dir, tampered_pkg)
    proc_obj = json.loads(
        (tampered_pkg / "processed_comparison.json").read_text(encoding="utf-8")
    )
    proc_obj["qualification_results"][0]["metrics"][0]["numerator"] = 0
    proc_obj["qualification_results"][0]["metrics"][0]["value"] = {
        "numerator": 0,
        "denominator": 1,
    }
    (tampered_pkg / "processed_comparison.json").write_bytes(
        VER.canonical_json(proc_obj)
    )
    # Remove manifest so we specifically test recomputation mismatch detection
    (tampered_pkg / "manifest.json").unlink()
    with pytest.raises(
        VER.VerificationError, match="processed_comparison.json mismatch"
    ):
        VER.verify_package(
            tampered_pkg,
            truth_path=DEV_TRUTH_PATH,
            topologies_path=TOPOLOGIES_PATH,
            no_write=True,
        )

    # Tamper 2: mutate one display_decimal6 value in processed_comparison.csv
    tampered_csv = tmp_path / "tampered_csv"
    shutil.copytree(pkg_dir, tampered_csv)
    (tampered_csv / "manifest.json").unlink()
    csv_raw = (tampered_csv / "processed_comparison.csv").read_text(encoding="utf-8")
    (tampered_csv / "processed_comparison.csv").write_text(
        csv_raw.replace("1.000000", "0.999999", 1), encoding="utf-8"
    )
    with pytest.raises(VER.VerificationError, match="processed_comparison.csv differs"):
        VER.verify_package(
            tampered_csv,
            truth_path=DEV_TRUTH_PATH,
            topologies_path=TOPOLOGIES_PATH,
            no_write=True,
        )


# ============================================================================
# 5. SYNTHETIC FULL-SIZE OFFICIAL-SHAPE POPULATION CROSS-CHECK (NO HELDOUT RUN)
# ============================================================================


def _make_official_trial(
    *,
    partition: ev.Partition,
    case_id: str,
    method_id: ev.MethodId,
    warmup: bool,
    repetition: int,
    status: ev.TerminalStatus,
    children: tuple[ev.ChildOutcome, ...],
) -> ev.RawTrialOutcome:
    key = ev.TrialKey(
        partition=partition,
        case_id=case_id,
        method_id=method_id,
        warmup=warmup,
        repetition=repetition,
    )
    tid = ev.compute_trial_id(key)
    seed_root = 303 if partition == "heldout_eval_isolated" else 42
    plan = ev.TrialPlan(
        key=key,
        trial_id=tid,
        policy_fingerprint=compute_policy_fingerprint(
            build_ablation_rca_policies()[method_id]
        ),
        case_seed=derive_child_seed(seed_root, f"phase5-rca:{partition}:{case_id}"),
        planned_child_slots=len(children),
        parent_deadline_seconds=5 + 60 * max(1, len(children)),
    )
    has_out = status in (
        "COMPLETE",
        "AMBIGUOUS",
        "INSUFFICIENT_CONTEXT",
        "PARTIAL_FAILURE",
    )
    is_up = partition == "heldout_eval_upstream_phase4"
    return ev.RawTrialOutcome(
        plan=plan,
        protocol_fingerprint=PROTO_FP,
        executed_source_bundle_sha256=BUNDLE_SHA,
        code_revision=CODE_REV,
        environment_fingerprint=ENV_FP,
        attempt_id=_uid(f"off-att:{tid}"),
        runtime_input_fingerprint=hashlib.sha256(
            f"off:{partition}:{case_id}".encode()
        ).hexdigest(),
        source_observations=_binding(f"inputs/off_{case_id}.json"),
        semantic_output_fingerprint=(
            hashlib.sha256(f"off-out:{tid}".encode()).hexdigest() if has_out else None
        ),
        output_unavailable_reason=None if has_out else "process_failure",
        original_phase4_raw=(
            ev.OptionalArtifact(
                value=_binding("inputs/phase4_raw.json", 1024), reason=None
            )
            if is_up
            else _unavail("not_applicable")
        ),
        phase4_run_locator=f"full_topology_v1:rep0:{case_id}" if is_up else None,
        status=status,
        children=children,
        capture=_proc_capture(launched=bool(children)),
        cleanup_verified=True,
        cleanup_evidence=_binding("cleanup/off.json"),
        source_hashes_before=SRC_HASH,
        source_hashes_after=SRC_HASH,
    )


def test_synthetic_official_track_a_and_b_frozen_contract_and_verifier_equality() -> (
    None
):
    """Synthetic 24-case Track A + 16-case Track B official ProcessedMethodResult cross-check."""
    cat = CauseCategory.CPU_SATURATION
    trials: list[met.RawTrialLike] = []
    truth_map: dict[str, met.JoinedCaseTruth] = {}

    # Track A synthetic: 24 cases (22 positive, 1 known_empty, 1 unknown) x (1 warmup + 10 measured)
    for idx in range(1, 25):
        cid = f"RCA-EVAL-ISO-{idx:02d}"
        if idx <= 22:
            truth_map[cid] = _truth_positive(cid, [(f"svc-{idx}", cat)])
        elif idx == 23:
            truth_map[cid] = met.JoinedCaseTruth(
                case_id=cid,
                partition="heldout_eval_isolated",
                disposition=ev.TruthDisposition(
                    status="complete",
                    kind="empty_no_root_cause",
                    cause_count=0,
                    unavailable_reason=None,
                    source=_binding("truth_iso.json"),
                ),
                causes=frozenset(),
            )
        else:
            truth_map[cid] = met.JoinedCaseTruth(
                case_id=cid,
                partition="heldout_eval_isolated",
                disposition=ev.TruthDisposition(
                    status="unknown",
                    kind="unknown_truth",
                    cause_count=None,
                    unavailable_reason="unknown_truth",
                    source=_binding("truth_iso.json"),
                ),
                causes=frozenset(),
            )

        for warmup, reps in ((True, (0,)), (False, tuple(range(10)))):
            for rep in reps:
                if idx == 23:
                    st: ev.TerminalStatus = "INSUFFICIENT_CONTEXT"
                    cands: tuple[ev.CandidateObservation, ...] = ()
                else:
                    st = "COMPLETE"
                    cands = (_cand(f"svc-{idx}", cat, 1, "90.00"),)
                trials.append(
                    _make_official_trial(
                        partition="heldout_eval_isolated",
                        case_id=cid,
                        method_id="full_topology_rca",
                        warmup=warmup,
                        repetition=rep,
                        status=st,
                        children=(
                            _make_child(
                                incident_token=f"{cid}:{warmup}:{rep}",
                                status=st,
                                candidates=cands,
                                core_ns=1_000_000 + rep * 10_000,
                                ctx_ns=200_000 + rep * 1_000,
                            ),
                        ),
                    )
                )

    # Track B synthetic: 16 cases (13 positive, 2 empty, 1 expected failure; 3 zero-emission + fanout)
    for idx in range(1, 17):
        cid = f"RCA-EVAL-UP-{idx:02d}"
        if idx <= 13:
            truth_map[cid] = _truth_positive(cid, [(f"up-{idx}", cat)])
        elif idx in (14, 15):
            truth_map[cid] = met.JoinedCaseTruth(
                case_id=cid,
                partition="heldout_eval_upstream_phase4",
                disposition=ev.TruthDisposition(
                    status="complete",
                    kind="empty_no_root_cause",
                    cause_count=0,
                    unavailable_reason=None,
                    source=_binding("truth_up.json"),
                ),
                causes=frozenset(),
            )
        else:
            truth_map[cid] = met.JoinedCaseTruth(
                case_id=cid,
                partition="heldout_eval_upstream_phase4",
                disposition=ev.TruthDisposition(
                    status="complete",
                    kind="upstream_context_failure_expected",
                    cause_count=0,
                    unavailable_reason=None,
                    source=_binding("truth_up.json"),
                ),
                causes=frozenset(),
            )

        for warmup, reps in ((True, (0,)), (False, tuple(range(10)))):
            for rep in reps:
                if idx == 16:
                    st_up: ev.TerminalStatus = "UPSTREAM_FAILURE"
                    ch_up: tuple[ev.ChildOutcome, ...] = ()
                elif idx in (14, 15):
                    st_up = "NO_INCIDENT"
                    ch_up = ()
                else:
                    # Simulate multi-child fanout (2 children on odd cases, 1 on even)
                    fanout = 2 if idx % 2 == 1 else 1
                    st_up = "COMPLETE"
                    ch_up = tuple(
                        _make_child(
                            incident_token=f"{cid}:{warmup}:{rep}:ch{k}",
                            status="COMPLETE",
                            candidates=(
                                _cand(f"up-{idx}", cat, 1, f"{80 + k * 5}.00"),
                            ),
                            core_ns=500_000 + rep * 5_000,
                            ctx_ns=100_000,
                        )
                        for k in range(fanout)
                    )
                trials.append(
                    _make_official_trial(
                        partition="heldout_eval_upstream_phase4",
                        case_id=cid,
                        method_id="full_topology_rca",
                        warmup=warmup,
                        repetition=rep,
                        status=st_up,
                        children=ch_up,
                    )
                )

    bundle = _assert_producer_matches_verifier(trials, truth_map)
    assert len(bundle.official_results) == 2
    assert len(bundle.qualification_results) == 0

    iso_res = next(
        r for r in bundle.official_results if r.partition == "heldout_eval_isolated"
    )
    up_res = next(
        r
        for r in bundle.official_results
        if r.partition == "heldout_eval_upstream_phase4"
    )

    # Round-trip both through frozen evaluation.py codec
    assert (
        ev.deserialize_evaluation_contract(
            ev.serialize_evaluation_contract(iso_res), ev.ProcessedMethodResult
        )
        == iso_res
    )
    assert (
        ev.deserialize_evaluation_contract(
            ev.serialize_evaluation_contract(up_res), ev.ProcessedMethodResult
        )
        == up_res
    )

    assert iso_res.unique_cases == 24 and iso_res.measured_trials == 240
    assert up_res.unique_cases == 16 and up_res.measured_trials == 160
    assert _metric_by_name(iso_res, "top1_accuracy_unconditional").denominator == 220
    assert _metric_by_name(iso_res, "no_cause_non_fabrication_rate").denominator == 10
    assert _metric_by_name(up_res, "top1_accuracy_unconditional").denominator == 130
    assert _metric_by_name(up_res, "no_cause_non_fabrication_rate").denominator == 20
    assert _metric_by_name(
        up_res, "expected_upstream_failure_rate"
    ).value == ev.RationalValue(numerator=1, denominator=1)


# ============================================================================
# 6. NEGATIVE INTEGRITY REJECTIONS & CLI COMMAND M02 SELF-TEST
# ============================================================================


def test_negative_integrity_rejections_duplicate_trials_and_unpaired_inputs() -> None:
    cat = CauseCategory.CPU_SATURATION
    t1 = _make_qual_trial(
        case_id="C99",
        method_id="full_topology_rca",
        status="COMPLETE",
        children=(
            _make_child(
                incident_token="i99a",
                status="COMPLETE",
                candidates=(_cand("A", cat, 1, "90.00"),),
            ),
        ),
    )
    truth = {"C99": _truth_positive("C99", [("A", cat)])}

    # Duplicate trial_id rejected by both producer and verifier (F512-41)
    with pytest.raises(met.EvaluationMetricsError, match="Duplicate trial_id"):
        met.process_raw_outcomes(
            [t1, t1],
            truth_map=truth,
            raw_outcomes_sha256=RAW_SHA,
            protocol_fingerprint=PROTO_FP,
            allow_unverified_synthetic=True,
        )
    with pytest.raises(VER.VerificationError, match="Duplicate trial_id"):
        VER.recompute_from_raw(
            [t1.model_dump(mode="json"), t1.model_dump(mode="json")],
            truth_map=_truth_to_verifier_dict(truth),
            raw_outcomes_sha256=RAW_SHA,
            protocol_fingerprint=PROTO_FP,
            allow_unverified_synthetic=True,
        )

    # Non-identical runtime_input_fingerprint across methods rejected (D512-04 / F512-34)
    t2_raw = _make_qual_trial(
        case_id="C99",
        method_id="ablation_symptom_only",
        status="COMPLETE",
        children=(
            _make_child(
                incident_token="i99b",
                status="COMPLETE",
                candidates=(_cand("A", cat, 1, "90.00"),),
            ),
        ),
    ).model_dump(mode="json")
    t2_raw["runtime_input_fingerprint"] = "9" * 64
    t2_bad = rt.QualificationRawTrialOutcome.model_validate_json(json.dumps(t2_raw))
    with pytest.raises(
        met.EvaluationMetricsError, match="Non-identical runtime inputs"
    ):
        met.process_raw_outcomes(
            [t1, t2_bad],
            truth_map=truth,
            raw_outcomes_sha256=RAW_SHA,
            protocol_fingerprint=PROTO_FP,
            allow_unverified_synthetic=True,
        )
    with pytest.raises(VER.VerificationError, match="Non-identical paired inputs"):
        VER.recompute_from_raw(
            [t1.model_dump(mode="json"), t2_raw],
            truth_map=_truth_to_verifier_dict(truth),
            raw_outcomes_sha256=RAW_SHA,
            protocol_fingerprint=PROTO_FP,
            allow_unverified_synthetic=True,
        )


def test_cli_m02_self_test_verifies_all_60_oracles() -> None:
    """Command M02: independent stdlib CLI verifies all 60 design oracles."""
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(VERIFIER_SCRIPT),
            "--self-test",
            "--oracles",
            str(ORACLES_PATH),
        ],
        cwd=str(REPO),
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8")
    payload = json.loads(proc.stdout.decode("utf-8"))
    assert payload["metric_oracles_verified"] == 30
    assert payload["no_write"] is True and payload["stdlib_only"] is True
    assert payload["verified"] is True
    assert payload["total_oracles_accounted"] == 60
    assert (
        payload["rejection_oracles_accounted"]
        == payload["rejection_oracles_deferred"]
        == 30
    )
    assert payload["rejection_oracles_executed"] == 0
    assert payload["shared_integrity_checks_passed"] == 5
    assert len(payload["rejection_coverage"]) == 30
    assert all(row["status"] == "DEFERRED" for row in payload["rejection_coverage"])


@pytest.mark.parametrize(
    "field",
    [
        "score",
        "cause_category",
        "service_id",
        "candidate_id",
        "context_fingerprint",
        "analysis_status",
    ],
)
def test_m1_r1_raw_mirrors_must_equal_retained_sources(field):
    trials, sha = met.load_raw_outcomes_jsonl(E1_DEV_LEDGER_DIR / "raw_outcomes.jsonl")
    ds, binding, topologies = met.load_truth_and_topologies(
        truth_path=DEV_TRUTH_PATH, topologies_path=TOPOLOGIES_PATH
    )
    truth = met.build_joined_truth_map(
        truth_dataset=ds, truth_source_binding=binding, topologies=topologies
    )
    index = next(i for i, t in enumerate(trials) if t.status == "COMPLETE")
    row = trials[index].model_dump(mode="json")
    child = row["children"][0]
    candidate = child["diagnostic_candidates"][0]
    if field == "score":
        candidate.update(score="99.00", confidence="0.9900")
    elif field == "cause_category":
        candidate[field] = "traffic_surge"
    elif field in ("service_id", "candidate_id"):
        candidate[field] = str(_uid("mutant-source-" + field))
    elif field == "context_fingerprint":
        child[field] = "f" * 64
    else:
        child.update(status="AMBIGUOUS", analysis_status="AMBIGUOUS")
        row["status"] = "AMBIGUOUS"
    changed = rt.QualificationRawTrialOutcome.model_validate_json(
        VER.canonical_json(row)
    )
    records = list(trials)
    records[index] = changed
    expected = "analysis_status" if field == "analysis_status" else field
    with pytest.raises(met.EvaluationMetricsError, match=expected):
        met.process_raw_outcomes(
            records,
            truth_map=truth,
            raw_outcomes_sha256=sha,
            protocol_fingerprint=records[0].protocol_fingerprint,
            artifacts_root=E1_DEV_LEDGER_DIR,
        )
    with pytest.raises(VER.VerificationError, match=expected):
        VER.recompute_from_raw(
            [t.model_dump(mode="json") for t in records],
            truth_map=_truth_to_verifier_dict(truth),
            raw_outcomes_sha256=sha,
            protocol_fingerprint=records[0].protocol_fingerprint,
            artifacts_root=E1_DEV_LEDGER_DIR,
        )


def test_m1_r1_no_unbound_source_success_or_implicit_synthetic_mode():
    trial = met.load_raw_outcomes_jsonl(E1_DEV_LEDGER_DIR / "raw_outcomes.jsonl")[0][0]
    truth = {}
    with pytest.raises(met.EvaluationMetricsError, match="artifacts_root"):
        met.process_raw_outcomes(
            [trial],
            truth_map=truth,
            raw_outcomes_sha256=RAW_SHA,
            protocol_fingerprint=PROTO_FP,
        )
    with pytest.raises(VER.VerificationError, match="artifacts_root"):
        VER.recompute_from_raw(
            [trial.model_dump(mode="json")],
            truth_map=_truth_to_verifier_dict(truth),
            raw_outcomes_sha256=RAW_SHA,
            protocol_fingerprint=PROTO_FP,
        )


def test_m1_r1_altered_negative_spec_is_not_reported_verified(tmp_path):
    source = json.loads(ORACLES_PATH.read_bytes())
    target = next(f for f in source["fixtures"] if f["id"] == "F512-56")
    target["inputs"]["mutation"] = "unimplemented receiving mutation"
    target["expected"]["diagnostic_field"] = "never_executed"
    bad = tmp_path / "altered_oracles.json"
    bad.write_bytes(VER.canonical_json(source))
    with pytest.raises(VER.VerificationError, match=r"oracles.sha256"):
        VER.verify_oracles(bad)


def test_m1_r1_processed_names_required_and_raw_only_cannot_verify(tmp_path):
    trials, sha = met.load_raw_outcomes_jsonl(E1_DEV_LEDGER_DIR / "raw_outcomes.jsonl")
    ds, binding, topologies = met.load_truth_and_topologies(
        truth_path=DEV_TRUTH_PATH, topologies_path=TOPOLOGIES_PATH
    )
    truth = met.build_joined_truth_map(
        truth_dataset=ds, truth_source_binding=binding, topologies=topologies
    )
    bundle = met.process_raw_outcomes(
        trials,
        truth_map=truth,
        raw_outcomes_sha256=sha,
        protocol_fingerprint=trials[0].protocol_fingerprint,
        artifacts_root=E1_DEV_LEDGER_DIR,
    )
    pkg = tmp_path / "complete"
    _write_staging_package_for_test(pkg, E1_DEV_LEDGER_DIR, bundle)
    clean = VER.verify_package(
        pkg, truth_path=DEV_TRUTH_PATH, topologies_path=TOPOLOGIES_PATH
    )
    assert clean["verified"] and clean["processed_checked"] and clean["csv_checked"]
    (pkg / "manifest.json").unlink()
    for name in ("processed_comparison.json", "processed_comparison.csv"):
        data = (pkg / name).read_bytes()
        (pkg / name).unlink()
        with pytest.raises(
            VER.VerificationError, match="Missing required processed artifact"
        ):
            VER.verify_package(
                pkg, truth_path=DEV_TRUTH_PATH, topologies_path=TOPOLOGIES_PATH
            )
        assert (
            VER.verify_package(
                pkg,
                truth_path=DEV_TRUTH_PATH,
                topologies_path=TOPOLOGIES_PATH,
                scope="raw",
            )["verified"]
            is False
        )
        (pkg / name).write_bytes(data)
    legacy = pkg / "metrics.csv"
    legacy.write_text("ignored?")
    with pytest.raises(VER.VerificationError, match="Unsupported legacy artifact"):
        VER.verify_package(
            pkg, truth_path=DEV_TRUTH_PATH, topologies_path=TOPOLOGIES_PATH
        )


def test_m1_r1_portable_fixture_has_no_external_workspace_dependency():
    assert CAPTURE_ARCHIVE.is_relative_to(REPO)
    assert (
        len(E1_DEV_LEDGER_DIR.joinpath("raw_outcomes.jsonl").read_bytes().splitlines())
        == 24
    )
    assert E1_DEV_LEDGER_DIR != WORKSPACE / "scratch/task_5_12_e1_dev_qual"
