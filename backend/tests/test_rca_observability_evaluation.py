"""Task 5.13-E1 evaluation-path operational evidence and stage/failure ledger tests.

Development-only qualification checks covering all A1-R1 E1 operations and fixtures:
- Primary E1 owners: evaluation.trial, evaluation.worker_attempt, evaluation.reduce,
  evaluation.verify;
- Alternate E1 child offline owners (EVALUATION_CHILD_OFFLINE): context.assembly,
  candidate.generate, score.compute, ranking.decide, explanation.build,
  explanation.validate, result.bind (plus shared context.admission and
  input.validate_handoff emitted once each);
- Fixtures F513-26, F513-27, F513-28, F513-29;
- Stage/failure ledger across successful, partial, failed, timed-out, unlaunched,
  and censored trials with parent/child/attempt and source identities;
- Preservation of Task 5.12 raw captures, native timing scopes, metrics, denominators,
  and immutable official package.

No held-out benchmark execution or tuning occurs here.
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import sys
from typing import Any, cast
import zipfile

import pytest

from app.rca import evaluation as ev
from app.rca import evaluation_artifacts as art
from app.rca import evaluation_metrics as em
from app.rca import evaluation_runtime as rt
from app.rca.config import build_ablation_rca_policies, compute_policy_fingerprint
from app.rca.observability import RCAObserver, build_evaluation_stage_ledger
from app.rca.observability_contracts import RCAObserverConfig, default_observer_config
from app.simulator.workload.deterministic import derive_child_seed

REPO = Path(__file__).resolve().parents[2]
WORKSPACE = REPO.parent
BACKEND = REPO / "backend"
RUNNER_SCRIPT = REPO / "scripts/run_phase5_rca_evaluation.py"
DEV_CAPTURE_ARCHIVE = BACKEND / "tests/fixtures/rca_evaluation_dev_capture.zip"
TASK_5_12_OFFICIAL_MANIFEST_SHA256 = (
    "41a62b3ee703e3cd052ad9abcbe534dd0dc4b8b92a37e44626f174cb0343d2d2"
)


def _enabled_config() -> RCAObserverConfig:
    return default_observer_config().model_copy(update={"enabled": True})


def _worker_cmd() -> tuple[str, ...]:
    return (sys.executable, "-B", str(RUNNER_SCRIPT), "--worker")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _load_one_dev_case(
    method_id: ev.MethodId = "full_topology_rca",
    *,
    parent_deadline_seconds: int = 65,
) -> tuple[str, rt.QualificationTrialPlan, rt.PreparedCaseInputs]:
    _protocol, protocol_fp, prepared_map = rt.load_development_qualification_inputs(
        REPO
    )
    first_case_id = sorted(prepared_map.keys())[0]
    plans = rt.build_development_trial_plans(
        case_ids=(first_case_id,),
        method_ids=(method_id,),
        warmups=0,
        measured=1,
        parent_deadline_seconds=parent_deadline_seconds,
    )
    return protocol_fp, plans[0], prepared_map[first_case_id]


def _make_zero_emission_case(
    prepared: rt.PreparedCaseInputs,
    *,
    case_id: str,
    upstream_terminal_status: str,
    method_id: ev.MethodId = "full_topology_rca",
) -> tuple[rt.QualificationTrialPlan, rt.PreparedCaseInputs]:
    policies = build_ablation_rca_policies()
    pfp = compute_policy_fingerprint(policies[method_id])
    key = rt.QualificationTrialKey(
        partition="qualification_fault_controls",
        case_id=case_id,
        method_id=method_id,
        warmup=False,
        repetition=0,
    )
    plan = rt.QualificationTrialPlan(
        key=key,
        trial_id=rt.compute_qualification_trial_id(key),
        policy_fingerprint=pfp,
        case_seed=derive_child_seed(101, f"phase5-rca:development:{case_id}"),
        planned_child_slots=0,
        parent_deadline_seconds=65,
    )
    zero_prepared = rt.PreparedCaseInputs(
        case_id=case_id,
        track="upstream_phase4",
        runtime_case=prepared.runtime_case.model_copy(
            update={"case_id": case_id, "track": "upstream_phase4"}
        ),
        topology=prepared.topology,
        incident_slots=(),
        upstream_terminal_status=cast(Any, upstream_terminal_status),
    )
    return plan, zero_prepared


def _make_two_slot_case(
    prepared: rt.PreparedCaseInputs,
    *,
    case_id: str = "RCA-DEV-PARTIAL-01",
    method_id: ev.MethodId = "full_topology_rca",
    parent_deadline_seconds: int = 65,
) -> tuple[rt.QualificationTrialPlan, rt.PreparedCaseInputs]:
    policies = build_ablation_rca_policies()
    pfp = compute_policy_fingerprint(policies[method_id])
    key = rt.QualificationTrialKey(
        partition="qualification_fault_controls",
        case_id=case_id,
        method_id=method_id,
        warmup=False,
        repetition=0,
    )
    plan = rt.QualificationTrialPlan(
        key=key,
        trial_id=rt.compute_qualification_trial_id(key),
        policy_fingerprint=pfp,
        case_seed=derive_child_seed(101, f"phase5-rca:development:{case_id}"),
        planned_child_slots=2,
        parent_deadline_seconds=parent_deadline_seconds,
    )
    slot0 = prepared.incident_slots[0]
    alt_case = prepared.runtime_case.model_copy(
        update={
            "case_id": f"{case_id}-slot1",
            "incident_last_seen_offset_seconds": (
                prepared.runtime_case.incident_last_seen_offset_seconds + 1
            ),
        }
    )
    slot1_raw = rt.build_isolated_handoff(alt_case, prepared.topology)
    slot1 = rt.PreparedIncidentSlot(
        slot_index=1,
        incident_id=slot1_raw.incident_id,
        incident_revision=slot1_raw.incident_revision,
        revision_fingerprint=slot1_raw.revision_fingerprint,
        membership_fingerprint=slot1_raw.membership_fingerprint,
        handoff_fingerprint=slot1_raw.handoff_fingerprint,
        tenant_id=slot1_raw.tenant_id,
        environment=slot1_raw.environment,
        topology_captured_at=slot1_raw.topology_captured_at,
        topology_provider=slot1_raw.topology_provider,
        blast_policy=slot1_raw.blast_policy,
        raw_handoff=slot1_raw.raw_handoff,
    )
    two_prepared = rt.PreparedCaseInputs(
        case_id=case_id,
        track="upstream_phase4",
        runtime_case=prepared.runtime_case.model_copy(
            update={"case_id": case_id, "track": "upstream_phase4"}
        ),
        topology=prepared.topology,
        incident_slots=(slot0, slot1),
        upstream_terminal_status="SUCCESS",
    )
    return plan, two_prepared


def _extract_dev_capture(target: Path) -> tuple[Path, list[dict[str, Any]]]:
    capture = target / "capture"
    capture.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(DEV_CAPTURE_ARCHIVE.read_bytes())) as zf:
        manifest = json.loads(zf.read("capture_manifest.json"))
        for row in manifest["files"]:
            content = zf.read(row["relative_path"])
            out = capture / row["relative_path"]
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(content)
    rows = [
        json.loads(line)
        for line in (capture / "raw_outcomes.jsonl").read_bytes().splitlines()
        if line.strip()
    ]
    return capture, rows


def _nonzero_counts(snap: Any) -> dict[str, int]:
    return {k: v for k, v in snap.admitted_counts.items() if v > 0}


def test_f513_26_evaluation_one_child_exact_cardinality_and_routes(
    tmp_path: Path,
) -> None:
    """F513-26: one real development child matches exact A1-R1 counts, routes, and no-op parity."""
    protocol_fp, plan, prepared = _load_one_dev_case()

    # Arm 1: observer absent
    ledger_none = rt.RawCaptureLedger(tmp_path / "arm_none")
    out_none = rt.run_evaluation_trial(
        plan=plan,
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger_none,
        worker_command=_worker_cmd(),
        worker_cwd=BACKEND,
    )

    # Arm 2: observer disabled
    obs_disabled = RCAObserver(default_observer_config())
    ledger_dis = rt.RawCaptureLedger(tmp_path / "arm_disabled")
    out_dis = rt.run_evaluation_trial(
        plan=plan,
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger_dis,
        worker_command=_worker_cmd(),
        worker_cwd=BACKEND,
        observer=obs_disabled,
    )
    snap_dis = obs_disabled.snapshot().value
    obs_disabled.close(remaining_seconds=0.1)
    assert snap_dis is not None
    assert snap_dis.cardinality_status == "DISABLED"
    assert snap_dis.operations == ()
    assert obs_disabled.child_snapshots() == ()

    # Arm 3: observer enabled healthy
    obs_healthy = RCAObserver(_enabled_config())
    ledger_ok = rt.RawCaptureLedger(tmp_path / "arm_healthy")
    out_ok = rt.run_evaluation_trial(
        plan=plan,
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger_ok,
        worker_command=_worker_cmd(),
        worker_cwd=BACKEND,
        observer=obs_healthy,
    )
    snap_ok = obs_healthy.snapshot().value
    child_snaps_ok = obs_healthy.child_snapshots()
    obs_healthy.close(remaining_seconds=0.1)

    # Arm 4: observer enabled with failing sync sink
    def _failing_sink(_payload: bytes) -> None:
        raise RuntimeError("injected sync sink failure")

    obs_fail = RCAObserver(_enabled_config(), sync_sink=_failing_sink)
    ledger_fail = rt.RawCaptureLedger(tmp_path / "arm_failing_sink")
    out_fail = rt.run_evaluation_trial(
        plan=plan,
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger_fail,
        worker_command=_worker_cmd(),
        worker_cwd=BACKEND,
        observer=obs_fail,
    )
    obs_fail.close(remaining_seconds=0.25)
    snap_fail = obs_fail.snapshot().value
    child_snaps_fail = obs_fail.child_snapshots()

    # Exact semantic & wire parity across all 4 arms (no instrumentation leakage into worker input/output).
    for variant in (out_dis, out_ok, out_fail):
        assert variant.status == out_none.status == "COMPLETE"
        assert variant.runtime_input_fingerprint == out_none.runtime_input_fingerprint
        assert variant.source_observations.sha256 == out_none.source_observations.sha256
        assert (
            variant.semantic_output_fingerprint == out_none.semantic_output_fingerprint
        )
        assert len(variant.children) == 1
        c_ref = out_none.children[0]
        c_var = variant.children[0]
        assert c_var.status == c_ref.status
        assert c_var.logical_analysis_id == c_ref.logical_analysis_id
        assert c_var.context_fingerprint == c_ref.context_fingerprint
        assert c_var.diagnostic_candidates == c_ref.diagnostic_candidates
        assert c_var.artifacts.runtime_input.value is not None
        assert c_ref.artifacts.runtime_input.value is not None
        assert (
            c_var.artifacts.runtime_input.value.sha256
            == c_ref.artifacts.runtime_input.value.sha256
        )
        assert c_var.artifacts.analysis.value is not None
        assert c_ref.artifacts.analysis.value is not None
        assert (
            c_var.artifacts.analysis.value.sha256
            == c_ref.artifacts.analysis.value.sha256
        )
        assert [t.scope for t in c_var.timings] == [
            "rca_context_assembly_ns",
            "rca_core_compute_ns",
            "rca_persistence_ns",
            "rca_projection_ns",
            "rca_end_to_end_live_ns",
        ]
        assert c_var.timings[0].availability == "MEASURED_COMPLETE"
        assert c_var.timings[1].availability == "MEASURED_COMPLETE"

    # Exact F513-26 cardinality & route checks for healthy and failing-sink enabled arms.
    for snap, child_snaps, out in (
        (snap_ok, child_snaps_ok, out_ok),
        (snap_fail, child_snaps_fail, out_fail),
    ):
        assert snap is not None
        assert snap.cardinality_status == "COMPLETE"
        assert _nonzero_counts(snap) == {
            "evaluation.trial": 1,
            "evaluation.worker_attempt": 1,
        }
        assert snap.failures == ()
        ops_by_name = {op.operation: op for op in snap.operations}
        trial_op = ops_by_name["evaluation.trial"]
        worker_op = ops_by_name["evaluation.worker_attempt"]
        assert trial_op.route == "EVALUATION_TRIAL"
        assert trial_op.timing_scope == "inclusive"
        assert trial_op.status == "SUCCESS"
        assert trial_op.provenance.run_id.value == plan.trial_id
        assert trial_op.provenance.native_attempt_id.value == str(out.attempt_id)
        assert (
            trial_op.provenance.executed_source_bundle_sha256.value
            == out.executed_source_bundle_sha256
        )
        assert worker_op.route == "EVALUATION_WORKER_ATTEMPT"
        assert worker_op.timing_scope == "attempt"
        assert worker_op.attempt_number.value == 1
        assert worker_op.parent_operation_id.value == trial_op.operation_id
        assert worker_op.provenance.correlation_id.value == out.children[0].child_id
        assert worker_op.provenance.analysis_id.value == str(
            out.children[0].logical_analysis_id
        )

        # Resource ownership reconciles launched child/PID/owner.
        bw_resources = [
            r for r in snap.resources if r.resource_kind == "business_worker"
        ]
        assert len(bw_resources) == 1
        res = bw_resources[0]
        assert res.child_id.value == out.children[0].child_id
        assert res.launched_pid.value == out.children[0].capture.launched_pid
        assert res.worker_pid.value == out.children[0].capture.worker_pid
        assert res.operation_id.value == worker_op.operation_id
        assert res.completion == "COMPLETED"
        assert res.stop_attempted is False
        assert res.cleanup_attempt_count == 0

        # Child process snapshot has distinct clock ID and exact 9 offline child operations.
        assert len(child_snaps) == 1
        csnap = child_snaps[0]
        assert csnap.cardinality_status == "COMPLETE"
        assert csnap.process_local_clock_id != snap.process_local_clock_id
        assert _nonzero_counts(csnap) == {
            "context.assembly": 1,
            "context.admission": 1,
            "input.validate_handoff": 1,
            "candidate.generate": 1,
            "score.compute": 1,
            "ranking.decide": 1,
            "explanation.build": 1,
            "explanation.validate": 1,
            "result.bind": 1,
        }
        # Exact F513-26 zero keys
        for zero_op in (
            "input.revalidate_computation",
            "context.topology_read",
            "provider.metrics_read",
            "provider.evidence_read",
            "provider.metric_attempt",
            "provider.evidence_attempt",
            "projection.phase6",
        ):
            assert csnap.admitted_counts[zero_op] == 0

        c_ops = {op.operation: op for op in csnap.operations}
        assert c_ops["context.assembly"].route == "EVALUATION_CHILD_OFFLINE"
        assert c_ops["context.admission"].route == "CONTEXT_ADMISSION"
        assert (
            c_ops["context.admission"].parent_operation_id.value
            == c_ops["context.assembly"].operation_id
        )
        assert c_ops["input.validate_handoff"].route == "INPUT_VALIDATE_HANDOFF"
        assert (
            c_ops["input.validate_handoff"].parent_operation_id.value
            == c_ops["context.admission"].operation_id
        )
        for core_op in (
            "candidate.generate",
            "score.compute",
            "ranking.decide",
            "explanation.build",
            "explanation.validate",
            "result.bind",
        ):
            assert c_ops[core_op].route == "EVALUATION_CHILD_OFFLINE"
        assert c_ops["result.bind"].timing_scope == "exclusive"
        assert c_ops["result.bind"].provenance.analysis_id.value == str(
            out.children[0].logical_analysis_id
        )
        assert c_ops["result.bind"].provenance.run_id.value == plan.trial_id
        assert (
            c_ops["result.bind"].provenance.correlation_id.value
            == out.children[0].child_id
        )


def test_f513_27_evaluation_zero_emission_parent_no_incident_and_upstream_failure(
    tmp_path: Path,
) -> None:
    """F513-27: zero-emission parent emits evaluation.trial=1, worker_attempt=0, core=0."""
    protocol_fp, _plan, base_prepared = _load_one_dev_case()

    for idx, (
        up_status,
        expected_parent_status,
        expected_op_status,
        expected_unavail,
    ) in enumerate(
        (
            ("SUCCESS", "NO_INCIDENT", "SUCCESS", "not_applicable"),
            (
                "CONTEXT_UNAVAILABLE",
                "UPSTREAM_FAILURE",
                "FAILURE",
                "expected_upstream_failure",
            ),
        )
    ):
        plan, zero_prepared = _make_zero_emission_case(
            base_prepared,
            case_id=f"RCA-DEV-ZERO-{idx}",
            upstream_terminal_status=up_status,
        )
        ledger_none = rt.RawCaptureLedger(tmp_path / f"zero_none_{idx}")
        out_none = rt.run_evaluation_trial(
            plan=plan,
            prepared=zero_prepared,
            protocol_fingerprint=protocol_fp,
            repo_root=REPO,
            ledger=ledger_none,
        )

        obs = RCAObserver(_enabled_config())
        ledger_obs = rt.RawCaptureLedger(tmp_path / f"zero_obs_{idx}")
        out_obs = rt.run_evaluation_trial(
            plan=plan,
            prepared=zero_prepared,
            protocol_fingerprint=protocol_fp,
            repo_root=REPO,
            ledger=ledger_obs,
            observer=obs,
        )
        snap = obs.snapshot().value
        child_snaps = obs.child_snapshots()
        obs.close(remaining_seconds=0.1)

        assert out_obs.status == out_none.status == expected_parent_status
        assert out_obs.children == ()
        assert out_obs.output_unavailable_reason == expected_unavail
        assert out_obs.capture.launched_pid is None
        assert out_obs.capture.worker_unavailable_reason == "not_launched"

        assert snap is not None
        assert snap.cardinality_status == "COMPLETE"
        assert _nonzero_counts(snap) == {"evaluation.trial": 1}
        assert snap.admitted_counts["evaluation.worker_attempt"] == 0
        assert child_snaps == ()
        assert [r for r in snap.resources if r.resource_kind == "business_worker"] == []

        trial_op = snap.operations[0]
        assert trial_op.route == "EVALUATION_TRIAL"
        assert trial_op.status == expected_op_status
        assert trial_op.business_reason.value == expected_parent_status
        if expected_op_status == "FAILURE":
            assert len(snap.failures) == 1
            assert snap.failures[0].failure_code == "EVALUATION_FAILURE"
        else:
            assert snap.failures == ()


def test_f513_28_evaluation_worker_timeout_launch_gate_and_censored_timing(
    tmp_path: Path,
) -> None:
    """F513-28: controlled timeout helper proves non-entry, preserves TIMEOUT + censored timing."""
    protocol_fp, plan, prepared = _load_one_dev_case(parent_deadline_seconds=20)
    gate_file = tmp_path / "launch_gate.json"
    helper_script = tmp_path / "timeout_worker_helper.py"
    helper_script.write_text(
        (
            "import json, os, sys, time\n"
            "from pathlib import Path\n"
            f"gate = Path({str(gate_file)!r})\n"
            "gate.write_text(json.dumps({'worker_pid': os.getpid(), "
            "'parent_pid': os.getppid(), "
            "'entered_execute_runtime_trial': False}), encoding='utf-8')\n"
            "sys.stdin.buffer.read()\n"
            "time.sleep(30.0)\n"
        ),
        encoding="utf-8",
    )
    budgets = rt.ExecutionBudgets(
        child_work_seconds=0.5,
        child_cleanup_reserved_seconds=3.0,
        child_total_max_seconds=10.0,
    )

    obs = RCAObserver(_enabled_config())
    ledger = rt.RawCaptureLedger(tmp_path / "timeout_ledger", budgets=budgets)
    outcome = rt.run_evaluation_trial(
        plan=plan,
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger,
        worker_command=(sys.executable, "-B", str(helper_script)),
        worker_cwd=BACKEND,
        budgets=budgets,
        observer=obs,
    )
    snap = obs.snapshot().value
    child_snaps = obs.child_snapshots()
    obs.close(remaining_seconds=0.1)

    # Independent launch-gate proof of child start and non-entry into execute_runtime_trial.
    assert gate_file.is_file()
    gate_data = json.loads(gate_file.read_text(encoding="utf-8"))
    assert gate_data["entered_execute_runtime_trial"] is False
    assert outcome.children[0].capture.launched_pid in (
        gate_data["worker_pid"],
        gate_data["parent_pid"],
    )

    # Native TIMEOUT and censored lower bound preserved unchanged.
    assert outcome.status == "TIMEOUT"
    assert outcome.cleanup_verified is True
    child = outcome.children[0]
    assert child.status == "TIMEOUT"
    assert child.failure_code == "TIMEOUT"
    censored_timings = [t for t in child.timings if t.availability == "RIGHT_CENSORED"]
    assert len(censored_timings) >= 1
    assert all(
        t.value_ns is None
        and t.censor_lower_bound_ns is not None
        and t.censor_lower_bound_ns > 0
        for t in censored_timings
    )

    # Parent counts exact 1 trial + 1 worker_attempt, explicit IPC_UNAVAILABLE (never inferred child zero).
    assert snap is not None
    assert _nonzero_counts(snap) == {
        "evaluation.trial": 1,
        "evaluation.worker_attempt": 1,
    }
    assert snap.cardinality_status == "INCOMPLETE"
    assert "IPC_UNAVAILABLE" in snap.loss_reason
    assert child_snaps == ()
    ops_by_name = {op.operation: op for op in snap.operations}
    assert ops_by_name["evaluation.trial"].status == "TIMEOUT"
    assert ops_by_name["evaluation.worker_attempt"].status == "TIMEOUT"
    assert ops_by_name["evaluation.worker_attempt"].attempt_number.value == 1
    assert {f.failure_code for f in snap.failures} == {"EVALUATION_TIMEOUT"}

    bw_resources = [r for r in snap.resources if r.resource_kind == "business_worker"]
    assert len(bw_resources) == 1
    assert (
        bw_resources[0].launched_pid.value == outcome.children[0].capture.launched_pid
    )
    assert bw_resources[0].stop_attempted is True
    assert bw_resources[0].cleanup_attempt_count >= 1
    assert bw_resources[0].completion == "COMPLETED"


def test_f513_29_independent_reduction_failure_and_success_parity(
    tmp_path: Path,
) -> None:
    """F513-29: reduction failure records EVALUATION_FAILURE; reduction success preserves metrics verbatim."""
    capture, _rows = _extract_dev_capture(tmp_path)
    records, raw_sha = em.load_raw_outcomes_jsonl(capture / "raw_outcomes.jsonl")
    truth_ds, truth_binding, topos = em.load_truth_and_topologies(
        truth_path=REPO / "research/datasets/phase5_rca/truth_dev.json",
        topologies_path=REPO / "research/datasets/phase5_rca/topologies.json",
    )
    truth_map = em.build_joined_truth_map(
        truth_dataset=truth_ds,
        truth_source_binding=truth_binding,
        topologies=topos,
    )
    protocol_fp = records[0].protocol_fingerprint

    # 1. F513-29: Duplicate raw trial failure across absent, healthy, and failing-sink observers.
    dup_records = (records[0], records[0])
    before_files = sorted(p.relative_to(capture).as_posix() for p in capture.rglob("*"))

    with pytest.raises(em.EvaluationMetricsError) as exc_none:
        em.process_raw_outcomes(
            dup_records,
            truth_map=truth_map,
            raw_outcomes_sha256=raw_sha,
            protocol_fingerprint=protocol_fp,
            artifacts_root=capture,
        )

    obs_fail_case = RCAObserver(_enabled_config())
    with pytest.raises(em.EvaluationMetricsError) as exc_obs:
        em.process_raw_outcomes(
            dup_records,
            truth_map=truth_map,
            raw_outcomes_sha256=raw_sha,
            protocol_fingerprint=protocol_fp,
            artifacts_root=capture,
            observer=obs_fail_case,
        )
    snap_fail = obs_fail_case.snapshot().value
    obs_fail_case.close(remaining_seconds=0.1)

    assert str(exc_obs.value) == str(exc_none.value)
    assert (
        sorted(p.relative_to(capture).as_posix() for p in capture.rglob("*"))
        == before_files
    )
    assert snap_fail is not None
    assert snap_fail.cardinality_status == "COMPLETE"
    assert _nonzero_counts(snap_fail) == {"evaluation.reduce": 1}
    assert snap_fail.operations[0].route == "EVALUATION_REDUCTION"
    assert snap_fail.operations[0].timing_scope == "inclusive"
    assert snap_fail.operations[0].status == "FAILURE"
    assert len(snap_fail.failures) == 1
    assert snap_fail.failures[0].failure_code == "EVALUATION_FAILURE"
    assert snap_fail.failures[0].failure_type == "RCAContractError"

    # 2. Successful reduction preserves exact metrics, denominators, latency scopes & target assessments.
    bundle_none = em.process_raw_outcomes(
        records,
        truth_map=truth_map,
        raw_outcomes_sha256=raw_sha,
        protocol_fingerprint=protocol_fp,
        artifacts_root=capture,
    )
    obs_ok = RCAObserver(_enabled_config())
    bundle_ok = em.process_raw_outcomes(
        records,
        truth_map=truth_map,
        raw_outcomes_sha256=raw_sha,
        protocol_fingerprint=protocol_fp,
        artifacts_root=capture,
        observer=obs_ok,
    )
    snap_ok = obs_ok.snapshot().value
    obs_ok.close(remaining_seconds=0.1)

    def _failing_sink(_payload: bytes) -> None:
        raise RuntimeError("reduction sink fault")

    obs_bad_sink = RCAObserver(_enabled_config(), sync_sink=_failing_sink)
    bundle_bad_sink = em.process_raw_outcomes(
        records,
        truth_map=truth_map,
        raw_outcomes_sha256=raw_sha,
        protocol_fingerprint=protocol_fp,
        artifacts_root=capture,
        observer=obs_bad_sink,
    )
    obs_bad_sink.close(remaining_seconds=0.25)

    assert bundle_ok == bundle_none
    assert bundle_bad_sink == bundle_none
    assert snap_ok is not None
    assert snap_ok.cardinality_status == "COMPLETE"
    assert _nonzero_counts(snap_ok) == {"evaluation.reduce": 1}
    assert snap_ok.operations[0].status == "SUCCESS"
    assert snap_ok.operations[0].business_reason.value == "REDUCED"
    assert snap_ok.operations[0].provenance.run_id.value == raw_sha


def test_evaluation_verify_package_success_and_failure_read_only(
    tmp_path: Path,
) -> None:
    """evaluation.verify hooks read-only package verification without altering files or output."""
    capture, rows = _extract_dev_capture(tmp_path)
    snapshot = tmp_path / "synthetic_sources"
    name = "backend/app/rca/unit_fixture.py"
    cli = "scripts/run_phase5_rca_evaluation.py"
    for rel in (name, cli):
        p = snapshot / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"# Synthetic unit fixture. Not an executed worker.\n")
    bundle = dict(
        schema_version="rca-runtime-source-bundle/1.0",
        files=[dict(path=name, sha256=_sha((snapshot / name).read_bytes()))],
    )
    (snapshot / "application_bundle.json").write_bytes(_canonical_bytes(bundle))
    bundle_sha = _sha(_canonical_bytes(bundle))
    combined = _sha(
        _canonical_bytes(
            sorted(
                [
                    [name, bundle["files"][0]["sha256"]],
                    [cli, _sha((snapshot / cli).read_bytes())],
                ],
                key=lambda x: (x[0], x[1]),
            )
        )
    )
    for row in rows:
        row.update(
            executed_source_bundle_sha256=bundle_sha,
            source_hashes_before=combined,
            source_hashes_after=combined,
        )
    (capture / "raw_outcomes.jsonl").write_bytes(
        b"\n".join(_canonical_bytes(r) for r in rows) + b"\n"
    )
    for p in (capture / "cleanup").glob("*.json"):
        doc = json.loads(p.read_bytes())
        doc.update(source_hashes_before=combined, source_hashes_after=combined)
        p.write_bytes(_canonical_bytes(doc))
    for row in rows:
        p = capture / row["cleanup_evidence"]["relative_path"]
        row["cleanup_evidence"].update(
            bytes=p.stat().st_size, sha256=_sha(p.read_bytes())
        )
    (capture / "raw_outcomes.jsonl").write_bytes(
        b"\n".join(_canonical_bytes(r) for r in rows) + b"\n"
    )
    pins = dict(
        expected_raw_sha256=_sha((capture / "raw_outcomes.jsonl").read_bytes()),
        expected_protocol_sha256=_sha(
            (REPO / "research/configs/phase5_rca_reporting_protocol.json").read_bytes()
        ),
        expected_source_sha256=bundle_sha,
        expected_verifier_sha256=_sha(
            (REPO / "scripts/verify_phase5_rca_evaluation.py").read_bytes()
        ),
    )
    files = art.build_package(
        capture,
        repo_root=REPO,
        source_snapshot=snapshot,
        **pins,
    )
    pkg_dir = tmp_path / "staged_pkg"
    art.write_staging(files, pkg_dir, capture_root=capture, **pins)
    manifest_sha = _sha(files["manifest.json"])
    before_tree = sorted(p.relative_to(pkg_dir).as_posix() for p in pkg_dir.rglob("*"))

    res_none = art.verify_package(
        pkg_dir, expected_manifest_sha256=manifest_sha, **pins
    )
    obs_ok = RCAObserver(_enabled_config())
    res_obs = art.verify_package(
        pkg_dir,
        expected_manifest_sha256=manifest_sha,
        observer=obs_ok,
        **pins,
    )
    snap_ok = obs_ok.snapshot().value
    obs_ok.close(remaining_seconds=0.1)

    assert res_obs == res_none
    assert (
        sorted(p.relative_to(pkg_dir).as_posix() for p in pkg_dir.rglob("*"))
        == before_tree
    )
    assert snap_ok is not None
    assert snap_ok.cardinality_status == "COMPLETE"
    assert _nonzero_counts(snap_ok) == {"evaluation.verify": 1}
    assert snap_ok.operations[0].route == "EVALUATION_VERIFICATION"
    assert snap_ok.operations[0].timing_scope == "inclusive"
    assert snap_ok.operations[0].status == "SUCCESS"
    assert snap_ok.operations[0].business_reason.value == "VERIFIED"
    assert (
        snap_ok.operations[0].provenance.executed_source_bundle_sha256.value
        == bundle_sha
    )

    # Verification failure preserves EvaluationArtifactError and records EVALUATION_FAILURE.
    obs_err = RCAObserver(_enabled_config())
    with pytest.raises(art.EvaluationArtifactError):
        art.verify_package(
            pkg_dir,
            expected_manifest_sha256="f" * 64,
            observer=obs_err,
            **pins,
        )
    snap_err = obs_err.snapshot().value
    obs_err.close(remaining_seconds=0.1)
    assert snap_err is not None
    assert snap_err.cardinality_status == "COMPLETE"
    assert _nonzero_counts(snap_err) == {"evaluation.verify": 1}
    assert snap_err.operations[0].status == "FAILURE"
    assert len(snap_err.failures) == 1
    assert snap_err.failures[0].failure_code == "EVALUATION_FAILURE"
    assert snap_err.failures[0].failure_type == "ValueError"


def test_evaluation_stage_failure_ledger_all_trial_classes_and_identities(
    tmp_path: Path,
) -> None:
    """Stage/failure ledger joins successful, partial, failed, timed-out, unlaunched, censored, and zero-emission trials."""
    protocol_fp, base_plan, base_prepared = _load_one_dev_case()
    obs = RCAObserver(_enabled_config())
    outcomes: list[rt.QualificationRawTrialOutcome] = []

    # 1. Successful trial (COMPLETE, 1 real child)
    out_ok = rt.run_evaluation_trial(
        plan=base_plan,
        prepared=base_prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=rt.RawCaptureLedger(tmp_path / "ledger_ok"),
        worker_command=_worker_cmd(),
        worker_cwd=BACKEND,
        observer=obs,
    )
    assert isinstance(out_ok, rt.QualificationRawTrialOutcome)
    assert out_ok.status == "COMPLETE"
    outcomes.append(out_ok)

    # 2. Partial trial (2 slots: slot 0 succeeds via real worker, slot 1 crashes with failure frame)
    partial_plan, partial_prepared = _make_two_slot_case(
        base_prepared, case_id="RCA-DEV-LEDGER-PARTIAL"
    )
    partial_marker = tmp_path / "partial_counter.txt"
    partial_worker = tmp_path / "partial_worker.py"
    partial_worker.write_text(
        (
            "import json, os, subprocess, sys\n"
            "from pathlib import Path\n"
            f"marker = Path({str(partial_marker)!r})\n"
            "count = int(marker.read_text()) if marker.exists() else 0\n"
            "marker.write_text(str(count + 1))\n"
            "raw = sys.stdin.buffer.read()\n"
            "if count == 0:\n"
            f"    p = subprocess.run([sys.executable, '-B', {str(RUNNER_SCRIPT)!r}, '--worker'], "
            "input=raw, capture_output=True, env=os.environ)\n"
            "    sys.stdout.buffer.write(p.stdout)\n"
            "    sys.stdout.buffer.flush()\n"
            "    sys.stderr.buffer.write(p.stderr)\n"
            "    sys.stderr.buffer.flush()\n"
            "    raise SystemExit(p.returncode)\n"
            "print(json.dumps({'kind': 'failure', 'status': 'RUNTIME_ERROR', "
            "'failure_code': 'INJECTED_PARTIAL_FAIL', 'worker_pid': os.getpid()}), flush=True)\n"
            "raise SystemExit(2)\n"
        ),
        encoding="utf-8",
    )
    out_partial = rt.run_evaluation_trial(
        plan=partial_plan,
        prepared=partial_prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=rt.RawCaptureLedger(tmp_path / "ledger_partial"),
        worker_command=(sys.executable, "-B", str(partial_worker)),
        worker_cwd=BACKEND,
        observer=obs,
    )
    assert isinstance(out_partial, rt.QualificationRawTrialOutcome)
    # Native D512-10 status precedence: RUNTIME_ERROR dominates parent status while
    # slot 0 produced COMPLETE semantic output (partial child success).
    assert out_partial.status == "RUNTIME_ERROR"
    assert out_partial.children[0].status == "COMPLETE"
    assert out_partial.children[1].status == "RUNTIME_ERROR"
    assert out_partial.semantic_output_fingerprint is not None
    outcomes.append(out_partial)

    # 3. Failed trial (RUNTIME_ERROR)
    fail_plan = base_plan.model_copy(
        update={
            "key": base_plan.key.model_copy(update={"repetition": 1}),
            "trial_id": rt.compute_qualification_trial_id(
                base_plan.key.model_copy(update={"repetition": 1})
            ),
        }
    )
    fail_worker = tmp_path / "fail_worker.py"
    fail_worker.write_text(
        (
            "import json, os\n"
            "print(json.dumps({'kind': 'failure', 'status': 'RUNTIME_ERROR', "
            "'failure_code': 'WORKER_CRASH_CONTROL', 'worker_pid': os.getpid()}), flush=True)\n"
            "raise SystemExit(2)\n"
        ),
        encoding="utf-8",
    )
    out_failed = rt.run_evaluation_trial(
        plan=fail_plan,
        prepared=base_prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=rt.RawCaptureLedger(tmp_path / "ledger_failed"),
        worker_command=(sys.executable, "-B", str(fail_worker)),
        worker_cwd=BACKEND,
        observer=obs,
    )
    assert isinstance(out_failed, rt.QualificationRawTrialOutcome)
    assert out_failed.status == "RUNTIME_ERROR"
    outcomes.append(out_failed)

    # 4. Timed-out & censored trial (launched process killed at work deadline)
    to_plan = base_plan.model_copy(
        update={
            "key": base_plan.key.model_copy(update={"repetition": 2}),
            "trial_id": rt.compute_qualification_trial_id(
                base_plan.key.model_copy(update={"repetition": 2})
            ),
            "parent_deadline_seconds": 20,
        }
    )
    sleep_worker = tmp_path / "sleep_worker.py"
    sleep_worker.write_text(
        "import sys, time\nsys.stdin.buffer.read()\ntime.sleep(30.0)\n",
        encoding="utf-8",
    )
    to_budgets = rt.ExecutionBudgets(
        child_work_seconds=0.4,
        child_cleanup_reserved_seconds=3.0,
        child_total_max_seconds=10.0,
    )
    out_timeout = rt.run_evaluation_trial(
        plan=to_plan,
        prepared=base_prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=rt.RawCaptureLedger(tmp_path / "ledger_timeout", budgets=to_budgets),
        worker_command=(sys.executable, "-B", str(sleep_worker)),
        worker_cwd=BACKEND,
        budgets=to_budgets,
        observer=obs,
    )
    assert isinstance(out_timeout, rt.QualificationRawTrialOutcome)
    assert out_timeout.status == "TIMEOUT"
    outcomes.append(out_timeout)

    # 5. Unlaunched & censored trial (parent deadline exhausted before Popen: 0 worker_attempt!)
    unlaunched_plan = base_plan.model_copy(
        update={
            "key": base_plan.key.model_copy(update={"repetition": 3}),
            "trial_id": rt.compute_qualification_trial_id(
                base_plan.key.model_copy(update={"repetition": 3})
            ),
            "parent_deadline_seconds": 5,
        }
    )
    unlaunched_budgets = rt.ExecutionBudgets(
        child_work_seconds=1.0,
        child_cleanup_reserved_seconds=5.0,
        child_total_max_seconds=10.0,
    )
    out_unlaunched = rt.run_evaluation_trial(
        plan=unlaunched_plan,
        prepared=base_prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=rt.RawCaptureLedger(
            tmp_path / "ledger_unlaunched", budgets=unlaunched_budgets
        ),
        worker_command=(sys.executable, "-B", str(sleep_worker)),
        worker_cwd=BACKEND,
        budgets=unlaunched_budgets,
        observer=obs,
    )
    assert isinstance(out_unlaunched, rt.QualificationRawTrialOutcome)
    assert out_unlaunched.status == "TIMEOUT"
    assert out_unlaunched.children[0].capture.launched_pid is None
    assert out_unlaunched.children[0].failure_code == "PARENT_DEADLINE_EXHAUSTED"
    outcomes.append(out_unlaunched)

    # 6. Zero-emission parent (NO_INCIDENT)
    zero_plan, zero_prepared = _make_zero_emission_case(
        base_prepared,
        case_id="RCA-DEV-LEDGER-ZERO",
        upstream_terminal_status="SUCCESS",
    )
    out_zero = rt.run_evaluation_trial(
        plan=zero_plan,
        prepared=zero_prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=rt.RawCaptureLedger(tmp_path / "ledger_zero"),
        observer=obs,
    )
    assert isinstance(out_zero, rt.QualificationRawTrialOutcome)
    assert out_zero.status == "NO_INCIDENT"
    outcomes.append(out_zero)

    parent_snap = obs.snapshot().value
    child_snaps = obs.child_snapshots()
    obs.close(remaining_seconds=0.1)
    assert parent_snap is not None

    # Exact launched worker count: ok(1) + partial(2) + failed(1) + timeout(1) + unlaunched(0) + zero(0) = 5!
    assert parent_snap.admitted_counts["evaluation.trial"] == 6
    assert parent_snap.admitted_counts["evaluation.worker_attempt"] == 5

    stage_ledger = build_evaluation_stage_ledger(
        outcomes,
        parent_snapshot=parent_snap,
        child_snapshots=child_snaps,
    )
    # Ledger must be detached and strictly canonical JSON-serializable.
    roundtripped = json.loads(_canonical_bytes(stage_ledger).decode("utf-8"))
    assert roundtripped["schema_version"] == "rca-evaluation-stage-ledger/1.0"
    cats = roundtripped["summary"]["category_counts"]
    assert cats["successful"] == 2  # COMPLETE + NO_INCIDENT
    assert cats["partial"] == 1
    assert (
        cats["failed"] == 2
    )  # partial (dominant RUNTIME_ERROR) + failed RUNTIME_ERROR
    assert cats["timed_out"] == 2  # launched TIMEOUT + unlaunched TIMEOUT
    assert cats["unlaunched_children"] == 1
    assert cats["censored_children"] == 2
    assert cats["zero_emission_parents"] == 1
    assert len(roundtripped["summary"]["source_identities"]) == 1

    by_trial = {t["trial_id"]: t for t in roundtripped["trials"]}
    # Verify successful trial joins parent, worker_attempt, resource, and 9 child stages.
    t_ok = by_trial[out_ok.plan.trial_id]
    assert t_ok["attempt_id"] == str(out_ok.attempt_id)
    assert t_ok["executed_source_bundle_sha256"] == out_ok.executed_source_bundle_sha256
    assert t_ok["observer_trial_operation"]["operation"] == "evaluation.trial"
    c_ok = t_ok["children"][0]
    assert c_ok["launched"] is True
    assert c_ok["worker_attempt_operation"]["attempt_number"] == 1
    assert (
        c_ok["resource_ownership"]["launched_pid"]
        == out_ok.children[0].capture.launched_pid
    )
    assert c_ok["child_process_observation"]["status"] == "COMPLETE"
    assert len(c_ok["child_process_observation"]["stages"]) == 9
    assert (
        c_ok["child_process_observation"]["process_local_clock_id"]
        != t_ok["observer_trial_operation"]["process_local_clock_id"]
    )

    # Verify partial trial has 1 COMPLETE child (with 9 child stages) and 1 RUNTIME_ERROR child.
    t_part = by_trial[out_partial.plan.trial_id]
    assert t_part["classification"]["is_partial"] is True
    assert t_part["observer_trial_operation"]["status"] == "FAILURE"
    assert t_part["observer_trial_operation"]["business_reason"] == "RUNTIME_ERROR"
    assert t_part["children"][0]["child_status"] == "COMPLETE"
    assert len(t_part["children"][0]["child_process_observation"]["stages"]) == 9
    assert t_part["children"][1]["child_status"] == "RUNTIME_ERROR"
    assert t_part["children"][1]["worker_attempt_operation"]["status"] == "FAILURE"

    # Verify unlaunched trial has NO fictitious worker_attempt and preserves censored timing.
    t_un = by_trial[out_unlaunched.plan.trial_id]
    assert t_un["classification"]["has_unlaunched_child"] is True
    assert t_un["classification"]["has_censored_timing"] is True
    c_un = t_un["children"][0]
    assert c_un["launched"] is False
    assert c_un["unlaunched_reason"] == "not_launched"
    assert c_un["worker_attempt_operation"] is None
    assert c_un["worker_attempt_unavailable_reason"] == "not_launched"
    assert c_un["resource_ownership"] is None
    assert c_un["child_process_observation"]["status"] == "NOT_LAUNCHED"
    assert any(t["availability"] == "RIGHT_CENSORED" for t in c_un["native_timings"])


def test_offline_child_early_failure_hostile_exception_and_ipc_corrupt_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hostile exceptions preserve exact object identity; corrupt IPC never alters native outcome."""
    protocol_fp, plan, prepared = _load_one_dev_case()
    bundle_sha, _ = rt.compute_source_hashes_digest(REPO)
    code_rev = rt.capture_git_code_revision(REPO)
    dispatch_req, _wire = rt.build_worker_dispatch_request(
        trial_id=plan.trial_id,
        method_id=plan.key.method_id,
        code_revision=code_rev,
        executed_source_bundle_sha256=bundle_sha,
        prepared=prepared,
        slot=prepared.incident_slots[0],
    )

    class _HostileScoringError(RuntimeError):
        def __str__(self) -> str:
            raise AssertionError("observer must never format exception str")

        def __repr__(self) -> str:
            raise AssertionError("observer must never format exception repr")

    cause = ValueError("underlying cause")
    hostile = _HostileScoringError("secret-boom")
    hostile.__cause__ = cause

    def _boom(**_kwargs: Any) -> Any:
        raise hostile

    monkeypatch.setattr(rt, "score_candidates_from_assembly", _boom)

    obs = RCAObserver(_enabled_config())
    out_dir = tmp_path / "hostile_out"
    out_dir.mkdir()
    with pytest.raises(_HostileScoringError) as caught:
        rt.execute_runtime_trial(
            dispatch_req, artifact_output_dir=out_dir, observer=obs
        )
    assert caught.value is hostile
    assert caught.value.__cause__ is cause
    snap = obs.snapshot().value
    obs.close(remaining_seconds=0.1)
    assert snap is not None
    assert snap.cardinality_status == "COMPLETE"
    # Early failure at score.compute suppresses ranking, explanation, and result.bind!
    assert _nonzero_counts(snap) == {
        "context.assembly": 1,
        "context.admission": 1,
        "input.validate_handoff": 1,
        "candidate.generate": 1,
        "score.compute": 1,
    }
    assert snap.admitted_counts["ranking.decide"] == 0
    assert snap.admitted_counts["explanation.build"] == 0
    assert snap.admitted_counts["explanation.validate"] == 0
    assert snap.admitted_counts["result.bind"] == 0
    assert len(snap.failures) == 1
    assert snap.failures[0].failure_code == "SCORING_FAILURE"
    monkeypatch.undo()

    # Corrupt child snapshot IPC must record IPC_CORRUPT without altering native COMPLETE outcome.
    corrupt_worker = tmp_path / "corrupt_ipc_worker.py"
    corrupt_worker.write_text(
        (
            "import os, subprocess, sys\n"
            "from pathlib import Path\n"
            "raw = sys.stdin.buffer.read()\n"
            f"p = subprocess.run([sys.executable, '-B', {str(RUNNER_SCRIPT)!r}, '--worker'], "
            "input=raw, stdout=sys.stdout.buffer, stderr=sys.stderr.buffer, env=os.environ)\n"
            "snap_p = os.environ.get('AEGISOPS_RCA_OBSERVER_SNAPSHOT_PATH')\n"
            "if snap_p:\n"
            "    Path(snap_p).write_bytes(b'{not valid json')\n"
            "raise SystemExit(p.returncode)\n"
        ),
        encoding="utf-8",
    )
    obs_corrupt = RCAObserver(_enabled_config())
    out_corrupt = rt.run_evaluation_trial(
        plan=plan,
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=rt.RawCaptureLedger(tmp_path / "ledger_corrupt"),
        worker_command=(sys.executable, "-B", str(corrupt_worker)),
        worker_cwd=BACKEND,
        observer=obs_corrupt,
    )
    snap_corrupt = obs_corrupt.snapshot().value
    obs_corrupt.close(remaining_seconds=0.1)
    assert out_corrupt.status == "COMPLETE"
    assert snap_corrupt is not None
    assert snap_corrupt.cardinality_status == "INCOMPLETE"
    assert "IPC_CORRUPT" in snap_corrupt.loss_reason
    assert obs_corrupt.child_snapshots() == ()

    # When observer is absent, zero AEGISOPS_RCA_OBSERVER_* env vars leak into the worker.
    env_check_out = tmp_path / "env_check.json"
    env_worker = tmp_path / "env_worker.py"
    env_worker.write_text(
        (
            "import json, os, subprocess, sys\n"
            "from pathlib import Path\n"
            "leaked = sorted(k for k in os.environ if k.startswith('AEGISOPS_RCA_OBSERVER_'))\n"
            f"Path({str(env_check_out)!r}).write_text(json.dumps(leaked), encoding='utf-8')\n"
            "raw = sys.stdin.buffer.read()\n"
            f"p = subprocess.run([sys.executable, '-B', {str(RUNNER_SCRIPT)!r}, '--worker'], "
            "input=raw, stdout=sys.stdout.buffer, stderr=sys.stderr.buffer, env=os.environ)\n"
            "raise SystemExit(p.returncode)\n"
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("AEGISOPS_RCA_OBSERVER_CONFIG_B64", "stale-ambient-value")
    out_clean_env = rt.run_evaluation_trial(
        plan=plan,
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=rt.RawCaptureLedger(tmp_path / "ledger_clean_env"),
        worker_command=(sys.executable, "-B", str(env_worker)),
        worker_cwd=BACKEND,
        observer=None,
    )
    assert out_clean_env.status == "COMPLETE"
    assert json.loads(env_check_out.read_text(encoding="utf-8")) == []


def test_task_5_12_package_immutability_and_new_measured_source_pin() -> None:
    """New source changes produce fresh pins; Task 5.12 package stays immutable."""
    # Deferred confidence.py remains absent.
    assert not (BACKEND / "app/rca/confidence.py").exists()

    # Live measured source bundle pin is deterministic and fresh (distinct from historical Task 5.12 bundle).
    bundle_sha_1, hashes_1 = rt.compute_source_hashes_digest(REPO, (RUNNER_SCRIPT,))
    bundle_sha_2, hashes_2 = rt.compute_source_hashes_digest(REPO, (RUNNER_SCRIPT,))
    assert bundle_sha_1 == bundle_sha_2
    assert hashes_1 == hashes_2

    # If the frozen Task 5.12 official package is present in the workspace, verify immutability.
    official_manifest = (
        WORKSPACE / "outputs/Task_5.12-V1-official-package/manifest.json"
    )
    if official_manifest.is_file():
        manifest_raw = official_manifest.read_bytes()
        assert _sha(manifest_raw) == TASK_5_12_OFFICIAL_MANIFEST_SHA256
        manifest_doc = json.loads(manifest_raw)
        # New E1 source bundle differs from historical Task 5.12 package source pin (no retrospective rebinding).
        assert manifest_doc["source_bundle_sha256"] != bundle_sha_1


def test_abstention_preflight_rejection_and_hostile_reduce_verify_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Abstention is valid SUCCESS; preflight rejection has zero worker_attempt; hostile errors stay unformatted."""
    protocol_fp, plan, prepared = _load_one_dev_case()

    # 1. Preflight rejection (slot mismatch) -> evaluation.trial=1 FAILURE, evaluation.worker_attempt=0.
    bad_prepared = rt.PreparedCaseInputs(
        case_id=prepared.case_id,
        track=prepared.track,
        runtime_case=prepared.runtime_case,
        topology=prepared.topology,
        incident_slots=(),
    )
    obs_pre = RCAObserver(_enabled_config())
    with pytest.raises(rt.EvaluationRuntimeError):
        rt.run_evaluation_trial(
            plan=plan,
            prepared=bad_prepared,
            protocol_fingerprint=protocol_fp,
            repo_root=REPO,
            ledger=rt.RawCaptureLedger(tmp_path / "preflight_ledger"),
            observer=obs_pre,
        )
    snap_pre = obs_pre.snapshot().value
    obs_pre.close(remaining_seconds=0.1)
    assert snap_pre is not None
    assert snap_pre.cardinality_status == "COMPLETE"
    assert _nonzero_counts(snap_pre) == {"evaluation.trial": 1}
    assert snap_pre.admitted_counts["evaluation.worker_attempt"] == 0
    assert snap_pre.operations[0].status == "FAILURE"
    assert snap_pre.failures[0].failure_code == "EVALUATION_FAILURE"
    assert [r for r in snap_pre.resources if r.resource_kind == "business_worker"] == []

    # 2. Abstention child (INSUFFICIENT_CONTEXT) -> evaluation.trial=SUCCESS, worker_attempt=SUCCESS.
    empty_obs_case = prepared.runtime_case.model_copy(update={"observations": ()})
    abst_slot = rt.build_isolated_handoff(empty_obs_case, prepared.topology)
    abst_prepared = rt.PreparedCaseInputs(
        case_id=prepared.case_id,
        track="isolated",
        runtime_case=empty_obs_case,
        topology=prepared.topology,
        incident_slots=(abst_slot,),
    )
    obs_abst = RCAObserver(_enabled_config())
    out_abst = rt.run_evaluation_trial(
        plan=plan,
        prepared=abst_prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=rt.RawCaptureLedger(tmp_path / "abst_ledger"),
        worker_command=_worker_cmd(),
        worker_cwd=BACKEND,
        observer=obs_abst,
    )
    snap_abst = obs_abst.snapshot().value
    child_snaps_abst = obs_abst.child_snapshots()
    obs_abst.close(remaining_seconds=0.1)
    assert out_abst.status in ("INSUFFICIENT_CONTEXT", "AMBIGUOUS")
    assert snap_abst is not None
    assert snap_abst.cardinality_status == "COMPLETE"
    assert snap_abst.failures == ()
    assert _nonzero_counts(snap_abst) == {
        "evaluation.trial": 1,
        "evaluation.worker_attempt": 1,
    }
    for op in snap_abst.operations:
        assert op.status == "SUCCESS"
        assert op.business_reason.value == out_abst.status
    abst_ledger = build_evaluation_stage_ledger(
        (out_abst,), parent_snapshot=snap_abst, child_snapshots=child_snaps_abst
    )
    assert abst_ledger["trials"][0]["classification"]["is_successful"] is True
    assert abst_ledger["trials"][0]["classification"]["is_failed"] is False

    # 3. Hostile exception formatting isolation on evaluation.reduce and evaluation.verify.
    class _HostileEvalError(ValueError):
        def __str__(self) -> str:
            raise AssertionError("observer must never format exception str")

        def __repr__(self) -> str:
            raise AssertionError("observer must never format exception repr")

    hostile_reduce = _HostileEvalError("do-not-format-reduce")
    cause_reduce = RuntimeError("reduce-cause")
    hostile_reduce.__cause__ = cause_reduce

    def _bad_iter() -> Any:
        raise hostile_reduce
        yield  # pragma: no cover

    obs_hr = RCAObserver(_enabled_config())
    with pytest.raises(_HostileEvalError) as caught_r:
        em.process_raw_outcomes(
            _bad_iter(),
            truth_map={},
            raw_outcomes_sha256="0" * 64,
            protocol_fingerprint=protocol_fp,
            allow_unverified_synthetic=True,
            observer=obs_hr,
        )
    assert caught_r.value is hostile_reduce
    assert caught_r.value.__cause__ is cause_reduce
    snap_hr = obs_hr.snapshot().value
    obs_hr.close(remaining_seconds=0.1)
    assert snap_hr is not None
    assert _nonzero_counts(snap_hr) == {"evaluation.reduce": 1}
    assert snap_hr.failures[0].failure_code == "EVALUATION_FAILURE"
    assert snap_hr.failures[0].failure_type == "ValueError"

    hostile_verify = _HostileEvalError("do-not-format-verify")
    cause_verify = RuntimeError("verify-cause")
    hostile_verify.__cause__ = cause_verify

    def _boom_no_links(_path: Path) -> None:
        raise hostile_verify

    monkeypatch.setattr(art, "_no_links", _boom_no_links)
    obs_hv = RCAObserver(_enabled_config())
    with pytest.raises(_HostileEvalError) as caught_v:
        art.verify_package(
            tmp_path,
            expected_raw_sha256="0" * 64,
            expected_protocol_sha256="0" * 64,
            expected_source_sha256="0" * 64,
            expected_verifier_sha256="0" * 64,
            expected_manifest_sha256="0" * 64,
            observer=obs_hv,
        )
    assert caught_v.value is hostile_verify
    assert caught_v.value.__cause__ is cause_verify
    snap_hv = obs_hv.snapshot().value
    obs_hv.close(remaining_seconds=0.1)
    assert snap_hv is not None
    assert _nonzero_counts(snap_hv) == {"evaluation.verify": 1}
    assert snap_hv.failures[0].failure_code == "EVALUATION_FAILURE"
    assert snap_hv.failures[0].failure_type == "ValueError"
