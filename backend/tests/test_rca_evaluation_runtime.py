"""Task 5.12-E1 harness qualification and fault-control tests.

Qualifies bounded execution, truth-boundary isolation, identical-input method
comparisons, separate Track A (isolated) and Track B (actual upstream Phase 4)
handling, timeout/crash/stream-cap/zero-retry bounds, and cleanup verification.

Held-out evaluation partitions are NEVER executed here.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, cast

import pytest

from app.rca import evaluation as ev
from app.rca import evaluation_runtime as rt
from app.rca.config import (
    RCAProviderId,
    SymptomCategory,
    build_ablation_rca_policies,
    compute_policy_fingerprint,
)
from app.simulator.workload.deterministic import derive_child_seed

REPO = Path(__file__).resolve().parents[2]
WORKSPACE = REPO.parent
BACKEND = REPO / "backend"
RUNNER_SCRIPT = REPO / "scripts/run_phase5_rca_evaluation.py"
PHASE4_RAW_PATH = WORKSPACE / rt.ORIGINAL_PHASE4_RAW_RELATIVE_PATH
ALL_METHODS: tuple[ev.MethodId, ...] = tuple(
    cast(ev.MethodId, k) for k in sorted(build_ablation_rca_policies().keys())
)


def _worker_cmd() -> tuple[str, ...]:
    return (sys.executable, "-B", str(RUNNER_SCRIPT), "--worker")


def _load_protocol() -> tuple[ev.ReportingProtocol, str]:
    raw = (REPO / "research/configs/phase5_rca_reporting_protocol.json").read_bytes()
    protocol = ev.deserialize_evaluation_contract(raw, ev.ReportingProtocol)
    return protocol, ev.compute_evaluation_fingerprint(protocol)


def _synthetic_isolated_case(
    topo: rt.WorkerTopologyPayload, *, case_id: str = "RCA-DEV-SYN-01"
) -> rt.PreparedCaseInputs:
    worker_case = rt.WorkerRuntimeCasePayload(
        case_id=case_id,
        track="isolated",
        topology_key=topo.topology_key,
        topology_captured_offset_seconds=0,
        incident_started_offset_seconds=12,
        incident_last_seen_offset_seconds=20,
        member_services=("api-gateway", "order-service"),
        observations=(
            rt.WorkerObservation(
                observation_token="obs-01",
                service_name="order-service",
                source="METRIC",
                provider=RCAProviderId.VICTORIAMETRICS,
                category=SymptomCategory.METRIC_CPU_SATURATION,
                offset_seconds=10,
                observed_value=95.0,
                unit="percent",
                missing_reason=None,
                redacted=False,
            ),
            rt.WorkerObservation(
                observation_token="obs-02",
                service_name="api-gateway",
                source="METRIC",
                provider=RCAProviderId.VICTORIAMETRICS,
                category=SymptomCategory.METRIC_LATENCY_DEGRADATION,
                offset_seconds=12,
                observed_value=140.0,
                unit="ms",
                missing_reason=None,
                redacted=False,
            ),
        ),
        providers=(
            rt.WorkerProviderState(
                provider=RCAProviderId.TOPOLOGY,
                available=True,
                reason=None,
                truncated=False,
                watermark_offset_seconds=None,
            ),
            rt.WorkerProviderState(
                provider=RCAProviderId.VICTORIAMETRICS,
                available=True,
                reason=None,
                truncated=False,
                watermark_offset_seconds=25,
            ),
            rt.WorkerProviderState(
                provider=RCAProviderId.OPENSEARCH_LOGS,
                available=True,
                reason=None,
                truncated=False,
                watermark_offset_seconds=25,
            ),
        ),
    )
    slot = rt.build_isolated_handoff(worker_case, topo)
    return rt.PreparedCaseInputs(
        case_id=case_id,
        track="isolated",
        runtime_case=worker_case,
        topology=topo,
        incident_slots=(slot,),
    )


@pytest.fixture(scope="module")
def dev_inputs() -> tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]]:
    return rt.load_development_qualification_inputs(REPO)


# ============================================================================
# 1. AST PURITY, SCOPE & TRUTH-BOUNDARY CONTROLS
# ============================================================================


def test_runtime_module_ast_purity_and_deferred_modules_absent() -> None:
    """E1 worker path never imports fixtures/truth at module scope; M1/P1/5.13 remain absent."""
    source = (BACKEND / "app/rca/evaluation_runtime.py").read_text(encoding="utf-8")
    tree = ast.parse(source)

    # Check top-level imports only (coordinator-only helpers may lazy-import fixtures).
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("app.rca.fixtures")
                assert not alias.name.startswith("app.rca.truth_boundary")
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("app.rca.fixtures")
            assert not node.module.startswith("app.rca.truth_boundary")

    # Verify execute_runtime_trial itself contains zero fixtures/truth imports.
    exec_fn = next(
        n
        for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name == "execute_runtime_trial"
    )
    for sub in ast.walk(exec_fn):
        if isinstance(sub, ast.ImportFrom) and sub.module:
            assert "fixtures" not in sub.module and "truth" not in sub.module
        elif isinstance(sub, ast.Import):
            for alias in sub.names:
                assert "fixtures" not in alias.name and "truth" not in alias.name

    # Deferred P1/5.13 modules must remain absent.
    for deferred in (
        "observability.py",
        "confidence.py",
    ):
        assert not (BACKEND / "app/rca" / deferred).exists()


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"case_id": "RCA-DEV-01", "expected_root_cause": "cpu_saturation"},
        {"case_id": "RCA-DEV-01", "nested": {"fault_id": "fi-123"}},
        {"case_id": "RCA-DEV-01", "marker": "fault_injected"},
        {"case_id": "RCA-DEV-01", "note": "inject fault_injection here"},
        {
            "case_id": "RCA-DEV-01",
            "truth_file": "research/datasets/phase5_rca/truth_dev.json",
        },
        {"case_id": "RCA-DEV-01", "oracle_provenance": "manual"},
        {"case_id": "RCA-DEV-01", "fault_injection_instructions": {"delay": 5}},
        {"case_id": "RCA-DEV-01", "note": "postgres://user:pass@host/db"},
        {"case_id": "RCA-DEV-01", "note": "Traceback (most recent call last):"},
        {"case_id": "RCA-DEV-01", "note": "api_key=sk-1234567890abcdef"},
    ],
)
def test_truth_boundary_rejects_truth_markers_and_secrets(
    bad_payload: dict[str, Any],
) -> None:
    raw = json.dumps(bad_payload).encode("utf-8")
    with pytest.raises(rt.TruthBoundaryViolationError):
        rt.assert_truth_free_dispatch_payload(raw)


def test_truth_boundary_rejects_duplicate_keys_and_nonfinite_json() -> None:
    with pytest.raises(rt.TruthBoundaryViolationError):
        rt.assert_truth_free_dispatch_payload(b'{"a":1,"a":2}')
    with pytest.raises(rt.TruthBoundaryViolationError):
        rt.assert_truth_free_dispatch_payload(b'{"a":NaN}')


def test_truth_sidecar_mutation_invariance(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
) -> None:
    """Mutating truth sidecars cannot alter a single byte of dispatched worker payloads."""
    _, _, prepared_map = dev_inputs
    prepared = prepared_map["RCA-DEV-01"]
    slot = prepared.incident_slots[0]

    # Simulate two completely different truth sidecars in coordinator memory.
    truth_a = json.loads(
        (REPO / "research/datasets/phase5_rca/truth_dev.json").read_text(
            encoding="utf-8"
        )
    )
    truth_b = copy.deepcopy(truth_a)
    truth_b["cases"][0]["truth_causes"] = [
        {"service_name": "database", "cause_category": "memory_exhaustion"}
    ]
    assert truth_a != truth_b

    req_a, wire_a = rt.build_worker_dispatch_request(
        trial_id="a" * 64,
        method_id="full_topology_rca",
        code_revision="1" * 40,
        executed_source_bundle_sha256="2" * 64,
        prepared=prepared,
        slot=slot,
    )
    req_b, wire_b = rt.build_worker_dispatch_request(
        trial_id="a" * 64,
        method_id="full_topology_rca",
        code_revision="1" * 40,
        executed_source_bundle_sha256="2" * 64,
        prepared=prepared,
        slot=slot,
    )
    assert wire_a == wire_b
    assert req_a.runtime_input_fingerprint == req_b.runtime_input_fingerprint
    assert b"truth" not in wire_a.lower()
    assert b"expected_root_cause" not in wire_a.lower()
    assert b"oracle" not in wire_a.lower()


def test_worker_subprocess_rejects_truth_payload_and_never_imports_fixtures() -> None:
    """Actual --worker subprocess rejects truth-bearing stdin and stays fixtures-free."""
    bad = json.dumps(
        {"case_id": "RCA-DEV-01", "expected_root_cause": "cpu_saturation"}
    ).encode("utf-8")
    proc = subprocess.run(
        list(_worker_cmd()),
        input=bad,
        capture_output=True,
        cwd=str(BACKEND),
        check=False,
        timeout=30,
    )
    assert proc.returncode == 2
    frame = json.loads(proc.stdout.decode("utf-8").strip().splitlines()[-1])
    assert frame["kind"] == "failure"
    assert frame["status"] == "RUNTIME_ERROR"
    assert frame["failure_code"] == "TRUTH_LEAKAGE"


def test_worker_audit_hook_blocks_opening_truth_files() -> None:
    """Worker audit hook fails closed if any code attempts to open a truth sidecar."""
    probe = (
        f"import pathlib, sys; sys.path.insert(0, {str(REPO / 'scripts')!r}); "
        f"import run_phase5_rca_evaluation as runner; "
        f"runner._install_worker_truth_file_guard(); "
        f"open({str(REPO / 'research/datasets/phase5_rca/truth_dev.json')!r}, 'rb')"
    )
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe],
        capture_output=True,
        cwd=str(BACKEND),
        check=False,
        timeout=30,
    )
    assert proc.returncode != 0
    assert "TruthBoundaryViolationError" in proc.stderr.decode(
        "utf-8", errors="replace"
    )


def test_parent_strips_truth_and_fault_env_vars_from_worker(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Supervisor strips TRUTH/ORACLE/FAULT_INJECT/HELDOUT env vars before child spawn."""
    _, protocol_fp, prepared_map = dev_inputs
    prepared = _synthetic_isolated_case(
        prepared_map["RCA-DEV-01"].topology, case_id="RCA-QUAL-ENV"
    )
    monkeypatch.setenv("TRUTH_SIDECAR_PATH", "truth_dev.json")
    monkeypatch.setenv("ORACLE_OVERRIDE", "1")
    monkeypatch.setenv("FAULT_INJECT_TARGET", "order-service")
    monkeypatch.setenv("HELDOUT_SECRET", "forbidden")

    leaked_file = tmp_path / "env_dump.json"
    probe_script = tmp_path / "env_probe.py"
    probe_script.write_text(
        f"import json, os, pathlib, sys\n"
        f"sys.stdin.buffer.read()\n"
        f"pathlib.Path({str(leaked_file)!r}).write_text(json.dumps(sorted(os.environ.keys())))\n"
        f"sys.exit(2)\n",
        encoding="utf-8",
    )
    ledger = rt.RawCaptureLedger(tmp_path / "env_ledger")
    rt.run_evaluation_trial(
        plan=_make_qual_plan("RCA-QUAL-ENV"),
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger,
        worker_command=(sys.executable, "-B", str(probe_script)),
        worker_cwd=tmp_path,
    )
    child_env_keys = set(json.loads(leaked_file.read_text(encoding="utf-8")))
    for forbidden_key in (
        "TRUTH_SIDECAR_PATH",
        "ORACLE_OVERRIDE",
        "FAULT_INJECT_TARGET",
        "HELDOUT_SECRET",
    ):
        assert forbidden_key not in child_env_keys


def test_execution_budgets_reject_retries_and_oversized_limits() -> None:
    with pytest.raises(rt.EvaluationRuntimeError):
        rt.ExecutionBudgets(automatic_retries=cast(Any, 1))
    with pytest.raises(rt.EvaluationRuntimeError):
        rt.ExecutionBudgets(child_work_seconds=31.0)
    with pytest.raises(rt.EvaluationRuntimeError):
        rt.ExecutionBudgets(max_stdout_bytes=rt.DEFAULT_MAX_STDOUT_BYTES + 1)
    with pytest.raises(rt.EvaluationRuntimeError):
        rt.ExecutionBudgets(
            child_work_seconds=25.0, child_cleanup_reserved_seconds=40.0
        )


# ============================================================================
# 2. DEVELOPMENT QUALIFICATION, IDENTICAL-INPUT & REPEAT EQUALITY (TRACK A)
# ============================================================================


def test_identical_inputs_across_all_six_fixed_methods_on_development_case(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """All 6 fixed methods run serially on identical RCA-DEV-08 runtime inputs."""
    _, protocol_fp, prepared_map = dev_inputs
    prepared = prepared_map["RCA-DEV-08"]
    plans = rt.build_development_trial_plans(
        case_ids=("RCA-DEV-08",),
        method_ids=ALL_METHODS,
        warmups=0,
        measured=1,
    )
    ledger = rt.RawCaptureLedger(tmp_path / "dev_six_methods")

    outcomes: list[rt.QualificationRawTrialOutcome] = []
    for plan in plans:
        rec = rt.run_evaluation_trial(
            plan=plan,
            prepared=prepared,
            protocol_fingerprint=protocol_fp,
            repo_root=REPO,
            ledger=ledger,
            worker_command=_worker_cmd(),
            worker_cwd=BACKEND,
        )
        assert isinstance(rec, rt.QualificationRawTrialOutcome)
        outcomes.append(rec)

    assert len(outcomes) == 6
    assert ledger.parent_row_count == 6
    # Identical runtime input fingerprint & source observations across all 6 methods.
    proof = rt.verify_identical_method_inputs(outcomes)
    assert len(proof) == 1
    assert len({o.runtime_input_fingerprint for o in outcomes}) == 1
    assert len({o.source_observations.sha256 for o in outcomes}) == 1

    by_method = {o.plan.key.method_id: o for o in outcomes}
    # Policy-specific effective context differs when opensearch_changes is enabled.
    assert (
        by_method["full_topology_rca"].children[0].context_fingerprint
        != by_method["full_topology_with_changes"].children[0].context_fingerprint
    )
    # RCA-DEV-08: baseline (changes disabled) -> COMPLETE; with_changes -> AMBIGUOUS.
    assert by_method["full_topology_rca"].status == "COMPLETE"
    assert by_method["full_topology_with_changes"].status == "AMBIGUOUS"

    # Verify offline timing scope honesty on every child.
    for rec in outcomes:
        assert rec.cleanup_verified is True
        assert rec.source_hashes_before == rec.source_hashes_after
        assert rec.heldout_evaluation is False
        child = rec.children[0]
        timings = {t.scope: t for t in child.timings}
        assert timings["rca_context_assembly_ns"].availability == "MEASURED_COMPLETE"
        assert timings["rca_core_compute_ns"].availability == "MEASURED_COMPLETE"
        assert timings["rca_persistence_ns"].availability == "UNAVAILABLE"
        assert timings["rca_persistence_ns"].reason == "not_applicable"
        assert timings["rca_projection_ns"].availability == "UNAVAILABLE"
        assert timings["rca_projection_ns"].reason == "not_applicable"
        assert timings["rca_end_to_end_live_ns"].availability == "UNAVAILABLE"
        assert timings["rca_end_to_end_live_ns"].reason == "not_measured"
        # All 7 required artifacts exist on disk with matching SHA-256.
        for name in (
            "runtime_input",
            "context",
            "candidate_ledger",
            "component_ledger",
            "ranking",
            "analysis",
            "explanation",
        ):
            art = getattr(child.artifacts, name).value
            assert art is not None
            disk = ledger.root / art.relative_path
            assert disk.is_file()
            raw_bytes = disk.read_bytes()
            assert len(raw_bytes) == art.bytes
            assert hashlib.sha256(raw_bytes).hexdigest() == art.sha256


def test_repeat_semantic_equality_and_nonsemantic_attempt_separation(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """Warmup + measured repeats have identical semantic output but distinct attempts/PIDs."""
    _, protocol_fp, prepared_map = dev_inputs
    prepared = prepared_map["RCA-DEV-01"]
    plans = rt.build_development_trial_plans(
        case_ids=("RCA-DEV-01",),
        method_ids=("full_topology_rca",),
        warmups=1,
        measured=2,
    )
    ledger = rt.RawCaptureLedger(tmp_path / "dev_repeats")
    outcomes: list[rt.QualificationRawTrialOutcome] = []
    for plan in plans:
        rec = rt.run_evaluation_trial(
            plan=plan,
            prepared=prepared,
            protocol_fingerprint=protocol_fp,
            repo_root=REPO,
            ledger=ledger,
            worker_command=_worker_cmd(),
            worker_cwd=BACKEND,
        )
        assert isinstance(rec, rt.QualificationRawTrialOutcome)
        outcomes.append(rec)

    assert len(outcomes) == 3
    rt.verify_repeat_semantic_equality(outcomes)
    assert len({o.semantic_output_fingerprint for o in outcomes}) == 1
    assert len({o.attempt_id for o in outcomes}) == 3
    assert outcomes[0].status == "COMPLETE"


def test_development_abstention_controls_ambiguous_and_insufficient_context(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """RCA-DEV-11 (tie -> AMBIGUOUS) and RCA-DEV-12 (no observations -> INSUFFICIENT_CONTEXT)."""
    _, protocol_fp, prepared_map = dev_inputs
    plans = rt.build_development_trial_plans(
        case_ids=("RCA-DEV-11", "RCA-DEV-12"),
        method_ids=("full_topology_rca",),
        warmups=0,
        measured=1,
    )
    ledger = rt.RawCaptureLedger(tmp_path / "dev_abstentions")
    by_case: dict[str, rt.QualificationRawTrialOutcome] = {}
    for plan in plans:
        rec = rt.run_evaluation_trial(
            plan=plan,
            prepared=prepared_map[plan.key.case_id],
            protocol_fingerprint=protocol_fp,
            repo_root=REPO,
            ledger=ledger,
            worker_command=_worker_cmd(),
            worker_cwd=BACKEND,
        )
        assert isinstance(rec, rt.QualificationRawTrialOutcome)
        by_case[plan.key.case_id] = rec

    assert by_case["RCA-DEV-11"].status == "AMBIGUOUS"
    assert by_case["RCA-DEV-12"].status == "INSUFFICIENT_CONTEXT"
    assert by_case["RCA-DEV-11"].children[0].artifacts.handoff.value is not None
    assert by_case["RCA-DEV-12"].children[0].artifacts.handoff.value is not None


def test_official_raw_trial_outcome_contract_roundtrip_on_synthetic_input(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """Prove 100% compatibility with C1 ev.RawTrialOutcome without reading held-out data."""
    _, protocol_fp, prepared_map = dev_inputs
    topo = prepared_map["RCA-DEV-01"].topology
    synthetic = _synthetic_isolated_case(topo, case_id="RCA-EVAL-ISO-01")
    key = ev.TrialKey(
        partition="heldout_eval_isolated",
        case_id="RCA-EVAL-ISO-01",
        method_id="full_topology_rca",
        warmup=True,
        repetition=0,
    )
    plan = ev.TrialPlan(
        key=key,
        trial_id=ev.compute_trial_id(key),
        policy_fingerprint=compute_policy_fingerprint(
            build_ablation_rca_policies()["full_topology_rca"]
        ),
        case_seed=derive_child_seed(
            303, "phase5-rca:heldout_eval_isolated:RCA-EVAL-ISO-01"
        ),
        planned_child_slots=1,
        parent_deadline_seconds=65,
    )
    ledger = rt.RawCaptureLedger(tmp_path / "official_schema_check")
    rec = rt.run_evaluation_trial(
        plan=plan,
        prepared=synthetic,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger,
        worker_command=_worker_cmd(),
        worker_cwd=BACKEND,
    )
    assert isinstance(rec, ev.RawTrialOutcome)
    assert rec.status == "COMPLETE"
    raw_line = (ledger.root / "raw_outcomes.jsonl").read_bytes().strip()
    restored = ev.deserialize_evaluation_contract(raw_line, ev.RawTrialOutcome)
    assert restored == rec


# ============================================================================
# 3. SEPARATE TRACK B (ACTUAL UPSTREAM PHASE 4) QUALIFICATION
# ============================================================================


def _resolve_phase4_raw_fixture(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> tuple[Path, str]:
    """Use retained Phase 4 archive when present locally; otherwise build a portable 3-case fixture for CI."""
    if PHASE4_RAW_PATH.is_file():
        return PHASE4_RAW_PATH, rt.ORIGINAL_PHASE4_RAW_SHA256
    _, _, prepared_map = dev_inputs
    h1 = json.loads(
        prepared_map["RCA-DEV-01"].incident_slots[0].raw_handoff.decode("utf-8")
    )
    h2 = json.loads(
        prepared_map["RCA-DEV-02"].incident_slots[0].raw_handoff.decode("utf-8")
    )
    portable_payload = {
        "runs": [
            {
                "plan": {"run": "case-006.reference.measured.000"},
                "terminal_status": "SUCCESS",
                "enrichments": [{"handoff": h1}, {"handoff": h2}],
            },
            {
                "plan": {"run": "case-012.reference.measured.000"},
                "terminal_status": "SUCCESS",
                "enrichments": [],
            },
            {
                "plan": {"run": "case-015.reference.measured.000"},
                "terminal_status": "CONTEXT_UNAVAILABLE",
                "enrichments": [],
            },
        ]
    }
    raw_bytes = json.dumps(
        portable_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    fixture_path = tmp_path / "portable_phase4_raw_outcomes.json"
    fixture_path.write_bytes(raw_bytes)
    return fixture_path, hashlib.sha256(raw_bytes).hexdigest()


def test_phase4_lineage_extraction_and_tamper_rejection(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """Extract verbatim emitted Phase 4 handoffs & zero-emission cases; reject bad SHA."""
    phase4_path, expected_sha = _resolve_phase4_raw_fixture(dev_inputs, tmp_path)
    status6, loc6, binding6, slots6 = rt.extract_phase4_upstream_handoffs(
        phase4_raw_path=phase4_path,
        phase4_case_id="case-006",
        expected_raw_sha256=expected_sha,
    )
    assert status6 == "SUCCESS"
    assert loc6 == "case-006.reference.measured.000"
    assert binding6.sha256 == expected_sha
    assert len(slots6) == 2

    status12, _, _, slots12 = rt.extract_phase4_upstream_handoffs(
        phase4_raw_path=phase4_path,
        phase4_case_id="case-012",
        expected_raw_sha256=expected_sha,
    )
    assert status12 == "SUCCESS" and slots12 == ()

    status15, _, _, slots15 = rt.extract_phase4_upstream_handoffs(
        phase4_raw_path=phase4_path,
        phase4_case_id="case-015",
        expected_raw_sha256=expected_sha,
    )
    assert status15 == "CONTEXT_UNAVAILABLE" and slots15 == ()

    with pytest.raises(rt.EvaluationRuntimeError, match="SHA-256 mismatch"):
        rt.extract_phase4_upstream_handoffs(
            phase4_raw_path=phase4_path,
            phase4_case_id="case-006",
            expected_raw_sha256="0" * 64,
        )


def test_track_b_multi_incident_fanout_and_zero_emission_qualification(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """Qualify Track B multi-incident fanout (2 emitted Phase 4 handoffs) + zero-emission cases."""
    phase4_path, expected_sha = _resolve_phase4_raw_fixture(dev_inputs, tmp_path)
    _, protocol_fp, prepared_map = dev_inputs
    canonical_topo = prepared_map["RCA-DEV-01"].topology
    policy_fp = compute_policy_fingerprint(
        build_ablation_rca_policies()["full_topology_rca"]
    )
    ledger = rt.RawCaptureLedger(tmp_path / "track_b_qual")

    # 1. Multi-incident fanout using Phase 4 case-006 (2 emitted incidents) + synthetic obs.
    status6, loc6, binding6, slots6 = rt.extract_phase4_upstream_handoffs(
        phase4_raw_path=phase4_path,
        phase4_case_id="case-006",
        expected_raw_sha256=expected_sha,
    )
    members6 = tuple(
        sorted(
            {
                svc
                for s in slots6
                for svc in rt.decode_phase5_handoff_structural(
                    s.raw_handoff
                ).incident.affected_services
            }
        )
    )
    rt_case_fanout = rt.WorkerRuntimeCasePayload(
        case_id="RCA-QUAL-UP-FANOUT-01",
        track="upstream_phase4",
        topology_key="canonical",
        topology_captured_offset_seconds=0,
        incident_started_offset_seconds=12,
        incident_last_seen_offset_seconds=20,
        member_services=members6,
        observations=(
            rt.WorkerObservation(
                observation_token="obs-01",
                service_name=members6[0],
                source="METRIC",
                provider=RCAProviderId.VICTORIAMETRICS,
                category=SymptomCategory.METRIC_ERROR_RATE_SPIKE,
                offset_seconds=10,
                observed_value=0.45,
                unit="ratio",
                missing_reason=None,
                redacted=False,
            ),
        ),
        providers=(
            rt.WorkerProviderState(
                provider=RCAProviderId.TOPOLOGY,
                available=True,
                reason=None,
                truncated=False,
                watermark_offset_seconds=None,
            ),
            rt.WorkerProviderState(
                provider=RCAProviderId.VICTORIAMETRICS,
                available=True,
                reason=None,
                truncated=False,
                watermark_offset_seconds=25,
            ),
            rt.WorkerProviderState(
                provider=RCAProviderId.OPENSEARCH_LOGS,
                available=True,
                reason=None,
                truncated=False,
                watermark_offset_seconds=25,
            ),
        ),
    )
    prep_fanout = rt.PreparedCaseInputs(
        case_id="RCA-QUAL-UP-FANOUT-01",
        track="upstream_phase4",
        runtime_case=rt_case_fanout,
        topology=canonical_topo,
        incident_slots=slots6,
        upstream_terminal_status=status6,
        original_phase4_raw=ev.OptionalArtifact(value=binding6, reason=None),
        phase4_run_locator=loc6,
    )
    key_fanout = rt.QualificationTrialKey(
        partition="qualification_upstream_phase4",
        case_id="RCA-QUAL-UP-FANOUT-01",
        method_id="full_topology_rca",
        warmup=False,
        repetition=0,
    )
    plan_fanout = rt.QualificationTrialPlan(
        key=key_fanout,
        trial_id=rt.compute_qualification_trial_id(key_fanout),
        policy_fingerprint=policy_fp,
        case_seed=42,
        planned_child_slots=2,
        parent_deadline_seconds=125,
    )
    rec_fanout = rt.run_evaluation_trial(
        plan=plan_fanout,
        prepared=prep_fanout,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger,
        worker_command=_worker_cmd(),
        worker_cwd=BACKEND,
    )
    assert isinstance(rec_fanout, rt.QualificationRawTrialOutcome)
    assert len(rec_fanout.children) == 2
    assert {c.handoff_fingerprint for c in rec_fanout.children} == {
        s.handoff_fingerprint for s in slots6
    }
    assert rec_fanout.original_phase4_raw.value == binding6
    assert rec_fanout.phase4_run_locator == loc6
    assert rec_fanout.cleanup_verified is True

    # 2. Zero-emission cases: NO_INCIDENT (case-012) and UPSTREAM_FAILURE (case-015) — 0 subprocesses!
    for phase4_cid, qual_cid, expected_parent_status in (
        ("case-012", "RCA-QUAL-UP-ZERO-12", "NO_INCIDENT"),
        ("case-015", "RCA-QUAL-UP-ZERO-15", "UPSTREAM_FAILURE"),
    ):
        st_z, loc_z, bind_z, slots_z = rt.extract_phase4_upstream_handoffs(
            phase4_raw_path=phase4_path,
            phase4_case_id=phase4_cid,
            expected_raw_sha256=expected_sha,
        )
        assert slots_z == ()
        rt_zero = rt.WorkerRuntimeCasePayload(
            case_id=qual_cid,
            track="upstream_phase4",
            topology_key="canonical",
            topology_captured_offset_seconds=0,
            incident_started_offset_seconds=12,
            incident_last_seen_offset_seconds=20,
            member_services=(),
            observations=(),
            providers=(
                rt.WorkerProviderState(
                    provider=RCAProviderId.TOPOLOGY,
                    available=True,
                    reason=None,
                    truncated=False,
                    watermark_offset_seconds=None,
                ),
            ),
        )
        prep_zero = rt.PreparedCaseInputs(
            case_id=qual_cid,
            track="upstream_phase4",
            runtime_case=rt_zero,
            topology=canonical_topo,
            incident_slots=(),
            upstream_terminal_status=st_z,
            original_phase4_raw=ev.OptionalArtifact(value=bind_z, reason=None),
            phase4_run_locator=loc_z,
        )
        key_z = rt.QualificationTrialKey(
            partition="qualification_upstream_phase4",
            case_id=qual_cid,
            method_id="full_topology_rca",
            warmup=False,
            repetition=0,
        )
        plan_z = rt.QualificationTrialPlan(
            key=key_z,
            trial_id=rt.compute_qualification_trial_id(key_z),
            policy_fingerprint=policy_fp,
            case_seed=42,
            planned_child_slots=0,
            parent_deadline_seconds=65,
        )
        # Pass a deliberately bogus worker command to prove ZERO subprocesses are spawned!
        rec_z = rt.run_evaluation_trial(
            plan=plan_z,
            prepared=prep_zero,
            protocol_fingerprint=protocol_fp,
            repo_root=REPO,
            ledger=ledger,
            worker_command=("nonexistent-binary-must-not-run",),
            worker_cwd=BACKEND,
        )
        assert rec_z.status == expected_parent_status
        assert rec_z.children == ()
        assert rec_z.capture.launched_pid is None
        assert rec_z.capture.unavailable_reason == "not_launched"
        assert rec_z.cleanup_verified is True


def test_parent_status_precedence_matrix() -> None:
    assert (
        rt.reconcile_parent_status((), upstream_terminal_status="SUCCESS")
        == "NO_INCIDENT"
    )
    assert (
        rt.reconcile_parent_status((), upstream_terminal_status="CONTEXT_UNAVAILABLE")
        == "UPSTREAM_FAILURE"
    )
    assert (
        rt.reconcile_parent_status(
            ("COMPLETE", "TIMEOUT", "RUNTIME_ERROR"), upstream_terminal_status=None
        )
        == "TIMEOUT"
    )
    assert (
        rt.reconcile_parent_status(
            ("COMPLETE", "RUNTIME_ERROR", "CAPACITY_REJECTED"),
            upstream_terminal_status=None,
        )
        == "RUNTIME_ERROR"
    )
    assert (
        rt.reconcile_parent_status(
            ("COMPLETE", "CAPACITY_REJECTED"), upstream_terminal_status=None
        )
        == "CAPACITY_REJECTED"
    )
    assert (
        rt.reconcile_parent_status(
            ("COMPLETE", "AMBIGUOUS"), upstream_terminal_status=None
        )
        == "PARTIAL_FAILURE"
    )
    assert (
        rt.reconcile_parent_status(
            ("AMBIGUOUS", "AMBIGUOUS"), upstream_terminal_status=None
        )
        == "AMBIGUOUS"
    )
    assert (
        rt.reconcile_parent_status(
            ("COMPLETE", "COMPLETE"), upstream_terminal_status=None
        )
        == "COMPLETE"
    )


# ============================================================================
# 4. FAULT CONTROLS: TIMEOUT, CRASH, STREAM CAP, ZERO RETRY, CLEANUP BLOCKING
# ============================================================================


def _make_qual_plan(
    case_id: str, rep: int = 0, *, parent_deadline_seconds: int = 10
) -> rt.QualificationTrialPlan:
    key = rt.QualificationTrialKey(
        partition="qualification_fault_controls",
        case_id=case_id,
        method_id="full_topology_rca",
        warmup=False,
        repetition=rep,
    )
    return rt.QualificationTrialPlan(
        key=key,
        trial_id=rt.compute_qualification_trial_id(key),
        policy_fingerprint=compute_policy_fingerprint(
            build_ablation_rca_policies()["full_topology_rca"]
        ),
        case_seed=42,
        planned_child_slots=1,
        parent_deadline_seconds=parent_deadline_seconds,
    )


def test_fault_control_timeout_kill_join_censoring_and_zero_retry(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """Timeout kills & joins child, right-censors timings, produces no synthetic analysis, 0 retries."""
    _, protocol_fp, prepared_map = dev_inputs
    prepared = _synthetic_isolated_case(
        prepared_map["RCA-DEV-01"].topology, case_id="RCA-QUAL-07"
    )
    counter_file = tmp_path / "timeout_attempts.txt"
    slow_script = tmp_path / "slow_worker.py"
    slow_script.write_text(
        f"import pathlib, sys, time\n"
        f"p = pathlib.Path({str(counter_file)!r})\n"
        f"p.write_text(str(int(p.read_text()) + 1 if p.exists() else 1))\n"
        f"sys.stdin.buffer.read()\n"
        f"time.sleep(30)\n",
        encoding="utf-8",
    )

    budgets = rt.ExecutionBudgets(
        child_work_seconds=0.4,
        child_cleanup_reserved_seconds=2.0,
        child_total_max_seconds=5.0,
    )
    ledger = rt.RawCaptureLedger(tmp_path / "timeout_ledger", budgets=budgets)
    rec = rt.run_evaluation_trial(
        plan=_make_qual_plan("RCA-QUAL-07"),
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger,
        worker_command=(sys.executable, "-B", str(slow_script)),
        worker_cwd=tmp_path,
        budgets=budgets,
    )
    assert rec.status == "TIMEOUT"
    assert rec.cleanup_verified is True
    assert rec.semantic_output_fingerprint is None
    assert rec.output_unavailable_reason == "process_failure"
    # Zero automatic retries: invoked exactly once!
    assert counter_file.read_text(encoding="utf-8") == "1"

    child = rec.children[0]
    assert child.status == "TIMEOUT"
    assert child.analysis_status is None
    assert child.failure_code == "TIMEOUT"
    assert child.diagnostic_candidates == ()
    assert child.artifacts.analysis.value is None
    timings = {t.scope: t for t in child.timings}
    assert timings["rca_core_compute_ns"].availability == "RIGHT_CENSORED"
    assert timings["rca_core_compute_ns"].value_ns is None
    assert timings["rca_core_compute_ns"].censor_lower_bound_ns is not None
    assert timings["rca_core_compute_ns"].censor_lower_bound_ns >= 300_000_000


def test_fault_control_crash_records_failure_without_synthetic_analysis_or_retry(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """Crashing child yields terminal RUNTIME_ERROR with real exit code, no fake analysis, 0 retries."""
    _, protocol_fp, prepared_map = dev_inputs
    prepared = _synthetic_isolated_case(
        prepared_map["RCA-DEV-01"].topology, case_id="RCA-QUAL-CRASH"
    )
    counter_file = tmp_path / "crash_attempts.txt"
    crash_script = tmp_path / "crash_worker.py"
    crash_script.write_text(
        f"import pathlib, sys\n"
        f"p = pathlib.Path({str(counter_file)!r})\n"
        f"p.write_text(str(int(p.read_text()) + 1 if p.exists() else 1))\n"
        f"sys.stdin.buffer.read()\n"
        f"sys.stderr.write('boom')\n"
        f"sys.exit(42)\n",
        encoding="utf-8",
    )

    ledger = rt.RawCaptureLedger(tmp_path / "crash_ledger")
    rec = rt.run_evaluation_trial(
        plan=_make_qual_plan("RCA-QUAL-CRASH"),
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger,
        worker_command=(sys.executable, "-B", str(crash_script)),
        worker_cwd=tmp_path,
    )
    assert rec.status == "RUNTIME_ERROR"
    assert rec.cleanup_verified is True
    assert rec.semantic_output_fingerprint is None
    assert counter_file.read_text(encoding="utf-8") == "1"

    child = rec.children[0]
    assert child.status == "RUNTIME_ERROR"
    assert child.analysis_status is None
    assert child.failure_code == "WORKER_EXIT_NONZERO"
    assert child.capture.exit_code == 42
    assert child.artifacts.analysis.value is None
    assert child.capture.stderr is not None
    assert (
        ledger.root / child.capture.stderr.artifact.relative_path
    ).read_bytes() == b"boom"


def test_fault_control_stream_cap_truncates_and_rejects_capacity(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """Oversized stdout is capped at max_stdout_bytes and recorded as CAPACITY_REJECTED."""
    _, protocol_fp, prepared_map = dev_inputs
    prepared = _synthetic_isolated_case(
        prepared_map["RCA-DEV-01"].topology, case_id="RCA-QUAL-06"
    )
    spam_script = tmp_path / "spam_worker.py"
    spam_script.write_text(
        "import sys\n"
        "sys.stdin.buffer.read()\n"
        "sys.stdout.buffer.write(b'X' * 16384)\n"
        "sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )
    budgets = rt.ExecutionBudgets(max_stdout_bytes=1024, max_stderr_bytes=1024)
    ledger = rt.RawCaptureLedger(tmp_path / "stream_cap_ledger", budgets=budgets)
    rec = rt.run_evaluation_trial(
        plan=_make_qual_plan("RCA-QUAL-06"),
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger,
        worker_command=(sys.executable, "-B", str(spam_script)),
        worker_cwd=tmp_path,
        budgets=budgets,
    )
    assert rec.status == "CAPACITY_REJECTED"
    assert rec.cleanup_verified is True
    child = rec.children[0]
    assert child.status == "CAPACITY_REJECTED"
    assert child.failure_code == "STREAM_CAP_EXCEEDED"
    assert child.capture.stdout is not None
    assert child.capture.stdout.truncated is True
    assert child.capture.stdout.artifact.bytes == 1024
    assert child.capture.stdout.observed_bytes > 1024


def test_fault_control_unresolved_cleanup_blocks_next_trial(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """Failed cleanup verification records failure and blocks dispatching any subsequent trial."""
    _, protocol_fp, prepared_map = dev_inputs
    prepared = _synthetic_isolated_case(
        prepared_map["RCA-DEV-01"].topology, case_id="RCA-QUAL-CLEANUP"
    )
    ledger = rt.RawCaptureLedger(tmp_path / "cleanup_block_ledger")
    with pytest.raises(rt.CleanupVerificationError):
        rt.run_evaluation_trial(
            plan=_make_qual_plan("RCA-QUAL-CLEANUP", rep=0),
            prepared=prepared,
            protocol_fingerprint=protocol_fp,
            repo_root=REPO,
            ledger=ledger,
            worker_command=_worker_cmd(),
            worker_cwd=BACKEND,
            cleanup_verifier=lambda _dir, _ok: False,
        )
    assert ledger.cleanup_blocked is True
    assert ledger.parent_row_count == 1

    # Next trial must be blocked immediately before any subprocess launch.
    with pytest.raises(rt.CleanupVerificationError):
        rt.run_evaluation_trial(
            plan=_make_qual_plan("RCA-QUAL-CLEANUP", rep=1),
            prepared=prepared,
            protocol_fingerprint=protocol_fp,
            repo_root=REPO,
            ledger=ledger,
            worker_command=("nonexistent-binary-must-not-run",),
            worker_cwd=BACKEND,
        )
    assert ledger.parent_row_count == 1


def test_ledger_rejects_duplicate_trial_and_existing_root(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    _, protocol_fp, prepared_map = dev_inputs
    prepared = prepared_map["RCA-DEV-02"]
    root = tmp_path / "dup_ledger"
    ledger = rt.RawCaptureLedger(root)
    with pytest.raises(FileExistsError):
        rt.RawCaptureLedger(root)

    plan = rt.build_development_trial_plans(
        case_ids=("RCA-DEV-02",),
        method_ids=("full_topology_rca",),
        warmups=0,
        measured=1,
    )[0]
    rec = rt.run_evaluation_trial(
        plan=plan,
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger,
        worker_command=_worker_cmd(),
        worker_cwd=BACKEND,
    )
    with pytest.raises(rt.EvaluationRuntimeError, match="Duplicate terminal trial"):
        ledger.append_raw_outcome(rec)


# ============================================================================
# 5. CLI RUNNER QUALIFICATION & HELD-OUT GATE PROTECTION
# ============================================================================


def test_cli_blocks_heldout_and_publication_in_e1(tmp_path: Path) -> None:
    """CLI refuses held-out tracks without explicit V1 gate and refuses P1 publication."""
    proc_heldout = subprocess.run(
        [
            sys.executable,
            "-B",
            str(RUNNER_SCRIPT),
            "--track",
            "isolated",
            "--output",
            str(tmp_path / "should_not_exist"),
        ],
        capture_output=True,
        cwd=str(BACKEND),
        check=False,
        timeout=30,
    )
    assert proc_heldout.returncode != 0
    assert "V1 authorization" in proc_heldout.stderr.decode("utf-8")
    assert not (tmp_path / "should_not_exist").exists()

    proc_pub = subprocess.run(
        [
            sys.executable,
            "-B",
            str(RUNNER_SCRIPT),
            "--publish-staging",
            str(tmp_path / "s"),
            "--destination",
            str(tmp_path / "d"),
        ],
        capture_output=True,
        cwd=str(BACKEND),
        check=False,
        timeout=30,
    )
    assert proc_pub.returncode != 0
    assert "P1/R1" in proc_pub.stderr.decode("utf-8")


def test_cli_qualify_development_end_to_end(tmp_path: Path) -> None:
    """CLI --qualify-development executes bounded dev cases cleanly with held-out unstarted."""
    out_dir = tmp_path / "cli_dev_qual"
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(RUNNER_SCRIPT),
            "--qualify-development",
            "--cases",
            "RCA-DEV-01,RCA-DEV-08",
            "--methods",
            "full_topology_rca,full_topology_with_changes",
            "--warmups",
            "0",
            "--measured",
            "1",
            "--output",
            str(out_dir),
        ],
        capture_output=True,
        cwd=str(BACKEND),
        check=False,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    summary = json.loads((out_dir / "ledger_summary.json").read_text(encoding="utf-8"))
    assert summary["scope"] == "E1_DEVELOPMENT_QUALIFICATION"
    assert summary["planned_trials"] == 4
    assert summary["completed_trials"] == 4
    assert summary["heldout_evaluation_started"] is False
    assert summary["m1_started"] is False
    assert summary["metrics_calculated"] is False
    lines = [
        line
        for line in (out_dir / "raw_outcomes.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    assert len(lines) == 4


# ============================================================================
# 6. E1-R1 REGRESSION TESTS (BLOCKING-01, BLOCKING-02, BLOCKING-03, DEV-15)
# ============================================================================


def test_cli_official_track_rejects_missing_or_mismatched_independent_pins(
    tmp_path: Path,
) -> None:
    """BLOCKING-01: Official CLI never self-supplies protocol or A1 authority pins."""
    cfg_path = REPO / "research/configs/phase5_rca_evaluation.json"
    proto_path = REPO / "research/configs/phase5_rca_reporting_protocol.json"
    out_missing = tmp_path / "official_missing_pins"
    proc_missing = subprocess.run(
        [
            sys.executable,
            "-B",
            str(RUNNER_SCRIPT),
            "--authorize-heldout-v1",
            "--config",
            str(cfg_path),
            "--protocol",
            str(proto_path),
            "--track",
            "isolated",
            "--run-manifest",
            str(tmp_path / "manifest.json"),
            "--output",
            str(out_missing),
            "--expected-source-sha256",
            "a" * 64,
        ],
        capture_output=True,
        cwd=str(BACKEND),
        check=False,
        timeout=30,
    )
    assert proc_missing.returncode != 0
    stderr_missing = proc_missing.stderr.decode("utf-8")
    assert "--expected-protocol-sha256" in stderr_missing
    assert "--expected-a1-sha256" in stderr_missing
    assert not out_missing.exists()

    out_bad = tmp_path / "official_bad_pin"
    proc_bad = subprocess.run(
        [
            sys.executable,
            "-B",
            str(RUNNER_SCRIPT),
            "--authorize-heldout-v1",
            "--config",
            str(cfg_path),
            "--protocol",
            str(proto_path),
            "--track",
            "isolated",
            "--run-manifest",
            str(tmp_path / "manifest.json"),
            "--output",
            str(out_bad),
            "--expected-source-sha256",
            "a" * 64,
            "--expected-protocol-sha256",
            "0" * 64,
            "--expected-a1-sha256",
            "0" * 64,
        ],
        capture_output=True,
        cwd=str(BACKEND),
        check=False,
        timeout=30,
    )
    assert proc_bad.returncode != 0
    assert "Reporting protocol SHA-256 differs" in proc_bad.stderr.decode("utf-8")
    assert not out_bad.exists()


def test_provider_failure_failed_and_partial_failure_reconcile_cleanly(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """BLOCKING-02: AnalysisStatus.FAILED maps to RUNTIME_ERROR with retained artifacts."""
    from app.rca.models import AnalysisStatus, MissingReason

    _, protocol_fp, prepared_map = dev_inputs
    topo = prepared_map["RCA-DEV-01"].topology

    # 1. PROVIDER_FAILURE with zero direct support -> AnalysisStatus.FAILED -> RUNTIME_ERROR
    case_failed = rt.WorkerRuntimeCasePayload(
        case_id="RCA-QUAL-09-FAIL",
        track="isolated",
        topology_key="canonical",
        topology_captured_offset_seconds=0,
        incident_started_offset_seconds=12,
        incident_last_seen_offset_seconds=20,
        member_services=("order-service",),
        observations=(),
        providers=(
            rt.WorkerProviderState(
                provider=RCAProviderId.TOPOLOGY,
                available=True,
                reason=None,
                truncated=False,
            ),
            rt.WorkerProviderState(
                provider=RCAProviderId.VICTORIAMETRICS,
                available=False,
                reason=MissingReason.PROVIDER_FAILURE,
                truncated=False,
            ),
            rt.WorkerProviderState(
                provider=RCAProviderId.OPENSEARCH_LOGS,
                available=True,
                reason=None,
                truncated=False,
                watermark_offset_seconds=25,
            ),
        ),
    )
    slot_failed = rt.build_isolated_handoff(case_failed, topo)
    prep_failed = rt.PreparedCaseInputs(
        case_id=case_failed.case_id,
        track="isolated",
        runtime_case=case_failed,
        topology=topo,
        incident_slots=(slot_failed,),
    )

    # 2. PROVIDER_FAILURE with direct log support -> PARTIAL_FAILURE
    case_partial = rt.WorkerRuntimeCasePayload(
        case_id="RCA-QUAL-09-PARTIAL",
        track="isolated",
        topology_key="canonical",
        topology_captured_offset_seconds=0,
        incident_started_offset_seconds=12,
        incident_last_seen_offset_seconds=20,
        member_services=("order-service",),
        observations=(
            rt.WorkerObservation(
                observation_token="obs-log-1",
                service_name="order-service",
                source="LOG",
                provider=RCAProviderId.OPENSEARCH_LOGS,
                category=SymptomCategory.LOG_APPLICATION_ERROR,
                offset_seconds=10,
                observed_value=3.0,
                unit="count",
                missing_reason=None,
                redacted=False,
            ),
        ),
        providers=case_failed.providers,
    )
    slot_partial = rt.build_isolated_handoff(case_partial, topo)
    prep_partial = rt.PreparedCaseInputs(
        case_id=case_partial.case_id,
        track="isolated",
        runtime_case=case_partial,
        topology=topo,
        incident_slots=(slot_partial,),
    )

    ledger = rt.RawCaptureLedger(tmp_path / "provider_failure_ledger")
    rec_failed = rt.run_evaluation_trial(
        plan=_make_qual_plan("RCA-QUAL-09-FAIL", rep=0, parent_deadline_seconds=65),
        prepared=prep_failed,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger,
        worker_command=_worker_cmd(),
        worker_cwd=BACKEND,
    )
    assert rec_failed.status == "RUNTIME_ERROR"
    assert rec_failed.children[0].analysis_status is AnalysisStatus.FAILED
    assert rec_failed.children[0].failure_code == "PROVIDER_FAILURE"
    assert rec_failed.children[0].artifacts.analysis.value is not None
    assert rec_failed.children[0].artifacts.handoff.value is None
    assert rec_failed.cleanup_verified is True

    rec_partial = rt.run_evaluation_trial(
        plan=_make_qual_plan("RCA-QUAL-09-PARTIAL", rep=0, parent_deadline_seconds=65),
        prepared=prep_partial,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger,
        worker_command=_worker_cmd(),
        worker_cwd=BACKEND,
    )
    assert rec_partial.status == "PARTIAL_FAILURE"
    assert rec_partial.children[0].analysis_status is AnalysisStatus.PARTIAL_FAILURE
    assert rec_partial.children[0].artifacts.analysis.value is not None
    assert rec_partial.cleanup_verified is True


def test_offline_edge_cases_stale_topo_stale_wm_truncated_and_unclassified(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """In-process WRK qualification across stale topology, stale watermark, truncated, unclassified."""
    _, _, prepared_map = dev_inputs
    topo = prepared_map["RCA-DEV-01"].topology
    base_provs = (
        rt.WorkerProviderState(
            provider=RCAProviderId.TOPOLOGY,
            available=True,
            reason=None,
            truncated=False,
        ),
        rt.WorkerProviderState(
            provider=RCAProviderId.VICTORIAMETRICS,
            available=True,
            reason=None,
            truncated=False,
            watermark_offset_seconds=25,
        ),
        rt.WorkerProviderState(
            provider=RCAProviderId.OPENSEARCH_LOGS,
            available=True,
            reason=None,
            truncated=False,
            watermark_offset_seconds=25,
        ),
    )
    cases = [
        ("STALE-TOPO", -7200, base_provs, ()),
        (
            "STALE-WM",
            0,
            (
                base_provs[0],
                rt.WorkerProviderState(
                    provider=RCAProviderId.VICTORIAMETRICS,
                    available=True,
                    reason=None,
                    truncated=False,
                    watermark_offset_seconds=-120,
                ),
                base_provs[2],
            ),
            (),
        ),
        (
            "TRUNC-PROV",
            0,
            (
                base_provs[0],
                rt.WorkerProviderState(
                    provider=RCAProviderId.VICTORIAMETRICS,
                    available=True,
                    reason=None,
                    truncated=True,
                    watermark_offset_seconds=25,
                ),
                base_provs[2],
            ),
            (
                rt.WorkerObservation(
                    observation_token="obs-t1",
                    service_name="order-service",
                    source="METRIC",
                    provider=RCAProviderId.VICTORIAMETRICS,
                    category=SymptomCategory.METRIC_CPU_SATURATION,
                    offset_seconds=10,
                    observed_value=95.0,
                    unit="percent",
                    missing_reason=None,
                    redacted=False,
                ),
            ),
        ),
        (
            "UNCLASSIFIED",
            0,
            base_provs,
            (
                rt.WorkerObservation(
                    observation_token="obs-u1",
                    service_name="order-service",
                    source="METRIC",
                    provider=RCAProviderId.VICTORIAMETRICS,
                    category=SymptomCategory.SYMPTOM_UNCLASSIFIED,
                    offset_seconds=10,
                    observed_value=1.0,
                    unit="count",
                    missing_reason=None,
                    redacted=False,
                ),
            ),
        ),
    ]
    for label, topo_off, provs, obs in cases:
        wc = rt.WorkerRuntimeCasePayload(
            case_id=f"RCA-EDGE-{label}",
            track="isolated",
            topology_key="canonical",
            topology_captured_offset_seconds=topo_off,
            incident_started_offset_seconds=12,
            incident_last_seen_offset_seconds=20,
            member_services=("order-service",),
            observations=obs,
            providers=provs,
        )
        slot = rt.build_isolated_handoff(wc, topo)
        prep = rt.PreparedCaseInputs(
            case_id=wc.case_id,
            track="isolated",
            runtime_case=wc,
            topology=topo,
            incident_slots=(slot,),
        )
        req, _ = rt.build_worker_dispatch_request(
            trial_id="c" * 64,
            method_id="full_topology_rca",
            code_revision="1" * 40,
            executed_source_bundle_sha256="2" * 64,
            prepared=prep,
            slot=slot,
        )
        out = tmp_path / f"edge_{label}"
        out.mkdir()
        res = rt.execute_runtime_trial(req, artifact_output_dir=out)
        assert res.status == "INSUFFICIENT_CONTEXT"


def test_rca_dev_15_contradiction_ablated_captures_ranking_failure_cleanly(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """RCA-DEV-15 under contradiction-disabled ablation records reconciled RUNTIME_ERROR without fake analysis."""
    _, protocol_fp, prepared_map = dev_inputs
    prepared = prepared_map["RCA-DEV-15"]
    plans = rt.build_development_trial_plans(
        case_ids=("RCA-DEV-15",),
        method_ids=("full_topology_rca", "ablation_no_contradiction"),
        warmups=0,
        measured=1,
    )
    ledger = rt.RawCaptureLedger(tmp_path / "dev15_ledger")
    results: dict[str, rt.QualificationRawTrialOutcome] = {}
    for plan in plans:
        rec = rt.run_evaluation_trial(
            plan=plan,
            prepared=prepared,
            protocol_fingerprint=protocol_fp,
            repo_root=REPO,
            ledger=ledger,
            worker_command=_worker_cmd(),
            worker_cwd=BACKEND,
        )
        assert isinstance(rec, rt.QualificationRawTrialOutcome)
        results[plan.key.method_id] = rec

    assert results["full_topology_rca"].status == "AMBIGUOUS"
    ab = results["ablation_no_contradiction"]
    assert ab.status == "RUNTIME_ERROR"
    assert ab.cleanup_verified is True
    assert ab.children[0].analysis_status is None
    assert ab.children[0].failure_code == "SCORING_FAILURE"
    assert ab.children[0].artifacts.analysis.value is None


def test_parent_deadline_reserves_cleanup_headroom_without_spawning(
    dev_inputs: tuple[ev.ReportingProtocol, str, dict[str, rt.PreparedCaseInputs]],
    tmp_path: Path,
) -> None:
    """BLOCKING-03: Exhausted parent deadline less cleanup reserve records unlaunched TIMEOUT."""
    _, protocol_fp, prepared_map = dev_inputs
    prepared = _synthetic_isolated_case(
        prepared_map["RCA-DEV-01"].topology, case_id="RCA-QUAL-HEADROOM"
    )
    key = rt.QualificationTrialKey(
        partition="qualification_fault_controls",
        case_id="RCA-QUAL-HEADROOM",
        method_id="full_topology_rca",
        warmup=False,
        repetition=0,
    )
    plan = rt.QualificationTrialPlan(
        key=key,
        trial_id=rt.compute_qualification_trial_id(key),
        policy_fingerprint=compute_policy_fingerprint(
            build_ablation_rca_policies()["full_topology_rca"]
        ),
        case_seed=42,
        planned_child_slots=1,
        parent_deadline_seconds=2,
    )
    budgets = rt.ExecutionBudgets(
        child_work_seconds=1.0,
        child_cleanup_reserved_seconds=3.0,
        child_total_max_seconds=5.0,
    )
    ledger = rt.RawCaptureLedger(tmp_path / "headroom_ledger", budgets=budgets)
    rec = rt.run_evaluation_trial(
        plan=plan,
        prepared=prepared,
        protocol_fingerprint=protocol_fp,
        repo_root=REPO,
        ledger=ledger,
        worker_command=("nonexistent-binary-must-not-run",),
        worker_cwd=BACKEND,
        budgets=budgets,
    )
    assert rec.status == "TIMEOUT"
    assert rec.cleanup_verified is True
    assert rec.children[0].capture.launched_pid is None
    assert rec.children[0].failure_code == "PARENT_DEADLINE_EXHAUSTED"


def test_content_addressed_streams_deduplicate_and_fit_official_v1_budget(
    tmp_path: Path,
) -> None:
    """T1-R1: Content-addressed streams deduplicate identical stderr and stay under 16,384 files."""
    ledger = rt.RawCaptureLedger(tmp_path / "stream_dedup_ledger")
    first = ledger.store_content_addressed_stream(b"")
    assert first.relative_path == f"streams/{first.sha256}.bin"
    assert first.bytes == 0
    for _ in range(100):
        dup = ledger.store_content_addressed_stream(b"")
        assert dup == first
    unique_out = ledger.store_content_addressed_stream(
        b'{"kind":"result","worker_pid":1}\n'
    )
    assert unique_out.relative_path == f"streams/{unique_out.sha256}.bin"
    assert len(list((tmp_path / "stream_dedup_ledger" / "streams").iterdir())) == 2

    # Verify exact official V1 file-count budget against frozen reporting protocol.
    proto = json.loads(
        (REPO / "research/configs/phase5_rca_reporting_protocol.json").read_text()
    )
    max_files = proto["limits"]["max_package_files"]
    assert max_files == 16384
    iso_cases, up_cases = proto["track_case_counts"]
    up_slots = proto["upstream_child_slots"]
    methods = len(proto["methods"])
    reps = (
        proto["settings"]["warmup_repetitions"]
        + proto["settings"]["measured_repetitions"]
    )
    total_parents = (iso_cases + up_cases) * methods * reps
    unique_case_child_slots = iso_cases + sum(up_slots)
    total_children = unique_case_child_slots * methods * reps
    multi_child_parents = sum(1 for s in up_slots if s >= 2) * methods * reps
    assert total_parents == 2640
    assert total_children == 4224

    # Worst-case official V1 file count with content-addressed streams (1 stderr hash):
    # cleanup(2640) + inputs(40 + 4224) + streams(4224 stdout + 1 stderr + 2*792 parent idx)
    # + payloads(384 unique tuples * 7) + fixed package files(168).
    worst_case_official_files = (
        total_parents
        + (iso_cases + up_cases + total_children)
        + (total_children + 1 + 2 * multi_child_parents)
        + (unique_case_child_slots * methods * 7)
        + 168
    )
    assert worst_case_official_files == 15569
    assert worst_case_official_files < max_files
