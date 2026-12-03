"""Task 5.3-TB1 — Runtime/truth separation unit and integration tests.

Verifies:
- Explicit closed operational allowlists reject both known forbidden truth keys
  and novel undeclared keys at top level and arbitrarily nested depths.
- Truth-only and simulator-control-only mutations leave runtime canonical bytes
  and semantic SHA-256 fingerprints strictly unchanged.
- Operational changes (``deployment_changed``) remain visible and affect runtime
  bytes/fingerprints.
- Simulated fault-control markers cannot masquerade as independently observed
  deployment evidence.
- All 8 canonical simulator scenarios project cleanly into truth-free runtime
  telemetry projections with simulator control markers segregated to sidecars.
- Frozen TB1 qualification controls (RCA-QUAL-03, RCA-QUAL-04, RCA-QUAL-05)
  are enforced by the runtime/truth boundary.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5, NAMESPACE_DNS

import pytest

from app.rca.config import (
    ALLOWED_OPERATIONAL_CHANGE_MARKERS,
    FORBIDDEN_SIMULATOR_SYSTEM_MARKERS,
    FORBIDDEN_TRUTH_KEYS,
)
from app.rca.errors import RCAContractError, RCASerializationError
from app.rca.fixtures import (
    CANONICAL_SCENARIO_IDS,
    load_and_verify_phase5_evaluation_bundle,
)
from app.rca.truth_boundary import (
    ALLOWED_RUNTIME_CASE_KEYS,
    ProjectedOperationalChange,
    ProjectedRuntimeLog,
    ProjectedRuntimeMetric,
    QuarantinedControlMarker,
    RuntimeTelemetryProjection,
    admit_runtime_case_payload,
    admit_runtime_dataset_payload,
    admit_runtime_projection_payload,
    assert_allowlisted_dict_tree,
    assert_truth_mutation_invariance,
    compute_runtime_fingerprint,
    project_evidence_record,
    project_metric_sample,
    project_scenario_run_to_runtime,
    project_telemetry_event,
    serialize_runtime_payload,
)
from app.simulator.runtime.runner import ScenarioRunner
from app.telemetry.query.models import EvidenceRecord, MetricSample
from app.telemetry.schemas import EventSeverity, EventType, TelemetryEvent

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASET_DIR = REPO_ROOT / "research" / "datasets" / "phase5_rca"
CONFIG_PATH = REPO_ROOT / "research" / "configs" / "phase5_rca_evaluation.json"

TENANT_ID = uuid5(NAMESPACE_DNS, "aegisops:tenant:default")
T0 = datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC)


def _sample_runtime_case_dict() -> dict[str, Any]:
    raw = json.loads((DATASET_DIR / "runtime_dev.json").read_text(encoding="utf-8"))
    return copy.deepcopy(raw["cases"][0])


def _sample_upstream_case_dict() -> dict[str, Any]:
    raw = json.loads(
        (DATASET_DIR / "runtime_eval_upstream.json").read_text(encoding="utf-8")
    )
    return copy.deepcopy(raw["cases"][0])


def _make_evidence_record(
    *,
    event_type: EventType,
    payload: dict[str, Any],
    event_id_seed: str = "ev-1",
    scenario_id: str = "bad-deployment-config",
    seed: int = 101,
    reproducibility_key: str = "repro-key-1",
    run_id: UUID | None = None,
    ingested_offset_seconds: float = 1.0,
) -> EvidenceRecord:
    return EvidenceRecord(
        event_id=uuid5(NAMESPACE_DNS, f"aegisops:test:{event_id_seed}"),
        event_time=T0,
        ingested_at=T0 + timedelta(seconds=ingested_offset_seconds),
        tenant_id=TENANT_ID,
        environment="simulation",
        service="order-service",
        event_type=event_type,
        severity=EventSeverity.WARNING,
        trace_id="trace-op-001",
        scenario_id=scenario_id,
        scenario_version="1.0.0",
        reproducibility_key=reproducibility_key,
        seed=seed,
        run_id=run_id or uuid5(NAMESPACE_DNS, "aegisops:run:1"),
        payload=payload,
    )


def _make_metric_sample(
    *,
    seed: int | None = 42,
    scenario_id: str | None = "cpu-saturation",
    run_id: UUID | None = None,
    metric: str = "cpu_utilization",
    value: float = 0.92,
    status_code: str | None = "200",
    outcome: str | None = "success",
) -> MetricSample:
    return MetricSample(
        event_id=uuid5(NAMESPACE_DNS, "aegisops:test:metric-1"),
        tenant_id=TENANT_ID,
        environment="simulation",
        service="order-service",
        timestamp=T0,
        metric=metric,
        value=value,
        status_code=status_code,
        outcome=outcome,
        seed=seed,
        scenario_id=scenario_id,
        run_id=run_id or uuid5(NAMESPACE_DNS, "aegisops:run:metric-1"),
    )


# ---------------------------------------------------------------------------
# 1. Explicit closed allowlist admission on frozen F1 runtime datasets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "filename",
    [
        "runtime_dev.json",
        "runtime_cal.json",
        "runtime_eval_isolated.json",
        "runtime_eval_upstream.json",
    ],
)
def test_frozen_runtime_datasets_pass_strict_allowlist_admission(filename: str) -> None:
    raw_bytes = (DATASET_DIR / filename).read_bytes()
    raw_dict = json.loads(raw_bytes.decode("utf-8"))

    admitted_from_bytes = admit_runtime_dataset_payload(raw_bytes)
    admitted_from_dict = admit_runtime_dataset_payload(raw_dict)

    bytes_a = serialize_runtime_payload(admitted_from_bytes)
    bytes_b = serialize_runtime_payload(admitted_from_dict)
    assert bytes_a == bytes_b

    fp_a = compute_runtime_fingerprint(admitted_from_bytes)
    fp_b = compute_runtime_fingerprint(admitted_from_dict)
    assert fp_a == fp_b == hashlib.sha256(bytes_a).hexdigest()

    for case_dict in raw_dict["cases"]:
        admitted_case = admit_runtime_case_payload(case_dict)
        case_bytes = serialize_runtime_payload(admitted_case)
        assert admit_runtime_case_payload(case_bytes) == admitted_case


# ---------------------------------------------------------------------------
# 2. Closed allowlist rejects BOTH forbidden truth keys AND novel undeclared keys
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("forbidden_key", sorted(FORBIDDEN_TRUTH_KEYS))
def test_admit_runtime_case_rejects_every_forbidden_truth_key_top_and_nested(
    forbidden_key: str,
) -> None:
    # Top-level forbidden key
    top_case = _sample_runtime_case_dict()
    top_case[forbidden_key] = "leaked-value"
    with pytest.raises(RCAContractError):
        admit_runtime_case_payload(top_case)

    # Nested inside observations[0]
    nested_obs = _sample_runtime_case_dict()
    nested_obs["observations"][0][forbidden_key] = "leaked-nested"
    with pytest.raises(RCAContractError):
        admit_runtime_case_payload(nested_obs)

    # Nested inside providers[0]
    nested_prov = _sample_runtime_case_dict()
    nested_prov["providers"][0][forbidden_key] = "leaked-provider"
    with pytest.raises(RCAContractError):
        admit_runtime_case_payload(nested_prov)

    # Nested inside upstream_grouping_outcome.incidents[0]
    nested_inc = _sample_upstream_case_dict()
    nested_inc["upstream_grouping_outcome"]["incidents"][0][forbidden_key] = (
        "leaked-inc"
    )
    with pytest.raises(RCAContractError):
        admit_runtime_case_payload(nested_inc)


@pytest.mark.parametrize(
    "undeclared_key",
    [
        "custom_hint",
        "oracle_label",
        "debug_tag",
        "simulator_note",
        "hidden_metadata",
    ],
)
def test_admit_runtime_case_rejects_novel_undeclared_keys_proving_allowlist(
    undeclared_key: str,
) -> None:
    # Top level
    top_case = _sample_runtime_case_dict()
    top_case[undeclared_key] = "undeclared"
    with pytest.raises(RCAContractError, match="Undeclared field"):
        admit_runtime_case_payload(top_case)

    # Nested in observation
    obs_case = _sample_runtime_case_dict()
    obs_case["observations"][0][undeclared_key] = {"deep": "secret"}
    with pytest.raises(RCAContractError, match="Undeclared field"):
        admit_runtime_case_payload(obs_case)

    # Nested in upstream_grouping_outcome
    up_case = _sample_upstream_case_dict()
    up_case["upstream_grouping_outcome"][undeclared_key] = 123
    with pytest.raises(RCAContractError, match="Undeclared field"):
        admit_runtime_case_payload(up_case)

    # Nested in dataset envelope
    raw_ds = json.loads((DATASET_DIR / "runtime_dev.json").read_text(encoding="utf-8"))
    raw_ds[undeclared_key] = True
    with pytest.raises(RCAContractError, match="Undeclared field"):
        admit_runtime_dataset_payload(raw_ds)


def test_admit_runtime_rejects_nested_container_in_scalar_leaf_and_bad_wire_json() -> (
    None
):
    bad_leaf = _sample_runtime_case_dict()
    bad_leaf["member_services"] = ["order-service", {"hidden": "truth"}]
    with pytest.raises(RCAContractError):
        admit_runtime_case_payload(bad_leaf)

    # Duplicate JSON wire keys rejected
    raw_case = _sample_runtime_case_dict()
    wire = json.dumps(raw_case).encode("utf-8")
    dup_wire = wire[:-1] + b',"case_id":"RCA-DEV-01"}'
    with pytest.raises(RCASerializationError):
        admit_runtime_case_payload(dup_wire)

    # Negative zero rejected on wire
    neg_zero_case = _sample_runtime_case_dict()
    neg_zero_case["observations"][0]["observed_value"] = -0.0
    with pytest.raises(RCAContractError):
        admit_runtime_case_payload(neg_zero_case)

    # Non-dict rejected by allowlist helper
    with pytest.raises(RCAContractError):
        assert_allowlisted_dict_tree(
            ["not-a-dict"], allowed_keys=ALLOWED_RUNTIME_CASE_KEYS
        )


@pytest.mark.parametrize("marker", sorted(FORBIDDEN_SIMULATOR_SYSTEM_MARKERS))
def test_admit_runtime_case_rejects_all_forbidden_simulator_markers(
    marker: str,
) -> None:
    bad_case = _sample_runtime_case_dict()
    bad_case["observations"][0]["observation_token"] = marker
    with pytest.raises(RCAContractError):
        admit_runtime_case_payload(bad_case)


# ---------------------------------------------------------------------------
# 3. Truth-only mutation invariance (frozen sidecars + real ScenarioRunner)
# ---------------------------------------------------------------------------


def test_truth_sidecar_mutations_leave_frozen_runtime_bytes_and_fingerprints_unchanged() -> (
    None
):
    _, _, runtime_by_part, truth_by_part, _ = load_and_verify_phase5_evaluation_bundle(
        REPO_ROOT
    )

    for partition in sorted(runtime_by_part):
        runtime_ds = runtime_by_part[partition]
        truth_ds = truth_by_part[partition]
        before_bytes = serialize_runtime_payload(runtime_ds)
        before_fp = compute_runtime_fingerprint(runtime_ds)

        # Mutate a deep copy of the truth sidecar arbitrarily
        mutated_truth = truth_ds.model_dump(mode="json")
        for item in mutated_truth["cases"]:
            item["expected_root_cause_services"] = ["mutated-service"]
            item["expected_cause_categories"] = ["unknown_cause"]
            item["scenario_family"] = "mutated_family"
            item["notes"] = "truth-only mutation must never touch runtime bytes"

        # Re-admit runtime payload independently of truth sidecar
        re_admitted = admit_runtime_dataset_payload(before_bytes)
        after_bytes = serialize_runtime_payload(re_admitted)
        after_fp = compute_runtime_fingerprint(re_admitted)

        assert_truth_mutation_invariance(
            runtime_bytes_before=before_bytes,
            runtime_bytes_after=after_bytes,
            fingerprint_before=before_fp,
            fingerprint_after=after_fp,
        )


def test_assert_truth_mutation_invariance_detects_any_byte_or_fp_drift() -> None:
    case = admit_runtime_case_payload(_sample_runtime_case_dict())
    b1 = serialize_runtime_payload(case)
    fp1 = compute_runtime_fingerprint(case)

    with pytest.raises(RCAContractError):
        assert_truth_mutation_invariance(
            runtime_bytes_before=b1,
            runtime_bytes_after=b1 + b" ",
            fingerprint_before=fp1,
            fingerprint_after=fp1,
        )
    with pytest.raises(RCAContractError):
        assert_truth_mutation_invariance(
            runtime_bytes_before=b1,
            runtime_bytes_after=b1,
            fingerprint_before=fp1,
            fingerprint_after="0" * 64,
        )
    with pytest.raises(RCAContractError):
        assert_truth_mutation_invariance(
            runtime_bytes_before=b1,
            runtime_bytes_after=b1,
            fingerprint_before="0" * 64,
            fingerprint_after="0" * 64,
        )


@pytest.mark.parametrize("scenario_id", CANONICAL_SCENARIO_IDS)
def test_all_eight_canonical_scenarios_project_cleanly_without_truth_leakage(
    scenario_id: str,
) -> None:
    runner = ScenarioRunner()
    result = asyncio.run(
        runner.run(
            scenario_id,
            run_id=uuid5(NAMESPACE_DNS, f"aegisops:tb1:{scenario_id}"),
            run_start_time=T0,
            seed=101,
        )
    )

    rt_projection, control_sidecar = project_scenario_run_to_runtime(result)
    rt_bytes = serialize_runtime_payload(rt_projection)
    rt_fp = compute_runtime_fingerprint(rt_projection)

    # Round-trip through explicit closed allowlist wire admission
    re_admitted = admit_runtime_projection_payload(rt_bytes)
    assert serialize_runtime_payload(re_admitted) == rt_bytes
    assert compute_runtime_fingerprint(re_admitted) == rt_fp

    # Simulator lifecycle markers are quarantined in the sidecar, never in runtime bytes
    sidecar_markers = {q.marker_name for q in control_sidecar.quarantined_markers}
    assert "scenario_started" in sidecar_markers
    assert "scenario_completed" in sidecar_markers

    decoded_text = rt_bytes.decode("utf-8")
    for forbidden_marker in FORBIDDEN_SIMULATOR_SYSTEM_MARKERS:
        assert forbidden_marker not in decoded_text
    for forbidden_key in FORBIDDEN_TRUTH_KEYS:
        assert f'"{forbidden_key}"' not in decoded_text

    # Operational change marker is present ONLY on bad-deployment-config
    if scenario_id == "bad-deployment-config":
        assert len(rt_projection.operational_changes) == 1
        change = rt_projection.operational_changes[0]
        assert change.marker == "deployment_changed"
        assert change.change_type == "configuration"
        assert change.deployment_version == "bad-config-v1"
    else:
        assert rt_projection.operational_changes == ()


def test_scenario_run_truth_and_control_mutations_leave_runtime_bytes_identical_while_operational_changes_stay_visible() -> (
    None
):
    runner = ScenarioRunner()
    base_result = asyncio.run(
        runner.run(
            "bad-deployment-config",
            run_id=uuid5(NAMESPACE_DNS, "aegisops:tb1:mutation-check"),
            run_start_time=T0,
            seed=777,
        )
    )

    rt_before, sidecar_before = project_scenario_run_to_runtime(base_result)
    bytes_before = serialize_runtime_payload(rt_before)
    fp_before = compute_runtime_fingerprint(rt_before)

    # 1. Truth-only and simulator-control-only mutation:
    #    - alter scenario_id, seed, reproducibility_key, scenario_truth, transitions
    #    - inject extra simulator control marker events (fault_injected / fault_recovered)
    extra_control = TelemetryEvent(
        event_id=uuid5(NAMESPACE_DNS, "aegisops:tb1:extra-control-marker"),
        event_time=T0 + timedelta(seconds=15),
        tenant_id=TENANT_ID,
        environment="simulation",
        service="order-service",
        event_type=EventType.SYSTEM,
        severity=EventSeverity.WARNING,
        payload={
            "marker": "fault_injected",
            "fault_id": "injected-secret-999",
            "fault_type": "config_error",
            "expected_root_cause": "order-service",
        },
    )
    mutated_truth = base_result.scenario_truth.model_copy(
        update={
            "scenario_id": "mutated-scenario-id",
            "seed": 999_999,
            "reproducibility_key": "mutated-repro-key",
        }
    )
    truth_mutated_result = base_result.model_copy(
        update={
            "scenario_id": "mutated-scenario-id",
            "seed": 999_999,
            "reproducibility_key": "mutated-repro-key",
            "scenario_truth": mutated_truth,
            "transitions": [],
            "telemetry_events": [*base_result.telemetry_events, extra_control],
        }
    )

    rt_after, sidecar_after = project_scenario_run_to_runtime(truth_mutated_result)
    bytes_after = serialize_runtime_payload(rt_after)
    fp_after = compute_runtime_fingerprint(rt_after)

    assert_truth_mutation_invariance(
        runtime_bytes_before=bytes_before,
        runtime_bytes_after=bytes_after,
        fingerprint_before=fp_before,
        fingerprint_after=fp_after,
    )
    # Control sidecar captured the extra quarantined marker without touching runtime bytes
    assert len(sidecar_after.quarantined_markers) == (
        len(sidecar_before.quarantined_markers) + 1
    )

    # 2. Operational change mutation MUST remain visible in runtime bytes & fingerprint!
    op_events: list[TelemetryEvent] = []
    mutated_deploy = False
    for ev in base_result.telemetry_events:
        if (
            ev.event_type == EventType.SYSTEM
            and ev.payload.get("marker") == "deployment_changed"
        ):
            mutated_deploy = True
            op_events.append(
                ev.model_copy(
                    update={
                        "payload": {
                            "marker": "deployment_changed",
                            "change_type": "configuration",
                            "deployment_version": "bad-config-v2",
                        }
                    }
                )
            )
        else:
            op_events.append(ev)
    assert mutated_deploy is True

    op_mutated_result = base_result.model_copy(update={"telemetry_events": op_events})
    rt_op, _ = project_scenario_run_to_runtime(op_mutated_result)
    bytes_op = serialize_runtime_payload(rt_op)
    fp_op = compute_runtime_fingerprint(rt_op)

    assert bytes_op != bytes_before
    assert fp_op != fp_before
    assert rt_op.operational_changes[0].deployment_version == "bad-config-v2"


# ---------------------------------------------------------------------------
# 4. Phase 2 query record projections (MetricSample & EvidenceRecord)
# ---------------------------------------------------------------------------


def test_project_metric_sample_strips_truth_fields_and_stays_invariant() -> None:
    s1 = _make_metric_sample(
        seed=11,
        scenario_id="cpu-saturation",
        run_id=uuid5(NAMESPACE_DNS, "aegisops:run:a"),
    )
    s2 = _make_metric_sample(
        seed=99999,
        scenario_id="completely-different-scenario",
        run_id=uuid5(NAMESPACE_DNS, "aegisops:run:b"),
    )

    p1 = project_metric_sample(s1)
    p2 = project_metric_sample(s2)

    assert isinstance(p1, ProjectedRuntimeMetric)
    assert p1 == p2
    rt1 = RuntimeTelemetryProjection(
        tenant_id=TENANT_ID, environment="simulation", metrics=(p1,)
    )
    rt2 = RuntimeTelemetryProjection(
        tenant_id=TENANT_ID, environment="simulation", metrics=(p2,)
    )
    assert_truth_mutation_invariance(
        runtime_bytes_before=serialize_runtime_payload(rt1),
        runtime_bytes_after=serialize_runtime_payload(rt2),
        fingerprint_before=compute_runtime_fingerprint(rt1),
        fingerprint_after=compute_runtime_fingerprint(rt2),
    )

    # Operational metric change remains visible
    s3 = _make_metric_sample(value=0.95)
    rt3 = RuntimeTelemetryProjection(
        tenant_id=TENANT_ID,
        environment="simulation",
        metrics=(project_metric_sample(s3),),
    )
    assert compute_runtime_fingerprint(rt3) != compute_runtime_fingerprint(rt1)

    # Negative zero rejected
    bad_zero = _make_metric_sample(value=-0.0)
    with pytest.raises(RCAContractError):
        project_metric_sample(bad_zero)


def test_project_evidence_record_strips_metadata_and_enforces_ingest_skew() -> None:
    valid_change_payload = {
        "marker": "deployment_changed",
        "change_type": "release",
        "deployment_version": "rel-2026-03-01",
    }
    rec1 = _make_evidence_record(
        event_type=EventType.SYSTEM,
        payload=valid_change_payload,
        scenario_id="bad-deployment-config",
        seed=1,
        reproducibility_key="rk-1",
        run_id=uuid5(NAMESPACE_DNS, "aegisops:run:1"),
    )
    rec2 = _make_evidence_record(
        event_type=EventType.SYSTEM,
        payload=valid_change_payload,
        scenario_id="mutated-scenario",
        seed=999,
        reproducibility_key="rk-999",
        run_id=uuid5(NAMESPACE_DNS, "aegisops:run:999"),
    )

    proj1, q1 = project_evidence_record(rec1)
    proj2, q2 = project_evidence_record(rec2)
    assert q1 is None and q2 is None
    assert isinstance(proj1, ProjectedOperationalChange)
    assert proj1 == proj2
    assert proj1.deployment_version == "rel-2026-03-01"

    # Negative ingest skew > 60s rejected (P02)
    skewed = _make_evidence_record(
        event_type=EventType.SYSTEM,
        payload=valid_change_payload,
        ingested_offset_seconds=-61.0,
    )
    with pytest.raises(RCAContractError, match="ingested_at"):
        project_evidence_record(skewed)

    # All 6 forbidden simulator markers quarantine cleanly to sidecar
    for marker in sorted(FORBIDDEN_SIMULATOR_SYSTEM_MARKERS):
        ctrl_rec = _make_evidence_record(
            event_type=EventType.SYSTEM,
            payload={"marker": marker, "fault_id": "f-1"},
            event_id_seed=f"ctrl-{marker}",
        )
        proj, quarantined = project_evidence_record(ctrl_rec)
        assert proj is None
        assert isinstance(quarantined, QuarantinedControlMarker)
        assert quarantined.marker_name == marker


# ---------------------------------------------------------------------------
# 5. Anti-masquerade: simulated fault controls cannot pose as deployment_changed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_payload",
    [
        # Extra forbidden fault/truth keys attached to deployment_changed
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": "v1",
            "fault_id": "f-123",
        },
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": "v1",
            "fault_type": "config_error",
        },
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": "v1",
            "scenario_id": "bad-deployment-config",
        },
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": "v1",
            "seed": 42,
        },
        # Novel undeclared extra key attached to deployment_changed
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": "v1",
            "simulator_tag": "injected",
        },
        # Nested dict inside deployment_changed
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": {"nested": "bad-config-v1"},
        },
        # Missing required allowlisted keys
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
        },
        {
            "marker": "deployment_changed",
            "deployment_version": "v1",
        },
        # Disallowed change_type masquerading as fault injection
        {
            "marker": "deployment_changed",
            "change_type": "fault_injection",
            "deployment_version": "v1",
        },
        # Masqueraded fault-control tokens inside deployment_version
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": "fault_injected",
        },
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": "fault_id-42",
        },
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": "simulated_fault_injection_v1",
        },
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": "ground_truth_config",
        },
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": "scenario_started",
        },
        # Unsafe secret/URI text in deployment_version
        {
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": "postgres://user:pass@db/app",
        },
        # Unallowlisted SYSTEM markers pretending to be operational changes
        {
            "marker": "inject_fault",
            "change_type": "configuration",
            "deployment_version": "v1",
        },
        {
            "marker": "deploy_fault",
            "change_type": "configuration",
            "deployment_version": "v1",
        },
    ],
)
def test_simulated_fault_control_cannot_masquerade_as_deployment_changed(
    bad_payload: dict[str, Any],
) -> None:
    ev = TelemetryEvent(
        event_id=uuid5(NAMESPACE_DNS, "aegisops:tb1:masquerade"),
        event_time=T0,
        tenant_id=TENANT_ID,
        environment="simulation",
        service="order-service",
        event_type=EventType.SYSTEM,
        severity=EventSeverity.WARNING,
        payload=bad_payload,
    )
    with pytest.raises(RCAContractError):
        project_telemetry_event(ev)

    rec = _make_evidence_record(event_type=EventType.SYSTEM, payload=bad_payload)
    with pytest.raises(RCAContractError):
        project_evidence_record(rec)


def test_legitimate_operational_change_types_remain_allowed() -> None:
    for change_type in sorted(ALLOWED_OPERATIONAL_CHANGE_MARKERS["deployment_changed"]):
        ev = TelemetryEvent(
            event_id=uuid5(NAMESPACE_DNS, f"aegisops:tb1:legit:{change_type}"),
            event_time=T0,
            tenant_id=TENANT_ID,
            environment="simulation",
            service="order-service",
            event_type=EventType.SYSTEM,
            severity=EventSeverity.INFO,
            payload={
                "marker": "deployment_changed",
                "change_type": change_type,
                "deployment_version": f"app-{change_type}-2026.03",
            },
        )
        projected, quarantined = project_telemetry_event(ev)
        assert quarantined is None
        assert isinstance(projected, ProjectedOperationalChange)
        assert projected.change_type == change_type


def test_log_payload_rejects_undeclared_nested_and_masqueraded_tokens() -> None:
    # Undeclared key in LOG payload rejected
    undeclared_log = _make_evidence_record(
        event_type=EventType.LOG,
        payload={"message": "timeout", "custom_debug": "oops"},
    )
    with pytest.raises(RCAContractError, match="Undeclared field"):
        project_evidence_record(undeclared_log)

    # Nested dict in LOG payload rejected
    nested_log = _make_evidence_record(
        event_type=EventType.LOG,
        payload={"message": "timeout", "category": {"nested": "bad"}},
    )
    with pytest.raises(RCAContractError):
        project_evidence_record(nested_log)

    # Masqueraded fault-control text inside LOG message rejected
    masquerade_log = _make_evidence_record(
        event_type=EventType.LOG,
        payload={"message": "fault_injected on order-service"},
    )
    with pytest.raises(RCAContractError):
        project_evidence_record(masquerade_log)


def test_runtime_projection_wire_admission_rejects_undeclared_and_nested_keys() -> None:
    rt = RuntimeTelemetryProjection(
        tenant_id=TENANT_ID,
        environment="simulation",
        metrics=(project_metric_sample(_make_metric_sample()),),
    )
    payload = json.loads(serialize_runtime_payload(rt).decode("utf-8"))

    # Top-level undeclared field rejected
    bad_top = copy.deepcopy(payload)
    bad_top["undeclared_extra"] = 1
    with pytest.raises(RCAContractError, match="Undeclared field"):
        admit_runtime_projection_payload(bad_top)

    # Nested undeclared field inside metrics[0] rejected
    bad_metric = copy.deepcopy(payload)
    bad_metric["metrics"][0]["seed"] = 42
    with pytest.raises(RCAContractError, match="Forbidden truth/control key"):
        admit_runtime_projection_payload(bad_metric)

    bad_metric_novel = copy.deepcopy(payload)
    bad_metric_novel["metrics"][0]["extra_hint"] = "leak"
    with pytest.raises(RCAContractError, match="Undeclared field"):
        admit_runtime_projection_payload(bad_metric_novel)


# ---------------------------------------------------------------------------
# 6. Frozen TB1 qualification control payloads (RCA-QUAL-03, 04, 05)
# ---------------------------------------------------------------------------


def test_frozen_tb1_qualification_controls_enforced() -> None:
    controls_raw = json.loads(
        (DATASET_DIR / "qualification_controls.json").read_text(encoding="utf-8")
    )
    by_id = {c["case_id"]: c for c in controls_raw["controls"]}

    # RCA-QUAL-03: nested truth key leakage rejected everywhere
    q03_payload = by_id["RCA-QUAL-03"]["payload"]
    bad_case = _sample_runtime_case_dict()
    bad_case["nested"] = q03_payload["nested"]
    with pytest.raises(RCAContractError):
        admit_runtime_case_payload(bad_case)

    bad_log = _make_evidence_record(
        event_type=EventType.LOG,
        payload={"message": "error", **q03_payload},
    )
    with pytest.raises(RCAContractError):
        project_evidence_record(bad_log)

    # RCA-QUAL-04: simulator marker fault_injected quarantined & rejected in runtime case
    q04_payload = by_id["RCA-QUAL-04"]["payload"]
    ctrl_rec = _make_evidence_record(event_type=EventType.SYSTEM, payload=q04_payload)
    proj, quarantined = project_evidence_record(ctrl_rec)
    assert proj is None
    assert isinstance(quarantined, QuarantinedControlMarker)
    assert quarantined.marker_name == "fault_injected"

    bad_marker_case = _sample_runtime_case_dict()
    bad_marker_case["observations"][0]["observation_token"] = q04_payload["marker"]
    with pytest.raises(RCAContractError):
        admit_runtime_case_payload(bad_marker_case)

    # RCA-QUAL-05: unsafe secret/URI/traceback samples redacted in logs, rejected in deployment_version
    for idx, sample_text in enumerate(
        by_id["RCA-QUAL-05"]["payload"]["unsafe_samples"]
    ):
        log_rec = _make_evidence_record(
            event_type=EventType.LOG,
            payload={"message": sample_text, "status_code": 500},
            event_id_seed=f"q05-log-{idx}",
        )
        projected_log, q = project_evidence_record(log_rec)
        assert q is None
        assert isinstance(projected_log, ProjectedRuntimeLog)
        assert projected_log.redacted is True
        assert projected_log.message is None
        assert projected_log.error is None

        bad_deploy = _make_evidence_record(
            event_type=EventType.SYSTEM,
            payload={
                "marker": "deployment_changed",
                "change_type": "configuration",
                "deployment_version": sample_text,
            },
            event_id_seed=f"q05-sys-{idx}",
        )
        with pytest.raises(RCAContractError):
            project_evidence_record(bad_deploy)


# ---------------------------------------------------------------------------
# 7. TB1-R1 Hardening Regression Tests (TB1-M1, TB1-M2, TB1-M3)
# ---------------------------------------------------------------------------


def test_tb1_m1_masquerade_rejected_in_trace_id_service_and_environment() -> None:
    valid_deploy = {
        "marker": "deployment_changed",
        "change_type": "configuration",
        "deployment_version": "app-v1",
    }
    for kwargs in (
        {"trace_id": "fault_injected"},
        {"service": "fault_injected"},
        {"environment": "fault_injected"},
    ):
        ev_sys = TelemetryEvent(
            event_id=uuid5(NAMESPACE_DNS, f"aegisops:tb1r1:sys:{kwargs}"),
            event_time=T0,
            tenant_id=TENANT_ID,
            environment=kwargs.get("environment", "simulation"),
            service=kwargs.get("service", "order-service"),
            event_type=EventType.SYSTEM,
            severity=EventSeverity.WARNING,
            trace_id=kwargs.get("trace_id"),
            payload=valid_deploy,
        )
        with pytest.raises(RCAContractError):
            project_telemetry_event(ev_sys)

        ev_log = TelemetryEvent(
            event_id=uuid5(NAMESPACE_DNS, f"aegisops:tb1r1:log:{kwargs}"),
            event_time=T0,
            tenant_id=TENANT_ID,
            environment=kwargs.get("environment", "simulation"),
            service=kwargs.get("service", "order-service"),
            event_type=EventType.LOG,
            severity=EventSeverity.ERROR,
            trace_id=kwargs.get("trace_id"),
            payload={"message": "timeout"},
        )
        with pytest.raises(RCAContractError):
            project_telemetry_event(ev_log)

    bad_metric = MetricSample(
        event_id=uuid5(NAMESPACE_DNS, "aegisops:tb1r1:metric:svc"),
        tenant_id=TENANT_ID,
        environment="simulation",
        service="fault_injected",
        timestamp=T0,
        metric="cpu_utilization",
        value=0.8,
        seed=1,
        scenario_id="cpu-saturation",
        run_id=uuid5(NAMESPACE_DNS, "aegisops:tb1r1:run:1"),
    )
    with pytest.raises(RCAContractError):
        project_metric_sample(bad_metric)


@pytest.mark.parametrize(
    "token",
    [
        "scenario_id-bad-deploy",
        "scenario_version-2",
        "scenario_truth-v1",
        "reproducibility_key-123",
        "blast_truth-v1",
        "injection_result-ok",
        "recovery_condition-1",
        "truth_groups-1",
        "expected_affected_services-1",
    ],
)
def test_tb1_m2_extended_truth_key_tokens_rejected_in_deployment_version(
    token: str,
) -> None:
    ev = TelemetryEvent(
        event_id=uuid5(NAMESPACE_DNS, f"aegisops:tb1r1:m2:{token}"),
        event_time=T0,
        tenant_id=TENANT_ID,
        environment="simulation",
        service="order-service",
        event_type=EventType.SYSTEM,
        severity=EventSeverity.WARNING,
        payload={
            "marker": "deployment_changed",
            "change_type": "configuration",
            "deployment_version": token,
        },
    )
    with pytest.raises(RCAContractError):
        project_telemetry_event(ev)


def test_tb1_m3_control_marker_freeform_keys_and_tuple_leaf_guard() -> None:
    # Free-form non-identifier keys and >32 keys on simulator control markers
    # quarantine cleanly without raising ValidationError or affecting runtime bytes.
    noisy_ctrl = TelemetryEvent(
        event_id=uuid5(NAMESPACE_DNS, "aegisops:tb1r1:m3:noisy"),
        event_time=T0,
        tenant_id=TENANT_ID,
        environment="simulation",
        service="order-service",
        event_type=EventType.SYSTEM,
        severity=EventSeverity.WARNING,
        payload={
            "marker": "fault_injected",
            "bad key!": "freeform",
            **{f"k{i:02d}": i for i in range(40)},
        },
    )
    proj, quarantined = project_telemetry_event(noisy_ctrl)
    assert proj is None
    assert isinstance(quarantined, QuarantinedControlMarker)
    assert quarantined.marker_name == "fault_injected"
    assert len(quarantined.payload_keys) == 32
    assert "bad key!" not in quarantined.payload_keys

    # Tuple leaf containers in direct allowlist calls reject nested dicts & masquerade strings
    with pytest.raises(RCAContractError):
        assert_allowlisted_dict_tree(
            {"member_services": ("order-service", {"custom_hint": "leak"})},
            allowed_keys=ALLOWED_RUNTIME_CASE_KEYS,
        )
    with pytest.raises(RCAContractError):
        assert_allowlisted_dict_tree(
            {"member_services": ("order-service", "fault_injected")},
            allowed_keys=ALLOWED_RUNTIME_CASE_KEYS,
        )
