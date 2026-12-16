"""C1 receiving-boundary tests; no evaluation worker or benchmark executes."""

from __future__ import annotations

import ast
import copy
from decimal import Context, Inexact, ROUND_UP, localcontext
import hashlib
import json
from pathlib import Path

from pydantic import ValidationError
import pytest

from app.rca import evaluation as ev

REPO = Path(__file__).resolve().parents[2]
FP = "1" * 64
REV = "2" * 40
UUID1 = "11111111-1111-4111-8111-111111111111"
UUID2 = "22222222-2222-4222-8222-222222222222"


def wire(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def bind(name="payloads/answer.json", size=12):
    return dict(relative_path=name, bytes=size, sha256=FP)


def optional(present=False):
    return dict(
        value=bind() if present else None, reason=None if present else "not_applicable"
    )


def plan(
    case="RCA-EVAL-ISO-01",
    count=1,
    method="full_topology_rca",
    warmup=False,
    repetition=0,
):
    partition = (
        "heldout_eval_isolated" if "ISO" in case else "heldout_eval_upstream_phase4"
    )
    root = 303 if "ISO" in case else 42
    key = dict(
        partition=partition,
        case_id=case,
        method_id=method,
        warmup=warmup,
        repetition=repetition,
    )
    identity = [partition, case, method, "warmup" if warmup else "measured", repetition]
    protocol = json.loads(
        (REPO / "research/configs/phase5_rca_reporting_protocol.json").read_bytes()
    )
    method_pin = next(
        m["policy_fingerprint"] for m in protocol["methods"] if m["method_id"] == method
    )
    seed = int.from_bytes(
        hashlib.sha256(f"{root}:phase5-rca:{partition}:{case}".encode()).digest()[:8],
        "big",
    )
    return dict(
        key=key,
        trial_id=hashlib.sha256(wire(identity)).hexdigest(),
        policy_fingerprint=method_pin,
        case_seed=seed,
        planned_child_slots=count,
        parent_deadline_seconds=5 + 60 * max(1, count),
    )


def capture(launched=True):
    stream = dict(
        artifact=bind("streams/stdout.bin", 0), observed_bytes=0, truncated=False
    )
    return dict(
        argv_redacted=["python", "-B"] if launched else [],
        launched_pid=123 if launched else None,
        worker_pid=123 if launched else None,
        worker_unavailable_reason=None if launched else "not_launched",
        exit_code=0 if launched else None,
        unavailable_reason=None if launched else "not_launched",
        stdout=stream if launched else None,
        stderr={**stream, "artifact": bind("streams/stderr.bin", 0)}
        if launched
        else None,
        started_utc="2026-12-14T00:00:00Z",
        ended_utc="2026-12-14T00:00:01Z",
        elapsed_ns=1_000_000_000,
    )


def child():
    return dict(
        child_id=FP,
        incident_id=UUID1,
        incident_revision=1,
        membership_fingerprint=FP,
        handoff_fingerprint=FP,
        runtime_input_fingerprint=FP,
        logical_analysis_id=None,
        logical_analysis_unavailable_reason="not_applicable",
        delivery_coordinates=None,
        delivery_unavailable_reason="not_applicable",
        context_fingerprint=FP,
        context_unavailable_reason=None,
        status="COMPLETE",
        analysis_status="COMPLETE",
        failure_code=None,
        diagnostic_candidates=[
            dict(
                candidate_id=UUID1,
                service_id=UUID1,
                cause_category="cpu_saturation",
                rank=1,
                score="60.00",
                confidence="0.6000",
            )
        ],
        artifacts={
            k: optional(k not in ("read_projection", "handoff"))
            for k in (
                "runtime_input",
                "context",
                "candidate_ledger",
                "component_ledger",
                "ranking",
                "analysis",
                "explanation",
                "read_projection",
                "handoff",
            )
        },
        confidence_metadata={},
        timings=[
            dict(
                scope="rca_core_compute_ns",
                availability="MEASURED_COMPLETE",
                value_ns=1,
                reason=None,
                censor_lower_bound_ns=None,
            )
        ],
        capture=capture(),
    )


def raw():
    return dict(
        plan=plan(),
        protocol_fingerprint=FP,
        executed_source_bundle_sha256=FP,
        code_revision=REV,
        environment_fingerprint=FP,
        attempt_id=UUID2,
        runtime_input_fingerprint=FP,
        source_observations=bind("inputs/observations.json"),
        semantic_output_fingerprint=FP,
        output_unavailable_reason=None,
        original_phase4_raw=optional(),
        phase4_run_locator=None,
        status="COMPLETE",
        children=[child()],
        capture=capture(),
        cleanup_verified=True,
        cleanup_evidence=bind("payloads/cleanup.json"),
        source_hashes_before=FP,
        source_hashes_after=FP,
    )


def metric(name="top1_accuracy_unconditional"):
    return dict(
        name=name,
        population="positive_truth_measured",
        input_fingerprint=FP,
        unit="ratio",
        numerator=1,
        denominator=3,
        value=dict(numerator=1, denominator=3),
        reason=None,
        timing_scope=None,
    )


def receive(value, model):
    return ev.deserialize_evaluation_contract(wire(value), model)


@pytest.fixture(scope="module")
def protocol_raw():
    return (REPO / "research/configs/phase5_rca_reporting_protocol.json").read_bytes()


@pytest.fixture(scope="module")
def protocol(protocol_raw):
    return ev.deserialize_evaluation_contract(protocol_raw, ev.ReportingProtocol)


@pytest.fixture(scope="module")
def run_manifest(protocol):
    trials = []
    for partition, prefix, count in [
        ("isolated", "RCA-EVAL-ISO-", 24),
        ("upstream", "RCA-EVAL-UP-", 16),
    ]:
        for number in range(1, count + 1):
            slots = (
                1
                if partition == "isolated"
                else protocol.upstream_child_slots[number - 1]
            )
            for method in protocol.methods:
                for warmup, reps in [(True, range(1)), (False, range(10))]:
                    for rep in reps:
                        trials.append(
                            plan(
                                f"{prefix}{number:02}",
                                slots,
                                method.method_id,
                                warmup,
                                rep,
                            )
                        )
    return receive(
        dict(
            protocol_fingerprint=ev.compute_evaluation_fingerprint(protocol),
            source_bundle_sha256=FP,
            code_revision=REV,
            trials=trials,
        ),
        ev.RunManifest,
    )


@pytest.mark.parametrize(
    "model,value",
    [
        (ev.ArtifactBinding, bind()),
        (ev.OptionalArtifact, optional()),
        (ev.TrialPlan, plan()),
        (ev.ProcessCapture, capture()),
        (ev.ProcessCapture, capture(False)),
        (ev.ChildOutcome, child()),
        (ev.RawTrialOutcome, raw()),
        (ev.MetricObservation, metric()),
        (ev.RationalValue, dict(numerator=0, denominator=1)),
        (ev.ConfidenceMetadata, {}),
        (ev.FrozenEvaluationSettings, {}),
        (ev.EvaluationLimits, {}),
    ],
)
def test_roundtrip_is_detached_canonical_and_non_mutating(model, value):
    before = copy.deepcopy(value)
    result = receive(value, model)
    encoded = ev.serialize_evaluation_contract(result)
    assert encoded == ev.serialize_evaluation_contract(
        ev.deserialize_evaluation_contract(encoded, model)
    )
    assert value == before
    assert (
        ev.compute_evaluation_fingerprint(result) == hashlib.sha256(encoded).hexdigest()
    )
    with pytest.raises(ValidationError):
        result.schema_version = "changed"


@pytest.mark.parametrize("bad", [True, 1.0, "1", -1, 2**63])
def test_counts_reject_coercion_and_overflow(bad):
    value = bind()
    value["bytes"] = bad
    with pytest.raises(ev.EvaluationContractError):
        receive(value, ev.ArtifactBinding)


@pytest.mark.parametrize(
    "path",
    [
        "../x",
        "/x",
        "C:/x",
        "x\\y",
        "a/../b",
        "a//b",
        ".git/config",
        "a/./x",
        "https://x",
        "a\nx",
        "x/",
    ],
)
def test_paths_are_bounded_relative_and_portable(path):
    value = bind(path)
    with pytest.raises(ev.EvaluationContractError):
        receive(value, ev.ArtifactBinding)


@pytest.mark.parametrize(
    "model,value",
    [
        (ev.OptionalArtifact, dict(value=None, reason=None)),
        (ev.OptionalArtifact, dict(value=bind(), reason="not_measured")),
        (ev.RationalValue, dict(numerator=2, denominator=4)),
        (ev.RationalValue, dict(numerator=0, denominator=0)),
        (ev.FrozenEvaluationSettings, dict(warmup_repetitions=True)),
        (ev.FrozenEvaluationSettings, dict(root_seed=42.0)),
        (ev.FrozenEvaluationSettings, dict(heldout_tuning=0)),
        (ev.FrozenEvaluationSettings, dict(fitting_enabled=True)),
        (ev.ConfidenceMetadata, dict(fitted_sample_count=1)),
        (ev.EvaluationLimits, dict(child_work_seconds=61)),
    ],
)
def test_inconsistent_or_unapproved_contract_values_reject(model, value):
    with pytest.raises(ev.EvaluationContractError):
        receive(value, model)


@pytest.mark.parametrize(
    "payload",
    [
        b'{"numerator":1,"numerator":2,"denominator":3}',
        b'{"numerator":NaN,"denominator":1}',
        b'{"numerator":Infinity,"denominator":1}',
        b"[]",
        b"null",
        b"{}garbage",
        b"\xff",
    ],
)
def test_wire_parser_rejects_duplicate_nonfinite_and_malformed_json(payload):
    with pytest.raises(ev.EvaluationContractError) as error:
        ev.deserialize_evaluation_contract(payload, ev.RationalValue)
    assert str(error.value) == "Invalid evaluation contract"
    assert error.value.__cause__ is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("trial_id", "0" * 64),
        ("case_seed", 0),
        ("policy_fingerprint", "0" * 64),
        ("planned_child_slots", 0),
        ("parent_deadline_seconds", 1),
    ],
)
def test_trial_identity_seed_policy_and_budget_reject(field, value):
    x = plan()
    x[field] = value
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.TrialPlan)


@pytest.mark.parametrize(
    "case",
    [
        "RCA-EVAL-ISO-00",
        "RCA-EVAL-ISO-25",
        "RCA-EVAL-ISO-1",
        "RCA-EVAL-UP-17",
        "RCA-DEV-01",
    ],
)
def test_closed_official_case_population(case):
    x = plan()
    x["key"]["case_id"] = case
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.TrialPlan)


def test_warmup_and_measured_have_distinct_trials_same_case():
    a = receive(plan(warmup=True), ev.TrialPlan)
    b = receive(plan(), ev.TrialPlan)
    assert a.trial_id != b.trial_id and a.case_seed == b.case_seed
    x = plan(warmup=True, repetition=1)
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.TrialPlan)


@pytest.mark.parametrize(
    "field,value",
    [
        ("children", []),
        ("status", "TIMEOUT"),
        ("cleanup_verified", False),
        ("source_hashes_after", "0" * 64),
        ("semantic_output_fingerprint", None),
        ("expected_root_cause", "database"),
    ],
)
def test_raw_outcome_mutations_reject(field, value):
    x = raw()
    x[field] = value
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.RawTrialOutcome)


@pytest.mark.parametrize(
    "field,value",
    [
        ("context_fingerprint", None),
        ("analysis_status", "AMBIGUOUS"),
        ("failure_code", "TIMEOUT"),
        ("expected_rank1_score", 100),
    ],
)
def test_child_outcome_mirrors_and_truth_extras_reject(field, value):
    x = child()
    x[field] = value
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.ChildOutcome)


def test_complete_requires_all_source_artifacts():
    for key in (
        "candidate_ledger",
        "component_ledger",
        "ranking",
        "analysis",
        "explanation",
    ):
        x = child()
        x["artifacts"][key] = optional()
        with pytest.raises(ev.EvaluationContractError):
            receive(x, ev.ChildOutcome)


@pytest.mark.parametrize(
    "score,confidence",
    [
        ("60.00", "0.8000"),
        ("NaN", "0.6000"),
        ("100.01", "1.0000"),
        ("60.000", "0.6000"),
        ("60.00", "0.6"),
    ],
)
def test_scores_and_heuristic_confidence_are_exact(score, confidence):
    x = child()
    x["diagnostic_candidates"][0].update(score=score, confidence=confidence)
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.ChildOutcome)


def test_decimal_context_and_flags_do_not_change_contracts():
    before = ev.serialize_evaluation_contract(receive(child(), ev.ChildOutcome))
    with localcontext(Context(prec=2, rounding=ROUND_UP, traps=[Inexact])) as ctx:
        flags = dict(ctx.flags)
        after = ev.serialize_evaluation_contract(receive(child(), ev.ChildOutcome))
        assert ctx.flags == flags
    assert before == after


@pytest.mark.parametrize(
    "extra",
    [
        {"truth_causes": ["A"]},
        {"expected_root_cause": "database"},
        {"fault_injection": "kill-service"},
    ],
)
def test_nested_truth_fields_cannot_enter_runtime_records(extra):
    x = raw()
    x["children"][0].update(extra)
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.RawTrialOutcome)


def test_zero_incident_upstream_case_is_a_terminal_row():
    x = raw()
    x.update(
        plan=plan("RCA-EVAL-UP-12", 0),
        children=[],
        status="NO_INCIDENT",
        capture=capture(False),
        semantic_output_fingerprint=None,
        output_unavailable_reason="not_applicable",
        original_phase4_raw=optional(True),
        phase4_run_locator="case-012.reference.measured.000",
    )
    result = receive(x, ev.RawTrialOutcome)
    assert not result.children and result.status == "NO_INCIDENT"
    x["status"] = "COMPLETE"
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.RawTrialOutcome)


def test_a_failed_attempt_can_retain_an_observed_committed_result():
    x = child()
    x.update(status="TIMEOUT", failure_code="DEADLINE")
    assert receive(x, ev.ChildOutcome).analysis_status.value == "COMPLETE"
    x["artifacts"]["analysis"] = optional()
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.ChildOutcome)


@pytest.mark.parametrize(
    "mutation",
    [
        {"worker_pid": None},
        {"worker_pid": None, "worker_unavailable_reason": None},
        {"exit_code": None},
        {"launched_pid": None},
        {"ended_utc": "2026-12-13T00:00:00Z"},
    ],
)
def test_process_capture_requires_actual_fields_and_explicit_missing_reasons(mutation):
    x = capture()
    x.update(mutation)
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.ProcessCapture)


@pytest.mark.parametrize(
    "argv",
    [
        ["python", "--password", "secret"],
        ["python", "--dsn=postgresql://u:p@host/db"],
        ["python", "Bearer abc"],
        ["python", "--token=abcd"],
        ["python", "\nboom"],
    ],
)
def test_command_capture_rejects_credentials_and_unbounded_messages(argv):
    x = capture()
    x["argv_redacted"] = argv
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.ProcessCapture)


def test_argv_redaction_and_windows_paths_are_supported():
    x = capture()
    x["argv_redacted"] = [
        "C:\\Program Files\\Python\\python.exe",
        "-B",
        "--password",
        "<redacted>",
    ]
    assert receive(x, ev.ProcessCapture).exit_code == 0


@pytest.mark.parametrize(
    "value,lower,reason,availability",
    [
        (None, None, None, "MEASURED_COMPLETE"),
        (1, 1, "right_censored", "RIGHT_CENSORED"),
        (None, None, "right_censored", "RIGHT_CENSORED"),
        (0, None, "not_measured", "UNAVAILABLE"),
    ],
)
def test_timing_availability_cannot_invent_completion(
    value, lower, reason, availability
):
    x = dict(
        scope="rca_core_compute_ns",
        value_ns=value,
        censor_lower_bound_ns=lower,
        reason=reason,
        availability=availability,
    )
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.TimingObservation)


def test_censored_timing_retains_lower_bound_without_a_completed_value():
    x = receive(
        dict(
            scope="rca_core_compute_ns",
            value_ns=None,
            censor_lower_bound_ns=30_000_000_000,
            reason="right_censored",
            availability="RIGHT_CENSORED",
        ),
        ev.TimingObservation,
    )
    assert x.value_ns is None and x.censor_lower_bound_ns == 30_000_000_000


@pytest.mark.parametrize(
    "status,kind,reason",
    [
        ("unknown", "unknown_truth", "unknown_truth"),
        ("ambiguous", "ambiguous_truth", "ambiguous_truth"),
    ],
)
def test_unavailable_truth_has_no_invented_count(status, kind, reason):
    x = dict(
        status=status,
        kind=kind,
        cause_count=None,
        unavailable_reason=reason,
        source=bind("inputs/truth.json"),
    )
    assert receive(x, ev.TruthDisposition).cause_count is None
    x["cause_count"] = 0
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.TruthDisposition)


@pytest.mark.parametrize(
    "kind,count",
    [
        ("positive_cause_set", 1),
        ("empty_no_root_cause", 0),
        ("upstream_context_failure_expected", 0),
    ],
)
def test_complete_truth_requires_exact_typed_cause_count(kind, count):
    x = dict(
        status="complete",
        kind=kind,
        cause_count=count,
        unavailable_reason=None,
        source=bind("inputs/truth.json"),
    )
    assert receive(x, ev.TruthDisposition).cause_count == count
    x["cause_count"] = False
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.TruthDisposition)


@pytest.mark.parametrize(
    "mutation",
    [
        {"denominator": 0},
        {"value": dict(numerator=1, denominator=2)},
        {"numerator": True},
        {"value": None},
        {"reason": "unknown_truth"},
        {"unit": "ns"},
        {"name": "invented_accuracy"},
    ],
)
def test_metric_counts_availability_units_and_ratios_reconcile(mutation):
    x = metric()
    x.update(mutation)
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.MetricObservation)


@pytest.mark.parametrize("name", ["brier_score_if_calibrated", "ece_if_calibrated"])
def test_calibration_metrics_remain_unavailable_with_reason(name):
    x = metric(name)
    x.update(numerator=None, denominator=None, value=None, reason="not_calibrated")
    assert receive(x, ev.MetricObservation).value is None
    x.update(numerator=0)
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.MetricObservation)


def test_zero_denominator_is_null_while_counts_stay_visible():
    x = metric()
    x.update(numerator=0, denominator=0, value=None, reason="empty_denominator")
    assert receive(x, ev.MetricObservation).denominator == 0


@pytest.mark.parametrize(
    "target,scope,value,status",
    [
        ("T512-02", "blind_human_explanation_quality", 85, "MISSED"),
        ("T512-02", "blind_human_explanation_quality", 86, "ACHIEVED"),
        (
            "T512-02",
            "blind_human_explanation_quality",
            {"numerator": 171, "denominator": 2},
            "ACHIEVED",
        ),
        ("T512-03", "rca_end_to_end_live_ns", 45_000_000_000, "MISSED"),
        ("T512-03", "rca_end_to_end_live_ns", 44_999_999_999, "ACHIEVED"),
    ],
)
def test_target_strict_boundaries_and_fractional_human_scores(
    target, scope, value, status
):
    x = dict(
        target_id=target,
        status=status,
        reason=None,
        scope=scope,
        measured_value=value,
        sample_count=10,
        evidence=optional(True),
        unresolved_censors=0,
        failed_runs=0,
    )
    assert receive(x, ev.TargetAssessment).status == status
    x["status"] = "MISSED" if status == "ACHIEVED" else "ACHIEVED"
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.TargetAssessment)


@pytest.mark.parametrize(
    "mutation",
    [
        {"scope": "rca_core_compute_ns"},
        {"unresolved_censors": 1},
        {"failed_runs": 1},
        {"sample_count": 0},
        {"evidence": optional()},
    ],
)
def test_sla_needs_real_live_uncensored_population(mutation):
    x = dict(
        target_id="T512-03",
        status="ACHIEVED",
        reason=None,
        scope="rca_end_to_end_live_ns",
        measured_value=1,
        sample_count=10,
        evidence=optional(True),
        unresolved_censors=0,
        failed_runs=0,
    )
    x.update(mutation)
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.TargetAssessment)


def test_probability_target_cannot_be_achieved_by_heuristic_score():
    x = dict(
        target_id="T512-01",
        status="UNMEASURED",
        reason="not_calibrated",
        scope="heuristic_confidence",
        measured_value=None,
        sample_count=0,
        evidence=optional(),
        unresolved_censors=0,
        failed_runs=0,
    )
    assert receive(x, ev.TargetAssessment).status == "UNMEASURED"
    x.update(status="ACHIEVED", reason=None, measured_value=1)
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.TargetAssessment)


@pytest.mark.parametrize(
    "files,total",
    [
        ([bind("manifest.json")], 12),
        ([bind("x"), bind("x")], 24),
        ([bind("X"), bind("x")], 24),
        ([bind("b"), bind("a")], 24),
        ([bind("a")], 11),
    ],
)
def test_manifest_paths_sizes_collisions_and_self_hash_reject(files, total):
    with pytest.raises(ev.EvaluationContractError):
        receive(
            dict(
                protocol_fingerprint=FP,
                source_bundle_sha256=FP,
                files=files,
                total_bytes=total,
            ),
            ev.ArtifactManifest,
        )


def test_construct_bypass_and_subclass_cannot_serialize():
    bad = ev.RationalValue.model_construct(numerator=True, denominator=0)
    with pytest.raises(ev.EvaluationContractError):
        ev.serialize_evaluation_contract(bad)
    good = receive(raw(), ev.RawTrialOutcome)
    broken = good.model_copy(
        update={
            "children": (
                good.children[0].model_copy(
                    update={"status": "COMPLETE", "analysis_status": None}
                ),
            )
        }
    )
    with pytest.raises(ev.EvaluationContractError):
        ev.serialize_evaluation_contract(broken)

    class Foreign(ev.RationalValue):
        pass

    with pytest.raises(ev.EvaluationContractError):
        ev.serialize_evaluation_contract(Foreign(numerator=1, denominator=2))


def test_record_size_guard_runs_before_json_decode():
    with pytest.raises(ev.EvaluationContractError):
        ev.deserialize_evaluation_contract(
            b" " * (ev.MAX_RAW_RECORD_BYTES + 1), ev.RawTrialOutcome
        )


def admission_arguments(protocol_raw):
    config = (REPO / "research/configs/phase5_rca_evaluation.json").read_bytes()
    return dict(
        base_config_raw=config,
        reporting_protocol_raw=protocol_raw,
        expected_protocol_sha256=hashlib.sha256(protocol_raw).hexdigest(),
        expected_a1_sha256=json.loads(protocol_raw)["a1_protocol_sha256"],
        split_manifest_raw=(
            REPO / "research/datasets/phase5_rca/splits_manifest.json"
        ).read_bytes(),
    )


def test_admission_authenticates_config_splits_and_closed_runtime_only(protocol_raw):
    kwargs = admission_arguments(protocol_raw)
    kwargs["runtime_dataset_raw"] = (
        REPO / "research/datasets/phase5_rca/runtime_dev.json"
    ).read_bytes()
    result = ev.validate_evaluation_admission(**kwargs)
    assert len(result.runtime_case_ids) == 16
    assert "truth" not in result.model_dump()


@pytest.mark.parametrize(
    "field",
    [
        "base_config_raw",
        "reporting_protocol_raw",
        "split_manifest_raw",
        "expected_protocol_sha256",
        "expected_a1_sha256",
    ],
)
def test_admission_requires_independent_source_pins(protocol_raw, field):
    args = admission_arguments(protocol_raw)
    args[field] = b"{}" if field.endswith("_raw") else "0" * 64
    with pytest.raises(ev.EvaluationContractError):
        ev.validate_evaluation_admission(**args)


@pytest.mark.parametrize(
    "key",
    ["truth_causes", "expected_root_cause", "injected_fault", "expected_rank1_score"],
)
def test_admission_rejects_truth_and_extra_fields_before_dispatch(protocol_raw, key):
    args = admission_arguments(protocol_raw)
    value = json.loads(
        (REPO / "research/datasets/phase5_rca/runtime_dev.json").read_bytes()
    )
    value["cases"][0][key] = "database"
    args["runtime_dataset_raw"] = wire(value)
    with pytest.raises(ev.EvaluationContractError):
        ev.validate_evaluation_admission(**args)


def test_reporting_protocol_is_portable_and_preserves_frozen_settings(
    protocol, protocol_raw
):
    assert (
        protocol.settings.root_seed == 42
        and protocol.settings.measured_repetitions == 10
    )
    assert protocol.upstream_child_slots == (
        5,
        1,
        5,
        3,
        5,
        2,
        6,
        2,
        2,
        2,
        3,
        0,
        2,
        2,
        0,
        0,
    )
    assert b"D:/AegisOps" not in protocol_raw and b"D:\\\\AegisOps" not in protocol_raw


def test_complete_schedule_and_original_fanout_binding(run_manifest, protocol):
    result = ev.validate_run_manifest_binding(
        run_manifest,
        protocol=protocol,
        expected_source_bundle_sha256=FP,
        expected_code_revision=REV,
    )
    assert (
        len(result.trials) == 2640
        and sum(t.planned_child_slots for t in result.trials) == 4224
    )
    assert sum(not t.key.warmup for t in result.trials) == 2400
    with pytest.raises(ev.EvaluationContractError):
        ev.validate_run_manifest_binding(
            run_manifest,
            protocol=protocol,
            expected_source_bundle_sha256="0" * 64,
            expected_code_revision=REV,
        )


def test_duplicate_or_missing_scheduled_trial_rejects(run_manifest):
    for trials in [
        run_manifest.trials[:-1],
        (*run_manifest.trials[:-1], run_manifest.trials[0]),
    ]:
        forged = run_manifest.model_copy(update={"trials": trials})
        with pytest.raises(ev.EvaluationContractError):
            ev.serialize_evaluation_contract(forged)


def test_fixture_copy_retains_all_sixty_design_oracles():
    value = json.loads(
        (REPO / "backend/tests/fixtures/rca_evaluation_oracles.json").read_bytes()
    )
    assert len(value["fixtures"]) == 60
    assert len({f["id"] for f in value["fixtures"]}) == 60
    assert all(
        f["execution_status"] == "PLANNED_NOT_EXECUTED_IN_A1" for f in value["fixtures"]
    )


def test_module_is_contract_only_and_later_stages_remain_absent():
    tree = ast.parse(Path(ev.__file__).read_bytes())
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            name = (
                n.func.attr
                if isinstance(n.func, ast.Attribute)
                else n.func.id
                if isinstance(n.func, ast.Name)
                else ""
            )
            assert name not in {
                "open",
                "read_bytes",
                "read_text",
                "write_bytes",
                "write_text",
                "Popen",
                "create_task",
                "connect",
                "run_until_complete",
            }
    for name in (
        "observability.py",
        "confidence.py",
    ):
        assert not (REPO / "backend/app/rca" / name).exists()


def processed():
    records = []
    for name in ev.METRIC_NAMES:
        if name == "latency_ns_p50_p90_p95_p99_by_scope":
            for scope in (
                "rca_core_compute_ns",
                "rca_context_assembly_ns",
                "rca_persistence_ns",
                "rca_projection_ns",
                "rca_end_to_end_live_ns",
            ):
                for percentile in ("p50", "p90", "p95", "p99"):
                    records.append(
                        dict(
                            name=name,
                            population="measured_trials",
                            input_fingerprint=FP,
                            unit="ns",
                            numerator=None,
                            denominator=None,
                            value=None,
                            reason="not_measured",
                            timing_scope=scope,
                            percentile=percentile,
                        )
                    )
        elif name == "false_citation_count":
            records.append(
                dict(
                    name=name,
                    population="measured_trials",
                    input_fingerprint=FP,
                    unit="count",
                    numerator=0,
                    denominator=None,
                    value=0,
                    reason=None,
                    timing_scope=None,
                )
            )
        else:
            value = metric(name)
            if name in ("brier_score_if_calibrated", "ece_if_calibrated"):
                value.update(
                    numerator=None,
                    denominator=None,
                    value=None,
                    reason="not_calibrated",
                )
            records.append(value)
    return dict(
        partition="heldout_eval_isolated",
        method_id="full_topology_rca",
        raw_outcomes_sha256=FP,
        protocol_fingerprint=FP,
        unique_cases=24,
        measured_trials=240,
        status_counts=[dict(status="COMPLETE", count=240)],
        metrics=records,
    )


def test_processed_contract_retains_all_scopes_percentiles_and_status_totals():
    result = receive(processed(), ev.ProcessedMethodResult)
    assert len(result.metrics) == 47
    assert sum(m.unit == "ns" for m in result.metrics) == 20
    assert result.unique_cases == 24 and result.measured_trials == 240


@pytest.mark.parametrize(
    "mutation",
    [
        "drop_metric",
        "duplicate_percentile",
        "hide_failure",
        "count_repeats_as_cases",
        "wrong_unit",
    ],
)
def test_processed_population_and_field_mutations_reject(mutation):
    x = processed()
    if mutation == "drop_metric":
        x["metrics"].pop()
    elif mutation == "duplicate_percentile":
        x["metrics"][-1] = copy.deepcopy(x["metrics"][-2])
    elif mutation == "hide_failure":
        x["status_counts"][0]["count"] = 239
    elif mutation == "count_repeats_as_cases":
        x["unique_cases"] = 240
    else:
        x["metrics"][0].update(unit="count", denominator=None, value=1)
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.ProcessedMethodResult)


def test_source_archive_metadata_can_bind_original_without_increasing_payload_cap():
    x = receive(bind("inputs/phase4_raw.json", 22_879_693), ev.ArtifactBinding)
    assert x.bytes > ev.MAX_EVALUATION_BYTES
    with pytest.raises(ev.EvaluationContractError):
        ev.deserialize_evaluation_contract(
            b" " * (ev.MAX_EVALUATION_BYTES + 1), ev.ArtifactBinding
        )


@pytest.mark.parametrize(
    "field", ["logical_analysis_unavailable_reason", "delivery_unavailable_reason"]
)
def test_missing_logical_identity_or_delivery_is_explicit(field):
    x = child()
    x[field] = None
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.ChildOutcome)


@pytest.mark.parametrize(
    "candidate_change",
    [
        "duplicate_id",
        "duplicate_logical_cause",
        "reversed_score_order",
        "noncontiguous_rank",
    ],
)
def test_full_candidate_ledger_identity_rank_and_tie_rules(candidate_change):
    x = child()
    second = copy.deepcopy(x["diagnostic_candidates"][0])
    second.update(
        candidate_id=UUID2, service_id=UUID2, rank=2, score="50.00", confidence="0.5000"
    )
    if candidate_change == "duplicate_id":
        second["candidate_id"] = UUID1
    elif candidate_change == "duplicate_logical_cause":
        second["service_id"] = UUID1
    elif candidate_change == "reversed_score_order":
        second.update(score="70.00", confidence="0.7000")
    else:
        second["rank"] = 3
    x["diagnostic_candidates"].append(second)
    with pytest.raises(ev.EvaluationContractError):
        receive(x, ev.ChildOutcome)


def test_source_bound_schedule_detects_per_case_fanout_swap(run_manifest, protocol):
    rows = list(run_manifest.trials)
    a = next(i for i, t in enumerate(rows) if t.key.case_id == "RCA-EVAL-UP-01")
    b = next(i for i, t in enumerate(rows) if t.key.case_id == "RCA-EVAL-UP-02")
    rows[a] = rows[a].model_copy(
        update={"planned_child_slots": 1, "parent_deadline_seconds": 65}
    )
    rows[b] = rows[b].model_copy(
        update={"planned_child_slots": 5, "parent_deadline_seconds": 305}
    )
    forged = receive(
        run_manifest.model_copy(update={"trials": tuple(rows)}).model_dump(mode="json"),
        ev.RunManifest,
    )
    with pytest.raises(ev.EvaluationContractError):
        ev.validate_run_manifest_binding(
            forged,
            protocol=protocol,
            expected_source_bundle_sha256=FP,
            expected_code_revision=REV,
        )


def test_admission_and_run_manifest_share_canonical_protocol_identity(
    protocol_raw, protocol, run_manifest
):
    admitted = ev.validate_evaluation_admission(**admission_arguments(protocol_raw))
    assert (
        admitted.reporting_protocol_sha256 == hashlib.sha256(protocol_raw).hexdigest()
    )
    assert admitted.reporting_protocol_fingerprint == ev.compute_evaluation_fingerprint(
        protocol
    )
    assert admitted.reporting_protocol_sha256 != admitted.reporting_protocol_fingerprint
    source_bound = run_manifest.model_copy(
        update={"protocol_fingerprint": admitted.reporting_protocol_fingerprint}
    )
    assert (
        ev.validate_run_manifest_binding(
            source_bound,
            protocol=protocol,
            expected_source_bundle_sha256=FP,
            expected_code_revision=REV,
        ).protocol_fingerprint
        == admitted.reporting_protocol_fingerprint
    )
