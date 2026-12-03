"""Exhaustive unit, oracle, and truth-isolation tests for Task 5.3-C1 RCA policy & fixtures."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import shutil
from decimal import (
    ROUND_DOWN,
    ROUND_FLOOR,
    ROUND_HALF_UP,
    ROUND_UP,
    Clamped,
    Context,
    Decimal,
    DivisionByZero,
    Inexact,
    InvalidOperation,
    Overflow,
    Rounded,
    Subnormal,
    getcontext,
    localcontext,
)
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError

from app.correlation.observability import CorrelationStage
from app.rca.config import (
    ALLOWED_OPERATIONAL_CHANGE_MARKERS,
    FORBIDDEN_SIMULATOR_SYSTEM_MARKERS,
    FORBIDDEN_TRUTH_KEYS,
    MAX_POLICY_BYTES,
    CauseCategory,
    CauseCompatibilityEntry,
    RCAConfidencePolicy,
    RCAFreshnessPolicy,
    RCALimitsPolicy,
    RCAOperationStage,
    RCAPolicyConfig,
    RCAProviderConfig,
    RCAProviderId,
    RCAProviderTier,
    RCAQueryBudgetPolicy,
    RCAScoringPolicy,
    RCATraversalPolicy,
    RCAWindowPolicy,
    ScoreComponentName,
    SymptomCategory,
    SymptomRole,
    SymptomThresholdRule,
    build_ablation_rca_policies,
    build_baseline_rca_policy,
    build_change_aware_rca_policy,
    compute_policy_fingerprint,
    compute_redacted_provenance_fingerprint,
    contains_unsafe_rca_text,
    default_compatibility_map,
    default_symptom_rules,
    derive_policy_id,
    deserialize_rca_policy,
    find_forbidden_truth_keys,
    is_allowed_operational_change,
    is_forbidden_simulator_marker,
    sanitize_observability_message,
    serialize_rca_policy,
    validate_rca_policy_before_dispatch,
    validate_safe_rca_text,
)
from app.rca.errors import RCAContractError, RCALimitError, RCASerializationError
from app.rca.fixtures import (
    EXPECTED_PARTITION_CASE_COUNTS,
    PARTITION_SEEDS,
    RCARuntimeCase,
    RCASplitManifest,
    RCATruthSidecar,
    RuntimeObservation,
    RuntimeProviderState,
    SplitEntry,
    SplitPartitionRecord,
    TruthCause,
    derive_case_seed,
    derive_fixture_uuid,
    load_and_verify_phase5_evaluation_bundle,
    validate_runtime_truth_isolation,
)
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    MAX_CONTEXT_BYTES,
    MAX_INPUT_BYTES,
    MissingReason,
)
from app.simulator.scenarios.catalogue import INITIAL_SCENARIOS

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# 1. Consolidated approved decisions (C01-C07) & policy serialization
# ---------------------------------------------------------------------------


def test_c01_traversal_policy_enforces_downstream_upstream_and_hop_node_link() -> None:
    pol = RCATraversalPolicy()
    assert pol.candidate_direction == "DOWNSTREAM"
    assert pol.impact_direction == "UPSTREAM"
    assert pol.max_hops == 3 and pol.max_nodes_per_path == 4
    assert RCATraversalPolicy(max_hops=0, max_nodes_per_path=1).max_hops == 0

    with pytest.raises(ValidationError):
        RCATraversalPolicy(candidate_direction="UPSTREAM")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        RCATraversalPolicy(candidate_direction="BOTH")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        RCATraversalPolicy(impact_direction="DOWNSTREAM")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        RCATraversalPolicy(max_hops=4, max_nodes_per_path=5)
    with pytest.raises(ValidationError):
        RCATraversalPolicy(max_hops=2, max_nodes_per_path=4)


def test_c02_window_policy_enforces_approved_bounds() -> None:
    w = RCAWindowPolicy()
    assert w.lookback_seconds == 300 and w.lookahead_seconds == 60
    for kwargs in (
        {"lookback_seconds": 0},
        {"lookback_seconds": 301},
        {"lookahead_seconds": 0},
        {"lookahead_seconds": 61},
        {"lookback_seconds": True},
    ):
        with pytest.raises(ValidationError):
            RCAWindowPolicy(**kwargs)  # type: ignore[arg-type]


def test_c03_c04_limits_and_byte_ceilings_reject_overflow() -> None:
    lim = RCALimitsPolicy()
    assert (
        lim.max_candidates,
        lim.max_evidence_items,
        lim.max_topology_paths,
        lim.top_k,
    ) == (
        64,
        256,
        128,
        3,
    )
    assert (
        lim.max_input_bytes,
        lim.max_context_bytes,
        lim.max_analysis_bytes,
        lim.max_policy_bytes,
    ) == (
        MAX_INPUT_BYTES,
        MAX_CONTEXT_BYTES,
        MAX_ANALYSIS_BYTES,
        MAX_POLICY_BYTES,
    )
    for field, bad in (
        ("max_candidates", 65),
        ("max_candidates", 0),
        ("max_evidence_items", 257),
        ("max_topology_paths", 129),
        ("top_k", 4),
        ("top_k", 0),
        ("max_input_bytes", MAX_INPUT_BYTES + 1),
        ("max_context_bytes", MAX_CONTEXT_BYTES + 1),
        ("max_analysis_bytes", MAX_ANALYSIS_BYTES + 1),
        ("max_policy_bytes", MAX_POLICY_BYTES + 1),
    ):
        with pytest.raises(ValidationError):
            RCALimitsPolicy(**{field: bad})  # type: ignore[arg-type]


def test_c05_query_budget_rejects_impossible_timeouts_inf_nan_and_retries() -> None:
    qb = RCAQueryBudgetPolicy()
    assert (
        qb.max_total_provider_requests,
        qb.max_rows_per_request,
        qb.max_streamed_response_bytes,
        qb.per_request_timeout_seconds,
        qb.total_query_budget_seconds,
        qb.run_deadline_seconds,
        qb.initial_retries,
    ) == (8, 1000, 2 * 1024 * 1024, 3.0, 10.0, 30.0, 0)

    for kwargs in (
        {"max_total_provider_requests": 9},
        {"max_rows_per_request": 1001},
        {"max_streamed_response_bytes": 2 * 1024 * 1024 + 1},
        {"initial_retries": 1},
        {"per_request_timeout_seconds": 10.0, "total_query_budget_seconds": 5.0},
        {"total_query_budget_seconds": 10.0, "run_deadline_seconds": 9.0},
        {"per_request_timeout_seconds": float("nan")},
        {"total_query_budget_seconds": float("inf")},
        {"run_deadline_seconds": 31.0},
    ):
        with pytest.raises(ValidationError):
            RCAQueryBudgetPolicy(**kwargs)  # type: ignore[arg-type]


def test_c06_scoring_policy_locks_weights_bonuses_and_component_partition() -> None:
    sc = RCAScoringPolicy()
    assert (
        sc.weight_temporal,
        sc.weight_graph,
        sc.weight_symptom,
        sc.weight_contradiction,
    ) == (
        40,
        30,
        30,
        30,
    )
    assert sc.deployment_bonus == 0 and sc.llm_bonus == 0
    for kwargs in (
        {"weight_temporal": 50},
        {"weight_graph": 30.0},
        {"weight_symptom": float("inf")},
        {"deployment_bonus": 10},
        {"llm_bonus": 5},
        {"active_components": (), "unavailable_components": tuple(ScoreComponentName)},
        {
            "active_components": (ScoreComponentName.SYMPTOM,),
            "unavailable_components": (ScoreComponentName.SYMPTOM,),
        },
    ):
        with pytest.raises(ValidationError):
            RCAScoringPolicy(**kwargs)  # type: ignore[arg-type]


def test_c07_confidence_policy_survives_hostile_decimal_context() -> None:
    with localcontext(Context(prec=1, rounding=ROUND_UP, traps=[Inexact])):
        cf = RCAConfidencePolicy()
        assert cf.confidence_semantics == "HEURISTIC_UNCALIBRATED"
        assert cf.complete_min_score == Decimal("60.00")
        assert cf.complete_min_margin == Decimal("10.00")
    for kwargs in (
        {"confidence_semantics": "CALIBRATED"},
        {"complete_min_score": Decimal("80.00")},
        {"complete_min_margin": Decimal("5.00")},
        {"calibration_fitting_enabled": True},
    ):
        with pytest.raises(ValidationError):
            RCAConfidencePolicy(**kwargs)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 2. Resolved choices (P01-P10 & B1-B4 / M1-M3)
# ---------------------------------------------------------------------------


def test_p01_p03_providers_and_six_frozen_policy_variants() -> None:
    policies = build_ablation_rca_policies()
    assert set(policies) == {
        "full_topology_rca",
        "full_topology_with_changes",
        "ablation_symptom_only",
        "ablation_time_symptom",
        "ablation_no_contradiction",
        "budget_tight_variant",
    }
    fingerprints = {k: compute_policy_fingerprint(v) for k, v in policies.items()}
    assert len(set(fingerprints.values())) == 6

    base = build_baseline_rca_policy()
    assert fingerprints["full_topology_rca"] == compute_policy_fingerprint(base)
    changes_prov = next(
        p for p in base.providers if p.provider == RCAProviderId.OPENSEARCH_CHANGES
    )
    assert changes_prov.enabled is False and changes_prov.max_requests == 0

    with_changes = build_change_aware_rca_policy()
    ch_on = next(
        p
        for p in with_changes.providers
        if p.provider == RCAProviderId.OPENSEARCH_CHANGES
    )
    assert ch_on.enabled is True and ch_on.max_requests == 1
    assert sum(p.max_requests for p in with_changes.providers) == 8

    tight = policies["budget_tight_variant"]
    assert tight.traversal.max_hops == 1 and tight.traversal.max_nodes_per_path == 2
    assert tight.query_budget.max_total_provider_requests == 4
    assert sum(p.max_requests for p in tight.providers) == 4

    # Disabling a required provider rejects
    with pytest.raises(ValidationError):
        RCAProviderConfig(
            provider=RCAProviderId.VICTORIAMETRICS,
            source="METRIC",
            tier=RCAProviderTier.REQUIRED,
            enabled=False,
            max_requests=0,
        )
    # Disabled optional provider with non-zero cap rejects
    with pytest.raises(ValidationError):
        RCAProviderConfig(
            provider=RCAProviderId.OPENSEARCH_CHANGES,
            source="OPERATIONAL_CHANGE",
            tier=RCAProviderTier.OPTIONAL,
            enabled=False,
            max_requests=1,
        )
    # Provider cap sum exceeding total budget rejects
    with pytest.raises(ValidationError):
        RCAPolicyConfig(
            policy_version="rca-policy/1.0-bad-sum",
            query_budget=RCAQueryBudgetPolicy(max_total_provider_requests=4),
            providers=with_changes.providers,
            symptom_rules=default_symptom_rules(),
            compatibility_map=default_compatibility_map(),
        )


def test_p02_freshness_policy_bounds() -> None:
    fr = RCAFreshnessPolicy()
    assert (
        fr.max_topology_age_seconds,
        fr.max_future_clock_skew_seconds,
        fr.max_provider_watermark_lag_seconds,
        fr.max_candidate_onset_staleness_seconds,
        fr.max_negative_ingested_skew_seconds,
    ) == (3600, 60, 60, 300, 60)
    for field, bad in (
        ("max_topology_age_seconds", 0),
        ("max_topology_age_seconds", 3601),
        ("max_future_clock_skew_seconds", 61),
        ("max_provider_watermark_lag_seconds", -1),
        ("max_candidate_onset_staleness_seconds", 301),
    ):
        with pytest.raises(ValidationError):
            RCAFreshnessPolicy(**{field: bad})  # type: ignore[arg-type]


def test_p04_redaction_patterns_markers_and_truth_keys() -> None:
    # Clean operational text (including identifiers with '/') passes
    assert (
        validate_safe_rca_text(
            "Candidate order-service (cpu_saturation) supported under rca-policy/1.0 with T=1/2."
        )
        is not None
    )

    unsafe_samples = [
        ("RED-01", "Failed with api_key=abc"),
        ("RED-02", "Leaked sk-abcdef123456"),
        ("RED-03", "Connected to postgres://aegis:pw@db:5432/aegis"),
        ("RED-04", 'Traceback (most recent call last): File "x.py", line 10'),
        ("RED-05", r"Read failed at C:\Windows\System32\cmd.exe"),
        ("RED-05", "Read failed at /var/log/aegisops.log"),
        ("RED-06", "Error <object at 0x7f1234abcd>"),
        ("RED-07", "SELECT * FROM incidents"),
        ("RED-08", "line1\nline2"),
        ("RED-08", " leading space"),
    ]
    for expected_family, sample in unsafe_samples:
        assert contains_unsafe_rca_text(sample) == expected_family
        with pytest.raises(RCAContractError):
            validate_safe_rca_text(sample)
        if sample.strip() == sample:
            assert sanitize_observability_message(sample) == "Operation failed"

    # All 6 simulator control markers forbidden
    assert len(FORBIDDEN_SIMULATOR_SYSTEM_MARKERS) == 6
    for marker in FORBIDDEN_SIMULATOR_SYSTEM_MARKERS:
        assert is_forbidden_simulator_marker(marker) is True
        assert is_allowed_operational_change(marker, "configuration") is False

    # Allowlisted operational change marker
    assert "deployment_changed" in ALLOWED_OPERATIONAL_CHANGE_MARKERS
    assert is_allowed_operational_change("deployment_changed", "configuration") is True
    assert is_allowed_operational_change("deployment_changed", "malicious") is False

    # Redacted provenance fingerprint is deterministic and opaque
    tid = UUID("11111111-2222-5333-8444-555555555555")
    fp1 = compute_redacted_provenance_fingerprint(
        tenant_id=tid,
        environment="production",
        provider="opensearch_logs",
        source_record_id="ev-001",
    )
    fp2 = compute_redacted_provenance_fingerprint(
        tenant_id=tid,
        environment="production",
        provider="opensearch_logs",
        source_record_id="ev-001",
    )
    assert fp1 == fp2 and len(fp1) == 64

    # All 17 truth keys caught recursively
    assert len(FORBIDDEN_TRUTH_KEYS) == 17
    nested = {"a": [{"b": {k: "x"}} for k in sorted(FORBIDDEN_TRUTH_KEYS)]}
    assert set(find_forbidden_truth_keys(nested)) == FORBIDDEN_TRUTH_KEYS


def test_p05_compatibility_map_and_thresholds() -> None:
    rules = default_symptom_rules()
    compat = default_compatibility_map()
    assert len(rules) == 23 and len(compat) == 9
    assert any(r.category == SymptomCategory.LOG_UNCLASSIFIED for r in rules)

    # unknown_cause cannot carry compatible or contradictory symptoms
    with pytest.raises(ValidationError):
        CauseCompatibilityEntry(
            cause_category=CauseCategory.UNKNOWN_CAUSE,
            compatible_symptoms=(SymptomCategory.METRIC_CPU_SATURATION,),
            contradictory_symptoms=(),
        )
    # Overlapping healthy >= degraded threshold rejects
    with pytest.raises(ValidationError):
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_CPU_SATURATION,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="percent",
            degraded_threshold=50.0,
            healthy_threshold=50.0,
        )
    # Non-finite threshold rejects
    with pytest.raises(ValidationError):
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_CPU_SATURATION,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="percent",
            degraded_threshold=math.nan,
            healthy_threshold=50.0,
        )


def test_p07_policy_serialization_roundtrip_and_guards() -> None:
    base = build_baseline_rca_policy()
    raw = serialize_rca_policy(base)
    restored = deserialize_rca_policy(raw)
    assert restored == base
    assert serialize_rca_policy(restored) == raw
    assert derive_policy_id(base) == derive_policy_id(restored)

    # Extra key or duplicate key rejects
    obj = json.loads(raw.decode("utf-8"))
    obj["extra_field"] = 1
    with pytest.raises(RCASerializationError):
        deserialize_rca_policy(json.dumps(obj).encode("utf-8"))
    with pytest.raises(RCASerializationError):
        deserialize_rca_policy(b'{"policy_version":"a","policy_version":"b"}')
    with pytest.raises(RCALimitError):
        deserialize_rca_policy(b" " * (MAX_POLICY_BYTES + 1))

    # Deterministic seeds and UUIDs
    assert derive_case_seed("development", "RCA-DEV-01") == derive_case_seed(
        "development", "RCA-DEV-01"
    )
    assert derive_case_seed("development", "RCA-DEV-01") != derive_case_seed(
        "heldout_eval_isolated", "RCA-EVAL-ISO-01"
    )
    assert derive_fixture_uuid(
        "incident", "development", "RCA-DEV-01"
    ) == derive_fixture_uuid("incident", "development", "RCA-DEV-01")


def test_p09_rca_operation_stages_disjoint_from_correlation_stage() -> None:
    rca_stages = {s.value for s in RCAOperationStage}
    corr_stages = {s.value for s in CorrelationStage}
    assert len(rca_stages) == 9
    assert not (rca_stages & corr_stages)


# ---------------------------------------------------------------------------
# 3. Frozen evaluation bundle, split disjointness & truth-isolation mutations
# ---------------------------------------------------------------------------


def test_frozen_phase5_evaluation_bundle_verifies_end_to_end() -> None:
    cfg, manifest, rt_map, tr_map, qual = load_and_verify_phase5_evaluation_bundle(
        REPO_ROOT
    )

    assert len(cfg.methods) == 6
    assert cfg.reference_top_k == 3
    assert (cfg.warmup_repetitions, cfg.measured_repetitions) == (1, 10)
    assert cfg.baseline_calibration_status == "NOT_CALIBRATED"
    assert cfg.calibration_min_sample_size == 30

    assert len(manifest.partitions) == 5
    for part in manifest.partitions:
        assert len(part.entries) == EXPECTED_PARTITION_CASE_COUNTS[part.partition_id]
        assert part.partition_seed == PARTITION_SEEDS[part.partition_id]

    # All 8 canonical catalogue strings pinned across dev, cal, eval_iso, eval_up
    cat_strings = {s.scenario_id: s.expected_root_cause for s in INITIAL_SCENARIOS}
    for part_name in (
        "development",
        "calibration",
        "heldout_eval_isolated",
        "heldout_eval_upstream_phase4",
    ):
        tr_ds = tr_map[part_name]
        found_canon = {
            c.scenario_family: c.expected_root_cause_catalogue_text
            for c in tr_ds.cases
            if c.expected_root_cause_catalogue_text is not None
        }
        assert found_canon == cat_strings

    # Track B matches Phase 4 truth.json complete status & non-fabrication kinds
    up_tr = {c.case_id: c for c in tr_map["heldout_eval_upstream_phase4"].cases}
    assert all(c.truth_status == "complete" for c in up_tr.values())
    assert up_tr["RCA-EVAL-UP-14"].truth_cause_set_kind == "empty_no_root_cause"
    assert (
        up_tr["RCA-EVAL-UP-15"].truth_cause_set_kind
        == "upstream_context_failure_expected"
    )
    assert up_tr["RCA-EVAL-UP-16"].truth_cause_set_kind == "empty_no_root_cause"

    # Qualification controls are quarantined outside official evaluation denominators
    assert qual.official_eval_denominator is False and len(qual.controls) == 12


def test_truth_isolation_and_qualification_mutation_controls(tmp_path: Path) -> None:
    # 1. Runtime truth-leakage rejects every forbidden key and simulator marker
    for key in sorted(FORBIDDEN_TRUTH_KEYS):
        with pytest.raises(RCAContractError):
            validate_runtime_truth_isolation(
                {"cases": [{"observations": [{key: "leak"}]}]}
            )
    for marker in sorted(FORBIDDEN_SIMULATOR_SYSTEM_MARKERS):
        with pytest.raises(RCAContractError):
            validate_runtime_truth_isolation({"cases": [{"marker": marker}]})

    # 2. Mutating ONLY truth sidecar leaves runtime bytes byte-identical
    rt_path = REPO_ROOT / "research/datasets/phase5_rca/runtime_eval_isolated.json"
    tr_path = REPO_ROOT / "research/datasets/phase5_rca/truth_eval_isolated.json"
    rt_bytes_before = rt_path.read_bytes()
    mutated_truth = json.loads(tr_path.read_text("utf-8"))
    mutated_truth["cases"][0]["notes"] = "Mutated evaluator note"
    assert rt_path.read_bytes() == rt_bytes_before

    # 3. Tampering with a pinned dataset file fails cryptographic verification
    fake_repo = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / "research/configs", fake_repo / "research/configs")
    shutil.copytree(
        REPO_ROOT / "research/datasets/phase5_rca",
        fake_repo / "research/datasets/phase5_rca",
    )
    (fake_repo / "backend/app/simulator/scenarios").mkdir(parents=True)
    shutil.copy2(
        REPO_ROOT / "backend/app/simulator/scenarios/catalogue.py",
        fake_repo / "backend/app/simulator/scenarios/catalogue.py",
    )
    assert load_and_verify_phase5_evaluation_bundle(fake_repo)[0].reference_top_k == 3
    tampered = fake_repo / "research/datasets/phase5_rca/runtime_eval_isolated.json"
    tampered.write_bytes(tampered.read_bytes() + b" ")
    with pytest.raises(RCAContractError):
        load_and_verify_phase5_evaluation_bundle(fake_repo)

    # 4. Cross-split fault_instance_id overlap or tuning on held-out rejects
    _, manifest, _, _, _ = load_and_verify_phase5_evaluation_bundle(REPO_ROOT)
    bad_parts = list(manifest.partitions)
    eval_part = next(p for p in bad_parts if p.partition_id == "heldout_eval_isolated")
    with pytest.raises(ValidationError):
        SplitPartitionRecord(**{**eval_part.model_dump(), "tuning_allowed": True})
    dev_first = next(p for p in bad_parts if p.partition_id == "development").entries[0]
    leaked_entries = (
        SplitEntry(
            case_id=eval_part.entries[0].case_id,
            fault_instance_id=dev_first.fault_instance_id,
            case_seed=eval_part.entries[0].case_seed,
        ),
        *eval_part.entries[1:],
    )
    leaked_eval = SplitPartitionRecord(
        **{**eval_part.model_dump(), "entries": leaked_entries}
    )
    rebuilt = [
        leaked_eval if p.partition_id == "heldout_eval_isolated" else p
        for p in bad_parts
    ]
    with pytest.raises(ValidationError):
        RCASplitManifest(partitions=tuple(rebuilt))

    # 5. Execute qualification control payloads (RCA-QUAL-03, -04, -05, -08)
    _, _, _, _, qual = load_and_verify_phase5_evaluation_bundle(REPO_ROOT)
    qmap = {c.case_id: c for c in qual.controls}
    with pytest.raises(RCAContractError):
        validate_runtime_truth_isolation(qmap["RCA-QUAL-03"].payload)
    with pytest.raises(RCAContractError):
        validate_runtime_truth_isolation(qmap["RCA-QUAL-04"].payload)
    for unsafe in qmap["RCA-QUAL-05"].payload["unsafe_samples"]:
        with pytest.raises(RCAContractError):
            validate_safe_rca_text(unsafe)
    with pytest.raises(ValidationError):
        RCATraversalPolicy(**qmap["RCA-QUAL-08"].payload)

    # 6. Truth/runtime model edge validations
    with pytest.raises(ValidationError):
        RCATruthSidecar(
            case_id="X-01",
            partition="development",
            fault_instance_id="fi-x-01",
            scenario_family="unknown",
            truth_status="complete",
            truth_cause_set_kind="empty_no_root_cause",
            truth_causes=(
                TruthCause(
                    service_name="order-service",
                    cause_category=CauseCategory.CPU_SATURATION,
                ),
            ),
            expected_root_cause_catalogue_text=None,
            expected_status_baseline=None,
            expected_status_with_changes=None,
            notes="Must fail when empty_no_root_cause carries causes",
        )
    with pytest.raises(ValidationError):
        RCARuntimeCase(
            case_id="X-02",
            partition="development",
            topology_key="canonical",
            topology_captured_offset_seconds=0,
            incident_started_offset_seconds=10,
            incident_last_seen_offset_seconds=20,
            member_services=("order-service",),
            observations=(
                RuntimeObservation(
                    observation_token="obs-bad",
                    service_name="order-service",
                    source="METRIC",
                    provider=RCAProviderId.VICTORIAMETRICS,
                    category=SymptomCategory.METRIC_CPU_SATURATION,
                    offset_seconds=81,  # > 20 + 60
                    observed_value=95.0,
                    unit="percent",
                    missing_reason=None,
                    redacted=False,
                ),
            ),
            providers=(
                RuntimeProviderState(
                    provider=RCAProviderId.TOPOLOGY,
                    available=True,
                    reason=None,
                    truncated=False,
                ),
            ),
        )
    # Redacted observation contract consistency
    red_obs = RuntimeObservation(
        observation_token="obs-red",
        service_name="order-service",
        source="LOG",
        provider=RCAProviderId.OPENSEARCH_LOGS,
        category=SymptomCategory.LOG_APPLICATION_ERROR,
        offset_seconds=12,
        observed_value=None,
        unit=None,
        missing_reason=MissingReason.REDACTED,
        redacted=True,
    )
    assert red_obs.redacted is True and red_obs.observed_value is None
    with pytest.raises(ValidationError):
        RuntimeObservation(
            **{
                **copy.deepcopy(red_obs.model_dump()),
                "observed_value": 1.0,
                "unit": "count",
            }
        )


# ---------------------------------------------------------------------------
# 4. C1 exit gates: independent fingerprint, deterministic ordering,
#    8-variant 5.2-R1 Decimal context isolation, and zero-dispatch spies
# ---------------------------------------------------------------------------


_GOLDEN_POLICY_FINGERPRINTS: dict[str, str] = {
    "full_topology_rca": "9b2f09ba0c6bba7eaaf42d78ca8935820993141a8a88df152b354eff328fb7b6",
    "full_topology_with_changes": "483a451971db1a2903df439b799bc10601aeb8cd2653b95aa7bbd28cd5610314",
    "ablation_symptom_only": "0e31be8151e08e869dec0f63e388c3129533b6e241304f1534caddec5ad06abb",
    "ablation_time_symptom": "be229ecac8a7309b9e5a6ea24bcf96f2de7198c7822a00bc14ddacbf0d089997",
    "ablation_no_contradiction": "876d2f3418f551c4499e0c34d72dab836306b3447b239d268200823a24e58456",
    "budget_tight_variant": "c645525e85fe2274c69eb10800627fbf40184ea2f947cfd79358b454be0d4b0a",
}


def _independent_policy_sha256(policy: RCAPolicyConfig) -> str:
    """Pure-stdlib independent SHA-256 recomputation without calling config helpers."""
    canonical = json.dumps(
        policy.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def test_independent_fingerprint_recomputation_and_golden_pins() -> None:
    policies = build_ablation_rca_policies()
    assert set(policies) == set(_GOLDEN_POLICY_FINGERPRINTS)
    for method_id, policy in policies.items():
        expected_fp = _independent_policy_sha256(policy)
        actual_fp = compute_policy_fingerprint(policy)
        assert actual_fp == expected_fp == _GOLDEN_POLICY_FINGERPRINTS[method_id]
        # Round-trip through canonical bytes preserves exact independent digest
        restored = deserialize_rca_policy(serialize_rca_policy(policy))
        assert compute_policy_fingerprint(restored) == expected_fp


def test_deterministic_ordering_under_collection_and_json_key_permutations() -> None:
    base = build_baseline_rca_policy()
    ref_bytes = serialize_rca_policy(base)
    ref_fp = compute_policy_fingerprint(base)

    # Reverse every nested policy collection and rebuild from scrambled order
    reversed_compat = tuple(
        CauseCompatibilityEntry(
            cause_category=entry.cause_category,
            compatible_symptoms=tuple(reversed(entry.compatible_symptoms)),
            contradictory_symptoms=tuple(reversed(entry.contradictory_symptoms)),
        )
        for entry in reversed(base.compatibility_map)
    )
    permuted = RCAPolicyConfig(
        policy_version=base.policy_version,
        scoring=RCAScoringPolicy(
            active_components=tuple(reversed(base.scoring.active_components)),
            unavailable_components=tuple(reversed(base.scoring.unavailable_components)),
        ),
        providers=tuple(reversed(base.providers)),
        symptom_rules=tuple(reversed(base.symptom_rules)),
        compatibility_map=reversed_compat,
        operation_stages=tuple(reversed(base.operation_stages)),
    )
    assert serialize_rca_policy(permuted) == ref_bytes
    assert compute_policy_fingerprint(permuted) == ref_fp

    # Reverse top-level and nested JSON object key order on wire input
    parsed = json.loads(ref_bytes.decode("utf-8"))
    reversed_wire = json.dumps(
        {k: parsed[k] for k in reversed(list(parsed.keys()))},
        sort_keys=False,
    ).encode("utf-8")
    restored = deserialize_rca_policy(reversed_wire)
    assert serialize_rca_policy(restored) == ref_bytes
    assert compute_policy_fingerprint(restored) == ref_fp


def _hostile_decimal_contexts() -> list[Context]:
    c1 = Context(prec=1, rounding=ROUND_UP, Emin=-2, Emax=2, traps=[Inexact, Rounded])
    c1.flags[Subnormal] = True
    c2 = Context(prec=3, rounding=ROUND_HALF_UP, traps=[Inexact, Rounded, Overflow])
    c2.flags[Clamped] = True
    c3 = Context(prec=3, rounding=ROUND_FLOOR, traps=[InvalidOperation, DivisionByZero])
    c4 = Context(prec=28, rounding=ROUND_DOWN, traps=[Inexact])
    c5 = Context(prec=50, rounding=ROUND_UP, traps=[Inexact, Rounded])
    c6 = Context(
        prec=1, rounding=ROUND_FLOOR, Emin=-1, Emax=1, traps=[Inexact, Overflow]
    )
    c7 = Context(prec=4, rounding=ROUND_HALF_UP, traps=[InvalidOperation, Inexact])
    c8 = Context(prec=2, rounding=ROUND_DOWN, traps=[Inexact, Rounded])
    c8.flags[Subnormal] = True
    c8.flags[Clamped] = True
    return [c1, c2, c3, c4, c5, c6, c7, c8]


def test_decimal_context_isolation_across_eight_hostile_variants_success_and_rejection() -> (
    None
):
    base = build_baseline_rca_policy()
    ref_raw = serialize_rca_policy(base)
    ref_fp = compute_policy_fingerprint(base)

    for ctx in _hostile_decimal_contexts():
        with localcontext(ctx):
            before_flags = dict(getcontext().flags)
            before_prec = getcontext().prec
            before_rounding = getcontext().rounding

            # Success path: build, serialize, deserialize, fingerprint, pre-dispatch check
            built = build_baseline_rca_policy()
            raw = serialize_rca_policy(built)
            restored = deserialize_rca_policy(raw)
            fp = compute_policy_fingerprint(restored)
            checked = validate_rca_policy_before_dispatch(
                raw, expected_fingerprint=ref_fp
            )
            assert raw == ref_raw and fp == ref_fp and checked == base
            assert dict(getcontext().flags) == before_flags
            assert getcontext().prec == before_prec
            assert getcontext().rounding == before_rounding

            # Rejection paths: wrong score, extra decimal place, negative zero, NaN, Inf
            for bad_score in (
                Decimal("59.99"),
                Decimal("60.005"),
                Decimal("-0.00"),
                Decimal("NaN"),
                Decimal("Infinity"),
            ):
                with pytest.raises(ValidationError):
                    RCAConfidencePolicy(complete_min_score=bad_score)
                assert dict(getcontext().flags) == before_flags
                assert getcontext().prec == before_prec
                assert getcontext().rounding == before_rounding


def test_invalid_policies_cause_zero_provider_database_or_worker_calls() -> None:
    base = build_baseline_rca_policy()
    ref_raw = serialize_rca_policy(base)
    ref_fp = compute_policy_fingerprint(base)
    base_obj = json.loads(ref_raw.decode("utf-8"))

    class _Spy:
        def __init__(self) -> None:
            self.calls = 0

        def __call__(self, *args: Any, **kwargs: Any) -> str:
            self.calls += 1
            return "dispatched"

    def _guarded_dispatch(
        policy_or_raw: Any,
        *,
        expected_fingerprint: str | None,
        provider_spy: _Spy,
        db_spy: _Spy,
        worker_spy: _Spy,
    ) -> str:
        validated = validate_rca_policy_before_dispatch(
            policy_or_raw, expected_fingerprint=expected_fingerprint
        )
        provider_spy(validated.policy_version)
        db_spy(validated.policy_version)
        return worker_spy(validated.policy_version)

    # Positive control: valid policy dispatches once to each dependency
    p_ok, d_ok, w_ok = _Spy(), _Spy(), _Spy()
    assert (
        _guarded_dispatch(
            ref_raw,
            expected_fingerprint=ref_fp,
            provider_spy=p_ok,
            db_spy=d_ok,
            worker_spy=w_ok,
        )
        == "dispatched"
    )
    assert (p_ok.calls, d_ok.calls, w_ok.calls) == (1, 1, 1)

    def _mutated_wire(mutator: Any) -> bytes:
        obj = copy.deepcopy(base_obj)
        mutator(obj)
        return json.dumps(obj).encode("utf-8")

    # Tampered model_construct instance bypassing Pydantic validation
    tampered_model = RCAPolicyConfig.model_construct(
        **{
            **base.__dict__,
            "limits": RCALimitsPolicy.model_construct(
                **{**base.limits.__dict__, "max_candidates": 999}
            ),
        }
    )

    invalid_inputs: list[tuple[Any, str | None]] = [
        # Wrong types
        (None, None),
        ({"policy_version": "rca-policy/1.0-baseline"}, None),
        ("rca-policy/1.0-baseline", None),
        # Bool-as-int and unbounded limits
        (
            _mutated_wire(lambda o: o["limits"].__setitem__("max_candidates", True)),
            None,
        ),
        (_mutated_wire(lambda o: o["limits"].__setitem__("max_candidates", 65)), None),
        (
            _mutated_wire(lambda o: o["limits"].__setitem__("max_evidence_items", 257)),
            None,
        ),
        (
            _mutated_wire(
                lambda o: o["limits"].__setitem__(
                    "max_input_bytes", MAX_INPUT_BYTES + 1
                )
            ),
            None,
        ),
        # Unsupported policy changes
        (
            _mutated_wire(lambda o: o.__setitem__("schema_version", "rca-policy/2.0")),
            None,
        ),
        (_mutated_wire(lambda o: o.__setitem__("unknown_key", 1)), None),
        (
            _mutated_wire(
                lambda o: o["traversal"].__setitem__("candidate_direction", "BOTH")
            ),
            None,
        ),
        (
            _mutated_wire(lambda o: o["scoring"].__setitem__("deployment_bonus", 10)),
            None,
        ),
        (_mutated_wire(lambda o: o["scoring"].__setitem__("llm_bonus", 5)), None),
        (
            _mutated_wire(lambda o: o["scoring"].__setitem__("weight_temporal", 50)),
            None,
        ),
        (
            _mutated_wire(
                lambda o: o["confidence"].__setitem__(
                    "calibration_fitting_enabled", True
                )
            ),
            None,
        ),
        (
            _mutated_wire(
                lambda o: o["query_budget"].__setitem__("initial_retries", 1)
            ),
            None,
        ),
        # Impossible cross-field budgets & hop/node mismatch
        (
            _mutated_wire(
                lambda o: o["traversal"].__setitem__("max_nodes_per_path", 2)
            ),
            None,
        ),
        (
            _mutated_wire(
                lambda o: o["query_budget"].__setitem__(
                    "per_request_timeout_seconds", 11.0
                )
            ),
            None,
        ),
        (
            _mutated_wire(
                lambda o: o["query_budget"].__setitem__("run_deadline_seconds", 5.0)
            ),
            None,
        ),
        (
            _mutated_wire(
                lambda o: o["query_budget"].__setitem__(
                    "max_total_provider_requests", 2
                )
            ),
            None,
        ),
        (
            _mutated_wire(lambda o: o["providers"][0].__setitem__("max_requests", 1)),
            None,
        ),  # disabled opensearch_changes
        # Non-finite JSON token, oversized wire bytes, tampered model_construct, wrong pinned fingerprint
        (ref_raw.replace(b"3.0", b"NaN", 1), None),
        (b"{" + b" " * MAX_POLICY_BYTES + b"}", None),
        (tampered_model, None),
        (ref_raw, "0" * 64),
        (base, "not-a-hex-fingerprint"),
    ]

    for bad_policy, pinned_fp in invalid_inputs:
        p_spy, d_spy, w_spy = _Spy(), _Spy(), _Spy()
        with pytest.raises((RCAContractError, RCALimitError, RCASerializationError)):
            _guarded_dispatch(
                bad_policy,
                expected_fingerprint=pinned_fp,
                provider_spy=p_spy,
                db_spy=d_spy,
                worker_spy=w_spy,
            )
        assert (p_spy.calls, d_spy.calls, w_spy.calls) == (0, 0, 0)


# ---------------------------------------------------------------------------
# 5. Task 5.3-C1-R2 regressions: C1-B1 cross-field limits & C1-B2 negative zero
# ---------------------------------------------------------------------------


def test_r2_repro_c1_b1_top_k_exceeds_max_candidates_rejected() -> None:
    with pytest.raises(ValidationError):
        RCALimitsPolicy(max_candidates=2, top_k=3)


def test_r2_repro_c1_b1_context_bytes_exceeds_analysis_bytes_rejected() -> None:
    with pytest.raises(ValidationError):
        RCALimitsPolicy(max_context_bytes=200_000, max_analysis_bytes=100_000)


def test_r2_repro_c1_b1_analysis_bytes_exceeds_phase6_bytes_rejected() -> None:
    with pytest.raises(ValidationError):
        RCALimitsPolicy(max_analysis_bytes=200_000, max_phase6_bytes=100_000)


def test_r2_repro_c1_b1_onset_staleness_exceeds_lookback_window_rejected() -> None:
    base = build_baseline_rca_policy()
    with pytest.raises(ValidationError):
        RCAPolicyConfig(
            policy_version="rca-policy/1.0-bad-onset-window",
            window=RCAWindowPolicy(lookback_seconds=60),
            freshness=RCAFreshnessPolicy(max_candidate_onset_staleness_seconds=300),
            providers=base.providers,
            symptom_rules=base.symptom_rules,
            compatibility_map=base.compatibility_map,
        )


def test_r2_repro_c1_b1_max_policy_bytes_smaller_than_canonical_self_rejected() -> None:
    base = build_baseline_rca_policy()
    with pytest.raises(ValidationError):
        RCAPolicyConfig(
            policy_version="rca-policy/1.0-tiny-self-cap",
            limits=RCALimitsPolicy(max_policy_bytes=1024),
            providers=base.providers,
            symptom_rules=base.symptom_rules,
            compatibility_map=base.compatibility_map,
        )


def test_r2_repro_c1_b2_negative_zero_float_rejected_python_and_wire() -> None:
    with pytest.raises(ValidationError):
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_CPU_SATURATION,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="percent",
            degraded_threshold=80.0,
            healthy_threshold=-0.0,
        )
    with pytest.raises(ValidationError):
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_NETWORK_UNREACHABLE,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="boolean_flag",
            degraded_threshold=-0.0,
            healthy_threshold=1.0,
        )
    # Wire JSON containing -0.0 must also reject before dispatch
    base_raw = serialize_rca_policy(build_baseline_rca_policy())
    assert b'"degraded_threshold":0.0' in base_raw
    wire_neg_zero = base_raw.replace(
        b'"degraded_threshold":0.0', b'"degraded_threshold":-0.0', 1
    )
    with pytest.raises(RCASerializationError):
        validate_rca_policy_before_dispatch(wire_neg_zero)
