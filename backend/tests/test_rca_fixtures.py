"""Task 5.3-F1 verification suite: frozen fixtures, leakage groups, retained Phase 4
outcomes, pinned topologies/sources, Section 15 coverage, independent oracles, and
deferred runtime failure stage assignments.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from collections import defaultdict, deque
from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.rca.config import CauseCategory, RCAProviderId, SymptomCategory
from app.rca.errors import RCAContractError
from app.rca.fixtures import (
    CANONICAL_SCENARIO_IDS,
    PARTITION_SEEDS,
    ROOT_EVALUATION_SEED,
    IndependentExpectedOracle,
    PinnedTopologyRecord,
    QualificationControlCase,
    RCARuntimeCase,
    RCASplitManifest,
    RuntimeObservation,
    RuntimeProviderState,
    SplitEntry,
    SplitPartitionRecord,
    compute_realization_signature,
    derive_case_seed,
    load_and_verify_f1_manifests,
    load_and_verify_phase5_evaluation_bundle,
    verify_source_identities,
)
from app.rca.models import AnalysisStatus, DispositionReason
from app.simulator.scenarios.catalogue import INITIAL_SCENARIOS

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKSPACE_ROOT = REPO_ROOT.parent


def _count_downstream_simple_paths(
    edges: list[tuple[str, str]], start: str, max_hops: int = 3
) -> int:
    adj: dict[str, list[str]] = defaultdict(list)
    for u, v in edges:
        adj[u].append(v)
    count = 0
    stack: list[tuple[str, tuple[str, ...]]] = [(start, (start,))]
    while stack:
        node, path = stack.pop()
        if len(path) - 1 >= max_hops:
            continue
        for nxt in adj.get(node, ()):
            if nxt in path:
                continue
            count += 1
            stack.append((nxt, (*path, nxt)))
    return count


def _has_directed_cycle(edges: list[tuple[str, str]]) -> bool:
    adj: dict[str, list[str]] = defaultdict(list)
    nodes: set[str] = set()
    for u, v in edges:
        adj[u].append(v)
        nodes.add(u)
        nodes.add(v)
    color: dict[str, int] = {n: 0 for n in nodes}

    def _dfs(u: str) -> bool:
        color[u] = 1
        for v in adj.get(u, ()):
            if color[v] == 1 or (color[v] == 0 and _dfs(v)):
                return True
        color[u] = 2
        return False

    return any(color[n] == 0 and _dfs(n) for n in nodes)


def test_f1_eight_canonical_scenarios_mapped_verbatim_across_partitions() -> None:
    expected_ids = (
        "cpu-saturation",
        "memory-exhaustion",
        "connection-exhaustion",
        "dependency-latency",
        "dependency-failure",
        "error-rate-spike",
        "traffic-surge",
        "bad-deployment-config",
    )
    assert CANONICAL_SCENARIO_IDS == expected_ids
    assert tuple(s.scenario_id for s in INITIAL_SCENARIOS) == expected_ids

    _, _, _, tr_map, _ = load_and_verify_phase5_evaluation_bundle(REPO_ROOT)
    cat_strings = {s.scenario_id: s.expected_root_cause for s in INITIAL_SCENARIOS}

    for part_name in (
        "development",
        "calibration",
        "heldout_eval_isolated",
        "heldout_eval_upstream_phase4",
    ):
        found = {
            c.scenario_family: c.expected_root_cause_catalogue_text
            for c in tr_map[part_name].cases
            if c.expected_root_cause_catalogue_text is not None
        }
        assert found == cat_strings


def test_f1_section15_complete_coverage_and_stage_assignment() -> None:
    _, manifest, _, _, qual = load_and_verify_phase5_evaluation_bundle(REPO_ROOT)
    _, _, s15, _ = load_and_verify_f1_manifests(REPO_ROOT)

    by_group: dict[str, set[str]] = defaultdict(set)
    for ctrl in s15.controls:
        by_group[ctrl.group].add(ctrl.label)

    assert by_group["canonical_scenario"] == set(CANONICAL_SCENARIO_IDS)
    assert by_group["graph_control"] == {
        "cycle",
        "disconnected_service",
        "absent_service",
        "wrong_direction",
        "stale_snapshot",
        "mismatched_snapshot",
        "nonmember_dependency_cause",
        "equal_distance_candidates",
        "path_and_candidate_truncation",
    }
    assert by_group["evidence_control"] == {
        "no_metrics_or_logs",
        "known_empty_vs_unavailable",
        "reordered_timestamps",
        "simultaneous_onset",
        "late_arrival",
        "misleading_deployment_coincidence",
        "duplicate_logs",
        "strong_counterevidence",
    }
    assert by_group["outcome_control"] == {
        "multiple_independent_faults",
        "ambiguous_alternatives",
        "no_root_cause_supported",
        "incomplete_or_unknown_truth",
        "pure_incident_inputs",
        "actual_misgrouped_upstream_incidents",
    }
    assert by_group["failure_control"] == {
        "wrong_tenant_env_revision",
        "corrupted_fingerprint_or_reference",
        "oversized_payload",
        "deadline_or_cancellation_overrun",
        "provider_outage",
        "database_conflict",
        "crash_and_replay",
        "sink_failure",
    }
    assert by_group["truth_boundary_control"] == {
        "truth_key_leakage",
        "simulator_control_marker",
        "secret_and_traceback_redaction",
    }

    # Every runtime failure and TB1 control is explicitly deferred, never marked passed
    for ctrl in s15.controls:
        if ctrl.group in ("failure_control", "truth_boundary_control"):
            assert ctrl.f1_status == "ASSIGNED_TO_LATER_STAGE_NOT_EXECUTED"
            assert "5.3-F1" not in ctrl.owning_stages
    for q in qual.controls:
        assert q.execution_status == "ASSIGNED_TO_OWNING_STAGE_NOT_EXECUTED"
        assert q.runtime_execution_deferred is True
        assert "5.3-F1" not in q.owning_stage
    assert len(s15.controls) == 42

    # Attempting to prematurely mark a qualification failure test passed rejects
    sample_q = qual.controls[0].model_dump()
    with pytest.raises(ValidationError):
        QualificationControlCase(**{**sample_q, "execution_status": "PASSED"})
    with pytest.raises(ValidationError):
        QualificationControlCase(**{**sample_q, "runtime_execution_deferred": False})

    # All mapped case IDs exist in the frozen 80-case manifest
    manifest_ids = {e.case_id for p in manifest.partitions for e in p.entries}
    assert len(manifest_ids) == 80
    for ctrl in s15.controls:
        assert set(ctrl.mapped_case_ids) <= manifest_ids


def test_f1_leakage_group_disjointness_co_location_and_anti_seed_clone(
    tmp_path: Path,
) -> None:
    _, manifest, rt_map, _, _ = load_and_verify_phase5_evaluation_bundle(REPO_ROOT)

    assert manifest.root_seed == ROOT_EVALUATION_SEED == 42
    lg_to_parts: dict[str, set[str]] = defaultdict(set)
    lg_to_cases: dict[str, set[str]] = defaultdict(set)

    for part in manifest.partitions:
        assert part.partition_seed == PARTITION_SEEDS[part.partition_id]
        for entry in part.entries:
            assert entry.leakage_group_id is not None
            assert entry.case_seed == derive_case_seed(part.partition_id, entry.case_id)
            lg_to_parts[entry.leakage_group_id].add(part.partition_id)
            lg_to_cases[entry.leakage_group_id].add(entry.case_id)

    # Strict cross-partition disjointness of every leakage group
    for lg, parts in lg_to_parts.items():
        assert len(parts) == 1, f"Leakage group {lg} spans multiple partitions: {parts}"

    # Verify related replays/variants stay together inside the same partition
    assert lg_to_cases["lg-dev-error-rate-spike-01"] == {"RCA-DEV-06", "RCA-DEV-14"}
    assert lg_to_cases["lg-dev-dependency-latency-01"] == {"RCA-DEV-04", "RCA-DEV-16"}
    assert lg_to_cases["lg-eval-iso-error-rate-spike-01"] == {
        "RCA-EVAL-ISO-06",
        "RCA-EVAL-ISO-17",
        "RCA-EVAL-ISO-21",
    }
    assert lg_to_cases["lg-eval-iso-dependency-latency-01"] == {
        "RCA-EVAL-ISO-04",
        "RCA-EVAL-ISO-18",
    }
    assert lg_to_cases["lg-eval-iso-dependency-failure-01"] == {
        "RCA-EVAL-ISO-05",
        "RCA-EVAL-ISO-19",
    }
    assert lg_to_cases["lg-eval-up-phase4-controlled-latency"] == {
        "RCA-EVAL-UP-09",
        "RCA-EVAL-UP-10",
        "RCA-EVAL-UP-11",
        "RCA-EVAL-UP-12",
    }

    # Negative test: cross-partition leakage_group_id overlap rejects even when fault_instance_id differs
    parts = list(manifest.partitions)
    dev_part = next(p for p in parts if p.partition_id == "development")
    iso_part = next(p for p in parts if p.partition_id == "heldout_eval_isolated")
    leaked_iso_entries = (
        SplitEntry(
            case_id=iso_part.entries[0].case_id,
            fault_instance_id=iso_part.entries[0].fault_instance_id,
            leakage_group_id=dev_part.entries[0].leakage_group_id,
            variant_kind="primary",
            case_seed=iso_part.entries[0].case_seed,
        ),
        *iso_part.entries[1:],
    )
    bad_iso = SplitPartitionRecord(
        **{**iso_part.model_dump(), "entries": leaked_iso_entries}
    )
    rebuilt = [
        bad_iso if p.partition_id == "heldout_eval_isolated" else p for p in parts
    ]
    with pytest.raises(ValidationError, match="leakage_group_id"):
        RCASplitManifest(partitions=tuple(rebuilt))

    # Anti-seed-clone check: changing only seed or adding a uniform time shift keeps
    # realization_signature identical, and no two pure-incident partitions share one.
    sigs_by_part: dict[str, set[str]] = {}
    for pname in ("development", "calibration", "heldout_eval_isolated"):
        sigs_by_part[pname] = {
            compute_realization_signature(c) for c in rt_map[pname].cases
        }
    assert not (sigs_by_part["development"] & sigs_by_part["calibration"])
    assert not (sigs_by_part["development"] & sigs_by_part["heldout_eval_isolated"])
    assert not (sigs_by_part["calibration"] & sigs_by_part["heldout_eval_isolated"])

    # Prove uniform time shift + different seed produces identical realization_signature
    dev_01 = rt_map["development"].cases[0]
    shifted_clone = RCARuntimeCase(
        **{
            **dev_01.model_dump(),
            "case_id": "RCA-SHIFTED-CLONE",
            "partition": "heldout_eval_isolated",
            "incident_started_offset_seconds": dev_01.incident_started_offset_seconds
            + 120,
            "incident_last_seen_offset_seconds": dev_01.incident_last_seen_offset_seconds
            + 120,
            "observations": tuple(
                RuntimeObservation(
                    **{**o.model_dump(), "offset_seconds": o.offset_seconds + 120}
                )
                for o in dev_01.observations
            ),
            "providers": tuple(
                RuntimeProviderState(
                    **{
                        **p.model_dump(),
                        "watermark_offset_seconds": (
                            p.watermark_offset_seconds + 120
                            if p.watermark_offset_seconds is not None
                            else None
                        ),
                    }
                )
                for p in dev_01.providers
            ),
        }
    )
    assert compute_realization_signature(
        shifted_clone
    ) == compute_realization_signature(dev_01)

    # End-to-end negative check: planting a shifted clone into heldout_eval_isolated fails loader
    fake_repo = tmp_path / "repo_clone_check"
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
    assert load_and_verify_phase5_evaluation_bundle(fake_repo)[0].root_seed == 42

    # Replace RCA-EVAL-ISO-01 runtime case with a +120s time-shifted clone of RCA-DEV-01
    iso_rt_path = fake_repo / "research/datasets/phase5_rca/runtime_eval_isolated.json"
    iso_rt_obj = json.loads(iso_rt_path.read_text("utf-8"))
    clone_dict = shifted_clone.model_dump(mode="json")
    clone_dict["case_id"] = "RCA-EVAL-ISO-01"
    iso_rt_obj["cases"][0] = clone_dict
    new_iso_bytes = json.dumps(
        iso_rt_obj, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    iso_rt_path.write_bytes(new_iso_bytes)

    splits_path = fake_repo / "research/datasets/phase5_rca/splits_manifest.json"
    splits_obj = json.loads(splits_path.read_text("utf-8"))
    for part_obj in splits_obj["partitions"]:
        if part_obj["partition_id"] == "heldout_eval_isolated":
            part_obj["runtime_file"]["bytes"] = len(new_iso_bytes)
            part_obj["runtime_file"]["sha256"] = hashlib.sha256(
                new_iso_bytes
            ).hexdigest()
    new_splits_bytes = json.dumps(
        splits_obj, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    splits_path.write_bytes(new_splits_bytes)

    cfg_path = fake_repo / "research/configs/phase5_rca_evaluation.json"
    cfg_obj = json.loads(cfg_path.read_text("utf-8"))
    cfg_obj["splits_manifest"]["bytes"] = len(new_splits_bytes)
    cfg_obj["splits_manifest"]["sha256"] = hashlib.sha256(new_splits_bytes).hexdigest()
    cfg_path.write_bytes(
        json.dumps(cfg_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    with pytest.raises(RCAContractError, match="seed/shift-only clone"):
        load_and_verify_phase5_evaluation_bundle(fake_repo)


def test_f1_retained_phase4_grouping_outcomes_no_oracle_substitution() -> None:
    _, _, rt_map, tr_map, _ = load_and_verify_phase5_evaluation_bundle(REPO_ROOT)
    _, p4_outcomes, _, _ = load_and_verify_f1_manifests(REPO_ROOT)

    assert len(p4_outcomes.outcomes) == 16
    up_rt = {c.case_id: c for c in rt_map["heldout_eval_upstream_phase4"].cases}
    up_tr = {c.case_id: c for c in tr_map["heldout_eval_upstream_phase4"].cases}

    # Verify concrete retained Phase 4 grouping error modes (zero oracle substitution)
    # case-001: 5 singleton incidents (false_split)
    c1 = up_rt["RCA-EVAL-UP-01"]
    assert c1.upstream_grouping_outcome is not None
    assert c1.upstream_grouping_outcome.grouping_outcome_kind == "false_split"
    assert c1.upstream_grouping_outcome.emitted_incident_count == 5
    assert all(
        len(i.affected_services) == 1 for i in c1.upstream_grouping_outcome.incidents
    )

    # case-002: exact singleton match
    c2 = up_rt["RCA-EVAL-UP-02"]
    assert c2.upstream_grouping_outcome is not None
    assert c2.upstream_grouping_outcome.grouping_outcome_kind == "exact_match"
    assert c2.upstream_grouping_outcome.emitted_incident_count == 1
    assert c2.member_services == ("notification-service",)

    # case-009 & case-010: false_merge_and_split (2 signals merged per service)
    for cid in ("RCA-EVAL-UP-09", "RCA-EVAL-UP-10"):
        case = up_rt[cid]
        assert case.upstream_grouping_outcome is not None
        assert (
            case.upstream_grouping_outcome.grouping_outcome_kind
            == "false_merge_and_split"
        )
        assert case.upstream_grouping_outcome.emitted_incident_count == 2
        assert all(
            i.signal_count == 2 for i in case.upstream_grouping_outcome.incidents
        )

    # case-012: missed_incident (0 emitted incidents)
    c12 = up_rt["RCA-EVAL-UP-12"]
    assert c12.upstream_grouping_outcome is not None
    assert c12.upstream_grouping_outcome.grouping_outcome_kind == "missed_incident"
    assert c12.upstream_grouping_outcome.emitted_incident_count == 0
    assert c12.member_services == ()

    # case-014: false_alarm_background (2 false-alarm incidents, empty truth)
    c14 = up_rt["RCA-EVAL-UP-14"]
    assert c14.upstream_grouping_outcome is not None
    assert (
        c14.upstream_grouping_outcome.grouping_outcome_kind == "false_alarm_background"
    )
    assert c14.upstream_grouping_outcome.emitted_incident_count == 2
    assert up_tr["RCA-EVAL-UP-14"].truth_cause_set_kind == "empty_no_root_cause"

    # case-015: CONTEXT_UNAVAILABLE (0 emitted incidents)
    c15 = up_rt["RCA-EVAL-UP-15"]
    assert c15.upstream_grouping_outcome is not None
    assert c15.upstream_grouping_outcome.terminal_status == "CONTEXT_UNAVAILABLE"
    assert c15.upstream_grouping_outcome.emitted_incident_count == 0
    assert c15.member_services == ()

    # case-016: exact_empty
    c16 = up_rt["RCA-EVAL-UP-16"]
    assert c16.upstream_grouping_outcome is not None
    assert c16.upstream_grouping_outcome.grouping_outcome_kind == "exact_empty"
    assert c16.upstream_grouping_outcome.emitted_incident_count == 0
    assert c16.member_services == ()

    # Negative test: forging member_services different from retained Phase 4 union rejects
    with pytest.raises(ValidationError, match="exact union"):
        RCARuntimeCase(**{**c1.model_dump(), "member_services": ("order-service",)})


def test_f1_pinned_topologies_and_source_identities() -> None:
    topos, _, _, _ = load_and_verify_f1_manifests(REPO_ROOT)
    by_key = {t.topology_key: t for t in topos.topologies}

    assert by_key["canonical"].snapshot_fingerprint == (
        "2d9f8e9a54a8d1ce103de39be842b4fcfa8e36b32b41f4f0d7abc1820d6779dd"
    )
    assert by_key["stale-canonical"].snapshot_fingerprint == (
        by_key["canonical"].snapshot_fingerprint
    )
    assert by_key["disconnected"].snapshot_fingerprint == (
        "36cd8c3b8ee824155f334b8dab2411a54ac769eb3110757ea72a9e819c2e7a24"
    )
    assert by_key["disconnected"].is_disconnected is True

    # Verify cyclic topology genuinely contains a directed cycle
    cyclic_edges = [
        (str(e.upstream_service_id), str(e.downstream_service_id))
        for e in by_key["cyclic"].edges
    ]
    assert _has_directed_cycle(cyclic_edges) is True

    # Verify wide-65-node genuinely breaches BOTH max_candidates=64 and max_topology_paths=128
    wide = by_key["wide-65-node"]
    assert wide.node_count == 65 > 64
    order_id = str(next(n.service_id for n in wide.nodes if n.name == "order-service"))
    wide_edges = [
        (str(e.upstream_service_id), str(e.downstream_service_id)) for e in wide.edges
    ]
    # BFS reachability from order-service within 3 hops
    visited = {order_id}
    q: deque[tuple[str, int]] = deque([(order_id, 0)])
    adj: dict[str, list[str]] = defaultdict(list)
    for u, v in wide_edges:
        adj[u].append(v)
    while q:
        curr, d = q.popleft()
        if d >= 3:
            continue
        for nxt in adj[curr]:
            if nxt not in visited:
                visited.add(nxt)
                q.append((nxt, d + 1))
    assert len(visited) == 65 > 64
    assert _count_downstream_simple_paths(wide_edges, order_id, max_hops=3) == 196 > 128

    # Verify all repo source identities (always present in repo and CI)
    repo_sources = verify_source_identities(
        REPO_ROOT, workspace_root=WORKSPACE_ROOT, include_workspace_sources=False
    )
    assert len([s for s in repo_sources.sources if s.scope == "repo"]) == 8

    # Verify workspace Phase 4 official outcomes when present in local workspace
    raw_p4 = WORKSPACE_ROOT / "outputs/Task_4.11-V1-official-package/raw_outcomes.json"
    if raw_p4.is_file():
        all_sources = verify_source_identities(
            REPO_ROOT, workspace_root=WORKSPACE_ROOT, include_workspace_sources=True
        )
        assert len(all_sources.sources) == 10

    # Negative check: tampering a topology snapshot_fingerprint rejects immediately
    with pytest.raises(ValidationError, match="snapshot_fingerprint mismatch"):
        PinnedTopologyRecord(
            **{
                **by_key["canonical"].model_dump(),
                "snapshot_fingerprint": "0" * 64,
            }
        )


def test_f1_independent_pre_algorithm_oracles_and_no_algorithm_generation() -> None:
    # Structural proof that expected outcomes could not have been generated by RCA algorithms
    rca_dir = REPO_ROOT / "backend/app/rca"
    for future_module in (
        "context.py",
        "candidates.py",
        "scoring.py",
        "ranking.py",
        "explanation.py",
        "engine.py",
    ):
        assert not (
            rca_dir / future_module
        ).exists(), (
            f"Unexpected future RCA algorithm module present in F1: {future_module}"
        )

    _, _, rt_map, tr_map, _ = load_and_verify_phase5_evaluation_bundle(REPO_ROOT)

    # Verify repaired mathematical oracles on critical cases
    tr_dev = {c.case_id: c for c in tr_map["development"].cases}
    tr_cal = {c.case_id: c for c in tr_map["calibration"].cases}
    tr_iso = {c.case_id: c for c in tr_map["heldout_eval_isolated"].cases}

    # Traffic surge cases now have margin >= 10 -> COMPLETE
    assert tr_dev["RCA-DEV-07"].expected_oracle_baseline is not None
    assert tr_dev[
        "RCA-DEV-07"
    ].expected_oracle_baseline.expected_rank1_score == Decimal("85.00")
    assert tr_dev[
        "RCA-DEV-07"
    ].expected_oracle_baseline.expected_runner_up_score == Decimal("60.00")

    # RCA-CAL-10 genuinely falls below 60 (45.00 -> BELOW_THRESHOLD)
    cal10 = tr_cal["RCA-CAL-10"].expected_oracle_baseline
    assert cal10 is not None
    assert cal10.expected_rank1_score == Decimal("45.00")
    assert cal10.expected_status == AnalysisStatus.INSUFFICIENT_CONTEXT
    assert cal10.expected_reason == DispositionReason.BELOW_THRESHOLD

    # RCA-CAL-12 & RCA-EVAL-ISO-23 genuinely tie at 85.00 -> AMBIGUOUS
    for tr_case in (tr_cal["RCA-CAL-12"], tr_iso["RCA-EVAL-ISO-23"]):
        ob = tr_case.expected_oracle_baseline
        assert ob is not None
        assert ob.expected_rank1_score == Decimal("85.00")
        assert ob.expected_runner_up_score == Decimal("85.00")
        assert ob.expected_status == AnalysisStatus.AMBIGUOUS
        assert ob.expected_reason == DispositionReason.TIE_OR_MARGIN

    # Every COMPLETE-expected case has fresh provider watermarks (lag <= 60s)
    for pname, rt_ds in rt_map.items():
        tr_by_id = {c.case_id: c for c in tr_map[pname].cases}
        for rt_case in rt_ds.cases:
            tr_case = tr_by_id[rt_case.case_id]
            if (
                tr_case.expected_status_baseline == AnalysisStatus.COMPLETE
                or tr_case.expected_status_with_changes == AnalysisStatus.COMPLETE
            ):
                for prov in rt_case.providers:
                    if prov.provider != RCAProviderId.TOPOLOGY:
                        assert prov.watermark_offset_seconds is not None
                        assert (
                            rt_case.incident_last_seen_offset_seconds
                            - prov.watermark_offset_seconds
                            <= 60
                        )

    # Negative oracle math checks: wrong score or margin < 10 on COMPLETE rejects
    with pytest.raises(ValidationError, match="exact C06 formula"):
        IndependentExpectedOracle(
            expected_status=AnalysisStatus.COMPLETE,
            expected_reason=None,
            expected_rank1_service="order-service",
            expected_rank1_cause=CauseCategory.CPU_SATURATION,
            expected_rank1_temporal=(1, 2),
            expected_rank1_graph=(1, 1),
            expected_rank1_symptom=(1, 1),
            expected_rank1_contradiction=(0, 1),
            expected_rank1_score=Decimal("85.00"),  # exact is 80.00!
            expected_runner_up_score=None,
            derivation_note="Tampered score must reject",
        )
    with pytest.raises(ValidationError, match="margin >= 10.00"):
        IndependentExpectedOracle(
            expected_status=AnalysisStatus.COMPLETE,
            expected_reason=None,
            expected_rank1_service="api-gateway",
            expected_rank1_cause=CauseCategory.TRAFFIC_SURGE,
            expected_rank1_temporal=(1, 1),
            expected_rank1_graph=(1, 2),
            expected_rank1_symptom=(1, 1),
            expected_rank1_contradiction=(0, 1),
            expected_rank1_score=Decimal("85.00"),
            expected_runner_up_score=Decimal("80.00"),  # margin 5 < 10!
            derivation_note="Insufficient margin for COMPLETE must reject",
        )
    # Negative zero float rejected in RuntimeObservation
    with pytest.raises(ValidationError, match="Negative zero"):
        RuntimeObservation(
            observation_token="obs-neg-zero",
            service_name="order-service",
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            category=SymptomCategory.METRIC_NETWORK_UNREACHABLE,
            offset_seconds=10,
            observed_value=-0.0,
            unit="boolean_flag",
            missing_reason=None,
            redacted=False,
        )
