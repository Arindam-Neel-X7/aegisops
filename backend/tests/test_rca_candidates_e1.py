"""Exact reconciliation of the 33 approved A1-R2 qualification fixtures.

Runtime input recipes are separate from the byte-preserved expected-result oracle.
Neither truth sidecars nor candidate/scoring outputs construct generator inputs.
"""

from __future__ import annotations

import json
import os
import re
from copy import deepcopy
from collections import deque
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_DNS, UUID, uuid5

import pytest

import test_rca_candidates as base
from app.rca.candidates import (
    RCACandidateGenerationError,
    generate_candidates,
    serialize_candidate_generation_result,
    validate_candidate_generation_binding,
)

FIXTURES = Path(__file__).parent / "fixtures"
INPUTS = json.loads(
    (FIXTURES / "rca_candidate_generation_inputs.json").read_text("utf-8")
)["cases"]
ORACLES = {
    f["fixture_id"]: f
    for f in json.loads(
        (FIXTURES / "rca_candidate_generation_expectations.json").read_text("utf-8")
    )["fixtures"]
}
NS = uuid5(NAMESPACE_DNS, "aegisops.rca.candidate-qualification/v1")
TEMPLATES = {
    "ASSUMP_NONMEMBER_DEPENDENCY": "Candidate is a nonmember downstream dependency; causal attribution requires corroborating evidence scoring.",
    "ASSUMP_TOPOLOGY_ONLY": "No compatible operational symptom observed for this incident; topology-only member fallback candidate.",
    "ASSUMP_UNCLASSIFIED_SYMPTOMS": "Only unclassified operational symptoms observed; specific cause category remains undetermined.",
    "ASSUMP_COUNTEREVIDENCE_ONLY": "Only healthy counterevidence was observed without a compatible symptom for any specific cause.",
    "ASSUMP_REDACTED_OR_UNAVAILABLE": "Redacted or unavailable evidence was excluded from direct operational support.",
    "ASSUMP_TOPOLOGY_STALE": "Pinned topology snapshot was stale or unavailable; candidate cannot establish a complete conclusion.",
    "ASSUMP_PARTIAL_PROVIDER_COVERAGE": "One or more enabled telemetry providers were unavailable; supporting or contradictory evidence may be missing.",
    "ASSUMP_TRUNCATED_UNIVERSE": "Candidate service traversal or path enumeration was truncated by policy bounds; candidate set may be incomplete.",
}


def _snapshot(case: dict[str, Any]) -> Any:
    synthetic = case.get("synthetic_topology")
    if not synthetic:
        return base._load_frozen_topology(case["topology_key"])
    if "nodes" in synthetic:
        nodes = synthetic["nodes"]
        edges = synthetic["edges"]
    else:
        nodes = {synthetic["root"]["name"]: synthetic["root"]["service_id"]}
        namespace = uuid5(NAMESPACE_DNS, synthetic["deterministic_leaf_namespace"])
        nodes.update(
            {
                f"fan-svc-{i:03d}": str(
                    uuid5(namespace, f"f55-19c:service:fan-svc-{i:03d}")
                )
                for i in range(1, synthetic["node_count"])
            }
        )
        edges = [
            dict(upstream="order-service", downstream=name, dependency_type="sync")
            for name in nodes
            if name != "order-service"
        ]
    return base.TopologySnapshot.create(
        version=base.TopologyVersion(
            topology_id=uuid5(NS, case["fixture_id"]),
            topology_version="e1-qualification/1.0",
        ),
        nodes=[
            base.TopologyServiceNode(
                service_id=UUID(uid), name=name, service_type=base.ServiceType.API
            )
            for name, uid in nodes.items()
        ],
        edges=[
            base.DirectedTopologyEdge(
                upstream_service_id=UUID(nodes[e["upstream"]]),
                downstream_service_id=UUID(nodes[e["downstream"]]),
                dependency_type=base.DependencyType(e["dependency_type"]),
            )
            for e in edges
        ],
    )


async def _inputs(case: dict[str, Any]) -> tuple[Any, Any]:
    snapshot = _snapshot(case)
    variant = case["policy_variant"]
    policy = base.build_ablation_rca_policies().get(
        variant, base.build_baseline_rca_policy()
    )
    if variant == "custom_max_topology_paths_2":
        policy = policy.model_copy(
            update={
                "limits": policy.limits.model_copy(update={"max_topology_paths": 2})
            }
        )
    elif variant == "custom_max_candidates_4_max_hops_2":
        policy = policy.model_copy(
            update={
                "limits": policy.limits.model_copy(update={"max_candidates": 4}),
                "traversal": policy.traversal.model_copy(
                    update={"max_hops": 2, "max_nodes_per_path": 3}
                ),
            }
        )
    started = base._EPOCH + timedelta(seconds=case["incident_started_offset_seconds"])
    last_seen = base._EPOCH + timedelta(
        seconds=case["incident_last_seen_offset_seconds"]
    )
    reference = base.TopologySnapshotReference(
        topology_id=snapshot.version.topology_id,
        topology_version=snapshot.version.topology_version,
        snapshot_fingerprint=snapshot.snapshot_fingerprint,
        captured_at=base._EPOCH
        + timedelta(seconds=case["topology_captured_offset_seconds"]),
        provider="canonical",
    )
    members = tuple(case["members"])
    signals = tuple(
        base.IncidentSignalReference(
            signal_id=uuid5(NS, f"{case['fixture_id']}:{name}"),
            semantic_fingerprint=f"{i:064x}",
            tenant_id=base._TENANT,
            environment="production",
            service=name,
            event_time=started,
            severity=base.EventSeverity.ERROR,
            anomaly_score=0.9,
        )
        for i, name in enumerate(members)
    )
    incident = base.IncidentAggregate.create(
        incident_id=uuid5(NS, case["fixture_id"]),
        incident_number="INC-2026-E1",
        tenant_id=base._TENANT,
        environment="production",
        revision=1,
        status=base.IncidentStatus.OPEN,
        correlation_state=base.CorrelationWindowState.FINALIZED,
        severity=base.EventSeverity.ERROR,
        severity_policy_version="max-member-severity/v1",
        primary_service=members[0],
        affected_services=members,
        signal_references=signals,
        correlation_evidence=(),
        started_at=started,
        last_seen_at=last_seen,
        created_at=started,
        updated_at=last_seen,
        topology_snapshot=reference,
    )
    blast_policy = base.BlastRadiusPolicy(max_hops=case["blast_max_hops"])
    handoff = base.build_phase5_handoff(
        incident=incident,
        snapshot=snapshot,
        expected_topology=reference,
        policy=blast_policy,
        as_of=max(last_seen, reference.captured_at),
    )
    execution = base.ExecutionPins(
        policy_version=policy.policy_version,
        policy_fingerprint=base.compute_policy_fingerprint(policy),
        algorithm_version="rca-baseline/1.0",
        executed_source_bundle_sha256="a" * 64,
        code_revision="133308f28a06f062638bbb539a106cfa1541a7e8",
    )
    request = base.RCAContextAdmissionRequest(
        raw_handoff=base.serialize_phase5_handoff(handoff),
        expected_tenant_id=base._TENANT,
        expected_environment="production",
        expected_incident_id=incident.incident_id,
        expected_revision=1,
        expected_revision_fingerprint=incident.revision_fingerprint,
        expected_handoff_fingerprint=handoff.handoff_fingerprint,
        expected_topology=reference,
        expected_blast_policy=blast_policy,
        execution=execution,
        policy=policy,
    )
    admitted = (
        await base.admit_rca_handoff_and_graph(
            request=request,
            topology_source=base.PinnedTopologySource(snapshot=snapshot),
        )
    ).admitted
    ids = {n.name: n.service_id for n in snapshot.nodes}
    enabled = {p.provider.value for p in policy.providers if p.enabled}
    evidence = []
    for o in case["observations"]:
        if o["provider"] not in enabled:
            continue  # The baseline projection never queries a disabled provider.
        evidence.append(
            base._make_evidence(
                key=case["fixture_id"] + o["observation_token"],
                service_id=ids.get(o["service_name"], uuid5(NS, o["service_name"])),
                category=o["category"],
                source=o["source"],
                provider=o["provider"],
                observed_value=o["observed_value"],
                unit=o["unit"],
                missing_reason=base.MissingReason(o["missing_reason"])
                if o["missing_reason"]
                else None,
                redacted=o["redacted"],
                start_at=base._EPOCH + timedelta(seconds=o["offset_seconds"]),
                end_at=base._EPOCH + timedelta(seconds=o["offset_seconds"]),
            )
        )
    state = {p["provider"]: p for p in case["providers"]}
    coverage = [admitted.topology_coverage]
    for provider in sorted(enabled - {"topology"}):
        p = state.get(provider, dict(available=True, reason=None, truncated=False))
        coverage.append(
            base.ProviderCoverage(
                provider=provider,
                available=p["available"],
                reason=base.MissingReason(p["reason"]) if p["reason"] else None,
                truncated=p["truncated"],
            )
        )
    provisional = base.RCAContextSnapshot.model_construct(
        source=admitted.rca_input.source,
        evidence=tuple(sorted(evidence, key=lambda e: str(e.evidence_id))),
        providers=tuple(sorted(coverage, key=lambda p: p.provider)),
        context_fingerprint="0" * 64,
    )
    context = base.RCAContextSnapshot(
        **{
            **provisional.__dict__,
            "context_fingerprint": base.compute_context_fingerprint(provisional),
        }
    )
    return admitted, context


def _depths(admitted: Any) -> dict[str, int]:
    """Independent unbounded-small-fixture BFS for checking declared boundary depths."""
    nodes = {n.service_id: n for n in admitted.topology_snapshot.nodes}
    found = {
        sid: 0
        for sid in admitted.rca_input.source.member_service_ids
        if nodes[sid].service_type.value != "external"
    }
    queue = deque(found)
    while queue:
        u = queue.popleft()
        if found[u] == admitted.policy.traversal.max_hops:
            continue
        for e in admitted.topology_snapshot.edges:
            v = e.downstream_service_id
            if (
                e.upstream_service_id == u
                and v not in found
                and nodes[v].service_type.value != "external"
            ):
                found[v] = found[u] + 1
                queue.append(v)
    return {str(k): v for k, v in found.items()}


def _compare(
    expected: dict[str, Any],
    result: Any,
    admitted: Any,
    permutation: bool | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    diffs: list[dict[str, Any]] = []
    checked: list[str] = []

    def same(pointer: str, actual: Any, wanted: Any) -> None:
        checked.append(pointer)
        if json.dumps(actual, sort_keys=True) != json.dumps(wanted, sort_keys=True):
            diffs.append(dict(pointer=pointer, expected=wanted, actual=actual))

    names = {str(m.service_id): m.service_name for m in admitted.service_name_to_id}
    reverse_templates = {v: k for k, v in TEMPLATES.items()}
    actual_candidates = []
    for c in result.candidates:
        actual_candidates.append(
            dict(
                service_name=names[str(c.service_id)],
                service_id=str(c.service_id),
                category=c.category,
                candidate_id=str(c.candidate_id),
                origin=c.origin,
                supporting_evidence_count=len(c.supporting_evidence),
                contradictory_evidence_count=len(c.contradictory_evidence),
                topology_paths=[
                    dict(
                        node_names=[names[str(n)] for n in p.nodes],
                        nodes=[str(n) for n in p.nodes],
                        edge_types=[e.value for e in p.edge_types],
                        direction=p.direction,
                    )
                    for p in c.topology_paths
                ],
                expected_assumption_keys=sorted(
                    reverse_templates.get(t, "UNDECLARED_TEMPLATE:" + t)
                    for t in c.unresolved_assumptions
                ),
            )
        )
    same(
        "/expected_candidates_canonical_order",
        actual_candidates,
        expected["expected_candidates_canonical_order"],
    )
    values = dict(
        expected_truncated=result.truncated,
        expected_truncation_reasons=[r.value for r in result.truncation_reasons],
        expected_ledger_complete=result.ledger.ledger_complete,
        expected_unexplored_frontier_present=result.ledger.unexplored_frontier_present,
        expected_topology_available=result.topology_available,
        expected_retained_reachable_service_count=result.ledger.retained_reachable_service_count,
        expected_ledger_excluded_len=len(result.ledger.excluded),
        expected_ledger_excluded_omitted_count=result.ledger.excluded_entries_omitted_count,
        expected_excluded_counts_by_reason=[
            r.model_dump(mode="json") for r in result.ledger.excluded_counts_by_reason
        ],
        expected_permutation_byte_identical=permutation,
    )
    for key in expected:
        if key in values:
            same("/" + key, values[key], expected[key])
    exclusions = [e.model_dump(mode="json") for e in result.ledger.excluded]
    for i, row in enumerate(expected.get("expected_key_exclusions", [])):
        matches = [e for e in exclusions if all(e.get(k) == v for k, v in row.items())]
        same(f"/expected_key_exclusions/{i}", bool(matches), True)
    depths = _depths(admitted)
    retained = {str(c.service_id) for c in result.candidates} | {
        e["service_id"] for e in exclusions if e["priority"] == 3
    }
    ordered = sorted(depths, key=lambda sid: (depths[sid], sid))
    for key, wanted in expected.items():
        match = re.fullmatch(
            r"expected_(\d+)(?:th|st|nd|rd)_(retained|dropped)_service", key
        )
        if match:
            uid = ordered[int(match[1]) - 1]
            actual = dict(name=names[uid], service_id=uid, depth=depths[uid])
            same("/" + key + "/membership", uid in retained, match[2] == "retained")
            if "reason" in wanted:
                entry = next((e for e in exclusions if e["service_id"] == uid), {})
                actual["reason"] = entry.get("reason")
            same("/" + key, actual, wanted)
    for key, wanted in expected.get("synthetic_topology", {}).items():
        if key.startswith("expected_"):
            uid = wanted["service_id"]
            same("/synthetic_topology/" + key + "/name", names.get(uid), wanted["name"])
            same(
                "/synthetic_topology/" + key + "/membership",
                uid in retained,
                "retained" in key,
            )
    handled = set(values) | {
        "expected_candidates_canonical_order",
        "expected_key_exclusions",
    }
    assert all(
        k in handled
        or re.fullmatch(r"expected_\d+(?:th|st|nd|rd)_(retained|dropped)_service", k)
        for k in expected
        if k.startswith("expected_")
    )
    return diffs, checked


def _record(fid: str, data: dict[str, Any]) -> None:
    root = os.environ.get("RCA_E1_ARTIFACT_DIR")
    if root:
        path = Path(root)
        path.mkdir(parents=True, exist_ok=True)
        (path / (fid + ".json")).write_text(
            json.dumps(data, indent=2) + "\n", encoding="utf-8"
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("case", INPUTS, ids=[c["fixture_id"] for c in INPUTS])
async def test_all_frozen_candidate_expectations(case: dict[str, Any]) -> None:
    admitted, context = await _inputs(case)
    before = (admitted.model_dump_json(), context.model_dump_json())
    fid = case["fixture_id"]
    expected = ORACLES[
        fid
    ]  # Read output oracles only after constructing runtime inputs.
    if "expected_error" in expected:
        errors = []
        bad_policy = admitted.policy.model_copy(
            update={
                "traversal": admitted.policy.traversal.model_copy(
                    update={"candidate_direction": "UPSTREAM"}
                )
            }
        )
        smuggled = base._make_evidence(
            key="e1-smuggled",
            service_id=base.canonical_service_id("order-service"),
            category="change.deployment_config",
            source="METRIC",
            provider="victoriametrics",
            observed_value=1,
            unit="count",
        )
        for bad_admitted, bad_context in (
            (admitted.model_copy(update={"policy": bad_policy}), context),
            (admitted, base._make_context_for_policy(admitted, evidence=(smuggled,))),
        ):
            with pytest.raises(RCACandidateGenerationError) as caught:
                generate_candidates(admitted=bad_admitted, context=bad_context)
            failure = caught.value.failure
            errors.append(
                dict(
                    exception_type=type(caught.value).__name__,
                    failure_stage=failure.stage,
                    failure_code=failure.code.value,
                    recoverable=failure.recoverable,
                )
            )
        _record(
            fid,
            dict(
                checked_fields=[
                    "/expected_error/variant/0",
                    "/expected_error/variant/1",
                ],
                expected=expected["expected_error"],
                actual=errors,
                differences=[]
                if all(e == expected["expected_error"] for e in errors)
                else errors,
            ),
        )
        assert all(e == expected["expected_error"] for e in errors)
        assert before == (admitted.model_dump_json(), context.model_dump_json())
        return
    result = generate_candidates(admitted=admitted, context=context)
    validate_candidate_generation_binding(
        result=result, admitted=admitted, context=context
    )
    permutation = None
    if expected.get("expected_permutation_byte_identical"):
        permuted = context.model_copy(
            update={
                "evidence": tuple(reversed(context.evidence)),
                "providers": tuple(reversed(context.providers)),
            }
        )
        source = admitted.rca_input.source.model_copy(
            update={
                "member_service_ids": tuple(
                    reversed(admitted.rca_input.source.member_service_ids)
                )
            }
        )
        reversed_graph = base.TopologySnapshot.create(
            version=admitted.topology_snapshot.version,
            nodes=list(reversed(admitted.topology_snapshot.nodes)),
            edges=list(reversed(admitted.topology_snapshot.edges)),
        )
        adm = admitted.model_copy(
            update={
                "rca_input": admitted.rca_input.model_copy(update={"source": source}),
                "topology_snapshot": reversed_graph,
            }
        )
        permutation = serialize_candidate_generation_result(
            result
        ) == serialize_candidate_generation_result(
            generate_candidates(admitted=adm, context=permuted)
        )
    differences, checked = _compare(expected, result, admitted, permutation)
    _record(
        fid,
        dict(
            checked_fields=checked,
            admitted=admitted.model_dump(mode="json"),
            context=context.model_dump(mode="json"),
            observed=result.model_dump(mode="json"),
            differences=differences,
            inputs_unchanged=before
            == (admitted.model_dump_json(), context.model_dump_json()),
        ),
    )
    assert before == (admitted.model_dump_json(), context.model_dump_json())
    assert differences == [], json.dumps(differences, indent=2)


def test_runtime_recipes_have_no_output_or_truth_fields() -> None:
    def check(value: Any) -> None:
        if isinstance(value, dict):
            assert not any(
                k.startswith("expected_")
                or k
                in {"ground_truth", "fault_parameters", "fault_type", "injected_fault"}
                for k in value
            )
            for item in value.values():
                check(item)
        elif isinstance(value, list):
            for item in value:
                check(item)

    check(INPUTS)
    assert len(INPUTS) == len(ORACLES) == 33
    assert {c["fixture_id"] for c in INPUTS} == set(ORACLES)


@pytest.mark.asyncio
@pytest.mark.parametrize("mutation", ["nested_path", "omitted_count", "unknown_field"])
async def test_expectation_reconciler_rejects_mutated_or_unhandled_fields(
    mutation: str,
) -> None:
    fid = "F55-19c" if mutation == "omitted_count" else "F55-01"
    case = next(c for c in INPUTS if c["fixture_id"] == fid)
    admitted, context = await _inputs(case)
    result = generate_candidates(admitted=admitted, context=context)
    expected = deepcopy(ORACLES[fid])
    assert _compare(expected, result, admitted)[0] == []
    if mutation == "unknown_field":
        expected["expected_unhandled_future_field"] = True
        with pytest.raises(AssertionError):
            _compare(expected, result, admitted)
    else:
        if mutation == "nested_path":
            expected["expected_candidates_canonical_order"][0]["topology_paths"][0][
                "direction"
            ] = "UPSTREAM"
            pointer = "/expected_candidates_canonical_order"
        else:
            expected["expected_ledger_excluded_omitted_count"] = 0
            pointer = "/expected_ledger_excluded_omitted_count"
        differences, _ = _compare(expected, result, admitted)
        assert [d["pointer"] for d in differences] == [pointer]
