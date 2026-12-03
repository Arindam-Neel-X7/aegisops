"""Task 5.4-C1 unit & adversarial tests for trusted handoff and pinned graph admission.

Exercises pre-pinned snapshots, CanonicalTopologyProvider, and real Neo4jTopologyProvider
(via a deterministic read-only in-memory AsyncDriver fake) to verify:
- Byte-identical admitted context across equivalent graph views;
- Strict preservation of existing graph ownership, driver lifecycle, and edge semantics;
- Pre-telemetry rejection with typed RCAFailure on altered scope, membership, versions,
  fingerprints, policies, cutoffs, future-skewed topology, and >8 MiB payloads.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs
from uuid import NAMESPACE_DNS, UUID, uuid5

import httpx
import pytest
from pydantic import ValidationError

from app.correlation.blast_radius import (
    BlastRadiusContext,
    BlastRadiusPolicy,
    compute_context_fingerprint as compute_blast_context_fingerprint,
)
from app.correlation.errors import TopologyProviderError
from app.correlation.handoff import (
    build_phase5_handoff,
    compute_handoff_fingerprint,
    decode_phase5_handoff_structural,
    derive_enriched_handoff_id,
    serialize_phase5_handoff,
)
from app.correlation.models import (
    IncidentAggregate,
    IncidentSignalReference,
    IncidentStatus,
    TopologySnapshotReference,
    CorrelationWindowState,
)
from app.correlation.topology import (
    DirectedTopologyEdge,
    TopologyServiceNode,
    TopologySnapshot,
    TopologyVersion,
    serialize_topology_snapshot,
)
from app.correlation.topology_canonical import CanonicalTopologyProvider
from app.correlation.topology_neo4j import Neo4jTopologyProvider
from app.rca.adapters import (
    APPROVED_RCA_METRIC_NAMES,
    METRIC_REQUEST_BATCH_COUNT,
    METRIC_REQUEST_BATCH_DURATION,
    METRIC_STATE_BATCH_A,
    METRIC_STATE_BATCH_B,
    OPENSEARCH_CHANGES_SOURCE_VERSION,
    OPENSEARCH_LOGS_SOURCE_VERSION,
    WATERMARK_HEADER_NAME,
    ProviderRequestBudget,
    ProviderWatermarkInput,
    ScopedEvidenceReader,
    ScopedEvidenceReadRequest,
    ScopedEvidenceReadResult,
    ScopedMetricReader,
    ScopedMetricReadRequest,
    build_metric_export_form_data,
    build_scoped_evidence_dsl,
    build_scoped_metric_export_selector,
    classify_projected_log,
    normalize_projected_logs,
    normalize_projected_operational_changes,
    plan_metric_export_batches,
)
from app.rca.config import (
    FORBIDDEN_SIMULATOR_SYSTEM_MARKERS,
    RCAProviderId,
    RCAQueryBudgetPolicy,
    SymptomCategory,
    build_ablation_rca_policies,
    build_baseline_rca_policy,
    build_change_aware_rca_policy,
    compute_policy_fingerprint,
    compute_redacted_provenance_fingerprint,
    serialize_rca_policy,
)
from app.rca.context import (
    MAX_ELIGIBLE_QUERY_SERVICES,
    AdmittedGraphContext,
    PinnedTopologySource,
    RCAContextAdmissionRequest,
    RCAContextAssemblyError,
    RCAContextLimitError,
    ServiceIdentityMapping,
    RCAContextAssemblyRequest,
    RCAContextAssemblyResult,
    RCAContextProviders,
    assemble_rca_context,
    normalize_projected_metrics,
    restore_rca_context_snapshot,
    serialize_context_assembly_result,
    deserialize_context_assembly_result,
    _freeze_rca_context,
    admit_rca_handoff_and_graph,
    compute_admitted_context_fingerprint,
    serialize_admitted_graph_context,
)
from app.rca.models import (
    MAX_INPUT_BYTES,
    EvidenceItem,
    ExecutionPins,
    FailureCode,
    MissingReason,
    ProviderCoverage,
    RCAFailure,
)
from app.rca.serialization import deserialize_rca_contract, serialize_rca_contract
from app.rca.errors import RCAContractError
from app.rca.truth_boundary import ProjectedOperationalChange, ProjectedRuntimeLog
from app.rca.truth_boundary import ProjectedRuntimeMetric
from app.simulator.interfaces import DependencyType, ServiceType
from app.simulator.topology.canonical import (
    CANONICAL_TOPOLOGY_VERSION,
    build_canonical_topology,
    canonical_service_id,
)
from app.telemetry.schemas import EventSeverity

_NS = uuid5(NAMESPACE_DNS, "aegisops.test.rca.c1")
_TENANT_A = uuid5(_NS, "tenant-a")
_TENANT_B = uuid5(_NS, "tenant-b")
_EPOCH = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


class _FakeNeo4jResult:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    async def data(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _FakeNeo4jTx:
    def __init__(
        self,
        node_rows: list[dict[str, Any]],
        edge_rows: list[dict[str, Any]],
        queries: list[str],
    ) -> None:
        self._node_rows = node_rows
        self._edge_rows = edge_rows
        self._queries = queries

    async def run(self, query: str, params: dict[str, Any]) -> _FakeNeo4jResult:
        self._queries.append(query)
        upper = query.upper()
        for write_kw in ("CREATE ", "MERGE ", "DELETE ", "DETACH ", "SET "):
            assert write_kw not in upper, f"Write Cypher forbidden in Task 5.4: {query}"
        if "DEPENDS_ON" in query:
            rows = [
                r
                for r in self._edge_rows
                if r["topology_id"] == params["topology_id"]
                and r["topology_version"] == params["topology_version"]
            ]
            return _FakeNeo4jResult(rows)
        rows = [
            r
            for r in self._node_rows
            if r["topology_id"] == params["topology_id"]
            and r["topology_version"] == params["topology_version"]
        ]
        return _FakeNeo4jResult(rows)


class _FakeNeo4jSession:
    def __init__(self, driver: _FakeNeo4jDriver) -> None:
        self._driver = driver

    async def __aenter__(self) -> _FakeNeo4jSession:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    async def execute_read(self, work: Any) -> Any:
        self._driver.read_calls += 1
        if self._driver.delay_seconds > 0:
            await asyncio.sleep(self._driver.delay_seconds)
        if self._driver.raise_exc is not None:
            raise self._driver.raise_exc
        tx = _FakeNeo4jTx(
            self._driver.node_rows, self._driver.edge_rows, self._driver.queries
        )
        return await work(tx)

    async def execute_write(self, work: Any) -> Any:  # pragma: no cover
        self._driver.write_calls += 1
        raise AssertionError("execute_write is forbidden in Task 5.4")


class _FakeNeo4jDriver:
    """In-memory AsyncDriver fake exercising real Neo4jTopologyProvider Cypher & parsing."""

    def __init__(
        self,
        snapshot: TopologySnapshot,
        *,
        reverse_wire_order: bool = False,
        delay_seconds: float = 0.0,
        raise_exc: BaseException | None = None,
    ) -> None:
        tid = str(snapshot.version.topology_id)
        tver = snapshot.version.topology_version
        node_rows = [
            {
                "service_id": str(n.service_id),
                "name": n.name,
                "service_type": n.service_type.value,
                "topology_id": tid,
                "topology_version": tver,
            }
            for n in snapshot.nodes
        ]
        edge_rows = [
            {
                "upstream_service_id": str(e.upstream_service_id),
                "downstream_service_id": str(e.downstream_service_id),
                "dependency_type": e.dependency_type.value,
                "topology_id": tid,
                "topology_version": tver,
            }
            for e in snapshot.edges
        ]
        if reverse_wire_order:
            node_rows.reverse()
            edge_rows.reverse()
        self.node_rows = node_rows
        self.edge_rows = edge_rows
        self.delay_seconds = delay_seconds
        self.raise_exc = raise_exc
        self.read_calls = 0
        self.write_calls = 0
        self.queries: list[str] = []
        self.closed = False

    def session(self, *, database: str = "neo4j") -> _FakeNeo4jSession:
        return _FakeNeo4jSession(self)

    async def close(self) -> None:
        self.closed = True


def _canonical_snapshot() -> TopologySnapshot:
    topo = build_canonical_topology()
    return TopologySnapshot.create(
        version=TopologyVersion(
            topology_id=topo.topology_id,
            topology_version=CANONICAL_TOPOLOGY_VERSION,
        ),
        nodes=[
            TopologyServiceNode(
                service_id=s.service_id, name=s.name, service_type=s.service_type
            )
            for s in topo.services
        ],
        edges=[
            DirectedTopologyEdge(
                upstream_service_id=e.upstream_service_id,
                downstream_service_id=e.downstream_service_id,
                dependency_type=e.dependency_type,
            )
            for e in topo.dependencies
        ],
    )


def _build_fixture(
    *,
    snapshot: TopologySnapshot | None = None,
    member_services: tuple[str, ...] = ("order-service",),
    tenant_id: UUID = _TENANT_A,
    environment: str = "production",
    incident_started: datetime = _EPOCH + timedelta(seconds=250),
    incident_last_seen: datetime = _EPOCH + timedelta(seconds=265),
    topology_captured_at: datetime = _EPOCH,
    handoff_generated_at: datetime | None = None,
    blast_policy: BlastRadiusPolicy | None = None,
    rca_policy: Any = None,
    observation_cutoff: datetime | None = None,
    revision: int = 1,
) -> tuple[RCAContextAdmissionRequest, TopologySnapshot]:
    snap = snapshot if snapshot is not None else _canonical_snapshot()
    policy_obj = rca_policy if rca_policy is not None else build_baseline_rca_policy()
    policy_fp = compute_policy_fingerprint(policy_obj)
    b_policy = blast_policy if blast_policy is not None else BlastRadiusPolicy()
    gen_at = (
        handoff_generated_at
        if handoff_generated_at is not None
        else max(incident_last_seen, topology_captured_at)
    )
    topo_ref = TopologySnapshotReference(
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
        snapshot_fingerprint=snap.snapshot_fingerprint,
        captured_at=topology_captured_at,
        provider="canonical",
    )
    signals = tuple(
        IncidentSignalReference(
            signal_id=uuid5(_NS, f"sig:{svc}:{idx}"),
            semantic_fingerprint=f"{idx:064x}",
            tenant_id=tenant_id,
            environment=environment,
            service=svc,
            event_time=incident_started + timedelta(seconds=idx),
            severity=EventSeverity.ERROR,
            anomaly_score=0.9,
        )
        for idx, svc in enumerate(member_services)
    )
    incident = IncidentAggregate.create(
        incident_id=uuid5(_NS, f"inc:{tenant_id}:{environment}:{member_services}"),
        incident_number="INC-2026-0001",
        tenant_id=tenant_id,
        environment=environment,
        revision=revision,
        status=IncidentStatus.OPEN,
        correlation_state=CorrelationWindowState.FINALIZED,
        severity=EventSeverity.ERROR,
        severity_policy_version="max-member-severity/v1",
        primary_service=member_services[0],
        affected_services=member_services,
        signal_references=signals,
        correlation_evidence=(),
        started_at=incident_started,
        last_seen_at=incident_last_seen,
        created_at=incident_started,
        updated_at=incident_last_seen,
        topology_snapshot=topo_ref,
    )
    handoff = build_phase5_handoff(
        incident=incident,
        snapshot=snap,
        expected_topology=topo_ref,
        policy=b_policy,
        as_of=gen_at,
    )
    raw = serialize_phase5_handoff(handoff)
    execution = ExecutionPins(
        policy_version=policy_obj.policy_version,
        policy_fingerprint=policy_fp,
        algorithm_version="rca-baseline/1.0",
        executed_source_bundle_sha256="a" * 64,
        code_revision="64d13b70bef2eaa73edebb1dd3fac129da48f1c0",
    )
    req = RCAContextAdmissionRequest(
        raw_handoff=raw,
        expected_tenant_id=tenant_id,
        expected_environment=environment,
        expected_incident_id=incident.incident_id,
        expected_revision=incident.revision,
        expected_revision_fingerprint=incident.revision_fingerprint,
        expected_handoff_fingerprint=handoff.handoff_fingerprint,
        expected_topology=topo_ref,
        expected_blast_policy=b_policy,
        execution=execution,
        policy=policy_obj,
        observation_cutoff=observation_cutoff,
    )
    return req, snap


# ---------------------------------------------------------------------------
# 1. Canonical vs. Neo4j vs. Pre-Pinned Graph View Equivalence (D54-09, D54-10)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_equivalent_graph_views_yield_identical_admitted_context() -> None:
    req, snap = _build_fixture(member_services=("order-service",))
    raw_before = bytes(req.raw_handoff)
    snap_bytes_before = serialize_topology_snapshot(snap)

    canonical_provider = CanonicalTopologyProvider()
    fake_driver = _FakeNeo4jDriver(snap, reverse_wire_order=True)
    neo4j_provider = Neo4jTopologyProvider(
        driver=fake_driver,  # type: ignore[arg-type]
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
    )

    out_snap = await admit_rca_handoff_and_graph(
        request=req, topology_source=PinnedTopologySource(snapshot=snap)
    )
    out_canonical = await admit_rca_handoff_and_graph(
        request=req, topology_source=PinnedTopologySource(provider=canonical_provider)
    )
    out_neo4j = await admit_rca_handoff_and_graph(
        request=req, topology_source=PinnedTopologySource(provider=neo4j_provider)
    )

    # Pure semantic AdmittedGraphContext must be identical across all 3 graph representations.
    assert out_snap.admitted == out_canonical.admitted == out_neo4j.admitted
    assert (
        serialize_admitted_graph_context(out_snap.admitted)
        == serialize_admitted_graph_context(out_canonical.admitted)
        == serialize_admitted_graph_context(out_neo4j.admitted)
    )
    assert (
        out_snap.admitted.admitted_context_fingerprint
        == out_canonical.admitted.admitted_context_fingerprint
        == out_neo4j.admitted.admitted_context_fingerprint
        == compute_admitted_context_fingerprint(out_neo4j.admitted)
    )

    # Operational metadata reflects exact source and slot charging.
    assert out_snap.topology_source_kind == "provided_snapshot"
    assert out_snap.topology_requests_charged == 0
    assert out_canonical.topology_source_kind == "canonical"
    assert out_canonical.topology_requests_charged == 1
    assert out_neo4j.topology_source_kind == "neo4j"
    assert out_neo4j.topology_requests_charged == 1

    # Read-only & caller handle ownership preserved.
    assert fake_driver.read_calls == 1
    assert fake_driver.write_calls == 0
    assert fake_driver.closed is False
    assert req.raw_handoff == raw_before
    assert serialize_topology_snapshot(snap) == snap_bytes_before


@pytest.mark.asyncio
async def test_policy_bytes_and_policy_object_yield_identical_admitted_context() -> (
    None
):
    policy = build_baseline_rca_policy()
    req_obj, snap = _build_fixture(rca_policy=policy)
    req_bytes = req_obj.model_copy(update={"policy": serialize_rca_policy(policy)})

    out_obj = await admit_rca_handoff_and_graph(
        request=req_obj, topology_source=PinnedTopologySource(snapshot=snap)
    )
    out_bytes = await admit_rca_handoff_and_graph(
        request=req_bytes, topology_source=PinnedTopologySource(snapshot=snap)
    )
    assert out_obj.admitted == out_bytes.admitted
    assert serialize_admitted_graph_context(
        out_obj.admitted
    ) == serialize_admitted_graph_context(out_bytes.admitted)


# ---------------------------------------------------------------------------
# 2. Pre-Telemetry Rejections on Altered Scope, Membership, Versions, Pins (D54-01)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("field", "mutated_value", "expected_code"),
    [
        ("expected_tenant_id", _TENANT_B, FailureCode.INVALID_HANDOFF),
        ("expected_environment", "staging", FailureCode.INVALID_HANDOFF),
        ("expected_incident_id", uuid5(_NS, "other-inc"), FailureCode.INVALID_HANDOFF),
        ("expected_revision", 2, FailureCode.INVALID_HANDOFF),
        ("expected_revision_fingerprint", "f" * 64, FailureCode.INVALID_HANDOFF),
        ("expected_handoff_fingerprint", "e" * 64, FailureCode.INVALID_HANDOFF),
        (
            "expected_blast_policy",
            BlastRadiusPolicy(max_hops=1),
            FailureCode.INVALID_HANDOFF,
        ),
    ],
)
async def test_altered_scope_revision_policy_or_handoff_pin_fails_typed(
    field: str,
    mutated_value: Any,
    expected_code: FailureCode,
) -> None:
    req, snap = _build_fixture()
    tampered = req.model_copy(update={field: mutated_value})
    with pytest.raises(RCAContextAssemblyError) as exc_info:
        await admit_rca_handoff_and_graph(
            request=tampered, topology_source=PinnedTopologySource(snapshot=snap)
        )
    assert exc_info.value.failure == RCAFailure(
        stage="INPUT", code=expected_code, recoverable=False
    )


@pytest.mark.asyncio
async def test_altered_membership_or_topology_context_in_handoff_fails() -> None:
    req, snap = _build_fixture(member_services=("order-service",))
    payload = json.loads(req.raw_handoff.decode("utf-8"))

    # Tamper membership_fingerprint inside wire payload
    bad_member = dict(payload)
    bad_member["membership_fingerprint"] = "b" * 64
    req_bad_member = req.model_copy(
        update={"raw_handoff": json.dumps(bad_member).encode("utf-8")}
    )
    with pytest.raises(RCAContextAssemblyError) as exc_m:
        await admit_rca_handoff_and_graph(
            request=req_bad_member, topology_source=PinnedTopologySource(snapshot=snap)
        )
    assert exc_m.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )

    # Tamper reachable_services in topology_context
    bad_ctx = json.loads(req.raw_handoff.decode("utf-8"))
    bad_ctx["topology_context"]["truncated"] = True
    bad_ctx["topology_context"]["truncation_reasons"] = ["hop_limit"]
    req_bad_ctx = req.model_copy(
        update={"raw_handoff": json.dumps(bad_ctx).encode("utf-8")}
    )
    with pytest.raises(RCAContextAssemblyError) as exc_c:
        await admit_rca_handoff_and_graph(
            request=req_bad_ctx, topology_source=PinnedTopologySource(snapshot=snap)
        )
    assert exc_c.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )


@pytest.mark.asyncio
async def test_drifted_neo4j_graph_and_mismatched_topology_pins_fail_with_topology_mismatch() -> (
    None
):
    req, snap = _build_fixture()

    # Case A: Drifted Neo4j snapshot (1 edge removed) vs expected_topology pin
    drifted_snap = TopologySnapshot.create(
        version=snap.version,
        nodes=snap.nodes,
        edges=snap.edges[:-1],
    )
    drifted_driver = _FakeNeo4jDriver(drifted_snap)
    drifted_provider = Neo4jTopologyProvider(
        driver=drifted_driver,  # type: ignore[arg-type]
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
    )
    with pytest.raises(RCAContextAssemblyError) as exc_drift:
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(provider=drifted_provider)
        )
    assert exc_drift.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.TOPOLOGY_MISMATCH, recoverable=False
    )
    assert drifted_driver.closed is False

    # Case B: Altered expected_topology version -> Neo4jTopologyProvider rejects version mismatch
    alt_ref = req.expected_topology.model_copy(update={"topology_version": "2.0.0"})
    req_alt_ver = req.model_copy(update={"expected_topology": alt_ref})
    good_driver = _FakeNeo4jDriver(snap)
    good_provider = Neo4jTopologyProvider(
        driver=good_driver,  # type: ignore[arg-type]
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
    )
    with pytest.raises(RCAContextAssemblyError) as exc_ver:
        await admit_rca_handoff_and_graph(
            request=req_alt_ver,
            topology_source=PinnedTopologySource(provider=good_provider),
        )
    assert exc_ver.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.TOPOLOGY_MISMATCH, recoverable=False
    )
    assert good_driver.closed is False

    # Case C: Altered expected_topology snapshot_fingerprint
    alt_fp_ref = req.expected_topology.model_copy(
        update={"snapshot_fingerprint": "c" * 64}
    )
    req_alt_fp = req.model_copy(update={"expected_topology": alt_fp_ref})
    with pytest.raises(RCAContextAssemblyError) as exc_fp:
        await admit_rca_handoff_and_graph(
            request=req_alt_fp, topology_source=PinnedTopologySource(snapshot=snap)
        )
    assert exc_fp.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.TOPOLOGY_MISMATCH, recoverable=False
    )


@pytest.mark.asyncio
async def test_oversized_handoff_and_bad_policy_reject_before_topology_provider_call() -> (
    None
):
    req, snap = _build_fixture()
    spy_driver = _FakeNeo4jDriver(snap)
    spy_provider = Neo4jTopologyProvider(
        driver=spy_driver,  # type: ignore[arg-type]
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
    )

    # > 8 MiB raw handoff fails with RCAContextLimitError and 0 Neo4j reads
    oversized = req.model_copy(update={"raw_handoff": b"x" * (MAX_INPUT_BYTES + 1)})
    with pytest.raises(RCAContextLimitError) as exc_lim:
        await admit_rca_handoff_and_graph(
            request=oversized,
            topology_source=PinnedTopologySource(provider=spy_provider),
        )
    assert exc_lim.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
    )
    assert spy_driver.read_calls == 0

    # Policy fingerprint mismatch fails before provider dispatch
    bad_exec = req.execution.model_copy(update={"policy_fingerprint": "0" * 64})
    req_bad_pol = req.model_copy(update={"execution": bad_exec})
    with pytest.raises(RCAContextAssemblyError) as exc_pol:
        await admit_rca_handoff_and_graph(
            request=req_bad_pol,
            topology_source=PinnedTopologySource(provider=spy_provider),
        )
    assert exc_pol.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )
    assert spy_driver.read_calls == 0

    # Policy version mismatch fails before provider dispatch
    bad_ver_exec = req.execution.model_copy(update={"policy_version": "rca-policy/9.9"})
    req_bad_ver = req.model_copy(update={"execution": bad_ver_exec})
    with pytest.raises(RCAContextAssemblyError) as exc_pver:
        await admit_rca_handoff_and_graph(
            request=req_bad_ver,
            topology_source=PinnedTopologySource(provider=spy_provider),
        )
    assert exc_pver.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )
    assert spy_driver.read_calls == 0


@pytest.mark.asyncio
async def test_exclusive_topology_source_and_timeout_budget_preserve_caller_handles() -> (
    None
):
    req, snap = _build_fixture()
    canonical = CanonicalTopologyProvider()

    # Neither snapshot nor provider -> TOPOLOGY_MISMATCH
    with pytest.raises(RCAContextAssemblyError) as exc_none:
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource()
        )
    assert exc_none.value.failure.code == FailureCode.TOPOLOGY_MISMATCH

    # Both snapshot and provider -> TOPOLOGY_MISMATCH
    with pytest.raises(RCAContextAssemblyError) as exc_both:
        await admit_rca_handoff_and_graph(
            request=req,
            topology_source=PinnedTopologySource(snapshot=snap, provider=canonical),
        )
    assert exc_both.value.failure.code == FailureCode.TOPOLOGY_MISMATCH

    # Exhausted monotonic query budget dispatches 0 provider calls
    spy_driver = _FakeNeo4jDriver(snap)
    spy_provider = Neo4jTopologyProvider(
        driver=spy_driver,  # type: ignore[arg-type]
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
    )
    with pytest.raises(RCAContextAssemblyError) as exc_budget:
        await admit_rca_handoff_and_graph(
            request=req,
            topology_source=PinnedTopologySource(provider=spy_provider),
            remaining_query_budget_seconds=0.0,
        )
    assert exc_budget.value.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
    )
    assert spy_driver.read_calls == 0
    assert spy_driver.closed is False

    # Provider timeout raises recoverable CONTEXT_FAILURE without closing driver
    slow_driver = _FakeNeo4jDriver(snap, delay_seconds=0.5)
    slow_provider = Neo4jTopologyProvider(
        driver=slow_driver,  # type: ignore[arg-type]
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
    )
    with pytest.raises(RCAContextAssemblyError) as exc_to:
        await admit_rca_handoff_and_graph(
            request=req,
            topology_source=PinnedTopologySource(provider=slow_provider),
            remaining_query_budget_seconds=0.02,
        )
    assert exc_to.value.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
    )
    assert slow_driver.closed is False


# ---------------------------------------------------------------------------
# 3. Service Bijection, Edge Semantics & Bounded DOWNSTREAM BFS (D54-02 / B3)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_downstream_edge_semantics_and_ablation_hop_bounds() -> None:
    policies = build_ablation_rca_policies()

    # Baseline (max_hops=3): order-service -> {payment, inventory, notification} -> database
    req_base, snap = _build_fixture(
        member_services=("order-service",),
        rca_policy=policies["full_topology_rca"],
    )
    out_base = await admit_rca_handoff_and_graph(
        request=req_base, topology_source=PinnedTopologySource(snapshot=snap)
    )
    assert out_base.admitted.eligible_service_names == (
        "database",
        "inventory-service",
        "notification-service",
        "order-service",
        "payment-service",
    )
    # Upstream api-gateway and EXTERNAL client must NOT be discovered via DOWNSTREAM search.
    assert "api-gateway" not in out_base.admitted.eligible_service_names
    assert "client" not in out_base.admitted.eligible_service_names

    # budget_tight (max_hops=1): excludes 2-hop database
    req_tight, _ = _build_fixture(
        member_services=("order-service",),
        rca_policy=policies["budget_tight_variant"],
    )
    out_tight = await admit_rca_handoff_and_graph(
        request=req_tight, topology_source=PinnedTopologySource(snapshot=snap)
    )
    assert out_tight.admitted.eligible_service_names == (
        "inventory-service",
        "notification-service",
        "order-service",
        "payment-service",
    )

    # symptom_only (max_hops=0): member only
    req_zero, _ = _build_fixture(
        member_services=("order-service",),
        rca_policy=policies["ablation_symptom_only"],
    )
    out_zero = await admit_rca_handoff_and_graph(
        request=req_zero, topology_source=PinnedTopologySource(snapshot=snap)
    )
    assert out_zero.admitted.eligible_service_names == ("order-service",)


@pytest.mark.asyncio
async def test_external_node_skipped_during_bfs_and_cycles_terminate() -> None:
    tid = uuid5(_NS, "topo-ext-cycle")
    s_order = uuid5(_NS, "svc-order")
    s_ext = uuid5(_NS, "svc-ext")
    s_hidden = uuid5(_NS, "svc-hidden")
    s_pay = uuid5(_NS, "svc-pay")
    snap = TopologySnapshot.create(
        version=TopologyVersion(topology_id=tid, topology_version="1.0.0"),
        nodes=[
            TopologyServiceNode(
                service_id=s_order, name="order-service", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=s_ext, name="partner-ext", service_type=ServiceType.EXTERNAL
            ),
            TopologyServiceNode(
                service_id=s_hidden, name="hidden-db", service_type=ServiceType.DATABASE
            ),
            TopologyServiceNode(
                service_id=s_pay, name="payment-service", service_type=ServiceType.API
            ),
        ],
        edges=[
            DirectedTopologyEdge(
                upstream_service_id=s_order,
                downstream_service_id=s_ext,
                dependency_type=DependencyType.SYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=s_ext,
                downstream_service_id=s_hidden,
                dependency_type=DependencyType.SYNC,
            ),
            # Cycle: order <-> payment
            DirectedTopologyEdge(
                upstream_service_id=s_order,
                downstream_service_id=s_pay,
                dependency_type=DependencyType.SYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=s_pay,
                downstream_service_id=s_order,
                dependency_type=DependencyType.SYNC,
            ),
        ],
    )
    req, _ = _build_fixture(snapshot=snap, member_services=("order-service",))
    out = await admit_rca_handoff_and_graph(
        request=req, topology_source=PinnedTopologySource(snapshot=snap)
    )
    assert out.admitted.eligible_service_names == ("order-service", "payment-service")
    assert "partner-ext" not in out.admitted.eligible_service_names
    assert "hidden-db" not in out.admitted.eligible_service_names


@pytest.mark.asyncio
async def test_wide_65_node_preserved_and_over_512_truncates_deterministically() -> (
    None
):
    # 1. wide-65-node retains all 65 services without truncation
    tid65 = uuid5(_NS, "topo-wide-65")
    root65 = uuid5(_NS, "wide65:root")
    nodes65 = [
        TopologyServiceNode(
            service_id=root65, name="root-service", service_type=ServiceType.API
        )
    ]
    edges65: list[DirectedTopologyEdge] = []
    for i in range(64):
        sid = uuid5(_NS, f"wide65:dep:{i}")
        nodes65.append(
            TopologyServiceNode(
                service_id=sid, name=f"dep-{i:02d}", service_type=ServiceType.API
            )
        )
        edges65.append(
            DirectedTopologyEdge(
                upstream_service_id=root65,
                downstream_service_id=sid,
                dependency_type=DependencyType.SYNC,
            )
        )
    snap65 = TopologySnapshot.create(
        version=TopologyVersion(topology_id=tid65, topology_version="1.0.0"),
        nodes=nodes65,
        edges=edges65,
    )
    req65, _ = _build_fixture(snapshot=snap65, member_services=("root-service",))
    out65 = await admit_rca_handoff_and_graph(
        request=req65, topology_source=PinnedTopologySource(snapshot=snap65)
    )
    assert len(out65.admitted.eligible_service_ids) == 65
    assert out65.admitted.eligible_services_truncated is False
    assert out65.admitted.topology_coverage.truncated is False

    # 2. > 512 reachable services caps at MAX_ELIGIBLE_QUERY_SERVICES (512) and marks truncated=True
    tid520 = uuid5(_NS, "topo-wide-520")
    root520 = uuid5(_NS, "wide520:root")
    nodes520 = [
        TopologyServiceNode(
            service_id=root520, name="root-service", service_type=ServiceType.API
        )
    ]
    edges520: list[DirectedTopologyEdge] = []
    for i in range(519):
        sid = uuid5(_NS, f"wide520:dep:{i}")
        nodes520.append(
            TopologyServiceNode(
                service_id=sid, name=f"svc-{i:03d}", service_type=ServiceType.API
            )
        )
        edges520.append(
            DirectedTopologyEdge(
                upstream_service_id=root520,
                downstream_service_id=sid,
                dependency_type=DependencyType.SYNC,
            )
        )
    snap520 = TopologySnapshot.create(
        version=TopologyVersion(topology_id=tid520, topology_version="1.0.0"),
        nodes=nodes520,
        edges=edges520,
    )
    # BlastRadiusPolicy max_services=512 also truncates Phase 4 blast radius; both flags mirror cleanly.
    req520, _ = _build_fixture(snapshot=snap520, member_services=("root-service",))
    out520 = await admit_rca_handoff_and_graph(
        request=req520, topology_source=PinnedTopologySource(snapshot=snap520)
    )
    assert len(out520.admitted.eligible_service_ids) == MAX_ELIGIBLE_QUERY_SERVICES
    assert out520.admitted.eligible_services_truncated is True
    assert out520.admitted.topology_coverage.truncated is True


@pytest.mark.asyncio
async def test_duplicate_service_names_in_snapshot_reject_pre_dispatch() -> None:
    tid = uuid5(_NS, "topo-dup-names")
    s1 = uuid5(_NS, "dup:1")
    s2 = uuid5(_NS, "dup:2")
    s_order = canonical_service_id("order-service")
    snap = TopologySnapshot.create(
        version=TopologyVersion(topology_id=tid, topology_version="1.0.0"),
        nodes=[
            TopologyServiceNode(
                service_id=s_order, name="order-service", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=s1, name="duplicate-svc", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=s2, name="duplicate-svc", service_type=ServiceType.API
            ),
        ],
        edges=[],
    )
    req, _ = _build_fixture(snapshot=snap, member_services=("order-service",))
    with pytest.raises(RCAContextAssemblyError) as exc_dup:
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    assert exc_dup.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.TOPOLOGY_MISMATCH, recoverable=False
    )


# ---------------------------------------------------------------------------
# 4. Evidence Window, Observation Cutoff & Deterministic Freshness (D54-03/04/06)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_evidence_window_and_observation_cutoff_clamping_and_rejection() -> None:
    started = _EPOCH + timedelta(seconds=250)
    last_seen = _EPOCH + timedelta(seconds=265)

    # Default: unclamped [-300s, +60s]
    req_def, snap = _build_fixture(
        incident_started=started, incident_last_seen=last_seen, observation_cutoff=None
    )
    out_def = await admit_rca_handoff_and_graph(
        request=req_def, topology_source=PinnedTopologySource(snapshot=snap)
    )
    w_def = out_def.admitted.evidence_window
    assert w_def.window_start == started - timedelta(seconds=300)
    assert w_def.policy_window_end == last_seen + timedelta(seconds=60)
    assert w_def.effective_window_end == w_def.policy_window_end
    assert w_def.cutoff_clamped is False

    # Clamped cutoff at last_seen + 10s
    cutoff_clamp = last_seen + timedelta(seconds=10)
    req_clamp, _ = _build_fixture(
        incident_started=started,
        incident_last_seen=last_seen,
        observation_cutoff=cutoff_clamp,
    )
    out_clamp = await admit_rca_handoff_and_graph(
        request=req_clamp, topology_source=PinnedTopologySource(snapshot=snap)
    )
    w_clamp = out_clamp.admitted.evidence_window
    assert w_clamp.effective_window_end == cutoff_clamp
    assert w_clamp.cutoff_clamped is True
    assert w_clamp.active_interval_start == started
    assert w_clamp.active_interval_end == last_seen

    # Cutoff beyond policy lookahead (+120s) stays capped at +60s
    req_far, _ = _build_fixture(
        incident_started=started,
        incident_last_seen=last_seen,
        observation_cutoff=last_seen + timedelta(seconds=120),
    )
    out_far = await admit_rca_handoff_and_graph(
        request=req_far, topology_source=PinnedTopologySource(snapshot=snap)
    )
    assert (
        out_far.admitted.evidence_window.effective_window_end
        == last_seen + timedelta(seconds=60)
    )
    assert out_far.admitted.evidence_window.cutoff_clamped is False

    # Cutoff before last_seen_at rejects pre-dispatch with INVALID_HANDOFF
    req_bad, _ = _build_fixture(
        incident_started=started,
        incident_last_seen=last_seen,
        observation_cutoff=last_seen - timedelta(seconds=1),
    )
    with pytest.raises(RCAContextAssemblyError) as exc_cut:
        await admit_rca_handoff_and_graph(
            request=req_bad, topology_source=PinnedTopologySource(snapshot=snap)
        )
    assert exc_cut.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )


@pytest.mark.asyncio
async def test_topology_freshness_boundaries_stale_and_future_skew() -> None:
    started = _EPOCH + timedelta(seconds=250)
    last_seen = _EPOCH + timedelta(seconds=265)

    # Boundary 1: age == 3600s -> FRESH (available=True)
    req_fresh, snap = _build_fixture(
        incident_started=started,
        incident_last_seen=last_seen,
        topology_captured_at=last_seen - timedelta(seconds=3600),
    )
    out_fresh = await admit_rca_handoff_and_graph(
        request=req_fresh, topology_source=PinnedTopologySource(snapshot=snap)
    )
    assert out_fresh.admitted.topology_coverage.available is True
    assert out_fresh.admitted.topology_coverage.reason is None
    assert out_fresh.admitted.topology_staleness_reason is None

    # Boundary 2: age == 3601s -> STALE (FS-04, RCA-EVAL-ISO-16: available=False, UNAVAILABLE, no raise)
    req_stale, _ = _build_fixture(
        incident_started=started,
        incident_last_seen=last_seen,
        topology_captured_at=last_seen - timedelta(seconds=3601),
    )
    out_stale = await admit_rca_handoff_and_graph(
        request=req_stale, topology_source=PinnedTopologySource(snapshot=snap)
    )
    assert out_stale.admitted.topology_coverage.available is False
    assert out_stale.admitted.topology_coverage.reason == MissingReason.UNAVAILABLE
    assert out_stale.admitted.topology_staleness_reason == "TOPOLOGY_STALE"

    # Boundary 3: future skew == +60s (handoff.generated_at == captured_at) -> FRESH
    cap_plus60 = last_seen + timedelta(seconds=60)
    req_skew_ok, _ = _build_fixture(
        incident_started=started,
        incident_last_seen=last_seen,
        topology_captured_at=cap_plus60,
        handoff_generated_at=cap_plus60,
    )
    out_skew_ok = await admit_rca_handoff_and_graph(
        request=req_skew_ok, topology_source=PinnedTopologySource(snapshot=snap)
    )
    assert out_skew_ok.admitted.topology_coverage.available is True

    # Boundary 4: future skew == +61s -> FS-05 hard reject TOPOLOGY_MISMATCH
    cap_plus61 = last_seen + timedelta(seconds=61)
    req_skew_bad, _ = _build_fixture(
        incident_started=started,
        incident_last_seen=last_seen,
        topology_captured_at=cap_plus61,
        handoff_generated_at=cap_plus61,
    )
    with pytest.raises(RCAContextAssemblyError) as exc_skew:
        await admit_rca_handoff_and_graph(
            request=req_skew_bad, topology_source=PinnedTopologySource(snapshot=snap)
        )
    assert exc_skew.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.TOPOLOGY_MISMATCH, recoverable=False
    )


# ---------------------------------------------------------------------------
# 5. Task 5.4-C1-R1 Hardening Oracles (B1–B3, M1–M2)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tampered_model_construct_snapshot_and_2mib_ceiling_fail_typed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    req, snap = _build_fixture()

    # B1a: model_construct-tampered TopologySnapshot raises typed RCAContextAssemblyError, not ValidationError.
    tampered_snap = TopologySnapshot.model_construct(
        schema_version=snap.schema_version,
        version=snap.version,
        nodes=snap.nodes,
        edges=snap.edges,
        snapshot_fingerprint="0" * 64,
    )
    with pytest.raises(RCAContextAssemblyError) as exc_snap:
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=tampered_snap)
        )
    assert exc_snap.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.TOPOLOGY_MISMATCH, recoverable=False
    )

    # B1b: > MAX_CONTEXT_BYTES raises typed RCAContextLimitError (never raw BlastRadiusLimitError)
    # both during admission fingerprinting and during direct serialization.
    valid_outcome = await admit_rca_handoff_and_graph(
        request=req, topology_source=PinnedTopologySource(snapshot=snap)
    )
    monkeypatch.setattr("app.rca.context.MAX_CONTEXT_BYTES", 512)
    with pytest.raises(RCAContextLimitError) as exc_adm_lim:
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    assert exc_adm_lim.value.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
    )
    with pytest.raises(RCAContextLimitError) as exc_ser_lim:
        serialize_admitted_graph_context(valid_outcome.admitted)
    assert exc_ser_lim.value.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_budget",
    [float("nan"), float("inf"), float("-inf"), True, False, "1.0"],
)
async def test_non_finite_bool_or_non_numeric_budgets_reject_pre_dispatch(
    bad_budget: Any,
) -> None:
    req, snap = _build_fixture()
    spy_driver = _FakeNeo4jDriver(snap)
    spy_provider = Neo4jTopologyProvider(
        driver=spy_driver,  # type: ignore[arg-type]
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
    )

    with pytest.raises(RCAContextAssemblyError) as exc_q:
        await admit_rca_handoff_and_graph(
            request=req,
            topology_source=PinnedTopologySource(provider=spy_provider),
            remaining_query_budget_seconds=bad_budget,
        )
    assert exc_q.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )

    with pytest.raises(RCAContextAssemblyError) as exc_r:
        await admit_rca_handoff_and_graph(
            request=req,
            topology_source=PinnedTopologySource(provider=spy_provider),
            remaining_run_deadline_seconds=bad_budget,
        )
    assert exc_r.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )
    assert spy_driver.read_calls == 0
    assert spy_driver.closed is False


@pytest.mark.asyncio
async def test_admitted_graph_context_reconciles_cross_field_invariants() -> None:
    req, snap = _build_fixture()
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted

    def _rebuild_with(updates: dict[str, Any]) -> None:
        base_fields = {
            name: getattr(admitted, name) for name in AdmittedGraphContext.model_fields
        }
        base_fields.update(updates)
        provisional = AdmittedGraphContext.model_construct(**base_fields)
        base_fields["admitted_context_fingerprint"] = (
            compute_admitted_context_fingerprint(provisional)
        )
        AdmittedGraphContext(**base_fields)

    # Mismatched policy_fingerprint
    with pytest.raises(ValidationError):
        _rebuild_with({"policy_fingerprint": "f" * 64})

    # Mismatched policy vs execution pin
    other_policy = build_ablation_rca_policies()["budget_tight_variant"]
    with pytest.raises(ValidationError):
        _rebuild_with(
            {
                "policy": other_policy,
                "policy_fingerprint": compute_policy_fingerprint(other_policy),
            }
        )

    # Mismatched topology_snapshot vs rca_input.source.topology
    drifted_snap = TopologySnapshot.create(
        version=snap.version, nodes=snap.nodes, edges=snap.edges[:-1]
    )
    with pytest.raises(ValidationError):
        _rebuild_with({"topology_snapshot": drifted_snap})

    # Mismatched service_name_to_id subset vs topology_snapshot.nodes
    with pytest.raises(ValidationError):
        _rebuild_with({"service_name_to_id": admitted.service_name_to_id[:-1]})

    # Mismatched member_service_names vs rca_input.source.member_service_ids
    with pytest.raises(ValidationError):
        _rebuild_with({"member_service_names": ("payment-service",)})

    # Mismatched topology_coverage.truncated mirror
    with pytest.raises(ValidationError):
        _rebuild_with(
            {
                "topology_coverage": admitted.topology_coverage.model_copy(
                    update={"truncated": True}
                )
            }
        )

    # Unknown eligible service name must raise ValidationError (never raw KeyError)
    with pytest.raises(ValidationError):
        _rebuild_with(
            {
                "eligible_service_names": (
                    *admitted.eligible_service_names[:-1],
                    "ghost-service",
                )
            }
        )


@pytest.mark.asyncio
async def test_resigned_forged_topology_context_rejected_by_validate_phase5_handoff() -> (
    None
):
    # M1: Mutate topology_context and validly re-sign both BlastRadiusContext and
    # Phase5InvestigationHandoff so decode_phase5_handoff_structural SUCCEEDS,
    # proving validate_phase5_handoff's independent graph-semantic check rejects it.
    req, snap = _build_fixture(member_services=("order-service",))
    payload = json.loads(req.raw_handoff.decode("utf-8"))

    forged_ctx_dict = dict(payload["topology_context"])
    forged_ctx_dict["truncated"] = True
    forged_ctx_dict["truncation_reasons"] = ["hop_limit"]
    forged_ctx_dict["context_fingerprint"] = compute_blast_context_fingerprint(
        forged_ctx_dict
    )
    # Sanity-check that the forged BlastRadiusContext itself validates structurally.
    BlastRadiusContext.model_validate_json(json.dumps(forged_ctx_dict))

    forged_payload = dict(payload)
    forged_payload["topology_context"] = forged_ctx_dict
    resigned_fp = compute_handoff_fingerprint(forged_payload)
    forged_payload["handoff_fingerprint"] = resigned_fp
    forged_payload["handoff_id"] = str(derive_enriched_handoff_id(resigned_fp))
    forged_raw = json.dumps(
        forged_payload, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

    # Confirm structural decoding accepts the forged re-signed envelope.
    decoded = decode_phase5_handoff_structural(forged_raw)
    assert decoded.handoff_fingerprint == resigned_fp

    # Independent pinned admission MUST still reject it via validate_phase5_handoff.
    forged_req = req.model_copy(
        update={
            "raw_handoff": forged_raw,
            "expected_handoff_fingerprint": resigned_fp,
        }
    )
    with pytest.raises(RCAContextAssemblyError) as exc_forged:
        await admit_rca_handoff_and_graph(
            request=forged_req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    assert exc_forged.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )


@pytest.mark.asyncio
async def test_naive_cutoff_provider_errors_cancellation_and_phase4_truncation_mirror() -> (
    None
):
    req, snap = _build_fixture()

    # M2a: Naive observation_cutoff via model_construct rejects pre-dispatch with 0 Neo4j reads.
    spy_driver = _FakeNeo4jDriver(snap)
    spy_provider = Neo4jTopologyProvider(
        driver=spy_driver,  # type: ignore[arg-type]
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
    )
    naive_fields = {
        name: getattr(req, name) for name in RCAContextAdmissionRequest.model_fields
    }
    naive_fields["observation_cutoff"] = datetime(2026, 1, 1, 0, 5, 0)
    naive_req = RCAContextAdmissionRequest.model_construct(**naive_fields)
    with pytest.raises(RCAContextAssemblyError) as exc_naive:
        await admit_rca_handoff_and_graph(
            request=naive_req,
            topology_source=PinnedTopologySource(provider=spy_provider),
        )
    assert exc_naive.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )
    assert spy_driver.read_calls == 0
    assert spy_driver.closed is False

    # M2b: TopologyProviderError -> recoverable CONTEXT_FAILURE, caller driver open.
    err_driver = _FakeNeo4jDriver(snap, raise_exc=TopologyProviderError("neo4j down"))
    err_provider = Neo4jTopologyProvider(
        driver=err_driver,  # type: ignore[arg-type]
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
    )
    with pytest.raises(RCAContextAssemblyError) as exc_err:
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(provider=err_provider)
        )
    assert exc_err.value.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
    )
    assert err_driver.closed is False

    # M2c: TopologyQueryLimitError (> MAX_TOPOLOGY_NODES=4096 from real Neo4jTopologyProvider)
    # -> non-recoverable LIMIT_EXCEEDED, caller driver open.
    lim_driver = _FakeNeo4jDriver(snap)
    lim_driver.node_rows = [lim_driver.node_rows[0]] * 4097
    lim_provider = Neo4jTopologyProvider(
        driver=lim_driver,  # type: ignore[arg-type]
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
    )
    with pytest.raises(RCAContextLimitError) as exc_q_lim:
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(provider=lim_provider)
        )
    assert exc_q_lim.value.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
    )
    assert lim_driver.closed is False

    # M2d: asyncio.CancelledError propagates cleanly without closing caller driver.
    slow_driver = _FakeNeo4jDriver(snap, delay_seconds=1.0)
    slow_provider = Neo4jTopologyProvider(
        driver=slow_driver,  # type: ignore[arg-type]
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
    )
    task = asyncio.create_task(
        admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(provider=slow_provider)
        )
    )
    await asyncio.sleep(0.02)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert slow_driver.closed is False

    # M2e: Phase 4 source.topology_truncated == True mirrors into topology_coverage.truncated
    # even when Task 5.4's own BFS (cap 512) is not truncated.
    req_trunc, snap_trunc = _build_fixture(
        member_services=("order-service",),
        blast_policy=BlastRadiusPolicy(max_hops=1, max_services=2),
    )
    out_trunc = await admit_rca_handoff_and_graph(
        request=req_trunc, topology_source=PinnedTopologySource(snapshot=snap_trunc)
    )
    assert out_trunc.admitted.rca_input.source.topology_truncated is True
    assert out_trunc.admitted.eligible_services_truncated is False
    assert out_trunc.admitted.topology_coverage.truncated is True


# ===========================================================================
# Task 5.4-M1 — Bounded Metrics Reader (ScopedMetricReader & ProviderRequestBudget)
# ===========================================================================


def _vm_export_line(
    *,
    metric: str,
    service: str = "order-service",
    tenant_id: UUID = _TENANT_A,
    environment: str = "production",
    event_id: UUID | None = None,
    run_id: UUID | None = None,
    seed: str = "42",
    scenario_id: str | None = "cpu-saturation",
    status_code: str | None = None,
    outcome: str | None = None,
    values: list[Any] | None = None,
    timestamps_ms: list[Any] | None = None,
    extra_labels: dict[str, Any] | None = None,
    drop_labels: tuple[str, ...] = (),
) -> bytes:
    labels: dict[str, Any] = {
        "__name__": metric,
        "service": service,
        "tenant_id": str(tenant_id),
        "environment": environment,
        "run_id": str(run_id or uuid5(_NS, "vm-run-1")),
        "seed": seed,
        "event_id": str(event_id or uuid5(_NS, f"vm-evt-{metric}-{service}")),
    }
    if scenario_id is not None:
        labels["scenario_id"] = scenario_id
    if status_code is not None:
        labels["status_code"] = status_code
    if outcome is not None:
        labels["outcome"] = outcome
    if extra_labels:
        labels.update(extra_labels)
    for key in drop_labels:
        labels.pop(key, None)
    obj = {
        "metric": labels,
        "values": [85.5] if values is None else values,
        "timestamps": [int((_EPOCH + timedelta(seconds=255)).timestamp() * 1000)]
        if timestamps_ms is None
        else timestamps_ms,
    }
    return (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")


def _build_m1_request(
    *,
    policy: Any = None,
    eligible_services: tuple[str, ...] = (
        "database",
        "inventory-service",
        "notification-service",
        "order-service",
        "payment-service",
    ),
    window_start: datetime | None = None,
    effective_window_end: datetime | None = None,
    reference_last_seen_at: datetime | None = None,
    metric_names: tuple[str, ...] = APPROVED_RCA_METRIC_NAMES,
    watermark_input: ProviderWatermarkInput | None = None,
) -> ScopedMetricReadRequest:
    pol = policy or build_baseline_rca_policy()
    started = _EPOCH + timedelta(seconds=250)
    last_seen = reference_last_seen_at or (_EPOCH + timedelta(seconds=265))
    return ScopedMetricReadRequest(
        tenant_id=_TENANT_A,
        environment="production",
        eligible_service_names=eligible_services,
        window_start=window_start or (started - timedelta(seconds=300)),
        effective_window_end=effective_window_end
        or (last_seen + timedelta(seconds=60)),
        reference_last_seen_at=last_seen,
        policy=pol,
        metric_names=metric_names,
        watermark_input=watermark_input,
    )


class _TrackingAsyncByteStream(httpx.AsyncByteStream):
    """Streaming test double that tracks chunks pulled and response stream closure."""

    def __init__(
        self,
        chunks: list[bytes],
        *,
        delay_per_chunk: float = 0.0,
        entered_event: asyncio.Event | None = None,
    ) -> None:
        self._chunks = chunks
        self._delay = delay_per_chunk
        self._entered = entered_event
        self.chunks_pulled = 0
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            if self._entered is not None:
                self._entered.set()
            if self._delay > 0.0:
                await asyncio.sleep(self._delay)
            self.chunks_pulled += 1
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


@pytest.mark.asyncio
async def test_m1_pre_dispatch_validation_and_from_admitted_context() -> None:
    """Require tenant/environment, approved service scope, UTC filters & policy before dispatch."""
    c1_req, snap = _build_fixture(member_services=("order-service",))
    admitted_out = await admit_rca_handoff_and_graph(
        request=c1_req, topology_source=PinnedTopologySource(snapshot=snap)
    )
    metric_req = ScopedMetricReadRequest.from_admitted_context(admitted_out.admitted)
    assert metric_req.tenant_id == _TENANT_A
    assert metric_req.environment == "production"
    assert metric_req.eligible_service_names == (
        "database",
        "inventory-service",
        "notification-service",
        "order-service",
        "payment-service",
    )
    assert metric_req.window_start == admitted_out.admitted.evidence_window.window_start
    assert (
        metric_req.effective_window_end
        == admitted_out.admitted.evidence_window.effective_window_end
    )

    # Tampered AdmittedGraphContext rejected by from_admitted_context
    tampered_admitted = AdmittedGraphContext.model_construct(
        **{
            **admitted_out.admitted.__dict__,
            "admitted_context_fingerprint": "0" * 64,
        }
    )
    with pytest.raises(RCAContextAssemblyError) as exc_adm:
        ScopedMetricReadRequest.from_admitted_context(tampered_admitted)
    assert exc_adm.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )

    # Direct construction rejects naive UTC, reversed windows, empty scope, unapproved metrics, wrong watermark provider
    pol = build_baseline_rca_policy()
    naive_dt = datetime(2026, 1, 1, 0, 5, 0)
    with pytest.raises(ValidationError):
        ScopedMetricReadRequest(
            tenant_id=_TENANT_A,
            environment="production",
            eligible_service_names=("order-service",),
            window_start=naive_dt,
            effective_window_end=_EPOCH + timedelta(seconds=325),
            reference_last_seen_at=_EPOCH + timedelta(seconds=265),
            policy=pol,
        )
    with pytest.raises(ValidationError):
        ScopedMetricReadRequest(
            tenant_id=_TENANT_A,
            environment="production",
            eligible_service_names=(),
            window_start=_EPOCH,
            effective_window_end=_EPOCH + timedelta(seconds=60),
            reference_last_seen_at=_EPOCH + timedelta(seconds=30),
            policy=pol,
        )
    with pytest.raises(ValidationError):
        ScopedMetricReadRequest(
            tenant_id=_TENANT_A,
            environment="production",
            eligible_service_names=("order-service",),
            window_start=_EPOCH + timedelta(seconds=60),
            effective_window_end=_EPOCH,
            reference_last_seen_at=_EPOCH + timedelta(seconds=30),
            policy=pol,
        )
    with pytest.raises(ValidationError):
        ScopedMetricReadRequest(
            tenant_id=_TENANT_A,
            environment="production",
            eligible_service_names=("order-service",),
            window_start=_EPOCH,
            effective_window_end=_EPOCH + timedelta(seconds=60),
            reference_last_seen_at=_EPOCH + timedelta(seconds=30),
            policy=pol,
            metric_names=("rogue_metric_not_approved",),
        )
    with pytest.raises(ValidationError):
        _build_m1_request(
            watermark_input=ProviderWatermarkInput(
                provider=RCAProviderId.OPENSEARCH_LOGS,
                watermark_at=_EPOCH + timedelta(seconds=265),
            )
        )

    # model_construct tampered request + invalid budgets MUST reject BEFORE any HTTP call
    calls = 0

    def spy_handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, content=b"")

    async with httpx.AsyncClient(transport=httpx.MockTransport(spy_handler)) as client:
        reader = ScopedMetricReader(base_url="http://vm.local", client=client)

        tampered_req = ScopedMetricReadRequest.model_construct(
            **{**metric_req.__dict__, "window_start": naive_dt}
        )
        with pytest.raises(RCAContextAssemblyError) as exc_t:
            await reader.read_metrics(tampered_req)
        assert exc_t.value.failure == RCAFailure(
            stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
        )

        for bad_budget in (float("nan"), float("inf"), float("-inf"), True, "10"):
            with pytest.raises(RCAContextAssemblyError) as exc_b:
                await reader.read_metrics(
                    metric_req,
                    remaining_query_budget_seconds=bad_budget,  # type: ignore[arg-type]
                )
            assert exc_b.value.failure == RCAFailure(
                stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
            )

        # Mismatched budget policy rejects pre-dispatch
        tight_budget = ProviderRequestBudget(
            build_ablation_rca_policies()["budget_tight_variant"]
        )
        with pytest.raises(RCAContextAssemblyError) as exc_m:
            await reader.read_metrics(metric_req, budget=tight_budget)
        assert exc_m.value.failure == RCAFailure(
            stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
        )
        assert calls == 0
        assert client.is_closed is False


def test_m1_selector_escaping_and_deterministic_batch_planning() -> None:
    """Verify exact B1/D54-05 batch partitions and PromQL label/regex escaping."""
    batches_4 = plan_metric_export_batches(APPROVED_RCA_METRIC_NAMES, 4)
    assert batches_4 == (
        METRIC_STATE_BATCH_A,
        METRIC_STATE_BATCH_B,
        METRIC_REQUEST_BATCH_COUNT,
        METRIC_REQUEST_BATCH_DURATION,
    )
    batches_3 = plan_metric_export_batches(APPROVED_RCA_METRIC_NAMES, 3)
    assert len(batches_3) == 3
    assert batches_3[2] == ("http_request_duration_ms", "http_requests_total")

    batches_2 = plan_metric_export_batches(APPROVED_RCA_METRIC_NAMES, 2)
    assert len(batches_2) == 2
    assert len(batches_2[0]) == 9
    assert batches_2[1] == ("http_request_duration_ms", "http_requests_total")

    batches_1 = plan_metric_export_batches(APPROVED_RCA_METRIC_NAMES, 1)
    assert batches_1 == (APPROVED_RCA_METRIC_NAMES,)

    # Escapes regex dot in service name via re.escape + escape_label_value
    sel = build_scoped_metric_export_selector(
        tenant_id=_TENANT_A,
        environment="prod-us",
        eligible_service_names=("svc.v1", "order-service"),
        batch_metrics=("http_requests_total",),
    )
    assert sel == (
        '{__name__=~"^(?:http_requests_total)$",'
        'environment="prod-us",'
        'service=~"^(?:order\\\\-service|svc\\\\.v1)$",'
        f'tenant_id="{_TENANT_A}"}}'
    )
    form = build_metric_export_form_data(
        selector=sel,
        window_start=_EPOCH,
        effective_window_end=_EPOCH + timedelta(seconds=10, milliseconds=250),
    )
    assert form["match[]"] == sel
    assert form["start"] == "2026-01-01T00:00:00Z"
    assert form["end"] == "2026-01-01T00:00:10.250000Z"


@pytest.mark.asyncio
async def test_m1_baseline_four_batch_export_exact_timestamps_and_truth_stripping() -> (
    None
):
    """4-batch POST /api/v1/export preserves sub-second UTC boundaries and strips truth/sim labels."""
    req = _build_m1_request()
    captured: list[httpx.Request] = []
    start_ms = int(req.window_start.timestamp() * 1000)
    end_ms = int(req.effective_window_end.timestamp() * 1000)
    subsec_ms = int(
        (_EPOCH + timedelta(seconds=255, milliseconds=347)).timestamp() * 1000
    )

    ev1 = uuid5(_NS, "m1-ok-1")
    ev2 = uuid5(_NS, "m1-ok-2")
    ev3 = uuid5(_NS, "m1-ok-3")

    def handler(http_req: httpx.Request) -> httpx.Response:
        captured.append(http_req)
        assert http_req.method == "POST"
        assert http_req.url.path == "/api/v1/export"
        assert "application/x-www-form-urlencoded" in http_req.headers.get(
            "content-type", ""
        )
        form = parse_qs(http_req.content.decode("utf-8"))
        selector = form["match[]"][0]
        assert f'tenant_id="{_TENANT_A}"' in selector
        assert 'environment="production"' in selector
        assert "api-gateway" not in selector
        assert "client" not in selector
        assert form["start"][0] == req.window_start.isoformat().replace("+00:00", "Z")
        assert form["end"][0] == req.effective_window_end.isoformat().replace(
            "+00:00", "Z"
        )

        idx = len(captured)
        if idx == 1:
            body = _vm_export_line(
                metric="simulated_cpu_utilization_pct",
                service="order-service",
                event_id=ev1,
                values=[88.25],
                timestamps_ms=[start_ms],
            )
            return httpx.Response(200, content=body)
        if idx == 3:
            body = _vm_export_line(
                metric="http_requests_total",
                service="payment-service",
                event_id=ev2,
                status_code="500",
                outcome="error",
                values=[1],
                timestamps_ms=[subsec_ms],
            ) + _vm_export_line(
                metric="http_requests_total",
                service="database",
                event_id=ev3,
                status_code="200",
                outcome="ok",
                values=[1],
                timestamps_ms=[end_ms],
            )
            return httpx.Response(200, content=body)
        # Empty batches return HTTP 200 with empty body (FS-02)
        return httpx.Response(200, content=b"")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        reader = ScopedMetricReader(base_url="http://vm.local", client=client)
        res = await reader.read_metrics(req)
        assert client.is_closed is False

    assert len(captured) == 4
    assert res.coverage.available is True
    assert res.coverage.reason is None
    assert res.coverage.truncated is False
    assert res.failure is None
    assert res.watermark_status == "NOT_REPORTED"
    assert res.accounting.requests_charged == 4
    assert res.accounting.requests_dispatched == 4
    assert res.accounting.batches_planned == 4
    assert res.accounting.batches_completed == 4
    assert res.accounting.raw_samples_parsed == 3
    assert res.accounting.unique_samples_retained == 3
    assert res.accounting.duplicate_samples_deduped == 0

    assert [s.event_id for s in res.samples] == [ev1, ev2, ev3]
    assert res.samples[0].timestamp == req.window_start
    assert res.samples[1].timestamp == _EPOCH + timedelta(seconds=255, milliseconds=347)
    assert res.samples[2].timestamp == req.effective_window_end
    # Verify wire-only seed/scenario_id/run_id stripped from ProjectedRuntimeMetric
    dumped = res.samples[0].model_dump(mode="json")
    assert "seed" not in dumped
    assert "scenario_id" not in dumped
    assert "run_id" not in dumped

    # Pure known-empty provider returns available=True, 0 samples (FS-02)
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=b""))
    ) as empty_client:
        empty_res = await ScopedMetricReader(
            base_url="http://vm.local", client=empty_client
        ).read_metrics(req)
        assert empty_res.coverage.available is True
        assert empty_res.coverage.reason is None
        assert empty_res.coverage.truncated is False
        assert empty_res.samples == ()
        assert empty_res.failure is None


@pytest.mark.asyncio
async def test_m1_foreign_scope_and_out_of_window_rows_reject_fail_closed() -> None:
    """Exit check: foreign tenant/env, out-of-scope service, unrequested metric & out-of-window rows reject."""
    req = _build_m1_request()
    start_ms = int(req.window_start.timestamp() * 1000)
    end_ms = int(req.effective_window_end.timestamp() * 1000)
    ok_batch1 = _vm_export_line(
        metric="simulated_cpu_utilization_pct",
        service="order-service",
        event_id=uuid5(_NS, "b1-good"),
        timestamps_ms=[start_ms + 5000],
    )

    bad_batch2_cases = [
        # Foreign tenant_id
        _vm_export_line(
            metric="simulated_error_rate",
            tenant_id=_TENANT_B,
            timestamps_ms=[start_ms + 5000],
        ),
        # Foreign environment
        _vm_export_line(
            metric="simulated_error_rate",
            environment="staging",
            timestamps_ms=[start_ms + 5000],
        ),
        # Out-of-scope upstream service (api-gateway excluded for order-only incident)
        _vm_export_line(
            metric="simulated_error_rate",
            service="api-gateway",
            timestamps_ms=[start_ms + 5000],
        ),
        # Unknown service not in topology scope
        _vm_export_line(
            metric="simulated_error_rate",
            service="rogue-service",
            timestamps_ms=[start_ms + 5000],
        ),
        # Unrequested metric returned inside State Batch B
        _vm_export_line(
            metric="http_requests_total",
            service="order-service",
            timestamps_ms=[start_ms + 5000],
        ),
        # Window start - 1ms (pre-window lookbehind leakage)
        _vm_export_line(
            metric="simulated_error_rate",
            timestamps_ms=[start_ms - 1],
        ),
        # Effective window end + 1ms (post-window / post-cutoff leakage)
        _vm_export_line(
            metric="simulated_error_rate",
            timestamps_ms=[end_ms + 1],
        ),
        # Empty-values series with foreign tenant_id still rejects
        _vm_export_line(
            metric="simulated_error_rate",
            tenant_id=_TENANT_B,
            values=[],
            timestamps_ms=[],
        ),
    ]

    for bad_payload in bad_batch2_cases:
        batch_num = 0

        def handler(_: httpx.Request, bad: bytes = bad_payload) -> httpx.Response:
            nonlocal batch_num
            batch_num += 1
            return httpx.Response(200, content=ok_batch1 if batch_num == 1 else bad)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            res = await ScopedMetricReader(
                base_url="http://vm.local", client=client
            ).read_metrics(req)
            assert res.coverage.available is False
            assert res.coverage.reason == MissingReason.PROVIDER_FAILURE
            assert res.coverage.truncated is False
            # Batch 1 rows MUST be discarded when Batch 2 rejects (CR-02 / models.py:393)
            assert res.samples == ()
            assert res.failure == RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
            )
            assert res.accounting.requests_charged == 2
            assert res.accounting.unique_samples_retained == 0
            assert client.is_closed is False


@pytest.mark.asyncio
async def test_m1_duplicate_and_reordered_pages_preserve_exact_evidence() -> None:
    """Exit check: duplicate/reordered pages cannot silently lose or inflate evidence; conflicts fail closed."""
    req = _build_m1_request()
    t1 = int((_EPOCH + timedelta(seconds=251)).timestamp() * 1000)
    t2 = int((_EPOCH + timedelta(seconds=252)).timestamp() * 1000)
    t3 = int((_EPOCH + timedelta(seconds=253)).timestamp() * 1000)
    ev1 = uuid5(_NS, "dup-1")
    ev2 = uuid5(_NS, "dup-2")
    ev3 = uuid5(_NS, "dup-3")

    line_cpu = _vm_export_line(
        metric="simulated_cpu_utilization_pct",
        event_id=ev1,
        values=[91.0],
        timestamps_ms=[t1],
    )
    line_mem = _vm_export_line(
        metric="simulated_memory_utilization_pct",
        event_id=ev2,
        values=[62.5],
        timestamps_ms=[t2],
    )
    line_err = _vm_export_line(
        metric="simulated_error_rate",
        event_id=ev3,
        values=[0.25],
        timestamps_ms=[t3],
    )

    # Order A: canonical order, zero duplicates
    def handler_clean(http_req: httpx.Request) -> httpx.Response:
        form = parse_qs(http_req.content.decode("utf-8"))
        sel = form["match[]"][0]
        if "simulated_cpu_utilization_pct" in sel:
            return httpx.Response(200, content=line_cpu + line_mem)
        if "simulated_error_rate" in sel:
            return httpx.Response(200, content=line_err)
        return httpx.Response(200, content=b"")

    # Order B: reversed NDJSON lines + duplicate identical event_id within batch & repeated series
    def handler_reordered_and_dup(http_req: httpx.Request) -> httpx.Response:
        form = parse_qs(http_req.content.decode("utf-8"))
        sel = form["match[]"][0]
        if "simulated_cpu_utilization_pct" in sel:
            return httpx.Response(
                200, content=line_mem + line_cpu + line_mem + line_cpu
            )
        if "simulated_error_rate" in sel:
            # Same event_id repeated inside same series arrays as identical (ts, val)
            dup_err = _vm_export_line(
                metric="simulated_error_rate",
                event_id=ev3,
                values=[0.25, 0.25],
                timestamps_ms=[t3, t3],
            )
            return httpx.Response(200, content=dup_err)
        return httpx.Response(200, content=b"")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_clean)) as c1:
        res_clean = await ScopedMetricReader(
            base_url="http://vm.local", client=c1
        ).read_metrics(req)
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler_reordered_and_dup)
    ) as c2:
        res_dup = await ScopedMetricReader(
            base_url="http://vm.local", client=c2
        ).read_metrics(req)

    assert res_clean.coverage.available is True
    assert res_dup.coverage.available is True
    # Exact same deduplicated canonical sample tuple (zero loss, zero inflation)
    assert res_dup.samples == res_clean.samples
    assert len(res_dup.samples) == 3
    assert res_dup.accounting.raw_samples_parsed == 6
    assert res_dup.accounting.unique_samples_retained == 3
    assert res_dup.accounting.duplicate_samples_deduped == 3

    # Conflicting duplicate event_id (same event_id, different value) MUST fail closed
    conflict_line = _vm_export_line(
        metric="simulated_cpu_utilization_pct",
        event_id=ev1,
        values=[99.9],
        timestamps_ms=[t1],
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=line_cpu + conflict_line)
        )
    ) as c_conflict:
        res_conflict = await ScopedMetricReader(
            base_url="http://vm.local", client=c_conflict
        ).read_metrics(req)
        assert res_conflict.coverage.available is False
        assert res_conflict.coverage.reason == MissingReason.PROVIDER_FAILURE
        assert res_conflict.samples == ()
        assert res_conflict.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
        )


@pytest.mark.asyncio
async def test_m1_streaming_byte_limit_enforced_before_full_allocation() -> None:
    """Exit check: 2 MiB streaming ceiling aborts before full allocation and preserves caller client."""
    # Use a tight 8 KiB max_streamed_response_bytes / 4 KiB chunk policy for fast deterministic proof,
    # PLUS verify exact 2,097,152 vs 2,097,153 bytes under default 2 MiB policy.
    pol_default = build_baseline_rca_policy()
    req_default = _build_m1_request(
        policy=pol_default, metric_names=("http_requests_total",)
    )
    ts_ms = int((_EPOCH + timedelta(seconds=255)).timestamp() * 1000)
    one_valid_line = _vm_export_line(
        metric="http_requests_total",
        event_id=uuid5(_NS, "stream-2mb-ok"),
        values=[1],
        timestamps_ms=[ts_ms],
    )

    # Exact 2,097,152 bytes (padded with trailing whitespace newlines) succeeds!
    exact_limit = pol_default.query_budget.max_streamed_response_bytes
    assert exact_limit == 2 * 1024 * 1024
    exact_pad = b"\n" * (exact_limit - len(one_valid_line))
    exact_chunks = [
        (one_valid_line + exact_pad)[i : i + 65_536]
        for i in range(0, exact_limit, 65_536)
    ]
    exact_stream = _TrackingAsyncByteStream(exact_chunks)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, stream=exact_stream)
        )
    ) as client_ok:
        res_ok = await ScopedMetricReader(
            base_url="http://vm.local", client=client_ok
        ).read_metrics(req_default)
        assert res_ok.coverage.available is True
        assert len(res_ok.samples) == 1
        assert res_ok.accounting.total_bytes_read == exact_limit
        assert exact_stream.closed is True
        assert client_ok.is_closed is False

    # 2,097,153-byte stream inside a 100-chunk (6.4 MiB) payload aborts IMMEDIATELY at chunk 33!
    huge_chunks = [b"x" * 65_536 for _ in range(100)]
    huge_stream = _TrackingAsyncByteStream(huge_chunks)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=huge_stream))
    ) as client_big:
        res_big = await ScopedMetricReader(
            base_url="http://vm.local", client=client_big
        ).read_metrics(req_default)
        assert res_big.coverage.available is False
        assert res_big.coverage.reason == MissingReason.PROVIDER_FAILURE
        assert res_big.samples == ()
        assert res_big.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
        )
        # Aborted right after crossing 2 MiB (33 * 64 KiB), NEVER pulled all 100 chunks!
        assert huge_stream.chunks_pulled == 33
        assert huge_stream.closed is True
        assert client_big.is_closed is False

    # Declared Content-Length > 2 MiB aborts BEFORE pulling even 1 chunk!
    decl_stream = _TrackingAsyncByteStream([b"x" * 1024])
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                headers={"Content-Length": str(exact_limit + 1)},
                stream=decl_stream,
            )
        )
    ) as client_decl:
        res_decl = await ScopedMetricReader(
            base_url="http://vm.local", client=client_decl
        ).read_metrics(req_default)
        assert res_decl.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
        )
        assert decl_stream.chunks_pulled == 0
        assert decl_stream.closed is True
        assert client_decl.is_closed is False

    # Single JSON line split across arbitrary chunk boundaries parses cleanly
    split_chunks = [one_valid_line[:17], one_valid_line[17:55], one_valid_line[55:]]
    split_stream = _TrackingAsyncByteStream(split_chunks)
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, stream=split_stream)
        )
    ) as client_split:
        res_split = await ScopedMetricReader(
            base_url="http://vm.local", client=client_split
        ).read_metrics(req_default)
        assert res_split.coverage.available is True
        assert len(res_split.samples) == 1


@pytest.mark.asyncio
async def test_m1_row_cap_truncation_and_early_abort() -> None:
    """Exit check: ==max_rows marks truncated=True; (max_rows+1) aborts early with LIMIT_EXCEEDED."""
    base_pol = build_baseline_rca_policy()
    small_row_pol = base_pol.model_copy(
        update={
            "query_budget": RCAQueryBudgetPolicy(max_rows_per_request=5),
        }
    )
    req = _build_m1_request(
        policy=small_row_pol,
        metric_names=("simulated_cpu_utilization_pct", "simulated_error_rate"),
    )
    base_ms = int((_EPOCH + timedelta(seconds=250)).timestamp() * 1000)

    def make_lines(metric: str, count: int) -> list[bytes]:
        return [
            _vm_export_line(
                metric=metric,
                event_id=uuid5(_NS, f"rowcap-{metric}-{i}"),
                values=[float(i + 1)],
                timestamps_ms=[base_ms + i * 1000],
            )
            for i in range(count)
        ]

    # Exact max_rows (5) in Batch 1 -> available=True, truncated=True (FS-07), Batch 2 still runs!
    def handler_eq(http_req: httpx.Request) -> httpx.Response:
        sel = parse_qs(http_req.content.decode("utf-8"))["match[]"][0]
        if "simulated_cpu_utilization_pct" in sel:
            return httpx.Response(
                200, content=b"".join(make_lines("simulated_cpu_utilization_pct", 5))
            )
        return httpx.Response(
            200, content=b"".join(make_lines("simulated_error_rate", 2))
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_eq)) as c_eq:
        res_eq = await ScopedMetricReader(
            base_url="http://vm.local", client=c_eq
        ).read_metrics(req)
        assert res_eq.coverage.available is True
        assert res_eq.coverage.reason is None
        assert res_eq.coverage.truncated is True
        assert len(res_eq.samples) == 7
        assert res_eq.failure is None

    # 6th sample (max_rows + 1) inside a 20-chunk (64 KiB/chunk) stream aborts early on chunk 6!
    overflow_chunks = [
        line.ljust(65_536, b"\n")
        for line in make_lines("simulated_cpu_utilization_pct", 20)
    ]
    overflow_stream = _TrackingAsyncByteStream(overflow_chunks)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, stream=overflow_stream)
        )
    ) as c_over:
        res_over = await ScopedMetricReader(
            base_url="http://vm.local", client=c_over
        ).read_metrics(req)
        assert res_over.coverage.available is False
        assert res_over.coverage.reason == MissingReason.PROVIDER_FAILURE
        assert res_over.coverage.truncated is False
        assert res_over.samples == ()
        assert res_over.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
        )
        assert overflow_stream.chunks_pulled == 6
        assert res_over.accounting.raw_samples_parsed == 6
        assert overflow_stream.closed is True
        assert c_over.is_closed is False


@pytest.mark.asyncio
async def test_m1_request_accounting_no_borrowing_and_budget_tight() -> None:
    """Exit check: budget_tight_variant never borrows unused topology slots; global cap truncates."""
    tight_pol = build_ablation_rca_policies()["budget_tight_variant"]
    req_tight = _build_m1_request(policy=tight_pol)

    # Pre-pinned in-memory topology charged 0 slots -> total remaining is 4, but vm_cap is strictly 2!
    budget = ProviderRequestBudget(
        tight_pol, initial_charged={RCAProviderId.TOPOLOGY: 0}
    )
    dispatched = 0

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal dispatched
        dispatched += 1
        return httpx.Response(200, content=b"")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await ScopedMetricReader(
            base_url="http://vm.local", client=client
        ).read_metrics(req_tight, budget=budget)

    assert res.coverage.available is True
    assert res.coverage.truncated is False
    assert dispatched == 2
    assert res.accounting.requests_charged == 2
    assert budget.charged_for(RCAProviderId.VICTORIAMETRICS) == 2
    assert budget.total_charged == 2
    # Attempting a 3rd VM slot MUST fail CAP_EXHAUSTED (no borrowing from topology or logs!)
    assert budget.remaining_for(RCAProviderId.VICTORIAMETRICS) == 0
    assert budget.reserve_request(RCAProviderId.VICTORIAMETRICS) == (
        "CAP_EXHAUSTED",
        0.0,
    )

    # Global cap allows only 1 of 2 planned VM batches -> Batch 1 succeeds, Batch 2 skipped -> truncated=True
    tight_budget_1left = ProviderRequestBudget(
        tight_pol,
        initial_charged={
            RCAProviderId.TOPOLOGY: 1,
            RCAProviderId.OPENSEARCH_LOGS: 1,
            RCAProviderId.VICTORIAMETRICS: 1,
        },
    )
    dispatched_1 = 0

    def handler_1(_: httpx.Request) -> httpx.Response:
        nonlocal dispatched_1
        dispatched_1 += 1
        return httpx.Response(200, content=b"")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_1)) as c_one:
        res_one = await ScopedMetricReader(
            base_url="http://vm.local", client=c_one
        ).read_metrics(req_tight, budget=tight_budget_1left)
        assert dispatched_1 == 1
        assert res_one.coverage.available is True
        assert res_one.coverage.truncated is True
        assert res_one.accounting.batches_planned == 2
        assert res_one.accounting.batches_completed == 1

    # 0 slots left before Batch 1 -> 0 HTTP calls dispatched, fail-closed PROVIDER_FAILURE
    exhausted_budget = ProviderRequestBudget(
        tight_pol,
        initial_charged={
            RCAProviderId.TOPOLOGY: 1,
            RCAProviderId.VICTORIAMETRICS: 2,
            RCAProviderId.OPENSEARCH_LOGS: 1,
        },
    )
    dispatched_0 = 0

    def handler_0(_: httpx.Request) -> httpx.Response:
        nonlocal dispatched_0
        dispatched_0 += 1
        return httpx.Response(200, content=b"")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_0)) as c_zero:
        res_zero = await ScopedMetricReader(
            base_url="http://vm.local", client=c_zero
        ).read_metrics(req_tight, budget=exhausted_budget)
        assert dispatched_0 == 0
        assert res_zero.coverage.available is False
        assert res_zero.coverage.reason == MissingReason.PROVIDER_FAILURE
        assert res_zero.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
        )


@pytest.mark.asyncio
async def test_m1_timeouts_monotonic_deadlines_zero_retries_and_cancellation() -> None:
    """Exit check: monotonic deadlines, 0 retries on outage/5xx/4xx, slow-stream timeout & cancellation."""
    req = _build_m1_request()
    ts_ms = int((_EPOCH + timedelta(seconds=255)).timestamp() * 1000)

    # 1. Expired budget pre-dispatch -> 0 HTTP calls, recoverable CONTEXT_FAILURE (FS-11)
    calls_expired = 0

    def spy_expired(_: httpx.Request) -> httpx.Response:
        nonlocal calls_expired
        calls_expired += 1
        return httpx.Response(200, content=b"")

    async with httpx.AsyncClient(transport=httpx.MockTransport(spy_expired)) as c_exp:
        res_exp = await ScopedMetricReader(
            base_url="http://vm.local", client=c_exp
        ).read_metrics(req, remaining_query_budget_seconds=0.0)
        assert calls_expired == 0
        assert res_exp.accounting.requests_charged == 0
        assert res_exp.coverage.available is False
        assert res_exp.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
        )

    # 2. Monotonic clock expires between Batch 1 and Batch 2 -> Batch 1 discarded, 0 refund
    now_ns = 1_000_000_000

    def fake_clock() -> int:
        return now_ns

    budget_clk = ProviderRequestBudget(
        req.policy, remaining_query_budget_seconds=2.0, clock_ns=fake_clock
    )
    batch_calls = 0

    def handler_advance(_: httpx.Request) -> httpx.Response:
        nonlocal now_ns, batch_calls
        batch_calls += 1
        now_ns += 3_000_000_000  # advance 3s past 2s query budget
        return httpx.Response(
            200,
            content=_vm_export_line(
                metric="simulated_cpu_utilization_pct",
                event_id=uuid5(_NS, "clk-b1"),
                timestamps_ms=[ts_ms],
            ),
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler_advance)
    ) as c_clk:
        res_clk = await ScopedMetricReader(
            base_url="http://vm.local", client=c_clk
        ).read_metrics(req, budget=budget_clk)
        assert batch_calls == 1
        assert budget_clk.charged_for(RCAProviderId.VICTORIAMETRICS) == 1
        assert res_clk.samples == ()
        assert res_clk.coverage.available is False
        assert res_clk.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
        )

    # 3. Connection error & transient 429/503 -> exactly 1 attempt (0 retries), recoverable=True
    for kind in ("connect", 408, 429, 503):
        attempts = 0

        def transient_handler(_: httpx.Request, k: Any = kind) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if k == "connect":
                raise httpx.ConnectError("connection refused")
            return httpx.Response(int(k), text="transient error")

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(transient_handler)
        ) as c_tr:
            res_tr = await ScopedMetricReader(
                base_url="http://vm.local", client=c_tr
            ).read_metrics(req)
            assert attempts == 1
            assert res_tr.accounting.requests_charged == 1
            assert res_tr.coverage.available is False
            assert res_tr.failure == RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
            )
            assert c_tr.is_closed is False

    # 4. Permanent 4xx / 3xx -> exactly 1 attempt (0 retries), recoverable=False (FS-12)
    for status_code in (302, 400, 401, 403, 404):
        attempts_p = 0

        def perm_handler(_: httpx.Request, sc: int = status_code) -> httpx.Response:
            nonlocal attempts_p
            attempts_p += 1
            return httpx.Response(sc, text="permanent error")

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(perm_handler)
        ) as c_pm:
            res_pm = await ScopedMetricReader(
                base_url="http://vm.local", client=c_pm
            ).read_metrics(req)
            assert attempts_p == 1
            assert res_pm.coverage.available is False
            assert res_pm.failure == RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
            )
            assert c_pm.is_closed is False

    # 5. Slow-drip stream exceeding per-request timeout -> FS-11, stream closed, client open
    slow_stream = _TrackingAsyncByteStream([b"{}\n", b"{}\n"], delay_per_chunk=0.25)
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=slow_stream))
    ) as c_slow:
        res_slow = await ScopedMetricReader(
            base_url="http://vm.local", client=c_slow
        ).read_metrics(req, remaining_query_budget_seconds=0.05)
        assert res_slow.coverage.available is False
        assert res_slow.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
        )
        assert slow_stream.closed is True
        assert c_slow.is_closed is False

    # 6. asyncio.CancelledError propagates cleanly, closes response stream, preserves client open
    entered = asyncio.Event()
    cancel_stream = _TrackingAsyncByteStream(
        [b"{}\n"], delay_per_chunk=5.0, entered_event=entered
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, stream=cancel_stream)
        )
    ) as c_cancel:
        reader_cancel = ScopedMetricReader(base_url="http://vm.local", client=c_cancel)
        task = asyncio.create_task(reader_cancel.read_metrics(req))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert cancel_stream.closed is True
        assert c_cancel.is_closed is False


@pytest.mark.asyncio
async def test_m1_freshness_watermarks_and_response_validation() -> None:
    """Verify deterministic watermark lag (-60s fresh vs -61s stale) and strict response/truth validation."""
    last_seen = _EPOCH + timedelta(seconds=265)
    ts_ms = int((_EPOCH + timedelta(seconds=255)).timestamp() * 1000)
    good_line = _vm_export_line(
        metric="simulated_cpu_utilization_pct",
        event_id=uuid5(_NS, "wm-good"),
        timestamps_ms=[ts_ms],
    )

    # 1. Exact -60s pre-supplied watermark -> FRESH
    req_fresh = _build_m1_request(
        reference_last_seen_at=last_seen,
        metric_names=("simulated_cpu_utilization_pct",),
        watermark_input=ProviderWatermarkInput(
            provider=RCAProviderId.VICTORIAMETRICS,
            watermark_at=last_seen - timedelta(seconds=60),
        ),
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=good_line))
    ) as c_fr:
        res_fr = await ScopedMetricReader(
            base_url="http://vm.local", client=c_fr
        ).read_metrics(req_fresh)
        assert res_fr.coverage.available is True
        assert res_fr.watermark_status == "FRESH"
        assert res_fr.staleness_reason is None
        assert len(res_fr.samples) == 1

    # 2. Pre-supplied -61s watermark -> STALE (FS-06: 0 HTTP calls, UNAVAILABLE, failure=None)
    calls_stale = 0

    def spy_stale(_: httpx.Request) -> httpx.Response:
        nonlocal calls_stale
        calls_stale += 1
        return httpx.Response(200, content=good_line)

    req_stale = _build_m1_request(
        reference_last_seen_at=last_seen,
        watermark_input=ProviderWatermarkInput(
            provider=RCAProviderId.VICTORIAMETRICS,
            watermark_at=last_seen - timedelta(seconds=61),
        ),
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(spy_stale)) as c_st:
        res_st = await ScopedMetricReader(
            base_url="http://vm.local", client=c_st
        ).read_metrics(req_stale)
        assert calls_stale == 0
        assert res_st.coverage == ProviderCoverage(
            provider="victoriametrics",
            available=False,
            reason=MissingReason.UNAVAILABLE,
            truncated=False,
        )
        assert res_st.samples == ()
        assert res_st.failure is None
        assert res_st.watermark_status == "STALE"
        assert res_st.staleness_reason == "PROVIDER_WATERMARK_STALE"

    # 3. Header-reported stale watermark on Batch 1 short-circuits (1 call, discards rows, FS-06)
    hdr_calls = 0
    stale_hdr = (last_seen - timedelta(seconds=61)).isoformat().replace("+00:00", "Z")

    def hdr_stale_handler(_: httpx.Request) -> httpx.Response:
        nonlocal hdr_calls
        hdr_calls += 1
        return httpx.Response(
            200,
            headers={WATERMARK_HEADER_NAME: stale_hdr},
            content=good_line,
        )

    req_hdr = _build_m1_request(reference_last_seen_at=last_seen)
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(hdr_stale_handler)
    ) as c_hs:
        res_hs = await ScopedMetricReader(
            base_url="http://vm.local", client=c_hs
        ).read_metrics(req_hdr)
        assert hdr_calls == 1
        assert res_hs.coverage.available is False
        assert res_hs.coverage.reason == MissingReason.UNAVAILABLE
        assert res_hs.samples == ()
        assert res_hs.failure is None
        assert res_hs.watermark_status == "STALE"
        assert res_hs.staleness_reason == "PROVIDER_WATERMARK_STALE"

    # 4. Malformed / naive watermark header fails closed (FS-12)
    for bad_wm in (
        "2026-01-01T00:04:00",
        "not-a-timestamp",
        "2026-01-01T05:34:00+05:30",
    ):
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _, bw=bad_wm: httpx.Response(
                    200, headers={WATERMARK_HEADER_NAME: bw}, content=good_line
                )
            )
        ) as c_bw:
            res_bw = await ScopedMetricReader(
                base_url="http://vm.local", client=c_bw
            ).read_metrics(req_hdr)
            assert res_bw.coverage.available is False
            assert res_bw.coverage.reason == MissingReason.PROVIDER_FAILURE
            assert res_bw.failure == RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
            )

    # 5. Malformed payloads, non-finite/-0.0 values, undeclared/truth labels, masquerades -> fail closed
    req_single = _build_m1_request(metric_names=("simulated_cpu_utilization_pct",))
    bad_bodies: list[bytes] = [
        b"not json\n",
        b"\xff\xfe\xfd\n",
        b'{"metric":{},"metric":{},"values":[],"timestamps":[]}\n',
        (
            f'{{"metric":{{"__name__":"simulated_cpu_utilization_pct","service":"order-service",'
            f'"tenant_id":"{_TENANT_A}","environment":"production","run_id":"{uuid5(_NS, "r1")}",'
            f'"seed":"42","event_id":"{uuid5(_NS, "e-nan")}"}},"values":[NaN],"timestamps":[{ts_ms}]}}\n'
        ).encode("utf-8"),
        _vm_export_line(
            metric="simulated_cpu_utilization_pct",
            values=[-0.0],
            timestamps_ms=[ts_ms],
        ),
        _vm_export_line(
            metric="simulated_cpu_utilization_pct",
            values=[True],
            timestamps_ms=[ts_ms],
        ),
        _vm_export_line(
            metric="simulated_cpu_utilization_pct",
            timestamps_ms=[float(ts_ms)],
        ),
        _vm_export_line(
            metric="simulated_cpu_utilization_pct",
            timestamps_ms=[True],
        ),
        _vm_export_line(
            metric="simulated_cpu_utilization_pct",
            values=[80.0, 81.0],
            timestamps_ms=[ts_ms],
        ),
        _vm_export_line(
            metric="simulated_cpu_utilization_pct",
            drop_labels=("event_id",),
            timestamps_ms=[ts_ms],
        ),
        _vm_export_line(
            metric="simulated_cpu_utilization_pct",
            extra_labels={"expected_root_cause": "database"},
            timestamps_ms=[ts_ms],
        ),
        _vm_export_line(
            metric="simulated_cpu_utilization_pct",
            extra_labels={"fault_id": "f-1"},
            timestamps_ms=[ts_ms],
        ),
        _vm_export_line(
            metric="simulated_cpu_utilization_pct",
            extra_labels={"undeclared_extra": "x"},
            timestamps_ms=[ts_ms],
        ),
        _vm_export_line(
            metric="simulated_cpu_utilization_pct",
            outcome="fault_injected",
            timestamps_ms=[ts_ms],
        ),
        _vm_export_line(
            metric="simulated_cpu_utilization_pct",
            extra_labels={"event_id": str(uuid5(_NS, "upper-uuid")).upper()},
            timestamps_ms=[ts_ms],
        ),
    ]
    for bad_body in bad_bodies:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _, bb=bad_body: httpx.Response(200, content=bb)
            )
        ) as c_bad:
            res_bad = await ScopedMetricReader(
                base_url="http://vm.local", client=c_bad
            ).read_metrics(req_single)
            assert res_bad.coverage.available is False
            assert res_bad.coverage.reason == MissingReason.PROVIDER_FAILURE
            assert res_bad.samples == ()
            assert res_bad.failure == RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
            )


@pytest.mark.asyncio
async def test_m1_canonical_traffic_surge_fits_under_1000_per_batch_baseline_vs_tight() -> (
    None
):
    """B1 proof: real ScenarioRunner traffic-surge (3,290 metrics) passes 4-batch baseline cleanly; tight hits LIMIT_EXCEEDED."""
    from app.simulator.runtime.runner import ScenarioRunner
    from app.telemetry.schemas import EventType

    runner = ScenarioRunner()
    sim_result = await runner.run(
        "traffic-surge",
        run_id=uuid5(_NS, "m1-traffic-surge"),
        run_start_time=_EPOCH,
        seed=101,
    )
    metric_events = [
        ev for ev in sim_result.telemetry_events if ev.event_type == EventType.METRIC
    ]
    assert len(metric_events) == 3290

    # Group exported NDJSON lines by (metric, service) for the 6 non-external canonical services
    # (ServiceType.EXTERNAL "client" is always excluded from eligible_service_names per D54-02/B3).
    tenant_id = metric_events[0].tenant_id
    environment = metric_events[0].environment
    eligible_services = tuple(
        sorted({ev.service for ev in metric_events if ev.service != "client"})
    )
    assert len(eligible_services) == 6
    non_external_events = [
        ev for ev in metric_events if ev.service in eligible_services
    ]
    assert len(non_external_events) == 3020
    min_t = min(ev.event_time for ev in non_external_events)
    max_t = max(ev.event_time for ev in non_external_events)

    lines_by_metric: dict[str, list[bytes]] = {}
    for ev in non_external_events:
        m_name = str(ev.payload["metric_name"])
        raw_val = ev.payload["value"]
        val = (1.0 if raw_val else 0.0) if isinstance(raw_val, bool) else float(raw_val)
        line = _vm_export_line(
            metric=m_name,
            service=ev.service,
            tenant_id=ev.tenant_id,
            environment=ev.environment,
            event_id=ev.event_id,
            run_id=sim_result.run_id,
            seed="101",
            scenario_id="traffic-surge",
            status_code=(
                str(ev.payload["status_code"])
                if ev.payload.get("status_code") is not None
                else None
            ),
            outcome=(
                str(ev.payload["outcome"])
                if ev.payload.get("outcome") is not None
                else None
            ),
            values=[val],
            timestamps_ms=[int(ev.event_time.timestamp() * 1000)],
        )
        lines_by_metric.setdefault(m_name, []).append(line)

    def serve_export(http_req: httpx.Request) -> httpx.Response:
        selector = parse_qs(http_req.content.decode("utf-8"))["match[]"][0]
        chunks: list[bytes] = []
        for m_name, m_lines in sorted(lines_by_metric.items()):
            if m_name in selector:
                chunks.extend(m_lines)
        return httpx.Response(200, content=b"".join(chunks))

    # Baseline (vm_cap=4): ALL 4 batches strictly < 1,000 samples (max 900 in Batch 2) -> 3,020 retained!
    req_base = ScopedMetricReadRequest(
        tenant_id=tenant_id,
        environment=environment,
        eligible_service_names=eligible_services,
        window_start=min_t,
        effective_window_end=max_t,
        reference_last_seen_at=max_t,
        policy=build_baseline_rca_policy(),
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(serve_export)) as c_base:
        res_base = await ScopedMetricReader(
            base_url="http://vm.local", client=c_base
        ).read_metrics(req_base)
        assert res_base.coverage.available is True
        assert res_base.coverage.truncated is False
        assert res_base.failure is None
        assert len(res_base.samples) == 3020
        assert res_base.accounting.requests_charged == 4

    # Budget-tight (vm_cap=2): Batch 1 combines all 9 state metrics (1,620 > 1,000 samples) -> LIMIT_EXCEEDED
    req_tight = ScopedMetricReadRequest(
        tenant_id=tenant_id,
        environment=environment,
        eligible_service_names=eligible_services,
        window_start=min_t,
        effective_window_end=max_t,
        reference_last_seen_at=max_t,
        policy=build_ablation_rca_policies()["budget_tight_variant"],
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(serve_export)
    ) as c_tight:
        res_tight = await ScopedMetricReader(
            base_url="http://vm.local", client=c_tight
        ).read_metrics(req_tight)
        assert res_tight.coverage.available is False
        assert res_tight.samples == ()
        assert res_tight.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
        )


@pytest.mark.asyncio
async def test_m1_r1_lookahead_policy_bound_and_exclusive_budget_args() -> None:
    """B1 & B2: enforce policy.window.lookahead_seconds bound and mutual exclusion with budget."""
    pol = build_baseline_rca_policy()
    assert pol.window.lookahead_seconds == 60
    last_seen = _EPOCH + timedelta(seconds=265)
    window_start = _EPOCH

    # B1: effective_window_end > reference_last_seen_at + lookahead_seconds rejects at construction
    with pytest.raises(ValidationError, match="lookahead_seconds"):
        ScopedMetricReadRequest(
            tenant_id=_TENANT_A,
            environment="production",
            eligible_service_names=("order-service",),
            window_start=window_start,
            effective_window_end=last_seen + timedelta(seconds=61),
            reference_last_seen_at=last_seen,
            policy=pol,
        )

    # Exact +60s boundary is admitted
    req_ok = ScopedMetricReadRequest(
        tenant_id=_TENANT_A,
        environment="production",
        eligible_service_names=("order-service",),
        window_start=window_start,
        effective_window_end=last_seen + timedelta(seconds=60),
        reference_last_seen_at=last_seen,
        policy=pol,
    )

    calls = 0

    def spy_handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, content=b"")

    async with httpx.AsyncClient(transport=httpx.MockTransport(spy_handler)) as client:
        reader = ScopedMetricReader(base_url="http://vm.local", client=client)

        # B1 via model_construct bypass rejected pre-dispatch with 0 HTTP calls
        tampered_lookahead = ScopedMetricReadRequest.model_construct(
            **{
                **req_ok.__dict__,
                "effective_window_end": last_seen + timedelta(days=30),
            }
        )
        with pytest.raises(RCAContextAssemblyError) as exc_b1:
            await reader.read_metrics(tampered_lookahead)
        assert exc_b1.value.failure == RCAFailure(
            stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
        )

        # B2: passing budget alongside remaining_query_budget_seconds, remaining_run_deadline_seconds,
        # or explicit clock_ns rejects pre-dispatch with 0 HTTP calls (including NaN / 0.0)
        budget = ProviderRequestBudget(pol)
        for extra_kwargs in (
            {"remaining_query_budget_seconds": float("nan")},
            {"remaining_query_budget_seconds": 0.0},
            {"remaining_run_deadline_seconds": 1.0},
            {"clock_ns": lambda: 1_000_000_000},
        ):
            with pytest.raises(RCAContextAssemblyError) as exc_b2:
                await reader.read_metrics(
                    req_ok,
                    budget=budget,
                    **extra_kwargs,  # type: ignore[arg-type]
                )
            assert exc_b2.value.failure == RCAFailure(
                stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
            )

        assert calls == 0
        assert client.is_closed is False


@pytest.mark.asyncio
async def test_m1_r1_url_client_guards_accounting_and_cross_batch_order_conflict() -> (
    None
):
    """M1, M2 & M3: URL/client guards, exact dispatch/batch accounting, cross-batch order & conflict."""
    # M2: reject malformed base_url (query, fragment, userinfo) and non-AsyncClient client
    for bad_url in (
        "http://vm.local?foo=bar",
        "http://vm.local#frag",
        "http://user:pass@vm.local",
        "ftp://vm.local",
    ):
        with pytest.raises(ValueError):
            ScopedMetricReader(base_url=bad_url)
    with pytest.raises(TypeError):
        ScopedMetricReader(
            base_url="http://vm.local",
            client="not-an-async-client",  # type: ignore[arg-type]
        )

    # M3a: Cross-batch reversed timestamps (Batch 4 earliest -> Batch 1 latest) yield identical canonical order
    req_4 = _build_m1_request()
    t_b4 = int((_EPOCH + timedelta(seconds=251)).timestamp() * 1000)
    t_b3 = int((_EPOCH + timedelta(seconds=252)).timestamp() * 1000)
    t_b2 = int((_EPOCH + timedelta(seconds=253)).timestamp() * 1000)
    t_b1 = int((_EPOCH + timedelta(seconds=254)).timestamp() * 1000)
    ev_b4 = uuid5(_NS, "xbatch-4")
    ev_b3 = uuid5(_NS, "xbatch-3")
    ev_b2 = uuid5(_NS, "xbatch-2")
    ev_b1 = uuid5(_NS, "xbatch-1")

    def handler_cross_batch_reversed(http_req: httpx.Request) -> httpx.Response:
        sel = parse_qs(http_req.content.decode("utf-8"))["match[]"][0]
        if "simulated_cpu_utilization_pct" in sel:
            return httpx.Response(
                200,
                content=_vm_export_line(
                    metric="simulated_cpu_utilization_pct",
                    event_id=ev_b1,
                    values=[85.0],
                    timestamps_ms=[t_b1],
                ),
            )
        if "simulated_error_rate" in sel:
            return httpx.Response(
                200,
                content=_vm_export_line(
                    metric="simulated_error_rate",
                    event_id=ev_b2,
                    values=[0.2],
                    timestamps_ms=[t_b2],
                ),
            )
        if "http_requests_total" in sel:
            return httpx.Response(
                200,
                content=_vm_export_line(
                    metric="http_requests_total",
                    event_id=ev_b3,
                    values=[1.0],
                    timestamps_ms=[t_b3],
                ),
            )
        return httpx.Response(
            200,
            content=_vm_export_line(
                metric="http_request_duration_ms",
                event_id=ev_b4,
                values=[250.0],
                timestamps_ms=[t_b4],
            ),
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler_cross_batch_reversed)
    ) as c_xb:
        res_xb = await ScopedMetricReader(
            base_url="http://vm.local", client=c_xb
        ).read_metrics(req_4)
        assert res_xb.coverage.available is True
        assert res_xb.accounting.batches_completed == 4
        assert [s.event_id for s in res_xb.samples] == [ev_b4, ev_b3, ev_b2, ev_b1]

    # M1 & M3b: Cross-batch conflicting event_id (Batch 1 vs Batch 2) discards Batch 1 & reports batches_completed == 1
    req_2 = _build_m1_request(
        metric_names=("simulated_cpu_utilization_pct", "simulated_error_rate")
    )
    shared_ev = uuid5(_NS, "xbatch-conflict")
    b_idx = 0

    def handler_cross_conflict(_: httpx.Request) -> httpx.Response:
        nonlocal b_idx
        b_idx += 1
        metric_name = (
            "simulated_cpu_utilization_pct" if b_idx == 1 else "simulated_error_rate"
        )
        return httpx.Response(
            200,
            content=_vm_export_line(
                metric=metric_name,
                event_id=shared_ev,
                values=[1.0],
                timestamps_ms=[t_b1],
            ),
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler_cross_conflict)
    ) as c_xc:
        res_xc = await ScopedMetricReader(
            base_url="http://vm.local", client=c_xc
        ).read_metrics(req_2)
        assert res_xc.coverage.available is False
        assert res_xc.coverage.reason == MissingReason.PROVIDER_FAILURE
        assert res_xc.samples == ()
        assert res_xc.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
        )
        assert res_xc.accounting.requests_charged == 2
        assert res_xc.accounting.requests_dispatched == 2
        assert res_xc.accounting.batches_completed == 1

    # M1: Clock expiring between reserve_request and stream open records charged==1, dispatched==0
    ticks = iter(
        [
            1_000_000_000,  # ProviderRequestBudget.__init__ start_ns
            1_000_000_000,  # read_metrics start_ns
            1_000_000_000,  # reserve_request remaining_query_seconds
            1_000_000_000,  # reserve_request remaining_run_seconds
            1_000_000_000,  # _stream_single_batch request_deadline_ns
            5_000_000_000,  # _step_timeout rem_req -> expired before stream_cm.__aenter__
            5_000_000_000,  # _step_timeout remaining_query_seconds
            5_000_000_000,  # _step_timeout remaining_run_seconds
            5_000_000_000,  # _make_accounting elapsed_ns
        ]
    )
    last_tick = 5_000_000_000

    def ticking_clock() -> int:
        return next(ticks, last_tick)

    http_calls = 0

    def spy_never_entered(_: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(200, content=b"")

    budget_slip = ProviderRequestBudget(
        req_2.policy, remaining_query_budget_seconds=1.0, clock_ns=ticking_clock
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(spy_never_entered)
    ) as c_slip:
        res_slip = await ScopedMetricReader(
            base_url="http://vm.local", client=c_slip
        ).read_metrics(req_2, budget=budget_slip)
        assert http_calls == 0
        assert res_slip.coverage.available is False
        assert res_slip.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
        )
        assert res_slip.accounting.requests_charged == 1
        assert res_slip.accounting.requests_dispatched == 0
        assert res_slip.accounting.batches_completed == 0


# ===========================================================================
# Task 5.4-L1 — Scoped logs and operational-change reader tests
# ===========================================================================


def _l1_canonical_service_mappings() -> tuple[ServiceIdentityMapping, ...]:
    topo = build_canonical_topology()
    return tuple(
        ServiceIdentityMapping(
            service_name=n.name,
            service_id=n.service_id,
            service_type=n.service_type,
        )
        for n in topo.services
    )


def _build_l1_request(
    *,
    provider: RCAProviderId = RCAProviderId.OPENSEARCH_LOGS,
    policy: Any | None = None,
    eligible_services: tuple[str, ...] = (
        "database",
        "inventory-service",
        "notification-service",
        "order-service",
        "payment-service",
    ),
    service_name_to_id: tuple[ServiceIdentityMapping, ...] | None = None,
    window_start: datetime | None = None,
    effective_window_end: datetime | None = None,
    reference_last_seen_at: datetime | None = None,
    watermark_input: ProviderWatermarkInput | None = None,
) -> ScopedEvidenceReadRequest:
    pol = (
        policy
        if policy is not None
        else (
            build_baseline_rca_policy()
            if provider == RCAProviderId.OPENSEARCH_LOGS
            else build_change_aware_rca_policy()
        )
    )
    ref_last = (
        reference_last_seen_at
        if reference_last_seen_at is not None
        else _EPOCH + timedelta(seconds=265)
    )
    w_start = (
        window_start
        if window_start is not None
        else _EPOCH + timedelta(seconds=250) - timedelta(seconds=300)
    )
    w_end = (
        effective_window_end
        if effective_window_end is not None
        else ref_last + timedelta(seconds=60)
    )
    mappings = (
        service_name_to_id
        if service_name_to_id is not None
        else _l1_canonical_service_mappings()
    )
    return ScopedEvidenceReadRequest(
        provider=provider,  # type: ignore[arg-type]
        tenant_id=_TENANT_A,
        environment="production",
        eligible_service_names=eligible_services,
        service_name_to_id=mappings,
        window_start=w_start,
        effective_window_end=w_end,
        reference_last_seen_at=ref_last,
        policy=pol,
        watermark_input=watermark_input,
    )


def _os_hit(
    *,
    event_id: UUID,
    event_time: datetime,
    service: str = "order-service",
    event_type: str = "log",
    severity: str = "error",
    payload: dict[str, Any] | None = None,
    tenant_id: UUID = _TENANT_A,
    environment: str = "production",
    trace_id: str | None = "trace-l1-1",
    run_id: UUID | None = None,
    scenario_id: str = "error-rate-spike",
    scenario_version: str = "1.0.0",
    reproducibility_key: str = "rep-l1-1",
    seed: str | int = "42",
    ingested_at: datetime | None = None,
    include_sort: bool = True,
    sort_override: Any = None,
    extra_source_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ing_ts = (
        ingested_at if ingested_at is not None else event_time + timedelta(seconds=1)
    )
    source: dict[str, Any] = {
        "schema_version": "1.0",
        "event_id": str(event_id),
        "event_time": event_time.astimezone(timezone.utc).isoformat(),
        "tenant_id": str(tenant_id),
        "environment": environment,
        "service": service,
        "event_type": event_type,
        "severity": severity,
        "trace_id": trace_id,
        "payload": dict(payload) if payload is not None else {},
        "run_id": str(run_id or uuid5(_NS, "l1-run-1")),
        "scenario_id": scenario_id,
        "scenario_version": scenario_version,
        "reproducibility_key": reproducibility_key,
        "seed": seed,
        "ingested_at": ing_ts.astimezone(timezone.utc).isoformat(),
    }
    if extra_source_fields:
        source.update(extra_source_fields)
    hit: dict[str, Any] = {"_id": f"{source['run_id']}:{event_id}", "_source": source}
    if sort_override is not None:
        hit["sort"] = sort_override
    elif include_sort:
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        ms = (event_time.astimezone(timezone.utc) - epoch) // timedelta(milliseconds=1)
        hit["sort"] = [ms, str(event_id)]
    return hit


def _os_search_response(hits: list[dict[str, Any]]) -> bytes:
    return json.dumps({"hits": {"total": {"value": len(hits)}, "hits": hits}}).encode(
        "utf-8"
    )


@pytest.mark.asyncio
async def test_l1_pre_dispatch_validation_and_from_admitted_context() -> None:
    """Validate pre-dispatch request, bijection, policy, URL/alias, and budget guards with 0 HTTP calls."""
    c1_req, snap = _build_fixture(member_services=("order-service",))
    admitted_out = await admit_rca_handoff_and_graph(
        request=c1_req, topology_source=PinnedTopologySource(snapshot=snap)
    )
    log_req = ScopedEvidenceReadRequest.from_admitted_context(
        admitted_out.admitted, provider=RCAProviderId.OPENSEARCH_LOGS
    )
    assert log_req.provider == RCAProviderId.OPENSEARCH_LOGS
    assert log_req.tenant_id == _TENANT_A
    assert log_req.environment == "production"
    assert log_req.eligible_service_names == (
        "database",
        "inventory-service",
        "notification-service",
        "order-service",
        "payment-service",
    )
    assert log_req.window_start == admitted_out.admitted.evidence_window.window_start
    assert (
        log_req.effective_window_end
        == admitted_out.admitted.evidence_window.effective_window_end
    )

    chg_req = ScopedEvidenceReadRequest.from_admitted_context(
        admitted_out.admitted, provider=RCAProviderId.OPENSEARCH_CHANGES
    )
    assert chg_req.provider == RCAProviderId.OPENSEARCH_CHANGES

    # Tampered AdmittedGraphContext rejected by from_admitted_context
    tampered_admitted = AdmittedGraphContext.model_construct(
        **{
            **admitted_out.admitted.__dict__,
            "admitted_context_fingerprint": "0" * 64,
        }
    )
    with pytest.raises(RCAContextAssemblyError) as exc_adm:
        ScopedEvidenceReadRequest.from_admitted_context(
            tampered_admitted, provider=RCAProviderId.OPENSEARCH_LOGS
        )
    assert exc_adm.value.failure == RCAFailure(
        stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )

    # Direct validation rejects EXTERNAL in eligible scope, unmapped service, non-OpenSearch provider,
    # lookahead overflow, reversed window, naive UTC, and wrong watermark provider
    pol = build_baseline_rca_policy()
    naive_dt = datetime(2026, 1, 1, 0, 5, 0)
    with pytest.raises(ValidationError):
        _build_l1_request(eligible_services=("client", "order-service"))
    with pytest.raises(ValidationError):
        _build_l1_request(eligible_services=("ghost-service",))
    with pytest.raises(ValidationError):
        _build_l1_request(provider=RCAProviderId.VICTORIAMETRICS)
    with pytest.raises(ValidationError):
        _build_l1_request(window_start=naive_dt)
    with pytest.raises(ValidationError):
        _build_l1_request(
            effective_window_end=_EPOCH + timedelta(seconds=265 + 61),
            reference_last_seen_at=_EPOCH + timedelta(seconds=265),
        )
    with pytest.raises(ValidationError):
        _build_l1_request(
            watermark_input=ProviderWatermarkInput(
                provider=RCAProviderId.VICTORIAMETRICS,
                watermark_at=_EPOCH + timedelta(seconds=265),
            )
        )

    # Reader constructor guards: bad base_url, embedded userinfo, path-traversal index_alias, wrong client
    for bad_url in (
        "",
        "ftp://os.local",
        "http://user:pw@os.local",
        "http://os.local?q=1",
        "http://os.local#frag",
    ):
        with pytest.raises(ValueError):
            ScopedEvidenceReader(base_url=bad_url)
    for bad_alias in ("", "../etc", "aegis/evidence", "aegis?x=1", "bad alias"):
        with pytest.raises(ValueError):
            ScopedEvidenceReader(base_url="http://os.local", index_alias=bad_alias)
    with pytest.raises(TypeError):
        ScopedEvidenceReader(base_url="http://os.local", client="not-a-client")  # type: ignore[arg-type]

    # Pre-dispatch tampered request, bad budgets, and exclusive budget args dispatch 0 HTTP calls
    calls = 0

    def spy_handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, content=_os_search_response([]))

    async with httpx.AsyncClient(transport=httpx.MockTransport(spy_handler)) as client:
        reader = ScopedEvidenceReader(base_url="http://os.local", client=client)

        tampered_req = ScopedEvidenceReadRequest.model_construct(
            **{**log_req.__dict__, "window_start": naive_dt}
        )
        with pytest.raises(RCAContextAssemblyError) as exc_t:
            await reader.read_evidence(tampered_req)
        assert exc_t.value.failure == RCAFailure(
            stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
        )

        for bad_budget in (float("nan"), float("inf"), float("-inf"), True, "10"):
            with pytest.raises(RCAContextAssemblyError) as exc_b:
                await reader.read_evidence(
                    log_req,
                    remaining_query_budget_seconds=bad_budget,  # type: ignore[arg-type]
                )
            assert exc_b.value.failure == RCAFailure(
                stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
            )

        shared_budget = ProviderRequestBudget(pol)
        with pytest.raises(RCAContextAssemblyError):
            await reader.read_evidence(
                log_req, budget=shared_budget, remaining_query_budget_seconds=5.0
            )
        tight_budget = ProviderRequestBudget(
            build_ablation_rca_policies()["budget_tight_variant"]
        )
        with pytest.raises(RCAContextAssemblyError):
            await reader.read_evidence(log_req, budget=tight_budget)

        assert calls == 0
        assert client.is_closed is False


@pytest.mark.asyncio
async def test_l1_captured_requests_prove_server_side_scoping_and_read_only_search() -> (
    None
):
    """Captured POST /<alias>/_search bodies carry mandatory tenant, env, service, type, window & marker filters."""
    captured_logs: list[tuple[httpx.Request, dict[str, Any]]] = []
    captured_changes: list[tuple[httpx.Request, dict[str, Any]]] = []

    def handler_logs(http_req: httpx.Request) -> httpx.Response:
        body = json.loads(http_req.content.decode("utf-8"))
        captured_logs.append((http_req, body))
        return httpx.Response(200, content=_os_search_response([]))

    def handler_changes(http_req: httpx.Request) -> httpx.Response:
        body = json.loads(http_req.content.decode("utf-8"))
        captured_changes.append((http_req, body))
        return httpx.Response(200, content=_os_search_response([]))

    req_logs = _build_l1_request(provider=RCAProviderId.OPENSEARCH_LOGS)
    req_changes = _build_l1_request(
        provider=RCAProviderId.OPENSEARCH_CHANGES,
        policy=build_change_aware_rca_policy(),
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_logs)) as c_logs:
        res_logs = await ScopedEvidenceReader(
            base_url="http://os.local", index_alias="aegis-evidence", client=c_logs
        ).read_evidence(req_logs)
        assert c_logs.is_closed is False

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler_changes)
    ) as c_chg:
        res_chg = await ScopedEvidenceReader(
            base_url="http://os.local", index_alias="aegis-evidence", client=c_chg
        ).read_evidence(req_changes)
        assert c_chg.is_closed is False

    assert res_logs.enabled is True
    assert res_logs.coverage == ProviderCoverage(
        provider="opensearch_logs", available=True, reason=None, truncated=False
    )
    assert res_logs.evidence == ()
    assert len(captured_logs) == 1
    http_l, dsl_l = captured_logs[0]
    assert http_l.method == "POST"
    assert http_l.url.path == "/aegis-evidence/_search"
    filters_l = dsl_l["query"]["bool"]["filter"]
    assert {"term": {"tenant_id": str(_TENANT_A)}} in filters_l
    assert {"term": {"environment": "production"}} in filters_l
    assert {
        "terms": {
            "service": [
                "database",
                "inventory-service",
                "notification-service",
                "order-service",
                "payment-service",
            ]
        }
    } in filters_l
    assert {"term": {"event_type": "log"}} in filters_l
    assert {
        "range": {
            "event_time": {
                "gte": req_logs.window_start.isoformat(),
                "lte": req_logs.effective_window_end.isoformat(),
            }
        }
    } in filters_l
    # Must NOT leak simulator provenance or marker filter into log search
    for f in filters_l:
        assert "payload.marker" not in str(f)
        assert "seed" not in str(f)
        assert "run_id" not in str(f)
        assert "scenario_id" not in str(f)
    assert dsl_l["size"] == 1000
    assert dsl_l["sort"] == [
        {"event_time": {"order": "asc"}},
        {"event_id": {"order": "asc"}},
    ]
    assert "search_after" not in dsl_l

    assert res_chg.enabled is True
    assert res_chg.coverage == ProviderCoverage(
        provider="opensearch_changes", available=True, reason=None, truncated=False
    )
    assert (
        res_chg.evidence == ()
    )  # Known-empty never fabricates deployment/counter items
    assert len(captured_changes) == 1
    http_c, dsl_c = captured_changes[0]
    assert http_c.method == "POST"
    assert http_c.url.path == "/aegis-evidence/_search"
    filters_c = dsl_c["query"]["bool"]["filter"]
    assert {"term": {"tenant_id": str(_TENANT_A)}} in filters_c
    assert {"term": {"environment": "production"}} in filters_c
    assert {"term": {"event_type": "system"}} in filters_c
    assert {"term": {"payload.marker": "deployment_changed"}} in filters_c
    assert {
        "terms": {
            "service": [
                "database",
                "inventory-service",
                "notification-service",
                "order-service",
                "payment-service",
            ]
        }
    } in filters_c


@pytest.mark.asyncio
async def test_l1_disabled_optional_changes_provider_zero_calls_and_omitted_coverage() -> (
    None
):
    """FS-01: opensearch_changes remains disabled with 0 HTTP calls & coverage=None whenever policy disables it."""
    disabled_policies = [
        build_baseline_rca_policy(),
        build_ablation_rca_policies()["ablation_symptom_only"],
        build_ablation_rca_policies()["ablation_time_symptom"],
        build_ablation_rca_policies()["ablation_no_contradiction"],
        build_ablation_rca_policies()["budget_tight_variant"],
    ]

    def failing_transport(_: httpx.Request) -> httpx.Response:
        raise AssertionError(
            "Disabled optional changes provider must dispatch 0 HTTP calls"
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(failing_transport)
    ) as client:
        reader = ScopedEvidenceReader(base_url="http://os.local", client=client)
        for pol in disabled_policies:
            budget = ProviderRequestBudget(pol)
            req = _build_l1_request(
                provider=RCAProviderId.OPENSEARCH_CHANGES,
                policy=pol,
                watermark_input=ProviderWatermarkInput(
                    provider=RCAProviderId.OPENSEARCH_CHANGES,
                    watermark_at=_EPOCH,  # even stale watermark does not trigger calls
                ),
            )
            res = await reader.read_evidence(req, budget=budget)
            assert res.enabled is False
            assert res.coverage is None
            assert res.projected_changes == ()
            assert res.evidence == ()
            assert res.failure is None
            assert res.accounting.requests_charged == 0
            assert res.accounting.requests_dispatched == 0
            assert budget.total_charged == 0
        assert client.is_closed is False

    # FS-16: When enabled in change-aware policy, failure/stale/truncation MUST retain coverage (never None)
    enabled_pol = build_change_aware_rca_policy()
    req_en = _build_l1_request(
        provider=RCAProviderId.OPENSEARCH_CHANGES, policy=enabled_pol
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(503, content=b"down"))
    ) as c_fail:
        res_fail = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_fail
        ).read_evidence(req_en)
        assert res_fail.enabled is True
        assert res_fail.coverage == ProviderCoverage(
            provider="opensearch_changes",
            available=False,
            reason=MissingReason.PROVIDER_FAILURE,
            truncated=False,
        )
        assert res_fail.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
        )
        assert res_fail.evidence == ()


@pytest.mark.asyncio
async def test_l1_log_signature_normalization_aggregation_and_truth_mutation_invariance() -> (
    None
):
    """Normalize allowlisted log signatures, aggregate counts, cap IDs <=128 chars, and prove truth invariance."""
    t0 = _EPOCH + timedelta(seconds=252)
    t1 = _EPOCH + timedelta(seconds=254)
    t2 = _EPOCH + timedelta(seconds=256)
    t3 = _EPOCH + timedelta(seconds=258)
    t4 = _EPOCH + timedelta(seconds=260)

    ev_ok_info = uuid5(_NS, "l1-log-info-200")
    ev_err_1 = uuid5(_NS, "l1-log-err-1")
    ev_err_2 = uuid5(_NS, "l1-log-err-2")
    ev_to_1 = uuid5(_NS, "l1-log-timeout-1")
    ev_oom_1 = uuid5(_NS, "l1-log-oom-1")
    ev_uncl_1 = uuid5(_NS, "l1-log-unclass-1")

    def _build_hits(
        *, seed: str, scenario_id: str, extra_dup_err: bool = False
    ) -> list[dict[str, Any]]:
        hits = [
            # Benign INFO 200 simulator access log -> 0 EvidenceItems (no counterevidence)
            _os_hit(
                event_id=ev_ok_info,
                event_time=t0,
                service="order-service",
                severity="info",
                seed=seed,
                scenario_id=scenario_id,
                payload={
                    "message": "Completed request req-001 with status 200",
                    "status_code": 200,
                    "outcome": "success",
                    "latency_ms": 12.5,
                },
            ),
            # Simulator INFO 500 error access log -> log.application_error
            _os_hit(
                event_id=ev_err_1,
                event_time=t1,
                service="order-service",
                severity="info",
                seed=seed,
                scenario_id=scenario_id,
                payload={
                    "message": "Completed request req-002 with status 500",
                    "status_code": 500,
                    "outcome": "error",
                },
            ),
            # Second 502 error on same service -> aggregates into SAME EvidenceItem (count=2)
            _os_hit(
                event_id=ev_err_2,
                event_time=t2,
                service="order-service",
                severity="error",
                seed=seed,
                scenario_id=scenario_id,
                payload={
                    "message": "Upstream handler failed with 502",
                    "status_code": 502,
                    "outcome": "error",
                },
            ),
            # 504 timeout -> log.dependency_timeout (checked before generic 5xx!)
            _os_hit(
                event_id=ev_to_1,
                event_time=t2,
                service="payment-service",
                severity="info",
                seed=seed,
                scenario_id=scenario_id,
                payload={
                    "message": "Completed request req-003 with status 504",
                    "status_code": 504,
                    "outcome": "timeout",
                },
            ),
            # Resource exhaustion -> log.resource_exhaustion
            _os_hit(
                event_id=ev_oom_1,
                event_time=t3,
                service="database",
                severity="critical",
                seed=seed,
                scenario_id=scenario_id,
                payload={
                    "message": "Connection pool_exhausted under load",
                    "error": "pool_exhausted",
                },
            ),
            # Generic ERROR outside closed specific signatures -> log.unclassified
            _os_hit(
                event_id=ev_uncl_1,
                event_time=t4,
                service="inventory-service",
                severity="error",
                seed=seed,
                scenario_id=scenario_id,
                payload={
                    "message": "Unexpected state invariant check triggered",
                },
            ),
        ]
        if extra_dup_err:
            hits.append(
                _os_hit(
                    event_id=uuid5(_NS, "l1-log-err-3-repeated"),
                    event_time=t4,
                    service="order-service",
                    severity="error",
                    seed=seed,
                    scenario_id=scenario_id,
                    payload={
                        "message": "Repeated 500 error burst",
                        "status_code": 500,
                        "outcome": "error",
                    },
                )
            )
        hits.sort(key=lambda h: (h["_source"]["event_time"], h["_source"]["event_id"]))
        return hits

    req = _build_l1_request(provider=RCAProviderId.OPENSEARCH_LOGS)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                content=_os_search_response(
                    _build_hits(seed="42", scenario_id="error-rate-spike")
                ),
            )
        )
    ) as c1:
        res1 = await ScopedEvidenceReader(
            base_url="http://os.local", client=c1
        ).read_evidence(req)

    # Mutate seed, scenario_id, and add a repeated error log on order-service
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                content=_os_search_response(
                    _build_hits(
                        seed="99999",
                        scenario_id="completely-different-truth-scenario",
                        extra_dup_err=True,
                    )
                ),
            )
        )
    ) as c2:
        res2 = await ScopedEvidenceReader(
            base_url="http://os.local", client=c2
        ).read_evidence(req)

    assert res1.coverage is not None and res1.coverage.available is True
    assert len(res1.projected_logs) == 6
    assert (
        len(res1.evidence) == 4
    )  # INFO 200 excluded; 2 order errors aggregated into 1!

    by_cat_1 = {item.category: item for item in res1.evidence}
    by_cat_2 = {item.category: item for item in res2.evidence}
    assert set(by_cat_1) == {
        SymptomCategory.LOG_APPLICATION_ERROR.value,
        SymptomCategory.LOG_DEPENDENCY_TIMEOUT.value,
        SymptomCategory.LOG_RESOURCE_EXHAUSTION.value,
        SymptomCategory.LOG_UNCLASSIFIED.value,
    }

    app_err_1 = by_cat_1["log.application_error"]
    app_err_2 = by_cat_2["log.application_error"]
    assert app_err_1.service_id == canonical_service_id("order-service")
    assert app_err_1.source == "LOG"
    assert app_err_1.provider == "opensearch_logs"
    assert app_err_1.source_version == OPENSEARCH_LOGS_SOURCE_VERSION
    assert app_err_1.source_record_id.startswith(
        f"oslog:{canonical_service_id('order-service').hex}:application_error:"
    )
    assert len(app_err_1.source_record_id) <= 128
    assert app_err_1.observed_value == 2.0
    assert app_err_2.observed_value == 3.0
    assert app_err_1.unit == "count"
    assert app_err_1.start_at == t1
    assert app_err_1.end_at == t2
    assert app_err_1.redacted is False
    assert app_err_1.missing_reason is None

    # Byte-identical evidence_id & provenance_fingerprint under seed/scenario_id mutation & repeated-log burst!
    for cat in by_cat_1:
        assert by_cat_1[cat].evidence_id == by_cat_2[cat].evidence_id
        assert (
            by_cat_1[cat].provenance_fingerprint == by_cat_2[cat].provenance_fingerprint
        )
        # Strict frozen contract round-trip
        wire = serialize_rca_contract(by_cat_1[cat])
        assert deserialize_rca_contract(wire, EvidenceItem) == by_cat_1[cat]

    # 128-character service name NEVER overflows EvidenceItem.source_record_id (M2)
    long_svc = "s" * 128
    long_id = uuid5(_NS, "long-svc-128")
    req_long = _build_l1_request(
        provider=RCAProviderId.OPENSEARCH_LOGS,
        eligible_services=(long_svc,),
        service_name_to_id=(
            ServiceIdentityMapping(
                service_name=long_svc,
                service_id=long_id,
                service_type=ServiceType.API,
            ),
        ),
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                content=_os_search_response(
                    [
                        _os_hit(
                            event_id=uuid5(_NS, "long-svc-log"),
                            event_time=t1,
                            service=long_svc,
                            severity="error",
                            payload={"status_code": 500, "outcome": "error"},
                        )
                    ]
                ),
            )
        )
    ) as c_long:
        res_long = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_long
        ).read_evidence(req_long)
    assert len(res_long.evidence) == 1
    assert len(res_long.evidence[0].source_record_id) <= 128
    assert res_long.evidence[0].service_id == long_id


@pytest.mark.asyncio
async def test_l1_redaction_all_eight_families_and_zero_secret_leakage() -> None:
    """FS-10 / P04: RED-01..RED-08 emit redacted log.unclassified with opaque provenance & zero leaked substrings."""
    redaction_samples: list[tuple[str, str, str]] = [
        ("RED-01", "Auth failed with password=TopSecretValue99", "TopSecretValue99"),
        ("RED-02", "Invalid key sk-live998877665544", "sk-live998877665544"),
        (
            "RED-03",
            "Connect failed to postgresql://admin:pw123@db.internal:5432/prod",
            "pw123",
        ),
        (
            "RED-04",
            'Traceback (most recent call last): File "worker.py", line 88',
            "worker.py",
        ),
        ("RED-05", "Failed opening /etc/aegis/prod_secret.key", "prod_secret.key"),
        ("RED-06", "Bad handle <Session object at 0x7f12deadbeef>", "0x7f12deadbeef"),
        ("RED-07", "Query failed: SELECT email FROM accounts WHERE id = 7", "accounts"),
        ("RED-08", "Multi-line\ninjected_line_payload", "injected_line_payload"),
    ]

    req = _build_l1_request(provider=RCAProviderId.OPENSEARCH_LOGS)
    for idx, (family_id, unsafe_text, canary) in enumerate(redaction_samples):
        ev_id = uuid5(_NS, f"l1-red-{family_id}")
        hit = _os_hit(
            event_id=ev_id,
            event_time=_EPOCH + timedelta(seconds=255 + idx),
            service="order-service",
            severity="error",
            payload={"message": unsafe_text},
        )
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _, h=hit: httpx.Response(200, content=_os_search_response([h]))
            )
        ) as client:
            res = await ScopedEvidenceReader(
                base_url="http://os.local", client=client
            ).read_evidence(req)

        assert res.coverage is not None and res.coverage.available is True
        assert res.failure is None
        assert len(res.projected_logs) == 1
        assert res.projected_logs[0].redacted is True
        assert res.projected_logs[0].message is None
        assert res.projected_logs[0].error is None
        assert len(res.evidence) == 1

        ev = res.evidence[0]
        assert ev.category == SymptomCategory.LOG_UNCLASSIFIED.value
        assert ev.observed_value is None
        assert ev.unit is None
        assert ev.missing_reason == MissingReason.REDACTED
        assert ev.redacted is True
        assert ev.provenance_fingerprint == compute_redacted_provenance_fingerprint(
            tenant_id=_TENANT_A,
            environment="production",
            provider="opensearch_logs",
            source_record_id=ev.source_record_id,
        )

        # Zero secret/URI/traceback/SQL substring in serialized bytes!
        serialized_res = res.model_dump_json()
        serialized_ev = serialize_rca_contract(ev).decode("utf-8")
        assert canary not in serialized_res
        assert canary not in serialized_ev

    # Clean log.unclassified and redacted log.unclassified on SAME service never collide!
    clean_ev = uuid5(_NS, "l1-clean-uncl")
    red_ev = uuid5(_NS, "l1-red-uncl")
    both_hits = [
        _os_hit(
            event_id=clean_ev,
            event_time=_EPOCH + timedelta(seconds=255),
            service="order-service",
            severity="error",
            payload={"message": "Clean unclassified runtime error"},
        ),
        _os_hit(
            event_id=red_ev,
            event_time=_EPOCH + timedelta(seconds=256),
            service="order-service",
            severity="error",
            payload={"error": "Bearer token=leaked_tok_123"},
        ),
    ]
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=_os_search_response(both_hits))
        )
    ) as c_both:
        res_both = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_both
        ).read_evidence(req)
    assert len(res_both.evidence) == 2
    assert {e.redacted for e in res_both.evidence} == {False, True}
    assert len({e.evidence_id for e in res_both.evidence}) == 2
    assert "leaked_tok_123" not in res_both.model_dump_json()


@pytest.mark.asyncio
async def test_l1_operational_change_normalization_and_fault_marker_exclusion() -> None:
    """Deployment evidence requires genuine deployment_changed; all 6 simulator markers quarantine to 0 items."""
    req = _build_l1_request(
        provider=RCAProviderId.OPENSEARCH_CHANGES,
        policy=build_change_aware_rca_policy(),
    )

    # 1. All 4 allowlisted change_types normalize cleanly; all 6 forbidden simulator control markers quarantine!
    t_base = _EPOCH + timedelta(seconds=251)
    hits: list[dict[str, Any]] = []
    change_ids: list[UUID] = []
    for idx, chg_type in enumerate(("configuration", "release", "rollback", "scaling")):
        ev_id = uuid5(_NS, f"l1-chg-{chg_type}")
        change_ids.append(ev_id)
        hits.append(
            _os_hit(
                event_id=ev_id,
                event_time=t_base + timedelta(seconds=idx),
                service="order-service",
                event_type="system",
                severity="info",
                payload={
                    "marker": "deployment_changed",
                    "change_type": chg_type,
                    "deployment_version": f"order-v2.{idx}",
                },
            )
        )

    # Mix in all 6 forbidden simulator control markers (even if OpenSearch leaked them!)
    for idx, forbidden_marker in enumerate(sorted(FORBIDDEN_SIMULATOR_SYSTEM_MARKERS)):
        hits.append(
            _os_hit(
                event_id=uuid5(_NS, f"l1-ctrl-{forbidden_marker}"),
                event_time=t_base + timedelta(seconds=10 + idx),
                service="order-service",
                event_type="system",
                severity="warning",
                payload={
                    "marker": forbidden_marker,
                    "fault_id": "fault-123",
                    "fault_type": "error",
                },
            )
        )
    hits.sort(key=lambda h: (h["_source"]["event_time"], h["_source"]["event_id"]))

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=_os_search_response(hits))
        )
    ) as client:
        res = await ScopedEvidenceReader(
            base_url="http://os.local", client=client
        ).read_evidence(req)

    assert res.coverage is not None and res.coverage.available is True
    assert res.quarantined_control_marker_count == len(
        FORBIDDEN_SIMULATOR_SYSTEM_MARKERS
    )
    assert len(res.projected_changes) == 4
    assert len(res.evidence) == 4
    assert res.accounting.raw_samples_parsed == 10
    assert res.accounting.unique_samples_retained == 4

    for ev, chg_id in zip(res.evidence, change_ids, strict=True):
        assert ev.source == "OPERATIONAL_CHANGE"
        assert ev.provider == "opensearch_changes"
        assert ev.source_version == OPENSEARCH_CHANGES_SOURCE_VERSION
        assert ev.source_record_id == f"oschg:{chg_id}"
        assert ev.category == SymptomCategory.CHANGE_DEPLOYMENT_CONFIG.value
        assert ev.observed_value == 1.0
        assert ev.unit == "count"
        assert ev.redacted is False
        assert ev.missing_reason is None
        assert deserialize_rca_contract(serialize_rca_contract(ev), EvidenceItem) == ev

    # 2. ONLY fault_injected markers present -> 0 deployment evidence & 0 fabricated counter.no_operational_change!
    only_fault_hits = [
        _os_hit(
            event_id=uuid5(_NS, "l1-only-fault-inj"),
            event_time=t_base,
            service="order-service",
            event_type="system",
            severity="warning",
            payload={"marker": "fault_injected", "fault_id": "f-99"},
        )
    ]
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=_os_search_response(only_fault_hits))
        )
    ) as c_fault:
        res_fault = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_fault
        ).read_evidence(req)
    assert res_fault.coverage is not None and res_fault.coverage.available is True
    assert res_fault.quarantined_control_marker_count == 1
    assert res_fault.projected_changes == ()
    assert res_fault.evidence == ()
    assert "fault_injected" not in res_fault.model_dump_json()
    assert "f-99" not in res_fault.model_dump_json()

    # 3. Unallowlisted marker, disallowed change_type, masqueraded deployment_version, unsafe text,
    #    or undeclared extra key in deployment_changed MUST fail closed (FS-15)!
    bad_change_payloads: list[dict[str, Any]] = [
        {
            "marker": "unapproved_custom_marker",
            "change_type": "release",
            "deployment_version": "v1",
        },
        {
            "marker": "deployment_changed",
            "change_type": "hotfix_hack",
            "deployment_version": "v1",
        },
        {
            "marker": "deployment_changed",
            "change_type": "release",
            "deployment_version": "fault_injected-v2",
        },
        {
            "marker": "deployment_changed",
            "change_type": "release",
            "deployment_version": "token=secret",
        },
        {
            "marker": "deployment_changed",
            "change_type": "release",
            "deployment_version": "v1",
            "expected_root_cause": "order-service",
        },
        {
            "marker": "deployment_changed",
            "change_type": "release",
            "deployment_version": "v1",
            "extra_undeclared": "x",
        },
    ]
    for idx, bad_payload in enumerate(bad_change_payloads):
        bad_hit = _os_hit(
            event_id=uuid5(_NS, f"l1-bad-chg-{idx}"),
            event_time=t_base,
            service="order-service",
            event_type="system",
            severity="info",
            payload=bad_payload,
        )
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _, h=bad_hit: httpx.Response(
                    200, content=_os_search_response([h])
                )
            )
        ) as c_bad:
            res_bad = await ScopedEvidenceReader(
                base_url="http://os.local", client=c_bad
            ).read_evidence(req)
        assert res_bad.coverage is not None
        assert res_bad.coverage.available is False
        assert res_bad.coverage.reason == MissingReason.PROVIDER_FAILURE
        assert res_bad.projected_changes == ()
        assert res_bad.evidence == ()
        assert res_bad.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
        )


@pytest.mark.asyncio
async def test_l1_foreign_scope_out_of_window_truth_keys_and_skew_fail_closed() -> None:
    """FS-12 / FS-14 / FS-15: Foreign rows, out-of-window timestamps, wrong event_type, truth keys, and skew fail closed."""
    req = _build_l1_request(provider=RCAProviderId.OPENSEARCH_LOGS)
    good_hit = _os_hit(
        event_id=uuid5(_NS, "l1-good-before-bad"),
        event_time=req.window_start,
        service="order-service",
        severity="error",
        payload={"status_code": 500, "outcome": "error"},
    )

    poison_cases: list[tuple[str, dict[str, Any]]] = [
        (
            "foreign_tenant",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-tenant"),
                event_time=_EPOCH + timedelta(seconds=255),
                tenant_id=_TENANT_B,
                payload={"status_code": 500},
            ),
        ),
        (
            "foreign_env",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-env"),
                event_time=_EPOCH + timedelta(seconds=255),
                environment="staging",
                payload={"status_code": 500},
            ),
        ),
        (
            "out_of_scope_service",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-svc"),
                event_time=_EPOCH + timedelta(seconds=255),
                service="api-gateway",
                payload={"status_code": 500},
            ),
        ),
        (
            "unknown_service",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-unknown-svc"),
                event_time=_EPOCH + timedelta(seconds=255),
                service="rogue-service",
                payload={"status_code": 500},
            ),
        ),
        (
            "before_window_1ms",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-before"),
                event_time=req.window_start - timedelta(milliseconds=1),
                payload={"status_code": 500},
            ),
        ),
        (
            "after_window_1ms",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-after"),
                event_time=req.effective_window_end + timedelta(milliseconds=1),
                payload={"status_code": 500},
            ),
        ),
        (
            "wrong_event_type_system_in_logs",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-type"),
                event_time=_EPOCH + timedelta(seconds=255),
                event_type="system",
                payload={"marker": "fault_injected"},
            ),
        ),
        (
            "truth_key_in_payload",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-truth-payload"),
                event_time=_EPOCH + timedelta(seconds=255),
                payload={"status_code": 500, "expected_root_cause": "database"},
            ),
        ),
        (
            "truth_key_top_level_source",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-truth-source"),
                event_time=_EPOCH + timedelta(seconds=255),
                payload={"status_code": 500},
                extra_source_fields={"ground_truth": {"root_cause": "database"}},
            ),
        ),
        (
            "undeclared_payload_key",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-undecl"),
                event_time=_EPOCH + timedelta(seconds=255),
                payload={"status_code": 500, "unexpected_field": "x"},
            ),
        ),
        (
            "nested_dict_in_payload",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-nested"),
                event_time=_EPOCH + timedelta(seconds=255),
                payload={"message": "err", "error": "x", "route": [{"bad": 1}]},
            ),
        ),
        (
            "masquerade_in_message",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-masq"),
                event_time=_EPOCH + timedelta(seconds=255),
                payload={"message": "Triggered fault_injected on order-service"},
            ),
        ),
        (
            "negative_ingested_at_skew_61s",
            _os_hit(
                event_id=uuid5(_NS, "l1-p-skew"),
                event_time=_EPOCH + timedelta(seconds=255),
                ingested_at=_EPOCH + timedelta(seconds=255 - 61),
                payload={"status_code": 500},
            ),
        ),
    ]

    for label, poison_hit in poison_cases:
        # Sort pair so wire-order validator doesn't mask the specific poison under test
        pair = sorted(
            [good_hit, poison_hit],
            key=lambda h: (h["_source"]["event_time"], h["_source"]["event_id"]),
        )
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _, p=pair: httpx.Response(200, content=_os_search_response(p))
            )
        ) as client:
            res = await ScopedEvidenceReader(
                base_url="http://os.local", client=client
            ).read_evidence(req)
        assert res.coverage is not None, label
        assert res.coverage.available is False, label
        assert res.coverage.reason == MissingReason.PROVIDER_FAILURE, label
        assert res.projected_logs == (), label
        assert res.evidence == (), label
        assert res.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
        ), label


@pytest.mark.asyncio
async def test_l1_search_after_pagination_wire_order_monotonicity_and_truncation() -> (
    None
):
    """B3 / D54-05: 2-page native integer sort forwarding, fallback, unsorted reject, cursor guard, ==1000 & 1001."""
    req = _build_l1_request(provider=RCAProviderId.OPENSEARCH_LOGS)

    # 1. 2-page search_after (page 1 = 1000 hits with native integer epoch-ms sort, page 2 = 120 hits)
    base_ts = _EPOCH + timedelta(seconds=100)
    all_hits = [
        _os_hit(
            event_id=uuid5(_NS, f"l1-page-row-{i:04d}"),
            event_time=base_ts + timedelta(milliseconds=i * 100),
            service="order-service",
            severity="error",
            payload={"status_code": 500, "outcome": "error"},
        )
        for i in range(1120)
    ]
    page1_hits = all_hits[:1000]
    page2_hits = all_hits[1000:]
    seen_dsls: list[dict[str, Any]] = []

    def handler_2page(http_req: httpx.Request) -> httpx.Response:
        dsl = json.loads(http_req.content.decode("utf-8"))
        seen_dsls.append(dsl)
        if len(seen_dsls) == 1:
            assert "search_after" not in dsl
            return httpx.Response(200, content=_os_search_response(page1_hits))
        assert dsl["search_after"] == page1_hits[-1]["sort"]
        assert isinstance(dsl["search_after"][0], int)
        return httpx.Response(200, content=_os_search_response(page2_hits))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_2page)) as c_2p:
        res_2p = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_2p
        ).read_evidence(req)
    assert res_2p.coverage == ProviderCoverage(
        provider="opensearch_logs", available=True, reason=None, truncated=False
    )
    assert res_2p.accounting.requests_charged == 2
    assert res_2p.accounting.batches_completed == 2
    assert res_2p.accounting.raw_samples_parsed == 1120
    assert res_2p.accounting.unique_samples_retained == 1120
    assert len(res_2p.evidence) == 1
    assert res_2p.evidence[0].observed_value == 1120.0

    # 2. Mock omitting "sort" falls back to [last_event_time_iso, str(last_event_id)]
    p1_nosort = [{k: v for k, v in h.items() if k != "sort"} for h in page1_hits]
    p2_nosort = [{k: v for k, v in h.items() if k != "sort"} for h in page2_hits[:5]]
    nosort_dsls: list[dict[str, Any]] = []

    def handler_nosort(http_req: httpx.Request) -> httpx.Response:
        dsl = json.loads(http_req.content.decode("utf-8"))
        nosort_dsls.append(dsl)
        if len(nosort_dsls) == 1:
            return httpx.Response(200, content=_os_search_response(p1_nosort))
        assert dsl["search_after"] == [
            p1_nosort[-1]["_source"]["event_time"],
            p1_nosort[-1]["_source"]["event_id"],
        ]
        return httpx.Response(200, content=_os_search_response(p2_nosort))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_nosort)) as c_ns:
        res_ns = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_ns
        ).read_evidence(req)
    assert res_ns.coverage is not None and res_ns.coverage.available is True
    assert res_ns.coverage.truncated is False
    assert res_ns.accounting.unique_samples_retained == 1005

    # 3. Final allowed page == 1000 hits -> truncated=True (FS-07)
    tight_req = _build_l1_request(
        provider=RCAProviderId.OPENSEARCH_LOGS,
        policy=build_ablation_rca_policies()["budget_tight_variant"],
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=_os_search_response(page1_hits))
        )
    ) as c_trunc:
        res_trunc = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_trunc
        ).read_evidence(tight_req)
    assert res_trunc.coverage == ProviderCoverage(
        provider="opensearch_logs", available=True, reason=None, truncated=True
    )
    assert res_trunc.accounting.requests_charged == 1
    assert res_trunc.accounting.unique_samples_retained == 1000

    # 4. 1001 hits in a single page -> FS-13 LIMIT_EXCEEDED
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=_os_search_response(all_hits[:1001]))
        )
    ) as c_1001:
        res_1001 = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_1001
        ).read_evidence(req)
    assert res_1001.coverage == ProviderCoverage(
        provider="opensearch_logs",
        available=False,
        reason=MissingReason.PROVIDER_FAILURE,
        truncated=False,
    )
    assert res_1001.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
    )
    assert res_1001.evidence == ()
    assert res_1001.accounting.raw_samples_parsed == 1001

    # 5. Unsorted wire hits BEFORE parse_evidence_response -> FS-12 fail-closed
    unsorted_hits = [page1_hits[1], page1_hits[0]]
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=_os_search_response(unsorted_hits))
        )
    ) as c_unsorted:
        res_unsorted = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_unsorted
        ).read_evidence(req)
    assert (
        res_unsorted.coverage is not None and res_unsorted.coverage.available is False
    )
    assert res_unsorted.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
    )
    assert res_unsorted.evidence == ()

    # 6. Non-advancing search_after cursor on page 2 -> FS-12 & discards page 1!
    p2_calls = 0

    def handler_stuck(_: httpx.Request) -> httpx.Response:
        nonlocal p2_calls
        p2_calls += 1
        if p2_calls == 1:
            return httpx.Response(200, content=_os_search_response(page1_hits))
        return httpx.Response(200, content=_os_search_response([page1_hits[-1]]))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_stuck)) as c_st:
        res_st = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_st
        ).read_evidence(req)
    assert res_st.coverage is not None and res_st.coverage.available is False
    assert res_st.projected_logs == ()
    assert res_st.evidence == ()
    assert res_st.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
    )

    # 7. Page 2 HTTP 500 after page 1 succeeded -> discards page 1 (FS-11, recoverable=True)
    p2_fail_calls = 0

    def handler_p2_500(_: httpx.Request) -> httpx.Response:
        nonlocal p2_fail_calls
        p2_fail_calls += 1
        if p2_fail_calls == 1:
            return httpx.Response(200, content=_os_search_response(page1_hits))
        return httpx.Response(500, content=b"internal error")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler_p2_500)
    ) as c_500:
        res_500 = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_500
        ).read_evidence(req)
    assert res_500.coverage is not None and res_500.coverage.available is False
    assert res_500.projected_logs == ()
    assert res_500.evidence == ()
    assert res_500.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
    )

    # 8. Identical duplicate event_id deduplicates; conflicting duplicate event_id fails closed
    dup_id = uuid5(_NS, "l1-dup-id")
    dup_hit_a = _os_hit(
        event_id=dup_id,
        event_time=base_ts,
        payload={"status_code": 500, "outcome": "error"},
    )
    dup_hit_b_conflict = _os_hit(
        event_id=dup_id,
        event_time=base_ts,
        payload={"status_code": 503, "outcome": "error"},
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200, content=_os_search_response([dup_hit_a, dup_hit_a])
            )
        )
    ) as c_dup_ok:
        res_dup_ok = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_dup_ok
        ).read_evidence(req)
    assert res_dup_ok.coverage is not None and res_dup_ok.coverage.available is True
    assert res_dup_ok.accounting.raw_samples_parsed == 2
    assert res_dup_ok.accounting.unique_samples_retained == 1
    assert res_dup_ok.accounting.duplicate_samples_deduped == 1

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200, content=_os_search_response([dup_hit_a, dup_hit_b_conflict])
            )
        )
    ) as c_dup_bad:
        res_dup_bad = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_dup_bad
        ).read_evidence(req)
    assert res_dup_bad.coverage is not None and res_dup_bad.coverage.available is False
    assert res_dup_bad.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
    )


@pytest.mark.asyncio
async def test_l1_streaming_byte_limit_budgets_no_borrowing_watermarks_and_handles() -> (
    None
):
    """D54-06 / D54-08 / M3: 2 MiB stream abort, no cross-provider borrowing, 0 retries, watermarks, cancellation."""
    req = _build_l1_request(provider=RCAProviderId.OPENSEARCH_LOGS)

    # 1. > 2 MiB streamed body aborts before full allocation/parse & closes ONLY response stream
    chunk_64k = b" " * 65_536
    # 33 * 65_536 = 2,162,688 > 2,097,152 (aborts on chunk 33 out of 40)
    stream_over = _TrackingAsyncByteStream([chunk_64k] * 40)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=stream_over))
    ) as c_over:
        res_over = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_over
        ).read_evidence(req)
        assert c_over.is_closed is False
    assert stream_over.closed is True
    assert stream_over.chunks_pulled == 33
    assert res_over.coverage is not None and res_over.coverage.available is False
    assert res_over.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
    )

    # 2. Declared Content-Length > 2 MiB aborts with 0 chunks pulled
    stream_cl = _TrackingAsyncByteStream([b"{}"])
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                headers={"Content-Length": str(2 * 1024 * 1024 + 1)},
                stream=stream_cl,
            )
        )
    ) as c_cl:
        res_cl = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_cl
        ).read_evidence(req)
    assert stream_cl.chunks_pulled == 0
    assert stream_cl.closed is True
    assert res_cl.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
    )

    # 3. M3: budget_tight_variant with 0 topology calls charged NEVER lends unused slot to opensearch_logs (>1)
    tight_pol = build_ablation_rca_policies()["budget_tight_variant"]
    tight_budget = ProviderRequestBudget(tight_pol)  # 0 topology calls charged
    tight_req = _build_l1_request(
        provider=RCAProviderId.OPENSEARCH_LOGS, policy=tight_pol
    )
    full_page = [
        _os_hit(
            event_id=uuid5(_NS, f"l1-tight-{i:04d}"),
            event_time=_EPOCH + timedelta(seconds=100) + timedelta(milliseconds=i * 10),
            payload={"status_code": 500},
        )
        for i in range(1000)
    ]
    tight_calls = 0

    def handler_tight(_: httpx.Request) -> httpx.Response:
        nonlocal tight_calls
        tight_calls += 1
        return httpx.Response(200, content=_os_search_response(full_page))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_tight)) as c_t:
        res_t = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_t
        ).read_evidence(tight_req, budget=tight_budget)
    assert tight_calls == 1
    assert tight_budget.charged_for(RCAProviderId.TOPOLOGY) == 0
    assert tight_budget.charged_for(RCAProviderId.OPENSEARCH_LOGS) == 1
    assert tight_budget.remaining_for(RCAProviderId.OPENSEARCH_LOGS) == 0
    assert res_t.coverage is not None and res_t.coverage.truncated is True

    # 4. Connection error executes exact 1 attempt (0 retries) -> FS-11 recoverable=True
    conn_attempts = 0

    def handler_conn_err(_: httpx.Request) -> httpx.Response:
        nonlocal conn_attempts
        conn_attempts += 1
        raise httpx.ConnectError("connection refused")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler_conn_err)
    ) as c_conn:
        res_conn = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_conn
        ).read_evidence(req)
        assert c_conn.is_closed is False
    assert conn_attempts == 1
    assert res_conn.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
    )

    # 5. Permanent HTTP 403 / malformed JSON / duplicate JSON key / NaN -> FS-12 recoverable=False
    for bad_resp in (
        httpx.Response(403, content=b"forbidden"),
        httpx.Response(200, content=b"{not-json"),
        httpx.Response(200, content=b'{"hits":{"hits":[]},"hits":{"hits":[]}}'),
        httpx.Response(200, content=b'{"hits":{"hits":[],"score":NaN}}'),
    ):
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _, r=bad_resp: r)
        ) as c_perm:
            res_perm = await ScopedEvidenceReader(
                base_url="http://os.local", client=c_perm
            ).read_evidence(req)
        assert res_perm.coverage is not None and res_perm.coverage.available is False
        assert res_perm.failure == RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
        )

    # 6. Watermarks: pre-supplied stale (-61s) -> 0 calls FS-06; boundary -60s -> FRESH; header stale -> FS-06
    wm_calls = 0

    def spy_wm(_: httpx.Request) -> httpx.Response:
        nonlocal wm_calls
        wm_calls += 1
        return httpx.Response(200, content=_os_search_response([]))

    req_stale = _build_l1_request(
        provider=RCAProviderId.OPENSEARCH_LOGS,
        watermark_input=ProviderWatermarkInput(
            provider=RCAProviderId.OPENSEARCH_LOGS,
            watermark_at=req.reference_last_seen_at - timedelta(seconds=61),
        ),
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(spy_wm)) as c_wm:
        res_stale = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_wm
        ).read_evidence(req_stale)
    assert wm_calls == 0
    assert res_stale.coverage == ProviderCoverage(
        provider="opensearch_logs",
        available=False,
        reason=MissingReason.UNAVAILABLE,
        truncated=False,
    )
    assert res_stale.failure is None
    assert res_stale.watermark_status == "STALE"
    assert res_stale.staleness_reason == "PROVIDER_WATERMARK_STALE"

    req_fresh_edge = _build_l1_request(
        provider=RCAProviderId.OPENSEARCH_LOGS,
        watermark_input=ProviderWatermarkInput(
            provider=RCAProviderId.OPENSEARCH_LOGS,
            watermark_at=req.reference_last_seen_at - timedelta(seconds=60),
        ),
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(spy_wm)) as c_fresh:
        res_fresh = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_fresh
        ).read_evidence(req_fresh_edge)
    assert res_fresh.coverage is not None and res_fresh.coverage.available is True
    assert res_fresh.watermark_status == "FRESH"

    stale_hdr_val = (
        (req.reference_last_seen_at - timedelta(seconds=61))
        .isoformat()
        .replace("+00:00", "Z")
    )
    valid_hit = _os_hit(
        event_id=uuid5(_NS, "l1-wm-discard"),
        event_time=_EPOCH + timedelta(seconds=255),
        payload={"status_code": 500},
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                headers={WATERMARK_HEADER_NAME: stale_hdr_val},
                content=_os_search_response([valid_hit]),
            )
        )
    ) as c_hdr_stale:
        res_hdr_stale = await ScopedEvidenceReader(
            base_url="http://os.local", client=c_hdr_stale
        ).read_evidence(req)
    assert (
        res_hdr_stale.coverage is not None and res_hdr_stale.coverage.available is False
    )
    assert res_hdr_stale.coverage.reason == MissingReason.UNAVAILABLE
    assert res_hdr_stale.failure is None
    assert res_hdr_stale.projected_logs == ()
    assert res_hdr_stale.evidence == ()
    assert res_hdr_stale.watermark_status == "STALE"

    # 7. Cancellation mid-stream propagates CancelledError & preserves caller AsyncClient open
    entered = asyncio.Event()
    slow_stream = _TrackingAsyncByteStream(
        [b"{}", b"{}"], delay_per_chunk=5.0, entered_event=entered
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=slow_stream))
    ) as c_cancel:
        task = asyncio.create_task(
            ScopedEvidenceReader(
                base_url="http://os.local", client=c_cancel
            ).read_evidence(req)
        )
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert c_cancel.is_closed is False
        assert slow_stream.closed is True

    # Silence unused imports check while verifying direct pure helpers
    assert build_scoped_evidence_dsl is not None
    assert classify_projected_log is not None
    assert normalize_projected_logs is not None
    assert normalize_projected_operational_changes is not None
    assert ScopedEvidenceReadResult is not None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field,value",
    [
        ("schema_version", {"expected_root_cause": "database"}),
        ("schema_version", None),
        ("environment", None),
        ("service", 42),
        ("event_type", {}),
        ("severity", 3),
        ("trace_id", 12345),
        ("scenario_id", None),
        ("scenario_version", []),
        ("reproducibility_key", {}),
    ],
)
async def test_l1_r1_b1_malformed_source_is_typed(field: str, value: Any) -> None:
    hit = _os_hit(
        event_id=uuid5(_NS, "r1-source"), event_time=_EPOCH + timedelta(seconds=255)
    )
    hit["_source"][field] = value
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=_os_search_response([hit]))
        )
    ) as client:
        result = await ScopedEvidenceReader(
            base_url="http://os.local", client=client
        ).read_evidence(_build_l1_request())
    assert result.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
    )
    assert result.projected_logs == result.evidence == ()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "explicit,client_auth,expected",
    [
        (True, None, "Basic cmVhZGVyOnBhc3M="),
        (True, ("client", "pass"), "Basic cmVhZGVyOnBhc3M="),
        (False, ("client", "pass"), "Basic Y2xpZW50OnBhc3M="),
        (False, None, None),
    ],
)
async def test_l1_r1_b2_external_auth(
    explicit: bool,
    client_auth: Any,
    expected: str | None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.core.config import settings

    monkeypatch.setattr(settings, "OPENSEARCH_USER", "settings-user")
    monkeypatch.setattr(settings, "OPENSEARCH_PASSWORD", "settings-pass")
    seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("Authorization"))
        return httpx.Response(200, content=_os_search_response([]))

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), auth=client_auth
    ) as client:
        kwargs = {"user": "reader", "password": "pass"} if explicit else {}
        reader = ScopedEvidenceReader(
            base_url="http://os.local", client=client, **kwargs
        )
        result = await reader.read_evidence(_build_l1_request())
        await reader.close()
        assert not client.is_closed
        await client.get("http://vm.local/read")
    assert result.failure is None
    assert seen == [expected, "Basic Y2xpZW50OnBhc3M=" if client_auth else None]


@pytest.mark.asyncio
@pytest.mark.parametrize("layout", ["same_page", "two_pages"])
async def test_l1_r1_b3_epoch_ms_wire_order(layout: str) -> None:
    ts = _EPOCH + timedelta(seconds=255)
    hits = [
        _os_hit(
            event_id=UUID(int=1),
            event_time=ts + timedelta(microseconds=123900),
            payload={"status_code": 500},
        ),
        _os_hit(
            event_id=UUID(int=65535),
            event_time=ts + timedelta(microseconds=123100),
            payload={"status_code": 500},
        ),
    ]
    req = _build_l1_request()
    if layout == "two_pages":
        req = _build_l1_request(
            policy=req.policy.model_copy(
                update={
                    "query_budget": req.policy.query_budget.model_copy(
                        update={"max_rows_per_request": 1}
                    )
                }
            )
        )
    calls: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(json.loads(request.content))
        if layout == "two_pages":
            if len(calls) == 2:
                assert calls[-1]["search_after"] == hits[0]["sort"]
            page = [hits[len(calls) - 1]]
        else:
            page = hits
        return httpx.Response(200, content=_os_search_response(page))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await ScopedEvidenceReader(
            base_url="http://os.local", client=client
        ).read_evidence(req)
    assert result.failure is None
    assert len(result.projected_logs) == 2
    assert result.accounting.requests_dispatched == (2 if layout == "two_pages" else 1)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutation", ["null", "mixed", "wrong_ms", "regression", "repeat_cursor"]
)
async def test_l1_r1_b3_invalid_sort_is_rejected(mutation: str) -> None:
    hits = [
        _os_hit(
            event_id=UUID(int=i + 1),
            event_time=_EPOCH + timedelta(seconds=255, milliseconds=i),
        )
        for i in range(2)
    ]
    req = _build_l1_request()
    if mutation == "null":
        hits[0]["sort"] = None
    elif mutation == "mixed":
        del hits[1]["sort"]
    elif mutation == "wrong_ms":
        hits[0]["sort"][0] += 1
    elif mutation == "regression":
        hits.reverse()
    else:
        req = _build_l1_request(
            policy=req.policy.model_copy(
                update={
                    "query_budget": req.policy.query_budget.model_copy(
                        update={"max_rows_per_request": 1}
                    )
                }
            )
        )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                content=_os_search_response(
                    [hits[0]] if mutation == "repeat_cursor" else hits
                ),
            )
        )
    ) as client:
        result = await ScopedEvidenceReader(
            base_url="http://os.local", client=client
        ).read_evidence(req)
    assert result.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
    )


def _l1_r1_projected(kind: str) -> Any:
    common = dict(
        event_id=uuid5(_NS, "r1-projected"),
        event_time=_EPOCH,
        tenant_id=_TENANT_A,
        environment="production",
        service="order-service",
        severity="error",
    )
    if kind == "log":
        return ProjectedRuntimeLog(**common, status_code=500)
    return ProjectedOperationalChange(
        **common, change_type="release", deployment_version="v2"
    )


@pytest.mark.parametrize("kind", ["log", "change"])
@pytest.mark.parametrize(
    "mutation",
    [
        "tenant",
        "environment",
        "conflict",
        "object",
        "constructed",
        "mapping_key",
        "mapping_value",
        "mapping_alias",
    ],
)
def test_l1_r1_b4_direct_normalization_rejects(kind: str, mutation: str) -> None:
    record = _l1_r1_projected(kind)
    fn = (
        normalize_projected_logs
        if kind == "log"
        else normalize_projected_operational_changes
    )
    mapping: Any = {"order-service": canonical_service_id("order-service")}
    if mutation == "tenant":
        rows = (
            record,
            record.model_copy(
                update={"tenant_id": _TENANT_B, "event_id": UUID(int=23)}
            ),
        )
    elif mutation == "environment":
        rows = (
            record,
            record.model_copy(
                update={"environment": "other", "event_id": UUID(int=23)}
            ),
        )
    elif mutation == "conflict":
        rows = (record, record.model_copy(update={"severity": "critical"}))
    elif mutation == "object":
        rows = (object(),)
    elif mutation == "constructed":
        rows = (
            type(record).model_construct(
                **{**record.__dict__, "trace_id": "expected_root_cause"}
            ),
        )
    else:
        rows = (record,)
        if mutation == "mapping_key":
            mapping = {42: canonical_service_id("order-service")}
        elif mutation == "mapping_value":
            mapping = {"order-service": str(canonical_service_id("order-service"))}
        else:
            mapping["alias"] = canonical_service_id("order-service")
    with pytest.raises(RCAContractError):
        fn(rows, service_name_to_id=mapping)


@pytest.mark.parametrize("kind", ["log", "change"])
def test_l1_r1_b4_identical_duplicates_are_idempotent(kind: str) -> None:
    record = _l1_r1_projected(kind)
    fn = (
        normalize_projected_logs
        if kind == "log"
        else normalize_projected_operational_changes
    )
    mapping = {"order-service": canonical_service_id("order-service")}
    assert fn((record, record), service_name_to_id=mapping) == fn(
        (record,), service_name_to_id=mapping
    )


@pytest.mark.parametrize(
    "text",
    [
        "upstream_timeout",
        "timed out",
        "connection timeout",
        "read timeout",
        "socket timeout",
        "db timeout",
    ],
)
def test_l1_r1_m1_info_502_timeout(text: str) -> None:
    log = _l1_r1_projected("log").model_copy(
        update={"severity": "info", "status_code": 502, "message": text}
    )
    assert classify_projected_log(log) == (
        SymptomCategory.LOG_DEPENDENCY_TIMEOUT,
        False,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field", ["request_id", "route", "error_type", "resource_kind", "trace_id"]
)
async def test_l1_r1_m2_stripped_masquerade_and_trace_secrets(field: str) -> None:
    payload = {"status_code": 500}
    if field != "trace_id":
        payload[field] = "expected_root_cause"
    hit = _os_hit(
        event_id=UUID(int=15),
        event_time=_EPOCH + timedelta(seconds=255),
        payload=payload,
        trace_id="sk-abcdefgh12345678" if field == "trace_id" else "trace-safe",
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=_os_search_response([hit]))
        )
    ) as client:
        result = await ScopedEvidenceReader(
            base_url="http://os.local", client=client
        ).read_evidence(_build_l1_request())
    assert result.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
    )
    assert result.projected_logs == result.evidence == ()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"user": "reader"},
        {"password": "pass"},
        {"user": "reader", "password": None},
        {"user": None, "password": "pass"},
        {"user": 42, "password": "pass"},
    ],
)
def test_l1_r1_b2_half_credentials_reject(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        ScopedEvidenceReader(base_url="http://os.local", **kwargs)


def test_l1_r1_b4_classifier_revalidates_constructed_redaction() -> None:
    log = _l1_r1_projected("log")
    tampered = ProjectedRuntimeLog.model_construct(
        **{**log.__dict__, "redacted": True, "message": "unsafe retained text"}
    )
    with pytest.raises(RCAContractError):
        classify_projected_log(tampered)


@pytest.mark.asyncio
async def test_l1_r1_m3_log_result_rejects_quarantine_count() -> None:
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=_os_search_response([]))
        )
    ) as client:
        result = await ScopedEvidenceReader(
            base_url="http://os.local", client=client
        ).read_evidence(_build_l1_request())
    with pytest.raises(ValidationError, match="control markers"):
        ScopedEvidenceReadResult.model_validate(
            {
                **result.__dict__,
                "quarantined_control_marker_count": 1,
                "accounting": result.accounting.model_copy(
                    update={"raw_samples_parsed": 1}
                ),
            }
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [ValueError, TypeError])
async def test_l1_r1_b1_parser_exceptions_are_typed(
    monkeypatch: pytest.MonkeyPatch, error: type[Exception]
) -> None:
    import app.rca.adapters as adapters

    def bad_parser(_: Any) -> Any:
        raise error("malformed backend value")

    monkeypatch.setattr(adapters, "parse_evidence_response", bad_parser)
    hit = _os_hit(event_id=UUID(int=31), event_time=_EPOCH + timedelta(seconds=255))
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=_os_search_response([hit]))
        )
    ) as client:
        result = await ScopedEvidenceReader(
            base_url="http://os.local", client=client
        ).read_evidence(_build_l1_request())
    assert result.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["omitted", "iso", "mixed_type"])
async def test_l1_r1_b3_precise_and_mixed_sort_controls(mode: str) -> None:
    ts = _EPOCH + timedelta(seconds=255)
    hits = [
        _os_hit(
            event_id=UUID(int=i + 1),
            event_time=ts + timedelta(microseconds=123900 - i * 800),
        )
        for i in range(2)
    ]
    for hit in hits:
        if mode == "omitted":
            del hit["sort"]
        elif mode == "iso":
            hit["sort"][0] = hit["_source"]["event_time"]
    if mode == "mixed_type":
        hits[1]["sort"][0] = hits[1]["_source"]["event_time"]
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=_os_search_response(hits))
        )
    ) as client:
        result = await ScopedEvidenceReader(
            base_url="http://os.local", client=client
        ).read_evidence(_build_l1_request())
    assert result.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case",
    [
        "expired_before",
        "expired_between",
        "watermark",
        "redirect",
        "skew_boundary",
        "page_1000_empty",
        "page_1000_1000",
        "quarantined_1000",
    ],
)
async def test_l1_r1_m5_boundaries(case: str) -> None:
    req = _build_l1_request(
        provider=RCAProviderId.OPENSEARCH_CHANGES
        if case == "quarantined_1000"
        else RCAProviderId.OPENSEARCH_LOGS
    )
    now = [0]
    calls: list[dict[str, Any]] = []
    ts = _EPOCH + timedelta(seconds=255)
    rows = [
        _os_hit(
            event_id=UUID(int=i + 1),
            event_time=ts + timedelta(milliseconds=i),
            ingested_at=ts + timedelta(milliseconds=i, seconds=-60)
            if case == "skew_boundary"
            else None,
            event_type="system" if case == "quarantined_1000" else "log",
            payload={
                "marker": "fault_injected",
                "fault_id": "fixture-fault",
                "fault_type": "error",
            }
            if case == "quarantined_1000"
            else {"status_code": 500},
        )
        for i in range(
            2000
            if case == "page_1000_1000"
            else 1000
            if case in ("page_1000_empty", "expired_between", "quarantined_1000")
            else 1
        )
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(json.loads(request.content))
        if len(calls) == 2:
            assert calls[-1]["search_after"] == rows[999]["sort"]
        if case == "redirect":
            return httpx.Response(302, headers={"Location": "http://elsewhere.local/"})
        page = rows[:1000] if len(calls) == 1 else rows[1000:]
        return httpx.Response(
            200,
            content=_os_search_response(page),
            headers={WATERMARK_HEADER_NAME: "not-a-timestamp"}
            if case == "watermark"
            else {},
        )

    class BoundaryBudget(ProviderRequestBudget):
        def reserve_request(self, provider: RCAProviderId) -> Any:
            if case == "expired_between" and len(calls) == 1:
                now[0] = 2_000_000_000
            return super().reserve_request(provider)

    budget = BoundaryBudget(
        req.policy, remaining_query_budget_seconds=1.0, clock_ns=lambda: now[0]
    )
    if case == "expired_before":
        now[0] = 2_000_000_000
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), follow_redirects=True
    ) as client:
        result = await ScopedEvidenceReader(
            base_url="http://os.local", client=client
        ).read_evidence(req, budget=budget)
        assert not client.is_closed
    if case in ("expired_before", "expired_between", "watermark", "redirect"):
        assert result.failure == RCAFailure(
            stage="CONTEXT",
            code=FailureCode.CONTEXT_FAILURE,
            recoverable=case.startswith("expired"),
        )
        assert (
            result.evidence == result.projected_logs == result.projected_changes == ()
        )
        assert len(calls) == (0 if case == "expired_before" else 1)
        if case == "expired_between":
            assert result.accounting.batches_completed == 1
    else:
        assert result.failure is None
        assert result.coverage is not None
        assert result.coverage.truncated == (
            case in ("page_1000_1000", "quarantined_1000")
        )
        assert len(calls) == (2 if case.startswith("page_") else 1)
        assert result.accounting.raw_samples_parsed == len(rows)
        if case == "quarantined_1000":
            assert (
                result.quarantined_control_marker_count == 1000 and not result.evidence
            )


@pytest.mark.asyncio
async def test_l1_r1_b2_internal_defaults_and_explicit_disable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.core.config import settings

    monkeypatch.setattr(settings, "OPENSEARCH_USER", "settings-user")
    monkeypatch.setattr(settings, "OPENSEARCH_PASSWORD", "settings-pass")
    reader = ScopedEvidenceReader(base_url="http://os.local")
    client = await reader._get_client()
    assert isinstance(client.auth, httpx.BasicAuth)
    await reader.close()
    assert client.is_closed
    seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("Authorization"))
        return httpx.Response(200, content=_os_search_response([]))

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), auth=("client", "pass")
    ) as external:
        reader = ScopedEvidenceReader(
            base_url="http://os.local", client=external, user=None, password=None
        )
        assert (await reader.read_evidence(_build_l1_request())).failure is None
        await external.get("http://vm.local/read")
        await reader.close()
        assert not external.is_closed
    assert seen == [None, "Basic Y2xpZW50OnBhc3M="]


@pytest.mark.parametrize("kind", ["log", "change"])
@pytest.mark.parametrize("trace", ["sk-abcdefgh12345678", "0xdeadbeef"])
def test_l1_r1_m2_direct_projection_secret_rejected(kind: str, trace: str) -> None:
    record = _l1_r1_projected(kind).model_copy(update={"trace_id": trace})
    fn = (
        normalize_projected_logs
        if kind == "log"
        else normalize_projected_operational_changes
    )
    with pytest.raises(RCAContractError):
        fn(
            (record,),
            service_name_to_id={"order-service": canonical_service_id("order-service")},
        )


def _s1_fixture(**kwargs: Any) -> tuple[RCAContextAssemblyRequest, TopologySnapshot]:
    admission, snapshot = _build_fixture(**kwargs)
    return RCAContextAssemblyRequest(**admission.__dict__), snapshot


def _neo4j_provider_from_snapshot(snapshot: TopologySnapshot) -> Neo4jTopologyProvider:
    return Neo4jTopologyProvider(
        driver=_FakeNeo4jDriver(snapshot, reverse_wire_order=True),
        topology_id=snapshot.version.topology_id,
        topology_version=snapshot.version.topology_version,
    )  # type: ignore[arg-type]


def _s1_metric(
    name: str,
    value: float,
    second: float = 255,
    service: str = "order-service",
    identity: str = "",
) -> ProjectedRuntimeMetric:
    return ProjectedRuntimeMetric(
        event_id=uuid5(_NS, f"s1:{name}:{value}:{second}:{service}:{identity}"),
        tenant_id=_TENANT_A,
        environment="production",
        service=service,
        timestamp=_EPOCH + timedelta(seconds=second),
        metric=name,
        value=value,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["provided", "canonical", "neo4j"])
async def test_s1_assembly_parity_immutable_roundtrip_and_restore(kind: str) -> None:
    request, snapshot = _s1_fixture()
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req.url.path)
        if req.url.host == "vm.local":
            data = parse_qs(req.content.decode())
            body = (
                _vm_export_line(metric="simulated_cpu_utilization_pct", values=[85.5])
                if "simulated_cpu_utilization_pct" in data["match[]"][0]
                else b""
            )
            return httpx.Response(200, content=body)
        hit = _os_hit(
            event_id=UUID(int=55),
            event_time=_EPOCH + timedelta(seconds=255),
            payload={"status_code": 500},
        )
        return httpx.Response(200, content=_os_search_response([hit]))

    before = serialize_topology_snapshot(snapshot), request.model_dump_json()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        if kind == "provided":
            topology = PinnedTopologySource(snapshot=snapshot)
        elif kind == "canonical":
            topology = PinnedTopologySource(provider=CanonicalTopologyProvider())
        else:
            topology = PinnedTopologySource(
                provider=_neo4j_provider_from_snapshot(snapshot)
            )
        result = await assemble_rca_context(
            request=request,
            providers=RCAContextProviders(
                topology=topology,
                metrics=ScopedMetricReader(base_url="http://vm.local", client=client),
                logs=ScopedEvidenceReader(base_url="http://os.local", client=client),
            ),
        )
        assert type(result) is RCAContextAssemblyResult
        assert {e.category for e in result.context.evidence} == {
            "metric.cpu_saturation",
            "log.application_error",
        }
        assert result.failures == ()
        assert result.total_requests_charged == 5 + (kind != "provided")
        assert len(calls) == 5 and not client.is_closed
        assert {p.provider for p in result.context.providers} == {
            "topology",
            "victoriametrics",
            "opensearch_logs",
        }
        assert (
            serialize_topology_snapshot(snapshot) == before[0]
            and request.model_dump_json() == before[1]
        )
        wire = serialize_context_assembly_result(result)
        assert deserialize_context_assembly_result(wire) == result
        raw = serialize_rca_contract(result.context)
        restored = restore_rca_context_snapshot(
            raw,
            expected_source=result.context.source,
            expected_context_fingerprint=result.context.context_fingerprint,
        )
        assert serialize_rca_contract(restored) == raw and len(calls) == 5
        with pytest.raises(ValidationError):
            result.context.context_fingerprint = "0" * 64
        with pytest.raises(RCAContextAssemblyError):
            restore_rca_context_snapshot(
                raw,
                expected_source=result.context.source,
                expected_context_fingerprint="0" * 64,
            )


@pytest.mark.asyncio
async def test_s1_snapshot_equivalence_ignores_attempt_clock_and_graph_handle() -> None:
    req, snap = _s1_fixture()
    outcomes = []
    for source in (
        PinnedTopologySource(snapshot=snap),
        PinnedTopologySource(provider=CanonicalTopologyProvider()),
        PinnedTopologySource(provider=_neo4j_provider_from_snapshot(snap)),
    ):
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda r: httpx.Response(
                    200,
                    content=b""
                    if r.url.host == "vm.local"
                    else _os_search_response([]),
                )
            )
        ) as client:
            outcomes.append(
                await assemble_rca_context(
                    request=req,
                    providers=RCAContextProviders(
                        topology=source,
                        metrics=ScopedMetricReader(
                            base_url="http://vm.local", client=client
                        ),
                        logs=ScopedEvidenceReader(
                            base_url="http://os.local", client=client
                        ),
                    ),
                )
            )
    assert len({serialize_rca_contract(r.context) for r in outcomes}) == 1
    assert [r.total_requests_charged for r in outcomes] == [5, 6, 6]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "state",
    [
        "missing",
        "empty",
        "stale",
        "transient",
        "permanent",
        "oversized",
        "foreign",
        "truth",
        "disabled",
    ],
)
@pytest.mark.parametrize("provider", ["metrics", "logs", "changes"])
async def test_s1_provider_state_matrix(state: str, provider: str) -> None:
    policy = (
        build_change_aware_rca_policy()
        if provider == "changes" and state != "disabled"
        else build_baseline_rca_policy()
    )
    request, snapshot = _s1_fixture(rca_policy=policy)
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        if state == "transient":
            return httpx.Response(503)
        if state == "permanent":
            return httpx.Response(403)
        if state == "oversized":
            return httpx.Response(
                200, headers={"Content-Length": str(2097153)}, content=b"x"
            )
        if provider == "metrics":
            if state in ("foreign", "truth"):
                return httpx.Response(
                    200,
                    content=_vm_export_line(
                        metric="simulated_cpu_utilization_pct",
                        tenant_id=_TENANT_B if state == "foreign" else _TENANT_A,
                        extra_labels={"expected_root_cause": "database"}
                        if state == "truth"
                        else {},
                    ),
                )
            return httpx.Response(200, content=b"")
        if state in ("foreign", "truth"):
            h = _os_hit(
                event_id=UUID(int=99),
                event_time=_EPOCH + timedelta(seconds=255),
                tenant_id=_TENANT_B if state == "foreign" else _TENANT_A,
                event_type="system" if provider == "changes" else "log",
                payload={"expected_root_cause": "database"}
                if state == "truth"
                else {
                    "marker": "deployment_changed",
                    "change_type": "release",
                    "deployment_version": "v1",
                }
                if provider == "changes"
                else {"status_code": 500},
            )
            return httpx.Response(200, content=_os_search_response([h]))
        return httpx.Response(200, content=_os_search_response([]))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        reader = (
            ScopedMetricReader(base_url="http://vm.local", client=client)
            if provider == "metrics"
            else ScopedEvidenceReader(base_url="http://os.local", client=client)
        )
        handles = {provider: reader} if state != "missing" else {}
        pid = {
            "metrics": RCAProviderId.VICTORIAMETRICS,
            "logs": RCAProviderId.OPENSEARCH_LOGS,
            "changes": RCAProviderId.OPENSEARCH_CHANGES,
        }[provider]
        if state == "stale":
            request = request.model_copy(
                update={"provider_watermarks": ((pid, _EPOCH),)}
            )
        out = await assemble_rca_context(
            request=request,
            providers=RCAContextProviders(
                topology=PinnedTopologySource(snapshot=snapshot), **handles
            ),
        )
        coverage = {c.provider: c for c in out.context.providers}
        if provider == "changes" and state == "disabled":
            assert pid.value not in coverage and not calls
        elif state in ("missing", "stale"):
            assert coverage[pid.value].reason == MissingReason.UNAVAILABLE and not calls
            assert not out.failures
        elif state in ("empty", "disabled"):
            assert coverage[pid.value].available and not out.failures
        else:
            assert coverage[pid.value].reason == MissingReason.PROVIDER_FAILURE
            assert out.failures == (
                RCAFailure(
                    stage="CONTEXT",
                    code=FailureCode.LIMIT_EXCEEDED
                    if state == "oversized"
                    else FailureCode.CONTEXT_FAILURE,
                    recoverable=state == "transient",
                ),
            )
            assert len(calls) == 1
        assert not out.context.evidence and not client.is_closed


@pytest.mark.asyncio
@pytest.mark.parametrize("remaining", [0.0, 0.001])
async def test_s1_shared_deadline_spent_during_admission(remaining: float) -> None:
    request, snapshot = _s1_fixture()
    ticks = [0]
    calls = []

    def clock() -> int:
        ticks[0] += 100_000_000
        return ticks[0]

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda r: calls.append(r) or httpx.Response(200, content=b"")
        )
    ) as client:
        out = await assemble_rca_context(
            request=request,
            providers=RCAContextProviders(
                topology=PinnedTopologySource(snapshot=snapshot),
                metrics=ScopedMetricReader(base_url="http://vm.local", client=client),
            ),
            remaining_query_budget_seconds=remaining,
            clock_ns=clock,
        )
    assert not calls and out.total_requests_charged == 0
    assert out.failures == (
        RCAFailure(stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True),
    )


@pytest.mark.asyncio
async def test_s1_budget_tight_no_borrowing_and_enabled_optional_omission() -> None:
    policy = build_ablation_rca_policies()["budget_tight_variant"]
    request, snapshot = _s1_fixture(rca_policy=policy)
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req.url.host)
        if req.url.host == "vm.local":
            return httpx.Response(200, content=b"")
        hits = [
            _os_hit(
                event_id=UUID(int=i + 1),
                event_time=_EPOCH + timedelta(seconds=255, milliseconds=i),
            )
            for i in range(1000)
        ]
        return httpx.Response(200, content=_os_search_response(hits))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        out = await assemble_rca_context(
            request=request,
            providers=RCAContextProviders(
                topology=PinnedTopologySource(snapshot=snapshot),
                metrics=ScopedMetricReader(base_url="http://vm.local", client=client),
                logs=ScopedEvidenceReader(base_url="http://os.local", client=client),
            ),
        )
    assert (
        calls == ["vm.local", "vm.local", "os.local"]
        and out.total_requests_charged == 3
    )
    assert next(
        c for c in out.context.providers if c.provider == "opensearch_logs"
    ).truncated


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "metric,low,high,category,counter",
    [
        (
            "simulated_cpu_utilization_pct",
            50.0,
            80.0,
            "metric.cpu_saturation",
            "counter.cpu_healthy",
        ),
        (
            "simulated_memory_utilization_pct",
            50.0,
            80.0,
            "metric.memory_exhaustion",
            "counter.memory_healthy",
        ),
        (
            "simulated_connection_pool_used",
            50.0,
            80.0,
            "metric.connection_pool_saturation",
            "counter.connection_pool_healthy",
        ),
        (
            "simulated_error_rate",
            0.01,
            0.05,
            "metric.error_rate_spike",
            "counter.error_rate_healthy",
        ),
        (
            "http_requests_total",
            15.0,
            25.0,
            "metric.request_rate_surge",
            "counter.traffic_nominal",
        ),
    ],
)
async def test_s1_metric_neutral_gaps_whole_active_and_dedup(
    metric: str, low: float, high: float, category: str, counter: str
) -> None:
    req, snapshot = _build_fixture()
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snapshot)
        )
    ).admitted
    for value, expected in [(low, counter), ((low + high) / 2, None), (high, category)]:
        sample = _s1_metric(metric, value)
        items = normalize_projected_metrics((sample, sample), admitted=admitted)
        assert [i.category for i in items] == ([expected] if expected else [])
        assert all(i.observed_value == value for i in items)
    items = normalize_projected_metrics(
        (_s1_metric(metric, low, 240), _s1_metric(metric, high, 255)), admitted=admitted
    )
    assert [i.category for i in items] == [category]
    assert not normalize_projected_metrics(
        (_s1_metric(metric, low, 240),), admitted=admitted
    )


@pytest.mark.asyncio
async def test_s1_rps_utc_buckets_not_total_window_average_and_boundaries() -> None:
    req, snap = _build_fixture()
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted
    rows = tuple(
        _s1_metric("http_requests_total", 1.0, 255.01 + i * 0.01) for i in range(25)
    )
    items = normalize_projected_metrics(rows, admitted=admitted)
    assert (
        len(items) == 1
        and items[0].observed_value == 25.0
        and items[0].start_at == _EPOCH + timedelta(seconds=255)
    )
    assert items == normalize_projected_metrics(
        tuple(reversed(rows)), admitted=admitted
    )
    with pytest.raises(RCAContractError):
        normalize_projected_metrics(
            (rows[0], rows[0].model_copy(update={"value": 2.0})), admitted=admitted
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad", ["tenant", "window", "constructed", "negative", "boolean", "ratio"]
)
async def test_s1_metric_normalization_fails_closed(bad: str) -> None:
    req, snap = _build_fixture()
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted
    sample = _s1_metric("simulated_cpu_utilization_pct", 85.0)
    update = (
        {"tenant_id": _TENANT_B}
        if bad == "tenant"
        else {"timestamp": _EPOCH - timedelta(days=1)}
        if bad == "window"
        else {"value": float("nan")}
        if bad == "constructed"
        else {"value": -1.0}
        if bad == "negative"
        else {"metric": "simulated_is_available", "value": 0.5}
        if bad == "boolean"
        else {"metric": "simulated_error_rate", "value": 2.0}
    )
    with pytest.raises(RCAContractError):
        normalize_projected_metrics(
            (sample.model_copy(update=update),), admitted=admitted
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutation", ["request", "tenant", "policy", "cutoff", "provider"]
)
async def test_s1_prequery_rejections(mutation: str) -> None:
    request, snapshot = _s1_fixture()
    calls = []
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda r: calls.append(r) or httpx.Response(200, content=b"")
        )
    ) as client:
        handles = RCAContextProviders(
            topology=PinnedTopologySource(snapshot=snapshot),
            metrics=ScopedMetricReader(base_url="http://vm.local", client=client),
        )
        if mutation == "request":
            request = request.model_copy(update={"expected_revision": True})
        elif mutation == "tenant":
            request = request.model_copy(update={"expected_tenant_id": _TENANT_B})
        elif mutation == "policy":
            request = request.model_copy(
                update={
                    "execution": request.execution.model_copy(
                        update={"policy_fingerprint": "0" * 64}
                    )
                }
            )
        elif mutation == "cutoff":
            request = request.model_copy(update={"observation_cutoff": _EPOCH})
        else:
            handles = RCAContextProviders(topology=handles.topology, metrics=object())
        with pytest.raises(RCAContextAssemblyError):
            await assemble_rca_context(request=request, providers=handles)
        assert not calls


@pytest.mark.asyncio
async def test_s1_global_cap_prefix_and_every_affected_provider_marked() -> None:
    req, snap = _build_fixture(
        rca_policy=build_ablation_rca_policies()["budget_tight_variant"]
    )
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted
    records = []
    for i in range(70):
        provider = "opensearch_logs" if i % 2 else "victoriametrics"
        records.append(
            EvidenceItem(
                evidence_id=UUID(int=i + 1),
                tenant_id=_TENANT_A,
                environment="production",
                service_id=canonical_service_id("order-service"),
                source="LOG" if i % 2 else "METRIC",
                provider=provider,
                source_version="opensearch-logs/v1" if i % 2 else "victoriametrics/v1",
                source_record_id=f"fixture-{i}",
                provenance_fingerprint="0" * 64,
                category="log.application_error" if i % 2 else "metric.cpu_saturation",
                start_at=_EPOCH + timedelta(seconds=250, milliseconds=i),
                end_at=_EPOCH + timedelta(seconds=250, milliseconds=i),
                observed_value=90.0,
                unit="count" if i % 2 else "percent",
                missing_reason=None,
                redacted=False,
            )
        )
    coverage = tuple(
        ProviderCoverage(provider=p, available=True, reason=None, truncated=False)
        for p in ("topology", "victoriametrics", "opensearch_logs")
    )
    out = _freeze_rca_context(admitted, tuple(reversed(records)), coverage)
    assert {e.evidence_id for e in out.evidence} == {
        e.evidence_id for e in records[:64]
    }
    assert {p.provider for p in out.providers if p.truncated} == {
        "victoriametrics",
        "opensearch_logs",
    }
    assert out.evidence == tuple(sorted(out.evidence, key=lambda e: str(e.evidence_id)))


@pytest.mark.asyncio
async def test_s1_size_cap_raises_typed_limit_without_snapshot() -> None:
    policy = build_baseline_rca_policy()
    policy = policy.model_copy(
        update={"limits": policy.limits.model_copy(update={"max_context_bytes": 1024})}
    )
    req, snap = _s1_fixture(rca_policy=policy)
    with pytest.raises(RCAContextLimitError) as exc:
        await assemble_rca_context(
            request=req,
            providers=RCAContextProviders(topology=PinnedTopologySource(snapshot=snap)),
        )
    assert exc.value.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutation",
    [
        "total",
        "failure_list",
        "provider_cap",
        "context",
        "disabled_work",
        "unknown_field",
    ],
)
async def test_s1_wrapper_tampering_rejected(mutation: str) -> None:
    req, snap = _s1_fixture()
    result = await assemble_rca_context(
        request=req,
        providers=RCAContextProviders(topology=PinnedTopologySource(snapshot=snap)),
    )
    payload = json.loads(serialize_context_assembly_result(result))
    if mutation == "total":
        payload["total_requests_charged"] = 1
    elif mutation == "failure_list":
        payload["failures"] = [
            RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
            ).model_dump(mode="json")
        ]
    elif mutation == "provider_cap":
        payload["diagnostics"][0]["requests_charged"] = 8
        payload["total_requests_charged"] = 8
    elif mutation == "context":
        payload["context"]["context_fingerprint"] = "0" * 64
    elif mutation == "disabled_work":
        next(d for d in payload["diagnostics"] if not d["enabled"])[
            "response_bytes"
        ] = 1
        payload["total_response_bytes"] = 1
    else:
        payload["injected"] = True
    with pytest.raises(RCAContextAssemblyError):
        deserialize_context_assembly_result(json.dumps(payload).encode())


@pytest.mark.asyncio
async def test_s1_partial_page_failure_discards_only_bad_provider() -> None:
    req, snap = _s1_fixture()
    log_pages = [0]

    def handler(r: httpx.Request) -> httpx.Response:
        if r.url.host == "vm.local":
            return httpx.Response(
                200,
                content=_vm_export_line(metric="simulated_cpu_utilization_pct")
                if "simulated_cpu_utilization_pct"
                in parse_qs(r.content.decode())["match[]"][0]
                else b"",
            )
        log_pages[0] += 1
        if log_pages[0] == 2:
            return httpx.Response(503)
        return httpx.Response(
            200,
            content=_os_search_response(
                [
                    _os_hit(
                        event_id=UUID(int=i + 1),
                        event_time=_EPOCH + timedelta(seconds=255, milliseconds=i),
                        payload={"status_code": 500},
                    )
                    for i in range(1000)
                ]
            ),
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await assemble_rca_context(
            request=req,
            providers=RCAContextProviders(
                topology=PinnedTopologySource(snapshot=snap),
                metrics=ScopedMetricReader(base_url="http://vm.local", client=client),
                logs=ScopedEvidenceReader(base_url="http://os.local", client=client),
            ),
        )
    assert log_pages[0] == 2 and result.total_requests_charged == 6
    assert {e.provider for e in result.context.evidence} == {"victoriametrics"}
    assert result.failures == (
        RCAFailure(stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("freshness", ["stale_topology", "clamped", "fresh_boundary"])
async def test_s1_topology_and_cutoff_states(freshness: str) -> None:
    kwargs = (
        {
            "incident_started": _EPOCH + timedelta(seconds=4000),
            "incident_last_seen": _EPOCH + timedelta(seconds=4015),
        }
        if freshness == "stale_topology"
        else {"observation_cutoff": _EPOCH + timedelta(seconds=275)}
        if freshness == "clamped"
        else {"topology_captured_at": _EPOCH + timedelta(seconds=265 - 3600)}
    )
    req, snap = _s1_fixture(**kwargs)
    result = await assemble_rca_context(
        request=req,
        providers=RCAContextProviders(topology=PinnedTopologySource(snapshot=snap)),
    )
    topology = next(p for p in result.context.providers if p.provider == "topology")
    assert topology.available == (freshness != "stale_topology") and not result.failures
    if freshness == "stale_topology":
        assert topology.reason == MissingReason.UNAVAILABLE
    if freshness == "clamped":
        assert (
            result.admitted.evidence_window.effective_window_end
            == _EPOCH + timedelta(seconds=275)
        )


@pytest.mark.asyncio
async def test_s1_truth_metadata_does_not_change_context() -> None:
    req, snap = _s1_fixture()
    outputs = []
    for seed in ("42", "99"):

        def handler(r: httpx.Request) -> httpx.Response:
            if r.url.host == "vm.local":
                return httpx.Response(
                    200,
                    content=_vm_export_line(
                        metric="simulated_cpu_utilization_pct",
                        seed=seed,
                        scenario_id="cpu-saturation"
                        if seed == "42"
                        else "memory-exhaustion",
                        run_id=uuid5(_NS, "different-run-" + seed),
                    )
                    if "simulated_cpu_utilization_pct"
                    in parse_qs(r.content.decode())["match[]"][0]
                    else b"",
                )
            return httpx.Response(200, content=_os_search_response([]))

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            outputs.append(
                await assemble_rca_context(
                    request=req,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(snapshot=snap),
                        metrics=ScopedMetricReader(
                            base_url="http://vm.local", client=client
                        ),
                        logs=ScopedEvidenceReader(
                            base_url="http://os.local", client=client
                        ),
                    ),
                )
            )
    assert serialize_rca_contract(outputs[0].context) == serialize_rca_contract(
        outputs[1].context
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["latency", "availability"])
async def test_s1_joint_healthy_counters_require_all_sources(family: str) -> None:
    req, snap = _build_fixture()
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted
    pairs = (
        [
            ("simulated_effective_latency_ms", 10.0),
            ("http_request_duration_ms", 50.0),
            ("simulated_timeout_rate", 0.0),
        ]
        if family == "latency"
        else [
            ("simulated_network_reachable", 1.0),
            ("simulated_is_available", 1.0),
            ("simulated_is_crashed", 0.0),
        ]
    )
    rows = tuple(_s1_metric(name, value) for name, value in pairs)
    assert not normalize_projected_metrics(rows[:1], admitted=admitted)
    healthy = normalize_projected_metrics(rows, admitted=admitted)
    assert [e.category for e in healthy] == [
        "counter.latency_healthy"
        if family == "latency"
        else "counter.availability_healthy"
    ]
    assert healthy[0].observed_value == (50.0 if family == "latency" else 1.0)
    bad = rows[-1].model_copy(
        update={"value": 1.0 if family == "availability" else 0.1}
    )
    items = normalize_projected_metrics((*rows[:-1], bad), admitted=admitted)
    assert not any(e.category.startswith("counter.") for e in items)


@pytest.mark.asyncio
async def test_s1_fractional_rps_bucket_stays_in_admitted_window() -> None:
    req, snap = _build_fixture(incident_started=_EPOCH + timedelta(seconds=250.5))
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted
    sample = _s1_metric("http_requests_total", 25.0, -49.5)
    items = normalize_projected_metrics((sample,), admitted=admitted)
    assert items[0].start_at == admitted.evidence_window.window_start
    out = _freeze_rca_context(
        admitted,
        items,
        tuple(
            ProviderCoverage(provider=p, available=True, reason=None, truncated=False)
            for p in ("topology", "victoriametrics", "opensearch_logs")
        ),
    )
    assert serialize_rca_contract(out)


@pytest.mark.asyncio
async def test_s1_assembly_global_cap_diagnostic_matches_dropped_provider() -> None:
    policy = build_baseline_rca_policy()
    policy = policy.model_copy(
        update={"limits": policy.limits.model_copy(update={"max_evidence_items": 1})}
    )
    req, snap = _s1_fixture(rca_policy=policy)

    def handler(r: httpx.Request) -> httpx.Response:
        if r.url.host == "vm.local":
            return httpx.Response(
                200,
                content=_vm_export_line(metric="simulated_cpu_utilization_pct")
                if "simulated_cpu_utilization_pct"
                in parse_qs(r.content.decode())["match[]"][0]
                else b"",
            )
        return httpx.Response(
            200,
            content=_os_search_response(
                [
                    _os_hit(
                        event_id=UUID(int=88),
                        event_time=_EPOCH + timedelta(seconds=255),
                        payload={"status_code": 500},
                    )
                ]
            ),
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await assemble_rca_context(
            request=req,
            providers=RCAContextProviders(
                topology=PinnedTopologySource(snapshot=snap),
                metrics=ScopedMetricReader(base_url="http://vm.local", client=client),
                logs=ScopedEvidenceReader(base_url="http://os.local", client=client),
            ),
        )
    assert len(result.context.evidence) == 1
    assert sum(d.dropped_evidence_items for d in result.diagnostics) == 1
    dropped = {d.provider.value for d in result.diagnostics if d.dropped_evidence_items}
    assert dropped == {p.provider for p in result.context.providers if p.truncated}
    assert result.context.evidence[0].provider not in dropped
    assert (
        deserialize_context_assembly_result(serialize_context_assembly_result(result))
        == result
    )


@pytest.mark.asyncio
async def test_s1_shared_deadline_is_not_reset_for_next_provider() -> None:
    req, snap = _s1_fixture()
    now = [0]
    calls = []

    def handler(r: httpx.Request) -> httpx.Response:
        calls.append(r.url.host)
        now[0] += 700_000_000
        assert r.url.host == "vm.local"
        return httpx.Response(200, content=b"")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        out = await assemble_rca_context(
            request=req,
            providers=RCAContextProviders(
                topology=PinnedTopologySource(snapshot=snap),
                metrics=ScopedMetricReader(base_url="http://vm.local", client=client),
                logs=ScopedEvidenceReader(base_url="http://os.local", client=client),
            ),
            remaining_query_budget_seconds=1.0,
            clock_ns=lambda: now[0],
        )
        assert not client.is_closed
    assert calls == ["vm.local", "vm.local"] and out.total_requests_charged == 2
    assert len(out.failures) == 2 and all(f.recoverable for f in out.failures)
    assert not out.context.evidence


@pytest.mark.asyncio
async def test_s1_cancellation_preserves_caller_client() -> None:
    req, snap = _s1_fixture()
    entered = asyncio.Event()
    block = asyncio.Event()

    async def handler(r: httpx.Request) -> httpx.Response:
        entered.set()
        await block.wait()
        return httpx.Response(200, content=b"")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        task = asyncio.create_task(
            assemble_rca_context(
                request=req,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snap),
                    metrics=ScopedMetricReader(
                        base_url="http://vm.local", client=client
                    ),
                ),
            )
        )
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not client.is_closed


@pytest.mark.asyncio
async def test_s1_fractional_active_rps_excludes_prefault_counts() -> None:
    req, snap = _build_fixture(incident_started=_EPOCH + timedelta(seconds=250.5))
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted
    rows = (
        _s1_metric("http_requests_total", 10.0, 250.1),
        _s1_metric("http_requests_total", 10.0, 250.6),
    )
    result = normalize_projected_metrics(rows, admitted=admitted)
    assert (
        len(result) == 1
        and result[0].category == "counter.traffic_nominal"
        and result[0].observed_value == 10.0
    )


@pytest.mark.asyncio
async def test_s1_invalid_metric_measurement_is_typed_provider_failure() -> None:
    req, snap = _s1_fixture()

    def handler(r: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=_vm_export_line(
                metric="simulated_cpu_utilization_pct", values=[-1.0]
            )
            if "simulated_cpu_utilization_pct"
            in parse_qs(r.content.decode())["match[]"][0]
            else b"",
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await assemble_rca_context(
            request=req,
            providers=RCAContextProviders(
                topology=PinnedTopologySource(snapshot=snap),
                metrics=ScopedMetricReader(base_url="http://vm.local", client=client),
            ),
        )
    assert result.failures == (
        RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
        ),
    )
    assert not result.context.evidence
    assert (
        next(
            d for d in result.diagnostics if d.provider == RCAProviderId.VICTORIAMETRICS
        ).retained_rows
        == 0
    )


@pytest.mark.asyncio
async def test_s1_pre_admission_topology_outage_preserves_c1_typed_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    req, snap = _s1_fixture()
    provider = CanonicalTopologyProvider()

    async def outage(**kwargs: Any) -> Any:
        raise TopologyProviderError("unavailable")

    monkeypatch.setattr(provider, "get_snapshot", outage)
    with pytest.raises(RCAContextAssemblyError) as caught:
        await assemble_rca_context(
            request=req,
            providers=RCAContextProviders(
                topology=PinnedTopologySource(provider=provider)
            ),
        )
    assert caught.value.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case", ["raw_string", "oversized_handoff", "oversized_policy"]
)
async def test_s1_raw_input_and_policy_limits_precede_coercion(case: str) -> None:
    req, snap = _s1_fixture()
    if case == "raw_string":
        req = req.model_copy(update={"raw_handoff": req.raw_handoff.decode()})
    elif case == "oversized_handoff":
        req = req.model_copy(update={"raw_handoff": b" " * (MAX_INPUT_BYTES + 1)})
    else:
        req = req.model_copy(update={"policy": b" " * (256 * 1024 + 1)})
    expected = RCAContextAssemblyError if case == "raw_string" else RCAContextLimitError
    with pytest.raises(expected) as caught:
        await assemble_rca_context(
            request=req,
            providers=RCAContextProviders(topology=PinnedTopologySource(snapshot=snap)),
        )
    assert caught.value.failure == RCAFailure(
        stage="INPUT",
        code=FailureCode.INVALID_HANDOFF
        if case == "raw_string"
        else FailureCode.LIMIT_EXCEEDED,
        recoverable=False,
    )


async def _s1_r1_result(
    *, outage: bool = False, stale: bool = False
) -> RCAContextAssemblyResult:
    request, snapshot = _s1_fixture()
    if stale:
        request = request.model_copy(
            update={"provider_watermarks": ((RCAProviderId.OPENSEARCH_LOGS, _EPOCH),)}
        )

    def handler(r: httpx.Request) -> httpx.Response:
        if r.url.host == "vm.local":
            body = (
                _vm_export_line(metric="simulated_cpu_utilization_pct")
                if "simulated_cpu_utilization_pct"
                in parse_qs(r.content.decode())["match[]"][0]
                else b""
            )
            return httpx.Response(200, content=body)
        return (
            httpx.Response(503)
            if outage
            else httpx.Response(200, content=_os_search_response([]))
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await assemble_rca_context(
            request=request,
            providers=RCAContextProviders(
                topology=PinnedTopologySource(snapshot=snapshot),
                metrics=ScopedMetricReader(base_url="http://vm.local", client=client),
                logs=ScopedEvidenceReader(base_url="http://os.local", client=client),
            ),
        )
        assert not client.is_closed
    assert result.context.evidence
    assert (
        deserialize_context_assembly_result(serialize_context_assembly_result(result))
        == result
    )
    return result


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case",
    [
        "failure_removed",
        "wrong_failure_stage",
        "stale_claimed_fresh",
        "evidence_without_observed_work",
    ],
)
async def test_s1_r1_rejects_provider_state_false_accepts(case: str) -> None:
    result = await _s1_r1_result(
        outage=case in {"failure_removed", "wrong_failure_stage"},
        stale=case == "stale_claimed_fresh",
    )
    payload = json.loads(serialize_context_assembly_result(result))
    if case == "failure_removed":
        assert result.failures
        payload["failures"] = []
        for diagnostic in payload["diagnostics"]:
            diagnostic["failure"] = None
    elif case == "wrong_failure_stage":
        failure = dict(
            schema_version="rca-failure/1.0",
            stage="SCORING",
            code="SCORING_FAILURE",
            recoverable=False,
        )
        next(d for d in payload["diagnostics"] if d["failure"] is not None)[
            "failure"
        ] = failure
        payload["failures"] = [failure]
    elif case == "stale_claimed_fresh":
        diagnostic = next(
            d for d in payload["diagnostics"] if d["provider"] == "opensearch_logs"
        )
        assert diagnostic["watermark_status"] == "STALE"
        diagnostic["watermark_status"] = "FRESH"
        diagnostic["staleness_reason"] = None
    else:
        payload["total_requests_charged"] = payload["total_response_bytes"] = 0
        for diagnostic in payload["diagnostics"]:
            for field in (
                "requests_charged",
                "requests_dispatched",
                "raw_rows",
                "retained_rows",
                "response_bytes",
            ):
                diagnostic[field] = 0
    assert (
        payload["context"]["context_fingerprint"] == result.context.context_fingerprint
    )
    with pytest.raises(RCAContextAssemblyError) as caught:
        deserialize_context_assembly_result(json.dumps(payload).encode())
    assert caught.value.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["normalization", "freeze", "final_validation"])
@pytest.mark.parametrize("run_seconds", [30.0, 1.0])
async def test_s1_r1_completion_deadline_covers_finalization(
    monkeypatch: pytest.MonkeyPatch, phase: str, run_seconds: float
) -> None:
    import app.rca.context as context

    now = [0]
    request, snapshot = _s1_fixture()
    name = {
        "normalization": "normalize_projected_metrics",
        "freeze": "_freeze_rca_context",
        "final_validation": "RCAContextAssemblyResult",
    }[phase]
    original = getattr(context, name)

    def overdue(*args: Any, **kwargs: Any) -> Any:
        result = original(*args, **kwargs)
        now[0] = int(run_seconds * 1_000_000_000)  # Exact deadline is already expired.
        return result

    monkeypatch.setattr(context, name, overdue)
    calls = []
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda r: calls.append(r) or httpx.Response(200, content=b"")
        )
    ) as client:
        with pytest.raises(RCAContextAssemblyError) as caught:
            await assemble_rca_context(
                request=request,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snapshot),
                    metrics=ScopedMetricReader(
                        base_url="http://vm.local", client=client
                    ),
                ),
                remaining_run_deadline_seconds=run_seconds,
                clock_ns=lambda: now[0],
            )
        assert not client.is_closed
    assert calls
    assert caught.value.failure == RCAFailure(
        stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=True
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("offset_seconds", [-0.000001, 0.0])
async def test_s1_r1_watermark_freshness_boundary(offset_seconds: float) -> None:
    last_seen = _EPOCH + timedelta(seconds=265)
    request, snapshot = _s1_fixture(incident_last_seen=last_seen)
    watermark = last_seen - timedelta(
        seconds=request.policy.freshness.max_provider_watermark_lag_seconds
        - offset_seconds
    )
    request = request.model_copy(
        update={"provider_watermarks": ((RCAProviderId.OPENSEARCH_LOGS, watermark),)}
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, content=_os_search_response([]))
        )
    ) as client:
        result = await assemble_rca_context(
            request=request,
            providers=RCAContextProviders(
                topology=PinnedTopologySource(snapshot=snapshot),
                logs=ScopedEvidenceReader(base_url="http://os.local", client=client),
            ),
        )
    diagnostic = next(
        d for d in result.diagnostics if d.provider == RCAProviderId.OPENSEARCH_LOGS
    )
    assert diagnostic.watermark_status == ("FRESH" if offset_seconds == 0 else "STALE")
    assert (
        deserialize_context_assembly_result(serialize_context_assembly_result(result))
        == result
    )


@pytest.mark.asyncio
async def test_s1_r1_rejects_retained_overdue_wrapper() -> None:
    result = await _s1_r1_result()
    late = result.model_copy(
        update={
            "elapsed_assembly_ns": int(
                result.admitted.policy.query_budget.run_deadline_seconds * 1_000_000_000
            )
        }
    )
    with pytest.raises(RCAContextAssemblyError):
        serialize_context_assembly_result(late)
    payload = json.loads(serialize_context_assembly_result(result))
    payload["elapsed_assembly_ns"] = late.elapsed_assembly_ns
    with pytest.raises(RCAContextAssemblyError):
        deserialize_context_assembly_result(json.dumps(payload).encode())


@pytest.mark.asyncio
async def test_s1_r1_completion_just_before_deadline_preserves_elapsed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.rca.context as context

    now = [0]
    request, snapshot = _s1_fixture()
    original = context._freeze_rca_context

    def finish(*args: Any, **kwargs: Any) -> Any:
        result = original(*args, **kwargs)
        now[0] = 999_999_999
        return result

    monkeypatch.setattr(context, "_freeze_rca_context", finish)
    result = await assemble_rca_context(
        request=request,
        providers=RCAContextProviders(topology=PinnedTopologySource(snapshot=snapshot)),
        remaining_run_deadline_seconds=1.0,
        clock_ns=lambda: now[0],
    )
    assert result.elapsed_assembly_ns == 999_999_999 and not result.failures
    assert (
        deserialize_context_assembly_result(serialize_context_assembly_result(result))
        == result
    )
