"""Task 5.13-I1 tests — Input validation, context admission/assembly, and provider hooks.

Covers all 10 I1 frozen fixture oracles (F513-09..F513-16, F513-53, F513-54),
delivery-validation hook (input.validate_delivery), wrong tenant/version,
stale graph, partial provider failure, query timeouts, bounded loss accounting,
sink isolation, cancellation preservation, and no-op baseline equivalence.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import NAMESPACE_DNS, UUID, uuid5

import httpx
import pytest

from app.correlation.blast_radius import BlastRadiusPolicy
from app.correlation.errors import TopologyVersionMismatchError
from app.correlation.handoff import build_phase5_handoff, serialize_phase5_handoff
from app.correlation.models import (
    CorrelationWindowState,
    IncidentAggregate,
    IncidentSignalReference,
    IncidentStatus,
    TopologySnapshotReference,
)
from app.correlation.topology import (
    DirectedTopologyEdge,
    TopologyServiceNode,
    TopologySnapshot,
    TopologyVersion,
    serialize_topology_snapshot,
)
from app.correlation.topology_canonical import CanonicalTopologyProvider
from app.rca import observability as ob
from app.rca import observability_contracts as oc
from app.rca import runtime as rt
from app.rca import serialization as rca_ser
from app.rca.adapters import (
    ProviderRequestBudget,
    ScopedEvidenceReadRequest,
    ScopedEvidenceReader,
    ScopedMetricReadRequest,
    ScopedMetricReader,
    _TransientMetricBackendError,
)
from app.rca.config import (
    RCAProviderId,
    build_baseline_rca_policy,
    build_change_aware_rca_policy,
    compute_policy_fingerprint,
)
from app.rca.context import (
    PinnedTopologySource,
    RCAContextAdmissionRequest,
    RCAContextAssemblyError,
    RCAContextAssemblyRequest,
    RCAContextProviders,
    admit_rca_handoff_and_graph,
    assemble_rca_context,
    serialize_admitted_graph_context,
)
from app.rca.errors import RCAContractError
from app.rca.models import ExecutionPins, FailureCode, MissingReason
from app.rca.serialization import serialize_rca_contract
from app.simulator.topology.canonical import (
    CANONICAL_TOPOLOGY_VERSION,
    build_canonical_topology,
)
from app.telemetry.schemas import EventSeverity

_NS = uuid5(NAMESPACE_DNS, "aegisops.test.rca.obs.i1")
_TENANT_A = uuid5(_NS, "tenant-a")
_TENANT_B = uuid5(_NS, "tenant-b")
_EPOCH = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def _cfg(**values: Any) -> oc.RCAObserverConfig:
    return oc.default_observer_config().model_copy(update={"enabled": True, **values})


def _snap(collector: ob.RCAObserver) -> oc.RCAObserverSnapshot:
    exported = collector.snapshot()
    assert exported.value is not None, exported.reason
    return exported.value


def _until(predicate: Any, seconds: float = 2.0) -> None:
    deadline = time.monotonic() + seconds
    while not predicate() and time.monotonic() < deadline:
        time.sleep(0.002)
    assert predicate()


@pytest.fixture(autouse=True)
def _isolated_observer_registry():
    _until(lambda: not ob._REGISTRY.collectors)
    _until(
        lambda: all(
            lane.worker is None
            or lane.worker.thread is None
            or not lane.worker.thread.is_alive()
            for lane in (ob._REGISTRY.sync, ob._REGISTRY.async_)
        )
    )
    yield
    for collector in tuple(ob._REGISTRY.collectors.values()):
        collector.close(remaining_seconds=0.0)
    _until(lambda: not ob._REGISTRY.collectors)
    _until(
        lambda: all(
            lane.worker is None
            or lane.worker.thread is None
            or not lane.worker.thread.is_alive()
            for lane in (ob._REGISTRY.sync, ob._REGISTRY.async_)
        )
    )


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


def _build_admission_fixture(
    *,
    snapshot: TopologySnapshot | None = None,
    member_services: tuple[str, ...] = ("order-service",),
    tenant_id: UUID = _TENANT_A,
    environment: str = "production",
    incident_started: datetime = _EPOCH + timedelta(seconds=250),
    incident_last_seen: datetime = _EPOCH + timedelta(seconds=265),
    topology_captured_at: datetime = _EPOCH,
    rca_policy: Any = None,
    revision: int = 1,
) -> tuple[RCAContextAdmissionRequest, TopologySnapshot]:
    snap = snapshot if snapshot is not None else _canonical_snapshot()
    policy_obj = rca_policy if rca_policy is not None else build_baseline_rca_policy()
    policy_fp = compute_policy_fingerprint(policy_obj)
    b_policy = BlastRadiusPolicy()
    gen_at = max(incident_last_seen, topology_captured_at)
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
    )
    return req, snap


def _to_assembly_request(req: RCAContextAdmissionRequest) -> RCAContextAssemblyRequest:
    return RCAContextAssemblyRequest(
        **{k: getattr(req, k) for k in RCAContextAdmissionRequest.model_fields}
    )


def _vm_response_for_request(request: httpx.Request, *, tag: str) -> bytes:
    """Return a valid VictoriaMetrics NDJSON line matching a metric in the requested batch."""
    body = request.content.decode("utf-8")
    for candidate in (
        "cpu_usage_percent",
        "memory_usage_percent",
        "http_requests_total",
        "http_request_duration_ms",
    ):
        if candidate in body:
            extra: dict[str, Any] = {}
            if candidate == "http_requests_total":
                extra = {"status_code": "500", "outcome": "error"}
            return _vm_line(
                metric=candidate,
                event_id=uuid5(_NS, f"{tag}-{candidate}"),
                **extra,
            )
    return b""


def _vm_line(
    *,
    metric: str,
    service: str = "order-service",
    tenant_id: UUID = _TENANT_A,
    environment: str = "production",
    event_id: UUID | None = None,
    value: float = 85.5,
    ts_offset_seconds: int = 255,
    status_code: str | None = None,
    outcome: str | None = None,
) -> bytes:
    labels: dict[str, Any] = {
        "__name__": metric,
        "service": service,
        "tenant_id": str(tenant_id),
        "environment": environment,
        "run_id": str(uuid5(_NS, "vm-run-1")),
        "seed": "42",
        "event_id": str(event_id or uuid5(_NS, f"vm-evt-{metric}-{service}")),
        "scenario_id": "cpu-saturation",
    }
    if status_code is not None:
        labels["status_code"] = status_code
    if outcome is not None:
        labels["outcome"] = outcome
    obj = {
        "metric": labels,
        "values": [value],
        "timestamps": [
            int((_EPOCH + timedelta(seconds=ts_offset_seconds)).timestamp() * 1000)
        ],
    }
    return (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")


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
) -> dict[str, Any]:
    ing_ts = event_time + timedelta(seconds=1)
    source: dict[str, Any] = {
        "schema_version": "1.0",
        "event_id": str(event_id),
        "event_time": event_time.astimezone(timezone.utc).isoformat(),
        "tenant_id": str(tenant_id),
        "environment": environment,
        "service": service,
        "event_type": event_type,
        "severity": severity,
        "trace_id": "trace-i1-1",
        "payload": dict(payload)
        if payload is not None
        else {"message": "upstream timeout"},
        "run_id": str(uuid5(_NS, "os-run-1")),
        "scenario_id": "error-rate-spike",
        "scenario_version": "1.0.0",
        "reproducibility_key": "rep-i1-1",
        "seed": "42",
        "ingested_at": ing_ts.astimezone(timezone.utc).isoformat(),
    }
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    ms = (event_time.astimezone(timezone.utc) - epoch) // timedelta(milliseconds=1)
    return {
        "_id": f"{source['run_id']}:{event_id}",
        "_source": source,
        "sort": [ms, str(event_id)],
    }


def _os_response(hits: list[dict[str, Any]]) -> bytes:
    return json.dumps({"hits": {"total": {"value": len(hits)}, "hits": hits}}).encode(
        "utf-8"
    )


def _assert_exact_counts(
    snapshot: oc.RCAObserverSnapshot, expected: dict[str, int]
) -> None:
    for op_name in oc._OPERATION_RULES:
        want = expected.get(op_name, 0)
        assert (
            snapshot.admitted_counts[op_name] == want
        ), f"Operation {op_name}: expected {want}, got {snapshot.admitted_counts[op_name]}"


def _ops_by_name(
    snapshot: oc.RCAObserverSnapshot, operation: str
) -> list[oc.RCAOperationRecord]:
    return [op for op in snapshot.operations if op.operation == operation]


def _failure_for(
    snapshot: oc.RCAObserverSnapshot, operation_id: str
) -> oc.RCAFailureRecord:
    matches = [f for f in snapshot.failures if f.operation_id == operation_id]
    assert len(matches) == 1
    return matches[0]


def _policy_with_provider_overrides(
    base_policy: Any,
    *,
    overrides: dict[RCAProviderId, dict[str, Any]],
    max_rows_per_request: int | None = None,
    total_max_requests: int | None = None,
    per_request_timeout_seconds: float | None = None,
) -> Any:
    new_providers = tuple(
        p.model_copy(update=overrides[p.provider]) if p.provider in overrides else p
        for p in base_policy.providers
    )
    qb_updates: dict[str, Any] = {}
    if max_rows_per_request is not None:
        qb_updates["max_rows_per_request"] = max_rows_per_request
    if total_max_requests is not None:
        qb_updates["max_total_provider_requests"] = total_max_requests
    if per_request_timeout_seconds is not None:
        qb_updates["per_request_timeout_seconds"] = per_request_timeout_seconds
    qb = (
        base_policy.query_budget.model_copy(update=qb_updates)
        if qb_updates
        else base_policy.query_budget
    )
    return base_policy.model_copy(
        update={"providers": new_providers, "query_budget": qb}
    )


# ---------------------------------------------------------------------------
# 1. Valid input & full end-to-end context assembly + no-op/sink equivalence
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_valid_full_context_assembly_cardinality_provenance_and_noop_equivalence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = build_change_aware_rca_policy()
    req, snap = _build_admission_fixture(rca_policy=policy)
    asm_req = _to_assembly_request(req)
    snap_bytes_before = serialize_topology_snapshot(snap)
    orig_validate = rca_ser.validate_rca_input

    async def _run_arm(
        observer: ob.RCAObserver | None,
    ) -> tuple[Any, dict[str, int]]:
        journal = {
            "validate": 0,
            "topo_get": 0,
            "vm_http": 0,
            "logs_http": 0,
            "changes_http": 0,
        }

        def _counted_validate(**kwargs: Any) -> Any:
            journal["validate"] += 1
            return orig_validate(**kwargs)

        monkeypatch.setattr(rca_ser, "validate_rca_input", _counted_validate)

        topo_provider = CanonicalTopologyProvider()
        orig_get = topo_provider.get_snapshot

        async def _counted_get(*args: Any, **kwargs: Any) -> Any:
            journal["topo_get"] += 1
            return await orig_get(*args, **kwargs)

        monkeypatch.setattr(topo_provider, "get_snapshot", _counted_get)

        def _handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("/api/v1/export"):
                journal["vm_http"] += 1
                body = _vm_response_for_request(
                    request, tag=f"vm-full-{journal['vm_http']}"
                )
                return httpx.Response(200, content=body)
            if "/_search" in url:
                dsl = json.loads(request.content.decode("utf-8"))
                filters = dsl["query"]["bool"]["filter"]
                ev_types = [
                    f["term"]["event_type"]
                    for f in filters
                    if "term" in f and "event_type" in f["term"]
                ]
                if ev_types == ["log"]:
                    journal["logs_http"] += 1
                    hit = _os_hit(
                        event_id=uuid5(_NS, "log-full-1"),
                        event_time=_EPOCH + timedelta(seconds=255),
                        event_type="log",
                    )
                    return httpx.Response(200, content=_os_response([hit]))
                journal["changes_http"] += 1
                hit = _os_hit(
                    event_id=uuid5(_NS, "chg-full-1"),
                    event_time=_EPOCH + timedelta(seconds=240),
                    event_type="system",
                    severity="info",
                    payload={
                        "marker": "deployment_changed",
                        "deployment_version": "v2.1.0",
                        "change_type": "release",
                    },
                )
                return httpx.Response(200, content=_os_response([hit]))
            raise AssertionError(f"Unexpected URL {url}")

        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
            providers = RCAContextProviders(
                topology=PinnedTopologySource(provider=topo_provider),
                metrics=ScopedMetricReader("http://vm.local", client=client),
                logs=ScopedEvidenceReader("http://os.local", client=client),
                changes=ScopedEvidenceReader("http://os.local", client=client),
            )
            result = await assemble_rca_context(
                request=asm_req,
                providers=providers,
                observer=observer,
            )
        return result, journal

    # 1) No-op baseline (observer=None)
    base_res, base_journal = await _run_arm(None)

    # 2) Disabled observer (enabled=False)
    disabled_obs = ob.RCAObserver()
    dis_res, dis_journal = await _run_arm(disabled_obs)
    dis_snap = _snap(disabled_obs)
    assert dis_snap.cardinality_status == "DISABLED"
    assert dis_snap.operations == ()
    disabled_obs.close()

    # 3) Enabled healthy observer
    enabled_obs = ob.RCAObserver(_cfg())
    en_res, en_journal = await _run_arm(enabled_obs)
    en_snap = _snap(enabled_obs)
    enabled_obs.close()

    # 4) Enabled observer with failing sync & async sinks
    def _bad_sync(_payload: bytes) -> None:
        raise RuntimeError("sync sink failure")

    async def _bad_async(_payload: bytes) -> None:
        raise RuntimeError("async sink failure")

    failing_obs = ob.RCAObserver(_cfg(), sync_sink=_bad_sync, async_sink=_bad_async)
    fail_res, fail_journal = await _run_arm(failing_obs)
    failing_obs.close(remaining_seconds=0.5)
    fail_snap = _snap(failing_obs)

    # Zero extra queries, graph reads, retries, or topology mutations
    assert base_journal == dis_journal == en_journal == fail_journal
    assert base_journal["validate"] == 1
    assert base_journal["topo_get"] == 1
    assert base_journal["vm_http"] >= 1
    assert base_journal["logs_http"] == 1
    assert base_journal["changes_http"] == 1
    assert serialize_topology_snapshot(snap) == snap_bytes_before

    # Exact semantic & provider-state equivalence across all 4 arms
    base_ctx_bytes = serialize_rca_contract(base_res.context)
    base_adm_bytes = serialize_admitted_graph_context(base_res.admitted)
    for other in (dis_res, en_res, fail_res):
        assert serialize_rca_contract(other.context) == base_ctx_bytes
        assert serialize_admitted_graph_context(other.admitted) == base_adm_bytes
        assert other.failures == base_res.failures == ()
        assert other.total_requests_charged == base_res.total_requests_charged
        assert other.total_response_bytes == base_res.total_response_bytes
        assert [
            (
                d.provider,
                d.enabled,
                d.requests_charged,
                d.requests_dispatched,
                d.retained_rows,
                d.failure,
            )
            for d in other.diagnostics
        ] == [
            (
                d.provider,
                d.enabled,
                d.requests_charged,
                d.requests_dispatched,
                d.retained_rows,
                d.failure,
            )
            for d in base_res.diagnostics
        ]

    # Exact cardinality matches independent source journal
    expected_counts = {
        "context.assembly": 1,
        "context.admission": 1,
        "context.topology_read": 1,
        "input.validate_handoff": 1,
        "provider.metrics_read": 1,
        "provider.metric_attempt": base_journal["vm_http"],
        "provider.evidence_read": 2,
        "provider.evidence_attempt": 2,
    }
    assert en_snap.cardinality_status == "COMPLETE"
    assert en_snap.failures == ()
    _assert_exact_counts(en_snap, expected_counts)
    # Failing sinks preserve local retained completeness + explicit sink loss accounting
    assert fail_snap.cardinality_status == "COMPLETE"
    assert "SINK_FAILED" in fail_snap.loss_reason
    _assert_exact_counts(fail_snap, expected_counts)

    # Verify parent-child topology and authoritative provenance
    asm_op = _ops_by_name(en_snap, "context.assembly")[0]
    adm_op = _ops_by_name(en_snap, "context.admission")[0]
    topo_op = _ops_by_name(en_snap, "context.topology_read")[0]
    val_op = _ops_by_name(en_snap, "input.validate_handoff")[0]
    vm_read = _ops_by_name(en_snap, "provider.metrics_read")[0]
    vm_attempts = _ops_by_name(en_snap, "provider.metric_attempt")
    ev_reads = _ops_by_name(en_snap, "provider.evidence_read")
    ev_attempts = _ops_by_name(en_snap, "provider.evidence_attempt")

    assert adm_op.parent_operation_id.value == asm_op.operation_id
    assert topo_op.parent_operation_id.value == adm_op.operation_id
    assert val_op.parent_operation_id.value == adm_op.operation_id
    assert vm_read.parent_operation_id.value == asm_op.operation_id
    assert all(a.parent_operation_id.value == vm_read.operation_id for a in vm_attempts)
    assert [
        a.attempt_number.value
        for a in sorted(vm_attempts, key=lambda x: x.attempt_number.value or 0)
    ] == list(range(1, len(vm_attempts) + 1))
    assert [
        a.request_index.value
        for a in sorted(vm_attempts, key=lambda x: x.request_index.value or 0)
    ] == list(range(1, len(vm_attempts) + 1))
    assert all(a.network_send_started.value is True for a in vm_attempts)
    assert {r.provider_id.value for r in ev_reads} == {
        "opensearch_logs",
        "opensearch_changes",
    }
    ev_read_by_provider = {r.provider_id.value: r for r in ev_reads}
    for att in ev_attempts:
        assert (
            att.parent_operation_id.value
            == ev_read_by_provider[att.provider_id.value].operation_id
        )
        assert att.attempt_number.value == 1
        assert att.page_index.value == 1
        assert att.request_index.reason == "not_applicable"
        assert att.network_send_started.value is True

    # Authoritative provenance checks
    expected_input_fp = hashlib.sha256(
        serialize_rca_contract(en_res.admitted.rca_input)
    ).hexdigest()
    # Topology provider call happens BEFORE handoff validation -> tenant/input not_authenticated
    assert topo_op.provenance.tenant_id.value is None
    assert topo_op.provenance.tenant_id.reason == "not_authenticated"
    assert topo_op.provenance.topology_fingerprint.reason == "not_authenticated"
    assert topo_op.provenance.config_version.value == policy.policy_version
    assert topo_op.provenance.config_fingerprint.value == compute_policy_fingerprint(
        policy
    )

    # Validated handoff & admission bind authoritative input/topology/config/code pins, not context_fingerprint
    for op in (val_op, adm_op, vm_read):
        assert op.provenance.tenant_id.value == str(_TENANT_A)
        assert op.provenance.environment.value == "production"
        assert op.provenance.incident_id.value == str(req.expected_incident_id)
        assert op.provenance.incident_revision.value == 1
        assert (
            op.provenance.handoff_fingerprint.value == req.expected_handoff_fingerprint
        )
        assert op.provenance.input_fingerprint.value == expected_input_fp
        assert op.provenance.topology_fingerprint.value == snap.snapshot_fingerprint
        assert op.provenance.context_fingerprint.reason == "not_started"
        assert op.provenance.native_attempt_id.reason == "not_started"

    # Assembly binds context_fingerprint only after context freeze
    assert (
        asm_op.provenance.context_fingerprint.value
        == en_res.context.context_fingerprint
    )
    assert asm_op.reported_failure_count.value == 0
    assert asm_op.business_reason.reason == "not_applicable"


# ---------------------------------------------------------------------------
# 2. F513-09 — Malformed validated-handoff port (input.validate_handoff only)
# ---------------------------------------------------------------------------


def test_f513_09_malformed_validated_handoff_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    req, snap = _build_admission_fixture()
    validate_calls = 0
    orig_validate = rca_ser.validate_rca_input

    def _counted_validate(**kwargs: Any) -> Any:
        nonlocal validate_calls
        validate_calls += 1
        return orig_validate(**kwargs)

    monkeypatch.setattr(rca_ser, "validate_rca_input", _counted_validate)

    kwargs: dict[str, Any] = dict(
        raw_handoff=b'{"tenant_id":"' + str(_TENANT_B).encode() + b'","broken":',
        expected_tenant_id=req.expected_tenant_id,
        expected_environment=req.expected_environment,
        expected_incident_id=req.expected_incident_id,
        expected_revision=req.expected_revision,
        expected_revision_fingerprint=req.expected_revision_fingerprint,
        expected_handoff_fingerprint=req.expected_handoff_fingerprint,
        snapshot=snap,
        expected_topology=req.expected_topology,
        expected_blast_policy=req.expected_blast_policy,
        execution=req.execution,
    )

    with pytest.raises(RCAContractError) as base_exc_info:
        ob.observe_validate_rca_input(**kwargs, observer=None)
    assert validate_calls == 1

    obs = ob.RCAObserver(
        _cfg(), sync_sink=lambda _b: (_ for _ in ()).throw(RuntimeError("sink"))
    )
    with pytest.raises(RCAContractError) as obs_exc_info:
        ob.observe_validate_rca_input(**kwargs, observer=obs)
    assert validate_calls == 2
    obs.close(remaining_seconds=0.5)

    # Exact exception & cause type preserved without rewriting
    assert type(obs_exc_info.value) is type(base_exc_info.value)  # noqa: E721
    assert type(obs_exc_info.value.__cause__) is type(base_exc_info.value.__cause__)  # noqa: E721

    snap_obs = _snap(obs)
    _assert_exact_counts(snap_obs, {"input.validate_handoff": 1})
    op = _ops_by_name(snap_obs, "input.validate_handoff")[0]
    assert op.route == "INPUT_VALIDATE_HANDOFF"
    assert op.status == "FAILURE"
    assert op.parent_operation_id.reason == "not_applicable"
    # No forged tenant/incident/handoff/topology provenance on malformed handoff
    for field in (
        "tenant_id",
        "environment",
        "incident_id",
        "incident_revision",
        "incident_revision_fingerprint",
        "handoff_fingerprint",
        "input_fingerprint",
        "topology_fingerprint",
    ):
        avail = getattr(op.provenance, field)
        assert avail.value is None and avail.reason == "not_authenticated", field
    fail = _failure_for(snap_obs, op.operation_id)
    assert fail.failure_code == "INVALID_HANDOFF"
    assert fail.failure_type == "RCAContractError"
    assert fail.recoverability.value is False
    assert fail.message == "RCA operation failed"


# ---------------------------------------------------------------------------
# 3. F513-10 — Invalid independent admission pins (pre-provider failure)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_10_invalid_independent_admission_pins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    req, snap = _build_admission_fixture()
    bad_req = req.model_copy(update={"expected_tenant_id": "not-a-uuid"})  # type: ignore[arg-type]

    topo_calls = 0
    val_calls = 0
    provider = CanonicalTopologyProvider()
    orig_get = provider.get_snapshot

    async def _counted_get(*args: Any, **kwargs: Any) -> Any:
        nonlocal topo_calls
        topo_calls += 1
        return await orig_get(*args, **kwargs)

    orig_val = rca_ser.validate_rca_input

    def _counted_val(**kwargs: Any) -> Any:
        nonlocal val_calls
        val_calls += 1
        return orig_val(**kwargs)

    monkeypatch.setattr(provider, "get_snapshot", _counted_get)
    monkeypatch.setattr(rca_ser, "validate_rca_input", _counted_val)

    with pytest.raises(RCAContextAssemblyError) as base_exc:
        await admit_rca_handoff_and_graph(
            request=bad_req,
            topology_source=PinnedTopologySource(provider=provider),
        )

    obs = ob.RCAObserver(_cfg())
    with pytest.raises(RCAContextAssemblyError) as obs_exc:
        await admit_rca_handoff_and_graph(
            request=bad_req,
            topology_source=PinnedTopologySource(provider=provider),
            observer=obs,
        )
    obs.close()

    assert topo_calls == 0
    assert val_calls == 0
    assert obs_exc.value.failure == base_exc.value.failure
    assert type(obs_exc.value.__cause__) is type(base_exc.value.__cause__)  # noqa: E721

    snap_obs = _snap(obs)
    assert snap_obs.cardinality_status == "COMPLETE"
    _assert_exact_counts(snap_obs, {"context.admission": 1})
    op = _ops_by_name(snap_obs, "context.admission")[0]
    assert op.route == "CONTEXT_ADMISSION"
    assert op.status == "FAILURE"
    assert op.provenance.tenant_id.reason == "not_authenticated"
    assert op.provenance.config_version.reason == "not_authenticated"
    fail = _failure_for(snap_obs, op.operation_id)
    assert fail.failure_code == "INVALID_HANDOFF"
    assert fail.failure_type == "RCAContractError"
    assert fail.recoverability.value is False


# ---------------------------------------------------------------------------
# 4. Wrong tenant & wrong version (tenant mismatch, policy_version mismatch)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_wrong_tenant_and_wrong_policy_version_provenance_and_classification() -> (
    None
):
    # A) Wrong tenant in handoff: tenant_b handoff checked against expected_tenant_id=tenant_a
    req_b, snap = _build_admission_fixture(tenant_id=_TENANT_B)
    wrong_tenant_req = req_b.model_copy(update={"expected_tenant_id": _TENANT_A})

    obs_tenant = ob.RCAObserver(_cfg())
    with pytest.raises(RCAContextAssemblyError) as exc_tenant:
        await admit_rca_handoff_and_graph(
            request=wrong_tenant_req,
            topology_source=PinnedTopologySource(snapshot=snap),
            observer=obs_tenant,
        )
    obs_tenant.close()
    assert exc_tenant.value.failure.code == FailureCode.INVALID_HANDOFF
    s_tenant = _snap(obs_tenant)
    _assert_exact_counts(
        s_tenant, {"context.admission": 1, "input.validate_handoff": 1}
    )
    for op in s_tenant.operations:
        assert op.status == "FAILURE"
        # Neither tenant_a nor tenant_b may be forged into provenance
        assert op.provenance.tenant_id.value is None
        assert op.provenance.tenant_id.reason == "not_authenticated"
        assert op.provenance.input_fingerprint.reason == "not_authenticated"

    # B) Wrong policy_version vs execution.policy_version
    req_a, snap = _build_admission_fixture(tenant_id=_TENANT_A)
    bad_exec = req_a.execution.model_copy(update={"policy_version": "rca-policy/9.9"})
    wrong_ver_req = req_a.model_copy(update={"execution": bad_exec})

    obs_ver = ob.RCAObserver(_cfg())
    with pytest.raises(RCAContextAssemblyError) as exc_ver:
        await admit_rca_handoff_and_graph(
            request=wrong_ver_req,
            topology_source=PinnedTopologySource(snapshot=snap),
            observer=obs_ver,
        )
    obs_ver.close()
    assert exc_ver.value.failure.code == FailureCode.INVALID_HANDOFF
    s_ver = _snap(obs_ver)
    _assert_exact_counts(s_ver, {"context.admission": 1})
    adm_op = _ops_by_name(s_ver, "context.admission")[0]
    fail_ver = _failure_for(s_ver, adm_op.operation_id)
    assert fail_ver.failure_code == "TENANT_OR_VERSION_MISMATCH"
    assert adm_op.provenance.tenant_id.reason == "not_authenticated"
    assert adm_op.provenance.config_version.reason == "not_authenticated"


# ---------------------------------------------------------------------------
# 5. F513-11 — Embedded graph admission (zero topology provider reads)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_11_embedded_graph_admission_zero_topology_reads() -> None:
    req, snap = _build_admission_fixture()
    snap_bytes_before = serialize_topology_snapshot(snap)

    base_out = await admit_rca_handoff_and_graph(
        request=req, topology_source=PinnedTopologySource(snapshot=snap)
    )
    obs = ob.RCAObserver(_cfg())
    obs_out = await admit_rca_handoff_and_graph(
        request=req,
        topology_source=PinnedTopologySource(snapshot=snap),
        observer=obs,
    )
    obs.close()

    assert serialize_admitted_graph_context(
        obs_out.admitted
    ) == serialize_admitted_graph_context(base_out.admitted)
    assert obs_out.topology_requests_charged == 0
    assert serialize_topology_snapshot(snap) == snap_bytes_before

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(s, {"context.admission": 1, "input.validate_handoff": 1})
    adm = _ops_by_name(s, "context.admission")[0]
    val = _ops_by_name(s, "input.validate_handoff")[0]
    assert val.parent_operation_id.value == adm.operation_id
    assert adm.provenance.topology_fingerprint.value == snap.snapshot_fingerprint
    assert val.provenance.topology_fingerprint.value == snap.snapshot_fingerprint


# ---------------------------------------------------------------------------
# 6. F513-12 — Stale graph provider (fingerprint mismatch, version mismatch, stale age)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_12_stale_graph_provider_and_version_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A) Provider returns mismatched snapshot_fingerprint (same id/version -> STALE_GRAPH)
    req, snap = _build_admission_fixture()
    altered_edges = list(snap.edges[:-1])
    stale_snap = TopologySnapshot.create(
        version=snap.version,
        nodes=list(snap.nodes),
        edges=altered_edges,
    )
    assert stale_snap.snapshot_fingerprint != snap.snapshot_fingerprint

    provider = CanonicalTopologyProvider()
    get_calls = 0

    async def _stale_get(*_args: Any, **_kwargs: Any) -> TopologySnapshot:
        nonlocal get_calls
        get_calls += 1
        return stale_snap

    monkeypatch.setattr(provider, "get_snapshot", _stale_get)

    obs_stale = ob.RCAObserver(_cfg())
    with pytest.raises(RCAContextAssemblyError) as exc_stale:
        await admit_rca_handoff_and_graph(
            request=req,
            topology_source=PinnedTopologySource(provider=provider),
            observer=obs_stale,
        )
    obs_stale.close()
    assert get_calls == 1
    assert exc_stale.value.failure.code == FailureCode.TOPOLOGY_MISMATCH
    s_stale = _snap(obs_stale)
    _assert_exact_counts(s_stale, {"context.admission": 1, "context.topology_read": 1})
    adm_s = _ops_by_name(s_stale, "context.admission")[0]
    topo_s = _ops_by_name(s_stale, "context.topology_read")[0]
    assert topo_s.parent_operation_id.value == adm_s.operation_id
    assert topo_s.status == "SUCCESS"
    assert adm_s.status == "FAILURE"
    assert _failure_for(s_stale, adm_s.operation_id).failure_code == "STALE_GRAPH"
    assert adm_s.provenance.topology_fingerprint.reason == "not_authenticated"
    assert adm_s.provenance.tenant_id.reason == "not_authenticated"

    # B) Provider raises TopologyVersionMismatchError -> TENANT_OR_VERSION_MISMATCH
    provider_ver = CanonicalTopologyProvider()
    ver_calls = 0

    async def _mismatch_get(*_args: Any, **_kwargs: Any) -> TopologySnapshot:
        nonlocal ver_calls
        ver_calls += 1
        raise TopologyVersionMismatchError("wrong version")

    monkeypatch.setattr(provider_ver, "get_snapshot", _mismatch_get)
    obs_ver = ob.RCAObserver(_cfg())
    with pytest.raises(RCAContextAssemblyError) as exc_ver:
        await admit_rca_handoff_and_graph(
            request=req,
            topology_source=PinnedTopologySource(provider=provider_ver),
            observer=obs_ver,
        )
    obs_ver.close()
    assert ver_calls == 1
    assert isinstance(exc_ver.value.__cause__, TopologyVersionMismatchError)
    s_ver = _snap(obs_ver)
    _assert_exact_counts(s_ver, {"context.admission": 1, "context.topology_read": 1})
    adm_v = _ops_by_name(s_ver, "context.admission")[0]
    topo_v = _ops_by_name(s_ver, "context.topology_read")[0]
    assert (
        _failure_for(s_ver, topo_v.operation_id).failure_code
        == "TENANT_OR_VERSION_MISMATCH"
    )
    assert (
        _failure_for(s_ver, adm_v.operation_id).failure_code
        == "TENANT_OR_VERSION_MISMATCH"
    )

    # C) Stale topology age (> max_topology_age_seconds) -> valid admission with TOPOLOGY_STALE
    stale_age_req, snap2 = _build_admission_fixture(
        topology_captured_at=_EPOCH - timedelta(days=3),
    )
    obs_age = ob.RCAObserver(_cfg())
    out_age = await admit_rca_handoff_and_graph(
        request=stale_age_req,
        topology_source=PinnedTopologySource(snapshot=snap2),
        observer=obs_age,
    )
    obs_age.close()
    assert out_age.admitted.topology_staleness_reason == "TOPOLOGY_STALE"
    assert out_age.admitted.topology_coverage.available is False
    s_age = _snap(obs_age)
    adm_age = _ops_by_name(s_age, "context.admission")[0]
    assert adm_age.status == "SUCCESS"
    assert adm_age.business_reason.value == "TOPOLOGY_STALE"


# ---------------------------------------------------------------------------
# 7. F513-13 — Two successful metric transport batches (+ reservation rejection)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_13_two_metric_batches_and_reservation_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_policy = build_baseline_rca_policy()
    policy = _policy_with_provider_overrides(
        base_policy,
        overrides={RCAProviderId.VICTORIAMETRICS: {"max_requests": 2}},
    )
    req, snap = _build_admission_fixture(rca_policy=policy)
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted
    m_req = ScopedMetricReadRequest.from_admitted_context(admitted)

    http_calls = 0
    helper_calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(
            200,
            content=_vm_response_for_request(request, tag=f"f13-{http_calls}"),
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        reader = ScopedMetricReader("http://vm.local", client=client)
        orig_batch = reader._stream_single_batch

        async def _counted_batch(*args: Any, **kwargs: Any) -> Any:
            nonlocal helper_calls
            helper_calls += 1
            return await orig_batch(*args, **kwargs)

        monkeypatch.setattr(reader, "_stream_single_batch", _counted_batch)

        obs = ob.RCAObserver(_cfg())
        res = await reader.read_metrics(m_req, observer=obs)
        obs.close()

    assert http_calls == 2
    assert helper_calls == 2
    assert res.failure is None and res.coverage.available is True
    assert res.accounting.requests_charged == 2
    assert res.accounting.requests_dispatched == 2

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(s, {"provider.metrics_read": 1, "provider.metric_attempt": 2})
    logical = _ops_by_name(s, "provider.metrics_read")[0]
    attempts = sorted(
        _ops_by_name(s, "provider.metric_attempt"),
        key=lambda a: a.attempt_number.value or 0,
    )
    assert logical.route == "METRIC_READER"
    assert logical.provider_id.value == "victoriametrics"
    assert logical.reported_failure_count.value == 0
    assert [a.route for a in attempts] == [
        "METRIC_BATCH_ATTEMPT",
        "METRIC_BATCH_ATTEMPT",
    ]
    assert [a.attempt_number.value for a in attempts] == [1, 2]
    assert [a.request_index.value for a in attempts] == [1, 2]
    assert all(a.parent_operation_id.value == logical.operation_id for a in attempts)
    assert all(a.network_send_started.value is True for a in attempts)

    # Reservation rejection before helper entry MUST count zero attempts
    exhausted_budget = ProviderRequestBudget(policy)
    for _ in range(2):
        exhausted_budget.reserve_request(RCAProviderId.VICTORIAMETRICS)

    http_after = 0

    def _never_called(_request: httpx.Request) -> httpx.Response:
        nonlocal http_after
        http_after += 1
        raise AssertionError("Should not dispatch HTTP when budget exhausted")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_never_called)
    ) as client2:
        reader2 = ScopedMetricReader("http://vm.local", client=client2)
        obs2 = ob.RCAObserver(_cfg())
        res2 = await reader2.read_metrics(m_req, budget=exhausted_budget, observer=obs2)
        obs2.close()

    assert http_after == 0
    assert res2.failure is not None
    s2 = _snap(obs2)
    _assert_exact_counts(s2, {"provider.metrics_read": 1})
    logical2 = _ops_by_name(s2, "provider.metrics_read")[0]
    assert logical2.status == "FAILURE"
    assert _failure_for(s2, logical2.operation_id).failure_type == "RCAFailure"


# ---------------------------------------------------------------------------
# 8. F513-14 — Evidence pagination (2 pages, 0 retries, 1 logical read)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_14_evidence_pagination_two_pages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_policy = build_baseline_rca_policy()
    policy = _policy_with_provider_overrides(
        base_policy,
        overrides={RCAProviderId.OPENSEARCH_LOGS: {"max_requests": 3}},
        max_rows_per_request=2,
    )
    req, snap = _build_admission_fixture(rca_policy=policy)
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted
    ev_req = ScopedEvidenceReadRequest.from_admitted_context(
        admitted, provider=RCAProviderId.OPENSEARCH_LOGS
    )

    pages_hits = [
        [
            _os_hit(
                event_id=uuid5(_NS, "p1-1"),
                event_time=_EPOCH + timedelta(seconds=251),
            ),
            _os_hit(
                event_id=uuid5(_NS, "p1-2"),
                event_time=_EPOCH + timedelta(seconds=252),
            ),
        ],
        [
            _os_hit(
                event_id=uuid5(_NS, "p2-1"),
                event_time=_EPOCH + timedelta(seconds=253),
            ),
        ],
    ]

    async def _run_ev(observer: ob.RCAObserver | None) -> tuple[Any, int, int]:
        http_calls = 0
        page_calls = 0

        def _handler(_request: httpx.Request) -> httpx.Response:
            nonlocal http_calls
            idx = http_calls
            http_calls += 1
            return httpx.Response(200, content=_os_response(pages_hits[idx]))

        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
            reader = ScopedEvidenceReader("http://os.local", client=client)
            orig_page = reader._stream_single_page

            async def _counted_page(*args: Any, **kwargs: Any) -> Any:
                nonlocal page_calls
                page_calls += 1
                return await orig_page(*args, **kwargs)

            monkeypatch.setattr(reader, "_stream_single_page", _counted_page)
            res = await reader.read_evidence(ev_req, observer=observer)
        return res, http_calls, page_calls

    base_res, base_http, base_pages = await _run_ev(None)
    obs = ob.RCAObserver(_cfg())
    obs_res, obs_http, obs_pages = await _run_ev(obs)
    obs.close()

    assert (base_http, base_pages) == (obs_http, obs_pages) == (2, 2)
    assert obs_res.evidence == base_res.evidence
    assert obs_res.projected_logs == base_res.projected_logs
    assert obs_res.accounting.requests_dispatched == 2

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(
        s, {"provider.evidence_read": 1, "provider.evidence_attempt": 2}
    )
    logical = _ops_by_name(s, "provider.evidence_read")[0]
    attempts = sorted(
        _ops_by_name(s, "provider.evidence_attempt"),
        key=lambda a: a.attempt_number.value or 0,
    )
    assert logical.route == "EVIDENCE_READER"
    assert logical.provider_id.value == "opensearch_logs"
    assert [a.route for a in attempts] == [
        "EVIDENCE_PAGE_ATTEMPT",
        "EVIDENCE_PAGE_ATTEMPT",
    ]
    assert [a.attempt_number.value for a in attempts] == [1, 2]
    assert [a.page_index.value for a in attempts] == [1, 2]
    assert all(a.request_index.reason == "not_applicable" for a in attempts)
    assert all(a.parent_operation_id.value == logical.operation_id for a in attempts)
    assert all(a.network_send_started.value is True for a in attempts)


# ---------------------------------------------------------------------------
# 9. F513-15 — Provider query timeout (metric, evidence, and topology timeouts)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_15_provider_query_timeout_metric_and_topology(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A) Metric batch helper times out via httpx.ReadTimeout -> zero retries
    base_policy = build_baseline_rca_policy()
    policy = _policy_with_provider_overrides(
        base_policy,
        overrides={RCAProviderId.VICTORIAMETRICS: {"max_requests": 2}},
    )
    req, snap = _build_admission_fixture(rca_policy=policy)
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted
    m_req = ScopedMetricReadRequest.from_admitted_context(admitted)

    async def _run_timeout(observer: ob.RCAObserver | None) -> tuple[Any, int]:
        calls = 0

        def _timeout_handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            raise httpx.ReadTimeout("timed out", request=request)

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_timeout_handler)
        ) as client:
            reader = ScopedMetricReader("http://vm.local", client=client)
            res = await reader.read_metrics(m_req, observer=observer)
        return res, calls

    base_res, base_calls = await _run_timeout(None)
    obs = ob.RCAObserver(_cfg())
    obs_res, obs_calls = await _run_timeout(obs)
    obs.close()

    assert base_calls == obs_calls == 1
    assert obs_res.failure == base_res.failure
    assert obs_res.failure is not None
    assert obs_res.failure.code == FailureCode.CONTEXT_FAILURE
    assert obs_res.failure.recoverable is True
    assert obs_res.coverage == base_res.coverage

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(s, {"provider.metrics_read": 1, "provider.metric_attempt": 1})
    logical = _ops_by_name(s, "provider.metrics_read")[0]
    attempt = _ops_by_name(s, "provider.metric_attempt")[0]
    assert attempt.status == "TIMEOUT"
    assert attempt.network_send_started.value is True
    att_fail = _failure_for(s, attempt.operation_id)
    assert att_fail.failure_code == "QUERY_TIMEOUT"
    assert att_fail.recoverability.value is True
    assert att_fail.message == "RCA operation timed out"

    assert logical.status == "FAILURE"
    assert logical.reported_failure_count.value == 1
    log_fail = _failure_for(s, logical.operation_id)
    assert log_fail.failure_code == "QUERY_TIMEOUT"
    assert log_fail.failure_type == "RCAFailure"
    assert log_fail.recoverability.value is True

    # B) Topology provider timeout -> context.topology_read TIMEOUT + context.admission TIMEOUT
    topo_provider = CanonicalTopologyProvider()

    async def _slow_topo(*_args: Any, **_kwargs: Any) -> TopologySnapshot:
        await asyncio.sleep(5.0)
        return snap

    monkeypatch.setattr(topo_provider, "get_snapshot", _slow_topo)
    fast_policy = _policy_with_provider_overrides(
        base_policy, overrides={}, per_request_timeout_seconds=0.02
    )
    req_fast, _ = _build_admission_fixture(rca_policy=fast_policy)

    obs_topo = ob.RCAObserver(_cfg())
    with pytest.raises(RCAContextAssemblyError) as exc_topo:
        await admit_rca_handoff_and_graph(
            request=req_fast,
            topology_source=PinnedTopologySource(provider=topo_provider),
            observer=obs_topo,
        )
    obs_topo.close()
    assert isinstance(exc_topo.value.__cause__, TimeoutError)
    s_topo = _snap(obs_topo)
    _assert_exact_counts(s_topo, {"context.admission": 1, "context.topology_read": 1})
    topo_op = _ops_by_name(s_topo, "context.topology_read")[0]
    adm_op = _ops_by_name(s_topo, "context.admission")[0]
    assert topo_op.status == "TIMEOUT"
    assert _failure_for(s_topo, topo_op.operation_id).failure_code == "QUERY_TIMEOUT"
    assert _failure_for(s_topo, topo_op.operation_id).failure_type == "TimeoutError"
    assert adm_op.status == "TIMEOUT"
    assert _failure_for(s_topo, adm_op.operation_id).failure_code == "QUERY_TIMEOUT"


# ---------------------------------------------------------------------------
# 10. F513-16 — Optional provider disabled
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_16_optional_providers_disabled() -> None:
    # Baseline policy keeps optional opensearch_changes disabled; metrics/logs omitted (None)
    policy = build_baseline_rca_policy()
    req, snap = _build_admission_fixture(rca_policy=policy)
    asm_req = _to_assembly_request(req)

    def _forbid_http(_request: httpx.Request) -> httpx.Response:
        raise AssertionError("Disabled/absent providers must never dispatch HTTP")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_forbid_http)) as client:
        changes_reader = ScopedEvidenceReader("http://os.local", client=client)
        providers = RCAContextProviders(
            topology=PinnedTopologySource(snapshot=snap),
            metrics=None,
            logs=None,
            changes=changes_reader,
        )
        obs = ob.RCAObserver(_cfg())
        res = await assemble_rca_context(
            request=asm_req, providers=providers, observer=obs
        )
        obs.close()

        # Also verify direct read_evidence on disabled opensearch_changes is SUCCESS, 0 attempts
        chg_req = ScopedEvidenceReadRequest.from_admitted_context(
            res.admitted, provider=RCAProviderId.OPENSEARCH_CHANGES
        )
        obs_chg = ob.RCAObserver(_cfg())
        chg_res = await changes_reader.read_evidence(chg_req, observer=obs_chg)
        obs_chg.close()

    assert res.failures == ()
    assert res.total_requests_charged == 0
    chg_diag = next(
        d for d in res.diagnostics if d.provider == RCAProviderId.OPENSEARCH_CHANGES
    )
    assert chg_diag.enabled is False
    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(
        s,
        {
            "context.assembly": 1,
            "context.admission": 1,
            "input.validate_handoff": 1,
        },
    )

    assert chg_res.enabled is False and chg_res.failure is None
    s_chg = _snap(obs_chg)
    _assert_exact_counts(s_chg, {"provider.evidence_read": 1})
    ev_op = _ops_by_name(s_chg, "provider.evidence_read")[0]
    assert ev_op.status == "SUCCESS"
    assert ev_op.business_reason.value == "PROVIDER_DISABLED"
    assert ev_op.reported_failure_count.value == 0


# ---------------------------------------------------------------------------
# 11. F513-53 — Returned typed provider failure (HTTP 400 permanent failure)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_53_returned_typed_provider_failure() -> None:
    req, snap = _build_admission_fixture()
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted
    m_req = ScopedMetricReadRequest.from_admitted_context(admitted)

    async def _run_perm(observer: ob.RCAObserver | None) -> Any:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _r: httpx.Response(400, content=b"bad")
            )
        ) as client:
            reader = ScopedMetricReader("http://vm.local", client=client)
            return await reader.read_metrics(m_req, observer=observer)

    base_res = await _run_perm(None)
    obs = ob.RCAObserver(_cfg())
    obs_res = await _run_perm(obs)
    obs.close()

    assert obs_res.failure == base_res.failure
    assert obs_res.failure is not None
    assert obs_res.failure.code == FailureCode.CONTEXT_FAILURE
    assert obs_res.failure.recoverable is False
    assert obs_res.coverage == base_res.coverage
    assert obs_res.samples == ()

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(s, {"provider.metrics_read": 1, "provider.metric_attempt": 1})
    logical = _ops_by_name(s, "provider.metrics_read")[0]
    attempt = _ops_by_name(s, "provider.metric_attempt")[0]
    assert logical.status == "FAILURE"
    assert attempt.status == "FAILURE"
    assert attempt.parent_operation_id.value == logical.operation_id
    log_fail = _failure_for(s, logical.operation_id)
    assert log_fail.failure_type == "RCAFailure"
    assert log_fail.failure_code == "CONTEXT_FAILURE"
    assert log_fail.recoverability.value is False


# ---------------------------------------------------------------------------
# 12. F513-54 — Transient metric failure stops after one attempt (vm_cap=2)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_54_transient_metric_failure_stops_after_one_attempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_policy = build_baseline_rca_policy()
    policy = _policy_with_provider_overrides(
        base_policy,
        overrides={RCAProviderId.VICTORIAMETRICS: {"max_requests": 2}},
    )
    req, snap = _build_admission_fixture(rca_policy=policy)
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted
    m_req = ScopedMetricReadRequest.from_admitted_context(admitted)

    http_calls = 0
    helper_calls = 0
    helper_excs: list[type[BaseException]] = []

    def _transient_503(_request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(503, content=b"unavailable")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_transient_503)
    ) as client:
        reader = ScopedMetricReader("http://vm.local", client=client)
        orig_batch = reader._stream_single_batch

        async def _counted_batch(*args: Any, **kwargs: Any) -> Any:
            nonlocal helper_calls
            helper_calls += 1
            try:
                return await orig_batch(*args, **kwargs)
            except BaseException as exc:
                helper_excs.append(type(exc))
                raise

        monkeypatch.setattr(reader, "_stream_single_batch", _counted_batch)
        obs = ob.RCAObserver(_cfg())
        res = await reader.read_metrics(m_req, observer=obs)
        obs.close()

    assert http_calls == 1
    assert helper_calls == 1
    assert helper_excs == [_TransientMetricBackendError]
    assert res.failure is not None
    assert res.failure.code == FailureCode.CONTEXT_FAILURE
    assert res.failure.recoverable is True
    assert res.accounting.batches_planned == 2
    assert res.accounting.requests_charged == 1
    assert res.accounting.requests_dispatched == 1

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(s, {"provider.metrics_read": 1, "provider.metric_attempt": 1})
    logical = _ops_by_name(s, "provider.metrics_read")[0]
    attempt = _ops_by_name(s, "provider.metric_attempt")[0]
    assert attempt.attempt_number.value == 1
    assert attempt.request_index.value == 1
    assert attempt.network_send_started.value is True
    assert _failure_for(s, attempt.operation_id).recoverability.value is True
    assert _failure_for(s, logical.operation_id).failure_type == "RCAFailure"
    assert _failure_for(s, logical.operation_id).recoverability.value is True


# ---------------------------------------------------------------------------
# 13. Partial provider failure in assemble_rca_context
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_partial_provider_failure_in_context_assembly() -> None:
    policy = build_baseline_rca_policy()
    req, snap = _build_admission_fixture(rca_policy=policy)
    asm_req = _to_assembly_request(req)

    def _handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/api/v1/export"):
            return httpx.Response(503, content=b"down")
        hit = _os_hit(
            event_id=uuid5(_NS, "partial-log-1"),
            event_time=_EPOCH + timedelta(seconds=255),
        )
        return httpx.Response(200, content=_os_response([hit]))

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        providers = RCAContextProviders(
            topology=PinnedTopologySource(snapshot=snap),
            metrics=ScopedMetricReader("http://vm.local", client=client),
            logs=ScopedEvidenceReader("http://os.local", client=client),
            changes=ScopedEvidenceReader("http://os.local", client=client),
        )
        base_res = await assemble_rca_context(request=asm_req, providers=providers)
        obs = ob.RCAObserver(_cfg())
        obs_res = await assemble_rca_context(
            request=asm_req, providers=providers, observer=obs
        )
        obs.close()

    assert serialize_rca_contract(obs_res.context) == serialize_rca_contract(
        base_res.context
    )
    assert len(obs_res.failures) == 1
    vm_cov = next(
        p for p in obs_res.context.providers if p.provider == "victoriametrics"
    )
    log_cov = next(
        p for p in obs_res.context.providers if p.provider == "opensearch_logs"
    )
    assert vm_cov.available is False and vm_cov.reason == MissingReason.PROVIDER_FAILURE
    assert log_cov.available is True

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(
        s,
        {
            "context.assembly": 1,
            "context.admission": 1,
            "input.validate_handoff": 1,
            "provider.metrics_read": 1,
            "provider.metric_attempt": 1,
            "provider.evidence_read": 1,
            "provider.evidence_attempt": 1,
        },
    )
    asm_op = _ops_by_name(s, "context.assembly")[0]
    assert asm_op.status == "SUCCESS"
    assert asm_op.business_reason.value == "PARTIAL_CONTEXT"
    assert asm_op.reported_failure_count.value == 1
    assert (
        asm_op.provenance.context_fingerprint.value
        == obs_res.context.context_fingerprint
    )
    assert _ops_by_name(s, "provider.metrics_read")[0].status == "FAILURE"
    assert _ops_by_name(s, "provider.metric_attempt")[0].status == "FAILURE"
    assert _ops_by_name(s, "provider.evidence_read")[0].status == "SUCCESS"
    assert _ops_by_name(s, "provider.evidence_attempt")[0].status == "SUCCESS"


# ---------------------------------------------------------------------------
# 14. input.validate_delivery owner (runtime._SQLDeliveryExecutor + helper)
# ---------------------------------------------------------------------------


def test_input_validate_delivery_route_and_runtime_hook_wiring() -> None:
    req, snap = _build_admission_fixture()
    obs = ob.RCAObserver(_cfg())
    validated = ob.observe_validate_rca_input(
        raw_handoff=req.raw_handoff,
        expected_tenant_id=req.expected_tenant_id,
        expected_environment=req.expected_environment,
        expected_incident_id=req.expected_incident_id,
        expected_revision=req.expected_revision,
        expected_revision_fingerprint=req.expected_revision_fingerprint,
        expected_handoff_fingerprint=req.expected_handoff_fingerprint,
        snapshot=snap,
        expected_topology=req.expected_topology,
        expected_blast_policy=req.expected_blast_policy,
        execution=req.execution,
        observer=obs,
        operation="input.validate_delivery",
        route="INPUT_VALIDATE_DELIVERY",
    )
    obs.close()

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(s, {"input.validate_delivery": 1})
    op = _ops_by_name(s, "input.validate_delivery")[0]
    assert op.route == "INPUT_VALIDATE_DELIVERY"
    assert op.status == "SUCCESS"
    assert op.provenance.tenant_id.value == str(_TENANT_A)
    assert (
        op.provenance.input_fingerprint.value
        == hashlib.sha256(serialize_rca_contract(validated)).hexdigest()
    )

    # Verify _SQLDeliveryExecutor accepts optional observer without altering legacy shape
    import inspect

    init_sig = inspect.signature(rt._SQLDeliveryExecutor.__init__)
    exec_sig = inspect.signature(rt._SQLDeliveryExecutor.execute)
    assert "observer" in init_sig.parameters
    assert init_sig.parameters["observer"].default is None
    assert "observer" in exec_sig.parameters
    assert exec_sig.parameters["observer"].default is None


# ---------------------------------------------------------------------------
# 15. Bounded loss accounting (local record cap + blocked sink queue drop)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_bounded_loss_accounting_prevents_false_completeness() -> None:
    policy = build_baseline_rca_policy()
    req, snap = _build_admission_fixture(rca_policy=policy)
    asm_req = _to_assembly_request(req)

    def _handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/api/v1/export"):
            return httpx.Response(
                200, content=_vm_response_for_request(request, tag="loss-vm")
            )
        hit = _os_hit(
            event_id=uuid5(_NS, "loss-log-1"),
            event_time=_EPOCH + timedelta(seconds=255),
        )
        return httpx.Response(200, content=_os_response([hit]))

    # A) Local record cap smaller than actual spans -> INCOMPLETE + explicit drop counts
    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        providers = RCAContextProviders(
            topology=PinnedTopologySource(snapshot=snap),
            metrics=ScopedMetricReader("http://vm.local", client=client),
            logs=ScopedEvidenceReader("http://os.local", client=client),
        )
        obs = ob.RCAObserver(_cfg(max_operation_records=2))
        res = await assemble_rca_context(
            request=asm_req, providers=providers, observer=obs
        )
        obs.close()

    assert res.failures == ()
    s = _snap(obs)
    assert s.cardinality_status == "INCOMPLETE"
    assert "LOCAL_RECORD_CAP" in s.loss_reason
    assert len(s.operations) == 2
    total_dropped = sum(
        v.value for v in s.local_drop_counts.values() if v.value is not None
    )
    assert total_dropped >= 5

    # B) Blocked sync sink with max_pending_sync=1 -> business call does not block; SINK_QUEUE_CAP recorded
    gate = threading.Event()
    started = threading.Event()

    def _blocking_sync(_payload: bytes) -> None:
        started.set()
        gate.wait(timeout=2.0)

    try:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_handler)
        ) as client2:
            providers2 = RCAContextProviders(
                topology=PinnedTopologySource(snapshot=snap),
                metrics=ScopedMetricReader("http://vm.local", client=client2),
                logs=ScopedEvidenceReader("http://os.local", client=client2),
            )
            obs2 = ob.RCAObserver(_cfg(max_pending_sync=1), sync_sink=_blocking_sync)
            t0 = time.monotonic()
            res2 = await assemble_rca_context(
                request=asm_req, providers=providers2, observer=obs2
            )
            elapsed = time.monotonic() - t0
            assert elapsed < 1.5
            assert serialize_rca_contract(res2.context) == serialize_rca_contract(
                res.context
            )
            s2_before_release = _snap(obs2)
            assert s2_before_release.delivery_counts.sync.dropped.value is not None
            assert s2_before_release.delivery_counts.sync.dropped.value >= 1
            assert "SINK_QUEUE_CAP" in s2_before_release.loss_reason
    finally:
        gate.set()
        obs2.close(remaining_seconds=0.5)


# ---------------------------------------------------------------------------
# 16. Cancellation preservation on business path
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_business_cancellation_preserved_exact_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    req, snap = _build_admission_fixture()
    provider = CanonicalTopologyProvider()
    sentinel_cancel = asyncio.CancelledError("business cancel")

    async def _cancel_get(*_args: Any, **_kwargs: Any) -> TopologySnapshot:
        raise sentinel_cancel

    monkeypatch.setattr(provider, "get_snapshot", _cancel_get)
    obs = ob.RCAObserver(_cfg())
    with pytest.raises(asyncio.CancelledError) as exc_info:
        await admit_rca_handoff_and_graph(
            request=req,
            topology_source=PinnedTopologySource(provider=provider),
            observer=obs,
        )
    obs.close()

    assert exc_info.value is sentinel_cancel
    s = _snap(obs)
    _assert_exact_counts(s, {"context.admission": 1, "context.topology_read": 1})
    for op in s.operations:
        assert op.status == "CANCELLED"
        fail = _failure_for(s, op.operation_id)
        assert fail.failure_code == "CANCELLED"
        assert fail.failure_type == "CancelledError"
        assert fail.message == "RCA operation cancelled"


# ---------------------------------------------------------------------------
# 17. Exact exception & __cause__ object identity across sink variants
# ---------------------------------------------------------------------------


def test_exact_exception_and_cause_object_identity_preserved_across_sink_variants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    req, snap = _build_admission_fixture()
    sentinel_cause = ValueError("secret_token=abc123 raw cause")
    sentinel_exc = RCAContractError("outer sentinel")
    sentinel_exc.__cause__ = sentinel_cause

    def _always_raise(**_kwargs: Any) -> Any:
        raise sentinel_exc

    monkeypatch.setattr(rca_ser, "validate_rca_input", _always_raise)

    kwargs: dict[str, Any] = dict(
        raw_handoff=req.raw_handoff,
        expected_tenant_id=req.expected_tenant_id,
        expected_environment=req.expected_environment,
        expected_incident_id=req.expected_incident_id,
        expected_revision=req.expected_revision,
        expected_revision_fingerprint=req.expected_revision_fingerprint,
        expected_handoff_fingerprint=req.expected_handoff_fingerprint,
        snapshot=snap,
        expected_topology=req.expected_topology,
        expected_blast_policy=req.expected_blast_policy,
        execution=req.execution,
    )

    def _boom_sync(_payload: bytes) -> None:
        raise RuntimeError("sync boom")

    async def _boom_async(_payload: bytes) -> None:
        raise RuntimeError("async boom")

    arms: list[ob.RCAObserver | None] = [
        None,
        ob.RCAObserver(),
        ob.RCAObserver(_cfg()),
        ob.RCAObserver(_cfg(), sync_sink=_boom_sync, async_sink=_boom_async),
    ]
    for obs in arms:
        with pytest.raises(RCAContractError) as exc_info:
            ob.observe_validate_rca_input(**kwargs, observer=obs)
        assert exc_info.value is sentinel_exc
        assert exc_info.value.__cause__ is sentinel_cause
        if obs is not None:
            obs.close(remaining_seconds=0.5)
            if obs.config.enabled:
                s = _snap(obs)
                raw = oc.serialize_observation_contract(s)
                assert b"secret_token" not in raw
                assert b"abc123" not in raw
                assert b"outer sentinel" not in raw


# ---------------------------------------------------------------------------
# 18. Evidence query timeout & pre-dispatch deadline (network_send_started=False)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_evidence_query_timeout_and_predispatch_deadline() -> None:
    req, snap = _build_admission_fixture()
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted

    # A) Evidence page helper times out via httpx.ReadTimeout
    ev_req = ScopedEvidenceReadRequest.from_admitted_context(
        admitted, provider=RCAProviderId.OPENSEARCH_LOGS
    )
    ev_calls = 0

    def _ev_timeout(request: httpx.Request) -> httpx.Response:
        nonlocal ev_calls
        ev_calls += 1
        raise httpx.ReadTimeout("os timeout", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_ev_timeout)) as client:
        reader = ScopedEvidenceReader("http://os.local", client=client)
        obs = ob.RCAObserver(_cfg())
        ev_res = await reader.read_evidence(ev_req, observer=obs)
        obs.close()

    assert ev_calls == 1
    assert ev_res.failure is not None
    assert ev_res.failure.recoverable is True
    s = _snap(obs)
    _assert_exact_counts(
        s, {"provider.evidence_read": 1, "provider.evidence_attempt": 1}
    )
    att = _ops_by_name(s, "provider.evidence_attempt")[0]
    read_op = _ops_by_name(s, "provider.evidence_read")[0]
    assert att.status == "TIMEOUT"
    assert att.network_send_started.value is True
    assert _failure_for(s, att.operation_id).failure_code == "QUERY_TIMEOUT"
    assert read_op.status == "FAILURE"
    assert _failure_for(s, read_op.operation_id).failure_code == "QUERY_TIMEOUT"
    assert _failure_for(s, read_op.operation_id).failure_type == "RCAFailure"

    # B) Pre-dispatch monotonic deadline expiry inside _stream_single_batch -> network_send_started=False
    m_req = ScopedMetricReadRequest.from_admitted_context(admitted)
    # Deterministic clock: start=0, reserve_request=0 (rem=1s), request_deadline_ns=0, _step_timeout=2s (expired!)
    ticks = iter([0, 0, 0, 0])
    http_dispatched = 0

    def _never_http(_request: httpx.Request) -> httpx.Response:
        nonlocal http_dispatched
        http_dispatched += 1
        raise AssertionError("Expired pre-dispatch deadline must not send HTTP")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_never_http)) as client2:
        m_reader = ScopedMetricReader("http://vm.local", client=client2)
        obs2 = ob.RCAObserver(_cfg())
        m_res = await m_reader.read_metrics(
            m_req,
            remaining_query_budget_seconds=1.0,
            remaining_run_deadline_seconds=1.0,
            clock_ns=lambda: next(ticks, 2_000_000_000),
            observer=obs2,
        )
        obs2.close()

    assert http_dispatched == 0
    assert m_res.failure is not None and m_res.failure.recoverable is True
    s2 = _snap(obs2)
    _assert_exact_counts(s2, {"provider.metrics_read": 1, "provider.metric_attempt": 1})
    m_att = _ops_by_name(s2, "provider.metric_attempt")[0]
    assert m_att.status == "TIMEOUT"
    assert m_att.network_send_started.value is False
    assert _failure_for(s2, m_att.operation_id).failure_code == "QUERY_TIMEOUT"


# ---------------------------------------------------------------------------
# 19. Real runtime._SQLDeliveryExecutor.execute exercises input.validate_delivery
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sql_delivery_executor_exercises_input_validate_delivery_hook() -> None:
    from app.correlation.config import (
        ConflictingSignalDisposition,
        CorrelationConfig,
        CorrelationScoreWeights,
        DisconnectedSignalDisposition,
        DuplicateSignalDisposition,
        InsufficientContextDisposition,
        LateSignalDisposition,
        SeverityAggregationPolicy,
        SUPPORTED_CORRELATION_CONFIG_SCHEMA_VERSION,
        compute_correlation_config_fingerprint,
    )
    from app.correlation.publication import build_incident_publication
    from app.rca.runtime_contracts import (
        RuntimeCoordinate,
        RuntimeDeliveryPin,
        RuntimeWireRecord,
        compute_runtime_wire_identity,
    )
    from app.telemetry.transport.serialization import TelemetryExecutionContext

    policy = build_baseline_rca_policy()
    req, snap = _build_admission_fixture(rca_policy=policy)
    corr_cfg = CorrelationConfig(
        schema_version=SUPPORTED_CORRELATION_CONFIG_SCHEMA_VERSION,
        policy_version="corr-policy/1.0",
        window_seconds=300,
        allowed_lateness_seconds=60,
        quiet_period_seconds=30,
        hop_limit=2,
        score_weights=CorrelationScoreWeights(
            temporal=0.25, service=0.25, topology=0.25, symptom=0.15, context=0.10
        ),
        acceptance_threshold=0.5,
        severity_aggregation=SeverityAggregationPolicy.MAXIMUM,
        maximum_group_size=100,
        late_signal_disposition=LateSignalDisposition.REJECT,
        duplicate_signal_disposition=DuplicateSignalDisposition.IGNORE,
        conflicting_signal_disposition=ConflictingSignalDisposition.REJECT,
        disconnected_signal_disposition=DisconnectedSignalDisposition.ISOLATE,
        insufficient_context_disposition=InsufficientContextDisposition.ISOLATE,
    )
    b_policy = req.expected_blast_policy
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap)
        )
    ).admitted
    source = admitted.rca_input.source

    signals = tuple(
        IncidentSignalReference(
            signal_id=sid,
            semantic_fingerprint=f"{idx:064x}",
            tenant_id=source.tenant_id,
            environment=source.environment,
            service="order-service",
            event_time=source.started_at + timedelta(seconds=idx),
            severity=EventSeverity.ERROR,
            anomaly_score=0.9,
        )
        for idx, sid in enumerate(source.signal_ids)
    )
    incident = IncidentAggregate.create(
        incident_id=source.incident_id,
        incident_number="INC-2026-0001",
        tenant_id=source.tenant_id,
        environment=source.environment,
        revision=source.incident_revision,
        status=IncidentStatus.OPEN,
        correlation_state=CorrelationWindowState.FINALIZED,
        severity=EventSeverity.ERROR,
        severity_policy_version="max-member-severity/v1",
        primary_service="order-service",
        affected_services=("order-service",),
        signal_references=signals,
        correlation_evidence=(),
        started_at=source.started_at,
        last_seen_at=source.last_seen_at,
        created_at=source.started_at,
        updated_at=source.last_seen_at,
        topology_snapshot=req.expected_topology,
    )
    pub_exec = TelemetryExecutionContext(
        run_id=uuid5(_NS, "run-i1-deliv"),
        scenario_id="scen-i1-deliv",
        scenario_version="1.0.0",
        reproducibility_key="rep-i1-deliv",
        seed=42,
    )
    publication = build_incident_publication(
        incident=incident,
        snapshot=snap,
        expected_topology=req.expected_topology,
        blast_radius_policy=b_policy,
        correlation_config=corr_cfg,
        execution_context=pub_exec,
        producer_version="corr-prod/1.0",
        intent_time=source.last_seen_at,
    )
    raw_key = publication.kafka_key
    raw_value = publication.kafka_value
    wire_headers = publication.kafka_headers
    coord = RuntimeCoordinate(topic="aegis.incidents", partition=0, offset=1)
    record = RuntimeWireRecord(
        coordinate=coord,
        key=raw_key,
        value=raw_value,
        headers=wire_headers,
    )
    wire_digests = compute_runtime_wire_identity(record)
    descriptor = {
        "snapshot": snap.model_dump(mode="json"),
        "correlation_config": corr_cfg.model_dump(mode="json"),
        "blast_policy": b_policy.model_dump(mode="json"),
        "rca_policy": policy.model_dump(mode="json"),
    }
    pin = RuntimeDeliveryPin(
        coordinate=coord,
        publication_event_id=publication.event_id,
        source=source,
        execution=req.execution,
        correlation_config_fingerprint=compute_correlation_config_fingerprint(corr_cfg),
        blast_policy_fingerprint=hashlib.sha256(
            rt._json(b_policy.model_dump(mode="json"))
        ).hexdigest(),
        expected_producer_version="corr-prod/1.0",
        wire=wire_digests,
    )

    class _StopBeforeDB(RuntimeError):
        pass

    executor = object.__new__(rt._SQLDeliveryExecutor)
    executor.observer = None

    def _stop_sf() -> Any:
        raise _StopBeforeDB("reached DB after input.validate_delivery")

    executor.sf = _stop_sf

    obs = ob.RCAObserver(_cfg())
    with pytest.raises(_StopBeforeDB):
        await executor.execute(
            record, pin, descriptor, lambda _stage: None, observer=obs
        )
    obs.close()

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(s, {"input.validate_delivery": 1, "runtime.delivery": 1})
    op = _ops_by_name(s, "input.validate_delivery")[0]
    assert op.route == "INPUT_VALIDATE_DELIVERY"
    assert op.status == "SUCCESS"
    assert op.provenance.tenant_id.value == str(source.tenant_id)
    assert (
        op.provenance.input_fingerprint.value
        == hashlib.sha256(serialize_rca_contract(admitted.rca_input)).hexdigest()
    )


# ---------------------------------------------------------------------------
# 20. Active-span cap & local byte cap loss accounting
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_active_span_cap_and_local_byte_cap_loss_accounting() -> None:
    req, snap = _build_admission_fixture()
    asm_req = _to_assembly_request(req)

    # Active span cap = 1 allows context.assembly active, drops nested context.admission & input.validate_handoff
    obs_active = ob.RCAObserver(_cfg(max_active_spans=1))
    res_active = await assemble_rca_context(
        request=asm_req,
        providers=RCAContextProviders(topology=PinnedTopologySource(snapshot=snap)),
        observer=obs_active,
    )
    obs_active.close()
    assert res_active.failures == ()
    s_active = _snap(obs_active)
    assert s_active.cardinality_status == "INCOMPLETE"
    assert "ACTIVE_SPAN_CAP" in s_active.loss_reason
    assert s_active.admitted_counts["context.assembly"] == 1
    assert s_active.local_drop_counts["context.admission"].value == 1
    assert s_active.local_drop_counts["input.validate_handoff"].value == 1

    # Local byte cap = 1500 admits at most 0 or 1 small record, reports LOCAL_BYTE_CAP & INCOMPLETE
    obs_bytes = ob.RCAObserver(_cfg(max_record_bytes=1500, max_retained_bytes=1500))
    res_bytes = await assemble_rca_context(
        request=asm_req,
        providers=RCAContextProviders(topology=PinnedTopologySource(snapshot=snap)),
        observer=obs_bytes,
    )
    obs_bytes.close()
    assert serialize_rca_contract(res_bytes.context) == serialize_rca_contract(
        res_active.context
    )
    s_bytes = _snap(obs_bytes)
    assert s_bytes.cardinality_status == "INCOMPLETE"
    assert (
        "LOCAL_BYTE_CAP" in s_bytes.loss_reason
        or "INVALID_OBSERVATION" in s_bytes.loss_reason
    )


# ---------------------------------------------------------------------------
# 21. I1-B01 regression — tampered model_construct() on read_evidence
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_i1_b01_read_evidence_model_construct_preserves_typed_error_and_defers_provider_id() -> (
    None
):
    """Tampered ScopedEvidenceReadRequest.model_construct() preserves RCAContextAssemblyError and never leaks unvalidated provider_id."""
    tampered_cases = (
        ScopedEvidenceReadRequest.model_construct(),
        ScopedEvidenceReadRequest.model_construct(
            provider=RCAProviderId.OPENSEARCH_LOGS
        ),
    )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _r: (_ for _ in ()).throw(AssertionError("No HTTP on tampered req"))
        )
    ) as client:
        reader = ScopedEvidenceReader("http://os.local", client=client)
        for tampered in tampered_cases:
            with pytest.raises(RCAContextAssemblyError) as base_exc:
                await reader.read_evidence(tampered)
            assert base_exc.value.failure.code == FailureCode.INVALID_HANDOFF
            assert base_exc.value.failure.recoverable is False

            disabled_obs = ob.RCAObserver()
            with pytest.raises(RCAContextAssemblyError) as dis_exc:
                await reader.read_evidence(tampered, observer=disabled_obs)
            assert dis_exc.value.failure == base_exc.value.failure
            assert _snap(disabled_obs).cardinality_status == "DISABLED"
            disabled_obs.close()

            obs = ob.RCAObserver(_cfg())
            with pytest.raises(RCAContextAssemblyError) as obs_exc:
                await reader.read_evidence(tampered, observer=obs)
            obs.close()

            assert obs_exc.value.failure == base_exc.value.failure
            assert type(obs_exc.value) is type(base_exc.value)  # noqa: E721
            s = _snap(obs)
            assert s.cardinality_status == "COMPLETE"
            _assert_exact_counts(s, {"provider.evidence_read": 1})
            op = _ops_by_name(s, "provider.evidence_read")[0]
            assert op.status == "FAILURE"
            assert op.provider_id.value is None
            assert op.provider_id.reason == "not_applicable"
            assert op.provenance.tenant_id.reason == "not_authenticated"
            fail = _failure_for(s, op.operation_id)
            assert fail.failure_code == "INVALID_HANDOFF"
            assert fail.failure_type == "RCAContractError"
            assert fail.recoverability.value is False
