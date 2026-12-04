"""Task 5.4-C1 real Neo4j vs. Canonical pinned graph admission parity integration test."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from uuid import NAMESPACE_DNS, uuid4, uuid5

import httpx
import pytest

from app.correlation.blast_radius import BlastRadiusPolicy
from app.correlation.errors import TopologyProviderError
from app.correlation.handoff import build_phase5_handoff, serialize_phase5_handoff
from app.correlation.models import (
    CorrelationWindowState,
    IncidentAggregate,
    IncidentSignalReference,
    IncidentStatus,
    TopologySnapshotReference,
)
from app.correlation.topology import serialize_topology_snapshot
from app.correlation.topology_canonical import CanonicalTopologyProvider
from app.correlation.topology_neo4j import Neo4jTopologyProvider
from app.rca.config import build_baseline_rca_policy, compute_policy_fingerprint
from app.rca.context import (
    PinnedTopologySource,
    RCAContextAdmissionRequest,
    admit_rca_handoff_and_graph,
    serialize_admitted_graph_context,
)
from app.rca.models import ExecutionPins
from app.simulator.topology.canonical import (
    CANONICAL_TOPOLOGY_VERSION,
    canonical_topology_id,
)
from app.telemetry.schemas import EventSeverity

pytestmark = pytest.mark.integration

_NS = uuid5(NAMESPACE_DNS, "aegisops.test.rca.c1.integration")
_EPOCH = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def _neo4j_provider() -> Neo4jTopologyProvider:
    return Neo4jTopologyProvider(
        uri=os.getenv("NEO4J_URI", "neo4j://localhost:7687"),
        username=os.getenv("NEO4J_USER", "neo4j"),
        password=os.getenv("NEO4J_PASSWORD", "change-this-development-password"),
        database=os.getenv("NEO4J_DATABASE", "neo4j"),
        timeout_seconds=10.0,
        topology_id=canonical_topology_id(),
        topology_version=CANONICAL_TOPOLOGY_VERSION,
    )


@pytest.mark.asyncio
async def test_canonical_and_live_neo4j_pinned_graph_admission_parity() -> None:
    """Real Neo4j and Canonical providers yield byte-identical AdmittedGraphContext without mutating Neo4j."""
    canonical = CanonicalTopologyProvider()
    neo4j = _neo4j_provider()
    try:
        try:
            snap_neo4j_before = await neo4j.get_snapshot()
        except TopologyProviderError:
            pytest.skip("Live Neo4j not reachable for Task 5.4-C1 parity test")

        snap_canonical = await canonical.get_snapshot()
        assert serialize_topology_snapshot(
            snap_canonical
        ) == serialize_topology_snapshot(snap_neo4j_before)

        tenant_id = uuid5(_NS, "tenant-a")
        started = _EPOCH + timedelta(seconds=250)
        last_seen = _EPOCH + timedelta(seconds=265)
        topo_ref = TopologySnapshotReference(
            topology_id=snap_canonical.version.topology_id,
            topology_version=snap_canonical.version.topology_version,
            snapshot_fingerprint=snap_canonical.snapshot_fingerprint,
            captured_at=_EPOCH,
            provider="canonical",
        )
        incident = IncidentAggregate.create(
            incident_id=uuid5(_NS, "inc-parity-1"),
            incident_number="INC-2026-9901",
            tenant_id=tenant_id,
            environment="production",
            revision=1,
            status=IncidentStatus.OPEN,
            correlation_state=CorrelationWindowState.FINALIZED,
            severity=EventSeverity.ERROR,
            severity_policy_version="max-member-severity/v1",
            primary_service="order-service",
            affected_services=("order-service",),
            signal_references=(
                IncidentSignalReference(
                    signal_id=uuid5(_NS, "sig-parity-1"),
                    semantic_fingerprint="1" * 64,
                    tenant_id=tenant_id,
                    environment="production",
                    service="order-service",
                    event_time=started,
                    severity=EventSeverity.ERROR,
                    anomaly_score=0.9,
                ),
            ),
            correlation_evidence=(),
            started_at=started,
            last_seen_at=last_seen,
            created_at=started,
            updated_at=last_seen,
            topology_snapshot=topo_ref,
        )
        blast_policy = BlastRadiusPolicy()
        handoff = build_phase5_handoff(
            incident=incident,
            snapshot=snap_canonical,
            expected_topology=topo_ref,
            policy=blast_policy,
            as_of=last_seen,
        )
        rca_policy = build_baseline_rca_policy()
        req = RCAContextAdmissionRequest(
            raw_handoff=serialize_phase5_handoff(handoff),
            expected_tenant_id=tenant_id,
            expected_environment="production",
            expected_incident_id=incident.incident_id,
            expected_revision=incident.revision,
            expected_revision_fingerprint=incident.revision_fingerprint,
            expected_handoff_fingerprint=handoff.handoff_fingerprint,
            expected_topology=topo_ref,
            expected_blast_policy=blast_policy,
            execution=ExecutionPins(
                policy_version=rca_policy.policy_version,
                policy_fingerprint=compute_policy_fingerprint(rca_policy),
                algorithm_version="rca-baseline/1.0",
                executed_source_bundle_sha256="a" * 64,
                code_revision="64d13b70bef2eaa73edebb1dd3fac129da48f1c0",
            ),
            policy=rca_policy,
        )

        out_canonical = await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(provider=canonical)
        )
        out_neo4j = await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(provider=neo4j)
        )

        assert out_canonical.admitted == out_neo4j.admitted
        assert serialize_admitted_graph_context(
            out_canonical.admitted
        ) == serialize_admitted_graph_context(out_neo4j.admitted)
        assert (
            out_canonical.admitted.admitted_context_fingerprint
            == out_neo4j.admitted.admitted_context_fingerprint
        )

        # Read-only invariance: live Neo4j snapshot bytes remain unchanged after admission.
        snap_neo4j_after = await neo4j.get_snapshot()
        assert serialize_topology_snapshot(
            snap_neo4j_after
        ) == serialize_topology_snapshot(snap_neo4j_before)
    finally:
        await canonical.close()
        await neo4j.close()


@pytest.mark.asyncio
async def test_live_victoriametrics_scoped_metric_reader_roundtrip_and_read_only_invariance() -> (
    None
):
    """Task 5.4-M1 live VictoriaMetrics POST /api/v1/export scoping, exact ms timestamps & read-only invariance."""
    from app.core.config import settings
    from app.rca.adapters import ScopedMetricReader, ScopedMetricReadRequest
    from app.telemetry.persistence.metrics import (
        VictoriaMetricsPersistenceAdapter,
        check_victoriametrics_health,
    )
    from app.telemetry.schemas import EventType, TelemetryEvent
    from app.telemetry.transport.consumer import TelemetryEnvelope
    from app.telemetry.transport.serialization import TelemetryExecutionContext

    vm_url = os.getenv("VICTORIAMETRICS_URL", settings.VICTORIAMETRICS_URL).rstrip("/")
    async with httpx.AsyncClient(timeout=5.0) as client:
        if not await check_victoriametrics_health(base_url=vm_url, client=client):
            pytest.skip("Live VictoriaMetrics not reachable for Task 5.4-M1 test")

        # Unique tenant_ids isolate this integration test run from any historical data.
        tenant_a = uuid4()
        tenant_b = uuid4()
        run_id = uuid4()
        window_start = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        last_seen = window_start + timedelta(seconds=300)
        window_end = last_seen + timedelta(seconds=60)

        ev_start = uuid4()
        ev_subsec = uuid4()
        ev_end = uuid4()
        ev_foreign_tenant = uuid4()
        ev_out_of_scope_svc = uuid4()
        ev_before_window = uuid4()
        ev_after_window = uuid4()

        def _env(
            *,
            ev_id: object,
            tenant: object,
            service: str,
            metric_name: str,
            value: float,
            ts: datetime,
            extra: dict[str, object] | None = None,
        ) -> TelemetryEnvelope:
            payload: dict[str, object] = {"metric_name": metric_name, "value": value}
            if extra:
                payload.update(extra)
            return TelemetryEnvelope(
                event=TelemetryEvent(
                    schema_version="1.0",
                    event_id=ev_id,  # type: ignore[arg-type]
                    event_time=ts,
                    tenant_id=tenant,  # type: ignore[arg-type]
                    environment="production",
                    service=service,
                    event_type=EventType.METRIC,
                    severity=EventSeverity.INFO,
                    trace_id=None,
                    payload=payload,
                ),
                context=TelemetryExecutionContext(
                    run_id=run_id,
                    scenario_id="cpu-saturation",
                    scenario_version="1.0",
                    reproducibility_key="rep-m1-integration",
                    seed=77,
                ),
                topic="aegis.telemetry.metrics",
                partition=0,
                offset=0,
                kafka_timestamp_ms=int(ts.timestamp() * 1000),
                headers={},
            )

        envelopes = [
            # Exact window_start boundary (admitted)
            _env(
                ev_id=ev_start,
                tenant=tenant_a,
                service="order-service",
                metric_name="simulated_cpu_utilization_pct",
                value=91.5,
                ts=window_start,
            ),
            # Exact sub-second millisecond timestamp (admitted verbatim, zero 1s grid shift)
            _env(
                ev_id=ev_subsec,
                tenant=tenant_a,
                service="payment-service",
                metric_name="http_requests_total",
                value=1.0,
                ts=window_start + timedelta(seconds=120, milliseconds=347),
                extra={"status_code": 500, "outcome": "error"},
            ),
            # Exact window_end boundary (admitted)
            _env(
                ev_id=ev_end,
                tenant=tenant_a,
                service="order-service",
                metric_name="simulated_error_rate",
                value=0.35,
                ts=window_end,
            ),
            # Foreign tenant (excluded server-side)
            _env(
                ev_id=ev_foreign_tenant,
                tenant=tenant_b,
                service="order-service",
                metric_name="simulated_cpu_utilization_pct",
                value=99.0,
                ts=window_start + timedelta(seconds=60),
            ),
            # Out-of-scope upstream service (excluded server-side)
            _env(
                ev_id=ev_out_of_scope_svc,
                tenant=tenant_a,
                service="api-gateway",
                metric_name="simulated_cpu_utilization_pct",
                value=88.0,
                ts=window_start + timedelta(seconds=60),
            ),
            # Pre-window sample at window_start - 1ms (excluded, zero lookbehind)
            _env(
                ev_id=ev_before_window,
                tenant=tenant_a,
                service="order-service",
                metric_name="simulated_cpu_utilization_pct",
                value=10.0,
                ts=window_start - timedelta(milliseconds=1),
            ),
            # Post-window sample at window_end + 1ms (excluded)
            _env(
                ev_id=ev_after_window,
                tenant=tenant_a,
                service="order-service",
                metric_name="simulated_cpu_utilization_pct",
                value=12.0,
                ts=window_end + timedelta(milliseconds=1),
            ),
        ]

        persister = VictoriaMetricsPersistenceAdapter(base_url=vm_url, client=client)
        probe_selector = f'{{run_id="{run_id}"}}'
        try:
            for env in envelopes:
                await persister.persist(env)

            # Wait briefly for VictoriaMetrics search cache visibility (read-only export poll)
            raw_before = b""
            for _ in range(30):
                probe_resp = await client.post(
                    f"{vm_url}/api/v1/export",
                    data={
                        "match[]": probe_selector,
                        "start": (window_start - timedelta(seconds=5))
                        .isoformat()
                        .replace("+00:00", "Z"),
                        "end": (window_end + timedelta(seconds=5))
                        .isoformat()
                        .replace("+00:00", "Z"),
                    },
                )
                assert probe_resp.status_code == 200
                lines = [ln for ln in probe_resp.content.splitlines() if ln.strip()]
                if len(lines) == len(envelopes):
                    raw_before = b"\n".join(sorted(lines))
                    break
                await asyncio.sleep(0.25)
            assert (
                raw_before
            ), "Seeded metrics did not become visible in VictoriaMetrics"
            digest_before = hashlib.sha256(raw_before).hexdigest()

            req = ScopedMetricReadRequest(
                tenant_id=tenant_a,
                environment="production",
                eligible_service_names=("order-service", "payment-service"),
                window_start=window_start,
                effective_window_end=window_end,
                reference_last_seen_at=last_seen,
                policy=build_baseline_rca_policy(),
            )
            reader = ScopedMetricReader(base_url=vm_url, client=client)
            res = await reader.read_metrics(req)

            assert res.coverage.available is True
            assert res.coverage.reason is None
            assert res.coverage.truncated is False
            assert res.failure is None
            assert res.accounting.requests_charged == 4
            assert [s.event_id for s in res.samples] == [ev_start, ev_subsec, ev_end]
            assert res.samples[0].timestamp == window_start
            assert res.samples[1].timestamp == window_start + timedelta(
                seconds=120, milliseconds=347
            )
            assert res.samples[1].status_code == "500"
            assert res.samples[1].outcome == "error"
            assert res.samples[2].timestamp == window_end
            assert client.is_closed is False

            # Read-only invariance: VictoriaMetrics series bytes for run_id are identical before & after
            probe_after = await client.post(
                f"{vm_url}/api/v1/export",
                data={
                    "match[]": probe_selector,
                    "start": (window_start - timedelta(seconds=5))
                    .isoformat()
                    .replace("+00:00", "Z"),
                    "end": (window_end + timedelta(seconds=5))
                    .isoformat()
                    .replace("+00:00", "Z"),
                },
            )
            assert probe_after.status_code == 200
            raw_after = b"\n".join(
                sorted(ln for ln in probe_after.content.splitlines() if ln.strip())
            )
            assert hashlib.sha256(raw_after).hexdigest() == digest_before
        finally:
            del_resp = await client.post(
                f"{vm_url}/api/v1/admin/tsdb/delete_series",
                data={"match[]": probe_selector},
            )
            assert del_resp.status_code == 204
            rem_resp = await client.post(
                f"{vm_url}/api/v1/export",
                data={
                    "match[]": probe_selector,
                    "start": (window_start - timedelta(seconds=5))
                    .isoformat()
                    .replace("+00:00", "Z"),
                    "end": (window_end + timedelta(seconds=5))
                    .isoformat()
                    .replace("+00:00", "Z"),
                },
            )
            assert rem_resp.status_code == 200
            assert not rem_resp.content.strip()


@pytest.mark.asyncio
async def test_live_opensearch_scoped_evidence_reader_roundtrip_and_read_only_invariance() -> (
    None
):
    """Task 5.4-L1 live OpenSearch scoping, normalization, redaction, fault-marker exclusion & read-only invariance."""
    from app.core.config import settings
    from app.rca.adapters import ScopedEvidenceReader, ScopedEvidenceReadRequest
    from app.rca.config import RCAProviderId, build_change_aware_rca_policy
    from app.rca.context import ServiceIdentityMapping
    from app.rca.models import MissingReason
    from app.simulator.topology.canonical import (
        build_canonical_topology,
        canonical_service_id,
    )
    from app.telemetry.persistence.search import (
        CONCRETE_INDEX_V1,
        EVIDENCE_ALIAS,
        OpenSearchPersistenceAdapter,
        check_opensearch_health,
    )
    from app.telemetry.schemas import EventType, TelemetryEvent
    from app.telemetry.transport.consumer import TelemetryEnvelope
    from app.telemetry.transport.serialization import TelemetryExecutionContext

    os_url = os.getenv("OPENSEARCH_URL", settings.OPENSEARCH_URL).rstrip("/")
    os_user = os.getenv("OPENSEARCH_USER", settings.OPENSEARCH_USER or "") or None
    os_pass = (
        os.getenv("OPENSEARCH_PASSWORD", settings.OPENSEARCH_PASSWORD or "") or None
    )
    auth = httpx.BasicAuth(os_user, os_pass) if os_user and os_pass else None

    read_dsls: list[dict] = []
    read_auth_present: list[bool] = []

    async def capture_read(request: httpx.Request) -> None:
        read_dsls.append(json.loads(request.content))
        read_auth_present.append("Authorization" in request.headers)

    async with (
        httpx.AsyncClient(timeout=10.0, auth=auth) as client,
        httpx.AsyncClient(
            timeout=10.0, event_hooks={"request": [capture_read]}
        ) as read_client,
    ):
        healthy, _ = await check_opensearch_health(
            base_url=os_url,
            user=os_user,
            password=os_pass,
            client=client,
        )
        if not healthy:
            pytest.skip("Live OpenSearch not reachable for Task 5.4-L1 test")

        persister = OpenSearchPersistenceAdapter(
            base_url=os_url,
            user=os_user,
            password=os_pass,
            client=client,
        )
        await persister.bootstrap()

        tenant_a = uuid4()
        tenant_b = uuid4()
        run_id = uuid4()
        window_start = datetime(2026, 6, 2, 12, 0, 0, tzinfo=timezone.utc)
        last_seen = window_start + timedelta(seconds=300)
        window_end = last_seen + timedelta(seconds=60)

        ev_err = uuid4()
        ev_redacted = uuid4()
        ev_foreign_tenant = uuid4()
        ev_out_of_scope_svc = uuid4()
        ev_after_window = uuid4()
        ev_before_window = uuid4()
        ev_deploy = uuid4()
        ev_fault_marker = uuid4()

        def _env(
            *,
            ev_id: object,
            tenant: object,
            service: str,
            event_type: EventType,
            severity: EventSeverity,
            ts: datetime,
            payload: dict[str, object],
        ) -> TelemetryEnvelope:
            return TelemetryEnvelope(
                event=TelemetryEvent(
                    schema_version="1.0",
                    event_id=ev_id,  # type: ignore[arg-type]
                    event_time=ts,
                    tenant_id=tenant,  # type: ignore[arg-type]
                    environment="production",
                    service=service,
                    event_type=event_type,
                    severity=severity,
                    trace_id="trace-l1-live",
                    payload=payload,
                ),
                context=TelemetryExecutionContext(
                    run_id=run_id,
                    scenario_id="bad-deployment-config",
                    scenario_version="1.0",
                    reproducibility_key="rep-l1-integration",
                    seed=88,
                ),
                topic="aegis.telemetry.events",
                partition=0,
                offset=0,
                kafka_timestamp_ms=int(ts.timestamp() * 1000),
                headers={},
            )

        envelopes = [
            _env(
                ev_id=ev_err,
                tenant=tenant_a,
                service="order-service",
                event_type=EventType.LOG,
                severity=EventSeverity.ERROR,
                ts=window_start,
                payload={
                    "message": "Upstream order handler returned 500",
                    "status_code": 500,
                    "outcome": "error",
                },
            ),
            _env(
                ev_id=ev_redacted,
                tenant=tenant_a,
                service="payment-service",
                event_type=EventType.LOG,
                severity=EventSeverity.ERROR,
                ts=window_end,
                payload={"message": "Failed auth with password=LiveSecret99"},
            ),
            _env(
                ev_id=ev_foreign_tenant,
                tenant=tenant_b,
                service="order-service",
                event_type=EventType.LOG,
                severity=EventSeverity.ERROR,
                ts=window_start + timedelta(seconds=120),
                payload={"status_code": 500, "outcome": "error"},
            ),
            _env(
                ev_id=ev_out_of_scope_svc,
                tenant=tenant_a,
                service="api-gateway",
                event_type=EventType.LOG,
                severity=EventSeverity.ERROR,
                ts=window_start + timedelta(seconds=120),
                payload={"status_code": 500, "outcome": "error"},
            ),
            _env(
                ev_id=ev_after_window,
                tenant=tenant_a,
                service="order-service",
                event_type=EventType.LOG,
                severity=EventSeverity.ERROR,
                ts=window_end + timedelta(seconds=5),
                payload={"status_code": 500, "outcome": "error"},
            ),
            _env(
                ev_id=ev_before_window,
                tenant=tenant_a,
                service="order-service",
                event_type=EventType.LOG,
                severity=EventSeverity.ERROR,
                ts=window_start - timedelta(milliseconds=1),
                payload={"status_code": 500, "outcome": "error"},
            ),
            _env(
                ev_id=ev_deploy,
                tenant=tenant_a,
                service="order-service",
                event_type=EventType.SYSTEM,
                severity=EventSeverity.INFO,
                ts=window_start + timedelta(seconds=90),
                payload={
                    "marker": "deployment_changed",
                    "change_type": "configuration",
                    "deployment_version": "order-cfg-v2",
                },
            ),
            _env(
                ev_id=ev_fault_marker,
                tenant=tenant_a,
                service="order-service",
                event_type=EventType.SYSTEM,
                severity=EventSeverity.WARNING,
                ts=window_start + timedelta(seconds=95),
                payload={
                    "marker": "fault_injected",
                    "fault_id": "live-fault-1",
                    "fault_type": "error",
                },
            ),
        ]

        try:
            for env in envelopes:
                await persister.persist(env)

            refresh_resp = await client.post(f"{os_url}/{CONCRETE_INDEX_V1}/_refresh")
            assert refresh_resp.status_code == 200

            probe_dsl = {
                "size": 100,
                "sort": [
                    {"event_time": {"order": "asc"}},
                    {"event_id": {"order": "asc"}},
                ],
                "query": {"term": {"run_id": str(run_id)}},
            }
            before_resp = await client.post(
                f"{os_url}/{EVIDENCE_ALIAS}/_search", json=probe_dsl
            )
            assert before_resp.status_code == 200
            before_hits = before_resp.json()["hits"]["hits"]
            assert len(before_hits) == len(envelopes)
            digest_before = hashlib.sha256(
                json.dumps(
                    [(h["_id"], h["_source"]) for h in before_hits],
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()

            topo = build_canonical_topology()
            mappings = tuple(
                ServiceIdentityMapping(
                    service_name=n.name,
                    service_id=n.service_id,
                    service_type=n.service_type,
                )
                for n in topo.services
            )

            reader = ScopedEvidenceReader(
                base_url=os_url,
                user=os_user,
                password=os_pass,
                index_alias=EVIDENCE_ALIAS,
                client=read_client,
            )

            # 1. Scoped logs read
            req_logs = ScopedEvidenceReadRequest(
                provider=RCAProviderId.OPENSEARCH_LOGS,
                tenant_id=tenant_a,
                environment="production",
                eligible_service_names=("order-service", "payment-service"),
                service_name_to_id=mappings,
                window_start=window_start,
                effective_window_end=window_end,
                reference_last_seen_at=last_seen,
                policy=build_baseline_rca_policy(),
            )
            res_logs = await reader.read_evidence(req_logs)
            assert res_logs.enabled is True
            assert res_logs.coverage is not None and res_logs.coverage.available is True
            assert [lg.event_id for lg in res_logs.projected_logs] == [
                ev_err,
                ev_redacted,
            ]
            assert len(res_logs.evidence) == 2
            assert "LiveSecret99" not in res_logs.model_dump_json()
            by_svc = {e.service_id: e for e in res_logs.evidence}
            assert (
                by_svc[canonical_service_id("order-service")].category
                == "log.application_error"
            )
            assert by_svc[canonical_service_id("payment-service")].redacted is True
            assert (
                by_svc[canonical_service_id("payment-service")].missing_reason
                == MissingReason.REDACTED
            )

            # 2. Disabled optional changes under baseline policy (0 calls, coverage omitted)
            req_chg_disabled = ScopedEvidenceReadRequest(
                provider=RCAProviderId.OPENSEARCH_CHANGES,
                tenant_id=tenant_a,
                environment="production",
                eligible_service_names=("order-service", "payment-service"),
                service_name_to_id=mappings,
                window_start=window_start,
                effective_window_end=window_end,
                reference_last_seen_at=last_seen,
                policy=build_baseline_rca_policy(),
            )
            res_chg_disabled = await reader.read_evidence(req_chg_disabled)
            assert res_chg_disabled.enabled is False
            assert res_chg_disabled.coverage is None
            assert res_chg_disabled.accounting.requests_dispatched == 0

            # 3. Enabled optional changes under change-aware policy (admits deployment_changed, excludes fault_injected)
            req_chg_enabled = ScopedEvidenceReadRequest(
                provider=RCAProviderId.OPENSEARCH_CHANGES,
                tenant_id=tenant_a,
                environment="production",
                eligible_service_names=("order-service", "payment-service"),
                service_name_to_id=mappings,
                window_start=window_start,
                effective_window_end=window_end,
                reference_last_seen_at=last_seen,
                policy=build_change_aware_rca_policy(),
            )
            res_chg_enabled = await reader.read_evidence(req_chg_enabled)
            assert res_chg_enabled.enabled is True
            assert (
                res_chg_enabled.coverage is not None
                and res_chg_enabled.coverage.available is True
            )
            assert [ch.event_id for ch in res_chg_enabled.projected_changes] == [
                ev_deploy
            ]
            assert len(res_chg_enabled.evidence) == 1
            assert res_chg_enabled.evidence[0].category == "change.deployment_config"
            assert res_chg_enabled.evidence[0].source_record_id == f"oschg:{ev_deploy}"
            assert "fault_injected" not in res_chg_enabled.model_dump_json()
            assert read_client.is_closed is False
            assert read_client.auth is None
            assert res_logs.projected_logs[0].event_time == window_start
            assert res_logs.projected_logs[-1].event_time == window_end

            # Force the live backend to produce two native search_after pages.
            page_policy = build_baseline_rca_policy()
            page_policy = page_policy.model_copy(
                update={
                    "query_budget": page_policy.query_budget.model_copy(
                        update={"max_rows_per_request": 1}
                    )
                }
            )
            page_request = req_logs.model_copy(update={"policy": page_policy})
            page_start = len(read_dsls)
            paged = await reader.read_evidence(page_request)
            assert paged.failure is None
            assert [log.event_id for log in paged.projected_logs] == [
                ev_err,
                ev_redacted,
            ]
            assert paged.accounting.requests_dispatched == 2
            assert paged.coverage is not None and paged.coverage.truncated
            pages = read_dsls[page_start:]
            assert len(pages) == 2 and "search_after" not in pages[0]
            epoch_ms = (
                window_start - datetime(1970, 1, 1, tzinfo=timezone.utc)
            ) // timedelta(milliseconds=1)
            assert pages[1]["search_after"] == [epoch_ms, str(ev_err)]
            assert (
                all(read_auth_present)
                if auth is not None
                else not any(read_auth_present)
            )
            await reader.close()
            assert not read_client.is_closed

            # Read-only invariance: OpenSearch documents for run_id unchanged before & after
            after_resp = await client.post(
                f"{os_url}/{EVIDENCE_ALIAS}/_search", json=probe_dsl
            )
            assert after_resp.status_code == 200
            after_hits = after_resp.json()["hits"]["hits"]
            digest_after = hashlib.sha256(
                json.dumps(
                    [(h["_id"], h["_source"]) for h in after_hits],
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            assert digest_after == digest_before

        finally:
            for env in envelopes:
                response = await client.delete(
                    f"{os_url}/{CONCRETE_INDEX_V1}/_doc/{run_id}:{env.event.event_id}"
                )
                assert response.status_code in (200, 404)
            refresh = await client.post(f"{os_url}/{CONCRETE_INDEX_V1}/_refresh")
            assert refresh.status_code == 200
            remaining = await client.post(
                f"{os_url}/{EVIDENCE_ALIAS}/_search",
                json={"size": 0, "query": {"term": {"run_id": str(run_id)}}},
            )
            assert remaining.status_code == 200
            assert remaining.json()["hits"]["total"]["value"] == 0


# ============================================================================
# TASK 5.4-V1 — REAL-ADAPTER INTEGRATION AND FAILURE VERIFICATION SUITE
# ============================================================================

from collections.abc import Awaitable, Callable  # noqa: E402
from dataclasses import dataclass, field  # noqa: E402
import socket  # noqa: E402
import time  # noqa: E402
from typing import Any  # noqa: E402
from urllib.parse import parse_qs  # noqa: E402
from uuid import UUID  # noqa: E402

from neo4j import AsyncGraphDatabase  # noqa: E402

from app.core.config import settings as _v1_settings  # noqa: E402
from app.correlation.topology import (  # noqa: E402
    DirectedTopologyEdge,
    TopologyServiceNode,
    TopologySnapshot,
    TopologyVersion,
)
from app.rca.adapters import (  # noqa: E402
    WATERMARK_HEADER_NAME,
    ScopedEvidenceReader,
    ScopedMetricReader,
)
from app.rca.config import (  # noqa: E402
    RCAPolicyConfig,
    RCAProviderId,
    build_ablation_rca_policies,
    build_change_aware_rca_policy,
)
from app.rca.context import (  # noqa: E402
    RCAContextAssemblyError,
    RCAContextAssemblyRequest,
    RCAContextAssemblyResult,
    RCAContextLimitError,
    RCAContextProviders,
    assemble_rca_context,
    deserialize_context_assembly_result,
    restore_rca_context_snapshot,
    serialize_context_assembly_result,
)
from app.rca.models import (  # noqa: E402
    MAX_INPUT_BYTES,
    FailureCode,
    MissingReason,
    RCAContextSnapshot,
)
from app.rca.serialization import (  # noqa: E402
    deserialize_rca_contract,
    serialize_rca_contract,
)
from app.simulator.interfaces import DependencyType, ServiceType  # noqa: E402
from app.telemetry.persistence.search import (  # noqa: E402
    CONCRETE_INDEX_V1 as _V1_OS_INDEX,
    EVIDENCE_ALIAS as _V1_OS_ALIAS,
    OpenSearchPersistenceAdapter as _V1_OS_PERSISTER,
)
from app.telemetry.schemas import EventType as _V1EventType  # noqa: E402

_V1_APPROVED_NEO4J_VERSION = "5.26.30"
_V1_APPROVED_VM_SHORT_VERSION = "v1.99.0"
_V1_APPROVED_OS_VERSION = "2.13.0"
_V1_CODE_REV = "64d13b70bef2eaa73edebb1dd3fac129da48f1c0"


def _v1_vm_url() -> str:
    return os.getenv("VICTORIAMETRICS_URL", _v1_settings.VICTORIAMETRICS_URL).rstrip(
        "/"
    )


def _v1_os_config() -> tuple[str, str | None, str | None, httpx.BasicAuth | None]:
    os_url = os.getenv("OPENSEARCH_URL", _v1_settings.OPENSEARCH_URL).rstrip("/")
    os_user = os.getenv("OPENSEARCH_USER", _v1_settings.OPENSEARCH_USER or "") or None
    os_pass = (
        os.getenv("OPENSEARCH_PASSWORD", _v1_settings.OPENSEARCH_PASSWORD or "") or None
    )
    auth = httpx.BasicAuth(os_user, os_pass) if os_user and os_pass else None
    return os_url, os_user, os_pass, auth


def _v1_neo4j_params() -> tuple[str, str, str, str]:
    return (
        os.getenv("NEO4J_URI", "bolt://localhost:7687"),
        os.getenv("NEO4J_USER", "neo4j"),
        os.getenv("NEO4J_PASSWORD", "change-this-development-password"),
        os.getenv("NEO4J_DATABASE", "neo4j"),
    )


def _v1_iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _v1_epoch_ms(dt: datetime) -> int:
    return (
        dt.astimezone(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    ) // (timedelta(milliseconds=1))


def _v1_unused_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def _require_approved_live_services(
    admin_client: httpx.AsyncClient,
) -> dict[str, str]:
    """Fail loudly (never skip) unless real Neo4j, VictoriaMetrics & OpenSearch match approved versions."""
    vm_url = _v1_vm_url()
    os_url, os_user, os_pass, _ = _v1_os_config()
    neo4j_uri, neo4j_user, neo4j_pass, neo4j_db = _v1_neo4j_params()

    try:
        vm_h = await admin_client.get(f"{vm_url}/health")
        assert vm_h.status_code == 200
        vm_m = await admin_client.get(f"{vm_url}/metrics")
        assert vm_m.status_code == 200
        vm_ver_lines = [
            ln for ln in vm_m.text.splitlines() if ln.startswith("vm_app_version")
        ]
        assert any(
            f'short_version="{_V1_APPROVED_VM_SHORT_VERSION}"' in ln
            for ln in vm_ver_lines
        ), f"Unexpected VictoriaMetrics version: {vm_ver_lines}"
    except Exception as exc:
        pytest.fail(
            f"Live VictoriaMetrics {_V1_APPROVED_VM_SHORT_VERSION} unreachable or mismatched: {exc}"
        )

    try:
        os_root = (await admin_client.get(f"{os_url}/")).json()
        os_ver = str(os_root.get("version", {}).get("number", ""))
        os_dist = str(os_root.get("version", {}).get("distribution", ""))
        assert (
            os_ver == _V1_APPROVED_OS_VERSION and os_dist == "opensearch"
        ), f"Unexpected OpenSearch version/distribution: {os_ver}/{os_dist}"
        os_health = (await admin_client.get(f"{os_url}/_cluster/health")).json()
        assert os_health.get("status") in ("green", "yellow")
        persister = _V1_OS_PERSISTER(
            base_url=os_url, user=os_user, password=os_pass, client=admin_client
        )
        await persister.bootstrap()
    except Exception as exc:
        pytest.fail(
            f"Live OpenSearch {_V1_APPROVED_OS_VERSION} unreachable or mismatched: {exc}"
        )

    driver = AsyncGraphDatabase.driver(neo4j_uri, auth=(neo4j_user, neo4j_pass))
    try:
        async with driver.session(database=neo4j_db) as session:
            comp = await (
                await session.run(
                    "CALL dbms.components() YIELD name, versions, edition "
                    "RETURN name, versions, edition"
                )
            ).data()
        assert (
            comp and _V1_APPROVED_NEO4J_VERSION in comp[0]["versions"]
        ), f"Unexpected Neo4j version: {comp}"
    except Exception as exc:
        pytest.fail(
            f"Live Neo4j {_V1_APPROVED_NEO4J_VERSION} unreachable or mismatched: {exc}"
        )
    finally:
        await driver.close()

    return {
        "neo4j": _V1_APPROVED_NEO4J_VERSION,
        "victoriametrics": _V1_APPROVED_VM_SHORT_VERSION,
        "opensearch": _V1_APPROVED_OS_VERSION,
    }


@dataclass
class _ReadOnlyHttpSpy:
    """Fails immediately if Task 5.4 ever issues a write/admin HTTP request."""

    records: list[dict[str, Any]] = field(default_factory=list)

    async def on_request(self, request: httpx.Request) -> None:
        path = request.url.path
        forbidden_fragments = (
            "/api/v1/import",
            "/api/v1/admin",
            "/_doc",
            "/_bulk",
            "/_delete",
            "/_update",
            "/_aliases",
            "/_refresh",
            "/_index_template",
        )
        if request.method != "POST":
            raise AssertionError(
                f"Read-only spy rejected non-POST method {request.method} on {path}"
            )
        if any(frag in path for frag in forbidden_fragments):
            raise AssertionError(f"Read-only spy rejected write endpoint {path}")
        if not (path.endswith("/api/v1/export") or path.endswith("/_search")):
            raise AssertionError(f"Read-only spy rejected unexpected path {path}")
        body = request.content
        self.records.append(
            {
                "method": request.method,
                "url": str(request.url),
                "path": path,
                "body": body,
            }
        )

    def clear(self) -> None:
        self.records.clear()


@dataclass
class _LiveCleanupLedger:
    """Tracks and cleans all disposable Neo4j, VictoriaMetrics & OpenSearch fixtures."""

    vm_url: str
    os_url: str
    vm_run_windows: list[tuple[UUID, datetime, datetime]] = field(default_factory=list)
    os_run_ids: list[UUID] = field(default_factory=list)
    neo4j_topology_ids: list[UUID] = field(default_factory=list)

    def track_vm(self, run_id: UUID, start: datetime, end: datetime) -> None:
        self.vm_run_windows.append((run_id, start, end))

    def track_os(self, run_id: UUID) -> None:
        self.os_run_ids.append(run_id)

    def track_neo4j(self, topology_id: UUID) -> None:
        self.neo4j_topology_ids.append(topology_id)

    async def cleanup_and_verify(
        self, admin_client: httpx.AsyncClient
    ) -> dict[str, int]:
        vm_cleaned = 0
        os_cleaned = 0
        neo4j_cleaned = 0

        for run_id, start, end in self.vm_run_windows:
            selector = f'{{run_id="{run_id}"}}'
            resp = await admin_client.post(
                f"{self.vm_url}/api/v1/admin/tsdb/delete_series",
                data={"match[]": selector},
            )
            assert resp.status_code == 204
            check = await admin_client.post(
                f"{self.vm_url}/api/v1/export",
                data={
                    "match[]": selector,
                    "start": _v1_iso_z(start - timedelta(seconds=10)),
                    "end": _v1_iso_z(end + timedelta(seconds=10)),
                },
            )
            assert check.status_code == 200
            assert (
                not check.content.strip()
            ), f"Disposable VictoriaMetrics run_id {run_id} not cleaned"
            vm_cleaned += 1

        for run_id in self.os_run_ids:
            del_resp = await admin_client.post(
                f"{self.os_url}/{_V1_OS_INDEX}/_delete_by_query?refresh=true&conflicts=proceed",
                json={"query": {"term": {"run_id": str(run_id)}}},
            )
            assert del_resp.status_code == 200
            rem = await admin_client.post(
                f"{self.os_url}/{_V1_OS_ALIAS}/_search",
                json={"size": 0, "query": {"term": {"run_id": str(run_id)}}},
            )
            assert rem.status_code == 200
            assert (
                rem.json()["hits"]["total"]["value"] == 0
            ), f"Disposable OpenSearch run_id {run_id} not cleaned"
            os_cleaned += 1

        if self.neo4j_topology_ids:
            uri, user, pwd, db = _v1_neo4j_params()
            driver = AsyncGraphDatabase.driver(uri, auth=(user, pwd))
            try:
                async with driver.session(database=db) as session:
                    for tid in self.neo4j_topology_ids:
                        await session.run(
                            "MATCH (n:Service {topology_id: $tid}) DETACH DELETE n",
                            {"tid": str(tid)},
                        )
                        rem_nodes = await (
                            await session.run(
                                "MATCH (n {topology_id: $tid}) RETURN count(n) AS c",
                                {"tid": str(tid)},
                            )
                        ).single()
                        rem_rels = await (
                            await session.run(
                                "MATCH ()-[r {topology_id: $tid}]->() RETURN count(r) AS c",
                                {"tid": str(tid)},
                            )
                        ).single()
                        assert rem_nodes is not None and int(rem_nodes["c"]) == 0
                        assert rem_rels is not None and int(rem_rels["c"]) == 0
                        neo4j_cleaned += 1
            finally:
                await driver.close()

        self.vm_run_windows.clear()
        self.os_run_ids.clear()
        self.neo4j_topology_ids.clear()
        return {
            "vm_runs_cleaned": vm_cleaned,
            "os_runs_cleaned": os_cleaned,
            "neo4j_topologies_cleaned": neo4j_cleaned,
        }


async def _v1_seed_vm_bulk(
    admin_client: httpx.AsyncClient,
    *,
    vm_url: str,
    run_id: UUID,
    rows: list[dict[str, Any]],
    window_start: datetime,
    window_end: datetime,
) -> str:
    """Import disposable rows, flush test storage, then require exact visibility."""
    ndjson_lines = [json.dumps(r, separators=(",", ":")) for r in rows]
    resp = await admin_client.post(
        f"{vm_url}/api/v1/import",
        content=("\n".join(ndjson_lines) + "\n").encode("utf-8"),
        headers={"Content-Type": "application/x-ndjson"},
    )
    assert resp.status_code == 204
    # Import acceptance does not make buffered samples immediately searchable.
    # This administrative barrier belongs only to fixture setup, not RCA readers.
    flushed = await admin_client.post(f"{vm_url}/internal/force_flush")
    assert (
        flushed.status_code == 200
    ), f"VictoriaMetrics fixture flush failed: HTTP {flushed.status_code}"
    selector = f'{{run_id="{run_id}"}}'
    raw_sorted = b""
    observed_count = 0
    for _ in range(40):
        probe = await admin_client.post(
            f"{vm_url}/api/v1/export",
            data={
                "match[]": selector,
                "start": _v1_iso_z(window_start - timedelta(seconds=10)),
                "end": _v1_iso_z(window_end + timedelta(seconds=10)),
            },
        )
        assert probe.status_code == 200
        lines = [ln for ln in probe.content.splitlines() if ln.strip()]
        observed_count = len(lines)
        if len(lines) == len(rows):
            raw_sorted = b"\n".join(sorted(lines))
            break
        await asyncio.sleep(0.25)
    assert raw_sorted, (
        f"Expected {len(rows)} seeded VM series for run_id={run_id} to become visible; "
        f"last_export_rows={observed_count} after 40 attempts"
    )
    return hashlib.sha256(raw_sorted).hexdigest()


async def _v1_hash_vm_run(
    admin_client: httpx.AsyncClient,
    *,
    vm_url: str,
    run_id: UUID,
    window_start: datetime,
    window_end: datetime,
) -> str:
    probe = await admin_client.post(
        f"{vm_url}/api/v1/export",
        data={
            "match[]": f'{{run_id="{run_id}"}}',
            "start": _v1_iso_z(window_start - timedelta(seconds=10)),
            "end": _v1_iso_z(window_end + timedelta(seconds=10)),
        },
    )
    assert probe.status_code == 200
    raw = b"\n".join(sorted(ln for ln in probe.content.splitlines() if ln.strip()))
    return hashlib.sha256(raw).hexdigest()


def _v1_vm_row(
    *,
    metric_name: str,
    service: str,
    tenant_id: UUID,
    environment: str,
    run_id: UUID,
    event_id: UUID,
    ts: datetime,
    value: float,
    seed: int = 77,
    scenario_id: str = "cpu-saturation",
    status_code: str | None = None,
    outcome: str | None = None,
) -> dict[str, Any]:
    labels: dict[str, str] = {
        "__name__": metric_name,
        "service": service,
        "tenant_id": str(tenant_id),
        "environment": environment,
        "run_id": str(run_id),
        "scenario_id": scenario_id,
        "seed": str(seed),
        "event_id": str(event_id),
    }
    if status_code is not None:
        labels["status_code"] = status_code
    if outcome is not None:
        labels["outcome"] = outcome
    return {
        "metric": labels,
        "values": [value],
        "timestamps": [_v1_epoch_ms(ts)],
    }


def _v1_os_doc(
    *,
    event_id: UUID,
    tenant_id: UUID,
    environment: str,
    service: str,
    event_type: _V1EventType,
    severity: EventSeverity,
    ts: datetime,
    run_id: UUID,
    payload: dict[str, Any],
    ingested_at: datetime | None = None,
    seed: int = 88,
    scenario_id: str = "bad-deployment-config",
) -> tuple[str, dict[str, Any]]:
    doc_id = f"{run_id}:{event_id}"
    doc: dict[str, Any] = {
        "schema_version": "1.0",
        "event_id": str(event_id),
        "event_time": _v1_iso_z(ts),
        "tenant_id": str(tenant_id),
        "environment": environment,
        "service": service,
        "event_type": event_type.value,
        "severity": severity.value,
        "trace_id": "trace-v1-live",
        "payload": payload,
        "run_id": str(run_id),
        "scenario_id": scenario_id,
        "scenario_version": "1.0",
        "reproducibility_key": "rep-v1-live",
        "seed": str(seed),
        "ingested_at": _v1_iso_z(ingested_at or ts),
    }
    return doc_id, doc


async def _v1_seed_os_bulk(
    admin_client: httpx.AsyncClient,
    *,
    os_url: str,
    run_id: UUID,
    docs: list[tuple[str, dict[str, Any]]],
) -> str:
    """Bulk-index OpenSearch docs into aegis-evidence-v1, refresh, and return SHA-256."""
    lines: list[str] = []
    for doc_id, body in docs:
        lines.append(json.dumps({"index": {"_index": _V1_OS_INDEX, "_id": doc_id}}))
        lines.append(json.dumps(body, separators=(",", ":")))
    resp = await admin_client.post(
        f"{os_url}/_bulk?refresh=true",
        content=("\n".join(lines) + "\n").encode("utf-8"),
        headers={"Content-Type": "application/x-ndjson"},
    )
    assert resp.status_code == 200
    assert resp.json().get("errors") is False
    return await _v1_hash_os_run(admin_client, os_url=os_url, run_id=run_id)


async def _v1_hash_os_run(
    admin_client: httpx.AsyncClient, *, os_url: str, run_id: UUID
) -> str:
    probe = await admin_client.post(
        f"{os_url}/{_V1_OS_ALIAS}/_search",
        json={
            "size": 2000,
            "sort": [
                {"event_time": {"order": "asc"}},
                {"event_id": {"order": "asc"}},
            ],
            "query": {"term": {"run_id": str(run_id)}},
        },
    )
    assert probe.status_code == 200
    hits = probe.json()["hits"]["hits"]
    return hashlib.sha256(
        json.dumps(
            [(h["_id"], h["_source"]) for h in hits],
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


async def _v1_seed_neo4j_topology(snapshot: TopologySnapshot) -> None:
    uri, user, pwd, db = _v1_neo4j_params()
    tid = str(snapshot.version.topology_id)
    tver = snapshot.version.topology_version
    driver = AsyncGraphDatabase.driver(uri, auth=(user, pwd))
    try:
        async with driver.session(database=db) as session:
            for node in snapshot.nodes:
                await session.run(
                    "CREATE (s:Service {"
                    "service_id: $sid, name: $name, service_type: $stype, "
                    "topology_id: $tid, topology_version: $tver"
                    "})",
                    {
                        "sid": str(node.service_id),
                        "name": node.name,
                        "stype": node.service_type.value,
                        "tid": tid,
                        "tver": tver,
                    },
                )
            for edge in snapshot.edges:
                await session.run(
                    "MATCH (u:Service {service_id: $u, topology_id: $tid, topology_version: $tver}), "
                    "(d:Service {service_id: $d, topology_id: $tid, topology_version: $tver}) "
                    "CREATE (u)-[:DEPENDS_ON {dependency_type: $dtype, topology_id: $tid, topology_version: $tver}]->(d)",
                    {
                        "u": str(edge.upstream_service_id),
                        "d": str(edge.downstream_service_id),
                        "dtype": edge.dependency_type.value,
                        "tid": tid,
                        "tver": tver,
                    },
                )
    finally:
        await driver.close()


def _v1_build_assembly_request(
    *,
    snapshot: TopologySnapshot,
    tenant_id: UUID,
    environment: str,
    started_at: datetime,
    last_seen_at: datetime,
    captured_at: datetime,
    policy: RCAPolicyConfig,
    primary_service: str = "order-service",
    affected_services: tuple[str, ...] = ("order-service",),
    observation_cutoff: datetime | None = None,
    provider_watermarks: tuple[tuple[RCAProviderId, datetime | None], ...] = (),
    incident_id: UUID | None = None,
    provider_label: str = "canonical",
) -> tuple[RCAContextAssemblyRequest, IncidentAggregate, bytes]:
    topo_ref = TopologySnapshotReference(
        topology_id=snapshot.version.topology_id,
        topology_version=snapshot.version.topology_version,
        snapshot_fingerprint=snapshot.snapshot_fingerprint,
        captured_at=captured_at,
        provider=provider_label,
    )
    inc_id = incident_id or uuid4()
    incident = IncidentAggregate.create(
        incident_id=inc_id,
        incident_number="INC-2026-5401",
        tenant_id=tenant_id,
        environment=environment,
        revision=1,
        status=IncidentStatus.OPEN,
        correlation_state=CorrelationWindowState.FINALIZED,
        severity=EventSeverity.ERROR,
        severity_policy_version="max-member-severity/v1",
        primary_service=primary_service,
        affected_services=affected_services,
        signal_references=(
            IncidentSignalReference(
                signal_id=uuid4(),
                semantic_fingerprint="2" * 64,
                tenant_id=tenant_id,
                environment=environment,
                service=primary_service,
                event_time=started_at,
                severity=EventSeverity.ERROR,
                anomaly_score=0.92,
            ),
        ),
        correlation_evidence=(),
        started_at=started_at,
        last_seen_at=last_seen_at,
        created_at=started_at,
        updated_at=last_seen_at,
        topology_snapshot=topo_ref,
    )
    blast_policy = BlastRadiusPolicy()
    handoff = build_phase5_handoff(
        incident=incident,
        snapshot=snapshot,
        expected_topology=topo_ref,
        policy=blast_policy,
        as_of=max(last_seen_at, captured_at),
    )
    raw_handoff = serialize_phase5_handoff(handoff)
    req = RCAContextAssemblyRequest(
        raw_handoff=raw_handoff,
        expected_tenant_id=tenant_id,
        expected_environment=environment,
        expected_incident_id=incident.incident_id,
        expected_revision=incident.revision,
        expected_revision_fingerprint=incident.revision_fingerprint,
        expected_handoff_fingerprint=handoff.handoff_fingerprint,
        expected_topology=topo_ref,
        expected_blast_policy=blast_policy,
        execution=ExecutionPins(
            policy_version=policy.policy_version,
            policy_fingerprint=compute_policy_fingerprint(policy),
            algorithm_version="rca-baseline/1.0",
            executed_source_bundle_sha256="b" * 64,
            code_revision=_V1_CODE_REV,
        ),
        policy=policy,
        observation_cutoff=observation_cutoff,
        provider_watermarks=provider_watermarks,
    )
    return req, incident, raw_handoff


def _assert_v1_bounds_and_roundtrip(
    result: RCAContextAssemblyResult, policy: RCAPolicyConfig
) -> bytes:
    """Assert measured request/byte/deadline bounds and exact canonical round-trips."""
    assert (
        result.total_requests_charged <= policy.query_budget.max_total_provider_requests
    )
    reg = {p.provider: p for p in policy.providers}
    for diag in result.diagnostics:
        cfg = reg[diag.provider]
        assert diag.requests_charged <= cfg.max_requests
        assert diag.requests_dispatched <= diag.requests_charged
        if not cfg.enabled:
            assert diag.requests_charged == 0
            assert diag.response_bytes == 0
    assert result.elapsed_assembly_ns < int(
        policy.query_budget.run_deadline_seconds * 1_000_000_000
    )

    ctx_bytes = serialize_rca_contract(result.context)
    assert len(ctx_bytes) <= policy.limits.max_context_bytes
    restored_ctx = deserialize_rca_contract(ctx_bytes, RCAContextSnapshot)
    assert restored_ctx == result.context

    wrapper_bytes = serialize_context_assembly_result(result)
    assert deserialize_context_assembly_result(wrapper_bytes) == result

    pinned_restored = restore_rca_context_snapshot(
        ctx_bytes,
        expected_source=result.context.source,
        expected_context_fingerprint=result.context.context_fingerprint,
    )
    assert pinned_restored == result.context
    return ctx_bytes


class _LocalAsyncHttpProxy:
    """Minimal localhost TCP/HTTP proxy forwarding to real VM/OpenSearch for wire controls."""

    def __init__(
        self,
        handler: Callable[
            [str, str, dict[str, str], bytes, asyncio.StreamWriter], Awaitable[None]
        ],
    ) -> None:
        self._handler = handler
        self._server: asyncio.AbstractServer | None = None
        self._active_tasks: set[asyncio.Task[Any]] = set()
        self.port: int = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def __aenter__(self) -> _LocalAsyncHttpProxy:
        self._server = await asyncio.start_server(self._serve_client, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return self

    async def __aexit__(self, *args: object) -> None:
        if self._server is not None:
            self._server.close()
            for task in list(self._active_tasks):
                task.cancel()
            if self._active_tasks:
                await asyncio.gather(*list(self._active_tasks), return_exceptions=True)
            await self._server.wait_closed()

    async def _serve_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        current = asyncio.current_task()
        if current is not None:
            self._active_tasks.add(current)
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            lines = raw_head.decode("iso-8859-1").split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            body = b""
            if "content-length" in headers:
                body = await reader.readexactly(int(headers["content-length"]))
            elif headers.get("transfer-encoding", "").lower() == "chunked":
                chunks: list[bytes] = []
                while True:
                    size_line = await reader.readuntil(b"\r\n")
                    size = int(size_line.strip().split(b";")[0], 16)
                    if size == 0:
                        await reader.readuntil(b"\r\n")
                        break
                    chunks.append(await reader.readexactly(size))
                    await reader.readexactly(2)
                body = b"".join(chunks)
            await self._handler(method, path, headers, body, writer)
        except (
            asyncio.CancelledError,
            asyncio.IncompleteReadError,
            ConnectionResetError,
            BrokenPipeError,
        ):
            pass
        finally:
            if current is not None:
                self._active_tasks.discard(current)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


@pytest.mark.asyncio
async def test_v1_01_live_approved_versions_and_three_view_graph_equivalence() -> None:
    """Task 5.4-V1: Approved live versions, 3-view graph equivalence, EXTERNAL skip & read-only invariance."""
    vm_url = _v1_vm_url()
    os_url, os_user, os_pass, auth = _v1_os_config()
    spy = _ReadOnlyHttpSpy()
    ledger = _LiveCleanupLedger(vm_url=vm_url, os_url=os_url)

    async with (
        httpx.AsyncClient(timeout=20.0, auth=auth) as admin_client,
        httpx.AsyncClient(
            timeout=20.0, event_hooks={"request": [spy.on_request]}
        ) as read_client,
    ):
        versions = await _require_approved_live_services(admin_client)
        assert versions == {
            "neo4j": _V1_APPROVED_NEO4J_VERSION,
            "victoriametrics": _V1_APPROVED_VM_SHORT_VERSION,
            "opensearch": _V1_APPROVED_OS_VERSION,
        }

        canonical = CanonicalTopologyProvider()
        neo4j = _neo4j_provider()
        try:
            snap_canonical = await canonical.get_snapshot()
            snap_neo4j_before = await neo4j.get_snapshot()
            neo4j_bytes_before = serialize_topology_snapshot(snap_neo4j_before)
            assert serialize_topology_snapshot(snap_canonical) == neo4j_bytes_before

            tenant_id = uuid4()
            run_id = uuid4()
            started = datetime(2026, 7, 1, 10, 5, 0, tzinfo=timezone.utc)
            last_seen = started + timedelta(seconds=60)
            window_start = started - timedelta(seconds=300)
            window_end = last_seen + timedelta(seconds=60)

            vm_rows = [
                _v1_vm_row(
                    metric_name="simulated_cpu_utilization_pct",
                    service="order-service",
                    tenant_id=tenant_id,
                    environment="production",
                    run_id=run_id,
                    event_id=uuid4(),
                    ts=started + timedelta(seconds=5),
                    value=94.2,
                ),
                _v1_vm_row(
                    metric_name="simulated_effective_latency_ms",
                    service="payment-service",
                    tenant_id=tenant_id,
                    environment="production",
                    run_id=run_id,
                    event_id=uuid4(),
                    ts=started + timedelta(seconds=12, milliseconds=425),
                    value=245.0,
                ),
                # Upstream api-gateway must be excluded by DOWNSTREAM scope
                _v1_vm_row(
                    metric_name="simulated_cpu_utilization_pct",
                    service="api-gateway",
                    tenant_id=tenant_id,
                    environment="production",
                    run_id=run_id,
                    event_id=uuid4(),
                    ts=started + timedelta(seconds=15),
                    value=99.0,
                ),
            ]
            ledger.track_vm(run_id, window_start, window_end)
            vm_digest_before = await _v1_seed_vm_bulk(
                admin_client,
                vm_url=vm_url,
                run_id=run_id,
                rows=vm_rows,
                window_start=window_start,
                window_end=window_end,
            )

            ev_log_err = uuid4()
            ev_log_secret = uuid4()
            ev_deploy = uuid4()
            ev_fault = uuid4()
            os_docs = [
                _v1_os_doc(
                    event_id=ev_log_err,
                    tenant_id=tenant_id,
                    environment="production",
                    service="order-service",
                    event_type=_V1EventType.LOG,
                    severity=EventSeverity.ERROR,
                    ts=started + timedelta(seconds=10),
                    run_id=run_id,
                    payload={
                        "message": "order checkout failed with 500",
                        "status_code": 500,
                        "outcome": "error",
                    },
                ),
                _v1_os_doc(
                    event_id=ev_log_secret,
                    tenant_id=tenant_id,
                    environment="production",
                    service="payment-service",
                    event_type=_V1EventType.LOG,
                    severity=EventSeverity.ERROR,
                    ts=started + timedelta(seconds=20),
                    run_id=run_id,
                    payload={"message": "db auth failed password=V1SuperSecret!"},
                ),
                _v1_os_doc(
                    event_id=ev_deploy,
                    tenant_id=tenant_id,
                    environment="production",
                    service="order-service",
                    event_type=_V1EventType.SYSTEM,
                    severity=EventSeverity.INFO,
                    ts=started - timedelta(seconds=30),
                    run_id=run_id,
                    payload={
                        "marker": "deployment_changed",
                        "change_type": "configuration",
                        "deployment_version": "order-v1-cfg",
                    },
                ),
                _v1_os_doc(
                    event_id=ev_fault,
                    tenant_id=tenant_id,
                    environment="production",
                    service="order-service",
                    event_type=_V1EventType.SYSTEM,
                    severity=EventSeverity.WARNING,
                    ts=started,
                    run_id=run_id,
                    payload={
                        "marker": "fault_injected",
                        "fault_id": "v1-secret-fault",
                        "fault_type": "cpu",
                    },
                ),
            ]
            ledger.track_os(run_id)
            os_digest_before = await _v1_seed_os_bulk(
                admin_client, os_url=os_url, run_id=run_id, docs=os_docs
            )

            metric_reader = ScopedMetricReader(base_url=vm_url, client=read_client)
            log_reader = ScopedEvidenceReader(
                base_url=os_url,
                user=os_user,
                password=os_pass,
                index_alias=_V1_OS_ALIAS,
                client=read_client,
            )

            for policy, expect_changes in (
                (build_baseline_rca_policy(), False),
                (build_change_aware_rca_policy(), True),
            ):
                req, incident, raw_handoff = _v1_build_assembly_request(
                    snapshot=snap_canonical,
                    tenant_id=tenant_id,
                    environment="production",
                    started_at=started,
                    last_seen_at=last_seen,
                    captured_at=started - timedelta(seconds=60),
                    policy=policy,
                )
                handoff_sha_before = hashlib.sha256(raw_handoff).hexdigest()
                incident_before = incident.model_dump_json()

                outputs: dict[str, tuple[RCAContextAssemblyResult, bytes]] = {}
                for kind, topo_src in (
                    (
                        "provided_snapshot",
                        PinnedTopologySource(snapshot=snap_canonical),
                    ),
                    ("canonical", PinnedTopologySource(provider=canonical)),
                    ("neo4j", PinnedTopologySource(provider=neo4j)),
                ):
                    res = await assemble_rca_context(
                        request=req,
                        providers=RCAContextProviders(
                            topology=topo_src,
                            metrics=metric_reader,
                            logs=log_reader,
                            changes=log_reader,
                        ),
                    )
                    ctx_bytes = _assert_v1_bounds_and_roundtrip(res, policy)
                    assert res.topology_source_kind == kind
                    assert res.admitted.eligible_service_names == (
                        "database",
                        "inventory-service",
                        "notification-service",
                        "order-service",
                        "payment-service",
                    )
                    assert "V1SuperSecret!" not in ctx_bytes.decode("utf-8")
                    assert "v1-secret-fault" not in ctx_bytes.decode("utf-8")
                    assert "fault_injected" not in ctx_bytes.decode("utf-8")
                    outputs[kind] = (res, ctx_bytes)

                # Byte-identical semantic context across all 3 graph views
                assert outputs["provided_snapshot"][1] == outputs["canonical"][1]
                assert outputs["canonical"][1] == outputs["neo4j"][1]
                assert (
                    outputs["provided_snapshot"][0].context.context_fingerprint
                    == outputs["neo4j"][0].context.context_fingerprint
                )
                assert (
                    outputs["provided_snapshot"][
                        0
                    ].admitted.admitted_context_fingerprint
                    == outputs["neo4j"][0].admitted.admitted_context_fingerprint
                )

                # Verify optional opensearch_changes presence vs omission
                cov_names = {p.provider for p in outputs["neo4j"][0].context.providers}
                if expect_changes:
                    assert cov_names == {
                        "topology",
                        "victoriametrics",
                        "opensearch_logs",
                        "opensearch_changes",
                    }
                    assert any(
                        e.category == "change.deployment_config"
                        and e.source_record_id == f"oschg:{ev_deploy}"
                        for e in outputs["neo4j"][0].context.evidence
                    )
                else:
                    assert cov_names == {
                        "topology",
                        "victoriametrics",
                        "opensearch_logs",
                    }
                    assert all(
                        e.provider != "opensearch_changes"
                        for e in outputs["neo4j"][0].context.evidence
                    )

                # Caller input invariance
                assert hashlib.sha256(raw_handoff).hexdigest() == handoff_sha_before
                assert incident.model_dump_json() == incident_before

            # Isolated disposable Neo4j graph: EXTERNAL node on downstream path must be skipped
            iso_tid = uuid4()
            svc_a, svc_ext, svc_hidden = uuid4(), uuid4(), uuid4()
            iso_snap = TopologySnapshot.create(
                version=TopologyVersion(topology_id=iso_tid, topology_version="1.0.0"),
                nodes=[
                    TopologyServiceNode(
                        service_id=svc_a,
                        name="iso-alpha",
                        service_type=ServiceType.API,
                    ),
                    TopologyServiceNode(
                        service_id=svc_ext,
                        name="iso-ext-relay",
                        service_type=ServiceType.EXTERNAL,
                    ),
                    TopologyServiceNode(
                        service_id=svc_hidden,
                        name="iso-behind-ext",
                        service_type=ServiceType.DATABASE,
                    ),
                ],
                edges=[
                    DirectedTopologyEdge(
                        upstream_service_id=svc_a,
                        downstream_service_id=svc_ext,
                        dependency_type=DependencyType.SYNC,
                    ),
                    DirectedTopologyEdge(
                        upstream_service_id=svc_ext,
                        downstream_service_id=svc_hidden,
                        dependency_type=DependencyType.SYNC,
                    ),
                ],
            )
            ledger.track_neo4j(iso_tid)
            await _v1_seed_neo4j_topology(iso_snap)
            uri, user, pwd, db = _v1_neo4j_params()
            iso_neo4j = Neo4jTopologyProvider(
                uri=uri,
                username=user,
                password=pwd,
                database=db,
                timeout_seconds=10.0,
                topology_id=iso_tid,
                topology_version="1.0.0",
            )
            try:
                iso_policy = build_baseline_rca_policy()
                iso_req, _, _ = _v1_build_assembly_request(
                    snapshot=iso_snap,
                    tenant_id=uuid4(),
                    environment="production",
                    started_at=started,
                    last_seen_at=last_seen,
                    captured_at=started - timedelta(seconds=30),
                    policy=iso_policy,
                    primary_service="iso-alpha",
                    affected_services=("iso-alpha",),
                    provider_label="neo4j",
                )
                r_pin = await assemble_rca_context(
                    request=iso_req,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(snapshot=iso_snap),
                        metrics=metric_reader,
                        logs=log_reader,
                    ),
                )
                r_live = await assemble_rca_context(
                    request=iso_req,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(provider=iso_neo4j),
                        metrics=metric_reader,
                        logs=log_reader,
                    ),
                )
                assert r_pin.admitted.eligible_service_names == ("iso-alpha",)
                assert r_live.admitted.eligible_service_names == ("iso-alpha",)
                assert serialize_rca_contract(r_pin.context) == serialize_rca_contract(
                    r_live.context
                )
            finally:
                await iso_neo4j.close()

            # Read-only source invariance across Neo4j, VictoriaMetrics & OpenSearch
            assert (
                serialize_topology_snapshot(await neo4j.get_snapshot())
                == neo4j_bytes_before
            )
            assert (
                await _v1_hash_vm_run(
                    admin_client,
                    vm_url=vm_url,
                    run_id=run_id,
                    window_start=window_start,
                    window_end=window_end,
                )
                == vm_digest_before
            )
            assert (
                await _v1_hash_os_run(admin_client, os_url=os_url, run_id=run_id)
                == os_digest_before
            )
            assert len(spy.records) > 0
            assert not read_client.is_closed
        finally:
            await canonical.close()
            await neo4j.close()
            await ledger.cleanup_and_verify(admin_client)


@pytest.mark.asyncio
async def test_v1_02_live_tenant_environment_and_scope_separation() -> None:
    """Task 5.4-V1: Strict tenant, environment, and downstream-service separation against live stores."""
    vm_url = _v1_vm_url()
    os_url, os_user, os_pass, auth = _v1_os_config()
    spy = _ReadOnlyHttpSpy()
    ledger = _LiveCleanupLedger(vm_url=vm_url, os_url=os_url)

    async with (
        httpx.AsyncClient(timeout=20.0, auth=auth) as admin_client,
        httpx.AsyncClient(
            timeout=20.0, event_hooks={"request": [spy.on_request]}
        ) as read_client,
    ):
        await _require_approved_live_services(admin_client)
        neo4j = _neo4j_provider()
        try:
            snap = await neo4j.get_snapshot()
            tenant_a, tenant_b = uuid4(), uuid4()
            run_id = uuid4()
            started = datetime(2026, 7, 2, 10, 5, 0, tzinfo=timezone.utc)
            last_seen = started + timedelta(seconds=60)
            window_start = started - timedelta(seconds=300)
            window_end = last_seen + timedelta(seconds=60)

            vm_rows = [
                # Target (tenant_a, production, order-service) -> ADMITTED
                _v1_vm_row(
                    metric_name="simulated_cpu_utilization_pct",
                    service="order-service",
                    tenant_id=tenant_a,
                    environment="production",
                    run_id=run_id,
                    event_id=uuid4(),
                    ts=started + timedelta(seconds=10),
                    value=91.0,
                ),
                # Foreign tenant -> EXCLUDED
                _v1_vm_row(
                    metric_name="simulated_memory_utilization_pct",
                    service="order-service",
                    tenant_id=tenant_b,
                    environment="production",
                    run_id=run_id,
                    event_id=uuid4(),
                    ts=started + timedelta(seconds=10),
                    value=98.0,
                ),
                # Foreign environment -> EXCLUDED
                _v1_vm_row(
                    metric_name="simulated_connection_pool_used",
                    service="order-service",
                    tenant_id=tenant_a,
                    environment="staging",
                    run_id=run_id,
                    event_id=uuid4(),
                    ts=started + timedelta(seconds=10),
                    value=97.0,
                ),
                # Upstream out-of-scope service -> EXCLUDED
                _v1_vm_row(
                    metric_name="simulated_error_rate",
                    service="api-gateway",
                    tenant_id=tenant_a,
                    environment="production",
                    run_id=run_id,
                    event_id=uuid4(),
                    ts=started + timedelta(seconds=10),
                    value=0.85,
                ),
            ]
            ledger.track_vm(run_id, window_start, window_end)
            await _v1_seed_vm_bulk(
                admin_client,
                vm_url=vm_url,
                run_id=run_id,
                rows=vm_rows,
                window_start=window_start,
                window_end=window_end,
            )

            ev_target_log = uuid4()
            os_docs = [
                _v1_os_doc(
                    event_id=ev_target_log,
                    tenant_id=tenant_a,
                    environment="production",
                    service="order-service",
                    event_type=_V1EventType.LOG,
                    severity=EventSeverity.ERROR,
                    ts=started + timedelta(seconds=15),
                    run_id=run_id,
                    payload={"status_code": 500, "outcome": "error"},
                ),
                _v1_os_doc(
                    event_id=uuid4(),
                    tenant_id=tenant_b,
                    environment="production",
                    service="order-service",
                    event_type=_V1EventType.LOG,
                    severity=EventSeverity.ERROR,
                    ts=started + timedelta(seconds=15),
                    run_id=run_id,
                    payload={"message": "OOM kill foreign tenant", "status_code": 500},
                ),
                _v1_os_doc(
                    event_id=uuid4(),
                    tenant_id=tenant_a,
                    environment="staging",
                    service="order-service",
                    event_type=_V1EventType.LOG,
                    severity=EventSeverity.ERROR,
                    ts=started + timedelta(seconds=15),
                    run_id=run_id,
                    payload={
                        "message": "dependency timeout staging",
                        "status_code": 504,
                    },
                ),
                _v1_os_doc(
                    event_id=uuid4(),
                    tenant_id=tenant_a,
                    environment="production",
                    service="api-gateway",
                    event_type=_V1EventType.LOG,
                    severity=EventSeverity.ERROR,
                    ts=started + timedelta(seconds=15),
                    run_id=run_id,
                    payload={"status_code": 504, "outcome": "timeout"},
                ),
            ]
            ledger.track_os(run_id)
            await _v1_seed_os_bulk(
                admin_client, os_url=os_url, run_id=run_id, docs=os_docs
            )

            policy = build_baseline_rca_policy()
            req, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=tenant_a,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=30),
                policy=policy,
            )
            metric_reader = ScopedMetricReader(base_url=vm_url, client=read_client)
            log_reader = ScopedEvidenceReader(
                base_url=os_url,
                user=os_user,
                password=os_pass,
                index_alias=_V1_OS_ALIAS,
                client=read_client,
            )

            res = await assemble_rca_context(
                request=req,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(provider=neo4j),
                    metrics=metric_reader,
                    logs=log_reader,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res, policy)
            categories = {e.category for e in res.context.evidence}
            assert categories == {"metric.cpu_saturation", "log.application_error"}
            assert all(
                e.tenant_id == tenant_a and e.environment == "production"
                for e in res.context.evidence
            )

            # Verify server-side tenant/environment/service filters in captured HTTP bodies
            vm_calls = [r for r in spy.records if r["path"].endswith("/api/v1/export")]
            os_calls = [r for r in spy.records if r["path"].endswith("/_search")]
            assert len(vm_calls) == 4
            assert len(os_calls) == 1
            for vc in vm_calls:
                form = parse_qs(vc["body"].decode("utf-8"))
                sel = form["match[]"][0]
                assert f'tenant_id="{tenant_a}"' in sel
                assert 'environment="production"' in sel
                assert "api-gateway" not in sel
            os_dsl = json.loads(os_calls[0]["body"].decode("utf-8"))
            filters = os_dsl["query"]["bool"]["filter"]
            assert {"term": {"tenant_id": str(tenant_a)}} in filters
            assert {"term": {"environment": "production"}} in filters
            svc_terms = next(f["terms"]["service"] for f in filters if "terms" in f)
            assert "api-gateway" not in svc_terms

            # Pre-dispatch pin mismatches must reject with 0 live HTTP calls
            spy.clear()
            for bad_update in (
                {"expected_tenant_id": tenant_b},
                {"expected_environment": "staging"},
            ):
                bad_req = req.model_copy(update=bad_update)
                with pytest.raises(RCAContextAssemblyError) as exc_info:
                    await assemble_rca_context(
                        request=bad_req,
                        providers=RCAContextProviders(
                            topology=PinnedTopologySource(snapshot=snap),
                            metrics=metric_reader,
                            logs=log_reader,
                        ),
                    )
                assert exc_info.value.failure.stage == "INPUT"
                assert exc_info.value.failure.code == FailureCode.INVALID_HANDOFF
                assert exc_info.value.failure.recoverable is False
                assert len(spy.records) == 0
        finally:
            await neo4j.close()
            await ledger.cleanup_and_verify(admin_client)


@pytest.mark.asyncio
async def test_v1_03_live_time_windows_observation_cutoff_and_version_drift() -> None:
    """Task 5.4-V1: Window boundaries, observation_cutoff clamping, Neo4j version/edge drift & future skew."""
    vm_url = _v1_vm_url()
    os_url, os_user, os_pass, auth = _v1_os_config()
    spy = _ReadOnlyHttpSpy()
    ledger = _LiveCleanupLedger(vm_url=vm_url, os_url=os_url)

    async with (
        httpx.AsyncClient(timeout=20.0, auth=auth) as admin_client,
        httpx.AsyncClient(
            timeout=20.0, event_hooks={"request": [spy.on_request]}
        ) as read_client,
    ):
        await _require_approved_live_services(admin_client)
        neo4j = _neo4j_provider()
        try:
            snap = await neo4j.get_snapshot()
            tenant_id = uuid4()
            run_id = uuid4()
            started = datetime(2026, 7, 3, 10, 5, 0, tzinfo=timezone.utc)
            last_seen = started + timedelta(seconds=60)
            window_start = started - timedelta(seconds=300)
            policy_window_end = last_seen + timedelta(seconds=60)
            cutoff = last_seen + timedelta(seconds=10)

            vm_rows = [
                # Pre-window -1ms -> excluded
                _v1_vm_row(
                    metric_name="simulated_memory_utilization_pct",
                    service="order-service",
                    tenant_id=tenant_id,
                    environment="production",
                    run_id=run_id,
                    event_id=uuid4(),
                    ts=window_start - timedelta(milliseconds=1),
                    value=95.0,
                ),
                # Exact window_start -> admitted
                _v1_vm_row(
                    metric_name="simulated_cpu_utilization_pct",
                    service="order-service",
                    tenant_id=tenant_id,
                    environment="production",
                    run_id=run_id,
                    event_id=uuid4(),
                    ts=window_start,
                    value=89.0,
                ),
                # Exact cutoff (+10s) -> admitted in both unclamped & clamped
                _v1_vm_row(
                    metric_name="simulated_effective_latency_ms",
                    service="order-service",
                    tenant_id=tenant_id,
                    environment="production",
                    run_id=run_id,
                    event_id=uuid4(),
                    ts=cutoff,
                    value=180.0,
                ),
                # Post-cutoff (+25s, inside unclamped +60s) -> admitted ONLY unclamped
                _v1_vm_row(
                    metric_name="simulated_error_rate",
                    service="order-service",
                    tenant_id=tenant_id,
                    environment="production",
                    run_id=run_id,
                    event_id=uuid4(),
                    ts=last_seen + timedelta(seconds=25),
                    value=0.4,
                ),
                # Post-window +1ms -> excluded
                _v1_vm_row(
                    metric_name="simulated_connection_pool_used",
                    service="order-service",
                    tenant_id=tenant_id,
                    environment="production",
                    run_id=run_id,
                    event_id=uuid4(),
                    ts=policy_window_end + timedelta(milliseconds=1),
                    value=99.0,
                ),
            ]
            ledger.track_vm(run_id, window_start, policy_window_end)
            await _v1_seed_vm_bulk(
                admin_client,
                vm_url=vm_url,
                run_id=run_id,
                rows=vm_rows,
                window_start=window_start,
                window_end=policy_window_end,
            )

            os_docs = [
                _v1_os_doc(
                    event_id=uuid4(),
                    tenant_id=tenant_id,
                    environment="production",
                    service="order-service",
                    event_type=_V1EventType.LOG,
                    severity=EventSeverity.ERROR,
                    ts=cutoff,
                    run_id=run_id,
                    payload={"status_code": 500, "outcome": "error"},
                ),
                _v1_os_doc(
                    event_id=uuid4(),
                    tenant_id=tenant_id,
                    environment="production",
                    service="order-service",
                    event_type=_V1EventType.LOG,
                    severity=EventSeverity.ERROR,
                    ts=last_seen + timedelta(seconds=25),
                    run_id=run_id,
                    payload={"status_code": 504, "outcome": "timeout"},
                ),
            ]
            ledger.track_os(run_id)
            await _v1_seed_os_bulk(
                admin_client, os_url=os_url, run_id=run_id, docs=os_docs
            )

            policy = build_baseline_rca_policy()
            metric_reader = ScopedMetricReader(base_url=vm_url, client=read_client)
            log_reader = ScopedEvidenceReader(
                base_url=os_url,
                user=os_user,
                password=os_pass,
                index_alias=_V1_OS_ALIAS,
                client=read_client,
            )

            req_unclamped, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=tenant_id,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=20),
                policy=policy,
            )
            res_unclamped = await assemble_rca_context(
                request=req_unclamped,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(provider=neo4j),
                    metrics=metric_reader,
                    logs=log_reader,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_unclamped, policy)
            assert res_unclamped.admitted.evidence_window.cutoff_clamped is False
            assert {e.category for e in res_unclamped.context.evidence} == {
                "metric.cpu_saturation",
                "metric.latency_degradation",
                "metric.error_rate_spike",
                "log.application_error",
                "log.dependency_timeout",
            }

            req_clamped = req_unclamped.model_copy(
                update={"observation_cutoff": cutoff}
            )
            res_clamped_1 = await assemble_rca_context(
                request=req_clamped,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(provider=neo4j),
                    metrics=metric_reader,
                    logs=log_reader,
                ),
            )
            res_clamped_2 = await assemble_rca_context(
                request=req_clamped,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(provider=neo4j),
                    metrics=metric_reader,
                    logs=log_reader,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_clamped_1, policy)
            assert res_clamped_1.admitted.evidence_window.cutoff_clamped is True
            assert res_clamped_1.admitted.evidence_window.effective_window_end == cutoff
            assert {e.category for e in res_clamped_1.context.evidence} == {
                "metric.cpu_saturation",
                "metric.latency_degradation",
                "log.application_error",
            }
            assert (
                res_clamped_1.context.context_fingerprint
                == res_clamped_2.context.context_fingerprint
            )

            # Invalid observation_cutoff < last_seen -> pre-dispatch reject, 0 HTTP calls
            spy.clear()
            with pytest.raises(RCAContextAssemblyError) as bad_cut:
                await assemble_rca_context(
                    request=req_unclamped.model_copy(
                        update={"observation_cutoff": last_seen - timedelta(seconds=1)}
                    ),
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(snapshot=snap),
                        metrics=metric_reader,
                        logs=log_reader,
                    ),
                )
            assert bad_cut.value.failure.stage == "INPUT"
            assert bad_cut.value.failure.code == FailureCode.INVALID_HANDOFF
            assert len(spy.records) == 0

            # Future-skewed topology (+61s, FS-05) -> pre-dispatch TOPOLOGY_MISMATCH, 0 HTTP calls
            req_future, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=tenant_id,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=last_seen + timedelta(seconds=61),
                policy=policy,
            )
            with pytest.raises(RCAContextAssemblyError) as fut_err:
                await assemble_rca_context(
                    request=req_future,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(provider=neo4j),
                        metrics=metric_reader,
                        logs=log_reader,
                    ),
                )
            assert fut_err.value.failure.stage == "INPUT"
            assert fut_err.value.failure.code == FailureCode.TOPOLOGY_MISMATCH
            assert fut_err.value.failure.recoverable is False
            assert len(spy.records) == 0

            # Live Neo4j version mismatch & same-version edge drift on disposable graph
            drift_tid = uuid4()
            s1, s2, s3 = uuid4(), uuid4(), uuid4()
            drift_snap = TopologySnapshot.create(
                version=TopologyVersion(
                    topology_id=drift_tid, topology_version="1.0.0"
                ),
                nodes=[
                    TopologyServiceNode(
                        service_id=s1,
                        name="drift-a",
                        service_type=ServiceType.API,
                    ),
                    TopologyServiceNode(
                        service_id=s2,
                        name="drift-b",
                        service_type=ServiceType.API,
                    ),
                    TopologyServiceNode(
                        service_id=s3, name="drift-c", service_type=ServiceType.DATABASE
                    ),
                ],
                edges=[
                    DirectedTopologyEdge(
                        upstream_service_id=s1,
                        downstream_service_id=s2,
                        dependency_type=DependencyType.SYNC,
                    ),
                ],
            )
            ledger.track_neo4j(drift_tid)
            await _v1_seed_neo4j_topology(drift_snap)
            drift_req, _, _ = _v1_build_assembly_request(
                snapshot=drift_snap,
                tenant_id=tenant_id,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=10),
                policy=policy,
                primary_service="drift-a",
                affected_services=("drift-a",),
                provider_label="neo4j",
            )
            uri, user, pwd, db = _v1_neo4j_params()
            # 1. Wrong version in Neo4j provider (v2.0.0 vs expected v1.0.0)
            wrong_ver_neo4j = Neo4jTopologyProvider(
                uri=uri,
                username=user,
                password=pwd,
                database=db,
                timeout_seconds=10.0,
                topology_id=drift_tid,
                topology_version="1.0.0",
            )
            # Mutate expected_topology version to 2.0.0 -> TOPOLOGY_MISMATCH before telemetry
            try:
                bad_ver_req = drift_req.model_copy(
                    update={
                        "expected_topology": drift_req.expected_topology.model_copy(
                            update={"topology_version": "2.0.0"}
                        )
                    }
                )
                with pytest.raises(RCAContextAssemblyError) as ver_err:
                    await assemble_rca_context(
                        request=bad_ver_req,
                        providers=RCAContextProviders(
                            topology=PinnedTopologySource(provider=wrong_ver_neo4j),
                            metrics=metric_reader,
                            logs=log_reader,
                        ),
                    )
                assert ver_err.value.failure.stage == "INPUT"
                assert ver_err.value.failure.code == FailureCode.TOPOLOGY_MISMATCH
                assert len(spy.records) == 0

                # 2. Same-version edge drift inside live Neo4j (add edge s2->s3 under same v1.0.0)
                driver = AsyncGraphDatabase.driver(uri, auth=(user, pwd))
                try:
                    async with driver.session(database=db) as session:
                        await session.run(
                            "MATCH (u:Service {service_id: $u, topology_id: $tid}), "
                            "(d:Service {service_id: $d, topology_id: $tid}) "
                            "CREATE (u)-[:DEPENDS_ON {dependency_type: 'sync', topology_id: $tid, topology_version: '1.0.0'}]->(d)",
                            {"u": str(s2), "d": str(s3), "tid": str(drift_tid)},
                        )
                finally:
                    await driver.close()

                with pytest.raises(RCAContextAssemblyError) as edge_err:
                    await assemble_rca_context(
                        request=drift_req,
                        providers=RCAContextProviders(
                            topology=PinnedTopologySource(provider=wrong_ver_neo4j),
                            metrics=metric_reader,
                            logs=log_reader,
                        ),
                    )
                assert edge_err.value.failure.stage == "INPUT"
                assert edge_err.value.failure.code == FailureCode.TOPOLOGY_MISMATCH
                assert edge_err.value.failure.recoverable is False
                assert len(spy.records) == 0
            finally:
                await wrong_ver_neo4j.close()
        finally:
            await neo4j.close()
            await ledger.cleanup_and_verify(admin_client)


@pytest.mark.asyncio
async def test_v1_04_live_stale_topology_watermarks_and_ingested_skew() -> None:
    """Task 5.4-V1: Stale topology (3601s vs 3600s), pre-supplied & wire-header watermarks, negative ingested_at skew."""
    vm_url = _v1_vm_url()
    os_url, os_user, os_pass, auth = _v1_os_config()
    spy = _ReadOnlyHttpSpy()
    ledger = _LiveCleanupLedger(vm_url=vm_url, os_url=os_url)

    async with (
        httpx.AsyncClient(timeout=20.0, auth=auth) as admin_client,
        httpx.AsyncClient(
            timeout=20.0, event_hooks={"request": [spy.on_request]}
        ) as read_client,
    ):
        await _require_approved_live_services(admin_client)
        neo4j = _neo4j_provider()
        try:
            snap = await neo4j.get_snapshot()
            tenant_id = uuid4()
            run_id = uuid4()
            started = datetime(2026, 7, 4, 10, 5, 0, tzinfo=timezone.utc)
            last_seen = started + timedelta(seconds=60)
            window_start = started - timedelta(seconds=300)
            window_end = last_seen + timedelta(seconds=60)

            ledger.track_vm(run_id, window_start, window_end)
            await _v1_seed_vm_bulk(
                admin_client,
                vm_url=vm_url,
                run_id=run_id,
                rows=[
                    _v1_vm_row(
                        metric_name="simulated_cpu_utilization_pct",
                        service="order-service",
                        tenant_id=tenant_id,
                        environment="production",
                        run_id=run_id,
                        event_id=uuid4(),
                        ts=started + timedelta(seconds=10),
                        value=92.0,
                    )
                ],
                window_start=window_start,
                window_end=window_end,
            )
            ledger.track_os(run_id)
            await _v1_seed_os_bulk(
                admin_client,
                os_url=os_url,
                run_id=run_id,
                docs=[
                    _v1_os_doc(
                        event_id=uuid4(),
                        tenant_id=tenant_id,
                        environment="production",
                        service="order-service",
                        event_type=_V1EventType.LOG,
                        severity=EventSeverity.ERROR,
                        ts=started + timedelta(seconds=15),
                        run_id=run_id,
                        payload={"status_code": 500, "outcome": "error"},
                    )
                ],
            )

            policy = build_baseline_rca_policy()
            metric_reader = ScopedMetricReader(base_url=vm_url, client=read_client)
            log_reader = ScopedEvidenceReader(
                base_url=os_url,
                user=os_user,
                password=os_pass,
                index_alias=_V1_OS_ALIAS,
                client=read_client,
            )

            # 1. Exact fresh topology threshold (3600s) vs stale topology (3601s, FS-04)
            req_topo_fresh, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=tenant_id,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=last_seen - timedelta(seconds=3600),
                policy=policy,
            )
            res_tf = await assemble_rca_context(
                request=req_topo_fresh,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(provider=neo4j),
                    metrics=metric_reader,
                    logs=log_reader,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_tf, policy)
            cov_tf = {p.provider: p for p in res_tf.context.providers}
            assert cov_tf["topology"].available is True

            req_topo_stale, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=tenant_id,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=last_seen - timedelta(seconds=3601),
                policy=policy,
            )
            res_ts = await assemble_rca_context(
                request=req_topo_stale,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(provider=neo4j),
                    metrics=metric_reader,
                    logs=log_reader,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_ts, policy)
            cov_ts = {p.provider: p for p in res_ts.context.providers}
            diag_ts = {d.provider: d for d in res_ts.diagnostics}
            assert cov_ts["topology"].available is False
            assert cov_ts["topology"].reason == MissingReason.UNAVAILABLE
            assert diag_ts[RCAProviderId.TOPOLOGY].watermark_status == "STALE"
            assert diag_ts[RCAProviderId.TOPOLOGY].staleness_reason == "TOPOLOGY_STALE"
            assert res_ts.failures == ()
            assert cov_ts["victoriametrics"].available is True
            assert cov_ts["opensearch_logs"].available is True

            # 2. Pre-supplied stale provider watermark (-61s -> 0 VM calls) vs exact -60s fresh
            spy.clear()
            req_wm_stale = req_topo_fresh.model_copy(
                update={
                    "provider_watermarks": (
                        (
                            RCAProviderId.VICTORIAMETRICS,
                            last_seen - timedelta(seconds=61),
                        ),
                    )
                }
            )
            res_wms = await assemble_rca_context(
                request=req_wm_stale,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snap),
                    metrics=metric_reader,
                    logs=log_reader,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_wms, policy)
            cov_wms = {p.provider: p for p in res_wms.context.providers}
            diag_wms = {d.provider: d for d in res_wms.diagnostics}
            assert cov_wms["victoriametrics"].available is False
            assert cov_wms["victoriametrics"].reason == MissingReason.UNAVAILABLE
            assert diag_wms[RCAProviderId.VICTORIAMETRICS].requests_dispatched == 0
            assert diag_wms[RCAProviderId.VICTORIAMETRICS].watermark_status == "STALE"
            assert (
                diag_wms[RCAProviderId.VICTORIAMETRICS].staleness_reason
                == "PROVIDER_WATERMARK_STALE"
            )
            assert res_wms.failures == ()
            assert all(
                e.provider != "victoriametrics" for e in res_wms.context.evidence
            )
            assert all(not r["path"].endswith("/api/v1/export") for r in spy.records)

            # 3. Wire-header X-Aegis-Provider-Watermark forwarded from real VictoriaMetrics via local proxy
            injected_header: dict[str, str] = {}

            async def vm_wm_proxy(
                method: str,
                path: str,
                headers: dict[str, str],
                body: bytes,
                writer: asyncio.StreamWriter,
            ) -> None:
                upstream = await admin_client.request(
                    method,
                    f"{vm_url}{path}",
                    content=body,
                    headers={
                        "Content-Type": headers.get(
                            "content-type", "application/x-www-form-urlencoded"
                        ),
                        "Accept": "application/json",
                    },
                )
                raw_body = upstream.content
                resp_head = (
                    f"HTTP/1.1 {upstream.status_code} OK\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {len(raw_body)}\r\n"
                    f"{WATERMARK_HEADER_NAME}: {injected_header['value']}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("iso-8859-1")
                writer.write(resp_head + raw_body)
                await writer.drain()

            async with _LocalAsyncHttpProxy(vm_wm_proxy) as proxy:
                proxy_vm_reader = ScopedMetricReader(
                    base_url=proxy.base_url, client=read_client
                )
                injected_header["value"] = _v1_iso_z(last_seen - timedelta(seconds=61))
                res_hdr_stale = await assemble_rca_context(
                    request=req_topo_fresh,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(snapshot=snap),
                        metrics=proxy_vm_reader,
                        logs=log_reader,
                    ),
                )
                _assert_v1_bounds_and_roundtrip(res_hdr_stale, policy)
                cov_hs = {p.provider: p for p in res_hdr_stale.context.providers}
                diag_hs = {d.provider: d for d in res_hdr_stale.diagnostics}
                assert cov_hs["victoriametrics"].available is False
                assert cov_hs["victoriametrics"].reason == MissingReason.UNAVAILABLE
                assert (
                    diag_hs[RCAProviderId.VICTORIAMETRICS].watermark_status == "STALE"
                )
                assert diag_hs[RCAProviderId.VICTORIAMETRICS].retained_rows == 0
                assert res_hdr_stale.failures == ()

                injected_header["value"] = _v1_iso_z(last_seen - timedelta(seconds=60))
                res_hdr_fresh = await assemble_rca_context(
                    request=req_topo_fresh,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(snapshot=snap),
                        metrics=proxy_vm_reader,
                        logs=log_reader,
                    ),
                )
                _assert_v1_bounds_and_roundtrip(res_hdr_fresh, policy)
                cov_hf = {p.provider: p for p in res_hdr_fresh.context.providers}
                diag_hf = {d.provider: d for d in res_hdr_fresh.diagnostics}
                assert cov_hf["victoriametrics"].available is True
                assert (
                    diag_hf[RCAProviderId.VICTORIAMETRICS].watermark_status == "FRESH"
                )
                assert any(
                    e.provider == "victoriametrics"
                    for e in res_hdr_fresh.context.evidence
                )

            # 4. Real OpenSearch negative ingested_at skew (ingested_at < event_time - 60s -> FS-12)
            skew_tenant = uuid4()
            skew_run = uuid4()
            ledger.track_os(skew_run)
            await _v1_seed_os_bulk(
                admin_client,
                os_url=os_url,
                run_id=skew_run,
                docs=[
                    _v1_os_doc(
                        event_id=uuid4(),
                        tenant_id=skew_tenant,
                        environment="production",
                        service="order-service",
                        event_type=_V1EventType.LOG,
                        severity=EventSeverity.ERROR,
                        ts=started + timedelta(seconds=20),
                        ingested_at=started
                        + timedelta(seconds=20)
                        - timedelta(seconds=61),
                        run_id=skew_run,
                        payload={"status_code": 500, "outcome": "error"},
                    )
                ],
            )
            req_skew, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=skew_tenant,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=20),
                policy=policy,
            )
            res_skew = await assemble_rca_context(
                request=req_skew,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snap),
                    metrics=metric_reader,
                    logs=log_reader,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_skew, policy)
            cov_sk = {p.provider: p for p in res_skew.context.providers}
            diag_sk = {d.provider: d for d in res_skew.diagnostics}
            assert cov_sk["opensearch_logs"].available is False
            assert cov_sk["opensearch_logs"].reason == MissingReason.PROVIDER_FAILURE
            assert diag_sk[RCAProviderId.OPENSEARCH_LOGS].failure is not None
            assert (
                diag_sk[RCAProviderId.OPENSEARCH_LOGS].failure.code
                == FailureCode.CONTEXT_FAILURE
            )
            assert diag_sk[RCAProviderId.OPENSEARCH_LOGS].failure.recoverable is False
            assert diag_sk[RCAProviderId.OPENSEARCH_LOGS].retained_rows == 0
        finally:
            await neo4j.close()
            await ledger.cleanup_and_verify(admin_client)


@pytest.mark.asyncio
async def test_v1_05_live_provider_failures_isolation_and_truth_rejection() -> None:
    """Task 5.4-V1: Neo4j outage, VM refusal (0 retries), OS 404, optional changes failure, truth leak & page-2 failure."""
    vm_url = _v1_vm_url()
    os_url, os_user, os_pass, auth = _v1_os_config()
    spy = _ReadOnlyHttpSpy()
    ledger = _LiveCleanupLedger(vm_url=vm_url, os_url=os_url)

    async with (
        httpx.AsyncClient(timeout=20.0, auth=auth) as admin_client,
        httpx.AsyncClient(
            timeout=20.0, event_hooks={"request": [spy.on_request]}
        ) as read_client,
    ):
        await _require_approved_live_services(admin_client)
        neo4j = _neo4j_provider()
        try:
            snap = await neo4j.get_snapshot()
            tenant_id = uuid4()
            run_id = uuid4()
            started = datetime(2026, 7, 5, 10, 5, 0, tzinfo=timezone.utc)
            last_seen = started + timedelta(seconds=60)
            window_start = started - timedelta(seconds=300)
            window_end = last_seen + timedelta(seconds=60)

            ledger.track_vm(run_id, window_start, window_end)
            await _v1_seed_vm_bulk(
                admin_client,
                vm_url=vm_url,
                run_id=run_id,
                rows=[
                    _v1_vm_row(
                        metric_name="simulated_cpu_utilization_pct",
                        service="order-service",
                        tenant_id=tenant_id,
                        environment="production",
                        run_id=run_id,
                        event_id=uuid4(),
                        ts=started + timedelta(seconds=10),
                        value=93.0,
                    )
                ],
                window_start=window_start,
                window_end=window_end,
            )
            ledger.track_os(run_id)
            await _v1_seed_os_bulk(
                admin_client,
                os_url=os_url,
                run_id=run_id,
                docs=[
                    _v1_os_doc(
                        event_id=uuid4(),
                        tenant_id=tenant_id,
                        environment="production",
                        service="order-service",
                        event_type=_V1EventType.LOG,
                        severity=EventSeverity.ERROR,
                        ts=started + timedelta(seconds=10),
                        run_id=run_id,
                        payload={"status_code": 500, "outcome": "error"},
                    ),
                    _v1_os_doc(
                        event_id=uuid4(),
                        tenant_id=tenant_id,
                        environment="production",
                        service="payment-service",
                        event_type=_V1EventType.LOG,
                        severity=EventSeverity.ERROR,
                        ts=started + timedelta(seconds=20),
                        run_id=run_id,
                        payload={"status_code": 504, "outcome": "timeout"},
                    ),
                ],
            )

            policy = build_baseline_rca_policy()
            req, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=tenant_id,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=30),
                policy=policy,
            )
            live_vm = ScopedMetricReader(base_url=vm_url, client=read_client)
            live_os = ScopedEvidenceReader(
                base_url=os_url,
                user=os_user,
                password=os_pass,
                index_alias=_V1_OS_ALIAS,
                client=read_client,
            )

            # 1. Live Neo4j unreachable port -> C1 recoverable CONTEXT_FAILURE, 0 telemetry calls
            dead_port = _v1_unused_local_port()
            dead_neo4j = Neo4jTopologyProvider(
                uri=f"bolt://127.0.0.1:{dead_port}",
                username="neo4j",
                password="change-this-development-password",
                database="neo4j",
                timeout_seconds=1.5,
                topology_id=canonical_topology_id(),
                topology_version=CANONICAL_TOPOLOGY_VERSION,
            )
            spy.clear()
            try:
                with pytest.raises(RCAContextAssemblyError) as neo_err:
                    await assemble_rca_context(
                        request=req,
                        providers=RCAContextProviders(
                            topology=PinnedTopologySource(provider=dead_neo4j),
                            metrics=live_vm,
                            logs=live_os,
                        ),
                    )
                assert neo_err.value.failure.stage == "CONTEXT"
                assert neo_err.value.failure.code == FailureCode.CONTEXT_FAILURE
                assert neo_err.value.failure.recoverable is True
                assert len(spy.records) == 0
                assert not read_client.is_closed
            finally:
                await dead_neo4j.close()

            # 2. Live VM unreachable (0 retries, FS-11) while live OpenSearch succeeds
            dead_vm = ScopedMetricReader(
                base_url=f"http://127.0.0.1:{_v1_unused_local_port()}",
                client=read_client,
            )
            spy.clear()
            res_vm_down = await assemble_rca_context(
                request=req,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(provider=neo4j),
                    metrics=dead_vm,
                    logs=live_os,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_vm_down, policy)
            cov = {p.provider: p for p in res_vm_down.context.providers}
            diag = {d.provider: d for d in res_vm_down.diagnostics}
            assert cov["victoriametrics"].available is False
            assert cov["victoriametrics"].reason == MissingReason.PROVIDER_FAILURE
            assert diag[RCAProviderId.VICTORIAMETRICS].requests_dispatched == 1
            assert diag[RCAProviderId.VICTORIAMETRICS].failure is not None
            assert diag[RCAProviderId.VICTORIAMETRICS].failure.recoverable is True
            assert cov["opensearch_logs"].available is True
            assert any(
                e.provider == "opensearch_logs" for e in res_vm_down.context.evidence
            )
            assert all(
                e.provider != "victoriametrics" for e in res_vm_down.context.evidence
            )

            # 3. Real OpenSearch missing index alias -> HTTP 404 (FS-12, recoverable=False), live VM succeeds
            bad_os = ScopedEvidenceReader(
                base_url=os_url,
                user=os_user,
                password=os_pass,
                index_alias=f"nonexistent-v1-alias-{uuid4().hex[:10]}",
                client=read_client,
            )
            res_os_404 = await assemble_rca_context(
                request=req,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snap),
                    metrics=live_vm,
                    logs=bad_os,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_os_404, policy)
            cov404 = {p.provider: p for p in res_os_404.context.providers}
            diag404 = {d.provider: d for d in res_os_404.diagnostics}
            assert cov404["opensearch_logs"].available is False
            assert cov404["opensearch_logs"].reason == MissingReason.PROVIDER_FAILURE
            assert diag404[RCAProviderId.OPENSEARCH_LOGS].requests_dispatched == 1
            assert diag404[RCAProviderId.OPENSEARCH_LOGS].failure is not None
            assert diag404[RCAProviderId.OPENSEARCH_LOGS].failure.recoverable is False
            assert cov404["victoriametrics"].available is True
            assert any(
                e.provider == "victoriametrics" for e in res_os_404.context.evidence
            )

            # 4. Enabled optional opensearch_changes fails with real 404 -> NEVER omitted (FS-16)
            chg_policy = build_change_aware_rca_policy()
            req_chg, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=tenant_id,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=30),
                policy=chg_policy,
            )
            res_chg_fail = await assemble_rca_context(
                request=req_chg,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snap),
                    metrics=live_vm,
                    logs=live_os,
                    changes=bad_os,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_chg_fail, chg_policy)
            cov_cf = {p.provider: p for p in res_chg_fail.context.providers}
            assert "opensearch_changes" in cov_cf
            assert cov_cf["opensearch_changes"].available is False
            assert cov_cf["opensearch_changes"].reason == MissingReason.PROVIDER_FAILURE
            assert cov_cf["victoriametrics"].available is True
            assert cov_cf["opensearch_logs"].available is True

            # 5. Missing enabled reader (metrics=None -> FS-03, 0 calls, UNAVAILABLE, 0 failures)
            res_missing = await assemble_rca_context(
                request=req,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snap),
                    metrics=None,
                    logs=live_os,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_missing, policy)
            cov_m = {p.provider: p for p in res_missing.context.providers}
            assert cov_m["victoriametrics"].available is False
            assert cov_m["victoriametrics"].reason == MissingReason.UNAVAILABLE
            assert res_missing.failures == ()

            # 6. Real OpenSearch forbidden truth key in payload -> fail-closed (FS-15)
            truth_tenant = uuid4()
            truth_run = uuid4()
            ledger.track_os(truth_run)
            await _v1_seed_os_bulk(
                admin_client,
                os_url=os_url,
                run_id=truth_run,
                docs=[
                    _v1_os_doc(
                        event_id=uuid4(),
                        tenant_id=truth_tenant,
                        environment="production",
                        service="order-service",
                        event_type=_V1EventType.LOG,
                        severity=EventSeverity.ERROR,
                        ts=started + timedelta(seconds=10),
                        run_id=truth_run,
                        payload={
                            "status_code": 500,
                            "expected_root_cause": "order-service",
                        },
                    )
                ],
            )
            req_truth, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=truth_tenant,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=20),
                policy=policy,
            )
            res_truth = await assemble_rca_context(
                request=req_truth,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snap),
                    metrics=live_vm,
                    logs=live_os,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_truth, policy)
            cov_tr = {p.provider: p for p in res_truth.context.providers}
            assert cov_tr["opensearch_logs"].available is False
            assert cov_tr["opensearch_logs"].reason == MissingReason.PROVIDER_FAILURE
            assert all(
                e.provider != "opensearch_logs" for e in res_truth.context.evidence
            )

            # 7. Partial-page failure: real OpenSearch page 1 succeeds, page 2 fails 503 -> discards page 1
            page_calls = {"count": 0}

            async def os_page2_fail_proxy(
                method: str,
                path: str,
                headers: dict[str, str],
                body: bytes,
                writer: asyncio.StreamWriter,
            ) -> None:
                page_calls["count"] += 1
                if page_calls["count"] == 1:
                    upstream = await admin_client.request(
                        method,
                        f"{os_url}{path}",
                        content=body,
                        headers={"Content-Type": "application/json"},
                    )
                    raw_body = upstream.content
                    head = (
                        f"HTTP/1.1 {upstream.status_code} OK\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: {len(raw_body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("iso-8859-1")
                    writer.write(head + raw_body)
                else:
                    msg = b'{"error":"simulated page 2 outage"}'
                    head = (
                        "HTTP/1.1 503 Service Unavailable\r\n"
                        "Content-Type: application/json\r\n"
                        f"Content-Length: {len(msg)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("iso-8859-1")
                    writer.write(head + msg)
                await writer.drain()

            page1_policy = policy.model_copy(
                update={
                    "query_budget": policy.query_budget.model_copy(
                        update={"max_rows_per_request": 1}
                    )
                }
            )
            req_p2, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=tenant_id,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=20),
                policy=page1_policy,
            )
            async with _LocalAsyncHttpProxy(os_page2_fail_proxy) as proxy:
                proxy_os = ScopedEvidenceReader(
                    base_url=proxy.base_url,
                    user=None,
                    password=None,
                    index_alias=_V1_OS_ALIAS,
                    client=read_client,
                )
                res_p2 = await assemble_rca_context(
                    request=req_p2,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(snapshot=snap),
                        metrics=live_vm,
                        logs=proxy_os,
                    ),
                )
                _assert_v1_bounds_and_roundtrip(res_p2, page1_policy)
                cov_p2 = {p.provider: p for p in res_p2.context.providers}
                diag_p2 = {d.provider: d for d in res_p2.diagnostics}
                assert page_calls["count"] == 2
                assert cov_p2["opensearch_logs"].available is False
                assert (
                    cov_p2["opensearch_logs"].reason == MissingReason.PROVIDER_FAILURE
                )
                assert diag_p2[RCAProviderId.OPENSEARCH_LOGS].retained_rows == 0
                assert diag_p2[RCAProviderId.OPENSEARCH_LOGS].failure is not None
                assert (
                    diag_p2[RCAProviderId.OPENSEARCH_LOGS].failure.recoverable is True
                )
                assert all(
                    e.provider != "opensearch_logs" for e in res_p2.context.evidence
                )
        finally:
            await neo4j.close()
            await ledger.cleanup_and_verify(admin_client)


@pytest.mark.asyncio
async def test_v1_06_live_oversized_streams_and_row_limits() -> None:
    """Task 5.4-V1: Real OpenSearch >2 MiB stream, real VM 1001-row batch, TCP >2 MiB VM stream & >8 MiB handoff."""
    vm_url = _v1_vm_url()
    os_url, os_user, os_pass, auth = _v1_os_config()
    ledger = _LiveCleanupLedger(vm_url=vm_url, os_url=os_url)

    async with (
        httpx.AsyncClient(timeout=30.0, auth=auth) as admin_client,
        httpx.AsyncClient(timeout=30.0) as read_client,
    ):
        await _require_approved_live_services(admin_client)
        neo4j = _neo4j_provider()
        try:
            snap = await neo4j.get_snapshot()
            tenant_id = uuid4()
            started = datetime(2026, 7, 6, 10, 5, 0, tzinfo=timezone.utc)
            last_seen = started + timedelta(seconds=60)
            window_start = started - timedelta(seconds=300)
            window_end = last_seen + timedelta(seconds=60)
            policy = build_baseline_rca_policy()

            # 1. Real OpenSearch genuine >2 MiB raw streamed HTTP response (240 docs * ~10 KiB)
            big_os_run = uuid4()
            big_msg = "benign-operational-log-entry " * 360  # ~10,440 bytes per doc
            big_docs = [
                _v1_os_doc(
                    event_id=uuid4(),
                    tenant_id=tenant_id,
                    environment="production",
                    service="order-service",
                    event_type=_V1EventType.LOG,
                    severity=EventSeverity.INFO,
                    ts=started + timedelta(milliseconds=i * 10),
                    run_id=big_os_run,
                    payload={"message": f"entry-{i:04d} {big_msg}"},
                )
                for i in range(240)
            ]
            ledger.track_os(big_os_run)
            await _v1_seed_os_bulk(
                admin_client, os_url=os_url, run_id=big_os_run, docs=big_docs
            )

            # 2. Real VictoriaMetrics genuine 1,001-sample single-batch abort (FS-13)
            big_vm_run = uuid4()
            vm_1001_rows = [
                _v1_vm_row(
                    metric_name="simulated_cpu_utilization_pct",
                    service="order-service",
                    tenant_id=tenant_id,
                    environment="production",
                    run_id=big_vm_run,
                    event_id=uuid4(),
                    ts=started + timedelta(milliseconds=i * 50),
                    value=85.0,
                )
                for i in range(1001)
            ]
            ledger.track_vm(big_vm_run, window_start, window_end)
            await _v1_seed_vm_bulk(
                admin_client,
                vm_url=vm_url,
                run_id=big_vm_run,
                rows=vm_1001_rows,
                window_start=window_start,
                window_end=window_end,
            )

            req, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=tenant_id,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=20),
                policy=policy,
            )
            live_vm = ScopedMetricReader(base_url=vm_url, client=read_client)
            live_os = ScopedEvidenceReader(
                base_url=os_url,
                user=os_user,
                password=os_pass,
                index_alias=_V1_OS_ALIAS,
                client=read_client,
            )

            res = await assemble_rca_context(
                request=req,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(provider=neo4j),
                    metrics=live_vm,
                    logs=live_os,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res, policy)
            cov = {p.provider: p for p in res.context.providers}
            diag = {d.provider: d for d in res.diagnostics}
            # Real OpenSearch >2 MiB stream aborted with LIMIT_EXCEEDED
            assert cov["opensearch_logs"].available is False
            assert cov["opensearch_logs"].reason == MissingReason.PROVIDER_FAILURE
            assert diag[RCAProviderId.OPENSEARCH_LOGS].failure is not None
            assert (
                diag[RCAProviderId.OPENSEARCH_LOGS].failure.code
                == FailureCode.LIMIT_EXCEEDED
            )
            assert diag[RCAProviderId.OPENSEARCH_LOGS].failure.recoverable is False
            assert diag[RCAProviderId.OPENSEARCH_LOGS].retained_rows == 0
            assert (
                diag[RCAProviderId.OPENSEARCH_LOGS].response_bytes
                <= policy.query_budget.max_streamed_response_bytes
                + policy.query_budget.stream_chunk_bytes
            )

            # Real VictoriaMetrics 1,001st sample aborted with LIMIT_EXCEEDED
            assert cov["victoriametrics"].available is False
            assert cov["victoriametrics"].reason == MissingReason.PROVIDER_FAILURE
            assert diag[RCAProviderId.VICTORIAMETRICS].failure is not None
            assert (
                diag[RCAProviderId.VICTORIAMETRICS].failure.code
                == FailureCode.LIMIT_EXCEEDED
            )
            assert diag[RCAProviderId.VICTORIAMETRICS].failure.recoverable is False
            assert diag[RCAProviderId.VICTORIAMETRICS].raw_rows == 1001
            assert diag[RCAProviderId.VICTORIAMETRICS].retained_rows == 0
            assert not read_client.is_closed

            # 3. Live TCP >2 MiB chunked stream abort on ScopedMetricReader (pre-parse)
            async def vm_oversized_stream_proxy(
                method: str,
                path: str,
                headers: dict[str, str],
                body: bytes,
                writer: asyncio.StreamWriter,
            ) -> None:
                writer.write(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Transfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n"
                )
                chunk = b"x" * 65_536
                chunk_hdr = f"{len(chunk):x}\r\n".encode("ascii")
                for _ in range(40):  # 2.5 MiB total if not aborted early
                    writer.write(chunk_hdr + chunk + b"\r\n")
                    try:
                        await writer.drain()
                    except (ConnectionResetError, BrokenPipeError):
                        break
                try:
                    writer.write(b"0\r\n\r\n")
                    await writer.drain()
                except (ConnectionResetError, BrokenPipeError):
                    pass

            async with _LocalAsyncHttpProxy(vm_oversized_stream_proxy) as proxy:
                proxy_vm = ScopedMetricReader(
                    base_url=proxy.base_url, client=read_client
                )
                res_stream = await assemble_rca_context(
                    request=req,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(snapshot=snap),
                        metrics=proxy_vm,
                        logs=None,
                    ),
                )
                _assert_v1_bounds_and_roundtrip(res_stream, policy)
                diag_s = {d.provider: d for d in res_stream.diagnostics}
                assert diag_s[RCAProviderId.VICTORIAMETRICS].failure is not None
                assert (
                    diag_s[RCAProviderId.VICTORIAMETRICS].failure.code
                    == FailureCode.LIMIT_EXCEEDED
                )
                assert (
                    diag_s[RCAProviderId.VICTORIAMETRICS].response_bytes
                    <= policy.query_budget.max_streamed_response_bytes
                    + policy.query_budget.stream_chunk_bytes
                )
                assert not read_client.is_closed

            # 4. Oversized >8 MiB inbound raw_handoff -> RCAContextLimitError (FS-17)
            oversized_req = RCAContextAssemblyRequest.model_construct(
                **{
                    **req.model_dump(),
                    "raw_handoff": b" " * (MAX_INPUT_BYTES + 1),
                }
            )
            with pytest.raises(RCAContextLimitError) as handoff_lim:
                await assemble_rca_context(
                    request=oversized_req,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(snapshot=snap),
                        metrics=live_vm,
                        logs=live_os,
                    ),
                )
            assert handoff_lim.value.failure.stage == "INPUT"
            assert handoff_lim.value.failure.code == FailureCode.LIMIT_EXCEEDED
            assert handoff_lim.value.failure.recoverable is False
        finally:
            await neo4j.close()
            await ledger.cleanup_and_verify(admin_client)


@pytest.mark.asyncio
async def test_v1_07_live_pagination_boundaries_and_budget_tight_no_borrowing() -> None:
    """Task 5.4-V1: OpenSearch search_after boundaries, exact 1000 VM cap, budget_tight no-borrowing & global cap."""
    vm_url = _v1_vm_url()
    os_url, os_user, os_pass, auth = _v1_os_config()
    spy = _ReadOnlyHttpSpy()
    ledger = _LiveCleanupLedger(vm_url=vm_url, os_url=os_url)

    async with (
        httpx.AsyncClient(timeout=30.0, auth=auth) as admin_client,
        httpx.AsyncClient(
            timeout=30.0, event_hooks={"request": [spy.on_request]}
        ) as read_client,
    ):
        await _require_approved_live_services(admin_client)
        neo4j = _neo4j_provider()
        try:
            snap = await neo4j.get_snapshot()
            started = datetime(2026, 7, 7, 10, 5, 0, tzinfo=timezone.utc)
            last_seen = started + timedelta(seconds=60)
            window_start = started - timedelta(seconds=300)
            window_end = last_seen + timedelta(seconds=60)

            live_vm = ScopedMetricReader(base_url=vm_url, client=read_client)
            live_os = ScopedEvidenceReader(
                base_url=os_url,
                user=os_user,
                password=os_pass,
                index_alias=_V1_OS_ALIAS,
                client=read_client,
            )

            # 1. Exact OpenSearch native search_after boundaries (max_rows_per_request=3, cap=2)
            base_policy = build_baseline_rca_policy()
            paged_policy = base_policy.model_copy(
                update={
                    "query_budget": base_policy.query_budget.model_copy(
                        update={"max_rows_per_request": 3}
                    )
                }
            )
            for doc_count, exp_pages, exp_retained, exp_truncated in (
                (2, 1, 2, False),  # < max_rows: single page, not truncated
                (
                    5,
                    2,
                    5,
                    False,
                ),  # 3 + 2: two pages via native search_after, not truncated
                (
                    6,
                    2,
                    6,
                    True,
                ),  # 3 + 3: exact equal-row-cap on final allowed page -> truncated
                (
                    8,
                    2,
                    6,
                    True,
                ),  # > 2*3: stopped at provider.max_requests=2 -> truncated
            ):
                t_id = uuid4()
                r_id = uuid4()
                ledger.track_os(r_id)
                docs = [
                    _v1_os_doc(
                        event_id=uuid4(),
                        tenant_id=t_id,
                        environment="production",
                        service="order-service",
                        event_type=_V1EventType.LOG,
                        severity=EventSeverity.ERROR,
                        ts=started + timedelta(milliseconds=100 * (i + 1)),
                        run_id=r_id,
                        payload={
                            "message": f"page-doc-{i}",
                            "status_code": 500,
                            "outcome": "error",
                        },
                    )
                    for i in range(doc_count)
                ]
                await _v1_seed_os_bulk(
                    admin_client, os_url=os_url, run_id=r_id, docs=docs
                )
                req_pg, _, _ = _v1_build_assembly_request(
                    snapshot=snap,
                    tenant_id=t_id,
                    environment="production",
                    started_at=started,
                    last_seen_at=last_seen,
                    captured_at=started - timedelta(seconds=20),
                    policy=paged_policy,
                )
                spy.clear()
                res_pg = await assemble_rca_context(
                    request=req_pg,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(snapshot=snap),
                        metrics=live_vm,
                        logs=live_os,
                    ),
                )
                _assert_v1_bounds_and_roundtrip(res_pg, paged_policy)
                cov_pg = {p.provider: p for p in res_pg.context.providers}
                diag_pg = {d.provider: d for d in res_pg.diagnostics}
                assert cov_pg["opensearch_logs"].available is True
                assert cov_pg["opensearch_logs"].truncated is exp_truncated
                assert (
                    diag_pg[RCAProviderId.OPENSEARCH_LOGS].requests_dispatched
                    == exp_pages
                )
                assert (
                    diag_pg[RCAProviderId.OPENSEARCH_LOGS].retained_rows == exp_retained
                )
                os_calls = [r for r in spy.records if r["path"].endswith("/_search")]
                assert len(os_calls) == exp_pages
                if exp_pages == 2:
                    dsl_2 = json.loads(os_calls[1]["body"].decode("utf-8"))
                    assert "search_after" in dsl_2 and isinstance(
                        dsl_2["search_after"][0], int
                    )

            # 2. Exact 1,000-sample VictoriaMetrics equal-row-cap boundary (FS-07)
            t_1000 = uuid4()
            r_1000 = uuid4()
            vm_1000 = [
                _v1_vm_row(
                    metric_name="simulated_cpu_utilization_pct",
                    service="order-service",
                    tenant_id=t_1000,
                    environment="production",
                    run_id=r_1000,
                    event_id=uuid4(),
                    ts=started + timedelta(milliseconds=i * 50),
                    value=88.0,
                )
                for i in range(1000)
            ]
            ledger.track_vm(r_1000, window_start, window_end)
            await _v1_seed_vm_bulk(
                admin_client,
                vm_url=vm_url,
                run_id=r_1000,
                rows=vm_1000,
                window_start=window_start,
                window_end=window_end,
            )
            req_1000, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=t_1000,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=20),
                policy=base_policy,
            )
            res_1000 = await assemble_rca_context(
                request=req_1000,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snap),
                    metrics=live_vm,
                    logs=live_os,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_1000, base_policy)
            cov_1000 = {p.provider: p for p in res_1000.context.providers}
            diag_1000 = {d.provider: d for d in res_1000.diagnostics}
            assert cov_1000["victoriametrics"].available is True
            assert cov_1000["victoriametrics"].truncated is True
            assert diag_1000[RCAProviderId.VICTORIAMETRICS].retained_rows == 1000

            # 3. budget_tight_variant no cross-provider borrowing (M3) with 0 topology calls
            t_bt = uuid4()
            r_bt = uuid4()
            ledger.track_vm(r_bt, window_start, window_end)
            await _v1_seed_vm_bulk(
                admin_client,
                vm_url=vm_url,
                run_id=r_bt,
                rows=[
                    _v1_vm_row(
                        metric_name="simulated_cpu_utilization_pct",
                        service="order-service",
                        tenant_id=t_bt,
                        environment="production",
                        run_id=r_bt,
                        event_id=uuid4(),
                        ts=started + timedelta(seconds=5),
                        value=91.0,
                    ),
                    _v1_vm_row(
                        metric_name="simulated_memory_utilization_pct",
                        service="order-service",
                        tenant_id=t_bt,
                        environment="production",
                        run_id=r_bt,
                        event_id=uuid4(),
                        ts=started + timedelta(seconds=8),
                        value=92.0,
                    ),
                    _v1_vm_row(
                        metric_name="simulated_error_rate",
                        service="order-service",
                        tenant_id=t_bt,
                        environment="production",
                        run_id=r_bt,
                        event_id=uuid4(),
                        ts=started + timedelta(seconds=10),
                        value=0.25,
                    ),
                ],
                window_start=window_start,
                window_end=window_end,
            )
            ledger.track_os(r_bt)
            await _v1_seed_os_bulk(
                admin_client,
                os_url=os_url,
                run_id=r_bt,
                docs=[
                    _v1_os_doc(
                        event_id=uuid4(),
                        tenant_id=t_bt,
                        environment="production",
                        service="order-service",
                        event_type=_V1EventType.LOG,
                        severity=EventSeverity.ERROR,
                        ts=started + timedelta(seconds=10 + i),
                        run_id=r_bt,
                        payload={"status_code": 500, "outcome": "error"},
                    )
                    for i in range(4)
                ],
            )
            bt_policy = build_ablation_rca_policies()["budget_tight_variant"]
            bt_policy_tight_rows = bt_policy.model_copy(
                update={
                    "query_budget": bt_policy.query_budget.model_copy(
                        update={"max_rows_per_request": 3}
                    )
                }
            )
            req_bt, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=t_bt,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=20),
                policy=bt_policy_tight_rows,
            )
            res_bt = await assemble_rca_context(
                request=req_bt,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snap),
                    metrics=live_vm,
                    logs=live_os,
                    changes=live_os,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_bt, bt_policy_tight_rows)
            diag_bt = {d.provider: d for d in res_bt.diagnostics}
            cov_bt = {p.provider: p for p in res_bt.context.providers}
            assert diag_bt[RCAProviderId.TOPOLOGY].requests_charged == 0
            # Unused topology slot is NEVER borrowed by VM (<=2) or OpenSearch logs (<=1)
            assert diag_bt[RCAProviderId.VICTORIAMETRICS].requests_charged == 2
            assert diag_bt[RCAProviderId.OPENSEARCH_LOGS].requests_charged == 1
            assert diag_bt[RCAProviderId.OPENSEARCH_CHANGES].requests_charged == 0
            assert res_bt.total_requests_charged == 3
            assert cov_bt["opensearch_logs"].truncated is True
            assert "opensearch_changes" not in cov_bt

            # 4. Global max_evidence_items truncation (FS-08) mirrors truncated=True on trimmed providers
            cap_policy = base_policy.model_copy(
                update={
                    "limits": base_policy.limits.model_copy(
                        update={"max_evidence_items": 2}
                    )
                }
            )
            req_cap, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=t_bt,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=20),
                policy=cap_policy,
            )
            res_cap = await assemble_rca_context(
                request=req_cap,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snap),
                    metrics=live_vm,
                    logs=live_os,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_cap, cap_policy)
            assert len(res_cap.context.evidence) == 2
            cov_cap = {p.provider: p for p in res_cap.context.providers}
            diag_cap = {d.provider: d for d in res_cap.diagnostics}
            dropped_total = sum(d.dropped_evidence_items for d in res_cap.diagnostics)
            assert dropped_total >= 2
            for d in diag_cap.values():
                if d.dropped_evidence_items > 0:
                    assert cov_cap[d.provider.value].truncated is True
        finally:
            await neo4j.close()
            await ledger.cleanup_and_verify(admin_client)


@pytest.mark.asyncio
async def test_v1_08_live_deadline_timeout_cancellation_and_handle_ownership() -> None:
    """Task 5.4-V1: Expired budget (0 calls), real socket timeout, live cancellation & handle ownership."""
    vm_url = _v1_vm_url()
    os_url, os_user, os_pass, auth = _v1_os_config()
    spy = _ReadOnlyHttpSpy()

    async with (
        httpx.AsyncClient(timeout=15.0, auth=auth) as admin_client,
        httpx.AsyncClient(
            timeout=15.0, event_hooks={"request": [spy.on_request]}
        ) as read_client,
    ):
        await _require_approved_live_services(admin_client)
        neo4j = _neo4j_provider()
        try:
            snap = await neo4j.get_snapshot()
            tenant_id = uuid4()
            started = datetime(2026, 7, 8, 10, 5, 0, tzinfo=timezone.utc)
            last_seen = started + timedelta(seconds=60)
            policy = build_baseline_rca_policy()
            req, _, _ = _v1_build_assembly_request(
                snapshot=snap,
                tenant_id=tenant_id,
                environment="production",
                started_at=started,
                last_seen_at=last_seen,
                captured_at=started - timedelta(seconds=20),
                policy=policy,
            )
            live_vm = ScopedMetricReader(base_url=vm_url, client=read_client)
            live_os = ScopedEvidenceReader(
                base_url=os_url,
                user=os_user,
                password=os_pass,
                index_alias=_V1_OS_ALIAS,
                client=read_client,
            )

            # 1. Expired monotonic query budget pre-dispatch -> 0 live calls
            spy.clear()
            with pytest.raises(RCAContextAssemblyError) as exp_topo:
                await assemble_rca_context(
                    request=req,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(provider=neo4j),
                        metrics=live_vm,
                        logs=live_os,
                    ),
                    remaining_query_budget_seconds=0.0,
                )
            assert exp_topo.value.failure.stage == "CONTEXT"
            assert exp_topo.value.failure.code == FailureCode.CONTEXT_FAILURE
            assert exp_topo.value.failure.recoverable is True
            assert len(spy.records) == 0

            res_zero = await assemble_rca_context(
                request=req,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snap),
                    metrics=live_vm,
                    logs=live_os,
                ),
                remaining_query_budget_seconds=0.0,
            )
            _assert_v1_bounds_and_roundtrip(res_zero, policy)
            assert len(spy.records) == 0
            for prov in (RCAProviderId.VICTORIAMETRICS, RCAProviderId.OPENSEARCH_LOGS):
                d = next(x for x in res_zero.diagnostics if x.provider == prov)
                assert d.requests_dispatched == 0
                assert d.failure is not None and d.failure.recoverable is True

            # 2. Real wall-clock socket timeout via live delaying proxy (0 retries, caller handle stays open)
            timeout_hits = {"count": 0}

            async def slow_vm_proxy(
                method: str,
                path: str,
                headers: dict[str, str],
                body: bytes,
                writer: asyncio.StreamWriter,
            ) -> None:
                timeout_hits["count"] += 1
                await asyncio.sleep(2.5)

            async with _LocalAsyncHttpProxy(slow_vm_proxy) as slow_proxy:
                slow_vm = ScopedMetricReader(
                    base_url=slow_proxy.base_url, client=read_client
                )
                t0 = time.monotonic()
                res_to = await assemble_rca_context(
                    request=req,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(snapshot=snap),
                        metrics=slow_vm,
                        logs=live_os,
                    ),
                    remaining_query_budget_seconds=0.25,
                )
                wall = time.monotonic() - t0
                assert wall < 1.8
                _assert_v1_bounds_and_roundtrip(res_to, policy)
                diag_to = {d.provider: d for d in res_to.diagnostics}
                assert timeout_hits["count"] == 1
                assert diag_to[RCAProviderId.VICTORIAMETRICS].requests_dispatched == 1
                assert diag_to[RCAProviderId.VICTORIAMETRICS].failure is not None
                assert (
                    diag_to[RCAProviderId.VICTORIAMETRICS].failure.recoverable is True
                )
                assert not read_client.is_closed

            # 3. Live in-flight asyncio.CancelledError preserves caller Neo4j & httpx handles open
            in_flight = asyncio.Event()
            release_proxy = asyncio.Event()

            async def blocking_os_proxy(
                method: str,
                path: str,
                headers: dict[str, str],
                body: bytes,
                writer: asyncio.StreamWriter,
            ) -> None:
                in_flight.set()
                try:
                    await asyncio.wait_for(release_proxy.wait(), timeout=5.0)
                except asyncio.TimeoutError:
                    pass

            async with _LocalAsyncHttpProxy(blocking_os_proxy) as cancel_proxy:
                cancel_os = ScopedEvidenceReader(
                    base_url=cancel_proxy.base_url,
                    user=None,
                    password=None,
                    index_alias=_V1_OS_ALIAS,
                    client=read_client,
                )
                task = asyncio.create_task(
                    assemble_rca_context(
                        request=req,
                        providers=RCAContextProviders(
                            topology=PinnedTopologySource(provider=neo4j),
                            metrics=live_vm,
                            logs=cancel_os,
                        ),
                    )
                )
                await asyncio.wait_for(in_flight.wait(), timeout=5.0)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                release_proxy.set()

            # Caller-owned handles remain open and immediately usable after cancellation
            assert not read_client.is_closed
            live_snap_after = await neo4j.get_snapshot()
            assert serialize_topology_snapshot(
                live_snap_after
            ) == serialize_topology_snapshot(snap)
            # Reader close() must NOT close caller-owned client
            await live_vm.close()
            await live_os.close()
            assert not read_client.is_closed

            # Reader-owned internal clients (client=None) ARE closed by reader.close()
            owned_vm = ScopedMetricReader(base_url=vm_url, client=None)
            owned_os = ScopedEvidenceReader(
                base_url=os_url,
                user=os_user,
                password=os_pass,
                index_alias=_V1_OS_ALIAS,
                client=None,
            )
            res_owned = await assemble_rca_context(
                request=req,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snap),
                    metrics=owned_vm,
                    logs=owned_os,
                ),
            )
            _assert_v1_bounds_and_roundtrip(res_owned, policy)
            assert owned_vm._client is not None and not owned_vm._client.is_closed
            assert owned_os._client is not None and not owned_os._client.is_closed
            internal_vm_c = owned_vm._client
            internal_os_c = owned_os._client
            await owned_vm.close()
            await owned_os.close()
            assert internal_vm_c.is_closed and owned_vm._client is None
            assert internal_os_c.is_closed and owned_os._client is None
        finally:
            await neo4j.close()


@pytest.mark.asyncio
async def test_v1_09_live_cleanup_ownership_on_mid_run_failure_and_source_invariance() -> (
    None
):
    """Task 5.4-V1: Mid-run failure cleanup across Neo4j, VictoriaMetrics & OpenSearch + baseline invariance."""
    vm_url = _v1_vm_url()
    os_url, _, _, auth = _v1_os_config()
    ledger = _LiveCleanupLedger(vm_url=vm_url, os_url=os_url)

    async with httpx.AsyncClient(timeout=20.0, auth=auth) as admin_client:
        await _require_approved_live_services(admin_client)
        neo4j = _neo4j_provider()
        try:
            canon_before = serialize_topology_snapshot(await neo4j.get_snapshot())
            os_count_before = int(
                (
                    await admin_client.post(
                        f"{os_url}/{_V1_OS_ALIAS}/_count",
                        json={"query": {"match_all": {}}},
                    )
                ).json()["count"]
            )

            started = datetime(2026, 7, 9, 10, 5, 0, tzinfo=timezone.utc)
            window_start = started - timedelta(seconds=60)
            window_end = started + timedelta(seconds=60)
            disp_tid = uuid4()
            disp_vm_run = uuid4()
            disp_os_run = uuid4()
            svc_x = uuid4()

            disp_snap = TopologySnapshot.create(
                version=TopologyVersion(topology_id=disp_tid, topology_version="1.0.0"),
                nodes=[
                    TopologyServiceNode(
                        service_id=svc_x,
                        name="cleanup-probe-svc",
                        service_type=ServiceType.API,
                    )
                ],
                edges=[],
            )

            cleanup_summary: dict[str, int] = {}
            with pytest.raises(RuntimeError, match="simulated mid-run failure"):
                try:
                    ledger.track_neo4j(disp_tid)
                    await _v1_seed_neo4j_topology(disp_snap)

                    ledger.track_vm(disp_vm_run, window_start, window_end)
                    await _v1_seed_vm_bulk(
                        admin_client,
                        vm_url=vm_url,
                        run_id=disp_vm_run,
                        rows=[
                            _v1_vm_row(
                                metric_name="simulated_cpu_utilization_pct",
                                service="cleanup-probe-svc",
                                tenant_id=uuid4(),
                                environment="production",
                                run_id=disp_vm_run,
                                event_id=uuid4(),
                                ts=started,
                                value=81.0,
                            )
                        ],
                        window_start=window_start,
                        window_end=window_end,
                    )

                    ledger.track_os(disp_os_run)
                    await _v1_seed_os_bulk(
                        admin_client,
                        os_url=os_url,
                        run_id=disp_os_run,
                        docs=[
                            _v1_os_doc(
                                event_id=uuid4(),
                                tenant_id=uuid4(),
                                environment="production",
                                service="cleanup-probe-svc",
                                event_type=_V1EventType.LOG,
                                severity=EventSeverity.ERROR,
                                ts=started,
                                run_id=disp_os_run,
                                payload={"status_code": 500, "outcome": "error"},
                            )
                        ],
                    )
                    raise RuntimeError("simulated mid-run failure")
                finally:
                    cleanup_summary = await ledger.cleanup_and_verify(admin_client)

            assert cleanup_summary == {
                "vm_runs_cleaned": 1,
                "os_runs_cleaned": 1,
                "neo4j_topologies_cleaned": 1,
            }
            # Canonical Neo4j snapshot & pre-existing OpenSearch doc count preserved exactly
            assert (
                serialize_topology_snapshot(await neo4j.get_snapshot()) == canon_before
            )
            os_count_after = int(
                (
                    await admin_client.post(
                        f"{os_url}/{_V1_OS_ALIAS}/_count",
                        json={"query": {"match_all": {}}},
                    )
                ).json()["count"]
            )
            assert os_count_after == os_count_before
        finally:
            await neo4j.close()
