"""Task 4.13-I1/I2: authoritative runtime and durable operation instrumentation.

Verifies authoritative single-owner observability hooks in
``CorrelationRuntimeCoordinator`` and ``run_controlled_correlation_runtime``
against approved Task 4.13-A1-R1, C1-R2, and O1-R1 contracts on real production
correlation paths without starting live Kafka, PostgreSQL, or Neo4j.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import threading
import time
from typing import Any
from uuid import UUID

from aiokafka import TopicPartition
import pytest

from app.anomaly.models import AnomalySignal
from app.anomaly.serialization import to_canonical_telemetry_event
from app.correlation import (
    aggregate as aggregate_mod,
    grouping as grouping_mod,
    persistence_service as persistence_service_mod,
    runtime as runtime_mod,
    scoring as scoring_mod,
)
from app.correlation.consumer import (
    AnomalyDedupeStore,
    DedupeReservationOutcome,
    InMemoryAnomalyDedupeStore,
)
from app.correlation.dispatch_service import (
    DispatchConfig,
    IncidentDispatchService,
)
from app.correlation.errors import (
    AnomalyDedupeCapacityError,
    AnomalyIdentityConflictError,
    GroupingInputError,
    TopologyProviderError,
)
from app.correlation.models import TopologySnapshotReference
from app.correlation.observability import (
    CorrelationFailureCategory,
    CorrelationObservabilityCollector,
    CorrelationObservabilityContext,
    CorrelationOperationRecord,
    CorrelationStage,
    ExecutionMode,
    InstrumentedAnomalyIntakeProcessor,
    OperationStatus,
    StructlogObservabilitySink,
    serialize_failure_record,
    serialize_operation_record,
)
from app.correlation.runtime import (
    CorrelationRuntimeConfig,
    CorrelationRuntimeCoordinator,
    CorrelationRuntimeRunStatus,
    PersistenceDisposition,
    RuntimeCapacityError,
    RuntimeInputValidationError,
    RuntimeOffsetCommitError,
    RuntimeRecoveryInputError,
    RuntimeStartupError,
    check_correlation_runtime_readiness,
    run_controlled_correlation_runtime,
)
from app.correlation.serialization import serialize_incident_aggregate
from app.correlation.topology import TopologyProvider, TopologySnapshot
from app.correlation.topology_canonical import CanonicalTopologyProvider
from app.telemetry.topics import KafkaTopic
from app.telemetry.transport.consumer import TelemetryEnvelope
from app.telemetry.transport.serialization import (
    TelemetryExecutionContext,
    construct_kafka_key,
)
from tests.test_correlation_publication import (
    PINNED_SIGNALS,
    PINNED_TOPOLOGY_CAPTURED_AT,
    PINNED_TOPOLOGY_FINGERPRINT,
    PINNED_TOPOLOGY_ID,
    PINNED_TOPOLOGY_VERSION,
)
from tests.test_correlation_runtime import (
    ANOMALY_PRODUCER_VERSION,
    PINNED_FIX01_PLAN_SHA256,
    FakeConsumerRecord,
    FakeHistoryReader,
    FakeKafkaConsumer,
    InMemorySharedDatabase,
    RecordingPublisher,
    RecordingQuarantineSink,
    _build_plan_dict,
    _make_anomaly_kafka_record,
    _make_fix01_materials,
    _pinned_topology_ref,
    _source_entry,
    _utc,
)
from tests import test_correlation_dispatch as dispatch_tests
from tests import test_correlation_persistence_service as persistence_tests
from tests import test_correlation_publisher as publisher_tests

i2_context = dispatch_tests.fix01_context

CODE_REV = "35123834005cc2a4d722340f3b2d4bf2a5a97944"
TP0 = TopicPartition(KafkaTopic.ANOMALIES.value, 0)
TP1 = TopicPartition(KafkaTopic.ANOMALIES.value, 1)


def _pinned_signal(name: str) -> AnomalySignal:
    return AnomalySignal.model_validate_json(json.dumps(PINNED_SIGNALS[name]))


async def _noop_verify_role(_session: Any) -> None:
    return None


def _wire_db(
    monkeypatch: pytest.MonkeyPatch, db: InMemorySharedDatabase
) -> tuple[IncidentDispatchService, RecordingPublisher]:
    monkeypatch.setattr(
        persistence_service_mod,
        "SqlAlchemyIncidentPersistenceRepository",
        db.make_persistence_repo,
    )
    monkeypatch.setattr(
        persistence_service_mod,
        "_verify_role_and_isolation",
        _noop_verify_role,
    )
    pub = RecordingPublisher()
    svc = IncidentDispatchService(
        session_factory=db.session_factory,
        publisher=pub,
        config=DispatchConfig(max_dispatch_attempts=3),
        repository_factory=db.dispatch_store.make_repo,
        verify_role_fn=_noop_verify_role,
    )
    return svc, pub


class RaisingTopologyProvider(TopologyProvider):
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    async def get_snapshot(
        self, *, expected_version: str | None = None
    ) -> TopologySnapshot:
        raise self._exc


class RaisingSyncSink:
    def __init__(self) -> None:
        self.closed = False
        self.calls = 0

    def emit_operation(self, record: CorrelationOperationRecord) -> None:
        self.calls += 1
        raise RuntimeError("sync sink failure with secret=topsecret")

    def emit_failure(self, record: Any) -> None:
        self.calls += 1
        raise RuntimeError("sync sink failure on failure record")

    def flush(self) -> None:
        raise RuntimeError("sync flush failure")

    def close(self) -> None:
        self.closed = True


class StalledCancellationResistantAsyncSink:
    def __init__(self, release: threading.Event) -> None:
        self._release = release
        self.closed = False
        self.started = threading.Event()

    async def _stall(self) -> None:
        self.started.set()
        while not self._release.is_set():
            try:
                await asyncio.sleep(0.05)
            except asyncio.CancelledError:
                continue

    async def emit_operation(self, record: CorrelationOperationRecord) -> None:
        await self._stall()

    async def emit_failure(self, record: Any) -> None:
        await self._stall()

    async def flush(self) -> None:
        await self._stall()

    async def close(self) -> None:
        self.closed = True


class RecordingStructlogLogger:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, Any]]] = []

    def info(self, event: str, **kwargs: Any) -> None:
        self.events.append(("info", event, dict(kwargs)))

    def error(self, event: str, **kwargs: Any) -> None:
        self.events.append(("error", event, dict(kwargs)))


def _stage_counts(
    collector: CorrelationObservabilityCollector,
) -> dict[str, dict[str, int]]:
    ops = collector.snapshot_operations()
    fails = collector.snapshot_failures()
    out: dict[str, dict[str, int]] = {}
    for stage in CorrelationStage:
        s_ops = [op for op in ops if op.stage is stage]
        s_fails = [f for f in fails if f.stage is stage]
        out[stage.value] = {
            "success_ops": sum(
                1 for op in s_ops if op.status is OperationStatus.SUCCESS
            ),
            "failure_ops": sum(
                1 for op in s_ops if op.status is OperationStatus.FAILURE
            ),
            "failure_records": len(s_fails),
        }
    return out


# ============================================================================
# 1. OBS-FIX-01 HAPPY PATH: CARDINALITIES, METRICS, PROVENANCE, UNCHANGED DECISIONS
# ============================================================================


@pytest.mark.asyncio
async def test_i1_01_obs_fix01_happy_path_cardinalities_metrics_context_and_unchanged_decisions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rec1, rec2, plan, plan_sha = _make_fix01_materials()
    assert plan_sha == PINNED_FIX01_PLAN_SHA256
    s1 = _pinned_signal("S1")
    s2 = _pinned_signal("S2")
    expected_topo = _pinned_topology_ref()
    provider = CanonicalTopologyProvider()
    expected_snap = await provider.get_snapshot(
        expected_version=expected_topo.topology_version
    )

    # Control run: observability=None
    db_ctrl = InMemorySharedDatabase()
    dispatch_ctrl, pub_ctrl = _wire_db(monkeypatch, db_ctrl)
    consumer_ctrl = FakeKafkaConsumer(
        batches=[[rec1, rec2]],
        assigned_partitions=[TP0, TP1],
        initial_committed={TP0: 10, TP1: 20},
    )
    result_ctrl = await run_controlled_correlation_runtime(
        plan=plan,
        expected_plan_sha256=plan_sha,
        session_factory=db_ctrl.session_factory,
        dispatch_service=dispatch_ctrl,
        topology_provider=provider,
        expected_topology=expected_topo,
        consumer=consumer_ctrl,
        persistence_repo_factory=db_ctrl.make_persistence_repo,
        verify_role_fn=_noop_verify_role,
    )

    # Instrumented run: preflight readiness + idempotent start + full 2-tick plan
    db_obs = InMemorySharedDatabase()
    dispatch_obs, pub_obs = _wire_db(monkeypatch, db_obs)
    consumer_obs = FakeKafkaConsumer(
        batches=[[rec1, rec2]],
        assigned_partitions=[TP0, TP1],
        initial_committed={TP0: 10, TP1: 20},
    )
    collector = CorrelationObservabilityCollector(sync_sink=None)
    corr_id = "obs-fix-01-corr"

    # Preflight readiness must emit ZERO operational stage records
    readiness = await check_correlation_runtime_readiness(
        session_factory=db_obs.session_factory,
        topology_provider=provider,
        expected_topology=expected_topo,
        kafka_consumer_factory=lambda **_kw: FakeKafkaConsumer(
            batches=[], assigned_partitions=[TP0, TP1]
        ),
        verify_db_fn=_noop_verify_role,
        observability=collector,
    )
    assert readiness.ready is True
    assert readiness.components["observability"]["healthy"] is True
    assert collector.summary().total_operations_recorded == 0
    assert collector.summary().total_failures_recorded == 0

    coordinator = CorrelationRuntimeCoordinator(
        session_factory=db_obs.session_factory,
        dispatch_service=dispatch_obs,
        topology_provider=provider,
        expected_topology=expected_topo,
        consumer=consumer_obs,
        persistence_repo_factory=db_obs.make_persistence_repo,
        verify_role_fn=_noop_verify_role,
        observability=collector,
        code_revision=CODE_REV,
        correlation_id=corr_id,
    )
    snap1 = await coordinator.start()
    snap2 = await coordinator.start()  # Idempotent READY must emit 0 records
    assert snap1 is snap2
    assert _stage_counts(collector)["topology_snapshot"] == {
        "success_ops": 1,
        "failure_ops": 0,
        "failure_records": 0,
    }

    result_obs = await coordinator.run_plan(plan=plan, expected_plan_sha256=plan_sha)
    await coordinator.shutdown()
    assert collector.summary().closed is False

    # I2 adds durable stages; the approved I1 cardinalities remain exact.
    counts = _stage_counts(collector)
    assert counts == {
        "topology_snapshot": {
            "success_ops": 1,
            "failure_ops": 0,
            "failure_records": 0,
        },
        "anomaly_intake": {"success_ops": 2, "failure_ops": 0, "failure_records": 0},
        "candidate_scoring": {
            "success_ops": 2,
            "failure_ops": 0,
            "failure_records": 0,
        },
        "grouping": {"success_ops": 2, "failure_ops": 0, "failure_records": 0},
        "persistence": {"success_ops": 2, "failure_ops": 0, "failure_records": 0},
        "blast_radius": {"success_ops": 2, "failure_ops": 0, "failure_records": 0},
        "publication": {"success_ops": 2, "failure_ops": 0, "failure_records": 0},
        "evaluation": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
    }
    summary = collector.summary()
    assert summary.total_operations_recorded == 13
    assert summary.total_failures_recorded == 0

    ops = collector.snapshot_operations()
    topo_ops = [o for o in ops if o.stage is CorrelationStage.TOPOLOGY_SNAPSHOT]
    intake_ops = [o for o in ops if o.stage is CorrelationStage.ANOMALY_INTAKE]
    score_ops = [o for o in ops if o.stage is CorrelationStage.CANDIDATE_SCORING]
    group_ops = [o for o in ops if o.stage is CorrelationStage.GROUPING]

    # Verify topology_snapshot metrics and minimum_success_provenance
    topo_op = topo_ops[0]
    assert topo_op.metrics is not None
    assert topo_op.metrics.node_count == len(expected_snap.nodes)
    assert topo_op.metrics.edge_count == len(expected_snap.edges)
    assert topo_op.context is not None
    assert topo_op.context.correlation_id == corr_id
    assert topo_op.context.topology_id == UUID(PINNED_TOPOLOGY_ID)
    assert topo_op.context.topology_version == PINNED_TOPOLOGY_VERSION
    assert topo_op.context.topology_snapshot_fingerprint == PINNED_TOPOLOGY_FINGERPRINT
    assert topo_op.context.code_revision == CODE_REV
    assert topo_op.context.incident_id is None
    assert topo_op.context.incident_revision is None

    # Verify anomaly_intake metrics and full provenance
    for sig, iop in zip((s1, s2), intake_ops, strict=True):
        assert iop.metrics is not None
        assert iop.metrics.validated_count == 1
        assert iop.metrics.deduplicated_count == 0
        assert iop.metrics.quarantined_count == 0
        assert iop.context is not None
        assert iop.context.correlation_id == corr_id
        assert iop.context.tenant_id == sig.tenant_id
        assert iop.context.environment == sig.environment
        assert iop.context.run_id == sig.run_id
        assert iop.context.scenario_id == sig.scenario_id
        assert iop.context.scenario_version == sig.scenario_version
        assert iop.context.seed == sig.seed
        assert iop.context.reproducibility_key == sig.reproducibility_key
        assert iop.context.signal_id == sig.signal_id
        assert iop.context.signal_fingerprint is not None
        assert iop.context.code_revision == CODE_REV
        assert iop.context.execution_mode is ExecutionMode.LIVE
        assert iop.context.incident_id is None
        assert iop.context.incident_revision is None

    # Verify candidate_scoring batch metrics (Tick 1 singleton=0 pairs, Tick 2=1 pair accepted)
    assert score_ops[0].metrics is not None
    assert score_ops[0].metrics.pair_count == 0
    assert score_ops[0].metrics.accepted_count == 0
    assert score_ops[1].metrics is not None
    assert score_ops[1].metrics.pair_count == 1
    assert score_ops[1].metrics.accepted_count == 1
    for sop in score_ops:
        assert sop.context is not None
        assert sop.context.correlation_id == corr_id
        assert sop.context.tenant_id == s1.tenant_id
        assert sop.context.environment == s1.environment
        assert sop.context.run_id == s1.run_id
        assert sop.context.scenario_id == s1.scenario_id
        assert sop.context.topology_version == PINNED_TOPOLOGY_VERSION
        assert sop.context.topology_snapshot_fingerprint == PINNED_TOPOLOGY_FINGERPRINT
        assert sop.context.config_version == plan["config"]["policy_version"]
        assert sop.context.config_fingerprint == plan["config_sha256"]
        assert sop.context.code_revision == CODE_REV
        assert sop.context.incident_id is None

    # Verify grouping metrics & exact result_fingerprint (0 probe duplicates)
    assert group_ops[0].metrics is not None
    assert group_ops[0].metrics.group_count == 1
    assert group_ops[0].metrics.member_count == 1
    assert group_ops[0].metrics.rejected_edge_count == 0
    assert group_ops[0].context is not None
    assert (
        group_ops[0].context.semantic_fingerprint
        == result_obs.evaluations[0].grouping_result.result_fingerprint
    )
    assert group_ops[1].metrics is not None
    assert group_ops[1].metrics.group_count == 1
    assert group_ops[1].metrics.member_count == 2
    assert group_ops[1].metrics.rejected_edge_count == 0
    assert group_ops[1].context is not None
    assert (
        group_ops[1].context.semantic_fingerprint
        == result_obs.evaluations[1].grouping_result.result_fingerprint
    )

    # Every recorded operation round-trips through strict canonical serialization
    for op in ops:
        assert len(serialize_operation_record(op)) > 0

    # Unchanged business decisions vs observability=None control
    assert (
        result_obs.status == result_ctrl.status == CorrelationRuntimeRunStatus.COMPLETED
    )
    assert result_obs.plan_sha256 == result_ctrl.plan_sha256
    assert result_obs.run_id == result_ctrl.run_id
    assert (
        result_obs.topology_snapshot_fingerprint
        == result_ctrl.topology_snapshot_fingerprint
    )
    assert [e.grouping_result.result_fingerprint for e in result_obs.evaluations] == [
        e.grouping_result.result_fingerprint for e in result_ctrl.evaluations
    ]
    assert [
        (r.incident_id, r.revision, r.revision_fingerprint, r.persistence_disposition)
        for r in result_obs.revisions
    ] == [
        (r.incident_id, r.revision, r.revision_fingerprint, r.persistence_disposition)
        for r in result_ctrl.revisions
    ]
    assert {
        k: serialize_incident_aggregate(v) for k, v in db_obs.incidents.items()
    } == {k: serialize_incident_aggregate(v) for k, v in db_ctrl.incidents.items()}
    assert [p.kafka_value for p in pub_obs.published] == [
        p.kafka_value for p in pub_ctrl.published
    ]


# ============================================================================
# 2. OBS-FIX-02 POST-ACK HISTORY REREAD & DUPLICATE DELIVERY
# ============================================================================


@pytest.mark.asyncio
async def test_i1_02_obs_fix02_history_reread_single_count_and_execution_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rec1, rec2, plan, plan_sha = _make_fix01_materials()
    expected_topo = _pinned_topology_ref()
    provider = CanonicalTopologyProvider()

    # Run 1 establishes committed offsets (TP0=11, TP1=21) and durable Rev 1 & Rev 2
    db = InMemorySharedDatabase()
    dispatch_svc, _ = _wire_db(monkeypatch, db)
    consumer1 = FakeKafkaConsumer(
        batches=[[rec1, rec2]],
        assigned_partitions=[TP0, TP1],
        initial_committed={TP0: 10, TP1: 20},
    )
    res1 = await run_controlled_correlation_runtime(
        plan=plan,
        expected_plan_sha256=plan_sha,
        session_factory=db.session_factory,
        dispatch_service=dispatch_svc,
        topology_provider=provider,
        expected_topology=expected_topo,
        consumer=consumer1,
        persistence_repo_factory=db.make_persistence_repo,
        verify_role_fn=_noop_verify_role,
    )
    assert res1.status is CorrelationRuntimeRunStatus.COMPLETED
    assert consumer1.committed_positions[TP0] == 11
    assert consumer1.committed_positions[TP1] == 21

    # Run 2: fresh coordinator reads already-committed offsets from history_reader
    history_reader = FakeHistoryReader(
        {
            (rec1.topic, rec1.partition, rec1.offset): rec1,
            (rec2.topic, rec2.partition, rec2.offset): rec2,
        }
    )
    consumer2 = FakeKafkaConsumer(
        batches=[],
        assigned_partitions=[TP0, TP1],
        initial_committed={TP0: 11, TP1: 21},
    )
    collector = CorrelationObservabilityCollector(sync_sink=None)
    res2 = await run_controlled_correlation_runtime(
        plan=plan,
        expected_plan_sha256=plan_sha,
        session_factory=db.session_factory,
        dispatch_service=dispatch_svc,
        topology_provider=provider,
        expected_topology=expected_topo,
        consumer=consumer2,
        history_reader=history_reader,
        persistence_repo_factory=db.make_persistence_repo,
        verify_role_fn=_noop_verify_role,
        observability=collector,
        code_revision=CODE_REV,
        correlation_id="obs-fix-02-reread",
    )
    assert res2.status is CorrelationRuntimeRunStatus.COMPLETED
    assert history_reader.commit_calls == 0
    assert all(
        r.persistence_disposition is PersistenceDisposition.VERIFIED_HISTORICAL_REPLAY
        for r in res2.revisions
    )

    counts = _stage_counts(collector)
    assert counts["topology_snapshot"] == {
        "success_ops": 1,
        "failure_ops": 0,
        "failure_records": 0,
    }
    assert counts["anomaly_intake"] == {
        "success_ops": 2,
        "failure_ops": 0,
        "failure_records": 0,
    }
    assert counts["candidate_scoring"] == {
        "success_ops": 2,
        "failure_ops": 0,
        "failure_records": 0,
    }
    assert counts["grouping"] == {
        "success_ops": 2,
        "failure_ops": 0,
        "failure_records": 0,
    }
    intake_ops = [
        o
        for o in collector.snapshot_operations()
        if o.stage is CorrelationStage.ANOMALY_INTAKE
    ]
    assert len(intake_ops) == 2
    assert all(
        o.context is not None
        and o.context.execution_mode is ExecutionMode.HISTORY_REREAD
        for o in intake_ops
    )


@pytest.mark.asyncio
async def test_i1_03_duplicate_delivery_in_plan_records_deduplicated_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    s1 = _pinned_signal("S1")
    rec1, inp1 = _make_anomaly_kafka_record(s1, partition=0, offset=0)
    rec1_dup, inp1_dup = _make_anomaly_kafka_record(s1, partition=0, offset=1)
    plan, plan_sha = _build_plan_dict(
        source_records=[
            _source_entry("d1", rec1, inp1),
            _source_entry("d1-dup", rec1_dup, inp1_dup),
        ],
        steps=[
            {
                "delivery_id": "d1",
                "logical_time": "2026-11-27T00:01:00Z",
                "op": "ingest",
            },
            {
                "delivery_id": "d1-dup",
                "logical_time": "2026-11-27T00:01:02Z",
                "op": "ingest",
            },
            {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
        ],
        run_end_logical_time="2026-11-27T00:01:05Z",
    )
    db = InMemorySharedDatabase()
    dispatch_svc, _ = _wire_db(monkeypatch, db)
    consumer = FakeKafkaConsumer(batches=[[rec1, rec1_dup]], assigned_partitions=[TP0])
    collector = CorrelationObservabilityCollector(sync_sink=None)

    res = await run_controlled_correlation_runtime(
        plan=plan,
        expected_plan_sha256=plan_sha,
        session_factory=db.session_factory,
        dispatch_service=dispatch_svc,
        topology_provider=CanonicalTopologyProvider(),
        expected_topology=_pinned_topology_ref(),
        consumer=consumer,
        persistence_repo_factory=db.make_persistence_repo,
        verify_role_fn=_noop_verify_role,
        observability=collector,
        code_revision=CODE_REV,
        correlation_id="dup-delivery-test",
    )
    assert res.status is CorrelationRuntimeRunStatus.COMPLETED
    intake_ops = [
        o
        for o in collector.snapshot_operations()
        if o.stage is CorrelationStage.ANOMALY_INTAKE
    ]
    assert len(intake_ops) == 2
    assert intake_ops[0].metrics is not None
    assert intake_ops[0].metrics.validated_count == 1
    assert intake_ops[0].metrics.deduplicated_count == 0
    assert intake_ops[1].metrics is not None
    assert intake_ops[1].metrics.validated_count == 0
    assert intake_ops[1].metrics.deduplicated_count == 1
    assert _stage_counts(collector)["candidate_scoring"]["success_ops"] == 1
    assert _stage_counts(collector)["grouping"]["success_ops"] == 1


# ============================================================================
# 3. OBS-FIX-06A MALFORMED INPUT (QUARANTINED, FAIL-CLOSED, PRE-INGEST AUTH)
# ============================================================================


@pytest.mark.asyncio
async def test_i1_04_obs_fix06a_malformed_quarantined_fail_closed_and_pre_ingest_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    s1 = _pinned_signal("S1")
    bad_rec = FakeConsumerRecord(
        topic=KafkaTopic.ANOMALIES.value,
        partition=0,
        offset=0,
        key=b"bad-key",
        value=b'{"password":"secret_value","corrupt":true',
        headers=(),
    )
    rec1, inp1 = _make_anomaly_kafka_record(s1, partition=0, offset=1)
    plan, plan_sha = _build_plan_dict(
        source_records=[_source_entry("d1", rec1, inp1)],
        steps=[
            {
                "delivery_id": "d1",
                "logical_time": "2026-11-27T00:01:00Z",
                "op": "ingest",
            },
            {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
        ],
        run_end_logical_time="2026-11-27T00:01:05Z",
    )
    expected_topo = _pinned_topology_ref()
    provider = CanonicalTopologyProvider()

    # Part A: Quarantined malformed input + valid S1
    db_q = InMemorySharedDatabase()
    dispatch_q, _ = _wire_db(monkeypatch, db_q)
    consumer_q = FakeKafkaConsumer(batches=[[bad_rec, rec1]], assigned_partitions=[TP0])
    q_sink = RecordingQuarantineSink()
    col_q = CorrelationObservabilityCollector(sync_sink=None)

    res_q = await run_controlled_correlation_runtime(
        plan=plan,
        expected_plan_sha256=plan_sha,
        session_factory=db_q.session_factory,
        dispatch_service=dispatch_q,
        topology_provider=provider,
        expected_topology=expected_topo,
        consumer=consumer_q,
        quarantine_sink=q_sink,
        persistence_repo_factory=db_q.make_persistence_repo,
        verify_role_fn=_noop_verify_role,
        observability=col_q,
        code_revision=CODE_REV,
        correlation_id="obs-fix-06a-quarantine",
    )
    assert res_q.status is CorrelationRuntimeRunStatus.COMPLETED
    assert len(res_q.quarantined_inputs) == 1
    assert len(q_sink.records) == 1
    assert _stage_counts(col_q) == {
        "topology_snapshot": {
            "success_ops": 1,
            "failure_ops": 0,
            "failure_records": 0,
        },
        "anomaly_intake": {"success_ops": 1, "failure_ops": 1, "failure_records": 1},
        "candidate_scoring": {
            "success_ops": 1,
            "failure_ops": 0,
            "failure_records": 0,
        },
        "grouping": {"success_ops": 1, "failure_ops": 0, "failure_records": 0},
        "persistence": {"success_ops": 1, "failure_ops": 0, "failure_records": 0},
        "blast_radius": {"success_ops": 1, "failure_ops": 0, "failure_records": 0},
        "publication": {"success_ops": 1, "failure_ops": 0, "failure_records": 0},
        "evaluation": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
    }
    fail_ops = [
        o
        for o in col_q.snapshot_operations()
        if o.stage is CorrelationStage.ANOMALY_INTAKE
        and o.status is OperationStatus.FAILURE
    ]
    assert len(fail_ops) == 1
    assert fail_ops[0].context is not None
    assert fail_ops[0].context.execution_mode is ExecutionMode.UNPLANNED_MALFORMED
    assert fail_ops[0].context.correlation_id == "obs-fix-06a-quarantine"
    assert fail_ops[0].context.run_id == UUID(plan["run_id"])
    assert fail_ops[0].metrics is not None
    assert fail_ops[0].metrics.quarantined_count == 1

    fail_recs = col_q.snapshot_failures()
    assert len(fail_recs) == 1
    assert fail_recs[0].category is CorrelationFailureCategory.HANDOFF_FAILURE
    assert "secret_value" not in fail_recs[0].failure_message
    assert len(serialize_failure_record(fail_recs[0])) > 0

    # Part B: Fail-closed malformed input (quarantine_sink=None)
    db_fc = InMemorySharedDatabase()
    dispatch_fc, _ = _wire_db(monkeypatch, db_fc)
    consumer_fc = FakeKafkaConsumer(
        batches=[[bad_rec, rec1]], assigned_partitions=[TP0]
    )
    col_fc = CorrelationObservabilityCollector(sync_sink=None)

    with pytest.raises(RuntimeInputValidationError) as exc_info:
        await run_controlled_correlation_runtime(
            plan=plan,
            expected_plan_sha256=plan_sha,
            session_factory=db_fc.session_factory,
            dispatch_service=dispatch_fc,
            topology_provider=provider,
            expected_topology=expected_topo,
            consumer=consumer_fc,
            quarantine_sink=None,
            persistence_repo_factory=db_fc.make_persistence_repo,
            verify_role_fn=_noop_verify_role,
            observability=col_fc,
            code_revision=CODE_REV,
            correlation_id="obs-fix-06a-fail-closed",
        )
    assert exc_info.value.__cause__ is not None
    assert _stage_counts(col_fc)["topology_snapshot"]["success_ops"] == 1
    assert _stage_counts(col_fc)["anomaly_intake"] == {
        "success_ops": 0,
        "failure_ops": 1,
        "failure_records": 1,
    }
    assert _stage_counts(col_fc)["candidate_scoring"]["success_ops"] == 0
    assert (
        col_fc.snapshot_failures()[0].category
        is CorrelationFailureCategory.HANDOFF_FAILURE
    )

    # Part C: Pre-ingest planned-record digest mismatch (must record exactly once)
    tampered_rec1 = FakeConsumerRecord(
        topic=rec1.topic,
        partition=rec1.partition,
        offset=rec1.offset,
        key=rec1.key,
        value=(rec1.value or b"") + b" ",
        headers=rec1.headers,
    )
    db_auth = InMemorySharedDatabase()
    dispatch_auth, _ = _wire_db(monkeypatch, db_auth)
    consumer_auth = FakeKafkaConsumer(
        batches=[[tampered_rec1]], assigned_partitions=[TP0]
    )
    col_auth = CorrelationObservabilityCollector(sync_sink=None)

    with pytest.raises(RuntimeRecoveryInputError):
        await run_controlled_correlation_runtime(
            plan=plan,
            expected_plan_sha256=plan_sha,
            session_factory=db_auth.session_factory,
            dispatch_service=dispatch_auth,
            topology_provider=provider,
            expected_topology=expected_topo,
            consumer=consumer_auth,
            persistence_repo_factory=db_auth.make_persistence_repo,
            verify_role_fn=_noop_verify_role,
            observability=col_auth,
            code_revision=CODE_REV,
            correlation_id="obs-fix-06a-auth",
        )
    assert _stage_counts(col_auth)["anomaly_intake"] == {
        "success_ops": 0,
        "failure_ops": 1,
        "failure_records": 1,
    }
    assert (
        col_auth.snapshot_failures()[0].category
        is CorrelationFailureCategory.HANDOFF_FAILURE
    )


# ============================================================================
# 4. OBS-FIX-06B DUPLICATE SIGNAL IDENTITY CONFLICT (RUNTIME & STANDALONE)
# ============================================================================


@pytest.mark.asyncio
async def test_i1_05_obs_fix06b_duplicate_signal_identity_conflict_runtime_and_standalone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sig_orig = _pinned_signal("S1")
    sig_conflict = sig_orig.model_copy(
        update={
            "anomaly_score": (
                min(1.0, sig_orig.anomaly_score + 0.05)
                if sig_orig.anomaly_score < 0.95
                else 0.5
            )
        }
    )
    rec1, inp1 = _make_anomaly_kafka_record(sig_orig, partition=0, offset=0)
    rec2, inp2 = _make_anomaly_kafka_record(sig_conflict, partition=0, offset=1)
    assert inp1.signal.signal_id == inp2.signal.signal_id
    assert inp1.semantic_fingerprint != inp2.semantic_fingerprint

    plan, plan_sha = _build_plan_dict(
        source_records=[
            _source_entry("d1", rec1, inp1),
            _source_entry("d2-conflict", rec2, inp2),
        ],
        steps=[
            {
                "delivery_id": "d1",
                "logical_time": "2026-11-27T00:01:00Z",
                "op": "ingest",
            },
            {
                "delivery_id": "d2-conflict",
                "logical_time": "2026-11-27T00:01:02Z",
                "op": "ingest",
            },
            {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
        ],
        run_end_logical_time="2026-11-27T00:01:05Z",
    )

    # Part A: Runtime run_plan conflict
    db = InMemorySharedDatabase()
    dispatch_svc, _ = _wire_db(monkeypatch, db)
    consumer = FakeKafkaConsumer(batches=[[rec1, rec2]], assigned_partitions=[TP0])
    col = CorrelationObservabilityCollector(sync_sink=None)

    with pytest.raises(AnomalyIdentityConflictError):
        await run_controlled_correlation_runtime(
            plan=plan,
            expected_plan_sha256=plan_sha,
            session_factory=db.session_factory,
            dispatch_service=dispatch_svc,
            topology_provider=CanonicalTopologyProvider(),
            expected_topology=_pinned_topology_ref(),
            consumer=consumer,
            persistence_repo_factory=db.make_persistence_repo,
            verify_role_fn=_noop_verify_role,
            observability=col,
            code_revision=CODE_REV,
            correlation_id="obs-fix-06b-runtime",
        )
    assert _stage_counts(col) == {
        "topology_snapshot": {
            "success_ops": 1,
            "failure_ops": 0,
            "failure_records": 0,
        },
        "anomaly_intake": {"success_ops": 1, "failure_ops": 1, "failure_records": 1},
        "candidate_scoring": {
            "success_ops": 0,
            "failure_ops": 0,
            "failure_records": 0,
        },
        "grouping": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "persistence": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "blast_radius": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "publication": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "evaluation": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
    }
    fail = col.snapshot_failures()[0]
    assert fail.category is CorrelationFailureCategory.IDENTITY_CONFLICT
    assert fail.failure_type == "AnomalyIdentityConflictError"
    assert fail.context is not None
    assert fail.context.signal_id == sig_orig.signal_id
    assert fail.context.signal_fingerprint == inp2.semantic_fingerprint

    # Part B: Dedupe store capacity failure -> HANDOFF_FAILURE
    class FullDedupeStore(AnomalyDedupeStore):
        async def reserve(
            self, signal_id: UUID, semantic_fingerprint: str
        ) -> DedupeReservationOutcome:
            raise AnomalyDedupeCapacityError("dedupe store full")

        async def complete(self, signal_id: UUID) -> None:
            return None

        async def release(self, signal_id: UUID) -> None:
            return None

    plan1, plan1_sha = _build_plan_dict(
        source_records=[_source_entry("d1", rec1, inp1)],
        steps=[
            {
                "delivery_id": "d1",
                "logical_time": "2026-11-27T00:01:00Z",
                "op": "ingest",
            },
            {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
        ],
        run_end_logical_time="2026-11-27T00:01:05Z",
    )
    db_cap = InMemorySharedDatabase()
    dispatch_cap, _ = _wire_db(monkeypatch, db_cap)
    col_cap = CorrelationObservabilityCollector(sync_sink=None)
    with pytest.raises(AnomalyDedupeCapacityError):
        await run_controlled_correlation_runtime(
            plan=plan1,
            expected_plan_sha256=plan1_sha,
            session_factory=db_cap.session_factory,
            dispatch_service=dispatch_cap,
            topology_provider=CanonicalTopologyProvider(),
            expected_topology=_pinned_topology_ref(),
            consumer=FakeKafkaConsumer(batches=[[rec1]], assigned_partitions=[TP0]),
            dedupe_store=FullDedupeStore(),
            persistence_repo_factory=db_cap.make_persistence_repo,
            verify_role_fn=_noop_verify_role,
            observability=col_cap,
            code_revision=CODE_REV,
            correlation_id="obs-fix-06b-dedupe-cap",
        )
    assert _stage_counts(col_cap)["anomaly_intake"] == {
        "success_ops": 0,
        "failure_ops": 1,
        "failure_records": 1,
    }
    assert (
        col_cap.snapshot_failures()[0].category
        is CorrelationFailureCategory.HANDOFF_FAILURE
    )

    # Part C: Standalone InstrumentedAnomalyIntakeProcessor cross-check
    def _to_envelope(signal: AnomalySignal, offset: int) -> TelemetryEnvelope:
        event = to_canonical_telemetry_event(signal)
        ctx = TelemetryExecutionContext(
            run_id=signal.run_id,
            scenario_id=signal.scenario_id,
            scenario_version=signal.scenario_version,
            reproducibility_key=signal.reproducibility_key,
            seed=signal.seed,
        )
        return TelemetryEnvelope(
            event=event,
            context=ctx,
            kafka_timestamp_ms=1_795_737_660_000,
            topic=KafkaTopic.ANOMALIES.value,
            partition=0,
            offset=offset,
            key=construct_kafka_key(event),
            consumed_at=datetime.now(timezone.utc),
            producer_version=ANOMALY_PRODUCER_VERSION,
        )

    col_sa = CorrelationObservabilityCollector(sync_sink=None)
    store_sa = InMemoryAnomalyDedupeStore(max_size=100)
    proc = InstrumentedAnomalyIntakeProcessor(
        dedupe_store=store_sa,
        downstream=lambda _item: None,
        observability=col_sa,
        observability_context=CorrelationObservabilityContext(
            correlation_id="obs-fix-06b-standalone",
            code_revision=CODE_REV,
        ),
    )
    await proc.process(_to_envelope(sig_orig, 0))
    with pytest.raises(AnomalyIdentityConflictError):
        await proc.process(_to_envelope(sig_conflict, 1))
    assert _stage_counts(col_sa)["anomaly_intake"] == {
        "success_ops": 1,
        "failure_ops": 1,
        "failure_records": 1,
    }
    assert (
        col_sa.snapshot_failures()[0].category
        is CorrelationFailureCategory.IDENTITY_CONFLICT
    )


# ============================================================================
# 5. OBS-FIX-07 TOPOLOGY PREFLIGHT, STARTUP FAILURE, AND PLAN MISMATCH
# ============================================================================


@pytest.mark.asyncio
async def test_i1_06_obs_fix07_topology_preflight_startup_and_plan_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = InMemorySharedDatabase()
    dispatch_svc, _ = _wire_db(monkeypatch, db)
    provider = CanonicalTopologyProvider()
    wrong_topo = TopologySnapshotReference(
        topology_id=UUID(PINNED_TOPOLOGY_ID),
        topology_version=PINNED_TOPOLOGY_VERSION,
        snapshot_fingerprint="0" * 64,
        captured_at=_utc(PINNED_TOPOLOGY_CAPTURED_AT),
        provider="canonical",
    )

    # Part A: Preflight readiness emits 0 records; coordinator.start() emits 1 TOPOLOGY_FAILURE
    col = CorrelationObservabilityCollector(sync_sink=None)
    readiness = await check_correlation_runtime_readiness(
        session_factory=db.session_factory,
        topology_provider=provider,
        expected_topology=wrong_topo,
        kafka_consumer_factory=lambda **_kw: FakeKafkaConsumer(
            batches=[], assigned_partitions=[TP0]
        ),
        verify_db_fn=_noop_verify_role,
        observability=col,
    )
    assert readiness.ready is False
    assert "TOPOLOGY_PIN_UNAVAILABLE_OR_MISMATCH" in readiness.error_codes
    assert col.summary().total_operations_recorded == 0
    assert col.summary().total_failures_recorded == 0

    coordinator = CorrelationRuntimeCoordinator(
        session_factory=db.session_factory,
        dispatch_service=dispatch_svc,
        topology_provider=provider,
        expected_topology=wrong_topo,
        consumer=FakeKafkaConsumer(batches=[], assigned_partitions=[TP0]),
        observability=col,
        code_revision=CODE_REV,
        correlation_id="obs-fix-07-mismatch",
    )
    with pytest.raises(RuntimeStartupError):
        await coordinator.start()
    assert _stage_counts(col) == {
        "topology_snapshot": {
            "success_ops": 0,
            "failure_ops": 1,
            "failure_records": 1,
        },
        "anomaly_intake": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "candidate_scoring": {
            "success_ops": 0,
            "failure_ops": 0,
            "failure_records": 0,
        },
        "grouping": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "persistence": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "blast_radius": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "publication": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "evaluation": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
    }
    assert (
        col.snapshot_failures()[0].category
        is CorrelationFailureCategory.TOPOLOGY_FAILURE
    )

    # Part B: Provider raises TopologyProviderError -> exact __cause__ preserved + 1 TOPOLOGY_FAILURE
    provider_err = TopologyProviderError("neo4j unreachable")
    col_prov = CorrelationObservabilityCollector(sync_sink=None)
    coord_prov = CorrelationRuntimeCoordinator(
        session_factory=db.session_factory,
        dispatch_service=dispatch_svc,
        topology_provider=RaisingTopologyProvider(provider_err),
        expected_topology=_pinned_topology_ref(),
        consumer=FakeKafkaConsumer(batches=[], assigned_partitions=[TP0]),
        observability=col_prov,
        code_revision=CODE_REV,
        correlation_id="obs-fix-07-provider",
    )
    with pytest.raises(RuntimeStartupError) as exc_info:
        await coord_prov.start()
    assert exc_info.value.__cause__ is provider_err
    assert _stage_counts(col_prov)["topology_snapshot"] == {
        "success_ops": 0,
        "failure_ops": 1,
        "failure_records": 1,
    }
    assert col_prov.snapshot_failures()[0].failure_type == "TopologyProviderError"

    # Part C: Consumer start fails AFTER topology succeeded -> 1 topology SUCCESS, 0 topology FAILURE
    class BrokenStartConsumer(FakeKafkaConsumer):
        async def start(self) -> None:
            raise RuntimeError("kafka broker unavailable")

    col_cons = CorrelationObservabilityCollector(sync_sink=None)
    coord_cons = CorrelationRuntimeCoordinator(
        session_factory=db.session_factory,
        dispatch_service=dispatch_svc,
        topology_provider=provider,
        expected_topology=_pinned_topology_ref(),
        consumer_factory=lambda *_a, **_kw: BrokenStartConsumer(
            batches=[], assigned_partitions=[TP0]
        ),
        observability=col_cons,
        code_revision=CODE_REV,
        correlation_id="obs-fix-07-consumer-fail",
    )
    with pytest.raises(RuntimeStartupError):
        await coord_cons.start()
    assert _stage_counts(col_cons)["topology_snapshot"] == {
        "success_ops": 1,
        "failure_ops": 0,
        "failure_records": 0,
    }
    assert col_cons.summary().total_failures_recorded == 0

    # Part D: Plan topology_reference mismatch in run_plan() -> 1 topology SUCCESS + 1 topology FAILURE
    s1 = _pinned_signal("S1")
    rec1, inp1 = _make_anomaly_kafka_record(s1, partition=0, offset=0)
    bad_plan, bad_plan_sha = _build_plan_dict(
        source_records=[_source_entry("d1", rec1, inp1)],
        steps=[
            {
                "delivery_id": "d1",
                "logical_time": "2026-11-27T00:01:00Z",
                "op": "ingest",
            },
            {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
        ],
        run_end_logical_time="2026-11-27T00:01:05Z",
        topology_ref_dict={
            "topology_captured_at": PINNED_TOPOLOGY_CAPTURED_AT,
            "topology_id": PINNED_TOPOLOGY_ID,
            "topology_snapshot_fingerprint": "f" * 64,
            "topology_version": PINNED_TOPOLOGY_VERSION,
        },
    )
    col_plan = CorrelationObservabilityCollector(sync_sink=None)
    with pytest.raises(RuntimeRecoveryInputError):
        await run_controlled_correlation_runtime(
            plan=bad_plan,
            expected_plan_sha256=bad_plan_sha,
            session_factory=db.session_factory,
            dispatch_service=dispatch_svc,
            topology_provider=provider,
            expected_topology=_pinned_topology_ref(),
            consumer=FakeKafkaConsumer(batches=[[rec1]], assigned_partitions=[TP0]),
            observability=col_plan,
            code_revision=CODE_REV,
            correlation_id="obs-fix-07-plan-mismatch",
        )
    assert _stage_counts(col_plan)["topology_snapshot"] == {
        "success_ops": 1,
        "failure_ops": 1,
        "failure_records": 1,
    }
    assert (
        col_plan.snapshot_failures()[0].category
        is CorrelationFailureCategory.TOPOLOGY_FAILURE
    )


# ============================================================================
# 6. OBS-FIX-08A SCORING FAILURE & OBS-FIX-08B GROUPING / PROBE / CAPACITY FAILURE
# ============================================================================


@pytest.mark.asyncio
async def test_i1_07_obs_fix08a_scoring_failure_preserves_exact_exception_and_cause(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    s1 = _pinned_signal("S1")
    s2 = _pinned_signal("S2")
    rec1, inp1 = _make_anomaly_kafka_record(s1, partition=0, offset=0)
    rec2, inp2 = _make_anomaly_kafka_record(s2, partition=0, offset=1)
    plan, plan_sha = _build_plan_dict(
        source_records=[
            _source_entry("d1", rec1, inp1),
            _source_entry("d2", rec2, inp2),
        ],
        steps=[
            {
                "delivery_id": "d1",
                "logical_time": "2026-11-27T00:01:00Z",
                "op": "ingest",
            },
            {
                "delivery_id": "d2",
                "logical_time": "2026-11-27T00:01:02Z",
                "op": "ingest",
            },
            {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
        ],
        run_end_logical_time="2026-11-27T00:01:05Z",
    )
    root_cause = ValueError("scoring weight overflow")
    sentinel = RuntimeError("candidate pair scoring crashed")
    sentinel.__cause__ = root_cause

    def _fail_score(*_args: Any, **_kwargs: Any) -> Any:
        raise sentinel

    monkeypatch.setattr(scoring_mod, "score_candidate_pair", _fail_score)

    db = InMemorySharedDatabase()
    dispatch_svc, _ = _wire_db(monkeypatch, db)
    col = CorrelationObservabilityCollector(sync_sink=None)

    with pytest.raises(RuntimeError) as exc_info:
        await run_controlled_correlation_runtime(
            plan=plan,
            expected_plan_sha256=plan_sha,
            session_factory=db.session_factory,
            dispatch_service=dispatch_svc,
            topology_provider=CanonicalTopologyProvider(),
            expected_topology=_pinned_topology_ref(),
            consumer=FakeKafkaConsumer(
                batches=[[rec1, rec2]], assigned_partitions=[TP0]
            ),
            persistence_repo_factory=db.make_persistence_repo,
            verify_role_fn=_noop_verify_role,
            observability=col,
            code_revision=CODE_REV,
            correlation_id="obs-fix-08a-scoring",
        )
    assert exc_info.value is sentinel
    assert exc_info.value.__cause__ is root_cause
    assert _stage_counts(col) == {
        "topology_snapshot": {
            "success_ops": 1,
            "failure_ops": 0,
            "failure_records": 0,
        },
        "anomaly_intake": {"success_ops": 2, "failure_ops": 0, "failure_records": 0},
        "candidate_scoring": {
            "success_ops": 0,
            "failure_ops": 1,
            "failure_records": 1,
        },
        "grouping": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "persistence": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "blast_radius": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "publication": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "evaluation": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
    }
    fail = col.snapshot_failures()[0]
    assert fail.category is CorrelationFailureCategory.SCORING_FAILURE
    assert fail.failure_type == "RuntimeError"
    assert fail.context is not None
    assert fail.context.correlation_id == "obs-fix-08a-scoring"


@pytest.mark.asyncio
async def test_i1_08_obs_fix08b_grouping_failure_probe_failure_and_capacity_limits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    s1 = _pinned_signal("S1")
    s2 = _pinned_signal("S2")
    rec1, inp1 = _make_anomaly_kafka_record(s1, partition=0, offset=0)
    rec2, inp2 = _make_anomaly_kafka_record(s2, partition=0, offset=1)
    plan2, plan2_sha = _build_plan_dict(
        source_records=[
            _source_entry("d1", rec1, inp1),
            _source_entry("d2", rec2, inp2),
        ],
        steps=[
            {
                "delivery_id": "d1",
                "logical_time": "2026-11-27T00:01:00Z",
                "op": "ingest",
            },
            {
                "delivery_id": "d2",
                "logical_time": "2026-11-27T00:01:02Z",
                "op": "ingest",
            },
            {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
        ],
        run_end_logical_time="2026-11-27T00:01:05Z",
    )

    # Part A: Authoritative cohort grouping fails while late-disposition probes succeed (0 probe ops)
    real_group = grouping_mod.group_candidate_signals
    root_cause = ValueError("corrupt edge graph")
    sentinel_group = GroupingInputError("authoritative grouping failed")
    sentinel_group.__cause__ = root_cause

    def _fail_authoritative_group(
        signals: Any, pair_evidence: Any, **kwargs: Any
    ) -> Any:
        if len(signals) == 1 and not pair_evidence:
            return real_group(signals, pair_evidence, **kwargs)
        raise sentinel_group

    monkeypatch.setattr(
        grouping_mod, "group_candidate_signals", _fail_authoritative_group
    )

    db_a = InMemorySharedDatabase()
    dispatch_a, _ = _wire_db(monkeypatch, db_a)
    col_a = CorrelationObservabilityCollector(sync_sink=None)
    with pytest.raises(GroupingInputError) as exc_a:
        await run_controlled_correlation_runtime(
            plan=plan2,
            expected_plan_sha256=plan2_sha,
            session_factory=db_a.session_factory,
            dispatch_service=dispatch_a,
            topology_provider=CanonicalTopologyProvider(),
            expected_topology=_pinned_topology_ref(),
            consumer=FakeKafkaConsumer(
                batches=[[rec1, rec2]], assigned_partitions=[TP0]
            ),
            persistence_repo_factory=db_a.make_persistence_repo,
            verify_role_fn=_noop_verify_role,
            observability=col_a,
            code_revision=CODE_REV,
            correlation_id="obs-fix-08b-group",
        )
    assert exc_a.value is sentinel_group
    assert exc_a.value.__cause__ is root_cause
    assert _stage_counts(col_a) == {
        "topology_snapshot": {
            "success_ops": 1,
            "failure_ops": 0,
            "failure_records": 0,
        },
        "anomaly_intake": {"success_ops": 2, "failure_ops": 0, "failure_records": 0},
        "candidate_scoring": {
            "success_ops": 1,
            "failure_ops": 0,
            "failure_records": 0,
        },
        "grouping": {"success_ops": 0, "failure_ops": 1, "failure_records": 1},
        "persistence": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "blast_radius": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "publication": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
        "evaluation": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
    }
    assert (
        col_a.snapshot_failures()[0].category
        is CorrelationFailureCategory.GROUPING_FAILURE
    )

    # Part B: Late-disposition probe raises unexpectedly -> 1 grouping FAILURE, 0 scoring ops
    sentinel_probe = GroupingInputError("unexpected probe failure")

    def _fail_probe(*_args: Any, **_kwargs: Any) -> Any:
        raise sentinel_probe

    monkeypatch.setattr(grouping_mod, "group_candidate_signals", _fail_probe)
    db_b = InMemorySharedDatabase()
    dispatch_b, _ = _wire_db(monkeypatch, db_b)
    col_b = CorrelationObservabilityCollector(sync_sink=None)
    with pytest.raises(GroupingInputError) as exc_b:
        await run_controlled_correlation_runtime(
            plan=plan2,
            expected_plan_sha256=plan2_sha,
            session_factory=db_b.session_factory,
            dispatch_service=dispatch_b,
            topology_provider=CanonicalTopologyProvider(),
            expected_topology=_pinned_topology_ref(),
            consumer=FakeKafkaConsumer(
                batches=[[rec1, rec2]], assigned_partitions=[TP0]
            ),
            persistence_repo_factory=db_b.make_persistence_repo,
            verify_role_fn=_noop_verify_role,
            observability=col_b,
            code_revision=CODE_REV,
            correlation_id="obs-fix-08b-probe",
        )
    assert exc_b.value is sentinel_probe
    assert _stage_counts(col_b)["candidate_scoring"]["success_ops"] == 0
    assert _stage_counts(col_b)["grouping"] == {
        "success_ops": 0,
        "failure_ops": 1,
        "failure_records": 1,
    }
    assert (
        col_b.snapshot_failures()[0].category
        is CorrelationFailureCategory.GROUPING_FAILURE
    )

    # Restore real group_candidate_signals for capacity limit tests
    monkeypatch.setattr(grouping_mod, "group_candidate_signals", real_group)

    # Part C1: max_window_members exceeded -> grouping / GROUPING_FAILURE
    db_c1 = InMemorySharedDatabase()
    dispatch_c1, _ = _wire_db(monkeypatch, db_c1)
    col_c1 = CorrelationObservabilityCollector(sync_sink=None)
    with pytest.raises(RuntimeCapacityError):
        await run_controlled_correlation_runtime(
            plan=plan2,
            expected_plan_sha256=plan2_sha,
            session_factory=db_c1.session_factory,
            dispatch_service=dispatch_c1,
            topology_provider=CanonicalTopologyProvider(),
            expected_topology=_pinned_topology_ref(),
            config=CorrelationRuntimeConfig(max_window_members=1),
            consumer=FakeKafkaConsumer(
                batches=[[rec1, rec2]], assigned_partitions=[TP0]
            ),
            persistence_repo_factory=db_c1.make_persistence_repo,
            verify_role_fn=_noop_verify_role,
            observability=col_c1,
            code_revision=CODE_REV,
            correlation_id="obs-cap-members",
        )
    assert _stage_counts(col_c1)["anomaly_intake"] == {
        "success_ops": 2,
        "failure_ops": 0,
        "failure_records": 0,
    }
    assert _stage_counts(col_c1)["grouping"] == {
        "success_ops": 0,
        "failure_ops": 1,
        "failure_records": 1,
    }
    assert (
        col_c1.snapshot_failures()[0].category
        is CorrelationFailureCategory.GROUPING_FAILURE
    )

    # Part C2: max_active_windows exceeded -> grouping / GROUPING_FAILURE (0 duplicate intake failure)
    sig_other_window = s2.model_copy(
        update={"event_time": s1.event_time + timedelta(hours=2)}
    )
    rec_w2, inp_w2 = _make_anomaly_kafka_record(sig_other_window, partition=0, offset=1)
    plan_w2, plan_w2_sha = _build_plan_dict(
        source_records=[
            _source_entry("d1", rec1, inp1),
            _source_entry("d2", rec_w2, inp_w2),
        ],
        steps=[
            {
                "delivery_id": "d1",
                "logical_time": "2026-11-27T00:01:00Z",
                "op": "ingest",
            },
            {
                "delivery_id": "d2",
                "logical_time": "2026-11-27T02:01:02Z",
                "op": "ingest",
            },
            {"logical_time": "2026-11-27T02:01:05Z", "op": "evaluate"},
        ],
        run_end_logical_time="2026-11-27T02:01:05Z",
    )
    db_c2 = InMemorySharedDatabase()
    dispatch_c2, _ = _wire_db(monkeypatch, db_c2)
    col_c2 = CorrelationObservabilityCollector(sync_sink=None)
    with pytest.raises(RuntimeCapacityError):
        await run_controlled_correlation_runtime(
            plan=plan_w2,
            expected_plan_sha256=plan_w2_sha,
            session_factory=db_c2.session_factory,
            dispatch_service=dispatch_c2,
            topology_provider=CanonicalTopologyProvider(),
            expected_topology=_pinned_topology_ref(),
            config=CorrelationRuntimeConfig(max_active_windows=1),
            consumer=FakeKafkaConsumer(
                batches=[[rec1, rec_w2]], assigned_partitions=[TP0]
            ),
            persistence_repo_factory=db_c2.make_persistence_repo,
            verify_role_fn=_noop_verify_role,
            observability=col_c2,
            code_revision=CODE_REV,
            correlation_id="obs-cap-windows",
        )
    assert _stage_counts(col_c2)["anomaly_intake"] == {
        "success_ops": 1,
        "failure_ops": 0,
        "failure_records": 0,
    }
    assert _stage_counts(col_c2)["grouping"] == {
        "success_ops": 0,
        "failure_ops": 1,
        "failure_records": 1,
    }
    assert (
        col_c2.snapshot_failures()[0].category
        is CorrelationFailureCategory.GROUPING_FAILURE
    )

    # Part C3: max_buffered_records exceeded -> grouping / GROUPING_FAILURE
    db_c3 = InMemorySharedDatabase()
    dispatch_c3, _ = _wire_db(monkeypatch, db_c3)
    col_c3 = CorrelationObservabilityCollector(sync_sink=None)
    with pytest.raises(RuntimeCapacityError):
        await run_controlled_correlation_runtime(
            plan=plan2,
            expected_plan_sha256=plan2_sha,
            session_factory=db_c3.session_factory,
            dispatch_service=dispatch_c3,
            topology_provider=CanonicalTopologyProvider(),
            expected_topology=_pinned_topology_ref(),
            config=CorrelationRuntimeConfig(max_buffered_records=1),
            consumer=FakeKafkaConsumer(
                batches=[[rec1, rec2]], assigned_partitions=[TP0]
            ),
            persistence_repo_factory=db_c3.make_persistence_repo,
            verify_role_fn=_noop_verify_role,
            observability=col_c3,
            code_revision=CODE_REV,
            correlation_id="obs-cap-buffered",
        )
    assert _stage_counts(col_c3)["anomaly_intake"] == {
        "success_ops": 0,
        "failure_ops": 0,
        "failure_records": 0,
    }
    assert _stage_counts(col_c3)["grouping"] == {
        "success_ops": 0,
        "failure_ops": 1,
        "failure_records": 1,
    }
    assert (
        col_c3.snapshot_failures()[0].category
        is CorrelationFailureCategory.GROUPING_FAILURE
    )


# ============================================================================
# 7. SINK ISOLATION, STRUCTLOG ADAPTER, UNREPRESENTABLE CONTEXT, BOUNDED SHUTDOWN
# ============================================================================


@pytest.mark.asyncio
async def test_i1_09_sink_failures_stalls_unrepresentable_context_and_bounded_shutdown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rec1, rec2, plan, plan_sha = _make_fix01_materials()
    expected_topo = _pinned_topology_ref()
    provider = CanonicalTopologyProvider()

    # Part A: Raising sync sink + stalled cancellation-resistant async sink
    release = threading.Event()
    sync_sink = RaisingSyncSink()
    async_sink = StalledCancellationResistantAsyncSink(release)
    col = CorrelationObservabilityCollector(
        sync_sink=sync_sink,
        async_sink=async_sink,
        sink_timeout_seconds=0.05,
        owns_sink=False,
    )
    db = InMemorySharedDatabase()
    dispatch_svc, _ = _wire_db(monkeypatch, db)
    consumer = FakeKafkaConsumer(
        batches=[[rec1, rec2]],
        assigned_partitions=[TP0, TP1],
        initial_committed={TP0: 10, TP1: 20},
    )

    try:
        t0 = time.monotonic()
        res = await run_controlled_correlation_runtime(
            plan=plan,
            expected_plan_sha256=plan_sha,
            session_factory=db.session_factory,
            dispatch_service=dispatch_svc,
            topology_provider=provider,
            expected_topology=expected_topo,
            config=CorrelationRuntimeConfig(shutdown_grace_seconds=1),
            consumer=consumer,
            persistence_repo_factory=db.make_persistence_repo,
            verify_role_fn=_noop_verify_role,
            observability=col,
            code_revision=CODE_REV,
            correlation_id="obs-sink-isolation",
        )
        elapsed = time.monotonic() - t0
        assert res.status is CorrelationRuntimeRunStatus.COMPLETED
        assert elapsed < 3.0
        assert col.summary().total_operations_recorded == 13
        assert col.summary().closed is False
        assert sync_sink.closed is False
        assert async_sink.closed is False

        # Business readiness remains ready=True while observability reports degraded=True
        readiness = await check_correlation_runtime_readiness(
            session_factory=db.session_factory,
            topology_provider=provider,
            expected_topology=expected_topo,
            kafka_consumer_factory=lambda **_kw: FakeKafkaConsumer(
                batches=[], assigned_partitions=[TP0, TP1]
            ),
            verify_db_fn=_noop_verify_role,
            observability=col,
        )
        assert readiness.ready is True
        assert readiness.components["observability"]["degraded"] is True
        assert col.summary().total_operations_recorded == 13
    finally:
        release.set()
        await col.aclose(timeout_seconds=0.5)

    # Part B: StructlogObservabilitySink emits real structured events for all 4 I1 stages
    fake_logger = RecordingStructlogLogger()
    structlog_sink = StructlogObservabilitySink(logger=fake_logger)
    col_log = CorrelationObservabilityCollector(sync_sink=structlog_sink)
    db_log = InMemorySharedDatabase()
    dispatch_log, _ = _wire_db(monkeypatch, db_log)
    res_log = await run_controlled_correlation_runtime(
        plan=plan,
        expected_plan_sha256=plan_sha,
        session_factory=db_log.session_factory,
        dispatch_service=dispatch_log,
        topology_provider=provider,
        expected_topology=expected_topo,
        consumer=FakeKafkaConsumer(
            batches=[[rec1, rec2]],
            assigned_partitions=[TP0, TP1],
            initial_committed={TP0: 10, TP1: 20},
        ),
        persistence_repo_factory=db_log.make_persistence_repo,
        verify_role_fn=_noop_verify_role,
        observability=col_log,
        code_revision=CODE_REV,
        correlation_id="obs-structlog-e2e",
    )
    assert res_log.status is CorrelationRuntimeRunStatus.COMPLETED
    await col_log.aclose(timeout_seconds=1.0)
    assert len(fake_logger.events) == 13
    assert {ev[2]["stage"] for ev in fake_logger.events} == {
        "topology_snapshot",
        "anomaly_intake",
        "candidate_scoring",
        "grouping",
        "persistence",
        "blast_radius",
        "publication",
    }
    assert all(
        ev[0] == "info"
        and ev[1] == "correlation_operation"
        and ev[2]["correlation_id"] == "obs-structlog-e2e"
        for ev in fake_logger.events
    )

    # Part C: Unrepresentable correlation_id / code_revision never alters business execution
    col_bad_ctx = CorrelationObservabilityCollector(sync_sink=None)
    db_bad_ctx = InMemorySharedDatabase()
    dispatch_bad_ctx, _ = _wire_db(monkeypatch, db_bad_ctx)
    res_bad_ctx = await run_controlled_correlation_runtime(
        plan=plan,
        expected_plan_sha256=plan_sha,
        session_factory=db_bad_ctx.session_factory,
        dispatch_service=dispatch_bad_ctx,
        topology_provider=provider,
        expected_topology=expected_topo,
        consumer=FakeKafkaConsumer(
            batches=[[rec1, rec2]],
            assigned_partitions=[TP0, TP1],
            initial_committed={TP0: 10, TP1: 20},
        ),
        persistence_repo_factory=db_bad_ctx.make_persistence_repo,
        verify_role_fn=_noop_verify_role,
        observability=col_bad_ctx,
        code_revision="invalid/code\x00rev",
        correlation_id="invalid\x00corr",
    )
    assert res_bad_ctx.status is CorrelationRuntimeRunStatus.COMPLETED
    assert col_bad_ctx.summary().total_operations_recorded == 13
    assert all(op.context is None for op in col_bad_ctx.snapshot_operations())

    # Part D: shutdown() never masks RuntimeOffsetCommitError and stays bounded
    release2 = threading.Event()
    stalled2 = StalledCancellationResistantAsyncSink(release2)
    col_commit = CorrelationObservabilityCollector(
        sync_sink=None,
        async_sink=stalled2,
        sink_timeout_seconds=0.05,
    )
    db_commit = InMemorySharedDatabase()
    dispatch_commit, _ = _wire_db(monkeypatch, db_commit)
    commit_boom = RuntimeError("offset commit failed")
    consumer_commit = FakeKafkaConsumer(
        batches=[[rec1, rec2]],
        assigned_partitions=[TP0, TP1],
        initial_committed={TP0: 10, TP1: 20},
        commit_error=commit_boom,
    )
    coord_commit = CorrelationRuntimeCoordinator(
        session_factory=db_commit.session_factory,
        dispatch_service=dispatch_commit,
        topology_provider=provider,
        expected_topology=expected_topo,
        config=CorrelationRuntimeConfig(shutdown_grace_seconds=1),
        consumer=consumer_commit,
        persistence_repo_factory=db_commit.make_persistence_repo,
        verify_role_fn=_noop_verify_role,
        observability=col_commit,
        code_revision=CODE_REV,
        correlation_id="obs-commit-error",
    )
    try:
        await coord_commit.start()
        with pytest.raises(RuntimeOffsetCommitError):
            await coord_commit.run_plan(plan=plan, expected_plan_sha256=plan_sha)
        t_sh = time.monotonic()
        with pytest.raises(RuntimeOffsetCommitError) as sh_exc:
            await coord_commit.shutdown()
        assert (time.monotonic() - t_sh) < 2.0
        assert sh_exc.value.__cause__ is commit_boom
        assert col_commit.summary().closed is False
        assert stalled2.closed is False
    finally:
        release2.set()
        await col_commit.aclose(timeout_seconds=0.5)


# ============================================================================
# 8. BACKWARD COMPATIBILITY & TYPE VALIDATION
# ============================================================================


@pytest.mark.asyncio
async def test_i1_10_backward_compatibility_observability_none_and_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rec1, rec2, plan, plan_sha = _make_fix01_materials()
    expected_topo = _pinned_topology_ref()
    provider = CanonicalTopologyProvider()
    db = InMemorySharedDatabase()
    dispatch_svc, _ = _wire_db(monkeypatch, db)

    # Non-collector observability fails fast with TypeError
    with pytest.raises(TypeError):
        CorrelationRuntimeCoordinator(
            session_factory=db.session_factory,
            dispatch_service=dispatch_svc,
            topology_provider=provider,
            expected_topology=expected_topo,
            consumer=FakeKafkaConsumer(batches=[], assigned_partitions=[TP0]),
            observability="not-a-collector",  # type: ignore[arg-type]
        )

    # When observability=None, zero new kwargs are forwarded to downstream callables
    seen_coord_kwargs: list[set[str]] = []
    seen_downstream_kwargs: list[set[str]] = []
    real_coord_cls = runtime_mod.CorrelationRuntimeCoordinator
    real_score = scoring_mod.score_candidate_pair
    real_group = grouping_mod.group_candidate_signals
    real_agg = aggregate_mod.create_or_update_incident
    real_persist = persistence_service_mod.persist_incident_atomic

    def _spy_coord(*args: Any, **kwargs: Any) -> CorrelationRuntimeCoordinator:
        seen_coord_kwargs.append(set(kwargs.keys()))
        return real_coord_cls(*args, **kwargs)

    def _spy_score(*args: Any, **kwargs: Any) -> Any:
        seen_downstream_kwargs.append(set(kwargs.keys()))
        return real_score(*args, **kwargs)

    def _spy_group(*args: Any, **kwargs: Any) -> Any:
        seen_downstream_kwargs.append(set(kwargs.keys()))
        return real_group(*args, **kwargs)

    def _spy_agg(*args: Any, **kwargs: Any) -> Any:
        seen_downstream_kwargs.append(set(kwargs.keys()))
        return real_agg(*args, **kwargs)

    async def _spy_persist(*args: Any, **kwargs: Any) -> Any:
        seen_downstream_kwargs.append(set(kwargs.keys()))
        return await real_persist(*args, **kwargs)

    monkeypatch.setattr(runtime_mod, "CorrelationRuntimeCoordinator", _spy_coord)
    monkeypatch.setattr(scoring_mod, "score_candidate_pair", _spy_score)
    monkeypatch.setattr(grouping_mod, "group_candidate_signals", _spy_group)
    monkeypatch.setattr(aggregate_mod, "create_or_update_incident", _spy_agg)
    monkeypatch.setattr(
        persistence_service_mod, "persist_incident_atomic", _spy_persist
    )

    res = await run_controlled_correlation_runtime(
        plan=plan,
        expected_plan_sha256=plan_sha,
        session_factory=db.session_factory,
        dispatch_service=dispatch_svc,
        topology_provider=provider,
        expected_topology=expected_topo,
        consumer=FakeKafkaConsumer(
            batches=[[rec1, rec2]],
            assigned_partitions=[TP0, TP1],
            initial_committed={TP0: 10, TP1: 20},
        ),
        persistence_repo_factory=db.make_persistence_repo,
        verify_role_fn=_noop_verify_role,
    )
    assert res.status is CorrelationRuntimeRunStatus.COMPLETED
    forbidden = {"observability", "code_revision", "correlation_id"}
    assert len(seen_coord_kwargs) == 1
    assert forbidden.isdisjoint(seen_coord_kwargs[0])
    assert len(seen_downstream_kwargs) > 0
    assert all(forbidden.isdisjoint(ks) for ks in seen_downstream_kwargs)

    # Default correlation_id fallback uses auth_plan.run_id when correlation_id=None
    monkeypatch.setattr(runtime_mod, "CorrelationRuntimeCoordinator", real_coord_cls)
    db2 = InMemorySharedDatabase()
    dispatch2, _ = _wire_db(monkeypatch, db2)
    col_default = CorrelationObservabilityCollector(sync_sink=None)
    res2 = await run_controlled_correlation_runtime(
        plan=plan,
        expected_plan_sha256=plan_sha,
        session_factory=db2.session_factory,
        dispatch_service=dispatch2,
        topology_provider=provider,
        expected_topology=expected_topo,
        consumer=FakeKafkaConsumer(
            batches=[[rec1, rec2]],
            assigned_partitions=[TP0, TP1],
            initial_committed={TP0: 10, TP1: 20},
        ),
        persistence_repo_factory=db2.make_persistence_repo,
        verify_role_fn=_noop_verify_role,
        observability=col_default,
    )
    assert res2.status is CorrelationRuntimeRunStatus.COMPLETED
    non_topo = [
        o
        for o in col_default.snapshot_operations()
        if o.stage is not CorrelationStage.TOPOLOGY_SNAPSHOT
    ]
    assert len(non_topo) == 12
    assert all(
        o.context is not None and o.context.correlation_id == str(res2.run_id)
        for o in non_topo
    )


def _i1_r1_coordinator(
    monkeypatch: pytest.MonkeyPatch,
    collector: CorrelationObservabilityCollector | None,
    *,
    db: InMemorySharedDatabase | None = None,
    history: bool = False,
    commit_error: Exception | None = None,
) -> tuple[CorrelationRuntimeCoordinator, dict[str, Any], str, InMemorySharedDatabase]:
    rec1, rec2, plan, sha = _make_fix01_materials()
    database = db if db is not None else InMemorySharedDatabase()
    dispatch, _ = _wire_db(monkeypatch, database)
    consumer = FakeKafkaConsumer(
        batches=[] if history else [[rec1, rec2]],
        assigned_partitions=[TP0, TP1],
        initial_committed={TP0: 11, TP1: 21} if history else {TP0: 10, TP1: 20},
        commit_error=commit_error,
    )
    reader = (
        FakeHistoryReader({(r.topic, r.partition, r.offset): r for r in (rec1, rec2)})
        if history
        else None
    )
    coordinator = CorrelationRuntimeCoordinator(
        session_factory=database.session_factory,
        dispatch_service=dispatch,
        topology_provider=CanonicalTopologyProvider(),
        expected_topology=_pinned_topology_ref(),
        config=CorrelationRuntimeConfig(shutdown_grace_seconds=1.0),
        consumer=consumer,
        history_reader=reader,
        persistence_repo_factory=database.make_persistence_repo,
        verify_role_fn=_noop_verify_role,
        observability=collector,
        code_revision=CODE_REV,
        correlation_id="i1-r1-regression",
    )
    return coordinator, plan, sha, database


@pytest.mark.asyncio
@pytest.mark.parametrize("history", [False, True], ids=["live_buffered", "history"])
async def test_i1_r1_intake_includes_authentication_excludes_buffered_work(
    monkeypatch: pytest.MonkeyPatch, history: bool
) -> None:
    control, plan, sha, db = _i1_r1_coordinator(monkeypatch, None)
    await control.start()
    expected = await control.run_plan(plan=plan, expected_plan_sha256=sha)
    await control.shutdown()
    # Live uses a fresh durable store; history uses the established revisions.
    collector = CorrelationObservabilityCollector(sync_sink=None)
    coordinator, plan, sha, _ = _i1_r1_coordinator(
        monkeypatch, collector, db=db if history else None, history=history
    )
    decoded: dict[UUID, tuple[float, datetime]] = {}
    original_decode = CorrelationRuntimeCoordinator._decode_anomaly_record
    original_group = grouping_mod.group_candidate_signals

    def slow_decode(self: Any, record: Any) -> Any:
        started = time.monotonic()
        time.sleep(0.12)
        result = original_decode(self, record)
        decoded[result[0].signal.signal_id] = (
            (time.monotonic() - started) * 1000.0,
            datetime.now(timezone.utc),
        )
        return result

    def unrelated_group_work(*args: Any, **kwargs: Any) -> Any:
        time.sleep(0.1)
        return original_group(*args, **kwargs)

    monkeypatch.setattr(
        CorrelationRuntimeCoordinator, "_decode_anomaly_record", slow_decode
    )
    monkeypatch.setattr(grouping_mod, "group_candidate_signals", unrelated_group_work)
    await coordinator.start()
    try:
        result = await coordinator.run_plan(plan=plan, expected_plan_sha256=sha)
    finally:
        await coordinator.shutdown()
        await collector.aclose(1)
    intake = [
        op
        for op in collector.snapshot_operations()
        if op.stage is CorrelationStage.ANOMALY_INTAKE
    ]
    assert len(intake) == len(decoded) == 2
    assert _stage_counts(collector)["anomaly_intake"]["failure_records"] == 0
    for op in intake:
        assert op.context is not None
        measured_ms, decoded_at = decoded[op.context.signal_id]
        assert op.started_at < decoded_at
        assert op.latency_ms >= measured_ms
        assert op.context.execution_mode is (
            ExecutionMode.HISTORY_REREAD if history else ExecutionMode.LIVE
        )
    # Record two was decoded before tick one's grouping work, but its active
    # intake latency must not include the unrelated 0.2s probe/group interval.
    second = intake[1]
    wall_ms = (second.completed_at - second.started_at).total_seconds() * 1000
    assert wall_ms - second.latency_ms >= 150
    assert [e.grouping_result.result_fingerprint for e in result.evaluations] == [
        e.grouping_result.result_fingerprint for e in expected.evaluations
    ]
    assert result.status is CorrelationRuntimeRunStatus.COMPLETED


@pytest.mark.asyncio
async def test_i1_r1_flush_self_cancel_preserves_original_commit_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class SelfCancellingFlush(CorrelationObservabilityCollector):
        async def aflush(self, timeout_seconds: float = 5.0) -> None:
            raise asyncio.CancelledError("evidence self-cancelled")

    collector = SelfCancellingFlush(sync_sink=None)
    boom = RuntimeError("business commit failure")
    coordinator, plan, sha, _ = _i1_r1_coordinator(
        monkeypatch, collector, commit_error=boom
    )
    await coordinator.start()
    try:
        with pytest.raises(RuntimeOffsetCommitError) as run_error:
            await coordinator.run_plan(plan=plan, expected_plan_sha256=sha)
        # Freeze the exact commit error thrown at shutdown's business boundary.
        original_commit = coordinator._commit_settled_offsets
        retained = run_error.value

        async def repeat_commit(*args: Any, **kwargs: Any) -> None:
            raise retained

        monkeypatch.setattr(coordinator, "_commit_settled_offsets", repeat_commit)
        with pytest.raises(RuntimeOffsetCommitError) as shutdown_error:
            await coordinator.shutdown()
        assert shutdown_error.value is retained
        assert shutdown_error.value.__cause__ is boom
        caller = asyncio.current_task()
        assert caller is not None and caller.cancelling() == 0
        monkeypatch.setattr(coordinator, "_commit_settled_offsets", original_commit)
    finally:
        await collector.aclose(1)


@pytest.mark.asyncio
@pytest.mark.parametrize("resist_cancel", [False, True], ids=["slow", "resistant"])
async def test_i1_r1_shutdown_fences_flush_and_retains_single_task(
    monkeypatch: pytest.MonkeyPatch, resist_cancel: bool
) -> None:
    release = asyncio.Event()

    class SlowFlush(CorrelationObservabilityCollector):
        calls = 0

        async def aflush(self, timeout_seconds: float = 5.0) -> None:
            self.calls += 1
            if not resist_cancel:
                await asyncio.sleep(1.3)
                return
            while not release.is_set():
                try:
                    await release.wait()
                except asyncio.CancelledError:
                    continue

    collector = SlowFlush(sync_sink=None)
    coordinator, _, _, _ = _i1_r1_coordinator(monkeypatch, collector)
    await coordinator.start()
    try:
        started = time.monotonic()
        report = await coordinator.shutdown()
        assert time.monotonic() - started < 1.2
        assert collector.calls == 1
        if resist_cancel:
            assert report.unresolved_operation_count == 1
            assert coordinator.pending_operation_count == 1
            # A second deadline may still expire; it must reuse this task.
            await coordinator.shutdown()
            assert collector.calls == 1
        release.set()
        for _ in range(20):
            if coordinator.pending_operation_count == 0:
                break
            await asyncio.sleep(0.005)
        assert coordinator.pending_operation_count == 0
        await coordinator.shutdown()
        assert collector.calls == 1
        assert collector.closed is False
    finally:
        release.set()
        await collector.aclose(1)


@pytest.mark.asyncio
async def test_i1_r1_external_cancellation_propagates_and_cleanup_remains_owned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started, release = asyncio.Event(), asyncio.Event()

    class ResistantFlush(CorrelationObservabilityCollector):
        calls = 0

        async def aflush(self, timeout_seconds: float = 5.0) -> None:
            self.calls += 1
            started.set()
            while not release.is_set():
                try:
                    await release.wait()
                except asyncio.CancelledError:
                    continue

    collector = ResistantFlush(sync_sink=None)
    coordinator, _, _, _ = _i1_r1_coordinator(monkeypatch, collector)
    await coordinator.start()
    task = asyncio.create_task(coordinator.shutdown())
    try:
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert coordinator.state is runtime_mod.CorrelationRuntimeState.STOPPED
        assert coordinator.pending_operation_count == 1
        release.set()
        for _ in range(20):
            if coordinator.pending_operation_count == 0:
                break
            await asyncio.sleep(0.005)
        assert coordinator.pending_operation_count == 0
        await coordinator.shutdown()
        assert collector.calls == 1
        assert collector.closed is False
    finally:
        release.set()
        await collector.aclose(1)


# I2 exercises the real durable services with the approved controllable repositories.
# The Kafka transport and transaction doubles remain the existing Task 4.12 fixtures.
def _i2_ops(collector, stage):
    return [op for op in collector.snapshot_operations() if op.stage is stage]


def _i2_dispatch(i2_context, *, script=None, config=None, collector=None):
    clock = dispatch_tests.FakeClock()
    store = dispatch_tests.InMemoryDispatchStore(clock)
    store.add_committed_intent(i2_context["rev1_intent"])
    pub = dispatch_tests.ScriptedPublisher(script)
    service = IncidentDispatchService(
        session_factory=lambda: dispatch_tests.FakeSession(),
        publisher=pub,
        config=config or DispatchConfig(),
        repository_factory=store.make_repo,
        verify_role_fn=_noop_verify_role,
        observability=collector,
        code_revision=CODE_REV,
        correlation_id="i2-regression",
    )
    args = dict(
        tenant_id=i2_context["tenant_id"],
        incident_id=i2_context["incident_id"],
        revision=1,
    )
    return service, store, pub, args


@pytest.mark.asyncio
async def test_i2_runtime_durable_metrics_and_post_ack_replay(monkeypatch):
    collector = CorrelationObservabilityCollector(sync_sink=None)
    coordinator, plan, sha, db = _i1_r1_coordinator(monkeypatch, collector)
    await coordinator.start()
    try:
        result = await coordinator.run_plan(plan=plan, expected_plan_sha256=sha)
    finally:
        await coordinator.shutdown()
    assert result.status is CorrelationRuntimeRunStatus.COMPLETED
    for stage in (
        CorrelationStage.PERSISTENCE,
        CorrelationStage.BLAST_RADIUS,
        CorrelationStage.PUBLICATION,
    ):
        ops = _i2_ops(collector, stage)
        assert len(ops) == 2
        assert [o.context.incident_revision for o in ops] == [1, 2]
        for op in ops:
            assert op.context is not None and op.metrics is not None
            assert op.context.incident_id == result.revisions[0].incident_id
            assert op.context.tenant_id == next(iter(db.incidents))[0]
            assert op.context.run_id == result.run_id
            assert op.context.scenario_id == plan["execution_context"]["scenario_id"]
            assert (
                op.context.topology_snapshot_fingerprint == PINNED_TOPOLOGY_FINGERPRINT
            )
            assert op.context.code_revision == CODE_REV
            assert op.context.config_fingerprint is not None
            assert op.context.semantic_fingerprint is not None
            assert op.context.execution_mode is ExecutionMode.LIVE
            assert op.completed_at >= op.started_at and op.latency_ms >= 0
            serialize_operation_record(op)
    persistent = _i2_ops(collector, CorrelationStage.PERSISTENCE)
    assert [o.metrics.dml_performed for o in persistent] == [True, True]
    assert [o.metrics.signal_count for o in persistent] == [1, 2]
    blast = _i2_ops(collector, CorrelationStage.BLAST_RADIUS)
    pub = _i2_ops(collector, CorrelationStage.PUBLICATION)
    for index, row in enumerate(
        sorted(db.dispatch_store.dispatches.values(), key=lambda r: r.revision)
    ):
        frozen = dispatch_tests.decode_dispatch_publication_record(row)
        tc = frozen.handoff.topology_context
        assert blast[index].metrics.member_service_count == len(tc.member_services)
        assert blast[index].metrics.reachable_service_count == len(
            tc.reachable_services
        )
        assert blast[index].metrics.path_count == len(tc.paths)
        assert blast[index].metrics.truncated is tc.truncated
        assert pub[index].metrics.serialized_bytes == len(frozen.kafka_value)
        assert pub[index].metrics.offset == row.broker_offset
        assert pub[index].metrics.partition == row.broker_partition
        assert pub[index].context.semantic_fingerprint == frozen.publication_fingerprint
        assert (
            pub[index].metrics.attempt_number == pub[index].context.attempt_number == 1
        )
    writes, dispatch_writes = db.incident_write_ops, db.dispatch_store.row_write_ops
    before = {k: serialize_incident_aggregate(v) for k, v in db.incidents.items()}
    replay_col = CorrelationObservabilityCollector(sync_sink=None)
    replay, _, _, _ = _i1_r1_coordinator(monkeypatch, replay_col, db=db, history=True)
    await replay.start()
    try:
        replayed = await replay.run_plan(plan=plan, expected_plan_sha256=sha)
    finally:
        await replay.shutdown()
    assert replayed.status is CorrelationRuntimeRunStatus.COMPLETED
    assert (
        db.incident_write_ops == writes
        and db.dispatch_store.row_write_ops == dispatch_writes
    )
    assert before == {
        k: serialize_incident_aggregate(v) for k, v in db.incidents.items()
    }
    assert not _i2_ops(replay_col, CorrelationStage.PUBLICATION)
    assert not _i2_ops(replay_col, CorrelationStage.BLAST_RADIUS)
    assert len(_i2_ops(replay_col, CorrelationStage.PERSISTENCE)) == 2
    for op in _i2_ops(replay_col, CorrelationStage.PERSISTENCE):
        assert op.context.execution_mode is ExecutionMode.HISTORICAL_REPLAY
        assert op.metrics.dml_performed is False
        assert op.metrics.timeline_event_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["success", "conflict", "store_failure", "cancelled"])
async def test_i2_atomic_observation_follows_transaction_settlement(monkeypatch, mode):
    p = persistence_tests
    db = InMemorySharedDatabase()
    _wire_db(monkeypatch, db)
    collector = CorrelationObservabilityCollector(sync_sink=None)
    factory = p.MockSessionFactory()
    signal = p._make_input(p._SIG1_ID, p._TIME1, "auth", p._FP1)
    group = p._make_group([p._make_member(p._SIG1_ID, p._TIME1, "auth", p._FP1)])
    error = None
    if mode != "success":
        error = {
            "conflict": p.IncidentPersistenceConflictError,
            "store_failure": p.IncidentPersistenceStoreError,
            "cancelled": asyncio.CancelledError,
        }[mode]("secret=not-for-evidence")
        db.fail_next_persist_with = error
    admitted = []
    original = collector.record_operation

    def settled(op):
        session = factory.sessions[-1]
        # MockSessionContext tracks Exception rollback; cancellation is observed after
        # its finally/outer session cleanup even though BaseException is not flagged.
        assert session.session_closed
        assert session.transaction_committed is (mode == "success")
        if mode not in ("success", "cancelled"):
            assert session.transaction_rolled_back
        admitted.append(op)
        original(op)

    monkeypatch.setattr(collector, "record_operation", settled)
    kwargs = dict(
        group=group,
        signal_inputs={signal.signal.signal_id: signal},
        desired_state=p.CorrelationWindowState.COLLECTING,
        processing_time=p._TIME1,
        tenant_id=p._TENANT_A,
        session_factory=factory,
        observability=collector,
        code_revision=CODE_REV,
    )
    if error is None:
        result = await persistence_service_mod.observe_persist_incident_atomic(**kwargs)
        assert result.material_update
    else:
        with pytest.raises(type(error)) as caught:
            await persistence_service_mod.observe_persist_incident_atomic(**kwargs)
        assert caught.value is error
    assert len(admitted) == 1
    assert len(_i2_ops(collector, CorrelationStage.PERSISTENCE)) == 1
    if error:
        (failure,) = collector.snapshot_failures()
        expected = (
            CorrelationFailureCategory.PERSISTENCE_CONFLICT
            if mode == "conflict"
            else CorrelationFailureCategory.PERSISTENCE_FAILURE
        )
        assert failure.category is expected
        assert "not-for-evidence" not in serialize_failure_record(failure).decode()
        assert failure.context.run_id == signal.lineage.run_id


@pytest.mark.asyncio
async def test_i2_cas_reread_and_predml_corruption_have_distinct_owners(monkeypatch):
    collector = CorrelationObservabilityCollector(sync_sink=None)
    coordinator, plan, sha, db = _i1_r1_coordinator(monkeypatch, collector)
    original = persistence_service_mod.persist_incident_atomic
    calls = 0

    async def competing_winner(**kwargs):
        nonlocal calls
        result = await original(**kwargs)
        calls += 1
        if calls == 1:
            # Concurrent writer committed identical bytes before our CAS settled.
            raise persistence_tests.IncidentPersistenceConflictError(
                "concurrent winner"
            )
        return result

    monkeypatch.setattr(
        persistence_service_mod, "persist_incident_atomic", competing_winner
    )
    await coordinator.start()
    try:
        result = await coordinator.run_plan(plan=plan, expected_plan_sha256=sha)
    finally:
        await coordinator.shutdown()
    assert result.status is CorrelationRuntimeRunStatus.COMPLETED
    ops = _i2_ops(collector, CorrelationStage.PERSISTENCE)
    assert len(ops) == 3
    assert [o.status for o in ops] == [
        OperationStatus.FAILURE,
        OperationStatus.SUCCESS,
        OperationStatus.SUCCESS,
    ]
    assert ops[1].context.execution_mode is ExecutionMode.CAS_REREAD_REPLAY
    assert ops[1].metrics.dml_performed is False
    assert (
        collector.snapshot_failures()[0].category
        is CorrelationFailureCategory.PERSISTENCE_CONFLICT
    )
    db.intents.pop(next(k for k in db.intents if k[2] == 1))
    before = db.incident_write_ops
    bad_col = CorrelationObservabilityCollector(sync_sink=None)
    replay, _, _, _ = _i1_r1_coordinator(monkeypatch, bad_col, db=db, history=True)
    await replay.start()
    try:
        with pytest.raises(RuntimeRecoveryInputError):
            await replay.run_plan(plan=plan, expected_plan_sha256=sha)
    finally:
        await replay.shutdown()
    assert db.incident_write_ops == before
    assert len(_i2_ops(bad_col, CorrelationStage.PERSISTENCE)) == 1
    assert (
        bad_col.snapshot_failures()[0].category
        is CorrelationFailureCategory.PERSISTENCE_FAILURE
    )
    assert not _i2_ops(bad_col, CorrelationStage.PUBLICATION)


@pytest.mark.asyncio
@pytest.mark.parametrize("recovery", [False, True], ids=["retry", "restart_recovery"])
async def test_i2_attempts_keep_one_logical_identity_and_frozen_bytes(
    i2_context, recovery
):
    from app.correlation.publisher import (
        IncidentPublishOutcome,
        IncidentPublishStatus,
        IncidentPublishUnavailableError,
    )

    collector = CorrelationObservabilityCollector(sync_sink=None)
    error = IncidentPublishUnavailableError("producer unavailable")
    failed = IncidentPublishOutcome(
        IncidentPublishStatus.FAILED_UNAVAILABLE, error=error
    )
    service, store, pub, args = _i2_dispatch(
        i2_context, script=[failed], collector=collector
    )
    first = await service.dispatch_revision(
        **args, staging_context=i2_context["staging"]
    )
    assert first.sends_attempted == 1 and not first.input_offset_committable
    frozen = pub.sent_records[0]
    store.clock.advance(1)
    if recovery:
        recovered = await service.recover_pending_dispatches(
            tenant_id=args["tenant_id"]
        )
        (second,) = recovered.outcomes
    else:
        second = await service.dispatch_revision(**args)
    assert second.input_offset_committable and second.sends_attempted == 1
    assert len(pub.sent_records) == 2
    assert pub.sent_records[1] == frozen
    assert len(_i2_ops(collector, CorrelationStage.BLAST_RADIUS)) == 1
    ops = _i2_ops(collector, CorrelationStage.PUBLICATION)
    assert len(ops) == 2
    assert [o.context.attempt_number for o in ops] == [1, 2]
    assert [o.context.execution_mode for o in ops] == [
        ExecutionMode.LIVE,
        ExecutionMode.RECOVERY if recovery else ExecutionMode.RETRY,
    ]
    assert {o.context.semantic_fingerprint for o in ops} == {
        frozen.publication_fingerprint
    }
    assert ops[0].status is OperationStatus.FAILURE
    assert ops[1].metrics.attempt_number == 2
    writes = store.row_write_ops
    replay = await service.dispatch_revision(**args)
    assert replay.status is dispatch_tests.DispatchOutcomeStatus.ALREADY_ACKNOWLEDGED
    assert store.row_write_ops == writes and len(pub.sent_records) == 2
    assert len(_i2_ops(collector, CorrelationStage.PUBLICATION)) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario", ["missing", "claimed", "predecessor", "exhausted"])
async def test_i2_non_attempts_have_no_publication_measurement(i2_context, scenario):
    collector = CorrelationObservabilityCollector(sync_sink=None)
    service, store, pub, args = _i2_dispatch(
        i2_context, collector=collector, config=DispatchConfig(max_dispatch_attempts=1)
    )
    if scenario == "missing":
        store.intents.clear()
        assert (
            await service.dispatch_revision(
                **args, staging_context=i2_context["staging"]
            )
            is None
        )
    elif scenario == "predecessor":
        store.add_committed_intent(i2_context["rev2_intent"])
        outcome = await service.dispatch_revision(
            **dict(args, revision=2), staging_context=i2_context["staging"]
        )
        assert (
            outcome.status
            is dispatch_tests.DispatchOutcomeStatus.BLOCKED_BY_PREDECESSOR
        )
    else:
        await service.stage_committed_intent(
            **args, staging_context=i2_context["staging"]
        )
        assert (await service.claim_revision(**args)).claimed
        if scenario == "exhausted":
            store.clock.advance(31)
        outcome = await service.dispatch_revision(**args)
        expected = (
            dispatch_tests.DispatchOutcomeStatus.COMMITTED_PUBLICATION_EXHAUSTED
            if scenario == "exhausted"
            else dispatch_tests.DispatchOutcomeStatus.SKIPPED_ALREADY_CLAIMED
        )
        assert outcome.status is expected
    assert not pub.sent_records
    assert not _i2_ops(collector, CorrelationStage.PUBLICATION)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind", ["wire_size", "blast_limit", "blast_input", "topology"]
)
async def test_i2_staging_failure_attribution_and_unsendable_replay(
    monkeypatch, i2_context, kind
):
    from app.correlation import dispatch_service as module
    from app.correlation.blast_radius import (
        BlastRadiusInputError,
        BlastRadiusLimitError,
        BlastRadiusTopologyMismatchError,
    )
    from app.correlation.publication import IncidentPublicationSizeLimitError

    collector = CorrelationObservabilityCollector(sync_sink=None)
    service, store, pub, args = _i2_dispatch(i2_context, collector=collector)
    error = {
        "wire_size": IncidentPublicationSizeLimitError,
        "blast_limit": BlastRadiusLimitError,
        "blast_input": BlastRadiusInputError,
        "topology": BlastRadiusTopologyMismatchError,
    }[kind]("controlled failure")

    def fail(**kwargs):
        raise error

    monkeypatch.setattr(module, "build_incident_publication_from_intent", fail)
    if kind in ("wire_size", "blast_limit"):
        outcome = await service.dispatch_revision(
            **args, staging_context=i2_context["staging"]
        )
        assert (
            outcome.status is dispatch_tests.DispatchOutcomeStatus.COMMITTED_UNSENDABLE
        )
        assert (
            outcome.dispatch.kafka_value is None and outcome.dispatch.attempt_count == 0
        )
        before = (
            collector.snapshot_operations(),
            collector.snapshot_failures(),
            store.row_write_ops,
        )
        await service.dispatch_revision(**args, staging_context=i2_context["staging"])
        assert before == (
            collector.snapshot_operations(),
            collector.snapshot_failures(),
            store.row_write_ops,
        )
    else:
        with pytest.raises(type(error)) as caught:
            await service.dispatch_revision(
                **args, staging_context=i2_context["staging"]
            )
        assert caught.value is error and not store.dispatches
    stage = (
        CorrelationStage.PUBLICATION
        if kind == "wire_size"
        else CorrelationStage.BLAST_RADIUS
    )
    (op,) = collector.snapshot_operations()
    (failure,) = collector.snapshot_failures()
    assert op.stage is failure.stage is stage
    assert op.status is OperationStatus.FAILURE
    assert failure.category is (
        CorrelationFailureCategory.PUBLICATION_FAILURE
        if kind == "wire_size"
        else CorrelationFailureCategory.TOPOLOGY_FAILURE
        if kind == "topology"
        else CorrelationFailureCategory.OUTPUT_INVALID
    )
    assert not pub.sent_records


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mode", ["lost_claim", "cancelled", "timeout", "bookkeeping_failure"]
)
async def test_i2_executed_attempt_failure_preserves_ownership(
    monkeypatch, i2_context, mode
):
    from app.correlation import dispatch_service as module
    from app.correlation.dispatch_repository import DispatchClaimLostError

    collector = CorrelationObservabilityCollector(sync_sink=None)
    entered = asyncio.Event()

    async def hang(_record):
        entered.set()
        await asyncio.Event().wait()

    service, store, pub, args = _i2_dispatch(
        i2_context,
        collector=collector,
        script=[hang] if mode in ("cancelled", "timeout") else None,
        config=DispatchConfig(publish_timeout_seconds=0.1),
    )
    await service.stage_committed_intent(**args, staging_context=i2_context["staging"])
    claimed = await service.claim_revision(**args)
    attempt = claimed.attempt
    if mode == "lost_claim":
        store.clock.advance(31)
        with pytest.raises(DispatchClaimLostError):
            await service.execute_claimed_attempt(attempt)
        assert not pub.sent_records
    elif mode == "cancelled":
        task = asyncio.create_task(service.execute_claimed_attempt(attempt))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert len(pub.sent_records) == 1
    elif mode == "bookkeeping_failure":
        error = module.DispatchStoreError("ack persistence failed")

        async def fail(*a, **kw):
            raise error

        monkeypatch.setattr(service, "_complete_validated_attempt", fail)
        with pytest.raises(type(error)) as caught:
            await service.execute_claimed_attempt(attempt)
        assert caught.value is error
    else:
        outcome = await service.execute_claimed_attempt(attempt)
        assert not outcome.input_offset_committable
    await asyncio.sleep(0)
    ops = _i2_ops(collector, CorrelationStage.PUBLICATION)
    assert len(ops) == 1 and ops[0].status is OperationStatus.FAILURE
    (failure,) = collector.snapshot_failures()
    assert failure.stage is CorrelationStage.PUBLICATION
    assert failure.category is CorrelationFailureCategory.PUBLICATION_FAILURE
    assert ops[0].context.attempt_number == 1
    assert service.pending_publish_count == 0


@pytest.mark.asyncio
async def test_i2_standalone_publisher_and_dual_owner_guard(i2_context):
    from app.correlation.publisher import IncidentPublisher
    from app.correlation.dispatch_service import DispatchConfigurationError

    staging = i2_context["staging"]
    record = dispatch_tests.build_incident_publication_from_intent(
        intent=i2_context["rev1_intent"],
        snapshot=staging.snapshot,
        expected_topology=staging.expected_topology,
        blast_radius_policy=staging.blast_radius_policy,
        correlation_config=staging.correlation_config,
        execution_context=staging.execution_context,
        producer_version=staging.producer_version,
    )
    collector = CorrelationObservabilityCollector(sync_sink=None)
    transport, broker = publisher_tests.transport(record)
    publisher = IncidentPublisher(
        transport, observability=collector, code_revision=CODE_REV
    )
    outcome = await publisher.publish(record)
    assert outcome.status is publisher_tests.Status.ACKNOWLEDGED
    sent = broker.send_and_wait.call_args.kwargs
    assert sent["key"] == record.kafka_key and sent["value"] == record.kafka_value
    assert sent["headers"] == list(record.kafka_headers)
    (op,) = collector.snapshot_operations()
    assert op.context.semantic_fingerprint == record.publication_fingerprint
    assert op.metrics.offset == outcome.result.offset
    assert op.metrics.serialized_bytes == len(record.kafka_value)
    for dispatcher_observer in (None, collector):
        with pytest.raises(DispatchConfigurationError):
            IncidentDispatchService(
                session_factory=lambda: dispatch_tests.FakeSession(),
                publisher=publisher,
                observability=dispatcher_observer,
            )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "sink_error",
    [RuntimeError("evidence failure"), asyncio.CancelledError("sink cancelled")],
)
async def test_i2_admission_fault_cannot_change_success_or_exact_exception(
    monkeypatch, i2_context, sink_error
):
    collector = CorrelationObservabilityCollector(sync_sink=None)

    def fail(_record):
        raise sink_error

    monkeypatch.setattr(collector, "record_operation", fail)
    monkeypatch.setattr(collector, "_record_sink_exception", fail)
    service, store, pub, args = _i2_dispatch(i2_context, collector=collector)
    outcome = await service.dispatch_revision(
        **args, staging_context=i2_context["staging"]
    )
    assert outcome.input_offset_committable and len(pub.sent_records) == 1
    # A fresh active claim reaches the repository error; both observer admission
    # and observer health reporting fail without replacing the original exception.
    service2, _, _, args2 = _i2_dispatch(i2_context, collector=collector)
    await service2.stage_committed_intent(
        **args2, staging_context=i2_context["staging"]
    )
    claimed = await service2.claim_revision(**args2)
    from app.correlation import dispatch_service as module

    error = module.DispatchStoreError("store unavailable")

    async def fail_tx(*a, **kw):
        raise error

    monkeypatch.setattr(service2, "_run_in_tx", fail_tx)
    with pytest.raises(type(error)) as caught:
        await service2.execute_claimed_attempt(claimed.attempt)
    assert caught.value is error


@pytest.mark.asyncio
async def test_i2_ack_bookkeeping_loss_retransmits_one_logical_publication(
    monkeypatch, i2_context
):
    from app.correlation.dispatch_repository import DispatchStoreError

    collector = CorrelationObservabilityCollector(sync_sink=None)
    service, store, pub, args = _i2_dispatch(i2_context, collector=collector)
    original = service._complete_validated_attempt
    error = DispatchStoreError("connection lost after broker ACK")

    async def lost_receipt(*a, **kw):
        raise error

    monkeypatch.setattr(service, "_complete_validated_attempt", lost_receipt)
    with pytest.raises(DispatchStoreError) as caught:
        await service.dispatch_revision(**args, staging_context=i2_context["staging"])
    assert caught.value is error and len(pub.sent_records) == 1
    monkeypatch.setattr(service, "_complete_validated_attempt", original)
    store.clock.advance(31)
    result = await service.recover_pending_dispatches(tenant_id=args["tenant_id"])
    assert result.outcomes[0].input_offset_committable
    assert len(pub.sent_records) == 2
    assert pub.sent_records[0] == pub.sent_records[1]
    ops = _i2_ops(collector, CorrelationStage.PUBLICATION)
    assert len(ops) == 2 and [op.context.attempt_number for op in ops] == [1, 2]
    assert len({op.context.semantic_fingerprint for op in ops}) == 1
    assert len(_i2_ops(collector, CorrelationStage.BLAST_RADIUS)) == 1
    assert [op.status for op in ops] == [
        OperationStatus.FAILURE,
        OperationStatus.SUCCESS,
    ]
    assert ops[1].metrics.offset == result.outcomes[0].publish_result.offset


@pytest.mark.asyncio
@pytest.mark.parametrize("failure_kind", ["topology", "input", "limit"])
async def test_i2_actual_wrapped_blast_failure_attributed_once(
    monkeypatch, i2_context, failure_kind
):
    from app.correlation import handoff as module
    from app.correlation.blast_radius import (
        BlastRadiusInputError,
        BlastRadiusLimitError,
        BlastRadiusTopologyMismatchError,
    )

    collector = CorrelationObservabilityCollector(sync_sink=None)
    service, _, pub, args = _i2_dispatch(i2_context, collector=collector)
    error = {
        "topology": BlastRadiusTopologyMismatchError,
        "input": BlastRadiusInputError,
        "limit": BlastRadiusLimitError,
    }[failure_kind]("controlled blast failure")

    def fail(**kw):
        raise error

    monkeypatch.setattr(module, "calculate_blast_radius", fail)
    with pytest.raises(Exception) as caught:
        await service.dispatch_revision(**args, staging_context=i2_context["staging"])
    # Production handoff/publication wrapping stays intact, including the source cause.
    chain = caught.value
    causes = []
    while chain is not None:
        causes.append(chain)
        chain = chain.__cause__
    assert error in causes and not pub.sent_records
    (op,) = collector.snapshot_operations()
    (failure,) = collector.snapshot_failures()
    assert op.stage is failure.stage is CorrelationStage.BLAST_RADIUS
    expected = (
        CorrelationFailureCategory.TOPOLOGY_FAILURE
        if failure_kind == "topology"
        else CorrelationFailureCategory.OUTPUT_INVALID
    )
    assert failure.category is expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status",
    ["FAILED_UNAVAILABLE", "FAILED_RETRIABLE", "FAILED_AMBIGUOUS", "FAILED_CONTRACT"],
)
async def test_i2_standalone_typed_failure_outcomes_are_returned_intact(
    monkeypatch, i2_context, status
):
    from app.correlation.publisher import IncidentPublisher, IncidentPublishOutcome

    staging = i2_context["staging"]
    record = dispatch_tests.build_incident_publication_from_intent(
        intent=i2_context["rev1_intent"],
        snapshot=staging.snapshot,
        expected_topology=staging.expected_topology,
        blast_radius_policy=staging.blast_radius_policy,
        correlation_config=staging.correlation_config,
        execution_context=staging.execution_context,
        producer_version=staging.producer_version,
    )
    collector = CorrelationObservabilityCollector(sync_sink=None)
    producer, _ = publisher_tests.transport(record)
    publisher = IncidentPublisher(producer, observability=collector)
    error_type = {
        "FAILED_UNAVAILABLE": publisher_tests.IncidentPublishUnavailableError,
        "FAILED_RETRIABLE": publisher_tests.IncidentPublishRetriableError,
        "FAILED_AMBIGUOUS": publisher_tests.IncidentPublishAmbiguousError,
        "FAILED_CONTRACT": publisher_tests.IncidentPublishContractError,
    }[status]
    error = error_type("secret=must-not-leak")
    cause = ValueError("native broker error")
    error.__cause__ = cause
    outcome = IncidentPublishOutcome(publisher_tests.Status[status], error=error)

    async def failed(_record):
        return outcome

    monkeypatch.setattr(publisher, "_publish", failed)
    returned = await publisher.publish(record)
    assert returned is outcome and returned.error is error and error.__cause__ is cause
    (op,) = collector.snapshot_operations()
    (failure,) = collector.snapshot_failures()
    assert op.status is OperationStatus.FAILURE and op.context.attempt_number == 1
    assert failure.category is CorrelationFailureCategory.PUBLICATION_FAILURE
    assert "must-not-leak" not in serialize_failure_record(failure).decode()


@pytest.mark.asyncio
@pytest.mark.parametrize("conflict_call", [1, 2], ids=["create_race", "update_race"])
async def test_i2_r1_cas_reread_excludes_failed_write_latency_on_create_and_update(
    monkeypatch: pytest.MonkeyPatch, conflict_call: int
) -> None:
    collector = CorrelationObservabilityCollector(sync_sink=None)
    coordinator, plan, sha, _db = _i1_r1_coordinator(monkeypatch, collector)
    original = persistence_service_mod.persist_incident_atomic
    calls = 0
    conflicted = False
    reread_durations_ms: list[float] = []
    original_load = coordinator._load_durable_incident_view

    async def measured_load(**kwargs: Any) -> Any:
        t0 = time.monotonic()
        try:
            return await original_load(**kwargs)
        finally:
            if conflicted:
                reread_durations_ms.append((time.monotonic() - t0) * 1000.0)

    async def delayed_competing_winner(**kwargs: Any) -> Any:
        nonlocal calls, conflicted
        result = await original(**kwargs)
        calls += 1
        if calls == conflict_call:
            await asyncio.sleep(0.25)
            conflicted = True
            raise persistence_tests.IncidentPersistenceConflictError(
                "concurrent writer won CAS"
            )
        return result

    monkeypatch.setattr(
        persistence_service_mod, "persist_incident_atomic", delayed_competing_winner
    )
    monkeypatch.setattr(coordinator, "_load_durable_incident_view", measured_load)
    await coordinator.start()
    try:
        result = await coordinator.run_plan(plan=plan, expected_plan_sha256=sha)
    finally:
        await coordinator.shutdown()

    assert result.status is CorrelationRuntimeRunStatus.COMPLETED
    ops = _i2_ops(collector, CorrelationStage.PERSISTENCE)
    assert len(ops) == 3
    failed = next(op for op in ops if op.status is OperationStatus.FAILURE)
    reread = next(
        op
        for op in ops
        if op.context is not None
        and op.context.execution_mode is ExecutionMode.CAS_REREAD_REPLAY
    )
    assert reread.status is OperationStatus.SUCCESS
    assert reread.metrics is not None and reread.metrics.dml_performed is False
    assert failed.latency_ms >= 200.0
    assert reread_durations_ms and reread_durations_ms[0] < 100.0
    assert reread.latency_ms < 100.0
    assert reread.started_at >= failed.completed_at
    assert (
        collector.snapshot_failures()[0].category
        is CorrelationFailureCategory.PERSISTENCE_CONFLICT
    )


@pytest.mark.asyncio
async def test_i2_r1_cas_reread_failure_also_excludes_failed_write_latency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collector = CorrelationObservabilityCollector(sync_sink=None)
    coordinator, plan, sha, _db = _i1_r1_coordinator(monkeypatch, collector)
    sentinel = persistence_tests.IncidentPersistenceConflictError(
        "conflict without durable row"
    )

    async def delayed_conflict_without_write(**_kwargs: Any) -> Any:
        await asyncio.sleep(0.25)
        raise sentinel

    monkeypatch.setattr(
        persistence_service_mod,
        "persist_incident_atomic",
        delayed_conflict_without_write,
    )
    await coordinator.start()
    try:
        with pytest.raises(persistence_tests.IncidentPersistenceConflictError) as exc:
            await coordinator.run_plan(plan=plan, expected_plan_sha256=sha)
    finally:
        await coordinator.shutdown()

    assert exc.value is sentinel
    ops = _i2_ops(collector, CorrelationStage.PERSISTENCE)
    assert len(ops) == 2
    assert all(op.status is OperationStatus.FAILURE for op in ops)
    failed_write, failed_reread = ops
    assert failed_write.latency_ms >= 200.0
    assert failed_reread.latency_ms < 100.0
    assert failed_reread.started_at >= failed_write.completed_at
    assert failed_reread.context is not None
    assert failed_reread.context.execution_mode is ExecutionMode.CAS_REREAD_REPLAY


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "scenario",
    [
        "completion_failure_altered_to_2",
        "publish_cancel_altered_to_2",
        "record_mismatch_altered_to_2",
        "success_altered_to_2",
        "success_retry_altered_to_1",
        "completion_failure_retry_altered_to_1",
        "pre_reload_lost_claim_unbounded_caller",
    ],
)
async def test_i2_r1_publication_uses_authenticated_active_row_on_failure_and_success(
    monkeypatch: pytest.MonkeyPatch, i2_context: dict[str, Any], scenario: str
) -> None:
    from dataclasses import replace

    from app.correlation.dispatch_repository import (
        DispatchClaimLostError,
        DispatchInputError,
        DispatchStoreError,
    )
    from app.correlation.publisher import (
        IncidentPublishOutcome,
        IncidentPublishStatus,
        IncidentPublishUnavailableError,
    )

    collector = CorrelationObservabilityCollector(sync_sink=None)
    entered = asyncio.Event()

    async def hang(_record: Any) -> Any:
        entered.set()
        await asyncio.Event().wait()

    is_retry_row = "retry" in scenario
    script: list[Any] | None = None
    if scenario == "publish_cancel_altered_to_2":
        script = [hang]
    elif is_retry_row:
        script = [
            IncidentPublishOutcome(
                IncidentPublishStatus.FAILED_UNAVAILABLE,
                error=IncidentPublishUnavailableError("first attempt unavailable"),
            )
        ]

    service, store, pub, args = _i2_dispatch(
        i2_context, collector=collector, script=script
    )
    if is_retry_row:
        first_outcome = await service.dispatch_revision(
            **args, staging_context=i2_context["staging"]
        )
        assert not first_outcome.input_offset_committable
        store.clock.advance(1)
        claim = await service.claim_revision(**args)
        assert claim.attempt is not None
        expected_attempt = 2
        expected_mode = ExecutionMode.RETRY
        altered_count = 1
    else:
        await service.stage_committed_intent(
            **args, staging_context=i2_context["staging"]
        )
        claim = await service.claim_revision(**args)
        assert claim.attempt is not None
        expected_attempt = 1
        expected_mode = ExecutionMode.LIVE
        altered_count = 999 if "unbounded" in scenario else 2

    attempt = claim.attempt
    authority = store.dispatches[(args["tenant_id"], args["incident_id"], 1)]
    assert authority.attempt_count == expected_attempt
    altered = replace(
        attempt, dispatch=replace(attempt.dispatch, attempt_count=altered_count)
    )

    if scenario in (
        "completion_failure_altered_to_2",
        "completion_failure_retry_altered_to_1",
    ):
        error = DispatchStoreError("post-ACK completion error")

        async def fail_complete(*_a: Any, **_kw: Any) -> Any:
            raise error

        monkeypatch.setattr(service, "_complete_validated_attempt", fail_complete)
        with pytest.raises(DispatchStoreError) as caught:
            await service.execute_claimed_attempt(altered)
        assert caught.value is error
        op = _i2_ops(collector, CorrelationStage.PUBLICATION)[-1]
        failure = collector.snapshot_failures()[-1]
        assert op.status is OperationStatus.FAILURE
        assert op.context is not None
        assert op.context.attempt_number == expected_attempt
        assert op.context.execution_mode is expected_mode
        assert failure.context is not None
        assert failure.context.attempt_number == expected_attempt
        assert failure.context.execution_mode is expected_mode
    elif scenario == "publish_cancel_altered_to_2":
        task = asyncio.create_task(service.execute_claimed_attempt(altered))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        op = _i2_ops(collector, CorrelationStage.PUBLICATION)[-1]
        failure = collector.snapshot_failures()[-1]
        assert op.status is OperationStatus.FAILURE
        assert op.context is not None
        assert op.context.attempt_number == 1
        assert op.context.execution_mode is ExecutionMode.LIVE
        assert failure.context is not None
        assert failure.context.attempt_number == 1
        assert failure.context.execution_mode is ExecutionMode.LIVE
    elif scenario == "record_mismatch_altered_to_2":
        from app.correlation import dispatch_service as ds_mod

        real_match = ds_mod._record_matches_dispatch_row
        match_calls = 0

        def _fail_post_reload_match(record: Any, row: Any) -> bool:
            nonlocal match_calls
            match_calls += 1
            if match_calls == 2:
                return False
            return real_match(record, row)

        monkeypatch.setattr(
            ds_mod, "_record_matches_dispatch_row", _fail_post_reload_match
        )
        with pytest.raises(DispatchInputError):
            await service.execute_claimed_attempt(altered)
        assert match_calls >= 2
        op = _i2_ops(collector, CorrelationStage.PUBLICATION)[-1]
        failure = collector.snapshot_failures()[-1]
        assert op.status is OperationStatus.FAILURE
        assert op.context is not None
        assert op.context.attempt_number == 1
        assert op.context.execution_mode is ExecutionMode.LIVE
        assert failure.context is not None
        assert failure.context.attempt_number == 1
        assert failure.context.execution_mode is ExecutionMode.LIVE
    elif scenario in ("success_altered_to_2", "success_retry_altered_to_1"):
        outcome = await service.execute_claimed_attempt(altered)
        assert outcome.input_offset_committable
        assert outcome.attempt_number == expected_attempt
        op = _i2_ops(collector, CorrelationStage.PUBLICATION)[-1]
        assert op.status is OperationStatus.SUCCESS
        assert op.context is not None
        assert op.context.attempt_number == expected_attempt
        assert op.context.execution_mode is expected_mode
        assert op.metrics is not None
        assert op.metrics.attempt_number == expected_attempt
    else:
        # Pre-reload failure: claim expired so active_row is None; bounded caller identity only
        store.clock.advance(31)
        with pytest.raises(DispatchClaimLostError):
            await service.execute_claimed_attempt(altered)
        assert not pub.sent_records
        op = _i2_ops(collector, CorrelationStage.PUBLICATION)[-1]
        failure = collector.snapshot_failures()[-1]
        assert op.status is OperationStatus.FAILURE
        assert op.context is not None
        assert op.context.tenant_id == args["tenant_id"]
        assert op.context.incident_id == args["incident_id"]
        assert op.context.incident_revision == 1
        assert op.context.attempt_number is None
        assert failure.category is CorrelationFailureCategory.PUBLICATION_FAILURE


# ============================================================================
# TASK 4.13-E1 — EVALUATION INSTRUMENTATION & REPRODUCIBILITY LEDGER
# ============================================================================


def _e1_repo_and_workspace() -> tuple[Any, Any]:
    from pathlib import Path

    repo = Path(__file__).resolve().parents[2]
    return repo, repo.parent


def _e1_load_package() -> tuple[bytes, bytes, bytes, bytes, Any, Any, tuple[Any, ...]]:
    from app.correlation import evaluation as eval_mod

    repo, _ = _e1_repo_and_workspace()
    config_raw = (
        repo / "research/configs/phase4_correlation_evaluation.json"
    ).read_bytes()
    runtime_raw = (
        repo / "research/datasets/phase4_correlation_evaluation/runtime.json"
    ).read_bytes()
    truth_raw = (
        repo / "research/datasets/phase4_correlation_evaluation/truth.json"
    ).read_bytes()
    topology_raw = (
        repo / "research/datasets/phase4_correlation_evaluation/topologies.json"
    ).read_bytes()
    config = eval_mod.deserialize_evaluation(eval_mod.EvaluationConfig, config_raw)
    runtime = eval_mod.deserialize_evaluation(eval_mod.RuntimeInputs, runtime_raw)
    plans = eval_mod.plan_evaluation(config_raw, runtime)
    return config_raw, runtime_raw, truth_raw, topology_raw, config, runtime, plans


def _e1_request_for_case(
    config: Any, runtime: Any, plans: tuple[Any, ...], index: int = 0
) -> tuple[Any, Any, Any, tuple[Any, ...]]:
    import hashlib

    from app.correlation import evaluation as eval_mod

    repo, workspace = _e1_repo_and_workspace()
    case = runtime.cases[index]
    plan = next(p for p in plans if p.case_id == case.case_id and p.warmup)
    if all(
        (workspace / source.path).is_file()
        and hashlib.sha256((workspace / source.path).read_bytes()).hexdigest()
        == source.sha256
        for source in config.source_identities
    ):
        root, sources = workspace, config.source_identities
    else:
        repo_sources = []
        for source in config.source_identities:
            if not source.path.startswith("aegisops/"):
                continue
            rel = source.path.removeprefix("aegisops/")
            raw = (repo / rel).read_bytes()
            repo_sources.append(
                eval_mod.PortableIdentity(
                    path=rel, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()
                )
            )
        root, sources = repo, tuple(repo_sources)
    req = eval_mod.RuntimeRequest(
        plan=plan,
        case=case,
        policy=config.policies[0],
        topology=next(t for t in config.topologies if t.name == case.topology_key),
        sources=sources,
        workspace=str(root),
        environment=eval_mod.runtime_environment(),
    )
    return req, root, repo, sources


def _e1_executed_source_paths(
    workspace_root: Any, repo_root: Any, base_sources: tuple[Any, ...]
) -> tuple[str, ...]:
    prefix = (
        f"{repo_root.resolve().relative_to(workspace_root.resolve()).as_posix()}/"
        if repo_root.resolve() != workspace_root.resolve()
        else ""
    )
    extra = (
        f"{prefix}backend/app/correlation/__init__.py",
        f"{prefix}backend/app/correlation/evaluation.py",
        f"{prefix}backend/app/correlation/evaluation_metrics.py",
        f"{prefix}backend/app/correlation/evaluation_artifacts.py",
        f"{prefix}backend/app/correlation/observability.py",
        f"{prefix}scripts/run_phase4_correlation_evaluation.py",
    )
    return tuple(sorted({*(src.path for src in base_sources), *extra}))


class _E1RaisingSyncSink:
    def emit_operation(self, record: Any) -> None:
        raise RuntimeError("e1 sync operation sink failure")

    def emit_failure(self, record: Any) -> None:
        raise RuntimeError("e1 sync failure sink failure")


def test_e1_obs_fix_10a_capture_runtime_attempt_and_run_single_owner_and_silent_worker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.correlation import evaluation as eval_mod

    _, _, _, _, config, runtime, plans = _e1_load_package()
    req, _, repo, _ = _e1_request_for_case(config, runtime, plans, index=0)
    script = str(repo / "scripts/run_phase4_correlation_evaluation.py")
    case_raw = eval_mod.serialize_evaluation(req.case)

    # 1. Baseline run with observability=None
    baseline_run, baseline_out, baseline_err, _ = eval_mod.capture_runtime_attempt(
        req.plan,
        case_raw,
        req.policy,
        req.topology,
        req.sources,
        req.workspace,
        script,
        req.environment,
    )
    assert baseline_run.terminal_status == "SUCCESS"
    assert baseline_err.splitlines() in (
        [],
        [b"Importing plotly failed. Interactive plots will not work."],
    )

    # 2. Instrumented capture_runtime_attempt -> exactly 1 evaluation op, 0 nested dupes, silent worker
    collector = CorrelationObservabilityCollector()
    try:
        obs_run, obs_out, obs_err, _ = eval_mod.capture_runtime_attempt(
            req.plan,
            case_raw,
            req.policy,
            req.topology,
            req.sources,
            req.workspace,
            script,
            req.environment,
            observability=collector,
            code_revision=CODE_REV,
        )
        assert obs_run.terminal_status == "SUCCESS"
        assert eval_mod.compute_evaluation_run_semantic_sha256(
            obs_run
        ) == eval_mod.compute_evaluation_run_semantic_sha256(baseline_run)
        assert obs_err.splitlines() in (
            [],
            [b"Importing plotly failed. Interactive plots will not work."],
        )
        # Every stdout line from child worker is a valid Task 4.11 JSONL frame (no structlog noise)
        frames = [json.loads(line) for line in obs_out.splitlines()]
        assert frames
        assert all(
            f["kind"] in {"stage", "delivery", "decision", "enrichment", "result"}
            for f in frames
        )

        ops = collector.snapshot_operations()
        failures = collector.snapshot_failures()
        assert len(ops) == 1
        assert len(failures) == 0
        summary = collector.summary()
        assert summary.operations_by_stage[CorrelationStage.EVALUATION] == 1
        for stage in CorrelationStage:
            if stage is not CorrelationStage.EVALUATION:
                assert summary.operations_by_stage[stage] == 0

        op = ops[0]
        assert op.stage is CorrelationStage.EVALUATION
        assert op.status is OperationStatus.SUCCESS
        assert op.context is not None
        assert op.context.correlation_id == req.plan.run
        assert op.context.package_id == eval_mod.DEFAULT_EVALUATION_PACKAGE_ID
        assert op.context.package_version == eval_mod.DEFAULT_EVALUATION_PACKAGE_VERSION
        assert op.context.code_revision == CODE_REV
        assert op.context.config_version == req.policy.config.policy_version
        assert op.context.config_fingerprint == req.policy.configuration_fingerprint
        assert op.context.topology_version == req.topology.pin.topology_version
        assert (
            op.context.topology_snapshot_fingerprint
            == req.topology.pin.snapshot_fingerprint
        )
        assert op.context.scenario_id == "case-001"
        assert op.context.seed == 42
        assert op.context.execution_mode is ExecutionMode.EVALUATION_WORKER
        assert op.metrics is not None
        assert op.metrics.unit_count == 5
        assert op.metrics.decision_count == 1
        assert op.metrics.terminal_status == "SUCCESS"
        assert serialize_operation_record(op)
    finally:
        collector.close()

    # 3. Direct capture_runtime_run -> exactly 1 evaluation op
    direct_collector = CorrelationObservabilityCollector()
    try:
        direct_run, _, _, _ = eval_mod.capture_runtime_run(
            req,
            script,
            observability=direct_collector,
            code_revision=CODE_REV,
        )
        assert direct_run.terminal_status == "SUCCESS"
        assert len(direct_collector.snapshot_operations()) == 1
        assert len(direct_collector.snapshot_failures()) == 0
        assert (
            direct_collector.snapshot_operations()[0].stage
            is CorrelationStage.EVALUATION
        )
    finally:
        direct_collector.close()

    # 4. Type validation on observability parameter (before monkeypatching)
    with pytest.raises(TypeError, match="CorrelationObservabilityCollector"):
        eval_mod.capture_runtime_attempt(
            req.plan,
            case_raw,
            req.policy,
            req.topology,
            req.sources,
            req.workspace,
            script,
            req.environment,
            observability="not-a-collector",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match="CorrelationObservabilityCollector"):
        eval_mod.capture_runtime_run(
            req,
            script,
            observability="not-a-collector",  # type: ignore[arg-type]
        )

    # 5. Backward compatibility: observability=None forwards zero observability kwargs
    forwarded_kwargs: list[dict[str, Any]] = []

    def _spy_capture_runtime_run(
        request: Any, worker_script: str, *, capture_folder: str | None = None
    ) -> tuple[Any, bytes, bytes, int]:
        forwarded_kwargs.append({"capture_folder": capture_folder})
        return baseline_run, baseline_out, baseline_err, 1234

    monkeypatch.setattr(eval_mod, "capture_runtime_run", _spy_capture_runtime_run)
    eval_mod.capture_runtime_attempt(
        req.plan,
        case_raw,
        req.policy,
        req.topology,
        req.sources,
        req.workspace,
        script,
        req.environment,
    )
    assert forwarded_kwargs == [{"capture_folder": None}]


def test_e1_ground_truth_isolation_never_reaches_worker_or_grouping() -> None:
    import copy

    from app.correlation import evaluation as eval_mod

    config_raw, runtime_raw, truth_raw, topology_raw, config, runtime, plans = (
        _e1_load_package()
    )
    assert "truth" not in eval_mod.RuntimeRequest.model_fields
    req, workspace_root, repo_root, sources = _e1_request_for_case(
        config, runtime, plans, index=8
    )
    script = str(repo_root / "scripts/run_phase4_correlation_evaluation.py")
    case_raw = eval_mod.serialize_evaluation(req.case)

    sidecar = json.loads(truth_raw)
    altered = copy.deepcopy(sidecar)
    altered["cases"][8]["truth_groups"].reverse()
    for grp in altered["cases"][8]["truth_groups"]:
        grp["group"] = "mutated-" + grp["group"]
    assert altered != sidecar

    c1 = CorrelationObservabilityCollector()
    c2 = CorrelationObservabilityCollector()
    try:
        run1, _, _, _ = eval_mod.capture_runtime_attempt(
            req.plan,
            case_raw,
            req.policy,
            req.topology,
            req.sources,
            req.workspace,
            script,
            req.environment,
            observability=c1,
        )
        run2, _, _, _ = eval_mod.capture_runtime_attempt(
            req.plan,
            case_raw,
            req.policy,
            req.topology,
            req.sources,
            req.workspace,
            script,
            req.environment,
            observability=c2,
        )
        assert eval_mod.compute_evaluation_run_semantic_sha256(
            run1
        ) == eval_mod.compute_evaluation_run_semantic_sha256(run2)
        exec_paths = _e1_executed_source_paths(workspace_root, repo_root, sources)
        rec1 = eval_mod.build_evaluation_reproducibility_record(
            run=run1,
            request=req,
            config_raw=config_raw,
            runtime_raw=runtime_raw,
            topology_raw=topology_raw,
            workspace_root=workspace_root,
            repo_root=repo_root,
            executed_source_paths=exec_paths,
            supervisor_latency_ms=c1.snapshot_operations()[0].latency_ms,
        )
        rec2 = eval_mod.build_evaluation_reproducibility_record(
            run=run2,
            request=req,
            config_raw=config_raw,
            runtime_raw=runtime_raw,
            topology_raw=topology_raw,
            workspace_root=workspace_root,
            repo_root=repo_root,
            executed_source_paths=exec_paths,
            supervisor_latency_ms=c2.snapshot_operations()[0].latency_ms,
        )
        cmp = eval_mod.require_evaluation_reproducibility(rec1, rec2)
        assert cmp.equivalent is True
        # Ledger binds opaque truth_identity digest without passing truth to runtime grouping
        truth_art = next(
            a
            for a in rec1.ledger.input_identity.input_artifacts
            if a.path == config.truth_identity.path
        )
        assert truth_art.sha256 == config.truth_identity.sha256
    finally:
        c1.close()
        c2.close()


def test_e1_obs_fix_10b_non_success_statuses_and_contract_errors(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess as sp

    from app.correlation import evaluation as eval_mod

    _, _, _, _, config, runtime, plans = _e1_load_package()
    req0, _, repo, _ = _e1_request_for_case(config, runtime, plans, index=0)
    script = str(repo / "scripts/run_phase4_correlation_evaluation.py")

    # 1. CAPACITY_REJECTED (92 units -> no child spawned)
    over_units = [
        {
            "unit": f"u{i:03}",
            "service": "order-service",
            "metric": "latency_ms",
            "observed_value": 10.0,
            "event_offset_seconds": i,
        }
        for i in range(92)
    ]
    over_deliveries = [
        {"delivery": f"d{i:03}", "unit": f"u{i:03}", "arrival_offset_seconds": i}
        for i in range(92)
    ]
    over_case_raw = json.dumps(
        {
            "case_id": req0.plan.case_id,
            "topology_key": req0.topology.name,
            "units": over_units,
            "deliveries": over_deliveries,
            "decisions": [
                {
                    "decision": req0.plan.decision_ids[0],
                    "arrival_cutoff_seconds": 100,
                    "watermark_offset_seconds": 100,
                }
            ],
        }
    ).encode("utf-8")

    cap_base, _, _, _ = eval_mod.capture_runtime_attempt(
        req0.plan,
        over_case_raw,
        req0.policy,
        req0.topology,
        req0.sources,
        req0.workspace,
        script,
        req0.environment,
    )
    cap_collector = CorrelationObservabilityCollector()
    try:
        cap_obs, _, _, _ = eval_mod.capture_runtime_attempt(
            req0.plan,
            over_case_raw,
            req0.policy,
            req0.topology,
            req0.sources,
            req0.workspace,
            script,
            req0.environment,
            observability=cap_collector,
        )
        assert cap_obs.terminal_status == "CAPACITY_REJECTED"
        assert eval_mod.compute_evaluation_run_semantic_sha256(
            cap_obs
        ) == eval_mod.compute_evaluation_run_semantic_sha256(cap_base)
        ops = cap_collector.snapshot_operations()
        fails = cap_collector.snapshot_failures()
        assert len(ops) == 1 and len(fails) == 1
        assert ops[0].status is OperationStatus.FAILURE
        assert ops[0].metrics is not None
        assert ops[0].metrics.unit_count == 92
        assert ops[0].metrics.decision_count == 0
        assert ops[0].metrics.terminal_status == "CAPACITY_REJECTED"
        assert fails[0].category is CorrelationFailureCategory.EVALUATION_FAILURE
        assert fails[0].failure_type == "RuntimeCapacityError"
        assert serialize_failure_record(fails[0])
    finally:
        cap_collector.close()

    # 2. CONTEXT_UNAVAILABLE (real isolated worker on case-015, index 14)
    req14, _, _, _ = _e1_request_for_case(config, runtime, plans, index=14)
    ctx_collector = CorrelationObservabilityCollector()
    try:
        ctx_run, _, _, _ = eval_mod.capture_runtime_run(
            req14, script, observability=ctx_collector
        )
        assert ctx_run.terminal_status == "CONTEXT_UNAVAILABLE"
        ops = ctx_collector.snapshot_operations()
        fails = ctx_collector.snapshot_failures()
        assert len(ops) == 1 and len(fails) == 1
        assert ops[0].status is OperationStatus.FAILURE
        assert ops[0].metrics is not None
        assert ops[0].metrics.terminal_status == "CONTEXT_UNAVAILABLE"
        assert fails[0].category is CorrelationFailureCategory.EVALUATION_FAILURE
    finally:
        ctx_collector.close()

    # 3. RUNTIME_ERROR (crashing worker subprocess)
    crash_worker = tmp_path / "crash_worker.py"
    crash_worker.write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
    crash_collector = CorrelationObservabilityCollector()
    try:
        crash_run, _, _, _ = eval_mod.capture_runtime_run(
            req0, str(crash_worker), observability=crash_collector
        )
        assert crash_run.terminal_status == "RUNTIME_ERROR"
        ops = crash_collector.snapshot_operations()
        fails = crash_collector.snapshot_failures()
        assert len(ops) == 1 and len(fails) == 1
        assert ops[0].status is OperationStatus.FAILURE
        assert fails[0].category is CorrelationFailureCategory.EVALUATION_FAILURE
        assert fails[0].failure_type == "WorkerExit"
    finally:
        crash_collector.close()

    # 4. TIMEOUT (controlled subprocess timeout path with >= 30s elapsed clock)
    fake_clock = [1_000_000_000]

    def _fake_perf_counter_ns() -> int:
        return fake_clock[0]

    class _TimeoutPopen:
        def __init__(self, args: Any, **_kw: Any) -> None:
            self.args = args
            self.pid = 42424
            self.returncode = -9
            self._killed = False

        def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
            if not self._killed:
                fake_clock[0] += 31_000_000_000
                raise sp.TimeoutExpired(cmd=self.args, timeout=timeout or 30)
            return b"", b""

        def kill(self) -> None:
            self._killed = True

    monkeypatch.setattr(time, "perf_counter_ns", _fake_perf_counter_ns)
    monkeypatch.setattr(eval_mod.subprocess, "Popen", _TimeoutPopen)
    to_collector = CorrelationObservabilityCollector()
    try:
        to_run, _, _, _ = eval_mod.capture_runtime_run(
            req0, script, observability=to_collector
        )
        assert to_run.terminal_status == "TIMEOUT"
        ops = to_collector.snapshot_operations()
        fails = to_collector.snapshot_failures()
        assert len(ops) == 1 and len(fails) == 1
        assert ops[0].status is OperationStatus.FAILURE
        assert fails[0].category is CorrelationFailureCategory.EVALUATION_FAILURE
        assert fails[0].failure_type == "TimeoutExpired"
    finally:
        to_collector.close()

    # 5. EvaluationContractError (invalid deadline_seconds) -> FAILURE + exact exception
    err_collector = CorrelationObservabilityCollector()
    try:
        with pytest.raises(eval_mod.EvaluationContractError):
            eval_mod.capture_runtime_run(
                req0, script, deadline_seconds=10, observability=err_collector
            )
        ops = err_collector.snapshot_operations()
        fails = err_collector.snapshot_failures()
        assert len(ops) == 1 and len(fails) == 1
        assert ops[0].status is OperationStatus.FAILURE
        assert fails[0].category is CorrelationFailureCategory.EVALUATION_FAILURE
        assert fails[0].failure_type == "EvaluationContractError"
    finally:
        err_collector.close()


def test_e1_obs_fix_10c_comparison_render_and_publish_single_owner_and_sink_isolation(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib
    import os
    import runpy

    from app.correlation import evaluation as eval_mod
    from app.correlation import evaluation_artifacts as artifacts_mod
    from app.correlation import evaluation_metrics as metrics_mod

    repo, _ = _e1_repo_and_workspace()
    helpers = runpy.run_path(
        str(repo / "backend/tests/test_correlation_evaluation_metrics.py")
    )
    config_raw, runtime_raw, truth_raw, topology_raw, raw_outcomes = helpers[
        "development_raw"
    ].__wrapped__()
    config_sha = hashlib.sha256(config_raw).hexdigest()
    raw_sha = hashlib.sha256(raw_outcomes).hexdigest()

    # 1. Direct calculate_comparison -> 1 evaluation SUCCESS (evaluation_reduction)
    cmp_collector = CorrelationObservabilityCollector()
    try:
        baseline_cmp = metrics_mod.calculate_comparison(
            config_raw,
            runtime_raw,
            truth_raw,
            topology_raw,
            raw_outcomes,
            expected_config_sha256=config_sha,
            expected_raw_sha256=raw_sha,
        )
        obs_cmp = metrics_mod.calculate_comparison(
            config_raw,
            runtime_raw,
            truth_raw,
            topology_raw,
            raw_outcomes,
            expected_config_sha256=config_sha,
            expected_raw_sha256=raw_sha,
            observability=cmp_collector,
            code_revision=CODE_REV,
        )
        assert obs_cmp == baseline_cmp
        ops = cmp_collector.snapshot_operations()
        assert len(ops) == 1
        assert len(cmp_collector.snapshot_failures()) == 0
        op = ops[0]
        assert op.stage is CorrelationStage.EVALUATION
        assert op.status is OperationStatus.SUCCESS
        assert op.context is not None
        assert op.context.execution_mode is ExecutionMode.EVALUATION_REDUCTION
        assert op.context.code_revision == CODE_REV
        assert op.context.config_fingerprint == config_sha
        assert op.context.package_id == eval_mod.DEFAULT_EVALUATION_PACKAGE_ID
        assert op.context.package_version == eval_mod.DEFAULT_EVALUATION_PACKAGE_VERSION
        expected_decisions = sum(
            len(r.decisions)
            for r in eval_mod.deserialize_evaluation(
                eval_mod.RawOutcomes, raw_outcomes, limit=eval_mod.MAX_RAW_BYTES
            ).runs
        )
        assert op.metrics is not None
        assert (op.metrics.unit_count or 0) > 0
        assert op.metrics.decision_count == expected_decisions
        assert op.metrics.terminal_status == "SUCCESS"
    finally:
        cmp_collector.close()

    # 2. calculate_comparison failure path (raw hash mismatch)
    cmp_err_collector = CorrelationObservabilityCollector()
    try:
        with pytest.raises(eval_mod.EvaluationContractError):
            metrics_mod.calculate_comparison(
                config_raw,
                runtime_raw,
                truth_raw,
                topology_raw,
                raw_outcomes,
                expected_config_sha256=config_sha,
                expected_raw_sha256="0" * 64,
                observability=cmp_err_collector,
            )
        assert len(cmp_err_collector.snapshot_operations()) == 1
        assert len(cmp_err_collector.snapshot_failures()) == 1
        assert (
            cmp_err_collector.snapshot_failures()[0].category
            is CorrelationFailureCategory.EVALUATION_FAILURE
        )
    finally:
        cmp_err_collector.close()

    # 3. render_artifacts -> 1 evaluation SUCCESS (evaluation_rendering, artifact_count=10, 0 nested dupes)
    render_collector = CorrelationObservabilityCollector()
    try:
        baseline_files = artifacts_mod.render_artifacts(
            config_raw,
            runtime_raw,
            truth_raw,
            topology_raw,
            raw_outcomes,
            expected_config_sha256=config_sha,
            expected_raw_sha256=raw_sha,
        )
        obs_files = artifacts_mod.render_artifacts(
            config_raw,
            runtime_raw,
            truth_raw,
            topology_raw,
            raw_outcomes,
            expected_config_sha256=config_sha,
            expected_raw_sha256=raw_sha,
            observability=render_collector,
            code_revision=CODE_REV,
        )
        assert obs_files == baseline_files
        ops = render_collector.snapshot_operations()
        assert len(ops) == 1
        assert len(render_collector.snapshot_failures()) == 0
        assert ops[0].context is not None
        assert ops[0].context.execution_mode is ExecutionMode.EVALUATION_RENDERING
        assert ops[0].metrics is not None
        assert ops[0].metrics.artifact_count == 10
        assert ops[0].metrics.terminal_status == "SUCCESS"
    finally:
        render_collector.close()

    # 4. Sink failure isolation on render_artifacts -> identical bytes, 0 business failures
    failing_sink_collector = CorrelationObservabilityCollector(
        sync_sink=_E1RaisingSyncSink()
    )
    try:
        sink_files = artifacts_mod.render_artifacts(
            config_raw,
            runtime_raw,
            truth_raw,
            topology_raw,
            raw_outcomes,
            expected_config_sha256=config_sha,
            expected_raw_sha256=raw_sha,
            observability=failing_sink_collector,
        )
        assert sink_files == baseline_files
        assert len(failing_sink_collector.snapshot_operations()) == 1
        assert len(failing_sink_collector.snapshot_failures()) == 0
    finally:
        failing_sink_collector.close()
    assert failing_sink_collector.health().sink_failure_count >= 1

    # 5. render_artifacts with observability=None forwards zero observability kwargs
    forwarded: list[dict[str, Any]] = []
    real_calc = metrics_mod.calculate_comparison

    def _spy_calc(
        c: bytes,
        r: bytes,
        t: bytes,
        topo: bytes,
        raw: bytes,
        *,
        expected_config_sha256: str,
        expected_raw_sha256: str,
    ) -> Any:
        forwarded.append(
            {
                "expected_config_sha256": expected_config_sha256,
                "expected_raw_sha256": expected_raw_sha256,
            }
        )
        return real_calc(
            c,
            r,
            t,
            topo,
            raw,
            expected_config_sha256=expected_config_sha256,
            expected_raw_sha256=expected_raw_sha256,
        )

    monkeypatch.setattr(metrics_mod, "calculate_comparison", _spy_calc)
    artifacts_mod.render_artifacts(
        config_raw,
        runtime_raw,
        truth_raw,
        topology_raw,
        raw_outcomes,
        expected_config_sha256=config_sha,
        expected_raw_sha256=raw_sha,
    )
    assert len(forwarded) == 1

    # 6. publish_artifacts -> 1 evaluation SUCCESS (evaluation_publication) + collision FAILURE
    if os.name == "nt":
        pub_collector = CorrelationObservabilityCollector()
        try:
            dest = tmp_path / "published_pkg"
            receipt_path = tmp_path / "published_receipt.json"
            receipt = artifacts_mod.publish_artifacts(
                obs_files,
                dest,
                receipt_path,
                expected_config_sha256=config_sha,
                expected_raw_sha256=raw_sha,
                observability=pub_collector,
                code_revision=CODE_REV,
            )
            assert receipt["verified"] is True
            ops = pub_collector.snapshot_operations()
            assert len(ops) == 1
            assert len(pub_collector.snapshot_failures()) == 0
            assert ops[0].context is not None
            assert ops[0].context.execution_mode is ExecutionMode.EVALUATION_PUBLICATION
            assert ops[0].metrics is not None
            assert ops[0].metrics.artifact_count == 10
            assert ops[0].metrics.terminal_status == "SUCCESS"

            # Collision against existing destination -> 1 FAILURE + 1 EVALUATION_FAILURE
            with pytest.raises(FileExistsError):
                artifacts_mod.publish_artifacts(
                    obs_files,
                    dest,
                    tmp_path / "second_receipt.json",
                    expected_config_sha256=config_sha,
                    expected_raw_sha256=raw_sha,
                    observability=pub_collector,
                )
            ops = pub_collector.snapshot_operations()
            fails = pub_collector.snapshot_failures()
            assert len(ops) == 2 and len(fails) == 1
            assert ops[1].status is OperationStatus.FAILURE
            assert fails[0].category is CorrelationFailureCategory.EVALUATION_FAILURE
            assert fails[0].failure_type == "FileExistsError"
        finally:
            pub_collector.close()


def test_e1_reproducibility_ledger_repeated_runs_visible_timing_and_precommit_dirty_state() -> (
    None
):
    from app.correlation import evaluation as eval_mod
    from app.correlation.observability import (
        EXCLUDED_VOLATILE_REPRODUCIBILITY_FIELDS,
        CorrelationReproducibilityLedger,
    )

    config_raw, runtime_raw, _, topology_raw, config, runtime, plans = (
        _e1_load_package()
    )
    req, workspace_root, repo_root, sources = _e1_request_for_case(
        config, runtime, plans, index=0
    )
    script = str(repo_root / "scripts/run_phase4_correlation_evaluation.py")
    case_raw = eval_mod.serialize_evaluation(req.case)
    exec_paths = _e1_executed_source_paths(workspace_root, repo_root, sources)

    code_before, git_id = eval_mod.capture_evaluation_code_and_git_identity(
        workspace_root, repo_root, exec_paths
    )
    # Assert the actual checkout state: CI is clean; development may be dirty.
    # The controlled clean/dirty fixture below independently covers both modes.
    import subprocess as sp

    expected_head = (
        sp.check_output(["git", "-C", str(repo_root), "rev-parse", "HEAD"])
        .decode()
        .strip()
    )
    expected_dirty = bool(
        sp.check_output(
            ["git", "-C", str(repo_root), "status", "--porcelain=v1", "-z", "-uall"]
        )
    )
    assert git_id.git_head == expected_head
    assert git_id.dirty is expected_dirty
    assert bool(git_id.dirty_paths) is expected_dirty
    assert git_id.source_bundle_sha256 == code_before.code_bundle_sha256
    assert code_before.code_revision == expected_head + (
        "-dirty" if expected_dirty else ""
    )

    # Run A: observability=None
    run_a, _, _, _ = eval_mod.capture_runtime_attempt(
        req.plan,
        case_raw,
        req.policy,
        req.topology,
        req.sources,
        req.workspace,
        script,
        req.environment,
    )
    # Run B: healthy collector
    col_b = CorrelationObservabilityCollector()
    try:
        run_b, _, _, _ = eval_mod.capture_runtime_attempt(
            req.plan,
            case_raw,
            req.policy,
            req.topology,
            req.sources,
            req.workspace,
            script,
            req.environment,
            observability=col_b,
            code_revision=code_before.code_revision,
        )
        sup_latency_b = col_b.snapshot_operations()[0].latency_ms
    finally:
        col_b.close()

    # Run C: raising sync sink + explicit timing difference
    col_c = CorrelationObservabilityCollector(sync_sink=_E1RaisingSyncSink())
    try:
        run_c, _, _, _ = eval_mod.capture_runtime_attempt(
            req.plan,
            case_raw,
            req.policy,
            req.topology,
            req.sources,
            req.workspace,
            script,
            req.environment,
            observability=col_c,
            code_revision=code_before.code_revision,
        )
        sup_latency_c = col_c.snapshot_operations()[0].latency_ms + 25.5
    finally:
        col_c.close()

    # Ensure deterministic non-zero wall timing delta on Run C without touching any semantic field
    wall_c = next(t for t in run_c.timings if t.stage == "worker_wall")
    shifted_elapsed = run_a.elapsed_ns + 5_000_000
    run_c_timed = run_c.model_copy(
        update={
            "elapsed_ns": shifted_elapsed,
            "timings": tuple(
                t.model_copy(update={"elapsed_ns": shifted_elapsed})
                if t is wall_c
                else t
                for t in run_c.timings
            ),
        }
    )

    rec_a = eval_mod.build_evaluation_reproducibility_record(
        run=run_a,
        request=req,
        config_raw=config_raw,
        runtime_raw=runtime_raw,
        topology_raw=topology_raw,
        workspace_root=workspace_root,
        repo_root=repo_root,
        executed_source_paths=exec_paths,
        code_identity_before=code_before,
        git_identity=git_id,
    )
    rec_b = eval_mod.build_evaluation_reproducibility_record(
        run=run_b,
        request=req,
        config_raw=config_raw,
        runtime_raw=runtime_raw,
        topology_raw=topology_raw,
        workspace_root=workspace_root,
        repo_root=repo_root,
        executed_source_paths=exec_paths,
        code_identity_before=code_before,
        git_identity=git_id,
        supervisor_latency_ms=sup_latency_b,
    )
    rec_c = eval_mod.build_evaluation_reproducibility_record(
        run=run_c_timed,
        request=req,
        config_raw=config_raw,
        runtime_raw=runtime_raw,
        topology_raw=topology_raw,
        workspace_root=workspace_root,
        repo_root=repo_root,
        executed_source_paths=exec_paths,
        code_identity_before=code_before,
        git_identity=git_id,
        supervisor_latency_ms=sup_latency_c,
    )

    # Verify all required bindings are populated
    assert set(CorrelationReproducibilityLedger.model_fields).isdisjoint(
        EXCLUDED_VOLATILE_REPRODUCIBILITY_FIELDS
    )
    assert rec_a.ledger.dependency_identity.lockfile_identity is not None
    assert rec_a.ledger.dependency_identity.lockfile_identity.path.endswith(
        "poetry.lock"
    )
    assert rec_a.ledger.execution_pins.seed == 42
    assert len(rec_a.ledger.semantic_outputs.incidents) >= 1
    assert len(rec_a.ledger.semantic_outputs.handoffs) >= 1
    assert rec_a.ledger.semantic_outputs.evaluation_semantic_sha256 is not None

    # Repeated runs produce equivalent incident outputs and fingerprints
    cmp_ab = eval_mod.require_evaluation_reproducibility(rec_a, rec_b)
    cmp_bc = eval_mod.require_evaluation_reproducibility(rec_b, rec_c)
    cmp_ac = eval_mod.require_evaluation_reproducibility(rec_a, rec_c)
    assert cmp_ab.equivalent is True
    assert cmp_bc.equivalent is True
    assert cmp_ac.equivalent is True
    assert rec_a.ledger.semantic_outputs == rec_b.ledger.semantic_outputs
    assert rec_b.ledger.semantic_outputs == rec_c.ledger.semantic_outputs

    # Timing differences remain visibly reported without causing semantic mismatch
    assert cmp_ac.timing_delta.timing_differences_observed is True
    assert cmp_ac.timing_delta.worker_wall_delta_ns == 5_000_000
    assert cmp_bc.timing_delta.timing_differences_observed is True
    assert cmp_bc.timing_delta.supervisor_latency_delta_ms is not None
    assert cmp_ac.ledger_comparison.semantic_matched is True
    assert cmp_ac.mismatches == ()

    # Canonical serialization round-trip and duplicate-key rejection
    raw_rec = eval_mod.serialize_evaluation_reproducibility_record(rec_b)
    assert eval_mod.deserialize_evaluation_reproducibility_record(raw_rec) == rec_b
    with pytest.raises(eval_mod.EvaluationContractError):
        eval_mod.deserialize_evaluation_reproducibility_record(
            b'{"schema_version":"correlation-evaluation-reproducibility/1.0","schema_version":"x"}'
        )


def test_e1_git_working_tree_clean_vs_dirty_drift_rejection_and_exports(
    tmp_path: Any,
) -> None:
    import hashlib
    import subprocess as sp

    import app.correlation as corr_pkg
    from app.correlation import evaluation as eval_mod
    from app.correlation.observability import CorrelationReproducibilityError

    # 1. Verify public package exports in app.correlation
    for symbol in (
        "CorrelationObservabilityCollector",
        "CorrelationReproducibilityLedger",
        "EvaluationReproducibilityRecord",
        "GitWorkingTreeIdentity",
        "build_evaluation_reproducibility_record",
        "capture_evaluation_code_and_git_identity",
        "capture_git_working_tree_identity",
        "compare_evaluation_reproducibility",
        "require_evaluation_reproducibility",
    ):
        assert symbol in corr_pkg.__all__
        assert hasattr(corr_pkg, symbol)

    # 2. Clean vs dirty Git repo capture
    git_repo = tmp_path / "repo"
    git_repo.mkdir()
    src = git_repo / "module.py"
    src.write_bytes(b"VALUE = 1\n")
    for cmd in (
        ["git", "-C", str(git_repo), "init"],
        ["git", "-C", str(git_repo), "config", "user.email", "e1@aegisops.local"],
        ["git", "-C", str(git_repo), "config", "user.name", "AegisOps E1"],
        ["git", "-C", str(git_repo), "add", "module.py"],
        ["git", "-C", str(git_repo), "commit", "-m", "initial"],
    ):
        proc = sp.run(cmd, capture_output=True, check=False)
        assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")

    clean_code, clean_git = eval_mod.capture_evaluation_code_and_git_identity(
        git_repo, git_repo, ["module.py"]
    )
    assert clean_git.dirty is False
    assert clean_git.dirty_paths == ()
    assert clean_code.code_revision == clean_git.git_head
    assert clean_git.source_bundle_sha256 == clean_code.code_bundle_sha256

    # Mutate tracked file + add untracked file -> dirty=True alongside same HEAD, changed source digest
    src.write_bytes(b"VALUE = 2\n")
    (git_repo / "extra.py").write_bytes(b"EXTRA = True\n")
    dirty_code, dirty_git = eval_mod.capture_evaluation_code_and_git_identity(
        git_repo, git_repo, ["module.py"]
    )
    assert dirty_git.git_head == clean_git.git_head
    assert dirty_git.dirty is True
    assert dirty_git.dirty_paths == ("extra.py", "module.py")
    assert dirty_code.code_revision == f"{clean_git.git_head}-dirty"
    assert dirty_git.source_bundle_sha256 != clean_git.source_bundle_sha256

    # 3. Mid-run source mutation fails closed
    config_raw, runtime_raw, _, topology_raw, config, runtime, plans = (
        _e1_load_package()
    )
    req, workspace_root, repo_root, sources = _e1_request_for_case(
        config, runtime, plans, index=0
    )
    script = str(repo_root / "scripts/run_phase4_correlation_evaluation.py")
    run, _, _, _ = eval_mod.capture_runtime_run(req, script)

    temp_ws = tmp_path / "mut_ws"
    temp_ws.mkdir()
    mut_file = temp_ws / "sample.py"
    mut_file.write_bytes(b"x = 1\n")
    pre_code = eval_mod.capture_verified_code_identity(
        temp_ws, ["sample.py"], code_revision=f"{dirty_git.git_head}-dirty"
    )
    mut_file.write_bytes(b"x = 2\n")
    with pytest.raises(CorrelationReproducibilityError):
        eval_mod.build_evaluation_reproducibility_record(
            run=run,
            request=req,
            config_raw=config_raw,
            runtime_raw=runtime_raw,
            topology_raw=topology_raw,
            workspace_root=temp_ws,
            repo_root=git_repo,
            code_identity_before=pre_code,
            git_identity=eval_mod.GitWorkingTreeIdentity(
                git_head=dirty_git.git_head,
                dirty=True,
                dirty_paths=dirty_git.dirty_paths,
                source_bundle_sha256=pre_code.code_bundle_sha256,
            ),
        )

    # 4. Semantic/pin/git drift rejection fails closed
    exec_paths = _e1_executed_source_paths(workspace_root, repo_root, sources)
    rec = eval_mod.build_evaluation_reproducibility_record(
        run=run,
        request=req,
        config_raw=config_raw,
        runtime_raw=runtime_raw,
        topology_raw=topology_raw,
        workspace_root=workspace_root,
        repo_root=repo_root,
        executed_source_paths=exec_paths,
    )
    drifted_pins = rec.ledger.execution_pins.model_copy(update={"seed": 99})
    drifted_ledger = rec.ledger.model_copy(update={"execution_pins": drifted_pins})
    drifted_rec = rec.model_copy(update={"ledger": drifted_ledger})
    cmp = eval_mod.compare_evaluation_reproducibility(rec, drifted_rec)
    assert cmp.equivalent is False
    assert cmp.ledger_comparison.pins_matched is False
    assert "execution_pins" in cmp.mismatches
    with pytest.raises(CorrelationReproducibilityError):
        eval_mod.require_evaluation_reproducibility(rec, drifted_rec)

    drifted_git = rec.git_identity.model_copy(
        update={
            "dirty_paths": tuple(
                sorted({*rec.git_identity.dirty_paths, "untracked_drift.py"})
            )
        }
    )
    drifted_git_rec = rec.model_copy(update={"git_identity": drifted_git})
    cmp_git = eval_mod.compare_evaluation_reproducibility(rec, drifted_git_rec)
    assert cmp_git.equivalent is False
    assert cmp_git.git_identity_matched is False
    assert "git_identity" in cmp_git.mismatches

    # Verify config/input hash tampering raises before ledger construction
    bad_config = config_raw + b" "
    assert hashlib.sha256(bad_config).hexdigest() != req.plan.config_sha256
    with pytest.raises(
        (CorrelationReproducibilityError, eval_mod.EvaluationContractError)
    ):
        eval_mod.build_evaluation_reproducibility_record(
            run=run,
            request=req,
            config_raw=bad_config,
            runtime_raw=runtime_raw,
            topology_raw=topology_raw,
            workspace_root=workspace_root,
            repo_root=repo_root,
            executed_source_paths=exec_paths,
        )


def test_e1_r1_review_01_02_03_cryptographic_bindings_fail_closed(
    tmp_path: Any,
) -> None:
    import subprocess as sp

    from app.correlation import evaluation as eval_mod
    from app.correlation.observability import CorrelationReproducibilityError

    config_raw, runtime_raw, _, topology_raw, config, runtime, plans = (
        _e1_load_package()
    )
    req, workspace_root, repo_root, sources = _e1_request_for_case(
        config, runtime, plans, index=0
    )
    script = str(repo_root / "scripts/run_phase4_correlation_evaluation.py")
    run, _, _, _ = eval_mod.capture_runtime_run(req, script)
    exec_paths = _e1_executed_source_paths(workspace_root, repo_root, sources)

    # E1-REVIEW-01: Omitting any executed request.sources entry fails closed
    with pytest.raises(CorrelationReproducibilityError, match="omitted"):
        eval_mod.build_evaluation_reproducibility_record(
            run=run,
            request=req,
            config_raw=config_raw,
            runtime_raw=runtime_raw,
            topology_raw=topology_raw,
            workspace_root=workspace_root,
            repo_root=repo_root,
            executed_source_paths=[exec_paths[0]],
        )

    # E1-REVIEW-02: Forged caller-supplied git_identity (wrong HEAD / clean on dirty repo) fails closed
    fake_code = eval_mod.capture_verified_code_identity(
        workspace_root, exec_paths, code_revision="0" * 40
    )
    forged_git = eval_mod.GitWorkingTreeIdentity(
        git_head="0" * 40,
        dirty=False,
        dirty_paths=(),
        source_bundle_sha256=fake_code.code_bundle_sha256,
    )
    with pytest.raises(CorrelationReproducibilityError, match="live Git"):
        eval_mod.build_evaluation_reproducibility_record(
            run=run,
            request=req,
            config_raw=config_raw,
            runtime_raw=runtime_raw,
            topology_raw=topology_raw,
            workspace_root=workspace_root,
            repo_root=repo_root,
            code_identity_before=fake_code,
            git_identity=forged_git,
        )

    # E1-REVIEW-02 (mid-run dirty drift) & E1-REVIEW-03 (missing dependency lockfile)
    temp_repo = tmp_path / "temp_git_repo"
    temp_repo.mkdir()
    (temp_repo / "tracked.txt").write_text("v1\n", encoding="utf-8")
    for cmd in (
        ["git", "-C", str(temp_repo), "init"],
        ["git", "-C", str(temp_repo), "config", "user.email", "e1r1@aegisops.local"],
        ["git", "-C", str(temp_repo), "config", "user.name", "AegisOps E1-R1"],
        ["git", "-C", str(temp_repo), "add", "tracked.txt"],
        ["git", "-C", str(temp_repo), "commit", "-m", "initial"],
    ):
        proc = sp.run(cmd, capture_output=True, check=False)
        assert proc.returncode == 0

    # E1-REVIEW-03: Missing backend/poetry.lock fails closed instead of lockfile_identity=None
    with pytest.raises(CorrelationReproducibilityError, match="lockfile"):
        eval_mod.build_evaluation_reproducibility_record(
            run=run,
            request=req,
            config_raw=config_raw,
            runtime_raw=runtime_raw,
            topology_raw=topology_raw,
            workspace_root=workspace_root,
            repo_root=temp_repo,
            executed_source_paths=exec_paths,
        )

    # E1-REVIEW-02: Mid-run untracked dirty file added after pre-run capture fails closed
    pre_code, pre_git = eval_mod.capture_evaluation_code_and_git_identity(
        workspace_root, temp_repo, exec_paths
    )
    (temp_repo / "mid_run_untracked.py").write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(CorrelationReproducibilityError, match="live Git"):
        eval_mod.build_evaluation_reproducibility_record(
            run=run,
            request=req,
            config_raw=config_raw,
            runtime_raw=runtime_raw,
            topology_raw=topology_raw,
            workspace_root=workspace_root,
            repo_root=temp_repo,
            code_identity_before=pre_code,
            git_identity=pre_git,
            lockfile_path=repo_root / "backend/poetry.lock",
        )


def test_e1_r1_review_04_05_timing_visibility_provenance_and_partial_failure(
    tmp_path: Any,
) -> None:
    from app.correlation import evaluation as eval_mod
    from app.correlation import evaluation_metrics as metrics_mod

    config_raw, runtime_raw, _, topology_raw, config, runtime, plans = (
        _e1_load_package()
    )
    req, workspace_root, repo_root, sources = _e1_request_for_case(
        config, runtime, plans, index=0
    )
    script = str(repo_root / "scripts/run_phase4_correlation_evaluation.py")
    exec_paths = _e1_executed_source_paths(workspace_root, repo_root, sources)

    # E1-REVIEW-05: Partial package_id retains valid minimum_success_provenance
    col_pkg = CorrelationObservabilityCollector()
    try:
        run, _, _, _ = eval_mod.capture_runtime_run(
            req,
            script,
            observability=col_pkg,
            package_id="custom-eval-pkg",
        )
        op = col_pkg.snapshot_operations()[0]
        assert op.context is not None
        assert op.context.package_id == "custom-eval-pkg"
        assert op.context.package_version == eval_mod.DEFAULT_EVALUATION_PACKAGE_VERSION
    finally:
        col_pkg.close()

    # E1-REVIEW-05: Control-char expected_config_sha256 falls back to unknown correlation_id
    col_ctrl = CorrelationObservabilityCollector()
    try:
        with pytest.raises(eval_mod.EvaluationContractError):
            metrics_mod.calculate_comparison(
                config_raw,
                runtime_raw,
                b"{}",
                topology_raw,
                b"{}",
                expected_config_sha256="bad\x00" + "a" * 20,
                expected_raw_sha256="0" * 64,
                observability=col_ctrl,
            )
        op_ctrl = col_ctrl.snapshot_operations()[0]
        assert op_ctrl.context is not None
        assert op_ctrl.context.correlation_id == "evaluation-reduction:unknown"
    finally:
        col_ctrl.close()

    # E1-REVIEW-04: One-sided supervisor_latency_ms (None vs measured) is visibly detected
    rec_none = eval_mod.build_evaluation_reproducibility_record(
        run=run,
        request=req,
        config_raw=config_raw,
        runtime_raw=runtime_raw,
        topology_raw=topology_raw,
        workspace_root=workspace_root,
        repo_root=repo_root,
        executed_source_paths=exec_paths,
        supervisor_latency_ms=None,
    )
    rec_measured = eval_mod.build_evaluation_reproducibility_record(
        run=run,
        request=req,
        config_raw=config_raw,
        runtime_raw=runtime_raw,
        topology_raw=topology_raw,
        workspace_root=workspace_root,
        repo_root=repo_root,
        executed_source_paths=exec_paths,
        supervisor_latency_ms=15.0,
    )
    cmp_one_sided = eval_mod.require_evaluation_reproducibility(rec_none, rec_measured)
    assert cmp_one_sided.equivalent is True
    assert cmp_one_sided.timing_delta.timing_differences_observed is True
    assert cmp_one_sided.timing_delta.supervisor_latency_delta_ms is None

    # OBS-FIX-10B PARTIAL_FAILURE: worker completes final decision then crashes before enrichment
    partial_worker = tmp_path / "partial_worker.py"
    partial_worker.write_text(
        "\n".join(
            [
                "import asyncio, json, sys",
                f"sys.path.insert(0, {str(repo_root / 'backend')!r})",
                "from app.correlation import evaluation as e",
                "req = e.deserialize_evaluation(e.RuntimeRequest, sys.stdin.buffer.read())",
                "def emit(frame):",
                "    print(json.dumps(frame, sort_keys=True, separators=(',', ':')), flush=True)",
                "    if frame.get('kind') == 'decision':",
                "        sys.exit(2)",
                "asyncio.run(e.execute_runtime_request(req, emit))",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    col_partial = CorrelationObservabilityCollector()
    try:
        partial_run, _, _, _ = eval_mod.capture_runtime_run(
            req, str(partial_worker), observability=col_partial
        )
        assert partial_run.terminal_status == "PARTIAL_FAILURE"
        ops = col_partial.snapshot_operations()
        fails = col_partial.snapshot_failures()
        assert len(ops) == 1 and len(fails) == 1
        assert ops[0].status is OperationStatus.FAILURE
        assert ops[0].metrics is not None
        assert ops[0].metrics.terminal_status == "PARTIAL_FAILURE"
        assert fails[0].category is CorrelationFailureCategory.EVALUATION_FAILURE
        assert fails[0].failure_type == "WorkerExit"
    finally:
        col_partial.close()


@pytest.mark.parametrize("observed", [False, True])
def test_ci_nonwindows_publication_is_typed_fail_before_write(
    tmp_path, monkeypatch, observed
):
    """Exercise the real native guard on every host without changing global os.name."""
    from types import SimpleNamespace
    from app.correlation import evaluation as evaluation_mod
    from app.correlation import evaluation_artifacts as artifacts_mod

    monkeypatch.setattr(artifacts_mod, "os", SimpleNamespace(name="posix"))
    collector = (
        CorrelationObservabilityCollector(sync_sink=_E1RaisingSyncSink())
        if observed
        else None
    )
    try:
        with pytest.raises(
            evaluation_mod.EvaluationContractError,
            match="Publication requires native Windows",
        ):
            artifacts_mod.publish_artifacts(
                {},
                tmp_path / "published",
                tmp_path / "receipt.json",
                expected_config_sha256="0" * 64,
                expected_raw_sha256="0" * 64,
                observability=collector,
            )
        assert list(tmp_path.iterdir()) == []
        if collector is not None:
            (operation,) = collector.snapshot_operations()
            (failure,) = collector.snapshot_failures()
            assert operation.status is OperationStatus.FAILURE
            assert (
                operation.context.execution_mode is ExecutionMode.EVALUATION_PUBLICATION
            )
            assert failure.category is CorrelationFailureCategory.EVALUATION_FAILURE
            assert failure.failure_type == "EvaluationContractError"
    finally:
        if collector is not None:
            collector.close()
