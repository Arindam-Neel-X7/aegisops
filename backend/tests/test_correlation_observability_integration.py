"""Real Kafka / PostgreSQL / Neo4j integrated validation for Task 4.13-V1.

Marked ``pytest.mark.integration``. Exercises the approved Task 4.13-E1-R1
correlation, persistence, dispatch, publication, handoff, observability, and
evaluation stack against live Apache Kafka 3.7.0, PostgreSQL 16 (migrated to
head ``20261127_0003`` with an actual least-privilege non-bypass runtime role),
Neo4j 5.26.30 (pinned authenticated topology snapshot), and the real isolated
Task 4.11 evaluation worker subprocess.

Reconciles all Task 4.13-V1 acceptance requirements (V1-AC1..V1-AC4):
- All 8 ``CorrelationStage`` single-owner cardinalities through production
  runtime, dispatch, Neo4j handoff, and isolated evaluation fixtures
  (``OBS-FIX-01`` through ``OBS-FIX-12B``).
- All 10 frozen ``CorrelationFailureCategory`` values on live/controlled
  production paths, with bounded sanitized ``CorrelationFailureRecord`` checks,
  canonical JSON round-trips, and zero retained exception/traceback objects.
- Direct comparison of disabled (``observability=None``), healthy
  observability (``StructlogObservabilitySink`` + healthy async sink), raising
  sync & async sinks (``OBS-FIX-11A``), and 60s-blocked sync +
  cancellation-resistant async sinks (``OBS-FIX-11B``) proving identical
  business outputs, exact exception identity & ``__cause__``, 6-table durable
  state, Kafka wire bytes/headers/fingerprints, readiness verdict, bounded
  shutdown, and 5-dimension ``CorrelationReproducibilityLedger`` equivalence
  plus forged-label/drift rejection (``OBS-FIX-12A/12B``).
- Verified cleanup of all declared disposable PostgreSQL, Kafka consumer-group,
  and Neo4j resources on both normal completion and mid-run failure.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import sys
import threading
import time
from types import TracebackType
from typing import Any
import urllib.parse
from uuid import NAMESPACE_DNS, UUID, uuid5

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer, TopicPartition
from aiokafka.admin import AIOKafkaAdminClient
from aiokafka.protocol.admin import DeleteGroupsRequest
import asyncpg  # type: ignore[import-untyped]
from neo4j import AsyncGraphDatabase
from pydantic import BaseModel, ValidationError
import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.anomaly.lineage import build_anomaly_reproducibility_lineage
from app.anomaly.models import AnomalySignal
from app.anomaly.publisher import AnomalySignalPublisher
from app.core.config import settings
from app.correlation import (
    dispatch_service as dispatch_service_mod,
    evaluation as evaluation_mod,
    evaluation_artifacts as evaluation_artifacts_mod,
    evaluation_metrics as evaluation_metrics_mod,
    grouping as grouping_mod,
    persistence_service as persistence_service_mod,
    scoring as scoring_mod,
)
from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    BlastRadiusPolicy,
    BlastRadiusTopologyMismatchError,
    serialize_blast_radius_context,
)
from app.correlation.config import CorrelationConfig
from app.correlation.consumer import (
    AnomalyCorrelationInput,
    InMemoryAnomalyDedupeStore,
)
from app.correlation.dispatch_repository import (
    MUTABLE_DISPATCH_COLUMNS,
    DispatchState,
)
from app.correlation.dispatch_service import (
    DispatchConfig,
    DispatchConfigurationError,
    DispatchOutcomeStatus,
    DispatchStagingContext,
    IncidentDispatchService,
)
from app.correlation.errors import (
    AnomalyIdentityConflictError,
    GroupingInputError,
    IncidentPersistenceConflictError,
    IncidentPersistenceTenantError,
    TopologyProviderError,
    TopologyVersionMismatchError,
)
from app.correlation.grouping import group_candidate_signals
from app.correlation.handoff import (
    Phase5HandoffContractError,
    prepare_phase5_handoff,
    serialize_phase5_handoff,
    validate_phase5_handoff,
)
from app.correlation.models import (
    CorrelationWindowState,
    TopologySnapshotReference,
)
from app.correlation.observability import (
    FAILURE_CATEGORY_ALLOWED_STAGES,
    MAX_FAILURE_MESSAGE_LENGTH,
    MAX_FAILURE_TYPE_LENGTH,
    MAX_RECORD_SERIALIZED_BYTES,
    STAGE_ALLOWED_FAILURE_CATEGORIES,
    CorrelationFailureCategory,
    CorrelationFailureRecord,
    CorrelationObservabilityCollector,
    CorrelationObservabilityContext,
    CorrelationOperationRecord,
    CorrelationReproducibilityError,
    CorrelationReproducibilityLedger,
    CorrelationStage,
    ExecutionMode,
    InstrumentedAnomalyIntakeProcessor,
    OperationStatus,
    PinnedDependencyVersion,
    PortableFileIdentity,
    SemanticHandoffIdentity,
    SemanticIncidentIdentity,
    SemanticPublicationIdentity,
    SourceRecordDigest,
    StructlogObservabilitySink,
    VerifiedExecutionPins,
    build_verified_input_identity,
    build_verified_semantic_outputs,
    capture_verified_code_identity,
    capture_verified_dependency_identity,
    check_correlation_observability_readiness,
    compare_correlation_reproducibility,
    deserialize_failure_record,
    deserialize_operation_record,
    deserialize_reproducibility_ledger,
    observe_build_phase5_handoff,
    observe_prepare_phase5_handoff,
    require_correlation_reproducibility,
    serialize_failure_record,
    serialize_operation_record,
    serialize_reproducibility_ledger,
    verify_code_identity_unchanged,
)
from app.correlation.persistence_service import (
    observe_persist_incident_atomic,
    persist_incident_atomic,
)
from app.correlation.publication import (
    DEFAULT_PUBLICATION_PRODUCER_VERSION,
    IncidentPublicationRecord,
    IncidentPublicationSizeLimitError,
    PublicationTransportMetadata,
    validate_incident_publication,
)
from app.correlation.publisher import (
    IncidentPublishAmbiguousError,
    IncidentPublisher,
    IncidentPublishOutcome,
    IncidentPublishStatus,
)
from app.correlation.runtime import (
    CorrelationRuntimeConfig,
    CorrelationRuntimeCoordinator,
    CorrelationRuntimeRunStatus,
    PersistenceDisposition,
    RuntimeOffsetCommitError,
    RuntimeStartupError,
    check_correlation_runtime_readiness,
    compute_runtime_plan_sha256,
    compute_source_record_digests,
    run_controlled_correlation_runtime,
)
from app.correlation.topology_neo4j import Neo4jTopologyProvider
from app.telemetry.reliability.quarantine import QuarantineRecord
from app.telemetry.topics import KafkaTopic
from app.telemetry.transport.consumer import TelemetryEnvelope, parse_kafka_headers
from app.telemetry.transport.producer import KafkaTelemetryProducer, PublishResult
from app.telemetry.transport.serialization import (
    TelemetryExecutionContext,
    deserialize_event,
)
from tests.test_correlation_publication import (
    PINNED_BLAST_RADIUS_POLICY,
    PINNED_CONFIG_FINGERPRINT,
    PINNED_CORRELATION_CONFIG,
    PINNED_EXECUTION_CONTEXT,
    PINNED_SIGNALS,
    PINNED_TOPOLOGY_CAPTURED_AT,
    PINNED_TOPOLOGY_FINGERPRINT,
    PINNED_TOPOLOGY_ID,
    PINNED_TOPOLOGY_VERSION,
    WIRE_ORACLES,
)

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(scope="module")]

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
WORKSPACE_ROOT = REPO_ROOT.parent
TENANT_A = UUID("1dfc0469-7644-5efe-8b07-d1c7c31254f5")
TENANT_B = UUID("d8526eee-5633-5644-b721-9d5a678684dc")
SIX_TABLES: tuple[str, ...] = (
    "incidents",
    "incident_signal_links",
    "incident_correlation_evidence",
    "incident_timeline_events",
    "incident_publication_intents",
    "incident_publication_dispatches",
)
FIVE_INCIDENT_TABLES: tuple[str, ...] = SIX_TABLES[:5]
ANOMALY_PRODUCER_VERSION = "phase4-anomaly-publisher/1.0"
EXPECTED_ALEMBIC_HEAD = "20261210_0005"
PINNED_CODE_REVISION = "35123834005cc2a4d722340f3b2d4bf2a5a97944"
TRACKED_CORRELATION_SOURCES: tuple[str, ...] = (
    "backend/app/correlation/__init__.py",
    "backend/app/correlation/aggregate.py",
    "backend/app/correlation/blast_radius.py",
    "backend/app/correlation/config.py",
    "backend/app/correlation/consumer.py",
    "backend/app/correlation/dispatch_repository.py",
    "backend/app/correlation/dispatch_service.py",
    "backend/app/correlation/grouping.py",
    "backend/app/correlation/handoff.py",
    "backend/app/correlation/observability.py",
    "backend/app/correlation/persistence_service.py",
    "backend/app/correlation/publication.py",
    "backend/app/correlation/publisher.py",
    "backend/app/correlation/runtime.py",
    "backend/app/correlation/scoring.py",
)


# ============================================================================
# SHARED LIVE HELPERS, SINKS, AND CONTRACT ASSERTIONS
# ============================================================================


def _utc(iso: str) -> datetime:
    return datetime.fromisoformat(iso.replace("Z", "+00:00"))


def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _resolve_pg_admin_dsn() -> str:
    dsn = (
        os.environ.get("V1_POSTGRES_ADMIN_DSN")
        or os.environ.get("D1_POSTGRES_ADMIN_DSN")
        or os.environ.get("S1_R2_POSTGRES_ADMIN_DSN")
        or os.environ.get("M1_POSTGRES_ADMIN_DSN")
        or os.environ.get("P1_POSTGRES_ADMIN_DSN")
    )
    if not dsn:
        pytest.fail(
            "V1_POSTGRES_ADMIN_DSN (or D1/S1_R2/M1/P1_POSTGRES_ADMIN_DSN) is required; "
            "a missing-service skip cannot satisfy the live V1 acceptance gate."
        )
    parsed = urllib.parse.urlparse(dsn)
    if parsed.path.lstrip("/") != "postgres":
        pytest.fail("Admin DSN must target maintenance database 'postgres'")
    return dsn


def _kafka_bootstrap() -> str:
    return str(
        os.environ.get("KAFKA_BOOTSTRAP_SERVERS", settings.KAFKA_BOOTSTRAP_SERVERS)
    )


def _neo4j_connection(
    *,
    topology_id: UUID | None = None,
    topology_version: str | None = None,
) -> dict[str, Any]:
    return {
        "uri": os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
        "username": os.environ.get("NEO4J_USER", "neo4j"),
        "password": os.environ.get(
            "NEO4J_PASSWORD", "change-this-development-password"
        ),
        "database": os.environ.get("NEO4J_DATABASE", "neo4j"),
        "timeout_seconds": 15.0,
        "topology_id": topology_id or UUID(PINNED_TOPOLOGY_ID),
        "topology_version": topology_version or PINNED_TOPOLOGY_VERSION,
    }


def _expected_canonical_topology_ref() -> TopologySnapshotReference:
    return TopologySnapshotReference(
        topology_id=UUID(PINNED_TOPOLOGY_ID),
        topology_version=PINNED_TOPOLOGY_VERSION,
        snapshot_fingerprint=PINNED_TOPOLOGY_FINGERPRINT,
        captured_at=_utc(PINNED_TOPOLOGY_CAPTURED_AT),
        provider="canonical",
    )


def _pinned_correlation_config() -> CorrelationConfig:
    return CorrelationConfig.model_validate_json(json.dumps(PINNED_CORRELATION_CONFIG))


def _pinned_blast_radius_policy() -> BlastRadiusPolicy:
    return BlastRadiusPolicy.model_validate_json(json.dumps(PINNED_BLAST_RADIUS_POLICY))


def _pinned_execution_context() -> TelemetryExecutionContext:
    return TelemetryExecutionContext(
        run_id=UUID(PINNED_EXECUTION_CONTEXT["run_id"]),
        scenario_id=str(PINNED_EXECUTION_CONTEXT["scenario_id"]),
        scenario_version=str(PINNED_EXECUTION_CONTEXT["scenario_version"]),
        reproducibility_key=str(PINNED_EXECUTION_CONTEXT["reproducibility_key"]),
        seed=int(PINNED_EXECUTION_CONTEXT["seed"]),
    )


def _make_signal(name: str) -> AnomalySignal:
    return AnomalySignal.model_validate(PINNED_SIGNALS[name])


def _replace_dsn_db_and_creds(
    admin_dsn: str,
    *,
    db_name: str,
    user: str | None = None,
    password: str | None = None,
    asyncpg_scheme: bool = False,
) -> str:
    parsed = urllib.parse.urlparse(admin_dsn)
    scheme = "postgresql+asyncpg" if asyncpg_scheme else "postgresql"
    effective_user = user if user is not None else (parsed.username or "")
    effective_pw = password if password is not None else (parsed.password or "")
    host = parsed.hostname or "localhost"
    port = parsed.port or 5432
    userinfo = urllib.parse.quote(effective_user, safe="")
    if effective_pw:
        userinfo = f"{userinfo}:{urllib.parse.quote(effective_pw, safe='')}"
    return f"{scheme}://{userinfo}@{host}:{port}/{db_name}"


async def _grant_minimum_runtime_privileges(
    conn: asyncpg.Connection,
    *,
    db_name: str,
    role_name: str,
) -> None:
    await conn.execute(f'REVOKE TEMPORARY ON DATABASE "{db_name}" FROM PUBLIC')
    await conn.execute(f'GRANT CONNECT ON DATABASE "{db_name}" TO "{role_name}"')
    await conn.execute(f'GRANT USAGE ON SCHEMA public TO "{role_name}"')
    await conn.execute(f'GRANT SELECT, INSERT ON TABLE incidents TO "{role_name}"')
    await conn.execute(
        "GRANT UPDATE (status, correlation_state, severity, started_at, last_seen_at, "
        "updated_at, revision, affected_services, revision_fingerprint, aggregate_payload) "
        f'ON TABLE incidents TO "{role_name}"'
    )
    await conn.execute(
        "GRANT SELECT, INSERT ON TABLE "
        "incident_signal_links, incident_correlation_evidence, "
        f'incident_timeline_events, incident_publication_intents TO "{role_name}"'
    )
    await conn.execute(
        f'GRANT SELECT, INSERT ON TABLE incident_publication_dispatches TO "{role_name}"'
    )
    mutable_cols = ", ".join(MUTABLE_DISPATCH_COLUMNS)
    await conn.execute(
        f'GRANT UPDATE ({mutable_cols}) ON TABLE incident_publication_dispatches TO "{role_name}"'
    )


def _run_alembic_upgrade_head(db_async_dsn: str) -> str:
    env = os.environ.copy()
    env["DATABASE_URL"] = db_async_dsn
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "alembic", "upgrade", "head"],
        cwd=str(BACKEND_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Alembic upgrade head failed (rc={proc.returncode}): {proc.stdout}\n{proc.stderr}"
        )
    cur = subprocess.run(
        [sys.executable, "-B", "-m", "alembic", "current"],
        cwd=str(BACKEND_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if cur.returncode != 0:
        raise RuntimeError(
            f"Alembic current failed (rc={cur.returncode}): {cur.stdout}\n{cur.stderr}"
        )
    return cur.stdout.strip()


async def _measure_table_counts(
    conn: asyncpg.Connection,
    tables: tuple[str, ...] = SIX_TABLES,
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for tbl in tables:
        counts[tbl] = int(await conn.fetchval(f"SELECT count(*) FROM {tbl}"))
    return counts


async def _measure_table_hashes(
    conn: asyncpg.Connection,
    tables: tuple[str, ...] = SIX_TABLES,
) -> dict[str, str]:
    pk_map = {
        "incidents": "tenant_id, incident_id",
        "incident_signal_links": "tenant_id, incident_id, signal_id",
        "incident_correlation_evidence": (
            "tenant_id, incident_id, left_signal_id, right_signal_id"
        ),
        "incident_timeline_events": "tenant_id, event_id",
        "incident_publication_intents": "tenant_id, incident_id, revision",
        "incident_publication_dispatches": "tenant_id, incident_id, revision",
    }
    hashes: dict[str, str] = {}
    for tbl in tables:
        rows = await conn.fetch(f"SELECT * FROM {tbl} ORDER BY {pk_map[tbl]}")
        serialized = "|".join(repr(dict(r)) for r in rows)
        hashes[tbl] = _sha256_hex(serialized.encode("utf-8"))
    return hashes


async def _measure_semantic_db_hashes(conn: asyncpg.Connection) -> dict[str, str]:
    """Hash durable semantic columns while excluding volatile per-run timestamps/offsets/tokens."""
    queries = {
        "incidents": (
            "SELECT tenant_id, incident_id, schema_version, incident_number, environment, "
            "status, correlation_state, severity, severity_policy_version, started_at, "
            "last_seen_at, revision, primary_service, affected_services, "
            "revision_fingerprint, aggregate_payload "
            "FROM incidents ORDER BY tenant_id, incident_id"
        ),
        "incident_signal_links": (
            "SELECT tenant_id, incident_id, signal_id, semantic_fingerprint, "
            "environment, service, event_time, severity, anomaly_score "
            "FROM incident_signal_links ORDER BY tenant_id, incident_id, signal_id"
        ),
        "incident_correlation_evidence": (
            "SELECT tenant_id, incident_id, left_signal_id, right_signal_id, "
            "temporal_score, service_score, topology_score, symptom_score, context_score, "
            "weighted_score, accepted, policy_version, reason "
            "FROM incident_correlation_evidence "
            "ORDER BY tenant_id, incident_id, left_signal_id, right_signal_id"
        ),
        "incident_timeline_events": (
            "SELECT tenant_id, event_id, incident_id, schema_version, revision, "
            "event_ordinal, event_time, event_type, source_signal_id, summary, "
            "revision_fingerprint "
            "FROM incident_timeline_events ORDER BY tenant_id, event_id"
        ),
        "incident_publication_intents": (
            "SELECT tenant_id, incident_id, revision, schema_version, "
            "revision_fingerprint, intent_time, aggregate_payload "
            "FROM incident_publication_intents ORDER BY tenant_id, incident_id, revision"
        ),
        "incident_publication_dispatches": (
            "SELECT tenant_id, incident_id, revision, event_id, publication_fingerprint, "
            "revision_fingerprint, handoff_id, handoff_fingerprint, topology_id, "
            "topology_version, topology_snapshot_fingerprint, dispatch_state, "
            "broker_topic, kafka_key, kafka_value, kafka_headers_json "
            "FROM incident_publication_dispatches ORDER BY tenant_id, incident_id, revision"
        ),
    }
    hashes: dict[str, str] = {}
    for tbl, sql in queries.items():
        rows = await conn.fetch(sql)
        serialized = "|".join(repr(dict(r)) for r in rows)
        hashes[tbl] = _sha256_hex(serialized.encode("utf-8"))
    return hashes


async def _truncate_incident_tables(conn: asyncpg.Connection) -> None:
    await conn.execute(
        "TRUNCATE TABLE "
        "incident_publication_dispatches, "
        "incident_publication_intents, "
        "incident_timeline_events, "
        "incident_correlation_evidence, "
        "incident_signal_links, "
        "incidents CASCADE"
    )


async def _fetch_topic_offsets(
    bootstrap: str, topic: str
) -> tuple[list[int], dict[int, int], dict[int, int]]:
    admin = AIOKafkaAdminClient(bootstrap_servers=bootstrap)
    await admin.start()
    try:
        described = await admin.describe_topics([topic])
    finally:
        await admin.close()
    parts = sorted(int(p["partition"]) for p in described[0]["partitions"])
    tps = [TopicPartition(topic, p) for p in parts]
    consumer = AIOKafkaConsumer(bootstrap_servers=bootstrap, enable_auto_commit=False)
    await consumer.start()
    await asyncio.sleep(0)
    try:
        beg = await consumer.beginning_offsets(tps)
        end = await consumer.end_offsets(tps)
    finally:
        await asyncio.sleep(0)
        await consumer.stop()
    return (
        parts,
        {tp.partition: int(beg[tp]) for tp in tps},
        {tp.partition: int(end[tp]) for tp in tps},
    )


async def _preposition_consumer_group(
    bootstrap: str,
    *,
    group_id: str,
    topic: str,
    offsets_by_partition: Mapping[int, int],
) -> dict[int, int]:
    consumer = AIOKafkaConsumer(
        bootstrap_servers=bootstrap,
        group_id=group_id,
        enable_auto_commit=False,
        auto_offset_reset="earliest",
    )
    consumer.subscribe(topics=[topic])
    await consumer.start()
    try:
        assigned = set(consumer.assignment())
        commit_map = {
            tp: int(offsets_by_partition[tp.partition])
            for tp in assigned
            if tp.topic == topic and tp.partition in offsets_by_partition
        }
        await consumer.commit(commit_map)
        confirmed: dict[int, int] = {}
        for tp in sorted(assigned, key=lambda p: p.partition):
            pos = await consumer.committed(tp)
            confirmed[tp.partition] = -1 if pos is None else int(pos)
        return confirmed
    finally:
        await consumer.stop()


async def _read_consumer_group_committed_offsets(
    bootstrap: str,
    *,
    group_id: str,
    topic: str,
    partitions: Sequence[int],
) -> dict[int, int | None]:
    admin = AIOKafkaAdminClient(bootstrap_servers=bootstrap)
    await admin.start()
    try:
        tps = [TopicPartition(topic, p) for p in partitions]
        offsets = await admin.list_consumer_group_offsets(group_id, partitions=tps)
        return {
            tp.partition: (
                int(offsets[tp].offset)
                if tp in offsets and offsets[tp].offset >= 0
                else None
            )
            for tp in tps
        }
    finally:
        await admin.close()


async def _delete_consumer_groups_best_effort(
    bootstrap: str, group_ids: Sequence[str]
) -> dict[str, str]:
    if not group_ids:
        return {}
    admin = AIOKafkaAdminClient(bootstrap_servers=bootstrap)
    await admin.start()
    results: dict[str, str] = {}
    try:
        for gid in group_ids:
            last_status = "not_attempted"
            for attempt in range(5):
                try:
                    node_id = await admin.find_coordinator(gid)
                    resp = await admin._send_request(
                        DeleteGroupsRequest(group_names=[gid]), node_id
                    )
                    code = int(resp.results[0][1]) if resp.results else -1
                    if code in (0, 69):
                        last_status = "deleted" if code == 0 else "already_absent"
                        break
                    last_status = f"broker_error_code:{code}"
                except Exception as exc:
                    last_status = f"error:{type(exc).__name__}:{exc}"
                if attempt < 4:
                    await asyncio.sleep(0.25)
            results[gid] = last_status
    finally:
        await admin.close()
    return results


async def _consume_exact_record(
    bootstrap: str,
    *,
    topic: str,
    partition: int,
    offset: int,
    timeout_seconds: float = 15.0,
) -> Any:
    consumer = AIOKafkaConsumer(
        bootstrap_servers=bootstrap,
        enable_auto_commit=False,
        auto_offset_reset="earliest",
    )
    tp = TopicPartition(topic, partition)
    await consumer.start()
    await asyncio.sleep(0)
    try:
        consumer.assign([tp])
        consumer.seek(tp, offset)
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            batch = await consumer.getmany(tp, timeout_ms=500, max_records=16)
            for rec in batch.get(tp, ()):
                if int(rec.offset) == offset:
                    return rec
                if int(rec.offset) > offset:
                    raise AssertionError(
                        f"Expected offset {offset} on {topic}[{partition}], observed {rec.offset}"
                    )
        raise TimeoutError(
            f"Timed out reading exact record {topic}[{partition}]@{offset}"
        )
    finally:
        await asyncio.sleep(0)
        await consumer.stop()


async def _produce_raw_malformed_record(
    bootstrap: str,
    *,
    topic: str,
    key: bytes,
    value: bytes,
) -> tuple[int, int]:
    producer = AIOKafkaProducer(bootstrap_servers=bootstrap)
    await producer.start()
    try:
        meta = await producer.send_and_wait(topic, key=key, value=value, headers=[])
        return int(meta.partition), int(meta.offset)
    finally:
        await producer.stop()


async def _produce_real_anomalies_and_build_plan(
    bootstrap: str,
    *,
    signal_specs: Sequence[tuple[str, AnomalySignal]],
    steps: Sequence[dict[str, Any]],
    run_end_logical_time: str,
    max_dispatch_attempts: int = 3,
    producer_version: str | None = DEFAULT_PUBLICATION_PRODUCER_VERSION,
) -> tuple[dict[str, Any], str, list[dict[str, Any]]]:
    producer = KafkaTelemetryProducer(
        bootstrap_servers=bootstrap,
        client_id=f"aegisops-v1-obs-anom-{secrets.token_hex(4)}",
        producer_version=ANOMALY_PRODUCER_VERSION,
    )
    await producer.start()
    source_records: list[dict[str, Any]] = []
    ack_records: list[dict[str, Any]] = []
    try:
        publisher = AnomalySignalPublisher(producer=producer)
        for delivery_id, signal in signal_specs:
            pub_res = await publisher.publish(signal)
            assert pub_res.topic == KafkaTopic.ANOMALIES.value
            raw = await _consume_exact_record(
                bootstrap,
                topic=pub_res.topic,
                partition=pub_res.partition,
                offset=pub_res.offset,
            )
            digests = compute_source_record_digests(raw)
            corr_input = AnomalyCorrelationInput(
                signal=signal,
                lineage=build_anomaly_reproducibility_lineage(signal),
            )
            source_records.append(
                {
                    "delivery_id": delivery_id,
                    "headers_sha256": digests.headers_sha256,
                    "key_sha256": digests.key_sha256,
                    "offset": int(pub_res.offset),
                    "partition": int(pub_res.partition),
                    "semantic_fingerprint": corr_input.semantic_fingerprint,
                    "signal_id": str(signal.signal_id),
                    "topic": pub_res.topic,
                    "value_sha256": digests.value_sha256,
                }
            )
            ack_records.append(
                {
                    "delivery_id": delivery_id,
                    "signal_id": str(signal.signal_id),
                    "topic": pub_res.topic,
                    "partition": int(pub_res.partition),
                    "offset": int(pub_res.offset),
                    "timestamp_ms": pub_res.timestamp_ms,
                    "serialized_bytes": int(pub_res.serialized_bytes),
                    "key_sha256": digests.key_sha256,
                    "value_sha256": digests.value_sha256,
                    "headers_sha256": digests.headers_sha256,
                }
            )
    finally:
        await producer.close()

    plan: dict[str, Any] = {
        "blast_radius_policy": dict(PINNED_BLAST_RADIUS_POLICY),
        "config": dict(PINNED_CORRELATION_CONFIG),
        "config_sha256": PINNED_CONFIG_FINGERPRINT,
        "execution_context": dict(PINNED_EXECUTION_CONTEXT),
        "max_dispatch_attempts": max_dispatch_attempts,
        "producer_version": producer_version,
        "run_end_logical_time": run_end_logical_time,
        "run_id": str(PINNED_EXECUTION_CONTEXT["run_id"]),
        "schema_version": "controlled-correlation-runtime/1.0",
        "source_records": source_records,
        "steps": [dict(s) for s in steps],
        "topology_reference": {
            "topology_captured_at": PINNED_TOPOLOGY_CAPTURED_AT,
            "topology_id": PINNED_TOPOLOGY_ID,
            "topology_snapshot_fingerprint": PINNED_TOPOLOGY_FINGERPRINT,
            "topology_version": PINNED_TOPOLOGY_VERSION,
        },
    }
    plan_sha256 = compute_runtime_plan_sha256(plan)
    return plan, plan_sha256, ack_records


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


def _category_counts(
    collector: CorrelationObservabilityCollector,
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for fail in collector.snapshot_failures():
        key = fail.category.value
        counts[key] = counts.get(key, 0) + 1
    return counts


def _assert_no_exception_instances(obj: Any, seen: set[int] | None = None) -> None:
    assert not isinstance(obj, (BaseException, TracebackType))
    if isinstance(obj, (str, bytes, int, float, bool, UUID, datetime, type(None))):
        return
    if seen is None:
        seen = set()
    obj_id = id(obj)
    if obj_id in seen:
        return
    seen.add(obj_id)
    if isinstance(obj, BaseModel):
        for val in obj.__dict__.values():
            _assert_no_exception_instances(val, seen)
        if obj.__pydantic_extra__:
            for val in obj.__pydantic_extra__.values():
                _assert_no_exception_instances(val, seen)
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            _assert_no_exception_instances(k, seen)
            _assert_no_exception_instances(v, seen)
    elif isinstance(obj, (tuple, list, set, frozenset)):
        for item in obj:
            _assert_no_exception_instances(item, seen)


def _assert_records_bounded_and_sanitized(
    collector: CorrelationObservabilityCollector,
    *,
    forbidden_substrings: Sequence[str] = (),
) -> None:
    """V1-AC2 contract assertion applied across every emitted op and failure record."""
    for op in collector.snapshot_operations():
        _assert_no_exception_instances(op)
        assert op.completed_at >= op.started_at
        assert op.started_at.tzinfo is not None and op.completed_at.tzinfo is not None
        assert not isinstance(op.latency_ms, bool) and op.latency_ms >= 0.0
        raw_op = serialize_operation_record(op)
        assert len(raw_op) <= MAX_RECORD_SERIALIZED_BYTES
        assert deserialize_operation_record(raw_op) == op

    for fail in collector.snapshot_failures():
        _assert_no_exception_instances(fail)
        assert fail.category in STAGE_ALLOWED_FAILURE_CATEGORIES[fail.stage]
        assert fail.stage in FAILURE_CATEGORY_ALLOWED_STAGES[fail.category]
        assert 1 <= len(fail.failure_type) <= MAX_FAILURE_TYPE_LENGTH
        assert len(fail.failure_message) <= MAX_FAILURE_MESSAGE_LENGTH
        assert "Traceback" not in fail.failure_message
        assert "postgresql://" not in fail.failure_message.lower()
        assert "bolt://" not in fail.failure_message.lower()
        for secret in forbidden_substrings:
            assert secret not in fail.failure_message
        raw_fail = serialize_failure_record(fail)
        assert len(raw_fail) <= MAX_RECORD_SERIALIZED_BYTES
        assert deserialize_failure_record(raw_fail) == fail


class _RecordingStructlogLogger:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.events: list[tuple[str, str, dict[str, Any]]] = []

    def info(self, event: str, **kwargs: Any) -> None:
        with self._lock:
            self.events.append(("info", event, dict(kwargs)))

    def error(self, event: str, **kwargs: Any) -> None:
        with self._lock:
            self.events.append(("error", event, dict(kwargs)))


class _HealthyAsyncSink:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.operations: list[CorrelationOperationRecord] = []
        self.failures: list[CorrelationFailureRecord] = []
        self.flushed = 0
        self.closed = False

    async def emit_operation(self, record: CorrelationOperationRecord) -> None:
        with self._lock:
            self.operations.append(record)

    async def emit_failure(self, record: CorrelationFailureRecord) -> None:
        with self._lock:
            self.failures.append(record)

    async def flush(self) -> None:
        with self._lock:
            self.flushed += 1

    async def close(self) -> None:
        self.closed = True


class _RaisingSyncSink:
    def __init__(self) -> None:
        self.calls = 0
        self.closed = False

    def emit_operation(self, record: CorrelationOperationRecord) -> None:
        self.calls += 1
        raise RuntimeError("sync sink failure password=supersecret")

    def emit_failure(self, record: CorrelationFailureRecord) -> None:
        self.calls += 1
        raise RuntimeError("sync sink failure on failure record")

    def flush(self) -> None:
        raise RuntimeError("sync sink flush failed")

    def close(self) -> None:
        self.closed = True


class _RaisingAsyncSink:
    def __init__(self) -> None:
        self.calls = 0
        self.closed = False

    async def emit_operation(self, record: CorrelationOperationRecord) -> None:
        self.calls += 1
        raise RuntimeError("async sink failure token=secret123")

    async def emit_failure(self, record: CorrelationFailureRecord) -> None:
        self.calls += 1
        raise RuntimeError("async sink failure on failure record")

    async def flush(self) -> None:
        raise RuntimeError("async sink flush failed")

    async def close(self) -> None:
        self.closed = True


class _BlockedSyncSink:
    """Blocks on a 60s wait (released early in test finally) to prove OBS-FIX-11B."""

    def __init__(
        self, release: threading.Event, *, block_seconds: float = 60.0
    ) -> None:
        self._release = release
        self._block_seconds = block_seconds
        self.started = threading.Event()
        self.closed = False

    def emit_operation(self, record: CorrelationOperationRecord) -> None:
        self.started.set()
        self._release.wait(timeout=self._block_seconds)

    def emit_failure(self, record: CorrelationFailureRecord) -> None:
        self.started.set()
        self._release.wait(timeout=self._block_seconds)

    def flush(self) -> None:
        self._release.wait(timeout=self._block_seconds)

    def close(self) -> None:
        self.closed = True


class _CancellationResistantAsyncSink:
    """Ignores asyncio.CancelledError until released to prove OBS-FIX-11B."""

    def __init__(self, release: threading.Event) -> None:
        self._release = release
        self.started = threading.Event()
        self.closed = False

    async def _stall(self) -> None:
        self.started.set()
        while not self._release.is_set():
            try:
                await asyncio.sleep(0.03)
            except asyncio.CancelledError:
                continue

    async def emit_operation(self, record: CorrelationOperationRecord) -> None:
        await self._stall()

    async def emit_failure(self, record: CorrelationFailureRecord) -> None:
        await self._stall()

    async def flush(self) -> None:
        await self._stall()

    async def close(self) -> None:
        self.closed = True


class _RecordingQuarantineSink:
    def __init__(self) -> None:
        self.records: list[QuarantineRecord] = []

    async def quarantine(self, record: QuarantineRecord) -> None:
        self.records.append(record)


class _PostRealBrokerSendCrashInjector:
    """Explicit CW-06 fault wrapper around the REAL IncidentPublisher."""

    FAULT_ID = "INJECTED_FAULT_OBS_V1_CW06_POST_REAL_BROKER_SEND"

    def __init__(self, inner: IncidentPublisher, *, inject_once: bool = True) -> None:
        self._inner = inner
        self._inject_remaining = 1 if inject_once else 0
        self.real_broker_acks: list[PublishResult] = []

    async def publish(
        self, record: IncidentPublicationRecord
    ) -> IncidentPublishOutcome:
        real_outcome = await self._inner.publish(record)
        assert real_outcome.status is IncidentPublishStatus.ACKNOWLEDGED
        assert real_outcome.result is not None
        self.real_broker_acks.append(real_outcome.result)
        if self._inject_remaining > 0:
            self._inject_remaining -= 1
            cause = RuntimeError(self.FAULT_ID)
            err = IncidentPublishAmbiguousError(
                "Incident publication acknowledgement is unconfirmed."
            )
            err.__cause__ = cause
            return IncidentPublishOutcome(
                status=IncidentPublishStatus.FAILED_AMBIGUOUS,
                error=err,
            )
        return real_outcome


@dataclass
class _ObsV1LiveEnv:
    token: str
    admin_dsn: str
    db_name: str
    runtime_role: str
    runtime_password: str
    admin_db_dsn: str
    runtime_async_dsn: str
    admin_async_dsn: str
    alembic_current: str
    kafka_bootstrap: str
    runtime_engine: AsyncEngine
    admin_engine: AsyncEngine
    runtime_session_factory: async_sessionmaker[AsyncSession]
    admin_session_factory: async_sessionmaker[AsyncSession]
    declared_consumer_groups: list[str]
    declared_neo4j_topology_ids: list[str]
    observed_stages: set[str]
    observed_categories: set[str]
    evidence: dict[str, Any]

    def register_consumer_group(self, suffix: str) -> str:
        gid = f"aegisops-v1-obs-{suffix}-{self.token}"
        self.declared_consumer_groups.append(gid)
        return gid

    def record_collector_coverage(
        self, collector: CorrelationObservabilityCollector
    ) -> None:
        for op in collector.snapshot_operations():
            self.observed_stages.add(op.stage.value)
        for fail in collector.snapshot_failures():
            self.observed_categories.add(fail.category.value)


@pytest_asyncio.fixture(scope="module")
async def obs_v1_env() -> AsyncGenerator[_ObsV1LiveEnv, None]:
    admin_dsn = _resolve_pg_admin_dsn()
    bootstrap = _kafka_bootstrap()
    token = secrets.token_hex(4)
    db_name = f"v1_obs_{token}"
    runtime_role = f"v1_obs_role_{token}"
    runtime_password = f"v1_obs_pw_{secrets.token_hex(12)}"
    assert re.fullmatch(r"[a-z0-9_]+", db_name)
    assert re.fullmatch(r"[a-z0-9_]+", runtime_role)

    maint_conn = await asyncpg.connect(admin_dsn)
    runtime_engine: AsyncEngine | None = None
    admin_engine: AsyncEngine | None = None
    declared_groups: list[str] = []
    declared_neo4j_ids: list[str] = []
    observed_stages: set[str] = set()
    observed_categories: set[str] = set()
    evidence: dict[str, Any] = {
        "task": "4.13-V1",
        "token": token,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "declared_disposable_resources": {
            "postgresql_database": db_name,
            "postgresql_runtime_role": runtime_role,
            "tenants": [str(TENANT_A), str(TENANT_B)],
            "kafka_consumer_groups": declared_groups,
            "neo4j_disposable_topology_ids": declared_neo4j_ids,
        },
        "fixtures": {},
    }

    try:
        await maint_conn.execute(f'CREATE DATABASE "{db_name}"')
        await maint_conn.execute(
            f"CREATE ROLE \"{runtime_role}\" LOGIN PASSWORD '{runtime_password}' "
            "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
        )
        admin_db_dsn = _replace_dsn_db_and_creds(admin_dsn, db_name=db_name)
        admin_async_dsn = _replace_dsn_db_and_creds(
            admin_dsn, db_name=db_name, asyncpg_scheme=True
        )
        runtime_async_dsn = _replace_dsn_db_and_creds(
            admin_dsn,
            db_name=db_name,
            user=runtime_role,
            password=runtime_password,
            asyncpg_scheme=True,
        )

        alembic_current = _run_alembic_upgrade_head(admin_async_dsn)
        assert EXPECTED_ALEMBIC_HEAD in alembic_current, alembic_current

        db_conn = await asyncpg.connect(admin_db_dsn)
        try:
            plan_id = await db_conn.fetchval("SELECT id FROM plans LIMIT 1")
            await _grant_minimum_runtime_privileges(
                db_conn, db_name=db_name, role_name=runtime_role
            )
            for tid, slug in (
                (TENANT_A, f"v1-obs-tenant-a-{token}"),
                (TENANT_B, f"v1-obs-tenant-b-{token}"),
            ):
                await db_conn.execute(
                    "INSERT INTO tenants (id, name, slug, plan_id, seats_limit, data_retention_days) "
                    "VALUES ($1, $2, $3, $4, 10, 30) ON CONFLICT (id) DO NOTHING",
                    tid,
                    f"V1 Obs {slug}",
                    slug,
                    plan_id,
                )
        finally:
            await db_conn.close()

        runtime_engine = create_async_engine(
            runtime_async_dsn,
            isolation_level="READ COMMITTED",
            pool_pre_ping=True,
        )
        admin_engine = create_async_engine(
            admin_async_dsn,
            isolation_level="READ COMMITTED",
            pool_pre_ping=True,
        )
        env_obj = _ObsV1LiveEnv(
            token=token,
            admin_dsn=admin_dsn,
            db_name=db_name,
            runtime_role=runtime_role,
            runtime_password=runtime_password,
            admin_db_dsn=admin_db_dsn,
            runtime_async_dsn=runtime_async_dsn,
            admin_async_dsn=admin_async_dsn,
            alembic_current=alembic_current,
            kafka_bootstrap=bootstrap,
            runtime_engine=runtime_engine,
            admin_engine=admin_engine,
            runtime_session_factory=async_sessionmaker(
                runtime_engine, expire_on_commit=False
            ),
            admin_session_factory=async_sessionmaker(
                admin_engine, expire_on_commit=False
            ),
            declared_consumer_groups=declared_groups,
            declared_neo4j_topology_ids=declared_neo4j_ids,
            observed_stages=observed_stages,
            observed_categories=observed_categories,
            evidence=evidence,
        )
        yield env_obj
    finally:
        cleanup_summary: dict[str, Any] = {}
        if runtime_engine is not None:
            await runtime_engine.dispose()
        if admin_engine is not None:
            await admin_engine.dispose()

        cleanup_summary[
            "kafka_consumer_groups"
        ] = await _delete_consumer_groups_best_effort(bootstrap, declared_groups)

        if declared_neo4j_ids:
            neo_cfg = _neo4j_connection()
            driver = AsyncGraphDatabase.driver(
                neo_cfg["uri"], auth=(neo_cfg["username"], neo_cfg["password"])
            )
            try:
                async with driver.session(database=neo_cfg["database"]) as session:
                    for topo_id_str in declared_neo4j_ids:
                        res = await session.run(
                            "MATCH (s:Service) WHERE s.topology_id = $tid DETACH DELETE s",
                            {"tid": topo_id_str},
                        )
                        await res.consume()
                cleanup_summary["neo4j_disposable_topologies"] = "deleted"
            finally:
                await driver.close()

        try:
            await maint_conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = $1 AND pid <> pg_backend_pid()",
                db_name,
            )
            await maint_conn.execute(f'DROP DATABASE IF EXISTS "{db_name}"')
            await maint_conn.execute(f'DROP ROLE IF EXISTS "{runtime_role}"')
            cleanup_summary["postgresql_database_dropped"] = db_name
            cleanup_summary["postgresql_role_dropped"] = runtime_role
        finally:
            await maint_conn.close()

        evidence["observed_stages"] = sorted(observed_stages)
        evidence["observed_failure_categories"] = sorted(observed_categories)
        evidence["cleanup"] = cleanup_summary
        evidence["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
        out_path = os.environ.get("V1_OBS_EVIDENCE_OUT_PATH")
        if out_path:
            target = Path(out_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                json.dumps(evidence, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )


async def _verify_kafka_incident_wire_and_build_semantic_identities(
    *,
    bootstrap: str,
    admin_conn: asyncpg.Connection,
    neo4j_snapshot: Any,
    oracle_keys: Sequence[str] = ("FIX-01-REV1", "FIX-01-REV2"),
) -> tuple[
    list[dict[str, Any]],
    list[SemanticIncidentIdentity],
    list[SemanticHandoffIdentity],
    list[SemanticPublicationIdentity],
]:
    dispatch_rows = await admin_conn.fetch(
        "SELECT * FROM incident_publication_dispatches "
        "WHERE tenant_id = $1 ORDER BY revision ASC",
        TENANT_A,
    )
    intent_rows = await admin_conn.fetch(
        "SELECT * FROM incident_publication_intents "
        "WHERE tenant_id = $1 ORDER BY revision ASC",
        TENANT_A,
    )
    assert len(dispatch_rows) == len(oracle_keys)
    assert len(intent_rows) == len(oracle_keys)

    wire_proofs: list[dict[str, Any]] = []
    incidents: list[SemanticIncidentIdentity] = []
    handoffs: list[SemanticHandoffIdentity] = []
    publications: list[SemanticPublicationIdentity] = []

    for idx, oracle_key in enumerate(oracle_keys):
        oracle = WIRE_ORACLES[oracle_key]
        drow = dict(dispatch_rows[idx])
        irow = dict(intent_rows[idx])
        assert drow["dispatch_state"] == DispatchState.ACKNOWLEDGED.value
        assert drow["broker_topic"] == KafkaTopic.INCIDENTS.value
        assert drow["broker_partition"] is not None
        assert drow["broker_offset"] is not None

        raw_msg = await _consume_exact_record(
            bootstrap,
            topic=str(drow["broker_topic"]),
            partition=int(drow["broker_partition"]),
            offset=int(drow["broker_offset"]),
        )
        raw_key = bytes(raw_msg.key)
        raw_value = bytes(raw_msg.value)
        raw_headers = tuple((str(k), bytes(v)) for k, v in (raw_msg.headers or ()))

        assert raw_key.decode("utf-8") == oracle["kafka_key_utf8"]
        assert len(raw_key) == oracle["kafka_key_bytes"]
        assert len(raw_value) == oracle["kafka_value_bytes"]
        assert _sha256_hex(raw_value) == oracle["kafka_value_sha256"]
        decoded_headers = [[k, v.decode("utf-8")] for k, v in raw_headers]
        assert decoded_headers == oracle["kafka_headers"]
        assert bytes(drow["kafka_key"]) == raw_key
        assert bytes(drow["kafka_value"]) == raw_value

        transport_meta = PublicationTransportMetadata(
            partition=int(raw_msg.partition),
            offset=int(raw_msg.offset),
            broker_timestamp_ms=int(raw_msg.timestamp),
            kafka_timestamp_ms=int(raw_msg.timestamp),
            consumed_at=datetime.now(timezone.utc),
        )
        validated = validate_incident_publication(
            raw_value=raw_value,
            raw_key=raw_key,
            headers=raw_headers,
            snapshot=neo4j_snapshot,
            expected_topology=_expected_canonical_topology_ref(),
            expected_blast_radius_policy=_pinned_blast_radius_policy(),
            expected_correlation_config=_pinned_correlation_config(),
            expected_execution_context=_pinned_execution_context(),
            expected_producer_version=DEFAULT_PUBLICATION_PRODUCER_VERSION,
            expected_tenant_id=TENANT_A,
            topic=raw_msg.topic,
            transport_metadata=transport_meta,
            require_canonical_bytes=True,
        )
        handoff_bytes = serialize_phase5_handoff(validated.payload.handoff)
        assert _sha256_hex(handoff_bytes) == oracle["handoff_sha256"]
        validated_handoff = validate_phase5_handoff(
            raw=handoff_bytes,
            snapshot=neo4j_snapshot,
            expected_topology=_expected_canonical_topology_ref(),
            expected_policy=_pinned_blast_radius_policy(),
        )
        assert validated_handoff == validated.payload.handoff

        agg_payload = irow["aggregate_payload"]
        if isinstance(agg_payload, (bytes, bytearray, memoryview)):
            agg_bytes = bytes(agg_payload)
        elif isinstance(agg_payload, str):
            agg_bytes = agg_payload.encode("utf-8")
        else:
            agg_bytes = json.dumps(
                agg_payload, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        membership_fp = validated.payload.handoff.membership_fingerprint
        incidents.append(
            SemanticIncidentIdentity(
                tenant_id=TENANT_A,
                incident_id=validated.identity.incident_id,
                revision=validated.identity.revision,
                revision_fingerprint=validated.identity.revision_fingerprint,
                membership_fingerprint=membership_fp,
                aggregate_sha256=_sha256_hex(agg_bytes),
            )
        )
        blast_ctx_bytes = serialize_blast_radius_context(
            validated.payload.handoff.topology_context
        )
        handoffs.append(
            SemanticHandoffIdentity(
                incident_id=validated.identity.incident_id,
                revision=validated.identity.revision,
                handoff_id=validated.payload.handoff.handoff_id,
                handoff_fingerprint=validated.payload.handoff.handoff_fingerprint,
                blast_context_fingerprint=_sha256_hex(blast_ctx_bytes),
            )
        )
        headers_canonical = json.dumps(
            decoded_headers, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        publications.append(
            SemanticPublicationIdentity(
                incident_id=validated.identity.incident_id,
                revision=validated.identity.revision,
                event_id=validated.identity.event_id,
                publication_fingerprint=validated.identity.publication_fingerprint,
                kafka_key_sha256=_sha256_hex(raw_key),
                kafka_value_sha256=_sha256_hex(raw_value),
                kafka_headers_sha256=_sha256_hex(headers_canonical),
            )
        )
        wire_proofs.append(
            {
                "oracle_key": oracle_key,
                "partition": int(raw_msg.partition),
                "offset": int(raw_msg.offset),
                "key_sha256": _sha256_hex(raw_key),
                "value_sha256": _sha256_hex(raw_value),
                "headers": decoded_headers,
                "event_id": str(validated.identity.event_id),
                "publication_fingerprint": validated.identity.publication_fingerprint,
                "handoff_sha256": _sha256_hex(handoff_bytes),
            }
        )

    return wire_proofs, incidents, handoffs, publications


def _build_live_runtime_ledger(
    *,
    plan: Mapping[str, Any],
    plan_sha256: str,
    code_before: Any,
    code_after: Any,
    incidents: Sequence[SemanticIncidentIdentity],
    handoffs: Sequence[SemanticHandoffIdentity],
    publications: Sequence[SemanticPublicationIdentity],
) -> CorrelationReproducibilityLedger:
    source_digests = [
        SourceRecordDigest(
            delivery_id=str(rec["delivery_id"]),
            topic=str(rec["topic"]),
            partition=int(rec["partition"]),
            offset=int(rec["offset"]),
            key_sha256=str(rec["key_sha256"]),
            value_sha256=str(rec["value_sha256"]),
            headers_sha256=str(rec["headers_sha256"]),
            signal_id=UUID(str(rec["signal_id"])),
            semantic_fingerprint=str(rec["semantic_fingerprint"]),
        )
        for rec in plan["source_records"]
    ]
    input_identity = build_verified_input_identity(
        input_kind="controlled_runtime_plan",
        plan_sha256=plan_sha256,
        source_record_digests=source_digests,
    )
    policy = _pinned_blast_radius_policy()
    policy_fp = evaluation_mod.compute_blast_radius_policy_fingerprint(policy)
    execution_pins = VerifiedExecutionPins(
        seed=int(PINNED_EXECUTION_CONTEXT["seed"]),
        run_id=UUID(str(PINNED_EXECUTION_CONTEXT["run_id"])),
        scenario_id=str(PINNED_EXECUTION_CONTEXT["scenario_id"]),
        scenario_version=str(PINNED_EXECUTION_CONTEXT["scenario_version"]),
        reproducibility_key=str(PINNED_EXECUTION_CONTEXT["reproducibility_key"]),
        correlation_policy_version=str(PINNED_CORRELATION_CONFIG["policy_version"]),
        correlation_config_fingerprint=PINNED_CONFIG_FINGERPRINT,
        topology_id=UUID(PINNED_TOPOLOGY_ID),
        topology_version=PINNED_TOPOLOGY_VERSION,
        topology_snapshot_fingerprint=PINNED_TOPOLOGY_FINGERPRINT,
        blast_radius_policy_version=policy.policy_version,
        blast_radius_policy_fingerprint=policy_fp,
    )
    dependency_identity = capture_verified_dependency_identity(
        lockfile_path=REPO_ROOT / "backend" / "poetry.lock",
        workspace_root=REPO_ROOT,
    )
    semantic_outputs = build_verified_semantic_outputs(
        incidents=incidents,
        handoffs=handoffs,
        publications=publications,
    )
    return CorrelationReproducibilityLedger(
        code_identity=code_before,
        code_identity_after=code_after,
        input_identity=input_identity,
        execution_pins=execution_pins,
        dependency_identity=dependency_identity,
        semantic_outputs=semantic_outputs,
    )


# ============================================================================
# TEST 1: HEALTHY vs DISABLED vs RAISING vs BLOCKED/STALLED SINKS + LEDGER
# (OBS-FIX-01, OBS-FIX-11A, OBS-FIX-11B, OBS-FIX-12A, OBS-FIX-12B)
# ============================================================================


async def test_obs_v1_01_healthy_vs_disabled_vs_failing_sinks_and_reproducibility_ledger(
    obs_v1_env: _ObsV1LiveEnv,
) -> None:
    """Compare disabled, healthy, raising-sink, and blocked/stalled-sink runs on live FIX-01."""
    admin_conn = await asyncpg.connect(obs_v1_env.admin_db_dsn)
    neo4j_provider = Neo4jTopologyProvider(**_neo4j_connection())
    inc_producer = KafkaTelemetryProducer(
        bootstrap_servers=obs_v1_env.kafka_bootstrap,
        client_id=f"aegisops-v1-obs-fix01-{obs_v1_env.token}",
        producer_version=DEFAULT_PUBLICATION_PRODUCER_VERSION,
    )
    try:
        neo4j_snapshot = await neo4j_provider.get_snapshot(
            expected_version=PINNED_TOPOLOGY_VERSION
        )
        assert neo4j_snapshot.snapshot_fingerprint == PINNED_TOPOLOGY_FINGERPRINT
        await inc_producer.start()

        anom_parts, _, anom_end_before = await _fetch_topic_offsets(
            obs_v1_env.kafka_bootstrap, KafkaTopic.ANOMALIES.value
        )
        plan, plan_sha256, anom_acks = await _produce_real_anomalies_and_build_plan(
            obs_v1_env.kafka_bootstrap,
            signal_specs=[("S1", _make_signal("S1")), ("S2", _make_signal("S2"))],
            steps=[
                {
                    "delivery_id": "S1",
                    "logical_time": "2026-11-27T00:01:00Z",
                    "op": "ingest",
                },
                {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
                {
                    "delivery_id": "S2",
                    "logical_time": "2026-11-27T00:01:10Z",
                    "op": "ingest",
                },
                {"logical_time": "2026-11-27T00:01:25Z", "op": "evaluate"},
            ],
            run_end_logical_time="2026-11-27T00:01:25Z",
        )

        expected_fix01_counts = {
            "topology_snapshot": {
                "success_ops": 1,
                "failure_ops": 0,
                "failure_records": 0,
            },
            "anomaly_intake": {
                "success_ops": 2,
                "failure_ops": 0,
                "failure_records": 0,
            },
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

        async def _execute_live_fix01(
            *,
            label: str,
            collector: CorrelationObservabilityCollector | None,
            check_preflight: bool = False,
            idempotent_start: bool = False,
        ) -> tuple[
            Any,
            dict[str, int],
            dict[str, str],
            list[dict[str, Any]],
            CorrelationReproducibilityLedger,
            float,
        ]:
            await _truncate_incident_tables(admin_conn)
            gid = obs_v1_env.register_consumer_group(label)
            await _preposition_consumer_group(
                obs_v1_env.kafka_bootstrap,
                group_id=gid,
                topic=KafkaTopic.ANOMALIES.value,
                offsets_by_partition=anom_end_before,
            )
            code_before = capture_verified_code_identity(
                REPO_ROOT,
                TRACKED_CORRELATION_SOURCES,
                code_revision=PINNED_CODE_REVISION,
            )
            if check_preflight and collector is not None:
                readiness = await check_correlation_runtime_readiness(
                    session_factory=obs_v1_env.runtime_session_factory,
                    topology_provider=neo4j_provider,
                    expected_topology=_expected_canonical_topology_ref(),
                    bootstrap_servers=obs_v1_env.kafka_bootstrap,
                    timeout_seconds=15.0,
                    observability=collector,
                )
                assert readiness.ready is True
                assert readiness.components["observability"]["healthy"] is True
                assert collector.summary().total_operations_recorded == 0
                assert collector.summary().total_failures_recorded == 0

            publisher = IncidentPublisher(inc_producer, publish_timeout_seconds=10.0)
            dispatch_service = IncidentDispatchService(
                session_factory=obs_v1_env.runtime_session_factory,
                publisher=publisher,
                config=DispatchConfig(
                    worker_id=f"v1-obs-{label}-{obs_v1_env.token}",
                    max_dispatch_attempts=3,
                    claim_lease_seconds=30,
                    publish_timeout_seconds=10.0,
                    lease_settlement_margin_seconds=5.0,
                ),
            )
            t0 = time.monotonic()
            if idempotent_start:
                coordinator = CorrelationRuntimeCoordinator(
                    session_factory=obs_v1_env.runtime_session_factory,
                    dispatch_service=dispatch_service,
                    topology_provider=neo4j_provider,
                    expected_topology=_expected_canonical_topology_ref(),
                    config=CorrelationRuntimeConfig(
                        consumer_group_id=gid,
                        max_run_duration_seconds=60,
                        poll_timeout_ms=250,
                        shutdown_grace_seconds=2.0,
                    ),
                    bootstrap_servers=obs_v1_env.kafka_bootstrap,
                    observability=collector,
                    code_revision=PINNED_CODE_REVISION if collector else None,
                    correlation_id=f"obs-v1-{label}" if collector else None,
                )
                snap1 = await coordinator.start()
                snap2 = await coordinator.start()
                assert snap1 is snap2
                try:
                    run_res = await coordinator.run_plan(
                        plan=plan, expected_plan_sha256=plan_sha256
                    )
                finally:
                    await coordinator.shutdown()
            else:
                kwargs: dict[str, Any] = {}
                if collector is not None:
                    kwargs["observability"] = collector
                    kwargs["code_revision"] = PINNED_CODE_REVISION
                    kwargs["correlation_id"] = f"obs-v1-{label}"
                run_res = await run_controlled_correlation_runtime(
                    plan=plan,
                    expected_plan_sha256=plan_sha256,
                    session_factory=obs_v1_env.runtime_session_factory,
                    dispatch_service=dispatch_service,
                    topology_provider=neo4j_provider,
                    expected_topology=_expected_canonical_topology_ref(),
                    config=CorrelationRuntimeConfig(
                        consumer_group_id=gid,
                        max_run_duration_seconds=60,
                        poll_timeout_ms=250,
                        shutdown_grace_seconds=2.0,
                    ),
                    bootstrap_servers=obs_v1_env.kafka_bootstrap,
                    **kwargs,
                )
            elapsed = time.monotonic() - t0
            code_after = verify_code_identity_unchanged(code_before, REPO_ROOT)

            assert run_res.status is CorrelationRuntimeRunStatus.COMPLETED
            assert run_res.phase5_activated is False
            assert len(run_res.revisions) == 2
            assert [r.persistence_disposition for r in run_res.revisions] == [
                PersistenceDisposition.PERSISTED_CREATED,
                PersistenceDisposition.PERSISTED_UPDATED,
            ]
            assert [o.status for o in run_res.dispatch_outcomes] == [
                DispatchOutcomeStatus.PUBLISHED_ACKNOWLEDGED,
                DispatchOutcomeStatus.PUBLISHED_ACKNOWLEDGED,
            ]
            db_counts = await _measure_table_counts(admin_conn)
            assert db_counts == {
                "incidents": 1,
                "incident_signal_links": 2,
                "incident_correlation_evidence": 1,
                "incident_timeline_events": 4,
                "incident_publication_intents": 2,
                "incident_publication_dispatches": 2,
            }
            semantic_hashes = await _measure_semantic_db_hashes(admin_conn)
            committed = await _read_consumer_group_committed_offsets(
                obs_v1_env.kafka_bootstrap,
                group_id=gid,
                topic=KafkaTopic.ANOMALIES.value,
                partitions=anom_parts,
            )
            for p in anom_parts:
                p_acks = [a["offset"] for a in anom_acks if a["partition"] == p]
                if p_acks:
                    assert committed[p] == max(p_acks) + 1

            (
                wire_proofs,
                incs,
                hands,
                pubs,
            ) = await _verify_kafka_incident_wire_and_build_semantic_identities(
                bootstrap=obs_v1_env.kafka_bootstrap,
                admin_conn=admin_conn,
                neo4j_snapshot=neo4j_snapshot,
            )
            ledger = _build_live_runtime_ledger(
                plan=plan,
                plan_sha256=plan_sha256,
                code_before=code_before,
                code_after=code_after,
                incidents=incs,
                handoffs=hands,
                publications=pubs,
            )
            raw_ledger = serialize_reproducibility_ledger(ledger)
            assert deserialize_reproducibility_ledger(raw_ledger) == ledger
            return run_res, db_counts, semantic_hashes, wire_proofs, ledger, elapsed

        # ------------------------------------------------------------------
        # 1A. Disabled baseline (observability=None)
        # ------------------------------------------------------------------
        (
            res_disabled,
            counts_disabled,
            hashes_disabled,
            wire_disabled,
            ledger_disabled,
            elapsed_disabled,
        ) = await _execute_live_fix01(label="disabled", collector=None)

        # ------------------------------------------------------------------
        # 1B. Healthy observability (OBS-FIX-01: Structlog + healthy async sink)
        # ------------------------------------------------------------------
        fake_logger = _RecordingStructlogLogger()
        structlog_sink = StructlogObservabilitySink(logger=fake_logger)
        async_sink = _HealthyAsyncSink()
        col_healthy = CorrelationObservabilityCollector(
            sync_sink=structlog_sink,
            async_sink=async_sink,
            owns_sink=False,
        )
        try:
            (
                res_healthy,
                counts_healthy,
                hashes_healthy,
                wire_healthy,
                ledger_healthy,
                elapsed_healthy,
            ) = await _execute_live_fix01(
                label="healthy",
                collector=col_healthy,
                check_preflight=True,
                idempotent_start=True,
            )
            assert col_healthy.summary().closed is False
            assert async_sink.closed is False
            assert _stage_counts(col_healthy) == expected_fix01_counts
            assert col_healthy.summary().total_operations_recorded == 13
            assert col_healthy.summary().total_failures_recorded == 0
            assert col_healthy.summary().sink_failure_count == 0
            _assert_records_bounded_and_sanitized(col_healthy)
            obs_v1_env.record_collector_coverage(col_healthy)

            # Verify exact stage metrics from OBS-FIX-01
            ops_h = col_healthy.snapshot_operations()
            scoring_ops = [
                o for o in ops_h if o.stage is CorrelationStage.CANDIDATE_SCORING
            ]
            assert [o.metrics.pair_count for o in scoring_ops if o.metrics] == [0, 1]
            assert [o.metrics.accepted_count for o in scoring_ops if o.metrics] == [
                0,
                1,
            ]
            persist_ops = [o for o in ops_h if o.stage is CorrelationStage.PERSISTENCE]
            assert [o.metrics.dml_performed for o in persist_ops if o.metrics] == [
                True,
                True,
            ]
            blast_ops = [o for o in ops_h if o.stage is CorrelationStage.BLAST_RADIUS]
            assert [
                o.metrics.reachable_service_count for o in blast_ops if o.metrics
            ] == [5, 5]
            pub_ops = [o for o in ops_h if o.stage is CorrelationStage.PUBLICATION]
            assert [o.metrics.attempt_number for o in pub_ops if o.metrics] == [1, 1]
            assert [o.metrics.topic for o in pub_ops if o.metrics] == [
                KafkaTopic.INCIDENTS.value,
                KafkaTopic.INCIDENTS.value,
            ]
            assert [o.metrics.offset for o in pub_ops if o.metrics] == [
                wire_healthy[0]["offset"],
                wire_healthy[1]["offset"],
            ]
        finally:
            shutdown_h = await col_healthy.aclose(timeout_seconds=2.0)
            assert shutdown_h.unresolved_sync_worker is False
            assert shutdown_h.unresolved_async_task_count == 0
            assert shutdown_h.closed_owned_sinks == 0
            assert async_sink.closed is False

        assert len(fake_logger.events) == 13
        assert len(async_sink.operations) == 13
        assert counts_healthy == counts_disabled
        assert hashes_healthy == hashes_disabled
        assert [w["value_sha256"] for w in wire_healthy] == [
            w["value_sha256"] for w in wire_disabled
        ]
        assert [w["headers"] for w in wire_healthy] == [
            w["headers"] for w in wire_disabled
        ]
        assert [w["handoff_sha256"] for w in wire_healthy] == [
            w["handoff_sha256"] for w in wire_disabled
        ]
        cmp_dh = require_correlation_reproducibility(ledger_disabled, ledger_healthy)
        assert cmp_dh.equivalent is True
        assert (
            res_healthy.revisions[1].incident_id
            == res_disabled.revisions[1].incident_id
        )

        # ------------------------------------------------------------------
        # 1C. Raising sync + async sinks (OBS-FIX-11A)
        # ------------------------------------------------------------------
        raising_sync = _RaisingSyncSink()
        raising_async = _RaisingAsyncSink()
        col_raising = CorrelationObservabilityCollector(
            sync_sink=raising_sync,
            async_sink=raising_async,
            owns_sink=False,
        )
        try:
            (
                res_raising,
                counts_raising,
                hashes_raising,
                wire_raising,
                ledger_raising,
                elapsed_raising,
            ) = await _execute_live_fix01(label="raising", collector=col_raising)
            assert _stage_counts(col_raising) == expected_fix01_counts
            assert col_raising.summary().total_failures_recorded == 0
            _assert_records_bounded_and_sanitized(col_raising)
        finally:
            shutdown_r = await col_raising.aclose(timeout_seconds=2.0)
            assert shutdown_r.closed_owned_sinks == 0
            assert raising_sync.closed is False
            assert raising_async.closed is False

        summary_raising = col_raising.summary()
        assert summary_raising.sink_failure_count >= 13
        assert counts_raising == counts_disabled
        assert hashes_raising == hashes_disabled
        assert [w["value_sha256"] for w in wire_raising] == [
            w["value_sha256"] for w in wire_disabled
        ]
        cmp_dr = require_correlation_reproducibility(ledger_disabled, ledger_raising)
        assert cmp_dr.equivalent is True
        assert (
            res_raising.revisions[1].incident_id
            == res_disabled.revisions[1].incident_id
        )

        # ------------------------------------------------------------------
        # 1D. 60s blocked sync sink + cancellation-resistant async sink (OBS-FIX-11B)
        # ------------------------------------------------------------------
        release = threading.Event()
        blocked_sync = _BlockedSyncSink(release, block_seconds=60.0)
        stalled_async = _CancellationResistantAsyncSink(release)
        col_blocked = CorrelationObservabilityCollector(
            sync_sink=blocked_sync,
            async_sink=stalled_async,
            max_pending_sync_deliveries=2,
            sync_stuck_threshold_seconds=0.05,
            max_pending_async_deliveries=2,
            max_concurrent_async_deliveries=1,
            sink_timeout_seconds=0.05,
            max_unresolved_async_tasks=2,
            owns_sink=False,
        )
        try:
            (
                res_blocked,
                counts_blocked,
                hashes_blocked,
                wire_blocked,
                ledger_blocked,
                elapsed_blocked,
            ) = await _execute_live_fix01(label="blocked", collector=col_blocked)
            # Must NEVER burn the 60s sync sleep or stall on cancellation-resistant async sink
            assert elapsed_blocked < 20.0
            assert _stage_counts(col_blocked) == expected_fix01_counts
            assert col_blocked.summary().total_failures_recorded == 0
            _assert_records_bounded_and_sanitized(col_blocked)

            # Give the background dispatcher a brief beat to register timeout/saturation
            await asyncio.sleep(0.35)
            health_blocked = check_correlation_observability_readiness(col_blocked)
            assert health_blocked.degraded is True
            assert health_blocked.sync_worker_blocked is True
            assert health_blocked.async_sink_saturated is True
            assert health_blocked.sink_dropped_count > 0
            assert health_blocked.sync_queue_overflow_count > 0
            assert health_blocked.sink_timeout_count > 0
            assert health_blocked.unresolved_async_task_count > 0

            # Live 3-service readiness MUST remain ready=True while reporting degraded observability
            readiness_blocked = await check_correlation_runtime_readiness(
                session_factory=obs_v1_env.runtime_session_factory,
                topology_provider=neo4j_provider,
                expected_topology=_expected_canonical_topology_ref(),
                bootstrap_servers=obs_v1_env.kafka_bootstrap,
                timeout_seconds=15.0,
                observability=col_blocked,
            )
            assert readiness_blocked.ready is True
            assert readiness_blocked.status == "ready"
            assert readiness_blocked.components["observability"]["degraded"] is True
            assert col_blocked.summary().total_operations_recorded == 13

            # Strictly bounded aclose(timeout_seconds=0.2) must return without waiting 60s
            t_close = time.monotonic()
            shutdown_b = await col_blocked.aclose(timeout_seconds=0.2)
            close_wall = time.monotonic() - t_close
            assert close_wall < 2.0
            assert shutdown_b.unresolved_sync_worker is True
            assert shutdown_b.unresolved_async_task_count > 0
            assert shutdown_b.closed_owned_sinks == 0
            assert blocked_sync.closed is False
            assert stalled_async.closed is False
        finally:
            release.set()

        assert counts_blocked == counts_disabled
        assert hashes_blocked == hashes_disabled
        assert [w["value_sha256"] for w in wire_blocked] == [
            w["value_sha256"] for w in wire_disabled
        ]
        cmp_db = require_correlation_reproducibility(ledger_disabled, ledger_blocked)
        assert cmp_db.equivalent is True
        assert (
            res_blocked.revisions[1].incident_id
            == res_disabled.revisions[1].incident_id
        )

        # ------------------------------------------------------------------
        # 1E. Collector FIFO capacity eviction (OBS-FIX-12A)
        # ------------------------------------------------------------------
        col_evict = CorrelationObservabilityCollector(
            sync_sink=None,
            max_operation_records=5,
        )
        try:
            _, _, hashes_evict, _, ledger_evict, _ = await _execute_live_fix01(
                label="evict", collector=col_evict
            )
            evict_summary = col_evict.summary()
            assert len(col_evict.snapshot_operations()) == 5
            assert evict_summary.retained_operations_count == 5
            assert evict_summary.dropped_operations_count == 8
            assert evict_summary.total_operations_recorded == 13
            assert sum(evict_summary.operations_by_stage.values()) == 13
            assert hashes_evict == hashes_disabled
            require_correlation_reproducibility(ledger_disabled, ledger_evict)
        finally:
            await col_evict.aclose(timeout_seconds=1.0)

        # ------------------------------------------------------------------
        # 1F. Reproducibility drift & forged-label rejection (OBS-FIX-12B)
        # ------------------------------------------------------------------
        # 1. Mutate 1 byte of source digest while keeping identical code_revision label
        mutated_file = PortableFileIdentity(
            path=ledger_healthy.code_identity.source_files[0].path,
            bytes=ledger_healthy.code_identity.source_files[0].bytes,
            sha256=(
                "0"
                if ledger_healthy.code_identity.source_files[0].sha256[0] != "0"
                else "1"
            )
            + ledger_healthy.code_identity.source_files[0].sha256[1:],
        )
        mutated_files = (mutated_file,) + ledger_healthy.code_identity.source_files[1:]
        mutated_code_bundle = _sha256_hex(
            json.dumps(
                [item.model_dump(mode="json") for item in mutated_files],
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        )
        forged_code_id = ledger_healthy.code_identity.model_copy(
            update={
                "source_files": mutated_files,
                "code_bundle_sha256": mutated_code_bundle,
            }
        )
        ledger_forged_code = ledger_healthy.model_copy(
            update={
                "code_identity": forged_code_id,
                "code_identity_after": forged_code_id,
            }
        )
        cmp_code_drift = compare_correlation_reproducibility(
            ledger_disabled, ledger_forged_code
        )
        assert cmp_code_drift.equivalent is False
        assert cmp_code_drift.code_matched is False
        with pytest.raises(CorrelationReproducibilityError):
            require_correlation_reproducibility(ledger_disabled, ledger_forged_code)

        # 2. Mid-run source mutation fails closed at ledger construction
        with pytest.raises(ValidationError, match="Mid-run source mutation"):
            CorrelationReproducibilityLedger(
                code_identity=ledger_healthy.code_identity,
                code_identity_after=forged_code_id,
                input_identity=ledger_healthy.input_identity,
                execution_pins=ledger_healthy.execution_pins,
                dependency_identity=ledger_healthy.dependency_identity,
                semantic_outputs=ledger_healthy.semantic_outputs,
            )

        # 3. Mutate 1 byte of plan_sha256
        alt_plan_sha = ("0" if plan_sha256[0] != "0" else "1") + plan_sha256[1:]
        mutated_input = build_verified_input_identity(
            input_kind="controlled_runtime_plan",
            plan_sha256=alt_plan_sha,
            source_record_digests=ledger_healthy.input_identity.source_record_digests,
        )
        ledger_input_drift = ledger_healthy.model_copy(
            update={"input_identity": mutated_input}
        )
        assert (
            compare_correlation_reproducibility(
                ledger_disabled, ledger_input_drift
            ).input_matched
            is False
        )
        with pytest.raises(CorrelationReproducibilityError):
            require_correlation_reproducibility(ledger_disabled, ledger_input_drift)

        # 4. Mutate seed in execution_pins
        mutated_pins = ledger_healthy.execution_pins.model_copy(
            update={"seed": ledger_healthy.execution_pins.seed + 1}
        )
        ledger_seed_drift = ledger_healthy.model_copy(
            update={"execution_pins": mutated_pins}
        )
        assert (
            compare_correlation_reproducibility(
                ledger_disabled, ledger_seed_drift
            ).pins_matched
            is False
        )

        # 5. Mutate dependency version
        first_dep = ledger_healthy.dependency_identity.dependencies[0]
        mutated_deps = (
            PinnedDependencyVersion(
                name=first_dep.name, version=f"{first_dep.version}.drift"
            ),
        ) + ledger_healthy.dependency_identity.dependencies[1:]
        mutated_dep_sha = _sha256_hex(
            json.dumps(
                {
                    "dependencies": [d.model_dump(mode="json") for d in mutated_deps],
                    "lockfile_identity": (
                        ledger_healthy.dependency_identity.lockfile_identity.model_dump(
                            mode="json"
                        )
                        if ledger_healthy.dependency_identity.lockfile_identity
                        else None
                    ),
                    "python_version": ledger_healthy.dependency_identity.python_version,
                },
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        )
        mutated_dep_id = ledger_healthy.dependency_identity.model_copy(
            update={
                "dependencies": mutated_deps,
                "dependency_bundle_sha256": mutated_dep_sha,
            }
        )
        ledger_dep_drift = ledger_healthy.model_copy(
            update={"dependency_identity": mutated_dep_id}
        )
        assert (
            compare_correlation_reproducibility(
                ledger_disabled, ledger_dep_drift
            ).dependency_matched
            is False
        )

        # ------------------------------------------------------------------
        # 1G. O1-R1 slow/blocking __str__ formatter sink + owns_sink=True live proof
        # ------------------------------------------------------------------
        formatter_called = {"sync": False, "async": False}

        class _SlowFormatSinkError(RuntimeError):
            def __init__(self, side: str) -> None:
                super().__init__("safe primitive sink diagnostic")
                self._side = side

            def __str__(self) -> str:
                formatter_called[self._side] = True
                time.sleep(5.0)
                return "UNSAFE_BLOCKING_FORMATTER_OUTPUT"

        class _SlowFormatterSyncSink:
            def __init__(self) -> None:
                self.closed = False

            def emit_operation(self, record: CorrelationOperationRecord) -> None:
                raise _SlowFormatSinkError("sync")

            def emit_failure(self, record: CorrelationFailureRecord) -> None:
                raise _SlowFormatSinkError("sync")

            def close(self) -> None:
                self.closed = True

        class _SlowFormatterAsyncSink:
            def __init__(self) -> None:
                self.closed = False

            async def emit_operation(self, record: CorrelationOperationRecord) -> None:
                raise _SlowFormatSinkError("async")

            async def emit_failure(self, record: CorrelationFailureRecord) -> None:
                raise _SlowFormatSinkError("async")

            async def close(self) -> None:
                self.closed = True

        fmt_sync = _SlowFormatterSyncSink()
        fmt_async = _SlowFormatterAsyncSink()
        col_fmt = CorrelationObservabilityCollector(
            sync_sink=fmt_sync,
            async_sink=fmt_async,
            owns_sink=True,
        )
        try:
            (
                _,
                counts_fmt,
                hashes_fmt,
                wire_fmt,
                ledger_fmt,
                elapsed_fmt,
            ) = await _execute_live_fix01(label="slowfmt", collector=col_fmt)
            assert elapsed_fmt < 15.0
            assert _stage_counts(col_fmt) == expected_fix01_counts
            assert col_fmt.summary().total_failures_recorded == 0
            _assert_records_bounded_and_sanitized(col_fmt)
        finally:
            shutdown_fmt = await col_fmt.aclose(timeout_seconds=2.0)

        assert formatter_called == {"sync": False, "async": False}
        assert col_fmt.summary().sink_failure_count >= 13
        assert shutdown_fmt.closed_owned_sinks == 2
        assert fmt_sync.closed is True
        assert fmt_async.closed is True
        assert counts_fmt == counts_disabled
        assert hashes_fmt == hashes_disabled
        assert [w["value_sha256"] for w in wire_fmt] == [
            w["value_sha256"] for w in wire_disabled
        ]
        assert (
            require_correlation_reproducibility(ledger_disabled, ledger_fmt).equivalent
            is True
        )

        # ------------------------------------------------------------------
        # 1H. Live Coordinator.shutdown() preserves RuntimeOffsetCommitError
        #     within shutdown_grace_seconds under blocked/stalled sinks (OBS-FIX-11B)
        # ------------------------------------------------------------------
        await _truncate_incident_tables(admin_conn)
        gid_commit = obs_v1_env.register_consumer_group("commit-err")
        await _preposition_consumer_group(
            obs_v1_env.kafka_bootstrap,
            group_id=gid_commit,
            topic=KafkaTopic.ANOMALIES.value,
            offsets_by_partition=anom_end_before,
        )
        commit_boom = RuntimeError("INJECTED_OBS_V1_R1_LIVE_OFFSET_COMMIT_FAILURE")

        class _CommitFailingRealKafkaConsumer:
            def __init__(self, inner: AIOKafkaConsumer, commit_err: Exception) -> None:
                self._inner = inner
                self._commit_err = commit_err

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

            async def commit(self, *args: Any, **kwargs: Any) -> None:
                raise self._commit_err

        raw_commit_consumer = AIOKafkaConsumer(
            bootstrap_servers=obs_v1_env.kafka_bootstrap,
            group_id=gid_commit,
            enable_auto_commit=False,
            auto_offset_reset="earliest",
        )
        raw_commit_consumer.subscribe(topics=[KafkaTopic.ANOMALIES.value])
        await raw_commit_consumer.start()
        release_commit = threading.Event()
        blocked_commit_sync = _BlockedSyncSink(release_commit, block_seconds=60.0)
        stalled_commit_async = _CancellationResistantAsyncSink(release_commit)
        col_commit = CorrelationObservabilityCollector(
            sync_sink=blocked_commit_sync,
            async_sink=stalled_commit_async,
            max_pending_sync_deliveries=2,
            sync_stuck_threshold_seconds=0.05,
            max_pending_async_deliveries=2,
            sink_timeout_seconds=0.05,
            max_unresolved_async_tasks=2,
            owns_sink=False,
        )
        try:
            dispatch_commit = IncidentDispatchService(
                session_factory=obs_v1_env.runtime_session_factory,
                publisher=IncidentPublisher(inc_producer, publish_timeout_seconds=10.0),
                config=DispatchConfig(
                    worker_id=f"v1-obs-commit-{obs_v1_env.token}",
                    max_dispatch_attempts=3,
                    claim_lease_seconds=30,
                    publish_timeout_seconds=10.0,
                    lease_settlement_margin_seconds=5.0,
                ),
            )
            coord_commit = CorrelationRuntimeCoordinator(
                session_factory=obs_v1_env.runtime_session_factory,
                dispatch_service=dispatch_commit,
                topology_provider=neo4j_provider,
                expected_topology=_expected_canonical_topology_ref(),
                config=CorrelationRuntimeConfig(
                    consumer_group_id=gid_commit,
                    max_run_duration_seconds=60,
                    poll_timeout_ms=250,
                    shutdown_grace_seconds=1.0,
                ),
                consumer=_CommitFailingRealKafkaConsumer(
                    raw_commit_consumer, commit_boom
                ),
                bootstrap_servers=obs_v1_env.kafka_bootstrap,
                observability=col_commit,
                code_revision=PINNED_CODE_REVISION,
                correlation_id="obs-v1-r1-commit-err",
            )
            await coord_commit.start()
            with pytest.raises(RuntimeOffsetCommitError) as run_commit_exc:
                await coord_commit.run_plan(plan=plan, expected_plan_sha256=plan_sha256)
            assert run_commit_exc.value.__cause__ is commit_boom
            t_sh = time.monotonic()
            with pytest.raises(RuntimeOffsetCommitError) as sh_commit_exc:
                await coord_commit.shutdown()
            shutdown_commit_wall = time.monotonic() - t_sh
            assert shutdown_commit_wall < 3.0
            assert sh_commit_exc.value.__cause__ is commit_boom
            assert col_commit.summary().closed is False
            assert blocked_commit_sync.closed is False
            assert stalled_commit_async.closed is False
        finally:
            release_commit.set()
            await col_commit.aclose(timeout_seconds=0.5)
            await raw_commit_consumer.stop()

        obs_v1_env.evidence["fixtures"]["obs_fix_01_11_12"] = {
            "disabled_elapsed_s": round(elapsed_disabled, 3),
            "healthy_elapsed_s": round(elapsed_healthy, 3),
            "raising_elapsed_s": round(elapsed_raising, 3),
            "blocked_elapsed_s": round(elapsed_blocked, 3),
            "blocked_aclose_wall_s": round(close_wall, 3),
            "slow_formatter_elapsed_s": round(elapsed_fmt, 3),
            "slow_formatter_called": formatter_called,
            "owns_sink_true_closed_count": shutdown_fmt.closed_owned_sinks,
            "commit_error_shutdown_wall_s": round(shutdown_commit_wall, 3),
            "commit_error_preserved_on_shutdown": True,
            "semantic_bundle_fingerprint": ledger_disabled.semantic_outputs.semantic_bundle_fingerprint,
            "code_bundle_sha256": ledger_disabled.code_identity.code_bundle_sha256,
            "input_bundle_sha256": ledger_disabled.input_identity.input_bundle_sha256,
            "dependency_bundle_sha256": ledger_disabled.dependency_identity.dependency_bundle_sha256,
            "disabled_vs_healthy_equivalent": True,
            "disabled_vs_raising_equivalent": True,
            "disabled_vs_blocked_equivalent": True,
            "disabled_vs_slow_formatter_equivalent": True,
            "eviction_retained_dropped_total": [5, 8, 13],
            "drift_rejections_verified": [
                "code_identity",
                "mid_run_source_mutation",
                "input_identity",
                "execution_pins_seed",
                "dependency_identity",
            ],
            "raising_sink_failures": summary_raising.sink_failure_count,
            "blocked_health_degraded": True,
            "blocked_sync_worker_blocked": True,
            "blocked_async_sink_saturated": True,
            "blocked_runtime_ready": True,
        }
    finally:
        await inc_producer.close()
        await neo4j_provider.close()
        await admin_conn.close()


# ============================================================================
# TEST 2: REPLAY, RETRY RECOVERY, CW-06 CRASH WINDOW, AND UNSENDABLE STAGING
# (OBS-FIX-02, OBS-FIX-03, OBS-FIX-04, OBS-FIX-05A, OBS-FIX-05B)
# ============================================================================


async def _wait_for_fixture_retry_due(
    conn: asyncpg.Connection,
    *,
    tenant_id: UUID,
    incident_id: UUID,
    expected_next_retry_at: datetime,
    timeout_seconds: float = 65.0,
) -> dict[str, Any]:
    """Read the real server clock; never advance or rewrite retry bookkeeping."""
    started = time.monotonic()
    deadline = started + timeout_seconds
    polls = 0
    while True:
        remaining = deadline - time.monotonic()
        assert remaining > 0, "PostgreSQL retry eligibility wait exceeded its deadline"
        row = await conn.fetchrow(
            "SELECT clock_timestamp() AS server_now, next_retry_at, "
            "dispatch_state, attempt_count FROM incident_publication_dispatches "
            "WHERE tenant_id = $1 AND incident_id = $2 AND revision = 1",
            tenant_id,
            incident_id,
            timeout=remaining,
        )
        polls += 1
        assert row is not None
        assert row["dispatch_state"] == DispatchState.RETRY_SCHEDULED.value
        assert int(row["attempt_count"]) == 1
        assert row["next_retry_at"] == expected_next_retry_at
        if row["server_now"] >= row["next_retry_at"]:
            assert time.monotonic() < deadline, "Retry wait returned after its deadline"
            return {
                "tenant_id": str(tenant_id),
                "incident_id": str(incident_id),
                "revision": 1,
                "server_now": row["server_now"].isoformat(),
                "next_retry_at": row["next_retry_at"].isoformat(),
                "polls": polls,
                "elapsed_seconds": time.monotonic() - started,
                "timeout_seconds": timeout_seconds,
            }
        await asyncio.sleep(min(0.25, max(0.0, deadline - time.monotonic())))


async def test_obs_v1_02_replay_retry_cw06_and_unsendable_live_cardinalities(
    obs_v1_env: _ObsV1LiveEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify exact live cardinalities across replay, retry recovery, CW-06, and unsendable paths."""
    admin_conn = await asyncpg.connect(obs_v1_env.admin_db_dsn)
    neo4j_provider = Neo4jTopologyProvider(**_neo4j_connection())
    unstarted_producer = KafkaTelemetryProducer(
        bootstrap_servers=obs_v1_env.kafka_bootstrap,
        client_id=f"aegisops-v1-obs-unstarted-{obs_v1_env.token}",
        producer_version=DEFAULT_PUBLICATION_PRODUCER_VERSION,
    )
    live_producer = KafkaTelemetryProducer(
        bootstrap_servers=obs_v1_env.kafka_bootstrap,
        client_id=f"aegisops-v1-obs-live2-{obs_v1_env.token}",
        producer_version=DEFAULT_PUBLICATION_PRODUCER_VERSION,
    )
    try:
        neo4j_snapshot = await neo4j_provider.get_snapshot(
            expected_version=PINNED_TOPOLOGY_VERSION
        )
        await live_producer.start()
        live_publisher = IncidentPublisher(live_producer, publish_timeout_seconds=2.0)

        # Dual-owner guard: IncidentDispatchService rejects instrumented IncidentPublisher
        dual_col = CorrelationObservabilityCollector(sync_sink=None)
        try:
            with pytest.raises(DispatchConfigurationError):
                IncidentDispatchService(
                    session_factory=obs_v1_env.runtime_session_factory,
                    publisher=IncidentPublisher(live_producer, observability=dual_col),
                )
        finally:
            await dual_col.aclose(timeout_seconds=1.0)

        # ------------------------------------------------------------------
        # 2A. OBS-FIX-02: Live Post-ACK Replay / Restart (9 ops, 0 DML, 0 sends)
        # ------------------------------------------------------------------
        await _truncate_incident_tables(admin_conn)
        _, _, anom_end_before = await _fetch_topic_offsets(
            obs_v1_env.kafka_bootstrap, KafkaTopic.ANOMALIES.value
        )
        gid_replay = obs_v1_env.register_consumer_group("fix02-replay")
        await _preposition_consumer_group(
            obs_v1_env.kafka_bootstrap,
            group_id=gid_replay,
            topic=KafkaTopic.ANOMALIES.value,
            offsets_by_partition=anom_end_before,
        )
        plan2, plan2_sha, _ = await _produce_real_anomalies_and_build_plan(
            obs_v1_env.kafka_bootstrap,
            signal_specs=[("S1", _make_signal("S1")), ("S2", _make_signal("S2"))],
            steps=[
                {
                    "delivery_id": "S1",
                    "logical_time": "2026-11-27T00:01:00Z",
                    "op": "ingest",
                },
                {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
                {
                    "delivery_id": "S2",
                    "logical_time": "2026-11-27T00:01:10Z",
                    "op": "ingest",
                },
                {"logical_time": "2026-11-27T00:01:25Z", "op": "evaluate"},
            ],
            run_end_logical_time="2026-11-27T00:01:25Z",
        )
        dispatch_live = IncidentDispatchService(
            session_factory=obs_v1_env.runtime_session_factory,
            publisher=live_publisher,
            config=DispatchConfig(
                worker_id=f"v1-obs-fix02-{obs_v1_env.token}",
                max_dispatch_attempts=3,
                claim_lease_seconds=10,
                publish_timeout_seconds=2.0,
                lease_settlement_margin_seconds=2.0,
            ),
        )
        seed_run = await run_controlled_correlation_runtime(
            plan=plan2,
            expected_plan_sha256=plan2_sha,
            session_factory=obs_v1_env.runtime_session_factory,
            dispatch_service=dispatch_live,
            topology_provider=neo4j_provider,
            expected_topology=_expected_canonical_topology_ref(),
            config=CorrelationRuntimeConfig(
                consumer_group_id=gid_replay,
                max_run_duration_seconds=60,
                poll_timeout_ms=250,
                shutdown_grace_seconds=2.0,
            ),
            bootstrap_servers=obs_v1_env.kafka_bootstrap,
        )
        assert seed_run.status is CorrelationRuntimeRunStatus.COMPLETED
        hashes_before_replay = await _measure_table_hashes(admin_conn)
        _, _, inc_end_before_replay = await _fetch_topic_offsets(
            obs_v1_env.kafka_bootstrap, KafkaTopic.INCIDENTS.value
        )

        col_fix02 = CorrelationObservabilityCollector(sync_sink=None)
        try:
            replay_run = await run_controlled_correlation_runtime(
                plan=plan2,
                expected_plan_sha256=plan2_sha,
                session_factory=obs_v1_env.runtime_session_factory,
                dispatch_service=dispatch_live,
                topology_provider=neo4j_provider,
                expected_topology=_expected_canonical_topology_ref(),
                config=CorrelationRuntimeConfig(
                    consumer_group_id=gid_replay,
                    max_run_duration_seconds=60,
                    poll_timeout_ms=250,
                    shutdown_grace_seconds=2.0,
                ),
                bootstrap_servers=obs_v1_env.kafka_bootstrap,
                dedupe_store=InMemoryAnomalyDedupeStore(max_size=1024),
                observability=col_fix02,
                code_revision=PINNED_CODE_REVISION,
                correlation_id="obs-v1-fix02",
            )
            assert replay_run.status is CorrelationRuntimeRunStatus.COMPLETED
            assert all(
                r.persistence_disposition
                is PersistenceDisposition.VERIFIED_HISTORICAL_REPLAY
                for r in replay_run.revisions
            )
            assert all(
                o.status is DispatchOutcomeStatus.ALREADY_ACKNOWLEDGED
                and o.sends_attempted == 0
                for o in replay_run.dispatch_outcomes
            )
            assert await _measure_table_hashes(admin_conn) == hashes_before_replay
            _, _, inc_end_after_replay = await _fetch_topic_offsets(
                obs_v1_env.kafka_bootstrap, KafkaTopic.INCIDENTS.value
            )
            assert inc_end_after_replay == inc_end_before_replay
            assert _stage_counts(col_fix02) == {
                "topology_snapshot": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "anomaly_intake": {
                    "success_ops": 2,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "candidate_scoring": {
                    "success_ops": 2,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "grouping": {"success_ops": 2, "failure_ops": 0, "failure_records": 0},
                "persistence": {
                    "success_ops": 2,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "blast_radius": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "publication": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "evaluation": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
            }
            intake_ops = [
                o
                for o in col_fix02.snapshot_operations()
                if o.stage is CorrelationStage.ANOMALY_INTAKE
            ]
            assert all(
                o.context is not None
                and o.context.execution_mode is ExecutionMode.HISTORY_REREAD
                for o in intake_ops
            )
            persist_ops = [
                o
                for o in col_fix02.snapshot_operations()
                if o.stage is CorrelationStage.PERSISTENCE
            ]
            assert all(
                o.context is not None
                and o.context.execution_mode is ExecutionMode.HISTORICAL_REPLAY
                and o.metrics is not None
                and o.metrics.dml_performed is False
                for o in persist_ops
            )
            _assert_records_bounded_and_sanitized(col_fix02)
            obs_v1_env.record_collector_coverage(col_fix02)
        finally:
            await col_fix02.aclose(timeout_seconds=1.0)

        # ------------------------------------------------------------------
        # 2B. OBS-FIX-03: Transient Publication Failure + Recovery (FIX-04)
        # ------------------------------------------------------------------
        await _truncate_incident_tables(admin_conn)
        _, _, anom_end_f3 = await _fetch_topic_offsets(
            obs_v1_env.kafka_bootstrap, KafkaTopic.ANOMALIES.value
        )
        inc_parts, _, inc_end_f3 = await _fetch_topic_offsets(
            obs_v1_env.kafka_bootstrap, KafkaTopic.INCIDENTS.value
        )
        gid_f3 = obs_v1_env.register_consumer_group("fix03-retry")
        await _preposition_consumer_group(
            obs_v1_env.kafka_bootstrap,
            group_id=gid_f3,
            topic=KafkaTopic.ANOMALIES.value,
            offsets_by_partition=anom_end_f3,
        )
        plan3, plan3_sha, _ = await _produce_real_anomalies_and_build_plan(
            obs_v1_env.kafka_bootstrap,
            signal_specs=[("S1", _make_signal("S1"))],
            steps=[
                {
                    "delivery_id": "S1",
                    "logical_time": "2026-11-27T00:01:00Z",
                    "op": "ingest",
                },
                {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
            ],
            run_end_logical_time="2026-11-27T00:01:05Z",
        )
        col_fix03 = CorrelationObservabilityCollector(sync_sink=None)
        try:
            failed_run_seconds = 30
            retry_backoff_ms = 60_000
            assert failed_run_seconds * 1000 < retry_backoff_ms
            failing_dispatch = IncidentDispatchService(
                session_factory=obs_v1_env.runtime_session_factory,
                publisher=IncidentPublisher(
                    unstarted_producer, publish_timeout_seconds=2.0
                ),
                config=DispatchConfig(
                    worker_id=f"v1-obs-f3-fail-{obs_v1_env.token}",
                    max_dispatch_attempts=3,
                    retry_backoff_initial_ms=retry_backoff_ms,
                    retry_backoff_max_ms=retry_backoff_ms,
                    claim_lease_seconds=10,
                    publish_timeout_seconds=2.0,
                    lease_settlement_margin_seconds=2.0,
                ),
            )
            run_f3_fail = await run_controlled_correlation_runtime(
                plan=plan3,
                expected_plan_sha256=plan3_sha,
                session_factory=obs_v1_env.runtime_session_factory,
                dispatch_service=failing_dispatch,
                topology_provider=neo4j_provider,
                expected_topology=_expected_canonical_topology_ref(),
                config=CorrelationRuntimeConfig(
                    consumer_group_id=gid_f3,
                    max_run_duration_seconds=failed_run_seconds,
                    poll_timeout_ms=250,
                    shutdown_grace_seconds=2.0,
                ),
                bootstrap_servers=obs_v1_env.kafka_bootstrap,
                observability=col_fix03,
                code_revision=PINNED_CODE_REVISION,
                correlation_id="obs-v1-fix03",
            )
            assert (
                run_f3_fail.status
                is CorrelationRuntimeRunStatus.COMPLETED_WITH_PENDING_DISPATCH
            )
            assert (
                run_f3_fail.dispatch_outcomes[0].status
                is DispatchOutcomeStatus.COMMITTED_PENDING_PUBLICATION
            )
            assert sum(o.sends_attempted for o in run_f3_fail.dispatch_outcomes) == 1
            failed_dispatch = run_f3_fail.dispatch_outcomes[0]
            retry_row = await admin_conn.fetchrow(
                "SELECT clock_timestamp() AS server_now, next_retry_at, "
                "dispatch_state, attempt_count FROM incident_publication_dispatches "
                "WHERE tenant_id = $1 AND incident_id = $2 AND revision = 1",
                TENANT_A,
                failed_dispatch.incident_id,
            )
            assert retry_row is not None
            assert retry_row["dispatch_state"] == DispatchState.RETRY_SCHEDULED.value
            assert int(retry_row["attempt_count"]) == 1
            assert retry_row["next_retry_at"] is not None
            assert retry_row["server_now"] < retry_row["next_retry_at"]
            five_hashes_f3 = await _measure_table_hashes(
                admin_conn, FIVE_INCIDENT_TABLES
            )
            retry_wait = await _wait_for_fixture_retry_due(
                admin_conn,
                tenant_id=TENANT_A,
                incident_id=failed_dispatch.incident_id,
                expected_next_retry_at=retry_row["next_retry_at"],
            )

            recover_dispatch = IncidentDispatchService(
                session_factory=obs_v1_env.runtime_session_factory,
                publisher=live_publisher,
                config=DispatchConfig(
                    worker_id=f"v1-obs-f3-rec-{obs_v1_env.token}",
                    max_dispatch_attempts=3,
                    retry_backoff_initial_ms=retry_backoff_ms,
                    retry_backoff_max_ms=retry_backoff_ms,
                    claim_lease_seconds=10,
                    publish_timeout_seconds=2.0,
                    lease_settlement_margin_seconds=2.0,
                ),
            )
            rec_batch = await recover_dispatch.recover_pending_dispatches(
                tenant_id=TENANT_A,
                observability=col_fix03,
                code_revision=PINNED_CODE_REVISION,
                correlation_id="obs-v1-fix03",
            )
            assert len(rec_batch.outcomes) == 1
            assert (
                rec_batch.outcomes[0].status
                is DispatchOutcomeStatus.PUBLISHED_ACKNOWLEDGED
            )
            assert rec_batch.outcomes[0].attempt_number == 2
            assert (
                await _measure_table_hashes(admin_conn, FIVE_INCIDENT_TABLES)
                == five_hashes_f3
            )
            _, _, inc_end_f3_after = await _fetch_topic_offsets(
                obs_v1_env.kafka_bootstrap, KafkaTopic.INCIDENTS.value
            )
            assert sum(inc_end_f3_after[p] - inc_end_f3[p] for p in inc_parts) == 1
            await _verify_kafka_incident_wire_and_build_semantic_identities(
                bootstrap=obs_v1_env.kafka_bootstrap,
                admin_conn=admin_conn,
                neo4j_snapshot=neo4j_snapshot,
                oracle_keys=("FIX-01-REV1",),
            )

            assert _stage_counts(col_fix03) == {
                "topology_snapshot": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "anomaly_intake": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "candidate_scoring": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "grouping": {"success_ops": 1, "failure_ops": 0, "failure_records": 0},
                "persistence": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "blast_radius": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "publication": {
                    "success_ops": 1,
                    "failure_ops": 1,
                    "failure_records": 1,
                },
                "evaluation": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
            }
            assert _category_counts(col_fix03) == {"publication_failure": 1}
            pub_ops_f3 = [
                o
                for o in col_fix03.snapshot_operations()
                if o.stage is CorrelationStage.PUBLICATION
            ]
            assert [o.status for o in pub_ops_f3] == [
                OperationStatus.FAILURE,
                OperationStatus.SUCCESS,
            ]
            assert [o.context.attempt_number for o in pub_ops_f3 if o.context] == [1, 2]
            assert pub_ops_f3[1].metrics is not None
            assert pub_ops_f3[1].metrics.attempt_number == 2
            assert pub_ops_f3[1].context is not None
            assert pub_ops_f3[1].context.execution_mode is ExecutionMode.RECOVERY
            _assert_records_bounded_and_sanitized(col_fix03)
            obs_v1_env.record_collector_coverage(col_fix03)
        finally:
            await col_fix03.aclose(timeout_seconds=1.0)

        # ------------------------------------------------------------------
        # 2C. OBS-FIX-04: CW-06 Post-Real-Broker-Send Pre-DB-ACK Crash Window
        # ------------------------------------------------------------------
        await _truncate_incident_tables(admin_conn)
        _, _, inc_end_f4 = await _fetch_topic_offsets(
            obs_v1_env.kafka_bootstrap, KafkaTopic.INCIDENTS.value
        )
        cfg = _pinned_correlation_config()
        s1_sig = _make_signal("S1")
        s1_in = AnomalyCorrelationInput(
            signal=s1_sig, lineage=build_anomaly_reproducibility_lineage(s1_sig)
        )
        g1 = group_candidate_signals(
            [s1_in],
            [],
            topology_snapshot=neo4j_snapshot,
            config=cfg,
            event_time_watermark=_utc("2026-11-27T00:01:05Z"),
        ).groups[0]
        p1 = await persist_incident_atomic(
            group=g1,
            signal_inputs={s1_sig.signal_id: s1_in},
            desired_state=CorrelationWindowState.COLLECTING,
            processing_time=_utc("2026-11-27T00:01:05Z"),
            tenant_id=TENANT_A,
            session_factory=obs_v1_env.runtime_session_factory,
        )
        staging = DispatchStagingContext(
            snapshot=neo4j_snapshot,
            expected_topology=_expected_canonical_topology_ref(),
            blast_radius_policy=_pinned_blast_radius_policy(),
            correlation_config=cfg,
            execution_context=_pinned_execution_context(),
            producer_version=DEFAULT_PUBLICATION_PRODUCER_VERSION,
        )
        col_fix04 = CorrelationObservabilityCollector(sync_sink=None)
        try:
            fault_pub = _PostRealBrokerSendCrashInjector(
                live_publisher, inject_once=True
            )
            cw06_cfg = DispatchConfig(
                worker_id=f"v1-obs-cw06-1-{obs_v1_env.token}",
                max_dispatch_attempts=3,
                retry_backoff_initial_ms=200,
                retry_backoff_max_ms=1000,
                claim_lease_seconds=5,
                publish_timeout_seconds=2.0,
                lease_settlement_margin_seconds=1.0,
            )
            svc_cw1 = IncidentDispatchService(
                session_factory=obs_v1_env.runtime_session_factory,
                publisher=fault_pub,
                config=cw06_cfg,
                observability=col_fix04,
                code_revision=PINNED_CODE_REVISION,
                correlation_id="obs-v1-fix04",
            )
            out_cw1 = await svc_cw1.dispatch_revision(
                tenant_id=TENANT_A,
                incident_id=p1.aggregate.incident_id,
                revision=1,
                staging_context=staging,
            )
            assert out_cw1 is not None
            assert out_cw1.status is DispatchOutcomeStatus.COMMITTED_OUTCOME_UNKNOWN
            assert len(fault_pub.real_broker_acks) == 1
            k1 = fault_pub.real_broker_acks[0]

            await asyncio.sleep(5.5)
            svc_cw2 = IncidentDispatchService(
                session_factory=obs_v1_env.runtime_session_factory,
                publisher=live_publisher,
                config=DispatchConfig(
                    worker_id=f"v1-obs-cw06-2-{obs_v1_env.token}",
                    max_dispatch_attempts=3,
                    retry_backoff_initial_ms=200,
                    retry_backoff_max_ms=1000,
                    claim_lease_seconds=5,
                    publish_timeout_seconds=2.0,
                    lease_settlement_margin_seconds=1.0,
                ),
                observability=col_fix04,
                code_revision=PINNED_CODE_REVISION,
                correlation_id="obs-v1-fix04",
            )
            rec_cw = await svc_cw2.recover_pending_dispatches(tenant_id=TENANT_A)
            assert len(rec_cw.outcomes) == 1
            assert (
                rec_cw.outcomes[0].status
                is DispatchOutcomeStatus.PUBLISHED_ACKNOWLEDGED
            )
            assert rec_cw.outcomes[0].attempt_number == 2
            k2 = rec_cw.outcomes[0].publish_result
            assert k2 is not None and k2.offset == k1.offset + 1

            raw_k1 = await _consume_exact_record(
                obs_v1_env.kafka_bootstrap,
                topic=k1.topic,
                partition=int(k1.partition),
                offset=int(k1.offset),
            )
            raw_k2 = await _consume_exact_record(
                obs_v1_env.kafka_bootstrap,
                topic=k2.topic,
                partition=int(k2.partition),
                offset=int(k2.offset),
            )
            assert bytes(raw_k1.key) == bytes(raw_k2.key)
            assert bytes(raw_k1.value) == bytes(raw_k2.value)
            assert tuple(raw_k1.headers) == tuple(raw_k2.headers)

            _, _, inc_end_f4_after = await _fetch_topic_offsets(
                obs_v1_env.kafka_bootstrap, KafkaTopic.INCIDENTS.value
            )
            assert sum(inc_end_f4_after[p] - inc_end_f4[p] for p in inc_parts) == 2
            assert _stage_counts(col_fix04) == {
                "topology_snapshot": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "anomaly_intake": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "candidate_scoring": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "grouping": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
                "persistence": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "blast_radius": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "publication": {
                    "success_ops": 1,
                    "failure_ops": 1,
                    "failure_records": 1,
                },
                "evaluation": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
            }
            assert _category_counts(col_fix04) == {"publication_failure": 1}
            _assert_records_bounded_and_sanitized(col_fix04)
            obs_v1_env.record_collector_coverage(col_fix04)
        finally:
            await col_fix04.aclose(timeout_seconds=1.0)

        # ------------------------------------------------------------------
        # 2D. OBS-FIX-05A: Oversized Wire Payload Rejected Unsendable + Replay
        # ------------------------------------------------------------------
        await _truncate_incident_tables(admin_conn)
        p5a = await persist_incident_atomic(
            group=g1,
            signal_inputs={s1_sig.signal_id: s1_in},
            desired_state=CorrelationWindowState.COLLECTING,
            processing_time=_utc("2026-11-27T00:01:05Z"),
            tenant_id=TENANT_A,
            session_factory=obs_v1_env.runtime_session_factory,
        )
        col_fix05a = CorrelationObservabilityCollector(sync_sink=None)
        try:
            with monkeypatch.context() as mp:

                def _raise_wire_size(**_kw: Any) -> Any:
                    raise IncidentPublicationSizeLimitError(
                        "Serialized publication exceeds 983040 bytes"
                    )

                mp.setattr(
                    dispatch_service_mod,
                    "build_incident_publication_from_intent",
                    _raise_wire_size,
                )
                svc_5a = IncidentDispatchService(
                    session_factory=obs_v1_env.runtime_session_factory,
                    publisher=live_publisher,
                    config=DispatchConfig(worker_id=f"v1-obs-5a-{obs_v1_env.token}"),
                    observability=col_fix05a,
                    code_revision=PINNED_CODE_REVISION,
                    correlation_id="obs-v1-fix05a",
                )
                o5a = await svc_5a.dispatch_revision(
                    tenant_id=TENANT_A,
                    incident_id=p5a.aggregate.incident_id,
                    revision=1,
                    staging_context=staging,
                )
                assert o5a is not None
                assert o5a.status is DispatchOutcomeStatus.COMMITTED_UNSENDABLE
                assert o5a.dispatch.dispatch_state is DispatchState.REJECTED_UNSENDABLE
                # Replay emits 0 additional records
                o5a_replay = await svc_5a.dispatch_revision(
                    tenant_id=TENANT_A,
                    incident_id=p5a.aggregate.incident_id,
                    revision=1,
                    staging_context=staging,
                )
                assert o5a_replay is not None
                assert o5a_replay.status is DispatchOutcomeStatus.COMMITTED_UNSENDABLE

            assert _stage_counts(col_fix05a) == {
                "topology_snapshot": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "anomaly_intake": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "candidate_scoring": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "grouping": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
                "persistence": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "blast_radius": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "publication": {
                    "success_ops": 0,
                    "failure_ops": 1,
                    "failure_records": 1,
                },
                "evaluation": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
            }
            assert _category_counts(col_fix05a) == {"publication_failure": 1}
            _assert_records_bounded_and_sanitized(col_fix05a)
            obs_v1_env.record_collector_coverage(col_fix05a)
        finally:
            await col_fix05a.aclose(timeout_seconds=1.0)

        # ------------------------------------------------------------------
        # 2E. OBS-FIX-05B: BlastRadiusLimitError Rejected Unsendable + Replay
        # ------------------------------------------------------------------
        await _truncate_incident_tables(admin_conn)
        p5b = await persist_incident_atomic(
            group=g1,
            signal_inputs={s1_sig.signal_id: s1_in},
            desired_state=CorrelationWindowState.COLLECTING,
            processing_time=_utc("2026-11-27T00:01:05Z"),
            tenant_id=TENANT_A,
            session_factory=obs_v1_env.runtime_session_factory,
        )
        col_fix05b = CorrelationObservabilityCollector(sync_sink=None)
        try:
            with monkeypatch.context() as mp:

                def _raise_blast_limit(**_kw: Any) -> Any:
                    raise BlastRadiusLimitError(
                        "Topology traversal work limit exceeded"
                    )

                mp.setattr(
                    dispatch_service_mod,
                    "build_incident_publication_from_intent",
                    _raise_blast_limit,
                )
                svc_5b = IncidentDispatchService(
                    session_factory=obs_v1_env.runtime_session_factory,
                    publisher=live_publisher,
                    config=DispatchConfig(worker_id=f"v1-obs-5b-{obs_v1_env.token}"),
                    observability=col_fix05b,
                    code_revision=PINNED_CODE_REVISION,
                    correlation_id="obs-v1-fix05b",
                )
                o5b = await svc_5b.dispatch_revision(
                    tenant_id=TENANT_A,
                    incident_id=p5b.aggregate.incident_id,
                    revision=1,
                    staging_context=staging,
                )
                assert o5b is not None
                assert o5b.status is DispatchOutcomeStatus.COMMITTED_UNSENDABLE
                assert o5b.dispatch.dispatch_state is DispatchState.REJECTED_UNSENDABLE
                # Replay emits 0 additional records
                o5b_replay = await svc_5b.dispatch_revision(
                    tenant_id=TENANT_A,
                    incident_id=p5b.aggregate.incident_id,
                    revision=1,
                    staging_context=staging,
                )
                assert o5b_replay is not None
                assert o5b_replay.status is DispatchOutcomeStatus.COMMITTED_UNSENDABLE

            assert _stage_counts(col_fix05b) == {
                "topology_snapshot": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "anomaly_intake": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "candidate_scoring": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "grouping": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
                "persistence": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "blast_radius": {
                    "success_ops": 0,
                    "failure_ops": 1,
                    "failure_records": 1,
                },
                "publication": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "evaluation": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
            }
            assert _category_counts(col_fix05b) == {"output_invalid": 1}
            _assert_records_bounded_and_sanitized(col_fix05b)
            obs_v1_env.record_collector_coverage(col_fix05b)
        finally:
            await col_fix05b.aclose(timeout_seconds=1.0)

        obs_v1_env.evidence["fixtures"]["obs_fix_02_03_04_05"] = {
            "retry_window": {
                "failed_run_seconds": failed_run_seconds,
                "retry_backoff_ms": retry_backoff_ms,
                "server_now_after_failure": retry_row["server_now"].isoformat(),
                "wait": retry_wait,
            },
            "obs_fix_02_replay_ops": 9,
            "obs_fix_03_retry_ops": 8,
            "obs_fix_03_publication_failure_then_recovery": True,
            "obs_fix_04_cw06_ops": 3,
            "obs_fix_04_cw06_logical_vs_physical": [1, 2],
            "obs_fix_05a_wire_size_publication_failure": True,
            "obs_fix_05b_blast_limit_output_invalid": True,
            "dual_owner_guard_enforced": True,
        }
    finally:
        await live_producer.close()
        await neo4j_provider.close()
        await admin_conn.close()


# ============================================================================
# TEST 3: ALL REMAINING FAILURE CATEGORIES & EXACT EXCEPTION PRESERVATION
# (OBS-FIX-06A, 06B, 07, 08A, 08B, 08C, PERSISTENCE_FAILURE)
# ============================================================================


async def test_obs_v1_03_all_remaining_failure_categories_live_and_exception_preservation(
    obs_v1_env: _ObsV1LiveEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise handoff, identity, topology, scoring, grouping, persistence conflict/failure live."""
    admin_conn = await asyncpg.connect(obs_v1_env.admin_db_dsn)
    neo4j_provider = Neo4jTopologyProvider(**_neo4j_connection())
    live_producer = KafkaTelemetryProducer(
        bootstrap_servers=obs_v1_env.kafka_bootstrap,
        client_id=f"aegisops-v1-obs-failcat-{obs_v1_env.token}",
        producer_version=DEFAULT_PUBLICATION_PRODUCER_VERSION,
    )
    try:
        neo4j_snapshot = await neo4j_provider.get_snapshot(
            expected_version=PINNED_TOPOLOGY_VERSION
        )
        await live_producer.start()
        live_publisher = IncidentPublisher(live_producer, publish_timeout_seconds=10.0)

        # ------------------------------------------------------------------
        # 3A. OBS-FIX-06A (handoff_failure): Live malformed Kafka record + valid S1
        # ------------------------------------------------------------------
        await _truncate_incident_tables(admin_conn)
        _, _, anom_end_6a = await _fetch_topic_offsets(
            obs_v1_env.kafka_bootstrap, KafkaTopic.ANOMALIES.value
        )
        gid_6a = obs_v1_env.register_consumer_group("fix06a-malformed")
        await _preposition_consumer_group(
            obs_v1_env.kafka_bootstrap,
            group_id=gid_6a,
            topic=KafkaTopic.ANOMALIES.value,
            offsets_by_partition=anom_end_6a,
        )
        # Produce genuinely malformed Kafka payload containing secret text BEFORE valid S1
        await _produce_raw_malformed_record(
            obs_v1_env.kafka_bootstrap,
            topic=KafkaTopic.ANOMALIES.value,
            key=b"malformed-v1-key",
            value=b'{"password":"secret_v1_value","broken_json":true',
        )
        plan_6a, plan_6a_sha, _ = await _produce_real_anomalies_and_build_plan(
            obs_v1_env.kafka_bootstrap,
            signal_specs=[("S1", _make_signal("S1"))],
            steps=[
                {
                    "delivery_id": "S1",
                    "logical_time": "2026-11-27T00:01:00Z",
                    "op": "ingest",
                },
                {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
            ],
            run_end_logical_time="2026-11-27T00:01:05Z",
        )
        q_sink = _RecordingQuarantineSink()
        col_6a = CorrelationObservabilityCollector(sync_sink=None)
        try:
            dispatch_6a = IncidentDispatchService(
                session_factory=obs_v1_env.runtime_session_factory,
                publisher=live_publisher,
                config=DispatchConfig(worker_id=f"v1-obs-6a-{obs_v1_env.token}"),
            )
            res_6a = await run_controlled_correlation_runtime(
                plan=plan_6a,
                expected_plan_sha256=plan_6a_sha,
                session_factory=obs_v1_env.runtime_session_factory,
                dispatch_service=dispatch_6a,
                topology_provider=neo4j_provider,
                expected_topology=_expected_canonical_topology_ref(),
                config=CorrelationRuntimeConfig(
                    consumer_group_id=gid_6a,
                    max_run_duration_seconds=60,
                    poll_timeout_ms=250,
                    shutdown_grace_seconds=2.0,
                ),
                bootstrap_servers=obs_v1_env.kafka_bootstrap,
                quarantine_sink=q_sink,
                observability=col_6a,
                code_revision=PINNED_CODE_REVISION,
                correlation_id="obs-v1-fix06a",
            )
            assert res_6a.status is CorrelationRuntimeRunStatus.COMPLETED
            assert len(res_6a.quarantined_inputs) == 1
            assert len(q_sink.records) == 1
            assert _stage_counts(col_6a) == {
                "topology_snapshot": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "anomaly_intake": {
                    "success_ops": 1,
                    "failure_ops": 1,
                    "failure_records": 1,
                },
                "candidate_scoring": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "grouping": {"success_ops": 1, "failure_ops": 0, "failure_records": 0},
                "persistence": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "blast_radius": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "publication": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "evaluation": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
            }
            assert _category_counts(col_6a) == {"handoff_failure": 1}
            _assert_records_bounded_and_sanitized(
                col_6a, forbidden_substrings=("secret_v1_value",)
            )
            obs_v1_env.record_collector_coverage(col_6a)
        finally:
            await col_6a.aclose(timeout_seconds=1.0)

        # ------------------------------------------------------------------
        # 3B. OBS-FIX-06B (identity_conflict): Real Kafka envelopes via InstrumentedAnomalyIntakeProcessor
        # ------------------------------------------------------------------
        sig_orig = _make_signal("S1")
        sig_conflict = sig_orig.model_copy(
            update={
                "anomaly_score": (
                    min(1.0, sig_orig.anomaly_score + 0.05)
                    if sig_orig.anomaly_score < 0.95
                    else 0.5
                )
            }
        )
        _, _, acks_6b = await _produce_real_anomalies_and_build_plan(
            obs_v1_env.kafka_bootstrap,
            signal_specs=[("orig", sig_orig), ("conflict", sig_conflict)],
            steps=[
                {
                    "delivery_id": "orig",
                    "logical_time": "2026-11-27T00:01:00Z",
                    "op": "ingest",
                },
                {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
            ],
            run_end_logical_time="2026-11-27T00:01:05Z",
        )
        raw_orig = await _consume_exact_record(
            obs_v1_env.kafka_bootstrap,
            topic=KafkaTopic.ANOMALIES.value,
            partition=acks_6b[0]["partition"],
            offset=acks_6b[0]["offset"],
        )
        raw_conf = await _consume_exact_record(
            obs_v1_env.kafka_bootstrap,
            topic=KafkaTopic.ANOMALIES.value,
            partition=acks_6b[1]["partition"],
            offset=acks_6b[1]["offset"],
        )

        def _raw_to_envelope(raw: Any) -> TelemetryEnvelope:
            event = deserialize_event(bytes(raw.value))
            context, producer_ver = parse_kafka_headers(
                tuple((str(k), bytes(v)) for k, v in (raw.headers or ()))
            )
            return TelemetryEnvelope(
                event=event,
                context=context,
                producer_version=producer_ver,
                kafka_timestamp_ms=int(raw.timestamp),
                topic=str(raw.topic),
                partition=int(raw.partition),
                offset=int(raw.offset),
                key=bytes(raw.key) if raw.key is not None else None,
            )

        env_orig = _raw_to_envelope(raw_orig)
        env_conf = _raw_to_envelope(raw_conf)
        col_6b = CorrelationObservabilityCollector(
            sync_sink=_RaisingSyncSink(),
            async_sink=_RaisingAsyncSink(),
        )
        try:
            seen_inputs: list[AnomalyCorrelationInput] = []

            async def _downstream(inp: AnomalyCorrelationInput) -> None:
                seen_inputs.append(inp)

            obs_proc = InstrumentedAnomalyIntakeProcessor(
                dedupe_store=InMemoryAnomalyDedupeStore(max_size=128),
                downstream=_downstream,
                observability=col_6b,
                observability_context=CorrelationObservabilityContext(
                    correlation_id="obs-v1-fix06b",
                    code_revision=PINNED_CODE_REVISION,
                ),
            )
            res_orig = await obs_proc.process(env_orig)
            assert res_orig.correlation_input is not None
            assert res_orig.correlation_input.signal.signal_id == sig_orig.signal_id
            assert len(seen_inputs) == 1
            with pytest.raises(AnomalyIdentityConflictError):
                await obs_proc.process(env_conf)

            assert _stage_counts(col_6b) == {
                "topology_snapshot": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "anomaly_intake": {
                    "success_ops": 1,
                    "failure_ops": 1,
                    "failure_records": 1,
                },
                "candidate_scoring": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "grouping": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
                "persistence": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "blast_radius": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "publication": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "evaluation": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
            }
            assert _category_counts(col_6b) == {"identity_conflict": 1}
            _assert_records_bounded_and_sanitized(col_6b)
            obs_v1_env.record_collector_coverage(col_6b)
        finally:
            await col_6b.aclose(timeout_seconds=1.0)

        # ------------------------------------------------------------------
        # 3C. OBS-FIX-07 (topology_failure): Live preflight fail (0 ops) + startup pin mismatch
        # ------------------------------------------------------------------
        wrong_pin = TopologySnapshotReference(
            topology_id=UUID(PINNED_TOPOLOGY_ID),
            topology_version=PINNED_TOPOLOGY_VERSION,
            snapshot_fingerprint="0" * 64,
            captured_at=_utc(PINNED_TOPOLOGY_CAPTURED_AT),
            provider="neo4j",
        )
        col_07 = CorrelationObservabilityCollector(sync_sink=None)
        try:
            bad_readiness = await check_correlation_runtime_readiness(
                session_factory=obs_v1_env.runtime_session_factory,
                topology_provider=neo4j_provider,
                expected_topology=wrong_pin,
                bootstrap_servers=obs_v1_env.kafka_bootstrap,
                timeout_seconds=15.0,
                observability=col_07,
            )
            assert bad_readiness.ready is False
            assert "TOPOLOGY_PIN_UNAVAILABLE_OR_MISMATCH" in bad_readiness.error_codes
            assert col_07.summary().total_operations_recorded == 0

            bad_coord = CorrelationRuntimeCoordinator(
                session_factory=obs_v1_env.runtime_session_factory,
                dispatch_service=IncidentDispatchService(
                    session_factory=obs_v1_env.runtime_session_factory,
                    publisher=live_publisher,
                ),
                topology_provider=neo4j_provider,
                expected_topology=wrong_pin,
                bootstrap_servers=obs_v1_env.kafka_bootstrap,
                observability=col_07,
                code_revision=PINNED_CODE_REVISION,
                correlation_id="obs-v1-fix07",
            )
            with pytest.raises(RuntimeStartupError):
                await bad_coord.start()

            assert _stage_counts(col_07) == {
                "topology_snapshot": {
                    "success_ops": 0,
                    "failure_ops": 1,
                    "failure_records": 1,
                },
                "anomaly_intake": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "candidate_scoring": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "grouping": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
                "persistence": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "blast_radius": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "publication": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "evaluation": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
            }
            assert _category_counts(col_07) == {"topology_failure": 1}
            _assert_records_bounded_and_sanitized(col_07)
            obs_v1_env.record_collector_coverage(col_07)
        finally:
            await col_07.aclose(timeout_seconds=1.0)

        # ------------------------------------------------------------------
        # 3D. OBS-FIX-08A (scoring_failure) & OBS-FIX-08B (grouping_failure)
        #     with raising sync + async sinks proving exact exception identity & __cause__
        # ------------------------------------------------------------------
        _, _, anom_end_8 = await _fetch_topic_offsets(
            obs_v1_env.kafka_bootstrap, KafkaTopic.ANOMALIES.value
        )
        plan_8, plan_8_sha, _ = await _produce_real_anomalies_and_build_plan(
            obs_v1_env.kafka_bootstrap,
            signal_specs=[("S1", _make_signal("S1")), ("S2", _make_signal("S2"))],
            steps=[
                {
                    "delivery_id": "S1",
                    "logical_time": "2026-11-27T00:01:00Z",
                    "op": "ingest",
                },
                {
                    "delivery_id": "S2",
                    "logical_time": "2026-11-27T00:01:10Z",
                    "op": "ingest",
                },
                {"logical_time": "2026-11-27T00:01:25Z", "op": "evaluate"},
            ],
            run_end_logical_time="2026-11-27T00:01:25Z",
        )

        # OBS-FIX-08A: scoring_failure
        await _truncate_incident_tables(admin_conn)
        gid_8a = obs_v1_env.register_consumer_group("fix08a-score")
        await _preposition_consumer_group(
            obs_v1_env.kafka_bootstrap,
            group_id=gid_8a,
            topic=KafkaTopic.ANOMALIES.value,
            offsets_by_partition=anom_end_8,
        )
        score_root_cause = ValueError("underlying score math failure")
        score_exc = ValueError("INJECTED_OBS_V1_SCORING_FAILURE")
        score_exc.__cause__ = score_root_cause
        col_8a = CorrelationObservabilityCollector(
            sync_sink=_RaisingSyncSink(),
            async_sink=_RaisingAsyncSink(),
        )
        try:
            with monkeypatch.context() as mp:

                def _fail_score(*_a: Any, **_kw: Any) -> Any:
                    raise score_exc

                mp.setattr(scoring_mod, "score_candidate_pair", _fail_score)
                with pytest.raises(ValueError) as caught_8a:
                    await run_controlled_correlation_runtime(
                        plan=plan_8,
                        expected_plan_sha256=plan_8_sha,
                        session_factory=obs_v1_env.runtime_session_factory,
                        dispatch_service=IncidentDispatchService(
                            session_factory=obs_v1_env.runtime_session_factory,
                            publisher=live_publisher,
                        ),
                        topology_provider=neo4j_provider,
                        expected_topology=_expected_canonical_topology_ref(),
                        config=CorrelationRuntimeConfig(
                            consumer_group_id=gid_8a,
                            max_run_duration_seconds=60,
                            poll_timeout_ms=250,
                            shutdown_grace_seconds=2.0,
                        ),
                        bootstrap_servers=obs_v1_env.kafka_bootstrap,
                        observability=col_8a,
                        code_revision=PINNED_CODE_REVISION,
                        correlation_id="obs-v1-fix08a",
                    )
                assert caught_8a.value is score_exc
                assert caught_8a.value.__cause__ is score_root_cause

            assert _stage_counts(col_8a) == {
                "topology_snapshot": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "anomaly_intake": {
                    "success_ops": 2,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "candidate_scoring": {
                    "success_ops": 0,
                    "failure_ops": 1,
                    "failure_records": 1,
                },
                "grouping": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
                "persistence": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "blast_radius": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "publication": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "evaluation": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
            }
            assert _category_counts(col_8a) == {"scoring_failure": 1}
            _assert_records_bounded_and_sanitized(col_8a)
            obs_v1_env.record_collector_coverage(col_8a)
        finally:
            await col_8a.aclose(timeout_seconds=1.0)

        # OBS-FIX-08B: grouping_failure
        await _truncate_incident_tables(admin_conn)
        gid_8b = obs_v1_env.register_consumer_group("fix08b-group")
        await _preposition_consumer_group(
            obs_v1_env.kafka_bootstrap,
            group_id=gid_8b,
            topic=KafkaTopic.ANOMALIES.value,
            offsets_by_partition=anom_end_8,
        )
        group_root_cause = RuntimeError("underlying grouping cause")
        group_exc = GroupingInputError("INJECTED_OBS_V1_GROUPING_FAILURE")
        group_exc.__cause__ = group_root_cause
        real_group = grouping_mod.group_candidate_signals
        col_8b = CorrelationObservabilityCollector(
            sync_sink=_RaisingSyncSink(),
            async_sink=_RaisingAsyncSink(),
        )
        try:
            with monkeypatch.context() as mp:

                def _fail_cohort_group(signals: Any, *args: Any, **kwargs: Any) -> Any:
                    # Only fail on the authoritative multi-signal cohort call (not single-signal probes)
                    if len(signals) >= 2:
                        raise group_exc
                    return real_group(signals, *args, **kwargs)

                mp.setattr(grouping_mod, "group_candidate_signals", _fail_cohort_group)
                with pytest.raises(GroupingInputError) as caught_8b:
                    await run_controlled_correlation_runtime(
                        plan=plan_8,
                        expected_plan_sha256=plan_8_sha,
                        session_factory=obs_v1_env.runtime_session_factory,
                        dispatch_service=IncidentDispatchService(
                            session_factory=obs_v1_env.runtime_session_factory,
                            publisher=live_publisher,
                        ),
                        topology_provider=neo4j_provider,
                        expected_topology=_expected_canonical_topology_ref(),
                        config=CorrelationRuntimeConfig(
                            consumer_group_id=gid_8b,
                            max_run_duration_seconds=60,
                            poll_timeout_ms=250,
                            shutdown_grace_seconds=2.0,
                        ),
                        bootstrap_servers=obs_v1_env.kafka_bootstrap,
                        observability=col_8b,
                        code_revision=PINNED_CODE_REVISION,
                        correlation_id="obs-v1-fix08b",
                    )
                assert caught_8b.value is group_exc
                assert caught_8b.value.__cause__ is group_root_cause

            assert _stage_counts(col_8b) == {
                "topology_snapshot": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "anomaly_intake": {
                    "success_ops": 2,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "candidate_scoring": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "grouping": {"success_ops": 0, "failure_ops": 1, "failure_records": 1},
                "persistence": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "blast_radius": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "publication": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "evaluation": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
            }
            assert _category_counts(col_8b) == {"grouping_failure": 1}
            _assert_records_bounded_and_sanitized(col_8b)
            obs_v1_env.record_collector_coverage(col_8b)
        finally:
            await col_8b.aclose(timeout_seconds=1.0)

        # ------------------------------------------------------------------
        # 3E. OBS-FIX-08C (persistence_conflict): Live PostgreSQL CAS race + bounded reread
        # ------------------------------------------------------------------
        await _truncate_incident_tables(admin_conn)
        _, _, anom_end_8c = await _fetch_topic_offsets(
            obs_v1_env.kafka_bootstrap, KafkaTopic.ANOMALIES.value
        )
        gid_8c = obs_v1_env.register_consumer_group("fix08c-cas")
        await _preposition_consumer_group(
            obs_v1_env.kafka_bootstrap,
            group_id=gid_8c,
            topic=KafkaTopic.ANOMALIES.value,
            offsets_by_partition=anom_end_8c,
        )
        plan_8c, plan_8c_sha, _ = await _produce_real_anomalies_and_build_plan(
            obs_v1_env.kafka_bootstrap,
            signal_specs=[("S1", _make_signal("S1"))],
            steps=[
                {
                    "delivery_id": "S1",
                    "logical_time": "2026-11-27T00:01:00Z",
                    "op": "ingest",
                },
                {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
            ],
            run_end_logical_time="2026-11-27T00:01:05Z",
        )
        real_persist = persistence_service_mod.persist_incident_atomic
        raced_once = False
        col_8c = CorrelationObservabilityCollector(sync_sink=None)
        try:
            with monkeypatch.context() as mp:

                async def _race_then_persist(*args: Any, **kwargs: Any) -> Any:
                    nonlocal raced_once
                    if not raced_once:
                        raced_once = True
                        # Concurrent peer commits the exact same Rev 1 directly to live PostgreSQL,
                        # and this losing writer raises IncidentPersistenceConflictError on CAS.
                        await real_persist(*args, **kwargs)
                        raise IncidentPersistenceConflictError(
                            "Concurrent writer won CAS on live PostgreSQL"
                        )
                    return await real_persist(*args, **kwargs)

                mp.setattr(
                    persistence_service_mod,
                    "persist_incident_atomic",
                    _race_then_persist,
                )
                res_8c = await run_controlled_correlation_runtime(
                    plan=plan_8c,
                    expected_plan_sha256=plan_8c_sha,
                    session_factory=obs_v1_env.runtime_session_factory,
                    dispatch_service=IncidentDispatchService(
                        session_factory=obs_v1_env.runtime_session_factory,
                        publisher=live_publisher,
                    ),
                    topology_provider=neo4j_provider,
                    expected_topology=_expected_canonical_topology_ref(),
                    config=CorrelationRuntimeConfig(
                        consumer_group_id=gid_8c,
                        max_run_duration_seconds=60,
                        poll_timeout_ms=250,
                        shutdown_grace_seconds=2.0,
                    ),
                    bootstrap_servers=obs_v1_env.kafka_bootstrap,
                    observability=col_8c,
                    code_revision=PINNED_CODE_REVISION,
                    correlation_id="obs-v1-fix08c",
                )
                assert res_8c.status is CorrelationRuntimeRunStatus.COMPLETED
                assert raced_once is True

            assert _stage_counts(col_8c) == {
                "topology_snapshot": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "anomaly_intake": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "candidate_scoring": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "grouping": {"success_ops": 1, "failure_ops": 0, "failure_records": 0},
                "persistence": {
                    "success_ops": 1,
                    "failure_ops": 1,
                    "failure_records": 1,
                },
                "blast_radius": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "publication": {
                    "success_ops": 1,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
                "evaluation": {
                    "success_ops": 0,
                    "failure_ops": 0,
                    "failure_records": 0,
                },
            }
            assert _category_counts(col_8c) == {"persistence_conflict": 1}
            persist_ops_8c = [
                o
                for o in col_8c.snapshot_operations()
                if o.stage is CorrelationStage.PERSISTENCE
            ]
            assert [o.status for o in persist_ops_8c] == [
                OperationStatus.FAILURE,
                OperationStatus.SUCCESS,
            ]
            assert persist_ops_8c[1].context is not None
            assert (
                persist_ops_8c[1].context.execution_mode
                is ExecutionMode.CAS_REREAD_REPLAY
            )
            assert persist_ops_8c[1].metrics is not None
            assert persist_ops_8c[1].metrics.dml_performed is False
            assert persist_ops_8c[1].started_at >= persist_ops_8c[0].completed_at
            _assert_records_bounded_and_sanitized(col_8c)
            obs_v1_env.record_collector_coverage(col_8c)
        finally:
            await col_8c.aclose(timeout_seconds=1.0)

        # Also verify genuine live PostgreSQL stale-revision CAS conflict (zero synthetic raise)
        await _truncate_incident_tables(admin_conn)
        _, _, anom_end_8c_pg = await _fetch_topic_offsets(
            obs_v1_env.kafka_bootstrap, KafkaTopic.ANOMALIES.value
        )
        gid_8c_pg = obs_v1_env.register_consumer_group("fix08c-pg-cas")
        await _preposition_consumer_group(
            obs_v1_env.kafka_bootstrap,
            group_id=gid_8c_pg,
            topic=KafkaTopic.ANOMALIES.value,
            offsets_by_partition=anom_end_8c_pg,
        )
        plan_8c_pg, plan_8c_pg_sha, _ = await _produce_real_anomalies_and_build_plan(
            obs_v1_env.kafka_bootstrap,
            signal_specs=[("S1", _make_signal("S1")), ("S2", _make_signal("S2"))],
            steps=[
                {
                    "delivery_id": "S1",
                    "logical_time": "2026-11-27T00:01:00Z",
                    "op": "ingest",
                },
                {"logical_time": "2026-11-27T00:01:05Z", "op": "evaluate"},
                {
                    "delivery_id": "S2",
                    "logical_time": "2026-11-27T00:01:10Z",
                    "op": "ingest",
                },
                {"logical_time": "2026-11-27T00:01:15Z", "op": "evaluate"},
                {"logical_time": "2026-11-27T00:01:25Z", "op": "evaluate"},
            ],
            run_end_logical_time="2026-11-27T00:01:25Z",
        )
        rev2_raced = False
        col_8c_pg = CorrelationObservabilityCollector(sync_sink=None)
        try:
            with monkeypatch.context() as mp:

                async def _peer_wins_rev2_and_rev3(*args: Any, **kwargs: Any) -> Any:
                    nonlocal rev2_raced
                    if kwargs.get("expected_revision") == 1 and not rev2_raced:
                        rev2_raced = True
                        # Concurrent peer commits Rev 2 (COLLECTING) and advances to Rev 3 (SETTLING)
                        # directly on live PostgreSQL before this writer's CAS attempt runs.
                        rev2_res = await real_persist(*args, **kwargs)
                        await real_persist(
                            group=kwargs["group"],
                            signal_inputs=kwargs["signal_inputs"],
                            desired_state=CorrelationWindowState.SETTLING,
                            processing_time=_utc("2026-11-27T00:01:25Z"),
                            tenant_id=kwargs["tenant_id"],
                            session_factory=kwargs["session_factory"],
                            expected_revision=rev2_res.aggregate.revision,
                            expected_revision_fingerprint=(
                                rev2_res.aggregate.revision_fingerprint
                            ),
                        )
                    # Coordinator's real persist_incident_atomic(..., expected_revision=1, COLLECTING)
                    # hits live PostgreSQL now at Rev 3 (SETTLING) and organically raises
                    # IncidentPersistenceConflictError with zero synthetic raise.
                    return await real_persist(*args, **kwargs)

                mp.setattr(
                    persistence_service_mod,
                    "persist_incident_atomic",
                    _peer_wins_rev2_and_rev3,
                )
                res_8c_pg = await run_controlled_correlation_runtime(
                    plan=plan_8c_pg,
                    expected_plan_sha256=plan_8c_pg_sha,
                    session_factory=obs_v1_env.runtime_session_factory,
                    dispatch_service=IncidentDispatchService(
                        session_factory=obs_v1_env.runtime_session_factory,
                        publisher=live_publisher,
                    ),
                    topology_provider=neo4j_provider,
                    expected_topology=_expected_canonical_topology_ref(),
                    config=CorrelationRuntimeConfig(
                        consumer_group_id=gid_8c_pg,
                        max_run_duration_seconds=60,
                        poll_timeout_ms=250,
                        shutdown_grace_seconds=2.0,
                    ),
                    bootstrap_servers=obs_v1_env.kafka_bootstrap,
                    observability=col_8c_pg,
                    code_revision=PINNED_CODE_REVISION,
                    correlation_id="obs-v1-r1-fix08c-pg-cas",
                )
                assert res_8c_pg.status is CorrelationRuntimeRunStatus.COMPLETED
                assert rev2_raced is True

            assert _stage_counts(col_8c_pg)["persistence"] == {
                "success_ops": 3,
                "failure_ops": 1,
                "failure_records": 1,
            }
            assert _category_counts(col_8c_pg) == {"persistence_conflict": 1}
            pg_cas_ops = [
                o
                for o in col_8c_pg.snapshot_operations()
                if o.stage is CorrelationStage.PERSISTENCE
            ]
            assert [o.status for o in pg_cas_ops] == [
                OperationStatus.SUCCESS,
                OperationStatus.FAILURE,
                OperationStatus.SUCCESS,
                OperationStatus.SUCCESS,
            ]
            assert pg_cas_ops[2].context is not None
            assert (
                pg_cas_ops[2].context.execution_mode is ExecutionMode.CAS_REREAD_REPLAY
            )
            assert pg_cas_ops[2].metrics is not None
            assert pg_cas_ops[2].metrics.dml_performed is False
            assert pg_cas_ops[2].started_at >= pg_cas_ops[1].completed_at
            assert pg_cas_ops[3].context is not None
            assert (
                pg_cas_ops[3].context.execution_mode is ExecutionMode.HISTORICAL_REPLAY
            )
            assert pg_cas_ops[3].metrics is not None
            assert pg_cas_ops[3].metrics.dml_performed is False
            _assert_records_bounded_and_sanitized(col_8c_pg)
            obs_v1_env.record_collector_coverage(col_8c_pg)
        finally:
            await col_8c_pg.aclose(timeout_seconds=1.0)

        # ------------------------------------------------------------------
        # 3F. persistence_failure (10th category): Real PostgreSQL superuser role rejection
        # ------------------------------------------------------------------
        s1_sig = _make_signal("S1")
        s1_in = AnomalyCorrelationInput(
            signal=s1_sig, lineage=build_anomaly_reproducibility_lineage(s1_sig)
        )
        g1 = group_candidate_signals(
            [s1_in],
            [],
            topology_snapshot=neo4j_snapshot,
            config=_pinned_correlation_config(),
            event_time_watermark=_utc("2026-11-27T00:01:05Z"),
        ).groups[0]
        col_pf = CorrelationObservabilityCollector(
            sync_sink=_RaisingSyncSink(),
            async_sink=_RaisingAsyncSink(),
        )
        try:
            with pytest.raises(IncidentPersistenceTenantError):
                await observe_persist_incident_atomic(
                    group=g1,
                    signal_inputs={s1_sig.signal_id: s1_in},
                    desired_state=CorrelationWindowState.COLLECTING,
                    processing_time=_utc("2026-11-27T00:01:05Z"),
                    tenant_id=TENANT_A,
                    session_factory=obs_v1_env.admin_session_factory,
                    observability=col_pf,
                    code_revision=PINNED_CODE_REVISION,
                    correlation_id="obs-v1-persist-fail",
                )
            assert _stage_counts(col_pf)["persistence"] == {
                "success_ops": 0,
                "failure_ops": 1,
                "failure_records": 1,
            }
            assert _category_counts(col_pf) == {"persistence_failure": 1}
            _assert_records_bounded_and_sanitized(col_pf)
            obs_v1_env.record_collector_coverage(col_pf)
        finally:
            await col_pf.aclose(timeout_seconds=1.0)

        obs_v1_env.evidence["fixtures"]["obs_fix_06_07_08_persist_fail"] = {
            "obs_fix_06a_handoff_failure_quarantined": True,
            "obs_fix_06b_identity_conflict": True,
            "obs_fix_07_topology_failure_preflight_zero_ops": True,
            "obs_fix_08a_scoring_failure_exact_exception": True,
            "obs_fix_08b_grouping_failure_exact_exception": True,
            "obs_fix_08c_persistence_conflict_cas_reread_live": True,
            "persistence_failure_live_role_rejection": True,
        }
    finally:
        await live_producer.close()
        await neo4j_provider.close()
        await admin_conn.close()


# ============================================================================
# TEST 4: LIVE NEO4J STANDALONE HANDOFF CARDINALITIES (OBS-FIX-09A .. 09E)
# ============================================================================


async def test_obs_v1_04_live_neo4j_standalone_handoff_cardinalities(
    obs_v1_env: _ObsV1LiveEnv,
) -> None:
    """Verify OBS-FIX-09A..09E against real Neo4j 5.26.30 via Neo4jTopologyProvider."""
    admin_conn = await asyncpg.connect(obs_v1_env.admin_db_dsn)
    neo4j_provider = Neo4jTopologyProvider(**_neo4j_connection())
    try:
        await _truncate_incident_tables(admin_conn)
        neo4j_snapshot = await neo4j_provider.get_snapshot(
            expected_version=PINNED_TOPOLOGY_VERSION
        )
        s1_sig = _make_signal("S1")
        s1_in = AnomalyCorrelationInput(
            signal=s1_sig, lineage=build_anomaly_reproducibility_lineage(s1_sig)
        )
        g1 = group_candidate_signals(
            [s1_in],
            [],
            topology_snapshot=neo4j_snapshot,
            config=_pinned_correlation_config(),
            event_time_watermark=_utc("2026-11-27T00:01:05Z"),
        ).groups[0]
        p1 = await persist_incident_atomic(
            group=g1,
            signal_inputs={s1_sig.signal_id: s1_in},
            desired_state=CorrelationWindowState.COLLECTING,
            processing_time=_utc("2026-11-27T00:01:05Z"),
            tenant_id=TENANT_A,
            session_factory=obs_v1_env.runtime_session_factory,
        )
        incident = p1.aggregate
        expected_topo = _expected_canonical_topology_ref()
        policy = _pinned_blast_radius_policy()
        as_of = _utc("2026-11-27T00:01:05Z")

        # OBS-FIX-09A: observe_build_phase5_handoff + validate_phase5_handoff
        col_9a = CorrelationObservabilityCollector(sync_sink=None)
        try:
            h9a = observe_build_phase5_handoff(
                incident=incident,
                snapshot=neo4j_snapshot,
                expected_topology=expected_topo,
                policy=policy,
                as_of=as_of,
                observability=col_9a,
            )
            raw_9a = serialize_phase5_handoff(h9a)
            assert (
                validate_phase5_handoff(
                    raw=raw_9a,
                    snapshot=neo4j_snapshot,
                    expected_topology=expected_topo,
                    expected_policy=policy,
                )
                == h9a
            )
            assert _stage_counts(col_9a)["topology_snapshot"]["success_ops"] == 0
            assert _stage_counts(col_9a)["blast_radius"] == {
                "success_ops": 1,
                "failure_ops": 0,
                "failure_records": 0,
            }
            assert col_9a.summary().total_operations_recorded == 1
            obs_v1_env.record_collector_coverage(col_9a)
        finally:
            await col_9a.aclose(timeout_seconds=1.0)

        # OBS-FIX-09B: observe_prepare_phase5_handoff SUCCESS on real Neo4jTopologyProvider
        baseline_h9b = await prepare_phase5_handoff(
            incident=incident,
            provider=neo4j_provider,
            expected_topology=expected_topo,
            policy=policy,
            as_of=as_of,
        )
        provider_dict_before = dict(neo4j_provider.__dict__)
        col_9b = CorrelationObservabilityCollector(
            sync_sink=_RaisingSyncSink(),
            async_sink=_RaisingAsyncSink(),
        )
        try:
            obs_h9b = await observe_prepare_phase5_handoff(
                incident=incident,
                provider=neo4j_provider,
                expected_topology=expected_topo,
                policy=policy,
                as_of=as_of,
                observability=col_9b,
            )
            assert serialize_phase5_handoff(obs_h9b) == serialize_phase5_handoff(
                baseline_h9b
            )
            assert obs_h9b.provenance.source_kind == "neo4j"
            assert dict(neo4j_provider.__dict__) == provider_dict_before
            assert _stage_counts(col_9b)["topology_snapshot"] == {
                "success_ops": 1,
                "failure_ops": 0,
                "failure_records": 0,
            }
            assert _stage_counts(col_9b)["blast_radius"] == {
                "success_ops": 1,
                "failure_ops": 0,
                "failure_records": 0,
            }
            assert col_9b.summary().total_operations_recorded == 2
            ops_9b = col_9b.snapshot_operations()
            assert ops_9b[0].stage is CorrelationStage.TOPOLOGY_SNAPSHOT
            assert ops_9b[0].metrics is not None
            assert ops_9b[0].metrics.node_count == 7
            assert ops_9b[0].metrics.edge_count == 7
            assert ops_9b[1].stage is CorrelationStage.BLAST_RADIUS
            assert ops_9b[1].metrics is not None
            assert ops_9b[1].metrics.reachable_service_count == 5
            assert ops_9b[1].started_at >= ops_9b[0].completed_at
            _assert_records_bounded_and_sanitized(col_9b)
            obs_v1_env.record_collector_coverage(col_9b)
        finally:
            await col_9b.aclose(timeout_seconds=1.0)

        # OBS-FIX-09C: Provider fetch failure on real Neo4j (version mismatch)
        bad_ver_provider = Neo4jTopologyProvider(
            **_neo4j_connection(topology_version="9.9.9-missing")
        )
        col_9c = CorrelationObservabilityCollector(sync_sink=None)
        try:
            with pytest.raises(Phase5HandoffContractError) as exc_9c:
                await observe_prepare_phase5_handoff(
                    incident=incident,
                    provider=bad_ver_provider,
                    expected_topology=expected_topo,
                    policy=policy,
                    as_of=as_of,
                    observability=col_9c,
                )
            assert isinstance(
                exc_9c.value.__cause__,
                (TopologyProviderError, TopologyVersionMismatchError),
            )
            assert _stage_counts(col_9c)["topology_snapshot"] == {
                "success_ops": 0,
                "failure_ops": 1,
                "failure_records": 1,
            }
            assert _stage_counts(col_9c)["blast_radius"] == {
                "success_ops": 0,
                "failure_ops": 0,
                "failure_records": 0,
            }
            assert _category_counts(col_9c) == {"topology_failure": 1}
            _assert_records_bounded_and_sanitized(col_9c)
            obs_v1_env.record_collector_coverage(col_9c)
        finally:
            await bad_ver_provider.close()
            await col_9c.aclose(timeout_seconds=1.0)

        # OBS-FIX-09D (variant 1: BlastRadiusTopologyMismatchError -> topology_failure)
        mismatched_topo = expected_topo.model_copy(
            update={"snapshot_fingerprint": "f" * 64}
        )
        col_9d1 = CorrelationObservabilityCollector(sync_sink=None)
        try:
            with pytest.raises(Phase5HandoffContractError) as exc_9d1:
                await observe_prepare_phase5_handoff(
                    incident=incident,
                    provider=neo4j_provider,
                    expected_topology=mismatched_topo,
                    policy=policy,
                    as_of=as_of,
                    observability=col_9d1,
                )
            assert isinstance(exc_9d1.value.__cause__, BlastRadiusTopologyMismatchError)
            assert _stage_counts(col_9d1)["topology_snapshot"] == {
                "success_ops": 1,
                "failure_ops": 0,
                "failure_records": 0,
            }
            assert _stage_counts(col_9d1)["blast_radius"] == {
                "success_ops": 0,
                "failure_ops": 1,
                "failure_records": 1,
            }
            assert _category_counts(col_9d1) == {"topology_failure": 1}
            _assert_records_bounded_and_sanitized(col_9d1)
            obs_v1_env.record_collector_coverage(col_9d1)
        finally:
            await col_9d1.aclose(timeout_seconds=1.0)

        # OBS-FIX-09D (variant 2: BlastRadiusLimitError -> output_invalid)
        col_9d2 = CorrelationObservabilityCollector(sync_sink=None)
        try:
            with pytest.raises(Phase5HandoffContractError) as exc_9d2:
                await observe_prepare_phase5_handoff(
                    incident=incident,
                    provider=neo4j_provider,
                    expected_topology=expected_topo,
                    policy=policy.model_copy(update={"max_examined_arcs": 1}),
                    as_of=as_of,
                    observability=col_9d2,
                )
            assert isinstance(exc_9d2.value.__cause__, BlastRadiusLimitError)
            assert _stage_counts(col_9d2)["topology_snapshot"] == {
                "success_ops": 1,
                "failure_ops": 0,
                "failure_records": 0,
            }
            assert _stage_counts(col_9d2)["blast_radius"] == {
                "success_ops": 0,
                "failure_ops": 1,
                "failure_records": 1,
            }
            assert _category_counts(col_9d2) == {"output_invalid": 1}
            _assert_records_bounded_and_sanitized(col_9d2)
            obs_v1_env.record_collector_coverage(col_9d2)
        finally:
            await col_9d2.aclose(timeout_seconds=1.0)

        # OBS-FIX-09E: Pre-fetch validation failure (naive as_of -> provider never dispatched)
        col_9e = CorrelationObservabilityCollector(sync_sink=None)
        try:
            with pytest.raises(Phase5HandoffContractError):
                await observe_prepare_phase5_handoff(
                    incident=incident,
                    provider=neo4j_provider,
                    expected_topology=expected_topo,
                    policy=policy,
                    as_of=datetime(2026, 11, 27, 0, 1, 5),  # naive -> pre-fetch reject
                    observability=col_9e,
                )
            assert _stage_counts(col_9e)["topology_snapshot"] == {
                "success_ops": 0,
                "failure_ops": 0,
                "failure_records": 0,
            }
            assert _stage_counts(col_9e)["blast_radius"] == {
                "success_ops": 0,
                "failure_ops": 1,
                "failure_records": 1,
            }
            assert _category_counts(col_9e) == {"output_invalid": 1}
            _assert_records_bounded_and_sanitized(col_9e)
            obs_v1_env.record_collector_coverage(col_9e)
        finally:
            await col_9e.aclose(timeout_seconds=1.0)

        obs_v1_env.evidence["fixtures"]["obs_fix_09_neo4j_handoff"] = {
            "obs_fix_09a": True,
            "obs_fix_09b_neo4j_single_fetch": True,
            "obs_fix_09c_fetch_failure": True,
            "obs_fix_09d_topology_mismatch_and_limit": True,
            "obs_fix_09e_prefetch_reject": True,
        }
    finally:
        await neo4j_provider.close()
        await admin_conn.close()


# ============================================================================
# TEST 5: LIVE ISOLATED EVALUATION WORKER & ARTIFACTS (OBS-FIX-10A .. 10C)
# ============================================================================


async def test_obs_v1_05_live_isolated_evaluation_worker_and_artifacts(
    obs_v1_env: _ObsV1LiveEnv,
    tmp_path: Path,
) -> None:
    """Verify OBS-FIX-10A/B/C across disabled, healthy, and raising-sink evaluation runs."""
    cfg_path = REPO_ROOT / "research/configs/phase4_correlation_evaluation.json"
    cfg_raw = cfg_path.read_bytes()
    config = evaluation_mod.deserialize_evaluation(
        evaluation_mod.EvaluationConfig, cfg_raw
    )
    runtime_raw = (
        REPO_ROOT / "research/datasets/phase4_correlation_evaluation/runtime.json"
    ).read_bytes()
    runtime = evaluation_mod.deserialize_evaluation(
        evaluation_mod.RuntimeInputs, runtime_raw
    )
    plans = evaluation_mod.plan_evaluation(cfg_raw, runtime)
    case0 = runtime.cases[0]
    plan0 = next(p for p in plans if p.case_id == case0.case_id and p.warmup)
    policy0 = config.policies[0]
    topo0 = next(t for t in config.topologies if t.name == case0.topology_key)
    if all(
        (WORKSPACE_ROOT / src.path).is_file()
        and _sha256_hex((WORKSPACE_ROOT / src.path).read_bytes()) == src.sha256
        for src in config.source_identities
    ):
        eval_root = WORKSPACE_ROOT
        sources = config.source_identities
    else:
        repo_sources = []
        for src in config.source_identities:
            if not src.path.startswith("aegisops/"):
                continue
            rel = src.path.removeprefix("aegisops/")
            raw = (REPO_ROOT / rel).read_bytes()
            repo_sources.append(
                evaluation_mod.PortableIdentity(
                    path=rel, bytes=len(raw), sha256=_sha256_hex(raw)
                )
            )
        eval_root = REPO_ROOT
        sources = tuple(repo_sources)
    env_snap = evaluation_mod.runtime_environment()
    script = str(REPO_ROOT / "scripts/run_phase4_correlation_evaluation.py")
    case_raw = evaluation_mod.serialize_evaluation(case0)

    # OBS-FIX-10A: Disabled vs Healthy vs Raising sinks on real isolated worker
    base_run, _, base_err, _ = evaluation_mod.capture_runtime_attempt(
        plan0,
        case_raw,
        policy0,
        topo0,
        sources,
        str(eval_root),
        script,
        env_snap,
    )
    assert base_run.terminal_status == "SUCCESS"
    assert base_err.splitlines() in (
        [],
        [b"Importing plotly failed. Interactive plots will not work."],
    )
    base_sem_sha = evaluation_mod.compute_evaluation_run_semantic_sha256(base_run)

    col_10a = CorrelationObservabilityCollector(sync_sink=None)
    col_10a_fail_sink = CorrelationObservabilityCollector(
        sync_sink=_RaisingSyncSink(),
        async_sink=_RaisingAsyncSink(),
    )
    try:
        obs_run, obs_out, obs_err, _ = evaluation_mod.capture_runtime_attempt(
            plan0,
            case_raw,
            policy0,
            topo0,
            sources,
            str(eval_root),
            script,
            env_snap,
            observability=col_10a,
            code_revision=PINNED_CODE_REVISION,
        )
        fail_sink_run, _, _, _ = evaluation_mod.capture_runtime_attempt(
            plan0,
            case_raw,
            policy0,
            topo0,
            sources,
            str(eval_root),
            script,
            env_snap,
            observability=col_10a_fail_sink,
            code_revision=PINNED_CODE_REVISION,
        )
        assert obs_run.terminal_status == "SUCCESS"
        assert fail_sink_run.terminal_status == "SUCCESS"
        assert (
            evaluation_mod.compute_evaluation_run_semantic_sha256(obs_run)
            == base_sem_sha
        )
        assert (
            evaluation_mod.compute_evaluation_run_semantic_sha256(fail_sink_run)
            == base_sem_sha
        )
        assert obs_err.splitlines() in (
            [],
            [b"Importing plotly failed. Interactive plots will not work."],
        )
        frames = [json.loads(line) for line in obs_out.splitlines()]
        assert frames and all(
            f["kind"] in {"stage", "delivery", "decision", "enrichment", "result"}
            for f in frames
        )
        assert _stage_counts(col_10a) == {
            "topology_snapshot": {
                "success_ops": 0,
                "failure_ops": 0,
                "failure_records": 0,
            },
            "anomaly_intake": {
                "success_ops": 0,
                "failure_ops": 0,
                "failure_records": 0,
            },
            "candidate_scoring": {
                "success_ops": 0,
                "failure_ops": 0,
                "failure_records": 0,
            },
            "grouping": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
            "persistence": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
            "blast_radius": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
            "publication": {"success_ops": 0, "failure_ops": 0, "failure_records": 0},
            "evaluation": {"success_ops": 1, "failure_ops": 0, "failure_records": 0},
        }
        assert _stage_counts(col_10a_fail_sink)["evaluation"] == {
            "success_ops": 1,
            "failure_ops": 0,
            "failure_records": 0,
        }
        _assert_records_bounded_and_sanitized(col_10a)
        obs_v1_env.record_collector_coverage(col_10a)
    finally:
        await col_10a.aclose(timeout_seconds=1.0)
        await col_10a_fail_sink.aclose(timeout_seconds=1.0)

    # OBS-FIX-10B: CAPACITY_REJECTED -> evaluation:0/1 + evaluation_failure:1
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
            "case_id": plan0.case_id,
            "topology_key": topo0.name,
            "units": over_units,
            "deliveries": over_deliveries,
            "decisions": [
                {
                    "decision": plan0.decision_ids[0],
                    "arrival_cutoff_seconds": 100,
                    "watermark_offset_seconds": 100,
                }
            ],
        }
    ).encode("utf-8")
    cap_base, _, _, _ = evaluation_mod.capture_runtime_attempt(
        plan0,
        over_case_raw,
        policy0,
        topo0,
        sources,
        str(eval_root),
        script,
        env_snap,
    )
    col_10b = CorrelationObservabilityCollector(sync_sink=None)
    try:
        cap_obs, _, _, _ = evaluation_mod.capture_runtime_attempt(
            plan0,
            over_case_raw,
            policy0,
            topo0,
            sources,
            str(eval_root),
            script,
            env_snap,
            observability=col_10b,
            code_revision=PINNED_CODE_REVISION,
        )
        assert cap_obs.terminal_status == "CAPACITY_REJECTED"
        assert evaluation_mod.compute_evaluation_run_semantic_sha256(
            cap_obs
        ) == evaluation_mod.compute_evaluation_run_semantic_sha256(cap_base)
        assert _stage_counts(col_10b)["evaluation"] == {
            "success_ops": 0,
            "failure_ops": 1,
            "failure_records": 1,
        }
        assert _category_counts(col_10b) == {"evaluation_failure": 1}
        _assert_records_bounded_and_sanitized(col_10b)
        obs_v1_env.record_collector_coverage(col_10b)
    finally:
        await col_10b.aclose(timeout_seconds=1.0)

    # OBS-FIX-10C: render_artifacts + publish_artifacts (2 ops, 0 nested duplicates)
    helpers = runpy.run_path(
        str(REPO_ROOT / "backend/tests/test_correlation_evaluation_metrics.py")
    )
    dev_cfg, dev_rt, dev_tr, dev_topo, dev_raw = helpers[
        "development_raw"
    ].__wrapped__()
    dev_cfg_sha = _sha256_hex(dev_cfg)
    dev_raw_sha = _sha256_hex(dev_raw)
    base_bundle = evaluation_artifacts_mod.render_artifacts(
        dev_cfg,
        dev_rt,
        dev_tr,
        dev_topo,
        dev_raw,
        expected_config_sha256=dev_cfg_sha,
        expected_raw_sha256=dev_raw_sha,
    )
    base_dir = tmp_path / "base_pub"
    base_receipt = tmp_path / "base_receipt.json"
    obs_dir = tmp_path / "obs_pub"
    obs_receipt = tmp_path / "obs_receipt.json"
    if os.name == "nt":
        evaluation_artifacts_mod.publish_artifacts(
            base_bundle,
            base_dir,
            base_receipt,
            expected_config_sha256=dev_cfg_sha,
            expected_raw_sha256=dev_raw_sha,
        )

    col_10c = CorrelationObservabilityCollector(
        sync_sink=_RaisingSyncSink(),
        async_sink=_RaisingAsyncSink(),
    )
    try:
        obs_bundle = evaluation_artifacts_mod.render_artifacts(
            dev_cfg,
            dev_rt,
            dev_tr,
            dev_topo,
            dev_raw,
            expected_config_sha256=dev_cfg_sha,
            expected_raw_sha256=dev_raw_sha,
            observability=col_10c,
            code_revision=PINNED_CODE_REVISION,
        )
        # Rendering and complete artifact-byte verification are portable.
        assert obs_bundle == base_bundle and len(obs_bundle) == 10
        if os.name == "nt":
            evaluation_artifacts_mod.publish_artifacts(
                obs_bundle,
                obs_dir,
                obs_receipt,
                expected_config_sha256=dev_cfg_sha,
                expected_raw_sha256=dev_raw_sha,
                observability=col_10c,
                code_revision=PINNED_CODE_REVISION,
            )
            assert _stage_counts(col_10c)["evaluation"] == {
                "success_ops": 2,
                "failure_ops": 0,
                "failure_records": 0,
            }
            assert col_10c.summary().total_operations_recorded == 2
            assert col_10c.summary().total_failures_recorded == 0
            # Every published artifact file is byte-identical to observability=None
            base_files = sorted(
                p.relative_to(base_dir).as_posix()
                for p in base_dir.rglob("*")
                if p.is_file()
            )
            obs_files = sorted(
                p.relative_to(obs_dir).as_posix()
                for p in obs_dir.rglob("*")
                if p.is_file()
            )
            assert obs_files == base_files and len(obs_files) == 10
            for fname in base_files:
                assert (obs_dir / fname).read_bytes() == (base_dir / fname).read_bytes()
            publication_outcome = "PUBLISHED_NATIVE_WINDOWS"
        else:
            # The native atomic-publication guard is part of the contract, not
            # a skipped test. Linux must reject before any filesystem write and
            # preserve the exact error under failing evidence sinks.
            before_entries = sorted(p.name for p in tmp_path.iterdir())
            with pytest.raises(
                evaluation_mod.EvaluationContractError,
                match="Publication requires native Windows",
            ) as baseline_error:
                evaluation_artifacts_mod.publish_artifacts(
                    base_bundle,
                    base_dir,
                    base_receipt,
                    expected_config_sha256=dev_cfg_sha,
                    expected_raw_sha256=dev_raw_sha,
                )
            with pytest.raises(
                evaluation_mod.EvaluationContractError
            ) as observed_error:
                evaluation_artifacts_mod.publish_artifacts(
                    obs_bundle,
                    obs_dir,
                    obs_receipt,
                    expected_config_sha256=dev_cfg_sha,
                    expected_raw_sha256=dev_raw_sha,
                    observability=col_10c,
                    code_revision=PINNED_CODE_REVISION,
                )
            assert observed_error.type is baseline_error.type
            assert str(observed_error.value) == str(baseline_error.value)
            assert not any(
                p.exists() for p in (base_dir, base_receipt, obs_dir, obs_receipt)
            )
            assert sorted(p.name for p in tmp_path.iterdir()) == before_entries
            assert _stage_counts(col_10c)["evaluation"] == {
                "success_ops": 1,
                "failure_ops": 1,
                "failure_records": 1,
            }
            (failure,) = col_10c.snapshot_failures()
            assert failure.category is CorrelationFailureCategory.EVALUATION_FAILURE
            assert failure.failure_type == "EvaluationContractError"
            assert (
                col_10c.snapshot_operations()[1].context.execution_mode
                is ExecutionMode.EVALUATION_PUBLICATION
            )
            publication_outcome = "REJECTED_UNSUPPORTED_PLATFORM_BEFORE_WRITE"
        _assert_records_bounded_and_sanitized(col_10c)
        obs_v1_env.record_collector_coverage(col_10c)
    finally:
        await col_10c.aclose(timeout_seconds=1.0)

    # Also verify direct calculate_comparison matches disabled baseline
    col_cmp = CorrelationObservabilityCollector(sync_sink=None)
    try:
        cmp_base = evaluation_metrics_mod.calculate_comparison(
            dev_cfg,
            dev_rt,
            dev_tr,
            dev_topo,
            dev_raw,
            expected_config_sha256=dev_cfg_sha,
            expected_raw_sha256=dev_raw_sha,
        )
        cmp_obs = evaluation_metrics_mod.calculate_comparison(
            dev_cfg,
            dev_rt,
            dev_tr,
            dev_topo,
            dev_raw,
            expected_config_sha256=dev_cfg_sha,
            expected_raw_sha256=dev_raw_sha,
            observability=col_cmp,
            code_revision=PINNED_CODE_REVISION,
        )
        assert cmp_obs == cmp_base
        assert _stage_counts(col_cmp)["evaluation"]["success_ops"] == 1
    finally:
        await col_cmp.aclose(timeout_seconds=1.0)

    obs_v1_env.evidence["fixtures"]["obs_fix_10_evaluation"] = {
        "obs_fix_10a_semantic_sha256": base_sem_sha,
        "obs_fix_10a_worker_silent": True,
        "obs_fix_10b_capacity_rejected_evaluation_failure": True,
        "obs_fix_10c_render_10_artifacts_identical": obs_bundle == base_bundle
        and len(obs_bundle) == 10,
        "obs_fix_10c_render_publish_10_artifacts_identical": publication_outcome
        == "PUBLISHED_NATIVE_WINDOWS"
        and obs_bundle == base_bundle,
        "obs_fix_10c_publication_outcome": publication_outcome,
    }


# ============================================================================
# TEST 6: FAILURE-PATH CLEANUP & FULL 8-STAGE / 10-CATEGORY RECONCILIATION
# ============================================================================


async def test_obs_v1_06_failure_path_cleanup_and_full_coverage_reconciliation(
    obs_v1_env: _ObsV1LiveEnv,
) -> None:
    """Prove failure-path cleanup across PG/Kafka/Neo4j and reconcile all 8 stages & 10 categories."""
    probe_tok = secrets.token_hex(4)
    probe_db = f"v1_obs_failclean_{probe_tok}"
    probe_role = f"v1_obs_failrole_{probe_tok}"
    probe_gid = f"aegisops-v1-obs-failclean-{probe_tok}"
    probe_topo_id = str(uuid5(NAMESPACE_DNS, f"aegisops.v1.obs.failclean.{probe_tok}"))
    probe_svc_id = str(
        uuid5(NAMESPACE_DNS, f"aegisops.v1.obs.failclean.svc.{probe_tok}")
    )

    maint_conn = await asyncpg.connect(obs_v1_env.admin_dsn)
    neo_cfg = _neo4j_connection()
    neo_driver = AsyncGraphDatabase.driver(
        neo_cfg["uri"], auth=(neo_cfg["username"], neo_cfg["password"])
    )
    caught_injected = False
    try:
        try:
            await maint_conn.execute(f'CREATE DATABASE "{probe_db}"')
            await maint_conn.execute(
                f"CREATE ROLE \"{probe_role}\" LOGIN PASSWORD 'probe_pw_{probe_tok}' "
                "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE"
            )
            _, _, anom_end = await _fetch_topic_offsets(
                obs_v1_env.kafka_bootstrap, KafkaTopic.ANOMALIES.value
            )
            await _preposition_consumer_group(
                obs_v1_env.kafka_bootstrap,
                group_id=probe_gid,
                topic=KafkaTopic.ANOMALIES.value,
                offsets_by_partition=anom_end,
            )
            async with neo_driver.session(database=neo_cfg["database"]) as session:
                await (
                    await session.run(
                        "CREATE (:Service {service_id: $sid, name: 'v1-obs-failclean-svc', "
                        "service_type: 'api', topology_id: $tid, topology_version: '0.0.1-fail'})",
                        {"sid": probe_svc_id, "tid": probe_topo_id},
                    )
                ).consume()

            raise RuntimeError("INJECTED_FAULT_OBS_V1_FAILURE_CLEANUP_PROBE")
        except RuntimeError as exc:
            assert str(exc) == "INJECTED_FAULT_OBS_V1_FAILURE_CLEANUP_PROBE"
            caught_injected = True
        finally:
            await _delete_consumer_groups_best_effort(
                obs_v1_env.kafka_bootstrap, [probe_gid]
            )
            async with neo_driver.session(database=neo_cfg["database"]) as session:
                await (
                    await session.run(
                        "MATCH (s:Service) WHERE s.topology_id = $tid DETACH DELETE s",
                        {"tid": probe_topo_id},
                    )
                ).consume()
            await maint_conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = $1 AND pid <> pg_backend_pid()",
                probe_db,
            )
            await maint_conn.execute(f'DROP DATABASE IF EXISTS "{probe_db}"')
            await maint_conn.execute(f'DROP ROLE IF EXISTS "{probe_role}"')

        assert caught_injected is True
        assert (
            int(
                await maint_conn.fetchval(
                    "SELECT count(*) FROM pg_database WHERE datname = $1", probe_db
                )
            )
            == 0
        )
        assert (
            int(
                await maint_conn.fetchval(
                    "SELECT count(*) FROM pg_roles WHERE rolname = $1", probe_role
                )
            )
            == 0
        )
        admin = AIOKafkaAdminClient(bootstrap_servers=obs_v1_env.kafka_bootstrap)
        await admin.start()
        try:
            groups = {str(g[0]) for g in await admin.list_consumer_groups()}
        finally:
            await admin.close()
        assert probe_gid not in groups

        async with neo_driver.session(database=neo_cfg["database"]) as session:
            rem_rec = await (
                await session.run(
                    "MATCH (s:Service) WHERE s.topology_id = $tid RETURN count(s) AS c",
                    {"tid": probe_topo_id},
                )
            ).single()
            assert rem_rec is not None and int(rem_rec["c"]) == 0
            canon_rec = await (
                await session.run(
                    "MATCH (s:Service) WHERE s.topology_id = $tid RETURN count(s) AS c",
                    {"tid": PINNED_TOPOLOGY_ID},
                )
            ).single()
            assert canon_rec is not None and int(canon_rec["c"]) == 7

        # Reconcile that ALL 8 stages and ALL 10 failure categories were exercised live
        all_stages = {s.value for s in CorrelationStage}
        all_categories = {c.value for c in CorrelationFailureCategory}
        assert (
            obs_v1_env.observed_stages == all_stages
        ), f"Missing stages: {all_stages - obs_v1_env.observed_stages}"
        assert (
            obs_v1_env.observed_categories == all_categories
        ), f"Missing categories: {all_categories - obs_v1_env.observed_categories}"

        obs_v1_env.evidence["fixtures"]["failure_cleanup_and_coverage"] = {
            "remaining_pg_db": 0,
            "remaining_pg_role": 0,
            "remaining_kafka_group": False,
            "remaining_neo4j_nodes": 0,
            "canonical_neo4j_nodes_preserved": 7,
            "all_8_stages_exercised": True,
            "all_10_failure_categories_exercised": True,
        }
    finally:
        await neo_driver.close()
        await maint_conn.close()
