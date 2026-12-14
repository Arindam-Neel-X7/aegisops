"""Task 5.11-I1 — Controlled real-infrastructure integration suite.

Exercises the unmodified Task 5.11 production runtime (`ControlledRCARuntime`,
`IsolatedDeliveryWorker`, `_SQLDeliveryExecutor`, `KafkaBroker`,
`SqlAlchemyRuntimeCheckpointRepository`, `compute_analysis`, `RCAReadService`,
and detached Phase 6 handoff) against all four real infrastructure layers:

1. Isolated Apache Kafka 3.7.0 KRaft broker retaining the exact approved
   ``aegis.incidents`` topic and Phase 4 wire contract (shared Compose Kafka is
   never mutated and is verified unchanged before and after).
2. Disposable PostgreSQL 16 database migrated to Alembic head ``20261210_0005``
   with three distinct ``NOSUPERUSER NOBYPASSRLS`` roles (Phase 4 seed role,
   least-privilege RCA write runtime role, and SELECT-only 6-table RCA read
   role).
3. Live Neo4j 5.26.30 with a run-owned disposable topology namespace cloned
   from the canonical service graph (shared canonical topology is verified
   byte-identical before and after).
4. Live VictoriaMetrics v1.99.0 and live OpenSearch 2.13.0 seeded with unique
   run-owned operational telemetry (metrics, logs, deployment changes, plus
   scoped-out distractors and forbidden truth-boundary markers).

Fixture-substitute controls (e.g., intentionally unreachable provider endpoints
during completed-replay and fresh-process checkpoint-recovery isolation checks)
are explicitly tagged and separated from live-provider evidence.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import AsyncGenerator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import sysconfig
import tempfile
import time
from typing import Any
from uuid import NAMESPACE_DNS, UUID, uuid4, uuid5

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer
from aiokafka.admin import AIOKafkaAdminClient, NewTopic
from aiokafka.protocol.admin import DeleteGroupsRequest
from aiokafka.structs import TopicPartition
import asyncpg
import httpx
from neo4j import AsyncGraphDatabase
import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.anomaly.lineage import build_anomaly_reproducibility_lineage
from app.anomaly.models import AnomalyEvidence, AnomalySignal, CalibrationMetadata
from app.core.config import settings
from app.correlation.blast_radius import BlastRadiusPolicy
from app.correlation.config import (
    CorrelationConfig,
    compute_correlation_config_fingerprint,
)
from app.correlation.consumer import AnomalyCorrelationInput
from app.correlation.dispatch_service import (
    DispatchConfig,
    DispatchOutcomeStatus,
    DispatchStagingContext,
    IncidentDispatchService,
)
from app.correlation.grouping import group_candidate_signals
from app.correlation.handoff import build_phase5_handoff
from app.correlation.models import (
    CorrelationWindowState,
    IncidentAggregate,
    IncidentSignalReference,
    IncidentStatus,
    TopologySnapshotReference,
)
from app.correlation.persistence_service import persist_incident_atomic
from app.correlation.publication import (
    DEFAULT_PUBLICATION_PRODUCER_VERSION,
    INCIDENT_PUBLICATION_TOPIC,
    build_incident_publication_from_handoff,
    validate_incident_publication,
)
from app.correlation.publisher import IncidentPublisher
from app.correlation.scoring import score_candidate_pair
from app.correlation.topology import (
    TopologySnapshot,
    TopologyVersion,
    serialize_topology_snapshot,
)
from app.correlation.topology_canonical import CanonicalTopologyProvider
from app.correlation.topology_neo4j import Neo4jTopologyProvider
from app.models.rca_runtime import RCARuntimeCheckpointRecord
from app.rca.config import (
    RCAPolicyConfig,
    build_baseline_rca_policy,
    compute_policy_fingerprint,
)
from app.rca.engine import compute_analysis
from app.rca.handoff import (
    LIMITATION_CONFIDENCE_UNCALIBRATED,
    LIMITATION_ZERO_EXECUTION_AUTHORITY,
    _FORBIDDEN_AUTHORITY_KEYS,
    serialize_phase6_handoff,
    validate_phase6_handoff,
)
from app.rca.identity import derive_request_id
from app.rca.models import (
    AnalysisStatus,
    DeliveryRequestIdentity,
    ExecutionPins,
    RCAAnalysis,
    RCAInputReference,
    TopologyReference,
)
from app.rca.persistence_contracts import CallerScopeBinding
from app.rca.read_contracts import (
    CurrentIncidentRCAQuery,
    ExactRevisionRCAQuery,
    HistoricalAnalysisQuery,
    IncidentRCAHistoryQuery,
    Phase6HandoffExportQuery,
    Phase6HandoffValidationPins,
    ReadAuthorizationContext,
    ReadCapability,
    ReadPrincipalKind,
    ReadTrustMechanism,
    ReadSelectionMode,
    project_persisted_analysis_to_read_view,
    serialize_read_contract,
)
from app.rca.read_repository import SqlAlchemyRCAReadRepository
from app.rca.read_service import RCAReadService
from app.rca.repository import SqlAlchemyRCARepository
from app.rca.runtime import ControlledRCARuntime, measure_source_bundle
from app.rca.runtime_checkpoint import SqlAlchemyRuntimeCheckpointRepository
from app.rca.runtime_contracts import (
    ControlledRCAInvocation,
    DeliveryOutcome,
    RuntimeCheckpointPins,
    RuntimeCoordinate,
    RuntimeDeliveryPin,
    RuntimeLimits,
    RuntimeReason,
    RuntimeWireRecord,
    TrustedRuntimeAuthority,
    compute_runtime_wire_identity,
    serialize_runtime_contract,
)
from app.rca.serialization import (
    deserialize_rca_contract,
    serialize_rca_contract,
)
from app.simulator.topology.canonical import (
    CANONICAL_TOPOLOGY_VERSION,
    canonical_topology_id,
)
from app.telemetry.persistence.metrics import (
    VictoriaMetricsPersistenceAdapter,
    check_victoriametrics_health,
)
from app.telemetry.persistence.search import (
    CONCRETE_INDEX_V1,
    EVIDENCE_ALIAS,
    OpenSearchPersistenceAdapter,
    check_opensearch_health,
)
from app.telemetry.schemas import EventSeverity, EventType, TelemetryEvent
from app.telemetry.transport.consumer import TelemetryEnvelope
from app.telemetry.transport.producer import KafkaTelemetryProducer
from app.telemetry.transport.serialization import TelemetryExecutionContext
from tests.test_correlation_publication import (
    PINNED_BLAST_RADIUS_POLICY,
    PINNED_CORRELATION_CONFIG,
)
from tests.test_rca_persistence_schema_integration import (
    FOUNDATION_TABLES,
    PHASE4_TABLES,
    PLAN_ID,
    _replace_db_in_dsn,
    _resolve_admin_dsn,
    _run_alembic,
    grant_phase4_sentinel_privileges,
    grant_rca_runtime_privileges,
)
from tests.test_rca_read_integration import grant_rca_readonly_privileges

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(scope="module")]

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
EXPECTED_ALEMBIC_HEAD = "20261210_0005"
KAFKA_IMAGE = "apache/kafka:3.7.0"
ENVIRONMENT_NAME = "production"
OPERATOR_ID = "i1-controlled-operator"
ALGORITHM_VERSION = "rca-baseline/1.0"
CODE_REVISION = "30bb73513fc36db96b0a95347e2aaaa47115ec22"

_SHARED_PG_PROTECTED_DBS = frozenset({"aegisops", "postgres", "template0", "template1"})


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False, default=str
    ).encode("utf-8")


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _write_evidence(label: str, payload: Any) -> None:
    root = os.environ.get("AEGISOPS_I1_CAPTURE_DIR")
    if not root:
        return
    target = Path(root) / f"{label}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )


def _write_raw_stream(subdir: str, filename: str, data: bytes) -> dict[str, Any]:
    root = os.environ.get("AEGISOPS_I1_CAPTURE_DIR")
    meta: dict[str, Any] = {
        "bytes": len(data),
        "sha256": _sha256_bytes(data),
        "path": None,
    }
    if root:
        target = Path(root) / subdir / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        meta["path"] = str(target)
    return meta


def _clean_kraft_cluster_id() -> str:
    while True:
        candidate = base64.urlsafe_b64encode(uuid4().bytes).decode("ascii").rstrip("=")
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{21}", candidate):
            return candidate


def _allocate_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _neo4j_params() -> dict[str, str]:
    return {
        "uri": os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
        "user": os.environ.get("NEO4J_USER", "neo4j"),
        "password": os.environ.get(
            "NEO4J_PASSWORD", "change-this-development-password"
        ),
        "database": os.environ.get("NEO4J_DATABASE", "neo4j"),
    }


def _vm_url() -> str:
    return os.environ.get("VICTORIAMETRICS_URL", settings.VICTORIAMETRICS_URL).rstrip(
        "/"
    )


def _os_config() -> tuple[str, str | None, str | None, httpx.BasicAuth | None]:
    os_url = os.environ.get("OPENSEARCH_URL", settings.OPENSEARCH_URL).rstrip("/")
    os_user = os.environ.get("OPENSEARCH_USER", settings.OPENSEARCH_USER or "") or None
    os_pass = (
        os.environ.get("OPENSEARCH_PASSWORD", settings.OPENSEARCH_PASSWORD or "")
        or None
    )
    auth = httpx.BasicAuth(os_user, os_pass) if os_user and os_pass else None
    return os_url, os_user, os_pass, auth


def _shared_kafka_bootstrap() -> str:
    return os.environ.get("KAFKA_BOOTSTRAP_SERVERS", settings.KAFKA_BOOTSTRAP_SERVERS)


def _pinned_correlation_config() -> CorrelationConfig:
    return CorrelationConfig.model_validate_json(json.dumps(PINNED_CORRELATION_CONFIG))


def _pinned_blast_policy() -> BlastRadiusPolicy:
    return BlastRadiusPolicy.model_validate_json(json.dumps(PINNED_BLAST_RADIUS_POLICY))


def _pinned_rca_policy() -> RCAPolicyConfig:
    return build_baseline_rca_policy()


def _make_read_auth(
    *,
    tenant_id: UUID,
    environment: str = ENVIRONMENT_NAME,
    principal_id: str = OPERATOR_ID,
) -> ReadAuthorizationContext:
    return ReadAuthorizationContext(
        principal_id=principal_id,
        principal_kind=ReadPrincipalKind.OPERATOR_CONTROLLED,
        trusted_tenant_id=tenant_id,
        trusted_environment=environment,
        allowed_capabilities=tuple(
            sorted(
                (
                    ReadCapability.RCA_READ_CURRENT,
                    ReadCapability.RCA_READ_HISTORY,
                    ReadCapability.RCA_READ_EVIDENCE,
                    ReadCapability.RCA_EXPORT_PHASE6_HANDOFF,
                ),
                key=lambda c: c.value,
            )
        ),
        authorization_ref="task-5.11-i1-live",
        authorized=True,
        source_trust_mechanism=ReadTrustMechanism.OPERATOR_VALIDATED_RUNTIME,
    )


async def _snapshot_pg_tables(
    conn: asyncpg.Connection, tables: Sequence[str]
) -> dict[str, dict[str, Any]]:
    snapshot: dict[str, dict[str, Any]] = {}
    for table in tables:
        rows = await conn.fetch(f'SELECT * FROM public."{table}"')
        canonical_rows = sorted(repr(dict(r)) for r in rows)
        snapshot[table] = {
            "row_count": len(rows),
            "sha256": _sha256_bytes("\n".join(canonical_rows).encode("utf-8")),
        }
    return snapshot


async def _snapshot_shared_kafka(bootstrap: str) -> dict[str, Any]:
    admin = AIOKafkaAdminClient(bootstrap_servers=bootstrap)
    await admin.start()
    try:
        cluster = await admin.describe_cluster()
        topics = sorted(await admin.list_topics())
        groups = sorted(str(g[0]) for g in await admin.list_consumer_groups())
        incidents_end_offsets: dict[str, int] = {}
        if INCIDENT_PUBLICATION_TOPIC in topics:
            described = await admin.describe_topics([INCIDENT_PUBLICATION_TOPIC])
            parts = sorted(int(p["partition"]) for p in described[0]["partitions"])
            tps = [TopicPartition(INCIDENT_PUBLICATION_TOPIC, p) for p in parts]
            consumer = AIOKafkaConsumer(
                bootstrap_servers=bootstrap, enable_auto_commit=False
            )
            await consumer.start()
            try:
                ends = await consumer.end_offsets(tps)
                incidents_end_offsets = {str(tp.partition): int(ends[tp]) for tp in tps}
            finally:
                await consumer.stop()
        return {
            "bootstrap": bootstrap,
            "cluster_id": cluster.get("cluster_id"),
            "topics": topics,
            "consumer_groups": groups,
            "incidents_end_offsets": incidents_end_offsets,
        }
    finally:
        await admin.close()


async def _snapshot_neo4j_inventory() -> dict[str, Any]:
    cfg = _neo4j_params()
    driver = AsyncGraphDatabase.driver(cfg["uri"], auth=(cfg["user"], cfg["password"]))
    try:
        async with driver.session(database=cfg["database"]) as session:
            comp_res = await session.run(
                "CALL dbms.components() YIELD name, versions RETURN name, versions"
            )
            components = await comp_res.data()
            topo_res = await session.run(
                "MATCH (s:Service) "
                "RETURN s.topology_id AS topology_id, s.topology_version AS topology_version, "
                "count(s) AS node_count "
                "ORDER BY s.topology_id, s.topology_version"
            )
            topologies = await topo_res.data()
    finally:
        await driver.close()

    canonical_provider = Neo4jTopologyProvider(
        uri=cfg["uri"],
        username=cfg["user"],
        password=cfg["password"],
        database=cfg["database"],
        timeout_seconds=10.0,
        topology_id=canonical_topology_id(),
        topology_version=CANONICAL_TOPOLOGY_VERSION,
    )
    try:
        canonical_snap = await canonical_provider.get_snapshot()
        canonical_sha = _sha256_bytes(serialize_topology_snapshot(canonical_snap))
    finally:
        await canonical_provider.close()

    return {
        "components": components,
        "topologies": topologies,
        "canonical_topology_id": str(canonical_topology_id()),
        "canonical_topology_version": CANONICAL_TOPOLOGY_VERSION,
        "canonical_snapshot_sha256": canonical_sha,
    }


async def _snapshot_infrastructure_inventory(
    *,
    admin_dsn: str,
    run_id: UUID,
    window_start: datetime,
    window_end: datetime,
) -> dict[str, Any]:
    conn = await asyncpg.connect(admin_dsn)
    try:
        pg_version = await conn.fetchval("SHOW server_version")
        pg_dbs = [
            str(r["datname"])
            for r in await conn.fetch(
                "SELECT datname FROM pg_database ORDER BY datname"
            )
        ]
        pg_roles = [
            str(r["rolname"])
            for r in await conn.fetch(
                "SELECT rolname FROM pg_roles WHERE rolname NOT LIKE 'pg_%' ORDER BY rolname"
            )
        ]
    finally:
        await conn.close()

    shared_kafka = await _snapshot_shared_kafka(_shared_kafka_bootstrap())
    neo4j_inv = await _snapshot_neo4j_inventory()

    vm_url = _vm_url()
    os_url, os_user, os_pass, auth = _os_config()
    async with httpx.AsyncClient(timeout=10.0, auth=auth) as client:
        vm_ok = await check_victoriametrics_health(base_url=vm_url, client=client)
        assert vm_ok, "Live VictoriaMetrics must be healthy for Task 5.11-I1"
        vm_probe = await client.post(
            f"{vm_url}/api/v1/export",
            data={
                "match[]": f'{{run_id="{run_id}"}}',
                "start": (window_start - timedelta(seconds=60))
                .isoformat()
                .replace("+00:00", "Z"),
                "end": (window_end + timedelta(seconds=60))
                .isoformat()
                .replace("+00:00", "Z"),
            },
        )
        assert vm_probe.status_code == 200
        vm_run_lines = [ln for ln in vm_probe.content.splitlines() if ln.strip()]

        os_ok, _ = await check_opensearch_health(
            base_url=os_url, user=os_user, password=os_pass, client=client
        )
        assert os_ok, "Live OpenSearch must be healthy for Task 5.11-I1"
        os_info = (await client.get(f"{os_url}/")).json()
        persister = OpenSearchPersistenceAdapter(
            base_url=os_url, user=os_user, password=os_pass, client=client
        )
        await persister.bootstrap()
        os_total_resp = await client.post(
            f"{os_url}/{EVIDENCE_ALIAS}/_search",
            json={"size": 0, "track_total_hits": True, "query": {"match_all": {}}},
        )
        assert os_total_resp.status_code == 200
        os_total_hits = int(os_total_resp.json()["hits"]["total"]["value"])
        os_run_resp = await client.post(
            f"{os_url}/{EVIDENCE_ALIAS}/_search",
            json={
                "size": 0,
                "track_total_hits": True,
                "query": {"term": {"run_id": str(run_id)}},
            },
        )
        assert os_run_resp.status_code == 200
        os_run_hits = int(os_run_resp.json()["hits"]["total"]["value"])

    return {
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "postgresql": {
            "server_version": pg_version,
            "databases": pg_dbs,
            "roles": pg_roles,
        },
        "shared_kafka": shared_kafka,
        "neo4j": neo4j_inv,
        "victoriametrics": {
            "healthy": vm_ok,
            "run_id_series_count": len(vm_run_lines),
        },
        "opensearch": {
            "version": os_info.get("version", {}).get("number"),
            "evidence_alias_total_docs": os_total_hits,
            "run_id_doc_count": os_run_hits,
        },
    }


async def _start_isolated_kafka_broker(
    token: str,
) -> tuple[str, str, str | None]:
    """Start an isolated Apache Kafka 3.7.0 KRaft container with a clean cluster ID.

    Retains the exact approved ``aegis.incidents`` topic contract while keeping
    the shared Compose Kafka broker untouched. If ``I1_KAFKA_BOOTSTRAP_SERVERS``
    is explicitly set, connects to that pre-provisioned isolated broker instead.
    """
    override = os.environ.get("I1_KAFKA_BOOTSTRAP_SERVERS")
    if override:
        admin = AIOKafkaAdminClient(bootstrap_servers=override)
        await admin.start()
        try:
            cluster = await admin.describe_cluster()
            cluster_id = str(cluster["cluster_id"])
            topics = set(await admin.list_topics())
            if INCIDENT_PUBLICATION_TOPIC not in topics:
                await admin.create_topics(
                    [
                        NewTopic(
                            name=INCIDENT_PUBLICATION_TOPIC,
                            num_partitions=1,
                            replication_factor=1,
                            topic_configs={"message.timestamp.type": "CreateTime"},
                        )
                    ]
                )
        finally:
            await admin.close()
        return override, cluster_id, None

    port = _allocate_ephemeral_port()
    cluster_id = _clean_kraft_cluster_id()
    container_name = f"aegisops-i1-kafka-{token}"
    bootstrap = f"127.0.0.1:{port}"
    launch_script = (
        "cat <<'EOF' > /tmp/kraft.properties\n"
        "process.roles=broker,controller\n"
        "node.id=1\n"
        "controller.quorum.voters=1@localhost:9093\n"
        "listeners=PLAINTEXT://0.0.0.0:9092,CONTROLLER://0.0.0.0:9093\n"
        "inter.broker.listener.name=PLAINTEXT\n"
        f"advertised.listeners=PLAINTEXT://{bootstrap}\n"
        "controller.listener.names=CONTROLLER\n"
        "listener.security.protocol.map=CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT\n"
        "log.dirs=/tmp/kraft-data\n"
        "offsets.topic.replication.factor=1\n"
        "transaction.state.log.replication.factor=1\n"
        "transaction.state.log.min.isr=1\n"
        "auto.create.topics.enable=false\n"
        "EOF\n"
        f"/opt/kafka/bin/kafka-storage.sh format -t {cluster_id} -c /tmp/kraft.properties\n"
        "exec /opt/kafka/bin/kafka-server-start.sh /tmp/kraft.properties\n"
    )
    proc = subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            container_name,
            "-p",
            f"127.0.0.1:{port}:9092",
            "--entrypoint",
            "/bin/bash",
            KAFKA_IMAGE,
            "-c",
            launch_script,
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Failed to start isolated Kafka container {container_name}: {proc.stderr}"
        )

    deadline = time.monotonic() + 45.0
    last_error: str | None = None
    while time.monotonic() < deadline:
        admin = AIOKafkaAdminClient(bootstrap_servers=bootstrap)
        try:
            await admin.start()
            cluster = await admin.describe_cluster()
            if cluster.get("cluster_id") == cluster_id:
                await admin.create_topics(
                    [
                        NewTopic(
                            name=INCIDENT_PUBLICATION_TOPIC,
                            num_partitions=1,
                            replication_factor=1,
                            topic_configs={"message.timestamp.type": "CreateTime"},
                        )
                    ]
                )
                described = await admin.describe_topics([INCIDENT_PUBLICATION_TOPIC])
                assert len(described) == 1
                assert [int(p["partition"]) for p in described[0]["partitions"]] == [0]
                await admin.close()
                return bootstrap, cluster_id, container_name
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
        finally:
            try:
                await admin.close()
            except Exception:
                pass
        await asyncio.sleep(0.5)

    subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
    raise TimeoutError(
        f"Isolated Kafka broker {container_name} did not become ready: {last_error}"
    )


async def _seed_disposable_neo4j_topology(
    *, topology_id: UUID, topology_version: str
) -> TopologySnapshot:
    canonical = CanonicalTopologyProvider()
    try:
        base_snap = await canonical.get_snapshot()
    finally:
        await canonical.close()

    from app.correlation.topology import DirectedTopologyEdge, TopologyServiceNode

    id_map = {
        node.service_id: uuid5(topology_id, node.name) for node in base_snap.nodes
    }
    cloned_nodes = [
        TopologyServiceNode(
            service_id=id_map[node.service_id],
            name=node.name,
            service_type=node.service_type,
        )
        for node in base_snap.nodes
    ]
    cloned_edges = [
        DirectedTopologyEdge(
            upstream_service_id=id_map[edge.upstream_service_id],
            downstream_service_id=id_map[edge.downstream_service_id],
            dependency_type=edge.dependency_type,
        )
        for edge in base_snap.edges
    ]
    cloned = TopologySnapshot.create(
        version=TopologyVersion(
            topology_id=topology_id,
            topology_version=topology_version,
        ),
        nodes=cloned_nodes,
        edges=cloned_edges,
    )
    cfg = _neo4j_params()
    driver = AsyncGraphDatabase.driver(cfg["uri"], auth=(cfg["user"], cfg["password"]))
    try:
        async with driver.session(database=cfg["database"]) as session:
            for node in cloned.nodes:
                res = await session.run(
                    "CREATE (s:Service {"
                    "  service_id: $service_id,"
                    "  name: $name,"
                    "  service_type: $service_type,"
                    "  topology_id: $topology_id,"
                    "  topology_version: $topology_version"
                    "})",
                    {
                        "service_id": str(node.service_id),
                        "name": node.name,
                        "service_type": node.service_type.value,
                        "topology_id": str(topology_id),
                        "topology_version": topology_version,
                    },
                )
                await res.consume()
            for edge in cloned.edges:
                res = await session.run(
                    "MATCH (u:Service {service_id: $u, topology_id: $tid, topology_version: $tv}), "
                    "      (d:Service {service_id: $d, topology_id: $tid, topology_version: $tv}) "
                    "CREATE (u)-[:DEPENDS_ON {"
                    "  dependency_type: $dtype,"
                    "  topology_id: $tid,"
                    "  topology_version: $tv"
                    "}]->(d)",
                    {
                        "u": str(edge.upstream_service_id),
                        "d": str(edge.downstream_service_id),
                        "dtype": edge.dependency_type.value,
                        "tid": str(topology_id),
                        "tv": topology_version,
                    },
                )
                await res.consume()
    finally:
        await driver.close()

    # Verify live readback parity through Neo4jTopologyProvider.
    provider = Neo4jTopologyProvider(
        uri=cfg["uri"],
        username=cfg["user"],
        password=cfg["password"],
        database=cfg["database"],
        timeout_seconds=10.0,
        topology_id=topology_id,
        topology_version=topology_version,
    )
    try:
        live_snap = await provider.get_snapshot()
        assert serialize_topology_snapshot(live_snap) == serialize_topology_snapshot(
            cloned
        )
        return live_snap
    finally:
        await provider.close()


async def _seed_live_telemetry(
    *,
    run_id: UUID,
    tenant_id: UUID,
    foreign_tenant_id: UUID,
    started_at: datetime,
    last_seen_at: datetime,
) -> dict[str, Any]:
    """Seed run-owned metrics into VictoriaMetrics and logs/changes into OpenSearch.

    Includes out-of-scope upstream (`api-gateway`), foreign-tenant, out-of-window,
    secret-bearing, and forbidden `fault_injected` records to prove live
    server-side scoping, redaction, and truth-boundary enforcement.
    """
    vm_url = _vm_url()
    os_url, os_user, os_pass, auth = _os_config()
    window_start = started_at - timedelta(seconds=300)
    window_end = last_seen_at + timedelta(seconds=60)
    exec_ctx = TelemetryExecutionContext(
        run_id=run_id,
        scenario_id="i1-database-saturation",
        scenario_version="1.0",
        reproducibility_key=f"i1-rep-{run_id.hex[:8]}",
        seed=51101,
    )

    def _metric_env(
        *,
        tenant: UUID,
        service: str,
        metric_name: str,
        value: float,
        ts: datetime,
        extra: dict[str, Any] | None = None,
    ) -> TelemetryEnvelope:
        payload: dict[str, Any] = {"metric_name": metric_name, "value": value}
        if extra:
            payload.update(extra)
        return TelemetryEnvelope(
            event=TelemetryEvent(
                schema_version="1.0",
                event_id=uuid4(),
                event_time=ts,
                tenant_id=tenant,
                environment=ENVIRONMENT_NAME,
                service=service,
                event_type=EventType.METRIC,
                severity=EventSeverity.INFO,
                trace_id=None,
                payload=payload,
            ),
            context=exec_ctx,
            topic="aegis.telemetry.metrics",
            partition=0,
            offset=0,
            kafka_timestamp_ms=int(ts.timestamp() * 1000),
            headers={},
        )

    def _os_env(
        *,
        tenant: UUID,
        service: str,
        event_type: EventType,
        severity: EventSeverity,
        ts: datetime,
        payload: dict[str, Any],
    ) -> TelemetryEnvelope:
        return TelemetryEnvelope(
            event=TelemetryEvent(
                schema_version="1.0",
                event_id=uuid4(),
                event_time=ts,
                tenant_id=tenant,
                environment=ENVIRONMENT_NAME,
                service=service,
                event_type=event_type,
                severity=severity,
                trace_id="trace-i1-live",
                payload=payload,
            ),
            context=exec_ctx,
            topic="aegis.telemetry.logs",
            partition=0,
            offset=0,
            kafka_timestamp_ms=int(ts.timestamp() * 1000),
            headers={},
        )

    vm_envelopes = [
        # Root-cause candidate `database`: crisp single-cause early-onset CPU saturation
        _metric_env(
            tenant=tenant_id,
            service="database",
            metric_name="simulated_cpu_utilization_pct",
            value=96.5,
            ts=started_at - timedelta(seconds=60),
        ),
        _metric_env(
            tenant=tenant_id,
            service="database",
            metric_name="simulated_cpu_utilization_pct",
            value=98.2,
            ts=started_at - timedelta(seconds=30),
        ),
        _metric_env(
            tenant=tenant_id,
            service="database",
            metric_name="simulated_memory_utilization_pct",
            value=22.0,
            ts=started_at - timedelta(seconds=45),
        ),
        _metric_env(
            tenant=tenant_id,
            service="database",
            metric_name="simulated_connection_pool_used",
            value=18.0,
            ts=started_at - timedelta(seconds=45),
        ),
        # Affected primary `order-service`: later-onset latency & error symptoms
        _metric_env(
            tenant=tenant_id,
            service="order-service",
            metric_name="simulated_effective_latency_ms",
            value=340.0,
            ts=started_at + timedelta(seconds=5),
        ),
        _metric_env(
            tenant=tenant_id,
            service="order-service",
            metric_name="simulated_error_rate",
            value=0.32,
            ts=started_at + timedelta(seconds=10),
        ),
        _metric_env(
            tenant=tenant_id,
            service="order-service",
            metric_name="http_requests_total",
            value=1.0,
            ts=started_at + timedelta(seconds=12, milliseconds=250),
            extra={"status_code": 500, "outcome": "error"},
        ),
        # Healthy sibling services to keep ranking unambiguous
        _metric_env(
            tenant=tenant_id,
            service="payment-service",
            metric_name="simulated_cpu_utilization_pct",
            value=14.0,
            ts=started_at + timedelta(seconds=5),
        ),
        _metric_env(
            tenant=tenant_id,
            service="inventory-service",
            metric_name="simulated_cpu_utilization_pct",
            value=16.0,
            ts=started_at + timedelta(seconds=5),
        ),
        _metric_env(
            tenant=tenant_id,
            service="notification-service",
            metric_name="simulated_cpu_utilization_pct",
            value=12.0,
            ts=started_at + timedelta(seconds=5),
        ),
        # Distractors: foreign tenant, out-of-scope upstream `api-gateway`, pre-window
        _metric_env(
            tenant=foreign_tenant_id,
            service="database",
            metric_name="simulated_cpu_utilization_pct",
            value=99.9,
            ts=started_at - timedelta(seconds=50),
        ),
        _metric_env(
            tenant=tenant_id,
            service="api-gateway",
            metric_name="simulated_cpu_utilization_pct",
            value=99.0,
            ts=started_at - timedelta(seconds=50),
        ),
        _metric_env(
            tenant=tenant_id,
            service="database",
            metric_name="simulated_cpu_utilization_pct",
            value=99.0,
            ts=window_start - timedelta(seconds=5),
        ),
    ]

    os_envelopes = [
        _os_env(
            tenant=tenant_id,
            service="database",
            event_type=EventType.LOG,
            severity=EventSeverity.ERROR,
            ts=started_at - timedelta(seconds=40),
            payload={
                "message": "cpu throttling detected: worker threads exhausted on database host",
            },
        ),
        _os_env(
            tenant=tenant_id,
            service="order-service",
            event_type=EventType.LOG,
            severity=EventSeverity.ERROR,
            ts=started_at + timedelta(seconds=8),
            payload={
                "message": "order checkout timed out waiting on downstream database",
                "status_code": 504,
                "outcome": "error",
            },
        ),
        _os_env(
            tenant=tenant_id,
            service="payment-service",
            event_type=EventType.LOG,
            severity=EventSeverity.ERROR,
            ts=started_at + timedelta(seconds=15),
            payload={"message": "auth failed password=I1ForbiddenSecretToken99"},
        ),
        # Forbidden truth-boundary marker: MUST be excluded before scoring/context
        _os_env(
            tenant=tenant_id,
            service="database",
            event_type=EventType.SYSTEM,
            severity=EventSeverity.WARNING,
            ts=started_at - timedelta(seconds=55),
            payload={
                "marker": "fault_injected",
                "fault_id": "i1-forbidden-fault-marker",
                "fault_type": "cpu",
            },
        ),
        # Foreign-tenant & out-of-scope distractors
        _os_env(
            tenant=foreign_tenant_id,
            service="database",
            event_type=EventType.LOG,
            severity=EventSeverity.ERROR,
            ts=started_at - timedelta(seconds=30),
            payload={"message": "foreign tenant error", "status_code": 500},
        ),
        _os_env(
            tenant=tenant_id,
            service="api-gateway",
            event_type=EventType.LOG,
            severity=EventSeverity.ERROR,
            ts=started_at - timedelta(seconds=30),
            payload={"message": "upstream gateway error", "status_code": 500},
        ),
    ]

    async with httpx.AsyncClient(timeout=15.0, auth=auth) as client:
        vm_persister = VictoriaMetricsPersistenceAdapter(base_url=vm_url, client=client)
        for env in vm_envelopes:
            await vm_persister.persist(env)

        # Synchronize buffered samples into VictoriaMetrics search index before polling
        # (matches commit bd8dae2 administrative fixture barrier; never used by RCA readers).
        flush_resp = await client.post(f"{vm_url}/internal/force_flush")
        assert (
            flush_resp.status_code == 200
        ), f"VictoriaMetrics fixture flush failed: HTTP {flush_resp.status_code}"

        probe_selector = f'{{run_id="{run_id}"}}'
        vm_raw = b""
        observed_count = 0
        for _ in range(40):
            resp = await client.post(
                f"{vm_url}/api/v1/export",
                data={
                    "match[]": probe_selector,
                    "start": (window_start - timedelta(seconds=30))
                    .isoformat()
                    .replace("+00:00", "Z"),
                    "end": (window_end + timedelta(seconds=30))
                    .isoformat()
                    .replace("+00:00", "Z"),
                },
            )
            assert resp.status_code == 200
            lines = [ln for ln in resp.content.splitlines() if ln.strip()]
            observed_count = len(lines)
            if observed_count == len(vm_envelopes):
                vm_raw = b"\n".join(sorted(lines))
                break
            await asyncio.sleep(0.25)
        assert vm_raw, (
            f"Seeded VictoriaMetrics samples did not become visible: "
            f"expected={len(vm_envelopes)}, last_observed={observed_count}"
        )

        os_persister = OpenSearchPersistenceAdapter(
            base_url=os_url, user=os_user, password=os_pass, client=client
        )
        await os_persister.bootstrap()
        for env in os_envelopes:
            await os_persister.persist(env)
        refresh = await client.post(f"{os_url}/{CONCRETE_INDEX_V1}/_refresh")
        assert refresh.status_code == 200
        os_probe = await client.post(
            f"{os_url}/{EVIDENCE_ALIAS}/_search",
            json={
                "size": 100,
                "sort": [
                    {"event_time": {"order": "asc"}},
                    {"event_id": {"order": "asc"}},
                ],
                "query": {"term": {"run_id": str(run_id)}},
            },
        )
        assert os_probe.status_code == 200
        hits = os_probe.json()["hits"]["hits"]
        assert len(hits) == len(os_envelopes)
        os_digest = _sha256_bytes(
            _canonical_json([(h["_id"], h["_source"]) for h in hits])
        )

    return {
        "vm_series_count": len(vm_envelopes),
        "vm_digest": _sha256_bytes(vm_raw),
        "os_doc_count": len(os_envelopes),
        "os_doc_ids": [f"{run_id}:{e.event.event_id}" for e in os_envelopes],
        "os_digest": os_digest,
        "window_start": window_start,
        "window_end": window_end,
    }


async def _measure_live_telemetry_digests(
    *, run_id: UUID, window_start: datetime, window_end: datetime
) -> dict[str, str]:
    vm_url = _vm_url()
    os_url, _, _, auth = _os_config()
    async with httpx.AsyncClient(timeout=15.0, auth=auth) as client:
        vm_resp = await client.post(
            f"{vm_url}/api/v1/export",
            data={
                "match[]": f'{{run_id="{run_id}"}}',
                "start": (window_start - timedelta(seconds=30))
                .isoformat()
                .replace("+00:00", "Z"),
                "end": (window_end + timedelta(seconds=30))
                .isoformat()
                .replace("+00:00", "Z"),
            },
        )
        assert vm_resp.status_code == 200
        vm_raw = b"\n".join(
            sorted(ln for ln in vm_resp.content.splitlines() if ln.strip())
        )
        os_resp = await client.post(
            f"{os_url}/{EVIDENCE_ALIAS}/_search",
            json={
                "size": 100,
                "sort": [
                    {"event_time": {"order": "asc"}},
                    {"event_id": {"order": "asc"}},
                ],
                "query": {"term": {"run_id": str(run_id)}},
            },
        )
        assert os_resp.status_code == 200
        hits = os_resp.json()["hits"]["hits"]
        return {
            "vm_digest": _sha256_bytes(vm_raw),
            "os_digest": _sha256_bytes(
                _canonical_json([(h["_id"], h["_source"]) for h in hits])
            ),
        }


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
    try:
        consumer.assign([tp])
        consumer.seek(tp, offset)
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            batch = await consumer.getmany(tp, timeout_ms=500, max_records=8)
            for rec in batch.get(tp, ()):
                if int(rec.offset) == offset:
                    return rec
                if int(rec.offset) > offset:
                    raise AssertionError(
                        f"Expected offset {offset}, observed {rec.offset}"
                    )
        raise TimeoutError(f"Timed out reading {topic}[{partition}]@{offset}")
    finally:
        await consumer.stop()


async def _read_group_committed_offset(
    bootstrap: str, *, group_id: str, partition: int = 0
) -> int | None:
    admin = AIOKafkaAdminClient(bootstrap_servers=bootstrap)
    await admin.start()
    try:
        tp = TopicPartition(INCIDENT_PUBLICATION_TOPIC, partition)
        offsets = await admin.list_consumer_group_offsets(group_id, partitions=[tp])
        meta = offsets.get(tp)
        if meta is None or int(meta.offset) < 0:
            return None
        return int(meta.offset)
    finally:
        await admin.close()


async def _delete_consumer_groups(
    bootstrap: str, group_ids: Sequence[str]
) -> dict[str, str]:
    if not group_ids:
        return {}
    admin = AIOKafkaAdminClient(bootstrap_servers=bootstrap)
    await admin.start()
    results: dict[str, str] = {}
    try:
        for gid in group_ids:
            status = "not_attempted"
            for attempt in range(5):
                try:
                    node_id = await admin.find_coordinator(gid)
                    resp = await admin._send_request(
                        DeleteGroupsRequest(group_names=[gid]), node_id
                    )
                    code = int(resp.results[0][1]) if resp.results else -1
                    if code in (0, 69):
                        status = "deleted" if code == 0 else "already_absent"
                        break
                    status = f"broker_error_code:{code}"
                except Exception as exc:
                    status = f"error:{type(exc).__name__}"
                if attempt < 4:
                    await asyncio.sleep(0.25)
            results[gid] = status
    finally:
        await admin.close()
    return results


@dataclass
class _OwnedInventory:
    token: str
    pg_database: str
    pg_roles: set[str]
    kafka_container: str | None
    kafka_groups: set[str]
    neo4j_topology_id: str
    vm_run_id: str
    os_run_id: str
    os_doc_ids: list[str]
    lock_dir: Path

    def assert_owned(self, kind: str, target: str) -> None:
        allowed: dict[str, set[str]] = {
            "pg_database": {self.pg_database},
            "pg_role": self.pg_roles,
            "kafka_container": {self.kafka_container}
            if self.kafka_container
            else set(),
            "kafka_group": self.kafka_groups,
            "neo4j_topology_id": {self.neo4j_topology_id},
            "vm_run_id": {self.vm_run_id},
            "os_run_id": {self.os_run_id},
        }
        if kind not in allowed or target not in allowed[kind]:
            raise ValueError(f"CLEANUP_TARGET_REJECTED:{kind}:{target}")
        if kind == "pg_database" and target in _SHARED_PG_PROTECTED_DBS:
            raise ValueError(f"CLEANUP_TARGET_REJECTED:shared_pg:{target}")
        if kind == "neo4j_topology_id" and target == str(canonical_topology_id()):
            raise ValueError(f"CLEANUP_TARGET_REJECTED:canonical_neo4j:{target}")


@dataclass
class _I1LiveEnvironment:
    token: str
    admin_dsn: str
    db_name: str
    admin_db_dsn: str
    phase4_async_url: str
    runtime_async_url: str
    read_async_url: str
    kafka_bootstrap: str
    kafka_cluster_id: str
    kafka_container: str | None
    tenant_id: UUID
    foreign_tenant_id: UUID
    run_id: UUID
    topology_id: UUID
    topology_version: str
    topology_snapshot: TopologySnapshot
    topology_ref: TopologySnapshotReference
    started_at: datetime
    last_seen_at: datetime
    telemetry_info: dict[str, Any]
    lock_dir: Path
    phase4_engine: AsyncEngine
    phase4_sf: async_sessionmaker[AsyncSession]
    runtime_engine: AsyncEngine
    runtime_sf: async_sessionmaker[AsyncSession]
    read_engine: AsyncEngine
    read_sf: async_sessionmaker[AsyncSession]
    owned: _OwnedInventory
    before_inventory: dict[str, Any]
    source_bundle_sha256: str
    records: dict[str, Any]

    def register_group(self, suffix: str) -> str:
        gid = f"aegisops-i1-{suffix}-{self.token}"
        self.owned.kafka_groups.add(gid)
        return gid


@pytest_asyncio.fixture(scope="module")
async def i1_env() -> AsyncGenerator[_I1LiveEnvironment, None]:
    admin_dsn = _resolve_admin_dsn()
    token = secrets.token_hex(4)
    db_name = f"i1_rca_{token}"
    p4_role = f"i1_p4_{token}"
    rt_role = f"i1_rca_rt_{token}"
    ro_role = f"i1_rca_ro_{token}"
    p4_pw = f"i1_p4_{secrets.token_hex(12)}"
    rt_pw = f"i1_rt_{secrets.token_hex(12)}"
    ro_pw = f"i1_ro_{secrets.token_hex(12)}"

    tenant_id = uuid4()
    foreign_tenant_id = uuid4()
    run_id = uuid4()
    topology_id = uuid4()
    topology_version = f"i1-topo-{token}/1.0"
    started_at = datetime(2026, 8, 10, 12, 10, 0, tzinfo=timezone.utc)
    last_seen_at = started_at + timedelta(seconds=45)
    window_start = started_at - timedelta(seconds=300)
    window_end = last_seen_at + timedelta(seconds=60)
    lock_dir = Path(tempfile.mkdtemp(prefix=f"aegisops_i1_locks_{token}_"))

    # 1. Capture pre-run infrastructure inventory BEFORE provisioning anything.
    before_inventory = await _snapshot_infrastructure_inventory(
        admin_dsn=admin_dsn,
        run_id=run_id,
        window_start=window_start,
        window_end=window_end,
    )
    _write_evidence("01_before_inventory", before_inventory)

    # 2. Provision isolated Kafka broker retaining `aegis.incidents`.
    (
        kafka_bootstrap,
        kafka_cluster_id,
        kafka_container,
    ) = await _start_isolated_kafka_broker(token)

    owned = _OwnedInventory(
        token=token,
        pg_database=db_name,
        pg_roles={p4_role, rt_role, ro_role},
        kafka_container=kafka_container,
        kafka_groups=set(),
        neo4j_topology_id=str(topology_id),
        vm_run_id=str(run_id),
        os_run_id=str(run_id),
        os_doc_ids=[],
        lock_dir=lock_dir,
    )

    maint_conn = await asyncpg.connect(admin_dsn)
    phase4_engine: AsyncEngine | None = None
    runtime_engine: AsyncEngine | None = None
    read_engine: AsyncEngine | None = None
    neo4j_seeded = False
    telemetry_seeded = False

    try:
        # 3. Provision disposable PostgreSQL 16 DB + 3 least-privilege roles.
        await maint_conn.execute(f'CREATE DATABASE "{db_name}"')
        for role_name, role_pw in (
            (p4_role, p4_pw),
            (rt_role, rt_pw),
            (ro_role, ro_pw),
        ):
            await maint_conn.execute(
                f"CREATE ROLE \"{role_name}\" LOGIN PASSWORD '{role_pw}' "
                "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
            )

        admin_db_dsn = _replace_db_in_dsn(admin_dsn, db_name=db_name)
        admin_async_url = _replace_db_in_dsn(
            admin_dsn, db_name=db_name, asyncpg_scheme=True
        )
        phase4_async_url = _replace_db_in_dsn(
            admin_dsn,
            db_name=db_name,
            user=p4_role,
            password=p4_pw,
            asyncpg_scheme=True,
        )
        runtime_async_url = _replace_db_in_dsn(
            admin_dsn,
            db_name=db_name,
            user=rt_role,
            password=rt_pw,
            asyncpg_scheme=True,
        )
        read_async_url = _replace_db_in_dsn(
            admin_dsn,
            db_name=db_name,
            user=ro_role,
            password=ro_pw,
            asyncpg_scheme=True,
        )

        upgrade = await asyncio.to_thread(
            _run_alembic, admin_async_url, "upgrade", "head"
        )
        assert upgrade.returncode == 0, upgrade.stderr

        db_conn = await asyncpg.connect(admin_db_dsn)
        try:
            head = await db_conn.fetchval("SELECT version_num FROM alembic_version")
            assert head == EXPECTED_ALEMBIC_HEAD
            await grant_phase4_sentinel_privileges(
                db_conn, db_name=db_name, role_name=p4_role
            )
            await grant_rca_runtime_privileges(
                db_conn, db_name=db_name, role_name=rt_role
            )
            await db_conn.execute(
                f'GRANT SELECT, INSERT ON TABLE rca_runtime_checkpoints TO "{rt_role}"'
            )
            await db_conn.execute(
                f'GRANT SELECT ON TABLE alembic_version TO "{rt_role}"'
            )
            await grant_rca_readonly_privileges(
                db_conn, db_name=db_name, role_name=ro_role
            )
            for tid, slug in (
                (tenant_id, f"i1-tenant-{token}"),
                (foreign_tenant_id, f"i1-foreign-{token}"),
            ):
                await db_conn.execute(
                    "INSERT INTO tenants(id, name, slug, plan_id) VALUES($1, $2, $3, $4)",
                    tid,
                    f"I1 Disposable {slug}",
                    slug,
                    PLAN_ID,
                )
        finally:
            await db_conn.close()

        # 4. Seed disposable Neo4j topology namespace (mark owned before write for fail-safe cleanup).
        neo4j_seeded = True
        topo_snap = await _seed_disposable_neo4j_topology(
            topology_id=topology_id, topology_version=topology_version
        )
        topo_ref = TopologySnapshotReference(
            topology_id=topology_id,
            topology_version=topology_version,
            snapshot_fingerprint=topo_snap.snapshot_fingerprint,
            captured_at=started_at - timedelta(seconds=120),
            provider="neo4j",
        )

        # 5. Seed live VictoriaMetrics & OpenSearch telemetry (mark owned before write for fail-safe cleanup).
        telemetry_seeded = True
        telemetry_info = await _seed_live_telemetry(
            run_id=run_id,
            tenant_id=tenant_id,
            foreign_tenant_id=foreign_tenant_id,
            started_at=started_at,
            last_seen_at=last_seen_at,
        )
        owned.os_doc_ids.extend(telemetry_info["os_doc_ids"])

        phase4_engine = create_async_engine(phase4_async_url, poolclass=NullPool)
        runtime_engine = create_async_engine(runtime_async_url, poolclass=NullPool)
        read_engine = create_async_engine(read_async_url, poolclass=NullPool)

        bundle = measure_source_bundle(REPO_ROOT)
        source_bundle_sha = _sha256_bytes(serialize_runtime_contract(bundle))

        _write_evidence(
            "02_provisioned_owned_inventory",
            {
                "token": token,
                "postgresql": {
                    "database": db_name,
                    "phase4_role": p4_role,
                    "runtime_role": rt_role,
                    "read_role": ro_role,
                    "alembic_head": EXPECTED_ALEMBIC_HEAD,
                },
                "isolated_kafka": {
                    "container_name": kafka_container,
                    "bootstrap": kafka_bootstrap,
                    "cluster_id": kafka_cluster_id,
                    "topic": INCIDENT_PUBLICATION_TOPIC,
                    "partitions": [0],
                },
                "neo4j": {
                    "disposable_topology_id": str(topology_id),
                    "disposable_topology_version": topology_version,
                    "snapshot_fingerprint": topo_snap.snapshot_fingerprint,
                    "node_count": len(topo_snap.nodes),
                    "edge_count": len(topo_snap.edges),
                },
                "telemetry": {
                    "run_id": str(run_id),
                    "tenant_id": str(tenant_id),
                    "foreign_tenant_id": str(foreign_tenant_id),
                    "vm_series_count": telemetry_info["vm_series_count"],
                    "vm_digest": telemetry_info["vm_digest"],
                    "os_doc_count": telemetry_info["os_doc_count"],
                    "os_digest": telemetry_info["os_digest"],
                },
                "source_bundle_sha256": source_bundle_sha,
            },
        )

        yield _I1LiveEnvironment(
            token=token,
            admin_dsn=admin_dsn,
            db_name=db_name,
            admin_db_dsn=admin_db_dsn,
            phase4_async_url=phase4_async_url,
            runtime_async_url=runtime_async_url,
            read_async_url=read_async_url,
            kafka_bootstrap=kafka_bootstrap,
            kafka_cluster_id=kafka_cluster_id,
            kafka_container=kafka_container,
            tenant_id=tenant_id,
            foreign_tenant_id=foreign_tenant_id,
            run_id=run_id,
            topology_id=topology_id,
            topology_version=topology_version,
            topology_snapshot=topo_snap,
            topology_ref=topo_ref,
            started_at=started_at,
            last_seen_at=last_seen_at,
            telemetry_info=telemetry_info,
            lock_dir=lock_dir,
            phase4_engine=phase4_engine,
            phase4_sf=async_sessionmaker(phase4_engine, expire_on_commit=False),
            runtime_engine=runtime_engine,
            runtime_sf=async_sessionmaker(runtime_engine, expire_on_commit=False),
            read_engine=read_engine,
            read_sf=async_sessionmaker(read_engine, expire_on_commit=False),
            owned=owned,
            before_inventory=before_inventory,
            source_bundle_sha256=source_bundle_sha,
            records={},
        )
    finally:
        cleanup_report: dict[str, Any] = {}
        for eng in (phase4_engine, runtime_engine, read_engine):
            if eng is not None:
                await eng.dispose()

        # 1. Delete owned consumer groups and tear down isolated Kafka container.
        if owned.kafka_groups:
            for gid in sorted(owned.kafka_groups):
                owned.assert_owned("kafka_group", gid)
            cleanup_report["kafka_groups"] = await _delete_consumer_groups(
                kafka_bootstrap, sorted(owned.kafka_groups)
            )
        if kafka_container is not None:
            owned.assert_owned("kafka_container", kafka_container)
            rm = subprocess.run(
                ["docker", "rm", "-f", kafka_container],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            chk = subprocess.run(
                [
                    "docker",
                    "ps",
                    "-a",
                    "--filter",
                    f"name=^{kafka_container}$",
                    "--format",
                    "{{.Names}}",
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            cleanup_report["kafka_container"] = {
                "name": kafka_container,
                "rm_returncode": rm.returncode,
                "removed": chk.stdout.strip() == "",
            }

        # 2. Delete owned VictoriaMetrics series and OpenSearch documents.
        if telemetry_seeded:
            owned.assert_owned("vm_run_id", str(run_id))
            owned.assert_owned("os_run_id", str(run_id))
            vm_url = _vm_url()
            os_url, _, _, auth = _os_config()
            async with httpx.AsyncClient(timeout=15.0, auth=auth) as client:
                del_vm = await client.post(
                    f"{vm_url}/api/v1/admin/tsdb/delete_series",
                    data={"match[]": f'{{run_id="{run_id}"}}'},
                )
                rem_vm = await client.post(
                    f"{vm_url}/api/v1/export",
                    data={
                        "match[]": f'{{run_id="{run_id}"}}',
                        "start": (window_start - timedelta(seconds=60))
                        .isoformat()
                        .replace("+00:00", "Z"),
                        "end": (window_end + timedelta(seconds=60))
                        .isoformat()
                        .replace("+00:00", "Z"),
                    },
                )
                cleanup_report["victoriametrics"] = {
                    "delete_status": del_vm.status_code,
                    "remaining_series": len(
                        [ln for ln in rem_vm.content.splitlines() if ln.strip()]
                    ),
                }
                deleted_os = 0
                for doc_id in owned.os_doc_ids:
                    resp = await client.delete(
                        f"{os_url}/{CONCRETE_INDEX_V1}/_doc/{doc_id}"
                    )
                    if resp.status_code in (200, 404):
                        deleted_os += 1
                await client.post(f"{os_url}/{CONCRETE_INDEX_V1}/_refresh")
                rem_os = await client.post(
                    f"{os_url}/{EVIDENCE_ALIAS}/_search",
                    json={
                        "size": 0,
                        "track_total_hits": True,
                        "query": {"term": {"run_id": str(run_id)}},
                    },
                )
                cleanup_report["opensearch"] = {
                    "deleted_docs": deleted_os,
                    "remaining_run_docs": int(rem_os.json()["hits"]["total"]["value"]),
                }

        # 3. Delete owned Neo4j topology namespace ONLY.
        if neo4j_seeded:
            owned.assert_owned("neo4j_topology_id", str(topology_id))
            cfg = _neo4j_params()
            driver = AsyncGraphDatabase.driver(
                cfg["uri"], auth=(cfg["user"], cfg["password"])
            )
            try:
                async with driver.session(database=cfg["database"]) as session:
                    res = await session.run(
                        "MATCH (s:Service) WHERE s.topology_id = $tid DETACH DELETE s",
                        {"tid": str(topology_id)},
                    )
                    await res.consume()
                    rem = await session.run(
                        "MATCH (s:Service) WHERE s.topology_id = $tid RETURN count(s) AS cnt",
                        {"tid": str(topology_id)},
                    )
                    rem_cnt = int((await rem.single())["cnt"])
                cleanup_report["neo4j"] = {
                    "topology_id": str(topology_id),
                    "remaining_nodes": rem_cnt,
                }
            finally:
                await driver.close()

        # 4. Drop owned PostgreSQL database & all 3 owned roles ONLY.
        try:
            owned.assert_owned("pg_database", db_name)
            await maint_conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = $1 AND pid <> pg_backend_pid()",
                db_name,
            )
            await maint_conn.execute(f'DROP DATABASE IF EXISTS "{db_name}"')
            for role_name in sorted(owned.pg_roles):
                owned.assert_owned("pg_role", role_name)
                await maint_conn.execute(f'DROP ROLE IF EXISTS "{role_name}"')
            db_gone = not await maint_conn.fetchval(
                "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)", db_name
            )
            roles_gone = {
                role_name: not await maint_conn.fetchval(
                    "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = $1)",
                    role_name,
                )
                for role_name in sorted(owned.pg_roles)
            }
            cleanup_report["postgresql"] = {
                "database": db_name,
                "database_removed": db_gone,
                "roles_removed": roles_gone,
            }
        finally:
            await maint_conn.close()

        # 5. Clean up local temporary lock directory.
        for child in lock_dir.glob("*"):
            try:
                child.unlink()
            except OSError:
                pass
        try:
            lock_dir.rmdir()
        except OSError:
            pass
        cleanup_report["lock_dir_removed"] = not lock_dir.exists()

        # 6. Capture post-cleanup infrastructure inventory and assert zero shared mutations.
        after_inventory = await _snapshot_infrastructure_inventory(
            admin_dsn=admin_dsn,
            run_id=run_id,
            window_start=window_start,
            window_end=window_end,
        )
        shared_invariance = {
            "pg_databases_unchanged": after_inventory["postgresql"]["databases"]
            == before_inventory["postgresql"]["databases"],
            "pg_roles_unchanged": after_inventory["postgresql"]["roles"]
            == before_inventory["postgresql"]["roles"],
            "shared_kafka_unchanged": after_inventory["shared_kafka"]
            == before_inventory["shared_kafka"],
            "neo4j_topologies_unchanged": after_inventory["neo4j"]["topologies"]
            == before_inventory["neo4j"]["topologies"],
            "neo4j_canonical_snapshot_unchanged": (
                after_inventory["neo4j"]["canonical_snapshot_sha256"]
                == before_inventory["neo4j"]["canonical_snapshot_sha256"]
            ),
            "vm_run_series_zero": after_inventory["victoriametrics"][
                "run_id_series_count"
            ]
            == 0,
            "os_run_docs_zero": after_inventory["opensearch"]["run_id_doc_count"] == 0,
            "os_total_docs_unchanged": (
                after_inventory["opensearch"]["evidence_alias_total_docs"]
                == before_inventory["opensearch"]["evidence_alias_total_docs"]
            ),
        }
        _write_evidence(
            "07_after_inventory_and_cleanup",
            {
                "cleanup": cleanup_report,
                "after_inventory": after_inventory,
                "shared_invariance": shared_invariance,
            },
        )

        assert all(
            shared_invariance.values()
        ), f"Shared infrastructure invariance failed: {shared_invariance}"
        assert cleanup_report["postgresql"]["database_removed"] is True
        assert all(cleanup_report["postgresql"]["roles_removed"].values())
        if kafka_container is not None:
            assert cleanup_report["kafka_container"]["removed"] is True
        if neo4j_seeded:
            assert cleanup_report["neo4j"]["remaining_nodes"] == 0
        if telemetry_seeded:
            assert cleanup_report["victoriametrics"]["remaining_series"] == 0
            assert cleanup_report["opensearch"]["remaining_run_docs"] == 0


def _build_anomaly_signal(
    *,
    env: _I1LiveEnvironment,
    signal_id: UUID,
    service: str,
    event_time: datetime,
    metric: str,
    score: float,
) -> AnomalyCorrelationInput:
    signal = AnomalySignal(
        signal_id=signal_id,
        event_time=event_time,
        service=service,
        metric_or_feature=metric,
        model_name="i1-detector",
        model_version="1.0",
        anomaly_score=score,
        severity=EventSeverity.ERROR,
        evidence=[
            AnomalyEvidence(
                evidence_id=uuid5(NAMESPACE_DNS, f"ev-{signal_id}"),
                evidence_type="threshold_breach",
                metric_or_feature=metric,
                observed_value=96.5,
                expected_value=30.0,
                deviation=66.5,
                timestamp=event_time,
            )
        ],
        threshold_or_calibration=CalibrationMetadata(
            method="static",
            threshold_value=0.75,
            calibration_version="1.0",
        ),
        run_id=env.run_id,
        scenario_id="i1-database-saturation",
        scenario_version="1.0",
        seed=51101,
        reproducibility_key=f"i1-rep-{env.token}",
        source_event_ids=[uuid5(NAMESPACE_DNS, f"src-{signal_id}")],
        environment=ENVIRONMENT_NAME,
        tenant_id=env.tenant_id,
    )
    return AnomalyCorrelationInput(
        signal=signal,
        lineage=build_anomaly_reproducibility_lineage(signal),
    )


async def _persist_and_publish_revision(
    env: _I1LiveEnvironment,
    *,
    signals: Sequence[AnomalyCorrelationInput],
    processing_time: datetime,
    desired_state: CorrelationWindowState,
    expected_revision: int | None = None,
    expected_revision_fingerprint: str | None = None,
) -> dict[str, Any]:
    """Persist an incident revision via Phase 4 and publish to isolated Kafka."""
    corr_cfg = _pinned_correlation_config()
    blast = _pinned_blast_policy()
    evidence = []
    if len(signals) >= 2:
        evidence.append(
            score_candidate_pair(
                signals[0],
                signals[1],
                topology_snapshot=env.topology_snapshot,
                config=corr_cfg,
            )
        )
    group = group_candidate_signals(
        list(signals),
        evidence,
        topology_snapshot=env.topology_snapshot,
        config=corr_cfg,
        event_time_watermark=signals[0].signal.event_time,
    ).groups[0]

    agg_res = await persist_incident_atomic(
        group=group,
        signal_inputs={s.signal.signal_id: s for s in signals},
        desired_state=desired_state,
        processing_time=processing_time,
        tenant_id=env.tenant_id,
        session_factory=env.phase4_sf,
        expected_revision=expected_revision,
        expected_revision_fingerprint=expected_revision_fingerprint,
    )
    agg = agg_res.aggregate

    exec_ctx = TelemetryExecutionContext(
        run_id=env.run_id,
        scenario_id="i1-database-saturation",
        scenario_version="1.0",
        reproducibility_key=f"i1-rep-{env.token}",
        seed=51101,
    )
    staging = DispatchStagingContext(
        snapshot=env.topology_snapshot,
        expected_topology=env.topology_ref,
        blast_radius_policy=blast,
        correlation_config=corr_cfg,
        execution_context=exec_ctx,
        producer_version=DEFAULT_PUBLICATION_PRODUCER_VERSION,
    )

    ktp = KafkaTelemetryProducer(
        bootstrap_servers=env.kafka_bootstrap,
        client_id=f"aegisops-i1-inc-pub-{env.token}",
        producer_version=DEFAULT_PUBLICATION_PRODUCER_VERSION,
    )
    await ktp.start()
    try:
        publisher = IncidentPublisher(ktp, publish_timeout_seconds=10.0)
        dispatch_service = IncidentDispatchService(
            session_factory=env.phase4_sf,
            publisher=publisher,
            config=DispatchConfig(
                max_dispatch_attempts=2,
                claim_lease_seconds=30,
                publish_timeout_seconds=10.0,
            ),
        )
        outcome = await dispatch_service.dispatch_revision(
            tenant_id=env.tenant_id,
            incident_id=agg.incident_id,
            revision=agg.revision,
            staging_context=staging,
        )
        assert outcome is not None
        assert outcome.status is DispatchOutcomeStatus.PUBLISHED_ACKNOWLEDGED
        assert outcome.dispatch is not None
        assert outcome.dispatch.broker_topic == INCIDENT_PUBLICATION_TOPIC
        assert outcome.dispatch.broker_partition == 0
        assert outcome.dispatch.broker_offset is not None
        offset = int(outcome.dispatch.broker_offset)
    finally:
        await ktp.close()

    raw = await _consume_exact_record(
        env.kafka_bootstrap,
        topic=INCIDENT_PUBLICATION_TOPIC,
        partition=0,
        offset=offset,
    )
    wire = RuntimeWireRecord(
        coordinate=RuntimeCoordinate(
            topic=INCIDENT_PUBLICATION_TOPIC, partition=0, offset=offset
        ),
        key=raw.key,
        value=raw.value,
        headers=tuple(raw.headers or ()),
    )
    pub = validate_incident_publication(
        raw_key=raw.key,
        raw_value=raw.value,
        headers=tuple(raw.headers or ()),
        snapshot=env.topology_snapshot,
        expected_topology=env.topology_ref,
        expected_blast_radius_policy=blast,
        expected_correlation_config=corr_cfg,
        expected_execution_context=exec_ctx,
        expected_producer_version=DEFAULT_PUBLICATION_PRODUCER_VERSION,
        expected_tenant_id=env.tenant_id,
        require_canonical_bytes=True,
    )
    return {
        "aggregate": agg,
        "publication": pub,
        "wire": wire,
        "offset": offset,
        "event_id": pub.event_id,
        "raw": raw,
    }


def _build_delivery_pin_and_descriptor(
    env: _I1LiveEnvironment,
    *,
    published: Mapping[str, Any],
    offset_override: int | None = None,
    wire_override: RuntimeWireRecord | None = None,
    rca_policy: RCAPolicyConfig | None = None,
) -> tuple[RuntimeDeliveryPin, dict[str, Any]]:
    policy = rca_policy or _pinned_rca_policy()
    corr_cfg = _pinned_correlation_config()
    blast = _pinned_blast_policy()
    pub = published["publication"]
    handoff = pub.handoff
    inc = pub.incident
    wire: RuntimeWireRecord = wire_override or published["wire"]
    offset = (
        offset_override if offset_override is not None else int(published["offset"])
    )

    source = RCAInputReference(
        tenant_id=inc.tenant_id,
        environment=inc.environment,
        incident_id=inc.incident_id,
        incident_revision=inc.revision,
        incident_revision_fingerprint=inc.revision_fingerprint,
        handoff_id=handoff.handoff_id,
        handoff_fingerprint=handoff.handoff_fingerprint,
        membership_fingerprint=handoff.membership_fingerprint,
        topology_context_fingerprint=handoff.topology_context.context_fingerprint,
        topology_truncated=handoff.topology_context.truncated,
        topology_truncation_reasons=handoff.topology_context.truncation_reasons,
        signal_ids=tuple(sorted(s.signal_id for s in inc.signal_references)),
        member_service_ids=tuple(
            sorted(
                node.service_id
                for node in env.topology_snapshot.nodes
                if node.name in inc.affected_services
            )
        ),
        started_at=inc.started_at,
        last_seen_at=inc.last_seen_at,
        topology=TopologyReference(
            topology_id=env.topology_ref.topology_id,
            topology_version=env.topology_ref.topology_version,
            snapshot_fingerprint=env.topology_ref.snapshot_fingerprint,
            captured_at=env.topology_ref.captured_at,
        ),
    )
    execution = ExecutionPins(
        policy_version=policy.policy_version,
        policy_fingerprint=compute_policy_fingerprint(policy),
        algorithm_version=ALGORITHM_VERSION,
        executed_source_bundle_sha256=env.source_bundle_sha256,
        code_revision=CODE_REVISION,
    )
    pin = RuntimeDeliveryPin(
        coordinate=RuntimeCoordinate(
            topic=INCIDENT_PUBLICATION_TOPIC, partition=0, offset=offset
        ),
        publication_event_id=pub.event_id,
        source=source,
        execution=execution,
        wire=compute_runtime_wire_identity(wire),
        correlation_config_fingerprint=compute_correlation_config_fingerprint(corr_cfg),
        blast_policy_fingerprint=_sha256_bytes(
            _canonical_json(blast.model_dump(mode="json"))
        ),
        expected_producer_version=DEFAULT_PUBLICATION_PRODUCER_VERSION,
    )
    descriptor = {
        "snapshot": env.topology_snapshot.model_dump(mode="json"),
        "correlation_config": corr_cfg.model_dump(mode="json"),
        "blast_policy": blast.model_dump(mode="json"),
        "rca_policy": policy.model_dump(mode="json"),
    }
    return pin, descriptor


def _build_worker_config(
    env: _I1LiveEnvironment,
    *,
    read_auth: ReadAuthorizationContext,
    use_unreachable_providers: bool = False,
) -> dict[str, Any]:
    if use_unreachable_providers:
        return {
            "postgres_url": env.runtime_async_url,
            "read_postgres_url": env.read_async_url,
            "read_auth": read_auth.model_dump(mode="json"),
            "neo4j_uri": "bolt://127.0.0.1:1",
            "neo4j_user": "neo4j",
            "neo4j_password": "unreachable-replay-check",
            "neo4j_database": "neo4j",
            "metrics_url": "http://127.0.0.1:1",
            "logs_url": "http://127.0.0.1:1",
        }
    neo = _neo4j_params()
    os_url, os_user, os_pass, _ = _os_config()
    cfg: dict[str, Any] = {
        "postgres_url": env.runtime_async_url,
        "read_postgres_url": env.read_async_url,
        "read_auth": read_auth.model_dump(mode="json"),
        "neo4j_uri": neo["uri"],
        "neo4j_user": neo["user"],
        "neo4j_password": neo["password"],
        "neo4j_database": neo["database"],
        "metrics_url": _vm_url(),
        "logs_url": os_url,
    }
    if os_user:
        cfg["logs_user"] = os_user
    if os_pass:
        cfg["logs_password"] = os_pass
    return cfg


def _build_invocation_and_authority(
    env: _I1LiveEnvironment,
    *,
    consumer_group: str,
    start_offset: int,
    end_offset_exclusive: int,
    deliveries: Sequence[RuntimeDeliveryPin],
    cluster_id_override: str | None = None,
) -> tuple[ControlledRCAInvocation, TrustedRuntimeAuthority, Any]:
    bundle = measure_source_bundle(REPO_ROOT)
    host_id = socket.gethostname()
    cluster_id = cluster_id_override or env.kafka_cluster_id
    plan = ControlledRCAInvocation(
        invocation_id=uuid4(),
        trusted_tenant_id=env.tenant_id,
        trusted_environment=ENVIRONMENT_NAME,
        host_id=host_id,
        cluster_id=cluster_id,
        consumer_group=consumer_group,
        partition=0,
        start_offset=start_offset,
        end_offset_exclusive=end_offset_exclusive,
        limits=RuntimeLimits(),
        deliveries=tuple(deliveries),
    )
    authority = TrustedRuntimeAuthority(
        operator_id=OPERATOR_ID,
        tenant_id=env.tenant_id,
        environment=ENVIRONMENT_NAME,
        host_id=host_id,
        cluster_id=cluster_id,
        consumer_group=consumer_group,
        expected_plan_sha256=_sha256_bytes(serialize_runtime_contract(plan)),
        expected_executor_bundle_sha256=_sha256_bytes(
            serialize_runtime_contract(bundle)
        ),
    )
    return plan, authority, bundle


def _full_read_differences(expected: Any, actual: Any, path: str) -> list[str]:
    """Compare every canonical field, preserving exact JSON types and list order."""
    if type(expected) is not type(actual):
        return [path]
    if isinstance(expected, dict):
        return [
            p
            for key in sorted(expected.keys() | actual.keys())
            for p in (
                [f"{path}.{key}"]
                if key not in expected or key not in actual
                else _full_read_differences(expected[key], actual[key], f"{path}.{key}")
            )
        ]
    if isinstance(expected, list):
        differences = [] if len(expected) == len(actual) else [f"{path}.length"]
        for index, (left, right) in enumerate(zip(expected, actual, strict=False)):
            differences.extend(_full_read_differences(left, right, f"{path}[{index}]"))
        return differences
    return [] if expected == actual else [path]


async def _reconcile_persisted_read_and_handoff(
    env: _I1LiveEnvironment,
    *,
    analysis_id: UUID,
    expected_source: RCAInputReference,
    expect_is_current: bool,
) -> dict[str, Any]:
    """Exact field-by-field reconciliation of persisted analysis, read views, and Phase 6 handoff."""
    conn = await asyncpg.connect(env.admin_db_dsn)
    try:
        row = await conn.fetchrow(
            "SELECT r.analysis_id, a.generation, r.status, r.reason, "
            "       r.result_fingerprint, r.analysis_payload "
            "FROM rca_analysis_results r "
            "JOIN rca_analyses a ON a.tenant_id = r.tenant_id AND a.analysis_id = r.analysis_id "
            "WHERE r.tenant_id = $1 AND r.analysis_id = $2",
            env.tenant_id,
            analysis_id,
        )
        assert row is not None, f"Persisted analysis result missing for {analysis_id}"
        persisted = deserialize_rca_contract(
            bytes(row["analysis_payload"]), RCAAnalysis
        )
        assert persisted.analysis_id == analysis_id
        assert persisted.generation == int(row["generation"])
        assert persisted.result_fingerprint == str(row["result_fingerprint"])
        assert persisted.status.value == row["status"]
        assert persisted.reason == row["reason"]
        assert persisted.input.source == expected_source
    finally:
        await conn.close()

    read_auth = _make_read_auth(tenant_id=env.tenant_id)
    verifier = lambda a, c: a == read_auth and c in read_auth.allowed_capabilities  # noqa: E731
    reader = RCAReadService(env.read_sf)

    hist_view = await reader.read_analysis(
        query=HistoricalAnalysisQuery(
            analysis_id=analysis_id,
            expected_incident_id=expected_source.incident_id,
        ),
        auth_context=read_auth,
        authorization_verifier=verifier,
    )
    rev_view = await reader.read_incident_revision_rca(
        query=ExactRevisionRCAQuery(
            incident_id=expected_source.incident_id,
            incident_revision=expected_source.incident_revision,
        ),
        auth_context=read_auth,
        authorization_verifier=verifier,
    )
    current_view = await reader.read_current_incident_rca(
        query=CurrentIncidentRCAQuery(incident_id=expected_source.incident_id),
        auth_context=read_auth,
        authorization_verifier=verifier,
    )
    handoff = await reader.export_phase6_handoff_for_analysis(
        query=Phase6HandoffExportQuery(
            analysis_id=analysis_id,
            allow_superseded=not expect_is_current,
        ),
        auth_context=read_auth,
        authorization_verifier=verifier,
    )
    handoff_bytes = serialize_phase6_handoff(handoff)
    decoded_handoff = validate_phase6_handoff(
        handoff_bytes,
        pins=Phase6HandoffValidationPins(
            expected_tenant_id=expected_source.tenant_id,
            expected_environment=expected_source.environment,
            expected_incident_id=expected_source.incident_id,
            expected_incident_revision=expected_source.incident_revision,
            expected_incident_revision_fingerprint=expected_source.incident_revision_fingerprint,
            expected_input_handoff_fingerprint=expected_source.handoff_fingerprint,
            expected_analysis_id=persisted.analysis_id,
            expected_generation=persisted.generation,
            expected_result_fingerprint=persisted.result_fingerprint,
        ),
    )

    # Independently read retained records through the SELECT-only role. Each
    # selection has its own authoritative snapshot (current may be a later revision).
    async with env.read_sf() as session, session.begin():
        repo = SqlAlchemyRCAReadRepository(
            session, env.tenant_id, expected_source.environment
        )
        await repo.enforce_read_only_transaction()
        snapshots = (
            await repo.load_analysis_by_id(
                analysis_id=analysis_id,
                expected_incident_id=expected_source.incident_id,
            ),
            await repo.load_incident_revision_rca(
                incident_id=expected_source.incident_id,
                incident_revision=expected_source.incident_revision,
            ),
            await repo.load_current_incident_rca(
                incident_id=expected_source.incident_id
            ),
        )
    full_views = {}
    full_differences = []
    for label, mode, snapshot, actual in zip(
        ("historical", "revision", "current"),
        (
            ReadSelectionMode.HISTORICAL_BY_ID,
            ReadSelectionMode.EXACT_REVISION,
            ReadSelectionMode.CURRENT,
        ),
        snapshots,
        (hist_view, rev_view, current_view),
        strict=True,
    ):
        assert snapshot.registration is not None and snapshot.result_record is not None
        expected = project_persisted_analysis_to_read_view(
            selection_mode=mode,
            trusted_tenant_id=env.tenant_id,
            trusted_environment=expected_source.environment,
            authoritative_incident_revision=snapshot.authoritative_incident_revision,
            registration=snapshot.registration,
            result_record=snapshot.result_record,
            target=snapshot.target,
            supersession=snapshot.supersession,
            is_latest_for_revision=snapshot.is_latest_for_revision,
        )
        expected_obj = json.loads(serialize_read_contract(expected))
        actual_obj = json.loads(serialize_read_contract(actual))
        differences = _full_read_differences(expected_obj, actual_obj, label)
        full_differences.extend(differences)
        full_views[label] = {
            "expected": expected_obj,
            "actual": actual_obj,
            "difference_count": len(differences),
            "differing_fields": differences,
        }
    _write_evidence(
        f"read_comparison_{analysis_id}_{int(expect_is_current)}",
        {
            "persisted_analysis": json.loads(serialize_rca_contract(persisted)),
            "handoff": json.loads(handoff_bytes),
            "views": full_views,
            "lineage_differences": len(full_differences),
        },
    )
    assert not full_differences, f"Full read mismatch: {full_differences}"

    # Zero execution authority check across full serialized Phase 6 handoff JSON.
    handoff_obj = json.loads(handoff_bytes.decode("utf-8"))

    def _collect_keys(obj: Any) -> set[str]:
        keys: set[str] = set()
        if isinstance(obj, dict):
            for k, v in obj.items():
                keys.add(str(k))
                keys.update(_collect_keys(v))
        elif isinstance(obj, list):
            for item in obj:
                keys.update(_collect_keys(item))
        return keys

    forbidden_found = sorted(_collect_keys(handoff_obj) & _FORBIDDEN_AUTHORITY_KEYS)
    assert not forbidden_found, f"Forbidden handoff keys present: {forbidden_found}"
    assert LIMITATION_ZERO_EXECUTION_AUTHORITY in decoded_handoff.limitations
    assert LIMITATION_CONFIDENCE_UNCALIBRATED in decoded_handoff.limitations

    def _hyp_tuple(hyps: Sequence[Any]) -> list[tuple[Any, ...]]:
        return [
            (
                h.rank,
                h.candidate_id,
                h.root_cause,
                h.confidence,
                h.confidence_semantics,
                h.validation_status,
                h.affected_services,
                h.evidence,
                h.supporting_signals,
                h.contradictory_signals,
                h.topology_path,
                h.explanation,
            )
            for h in hyps
        ]

    # Field-by-field comparison matrix across persisted vs historical read vs revision read vs handoff.
    comparisons: dict[str, bool] = {
        "tenant_id": (
            persisted.input.source.tenant_id
            == hist_view.tenant_id
            == rev_view.tenant_id
            == decoded_handoff.analysis.input.source.tenant_id
        ),
        "environment": (
            persisted.input.source.environment
            == hist_view.environment
            == rev_view.environment
            == decoded_handoff.analysis.input.source.environment
        ),
        "incident_id": (
            persisted.input.source.incident_id
            == hist_view.incident_id
            == rev_view.incident_id
            == decoded_handoff.analysis.input.source.incident_id
        ),
        "incident_revision": (
            persisted.input.source.incident_revision
            == hist_view.selected_incident_revision
            == rev_view.selected_incident_revision
            == decoded_handoff.analysis.input.source.incident_revision
        ),
        "identity_exact": (
            persisted.identity
            == hist_view.identity
            == rev_view.identity
            == decoded_handoff.analysis.identity
        ),
        "analysis_id": (
            persisted.analysis_id
            == hist_view.selected_analysis_id
            == rev_view.selected_analysis_id
            == decoded_handoff.analysis.analysis_id
        ),
        "generation": (
            persisted.generation
            == hist_view.selected_generation
            == rev_view.selected_generation
            == decoded_handoff.analysis.generation
        ),
        "status": (
            persisted.status
            == hist_view.analysis_status
            == rev_view.analysis_status
            == decoded_handoff.analysis.status
        ),
        "disposition_reason": (
            persisted.reason
            == hist_view.disposition_reason
            == rev_view.disposition_reason
            == decoded_handoff.analysis.reason
        ),
        "truncated": (
            persisted.truncated
            == hist_view.truncated
            == rev_view.truncated
            == decoded_handoff.analysis.truncated
        ),
        "result_fingerprint": (
            persisted.result_fingerprint
            == hist_view.result_fingerprint
            == rev_view.result_fingerprint
            == decoded_handoff.analysis.result_fingerprint
        ),
        "execution_pins": (
            persisted.input.execution
            == hist_view.execution_pins
            == rev_view.execution_pins
            == decoded_handoff.analysis.input.execution
        ),
        "topology_exact": (
            persisted.input.source.topology
            == hist_view.topology
            == rev_view.topology
            == decoded_handoff.analysis.input.source.topology
        ),
        "hypotheses_exact": (
            _hyp_tuple(persisted.hypotheses)
            == _hyp_tuple(hist_view.hypotheses)
            == _hyp_tuple(rev_view.hypotheses)
            == _hyp_tuple(decoded_handoff.analysis.hypotheses)
        ),
        "providers_exact": (
            persisted.context.providers
            == hist_view.providers
            == rev_view.providers
            == decoded_handoff.analysis.context.providers
        ),
        "failures_exact": (
            persisted.failures
            == hist_view.failures
            == rev_view.failures
            == decoded_handoff.analysis.failures
        ),
        "canonical_analysis_bytes_exact": (
            serialize_rca_contract(persisted)
            == serialize_rca_contract(decoded_handoff.analysis)
        ),
        "is_current_flag_exact": hist_view.is_current is expect_is_current,
        "current_view_reconciled": (
            (current_view.selected_analysis_id == persisted.analysis_id)
            if expect_is_current
            else (current_view.selected_analysis_id != persisted.analysis_id)
        ),
        "zero_execution_authority": len(forbidden_found) == 0,
        **{
            f"full_{label}_view": not view["differing_fields"]
            for label, view in full_views.items()
        },
    }
    assert all(comparisons.values()), f"Lineage mismatch: {comparisons}"

    return {
        "analysis_id": str(persisted.analysis_id),
        "incident_id": str(persisted.input.source.incident_id),
        "incident_revision": persisted.input.source.incident_revision,
        "generation": persisted.generation,
        "status": persisted.status.value,
        "context_fingerprint": persisted.context.context_fingerprint,
        "result_fingerprint": persisted.result_fingerprint,
        "phase6_handoff_id": str(decoded_handoff.handoff_id),
        "phase6_handoff_fingerprint": decoded_handoff.handoff_fingerprint,
        "hypothesis_count": len(persisted.hypotheses),
        "top_hypothesis": (
            {
                "rank": persisted.hypotheses[0].rank,
                "candidate_id": str(persisted.hypotheses[0].candidate_id),
                "root_cause": persisted.hypotheses[0].root_cause,
                "confidence": str(persisted.hypotheses[0].confidence),
                "evidence_count": len(persisted.hypotheses[0].evidence),
            }
            if persisted.hypotheses
            else None
        ),
        "providers": [
            {
                "provider": p.provider,
                "available": p.available,
                "reason": p.reason.value if p.reason is not None else None,
                "truncated": p.truncated,
            }
            for p in persisted.context.providers
        ],
        "is_current": hist_view.is_current,
        "field_comparisons": comparisons,
        "field_differences": sum(1 for ok in comparisons.values() if not ok),
        "lineage_differences": len(full_differences),
    }


@pytest.mark.parametrize(
    "mutation,expected_field",
    [
        ("baseline", None),
        ("current_explanation", "current.hypotheses[0].explanation"),
        ("historical_origin", "historical.hypotheses[0].origin"),
        (
            "historical_evidence_value",
            "historical.evidence_slice.items[0].observed_value",
        ),
    ],
)
async def test_i1_r1_retained_read_mutations(monkeypatch, mutation, expected_field):
    """Three schema-valid retained reproductions exercise the actual comparison helper."""
    from types import SimpleNamespace

    from app.rca.read_contracts import RCAAnalysisReadView, deserialize_read_contract
    from tests.test_rca_runtime import readback

    fixture = readback.__wrapped__(monkeypatch)
    analysis, snapshot = fixture.analysis, fixture.state.snapshot

    def fresh(view):
        return deserialize_read_contract(
            serialize_read_contract(view), RCAAnalysisReadView
        )

    historical = fresh(fixture.state.view)
    revision = fresh(
        historical.model_copy(
            update={"selection_mode": ReadSelectionMode.EXACT_REVISION}
        )
    )
    current = fresh(
        historical.model_copy(update={"selection_mode": ReadSelectionMode.CURRENT})
    )
    before = {"historical": historical, "revision": revision, "current": current}
    if mutation == "current_explanation":
        h = current.hypotheses[0].model_copy(
            update={"explanation": "Altered explanation."}
        )
        current = fresh(
            current.model_copy(update={"hypotheses": (h, *current.hypotheses[1:])})
        )
    elif mutation == "historical_origin":
        value = (
            "MEMBER"
            if historical.hypotheses[0].origin == "DEPENDENCY"
            else "DEPENDENCY"
        )
        h = historical.hypotheses[0].model_copy(update={"origin": value})
        c = historical.candidates[0].model_copy(update={"origin": value})
        historical = fresh(
            historical.model_copy(
                update={
                    "hypotheses": (h, *historical.hypotheses[1:]),
                    "candidates": (c, *historical.candidates[1:]),
                }
            )
        )
    elif mutation == "historical_evidence_value":
        items = historical.evidence_slice.items
        index = next(
            i for i, item in enumerate(items) if item.observed_value is not None
        )
        expected_field = f"historical.evidence_slice.items[{index}].observed_value"
        item = items[index].model_copy(
            update={"observed_value": items[index].observed_value + 1.0}
        )
        part = historical.evidence_slice.model_copy(
            update={
                "items": tuple(
                    item if i == index else value for i, value in enumerate(items)
                ),
            }
        )
        historical = fresh(historical.model_copy(update={"evidence_slice": part}))

    class Connection:
        async def fetchrow(self, *args):
            return dict(
                analysis_id=analysis.analysis_id,
                generation=analysis.generation,
                status=analysis.status.value,
                reason=analysis.reason,
                result_fingerprint=analysis.result_fingerprint,
                analysis_payload=serialize_rca_contract(analysis),
            )

        async def close(self):
            pass

    async def connect(dsn):
        assert dsn == "isolated-reproduction"
        return Connection()

    class Reader:
        def __init__(self, *args):
            pass

        async def read_analysis(self, **kwargs):
            return historical

        async def read_incident_revision_rca(self, **kwargs):
            return revision

        async def read_current_incident_rca(self, **kwargs):
            return current

        async def export_phase6_handoff_for_analysis(self, **kwargs):
            return fixture.state.handoff

    class Repository:
        def __init__(self, *args):
            pass

        async def enforce_read_only_transaction(self):
            pass

        async def load_analysis_by_id(self, **kwargs):
            return snapshot

        async def load_incident_revision_rca(self, **kwargs):
            return snapshot

        async def load_current_incident_rca(self, **kwargs):
            return snapshot

    monkeypatch.setattr(asyncpg, "connect", connect)
    monkeypatch.setattr(sys.modules[__name__], "RCAReadService", Reader)
    monkeypatch.setattr(
        sys.modules[__name__], "SqlAlchemyRCAReadRepository", Repository
    )
    capture_dir = os.environ.get("AEGISOPS_I1_CAPTURE_DIR")
    if capture_dir:
        monkeypatch.setenv("AEGISOPS_I1_CAPTURE_DIR", str(Path(capture_dir) / mutation))
    env = SimpleNamespace(
        tenant_id=analysis.identity.tenant_id,
        admin_db_dsn="isolated-reproduction",
        read_sf=fixture.executor.read_sf,
    )
    kwargs = dict(
        analysis_id=analysis.analysis_id,
        expected_source=analysis.input.source,
        expect_is_current=True,
    )
    diagnostics = None
    if expected_field is None:
        result = await _reconcile_persisted_read_and_handoff(env, **kwargs)
        assert result["lineage_differences"] == 0
    else:
        with pytest.raises(AssertionError, match=re.escape(expected_field)) as rejected:
            await _reconcile_persisted_read_and_handoff(env, **kwargs)
        diagnostics = str(rejected.value)
    _write_evidence(
        "retained_mutation",
        {
            "case": mutation,
            "schema_roundtrip_valid": True,
            "expected_field": expected_field,
            "diagnostics": diagnostics,
            "baseline_views": {
                k: json.loads(serialize_read_contract(v)) for k, v in before.items()
            },
            "actual_views": {
                k: json.loads(serialize_read_contract(v))
                for k, v in (
                    ("historical", historical),
                    ("revision", revision),
                    ("current", current),
                )
            },
            "persisted_analysis": json.loads(serialize_rca_contract(analysis)),
            "fixture_substitutes_used": True,
            "database_access": False,
        },
    )


# ============================================================================
# I1-01: LIVE READINESS + REVISION 1 -> REVISION 2 E2E + EXACT LINEAGE PROOF
# ============================================================================


async def test_i1_01_live_readiness_and_multi_revision_e2e_lineage(
    i1_env: _I1LiveEnvironment,
) -> None:
    """Real incident publication -> isolated Kafka -> ControlledRCARuntime -> stored analysis -> read & handoff."""
    sig1 = _build_anomaly_signal(
        env=i1_env,
        signal_id=uuid5(NAMESPACE_DNS, f"i1-sig1-{i1_env.token}"),
        service="order-service",
        event_time=i1_env.started_at,
        metric="simulated_error_rate",
        score=0.92,
    )
    sig2 = _build_anomaly_signal(
        env=i1_env,
        signal_id=uuid5(NAMESPACE_DNS, f"i1-sig2-{i1_env.token}"),
        service="order-service",
        event_time=i1_env.started_at + timedelta(seconds=18),
        metric="simulated_effective_latency_ms",
        score=0.96,
    )

    # 1. Persist and publish Revision 1 through real Phase 4 onto isolated Kafka.
    pub_rev1 = await _persist_and_publish_revision(
        i1_env,
        signals=[sig1],
        processing_time=i1_env.started_at + timedelta(seconds=5),
        desired_state=CorrelationWindowState.COLLECTING,
    )
    assert pub_rev1["offset"] == 0
    assert pub_rev1["aggregate"].revision == 1
    i1_env.records["pub_rev1"] = pub_rev1

    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        phase4_before_r1 = await _snapshot_pg_tables(
            conn, FOUNDATION_TABLES + PHASE4_TABLES
        )
    finally:
        await conn.close()
    neo4j_before_r1 = await _snapshot_neo4j_inventory()
    telem_before_r1 = await _measure_live_telemetry_digests(
        run_id=i1_env.run_id,
        window_start=i1_env.telemetry_info["window_start"],
        window_end=i1_env.telemetry_info["window_end"],
    )

    # 2. Execute unmodified ControlledRCARuntime on Revision 1 against all 4 real stores.
    group_id = i1_env.register_group("e2e-main")
    i1_env.records["main_group_id"] = group_id
    read_auth = _make_read_auth(tenant_id=i1_env.tenant_id)
    read_verifier = lambda a, c: a == read_auth and c in read_auth.allowed_capabilities  # noqa: E731
    pin_r1, desc_r1 = _build_delivery_pin_and_descriptor(i1_env, published=pub_rev1)
    plan_r1, auth_r1, bundle = _build_invocation_and_authority(
        i1_env,
        consumer_group=group_id,
        start_offset=0,
        end_offset_exclusive=1,
        deliveries=[pin_r1],
    )
    runtime = ControlledRCARuntime(
        repository=REPO_ROOT,
        lock_directory=i1_env.lock_dir,
        bootstrap_servers=i1_env.kafka_bootstrap,
        worker_config=_build_worker_config(i1_env, read_auth=read_auth),
    )
    exec_r1 = await runtime.run(
        plan_r1,
        authority=auth_r1,
        authorization_verifier=lambda a: a == auth_r1,
        bundle=bundle,
        descriptors={0: desc_r1},
        read_authorization_verifier=read_verifier,
    )
    res_r1 = exec_r1.result
    assert res_r1.status == "COMPLETE"
    assert res_r1.cleanup_complete is True
    assert res_r1.deadline_exceeded is False
    assert res_r1.start_position == 0
    assert res_r1.confirmed_next_offset == 1
    assert len(res_r1.deliveries) == 1
    d_r1 = res_r1.deliveries[0]
    assert d_r1.outcome is DeliveryOutcome.COMMITTED_RESULT
    assert d_r1.offset_commit_eligible is True
    assert d_r1.context_queries == 1
    assert d_r1.computation_invocations == 1
    assert d_r1.terminal_analysis_status in (
        AnalysisStatus.COMPLETE,
        AnalysisStatus.AMBIGUOUS,
    )
    assert d_r1.analysis_id is not None
    assert d_r1.request_id == derive_request_id(
        DeliveryRequestIdentity(
            tenant_id=i1_env.tenant_id,
            environment=ENVIRONMENT_NAME,
            publication_event_id=pub_rev1["event_id"],
        )
    )
    assert (
        await _read_group_committed_offset(i1_env.kafka_bootstrap, group_id=group_id)
        == 1
    )
    i1_env.records["rev1_delivery"] = d_r1

    # Verify live provider data actually reached persisted context & no secret/truth leaked.
    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        ctx_row = await conn.fetchrow(
            "SELECT context_payload FROM rca_context_snapshots "
            "WHERE tenant_id = $1 AND incident_id = $2 AND incident_revision = 1",
            i1_env.tenant_id,
            pub_rev1["aggregate"].incident_id,
        )
        assert ctx_row is not None
        ctx_bytes = bytes(ctx_row["context_payload"]).decode("utf-8")
        assert "I1ForbiddenSecretToken99" not in ctx_bytes
        assert "i1-forbidden-fault-marker" not in ctx_bytes
        assert "fault_injected" not in ctx_bytes
        assert "foreign tenant error" not in ctx_bytes
        assert "upstream gateway error" not in ctx_bytes
        ctx_obj = json.loads(ctx_bytes)
        provider_map = {p["provider"]: p for p in ctx_obj["providers"]}
        assert provider_map["topology"]["available"] is True
        assert provider_map["victoriametrics"]["available"] is True
        assert provider_map["victoriametrics"]["reason"] is None
        assert provider_map["opensearch_logs"]["available"] is True
        assert provider_map["opensearch_logs"]["reason"] is None
        assert any(e["provider"] == "victoriametrics" for e in ctx_obj["evidence"])
        assert any(e["provider"] == "opensearch_logs" for e in ctx_obj["evidence"])

        # Zero mutation of Phase 4 + foundation tables.
        phase4_after_r1 = await _snapshot_pg_tables(
            conn, FOUNDATION_TABLES + PHASE4_TABLES
        )
        assert phase4_after_r1 == phase4_before_r1
    finally:
        await conn.close()
    assert await _snapshot_neo4j_inventory() == neo4j_before_r1
    assert (
        await _measure_live_telemetry_digests(
            run_id=i1_env.run_id,
            window_start=i1_env.telemetry_info["window_start"],
            window_end=i1_env.telemetry_info["window_end"],
        )
        == telem_before_r1
    )

    # Exact field-by-field reconciliation for Revision 1.
    lineage_r1 = await _reconcile_persisted_read_and_handoff(
        i1_env,
        analysis_id=d_r1.analysis_id,
        expected_source=pin_r1.source,
        expect_is_current=True,
    )

    # 3. Persist and publish Revision 2 of the SAME incident -> isolated Kafka offset 1.
    pub_rev2 = await _persist_and_publish_revision(
        i1_env,
        signals=[sig1, sig2],
        processing_time=i1_env.started_at + timedelta(seconds=25),
        desired_state=CorrelationWindowState.SETTLING,
        expected_revision=pub_rev1["aggregate"].revision,
        expected_revision_fingerprint=pub_rev1["aggregate"].revision_fingerprint,
    )
    assert pub_rev2["offset"] == 1
    assert pub_rev2["aggregate"].incident_id == pub_rev1["aggregate"].incident_id
    assert pub_rev2["aggregate"].revision == 2
    i1_env.records["pub_rev2"] = pub_rev2

    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        phase4_before_r2 = await _snapshot_pg_tables(
            conn, FOUNDATION_TABLES + PHASE4_TABLES
        )
    finally:
        await conn.close()

    pin_r2, desc_r2 = _build_delivery_pin_and_descriptor(i1_env, published=pub_rev2)
    plan_r2, auth_r2, bundle2 = _build_invocation_and_authority(
        i1_env,
        consumer_group=group_id,
        start_offset=1,
        end_offset_exclusive=2,
        deliveries=[pin_r2],
    )
    exec_r2 = await runtime.run(
        plan_r2,
        authority=auth_r2,
        authorization_verifier=lambda a: a == auth_r2,
        bundle=bundle2,
        descriptors={1: desc_r2},
        read_authorization_verifier=read_verifier,
    )
    res_r2 = exec_r2.result
    assert res_r2.status == "COMPLETE"
    assert res_r2.cleanup_complete is True
    assert res_r2.confirmed_next_offset == 2
    d_r2 = res_r2.deliveries[0]
    assert d_r2.outcome is DeliveryOutcome.COMMITTED_RESULT
    assert d_r2.terminal_analysis_status in (
        AnalysisStatus.COMPLETE,
        AnalysisStatus.AMBIGUOUS,
    )
    assert d_r2.analysis_id is not None
    assert d_r2.analysis_id != d_r1.analysis_id
    assert d_r2.context_queries == 1
    assert d_r2.computation_invocations == 1
    assert (
        await _read_group_committed_offset(i1_env.kafka_bootstrap, group_id=group_id)
        == 2
    )
    i1_env.records["rev2_delivery"] = d_r2

    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        phase4_after_r2 = await _snapshot_pg_tables(
            conn, FOUNDATION_TABLES + PHASE4_TABLES
        )
        assert phase4_after_r2 == phase4_before_r2
        total_analyses = int(
            await conn.fetchval(
                "SELECT count(*) FROM rca_analyses WHERE tenant_id = $1 AND incident_id = $2",
                i1_env.tenant_id,
                pub_rev1["aggregate"].incident_id,
            )
        )
        assert total_analyses == 2
    finally:
        await conn.close()

    # Exact field-by-field reconciliation for Revision 2 (now current) and Revision 1 (now historical).
    lineage_r2 = await _reconcile_persisted_read_and_handoff(
        i1_env,
        analysis_id=d_r2.analysis_id,
        expected_source=pin_r2.source,
        expect_is_current=True,
    )
    lineage_r1_after_r2 = await _reconcile_persisted_read_and_handoff(
        i1_env,
        analysis_id=d_r1.analysis_id,
        expected_source=pin_r1.source,
        expect_is_current=False,
    )

    reader = RCAReadService(i1_env.read_sf)
    history = await reader.list_incident_rca_history(
        query=IncidentRCAHistoryQuery(
            incident_id=pub_rev1["aggregate"].incident_id, page_size=10
        ),
        auth_context=read_auth,
        authorization_verifier=read_verifier,
    )
    assert len(history.items) == 2
    assert [item.incident_revision for item in history.items] == [2, 1]
    assert history.items[0].is_current is True
    assert history.items[1].is_current is False

    _write_evidence(
        "03_e2e_revisions_and_lineage",
        {
            "evidence_category": "LIVE_FOUR_INFRASTRUCTURE",
            "fixture_substitutes_used": False,
            "incident_id": str(pub_rev1["aggregate"].incident_id),
            "consumer_group": group_id,
            "revision_1": {
                "kafka_offset": 0,
                "confirmed_next_offset": res_r1.confirmed_next_offset,
                "delivery": d_r1.model_dump(mode="json"),
                "lineage": lineage_r1,
                "phase4_zero_mutation": phase4_after_r1 == phase4_before_r1,
            },
            "revision_2": {
                "kafka_offset": 1,
                "confirmed_next_offset": res_r2.confirmed_next_offset,
                "delivery": d_r2.model_dump(mode="json"),
                "lineage": lineage_r2,
                "revision_1_historical_reconciliation": lineage_r1_after_r2,
                "phase4_zero_mutation": phase4_after_r2 == phase4_before_r2,
            },
            "history_order_revisions": [
                item.incident_revision for item in history.items
            ],
        },
    )


# ============================================================================
# I1-02: DUPLICATE PHYSICAL DELIVERY & LATE REVISION-1 REPLAY PRESERVATION
# ============================================================================


async def test_i1_02_duplicate_physical_delivery_preserves_semantic_analysis(
    i1_env: _I1LiveEnvironment,
) -> None:
    """Duplicate physical Kafka deliveries preserve exact semantic analysis, handoff eligibility & current revision."""
    pub_rev1 = i1_env.records["pub_rev1"]
    pub_rev2 = i1_env.records["pub_rev2"]
    d_r1 = i1_env.records["rev1_delivery"]
    d_r2 = i1_env.records["rev2_delivery"]
    group_id = i1_env.records["main_group_id"]

    # Produce two byte-identical duplicate physical records on real `aegis.incidents`:
    # - offset 2: duplicate of CURRENT Revision 2 -> RETURNED_RETAINED_RESULT
    # - offset 3: late duplicate of HISTORICAL Revision 1 -> HANDOFF_INELIGIBLE_AFTER_TERMINAL_RESULT (D511-23/28)
    producer = AIOKafkaProducer(bootstrap_servers=i1_env.kafka_bootstrap)
    await producer.start()
    try:
        meta_r2_dup = await producer.send_and_wait(
            INCIDENT_PUBLICATION_TOPIC,
            value=pub_rev2["wire"].value,
            key=pub_rev2["wire"].key,
            headers=list(pub_rev2["wire"].headers),
            partition=0,
        )
        dup_r2_offset = int(meta_r2_dup.offset)
        assert dup_r2_offset == 2

        meta_r1_dup = await producer.send_and_wait(
            INCIDENT_PUBLICATION_TOPIC,
            value=pub_rev1["wire"].value,
            key=pub_rev1["wire"].key,
            headers=list(pub_rev1["wire"].headers),
            partition=0,
        )
        dup_r1_offset = int(meta_r1_dup.offset)
        assert dup_r1_offset == 3
    finally:
        await producer.stop()

    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        counts_before = {
            tbl: int(await conn.fetchval(f"SELECT count(*) FROM {tbl}"))
            for tbl in (
                "rca_requests",
                "rca_analyses",
                "rca_analysis_results",
                "rca_runtime_checkpoints",
            )
        }
        phase4_before = await _snapshot_pg_tables(
            conn, FOUNDATION_TABLES + PHASE4_TABLES
        )
    finally:
        await conn.close()

    dup_r2_wire = RuntimeWireRecord(
        coordinate=RuntimeCoordinate(
            topic=INCIDENT_PUBLICATION_TOPIC, partition=0, offset=dup_r2_offset
        ),
        key=pub_rev2["wire"].key,
        value=pub_rev2["wire"].value,
        headers=pub_rev2["wire"].headers,
    )
    pin_dup_r2, desc_dup_r2 = _build_delivery_pin_and_descriptor(
        i1_env,
        published=pub_rev2,
        offset_override=dup_r2_offset,
        wire_override=dup_r2_wire,
    )
    dup_r1_wire = RuntimeWireRecord(
        coordinate=RuntimeCoordinate(
            topic=INCIDENT_PUBLICATION_TOPIC, partition=0, offset=dup_r1_offset
        ),
        key=pub_rev1["wire"].key,
        value=pub_rev1["wire"].value,
        headers=pub_rev1["wire"].headers,
    )
    pin_dup_r1, desc_dup_r1 = _build_delivery_pin_and_descriptor(
        i1_env,
        published=pub_rev1,
        offset_override=dup_r1_offset,
        wire_override=dup_r1_wire,
    )
    read_auth = _make_read_auth(tenant_id=i1_env.tenant_id)
    read_verifier = lambda a, c: a == read_auth and c in read_auth.allowed_capabilities  # noqa: E731
    plan_dup, auth_dup, bundle = _build_invocation_and_authority(
        i1_env,
        consumer_group=group_id,
        start_offset=dup_r2_offset,
        end_offset_exclusive=dup_r1_offset + 1,
        deliveries=[pin_dup_r2, pin_dup_r1],
    )
    runtime = ControlledRCARuntime(
        repository=REPO_ROOT,
        lock_directory=i1_env.lock_dir,
        bootstrap_servers=i1_env.kafka_bootstrap,
        worker_config=_build_worker_config(i1_env, read_auth=read_auth),
    )
    exec_dup = await runtime.run(
        plan_dup,
        authority=auth_dup,
        authorization_verifier=lambda a: a == auth_dup,
        bundle=bundle,
        descriptors={dup_r2_offset: desc_dup_r2, dup_r1_offset: desc_dup_r1},
        read_authorization_verifier=read_verifier,
    )
    res_dup = exec_dup.result
    assert res_dup.status == "COMPLETE"
    assert res_dup.cleanup_complete is True
    assert res_dup.confirmed_next_offset == dup_r1_offset + 1
    d_dup_r2, d_dup_r1 = res_dup.deliveries
    assert d_dup_r2.outcome is DeliveryOutcome.RETURNED_RETAINED_RESULT
    assert d_dup_r2.request_id == d_r2.request_id
    assert d_dup_r2.analysis_id == d_r2.analysis_id
    assert d_dup_r2.generation == d_r2.generation
    assert d_dup_r2.result_fingerprint == d_r2.result_fingerprint
    assert d_dup_r2.context_queries == 0
    assert d_dup_r2.computation_invocations == 0

    assert d_dup_r1.outcome is DeliveryOutcome.HANDOFF_INELIGIBLE_AFTER_TERMINAL_RESULT
    assert d_dup_r1.request_id == d_r1.request_id
    assert d_dup_r1.analysis_id == d_r1.analysis_id
    assert d_dup_r1.generation == d_r1.generation
    assert d_dup_r1.result_fingerprint == d_r1.result_fingerprint
    assert d_dup_r1.context_queries == 0
    assert d_dup_r1.computation_invocations == 0
    assert (
        await _read_group_committed_offset(i1_env.kafka_bootstrap, group_id=group_id)
        == dup_r1_offset + 1
    )

    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        counts_after = {
            tbl: int(await conn.fetchval(f"SELECT count(*) FROM {tbl}"))
            for tbl in counts_before
        }
        assert counts_after == counts_before
        assert (
            await _snapshot_pg_tables(conn, FOUNDATION_TABLES + PHASE4_TABLES)
            == phase4_before
        )
    finally:
        await conn.close()

    # Current selection must still point to Revision 2 (F511-28P).
    reader = RCAReadService(i1_env.read_sf)
    current = await reader.read_current_incident_rca(
        query=CurrentIncidentRCAQuery(incident_id=pub_rev1["aggregate"].incident_id),
        auth_context=read_auth,
        authorization_verifier=read_verifier,
    )
    assert current.selected_incident_revision == 2
    assert current.selected_analysis_id == d_r2.analysis_id

    # Explicitly separated fixture-substitute control: completed replay of current
    # Revision 2 with unreachable providers succeeds with 0 provider calls and exact semantic parity.
    replay_group = i1_env.register_group("replay-isolated")
    pin_r2_replay, desc_r2_replay = _build_delivery_pin_and_descriptor(
        i1_env, published=pub_rev2
    )
    plan_iso, auth_iso, bundle_iso = _build_invocation_and_authority(
        i1_env,
        consumer_group=replay_group,
        start_offset=1,
        end_offset_exclusive=2,
        deliveries=[pin_r2_replay],
    )
    runtime_iso = ControlledRCARuntime(
        repository=REPO_ROOT,
        lock_directory=i1_env.lock_dir,
        bootstrap_servers=i1_env.kafka_bootstrap,
        worker_config=_build_worker_config(
            i1_env, read_auth=read_auth, use_unreachable_providers=True
        ),
    )
    exec_iso = await runtime_iso.run(
        plan_iso,
        authority=auth_iso,
        authorization_verifier=lambda a: a == auth_iso,
        bundle=bundle_iso,
        descriptors={1: desc_r2_replay},
        read_authorization_verifier=read_verifier,
    )
    d_iso = exec_iso.result.deliveries[0]
    assert exec_iso.result.status == "COMPLETE"
    assert d_iso.outcome is DeliveryOutcome.RETURNED_RETAINED_RESULT
    assert d_iso.analysis_id == d_r2.analysis_id
    assert d_iso.result_fingerprint == d_r2.result_fingerprint
    assert d_iso.context_queries == 0
    assert d_iso.computation_invocations == 0

    _write_evidence(
        "04_duplicate_delivery",
        {
            "live_duplicate_current_revision2": {
                "evidence_category": "LIVE_FOUR_INFRASTRUCTURE",
                "fixture_substitutes_used": False,
                "original_offset": 1,
                "duplicate_offset": dup_r2_offset,
                "original_analysis_id": str(d_r2.analysis_id),
                "duplicate_analysis_id": str(d_dup_r2.analysis_id),
                "original_result_fingerprint": d_r2.result_fingerprint,
                "duplicate_result_fingerprint": d_dup_r2.result_fingerprint,
                "outcome": d_dup_r2.outcome.value,
                "context_queries": d_dup_r2.context_queries,
                "computation_invocations": d_dup_r2.computation_invocations,
            },
            "live_late_duplicate_historical_revision1": {
                "evidence_category": "LIVE_FOUR_INFRASTRUCTURE",
                "fixture_substitutes_used": False,
                "original_offset": 0,
                "duplicate_offset": dup_r1_offset,
                "original_analysis_id": str(d_r1.analysis_id),
                "duplicate_analysis_id": str(d_dup_r1.analysis_id),
                "original_result_fingerprint": d_r1.result_fingerprint,
                "duplicate_result_fingerprint": d_dup_r1.result_fingerprint,
                "outcome": d_dup_r1.outcome.value,
                "context_queries": d_dup_r1.context_queries,
                "computation_invocations": d_dup_r1.computation_invocations,
                "counts_before": counts_before,
                "counts_after": counts_after,
                "current_revision_preserved": current.selected_incident_revision,
                "current_analysis_id_preserved": str(current.selected_analysis_id),
            },
            "unreachable_provider_replay_isolation_control": {
                "evidence_category": "FIXTURE_SUBSTITUTE_REPLAY_ISOLATION_CONTROL",
                "fixture_substitutes_used": True,
                "substitute_description": "Intentionally unreachable provider endpoints (127.0.0.1:1) to prove completed replay never queries Neo4j/VictoriaMetrics/OpenSearch.",
                "consumer_group": replay_group,
                "outcome": d_iso.outcome.value,
                "analysis_id": str(d_iso.analysis_id),
                "result_fingerprint": d_iso.result_fingerprint,
                "context_queries": d_iso.context_queries,
                "computation_invocations": d_iso.computation_invocations,
            },
        },
    )


# ============================================================================
# I1-03: FRESH-PROCESS CRASH AFTER CONTEXT BIND + RESTART RECOVERY
# ============================================================================


async def test_i1_03_fresh_process_crash_after_context_bind_and_restart_recovery(
    i1_env: _I1LiveEnvironment,
) -> None:
    """Real OS process #1 binds live context + checkpoint and crashes (exit 137); fresh OS process #2 recovers."""
    sig_crash = _build_anomaly_signal(
        env=i1_env,
        signal_id=uuid5(NAMESPACE_DNS, f"i1-sig-crash-{i1_env.token}"),
        service="order-service",
        event_time=i1_env.started_at + timedelta(seconds=2),
        metric="simulated_effective_latency_ms",
        score=0.91,
    )
    pub_crash = await _persist_and_publish_revision(
        i1_env,
        signals=[sig_crash],
        processing_time=i1_env.started_at + timedelta(seconds=6),
        desired_state=CorrelationWindowState.COLLECTING,
    )
    crash_offset = int(pub_crash["offset"])
    assert crash_offset == 4
    pin_crash, desc_crash = _build_delivery_pin_and_descriptor(
        i1_env, published=pub_crash
    )
    crash_group = i1_env.register_group("crash-recovery")
    read_auth = _make_read_auth(tenant_id=i1_env.tenant_id)

    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        phase4_before = await _snapshot_pg_tables(
            conn, FOUNDATION_TABLES + PHASE4_TABLES
        )
    finally:
        await conn.close()

    # --- Phase A: Real child process #1 admits, queries LIVE Neo4j/VM/OpenSearch,
    # binds context + checkpoint atomically, and terminates abruptly via os._exit(137).
    phase_a_payload = {
        "bootstrap": i1_env.kafka_bootstrap,
        "offset": crash_offset,
        "postgres_url": i1_env.runtime_async_url,
        "neo4j": _neo4j_params(),
        "metrics_url": _vm_url(),
        "logs_url": _os_config()[0],
        "logs_user": _os_config()[1],
        "logs_password": _os_config()[2],
        "pin": pin_crash.model_dump(mode="json"),
        "descriptor": desc_crash,
    }
    phase_a_script = r"""
import asyncio, json, os, sys
from pathlib import Path
from uuid import uuid4
import httpx
from aiokafka import AIOKafkaConsumer
from aiokafka.structs import TopicPartition
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool
from app.correlation.blast_radius import BlastRadiusPolicy
from app.correlation.config import CorrelationConfig
from app.correlation.handoff import serialize_phase5_handoff
from app.correlation.publication import decode_incident_publication_structural, validate_incident_publication
from app.correlation.topology import TopologySnapshot
from app.correlation.topology_neo4j import Neo4jTopologyProvider
from app.rca.adapters import ScopedEvidenceReader, ScopedMetricReader
from app.rca.config import RCAPolicyConfig
from app.rca.context import PinnedTopologySource, RCAContextAssemblyRequest, RCAContextProviders, assemble_rca_context
from app.rca.identity import derive_request_id
from app.rca.models import DeliveryRequestIdentity
from app.rca.persistence_contracts import (
    BindContextCommand,
    CallerScopeBinding,
    ClaimDisposition,
    ClaimRequestCommand,
)
from app.rca.repository import SqlAlchemyRCARepository
from app.rca.runtime_checkpoint import SqlAlchemyRuntimeCheckpointRepository, build_runtime_checkpoint_payload
from app.rca.runtime_contracts import RuntimeCheckpointPins, RuntimeCoordinate, RuntimeDeliveryPin, RuntimeWireRecord
from app.rca.serialization import validate_rca_input
from app.rca.service import build_delivery_admission_command

async def main():
    cfg = json.loads(sys.stdin.read())
    pin = RuntimeDeliveryPin.model_validate_json(json.dumps(cfg["pin"]))
    desc = cfg["descriptor"]
    snapshot = TopologySnapshot.model_validate_json(json.dumps(desc["snapshot"]))
    corr_cfg = CorrelationConfig.model_validate_json(json.dumps(desc["correlation_config"]))
    blast = BlastRadiusPolicy.model_validate_json(json.dumps(desc["blast_policy"]))
    policy = RCAPolicyConfig.model_validate_json(json.dumps(desc["rca_policy"]))

    consumer = AIOKafkaConsumer(bootstrap_servers=cfg["bootstrap"], enable_auto_commit=False)
    tp = TopicPartition("aegis.incidents", 0)
    await consumer.start()
    try:
        consumer.assign([tp])
        consumer.seek(tp, cfg["offset"])
        raw = None
        while raw is None:
            batch = await consumer.getmany(tp, timeout_ms=500, max_records=1)
            rows = batch.get(tp, ())
            if rows:
                raw = rows[0]
    finally:
        await consumer.stop()

    wire = RuntimeWireRecord(
        coordinate=RuntimeCoordinate(topic="aegis.incidents", partition=0, offset=raw.offset),
        key=raw.key,
        value=raw.value,
        headers=tuple(raw.headers or ()),
    )
    structural = decode_incident_publication_structural(
        raw_key=raw.key, raw_value=raw.value, headers=tuple(raw.headers or ()), require_canonical_bytes=True
    )
    ref = structural.handoff.topology_context.topology_snapshot
    pub = validate_incident_publication(
        raw_key=raw.key,
        raw_value=raw.value,
        headers=tuple(raw.headers or ()),
        snapshot=snapshot,
        expected_topology=ref,
        expected_blast_radius_policy=blast,
        expected_correlation_config=corr_cfg,
        expected_execution_context=structural.execution_context,
        expected_producer_version=pin.expected_producer_version,
        expected_tenant_id=pin.source.tenant_id,
        require_canonical_bytes=True,
    )
    rca_input = validate_rca_input(
        raw_handoff=serialize_phase5_handoff(pub.handoff),
        expected_tenant_id=pin.source.tenant_id,
        expected_environment=pin.source.environment,
        expected_incident_id=pin.source.incident_id,
        expected_revision=pin.source.incident_revision,
        expected_revision_fingerprint=pin.source.incident_revision_fingerprint,
        expected_handoff_fingerprint=pin.source.handoff_fingerprint,
        snapshot=snapshot,
        expected_topology=ref,
        expected_blast_policy=blast,
        execution=pin.execution,
    )
    scope = CallerScopeBinding(
        trusted_tenant_id=pin.source.tenant_id,
        trusted_environment=pin.source.environment,
        expected_incident_id=pin.source.incident_id,
        expected_incident_revision=pin.source.incident_revision,
        expected_incident_revision_fingerprint=pin.source.incident_revision_fingerprint,
        expected_handoff_fingerprint=pin.source.handoff_fingerprint,
    )
    engine = create_async_engine(cfg["postgres_url"], poolclass=NullPool)
    sf = async_sessionmaker(engine, expire_on_commit=False)
    try:
        # 1. Admit + claim with real 5-second PostgreSQL server-clock lease.
        async with sf() as s, s.begin():
            repo = SqlAlchemyRCARepository(s, pin.source.tenant_id)
            await repo.verify_runtime_role_and_isolation()
            await repo.bind_tenant_context()
            adm = await repo.admit_delivery_request(
                command=build_delivery_admission_command(
                    publication_event_id=pub.event_id, rca_input=rca_input
                ),
                caller_scope=scope,
            )
            cl = await repo.claim_request(
                command=ClaimRequestCommand(
                    tenant_id=pin.source.tenant_id,
                    request_id=adm.request.request_id,
                    worker_id="i1-crash-process-1",
                    lease_seconds=5,
                    worker_execution=pin.execution,
                ),
                caller_scope=scope,
            )
            assert cl.disposition is ClaimDisposition.CLAIMED and cl.lease is not None
            claim_token = cl.lease.claim_token

        # 2. Query real live Neo4j + VictoriaMetrics + OpenSearch.
        neo = cfg["neo4j"]
        topo_provider = Neo4jTopologyProvider(
            uri=neo["uri"],
            username=neo["user"],
            password=neo["password"],
            database=neo["database"],
            topology_id=pin.source.topology.topology_id,
            topology_version=pin.source.topology.topology_version,
        )
        async with httpx.AsyncClient(follow_redirects=False) as http_client:
            try:
                assembly = await assemble_rca_context(
                    request=RCAContextAssemblyRequest(
                        raw_handoff=serialize_phase5_handoff(pub.handoff),
                        expected_tenant_id=pin.source.tenant_id,
                        expected_environment=pin.source.environment,
                        expected_incident_id=pin.source.incident_id,
                        expected_revision=pin.source.incident_revision,
                        expected_revision_fingerprint=pin.source.incident_revision_fingerprint,
                        expected_handoff_fingerprint=pin.source.handoff_fingerprint,
                        expected_topology=ref,
                        expected_blast_policy=blast,
                        execution=pin.execution,
                        policy=policy,
                    ),
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(provider=topo_provider),
                        metrics=ScopedMetricReader(cfg["metrics_url"], client=http_client),
                        logs=ScopedEvidenceReader(
                            cfg["logs_url"],
                            user=cfg.get("logs_user"),
                            password=cfg.get("logs_password"),
                            client=http_client,
                        ),
                        changes=ScopedEvidenceReader(
                            cfg["logs_url"],
                            user=cfg.get("logs_user"),
                            password=cfg.get("logs_password"),
                            client=http_client,
                        ),
                    ),
                )
            finally:
                await topo_provider.close()

        # 3. Bind context snapshot + runtime checkpoint in ONE atomic transaction.
        payload = build_runtime_checkpoint_payload(assembly=assembly, wire=wire)
        pins = RuntimeCheckpointPins(
            adm.request.request_id,
            pin.source,
            assembly.context.context_fingerprint,
            payload.assembly_fingerprint,
            pin.execution,
            pin.wire,
        )
        async with sf() as s, s.begin():
            c_repo = SqlAlchemyRuntimeCheckpointRepository(
                s, pin.source.tenant_id, expected=pins, payload=payload
            )
            await c_repo.verify_runtime_role_and_isolation()
            await c_repo.bind_tenant_context()
            await c_repo.bind_context_snapshot(
                command=BindContextCommand(
                    tenant_id=pin.source.tenant_id,
                    request_id=adm.request.request_id,
                    claim_token=claim_token,
                    context=assembly.context,
                ),
                caller_scope=scope,
            )

        out = {
            "pid": os.getpid(),
            "request_id": str(adm.request.request_id),
            "context_fingerprint": assembly.context.context_fingerprint,
            "assembly_fingerprint": payload.assembly_fingerprint,
            "evidence_count": len(assembly.context.evidence),
            "crashed_before_compute_and_offset_commit": True,
        }
        sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
        sys.stdout.flush()
    finally:
        await engine.dispose()
    # Abrupt simulated crash before registration/compute/offset-commit.
    os._exit(137)

asyncio.run(main())
"""
    base_python = getattr(sys, "_base_executable", sys.executable)
    child_paths = [
        str(BACKEND_DIR),
        sysconfig.get_path("purelib"),
        sysconfig.get_path("platlib"),
    ]
    path_bootstrap = f"import sys; sys.path[:0] = {child_paths!r}\n"

    t_a_start = time.monotonic_ns()
    proc_a = subprocess.Popen(
        [base_python, "-I", "-B", "-c", path_bootstrap + phase_a_script],
        cwd=str(BACKEND_DIR),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stdout_a, stderr_a = await asyncio.to_thread(
        proc_a.communicate, json.dumps(phase_a_payload).encode("utf-8"), 45
    )
    elapsed_a = time.monotonic_ns() - t_a_start
    assert (
        proc_a.returncode == 137
    ), f"Expected crash exit 137, got {proc_a.returncode}: {stderr_a.decode('utf-8', 'replace')}"
    phase_a_out = json.loads(stdout_a.decode("utf-8").strip().splitlines()[-1])
    pid_a = int(phase_a_out["pid"])
    assert pid_a == proc_a.pid
    req_id_crash = UUID(phase_a_out["request_id"])

    # Verify post-crash durable DB state & unsettled Kafka offset.
    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        req_row = await conn.fetchrow(
            "SELECT request_state, bound_context_fingerprint, analysis_id "
            "FROM rca_requests WHERE tenant_id = $1 AND request_id = $2",
            i1_env.tenant_id,
            req_id_crash,
        )
        assert req_row is not None
        assert req_row["request_state"] == "context_bound"
        assert (
            req_row["bound_context_fingerprint"] == phase_a_out["context_fingerprint"]
        )
        assert req_row["analysis_id"] is None
        ckpt_cnt = int(
            await conn.fetchval(
                "SELECT count(*) FROM rca_runtime_checkpoints "
                "WHERE tenant_id = $1 AND request_id = $2",
                i1_env.tenant_id,
                req_id_crash,
            )
        )
        assert ckpt_cnt == 1
        res_cnt = int(
            await conn.fetchval(
                "SELECT count(*) FROM rca_analysis_results r "
                "JOIN rca_analyses a ON a.tenant_id = r.tenant_id AND a.analysis_id = r.analysis_id "
                "WHERE r.tenant_id = $1 AND a.incident_id = $2",
                i1_env.tenant_id,
                pub_crash["aggregate"].incident_id,
            )
        )
        assert res_cnt == 0
    finally:
        await conn.close()
    assert (
        await _read_group_committed_offset(i1_env.kafka_bootstrap, group_id=crash_group)
        is None
    )

    # Wait for the real 5-second PostgreSQL server-clock claim lease to expire naturally.
    await asyncio.sleep(5.5)

    # --- Phase B: Fresh OS process #2 runs unmodified ControlledRCARuntime.run(...)
    # with intentionally unreachable providers to prove checkpoint-only restoration!
    plan_b, auth_b, bundle_b = _build_invocation_and_authority(
        i1_env,
        consumer_group=crash_group,
        start_offset=crash_offset,
        end_offset_exclusive=crash_offset + 1,
        deliveries=[pin_crash],
    )
    phase_b_payload = {
        "repository": str(REPO_ROOT),
        "lock_directory": str(i1_env.lock_dir),
        "bootstrap_servers": i1_env.kafka_bootstrap,
        "worker_config": _build_worker_config(
            i1_env, read_auth=read_auth, use_unreachable_providers=True
        ),
        "plan": plan_b.model_dump(mode="json"),
        "bundle": bundle_b.model_dump(mode="json"),
        "authority": {
            "operator_id": auth_b.operator_id,
            "tenant_id": str(auth_b.tenant_id),
            "environment": auth_b.environment,
            "host_id": auth_b.host_id,
            "cluster_id": auth_b.cluster_id,
            "consumer_group": auth_b.consumer_group,
            "expected_plan_sha256": auth_b.expected_plan_sha256,
            "expected_executor_bundle_sha256": auth_b.expected_executor_bundle_sha256,
        },
        "read_auth": read_auth.model_dump(mode="json"),
        "descriptor": desc_crash,
        "offset": crash_offset,
    }
    phase_b_script = r"""
import asyncio, json, os, sys
from pathlib import Path
from uuid import UUID
from app.rca.read_contracts import ReadAuthorizationContext
from app.rca.runtime import ControlledRCARuntime
from app.rca.runtime_contracts import (
    ControlledRCAInvocation,
    RuntimeSourceBundle,
    TrustedRuntimeAuthority,
)

async def main():
    cfg = json.loads(sys.stdin.read())
    plan = ControlledRCAInvocation.model_validate_json(json.dumps(cfg["plan"]))
    bundle = RuntimeSourceBundle.model_validate_json(json.dumps(cfg["bundle"]))
    read_auth = ReadAuthorizationContext.model_validate_json(json.dumps(cfg["read_auth"]))
    a = cfg["authority"]
    authority = TrustedRuntimeAuthority(
        operator_id=a["operator_id"],
        tenant_id=UUID(a["tenant_id"]),
        environment=a["environment"],
        host_id=a["host_id"],
        cluster_id=a["cluster_id"],
        consumer_group=a["consumer_group"],
        expected_plan_sha256=a["expected_plan_sha256"],
        expected_executor_bundle_sha256=a["expected_executor_bundle_sha256"],
    )
    runtime = ControlledRCARuntime(
        repository=Path(cfg["repository"]),
        lock_directory=Path(cfg["lock_directory"]),
        bootstrap_servers=cfg["bootstrap_servers"],
        worker_config=cfg["worker_config"],
    )
    execution = await runtime.run(
        plan,
        authority=authority,
        authorization_verifier=lambda candidate: candidate == authority,
        bundle=bundle,
        descriptors={int(cfg["offset"]): cfg["descriptor"]},
        read_authorization_verifier=lambda ctx, cap: ctx == read_auth and cap in read_auth.allowed_capabilities,
    )
    out = {
        "pid": os.getpid(),
        "result": execution.result.model_dump(mode="json"),
        "observations": list(execution.observations),
        "counters_finalized": execution.counters_finalized,
    }
    sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
    sys.stdout.flush()

asyncio.run(main())
"""
    # Launch Phase B via the active Poetry venv executable so IsolatedDeliveryWorker's
    # sysconfig purelib/platlib resolves virtualenv packages inside the child.
    t_b_start = time.monotonic_ns()
    proc_b = subprocess.Popen(
        [sys.executable, "-B", "-c", phase_b_script],
        cwd=str(BACKEND_DIR),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stdout_b, stderr_b = await asyncio.to_thread(
        proc_b.communicate, json.dumps(phase_b_payload).encode("utf-8"), 60
    )
    elapsed_b = time.monotonic_ns() - t_b_start
    assert (
        proc_b.returncode == 0
    ), f"Recovery process failed (rc={proc_b.returncode}): {stderr_b.decode('utf-8', 'replace')}"
    phase_b_out = json.loads(stdout_b.decode("utf-8").strip().splitlines()[-1])
    pid_b = int(phase_b_out["pid"])
    assert pid_b > 0 and pid_b != pid_a and pid_b != os.getpid()

    res_b = phase_b_out["result"]
    assert (
        res_b["status"] == "COMPLETE"
    ), f"Phase B recovery failed: {res_b} obs={phase_b_out.get('observations')}"
    assert res_b["cleanup_complete"] is True
    assert res_b["confirmed_next_offset"] == crash_offset + 1
    d_b = res_b["deliveries"][0]
    assert d_b["outcome"] == DeliveryOutcome.COMMITTED_RESULT.value
    assert d_b["request_id"] == str(req_id_crash)
    assert d_b["context_queries"] == 0
    assert d_b["computation_invocations"] == 1
    assert d_b["terminal_analysis_status"] in (
        AnalysisStatus.COMPLETE.value,
        AnalysisStatus.AMBIGUOUS.value,
    )
    assert (
        await _read_group_committed_offset(i1_env.kafka_bootstrap, group_id=crash_group)
        == crash_offset + 1
    )

    recovered_analysis_id = UUID(d_b["analysis_id"])
    lineage_recovered = await _reconcile_persisted_read_and_handoff(
        i1_env,
        analysis_id=recovered_analysis_id,
        expected_source=pin_crash.source,
        expect_is_current=True,
    )

    # Independently verify recovered analysis matches direct E1 computation on checkpoint.
    scope = CallerScopeBinding(
        trusted_tenant_id=pin_crash.source.tenant_id,
        trusted_environment=pin_crash.source.environment,
        expected_incident_id=pin_crash.source.incident_id,
        expected_incident_revision=pin_crash.source.incident_revision,
        expected_incident_revision_fingerprint=pin_crash.source.incident_revision_fingerprint,
        expected_handoff_fingerprint=pin_crash.source.handoff_fingerprint,
    )
    async with i1_env.runtime_sf() as session, session.begin():
        base_repo = SqlAlchemyRCARepository(session, i1_env.tenant_id)
        await base_repo.verify_runtime_role_and_isolation()
        await base_repo.bind_tenant_context()
        req_saved = await base_repo.load_request(
            request_id=req_id_crash, caller_scope=scope
        )
        assert req_saved is not None and req_saved.bound_context_fingerprint is not None
        reg_saved = await base_repo.load_analysis(
            analysis_id=recovered_analysis_id, caller_scope=scope
        )
        assert reg_saved is not None
        ctx_saved = await base_repo.load_context_snapshot(
            incident_id=pin_crash.source.incident_id,
            incident_revision=pin_crash.source.incident_revision,
            context_fingerprint=req_saved.bound_context_fingerprint,
            caller_scope=scope,
        )
        assert ctx_saved is not None
        asm_fp = await session.scalar(
            select(RCARuntimeCheckpointRecord.assembly_fingerprint).where(
                RCARuntimeCheckpointRecord.tenant_id == i1_env.tenant_id,
                RCARuntimeCheckpointRecord.request_id == req_id_crash,
            )
        )
        assert asm_fp is not None
        ckpt_pins = RuntimeCheckpointPins(
            req_id_crash,
            pin_crash.source,
            req_saved.bound_context_fingerprint,
            asm_fp,
            req_saved.rca_input.execution,
            pin_crash.wire,
        )
        ckpt_repo = SqlAlchemyRuntimeCheckpointRepository(
            session, i1_env.tenant_id, expected=ckpt_pins
        )
        retained_assembly = await ckpt_repo.load_runtime_checkpoint(
            request_id=req_id_crash, caller_scope=scope
        )
        persisted_result = await base_repo.load_analysis_result(
            analysis_id=recovered_analysis_id, expected_analysis=reg_saved
        )
        assert persisted_result is not None

    from app.rca.persistence_contracts import ClaimLease, RequestState
    from app.rca.service import AnalysisComputationInput

    req_for_e1 = req_saved.model_copy(
        update={
            "request_state": RequestState.ANALYSIS_LINKED,
            "lease": ClaimLease(
                claim_token=uuid4(),
                claimed_by="i1-direct-e1-check",
                claimed_at=req_saved.created_at,
                claim_expires_at=req_saved.created_at + timedelta(seconds=35),
            ),
        }
    )
    direct_out = compute_analysis(
        AnalysisComputationInput(
            request=req_for_e1,
            analysis_registration=reg_saved,
            bound_context=ctx_saved,
        ),
        checkpoint=retained_assembly,
        expected=ckpt_pins,
        executed_source_bundle_sha256=i1_env.source_bundle_sha256,
    )
    assert serialize_rca_contract(direct_out.analysis) == serialize_rca_contract(
        persisted_result.analysis
    )

    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        assert (
            await _snapshot_pg_tables(conn, FOUNDATION_TABLES + PHASE4_TABLES)
            == phase4_before
        )
    finally:
        await conn.close()

    _write_evidence(
        "05_fresh_process_crash_restart",
        {
            "phase_a_live_bind_and_crash": {
                "evidence_category": "LIVE_FOUR_INFRASTRUCTURE",
                "fixture_substitutes_used": False,
                "pid": pid_a,
                "exit_code": proc_a.returncode,
                "elapsed_ns": elapsed_a,
                "kafka_offset": crash_offset,
                "output": phase_a_out,
                "stdout": _write_raw_stream(
                    "crash_restart", "phase_a_stdout.bin", stdout_a
                ),
                "stderr": _write_raw_stream(
                    "crash_restart", "phase_a_stderr.bin", stderr_a
                ),
            },
            "phase_b_fresh_process_recovery": {
                "evidence_category": "LIVE_KAFKA_AND_PG_WITH_UNREACHABLE_PROVIDER_ISOLATION",
                "fixture_substitutes_used": True,
                "substitute_description": "Real isolated Kafka + real PostgreSQL checkpoint; provider endpoints set to 127.0.0.1:1 to prove recovery uses stored checkpoint with zero provider refetch.",
                "pid": pid_b,
                "distinct_os_pid": pid_b != pid_a,
                "exit_code": proc_b.returncode,
                "elapsed_ns": elapsed_b,
                "consumer_group": crash_group,
                "confirmed_next_offset": res_b["confirmed_next_offset"],
                "delivery": d_b,
                "direct_e1_byte_identical": True,
                "lineage": lineage_recovered,
                "stdout": _write_raw_stream(
                    "crash_restart", "phase_b_stdout.bin", stdout_b
                ),
                "stderr": _write_raw_stream(
                    "crash_restart", "phase_b_stderr.bin", stderr_b
                ),
            },
        },
    )


# ============================================================================
# I1-04: NEGATIVE LIVE BOUNDARIES & OWNED-RESOURCE CLEANUP GUARD
# ============================================================================


async def test_i1_04_live_negative_boundaries_and_owned_cleanup_guard(
    i1_env: _I1LiveEnvironment,
) -> None:
    """Poison Kafka wire, uncommitted Phase 4 anchor, cluster mismatch readiness, and cleanup guard (F511-24N)."""
    pub_rev1 = i1_env.records["pub_rev1"]
    read_auth = _make_read_auth(tenant_id=i1_env.tenant_id)
    read_verifier = lambda a, c: a == read_auth and c in read_auth.allowed_capabilities  # noqa: E731

    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        req_count_before = int(await conn.fetchval("SELECT count(*) FROM rca_requests"))
        phase4_before = await _snapshot_pg_tables(
            conn, FOUNDATION_TABLES + PHASE4_TABLES
        )
    finally:
        await conn.close()

    # 1. Poison non-canonical record on real isolated `aegis.incidents` (offset 4).
    producer = AIOKafkaProducer(bootstrap_servers=i1_env.kafka_bootstrap)
    await producer.start()
    try:
        poison_meta = await producer.send_and_wait(
            INCIDENT_PUBLICATION_TOPIC,
            value=b"{ not-valid-json",
            key=pub_rev1["wire"].key,
            headers=list(pub_rev1["wire"].headers),
            partition=0,
        )
        poison_offset = int(poison_meta.offset)
        assert poison_offset == 5

        # 2. Valid wire for an UNCOMMITTED Phase 4 anchor (no row in `incidents` / `incident_publication_intents`).
        uncommitted_inc = IncidentAggregate.create(
            incident_id=uuid5(NAMESPACE_DNS, f"i1-uncommitted-{i1_env.token}"),
            incident_number=f"INC-UNCOMMITTED-{i1_env.token.upper()}",
            tenant_id=i1_env.tenant_id,
            environment=ENVIRONMENT_NAME,
            revision=1,
            status=IncidentStatus.OPEN,
            correlation_state=CorrelationWindowState.COLLECTING,
            severity=EventSeverity.ERROR,
            severity_policy_version="max-member-severity/v1",
            primary_service="order-service",
            affected_services=("order-service",),
            signal_references=(
                IncidentSignalReference(
                    signal_id=uuid5(NAMESPACE_DNS, f"i1-unc-sig-{i1_env.token}"),
                    semantic_fingerprint="9" * 64,
                    tenant_id=i1_env.tenant_id,
                    environment=ENVIRONMENT_NAME,
                    service="order-service",
                    event_time=i1_env.started_at,
                    severity=EventSeverity.ERROR,
                    anomaly_score=0.88,
                ),
            ),
            correlation_evidence=(),
            started_at=i1_env.started_at,
            last_seen_at=i1_env.started_at + timedelta(seconds=10),
            created_at=i1_env.started_at,
            updated_at=i1_env.started_at + timedelta(seconds=10),
            topology_snapshot=i1_env.topology_ref,
        )
        unc_handoff = build_phase5_handoff(
            incident=uncommitted_inc,
            snapshot=i1_env.topology_snapshot,
            expected_topology=i1_env.topology_ref,
            policy=_pinned_blast_policy(),
            as_of=uncommitted_inc.updated_at,
        )
        unc_pub = build_incident_publication_from_handoff(
            handoff=unc_handoff,
            correlation_config=_pinned_correlation_config(),
            execution_context=TelemetryExecutionContext(
                run_id=i1_env.run_id,
                scenario_id="i1-uncommitted-anchor",
                scenario_version="1.0",
                reproducibility_key=f"i1-unc-{i1_env.token}",
                seed=51102,
            ),
            snapshot=i1_env.topology_snapshot,
            expected_topology=i1_env.topology_ref,
            expected_blast_radius_policy=_pinned_blast_policy(),
        )
        unc_meta = await producer.send_and_wait(
            INCIDENT_PUBLICATION_TOPIC,
            value=unc_pub.kafka_value,
            key=unc_pub.kafka_key,
            headers=list(unc_pub.kafka_headers),
            partition=0,
        )
        unc_offset = int(unc_meta.offset)
        assert unc_offset == 6
    finally:
        await producer.stop()

    # Check 1: Poison wire stops unsettled with 0 commits and 0 DB mutations.
    poison_group = i1_env.register_group("neg-poison")
    pin_poison, desc_poison = _build_delivery_pin_and_descriptor(
        i1_env, published=pub_rev1, offset_override=poison_offset
    )
    plan_poison, auth_poison, bundle = _build_invocation_and_authority(
        i1_env,
        consumer_group=poison_group,
        start_offset=poison_offset,
        end_offset_exclusive=poison_offset + 1,
        deliveries=[pin_poison],
    )
    runtime = ControlledRCARuntime(
        repository=REPO_ROOT,
        lock_directory=i1_env.lock_dir,
        bootstrap_servers=i1_env.kafka_bootstrap,
        worker_config=_build_worker_config(i1_env, read_auth=read_auth),
    )
    exec_poison = await runtime.run(
        plan_poison,
        authority=auth_poison,
        authorization_verifier=lambda a: a == auth_poison,
        bundle=bundle,
        descriptors={poison_offset: desc_poison},
        read_authorization_verifier=read_verifier,
    )
    assert exec_poison.result.status == "STOPPED_UNSETTLED"
    assert exec_poison.result.cleanup_complete is True
    assert exec_poison.result.confirmed_next_offset == poison_offset
    assert exec_poison.result.deliveries[0].outcome is DeliveryOutcome.INPUT_REJECTED
    assert exec_poison.result.deliveries[0].offset_commit_eligible is False
    assert (
        await _read_group_committed_offset(
            i1_env.kafka_bootstrap, group_id=poison_group
        )
        is None
    )

    # Check 2: Uncommitted Phase 4 anchor stops unsettled with 0 commits and 0 requests.
    unc_wire = RuntimeWireRecord(
        coordinate=RuntimeCoordinate(
            topic=INCIDENT_PUBLICATION_TOPIC, partition=0, offset=unc_offset
        ),
        key=unc_pub.kafka_key,
        value=unc_pub.kafka_value,
        headers=unc_pub.kafka_headers,
    )
    unc_published = {
        "aggregate": uncommitted_inc,
        "publication": unc_pub,
        "wire": unc_wire,
        "offset": unc_offset,
        "event_id": unc_pub.event_id,
    }
    pin_unc, desc_unc = _build_delivery_pin_and_descriptor(
        i1_env, published=unc_published
    )
    unc_group = i1_env.register_group("neg-uncommitted")
    plan_unc, auth_unc, bundle_unc = _build_invocation_and_authority(
        i1_env,
        consumer_group=unc_group,
        start_offset=unc_offset,
        end_offset_exclusive=unc_offset + 1,
        deliveries=[pin_unc],
    )
    exec_unc = await runtime.run(
        plan_unc,
        authority=auth_unc,
        authorization_verifier=lambda a: a == auth_unc,
        bundle=bundle_unc,
        descriptors={unc_offset: desc_unc},
        read_authorization_verifier=read_verifier,
    )
    assert exec_unc.result.status == "STOPPED_UNSETTLED"
    assert exec_unc.result.cleanup_complete is True
    assert exec_unc.result.confirmed_next_offset == unc_offset
    assert exec_unc.result.deliveries[0].outcome is DeliveryOutcome.INPUT_REJECTED
    assert exec_unc.result.deliveries[0].offset_commit_eligible is False
    assert (
        await _read_group_committed_offset(i1_env.kafka_bootstrap, group_id=unc_group)
        is None
    )

    # Check 3: Live Kafka cluster_id mismatch rejected during readiness BEFORE consume.
    bad_group = i1_env.register_group("neg-cluster")
    plan_bad, auth_bad, bundle_bad = _build_invocation_and_authority(
        i1_env,
        consumer_group=bad_group,
        start_offset=0,
        end_offset_exclusive=1,
        deliveries=[_build_delivery_pin_and_descriptor(i1_env, published=pub_rev1)[0]],
        cluster_id_override="wrong-isolated-cluster-id",
    )
    exec_bad = await runtime.run(
        plan_bad,
        authority=auth_bad,
        authorization_verifier=lambda a: a == auth_bad,
        bundle=bundle_bad,
        descriptors={0: desc_poison},
        read_authorization_verifier=read_verifier,
    )
    assert exec_bad.result.status == "STARTUP_FAILED"
    assert exec_bad.result.cleanup_complete is True
    assert exec_bad.result.deliveries == ()
    assert exec_bad.observations[-1]["failure"]["reason"] == (
        RuntimeReason.READINESS_REJECTED.value
    )

    # Check 4: F511-24N cleanup guard refuses non-owned shared resources.
    rejected_targets: list[str] = []
    for kind, target in (
        ("pg_database", "aegisops"),
        ("pg_role", "aegisops"),
        ("kafka_container", "aegisops-kafka"),
        ("kafka_group", "aegis-metrics-consumer-group-v1"),
        ("neo4j_topology_id", str(canonical_topology_id())),
    ):
        with pytest.raises(ValueError, match="CLEANUP_TARGET_REJECTED"):
            i1_env.owned.assert_owned(kind, target)
        rejected_targets.append(f"{kind}:{target}")

    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        assert int(await conn.fetchval("SELECT count(*) FROM rca_requests")) == (
            req_count_before
        )
        assert (
            await _snapshot_pg_tables(conn, FOUNDATION_TABLES + PHASE4_TABLES)
            == phase4_before
        )
    finally:
        await conn.close()

    _write_evidence(
        "06_negative_controls",
        {
            "poison_wire": {
                "offset": poison_offset,
                "status": exec_poison.result.status,
                "outcome": exec_poison.result.deliveries[0].outcome.value,
                "offset_commit_eligible": exec_poison.result.deliveries[
                    0
                ].offset_commit_eligible,
                "confirmed_next_offset": exec_poison.result.confirmed_next_offset,
                "cleanup_complete": exec_poison.result.cleanup_complete,
            },
            "uncommitted_phase4_anchor": {
                "offset": unc_offset,
                "status": exec_unc.result.status,
                "outcome": exec_unc.result.deliveries[0].outcome.value,
                "offset_commit_eligible": exec_unc.result.deliveries[
                    0
                ].offset_commit_eligible,
                "confirmed_next_offset": exec_unc.result.confirmed_next_offset,
                "cleanup_complete": exec_unc.result.cleanup_complete,
            },
            "readiness_cluster_mismatch": {
                "status": exec_bad.result.status,
                "deliveries": len(exec_bad.result.deliveries),
                "reason": exec_bad.observations[-1]["failure"]["reason"],
                "cleanup_complete": exec_bad.result.cleanup_complete,
            },
            "f511_24n_cleanup_guard_rejected_shared_targets": rejected_targets,
            "request_delta": 0,
            "phase4_zero_mutation": True,
        },
    )


async def test_i1_05_crash_after_result_commit_before_offset_settlement(
    i1_env: _I1LiveEnvironment,
) -> None:
    """Abrupt commit-boundary crash, then same-group replay of the durable result."""
    from tests.test_rca_persistence_schema_integration import RCA_TABLES

    signal = _build_anomaly_signal(
        env=i1_env,
        signal_id=uuid5(NAMESPACE_DNS, f"i1-post-result-{i1_env.token}"),
        service="order-service",
        event_time=i1_env.started_at + timedelta(seconds=3),
        metric="simulated_effective_latency_ms",
        score=0.91,
    )
    published = await _persist_and_publish_revision(
        i1_env,
        signals=[signal],
        processing_time=i1_env.started_at + timedelta(seconds=7),
        desired_state=CorrelationWindowState.COLLECTING,
    )
    offset = int(published["offset"])
    pin, descriptor = _build_delivery_pin_and_descriptor(i1_env, published=published)
    group = i1_env.register_group("post-result-crash")
    read_auth = _make_read_auth(tenant_id=i1_env.tenant_id)
    plan, authority, bundle = _build_invocation_and_authority(
        i1_env,
        consumer_group=group,
        start_offset=offset,
        end_offset_exclusive=offset + 1,
        deliveries=[pin],
    )
    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        phase4_before = await _snapshot_pg_tables(
            conn, FOUNDATION_TABLES + PHASE4_TABLES
        )
    finally:
        await conn.close()
    payload = {
        "repository": str(REPO_ROOT),
        "lock_directory": str(i1_env.lock_dir),
        "bootstrap_servers": i1_env.kafka_bootstrap,
        "worker_config": _build_worker_config(i1_env, read_auth=read_auth),
        "plan": plan.model_dump(mode="json"),
        "bundle": bundle.model_dump(mode="json"),
        "authority": {
            "operator_id": authority.operator_id,
            "tenant_id": str(authority.tenant_id),
            "environment": authority.environment,
            "host_id": authority.host_id,
            "cluster_id": authority.cluster_id,
            "consumer_group": authority.consumer_group,
            "expected_plan_sha256": authority.expected_plan_sha256,
            "expected_executor_bundle_sha256": authority.expected_executor_bundle_sha256,
        },
        "read_auth": read_auth.model_dump(mode="json"),
        "offset": offset,
        "descriptor": descriptor,
        "crash": True,
    }
    child_script = r"""
import asyncio, json, os, sys
from pathlib import Path
from uuid import UUID
from app.rca.read_contracts import ReadAuthorizationContext
from app.rca.runtime import ControlledRCARuntime, KafkaBroker
from app.rca.runtime_contracts import ControlledRCAInvocation, RuntimeSourceBundle, TrustedRuntimeAuthority

async def main():
    cfg = json.loads(sys.stdin.read())
    plan = ControlledRCAInvocation.model_validate_json(json.dumps(cfg["plan"]))
    bundle = RuntimeSourceBundle.model_validate_json(json.dumps(cfg["bundle"]))
    read_auth = ReadAuthorizationContext.model_validate_json(json.dumps(cfg["read_auth"]))
    a = dict(cfg["authority"]); a["tenant_id"] = UUID(a["tenant_id"])
    authority = TrustedRuntimeAuthority(**a)
    runtime = ControlledRCARuntime(
        repository=Path(cfg["repository"]), lock_directory=Path(cfg["lock_directory"]),
        bootstrap_servers=cfg["bootstrap_servers"], worker_config=cfg["worker_config"],
    )
    if cfg["crash"]:
        # Test-only fault injection at the first broker commit call. The real
        # worker has returned only after its durable commit and read/handoff checks.
        async def crash_before_commit(self, next_offset):
            worker = next(r.handle for r in runtime.resources if r.name == "delivery_worker")
            print(json.dumps({"pid": os.getpid(), "worker_pid": worker.process.pid,
                              "next_offset": next_offset,
                              "failpoint": "AFTER_RESULT_COMMIT_BEFORE_OFFSET_SETTLEMENT"}), flush=True)
            os._exit(137)
        KafkaBroker.commit = crash_before_commit
    execution = await runtime.run(
        plan, authority=authority, authorization_verifier=lambda a: a == authority,
        bundle=bundle, descriptors={cfg["offset"]: cfg["descriptor"]},
        read_authorization_verifier=lambda a, c: a == read_auth and c in read_auth.allowed_capabilities,
    )
    print(json.dumps({"pid": os.getpid(), "result": execution.result.model_dump(mode="json"),
                      "observations": list(execution.observations),
                      "counters_finalized": execution.counters_finalized}), flush=True)

asyncio.run(main())
"""
    # Direct base interpreter avoids Windows virtualenv redirector PID ambiguity;
    # restore the qualified venv prefix so the runtime's own worker inherits it.
    bootstrap = (
        f"import sys; sys.prefix = sys.exec_prefix = {sys.prefix!r}; "
        f"sys.path[:0] = {[str(BACKEND_DIR), sysconfig.get_path('purelib'), sysconfig.get_path('platlib')]!r}\n"
    )
    captures = []

    async def launch(phase, cfg, expected_exit):
        started = datetime.now(timezone.utc).isoformat()
        tick = time.monotonic_ns()
        proc = subprocess.Popen(
            [
                getattr(sys, "_base_executable", sys.executable),
                "-I",
                "-B",
                "-c",
                bootstrap + child_script,
            ],
            cwd=str(BACKEND_DIR),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.to_thread(
                proc.communicate, _canonical_json(cfg), 75
            )
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = await asyncio.to_thread(proc.communicate)
            _write_raw_stream("post_result_crash", f"{phase}_stdout.bin", stdout)
            _write_raw_stream("post_result_crash", f"{phase}_stderr.bin", stderr)
            raise
        captured = {
            "phase": phase,
            "pid": proc.pid,
            "started_utc": started,
            "ended_utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_ns": time.monotonic_ns() - tick,
            "exit_code": proc.returncode,
            "stdout": _write_raw_stream(
                "post_result_crash", f"{phase}_stdout.bin", stdout
            ),
            "stderr": _write_raw_stream(
                "post_result_crash", f"{phase}_stderr.bin", stderr
            ),
        }
        captures.append(captured)
        _write_evidence("08_post_result_child_captures", captures)
        assert (
            proc.returncode == expected_exit
        ), f"{phase} failed: {stdout.decode()} {stderr.decode()}"
        out = json.loads(stdout.decode().strip().splitlines()[-1])
        assert out["pid"] == proc.pid
        return out

    crashed = await launch("commit_boundary_crash", payload, 137)
    assert crashed["next_offset"] == offset + 1

    # The orphaned fixed worker sees EOF on its parent's private IPC pipe and
    # closes its owned resources. Check that exact PID, without sending a signal.
    def worker_running(pid):
        if sys.platform == "win32":
            import ctypes
            from ctypes import wintypes

            api = ctypes.WinDLL("kernel32", use_last_error=True)
            api.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            api.OpenProcess.restype = wintypes.HANDLE
            api.GetExitCodeProcess.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.DWORD),
            ]
            api.CloseHandle.argtypes = [wintypes.HANDLE]
            handle = api.OpenProcess(0x1000, False, pid)
            if not handle:
                assert ctypes.get_last_error() == 87
                return False
            try:
                code = wintypes.DWORD()
                assert api.GetExitCodeProcess(handle, ctypes.byref(code))
                return code.value == 259
            finally:
                api.CloseHandle(handle)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        return True

    limit = time.monotonic() + 10
    while worker_running(crashed["worker_pid"]) and time.monotonic() < limit:
        await asyncio.sleep(0.1)
    assert not worker_running(crashed["worker_pid"])

    request_id = derive_request_id(
        DeliveryRequestIdentity(
            tenant_id=pin.source.tenant_id,
            environment=pin.source.environment,
            publication_event_id=published["event_id"],
        )
    )
    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        row = await conn.fetchrow(
            "SELECT q.request_state, q.analysis_id, a.generation, r.result_fingerprint, r.analysis_payload "
            "FROM rca_requests q JOIN rca_analyses a USING (tenant_id, analysis_id) "
            "JOIN rca_analysis_results r USING (tenant_id, analysis_id) "
            "WHERE q.tenant_id=$1 AND q.request_id=$2",
            i1_env.tenant_id,
            request_id,
        )
        assert row is not None
        retained = deserialize_rca_contract(bytes(row["analysis_payload"]), RCAAnalysis)
        assert retained.analysis_id == row["analysis_id"]
        assert retained.generation == row["generation"]
        assert retained.result_fingerprint == row["result_fingerprint"]
        checkpoint_count = await conn.fetchval(
            "SELECT count(*) FROM rca_runtime_checkpoints WHERE tenant_id=$1 AND request_id=$2",
            i1_env.tenant_id,
            request_id,
        )
        assert checkpoint_count == 1
        before_replay = await _snapshot_pg_tables(
            conn, RCA_TABLES + ("rca_runtime_checkpoints",)
        )
        assert (
            await _snapshot_pg_tables(conn, FOUNDATION_TABLES + PHASE4_TABLES)
            == phase4_before
        )
    finally:
        await conn.close()
    unsettled = await _read_group_committed_offset(
        i1_env.kafka_bootstrap, group_id=group
    )
    assert unsettled is None
    lineage_before = await _reconcile_persisted_read_and_handoff(
        i1_env,
        analysis_id=retained.analysis_id,
        expected_source=pin.source,
        expect_is_current=True,
    )
    payload.update(
        crash=False,
        worker_config=_build_worker_config(
            i1_env,
            read_auth=read_auth,
            use_unreachable_providers=True,
        ),
    )
    recovered = await launch("same_group_retained_recovery", payload, 0)
    assert recovered["pid"] != crashed["pid"]
    result = recovered["result"]
    assert result["status"] == "COMPLETE" and result["cleanup_complete"] is True
    assert result["confirmed_next_offset"] == offset + 1
    assert recovered["counters_finalized"] is True
    delivery = result["deliveries"][0]
    assert delivery["outcome"] == DeliveryOutcome.RETURNED_RETAINED_RESULT.value
    assert delivery["request_id"] == str(request_id)
    assert delivery["analysis_id"] == str(retained.analysis_id)
    assert delivery["generation"] == retained.generation
    assert delivery["result_fingerprint"] == retained.result_fingerprint
    assert delivery["context_queries"] == delivery["computation_invocations"] == 0
    settled = await _read_group_committed_offset(i1_env.kafka_bootstrap, group_id=group)
    assert settled == offset + 1
    conn = await asyncpg.connect(i1_env.admin_db_dsn)
    try:
        after_replay = await _snapshot_pg_tables(
            conn, RCA_TABLES + ("rca_runtime_checkpoints",)
        )
        assert before_replay == after_replay
        assert (
            await _snapshot_pg_tables(conn, FOUNDATION_TABLES + PHASE4_TABLES)
            == phase4_before
        )
    finally:
        await conn.close()
    lineage_after = await _reconcile_persisted_read_and_handoff(
        i1_env,
        analysis_id=retained.analysis_id,
        expected_source=pin.source,
        expect_is_current=True,
    )
    assert lineage_before == lineage_after
    _write_evidence(
        "08_post_result_commit_crash_restart",
        {
            "fixture_substitutes_used": True,
            "substitute_description": "Test-only abrupt exit at KafkaBroker.commit entry; recovery providers deliberately unreachable. Production runtime and worker files unchanged.",
            "consumer_group": group,
            "original_offset": offset,
            "broker_before_replay": unsettled,
            "broker_after_replay": settled,
            "crash": crashed,
            "recovery": recovered,
            "captures": captures,
            "request_state_before_replay": row["request_state"],
            "checkpoint_count": checkpoint_count,
            "before_replay": before_replay,
            "after_replay": after_replay,
            "phase4_before_and_after": phase4_before,
            "lineage_before": lineage_before,
            "lineage_after": lineage_after,
            "crashed_worker_pid": crashed["worker_pid"],
            "crashed_worker_exited": True,
            "analysis": json.loads(serialize_rca_contract(retained)),
        },
    )
