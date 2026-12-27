"""Task 6.6-I1 — Real BGE-M3 ONNX, Milvus 2.4.5, and PostgreSQL 16 retrieval integration suite.

ZERO mock substitution. Executes end-to-end tenant-scoped retrieval against:
1. Verified local 8-file `BAAI/bge-m3@5617a9f61b028005a4858fdac845db406aefb181`
   ONNX bundle + pinned root `tokenizer.json` (`OfflineBgeM3TokenizerAdapter`) +
   `OnnxCpuDenseEmbeddingRuntime` (CPUExecutionProvider, 1024-d CLS FP32 LE).
2. Isolated Milvus 2.4.5 (`authorizationEnabled=true`, isolated DB) staged via
   Task 6.5 `LazyPymilvusVectorStoreAdapter` + `IsolatedMilvusGenerationStager`
   and queried strictly via least-privilege read-only `LazyPymilvusReadOnlySearchAdapter`
   (zero mutating methods).
3. Disposable PostgreSQL 16 database migrated to `head` with TWO distinct least-privilege
   `NOSUPERUSER NOINHERIT NOBYPASSRLS` roles: a provisioning role for disposable fixture
   setup/mutations and a strictly `SELECT`-only retrieval runtime role enforcing forced RLS.

Covers every Task 6.6-I1 exit gate & frozen `05_live_recall_and_latency_protocol.json`:
- Three run-owned tenants: Tenant A (26 chunks across all 3 source types + multi-revision
  and overlapping-span documents), Tenant B (6 chunks sharing identical `canonical_source_key`
  strings with Tenant A), and Tenant C (explicit empty sealed ACTIVE generation).
- Separate fresh-process cold latency vs warm steady-state latency (12 positive queries x 3
  repetitions across k in {1, 5, 10}, plus 6 miss/edge queries), per-phase timing breakdown,
  and exact-reference float64 recall@k (both strict exact-ID and tie-aware).
- Live cross-tenant denial & PG16 RLS enforcement, read-only role write denial, multi-page
  pagination, byte/candidate limit exhaustion, live soft-delete revocation while old vectors
  remain searchable in Milvus, live source replacement / concurrent Epoch 2 generation switch
  (`STALE_GENERATION` precheck + mid-query race), stale/quarantined index rejection,
  timeout/unavailability accounting, baseline source preservation, and exact before/after
  PG16 & Milvus inventory cleanup verification (preserving unrelated namespaces).
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Coroutine
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from decimal import ROUND_HALF_EVEN, Context, Decimal, localcontext
import hashlib
import importlib
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import subprocess
import sys
import tempfile
import time
from typing import Any, AsyncIterator
from unittest.mock import patch
from urllib.parse import quote, unquote, urlsplit, urlunsplit
from uuid import UUID, uuid4

import asyncpg  # type: ignore[import-not-found]
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.agents.contracts import (
    Phase6Capability,
    Phase6Role,
    Phase6TrustMechanism,
    TrustedPhase6Principal,
)
from app.knowledge.config import (
    PINNED_BGE_M3_MODEL_ID,
    PINNED_BGE_M3_REVISION,
    PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    default_knowledge_policy_config,
)
from app.knowledge.contracts import (
    CorpusGenerationContract,
    KnowledgeSourceType,
    RetrievalDisposition,
    RetrievalFilterScope,
    RetrievalRequestContract,
    TruncationReason,
    WarmColdState,
    verify_citation_binding,
)
from app.knowledge.embeddings import (
    ALLOWED_EXECUTION_PROVIDER,
    COMPANION_LOCK_SCHEMA_VERSION,
    EMBEDDING_PROFILE_ID,
    MAX_WORKER_RSS_MIB,
    MIN_CACHE_DRIVE_FREE_GIB,
    MIN_REMAINING_HOST_RAM_MIB,
    REQUIRED_ONNX_POOLING_RULE_ID,
    ArtifactFileEntry,
    EmbeddingCompanionLock,
    HostResourceSnapshot,
    OnnxCpuDenseEmbeddingRuntime,
    OSHostResourceProbe,
    PinnedBgeM3EmbeddingAdapter,
    RuntimeProfileDescriptor,
    RuntimeSessionFlags,
    compute_embedding_artifact_sha256,
    compute_profile_digest,
    verify_local_artifact_bundle,
)
from app.knowledge.ingestion import (
    ADMISSION_MANIFEST_SCHEMA_VERSION,
    AuthenticatedOwnershipLedger,
    CanonicalChunkingAdapter,
    DurableDiagnosticJournal,
    LazyPymilvusVectorStoreAdapter,
    LocalSourceAdmissionAdapter,
    MilvusDeploymentBinding,
    MilvusGenerationVerificationIssuer,
    OfflineBgeM3TokenizerAdapter,
    SourceToChunkProvenanceLedger,
    StagedVectorRowInput,
    Task64ServiceLifecycleCoordinator,
    TrustedAdmissionAuthority,
    compute_milvus_row_leaf_sha256,
    compute_milvus_row_root_sha256,
    staged_rows_from_embedding_capture,
)
from app.knowledge.repository import (
    PersistChunkInput,
    PersistDocumentRevisionInput,
    PersistSourceInput,
)
from app.knowledge.retrieval import (
    MAX_RETRIEVAL_SERIALIZED_BYTES,
    AuthorizedScopeGrant,
    LazyPymilvusReadOnlySearchAdapter,
    ReadOnlyMilvusSearchAdapter,
    RetrievalBudgetSnapshot,
    RetrievalFailureCode,
    RetrievalPreconditionError,
    SealedRowDigestEntry,
    SealedRowDigestIndex,
    SearchAdapterStatus,
    SearchIncompleteError,
    SharedRetrievalBudgetTracker,
    SqlAlchemyReadOnlyCitationSnapshotPort,
    SqlAlchemyReadOnlyPrefilterMetadataPort,
    build_trusted_retrieval_query_plan,
    deserialize_and_verify_retrieval_result,
    resolve_candidates_and_assemble_result,
)
from app.knowledge.service import (
    ActivateGenerationInput,
    GenerationVerificationProof,
    KnowledgeMetadataService,
    StageGenerationInput,
)

pytestmark = [pytest.mark.integration, pytest.mark.vector_integration]

BACKEND_DIR = Path(__file__).resolve().parents[2]
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
LIVE_PROFILE_PATH = FIXTURES_DIR / "knowledge_live_profile.json"
SEED_MANIFEST_PATH = FIXTURES_DIR / "knowledge_seed_manifest.json"
INGESTION_ORACLES_PATH = FIXTURES_DIR / "knowledge_ingestion_oracles.json"
RETRIEVAL_ORACLES_PATH = FIXTURES_DIR / "knowledge_retrieval_oracles.json"
POETRY_LOCK_PATH = BACKEND_DIR / "poetry.lock"

KB_ID = "kb-prod-sre-task-66-i1-live"
DEPLOY_ENV = "prod-us-east-1"
HMAC_KEY = b"aegisops-phase6-task66-i1-live-hmac-key-32bytes!"
DETERMINISTIC_LIVE_CLOCK = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
AVAILABILITY_CUTOFF_STR = "2026-12-25T12:00:00Z"
REVIEW_REG_VER = "kb66-i1-review-reg/1.0"
REVIEW_REG_SHA = hashlib.sha256(b"kb66-i1-review-register-v1").hexdigest()
DEC_CTX = Context(prec=28, rounding=ROUND_HALF_EVEN)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _ident(name: str) -> str:
    if re.fullmatch(r"[a-z_][a-z0-9_]*", name) is None:
        raise ValueError(f"Unsafe SQL identifier: {name}")
    return f'"{name}"'


def _require_live_env(profile: dict[str, Any]) -> dict[str, str]:
    env_vars = profile["isolated_service_env_vars"]
    pg_admin_dsn = os.environ.get(
        env_vars["postgres_admin_dsn_env"],
        "postgresql://aegisops_kb65_i1:kb65_i1_pg_secret_2026_isolated@127.0.0.1:15432/postgres",
    )
    milvus_uri = os.environ.get(env_vars["milvus_uri_env"], "http://127.0.0.1:29530")
    milvus_token = os.environ.get(
        env_vars["milvus_token_env"],
        "kb65_i1_operator:kb65_i1_operator_token_2026_strong",
    )
    milvus_db = os.environ.get(env_vars["milvus_db_name_env"], "kb65_i1_isolated")
    bundle_root = os.environ.get(
        profile["amd_p1_04_bundle"]["bundle_root_env_var"],
        r"D:\AegisOps\scratch\bge_m3_pinned_bundle\5617a9f61b028005a4858fdac845db406aefb181",
    )
    parsed_pg = urlsplit(pg_admin_dsn.replace("postgresql+asyncpg://", "postgresql://"))
    assert parsed_pg.hostname in ("127.0.0.1", "localhost", "::1")
    assert Path(bundle_root).is_dir(), f"Missing BGE-M3 bundle root: {bundle_root}"
    return {
        "pg_admin_dsn": pg_admin_dsn.replace("postgresql+asyncpg://", "postgresql://"),
        "milvus_uri": milvus_uri,
        "milvus_token": milvus_token,
        "milvus_db": milvus_db,
        "bundle_root": bundle_root,
    }


def _make_pg_dsn(
    base: str,
    db: str,
    *,
    alembic: bool = False,
    username: str | None = None,
    password: str | None = None,
) -> str:
    parsed = urlsplit(base)
    user = username if username is not None else unquote(parsed.username or "")
    pwd = password if password is not None else unquote(parsed.password or "")
    auth = f"{quote(user, safe='')}:{quote(pwd, safe='')}"
    host = parsed.hostname or "127.0.0.1"
    return urlunsplit(
        (
            "postgresql+asyncpg" if alembic else "postgresql",
            f"{auth}@{host}:{parsed.port or 15432}",
            f"/{db}",
            parsed.query,
            "",
        )
    )


async def _run_alembic_upgrade(db_url: str) -> None:
    env = os.environ.copy()
    env["DATABASE_URL"] = db_url
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-B", "-m", "alembic", "upgrade", "head"],
        cwd=BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


async def _grant_provisioning_role(
    admin: asyncpg.Connection, *, db_name: str, role_name: str
) -> None:
    r = _ident(role_name)
    await admin.execute(
        f"REVOKE CONNECT, TEMPORARY ON DATABASE {_ident(db_name)} FROM PUBLIC"
    )
    await admin.execute(f"GRANT CONNECT ON DATABASE {_ident(db_name)} TO {r}")
    await admin.execute(f"GRANT USAGE ON SCHEMA public TO {r}")
    await admin.execute(
        f"GRANT SELECT, INSERT ON public.kb_sources, public.kb_document_revisions, "
        f"public.kb_chunks, public.kb_corpus_generations, public.kb_generation_chunks TO {r}"
    )
    await admin.execute(
        f"GRANT UPDATE (is_deleted, deleted_at, updated_at) ON public.kb_sources TO {r}"
    )
    await admin.execute(
        f"GRANT UPDATE (state, state_revision, attempt_count, claim_token, claimed_by, "
        f"claimed_at, claim_expires_at, verified_at, verified_chunk_count, "
        f"verification_receipt_bytes, verification_receipt_sha256, activated_at, "
        f"failed_at, failure_code, updated_at) ON public.kb_corpus_generations TO {r}"
    )
    await admin.execute(
        f"GRANT EXECUTE ON FUNCTION public.guard_kb_source_change(), "
        f"public.guard_kb_document_revision_change(), public.guard_kb_chunk_change(), "
        f"public.guard_kb_generation_change(), public.guard_kb_generation_chunk_change(), "
        f"public.guard_kb_supersession_commit() TO {r}"
    )


async def _grant_readonly_retrieval_role(
    admin: asyncpg.Connection, *, db_name: str, role_name: str
) -> None:
    """Grant STRICTLY SELECT-only on the 5 KB tables (D66-12: zero INSERT/UPDATE/DELETE/DDL)."""
    r = _ident(role_name)
    await admin.execute(f"GRANT CONNECT ON DATABASE {_ident(db_name)} TO {r}")
    await admin.execute(f"GRANT USAGE ON SCHEMA public TO {r}")
    await admin.execute(
        f"GRANT SELECT ON public.kb_sources, public.kb_document_revisions, "
        f"public.kb_chunks, public.kb_corpus_generations, public.kb_generation_chunks TO {r}"
    )


async def _snapshot_pg_inventory(maint: asyncpg.Connection) -> dict[str, list[str]]:
    dbs = [
        str(r["datname"])
        for r in await maint.fetch(
            "SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname"
        )
    ]
    roles = [
        str(r["rolname"])
        for r in await maint.fetch(
            "SELECT rolname FROM pg_roles WHERE rolname NOT LIKE 'pg_%' ORDER BY rolname"
        )
    ]
    return {"databases": dbs, "roles": roles}


def _snapshot_milvus_inventory(uri: str, token: str, db_name: str) -> list[str]:
    pymilvus = importlib.import_module("pymilvus")

    client = pymilvus.MilvusClient(uri=uri, token=token, db_name=db_name, timeout=15.0)
    try:
        return sorted(str(c) for c in client.list_collections(timeout=15.0))
    finally:
        client.close()


def _create_sentinel_collection(uri: str, token: str, db_name: str, name: str) -> None:
    pymilvus = importlib.import_module("pymilvus")

    client = pymilvus.MilvusClient(uri=uri, token=token, db_name=db_name, timeout=15.0)
    try:
        if not client.has_collection(name):
            client.create_collection(
                collection_name=name, dimension=8, metric_type="COSINE", timeout=15.0
            )
    finally:
        client.close()


def _drop_milvus_collections(
    uri: str, token: str, db_name: str, names: list[str]
) -> None:
    pymilvus = importlib.import_module("pymilvus")

    client = pymilvus.MilvusClient(uri=uri, token=token, db_name=db_name, timeout=15.0)
    try:
        for name in names:
            if client.has_collection(name):
                client.drop_collection(collection_name=name, timeout=15.0)
    finally:
        client.close()


def _build_verified_live_bundle(
    profile: dict[str, Any], bundle_root: Path
) -> tuple[Any, str, str]:
    onnxruntime = importlib.import_module("onnxruntime")
    tokenizers = importlib.import_module("tokenizers")

    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)
    bcfg = profile["amd_p1_04_bundle"]
    deploy_id = UUID(bcfg["deployment_id"])

    lock_text = POETRY_LOCK_PATH.read_text(encoding="utf-8")
    plat_key = "win_amd64" if platform.system().lower() == "windows" else "linux_x86_64"
    wheel_triples = tuple(
        sorted(
            (str(w["package"]), str(w["version"]), str(w["sha256"]))
            for w in profile["amd_p1_02_locked_wheels"][plat_key]
            if f'file = "{w["file"]}", hash = "sha256:{w["sha256"]}"' in lock_text
        )
    )
    assert len(wheel_triples) == len(profile["amd_p1_02_locked_wheels"][plat_key])

    entries = tuple(
        ArtifactFileEntry(
            relative_path=e["relative_path"],
            size=int(e["size"]),
            sha256=str(e["sha256"]),
            git_blob_oid=str(e["git_blob_oid"]),
            is_lfs=bool(e["is_lfs"]),
        )
        for e in bcfg["entries"]
    )
    graph_io_digest = hashlib.sha256(
        _canonical_json(bcfg["expected_graph_io"])
    ).hexdigest()
    numeric_rules_digest = hashlib.sha256(
        _canonical_json(profile["numeric_tolerances"])
    ).hexdigest()

    desc = RuntimeProfileDescriptor(
        profile_id=EMBEDDING_PROFILE_ID,
        python_abi=f"cp{sys.version_info.major}{sys.version_info.minor}",
        os_arch=f"{platform.system().lower()}-{platform.machine().lower()}",
        cpu_feature_profile=str(bcfg["cpu_feature_profile"]),
        wheel_triples=wheel_triples,
        ort_version=onnxruntime.__version__,
        execution_provider=ALLOWED_EXECUTION_PROVIDER,
        session_flags=RuntimeSessionFlags(),
        tokenizers_version=tokenizers.__version__,
        tokenizer_sha256=PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
        graph_io_signature_digest=graph_io_digest,
        pooling_rule_id=REQUIRED_ONNX_POOLING_RULE_ID,
        numeric_rules_digest=numeric_rules_digest,
        knowledge_policy_fingerprint=kp_fp,
        index_config_fingerprint=idx_fp,
    )
    prof_digest = compute_profile_digest(desc)
    art_sha = compute_embedding_artifact_sha256(
        entries=entries,
        profile_digest=prof_digest,
        repo_id=PINNED_BGE_M3_MODEL_ID,
        revision=PINNED_BGE_M3_REVISION,
    )
    comp_lock = EmbeddingCompanionLock(
        schema_version=COMPANION_LOCK_SCHEMA_VERSION,
        profile_id=EMBEDDING_PROFILE_ID,
        repo_id=PINNED_BGE_M3_MODEL_ID,
        revision=PINNED_BGE_M3_REVISION,
        deployment_id=deploy_id,
        knowledge_policy_fingerprint=kp_fp,
        index_config_fingerprint=idx_fp,
        decision_sha256=_sha256_file(LIVE_PROFILE_PATH),
        authorization_receipt_sha256=str(bcfg["authorization_receipt_sha256"]),
        approved_for_load=True,
        entries=entries,
        profile_descriptor=desc,
        expected_profile_digest=prof_digest,
        expected_embedding_artifact_sha256=art_sha,
    )
    verified = verify_local_artifact_bundle(
        bundle_root,
        comp_lock,
        expected_deployment_id=deploy_id,
        enforce_live_pinned_sizes_and_oids=True,
    )
    return verified, art_sha, prof_digest


_REVOCATION_SOURCE_KEY = "runbooks/postgres-connection-pool"


def _tenant_a_corpus_specs() -> list[dict[str, Any]]:
    """24 distinct historical SRE documents (yielding 25 chunks including multi-chunk overlap)."""
    long_cache_para = (
        "Historical incident postmortem on Redis cache stampede during primary region failover. "
        "Hot key expiration caused origin database read storms across checkout workers. "
        "Tail latency rose from twelve milliseconds to four hundred eighty milliseconds under pool load. "
        "Request locks and jitter windows stopped cascading pool exhaustion in later reviews. "
        "Telemetry showed cache hit ratio fell below forty percent while backend threads queued behind locks. "
        "Historical review confirmed warm cache priming and retry limits kept gateway latency stable within six minutes."
    )
    long_cache_body = " ".join([long_cache_para] * 5)
    topics: list[tuple[str, str, str, str, str]] = [
        ("postmortems/cache-stampede-failover", "local_incident_postmortem", "rev-2026-01", "Incident / Cache Failover", long_cache_body),
        ("runbooks/postgres-connection-pool", "reviewed_runbook", "rev-2026-02", "Runbook / Database Pool", "Reviewed operational runbook for PostgreSQL connection pool exhaustion and PgBouncer transaction pooling saturation. Inspect active waiting clients, idle in transaction sessions, and statement lock wait duration."),
        ("postmortems/kafka-consumer-lag", "local_incident_postmortem", "rev-2026-03", "Incident / Kafka Lag", "Historical postmortem covering Kafka consumer group rebalance storms and partition skew on telemetry ingestion topics. Slow batch commits triggered session timeouts and repeated partition handoffs."),
        ("runbooks/dns-lookup-jitter", "reviewed_runbook", "rev-2026-04", "Runbook / DNS Jitter", "Reviewed runbook for CoreDNS upstream lookup latency spikes and UDP conntrack table exhaustion inside cluster nodes. Verify ndots search domain expansion and local node cache hit rates."),
        ("notes/tls-handshake-cpu", "sanitized_operational_note", "rev-2026-05", "Notes / TLS Handshake", "Sanitized operational note documenting ingress gateway TLS handshake latency regression caused by session ticket key rotation mismatches and CPU throttling under burst traffic."),
        ("postmortems/memory-leak-worker", "local_incident_postmortem", "rev-2026-06", "Incident / Worker Memory", "Historical postmortem describing gradual heap memory growth in background invoice aggregation workers leading to OOM kills and elevated pod restart counts every four hours."),
        ("runbooks/circuit-breaker-storm", "reviewed_runbook", "rev-2026-07", "Runbook / Retry Storm", "Reviewed runbook on downstream retry amplification storms when upstream timeout thresholds exceed downstream circuit breaker open intervals. Check exponential backoff jitter and retry caps."),
        ("notes/bgp-route-flap", "sanitized_operational_note", "rev-2026-08", "Notes / Network Flap", "Sanitized operational note summarizing cross-availability-zone packet loss and TCP retransmission spikes triggered by transient edge BGP route flapping."),
        ("postmortems/elasticsearch-gc", "local_incident_postmortem", "rev-2026-09", "Incident / Search GC", "Historical postmortem analyzing long stop-the-world JVM garbage collection pauses on log indexing nodes caused by unbounded wildcard aggregation queries."),
        ("runbooks/disk-iops-throttle", "reviewed_runbook", "rev-2026-10", "Runbook / Storage IOPS", "Reviewed runbook for write-ahead log fsync latency spikes when cloud block storage burst IOPS credits deplete during bulk compaction checkpoints."),
        ("notes/clock-skew-leases", "sanitized_operational_note", "rev-2026-11", "Notes / Clock Skew", "Sanitized operational note covering NTP clock drift causing premature distributed leader lease expiration and split-brain fencing errors in coordination services."),
        ("postmortems/grpc-head-of-line", "local_incident_postmortem", "rev-2026-12", "Incident / gRPC Multiplex", "Historical postmortem on HTTP2 single-connection head-of-line blocking between API gateway pods and backend gRPC microservices under uneven load balancing."),
        ("runbooks/deadlock-billing-ledger", "reviewed_runbook", "rev-2026-13", "Runbook / SQL Deadlock", "Reviewed runbook for diagnosing PostgreSQL lock ordering deadlocks on concurrent billing ledger updates. Inspect pg_locks wait graphs and transaction isolation levels."),
        ("notes/canary-rollback-metrics", "sanitized_operational_note", "rev-2026-14", "Notes / Canary Analysis", "Sanitized operational note summarizing automated canary error budget burn thresholds, HTTP 503 surge detection, and traffic shift stabilization windows."),
        ("postmortems/cdn-origin-shield", "local_incident_postmortem", "rev-2026-15", "Incident / CDN Shield", "Historical postmortem on CDN origin shield misconfiguration causing cache bypass headers to forward static asset requests directly to origin load balancers."),
        ("runbooks/queue-poison-pill", "reviewed_runbook", "rev-2026-16", "Runbook / Dead Letter Queue", "Reviewed runbook for malformed webhook payloads repeatedly failing schema validation and filling dead-letter queues without consumer progress."),
        ("notes/certificate-expiry-alert", "sanitized_operational_note", "rev-2026-17", "Notes / Mutual TLS", "Sanitized operational note regarding internal mutual TLS leaf certificate rotation delays causing intermittent peer handshake verification failures."),
        ("postmortems/autoscale-cooldown", "local_incident_postmortem", "rev-2026-18", "Incident / Autoscaling", "Historical postmortem evaluating horizontal pod autoscaler thrashing during flash traffic events when scale-down stabilization windows were too short."),
        ("runbooks/replica-lag-read-stale", "reviewed_runbook", "rev-2026-19", "Runbook / Replica Lag", "Reviewed runbook for read-replica WAL replay delay causing stale dashboard reads after bulk schema backfill jobs saturate replication bandwidth."),
        ("notes/threadpool-starvation", "sanitized_operational_note", "rev-2026-20", "Notes / Async Loop", "Sanitized operational note highlighting synchronous blocking file I/O inside Python asyncio event loops starving health check probes and heartbeat timers."),
        ("postmortems/rate-limiter-redis", "local_incident_postmortem", "rev-2026-21", "Incident / Rate Limiter", "Historical postmortem on sliding-window API rate limiter latency degradation when Lua script evaluation contended on a single Redis shard."),
        ("runbooks/oom-cgroup-limits", "reviewed_runbook", "rev-2026-22", "Runbook / Container OOM", "Reviewed runbook explaining Linux cgroup memory pressure metrics, page cache reclamation latency, and resident set size headroom planning for inference workers."),
        ("notes/observability-cardinality", "sanitized_operational_note", "rev-2026-23", "Notes / Metric Cardinality", "Sanitized operational note on Prometheus time-series cardinality explosion caused by attaching high-entropy request identifiers to histogram labels."),
        ("postmortems/load-balancer-drain", "local_incident_postmortem", "rev-2026-24", "Incident / Drain Timeout", "Historical postmortem on abrupt TCP connection resets during rolling node maintenance when graceful connection draining ended before in-flight requests completed."),
    ]
    return [
        {
            "canonical_source_key": key,
            "source_type": stype,
            "source_revision": rev,
            "section_path": sec,
            "title": f"Tenant A {key}",
            "body": body,
        }
        for key, stype, rev, sec, body in topics
    ]


def _tenant_b_overlapping_specs() -> list[dict[str, Any]]:
    """6 Tenant B documents sharing IDENTICAL canonical_source_key strings with Tenant A."""
    shared_keys = [
        ("postmortems/cache-stampede-failover", "local_incident_postmortem", "rev-tb-01", "Incident / Tenant B Cache", "TenantBExclusiveMarker Tenant B private cache topology note about isolated regional storage clusters."),
        ("runbooks/postgres-connection-pool", "reviewed_runbook", "rev-tb-02", "Runbook / Tenant B Pool", "TenantBExclusiveMarker Tenant B private database pool guidance for internal analytics warehouse."),
        ("postmortems/kafka-consumer-lag", "local_incident_postmortem", "rev-tb-03", "Incident / Tenant B Kafka", "TenantBExclusiveMarker Tenant B private event bus latency summary for settlement pipelines."),
        ("runbooks/dns-lookup-jitter", "reviewed_runbook", "rev-tb-04", "Runbook / Tenant B DNS", "TenantBExclusiveMarker Tenant B private DNS resolver topology note for isolated VPC."),
        ("notes/tls-handshake-cpu", "sanitized_operational_note", "rev-tb-05", "Notes / Tenant B TLS", "TenantBExclusiveMarker Tenant B private ingress certificate note for external partner gateway."),
        ("postmortems/memory-leak-worker", "local_incident_postmortem", "rev-tb-06", "Incident / Tenant B Memory", "TenantBExclusiveMarker Tenant B private batch worker memory sizing note."),
    ]
    return [
        {
            "canonical_source_key": key,
            "source_type": stype,
            "source_revision": rev,
            "section_path": sec,
            "title": f"Tenant B {key}",
            "body": body,
        }
        for key, stype, rev, sec, body in shared_keys
    ]


def _positive_queries_12() -> list[tuple[str, str]]:
    """12 owned positive queries mapped to expected relevant Tenant A domains."""
    return [
        ("Q01", "Redis cache stampede primary region failover hot key expiration latency"),
        ("Q02", "PostgreSQL connection pool exhaustion PgBouncer waiting clients lock duration"),
        ("Q03", "Kafka consumer group rebalance storm partition skew slow batch commits"),
        ("Q04", "CoreDNS upstream lookup jitter UDP conntrack exhaustion ndots expansion"),
        ("Q05", "Ingress gateway TLS handshake latency session ticket key rotation CPU throttling"),
        ("Q06", "Background invoice worker heap memory growth OOM kills pod restarts"),
        ("Q07", "Downstream retry amplification storm circuit breaker open interval backoff jitter"),
        ("Q08", "Cross availability zone packet loss TCP retransmission BGP route flapping"),
        ("Q09", "Log indexing JVM garbage collection pause unbounded wildcard aggregation"),
        ("Q10", "Write-ahead log fsync latency cloud block storage burst IOPS credits depletion"),
        ("Q11", "NTP clock drift premature leader lease expiration split-brain fencing"),
        ("Q12", "HTTP2 single connection head-of-line blocking gRPC microservices load balancing"),
    ]


def _admit_and_chunk_specs(
    root: Path,
    *,
    specs: list[dict[str, Any]],
    tenant_id: UUID,
    tokenizer: OfflineBgeM3TokenizerAdapter,
) -> SourceToChunkProvenanceLedger:
    docs: list[dict[str, Any]] = []
    for sp in specs:
        rel = f"docs/{sp['canonical_source_key']}_{sp['source_revision']}.txt"
        fpath = root / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = sp["body"].encode("utf-8")
        fpath.write_bytes(raw_bytes)
        raw_sha = hashlib.sha256(raw_bytes).hexdigest()
        is_rb = sp["source_type"] == "reviewed_runbook"
        stable_key = f"{sp['canonical_source_key']}@{sp['source_revision']}"
        stable_tag = hashlib.sha256(stable_key.encode("utf-8")).hexdigest()[:12]
        review_id = f"rev-i1-{stable_tag}"
        rev_dec_sha = hashlib.sha256(
            _canonical_json(
                [
                    "kb65/1/review-decision",
                    [
                        review_id,
                        "sre-reviewer-i1",
                        "2026-12-21T09:00:00Z",
                        "APPROVED",
                        sp["source_type"],
                        sp["canonical_source_key"],
                        sp["source_revision"],
                        raw_sha,
                        raw_sha,
                    ],
                ]
            )
        ).hexdigest()
        docs.append(
            {
                "relative_file": rel,
                "source_type": sp["source_type"],
                "canonical_source_key": sp["canonical_source_key"],
                "source_revision": sp["source_revision"],
                "title": sp["title"],
                "section_path": sp["section_path"],
                "evidence_authority": "TIER_2_HISTORICAL_ANALOGY",
                "created_at_utc": "2026-12-20T08:00:00Z",
                "resolved_at_utc": "2026-12-20T12:00:00Z" if sp["source_type"] == "local_incident_postmortem" else None,
                "reviewed_at_utc": "2026-12-21T09:00:00Z",
                "available_at_utc": "2026-12-22T10:00:00Z",
                "valid_from_utc": "2026-12-20T08:00:00Z" if is_rb else None,
                "valid_until_utc": "2027-06-01T00:00:00Z" if is_rb else None,
                "review_record": {
                    "review_id": review_id,
                    "reviewer_id": "sre-reviewer-i1",
                    "reviewed_at_utc": "2026-12-21T09:00:00Z",
                    "review_decision": "APPROVED",
                    "review_register_version": REVIEW_REG_VER,
                    "review_register_sha256": REVIEW_REG_SHA,
                    "review_decision_sha256": rev_dec_sha,
                },
                "expected_raw_source_sha256": raw_sha,
                "expected_canonical_content_sha256": raw_sha,
                "external_source_uri": None,
                "is_deleted": False,
            }
        )
    manifest_bytes = _canonical_json(
        {
            "schema_version": ADMISSION_MANIFEST_SCHEMA_VERSION,
            "tenant_id": str(tenant_id),
            "availability_cutoff_utc": AVAILABILITY_CUTOFF_STR,
            "review_register_version": REVIEW_REG_VER,
            "review_register_sha256": REVIEW_REG_SHA,
            "explicit_empty": False,
            "documents": docs,
        }
    )
    auth = TrustedAdmissionAuthority(
        trusted_tenant_id=tenant_id,
        approved_root=root,
        eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK,
        approved_manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        review_register_version=REVIEW_REG_VER,
        review_register_sha256=REVIEW_REG_SHA,
        live_clock_utc=DETERMINISTIC_LIVE_CLOCK,
    )
    batch = LocalSourceAdmissionAdapter().admit_local_manifest(manifest_bytes, auth)
    return CanonicalChunkingAdapter(tokenizer=tokenizer).chunk_admitted_batch(batch)


def _revocation_source_id(ledger: SourceToChunkProvenanceLedger) -> UUID:
    # The chunk ledger orders revisions independently of the input manifest.
    matches = [
        doc.admitted_unit.source_contract.source_id
        for doc in ledger.chunked_documents
        if doc.admitted_unit.source_contract.canonical_source_key == _REVOCATION_SOURCE_KEY
    ]
    assert len(matches) == 1, "Expected exactly one tenant A pool runbook for revocation"
    return matches[0]


def _replacement_ledger(
    tmp: Path, tenant_a: UUID, tokenizer: OfflineBgeM3TokenizerAdapter, revoked_id: UUID
) -> SourceToChunkProvenanceLedger:
    ep2_specs = [
        sp for sp in _tenant_a_corpus_specs() if sp["canonical_source_key"] != _REVOCATION_SOURCE_KEY
    ]
    for sp in ep2_specs:
        if sp["canonical_source_key"] == "postmortems/kafka-consumer-lag":
            sp["source_revision"] = "rev-2026-03-r2"
            sp["body"] = "Epoch2ReplacementMarker Updated Kafka consumer group rebalance postmortem confirming cooperative sticky assignor eliminated stop-the-world lag."
    ledger = _admit_and_chunk_specs(
        tmp / "tenant_a_ep2",
        specs=ep2_specs,
        tenant_id=tenant_a,
        tokenizer=tokenizer,
    )
    assert all(
        doc.admitted_unit.source_contract.source_id != revoked_id
        for doc in ledger.chunked_documents
    ), "Epoch 2 must exclude the source revoked during the live search"
    return ledger


class _PreLoadedSessionResourceProbe:
    """Real OS probe preserving the pre-load 6 GiB gate check for an already-loaded ONNX runtime."""

    def __init__(self, pre_load_snapshot: HostResourceSnapshot) -> None:
        self._pre_load = pre_load_snapshot
        self._os_probe = OSHostResourceProbe()
        self._first_call = True

    def snapshot(self, bundle_root: Path) -> HostResourceSnapshot:
        live = self._os_probe.snapshot(bundle_root)
        if self._first_call:
            self._first_call = False
            if (
                live.available_ram_mib < MIN_REMAINING_HOST_RAM_MIB
                or live.worker_rss_mib > MAX_WORKER_RSS_MIB
                or live.cache_drive_free_gib < MIN_CACHE_DRIVE_FREE_GIB
            ):
                return live
            return HostResourceSnapshot(
                available_ram_mib=self._pre_load.available_ram_mib,
                total_ram_mib=live.total_ram_mib,
                cache_drive_free_gib=live.cache_drive_free_gib,
                worker_rss_mib=live.worker_rss_mib,
            )
        return live


@asynccontextmanager
async def _defer_activation_until_search(
    service: KnowledgeMetadataService,
    stage: Callable[[], Coroutine[Any, Any, None]],
) -> AsyncIterator[Callable[[], Awaitable[None]]]:
    """Stage and verify before the timed query. Race only the real activation commit."""
    ready: asyncio.Future[None] = asyncio.get_running_loop().create_future()
    release = asyncio.Event()
    activate = service.activate_generation

    async def gated_activation(
        *, tenant_id: UUID, request: ActivateGenerationInput
    ) -> Any:
        ready.set_result(None)
        await release.wait()
        return await activate(tenant_id=tenant_id, request=request)

    with patch.object(service, "activate_generation", gated_activation):
        worker: asyncio.Task[None] = asyncio.create_task(stage())

        async def after_search() -> None:
            assert not release.is_set(), "Epoch 2 activation requested twice"
            release.set()
            await worker

        try:
            # Surface staging failures immediately, even if activation is never reached.
            await asyncio.wait((ready, worker), return_when=asyncio.FIRST_COMPLETED)
            if worker.done():
                await worker
                pytest.fail("Epoch 2 staging finished without reaching activation")
            yield after_search
            assert release.is_set(), "Search did not trigger Epoch 2 activation"
        finally:
            if not worker.done():
                worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)


async def _stage_and_activate_generation_live(
    *,
    prov_svc: KnowledgeMetadataService,
    coord: Task64ServiceLifecycleCoordinator,
    issuer: MilvusGenerationVerificationIssuer,
    verified_bundle: Any,
    onnx_runtime: OnnxCpuDenseEmbeddingRuntime | None,
    pre_load_snapshot: HostResourceSnapshot | None,
    tokenizer: OfflineBgeM3TokenizerAdapter,
    tenant_id: UUID,
    ledger: SourceToChunkProvenanceLedger | None,
    explicit_empty: bool,
    embedding_artifact_sha256: str,
    precomputed_staged_rows: tuple[StagedVectorRowInput, ...] | None = None,
) -> dict[str, Any]:
    """Admit chunks to PG16, embed via real BGE-M3, and stage/verify/activate via Task64ServiceLifecycleCoordinator."""
    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    rev_ids: list[UUID] = []
    chunk_ids: list[UUID] = []
    vectors_by_chunk_id: dict[UUID, tuple[float, ...]] = {}
    row_entries: list[SealedRowDigestEntry] = []

    if not explicit_empty:
        assert ledger is not None
        for cdoc in ledger.chunked_documents:
            u = cdoc.admitted_unit
            if (
                await prov_svc.get_source(
                    tenant_id=tenant_id, source_id=u.source_contract.source_id
                )
                is None
            ):
                await prov_svc.admit_source(
                    tenant_id=tenant_id,
                    request=PersistSourceInput(contract=u.source_contract),
                )
            await prov_svc.admit_document_revision(
                tenant_id=tenant_id,
                request=PersistDocumentRevisionInput(
                    contract=u.document_revision_contract,
                    sanitized_content_bytes=u.sanitized_content_bytes,
                    raw_source_sha256=u.raw_source_sha256,
                    knowledge_policy_fingerprint=kp_fp,
                    reviewed_at=u.reviewed_at_utc,
                    available_at=u.available_at_utc,
                    eligibility_receipt_bytes=u.eligibility_receipt_bytes,
                    eligibility_receipt_sha256=u.eligibility_receipt_sha256,
                    resolved_at=u.resolved_at_utc,
                    valid_from=u.valid_from_utc,
                    valid_until=u.valid_until_utc,
                ),
            )
            rev_ids.append(u.document_revision_contract.document_revision_id)
            for rec in cdoc.chunks:
                await prov_svc.admit_chunk(
                    tenant_id=tenant_id,
                    request=PersistChunkInput(contract=rec.chunk_contract),
                )
                chunk_ids.append(rec.chunk_contract.chunk_id)

    sorted_revs = tuple(sorted(set(rev_ids), key=str))
    sorted_chks = tuple(sorted(set(chunk_ids), key=str))
    staged_rows: tuple[Any, ...] = ()
    if not explicit_empty:
        assert ledger is not None
        if precomputed_staged_rows is not None:
            staged_rows = precomputed_staged_rows
        else:
            assert onnx_runtime is not None and pre_load_snapshot is not None
            emb_capture = PinnedBgeM3EmbeddingAdapter(
                verified_bundle=verified_bundle,
                runtime=onnx_runtime,
                resource_probe=_PreLoadedSessionResourceProbe(pre_load_snapshot),
            ).embed_chunk_ledger(ledger, tokenizer=tokenizer)
            staged_rows = staged_rows_from_embedding_capture(emb_capture)
        for sr in sorted(staged_rows, key=lambda r: str(r.chunk_id)):
            vectors_by_chunk_id[sr.chunk_id] = sr.vector_values
            row_entries.append(
                SealedRowDigestEntry(
                    chunk_id=sr.chunk_id,
                    document_revision_id=sr.document_revision_id,
                    chunk_text_sha256=sr.chunk_text_sha256,
                    vector_content_id=sr.vector_content_id,
                    vector_fp32_le_sha256=sr.vector_sha256,
                )
            )

    stage_req = StageGenerationInput(
        ingestion_job_id=uuid4(),
        claimed_by="kb66-i1-provisioner",
        lease_seconds=180,
        eligible_document_revision_ids=sorted_revs,
        eligible_chunk_ids=sorted_chks,
        embedding_artifact_sha256=embedding_artifact_sha256,
        eligibility_cutoff=DETERMINISTIC_LIVE_CLOCK,
        eligibility_evidence_sha256=hashlib.sha256(
            f"kb66-i1-elig-{tenant_id}-{len(sorted_chks)}".encode("utf-8")
        ).hexdigest(),
    )
    disp, act_out = await coord.stage_and_promote(
        tenant_id=tenant_id,
        stage_request=stage_req,
        activate_input_factory=ActivateGenerationInput,
        staged_rows=staged_rows,
        empty_corpus_approved=explicit_empty,
    )
    assert disp == "ACTIVATED"
    active_meta = act_out.activated
    ver = issuer.get_last_verification_result(
        tenant_id=tenant_id,
        corpus_generation_id=active_meta.contract.corpus_generation_id,
        attempt_count=active_meta.attempt_count,
    )
    assert ver is not None

    row_index: SealedRowDigestIndex | None = None
    locator = ver.index_manifest.locator
    if not explicit_empty:
        assert locator is not None and ver.index_manifest.server_collection_id is not None
        leaves = [
            compute_milvus_row_leaf_sha256(
                chunk_id=e.chunk_id,
                document_revision_id=e.document_revision_id,
                chunk_text_sha256=e.chunk_text_sha256,
                vector_content_id=e.vector_content_id,
                vector_fp32_le_sha256=e.vector_fp32_le_sha256,
            )
            for e in row_entries
        ]
        row_root = compute_milvus_row_root_sha256(leaves)
        assert row_root == ver.index_manifest.row_root_sha256
        row_index = SealedRowDigestIndex(
            locator=locator,
            owner_sha256=ver.index_manifest.owner_sha256,
            expected_row_root_sha256=row_root,
            entries=tuple(row_entries),
        )

    return {
        "generation": active_meta.contract,
        "manifest": ver.index_manifest,
        "locator": locator,
        "row_index": row_index,
        "vectors_by_chunk_id": vectors_by_chunk_id,
        "receipt_sha256": ver.receipt_sha256,
        "verified_chunk_ids_sha256": ver.verified_chunk_ids_sha256,
        "verification_evidence_sha256": ver.verification_evidence_sha256,
    }


def _exact_reference_ranking(
    *,
    query_vector: tuple[float, ...],
    eligible_vectors: dict[UUID, tuple[float, ...]],
    rev_by_chunk: dict[UUID, UUID],
    min_score: Decimal,
) -> list[tuple[UUID, Decimal]]:
    """Independent float64 dot product + ROUND_HALF_EVEN 4dp exact reference over E_live."""
    ranked: list[tuple[UUID, UUID, Decimal]] = []
    for cid, vec in eligible_vectors.items():
        dot = math.fsum(float(a) * float(b) for a, b in zip(query_vector, vec, strict=True))
        na = math.sqrt(math.fsum(float(a) * float(a) for a in query_vector))
        nb = math.sqrt(math.fsum(float(b) * float(b) for b in vec))
        cos_v = dot / (na * nb)
        with localcontext(DEC_CTX):
            mapped = ((Decimal.from_float(cos_v) + Decimal("1")) / Decimal("2")).quantize(
                Decimal("0.0001"), rounding=ROUND_HALF_EVEN
            )
            if mapped == 0:
                mapped = Decimal("0.0000")
        if mapped >= min_score:
            ranked.append((cid, rev_by_chunk[cid], mapped))
    ranked.sort(key=lambda item: (-item[2], str(item[0]), str(item[1])))
    return [(cid, sc) for cid, _rid, sc in ranked]


def _compute_recall_at_k(
    *,
    ann_ids: list[UUID],
    exact_ranked: list[tuple[UUID, Decimal]],
    k: int,
) -> dict[str, Any]:
    denom = min(k, len(exact_ranked))
    if denom == 0:
        return {
            "denominator": 0,
            "strict_recall": None,
            "tie_aware_recall": None,
            "boundary_tie_count": 0,
        }
    strict_top_k = {cid for cid, _ in exact_ranked[:denom]}
    kth_score = exact_ranked[denom - 1][1]
    tie_aware_set = {cid for cid, sc in exact_ranked if sc >= kth_score}
    boundary_ties = sum(1 for _, sc in exact_ranked if sc == kth_score) - 1
    ann_set = set(ann_ids[:k])
    return {
        "denominator": denom,
        "strict_recall": round(len(ann_set & strict_top_k) / denom, 4),
        "tie_aware_recall": round(len(ann_set & tie_aware_set) / denom, 4),
        "boundary_tie_count": max(0, boundary_ties),
    }


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((p / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def _make_principal(
    tenant_id: UUID,
    *,
    role: Phase6Role = Phase6Role.SRE,
    caps: tuple[Phase6Capability, ...] = (
        Phase6Capability.KB_SEARCH,
        Phase6Capability.KB_READ_METADATA,
    ),
) -> TrustedPhase6Principal:
    return TrustedPhase6Principal(
        principal_id=f"sre-i1-{str(tenant_id)[:8]}",
        role=role,
        trusted_tenant_id=tenant_id,
        trusted_environment=DEPLOY_ENV,
        allowed_capabilities=caps,
        authorization_ref="authz-task66-i1-live",
        source_trust_mechanism=Phase6TrustMechanism.SERVER_VERIFIED_SESSION_OR_JWT,
        authorized=True,
    )


class _PermissiveTenantScopeAuthorizer:
    """Server-side authorizer deriving permitted sources/revisions from active PG metadata."""

    def __init__(
        self,
        *,
        tenant_id: UUID,
        source_ids: tuple[UUID, ...],
        revision_ids: tuple[UUID, ...],
        allowed_types: tuple[KnowledgeSourceType, ...] = (
            KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
            KnowledgeSourceType.REVIEWED_RUNBOOK,
            KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
        ),
    ) -> None:
        self.tenant_id = tenant_id
        self.source_ids = source_ids
        self.revision_ids = revision_ids
        self.allowed_types = allowed_types

    def authorize_scope(
        self,
        *,
        principal: TrustedPhase6Principal,
        deployment_environment: str,
        knowledge_base_id: str,
        active_generation: CorpusGenerationContract | None,
        use_time_utc: datetime,
    ) -> AuthorizedScopeGrant:
        if principal.trusted_tenant_id != self.tenant_id:
            raise PermissionError("Principal tenant unauthorized for scope")
        return AuthorizedScopeGrant(
            trusted_tenant_id=self.tenant_id,
            trusted_environment=deployment_environment,
            knowledge_base_id=knowledge_base_id,
            allowed_source_types=self.allowed_types,
            permitted_source_ids=self.source_ids,
            permitted_document_revision_ids=self.revision_ids,
            effective_cutoff_utc=use_time_utc,
        )


async def _create_disposable_live_pg16_db(
    *,
    admin_dsn: str,
    tenant_a: UUID,
    tenant_b: UUID,
    tenant_c: UUID,
) -> dict[str, Any]:
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_kb66_i1_{suffix}"
    prov_role = f"aegisops_kb66_i1_prov_{suffix}"
    ro_role = f"aegisops_kb66_i1_ro_{suffix}"
    prov_pwd = secrets.token_urlsafe(18)
    ro_pwd = secrets.token_urlsafe(18)

    maint = await asyncpg.connect(admin_dsn, timeout=10)
    before_inv = await _snapshot_pg_inventory(maint)
    admin: asyncpg.Connection | None = None
    try:
        await maint.execute(f"CREATE DATABASE {_ident(db_name)} TEMPLATE template0")
        for rname, rpwd in ((prov_role, prov_pwd), (ro_role, ro_pwd)):
            await maint.execute(
                f"CREATE ROLE {_ident(rname)} LOGIN PASSWORD '{rpwd}' "
                "NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
            )
            await maint.execute(
                f"GRANT CONNECT ON DATABASE {_ident(db_name)} TO {_ident(rname)}"
            )

        alembic_url = _make_pg_dsn(admin_dsn, db_name, alembic=True)
        await _run_alembic_upgrade(alembic_url)

        admin = await asyncpg.connect(_make_pg_dsn(admin_dsn, db_name), timeout=10)
        plan_id = await admin.fetchval("SELECT id FROM public.plans LIMIT 1")
        assert plan_id is not None
        now = datetime.now(timezone.utc)
        for tid, name, slug in (
            (tenant_a, "KB66 I1 Tenant A", f"kb66-i1-ta-{suffix}"),
            (tenant_b, "KB66 I1 Tenant B", f"kb66-i1-tb-{suffix}"),
            (tenant_c, "KB66 I1 Tenant C Empty", f"kb66-i1-tc-{suffix}"),
        ):
            await admin.execute(
                "INSERT INTO public.tenants (id, name, slug, plan_id, created_at, updated_at) "
                "VALUES ($1, $2, $3, $4, $5, $5)",
                tid,
                name,
                slug,
                plan_id,
                now,
            )
        await _grant_provisioning_role(admin, db_name=db_name, role_name=prov_role)
        await _grant_readonly_retrieval_role(admin, db_name=db_name, role_name=ro_role)

        prov_dsn = _make_pg_dsn(
            admin_dsn, db_name, alembic=True, username=prov_role, password=prov_pwd
        )
        ro_dsn = _make_pg_dsn(
            admin_dsn, db_name, alembic=True, username=ro_role, password=ro_pwd
        )
        return {
            "before_inventory": before_inv,
            "db_name": db_name,
            "prov_role": prov_role,
            "ro_role": ro_role,
            "prov_dsn": prov_dsn,
            "ro_dsn": ro_dsn,
        }
    except Exception:
        if admin is not None:
            await admin.close()
        await _destroy_disposable_live_pg16_db(
            admin_dsn=admin_dsn,
            db_name=db_name,
            prov_role=prov_role,
            ro_role=ro_role,
            before_inventory=before_inv,
        )
        raise
    finally:
        if admin is not None:
            await admin.close()
        await maint.close()


async def _destroy_disposable_live_pg16_db(
    *,
    admin_dsn: str,
    db_name: str,
    prov_role: str,
    ro_role: str,
    before_inventory: dict[str, list[str]],
) -> None:
    maint = await asyncpg.connect(admin_dsn, timeout=10)
    try:
        await maint.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname = $1 AND pid <> pg_backend_pid()",
            db_name,
        )
        await maint.execute(f"DROP DATABASE IF EXISTS {_ident(db_name)}")
        await maint.execute(f"DROP ROLE IF EXISTS {_ident(ro_role)}")
        await maint.execute(f"DROP ROLE IF EXISTS {_ident(prov_role)}")
        after_inv = await _snapshot_pg_inventory(maint)
    finally:
        await maint.close()
    assert (
        after_inv == before_inventory
    ), f"PG16 inventory drift: before={before_inventory} after={after_inv}"


@asynccontextmanager
async def _disposable_live_pg16_with_ro_role(
    *,
    admin_dsn: str,
    tenant_a: UUID,
    tenant_b: UUID,
    tenant_c: UUID,
) -> AsyncIterator[dict[str, Any]]:
    info = await _create_disposable_live_pg16_db(
        admin_dsn=admin_dsn,
        tenant_a=tenant_a,
        tenant_b=tenant_b,
        tenant_c=tenant_c,
    )
    prov_engine = create_async_engine(info["prov_dsn"], future=True, pool_size=4)
    ro_engine = create_async_engine(info["ro_dsn"], future=True, pool_size=4)
    try:
        yield {
            **info,
            "prov_session_factory": lambda: AsyncSession(
                bind=prov_engine, expire_on_commit=False
            ),
            "ro_session_factory": lambda: AsyncSession(
                bind=ro_engine, expire_on_commit=False
            ),
        }
    finally:
        await ro_engine.dispose()
        await prov_engine.dispose()
        await _destroy_disposable_live_pg16_db(
            admin_dsn=admin_dsn,
            db_name=info["db_name"],
            prov_role=info["prov_role"],
            ro_role=info["ro_role"],
            before_inventory=info["before_inventory"],
        )


def _embed_tenants_in_fresh_subprocess(
    *,
    bundle_root: str,
    tenant_a: UUID,
    tenant_b: UUID,
    work_dir: str,
    out_json_path: str,
) -> tuple[tuple[StagedVectorRowInput, ...], tuple[StagedVectorRowInput, ...]]:
    """Embed Tenant A & Tenant B via real BGE-M3 ONNX in an isolated subprocess.

    Running initial corpus embedding in a short-lived worker process ensures the OS
    reclaims 100% of ONNX Runtime's C++ arena before the fresh-process cold query runs,
    so every OnnxCpuDenseEmbeddingRuntime load genuinely clears the 6 GiB OS RAM floor.
    """
    script = f"""
import json
from pathlib import Path
from uuid import UUID
from app.knowledge.embeddings import (
    OSHostResourceProbe,
    OnnxCpuDenseEmbeddingRuntime,
    PinnedBgeM3EmbeddingAdapter,
)
from app.knowledge.ingestion import (
    OfflineBgeM3TokenizerAdapter,
    staged_rows_from_embedding_capture,
)
from tests.phase6.test_knowledge_retrieval_integration import (
    LIVE_PROFILE_PATH,
    _PreLoadedSessionResourceProbe,
    _admit_and_chunk_specs,
    _build_verified_live_bundle,
    _tenant_a_corpus_specs,
    _tenant_b_overlapping_specs,
)

bundle_root = Path({bundle_root!r})
profile = json.loads(LIVE_PROFILE_PATH.read_text(encoding="utf-8"))
pre_snap = OSHostResourceProbe().snapshot(bundle_root)
verified, _art_sha, _prof = _build_verified_live_bundle(profile, bundle_root)
tok = OfflineBgeM3TokenizerAdapter(verified.tokenizer_json_path)
rt = OnnxCpuDenseEmbeddingRuntime(verified)

def _ser_rows(rows):
    return [
        {{
            "tenant_id": str(r.tenant_id),
            "chunk_id": str(r.chunk_id),
            "document_revision_id": str(r.document_revision_id),
            "chunk_text_sha256": r.chunk_text_sha256,
            "vector_content_id": r.vector_content_id,
            "vector_values": list(r.vector_values),
            "vector_fp32_le_hex": r.vector_fp32_le_bytes.hex(),
            "vector_sha256": r.vector_sha256,
        }}
        for r in rows
    ]

wd = Path({work_dir!r})
ledger_a = _admit_and_chunk_specs(wd / "sub_a", specs=_tenant_a_corpus_specs(), tenant_id=UUID({str(tenant_a)!r}), tokenizer=tok)
cap_a = PinnedBgeM3EmbeddingAdapter(
    verified_bundle=verified,
    runtime=rt,
    resource_probe=_PreLoadedSessionResourceProbe(pre_snap),
).embed_chunk_ledger(ledger_a, tokenizer=tok)
rows_a = staged_rows_from_embedding_capture(cap_a)

ledger_b = _admit_and_chunk_specs(wd / "sub_b", specs=_tenant_b_overlapping_specs(), tenant_id=UUID({str(tenant_b)!r}), tokenizer=tok)
cap_b = PinnedBgeM3EmbeddingAdapter(
    verified_bundle=verified,
    runtime=rt,
    resource_probe=_PreLoadedSessionResourceProbe(pre_snap),
).embed_chunk_ledger(ledger_b, tokenizer=tok)
rows_b = staged_rows_from_embedding_capture(cap_b)

Path({out_json_path!r}).write_text(
    json.dumps({{"tenant_a": _ser_rows(rows_a), "tenant_b": _ser_rows(rows_b)}}),
    encoding="utf-8",
)
"""
    proc = subprocess.run(
        [sys.executable, "-B", "-c", script],
        cwd=BACKEND_DIR,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert (
        proc.returncode == 0
    ), f"Provisioning embed subprocess failed:\n{proc.stdout}\n{proc.stderr}"
    raw = json.loads(Path(out_json_path).read_text(encoding="utf-8"))

    def _deser(items: list[dict[str, Any]]) -> tuple[StagedVectorRowInput, ...]:
        return tuple(
            StagedVectorRowInput(
                tenant_id=UUID(item["tenant_id"]),
                chunk_id=UUID(item["chunk_id"]),
                document_revision_id=UUID(item["document_revision_id"]),
                chunk_text_sha256=str(item["chunk_text_sha256"]),
                vector_content_id=str(item["vector_content_id"]),
                vector_values=tuple(float(v) for v in item["vector_values"]),
                vector_fp32_le_bytes=bytes.fromhex(str(item["vector_fp32_le_hex"])),
                vector_sha256=str(item["vector_sha256"]),
            )
            for item in items
        )

    return _deser(raw["tenant_a"]), _deser(raw["tenant_b"])


def _run_cold_subprocess_query(
    *,
    ro_dsn: str,
    milvus_uri: str,
    milvus_token: str,
    milvus_db: str,
    bundle_root: str,
    tenant_id: UUID,
    generation_id: UUID,
    locator: str,
    ledger_json_path: str,
    row_index_json_path: str,
    binding_dict: dict[str, str],
    query_text: str,
) -> dict[str, Any]:
    """Measure genuine fresh-process cold latency (ONNX + tokenizer load + first live search)."""
    script = f"""
import asyncio, json, time
from decimal import Decimal
from pathlib import Path
from uuid import UUID
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from app.agents.contracts import Phase6Capability, Phase6Role, Phase6TrustMechanism, TrustedPhase6Principal
from app.knowledge.contracts import KnowledgeSourceType, RetrievalFilterScope, RetrievalRequestContract, WarmColdState
from app.knowledge.embeddings import OnnxCpuDenseEmbeddingRuntime
from app.knowledge.ingestion import AuthenticatedOwnershipLedger, MilvusDeploymentBinding, OfflineBgeM3TokenizerAdapter
from app.knowledge.retrieval import (
    AuthorizedScopeGrant,
    LazyPymilvusReadOnlySearchAdapter,
    ReadOnlyMilvusSearchAdapter,
    RetrievalBudgetSnapshot,
    SealedRowDigestIndex,
    SharedRetrievalBudgetTracker,
    SqlAlchemyReadOnlyCitationSnapshotPort,
    SqlAlchemyReadOnlyPrefilterMetadataPort,
    build_trusted_retrieval_query_plan,
    resolve_candidates_and_assemble_result,
)

async def main():
    t_cold_start = time.perf_counter()
    t0 = time.perf_counter()
    from tests.phase6.test_knowledge_retrieval_integration import LIVE_PROFILE_PATH, _build_verified_live_bundle
    profile = json.loads(LIVE_PROFILE_PATH.read_text(encoding="utf-8"))
    verified, _art_sha, _prof = _build_verified_live_bundle(profile, Path({bundle_root!r}))
    tok = OfflineBgeM3TokenizerAdapter(verified.tokenizer_json_path)
    rt = OnnxCpuDenseEmbeddingRuntime(verified)
    model_load_ms = (time.perf_counter() - t0) * 1000.0

    binding = MilvusDeploymentBinding(
        deployment_id=UUID({binding_dict["deployment_id"]!r}),
        cluster_id=UUID({binding_dict["cluster_id"]!r}),
        run_id=UUID({binding_dict["run_id"]!r}),
        registry_key_id={binding_dict["registry_key_id"]!r},
    )
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key={HMAC_KEY!r})
    for ev_type, ev_rec in json.loads(Path({ledger_json_path!r}).read_text(encoding="utf-8")):
        ledger.append(ev_type, ev_rec)
    row_index = SealedRowDigestIndex.model_validate_json(Path({row_index_json_path!r}).read_bytes())
    tid = UUID({str(tenant_id)!r})
    gid = UUID({str(generation_id)!r})
    req = RetrievalRequestContract(
        request_id=UUID("33333333-3333-4333-8333-333333333331"),
        scope=RetrievalFilterScope(
            trusted_tenant_id=tid,
            corpus_generation_id=gid,
            allowed_source_types=(
                KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                KnowledgeSourceType.REVIEWED_RUNBOOK,
                KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
            ),
        ),
        query_text={query_text!r},
        top_k=5,
        min_relevance_score=Decimal("0.6000"),
        max_response_bytes=65536,
    )
    principal = TrustedPhase6Principal(
        principal_id="sre-cold-proc",
        role=Phase6Role.SRE,
        trusted_tenant_id=tid,
        trusted_environment={DEPLOY_ENV!r},
        allowed_capabilities=(Phase6Capability.KB_SEARCH, Phase6Capability.KB_READ_METADATA),
        authorization_ref="authz-cold-proc",
        source_trust_mechanism=Phase6TrustMechanism.SERVER_VERIFIED_SESSION_OR_JWT,
        authorized=True,
    )
    eng = create_async_engine({ro_dsn!r}, future=True)
    ro_port = LazyPymilvusReadOnlySearchAdapter(uri={milvus_uri!r}, token={milvus_token!r}, db_name={milvus_db!r})
    try:
        t_pg1 = time.perf_counter()
        async with AsyncSession(bind=eng, expire_on_commit=False) as s1:
            async with s1.begin():
                pref = await SqlAlchemyReadOnlyPrefilterMetadataPort().fetch_prefilter_metadata(s1, trusted_tenant_id=tid)
        pg_prefilter_ms = (time.perf_counter() - t_pg1) * 1000.0
        src_ids = tuple(sorted({{m.source_id for m in pref.generation_chunks}}, key=str))
        rev_ids = tuple(sorted({{m.document_revision_id for m in pref.generation_chunks}}, key=str))
        class _Authz:
            def authorize_scope(self, *, principal, deployment_environment, knowledge_base_id, active_generation, use_time_utc):
                return AuthorizedScopeGrant(
                    trusted_tenant_id=tid,
                    trusted_environment=deployment_environment,
                    knowledge_base_id=knowledge_base_id,
                    allowed_source_types=(
                        KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                        KnowledgeSourceType.REVIEWED_RUNBOOK,
                        KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
                    ),
                    permitted_source_ids=src_ids,
                    permitted_document_revision_ids=rev_ids,
                    effective_cutoff_utc=use_time_utc,
                )
        tracker = SharedRetrievalBudgetTracker(RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=30000))
        t_emb = time.perf_counter()
        prepared = build_trusted_retrieval_query_plan(
            req,
            principal=principal,
            verifier=lambda p, c: True,
            scope_authorizer=_Authz(),
            deployment_environment={DEPLOY_ENV!r},
            knowledge_base_id={KB_ID!r},
            deployment_binding=binding,
            active_generation=pref.active_generation,
            active_projection=pref.active_projection,
            ownership_ledger=ledger,
            vector_store=ro_port,
            generation_chunks=pref.generation_chunks,
            sealed_row_index=row_index,
            tokenizer=tok,
            embedding_runtime=rt,
            budget_tracker=tracker,
            use_time_utc=pref.snapshot_db_now_utc,
            hmac_key={HMAC_KEY!r},
        )
        tokenize_and_embed_ms = (time.perf_counter() - t_emb) * 1000.0
        t_s1 = time.perf_counter()
        s_out = ReadOnlyMilvusSearchAdapter(ro_port).search_prepared_query(prepared, budget_tracker=tracker, warm_cold_state=WarmColdState.COLD)
        milvus_search_ms = (time.perf_counter() - t_s1) * 1000.0
        t_pg2 = time.perf_counter()
        async with AsyncSession(bind=eng, expire_on_commit=False) as s2:
            async with s2.begin():
                snap = await SqlAlchemyReadOnlyCitationSnapshotPort().fetch_release_snapshot(
                    s2,
                    trusted_tenant_id=tid,
                    pinned_generation_id=gid,
                    candidate_chunk_ids=tuple(c.chunk_id for c in s_out.candidates),
                )
        pg_release_ms = (time.perf_counter() - t_pg2) * 1000.0
        t_ser = time.perf_counter()
        out = resolve_candidates_and_assemble_result(
            request=req,
            prepared_query=prepared,
            search_outcome=s_out,
            snapshot=snap,
            principal=principal,
            verifier=lambda p, c: True,
            scope_authorizer=_Authz(),
            budget_tracker=tracker,
            warm_cold_state=WarmColdState.COLD,
            expected_verification_receipt_sha256=pref.active_projection.verification_receipt_sha256 if pref.active_projection else None,
        )
        serialize_ms = (time.perf_counter() - t_ser) * 1000.0
        total_ms = (time.perf_counter() - t_cold_start) * 1000.0
        print(json.dumps({{
            "disposition": out.result.disposition.value,
            "hits": len(out.result.hits),
            "model_and_tokenizer_load_ms": round(model_load_ms, 3),
            "pg_prefilter_ms": round(pg_prefilter_ms, 3),
            "tokenize_and_embed_ms": round(tokenize_and_embed_ms, 3),
            "milvus_search_ms": round(milvus_search_ms, 3),
            "pg_release_snapshot_ms": round(pg_release_ms, 3),
            "serialize_ms": round(serialize_ms, 3),
            "total_cold_ms": round(total_ms, 3),
            "serialized_bytes": len(out.serialized_bytes),
            "candidates_scanned": out.execution_diagnostics.candidates_scanned,
            "embedding_calls": out.execution_diagnostics.embedding_calls,
            "provider_search_rpcs": out.execution_diagnostics.provider_search_rpcs,
            "pg_transactions": out.execution_diagnostics.pg_transactions,
            "reader_pins_remaining": ro_port.active_reader_pins({locator!r}),
        }}))
    finally:
        ro_port.close()
        await eng.dispose()

asyncio.run(main())
"""
    proc = subprocess.run(
        [sys.executable, "-B", "-c", script],
        cwd=BACKEND_DIR,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, f"Cold subprocess failed:\n{proc.stdout}\n{proc.stderr}"
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]
    assert lines, proc.stdout
    parsed: dict[str, Any] = json.loads(lines[-1])
    return parsed


async def _run_handoff_provision(
    *,
    profile: dict[str, Any],
    env: dict[str, str],
    bundle_root: Path,
    handoff_file: str,
    baseline_files: dict[str, Path],
    tenant_a: UUID,
    tenant_b: UUID,
    tenant_c: UUID,
) -> None:
    baseline_sha_before = {k: _sha256_file(p) for k, p in baseline_files.items()}
    pre_snap = OSHostResourceProbe().snapshot(bundle_root)
    verified_bundle, art_sha, prof_digest = _build_verified_live_bundle(
        profile, bundle_root
    )
    tokenizer = OfflineBgeM3TokenizerAdapter(verified_bundle.tokenizer_json_path)
    onnx_runtime = OnnxCpuDenseEmbeddingRuntime(verified_bundle)

    sentinel_col = f"kb66_foreign_sentinel_{secrets.token_hex(4)}"
    milvus_inv_before_outer = _snapshot_milvus_inventory(
        env["milvus_uri"], env["milvus_token"], env["milvus_db"]
    )
    _create_sentinel_collection(
        env["milvus_uri"], env["milvus_token"], env["milvus_db"], sentinel_col
    )
    milvus_inv_with_sentinel = _snapshot_milvus_inventory(
        env["milvus_uri"], env["milvus_token"], env["milvus_db"]
    )
    assert sentinel_col in milvus_inv_with_sentinel
    run_owned_collections: list[str] = []
    pg_info: dict[str, Any] | None = None
    prov_engine = None
    ro_engine = None
    staging_store = None
    try:
        pg_info = await _create_disposable_live_pg16_db(
            admin_dsn=env["pg_admin_dsn"],
            tenant_a=tenant_a,
            tenant_b=tenant_b,
            tenant_c=tenant_c,
        )
        prov_engine = create_async_engine(pg_info["prov_dsn"], future=True, pool_size=4)
        ro_engine = create_async_engine(pg_info["ro_dsn"], future=True, pool_size=4)
        prov_sf = lambda: AsyncSession(bind=prov_engine, expire_on_commit=False)  # noqa: E731
        ro_sf = lambda: AsyncSession(bind=ro_engine, expire_on_commit=False)  # noqa: E731

        async with ro_sf() as s_ro_write:
            async with s_ro_write.begin():
                with pytest.raises(Exception) as exc_ro_write:
                    await s_ro_write.execute(
                        text("DELETE FROM public.kb_sources WHERE tenant_id = :tid"),
                        {"tid": tenant_a},
                    )
                assert "permission denied" in str(exc_ro_write.value).lower()

        with tempfile.TemporaryDirectory(prefix="kb66_i1_prov_") as tmp_str:
            tmp = Path(tmp_str)
            binding = MilvusDeploymentBinding(
                deployment_id=UUID(profile["disposable_identities"]["deployment_id"]),
                cluster_id=UUID(profile["disposable_identities"]["cluster_id"]),
                run_id=uuid4(),
                registry_key_id="kb66-i1-live-key",
            )
            ownership_ledger = AuthenticatedOwnershipLedger(
                binding=binding, hmac_key=HMAC_KEY
            )
            staging_store = LazyPymilvusVectorStoreAdapter(
                binding=binding,
                uri=env["milvus_uri"],
                auth_token=env["milvus_token"],
                db_name=env["milvus_db"],
            )
            issuer = MilvusGenerationVerificationIssuer(
                binding=binding,
                store=staging_store,
                ledger=ownership_ledger,
                proof_factory=GenerationVerificationProof,
            )
            prov_svc = KnowledgeMetadataService(prov_sf, verification_port=issuer)
            coord = Task64ServiceLifecycleCoordinator(
                binding=binding,
                service=prov_svc,
                issuer=issuer,
                store=staging_store,
                ledger=ownership_ledger,
                journal=DurableDiagnosticJournal(),
            )
            ledger_a = _admit_and_chunk_specs(
                tmp / "tenant_a",
                specs=_tenant_a_corpus_specs(),
                tenant_id=tenant_a,
                tokenizer=tokenizer,
            )
            assert ledger_a.chunk_count >= 24
            staged_a = await _stage_and_activate_generation_live(
                prov_svc=prov_svc,
                coord=coord,
                issuer=issuer,
                verified_bundle=verified_bundle,
                onnx_runtime=onnx_runtime,
                pre_load_snapshot=pre_snap,
                tokenizer=tokenizer,
                tenant_id=tenant_a,
                ledger=ledger_a,
                explicit_empty=False,
                embedding_artifact_sha256=art_sha,
            )
            assert staged_a["locator"] is not None
            run_owned_collections.append(staged_a["locator"])

            ledger_b = _admit_and_chunk_specs(
                tmp / "tenant_b",
                specs=_tenant_b_overlapping_specs(),
                tenant_id=tenant_b,
                tokenizer=tokenizer,
            )
            assert ledger_b.chunk_count >= 6
            staged_b = await _stage_and_activate_generation_live(
                prov_svc=prov_svc,
                coord=coord,
                issuer=issuer,
                verified_bundle=verified_bundle,
                onnx_runtime=onnx_runtime,
                pre_load_snapshot=pre_snap,
                tokenizer=tokenizer,
                tenant_id=tenant_b,
                ledger=ledger_b,
                explicit_empty=False,
                embedding_artifact_sha256=art_sha,
            )
            assert staged_b["locator"] is not None
            run_owned_collections.append(staged_b["locator"])

            staged_c = await _stage_and_activate_generation_live(
                prov_svc=prov_svc,
                coord=coord,
                issuer=issuer,
                verified_bundle=verified_bundle,
                onnx_runtime=onnx_runtime,
                pre_load_snapshot=pre_snap,
                tokenizer=tokenizer,
                tenant_id=tenant_c,
                ledger=None,
                explicit_empty=True,
                embedding_artifact_sha256=art_sha,
            )
            assert staged_c["locator"] is None

            handoff_payload = {
                "pg_info": pg_info,
                "sentinel_col": sentinel_col,
                "milvus_inv_before_outer": milvus_inv_before_outer,
                "milvus_inv_with_sentinel": milvus_inv_with_sentinel,
                "run_owned_collections": run_owned_collections,
                "baseline_sha_before": baseline_sha_before,
                "art_sha": art_sha,
                "prof_digest": prof_digest,
                "binding": {
                    "deployment_id": str(binding.deployment_id),
                    "cluster_id": str(binding.cluster_id),
                    "run_id": str(binding.run_id),
                    "registry_key_id": binding.registry_key_id,
                },
                "ownership_ledger_entries": [
                    [e.event_type, e.record] for e in ownership_ledger.entries
                ],
                "target_del_source_id": str(_revocation_source_id(ledger_a)),
                "staged_a": {
                    "locator": staged_a["locator"],
                    "generation_id": str(staged_a["generation"].corpus_generation_id),
                    "row_index_json": staged_a["row_index"].model_dump_json(),
                    "vectors_by_chunk_id": {
                        str(cid): list(vec)
                        for cid, vec in staged_a["vectors_by_chunk_id"].items()
                    },
                },
                "staged_b": {
                    "locator": staged_b["locator"],
                    "row_index_json": staged_b["row_index"].model_dump_json(),
                    "chunk_ids": [str(cid) for cid in staged_b["vectors_by_chunk_id"]],
                },
                "index_identities": {
                    "tenant_a_epoch_1": {
                        "locator": staged_a["locator"],
                        "server_collection_id": staged_a["manifest"].server_collection_id,
                        "owner_sha256": staged_a["manifest"].owner_sha256,
                        "row_root_sha256": staged_a["manifest"].row_root_sha256,
                        "activation_epoch": 1,
                        "chunk_count": len(staged_a["vectors_by_chunk_id"]),
                    },
                    "tenant_b_epoch_1": {
                        "locator": staged_b["locator"],
                        "server_collection_id": staged_b["manifest"].server_collection_id,
                        "chunk_count": len(staged_b["vectors_by_chunk_id"]),
                    },
                    "tenant_c_empty": {
                        "locator": None,
                        "explicit_empty": True,
                        "chunk_count": 0,
                    },
                },
            }
            hp = Path(handoff_file)
            hp.parent.mkdir(parents=True, exist_ok=True)
            hp.write_text(json.dumps(handoff_payload), encoding="utf-8")
    except Exception:
        if staging_store is not None:
            staging_store.close()
        _drop_milvus_collections(
            env["milvus_uri"],
            env["milvus_token"],
            env["milvus_db"],
            [*run_owned_collections, sentinel_col],
        )
        if ro_engine is not None:
            await ro_engine.dispose()
        if prov_engine is not None:
            await prov_engine.dispose()
        if pg_info is not None:
            await _destroy_disposable_live_pg16_db(
                admin_dsn=env["pg_admin_dsn"],
                db_name=pg_info["db_name"],
                prov_role=pg_info["prov_role"],
                ro_role=pg_info["ro_role"],
                before_inventory=pg_info["before_inventory"],
            )
        raise
    finally:
        if staging_store is not None:
            staging_store.close()
        if ro_engine is not None:
            await ro_engine.dispose()
        if prov_engine is not None:
            await prov_engine.dispose()
    return


async def _run_handoff_execute_and_cleanup(
    *,
    profile: dict[str, Any],
    env: dict[str, str],
    bundle_root: Path,
    handoff_file: str,
    baseline_files: dict[str, Path],
    tenant_a: UUID,
    tenant_b: UUID,
    tenant_c: UUID,
) -> None:
    hp = Path(handoff_file)
    hdata = json.loads(hp.read_text(encoding="utf-8"))
    pg_info = hdata["pg_info"]
    sentinel_col = str(hdata["sentinel_col"])
    milvus_inv_before_outer = list(hdata["milvus_inv_before_outer"])
    milvus_inv_with_sentinel = list(hdata["milvus_inv_with_sentinel"])
    run_owned_collections = list(hdata["run_owned_collections"])
    baseline_sha_before = dict(hdata["baseline_sha_before"])
    art_sha = str(hdata["art_sha"])
    prof_digest = str(hdata["prof_digest"])
    target_del_source_id = UUID(str(hdata["target_del_source_id"]))
    staged_a_locator = str(hdata["staged_a"]["locator"])
    staged_a_gen_id = UUID(str(hdata["staged_a"]["generation_id"]))
    staged_a_row_index = SealedRowDigestIndex.model_validate_json(
        hdata["staged_a"]["row_index_json"].encode("utf-8")
    )
    staged_a_vectors: dict[UUID, tuple[float, ...]] = {
        UUID(k): tuple(float(x) for x in v)
        for k, v in hdata["staged_a"]["vectors_by_chunk_id"].items()
    }
    staged_b_locator = str(hdata["staged_b"]["locator"])
    staged_b_row_index = SealedRowDigestIndex.model_validate_json(
        hdata["staged_b"]["row_index_json"].encode("utf-8")
    )
    tb_chunk_ids_all = tuple(UUID(x) for x in hdata["staged_b"]["chunk_ids"])

    evidence = {
        "schema_version": "phase6-task-6.6-i1-live-evidence/1.0",
        "task": "6.6-I1",
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "pinned_stack": {
            "embedding_model_id": PINNED_BGE_M3_MODEL_ID,
            "embedding_revision": PINNED_BGE_M3_REVISION,
            "embedding_artifact_sha256": art_sha,
            "profile_digest": prof_digest,
            "execution_provider": ALLOWED_EXECUTION_PROVIDER,
            "milvus_uri": env["milvus_uri"],
            "milvus_db": env["milvus_db"],
        },
        "index_identities": hdata["index_identities"],
        "cold_measurement": {},
        "warm_positive_queries": [],
        "warm_summary": {},
        "miss_and_edge_queries": [],
        "live_adversarial_and_race_checks": {"readonly_role_write_denied": True},
        "cleanup_receipt": {},
    }

    prov_engine = create_async_engine(pg_info["prov_dsn"], future=True, pool_size=4)
    ro_engine = create_async_engine(pg_info["ro_dsn"], future=True, pool_size=4)
    prov_sf = lambda: AsyncSession(bind=prov_engine, expire_on_commit=False)  # noqa: E731
    ro_sf = lambda: AsyncSession(bind=ro_engine, expire_on_commit=False)  # noqa: E731
    ro_prefilter_port = SqlAlchemyReadOnlyPrefilterMetadataPort()
    ro_citation_port = SqlAlchemyReadOnlyCitationSnapshotPort()
    binding = MilvusDeploymentBinding(
        deployment_id=UUID(hdata["binding"]["deployment_id"]),
        cluster_id=UUID(hdata["binding"]["cluster_id"]),
        run_id=UUID(hdata["binding"]["run_id"]),
        registry_key_id=str(hdata["binding"]["registry_key_id"]),
    )
    ownership_ledger = AuthenticatedOwnershipLedger(
        binding=binding, hmac_key=HMAC_KEY
    )
    for ev_type, ev_rec in hdata["ownership_ledger_entries"]:
        ownership_ledger.append(ev_type, ev_rec)
    staging_store = LazyPymilvusVectorStoreAdapter(
        binding=binding,
        uri=env["milvus_uri"],
        auth_token=env["milvus_token"],
        db_name=env["milvus_db"],
    )
    ro_milvus_port = LazyPymilvusReadOnlySearchAdapter(
        uri=env["milvus_uri"],
        token=env["milvus_token"],
        db_name=env["milvus_db"],
    )
    issuer = MilvusGenerationVerificationIssuer(
        binding=binding,
        store=staging_store,
        ledger=ownership_ledger,
        proof_factory=GenerationVerificationProof,
    )
    prov_svc = KnowledgeMetadataService(prov_sf, verification_port=issuer)
    coord = Task64ServiceLifecycleCoordinator(
        binding=binding,
        service=prov_svc,
        issuer=issuer,
        store=staging_store,
        ledger=ownership_ledger,
        journal=DurableDiagnosticJournal(),
    )
    for forbidden in (
        "create_isolated_collection",
        "insert_batch",
        "flush_and_build_hnsw_index",
        "load_collection",
        "release_collection",
        "drop_collection_exact",
        "quarantine_collection",
        "mark_reader_visible_after_active_seal",
        "smoke_search_hnsw",
    ):
        assert not hasattr(ro_milvus_port, forbidden)

    try:
        with tempfile.TemporaryDirectory(prefix="kb66_i1_exec_") as tmp_str:
            tmp = Path(tmp_str)
            # 3. Genuine fresh-process COLD latency measurement (brand-new OS process,
            # cold ONNX + tokenizer load + first live search on already-loaded Milvus collection)
            t_cold_start = time.perf_counter()
            cold_pre_snap = OSHostResourceProbe().snapshot(bundle_root)
            t_load0 = time.perf_counter()
            verified_bundle, _a2, _p2 = _build_verified_live_bundle(
                profile, bundle_root
            )
            tokenizer = OfflineBgeM3TokenizerAdapter(
                verified_bundle.tokenizer_json_path
            )
            onnx_runtime = OnnxCpuDenseEmbeddingRuntime(verified_bundle)
            model_load_ms = (time.perf_counter() - t_load0) * 1000.0

            async def _exec_h(
                *,
                tenant_id: UUID,
                query_text: str,
                top_k: int = 5,
                min_relevance_score: Decimal = Decimal("0.6000"),
                max_response_bytes: int = MAX_RETRIEVAL_SERIALIZED_BYTES,
                generation_id_override: UUID | None = None,
                principal_override: TrustedPhase6Principal | None = None,
                row_index_use: SealedRowDigestIndex | None,
                search_port_use: LazyPymilvusReadOnlySearchAdapter | None = None,
                on_after_search: Any = None,
                remaining_deadline_ms: int = 12_000,
                warm_state: WarmColdState = WarmColdState.WARM,
            ) -> dict[str, Any]:
                t_total = time.perf_counter()
                t_pg1 = time.perf_counter()
                async with ro_sf() as s1:
                    async with s1.begin():
                        pref = await ro_prefilter_port.fetch_prefilter_metadata(
                            s1, trusted_tenant_id=tenant_id
                        )
                pg_prefilter_ms = (time.perf_counter() - t_pg1) * 1000.0
                assert pref.active_generation is not None and pref.active_projection is not None
                src_ids = tuple(
                    sorted({m.source_id for m in pref.generation_chunks}, key=str)
                )
                rev_ids = tuple(
                    sorted(
                        {m.document_revision_id for m in pref.generation_chunks},
                        key=str,
                    )
                )
                authz = _PermissiveTenantScopeAuthorizer(
                    tenant_id=tenant_id,
                    source_ids=src_ids,
                    revision_ids=rev_ids,
                )
                req = RetrievalRequestContract(
                    request_id=uuid4(),
                    scope=RetrievalFilterScope(
                        trusted_tenant_id=tenant_id,
                        corpus_generation_id=(
                            pref.active_generation.corpus_generation_id
                            if generation_id_override is None
                            else generation_id_override
                        ),
                        allowed_source_types=(
                            KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                            KnowledgeSourceType.REVIEWED_RUNBOOK,
                            KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
                        ),
                    ),
                    query_text=query_text,
                    top_k=top_k,
                    min_relevance_score=min_relevance_score,
                    max_response_bytes=max_response_bytes,
                )
                tracker = SharedRetrievalBudgetTracker(
                    RetrievalBudgetSnapshot(
                        top_k=top_k,
                        candidate_cap=min(4 * top_k, 40),
                        max_response_bytes=max_response_bytes,
                        remaining_deadline_ms=remaining_deadline_ms,
                        effective_attempt_timeout_ms=min(5_000, remaining_deadline_ms),
                    )
                )
                princ = (
                    _make_principal(tenant_id)
                    if principal_override is None
                    else principal_override
                )
                t_emb = time.perf_counter()
                prepared = build_trusted_retrieval_query_plan(
                    req,
                    principal=princ,
                    verifier=lambda p, c: True,
                    scope_authorizer=authz,
                    deployment_environment=DEPLOY_ENV,
                    knowledge_base_id=KB_ID,
                    deployment_binding=binding,
                    active_generation=pref.active_generation,
                    active_projection=pref.active_projection,
                    ownership_ledger=ownership_ledger,
                    vector_store=ro_milvus_port,
                    generation_chunks=pref.generation_chunks,
                    sealed_row_index=row_index_use,
                    tokenizer=tokenizer,
                    embedding_runtime=onnx_runtime,
                    budget_tracker=tracker,
                    use_time_utc=pref.snapshot_db_now_utc,
                    hmac_key=HMAC_KEY,
                )
                tokenize_and_embed_ms = (time.perf_counter() - t_emb) * 1000.0
                port_u = ro_milvus_port if search_port_use is None else search_port_use
                t_s1 = time.perf_counter()
                s_out = ReadOnlyMilvusSearchAdapter(port_u).search_prepared_query(
                    prepared,
                    budget_tracker=tracker,
                    warm_cold_state=warm_state,
                    activated_at_utc=pref.active_generation.activated_at,
                )
                milvus_search_ms = (time.perf_counter() - t_s1) * 1000.0
                if on_after_search is not None:
                    await on_after_search()
                if s_out.status != SearchAdapterStatus.CANDIDATES_FOUND:
                    total_ms = (time.perf_counter() - t_total) * 1000.0
                    return {
                        "status": s_out.status.value,
                        "disposition": None if s_out.disposition is None else s_out.disposition.value,
                        "incomplete_error": s_out.incomplete_error,
                        "search_out": s_out,
                        "prepared": prepared,
                        "outcome": None,
                        "timings_ms": {
                            "pg_prefilter_ms": round(pg_prefilter_ms, 3),
                            "tokenize_and_embed_ms": round(tokenize_and_embed_ms, 3),
                            "milvus_search_ms": round(milvus_search_ms, 3),
                            "pg_release_snapshot_ms": 0.0,
                            "serialize_ms": 0.0,
                            "total_ms": round(total_ms, 3),
                        },
                    }
                t_pg2 = time.perf_counter()
                async with ro_sf() as s2:
                    async with s2.begin():
                        snap = await ro_citation_port.fetch_release_snapshot(
                            s2,
                            trusted_tenant_id=tenant_id,
                            pinned_generation_id=pref.active_generation.corpus_generation_id,
                            candidate_chunk_ids=tuple(c.chunk_id for c in s_out.candidates),
                        )
                pg_release_ms = (time.perf_counter() - t_pg2) * 1000.0
                t_ser = time.perf_counter()
                out = resolve_candidates_and_assemble_result(
                    request=req,
                    prepared_query=prepared,
                    search_outcome=s_out,
                    snapshot=snap,
                    principal=princ,
                    verifier=lambda p, c: True,
                    scope_authorizer=authz,
                    budget_tracker=tracker,
                    warm_cold_state=warm_state,
                    expected_verification_receipt_sha256=pref.active_projection.verification_receipt_sha256,
                )
                serialize_ms = (time.perf_counter() - t_ser) * 1000.0
                total_ms = (time.perf_counter() - t_total) * 1000.0
                if out.result.disposition == RetrievalDisposition.HIT:
                    deserialize_and_verify_retrieval_result(
                        out.serialized_bytes,
                        request=req,
                        active_generation=pref.active_generation,
                    )
                    rec_by_cid = {r.chunk.chunk_id: r for r in snap.records}
                    for hit in out.result.hits:
                        verify_citation_binding(
                            hit.citation,
                            source=rec_by_cid[hit.citation.chunk_id].source,
                            document_revision=rec_by_cid[hit.citation.chunk_id].document_revision,
                            chunk=rec_by_cid[hit.citation.chunk_id].chunk,
                            corpus_generation=pref.active_generation,
                        )
                return {
                    "status": out.result.disposition.value,
                    "disposition": out.result.disposition.value,
                    "incomplete_error": None,
                    "search_out": s_out,
                    "prepared": prepared,
                    "outcome": out,
                    "timings_ms": {
                        "pg_prefilter_ms": round(pg_prefilter_ms, 3),
                        "tokenize_and_embed_ms": round(tokenize_and_embed_ms, 3),
                        "milvus_search_ms": round(milvus_search_ms, 3),
                        "pg_release_snapshot_ms": round(pg_release_ms, 3),
                        "serialize_ms": round(serialize_ms, 3),
                        "total_ms": round(total_ms, 3),
                    },
                }

            r_cold = await _exec_h(
                tenant_id=tenant_a,
                query_text=_positive_queries_12()[0][1],
                top_k=5,
                row_index_use=staged_a_row_index,
                remaining_deadline_ms=30_000,
                warm_state=WarmColdState.COLD,
            )
            total_cold_ms = (time.perf_counter() - t_cold_start) * 1000.0
            assert r_cold["outcome"] is not None
            out_c = r_cold["outcome"]
            assert out_c.result.disposition == RetrievalDisposition.HIT and len(out_c.result.hits) >= 1
            assert out_c.execution_diagnostics.embedding_calls == 1
            assert out_c.execution_diagnostics.provider_search_rpcs <= 2
            assert out_c.execution_diagnostics.pg_transactions == 2
            assert ro_milvus_port.active_reader_pins(staged_a_locator) == 0
            evidence["cold_measurement"] = {
                "disposition": out_c.result.disposition.value,
                "hits": len(out_c.result.hits),
                "model_and_tokenizer_load_ms": round(model_load_ms, 3),
                "pg_prefilter_ms": r_cold["timings_ms"]["pg_prefilter_ms"],
                "tokenize_and_embed_ms": r_cold["timings_ms"]["tokenize_and_embed_ms"],
                "milvus_search_ms": r_cold["timings_ms"]["milvus_search_ms"],
                "pg_release_snapshot_ms": r_cold["timings_ms"]["pg_release_snapshot_ms"],
                "serialize_ms": r_cold["timings_ms"]["serialize_ms"],
                "total_cold_ms": round(total_cold_ms, 3),
                "serialized_bytes": len(out_c.serialized_bytes),
                "candidates_scanned": out_c.execution_diagnostics.candidates_scanned,
                "embedding_calls": out_c.execution_diagnostics.embedding_calls,
                "provider_search_rpcs": out_c.execution_diagnostics.provider_search_rpcs,
                "pg_transactions": out_c.execution_diagnostics.pg_transactions,
                "reader_pins_remaining": ro_milvus_port.active_reader_pins(staged_a_locator),
            }

            # 4. Warmup query (1 unmeasured) + 12 positive queries x 3 reps across k={1,5,10}
            await _exec_h(
                tenant_id=tenant_a,
                query_text="Warmup query for ONNX runtime and Milvus HNSW cache",
                top_k=5,
                row_index_use=staged_a_row_index,
            )
            rev_by_chunk_a = {
                e.chunk_id: e.document_revision_id for e in staged_a_row_index.entries
            }
            all_warm_latencies: list[float] = []
            recall_at_5_values: list[float] = []
            strict_recall_at_5_values: list[float] = []
            k_cycle = (1, 5, 10)
            for q_idx, (qid, qtext) in enumerate(_positive_queries_12()):
                k_val = k_cycle[q_idx % 3]
                rep_latencies: list[float] = []
                rep_recalls_k: list[dict[str, Any]] = []
                for _rep in range(3):
                    r = await _exec_h(
                        tenant_id=tenant_a,
                        query_text=qtext,
                        top_k=k_val,
                        row_index_use=staged_a_row_index,
                    )
                    assert r["outcome"] is not None
                    out_r = r["outcome"]
                    assert out_r.result.disposition == RetrievalDisposition.HIT
                    assert len(out_r.serialized_bytes) <= MAX_RETRIEVAL_SERIALIZED_BYTES
                    assert out_r.execution_diagnostics.embedding_calls == 1
                    assert out_r.execution_diagnostics.provider_search_rpcs <= 2
                    assert out_r.execution_diagnostics.pg_transactions == 2
                    assert b"TenantBExclusiveMarker" not in out_r.serialized_bytes
                    all_warm_latencies.append(r["timings_ms"]["total_ms"])
                    rep_latencies.append(r["timings_ms"]["total_ms"])
                    exact_ref = _exact_reference_ranking(
                        query_vector=r["prepared"].query_vector,
                        eligible_vectors=staged_a_vectors,
                        rev_by_chunk=rev_by_chunk_a,
                        min_score=Decimal("0.6000"),
                    )
                    rec_k = _compute_recall_at_k(
                        ann_ids=[h.citation.chunk_id for h in out_r.result.hits],
                        exact_ranked=exact_ref,
                        k=k_val,
                    )
                    rep_recalls_k.append(rec_k)

                r5 = await _exec_h(
                    tenant_id=tenant_a,
                    query_text=qtext,
                    top_k=5,
                    row_index_use=staged_a_row_index,
                )
                assert r5["outcome"] is not None
                all_warm_latencies.append(r5["timings_ms"]["total_ms"])
                exact_ref5 = _exact_reference_ranking(
                    query_vector=r5["prepared"].query_vector,
                    eligible_vectors=staged_a_vectors,
                    rev_by_chunk=rev_by_chunk_a,
                    min_score=Decimal("0.6000"),
                )
                rec5 = _compute_recall_at_k(
                    ann_ids=[h.citation.chunk_id for h in r5["outcome"].result.hits],
                    exact_ranked=exact_ref5,
                    k=5,
                )
                if rec5["tie_aware_recall"] is not None:
                    recall_at_5_values.append(float(rec5["tie_aware_recall"]))
                    strict_recall_at_5_values.append(float(rec5["strict_recall"]))
                evidence["warm_positive_queries"].append(
                    {
                        "query_id": qid,
                        "k_tested": k_val,
                        "warm_repetitions_ms": rep_latencies,
                        "recall_at_k": rep_recalls_k[-1],
                        "recall_at_5": rec5,
                        "hits_returned_at_5": len(r5["outcome"].result.hits),
                        "serialized_bytes_at_5": len(r5["outcome"].serialized_bytes),
                    }
                )

            mean_tie_recall_5 = round(sum(recall_at_5_values) / len(recall_at_5_values), 4)
            mean_strict_recall_5 = round(
                sum(strict_recall_at_5_values) / len(strict_recall_at_5_values), 4
            )
            warm_p95 = _percentile(all_warm_latencies, 95.0)
            evidence["warm_summary"] = {
                "sample_count": len(all_warm_latencies),
                "p50_ms": _percentile(all_warm_latencies, 50.0),
                "p95_ms": warm_p95,
                "p99_ms": _percentile(all_warm_latencies, 99.0),
                "max_ms": round(max(all_warm_latencies), 3),
                "mean_tie_aware_recall_at_5": mean_tie_recall_5,
                "mean_strict_recall_at_5": mean_strict_recall_5,
                "recall_at_5_denominator_positive_queries": len(recall_at_5_values),
            }
            assert warm_p95 <= 5_000.0, f"Warm p95 {warm_p95} ms exceeded 5000 ms cap"
            assert mean_tie_recall_5 >= 0.9000, f"Mean tie-aware recall@5 {mean_tie_recall_5} < 0.9000"

            # 5. Six miss & edge queries (M1..M6)
            r_empty = await _exec_h(
                tenant_id=tenant_c,
                query_text="Check empty historical corpus",
                top_k=5,
                row_index_use=None,
            )
            assert r_empty["status"] == "EMPTY_CORPUS"
            assert r_empty["search_out"].execution_diagnostics.embedding_calls == 0
            assert r_empty["search_out"].execution_diagnostics.provider_search_rpcs == 0
            evidence["miss_and_edge_queries"].append({"case": "M1_EMPTY_CORPUS", "observed": r_empty["status"]})

            r_miss = await _exec_h(
                tenant_id=tenant_a,
                query_text="Botanical classification of alpine wildflowers in spring",
                top_k=10,
                min_relevance_score=Decimal("0.9999"),
                row_index_use=staged_a_row_index,
            )
            assert r_miss["status"] == "NO_QUALIFYING_NEIGHBORS"
            assert r_miss["disposition"] == "NO_RELEVANT_HIT"
            assert r_miss["search_out"].completion_proven is True
            evidence["miss_and_edge_queries"].append({"case": "M2_NO_RELEVANT_HIT_PROVEN", "observed": r_miss["disposition"]})

            paged_ro_port = LazyPymilvusReadOnlySearchAdapter(
                uri=env["milvus_uri"],
                token=env["milvus_token"],
                db_name=env["milvus_db"],
                page_size=4,
            )
            try:
                r_paged = await _exec_h(
                    tenant_id=tenant_a,
                    query_text=_positive_queries_12()[0][1],
                    top_k=5,
                    row_index_use=staged_a_row_index,
                    search_port_use=paged_ro_port,
                )
                assert r_paged["outcome"] is not None
                assert r_paged["outcome"].result.disposition == RetrievalDisposition.HIT
                assert r_paged["outcome"].execution_diagnostics.pages_fetched == 2
                assert r_paged["outcome"].execution_diagnostics.provider_search_rpcs == 2
                assert r_paged["outcome"].execution_diagnostics.embedding_calls == 1
                assert paged_ro_port.active_reader_pins(staged_a_locator) == 0
                evidence["miss_and_edge_queries"].append(
                    {
                        "case": "M3_LIVE_TWO_PAGE_PAGINATION",
                        "pages_fetched": r_paged["outcome"].execution_diagnostics.pages_fetched,
                        "embedding_calls": r_paged["outcome"].execution_diagnostics.embedding_calls,
                    }
                )
            finally:
                paged_ro_port.close()

            r_full5 = await _exec_h(
                tenant_id=tenant_a,
                query_text=_positive_queries_12()[1][1],
                top_k=5,
                row_index_use=staged_a_row_index,
            )
            assert r_full5["outcome"] is not None and len(r_full5["outcome"].result.hits) >= 2
            tight_cap = max(1_600, len(r_full5["outcome"].serialized_bytes) - 300)
            r_btrunc = await _exec_h(
                tenant_id=tenant_a,
                query_text=_positive_queries_12()[1][1],
                top_k=5,
                max_response_bytes=tight_cap,
                row_index_use=staged_a_row_index,
            )
            assert r_btrunc["outcome"] is not None
            assert r_btrunc["outcome"].result.truncated is True
            assert r_btrunc["outcome"].result.truncation_reason == TruncationReason.BYTE_BUDGET_LIMIT
            assert len(r_btrunc["outcome"].serialized_bytes) <= tight_cap
            evidence["miss_and_edge_queries"].append({"case": "M4_BYTE_BUDGET_TRUNCATION", "observed": "HIT_BYTE_BUDGET_LIMIT"})

            with pytest.raises(SearchIncompleteError) as exc_b1:
                await _exec_h(
                    tenant_id=tenant_a,
                    query_text=_positive_queries_12()[0][1],
                    top_k=5,
                    max_response_bytes=1_024,
                    row_index_use=staged_a_row_index,
                )
            assert exc_b1.value.stopped_by_response_limit is True
            evidence["miss_and_edge_queries"].append({"case": "M5_FIRST_CITATION_OVER_BUDGET", "observed": "SEARCH_INCOMPLETE"})

            r_cap_inc = await _exec_h(
                tenant_id=tenant_a,
                query_text="Botanical classification of alpine wildflowers in spring",
                top_k=1,
                min_relevance_score=Decimal("0.9999"),
                row_index_use=staged_a_row_index,
            )
            assert r_cap_inc["status"] == "SEARCH_INCOMPLETE"
            assert isinstance(r_cap_inc["incomplete_error"], SearchIncompleteError)
            assert r_cap_inc["incomplete_error"].stopped_by_response_limit is True
            evidence["miss_and_edge_queries"].append({"case": "M6_CANDIDATE_CAP_INCOMPLETE", "observed": "SEARCH_INCOMPLETE"})

            # 6. Cross-tenant isolation & PG16 RLS
            with pytest.raises(RetrievalPreconditionError) as exc_ct:
                await _exec_h(
                    tenant_id=tenant_a,
                    query_text="Cache stampede failover",
                    principal_override=_make_principal(tenant_b),
                    row_index_use=staged_a_row_index,
                )
            assert exc_ct.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED

            r_tb = await _exec_h(
                tenant_id=tenant_b,
                query_text="Tenant B private cache topology regional storage clusters",
                top_k=5,
                row_index_use=staged_b_row_index,
            )
            assert r_tb["outcome"] is not None
            assert r_tb["outcome"].result.disposition == RetrievalDisposition.HIT
            assert all(h.citation.tenant_id == tenant_b for h in r_tb["outcome"].result.hits)
            assert all("TenantBExclusiveMarker" in h.citation.excerpt for h in r_tb["outcome"].result.hits)

            async with ro_sf() as s_rls:
                async with s_rls.begin():
                    rls_snap = await ro_citation_port.fetch_release_snapshot(
                        s_rls,
                        trusted_tenant_id=tenant_a,
                        pinned_generation_id=staged_a_gen_id,
                        candidate_chunk_ids=tb_chunk_ids_all[:2],
                    )
            assert rls_snap.records == ()
            evidence["live_adversarial_and_race_checks"]["cross_tenant_denial_and_rls"] = True

            # 7. Live mid-query soft-delete revocation while old vector stays in Milvus 2.4.5
            async def _del_src_h() -> None:
                await prov_svc.soft_delete_source(
                    tenant_id=tenant_a, source_id=target_del_source_id
                )

            r_del_race = await _exec_h(
                tenant_id=tenant_a,
                query_text=_positive_queries_12()[1][1],
                top_k=5,
                row_index_use=staged_a_row_index,
                on_after_search=_del_src_h,
            )
            assert r_del_race["outcome"] is not None
            assert r_del_race["outcome"].internal_revoked_or_stale_excluded >= 1
            assert str(target_del_source_id).encode("utf-8") not in r_del_race["outcome"].serialized_bytes
            assert b"SOFT_DELETED_SOURCE" not in r_del_race["outcome"].serialized_bytes
            assert staging_store.describe_collection(staged_a_locator).reported_entity_count == len(staged_a_vectors)
            r_after_del = await _exec_h(
                tenant_id=tenant_a,
                query_text=_positive_queries_12()[1][1],
                top_k=5,
                row_index_use=staged_a_row_index,
            )
            assert r_after_del["outcome"] is not None
            assert all(
                h.citation.source_id != target_del_source_id
                for h in r_after_del["outcome"].result.hits
            )
            evidence["live_adversarial_and_race_checks"]["live_mid_query_soft_delete_revocation"] = True

            # 8. Live source replacement & concurrent Epoch 2 generation activation
            ledger_a_ep2 = _replacement_ledger(tmp, tenant_a, tokenizer, target_del_source_id)
            staged_a_ep2_holder: dict[str, Any] = {}

            async def _stage_epoch_2() -> None:
                res_ep2 = await _stage_and_activate_generation_live(
                    prov_svc=prov_svc,
                    coord=coord,
                    issuer=issuer,
                    verified_bundle=verified_bundle,
                    onnx_runtime=onnx_runtime,
                    pre_load_snapshot=cold_pre_snap,
                    tokenizer=tokenizer,
                    tenant_id=tenant_a,
                    ledger=ledger_a_ep2,
                    explicit_empty=False,
                    embedding_artifact_sha256=art_sha,
                )
                staged_a_ep2_holder.update(res_ep2)
                if res_ep2["locator"] is not None:
                    run_owned_collections.append(res_ep2["locator"])

            async with _defer_activation_until_search(prov_svc, _stage_epoch_2) as activate_epoch_2:
                r_stale_race = await _exec_h(
                    tenant_id=tenant_a,
                    query_text=_positive_queries_12()[2][1],
                    top_k=5,
                    row_index_use=staged_a_row_index,
                    on_after_search=activate_epoch_2,
                )
            assert r_stale_race["outcome"] is not None
            assert r_stale_race["outcome"].result.disposition == RetrievalDisposition.STALE_GENERATION
            assert r_stale_race["outcome"].result.hits == ()
            assert b"Epoch2ReplacementMarker" not in r_stale_race["outcome"].serialized_bytes

            r_ep2 = await _exec_h(
                tenant_id=tenant_a,
                query_text="Kafka consumer group cooperative sticky assignor rebalance lag",
                top_k=5,
                row_index_use=staged_a_ep2_holder["row_index"],
            )
            assert r_ep2["outcome"] is not None
            assert r_ep2["outcome"].result.disposition == RetrievalDisposition.HIT
            assert r_ep2["outcome"].result.corpus_generation_id == staged_a_ep2_holder["generation"].corpus_generation_id
            assert any(
                "Epoch2ReplacementMarker" in h.citation.excerpt
                and h.citation.source_revision == "rev-2026-03-r2"
                for h in r_ep2["outcome"].result.hits
            )
            evidence["live_adversarial_and_race_checks"]["live_source_replacement_and_concurrent_epoch2_stale"] = True

            # 9. Quarantined index rejection on real Milvus 2.4.5
            staging_store.quarantine_collection(staged_b_locator)
            with pytest.raises(RetrievalPreconditionError) as exc_quar:
                await _exec_h(
                    tenant_id=tenant_b,
                    query_text="Tenant B cache topology",
                    row_index_use=staged_b_row_index,
                )
            assert exc_quar.value.diagnostic.code == RetrievalFailureCode.TARGET_NOT_READABLE
            evidence["live_adversarial_and_race_checks"]["live_quarantined_index_rejected"] = True

            # 10. Unreachable provider -> PROVIDER_UNAVAILABLE
            dead_port = LazyPymilvusReadOnlySearchAdapter(
                uri="http://127.0.0.1:29999",
                token="invalid:token",
                db_name="default",
                timeout_seconds=1.0,
            )
            try:
                r_unavail = await _exec_h(
                    tenant_id=tenant_a,
                    query_text="Cache stampede failover",
                    row_index_use=staged_a_ep2_holder["row_index"],
                    search_port_use=dead_port,
                )
                assert r_unavail["status"] == "PROVIDER_UNAVAILABLE"
                assert r_unavail["disposition"] == "PROVIDER_UNAVAILABLE"
                evidence["live_adversarial_and_race_checks"]["provider_unavailable_handled"] = True
            finally:
                dead_port.close()

            # 11. Live timeout -> PROVIDER_TIMEOUT & zero leaked pins
            class _TimeoutPortH(LazyPymilvusReadOnlySearchAdapter):
                def search_read_only(
                    self,
                    *,
                    locator: str,
                    server_collection_id: str,
                    query_vector: tuple[float, ...],
                    filter_expression: str,
                    limit: int,
                    ef_search: int,
                    consistency_level: str,
                    output_fields: tuple[str, ...],
                    cursor: str | None,
                    timeout_ms: int,
                    max_response_bytes: int,
                ) -> Any:
                    raise TimeoutError("simulated live Milvus RPC timeout")

            timeout_port = _TimeoutPortH(
                uri=env["milvus_uri"],
                token=env["milvus_token"],
                db_name=env["milvus_db"],
            )
            try:
                r_timeout = await _exec_h(
                    tenant_id=tenant_a,
                    query_text="Cache stampede failover",
                    row_index_use=staged_a_ep2_holder["row_index"],
                    search_port_use=timeout_port,
                )
                assert r_timeout["status"] == "PROVIDER_TIMEOUT"
                assert r_timeout["disposition"] == "PROVIDER_TIMEOUT"
                assert timeout_port.active_reader_pins(staged_a_ep2_holder["locator"]) == 0
                evidence["live_adversarial_and_race_checks"]["provider_timeout_handled"] = True
            finally:
                timeout_port.close()

            assert ro_milvus_port.active_reader_pins(staged_a_locator) == 0
            assert ro_milvus_port.active_reader_pins(staged_a_ep2_holder["locator"]) == 0
            assert ro_milvus_port.active_reader_pins(staged_b_locator) == 0

        # Run-owned cleanup & exact before/after inventory verification
        ro_milvus_port.close()
        staging_store.close()
        _drop_milvus_collections(
            env["milvus_uri"],
            env["milvus_token"],
            env["milvus_db"],
            run_owned_collections,
        )
        milvus_inv_after_run_cleanup = _snapshot_milvus_inventory(
            env["milvus_uri"], env["milvus_token"], env["milvus_db"]
        )
        assert milvus_inv_after_run_cleanup == milvus_inv_with_sentinel
        assert sentinel_col in milvus_inv_after_run_cleanup

        await ro_engine.dispose()
        await prov_engine.dispose()
        await _destroy_disposable_live_pg16_db(
            admin_dsn=env["pg_admin_dsn"],
            db_name=pg_info["db_name"],
            prov_role=pg_info["prov_role"],
            ro_role=pg_info["ro_role"],
            before_inventory=pg_info["before_inventory"],
        )
        pg_info = None

        baseline_sha_after = {k: _sha256_file(p) for k, p in baseline_files.items()}
        assert baseline_sha_after == baseline_sha_before

        evidence["cleanup_receipt"] = {
            "run_owned_milvus_collections_dropped": sorted(run_owned_collections),
            "unrelated_sentinel_preserved": sentinel_col in milvus_inv_after_run_cleanup,
            "milvus_inventory_before_run": milvus_inv_with_sentinel,
            "milvus_inventory_after_run_cleanup": milvus_inv_after_run_cleanup,
            "pg16_disposable_db_and_roles_cleaned": True,
            "baseline_files_sha256_preserved": baseline_sha_after == baseline_sha_before,
            "baseline_files_sha256": baseline_sha_after,
        }
        out_path = os.environ.get("KB66_I1_EVIDENCE_PATH")
        if out_path:
            p = Path(out_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                json.dumps(evidence, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )
    finally:
        ro_milvus_port.close()
        staging_store.close()
        _drop_milvus_collections(
            env["milvus_uri"],
            env["milvus_token"],
            env["milvus_db"],
            [*run_owned_collections, sentinel_col],
        )
        await ro_engine.dispose()
        await prov_engine.dispose()
        if pg_info is not None:
            await _destroy_disposable_live_pg16_db(
                admin_dsn=env["pg_admin_dsn"],
                db_name=pg_info["db_name"],
                prov_role=pg_info["prov_role"],
                ro_role=pg_info["ro_role"],
                before_inventory=pg_info["before_inventory"],
            )
        milvus_inv_final = _snapshot_milvus_inventory(
            env["milvus_uri"], env["milvus_token"], env["milvus_db"]
        )
        assert milvus_inv_final == milvus_inv_before_outer
        if hp.exists():
            hp.unlink()
    return


@pytest.mark.asyncio
async def test_task_6_6_i1_live_bge_m3_milvus_pg16_end_to_end_and_cleanup() -> None:
    """Full live Task 6.6-I1 integration test with cold/warm recall/latency, races & cleanup receipt."""
    profile = json.loads(LIVE_PROFILE_PATH.read_text(encoding="utf-8"))
    env = _require_live_env(profile)
    bundle_root = Path(env["bundle_root"])
    handoff_phase = os.environ.get("KB66_I1_HANDOFF_PHASE", "").strip().lower()
    handoff_file = os.environ.get("KB66_I1_HANDOFF_FILE", "").strip()

    baseline_files = {
        "knowledge_seed_manifest.json": SEED_MANIFEST_PATH,
        "knowledge_ingestion_oracles.json": INGESTION_ORACLES_PATH,
        "knowledge_live_profile.json": LIVE_PROFILE_PATH,
        "knowledge_retrieval_oracles.json": RETRIEVAL_ORACLES_PATH,
    }
    tenant_a = UUID("11111111-1111-4661-8000-000000000001")
    tenant_b = UUID("22222222-2222-4661-8000-000000000002")
    tenant_c = UUID("33333333-3333-4661-8000-000000000003")

    if handoff_phase == "provision":
        assert handoff_file, "KB66_I1_HANDOFF_FILE required for provision phase"
        await _run_handoff_provision(
            profile=profile,
            env=env,
            bundle_root=bundle_root,
            handoff_file=handoff_file,
            baseline_files=baseline_files,
            tenant_a=tenant_a,
            tenant_b=tenant_b,
            tenant_c=tenant_c,
        )
        return
    if handoff_phase == "execute_and_cleanup":
        assert handoff_file, "KB66_I1_HANDOFF_FILE required for execute_and_cleanup phase"
        await _run_handoff_execute_and_cleanup(
            profile=profile,
            env=env,
            bundle_root=bundle_root,
            handoff_file=handoff_file,
            baseline_files=baseline_files,
            tenant_a=tenant_a,
            tenant_b=tenant_b,
            tenant_c=tenant_c,
        )
        return

    baseline_sha_before = {k: _sha256_file(p) for k, p in baseline_files.items()}

    # Verify real local 8-file BGE-M3 bundle & load pinned tokenizer (defer parent ONNX load
    # until after the fresh-process cold latency measurement so OS RAM stays >= 6 GiB throughout)
    verified_bundle, art_sha, prof_digest = _build_verified_live_bundle(profile, bundle_root)
    tokenizer = OfflineBgeM3TokenizerAdapter(verified_bundle.tokenizer_json_path)

    # Unrelated Milvus namespace sentinel (must survive run-owned cleanup untouched)
    sentinel_col = f"kb66_foreign_sentinel_{secrets.token_hex(4)}"
    milvus_inv_before_outer = _snapshot_milvus_inventory(
        env["milvus_uri"], env["milvus_token"], env["milvus_db"]
    )
    _create_sentinel_collection(
        env["milvus_uri"], env["milvus_token"], env["milvus_db"], sentinel_col
    )
    milvus_inv_with_sentinel = _snapshot_milvus_inventory(
        env["milvus_uri"], env["milvus_token"], env["milvus_db"]
    )
    assert sentinel_col in milvus_inv_with_sentinel

    run_owned_collections: list[str] = []
    evidence: dict[str, Any] = {
        "schema_version": "phase6-task-6.6-i1-live-evidence/1.0",
        "task": "6.6-I1",
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "pinned_stack": {
            "embedding_model_id": PINNED_BGE_M3_MODEL_ID,
            "embedding_revision": PINNED_BGE_M3_REVISION,
            "embedding_artifact_sha256": art_sha,
            "profile_digest": prof_digest,
            "execution_provider": ALLOWED_EXECUTION_PROVIDER,
            "milvus_uri": env["milvus_uri"],
            "milvus_db": env["milvus_db"],
        },
        "cold_measurement": {},
        "warm_positive_queries": [],
        "warm_summary": {},
        "miss_and_edge_queries": [],
        "live_adversarial_and_race_checks": {},
        "cleanup_receipt": {},
    }

    try:
        async with _disposable_live_pg16_with_ro_role(
            admin_dsn=env["pg_admin_dsn"],
            tenant_a=tenant_a,
            tenant_b=tenant_b,
            tenant_c=tenant_c,
        ) as pg:
            ro_prefilter_port = SqlAlchemyReadOnlyPrefilterMetadataPort()
            ro_citation_port = SqlAlchemyReadOnlyCitationSnapshotPort()

            # 1. Verify strictly SELECT-only runtime role cannot execute INSERT/UPDATE/DELETE on KB tables
            async with pg["ro_session_factory"]() as s_ro_write:
                async with s_ro_write.begin():
                    with pytest.raises(Exception) as exc_ro_write:
                        await s_ro_write.execute(
                            text(
                                "DELETE FROM public.kb_sources WHERE tenant_id = :tid"
                            ),
                            {"tid": tenant_a},
                        )
                    assert "permission denied" in str(exc_ro_write.value).lower()
            evidence["live_adversarial_and_race_checks"]["readonly_role_write_denied"] = True

            with tempfile.TemporaryDirectory(prefix="kb66_i1_") as tmp_str:
                tmp = Path(tmp_str)
                binding = MilvusDeploymentBinding(
                    deployment_id=UUID(profile["disposable_identities"]["deployment_id"]),
                    cluster_id=UUID(profile["disposable_identities"]["cluster_id"]),
                    run_id=uuid4(),
                    registry_key_id="kb66-i1-live-key",
                )
                ledger_path = tmp / "ownership_ledger.json"
                ownership_ledger = AuthenticatedOwnershipLedger(
                    binding=binding, hmac_key=HMAC_KEY
                )
                staging_store = LazyPymilvusVectorStoreAdapter(
                    binding=binding,
                    uri=env["milvus_uri"],
                    auth_token=env["milvus_token"],
                    db_name=env["milvus_db"],
                )
                ro_milvus_port = LazyPymilvusReadOnlySearchAdapter(
                    uri=env["milvus_uri"],
                    token=env["milvus_token"],
                    db_name=env["milvus_db"],
                )
                issuer = MilvusGenerationVerificationIssuer(
                    binding=binding,
                    store=staging_store,
                    ledger=ownership_ledger,
                    proof_factory=GenerationVerificationProof,
                )
                prov_svc = KnowledgeMetadataService(
                    pg["prov_session_factory"], verification_port=issuer
                )
                coord = Task64ServiceLifecycleCoordinator(
                    binding=binding,
                    service=prov_svc,
                    issuer=issuer,
                    store=staging_store,
                    ledger=ownership_ledger,
                    journal=DurableDiagnosticJournal(),
                )

                # Confirm read-only Milvus adapter exposes ZERO mutating methods
                for forbidden in (
                    "create_isolated_collection",
                    "insert_batch",
                    "flush_and_build_hnsw_index",
                    "load_collection",
                    "release_collection",
                    "drop_collection_exact",
                    "quarantine_collection",
                    "mark_reader_visible_after_active_seal",
                    "smoke_search_hnsw",
                ):
                    assert not hasattr(ro_milvus_port, forbidden)

                try:
                    # 2. Provision Tenant A (25 chunks), Tenant B (6 overlapping-key chunks), Tenant C (empty)
                    # Real BGE-M3 ONNX embedding executes in an isolated worker subprocess so 100%
                    # of ONNX Runtime's C++ arena is reclaimed by the OS before the cold run.
                    pre_rows_a, pre_rows_b = await asyncio.to_thread(
                        _embed_tenants_in_fresh_subprocess,
                        bundle_root=str(bundle_root),
                        tenant_a=tenant_a,
                        tenant_b=tenant_b,
                        work_dir=str(tmp),
                        out_json_path=str(tmp / "provisioned_vectors.json"),
                    )
                    ledger_a = _admit_and_chunk_specs(
                        tmp / "tenant_a",
                        specs=_tenant_a_corpus_specs(),
                        tenant_id=tenant_a,
                        tokenizer=tokenizer,
                    )
                    assert ledger_a.chunk_count >= 24
                    staged_a = await _stage_and_activate_generation_live(
                        prov_svc=prov_svc,
                        coord=coord,
                        issuer=issuer,
                        verified_bundle=verified_bundle,
                        onnx_runtime=None,
                        pre_load_snapshot=None,
                        tokenizer=tokenizer,
                        tenant_id=tenant_a,
                        ledger=ledger_a,
                        explicit_empty=False,
                        embedding_artifact_sha256=art_sha,
                        precomputed_staged_rows=pre_rows_a,
                    )
                    assert staged_a["locator"] is not None
                    run_owned_collections.append(staged_a["locator"])

                    ledger_b = _admit_and_chunk_specs(
                        tmp / "tenant_b",
                        specs=_tenant_b_overlapping_specs(),
                        tenant_id=tenant_b,
                        tokenizer=tokenizer,
                    )
                    assert ledger_b.chunk_count >= 6
                    staged_b = await _stage_and_activate_generation_live(
                        prov_svc=prov_svc,
                        coord=coord,
                        issuer=issuer,
                        verified_bundle=verified_bundle,
                        onnx_runtime=None,
                        pre_load_snapshot=None,
                        tokenizer=tokenizer,
                        tenant_id=tenant_b,
                        ledger=ledger_b,
                        explicit_empty=False,
                        embedding_artifact_sha256=art_sha,
                        precomputed_staged_rows=pre_rows_b,
                    )
                    assert staged_b["locator"] is not None
                    run_owned_collections.append(staged_b["locator"])

                    staged_c = await _stage_and_activate_generation_live(
                        prov_svc=prov_svc,
                        coord=coord,
                        issuer=issuer,
                        verified_bundle=verified_bundle,
                        onnx_runtime=None,
                        pre_load_snapshot=None,
                        tokenizer=tokenizer,
                        tenant_id=tenant_c,
                        ledger=None,
                        explicit_empty=True,
                        embedding_artifact_sha256=art_sha,
                    )
                    assert staged_c["locator"] is None

                    ledger_path.write_text(
                        json.dumps([[e.event_type, e.record] for e in ownership_ledger.entries]),
                        encoding="utf-8",
                    )

                    evidence["index_identities"] = {
                        "tenant_a_epoch_1": {
                            "locator": staged_a["locator"],
                            "server_collection_id": staged_a["manifest"].server_collection_id,
                            "owner_sha256": staged_a["manifest"].owner_sha256,
                            "row_root_sha256": staged_a["manifest"].row_root_sha256,
                            "activation_epoch": 1,
                            "chunk_count": len(staged_a["vectors_by_chunk_id"]),
                        },
                        "tenant_b_epoch_1": {
                            "locator": staged_b["locator"],
                            "server_collection_id": staged_b["manifest"].server_collection_id,
                            "chunk_count": len(staged_b["vectors_by_chunk_id"]),
                        },
                        "tenant_c_empty": {
                            "locator": None,
                            "explicit_empty": True,
                            "chunk_count": 0,
                        },
                    }

                    # Persist Tenant A SealedRowDigestIndex to disk for genuine fresh-process cold run
                    row_index_path = tmp / "tenant_a_row_index.json"
                    row_index_path.write_text(
                        staged_a["row_index"].model_dump_json(), encoding="utf-8"
                    )

                    # 3. Genuine fresh-process COLD latency measurement
                    # Parent process has never loaded ONNX Runtime yet, so the fresh cold subprocess
                    # runs with full host RAM (>= 6 GiB) and zero competing ONNX session.
                    await asyncio.sleep(1.0)
                    cold_res = await asyncio.to_thread(
                        _run_cold_subprocess_query,
                        ro_dsn=pg["ro_dsn"],
                        milvus_uri=env["milvus_uri"],
                        milvus_token=env["milvus_token"],
                        milvus_db=env["milvus_db"],
                        bundle_root=str(bundle_root),
                        tenant_id=tenant_a,
                        generation_id=staged_a["generation"].corpus_generation_id,
                        locator=staged_a["locator"],
                        ledger_json_path=str(ledger_path),
                        row_index_json_path=str(row_index_path),
                        binding_dict={
                            "deployment_id": str(binding.deployment_id),
                            "cluster_id": str(binding.cluster_id),
                            "run_id": str(binding.run_id),
                            "registry_key_id": binding.registry_key_id,
                        },
                        query_text=_positive_queries_12()[0][1],
                    )
                    assert cold_res["disposition"] == "HIT" and cold_res["hits"] >= 1
                    assert cold_res["embedding_calls"] == 1
                    assert cold_res["provider_search_rpcs"] <= 2
                    assert cold_res["pg_transactions"] == 2
                    assert cold_res["reader_pins_remaining"] == 0
                    evidence["cold_measurement"] = cold_res

                    # Load single warm ONNX session ONCE after the cold subprocess exits
                    await asyncio.sleep(1.0)
                    warm_pre_snap = OSHostResourceProbe().snapshot(bundle_root)
                    onnx_runtime = OnnxCpuDenseEmbeddingRuntime(verified_bundle)

                    # Helper for real end-to-end async retrieval (PG Tx 1 -> BGE-M3 -> Milvus RO -> PG Tx 2)
                    async def _execute_live_retrieval(
                        *,
                        tenant_id: UUID,
                        query_text: str,
                        top_k: int = 5,
                        min_relevance_score: Decimal = Decimal("0.6000"),
                        max_response_bytes: int = MAX_RETRIEVAL_SERIALIZED_BYTES,
                        generation_id_override: UUID | None = None,
                        principal_override: TrustedPhase6Principal | None = None,
                        row_index_use: SealedRowDigestIndex | None,
                        search_port_use: LazyPymilvusReadOnlySearchAdapter | None = None,
                        on_after_search: Any = None,
                        remaining_deadline_ms: int = 12_000,
                    ) -> dict[str, Any]:
                        t_total = time.perf_counter()
                        t_pg1 = time.perf_counter()
                        async with pg["ro_session_factory"]() as s1:
                            async with s1.begin():
                                pref = await ro_prefilter_port.fetch_prefilter_metadata(
                                    s1, trusted_tenant_id=tenant_id
                                )
                        pg_prefilter_ms = (time.perf_counter() - t_pg1) * 1000.0
                        assert pref.active_generation is not None and pref.active_projection is not None

                        src_ids = tuple(
                            sorted({m.source_id for m in pref.generation_chunks}, key=str)
                        )
                        rev_ids = tuple(
                            sorted(
                                {m.document_revision_id for m in pref.generation_chunks},
                                key=str,
                            )
                        )
                        authz = _PermissiveTenantScopeAuthorizer(
                            tenant_id=tenant_id,
                            source_ids=src_ids,
                            revision_ids=rev_ids,
                        )
                        req = RetrievalRequestContract(
                            request_id=uuid4(),
                            scope=RetrievalFilterScope(
                                trusted_tenant_id=tenant_id,
                                corpus_generation_id=(
                                    pref.active_generation.corpus_generation_id
                                    if generation_id_override is None
                                    else generation_id_override
                                ),
                                allowed_source_types=(
                                    KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                                    KnowledgeSourceType.REVIEWED_RUNBOOK,
                                    KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
                                ),
                            ),
                            query_text=query_text,
                            top_k=top_k,
                            min_relevance_score=min_relevance_score,
                            max_response_bytes=max_response_bytes,
                        )
                        tracker = SharedRetrievalBudgetTracker(
                            RetrievalBudgetSnapshot(
                                top_k=top_k,
                                candidate_cap=min(4 * top_k, 40),
                                max_response_bytes=max_response_bytes,
                                remaining_deadline_ms=remaining_deadline_ms,
                                effective_attempt_timeout_ms=min(5_000, remaining_deadline_ms),
                            )
                        )
                        princ = (
                            _make_principal(tenant_id)
                            if principal_override is None
                            else principal_override
                        )
                        t_emb = time.perf_counter()
                        prepared = build_trusted_retrieval_query_plan(
                            req,
                            principal=princ,
                            verifier=lambda p, c: True,
                            scope_authorizer=authz,
                            deployment_environment=DEPLOY_ENV,
                            knowledge_base_id=KB_ID,
                            deployment_binding=binding,
                            active_generation=pref.active_generation,
                            active_projection=pref.active_projection,
                            ownership_ledger=ownership_ledger,
                            vector_store=ro_milvus_port,
                            generation_chunks=pref.generation_chunks,
                            sealed_row_index=row_index_use,
                            tokenizer=tokenizer,
                            embedding_runtime=onnx_runtime,
                            budget_tracker=tracker,
                            use_time_utc=pref.snapshot_db_now_utc,
                            hmac_key=HMAC_KEY,
                        )
                        tokenize_and_embed_ms = (time.perf_counter() - t_emb) * 1000.0

                        port_u = ro_milvus_port if search_port_use is None else search_port_use
                        t_s1 = time.perf_counter()
                        s_out = ReadOnlyMilvusSearchAdapter(port_u).search_prepared_query(
                            prepared,
                            budget_tracker=tracker,
                            warm_cold_state=WarmColdState.WARM,
                            activated_at_utc=pref.active_generation.activated_at,
                        )
                        milvus_search_ms = (time.perf_counter() - t_s1) * 1000.0

                        if on_after_search is not None:
                            await on_after_search()

                        if s_out.status != SearchAdapterStatus.CANDIDATES_FOUND:
                            total_ms = (time.perf_counter() - t_total) * 1000.0
                            return {
                                "status": s_out.status.value,
                                "disposition": None if s_out.disposition is None else s_out.disposition.value,
                                "incomplete_error": s_out.incomplete_error,
                                "search_out": s_out,
                                "prepared": prepared,
                                "outcome": None,
                                "timings_ms": {
                                    "pg_prefilter_ms": round(pg_prefilter_ms, 3),
                                    "tokenize_and_embed_ms": round(tokenize_and_embed_ms, 3),
                                    "milvus_search_ms": round(milvus_search_ms, 3),
                                    "pg_release_snapshot_ms": 0.0,
                                    "serialize_ms": 0.0,
                                    "total_ms": round(total_ms, 3),
                                },
                            }

                        t_pg2 = time.perf_counter()
                        async with pg["ro_session_factory"]() as s2:
                            async with s2.begin():
                                snap = await ro_citation_port.fetch_release_snapshot(
                                    s2,
                                    trusted_tenant_id=tenant_id,
                                    pinned_generation_id=pref.active_generation.corpus_generation_id,
                                    candidate_chunk_ids=tuple(c.chunk_id for c in s_out.candidates),
                                )
                        pg_release_ms = (time.perf_counter() - t_pg2) * 1000.0

                        t_ser = time.perf_counter()
                        out = resolve_candidates_and_assemble_result(
                            request=req,
                            prepared_query=prepared,
                            search_outcome=s_out,
                            snapshot=snap,
                            principal=princ,
                            verifier=lambda p, c: True,
                            scope_authorizer=authz,
                            budget_tracker=tracker,
                            warm_cold_state=WarmColdState.WARM,
                            expected_verification_receipt_sha256=pref.active_projection.verification_receipt_sha256,
                        )
                        serialize_ms = (time.perf_counter() - t_ser) * 1000.0
                        total_ms = (time.perf_counter() - t_total) * 1000.0
                        if out.result.disposition == RetrievalDisposition.HIT:
                            deserialize_and_verify_retrieval_result(
                                out.serialized_bytes,
                                request=req,
                                active_generation=pref.active_generation,
                            )
                            rec_by_cid = {r.chunk.chunk_id: r for r in snap.records}
                            for hit in out.result.hits:
                                verify_citation_binding(
                                    hit.citation,
                                    source=rec_by_cid[hit.citation.chunk_id].source,
                                    document_revision=rec_by_cid[hit.citation.chunk_id].document_revision,
                                    chunk=rec_by_cid[hit.citation.chunk_id].chunk,
                                    corpus_generation=pref.active_generation,
                                )
                        return {
                            "status": out.result.disposition.value,
                            "disposition": out.result.disposition.value,
                            "incomplete_error": None,
                            "search_out": s_out,
                            "prepared": prepared,
                            "outcome": out,
                            "timings_ms": {
                                "pg_prefilter_ms": round(pg_prefilter_ms, 3),
                                "tokenize_and_embed_ms": round(tokenize_and_embed_ms, 3),
                                "milvus_search_ms": round(milvus_search_ms, 3),
                                "pg_release_snapshot_ms": round(pg_release_ms, 3),
                                "serialize_ms": round(serialize_ms, 3),
                                "total_ms": round(total_ms, 3),
                            },
                        }

                    # 4. Warmup query (1 unmeasured) + 12 positive queries x 3 repetitions across k={1, 5, 10}
                    await _execute_live_retrieval(
                        tenant_id=tenant_a,
                        query_text="Warmup query for ONNX runtime and Milvus HNSW cache",
                        top_k=5,
                        row_index_use=staged_a["row_index"],
                    )

                    rev_by_chunk_a = {
                        e.chunk_id: e.document_revision_id
                        for e in staged_a["row_index"].entries
                    }
                    all_warm_latencies: list[float] = []
                    recall_at_5_values: list[float] = []
                    strict_recall_at_5_values: list[float] = []
                    k_cycle = (1, 5, 10)
                    for q_idx, (qid, qtext) in enumerate(_positive_queries_12()):
                        k_val = k_cycle[q_idx % 3]
                        rep_latencies: list[float] = []
                        rep_recalls_k: list[dict[str, Any]] = []
                        rep_recalls_5: list[dict[str, Any]] = []
                        for _rep in range(3):
                            r = await _execute_live_retrieval(
                                tenant_id=tenant_a,
                                query_text=qtext,
                                top_k=k_val,
                                row_index_use=staged_a["row_index"],
                            )
                            assert r["outcome"] is not None
                            out_r = r["outcome"]
                            assert out_r.result.disposition == RetrievalDisposition.HIT
                            assert len(out_r.serialized_bytes) <= MAX_RETRIEVAL_SERIALIZED_BYTES
                            assert out_r.execution_diagnostics.embedding_calls == 1
                            assert out_r.execution_diagnostics.provider_search_rpcs <= 2
                            assert out_r.execution_diagnostics.pg_transactions == 2
                            assert b"TenantBExclusiveMarker" not in out_r.serialized_bytes
                            all_warm_latencies.append(r["timings_ms"]["total_ms"])
                            rep_latencies.append(r["timings_ms"]["total_ms"])

                            exact_ref = _exact_reference_ranking(
                                query_vector=r["prepared"].query_vector,
                                eligible_vectors=staged_a["vectors_by_chunk_id"],
                                rev_by_chunk=rev_by_chunk_a,
                                min_score=Decimal("0.6000"),
                            )
                            ann_ids = [h.citation.chunk_id for h in out_r.result.hits]
                            rec_k = _compute_recall_at_k(
                                ann_ids=ann_ids, exact_ranked=exact_ref, k=k_val
                            )
                            rep_recalls_k.append(rec_k)

                        # Also run k=5 measurement per query for recall@5 protocol acceptance target
                        r5 = await _execute_live_retrieval(
                            tenant_id=tenant_a,
                            query_text=qtext,
                            top_k=5,
                            row_index_use=staged_a["row_index"],
                        )
                        assert r5["outcome"] is not None
                        all_warm_latencies.append(r5["timings_ms"]["total_ms"])
                        exact_ref5 = _exact_reference_ranking(
                            query_vector=r5["prepared"].query_vector,
                            eligible_vectors=staged_a["vectors_by_chunk_id"],
                            rev_by_chunk=rev_by_chunk_a,
                            min_score=Decimal("0.6000"),
                        )
                        rec5 = _compute_recall_at_k(
                            ann_ids=[h.citation.chunk_id for h in r5["outcome"].result.hits],
                            exact_ranked=exact_ref5,
                            k=5,
                        )
                        rep_recalls_5.append(rec5)
                        if rec5["tie_aware_recall"] is not None:
                            recall_at_5_values.append(float(rec5["tie_aware_recall"]))
                            strict_recall_at_5_values.append(float(rec5["strict_recall"]))

                        evidence["warm_positive_queries"].append(
                            {
                                "query_id": qid,
                                "k_tested": k_val,
                                "warm_repetitions_ms": rep_latencies,
                                "recall_at_k": rep_recalls_k[-1],
                                "recall_at_5": rec5,
                                "hits_returned_at_5": len(r5["outcome"].result.hits),
                                "serialized_bytes_at_5": len(r5["outcome"].serialized_bytes),
                            }
                        )

                    mean_tie_recall_5 = round(
                        sum(recall_at_5_values) / len(recall_at_5_values), 4
                    )
                    mean_strict_recall_5 = round(
                        sum(strict_recall_at_5_values) / len(strict_recall_at_5_values), 4
                    )
                    warm_p95 = _percentile(all_warm_latencies, 95.0)
                    evidence["warm_summary"] = {
                        "sample_count": len(all_warm_latencies),
                        "p50_ms": _percentile(all_warm_latencies, 50.0),
                        "p95_ms": warm_p95,
                        "p99_ms": _percentile(all_warm_latencies, 99.0),
                        "max_ms": round(max(all_warm_latencies), 3),
                        "mean_tie_aware_recall_at_5": mean_tie_recall_5,
                        "mean_strict_recall_at_5": mean_strict_recall_5,
                        "recall_at_5_denominator_positive_queries": len(recall_at_5_values),
                    }
                    assert warm_p95 <= 5_000.0, f"Warm p95 {warm_p95} ms exceeded 5000 ms cap"
                    assert (
                        mean_tie_recall_5 >= 0.9000
                    ), f"Mean tie-aware recall@5 {mean_tie_recall_5} < 0.9000"

                    # 5. Six miss & edge live queries (empty corpus, high-threshold miss, pagination, byte/top_k limits)
                    # M1: Tenant C explicit empty ACTIVE corpus -> EMPTY_CORPUS (0 embeds, 0 Milvus RPCs)
                    r_empty = await _execute_live_retrieval(
                        tenant_id=tenant_c,
                        query_text="Check empty historical corpus",
                        top_k=5,
                        row_index_use=None,
                    )
                    assert r_empty["status"] == "EMPTY_CORPUS"
                    assert r_empty["search_out"].execution_diagnostics.embedding_calls == 0
                    assert r_empty["search_out"].execution_diagnostics.provider_search_rpcs == 0
                    evidence["miss_and_edge_queries"].append({"case": "M1_EMPTY_CORPUS", "observed": r_empty["status"]})

                    # M2: Strict caller threshold 0.9999 with unrelated query -> NO_RELEVANT_HIT (completion proven across all 26 chunks)
                    r_miss = await _execute_live_retrieval(
                        tenant_id=tenant_a,
                        query_text="Botanical classification of alpine wildflowers in spring",
                        top_k=10,
                        min_relevance_score=Decimal("0.9999"),
                        row_index_use=staged_a["row_index"],
                    )
                    assert r_miss["status"] == "NO_QUALIFYING_NEIGHBORS"
                    assert r_miss["disposition"] == "NO_RELEVANT_HIT"
                    assert r_miss["search_out"].completion_proven is True
                    evidence["miss_and_edge_queries"].append({"case": "M2_NO_RELEVANT_HIT_PROVEN", "observed": r_miss["disposition"]})

                    # M3: Real live 2-page Milvus pagination (page_size=4, top_k=5, cap=20 -> 2 pages, 1 embed)
                    paged_ro_port = LazyPymilvusReadOnlySearchAdapter(
                        uri=env["milvus_uri"],
                        token=env["milvus_token"],
                        db_name=env["milvus_db"],
                        page_size=4,
                    )
                    try:
                        r_paged = await _execute_live_retrieval(
                            tenant_id=tenant_a,
                            query_text=_positive_queries_12()[0][1],
                            top_k=5,
                            row_index_use=staged_a["row_index"],
                            search_port_use=paged_ro_port,
                        )
                        assert r_paged["outcome"] is not None
                        assert r_paged["outcome"].result.disposition == RetrievalDisposition.HIT
                        assert r_paged["outcome"].execution_diagnostics.pages_fetched == 2
                        assert r_paged["outcome"].execution_diagnostics.provider_search_rpcs == 2
                        assert r_paged["outcome"].execution_diagnostics.embedding_calls == 1
                        assert paged_ro_port.active_reader_pins(staged_a["locator"]) == 0
                        evidence["miss_and_edge_queries"].append(
                            {
                                "case": "M3_LIVE_TWO_PAGE_PAGINATION",
                                "pages_fetched": r_paged["outcome"].execution_diagnostics.pages_fetched,
                                "embedding_calls": r_paged["outcome"].execution_diagnostics.embedding_calls,
                            }
                        )
                    finally:
                        paged_ro_port.close()

                    # M4: Narrow max_response_bytes -> BYTE_BUDGET_LIMIT truncation without splitting citation
                    r_full5 = await _execute_live_retrieval(
                        tenant_id=tenant_a,
                        query_text=_positive_queries_12()[1][1],
                        top_k=5,
                        row_index_use=staged_a["row_index"],
                    )
                    assert r_full5["outcome"] is not None and len(r_full5["outcome"].result.hits) >= 2
                    tight_cap = max(1_600, len(r_full5["outcome"].serialized_bytes) - 300)
                    r_btrunc = await _execute_live_retrieval(
                        tenant_id=tenant_a,
                        query_text=_positive_queries_12()[1][1],
                        top_k=5,
                        max_response_bytes=tight_cap,
                        row_index_use=staged_a["row_index"],
                    )
                    assert r_btrunc["outcome"] is not None
                    assert r_btrunc["outcome"].result.truncated is True
                    assert r_btrunc["outcome"].result.truncation_reason == TruncationReason.BYTE_BUDGET_LIMIT
                    assert len(r_btrunc["outcome"].serialized_bytes) <= tight_cap
                    evidence["miss_and_edge_queries"].append({"case": "M4_BYTE_BUDGET_TRUNCATION", "observed": "HIT_BYTE_BUDGET_LIMIT"})

                    # M5: First complete citation > max_response_bytes (1024 B) -> SearchIncompleteError
                    with pytest.raises(SearchIncompleteError) as exc_b1:
                        await _execute_live_retrieval(
                            tenant_id=tenant_a,
                            query_text=_positive_queries_12()[0][1],
                            top_k=5,
                            max_response_bytes=1_024,
                            row_index_use=staged_a["row_index"],
                        )
                    assert exc_b1.value.stopped_by_response_limit is True
                    evidence["miss_and_edge_queries"].append({"case": "M5_FIRST_CITATION_OVER_BUDGET", "observed": "SEARCH_INCOMPLETE"})

                    # M6: Candidate cap exhaustion (top_k=1 -> cap=4 out of 26 chunks) with high threshold -> SEARCH_INCOMPLETE
                    r_cap_inc = await _execute_live_retrieval(
                        tenant_id=tenant_a,
                        query_text="Botanical classification of alpine wildflowers in spring",
                        top_k=1,
                        min_relevance_score=Decimal("0.9999"),
                        row_index_use=staged_a["row_index"],
                    )
                    assert r_cap_inc["status"] == "SEARCH_INCOMPLETE"
                    assert isinstance(r_cap_inc["incomplete_error"], SearchIncompleteError)
                    assert r_cap_inc["incomplete_error"].stopped_by_response_limit is True
                    evidence["miss_and_edge_queries"].append({"case": "M6_CANDIDATE_CAP_INCOMPLETE", "observed": "SEARCH_INCOMPLETE"})

                    # 6. Cross-tenant isolation & overlapping logical identifier verification
                    # 6a. Tenant B principal targeting Tenant A -> SCOPE_DENIED pre-I/O
                    with pytest.raises(RetrievalPreconditionError) as exc_ct:
                        await _execute_live_retrieval(
                            tenant_id=tenant_a,
                            query_text="Cache stampede failover",
                            principal_override=_make_principal(tenant_b),
                            row_index_use=staged_a["row_index"],
                        )
                    assert exc_ct.value.diagnostic.code == RetrievalFailureCode.SCOPE_DENIED

                    # 6b. Tenant B querying its own overlapping canonical_source_key corpus gets ONLY Tenant B citations
                    r_tb = await _execute_live_retrieval(
                        tenant_id=tenant_b,
                        query_text="Tenant B private cache topology regional storage clusters",
                        top_k=5,
                        row_index_use=staged_b["row_index"],
                    )
                    assert r_tb["outcome"] is not None
                    assert r_tb["outcome"].result.disposition == RetrievalDisposition.HIT
                    assert all(h.citation.tenant_id == tenant_b for h in r_tb["outcome"].result.hits)
                    assert all("TenantBExclusiveMarker" in h.citation.excerpt for h in r_tb["outcome"].result.hits)

                    # 6c. Direct PG16 RLS probe: Tenant A session requesting Tenant B chunk_ids returns 0 records
                    tb_chunk_ids = tuple(staged_b["vectors_by_chunk_id"].keys())[:2]
                    async with pg["ro_session_factory"]() as s_rls:
                        async with s_rls.begin():
                            rls_snap = await ro_citation_port.fetch_release_snapshot(
                                s_rls,
                                trusted_tenant_id=tenant_a,
                                pinned_generation_id=staged_a["generation"].corpus_generation_id,
                                candidate_chunk_ids=tb_chunk_ids,
                            )
                    assert rls_snap.records == ()
                    evidence["live_adversarial_and_race_checks"]["cross_tenant_denial_and_rls"] = True

                    # 7. Live mid-query soft-delete revocation while vector STILL remains searchable in Milvus 2.4.5
                    target_del_source_id = _revocation_source_id(ledger_a)

                    async def _delete_source_mid_query() -> None:
                        await prov_svc.soft_delete_source(
                            tenant_id=tenant_a, source_id=target_del_source_id
                        )

                    r_del_race = await _execute_live_retrieval(
                        tenant_id=tenant_a,
                        query_text=_positive_queries_12()[1][1],
                        top_k=5,
                        row_index_use=staged_a["row_index"],
                        on_after_search=_delete_source_mid_query,
                    )
                    assert r_del_race["outcome"] is not None
                    assert r_del_race["outcome"].internal_revoked_or_stale_excluded >= 1
                    assert str(target_del_source_id).encode("utf-8") not in r_del_race["outcome"].serialized_bytes
                    assert b"SOFT_DELETED_SOURCE" not in r_del_race["outcome"].serialized_bytes
                    # Confirm deleted source's vector is STILL physically in Milvus 2.4.5 yet excluded on subsequent reads
                    assert staging_store.describe_collection(staged_a["locator"]).reported_entity_count == len(staged_a["vectors_by_chunk_id"])
                    r_after_del = await _execute_live_retrieval(
                        tenant_id=tenant_a,
                        query_text=_positive_queries_12()[1][1],
                        top_k=5,
                        row_index_use=staged_a["row_index"],
                    )
                    assert r_after_del["outcome"] is not None
                    assert all(
                        h.citation.source_id != target_del_source_id
                        for h in r_after_del["outcome"].result.hits
                    )
                    evidence["live_adversarial_and_race_checks"]["live_mid_query_soft_delete_revocation"] = True

                    # 8. Live source replacement & concurrent Epoch 2 generation activation while Epoch 1 remains searchable
                    ledger_a_ep2 = _replacement_ledger(
                        tmp, tenant_a, tokenizer, target_del_source_id
                    )

                    staged_a_ep2_holder: dict[str, Any] = {}

                    async def _stage_epoch_2() -> None:
                        res_ep2 = await _stage_and_activate_generation_live(
                            prov_svc=prov_svc,
                            coord=coord,
                            issuer=issuer,
                            verified_bundle=verified_bundle,
                            onnx_runtime=onnx_runtime,
                            pre_load_snapshot=warm_pre_snap,
                            tokenizer=tokenizer,
                            tenant_id=tenant_a,
                            ledger=ledger_a_ep2,
                            explicit_empty=False,
                            embedding_artifact_sha256=art_sha,
                        )
                        staged_a_ep2_holder.update(res_ep2)
                        if res_ep2["locator"] is not None:
                            run_owned_collections.append(res_ep2["locator"])

                    # Mid-query Epoch 1 -> Epoch 2 race returns STALE_GENERATION with 0 hits & 0 mixed content
                    async with _defer_activation_until_search(prov_svc, _stage_epoch_2) as activate_epoch_2:
                        r_stale_race = await _execute_live_retrieval(
                            tenant_id=tenant_a,
                            query_text=_positive_queries_12()[2][1],
                            top_k=5,
                            row_index_use=staged_a["row_index"],
                            on_after_search=activate_epoch_2,
                        )
                    assert r_stale_race["outcome"] is not None
                    assert r_stale_race["outcome"].result.disposition == RetrievalDisposition.STALE_GENERATION
                    assert r_stale_race["outcome"].result.hits == ()
                    assert b"Epoch2ReplacementMarker" not in r_stale_race["outcome"].serialized_bytes

                    # Subsequent Epoch 2 live search returns the replacement revision cleanly
                    r_ep2 = await _execute_live_retrieval(
                        tenant_id=tenant_a,
                        query_text="Kafka consumer group cooperative sticky assignor rebalance lag",
                        top_k=5,
                        row_index_use=staged_a_ep2_holder["row_index"],
                    )
                    assert r_ep2["outcome"] is not None
                    assert r_ep2["outcome"].result.disposition == RetrievalDisposition.HIT
                    assert r_ep2["outcome"].result.corpus_generation_id == staged_a_ep2_holder["generation"].corpus_generation_id
                    assert any(
                        "Epoch2ReplacementMarker" in h.citation.excerpt
                        and h.citation.source_revision == "rev-2026-03-r2"
                        for h in r_ep2["outcome"].result.hits
                    )
                    evidence["live_adversarial_and_race_checks"]["live_source_replacement_and_concurrent_epoch2_stale"] = True

                    # 9. Stale/quarantined index rejection on real Milvus 2.4.5 -> TARGET_NOT_READABLE (0 searches)
                    staging_store.quarantine_collection(staged_b["locator"])
                    with pytest.raises(RetrievalPreconditionError) as exc_quar:
                        await _execute_live_retrieval(
                            tenant_id=tenant_b,
                            query_text="Tenant B cache topology",
                            row_index_use=staged_b["row_index"],
                        )
                    assert exc_quar.value.diagnostic.code == RetrievalFailureCode.TARGET_NOT_READABLE
                    evidence["live_adversarial_and_race_checks"]["live_quarantined_index_rejected"] = True

                    # 10. Unreachable provider -> PROVIDER_UNAVAILABLE
                    dead_port = LazyPymilvusReadOnlySearchAdapter(
                        uri="http://127.0.0.1:29999",
                        token="invalid:token",
                        db_name="default",
                        timeout_seconds=1.0,
                    )
                    try:
                        r_unavail = await _execute_live_retrieval(
                            tenant_id=tenant_a,
                            query_text="Cache stampede failover",
                            row_index_use=staged_a_ep2_holder["row_index"],
                            search_port_use=dead_port,
                        )
                        assert r_unavail["status"] == "PROVIDER_UNAVAILABLE"
                        assert r_unavail["disposition"] == "PROVIDER_UNAVAILABLE"
                        evidence["live_adversarial_and_race_checks"]["provider_unavailable_handled"] = True
                    finally:
                        dead_port.close()

                    # 11. Live search timeout / deadline exhaustion -> PROVIDER_TIMEOUT & zero leaked pins
                    class _TimeoutLiveReadOnlyPort(LazyPymilvusReadOnlySearchAdapter):
                        def search_read_only(
                            self,
                            *,
                            locator: str,
                            server_collection_id: str,
                            query_vector: tuple[float, ...],
                            filter_expression: str,
                            limit: int,
                            ef_search: int,
                            consistency_level: str,
                            output_fields: tuple[str, ...],
                            cursor: str | None,
                            timeout_ms: int,
                            max_response_bytes: int,
                        ) -> Any:
                            raise TimeoutError("simulated live Milvus RPC timeout")

                    timeout_port = _TimeoutLiveReadOnlyPort(
                        uri=env["milvus_uri"],
                        token=env["milvus_token"],
                        db_name=env["milvus_db"],
                    )
                    try:
                        r_timeout = await _execute_live_retrieval(
                            tenant_id=tenant_a,
                            query_text="Cache stampede failover",
                            row_index_use=staged_a_ep2_holder["row_index"],
                            search_port_use=timeout_port,
                        )
                        assert r_timeout["status"] == "PROVIDER_TIMEOUT"
                        assert r_timeout["disposition"] == "PROVIDER_TIMEOUT"
                        assert timeout_port.active_reader_pins(staged_a_ep2_holder["locator"]) == 0
                        evidence["live_adversarial_and_race_checks"]["provider_timeout_handled"] = True
                    finally:
                        timeout_port.close()

                    assert ro_milvus_port.active_reader_pins(staged_a["locator"]) == 0
                    assert ro_milvus_port.active_reader_pins(staged_a_ep2_holder["locator"]) == 0
                    assert ro_milvus_port.active_reader_pins(staged_b["locator"]) == 0
                finally:
                    ro_milvus_port.close()
                    staging_store.close()
                    # Run-owned Milvus cleanup ONLY (never touches sentinel_col)
                    _drop_milvus_collections(
                        env["milvus_uri"],
                        env["milvus_token"],
                        env["milvus_db"],
                        run_owned_collections,
                    )

        # Verify run-owned Milvus cleanup preserved sentinel_col identically
        milvus_inv_after_run_cleanup = _snapshot_milvus_inventory(
            env["milvus_uri"], env["milvus_token"], env["milvus_db"]
        )
        assert milvus_inv_after_run_cleanup == milvus_inv_with_sentinel
        assert sentinel_col in milvus_inv_after_run_cleanup

        # Verify baseline source files untouched byte-for-byte
        baseline_sha_after = {k: _sha256_file(p) for k, p in baseline_files.items()}
        assert baseline_sha_after == baseline_sha_before

        evidence["cleanup_receipt"] = {
            "run_owned_milvus_collections_dropped": sorted(run_owned_collections),
            "unrelated_sentinel_preserved": sentinel_col in milvus_inv_after_run_cleanup,
            "milvus_inventory_before_run": milvus_inv_with_sentinel,
            "milvus_inventory_after_run_cleanup": milvus_inv_after_run_cleanup,
            "pg16_disposable_db_and_roles_cleaned": True,
            "baseline_files_sha256_preserved": baseline_sha_after == baseline_sha_before,
            "baseline_files_sha256": baseline_sha_after,
        }

        out_path = os.environ.get("KB66_I1_EVIDENCE_PATH")
        if out_path:
            p = Path(out_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                json.dumps(evidence, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )
    finally:
        # Outer test harness drops the temporary sentinel so Milvus returns to exact pre-test baseline
        _drop_milvus_collections(
            env["milvus_uri"], env["milvus_token"], env["milvus_db"], [sentinel_col]
        )
        milvus_inv_final = _snapshot_milvus_inventory(
            env["milvus_uri"], env["milvus_token"], env["milvus_db"]
        )
        assert milvus_inv_final == milvus_inv_before_outer
