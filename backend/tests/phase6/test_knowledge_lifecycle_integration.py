"""Task 6.5-I1 / 6.5-I1-R1 — Real BGE-M3 ONNX, isolated Milvus 2.4.5, and disposable PostgreSQL 16 integration suite.

ZERO mock substitution. Executes the complete real Phase 6 knowledge ingestion
and lifecycle production stack end-to-end against:
1. Verified local 8-file `BAAI/bge-m3@5617a9f61b028005a4858fdac845db406aefb181`
   ONNX bundle + pinned root `tokenizer.json` (`OfflineBgeM3TokenizerAdapter`) +
   `CanonicalChunkingAdapter` + `OnnxCpuDenseEmbeddingRuntime` under strict
   D65-02/D65-03 CPU, RAM/disk, and real `poetry.lock` wheel-hash companion lock.
2. Isolated Milvus 2.4.5 (`authorizationEnabled=true`, strong non-default RBAC
   operator token, isolated DB) driven exclusively through the real
   `LazyPymilvusVectorStoreAdapter`, `MilvusGenerationVerificationIssuer`,
   `IsolatedMilvusGenerationStager`, `ColdStartMilvusTargetResolver`, and
   `BoundedOrphanReconciler`.
3. Disposable PostgreSQL 16 database migrated to `20261223_0006` under a unique
   least-privilege `NOSUPERUSER NOINHERIT NOBYPASSRLS` runtime role driven
   through the real Task 6.4 `KnowledgeMetadataService` and S1
   `Task64ServiceLifecycleCoordinator` + `DurableDiagnosticJournal`.

Verifies all Task 6.5-I1 / 6.5-I1-R1 exit gates:
- Complete 5-source reviewed frozen seed corpus (`KB65-SRC-01..05`, including
  multi-chunk `KB65-SRC-04` -> 8 chunks across 2 real ONNX CPU batches) chunked
  by real `OfflineBgeM3TokenizerAdapter`, embedded with real ONNX CPU, verified
  in real Milvus 2.4.5, activated via `Task64ServiceLifecycleCoordinator`, and
  resolved to exact PostgreSQL-backed `HISTORICAL_ANALOGY` citations via
  `authorize_and_reconstruct_citation` plus cold-start Strong HNSW top-1 search.
- Duplicate-job replay (`REPLAYED_COMMITTED_ACTIVE`) and crash-after-PG-commit
  restart recognition (fresh coordinator + cold resolver, zero process cache).
- Independent PostgreSQL sessions observe ONLY complete committed generations
  (never STAGING/VERIFYING), with strict cross-tenant RLS isolation.
- Crash before activation, 1 s lease reclaim, stale worker fencing, failed
  readback batch, wrong dimension/model pin, and oversized subword budget all
  fail closed while preserving the prior valid ACTIVE corpus intact.
- Concurrent workers (`asyncio.Barrier(2)`), stale lower-epoch activation
  rejection (Epoch 2 ACTIVE -> Epoch 1 rejected), replacement/supersession
  (`KB65-SRC-02 -> KB65-SRC-02-R2`), immediate soft-delete revocation, Epoch 3
  reindex, and live `BoundedOrphanReconciler` against real PG16 + Milvus 2.4.5
  (`BLOCKED_ACTIVE_TARGET`, `BLOCKED_CURRENT_IN_FLIGHT_ATTEMPT`,
  `SKIPPED_UNOWNED_OR_FOREIGN`, `DEFERRED_READER_PIN_ACTIVE`,
  `DROPPED_AND_TOMBSTONED` + `DESTROYED_TOMBSTONE`, `NOOP_ALREADY_ABSENT`) with
  zero resource leaks and zero baseline source drift.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import gc
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import subprocess
import sys
from typing import Any, AsyncIterator
from urllib.parse import quote, unquote, urlsplit, urlunsplit
from uuid import UUID, uuid4

import asyncpg
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.knowledge.config import (
    PINNED_BGE_M3_DIMENSION,
    PINNED_BGE_M3_MODEL_ID,
    PINNED_BGE_M3_REVISION,
    PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    default_knowledge_policy_config,
)
from app.knowledge.contracts import (
    CorpusGenerationState,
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
    EmbeddingAdapterError,
    EmbeddingCompanionLock,
    EmbeddingRejectionCode,
    HostResourceSnapshot,
    OnnxCpuDenseEmbeddingRuntime,
    OSHostResourceProbe,
    PinnedBgeM3EmbeddingAdapter,
    RuntimeProfileDescriptor,
    RuntimeSessionFlags,
    compare_dense_vectors_reproducibility,
    compute_embedding_artifact_sha256,
    compute_profile_digest,
    verify_local_artifact_bundle,
)
from app.knowledge.ingestion import (
    ADMISSION_MANIFEST_SCHEMA_VERSION,
    MILVUS_PHYSICAL_SCHEMA_DIGEST,
    AuthenticatedOwnershipLedger,
    BoundedOrphanReconciler,
    CanonicalChunkingAdapter,
    DeterministicWhitespaceReferenceTokenizer,
    DurableDiagnosticJournal,
    GenerationStateSnapshot,
    IsolatedMilvusGenerationStager,
    LazyPymilvusVectorStoreAdapter,
    LocalSourceAdmissionAdapter,
    MilvusDeploymentBinding,
    MilvusGenerationTargetTuple,
    MilvusGenerationVerificationIssuer,
    MilvusStagingError,
    MilvusStagingRejectionCode,
    OfflineBgeM3TokenizerAdapter,
    OrphanCleanupCandidate,
    OrphanCleanupDisposition,
    SourceToChunkProvenanceLedger,
    Task64ServiceLifecycleCoordinator,
    TokenizerPort,
    TrustedAdmissionAuthority,
    compute_milvus_owner_sha256,
    derive_milvus_target_locator,
    staged_rows_from_embedding_capture,
)
from app.knowledge.repository import (
    KnowledgeClaimLostError,
    KnowledgeFailureCode,
    KnowledgeLifecycleError,
    KnowledgeSourceDeletedError,
    PersistChunkInput,
    PersistDocumentRevisionInput,
    PersistSourceInput,
)
from app.knowledge.service import (
    ActivateGenerationInput,
    FailGenerationInput,
    GenerationFailureReason,
    GenerationTransitionOp,
    GenerationVerificationProof,
    KnowledgeMetadataService,
    PersistedCorpusGenerationMetadata,
    RecoverGenerationsInput,
    StageGenerationInput,
    VerifyGenerationInput,
)

pytestmark = [pytest.mark.integration, pytest.mark.vector_integration]

BACKEND_DIR = Path(__file__).resolve().parents[2]
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
SEED_MANIFEST_PATH = FIXTURES_DIR / "knowledge_seed_manifest.json"
ORACLES_PATH = FIXTURES_DIR / "knowledge_ingestion_oracles.json"
LIVE_PROFILE_PATH = FIXTURES_DIR / "knowledge_live_profile.json"
POETRY_LOCK_PATH = BACKEND_DIR / "poetry.lock"

FROZEN_SEED_SHA256 = "00afc793ed78155a458d753bec263059a9d01efcbe1b4aa359763df8d11746ea"
FROZEN_ORACLES_SHA256 = (
    "28af7ced9b8ed1981dd91b3f507c5cdb32043f40b2715f2a49933ad3319c436f"
)
DETERMINISTIC_LIVE_CLOCK = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
HMAC_KEY = b"aegisops-phase6-i1-live-integration-hmac-key-32b!"

_LIVE_CAPTURE_REPORT: dict[str, Any] = {
    "captured_at_utc": datetime.now(timezone.utc).isoformat(),
    "events": [],
    "inventories": {},
    "task": "6.5-I1-R1",
}


def _record_capture(key: str, value: Any) -> None:
    _LIVE_CAPTURE_REPORT["events"].append({"key": key, "value": value})
    out_path = os.environ.get("KB65_I1_CAPTURE_PATH")
    if out_path:
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            json.dumps(_LIVE_CAPTURE_REPORT, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _parse_utc(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _ident(name: str) -> str:
    assert re.fullmatch(r"[a-z_][a-z0-9_]*", name), f"Unsafe SQL identifier: {name}"
    return f'"{name}"'


def _load_frozen_fixtures() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    assert _sha256_file(SEED_MANIFEST_PATH) == FROZEN_SEED_SHA256
    assert _sha256_file(ORACLES_PATH) == FROZEN_ORACLES_SHA256
    return (
        json.loads(SEED_MANIFEST_PATH.read_text(encoding="utf-8")),
        json.loads(ORACLES_PATH.read_text(encoding="utf-8")),
        json.loads(LIVE_PROFILE_PATH.read_text(encoding="utf-8")),
    )


def _require_live_env(profile: dict[str, Any]) -> dict[str, str]:
    """Fail-closed live environment resolution (no silent skip, no mock fallback)."""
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


async def _grant_least_privilege(
    admin: asyncpg.Connection, *, db_name: str, role_name: str
) -> None:
    r = _ident(role_name)
    await admin.execute(
        f"REVOKE CONNECT, TEMPORARY ON DATABASE {_ident(db_name)} FROM PUBLIC"
    )
    await admin.execute(f"GRANT CONNECT ON DATABASE {_ident(db_name)} TO {r}")
    await admin.execute(f"GRANT USAGE ON SCHEMA public TO {r}")
    await admin.execute(
        f"GRANT SELECT ON public.tenants, public.users, public.tenant_memberships, "
        f"public.sessions, public.incidents, public.incident_publication_intents, "
        f"public.rca_analyses, public.rca_analysis_results, "
        f"public.rca_analysis_supersessions, public.rca_incident_targets TO {r}"
    )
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
    import pymilvus

    client = pymilvus.MilvusClient(uri=uri, token=token, db_name=db_name, timeout=15.0)
    try:
        return sorted(str(c) for c in client.list_collections(timeout=15.0))
    finally:
        client.close()


@asynccontextmanager
async def _disposable_live_pg16(
    *,
    admin_dsn: str,
    tenant_a: UUID,
    tenant_b: UUID,
) -> AsyncIterator[dict[str, Any]]:
    """Provision unique disposable PG16 DB & least-privilege NOINHERIT NOBYPASSRLS role with exact before/after inventory."""
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_kb65_i1_{suffix}"
    role_name = f"aegisops_kb65_i1_rt_{suffix}"
    role_pwd = secrets.token_urlsafe(18)

    maint = await asyncpg.connect(admin_dsn, timeout=10)
    before_inv = await _snapshot_pg_inventory(maint)
    admin: asyncpg.Connection | None = None
    engine = None
    try:
        await maint.execute(f"CREATE DATABASE {_ident(db_name)} TEMPLATE template0")
        await maint.execute(
            f"CREATE ROLE {_ident(role_name)} LOGIN PASSWORD '{role_pwd}' "
            "NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
        )
        await maint.execute(
            f"GRANT CONNECT ON DATABASE {_ident(db_name)} TO {_ident(role_name)}"
        )
        alembic_url = _make_pg_dsn(admin_dsn, db_name, alembic=True)
        await _run_alembic_upgrade(alembic_url)

        admin = await asyncpg.connect(_make_pg_dsn(admin_dsn, db_name), timeout=10)
        plan_id = await admin.fetchval("SELECT id FROM public.plans LIMIT 1")
        assert plan_id is not None
        now = datetime.now(timezone.utc)
        for tid, name, slug in (
            (tenant_a, "KB65 I1 Tenant A", f"kb65-i1-ta-{suffix}"),
            (tenant_b, "KB65 I1 Tenant B", f"kb65-i1-tb-{suffix}"),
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
        await _grant_least_privilege(admin, db_name=db_name, role_name=role_name)

        runtime_async_dsn = _make_pg_dsn(
            admin_dsn, db_name, alembic=True, username=role_name, password=role_pwd
        )
        engine = create_async_engine(
            runtime_async_dsn, future=True, pool_size=6, max_overflow=4
        )
        yield {
            "admin": admin,
            "before_inventory": before_inv,
            "db_name": db_name,
            "engine": engine,
            "role_name": role_name,
            "session_factory": lambda: AsyncSession(
                bind=engine, expire_on_commit=False
            ),
        }
    finally:
        if engine is not None:
            await engine.dispose()
        if admin is not None:
            await admin.close()
        await maint.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname = $1 AND pid <> pg_backend_pid()",
            db_name,
        )
        await maint.execute(f"DROP DATABASE IF EXISTS {_ident(db_name)}")
        await maint.execute(f"DROP ROLE IF EXISTS {_ident(role_name)}")
        after_inv = await _snapshot_pg_inventory(maint)
        await maint.close()
        assert (
            after_inv == before_inv
        ), f"PG16 inventory drift: before={before_inv} after={after_inv}"


def _build_verified_live_bundle(
    profile: dict[str, Any], bundle_root: Path
) -> tuple[Any, str, str]:
    """Authenticate exact 8-file local BAAI/bge-m3 bundle against real poetry.lock wheel hashes & companion lock."""
    import onnxruntime
    import tokenizers

    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)
    bcfg = profile["amd_p1_04_bundle"]
    deploy_id = UUID(bcfg["deployment_id"])

    # Verify every pinned wheel SHA-256 in knowledge_live_profile.json actually matches backend/poetry.lock!
    lock_text = POETRY_LOCK_PATH.read_text(encoding="utf-8")
    plat_key = "win_amd64" if platform.system().lower() == "windows" else "linux_x86_64"
    wheel_entries = profile["amd_p1_02_locked_wheels"][plat_key]
    wheel_triples_list: list[tuple[str, str, str]] = []
    for w in wheel_entries:
        expected_snippet = f'file = "{w["file"]}", hash = "sha256:{w["sha256"]}"'
        assert (
            expected_snippet in lock_text
        ), f"Locked wheel entry missing from poetry.lock: {expected_snippet}"
        wheel_triples_list.append(
            (str(w["package"]), str(w["version"]), str(w["sha256"]))
        )
    wheel_triples = tuple(sorted(wheel_triples_list))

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
    if (
        plat_key == "win_amd64"
        and sys.version_info.major == 3
        and sys.version_info.minor == 11
    ):
        exp_comp = bcfg["expected_companion_digests_win_amd64_cp311"]
        assert graph_io_digest == exp_comp["graph_io_signature_digest"]
        assert numeric_rules_digest == exp_comp["numeric_rules_digest"]
        assert prof_digest == exp_comp["profile_digest"]
        assert art_sha == exp_comp["embedding_artifact_sha256"]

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


def _materialize_and_chunk_cohort(
    root: Path,
    *,
    seed: dict[str, Any],
    oracles: dict[str, Any],
    fixture_ids: tuple[str, ...],
    tenant_id: UUID,
    tokenizer: TokenizerPort,
) -> tuple[SourceToChunkProvenanceLedger, dict[Path, str]]:
    """Materialize frozen seed files on disk, admit via C1, and chunk via CH1 with the supplied tokenizer."""
    raw_by_id = {
        r["fixture_id"]: bytes.fromhex(r["raw_utf8_hex"])
        for r in oracles["normalization_replay_oracles"]
    }
    src_by_id = {s["fixture_id"]: s for s in seed["sources"]}
    disk_hashes: dict[Path, str] = {}
    docs: list[dict[str, Any]] = []
    for fid in fixture_ids:
        s = src_by_id[fid]
        rel = s["provenance"]["relative_file"]
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = raw_by_id[fid]
        f.write_bytes(raw_bytes)
        disk_hashes[f] = hashlib.sha256(raw_bytes).hexdigest()
        ts = s["timestamps"]
        rr = s["review_record"]
        prov = s["provenance"]
        raw_sp = s["section_path"]
        # NB-6.5-I1-01 disposition: keep frozen Task 6.3/6.4 config.py/repository.py untouched;
        # format slash-delimited section_path labels with spaces (' / ') for PG16 admission while
        # keeping frozen seed files and canonical source text 100% byte-identical.
        pg_safe_section_path = (
            None if raw_sp is None else raw_sp.replace("/", " / ").replace("-", " ")
        )
        docs.append(
            {
                "relative_file": rel,
                "source_type": s["source_type"],
                "canonical_source_key": s["canonical_source_key"],
                "source_revision": s["source_revision"],
                "title": s["title"],
                "section_path": pg_safe_section_path,
                "evidence_authority": s["evidence_authority"],
                "created_at_utc": ts["created_at_utc"],
                "resolved_at_utc": ts["resolved_at_utc"],
                "reviewed_at_utc": ts["reviewed_at_utc"],
                "available_at_utc": ts["available_at_utc"],
                "valid_from_utc": ts["valid_from_utc"],
                "valid_until_utc": ts["valid_until_utc"],
                "review_record": {
                    "review_id": rr["review_id"],
                    "reviewer_id": rr["reviewer_id"],
                    "reviewed_at_utc": rr["reviewed_at_utc"],
                    "review_decision": rr["review_decision"],
                    "review_register_version": rr["review_register_version"],
                    "review_register_sha256": rr["review_register_sha256"],
                    "review_decision_sha256": rr["review_decision_sha256"],
                },
                "expected_raw_source_sha256": prov["raw_source_sha256"],
                "expected_canonical_content_sha256": prov["canonical_content_sha256"],
                "external_source_uri": prov["external_source_uri"],
                "is_deleted": False,
            }
        )
    manifest_bytes = _canonical_json(
        {
            "schema_version": ADMISSION_MANIFEST_SCHEMA_VERSION,
            "tenant_id": str(tenant_id),
            "availability_cutoff_utc": seed["availability_cutoff_utc"],
            "review_register_version": seed["review_register_version"],
            "review_register_sha256": seed["review_register_sha256"],
            "explicit_empty": False,
            "documents": docs,
        }
    )
    auth = TrustedAdmissionAuthority(
        trusted_tenant_id=tenant_id,
        approved_root=root,
        eligibility_cutoff_utc=_parse_utc(seed["availability_cutoff_utc"]),
        approved_manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        review_register_version=seed["review_register_version"],
        review_register_sha256=seed["review_register_sha256"],
        live_clock_utc=DETERMINISTIC_LIVE_CLOCK,
    )
    batch = LocalSourceAdmissionAdapter().admit_local_manifest(manifest_bytes, auth)
    ledger = CanonicalChunkingAdapter(tokenizer=tokenizer).chunk_admitted_batch(batch)
    return ledger, disk_hashes


async def _persist_ledger_to_pg16(
    svc: KnowledgeMetadataService,
    *,
    tenant_id: UUID,
    ledger: SourceToChunkProvenanceLedger,
) -> tuple[tuple[UUID, ...], tuple[UUID, ...]]:
    """Admit all sources, document revisions, and chunks from CH1 ledger into real PG16."""
    rev_ids: list[UUID] = []
    chunk_ids: list[UUID] = []
    for cdoc in ledger.chunked_documents:
        u = cdoc.admitted_unit
        if (
            await svc.get_source(
                tenant_id=tenant_id, source_id=u.source_contract.source_id
            )
            is None
        ):
            await svc.admit_source(
                tenant_id=tenant_id,
                request=PersistSourceInput(contract=u.source_contract),
            )
        await svc.admit_document_revision(
            tenant_id=tenant_id,
            request=PersistDocumentRevisionInput(
                contract=u.document_revision_contract,
                sanitized_content_bytes=u.sanitized_content_bytes,
                raw_source_sha256=u.raw_source_sha256,
                knowledge_policy_fingerprint=ledger.knowledge_policy_fingerprint,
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
            await svc.admit_chunk(
                tenant_id=tenant_id,
                request=PersistChunkInput(contract=rec.chunk_contract),
            )
            chunk_ids.append(rec.chunk_contract.chunk_id)
    return tuple(sorted(rev_ids, key=str)), tuple(sorted(chunk_ids, key=str))


def _project_pg_meta_to_snapshot(
    meta: PersistedCorpusGenerationMetadata | None,
) -> GenerationStateSnapshot | None:
    if meta is None:
        return None
    c = meta.contract
    return GenerationStateSnapshot(
        tenant_id=c.tenant_id,
        corpus_generation_id=c.corpus_generation_id,
        ingestion_job_id=meta.ingestion_job_id,
        activation_epoch=c.activation_epoch,
        state=c.state,
        state_revision=meta.state_revision,
        attempt_count=meta.attempt_count,
        claim_token=meta.claim_token,
        claimed_by=meta.claimed_by,
        claimed_at=meta.claimed_at,
        claim_expires_at=meta.claim_expires_at,
        manifest_fingerprint=c.corpus_manifest_fingerprint,
        knowledge_policy_fingerprint=meta.knowledge_policy_fingerprint,
        embedding_model_id=c.embedding_model_id,
        embedding_revision=meta.embedding_revision,
        embedding_artifact_sha256=c.embedding_artifact_sha256,
        embedding_dimension=c.embedding_dimension,
        index_config_fingerprint=c.index_config_fingerprint,
        eligibility_cutoff_utc=meta.eligibility_cutoff,
        eligible_document_revision_ids=c.eligible_document_revision_ids,
        eligible_chunk_ids=meta.eligible_chunk_ids,
        verified_at=meta.verified_at,
        verified_chunk_count=meta.verified_chunk_count,
        verified_chunk_ids_sha256=None,
        verification_receipt_bytes=None,
        verification_receipt_sha256=meta.verification_receipt_sha256,
        verification_evidence_sha256=None,
        activated_at=c.activated_at,
        failed_at=meta.failed_at,
        failure_code=meta.failure_code,
        explicit_empty=(c.eligible_chunk_count == 0),
    )


class _LivePg16ReconcilerPersistenceAdapter:
    """Real PG16 read-only adapter feeding live Task 6.4 state to production BoundedOrphanReconciler."""

    def __init__(
        self, *, svc: KnowledgeMetadataService, loop: asyncio.AbstractEventLoop
    ) -> None:
        self._svc = svc
        self._loop = loop

    def get_generation(
        self, *, tenant_id: UUID, corpus_generation_id: UUID
    ) -> GenerationStateSnapshot | None:
        fut = asyncio.run_coroutine_threadsafe(
            self._svc.get_generation(
                tenant_id=tenant_id, corpus_generation_id=corpus_generation_id
            ),
            self._loop,
        )
        return _project_pg_meta_to_snapshot(fut.result(timeout=30.0))

    def get_active_generation(
        self, *, tenant_id: UUID
    ) -> GenerationStateSnapshot | None:
        fut = asyncio.run_coroutine_threadsafe(
            self._svc.get_active_generation(tenant_id=tenant_id),
            self._loop,
        )
        return _project_pg_meta_to_snapshot(fut.result(timeout=30.0))


def _create_foreign_sentinel_collection(
    *, uri: str, token: str, db_name: str, name: str
) -> None:
    import pymilvus

    client = pymilvus.MilvusClient(uri=uri, token=token, db_name=db_name, timeout=15.0)
    try:
        if not client.has_collection(name):
            client.create_collection(
                collection_name=name,
                dimension=8,
                metric_type="COSINE",
                timeout=15.0,
            )
    finally:
        client.close()


def _drop_foreign_sentinel_collection(
    *, uri: str, token: str, db_name: str, name: str
) -> None:
    import pymilvus

    client = pymilvus.MilvusClient(uri=uri, token=token, db_name=db_name, timeout=15.0)
    try:
        if client.has_collection(name):
            client.drop_collection(collection_name=name, timeout=15.0)
    finally:
        client.close()


class _PreLoadedSessionResourceProbe:
    """Real OS resource probe for a module-scoped OnnxCpuDenseEmbeddingRuntime loaded under the 6 GiB gate."""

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


@pytest.fixture(scope="module")
def live_bge_m3_session() -> Any:
    """Module-scoped real BAAI/bge-m3 ONNX CPU runtime + root tokenizer (loaded once to stay within RAM budget)."""
    seed, oracles, profile = _load_frozen_fixtures()
    env = _require_live_env(profile)
    bundle_root = Path(env["bundle_root"])
    pre_snap = OSHostResourceProbe().snapshot(bundle_root)
    verified, art_sha, prof_digest = _build_verified_live_bundle(profile, bundle_root)
    onnx_runtime = OnnxCpuDenseEmbeddingRuntime(verified)
    real_tokenizer = OfflineBgeM3TokenizerAdapter(verified.tokenizer_json_path)
    mid_snap = OSHostResourceProbe().snapshot(bundle_root)

    exp_io = profile["amd_p1_04_bundle"]["expected_graph_io"]
    assert list(onnx_runtime.graph_signature.input_names) == exp_io["input_names"]
    assert list(onnx_runtime.graph_signature.output_names) == exp_io["output_names"]
    assert onnx_runtime.graph_signature.dense_dimension == exp_io["dense_dimension"]
    assert onnx_runtime.execution_provider == ALLOWED_EXECUTION_PROVIDER
    assert mid_snap.available_ram_mib >= MIN_REMAINING_HOST_RAM_MIB

    _record_capture(
        "live_bge_m3_session_loaded",
        {
            "artifact_sha256": art_sha,
            "cache_drive_free_gib": round(pre_snap.cache_drive_free_gib, 2),
            "dense_dimension": onnx_runtime.graph_signature.dense_dimension,
            "execution_provider": onnx_runtime.execution_provider,
            "input_names": list(onnx_runtime.graph_signature.input_names),
            "loaded_avail_ram_mib": round(mid_snap.available_ram_mib, 2),
            "output_names": list(onnx_runtime.graph_signature.output_names),
            "pre_load_avail_ram_mib": round(pre_snap.available_ram_mib, 2),
            "profile_digest": prof_digest,
            "worker_rss_mib": round(mid_snap.worker_rss_mib, 2),
        },
    )
    yield {
        "artifact_sha": art_sha,
        "env": env,
        "onnx_runtime": onnx_runtime,
        "oracles": oracles,
        "pre_load_snapshot": pre_snap,
        "profile": profile,
        "profile_digest": prof_digest,
        "real_tokenizer": real_tokenizer,
        "seed": seed,
        "verified_bundle": verified,
    }
    del onnx_runtime
    gc.collect()


# ============================================================================
# 1. FULL 5-SOURCE REAL BGE-M3 CHUNKING & EMBEDDING, TASK 6.4 COORDINATOR
#    ACTIVATION, CITATIONS, DUPLICATE REPLAY & CRASH-AFTER-COMMIT RESTART
# ============================================================================


@pytest.mark.asyncio
async def test_i1_real_bge_m3_milvus_pg16_end_to_end_activation_citations_and_repeatability(
    tmp_path: Path,
    live_bge_m3_session: dict[str, Any],
) -> None:
    """Exit Gate 1: Full 5-source real BGE-M3 corpus -> Task64ServiceLifecycleCoordinator -> PG16 citations + replay."""
    seed = live_bge_m3_session["seed"]
    oracles = live_bge_m3_session["oracles"]
    profile = live_bge_m3_session["profile"]
    env = live_bge_m3_session["env"]
    verified_bundle = live_bge_m3_session["verified_bundle"]
    onnx_runtime = live_bge_m3_session["onnx_runtime"]
    real_tokenizer = live_bge_m3_session["real_tokenizer"]
    art_sha = live_bge_m3_session["artifact_sha"]
    pre_snap = live_bge_m3_session["pre_load_snapshot"]

    tenant_a = UUID(profile["disposable_identities"]["primary_tenant_id"])
    tenant_b = UUID(profile["disposable_identities"]["secondary_tenant_id"])
    deploy_id = UUID(profile["disposable_identities"]["deployment_id"])
    cluster_id = UUID(profile["disposable_identities"]["cluster_id"])
    cutoff = _parse_utc(seed["availability_cutoff_utc"])

    milvus_before = _snapshot_milvus_inventory(
        env["milvus_uri"], env["milvus_token"], env["milvus_db"]
    )
    # Complete reviewed 5-source frozen seed corpus chunked with REAL BAAI/bge-m3 OfflineBgeM3TokenizerAdapter!
    ledger, disk_hashes = _materialize_and_chunk_cohort(
        tmp_path / "cohort_full_5",
        seed=seed,
        oracles=oracles,
        fixture_ids=(
            "KB65-SRC-01",
            "KB65-SRC-02",
            "KB65-SRC-03",
            "KB65-SRC-04",
            "KB65-SRC-05",
        ),
        tenant_id=tenant_a,
        tokenizer=real_tokenizer,
    )
    assert ledger.document_count == 5
    assert ledger.chunk_count == 8  # Includes 4 overlapping chunks from KB65-SRC-04!
    src04_doc = next(
        cd
        for cd in ledger.chunked_documents
        if cd.admitted_unit.source_contract.canonical_source_key
        == "postmortem:2025-q4-telemetry-cardinality-surge"
    )
    assert len(src04_doc.chunks) == 4
    assert all(c.chunk_contract.token_count <= 512 for c in src04_doc.chunks)

    # Real BGE-M3 ONNX CPU embedding passes 1 & 2 across 2 bounded batches (8 chunks / 4 seq cap)
    cap1 = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified_bundle,
        runtime=onnx_runtime,
        resource_probe=_PreLoadedSessionResourceProbe(pre_snap),
    ).embed_chunk_ledger(ledger, tokenizer=real_tokenizer)
    cap2 = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified_bundle,
        runtime=onnx_runtime,
        resource_probe=_PreLoadedSessionResourceProbe(pre_snap),
    ).embed_chunk_ledger(ledger, tokenizer=real_tokenizer)
    assert cap1.is_real_onnx_qualified is True
    assert cap1.chunk_count == 8
    assert cap1.batches_executed == 2
    assert [r.chunk_id for r in cap1.records] == [r.chunk_id for r in cap2.records]

    max_repeat_diff = 0.0
    min_repeat_cos = 1.0
    for r1, r2 in zip(cap1.records, cap2.records, strict=True):
        rep = compare_dense_vectors_reproducibility(
            r1.vector, r2.vector, mode="same_profile"
        )
        assert rep.passed is True
        max_repeat_diff = max(max_repeat_diff, rep.max_abs_diff)
        min_repeat_cos = min(min_repeat_cos, rep.cosine_similarity)
        assert abs(r1.vector.l2_norm - 1.0) <= 0.0001

    staged_rows = staged_rows_from_embedding_capture(cap1)

    binding = MilvusDeploymentBinding(
        deployment_id=deploy_id,
        cluster_id=cluster_id,
        run_id=uuid4(),
        registry_key_id="kb65-i1-r1-e2e-v1",
    )
    milvus_adapter = LazyPymilvusVectorStoreAdapter(
        uri=env["milvus_uri"],
        auth_token=env["milvus_token"],
        binding=binding,
        db_name=env["milvus_db"],
    )
    cold_milvus = LazyPymilvusVectorStoreAdapter(
        uri=env["milvus_uri"],
        auth_token=env["milvus_token"],
        binding=binding,
        db_name=env["milvus_db"],
    )
    owned_targets: list[tuple[str, str]] = []
    ownership_ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_KEY)
    try:
        async with _disposable_live_pg16(
            admin_dsn=env["pg_admin_dsn"],
            tenant_a=tenant_a,
            tenant_b=tenant_b,
        ) as pg:
            sf = pg["session_factory"]
            journal = DurableDiagnosticJournal()
            issuer = MilvusGenerationVerificationIssuer(
                binding=binding,
                store=milvus_adapter,
                ledger=ownership_ledger,
                proof_factory=GenerationVerificationProof,
            )
            svc = KnowledgeMetadataService(sf, verification_port=issuer)
            coord = Task64ServiceLifecycleCoordinator(
                binding=binding,
                service=svc,
                issuer=issuer,
                store=milvus_adapter,
                ledger=ownership_ledger,
                journal=journal,
            )

            rev_ids, chunk_ids = await _persist_ledger_to_pg16(
                svc, tenant_id=tenant_a, ledger=ledger
            )
            job_id = uuid4()
            stage_req = StageGenerationInput(
                ingestion_job_id=job_id,
                claimed_by="i1-r1-coord-worker",
                lease_seconds=300,
                eligible_document_revision_ids=rev_ids,
                eligible_chunk_ids=chunk_ids,
                embedding_artifact_sha256=art_sha,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256=hashlib.sha256(
                    b"kb65-i1-r1-e2e-eligibility-evidence"
                ).hexdigest(),
            )

            # Promote end-to-end via REAL Task64ServiceLifecycleCoordinator + MilvusGenerationVerificationIssuer
            disp, act_out = await coord.stage_and_promote(
                tenant_id=tenant_a,
                stage_request=stage_req,
                activate_input_factory=ActivateGenerationInput,
                staged_rows=staged_rows,
            )
            assert disp == "ACTIVATED"
            active_meta = act_out.activated
            assert active_meta.contract.state == CorpusGenerationState.ACTIVE
            assert active_meta.contract.activation_epoch == 1
            assert active_meta.contract.eligible_chunk_count == 8

            mi_res = issuer.get_last_verification_result(
                tenant_id=tenant_a,
                corpus_generation_id=active_meta.contract.corpus_generation_id,
                attempt_count=active_meta.attempt_count,
            )
            assert mi_res is not None
            assert mi_res.index_manifest.locator is not None
            assert mi_res.index_manifest.server_collection_id is not None
            assert mi_res.index_manifest.schema_digest == MILVUS_PHYSICAL_SCHEMA_DIGEST
            owned_targets.append(
                (
                    mi_res.index_manifest.locator,
                    mi_res.index_manifest.server_collection_id,
                )
            )

            # Duplicate-job replay on same coordinator -> REPLAYED_COMMITTED_ACTIVE (no re-stage/re-embed)
            disp_dup, meta_dup = await coord.stage_and_promote(
                tenant_id=tenant_a,
                stage_request=stage_req,
                activate_input_factory=ActivateGenerationInput,
                staged_rows=staged_rows,
            )
            assert disp_dup == "REPLAYED_COMMITTED_ACTIVE"
            assert (
                meta_dup.contract.corpus_generation_id
                == active_meta.contract.corpus_generation_id
            )

            # Crash-after-PG-commit restart recognition: BRAND-NEW coordinator + cold Milvus adapter + fresh journal!
            restarted_issuer = MilvusGenerationVerificationIssuer(
                binding=binding,
                store=cold_milvus,
                ledger=ownership_ledger,
                proof_factory=GenerationVerificationProof,
            )
            restarted_svc = KnowledgeMetadataService(
                sf, verification_port=restarted_issuer
            )
            restarted_coord = Task64ServiceLifecycleCoordinator(
                binding=binding,
                service=restarted_svc,
                issuer=restarted_issuer,
                store=cold_milvus,
                ledger=ownership_ledger,
                journal=DurableDiagnosticJournal(),
            )
            disp_restart, meta_restart = await restarted_coord.stage_and_promote(
                tenant_id=tenant_a,
                stage_request=stage_req,
                activate_input_factory=ActivateGenerationInput,
                staged_rows=staged_rows,
            )
            assert disp_restart == "REPLAYED_COMMITTED_ACTIVE"
            assert (
                meta_restart.contract.corpus_generation_id
                == active_meta.contract.corpus_generation_id
            )

            # Cross-tenant RLS isolation: Tenant B observes None on fresh reader service
            assert await restarted_svc.get_active_generation(tenant_id=tenant_b) is None

            # Cold-start read + citation reconstruction via REAL Task64ServiceLifecycleCoordinator.authorize_and_reconstruct_citation
            # covering ALL 8 chunks across all 5 frozen seed sources (including all 4 chunks of KB65-SRC-04)!
            citations_verified: list[dict[str, Any]] = []
            resolved_locator: str | None = None
            for cdoc in ledger.chunked_documents:
                unit = cdoc.admitted_unit
                for rec in cdoc.chunks:
                    chk = rec.chunk_contract
                    excerpt = chk.chunk_text[:64].strip()
                    (
                        cit,
                        reader_cap,
                    ) = await restarted_coord.authorize_and_reconstruct_citation(
                        tenant_id=tenant_a,
                        chunk_id=chk.chunk_id,
                        excerpt=excerpt,
                        corpus_generation_id=active_meta.contract.corpus_generation_id,
                        as_of=DETERMINISTIC_LIVE_CLOCK,
                    )
                    resolved_locator = reader_cap.locator
                    assert reader_cap.locator == mi_res.index_manifest.locator
                    verify_citation_binding(
                        cit,
                        source=unit.source_contract,
                        document_revision=unit.document_revision_contract,
                        chunk=chk,
                        corpus_generation=active_meta.contract,
                    )
                    assert cit.evidence_authority == "HISTORICAL_ANALOGY"
                    assert (
                        cit.char_start == chk.char_start
                        and cit.char_end == chk.char_end
                    )
                    citations_verified.append(
                        {
                            "chunk_id": str(cit.chunk_id),
                            "chunk_index": chk.chunk_index,
                            "source_id": str(cit.source_id),
                            "char_start": cit.char_start,
                            "char_end": cit.char_end,
                        }
                    )

            assert resolved_locator is not None
            # Strong HNSW search returns exact top-1 hit for EVERY SINGLE ONE of the 8 embedded chunks!
            for emb_rec in cap1.records:
                hits = cold_milvus.smoke_search_hnsw(
                    locator=resolved_locator,
                    tenant_id=str(tenant_a),
                    query_vector=emb_rec.vector.values,
                    limit=3,
                    ef_search=64,
                    consistency_level="Strong",
                )
                assert len(hits) >= 1 and hits[0].chunk_id == str(emb_rec.chunk_id)

            _record_capture(
                "test_1_e2e_activation_and_citations",
                {
                    "active_generation_id": str(
                        active_meta.contract.corpus_generation_id
                    ),
                    "activation_epoch": active_meta.contract.activation_epoch,
                    "batches_executed": cap1.batches_executed,
                    "citations_verified_count": len(citations_verified),
                    "crash_after_commit_restart_replayed": True,
                    "duplicate_job_replayed": True,
                    "max_repeat_abs_diff": max_repeat_diff,
                    "milvus_locator": mi_res.index_manifest.locator,
                    "milvus_server_collection_id": mi_res.index_manifest.server_collection_id,
                    "min_repeat_cosine": min_repeat_cos,
                    "pg_db_name": pg["db_name"],
                    "pg_role_name": pg["role_name"],
                    "src04_real_bge_m3_chunks": len(src04_doc.chunks),
                    "verified_chunk_count": mi_res.verified_chunk_count,
                },
            )
    finally:
        for entry in ownership_ledger.entries:
            if entry.event_type == "COLLECTION_CREATED":
                loc_e = str(entry.record.get("locator", ""))
                sid_e = str(entry.record.get("server_collection_id", ""))
                if loc_e and sid_e and (loc_e, sid_e) not in owned_targets:
                    owned_targets.append((loc_e, sid_e))
        for loc, sid in owned_targets:
            if milvus_adapter.has_collection(loc):
                milvus_adapter.drop_collection_exact(
                    locator=loc, server_collection_id=sid
                )
        milvus_adapter.close()
        cold_milvus.close()

    for fpath, orig_sha in disk_hashes.items():
        assert _sha256_file(fpath) == orig_sha
    assert _sha256_file(SEED_MANIFEST_PATH) == FROZEN_SEED_SHA256
    assert _sha256_file(ORACLES_PATH) == FROZEN_ORACLES_SHA256
    assert (
        _snapshot_milvus_inventory(
            env["milvus_uri"], env["milvus_token"], env["milvus_db"]
        )
        == milvus_before
    )


# ============================================================================
# 2. INDEPENDENT VISIBILITY, CRASH BEFORE ACTIVATION, FAILED BATCHES,
#    WRONG MODEL/DIM, OVERSIZED SUBWORD BUDGET & DELAYED WORKER FENCING
# ============================================================================


@pytest.mark.asyncio
async def test_i1_independent_session_visibility_crash_before_activation_and_delayed_worker_fencing(
    tmp_path: Path,
    live_bge_m3_session: dict[str, Any],
) -> None:
    """Exit Gates 2 & 3: Crash, failed batch, wrong model/dim, and delayed worker preserve prior ACTIVE corpus."""
    seed = live_bge_m3_session["seed"]
    oracles = live_bge_m3_session["oracles"]
    profile = live_bge_m3_session["profile"]
    env = live_bge_m3_session["env"]
    verified_bundle = live_bge_m3_session["verified_bundle"]
    onnx_runtime = live_bge_m3_session["onnx_runtime"]
    real_tokenizer = live_bge_m3_session["real_tokenizer"]
    art_sha = live_bge_m3_session["artifact_sha"]
    pre_snap = live_bge_m3_session["pre_load_snapshot"]

    tenant_a = UUID(profile["disposable_identities"]["primary_tenant_id"])
    tenant_b = UUID(profile["disposable_identities"]["secondary_tenant_id"])
    deploy_id = UUID(profile["disposable_identities"]["deployment_id"])
    cluster_id = UUID(profile["disposable_identities"]["cluster_id"])
    cutoff = _parse_utc(seed["availability_cutoff_utc"])

    milvus_before = _snapshot_milvus_inventory(
        env["milvus_uri"], env["milvus_token"], env["milvus_db"]
    )
    ledger1, _ = _materialize_and_chunk_cohort(
        tmp_path / "c1",
        seed=seed,
        oracles=oracles,
        fixture_ids=("KB65-SRC-01", "KB65-SRC-02", "KB65-SRC-03"),
        tenant_id=tenant_a,
        tokenizer=real_tokenizer,
    )
    cap1 = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified_bundle,
        runtime=onnx_runtime,
        resource_probe=_PreLoadedSessionResourceProbe(pre_snap),
    ).embed_chunk_ledger(ledger1, tokenizer=real_tokenizer)
    rows1 = staged_rows_from_embedding_capture(cap1)

    # Adversarial over-512-subword budget check: whitespace-chunked KB65-SRC-04 (1661 BGE-M3 subwords) rejects fail-closed!
    ledger_over512, _ = _materialize_and_chunk_cohort(
        tmp_path / "c_over512",
        seed=seed,
        oracles=oracles,
        fixture_ids=("KB65-SRC-04",),
        tenant_id=tenant_a,
        tokenizer=DeterministicWhitespaceReferenceTokenizer(),
    )
    with pytest.raises(EmbeddingAdapterError) as exc_512:
        PinnedBgeM3EmbeddingAdapter(
            verified_bundle=verified_bundle,
            runtime=onnx_runtime,
            resource_probe=_PreLoadedSessionResourceProbe(pre_snap),
        ).embed_chunk_ledger(ledger_over512, tokenizer=real_tokenizer)
    assert (
        exc_512.value.record.rejection_code
        == EmbeddingRejectionCode.BATCH_BUDGET_EXCEEDED
    )
    assert exc_512.value.record.detail_code == "SEQUENCE_EXCEEDS_512_TOKENS"

    binding = MilvusDeploymentBinding(
        deployment_id=deploy_id,
        cluster_id=cluster_id,
        run_id=uuid4(),
        registry_key_id="kb65-i1-r1-neg-v1",
    )
    milvus_adapter = LazyPymilvusVectorStoreAdapter(
        uri=env["milvus_uri"],
        auth_token=env["milvus_token"],
        binding=binding,
        db_name=env["milvus_db"],
    )
    owned_targets: list[tuple[str, str]] = []
    ownership_ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_KEY)
    try:
        async with _disposable_live_pg16(
            admin_dsn=env["pg_admin_dsn"],
            tenant_a=tenant_a,
            tenant_b=tenant_b,
        ) as pg:
            sf = pg["session_factory"]
            journal = DurableDiagnosticJournal()
            issuer = MilvusGenerationVerificationIssuer(
                binding=binding,
                store=milvus_adapter,
                ledger=ownership_ledger,
                proof_factory=GenerationVerificationProof,
            )
            svc = KnowledgeMetadataService(sf, verification_port=issuer)
            coord = Task64ServiceLifecycleCoordinator(
                binding=binding,
                service=svc,
                issuer=issuer,
                store=milvus_adapter,
                ledger=ownership_ledger,
                journal=journal,
            )
            reader_svc = KnowledgeMetadataService(sf)

            rev1, cid1 = await _persist_ledger_to_pg16(
                svc, tenant_id=tenant_a, ledger=ledger1
            )
            disp1, act1 = await coord.stage_and_promote(
                tenant_id=tenant_a,
                stage_request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    claimed_by="w-epoch1",
                    lease_seconds=300,
                    eligible_document_revision_ids=rev1,
                    eligible_chunk_ids=cid1,
                    embedding_artifact_sha256=art_sha,
                    eligibility_cutoff=cutoff,
                    eligibility_evidence_sha256="1" * 64,
                ),
                activate_input_factory=ActivateGenerationInput,
                staged_rows=rows1,
            )
            assert disp1 == "ACTIVATED"
            active_epoch1_id = act1.activated.contract.corpus_generation_id
            mi1 = issuer.get_last_verification_result(
                tenant_id=tenant_a,
                corpus_generation_id=active_epoch1_id,
                attempt_count=act1.activated.attempt_count,
            )
            assert (
                mi1 is not None
                and mi1.index_manifest.locator
                and mi1.index_manifest.server_collection_id
            )
            owned_targets.append(
                (
                    mi1.index_manifest.locator,
                    mi1.index_manifest.server_collection_id,
                )
            )

            # --- A. CRASH BEFORE ACTIVATION + DELAYED WORKER FENCING (1s lease expiry -> reclaim) ---
            st_crash = await svc.stage_generation(
                tenant_id=tenant_a,
                request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    claimed_by="w-crash-1",
                    lease_seconds=1,
                    eligible_document_revision_ids=rev1,
                    eligible_chunk_ids=cid1,
                    embedding_artifact_sha256=art_sha,
                    eligibility_cutoff=cutoff,
                    eligibility_evidence_sha256="2" * 64,
                ),
            )
            assert st_crash.generation.contract.activation_epoch == 2
            stale_token = st_crash.generation.claim_token
            stale_rev = st_crash.generation.state_revision
            assert stale_token is not None

            # Independent session sees ONLY committed Epoch 1 ACTIVE while Epoch 2 is STAGING
            obs = await reader_svc.get_active_generation(tenant_id=tenant_a)
            assert (
                obs is not None
                and obs.contract.corpus_generation_id == active_epoch1_id
            )

            # Sleep past 1s lease -> supervisor reclaims expired generation via Task64ServiceLifecycleCoordinator
            await asyncio.sleep(1.35)
            rec_out = await coord.recover_expired(
                tenant_id=tenant_a,
                request=RecoverGenerationsInput(
                    claimed_by="w-supervisor", lease_seconds=300, max_batch=16
                ),
            )
            assert len(rec_out.entries) == 1
            assert rec_out.entries[0].op == GenerationTransitionOp.RECLAIM_STAGING
            assert rec_out.entries[0].generation.attempt_count == 2

            # Delayed stale worker 1 attempts activation using old token -> CLAIM_LOST!
            with pytest.raises(KnowledgeClaimLostError):
                await svc.activate_generation(
                    tenant_id=tenant_a,
                    request=ActivateGenerationInput(
                        corpus_generation_id=st_crash.generation.contract.corpus_generation_id,
                        expected_claim_token=stale_token,
                        expected_state_revision=stale_rev,
                    ),
                )

            # --- B. FAILED BATCH (missing row -> Milvus quarantine) & WRONG MODEL/DIM REJECTION ---
            st_bad = await svc.stage_generation(
                tenant_id=tenant_a,
                request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    claimed_by="w-bad-batch",
                    lease_seconds=300,
                    eligible_document_revision_ids=rev1,
                    eligible_chunk_ids=cid1,
                    embedding_artifact_sha256=art_sha,
                    eligibility_cutoff=cutoff,
                    eligibility_evidence_sha256="3" * 64,
                ),
            )
            assert st_bad.generation.claim_token is not None
            issuer.register_prepared_rows(
                tenant_id=tenant_a,
                corpus_generation_id=st_bad.generation.contract.corpus_generation_id,
                attempt_count=st_bad.generation.attempt_count,
                staged_rows=rows1[:-1],  # Missing 1 of 3 rows fails closed!
            )
            with pytest.raises(KnowledgeLifecycleError) as exc_bad_batch:
                await svc.verify_and_record_generation(
                    tenant_id=tenant_a,
                    corpus_generation_id=st_bad.generation.contract.corpus_generation_id,
                    expected_claim_token=st_bad.generation.claim_token,
                    expected_state_revision=st_bad.generation.state_revision,
                )
            assert (
                exc_bad_batch.value.code == KnowledgeFailureCode.UNVERIFIED_GENERATION
            )

            # Wrong dimension vector (1023 instead of 1024) rejected fail-closed!
            stager = IsolatedMilvusGenerationStager(
                binding=binding, store=milvus_adapter, ledger=ownership_ledger
            )
            bad_dim_row = replace(rows1[0], vector_values=rows1[0].vector_values[:-1])
            with pytest.raises(MilvusStagingError) as exc_dim:
                stager.stage_and_verify_generation(
                    tenant_id=tenant_a,
                    corpus_generation_id=st_bad.generation.contract.corpus_generation_id,
                    activation_epoch=st_bad.generation.contract.activation_epoch,
                    attempt_count=1,
                    claim_token=st_bad.generation.claim_token,
                    manifest_fingerprint=st_bad.generation.contract.corpus_manifest_fingerprint,
                    embedding_artifact_sha256=art_sha,
                    eligible_chunk_ids=cid1,
                    staged_rows=(bad_dim_row, *rows1[1:]),
                    claimed_at=st_bad.generation.claimed_at or DETERMINISTIC_LIVE_CLOCK,
                    claim_expires_at=st_bad.generation.claim_expires_at
                    or (DETERMINISTIC_LIVE_CLOCK + timedelta(seconds=300)),
                    verified_at=st_bad.generation.claimed_at
                    or DETERMINISTIC_LIVE_CLOCK,
                    db_now=st_bad.generation.claimed_at or DETERMINISTIC_LIVE_CLOCK,
                )
            assert (
                exc_dim.value.record.rejection_code
                == MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH
            )

            # Wrong model/artifact pin in receipt rejected by PG16 record_verification_proof
            forged_receipt = _canonical_json(
                {
                    "schema_version": "phase6-kb-verification-receipt/1.0",
                    "tenant_id": str(tenant_a),
                    "corpus_generation_id": str(
                        st_bad.generation.contract.corpus_generation_id
                    ),
                    "activation_epoch": st_bad.generation.contract.activation_epoch,
                    "claim_token": str(st_bad.generation.claim_token),
                    "attempt_count": 1,
                    "manifest_fingerprint": st_bad.generation.contract.corpus_manifest_fingerprint,
                    "knowledge_policy_fingerprint": st_bad.generation.knowledge_policy_fingerprint,
                    "embedding_model_id": "wrong/model-id",
                    "embedding_revision": PINNED_BGE_M3_REVISION,
                    "embedding_artifact_sha256": art_sha,
                    "embedding_dimension": PINNED_BGE_M3_DIMENSION,
                    "index_config_fingerprint": st_bad.generation.contract.index_config_fingerprint,
                    "verified_chunk_count": len(cid1),
                    "verified_chunk_ids_sha256": mi1.verified_chunk_ids_sha256,
                    "verified_at_utc": (
                        st_bad.generation.claimed_at or DETERMINISTIC_LIVE_CLOCK
                    )
                    .astimezone(timezone.utc)
                    .isoformat()
                    .replace("+00:00", "Z"),
                    "verification_evidence_sha256": "e" * 64,
                }
            )
            with pytest.raises(KnowledgeLifecycleError):
                await svc.record_verification_proof(
                    tenant_id=tenant_a,
                    request=VerifyGenerationInput(
                        corpus_generation_id=st_bad.generation.contract.corpus_generation_id,
                        expected_claim_token=st_bad.generation.claim_token,
                        expected_state_revision=st_bad.generation.state_revision,
                        proof=GenerationVerificationProof(
                            receipt_bytes=forged_receipt,
                            receipt_sha256=hashlib.sha256(forged_receipt).hexdigest(),
                            verified_at=st_bad.generation.claimed_at
                            or DETERMINISTIC_LIVE_CLOCK,
                            verified_chunk_count=len(cid1),
                        ),
                    ),
                )

            obs_after = await reader_svc.get_active_generation(tenant_id=tenant_a)
            assert (
                obs_after is not None
                and obs_after.contract.corpus_generation_id == active_epoch1_id
            )
            _record_capture(
                "test_2_crash_failed_batch_wrong_model_and_delayed_worker",
                {
                    "prior_active_preserved_id": str(active_epoch1_id),
                    "reclaimed_attempt_count": rec_out.entries[
                        0
                    ].generation.attempt_count,
                    "src04_whitespace_over512_rejected_code": exc_512.value.record.detail_code,
                    "stale_worker_claim_lost": True,
                    "wrong_dim_rejected": True,
                    "wrong_model_pin_rejected": True,
                },
            )
    finally:
        for entry in ownership_ledger.entries:
            if entry.event_type == "COLLECTION_CREATED":
                loc_e = str(entry.record.get("locator", ""))
                sid_e = str(entry.record.get("server_collection_id", ""))
                if loc_e and sid_e and (loc_e, sid_e) not in owned_targets:
                    owned_targets.append((loc_e, sid_e))
        for loc, sid in owned_targets:
            if milvus_adapter.has_collection(loc):
                milvus_adapter.drop_collection_exact(
                    locator=loc, server_collection_id=sid
                )
        milvus_adapter.close()

    assert (
        _snapshot_milvus_inventory(
            env["milvus_uri"], env["milvus_token"], env["milvus_db"]
        )
        == milvus_before
    )


# ============================================================================
# 3. CONCURRENT WORKERS, STALE LOWER-EPOCH REJECTION, REPLACEMENT,
#    SOFT-DELETE REVOCATION, REINDEX & LIVE BOUNDED ORPHAN RECONCILER
# ============================================================================


@pytest.mark.asyncio
async def test_i1_concurrent_workers_replacement_soft_delete_reindex_and_bounded_orphan_cleanup(
    tmp_path: Path,
    live_bge_m3_session: dict[str, Any],
) -> None:
    """Exit Gates 1-4: Concurrent workers, stale lower-epoch rejection, replacement, soft-delete, reindex & live BoundedOrphanReconciler."""
    seed = live_bge_m3_session["seed"]
    oracles = live_bge_m3_session["oracles"]
    profile = live_bge_m3_session["profile"]
    env = live_bge_m3_session["env"]
    verified_bundle = live_bge_m3_session["verified_bundle"]
    onnx_runtime = live_bge_m3_session["onnx_runtime"]
    real_tokenizer = live_bge_m3_session["real_tokenizer"]
    art_sha = live_bge_m3_session["artifact_sha"]
    pre_snap = live_bge_m3_session["pre_load_snapshot"]

    tenant_a = UUID(profile["disposable_identities"]["primary_tenant_id"])
    tenant_b = UUID(profile["disposable_identities"]["secondary_tenant_id"])
    deploy_id = UUID(profile["disposable_identities"]["deployment_id"])
    cluster_id = UUID(profile["disposable_identities"]["cluster_id"])
    cutoff = _parse_utc(seed["availability_cutoff_utc"])

    milvus_before = _snapshot_milvus_inventory(
        env["milvus_uri"], env["milvus_token"], env["milvus_db"]
    )
    # Cohort A (5 sources, 8 chunks): SRC-01..05
    ledger_a, hashes_a = _materialize_and_chunk_cohort(
        tmp_path / "coh_a",
        seed=seed,
        oracles=oracles,
        fixture_ids=(
            "KB65-SRC-01",
            "KB65-SRC-02",
            "KB65-SRC-03",
            "KB65-SRC-04",
            "KB65-SRC-05",
        ),
        tenant_id=tenant_a,
        tokenizer=real_tokenizer,
    )
    rows_a = staged_rows_from_embedding_capture(
        PinnedBgeM3EmbeddingAdapter(
            verified_bundle=verified_bundle,
            runtime=onnx_runtime,
            resource_probe=_PreLoadedSessionResourceProbe(pre_snap),
        ).embed_chunk_ledger(ledger_a, tokenizer=real_tokenizer)
    )
    # Cohort B (replacement: SRC-02 -> SRC-02-R2, keeping SRC-04 + SRC-05, 8 chunks)
    ledger_b, hashes_b = _materialize_and_chunk_cohort(
        tmp_path / "coh_b",
        seed=seed,
        oracles=oracles,
        fixture_ids=(
            "KB65-SRC-01",
            "KB65-SRC-02-R2",
            "KB65-SRC-03",
            "KB65-SRC-04",
            "KB65-SRC-05",
        ),
        tenant_id=tenant_a,
        tokenizer=real_tokenizer,
    )
    rows_b = staged_rows_from_embedding_capture(
        PinnedBgeM3EmbeddingAdapter(
            verified_bundle=verified_bundle,
            runtime=onnx_runtime,
            resource_probe=_PreLoadedSessionResourceProbe(pre_snap),
        ).embed_chunk_ledger(ledger_b, tokenizer=real_tokenizer)
    )
    # Cohort C (post soft-delete reindex excluding SRC-05 -> 4 sources, 7 chunks)
    ledger_c, hashes_c = _materialize_and_chunk_cohort(
        tmp_path / "coh_c",
        seed=seed,
        oracles=oracles,
        fixture_ids=("KB65-SRC-01", "KB65-SRC-02-R2", "KB65-SRC-03", "KB65-SRC-04"),
        tenant_id=tenant_a,
        tokenizer=real_tokenizer,
    )
    rows_c = staged_rows_from_embedding_capture(
        PinnedBgeM3EmbeddingAdapter(
            verified_bundle=verified_bundle,
            runtime=onnx_runtime,
            resource_probe=_PreLoadedSessionResourceProbe(pre_snap),
        ).embed_chunk_ledger(ledger_c, tokenizer=real_tokenizer)
    )

    binding = MilvusDeploymentBinding(
        deployment_id=deploy_id,
        cluster_id=cluster_id,
        run_id=uuid4(),
        registry_key_id="kb65-i1-r1-lifecycle-v1",
    )
    milvus_adapter = LazyPymilvusVectorStoreAdapter(
        uri=env["milvus_uri"],
        auth_token=env["milvus_token"],
        binding=binding,
        db_name=env["milvus_db"],
    )
    foreign_sentinel = f"foreign_sentinel_{secrets.token_hex(6)}"
    owned_targets: list[tuple[str, str]] = []
    ownership_ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_KEY)
    try:
        _create_foreign_sentinel_collection(
            uri=env["milvus_uri"],
            token=env["milvus_token"],
            db_name=env["milvus_db"],
            name=foreign_sentinel,
        )
        async with _disposable_live_pg16(
            admin_dsn=env["pg_admin_dsn"],
            tenant_a=tenant_a,
            tenant_b=tenant_b,
        ) as pg:
            sf = pg["session_factory"]
            journal = DurableDiagnosticJournal()
            issuer = MilvusGenerationVerificationIssuer(
                binding=binding,
                store=milvus_adapter,
                ledger=ownership_ledger,
                proof_factory=GenerationVerificationProof,
            )
            svc = KnowledgeMetadataService(sf, verification_port=issuer)
            coord = Task64ServiceLifecycleCoordinator(
                binding=binding,
                service=svc,
                issuer=issuer,
                store=milvus_adapter,
                ledger=ownership_ledger,
                journal=journal,
            )

            rev_a, cid_a = await _persist_ledger_to_pg16(
                svc, tenant_id=tenant_a, ledger=ledger_a
            )
            rev_b, cid_b = await _persist_ledger_to_pg16(
                svc, tenant_id=tenant_a, ledger=ledger_b
            )
            rev_c, cid_c = await _persist_ledger_to_pg16(
                svc, tenant_id=tenant_a, ledger=ledger_c
            )

            # 1. CONCURRENT WORKERS RACE (Barrier(2)) + STALE LOWER-EPOCH ACTIVATION REJECTION!
            barrier = asyncio.Barrier(2)

            async def _worker_stage_and_verify(
                worker_name: str,
                revs: tuple[UUID, ...],
                cids: tuple[UUID, ...],
                rows: tuple[Any, ...],
            ) -> tuple[PersistedCorpusGenerationMetadata, Any]:
                await barrier.wait()
                st = await svc.stage_generation(
                    tenant_id=tenant_a,
                    request=StageGenerationInput(
                        ingestion_job_id=uuid4(),
                        claimed_by=worker_name,
                        lease_seconds=300,
                        eligible_document_revision_ids=revs,
                        eligible_chunk_ids=cids,
                        embedding_artifact_sha256=art_sha,
                        eligibility_cutoff=cutoff,
                        eligibility_evidence_sha256=hashlib.sha256(
                            worker_name.encode()
                        ).hexdigest(),
                    ),
                )
                assert st.generation.claim_token is not None
                issuer.register_prepared_rows(
                    tenant_id=tenant_a,
                    corpus_generation_id=st.generation.contract.corpus_generation_id,
                    attempt_count=st.generation.attempt_count,
                    staged_rows=rows,
                )
                ver = await svc.verify_and_record_generation(
                    tenant_id=tenant_a,
                    corpus_generation_id=st.generation.contract.corpus_generation_id,
                    expected_claim_token=st.generation.claim_token,
                    expected_state_revision=st.generation.state_revision,
                )
                mi_res = issuer.get_last_verification_result(
                    tenant_id=tenant_a,
                    corpus_generation_id=ver.generation.contract.corpus_generation_id,
                    attempt_count=ver.generation.attempt_count,
                )
                assert mi_res is not None
                return ver.generation, mi_res

            (g_w1, mi_w1), (g_w2, mi_w2) = await asyncio.gather(
                _worker_stage_and_verify("w-conc-1", rev_a, cid_a, rows_a),
                _worker_stage_and_verify("w-conc-2", rev_b, cid_b, rows_b),
            )
            owned_targets.append(
                (
                    mi_w1.index_manifest.locator,
                    mi_w1.index_manifest.server_collection_id,
                )
            )
            owned_targets.append(
                (
                    mi_w2.index_manifest.locator,
                    mi_w2.index_manifest.server_collection_id,
                )
            )
            assert {
                g_w1.contract.activation_epoch,
                g_w2.contract.activation_epoch,
            } == {1, 2}

            low_g, high_g = (
                (g_w1, g_w2)
                if g_w1.contract.activation_epoch < g_w2.contract.activation_epoch
                else (g_w2, g_w1)
            )
            low_mi, high_mi = (
                (mi_w1, mi_w2)
                if g_w1.contract.activation_epoch < g_w2.contract.activation_epoch
                else (mi_w2, mi_w1)
            )
            assert low_g.claim_token is not None and high_g.claim_token is not None

            # Activate HIGHER Epoch 2 FIRST -> becomes ACTIVE!
            act_high = await svc.activate_generation(
                tenant_id=tenant_a,
                request=ActivateGenerationInput(
                    corpus_generation_id=high_g.contract.corpus_generation_id,
                    expected_claim_token=high_g.claim_token,
                    expected_state_revision=high_g.state_revision,
                ),
            )
            assert act_high.activated.contract.state == CorpusGenerationState.ACTIVE
            assert act_high.activated.contract.activation_epoch == 2
            milvus_adapter.mark_reader_visible_after_active_seal(
                locator=high_mi.index_manifest.locator,
                server_collection_id=high_mi.index_manifest.server_collection_id,
            )

            # Delayed/stale LOWER Epoch 1 tries to activate AFTER Epoch 2 is ACTIVE -> MUST REJECT (STALE_GENERATION)!
            with pytest.raises(KnowledgeLifecycleError) as exc_stale_ep:
                await svc.activate_generation(
                    tenant_id=tenant_a,
                    request=ActivateGenerationInput(
                        corpus_generation_id=low_g.contract.corpus_generation_id,
                        expected_claim_token=low_g.claim_token,
                        expected_state_revision=low_g.state_revision,
                    ),
                )
            assert exc_stale_ep.value.code == KnowledgeFailureCode.STALE_GENERATION
            # Epoch 2 remains ACTIVE!
            cur_act = await svc.get_active_generation(tenant_id=tenant_a)
            assert (
                cur_act is not None
                and cur_act.contract.corpus_generation_id
                == high_g.contract.corpus_generation_id
            )
            # Mark stale Epoch 1 FAILED via Task64ServiceLifecycleCoordinator.fail_generation
            await coord.fail_generation(
                tenant_id=tenant_a,
                request=FailGenerationInput(
                    corpus_generation_id=low_g.contract.corpus_generation_id,
                    expected_claim_token=low_g.claim_token,
                    expected_state_revision=low_g.state_revision,
                    failure_code=GenerationFailureReason.CANCELLED,
                ),
            )

            # 2. SOFT-DELETE REVOCATION -> IMMEDIATE CITATION REJECTION BEFORE ANY REBUILD!
            src05_unit = next(
                cd.admitted_unit
                for cd in ledger_a.chunked_documents
                if cd.admitted_unit.source_contract.canonical_source_key
                == "opnote:2025-q4-cold-cache-warmup-notes"
            )
            src05_chunk = next(
                cd.chunks[0].chunk_contract
                for cd in ledger_a.chunked_documents
                if cd.admitted_unit.source_contract.canonical_source_key
                == "opnote:2025-q4-cold-cache-warmup-notes"
            )
            await coord.soft_delete_source(
                tenant_id=tenant_a,
                source_id=src05_unit.source_contract.source_id,
            )
            with pytest.raises(KnowledgeSourceDeletedError):
                await coord.authorize_and_reconstruct_citation(
                    tenant_id=tenant_a,
                    chunk_id=src05_chunk.chunk_id,
                    excerpt=src05_chunk.chunk_text[:40].strip(),
                    as_of=DETERMINISTIC_LIVE_CLOCK,
                )

            with pytest.raises(KnowledgeSourceDeletedError):
                await svc.stage_generation(
                    tenant_id=tenant_a,
                    request=StageGenerationInput(
                        ingestion_job_id=uuid4(),
                        claimed_by="w-deleted-src",
                        lease_seconds=300,
                        eligible_document_revision_ids=rev_b,
                        eligible_chunk_ids=cid_b,
                        embedding_artifact_sha256=art_sha,
                        eligibility_cutoff=cutoff,
                        eligibility_evidence_sha256="4" * 64,
                    ),
                )

            # 3. REINDEX INTO EPOCH 3 (7 chunks, replacement SRC-02-R2, excluding SRC-05) -> SUPERSEDES EPOCH 2!
            disp_c, act_c = await coord.stage_and_promote(
                tenant_id=tenant_a,
                stage_request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    claimed_by="w-reindex-epoch3",
                    lease_seconds=300,
                    eligible_document_revision_ids=rev_c,
                    eligible_chunk_ids=cid_c,
                    embedding_artifact_sha256=art_sha,
                    eligibility_cutoff=cutoff,
                    eligibility_evidence_sha256="5" * 64,
                ),
                activate_input_factory=ActivateGenerationInput,
                staged_rows=rows_c,
            )
            assert disp_c == "ACTIVATED"
            assert act_c.activated.contract.state == CorpusGenerationState.ACTIVE
            assert act_c.activated.contract.activation_epoch == 3
            assert act_c.activated.contract.eligible_chunk_count == 7
            assert (
                act_c.superseded_generation_id
                == act_high.activated.contract.corpus_generation_id
            )
            mi_c = issuer.get_last_verification_result(
                tenant_id=tenant_a,
                corpus_generation_id=act_c.activated.contract.corpus_generation_id,
                attempt_count=act_c.activated.attempt_count,
            )
            assert (
                mi_c is not None
                and mi_c.index_manifest.locator
                and mi_c.index_manifest.server_collection_id
            )
            owned_targets.append(
                (
                    mi_c.index_manifest.locator,
                    mi_c.index_manifest.server_collection_id,
                )
            )

            # Verify Epoch 3 resolves clean citation for replacement revision SRC-02-R2 via Task64ServiceLifecycleCoordinator
            src02_r2_chk = next(
                cd.chunks[0].chunk_contract
                for cd in ledger_c.chunked_documents
                if cd.admitted_unit.document_revision_contract.source_revision
                == "rev-2025-12-30-r2"
            )
            cit_r2, _cap_r2 = await coord.authorize_and_reconstruct_citation(
                tenant_id=tenant_a,
                chunk_id=src02_r2_chk.chunk_id,
                excerpt="verify statement timeout thresholds",
                as_of=DETERMINISTIC_LIVE_CLOCK,
            )
            assert cit_r2.source_revision == "rev-2025-12-30-r2"

            # 4. LIVE BOUNDED ORPHAN RECONCILER AGAINST REAL PG16 + REAL MILVUS 2.4.5!
            #    Stage & verify Epoch 4 with 20s lease (plenty of margin for live HNSW build + 2x Strong readback),
            #    then wait past claim_expires_at WITHOUT reclaiming -> expired lease alone MUST NOT authorize drop!
            st_inflight = await svc.stage_generation(
                tenant_id=tenant_a,
                request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    claimed_by="w-inflight-epoch4",
                    lease_seconds=20,
                    eligible_document_revision_ids=rev_c,
                    eligible_chunk_ids=cid_c,
                    embedding_artifact_sha256=art_sha,
                    eligibility_cutoff=cutoff,
                    eligibility_evidence_sha256="6" * 64,
                ),
            )
            assert st_inflight.generation.claim_token is not None
            issuer.register_prepared_rows(
                tenant_id=tenant_a,
                corpus_generation_id=st_inflight.generation.contract.corpus_generation_id,
                attempt_count=st_inflight.generation.attempt_count,
                staged_rows=rows_c,
            )
            ver_inflight = await svc.verify_and_record_generation(
                tenant_id=tenant_a,
                corpus_generation_id=st_inflight.generation.contract.corpus_generation_id,
                expected_claim_token=st_inflight.generation.claim_token,
                expected_state_revision=st_inflight.generation.state_revision,
            )
            mi_inflight = issuer.get_last_verification_result(
                tenant_id=tenant_a,
                corpus_generation_id=ver_inflight.generation.contract.corpus_generation_id,
                attempt_count=ver_inflight.generation.attempt_count,
            )
            assert (
                mi_inflight is not None
                and mi_inflight.index_manifest.locator
                and mi_inflight.index_manifest.server_collection_id
            )
            owned_targets.append(
                (
                    mi_inflight.index_manifest.locator,
                    mi_inflight.index_manifest.server_collection_id,
                )
            )
            # Wait past Epoch 4 claim_expires_at WITHOUT reclaiming -> expired lease alone MUST NOT authorize drop!
            assert ver_inflight.generation.claim_expires_at is not None
            rem_lease_s = (
                ver_inflight.generation.claim_expires_at - datetime.now(timezone.utc)
            ).total_seconds()
            await asyncio.sleep(max(0.5, rem_lease_s + 0.6))

            loop = asyncio.get_running_loop()
            pg_reconcile_adapter = _LivePg16ReconcilerPersistenceAdapter(
                svc=svc, loop=loop
            )
            reconciler = BoundedOrphanReconciler(
                binding=binding,
                persistence=pg_reconcile_adapter,  # type: ignore[arg-type]
                vector_store=milvus_adapter,
                ownership_ledger=ownership_ledger,
                diagnostic_journal=journal,
            )

            def _cand_from(
                gen_meta: PersistedCorpusGenerationMetadata, mi: Any
            ) -> OrphanCleanupCandidate:
                t = MilvusGenerationTargetTuple(
                    deployment_id=binding.deployment_id,
                    cluster_id=binding.cluster_id,
                    tenant_id=tenant_a,
                    corpus_generation_id=gen_meta.contract.corpus_generation_id,
                    activation_epoch=gen_meta.contract.activation_epoch,
                    attempt_count=gen_meta.attempt_count,
                )
                return OrphanCleanupCandidate(
                    tenant_id=tenant_a,
                    corpus_generation_id=gen_meta.contract.corpus_generation_id,
                    activation_epoch=gen_meta.contract.activation_epoch,
                    attempt_count=gen_meta.attempt_count,
                    locator=derive_milvus_target_locator(t),
                    expected_server_collection_id=mi.index_manifest.server_collection_id,
                    expected_owner_sha256=compute_milvus_owner_sha256(
                        target=t,
                        run_id=binding.run_id,
                        manifest_fingerprint=gen_meta.contract.corpus_manifest_fingerprint,
                        embedding_artifact_sha256=gen_meta.contract.embedding_artifact_sha256,
                        index_config_fingerprint=gen_meta.contract.index_config_fingerprint,
                    ),
                    ingestion_job_id=gen_meta.ingestion_job_id,
                )

            cand_failed_ep1 = _cand_from(low_g, low_mi)
            cand_superseded_ep2 = _cand_from(act_high.activated, high_mi)
            cand_active_ep3 = _cand_from(act_c.activated, mi_c)
            cand_inflight_ep4 = _cand_from(ver_inflight.generation, mi_inflight)
            cand_foreign = OrphanCleanupCandidate(
                tenant_id=tenant_b,
                corpus_generation_id=uuid4(),
                activation_epoch=1,
                attempt_count=1,
                locator=foreign_sentinel,
                expected_server_collection_id="999999999999999999",
                expected_owner_sha256="f" * 64,
            )

            # Hold reader pin on Superseded Epoch 2 during Pass 1 -> MUST defer!
            milvus_adapter.acquire_reader_pin(cand_superseded_ep2.locator)
            rep_pass1 = await asyncio.to_thread(
                reconciler.reconcile_orphans,
                [
                    cand_active_ep3,
                    cand_inflight_ep4,
                    cand_foreign,
                    cand_superseded_ep2,
                    cand_failed_ep1,
                ],
                hmac_key=HMAC_KEY,
            )
            disps1 = {r.locator: r.disposition for r in rep_pass1.results}
            assert (
                disps1[cand_active_ep3.locator]
                == OrphanCleanupDisposition.BLOCKED_ACTIVE_TARGET
            )
            assert (
                disps1[cand_inflight_ep4.locator]
                == OrphanCleanupDisposition.BLOCKED_CURRENT_IN_FLIGHT_ATTEMPT
            )
            assert (
                disps1[foreign_sentinel]
                == OrphanCleanupDisposition.SKIPPED_UNOWNED_OR_FOREIGN
            )
            assert (
                disps1[cand_superseded_ep2.locator]
                == OrphanCleanupDisposition.DEFERRED_READER_PIN_ACTIVE
            )
            # Failed Epoch 1 (terminal & unpinned) dropped & tombstoned!
            assert (
                disps1[cand_failed_ep1.locator]
                == OrphanCleanupDisposition.DROPPED_AND_TOMBSTONED
            )
            assert rep_pass1.dropped_count == 1
            assert not milvus_adapter.has_collection(cand_failed_ep1.locator)
            assert milvus_adapter.has_collection(cand_superseded_ep2.locator)
            assert milvus_adapter.has_collection(cand_active_ep3.locator)
            assert milvus_adapter.has_collection(cand_inflight_ep4.locator)

            # Release reader pin on Superseded Epoch 2 -> Pass 2 drops & tombstones Epoch 2 cleanly!
            milvus_adapter.release_reader_pin(cand_superseded_ep2.locator)
            rep_pass2 = await asyncio.to_thread(
                reconciler.reconcile_orphans,
                [cand_superseded_ep2, cand_failed_ep1],
                hmac_key=HMAC_KEY,
            )
            disps2 = {r.locator: r.disposition for r in rep_pass2.results}
            assert (
                disps2[cand_superseded_ep2.locator]
                == OrphanCleanupDisposition.DROPPED_AND_TOMBSTONED
            )
            assert (
                disps2[cand_failed_ep1.locator]
                == OrphanCleanupDisposition.NOOP_ALREADY_ABSENT
            )
            assert not milvus_adapter.has_collection(cand_superseded_ep2.locator)
            tombstones = [
                e
                for e in ownership_ledger.entries
                if e.event_type == "DESTROYED_TOMBSTONE"
            ]
            assert len(tombstones) == 2

            cur_milvus = _snapshot_milvus_inventory(
                env["milvus_uri"], env["milvus_token"], env["milvus_db"]
            )
            assert foreign_sentinel in cur_milvus
            assert cand_active_ep3.locator in cur_milvus
            assert cand_inflight_ep4.locator in cur_milvus
            assert cand_failed_ep1.locator not in cur_milvus
            assert cand_superseded_ep2.locator not in cur_milvus

            _record_capture(
                "test_3_concurrent_replacement_soft_delete_reindex_cleanup",
                {
                    "concurrent_epochs_allocated": [1, 2],
                    "epoch2_superseded_by_epoch3": True,
                    "epoch3_active_id": str(
                        act_c.activated.contract.corpus_generation_id
                    ),
                    "epoch3_chunk_count": act_c.activated.contract.eligible_chunk_count,
                    "foreign_sentinel_preserved_during_cleanup": True,
                    "reconciler_active_blocked": True,
                    "reconciler_foreign_skipped": True,
                    "reconciler_inflight_expired_blocked": True,
                    "reconciler_reader_pin_deferred_then_dropped": True,
                    "reconciler_tombstones_logged": len(tombstones),
                    "soft_deleted_source_immediately_revoked": True,
                    "stale_lower_epoch_activation_rejected": True,
                },
            )
    finally:
        for entry in ownership_ledger.entries:
            if entry.event_type == "COLLECTION_CREATED":
                loc_e = str(entry.record.get("locator", ""))
                sid_e = str(entry.record.get("server_collection_id", ""))
                if loc_e and sid_e and (loc_e, sid_e) not in owned_targets:
                    owned_targets.append((loc_e, sid_e))
        for loc, sid in owned_targets:
            if milvus_adapter.has_collection(loc):
                milvus_adapter.drop_collection_exact(
                    locator=loc, server_collection_id=sid
                )
        milvus_adapter.close()
        mid_after_run = _snapshot_milvus_inventory(
            env["milvus_uri"], env["milvus_token"], env["milvus_db"]
        )
        assert foreign_sentinel in mid_after_run
        _drop_foreign_sentinel_collection(
            uri=env["milvus_uri"],
            token=env["milvus_token"],
            db_name=env["milvus_db"],
            name=foreign_sentinel,
        )

    milvus_after = _snapshot_milvus_inventory(
        env["milvus_uri"], env["milvus_token"], env["milvus_db"]
    )
    assert milvus_after == milvus_before
    for hmap in (hashes_a, hashes_b, hashes_c):
        for fpath, orig_sha in hmap.items():
            assert _sha256_file(fpath) == orig_sha
    assert _sha256_file(SEED_MANIFEST_PATH) == FROZEN_SEED_SHA256
    assert _sha256_file(ORACLES_PATH) == FROZEN_ORACLES_SHA256
