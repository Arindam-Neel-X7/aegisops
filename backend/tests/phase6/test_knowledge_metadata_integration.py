"""Task 6.4-I1 — Real PostgreSQL 16.15 integration suite for Phase 6 knowledge metadata.

Exercises all Task 6.4-I1 required real PostgreSQL integration workloads under unique
disposable databases and least-privilege non-superuser NOINHERIT NOBYPASSRLS runtime roles:
1. Forced RLS, column-level grants, direct SQL guard triggers, and cross-tenant isolation
   (F13, F14, F15, F16, F17, F18, F19, F52).
2. Concurrent duplicate ingestion and conflicting revision races with asyncio.Barrier(2)
   (F06, F07, F22, F23).
3. Separate-session committed visibility, writer rollback, incomplete membership, and
   deferred supersession commit trigger rollback (F31, F42, F47).
4. Competing generation activation barrier race, stale-writer fencing, controlled 1-second
   lease expiry/reclaim/exhaustion, retired high-water retention, and empty active corpus
   (F32, F34, F35, F36, F37, F39, F40, F41, F43, F44, F55).
5. Immediate soft-delete revocation and concurrent soft-delete vs activation barrier race
   (F20, F21, F46).
6. Migration upgrade/downgrade/re-upgrade (0005 -> 0006 -> 0005 -> 0006) with populated
   inherited Phase 1/4/5 tables, exact row-hash & publication-byte preservation, and
   verified disposable DB/role cleanup on both success and deliberate failure
   (F01, F02, F03, F48, F49).
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from typing import Any, AsyncIterator
from urllib.parse import quote, unquote, urlsplit, urlunsplit
from uuid import UUID, uuid4

import asyncpg
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.knowledge.config import (
    compute_chunk_policy_fingerprint,
    compute_knowledge_policy_fingerprint,
    compute_redaction_policy_fingerprint,
    normalize_and_screen_source_text,
)
from app.knowledge.contracts import (
    CorpusGenerationState,
    EvidenceAuthorityTier,
    KnowledgeChunkContract,
    KnowledgeDocumentRevisionContract,
    KnowledgeSourceContract,
    KnowledgeSourceType,
)
from app.knowledge.identity import (
    compute_chunk_text_sha256,
    compute_content_sha256,
    derive_chunk_id,
    derive_document_revision_id,
    derive_knowledge_source_id,
)
from app.knowledge.repository import (
    SOURCE_ELIGIBILITY_RECEIPT_SCHEMA,
    KnowledgeClaimLostError,
    KnowledgeFailureCode,
    KnowledgeIdentityConflictError,
    KnowledgeLifecycleError,
    KnowledgeMetadataRepository,
    KnowledgeRuntimeRoleError,
    KnowledgeSourceDeletedError,
    KnowledgeTenantError,
    PersistChunkInput,
    PersistDisposition,
    PersistDocumentRevisionInput,
    PersistSourceInput,
    StageGenerationChunkInput,
    bind_tenant_context,
    verify_caller_transaction_and_runtime_role,
)
from app.knowledge.service import (
    VERIFICATION_RECEIPT_SCHEMA,
    ActivateGenerationInput,
    GenerationTransitionOp,
    GenerationVerificationProof,
    GenerationVerificationRequest,
    KnowledgeMetadataService,
    RecoverGenerationsInput,
    RetireGenerationInput,
    StageGenerationInput,
    compute_verified_chunk_ids_sha256,
)

BACKEND_DIR = Path(__file__).resolve().parents[2]
SYNTHETIC_ARTIFACT_SHA = "a" * 64

KB_TABLES: tuple[str, ...] = (
    "kb_sources",
    "kb_document_revisions",
    "kb_chunks",
    "kb_corpus_generations",
    "kb_generation_chunks",
)

KB_FUNCTIONS: tuple[str, ...] = (
    "guard_kb_chunk_change",
    "guard_kb_document_revision_change",
    "guard_kb_generation_change",
    "guard_kb_generation_chunk_change",
    "guard_kb_source_change",
    "guard_kb_supersession_commit",
)

EXPECTED_KB_UPDATE_COLUMNS: dict[str, set[str]] = {
    "kb_sources": {"is_deleted", "deleted_at", "updated_at"},
    "kb_document_revisions": set(),
    "kb_chunks": set(),
    "kb_corpus_generations": {
        "state",
        "state_revision",
        "attempt_count",
        "claim_token",
        "claimed_by",
        "claimed_at",
        "claim_expires_at",
        "verified_at",
        "verified_chunk_count",
        "verification_receipt_bytes",
        "verification_receipt_sha256",
        "activated_at",
        "failed_at",
        "failure_code",
        "updated_at",
    },
    "kb_generation_chunks": set(),
}


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fmt_utc_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _ident(name: str) -> str:
    assert re.fullmatch(r"[a-z_][a-z0-9_]*", name), f"Unsafe identifier: {name}"
    return f'"{name}"'


def _resolve_admin_dsn() -> str:
    for key in ("M1_POSTGRES_ADMIN_DSN", "S1_POSTGRES_ADMIN_DSN"):
        val = os.environ.get(key)
        if val:
            parsed = urlsplit(val)
            assert parsed.hostname in ("localhost", "127.0.0.1", "::1")
            assert parsed.path == "/postgres"
            return val.replace("postgresql+asyncpg://", "postgresql://")
    env_file = BACKEND_DIR / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("DATABASE_URL="):
                raw = line.split("=", 1)[1].strip().strip('"').strip("'")
                parsed = urlsplit(raw.replace("postgresql+asyncpg://", "postgresql://"))
                assert parsed.hostname in ("localhost", "127.0.0.1", "::1")
                return urlunsplit(
                    ("postgresql", parsed.netloc, "/postgres", parsed.query, "")
                )
    return "postgresql://postgres:postgres@localhost:5432/postgres"


def _make_dsn(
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
    host = parsed.hostname or "localhost"
    return urlunsplit(
        (
            "postgresql+asyncpg" if alembic else "postgresql",
            f"{auth}@{host}:{parsed.port or 5432}",
            f"/{db}",
            parsed.query,
            "",
        )
    )


async def _run_alembic(db_url: str, *args: str) -> None:
    env = os.environ.copy()
    env["DATABASE_URL"] = db_url
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-B", "-m", "alembic", *args],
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


@asynccontextmanager
async def _disposable_pg16_env(
    *, target_revision: str = "head", grant_runtime: bool = True
) -> AsyncIterator[dict[str, Any]]:
    """Provision unique disposable PG16 DB & least-privilege runtime role with guaranteed teardown."""
    base_dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_i1_{suffix}"
    role_name = f"aegisops_i1_rt_{suffix}"
    role_pwd = secrets.token_urlsafe(18)

    maint = await asyncpg.connect(base_dsn, timeout=10)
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

        alembic_url = _make_dsn(base_dsn, db_name, alembic=True)
        await _run_alembic(alembic_url, "upgrade", target_revision)

        admin_dsn = _make_dsn(base_dsn, db_name)
        admin = await asyncpg.connect(admin_dsn, timeout=10)

        tenant_a = UUID("11111111-1111-4111-8111-111111111111")
        tenant_b = UUID("22222222-2222-4222-8222-222222222222")
        plan_id = await admin.fetchval("SELECT id FROM public.plans LIMIT 1")
        assert plan_id is not None
        now = datetime.now(timezone.utc)
        for tid, name, slug in (
            (tenant_a, "I1 Tenant A", f"i1-ta-{suffix}"),
            (tenant_b, "I1 Tenant B", f"i1-tb-{suffix}"),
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

        if grant_runtime:
            await _grant_least_privilege(admin, db_name=db_name, role_name=role_name)

        runtime_dsn = _make_dsn(
            base_dsn, db_name, username=role_name, password=role_pwd
        )
        runtime_async_dsn = _make_dsn(
            base_dsn, db_name, alembic=True, username=role_name, password=role_pwd
        )
        engine = create_async_engine(
            runtime_async_dsn, future=True, pool_size=6, max_overflow=4
        )
        yield {
            "db_name": db_name,
            "role_name": role_name,
            "role_pwd": role_pwd,
            "base_dsn": base_dsn,
            "alembic_url": alembic_url,
            "admin_dsn": admin_dsn,
            "runtime_dsn": runtime_dsn,
            "runtime_async_dsn": runtime_async_dsn,
            "admin": admin,
            "engine": engine,
            "tenant_a": tenant_a,
            "tenant_b": tenant_b,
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
        rem_db = await maint.fetchval(
            "SELECT count(*) FROM pg_database WHERE datname = $1", db_name
        )
        rem_role = await maint.fetchval(
            "SELECT count(*) FROM pg_roles WHERE rolname = $1", role_name
        )
        await maint.close()
        assert rem_db == 0, f"Disposable DB leaked: {db_name}"
        assert rem_role == 0, f"Disposable role leaked: {role_name}"


class _IntegrationVerificationPort:
    """Test-only metadata verification issuer (no live Milvus or vector readiness claim)."""

    def __init__(self, clock_fn: Any) -> None:
        self._clock = clock_fn
        self.calls = 0

    async def verify_generation(
        self, req: GenerationVerificationRequest
    ) -> GenerationVerificationProof:
        self.calls += 1
        now = await self._clock()
        ver_at = max(req.claimed_at, now)
        if ver_at >= req.claim_expires_at:
            ver_at = req.claimed_at
        payload = {
            "schema_version": VERIFICATION_RECEIPT_SCHEMA,
            "tenant_id": str(req.tenant_id),
            "corpus_generation_id": str(req.corpus_generation_id),
            "activation_epoch": req.activation_epoch,
            "claim_token": str(req.claim_token),
            "attempt_count": req.attempt_count,
            "manifest_fingerprint": req.manifest_fingerprint,
            "knowledge_policy_fingerprint": req.knowledge_policy_fingerprint,
            "embedding_model_id": req.embedding_model_id,
            "embedding_revision": req.embedding_revision,
            "embedding_artifact_sha256": req.embedding_artifact_sha256,
            "embedding_dimension": req.embedding_dimension,
            "index_config_fingerprint": req.index_config_fingerprint,
            "verified_chunk_count": req.eligible_chunk_count,
            "verified_chunk_ids_sha256": compute_verified_chunk_ids_sha256(
                req.eligible_chunk_ids
            ),
            "verified_at_utc": _fmt_utc_z(ver_at),
            "verification_evidence_sha256": "c" * 64,
        }
        raw = _canonical_json(payload)
        return GenerationVerificationProof(
            receipt_bytes=raw,
            receipt_sha256=_sha256_hex(raw),
            verified_at=ver_at,
            verified_chunk_count=req.eligible_chunk_count,
        )


def _make_source_receipt(
    *,
    contract: KnowledgeDocumentRevisionContract,
    kp_fp: str,
    reviewed_at: datetime,
    available_at: datetime,
    valid_from: datetime | None = None,
    valid_until: datetime | None = None,
) -> tuple[bytes, str]:
    payload = {
        "schema_version": SOURCE_ELIGIBILITY_RECEIPT_SCHEMA,
        "tenant_id": str(contract.tenant_id),
        "source_id": str(contract.source_id),
        "document_revision_id": str(contract.document_revision_id),
        "source_revision": contract.source_revision,
        "content_sha256": contract.content_sha256,
        "knowledge_policy_fingerprint": kp_fp,
        "redaction_policy_fingerprint": contract.redaction_policy_fingerprint,
        "created_at_utc": _fmt_utc_z(contract.created_at),
        "reviewed_at_utc": _fmt_utc_z(reviewed_at),
        "available_at_utc": _fmt_utc_z(available_at),
        "resolved_at_utc": None,
        "valid_from_utc": None if valid_from is None else _fmt_utc_z(valid_from),
        "valid_until_utc": None if valid_until is None else _fmt_utc_z(valid_until),
        "evidence_authority": EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value,
        "eligibility_evidence_sha256": "e" * 64,
    }
    raw = _canonical_json(payload)
    return raw, _sha256_hex(raw)


def _build_seed_inputs(
    svc: KnowledgeMetadataService,
    *,
    tenant_id: UUID,
    key: str,
    rev: str = "rev-1",
    body_text: str | None = None,
    t0: datetime | None = None,
) -> dict[str, Any]:
    policy = svc.policy
    kp_fp = compute_knowledge_policy_fingerprint(policy)
    red_fp = compute_redaction_policy_fingerprint(policy)
    chk_fp = compute_chunk_policy_fingerprint(policy)
    tok_rev = policy.chunking.tokenizer_revision
    emb_rev = policy.embedding.revision
    ts = (
        t0
        if t0 is not None
        else (datetime.now(timezone.utc) - timedelta(minutes=5)).replace(microsecond=0)
    )
    raw_src = (
        body_text
        if body_text is not None
        else f"Caf\u00e9 \U0001f680 note {key}.\r\n  Pool stable."
    )
    disp, _, canonical = normalize_and_screen_source_text(raw_src, policy)
    assert str(disp) == "ACCEPT_CANONICAL_TEXT" and canonical is not None
    raw_bytes = canonical.encode("utf-8")

    sid = derive_knowledge_source_id(
        tenant_id, KnowledgeSourceType.REVIEWED_RUNBOOK, key
    )
    src_c = KnowledgeSourceContract(
        schema_version="phase6-knowledge-source/1.0",
        source_id=sid,
        tenant_id=tenant_id,
        source_type=KnowledgeSourceType.REVIEWED_RUNBOOK,
        canonical_source_key=key,
        title=f"Runbook {key}",
        is_deleted=False,
        deleted_at=None,
        created_at=ts,
        updated_at=ts,
    )
    csha = compute_content_sha256(raw_bytes)
    did = derive_document_revision_id(sid, rev, csha, red_fp)
    doc_c = KnowledgeDocumentRevisionContract(
        schema_version="phase6-knowledge-document-revision/1.0",
        document_revision_id=did,
        tenant_id=tenant_id,
        source_id=sid,
        source_revision=rev,
        content_sha256=csha,
        redaction_policy_fingerprint=red_fp,
        byte_length=len(raw_bytes),
        tokenizer_revision=tok_rev,
        created_at=ts,
    )
    vf = ts - timedelta(days=1)
    vu = ts + timedelta(days=30)
    rb, rs = _make_source_receipt(
        contract=doc_c,
        kp_fp=kp_fp,
        reviewed_at=ts,
        available_at=ts,
        valid_from=vf,
        valid_until=vu,
    )
    cs = canonical.index("Pool") if "Pool" in canonical else 0
    ce = len(canonical)
    ct = canonical[cs:ce]
    c_sha = compute_chunk_text_sha256(ct)
    cid = derive_chunk_id(did, chk_fp, 0, cs, ce, c_sha)
    chk_c = KnowledgeChunkContract(
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_id=cid,
        tenant_id=tenant_id,
        source_id=sid,
        document_revision_id=did,
        chunk_policy_fingerprint=chk_fp,
        chunk_index=0,
        char_start=cs,
        char_end=ce,
        section_path="pool/recovery",
        token_count=4,
        tokenizer_revision=tok_rev,
        embedding_revision=emb_rev,
        chunk_text=ct,
        chunk_text_sha256=c_sha,
    )
    return {
        "source_id": sid,
        "doc_id": did,
        "chunk_id": cid,
        "source_input": PersistSourceInput(contract=src_c),
        "doc_input": PersistDocumentRevisionInput(
            contract=doc_c,
            sanitized_content_bytes=raw_bytes,
            raw_source_sha256=compute_content_sha256(raw_src),
            knowledge_policy_fingerprint=kp_fp,
            reviewed_at=ts,
            available_at=ts,
            valid_from=vf,
            valid_until=vu,
            eligibility_receipt_bytes=rb,
            eligibility_receipt_sha256=rs,
        ),
        "chunk_input": PersistChunkInput(contract=chk_c),
        "t0": ts,
    }


async def _wait_pg_clock(engine: Any, target: datetime) -> None:
    for _ in range(120):
        async with engine.connect() as conn:
            now = (
                await conn.execute(text("SELECT pg_catalog.clock_timestamp()"))
            ).scalar_one()
        if now.astimezone(timezone.utc) >= target:
            return
        await asyncio.sleep(0.05)
    raise AssertionError("PostgreSQL clock_timestamp() did not reach target")


async def _snapshot_inherited_catalog_and_data(
    conn: asyncpg.Connection,
) -> dict[str, Any]:
    """Snapshot catalog metadata, row hashes, and exact Phase 4/5 publication bytes."""
    async with conn.transaction(readonly=True):
        tables = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT c.relname AS table_name,
                       c.relrowsecurity AS rls_enabled,
                       c.relforcerowsecurity AS rls_forced,
                       pg_get_userbyid(c.relowner) AS owner,
                       c.relacl::text AS acl
                  FROM pg_class c
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
                 ORDER BY c.relname
                """
            )
        ]
        constraints = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT c.relname AS table_name, con.conname AS name, con.contype::text AS kind,
                       pg_get_constraintdef(con.oid, true) AS definition
                  FROM pg_constraint con
                  JOIN pg_class c ON c.oid = con.conrelid
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = 'public'
                 ORDER BY c.relname, con.conname
                """
            )
        ]
        indexes = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT tablename AS table_name, indexname AS name, indexdef AS definition
                  FROM pg_indexes
                 WHERE schemaname = 'public'
                 ORDER BY tablename, indexname
                """
            )
        ]
        policies = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT tablename AS table_name, policyname AS name, permissive,
                       roles::text AS roles, cmd, qual, with_check
                  FROM pg_policies
                 WHERE schemaname = 'public'
                 ORDER BY tablename, policyname
                """
            )
        ]
        triggers = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT c.relname AS table_name, t.tgname AS name, p.proname AS function_name,
                       pg_get_triggerdef(t.oid, true) AS definition
                  FROM pg_trigger t
                  JOIN pg_class c ON c.oid = t.tgrelid
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                  JOIN pg_proc p ON p.oid = t.tgfoid
                 WHERE n.nspname = 'public' AND NOT t.tgisinternal
                 ORDER BY c.relname, t.tgname
                """
            )
        ]
        functions = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT p.proname AS name,
                       pg_get_function_identity_arguments(p.oid) AS args,
                       p.prosecdef AS security_definer,
                       p.provolatile::text AS volatility
                  FROM pg_proc p
                  JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = 'public' AND p.proname NOT LIKE 'pg_%'
                 ORDER BY p.proname, pg_get_function_identity_arguments(p.oid)
                """
            )
        ]

        row_hashes: dict[str, dict[str, Any]] = {}
        for t in tables:
            tbl = t["table_name"]
            if tbl in KB_TABLES or tbl == "alembic_version":
                continue
            rows = await conn.fetch(
                f"SELECT to_jsonb(x)::text AS payload FROM public.{_ident(tbl)} AS x "
                "ORDER BY to_jsonb(x)::text"
            )
            blob = _canonical_json({"rows": [r["payload"] for r in rows]})
            row_hashes[tbl] = {"count": len(rows), "sha256": _sha256_hex(blob)}

        # Exact binary publication & payload byte digests (Phase 4 & Phase 5 wire preservation)
        pub_bytes: dict[str, list[dict[str, Any]]] = {}
        pub_bytes["incidents"] = [
            {
                "incident_id": str(r["incident_id"]),
                "bytes": len(bytes(r["aggregate_payload"])),
                "sha256": _sha256_hex(bytes(r["aggregate_payload"])),
            }
            for r in await conn.fetch(
                "SELECT incident_id, aggregate_payload FROM public.incidents ORDER BY incident_id"
            )
        ]
        pub_bytes["incident_publication_intents"] = [
            {
                "incident_id": str(r["incident_id"]),
                "revision": str(r["revision"]),
                "bytes": len(bytes(r["aggregate_payload"])),
                "sha256": _sha256_hex(bytes(r["aggregate_payload"])),
            }
            for r in await conn.fetch(
                "SELECT incident_id, revision, aggregate_payload "
                "FROM public.incident_publication_intents ORDER BY incident_id, revision"
            )
        ]
        pub_bytes["incident_publication_dispatches"] = [
            {
                "incident_id": str(r["incident_id"]),
                "revision": str(r["revision"]),
                "kafka_key_sha256": _sha256_hex(bytes(r["kafka_key"])),
                "kafka_value_sha256": _sha256_hex(bytes(r["kafka_value"])),
            }
            for r in await conn.fetch(
                "SELECT incident_id, revision, kafka_key, kafka_value "
                "FROM public.incident_publication_dispatches ORDER BY incident_id, revision"
            )
        ]
        pub_bytes["rca_context_snapshots"] = [
            {
                "incident_id": str(r["incident_id"]),
                "bytes": len(bytes(r["context_payload"])),
                "sha256": _sha256_hex(bytes(r["context_payload"])),
            }
            for r in await conn.fetch(
                "SELECT incident_id, context_payload FROM public.rca_context_snapshots ORDER BY incident_id"
            )
        ]
        pub_bytes["rca_analyses"] = [
            {
                "analysis_id": str(r["analysis_id"]),
                "bytes": len(bytes(r["input_payload"])),
                "sha256": _sha256_hex(bytes(r["input_payload"])),
            }
            for r in await conn.fetch(
                "SELECT analysis_id, input_payload FROM public.rca_analyses ORDER BY analysis_id"
            )
        ]

    return {
        "tables": tables,
        "constraints": constraints,
        "indexes": indexes,
        "policies": policies,
        "triggers": triggers,
        "functions": functions,
        "inherited_row_hashes": row_hashes,
        "publication_bytes": pub_bytes,
    }


# ============================================================================
# TEST 1: FORCED RLS, COLUMN-LEVEL GRANTS, DIRECT GUARDS & CROSS-TENANT (F13-F19, F52)
# ============================================================================


@pytest.mark.integration
@pytest.mark.asyncio
async def test_i1_forced_rls_column_grants_direct_guard_and_cross_tenant_isolation() -> (
    None
):
    """F13-F19 & F52: Verify FORCE RLS, exact column grants, role flags, and direct SQL guards."""
    async with _disposable_pg16_env() as env:
        admin: asyncpg.Connection = env["admin"]
        engine = env["engine"]
        tenant_a: UUID = env["tenant_a"]
        tenant_b: UUID = env["tenant_b"]
        role_name: str = env["role_name"]

        # 1. Verify exact role flags & FORCE RLS on all 5 KB tables
        role_row = await admin.fetchrow(
            "SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolinherit, rolreplication "
            "FROM pg_catalog.pg_roles WHERE rolname = $1",
            role_name,
        )
        assert role_row is not None and not any(dict(role_row).values())

        for tbl in KB_TABLES:
            rls = await admin.fetchrow(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'public' AND c.relname = $1",
                tbl,
            )
            assert (
                rls is not None and rls["relrowsecurity"] and rls["relforcerowsecurity"]
            )

        # 2. Verify exact table-level & column-level grants (zero DELETE/TRUNCATE/table UPDATE/inherited write)
        for tbl in KB_TABLES:
            tbl_privs = {
                r["privilege_type"]
                for r in await admin.fetch(
                    "SELECT privilege_type FROM information_schema.role_table_grants "
                    "WHERE grantee = $1 AND table_schema = 'public' AND table_name = $2",
                    role_name,
                    tbl,
                )
            }
            assert tbl_privs == {"SELECT", "INSERT"}, (tbl, tbl_privs)

            col_upd = {
                r["column_name"]
                for r in await admin.fetch(
                    "SELECT column_name FROM information_schema.column_privileges "
                    "WHERE grantee = $1 AND table_schema = 'public' AND table_name = $2 "
                    "AND privilege_type = 'UPDATE'",
                    role_name,
                    tbl,
                )
            }
            assert col_upd == EXPECTED_KB_UPDATE_COLUMNS[tbl], (tbl, col_upd)

        # F18: Superuser admin session is rejected with RUNTIME_ROLE_REJECTED
        admin_engine = create_async_engine(
            _make_dsn(env["base_dsn"], env["db_name"], alembic=True), future=True
        )
        try:
            async with AsyncSession(admin_engine, expire_on_commit=False) as s_admin:
                async with s_admin.begin():
                    with pytest.raises(KnowledgeRuntimeRoleError):
                        await verify_caller_transaction_and_runtime_role(s_admin)
        finally:
            await admin_engine.dispose()

        # Seed Tenant A & Tenant B via least-privilege service
        svc = KnowledgeMetadataService(
            lambda: AsyncSession(engine, expire_on_commit=False)
        )
        seed_a = _build_seed_inputs(svc, tenant_id=tenant_a, key="rb/rls-a")
        seed_b = _build_seed_inputs(svc, tenant_id=tenant_b, key="rb/rls-b")
        await svc.admit_source(tenant_id=tenant_a, request=seed_a["source_input"])
        await svc.admit_document_revision(
            tenant_id=tenant_a, request=seed_a["doc_input"]
        )
        await svc.admit_chunk(tenant_id=tenant_a, request=seed_a["chunk_input"])
        await svc.admit_source(tenant_id=tenant_b, request=seed_b["source_input"])

        # F13 & F19: Foreign tenant read returns None; unbound session sees 0 KB rows; tenant switch -> TENANT_MISMATCH
        assert (
            await svc.get_source(tenant_id=tenant_a, source_id=seed_b["source_id"])
            is None
        )
        async with AsyncSession(engine, expire_on_commit=False) as s_unb:
            async with s_unb.begin():
                assert (
                    await s_unb.execute(text("SELECT count(*) FROM public.kb_sources"))
                ).scalar_one() == 0
                await bind_tenant_context(s_unb, tenant_a)
                with pytest.raises(KnowledgeTenantError) as exc_tm:
                    await bind_tenant_context(s_unb, tenant_b)
                assert exc_tm.value.code == KnowledgeFailureCode.TENANT_MISMATCH
        # Transaction-local GUC reset after rollback/commit
        async with AsyncSession(engine, expire_on_commit=False) as s_after:
            async with s_after.begin():
                assert (
                    await s_after.execute(
                        text(
                            "SELECT NULLIF(pg_catalog.current_setting('app.current_tenant_id', true), '')"
                        )
                    )
                ).scalar_one_or_none() is None

        # Direct low-level SQL attacks via least-privilege runtime connection
        rt_conn = await asyncpg.connect(env["runtime_dsn"], timeout=10)
        try:
            # F14: Direct INSERT of Tenant B row with Tenant A bound (holding Tenant B lock to isolate RLS) -> 42501
            with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        "SELECT pg_catalog.set_config('app.current_tenant_id', $1, true)",
                        str(tenant_a),
                    )
                    await rt_conn.execute(
                        "SELECT pg_catalog.pg_advisory_xact_lock("
                        "pg_catalog.hashtext('aegisops:phase6:kb:tenant/v1'), pg_catalog.hashtext($1))",
                        str(tenant_b),
                    )
                    await rt_conn.execute(
                        "INSERT INTO public.kb_sources (tenant_id, source_id, schema_version, source_type, "
                        "canonical_source_key, title, is_deleted, deleted_at, created_at, updated_at) "
                        "VALUES ($1, $2, 'phase6-knowledge-source/1.0', 'reviewed_runbook', "
                        "'rb/forged', 'Forged', false, NULL, $3, $3)",
                        tenant_b,
                        uuid4(),
                        seed_a["t0"],
                    )

            # F15 (NB-T1-01 resolved): Direct same-tenant doc referencing foreign source_id under Tenant A lock -> 55000
            with pytest.raises(asyncpg.exceptions.ObjectNotInPrerequisiteStateError):
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        "SELECT pg_catalog.set_config('app.current_tenant_id', $1, true)",
                        str(tenant_a),
                    )
                    await rt_conn.execute(
                        "SELECT pg_catalog.pg_advisory_xact_lock("
                        "pg_catalog.hashtext('aegisops:phase6:kb:tenant/v1'), pg_catalog.hashtext($1))",
                        str(tenant_a),
                    )
                    d_in = seed_a["doc_input"]
                    await rt_conn.execute(
                        "INSERT INTO public.kb_document_revisions (tenant_id, document_revision_id, source_id, "
                        "schema_version, source_revision, content_sha256, raw_source_sha256, "
                        "redaction_policy_fingerprint, knowledge_policy_fingerprint, byte_length, "
                        "sanitized_content_bytes, tokenizer_revision, created_at, reviewed_at, available_at, "
                        "resolved_at, valid_from, valid_until, eligibility_receipt_bytes, eligibility_receipt_sha256) "
                        "VALUES ($1,$2,$3,'phase6-knowledge-document-revision/1.0','rev-x',$4,$5,$6,$7,$8,$9,$10,"
                        "$11,$11,$11,NULL,$12,$13,$14,$15)",
                        tenant_a,
                        uuid4(),
                        seed_b["source_id"],  # Foreign source!
                        d_in.contract.content_sha256,
                        d_in.raw_source_sha256,
                        d_in.contract.redaction_policy_fingerprint,
                        d_in.knowledge_policy_fingerprint,
                        d_in.contract.byte_length,
                        d_in.sanitized_content_bytes,
                        d_in.contract.tokenizer_revision,
                        seed_a["t0"],
                        d_in.valid_from,
                        d_in.valid_until,
                        d_in.eligibility_receipt_bytes,
                        d_in.eligibility_receipt_sha256,
                    )

            # F16: Foreign UPDATE on granted deletion columns affects 0 rows; ungranted immutable UPDATE/DELETE/TRUNCATE -> 42501
            async with rt_conn.transaction():
                await rt_conn.execute(
                    "SELECT pg_catalog.set_config('app.current_tenant_id', $1, true)",
                    str(tenant_a),
                )
                status_tag = await rt_conn.execute(
                    "UPDATE public.kb_sources SET is_deleted = TRUE, deleted_at = $1, updated_at = $1 "
                    "WHERE tenant_id = $2 AND source_id = $3",
                    datetime.now(timezone.utc),
                    tenant_b,
                    seed_b["source_id"],
                )
                assert status_tag == "UPDATE 0"

            for forbidden_sql in (
                "UPDATE public.kb_sources SET title = 'hacked'",
                "DELETE FROM public.kb_sources",
                "DELETE FROM public.kb_document_revisions",
                "TRUNCATE public.kb_chunks",
                "UPDATE public.kb_document_revisions SET source_revision = 'hacked'",
            ):
                with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
                    async with rt_conn.transaction():
                        await rt_conn.execute(
                            "SELECT pg_catalog.set_config('app.current_tenant_id', $1, true)",
                            str(tenant_a),
                        )
                        await rt_conn.execute(forbidden_sql)

            # F52: Direct guarded INSERT without tenant advisory lock -> 55000
            with pytest.raises(asyncpg.exceptions.ObjectNotInPrerequisiteStateError):
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        "SELECT pg_catalog.set_config('app.current_tenant_id', $1, true)",
                        str(tenant_a),
                    )
                    await rt_conn.execute(
                        "INSERT INTO public.kb_sources (tenant_id, source_id, schema_version, source_type, "
                        "canonical_source_key, title, is_deleted, deleted_at, created_at, updated_at) "
                        "VALUES ($1, $2, 'phase6-knowledge-source/1.0', 'reviewed_runbook', "
                        "'rb/nolock', 'No Lock', false, NULL, $3, $3)",
                        tenant_a,
                        uuid4(),
                        seed_a["t0"],
                    )
        finally:
            await rt_conn.close()

        # F17: Even table owner direct UPDATE/DELETE on immutable revision/chunk under lock -> 55000
        for owner_sql, params in (
            (
                "DELETE FROM public.kb_document_revisions WHERE tenant_id = $1 AND document_revision_id = $2",
                (tenant_a, seed_a["doc_id"]),
            ),
            (
                "UPDATE public.kb_chunks SET chunk_text = 'tampered' WHERE tenant_id = $1 AND chunk_id = $2",
                (tenant_a, seed_a["chunk_id"]),
            ),
        ):
            with pytest.raises(asyncpg.exceptions.ObjectNotInPrerequisiteStateError):
                async with admin.transaction():
                    await admin.execute(
                        "SELECT pg_catalog.set_config('app.current_tenant_id', $1, true)",
                        str(tenant_a),
                    )
                    await admin.execute(
                        "SELECT pg_catalog.pg_advisory_xact_lock("
                        "pg_catalog.hashtext('aegisops:phase6:kb:tenant/v1'), pg_catalog.hashtext($1))",
                        str(tenant_a),
                    )
                    await admin.execute(owner_sql, *params)


# ============================================================================
# TEST 2: CONCURRENT DUPLICATE INGESTION & CONFLICTING REVISIONS (F06, F07, F22, F23)
# ============================================================================


@pytest.mark.integration
@pytest.mark.asyncio
async def test_i1_concurrent_duplicate_ingestion_and_conflicting_revisions() -> None:
    """F22 & F23: Concurrent barrier races on identical replay vs conflicting revision content."""
    async with _disposable_pg16_env() as env:
        admin: asyncpg.Connection = env["admin"]
        engine = env["engine"]
        tenant_a: UUID = env["tenant_a"]

        svc = KnowledgeMetadataService(
            lambda: AsyncSession(engine, expire_on_commit=False)
        )
        t0 = (datetime.now(timezone.utc) - timedelta(minutes=5)).replace(microsecond=0)
        seed_dup = _build_seed_inputs(
            svc, tenant_id=tenant_a, key="rb/race-dup", rev="rev-1", t0=t0
        )

        # F22: Two sessions race identical source + doc + chunk at barrier -> 1 CREATED, 1 REPLAYED, 0 duplicates
        barrier_dup = asyncio.Barrier(2)

        async def _ingest_exact() -> tuple[str, str, str]:
            await barrier_dup.wait()
            s = await svc.admit_source(
                tenant_id=tenant_a, request=seed_dup["source_input"]
            )
            d = await svc.admit_document_revision(
                tenant_id=tenant_a, request=seed_dup["doc_input"]
            )
            c = await svc.admit_chunk(
                tenant_id=tenant_a, request=seed_dup["chunk_input"]
            )
            return (s.disposition.value, d.disposition.value, c.disposition.value)

        r1, r2 = await asyncio.gather(_ingest_exact(), _ingest_exact())
        assert {r1[0], r2[0]} == {"CREATED", "REPLAYED"}
        assert {r1[1], r2[1]} == {"CREATED", "REPLAYED"}
        assert {r1[2], r2[2]} == {"CREATED", "REPLAYED"}
        assert (
            await admin.fetchval(
                "SELECT count(*) FROM public.kb_document_revisions WHERE tenant_id = $1 AND source_id = $2",
                tenant_a,
                seed_dup["source_id"],
            )
            == 1
        )
        assert (
            await admin.fetchval(
                "SELECT count(*) FROM public.kb_chunks WHERE tenant_id = $1 AND document_revision_id = $2",
                tenant_a,
                seed_dup["doc_id"],
            )
            == 1
        )

        # F23: Two sessions race SAME (source, rev-conflict) with DIFFERING content -> 1 CREATED, 1 IDENTITY_CONFLICT
        seed_c1 = _build_seed_inputs(
            svc,
            tenant_id=tenant_a,
            key="rb/race-dup",
            rev="rev-conflict",
            body_text="Variant Alpha.\nPool stable.",
            t0=t0,
        )
        seed_c2 = _build_seed_inputs(
            svc,
            tenant_id=tenant_a,
            key="rb/race-dup",
            rev="rev-conflict",
            body_text="Variant Beta.\nPool degraded.",
            t0=t0,
        )
        barrier_conf = asyncio.Barrier(2)

        async def _ingest_variant(doc_in: PersistDocumentRevisionInput) -> str:
            await barrier_conf.wait()
            try:
                out = await svc.admit_document_revision(
                    tenant_id=tenant_a, request=doc_in
                )
                return out.disposition.value
            except KnowledgeIdentityConflictError:
                return "IDENTITY_CONFLICT"

        c_res1, c_res2 = await asyncio.gather(
            _ingest_variant(seed_c1["doc_input"]),
            _ingest_variant(seed_c2["doc_input"]),
        )
        assert sorted([c_res1, c_res2]) == ["CREATED", "IDENTITY_CONFLICT"]
        assert (
            await admin.fetchval(
                "SELECT count(*) FROM public.kb_document_revisions "
                "WHERE tenant_id = $1 AND source_id = $2 AND source_revision = 'rev-conflict'",
                tenant_a,
                seed_dup["source_id"],
            )
            == 1
        )


# ============================================================================
# TEST 3: SEPARATE-SESSION VISIBILITY, ROLLBACK & DEFERRED SUPERSESSION (F31, F42, F47)
# ============================================================================


@pytest.mark.integration
@pytest.mark.asyncio
async def test_i1_separate_session_committed_visibility_and_rollback() -> None:
    """F31, F42, F47: Separate-session READ COMMITTED isolation, rollback, & deferred supersession guard."""
    async with _disposable_pg16_env() as env:
        admin: asyncpg.Connection = env["admin"]
        engine = env["engine"]
        tenant_a: UUID = env["tenant_a"]

        async def _db_now() -> datetime:
            async with engine.connect() as conn:
                return (
                    (await conn.execute(text("SELECT pg_catalog.clock_timestamp()")))
                    .scalar_one()
                    .astimezone(timezone.utc)
                )

        repo = KnowledgeMetadataRepository()
        port = _IntegrationVerificationPort(_db_now)
        svc = KnowledgeMetadataService(
            lambda: AsyncSession(engine, expire_on_commit=False),
            repository=repo,
            verification_port=port,
        )
        seed = _build_seed_inputs(svc, tenant_id=tenant_a, key="rb/vis")

        # F47: Uncommitted writer invisible to independent session; rollback leaves 0 rows; commit exposes atomically
        async with AsyncSession(engine, expire_on_commit=False) as s_writer:
            tx = await s_writer.begin()
            await repo.persist_source(
                s_writer, tenant_id=tenant_a, request=seed["source_input"]
            )
            await repo.persist_document_revision(
                s_writer, tenant_id=tenant_a, request=seed["doc_input"]
            )
            await repo.persist_chunk(
                s_writer, tenant_id=tenant_a, request=seed["chunk_input"]
            )
            # Independent observer session sees zero uncommitted rows!
            assert (
                await svc.get_source(tenant_id=tenant_a, source_id=seed["source_id"])
                is None
            )
            await tx.rollback()
        assert (
            await svc.get_source(tenant_id=tenant_a, source_id=seed["source_id"])
            is None
        )

        # Now commit cleanly and observe from second session
        await svc.admit_source(tenant_id=tenant_a, request=seed["source_input"])
        await svc.admit_document_revision(tenant_id=tenant_a, request=seed["doc_input"])
        await svc.admit_chunk(tenant_id=tenant_a, request=seed["chunk_input"])
        assert (
            await svc.get_source(tenant_id=tenant_a, source_id=seed["source_id"])
            is not None
        )

        # F31 & F42: Stage+activate epoch 1, stage+verify epoch 2, fault mid-activation -> full rollback
        cutoff = await _db_now()
        st1 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seed["doc_id"],),
                eligible_chunk_ids=(seed["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w1",
            ),
        )
        assert st1.generation.claim_token is not None
        assert await svc.get_active_generation(tenant_id=tenant_a) is None  # F31
        v1 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st1.generation.contract.corpus_generation_id,
            expected_claim_token=st1.generation.claim_token,
            expected_state_revision=0,
        )
        assert await svc.get_active_generation(tenant_id=tenant_a) is None  # F31
        act1 = await svc.activate_generation(
            tenant_id=tenant_a,
            request=ActivateGenerationInput(
                corpus_generation_id=st1.generation.contract.corpus_generation_id,
                expected_claim_token=st1.generation.claim_token,
                expected_state_revision=v1.generation.state_revision,
            ),
        )
        st2 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seed["doc_id"],),
                eligible_chunk_ids=(seed["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w2",
            ),
        )
        assert st2.generation.claim_token is not None
        v2 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st2.generation.contract.corpus_generation_id,
            expected_claim_token=st2.generation.claim_token,
            expected_state_revision=0,
        )

        class _FaultAfterSupersede(AsyncSession):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                self._seen_first = False

            async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
                sql = str(statement)
                if self._seen_first and "UPDATE kb_corpus_generations" in sql:
                    raise RuntimeError("Injected fault before winner ACTIVE update")
                res = await super().execute(statement, *args, **kwargs)
                if "UPDATE kb_corpus_generations" in sql:
                    self._seen_first = True
                return res

        with pytest.raises(Exception):
            await KnowledgeMetadataService(
                lambda: _FaultAfterSupersede(engine, expire_on_commit=False),
                verification_port=port,
            ).activate_generation(
                tenant_id=tenant_a,
                request=ActivateGenerationInput(
                    corpus_generation_id=st2.generation.contract.corpus_generation_id,
                    expected_claim_token=st2.generation.claim_token,
                    expected_state_revision=v2.generation.state_revision,
                ),
            )
        # Epoch 1 MUST remain sole ACTIVE and epoch 2 MUST remain VERIFYING!
        cur_act = await svc.get_active_generation(tenant_id=tenant_a)
        assert (
            cur_act is not None
            and cur_act.contract.corpus_generation_id
            == act1.activated.contract.corpus_generation_id
        )
        cur_ep2 = await svc.get_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st2.generation.contract.corpus_generation_id,
        )
        assert (
            cur_ep2 is not None
            and cur_ep2.contract.state == CorpusGenerationState.VERIFYING
        )

        # F42: Standalone ACTIVE -> SUPERSEDED without higher ACTIVE fails deferred commit trigger 55000!
        with pytest.raises(asyncpg.exceptions.ObjectNotInPrerequisiteStateError):
            async with admin.transaction():
                await admin.execute(
                    "SELECT pg_catalog.set_config('app.current_tenant_id', $1, true)",
                    str(tenant_a),
                )
                await admin.execute(
                    "SELECT pg_catalog.pg_advisory_xact_lock("
                    "pg_catalog.hashtext('aegisops:phase6:kb:tenant/v1'), pg_catalog.hashtext($1))",
                    str(tenant_a),
                )
                await admin.execute(
                    "SELECT pg_catalog.set_config('app.kb_expected_state_revision', $1, true)",
                    str(act1.activated.state_revision),
                )
                await admin.execute(
                    "UPDATE public.kb_corpus_generations SET state = 'SUPERSEDED', "
                    "state_revision = state_revision + 1, updated_at = pg_catalog.clock_timestamp() "
                    "WHERE tenant_id = $1 AND corpus_generation_id = $2",
                    tenant_a,
                    act1.activated.contract.corpus_generation_id,
                )


# ============================================================================
# TEST 4: COMPETING GENERATION ACTIVATION, STALE-WRITER FENCING & RECOVERY (F34-F41, F43, F44, F55)
# ============================================================================


@pytest.mark.integration
@pytest.mark.asyncio
async def test_i1_competing_generation_activation_fencing_and_recovery() -> None:
    """F34-F41, F43, F44, F55: Concurrent barrier activation race, stale fencing, and bounded recovery."""
    async with _disposable_pg16_env() as env:
        engine = env["engine"]
        tenant_a: UUID = env["tenant_a"]
        tenant_b: UUID = env["tenant_b"]

        async def _db_now() -> datetime:
            async with engine.connect() as conn:
                return (
                    (await conn.execute(text("SELECT pg_catalog.clock_timestamp()")))
                    .scalar_one()
                    .astimezone(timezone.utc)
                )

        repo = KnowledgeMetadataRepository()
        port = _IntegrationVerificationPort(_db_now)
        svc = KnowledgeMetadataService(
            lambda: AsyncSession(engine, expire_on_commit=False),
            repository=repo,
            verification_port=port,
        )
        seed = _build_seed_inputs(svc, tenant_id=tenant_a, key="rb/race-act")
        await svc.admit_source(tenant_id=tenant_a, request=seed["source_input"])
        await svc.admit_document_revision(tenant_id=tenant_a, request=seed["doc_input"])
        await svc.admit_chunk(tenant_id=tenant_a, request=seed["chunk_input"])
        cutoff = await _db_now()

        # Activate epoch 1 first
        st1 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seed["doc_id"],),
                eligible_chunk_ids=(seed["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w1",
            ),
        )
        assert st1.generation.claim_token is not None
        v1 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st1.generation.contract.corpus_generation_id,
            expected_claim_token=st1.generation.claim_token,
            expected_state_revision=0,
        )
        act1 = await svc.activate_generation(
            tenant_id=tenant_a,
            request=ActivateGenerationInput(
                corpus_generation_id=st1.generation.contract.corpus_generation_id,
                expected_claim_token=st1.generation.claim_token,
                expected_state_revision=v1.generation.state_revision,
            ),
        )

        # F40 (NB-T1-01 resolved): Concurrent 2-session barrier activation race between valid VERIFYING epoch 2 and epoch 3!
        st2 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seed["doc_id"],),
                eligible_chunk_ids=(seed["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w2",
            ),
        )
        st3 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seed["doc_id"],),
                eligible_chunk_ids=(seed["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w3",
            ),
        )
        assert (
            st2.generation.claim_token is not None
            and st3.generation.claim_token is not None
        )
        v2 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st2.generation.contract.corpus_generation_id,
            expected_claim_token=st2.generation.claim_token,
            expected_state_revision=0,
        )
        v3 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st3.generation.contract.corpus_generation_id,
            expected_claim_token=st3.generation.claim_token,
            expected_state_revision=0,
        )

        barrier = asyncio.Barrier(2)

        async def _race_activate(gid: UUID, tok: UUID, rev: int) -> str:
            await barrier.wait()
            try:
                await svc.activate_generation(
                    tenant_id=tenant_a,
                    request=ActivateGenerationInput(
                        corpus_generation_id=gid,
                        expected_claim_token=tok,
                        expected_state_revision=rev,
                    ),
                )
                return "ACTIVATED"
            except KnowledgeLifecycleError as exc:
                return exc.code.value

        res2, res3 = await asyncio.gather(
            _race_activate(
                st2.generation.contract.corpus_generation_id,
                st2.generation.claim_token,
                v2.generation.state_revision,
            ),
            _race_activate(
                st3.generation.contract.corpus_generation_id,
                st3.generation.claim_token,
                v3.generation.state_revision,
            ),
        )
        assert res3 == "ACTIVATED"
        assert res2 in ("ACTIVATED", KnowledgeFailureCode.STALE_GENERATION.value)
        sole = await svc.get_active_generation(tenant_id=tenant_a)
        assert sole is not None and sole.contract.activation_epoch == 3

        # F39: Stale owner of superseded epoch 1 retrying with its old token -> CLAIM_LOST
        with pytest.raises(KnowledgeClaimLostError):
            await svc.activate_generation(
                tenant_id=tenant_a,
                request=ActivateGenerationInput(
                    corpus_generation_id=act1.activated.contract.corpus_generation_id,
                    expected_claim_token=st1.generation.claim_token,
                    expected_state_revision=v1.generation.state_revision,
                ),
            )

        # F41: Stage+verify epoch 4, stage+verify+activate+retire epoch 5 -> epoch 4 gets STALE_GENERATION
        st4 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seed["doc_id"],),
                eligible_chunk_ids=(seed["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w4",
            ),
        )
        st5 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seed["doc_id"],),
                eligible_chunk_ids=(seed["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w5",
            ),
        )
        assert (
            st4.generation.claim_token is not None
            and st5.generation.claim_token is not None
        )
        v4 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st4.generation.contract.corpus_generation_id,
            expected_claim_token=st4.generation.claim_token,
            expected_state_revision=0,
        )
        v5 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st5.generation.contract.corpus_generation_id,
            expected_claim_token=st5.generation.claim_token,
            expected_state_revision=0,
        )
        act5 = await svc.activate_generation(
            tenant_id=tenant_a,
            request=ActivateGenerationInput(
                corpus_generation_id=st5.generation.contract.corpus_generation_id,
                expected_claim_token=st5.generation.claim_token,
                expected_state_revision=v5.generation.state_revision,
            ),
        )
        await svc.retire_generation(
            tenant_id=tenant_a,
            request=RetireGenerationInput(
                corpus_generation_id=act5.activated.contract.corpus_generation_id,
                expected_state_revision=act5.activated.state_revision,
            ),
        )
        assert await svc.get_active_generation(tenant_id=tenant_a) is None
        with pytest.raises(KnowledgeLifecycleError) as exc_hw:
            await svc.activate_generation(
                tenant_id=tenant_a,
                request=ActivateGenerationInput(
                    corpus_generation_id=st4.generation.contract.corpus_generation_id,
                    expected_claim_token=st4.generation.claim_token,
                    expected_state_revision=v4.generation.state_revision,
                ),
            )
        assert exc_hw.value.code == KnowledgeFailureCode.STALE_GENERATION

        # F34-F37: Controlled 1s lease expiry -> CLAIM_LOST -> RECLAIM_STAGING -> RECLAIM_VERIFYING -> EXHAUST_EXPIRED
        st_rec = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seed["doc_id"],),
                eligible_chunk_ids=(seed["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-rec-1",
                lease_seconds=1,
            ),
        )
        assert (
            st_rec.generation.claim_token is not None
            and st_rec.generation.claim_expires_at is not None
        )
        await _wait_pg_clock(engine, st_rec.generation.claim_expires_at)
        with pytest.raises(KnowledgeClaimLostError):
            await svc.verify_and_record_generation(
                tenant_id=tenant_a,
                corpus_generation_id=st_rec.generation.contract.corpus_generation_id,
                expected_claim_token=st_rec.generation.claim_token,
                expected_state_revision=0,
            )
        r1 = await svc.recover_expired_generations(
            tenant_id=tenant_a,
            request=RecoverGenerationsInput(claimed_by="w-rec-2", lease_seconds=1),
        )
        assert r1.entries[-1].op == GenerationTransitionOp.RECLAIM_STAGING
        g2 = r1.entries[-1].generation
        assert g2.claim_token is not None
        vg2 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=g2.contract.corpus_generation_id,
            expected_claim_token=g2.claim_token,
            expected_state_revision=g2.state_revision,
        )
        assert vg2.generation.claim_expires_at is not None
        # F43: Bridge insert after VERIFYING rejected
        async with AsyncSession(engine, expire_on_commit=False) as s_f43:
            async with s_f43.begin():
                with pytest.raises(KnowledgeLifecycleError) as exc_f43:
                    await repo.persist_generation_chunk(
                        s_f43,
                        tenant_id=tenant_a,
                        request=StageGenerationChunkInput(
                            corpus_generation_id=g2.contract.corpus_generation_id,
                            chunk_id=seed["chunk_id"],
                            expected_claim_token=g2.claim_token,
                            expected_state_revision=vg2.generation.state_revision,
                            created_at=await _db_now(),
                        ),
                    )
                assert exc_f43.value.code == KnowledgeFailureCode.INVALID_TRANSITION

        await _wait_pg_clock(engine, vg2.generation.claim_expires_at)
        r2 = await svc.recover_expired_generations(
            tenant_id=tenant_a,
            request=RecoverGenerationsInput(claimed_by="w-rec-3", lease_seconds=1),
        )
        assert r2.entries[-1].op == GenerationTransitionOp.RECLAIM_VERIFYING
        assert r2.entries[-1].generation.verified_at is None
        assert r2.entries[-1].generation.claim_expires_at is not None
        await _wait_pg_clock(engine, r2.entries[-1].generation.claim_expires_at)
        r3 = await svc.recover_expired_generations(
            tenant_id=tenant_a,
            request=RecoverGenerationsInput(claimed_by="w-reap", lease_seconds=1),
        )
        assert r3.entries[-1].op == GenerationTransitionOp.EXHAUST_EXPIRED
        assert r3.entries[-1].generation.contract.state == CorpusGenerationState.FAILED

        # F44 & F55: Tenant B independently stages & activates coherent empty ACTIVE corpus at epoch 1
        st_b = await svc.stage_generation(
            tenant_id=tenant_b,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(),
                eligible_chunk_ids=(),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-tb",
            ),
        )
        assert (
            st_b.generation.contract.activation_epoch == 1
            and st_b.generation.claim_token is not None
        )
        vb = await svc.verify_and_record_generation(
            tenant_id=tenant_b,
            corpus_generation_id=st_b.generation.contract.corpus_generation_id,
            expected_claim_token=st_b.generation.claim_token,
            expected_state_revision=0,
        )
        ab = await svc.activate_generation(
            tenant_id=tenant_b,
            request=ActivateGenerationInput(
                corpus_generation_id=st_b.generation.contract.corpus_generation_id,
                expected_claim_token=st_b.generation.claim_token,
                expected_state_revision=vb.generation.state_revision,
            ),
        )
        assert ab.activated.contract.state == CorpusGenerationState.ACTIVE
        assert ab.activated.contract.eligible_chunk_count == 0


# ============================================================================
# TEST 5: IMMEDIATE SOFT-DELETE REVOCATION & ACTIVATION RACE (F20, F21, F46)
# ============================================================================


@pytest.mark.integration
@pytest.mark.asyncio
async def test_i1_immediate_soft_delete_revocation_and_activation_race() -> None:
    """F20, F21, F46: Soft-delete races activation under same tenant lock and revokes citations immediately."""
    async with _disposable_pg16_env() as env:
        engine = env["engine"]
        tenant_a: UUID = env["tenant_a"]

        async def _db_now() -> datetime:
            async with engine.connect() as conn:
                return (
                    (await conn.execute(text("SELECT pg_catalog.clock_timestamp()")))
                    .scalar_one()
                    .astimezone(timezone.utc)
                )

        port = _IntegrationVerificationPort(_db_now)
        svc = KnowledgeMetadataService(
            lambda: AsyncSession(engine, expire_on_commit=False),
            verification_port=port,
        )
        seed1 = _build_seed_inputs(svc, tenant_id=tenant_a, key="rb/sdel-race")
        await svc.admit_source(tenant_id=tenant_a, request=seed1["source_input"])
        await svc.admit_document_revision(
            tenant_id=tenant_a, request=seed1["doc_input"]
        )
        await svc.admit_chunk(tenant_id=tenant_a, request=seed1["chunk_input"])
        cutoff = await _db_now()

        # Activate epoch 1 & prove citation works while active
        st1 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seed1["doc_id"],),
                eligible_chunk_ids=(seed1["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w1",
            ),
        )
        assert st1.generation.claim_token is not None
        v1 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st1.generation.contract.corpus_generation_id,
            expected_claim_token=st1.generation.claim_token,
            expected_state_revision=0,
        )
        act1 = await svc.activate_generation(
            tenant_id=tenant_a,
            request=ActivateGenerationInput(
                corpus_generation_id=st1.generation.contract.corpus_generation_id,
                expected_claim_token=st1.generation.claim_token,
                expected_state_revision=v1.generation.state_revision,
            ),
        )
        cit_ok = await svc.reconstruct_active_citation(
            tenant_id=tenant_a,
            corpus_generation_id=act1.activated.contract.corpus_generation_id,
            chunk_id=seed1["chunk_id"],
            excerpt="Pool stable.",
        )
        assert cit_ok.source_id == seed1["source_id"]

        # Stage & verify epoch 2 referencing seed1, then barrier-race soft_delete vs activate_generation!
        st2 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seed1["doc_id"],),
                eligible_chunk_ids=(seed1["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w2",
            ),
        )
        assert st2.generation.claim_token is not None
        v2 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st2.generation.contract.corpus_generation_id,
            expected_claim_token=st2.generation.claim_token,
            expected_state_revision=0,
        )

        barrier = asyncio.Barrier(2)

        async def _do_delete() -> datetime:
            await barrier.wait()
            out = await svc.soft_delete_source(
                tenant_id=tenant_a, source_id=seed1["source_id"]
            )
            assert out.disposition == PersistDisposition.UPDATED
            assert out.contract.deleted_at is not None
            return out.contract.deleted_at

        async def _do_activate() -> str:
            await barrier.wait()
            try:
                await svc.activate_generation(
                    tenant_id=tenant_a,
                    request=ActivateGenerationInput(
                        corpus_generation_id=st2.generation.contract.corpus_generation_id,
                        expected_claim_token=st2.generation.claim_token,
                        expected_state_revision=v2.generation.state_revision,
                    ),
                )
                return "ACTIVATED"
            except KnowledgeSourceDeletedError:
                return "SOURCE_DELETED"

        del_at, act_res = await asyncio.gather(_do_delete(), _do_activate())
        assert act_res in ("ACTIVATED", "SOURCE_DELETED")

        # Regardless of winner, active citation MUST immediately reject SOURCE_DELETED!
        cur_active = await svc.get_active_generation(tenant_id=tenant_a)
        assert cur_active is not None
        with pytest.raises(KnowledgeSourceDeletedError):
            await svc.reconstruct_active_citation(
                tenant_id=tenant_a,
                corpus_generation_id=cur_active.contract.corpus_generation_id,
                chunk_id=seed1["chunk_id"],
                excerpt="Pool stable.",
            )

        # F20: Retry tombstone returns ALREADY_DELETED with exact first deleted_at
        del_retry = await svc.soft_delete_source(
            tenant_id=tenant_a, source_id=seed1["source_id"]
        )
        assert del_retry.disposition == PersistDisposition.ALREADY_DELETED
        assert del_retry.contract.deleted_at == del_at

        # F21: New revision or staging on deleted source rejects SOURCE_DELETED
        seed_new_rev = _build_seed_inputs(
            svc, tenant_id=tenant_a, key="rb/sdel-race", rev="rev-2"
        )
        with pytest.raises(KnowledgeSourceDeletedError):
            await svc.admit_document_revision(
                tenant_id=tenant_a, request=seed_new_rev["doc_input"]
            )
        with pytest.raises(KnowledgeSourceDeletedError):
            await svc.stage_generation(
                tenant_id=tenant_a,
                request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    eligible_document_revision_ids=(seed1["doc_id"],),
                    eligible_chunk_ids=(seed1["chunk_id"],),
                    embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                    eligibility_cutoff=cutoff,
                    eligibility_evidence_sha256="e" * 64,
                    claimed_by="w-del",
                ),
            )


# ============================================================================
# TEST 6: POPULATED MIGRATION ROUND-TRIP PRESERVATION & CLEANUP (F01-F03, F48, F49)
# ============================================================================


@pytest.mark.integration
@pytest.mark.asyncio
async def test_i1_populated_migration_roundtrip_preservation_and_disposable_cleanup() -> (
    None
):
    """F01-F03, F48, F49: Populated 0005->0006->0005->0006 preservation & failure-path cleanup."""
    # Part 1: Populated Phase 1/4/5 inherited tables at 20261210_0005 (Phase 6 role absent -> F03!)
    async with _disposable_pg16_env(
        target_revision="20261210_0005", grant_runtime=False
    ) as env:
        admin: asyncpg.Connection = env["admin"]
        tenant_a: UUID = env["tenant_a"]
        alembic_url: str = env["alembic_url"]
        now = datetime.now(timezone.utc).replace(microsecond=0)

        inc_id = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
        inc_num = f"INC-{inc_id.hex.upper()}"
        inc_payload = _canonical_json(
            {
                "incident_id": str(inc_id),
                "schema_version": "1.2",
                "service": "checkout-api",
                "summary": "Phase 4 populated wire preservation fixture",
            }
        )
        rev_fp = _sha256_hex(inc_payload)
        handoff_id = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
        handoff_fp = _sha256_hex(b"phase4-handoff-wire-v1")
        pub_fp = _sha256_hex(b"phase4-publication-wire-v1")
        topo_fp = _sha256_hex(b"phase4-topology-snapshot-v1")
        cfg_fp = _sha256_hex(b"phase4-correlation-config-v1")
        kafka_key = f"{tenant_a}:{inc_id}:1".encode("utf-8")
        kafka_value = _canonical_json(
            {
                "event": "incident.published",
                "incident_id": str(inc_id),
                "revision": 1,
                "handoff_fingerprint": handoff_fp,
            }
        )
        ctx_payload = _canonical_json(
            {"incident_id": str(inc_id), "evidence": ["metric:cpu_spike"]}
        )
        ctx_fp = _sha256_hex(ctx_payload)
        rca_in_payload = _canonical_json(
            {"incident_id": str(inc_id), "context_fingerprint": ctx_fp}
        )
        analysis_id = UUID("cccccccc-cccc-4ccc-8ccc-cccccccccccc")

        await admin.execute(
            """
            INSERT INTO public.incidents (
                tenant_id, incident_id, schema_version, incident_number, environment,
                status, correlation_state, severity, severity_policy_version,
                started_at, last_seen_at, created_at, updated_at, revision,
                primary_service, affected_services, revision_fingerprint, aggregate_payload
            ) VALUES (
                $1,$2,'1.2',$3,'prod','open','finalized','critical','max-member-severity/v1',
                $4,$4,$4,$4,1,'checkout-api','["checkout-api"]'::jsonb,$5,$6
            )
            """,
            tenant_a,
            inc_id,
            inc_num,
            now,
            rev_fp,
            inc_payload,
        )
        await admin.execute(
            """
            INSERT INTO public.incident_publication_intents (
                tenant_id, incident_id, revision, schema_version,
                revision_fingerprint, intent_time, aggregate_payload
            ) VALUES ($1,$2,1,'1.2',$3,$4,$5)
            """,
            tenant_a,
            inc_id,
            rev_fp,
            now,
            inc_payload,
        )
        await admin.execute(
            """
            INSERT INTO public.incident_publication_dispatches (
                tenant_id, incident_id, revision, revision_fingerprint,
                publication_contract_version, envelope_schema_version, handoff_schema_version,
                event_id, publication_fingerprint, handoff_id, handoff_fingerprint,
                topology_id, topology_version, topology_snapshot_fingerprint,
                correlation_policy_version, correlation_config_fingerprint,
                intent_time, kafka_topic, kafka_key, kafka_value, kafka_headers_json,
                wire_record_bytes, created_at, dispatch_state, attempt_count, updated_at
            ) VALUES (
                $1,$2,1,$3,
                'incident-publication/1.0','1.0','phase5-investigation-handoff/1.0',
                $4,$5,$6,$7,
                $8,'v1',$9,
                'corr/v1',$10,
                $11,'aegis.incidents',$12,$13,'[["schema","1.0"]]'::jsonb,
                $14,$11,'pending',0,$11
            )
            """,
            tenant_a,
            inc_id,
            rev_fp,
            uuid4(),
            pub_fp,
            handoff_id,
            handoff_fp,
            uuid4(),
            topo_fp,
            cfg_fp,
            now,
            kafka_key,
            kafka_value,
            len(kafka_key) + len(kafka_value),
        )
        await admin.execute(
            """
            INSERT INTO public.rca_context_snapshots (
                tenant_id, incident_id, incident_revision, context_fingerprint,
                schema_version, environment, incident_revision_fingerprint,
                handoff_fingerprint, evidence_count, provider_count, context_payload, created_at
            ) VALUES (
                $1,$2,1,$3,'rca-context/1.0','prod',$4,$5,1,1,$6,$7
            )
            """,
            tenant_a,
            inc_id,
            ctx_fp,
            rev_fp,
            handoff_fp,
            ctx_payload,
            now,
        )
        await admin.execute(
            """
            INSERT INTO public.rca_analyses (
                tenant_id, environment, incident_id, incident_revision,
                incident_revision_fingerprint, handoff_fingerprint, context_fingerprint,
                policy_fingerprint, algorithm_version, executed_source_bundle_sha256,
                analysis_id, generation, handoff_id, policy_version, code_revision,
                input_schema_version, input_payload, registered_at
            ) VALUES (
                $1,'prod',$2,1,
                $3,$4,$5,
                $6,'rca-alg/1.0',$7,
                $8,1,$9,'rca-pol/1.0',$10,
                'rca-input/1.0',$11,$12
            )
            """,
            tenant_a,
            inc_id,
            rev_fp,
            handoff_fp,
            ctx_fp,
            "1" * 64,
            "2" * 64,
            analysis_id,
            handoff_id,
            "a" * 40,
            rca_in_payload,
            now,
        )

        # Snapshot 1: Populated baseline at 20261210_0005
        snap_0005_before = await _snapshot_inherited_catalog_and_data(admin)
        app_tables_0005 = [
            t["table_name"]
            for t in snap_0005_before["tables"]
            if t["table_name"] != "alembic_version"
        ]
        assert len(app_tables_0005) == 19
        assert not any(t in app_tables_0005 for t in KB_TABLES)

        # Upgrade 0005 -> 0006 BEFORE any runtime grant: verify ZERO inherited ACL/grant/table changes from 0006!
        await _run_alembic(alembic_url, "upgrade", "20261223_0006")
        snap_0006_pre_grant = await _snapshot_inherited_catalog_and_data(admin)
        inherited_tables_0006 = [
            t for t in snap_0006_pre_grant["tables"] if t["table_name"] not in KB_TABLES
        ]
        assert inherited_tables_0006 == snap_0005_before["tables"]
        assert (
            snap_0006_pre_grant["inherited_row_hashes"]
            == snap_0005_before["inherited_row_hashes"]
        )
        assert (
            snap_0006_pre_grant["publication_bytes"]
            == snap_0005_before["publication_bytes"]
        )

        await _grant_least_privilege(
            admin, db_name=env["db_name"], role_name=env["role_name"]
        )
        snap_0006_up = await _snapshot_inherited_catalog_and_data(admin)
        app_tables_0006 = [
            t["table_name"]
            for t in snap_0006_up["tables"]
            if t["table_name"] != "alembic_version"
        ]
        assert len(app_tables_0006) == 24
        assert set(KB_TABLES).issubset(set(app_tables_0006))

        async def _db_now() -> datetime:
            async with env["engine"].connect() as conn:
                return (
                    (await conn.execute(text("SELECT pg_catalog.clock_timestamp()")))
                    .scalar_one()
                    .astimezone(timezone.utc)
                )

        port = _IntegrationVerificationPort(_db_now)
        svc = KnowledgeMetadataService(
            lambda: AsyncSession(env["engine"], expire_on_commit=False),
            verification_port=port,
        )
        seed = _build_seed_inputs(svc, tenant_id=tenant_a, key="rb/mig-rt")
        await svc.admit_source(tenant_id=tenant_a, request=seed["source_input"])
        await svc.admit_document_revision(tenant_id=tenant_a, request=seed["doc_input"])
        await svc.admit_chunk(tenant_id=tenant_a, request=seed["chunk_input"])
        st = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seed["doc_id"],),
                eligible_chunk_ids=(seed["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=await _db_now(),
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-mig",
            ),
        )
        assert st.generation.claim_token is not None
        ver = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st.generation.contract.corpus_generation_id,
            expected_claim_token=st.generation.claim_token,
            expected_state_revision=0,
        )
        await svc.activate_generation(
            tenant_id=tenant_a,
            request=ActivateGenerationInput(
                corpus_generation_id=st.generation.contract.corpus_generation_id,
                expected_claim_token=st.generation.claim_token,
                expected_state_revision=ver.generation.state_revision,
            ),
        )
        await env["engine"].dispose()

        # Downgrade 0006 -> 0005: ALL KB objects removed; ALL inherited catalog/rows/publication bytes IDENTICAL!
        await _run_alembic(alembic_url, "downgrade", "20261210_0005")
        snap_0005_after = await _snapshot_inherited_catalog_and_data(admin)
        assert (
            snap_0005_after["inherited_row_hashes"]
            == snap_0005_before["inherited_row_hashes"]
        )
        assert (
            snap_0005_after["publication_bytes"]
            == snap_0005_before["publication_bytes"]
        )
        assert [t["table_name"] for t in snap_0005_after["tables"]] == [
            t["table_name"] for t in snap_0005_before["tables"]
        ]
        assert snap_0005_after["constraints"] == snap_0005_before["constraints"]
        assert snap_0005_after["indexes"] == snap_0005_before["indexes"]
        assert snap_0005_after["policies"] == snap_0005_before["policies"]
        assert snap_0005_after["triggers"] == snap_0005_before["triggers"]
        assert snap_0005_after["functions"] == snap_0005_before["functions"]

        # Re-upgrade 0005 -> 0006: KB objects cleanly recreated; inherited rows & publication bytes STILL IDENTICAL!
        await _run_alembic(alembic_url, "upgrade", "20261223_0006")
        snap_0006_reup = await _snapshot_inherited_catalog_and_data(admin)
        assert (
            snap_0006_reup["inherited_row_hashes"]
            == snap_0005_before["inherited_row_hashes"]
        )
        assert (
            snap_0006_reup["publication_bytes"] == snap_0005_before["publication_bytes"]
        )
        assert {t["table_name"] for t in snap_0006_reup["tables"]} == {
            t["table_name"] for t in snap_0006_up["tables"]
        }
        reup_fn_names = {f["name"] for f in snap_0006_reup["functions"]}
        assert set(KB_FUNCTIONS).issubset(reup_fn_names)

    # Part 2 (F49): Verify disposable DB & role cleanup ALSO succeeds on deliberate failure!
    leaked_db_name: str | None = None
    leaked_role_name: str | None = None
    with pytest.raises(RuntimeError, match="Deliberate F49 failure"):
        async with _disposable_pg16_env() as fail_env:
            leaked_db_name = fail_env["db_name"]
            leaked_role_name = fail_env["role_name"]
            raise RuntimeError("Deliberate F49 failure")

    assert leaked_db_name is not None and leaked_role_name is not None
    verify_maint = await asyncpg.connect(_resolve_admin_dsn(), timeout=10)
    try:
        assert (
            await verify_maint.fetchval(
                "SELECT count(*) FROM pg_database WHERE datname = $1", leaked_db_name
            )
            == 0
        )
        assert (
            await verify_maint.fetchval(
                "SELECT count(*) FROM pg_roles WHERE rolname = $1", leaked_role_name
            )
            == 0
        )
    finally:
        await verify_maint.close()
