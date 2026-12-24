"""Task 6.4-M1 — Reversible migration 20261223_0006 unit and live PG16 catalog tests."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from typing import Any
from urllib.parse import quote, unquote, urlsplit, urlunsplit
from uuid import UUID, uuid4

from alembic.config import Config
from alembic.script import ScriptDirectory
import asyncpg
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[2]
MIGRATION_PATH = (
    BACKEND_DIR
    / "migrations"
    / "versions"
    / "20261223_0006_phase6_knowledge_metadata.py"
)

EXPECTED_CHAIN: tuple[tuple[str, str | None], ...] = (
    ("20260918_0001", None),
    ("20261103_0002", "20260918_0001"),
    ("20261127_0003", "20261103_0002"),
    ("20261207_0004", "20261127_0003"),
    ("20261210_0005", "20261207_0004"),
    ("20261223_0006", "20261210_0005"),
)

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

KB_TRIGGERS: dict[str, set[str]] = {
    "kb_sources": {"trg_kb_sources_guard"},
    "kb_document_revisions": {"trg_kb_document_revisions_append"},
    "kb_chunks": {"trg_kb_chunks_append"},
    "kb_corpus_generations": {
        "trg_kb_corpus_generations_guard",
        "trg_kb_corpus_supersession_commit_guard",
    },
    "kb_generation_chunks": {"trg_kb_generation_chunks_append"},
}

INHERITED_SELECT_ONLY: tuple[str, ...] = (
    "tenants",
    "users",
    "tenant_memberships",
    "sessions",
    "incidents",
    "incident_publication_intents",
    "rca_analyses",
    "rca_analysis_results",
    "rca_analysis_supersessions",
    "rca_incident_targets",
)

KB_MUTABLE_COLUMNS: dict[str, tuple[str, ...]] = {
    "kb_sources": ("is_deleted", "deleted_at", "updated_at"),
    "kb_document_revisions": (),
    "kb_chunks": (),
    "kb_corpus_generations": (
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
    ),
    "kb_generation_chunks": (),
}

EXPECTED_TABLE_COUNTS: dict[str, tuple[int, int, int, int, int, int]] = {
    # (columns, checks, fks, uniques, explicit_non_constraint_indexes, triggers)
    "kb_sources": (10, 6, 1, 1, 0, 1),
    "kb_document_revisions": (20, 8, 2, 1, 0, 1),
    "kb_chunks": (14, 6, 2, 1, 0, 1),
    "kb_corpus_generations": (38, 17, 1, 2, 3, 2),
    "kb_generation_chunks": (5, 1, 3, 0, 1, 1),
}

POLICY_FP = "125d166e07d490f4838dcdb93d29ab505f31d55e1ff661c85073244e4e7b0d73"
REDACTION_FP = "29d5060316dc28b9025d7c5d54df2f065982c41bc75941a865e8dab3a8cd0f98"
CHUNK_FP = "71e1ea100525cec8ed60f48b0f3473c929aee415dac3da4a56988e912b9e7e11"
INDEX_FP = "715b756853458c553bc7894a6941e9b4c4f5596b37d5603944fb3d7c80f4e93f"
EMBED_REV = "5617a9f61b028005a4858fdac845db406aefb181"
ARTIFACT_SHA = "a" * 64


# ============================================================================
# PURE / STATIC MIGRATION CHAIN & SOURCE INVARIANT TESTS
# ============================================================================


def test_migration_0006_linear_chain_and_single_head() -> None:
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    scripts = ScriptDirectory.from_config(config)

    assert scripts.get_heads() == ["20261223_0006"]
    assert scripts.get_bases() == ["20260918_0001"]

    chain = list(reversed(list(scripts.walk_revisions())))
    observed = tuple((rev.revision, rev.down_revision) for rev in chain)
    assert observed == EXPECTED_CHAIN

    rev_0006 = scripts.get_revision("20261223_0006")
    assert rev_0006 is not None
    assert not rev_0006.branch_labels
    assert not rev_0006.dependencies
    assert callable(rev_0006.module.upgrade)
    assert callable(rev_0006.module.downgrade)


def test_migration_0006_static_safety_and_d1_r1_hardening_invariants() -> None:
    source = MIGRATION_PATH.read_text(encoding="utf-8")
    code_only = "\n".join(
        line for line in source.splitlines() if not line.lstrip().startswith("#")
    )

    # Never uses CASCADE, SECURITY DEFINER, role provisioning, or extension DDL
    assert "CASCADE" not in code_only
    assert "SECURITY DEFINER" not in code_only
    assert "CREATE ROLE" not in code_only
    assert "CREATE EXTENSION" not in code_only
    assert "DROP EXTENSION" not in code_only
    assert "GRANT " not in code_only

    # D1-R1 NB-D1-01: search_path-safe pg_catalog.sha256, zero unqualified digest(...)
    assert "digest(" not in source
    assert source.count("pg_catalog.sha256(") >= 6

    # D1-R1 NB-D1-02: exact 1..300 second claim lease bounds in ck_kb_gen_claim
    assert "claim_expires_at >= claimed_at + interval '1 second'" in source
    assert "claim_expires_at <= claimed_at + interval '300 seconds'" in source

    # Reverse-dependency drop order in downgrade() and functions dropped after tables
    downgrade_src = source.split("def downgrade() -> None:", 1)[1]
    drop_positions = [
        downgrade_src.index(f'op.drop_table("{tbl}"') for tbl in reversed(KB_TABLES)
    ]
    assert drop_positions == sorted(drop_positions)
    last_table_drop = drop_positions[-1]
    for fn in KB_FUNCTIONS:
        assert (
            downgrade_src.index(f"DROP FUNCTION IF EXISTS public.{fn}()")
            > last_table_drop
        )


# ============================================================================
# LIVE POSTGRESQL 16 HELPERS
# ============================================================================


def _resolve_admin_dsn() -> str:
    for key in (
        "M1_POSTGRES_ADMIN_DSN",
        "S1_R2_POSTGRES_ADMIN_DSN",
        "S1_POSTGRES_ADMIN_DSN",
        "P1_POSTGRES_ADMIN_DSN",
    ):
        value = os.environ.get(key)
        if value:
            parsed = urlsplit(value)
            assert parsed.hostname in (
                "localhost",
                "127.0.0.1",
                "::1",
            ), "Refusing non-local PostgreSQL admin DSN"
            assert (
                parsed.path == "/postgres"
            ), "Admin DSN must target maintenance DB /postgres"
            return value
    pytest.fail(
        "M1_POSTGRES_ADMIN_DSN is required for live PostgreSQL 16 migration integration tests."
    )


def _ident(name: str) -> str:
    assert re.fullmatch(r"[a-z_][a-z0-9_]*", name)
    return f'"{name}"'


def _make_dsn(
    base: str,
    db: str,
    *,
    user: str | None = None,
    password: str | None = None,
    alembic: bool = False,
) -> str:
    parsed = urlsplit(base)
    u = quote(user if user is not None else unquote(parsed.username or ""), safe="")
    pw = quote(
        password if password is not None else unquote(parsed.password or ""), safe=""
    )
    host = parsed.hostname or "localhost"
    if ":" in host:
        host = f"[{host}]"
    scheme = "postgresql+asyncpg" if alembic else "postgresql"
    return urlunsplit(
        (scheme, f"{u}:{pw}@{host}:{parsed.port or 5432}", f"/{db}", parsed.query, "")
    )


def _run_alembic(db_url: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["DATABASE_URL"] = db_url
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", "-m", "alembic", *args],
        cwd=BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def _snapshot_catalog(conn: asyncpg.Connection) -> dict[str, Any]:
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
        columns = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT c.relname AS table_name,
                       a.attnum AS ordinal,
                       a.attname AS name,
                       format_type(a.atttypid, a.atttypmod) AS data_type,
                       a.attnotnull AS not_null,
                       pg_get_expr(d.adbin, d.adrelid) AS default_expr
                  FROM pg_attribute a
                  JOIN pg_class c ON c.oid = a.attrelid
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                  LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
                 WHERE n.nspname = 'public'
                   AND c.relkind IN ('r', 'p')
                   AND a.attnum > 0
                   AND NOT a.attisdropped
                 ORDER BY c.relname, a.attnum
                """
            )
        ]
        constraints = [
            dict(r)
            for r in await conn.fetch(
                """
                SELECT c.relname AS table_name,
                       con.conname AS name,
                       con.contype::text AS kind,
                       pg_get_constraintdef(con.oid, true) AS definition,
                       con.convalidated AS validated,
                       con.condeferrable AS deferrable,
                       con.condeferred AS deferred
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
                SELECT c.relname AS table_name, t.tgname AS name, t.tgenabled AS enabled,
                       p.proname AS function_name, pg_get_triggerdef(t.oid, true) AS definition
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
                       pg_get_functiondef(p.oid) AS definition,
                       p.prosecdef AS security_definer,
                       p.provolatile::text AS volatility,
                       p.proacl::text AS acl
                  FROM pg_proc p
                  JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = 'public'
                   AND p.proname NOT LIKE 'pg_%'
                 ORDER BY p.proname, pg_get_function_identity_arguments(p.oid)
                """
            )
        ]
        extensions = [
            dict(r)
            for r in await conn.fetch(
                "SELECT extname AS name, extversion AS version FROM pg_extension ORDER BY extname"
            )
        ]
        versions = [
            r["version_num"]
            for r in await conn.fetch(
                "SELECT version_num FROM public.alembic_version ORDER BY version_num"
            )
        ]
        row_hashes: dict[str, dict[str, Any]] = {}
        for t in tables:
            tbl = t["table_name"]
            recs = await conn.fetch(
                f"SELECT to_jsonb(x)::text AS payload FROM public.{_ident(tbl)} AS x ORDER BY to_jsonb(x)::text"
            )
            payload_bytes = _canonical_json_bytes(
                {"rows": [r["payload"] for r in recs]}
            )
            row_hashes[tbl] = {"count": len(recs), "sha256": _sha256_hex(payload_bytes)}

    return {
        "alembic_versions": versions,
        "tables": tables,
        "columns": columns,
        "constraints": constraints,
        "indexes": indexes,
        "policies": policies,
        "triggers": triggers,
        "functions": functions,
        "extensions": extensions,
        "row_hashes": row_hashes,
    }


async def _grant_phase6_least_privilege(
    admin: asyncpg.Connection, *, db_name: str, role_name: str
) -> None:
    await admin.execute(
        f"REVOKE CONNECT, TEMPORARY ON DATABASE {_ident(db_name)} FROM PUBLIC"
    )
    await admin.execute(
        f"GRANT CONNECT ON DATABASE {_ident(db_name)} TO {_ident(role_name)}"
    )
    await admin.execute(f"GRANT USAGE ON SCHEMA public TO {_ident(role_name)}")
    await admin.execute(
        "GRANT SELECT ON TABLE "
        + ", ".join(f"public.{_ident(t)}" for t in INHERITED_SELECT_ONLY)
        + f" TO {_ident(role_name)}"
    )
    for tbl in KB_TABLES:
        await admin.execute(
            f"GRANT SELECT, INSERT ON TABLE public.{_ident(tbl)} TO {_ident(role_name)}"
        )
        mut_cols = KB_MUTABLE_COLUMNS[tbl]
        if mut_cols:
            cols_sql = ", ".join(_ident(c) for c in mut_cols)
            await admin.execute(
                f"GRANT UPDATE ({cols_sql}) ON TABLE public.{_ident(tbl)} TO {_ident(role_name)}"
            )


async def _lock_tenant(conn: asyncpg.Connection, tenant_id: UUID) -> None:
    await conn.execute(
        "SELECT pg_advisory_xact_lock(hashtext('aegisops:phase6:kb:tenant/v1'), hashtext($1))",
        str(tenant_id),
    )


async def _bind_tenant(conn: asyncpg.Connection, tenant_id: UUID) -> None:
    bound = await conn.fetchval(
        "SELECT set_config('app.current_tenant_id', $1, true)", str(tenant_id)
    )
    assert bound == str(tenant_id)


async def _bind_cas(
    conn: asyncpg.Connection, *, state_revision: int, claim_token: UUID | None = None
) -> None:
    await conn.execute(
        "SELECT set_config('app.kb_expected_state_revision', $1, true)",
        str(state_revision),
    )
    if claim_token is not None:
        await conn.execute(
            "SELECT set_config('app.kb_expected_claim_token', $1, true)",
            str(claim_token),
        )


def _make_verification_receipt(
    *,
    tenant_id: UUID,
    generation_id: UUID,
    epoch: int,
    claim_token: UUID,
    attempt_count: int,
    manifest_fp: str,
    chunk_ids: list[UUID],
    verified_at: datetime,
) -> tuple[bytes, str]:
    sorted_ids_json = json.dumps(
        sorted(str(cid) for cid in chunk_ids), separators=(",", ":")
    ).encode("utf-8")
    receipt = {
        "schema_version": "phase6-kb-verification-receipt/1.0",
        "tenant_id": str(tenant_id),
        "corpus_generation_id": str(generation_id),
        "activation_epoch": epoch,
        "claim_token": str(claim_token),
        "attempt_count": attempt_count,
        "manifest_fingerprint": manifest_fp,
        "knowledge_policy_fingerprint": POLICY_FP,
        "embedding_model_id": "BAAI/bge-m3",
        "embedding_revision": EMBED_REV,
        "embedding_artifact_sha256": ARTIFACT_SHA,
        "embedding_dimension": 1024,
        "index_config_fingerprint": INDEX_FP,
        "verified_chunk_count": len(chunk_ids),
        "verified_chunk_ids_sha256": _sha256_hex(sorted_ids_json),
        "verified_at_utc": verified_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verification_evidence_sha256": "b" * 64,
    }
    raw = _canonical_json_bytes(receipt)
    return raw, _sha256_hex(raw)


# ============================================================================
# LIVE POSTGRESQL 16 REVERSIBLE MIGRATION & GUARD SMOKE INTEGRATION TEST
# ============================================================================


@pytest.mark.integration
@pytest.mark.asyncio
async def test_migration_0006_roundtrip_catalog_rls_grants_and_guards() -> None:
    """Verify F01/F02/F03/F14/F15/F16/F17/F42/F52/F54 + NB-D1-01/02 on live PG16."""
    base_dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_m1_kb_{suffix}"
    role_name = f"aegisops_m1_kb_rt_{suffix}"
    role_pw = secrets.token_hex(24)

    maint = await asyncpg.connect(base_dsn, timeout=10)
    admin: asyncpg.Connection | None = None
    rt: asyncpg.Connection | None = None
    created = False
    try:
        server_ver = await maint.fetchval("SHOW server_version")
        assert server_ver.startswith("16."), server_ver
        assert not await maint.fetchval(
            "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)", db_name
        )
        assert not await maint.fetchval(
            "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = $1)", role_name
        )
        created = True
        await maint.execute(f"CREATE DATABASE {_ident(db_name)} TEMPLATE template0")
        await maint.execute(
            f"CREATE ROLE {_ident(role_name)} LOGIN PASSWORD '{role_pw}' "
            "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION"
        )

        alembic_url = _make_dsn(base_dsn, db_name, alembic=True)
        admin = await asyncpg.connect(_make_dsn(base_dsn, db_name), timeout=10)

        # 1. F01/F03: Upgrade explicitly to 0005, seed inherited tenants, snapshot 0005 catalog
        up_0005 = await asyncio.to_thread(
            _run_alembic, alembic_url, "upgrade", "20261210_0005"
        )
        assert up_0005.returncode == 0, up_0005.stdout + up_0005.stderr

        plan_id = await admin.fetchval(
            "SELECT id FROM public.plans ORDER BY id LIMIT 1"
        )
        tenant_a = UUID("f6400000-0000-4000-8000-000000000001")
        tenant_b = UUID("f6400000-0000-4000-8000-000000000002")
        async with admin.transaction():
            await admin.execute(
                "INSERT INTO public.tenants(id, name, slug, plan_id) VALUES($1, $2, $3, $4)",
                tenant_a,
                "M1 Tenant A",
                f"m1-tenant-a-{suffix}",
                plan_id,
            )
            await admin.execute(
                "INSERT INTO public.tenants(id, name, slug, plan_id) VALUES($1, $2, $3, $4)",
                tenant_b,
                "M1 Tenant B",
                f"m1-tenant-b-{suffix}",
                plan_id,
            )

        cat_0005 = await _snapshot_catalog(admin)
        assert cat_0005["alembic_versions"] == ["20261210_0005"]
        inherited_tables = {t["table_name"] for t in cat_0005["tables"]}
        assert len(inherited_tables - {"alembic_version"}) == 19
        assert inherited_tables.isdisjoint(KB_TABLES)

        # 2. F01/F03: Upgrade 0005 -> 0006 (production role aegisops_phase6_runtime absent!)
        assert not await maint.fetchval(
            "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = 'aegisops_phase6_runtime')"
        )
        up_0006 = await asyncio.to_thread(_run_alembic, alembic_url, "upgrade", "head")
        assert up_0006.returncode == 0, up_0006.stdout + up_0006.stderr

        cat_0006 = await _snapshot_catalog(admin)
        assert cat_0006["alembic_versions"] == ["20261223_0006"]
        all_tables_0006 = {t["table_name"] for t in cat_0006["tables"]}
        assert all_tables_0006 == inherited_tables | set(KB_TABLES)
        assert len(all_tables_0006 - {"alembic_version"}) == 24

        # Inherited catalog and populated rows MUST be 100% identical after upgrade
        for group in (
            "tables",
            "columns",
            "constraints",
            "indexes",
            "policies",
            "triggers",
        ):
            assert [
                r for r in cat_0006[group] if r["table_name"] in inherited_tables
            ] == cat_0005[group], group
        assert [
            r for r in cat_0006["functions"] if r["name"] not in KB_FUNCTIONS
        ] == cat_0005["functions"]
        assert cat_0006["extensions"] == cat_0005["extensions"]
        for tbl in inherited_tables - {"alembic_version"}:
            assert cat_0006["row_hashes"][tbl] == cat_0005["row_hashes"][tbl], tbl

        # Exact new KB objects, counts, FORCE RLS, triggers, functions, PUBLIC ACL revocations
        kb_funcs = {
            f["name"]: f for f in cat_0006["functions"] if f["name"] in KB_FUNCTIONS
        }
        assert set(kb_funcs) == set(KB_FUNCTIONS)
        for fn_name, fn in kb_funcs.items():
            assert fn["security_definer"] is False, fn_name
            assert fn["volatility"] == "v", fn_name

        for tbl in KB_TABLES:
            t_meta = next(t for t in cat_0006["tables"] if t["table_name"] == tbl)
            assert t_meta["rls_enabled"] is True and t_meta["rls_forced"] is True, tbl
            pols = [p for p in cat_0006["policies"] if p["table_name"] == tbl]
            assert len(pols) == 1 and pols[0]["name"] == f"pol_{tbl}_tenant"
            assert pols[0]["qual"] == pols[0]["with_check"]
            trgs = {t["name"] for t in cat_0006["triggers"] if t["table_name"] == tbl}
            assert trgs == KB_TRIGGERS[tbl], tbl
            cols = [c for c in cat_0006["columns"] if c["table_name"] == tbl]
            checks = [
                c
                for c in cat_0006["constraints"]
                if c["table_name"] == tbl and c["kind"] == "c"
            ]
            fks = [
                c
                for c in cat_0006["constraints"]
                if c["table_name"] == tbl and c["kind"] == "f"
            ]
            uqs = [
                c
                for c in cat_0006["constraints"]
                if c["table_name"] == tbl and c["kind"] == "u"
            ]
            con_names = {
                c["name"] for c in cat_0006["constraints"] if c["table_name"] == tbl
            }
            explicit_idxs = [
                i
                for i in cat_0006["indexes"]
                if i["table_name"] == tbl and i["name"] not in con_names
            ]
            assert (
                len(cols),
                len(checks),
                len(fks),
                len(uqs),
                len(explicit_idxs),
                len(trgs),
            ) == EXPECTED_TABLE_COUNTS[tbl], tbl

        # Verify deferred supersession trigger and partial unique active index
        sup_trg = next(
            t
            for t in cat_0006["triggers"]
            if t["name"] == "trg_kb_corpus_supersession_commit_guard"
        )
        assert "DEFERRABLE INITIALLY DEFERRED" in sup_trg["definition"]
        active_idx = next(
            i
            for i in cat_0006["indexes"]
            if i["name"] == "uq_kb_corpus_gen_one_active_per_tenant"
        )
        assert (
            "CREATE UNIQUE INDEX" in active_idx["definition"]
            and "ACTIVE" in active_idx["definition"]
        )

        # 3. F02: Reversible downgrade 0006 -> 0005 and re-upgrade 0005 -> 0006
        down_0005 = await asyncio.to_thread(
            _run_alembic, alembic_url, "downgrade", "20261210_0005"
        )
        assert down_0005.returncode == 0, down_0005.stdout + down_0005.stderr
        cat_down = await _snapshot_catalog(admin)
        assert cat_down == cat_0005

        reup_0006 = await asyncio.to_thread(
            _run_alembic, alembic_url, "upgrade", "head"
        )
        assert reup_0006.returncode == 0, reup_0006.stdout + reup_0006.stderr
        cat_reup = await _snapshot_catalog(admin)
        assert cat_reup == cat_0006

        # 4. Least-privilege runtime role, FORCE RLS, guards, lifecycle & deferred supersession smoke
        await _grant_phase6_least_privilege(admin, db_name=db_name, role_name=role_name)
        rt = await asyncpg.connect(
            _make_dsn(base_dsn, db_name, user=role_name, password=role_pw), timeout=10
        )

        flags = dict(
            await rt.fetchrow(
                "SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolinherit, rolcanlogin, rolreplication "
                "FROM pg_roles WHERE rolname = current_user"
            )
        )
        assert flags == {
            "rolsuper": False,
            "rolbypassrls": False,
            "rolcreatedb": False,
            "rolcreaterole": False,
            "rolinherit": False,
            "rolcanlogin": True,
            "rolreplication": False,
        }

        # Verify zero PUBLIC execute on guard functions and exact KB table/column privileges
        for fn_name in KB_FUNCTIONS:
            assert not await rt.fetchval(
                "SELECT has_function_privilege(current_user, $1, 'EXECUTE')",
                f"public.{fn_name}()",
            )
        for tbl in KB_TABLES:
            assert await rt.fetchval(
                "SELECT has_table_privilege(current_user, $1, 'SELECT')",
                f"public.{tbl}",
            )
            assert await rt.fetchval(
                "SELECT has_table_privilege(current_user, $1, 'INSERT')",
                f"public.{tbl}",
            )
            for forbidden in ("UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                assert not await rt.fetchval(
                    "SELECT has_table_privilege(current_user, $1, $2)",
                    f"public.{tbl}",
                    forbidden,
                ), (tbl, forbidden)

        now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
        src_a = uuid4()
        src_b = uuid4()
        doc_a = uuid4()
        chk_a = uuid4()

        # F52: INSERT without tenant advisory lock fails with SQLSTATE 55000
        with pytest.raises(asyncpg.PostgresError) as exc_nolock:
            async with rt.transaction():
                await _bind_tenant(rt, tenant_a)
                await rt.execute(
                    """
                    INSERT INTO public.kb_sources(
                        tenant_id, source_id, source_type, canonical_source_key, title, created_at, updated_at
                    ) VALUES($1, $2, 'sanitized_operational_note', 'notes/a', 'Note A', $3, $3)
                    """,
                    tenant_a,
                    src_a,
                    now,
                )
        assert exc_nolock.value.sqlstate == "55000"

        # F14: Cross-tenant INSERT with tenant A context fails RLS WITH CHECK (42501)
        with pytest.raises(asyncpg.InsufficientPrivilegeError) as exc_rls:
            async with rt.transaction():
                await _bind_tenant(rt, tenant_a)
                await _lock_tenant(rt, tenant_b)
                await rt.execute(
                    """
                    INSERT INTO public.kb_sources(
                        tenant_id, source_id, source_type, canonical_source_key, title, created_at, updated_at
                    ) VALUES($1, $2, 'sanitized_operational_note', 'notes/b', 'Note B', $3, $3)
                    """,
                    tenant_b,
                    src_b,
                    now,
                )
        assert exc_rls.value.sqlstate == "42501"

        # Valid inserts + NB-D1-01 search_path='' resilience + Unicode codepoint chunk slice
        canonical_text = "Caf\u00e9 observation. Queue stable."
        canonical_bytes = canonical_text.encode("utf-8")
        assert len(canonical_bytes) == 32 and len(canonical_text) == 31
        doc_sha = _sha256_hex(canonical_bytes)
        src_elig = _canonical_json_bytes(
            {"schema_version": "phase6-kb-source-eligibility/1.0"}
        )
        src_elig_sha = _sha256_hex(src_elig)
        chunk_text = "Queue stable."
        chunk_sha = _sha256_hex(chunk_text.encode("utf-8"))

        async with rt.transaction():
            await _bind_tenant(rt, tenant_a)
            await _lock_tenant(rt, tenant_a)
            # Test empty search_path resilience for pg_catalog.sha256 CHECK constraints
            await rt.execute("SET LOCAL search_path = ''")
            await rt.execute(
                """
                INSERT INTO public.kb_sources(
                    tenant_id, source_id, source_type, canonical_source_key, title, created_at, updated_at
                ) VALUES($1, $2, 'sanitized_operational_note', 'notes/cafe-a', 'Note A', $3, $3)
                """,
                tenant_a,
                src_a,
                now,
            )
            await rt.execute(
                """
                INSERT INTO public.kb_document_revisions(
                    tenant_id, document_revision_id, source_id, source_revision,
                    content_sha256, raw_source_sha256, redaction_policy_fingerprint,
                    knowledge_policy_fingerprint, byte_length, sanitized_content_bytes,
                    tokenizer_revision, created_at, reviewed_at, available_at,
                    eligibility_receipt_bytes, eligibility_receipt_sha256
                ) VALUES($1,$2,$3,'rev-1',$4,$4,$5,$6,$7,$8,$9,$10,$10,$10,$11,$12)
                """,
                tenant_a,
                doc_a,
                src_a,
                doc_sha,
                REDACTION_FP,
                POLICY_FP,
                len(canonical_bytes),
                canonical_bytes,
                EMBED_REV,
                now,
                src_elig,
                src_elig_sha,
            )
            await rt.execute(
                """
                INSERT INTO public.kb_chunks(
                    tenant_id, chunk_id, document_revision_id, chunk_policy_fingerprint,
                    chunk_index, char_start, char_end, section_path, token_count,
                    tokenizer_revision, embedding_revision, chunk_text, chunk_text_sha256
                ) VALUES($1,$2,$3,$4,0,18,31,'observations',5,$5,$5,$6,$7)
                """,
                tenant_a,
                chk_a,
                doc_a,
                CHUNK_FP,
                EMBED_REV,
                chunk_text,
                chunk_sha,
            )

        # F15: Document referencing foreign/missing source raises guard 55000
        with pytest.raises(asyncpg.PostgresError) as exc_fk_guard:
            async with rt.transaction():
                await _bind_tenant(rt, tenant_a)
                await _lock_tenant(rt, tenant_a)
                await rt.execute(
                    """
                    INSERT INTO public.kb_document_revisions(
                        tenant_id, document_revision_id, source_id, source_revision,
                        content_sha256, raw_source_sha256, redaction_policy_fingerprint,
                        knowledge_policy_fingerprint, byte_length, sanitized_content_bytes,
                        tokenizer_revision, created_at, reviewed_at, available_at,
                        eligibility_receipt_bytes, eligibility_receipt_sha256
                    ) VALUES($1,$2,$3,'rev-foreign',$4,$4,$5,$6,$7,$8,$9,$10,$10,$10,$11,$12)
                    """,
                    tenant_a,
                    uuid4(),
                    src_b,
                    doc_sha,
                    REDACTION_FP,
                    POLICY_FP,
                    len(canonical_bytes),
                    canonical_bytes,
                    EMBED_REV,
                    now,
                    src_elig,
                    src_elig_sha,
                )
        assert exc_fk_guard.value.sqlstate == "55000"

        # F16 / F17: Ungranted DELETE fails 42501 for runtime; owner DELETE fails guard 55000
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            async with rt.transaction():
                await _bind_tenant(rt, tenant_a)
                await rt.execute(
                    "DELETE FROM public.kb_chunks WHERE chunk_id = $1", chk_a
                )
        with pytest.raises(asyncpg.PostgresError) as exc_owner_del:
            async with admin.transaction():
                await _bind_tenant(admin, tenant_a)
                await _lock_tenant(admin, tenant_a)
                await admin.execute(
                    "DELETE FROM public.kb_chunks WHERE chunk_id = $1", chk_a
                )
        assert exc_owner_del.value.sqlstate == "55000"

        # F54 & NB-D1-02: Genesis ACTIVE fails 55000; <1s claim lease fails CHECK 23514
        gen_1 = uuid4()
        gen_2 = uuid4()
        job_1 = uuid4()
        job_2 = uuid4()
        tok_1 = uuid4()
        tok_2 = uuid4()
        manifest_fp = "c" * 64
        gen_elig = _canonical_json_bytes(
            {"schema_version": "phase6-kb-corpus-eligibility/1.0"}
        )
        gen_elig_sha = _sha256_hex(gen_elig)

        with pytest.raises(asyncpg.CheckViolationError):
            async with rt.transaction():
                await _bind_tenant(rt, tenant_a)
                await _lock_tenant(rt, tenant_a)
                db_now = await rt.fetchval("SELECT clock_timestamp()")
                await rt.execute(
                    """
                    INSERT INTO public.kb_corpus_generations(
                        tenant_id, corpus_generation_id, ingestion_job_id, activation_epoch,
                        state, state_revision, eligible_document_revision_ids, eligible_chunk_ids,
                        eligible_chunk_count, corpus_document_bytes, corpus_chunk_bytes,
                        knowledge_policy_fingerprint, chunk_policy_fingerprint, tokenizer_revision,
                        embedding_model_id, embedding_revision, embedding_artifact_sha256,
                        embedding_dimension, index_config_fingerprint, corpus_manifest_fingerprint,
                        eligibility_cutoff, eligibility_receipt_bytes, eligibility_receipt_sha256,
                        created_at, updated_at, attempt_count, claim_token, claimed_by,
                        claimed_at, claim_expires_at
                    ) VALUES(
                        $1,$2,$3,1,'STAGING',0,$4,$5,1,$6,$7,$8,$9,$10,'BAAI/bge-m3',$10,$11,
                        1024,$12,$13,$14,$15,$16,$14,$14,1,$17,'worker-1',$14,$18
                    )
                    """,
                    tenant_a,
                    gen_1,
                    job_1,
                    [doc_a],
                    [chk_a],
                    len(canonical_bytes),
                    len(chunk_text.encode("utf-8")),
                    POLICY_FP,
                    CHUNK_FP,
                    EMBED_REV,
                    ARTIFACT_SHA,
                    INDEX_FP,
                    manifest_fp,
                    db_now,
                    gen_elig,
                    gen_elig_sha,
                    tok_1,
                    db_now + timedelta(milliseconds=500),
                )

        # Stage epoch 1 -> VERIFYING -> ACTIVE under least-privilege runtime role
        async with rt.transaction():
            await _bind_tenant(rt, tenant_a)
            await _lock_tenant(rt, tenant_a)
            db_now = await rt.fetchval("SELECT clock_timestamp()")
            await rt.execute(
                """
                INSERT INTO public.kb_corpus_generations(
                    tenant_id, corpus_generation_id, ingestion_job_id, activation_epoch,
                    state, state_revision, eligible_document_revision_ids, eligible_chunk_ids,
                    eligible_chunk_count, corpus_document_bytes, corpus_chunk_bytes,
                    knowledge_policy_fingerprint, chunk_policy_fingerprint, tokenizer_revision,
                    embedding_model_id, embedding_revision, embedding_artifact_sha256,
                    embedding_dimension, index_config_fingerprint, corpus_manifest_fingerprint,
                    eligibility_cutoff, eligibility_receipt_bytes, eligibility_receipt_sha256,
                    created_at, updated_at, attempt_count, claim_token, claimed_by,
                    claimed_at, claim_expires_at
                ) VALUES(
                    $1,$2,$3,1,'STAGING',0,$4,$5,1,$6,$7,$8,$9,$10,'BAAI/bge-m3',$10,$11,
                    1024,$12,$13,$14,$15,$16,$14,$14,1,$17,'worker-1',$14,$18
                )
                """,
                tenant_a,
                gen_1,
                job_1,
                [doc_a],
                [chk_a],
                len(canonical_bytes),
                len(chunk_text.encode("utf-8")),
                POLICY_FP,
                CHUNK_FP,
                EMBED_REV,
                ARTIFACT_SHA,
                INDEX_FP,
                manifest_fp,
                db_now,
                gen_elig,
                gen_elig_sha,
                tok_1,
                db_now + timedelta(seconds=60),
            )
            await _bind_cas(rt, state_revision=0, claim_token=tok_1)
            await rt.execute(
                """
                INSERT INTO public.kb_generation_chunks(
                    tenant_id, corpus_generation_id, chunk_id, created_at, vector_indexed_at
                ) VALUES($1, $2, $3, $4, NULL)
                """,
                tenant_a,
                gen_1,
                chk_a,
                db_now,
            )
            v_at = await rt.fetchval("SELECT clock_timestamp()")
            rec1_bytes, rec1_sha = _make_verification_receipt(
                tenant_id=tenant_a,
                generation_id=gen_1,
                epoch=1,
                claim_token=tok_1,
                attempt_count=1,
                manifest_fp=manifest_fp,
                chunk_ids=[chk_a],
                verified_at=v_at,
            )
            await rt.execute(
                """
                UPDATE public.kb_corpus_generations
                   SET state = 'VERIFYING',
                       state_revision = 1,
                       verified_at = $3,
                       verified_chunk_count = 1,
                       verification_receipt_bytes = $4,
                       verification_receipt_sha256 = $5,
                       updated_at = $3
                 WHERE tenant_id = $1 AND corpus_generation_id = $2
                """,
                tenant_a,
                gen_1,
                v_at,
                rec1_bytes,
                rec1_sha,
            )
            await _bind_cas(rt, state_revision=1, claim_token=tok_1)
            act_at = await rt.fetchval("SELECT clock_timestamp()")
            await rt.execute(
                """
                UPDATE public.kb_corpus_generations
                   SET state = 'ACTIVE',
                       state_revision = 2,
                       claim_token = NULL,
                       claimed_by = NULL,
                       claimed_at = NULL,
                       claim_expires_at = NULL,
                       activated_at = $3,
                       updated_at = $3
                 WHERE tenant_id = $1 AND corpus_generation_id = $2
                """,
                tenant_a,
                gen_1,
                act_at,
            )

        # F42: Standalone supersession without higher ACTIVE fails deferred commit guard (55000)
        with pytest.raises(asyncpg.PostgresError) as exc_orphan_sup:
            async with rt.transaction():
                await _bind_tenant(rt, tenant_a)
                await _lock_tenant(rt, tenant_a)
                await _bind_cas(rt, state_revision=2)
                sup_at = await rt.fetchval("SELECT clock_timestamp()")
                await rt.execute(
                    """
                    UPDATE public.kb_corpus_generations
                       SET state = 'SUPERSEDED', state_revision = 3, updated_at = $3
                     WHERE tenant_id = $1 AND corpus_generation_id = $2
                    """,
                    tenant_a,
                    gen_1,
                    sup_at,
                )
        assert exc_orphan_sup.value.sqlstate == "55000"

        # Atomic supersession (epoch 1 ACTIVE->SUPERSEDED, epoch 2 VERIFYING->ACTIVE) succeeds
        async with rt.transaction():
            await _bind_tenant(rt, tenant_a)
            await _lock_tenant(rt, tenant_a)
            db_now = await rt.fetchval("SELECT clock_timestamp()")
            await rt.execute(
                """
                INSERT INTO public.kb_corpus_generations(
                    tenant_id, corpus_generation_id, ingestion_job_id, activation_epoch,
                    state, state_revision, eligible_document_revision_ids, eligible_chunk_ids,
                    eligible_chunk_count, corpus_document_bytes, corpus_chunk_bytes,
                    knowledge_policy_fingerprint, chunk_policy_fingerprint, tokenizer_revision,
                    embedding_model_id, embedding_revision, embedding_artifact_sha256,
                    embedding_dimension, index_config_fingerprint, corpus_manifest_fingerprint,
                    eligibility_cutoff, eligibility_receipt_bytes, eligibility_receipt_sha256,
                    created_at, updated_at, attempt_count, claim_token, claimed_by,
                    claimed_at, claim_expires_at
                ) VALUES(
                    $1,$2,$3,2,'STAGING',0,$4,$5,1,$6,$7,$8,$9,$10,'BAAI/bge-m3',$10,$11,
                    1024,$12,$13,$14,$15,$16,$14,$14,1,$17,'worker-2',$14,$18
                )
                """,
                tenant_a,
                gen_2,
                job_2,
                [doc_a],
                [chk_a],
                len(canonical_bytes),
                len(chunk_text.encode("utf-8")),
                POLICY_FP,
                CHUNK_FP,
                EMBED_REV,
                ARTIFACT_SHA,
                INDEX_FP,
                manifest_fp,
                db_now,
                gen_elig,
                gen_elig_sha,
                tok_2,
                db_now + timedelta(seconds=60),
            )
            await _bind_cas(rt, state_revision=0, claim_token=tok_2)
            await rt.execute(
                "INSERT INTO public.kb_generation_chunks(tenant_id, corpus_generation_id, chunk_id, created_at, vector_indexed_at) "
                "VALUES($1, $2, $3, $4, NULL)",
                tenant_a,
                gen_2,
                chk_a,
                db_now,
            )
            v2_at = await rt.fetchval("SELECT clock_timestamp()")
            rec2_bytes, rec2_sha = _make_verification_receipt(
                tenant_id=tenant_a,
                generation_id=gen_2,
                epoch=2,
                claim_token=tok_2,
                attempt_count=1,
                manifest_fp=manifest_fp,
                chunk_ids=[chk_a],
                verified_at=v2_at,
            )
            await rt.execute(
                """
                UPDATE public.kb_corpus_generations
                   SET state = 'VERIFYING', state_revision = 1,
                       verified_at = $3, verified_chunk_count = 1,
                       verification_receipt_bytes = $4, verification_receipt_sha256 = $5,
                       updated_at = $3
                 WHERE tenant_id = $1 AND corpus_generation_id = $2
                """,
                tenant_a,
                gen_2,
                v2_at,
                rec2_bytes,
                rec2_sha,
            )
            swap_at = await rt.fetchval("SELECT clock_timestamp()")
            await _bind_cas(rt, state_revision=2)
            await rt.execute(
                "UPDATE public.kb_corpus_generations SET state = 'SUPERSEDED', state_revision = 3, updated_at = $3 "
                "WHERE tenant_id = $1 AND corpus_generation_id = $2",
                tenant_a,
                gen_1,
                swap_at,
            )
            await _bind_cas(rt, state_revision=1, claim_token=tok_2)
            await rt.execute(
                """
                UPDATE public.kb_corpus_generations
                   SET state = 'ACTIVE', state_revision = 2,
                       claim_token = NULL, claimed_by = NULL, claimed_at = NULL, claim_expires_at = NULL,
                       activated_at = $3, updated_at = $3
                 WHERE tenant_id = $1 AND corpus_generation_id = $2
                """,
                tenant_a,
                gen_2,
                swap_at,
            )

        # Verify final states and one-way soft delete blocking resurrection
        async with rt.transaction():
            await _bind_tenant(rt, tenant_a)
            states = {
                r["corpus_generation_id"]: r["state"]
                for r in await rt.fetch(
                    "SELECT corpus_generation_id, state FROM public.kb_corpus_generations"
                )
            }
            assert states == {gen_1: "SUPERSEDED", gen_2: "ACTIVE"}
            await _lock_tenant(rt, tenant_a)
            del_at = await rt.fetchval("SELECT clock_timestamp()")
            await rt.execute(
                "UPDATE public.kb_sources SET is_deleted = true, deleted_at = $3, updated_at = $3 "
                "WHERE tenant_id = $1 AND source_id = $2",
                tenant_a,
                src_a,
                del_at,
            )

        with pytest.raises(asyncpg.PostgresError) as exc_revive:
            async with rt.transaction():
                await _bind_tenant(rt, tenant_a)
                await _lock_tenant(rt, tenant_a)
                await rt.execute(
                    "UPDATE public.kb_sources SET is_deleted = false, deleted_at = NULL, updated_at = clock_timestamp() "
                    "WHERE tenant_id = $1 AND source_id = $2",
                    tenant_a,
                    src_a,
                )
        assert exc_revive.value.sqlstate == "55000"

        # Tenant B sees zero rows from Tenant A under FORCE RLS
        async with rt.transaction(readonly=True):
            await _bind_tenant(rt, tenant_b)
            for tbl in KB_TABLES:
                assert (
                    await rt.fetchval(f"SELECT count(*) FROM public.{_ident(tbl)}") == 0
                )
    finally:
        if rt is not None:
            await rt.close()
        if admin is not None:
            await admin.close()
        try:
            if created:
                await maint.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = $1 AND pid <> pg_backend_pid()",
                    db_name,
                )
                await maint.execute(f"DROP DATABASE IF EXISTS {_ident(db_name)}")
                await maint.execute(f"DROP ROLE IF EXISTS {_ident(role_name)}")
                assert not await maint.fetchval(
                    "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)",
                    db_name,
                )
                assert not await maint.fetchval(
                    "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = $1)",
                    role_name,
                )
        finally:
            await maint.close()
