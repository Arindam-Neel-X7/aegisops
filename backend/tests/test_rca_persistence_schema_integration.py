"""Real PostgreSQL 16 schema & migration integration tests for Task 5.9-M1.

Marked ``pytest.mark.integration``. Executes against a disposable PostgreSQL 16
database and a dedicated least-privilege non-superuser ``NOBYPASSRLS`` runtime
login role provisioned strictly per test run.

Covers every Task 5.9-M1 exit gate and A1-R1 / C1-R1 schema invariant:
- Exact 7-table catalog & SQLAlchemy ORM metadata parity (P59-01)
- Reversible upgrade/downgrade/re-upgrade changing only RCA-owned objects while
  preserving all 5 foundation and 6 Phase 4 tables, records, grants, triggers,
  policies, and frozen publication bytes bit-for-bit (P59-02)
- Non-superuser NOBYPASSRLS runtime role and exact least-privilege grant matrix
  including column-scoped UPDATE grants and Phase 4 read-only isolation (N59-19/20)
- Tenant-scoped RLS protection for reads and writes on all 7 RCA tables (N59-17/P59-12)
- PostgreSQL-enforced tenant-scoped uniqueness, referential integrity (including
  BLOCKING-01 post-context pre-registration attempt support), uint64 boundaries,
  and CHECK constraints (P59-14/17, N59-01/02/03/11/14)
- DB trigger-enforced immutability, forbidden deletions, and exact BLOCKING-02
  target & request state-machine guards even under the table owner role
  (P59-10, N59-05/07/10/13/20)
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from typing import Any
import urllib.parse
from uuid import UUID, uuid4

import asyncpg
import pytest
import pytest_asyncio
from sqlalchemy.dialects import postgresql
from sqlalchemy.inspection import inspect as sa_inspect

from app.models import (
    Base,
    RCAAnalysisRecord,
    RCAAnalysisResultRecord,
    RCAAnalysisSupersessionRecord,
    RCAContextSnapshotRecord,
    RCAIncidentTargetRecord,
    RCARequestRecord,
    RCARunAttemptRecord,
)
from app.rca.identity import (
    compute_context_fingerprint,
    compute_result_fingerprint,
    derive_analysis_id,
    derive_request_id,
)
from app.rca.models import (
    AnalysisStatus,
    DeliveryRequestIdentity,
    DispositionReason,
    ExecutionPins,
    FailureCode,
    ProviderCoverage,
    RCAAnalysis,
    RCAAnalysisIdentity,
    RCAContextSnapshot,
    RCAFailure,
    RCAInput,
    RCAInputReference,
    RCARunAttempt,
    ReanalysisRequestIdentity,
    TopologyReference,
)
from app.rca.persistence_contracts import (
    ContextMode,
    ReanalysisAuthorization,
    compute_delivery_admission_digest,
    compute_reanalysis_admission_digest,
)
from app.rca.serialization import serialize_rca_contract

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(scope="module")]

BACKEND_DIR = Path(__file__).resolve().parents[1]
EXPECTED_ALEMBIC_HEAD = "20261223_0006"
PREVIOUS_ALEMBIC_HEAD = "20261127_0003"
MAX_UINT64 = 18_446_744_073_709_551_615

TENANT_A = UUID("11111111-1111-4111-8111-111111111111")
TENANT_B = UUID("22222222-2222-4222-8222-222222222222")
PLAN_ID = UUID("00000000-0000-0000-0000-000000000002")

FOUNDATION_TABLES: tuple[str, ...] = (
    "plans",
    "users",
    "tenants",
    "tenant_memberships",
    "sessions",
)
PHASE4_TABLES: tuple[str, ...] = (
    "incidents",
    "incident_signal_links",
    "incident_correlation_evidence",
    "incident_timeline_events",
    "incident_publication_intents",
    "incident_publication_dispatches",
)
PHASE4_READONLY_RCA_TABLES: tuple[str, ...] = (
    "incidents",
    "incident_publication_intents",
)
PHASE4_FORBIDDEN_RCA_TABLES: tuple[str, ...] = (
    "incident_signal_links",
    "incident_correlation_evidence",
    "incident_timeline_events",
    "incident_publication_dispatches",
)
RCA_TABLES: tuple[str, ...] = (
    "rca_context_snapshots",
    "rca_analyses",
    "rca_analysis_results",
    "rca_analysis_supersessions",
    "rca_incident_targets",
    "rca_requests",
    "rca_run_attempts",
)
RCA_APPEND_ONLY_TABLES: tuple[str, ...] = (
    "rca_context_snapshots",
    "rca_analyses",
    "rca_analysis_results",
    "rca_analysis_supersessions",
    "rca_run_attempts",
)
RCA_TRIGGER_FUNCTIONS: tuple[str, ...] = (
    "reject_rca_immutable_change",
    "guard_rca_incident_target_change",
    "guard_rca_request_change",
)
RCA_TRIGGERS: dict[str, tuple[str, str]] = {
    "rca_context_snapshots": (
        "trg_rca_context_snapshots_append",
        "reject_rca_immutable_change",
    ),
    "rca_analyses": ("trg_rca_analyses_append", "reject_rca_immutable_change"),
    "rca_analysis_results": (
        "trg_rca_analysis_results_append",
        "reject_rca_immutable_change",
    ),
    "rca_analysis_supersessions": (
        "trg_rca_analysis_supersessions_append",
        "reject_rca_immutable_change",
    ),
    "rca_incident_targets": (
        "trg_rca_incident_targets_guard",
        "guard_rca_incident_target_change",
    ),
    "rca_requests": ("trg_rca_requests_guard", "guard_rca_request_change"),
    "rca_run_attempts": ("trg_rca_run_attempts_append", "reject_rca_immutable_change"),
}
RCA_ORM_MODELS: tuple[type[Base], ...] = (
    RCAContextSnapshotRecord,
    RCAAnalysisRecord,
    RCAAnalysisResultRecord,
    RCAAnalysisSupersessionRecord,
    RCAIncidentTargetRecord,
    RCARequestRecord,
    RCARunAttemptRecord,
)

TARGET_IMMUTABLE_COLUMNS: tuple[str, ...] = ("tenant_id", "incident_id", "created_at")
TARGET_MUTABLE_COLUMNS: tuple[str, ...] = (
    "last_allocated_generation",
    "current_incident_revision",
    "current_generation",
    "current_analysis_id",
    "current_lifecycle_state",
    "updated_at",
)

REQUEST_IMMUTABLE_COLUMNS: tuple[str, ...] = (
    "tenant_id",
    "request_id",
    "command_kind",
    "environment",
    "incident_id",
    "incident_revision",
    "incident_revision_fingerprint",
    "publication_event_id",
    "request_token",
    "context_mode",
    "reused_context_fingerprint",
    "authorized_actor_id",
    "authorization_ref",
    "handoff_id",
    "handoff_fingerprint",
    "policy_version",
    "policy_fingerprint",
    "algorithm_version",
    "executed_source_bundle_sha256",
    "code_revision",
    "input_payload",
    "request_payload_sha256",
    "created_at",
)
REQUEST_WRITE_ONCE_COLUMNS: tuple[str, ...] = (
    "bound_context_fingerprint",
    "context_bound_at",
    "analysis_id",
    "analysis_linked_at",
)
REQUEST_MUTABLE_COLUMNS: tuple[str, ...] = (
    "request_state",
    "attempt_count",
    "claim_token",
    "claimed_by",
    "claimed_at",
    "claim_expires_at",
    "last_error_code",
    "updated_at",
)
REQUEST_UPDATABLE_COLUMNS: tuple[str, ...] = (
    REQUEST_WRITE_ONCE_COLUMNS + REQUEST_MUTABLE_COLUMNS
)

PHASE4_MUTABLE_INCIDENT_COLUMNS: tuple[str, ...] = (
    "status",
    "correlation_state",
    "severity",
    "started_at",
    "last_seen_at",
    "updated_at",
    "revision",
    "affected_services",
    "revision_fingerprint",
    "aggregate_payload",
)
PHASE4_MUTABLE_DISPATCH_COLUMNS: tuple[str, ...] = (
    "dispatch_state",
    "attempt_count",
    "claim_token",
    "claimed_by",
    "claimed_at",
    "claim_expires_at",
    "last_attempt_at",
    "next_retry_at",
    "last_error_code",
    "last_error_message",
    "broker_topic",
    "broker_partition",
    "broker_offset",
    "broker_timestamp_ms",
    "acknowledged_at",
    "updated_at",
)


# ============================================================================
# DISPOSABLE DB & LEAST-PRIVILEGE RUNTIME ROLE HELPERS
# ============================================================================


def _resolve_admin_dsn() -> str:
    dsn = (
        os.environ.get("M1_POSTGRES_ADMIN_DSN")
        or os.environ.get("D1_POSTGRES_ADMIN_DSN")
        or os.environ.get("V1_POSTGRES_ADMIN_DSN")
        or os.environ.get("S1_R2_POSTGRES_ADMIN_DSN")
        or os.environ.get("P1_POSTGRES_ADMIN_DSN")
    )
    if not dsn:
        pytest.fail(
            "M1_POSTGRES_ADMIN_DSN (or D1/V1/S1_R2/P1_POSTGRES_ADMIN_DSN) is required"
        )
    parsed = urllib.parse.urlparse(dsn)
    if parsed.path.lstrip("/") != "postgres":
        pytest.fail("Admin DSN must target maintenance database 'postgres'")
    return dsn


def _replace_db_in_dsn(
    dsn: str,
    *,
    db_name: str,
    user: str | None = None,
    password: str | None = None,
    asyncpg_scheme: bool = False,
) -> str:
    parsed = urllib.parse.urlparse(dsn)
    username = user if user is not None else (parsed.username or "")
    pwd = password if password is not None else (parsed.password or "")
    host = parsed.hostname or "localhost"
    port = parsed.port or 5432
    scheme = "postgresql+asyncpg" if asyncpg_scheme else "postgresql"
    auth = (
        f"{urllib.parse.quote(username, safe='')}:{urllib.parse.quote(pwd, safe='')}@"
    )
    return f"{scheme}://{auth}{host}:{port}/{db_name}"


def _run_alembic(async_url: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["DATABASE_URL"] = async_url
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


async def grant_rca_runtime_privileges(
    conn: asyncpg.Connection,
    *,
    db_name: str,
    role_name: str,
) -> None:
    """Apply exact A1-R1 Section 2.4 least-privilege RCA runtime role grant matrix."""
    await conn.execute(f'REVOKE TEMPORARY ON DATABASE "{db_name}" FROM PUBLIC')
    await conn.execute(f'GRANT CONNECT ON DATABASE "{db_name}" TO "{role_name}"')
    await conn.execute(f'GRANT USAGE ON SCHEMA public TO "{role_name}"')

    # Phase 4 read-only anchors only (zero INSERT/UPDATE/DELETE, zero other Phase 4 tables)
    await conn.execute(
        f'GRANT SELECT ON TABLE incidents, incident_publication_intents TO "{role_name}"'
    )

    # 5 append-only immutable RCA tables: SELECT + INSERT only
    append_only = ", ".join(RCA_APPEND_ONLY_TABLES)
    await conn.execute(f'GRANT SELECT, INSERT ON TABLE {append_only} TO "{role_name}"')

    # Guarded mutable RCA tables: SELECT + INSERT + column-scoped UPDATE only (zero DELETE)
    await conn.execute(
        f'GRANT SELECT, INSERT ON TABLE rca_incident_targets TO "{role_name}"'
    )
    target_cols = ", ".join(TARGET_MUTABLE_COLUMNS)
    await conn.execute(
        f'GRANT UPDATE ({target_cols}) ON TABLE rca_incident_targets TO "{role_name}"'
    )

    await conn.execute(f'GRANT SELECT, INSERT ON TABLE rca_requests TO "{role_name}"')
    request_cols = ", ".join(REQUEST_UPDATABLE_COLUMNS)
    await conn.execute(
        f'GRANT UPDATE ({request_cols}) ON TABLE rca_requests TO "{role_name}"'
    )


async def grant_phase4_sentinel_privileges(
    conn: asyncpg.Connection,
    *,
    db_name: str,
    role_name: str,
) -> None:
    """Grant Phase 4 minimum runtime privileges to an independent role to verify grant preservation."""
    await conn.execute(f'GRANT CONNECT ON DATABASE "{db_name}" TO "{role_name}"')
    await conn.execute(f'GRANT USAGE ON SCHEMA public TO "{role_name}"')
    await conn.execute(f'GRANT SELECT, INSERT ON TABLE incidents TO "{role_name}"')
    await conn.execute(
        f"GRANT UPDATE ({', '.join(PHASE4_MUTABLE_INCIDENT_COLUMNS)}) "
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
    await conn.execute(
        f"GRANT UPDATE ({', '.join(PHASE4_MUTABLE_DISPATCH_COLUMNS)}) "
        f'ON TABLE incident_publication_dispatches TO "{role_name}"'
    )


def _normalize_sql_expr(expr: str | None) -> str:
    if expr is None:
        return ""
    s = re.sub(r"\s+", " ", str(expr)).strip()
    s = re.sub(r"::[a-zA-Z0-9_]+(?:\s+[a-zA-Z0-9_]+)?(?:\[\])?", "", s)
    s = s.replace('"', "")
    s = re.sub(r"\(([a-zA-Z0-9_]+)\)", r"\1", s)
    s = re.sub(r"\s+", " ", s)
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        encloses = True
        for ch in s[:-1]:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    encloses = False
                    break
        if encloses:
            s = s[1:-1].strip()
        else:
            break
    return s.strip()


async def _snapshot_tables_catalog_and_data(
    conn: asyncpg.Connection,
    *,
    tables: tuple[str, ...],
    functions: tuple[str, ...],
    include_rows: bool = True,
    include_grants: bool = True,
) -> dict[str, Any]:
    """Capture deterministic catalog, trigger, policy, grant, and row-byte hashes."""
    columns_rows = await conn.fetch(
        """
        SELECT c.relname AS tbl, a.attnum, a.attname,
               pg_catalog.format_type(a.atttypid, a.atttypmod) AS typ,
               a.attnotnull
        FROM pg_attribute a
        JOIN pg_class c ON c.oid = a.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relname = ANY($1::text[])
          AND a.attnum > 0
          AND NOT a.attisdropped
        ORDER BY c.relname, a.attnum
        """,
        list(tables),
    )
    constraints_rows = await conn.fetch(
        """
        SELECT c.relname AS tbl, con.conname, con.contype::text AS contype,
               con.confdeltype::text AS confdeltype, con.confupdtype::text AS confupdtype,
               pg_get_constraintdef(con.oid, true) AS condef
        FROM pg_constraint con
        JOIN pg_class c ON c.oid = con.conrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relname = ANY($1::text[])
        ORDER BY c.relname, con.conname
        """,
        list(tables),
    )
    indexes_rows = await conn.fetch(
        """
        SELECT t.relname AS tbl, i.relname AS idxname, ix.indisunique,
               pg_get_indexdef(i.oid) AS idxdef
        FROM pg_index ix
        JOIN pg_class i ON i.oid = ix.indexrelid
        JOIN pg_class t ON t.oid = ix.indrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = 'public'
          AND t.relname = ANY($1::text[])
        ORDER BY t.relname, i.relname
        """,
        list(tables),
    )
    rls_rows = await conn.fetch(
        """
        SELECT c.relname AS tbl, c.relrowsecurity, c.relforcerowsecurity
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relname = ANY($1::text[])
        ORDER BY c.relname
        """,
        list(tables),
    )
    policies_rows = await conn.fetch(
        """
        SELECT c.relname AS tbl, p.polname, p.polcmd::text AS polcmd, p.polpermissive,
               pg_get_expr(p.polqual, p.polrelid) AS using_expr,
               pg_get_expr(p.polwithcheck, p.polrelid) AS check_expr
        FROM pg_policy p
        JOIN pg_class c ON c.oid = p.polrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relname = ANY($1::text[])
        ORDER BY c.relname, p.polname
        """,
        list(tables),
    )
    triggers_rows = await conn.fetch(
        """
        SELECT c.relname AS tbl, tg.tgname, p.proname,
               pg_get_triggerdef(tg.oid, true) AS tgdef
        FROM pg_trigger tg
        JOIN pg_class c ON c.oid = tg.tgrelid
        JOIN pg_proc p ON p.oid = tg.tgfoid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relname = ANY($1::text[])
          AND NOT tg.tgisinternal
        ORDER BY c.relname, tg.tgname
        """,
        list(tables),
    )
    functions_rows = await conn.fetch(
        """
        SELECT p.proname, pg_get_functiondef(p.oid) AS fndef
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public'
          AND p.proname = ANY($1::text[])
        ORDER BY p.proname, pg_get_function_identity_arguments(p.oid)
        """,
        list(functions),
    )

    snapshot: dict[str, Any] = {
        "columns": [dict(r) for r in columns_rows],
        "constraints": [dict(r) for r in constraints_rows],
        "indexes": [dict(r) for r in indexes_rows],
        "rls": [dict(r) for r in rls_rows],
        "policies": [dict(r) for r in policies_rows],
        "triggers": [dict(r) for r in triggers_rows],
        "functions": [dict(r) for r in functions_rows],
    }

    if include_grants:
        table_grants = await conn.fetch(
            """
            SELECT grantee, table_name, privilege_type, is_grantable
            FROM information_schema.role_table_grants
            WHERE table_schema = 'public'
              AND table_name = ANY($1::text[])
            ORDER BY table_name, grantee, privilege_type
            """,
            list(tables),
        )
        col_grants = await conn.fetch(
            """
            SELECT grantee, table_name, column_name, privilege_type, is_grantable
            FROM information_schema.role_column_grants
            WHERE table_schema = 'public'
              AND table_name = ANY($1::text[])
            ORDER BY table_name, grantee, column_name, privilege_type
            """,
            list(tables),
        )
        snapshot["table_grants"] = [dict(r) for r in table_grants]
        snapshot["column_grants"] = [dict(r) for r in col_grants]

    if include_rows:
        row_hashes: dict[str, dict[str, Any]] = {}
        for tbl in tables:
            rows = await conn.fetch(f"SELECT * FROM {tbl}")
            canonical_rows = sorted(repr(dict(r)) for r in rows)
            digest = hashlib.sha256(
                "\n".join(canonical_rows).encode("utf-8")
            ).hexdigest()
            row_hashes[tbl] = {"count": len(rows), "sha256": digest}
        snapshot["rows"] = row_hashes

    return snapshot


# ============================================================================
# SEEDING & CONTRACT FIXTURE BUILDERS
# ============================================================================


def _utc(offset_seconds: int = 0) -> datetime:
    base = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
    return base + timedelta(seconds=offset_seconds)


def _hex64(ch: str) -> str:
    return ch * 64


def _hex40(ch: str) -> str:
    return ch * 40


def _incident_number(incident_id: UUID) -> str:
    return "INC-" + incident_id.hex.upper()


async def _ensure_incident_seeded(
    admin_conn: asyncpg.Connection,
    *,
    tenant_id: UUID,
    slug: str,
    incident_id: UUID,
    revisions: tuple[int, ...] = (1, 2),
    environment: str = "evaluation",
) -> dict[str, Any] | None:
    """Idempotently ensure tenant + Phase 4 incident/revisions exist for isolated -k runs."""
    async with admin_conn.transaction():
        await admin_conn.execute(
            "SELECT set_config('app.current_tenant_id', $1, true)",
            str(tenant_id),
        )
        exists = await admin_conn.fetchval(
            """
            SELECT EXISTS(
                SELECT 1 FROM incidents
                WHERE tenant_id = $1 AND incident_id = $2
            )
            """,
            tenant_id,
            incident_id,
        )
    if exists:
        return None
    return await _seed_foundation_and_phase4(
        admin_conn,
        tenant_id=tenant_id,
        slug=slug,
        incident_id=incident_id,
        revisions=revisions,
        environment=environment,
    )


async def _seed_foundation_and_phase4(
    admin_conn: asyncpg.Connection,
    *,
    tenant_id: UUID,
    slug: str,
    incident_id: UUID,
    revisions: tuple[int, ...] = (1,),
    environment: str = "evaluation",
) -> dict[str, Any]:
    """Seed foundation tenant/user/membership/session + all 6 Phase 4 tables."""
    t0 = _utc(0)
    user_id = uuid4()
    sig_left, sig_right = sorted((uuid4(), uuid4()))

    async with admin_conn.transaction():
        await admin_conn.execute(
            "SELECT set_config('app.current_tenant_id', $1, true)",
            str(tenant_id),
        )
        await admin_conn.execute(
            """
            INSERT INTO tenants (id, name, slug, plan_id)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (id) DO NOTHING
            """,
            tenant_id,
            f"Tenant {slug}",
            slug,
            PLAN_ID,
        )
        await admin_conn.execute(
            """
            INSERT INTO users (id, email, first_name, last_name)
            VALUES ($1, $2, 'Alice', 'SRE')
            ON CONFLICT (email) DO NOTHING
            """,
            user_id,
            f"{slug}@example.test",
        )
        actual_user_id = await admin_conn.fetchval(
            "SELECT id FROM users WHERE email = $1",
            f"{slug}@example.test",
        )
        await admin_conn.execute(
            """
            INSERT INTO tenant_memberships (id, tenant_id, user_id, role, max_risk_tolerance)
            VALUES ($1, $2, $3, 'sre', 50)
            ON CONFLICT (tenant_id, user_id) DO NOTHING
            """,
            uuid4(),
            tenant_id,
            actual_user_id,
        )
        await admin_conn.execute(
            """
            INSERT INTO sessions (id, user_id, tenant_id, ip_address, user_agent, expires_at)
            VALUES ($1, $2, $3, '127.0.0.1'::inet, 'pytest-m1', $4)
            """,
            uuid4(),
            actual_user_id,
            tenant_id,
            t0 + timedelta(hours=1),
        )

        frozen_agg_bytes = json.dumps(
            {
                "incident_id": str(incident_id),
                "tenant_id": str(tenant_id),
                "revision": max(revisions),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        rev_fp = _hex64("a")
        await admin_conn.execute(
            """
            INSERT INTO incidents (
                tenant_id, incident_id, schema_version, incident_number, environment,
                status, correlation_state, severity, severity_policy_version,
                started_at, last_seen_at, created_at, updated_at, revision,
                primary_service, affected_services, revision_fingerprint, aggregate_payload
            ) VALUES (
                $1, $2, '1.2', $3, $4,
                'open', 'finalized', 'critical', 'max-member-severity/v1',
                $5, $5, $5, $5, $6,
                'checkout-api', '["checkout-api","payments-db"]'::jsonb, $7, $8
            )
            """,
            tenant_id,
            incident_id,
            _incident_number(incident_id),
            environment,
            t0,
            Decimal(max(revisions)),
            rev_fp,
            frozen_agg_bytes,
        )
        for idx, sig_id in enumerate((sig_left, sig_right), start=1):
            await admin_conn.execute(
                """
                INSERT INTO incident_signal_links (
                    tenant_id, incident_id, signal_id, semantic_fingerprint,
                    environment, service, event_time, severity, anomaly_score
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'critical', 0.95)
                """,
                tenant_id,
                incident_id,
                sig_id,
                _hex64(str(idx)),
                environment,
                "checkout-api" if idx == 1 else "payments-db",
                t0,
            )
        await admin_conn.execute(
            """
            INSERT INTO incident_correlation_evidence (
                tenant_id, incident_id, left_signal_id, right_signal_id,
                temporal_score, service_score, topology_score, symptom_score,
                context_score, weighted_score, accepted, policy_version, reason
            ) VALUES (
                $1, $2, $3, $4, 0.9, 0.8, 0.95, 0.85, 0.9, 0.88,
                TRUE, 'corr-policy/1.0', 'co-occurring downstream failure'
            )
            """,
            tenant_id,
            incident_id,
            sig_left,
            sig_right,
        )
        await admin_conn.execute(
            """
            INSERT INTO incident_timeline_events (
                tenant_id, incident_id, event_id, schema_version, revision,
                event_ordinal, event_time, event_type, source_signal_id,
                summary, revision_fingerprint
            ) VALUES (
                $1, $2, $3, '1.2', $4, 0, $5, 'created', $6,
                'incident created', $7
            )
            """,
            tenant_id,
            incident_id,
            uuid4(),
            Decimal(revisions[0]),
            t0,
            sig_left,
            rev_fp,
        )

        frozen_pub_bytes_by_rev: dict[int, dict[str, bytes]] = {}
        for rev in revisions:
            intent_payload = json.dumps(
                {
                    "incident_id": str(incident_id),
                    "tenant_id": str(tenant_id),
                    "revision": rev,
                    "frozen": True,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            kafka_key = f"{tenant_id}:{incident_id}".encode("utf-8")
            kafka_value = json.dumps(
                {"event": "incident.published", "rev": rev},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            await admin_conn.execute(
                """
                INSERT INTO incident_publication_intents (
                    tenant_id, incident_id, revision, schema_version,
                    revision_fingerprint, intent_time, aggregate_payload
                ) VALUES ($1, $2, $3, '1.2', $4, $5, $6)
                """,
                tenant_id,
                incident_id,
                Decimal(rev),
                rev_fp,
                t0,
                intent_payload,
            )
            await admin_conn.execute(
                """
                INSERT INTO incident_publication_dispatches (
                    tenant_id, incident_id, revision, revision_fingerprint,
                    publication_contract_version, envelope_schema_version,
                    handoff_schema_version, event_id, publication_fingerprint,
                    handoff_id, handoff_fingerprint, topology_id, topology_version,
                    topology_snapshot_fingerprint, correlation_policy_version,
                    correlation_config_fingerprint, intent_time, kafka_topic,
                    kafka_key, kafka_value, kafka_headers_json, wire_record_bytes,
                    created_at, dispatch_state, attempt_count, updated_at
                ) VALUES (
                    $1, $2, $3, $4,
                    'incident-publication/1.0', '1.0',
                    'phase5-investigation-handoff/1.0', $5, $6,
                    $7, $8, $9, 'topo/1.0',
                    $10, 'corr-policy/1.0',
                    $11, $12, 'aegis.incidents',
                    $13, $14, '[["schema","1.0"]]'::jsonb, $15,
                    $12, 'pending', 0, $12
                )
                """,
                tenant_id,
                incident_id,
                Decimal(rev),
                rev_fp,
                uuid4(),
                _hex64("b"),
                uuid4(),
                _hex64("c"),
                uuid4(),
                _hex64("d"),
                _hex64("e"),
                t0,
                kafka_key,
                kafka_value,
                len(kafka_key) + len(kafka_value),
            )
            frozen_pub_bytes_by_rev[rev] = {
                "intent_payload": intent_payload,
                "kafka_key": kafka_key,
                "kafka_value": kafka_value,
            }

    return {
        "tenant_id": tenant_id,
        "incident_id": incident_id,
        "revisions": revisions,
        "environment": environment,
        "rev_fp": rev_fp,
        "sig_left": sig_left,
        "sig_right": sig_right,
        "frozen_pub_bytes": frozen_pub_bytes_by_rev,
    }


def _build_valid_rca_contracts(
    *,
    tenant_id: UUID,
    incident_id: UUID,
    incident_revision: int = 1,
    environment: str = "evaluation",
    policy_fp: str = _hex64("d"),
    algorithm_version: str = "rca-baseline/1.0",
    source_bundle_sha: str = _hex64("e"),
    generation: int = 1,
) -> dict[str, Any]:
    """Build real validated C1-R1 / Task 5.2 RCA contracts and canonical bytes."""
    t0 = _utc(0)
    service_id = UUID("33333333-3333-4333-8333-333333333333")
    sig_id = UUID("44444444-4444-4444-8444-444444444444")
    handoff_id = UUID("55555555-5555-4555-8555-555555555555")
    topo_id = UUID("66666666-6666-4666-8666-666666666666")
    source = RCAInputReference(
        tenant_id=tenant_id,
        environment=environment,
        incident_id=incident_id,
        incident_revision=incident_revision,
        incident_revision_fingerprint=_hex64("a"),
        handoff_id=handoff_id,
        handoff_fingerprint=_hex64("b"),
        membership_fingerprint=_hex64("1"),
        topology_context_fingerprint=_hex64("2"),
        topology_truncated=False,
        topology_truncation_reasons=(),
        signal_ids=(sig_id,),
        member_service_ids=(service_id,),
        started_at=t0,
        last_seen_at=t0 + timedelta(seconds=30),
        topology=TopologyReference(
            topology_id=topo_id,
            topology_version="topo/1.0",
            snapshot_fingerprint=_hex64("3"),
            captured_at=t0,
        ),
    )
    execution = ExecutionPins(
        policy_version="rca-policy/1.0",
        policy_fingerprint=policy_fp,
        algorithm_version=algorithm_version,
        executed_source_bundle_sha256=source_bundle_sha,
        code_revision=_hex40("f"),
    )
    rca_input = RCAInput(source=source, execution=execution)
    providers = (
        ProviderCoverage(
            provider="victoriametrics", available=True, reason=None, truncated=False
        ),
    )
    draft_ctx = RCAContextSnapshot.model_construct(
        schema_version="rca-context/1.0",
        source=source,
        evidence=(),
        providers=providers,
        context_fingerprint=_hex64("0"),
    )
    ctx_fp = compute_context_fingerprint(draft_ctx)
    context = RCAContextSnapshot(
        source=source,
        evidence=(),
        providers=providers,
        context_fingerprint=ctx_fp,
    )
    identity = RCAAnalysisIdentity(
        tenant_id=tenant_id,
        environment=environment,
        incident_id=incident_id,
        incident_revision=incident_revision,
        incident_revision_fingerprint=source.incident_revision_fingerprint,
        handoff_fingerprint=source.handoff_fingerprint,
        context_fingerprint=ctx_fp,
        policy_fingerprint=execution.policy_fingerprint,
        algorithm_version=execution.algorithm_version,
        executed_source_bundle_sha256=execution.executed_source_bundle_sha256,
    )
    analysis_id = derive_analysis_id(identity)
    draft_analysis = RCAAnalysis.model_construct(
        schema_version="rca-analysis/1.0",
        analysis_id=analysis_id,
        identity=identity,
        generation=generation,
        input=rca_input,
        context=context,
        candidates=(),
        scores=(),
        hypotheses=(),
        runner_up_candidate_id=None,
        runner_up_score=None,
        runner_up_reason="NO_ALTERNATIVE",
        status=AnalysisStatus.INSUFFICIENT_CONTEXT,
        reason=DispositionReason.NO_CANDIDATES,
        truncated=False,
        failures=(),
        result_fingerprint=_hex64("0"),
    )
    result_fp = compute_result_fingerprint(draft_analysis)
    analysis = RCAAnalysis(
        analysis_id=analysis_id,
        identity=identity,
        generation=generation,
        input=rca_input,
        context=context,
        candidates=(),
        scores=(),
        hypotheses=(),
        runner_up_candidate_id=None,
        runner_up_score=None,
        runner_up_reason="NO_ALTERNATIVE",
        status=AnalysisStatus.INSUFFICIENT_CONTEXT,
        reason=DispositionReason.NO_CANDIDATES,
        truncated=False,
        failures=(),
        result_fingerprint=result_fp,
    )
    pub_event_id = uuid4()
    delivery_req_id = derive_request_id(
        DeliveryRequestIdentity(
            tenant_id=tenant_id,
            environment=environment,
            publication_event_id=pub_event_id,
        )
    )
    delivery_digest = compute_delivery_admission_digest(
        publication_event_id=pub_event_id,
        rca_input=rca_input,
    )
    reanalysis_token = uuid4()
    reanalysis_req_id = derive_request_id(
        ReanalysisRequestIdentity(
            tenant_id=tenant_id,
            environment=environment,
            request_token=reanalysis_token,
        )
    )
    reanalysis_auth = ReanalysisAuthorization(
        authorized_actor_id="operator-1",
        authorization_ref="ticket-1001",
        trusted_tenant_id=tenant_id,
        trusted_environment=environment,
        authorized=True,
    )
    reanalysis_digest = compute_reanalysis_admission_digest(
        request_token=reanalysis_token,
        context_mode=ContextMode.REUSE_BOUND,
        reused_context_fingerprint=ctx_fp,
        authorization=reanalysis_auth,
        rca_input=rca_input,
    )
    attempt_id = uuid4()
    attempt = RCARunAttempt(
        attempt_id=attempt_id,
        request_id=delivery_req_id,
        analysis_id=analysis_id,
        identity_unavailable_reason=None,
        started_at=t0,
        finished_at=t0 + timedelta(seconds=1),
        duration_seconds=1.0,
        failures=(
            RCAFailure(
                stage="PERSISTENCE",
                code=FailureCode.PERSISTENCE_FAILURE,
                recoverable=True,
            ),
        ),
    )
    return {
        "rca_input": rca_input,
        "input_bytes": serialize_rca_contract(rca_input),
        "context": context,
        "context_bytes": serialize_rca_contract(context),
        "identity": identity,
        "analysis_id": analysis_id,
        "analysis": analysis,
        "analysis_bytes": serialize_rca_contract(analysis),
        "pub_event_id": pub_event_id,
        "delivery_req_id": delivery_req_id,
        "delivery_digest": delivery_digest,
        "reanalysis_token": reanalysis_token,
        "reanalysis_req_id": reanalysis_req_id,
        "reanalysis_digest": reanalysis_digest,
        "attempt": attempt,
        "attempt_bytes": serialize_rca_contract(attempt),
    }


async def _truncate_rca_tables(admin_conn: asyncpg.Connection) -> None:
    child = (
        "rca_runtime_checkpoints, "
        if await admin_conn.fetchval(
            "SELECT to_regclass('public.rca_runtime_checkpoints')"
        )
        is not None
        else ""
    )
    await admin_conn.execute(
        "TRUNCATE TABLE " + child + "rca_run_attempts, "
        "rca_analysis_supersessions, "
        "rca_analysis_results, "
        "rca_requests, "
        "rca_incident_targets, "
        "rca_analyses, "
        "rca_context_snapshots"
    )


async def _insert_context_row(
    conn: asyncpg.Connection,
    bundle: dict[str, Any],
    *,
    created_at: datetime | None = None,
) -> None:
    ctx: RCAContextSnapshot = bundle["context"]
    src = ctx.source
    await conn.execute(
        """
        INSERT INTO rca_context_snapshots (
            tenant_id, incident_id, incident_revision, context_fingerprint,
            schema_version, environment, incident_revision_fingerprint,
            handoff_fingerprint, evidence_count, provider_count,
            context_payload, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        """,
        src.tenant_id,
        src.incident_id,
        Decimal(src.incident_revision),
        ctx.context_fingerprint,
        ctx.schema_version,
        src.environment,
        src.incident_revision_fingerprint,
        src.handoff_fingerprint,
        len(ctx.evidence),
        len(ctx.providers),
        bundle["context_bytes"],
        created_at or _utc(10),
    )


async def _insert_analysis_row(
    conn: asyncpg.Connection,
    bundle: dict[str, Any],
    *,
    generation: int | None = None,
    analysis_id: UUID | None = None,
    registered_at: datetime | None = None,
) -> None:
    ident: RCAAnalysisIdentity = bundle["identity"]
    inp: RCAInput = bundle["rca_input"]
    await conn.execute(
        """
        INSERT INTO rca_analyses (
            tenant_id, environment, incident_id, incident_revision,
            incident_revision_fingerprint, handoff_fingerprint,
            context_fingerprint, policy_fingerprint, algorithm_version,
            executed_source_bundle_sha256, analysis_id, generation,
            handoff_id, policy_version, code_revision, input_schema_version,
            input_payload, registered_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
            $11, $12, $13, $14, $15, $16, $17, $18
        )
        """,
        ident.tenant_id,
        ident.environment,
        ident.incident_id,
        Decimal(ident.incident_revision),
        ident.incident_revision_fingerprint,
        ident.handoff_fingerprint,
        ident.context_fingerprint,
        ident.policy_fingerprint,
        ident.algorithm_version,
        ident.executed_source_bundle_sha256,
        analysis_id or bundle["analysis_id"],
        Decimal(
            generation if generation is not None else bundle["analysis"].generation
        ),
        inp.source.handoff_id,
        inp.execution.policy_version,
        inp.execution.code_revision,
        inp.schema_version,
        bundle["input_bytes"],
        registered_at or _utc(20),
    )


async def _insert_result_row(
    conn: asyncpg.Connection,
    bundle: dict[str, Any],
    *,
    status: str | None = None,
    reason: str | None = None,
    truncated: bool | None = None,
    hypothesis_count: int | None = None,
    committed_at: datetime | None = None,
) -> None:
    analysis: RCAAnalysis = bundle["analysis"]
    eff_status = status if status is not None else analysis.status.value
    eff_reason = (
        reason
        if status is not None
        else (analysis.reason.value if analysis.reason is not None else None)
    )
    eff_truncated = truncated if truncated is not None else analysis.truncated
    eff_hyp_count = (
        hypothesis_count if hypothesis_count is not None else len(analysis.hypotheses)
    )
    await conn.execute(
        """
        INSERT INTO rca_analysis_results (
            tenant_id, analysis_id, schema_version, status, reason,
            truncated, hypothesis_count, result_fingerprint,
            analysis_payload, committed_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        """,
        analysis.identity.tenant_id,
        analysis.analysis_id,
        analysis.schema_version,
        eff_status,
        eff_reason,
        eff_truncated,
        eff_hyp_count,
        analysis.result_fingerprint,
        bundle["analysis_bytes"],
        committed_at or _utc(30),
    )


async def _insert_delivery_request_row(
    conn: asyncpg.Connection,
    bundle: dict[str, Any],
    *,
    request_id: UUID | None = None,
    publication_event_id: UUID | None = None,
    request_state: str = "admitted",
    bound_context_fingerprint: str | None = None,
    context_bound_at: datetime | None = None,
    analysis_id: UUID | None = None,
    analysis_linked_at: datetime | None = None,
    created_at: datetime | None = None,
    updated_at: datetime | None = None,
) -> None:
    inp: RCAInput = bundle["rca_input"]
    src = inp.source
    exe = inp.execution
    t_created = created_at or _utc(5)
    t_updated = updated_at or t_created
    await conn.execute(
        """
        INSERT INTO rca_requests (
            tenant_id, request_id, command_kind, environment, incident_id,
            incident_revision, incident_revision_fingerprint,
            publication_event_id, request_token, context_mode,
            reused_context_fingerprint, authorized_actor_id, authorization_ref,
            handoff_id, handoff_fingerprint, policy_version, policy_fingerprint,
            algorithm_version, executed_source_bundle_sha256, code_revision,
            input_payload, request_payload_sha256, created_at,
            bound_context_fingerprint, context_bound_at, analysis_id,
            analysis_linked_at, request_state, attempt_count,
            claim_token, claimed_by, claimed_at, claim_expires_at,
            last_error_code, updated_at
        ) VALUES (
            $1, $2, 'DELIVERY', $3, $4,
            $5, $6,
            $7, NULL, 'DELIVERY_BIND',
            NULL, NULL, NULL,
            $8, $9, $10, $11,
            $12, $13, $14,
            $15, $16, $17,
            $18, $19, $20,
            $21, $22, 0,
            NULL, NULL, NULL, NULL,
            NULL, $23
        )
        """,
        src.tenant_id,
        request_id or bundle["delivery_req_id"],
        src.environment,
        src.incident_id,
        Decimal(src.incident_revision),
        src.incident_revision_fingerprint,
        publication_event_id or bundle["pub_event_id"],
        src.handoff_id,
        src.handoff_fingerprint,
        exe.policy_version,
        exe.policy_fingerprint,
        exe.algorithm_version,
        exe.executed_source_bundle_sha256,
        exe.code_revision,
        bundle["input_bytes"],
        bundle["delivery_digest"],
        t_created,
        bound_context_fingerprint,
        context_bound_at,
        analysis_id,
        analysis_linked_at,
        request_state,
        t_updated,
    )


# ============================================================================
# DISPOSABLE DATABASE & LEAST-PRIVILEGE RUNTIME ROLE FIXTURE
# ============================================================================


@pytest_asyncio.fixture(scope="module")
async def rca_pg_env() -> AsyncGenerator[dict[str, Any], None]:
    """Provision a disposable PostgreSQL 16 database and least-privilege runtime role."""
    admin_maint_dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_rca_m1_{suffix}"
    role_name = f"aegisops_rca_rt_{suffix}"
    role_password = secrets.token_urlsafe(24)
    p4_role_name = f"aegisops_p4_rt_{suffix}"
    p4_role_password = secrets.token_urlsafe(24)

    maint_conn = await asyncpg.connect(admin_maint_dsn)
    try:
        await maint_conn.execute(f'CREATE DATABASE "{db_name}"')
        await maint_conn.execute(
            f"CREATE ROLE \"{role_name}\" LOGIN PASSWORD '{role_password}' "
            "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
        )
        await maint_conn.execute(
            f"CREATE ROLE \"{p4_role_name}\" LOGIN PASSWORD '{p4_role_password}' "
            "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
        )
    finally:
        await maint_conn.close()

    disp_admin_dsn = _replace_db_in_dsn(admin_maint_dsn, db_name=db_name)
    disp_admin_async_url = _replace_db_in_dsn(
        admin_maint_dsn, db_name=db_name, asyncpg_scheme=True
    )
    runtime_dsn = _replace_db_in_dsn(
        admin_maint_dsn, db_name=db_name, user=role_name, password=role_password
    )

    try:
        up = _run_alembic(disp_admin_async_url, "upgrade", "head")
        assert (
            up.returncode == 0
        ), f"alembic upgrade head failed:\n{up.stdout}\n{up.stderr}"

        admin_conn = await asyncpg.connect(disp_admin_dsn)
        try:
            await grant_rca_runtime_privileges(
                admin_conn, db_name=db_name, role_name=role_name
            )
            await grant_phase4_sentinel_privileges(
                admin_conn, db_name=db_name, role_name=p4_role_name
            )
        finally:
            await admin_conn.close()

        yield {
            "db_name": db_name,
            "role_name": role_name,
            "p4_role_name": p4_role_name,
            "disp_admin_dsn": disp_admin_dsn,
            "disp_admin_async_url": disp_admin_async_url,
            "runtime_dsn": runtime_dsn,
        }
    finally:
        cleanup_conn = await asyncpg.connect(admin_maint_dsn)
        try:
            await cleanup_conn.execute(
                """
                SELECT pg_terminate_backend(pid)
                FROM pg_stat_activity
                WHERE datname = $1 AND pid <> pg_backend_pid()
                """,
                db_name,
            )
            await cleanup_conn.execute(f'DROP DATABASE IF EXISTS "{db_name}"')
            await cleanup_conn.execute(f'DROP ROLE IF EXISTS "{role_name}"')
            await cleanup_conn.execute(f'DROP ROLE IF EXISTS "{p4_role_name}"')
        finally:
            await cleanup_conn.close()


# ============================================================================
# M1-01: EXACT 7-TABLE CATALOG & SQLALCHEMY ORM METADATA PARITY (P59-01)
# ============================================================================


async def test_m1_01_catalog_and_orm_metadata_parity(
    rca_pg_env: dict[str, Any],
) -> None:
    """Reconcile live PostgreSQL 16 catalog 1:1 against SQLAlchemy ORM metadata."""
    conn = await asyncpg.connect(rca_pg_env["disp_admin_dsn"])
    try:
        head = await conn.fetchval("SELECT version_num FROM alembic_version")
        assert head == EXPECTED_ALEMBIC_HEAD

        # Verify all 7 RCA tables are registered on Base.metadata and have zero relationships
        dialect = postgresql.dialect()
        orm_by_table = {cls.__tablename__: cls for cls in RCA_ORM_MODELS}
        assert set(orm_by_table) == set(RCA_TABLES)
        for tbl_name in RCA_TABLES:
            assert tbl_name in Base.metadata.tables

        # Verify app/models/rca.py contains zero prohibited ORM constructs
        rca_py = (BACKEND_DIR / "app" / "models" / "rca.py").read_text(encoding="utf-8")
        for forbidden in (
            "relationship(",
            "cascade=",
            "ondelete='CASCADE'",
            'ondelete="CASCADE"',
            "soft_delete",
            "is_deleted",
            "deleted_at",
            "event.listen",
            "event.listens_for",
            "@listens_for",
            "MapperEvents",
            "SessionEvents",
        ):
            assert forbidden not in rca_py, f"Prohibited ORM construct: {forbidden}"

        for model_cls in RCA_ORM_MODELS:
            insp = sa_inspect(model_cls)
            assert len(insp.relationships) == 0
            table = model_cls.__table__
            tbl_name = table.name

            # 1. Exact column names, order, compiled types, nullability, unconstrained NUMERIC
            pg_cols = await conn.fetch(
                """
                SELECT a.attname,
                       upper(pg_catalog.format_type(a.atttypid, a.atttypmod)) AS pg_type,
                       NOT a.attnotnull AS is_nullable,
                       a.atthasdef AS has_default
                FROM pg_attribute a
                JOIN pg_class c ON c.oid = a.attrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public'
                  AND c.relname = $1
                  AND a.attnum > 0
                  AND NOT a.attisdropped
                ORDER BY a.attnum
                """,
                tbl_name,
            )
            orm_cols = []
            for col in table.columns:
                compiled = col.type.compile(dialect=dialect).upper()
                if compiled == "VARCHAR":
                    compiled = "CHARACTER VARYING"
                elif compiled.startswith("VARCHAR("):
                    compiled = compiled.replace("VARCHAR(", "CHARACTER VARYING(", 1)
                if "NUMERIC" in compiled:
                    assert getattr(col.type, "precision", None) is None
                    assert getattr(col.type, "scale", None) is None
                orm_cols.append((col.name, compiled, bool(col.nullable)))

            actual_cols = [
                (r["attname"], r["pg_type"], bool(r["is_nullable"])) for r in pg_cols
            ]
            assert actual_cols == orm_cols, f"Column mismatch on {tbl_name}"
            assert all(not r["has_default"] for r in pg_cols)

            # 2. Primary key, UNIQUE constraints, Foreign Keys (NO ACTION), CHECK constraints
            pg_cons = await conn.fetch(
                """
                SELECT con.conname,
                       con.contype::text AS contype,
                       con.confdeltype::text AS confdeltype,
                       con.confupdtype::text AS confupdtype,
                       pg_get_constraintdef(con.oid, true) AS condef,
                       (
                           SELECT array_agg(a.attname ORDER BY u.ord)
                           FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
                           JOIN pg_attribute a
                             ON a.attrelid = con.conrelid AND a.attnum = u.attnum
                       ) AS local_cols,
                       refc.relname AS ref_table,
                       (
                           SELECT array_agg(a.attname ORDER BY u.ord)
                           FROM unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord)
                           JOIN pg_attribute a
                             ON a.attrelid = con.confrelid AND a.attnum = u.attnum
                       ) AS ref_cols
                FROM pg_constraint con
                JOIN pg_class c ON c.oid = con.conrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                LEFT JOIN pg_class refc ON refc.oid = con.confrelid
                WHERE n.nspname = 'public' AND c.relname = $1
                """,
                tbl_name,
            )

            pg_pk = [r for r in pg_cons if r["contype"] == "p"]
            assert len(pg_pk) == 1
            assert pg_pk[0]["conname"] == table.primary_key.name
            assert list(pg_pk[0]["local_cols"]) == [
                c.name for c in table.primary_key.columns
            ]

            pg_uqs = {
                r["conname"]: list(r["local_cols"])
                for r in pg_cons
                if r["contype"] == "u"
            }
            orm_uqs = {
                c.name: [col.name for col in c.columns]
                for c in table.constraints
                if type(c).__name__ == "UniqueConstraint"
            }
            assert pg_uqs == orm_uqs, f"UNIQUE mismatch on {tbl_name}"

            pg_fks = {
                r["conname"]: (
                    list(r["local_cols"]),
                    r["ref_table"],
                    list(r["ref_cols"]),
                    r["confdeltype"],
                    r["confupdtype"],
                )
                for r in pg_cons
                if r["contype"] == "f"
            }
            orm_fks = {
                fk.name: (
                    [c.name for c in fk.columns],
                    fk.elements[0].target_fullname.split(".")[0],
                    [el.target_fullname.split(".")[-1] for el in fk.elements],
                    "a",
                    "a",
                )
                for fk in table.foreign_key_constraints
            }
            assert pg_fks == orm_fks, f"FK mismatch on {tbl_name}"
            for fk in table.foreign_key_constraints:
                assert (fk.ondelete or "NO ACTION").upper() == "NO ACTION"
                assert (fk.onupdate or "NO ACTION").upper() == "NO ACTION"

            if tbl_name == "rca_run_attempts":
                # BLOCKING-01: analysis_id MUST NOT be FK-constrained to rca_analyses
                assert "fk_rca_run_attempts_analysis" not in pg_fks
                assert set(pg_fks) == {
                    "fk_rca_run_attempts_tenant",
                    "fk_rca_run_attempts_request",
                }

            pg_cks = {
                r["conname"]: (
                    set(r["local_cols"] or ()),
                    str(r["condef"]),
                )
                for r in pg_cons
                if r["contype"] == "c"
            }
            orm_cks: dict[str, str] = {}
            for c in table.constraints:
                if type(c).__name__ == "CheckConstraint":
                    orm_cks[str(c.name)] = str(
                        c.sqltext.compile(
                            dialect=dialect, compile_kwargs={"literal_binds": True}
                        )
                    )
            assert set(pg_cks) == set(orm_cks), f"CHECK mismatch on {tbl_name}"
            col_names_set = {c.name for c in table.columns}
            for ck_name, orm_expr in orm_cks.items():
                pg_cols_used, pg_condef = pg_cks[ck_name]
                orm_cols_used = {
                    tok
                    for tok in re.findall(r"\b[a-z_][a-z0-9_]*\b", orm_expr)
                    if tok in col_names_set
                }
                assert pg_cols_used == orm_cols_used, (
                    f"CHECK referenced columns mismatch on {tbl_name}.{ck_name}: "
                    f"pg={pg_cols_used} orm={orm_cols_used}"
                )
                # Verify key string/numeric literals in ORM CHECK exist in live PG definition
                for lit in re.findall(r"'([^']+)'", orm_expr):
                    assert (
                        lit.lower() in pg_condef.lower()
                    ), f"CHECK literal {lit!r} missing from PG {tbl_name}.{ck_name}: {pg_condef}"

            # 3. Indexes (non-constraint indexes match ORM key columns, DESC sort order, & partial WHERE)
            pg_idxs = await conn.fetch(
                """
                SELECT i.relname AS idxname,
                       ix.indisunique,
                       am.amname,
                       pg_get_expr(ix.indpred, ix.indrelid) AS pred,
                       (
                           SELECT array_agg(
                               a.attname || CASE WHEN (opt.val & 1) = 1 THEN ' DESC' ELSE ' ASC' END
                               ORDER BY k.ord
                           )
                           FROM unnest(ix.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                           JOIN unnest(ix.indoption::int2[]) WITH ORDINALITY AS opt(val, ord)
                             ON opt.ord = k.ord
                           JOIN pg_attribute a
                             ON a.attrelid = ix.indrelid AND a.attnum = k.attnum
                       ) AS key_cols
                FROM pg_index ix
                JOIN pg_class i ON i.oid = ix.indexrelid
                JOIN pg_class t ON t.oid = ix.indrelid
                JOIN pg_am am ON am.oid = i.relam
                JOIN pg_namespace n ON n.oid = t.relnamespace
                LEFT JOIN pg_constraint con ON con.conindid = ix.indexrelid
                WHERE n.nspname = 'public'
                  AND t.relname = $1
                  AND con.oid IS NULL
                """,
                tbl_name,
            )
            pg_idx_map = {
                r["idxname"]: (
                    bool(r["indisunique"]),
                    r["amname"],
                    list(r["key_cols"]),
                    _normalize_sql_expr(r["pred"]),
                )
                for r in pg_idxs
            }
            orm_idx_map = {}
            for idx in table.indexes:
                where_clause = idx.dialect_options["postgresql"].get("where")
                where_sql = (
                    str(
                        where_clause.compile(
                            dialect=dialect, compile_kwargs={"literal_binds": True}
                        )
                    )
                    if where_clause is not None
                    else None
                )
                orm_keys: list[str] = []
                for expr in idx.expressions:
                    s_expr = str(expr)
                    if s_expr.endswith(" DESC"):
                        col_part = s_expr[:-5].split(".")[-1].strip('"')
                        orm_keys.append(f"{col_part} DESC")
                    elif s_expr.endswith(" ASC"):
                        col_part = s_expr[:-4].split(".")[-1].strip('"')
                        orm_keys.append(f"{col_part} ASC")
                    else:
                        col_part = getattr(expr, "name", s_expr.split(".")[-1]).strip(
                            '"'
                        )
                        orm_keys.append(f"{col_part} ASC")
                orm_idx_map[idx.name] = (
                    bool(idx.unique),
                    "btree",
                    orm_keys,
                    _normalize_sql_expr(where_sql),
                )
            assert pg_idx_map == orm_idx_map, f"Index mismatch on {tbl_name}"

            # 4. RLS enabled + forced + tenant policy
            rls = await conn.fetchrow(
                """
                SELECT relrowsecurity, relforcerowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relname = $1
                """,
                tbl_name,
            )
            assert (
                rls is not None and rls["relrowsecurity"] and rls["relforcerowsecurity"]
            )

            pol = await conn.fetchrow(
                """
                SELECT p.polname, p.polcmd::text AS polcmd, p.polpermissive,
                       pg_get_expr(p.polqual, p.polrelid) AS using_expr,
                       pg_get_expr(p.polwithcheck, p.polrelid) AS check_expr
                FROM pg_policy p
                JOIN pg_class c ON c.oid = p.polrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relname = $1
                """,
                tbl_name,
            )
            assert pol is not None
            assert pol["polname"] == f"pol_{tbl_name}_tenant"
            assert pol["polcmd"] == "*"
            assert pol["polpermissive"] is True
            expected_pred = _normalize_sql_expr(
                "tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid"
            )
            assert _normalize_sql_expr(pol["using_expr"]) == expected_pred
            assert _normalize_sql_expr(pol["check_expr"]) == expected_pred

            # 5. Trigger & trigger function
            expected_trg, expected_fn = RCA_TRIGGERS[tbl_name]
            trg = await conn.fetchrow(
                """
                SELECT tg.tgname, p.proname, l.lanname,
                       pg_get_triggerdef(tg.oid, true) AS tgdef
                FROM pg_trigger tg
                JOIN pg_class c ON c.oid = tg.tgrelid
                JOIN pg_proc p ON p.oid = tg.tgfoid
                JOIN pg_language l ON l.oid = p.prolang
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public'
                  AND c.relname = $1
                  AND NOT tg.tgisinternal
                """,
                tbl_name,
            )
            assert trg is not None
            assert trg["tgname"] == expected_trg
            assert trg["proname"] == expected_fn
            assert trg["lanname"] == "plpgsql"
            assert (
                "BEFORE DELETE OR UPDATE" in trg["tgdef"]
                or "BEFORE UPDATE OR DELETE" in trg["tgdef"]
            )
            assert "FOR EACH ROW" in trg["tgdef"]
    finally:
        await conn.close()


# ============================================================================
# M1-02: REVERSIBLE UPGRADE/DOWNGRADE/RE-UPGRADE & PHASE 4 PRESERVATION (P59-02)
# ============================================================================


async def test_m1_02_upgrade_downgrade_reupgrade_preserves_phase4_and_foundation(
    rca_pg_env: dict[str, Any],
) -> None:
    """Upgrade/downgrade/re-upgrade changes only RCA objects; Phase 4 & foundation stay intact."""
    admin_conn = await asyncpg.connect(rca_pg_env["disp_admin_dsn"])
    try:
        inc_id = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
        seeded = await _ensure_incident_seeded(
            admin_conn,
            tenant_id=TENANT_A,
            slug="tenant-a",
            incident_id=inc_id,
            revisions=(1, 2),
        )

        phase4_and_foundation_tables = FOUNDATION_TABLES + PHASE4_TABLES
        phase4_and_foundation_fns = (
            "set_updated_at",
            "guard_incident_snapshot_change",
            "reject_incident_child_change",
            "guard_incident_publication_dispatch_change",
        )

        # Snapshot Phase 4 + foundation (catalog, grants, triggers, policies, rows, frozen bytes)
        p4_before = await _snapshot_tables_catalog_and_data(
            admin_conn,
            tables=phase4_and_foundation_tables,
            functions=phase4_and_foundation_fns,
            include_rows=True,
            include_grants=True,
        )
        # Snapshot frozen publication bytes explicitly
        pub_bytes_before = await admin_conn.fetch(
            """
            SELECT i.revision, i.aggregate_payload, d.kafka_key, d.kafka_value, d.kafka_headers_json
            FROM incident_publication_intents i
            JOIN incident_publication_dispatches d
              ON d.tenant_id = i.tenant_id
             AND d.incident_id = i.incident_id
             AND d.revision = i.revision
            ORDER BY i.revision
            """
        )
        assert len(pub_bytes_before) == 2
        if seeded is not None:
            assert (
                bytes(pub_bytes_before[0]["aggregate_payload"])
                == seeded["frozen_pub_bytes"][1]["intent_payload"]
            )
            assert (
                bytes(pub_bytes_before[0]["kafka_value"])
                == seeded["frozen_pub_bytes"][1]["kafka_value"]
            )

        rca_catalog_before = await _snapshot_tables_catalog_and_data(
            admin_conn,
            tables=RCA_TABLES,
            functions=RCA_TRIGGER_FUNCTIONS,
            include_rows=False,
            include_grants=False,
        )

        # Downgrade 20261207_0004 -> 20261127_0003
        try:
            down = _run_alembic(
                rca_pg_env["disp_admin_async_url"], "downgrade", PREVIOUS_ALEMBIC_HEAD
            )
            assert (
                down.returncode == 0
            ), f"alembic downgrade failed:\n{down.stdout}\n{down.stderr}"
            assert (
                await admin_conn.fetchval("SELECT version_num FROM alembic_version")
                == PREVIOUS_ALEMBIC_HEAD
            )

            # All 7 RCA tables and 3 RCA trigger functions MUST be absent
            for tbl in RCA_TABLES:
                assert (
                    await admin_conn.fetchval("SELECT to_regclass($1)", f"public.{tbl}")
                    is None
                )
            for fn in RCA_TRIGGER_FUNCTIONS:
                assert not await admin_conn.fetchval(
                    """
                    SELECT EXISTS(
                        SELECT 1 FROM pg_proc p
                        JOIN pg_namespace n ON n.oid = p.pronamespace
                        WHERE n.nspname = 'public' AND p.proname = $1
                    )
                    """,
                    fn,
                )

            # Phase 4 + foundation tables, records, grants, triggers, policies, frozen bytes unchanged
            p4_downgraded = await _snapshot_tables_catalog_and_data(
                admin_conn,
                tables=phase4_and_foundation_tables,
                functions=phase4_and_foundation_fns,
                include_rows=True,
                include_grants=True,
            )
            assert p4_downgraded == p4_before
            pub_bytes_downgraded = await admin_conn.fetch(
                """
                SELECT i.revision, i.aggregate_payload, d.kafka_key, d.kafka_value, d.kafka_headers_json
                FROM incident_publication_intents i
                JOIN incident_publication_dispatches d
                  ON d.tenant_id = i.tenant_id
                 AND d.incident_id = i.incident_id
                 AND d.revision = i.revision
                ORDER BY i.revision
                """
            )
            assert [dict(r) for r in pub_bytes_downgraded] == [
                dict(r) for r in pub_bytes_before
            ]
        finally:
            # Re-upgrade 20261127_0003 -> 20261207_0004
            up = _run_alembic(rca_pg_env["disp_admin_async_url"], "upgrade", "head")
            assert (
                up.returncode == 0
            ), f"alembic re-upgrade failed:\n{up.stdout}\n{up.stderr}"
            await grant_rca_runtime_privileges(
                admin_conn,
                db_name=rca_pg_env["db_name"],
                role_name=rca_pg_env["role_name"],
            )

        assert (
            await admin_conn.fetchval("SELECT version_num FROM alembic_version")
            == EXPECTED_ALEMBIC_HEAD
        )

        # RCA catalog restored 1:1
        rca_catalog_after = await _snapshot_tables_catalog_and_data(
            admin_conn,
            tables=RCA_TABLES,
            functions=RCA_TRIGGER_FUNCTIONS,
            include_rows=False,
            include_grants=False,
        )
        assert rca_catalog_after == rca_catalog_before

        # Phase 4 + foundation tables, records, grants, triggers, policies, frozen bytes unchanged
        p4_after = await _snapshot_tables_catalog_and_data(
            admin_conn,
            tables=phase4_and_foundation_tables,
            functions=phase4_and_foundation_fns,
            include_rows=True,
            include_grants=True,
        )
        assert p4_after == p4_before
        pub_bytes_after = await admin_conn.fetch(
            """
            SELECT i.revision, i.aggregate_payload, d.kafka_key, d.kafka_value, d.kafka_headers_json
            FROM incident_publication_intents i
            JOIN incident_publication_dispatches d
              ON d.tenant_id = i.tenant_id
             AND d.incident_id = i.incident_id
             AND d.revision = i.revision
            ORDER BY i.revision
            """
        )
        assert [dict(r) for r in pub_bytes_after] == [dict(r) for r in pub_bytes_before]
    finally:
        await admin_conn.close()


# ============================================================================
# M1-03: LEAST-PRIVILEGE RUNTIME ROLE & COLUMN-SCOPED GRANTS (N59-19, N59-20)
# ============================================================================


async def test_m1_03_runtime_role_attributes_and_least_privilege_grant_matrix(
    rca_pg_env: dict[str, Any],
) -> None:
    """Verify runtime role is NOSUPERUSER NOBYPASSRLS and strictly enforces grant matrix."""
    admin_conn = await asyncpg.connect(rca_pg_env["disp_admin_dsn"])
    rt_conn = await asyncpg.connect(rca_pg_env["runtime_dsn"])
    try:
        await _truncate_rca_tables(admin_conn)
        inc_a = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
        await _ensure_incident_seeded(
            admin_conn,
            tenant_id=TENANT_A,
            slug="tenant-a",
            incident_id=inc_a,
            revisions=(1, 2),
        )

        # 1. Verify runtime role attributes from pg_roles
        role_row = await rt_conn.fetchrow(
            """
            SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication
            FROM pg_roles
            WHERE rolname = current_user
            """
        )
        assert role_row is not None
        assert role_row["rolname"] == rca_pg_env["role_name"]
        assert role_row["rolsuper"] is False
        assert role_row["rolbypassrls"] is False
        assert role_row["rolcreatedb"] is False
        assert role_row["rolcreaterole"] is False
        assert role_row["rolreplication"] is False

        # 1b. Verify exact information_schema table & column grant sets (A1-R1 Section 2.4)
        rt_table_grants = {
            (r["table_name"], r["privilege_type"])
            for r in await admin_conn.fetch(
                """
                SELECT table_name, privilege_type
                FROM information_schema.role_table_grants
                WHERE table_schema = 'public' AND grantee = $1
                """,
                rca_pg_env["role_name"],
            )
        }
        expected_table_grants = {
            ("incidents", "SELECT"),
            ("incident_publication_intents", "SELECT"),
            *((tbl, "SELECT") for tbl in RCA_TABLES),
            *((tbl, "INSERT") for tbl in RCA_TABLES),
        }
        assert rt_table_grants == expected_table_grants

        rt_update_col_grants = {
            (r["table_name"], r["column_name"])
            for r in await admin_conn.fetch(
                """
                SELECT table_name, column_name
                FROM information_schema.role_column_grants
                WHERE table_schema = 'public'
                  AND grantee = $1
                  AND privilege_type = 'UPDATE'
                """,
                rca_pg_env["role_name"],
            )
        }
        expected_update_col_grants = {
            *(("rca_incident_targets", c) for c in TARGET_MUTABLE_COLUMNS),
            *(("rca_requests", c) for c in REQUEST_UPDATABLE_COLUMNS),
        }
        assert rt_update_col_grants == expected_update_col_grants

        # 1c. Verify REVOKE TEMPORARY ON DATABASE blocks TEMP table creation (42501)
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            async with rt_conn.transaction():
                await rt_conn.execute("CREATE TEMP TABLE _m1_temp_probe (x integer)")

        # 2. Verify Phase 4 read-only anchor access & forbidden writes / forbidden tables (N59-19)
        async with rt_conn.transaction():
            await rt_conn.execute(
                "SELECT set_config('app.current_tenant_id', $1, true)", str(TENANT_A)
            )
            inc_count = await rt_conn.fetchval("SELECT count(*) FROM incidents")
            intent_count = await rt_conn.fetchval(
                "SELECT count(*) FROM incident_publication_intents"
            )
            assert inc_count >= 1
            assert intent_count >= 1

            # SELECT ... FOR UPDATE on Phase 4 incidents MUST reject (42501)
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with rt_conn.transaction():
                    await rt_conn.fetch("SELECT incident_id FROM incidents FOR UPDATE")

            # INSERT/UPDATE/DELETE on incidents & incident_publication_intents MUST reject (42501)
            for sql in (
                "UPDATE incidents SET status = 'resolved'",
                "DELETE FROM incidents",
                "UPDATE incident_publication_intents SET schema_version = '1.2'",
                "DELETE FROM incident_publication_intents",
            ):
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    async with rt_conn.transaction():
                        await rt_conn.execute(sql)

            # Other 4 Phase 4 tables & all 5 foundation tables MUST reject SELECT (42501)
            for forbidden_tbl in PHASE4_FORBIDDEN_RCA_TABLES + FOUNDATION_TABLES:
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    async with rt_conn.transaction():
                        await rt_conn.fetchval(f"SELECT count(*) FROM {forbidden_tbl}")

        # 3. Verify 5 append-only RCA tables reject UPDATE and DELETE under runtime role (42501)
        async with rt_conn.transaction():
            await rt_conn.execute(
                "SELECT set_config('app.current_tenant_id', $1, true)", str(TENANT_A)
            )
            for tbl in RCA_APPEND_ONLY_TABLES:
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    async with rt_conn.transaction():
                        await rt_conn.execute(f"DELETE FROM {tbl}")
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    async with rt_conn.transaction():
                        await rt_conn.execute(f"UPDATE {tbl} SET tenant_id = tenant_id")

        # 4. Verify rca_incident_targets and rca_requests reject DELETE and immutable column UPDATE (42501)
        async with rt_conn.transaction():
            await rt_conn.execute(
                "SELECT set_config('app.current_tenant_id', $1, true)", str(TENANT_A)
            )
            for tbl in ("rca_incident_targets", "rca_requests"):
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    async with rt_conn.transaction():
                        await rt_conn.execute(f"DELETE FROM {tbl}")

            for col in TARGET_IMMUTABLE_COLUMNS:
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    async with rt_conn.transaction():
                        await rt_conn.execute(
                            f"UPDATE rca_incident_targets SET {col} = {col}"
                        )

            for col in REQUEST_IMMUTABLE_COLUMNS:
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    async with rt_conn.transaction():
                        await rt_conn.execute(f"UPDATE rca_requests SET {col} = {col}")

        # 5. Positive control: runtime role CAN perform valid column-scoped UPDATE on mutable columns
        a1 = _build_valid_rca_contracts(
            tenant_id=TENANT_A, incident_id=inc_a, incident_revision=1, generation=1
        )
        async with rt_conn.transaction():
            await rt_conn.execute(
                "SELECT set_config('app.current_tenant_id', $1, true)", str(TENANT_A)
            )
            await _insert_context_row(rt_conn, a1)
            await _insert_analysis_row(rt_conn, a1, generation=1)
            await rt_conn.execute(
                """
                INSERT INTO rca_incident_targets (
                    tenant_id, incident_id, created_at,
                    last_allocated_generation, current_incident_revision,
                    current_generation, current_analysis_id,
                    current_lifecycle_state, updated_at
                ) VALUES ($1, $2, $3, 0, NULL, NULL, NULL, 'unregistered', $3)
                """,
                TENANT_A,
                inc_a,
                _utc(10),
            )
            await rt_conn.execute(
                """
                UPDATE rca_incident_targets
                SET last_allocated_generation = 1,
                    current_incident_revision = 1,
                    current_generation = 1,
                    current_analysis_id = $1,
                    current_lifecycle_state = 'pending_result',
                    updated_at = $2
                WHERE incident_id = $3
                """,
                a1["analysis_id"],
                _utc(15),
                inc_a,
            )
            await _insert_delivery_request_row(rt_conn, a1)
            await rt_conn.execute(
                """
                UPDATE rca_requests
                SET bound_context_fingerprint = $1,
                    context_bound_at = $2,
                    request_state = 'context_bound',
                    attempt_count = 1,
                    claim_token = $3,
                    claimed_by = 'worker-rt',
                    claimed_at = $2,
                    claim_expires_at = $4,
                    last_error_code = 'CONTEXT_FAILURE',
                    updated_at = $2
                WHERE request_id = $5
                """,
                a1["context"].context_fingerprint,
                _utc(16),
                uuid4(),
                _utc(46),
                a1["delivery_req_id"],
            )
            await rt_conn.execute(
                """
                UPDATE rca_requests
                SET analysis_id = $1,
                    analysis_linked_at = $2,
                    request_state = 'analysis_linked',
                    updated_at = $2
                WHERE request_id = $3
                """,
                a1["analysis_id"],
                _utc(17),
                a1["delivery_req_id"],
            )
    finally:
        await rt_conn.close()
        await admin_conn.close()


# ============================================================================
# M1-04: RLS TENANT ISOLATION FOR READS & WRITES ON ALL 7 TABLES (N59-17, P59-12)
# ============================================================================


async def test_m1_04_rls_tenant_isolation_reads_and_writes(
    rca_pg_env: dict[str, Any],
) -> None:
    """Verify tenant RLS policies protect reads and writes across all 7 RCA tables."""
    admin_conn = await asyncpg.connect(rca_pg_env["disp_admin_dsn"])
    rt_conn = await asyncpg.connect(rca_pg_env["runtime_dsn"])
    try:
        await _truncate_rca_tables(admin_conn)

        inc_a = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
        inc_b = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1")
        await _ensure_incident_seeded(
            admin_conn,
            tenant_id=TENANT_A,
            slug="tenant-a",
            incident_id=inc_a,
            revisions=(1, 2),
        )
        await _ensure_incident_seeded(
            admin_conn,
            tenant_id=TENANT_B,
            slug="tenant-b",
            incident_id=inc_b,
            revisions=(1, 2),
        )

        # Build two analyses per tenant so all 7 tables (including supersessions) hold rows
        a1 = _build_valid_rca_contracts(
            tenant_id=TENANT_A,
            incident_id=inc_a,
            incident_revision=1,
            policy_fp=_hex64("d"),
            generation=1,
        )
        a2 = _build_valid_rca_contracts(
            tenant_id=TENANT_A,
            incident_id=inc_a,
            incident_revision=2,
            policy_fp=_hex64("d"),
            generation=2,
        )
        b1 = _build_valid_rca_contracts(
            tenant_id=TENANT_B,
            incident_id=inc_b,
            incident_revision=1,
            policy_fp=_hex64("d"),
            generation=1,
        )
        b2 = _build_valid_rca_contracts(
            tenant_id=TENANT_B,
            incident_id=inc_b,
            incident_revision=2,
            policy_fp=_hex64("d"),
            generation=2,
        )

        # Populate all 7 RCA tables for Tenant A and Tenant B using the runtime role
        for tenant_id, first, second in ((TENANT_A, a1, a2), (TENANT_B, b1, b2)):
            async with rt_conn.transaction():
                await rt_conn.execute(
                    "SELECT set_config('app.current_tenant_id', $1, true)",
                    str(tenant_id),
                )
                await _insert_context_row(rt_conn, first)
                await _insert_context_row(rt_conn, second)
                await _insert_analysis_row(rt_conn, first)
                await _insert_analysis_row(rt_conn, second)
                await _insert_result_row(rt_conn, first)
                await rt_conn.execute(
                    """
                    INSERT INTO rca_analysis_supersessions (
                        tenant_id, incident_id, superseded_analysis_id,
                        superseded_incident_revision, superseded_generation,
                        superseded_by_analysis_id, superseding_incident_revision,
                        superseding_generation, supersession_reason, superseded_at
                    ) VALUES ($1, $2, $3, 1, 1, $4, 2, 2, 'NEWER_INCIDENT_REVISION', $5)
                    """,
                    tenant_id,
                    first["identity"].incident_id,
                    first["analysis_id"],
                    second["analysis_id"],
                    _utc(25),
                )
                await rt_conn.execute(
                    """
                    INSERT INTO rca_incident_targets (
                        tenant_id, incident_id, created_at,
                        last_allocated_generation, current_incident_revision,
                        current_generation, current_analysis_id,
                        current_lifecycle_state, updated_at
                    ) VALUES ($1, $2, $3, 2, 2, 2, $4, 'pending_result', $3)
                    """,
                    tenant_id,
                    first["identity"].incident_id,
                    _utc(25),
                    second["analysis_id"],
                )
                await _insert_delivery_request_row(rt_conn, first)
                await rt_conn.execute(
                    """
                    INSERT INTO rca_run_attempts (
                        tenant_id, attempt_id, request_id, attempt_number,
                        claim_token, worker_id, analysis_id,
                        identity_unavailable_reason, outcome, failure_stage,
                        failure_code, started_at, finished_at, duration_seconds,
                        attempt_payload, recorded_at
                    ) VALUES (
                        $1, $2, $3, 1, $4, 'worker-1', $5, NULL,
                        'RECOVERABLE_FAILURE', 'PERSISTENCE', 'PERSISTENCE_FAILURE',
                        $6, $7, 1.0, $8, $7
                    )
                    """,
                    tenant_id,
                    first["attempt"].attempt_id,
                    first["delivery_req_id"],
                    uuid4(),
                    first["analysis_id"],
                    first["attempt"].started_at,
                    first["attempt"].finished_at,
                    first["attempt_bytes"],
                )

        # 1. Missing app.current_tenant_id GUC -> 0 rows visible on SELECT & 42501 on INSERT
        async with rt_conn.transaction():
            await rt_conn.execute(
                "SELECT set_config('app.current_tenant_id', '', true)"
            )
            for tbl in RCA_TABLES:
                assert await rt_conn.fetchval(f"SELECT count(*) FROM {tbl}") == 0
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with rt_conn.transaction():
                    await _insert_context_row(rt_conn, a1)

        # 2. Tenant B sees ONLY Tenant B rows across all 7 tables (0 Tenant A rows)
        async with rt_conn.transaction():
            await rt_conn.execute(
                "SELECT set_config('app.current_tenant_id', $1, true)", str(TENANT_B)
            )
            for tbl in RCA_TABLES:
                tenants_seen = {
                    r["tenant_id"]
                    for r in await rt_conn.fetch(
                        f"SELECT DISTINCT tenant_id FROM {tbl}"
                    )
                }
                assert tenants_seen == {TENANT_B}, f"RLS leak on {tbl}: {tenants_seen}"

            # Tenant B attempting cross-tenant INSERT for Tenant A rejects with 42501 across all 7 tables
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with rt_conn.transaction():
                    await _insert_context_row(rt_conn, a1)
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with rt_conn.transaction():
                    await _insert_analysis_row(
                        rt_conn, a1, generation=3, analysis_id=uuid4()
                    )
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with rt_conn.transaction():
                    await _insert_result_row(rt_conn, a2)
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        """
                        INSERT INTO rca_analysis_supersessions (
                            tenant_id, incident_id, superseded_analysis_id,
                            superseded_incident_revision, superseded_generation,
                            superseded_by_analysis_id, superseding_incident_revision,
                            superseding_generation, supersession_reason, superseded_at
                        ) VALUES ($1, $2, $3, 1, 1, $4, 2, 2, 'NEWER_INCIDENT_REVISION', $5)
                        """,
                        TENANT_A,
                        inc_a,
                        uuid4(),
                        a2["analysis_id"],
                        _utc(25),
                    )
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        """
                        INSERT INTO rca_incident_targets (
                            tenant_id, incident_id, created_at,
                            last_allocated_generation, current_incident_revision,
                            current_generation, current_analysis_id,
                            current_lifecycle_state, updated_at
                        ) VALUES ($1, $2, $3, 0, NULL, NULL, NULL, 'unregistered', $3)
                        """,
                        TENANT_A,
                        uuid4(),
                        _utc(25),
                    )
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with rt_conn.transaction():
                    await _insert_delivery_request_row(
                        rt_conn, a2, request_id=uuid4(), publication_event_id=uuid4()
                    )
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        """
                        INSERT INTO rca_run_attempts (
                            tenant_id, attempt_id, request_id, attempt_number,
                            claim_token, worker_id, analysis_id,
                            identity_unavailable_reason, outcome, failure_stage,
                            failure_code, started_at, finished_at, duration_seconds,
                            attempt_payload, recorded_at
                        ) VALUES (
                            $1, $2, $3, 2, $4, 'worker-b', $5, NULL,
                            'RECOVERABLE_FAILURE', 'PERSISTENCE', 'PERSISTENCE_FAILURE',
                            $6, $7, 1.0, $8, $7
                        )
                        """,
                        TENANT_A,
                        uuid4(),
                        a1["delivery_req_id"],
                        uuid4(),
                        a1["analysis_id"],
                        _utc(30),
                        _utc(31),
                        a1["attempt_bytes"],
                    )

            # Tenant B attempting UPDATE on Tenant A's target or request affects 0 rows
            res_t = await rt_conn.execute(
                """
                UPDATE rca_incident_targets
                SET last_allocated_generation = last_allocated_generation + 1,
                    updated_at = $2
                WHERE tenant_id = $1
                """,
                TENANT_A,
                _utc(40),
            )
            assert res_t == "UPDATE 0"
            res_r = await rt_conn.execute(
                """
                UPDATE rca_requests
                SET last_error_code = 'CONTEXT_FAILURE', updated_at = $2
                WHERE tenant_id = $1
                """,
                TENANT_A,
                _utc(40),
            )
            assert res_r == "UPDATE 0"
    finally:
        await rt_conn.close()
        await admin_conn.close()


# ============================================================================
# M1-05: TENANT-SCOPED UNIQUENESS, REFERENTIAL INTEGRITY & CHECKS
# ============================================================================


async def test_m1_05_tenant_scoped_uniqueness_referential_integrity_and_checks(
    rca_pg_env: dict[str, Any],
) -> None:
    """Verify PostgreSQL enforces uniqueness, FKs (incl. BLOCKING-01), uint64, and CHECKs."""
    admin_conn = await asyncpg.connect(rca_pg_env["disp_admin_dsn"])
    rt_conn = await asyncpg.connect(rca_pg_env["runtime_dsn"])
    try:
        await _truncate_rca_tables(admin_conn)

        inc_a = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
        inc_max = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa9")
        await _ensure_incident_seeded(
            admin_conn,
            tenant_id=TENANT_A,
            slug="tenant-a",
            incident_id=inc_a,
            revisions=(1, 2),
        )
        await _ensure_incident_seeded(
            admin_conn,
            tenant_id=TENANT_A,
            slug="tenant-a",
            incident_id=inc_max,
            revisions=(MAX_UINT64,),
        )

        # P59-14: Exact MAX_UINT64 (2^64 - 1) revision & generation round-trip without precision loss
        max_bundle = _build_valid_rca_contracts(
            tenant_id=TENANT_A,
            incident_id=inc_max,
            incident_revision=MAX_UINT64,
            generation=MAX_UINT64,
        )
        async with rt_conn.transaction():
            await rt_conn.execute(
                "SELECT set_config('app.current_tenant_id', $1, true)", str(TENANT_A)
            )
            await _insert_context_row(rt_conn, max_bundle)
            await _insert_analysis_row(rt_conn, max_bundle, generation=MAX_UINT64)
            stored_row = await rt_conn.fetchrow(
                """
                SELECT incident_revision, generation
                FROM rca_analyses
                WHERE tenant_id = $1 AND analysis_id = $2
                """,
                TENANT_A,
                max_bundle["analysis_id"],
            )
            assert stored_row is not None
            assert int(stored_row["incident_revision"]) == MAX_UINT64
            assert int(stored_row["generation"]) == MAX_UINT64

        a1 = _build_valid_rca_contracts(
            tenant_id=TENANT_A,
            incident_id=inc_a,
            incident_revision=1,
            policy_fp=_hex64("d"),
            generation=1,
        )
        a1_p2 = _build_valid_rca_contracts(
            tenant_id=TENANT_A,
            incident_id=inc_a,
            incident_revision=1,
            policy_fp=_hex64("9"),
            generation=2,
        )

        async with rt_conn.transaction():
            await rt_conn.execute(
                "SELECT set_config('app.current_tenant_id', $1, true)", str(TENANT_A)
            )
            await _insert_context_row(rt_conn, a1)
            await _insert_analysis_row(rt_conn, a1, generation=1)
            await _insert_delivery_request_row(rt_conn, a1)

            # 1. Duplicate 10-field identity with spoofed analysis_id -> 23505 (N59-11)
            with pytest.raises(asyncpg.UniqueViolationError) as exc_10f:
                async with rt_conn.transaction():
                    await _insert_analysis_row(
                        rt_conn, a1, generation=2, analysis_id=uuid4()
                    )
            assert exc_10f.value.constraint_name == "uq_rca_analyses_ten_field_identity"

            # 2. Duplicate (tenant_id, incident_id, generation) -> 23505 (N59-11)
            with pytest.raises(asyncpg.UniqueViolationError) as exc_gen:
                async with rt_conn.transaction():
                    await _insert_analysis_row(rt_conn, a1_p2, generation=1)
            assert (
                exc_gen.value.constraint_name == "uq_rca_analyses_incident_generation"
            )

            # 3. Second distinct DELIVERY for same (tenant, env, incident, rev) -> 23505 (N59-02)
            with pytest.raises(asyncpg.UniqueViolationError) as exc_deliv:
                async with rt_conn.transaction():
                    await _insert_delivery_request_row(
                        rt_conn, a1, request_id=uuid4(), publication_event_id=uuid4()
                    )
            assert (
                exc_deliv.value.constraint_name
                == "uq_rca_requests_one_delivery_per_revision"
            )

            # 4. Duplicate DELIVERY publication_event_id across revision 2 -> 23505
            a2 = _build_valid_rca_contracts(
                tenant_id=TENANT_A,
                incident_id=inc_a,
                incident_revision=2,
                policy_fp=_hex64("d"),
                generation=3,
            )
            with pytest.raises(asyncpg.UniqueViolationError) as exc_evt:
                async with rt_conn.transaction():
                    await _insert_delivery_request_row(
                        rt_conn,
                        a2,
                        request_id=uuid4(),
                        publication_event_id=a1["pub_event_id"],
                    )
            assert exc_evt.value.constraint_name == "uq_rca_requests_delivery_event"

            # 5. Multiple REANALYSE requests for same revision allowed, duplicate token -> 23505
            for req_id, tok in (
                (a1["reanalysis_req_id"], a1["reanalysis_token"]),
                (uuid4(), uuid4()),
            ):
                await rt_conn.execute(
                    """
                    INSERT INTO rca_requests (
                        tenant_id, request_id, command_kind, environment, incident_id,
                        incident_revision, incident_revision_fingerprint,
                        publication_event_id, request_token, context_mode,
                        reused_context_fingerprint, authorized_actor_id, authorization_ref,
                        handoff_id, handoff_fingerprint, policy_version, policy_fingerprint,
                        algorithm_version, executed_source_bundle_sha256, code_revision,
                        input_payload, request_payload_sha256, created_at,
                        bound_context_fingerprint, context_bound_at, analysis_id,
                        analysis_linked_at, request_state, attempt_count,
                        claim_token, claimed_by, claimed_at, claim_expires_at,
                        last_error_code, updated_at
                    ) VALUES (
                        $1, $2, 'REANALYSE', 'evaluation', $3,
                        1, $4,
                        NULL, $5, 'REUSE_BOUND',
                        $6, 'operator-1', 'ticket-1001',
                        $7, $8, 'rca-policy/1.0', $9,
                        'rca-baseline/1.0', $10, $11,
                        $12, $13, $14,
                        $6, $14, NULL,
                        NULL, 'context_bound', 0,
                        NULL, NULL, NULL, NULL,
                        NULL, $14
                    )
                    """,
                    TENANT_A,
                    req_id,
                    inc_a,
                    _hex64("a"),
                    tok,
                    a1["context"].context_fingerprint,
                    a1["rca_input"].source.handoff_id,
                    _hex64("b"),
                    _hex64("d"),
                    _hex64("e"),
                    _hex40("f"),
                    a1["input_bytes"],
                    a1["reanalysis_digest"],
                    _utc(15),
                )
            with pytest.raises(asyncpg.UniqueViolationError) as exc_tok:
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        """
                        INSERT INTO rca_requests (
                            tenant_id, request_id, command_kind, environment, incident_id,
                            incident_revision, incident_revision_fingerprint,
                            publication_event_id, request_token, context_mode,
                            reused_context_fingerprint, authorized_actor_id, authorization_ref,
                            handoff_id, handoff_fingerprint, policy_version, policy_fingerprint,
                            algorithm_version, executed_source_bundle_sha256, code_revision,
                            input_payload, request_payload_sha256, created_at,
                            bound_context_fingerprint, context_bound_at, analysis_id,
                            analysis_linked_at, request_state, attempt_count,
                            claim_token, claimed_by, claimed_at, claim_expires_at,
                            last_error_code, updated_at
                        ) VALUES (
                            $1, $2, 'REANALYSE', 'evaluation', $3,
                            1, $4,
                            NULL, $5, 'REFRESH',
                            NULL, 'operator-1', 'ticket-1001',
                            $6, $7, 'rca-policy/1.0', $8,
                            'rca-baseline/1.0', $9, $10,
                            $11, $12, $13,
                            NULL, NULL, NULL,
                            NULL, 'admitted', 0,
                            NULL, NULL, NULL, NULL,
                            NULL, $13
                        )
                        """,
                        TENANT_A,
                        uuid4(),
                        inc_a,
                        _hex64("a"),
                        a1["reanalysis_token"],
                        a1["rca_input"].source.handoff_id,
                        _hex64("b"),
                        _hex64("d"),
                        _hex64("e"),
                        _hex40("f"),
                        a1["input_bytes"],
                        a1["reanalysis_digest"],
                        _utc(15),
                    )
            assert exc_tok.value.constraint_name == "uq_rca_requests_reanalysis_token"

            # 6. Referential integrity: missing Phase 4 intent anchor (N59-01) -> 23503
            missing_rev_bundle = _build_valid_rca_contracts(
                tenant_id=TENANT_A, incident_id=inc_a, incident_revision=99
            )
            with pytest.raises(asyncpg.ForeignKeyViolationError):
                async with rt_conn.transaction():
                    await _insert_context_row(rt_conn, missing_rev_bundle)
            with pytest.raises(asyncpg.ForeignKeyViolationError):
                async with rt_conn.transaction():
                    await _insert_delivery_request_row(rt_conn, missing_rev_bundle)

            # 7. Referential integrity: missing context snapshot on REUSE_BOUND (N59-03) -> 23503
            with pytest.raises(asyncpg.ForeignKeyViolationError):
                async with rt_conn.transaction():
                    await _insert_delivery_request_row(
                        rt_conn,
                        a2,
                        request_id=uuid4(),
                        publication_event_id=uuid4(),
                        request_state="context_bound",
                        bound_context_fingerprint=_hex64("8"),
                        context_bound_at=_utc(16),
                        created_at=_utc(15),
                        updated_at=_utc(16),
                    )

            # 8. BLOCKING-01 / P59-17: Post-context pre-registration PERSISTENCE failure attempt
            #    with non-NULL analysis_id NOT present in rca_analyses MUST SUCCEED!
            unregistered_aid = uuid4()
            await rt_conn.execute(
                """
                INSERT INTO rca_run_attempts (
                    tenant_id, attempt_id, request_id, attempt_number,
                    claim_token, worker_id, analysis_id,
                    identity_unavailable_reason, outcome, failure_stage,
                    failure_code, started_at, finished_at, duration_seconds,
                    attempt_payload, recorded_at
                ) VALUES (
                    $1, $2, $3, 1, $4, 'worker-1', $5, NULL,
                    'RECOVERABLE_FAILURE', 'PERSISTENCE', 'PERSISTENCE_FAILURE',
                    $6, $7, 0.5, $8, $7
                )
                """,
                TENANT_A,
                uuid4(),
                a1["delivery_req_id"],
                uuid4(),
                unregistered_aid,
                _utc(10),
                _utc(11),
                a1["attempt_bytes"],
            )
            # Duplicate (tenant_id, request_id, attempt_number) -> 23505
            with pytest.raises(asyncpg.UniqueViolationError) as exc_att:
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        """
                        INSERT INTO rca_run_attempts (
                            tenant_id, attempt_id, request_id, attempt_number,
                            claim_token, worker_id, analysis_id,
                            identity_unavailable_reason, outcome, failure_stage,
                            failure_code, started_at, finished_at, duration_seconds,
                            attempt_payload, recorded_at
                        ) VALUES (
                            $1, $2, $3, 1, $4, 'worker-1', $5, NULL,
                            'RECOVERABLE_FAILURE', 'PERSISTENCE', 'PERSISTENCE_FAILURE',
                            $6, $7, 0.5, $8, $7
                        )
                        """,
                        TENANT_A,
                        uuid4(),
                        a1["delivery_req_id"],
                        uuid4(),
                        unregistered_aid,
                        _utc(10),
                        _utc(11),
                        a1["attempt_bytes"],
                    )
            assert exc_att.value.constraint_name == "uq_rca_run_attempts_req_num"

            # 9. CHECK constraints: SUPERSEDED status in rca_analysis_results rejected (N59-14)
            with pytest.raises(asyncpg.CheckViolationError):
                async with rt_conn.transaction():
                    await _insert_result_row(
                        rt_conn, a1, status="SUPERSEDED", reason="SUPERSEDED"
                    )
            # COMPLETE with truncated=True or hypothesis_count=0 rejected
            with pytest.raises(asyncpg.CheckViolationError):
                async with rt_conn.transaction():
                    await _insert_result_row(
                        rt_conn,
                        a1,
                        status="COMPLETE",
                        reason=None,
                        truncated=True,
                        hypothesis_count=1,
                    )
            with pytest.raises(asyncpg.CheckViolationError):
                async with rt_conn.transaction():
                    await _insert_result_row(
                        rt_conn,
                        a1,
                        status="COMPLETE",
                        reason=None,
                        truncated=False,
                        hypothesis_count=0,
                    )
            # Invalid status/reason pairing rejected
            with pytest.raises(asyncpg.CheckViolationError):
                async with rt_conn.transaction():
                    await _insert_result_row(
                        rt_conn, a1, status="AMBIGUOUS", reason="NO_CANDIDATES"
                    )

            # Unbound attempt with post-context failure_stage rejected (23514)
            with pytest.raises(asyncpg.CheckViolationError):
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        """
                        INSERT INTO rca_run_attempts (
                            tenant_id, attempt_id, request_id, attempt_number,
                            claim_token, worker_id, analysis_id,
                            identity_unavailable_reason, outcome, failure_stage,
                            failure_code, started_at, finished_at, duration_seconds,
                            attempt_payload, recorded_at
                        ) VALUES (
                            $1, $2, $3, 2, $4, 'worker-1', NULL, 'CONTEXT_NOT_BOUND',
                            'RECOVERABLE_FAILURE', 'SCORING', 'SCORING_FAILURE',
                            $5, $6, 0.5, $7, $6
                        )
                        """,
                        TENANT_A,
                        uuid4(),
                        a1["delivery_req_id"],
                        uuid4(),
                        _utc(12),
                        _utc(13),
                        a1["attempt_bytes"],
                    )
            # TERMINAL_COMMITTED with non-null failure fields rejected (NON-BLOCKING-01)
            with pytest.raises(asyncpg.CheckViolationError):
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        """
                        INSERT INTO rca_run_attempts (
                            tenant_id, attempt_id, request_id, attempt_number,
                            claim_token, worker_id, analysis_id,
                            identity_unavailable_reason, outcome, failure_stage,
                            failure_code, started_at, finished_at, duration_seconds,
                            attempt_payload, recorded_at
                        ) VALUES (
                            $1, $2, $3, 2, $4, 'worker-1', $5, NULL,
                            'TERMINAL_COMMITTED', 'PERSISTENCE', 'PERSISTENCE_FAILURE',
                            $6, $7, 0.5, $8, $7
                        )
                        """,
                        TENANT_A,
                        uuid4(),
                        a1["delivery_req_id"],
                        uuid4(),
                        a1["analysis_id"],
                        _utc(12),
                        _utc(13),
                        a1["attempt_bytes"],
                    )
            # M1-R1 BLOCKING-02: TERMINAL_COMMITTED with analysis_id IS NULL rejected
            with pytest.raises(asyncpg.CheckViolationError):
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        """
                        INSERT INTO rca_run_attempts (
                            tenant_id, attempt_id, request_id, attempt_number,
                            claim_token, worker_id, analysis_id,
                            identity_unavailable_reason, outcome, failure_stage,
                            failure_code, started_at, finished_at, duration_seconds,
                            attempt_payload, recorded_at
                        ) VALUES (
                            $1, $2, $3, 2, $4, 'worker-1', NULL, 'CONTEXT_NOT_BOUND',
                            'TERMINAL_COMMITTED', NULL, NULL,
                            $5, $6, 0.5, $7, $6
                        )
                        """,
                        TENANT_A,
                        uuid4(),
                        a1["delivery_req_id"],
                        uuid4(),
                        _utc(12),
                        _utc(13),
                        a1["attempt_bytes"],
                    )
            # M1-R1 BLOCKING-02: NaN and Infinity duration_seconds rejected
            for bad_duration in (float("nan"), float("inf"), float("-inf")):
                with pytest.raises(asyncpg.CheckViolationError):
                    async with rt_conn.transaction():
                        await rt_conn.execute(
                            """
                            INSERT INTO rca_run_attempts (
                                tenant_id, attempt_id, request_id, attempt_number,
                                claim_token, worker_id, analysis_id,
                                identity_unavailable_reason, outcome, failure_stage,
                                failure_code, started_at, finished_at, duration_seconds,
                                attempt_payload, recorded_at
                            ) VALUES (
                                $1, $2, $3, 2, $4, 'worker-1', $5, NULL,
                                'TERMINAL_COMMITTED', NULL, NULL,
                                $6, $7, $8, $9, $7
                            )
                            """,
                            TENANT_A,
                            uuid4(),
                            a1["delivery_req_id"],
                            uuid4(),
                            a1["analysis_id"],
                            _utc(12),
                            _utc(13),
                            bad_duration,
                            a1["attempt_bytes"],
                        )
            # Positive control: valid TERMINAL_COMMITTED attempt with finite 0.0 duration succeeds
            await rt_conn.execute(
                """
                INSERT INTO rca_run_attempts (
                    tenant_id, attempt_id, request_id, attempt_number,
                    claim_token, worker_id, analysis_id,
                    identity_unavailable_reason, outcome, failure_stage,
                    failure_code, started_at, finished_at, duration_seconds,
                    attempt_payload, recorded_at
                ) VALUES (
                    $1, $2, $3, 2, $4, 'worker-1', $5, NULL,
                    'TERMINAL_COMMITTED', NULL, NULL,
                    $6, $7, 0.0, $8, $7
                )
                """,
                TENANT_A,
                uuid4(),
                a1["delivery_req_id"],
                uuid4(),
                a1["analysis_id"],
                _utc(12),
                _utc(12),
                a1["attempt_bytes"],
            )

            # Supersessions CHECK: reversed order & wrong reason rejected
            await _insert_analysis_row(rt_conn, a1_p2, generation=2)
            with pytest.raises(asyncpg.CheckViolationError):
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        """
                        INSERT INTO rca_analysis_supersessions (
                            tenant_id, incident_id, superseded_analysis_id,
                            superseded_incident_revision, superseded_generation,
                            superseded_by_analysis_id, superseding_incident_revision,
                            superseding_generation, supersession_reason, superseded_at
                        ) VALUES ($1, $2, $3, 1, 2, $4, 1, 1, 'AUTHORIZED_REANALYSIS', $5)
                        """,
                        TENANT_A,
                        inc_a,
                        a1_p2["analysis_id"],
                        a1["analysis_id"],
                        _utc(25),
                    )
            with pytest.raises(asyncpg.CheckViolationError):
                async with rt_conn.transaction():
                    await rt_conn.execute(
                        """
                        INSERT INTO rca_analysis_supersessions (
                            tenant_id, incident_id, superseded_analysis_id,
                            superseded_incident_revision, superseded_generation,
                            superseded_by_analysis_id, superseding_incident_revision,
                            superseding_generation, supersession_reason, superseded_at
                        ) VALUES ($1, $2, $3, 1, 1, $4, 1, 2, 'NEWER_INCIDENT_REVISION', $5)
                        """,
                        TENANT_A,
                        inc_a,
                        a1["analysis_id"],
                        a1_p2["analysis_id"],
                        _utc(25),
                    )
    finally:
        await rt_conn.close()
        await admin_conn.close()


# ============================================================================
# M1-06: TRIGGER IMMUTABILITY, FORBIDDEN DELETIONS & BLOCKING-02 GUARDS
# ============================================================================


async def test_m1_06_trigger_immutability_forbidden_deletions_and_state_guards(
    rca_pg_env: dict[str, Any],
) -> None:
    """Verify DB triggers reject immutable changes, deletes, and illegal transitions (55000)."""
    admin_conn = await asyncpg.connect(rca_pg_env["disp_admin_dsn"])
    try:
        await _truncate_rca_tables(admin_conn)

        inc_a = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
        await _ensure_incident_seeded(
            admin_conn,
            tenant_id=TENANT_A,
            slug="tenant-a",
            incident_id=inc_a,
            revisions=(1, 2),
        )
        a1 = _build_valid_rca_contracts(
            tenant_id=TENANT_A,
            incident_id=inc_a,
            incident_revision=1,
            policy_fp=_hex64("d"),
            generation=1,
        )
        a2_rev2 = _build_valid_rca_contracts(
            tenant_id=TENANT_A,
            incident_id=inc_a,
            incident_revision=2,
            policy_fp=_hex64("d"),
            generation=2,
        )
        a3_rev2 = _build_valid_rca_contracts(
            tenant_id=TENANT_A,
            incident_id=inc_a,
            incident_revision=2,
            policy_fp=_hex64("8"),
            generation=3,
        )

        async with admin_conn.transaction():
            await admin_conn.execute(
                "SELECT set_config('app.current_tenant_id', $1, true)", str(TENANT_A)
            )
            await _insert_context_row(admin_conn, a1)
            await _insert_context_row(admin_conn, a2_rev2)
            await _insert_analysis_row(admin_conn, a1, generation=1)
            await _insert_analysis_row(admin_conn, a2_rev2, generation=2)
            await _insert_analysis_row(admin_conn, a3_rev2, generation=3)
            await _insert_result_row(admin_conn, a1)
            await admin_conn.execute(
                """
                INSERT INTO rca_analysis_supersessions (
                    tenant_id, incident_id, superseded_analysis_id,
                    superseded_incident_revision, superseded_generation,
                    superseded_by_analysis_id, superseding_incident_revision,
                    superseding_generation, supersession_reason, superseded_at
                ) VALUES ($1, $2, $3, 1, 1, $4, 2, 2, 'NEWER_INCIDENT_REVISION', $5)
                """,
                TENANT_A,
                inc_a,
                a1["analysis_id"],
                a2_rev2["analysis_id"],
                _utc(25),
            )
            await _insert_delivery_request_row(admin_conn, a1)
            await admin_conn.execute(
                """
                INSERT INTO rca_run_attempts (
                    tenant_id, attempt_id, request_id, attempt_number,
                    claim_token, worker_id, analysis_id,
                    identity_unavailable_reason, outcome, failure_stage,
                    failure_code, started_at, finished_at, duration_seconds,
                    attempt_payload, recorded_at
                ) VALUES (
                    $1, $2, $3, 1, $4, 'worker-1', $5, NULL,
                    'RECOVERABLE_FAILURE', 'PERSISTENCE', 'PERSISTENCE_FAILURE',
                    $6, $7, 1.0, $8, $7
                )
                """,
                TENANT_A,
                a1["attempt"].attempt_id,
                a1["delivery_req_id"],
                uuid4(),
                a1["analysis_id"],
                a1["attempt"].started_at,
                a1["attempt"].finished_at,
                a1["attempt_bytes"],
            )

            # 1. All 5 append-only tables reject UPDATE and DELETE with SQLSTATE 55000 (N59-13)
            for tbl in RCA_APPEND_ONLY_TABLES:
                with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                    async with admin_conn.transaction():
                        await admin_conn.execute(
                            f"UPDATE {tbl} SET tenant_id = tenant_id"
                        )
                with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                    async with admin_conn.transaction():
                        await admin_conn.execute(f"DELETE FROM {tbl}")

            # 2. rca_incident_targets guard_rca_incident_target_change() exact BLOCKING-02 matrix
            await admin_conn.execute(
                """
                INSERT INTO rca_incident_targets (
                    tenant_id, incident_id, created_at,
                    last_allocated_generation, current_incident_revision,
                    current_generation, current_analysis_id,
                    current_lifecycle_state, updated_at
                ) VALUES ($1, $2, $3, 0, NULL, NULL, NULL, 'unregistered', $3)
                """,
                TENANT_A,
                inc_a,
                _utc(10),
            )
            # DELETE prohibited (55000)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute("DELETE FROM rca_incident_targets")
            # Immutable columns prohibited (55000)
            for sql, arg in (
                ("UPDATE rca_incident_targets SET tenant_id = $1", uuid4()),
                ("UPDATE rca_incident_targets SET incident_id = $1", uuid4()),
                ("UPDATE rca_incident_targets SET created_at = $1", _utc(11)),
            ):
                with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                    async with admin_conn.transaction():
                        await admin_conn.execute(sql, arg)
            # No-op on unregistered prohibited (55000)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        "UPDATE rca_incident_targets SET updated_at = $1", _utc(12)
                    )
            # Advancing directly to completed prohibited (55000)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        """
                        UPDATE rca_incident_targets
                        SET last_allocated_generation = 1,
                            current_incident_revision = 1,
                            current_generation = 1,
                            current_analysis_id = $1,
                            current_lifecycle_state = 'completed',
                            updated_at = $2
                        """,
                        a1["analysis_id"],
                        _utc(15),
                    )

            # Valid: unregistered -> pending_result (rev=1, gen=1)
            await admin_conn.execute(
                """
                UPDATE rca_incident_targets
                SET last_allocated_generation = 1,
                    current_incident_revision = 1,
                    current_generation = 1,
                    current_analysis_id = $1,
                    current_lifecycle_state = 'pending_result',
                    updated_at = $2
                """,
                a1["analysis_id"],
                _utc(15),
            )
            # Valid: advance to rev=2, gen=2, pending_result
            await admin_conn.execute(
                """
                UPDATE rca_incident_targets
                SET last_allocated_generation = 2,
                    current_incident_revision = 2,
                    current_generation = 2,
                    current_analysis_id = $1,
                    current_lifecycle_state = 'pending_result',
                    updated_at = $2
                """,
                a2_rev2["analysis_id"],
                _utc(20),
            )
            # Target regression to rev=1, gen=1 prohibited (55000, N59-10)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        """
                        UPDATE rca_incident_targets
                        SET last_allocated_generation = 3,
                            current_incident_revision = 1,
                            current_generation = 1,
                            current_analysis_id = $1,
                            current_lifecycle_state = 'pending_result',
                            updated_at = $2
                        """,
                        a1["analysis_id"],
                        _utc(21),
                    )
            # Spurious no-op while pending_result prohibited (55000)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        "UPDATE rca_incident_targets SET updated_at = $1", _utc(21)
                    )
            # BLOCKING-02 / P59-10 Subcase A: late lower-rev gen allocation while pending_result ALLOWED
            await admin_conn.execute(
                """
                UPDATE rca_incident_targets
                SET last_allocated_generation = 3, updated_at = $1
                """,
                _utc(22),
            )
            # Settling pending_result -> completed while incrementing gen prohibited (55000)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        """
                        UPDATE rca_incident_targets
                        SET last_allocated_generation = 4,
                            current_lifecycle_state = 'completed',
                            updated_at = $1
                        """,
                        _utc(23),
                    )
            # Valid: settle pending_result -> completed with unchanged last_allocated_generation
            await admin_conn.execute(
                """
                UPDATE rca_incident_targets
                SET current_lifecycle_state = 'completed', updated_at = $1
                """,
                _utc(24),
            )
            # Illegal transitions on completed target (55000, N59-10):
            # revert to pending_result, flip to terminal_failed, or no-op
            for state, next_gen in (
                ("pending_result", 3),
                ("terminal_failed", 3),
                ("terminal_failed", 4),
                ("completed", 3),
            ):
                with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                    async with admin_conn.transaction():
                        await admin_conn.execute(
                            """
                            UPDATE rca_incident_targets
                            SET last_allocated_generation = $1,
                                current_lifecycle_state = $2,
                                updated_at = $3
                            """,
                            Decimal(next_gen),
                            state,
                            _utc(25),
                        )
            # BLOCKING-02 / P59-10 Subcase B: completed -> completed with last_gen + 1 ALLOWED
            await admin_conn.execute(
                """
                UPDATE rca_incident_targets
                SET last_allocated_generation = 4, updated_at = $1
                """,
                _utc(26),
            )
            # updated_at regression & last_allocated_generation jump +2 / decrement prohibited (55000)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        "UPDATE rca_incident_targets SET last_allocated_generation = 5, updated_at = $1",
                        _utc(25),
                    )
            for bad_gen in (3, 6):
                with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                    async with admin_conn.transaction():
                        await admin_conn.execute(
                            "UPDATE rca_incident_targets SET last_allocated_generation = $1, updated_at = $2",
                            Decimal(bad_gen),
                            _utc(27),
                        )
            # Advance to gen=5 (a3_rev2), settle to terminal_failed, and verify terminal_failed matrix
            a5_rev2 = _build_valid_rca_contracts(
                tenant_id=TENANT_A,
                incident_id=inc_a,
                incident_revision=2,
                policy_fp=_hex64("7"),
                generation=5,
            )
            await _insert_analysis_row(admin_conn, a5_rev2, generation=5)
            await admin_conn.execute(
                """
                UPDATE rca_incident_targets
                SET last_allocated_generation = 5,
                    current_incident_revision = 2,
                    current_generation = 5,
                    current_analysis_id = $1,
                    current_lifecycle_state = 'pending_result',
                    updated_at = $2
                """,
                a5_rev2["analysis_id"],
                _utc(28),
            )
            await admin_conn.execute(
                """
                UPDATE rca_incident_targets
                SET current_lifecycle_state = 'terminal_failed', updated_at = $1
                """,
                _utc(29),
            )
            for state, next_gen in (
                ("pending_result", 5),
                ("completed", 5),
                ("completed", 6),
                ("terminal_failed", 5),
            ):
                with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                    async with admin_conn.transaction():
                        await admin_conn.execute(
                            """
                            UPDATE rca_incident_targets
                            SET last_allocated_generation = $1,
                                current_lifecycle_state = $2,
                                updated_at = $3
                            """,
                            Decimal(next_gen),
                            state,
                            _utc(30),
                        )
            # BLOCKING-02: terminal_failed -> terminal_failed with last_gen + 1 ALLOWED
            await admin_conn.execute(
                """
                UPDATE rca_incident_targets
                SET last_allocated_generation = 6, updated_at = $1
                """,
                _utc(31),
            )

            # 3. rca_requests guard_rca_request_change(): DELETE, 23 immutable cols, 4 write-once, states
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute("DELETE FROM rca_requests")

            # Every single one of the 23 immutable columns rejects UPDATE with 55000
            immutable_mutations: list[tuple[str, Any]] = [
                ("tenant_id", uuid4()),
                ("request_id", uuid4()),
                ("command_kind", "REANALYSE"),
                ("environment", "prod"),
                ("incident_id", uuid4()),
                ("incident_revision", Decimal(2)),
                ("incident_revision_fingerprint", _hex64("0")),
                ("publication_event_id", uuid4()),
                ("request_token", uuid4()),
                ("context_mode", "REFRESH"),
                ("reused_context_fingerprint", _hex64("0")),
                ("authorized_actor_id", "evil"),
                ("authorization_ref", "evil-ref"),
                ("handoff_id", uuid4()),
                ("handoff_fingerprint", _hex64("0")),
                ("policy_version", "rca-policy/2.0"),
                ("policy_fingerprint", _hex64("0")),
                ("algorithm_version", "rca-baseline/2.0"),
                ("executed_source_bundle_sha256", _hex64("0")),
                ("code_revision", _hex40("0")),
                ("input_payload", b'{"mutated":true}'),
                ("request_payload_sha256", _hex64("0")),
                ("created_at", _utc(6)),
            ]
            assert tuple(c for c, _ in immutable_mutations) == REQUEST_IMMUTABLE_COLUMNS
            for col, val in immutable_mutations:
                with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                    async with admin_conn.transaction():
                        await admin_conn.execute(
                            f"UPDATE rca_requests SET {col} = $1 WHERE request_id = $2",
                            val,
                            a1["delivery_req_id"],
                        )

            # Illegal skip admitted -> analysis_linked rejected (55000)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        """
                        UPDATE rca_requests
                        SET bound_context_fingerprint = $1,
                            context_bound_at = $2,
                            analysis_id = $3,
                            analysis_linked_at = $2,
                            request_state = 'analysis_linked',
                            updated_at = $2
                        WHERE request_id = $4
                        """,
                        a1["context"].context_fingerprint,
                        _utc(12),
                        a1["analysis_id"],
                        a1["delivery_req_id"],
                    )

            # Valid: admitted -> context_bound
            await admin_conn.execute(
                """
                UPDATE rca_requests
                SET bound_context_fingerprint = $1,
                    context_bound_at = $2,
                    request_state = 'context_bound',
                    attempt_count = 1,
                    updated_at = $2
                WHERE request_id = $3
                """,
                a1["context"].context_fingerprint,
                _utc(12),
                a1["delivery_req_id"],
            )
            # Write-once context columns reject mutation once non-NULL (55000, N59-07)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        """
                        UPDATE rca_requests
                        SET bound_context_fingerprint = $1
                        WHERE request_id = $2
                        """,
                        _hex64("0"),
                        a1["delivery_req_id"],
                    )
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        """
                        UPDATE rca_requests
                        SET context_bound_at = $1
                        WHERE request_id = $2
                        """,
                        _utc(13),
                        a1["delivery_req_id"],
                    )
            # Backward state context_bound -> admitted rejected (55000)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        """
                        UPDATE rca_requests
                        SET request_state = 'admitted', updated_at = $1
                        WHERE request_id = $2
                        """,
                        _utc(13),
                        a1["delivery_req_id"],
                    )
            # attempt_count & updated_at regression rejected (55000)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        "UPDATE rca_requests SET attempt_count = 0 WHERE request_id = $1",
                        a1["delivery_req_id"],
                    )
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        "UPDATE rca_requests SET updated_at = $1 WHERE request_id = $2",
                        _utc(11),
                        a1["delivery_req_id"],
                    )

            # Valid: context_bound -> analysis_linked
            await admin_conn.execute(
                """
                UPDATE rca_requests
                SET analysis_id = $1,
                    analysis_linked_at = $2,
                    request_state = 'analysis_linked',
                    updated_at = $2
                WHERE request_id = $3
                """,
                a1["analysis_id"],
                _utc(14),
                a1["delivery_req_id"],
            )
            # Write-once analysis columns reject mutation once non-NULL (55000, N59-07)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        "UPDATE rca_requests SET analysis_id = $1 WHERE request_id = $2",
                        uuid4(),
                        a1["delivery_req_id"],
                    )
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        "UPDATE rca_requests SET analysis_linked_at = $1 WHERE request_id = $2",
                        _utc(15),
                        a1["delivery_req_id"],
                    )

            # Valid: analysis_linked -> completed
            await admin_conn.execute(
                """
                UPDATE rca_requests
                SET request_state = 'completed', updated_at = $1
                WHERE request_id = $2
                """,
                _utc(16),
                a1["delivery_req_id"],
            )
            # ANY update on terminal completed request rejected (55000, N59-05)
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        "UPDATE rca_requests SET last_error_code = 'PERSISTENCE_FAILURE', updated_at = $1 WHERE request_id = $2",
                        _utc(17),
                        a1["delivery_req_id"],
                    )

            # Valid: direct context_bound -> completed deduplication (T07 Branch A) & terminal_failed immutability
            dedup_req_id = uuid4()
            await _insert_delivery_request_row(
                admin_conn,
                a2_rev2,
                request_id=dedup_req_id,
                publication_event_id=uuid4(),
                request_state="context_bound",
                bound_context_fingerprint=a2_rev2["context"].context_fingerprint,
                context_bound_at=_utc(12),
                created_at=_utc(10),
                updated_at=_utc(12),
            )
            await admin_conn.execute(
                """
                UPDATE rca_requests
                SET analysis_id = $1,
                    analysis_linked_at = $2,
                    request_state = 'completed',
                    updated_at = $2
                WHERE request_id = $3
                """,
                a2_rev2["analysis_id"],
                _utc(14),
                dedup_req_id,
            )

            tf_req_id = uuid4()
            await admin_conn.execute(
                """
                INSERT INTO rca_requests (
                    tenant_id, request_id, command_kind, environment, incident_id,
                    incident_revision, incident_revision_fingerprint,
                    publication_event_id, request_token, context_mode,
                    reused_context_fingerprint, authorized_actor_id, authorization_ref,
                    handoff_id, handoff_fingerprint, policy_version, policy_fingerprint,
                    algorithm_version, executed_source_bundle_sha256, code_revision,
                    input_payload, request_payload_sha256, created_at,
                    bound_context_fingerprint, context_bound_at, analysis_id,
                    analysis_linked_at, request_state, attempt_count,
                    claim_token, claimed_by, claimed_at, claim_expires_at,
                    last_error_code, updated_at
                ) VALUES (
                    $1, $2, 'REANALYSE', 'evaluation', $3,
                    2, $4,
                    NULL, $5, 'REUSE_BOUND',
                    $6, 'operator-1', 'ticket-tf',
                    $7, $8, 'rca-policy/1.0', $9,
                    'rca-baseline/1.0', $10, $11,
                    $12, $13, $14,
                    $6, $14, NULL,
                    NULL, 'context_bound', 1,
                    NULL, NULL, NULL, NULL,
                    NULL, $14
                )
                """,
                TENANT_A,
                tf_req_id,
                inc_a,
                _hex64("a"),
                uuid4(),
                a2_rev2["context"].context_fingerprint,
                a2_rev2["rca_input"].source.handoff_id,
                _hex64("b"),
                _hex64("d"),
                _hex64("e"),
                _hex40("f"),
                a2_rev2["input_bytes"],
                a2_rev2["reanalysis_digest"],
                _utc(15),
            )
            await admin_conn.execute(
                """
                UPDATE rca_requests
                SET analysis_id = $1,
                    analysis_linked_at = $2,
                    request_state = 'terminal_failed',
                    updated_at = $2
                WHERE request_id = $3
                """,
                a2_rev2["analysis_id"],
                _utc(16),
                tf_req_id,
            )
            with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError):
                async with admin_conn.transaction():
                    await admin_conn.execute(
                        "UPDATE rca_requests SET last_error_code = 'SCORING_FAILURE', updated_at = $1 WHERE request_id = $2",
                        _utc(17),
                        tf_req_id,
                    )
    finally:
        await admin_conn.close()
