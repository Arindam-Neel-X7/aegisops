"""Task 5.9-T1 — Real PostgreSQL 16 concurrency & failure qualification suite.

Marked ``pytest.mark.integration``. Proves the approved Task 5.9-S1-R1 persistence
lifecycle using independently coordinated PostgreSQL 16 sessions under a dedicated
least-privilege ``NOSUPERUSER NOBYPASSRLS`` runtime role.

Required qualification families & exit gates proven:
1. Identical and conflicting replay (DELIVERY & REANALYSE; R1-F01/02/11/12/17, N59-02).
2. Concurrent duplicate admission & lock-synchronized registration (R1-F08, P59-06):
   explicit ``asyncio.Barrier`` / ``asyncio.Event`` + live ``pg_locks`` / ``pg_stat_activity``
   lock-wait observation proving 1 logical analysis for concurrent equal 10-field identities.
3. Competing context bindings & server-clock expired owners (P59-04, N59-06/09/12/15):
   synchronized against PostgreSQL ``clock_timestamp()`` and explicit ``asyncio.Event``
   barriers proving stale writers receive exact ``RCAClaimLostError`` on T06/T07/T08/T09.
4. Rollback at every durable boundary (T01, T05, T06, T07/R1-F09, T08, T09) with
   independent observer sessions proving uncommitted invisibility, zero partial state on
   rollback, and immediate committed visibility on retry.
5. Late completion after a newer revision or generation (R1-F10, R1-F15, P59-10, P59-15)
   with explicit compute-stage barriers proving stale completions never regress current target.
6. Cross-tenant isolation (reads, writes, RLS 42501, missing GUC, superuser rejection) and
   unauthorized reanalysis (R1-F14, P59-12, N59-17).
7. Stored payload, reference, and fingerprint corruption across context snapshots, analyses,
   immutable results, incident targets, requests, and run attempts (N59-18).
8. Disposable resource cleanup verification proving teardown removes ONLY resources created
   by the qualification run while preserving all pre-existing and concurrent databases/roles.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
from typing import Any
from uuid import UUID, uuid4

import asyncpg
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.rca.identity import (
    compute_context_fingerprint,
    compute_result_fingerprint,
)
from app.rca.models import (
    AnalysisStatus,
    DispositionReason,
    ExecutionPins,
    FailureCode,
    ProviderCoverage,
    RCAAnalysis,
    RCAContextSnapshot,
    RCAFailure,
    RCAInput,
    RCAInputReference,
    RCARunAttempt,
    TopologyReference,
)
from app.rca.persistence_contracts import (
    MIN_CLAIM_LEASE_SECONDS,
    AdmissionDisposition,
    BindContextCommand,
    CallerScopeBinding,
    ClaimDisposition,
    ClaimRequestCommand,
    CommitAnalysisResultCommand,
    ContextBindDisposition,
    ContextMode,
    CurrentResolutionState,
    ReanalysisAuthorization,
    RecordRecoverableAttemptFailureCommand,
    RegisterAnalysisCommand,
    RegistrationDisposition,
    RequestState,
    SupersessionReason,
    TargetLifecycleState,
    derive_analysis_identity_from_bound,
)
from app.rca.service import (
    AnalysisComputationInput,
    LifecycleOutcome,
    RCAClaimLostError,
    RCAExecutionPinMismatchError,
    RCAPersistenceCorruptionError,
    RCAPersistenceTenantError,
    RCAReanalysisUnauthorizedError,
    RCARequestIdentityConflictError,
    RCAPersistenceService,
    SqlAlchemyRCARepository,
    build_delivery_admission_command,
    build_reanalysis_admission_command,
)
from tests.test_rca_persistence_schema_integration import (
    PHASE4_TABLES,
    RCA_TABLES,
    TENANT_A,
    TENANT_B,
    _ensure_incident_seeded,
    _replace_db_in_dsn,
    _resolve_admin_dsn,
    _run_alembic,
    _truncate_rca_tables,
    grant_rca_runtime_privileges,
)

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(scope="module")]

INCIDENT_A_R1 = UUID("cccccccc-cccc-4ccc-8ccc-cccccccccc01")
INCIDENT_A_R2 = UUID("cccccccc-cccc-4ccc-8ccc-cccccccccc02")
INCIDENT_A_R2_LATE = UUID("cccccccc-cccc-4ccc-8ccc-cccccccccc03")
INCIDENT_B_R1 = UUID("dddddddd-dddd-4ddd-8ddd-dddddddddd01")


# ============================================================================
# SHARED BUILDERS, OBSERVERS & SYNCHRONIZATION HELPERS
# ============================================================================


def _utc(offset_seconds: int = 0) -> datetime:
    return datetime(2026, 12, 8, 0, 0, 0, tzinfo=timezone.utc) + timedelta(
        seconds=offset_seconds
    )


def _hex64(ch: str) -> str:
    return ch * 64


def _hex40(ch: str) -> str:
    return ch * 40


def _make_source_and_scope(
    *,
    tenant_id: UUID = TENANT_A,
    incident_id: UUID = INCIDENT_A_R1,
    incident_revision: int = 1,
    environment: str = "evaluation",
    handoff_fp: str = _hex64("b"),
) -> tuple[RCAInputReference, CallerScopeBinding]:
    t0 = _utc(0)
    src = RCAInputReference(
        tenant_id=tenant_id,
        environment=environment,
        incident_id=incident_id,
        incident_revision=incident_revision,
        incident_revision_fingerprint=_hex64("a"),
        handoff_id=UUID("55555555-5555-4555-8555-555555555555"),
        handoff_fingerprint=handoff_fp,
        membership_fingerprint=_hex64("1"),
        topology_context_fingerprint=_hex64("2"),
        topology_truncated=False,
        topology_truncation_reasons=(),
        signal_ids=(UUID("44444444-4444-4444-8444-444444444444"),),
        member_service_ids=(UUID("33333333-3333-4333-8333-333333333333"),),
        started_at=t0,
        last_seen_at=t0 + timedelta(seconds=30),
        topology=TopologyReference(
            topology_id=UUID("66666666-6666-4666-8666-666666666666"),
            topology_version="topo/1.0",
            snapshot_fingerprint=_hex64("3"),
            captured_at=t0,
        ),
    )
    scope = CallerScopeBinding(
        trusted_tenant_id=tenant_id,
        trusted_environment=environment,
        expected_incident_id=incident_id,
        expected_incident_revision=incident_revision,
        expected_incident_revision_fingerprint=src.incident_revision_fingerprint,
        expected_handoff_fingerprint=src.handoff_fingerprint,
    )
    return src, scope


def _make_pins(
    *,
    policy_version: str = "rca-policy/1.0",
    policy_fp: str = _hex64("d"),
    algorithm_version: str = "rca-baseline/1.0",
    source_bundle_sha: str = _hex64("e"),
    code_revision: str = _hex40("f"),
) -> ExecutionPins:
    return ExecutionPins(
        policy_version=policy_version,
        policy_fingerprint=policy_fp,
        algorithm_version=algorithm_version,
        executed_source_bundle_sha256=source_bundle_sha,
        code_revision=code_revision,
    )


def _make_context(
    src: RCAInputReference,
    *,
    provider_name: str = "victoriametrics",
) -> RCAContextSnapshot:
    providers = (
        ProviderCoverage(
            provider=provider_name,
            available=True,
            reason=None,
            truncated=False,
        ),
    )
    draft = RCAContextSnapshot.model_construct(
        schema_version="rca-context/1.0",
        source=src,
        evidence=(),
        providers=providers,
        context_fingerprint=_hex64("0"),
    )
    return RCAContextSnapshot(
        source=src,
        evidence=(),
        providers=providers,
        context_fingerprint=compute_context_fingerprint(draft),
    )


def _make_terminal_analysis(
    *,
    analysis_id: UUID,
    identity: Any,
    generation: int,
    rca_input: RCAInput,
    context: RCAContextSnapshot,
    status: AnalysisStatus = AnalysisStatus.INSUFFICIENT_CONTEXT,
    reason: DispositionReason | None = DispositionReason.NO_CANDIDATES,
    failures: tuple[RCAFailure, ...] = (),
) -> RCAAnalysis:
    draft = RCAAnalysis.model_construct(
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
        status=status,
        reason=reason,
        truncated=False,
        failures=failures,
        result_fingerprint=_hex64("0"),
    )
    return RCAAnalysis(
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
        status=status,
        reason=reason,
        truncated=False,
        failures=failures,
        result_fingerprint=compute_result_fingerprint(draft),
    )


def _make_auth(
    *,
    tenant_id: UUID = TENANT_A,
    environment: str = "evaluation",
    actor_id: str = "sre-t1-op",
    auth_ref: str = "chg-t1-001",
    authorized: bool = True,
) -> ReanalysisAuthorization:
    return ReanalysisAuthorization(
        authorized_actor_id=actor_id,
        authorization_ref=auth_ref,
        trusted_tenant_id=tenant_id,
        trusted_environment=environment,
        authorized=authorized,
    )


async def _hash_phase4_tables(admin_conn: asyncpg.Connection) -> dict[str, str]:
    out: dict[str, str] = {}
    for tbl in PHASE4_TABLES:
        rows = await admin_conn.fetch(f"SELECT * FROM {tbl}")
        canonical = sorted(repr(dict(r)) for r in rows)
        out[tbl] = hashlib.sha256("\n".join(canonical).encode("utf-8")).hexdigest()
    return out


async def _count_rca_tables(admin_conn: asyncpg.Connection) -> dict[str, int]:
    return {
        tbl: int(await admin_conn.fetchval(f"SELECT count(*) FROM {tbl}"))
        for tbl in RCA_TABLES
    }


async def _snapshot_cluster_inventory(
    maint_conn: asyncpg.Connection,
) -> dict[str, list[str]]:
    dbs = sorted(
        str(r["datname"])
        for r in await maint_conn.fetch("SELECT datname FROM pg_database")
    )
    roles = sorted(
        str(r["rolname"])
        for r in await maint_conn.fetch("SELECT rolname FROM pg_roles")
    )
    return {"databases": dbs, "roles": roles}


async def _drop_qualification_resources(
    admin_maint_dsn: str,
    *,
    db_name: str,
    role_name: str,
) -> None:
    """Remove ONLY the exact database and role created by a qualification run."""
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
    finally:
        await cleanup_conn.close()


async def _wait_for_pg_clock_past(
    admin_conn: asyncpg.Connection,
    target_utc: datetime,
    *,
    timeout_seconds: float = 12.0,
) -> datetime:
    """Explicitly synchronize against PostgreSQL server clock_timestamp() > target_utc."""
    deadline = asyncio.get_running_loop().time() + timeout_seconds
    while True:
        pg_now: datetime = await admin_conn.fetchval("SELECT clock_timestamp()")
        pg_now_utc = pg_now.astimezone(timezone.utc)
        if pg_now_utc > target_utc:
            return pg_now_utc
        if asyncio.get_running_loop().time() >= deadline:
            raise TimeoutError(
                f"PostgreSQL clock_timestamp() ({pg_now_utc}) did not pass {target_utc}"
            )
        remaining = (target_utc - pg_now_utc).total_seconds()
        await asyncio.sleep(min(max(remaining, 0.05), 0.25))


async def _wait_for_pg_lock_waiter(
    admin_conn: asyncpg.Connection,
    *,
    db_name: str,
    role_name: str,
    holder_pid: int,
    timeout_seconds: float = 5.0,
) -> dict[str, Any]:
    """Wait until PostgreSQL pg_stat_activity / pg_locks observes a real Lock waiter."""
    deadline = asyncio.get_running_loop().time() + timeout_seconds
    while True:
        row = await admin_conn.fetchrow(
            """
            SELECT a.pid, a.wait_event_type, a.wait_event, a.state, l.locktype, l.mode
            FROM pg_stat_activity a
            JOIN pg_locks l ON l.pid = a.pid AND NOT l.granted
            WHERE a.datname = $1
              AND a.usename = $2
              AND a.pid <> $3
            LIMIT 1
            """,
            db_name,
            role_name,
            holder_pid,
        )
        if row is not None:
            return {
                "waiter_pid": int(row["pid"]),
                "wait_event_type": str(row["wait_event_type"]),
                "wait_event": str(row["wait_event"]),
                "state": str(row["state"]),
                "locktype": str(row["locktype"]),
                "mode": str(row["mode"]),
            }
        if asyncio.get_running_loop().time() >= deadline:
            raise TimeoutError(
                "Timed out waiting for PostgreSQL pg_locks to show blocked waiter"
            )
        await asyncio.sleep(0.02)


# ============================================================================
# MODULE FIXTURE: DISPOSABLE POSTGRESQL 16 + DIAGNOSTICS CAPTURE + CLEANUP AUDIT
# ============================================================================


@pytest_asyncio.fixture(scope="module")
async def t1_pg_env() -> AsyncGenerator[dict[str, Any], None]:
    """Disposable PostgreSQL 16 DB + non-bypass role + structured diagnostics collector."""
    admin_maint_dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_rca_t1_{suffix}"
    role_name = f"aegisops_rca_t1_rt_{suffix}"
    role_password = secrets.token_urlsafe(24)

    maint_conn = await asyncpg.connect(admin_maint_dsn)
    try:
        pre_inventory = await _snapshot_cluster_inventory(maint_conn)
        await maint_conn.execute(f'CREATE DATABASE "{db_name}"')
        await maint_conn.execute(
            f"CREATE ROLE \"{role_name}\" LOGIN PASSWORD '{role_password}' "
            "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
        )
    finally:
        await maint_conn.close()

    disp_admin_dsn = _replace_db_in_dsn(admin_maint_dsn, db_name=db_name)
    disp_admin_async_url = _replace_db_in_dsn(
        admin_maint_dsn, db_name=db_name, asyncpg_scheme=True
    )
    runtime_async_url = _replace_db_in_dsn(
        admin_maint_dsn,
        db_name=db_name,
        user=role_name,
        password=role_password,
        asyncpg_scheme=True,
    )

    diagnostics: dict[str, Any] = {
        "schema": "task5.9-t1-qualification-diagnostics/1.0",
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "created_resources": {"database": db_name, "role": role_name},
        "pre_existing_inventory_counts": {
            "databases": len(pre_inventory["databases"]),
            "roles": len(pre_inventory["roles"]),
        },
        "scenarios": {},
    }

    rt_engine = None
    admin_engine = None
    try:
        up = _run_alembic(disp_admin_async_url, "upgrade", "head")
        assert up.returncode == 0, up.stdout + up.stderr

        admin_conn = await asyncpg.connect(disp_admin_dsn)
        try:
            await grant_rca_runtime_privileges(
                admin_conn, db_name=db_name, role_name=role_name
            )
            await _ensure_incident_seeded(
                admin_conn,
                tenant_id=TENANT_A,
                slug="tenant-a-t1",
                incident_id=INCIDENT_A_R1,
                revisions=(1,),
            )
            await _ensure_incident_seeded(
                admin_conn,
                tenant_id=TENANT_A,
                slug="tenant-a-t1",
                incident_id=INCIDENT_A_R2,
                revisions=(1, 2),
            )
            await _ensure_incident_seeded(
                admin_conn,
                tenant_id=TENANT_A,
                slug="tenant-a-t1",
                incident_id=INCIDENT_A_R2_LATE,
                revisions=(1, 2),
            )
            await _ensure_incident_seeded(
                admin_conn,
                tenant_id=TENANT_B,
                slug="tenant-b-t1",
                incident_id=INCIDENT_B_R1,
                revisions=(1,),
            )
            phase4_baseline = await _hash_phase4_tables(admin_conn)
            diagnostics["phase4_baseline_sha256"] = phase4_baseline
        finally:
            await admin_conn.close()

        rt_engine = create_async_engine(
            runtime_async_url, pool_size=8, max_overflow=8, pool_pre_ping=True
        )
        admin_engine = create_async_engine(disp_admin_async_url, pool_pre_ping=True)
        rt_sf = async_sessionmaker(rt_engine, expire_on_commit=False)
        admin_sf = async_sessionmaker(admin_engine, expire_on_commit=False)

        yield {
            "admin_maint_dsn": admin_maint_dsn,
            "db_name": db_name,
            "role_name": role_name,
            "disp_admin_dsn": disp_admin_dsn,
            "rt_sf": rt_sf,
            "admin_sf": admin_sf,
            "phase4_baseline": phase4_baseline,
            "diagnostics": diagnostics,
        }

        # Verify Phase 4 zero-mutation across the ENTIRE T1 qualification suite
        verify_conn = await asyncpg.connect(disp_admin_dsn)
        try:
            phase4_final = await _hash_phase4_tables(verify_conn)
            diagnostics["phase4_final_sha256"] = phase4_final
            diagnostics["phase4_zero_mutation_verified"] = (
                phase4_final == phase4_baseline
            )
            assert phase4_final == phase4_baseline
        finally:
            await verify_conn.close()
    finally:
        if rt_engine is not None:
            await rt_engine.dispose()
        if admin_engine is not None:
            await admin_engine.dispose()
        await _drop_qualification_resources(
            admin_maint_dsn, db_name=db_name, role_name=role_name
        )
        post_conn = await asyncpg.connect(admin_maint_dsn)
        try:
            post_inventory = await _snapshot_cluster_inventory(post_conn)
        finally:
            await post_conn.close()

        pre_dbs = set(pre_inventory["databases"])
        post_dbs = set(post_inventory["databases"])
        pre_roles = set(pre_inventory["roles"])
        post_roles = set(post_inventory["roles"])
        # Filter out ephemeral databases/roles from unrelated concurrent test runs
        static_pre_dbs = {
            d
            for d in pre_dbs
            if not d.startswith(
                (
                    "aegisops_rca_",
                    "aegisops_corr_",
                    "aegisops_test_",
                    "aegisops_sentinel_",
                    "aegisops_qual_",
                )
            )
        }
        static_pre_roles = {
            r
            for r in pre_roles
            if not r.startswith(
                (
                    "aegisops_rca_",
                    "aegisops_corr_",
                    "aegisops_test_",
                    "aegisops_sentinel_",
                    "aegisops_qual_",
                )
            )
        }
        cleanup_audit = {
            "qualification_db_removed": db_name not in post_dbs,
            "qualification_role_removed": role_name not in post_roles,
            "static_pre_existing_dbs_preserved": static_pre_dbs.issubset(post_dbs),
            "static_pre_existing_roles_preserved": static_pre_roles.issubset(
                post_roles
            ),
            "exact_db_inventory_restored": pre_dbs == post_dbs,
            "exact_role_inventory_restored": pre_roles == post_roles,
        }
        diagnostics["cleanup_audit"] = cleanup_audit
        diagnostics["finished_at_utc"] = datetime.now(timezone.utc).isoformat()

        diag_path_str = os.environ.get("RCA_T1_DIAGNOSTICS_PATH")
        if diag_path_str:
            diag_path = Path(diag_path_str)
            diag_path.parent.mkdir(parents=True, exist_ok=True)
            diag_path.write_text(
                json.dumps(diagnostics, indent=2, sort_keys=True),
                encoding="utf-8",
            )

        required_cleanup_gates = (
            cleanup_audit["qualification_db_removed"]
            and cleanup_audit["qualification_role_removed"]
            and cleanup_audit["static_pre_existing_dbs_preserved"]
            and cleanup_audit["static_pre_existing_roles_preserved"]
        )
        assert required_cleanup_gates, f"Cleanup audit failed: {cleanup_audit}"


# ============================================================================
# T1-01: IDENTICAL AND CONFLICTING REPLAY
# ============================================================================


async def test_t1_01_identical_and_conflicting_replay(
    t1_pg_env: dict[str, Any],
) -> None:
    """Required output 1: Identical & conflicting DELIVERY/REANALYSE replay across sessions."""
    admin_conn = await asyncpg.connect(t1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = t1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        svc_a = RCAPersistenceService(rt_sf, default_worker_id="t1-worker-a")
        svc_b = RCAPersistenceService(rt_sf, default_worker_id="t1-worker-b")

        src, scope = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R1, incident_revision=1
        )
        pins_v1 = _make_pins()
        ctx_v1 = _make_context(src, provider_name="victoriametrics")
        peid = uuid4()
        cmd_v1 = build_delivery_admission_command(
            publication_event_id=peid,
            rca_input=RCAInput(source=src, execution=pins_v1),
        )

        async def _compute(ci: AnalysisComputationInput) -> RCAAnalysis:
            return _make_terminal_analysis(
                analysis_id=ci.analysis_registration.analysis_id,
                identity=ci.analysis_registration.identity,
                generation=ci.analysis_registration.generation,
                rca_input=ci.analysis_registration.rca_input,
                context=ci.bound_context.context,
            )

        initial = await svc_a.execute_delivery_lifecycle(
            command=cmd_v1,
            caller_scope=scope,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx_v1),
            analysis_computer=_compute,
        )
        assert initial.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert initial.analysis is not None
        orig_bytes = bytes(
            await admin_conn.fetchval(
                "SELECT analysis_payload FROM rca_analysis_results WHERE analysis_id = $1",
                initial.analysis.analysis_id,
            )
        )

        # 1. Identical replay from independent service instance B (0 context queries, 0 compute)
        replay_exact = await svc_b.execute_delivery_lifecycle(
            command=cmd_v1,
            caller_scope=scope,
            context_provider=None,
            analysis_computer=_compute,
        )
        assert replay_exact.outcome is LifecycleOutcome.RETURNED_RETAINED_RESULT
        assert replay_exact.analysis == initial.analysis
        assert replay_exact.context_queries == 0
        assert replay_exact.computation_invocations == 0

        # 2. Completed replay with changed worker defaults (R1-F17)
        pins_v2 = _make_pins(
            policy_version="rca-policy/2.0",
            policy_fp=_hex64("f"),
            algorithm_version="rca-baseline/2.0",
            source_bundle_sha=_hex64("9"),
            code_revision=_hex40("8"),
        )
        cmd_changed_defaults = build_delivery_admission_command(
            publication_event_id=peid,
            rca_input=RCAInput(source=src, execution=pins_v2),
        )
        replay_new_defaults = await svc_b.execute_delivery_lifecycle(
            command=cmd_changed_defaults,
            caller_scope=scope,
            context_provider=None,
            analysis_computer=_compute,
        )
        assert replay_new_defaults.outcome is LifecycleOutcome.RETURNED_RETAINED_RESULT
        assert replay_new_defaults.analysis == initial.analysis
        assert replay_new_defaults.context_queries == 0

        # 3. Conflicting DELIVERY: same publication_event_id with altered wire source (R1-F11)
        alt_src, alt_scope = _make_source_and_scope(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_A_R1,
            incident_revision=1,
            handoff_fp=_hex64("7"),
        )
        with pytest.raises(RCARequestIdentityConflictError) as exc_wire:
            await svc_b.execute_delivery_lifecycle(
                command=build_delivery_admission_command(
                    publication_event_id=peid,
                    rca_input=RCAInput(source=alt_src, execution=pins_v1),
                ),
                caller_scope=alt_scope,
                context_provider=None,
                analysis_computer=_compute,
            )

        # 4. Conflicting DELIVERY: second distinct publication_event_id on same revision (N59-02)
        with pytest.raises(RCARequestIdentityConflictError) as exc_dup_rev:
            await svc_b.execute_delivery_lifecycle(
                command=build_delivery_admission_command(
                    publication_event_id=uuid4(),
                    rca_input=RCAInput(source=src, execution=pins_v1),
                ),
                caller_scope=scope,
                context_provider=None,
                analysis_computer=_compute,
            )

        # 5. Identical vs conflicting REANALYSE token replay (R1-F11)
        rtok = uuid4()
        r_cmd = build_reanalysis_admission_command(
            request_token=rtok,
            context_mode=ContextMode.REUSE_BOUND,
            reused_context_fingerprint=ctx_v1.context_fingerprint,
            authorization=_make_auth(auth_ref="chg-t1-01"),
            rca_input=RCAInput(source=src, execution=_make_pins(policy_fp=_hex64("6"))),
        )
        r_done = await svc_a.execute_reanalysis_lifecycle(
            command=r_cmd,
            caller_scope=scope,
            authorization_verifier=lambda _a: True,
            context_provider=None,
            analysis_computer=_compute,
        )
        assert r_done.outcome is LifecycleOutcome.COMMITTED_RESULT
        r_replay = await svc_b.execute_reanalysis_lifecycle(
            command=r_cmd,
            caller_scope=scope,
            authorization_verifier=lambda _a: True,
            context_provider=None,
            analysis_computer=_compute,
        )
        assert r_replay.outcome is LifecycleOutcome.RETURNED_RETAINED_RESULT
        assert r_replay.analysis == r_done.analysis

        with pytest.raises(RCARequestIdentityConflictError) as exc_re_conflict:
            await svc_b.execute_reanalysis_lifecycle(
                command=build_reanalysis_admission_command(
                    request_token=rtok,
                    context_mode=ContextMode.REUSE_BOUND,
                    reused_context_fingerprint=ctx_v1.context_fingerprint,
                    authorization=_make_auth(auth_ref="chg-t1-01"),
                    rca_input=RCAInput(
                        source=src, execution=_make_pins(policy_fp=_hex64("5"))
                    ),
                ),
                caller_scope=scope,
                authorization_verifier=lambda _a: True,
                context_provider=None,
                analysis_computer=_compute,
            )

        # 6. Unfinished request replay on incompatible worker pins -> EXECUTION_PIN_MISMATCH (R1-F12)
        src_u, scope_u = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R2, incident_revision=1
        )
        peid_u = uuid4()
        await svc_a.admit_delivery_request(
            command=build_delivery_admission_command(
                publication_event_id=peid_u,
                rca_input=RCAInput(source=src_u, execution=pins_v1),
            ),
            caller_scope=scope_u,
        )
        with pytest.raises(RCAExecutionPinMismatchError) as exc_pin:
            await svc_b.execute_delivery_lifecycle(
                command=build_delivery_admission_command(
                    publication_event_id=peid_u,
                    rca_input=RCAInput(source=src_u, execution=pins_v2),
                ),
                caller_scope=scope_u,
                context_provider=None,
                analysis_computer=_compute,
            )

        after_bytes = bytes(
            await admin_conn.fetchval(
                "SELECT analysis_payload FROM rca_analysis_results WHERE analysis_id = $1",
                initial.analysis.analysis_id,
            )
        )
        assert after_bytes == orig_bytes

        t1_pg_env["diagnostics"]["scenarios"]["t1_01_replay"] = {
            "status": "PASS",
            "identical_delivery_outcome": replay_exact.outcome.value,
            "changed_defaults_delivery_outcome": replay_new_defaults.outcome.value,
            "wire_conflict_code": exc_wire.value.code.value,
            "duplicate_revision_conflict_code": exc_dup_rev.value.code.value,
            "reanalysis_token_conflict_code": exc_re_conflict.value.code.value,
            "unfinished_pin_mismatch_code": exc_pin.value.code.value,
            "retained_result_sha256_preserved": hashlib.sha256(orig_bytes).hexdigest(),
            "rca_table_counts": await _count_rca_tables(admin_conn),
        }
    finally:
        await admin_conn.close()


# ============================================================================
# T1-02: CONCURRENT DUPLICATE ADMISSION & LOCK-SYNCHRONIZED REGISTRATION
# ============================================================================


async def test_t1_02_concurrent_duplicate_admission_and_registration(
    t1_pg_env: dict[str, Any],
) -> None:
    """Required output 2 + Exit Gates 1, 3, 5: Barrier-coordinated admission & PG lock-wait dedup."""
    admin_conn = await asyncpg.connect(t1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = t1_pg_env["rt_sf"]
    db_name: str = t1_pg_env["db_name"]
    role_name: str = t1_pg_env["role_name"]
    try:
        await _truncate_rca_tables(admin_conn)
        service = RCAPersistenceService(rt_sf)

        src, scope = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R1, incident_revision=1
        )
        pins = _make_pins()
        rca_input = RCAInput(source=src, execution=pins)
        ctx = _make_context(src, provider_name="victoriametrics")

        # --- Part A: Barrier-synchronized concurrent duplicate DELIVERY admission ---
        dup_peid = uuid4()
        dup_cmd = build_delivery_admission_command(
            publication_event_id=dup_peid, rca_input=rca_input
        )
        adm_barrier = asyncio.Barrier(2)

        async def _race_same_delivery() -> AdmissionDisposition:
            await adm_barrier.wait()
            res = await service.admit_delivery_request(
                command=dup_cmd, caller_scope=scope
            )
            return res.disposition

        d1, d2 = await asyncio.gather(_race_same_delivery(), _race_same_delivery())
        assert sorted([d1.value, d2.value]) == [
            AdmissionDisposition.ADMITTED.value,
            AdmissionDisposition.EXISTING_UNFINISHED.value,
        ]
        assert int(await admin_conn.fetchval("SELECT count(*) FROM rca_requests")) == 1

        # Distinct publication_event_ids racing on same (tenant, env, incident, rev)
        src_r2, scope_r2 = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R2, incident_revision=1
        )
        rev_barrier = asyncio.Barrier(2)

        async def _race_distinct_event() -> str:
            await rev_barrier.wait()
            try:
                res = await service.admit_delivery_request(
                    command=build_delivery_admission_command(
                        publication_event_id=uuid4(),
                        rca_input=RCAInput(source=src_r2, execution=pins),
                    ),
                    caller_scope=scope_r2,
                )
                return res.disposition.value
            except RCARequestIdentityConflictError:
                return "REQUEST_IDENTITY_CONFLICT"

        e1, e2 = await asyncio.gather(_race_distinct_event(), _race_distinct_event())
        assert sorted([e1, e2]) == [
            AdmissionDisposition.ADMITTED.value,
            "REQUEST_IDENTITY_CONFLICT",
        ]

        # --- Part B: Real PG lock-wait synchronized concurrent equal-10-field registration ---
        # Bind context on INCIDENT_A_R1 delivery first
        cl_d = await service.claim_rca_request(
            command=ClaimRequestCommand(
                tenant_id=TENANT_A,
                request_id=dup_cmd.request_id,
                worker_id="w-seed",
                lease_seconds=30,
                worker_execution=pins,
            ),
            caller_scope=scope,
        )
        assert cl_d.lease is not None
        await service.bind_request_context(
            command=BindContextCommand(
                tenant_id=TENANT_A,
                request_id=dup_cmd.request_id,
                claim_token=cl_d.lease.claim_token,
                context=ctx,
            ),
            caller_scope=scope,
        )

        # Admit two REUSE_BOUND reanalysis requests with IDENTICAL 10-field identity
        r_eq_a = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REUSE_BOUND,
            reused_context_fingerprint=ctx.context_fingerprint,
            authorization=_make_auth(auth_ref="chg-eq-a"),
            rca_input=rca_input,
        )
        r_eq_b = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REUSE_BOUND,
            reused_context_fingerprint=ctx.context_fingerprint,
            authorization=_make_auth(auth_ref="chg-eq-b"),
            rca_input=rca_input,
        )
        adm_a = await service.admit_reanalysis_request(
            command=r_eq_a, caller_scope=scope, authorization_verifier=lambda _a: True
        )
        adm_b = await service.admit_reanalysis_request(
            command=r_eq_b, caller_scope=scope, authorization_verifier=lambda _a: True
        )
        cl_a = await service.claim_rca_request(
            command=ClaimRequestCommand(
                tenant_id=TENANT_A,
                request_id=adm_a.request.request_id,
                worker_id="w-reg-a",
                lease_seconds=30,
                worker_execution=pins,
            ),
            caller_scope=scope,
        )
        cl_b = await service.claim_rca_request(
            command=ClaimRequestCommand(
                tenant_id=TENANT_A,
                request_id=adm_b.request.request_id,
                worker_id="w-reg-b",
                lease_seconds=30,
                worker_execution=pins,
            ),
            caller_scope=scope,
        )
        assert cl_a.lease is not None and cl_b.lease is not None
        ident, aid = derive_analysis_identity_from_bound(
            rca_input=rca_input, context_fingerprint=ctx.context_fingerprint
        )

        # Session A executes register_or_link_analysis inside an open tx and pauses before COMMIT
        session_a_locked = asyncio.Event()
        release_session_a_commit = asyncio.Event()
        holder_info: dict[str, Any] = {}

        async def _session_a_holder() -> Any:
            async with rt_sf() as s_a:
                async with s_a.begin():
                    holder_info["pid"] = int(
                        await s_a.scalar(text("SELECT pg_backend_pid()"))
                    )
                    repo_a = SqlAlchemyRCARepository(s_a, TENANT_A)
                    await repo_a.verify_runtime_role_and_isolation()
                    await repo_a.bind_tenant_context()
                    reg_a = await repo_a.register_or_link_analysis(
                        command=RegisterAnalysisCommand(
                            tenant_id=TENANT_A,
                            incident_id=INCIDENT_A_R1,
                            request_id=adm_a.request.request_id,
                            claim_token=cl_a.lease.claim_token,  # type: ignore[union-attr]
                            expected_analysis_id=aid,
                            expected_identity=ident,
                            expected_execution=pins,
                        ),
                        caller_scope=scope,
                    )
                    session_a_locked.set()
                    await release_session_a_commit.wait()
                    return reg_a

        task_a = asyncio.create_task(_session_a_holder())
        await asyncio.wait_for(session_a_locked.wait(), timeout=5.0)

        # Independent observer confirms UNCOMMITTED INVISIBILITY while Session A holds lock
        obs_uncommitted_analysis = await service.load_analysis(
            tenant_id=TENANT_A, analysis_id=aid
        )
        assert obs_uncommitted_analysis is None

        # Session B launches equal-identity registration and genuinely blocks on PG lock
        task_b = asyncio.create_task(
            service.register_or_link_analysis(
                command=RegisterAnalysisCommand(
                    tenant_id=TENANT_A,
                    incident_id=INCIDENT_A_R1,
                    request_id=adm_b.request.request_id,
                    claim_token=cl_b.lease.claim_token,
                    expected_analysis_id=aid,
                    expected_identity=ident,
                    expected_execution=pins,
                ),
                caller_scope=scope,
            )
        )
        lock_diag = await _wait_for_pg_lock_waiter(
            admin_conn,
            db_name=db_name,
            role_name=role_name,
            holder_pid=holder_info["pid"],
        )
        assert lock_diag["wait_event_type"] == "Lock"

        # Commit Session A -> Session B unblocks and deduplicates to the single logical analysis
        release_session_a_commit.set()
        reg_a, reg_b = await asyncio.gather(task_a, task_b)
        assert reg_a.disposition is RegistrationDisposition.REGISTERED_NEW
        assert reg_b.disposition is RegistrationDisposition.LINKED_EXISTING_PENDING
        assert reg_a.analysis.analysis_id == aid
        assert reg_b.analysis.analysis_id == aid
        assert reg_a.analysis.generation == 1
        assert reg_b.analysis.generation == 1

        # Independent observer now sees COMMITTED VISIBILITY: exactly 1 logical analysis
        obs_committed_analysis = await service.load_analysis(
            tenant_id=TENANT_A, analysis_id=aid
        )
        assert obs_committed_analysis is not None
        assert obs_committed_analysis.generation == 1
        assert (
            int(
                await admin_conn.fetchval(
                    "SELECT count(*) FROM rca_analyses WHERE incident_id = $1",
                    INCIDENT_A_R1,
                )
            )
            == 1
        )

        # --- Part C: Barrier-synchronized concurrent DISTINCT reanalyses (P59-06) ---
        dist_barrier = asyncio.Barrier(2)

        async def _compute(ci: AnalysisComputationInput) -> RCAAnalysis:
            return _make_terminal_analysis(
                analysis_id=ci.analysis_registration.analysis_id,
                identity=ci.analysis_registration.identity,
                generation=ci.analysis_registration.generation,
                rca_input=ci.analysis_registration.rca_input,
                context=ci.bound_context.context,
            )

        async def _race_distinct_reanalysis(policy_char: str) -> int:
            cmd = build_reanalysis_admission_command(
                request_token=uuid4(),
                context_mode=ContextMode.REUSE_BOUND,
                reused_context_fingerprint=ctx.context_fingerprint,
                authorization=_make_auth(auth_ref=f"chg-dist-{policy_char}"),
                rca_input=RCAInput(
                    source=src, execution=_make_pins(policy_fp=_hex64(policy_char))
                ),
            )
            await dist_barrier.wait()
            out = await service.execute_reanalysis_lifecycle(
                command=cmd,
                caller_scope=scope,
                authorization_verifier=lambda _a: True,
                context_provider=None,
                analysis_computer=_compute,
                worker_id=f"w-dist-{policy_char}",
            )
            assert out.outcome is LifecycleOutcome.COMMITTED_RESULT
            assert out.analysis is not None
            return out.analysis.generation

        g1, g2 = await asyncio.gather(
            _race_distinct_reanalysis("4"), _race_distinct_reanalysis("5")
        )
        assert sorted([g1, g2]) == [2, 3]

        t1_pg_env["diagnostics"]["scenarios"]["t1_02_concurrent_admission_reg"] = {
            "status": "PASS",
            "duplicate_delivery_dispositions": sorted([d1.value, d2.value]),
            "distinct_event_same_rev_outcomes": sorted([e1, e2]),
            "holder_pid": holder_info["pid"],
            "pg_lock_wait_observed": lock_diag,
            "equal_identity_dispositions": [
                reg_a.disposition.value,
                reg_b.disposition.value,
            ],
            "distinct_reanalysis_generations": sorted([g1, g2]),
        }
    finally:
        await admin_conn.close()


# ============================================================================
# T1-03: COMPETING CONTEXT BINDINGS & EXPIRED OWNERS
# ============================================================================


async def test_t1_03_competing_context_bindings_and_expired_owners(
    t1_pg_env: dict[str, Any],
) -> None:
    """Required output 3 + Exit Gates 4, 5: Competing bindings & server-clock stale owner fencing."""
    admin_conn = await asyncpg.connect(t1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = t1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        service = RCAPersistenceService(rt_sf)

        src, scope = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R1, incident_revision=1
        )
        pins = _make_pins()
        rca_input = RCAInput(source=src, execution=pins)
        ctx_vm = _make_context(src, provider_name="victoriametrics")
        ctx_os = _make_context(src, provider_name="opensearch")
        assert ctx_vm.context_fingerprint != ctx_os.context_fingerprint

        # --- Part A: Competing context bindings under active lease & bound immutability ---
        cmd_a = build_delivery_admission_command(
            publication_event_id=uuid4(), rca_input=rca_input
        )
        adm_a = await service.admit_delivery_request(command=cmd_a, caller_scope=scope)
        cl_w1 = await service.claim_rca_request(
            command=ClaimRequestCommand(
                tenant_id=TENANT_A,
                request_id=adm_a.request.request_id,
                worker_id="w-ctx-1",
                lease_seconds=30,
                worker_execution=pins,
            ),
            caller_scope=scope,
        )
        assert cl_w1.lease is not None

        # Competing worker cannot claim active lease or bind with forged token
        cl_w2_blocked = await service.claim_rca_request(
            command=ClaimRequestCommand(
                tenant_id=TENANT_A,
                request_id=adm_a.request.request_id,
                worker_id="w-ctx-2",
                lease_seconds=30,
                worker_execution=pins,
            ),
            caller_scope=scope,
        )
        assert cl_w2_blocked.disposition is ClaimDisposition.ALREADY_CLAIMED
        with pytest.raises(RCAClaimLostError):
            await service.bind_request_context(
                command=BindContextCommand(
                    tenant_id=TENANT_A,
                    request_id=adm_a.request.request_id,
                    claim_token=uuid4(),
                    context=ctx_os,
                ),
                caller_scope=scope,
            )

        # Winner binds ctx_vm; re-binding identical ctx_vm is idempotent; divergent ctx_os conflicts
        b1 = await service.bind_request_context(
            command=BindContextCommand(
                tenant_id=TENANT_A,
                request_id=adm_a.request.request_id,
                claim_token=cl_w1.lease.claim_token,
                context=ctx_vm,
            ),
            caller_scope=scope,
        )
        assert b1.disposition is ContextBindDisposition.BOUND
        b1_idem = await service.bind_request_context(
            command=BindContextCommand(
                tenant_id=TENANT_A,
                request_id=adm_a.request.request_id,
                claim_token=cl_w1.lease.claim_token,
                context=ctx_vm,
            ),
            caller_scope=scope,
        )
        assert b1_idem.disposition is ContextBindDisposition.ALREADY_BOUND_IDENTICAL
        with pytest.raises(RCARequestIdentityConflictError) as exc_ctx_immutable:
            await service.bind_request_context(
                command=BindContextCommand(
                    tenant_id=TENANT_A,
                    request_id=adm_a.request.request_id,
                    claim_token=cl_w1.lease.claim_token,
                    context=ctx_os,
                ),
                caller_scope=scope,
            )
        assert exc_ctx_immutable.value.reason == "BOUND_CONTEXT_IMMUTABLE"

        # --- Part B: Expired owner synchronized against PostgreSQL clock_timestamp() ---
        # Stale token T1 MUST fail with exact RCAClaimLostError at T06, T09, T07, and T08
        src_exp, scope_exp = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R2, incident_revision=1
        )
        rca_input_exp = RCAInput(source=src_exp, execution=pins)
        ctx_exp = _make_context(src_exp, provider_name="victoriametrics")
        cmd_exp = build_delivery_admission_command(
            publication_event_id=uuid4(), rca_input=rca_input_exp
        )
        adm_exp = await service.admit_delivery_request(
            command=cmd_exp, caller_scope=scope_exp
        )
        stale_cl = await service.claim_rca_request(
            command=ClaimRequestCommand(
                tenant_id=TENANT_A,
                request_id=adm_exp.request.request_id,
                worker_id="w-expired-1",
                lease_seconds=MIN_CLAIM_LEASE_SECONDS,
                worker_execution=pins,
            ),
            caller_scope=scope_exp,
        )
        assert stale_cl.lease is not None
        stale_token = stale_cl.lease.claim_token

        # Explicit synchronization against PostgreSQL's own clock_timestamp()
        observed_pg_clock = await _wait_for_pg_clock_past(
            admin_conn, stale_cl.lease.claim_expires_at
        )

        # Replacement worker takes over expired lease (attempt_count 1 -> 2)
        fresh_cl = await service.claim_rca_request(
            command=ClaimRequestCommand(
                tenant_id=TENANT_A,
                request_id=adm_exp.request.request_id,
                worker_id="w-fresh-2",
                lease_seconds=30,
                worker_execution=pins,
            ),
            caller_scope=scope_exp,
        )
        assert fresh_cl.disposition is ClaimDisposition.CLAIMED
        assert fresh_cl.lease is not None
        assert fresh_cl.request.attempt_count == 2
        fresh_token = fresh_cl.lease.claim_token

        # 1. Stale owner rejected at T06 (bind_request_context) and T09 (record_attempt_failure)
        with pytest.raises(RCAClaimLostError):
            await service.bind_request_context(
                command=BindContextCommand(
                    tenant_id=TENANT_A,
                    request_id=adm_exp.request.request_id,
                    claim_token=stale_token,
                    context=ctx_exp,
                ),
                caller_scope=scope_exp,
            )
        with pytest.raises(RCAClaimLostError):
            await service.record_recoverable_attempt_failure(
                command=RecordRecoverableAttemptFailureCommand(
                    tenant_id=TENANT_A,
                    request_id=adm_exp.request.request_id,
                    claim_token=stale_token,
                    attempt_number=2,
                    worker_id="w-expired-1",
                    attempt=RCARunAttempt(
                        attempt_id=uuid4(),
                        request_id=adm_exp.request.request_id,
                        analysis_id=None,
                        identity_unavailable_reason="CONTEXT_NOT_BOUND",
                        started_at=stale_cl.lease.claimed_at,
                        finished_at=stale_cl.lease.claimed_at + timedelta(seconds=1),
                        duration_seconds=1.0,
                        failures=(
                            RCAFailure(
                                stage="CONTEXT",
                                code=FailureCode.CONTEXT_FAILURE,
                                recoverable=True,
                            ),
                        ),
                    ),
                ),
                caller_scope=scope_exp,
            )

        # Fresh worker binds context -> stale owner rejected at T07 (register_or_link_analysis)
        await service.bind_request_context(
            command=BindContextCommand(
                tenant_id=TENANT_A,
                request_id=adm_exp.request.request_id,
                claim_token=fresh_token,
                context=ctx_exp,
            ),
            caller_scope=scope_exp,
        )
        ident_exp, aid_exp = derive_analysis_identity_from_bound(
            rca_input=rca_input_exp, context_fingerprint=ctx_exp.context_fingerprint
        )
        with pytest.raises(RCAClaimLostError):
            await service.register_or_link_analysis(
                command=RegisterAnalysisCommand(
                    tenant_id=TENANT_A,
                    incident_id=INCIDENT_A_R2,
                    request_id=adm_exp.request.request_id,
                    claim_token=stale_token,
                    expected_analysis_id=aid_exp,
                    expected_identity=ident_exp,
                    expected_execution=pins,
                ),
                caller_scope=scope_exp,
            )

        # Fresh worker registers -> stale owner rejected at T08 (commit_analysis_result)
        reg_exp = await service.register_or_link_analysis(
            command=RegisterAnalysisCommand(
                tenant_id=TENANT_A,
                incident_id=INCIDENT_A_R2,
                request_id=adm_exp.request.request_id,
                claim_token=fresh_token,
                expected_analysis_id=aid_exp,
                expected_identity=ident_exp,
                expected_execution=pins,
            ),
            caller_scope=scope_exp,
        )
        term_exp = _make_terminal_analysis(
            analysis_id=aid_exp,
            identity=ident_exp,
            generation=reg_exp.analysis.generation,
            rca_input=rca_input_exp,
            context=ctx_exp,
        )
        with pytest.raises(RCAClaimLostError):
            await service.commit_analysis_result(
                command=CommitAnalysisResultCommand(
                    tenant_id=TENANT_A,
                    incident_id=INCIDENT_A_R2,
                    request_id=adm_exp.request.request_id,
                    claim_token=stale_token,
                    analysis=term_exp,
                ),
                caller_scope=scope_exp,
            )

        # Fresh worker commits cleanly
        committed = await service.commit_analysis_result(
            command=CommitAnalysisResultCommand(
                tenant_id=TENANT_A,
                incident_id=INCIDENT_A_R2,
                request_id=adm_exp.request.request_id,
                claim_token=fresh_token,
                analysis=term_exp,
            ),
            caller_scope=scope_exp,
        )
        assert committed.request.request_state is RequestState.COMPLETED

        t1_pg_env["diagnostics"]["scenarios"]["t1_03_competing_and_expired"] = {
            "status": "PASS",
            "stale_claim_expires_at": stale_cl.lease.claim_expires_at.isoformat(),
            "observed_pg_clock_timestamp": observed_pg_clock.isoformat(),
            "takeover_attempt_count": fresh_cl.request.attempt_count,
            "stale_rejected_transitions": ["T06", "T09", "T07", "T08"],
        }
    finally:
        await admin_conn.close()


# ============================================================================
# T1-04: ROLLBACK AT EVERY DURABLE BOUNDARY (T01, T05, T06, T07, T08, T09)
# ============================================================================


async def test_t1_04_rollback_at_every_durable_boundary(
    t1_pg_env: dict[str, Any],
) -> None:
    """Required output 4 + Exit Gates 1 & 2: Uncommitted invisibility & zero partial state on rollback."""
    admin_conn = await asyncpg.connect(t1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = t1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        observer = RCAPersistenceService(rt_sf, default_worker_id="t1-observer")
        src, scope = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R1, incident_revision=1
        )
        pins = _make_pins()
        rca_input = RCAInput(source=src, execution=pins)
        ctx = _make_context(src, provider_name="victoriametrics")
        cmd = build_delivery_admission_command(
            publication_event_id=uuid4(), rca_input=rca_input
        )
        boundaries_verified: list[str] = []

        # 1. T01 Admission rollback
        async with rt_sf() as s:
            tx = await s.begin()
            repo = SqlAlchemyRCARepository(s, TENANT_A)
            await repo.verify_runtime_role_and_isolation()
            await repo.bind_tenant_context()
            await repo.admit_delivery_request(command=cmd, caller_scope=scope)
            # Independent observer sees 0 rows before commit
            assert (
                await observer.load_request(
                    tenant_id=TENANT_A, request_id=cmd.request_id
                )
                is None
            )
            await tx.rollback()
        assert (await _count_rca_tables(admin_conn))["rca_requests"] == 0
        # Commit T01 cleanly -> observer immediately sees it
        adm = await observer.admit_delivery_request(command=cmd, caller_scope=scope)
        assert (
            await observer.load_request(tenant_id=TENANT_A, request_id=cmd.request_id)
            is not None
        )
        boundaries_verified.append("T01_ADMISSION")

        # 2. T05 Claim rollback
        claim_cmd = ClaimRequestCommand(
            tenant_id=TENANT_A,
            request_id=adm.request.request_id,
            worker_id="w-rb",
            lease_seconds=30,
            worker_execution=pins,
        )
        async with rt_sf() as s:
            tx = await s.begin()
            repo = SqlAlchemyRCARepository(s, TENANT_A)
            await repo.verify_runtime_role_and_isolation()
            await repo.bind_tenant_context()
            await repo.claim_request(command=claim_cmd, caller_scope=scope)
            obs_req = await observer.load_request(
                tenant_id=TENANT_A, request_id=cmd.request_id
            )
            assert (
                obs_req is not None
                and obs_req.attempt_count == 0
                and obs_req.lease is None
            )
            await tx.rollback()
        obs_req = await observer.load_request(
            tenant_id=TENANT_A, request_id=cmd.request_id
        )
        assert (
            obs_req is not None and obs_req.attempt_count == 0 and obs_req.lease is None
        )
        cl1 = await observer.claim_rca_request(command=claim_cmd, caller_scope=scope)
        assert cl1.lease is not None and cl1.request.attempt_count == 1
        boundaries_verified.append("T05_CLAIM")

        # 3. T06 Context binding rollback
        bind_cmd = BindContextCommand(
            tenant_id=TENANT_A,
            request_id=cmd.request_id,
            claim_token=cl1.lease.claim_token,
            context=ctx,
        )
        async with rt_sf() as s:
            tx = await s.begin()
            repo = SqlAlchemyRCARepository(s, TENANT_A)
            await repo.verify_runtime_role_and_isolation()
            await repo.bind_tenant_context()
            await repo.bind_context_snapshot(command=bind_cmd, caller_scope=scope)
            assert (
                await observer.load_context_snapshot(
                    tenant_id=TENANT_A,
                    incident_id=INCIDENT_A_R1,
                    incident_revision=1,
                    context_fingerprint=ctx.context_fingerprint,
                )
                is None
            )
            await tx.rollback()
        assert (await _count_rca_tables(admin_conn))["rca_context_snapshots"] == 0
        await observer.bind_request_context(command=bind_cmd, caller_scope=scope)
        assert (
            await observer.load_context_snapshot(
                tenant_id=TENANT_A,
                incident_id=INCIDENT_A_R1,
                incident_revision=1,
                context_fingerprint=ctx.context_fingerprint,
            )
            is not None
        )
        boundaries_verified.append("T06_CONTEXT_BINDING")

        # 4. T07 Registration / generation / target rollback (R1-F09)
        ident, aid = derive_analysis_identity_from_bound(
            rca_input=rca_input, context_fingerprint=ctx.context_fingerprint
        )
        reg_cmd = RegisterAnalysisCommand(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_A_R1,
            request_id=cmd.request_id,
            claim_token=cl1.lease.claim_token,
            expected_analysis_id=aid,
            expected_identity=ident,
            expected_execution=pins,
        )
        async with rt_sf() as s:
            tx = await s.begin()
            repo = SqlAlchemyRCARepository(s, TENANT_A)
            await repo.verify_runtime_role_and_isolation()
            await repo.bind_tenant_context()
            await repo.register_or_link_analysis(command=reg_cmd, caller_scope=scope)
            assert (
                await observer.load_analysis(tenant_id=TENANT_A, analysis_id=aid)
                is None
            )
            await tx.rollback()
        counts_rb_t07 = await _count_rca_tables(admin_conn)
        assert counts_rb_t07["rca_analyses"] == 0
        assert counts_rb_t07["rca_incident_targets"] == 0
        assert counts_rb_t07["rca_analysis_supersessions"] == 0
        reg = await observer.register_or_link_analysis(
            command=reg_cmd, caller_scope=scope
        )
        assert reg.analysis.generation == 1
        boundaries_verified.append("T07_REGISTRATION_AND_GENERATION")

        # 5. T09 Recoverable attempt failure rollback
        fail_cmd = RecordRecoverableAttemptFailureCommand(
            tenant_id=TENANT_A,
            request_id=cmd.request_id,
            claim_token=cl1.lease.claim_token,
            attempt_number=1,
            worker_id="w-rb",
            attempt=RCARunAttempt(
                attempt_id=uuid4(),
                request_id=cmd.request_id,
                analysis_id=aid,
                identity_unavailable_reason=None,
                started_at=cl1.lease.claimed_at,
                finished_at=cl1.lease.claimed_at + timedelta(seconds=1),
                duration_seconds=1.0,
                failures=(
                    RCAFailure(
                        stage="SCORING",
                        code=FailureCode.SCORING_FAILURE,
                        recoverable=True,
                    ),
                ),
            ),
        )
        async with rt_sf() as s:
            tx = await s.begin()
            repo = SqlAlchemyRCARepository(s, TENANT_A)
            await repo.verify_runtime_role_and_isolation()
            await repo.bind_tenant_context()
            await repo.record_attempt_failure(command=fail_cmd, caller_scope=scope)
            assert (
                await observer.list_run_attempts(
                    tenant_id=TENANT_A, request_id=cmd.request_id
                )
                == ()
            )
            await tx.rollback()
        assert (await _count_rca_tables(admin_conn))["rca_run_attempts"] == 0
        obs_still_claimed = await observer.load_request(
            tenant_id=TENANT_A, request_id=cmd.request_id
        )
        assert obs_still_claimed is not None and obs_still_claimed.lease == cl1.lease
        boundaries_verified.append("T09_ATTEMPT_RELEASE")

        # 6. T08 Result commit rollback
        term = _make_terminal_analysis(
            analysis_id=aid,
            identity=ident,
            generation=1,
            rca_input=rca_input,
            context=ctx,
        )
        commit_cmd = CommitAnalysisResultCommand(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_A_R1,
            request_id=cmd.request_id,
            claim_token=cl1.lease.claim_token,
            analysis=term,
        )
        async with rt_sf() as s:
            tx = await s.begin()
            repo = SqlAlchemyRCARepository(s, TENANT_A)
            await repo.verify_runtime_role_and_isolation()
            await repo.bind_tenant_context()
            await repo.commit_analysis_result(command=commit_cmd, caller_scope=scope)
            cur_uncommitted = await observer.reconcile_current_incident_rca(
                tenant_id=TENANT_A, incident_id=INCIDENT_A_R1
            )
            assert cur_uncommitted.state is CurrentResolutionState.PENDING_ANALYSIS
            await tx.rollback()
        assert (await _count_rca_tables(admin_conn))["rca_analysis_results"] == 0
        await observer.commit_analysis_result(command=commit_cmd, caller_scope=scope)
        cur_committed = await observer.reconcile_current_incident_rca(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R1
        )
        assert cur_committed.state is CurrentResolutionState.AVAILABLE
        assert cur_committed.current_result == term
        boundaries_verified.append("T08_RESULT_COMMIT")

        t1_pg_env["diagnostics"]["scenarios"]["t1_04_rollback_boundaries"] = {
            "status": "PASS",
            "boundaries_verified": boundaries_verified,
            "final_counts": await _count_rca_tables(admin_conn),
        }
    finally:
        await admin_conn.close()


# ============================================================================
# T1-05: LATE COMPLETION AFTER NEWER REVISION OR GENERATION
# ============================================================================


async def test_t1_05_late_completion_after_newer_revision_and_generation(
    t1_pg_env: dict[str, Any],
) -> None:
    """Required output 5 + Exit Gates 4 & 5: Explicit compute barriers prove zero target regression."""
    admin_conn = await asyncpg.connect(t1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = t1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        service = RCAPersistenceService(rt_sf)
        pins = _make_pins()

        # --- Part A: Late Gen 1 completes while Gen 2 (same revision) is pending, then Gen 2 fails ---
        src1, scope1 = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R1, incident_revision=1
        )
        ctx1 = _make_context(src1)
        g1_in_compute = asyncio.Event()
        g1_release = asyncio.Event()
        g2_in_compute = asyncio.Event()
        g2_release = asyncio.Event()

        async def _compute_g1(ci: AnalysisComputationInput) -> RCAAnalysis:
            g1_in_compute.set()
            await g1_release.wait()
            return _make_terminal_analysis(
                analysis_id=ci.analysis_registration.analysis_id,
                identity=ci.analysis_registration.identity,
                generation=ci.analysis_registration.generation,
                rca_input=ci.analysis_registration.rca_input,
                context=ci.bound_context.context,
            )

        async def _compute_g2_failed(ci: AnalysisComputationInput) -> RCAAnalysis:
            g2_in_compute.set()
            await g2_release.wait()
            return _make_terminal_analysis(
                analysis_id=ci.analysis_registration.analysis_id,
                identity=ci.analysis_registration.identity,
                generation=ci.analysis_registration.generation,
                rca_input=ci.analysis_registration.rca_input,
                context=ci.bound_context.context,
                status=AnalysisStatus.FAILED,
                reason=DispositionReason.PROCESSING_FAILURE,
                failures=(
                    RCAFailure(
                        stage="SCORING",
                        code=FailureCode.SCORING_FAILURE,
                        recoverable=False,
                    ),
                ),
            )

        t_g1 = asyncio.create_task(
            service.execute_delivery_lifecycle(
                command=build_delivery_admission_command(
                    publication_event_id=uuid4(),
                    rca_input=RCAInput(source=src1, execution=pins),
                ),
                caller_scope=scope1,
                context_provider=lambda _i: asyncio.sleep(0, result=ctx1),
                analysis_computer=_compute_g1,
                worker_id="w-g1",
            )
        )
        await asyncio.wait_for(g1_in_compute.wait(), timeout=5.0)

        t_g2 = asyncio.create_task(
            service.execute_reanalysis_lifecycle(
                command=build_reanalysis_admission_command(
                    request_token=uuid4(),
                    context_mode=ContextMode.REUSE_BOUND,
                    reused_context_fingerprint=ctx1.context_fingerprint,
                    authorization=_make_auth(auth_ref="chg-g2-late"),
                    rca_input=RCAInput(
                        source=src1, execution=_make_pins(policy_fp=_hex64("7"))
                    ),
                ),
                caller_scope=scope1,
                authorization_verifier=lambda _a: True,
                context_provider=None,
                analysis_computer=_compute_g2_failed,
                worker_id="w-g2",
            )
        )
        await asyncio.wait_for(g2_in_compute.wait(), timeout=5.0)

        # Release late Gen 1 while Gen 2 is pending -> target MUST stay at Gen 2 PENDING_ANALYSIS
        g1_release.set()
        res_g1 = await t_g1
        assert res_g1.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert res_g1.analysis is not None and res_g1.analysis.generation == 1

        cur_while_g2_pending = await service.reconcile_current_incident_rca(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R1
        )
        assert cur_while_g2_pending.state is CurrentResolutionState.PENDING_ANALYSIS
        assert cur_while_g2_pending.current_generation == 2
        assert cur_while_g2_pending.current_result is None

        # Release Gen 2 terminal FAILED -> target MUST be TERMINAL_FAILED (no fallback to Gen 1!)
        g2_release.set()
        res_g2 = await t_g2
        assert res_g2.outcome is LifecycleOutcome.COMMITTED_RESULT
        cur_after_g2_failed = await service.reconcile_current_incident_rca(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R1
        )
        assert cur_after_g2_failed.state is CurrentResolutionState.TERMINAL_FAILED
        assert cur_after_g2_failed.current_generation == 2
        assert cur_after_g2_failed.current_result == res_g2.analysis

        # --- Part B: Late Rev 1 completes while Rev 2 is pending AND after Rev 2 completes ---
        src_r1, scope_r1 = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R2, incident_revision=1
        )
        src_r2, scope_r2 = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R2, incident_revision=2
        )
        ctx_r1 = _make_context(src_r1)
        ctx_r2 = _make_context(src_r2)
        r1_in_compute = asyncio.Event()
        r1_release = asyncio.Event()
        r2_in_compute = asyncio.Event()
        r2_release = asyncio.Event()

        async def _compute_bar(
            ci: AnalysisComputationInput,
            entered: asyncio.Event,
            release: asyncio.Event,
        ) -> RCAAnalysis:
            entered.set()
            await release.wait()
            return _make_terminal_analysis(
                analysis_id=ci.analysis_registration.analysis_id,
                identity=ci.analysis_registration.identity,
                generation=ci.analysis_registration.generation,
                rca_input=ci.analysis_registration.rca_input,
                context=ci.bound_context.context,
            )

        t_r1 = asyncio.create_task(
            service.execute_delivery_lifecycle(
                command=build_delivery_admission_command(
                    publication_event_id=uuid4(),
                    rca_input=RCAInput(source=src_r1, execution=pins),
                ),
                caller_scope=scope_r1,
                context_provider=lambda _i: asyncio.sleep(0, result=ctx_r1),
                analysis_computer=lambda ci: _compute_bar(
                    ci, r1_in_compute, r1_release
                ),
                worker_id="w-r1",
            )
        )
        await asyncio.wait_for(r1_in_compute.wait(), timeout=5.0)

        t_r2 = asyncio.create_task(
            service.execute_delivery_lifecycle(
                command=build_delivery_admission_command(
                    publication_event_id=uuid4(),
                    rca_input=RCAInput(source=src_r2, execution=pins),
                ),
                caller_scope=scope_r2,
                context_provider=lambda _i: asyncio.sleep(0, result=ctx_r2),
                analysis_computer=lambda ci: _compute_bar(
                    ci, r2_in_compute, r2_release
                ),
                worker_id="w-r2",
            )
        )
        await asyncio.wait_for(r2_in_compute.wait(), timeout=5.0)

        # Late Rev 1 finishes first while Rev 2 is pending -> current stays PENDING_ANALYSIS at rev 2
        r1_release.set()
        res_r1 = await t_r1
        assert res_r1.analysis is not None
        cur_r2_pending = await service.reconcile_current_incident_rca(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R2
        )
        assert cur_r2_pending.state is CurrentResolutionState.PENDING_ANALYSIS
        assert cur_r2_pending.authoritative_incident_revision == 2
        assert cur_r2_pending.current_generation == 2
        assert cur_r2_pending.current_result is None

        # Finish Rev 2 -> current becomes AVAILABLE at (rev=2, gen=2)
        r2_release.set()
        res_r2 = await t_r2
        assert res_r2.supersession is not None
        assert (
            res_r2.supersession.supersession_reason
            is SupersessionReason.NEWER_INCIDENT_REVISION
        )
        cur_r2_done = await service.reconcile_current_incident_rca(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R2
        )
        assert cur_r2_done.state is CurrentResolutionState.AVAILABLE
        assert cur_r2_done.current_result == res_r2.analysis

        # Late Rev 1 arriving AFTER Rev 2 already COMPLETED (P59-10 / BLOCKING-02)
        src_l2, scope_l2 = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R2_LATE, incident_revision=2
        )
        src_l1, scope_l1 = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R2_LATE, incident_revision=1
        )
        done_l2 = await service.execute_delivery_lifecycle(
            command=build_delivery_admission_command(
                publication_event_id=uuid4(),
                rca_input=RCAInput(source=src_l2, execution=pins),
            ),
            caller_scope=scope_l2,
            context_provider=lambda _i: asyncio.sleep(0, result=_make_context(src_l2)),
            analysis_computer=lambda ci: asyncio.sleep(
                0,
                result=_make_terminal_analysis(
                    analysis_id=ci.analysis_registration.analysis_id,
                    identity=ci.analysis_registration.identity,
                    generation=ci.analysis_registration.generation,
                    rca_input=ci.analysis_registration.rca_input,
                    context=ci.bound_context.context,
                ),
            ),
        )
        late_l1 = await service.execute_delivery_lifecycle(
            command=build_delivery_admission_command(
                publication_event_id=uuid4(),
                rca_input=RCAInput(source=src_l1, execution=pins),
            ),
            caller_scope=scope_l1,
            context_provider=lambda _i: asyncio.sleep(0, result=_make_context(src_l1)),
            analysis_computer=lambda ci: asyncio.sleep(
                0,
                result=_make_terminal_analysis(
                    analysis_id=ci.analysis_registration.analysis_id,
                    identity=ci.analysis_registration.identity,
                    generation=ci.analysis_registration.generation,
                    rca_input=ci.analysis_registration.rca_input,
                    context=ci.bound_context.context,
                ),
            ),
        )
        assert done_l2.analysis is not None and late_l1.analysis is not None
        assert late_l1.target is not None
        assert late_l1.target.current_analysis_id == done_l2.analysis.analysis_id
        assert late_l1.target.current_lifecycle_state is TargetLifecycleState.COMPLETED
        assert late_l1.target.last_allocated_generation == 2

        t1_pg_env["diagnostics"]["scenarios"]["t1_05_late_completion"] = {
            "status": "PASS",
            "same_rev_gen2_pending_state": cur_while_g2_pending.state.value,
            "same_rev_gen2_failed_state": cur_after_g2_failed.state.value,
            "rev2_pending_state_after_late_rev1": cur_r2_pending.state.value,
            "rev2_completed_target_preserved_after_late_rev1": (
                late_l1.target.current_analysis_id == done_l2.analysis.analysis_id
            ),
        }
    finally:
        await admin_conn.close()


# ============================================================================
# T1-06: CROSS-TENANT ACCESS & UNAUTHORIZED REANALYSIS
# ============================================================================


async def test_t1_06_cross_tenant_access_and_unauthorized_reanalysis(
    t1_pg_env: dict[str, Any],
) -> None:
    """Required output 6 + Exit Gate 4: RLS/tenant isolation, role checks, & R1-F14 auth gate."""
    admin_conn = await asyncpg.connect(t1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = t1_pg_env["rt_sf"]
    admin_sf: async_sessionmaker[AsyncSession] = t1_pg_env["admin_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        service = RCAPersistenceService(rt_sf)
        pins = _make_pins()

        # Persist complete Gen 1 in BOTH Tenant A and Tenant B (P59-12)
        src_a, scope_a = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R1, incident_revision=1
        )
        src_b, scope_b = _make_source_and_scope(
            tenant_id=TENANT_B, incident_id=INCIDENT_B_R1, incident_revision=1
        )
        ctx_a = _make_context(src_a)
        ctx_b = _make_context(src_b)

        async def _compute(ci: AnalysisComputationInput) -> RCAAnalysis:
            return _make_terminal_analysis(
                analysis_id=ci.analysis_registration.analysis_id,
                identity=ci.analysis_registration.identity,
                generation=ci.analysis_registration.generation,
                rca_input=ci.analysis_registration.rca_input,
                context=ci.bound_context.context,
            )

        out_a = await service.execute_delivery_lifecycle(
            command=build_delivery_admission_command(
                publication_event_id=uuid4(),
                rca_input=RCAInput(source=src_a, execution=pins),
            ),
            caller_scope=scope_a,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx_a),
            analysis_computer=_compute,
        )
        out_b = await service.execute_delivery_lifecycle(
            command=build_delivery_admission_command(
                publication_event_id=uuid4(),
                rca_input=RCAInput(source=src_b, execution=pins),
            ),
            caller_scope=scope_b,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx_b),
            analysis_computer=_compute,
        )
        assert out_a.analysis is not None and out_a.analysis.generation == 1
        assert out_b.analysis is not None and out_b.analysis.generation == 1

        # Cross-tenant reads under Tenant B MUST see 0 Tenant A rows
        assert (
            await service.load_request(
                tenant_id=TENANT_B, request_id=out_a.request.request_id
            )
            is None
        )
        assert (
            await service.load_context_snapshot(
                tenant_id=TENANT_B,
                incident_id=INCIDENT_A_R1,
                incident_revision=1,
                context_fingerprint=ctx_a.context_fingerprint,
            )
            is None
        )
        assert (
            await service.load_analysis(
                tenant_id=TENANT_B, analysis_id=out_a.analysis.analysis_id
            )
            is None
        )
        assert (
            await service.load_historical_analysis(
                tenant_id=TENANT_B, analysis_id=out_a.analysis.analysis_id
            )
            is None
        )
        assert (
            await service.load_incident_target(
                tenant_id=TENANT_B, incident_id=INCIDENT_A_R1
            )
            is None
        )
        assert (
            await service.list_run_attempts(
                tenant_id=TENANT_B, request_id=out_a.request.request_id
            )
            == ()
        )
        b_recon_a = await service.reconcile_current_incident_rca(
            tenant_id=TENANT_B, incident_id=INCIDENT_A_R1
        )
        assert b_recon_a.state is CurrentResolutionState.INCIDENT_NOT_FOUND

        # Cross-tenant scope mismatch rejected pre-SQL
        with pytest.raises(RCAPersistenceTenantError):
            await service.admit_delivery_request(
                command=build_delivery_admission_command(
                    publication_event_id=uuid4(),
                    rca_input=RCAInput(source=src_a, execution=pins),
                ),
                caller_scope=scope_b,
            )

        # Direct PostgreSQL RLS 42501 proof: Tenant B session attempting INSERT for Tenant A
        rls_sqlstate = None
        async with rt_sf() as s_rls:
            async with s_rls.begin():
                await s_rls.execute(
                    text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                    {"tid": str(TENANT_B)},
                )
                try:
                    await s_rls.execute(
                        text(
                            """
                            INSERT INTO rca_incident_targets (
                                tenant_id, incident_id, created_at,
                                last_allocated_generation, current_lifecycle_state, updated_at
                            ) VALUES (
                                :target_tid, :iid, clock_timestamp(), 0, 'unregistered', clock_timestamp()
                            )
                            """
                        ),
                        {"target_tid": TENANT_A, "iid": INCIDENT_A_R2},
                    )
                except Exception as exc:
                    orig = getattr(exc, "orig", None)
                    rls_sqlstate = getattr(orig, "sqlstate", None) or getattr(
                        orig, "pgcode", None
                    )
        assert rls_sqlstate == "42501"

        # Privileged/superuser session_factory rejected immediately
        with pytest.raises(RCAPersistenceTenantError) as exc_priv:
            await RCAPersistenceService(admin_sf).reconcile_current_incident_rca(
                tenant_id=TENANT_A, incident_id=INCIDENT_A_R1
            )
        assert exc_priv.value.reason == "PRIVILEGED_RUNTIME_ROLE"

        # Unauthorized REANALYSE variants (R1-F14): 0 DB queries, 0 context queries, 0 rows
        counts_before_unauth = await _count_rca_tables(admin_conn)
        unauth_cases = [
            (
                _make_auth(tenant_id=TENANT_A, authorized=False),
                lambda _a: True,
            ),
            (
                _make_auth(tenant_id=TENANT_A, authorized=True),
                lambda _a: False,
            ),
            (
                _make_auth(tenant_id=TENANT_A, authorized=True),
                lambda _a: (_ for _ in ()).throw(RuntimeError("verifier failed")),
            ),
            (
                _make_auth(tenant_id=TENANT_B, authorized=True),
                lambda _a: True,
            ),
            (
                _make_auth(tenant_id=TENANT_A, environment="prod", authorized=True),
                lambda _a: True,
            ),
        ]
        for auth_obj, verifier in unauth_cases:
            with pytest.raises(RCAReanalysisUnauthorizedError):
                await service.execute_reanalysis_lifecycle(
                    command=build_reanalysis_admission_command(
                        request_token=uuid4(),
                        context_mode=ContextMode.REFRESH,
                        authorization=auth_obj,
                        rca_input=RCAInput(source=src_a, execution=pins),
                    ),
                    caller_scope=scope_a,
                    authorization_verifier=verifier,  # type: ignore[arg-type]
                    context_provider=lambda _i: (_ for _ in ()).throw(
                        AssertionError("Must not call provider on unauthorized")
                    ),
                    analysis_computer=_compute,
                )
        assert await _count_rca_tables(admin_conn) == counts_before_unauth

        t1_pg_env["diagnostics"]["scenarios"]["t1_06_tenant_and_auth"] = {
            "status": "PASS",
            "rls_cross_tenant_write_sqlstate": rls_sqlstate,
            "privileged_role_rejection_reason": exc_priv.value.reason,
            "unauthorized_reanalysis_cases_rejected": len(unauth_cases),
            "zero_rows_added_on_unauthorized": True,
        }
    finally:
        await admin_conn.close()


# ============================================================================
# T1-07: STORED PAYLOAD, REFERENCE & FINGERPRINT CORRUPTION
# ============================================================================


async def test_t1_07_stored_payload_reference_and_fingerprint_corruption(
    t1_pg_env: dict[str, Any],
) -> None:
    """Required output 7: Storage-layer payload, reference, and fingerprint corruption fails closed."""
    admin_conn = await asyncpg.connect(t1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = t1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        service = RCAPersistenceService(rt_sf)
        pins = _make_pins()
        src, scope = _make_source_and_scope(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R1, incident_revision=1
        )
        ctx = _make_context(src, provider_name="victoriametrics")
        d_cmd = build_delivery_admission_command(
            publication_event_id=uuid4(),
            rca_input=RCAInput(source=src, execution=pins),
        )

        async def _compute(ci: AnalysisComputationInput) -> RCAAnalysis:
            return _make_terminal_analysis(
                analysis_id=ci.analysis_registration.analysis_id,
                identity=ci.analysis_registration.identity,
                generation=ci.analysis_registration.generation,
                rca_input=ci.analysis_registration.rca_input,
                context=ci.bound_context.context,
            )

        done = await service.execute_delivery_lifecycle(
            command=d_cmd,
            caller_scope=scope,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx),
            analysis_computer=_compute,
        )
        assert done.analysis is not None
        aid = done.analysis.analysis_id
        corruptions_caught: list[str] = []

        async def _mutate_and_restore(
            table: str,
            mutate_sql: str,
            mutate_args: tuple[Any, ...],
            restore_sql: str,
            restore_args: tuple[Any, ...],
            verify_coro: Any,
        ) -> None:
            await admin_conn.execute(f"ALTER TABLE {table} DISABLE TRIGGER ALL")
            try:
                await admin_conn.execute(mutate_sql, *mutate_args)
                await admin_conn.execute(f"ALTER TABLE {table} ENABLE TRIGGER ALL")
                with pytest.raises(RCAPersistenceCorruptionError):
                    await verify_coro()
            finally:
                await admin_conn.execute(f"ALTER TABLE {table} DISABLE TRIGGER ALL")
                await admin_conn.execute(restore_sql, *restore_args)
                await admin_conn.execute(f"ALTER TABLE {table} ENABLE TRIGGER ALL")

        # 1. Non-canonical JSON bytes in rca_context_snapshots.context_payload
        orig_ctx_payload = bytes(
            await admin_conn.fetchval(
                "SELECT context_payload FROM rca_context_snapshots "
                "WHERE incident_id = $1 AND context_fingerprint = $2",
                INCIDENT_A_R1,
                ctx.context_fingerprint,
            )
        )
        non_canonical_ctx = orig_ctx_payload + b" "
        await _mutate_and_restore(
            "rca_context_snapshots",
            "UPDATE rca_context_snapshots SET context_payload = $1 "
            "WHERE incident_id = $2 AND context_fingerprint = $3",
            (non_canonical_ctx, INCIDENT_A_R1, ctx.context_fingerprint),
            "UPDATE rca_context_snapshots SET context_payload = $1 "
            "WHERE incident_id = $2 AND context_fingerprint = $3",
            (orig_ctx_payload, INCIDENT_A_R1, ctx.context_fingerprint),
            lambda: service.load_context_snapshot(
                tenant_id=TENANT_A,
                incident_id=INCIDENT_A_R1,
                incident_revision=1,
                context_fingerprint=ctx.context_fingerprint,
            ),
        )
        corruptions_caught.append("context_payload_non_canonical")

        # 2. Stored context fingerprint mismatch (valid JSON with different evidence/provider hash)
        alt_ctx = _make_context(src, provider_name="opensearch")
        from app.rca.serialization import serialize_rca_contract

        await _mutate_and_restore(
            "rca_context_snapshots",
            "UPDATE rca_context_snapshots SET context_payload = $1 "
            "WHERE incident_id = $2 AND context_fingerprint = $3",
            (serialize_rca_contract(alt_ctx), INCIDENT_A_R1, ctx.context_fingerprint),
            "UPDATE rca_context_snapshots SET context_payload = $1 "
            "WHERE incident_id = $2 AND context_fingerprint = $3",
            (orig_ctx_payload, INCIDENT_A_R1, ctx.context_fingerprint),
            lambda: service.load_context_snapshot(
                tenant_id=TENANT_A,
                incident_id=INCIDENT_A_R1,
                incident_revision=1,
                context_fingerprint=ctx.context_fingerprint,
            ),
        )
        corruptions_caught.append("context_fingerprint_mismatch")

        # 3. Stored analysis result fingerprint / mirror corruption in rca_analysis_results
        orig_res_fp = str(
            await admin_conn.fetchval(
                "SELECT result_fingerprint FROM rca_analysis_results WHERE analysis_id = $1",
                aid,
            )
        )
        await _mutate_and_restore(
            "rca_analysis_results",
            "UPDATE rca_analysis_results SET result_fingerprint = $1 WHERE analysis_id = $2",
            (_hex64("0"), aid),
            "UPDATE rca_analysis_results SET result_fingerprint = $1 WHERE analysis_id = $2",
            (orig_res_fp, aid),
            lambda: service.reconcile_current_incident_rca(
                tenant_id=TENANT_A, incident_id=INCIDENT_A_R1
            ),
        )
        corruptions_caught.append("result_fingerprint_mismatch")

        # 4. Stored analysis mirror drift in rca_analyses.policy_version
        await _mutate_and_restore(
            "rca_analyses",
            "UPDATE rca_analyses SET policy_version = 'tampered/9.9' WHERE analysis_id = $1",
            (aid,),
            "UPDATE rca_analyses SET policy_version = $1 WHERE analysis_id = $2",
            (pins.policy_version, aid),
            lambda: service.load_analysis(tenant_id=TENANT_A, analysis_id=aid),
        )
        corruptions_caught.append("analysis_provenance_mirror_drift")

        # 5. Stored run-attempt timing mirror corruption in rca_run_attempts
        orig_dur = float(
            await admin_conn.fetchval(
                "SELECT duration_seconds FROM rca_run_attempts WHERE request_id = $1",
                d_cmd.request_id,
            )
        )
        await _mutate_and_restore(
            "rca_run_attempts",
            "UPDATE rca_run_attempts SET duration_seconds = $1 WHERE request_id = $2",
            (orig_dur + 42.5, d_cmd.request_id),
            "UPDATE rca_run_attempts SET duration_seconds = $1 WHERE request_id = $2",
            (orig_dur, d_cmd.request_id),
            lambda: service.list_run_attempts(
                tenant_id=TENANT_A, request_id=d_cmd.request_id
            ),
        )
        corruptions_caught.append("run_attempt_timing_drift")

        # 6. Stored reference corruption: settled target & completed request missing result row
        orig_res_row = await admin_conn.fetchrow(
            "SELECT * FROM rca_analysis_results WHERE analysis_id = $1", aid
        )
        assert orig_res_row is not None
        await admin_conn.execute("ALTER TABLE rca_analysis_results DISABLE TRIGGER ALL")
        try:
            await admin_conn.execute(
                "DELETE FROM rca_analysis_results WHERE analysis_id = $1", aid
            )
            await admin_conn.execute(
                "ALTER TABLE rca_analysis_results ENABLE TRIGGER ALL"
            )
            # Both reconcile_current_incident_rca AND completed replay MUST fail closed
            with pytest.raises(RCAPersistenceCorruptionError):
                await service.reconcile_current_incident_rca(
                    tenant_id=TENANT_A, incident_id=INCIDENT_A_R1
                )
            with pytest.raises(RCAPersistenceCorruptionError):
                await service.admit_delivery_request(command=d_cmd, caller_scope=scope)
        finally:
            await admin_conn.execute(
                """
                INSERT INTO rca_analysis_results (
                    tenant_id, analysis_id, schema_version, status, reason,
                    truncated, hypothesis_count, result_fingerprint,
                    analysis_payload, committed_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                """,
                orig_res_row["tenant_id"],
                orig_res_row["analysis_id"],
                orig_res_row["schema_version"],
                orig_res_row["status"],
                orig_res_row["reason"],
                orig_res_row["truncated"],
                orig_res_row["hypothesis_count"],
                orig_res_row["result_fingerprint"],
                orig_res_row["analysis_payload"],
                orig_res_row["committed_at"],
            )
        corruptions_caught.append("missing_terminal_result_reference")

        # After restoration, reads succeed cleanly again
        restored = await service.reconcile_current_incident_rca(
            tenant_id=TENANT_A, incident_id=INCIDENT_A_R1
        )
        assert restored.state is CurrentResolutionState.AVAILABLE
        assert restored.current_result == done.analysis

        t1_pg_env["diagnostics"]["scenarios"]["t1_07_corruption"] = {
            "status": "PASS",
            "corruptions_caught": corruptions_caught,
            "restored_read_verified": True,
        }
    finally:
        await admin_conn.close()


# ============================================================================
# T1-08: CLEANUP REMOVES ONLY QUALIFICATION-CREATED RESOURCES
# ============================================================================


async def test_t1_08_cleanup_removes_only_qualification_created_resources(
    t1_pg_env: dict[str, Any],
) -> None:
    """Exit Gate 6: Prove cleanup removes ONLY the run's DB/role and preserves all others."""
    admin_maint_dsn: str = t1_pg_env["admin_maint_dsn"]
    suffix = secrets.token_hex(6)
    sentinel_db = f"aegisops_sentinel_{suffix}"
    sentinel_role = f"aegisops_sentinel_role_{suffix}"
    qual_db = f"aegisops_qual_sub_{suffix}"
    qual_role = f"aegisops_qual_sub_role_{suffix}"

    maint_conn = await asyncpg.connect(admin_maint_dsn)
    try:
        baseline = await _snapshot_cluster_inventory(maint_conn)
        await maint_conn.execute(f'CREATE DATABASE "{sentinel_db}"')
        await maint_conn.execute(
            f"CREATE ROLE \"{sentinel_role}\" LOGIN PASSWORD 'sentinel_pw' "
            "NOSUPERUSER NOBYPASSRLS"
        )
        await maint_conn.execute(f'CREATE DATABASE "{qual_db}"')
        await maint_conn.execute(
            f"CREATE ROLE \"{qual_role}\" LOGIN PASSWORD 'qual_pw' "
            "NOSUPERUSER NOBYPASSRLS"
        )
    finally:
        await maint_conn.close()

    try:
        # Execute qualification cleanup targeting ONLY (qual_db, qual_role)
        await _drop_qualification_resources(
            admin_maint_dsn, db_name=qual_db, role_name=qual_role
        )

        check_conn = await asyncpg.connect(admin_maint_dsn)
        try:
            after_qual_cleanup = await _snapshot_cluster_inventory(check_conn)
        finally:
            await check_conn.close()

        assert qual_db not in after_qual_cleanup["databases"]
        assert qual_role not in after_qual_cleanup["roles"]
        assert sentinel_db in after_qual_cleanup["databases"]
        assert sentinel_role in after_qual_cleanup["roles"]
        static_dbs = {
            d
            for d in baseline["databases"]
            if not d.startswith(
                (
                    "aegisops_rca_",
                    "aegisops_corr_",
                    "aegisops_test_",
                    "aegisops_sentinel_",
                    "aegisops_qual_",
                )
            )
        }
        static_roles = {
            r
            for r in baseline["roles"]
            if not r.startswith(
                (
                    "aegisops_rca_",
                    "aegisops_corr_",
                    "aegisops_test_",
                    "aegisops_sentinel_",
                    "aegisops_qual_",
                )
            )
        }
        assert static_dbs.issubset(set(after_qual_cleanup["databases"]))
        assert static_roles.issubset(set(after_qual_cleanup["roles"]))
    finally:
        await _drop_qualification_resources(
            admin_maint_dsn, db_name=sentinel_db, role_name=sentinel_role
        )

    final_conn = await asyncpg.connect(admin_maint_dsn)
    try:
        final_inv = await _snapshot_cluster_inventory(final_conn)
    finally:
        await final_conn.close()

    assert qual_db not in final_inv["databases"]
    assert qual_role not in final_inv["roles"]
    assert sentinel_db not in final_inv["databases"]
    assert sentinel_role not in final_inv["roles"]
    assert static_dbs.issubset(set(final_inv["databases"]))
    assert static_roles.issubset(set(final_inv["roles"]))

    t1_pg_env["diagnostics"]["scenarios"]["t1_08_cleanup_isolation"] = {
        "status": "PASS",
        "qual_resources_dropped": {"database": qual_db, "role": qual_role},
        "sentinel_preserved_during_qual_cleanup": True,
        "sentinel_cleaned_after_test": True,
        "static_cluster_resources_preserved": True,
    }
