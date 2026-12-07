"""Real PostgreSQL 16 integration tests for Task 5.9-S1 RCA persistence lifecycle service.

Marked ``pytest.mark.integration``. Executes against a disposable PostgreSQL 16
database using a dedicated least-privilege non-superuser ``NOBYPASSRLS`` runtime role.

Covers every Task 5.9-S1 exit gate and approved A1-R1 / R1-F01..R1-F18 oracle:
1. Admission pins commit before context queries; context binding commits before
   registration and computation; provider & compute run strictly outside DB locks
   (proven via separate-session visibility, ``pg_stat_activity``/``pg_locks``, and
   active ``SELECT ... FOR UPDATE NOWAIT`` probes).
2. Zero context queries once context is bound (delivery restart, post-registration
   retry, completed replay, and ``REUSE_BOUND`` reanalysis).
3. Completed replay returns the retained immutable result despite changed worker
   defaults (R1-F01, R1-F02, R1-F17).
4. Unfinished work with incompatible execution pins returns ``EXECUTION_PIN_MISMATCH``
   with 0 context queries and 0 mutations (R1-F12).
5. Recoverable failures (pre-context, post-context/pre-registration BLOCKING-01/P59-17,
   and post-registration computation/persistence R1-F18) retain the same bound context,
   10-field identity, and generation.
6. Supersession and target-selection transitions: newer pending or ``TERMINAL_FAILED``
   work and newer authoritative Phase 4 incident revisions NEVER silently fall back
   to an older result labeled current (R1-F10, R1-F15, P59-09, P59-10, P59-15).
7. Real concurrent two-worker races, server-clock expired lease takeover, stale-owner
   fencing, immutable result conflict (R1-F13), and bit-exact SHA-256 zero-mutation
   audit across all 6 Phase 4 tables (P59-03).
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from datetime import datetime, timedelta, timezone
import hashlib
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
    TopologyReference,
)
from app.rca.persistence_contracts import (
    MIN_CLAIM_LEASE_SECONDS,
    AdmissionDisposition,
    AttemptOutcome,
    BindContextCommand,
    CallerScopeBinding,
    ClaimRequestCommand,
    CommitAnalysisResultCommand,
    CompletionDisposition,
    ContextMode,
    CurrentResolutionState,
    ReanalysisAuthorization,
    RegisterAnalysisCommand,
    RegistrationDisposition,
    RequestState,
    SupersessionReason,
    TargetLifecycleState,
    derive_analysis_identity_from_bound,
)
from app.rca.service import (
    AnalysisComputationInput,
    AnalysisComputationOutput,
    LifecycleOutcome,
    RCAAnalysisIdentityConflictError,
    RCAClaimLostError,
    RCAExecutionPinMismatchError,
    RCALifecycleExecutionError,
    RCAPersistenceInputError,
    RCAPersistenceStoreError,
    RCAPersistenceTenantError,
    RCAReanalysisUnauthorizedError,
    RCARequestIdentityConflictError,
    RCAPersistenceService,
    SqlAlchemyRCARepository,
    build_delivery_admission_command,
    build_reanalysis_admission_command,
    reconcile_current_incident_rca,
)
from tests.test_rca_persistence_schema_integration import (
    PHASE4_TABLES,
    RCA_TABLES,
    TENANT_A,
    _ensure_incident_seeded,
    _replace_db_in_dsn,
    _resolve_admin_dsn,
    _run_alembic,
    _truncate_rca_tables,
    grant_rca_runtime_privileges,
)

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(scope="module")]

INCIDENT_REV1 = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01")
INCIDENT_REV2 = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb02")
INCIDENT_REV2_LATE = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb03")


def _utc(offset_seconds: int = 0) -> datetime:
    return datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc) + timedelta(
        seconds=offset_seconds
    )


def _hex64(ch: str) -> str:
    return ch * 64


def _hex40(ch: str) -> str:
    return ch * 40


def _make_source_and_scope(
    *,
    tenant_id: UUID = TENANT_A,
    incident_id: UUID = INCIDENT_REV1,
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
    available: bool = True,
) -> RCAContextSnapshot:
    providers = (
        ProviderCoverage(
            provider=provider_name,
            available=available,
            reason=None if available else "UNAVAILABLE",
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
    comp_input: AnalysisComputationInput,
    *,
    status: AnalysisStatus = AnalysisStatus.INSUFFICIENT_CONTEXT,
    reason: DispositionReason | None = DispositionReason.NO_CANDIDATES,
    failures: tuple[RCAFailure, ...] = (),
) -> RCAAnalysis:
    reg = comp_input.analysis_registration
    draft = RCAAnalysis.model_construct(
        schema_version="rca-analysis/1.0",
        analysis_id=reg.analysis_id,
        identity=reg.identity,
        generation=reg.generation,
        input=reg.rca_input,
        context=comp_input.bound_context.context,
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
        analysis_id=reg.analysis_id,
        identity=reg.identity,
        generation=reg.generation,
        input=reg.rca_input,
        context=comp_input.bound_context.context,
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
    actor_id: str = "sre-operator-1",
    auth_ref: str = "chg-s1-001",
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


async def _assert_no_runtime_db_locks(
    admin_conn: asyncpg.Connection, *, db_name: str, role_name: str
) -> None:
    """Prove runtime role holds zero open transactions and zero RCA row/table locks."""
    tx_rows = await admin_conn.fetch(
        """
        SELECT pid, state, query
        FROM pg_stat_activity
        WHERE datname = $1
          AND usename = $2
          AND state IN ('idle in transaction', 'idle in transaction (aborted)')
        """,
        db_name,
        role_name,
    )
    assert tx_rows == [], f"Unexpected open DB transactions held: {tx_rows}"

    lock_rows = await admin_conn.fetch(
        """
        SELECT c.relname, l.mode, l.granted
        FROM pg_locks l
        JOIN pg_class c ON c.oid = l.relation
        JOIN pg_stat_activity a ON a.pid = l.pid
        WHERE a.datname = $1
          AND a.usename = $2
          AND c.relname = ANY($3::text[])
        """,
        db_name,
        role_name,
        list(RCA_TABLES),
    )
    assert (
        lock_rows == []
    ), f"Unexpected RCA DB locks held during external work: {lock_rows}"


@pytest_asyncio.fixture(scope="module")
async def s1_pg_env() -> AsyncGenerator[dict[str, Any], None]:
    """Disposable PostgreSQL 16 DB + least-privilege runtime role & async_sessionmakers."""
    admin_maint_dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_rca_s1_{suffix}"
    role_name = f"aegisops_rca_s1_rt_{suffix}"
    role_password = secrets.token_urlsafe(24)

    maint_conn = await asyncpg.connect(admin_maint_dsn)
    try:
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
                slug="tenant-a",
                incident_id=INCIDENT_REV1,
                revisions=(1,),
            )
            await _ensure_incident_seeded(
                admin_conn,
                tenant_id=TENANT_A,
                slug="tenant-a",
                incident_id=INCIDENT_REV2,
                revisions=(1, 2),
            )
            await _ensure_incident_seeded(
                admin_conn,
                tenant_id=TENANT_A,
                slug="tenant-a",
                incident_id=INCIDENT_REV2_LATE,
                revisions=(1, 2),
            )
        finally:
            await admin_conn.close()

        rt_engine = create_async_engine(runtime_async_url, pool_pre_ping=True)
        admin_engine = create_async_engine(disp_admin_async_url, pool_pre_ping=True)
        rt_sf = async_sessionmaker(rt_engine, expire_on_commit=False)
        admin_sf = async_sessionmaker(admin_engine, expire_on_commit=False)

        yield {
            "db_name": db_name,
            "role_name": role_name,
            "disp_admin_dsn": disp_admin_dsn,
            "rt_sf": rt_sf,
            "admin_sf": admin_sf,
        }
    finally:
        if rt_engine is not None:
            await rt_engine.dispose()
        if admin_engine is not None:
            await admin_engine.dispose()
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


# ============================================================================
# S1-01: COMMIT ORDERING, LOCK-FREE EXTERNAL WORK & ZERO PHASE 4 MUTATION
# ============================================================================


async def test_s1_01_commit_ordering_and_lock_free_provider_and_computation(
    s1_pg_env: dict[str, Any],
) -> None:
    """Exit Gates 1, 7, 8: Admission & context commit before next stages; 0 DB locks during I/O."""
    admin_conn = await asyncpg.connect(s1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = s1_pg_env["rt_sf"]
    admin_sf: async_sessionmaker[AsyncSession] = s1_pg_env["admin_sf"]
    db_name: str = s1_pg_env["db_name"]
    role_name: str = s1_pg_env["role_name"]
    try:
        await _truncate_rca_tables(admin_conn)
        phase4_before = await _hash_phase4_tables(admin_conn)

        # Privileged/superuser session_factory is rejected immediately
        admin_service = RCAPersistenceService(admin_sf)
        with pytest.raises(RCAPersistenceTenantError) as exc_priv:
            await admin_service.reconcile_current_incident_rca(
                tenant_id=TENANT_A, incident_id=INCIDENT_REV1
            )
        assert exc_priv.value.reason == "PRIVILEGED_RUNTIME_ROLE"

        service = RCAPersistenceService(rt_sf, default_worker_id="worker-s1-01")
        src, scope = _make_source_and_scope(
            incident_id=INCIDENT_REV1, incident_revision=1
        )
        pins = _make_pins()
        rca_input = RCAInput(source=src, execution=pins)
        cmd = build_delivery_admission_command(
            publication_event_id=uuid4(), rca_input=rca_input
        )
        expected_ctx = _make_context(src, provider_name="victoriametrics")

        provider_checked = False
        compute_checked = False

        async def context_provider(admitted_input: RCAInput) -> RCAContextSnapshot:
            nonlocal provider_checked
            assert admitted_input == rca_input
            # 1. Admission pins MUST already be durably committed in separate session
            counts = await _count_rca_tables(admin_conn)
            assert counts["rca_requests"] == 1
            assert counts["rca_context_snapshots"] == 0
            assert counts["rca_analyses"] == 0
            assert counts["rca_analysis_results"] == 0
            req_state = await admin_conn.fetchval(
                "SELECT request_state FROM rca_requests WHERE request_id = $1",
                cmd.request_id,
            )
            assert req_state == "admitted"
            # 2. Zero DB locks / open transactions held by runtime role
            await _assert_no_runtime_db_locks(
                admin_conn, db_name=db_name, role_name=role_name
            )
            # 3. Active NOWAIT probe proves rca_requests row is NOT locked during provider I/O
            async with rt_sf() as probe_session:
                async with probe_session.begin():
                    await probe_session.execute(
                        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                        {"tid": str(TENANT_A)},
                    )
                    locked_id = await probe_session.scalar(
                        text(
                            "SELECT request_id FROM rca_requests "
                            "WHERE request_id = :rid FOR UPDATE NOWAIT"
                        ),
                        {"rid": cmd.request_id},
                    )
                    assert locked_id == cmd.request_id
            provider_checked = True
            return expected_ctx

        async def analysis_computer(
            comp_input: AnalysisComputationInput,
        ) -> AnalysisComputationOutput:
            nonlocal compute_checked
            # 1. Context snapshot AND registration/generation MUST already be committed
            counts = await _count_rca_tables(admin_conn)
            assert counts["rca_context_snapshots"] == 1
            assert counts["rca_analyses"] == 1
            assert counts["rca_incident_targets"] == 1
            assert counts["rca_analysis_results"] == 0
            assert comp_input.analysis_registration.generation == 1
            assert comp_input.bound_context.context == expected_ctx
            # 2. Zero DB locks / open transactions held by runtime role
            await _assert_no_runtime_db_locks(
                admin_conn, db_name=db_name, role_name=role_name
            )
            # 3. Active NOWAIT probe proves NEITHER target NOR request is locked during compute
            async with rt_sf() as probe_session:
                async with probe_session.begin():
                    await probe_session.execute(
                        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                        {"tid": str(TENANT_A)},
                    )
                    locked_inc = await probe_session.scalar(
                        text(
                            "SELECT incident_id FROM rca_incident_targets "
                            "WHERE incident_id = :iid FOR UPDATE NOWAIT"
                        ),
                        {"iid": INCIDENT_REV1},
                    )
                    locked_req = await probe_session.scalar(
                        text(
                            "SELECT request_id FROM rca_requests "
                            "WHERE request_id = :rid FOR UPDATE NOWAIT"
                        ),
                        {"rid": cmd.request_id},
                    )
                    assert locked_inc == INCIDENT_REV1
                    assert locked_req == cmd.request_id
            compute_checked = True
            return AnalysisComputationOutput(
                analysis=_make_terminal_analysis(comp_input)
            )

        res = await service.execute_delivery_lifecycle(
            command=cmd,
            caller_scope=scope,
            context_provider=context_provider,
            analysis_computer=analysis_computer,
        )
        assert provider_checked and compute_checked
        assert res.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert res.admission_disposition is AdmissionDisposition.ADMITTED
        assert res.registration_disposition is RegistrationDisposition.REGISTERED_NEW
        assert res.completion_disposition is CompletionDisposition.COMMITTED_NEW
        assert res.context_queries == 1
        assert res.computation_invocations == 1
        assert res.request.request_state is RequestState.COMPLETED
        assert res.request.lease is None
        assert res.target is not None
        assert res.target.current_lifecycle_state is TargetLifecycleState.COMPLETED
        assert res.target.current_generation == 1
        assert res.analysis is not None

        # Verify read-only module-level reconciliation matches committed result
        current = await reconcile_current_incident_rca(
            session_factory=rt_sf,
            tenant_id=TENANT_A,
            incident_id=INCIDENT_REV1,
            trusted_environment="evaluation",
        )
        assert current.state is CurrentResolutionState.AVAILABLE
        assert current.current_generation == 1
        assert current.current_analysis_id == res.analysis.analysis_id
        assert current.current_result == res.analysis

        # Zero Phase 4 table mutations
        assert await _hash_phase4_tables(admin_conn) == phase4_before
    finally:
        await admin_conn.close()


# ============================================================================
# S1-02: COMPLETED REPLAY (R1-F01, R1-F02, R1-F17)
# ============================================================================


async def test_s1_02_completed_replay_zero_queries_and_changed_defaults(
    s1_pg_env: dict[str, Any],
) -> None:
    """Exit Gates 2 & 3: Completed replay does 0 context queries and ignores newer defaults."""
    admin_conn = await asyncpg.connect(s1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = s1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        service = RCAPersistenceService(rt_sf, default_worker_id="worker-s1-02")

        src, scope = _make_source_and_scope(
            incident_id=INCIDENT_REV1, incident_revision=1
        )
        pins_v1 = _make_pins(
            policy_fp=_hex64("d"),
            algorithm_version="rca-baseline/1.0",
            source_bundle_sha=_hex64("e"),
        )
        peid = uuid4()
        cmd_v1 = build_delivery_admission_command(
            publication_event_id=peid,
            rca_input=RCAInput(source=src, execution=pins_v1),
        )
        ctx_v1 = _make_context(src, provider_name="victoriametrics")

        async def _provider_v1(_inp: RCAInput) -> RCAContextSnapshot:
            return ctx_v1

        async def _compute(ci: AnalysisComputationInput) -> RCAAnalysis:
            return _make_terminal_analysis(ci)

        initial = await service.execute_delivery_lifecycle(
            command=cmd_v1,
            caller_scope=scope,
            context_provider=_provider_v1,
            analysis_computer=_compute,
        )
        assert initial.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert initial.analysis is not None
        original_payload = await admin_conn.fetchval(
            "SELECT analysis_payload FROM rca_analysis_results WHERE analysis_id = $1",
            initial.analysis.analysis_id,
        )

        # R1-F01 / R1-F02: Replay with new telemetry available -> 0 context queries, retained result
        async def _forbidden_provider(_inp: RCAInput) -> RCAContextSnapshot:
            raise AssertionError(
                "Context provider must NOT be called on completed replay"
            )

        async def _forbidden_computer(_ci: AnalysisComputationInput) -> RCAAnalysis:
            raise AssertionError("Computation must NOT run on completed replay")

        replay_same = await service.execute_delivery_lifecycle(
            command=cmd_v1,
            caller_scope=scope,
            context_provider=_forbidden_provider,
            analysis_computer=_forbidden_computer,
        )
        assert replay_same.outcome is LifecycleOutcome.RETURNED_RETAINED_RESULT
        assert replay_same.analysis == initial.analysis
        assert replay_same.context_queries == 0
        assert replay_same.computation_invocations == 0

        # R1-F17: Replay under changed current worker defaults -> returns original Gen 1 result
        pins_v2_defaults = _make_pins(
            policy_version="rca-policy/2.0",
            policy_fp=_hex64("f"),
            algorithm_version="rca-baseline/2.0",
            source_bundle_sha=_hex64("9"),
            code_revision=_hex40("8"),
        )
        cmd_new_defaults = build_delivery_admission_command(
            publication_event_id=peid,
            rca_input=RCAInput(source=src, execution=pins_v2_defaults),
        )
        replay_defaults = await service.execute_delivery_lifecycle(
            command=cmd_new_defaults,
            caller_scope=scope,
            context_provider=_forbidden_provider,
            analysis_computer=_forbidden_computer,
        )
        assert replay_defaults.outcome is LifecycleOutcome.RETURNED_RETAINED_RESULT
        assert replay_defaults.analysis == initial.analysis
        assert replay_defaults.context_queries == 0
        assert replay_defaults.computation_invocations == 0

        # resume_request_lifecycle on terminal request also returns retained result on new defaults
        resumed_terminal = await service.resume_request_lifecycle(
            request_id=cmd_v1.request_id,
            caller_scope=scope,
            worker_execution=pins_v2_defaults,
            context_provider=_forbidden_provider,
            analysis_computer=_forbidden_computer,
        )
        assert resumed_terminal.outcome is LifecycleOutcome.RETURNED_RETAINED_RESULT
        assert resumed_terminal.analysis == initial.analysis
        assert resumed_terminal.context_queries == 0
        assert resumed_terminal.computation_invocations == 0

        counts = await _count_rca_tables(admin_conn)
        assert counts["rca_context_snapshots"] == 1
        assert counts["rca_analyses"] == 1
        assert counts["rca_analysis_results"] == 1
        after_payload = await admin_conn.fetchval(
            "SELECT analysis_payload FROM rca_analysis_results WHERE analysis_id = $1",
            initial.analysis.analysis_id,
        )
        assert after_payload == original_payload
    finally:
        await admin_conn.close()


# ============================================================================
# S1-03: CRASH RECOVERY (R1-F03, R1-F04), PIN MISMATCH (R1-F12) & CONFLICTS (R1-F11)
# ============================================================================


async def test_s1_03_crash_recovery_pre_and_post_context_and_pin_mismatch(
    s1_pg_env: dict[str, Any],
) -> None:
    """Exit Gates 1, 2, 4: R1-F03, R1-F04, R1-F11, R1-F12, and N59-02."""
    admin_conn = await asyncpg.connect(s1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = s1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        service = RCAPersistenceService(rt_sf, default_worker_id="worker-s1-03")

        # --- Part A: R1-F03 crash BEFORE context commit ---
        src1, scope1 = _make_source_and_scope(
            incident_id=INCIDENT_REV1, incident_revision=1
        )
        pins1 = _make_pins()
        peid1 = uuid4()
        cmd1 = build_delivery_admission_command(
            publication_event_id=peid1,
            rca_input=RCAInput(source=src1, execution=pins1),
        )
        ctx_retry = _make_context(src1, provider_name="opensearch")

        async def _failing_ctx(_inp: RCAInput) -> RCAContextSnapshot:
            raise RCALifecycleExecutionError(
                "Context provider transient failure before commit",
                stage="CONTEXT",
                code=FailureCode.CONTEXT_FAILURE,
                recoverable=True,
            )

        async def _compute(ci: AnalysisComputationInput) -> RCAAnalysis:
            return _make_terminal_analysis(ci)

        fail_pre_ctx = await service.execute_delivery_lifecycle(
            command=cmd1,
            caller_scope=scope1,
            context_provider=_failing_ctx,
            analysis_computer=_compute,
        )
        assert fail_pre_ctx.outcome is LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED
        assert fail_pre_ctx.recorded_attempt is not None
        assert fail_pre_ctx.recorded_attempt.analysis_id is None
        assert (
            fail_pre_ctx.recorded_attempt.identity_unavailable_reason
            == "CONTEXT_NOT_BOUND"
        )
        counts_pre = await _count_rca_tables(admin_conn)
        assert counts_pre["rca_context_snapshots"] == 0
        assert counts_pre["rca_analyses"] == 0

        # Retry binds first authoritative context once and completes Gen 1
        async def _ok_ctx(_inp: RCAInput) -> RCAContextSnapshot:
            return ctx_retry

        ok_r1_f03 = await service.execute_delivery_lifecycle(
            command=cmd1,
            caller_scope=scope1,
            context_provider=_ok_ctx,
            analysis_computer=_compute,
        )
        assert ok_r1_f03.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert ok_r1_f03.context_queries == 1
        assert ok_r1_f03.registration is not None
        assert ok_r1_f03.registration.generation == 1
        assert ok_r1_f03.bound_context is not None
        assert (
            ok_r1_f03.bound_context.context_fingerprint == ctx_retry.context_fingerprint
        )

        # R1-F11 & N59-02: Altered wire source OR second distinct delivery event for same rev
        alt_src, alt_scope = _make_source_and_scope(
            incident_id=INCIDENT_REV1,
            incident_revision=1,
            handoff_fp=_hex64("7"),
        )
        cmd_altered_wire = build_delivery_admission_command(
            publication_event_id=peid1,
            rca_input=RCAInput(source=alt_src, execution=pins1),
        )
        with pytest.raises(RCARequestIdentityConflictError):
            await service.execute_delivery_lifecycle(
                command=cmd_altered_wire,
                caller_scope=alt_scope,
                context_provider=_ok_ctx,
                analysis_computer=_compute,
            )

        cmd_second_event = build_delivery_admission_command(
            publication_event_id=uuid4(),
            rca_input=RCAInput(source=src1, execution=pins1),
        )
        with pytest.raises(RCARequestIdentityConflictError):
            await service.execute_delivery_lifecycle(
                command=cmd_second_event,
                caller_scope=scope1,
                context_provider=_ok_ctx,
                analysis_computer=_compute,
            )

        # --- Part B: R1-F04 (restart AFTER context commit) & R1-F12 (pin mismatch) ---
        src2, scope2 = _make_source_and_scope(
            incident_id=INCIDENT_REV2, incident_revision=1
        )
        peid2 = uuid4()
        cmd2 = build_delivery_admission_command(
            publication_event_id=peid2,
            rca_input=RCAInput(source=src2, execution=pins1),
        )
        ctx2 = _make_context(src2, provider_name="victoriametrics")

        # Admit -> claim -> bind context -> release claim before registration
        adm2 = await service.admit_delivery_request(command=cmd2, caller_scope=scope2)
        cl2 = await service.claim_rca_request(
            command=ClaimRequestCommand(
                tenant_id=TENANT_A,
                request_id=adm2.request.request_id,
                worker_id="worker-crash",
                lease_seconds=30,
                worker_execution=pins1,
            ),
            caller_scope=scope2,
        )
        assert cl2.lease is not None
        bind2 = await service.bind_request_context(
            command=BindContextCommand(
                tenant_id=TENANT_A,
                request_id=adm2.request.request_id,
                claim_token=cl2.lease.claim_token,
                context=ctx2,
            ),
            caller_scope=scope2,
        )
        assert bind2.request.request_state is RequestState.CONTEXT_BOUND
        # Simulate recoverable crash before registration (releases claim)
        _, derived_aid2 = derive_analysis_identity_from_bound(
            rca_input=bind2.request.rca_input,
            context_fingerprint=ctx2.context_fingerprint,
        )
        from app.rca.models import RCARunAttempt
        from app.rca.persistence_contracts import RecordRecoverableAttemptFailureCommand

        await service.record_recoverable_attempt_failure(
            command=RecordRecoverableAttemptFailureCommand(
                tenant_id=TENANT_A,
                request_id=adm2.request.request_id,
                claim_token=cl2.lease.claim_token,
                attempt_number=1,
                worker_id="worker-crash",
                attempt=RCARunAttempt(
                    attempt_id=uuid4(),
                    request_id=adm2.request.request_id,
                    analysis_id=derived_aid2,
                    identity_unavailable_reason=None,
                    started_at=cl2.lease.claimed_at,
                    finished_at=cl2.lease.claimed_at + timedelta(seconds=1),
                    duration_seconds=1.0,
                    failures=(
                        RCAFailure(
                            stage="PERSISTENCE",
                            code=FailureCode.PERSISTENCE_FAILURE,
                            recoverable=True,
                        ),
                    ),
                ),
            ),
            caller_scope=scope2,
        )

        # R1-F12: Unfinished context-bound request replayed/resumed with incompatible worker pins
        pins_incompatible = _make_pins(source_bundle_sha=_hex64("f"))
        cmd2_wrong_pins = build_delivery_admission_command(
            publication_event_id=peid2,
            rca_input=RCAInput(source=src2, execution=pins_incompatible),
        )

        async def _forbidden_provider(_inp: RCAInput) -> RCAContextSnapshot:
            raise AssertionError("Context provider must NOT be called once bound")

        with pytest.raises(RCAExecutionPinMismatchError) as exc_pin1:
            await service.execute_delivery_lifecycle(
                command=cmd2_wrong_pins,
                caller_scope=scope2,
                context_provider=_forbidden_provider,
                analysis_computer=_compute,
            )
        assert exc_pin1.value.code is FailureCode.EXECUTION_PIN_MISMATCH
        assert exc_pin1.value.recoverable is True

        with pytest.raises(RCAExecutionPinMismatchError) as exc_pin2:
            await service.resume_request_lifecycle(
                request_id=adm2.request.request_id,
                caller_scope=scope2,
                worker_execution=pins_incompatible,
                context_provider=_forbidden_provider,
                analysis_computer=_compute,
            )
        assert exc_pin2.value.code is FailureCode.EXECUTION_PIN_MISMATCH
        assert exc_pin2.value.recoverable is True

        # Verify 0 registrations created for INCIDENT_REV2 and bound context untouched
        reg_count_inc2 = await admin_conn.fetchval(
            "SELECT count(*) FROM rca_analyses WHERE incident_id = $1",
            INCIDENT_REV2,
        )
        assert int(reg_count_inc2) == 0

        # R1-F04: Matching pinned worker resumes with context_provider=None -> 0 context queries!
        ok_r1_f04 = await service.execute_delivery_lifecycle(
            command=cmd2,
            caller_scope=scope2,
            context_provider=None,
            analysis_computer=_compute,
        )
        assert ok_r1_f04.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert ok_r1_f04.context_queries == 0
        assert ok_r1_f04.computation_invocations == 1
        assert ok_r1_f04.registration is not None
        assert ok_r1_f04.registration.analysis_id == derived_aid2
        assert ok_r1_f04.registration.generation == 1
    finally:
        await admin_conn.close()


# ============================================================================
# S1-04: AUTHORIZED REANALYSIS (R1-F05, R1-F06a/b/c, R1-F07, R1-F14, R1-F16)
# ============================================================================


async def test_s1_04_authorized_reanalysis_refresh_reuse_dedup_and_auth_gate(
    s1_pg_env: dict[str, Any],
) -> None:
    """R1-F05, R1-F06a/b/c, R1-F07, R1-F11, R1-F14, R1-F16, N59-03."""
    admin_conn = await asyncpg.connect(s1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = s1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        service = RCAPersistenceService(rt_sf, default_worker_id="worker-s1-04")
        src, scope = _make_source_and_scope(
            incident_id=INCIDENT_REV1, incident_revision=1
        )
        pins1 = _make_pins()
        ctx1 = _make_context(src, provider_name="victoriametrics")
        ctx2 = _make_context(src, provider_name="opensearch")
        assert ctx1.context_fingerprint != ctx2.context_fingerprint

        async def _compute(ci: AnalysisComputationInput) -> RCAAnalysis:
            return _make_terminal_analysis(ci)

        # Seed Gen 1 DELIVERY
        d_cmd = build_delivery_admission_command(
            publication_event_id=uuid4(),
            rca_input=RCAInput(source=src, execution=pins1),
        )
        gen1 = await service.execute_delivery_lifecycle(
            command=d_cmd,
            caller_scope=scope,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx1),
            analysis_computer=_compute,
        )
        assert gen1.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert gen1.analysis is not None
        assert gen1.analysis.generation == 1

        # R1-F14: Unauthorized REANALYSE -> rejected pre-SQL, 0 context queries, 0 DB rows
        auth_ok = _make_auth()
        r_unauth_cmd = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REFRESH,
            authorization=auth_ok,
            rca_input=RCAInput(source=src, execution=pins1),
        )
        counts_before_unauth = await _count_rca_tables(admin_conn)
        with pytest.raises(RCAReanalysisUnauthorizedError):
            await service.execute_reanalysis_lifecycle(
                command=r_unauth_cmd,
                caller_scope=scope,
                authorization_verifier=lambda _a: False,
                context_provider=lambda _i: asyncio.sleep(0, result=ctx2),
                analysis_computer=_compute,
            )
        assert await _count_rca_tables(admin_conn) == counts_before_unauth

        # N59-03: REUSE_BOUND referencing nonexistent context snapshot
        r_missing_ctx = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REUSE_BOUND,
            reused_context_fingerprint=_hex64("9"),
            authorization=auth_ok,
            rca_input=RCAInput(source=src, execution=pins1),
        )
        with pytest.raises(RCAPersistenceInputError) as exc_miss:
            await service.execute_reanalysis_lifecycle(
                command=r_missing_ctx,
                caller_scope=scope,
                authorization_verifier=lambda _a: True,
                context_provider=None,
                analysis_computer=_compute,
            )
        assert exc_miss.value.reason == "MISSING_REUSE_CONTEXT"

        # R1-F07: REUSE_BOUND with identical 10 fields -> LINKED_EXISTING_RESULT, 0 queries, 0 attempts
        attempts_before_f07 = (await _count_rca_tables(admin_conn))["rca_run_attempts"]
        r_f07 = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REUSE_BOUND,
            reused_context_fingerprint=ctx1.context_fingerprint,
            authorization=auth_ok,
            rca_input=RCAInput(source=src, execution=pins1),
        )
        res_f07 = await service.execute_reanalysis_lifecycle(
            command=r_f07,
            caller_scope=scope,
            authorization_verifier=lambda _a: True,
            context_provider=None,
            analysis_computer=_compute,
        )
        assert res_f07.outcome is LifecycleOutcome.LINKED_EXISTING_RESULT
        assert (
            res_f07.registration_disposition
            is RegistrationDisposition.LINKED_EXISTING_TERMINAL
        )
        assert res_f07.context_queries == 0
        assert res_f07.computation_invocations == 0
        assert res_f07.analysis == gen1.analysis
        assert res_f07.target is not None and res_f07.target.current_generation == 1
        assert (await _count_rca_tables(admin_conn))[
            "rca_run_attempts"
        ] == attempts_before_f07
        assert (await _count_rca_tables(admin_conn))["rca_analyses"] == 1

        # R1-F16: REFRESH fetching byte-identical ctx1 -> 1 context query, 0 new registrations, 0 attempts
        r_f16 = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REFRESH,
            authorization=auth_ok,
            rca_input=RCAInput(source=src, execution=pins1),
        )
        res_f16 = await service.execute_reanalysis_lifecycle(
            command=r_f16,
            caller_scope=scope,
            authorization_verifier=lambda _a: True,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx1),
            analysis_computer=_compute,
        )
        assert res_f16.outcome is LifecycleOutcome.LINKED_EXISTING_RESULT
        assert res_f16.context_queries == 1
        assert res_f16.computation_invocations == 0
        assert res_f16.analysis == gen1.analysis
        assert (await _count_rca_tables(admin_conn))[
            "rca_run_attempts"
        ] == attempts_before_f07
        assert (await _count_rca_tables(admin_conn))["rca_analyses"] == 1

        # R1-F05: REFRESH fetching new ctx2 -> Gen 2, supersedes Gen 1 (AUTHORIZED_REANALYSIS)
        token_f05 = uuid4()
        r_f05 = build_reanalysis_admission_command(
            request_token=token_f05,
            context_mode=ContextMode.REFRESH,
            authorization=auth_ok,
            rca_input=RCAInput(source=src, execution=pins1),
        )
        res_f05 = await service.execute_reanalysis_lifecycle(
            command=r_f05,
            caller_scope=scope,
            authorization_verifier=lambda _a: True,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx2),
            analysis_computer=_compute,
        )
        assert res_f05.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert res_f05.context_queries == 1
        assert res_f05.computation_invocations == 1
        assert res_f05.analysis is not None and res_f05.analysis.generation == 2
        assert res_f05.target is not None and res_f05.target.current_generation == 2
        assert res_f05.supersession is not None
        assert res_f05.supersession.superseded_analysis_id == gen1.analysis.analysis_id
        assert (
            res_f05.supersession.superseded_by_analysis_id
            == res_f05.analysis.analysis_id
        )
        assert (
            res_f05.supersession.supersession_reason
            is SupersessionReason.AUTHORIZED_REANALYSIS
        )

        # Terminal replay of exact REANALYSE token_f05 returns retained Gen 2 result (0 queries)
        replay_f05 = await service.execute_reanalysis_lifecycle(
            command=r_f05,
            caller_scope=scope,
            authorization_verifier=lambda _a: True,
            context_provider=None,
            analysis_computer=_compute,
        )
        assert replay_f05.outcome is LifecycleOutcome.RETURNED_RETAINED_RESULT
        assert replay_f05.analysis == res_f05.analysis
        assert replay_f05.context_queries == 0
        assert replay_f05.computation_invocations == 0

        # R1-F11: Reusing token_f05 with altered policy_fingerprint -> REQUEST_IDENTITY_CONFLICT
        r_f11 = build_reanalysis_admission_command(
            request_token=token_f05,
            context_mode=ContextMode.REFRESH,
            authorization=auth_ok,
            rca_input=RCAInput(source=src, execution=_make_pins(policy_fp=_hex64("8"))),
        )
        with pytest.raises(RCARequestIdentityConflictError):
            await service.execute_reanalysis_lifecycle(
                command=r_f11,
                caller_scope=scope,
                authorization_verifier=lambda _a: True,
                context_provider=None,
                analysis_computer=_compute,
            )

        # R1-F06a / R1-F06b / R1-F06c: REUSE_BOUND varying policy / algorithm / source bundle
        prev_aid = res_f05.analysis.analysis_id
        for expected_gen, pin_kwargs in (
            (3, {"policy_fp": _hex64("7")}),
            (4, {"algorithm_version": "rca-baseline/2.0"}),
            (5, {"source_bundle_sha": _hex64("6")}),
        ):
            r_cmd = build_reanalysis_admission_command(
                request_token=uuid4(),
                context_mode=ContextMode.REUSE_BOUND,
                reused_context_fingerprint=ctx1.context_fingerprint,
                authorization=auth_ok,
                rca_input=RCAInput(source=src, execution=_make_pins(**pin_kwargs)),
            )
            r_out = await service.execute_reanalysis_lifecycle(
                command=r_cmd,
                caller_scope=scope,
                authorization_verifier=lambda _a: True,
                context_provider=None,
                analysis_computer=_compute,
            )
            assert r_out.outcome is LifecycleOutcome.COMMITTED_RESULT
            assert r_out.context_queries == 0
            assert r_out.computation_invocations == 1
            assert r_out.analysis is not None
            assert r_out.analysis.generation == expected_gen
            assert r_out.target is not None
            assert r_out.target.current_generation == expected_gen
            assert r_out.supersession is not None
            assert r_out.supersession.superseded_analysis_id == prev_aid
            assert (
                r_out.supersession.superseded_by_analysis_id
                == r_out.analysis.analysis_id
            )
            prev_aid = r_out.analysis.analysis_id
    finally:
        await admin_conn.close()


# ============================================================================
# S1-05: MULTI-STEP RECOVERABLE FAILURES (R1-F09, R1-F18, P59-08, P59-17)
# ============================================================================


async def test_s1_05_recoverable_failures_preserve_context_identity_and_generation(
    s1_pg_env: dict[str, Any],
) -> None:
    """Exit Gate 5: Pre-context, post-context/pre-reg (P59-17), and post-reg (R1-F18) recovery."""
    admin_conn = await asyncpg.connect(s1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = s1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        src, scope = _make_source_and_scope(
            incident_id=INCIDENT_REV1, incident_revision=1
        )
        pins = _make_pins()
        rca_input = RCAInput(source=src, execution=pins)
        cmd = build_delivery_admission_command(
            publication_event_id=uuid4(), rca_input=rca_input
        )
        ctx = _make_context(src, provider_name="victoriametrics")
        _, expected_aid = derive_analysis_identity_from_bound(
            rca_input=rca_input, context_fingerprint=ctx.context_fingerprint
        )

        # Wrapper repo that injects a single transient T07 failure to prove R1-F09 + P59-17
        fail_next_registration = {"armed": False}

        class _FaultInjectingRepo(SqlAlchemyRCARepository):
            async def register_or_link_analysis(self, **kwargs: Any) -> Any:
                if fail_next_registration["armed"]:
                    fail_next_registration["armed"] = False
                    # Execute real registration first, then raise to force rollback (R1-F09)
                    await super().register_or_link_analysis(**kwargs)
                    raise RCAPersistenceStoreError("Injected transient T07 rollback")
                return await super().register_or_link_analysis(**kwargs)

        service = RCAPersistenceService(
            rt_sf,
            default_worker_id="worker-s1-05",
            repository_factory=_FaultInjectingRepo,
        )
        provider_calls = 0

        async def _provider_ok(_inp: RCAInput) -> RCAContextSnapshot:
            nonlocal provider_calls
            provider_calls += 1
            return ctx

        async def _provider_fail(_inp: RCAInput) -> RCAContextSnapshot:
            nonlocal provider_calls
            provider_calls += 1
            raise RCALifecycleExecutionError(
                "Temporary provider outage",
                stage="CONTEXT",
                code=FailureCode.CONTEXT_FAILURE,
                recoverable=True,
            )

        async def _compute_fail(_ci: AnalysisComputationInput) -> RCAAnalysis:
            raise RCALifecycleExecutionError(
                "Temporary scoring worker interruption",
                stage="SCORING",
                code=FailureCode.SCORING_FAILURE,
                recoverable=True,
            )

        async def _compute_ok(ci: AnalysisComputationInput) -> RCAAnalysis:
            return _make_terminal_analysis(ci)

        # Attempt 1: Pre-context recoverable failure
        a1 = await service.execute_delivery_lifecycle(
            command=cmd,
            caller_scope=scope,
            context_provider=_provider_fail,
            analysis_computer=_compute_ok,
        )
        assert a1.outcome is LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED
        assert a1.recorded_attempt is not None
        assert a1.recorded_attempt.attempt_number == 1
        assert a1.recorded_attempt.analysis_id is None
        assert a1.recorded_attempt.identity_unavailable_reason == "CONTEXT_NOT_BOUND"
        assert a1.request.request_state is RequestState.ADMITTED

        # Attempt 2: Context commits, T07 rolls back (R1-F09) -> P59-17 attempt recorded
        fail_next_registration["armed"] = True
        a2 = await service.execute_delivery_lifecycle(
            command=cmd,
            caller_scope=scope,
            context_provider=_provider_ok,
            analysis_computer=_compute_ok,
        )
        assert a2.outcome is LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED
        assert a2.recorded_attempt is not None
        assert a2.recorded_attempt.attempt_number == 2
        assert a2.recorded_attempt.analysis_id == expected_aid
        assert a2.recorded_attempt.identity_unavailable_reason is None
        assert a2.recorded_attempt.failure_stage == "PERSISTENCE"
        assert a2.request.request_state is RequestState.CONTEXT_BOUND
        assert a2.request.bound_context_fingerprint == ctx.context_fingerprint
        # T07 rollback left 0 rca_analyses and 0 rca_incident_targets committed
        counts_after_a2 = await _count_rca_tables(admin_conn)
        assert counts_after_a2["rca_context_snapshots"] == 1
        assert counts_after_a2["rca_analyses"] == 0
        assert counts_after_a2["rca_analysis_results"] == 0

        # Attempt 3: 0 context queries, registers Gen 1, then computation fails recoverably (R1-F18)
        provider_calls_before_a3 = provider_calls
        a3 = await service.execute_delivery_lifecycle(
            command=cmd,
            caller_scope=scope,
            context_provider=_provider_ok,
            analysis_computer=_compute_fail,
        )
        assert a3.outcome is LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED
        assert provider_calls == provider_calls_before_a3
        assert a3.context_queries == 0
        assert a3.registration is not None
        assert a3.registration.analysis_id == expected_aid
        assert a3.registration.generation == 1
        assert a3.recorded_attempt is not None
        assert a3.recorded_attempt.attempt_number == 3
        assert a3.recorded_attempt.analysis_id == expected_aid
        assert a3.recorded_attempt.failure_stage == "SCORING"
        assert a3.request.request_state is RequestState.ANALYSIS_LINKED
        assert a3.request.analysis_id == expected_aid
        assert (await _count_rca_tables(admin_conn))["rca_analysis_results"] == 0

        # Attempt 4: 0 context queries, 0 new registrations, same identity & Gen 1 -> commits!
        a4 = await service.execute_delivery_lifecycle(
            command=cmd,
            caller_scope=scope,
            context_provider=None,
            analysis_computer=_compute_ok,
        )
        assert a4.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert a4.context_queries == 0
        assert a4.computation_invocations == 1
        assert a4.registration is not None
        assert a4.registration.analysis_id == expected_aid
        assert a4.registration.generation == 1
        assert a4.analysis is not None
        assert a4.analysis.analysis_id == expected_aid
        assert a4.analysis.generation == 1

        counts_final = await _count_rca_tables(admin_conn)
        assert counts_final["rca_context_snapshots"] == 1
        assert counts_final["rca_analyses"] == 1
        assert counts_final["rca_analysis_results"] == 1
        assert counts_final["rca_run_attempts"] == 4

        attempts = await service.list_run_attempts(
            tenant_id=TENANT_A, request_id=cmd.request_id
        )
        assert [a.attempt_number for a in attempts] == [1, 2, 3, 4]
        assert [a.outcome for a in attempts] == [
            AttemptOutcome.RECOVERABLE_FAILURE,
            AttemptOutcome.RECOVERABLE_FAILURE,
            AttemptOutcome.RECOVERABLE_FAILURE,
            AttemptOutcome.TERMINAL_COMMITTED,
        ]
    finally:
        await admin_conn.close()


# ============================================================================
# S1-06: SUPERSESSION, TARGET SELECTION, NON-REGRESSION & TERMINAL FAILED
# ============================================================================


async def test_s1_06_supersession_target_selection_non_regression_and_terminal_failed(
    s1_pg_env: dict[str, Any],
) -> None:
    """Exit Gate 6: R1-F10, R1-F13, R1-F15, P59-09, P59-10, P59-15, N59-14."""
    admin_conn = await asyncpg.connect(s1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = s1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        service = RCAPersistenceService(rt_sf, default_worker_id="worker-s1-06")

        # --- Subcase A & B: R1-F15 (pending Gen 2) & P59-15 (TERMINAL_FAILED Gen 2) ---
        src1, scope1 = _make_source_and_scope(
            incident_id=INCIDENT_REV1, incident_revision=1
        )
        pins1 = _make_pins()
        ctx1 = _make_context(src1, provider_name="victoriametrics")

        async def _compute_ok(ci: AnalysisComputationInput) -> RCAAnalysis:
            return _make_terminal_analysis(ci)

        d1_cmd = build_delivery_admission_command(
            publication_event_id=uuid4(),
            rca_input=RCAInput(source=src1, execution=pins1),
        )
        gen1 = await service.execute_delivery_lifecycle(
            command=d1_cmd,
            caller_scope=scope1,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx1),
            analysis_computer=_compute_ok,
        )
        assert gen1.analysis is not None and gen1.analysis.generation == 1

        # Authorized reanalysis Gen 2 fails recoverably after registration -> PENDING_RESULT
        r2_cmd = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REUSE_BOUND,
            reused_context_fingerprint=ctx1.context_fingerprint,
            authorization=_make_auth(),
            rca_input=RCAInput(
                source=src1, execution=_make_pins(policy_fp=_hex64("7"))
            ),
        )

        async def _compute_rec_fail(_ci: AnalysisComputationInput) -> RCAAnalysis:
            raise RCALifecycleExecutionError(
                "Pending Gen 2 scoring retry",
                stage="SCORING",
                code=FailureCode.SCORING_FAILURE,
                recoverable=True,
            )

        gen2_pending = await service.execute_reanalysis_lifecycle(
            command=r2_cmd,
            caller_scope=scope1,
            authorization_verifier=lambda _a: True,
            context_provider=None,
            analysis_computer=_compute_rec_fail,
        )
        assert gen2_pending.outcome is LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED
        assert gen2_pending.registration is not None
        assert gen2_pending.registration.generation == 2

        # R1-F15: Current target is PENDING_ANALYSIS at Gen 2 (never falls back to Gen 1!)
        cur_pending = await service.reconcile_current_incident_rca(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_REV1,
            trusted_environment="evaluation",
        )
        assert cur_pending.state is CurrentResolutionState.PENDING_ANALYSIS
        assert cur_pending.current_generation == 2
        assert cur_pending.current_analysis_id == gen2_pending.registration.analysis_id
        assert cur_pending.current_result is None

        # Replaying old Gen 1 DELIVERY returns old result as history ONLY without regressing target
        old_replay = await service.execute_delivery_lifecycle(
            command=d1_cmd,
            caller_scope=scope1,
            context_provider=None,
            analysis_computer=_compute_ok,
        )
        assert old_replay.outcome is LifecycleOutcome.RETURNED_RETAINED_RESULT
        assert old_replay.analysis == gen1.analysis
        cur_still_pending = await service.reconcile_current_incident_rca(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_REV1,
            trusted_environment="evaluation",
        )
        assert cur_still_pending.state is CurrentResolutionState.PENDING_ANALYSIS
        assert cur_still_pending.current_generation == 2
        assert cur_still_pending.current_result is None

        # Historical view for Gen 1 shows immutable result + separate supersession edge
        hist1 = await service.load_historical_analysis(
            tenant_id=TENANT_A,
            analysis_id=gen1.analysis.analysis_id,
            expected_incident_id=INCIDENT_REV1,
        )
        assert hist1 is not None
        assert hist1.is_current is False
        assert hist1.result is not None and hist1.result.analysis == gen1.analysis
        assert hist1.supersession is not None
        assert (
            hist1.supersession.superseded_by_analysis_id
            == gen2_pending.registration.analysis_id
        )

        # P59-15: Gen 2 settles to terminal FAILED -> current returns TERMINAL_FAILED (no fallback!)
        async def _compute_terminal_failed(
            ci: AnalysisComputationInput,
        ) -> RCAAnalysis:
            return _make_terminal_analysis(
                ci,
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

        gen2_failed = await service.execute_reanalysis_lifecycle(
            command=r2_cmd,
            caller_scope=scope1,
            authorization_verifier=lambda _a: True,
            context_provider=None,
            analysis_computer=_compute_terminal_failed,
        )
        assert gen2_failed.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert gen2_failed.analysis is not None
        assert gen2_failed.analysis.status is AnalysisStatus.FAILED
        assert gen2_failed.request.request_state is RequestState.TERMINAL_FAILED

        cur_failed = await service.reconcile_current_incident_rca(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_REV1,
            trusted_environment="evaluation",
        )
        assert cur_failed.state is CurrentResolutionState.TERMINAL_FAILED
        assert cur_failed.current_generation == 2
        assert cur_failed.current_result == gen2_failed.analysis

        # --- Subcase C: R1-F10 Authoritative Phase 4 Rev 2 pending while late Rev 1 completes ---
        src_r1, scope_r1 = _make_source_and_scope(
            incident_id=INCIDENT_REV2, incident_revision=1
        )
        ctx_r1 = _make_context(src_r1)
        d_r1 = build_delivery_admission_command(
            publication_event_id=uuid4(),
            rca_input=RCAInput(source=src_r1, execution=pins1),
        )
        late_r1 = await service.execute_delivery_lifecycle(
            command=d_r1,
            caller_scope=scope_r1,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx_r1),
            analysis_computer=_compute_ok,
        )
        assert late_r1.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert late_r1.analysis is not None

        # Authoritative incident is at revision 2 -> MUST report PENDING_ANALYSIS, NOT rev 1!
        cur_inc2 = await service.reconcile_current_incident_rca(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_REV2,
            trusted_environment="evaluation",
        )
        assert cur_inc2.state is CurrentResolutionState.PENDING_ANALYSIS
        assert cur_inc2.authoritative_incident_revision == 2
        assert cur_inc2.current_result is None

        # Explicit historical read still accesses late rev 1 immutable result
        hist_r1 = await service.load_historical_analysis(
            tenant_id=TENANT_A,
            analysis_id=late_r1.analysis.analysis_id,
            expected_incident_id=INCIDENT_REV2,
        )
        assert hist_r1 is not None and hist_r1.is_current is False

        # Complete Rev 2 -> supersedes Rev 1 with NEWER_INCIDENT_REVISION and becomes current
        src_r2, scope_r2 = _make_source_and_scope(
            incident_id=INCIDENT_REV2, incident_revision=2
        )
        ctx_r2 = _make_context(src_r2)
        d_r2 = build_delivery_admission_command(
            publication_event_id=uuid4(),
            rca_input=RCAInput(source=src_r2, execution=pins1),
        )
        cur_r2_res = await service.execute_delivery_lifecycle(
            command=d_r2,
            caller_scope=scope_r2,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx_r2),
            analysis_computer=_compute_ok,
        )
        assert cur_r2_res.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert cur_r2_res.analysis is not None and cur_r2_res.analysis.generation == 2
        assert cur_r2_res.supersession is not None
        assert (
            cur_r2_res.supersession.supersession_reason
            is SupersessionReason.NEWER_INCIDENT_REVISION
        )
        reconciled_r2 = await service.reconcile_current_incident_rca(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_REV2,
            trusted_environment="evaluation",
        )
        assert reconciled_r2.state is CurrentResolutionState.AVAILABLE
        assert reconciled_r2.authoritative_incident_revision == 2
        assert reconciled_r2.current_generation == 2
        assert reconciled_r2.current_result == cur_r2_res.analysis

        # --- Subcase D: P59-10 / BLOCKING-02 Late lower-rev after newer rev COMPLETED ---
        src_l2, scope_l2 = _make_source_and_scope(
            incident_id=INCIDENT_REV2_LATE, incident_revision=2
        )
        ctx_l2 = _make_context(src_l2)
        d_l2 = build_delivery_admission_command(
            publication_event_id=uuid4(),
            rca_input=RCAInput(source=src_l2, execution=pins1),
        )
        newer_done = await service.execute_delivery_lifecycle(
            command=d_l2,
            caller_scope=scope_l2,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx_l2),
            analysis_computer=_compute_ok,
        )
        assert newer_done.analysis is not None and newer_done.analysis.generation == 1

        src_l1, scope_l1 = _make_source_and_scope(
            incident_id=INCIDENT_REV2_LATE, incident_revision=1
        )
        ctx_l1 = _make_context(src_l1)
        d_l1 = build_delivery_admission_command(
            publication_event_id=uuid4(),
            rca_input=RCAInput(source=src_l1, execution=pins1),
        )
        late_lower = await service.execute_delivery_lifecycle(
            command=d_l1,
            caller_scope=scope_l1,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx_l1),
            analysis_computer=_compute_ok,
        )
        assert late_lower.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert late_lower.analysis is not None and late_lower.analysis.generation == 2
        assert late_lower.supersession is not None
        assert (
            late_lower.supersession.superseded_analysis_id
            == late_lower.analysis.analysis_id
        )
        assert (
            late_lower.supersession.superseded_by_analysis_id
            == newer_done.analysis.analysis_id
        )
        assert late_lower.target is not None
        assert late_lower.target.current_incident_revision == 2
        assert late_lower.target.current_generation == 1
        assert late_lower.target.last_allocated_generation == 2
        assert (
            late_lower.target.current_lifecycle_state is TargetLifecycleState.COMPLETED
        )

        reconciled_late = await service.reconcile_current_incident_rca(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_REV2_LATE,
            trusted_environment="evaluation",
        )
        assert reconciled_late.state is CurrentResolutionState.AVAILABLE
        assert reconciled_late.current_analysis_id == newer_done.analysis.analysis_id
        assert reconciled_late.current_generation == 1

        # --- Subcase E: R1-F13 divergent immutable result conflict & N59-08 / N59-14 via service ---
        src_conf = src_l2
        # Create two requests linked to same pending analysis, commit first, then conflict on second
        r_a = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REUSE_BOUND,
            reused_context_fingerprint=ctx_l2.context_fingerprint,
            authorization=_make_auth(auth_ref="chg-r1-f13-a"),
            rca_input=RCAInput(
                source=src_conf, execution=_make_pins(policy_fp=_hex64("4"))
            ),
        )
        r_b = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REUSE_BOUND,
            reused_context_fingerprint=ctx_l2.context_fingerprint,
            authorization=_make_auth(auth_ref="chg-r1-f13-b"),
            rca_input=RCAInput(
                source=src_conf, execution=_make_pins(policy_fp=_hex64("4"))
            ),
        )
        adm_a = await service.admit_reanalysis_request(
            command=r_a, caller_scope=scope_l2, authorization_verifier=lambda _a: True
        )
        adm_b = await service.admit_reanalysis_request(
            command=r_b, caller_scope=scope_l2, authorization_verifier=lambda _a: True
        )
        cl_a = await service.claim_rca_request(
            command=ClaimRequestCommand(
                tenant_id=TENANT_A,
                request_id=adm_a.request.request_id,
                worker_id="w-a",
                lease_seconds=30,
                worker_execution=r_a.rca_input.execution,
            ),
            caller_scope=scope_l2,
        )
        cl_b = await service.claim_rca_request(
            command=ClaimRequestCommand(
                tenant_id=TENANT_A,
                request_id=adm_b.request.request_id,
                worker_id="w-b",
                lease_seconds=30,
                worker_execution=r_b.rca_input.execution,
            ),
            caller_scope=scope_l2,
        )
        assert cl_a.lease is not None and cl_b.lease is not None
        ident_c, aid_c = derive_analysis_identity_from_bound(
            rca_input=r_a.rca_input, context_fingerprint=ctx_l2.context_fingerprint
        )
        reg_a = await service.register_or_link_analysis(
            command=RegisterAnalysisCommand(
                tenant_id=TENANT_A,
                incident_id=INCIDENT_REV2_LATE,
                request_id=adm_a.request.request_id,
                claim_token=cl_a.lease.claim_token,
                expected_analysis_id=aid_c,
                expected_identity=ident_c,
                expected_execution=r_a.rca_input.execution,
            ),
            caller_scope=scope_l2,
        )
        reg_b = await service.register_or_link_analysis(
            command=RegisterAnalysisCommand(
                tenant_id=TENANT_A,
                incident_id=INCIDENT_REV2_LATE,
                request_id=adm_b.request.request_id,
                claim_token=cl_b.lease.claim_token,
                expected_analysis_id=aid_c,
                expected_identity=ident_c,
                expected_execution=r_b.rca_input.execution,
            ),
            caller_scope=scope_l2,
        )
        assert reg_b.disposition is RegistrationDisposition.LINKED_EXISTING_PENDING

        ctx_rec = await service.load_context_snapshot(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_REV2_LATE,
            incident_revision=2,
            context_fingerprint=ctx_l2.context_fingerprint,
        )
        assert ctx_rec is not None
        ci_a = AnalysisComputationInput(
            request=reg_a.request,
            analysis_registration=reg_a.analysis,
            bound_context=ctx_rec,
        )
        good_a = _make_terminal_analysis(
            ci_a,
            status=AnalysisStatus.INSUFFICIENT_CONTEXT,
            reason=DispositionReason.NO_CANDIDATES,
        )
        bad_b = _make_terminal_analysis(
            ci_a,
            status=AnalysisStatus.INSUFFICIENT_CONTEXT,
            reason=DispositionReason.MISSING_CONTEXT,
        )
        await service.commit_analysis_result(
            command=CommitAnalysisResultCommand(
                tenant_id=TENANT_A,
                incident_id=INCIDENT_REV2_LATE,
                request_id=adm_a.request.request_id,
                claim_token=cl_a.lease.claim_token,
                analysis=good_a,
            ),
            caller_scope=scope_l2,
        )
        with pytest.raises(RCAAnalysisIdentityConflictError):
            await service.commit_analysis_result(
                command=CommitAnalysisResultCommand(
                    tenant_id=TENANT_A,
                    incident_id=INCIDENT_REV2_LATE,
                    request_id=adm_b.request.request_id,
                    claim_token=cl_b.lease.claim_token,
                    analysis=bad_b,
                ),
                caller_scope=scope_l2,
            )

        # N59-08: Foreign-tenant & tampered-fingerprint context rejected via service (typed errors, 0 rows)
        r_n59_08_foreign = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REFRESH,
            authorization=_make_auth(auth_ref="chg-n59-08-foreign"),
            rca_input=RCAInput(
                source=src_conf, execution=_make_pins(policy_fp=_hex64("3"))
            ),
        )
        foreign_src = src_conf.model_copy(
            update={"tenant_id": UUID("22222222-2222-4222-8222-222222222222")}
        )
        foreign_ctx = _make_context(foreign_src)
        snap_count_before = (await _count_rca_tables(admin_conn))[
            "rca_context_snapshots"
        ]
        with pytest.raises(RCAPersistenceTenantError):
            await service.execute_reanalysis_lifecycle(
                command=r_n59_08_foreign,
                caller_scope=scope_l2,
                authorization_verifier=lambda _a: True,
                context_provider=lambda _i: asyncio.sleep(0, result=foreign_ctx),
                analysis_computer=_compute_ok,
            )
        r_n59_08_tampered = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REFRESH,
            authorization=_make_auth(auth_ref="chg-n59-08-tampered"),
            rca_input=RCAInput(
                source=src_conf, execution=_make_pins(policy_fp=_hex64("2"))
            ),
        )
        tampered_ctx = RCAContextSnapshot.model_construct(
            schema_version="rca-context/1.0",
            source=src_conf,
            evidence=(),
            providers=ctx_l2.providers,
            context_fingerprint=_hex64("9"),
        )
        with pytest.raises(RCAPersistenceInputError) as exc_tampered:
            await service.execute_reanalysis_lifecycle(
                command=r_n59_08_tampered,
                caller_scope=scope_l2,
                authorization_verifier=lambda _a: True,
                context_provider=lambda _i: asyncio.sleep(0, result=tampered_ctx),
                analysis_computer=_compute_ok,
            )
        assert exc_tampered.value.reason == "INVALID_CONTEXT_SNAPSHOT"
        assert (await _count_rca_tables(admin_conn))[
            "rca_context_snapshots"
        ] == snap_count_before

        # N59-14: SUPERSEDED status returned by analysis_computer rejected via service (typed error, 0 result rows)
        r_n59_14 = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REUSE_BOUND,
            reused_context_fingerprint=ctx_l2.context_fingerprint,
            authorization=_make_auth(auth_ref="chg-n59-14-sup"),
            rca_input=RCAInput(
                source=src_conf, execution=_make_pins(policy_fp=_hex64("1"))
            ),
        )
        res_count_before_sup = (await _count_rca_tables(admin_conn))[
            "rca_analysis_results"
        ]

        async def _compute_superseded(ci: AnalysisComputationInput) -> RCAAnalysis:
            return _make_terminal_analysis(
                ci,
                status=AnalysisStatus.SUPERSEDED,
                reason=DispositionReason.SUPERSEDED,
            )

        with pytest.raises(RCAPersistenceInputError) as exc_sup:
            await service.execute_reanalysis_lifecycle(
                command=r_n59_14,
                caller_scope=scope_l2,
                authorization_verifier=lambda _a: True,
                context_provider=None,
                analysis_computer=_compute_superseded,
            )
        assert exc_sup.value.reason == "INVALID_TERMINAL_ANALYSIS"
        assert (await _count_rca_tables(admin_conn))[
            "rca_analysis_results"
        ] == res_count_before_sup
    finally:
        await admin_conn.close()


# ============================================================================
# S1-07: CONCURRENT WORKERS, EXPIRED LEASE TAKEOVER & PHASE 4 HASH AUDIT
# ============================================================================


async def test_s1_07_concurrent_workers_expired_lease_takeover_and_phase4_audit(
    s1_pg_env: dict[str, Any],
) -> None:
    """Exit Gates 7 & 8: R1-F08, P59-03, P59-04, P59-06, N59-06/12."""
    admin_conn = await asyncpg.connect(s1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = s1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        phase4_before = await _hash_phase4_tables(admin_conn)

        service = RCAPersistenceService(rt_sf)
        src, scope = _make_source_and_scope(
            incident_id=INCIDENT_REV1, incident_revision=1
        )
        pins1 = _make_pins()
        ctx1 = _make_context(src, provider_name="victoriametrics")
        d_cmd = build_delivery_admission_command(
            publication_event_id=uuid4(),
            rca_input=RCAInput(source=src, execution=pins1),
        )

        # --- Part A: R1-F08 Two concurrent workers on the same DELIVERY ---
        provider_entered = asyncio.Event()
        release_provider = asyncio.Event()

        async def _slow_provider(_inp: RCAInput) -> RCAContextSnapshot:
            provider_entered.set()
            await release_provider.wait()
            return ctx1

        async def _compute(ci: AnalysisComputationInput) -> RCAAnalysis:
            return _make_terminal_analysis(ci)

        w1_task = asyncio.create_task(
            service.execute_delivery_lifecycle(
                command=d_cmd,
                caller_scope=scope,
                context_provider=_slow_provider,
                analysis_computer=_compute,
                worker_id="worker-race-1",
            )
        )
        await asyncio.wait_for(provider_entered.wait(), timeout=5.0)
        # Worker 2 runs while Worker 1 holds active lease (outside DB locks!)
        w2_res = await service.execute_delivery_lifecycle(
            command=d_cmd,
            caller_scope=scope,
            context_provider=lambda _i: asyncio.sleep(0, result=ctx1),
            analysis_computer=_compute,
            worker_id="worker-race-2",
        )
        assert w2_res.outcome is LifecycleOutcome.ALREADY_CLAIMED
        assert w2_res.context_queries == 0
        assert w2_res.computation_invocations == 0

        release_provider.set()
        w1_res = await w1_task
        assert w1_res.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert w1_res.context_queries == 1
        assert w1_res.analysis is not None and w1_res.analysis.generation == 1

        # --- Part B: P59-06 Two concurrent distinct authorized REANALYSE requests ---
        r_par_1 = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REUSE_BOUND,
            reused_context_fingerprint=ctx1.context_fingerprint,
            authorization=_make_auth(auth_ref="chg-par-1"),
            rca_input=RCAInput(source=src, execution=_make_pins(policy_fp=_hex64("5"))),
        )
        r_par_2 = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REUSE_BOUND,
            reused_context_fingerprint=ctx1.context_fingerprint,
            authorization=_make_auth(auth_ref="chg-par-2"),
            rca_input=RCAInput(source=src, execution=_make_pins(policy_fp=_hex64("6"))),
        )
        out_p1, out_p2 = await asyncio.gather(
            service.execute_reanalysis_lifecycle(
                command=r_par_1,
                caller_scope=scope,
                authorization_verifier=lambda _a: True,
                context_provider=None,
                analysis_computer=_compute,
                worker_id="worker-par-1",
            ),
            service.execute_reanalysis_lifecycle(
                command=r_par_2,
                caller_scope=scope,
                authorization_verifier=lambda _a: True,
                context_provider=None,
                analysis_computer=_compute,
                worker_id="worker-par-2",
            ),
        )
        assert out_p1.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert out_p2.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert out_p1.analysis is not None and out_p2.analysis is not None
        assert sorted([out_p1.analysis.generation, out_p2.analysis.generation]) == [
            2,
            3,
        ]
        target_after = await service.load_incident_target(
            tenant_id=TENANT_A, incident_id=INCIDENT_REV1
        )
        assert target_after is not None
        assert target_after.last_allocated_generation == 3
        assert target_after.current_generation == 3

        # --- Part C: P59-04 Server-clock lease takeover & stale owner fencing (N59-06) ---
        r_exp = build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REFRESH,
            authorization=_make_auth(auth_ref="chg-lease-exp"),
            rca_input=RCAInput(source=src, execution=_make_pins(policy_fp=_hex64("7"))),
        )
        adm_exp = await service.admit_reanalysis_request(
            command=r_exp, caller_scope=scope, authorization_verifier=lambda _a: True
        )
        stale_claim = await service.claim_rca_request(
            command=ClaimRequestCommand(
                tenant_id=TENANT_A,
                request_id=adm_exp.request.request_id,
                worker_id="worker-stale",
                lease_seconds=MIN_CLAIM_LEASE_SECONDS,
                worker_execution=r_exp.rca_input.execution,
            ),
            caller_scope=scope,
        )
        assert stale_claim.lease is not None
        # Wait for real PostgreSQL clock_timestamp() lease expiration (> 5s)
        await asyncio.sleep(MIN_CLAIM_LEASE_SECONDS + 0.5)

        # Worker 2 takes over expired lease while request is STILL UNFINISHED, then
        # stale Worker 1's claim_token MUST fail with exact RCAClaimLostError (N59-06)
        w2_in_provider = asyncio.Event()
        w2_release_provider = asyncio.Event()

        async def _w2_takeover_provider(_inp: RCAInput) -> RCAContextSnapshot:
            w2_in_provider.set()
            await w2_release_provider.wait()
            return ctx1

        takeover_task = asyncio.create_task(
            service.resume_request_lifecycle(
                request_id=adm_exp.request.request_id,
                caller_scope=scope,
                worker_execution=r_exp.rca_input.execution,
                context_provider=_w2_takeover_provider,
                analysis_computer=_compute,
                worker_id="worker-takeover",
            )
        )
        await asyncio.wait_for(w2_in_provider.wait(), timeout=5.0)

        # Request is still 'admitted' under Worker 2's live lease -> exact RCAClaimLostError!
        with pytest.raises(RCAClaimLostError):
            await service.bind_request_context(
                command=BindContextCommand(
                    tenant_id=TENANT_A,
                    request_id=adm_exp.request.request_id,
                    claim_token=stale_claim.lease.claim_token,
                    context=ctx1,
                ),
                caller_scope=scope,
            )

        w2_release_provider.set()
        takeover = await takeover_task
        assert takeover.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert takeover.request.attempt_count == 2
        assert takeover.analysis is not None and takeover.analysis.generation == 4

        # P59-03: Zero Phase 4 table mutations across the entire concurrent lifecycle
        assert await _hash_phase4_tables(admin_conn) == phase4_before
    finally:
        await admin_conn.close()


# ============================================================================
# S1-08: REAL TASK 5.8 COMPLETE ANALYSIS & FAIL-CLOSED EXPLANATION BUNDLE
# ============================================================================


async def test_s1_08_complete_analysis_with_task_5_8_explanation_bundle_and_fail_closed(
    s1_pg_env: dict[str, Any],
) -> None:
    """S1-NON-BLOCKING-02: Real COMPLETE + Task 5.8 ExplanationValidationBundle & fail-closed guard."""
    from decimal import Decimal
    import json
    from pathlib import Path

    from app.correlation.blast_radius import _canonical_bytes
    from app.rca.candidates import CandidateGenerationResult
    from app.rca.context import RCAContextAssemblyResult
    from app.rca.explanation import ExplanationResult, ExplanationSourcePins
    from app.rca.persistence_contracts import ExplanationValidationBundle
    from app.rca.ranking import RankingDecision
    from tests.test_rca_persistence_schema_integration import PLAN_ID

    oracles_path = (
        Path(__file__).resolve().parent / "fixtures" / "rca_explanation_oracles.json"
    )
    oracle_doc = json.loads(oracles_path.read_text(encoding="utf-8"))
    ref = oracle_doc["retained_runtime_references"][0]
    given = ref["given"]
    assembly = RCAContextAssemblyResult.model_validate_json(
        _canonical_bytes(given["assembly"], 8 * 1024 * 1024)
    )
    generation = CandidateGenerationResult.model_validate_json(
        _canonical_bytes(given["generation"], 8 * 1024 * 1024)
    )
    ranking = RankingDecision.model_validate_json(
        _canonical_bytes(given["ranking"], 8 * 1024 * 1024)
    )
    explanation_result = ExplanationResult.model_validate_json(
        _canonical_bytes(ref["expected"], 8 * 1024 * 1024)
    )
    expected_pins = ExplanationSourcePins(
        input=assembly.admitted.rca_input,
        admitted_context_fingerprint=assembly.admitted.admitted_context_fingerprint,
        context_fingerprint=assembly.context.context_fingerprint,
        generation_fingerprint=generation.generation_fingerprint,
        ranking_fingerprint=ranking.decision_fingerprint,
    )
    bundle = ExplanationValidationBundle(
        result=explanation_result,
        generation=generation,
        assembly=assembly,
        expected_pins=expected_pins,
    )

    rca_input = assembly.admitted.rca_input
    src = rca_input.source
    ctx = assembly.context
    assert ranking.status is AnalysisStatus.COMPLETE
    assert len(explanation_result.hypotheses) >= 1

    admin_conn = await asyncpg.connect(s1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = s1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)

        # Seed exact Phase 4 incident & publication intent anchor matching frozen Task 5.8 oracle
        t0 = _utc(0)
        async with admin_conn.transaction():
            await admin_conn.execute(
                "SELECT set_config('app.current_tenant_id', $1, true)",
                str(src.tenant_id),
            )
            await admin_conn.execute(
                """
                INSERT INTO tenants (id, name, slug, plan_id)
                VALUES ($1, 'Oracle Tenant', $2, $3)
                ON CONFLICT (id) DO NOTHING
                """,
                src.tenant_id,
                f"oracle-{src.tenant_id.hex[:8]}",
                PLAN_ID,
            )
            agg_bytes = json.dumps(
                {
                    "incident_id": str(src.incident_id),
                    "tenant_id": str(src.tenant_id),
                    "revision": src.incident_revision,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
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
                    'checkout-api', '["checkout-api"]'::jsonb, $7, $8
                )
                ON CONFLICT (tenant_id, incident_id) DO NOTHING
                """,
                src.tenant_id,
                src.incident_id,
                f"INC-{src.incident_id.hex.upper()}",
                src.environment,
                t0,
                Decimal(src.incident_revision),
                src.incident_revision_fingerprint,
                agg_bytes,
            )
            await admin_conn.execute(
                """
                INSERT INTO incident_publication_intents (
                    tenant_id, incident_id, revision, schema_version,
                    revision_fingerprint, intent_time, aggregate_payload
                ) VALUES ($1, $2, $3, '1.2', $4, $5, $6)
                ON CONFLICT (tenant_id, incident_id, revision) DO NOTHING
                """,
                src.tenant_id,
                src.incident_id,
                Decimal(src.incident_revision),
                src.incident_revision_fingerprint,
                t0,
                agg_bytes,
            )

        scope = CallerScopeBinding(
            trusted_tenant_id=src.tenant_id,
            trusted_environment=src.environment,
            expected_incident_id=src.incident_id,
            expected_incident_revision=src.incident_revision,
            expected_incident_revision_fingerprint=src.incident_revision_fingerprint,
            expected_handoff_fingerprint=src.handoff_fingerprint,
        )
        service = RCAPersistenceService(rt_sf, default_worker_id="worker-s1-08")

        def _build_complete_analysis(ci: AnalysisComputationInput) -> RCAAnalysis:
            cand_by_id = {c.candidate_id: c for c in generation.candidates}
            score_components = tuple(
                ledger.components for ledger in ranking.scoring_result.candidate_ledgers
            )
            expected_truncated = (
                bool(ranking.coverage.providers.truncated_ids)
                or ranking.coverage.candidates.truncated
                or rca_input.source.topology_truncated
            )
            placeholder = RCAAnalysis.model_construct(
                schema_version="rca-analysis/1.0",
                analysis_id=ci.analysis_registration.analysis_id,
                identity=ci.analysis_registration.identity,
                generation=ci.analysis_registration.generation,
                input=rca_input,
                context=ctx,
                candidates=tuple(cand_by_id.values()),
                scores=score_components,
                hypotheses=explanation_result.hypotheses,
                runner_up_candidate_id=ranking.runner_up.candidate_id,
                runner_up_score=ranking.runner_up.score,
                runner_up_reason=ranking.runner_up.reason,
                status=ranking.status,
                reason=ranking.reason,
                truncated=expected_truncated,
                failures=ranking.failures,
                result_fingerprint=_hex64("0"),
            )
            return RCAAnalysis(
                analysis_id=ci.analysis_registration.analysis_id,
                identity=ci.analysis_registration.identity,
                generation=ci.analysis_registration.generation,
                input=rca_input,
                context=ctx,
                candidates=tuple(cand_by_id.values()),
                scores=score_components,
                hypotheses=explanation_result.hypotheses,
                runner_up_candidate_id=ranking.runner_up.candidate_id,
                runner_up_score=ranking.runner_up.score,
                runner_up_reason=ranking.runner_up.reason,
                status=ranking.status,
                reason=ranking.reason,
                truncated=expected_truncated,
                failures=ranking.failures,
                result_fingerprint=compute_result_fingerprint(placeholder),
            )

        d_cmd = build_delivery_admission_command(
            publication_event_id=uuid4(), rca_input=rca_input
        )

        # 1. Fail-closed: omitting ExplanationValidationBundle for non-empty hypotheses is rejected pre-SQL
        async def _compute_without_bundle(
            ci: AnalysisComputationInput,
        ) -> AnalysisComputationOutput:
            return AnalysisComputationOutput(
                analysis=_build_complete_analysis(ci),
                explanation_bundle=None,
            )

        with pytest.raises(RCAPersistenceInputError) as exc_req:
            await service.execute_delivery_lifecycle(
                command=d_cmd,
                caller_scope=scope,
                context_provider=lambda _i: asyncio.sleep(0, result=ctx),
                analysis_computer=_compute_without_bundle,
                lease_seconds=MIN_CLAIM_LEASE_SECONDS,
            )
        assert exc_req.value.reason == "EXPLANATION_VALIDATION_REQUIRED"
        assert (await _count_rca_tables(admin_conn))["rca_analysis_results"] == 0

        # Wait for short lease expiry, then resume with authentic Task 5.8 ExplanationValidationBundle
        await asyncio.sleep(MIN_CLAIM_LEASE_SECONDS + 0.5)

        async def _compute_with_bundle(
            ci: AnalysisComputationInput,
        ) -> AnalysisComputationOutput:
            return AnalysisComputationOutput(
                analysis=_build_complete_analysis(ci),
                explanation_bundle=bundle,
            )

        done = await service.execute_delivery_lifecycle(
            command=d_cmd,
            caller_scope=scope,
            context_provider=None,  # Already bound -> 0 context queries!
            analysis_computer=_compute_with_bundle,
        )
        assert done.outcome is LifecycleOutcome.COMMITTED_RESULT
        assert done.context_queries == 0
        assert done.analysis is not None
        assert done.analysis.status is AnalysisStatus.COMPLETE
        assert len(done.analysis.hypotheses) == len(explanation_result.hypotheses)

        current = await service.reconcile_current_incident_rca(
            tenant_id=src.tenant_id,
            incident_id=src.incident_id,
            trusted_environment=src.environment,
        )
        assert current.state is CurrentResolutionState.AVAILABLE
        assert current.current_result == done.analysis
    finally:
        await admin_conn.close()
