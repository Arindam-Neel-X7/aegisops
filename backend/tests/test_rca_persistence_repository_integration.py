"""Focused real PostgreSQL 16 integration tests for Task 5.9-RP1 RCA repository.

Marked ``pytest.mark.integration``. Executes against a disposable PostgreSQL 16
database with a least-privilege non-superuser ``NOBYPASSRLS`` runtime role.

Covers every RP1 exit gate:
- Caller-owned transaction rollback atomicity & separate-session visibility (P59-05/13, R1-F09)
- Equal 10-field identity deduplication & replay/pin fencing (R1-F01/02/07/11/12/14/16/17, N59-02/03)
- Stale claim fencing & real PostgreSQL clock_timestamp() lease takeover (P59-04, N59-04/06/09/12/15)
- Immutable result conflict rejection, supersession chains, late lower-rev non-regression (R1-F05/06/10/13/15, P59-09/10/15/16)
- Real concurrent two-session generation serialization & 10-field race dedup (P59-06, R1-F08)
- BLOCKING-01 post-context/pre-registration attempt lifecycle, retrieval corruption detection,
  independent CallerScopeBinding checks, and zero Phase 4 table mutation proof (P59-03/08/17, N59-18)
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
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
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
    MIN_CLAIM_LEASE_SECONDS,
    AdmissionDisposition,
    AdmitDeliveryCommand,
    AdmitReanalysisCommand,
    BindContextCommand,
    CallerScopeBinding,
    ClaimDisposition,
    ClaimRequestCommand,
    CommitAnalysisResultCommand,
    CompletionDisposition,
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
    compute_delivery_admission_digest,
    compute_reanalysis_admission_digest,
)
from app.rca.repository import (
    RCAAnalysisIdentityConflictError,
    RCAClaimLostError,
    RCAExecutionPinMismatchError,
    RCAPersistenceCorruptionError,
    RCAPersistenceInputError,
    RCAPersistenceTenantError,
    RCARequestIdentityConflictError,
    SqlAlchemyRCARepository,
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

INCIDENT_A = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")


def _utc(offset_seconds: int = 0) -> datetime:
    return datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc) + timedelta(
        seconds=offset_seconds
    )


def _hex64(ch: str) -> str:
    return ch * 64


def _hex40(ch: str) -> str:
    return ch * 40


def _build_scenario(
    *,
    tenant_id: UUID = TENANT_A,
    incident_id: UUID = INCIDENT_A,
    incident_revision: int = 1,
    environment: str = "evaluation",
    policy_fp: str = _hex64("d"),
    algorithm_version: str = "rca-baseline/1.0",
    source_bundle_sha: str = _hex64("e"),
    generation: int = 1,
    status: AnalysisStatus = AnalysisStatus.INSUFFICIENT_CONTEXT,
    reason: DispositionReason | None = DispositionReason.NO_CANDIDATES,
    failures: tuple[RCAFailure, ...] = (),
    provider_name: str = "victoriametrics",
    pub_event_id: UUID | None = None,
    reanalysis_token: UUID | None = None,
    context_mode: ContextMode = ContextMode.REUSE_BOUND,
    reused_ctx_fp: str | None = None,
) -> dict[str, Any]:
    t0 = _utc(0)
    src = RCAInputReference(
        tenant_id=tenant_id,
        environment=environment,
        incident_id=incident_id,
        incident_revision=incident_revision,
        incident_revision_fingerprint=_hex64("a"),
        handoff_id=UUID("55555555-5555-4555-8555-555555555555"),
        handoff_fingerprint=_hex64("b"),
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
    exe = ExecutionPins(
        policy_version="rca-policy/1.0",
        policy_fingerprint=policy_fp,
        algorithm_version=algorithm_version,
        executed_source_bundle_sha256=source_bundle_sha,
        code_revision=_hex40("f"),
    )
    rca_input = RCAInput(source=src, execution=exe)
    providers = (
        ProviderCoverage(
            provider=provider_name, available=True, reason=None, truncated=False
        ),
    )
    draft_ctx = RCAContextSnapshot.model_construct(
        schema_version="rca-context/1.0",
        source=src,
        evidence=(),
        providers=providers,
        context_fingerprint=_hex64("0"),
    )
    ctx_fp = compute_context_fingerprint(draft_ctx)
    ctx = RCAContextSnapshot(
        source=src, evidence=(), providers=providers, context_fingerprint=ctx_fp
    )
    ident = RCAAnalysisIdentity(
        tenant_id=tenant_id,
        environment=environment,
        incident_id=incident_id,
        incident_revision=incident_revision,
        incident_revision_fingerprint=src.incident_revision_fingerprint,
        handoff_fingerprint=src.handoff_fingerprint,
        context_fingerprint=ctx_fp,
        policy_fingerprint=exe.policy_fingerprint,
        algorithm_version=exe.algorithm_version,
        executed_source_bundle_sha256=exe.executed_source_bundle_sha256,
    )
    aid = derive_analysis_id(ident)
    draft_analysis = RCAAnalysis.model_construct(
        schema_version="rca-analysis/1.0",
        analysis_id=aid,
        identity=ident,
        generation=generation,
        input=rca_input,
        context=ctx,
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
    analysis = RCAAnalysis(
        analysis_id=aid,
        identity=ident,
        generation=generation,
        input=rca_input,
        context=ctx,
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
        result_fingerprint=compute_result_fingerprint(draft_analysis),
    )
    scope = CallerScopeBinding(
        trusted_tenant_id=tenant_id,
        trusted_environment=environment,
        expected_incident_id=incident_id,
        expected_incident_revision=incident_revision,
        expected_incident_revision_fingerprint=src.incident_revision_fingerprint,
        expected_handoff_fingerprint=src.handoff_fingerprint,
    )
    peid = pub_event_id or uuid4()
    delivery_ident = DeliveryRequestIdentity(
        tenant_id=tenant_id, environment=environment, publication_event_id=peid
    )
    delivery_cmd = AdmitDeliveryCommand(
        request_id=derive_request_id(delivery_ident),
        identity=delivery_ident,
        rca_input=rca_input,
        request_payload_sha256=compute_delivery_admission_digest(
            publication_event_id=peid, rca_input=rca_input
        ),
    )
    rtok = reanalysis_token or uuid4()
    re_ident = ReanalysisRequestIdentity(
        tenant_id=tenant_id, environment=environment, request_token=rtok
    )
    auth = ReanalysisAuthorization(
        authorized_actor_id="operator-1",
        authorization_ref="ticket-rp1",
        trusted_tenant_id=tenant_id,
        trusted_environment=environment,
        authorized=True,
    )
    eff_reused = (
        (reused_ctx_fp if reused_ctx_fp is not None else ctx_fp)
        if context_mode is ContextMode.REUSE_BOUND
        else None
    )
    reanalysis_cmd = AdmitReanalysisCommand(
        request_id=derive_request_id(re_ident),
        identity=re_ident,
        context_mode=context_mode,  # type: ignore[arg-type]
        reused_context_fingerprint=eff_reused,
        authorization=auth,
        rca_input=rca_input,
        request_payload_sha256=compute_reanalysis_admission_digest(
            request_token=rtok,
            context_mode=context_mode,  # type: ignore[arg-type]
            reused_context_fingerprint=eff_reused,
            authorization=auth,
            rca_input=rca_input,
        ),
    )
    return {
        "input": rca_input,
        "execution": exe,
        "context": ctx,
        "identity": ident,
        "analysis_id": aid,
        "analysis": analysis,
        "scope": scope,
        "delivery_cmd": delivery_cmd,
        "reanalysis_cmd": reanalysis_cmd,
    }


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


@pytest_asyncio.fixture(scope="module")
async def rp1_pg_env() -> AsyncGenerator[dict[str, Any], None]:
    """Disposable PostgreSQL 16 DB + least-privilege runtime role & async_sessionmakers."""
    admin_maint_dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_rca_rp1_{suffix}"
    role_name = f"aegisops_rca_rp1_rt_{suffix}"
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
                incident_id=INCIDENT_A,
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
# RP1-01: CALLER-OWNED ROLLBACK ATOMICITY, SEPARATE-SESSION VISIBILITY & ROLE GUARD
# ============================================================================


async def test_rp1_01_caller_owned_rollback_atomicity_and_separate_session_visibility(
    rp1_pg_env: dict[str, Any],
) -> None:
    """Exit Gates 1 & 4: rollback commits 0 rows; uncommitted invisible; superuser rejected."""
    admin_conn = await asyncpg.connect(rp1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = rp1_pg_env["rt_sf"]
    admin_sf: async_sessionmaker[AsyncSession] = rp1_pg_env["admin_sf"]
    try:
        await _truncate_rca_tables(admin_conn)

        # 1. Superuser/admin session rejected immediately by verify_runtime_role_and_isolation
        async with admin_sf() as admin_session:
            async with admin_session.begin():
                admin_repo = SqlAlchemyRCARepository(admin_session, TENANT_A)
                with pytest.raises(RCAPersistenceTenantError) as exc_priv:
                    await admin_repo.verify_runtime_role_and_isolation()
                assert exc_priv.value.reason == "PRIVILEGED_RUNTIME_ROLE"

        sc = _build_scenario(incident_revision=1, generation=1)

        # 2. Full flow inside caller transaction -> invisible to Session B -> caller rolls back -> 0 rows
        async with rt_sf() as s_a:
            tx = await s_a.begin()
            try:
                repo_a = SqlAlchemyRCARepository(s_a, TENANT_A)
                await repo_a.verify_runtime_role_and_isolation()
                await repo_a.bind_tenant_context()

                adm = await repo_a.admit_delivery_request(
                    command=sc["delivery_cmd"], caller_scope=sc["scope"]
                )
                assert adm.disposition is AdmissionDisposition.ADMITTED

                cl = await repo_a.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        worker_id="worker-1",
                        lease_seconds=30,
                        worker_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert (
                    cl.disposition is ClaimDisposition.CLAIMED and cl.lease is not None
                )

                bc = await repo_a.bind_context_snapshot(
                    command=BindContextCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        claim_token=cl.lease.claim_token,
                        context=sc["context"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert bc.disposition is ContextBindDisposition.BOUND

                reg = await repo_a.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm.request.request_id,
                        claim_token=cl.lease.claim_token,
                        expected_analysis_id=sc["analysis_id"],
                        expected_identity=sc["identity"],
                        expected_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert reg.disposition is RegistrationDisposition.REGISTERED_NEW
                assert reg.analysis.generation == 1

                # Separate session observes 0 rows before commit (P59-05)
                async with rt_sf() as s_b:
                    async with s_b.begin():
                        repo_b = SqlAlchemyRCARepository(s_b, TENANT_A)
                        await repo_b.bind_tenant_context()
                        assert (
                            await repo_b.load_request(request_id=adm.request.request_id)
                            is None
                        )
                        assert (
                            await repo_b.load_analysis(analysis_id=sc["analysis_id"])
                            is None
                        )

                # Caller explicitly rolls back entire transaction (P59-13, R1-F09)
                await tx.rollback()
            finally:
                if s_a.in_transaction():
                    await tx.rollback()

        counts_after_rollback = await _count_rca_tables(admin_conn)
        assert all(
            c == 0 for c in counts_after_rollback.values()
        ), counts_after_rollback

        # 3. Replay & commit -> separate session observes committed canonical rows with generation=1
        async with rt_sf() as s_c:
            async with s_c.begin():
                repo_c = SqlAlchemyRCARepository(s_c, TENANT_A)
                await repo_c.bind_tenant_context()
                adm2 = await repo_c.admit_delivery_request(
                    command=sc["delivery_cmd"], caller_scope=sc["scope"]
                )
                cl2 = await repo_c.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm2.request.request_id,
                        worker_id="worker-1",
                        lease_seconds=30,
                        worker_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert cl2.lease is not None
                await repo_c.bind_context_snapshot(
                    command=BindContextCommand(
                        tenant_id=TENANT_A,
                        request_id=adm2.request.request_id,
                        claim_token=cl2.lease.claim_token,
                        context=sc["context"],
                    ),
                    caller_scope=sc["scope"],
                )
                reg2 = await repo_c.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm2.request.request_id,
                        claim_token=cl2.lease.claim_token,
                        expected_analysis_id=sc["analysis_id"],
                        expected_identity=sc["identity"],
                        expected_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert reg2.analysis.generation == 1
                comp = await repo_c.commit_analysis_result(
                    command=CommitAnalysisResultCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm2.request.request_id,
                        claim_token=cl2.lease.claim_token,
                        analysis=sc["analysis"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert comp.disposition is CompletionDisposition.COMMITTED_NEW
                assert comp.request.request_state is RequestState.COMPLETED
                assert (
                    comp.target.current_lifecycle_state
                    is TargetLifecycleState.COMPLETED
                )

        async with rt_sf() as s_d:
            async with s_d.begin():
                repo_d = SqlAlchemyRCARepository(s_d, TENANT_A)
                await repo_d.bind_tenant_context()
                loaded = await repo_d.load_analysis_result(
                    analysis_id=sc["analysis_id"], caller_scope=sc["scope"]
                )
                assert loaded is not None
                assert loaded.analysis == sc["analysis"]
    finally:
        await admin_conn.close()


# ============================================================================
# RP1-02: DELIVERY REPLAY, PIN FENCING & 10-FIELD DEDUPLICATION
# ============================================================================


async def test_rp1_02_delivery_replay_pin_fencing_and_full_identity_dedup(
    rp1_pg_env: dict[str, Any],
) -> None:
    """Exit Gate 2: equal 10-field identity reuses 1 analysis/generation with 0 attempts."""
    admin_conn = await asyncpg.connect(rp1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = rp1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        sc = _build_scenario(incident_revision=1, generation=1)
        sc_alt_pins = _build_scenario(
            incident_revision=1,
            generation=1,
            policy_fp=_hex64("9"),
            pub_event_id=sc["delivery_cmd"].identity.publication_event_id,
        )
        sc_second_event = _build_scenario(incident_revision=1, generation=1)

        async with rt_sf() as session:
            async with session.begin():
                repo = SqlAlchemyRCARepository(session, TENANT_A)
                await repo.bind_tenant_context()

                # 1. Admit initial DELIVERY
                adm = await repo.admit_delivery_request(
                    command=sc["delivery_cmd"], caller_scope=sc["scope"]
                )
                assert adm.disposition is AdmissionDisposition.ADMITTED

                # 2. Unfinished replay with matching pins -> EXISTING_UNFINISHED
                rep_ok = await repo.admit_delivery_request(
                    command=sc["delivery_cmd"], caller_scope=sc["scope"]
                )
                assert rep_ok.disposition is AdmissionDisposition.EXISTING_UNFINISHED

                # 3. Unfinished replay with different worker pins -> RCAExecutionPinMismatchError (R1-F12)
                with pytest.raises(RCAExecutionPinMismatchError):
                    await repo.admit_delivery_request(
                        command=sc_alt_pins["delivery_cmd"], caller_scope=sc["scope"]
                    )

                # 4. Second distinct publication_event_id for same (tenant, env, inc, rev) -> REQUEST_IDENTITY_CONFLICT (N59-02)
                with pytest.raises(RCARequestIdentityConflictError):
                    await repo.admit_delivery_request(
                        command=sc_second_event["delivery_cmd"],
                        caller_scope=sc["scope"],
                    )

                # 5. Claim, bind, register, and complete Gen 1
                cl = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        worker_id="worker-1",
                        lease_seconds=30,
                        worker_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert cl.lease is not None
                await repo.bind_context_snapshot(
                    command=BindContextCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        claim_token=cl.lease.claim_token,
                        context=sc["context"],
                    ),
                    caller_scope=sc["scope"],
                )
                await repo.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm.request.request_id,
                        claim_token=cl.lease.claim_token,
                        expected_analysis_id=sc["analysis_id"],
                        expected_identity=sc["identity"],
                        expected_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                await repo.commit_analysis_result(
                    command=CommitAnalysisResultCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm.request.request_id,
                        claim_token=cl.lease.claim_token,
                        analysis=sc["analysis"],
                    ),
                    caller_scope=sc["scope"],
                )

                # 6. Completed DELIVERY replay on newer worker defaults -> RETURN_RETAINED_RESULT (R1-F17)
                rep_done = await repo.admit_delivery_request(
                    command=sc_alt_pins["delivery_cmd"], caller_scope=sc["scope"]
                )
                assert (
                    rep_done.disposition is AdmissionDisposition.RETURN_RETAINED_RESULT
                )
                assert rep_done.retained_analysis == sc["analysis"]

                # 7. Authorized REANALYSE(REUSE_BOUND) with identical 10 fields -> LINKED_EXISTING_TERMINAL (R1-F07)
                re_adm = await repo.admit_reanalysis_request(
                    command=sc["reanalysis_cmd"],
                    caller_scope=sc["scope"],
                    authorization_verifier=lambda _a: True,
                )
                assert re_adm.disposition is AdmissionDisposition.ADMITTED
                assert re_adm.request.request_state is RequestState.CONTEXT_BOUND

                re_cl = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=re_adm.request.request_id,
                        worker_id="worker-2",
                        lease_seconds=30,
                        worker_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert re_cl.lease is not None
                re_reg = await repo.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=re_adm.request.request_id,
                        claim_token=re_cl.lease.claim_token,
                        expected_analysis_id=sc["analysis_id"],
                        expected_identity=sc["identity"],
                        expected_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert (
                    re_reg.disposition
                    is RegistrationDisposition.LINKED_EXISTING_TERMINAL
                )
                assert re_reg.analysis.generation == 1
                assert re_reg.target.last_allocated_generation == 1
                assert re_reg.supersession is None
                assert re_reg.retained_result == sc["analysis"]
                assert re_reg.request.request_state is RequestState.COMPLETED
                # NON-BLOCKING-01: 0 rows added to rca_run_attempts on terminal dedup
                assert (
                    await repo.list_run_attempts(request_id=re_adm.request.request_id)
                    == ()
                )

                # 8. Reusing same REANALYSE request_token with altered policy_fp -> REQUEST_IDENTITY_CONFLICT (R1-F11)
                re_conflict = _build_scenario(
                    incident_revision=1,
                    policy_fp=_hex64("8"),
                    reanalysis_token=sc["reanalysis_cmd"].identity.request_token,
                    context_mode=ContextMode.REUSE_BOUND,
                    reused_ctx_fp=sc["context"].context_fingerprint,
                )
                with pytest.raises(RCARequestIdentityConflictError):
                    await repo.admit_reanalysis_request(
                        command=re_conflict["reanalysis_cmd"],
                        caller_scope=sc["scope"],
                        authorization_verifier=lambda _a: True,
                    )

                # 9. Fresh REANALYSE(REUSE_BOUND) with missing context snapshot -> RCAPersistenceInputError (N59-03)
                re_missing_ctx = _build_scenario(
                    incident_revision=1,
                    context_mode=ContextMode.REUSE_BOUND,
                    reused_ctx_fp=_hex64("7"),
                )
                with pytest.raises(RCAPersistenceInputError) as exc_ctx:
                    await repo.admit_reanalysis_request(
                        command=re_missing_ctx["reanalysis_cmd"],
                        caller_scope=sc["scope"],
                        authorization_verifier=lambda _a: True,
                    )
                assert exc_ctx.value.reason == "MISSING_REUSE_CONTEXT"
    finally:
        await admin_conn.close()


# ============================================================================
# RP1-03: STALE CLAIM FENCING & REAL SERVER-CLOCK LEASE TAKEOVER
# ============================================================================


async def test_rp1_03_stale_claim_fencing_and_server_clock_lease_takeover(
    rp1_pg_env: dict[str, Any],
) -> None:
    """Exit Gate 5: stale claim holders cannot bind, register, complete, or move target."""
    admin_conn = await asyncpg.connect(rp1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = rp1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        sc = _build_scenario(incident_revision=1, generation=1)

        # 1. Admit & Worker 1 claims with minimum 5s server-clock lease
        async with rt_sf() as s1:
            async with s1.begin():
                r1 = SqlAlchemyRCARepository(s1, TENANT_A)
                await r1.bind_tenant_context()
                adm = await r1.admit_delivery_request(
                    command=sc["delivery_cmd"], caller_scope=sc["scope"]
                )
                cl1 = await r1.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        worker_id="worker-1",
                        lease_seconds=MIN_CLAIM_LEASE_SECONDS,
                        worker_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert (
                    cl1.disposition is ClaimDisposition.CLAIMED
                    and cl1.lease is not None
                )
                stale_token = cl1.lease.claim_token

                # Worker 2 attempting claim while unexpired -> ALREADY_CLAIMED (N59-04)
                cl_blocked = await r1.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        worker_id="worker-2",
                        lease_seconds=30,
                        worker_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert cl_blocked.disposition is ClaimDisposition.ALREADY_CLAIMED
                assert cl_blocked.lease is None
                assert cl_blocked.request.attempt_count == 1

        # 2. Wait for real PostgreSQL clock_timestamp() expiry (5.2s > 5s lease)
        await asyncio.sleep(MIN_CLAIM_LEASE_SECONDS + 0.2)

        async with rt_sf() as s2:
            async with s2.begin():
                r2 = SqlAlchemyRCARepository(s2, TENANT_A)
                await r2.bind_tenant_context()

                # Expired Worker 1 cannot bind context even before Worker 2 takes over (N59-06)
                with pytest.raises(RCAClaimLostError):
                    await r2.bind_context_snapshot(
                        command=BindContextCommand(
                            tenant_id=TENANT_A,
                            request_id=adm.request.request_id,
                            claim_token=stale_token,
                            context=sc["context"],
                        ),
                        caller_scope=sc["scope"],
                    )

                # Worker 2 atomically takes over expired lease (P59-04)
                cl2 = await r2.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        worker_id="worker-2",
                        lease_seconds=30,
                        worker_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert (
                    cl2.disposition is ClaimDisposition.CLAIMED
                    and cl2.lease is not None
                )
                assert cl2.lease.claim_token != stale_token
                assert cl2.request.attempt_count == 2
                active_token = cl2.lease.claim_token

                # Stale Worker 1 rejected on bind_context_snapshot
                with pytest.raises(RCAClaimLostError):
                    await r2.bind_context_snapshot(
                        command=BindContextCommand(
                            tenant_id=TENANT_A,
                            request_id=adm.request.request_id,
                            claim_token=stale_token,
                            context=sc["context"],
                        ),
                        caller_scope=sc["scope"],
                    )

                # Worker 2 binds context -> stale Worker 1 rejected on register_or_link_analysis (N59-09)
                await r2.bind_context_snapshot(
                    command=BindContextCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        claim_token=active_token,
                        context=sc["context"],
                    ),
                    caller_scope=sc["scope"],
                )
                with pytest.raises(RCAClaimLostError):
                    await r2.register_or_link_analysis(
                        command=RegisterAnalysisCommand(
                            tenant_id=TENANT_A,
                            incident_id=INCIDENT_A,
                            request_id=adm.request.request_id,
                            claim_token=stale_token,
                            expected_analysis_id=sc["analysis_id"],
                            expected_identity=sc["identity"],
                            expected_execution=sc["execution"],
                        ),
                        caller_scope=sc["scope"],
                    )

                # Worker 2 registers -> stale Worker 1 rejected on commit & attempt failure (N59-12/15)
                reg = await r2.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm.request.request_id,
                        claim_token=active_token,
                        expected_analysis_id=sc["analysis_id"],
                        expected_identity=sc["identity"],
                        expected_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert (
                    reg.target.current_lifecycle_state
                    is TargetLifecycleState.PENDING_RESULT
                )
                with pytest.raises(RCAClaimLostError):
                    await r2.commit_analysis_result(
                        command=CommitAnalysisResultCommand(
                            tenant_id=TENANT_A,
                            incident_id=INCIDENT_A,
                            request_id=adm.request.request_id,
                            claim_token=stale_token,
                            analysis=sc["analysis"],
                        ),
                        caller_scope=sc["scope"],
                    )
                with pytest.raises(RCAClaimLostError):
                    await r2.record_attempt_failure(
                        command=RecordRecoverableAttemptFailureCommand(
                            tenant_id=TENANT_A,
                            request_id=adm.request.request_id,
                            claim_token=stale_token,
                            attempt_number=2,
                            worker_id="worker-1",
                            attempt=RCARunAttempt(
                                attempt_id=uuid4(),
                                request_id=adm.request.request_id,
                                analysis_id=sc["analysis_id"],
                                identity_unavailable_reason=None,
                                started_at=_utc(0),
                                finished_at=_utc(1),
                                duration_seconds=1.0,
                                failures=(
                                    RCAFailure(
                                        stage="SCORING",
                                        code=FailureCode.SCORING_FAILURE,
                                        recoverable=True,
                                    ),
                                ),
                            ),
                        ),
                        caller_scope=sc["scope"],
                    )
                # Confirm target was untouched by stale holder
                target_now = await r2.load_incident_target(incident_id=INCIDENT_A)
                assert target_now is not None
                assert (
                    target_now.current_lifecycle_state
                    is TargetLifecycleState.PENDING_RESULT
                )
                assert (
                    await r2.load_analysis_result(analysis_id=sc["analysis_id"]) is None
                )
    finally:
        await admin_conn.close()


# ============================================================================
# RP1-04: IMMUTABLE RESULT CONFLICT, SUPERSESSION & LATE LOWER-REV NON-REGRESSION
# ============================================================================


async def test_rp1_04_immutable_result_conflict_supersession_and_late_revision(
    rp1_pg_env: dict[str, Any],
) -> None:
    """Exit Gate 3: divergent immutable result rejects; supersession & late-rev never regress."""
    admin_conn = await asyncpg.connect(rp1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = rp1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)

        # Gen 1 (rev 1, INSUFFICIENT_CONTEXT)
        g1 = _build_scenario(incident_revision=1, generation=1, policy_fp=_hex64("d"))
        # Divergent payload for exact same Gen 1 analysis_id (R1-F13)
        g1_divergent = _build_scenario(
            incident_revision=1,
            generation=1,
            policy_fp=_hex64("d"),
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
        # Gen 2 (rev 1, changed policy -> AUTHORIZED_REANALYSIS, terminal FAILED -> P59-15)
        g2 = _build_scenario(
            incident_revision=1,
            generation=2,
            policy_fp=_hex64("9"),
            status=AnalysisStatus.FAILED,
            reason=DispositionReason.PROCESSING_FAILURE,
            failures=(
                RCAFailure(
                    stage="SCORING",
                    code=FailureCode.SCORING_FAILURE,
                    recoverable=False,
                ),
            ),
            context_mode=ContextMode.REUSE_BOUND,
            reused_ctx_fp=g1["context"].context_fingerprint,
        )
        # Gen 3 (rev 2 -> NEWER_INCIDENT_REVISION, AVAILABLE)
        g3 = _build_scenario(incident_revision=2, generation=3, policy_fp=_hex64("d"))
        # Gen 4 (late rev 1 reanalysis -> BLOCKING-02 / P59-10 / R1-F10)
        g4_late = _build_scenario(
            incident_revision=1,
            generation=4,
            algorithm_version="rca-baseline/2.0",
            context_mode=ContextMode.REUSE_BOUND,
            reused_ctx_fp=g1["context"].context_fingerprint,
        )

        async with rt_sf() as session:
            async with session.begin():
                repo = SqlAlchemyRCARepository(session, TENANT_A)
                await repo.bind_tenant_context()

                # 1. Admit & link two requests to Gen 1 BEFORE Gen 1 settles (to test R1-F13 & P59-16)
                adm1 = await repo.admit_delivery_request(
                    command=g1["delivery_cmd"], caller_scope=g1["scope"]
                )
                cl1 = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm1.request.request_id,
                        worker_id="w1",
                        lease_seconds=30,
                        worker_execution=g1["execution"],
                    ),
                    caller_scope=g1["scope"],
                )
                assert cl1.lease is not None
                await repo.bind_context_snapshot(
                    command=BindContextCommand(
                        tenant_id=TENANT_A,
                        request_id=adm1.request.request_id,
                        claim_token=cl1.lease.claim_token,
                        context=g1["context"],
                    ),
                    caller_scope=g1["scope"],
                )
                reg1 = await repo.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm1.request.request_id,
                        claim_token=cl1.lease.claim_token,
                        expected_analysis_id=g1["analysis_id"],
                        expected_identity=g1["identity"],
                        expected_execution=g1["execution"],
                    ),
                    caller_scope=g1["scope"],
                )
                assert reg1.analysis.generation == 1

                # Second request links to same pending Gen 1 (LINKED_EXISTING_PENDING)
                adm1_dup = await repo.admit_reanalysis_request(
                    command=g1["reanalysis_cmd"],
                    caller_scope=g1["scope"],
                    authorization_verifier=lambda _a: True,
                )
                cl1_dup = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm1_dup.request.request_id,
                        worker_id="w2",
                        lease_seconds=30,
                        worker_execution=g1["execution"],
                    ),
                    caller_scope=g1["scope"],
                )
                assert cl1_dup.lease is not None
                reg1_dup = await repo.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm1_dup.request.request_id,
                        claim_token=cl1_dup.lease.claim_token,
                        expected_analysis_id=g1["analysis_id"],
                        expected_identity=g1["identity"],
                        expected_execution=g1["execution"],
                    ),
                    caller_scope=g1["scope"],
                )
                assert (
                    reg1_dup.disposition
                    is RegistrationDisposition.LINKED_EXISTING_PENDING
                )

                # First worker commits Gen 1
                comp1 = await repo.commit_analysis_result(
                    command=CommitAnalysisResultCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm1.request.request_id,
                        claim_token=cl1.lease.claim_token,
                        analysis=g1["analysis"],
                    ),
                    caller_scope=g1["scope"],
                )
                assert comp1.disposition is CompletionDisposition.COMMITTED_NEW

                # Second worker attempting divergent bytes for Gen 1 -> RCAAnalysisIdentityConflictError (R1-F13)
                with pytest.raises(RCAAnalysisIdentityConflictError):
                    await repo.commit_analysis_result(
                        command=CommitAnalysisResultCommand(
                            tenant_id=TENANT_A,
                            incident_id=INCIDENT_A,
                            request_id=adm1_dup.request.request_id,
                            claim_token=cl1_dup.lease.claim_token,
                            analysis=g1_divergent["analysis"],
                        ),
                        caller_scope=g1["scope"],
                    )
                # Second worker settling identical bytes -> IDEMPOTENT_IDENTICAL (P59-16)
                comp1_dup = await repo.commit_analysis_result(
                    command=CommitAnalysisResultCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm1_dup.request.request_id,
                        claim_token=cl1_dup.lease.claim_token,
                        analysis=g1["analysis"],
                    ),
                    caller_scope=g1["scope"],
                )
                assert (
                    comp1_dup.disposition is CompletionDisposition.IDEMPOTENT_IDENTICAL
                )

                # 2. Gen 2 (AUTHORIZED_REANALYSIS) settles TERMINAL_FAILED -> supersedes Gen 1
                adm2 = await repo.admit_reanalysis_request(
                    command=g2["reanalysis_cmd"],
                    caller_scope=g2["scope"],
                    authorization_verifier=lambda _a: True,
                )
                cl2 = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm2.request.request_id,
                        worker_id="w1",
                        lease_seconds=30,
                        worker_execution=g2["execution"],
                    ),
                    caller_scope=g2["scope"],
                )
                assert cl2.lease is not None
                reg2 = await repo.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm2.request.request_id,
                        claim_token=cl2.lease.claim_token,
                        expected_analysis_id=g2["analysis_id"],
                        expected_identity=g2["identity"],
                        expected_execution=g2["execution"],
                    ),
                    caller_scope=g2["scope"],
                )
                assert reg2.analysis.generation == 2
                assert reg2.supersession is not None
                assert (
                    reg2.supersession.supersession_reason
                    is SupersessionReason.AUTHORIZED_REANALYSIS
                )
                comp2 = await repo.commit_analysis_result(
                    command=CommitAnalysisResultCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm2.request.request_id,
                        claim_token=cl2.lease.claim_token,
                        analysis=g2["analysis"],
                    ),
                    caller_scope=g2["scope"],
                )
                assert (
                    comp2.target.current_lifecycle_state
                    is TargetLifecycleState.TERMINAL_FAILED
                )

                # Note Phase 4 authoritative incident rev is 2 > target rev 1 -> PENDING_ANALYSIS
                res_before_rev2 = await repo.reconcile_current_incident_rca(
                    incident_id=INCIDENT_A, trusted_environment="evaluation"
                )
                assert res_before_rev2.state is CurrentResolutionState.PENDING_ANALYSIS
                assert res_before_rev2.current_result is None

                # 3. Gen 3 (rev 2) registers & completes -> AVAILABLE at rev 2, gen 3
                adm3 = await repo.admit_delivery_request(
                    command=g3["delivery_cmd"], caller_scope=g3["scope"]
                )
                cl3 = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm3.request.request_id,
                        worker_id="w1",
                        lease_seconds=30,
                        worker_execution=g3["execution"],
                    ),
                    caller_scope=g3["scope"],
                )
                assert cl3.lease is not None
                await repo.bind_context_snapshot(
                    command=BindContextCommand(
                        tenant_id=TENANT_A,
                        request_id=adm3.request.request_id,
                        claim_token=cl3.lease.claim_token,
                        context=g3["context"],
                    ),
                    caller_scope=g3["scope"],
                )
                reg3 = await repo.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm3.request.request_id,
                        claim_token=cl3.lease.claim_token,
                        expected_analysis_id=g3["analysis_id"],
                        expected_identity=g3["identity"],
                        expected_execution=g3["execution"],
                    ),
                    caller_scope=g3["scope"],
                )
                assert reg3.analysis.generation == 3
                assert reg3.supersession is not None
                assert (
                    reg3.supersession.supersession_reason
                    is SupersessionReason.NEWER_INCIDENT_REVISION
                )
                await repo.commit_analysis_result(
                    command=CommitAnalysisResultCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm3.request.request_id,
                        claim_token=cl3.lease.claim_token,
                        analysis=g3["analysis"],
                    ),
                    caller_scope=g3["scope"],
                )
                res_rev2 = await repo.reconcile_current_incident_rca(
                    incident_id=INCIDENT_A, trusted_environment="evaluation"
                )
                assert res_rev2.state is CurrentResolutionState.AVAILABLE
                assert res_rev2.current_analysis_id == g3["analysis_id"]
                assert res_rev2.current_generation == 3

                # 4. Late Rev 1 registration after Rev 2 completed (BLOCKING-02 / P59-10 / R1-F10)
                adm4 = await repo.admit_reanalysis_request(
                    command=g4_late["reanalysis_cmd"],
                    caller_scope=g4_late["scope"],
                    authorization_verifier=lambda _a: True,
                )
                cl4 = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm4.request.request_id,
                        worker_id="w1",
                        lease_seconds=30,
                        worker_execution=g4_late["execution"],
                    ),
                    caller_scope=g4_late["scope"],
                )
                assert cl4.lease is not None
                reg4 = await repo.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm4.request.request_id,
                        claim_token=cl4.lease.claim_token,
                        expected_analysis_id=g4_late["analysis_id"],
                        expected_identity=g4_late["identity"],
                        expected_execution=g4_late["execution"],
                    ),
                    caller_scope=g4_late["scope"],
                )
                assert reg4.analysis.generation == 4
                assert reg4.target.last_allocated_generation == 4
                assert reg4.target.current_incident_revision == 2
                assert reg4.target.current_generation == 3
                assert reg4.target.current_analysis_id == g3["analysis_id"]
                assert (
                    reg4.target.current_lifecycle_state
                    is TargetLifecycleState.COMPLETED
                )
                assert reg4.supersession is not None
                assert (
                    reg4.supersession.superseded_analysis_id == g4_late["analysis_id"]
                )
                assert reg4.supersession.superseded_by_analysis_id == g3["analysis_id"]

                # Completing late Gen 4 never regresses current target
                comp4 = await repo.commit_analysis_result(
                    command=CommitAnalysisResultCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm4.request.request_id,
                        claim_token=cl4.lease.claim_token,
                        analysis=g4_late["analysis"],
                    ),
                    caller_scope=g4_late["scope"],
                )
                assert comp4.target.current_analysis_id == g3["analysis_id"]

                # Historical views preserve all 4 analyses with exact is_current & supersession
                h1 = await repo.load_historical_analysis(
                    analysis_id=g1["analysis_id"], expected_incident_id=INCIDENT_A
                )
                h3 = await repo.load_historical_analysis(
                    analysis_id=g3["analysis_id"], expected_incident_id=INCIDENT_A
                )
                h4 = await repo.load_historical_analysis(
                    analysis_id=g4_late["analysis_id"], expected_incident_id=INCIDENT_A
                )
                assert (
                    h1 is not None and not h1.is_current and h1.supersession is not None
                )
                assert h3 is not None and h3.is_current and h3.supersession is None
                assert (
                    h4 is not None and not h4.is_current and h4.supersession is not None
                )
    finally:
        await admin_conn.close()


# ============================================================================
# RP1-05: REAL CONCURRENT TWO-SESSION SERIALIZATION & IDENTITY RACE DEDUP
# ============================================================================


async def test_rp1_05_concurrent_real_sessions_serialize_generations_and_dedup(
    rp1_pg_env: dict[str, Any],
) -> None:
    """P59-06 & R1-F08: parallel PG sessions serialize cleanly without deadlocks or duplicate gens."""
    admin_conn = await asyncpg.connect(rp1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = rp1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        base = _build_scenario(incident_revision=1, policy_fp=_hex64("d"))
        alt = _build_scenario(
            incident_revision=1,
            policy_fp=_hex64("9"),
            context_mode=ContextMode.REUSE_BOUND,
            reused_ctx_fp=base["context"].context_fingerprint,
        )
        same_as_base = _build_scenario(
            incident_revision=1,
            policy_fp=_hex64("d"),
            context_mode=ContextMode.REUSE_BOUND,
            reused_ctx_fp=base["context"].context_fingerprint,
        )

        # Seed context + 3 claimed context_bound requests
        async with rt_sf() as s_init:
            async with s_init.begin():
                r_init = SqlAlchemyRCARepository(s_init, TENANT_A)
                await r_init.bind_tenant_context()
                adm_d = await r_init.admit_delivery_request(
                    command=base["delivery_cmd"], caller_scope=base["scope"]
                )
                cl_d = await r_init.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm_d.request.request_id,
                        worker_id="w-base",
                        lease_seconds=30,
                        worker_execution=base["execution"],
                    ),
                    caller_scope=base["scope"],
                )
                assert cl_d.lease is not None
                await r_init.bind_context_snapshot(
                    command=BindContextCommand(
                        tenant_id=TENANT_A,
                        request_id=adm_d.request.request_id,
                        claim_token=cl_d.lease.claim_token,
                        context=base["context"],
                    ),
                    caller_scope=base["scope"],
                )

                adm_alt = await r_init.admit_reanalysis_request(
                    command=alt["reanalysis_cmd"],
                    caller_scope=alt["scope"],
                    authorization_verifier=lambda _a: True,
                )
                cl_alt = await r_init.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm_alt.request.request_id,
                        worker_id="w-alt",
                        lease_seconds=30,
                        worker_execution=alt["execution"],
                    ),
                    caller_scope=alt["scope"],
                )
                assert cl_alt.lease is not None

                adm_same = await r_init.admit_reanalysis_request(
                    command=same_as_base["reanalysis_cmd"],
                    caller_scope=same_as_base["scope"],
                    authorization_verifier=lambda _a: True,
                )
                cl_same = await r_init.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm_same.request.request_id,
                        worker_id="w-same",
                        lease_seconds=30,
                        worker_execution=same_as_base["execution"],
                    ),
                    caller_scope=same_as_base["scope"],
                )
                assert cl_same.lease is not None

        async def _run_register(
            req_id: UUID,
            token: UUID,
            sc: dict[str, Any],
        ) -> Any:
            async with rt_sf() as s:
                async with s.begin():
                    r = SqlAlchemyRCARepository(s, TENANT_A)
                    await r.bind_tenant_context()
                    return await r.register_or_link_analysis(
                        command=RegisterAnalysisCommand(
                            tenant_id=TENANT_A,
                            incident_id=INCIDENT_A,
                            request_id=req_id,
                            claim_token=token,
                            expected_analysis_id=sc["analysis_id"],
                            expected_identity=sc["identity"],
                            expected_execution=sc["execution"],
                        ),
                        caller_scope=sc["scope"],
                    )

        # Race 3 concurrent PG sessions: 2 identical 10-field identities + 1 distinct identity
        res_base, res_same, res_alt = await asyncio.gather(
            _run_register(adm_d.request.request_id, cl_d.lease.claim_token, base),
            _run_register(
                adm_same.request.request_id, cl_same.lease.claim_token, same_as_base
            ),
            _run_register(adm_alt.request.request_id, cl_alt.lease.claim_token, alt),
        )

        # Exactly one of (res_base, res_same) registered new; the other reused it
        dispositions_same = {res_base.disposition, res_same.disposition}
        assert dispositions_same == {
            RegistrationDisposition.REGISTERED_NEW,
            RegistrationDisposition.LINKED_EXISTING_PENDING,
        }
        assert res_base.analysis.analysis_id == res_same.analysis.analysis_id
        assert res_base.analysis.generation == res_same.analysis.generation

        # Distinct identity allocated the other sequential generation (set == {1, 2})
        assert res_alt.disposition is RegistrationDisposition.REGISTERED_NEW
        assert {res_base.analysis.generation, res_alt.analysis.generation} == {1, 2}

        counts = await _count_rca_tables(admin_conn)
        assert counts["rca_analyses"] == 2
        assert counts["rca_analysis_supersessions"] == 1
        assert counts["rca_incident_targets"] == 1
    finally:
        await admin_conn.close()


# ============================================================================
# RP1-06: BLOCKING-01 ATTEMPT LIFECYCLE, CORRUPTION DETECTION & PHASE 4 ZERO-MUTATION
# ============================================================================


async def test_rp1_06_blocking_01_attempts_corruption_detection_and_zero_phase4_mutation(
    rp1_pg_env: dict[str, Any],
) -> None:
    """P59-03/08/17 & N59-18: pre/post-context attempts, corruption guards, 0 Phase 4 drift."""
    admin_conn = await asyncpg.connect(rp1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = rp1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        p4_before = await _hash_phase4_tables(admin_conn)

        sc = _build_scenario(incident_revision=1, generation=1)
        wrong_scope = CallerScopeBinding(
            trusted_tenant_id=TENANT_A,
            trusted_environment="prod",  # mismatches stored 'evaluation'
            expected_incident_id=INCIDENT_A,
            expected_incident_revision=1,
            expected_incident_revision_fingerprint=_hex64("a"),
            expected_handoff_fingerprint=_hex64("b"),
        )

        async with rt_sf() as session:
            async with session.begin():
                repo = SqlAlchemyRCARepository(session, TENANT_A)
                await repo.bind_tenant_context()

                # 1. Admit & claim #1 -> record pre-context recoverable CONTEXT failure (P59-08)
                adm = await repo.admit_delivery_request(
                    command=sc["delivery_cmd"], caller_scope=sc["scope"]
                )
                cl1 = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        worker_id="w1",
                        lease_seconds=30,
                        worker_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert cl1.lease is not None
                f1 = await repo.record_attempt_failure(
                    command=RecordRecoverableAttemptFailureCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        claim_token=cl1.lease.claim_token,
                        attempt_number=1,
                        worker_id="w1",
                        attempt=RCARunAttempt(
                            attempt_id=uuid4(),
                            request_id=adm.request.request_id,
                            analysis_id=None,
                            identity_unavailable_reason="CONTEXT_NOT_BOUND",
                            started_at=_utc(0),
                            finished_at=_utc(1),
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
                    caller_scope=sc["scope"],
                )
                assert f1.request.lease is None
                assert f1.request.request_state is RequestState.ADMITTED

                # 2. Claim #2 -> bind context -> post-context / pre-registration PERSISTENCE failure (BLOCKING-01 / P59-17)
                cl2 = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        worker_id="w1",
                        lease_seconds=30,
                        worker_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert cl2.lease is not None and cl2.request.attempt_count == 2
                await repo.bind_context_snapshot(
                    command=BindContextCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        claim_token=cl2.lease.claim_token,
                        context=sc["context"],
                    ),
                    caller_scope=sc["scope"],
                )
                f2 = await repo.record_attempt_failure(
                    command=RecordRecoverableAttemptFailureCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        claim_token=cl2.lease.claim_token,
                        attempt_number=2,
                        worker_id="w1",
                        attempt=RCARunAttempt(
                            attempt_id=uuid4(),
                            request_id=adm.request.request_id,
                            analysis_id=sc["analysis_id"],
                            identity_unavailable_reason=None,
                            started_at=_utc(2),
                            finished_at=_utc(3),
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
                    caller_scope=sc["scope"],
                )
                assert f2.attempt.analysis_id == sc["analysis_id"]
                assert f2.request.request_state is RequestState.CONTEXT_BOUND
                assert await repo.load_analysis(analysis_id=sc["analysis_id"]) is None

                # 3. Claim #3 -> register Gen 1 -> commit with TERMINAL_COMMITTED attempt
                cl3 = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm.request.request_id,
                        worker_id="w1",
                        lease_seconds=30,
                        worker_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                assert cl3.lease is not None and cl3.request.attempt_count == 3
                await repo.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm.request.request_id,
                        claim_token=cl3.lease.claim_token,
                        expected_analysis_id=sc["analysis_id"],
                        expected_identity=sc["identity"],
                        expected_execution=sc["execution"],
                    ),
                    caller_scope=sc["scope"],
                )
                await repo.commit_analysis_result(
                    command=CommitAnalysisResultCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm.request.request_id,
                        claim_token=cl3.lease.claim_token,
                        analysis=sc["analysis"],
                        attempt=RCARunAttempt(
                            attempt_id=uuid4(),
                            request_id=adm.request.request_id,
                            analysis_id=sc["analysis_id"],
                            identity_unavailable_reason=None,
                            started_at=_utc(4),
                            finished_at=_utc(5),
                            duration_seconds=1.0,
                            failures=(),
                        ),
                    ),
                    caller_scope=sc["scope"],
                )
                attempts = await repo.list_run_attempts(
                    request_id=adm.request.request_id
                )
                assert [a.attempt_number for a in attempts] == [1, 2, 3]

                # 4. Retrieval with mismatched independent CallerScopeBinding rejects
                with pytest.raises(RCAPersistenceInputError) as exc_scope:
                    await repo.load_context_snapshot(
                        incident_id=INCIDENT_A,
                        incident_revision=1,
                        context_fingerprint=sc["context"].context_fingerprint,
                        caller_scope=wrong_scope,
                    )
                assert exc_scope.value.reason == "CALLER_SCOPE_MISMATCH"
                with pytest.raises(RCAPersistenceInputError) as exc_req_scope:
                    await repo.load_request(
                        request_id=adm.request.request_id,
                        caller_scope=wrong_scope,
                    )
                assert exc_req_scope.value.reason == "CALLER_SCOPE_MISMATCH"

        # 5. Admin injects corrupted bytes into rca_analysis_results (bypassing trigger via admin) -> N59-18
        await admin_conn.execute(
            "ALTER TABLE rca_analysis_results DISABLE TRIGGER trg_rca_analysis_results_append"
        )
        try:
            await admin_conn.execute(
                """
                UPDATE rca_analysis_results
                SET analysis_payload = $1
                WHERE tenant_id = $2 AND analysis_id = $3
                """,
                b'{"corrupted":true}',
                TENANT_A,
                sc["analysis_id"],
            )
        finally:
            await admin_conn.execute(
                "ALTER TABLE rca_analysis_results ENABLE TRIGGER trg_rca_analysis_results_append"
            )

        async with rt_sf() as s_corrupt:
            async with s_corrupt.begin():
                r_corrupt = SqlAlchemyRCARepository(s_corrupt, TENANT_A)
                await r_corrupt.bind_tenant_context()
                with pytest.raises(RCAPersistenceCorruptionError):
                    await r_corrupt.load_analysis_result(analysis_id=sc["analysis_id"])

        # 6. Zero Phase 4 table mutations across the entire RP1 lifecycle (P59-03)
        p4_after = await _hash_phase4_tables(admin_conn)
        assert p4_after == p4_before
    finally:
        await admin_conn.close()


# ============================================================================
# RP1-07: RP1-R1 REGRESSIONS (BLOCKING-01/02/03 & NON-BLOCKING-01)
# ============================================================================


async def test_rp1_07_r1_regressions_terminal_failed_stale_history_conflict_and_isolation(
    rp1_pg_env: dict[str, Any],
) -> None:
    """Verify all RP1-R1 fixes: stale is_current, conflict precedence, worker parity, N59-01, R1-F16, RLS."""
    admin_conn = await asyncpg.connect(rp1_pg_env["disp_admin_dsn"])
    rt_sf: async_sessionmaker[AsyncSession] = rp1_pg_env["rt_sf"]
    try:
        await _truncate_rca_tables(admin_conn)
        inc_rev1_only = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa7")
        inc_tenant_b = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb7")
        await _ensure_incident_seeded(
            admin_conn,
            tenant_id=TENANT_A,
            slug="tenant-a",
            incident_id=inc_rev1_only,
            revisions=(1,),
        )
        await _ensure_incident_seeded(
            admin_conn,
            tenant_id=TENANT_B,
            slug="tenant-b",
            incident_id=inc_tenant_b,
            revisions=(1,),
        )

        # 1. N59-01: missing Phase 4 anchor rejects cleanly
        missing_anchor_sc = _build_scenario(
            incident_id=INCIDENT_A, incident_revision=99
        )
        async with rt_sf() as session:
            async with session.begin():
                repo = SqlAlchemyRCARepository(session, TENANT_A)
                await repo.bind_tenant_context()
                with pytest.raises(RCAPersistenceInputError) as exc_anc:
                    await repo.admit_delivery_request(
                        command=missing_anchor_sc["delivery_cmd"],
                        caller_scope=missing_anchor_sc["scope"],
                    )
                assert exc_anc.value.reason == "MISSING_PHASE4_ANCHOR"

                # 2. RP1-BLOCKING-01: INCIDENT_A is at Phase 4 rev=2; rev=1 completed analysis MUST have is_current=False
                stale_rev1 = _build_scenario(
                    incident_id=INCIDENT_A, incident_revision=1, generation=1
                )
                adm_s = await repo.admit_delivery_request(
                    command=stale_rev1["delivery_cmd"], caller_scope=stale_rev1["scope"]
                )
                cl_s = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm_s.request.request_id,
                        worker_id="worker-owner",
                        lease_seconds=30,
                        worker_execution=stale_rev1["execution"],
                    ),
                    caller_scope=stale_rev1["scope"],
                )
                assert cl_s.lease is not None

                # RP1-BLOCKING-03: record_attempt_failure rejects mismatched worker_id with 0 attempt rows
                with pytest.raises(RCAPersistenceInputError) as exc_wk:
                    await repo.record_attempt_failure(
                        command=RecordRecoverableAttemptFailureCommand(
                            tenant_id=TENANT_A,
                            request_id=adm_s.request.request_id,
                            claim_token=cl_s.lease.claim_token,
                            attempt_number=1,
                            worker_id="worker-impostor",
                            attempt=RCARunAttempt(
                                attempt_id=uuid4(),
                                request_id=adm_s.request.request_id,
                                analysis_id=None,
                                identity_unavailable_reason="CONTEXT_NOT_BOUND",
                                started_at=_utc(0),
                                finished_at=_utc(1),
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
                        caller_scope=stale_rev1["scope"],
                    )
                assert exc_wk.value.reason == "WORKER_ID_MISMATCH"
                assert (
                    await repo.list_run_attempts(request_id=adm_s.request.request_id)
                    == ()
                )

                # T06: bind once (BOUND), re-bind identical (ALREADY_BOUND_IDENTICAL), divergent (conflict)
                bc1 = await repo.bind_context_snapshot(
                    command=BindContextCommand(
                        tenant_id=TENANT_A,
                        request_id=adm_s.request.request_id,
                        claim_token=cl_s.lease.claim_token,
                        context=stale_rev1["context"],
                    ),
                    caller_scope=stale_rev1["scope"],
                )
                assert bc1.disposition is ContextBindDisposition.BOUND
                bc2 = await repo.bind_context_snapshot(
                    command=BindContextCommand(
                        tenant_id=TENANT_A,
                        request_id=adm_s.request.request_id,
                        claim_token=cl_s.lease.claim_token,
                        context=stale_rev1["context"],
                    ),
                    caller_scope=stale_rev1["scope"],
                )
                assert bc2.disposition is ContextBindDisposition.ALREADY_BOUND_IDENTICAL
                alt_ctx_sc = _build_scenario(
                    incident_id=INCIDENT_A,
                    incident_revision=1,
                    provider_name="clickhouse",
                )
                with pytest.raises(RCARequestIdentityConflictError) as exc_ctx_imm:
                    await repo.bind_context_snapshot(
                        command=BindContextCommand(
                            tenant_id=TENANT_A,
                            request_id=adm_s.request.request_id,
                            claim_token=cl_s.lease.claim_token,
                            context=alt_ctx_sc["context"],
                        ),
                        caller_scope=stale_rev1["scope"],
                    )
                assert exc_ctx_imm.value.reason == "BOUND_CONTEXT_IMMUTABLE"

                await repo.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm_s.request.request_id,
                        claim_token=cl_s.lease.claim_token,
                        expected_analysis_id=stale_rev1["analysis_id"],
                        expected_identity=stale_rev1["identity"],
                        expected_execution=stale_rev1["execution"],
                    ),
                    caller_scope=stale_rev1["scope"],
                )
                await repo.commit_analysis_result(
                    command=CommitAnalysisResultCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm_s.request.request_id,
                        claim_token=cl_s.lease.claim_token,
                        analysis=stale_rev1["analysis"],
                    ),
                    caller_scope=stale_rev1["scope"],
                )
                hist_stale = await repo.load_historical_analysis(
                    analysis_id=stale_rev1["analysis_id"],
                    expected_incident_id=INCIDENT_A,
                )
                assert hist_stale is not None
                assert hist_stale.is_current is False

                # R1-F16: REANALYSE(REFRESH) fetching identical context deduplicates & reuses Gen 1
                refresh_sc = _build_scenario(
                    incident_id=INCIDENT_A,
                    incident_revision=1,
                    context_mode=ContextMode.REFRESH,
                )
                adm_ref = await repo.admit_reanalysis_request(
                    command=refresh_sc["reanalysis_cmd"],
                    caller_scope=refresh_sc["scope"],
                    authorization_verifier=lambda _a: True,
                )
                assert adm_ref.request.request_state is RequestState.ADMITTED
                cl_ref = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm_ref.request.request_id,
                        worker_id="w-ref",
                        lease_seconds=30,
                        worker_execution=refresh_sc["execution"],
                    ),
                    caller_scope=refresh_sc["scope"],
                )
                assert cl_ref.lease is not None
                await repo.bind_context_snapshot(
                    command=BindContextCommand(
                        tenant_id=TENANT_A,
                        request_id=adm_ref.request.request_id,
                        claim_token=cl_ref.lease.claim_token,
                        context=refresh_sc["context"],
                    ),
                    caller_scope=refresh_sc["scope"],
                )
                reg_ref = await repo.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=INCIDENT_A,
                        request_id=adm_ref.request.request_id,
                        claim_token=cl_ref.lease.claim_token,
                        expected_analysis_id=refresh_sc["analysis_id"],
                        expected_identity=refresh_sc["identity"],
                        expected_execution=refresh_sc["execution"],
                    ),
                    caller_scope=refresh_sc["scope"],
                )
                assert (
                    reg_ref.disposition
                    is RegistrationDisposition.LINKED_EXISTING_TERMINAL
                )
                assert reg_ref.analysis.generation == 1
                assert (
                    await repo.list_run_attempts(request_id=adm_ref.request.request_id)
                    == ()
                )

                # 3. P59-15: Live CurrentResolutionState.TERMINAL_FAILED on rev-1-only incident
                r1_g1 = _build_scenario(
                    incident_id=inc_rev1_only, incident_revision=1, generation=1
                )
                adm_g1 = await repo.admit_delivery_request(
                    command=r1_g1["delivery_cmd"], caller_scope=r1_g1["scope"]
                )
                cl_g1 = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm_g1.request.request_id,
                        worker_id="w1",
                        lease_seconds=30,
                        worker_execution=r1_g1["execution"],
                    ),
                    caller_scope=r1_g1["scope"],
                )
                assert cl_g1.lease is not None
                await repo.bind_context_snapshot(
                    command=BindContextCommand(
                        tenant_id=TENANT_A,
                        request_id=adm_g1.request.request_id,
                        claim_token=cl_g1.lease.claim_token,
                        context=r1_g1["context"],
                    ),
                    caller_scope=r1_g1["scope"],
                )
                await repo.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=inc_rev1_only,
                        request_id=adm_g1.request.request_id,
                        claim_token=cl_g1.lease.claim_token,
                        expected_analysis_id=r1_g1["analysis_id"],
                        expected_identity=r1_g1["identity"],
                        expected_execution=r1_g1["execution"],
                    ),
                    caller_scope=r1_g1["scope"],
                )
                await repo.commit_analysis_result(
                    command=CommitAnalysisResultCommand(
                        tenant_id=TENANT_A,
                        incident_id=inc_rev1_only,
                        request_id=adm_g1.request.request_id,
                        claim_token=cl_g1.lease.claim_token,
                        analysis=r1_g1["analysis"],
                    ),
                    caller_scope=r1_g1["scope"],
                )

                r1_g2 = _build_scenario(
                    incident_id=inc_rev1_only,
                    incident_revision=1,
                    generation=2,
                    policy_fp=_hex64("9"),
                    status=AnalysisStatus.FAILED,
                    reason=DispositionReason.PROCESSING_FAILURE,
                    failures=(
                        RCAFailure(
                            stage="SCORING",
                            code=FailureCode.SCORING_FAILURE,
                            recoverable=False,
                        ),
                    ),
                    context_mode=ContextMode.REUSE_BOUND,
                    reused_ctx_fp=r1_g1["context"].context_fingerprint,
                )
                adm_g2 = await repo.admit_reanalysis_request(
                    command=r1_g2["reanalysis_cmd"],
                    caller_scope=r1_g2["scope"],
                    authorization_verifier=lambda _a: True,
                )
                cl_g2 = await repo.claim_request(
                    command=ClaimRequestCommand(
                        tenant_id=TENANT_A,
                        request_id=adm_g2.request.request_id,
                        worker_id="w1",
                        lease_seconds=30,
                        worker_execution=r1_g2["execution"],
                    ),
                    caller_scope=r1_g2["scope"],
                )
                assert cl_g2.lease is not None
                await repo.register_or_link_analysis(
                    command=RegisterAnalysisCommand(
                        tenant_id=TENANT_A,
                        incident_id=inc_rev1_only,
                        request_id=adm_g2.request.request_id,
                        claim_token=cl_g2.lease.claim_token,
                        expected_analysis_id=r1_g2["analysis_id"],
                        expected_identity=r1_g2["identity"],
                        expected_execution=r1_g2["execution"],
                    ),
                    caller_scope=r1_g2["scope"],
                )
                await repo.commit_analysis_result(
                    command=CommitAnalysisResultCommand(
                        tenant_id=TENANT_A,
                        incident_id=inc_rev1_only,
                        request_id=adm_g2.request.request_id,
                        claim_token=cl_g2.lease.claim_token,
                        analysis=r1_g2["analysis"],
                    ),
                    caller_scope=r1_g2["scope"],
                )
                res_tf = await repo.reconcile_current_incident_rca(
                    incident_id=inc_rev1_only, trusted_environment="evaluation"
                )
                assert res_tf.state is CurrentResolutionState.TERMINAL_FAILED
                assert res_tf.current_analysis_id == r1_g2["analysis_id"]
                assert res_tf.current_generation == 2
                assert res_tf.current_result == r1_g2["analysis"]

                h_g1 = await repo.load_historical_analysis(
                    analysis_id=r1_g1["analysis_id"],
                    expected_incident_id=inc_rev1_only,
                )
                h_g2 = await repo.load_historical_analysis(
                    analysis_id=r1_g2["analysis_id"],
                    expected_incident_id=inc_rev1_only,
                )
                assert h_g1 is not None and h_g1.is_current is False
                assert h_g2 is not None and h_g2.is_current is True

        # 4. RP1-BLOCKING-02: Conflict precedence rejects BEFORE loading retained results
        #    Even if result bytes are corrupted, conflicting DELIVERY & REANALYSE raise RCARequestIdentityConflictError!
        await admin_conn.execute(
            "ALTER TABLE rca_analysis_results DISABLE TRIGGER trg_rca_analysis_results_append"
        )
        try:
            await admin_conn.execute(
                """
                UPDATE rca_analysis_results
                SET analysis_payload = $1
                WHERE tenant_id = $2 AND analysis_id IN ($3, $4)
                """,
                b'{"corrupted":true}',
                TENANT_A,
                r1_g1["analysis_id"],
                r1_g2["analysis_id"],
            )
        finally:
            await admin_conn.execute(
                "ALTER TABLE rca_analysis_results ENABLE TRIGGER trg_rca_analysis_results_append"
            )

        async with rt_sf() as s_prec:
            async with s_prec.begin():
                r_prec = SqlAlchemyRCARepository(s_prec, TENANT_A)
                await r_prec.bind_tenant_context()
                # Second distinct publication_event_id on completed rev 1 -> RCARequestIdentityConflictError (NOT CorruptionError)
                second_deliv = _build_scenario(
                    incident_id=inc_rev1_only, incident_revision=1
                )
                with pytest.raises(RCARequestIdentityConflictError):
                    await r_prec.admit_delivery_request(
                        command=second_deliv["delivery_cmd"],
                        caller_scope=second_deliv["scope"],
                    )
                # Altered policy_fingerprint under terminal REANALYSE token -> RCARequestIdentityConflictError (NOT CorruptionError)
                altered_re = _build_scenario(
                    incident_id=inc_rev1_only,
                    incident_revision=1,
                    policy_fp=_hex64("5"),
                    reanalysis_token=r1_g2["reanalysis_cmd"].identity.request_token,
                    context_mode=ContextMode.REUSE_BOUND,
                    reused_ctx_fp=r1_g1["context"].context_fingerprint,
                )
                with pytest.raises(RCARequestIdentityConflictError):
                    await r_prec.admit_reanalysis_request(
                        command=altered_re["reanalysis_cmd"],
                        caller_scope=altered_re["scope"],
                        authorization_verifier=lambda _a: True,
                    )

        # 5. Cross-tenant repository isolation: TENANT_B repo sees 0 TENANT_A rows
        async with rt_sf() as s_b:
            async with s_b.begin():
                repo_b = SqlAlchemyRCARepository(s_b, TENANT_B)
                await repo_b.bind_tenant_context()
                assert (
                    await repo_b.load_request(request_id=adm_g1.request.request_id)
                    is None
                )
                assert (
                    await repo_b.load_analysis(analysis_id=r1_g1["analysis_id"]) is None
                )
                assert (
                    await repo_b.load_incident_target(incident_id=inc_rev1_only) is None
                )
                res_b = await repo_b.reconcile_current_incident_rca(
                    incident_id=inc_rev1_only
                )
                assert res_b.state is CurrentResolutionState.INCIDENT_NOT_FOUND
    finally:
        await admin_conn.close()
