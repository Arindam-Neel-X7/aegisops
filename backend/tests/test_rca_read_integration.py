"""Real PostgreSQL 16 integration tests for Task 5.10-RQ1 read repository & service.

Marked ``pytest.mark.integration``. Executes against a disposable PostgreSQL 16
database migrated to Alembic head ``20261207_0004`` using TWO distinct
``NOSUPERUSER NOBYPASSRLS`` runtime roles:
1. A Task 5.9 write runtime role used solely to seed/mutate persisted RCA state.
2. A dedicated least-privilege ``SELECT``-only ``NOBYPASSRLS`` read role granted
   ``SELECT`` ONLY on the 6 approved read tables (``incidents``,
   ``incident_publication_intents``, ``rca_analyses``, ``rca_analysis_results``,
   ``rca_analysis_supersessions``, ``rca_incident_targets``) and ZERO access to
   ``rca_requests``, ``rca_run_attempts``, or ``rca_context_snapshots``.

Covers Task 5.10-RQ1 exit gates and approved A1-R1 live-PG oracles:
- F22, F23, P510-01..P510-11, P510-13, P510-14
- N510-01..N510-04, N510-06, N510-07, N510-12..N510-16, N510-19
- All 5 non-superseded terminal AnalysisStatus values live on PG 16 (COMPLETE,
  AMBIGUOUS, INSUFFICIENT_CONTEXT, PARTIAL_FAILURE, FAILED)
- Exact D510-12 / BLOCKING-01 read-only transaction startup ordering
- 13-table before/after SHA-256 zero-mutation proof
- Real concurrent writer vs reader consistency under READ COMMITTED (Exit Gate 7)
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from fractions import Fraction
import hashlib
import json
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

from app.rca import handoff as hf
from app.rca import read_contracts as rc
from app.rca import read_repository as rr
from app.rca import read_service as rs
from app.rca.identity import (
    compute_context_fingerprint,
    compute_result_fingerprint,
    derive_analysis_id,
    derive_candidate_id,
)
from app.rca.models import (
    AnalysisStatus,
    CandidateCause,
    DispositionReason,
    EvidenceItem,
    ExecutionPins,
    FailureCode,
    MissingReason,
    ProviderCoverage,
    RCAAnalysis,
    RCAAnalysisIdentity,
    RCAContextSnapshot,
    RCAFailure,
    RCAHypothesis,
    RCAInput,
    RCAInputReference,
    RCAPath,
    ScoreComponents,
    TopologyReference,
)
from app.rca.persistence_contracts import (
    CallerScopeBinding,
    SupersessionReason,
    TargetLifecycleState,
)
from app.rca.serialization import serialize_rca_contract
from app.rca.service import (
    AnalysisComputationInput,
    RCAPersistenceService,
    build_delivery_admission_command,
)
from app.simulator.interfaces import DependencyType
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

READ_ONLY_SIX_TABLES: tuple[str, ...] = (
    "incidents",
    "incident_publication_intents",
    "rca_analyses",
    "rca_analysis_results",
    "rca_analysis_supersessions",
    "rca_incident_targets",
)

ENV_PROD = "production"
ENV_STAGING = "staging"

SVC_ORDER = UUID("55555555-5555-4555-8555-555555555551")
SVC_DB = UUID("55555555-5555-4555-8555-555555555552")
SIG_1 = UUID("66666666-6666-4666-8666-666666666661")
TOPO_1 = UUID("44444444-4444-4444-8444-444444444444")
HANDOFF_1 = UUID("33333333-3333-4333-8333-333333333333")


def _utc(offset_seconds: int = 0) -> datetime:
    return datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc) + timedelta(
        seconds=offset_seconds
    )


def _hex64(ch: str) -> str:
    return ch * 64


def _hex40(ch: str) -> str:
    return ch * 40


def _make_auth(
    *,
    tenant_id: UUID = TENANT_A,
    environment: str = ENV_PROD,
    capabilities: tuple[rc.ReadCapability, ...] = (
        rc.ReadCapability.RCA_READ_CURRENT,
        rc.ReadCapability.RCA_READ_HISTORY,
        rc.ReadCapability.RCA_READ_EVIDENCE,
        rc.ReadCapability.RCA_EXPORT_PHASE6_HANDOFF,
    ),
) -> rc.ReadAuthorizationContext:
    return rc.ReadAuthorizationContext(
        principal_id="sre-reader-01",
        principal_kind=rc.ReadPrincipalKind.OPERATOR_CONTROLLED,
        trusted_tenant_id=tenant_id,
        trusted_environment=environment,
        allowed_capabilities=capabilities,
        authorization_ref="op-read-510-rq1",
        authorized=True,
        source_trust_mechanism=rc.ReadTrustMechanism.OPERATOR_VALIDATED_RUNTIME,
    )


def _allow_all(_ctx: rc.ReadAuthorizationContext, _cap: rc.ReadCapability) -> bool:
    return True


async def grant_rca_readonly_privileges(
    conn: asyncpg.Connection,
    *,
    db_name: str,
    role_name: str,
) -> None:
    """Grant SELECT ONLY on the exact 6 D510-12 read tables (zero writes, zero requests/attempts)."""
    await conn.execute(f'REVOKE TEMPORARY ON DATABASE "{db_name}" FROM PUBLIC')
    await conn.execute(f'GRANT CONNECT ON DATABASE "{db_name}" TO "{role_name}"')
    await conn.execute(f'GRANT USAGE ON SCHEMA public TO "{role_name}"')
    tables_csv = ", ".join(READ_ONLY_SIX_TABLES)
    await conn.execute(f'GRANT SELECT ON TABLE {tables_csv} TO "{role_name}"')


async def _hash_all_13_tables(conn: asyncpg.Connection) -> dict[str, tuple[int, str]]:
    """Compute exact (row_count, SHA-256) digest across all 6 Phase 4 + 7 RCA tables."""
    out: dict[str, tuple[int, str]] = {}
    for tbl in PHASE4_TABLES + RCA_TABLES:
        rows = await conn.fetch(f"SELECT * FROM {tbl}")
        canonical = sorted(repr(dict(r)) for r in rows)
        digest = hashlib.sha256("\n".join(canonical).encode("utf-8")).hexdigest()
        out[tbl] = (len(rows), digest)
    return out


async def _hash_all_public_tables(
    conn: asyncpg.Connection,
) -> dict[str, tuple[int, str]]:
    """Compute exact (row_count, SHA-256) digest across every table in public schema."""
    tbl_rows = await conn.fetch(
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename"
    )
    out: dict[str, tuple[int, str]] = {}
    for row in tbl_rows:
        tbl = str(row["tablename"])
        rows = await conn.fetch(f'SELECT * FROM public."{tbl}"')
        canonical = sorted(repr(dict(r)) for r in rows)
        digest = hashlib.sha256("\n".join(canonical).encode("utf-8")).hexdigest()
        out[tbl] = (len(rows), digest)
    return out


def _build_domain_artifacts(
    *,
    tenant_id: UUID,
    environment: str,
    incident_id: UUID,
    incident_revision: int,
    generation: int,
    status: AnalysisStatus = AnalysisStatus.COMPLETE,
    reason: DispositionReason | None = None,
    policy_fp: str = _hex64("d"),
    ambiguous: bool = False,
    truncated: bool = False,
    failures: tuple[RCAFailure, ...] = (),
    evidence_count: int = 4,
) -> tuple[RCAInput, RCAContextSnapshot, RCAAnalysis]:
    t0 = _utc(0)
    t1 = _utc(60)
    t2 = _utc(120)
    rca_input = RCAInput(
        source=RCAInputReference(
            tenant_id=tenant_id,
            environment=environment,
            incident_id=incident_id,
            incident_revision=incident_revision,
            incident_revision_fingerprint=_hex64("a"),
            handoff_id=HANDOFF_1,
            handoff_fingerprint=_hex64("b"),
            membership_fingerprint=_hex64("1"),
            topology_context_fingerprint=_hex64("2"),
            topology_truncated=False,
            topology_truncation_reasons=(),
            signal_ids=(SIG_1,),
            member_service_ids=(SVC_ORDER,),
            started_at=t1,
            last_seen_at=t2,
            topology=TopologyReference(
                topology_id=TOPO_1,
                topology_version="topo/1.0",
                snapshot_fingerprint=_hex64("3"),
                captured_at=t0,
            ),
        ),
        execution=ExecutionPins(
            policy_version="rca-policy/1.0",
            policy_fingerprint=policy_fp,
            algorithm_version="rca-baseline/1.0",
            executed_source_bundle_sha256=_hex64("e"),
            code_revision=_hex40("f"),
        ),
    )

    ev_items: list[EvidenceItem] = []
    for idx in range(evidence_count):
        ev_uuid = UUID(f"77777777-7777-4777-8777-{idx + 1:012x}")
        is_metric = idx % 2 == 0
        is_missing = idx == 1
        is_redacted = idx == 2
        ev_items.append(
            EvidenceItem(
                evidence_id=ev_uuid,
                tenant_id=tenant_id,
                environment=environment,
                service_id=SVC_DB if is_metric else SVC_ORDER,
                source="METRIC" if is_metric else "LOG",
                provider="victoriametrics" if is_metric else "opensearch",
                source_version="vm/1.0" if is_metric else "os/1.0",
                source_record_id=f"rec-{idx + 1:04d}",
                provenance_fingerprint=f"{idx + 1:064x}",
                category=(
                    "connection_exhaustion" if is_metric else "dependency_timeout"
                ),
                start_at=t0,
                end_at=t1,
                observed_value=(
                    None if (is_missing or is_redacted) else float(90.0 + (idx % 10))
                ),
                unit=None if (is_missing or is_redacted) else "percent",
                missing_reason=(
                    MissingReason.NOT_OBSERVED
                    if is_missing
                    else (MissingReason.REDACTED if is_redacted else None)
                ),
                redacted=is_redacted,
            )
        )
    ev_tuple = tuple(sorted(ev_items, key=lambda e: str(e.evidence_id)))
    providers = (
        ProviderCoverage(
            provider="opensearch", available=True, reason=None, truncated=truncated
        ),
        ProviderCoverage(
            provider="victoriametrics", available=True, reason=None, truncated=False
        ),
    )
    ctx_draft = RCAContextSnapshot.model_construct(
        schema_version="rca-context/1.0",
        source=rca_input.source,
        evidence=ev_tuple,
        providers=providers,
        context_fingerprint=_hex64("0"),
    )
    ctx = RCAContextSnapshot(
        source=rca_input.source,
        evidence=ev_tuple,
        providers=providers,
        context_fingerprint=compute_context_fingerprint(ctx_draft),
    )

    ident = RCAAnalysisIdentity(
        tenant_id=tenant_id,
        environment=environment,
        incident_id=incident_id,
        incident_revision=incident_revision,
        incident_revision_fingerprint=rca_input.source.incident_revision_fingerprint,
        handoff_fingerprint=rca_input.source.handoff_fingerprint,
        context_fingerprint=ctx.context_fingerprint,
        policy_fingerprint=rca_input.execution.policy_fingerprint,
        algorithm_version=rca_input.execution.algorithm_version,
        executed_source_bundle_sha256=rca_input.execution.executed_source_bundle_sha256,
    )
    aid = derive_analysis_id(ident)

    if status is AnalysisStatus.FAILED or not ev_tuple:
        candidates: tuple[CandidateCause, ...] = ()
        scores: tuple[ScoreComponents, ...] = ()
        hypotheses: tuple[RCAHypothesis, ...] = ()
        ru_cid: UUID | None = None
        ru_score: Decimal | None = None
        ru_reason: str | None = "NO_ALTERNATIVE"
    else:
        cid_db = derive_candidate_id(SVC_DB, "connection_exhaustion")
        cid_ord = derive_candidate_id(SVC_ORDER, "dependency_timeout")
        down = RCAPath(
            nodes=(SVC_ORDER, SVC_DB),
            edge_types=(DependencyType.SYNC,),
            direction="DOWNSTREAM",
        )
        sup_db = (ev_tuple[0].evidence_id,)
        con_db = (ev_tuple[2].evidence_id,) if len(ev_tuple) > 2 else ()
        sup_ord = (ev_tuple[1].evidence_id,) if len(ev_tuple) > 1 else ()
        c_db = CandidateCause(
            candidate_id=cid_db,
            service_id=SVC_DB,
            category="connection_exhaustion",
            origin="DEPENDENCY",
            supporting_evidence=sup_db,
            contradictory_evidence=con_db,
            unresolved_assumptions=("Pool ceiling inferred from metric",),
            topology_paths=(down,),
        )
        c_ord = CandidateCause(
            candidate_id=cid_ord,
            service_id=SVC_ORDER,
            category="dependency_timeout",
            origin="MEMBER",
            supporting_evidence=sup_ord,
            contradictory_evidence=(),
            unresolved_assumptions=(),
            topology_paths=(),
        )
        s_db = ScoreComponents(
            candidate_id=cid_db,
            temporal=(1, 1),
            graph=(1, 1),
            symptom=(1, 1),
            contradiction=(0, 1),
            unavailable=(),
            score=Decimal("100.00"),
        )
        s_ord = ScoreComponents(
            candidate_id=cid_ord,
            temporal=(1, 1) if ambiguous else (0, 1),
            graph=(1, 1),
            symptom=(1, 1),
            contradiction=(0, 1),
            unavailable=(),
            score=Decimal("100.00") if ambiguous else Decimal("60.00"),
        )
        candidates = (c_ord, c_db)
        scores = tuple(sorted((s_db, s_ord), key=lambda s: str(s.candidate_id)))
        smap = {s.candidate_id: s.score for s in scores}
        ordered = sorted(
            candidates,
            key=lambda c: (
                -Fraction(smap[c.candidate_id]),
                str(c.service_id),
                c.category,
            ),
        )
        ru_cid = ordered[1].candidate_id
        ru_score = smap[ru_cid]
        ru_reason = None
        h_list = [
            RCAHypothesis(
                rank=1,
                candidate_id=ordered[0].candidate_id,
                root_cause=f"Hypothesis: {ordered[0].category} at service {ordered[0].service_id}.",
                confidence=Decimal("1.0000"),
                affected_services=(SVC_ORDER, SVC_DB),
                evidence=tuple(
                    sorted(
                        set(ordered[0].supporting_evidence)
                        | set(ordered[0].contradictory_evidence),
                        key=str,
                    )
                ),
                supporting_signals=(),
                contradictory_signals=(),
                topology_path=ordered[0].topology_paths,
                explanation=(
                    "Heuristic support 100.00/100; uncalibrated confidence 1.0000. "
                    f"Status {status.value}; reason {reason.value if reason else 'NONE'}."
                ),
            )
        ]
        if ambiguous:
            h_list.append(
                RCAHypothesis(
                    rank=2,
                    candidate_id=ordered[1].candidate_id,
                    root_cause=f"Hypothesis: {ordered[1].category} at service {ordered[1].service_id}.",
                    confidence=Decimal("1.0000"),
                    affected_services=(SVC_ORDER, SVC_DB),
                    evidence=tuple(
                        sorted(
                            set(ordered[1].supporting_evidence)
                            | set(ordered[1].contradictory_evidence),
                            key=str,
                        )
                    ),
                    supporting_signals=(),
                    contradictory_signals=(),
                    topology_path=ordered[1].topology_paths,
                    explanation=(
                        "Heuristic support 100.00/100; uncalibrated confidence 1.0000. "
                        "Status AMBIGUOUS; reason TIE_OR_MARGIN."
                    ),
                )
            )
        hypotheses = tuple(h_list)

    draft = RCAAnalysis.model_construct(
        schema_version="rca-analysis/1.0",
        analysis_id=aid,
        identity=ident,
        generation=generation,
        input=rca_input,
        context=ctx,
        candidates=tuple(
            sorted(candidates, key=lambda c: (str(c.service_id), c.category))
        ),
        scores=scores,
        hypotheses=hypotheses,
        runner_up_candidate_id=ru_cid,
        runner_up_score=ru_score,
        runner_up_reason=ru_reason,
        status=status,
        reason=reason,
        truncated=truncated,
        failures=failures,
        result_fingerprint=_hex64("0"),
    )
    analysis = RCAAnalysis(
        analysis_id=aid,
        identity=ident,
        generation=generation,
        input=rca_input,
        context=ctx,
        candidates=candidates,
        scores=scores,
        hypotheses=hypotheses,
        runner_up_candidate_id=ru_cid,
        runner_up_score=ru_score,
        runner_up_reason=ru_reason,  # type: ignore[arg-type]
        status=status,
        reason=reason,
        truncated=truncated,
        failures=failures,
        result_fingerprint=compute_result_fingerprint(draft),
    )
    return rca_input, ctx, analysis


async def _seed_analysis_rows(
    admin_conn: asyncpg.Connection,
    *,
    rca_input: RCAInput,
    ctx: RCAContextSnapshot,
    analysis: RCAAnalysis,
    commit_result: bool = True,
    supersede_prev: tuple[UUID, int, int, SupersessionReason] | None = None,
    update_target: bool = True,
    registered_at: datetime | None = None,
    committed_at: datetime | None = None,
) -> None:
    """Seed authentic canonical RCA rows via admin_conn respecting all PG CHECKs/FKs/triggers."""
    reg_ts = registered_at or _utc(180 + analysis.generation * 10)
    com_ts = committed_at or (reg_ts + timedelta(seconds=5))
    ident = analysis.identity
    tid = ident.tenant_id
    inc_id = ident.incident_id
    rev_dec = Decimal(ident.incident_revision)
    gen_dec = Decimal(analysis.generation)

    async with admin_conn.transaction():
        await admin_conn.execute(
            "SELECT set_config('app.current_tenant_id', $1, true)",
            str(tid),
        )
        await admin_conn.execute(
            """
            INSERT INTO rca_context_snapshots (
                tenant_id, incident_id, incident_revision, context_fingerprint,
                schema_version, environment, incident_revision_fingerprint,
                handoff_fingerprint, evidence_count, provider_count,
                context_payload, created_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            ON CONFLICT DO NOTHING
            """,
            tid,
            inc_id,
            rev_dec,
            ctx.context_fingerprint,
            ctx.schema_version,
            ident.environment,
            ident.incident_revision_fingerprint,
            ident.handoff_fingerprint,
            len(ctx.evidence),
            len(ctx.providers),
            serialize_rca_contract(ctx),
            reg_ts,
        )
        await admin_conn.execute(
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
            tid,
            ident.environment,
            inc_id,
            rev_dec,
            ident.incident_revision_fingerprint,
            ident.handoff_fingerprint,
            ident.context_fingerprint,
            ident.policy_fingerprint,
            ident.algorithm_version,
            ident.executed_source_bundle_sha256,
            analysis.analysis_id,
            gen_dec,
            rca_input.source.handoff_id,
            rca_input.execution.policy_version,
            rca_input.execution.code_revision,
            rca_input.schema_version,
            serialize_rca_contract(rca_input),
            reg_ts,
        )

        if supersede_prev is not None:
            prev_aid, prev_rev, prev_gen, sup_reason = supersede_prev
            await admin_conn.execute(
                """
                INSERT INTO rca_analysis_supersessions (
                    tenant_id, incident_id, superseded_analysis_id,
                    superseded_incident_revision, superseded_generation,
                    superseded_by_analysis_id, superseding_incident_revision,
                    superseding_generation, supersession_reason, superseded_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                """,
                tid,
                inc_id,
                prev_aid,
                Decimal(prev_rev),
                Decimal(prev_gen),
                analysis.analysis_id,
                rev_dec,
                gen_dec,
                sup_reason.value,
                reg_ts,
            )

        if update_target:
            existing_target = await admin_conn.fetchrow(
                "SELECT last_allocated_generation FROM rca_incident_targets WHERE tenant_id = $1 AND incident_id = $2",
                tid,
                inc_id,
            )
            if existing_target is None:
                await admin_conn.execute(
                    """
                    INSERT INTO rca_incident_targets (
                        tenant_id, incident_id, created_at,
                        last_allocated_generation, current_incident_revision,
                        current_generation, current_analysis_id,
                        current_lifecycle_state, updated_at
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending_result', $3)
                    """,
                    tid,
                    inc_id,
                    reg_ts,
                    gen_dec,
                    rev_dec,
                    gen_dec,
                    analysis.analysis_id,
                )
            else:
                await admin_conn.execute(
                    """
                    UPDATE rca_incident_targets
                    SET last_allocated_generation = GREATEST(last_allocated_generation, $3),
                        current_incident_revision = $4,
                        current_generation = $5,
                        current_analysis_id = $6,
                        current_lifecycle_state = 'pending_result',
                        updated_at = GREATEST(updated_at, $7)
                    WHERE tenant_id = $1 AND incident_id = $2
                    """,
                    tid,
                    inc_id,
                    gen_dec,
                    rev_dec,
                    gen_dec,
                    analysis.analysis_id,
                    reg_ts,
                )

        if commit_result:
            await admin_conn.execute(
                """
                INSERT INTO rca_analysis_results (
                    tenant_id, analysis_id, schema_version, status, reason,
                    truncated, hypothesis_count, result_fingerprint,
                    analysis_payload, committed_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                """,
                tid,
                analysis.analysis_id,
                analysis.schema_version,
                analysis.status.value,
                analysis.reason.value if analysis.reason is not None else None,
                analysis.truncated,
                len(analysis.hypotheses),
                analysis.result_fingerprint,
                serialize_rca_contract(analysis),
                com_ts,
            )
            if update_target:
                lc = (
                    TargetLifecycleState.TERMINAL_FAILED.value
                    if analysis.status is AnalysisStatus.FAILED
                    else TargetLifecycleState.COMPLETED.value
                )
                await admin_conn.execute(
                    """
                    UPDATE rca_incident_targets
                    SET current_lifecycle_state = $3,
                        updated_at = GREATEST(updated_at, $4)
                    WHERE tenant_id = $1 AND incident_id = $2
                    """,
                    tid,
                    inc_id,
                    lc,
                    com_ts,
                )


async def _advance_incident_revision(
    admin_conn: asyncpg.Connection,
    *,
    tenant_id: UUID,
    incident_id: UUID,
    new_revision: int,
    seed_intent: bool = True,
) -> None:
    """Advance Phase 4 incidents.revision (and optionally incident_publication_intents)."""
    t0 = _utc(0)
    rev_fp = _hex64("a")
    async with admin_conn.transaction():
        await admin_conn.execute(
            "SELECT set_config('app.current_tenant_id', $1, true)",
            str(tenant_id),
        )
        await admin_conn.execute(
            """
            UPDATE incidents
            SET revision = $3, updated_at = GREATEST(updated_at, $4)
            WHERE tenant_id = $1 AND incident_id = $2
            """,
            tenant_id,
            incident_id,
            Decimal(new_revision),
            _utc(new_revision * 10),
        )
        if seed_intent:
            payload = json.dumps(
                {
                    "incident_id": str(incident_id),
                    "tenant_id": str(tenant_id),
                    "revision": new_revision,
                    "frozen": True,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            await admin_conn.execute(
                """
                INSERT INTO incident_publication_intents (
                    tenant_id, incident_id, revision, schema_version,
                    revision_fingerprint, intent_time, aggregate_payload
                ) VALUES ($1, $2, $3, '1.2', $4, $5, $6)
                ON CONFLICT DO NOTHING
                """,
                tenant_id,
                incident_id,
                Decimal(new_revision),
                rev_fp,
                t0,
                payload,
            )


@pytest_asyncio.fixture(scope="module")
async def pg_read_env() -> AsyncGenerator[dict[str, Any], None]:
    """Provision disposable PG 16 DB, Alembic 20261207_0004, writer role, and SELECT-only read role."""
    admin_dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_rca_rq1_{suffix}"
    writer_role = f"rca_rq1_writer_{suffix}"
    reader_role = f"rca_rq1_reader_{suffix}"
    writer_pwd = secrets.token_hex(16)
    reader_pwd = secrets.token_hex(16)

    maint_conn = await asyncpg.connect(admin_dsn)
    try:
        await maint_conn.execute(f'CREATE DATABASE "{db_name}"')
        await maint_conn.execute(
            f"CREATE ROLE \"{writer_role}\" LOGIN PASSWORD '{writer_pwd}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
        )
        await maint_conn.execute(
            f"CREATE ROLE \"{reader_role}\" LOGIN PASSWORD '{reader_pwd}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
        )
    finally:
        await maint_conn.close()

    admin_db_dsn = _replace_db_in_dsn(admin_dsn, db_name=db_name)
    admin_async_url = _replace_db_in_dsn(
        admin_dsn, db_name=db_name, asyncpg_scheme=True
    )
    writer_async_url = _replace_db_in_dsn(
        admin_dsn,
        db_name=db_name,
        user=writer_role,
        password=writer_pwd,
        asyncpg_scheme=True,
    )
    reader_async_url = _replace_db_in_dsn(
        admin_dsn,
        db_name=db_name,
        user=reader_role,
        password=reader_pwd,
        asyncpg_scheme=True,
    )

    res = _run_alembic(admin_async_url, "upgrade", "head")
    assert res.returncode == 0, f"Alembic upgrade failed: {res.stderr}\n{res.stdout}"

    admin_conn = await asyncpg.connect(admin_db_dsn)
    await grant_rca_runtime_privileges(
        admin_conn, db_name=db_name, role_name=writer_role
    )
    await grant_rca_readonly_privileges(
        admin_conn, db_name=db_name, role_name=reader_role
    )

    writer_engine = create_async_engine(writer_async_url, pool_size=8, max_overflow=4)
    reader_engine = create_async_engine(reader_async_url, pool_size=12, max_overflow=6)
    admin_engine = create_async_engine(admin_async_url, pool_size=4, max_overflow=2)

    writer_sf = async_sessionmaker(writer_engine, expire_on_commit=False)
    reader_sf = async_sessionmaker(reader_engine, expire_on_commit=False)
    admin_sf = async_sessionmaker(admin_engine, expire_on_commit=False)

    try:
        yield {
            "admin_conn": admin_conn,
            "writer_sf": writer_sf,
            "reader_sf": reader_sf,
            "admin_sf": admin_sf,
            "reader_engine": reader_engine,
            "read_service": rs.RCAReadService(reader_sf),
            "write_service": RCAPersistenceService(writer_sf),
        }
    finally:
        await writer_engine.dispose()
        await reader_engine.dispose()
        await admin_engine.dispose()
        await admin_conn.close()
        cleanup_conn = await asyncpg.connect(admin_dsn)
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
            await cleanup_conn.execute(f'DROP ROLE IF EXISTS "{writer_role}"')
            await cleanup_conn.execute(f'DROP ROLE IF EXISTS "{reader_role}"')
        finally:
            await cleanup_conn.close()


async def test_f22_current_exact_revision_historical_supersession_and_pending_fallbacks(
    pg_read_env: dict[str, Any],
) -> None:
    """F22, P510-01..04, P510-07, P510-09, N510-01..04, N510-14, N510-16."""
    admin_conn: asyncpg.Connection = pg_read_env["admin_conn"]
    svc: rs.RCAReadService = pg_read_env["read_service"]
    await _truncate_rca_tables(admin_conn)

    inc_id = UUID("10101010-1010-4010-8010-101010101001")
    inc_other = UUID("10101010-1010-4010-8010-101010101002")
    await _ensure_incident_seeded(
        admin_conn,
        tenant_id=TENANT_A,
        slug="tenant-a-rq1",
        incident_id=inc_id,
        revisions=(1,),
        environment=ENV_PROD,
    )
    await _ensure_incident_seeded(
        admin_conn,
        tenant_id=TENANT_A,
        slug="tenant-a-rq1",
        incident_id=inc_other,
        revisions=(1,),
        environment=ENV_PROD,
    )
    auth = _make_auth(tenant_id=TENANT_A, environment=ENV_PROD)

    # P510-07(a): Existing incident with 0 registrations -> NO_ANALYSIS_REGISTERED
    p0 = await svc.read_current_incident_rca(
        query=rc.CurrentIncidentRCAQuery(incident_id=inc_id),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert p0.resolution_state is rc.ReadResolutionState.PENDING_ANALYSIS
    assert p0.pending_reason is rc.PendingAnalysisReason.NO_ANALYSIS_REGISTERED
    assert p0.is_current is False and p0.selected_analysis_id is None

    # Seed Rev 1 Gen 1 COMPLETE
    inp1, ctx1, a1 = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_id,
        incident_revision=1,
        generation=1,
        status=AnalysisStatus.COMPLETE,
        policy_fp=_hex64("d"),
    )
    await _seed_analysis_rows(admin_conn, rca_input=inp1, ctx=ctx1, analysis=a1)

    # P510-01 & F22: Current & exact-revision reads return COMPLETE
    cur1 = await svc.read_current_incident_rca(
        query=rc.CurrentIncidentRCAQuery(incident_id=inc_id),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert cur1.resolution_state is rc.ReadResolutionState.AVAILABLE
    assert cur1.selection_mode is rc.ReadSelectionMode.CURRENT
    assert cur1.analysis_status is AnalysisStatus.COMPLETE
    assert cur1.is_current is True and cur1.is_latest_for_revision is True
    assert cur1.phase6_handoff_eligible is True

    f22 = await svc.read_incident_revision_rca(
        query=rc.ExactRevisionRCAQuery(incident_id=inc_id, incident_revision=1),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert f22.selection_mode is rc.ReadSelectionMode.EXACT_REVISION
    assert f22.selected_analysis_id == a1.analysis_id
    assert f22.result_fingerprint == a1.result_fingerprint

    # N510-14: Future revision auth_rev + 1 -> REVISION_NOT_FOUND
    nf_rev = await svc.read_incident_revision_rca(
        query=rc.ExactRevisionRCAQuery(incident_id=inc_id, incident_revision=2),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert nf_rev.resolution_state is rc.ReadResolutionState.REVISION_NOT_FOUND

    # N510-02 & N510-03: Register Rev 1 Gen 2 PENDING (uncommitted) -> NEVER falls back to Gen 1
    inp2, ctx2, a2 = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_id,
        incident_revision=1,
        generation=2,
        status=AnalysisStatus.FAILED,
        reason=DispositionReason.PROCESSING_FAILURE,
        policy_fp=_hex64("f"),
        failures=(
            RCAFailure(
                stage="SCORING", code=FailureCode.SCORING_FAILURE, recoverable=False
            ),
        ),
    )
    await _seed_analysis_rows(
        admin_conn,
        rca_input=inp2,
        ctx=ctx2,
        analysis=a2,
        commit_result=False,
        supersede_prev=(a1.analysis_id, 1, 1, SupersessionReason.AUTHORIZED_REANALYSIS),
    )
    cur_p2 = await svc.read_current_incident_rca(
        query=rc.CurrentIncidentRCAQuery(incident_id=inc_id),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert cur_p2.resolution_state is rc.ReadResolutionState.PENDING_ANALYSIS
    assert cur_p2.pending_reason is rc.PendingAnalysisReason.RESULT_NOT_COMMITTED
    assert cur_p2.selected_analysis_id == a2.analysis_id
    assert cur_p2.selected_generation == 2 and cur_p2.is_current is True
    assert cur_p2.analysis_status is None and cur_p2.hypotheses == ()

    rev_p2 = await svc.read_incident_revision_rca(
        query=rc.ExactRevisionRCAQuery(incident_id=inc_id, incident_revision=1),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert rev_p2.resolution_state is rc.ReadResolutionState.PENDING_ANALYSIS
    assert rev_p2.selected_analysis_id == a2.analysis_id

    # N510-04 & P510-09: Commit Gen 2 terminal FAILED -> NEVER falls back to Gen 1 COMPLETE
    async with admin_conn.transaction():
        await admin_conn.execute(
            "SELECT set_config('app.current_tenant_id', $1, true)", str(TENANT_A)
        )
        com_ts = _utc(260)
        await admin_conn.execute(
            """
            INSERT INTO rca_analysis_results (
                tenant_id, analysis_id, schema_version, status, reason,
                truncated, hypothesis_count, result_fingerprint,
                analysis_payload, committed_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            """,
            TENANT_A,
            a2.analysis_id,
            a2.schema_version,
            a2.status.value,
            a2.reason.value if a2.reason else None,
            a2.truncated,
            0,
            a2.result_fingerprint,
            serialize_rca_contract(a2),
            com_ts,
        )
        await admin_conn.execute(
            """
            UPDATE rca_incident_targets
            SET current_lifecycle_state = 'terminal_failed',
                updated_at = GREATEST(updated_at, $3)
            WHERE tenant_id = $1 AND incident_id = $2
            """,
            TENANT_A,
            inc_id,
            com_ts,
        )

    cur_fail = await svc.read_current_incident_rca(
        query=rc.CurrentIncidentRCAQuery(incident_id=inc_id),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert cur_fail.resolution_state is rc.ReadResolutionState.TERMINAL_FAILED
    assert cur_fail.analysis_status is AnalysisStatus.FAILED
    assert cur_fail.selected_generation == 2
    assert cur_fail.phase6_handoff_eligible is False

    # N510-01: Advance Phase 4 to Rev 2 (and Rev 3 leaving Rev 2 unanchored gap!)
    await _advance_incident_revision(
        admin_conn,
        tenant_id=TENANT_A,
        incident_id=inc_id,
        new_revision=2,
        seed_intent=False,
    )
    cur_newer = await svc.read_current_incident_rca(
        query=rc.CurrentIncidentRCAQuery(incident_id=inc_id),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert cur_newer.resolution_state is rc.ReadResolutionState.PENDING_ANALYSIS
    assert cur_newer.pending_reason is rc.PendingAnalysisReason.NEWER_REVISION_PENDING
    assert cur_newer.authoritative_incident_revision == 2
    assert cur_newer.is_current is False and cur_newer.selected_analysis_id is None

    # Advance to Rev 3 (seeded intent), leaving Rev 2 unanchored gap -> REVISION_NOT_FOUND
    await _advance_incident_revision(
        admin_conn,
        tenant_id=TENANT_A,
        incident_id=inc_id,
        new_revision=3,
        seed_intent=True,
    )
    gap_rev = await svc.read_incident_revision_rca(
        query=rc.ExactRevisionRCAQuery(incident_id=inc_id, incident_revision=2),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert gap_rev.resolution_state is rc.ReadResolutionState.REVISION_NOT_FOUND

    # Seed Rev 3 Gen 3 COMPLETE superseding Gen 2
    inp3, ctx3, a3 = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_id,
        incident_revision=3,
        generation=3,
        status=AnalysisStatus.COMPLETE,
        policy_fp=_hex64("d"),
    )
    await _seed_analysis_rows(
        admin_conn,
        rca_input=inp3,
        ctx=ctx3,
        analysis=a3,
        supersede_prev=(
            a2.analysis_id,
            1,
            2,
            SupersessionReason.NEWER_INCIDENT_REVISION,
        ),
    )

    # P510-03 & P510-04: Historical reads of Gen 1 and Gen 2 preserve immutable status & supersession
    h1 = await svc.read_analysis(
        query=rc.HistoricalAnalysisQuery(
            analysis_id=a1.analysis_id, expected_incident_id=inc_id
        ),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert h1.selection_mode is rc.ReadSelectionMode.HISTORICAL_BY_ID
    assert h1.analysis_status is AnalysisStatus.COMPLETE
    assert h1.is_current is False and h1.is_latest_for_revision is False
    assert h1.is_superseded is True and h1.stale_due_to_newer_incident_revision is True
    assert h1.supersession is not None
    assert h1.supersession.superseded_by_analysis_id == a2.analysis_id
    assert (
        h1.supersession.supersession_reason is SupersessionReason.AUTHORIZED_REANALYSIS
    )

    h2 = await svc.read_analysis(
        query=rc.HistoricalAnalysisQuery(
            analysis_id=a2.analysis_id, expected_incident_id=inc_id
        ),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert h2.is_latest_for_revision is True and h2.is_superseded is True
    assert h2.supersession is not None
    assert h2.supersession.superseded_by_analysis_id == a3.analysis_id
    assert (
        h2.supersession.supersession_reason
        is SupersessionReason.NEWER_INCIDENT_REVISION
    )

    # N510-16: expected_incident_id mismatch raises RCAReadInputError(INCIDENT_MISMATCH)
    with pytest.raises(rc.RCAReadInputError) as exc_inc:
        await svc.read_analysis(
            query=rc.HistoricalAnalysisQuery(
                analysis_id=a1.analysis_id, expected_incident_id=inc_other
            ),
            auth_context=auth,
            authorization_verifier=_allow_all,
        )
    assert exc_inc.value.reason == "INCIDENT_MISMATCH"


async def test_p510_08_all_five_terminal_statuses_live_pg16(
    pg_read_env: dict[str, Any],
) -> None:
    """P510-08 (closes LIM-59-04 carry-forward): all 5 terminal statuses persisted & read live."""
    admin_conn: asyncpg.Connection = pg_read_env["admin_conn"]
    svc: rs.RCAReadService = pg_read_env["read_service"]
    auth = _make_auth(tenant_id=TENANT_A, environment=ENV_PROD)

    cases = (
        (
            UUID("10101010-1010-4010-8010-101010102001"),
            AnalysisStatus.COMPLETE,
            None,
            False,
            False,
            (),
            rc.ReadResolutionState.AVAILABLE,
            True,
        ),
        (
            UUID("10101010-1010-4010-8010-101010102002"),
            AnalysisStatus.AMBIGUOUS,
            DispositionReason.TIE_OR_MARGIN,
            True,
            False,
            (),
            rc.ReadResolutionState.AVAILABLE,
            True,
        ),
        (
            UUID("10101010-1010-4010-8010-101010102003"),
            AnalysisStatus.INSUFFICIENT_CONTEXT,
            DispositionReason.TRUNCATED,
            False,
            True,
            (),
            rc.ReadResolutionState.AVAILABLE,
            True,
        ),
        (
            UUID("10101010-1010-4010-8010-101010102004"),
            AnalysisStatus.PARTIAL_FAILURE,
            DispositionReason.PROVIDER_FAILURE,
            False,
            False,
            (
                RCAFailure(
                    stage="CONTEXT",
                    code=FailureCode.CONTEXT_FAILURE,
                    recoverable=False,
                ),
            ),
            rc.ReadResolutionState.AVAILABLE,
            False,
        ),
        (
            UUID("10101010-1010-4010-8010-101010102005"),
            AnalysisStatus.FAILED,
            DispositionReason.PROCESSING_FAILURE,
            False,
            False,
            (
                RCAFailure(
                    stage="SCORING",
                    code=FailureCode.SCORING_FAILURE,
                    recoverable=False,
                ),
            ),
            rc.ReadResolutionState.TERMINAL_FAILED,
            False,
        ),
    )

    for inc_id, status, reason, amb, trunc, fails, exp_state, exp_elig in cases:
        await _ensure_incident_seeded(
            admin_conn,
            tenant_id=TENANT_A,
            slug="tenant-a-rq1",
            incident_id=inc_id,
            revisions=(1,),
            environment=ENV_PROD,
        )
        inp, ctx, analysis = _build_domain_artifacts(
            tenant_id=TENANT_A,
            environment=ENV_PROD,
            incident_id=inc_id,
            incident_revision=1,
            generation=1,
            status=status,
            reason=reason,
            ambiguous=amb,
            truncated=trunc,
            failures=fails,
        )
        await _seed_analysis_rows(admin_conn, rca_input=inp, ctx=ctx, analysis=analysis)

        view = await svc.read_current_incident_rca(
            query=rc.CurrentIncidentRCAQuery(incident_id=inc_id),
            auth_context=auth,
            authorization_verifier=_allow_all,
        )
        assert view.resolution_state is exp_state
        assert view.analysis_status is status
        assert view.disposition_reason is reason
        assert view.truncated is trunc
        assert view.phase6_handoff_eligible is exp_elig


async def test_p510_05_06_10_11_history_and_evidence_keyset_pagination_and_cursor_binding(
    pg_read_env: dict[str, Any],
) -> None:
    """P510-05/06/10/11 & N510-13: history keyset pagination (5 gens / 3 revs) & 70-item evidence pagination."""
    admin_conn: asyncpg.Connection = pg_read_env["admin_conn"]
    svc: rs.RCAReadService = pg_read_env["read_service"]
    auth_a = _make_auth(tenant_id=TENANT_A, environment=ENV_PROD)
    auth_b = _make_auth(tenant_id=TENANT_B, environment=ENV_PROD)

    inc_hist = UUID("10101010-1010-4010-8010-101010103001")
    inc_empty = UUID("10101010-1010-4010-8010-101010103002")
    await _ensure_incident_seeded(
        admin_conn,
        tenant_id=TENANT_A,
        slug="tenant-a-rq1",
        incident_id=inc_hist,
        revisions=(1, 2, 3),
        environment=ENV_PROD,
    )
    await _ensure_incident_seeded(
        admin_conn,
        tenant_id=TENANT_A,
        slug="tenant-a-rq1",
        incident_id=inc_empty,
        revisions=(1,),
        environment=ENV_PROD,
    )

    # Seed 5 generations across 3 revisions:
    # Rev 1 Gen 1 (COMPLETE, 70 evidence items, superseded by Gen 2)
    # Rev 1 Gen 2 (AMBIGUOUS, superseded by Gen 3)
    # Rev 2 Gen 3 (INSUFFICIENT_CONTEXT, superseded by Gen 4)
    # Rev 2 Gen 4 (FAILED, superseded by Gen 5)
    # Rev 3 Gen 5 (PENDING / uncommitted)
    specs = [
        (
            1,
            1,
            AnalysisStatus.COMPLETE,
            None,
            _hex64("1"),
            False,
            False,
            (),
            70,
            True,
            None,
        ),
        (
            1,
            2,
            AnalysisStatus.AMBIGUOUS,
            DispositionReason.TIE_OR_MARGIN,
            _hex64("2"),
            True,
            False,
            (),
            4,
            True,
            SupersessionReason.AUTHORIZED_REANALYSIS,
        ),
        (
            2,
            3,
            AnalysisStatus.INSUFFICIENT_CONTEXT,
            DispositionReason.TRUNCATED,
            _hex64("3"),
            False,
            True,
            (),
            4,
            True,
            SupersessionReason.NEWER_INCIDENT_REVISION,
        ),
        (
            2,
            4,
            AnalysisStatus.FAILED,
            DispositionReason.PROCESSING_FAILURE,
            _hex64("4"),
            False,
            False,
            (
                RCAFailure(
                    stage="SCORING", code=FailureCode.SCORING_FAILURE, recoverable=False
                ),
            ),
            4,
            True,
            SupersessionReason.AUTHORIZED_REANALYSIS,
        ),
        (
            3,
            5,
            AnalysisStatus.COMPLETE,
            None,
            _hex64("5"),
            False,
            False,
            (),
            4,
            False,
            SupersessionReason.NEWER_INCIDENT_REVISION,
        ),
    ]
    seeded_ids: list[UUID] = []
    prev_meta: tuple[UUID, int, int] | None = None
    for rev, gen, st, rsn, pfp, amb, trunc, fails, ev_n, commit_flag, sup_rsn in specs:
        inp, ctx, an = _build_domain_artifacts(
            tenant_id=TENANT_A,
            environment=ENV_PROD,
            incident_id=inc_hist,
            incident_revision=rev,
            generation=gen,
            status=st,
            reason=rsn,
            policy_fp=pfp,
            ambiguous=amb,
            truncated=trunc,
            failures=fails,
            evidence_count=ev_n,
        )
        sup_arg = (
            (prev_meta[0], prev_meta[1], prev_meta[2], sup_rsn)
            if (prev_meta is not None and sup_rsn is not None)
            else None
        )
        await _seed_analysis_rows(
            admin_conn,
            rca_input=inp,
            ctx=ctx,
            analysis=an,
            commit_result=commit_flag,
            supersede_prev=sup_arg,
        )
        seeded_ids.append(an.analysis_id)
        prev_meta = (an.analysis_id, rev, gen)

    # P510-05: Traverse all 5 generations with varying page_size (2 -> 1 -> 2)
    collected: list[rc.RCAHistoryItemView] = []
    cursor: str | None = None
    for ps in (2, 1, 2):
        page = await svc.list_incident_rca_history(
            query=rc.IncidentRCAHistoryQuery(
                incident_id=inc_hist, page_size=ps, cursor=cursor
            ),
            auth_context=auth_a,
            authorization_verifier=_allow_all,
        )
        assert page.resolution_state is rc.ReadResolutionState.AVAILABLE
        assert page.authoritative_incident_revision == 3
        collected.extend(page.items)
        cursor = page.next_cursor
    assert cursor is None
    assert [i.generation for i in collected] == [5, 4, 3, 2, 1]
    assert [i.incident_revision for i in collected] == [3, 2, 2, 1, 1]
    assert [i.stale_due_to_newer_incident_revision for i in collected] == [
        False,
        True,
        True,
        True,
        True,
    ]
    assert collected[0].resolution_state is rc.ReadResolutionState.PENDING_ANALYSIS

    # P510-06: Filtered history + empty existing incident control
    no_sup = await svc.list_incident_rca_history(
        query=rc.IncidentRCAHistoryQuery(
            incident_id=inc_hist, include_superseded=False
        ),
        auth_context=auth_a,
        authorization_verifier=_allow_all,
    )
    assert [i.generation for i in no_sup.items] == [5]

    only_complete = await svc.list_incident_rca_history(
        query=rc.IncidentRCAHistoryQuery(
            incident_id=inc_hist,
            status_filter=(AnalysisStatus.COMPLETE,),
        ),
        auth_context=auth_a,
        authorization_verifier=_allow_all,
    )
    assert [i.generation for i in only_complete.items] == [1]

    no_pending = await svc.list_incident_rca_history(
        query=rc.IncidentRCAHistoryQuery(incident_id=inc_hist, include_pending=False),
        auth_context=auth_a,
        authorization_verifier=_allow_all,
    )
    assert [i.generation for i in no_pending.items] == [4, 3, 2, 1]

    empty_page = await svc.list_incident_rca_history(
        query=rc.IncidentRCAHistoryQuery(incident_id=inc_empty),
        auth_context=auth_a,
        authorization_verifier=_allow_all,
    )
    assert empty_page.resolution_state is rc.ReadResolutionState.AVAILABLE
    assert empty_page.items == () and empty_page.authoritative_incident_revision == 1

    # P510-10: 70-item evidence pagination (25 -> 25 -> 20) + pending/absent controls
    aid_70 = seeded_ids[0]
    aid_pending = seeded_ids[4]
    ev_collected: list[rc.RCAEvidenceItemView] = []
    ev_cur: str | None = None
    first_ev_cur: str | None = None
    for exp_len in (25, 25, 20):
        ep = await svc.read_analysis_evidence_page(
            query=rc.AnalysisEvidencePageQuery(
                analysis_id=aid_70, page_size=25, cursor=ev_cur
            ),
            auth_context=auth_a,
            authorization_verifier=_allow_all,
        )
        assert ep.resolution_state is rc.ReadResolutionState.AVAILABLE
        assert ep.total_count == 70
        assert len(ep.items) == exp_len
        ev_collected.extend(ep.items)
        if first_ev_cur is None:
            first_ev_cur = ep.next_cursor
        ev_cur = ep.next_cursor
    assert ev_cur is None and first_ev_cur is not None
    ev_ids = [str(item.evidence_id) for item in ev_collected]
    assert len(ev_ids) == 70 and ev_ids == sorted(set(ev_ids))

    # Pending & absent evidence pages
    ep_pending = await svc.read_analysis_evidence_page(
        query=rc.AnalysisEvidencePageQuery(analysis_id=aid_pending),
        auth_context=auth_a,
        authorization_verifier=_allow_all,
    )
    assert ep_pending.resolution_state is rc.ReadResolutionState.PENDING_ANALYSIS
    assert ep_pending.items == () and ep_pending.total_count == 0

    ep_absent = await svc.read_analysis_evidence_page(
        query=rc.AnalysisEvidencePageQuery(analysis_id=uuid4()),
        auth_context=auth_a,
        authorization_verifier=_allow_all,
    )
    assert ep_absent.resolution_state is rc.ReadResolutionState.ANALYSIS_NOT_FOUND

    # P510-11: Role & source filters
    cid_db = derive_candidate_id(SVC_DB, "connection_exhaustion")
    ep_sup = await svc.read_analysis_evidence_page(
        query=rc.AnalysisEvidencePageQuery(
            analysis_id=aid_70,
            role_filter=rc.EvidenceRoleFilter.SUPPORTING,
            candidate_id=cid_db,
            source_filter=(rc.EvidenceSourceKind.METRIC,),
        ),
        auth_context=auth_a,
        authorization_verifier=_allow_all,
    )
    assert ep_sup.total_count == 1
    assert cid_db in ep_sup.items[0].supporting_candidate_ids

    # N510-13: Replaying Tenant A's valid EVIDENCE cursor under Tenant B or changed filter rejects
    with pytest.raises(rc.RCAReadCursorError) as exc_b:
        await svc.read_analysis_evidence_page(
            query=rc.AnalysisEvidencePageQuery(analysis_id=aid_70, cursor=first_ev_cur),
            auth_context=auth_b,
            authorization_verifier=_allow_all,
        )
    assert exc_b.value.error_code is rc.ReadErrorCode.CURSOR_BINDING_MISMATCH

    with pytest.raises(rc.RCAReadCursorError) as exc_filt:
        await svc.read_analysis_evidence_page(
            query=rc.AnalysisEvidencePageQuery(
                analysis_id=aid_70,
                role_filter=rc.EvidenceRoleFilter.SUPPORTING,
                cursor=first_ev_cur,
            ),
            auth_context=auth_a,
            authorization_verifier=_allow_all,
        )
    assert exc_filt.value.error_code is rc.ReadErrorCode.CURSOR_BINDING_MISMATCH


async def test_f23_p510_13_14_n510_06_07_15_19_isolation_readonly_corruption_and_zero_mutation(
    pg_read_env: dict[str, Any],
) -> None:
    """F23, P510-13/14, N510-06/07/15/19: RLS + env isolation, role/isolation/RO guards, corruption, 13-table SHA-256."""
    admin_conn: asyncpg.Connection = pg_read_env["admin_conn"]
    svc: rs.RCAReadService = pg_read_env["read_service"]
    reader_sf: async_sessionmaker[AsyncSession] = pg_read_env["reader_sf"]
    admin_sf: async_sessionmaker[AsyncSession] = pg_read_env["admin_sf"]
    reader_engine = pg_read_env["reader_engine"]

    inc_a_prod = UUID("10101010-1010-4010-8010-101010104001")
    inc_b_prod = UUID("10101010-1010-4010-8010-101010104002")
    await _ensure_incident_seeded(
        admin_conn,
        tenant_id=TENANT_A,
        slug="tenant-a-rq1",
        incident_id=inc_a_prod,
        revisions=(1,),
        environment=ENV_PROD,
    )
    await _ensure_incident_seeded(
        admin_conn,
        tenant_id=TENANT_B,
        slug="tenant-b-rq1",
        incident_id=inc_b_prod,
        revisions=(1,),
        environment=ENV_PROD,
    )
    inp_a, ctx_a, a_a = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_a_prod,
        incident_revision=1,
        generation=1,
    )
    await _seed_analysis_rows(admin_conn, rca_input=inp_a, ctx=ctx_a, analysis=a_a)

    # P510-14: Capture 13-table SHA-256 snapshot BEFORE running all read methods
    before_hashes = await _hash_all_13_tables(admin_conn)

    auth_a_prod = _make_auth(tenant_id=TENANT_A, environment=ENV_PROD)
    auth_a_staging = _make_auth(tenant_id=TENANT_A, environment=ENV_STAGING)
    auth_b_prod = _make_auth(tenant_id=TENANT_B, environment=ENV_PROD)

    # Positive Tenant A prod read succeeds
    ok = await svc.read_current_incident_rca(
        query=rc.CurrentIncidentRCAQuery(incident_id=inc_a_prod),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert ok.resolution_state is rc.ReadResolutionState.AVAILABLE

    # N510-06 & N510-07 & F23: Cross-tenant (Tenant B) and cross-environment (staging) return identical absence
    for alien_auth in (auth_b_prod, auth_a_staging):
        r_cur = await svc.read_current_incident_rca(
            query=rc.CurrentIncidentRCAQuery(incident_id=inc_a_prod),
            auth_context=alien_auth,
            authorization_verifier=_allow_all,
        )
        assert r_cur.resolution_state is rc.ReadResolutionState.INCIDENT_NOT_FOUND
        r_rev = await svc.read_incident_revision_rca(
            query=rc.ExactRevisionRCAQuery(incident_id=inc_a_prod, incident_revision=1),
            auth_context=alien_auth,
            authorization_verifier=_allow_all,
        )
        assert r_rev.resolution_state is rc.ReadResolutionState.INCIDENT_NOT_FOUND
        r_aid = await svc.read_analysis(
            query=rc.HistoricalAnalysisQuery(analysis_id=a_a.analysis_id),
            auth_context=alien_auth,
            authorization_verifier=_allow_all,
        )
        assert r_aid.resolution_state is rc.ReadResolutionState.ANALYSIS_NOT_FOUND
        r_hist = await svc.list_incident_rca_history(
            query=rc.IncidentRCAHistoryQuery(incident_id=inc_a_prod),
            auth_context=alien_auth,
            authorization_verifier=_allow_all,
        )
        assert r_hist.resolution_state is rc.ReadResolutionState.INCIDENT_NOT_FOUND
        r_ev = await svc.read_analysis_evidence_page(
            query=rc.AnalysisEvidencePageQuery(analysis_id=a_a.analysis_id),
            auth_context=alien_auth,
            authorization_verifier=_allow_all,
        )
        assert r_ev.resolution_state is rc.ReadResolutionState.ANALYSIS_NOT_FOUND

    # P510-14: Verify exact 13-table SHA-256 zero-mutation parity
    after_hashes = await _hash_all_13_tables(admin_conn)
    assert after_hashes == before_hashes

    # N510-15a: Superuser/BYPASSRLS role rejected by RCAReadService
    admin_svc = rs.RCAReadService(admin_sf)
    with pytest.raises(rc.RCAReadTenantError) as exc_su:
        await admin_svc.read_current_incident_rca(
            query=rc.CurrentIncidentRCAQuery(incident_id=inc_a_prod),
            auth_context=auth_a_prod,
            authorization_verifier=_allow_all,
        )
    assert exc_su.value.reason == "PRIVILEGED_RUNTIME_ROLE"

    # N510-15b: REPEATABLE READ isolation rejected
    async with reader_engine.connect() as conn:
        rr_conn = await conn.execution_options(isolation_level="REPEATABLE READ")
        async with AsyncSession(bind=rr_conn, expire_on_commit=False) as session:
            async with session.begin():
                repo = rr.SqlAlchemyRCAReadRepository(session, TENANT_A, ENV_PROD)
                with pytest.raises(rc.RCAReadTenantError) as exc_iso:
                    await repo.enforce_read_only_transaction()
                assert exc_iso.value.reason == "INVALID_ISOLATION_LEVEL"

    # N510-15c: Calling query without enforce_read_only_transaction() rejected (READ_ONLY_MODE_REQUIRED)
    async with reader_sf() as session:
        async with session.begin():
            repo = rr.SqlAlchemyRCAReadRepository(session, TENANT_A, ENV_PROD)
            with pytest.raises(rc.RCAReadTenantError) as exc_ro:
                await repo.load_current_incident_rca(incident_id=inc_a_prod)
            assert exc_ro.value.reason == "READ_ONLY_MODE_REQUIRED"

    # N510-15d: Write SQL inside SET TRANSACTION READ ONLY fails with SQLSTATE 25006 -> RCAReadTenantError
    async with reader_sf() as session:
        async with session.begin():
            repo = rr.SqlAlchemyRCAReadRepository(session, TENANT_A, ENV_PROD)
            await repo.enforce_read_only_transaction()
            try:
                await session.execute(
                    text("DELETE FROM rca_analyses WHERE tenant_id = :tid"),
                    {"tid": TENANT_A},
                )
                pytest.fail("Write SQL inside READ ONLY transaction must fail")
            except Exception as exc:
                translated = rr.translate_rca_read_db_error(exc)
                assert isinstance(translated, rc.RCAReadTenantError)

    # N510-15e: Read role has ZERO SELECT access to rca_requests / rca_run_attempts (42501)
    for forbidden_tbl in ("rca_requests", "rca_run_attempts"):
        async with reader_sf() as session:
            async with session.begin():
                repo = rr.SqlAlchemyRCAReadRepository(session, TENANT_A, ENV_PROD)
                await repo.enforce_read_only_transaction()
                try:
                    await session.execute(text(f"SELECT count(*) FROM {forbidden_tbl}"))
                    pytest.fail(f"Read role must not have SELECT on {forbidden_tbl}")
                except Exception as exc:
                    translated = rr.translate_rca_read_db_error(exc)
                    assert isinstance(translated, rc.RCAReadTenantError)

    # N510-19: Admin-tampered analysis_payload & target revision > incidents.revision raise RCAReadCorruptionError
    inc_corrupt = UUID("10101010-1010-4010-8010-101010104099")
    await _ensure_incident_seeded(
        admin_conn,
        tenant_id=TENANT_A,
        slug="tenant-a-rq1",
        incident_id=inc_corrupt,
        revisions=(1, 2),
        environment=ENV_PROD,
    )
    inp_c, ctx_c, a_c = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_corrupt,
        incident_revision=2,
        generation=1,
    )
    await _seed_analysis_rows(admin_conn, rca_input=inp_c, ctx=ctx_c, analysis=a_c)
    # 1. Tamper rca_analysis_results.analysis_payload bytes (simulate storage corruption)
    async with admin_conn.transaction():
        await admin_conn.execute(
            "SELECT set_config('app.current_tenant_id', $1, true)", str(TENANT_A)
        )
        await admin_conn.execute(
            "ALTER TABLE rca_analysis_results DISABLE TRIGGER trg_rca_analysis_results_append"
        )
        await admin_conn.execute(
            """
            UPDATE rca_analysis_results
            SET analysis_payload = $3
            WHERE tenant_id = $1 AND analysis_id = $2
            """,
            TENANT_A,
            a_c.analysis_id,
            b'{"corrupted":true}',
        )
        await admin_conn.execute(
            "ALTER TABLE rca_analysis_results ENABLE TRIGGER trg_rca_analysis_results_append"
        )
    with pytest.raises(rc.RCAReadCorruptionError):
        await svc.read_current_incident_rca(
            query=rc.CurrentIncidentRCAQuery(incident_id=inc_corrupt),
            auth_context=auth_a_prod,
            authorization_verifier=_allow_all,
        )
    # 2. Restore payload and force target.current_incident_revision > incidents.revision
    async with admin_conn.transaction():
        await admin_conn.execute(
            "SELECT set_config('app.current_tenant_id', $1, true)", str(TENANT_A)
        )
        await admin_conn.execute(
            "ALTER TABLE rca_analysis_results DISABLE TRIGGER trg_rca_analysis_results_append"
        )
        await admin_conn.execute(
            """
            UPDATE rca_analysis_results
            SET analysis_payload = $3
            WHERE tenant_id = $1 AND analysis_id = $2
            """,
            TENANT_A,
            a_c.analysis_id,
            serialize_rca_contract(a_c),
        )
        await admin_conn.execute(
            "ALTER TABLE rca_analysis_results ENABLE TRIGGER trg_rca_analysis_results_append"
        )
        await admin_conn.execute("ALTER TABLE incidents DISABLE TRIGGER USER")
        await admin_conn.execute(
            "UPDATE incidents SET revision = 1 WHERE tenant_id = $1 AND incident_id = $2",
            TENANT_A,
            inc_corrupt,
        )
        await admin_conn.execute("ALTER TABLE incidents ENABLE TRIGGER USER")
    with pytest.raises(rc.RCAReadCorruptionError):
        await svc.read_current_incident_rca(
            query=rc.CurrentIncidentRCAQuery(incident_id=inc_corrupt),
            auth_context=auth_a_prod,
            authorization_verifier=_allow_all,
        )


async def test_exit_gate_7_concurrent_writes_never_produce_torn_revision_or_generation_mixture(
    pg_read_env: dict[str, Any],
) -> None:
    """Exit Gate 7: concurrent Phase 4 rev advance + Task 5.9 lifecycle commits never tear reads under READ COMMITTED."""
    admin_conn: asyncpg.Connection = pg_read_env["admin_conn"]
    read_svc: rs.RCAReadService = pg_read_env["read_service"]
    write_svc: RCAPersistenceService = pg_read_env["write_service"]

    inc_conc = UUID("10101010-1010-4010-8010-101010105001")
    await _ensure_incident_seeded(
        admin_conn,
        tenant_id=TENANT_A,
        slug="tenant-a-rq1",
        incident_id=inc_conc,
        revisions=(1,),
        environment=ENV_PROD,
    )
    auth = _make_auth(tenant_id=TENANT_A, environment=ENV_PROD)
    stop_event = asyncio.Event()
    observed_current_states: list[tuple[str, int | None, int | None, bool]] = []
    observed_history_counts: list[int] = []

    async def _run_delivery_lifecycle(rev: int, policy_ch: str) -> None:
        inp, ctx, _ = _build_domain_artifacts(
            tenant_id=TENANT_A,
            environment=ENV_PROD,
            incident_id=inc_conc,
            incident_revision=rev,
            generation=rev,
            status=AnalysisStatus.INSUFFICIENT_CONTEXT,
            reason=DispositionReason.NO_CANDIDATES,
            policy_fp=_hex64(policy_ch),
            evidence_count=0,
        )
        scope = CallerScopeBinding(
            trusted_tenant_id=TENANT_A,
            trusted_environment=ENV_PROD,
            expected_incident_id=inc_conc,
            expected_incident_revision=rev,
            expected_incident_revision_fingerprint=inp.source.incident_revision_fingerprint,
            expected_handoff_fingerprint=inp.source.handoff_fingerprint,
        )
        cmd = build_delivery_admission_command(
            publication_event_id=uuid4(), rca_input=inp
        )

        async def _compute(ci: AnalysisComputationInput) -> RCAAnalysis:
            reg = ci.analysis_registration
            draft = RCAAnalysis.model_construct(
                schema_version="rca-analysis/1.0",
                analysis_id=reg.analysis_id,
                identity=reg.identity,
                generation=reg.generation,
                input=reg.rca_input,
                context=ci.bound_context.context,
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
            return RCAAnalysis(
                analysis_id=reg.analysis_id,
                identity=reg.identity,
                generation=reg.generation,
                input=reg.rca_input,
                context=ci.bound_context.context,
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
                result_fingerprint=compute_result_fingerprint(draft),
            )

        async def _ctx_provider(_req: RCAInput) -> RCAContextSnapshot:
            return ctx

        await write_svc.execute_delivery_lifecycle(
            command=cmd,
            caller_scope=scope,
            context_provider=_ctx_provider,
            analysis_computer=_compute,
        )

    async def _writer() -> None:
        try:
            await _run_delivery_lifecycle(1, "a")
            for rev, ch in ((2, "b"), (3, "c"), (4, "d")):
                await _advance_incident_revision(
                    admin_conn,
                    tenant_id=TENANT_A,
                    incident_id=inc_conc,
                    new_revision=rev,
                    seed_intent=True,
                )
                await asyncio.sleep(0.01)
                await _run_delivery_lifecycle(rev, ch)
        finally:
            stop_event.set()

    async def _reader() -> None:
        while not stop_event.is_set():
            v_cur = await read_svc.read_current_incident_rca(
                query=rc.CurrentIncidentRCAQuery(incident_id=inc_conc),
                auth_context=auth,
                authorization_verifier=_allow_all,
            )
            # Round-trip enforces every single RCAAnalysisReadView invariant
            raw_v = rc.serialize_read_contract(v_cur)
            assert rc.deserialize_read_contract(raw_v, rc.RCAAnalysisReadView) == v_cur
            if v_cur.resolution_state is rc.ReadResolutionState.AVAILABLE:
                assert (
                    v_cur.selected_incident_revision
                    == v_cur.authoritative_incident_revision
                )
                assert v_cur.is_current is True and v_cur.is_superseded is False
                assert v_cur.stale_due_to_newer_incident_revision is False
            observed_current_states.append(
                (
                    v_cur.resolution_state.value,
                    v_cur.authoritative_incident_revision,
                    v_cur.selected_generation,
                    v_cur.is_current,
                )
            )

            h_page = await read_svc.list_incident_rca_history(
                query=rc.IncidentRCAHistoryQuery(incident_id=inc_conc, page_size=10),
                auth_context=auth,
                authorization_verifier=_allow_all,
            )
            raw_h = rc.serialize_read_contract(h_page)
            assert rc.deserialize_read_contract(raw_h, rc.RCAHistoryPage) == h_page
            assert h_page.authoritative_incident_revision is not None
            for item in h_page.items:
                assert item.incident_revision <= h_page.authoritative_incident_revision
                assert item.stale_due_to_newer_incident_revision == (
                    item.incident_revision < h_page.authoritative_incident_revision
                )
            observed_history_counts.append(len(h_page.items))

    await asyncio.gather(_writer(), _reader(), _reader())

    assert len(observed_current_states) >= 2
    assert len(observed_history_counts) >= 2

    # Final reconciled state must be Rev 4 Gen 4 AVAILABLE & current
    final_cur = await read_svc.read_current_incident_rca(
        query=rc.CurrentIncidentRCAQuery(incident_id=inc_conc),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert final_cur.resolution_state is rc.ReadResolutionState.AVAILABLE
    assert final_cur.authoritative_incident_revision == 4
    assert final_cur.selected_incident_revision == 4
    assert final_cur.selected_generation == 4
    assert final_cur.is_current is True


async def test_rq1_r1_direct_repository_role_isolation_cursor_and_terminal_failed_evidence(
    pg_read_env: dict[str, Any],
) -> None:
    """RQ1-R1: close RQ1-BLOCKING-01/02 and RQ1-NON-BLOCKING-01/02 on live PG 16."""
    admin_conn: asyncpg.Connection = pg_read_env["admin_conn"]
    svc: rs.RCAReadService = pg_read_env["read_service"]
    reader_sf: async_sessionmaker[AsyncSession] = pg_read_env["reader_sf"]
    admin_sf: async_sessionmaker[AsyncSession] = pg_read_env["admin_sf"]
    reader_engine = pg_read_env["reader_engine"]

    inc_r1 = UUID("10101010-1010-4010-8010-101010106001")
    inc_fail = UUID("10101010-1010-4010-8010-101010106002")
    await _ensure_incident_seeded(
        admin_conn,
        tenant_id=TENANT_A,
        slug="tenant-a-rq1",
        incident_id=inc_r1,
        revisions=(1,),
        environment=ENV_PROD,
    )
    await _ensure_incident_seeded(
        admin_conn,
        tenant_id=TENANT_A,
        slug="tenant-a-rq1",
        incident_id=inc_fail,
        revisions=(1,),
        environment=ENV_PROD,
    )
    inp1, ctx1, a1 = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_r1,
        incident_revision=1,
        generation=1,
    )
    await _seed_analysis_rows(admin_conn, rca_input=inp1, ctx=ctx1, analysis=a1)

    inpf, ctxf, af = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_fail,
        incident_revision=1,
        generation=1,
        status=AnalysisStatus.FAILED,
        reason=DispositionReason.PROCESSING_FAILURE,
        failures=(
            RCAFailure(
                stage="SCORING", code=FailureCode.SCORING_FAILURE, recoverable=False
            ),
        ),
    )
    await _seed_analysis_rows(admin_conn, rca_input=inpf, ctx=ctxf, analysis=af)

    # RQ1-BLOCKING-01a: direct repo call under SUPERUSER bypassing enforce_read_only_transaction rejects
    async with admin_sf() as session:
        async with session.begin():
            await session.execute(text("SET TRANSACTION READ ONLY"))
            await session.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(TENANT_A)},
            )
            repo = rr.SqlAlchemyRCAReadRepository(session, TENANT_A, ENV_PROD)
            with pytest.raises(rc.RCAReadTenantError) as exc_su:
                await repo.load_current_incident_rca(incident_id=inc_r1)
            assert exc_su.value.reason == "PRIVILEGED_RUNTIME_ROLE"

    # RQ1-BLOCKING-01b: direct repo call under REPEATABLE READ bypassing enforce_read_only_transaction rejects
    async with reader_engine.connect() as conn:
        rr_conn = await conn.execution_options(isolation_level="REPEATABLE READ")
        async with AsyncSession(bind=rr_conn, expire_on_commit=False) as session:
            async with session.begin():
                await session.execute(text("SET TRANSACTION READ ONLY"))
                await session.execute(
                    text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                    {"tid": str(TENANT_A)},
                )
                repo = rr.SqlAlchemyRCAReadRepository(session, TENANT_A, ENV_PROD)
                with pytest.raises(rc.RCAReadTenantError) as exc_iso:
                    await repo.load_current_incident_rca(incident_id=inc_r1)
                assert exc_iso.value.reason == "INVALID_ISOLATION_LEVEL"

    # RQ1-BLOCKING-02a: direct list_incident_analyses_page rejects forged query.cursor even when decoded_cursor=None
    async with reader_sf() as session:
        async with session.begin():
            repo = rr.SqlAlchemyRCAReadRepository(session, TENANT_A, ENV_PROD)
            await repo.enforce_read_only_transaction()
            with pytest.raises(rc.RCAReadCursorError):
                await repo.list_incident_analyses_page(
                    query=rc.IncidentRCAHistoryQuery(
                        incident_id=inc_r1, cursor="forged-cursor-value"
                    ),
                    decoded_cursor=None,
                )

    # RQ1-BLOCKING-02b: direct list_incident_analyses_page rejects foreign decoded_cursor binding
    async with reader_sf() as session:
        async with session.begin():
            repo = rr.SqlAlchemyRCAReadRepository(session, TENANT_A, ENV_PROD)
            await repo.enforce_read_only_transaction()
            bad_cur = rc.ReadQueryCursor(
                kind=rc.ReadCursorKind.HISTORY,
                query_binding_sha256="0" * 64,
                last_incident_revision=1,
                last_generation=1,
                last_analysis_id=a1.analysis_id,
            )
            with pytest.raises(rc.RCAReadCursorError) as exc_bind:
                await repo.list_incident_analyses_page(
                    query=rc.IncidentRCAHistoryQuery(incident_id=inc_r1),
                    decoded_cursor=bad_cur,
                )
            assert exc_bind.value.error_code is rc.ReadErrorCode.CURSOR_BINDING_MISMATCH

    # RQ1-NON-BLOCKING-02: read_analysis_evidence_page on TERMINAL_FAILED returns TERMINAL_FAILED with retained evidence
    auth = _make_auth(tenant_id=TENANT_A, environment=ENV_PROD)
    ev_fail = await svc.read_analysis_evidence_page(
        query=rc.AnalysisEvidencePageQuery(analysis_id=af.analysis_id),
        auth_context=auth,
        authorization_verifier=_allow_all,
    )
    assert ev_fail.resolution_state is rc.ReadResolutionState.TERMINAL_FAILED
    assert ev_fail.total_count == 4 and len(ev_fail.items) == 4
    assert ev_fail.result_fingerprint == af.result_fingerprint


async def test_h1_live_pg16_phase6_handoff_export_eligibility_opt_in_and_zero_mutation(
    pg_read_env: dict[str, Any],
) -> None:
    """H1 / P510-15/16, N510-06/18/20: live PG 16 detached handoff export under SELECT-only NOBYPASSRLS role."""
    admin_conn: asyncpg.Connection = pg_read_env["admin_conn"]
    svc: rs.RCAReadService = pg_read_env["read_service"]
    auth_a = _make_auth(tenant_id=TENANT_A, environment=ENV_PROD)
    auth_b = _make_auth(tenant_id=TENANT_B, environment=ENV_PROD)

    inc_h = UUID("10101010-1010-4010-8010-101010107001")
    inc_pf = UUID("10101010-1010-4010-8010-101010107002")
    await _ensure_incident_seeded(
        admin_conn,
        tenant_id=TENANT_A,
        slug="tenant-a-rq1",
        incident_id=inc_h,
        revisions=(1, 2),
        environment=ENV_PROD,
    )
    await _ensure_incident_seeded(
        admin_conn,
        tenant_id=TENANT_A,
        slug="tenant-a-rq1",
        incident_id=inc_pf,
        revisions=(1,),
        environment=ENV_PROD,
    )

    # Rev 1 Gen 1 COMPLETE -> superseded by Rev 2 Gen 2 AMBIGUOUS
    inp1, ctx1, a1 = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_h,
        incident_revision=1,
        generation=1,
        status=AnalysisStatus.COMPLETE,
        policy_fp=_hex64("1"),
    )
    await _seed_analysis_rows(admin_conn, rca_input=inp1, ctx=ctx1, analysis=a1)

    # While incident is already at Rev 2 and Gen 1 is at Rev 1 (stale, 0 supersessions yet):
    # 1. Current export denies with ANALYSIS_PENDING (never falls back to older Rev 1!)
    with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_pend:
        await svc.export_current_phase6_handoff(
            query=rc.Phase6HandoffExportQuery(incident_id=inc_h),
            auth_context=auth_a,
            authorization_verifier=_allow_all,
        )
    assert (
        exc_pend.value.ineligible_reason
        is rc.Phase6HandoffIneligibleReason.ANALYSIS_PENDING
    )

    # 2. Historical export of stale Rev 1 denies when allow_superseded=False (N510-20)
    with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_stale:
        await svc.export_phase6_handoff_for_analysis(
            query=rc.Phase6HandoffExportQuery(
                analysis_id=a1.analysis_id, allow_superseded=False
            ),
            auth_context=auth_a,
            authorization_verifier=_allow_all,
        )
    assert (
        exc_stale.value.ineligible_reason
        is rc.Phase6HandoffIneligibleReason.ANALYSIS_SUPERSEDED_OR_STALE
    )

    # 3. Historical opt-in export of stale Rev 1 succeeds with mandatory stale notice (P510-16b)
    h_stale = await svc.export_phase6_handoff_for_analysis(
        query=rc.Phase6HandoffExportQuery(
            analysis_id=a1.analysis_id, allow_superseded=True
        ),
        auth_context=auth_a,
        authorization_verifier=_allow_all,
    )
    assert (
        "Historical stale analysis: incident advanced to revision 2; not current."
        in h_stale.limitations
    )

    # Seed Rev 2 Gen 2 AMBIGUOUS superseding Rev 1 Gen 1
    inp2, ctx2, a2 = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_h,
        incident_revision=2,
        generation=2,
        status=AnalysisStatus.AMBIGUOUS,
        reason=DispositionReason.TIE_OR_MARGIN,
        ambiguous=True,
        policy_fp=_hex64("2"),
    )
    await _seed_analysis_rows(
        admin_conn,
        rca_input=inp2,
        ctx=ctx2,
        analysis=a2,
        supersede_prev=(
            a1.analysis_id,
            1,
            1,
            SupersessionReason.NEWER_INCIDENT_REVISION,
        ),
    )

    # Seed PARTIAL_FAILURE incident
    inppf, ctxpf, apf = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_pf,
        incident_revision=1,
        generation=1,
        status=AnalysisStatus.PARTIAL_FAILURE,
        reason=DispositionReason.PROVIDER_FAILURE,
        failures=(
            RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
            ),
        ),
    )
    await _seed_analysis_rows(admin_conn, rca_input=inppf, ctx=ctxpf, analysis=apf)

    before_hashes = await _hash_all_13_tables(admin_conn)

    # P510-15: Current AMBIGUOUS export succeeds, round-trips & validates with independent pins
    h_cur = await svc.export_current_phase6_handoff(
        query=rc.Phase6HandoffExportQuery(incident_id=inc_h),
        auth_context=auth_a,
        authorization_verifier=_allow_all,
    )
    raw_cur = hf.serialize_phase6_handoff(h_cur)
    pins_cur = rc.Phase6HandoffValidationPins(
        expected_tenant_id=TENANT_A,
        expected_environment=ENV_PROD,
        expected_incident_id=inc_h,
        expected_incident_revision=2,
        expected_incident_revision_fingerprint=a2.identity.incident_revision_fingerprint,
        expected_input_handoff_fingerprint=a2.identity.handoff_fingerprint,
        expected_analysis_id=a2.analysis_id,
        expected_generation=2,
        expected_result_fingerprint=a2.result_fingerprint,
        expected_handoff_fingerprint=h_cur.handoff_fingerprint,
    )
    assert hf.validate_phase6_handoff(raw_cur, pins=pins_cur) == h_cur

    # P510-16(a): Opt-in superseded Gen 1 export carries supersession notice & validates
    h_sup = await svc.export_phase6_handoff_for_analysis(
        query=rc.Phase6HandoffExportQuery(
            analysis_id=a1.analysis_id, allow_superseded=True
        ),
        auth_context=auth_a,
        authorization_verifier=_allow_all,
    )
    assert (
        f"Historical superseded analysis: superseded by analysis {a2.analysis_id} "
        "(reason NEWER_INCIDENT_REVISION); not current." in h_sup.limitations
    )
    pins_sup = rc.Phase6HandoffValidationPins(
        expected_tenant_id=TENANT_A,
        expected_environment=ENV_PROD,
        expected_incident_id=inc_h,
        expected_incident_revision=1,
        expected_incident_revision_fingerprint=a1.identity.incident_revision_fingerprint,
        expected_input_handoff_fingerprint=a1.identity.handoff_fingerprint,
        expected_analysis_id=a1.analysis_id,
        expected_generation=1,
        expected_result_fingerprint=a1.result_fingerprint,
        expected_superseded_by_analysis_id=a2.analysis_id,
        expected_supersession_reason=SupersessionReason.NEWER_INCIDENT_REVISION,
    )
    assert (
        hf.validate_phase6_handoff(hf.serialize_phase6_handoff(h_sup), pins=pins_sup)
        == h_sup
    )

    # N510-18: PARTIAL_FAILURE denied with FAILURE_OUTCOME_INELIGIBLE
    with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_pf:
        await svc.export_current_phase6_handoff(
            query=rc.Phase6HandoffExportQuery(incident_id=inc_pf),
            auth_context=auth_a,
            authorization_verifier=_allow_all,
        )
    assert (
        exc_pf.value.ineligible_reason
        is rc.Phase6HandoffIneligibleReason.FAILURE_OUTCOME_INELIGIBLE
    )

    # N510-06: Cross-tenant export denied with ANALYSIS_NOT_FOUND (zero existence leak)
    with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_tb:
        await svc.export_current_phase6_handoff(
            query=rc.Phase6HandoffExportQuery(incident_id=inc_h),
            auth_context=auth_b,
            authorization_verifier=_allow_all,
        )
    assert (
        exc_tb.value.ineligible_reason
        is rc.Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND
    )

    # P510-14: Zero DB mutation across all 13 tables during handoff exports
    after_hashes = await _hash_all_13_tables(admin_conn)
    assert after_hashes == before_hashes


async def test_t1_qualification_auth_scope_boundaries_cursors_fields_concurrency_and_preservation(
    pg_read_env: dict[str, Any],
) -> None:
    """Task 5.10-T1: Full live-PG qualification across auth, 2-tenant+env isolation,
    empty/exact-boundary/multi-page evidence & history, altered cursors, concurrent
    keyset insertions, exhaustive field & handoff reference parity, full-schema
    source preservation, and zero RAG/agent/route activation.
    """
    from app.api.api_router import api_router
    from app.main import create_app

    admin_conn: asyncpg.Connection = pg_read_env["admin_conn"]
    reader_sf: async_sessionmaker[AsyncSession] = pg_read_env["reader_sf"]

    class _CountingSessionFactory:
        """Wraps real PG reader_sf to prove 0 DB sessions opened on pre-SQL rejections."""

        def __init__(self, inner: async_sessionmaker[AsyncSession]) -> None:
            self._inner = inner
            self.open_count = 0

        def __call__(self) -> Any:
            self.open_count += 1
            return self._inner()

    counting_sf = _CountingSessionFactory(reader_sf)
    svc = rs.RCAReadService(counting_sf)  # type: ignore[arg-type]

    # 1. Seed ALL THREE positive (tenant, environment) scopes simultaneously (P510-13):
    #    (TENANT_A, production), (TENANT_A, staging), (TENANT_B, production)
    inc_a_prod = UUID("10101010-1010-4010-8010-101010108001")
    inc_a_stg = UUID("10101010-1010-4010-8010-101010108002")
    inc_b_prod = UUID("10101010-1010-4010-8010-101010108003")
    inc_ev_empty = UUID("10101010-1010-4010-8010-101010108004")
    inc_ev_25 = UUID("10101010-1010-4010-8010-101010108005")
    inc_ev_50 = UUID("10101010-1010-4010-8010-101010108006")
    inc_hist_conc = UUID("10101010-1010-4010-8010-101010108007")

    for tid, slug, iid, env, revs in (
        (TENANT_A, "tenant-a-rq1", inc_a_prod, ENV_PROD, (1,)),
        (TENANT_A, "tenant-a-rq1", inc_a_stg, ENV_STAGING, (1,)),
        (TENANT_B, "tenant-b-rq1", inc_b_prod, ENV_PROD, (1,)),
        (TENANT_A, "tenant-a-rq1", inc_ev_empty, ENV_PROD, (1,)),
        (TENANT_A, "tenant-a-rq1", inc_ev_25, ENV_PROD, (1,)),
        (TENANT_A, "tenant-a-rq1", inc_ev_50, ENV_PROD, (1,)),
        (TENANT_A, "tenant-a-rq1", inc_hist_conc, ENV_PROD, (1, 2)),
    ):
        await _ensure_incident_seeded(
            admin_conn,
            tenant_id=tid,
            slug=slug,
            incident_id=iid,
            revisions=revs,
            environment=env,
        )

    inp_ap, ctx_ap, an_ap = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_a_prod,
        incident_revision=1,
        generation=1,
        status=AnalysisStatus.COMPLETE,
        policy_fp=_hex64("1"),
        evidence_count=4,
    )
    reg_ts_ap = _utc(500)
    com_ts_ap = _utc(510)
    await _seed_analysis_rows(
        admin_conn,
        rca_input=inp_ap,
        ctx=ctx_ap,
        analysis=an_ap,
        registered_at=reg_ts_ap,
        committed_at=com_ts_ap,
    )

    inp_as, ctx_as, an_as = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_STAGING,
        incident_id=inc_a_stg,
        incident_revision=1,
        generation=1,
        status=AnalysisStatus.COMPLETE,
        policy_fp=_hex64("2"),
    )
    await _seed_analysis_rows(admin_conn, rca_input=inp_as, ctx=ctx_as, analysis=an_as)

    inp_bp, ctx_bp, an_bp = _build_domain_artifacts(
        tenant_id=TENANT_B,
        environment=ENV_PROD,
        incident_id=inc_b_prod,
        incident_revision=1,
        generation=1,
        status=AnalysisStatus.COMPLETE,
        policy_fp=_hex64("3"),
    )
    await _seed_analysis_rows(admin_conn, rca_input=inp_bp, ctx=ctx_bp, analysis=an_bp)

    # Empty (0), exact-1-page (25), and exact-2-page (50) evidence fixtures
    inp_e0, ctx_e0, an_e0 = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_ev_empty,
        incident_revision=1,
        generation=1,
        status=AnalysisStatus.INSUFFICIENT_CONTEXT,
        reason=DispositionReason.MISSING_CONTEXT,
        policy_fp=_hex64("4"),
        evidence_count=0,
    )
    await _seed_analysis_rows(admin_conn, rca_input=inp_e0, ctx=ctx_e0, analysis=an_e0)

    inp_e25, ctx_e25, an_e25 = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_ev_25,
        incident_revision=1,
        generation=1,
        status=AnalysisStatus.COMPLETE,
        policy_fp=_hex64("5"),
        evidence_count=25,
    )
    await _seed_analysis_rows(
        admin_conn, rca_input=inp_e25, ctx=ctx_e25, analysis=an_e25
    )

    inp_e50, ctx_e50, an_e50 = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_ev_50,
        incident_revision=1,
        generation=1,
        status=AnalysisStatus.COMPLETE,
        policy_fp=_hex64("6"),
        evidence_count=50,
    )
    await _seed_analysis_rows(
        admin_conn, rca_input=inp_e50, ctx=ctx_e50, analysis=an_e50
    )

    # Seed 4 generations across 2 revisions for exact-boundary & concurrent keyset pagination
    conc_prev: tuple[UUID, int, int] | None = None
    conc_ids: list[UUID] = []
    for rev, gen, pfp, sup_rsn in (
        (1, 1, _hex64("1"), None),
        (1, 2, _hex64("2"), SupersessionReason.AUTHORIZED_REANALYSIS),
        (2, 3, _hex64("3"), SupersessionReason.NEWER_INCIDENT_REVISION),
        (2, 4, _hex64("4"), SupersessionReason.AUTHORIZED_REANALYSIS),
    ):
        inp_i, ctx_i, an_i = _build_domain_artifacts(
            tenant_id=TENANT_A,
            environment=ENV_PROD,
            incident_id=inc_hist_conc,
            incident_revision=rev,
            generation=gen,
            status=AnalysisStatus.COMPLETE,
            policy_fp=pfp,
        )
        sup_arg = (
            (conc_prev[0], conc_prev[1], conc_prev[2], sup_rsn)
            if (conc_prev is not None and sup_rsn is not None)
            else None
        )
        await _seed_analysis_rows(
            admin_conn,
            rca_input=inp_i,
            ctx=ctx_i,
            analysis=an_i,
            supersede_prev=sup_arg,
        )
        conc_ids.append(an_i.analysis_id)
        conc_prev = (an_i.analysis_id, rev, gen)

    # Capture FULL public-schema database digest BEFORE read/export battery
    before_public_digests = await _hash_all_public_tables(admin_conn)
    assert len(before_public_digests) >= 13

    auth_a_prod = _make_auth(tenant_id=TENANT_A, environment=ENV_PROD)
    auth_a_stg = _make_auth(tenant_id=TENANT_A, environment=ENV_STAGING)
    auth_b_prod = _make_auth(tenant_id=TENANT_B, environment=ENV_PROD)

    # 2. Pre-SQL missing/denied/capability/spoof rejections MUST open 0 live PG sessions
    counting_sf.open_count = 0
    unauth_ctx = auth_a_prod.model_copy(update={"authorized": False})
    with pytest.raises(rc.RCAReadAuthorizationError):
        await svc.read_current_incident_rca(
            query=rc.CurrentIncidentRCAQuery(incident_id=inc_a_prod),
            auth_context=unauth_ctx,
            authorization_verifier=_allow_all,
        )
    with pytest.raises(rc.RCAReadAuthorizationError):
        await svc.read_current_incident_rca(
            query=rc.CurrentIncidentRCAQuery(incident_id=inc_a_prod),
            auth_context=auth_a_prod,
            authorization_verifier=lambda _c, _k: False,
        )
    with pytest.raises(rc.RCAReadAuthorizationError):
        await svc.read_current_incident_rca(
            query=rc.CurrentIncidentRCAQuery(incident_id=inc_a_prod),
            auth_context=auth_a_prod,
            authorization_verifier=lambda _c, _k: 1,  # type: ignore[arg-type,return-value]
        )

    def _exploding_verifier(
        _c: rc.ReadAuthorizationContext, _k: rc.ReadCapability
    ) -> bool:
        raise RuntimeError("secret=postgres://user:pass@db/prod")

    with pytest.raises(rc.RCAReadAuthorizationError) as exc_boom:
        await svc.export_current_phase6_handoff(
            query=rc.Phase6HandoffExportQuery(incident_id=inc_a_prod),
            auth_context=auth_a_prod,
            authorization_verifier=_exploding_verifier,
        )
    assert "postgres://" not in str(exc_boom.value)

    read_only_cur_auth = _make_auth(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        capabilities=(rc.ReadCapability.RCA_READ_CURRENT,),
    )
    with pytest.raises(rc.RCAReadAuthorizationError) as exc_cap_h:
        await svc.list_incident_rca_history(
            query=rc.IncidentRCAHistoryQuery(incident_id=inc_a_prod),
            auth_context=read_only_cur_auth,
            authorization_verifier=_allow_all,
        )
    assert exc_cap_h.value.reason == "MISSING_READ_CAPABILITY"
    with pytest.raises(rc.RCAReadAuthorizationError) as exc_cap_e:
        await svc.read_analysis_evidence_page(
            query=rc.AnalysisEvidencePageQuery(analysis_id=an_ap.analysis_id),
            auth_context=read_only_cur_auth,
            authorization_verifier=_allow_all,
        )
    assert exc_cap_e.value.reason == "MISSING_READ_CAPABILITY"
    with pytest.raises(rc.RCAReadAuthorizationError) as exc_cap_x:
        await svc.export_phase6_handoff_for_analysis(
            query=rc.Phase6HandoffExportQuery(analysis_id=an_ap.analysis_id),
            auth_context=read_only_cur_auth,
            authorization_verifier=_allow_all,
        )
    assert exc_cap_x.value.reason == "MISSING_READ_CAPABILITY"

    for spoof_hdr in (
        {"X-Tenant-ID": str(TENANT_A)},
        {"x-environment": ENV_PROD},
        {"X-Actor-ID": "sre-admin"},
    ):
        with pytest.raises(rc.RCAReadAuthorizationError) as exc_sp:
            rc.reject_untrusted_identity_headers(spoof_hdr)
        assert exc_sp.value.reason == "UNTRUSTED_IDENTITY_SOURCE"

    assert counting_sf.open_count == 0

    # 3. Positive 3-scope isolation & exhaustive foreign-scope absence across all 7 methods
    scope_cases = (
        (
            auth_a_prod,
            inc_a_prod,
            an_ap.analysis_id,
            (inc_a_stg, inc_b_prod),
            (an_as.analysis_id, an_bp.analysis_id),
        ),
        (
            auth_a_stg,
            inc_a_stg,
            an_as.analysis_id,
            (inc_a_prod, inc_b_prod),
            (an_ap.analysis_id, an_bp.analysis_id),
        ),
        (
            auth_b_prod,
            inc_b_prod,
            an_bp.analysis_id,
            (inc_a_prod, inc_a_stg),
            (an_ap.analysis_id, an_as.analysis_id),
        ),
    )
    for own_auth, own_inc, own_aid, foreign_incs, foreign_aids in scope_cases:
        v_own = await svc.read_current_incident_rca(
            query=rc.CurrentIncidentRCAQuery(incident_id=own_inc),
            auth_context=own_auth,
            authorization_verifier=_allow_all,
        )
        assert v_own.resolution_state is rc.ReadResolutionState.AVAILABLE
        assert v_own.selected_analysis_id == own_aid
        assert v_own.tenant_id == own_auth.trusted_tenant_id
        assert v_own.environment == own_auth.trusted_environment
        h_own = await svc.export_current_phase6_handoff(
            query=rc.Phase6HandoffExportQuery(incident_id=own_inc),
            auth_context=own_auth,
            authorization_verifier=_allow_all,
        )
        assert h_own.analysis.analysis_id == own_aid

        for f_inc, f_aid in zip(foreign_incs, foreign_aids, strict=True):
            assert (
                await svc.read_current_incident_rca(
                    query=rc.CurrentIncidentRCAQuery(incident_id=f_inc),
                    auth_context=own_auth,
                    authorization_verifier=_allow_all,
                )
            ).resolution_state is rc.ReadResolutionState.INCIDENT_NOT_FOUND
            assert (
                await svc.read_incident_revision_rca(
                    query=rc.ExactRevisionRCAQuery(
                        incident_id=f_inc, incident_revision=1
                    ),
                    auth_context=own_auth,
                    authorization_verifier=_allow_all,
                )
            ).resolution_state is rc.ReadResolutionState.INCIDENT_NOT_FOUND
            assert (
                await svc.read_analysis(
                    query=rc.HistoricalAnalysisQuery(analysis_id=f_aid),
                    auth_context=own_auth,
                    authorization_verifier=_allow_all,
                )
            ).resolution_state is rc.ReadResolutionState.ANALYSIS_NOT_FOUND
            assert (
                await svc.list_incident_rca_history(
                    query=rc.IncidentRCAHistoryQuery(incident_id=f_inc),
                    auth_context=own_auth,
                    authorization_verifier=_allow_all,
                )
            ).resolution_state is rc.ReadResolutionState.INCIDENT_NOT_FOUND
            assert (
                await svc.read_analysis_evidence_page(
                    query=rc.AnalysisEvidencePageQuery(analysis_id=f_aid),
                    auth_context=own_auth,
                    authorization_verifier=_allow_all,
                )
            ).resolution_state is rc.ReadResolutionState.ANALYSIS_NOT_FOUND
            with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_fc:
                await svc.export_current_phase6_handoff(
                    query=rc.Phase6HandoffExportQuery(incident_id=f_inc),
                    auth_context=own_auth,
                    authorization_verifier=_allow_all,
                )
            assert (
                exc_fc.value.ineligible_reason
                is rc.Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND
            )
            with pytest.raises(hf.RCAPhase6HandoffIneligibleError) as exc_fa:
                await svc.export_phase6_handoff_for_analysis(
                    query=rc.Phase6HandoffExportQuery(analysis_id=f_aid),
                    auth_context=own_auth,
                    authorization_verifier=_allow_all,
                )
            assert (
                exc_fa.value.ineligible_reason
                is rc.Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND
            )

    # 4. Empty (0), exact-1-page (25), exact-2-page (50), and all role filters on evidence
    v_e0 = await svc.read_current_incident_rca(
        query=rc.CurrentIncidentRCAQuery(incident_id=inc_ev_empty),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert v_e0.resolution_state is rc.ReadResolutionState.AVAILABLE
    assert v_e0.analysis_status is AnalysisStatus.INSUFFICIENT_CONTEXT
    assert v_e0.evidence_slice is not None
    assert v_e0.evidence_slice.items == ()
    assert v_e0.evidence_slice.total_evidence_count == 0
    assert v_e0.evidence_slice.has_more_evidence is False
    assert v_e0.evidence_slice.next_evidence_cursor is None

    ep_e0 = await svc.read_analysis_evidence_page(
        query=rc.AnalysisEvidencePageQuery(analysis_id=an_e0.analysis_id),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert ep_e0.resolution_state is rc.ReadResolutionState.AVAILABLE
    assert ep_e0.items == () and ep_e0.total_count == 0
    assert ep_e0.has_more is False and ep_e0.next_cursor is None

    # Exact 1-page boundary (25 items with page_size=25 -> has_more=False, next_cursor=None)
    ep_25 = await svc.read_analysis_evidence_page(
        query=rc.AnalysisEvidencePageQuery(
            analysis_id=an_e25.analysis_id, page_size=25
        ),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert ep_25.resolution_state is rc.ReadResolutionState.AVAILABLE
    assert ep_25.total_count == 25 and len(ep_25.items) == 25
    assert ep_25.has_more is False and ep_25.next_cursor is None
    assert [str(i.evidence_id) for i in ep_25.items] == [
        str(e.evidence_id) for e in an_e25.context.evidence
    ]

    # Exact 2-page boundary (50 items with page_size=25 -> 25 then 25, has_more=False)
    ep_50_p1 = await svc.read_analysis_evidence_page(
        query=rc.AnalysisEvidencePageQuery(
            analysis_id=an_e50.analysis_id, page_size=25
        ),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert len(ep_50_p1.items) == 25 and ep_50_p1.total_count == 50
    assert ep_50_p1.has_more is True and ep_50_p1.next_cursor is not None
    ep_50_p2 = await svc.read_analysis_evidence_page(
        query=rc.AnalysisEvidencePageQuery(
            analysis_id=an_e50.analysis_id,
            page_size=25,
            cursor=ep_50_p1.next_cursor,
        ),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert len(ep_50_p2.items) == 25 and ep_50_p2.total_count == 50
    assert ep_50_p2.has_more is False and ep_50_p2.next_cursor is None
    all_50_ids = [str(i.evidence_id) for i in (*ep_50_p1.items, *ep_50_p2.items)]
    assert len(all_50_ids) == 50 and all_50_ids == [
        str(e.evidence_id) for e in an_e50.context.evidence
    ]

    # All remaining role/source filters (CONTRADICTORY, REFERENCED_BY_HYPOTHESES, UNREFERENCED, empty source)
    ep_con = await svc.read_analysis_evidence_page(
        query=rc.AnalysisEvidencePageQuery(
            analysis_id=an_e25.analysis_id,
            role_filter=rc.EvidenceRoleFilter.CONTRADICTORY,
        ),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert ep_con.total_count == 1
    assert ep_con.items[0].evidence_id == an_e25.context.evidence[2].evidence_id
    assert ep_con.items[0].redacted is True and ep_con.items[0].unit is None

    ep_ref = await svc.read_analysis_evidence_page(
        query=rc.AnalysisEvidencePageQuery(
            analysis_id=an_e25.analysis_id,
            role_filter=rc.EvidenceRoleFilter.REFERENCED_BY_HYPOTHESES,
        ),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert ep_ref.total_count == 2

    ep_unref = await svc.read_analysis_evidence_page(
        query=rc.AnalysisEvidencePageQuery(
            analysis_id=an_e25.analysis_id,
            role_filter=rc.EvidenceRoleFilter.UNREFERENCED,
        ),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert ep_unref.total_count == 22

    ep_topo_empty = await svc.read_analysis_evidence_page(
        query=rc.AnalysisEvidencePageQuery(
            analysis_id=an_e25.analysis_id,
            source_filter=(rc.EvidenceSourceKind.TOPOLOGY,),
        ),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert ep_topo_empty.items == () and ep_topo_empty.total_count == 0
    assert ep_topo_empty.has_more is False and ep_topo_empty.next_cursor is None

    # 5. Exhaustive field-by-field parity on RCAAnalysisReadView, RCAHistoryItemView,
    #    RCAEvidenceItemView, and Phase6RCAHandoff against retained source rows
    view_ap = await svc.read_current_incident_rca(
        query=rc.CurrentIncidentRCAQuery(incident_id=inc_a_prod),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert view_ap.schema_version == "rca-analysis-read/1.0"
    assert view_ap.selection_mode is rc.ReadSelectionMode.CURRENT
    assert view_ap.resolution_state is rc.ReadResolutionState.AVAILABLE
    assert view_ap.pending_reason is None
    assert view_ap.tenant_id == TENANT_A and view_ap.environment == ENV_PROD
    assert view_ap.incident_id == inc_a_prod
    assert view_ap.authoritative_incident_revision == 1
    assert view_ap.selected_incident_revision == 1
    assert view_ap.selected_generation == 1
    assert view_ap.selected_analysis_id == an_ap.analysis_id
    assert view_ap.is_current is True and view_ap.is_latest_for_revision is True
    assert view_ap.stale_due_to_newer_incident_revision is False
    assert view_ap.is_superseded is False and view_ap.supersession is None
    assert view_ap.identity == an_ap.identity
    assert view_ap.execution_pins == inp_ap.execution
    assert view_ap.topology == inp_ap.source.topology
    assert view_ap.registered_at == reg_ts_ap
    assert view_ap.committed_at == com_ts_ap
    assert view_ap.analysis_status is AnalysisStatus.COMPLETE
    assert view_ap.disposition_reason is None and view_ap.truncated is False
    assert view_ap.result_fingerprint == an_ap.result_fingerprint
    assert view_ap.confidence_semantics is not None
    assert view_ap.confidence_semantics.confidence_method == "score_div_100"
    assert view_ap.confidence_semantics.confidence_semantics == "HEURISTIC_UNCALIBRATED"
    assert view_ap.confidence_semantics.calibration_status == "NOT_CALIBRATED"
    assert view_ap.confidence_semantics.validation_status == "EVIDENCE_CHECKED"
    assert (
        view_ap.confidence_semantics.affected_scope_semantics
        == "POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"
    )
    assert (
        view_ap.confidence_semantics.signal_attribution_reason
        == "NO_RETAINED_EVIDENCE_SIGNAL_LINK"
    )
    assert (
        view_ap.confidence_semantics.causality_claim
        == "CORRELATION_AND_TOPOLOGY_EVIDENCE_ONLY_NOT_CAUSAL_PROOF"
    )
    assert len(view_ap.hypotheses) == 1
    h0 = view_ap.hypotheses[0]
    src_h0 = an_ap.hypotheses[0]
    assert h0.rank == src_h0.rank == 1
    assert h0.candidate_id == src_h0.candidate_id
    assert h0.service_id == SVC_DB and h0.category == "connection_exhaustion"
    assert h0.origin == "DEPENDENCY"
    assert h0.root_cause == src_h0.root_cause
    assert h0.score == Decimal("100.00")
    assert h0.score_components.candidate_id == src_h0.candidate_id
    assert h0.confidence == src_h0.confidence == Decimal("1.0000")
    assert h0.confidence_semantics == "HEURISTIC_UNCALIBRATED"
    assert h0.validation_status == "EVIDENCE_CHECKED"
    assert h0.affected_services == src_h0.affected_services
    assert h0.affected_scope_semantics == "POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"
    assert h0.evidence == src_h0.evidence
    assert h0.supporting_evidence == (an_ap.context.evidence[0].evidence_id,)
    assert h0.contradictory_evidence == (an_ap.context.evidence[2].evidence_id,)
    assert h0.supporting_signals == () and h0.contradictory_signals == ()
    assert h0.signal_attribution_reason == "NO_RETAINED_EVIDENCE_SIGNAL_LINK"
    assert h0.topology_path == src_h0.topology_path
    assert h0.explanation == src_h0.explanation
    assert view_ap.runner_up_candidate_id == an_ap.runner_up_candidate_id
    assert view_ap.runner_up_score == an_ap.runner_up_score
    assert view_ap.runner_up_reason is None
    assert len(view_ap.candidates) == 2
    assert view_ap.candidates[0].rank_position == 1
    assert view_ap.candidates[0].score == Decimal("100.00")
    assert view_ap.candidates[1].rank_position == 2
    assert view_ap.candidates[1].score == Decimal("60.00")
    assert view_ap.providers == an_ap.context.providers
    assert view_ap.failures == ()
    assert view_ap.evidence_slice is not None
    assert view_ap.evidence_slice.total_evidence_count == 4
    # Missing & redacted units explicitly preserved
    assert view_ap.evidence_slice.items[1].observed_value is None
    assert view_ap.evidence_slice.items[1].unit is None
    assert view_ap.evidence_slice.items[1].missing_reason is MissingReason.NOT_OBSERVED
    assert view_ap.evidence_slice.items[2].redacted is True
    assert view_ap.evidence_slice.items[2].missing_reason is MissingReason.REDACTED
    assert view_ap.phase6_handoff_eligible is True
    assert view_ap.phase6_handoff_ineligible_reason is None

    # History item field parity
    hist_ap = await svc.list_incident_rca_history(
        query=rc.IncidentRCAHistoryQuery(incident_id=inc_a_prod, page_size=1),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert hist_ap.has_more is False and hist_ap.next_cursor is None
    assert len(hist_ap.items) == 1
    hi0 = hist_ap.items[0]
    assert hi0.analysis_id == an_ap.analysis_id
    assert hi0.incident_revision == 1 and hi0.generation == 1
    assert hi0.resolution_state is rc.ReadResolutionState.AVAILABLE
    assert hi0.analysis_status is AnalysisStatus.COMPLETE
    assert hi0.disposition_reason is None and hi0.truncated is False
    assert hi0.hypothesis_count == 1
    assert hi0.top_hypothesis_root_cause == src_h0.root_cause
    assert hi0.top_hypothesis_confidence == Decimal("1.0000")
    assert hi0.result_fingerprint == an_ap.result_fingerprint
    assert hi0.registered_at == reg_ts_ap and hi0.committed_at == com_ts_ap
    assert hi0.is_current is True and hi0.is_latest_for_revision is True
    assert hi0.stale_due_to_newer_incident_revision is False
    assert hi0.is_superseded is False and hi0.supersession is None
    assert hi0.phase6_handoff_eligible is True

    # Phase6RCAHandoff full reference & round-trip parity
    handoff_ap = await svc.export_current_phase6_handoff(
        query=rc.Phase6HandoffExportQuery(incident_id=inc_a_prod),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert handoff_ap.schema_version == "phase6-rca-handoff/1.0"
    assert handoff_ap.analysis.analysis_id == an_ap.analysis_id
    assert handoff_ap.analysis.generation == 1
    assert handoff_ap.analysis.identity == an_ap.identity
    assert handoff_ap.analysis.input.source == inp_ap.source
    assert handoff_ap.analysis.context.context_fingerprint == ctx_ap.context_fingerprint
    assert handoff_ap.analysis.result_fingerprint == an_ap.result_fingerprint
    assert set(hf.BASELINE_PHASE6_LIMITATIONS) <= set(handoff_ap.limitations)
    assert hf.NO_SIGNAL_ATTRIBUTION_LIMITATION in handoff_ap.limitations
    raw_hf_ap = hf.serialize_phase6_handoff(handoff_ap)
    assert (
        hf.validate_phase6_handoff(
            raw_hf_ap,
            pins=rc.Phase6HandoffValidationPins(
                expected_tenant_id=TENANT_A,
                expected_environment=ENV_PROD,
                expected_incident_id=inc_a_prod,
                expected_incident_revision=1,
                expected_incident_revision_fingerprint=an_ap.identity.incident_revision_fingerprint,
                expected_input_handoff_fingerprint=an_ap.identity.handoff_fingerprint,
                expected_analysis_id=an_ap.analysis_id,
                expected_generation=1,
                expected_result_fingerprint=an_ap.result_fingerprint,
                expected_handoff_fingerprint=handoff_ap.handoff_fingerprint,
            ),
        )
        == handoff_ap
    )

    # 6. Altered / cross-scope / wrong-kind HISTORY & EVIDENCE cursors reject pre-SQL (0 DB sessions!)
    h_p1 = await svc.list_incident_rca_history(
        query=rc.IncidentRCAHistoryQuery(incident_id=inc_hist_conc, page_size=2),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert [i.generation for i in h_p1.items] == [4, 3]
    assert h_p1.has_more is True and h_p1.next_cursor is not None
    valid_hist_cursor = h_p1.next_cursor

    sessions_before_cursor_tests = counting_sf.open_count
    tampered_hist_cursor = (
        valid_hist_cursor[:-2]
        + ("A" if valid_hist_cursor[-2] != "A" else "B")
        + valid_hist_cursor[-1]
    )
    with pytest.raises(rc.RCAReadCursorError):
        await svc.list_incident_rca_history(
            query=rc.IncidentRCAHistoryQuery(
                incident_id=inc_hist_conc, page_size=2, cursor=tampered_hist_cursor
            ),
            auth_context=auth_a_prod,
            authorization_verifier=_allow_all,
        )
    # Wrong kind: HISTORY cursor passed to EVIDENCE query & EVIDENCE cursor passed to HISTORY
    with pytest.raises(rc.RCAReadCursorError):
        await svc.read_analysis_evidence_page(
            query=rc.AnalysisEvidencePageQuery(
                analysis_id=an_e50.analysis_id, cursor=valid_hist_cursor
            ),
            auth_context=auth_a_prod,
            authorization_verifier=_allow_all,
        )
    with pytest.raises(rc.RCAReadCursorError):
        await svc.list_incident_rca_history(
            query=rc.IncidentRCAHistoryQuery(
                incident_id=inc_hist_conc, cursor=ep_50_p1.next_cursor
            ),
            auth_context=auth_a_prod,
            authorization_verifier=_allow_all,
        )
    # Cross-tenant, cross-environment, cross-incident, and changed-filter replay of HISTORY cursor
    for bad_auth, bad_inc, bad_inc_sup in (
        (auth_b_prod, inc_hist_conc, True),
        (auth_a_stg, inc_hist_conc, True),
        (auth_a_prod, inc_a_prod, True),
        (auth_a_prod, inc_hist_conc, False),
    ):
        with pytest.raises(rc.RCAReadCursorError) as exc_replay:
            await svc.list_incident_rca_history(
                query=rc.IncidentRCAHistoryQuery(
                    incident_id=bad_inc,
                    include_superseded=bad_inc_sup,
                    cursor=valid_hist_cursor,
                ),
                auth_context=bad_auth,
                authorization_verifier=_allow_all,
            )
        assert exc_replay.value.error_code is rc.ReadErrorCode.CURSOR_BINDING_MISMATCH
    assert counting_sf.open_count == sessions_before_cursor_tests

    # 7. Verify FULL public-schema zero-mutation parity across ALL tables (incident, RCA, topology/telemetry context, foundation)
    after_public_digests = await _hash_all_public_tables(admin_conn)
    assert after_public_digests == before_public_digests

    # 8. Concurrent insertion + completion mid-pagination never produces duplicates, omissions, or unlabeled mixing
    await _advance_incident_revision(
        admin_conn,
        tenant_id=TENANT_A,
        incident_id=inc_hist_conc,
        new_revision=3,
    )
    inp_5, ctx_5, an_5 = _build_domain_artifacts(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=inc_hist_conc,
        incident_revision=3,
        generation=5,
        status=AnalysisStatus.COMPLETE,
        policy_fp=_hex64("5"),
    )
    await _seed_analysis_rows(
        admin_conn,
        rca_input=inp_5,
        ctx=ctx_5,
        analysis=an_5,
        supersede_prev=(
            conc_ids[3],
            2,
            4,
            SupersessionReason.NEWER_INCIDENT_REVISION,
        ),
    )
    # Fetch page 2 using page 1's keyset cursor after Rev 3 Gen 5 was concurrently committed
    h_p2 = await svc.list_incident_rca_history(
        query=rc.IncidentRCAHistoryQuery(
            incident_id=inc_hist_conc, page_size=2, cursor=valid_hist_cursor
        ),
        auth_context=auth_a_prod,
        authorization_verifier=_allow_all,
    )
    assert h_p2.authoritative_incident_revision == 3
    assert [i.generation for i in h_p2.items] == [2, 1]
    assert [i.incident_revision for i in h_p2.items] == [1, 1]
    assert all(i.stale_due_to_newer_incident_revision is True for i in h_p2.items)
    assert h_p2.has_more is False and h_p2.next_cursor is None
    traversed_gens = [i.generation for i in (*h_p1.items, *h_p2.items)]
    assert traversed_gens == [4, 3, 2, 1]

    # 9. Zero RAG/agent route, consumer, or deferred workflow activation
    live_app = create_app()
    assert set(live_app.openapi()["paths"]) == {
        "/health",
        "/ready",
        "/ready/telemetry",
        "/telemetry/metrics",
    }
    assert api_router.routes == []
