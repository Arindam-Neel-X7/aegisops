"""A511-01 actual PostgreSQL checkpoint atomicity, RLS and restart qualification."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import subprocess
import time
from uuid import UUID, uuid4

import asyncpg
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.correlation.config import CorrelationConfig
from app.correlation.handoff import (
    decode_phase5_handoff_structural,
    build_phase5_handoff,
    serialize_phase5_handoff,
)
from app.correlation.models import IncidentAggregate
from app.correlation.publication import build_incident_publication_from_handoff
from app.correlation.serialization import serialize_incident_aggregate
from app.models import RCARuntimeCheckpointRecord
from app.rca.context import (
    RCAContextAssemblyRequest,
    RCAContextProviders,
    PinnedTopologySource,
    assemble_rca_context,
)
from app.rca.identity import derive_request_id
from app.rca.models import DeliveryRequestIdentity
from app.rca.persistence_contracts import (
    AdmitDeliveryCommand,
    BindContextCommand,
    CallerScopeBinding,
    ClaimRequestCommand,
    ContextBindDisposition,
    RCAClaimLostError,
    RCAPersistenceError,
    RCAPersistenceTenantError,
    RegisterAnalysisCommand,
    derive_analysis_identity_from_bound,
    compute_delivery_admission_digest,
)
from app.rca.repository import SqlAlchemyRCARepository
from app.rca.runtime_checkpoint import (
    SqlAlchemyRuntimeCheckpointRepository,
    RuntimeCheckpointError,
    build_runtime_checkpoint_payload,
)
from app.rca.runtime_contracts import (
    RuntimeCheckpointPins,
    RuntimeCoordinate,
    RuntimeWireRecord,
    compute_runtime_wire_identity,
)
from app.telemetry.transport.serialization import TelemetryExecutionContext
from tests.test_rca_context import _build_fixture
from tests.test_correlation_publication import PINNED_CORRELATION_CONFIG
from tests.test_rca_persistence_schema_integration import (
    FOUNDATION_TABLES,
    PHASE4_TABLES,
    RCA_TABLES,
    PLAN_ID,
    _resolve_admin_dsn,
    _replace_db_in_dsn,
    _run_alembic,
    _truncate_rca_tables,
    _ensure_incident_seeded,
    _snapshot_tables_catalog_and_data,
    grant_rca_runtime_privileges,
)

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(scope="module")]
BACKEND = Path(__file__).resolve().parents[1]


def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), default=str).encode()


def digest(v):
    return hashlib.sha256(canonical(v)).hexdigest()


def evidence(label, value):
    root = os.environ.get("AEGISOPS_M1_CAPTURE_DIR")
    if root:
        p = Path(root)
        p.mkdir(parents=True, exist_ok=True)
        target = p / (label + ".json")
        with target.open("xb") as f:
            f.write(canonical(value))


class Environment(dict):
    def __repr__(self):
        return "<isolated M1 PostgreSQL environment; credentials hidden>"


class Admin:
    """Per-call connection prevents fixture event-loop connection sharing."""

    def __init__(self, dsn):
        self._dsn = dsn

    def __getattr__(self, name):
        if name not in {"execute", "fetch", "fetchrow", "fetchval"}:
            raise AttributeError(name)

        async def call(*args, **kwargs):
            connection = await asyncpg.connect(self._dsn)
            try:
                return await getattr(connection, name)(*args, **kwargs)
            finally:
                await connection.close()

        return call


@pytest_asyncio.fixture(scope="module")
async def pg():
    dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db = "aegisops_rca_checkpoint_" + suffix
    role = "aegisops_rca_checkpoint_rt_" + suffix
    password = secrets.token_urlsafe(24)
    admin = await asyncpg.connect(dsn)
    await admin.execute(f'CREATE DATABASE "{db}"')
    try:
        await admin.execute(
            f"CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
        )
        ad = _replace_db_in_dsn(dsn, db_name=db)
        au = _replace_db_in_dsn(dsn, db_name=db, asyncpg_scheme=True)
        ru = _replace_db_in_dsn(
            dsn, db_name=db, user=role, password=password, asyncpg_scheme=True
        )
        upgrade = await asyncio.to_thread(_run_alembic, au, "upgrade", "head")
        assert upgrade.returncode == 0, upgrade.stderr
        conn = await asyncpg.connect(ad)
        engines = []
        try:
            version = await conn.fetchval("SHOW server_version_num")
            assert 160000 <= int(version) < 170000
            await grant_rca_runtime_privileges(conn, db_name=db, role_name=role)
            await _ensure_incident_seeded(
                conn,
                tenant_id=UUID("22222222-2222-4222-8222-222222222222"),
                slug="m1-sentinel-" + suffix,
                incident_id=UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"),
                revisions=(1, 2),
            )
            await conn.execute(
                f'GRANT SELECT, INSERT ON rca_runtime_checkpoints TO "{role}"'
            )
            req, snapshot = _build_fixture()
            original_handoff = decode_phase5_handoff_structural(req.raw_handoff)
            original_incident = original_handoff.incident
            fields = {
                k: getattr(original_incident, k)
                for k in type(original_incident).model_fields
                if k != "revision_fingerprint"
            }
            fields["incident_number"] = (
                "INC-" + original_incident.incident_id.hex.upper()
            )
            incident = IncidentAggregate.create(**fields)
            handoff = build_phase5_handoff(
                incident=incident,
                snapshot=snapshot,
                expected_topology=req.expected_topology,
                policy=req.expected_blast_policy,
                as_of=original_handoff.generated_at,
            )
            req = req.model_copy(
                update=dict(
                    raw_handoff=serialize_phase5_handoff(handoff),
                    expected_revision_fingerprint=incident.revision_fingerprint,
                    expected_handoff_fingerprint=handoff.handoff_fingerprint,
                )
            )
            request = RCAContextAssemblyRequest(
                **{k: getattr(req, k) for k in type(req).model_fields}
            )
            assembly = await assemble_rca_context(
                request=request,
                providers=RCAContextProviders(
                    topology=PinnedTopologySource(snapshot=snapshot)
                ),
            )
            pub = build_incident_publication_from_handoff(
                handoff=handoff,
                correlation_config=CorrelationConfig.model_validate_json(
                    json.dumps(PINNED_CORRELATION_CONFIG)
                ),
                execution_context=TelemetryExecutionContext(
                    run_id=uuid4(),
                    scenario_id="checkpoint-fixture",
                    scenario_version="1.0",
                    reproducibility_key="checkpoint-fixture",
                    seed=0,
                ),
                snapshot=snapshot,
                expected_topology=req.expected_topology,
                expected_blast_radius_policy=req.expected_blast_policy,
            )
            i = pub.incident
            s = assembly.context.source
            await conn.execute(
                "INSERT INTO tenants(id,name,slug,plan_id) VALUES($1,'M1 tenant',$2,$3)",
                s.tenant_id,
                "m1-" + suffix,
                PLAN_ID,
            )
            await conn.execute(
                """INSERT INTO incidents(tenant_id,incident_id,schema_version,incident_number,environment,status,correlation_state,severity,severity_policy_version,started_at,last_seen_at,created_at,updated_at,revision,primary_service,affected_services,revision_fingerprint,aggregate_payload)
            VALUES($1,$2,'1.2',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb,$16,$17)""",
                i.tenant_id,
                i.incident_id,
                i.incident_number,
                i.environment,
                i.status.value,
                i.correlation_state.value,
                i.severity.value,
                i.severity_policy_version,
                i.started_at,
                i.last_seen_at,
                i.created_at,
                i.updated_at,
                Decimal(i.revision),
                i.primary_service,
                json.dumps(i.affected_services),
                i.revision_fingerprint,
                serialize_incident_aggregate(i),
            )
            await conn.execute(
                "INSERT INTO incident_publication_intents(tenant_id,incident_id,revision,schema_version,revision_fingerprint,intent_time,aggregate_payload) VALUES($1,$2,$3,'1.2',$4,$5,$6)",
                i.tenant_id,
                i.incident_id,
                Decimal(i.revision),
                i.revision_fingerprint,
                pub.payload.intent_time,
                serialize_incident_aggregate(i),
            )
            rt = create_async_engine(ru, poolclass=NullPool)
            owner = create_async_engine(au, poolclass=NullPool)
            engines = [rt, owner]
            env = Environment(
                admin=Admin(ad),
                admin_dsn=ad,
                admin_url=au,
                role=role,
                db=db,
                runtime_dsn=_replace_db_in_dsn(
                    dsn, db_name=db, user=role, password=password
                ),
                sf=async_sessionmaker(rt, expire_on_commit=False),
                owner_sf=async_sessionmaker(owner, expire_on_commit=False),
                assembly=assembly,
                pub=pub,
            )
            evidence(
                "environment",
                dict(
                    database=db,
                    role=role,
                    server_version=await conn.fetchval("SHOW server_version"),
                    head=await conn.fetchval("SELECT version_num FROM alembic_version"),
                    real_postgres=True,
                ),
            )
            yield env
        finally:
            for e in engines:
                await e.dispose()
            await conn.close()
    finally:
        await admin.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1 AND pid<>pg_backend_pid()",
            db,
        )
        await admin.execute(f'DROP DATABASE "{db}"')
        await admin.execute(f'DROP ROLE IF EXISTS "{role}"')
        no_db = not await admin.fetchval(
            "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)", db
        )
        no_role = not await admin.fetchval(
            "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)", role
        )
        evidence(
            "cleanup",
            dict(database=db, role=role, database_removed=no_db, role_removed=no_role),
        )
        await admin.close()
        assert no_db and no_role


@pytest_asyncio.fixture
async def case(pg, request):
    # Reset RCA-owned rows inside this disposable database between cases.
    # Transport lineage is not a new semantic publication identity.
    conn = await asyncpg.connect(pg["admin_dsn"])
    try:
        await _truncate_rca_tables(conn)
        before = await _snapshot_tables_catalog_and_data(
            conn, tables=FOUNDATION_TABLES + PHASE4_TABLES, functions=()
        )
    finally:
        await conn.close()
    assembly = pg["assembly"]
    source = assembly.context.source
    original = pg["pub"]
    pub = build_incident_publication_from_handoff(
        handoff=original.handoff,
        correlation_config=CorrelationConfig.model_validate_json(
            json.dumps(PINNED_CORRELATION_CONFIG)
        ),
        execution_context=TelemetryExecutionContext(
            run_id=uuid4(),
            scenario_id="checkpoint-fixture",
            scenario_version="1.0",
            reproducibility_key="checkpoint-fixture",
            seed=0,
        ),
        snapshot=assembly.admitted.topology_snapshot,
        expected_topology=original.handoff.topology_context.topology_snapshot,
        expected_blast_radius_policy=original.handoff.topology_context.policy,
    )
    wire = RuntimeWireRecord(
        coordinate=RuntimeCoordinate(partition=0, offset=0),
        key=pub.kafka_key,
        value=pub.kafka_value,
        headers=pub.kafka_headers,
    )
    payload = build_runtime_checkpoint_payload(assembly=assembly, wire=wire)
    rid = derive_request_id(
        DeliveryRequestIdentity(
            tenant_id=source.tenant_id,
            environment=source.environment,
            publication_event_id=pub.event_id,
        )
    )
    pins = RuntimeCheckpointPins(
        rid,
        source,
        assembly.context.context_fingerprint,
        payload.assembly_fingerprint,
        assembly.admitted.rca_input.execution,
        compute_runtime_wire_identity(wire),
    )
    scope = CallerScopeBinding(
        trusted_tenant_id=source.tenant_id,
        trusted_environment=source.environment,
        expected_incident_id=source.incident_id,
        expected_incident_revision=source.incident_revision,
        expected_incident_revision_fingerprint=source.incident_revision_fingerprint,
        expected_handoff_fingerprint=source.handoff_fingerprint,
    )
    async with pg["sf"]() as session, session.begin():
        repo = SqlAlchemyRCARepository(session, source.tenant_id)
        await repo.verify_runtime_role_and_isolation()
        await repo.bind_tenant_context()
        ident = DeliveryRequestIdentity(
            tenant_id=source.tenant_id,
            environment=source.environment,
            publication_event_id=pub.event_id,
        )
        adm = await repo.admit_delivery_request(
            command=AdmitDeliveryCommand(
                request_id=rid,
                identity=ident,
                rca_input=assembly.admitted.rca_input,
                request_payload_sha256=compute_delivery_admission_digest(
                    publication_event_id=pub.event_id,
                    rca_input=assembly.admitted.rca_input,
                ),
            ),
            caller_scope=scope,
        )
        claimed = await repo.claim_request(
            command=ClaimRequestCommand(
                tenant_id=source.tenant_id,
                request_id=rid,
                worker_id="m1-worker",
                lease_seconds=35,
                worker_execution=pins.execution,
            ),
            caller_scope=scope,
        )
    yield dict(
        request_id=adm.request.request_id,
        pins=pins,
        payload=payload,
        scope=scope,
        command=BindContextCommand(
            tenant_id=source.tenant_id,
            request_id=rid,
            claim_token=claimed.lease.claim_token,
            context=assembly.context,
        ),
    )
    conn = await asyncpg.connect(pg["admin_dsn"])
    try:
        after = await _snapshot_tables_catalog_and_data(
            conn, tables=FOUNDATION_TABLES + PHASE4_TABLES, functions=()
        )
        assert before == after
        evidence(
            "preservation_"
            + hashlib.sha256(request.node.nodeid.encode()).hexdigest()[:16],
            dict(
                before_sha256=digest(before),
                after_sha256=digest(after),
                unchanged=True,
                test_node=request.node.nodeid,
            ),
        )
    finally:
        await conn.close()


async def repository(session, case, *, payload=True, tenant=None):
    repo = SqlAlchemyRuntimeCheckpointRepository(
        session,
        tenant or case["pins"].source.tenant_id,
        expected=case["pins"],
        payload=case["payload"] if payload else None,
    )
    await repo.bind_tenant_context()
    return repo


async def counts(pg, rid):
    c = pg["admin"]
    return dict(
        checkpoint=await c.fetchval(
            "SELECT count(*) FROM rca_runtime_checkpoints WHERE request_id=$1", rid
        ),
        bound=await c.fetchval(
            "SELECT bound_context_fingerprint IS NOT NULL FROM rca_requests WHERE request_id=$1",
            rid,
        ),
    )


async def test_catalog_rls_constraints_and_exact_grants(pg):
    c = pg["admin"]
    cols = await c.fetch(
        "SELECT column_name,data_type,is_nullable FROM information_schema.columns WHERE table_name='rca_runtime_checkpoints' ORDER BY ordinal_position"
    )
    assert [r["column_name"] for r in cols] == list(
        RCARuntimeCheckpointRecord.__table__.columns.keys()
    )
    assert len(cols) == 10 and all(r["is_nullable"] == "NO" for r in cols)
    assert (
        await c.fetchval(
            "SELECT count(*) FROM pg_constraint WHERE conrelid='rca_runtime_checkpoints'::regclass AND contype='f' AND confdeltype='a' AND confupdtype='a'"
        )
        == 2
    )
    assert await c.fetchval(
        "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='rca_runtime_checkpoints'::regclass"
    )
    grants = {
        r[0]
        for r in await c.fetch(
            "SELECT privilege_type FROM information_schema.role_table_grants WHERE table_name='rca_runtime_checkpoints' AND grantee=$1",
            pg["role"],
        )
    }
    assert grants == {"SELECT", "INSERT"}
    assert not await c.fetchval(
        "SELECT rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole FROM pg_roles WHERE rolname=$1",
        pg["role"],
    )
    evidence(
        "catalog",
        dict(
            columns=[dict(x) for x in cols],
            grants=sorted(grants),
            two_no_action_foreign_keys=True,
            forced_rls=True,
        ),
    )


async def test_caller_rollback_separate_visibility_commit_and_exact_replay(pg, case):
    async with pg["sf"]() as session:
        tx = await session.begin()
        repo = await repository(session, case)
        out = await repo.bind_context_snapshot(
            command=case["command"], caller_scope=case["scope"]
        )
        assert out.disposition is ContextBindDisposition.BOUND
        assert await counts(pg, case["request_id"]) == dict(checkpoint=0, bound=False)
        await tx.rollback()
    assert await counts(pg, case["request_id"]) == dict(checkpoint=0, bound=False)
    async with pg["sf"]() as session, session.begin():
        repo = await repository(session, case)
        await repo.bind_context_snapshot(
            command=case["command"], caller_scope=case["scope"]
        )
    assert await counts(pg, case["request_id"]) == dict(checkpoint=1, bound=True)
    before = await pg["admin"].fetchrow(
        "SELECT * FROM rca_runtime_checkpoints WHERE request_id=$1", case["request_id"]
    )
    async with pg["sf"]() as session, session.begin():
        repo = await repository(session, case)
        r = await repo.bind_context_snapshot(
            command=case["command"], caller_scope=case["scope"]
        )
        assert r.disposition is ContextBindDisposition.ALREADY_BOUND_IDENTICAL
    after = await pg["admin"].fetchrow(
        "SELECT * FROM rca_runtime_checkpoints WHERE request_id=$1", case["request_id"]
    )
    assert before == after
    evidence(
        "atomic_visibility_and_replay",
        dict(
            request_id=case["request_id"],
            uncommitted_invisible=True,
            rollback_zero=True,
            committed_checkpoint_count=1,
            replay_row_unchanged=True,
        ),
    )


async def test_insert_failure_rolls_back_parent_binding(pg, case):
    await pg["admin"].execute(
        f'REVOKE INSERT ON rca_runtime_checkpoints FROM "{pg["role"]}"'
    )
    try:
        with pytest.raises(RCAPersistenceError):
            async with pg["sf"]() as session, session.begin():
                repo = await repository(session, case)
                await repo.bind_context_snapshot(
                    command=case["command"], caller_scope=case["scope"]
                )
        assert await counts(pg, case["request_id"]) == dict(checkpoint=0, bound=False)
    finally:
        await pg["admin"].execute(
            f'GRANT INSERT ON rca_runtime_checkpoints TO "{pg["role"]}"'
        )


async def test_legacy_bound_request_never_gets_retrofitted(pg, case):
    async with pg["sf"]() as session, session.begin():
        repo = SqlAlchemyRCARepository(session, case["scope"].trusted_tenant_id)
        await repo.bind_tenant_context()
        await repo.bind_context_snapshot(
            command=case["command"], caller_scope=case["scope"]
        )
    async with pg["sf"]() as session, session.begin():
        repo = await repository(session, case)
        for op in (
            lambda: repo.bind_context_snapshot(
                command=case["command"], caller_scope=case["scope"]
            ),
            lambda: repo.load_runtime_checkpoint(
                request_id=case["request_id"], caller_scope=case["scope"]
            ),
        ):
            with pytest.raises(RuntimeCheckpointError) as e:
                await op()
            assert e.value.reason == "RESTART_BINDING_MISSING"
    assert await counts(pg, case["request_id"]) == dict(checkpoint=0, bound=True)


async def test_wrong_token_and_superuser_reject(pg, case):
    with pytest.raises(RCAClaimLostError):
        async with pg["sf"]() as session, session.begin():
            repo = await repository(session, case)
            await repo.bind_context_snapshot(
                command=case["command"].model_copy(update={"claim_token": uuid4()}),
                caller_scope=case["scope"],
            )
    with pytest.raises(RCAPersistenceTenantError):
        async with pg["owner_sf"]() as session, session.begin():
            repo = await repository(session, case)
            await repo.load_runtime_checkpoint(
                request_id=case["request_id"], caller_scope=case["scope"]
            )
    assert await counts(pg, case["request_id"]) == dict(checkpoint=0, bound=False)


async def test_untrusted_wire_is_rejected_before_parent_binding(pg, case):
    assembly = pg["assembly"]
    wire = RuntimeWireRecord(
        coordinate=RuntimeCoordinate(partition=0, offset=0),
        key=b"invalid",
        value=b"{}",
        headers=pg["pub"].kafka_headers,
    )
    bad = build_runtime_checkpoint_payload(assembly=assembly, wire=wire)
    changed = {
        **case,
        "payload": bad,
        "pins": replace(case["pins"], wire=compute_runtime_wire_identity(wire)),
    }
    with pytest.raises(RuntimeCheckpointError):
        async with pg["sf"]() as session, session.begin():
            repo = await repository(session, changed)
            await repo.bind_context_snapshot(
                command=case["command"], caller_scope=case["scope"]
            )
    assert await counts(pg, case["request_id"]) == dict(checkpoint=0, bound=False)


async def test_tenant_and_missing_guc_read_write_denial(pg, case):
    async with pg["sf"]() as session, session.begin():
        repo = await repository(session, case)
        await repo.bind_context_snapshot(
            command=case["command"], caller_scope=case["scope"]
        )
    async with pg["sf"]() as session, session.begin():
        assert (
            await session.scalar(text("SELECT count(*) FROM rca_runtime_checkpoints"))
            == 0
        )
        await session.execute(
            text("SELECT set_config('app.current_tenant_id',:t,true)"),
            {"t": str(uuid4())},
        )
        assert (
            await session.scalar(text("SELECT count(*) FROM rca_runtime_checkpoints"))
            == 0
        )
        with pytest.raises(DBAPIError):
            await session.execute(
                text(
                    "INSERT INTO rca_runtime_checkpoints(tenant_id,request_id,incident_id,incident_revision,context_fingerprint,assembly_fingerprint,source_bundle_sha256,checkpoint_schema_version,checkpoint_bytes) VALUES(:t,:r,:i,1,:f,:f,:f,'rca-runtime-checkpoint/1.0',:b)"
                ),
                dict(
                    t=case["scope"].trusted_tenant_id,
                    r=uuid4(),
                    i=case["scope"].expected_incident_id,
                    f="a" * 64,
                    b=b"{}",
                ),
            )


@pytest.mark.parametrize("operation", ["UPDATE", "DELETE"])
async def test_append_only_trigger_even_for_owner(pg, case, operation):
    async with pg["sf"]() as session, session.begin():
        repo = await repository(session, case)
        await repo.bind_context_snapshot(
            command=case["command"], caller_scope=case["scope"]
        )
    sql = (
        "UPDATE rca_runtime_checkpoints SET checkpoint_bytes=checkpoint_bytes WHERE request_id=$1"
        if operation == "UPDATE"
        else "DELETE FROM rca_runtime_checkpoints WHERE request_id=$1"
    )
    with pytest.raises(asyncpg.ObjectNotInPrerequisiteStateError) as e:
        await pg["admin"].execute(sql, case["request_id"])
    assert e.value.sqlstate == "55000"


@pytest.mark.parametrize(
    "column,value",
    [
        ("checkpoint_bytes", b"{}"),
        ("assembly_fingerprint", "9" * 64),
        ("source_bundle_sha256", "9" * 64),
    ],
)
async def test_corrupt_stored_mirrors_fail_closed(pg, case, column, value):
    async with pg["sf"]() as session, session.begin():
        repo = await repository(session, case)
        await repo.bind_context_snapshot(
            command=case["command"], caller_scope=case["scope"]
        )
    c = pg["admin"]
    old = await c.fetchval(
        f"SELECT {column} FROM rca_runtime_checkpoints WHERE request_id=$1",
        case["request_id"],
    )
    await c.execute(
        "ALTER TABLE rca_runtime_checkpoints DISABLE TRIGGER trg_rca_runtime_checkpoints_append"
    )
    try:
        await c.execute(
            f"UPDATE rca_runtime_checkpoints SET {column}=$1 WHERE request_id=$2",
            value,
            case["request_id"],
        )
        with pytest.raises(RuntimeCheckpointError):
            async with pg["sf"]() as session, session.begin():
                repo = await repository(session, case, payload=False)
                await repo.load_runtime_checkpoint(
                    request_id=case["request_id"], caller_scope=case["scope"]
                )
    finally:
        await c.execute(
            f"UPDATE rca_runtime_checkpoints SET {column}=$1 WHERE request_id=$2",
            old,
            case["request_id"],
        )
        await c.execute(
            "ALTER TABLE rca_runtime_checkpoints ENABLE TRIGGER trg_rca_runtime_checkpoints_append"
        )


async def test_concurrent_same_claim_one_checkpoint(pg, case):
    async def bind():
        async with pg["sf"]() as session, session.begin():
            repo = await repository(session, case)
            r = await repo.bind_context_snapshot(
                command=case["command"], caller_scope=case["scope"]
            )
            return r.disposition

    result = await asyncio.gather(bind(), bind())
    assert set(result) == {
        ContextBindDisposition.BOUND,
        ContextBindDisposition.ALREADY_BOUND_IDENTICAL,
    }
    assert await counts(pg, case["request_id"]) == dict(checkpoint=1, bound=True)


async def test_checkpoint_downgrade_reupgrade_preserves_all_existing_objects_and_rows(
    pg,
    case,
    request,
):
    c = pg["admin"]
    async with pg["sf"]() as session, session.begin():
        repo = await repository(session, case)
        await repo.bind_context_snapshot(
            command=case["command"], caller_scope=case["scope"]
        )
        identity, aid = derive_analysis_identity_from_bound(
            rca_input=pg["assembly"].admitted.rca_input,
            context_fingerprint=case["pins"].context_fingerprint,
        )
        await repo.register_or_link_analysis(
            command=RegisterAnalysisCommand(
                tenant_id=case["scope"].trusted_tenant_id,
                incident_id=case["scope"].expected_incident_id,
                request_id=case["request_id"],
                claim_token=case["command"].claim_token,
                expected_analysis_id=aid,
                expected_identity=identity,
                expected_execution=case["pins"].execution,
            ),
            caller_scope=case["scope"],
        )
    tables = FOUNDATION_TABLES + PHASE4_TABLES + RCA_TABLES
    functions = tuple(
        r[0]
        for r in await c.fetch(
            "SELECT proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND proname NOT LIKE 'guard_kb_%' ORDER BY proname"
        )
    )
    before = await _snapshot_tables_catalog_and_data(
        c, tables=tables, functions=functions
    )
    down = await asyncio.to_thread(
        _run_alembic, pg["admin_url"], "downgrade", "20261207_0004"
    )
    assert down.returncode == 0, down.stderr
    try:
        assert (
            await c.fetchval("SELECT to_regclass('public.rca_runtime_checkpoints')")
            is None
        )
        assert before == await _snapshot_tables_catalog_and_data(
            c, tables=tables, functions=functions
        )
    finally:
        up = await asyncio.to_thread(_run_alembic, pg["admin_url"], "upgrade", "head")
        assert up.returncode == 0, up.stderr
        await c.execute(
            f'GRANT SELECT,INSERT ON rca_runtime_checkpoints TO "{pg["role"]}"'
        )
    assert before == await _snapshot_tables_catalog_and_data(
        c, tables=tables, functions=functions
    )
    evidence(
        "migration_roundtrip",
        dict(
            down_revision="20261207_0004",
            up_revision=await c.fetchval("SELECT version_num FROM alembic_version"),
            tables=list(tables),
            before_sha256=digest(before),
            test_node=request.node.nodeid,
            after_sha256=digest(
                await _snapshot_tables_catalog_and_data(
                    c, tables=tables, functions=functions
                )
            ),
            unchanged=True,
        ),
    )


async def test_factory_integration_and_fresh_process_retrieval(pg, case):
    from app.rca.engine import compute_analysis
    from app.rca.service import AnalysisComputationInput, RCAPersistenceService
    from app.rca.serialization import serialize_rca_contract

    def factory(session, tenant):
        return SqlAlchemyRuntimeCheckpointRepository(
            session, tenant, expected=case["pins"], payload=case["payload"]
        )

    service = RCAPersistenceService(pg["sf"], repository_factory=factory)
    result = await service.bind_request_context(
        command=case["command"], caller_scope=case["scope"]
    )
    assert result.disposition is ContextBindDisposition.BOUND
    async with pg["sf"]() as session, session.begin():
        repo = await repository(session, case, payload=False)
        identity, aid = derive_analysis_identity_from_bound(
            rca_input=pg["assembly"].admitted.rca_input,
            context_fingerprint=case["pins"].context_fingerprint,
        )
        await repo.register_or_link_analysis(
            command=RegisterAnalysisCommand(
                tenant_id=case["scope"].trusted_tenant_id,
                incident_id=case["scope"].expected_incident_id,
                request_id=case["request_id"],
                claim_token=case["command"].claim_token,
                expected_analysis_id=aid,
                expected_identity=identity,
                expected_execution=case["pins"].execution,
            ),
            caller_scope=case["scope"],
        )
        request = await repo.load_request(
            request_id=case["request_id"], caller_scope=case["scope"]
        )
        registration = await repo.load_analysis(
            analysis_id=aid, caller_scope=case["scope"]
        )
        context = await repo.load_context_snapshot(
            incident_id=case["scope"].expected_incident_id,
            incident_revision=case["scope"].expected_incident_revision,
            context_fingerprint=case["pins"].context_fingerprint,
            caller_scope=case["scope"],
        )
        retained = await repo.load_runtime_checkpoint(
            request_id=case["request_id"], caller_scope=case["scope"]
        )
    expected = compute_analysis(
        AnalysisComputationInput(request, registration, context),
        checkpoint=retained,
        expected=case["pins"],
        executed_source_bundle_sha256=case[
            "pins"
        ].execution.executed_source_bundle_sha256,
    )
    data = dict(
        request_id=str(case["request_id"]),
        source=case["pins"].source.model_dump(mode="json"),
        scope=case["scope"].model_dump(mode="json"),
        execution=case["pins"].execution.model_dump(mode="json"),
        wire=case["pins"].wire.model_dump(mode="json"),
        context_fingerprint=case["pins"].context_fingerprint,
        assembly_fingerprint=case["pins"].assembly_fingerprint,
    )
    script = """import asyncio,json,os,sys
from uuid import UUID
from sqlalchemy.ext.asyncio import create_async_engine,async_sessionmaker
from app.rca import context as cx
from app.rca.runtime_checkpoint import SqlAlchemyRuntimeCheckpointRepository
from app.rca.runtime_contracts import RuntimeCheckpointPins,RuntimeWireIdentity,serialize_runtime_contract
from app.rca.models import RCAInputReference,ExecutionPins
from app.rca.persistence_contracts import CallerScopeBinding
from app.rca.engine import compute_analysis
from app.rca.service import AnalysisComputationInput
from app.rca.serialization import serialize_rca_contract
def forbidden(**kw): raise AssertionError("No provider refetch permitted")
cx.assemble_rca_context=forbidden
async def main():
 d=json.load(sys.stdin);decode=lambda cls,v:cls.model_validate_json(json.dumps(v))
 pins=RuntimeCheckpointPins(UUID(d['request_id']),decode(RCAInputReference,d['source']),d['context_fingerprint'],d['assembly_fingerprint'],decode(ExecutionPins,d['execution']),decode(RuntimeWireIdentity,d['wire']))
 scope=decode(CallerScopeBinding,d['scope']);engine=create_async_engine(os.environ['M1_RUNTIME_DSN'])
 try:
  async with async_sessionmaker(engine,expire_on_commit=False)() as session,session.begin():
   repo=SqlAlchemyRuntimeCheckpointRepository(session,scope.trusted_tenant_id,expected=pins)
   await repo.bind_tenant_context()
   checkpoint=await repo.load_runtime_checkpoint(request_id=pins.request_id,caller_scope=scope)
   request=await repo.load_request(request_id=pins.request_id,caller_scope=scope)
   registration=await repo.load_analysis(analysis_id=request.analysis_id,caller_scope=scope)
   context=await repo.load_context_snapshot(incident_id=scope.expected_incident_id,incident_revision=scope.expected_incident_revision,context_fingerprint=pins.context_fingerprint,caller_scope=scope)
  out=compute_analysis(AnalysisComputationInput(request,registration,context),checkpoint=checkpoint,expected=pins,executed_source_bundle_sha256=pins.execution.executed_source_bundle_sha256)
  print(json.dumps(dict(pid=os.getpid(),analysis=json.loads(serialize_rca_contract(out.analysis)),checkpoint_sha256=__import__('hashlib').sha256(checkpoint.checkpoint_bytes).hexdigest(),provider_refetches=0)))
 finally:await engine.dispose()
asyncio.run(main())
"""
    argv = [
        getattr(sys, "_base_executable", sys.executable),
        "-B",
        "-c",
        "import sys;sys.path[:]=" + repr(sys.path) + "\n" + script,
    ]
    started = datetime.now(timezone.utc).isoformat()
    tick = time.monotonic()

    def run():
        child = subprocess.Popen(
            argv,
            cwd=BACKEND,
            env={
                **os.environ,
                "M1_RUNTIME_DSN": pg["runtime_dsn"].replace(
                    "postgresql://", "postgresql+asyncpg://"
                ),
            },
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            stdout, stderr = child.communicate(canonical(data), timeout=90)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            raise
        return child.pid, child.returncode, stdout, stderr

    pid, exit_code, stdout, stderr = await asyncio.to_thread(run)
    evidence(
        "fresh_process",
        dict(
            pid=pid,
            parent_pid=os.getpid(),
            command=argv,
            exit_code=exit_code,
            started_utc=started,
            ended_utc=datetime.now(timezone.utc).isoformat(),
            elapsed_seconds=time.monotonic() - tick,
            stdout_sha256=hashlib.sha256(stdout).hexdigest(),
            stderr_sha256=hashlib.sha256(stderr).hexdigest(),
        ),
    )
    root = os.environ.get("AEGISOPS_M1_CAPTURE_DIR")
    if root:
        for name, raw in [
            ("fresh_process.stdout.bin", stdout),
            ("fresh_process.stderr.bin", stderr),
        ]:
            with (Path(root) / name).open("xb") as f:
                f.write(raw)
    assert exit_code == 0, stderr[-1000:]
    observed = json.loads(stdout)
    assert observed["pid"] == pid and pid != os.getpid()
    assert observed["analysis"] == json.loads(serialize_rca_contract(expected.analysis))
    assert (
        observed["checkpoint_sha256"]
        == hashlib.sha256(retained.checkpoint_bytes).hexdigest()
    )
    assert observed["provider_refetches"] == 0


@pytest.mark.parametrize(
    "assignment",
    [
        "incident_revision=0",
        "incident_revision=1.5",
        "incident_revision=18446744073709551616",
        "context_fingerprint='BAD'",
        "assembly_fingerprint='BAD'",
        "source_bundle_sha256='BAD'",
        "checkpoint_schema_version='BAD'",
        "checkpoint_bytes=''::bytea",
        "checkpoint_bytes=decode(repeat('61',16777217),'hex')",
    ],
)
async def test_database_checks_are_enforced(pg, case, assignment):
    async with pg["sf"]() as session, session.begin():
        repo = await repository(session, case)
        await repo.bind_context_snapshot(
            command=case["command"], caller_scope=case["scope"]
        )
    c = pg["admin"]
    await c.execute(
        "ALTER TABLE rca_runtime_checkpoints DISABLE TRIGGER trg_rca_runtime_checkpoints_append"
    )
    try:
        with pytest.raises(asyncpg.CheckViolationError) as e:
            await c.execute(
                "UPDATE rca_runtime_checkpoints SET "
                + assignment
                + " WHERE request_id=$1",
                case["request_id"],
            )
        assert e.value.sqlstate == "23514"
    finally:
        await c.execute(
            "ALTER TABLE rca_runtime_checkpoints ENABLE TRIGGER trg_rca_runtime_checkpoints_append"
        )


async def test_server_clock_expired_claim_cannot_bind(pg, case, monkeypatch):
    # Real 35-second PostgreSQL lease; no synthetic clock or modified claim row.
    start = time.monotonic()
    with pytest.raises(RCAClaimLostError):
        async with pg["sf"]() as session, session.begin():
            repo = await repository(session, case)
            original = session.execute

            async def delayed(statement, *args, **kwargs):
                if (
                    getattr(getattr(statement, "table", None), "name", None)
                    == "rca_runtime_checkpoints"
                ):
                    await asyncio.sleep(35.1)
                return await original(statement, *args, **kwargs)

            monkeypatch.setattr(session, "execute", delayed)
            await repo.bind_context_snapshot(
                command=case["command"], caller_scope=case["scope"]
            )
    assert await counts(pg, case["request_id"]) == dict(checkpoint=0, bound=False)
    evidence(
        "expired_lease",
        dict(
            elapsed_seconds=time.monotonic() - start,
            expected_reason="CLAIM_LOST",
            checkpoint_count=0,
            bound=False,
            real_clock=True,
            expired_at_checkpoint_insert=True,
        ),
    )


@pytest.mark.parametrize(
    "field",
    [
        "request_id",
        "source",
        "context_fingerprint",
        "assembly_fingerprint",
        "execution",
        "wire",
    ],
)
async def test_each_independent_pin_group_is_required(pg, case, field):
    async with pg["sf"]() as session, session.begin():
        repo = await repository(session, case)
        await repo.bind_context_snapshot(
            command=case["command"], caller_scope=case["scope"]
        )
    pins = case["pins"]
    mutants = dict(
        request_id=uuid4(),
        source=pins.source.model_copy(update={"environment": "wrong-environment"}),
        context_fingerprint="9" * 64,
        assembly_fingerprint="9" * 64,
        execution=pins.execution.model_copy(
            update={"executed_source_bundle_sha256": "9" * 64}
        ),
        wire=pins.wire.model_copy(update={"wire_sha256": "9" * 64}),
    )
    changed = {**case, "pins": replace(pins, **{field: mutants[field]})}
    with pytest.raises(RuntimeCheckpointError):
        async with pg["sf"]() as session, session.begin():
            repo = await repository(session, changed, payload=False)
            await repo.load_runtime_checkpoint(
                request_id=case["request_id"], caller_scope=case["scope"]
            )
    assert await counts(pg, case["request_id"]) == dict(checkpoint=1, bound=True)


async def test_identical_context_does_not_hide_different_assembly(pg, case):
    async with pg["sf"]() as session, session.begin():
        repo = await repository(session, case)
        await repo.bind_context_snapshot(
            command=case["command"], caller_scope=case["scope"]
        )
    original = await pg["admin"].fetchrow(
        "SELECT * FROM rca_runtime_checkpoints WHERE request_id=$1", case["request_id"]
    )
    # Deliberately altered diagnostics are a negative fixture, not a measurement.
    altered = pg["assembly"].model_copy(
        update={"elapsed_assembly_ns": pg["assembly"].elapsed_assembly_ns + 1}
    )
    from app.rca.runtime_contracts import RuntimeCheckpointPayload
    import base64
    from app.rca.context import serialize_context_assembly_result

    raw = serialize_context_assembly_result(altered)
    payload = RuntimeCheckpointPayload.model_validate_json(
        json.dumps(
            {
                **case["payload"].model_dump(mode="json"),
                "serialized_context_assembly_base64": base64.b64encode(raw).decode(),
                "assembly_fingerprint": hashlib.sha256(raw).hexdigest(),
            }
        )
    )
    changed = {
        **case,
        "payload": payload,
        "pins": replace(
            case["pins"], assembly_fingerprint=payload.assembly_fingerprint
        ),
    }
    with pytest.raises(RuntimeCheckpointError):
        async with pg["sf"]() as session, session.begin():
            repo = await repository(session, changed)
            await repo.bind_context_snapshot(
                command=case["command"], caller_scope=case["scope"]
            )
    assert (
        await pg["admin"].fetchrow(
            "SELECT * FROM rca_runtime_checkpoints WHERE request_id=$1",
            case["request_id"],
        )
        == original
    )


@pytest.mark.parametrize("kind", ["duplicate", "request_fk", "context_fk"])
async def test_database_identity_and_foreign_keys(pg, case, kind):
    async with pg["sf"]() as session, session.begin():
        repo = await repository(session, case)
        await repo.bind_context_snapshot(
            command=case["command"], caller_scope=case["scope"]
        )
    c = pg["admin"]
    if kind == "duplicate":
        with pytest.raises(asyncpg.UniqueViolationError) as error:
            await c.execute(
                "INSERT INTO rca_runtime_checkpoints SELECT * FROM rca_runtime_checkpoints WHERE request_id=$1",
                case["request_id"],
            )
        assert error.value.sqlstate == "23505"
    else:
        await c.execute(
            "ALTER TABLE rca_runtime_checkpoints DISABLE TRIGGER trg_rca_runtime_checkpoints_append"
        )
        try:
            with pytest.raises(asyncpg.ForeignKeyViolationError) as error:
                if kind == "request_fk":
                    await c.execute(
                        "UPDATE rca_runtime_checkpoints SET request_id=$1 WHERE request_id=$2",
                        uuid4(),
                        case["request_id"],
                    )
                else:
                    await c.execute(
                        "UPDATE rca_runtime_checkpoints SET context_fingerprint=repeat('f',64) WHERE request_id=$1",
                        case["request_id"],
                    )
            assert error.value.sqlstate == "23503"
        finally:
            await c.execute(
                "ALTER TABLE rca_runtime_checkpoints ENABLE TRIGGER trg_rca_runtime_checkpoints_append"
            )
