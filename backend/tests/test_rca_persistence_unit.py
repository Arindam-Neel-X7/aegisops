"""Non-integration unit tests for Task 5.9-RP1 RCA persistence repository.

Covers:
- AST proof that SqlAlchemyRCARepository never calls begin/begin_nested/commit/rollback
- Caller-owned active transaction enforcement before any SQL execution
- Pre-SQL authorization rejection with 0 DB calls (R1-F14)
- Bounded sanitized DB error translation with zero SQL/credential leaks (Exit Gate 6)
- Runtime role (NOSUPERUSER / NOBYPASSRLS) & READ COMMITTED isolation guards
- Tenant context bind & readback mismatch detection
- Stored record mirror/byte/timestamp corruption detection across all 7 tables
"""

from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.rca import (
    RCAAnalysisRecord,
    RCAAnalysisResultRecord,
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
    AdmitReanalysisCommand,
    CallerScopeBinding,
    ContextMode,
    ReanalysisAuthorization,
    compute_reanalysis_admission_digest,
)
from app.rca.repository import (
    RCAPersistenceCorruptionError,
    RCAPersistenceInputError,
    RCAPersistenceStoreError,
    RCAPersistenceTenantError,
    RCAReanalysisUnauthorizedError,
    RCARequestIdentityConflictError,
    SqlAlchemyRCARepository,
    _reconstruct_analysis_record,
    _reconstruct_attempt_record,
    _reconstruct_context_record,
    _reconstruct_request_record,
    _reconstruct_result_record,
    _reconstruct_target_record,
    translate_rca_db_error,
    verify_runtime_role_and_isolation,
)
from app.rca.serialization import serialize_rca_contract

BACKEND_DIR = Path(__file__).resolve().parents[1]
TENANT_A = UUID("11111111-1111-4111-8111-111111111111")
TENANT_B = UUID("22222222-2222-4222-8222-222222222222")
INCIDENT_A = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")


def _utc(offset_seconds: int = 0) -> datetime:
    return datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc) + timedelta(
        seconds=offset_seconds
    )


def _hex64(ch: str) -> str:
    return ch * 64


def _hex40(ch: str) -> str:
    return ch * 40


def _make_mock_session(*, in_transaction: bool = True) -> MagicMock:
    session = MagicMock(spec=AsyncSession)
    session.in_transaction.return_value = in_transaction
    session.execute = AsyncMock()
    session.scalar = AsyncMock()
    session.scalars = AsyncMock()
    return session


def _build_bundle() -> dict[str, Any]:
    t0 = _utc(0)
    src = RCAInputReference(
        tenant_id=TENANT_A,
        environment="evaluation",
        incident_id=INCIDENT_A,
        incident_revision=1,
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
        policy_fingerprint=_hex64("d"),
        algorithm_version="rca-baseline/1.0",
        executed_source_bundle_sha256=_hex64("e"),
        code_revision=_hex40("f"),
    )
    rca_input = RCAInput(source=src, execution=exe)
    providers = (
        ProviderCoverage(
            provider="victoriametrics", available=True, reason=None, truncated=False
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
        tenant_id=TENANT_A,
        environment="evaluation",
        incident_id=INCIDENT_A,
        incident_revision=1,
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
        generation=1,
        input=rca_input,
        context=ctx,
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
    analysis = RCAAnalysis(
        analysis_id=aid,
        identity=ident,
        generation=1,
        input=rca_input,
        context=ctx,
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
        result_fingerprint=compute_result_fingerprint(draft_analysis),
    )
    scope = CallerScopeBinding(
        trusted_tenant_id=TENANT_A,
        trusted_environment="evaluation",
        expected_incident_id=INCIDENT_A,
        expected_incident_revision=1,
        expected_incident_revision_fingerprint=src.incident_revision_fingerprint,
        expected_handoff_fingerprint=src.handoff_fingerprint,
    )
    return {
        "input": rca_input,
        "context": ctx,
        "identity": ident,
        "analysis_id": aid,
        "analysis": analysis,
        "scope": scope,
    }


def test_repository_ast_never_owns_transactions_and_deferred_modules_absent() -> None:
    """Exit Gate 1: repository.py never calls begin/begin_nested/commit/rollback."""
    repo_path = BACKEND_DIR / "app" / "rca" / "repository.py"
    tree = ast.parse(repo_path.read_text(encoding="utf-8"))
    forbidden_methods = {"begin", "begin_nested", "commit", "rollback", "close"}
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in forbidden_methods:
                found.append(node.func.attr)
    assert found == [], f"Repository must never own transactions: {found}"
    assert (BACKEND_DIR / "app" / "rca" / "service.py").exists()
    for deferred in (
        "engine.py",
        "confidence.py",
        "handoff.py",
        "runtime.py",
        "evaluation.py",
        "observability.py",
    ):
        assert not (BACKEND_DIR / "app" / "rca" / deferred).exists()


def test_repository_constructor_rejects_invalid_session_or_tenant() -> None:
    session = _make_mock_session(in_transaction=True)
    with pytest.raises(RCAPersistenceInputError):
        SqlAlchemyRCARepository("not-a-session", TENANT_A)  # type: ignore[arg-type]
    with pytest.raises(RCAPersistenceTenantError):
        SqlAlchemyRCARepository(session, str(TENANT_A))  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_repository_requires_caller_owned_active_transaction() -> None:
    """Every repository DB operation rejects when session.in_transaction() is False."""
    session = _make_mock_session(in_transaction=False)
    repo = SqlAlchemyRCARepository(session, TENANT_A)

    with pytest.raises(RCAPersistenceStoreError):
        await repo.bind_tenant_context()
    with pytest.raises(RCAPersistenceStoreError):
        await repo.verify_runtime_role_and_isolation()
    with pytest.raises(RCAPersistenceStoreError):
        await repo.get_server_utc_time()
    with pytest.raises(RCAPersistenceStoreError):
        await repo.load_request(request_id=uuid4())
    with pytest.raises(RCAPersistenceStoreError):
        await repo.load_incident_target(incident_id=INCIDENT_A)

    assert session.execute.await_count == 0
    assert session.scalar.await_count == 0


@pytest.mark.asyncio
async def test_reanalysis_unauthorized_rejects_pre_sql_with_zero_queries() -> None:
    """R1-F14: unauthorized REANALYSE rejects before touching the session."""
    bundle = _build_bundle()
    session = _make_mock_session(in_transaction=False)
    repo = SqlAlchemyRCARepository(session, TENANT_A)
    tok = uuid4()
    auth = ReanalysisAuthorization(
        authorized_actor_id="op-1",
        authorization_ref="ticket-1",
        trusted_tenant_id=TENANT_A,
        trusted_environment="evaluation",
        authorized=True,
    )
    cmd = AdmitReanalysisCommand(
        request_id=derive_request_id(
            ReanalysisRequestIdentity(
                tenant_id=TENANT_A, environment="evaluation", request_token=tok
            )
        ),
        identity=ReanalysisRequestIdentity(
            tenant_id=TENANT_A, environment="evaluation", request_token=tok
        ),
        context_mode=ContextMode.REFRESH,
        reused_context_fingerprint=None,
        authorization=auth,
        rca_input=bundle["input"],
        request_payload_sha256=compute_reanalysis_admission_digest(
            request_token=tok,
            context_mode=ContextMode.REFRESH,
            reused_context_fingerprint=None,
            authorization=auth,
            rca_input=bundle["input"],
        ),
    )

    with pytest.raises(RCAReanalysisUnauthorizedError):
        await repo.admit_reanalysis_request(
            command=cmd,
            caller_scope=bundle["scope"],
            authorization_verifier=lambda _a: False,
        )
    assert session.execute.await_count == 0
    assert session.scalar.await_count == 0


@pytest.mark.asyncio
async def test_verify_runtime_role_and_isolation_guards() -> None:
    # 1. Wrong isolation level rejected
    s1 = _make_mock_session(in_transaction=True)
    r1 = MagicMock()
    r1.scalar_one_or_none.return_value = "repeatable read"
    s1.execute = AsyncMock(return_value=r1)
    with pytest.raises(RCAPersistenceTenantError) as exc1:
        await verify_runtime_role_and_isolation(s1)
    assert exc1.value.reason == "INVALID_ISOLATION_LEVEL"

    # 2. Superuser / BYPASSRLS role rejected
    for role_flags in ((True, False), (False, True), (True, True)):
        s2 = _make_mock_session(in_transaction=True)
        iso_res = MagicMock()
        iso_res.scalar_one_or_none.return_value = "read committed"
        role_res = MagicMock()
        role_res.first.return_value = role_flags
        s2.execute = AsyncMock(side_effect=[iso_res, role_res])
        with pytest.raises(RCAPersistenceTenantError) as exc2:
            await verify_runtime_role_and_isolation(s2)
        assert exc2.value.reason == "PRIVILEGED_RUNTIME_ROLE"

    # 3. Valid READ COMMITTED + non-superuser + NOBYPASSRLS succeeds
    s3 = _make_mock_session(in_transaction=True)
    iso_ok = MagicMock()
    iso_ok.scalar_one_or_none.return_value = "read committed"
    role_ok = MagicMock()
    role_ok.first.return_value = (False, False)
    s3.execute = AsyncMock(side_effect=[iso_ok, role_ok])
    await verify_runtime_role_and_isolation(s3)


@pytest.mark.asyncio
async def test_bind_and_verify_tenant_context_detects_readback_mismatch() -> None:
    session = _make_mock_session(in_transaction=True)
    session.scalar = AsyncMock(return_value=str(TENANT_B))
    repo = SqlAlchemyRCARepository(session, TENANT_A)

    with pytest.raises(RCAPersistenceTenantError):
        await repo.bind_tenant_context()

    session.scalar = AsyncMock(return_value="")
    with pytest.raises(RCAPersistenceTenantError):
        await repo.load_incident_target(incident_id=INCIDENT_A)

    session.scalar = AsyncMock(return_value="not-a-uuid")
    with pytest.raises(RCAPersistenceTenantError):
        await repo.load_incident_target(incident_id=INCIDENT_A)


def test_translate_rca_db_error_produces_bounded_sanitized_errors() -> None:
    """Exit Gate 6: DB errors produce bounded typed errors without credentials or SQL details."""
    secret_stmt = "INSERT INTO rca_requests (tenant_id) VALUES ('postgresql://user:TOP_SECRET_PWD@db.internal:5432/prod')"

    class _FakeOrig(Exception):
        def __init__(self, pgcode: str) -> None:
            super().__init__(
                "DETAIL: Key (tenant_id)=(1111) failed on postgresql://user:TOP_SECRET_PWD@db.internal:5432/prod"
            )
            self.pgcode = pgcode

    cases: list[tuple[Exception, type[Exception], bool]] = [
        (
            DBAPIError(secret_stmt, {}, _FakeOrig("42501")),
            RCAPersistenceTenantError,
            False,
        ),
        (
            DBAPIError(secret_stmt, {}, _FakeOrig("55000")),
            RCAPersistenceInputError,
            False,
        ),
        (
            IntegrityError(secret_stmt, {}, _FakeOrig("23505")),
            RCARequestIdentityConflictError,
            False,
        ),
        (
            IntegrityError(secret_stmt, {}, _FakeOrig("23503")),
            RCAPersistenceInputError,
            False,
        ),
        (
            IntegrityError(secret_stmt, {}, _FakeOrig("23514")),
            RCAPersistenceInputError,
            False,
        ),
        (
            IntegrityError(secret_stmt, {}, _FakeOrig("23502")),
            RCAPersistenceInputError,
            False,
        ),
        (
            OperationalError(secret_stmt, {}, _FakeOrig("40001")),
            RCAPersistenceStoreError,
            True,
        ),
        (
            SQLAlchemyError("SELECT * FROM tenants WHERE password='TOP_SECRET_PWD'"),
            RCAPersistenceStoreError,
            True,
        ),
        (
            RuntimeError("postgresql://aegisops:TOP_SECRET_PWD@localhost:5432/prod"),
            RCAPersistenceStoreError,
            True,
        ),
    ]

    forbidden_substrings = (
        "TOP_SECRET_PWD",
        "postgresql://",
        "db.internal",
        "INSERT INTO",
        "SELECT *",
        "DETAIL:",
        "rca_requests",
    )
    for raw_exc, expected_cls, expected_recoverable in cases:
        translated = translate_rca_db_error(raw_exc)
        assert isinstance(translated, expected_cls)
        assert translated.recoverable is expected_recoverable
        msg = str(translated)
        assert 1 <= len(msg) <= 128
        for leak in forbidden_substrings:
            assert leak not in msg


def test_stored_record_reconstruction_rejects_corruption_and_mirror_drift() -> None:
    """All _reconstruct_* helpers reject non-canonical bytes, mirror drift, and naive datetimes."""
    bundle = _build_bundle()
    ctx: RCAContextSnapshot = bundle["context"]
    analysis: RCAAnalysis = bundle["analysis"]
    inp: RCAInput = bundle["input"]
    t0 = _utc(0)

    # 1. Non-canonical whitespace in context_payload
    bad_ctx_row = RCAContextSnapshotRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_A,
        incident_revision=Decimal(1),
        context_fingerprint=ctx.context_fingerprint,
        schema_version=ctx.schema_version,
        environment="evaluation",
        incident_revision_fingerprint=ctx.source.incident_revision_fingerprint,
        handoff_fingerprint=ctx.source.handoff_fingerprint,
        evidence_count=0,
        provider_count=1,
        context_payload=b" " + serialize_rca_contract(ctx),
        created_at=t0,
    )
    with pytest.raises(RCAPersistenceCorruptionError):
        _reconstruct_context_record(bad_ctx_row, expected_tenant_id=TENANT_A)

    # 2. Tampered mirror status on rca_analysis_results
    bad_res_row = RCAAnalysisResultRecord(
        tenant_id=TENANT_A,
        analysis_id=analysis.analysis_id,
        schema_version=analysis.schema_version,
        status="FAILED",  # payload is INSUFFICIENT_CONTEXT
        reason="PROCESSING_FAILURE",
        truncated=False,
        hypothesis_count=0,
        result_fingerprint=analysis.result_fingerprint,
        analysis_payload=serialize_rca_contract(analysis),
        committed_at=t0,
    )
    with pytest.raises(RCAPersistenceCorruptionError):
        _reconstruct_result_record(bad_res_row, expected_tenant_id=TENANT_A)

    # 3. Mismatched policy_version mirror on rca_analyses
    bad_an_row = RCAAnalysisRecord(
        tenant_id=TENANT_A,
        environment="evaluation",
        incident_id=INCIDENT_A,
        incident_revision=Decimal(1),
        incident_revision_fingerprint=inp.source.incident_revision_fingerprint,
        handoff_fingerprint=inp.source.handoff_fingerprint,
        context_fingerprint=ctx.context_fingerprint,
        policy_fingerprint=inp.execution.policy_fingerprint,
        algorithm_version=inp.execution.algorithm_version,
        executed_source_bundle_sha256=inp.execution.executed_source_bundle_sha256,
        analysis_id=analysis.analysis_id,
        generation=Decimal(1),
        handoff_id=inp.source.handoff_id,
        policy_version="tampered-policy/9.9",
        code_revision=inp.execution.code_revision,
        input_schema_version=inp.schema_version,
        input_payload=serialize_rca_contract(inp),
        registered_at=t0,
    )
    with pytest.raises(RCAPersistenceCorruptionError):
        _reconstruct_analysis_record(bad_an_row, expected_tenant_id=TENANT_A)

    # 4. Naive datetime on rca_incident_targets
    bad_target_row = RCAIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_A,
        created_at=datetime(2026, 12, 7, 12, 0, 0),  # naive
        last_allocated_generation=Decimal(0),
        current_incident_revision=None,
        current_generation=None,
        current_analysis_id=None,
        current_lifecycle_state="unregistered",
        updated_at=t0,
    )
    with pytest.raises(RCAPersistenceCorruptionError):
        _reconstruct_target_record(bad_target_row, expected_tenant_id=TENANT_A)

    # 5. Partial lease on rca_requests
    bad_req_row = RCARequestRecord(
        tenant_id=TENANT_A,
        request_id=uuid4(),
        command_kind="DELIVERY",
        environment="evaluation",
        incident_id=INCIDENT_A,
        incident_revision=Decimal(1),
        incident_revision_fingerprint=inp.source.incident_revision_fingerprint,
        publication_event_id=uuid4(),
        request_token=None,
        context_mode="DELIVERY_BIND",
        reused_context_fingerprint=None,
        authorized_actor_id=None,
        authorization_ref=None,
        handoff_id=inp.source.handoff_id,
        handoff_fingerprint=inp.source.handoff_fingerprint,
        policy_version=inp.execution.policy_version,
        policy_fingerprint=inp.execution.policy_fingerprint,
        algorithm_version=inp.execution.algorithm_version,
        executed_source_bundle_sha256=inp.execution.executed_source_bundle_sha256,
        code_revision=inp.execution.code_revision,
        input_payload=serialize_rca_contract(inp),
        request_payload_sha256=_hex64("0"),
        created_at=t0,
        bound_context_fingerprint=None,
        context_bound_at=None,
        analysis_id=None,
        analysis_linked_at=None,
        request_state="admitted",
        attempt_count=1,
        claim_token=uuid4(),
        claimed_by=None,
        claimed_at=None,
        claim_expires_at=None,
        last_error_code=None,
        updated_at=t0,
    )
    with pytest.raises(RCAPersistenceCorruptionError):
        _reconstruct_request_record(bad_req_row, expected_tenant_id=TENANT_A)

    # 6. Mismatched duration_seconds mirror on rca_run_attempts
    attempt = RCARunAttempt(
        attempt_id=uuid4(),
        request_id=uuid4(),
        analysis_id=analysis.analysis_id,
        identity_unavailable_reason=None,
        started_at=t0,
        finished_at=t0 + timedelta(seconds=2),
        duration_seconds=2.0,
        failures=(
            RCAFailure(
                stage="PERSISTENCE",
                code=FailureCode.PERSISTENCE_FAILURE,
                recoverable=True,
            ),
        ),
    )
    bad_att_row = RCARunAttemptRecord(
        tenant_id=TENANT_A,
        attempt_id=attempt.attempt_id,
        request_id=attempt.request_id,
        attempt_number=1,
        claim_token=uuid4(),
        worker_id="worker-1",
        analysis_id=attempt.analysis_id,
        identity_unavailable_reason=None,
        outcome="RECOVERABLE_FAILURE",
        failure_stage="PERSISTENCE",
        failure_code="PERSISTENCE_FAILURE",
        started_at=attempt.started_at,
        finished_at=attempt.finished_at,
        duration_seconds=9.9,  # mismatches payload 2.0
        attempt_payload=serialize_rca_contract(attempt),
        recorded_at=t0 + timedelta(seconds=2),
    )
    with pytest.raises(RCAPersistenceCorruptionError):
        _reconstruct_attempt_record(bad_att_row, expected_tenant_id=TENANT_A)


# ============================================================================
# TASK 5.9-S1: PERSISTENCE LIFECYCLE SERVICE UNIT TESTS
# ============================================================================


class _TrackedTxContext:
    def __init__(self, tracker: _TrackedSessionFactory) -> None:
        self._tracker = tracker

    async def __aenter__(self) -> _TrackedTxContext:
        self._tracker.active_transactions += 1
        self._tracker.total_transactions += 1
        self._tracker.events.append("tx_begin")
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self._tracker.active_transactions -= 1
        if exc_type is None:
            self._tracker.committed_transactions += 1
            self._tracker.events.append("tx_commit")
        else:
            self._tracker.rolled_back_transactions += 1
            self._tracker.events.append("tx_rollback")
        return False


class _TrackedSessionContext:
    def __init__(self, tracker: _TrackedSessionFactory) -> None:
        self._tracker = tracker
        self._session = _make_mock_session(in_transaction=True)
        self._session.begin = MagicMock(
            side_effect=lambda: _TrackedTxContext(self._tracker)
        )

    async def __aenter__(self) -> MagicMock:
        self._tracker.active_sessions += 1
        self._tracker.total_sessions += 1
        return self._session

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self._tracker.active_sessions -= 1
        return False


class _TrackedSessionFactory:
    def __init__(self, *, fail_on_open: Exception | None = None) -> None:
        self.active_sessions = 0
        self.active_transactions = 0
        self.total_sessions = 0
        self.total_transactions = 0
        self.committed_transactions = 0
        self.rolled_back_transactions = 0
        self.events: list[str] = []
        self._fail_on_open = fail_on_open

    def __call__(self) -> _TrackedSessionContext:
        if self._fail_on_open is not None:
            raise self._fail_on_open
        return _TrackedSessionContext(self)


def _make_persisted_request(
    *,
    bundle: dict[str, Any],
    request_state: Any,
    bound_ctx_fp: str | None = None,
    analysis_id: UUID | None = None,
    attempt_count: int = 0,
    lease: Any = None,
    pub_event_id: UUID | None = None,
) -> Any:
    from app.rca.persistence_contracts import (
        CommandKind,
        PersistedRequestRecord,
        RequestState,
        compute_delivery_admission_digest,
    )

    t0 = _utc(0)
    peid = pub_event_id or uuid4()
    delivery_ident = DeliveryRequestIdentity(
        tenant_id=TENANT_A,
        environment="evaluation",
        publication_event_id=peid,
    )
    req_id = derive_request_id(delivery_ident)
    digest = compute_delivery_admission_digest(
        publication_event_id=peid,
        rca_input=bundle["input"],
    )
    return PersistedRequestRecord(
        tenant_id=TENANT_A,
        request_id=req_id,
        command_kind=CommandKind.DELIVERY,
        environment="evaluation",
        incident_id=INCIDENT_A,
        incident_revision=1,
        incident_revision_fingerprint=bundle[
            "input"
        ].source.incident_revision_fingerprint,
        publication_event_id=peid,
        request_token=None,
        context_mode=ContextMode.DELIVERY_BIND,
        reused_context_fingerprint=None,
        authorized_actor_id=None,
        authorization_ref=None,
        rca_input=bundle["input"],
        request_payload_sha256=digest,
        created_at=t0,
        bound_context_fingerprint=bound_ctx_fp,
        context_bound_at=t0 + timedelta(seconds=1) if bound_ctx_fp else None,
        analysis_id=analysis_id,
        analysis_linked_at=t0 + timedelta(seconds=2) if analysis_id else None,
        request_state=RequestState(request_state),
        attempt_count=attempt_count,
        lease=lease,
        last_error_code=None,
        updated_at=t0 + timedelta(seconds=3),
    )


def test_s1_service_constructor_and_command_builder_validation() -> None:
    """Service constructor & admission builders enforce strict input bounds pre-SQL."""
    from app.rca.service import (
        RCAPersistenceService,
        build_delivery_admission_command,
        build_reanalysis_admission_command,
    )

    sf = _TrackedSessionFactory()
    with pytest.raises(RCAPersistenceInputError):
        RCAPersistenceService("not-callable")  # type: ignore[arg-type]
    with pytest.raises(RCAPersistenceInputError):
        RCAPersistenceService(sf, default_lease_seconds=1)  # type: ignore[arg-type]
    with pytest.raises(RCAPersistenceInputError):
        RCAPersistenceService(sf, default_worker_id="bad worker\n")  # type: ignore[arg-type]
    with pytest.raises(RCAPersistenceInputError):
        RCAPersistenceService(sf, repository_factory="bad")  # type: ignore[arg-type]

    bundle = _build_bundle()
    d_cmd = build_delivery_admission_command(
        publication_event_id=uuid4(),
        rca_input=bundle["input"],
    )
    assert d_cmd.identity.tenant_id == TENANT_A

    auth = ReanalysisAuthorization(
        authorized_actor_id="sre-1",
        authorization_ref="chg-101",
        trusted_tenant_id=TENANT_A,
        trusted_environment="evaluation",
        authorized=True,
    )
    r_cmd = build_reanalysis_admission_command(
        request_token=uuid4(),
        context_mode=ContextMode.REUSE_BOUND,
        reused_context_fingerprint=bundle["context"].context_fingerprint,
        authorization=auth,
        rca_input=bundle["input"],
    )
    assert r_cmd.reused_context_fingerprint == bundle["context"].context_fingerprint

    with pytest.raises(RCAPersistenceInputError):
        build_reanalysis_admission_command(
            request_token=uuid4(),
            context_mode=ContextMode.REFRESH,
            reused_context_fingerprint=bundle["context"].context_fingerprint,
            authorization=auth,
            rca_input=bundle["input"],
        )


@pytest.mark.asyncio
async def test_s1_pre_sql_reanalysis_auth_rejection_opens_zero_db_sessions() -> None:
    """R1-F14: Unauthorized REANALYSE opens 0 DB sessions and calls 0 external ports."""
    from app.rca.service import (
        RCAPersistenceService,
        build_reanalysis_admission_command,
    )

    bundle = _build_bundle()
    sf = _TrackedSessionFactory()
    svc = RCAPersistenceService(sf)  # type: ignore[arg-type]
    auth = ReanalysisAuthorization(
        authorized_actor_id="untrusted-actor",
        authorization_ref="chg-denied",
        trusted_tenant_id=TENANT_A,
        trusted_environment="evaluation",
        authorized=True,
    )
    cmd = build_reanalysis_admission_command(
        request_token=uuid4(),
        context_mode=ContextMode.REFRESH,
        authorization=auth,
        rca_input=bundle["input"],
    )
    auth_calls = 0
    ctx_calls = 0
    comp_calls = 0

    def deny_verifier(_a: ReanalysisAuthorization) -> bool:
        nonlocal auth_calls
        auth_calls += 1
        return False

    async def ctx_provider(_inp: RCAInput) -> RCAContextSnapshot:
        nonlocal ctx_calls
        ctx_calls += 1
        return bundle["context"]

    async def comp_port(_ci: Any) -> RCAAnalysis:
        nonlocal comp_calls
        comp_calls += 1
        return bundle["analysis"]

    with pytest.raises(RCAReanalysisUnauthorizedError):
        await svc.execute_reanalysis_lifecycle(
            command=cmd,
            caller_scope=bundle["scope"],
            authorization_verifier=deny_verifier,
            context_provider=ctx_provider,
            analysis_computer=comp_port,
        )

    assert auth_calls == 1
    assert sf.total_sessions == 0
    assert sf.total_transactions == 0
    assert ctx_calls == 0
    assert comp_calls == 0


@pytest.mark.asyncio
async def test_s1_lifecycle_commits_between_stages_and_runs_io_outside_db_locks() -> (
    None
):
    """Exit Gates 1 & 8: Exact tx commit ordering; provider & compute run with 0 active DB tx."""
    from app.rca.persistence_contracts import (
        AdmissionDisposition,
        AnalysisRegistrationResult,
        BindContextResult,
        ClaimDisposition,
        ClaimLease,
        ClaimRequestResult,
        CommitAnalysisResultOutcome,
        CompletionDisposition,
        ContextBindDisposition,
        PersistedAnalysisRecord,
        PersistedAnalysisResultRecord,
        PersistedContextSnapshotRecord,
        PersistedIncidentTargetRecord,
        RegistrationDisposition,
        RequestAdmissionResult,
        RequestState,
        TargetLifecycleState,
    )
    from app.rca.service import (
        AnalysisComputationInput,
        AnalysisComputationOutput,
        LifecycleOutcome,
        RCAPersistenceService,
        build_delivery_admission_command,
    )

    bundle = _build_bundle()
    sf = _TrackedSessionFactory()
    t0 = _utc(0)
    peid = uuid4()
    cmd = build_delivery_admission_command(
        publication_event_id=peid,
        rca_input=bundle["input"],
    )
    claim_token = uuid4()
    lease = ClaimLease(
        claim_token=claim_token,
        claimed_by="worker-s1",
        claimed_at=t0 + timedelta(seconds=1),
        claim_expires_at=t0 + timedelta(seconds=31),
    )
    req_admitted = _make_persisted_request(
        bundle=bundle, request_state=RequestState.ADMITTED, pub_event_id=peid
    )
    req_claimed = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.ADMITTED,
        attempt_count=1,
        lease=lease,
        pub_event_id=peid,
    )
    req_bound = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.CONTEXT_BOUND,
        bound_ctx_fp=bundle["context"].context_fingerprint,
        attempt_count=1,
        lease=lease,
        pub_event_id=peid,
    )
    req_linked = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.ANALYSIS_LINKED,
        bound_ctx_fp=bundle["context"].context_fingerprint,
        analysis_id=bundle["analysis"].analysis_id,
        attempt_count=1,
        lease=lease,
        pub_event_id=peid,
    )
    req_completed = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.COMPLETED,
        bound_ctx_fp=bundle["context"].context_fingerprint,
        analysis_id=bundle["analysis"].analysis_id,
        attempt_count=1,
        lease=None,
        pub_event_id=peid,
    )
    snap_rec = PersistedContextSnapshotRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_A,
        incident_revision=1,
        context_fingerprint=bundle["context"].context_fingerprint,
        environment="evaluation",
        incident_revision_fingerprint=bundle[
            "input"
        ].source.incident_revision_fingerprint,
        handoff_fingerprint=bundle["input"].source.handoff_fingerprint,
        evidence_count=0,
        provider_count=1,
        context=bundle["context"],
        created_at=t0 + timedelta(seconds=1),
    )
    reg_rec = PersistedAnalysisRecord(
        analysis_id=bundle["analysis"].analysis_id,
        identity=bundle["analysis"].identity,
        generation=1,
        rca_input=bundle["input"],
        registered_at=t0 + timedelta(seconds=2),
    )
    target_pending = PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_A,
        created_at=t0,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_generation=1,
        current_analysis_id=bundle["analysis"].analysis_id,
        current_lifecycle_state=TargetLifecycleState.PENDING_RESULT,
        updated_at=t0 + timedelta(seconds=2),
    )
    target_done = PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_A,
        created_at=t0,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_generation=1,
        current_analysis_id=bundle["analysis"].analysis_id,
        current_lifecycle_state=TargetLifecycleState.COMPLETED,
        updated_at=t0 + timedelta(seconds=3),
    )
    res_rec = PersistedAnalysisResultRecord(
        analysis=bundle["analysis"],
        committed_at=t0 + timedelta(seconds=3),
    )

    fake_repo = MagicMock()
    fake_repo.verify_runtime_role_and_isolation = AsyncMock()
    fake_repo.bind_tenant_context = AsyncMock()
    fake_repo.admit_delivery_request = AsyncMock(
        side_effect=lambda **_: (
            sf.events.append("repo_admit"),
            RequestAdmissionResult(
                disposition=AdmissionDisposition.ADMITTED,
                request=req_admitted,
                retained_analysis=None,
            ),
        )[1]
    )
    fake_repo.claim_request = AsyncMock(
        side_effect=lambda **_: (
            sf.events.append("repo_claim"),
            ClaimRequestResult(
                disposition=ClaimDisposition.CLAIMED,
                request=req_claimed,
                lease=lease,
            ),
        )[1]
    )
    fake_repo.bind_context_snapshot = AsyncMock(
        side_effect=lambda **_: (
            sf.events.append("repo_bind_context"),
            BindContextResult(
                disposition=ContextBindDisposition.BOUND,
                request=req_bound,
                snapshot=snap_rec,
            ),
        )[1]
    )
    fake_repo.register_or_link_analysis = AsyncMock(
        side_effect=lambda **_: (
            sf.events.append("repo_register"),
            AnalysisRegistrationResult(
                disposition=RegistrationDisposition.REGISTERED_NEW,
                request=req_linked,
                analysis=reg_rec,
                target=target_pending,
                supersession=None,
                retained_result=None,
            ),
        )[1]
    )
    fake_repo.commit_analysis_result = AsyncMock(
        side_effect=lambda **_: (
            sf.events.append("repo_commit_result"),
            CommitAnalysisResultOutcome(
                disposition=CompletionDisposition.COMMITTED_NEW,
                request=req_completed,
                result=res_rec,
                target=target_done,
            ),
        )[1]
    )

    async def ctx_provider(inp: RCAInput) -> RCAContextSnapshot:
        # Must run outside any DB session / transaction AFTER admission & claim committed
        assert sf.active_sessions == 0
        assert sf.active_transactions == 0
        assert sf.committed_transactions == 2
        assert inp == bundle["input"]
        sf.events.append("external_context_provider")
        return bundle["context"]

    async def comp_port(ci: AnalysisComputationInput) -> AnalysisComputationOutput:
        # Must run outside any DB session / transaction AFTER context & registration committed
        assert sf.active_sessions == 0
        assert sf.active_transactions == 0
        assert sf.committed_transactions == 4
        assert ci.analysis_registration.generation == 1
        assert ci.bound_context.context == bundle["context"]
        sf.events.append("external_computation")
        return AnalysisComputationOutput(analysis=bundle["analysis"])

    svc = RCAPersistenceService(
        sf,  # type: ignore[arg-type]
        default_worker_id="worker-s1",
        repository_factory=lambda _s, _t: fake_repo,
    )
    outcome = await svc.execute_delivery_lifecycle(
        command=cmd,
        caller_scope=bundle["scope"],
        context_provider=ctx_provider,
        analysis_computer=comp_port,
    )

    assert outcome.outcome is LifecycleOutcome.COMMITTED_RESULT
    assert outcome.analysis == bundle["analysis"]
    assert outcome.context_queries == 1
    assert outcome.computation_invocations == 1
    assert sf.active_sessions == 0
    assert sf.active_transactions == 0
    assert sf.committed_transactions == 5
    assert fake_repo.verify_runtime_role_and_isolation.await_count == 5
    assert fake_repo.bind_tenant_context.await_count == 5
    assert sf.events == [
        "tx_begin",
        "repo_admit",
        "tx_commit",
        "tx_begin",
        "repo_claim",
        "tx_commit",
        "external_context_provider",
        "tx_begin",
        "repo_bind_context",
        "tx_commit",
        "tx_begin",
        "repo_register",
        "tx_commit",
        "external_computation",
        "tx_begin",
        "repo_commit_result",
        "tx_commit",
    ]


@pytest.mark.asyncio
async def test_s1_recoverable_failures_and_sanitized_store_errors_unit() -> None:
    """Unit proofs for pre-context, post-context/pre-reg (P59-17), and sanitized DB failures."""
    from app.rca.persistence_contracts import (
        AdmissionDisposition,
        AttemptOutcome,
        BindContextResult,
        ClaimDisposition,
        ClaimLease,
        ClaimRequestResult,
        ContextBindDisposition,
        PersistedContextSnapshotRecord,
        PersistedRunAttemptRecord,
        RequestAdmissionResult,
        RequestState,
    )
    from app.rca.repository import RecordAttemptFailureResult
    from app.rca.service import (
        LifecycleOutcome,
        RCALifecycleExecutionError,
        RCAPersistenceService,
        build_delivery_admission_command,
    )

    bundle = _build_bundle()
    t0 = _utc(0)
    peid = uuid4()
    cmd = build_delivery_admission_command(
        publication_event_id=peid, rca_input=bundle["input"]
    )
    claim_token = uuid4()
    lease = ClaimLease(
        claim_token=claim_token,
        claimed_by="worker-err",
        claimed_at=t0 + timedelta(seconds=1),
        claim_expires_at=t0 + timedelta(seconds=31),
    )
    req_admitted = _make_persisted_request(
        bundle=bundle, request_state=RequestState.ADMITTED, pub_event_id=peid
    )
    req_claimed = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.ADMITTED,
        attempt_count=1,
        lease=lease,
        pub_event_id=peid,
    )
    req_bound = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.CONTEXT_BOUND,
        bound_ctx_fp=bundle["context"].context_fingerprint,
        attempt_count=1,
        lease=lease,
        pub_event_id=peid,
    )
    req_released_bound = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.CONTEXT_BOUND,
        bound_ctx_fp=bundle["context"].context_fingerprint,
        attempt_count=1,
        lease=None,
        pub_event_id=peid,
    )
    snap_rec = PersistedContextSnapshotRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_A,
        incident_revision=1,
        context_fingerprint=bundle["context"].context_fingerprint,
        environment="evaluation",
        incident_revision_fingerprint=bundle[
            "input"
        ].source.incident_revision_fingerprint,
        handoff_fingerprint=bundle["input"].source.handoff_fingerprint,
        evidence_count=0,
        provider_count=1,
        context=bundle["context"],
        created_at=t0 + timedelta(seconds=1),
    )

    # 1. Post-context / pre-registration transient DB failure -> BLOCKING-01 attempt recorded
    sf1 = _TrackedSessionFactory()
    recorded_cmds: list[Any] = []

    async def _record_fail(**kwargs: Any) -> RecordAttemptFailureResult:
        fail_cmd = kwargs["command"]
        recorded_cmds.append(fail_cmd)
        persisted_att = PersistedRunAttemptRecord(
            tenant_id=TENANT_A,
            attempt_id=fail_cmd.attempt.attempt_id,
            request_id=fail_cmd.request_id,
            attempt_number=fail_cmd.attempt_number,
            claim_token=fail_cmd.claim_token,
            worker_id=fail_cmd.worker_id,
            analysis_id=fail_cmd.attempt.analysis_id,
            identity_unavailable_reason=fail_cmd.attempt.identity_unavailable_reason,
            outcome=AttemptOutcome.RECOVERABLE_FAILURE,
            failure_stage=fail_cmd.attempt.failures[0].stage,
            failure_code=fail_cmd.attempt.failures[0].code,
            attempt=fail_cmd.attempt,
            recorded_at=t0 + timedelta(seconds=2),
        )
        return RecordAttemptFailureResult(
            attempt=persisted_att, request=req_released_bound
        )

    repo1 = MagicMock()
    repo1.verify_runtime_role_and_isolation = AsyncMock()
    repo1.bind_tenant_context = AsyncMock()
    repo1.admit_delivery_request = AsyncMock(
        return_value=RequestAdmissionResult(
            disposition=AdmissionDisposition.ADMITTED, request=req_admitted
        )
    )
    repo1.claim_request = AsyncMock(
        return_value=ClaimRequestResult(
            disposition=ClaimDisposition.CLAIMED, request=req_claimed, lease=lease
        )
    )
    repo1.bind_context_snapshot = AsyncMock(
        return_value=BindContextResult(
            disposition=ContextBindDisposition.BOUND,
            request=req_bound,
            snapshot=snap_rec,
        )
    )
    repo1.register_or_link_analysis = AsyncMock(
        side_effect=RCAPersistenceStoreError("Transient PG error during T07")
    )
    repo1.record_attempt_failure = AsyncMock(side_effect=_record_fail)

    svc1 = RCAPersistenceService(
        sf1,  # type: ignore[arg-type]
        default_worker_id="worker-err",
        repository_factory=lambda _s, _t: repo1,
    )
    res1 = await svc1.execute_delivery_lifecycle(
        command=cmd,
        caller_scope=bundle["scope"],
        context_provider=AsyncMock(return_value=bundle["context"]),
        analysis_computer=AsyncMock(return_value=bundle["analysis"]),
    )
    assert res1.outcome is LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED
    assert res1.recorded_attempt is not None
    assert res1.recorded_attempt.analysis_id == bundle["analysis"].analysis_id
    assert res1.recorded_attempt.identity_unavailable_reason is None
    assert res1.recorded_attempt.failure_stage == "PERSISTENCE"
    assert (
        res1.request.bound_context_fingerprint == bundle["context"].context_fingerprint
    )
    assert res1.request.lease is None
    assert len(recorded_cmds) == 1

    # 2. Pre-context recoverable provider error records analysis_id=None / CONTEXT_NOT_BOUND
    sf2 = _TrackedSessionFactory()
    recorded_cmds_2: list[Any] = []

    async def _record_fail_2(**kwargs: Any) -> RecordAttemptFailureResult:
        fail_cmd = kwargs["command"]
        recorded_cmds_2.append(fail_cmd)
        persisted_att = PersistedRunAttemptRecord(
            tenant_id=TENANT_A,
            attempt_id=fail_cmd.attempt.attempt_id,
            request_id=fail_cmd.request_id,
            attempt_number=fail_cmd.attempt_number,
            claim_token=fail_cmd.claim_token,
            worker_id=fail_cmd.worker_id,
            analysis_id=fail_cmd.attempt.analysis_id,
            identity_unavailable_reason=fail_cmd.attempt.identity_unavailable_reason,
            outcome=AttemptOutcome.RECOVERABLE_FAILURE,
            failure_stage=fail_cmd.attempt.failures[0].stage,
            failure_code=fail_cmd.attempt.failures[0].code,
            attempt=fail_cmd.attempt,
            recorded_at=t0 + timedelta(seconds=2),
        )
        return RecordAttemptFailureResult(attempt=persisted_att, request=req_admitted)

    repo2 = MagicMock()
    repo2.verify_runtime_role_and_isolation = AsyncMock()
    repo2.bind_tenant_context = AsyncMock()
    repo2.admit_delivery_request = AsyncMock(
        return_value=RequestAdmissionResult(
            disposition=AdmissionDisposition.ADMITTED, request=req_admitted
        )
    )
    repo2.claim_request = AsyncMock(
        return_value=ClaimRequestResult(
            disposition=ClaimDisposition.CLAIMED, request=req_claimed, lease=lease
        )
    )
    repo2.record_attempt_failure = AsyncMock(side_effect=_record_fail_2)

    async def failing_provider(_inp: RCAInput) -> RCAContextSnapshot:
        raise RCALifecycleExecutionError(
            "Temporary telemetry timeout",
            stage="CONTEXT",
            code=FailureCode.CONTEXT_FAILURE,
            recoverable=True,
        )

    svc2 = RCAPersistenceService(
        sf2,  # type: ignore[arg-type]
        default_worker_id="worker-err",
        repository_factory=lambda _s, _t: repo2,
    )
    res2 = await svc2.execute_delivery_lifecycle(
        command=cmd,
        caller_scope=bundle["scope"],
        context_provider=failing_provider,
        analysis_computer=AsyncMock(return_value=bundle["analysis"]),
    )
    assert res2.outcome is LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED
    assert res2.recorded_attempt is not None
    assert res2.recorded_attempt.analysis_id is None
    assert res2.recorded_attempt.identity_unavailable_reason == "CONTEXT_NOT_BOUND"
    assert res2.recorded_attempt.failure_stage == "CONTEXT"
    assert len(recorded_cmds_2) == 1

    # 3. Raw DB error on session open is sanitized with preserved __cause__
    secret_dsn_exc = OperationalError(
        "SELECT * FROM rca_requests",
        {},
        RuntimeError("postgresql://secret_user:top_secret_pw@db.internal:5432/prod"),
    )
    sf_broken = _TrackedSessionFactory(fail_on_open=secret_dsn_exc)
    svc_broken = RCAPersistenceService(sf_broken)  # type: ignore[arg-type]
    with pytest.raises(RCAPersistenceStoreError) as exc_info:
        await svc_broken.reconcile_current_incident_rca(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_A,
        )
    assert "secret_user" not in str(exc_info.value)
    assert "top_secret_pw" not in str(exc_info.value)
    assert exc_info.value.__cause__ is secret_dsn_exc


def test_s1_module_level_exports_match_a1_r1_named_callers() -> None:
    """All 9 A1-R1 Table 3.2 named service callers & error hierarchy are exported."""
    import app.rca.service as rca_service

    required_exports = {
        "RCAPersistenceService",
        "LifecycleOutcome",
        "LifecycleExecutionResult",
        "AnalysisComputationInput",
        "AnalysisComputationOutput",
        "RCALifecycleExecutionError",
        "admit_delivery_request",
        "admit_reanalysis_request",
        "claim_rca_request",
        "bind_request_context",
        "register_or_link_analysis",
        "commit_analysis_result",
        "record_recoverable_attempt_failure",
        "reconcile_current_incident_rca",
        "load_historical_analysis",
        "build_delivery_admission_command",
        "build_reanalysis_admission_command",
        "compute_delivery_admission_digest",
        "compute_reanalysis_admission_digest",
        "ReanalysisAuthorization",
        "RCAPersistenceError",
        "RCAPersistenceInputError",
        "RCAPersistenceTenantError",
        "RCAReanalysisUnauthorizedError",
        "RCARequestIdentityConflictError",
        "RCAExecutionPinMismatchError",
        "RCAAnalysisIdentityConflictError",
        "RCAClaimLostError",
        "RCAPersistenceCorruptionError",
        "RCAPersistenceStoreError",
    }
    missing = required_exports - set(rca_service.__all__)
    assert not missing, f"Missing service exports: {sorted(missing)}"
    for name in required_exports:
        assert hasattr(rca_service, name)


@pytest.mark.asyncio
async def test_s1_r1_blocking_01_untrusted_port_outputs_raise_typed_errors() -> None:
    """S1-BLOCKING-01: Untrusted port outputs raise typed persistence errors, never raw ValidationError."""
    from app.rca.persistence_contracts import (
        AdmissionDisposition,
        AnalysisRegistrationResult,
        BindContextResult,
        ClaimDisposition,
        ClaimLease,
        ClaimRequestResult,
        ContextBindDisposition,
        PersistedAnalysisRecord,
        PersistedContextSnapshotRecord,
        PersistedIncidentTargetRecord,
        RegistrationDisposition,
        RequestAdmissionResult,
        RequestState,
        TargetLifecycleState,
    )
    from app.rca.service import (
        RCAPersistenceService,
        build_delivery_admission_command,
    )

    bundle = _build_bundle()
    t0 = _utc(0)
    peid = uuid4()
    cmd = build_delivery_admission_command(
        publication_event_id=peid, rca_input=bundle["input"]
    )
    lease = ClaimLease(
        claim_token=uuid4(),
        claimed_by="worker-r1",
        claimed_at=t0 + timedelta(seconds=1),
        claim_expires_at=t0 + timedelta(seconds=31),
    )
    req_admitted = _make_persisted_request(
        bundle=bundle, request_state=RequestState.ADMITTED, pub_event_id=peid
    )
    req_claimed = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.ADMITTED,
        attempt_count=1,
        lease=lease,
        pub_event_id=peid,
    )
    req_bound = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.CONTEXT_BOUND,
        bound_ctx_fp=bundle["context"].context_fingerprint,
        attempt_count=1,
        lease=lease,
        pub_event_id=peid,
    )
    req_linked = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.ANALYSIS_LINKED,
        bound_ctx_fp=bundle["context"].context_fingerprint,
        analysis_id=bundle["analysis"].analysis_id,
        attempt_count=1,
        lease=lease,
        pub_event_id=peid,
    )
    snap_rec = PersistedContextSnapshotRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_A,
        incident_revision=1,
        context_fingerprint=bundle["context"].context_fingerprint,
        environment="evaluation",
        incident_revision_fingerprint=bundle[
            "input"
        ].source.incident_revision_fingerprint,
        handoff_fingerprint=bundle["input"].source.handoff_fingerprint,
        evidence_count=0,
        provider_count=1,
        context=bundle["context"],
        created_at=t0 + timedelta(seconds=1),
    )
    reg_rec = PersistedAnalysisRecord(
        analysis_id=bundle["analysis"].analysis_id,
        identity=bundle["analysis"].identity,
        generation=1,
        rca_input=bundle["input"],
        registered_at=t0 + timedelta(seconds=2),
    )
    target_pending = PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_A,
        created_at=t0,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_generation=1,
        current_analysis_id=bundle["analysis"].analysis_id,
        current_lifecycle_state=TargetLifecycleState.PENDING_RESULT,
        updated_at=t0 + timedelta(seconds=2),
    )

    # 1. Foreign-tenant RCAContextSnapshot -> RCAPersistenceTenantError before Tx 3
    foreign_src = bundle["input"].source.model_copy(update={"tenant_id": TENANT_B})
    foreign_draft = RCAContextSnapshot.model_construct(
        schema_version="rca-context/1.0",
        source=foreign_src,
        evidence=(),
        providers=bundle["context"].providers,
        context_fingerprint=_hex64("0"),
    )
    foreign_ctx = RCAContextSnapshot(
        source=foreign_src,
        evidence=(),
        providers=bundle["context"].providers,
        context_fingerprint=compute_context_fingerprint(foreign_draft),
    )
    sf_a = _TrackedSessionFactory()
    repo_a = MagicMock()
    repo_a.verify_runtime_role_and_isolation = AsyncMock()
    repo_a.bind_tenant_context = AsyncMock()
    repo_a.admit_delivery_request = AsyncMock(
        return_value=RequestAdmissionResult(
            disposition=AdmissionDisposition.ADMITTED, request=req_admitted
        )
    )
    repo_a.claim_request = AsyncMock(
        return_value=ClaimRequestResult(
            disposition=ClaimDisposition.CLAIMED, request=req_claimed, lease=lease
        )
    )
    svc_a = RCAPersistenceService(
        sf_a,  # type: ignore[arg-type]
        default_worker_id="worker-r1",
        repository_factory=lambda _s, _t: repo_a,
    )
    with pytest.raises(RCAPersistenceTenantError):
        await svc_a.execute_delivery_lifecycle(
            command=cmd,
            caller_scope=bundle["scope"],
            context_provider=AsyncMock(return_value=foreign_ctx),
            analysis_computer=AsyncMock(return_value=bundle["analysis"]),
        )
    assert sf_a.total_transactions == 2  # admit + claim only; Tx 3 never opened

    # 2. Tampered-fingerprint RCAContextSnapshot -> RCAPersistenceInputError before Tx 3
    tampered_ctx = RCAContextSnapshot.model_construct(
        schema_version="rca-context/1.0",
        source=bundle["input"].source,
        evidence=(),
        providers=bundle["context"].providers,
        context_fingerprint=_hex64("9"),
    )
    sf_b = _TrackedSessionFactory()
    svc_b = RCAPersistenceService(
        sf_b,  # type: ignore[arg-type]
        default_worker_id="worker-r1",
        repository_factory=lambda _s, _t: repo_a,
    )
    with pytest.raises(RCAPersistenceInputError) as exc_tampered_ctx:
        await svc_b.execute_delivery_lifecycle(
            command=cmd,
            caller_scope=bundle["scope"],
            context_provider=AsyncMock(return_value=tampered_ctx),
            analysis_computer=AsyncMock(return_value=bundle["analysis"]),
        )
    assert exc_tampered_ctx.value.reason == "INVALID_CONTEXT_SNAPSHOT"
    assert sf_b.total_transactions == 2

    # 3. SUPERSEDED RCAAnalysis returned by analysis_computer -> RCAPersistenceInputError before Tx 5
    superseded_draft = RCAAnalysis.model_construct(
        schema_version="rca-analysis/1.0",
        analysis_id=bundle["analysis"].analysis_id,
        identity=bundle["analysis"].identity,
        generation=1,
        input=bundle["input"],
        context=bundle["context"],
        candidates=(),
        scores=(),
        hypotheses=(),
        runner_up_candidate_id=None,
        runner_up_score=None,
        runner_up_reason="NO_ALTERNATIVE",
        status=AnalysisStatus.SUPERSEDED,
        reason=DispositionReason.SUPERSEDED,
        truncated=False,
        failures=(),
        result_fingerprint=_hex64("0"),
    )
    superseded_analysis = RCAAnalysis(
        analysis_id=bundle["analysis"].analysis_id,
        identity=bundle["analysis"].identity,
        generation=1,
        input=bundle["input"],
        context=bundle["context"],
        candidates=(),
        scores=(),
        hypotheses=(),
        runner_up_candidate_id=None,
        runner_up_score=None,
        runner_up_reason="NO_ALTERNATIVE",
        status=AnalysisStatus.SUPERSEDED,
        reason=DispositionReason.SUPERSEDED,
        truncated=False,
        failures=(),
        result_fingerprint=compute_result_fingerprint(superseded_draft),
    )
    sf_c = _TrackedSessionFactory()
    repo_c = MagicMock()
    repo_c.verify_runtime_role_and_isolation = AsyncMock()
    repo_c.bind_tenant_context = AsyncMock()
    repo_c.admit_delivery_request = AsyncMock(
        return_value=RequestAdmissionResult(
            disposition=AdmissionDisposition.ADMITTED, request=req_admitted
        )
    )
    repo_c.claim_request = AsyncMock(
        return_value=ClaimRequestResult(
            disposition=ClaimDisposition.CLAIMED, request=req_claimed, lease=lease
        )
    )
    repo_c.bind_context_snapshot = AsyncMock(
        return_value=BindContextResult(
            disposition=ContextBindDisposition.BOUND,
            request=req_bound,
            snapshot=snap_rec,
        )
    )
    repo_c.register_or_link_analysis = AsyncMock(
        return_value=AnalysisRegistrationResult(
            disposition=RegistrationDisposition.REGISTERED_NEW,
            request=req_linked,
            analysis=reg_rec,
            target=target_pending,
            supersession=None,
            retained_result=None,
        )
    )
    svc_c = RCAPersistenceService(
        sf_c,  # type: ignore[arg-type]
        default_worker_id="worker-r1",
        repository_factory=lambda _s, _t: repo_c,
    )
    with pytest.raises(RCAPersistenceInputError) as exc_sup:
        await svc_c.execute_delivery_lifecycle(
            command=cmd,
            caller_scope=bundle["scope"],
            context_provider=AsyncMock(return_value=bundle["context"]),
            analysis_computer=AsyncMock(return_value=superseded_analysis),
        )
    assert exc_sup.value.reason == "INVALID_TERMINAL_ANALYSIS"
    assert (
        sf_c.total_transactions == 4
    )  # admit + claim + bind + register; Tx 5 never opened


@pytest.mark.asyncio
async def test_s1_r1_non_blocking_pre_sql_guards_terminal_race_and_module_wrappers() -> (
    None
):
    """S1-NON-BLOCKING-01/02: Pre-SQL checks, TERMINAL_REQUEST race fallback, and all 9 wrappers."""
    import app.rca.service as rca_service
    from app.rca.persistence_contracts import (
        AdmissionDisposition,
        AnalysisRegistrationResult,
        BindContextCommand,
        BindContextResult,
        ClaimDisposition,
        ClaimLease,
        ClaimRequestCommand,
        ClaimRequestResult,
        CommitAnalysisResultCommand,
        CommitAnalysisResultOutcome,
        CompletionDisposition,
        ContextBindDisposition,
        CurrentIncidentRCAResolution,
        CurrentResolutionState,
        PersistedAnalysisRecord,
        PersistedAnalysisResultRecord,
        PersistedContextSnapshotRecord,
        PersistedIncidentTargetRecord,
        RecordRecoverableAttemptFailureCommand,
        RegisterAnalysisCommand,
        RegistrationDisposition,
        RequestAdmissionResult,
        RequestState,
        TargetLifecycleState,
    )

    bundle = _build_bundle()
    t0 = _utc(0)
    peid = uuid4()
    sf_zero = _TrackedSessionFactory()
    svc_zero = rca_service.RCAPersistenceService(sf_zero)  # type: ignore[arg-type]

    # 1. load_context_snapshot rejects invalid revision / fingerprint pre-SQL (0 DB sessions)
    with pytest.raises(RCAPersistenceInputError):
        await svc_zero.load_context_snapshot(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_A,
            incident_revision=0,
            context_fingerprint=bundle["context"].context_fingerprint,
        )
    with pytest.raises(RCAPersistenceInputError):
        await svc_zero.load_context_snapshot(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_A,
            incident_revision=1,
            context_fingerprint="not-a-64-hex-fingerprint",
        )
    # commit_analysis_result rejects invalid explanation_bundle type pre-SQL (0 DB sessions)
    bad_commit_cmd = CommitAnalysisResultCommand(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_A,
        request_id=uuid4(),
        claim_token=uuid4(),
        analysis=bundle["analysis"],
    )
    with pytest.raises(RCAPersistenceInputError) as exc_bad_bundle:
        await svc_zero.commit_analysis_result(
            command=bad_commit_cmd,
            caller_scope=bundle["scope"],
            explanation_bundle="not-a-bundle",  # type: ignore[arg-type]
        )
    assert exc_bad_bundle.value.reason == "INVALID_EXPLANATION_BUNDLE"
    assert sf_zero.total_sessions == 0

    # 2. TERMINAL_REQUEST race between Tx 1 admission and Tx 2 claim returns retained result
    req_admitted = _make_persisted_request(
        bundle=bundle, request_state=RequestState.ADMITTED, pub_event_id=peid
    )
    req_completed = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.COMPLETED,
        bound_ctx_fp=bundle["context"].context_fingerprint,
        analysis_id=bundle["analysis"].analysis_id,
        attempt_count=1,
        lease=None,
        pub_event_id=peid,
    )
    reg_rec = PersistedAnalysisRecord(
        analysis_id=bundle["analysis"].analysis_id,
        identity=bundle["analysis"].identity,
        generation=1,
        rca_input=bundle["input"],
        registered_at=t0 + timedelta(seconds=2),
    )
    res_rec = PersistedAnalysisResultRecord(
        analysis=bundle["analysis"], committed_at=t0 + timedelta(seconds=3)
    )
    sf_race = _TrackedSessionFactory()
    repo_race = MagicMock()
    repo_race.verify_runtime_role_and_isolation = AsyncMock()
    repo_race.bind_tenant_context = AsyncMock()
    repo_race.admit_delivery_request = AsyncMock(
        return_value=RequestAdmissionResult(
            disposition=AdmissionDisposition.ADMITTED, request=req_admitted
        )
    )
    repo_race.claim_request = AsyncMock(
        side_effect=RCAPersistenceInputError(
            "Cannot claim terminal request", reason="TERMINAL_REQUEST"
        )
    )
    repo_race.load_request = AsyncMock(return_value=req_completed)
    repo_race.load_analysis = AsyncMock(return_value=reg_rec)
    repo_race.load_analysis_result = AsyncMock(return_value=res_rec)

    svc_race = rca_service.RCAPersistenceService(
        sf_race,  # type: ignore[arg-type]
        repository_factory=lambda _s, _t: repo_race,
    )
    d_cmd = rca_service.build_delivery_admission_command(
        publication_event_id=peid, rca_input=bundle["input"]
    )
    race_out = await svc_race.execute_delivery_lifecycle(
        command=d_cmd,
        caller_scope=bundle["scope"],
        context_provider=AsyncMock(side_effect=AssertionError("Must not query")),
        analysis_computer=AsyncMock(side_effect=AssertionError("Must not compute")),
    )
    assert race_out.outcome is rca_service.LifecycleOutcome.RETURNED_RETAINED_RESULT
    assert race_out.analysis == bundle["analysis"]
    assert race_out.context_queries == 0
    assert race_out.computation_invocations == 0

    # 3. All 9 module-level A1-R1 Table 3.2 wrappers delegate cleanly
    sf_wrap = _TrackedSessionFactory()
    lease = ClaimLease(
        claim_token=uuid4(),
        claimed_by="w-wrap",
        claimed_at=t0,
        claim_expires_at=t0 + timedelta(seconds=30),
    )
    req_claimed = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.ADMITTED,
        attempt_count=1,
        lease=lease,
        pub_event_id=peid,
    )
    req_bound = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.CONTEXT_BOUND,
        bound_ctx_fp=bundle["context"].context_fingerprint,
        attempt_count=1,
        lease=lease,
        pub_event_id=peid,
    )
    req_linked = _make_persisted_request(
        bundle=bundle,
        request_state=RequestState.ANALYSIS_LINKED,
        bound_ctx_fp=bundle["context"].context_fingerprint,
        analysis_id=bundle["analysis"].analysis_id,
        attempt_count=1,
        lease=lease,
        pub_event_id=peid,
    )
    snap_rec = PersistedContextSnapshotRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_A,
        incident_revision=1,
        context_fingerprint=bundle["context"].context_fingerprint,
        environment="evaluation",
        incident_revision_fingerprint=bundle[
            "input"
        ].source.incident_revision_fingerprint,
        handoff_fingerprint=bundle["input"].source.handoff_fingerprint,
        evidence_count=0,
        provider_count=1,
        context=bundle["context"],
        created_at=t0,
    )
    target_done = PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INCIDENT_A,
        created_at=t0,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_generation=1,
        current_analysis_id=bundle["analysis"].analysis_id,
        current_lifecycle_state=TargetLifecycleState.COMPLETED,
        updated_at=t0 + timedelta(seconds=3),
    )
    repo_wrap = MagicMock()
    repo_wrap.verify_runtime_role_and_isolation = AsyncMock()
    repo_wrap.bind_tenant_context = AsyncMock()
    repo_wrap.admit_delivery_request = AsyncMock(
        return_value=RequestAdmissionResult(
            disposition=AdmissionDisposition.ADMITTED, request=req_admitted
        )
    )
    repo_wrap.admit_reanalysis_request = AsyncMock(
        return_value=RequestAdmissionResult(
            disposition=AdmissionDisposition.ADMITTED, request=req_admitted
        )
    )
    repo_wrap.claim_request = AsyncMock(
        return_value=ClaimRequestResult(
            disposition=ClaimDisposition.CLAIMED, request=req_claimed, lease=lease
        )
    )
    repo_wrap.bind_context_snapshot = AsyncMock(
        return_value=BindContextResult(
            disposition=ContextBindDisposition.BOUND,
            request=req_bound,
            snapshot=snap_rec,
        )
    )
    repo_wrap.register_or_link_analysis = AsyncMock(
        return_value=AnalysisRegistrationResult(
            disposition=RegistrationDisposition.REGISTERED_NEW,
            request=req_linked,
            analysis=reg_rec,
            target=target_done,
        )
    )
    repo_wrap.commit_analysis_result = AsyncMock(
        return_value=CommitAnalysisResultOutcome(
            disposition=CompletionDisposition.COMMITTED_NEW,
            request=req_completed,
            result=res_rec,
            target=target_done,
        )
    )
    repo_wrap.record_attempt_failure = AsyncMock(return_value=MagicMock())
    repo_wrap.reconcile_current_incident_rca = AsyncMock(
        return_value=CurrentIncidentRCAResolution(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_A,
            state=CurrentResolutionState.AVAILABLE,
            authoritative_incident_revision=1,
            current_analysis_id=bundle["analysis"].analysis_id,
            current_generation=1,
            current_result=bundle["analysis"],
        )
    )
    repo_wrap.load_historical_analysis = AsyncMock(return_value=None)

    rf = lambda _s, _t: repo_wrap  # noqa: E731
    await rca_service.admit_delivery_request(
        session_factory=sf_wrap,  # type: ignore[arg-type]
        command=d_cmd,
        caller_scope=bundle["scope"],
        repository_factory=rf,
    )
    auth = ReanalysisAuthorization(
        authorized_actor_id="op-wrap",
        authorization_ref="chg-wrap",
        trusted_tenant_id=TENANT_A,
        trusted_environment="evaluation",
        authorized=True,
    )
    r_cmd = rca_service.build_reanalysis_admission_command(
        request_token=uuid4(),
        context_mode=ContextMode.REFRESH,
        authorization=auth,
        rca_input=bundle["input"],
    )
    await rca_service.admit_reanalysis_request(
        session_factory=sf_wrap,  # type: ignore[arg-type]
        command=r_cmd,
        caller_scope=bundle["scope"],
        authorization_verifier=lambda _a: True,
        repository_factory=rf,
    )
    await rca_service.claim_rca_request(
        session_factory=sf_wrap,  # type: ignore[arg-type]
        command=ClaimRequestCommand(
            tenant_id=TENANT_A,
            request_id=d_cmd.request_id,
            worker_id="w-wrap",
            lease_seconds=30,
            worker_execution=bundle["input"].execution,
        ),
        caller_scope=bundle["scope"],
        repository_factory=rf,
    )
    await rca_service.bind_request_context(
        session_factory=sf_wrap,  # type: ignore[arg-type]
        command=BindContextCommand(
            tenant_id=TENANT_A,
            request_id=d_cmd.request_id,
            claim_token=lease.claim_token,
            context=bundle["context"],
        ),
        caller_scope=bundle["scope"],
        repository_factory=rf,
    )
    await rca_service.register_or_link_analysis(
        session_factory=sf_wrap,  # type: ignore[arg-type]
        command=RegisterAnalysisCommand(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_A,
            request_id=d_cmd.request_id,
            claim_token=lease.claim_token,
            expected_analysis_id=bundle["analysis"].analysis_id,
            expected_identity=bundle["analysis"].identity,
            expected_execution=bundle["input"].execution,
        ),
        caller_scope=bundle["scope"],
        repository_factory=rf,
    )
    await rca_service.commit_analysis_result(
        session_factory=sf_wrap,  # type: ignore[arg-type]
        command=CommitAnalysisResultCommand(
            tenant_id=TENANT_A,
            incident_id=INCIDENT_A,
            request_id=d_cmd.request_id,
            claim_token=lease.claim_token,
            analysis=bundle["analysis"],
        ),
        caller_scope=bundle["scope"],
        repository_factory=rf,
    )
    await rca_service.record_recoverable_attempt_failure(
        session_factory=sf_wrap,  # type: ignore[arg-type]
        command=RecordRecoverableAttemptFailureCommand(
            tenant_id=TENANT_A,
            request_id=d_cmd.request_id,
            claim_token=lease.claim_token,
            attempt_number=1,
            worker_id="w-wrap",
            attempt=RCARunAttempt(
                attempt_id=uuid4(),
                request_id=d_cmd.request_id,
                analysis_id=None,
                identity_unavailable_reason="CONTEXT_NOT_BOUND",
                started_at=t0,
                finished_at=t0 + timedelta(seconds=1),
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
        caller_scope=bundle["scope"],
        repository_factory=rf,
    )
    await rca_service.reconcile_current_incident_rca(
        session_factory=sf_wrap,  # type: ignore[arg-type]
        tenant_id=TENANT_A,
        incident_id=INCIDENT_A,
        repository_factory=rf,
    )
    await rca_service.load_historical_analysis(
        session_factory=sf_wrap,  # type: ignore[arg-type]
        tenant_id=TENANT_A,
        analysis_id=bundle["analysis"].analysis_id,
        repository_factory=rf,
    )
    assert sf_wrap.committed_transactions == 9
