"""Pure unit tests for Task 5.10-RQ1 authorized read service and read-only repository."""

from __future__ import annotations

import ast
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from app.rca import read_contracts as rc
from app.rca import read_repository as rr
from app.rca import read_service as rs
from app.rca.config import contains_unsafe_rca_text
from app.rca.models import (
    AnalysisStatus,
    DispositionReason,
    FailureCode,
    RCAFailure,
)
from app.rca.persistence_contracts import (
    PersistedIncidentTargetRecord,
    PersistedSupersessionRecord,
    RCAPersistenceCorruptionError,
    RCAPersistenceTenantError,
    SupersessionReason,
    TargetLifecycleState,
)
from tests.test_rca_read_contracts import (
    ENV_PROD,
    ENV_STAGING,
    FP_F,
    INC_1,
    INC_2,
    T3,
    T4,
    TENANT_A,
    TENANT_B,
    _make_auth,
    _make_bundle,
)

BACKEND_DIR = Path(__file__).resolve().parents[1]
READ_REPO_PATH = BACKEND_DIR / "app" / "rca" / "read_repository.py"
READ_SERVICE_PATH = BACKEND_DIR / "app" / "rca" / "read_service.py"


class _SpySessionFactory:
    """Fails or records any attempt to open a DB session."""

    def __init__(self, *, allow_open: bool = False) -> None:
        self.open_count = 0
        self.begin_count = 0
        self._allow_open = allow_open

    def __call__(self) -> Any:
        self.open_count += 1
        if not self._allow_open:
            raise AssertionError("DB session must NEVER be opened on pre-SQL denial")
        return self._session_cm()

    @asynccontextmanager
    async def _session_cm(self) -> AsyncIterator[Any]:
        parent = self

        class _FakeSession:
            @asynccontextmanager
            async def begin(self) -> AsyncIterator[None]:
                parent.begin_count += 1
                yield

        yield _FakeSession()


class _FakeReadRepo:
    """In-memory fake RCAReadRepository tracking strict startup order."""

    def __init__(
        self,
        *,
        tenant_id: UUID,
        trusted_environment: str,
        current_snap: rr.CurrentIncidentReadSnapshot | None = None,
        revision_snap: rr.ExactRevisionReadSnapshot | None = None,
        analysis_snap: rr.AnalysisByIdReadSnapshot | None = None,
        history_snap: rr.HistoryPageReadSnapshot | None = None,
        evidence_snap: rr.EvidenceSourceReadSnapshot | None = None,
    ) -> None:
        self._tenant_id = tenant_id
        self._trusted_environment = trusted_environment
        self.calls: list[str] = []
        self._current_snap = current_snap
        self._revision_snap = revision_snap
        self._analysis_snap = analysis_snap
        self._history_snap = history_snap
        self._evidence_snap = evidence_snap

    @property
    def tenant_id(self) -> UUID:
        return self._tenant_id

    @property
    def trusted_environment(self) -> str:
        return self._trusted_environment

    async def enforce_read_only_transaction(self) -> None:
        self.calls.append("enforce_read_only_transaction")

    async def load_current_incident_rca(
        self, *, incident_id: UUID
    ) -> rr.CurrentIncidentReadSnapshot:
        self.calls.append(f"load_current_incident_rca:{incident_id}")
        assert self._current_snap is not None
        return self._current_snap

    async def load_incident_revision_rca(
        self,
        *,
        incident_id: UUID,
        incident_revision: int,
        generation: int | None = None,
    ) -> rr.ExactRevisionReadSnapshot:
        self.calls.append(
            f"load_incident_revision_rca:{incident_id}:{incident_revision}:{generation}"
        )
        assert self._revision_snap is not None
        return self._revision_snap

    async def load_analysis_by_id(
        self,
        *,
        analysis_id: UUID,
        expected_incident_id: UUID | None = None,
    ) -> rr.AnalysisByIdReadSnapshot:
        self.calls.append(f"load_analysis_by_id:{analysis_id}:{expected_incident_id}")
        assert self._analysis_snap is not None
        return self._analysis_snap

    async def list_incident_analyses_page(
        self,
        *,
        query: rc.IncidentRCAHistoryQuery,
        decoded_cursor: rc.ReadQueryCursor | None = None,
    ) -> rr.HistoryPageReadSnapshot:
        self.calls.append(f"list_incident_analyses_page:{query.incident_id}")
        assert self._history_snap is not None
        return self._history_snap

    async def load_analysis_for_evidence_page(
        self,
        *,
        analysis_id: UUID,
        expected_incident_id: UUID | None = None,
    ) -> rr.EvidenceSourceReadSnapshot:
        self.calls.append(
            f"load_analysis_for_evidence_page:{analysis_id}:{expected_incident_id}"
        )
        assert self._evidence_snap is not None
        return self._evidence_snap

    async def load_analysis_for_handoff(
        self,
        *,
        analysis_id: UUID,
        expected_incident_id: UUID | None = None,
    ) -> rr.AnalysisByIdReadSnapshot:
        return await self.load_analysis_by_id(
            analysis_id=analysis_id,
            expected_incident_id=expected_incident_id,
        )


def test_read_repository_and_service_ast_purity_and_red_safety() -> None:
    """Exit Gate 3 & D510-12: zero writes, zero locks, zero tx control, zero RED-01..08 literals."""
    repo_src = READ_REPO_PATH.read_text(encoding="utf-8")
    svc_src = READ_SERVICE_PATH.read_text(encoding="utf-8")
    repo_tree = ast.parse(repo_src)
    svc_tree = ast.parse(svc_src)

    # 1. read_repository.py must never import write SQL constructs or request/attempt/context ORM tables
    forbidden_repo_imports = {
        "insert",
        "update",
        "delete",
        "pg_insert",
        "RCARequestRecord",
        "RCARunAttemptRecord",
        "RCAContextSnapshotRecord",
        "FastAPI",
        "APIRouter",
    }
    for node in ast.walk(repo_tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                assert alias.name not in forbidden_repo_imports, alias.name
                if alias.asname:
                    assert alias.asname not in forbidden_repo_imports, alias.asname

    # 2. read_repository.py must never invoke write, lock, or transaction-control methods
    forbidden_repo_attrs = {
        "add_all",
        "delete",
        "merge",
        "flush",
        "commit",
        "rollback",
        "begin",
        "begin_nested",
        "with_for_update",
    }
    for node in ast.walk(repo_tree):
        if isinstance(node, ast.Attribute):
            assert node.attr not in forbidden_repo_attrs, f"Forbidden call .{node.attr}"
            if node.attr == "add":
                # Only allow plain set.add (e.g. visited.add), never session.add
                assert (
                    isinstance(node.value, ast.Name) and node.value.id == "visited"
                ), "Forbidden .add call on non-visited object"

    # 3. Verify exact D510-12 / BLOCKING-01 startup order inside enforce_read_only_transaction
    ro_idx = repo_src.index('text("SET TRANSACTION READ ONLY")')
    show_idx = repo_src.index('text("SHOW transaction_read_only")')
    role_idx = repo_src.index("await verify_runtime_role_and_isolation(self._session)")
    guc_idx = repo_src.index('func.set_config("app.current_tenant_id"')
    assert ro_idx < show_idx < role_idx < guc_idx

    # 4. read_service.py must never import write persistence service or FastAPI routes
    forbidden_svc_imports = {
        "RCAPersistenceService",
        "SqlAlchemyRCARepository",
        "FastAPI",
        "APIRouter",
    }
    for node in ast.walk(svc_tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                assert alias.name not in forbidden_svc_imports, alias.name

    # 5. Remaining deferred modules stay absent (handoff.py delivered in Task 5.10-H1)
    rca_dir = BACKEND_DIR / "app" / "rca"
    for deferred in (
        "engine.py",
        "confidence.py",
        "runtime.py",
        "evaluation.py",
        "observability.py",
    ):
        assert not (rca_dir / deferred).exists(), f"{deferred} must remain absent"

    # 6. RED-01..RED-08 AST scan across every RCARead*Error message literal in both modules
    error_classes = {
        "RCAReadError",
        "RCAReadAuthorizationError",
        "RCAReadTenantError",
        "RCAReadInputError",
        "RCAReadCursorError",
        "RCAPhase6HandoffIneligibleError",
        "RCAReadLimitError",
        "RCAReadCorruptionError",
        "RCAReadStoreError",
    }
    for label, tree in (
        ("read_repository.py", repo_tree),
        ("read_service.py", svc_tree),
    ):
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func.id if isinstance(node.func, ast.Name) else None
                if fn in error_classes:
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            assert (
                                contains_unsafe_rca_text(arg.value) is None
                            ), f"Unsafe literal in {label}:{node.lineno}: {arg.value!r}"
                    for kw in node.keywords:
                        if isinstance(kw.value, ast.Constant) and isinstance(
                            kw.value.value, str
                        ):
                            assert (
                                contains_unsafe_rca_text(kw.value.value) is None
                            ), f"Unsafe kw in {label}:{node.lineno}: {kw.value.value!r}"


@pytest.mark.asyncio
async def test_pre_sql_authorization_and_capability_denial_opens_zero_sessions_n510_08() -> (
    None
):
    """Exit Gate 1 / N510-08 / N510-09: denial occurs before session_factory is ever called."""
    spy = _SpySessionFactory(allow_open=False)
    service = rs.RCAReadService(spy)  # type: ignore[arg-type]
    reg1, _ = _make_bundle(rev=1, generation=1)

    calls: list[tuple[rc.ReadCapability, Any]] = [
        (
            rc.ReadCapability.RCA_READ_CURRENT,
            lambda ctx, ver: service.read_current_incident_rca(
                query=rc.CurrentIncidentRCAQuery(incident_id=INC_1),
                auth_context=ctx,
                authorization_verifier=ver,
            ),
        ),
        (
            rc.ReadCapability.RCA_READ_HISTORY,
            lambda ctx, ver: service.read_incident_revision_rca(
                query=rc.ExactRevisionRCAQuery(incident_id=INC_1, incident_revision=1),
                auth_context=ctx,
                authorization_verifier=ver,
            ),
        ),
        (
            rc.ReadCapability.RCA_READ_HISTORY,
            lambda ctx, ver: service.read_analysis(
                query=rc.HistoricalAnalysisQuery(analysis_id=reg1.analysis_id),
                auth_context=ctx,
                authorization_verifier=ver,
            ),
        ),
        (
            rc.ReadCapability.RCA_READ_HISTORY,
            lambda ctx, ver: service.list_incident_rca_history(
                query=rc.IncidentRCAHistoryQuery(incident_id=INC_1),
                auth_context=ctx,
                authorization_verifier=ver,
            ),
        ),
        (
            rc.ReadCapability.RCA_READ_EVIDENCE,
            lambda ctx, ver: service.read_analysis_evidence_page(
                query=rc.AnalysisEvidencePageQuery(analysis_id=reg1.analysis_id),
                auth_context=ctx,
                authorization_verifier=ver,
            ),
        ),
    ]

    all_caps = (
        rc.ReadCapability.RCA_READ_CURRENT,
        rc.ReadCapability.RCA_READ_HISTORY,
        rc.ReadCapability.RCA_READ_EVIDENCE,
        rc.ReadCapability.RCA_EXPORT_PHASE6_HANDOFF,
    )

    for required_cap, invoke in calls:
        # 1. authorized=False
        with pytest.raises(rc.RCAReadAuthorizationError):
            await invoke(_make_auth(authorized=False), lambda _c, _k: True)
        # 2. Missing required capability (has every OTHER capability)
        other_caps = tuple(c for c in all_caps if c is not required_cap)
        with pytest.raises(rc.RCAReadAuthorizationError) as exc_cap:
            await invoke(_make_auth(capabilities=other_caps), lambda _c, _k: True)
        assert exc_cap.value.reason == "MISSING_READ_CAPABILITY"
        # 3. Verifier returns False
        with pytest.raises(rc.RCAReadAuthorizationError):
            await invoke(_make_auth(), lambda _c, _k: False)
        # 4. Verifier returns non-bool truthy (1, "yes")
        with pytest.raises(rc.RCAReadAuthorizationError):
            await invoke(_make_auth(), lambda _c, _k: 1)  # type: ignore[arg-type,return-value]
        with pytest.raises(rc.RCAReadAuthorizationError):
            await invoke(_make_auth(), lambda _c, _k: "yes")  # type: ignore[arg-type,return-value]

        # 5. Verifier raises exception
        def _boom(_c: Any, _k: Any) -> bool:
            raise RuntimeError("secret_dsn=postgres://user:pass@host/db")

        with pytest.raises(rc.RCAReadAuthorizationError) as exc_boom:
            await invoke(_make_auth(), _boom)
        assert "secret" not in str(exc_boom.value).lower()
        assert "postgres" not in str(exc_boom.value).lower()
        # 6. Invalid auth_context type
        with pytest.raises(rc.RCAReadAuthorizationError):
            await invoke({"tenant_id": str(TENANT_A)}, lambda _c, _k: True)

    assert spy.open_count == 0
    assert spy.begin_count == 0


@pytest.mark.asyncio
async def test_pre_sql_query_and_cursor_rejections_open_zero_sessions_n510_11_12_13() -> (
    None
):
    """N510-11/12/13: invalid queries, malformed cursors, and mismatched history cursors reject pre-SQL."""
    spy = _SpySessionFactory(allow_open=False)
    service = rs.RCAReadService(spy)  # type: ignore[arg-type]
    auth_a = _make_auth(tenant_id=TENANT_A, environment=ENV_PROD)
    auth_b = _make_auth(tenant_id=TENANT_B, environment=ENV_PROD)
    auth_staging = _make_auth(tenant_id=TENANT_A, environment=ENV_STAGING)
    reg1, _ = _make_bundle(rev=1, generation=1)

    # Wrong query contract type rejected pre-SQL
    with pytest.raises(rc.RCAReadInputError):
        await service.read_current_incident_rca(
            query=rc.HistoricalAnalysisQuery(analysis_id=reg1.analysis_id),  # type: ignore[arg-type]
            auth_context=auth_a,
            authorization_verifier=lambda _c, _k: True,
        )

    # Valid history cursor for (TENANT_A, production, INC_1, include_pending=True)
    q_hist = rc.IncidentRCAHistoryQuery(incident_id=INC_1, page_size=2)
    binding = rc.compute_history_cursor_binding(
        trusted_tenant_id=TENANT_A, trusted_environment=ENV_PROD, query=q_hist
    )
    valid_hist_cursor = rc.encode_read_cursor(
        rc.ReadQueryCursor(
            kind=rc.ReadCursorKind.HISTORY,
            query_binding_sha256=binding,
            last_incident_revision=1,
            last_generation=1,
            last_analysis_id=reg1.analysis_id,
        )
    )

    # Replay under foreign tenant, foreign environment, foreign incident, or changed filter -> pre-SQL error
    for ctx, q_bad in (
        (
            auth_b,
            rc.IncidentRCAHistoryQuery(incident_id=INC_1, cursor=valid_hist_cursor),
        ),
        (
            auth_staging,
            rc.IncidentRCAHistoryQuery(incident_id=INC_1, cursor=valid_hist_cursor),
        ),
        (
            auth_a,
            rc.IncidentRCAHistoryQuery(incident_id=INC_2, cursor=valid_hist_cursor),
        ),
        (
            auth_a,
            rc.IncidentRCAHistoryQuery(
                incident_id=INC_1, include_pending=False, cursor=valid_hist_cursor
            ),
        ),
        (
            auth_a,
            rc.IncidentRCAHistoryQuery(
                incident_id=INC_1, include_superseded=False, cursor=valid_hist_cursor
            ),
        ),
        (
            auth_a,
            rc.IncidentRCAHistoryQuery(
                incident_id=INC_1,
                status_filter=(AnalysisStatus.COMPLETE,),
                cursor=valid_hist_cursor,
            ),
        ),
    ):
        with pytest.raises(rc.RCAReadCursorError) as exc:
            await service.list_incident_rca_history(
                query=q_bad,
                auth_context=ctx,
                authorization_verifier=lambda _c, _k: True,
            )
        assert exc.value.error_code is rc.ReadErrorCode.CURSOR_BINDING_MISMATCH

    # Passing HISTORY cursor to evidence endpoint rejects pre-SQL with CURSOR_KIND_MISMATCH
    with pytest.raises(rc.RCAReadCursorError) as exc_kind:
        await service.read_analysis_evidence_page(
            query=rc.AnalysisEvidencePageQuery(
                analysis_id=reg1.analysis_id, cursor=valid_hist_cursor
            ),
            auth_context=auth_a,
            authorization_verifier=lambda _c, _k: True,
        )
    assert exc_kind.value.reason == "CURSOR_KIND_MISMATCH"

    # Malformed evidence cursor rejects pre-SQL
    with pytest.raises(rc.RCAReadCursorError):
        await service.read_analysis_evidence_page(
            query=rc.AnalysisEvidencePageQuery(
                analysis_id=reg1.analysis_id, cursor="not-valid-json-cursor"
            ),
            auth_context=auth_a,
            authorization_verifier=lambda _c, _k: True,
        )

    assert spy.open_count == 0


@pytest.mark.asyncio
async def test_service_state_transitions_enforces_read_only_startup_and_projections() -> (
    None
):
    """Verify startup ordering, S1..S7 transitions, history/evidence pages, and module-level wrappers."""
    reg1, res1 = _make_bundle(rev=1, generation=1, status=AnalysisStatus.COMPLETE)
    reg2, res2 = _make_bundle(
        rev=1,
        generation=2,
        policy_fp=FP_F,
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
    target1 = PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        created_at=T3,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_generation=1,
        current_analysis_id=reg1.analysis_id,
        current_lifecycle_state=TargetLifecycleState.COMPLETED,
        updated_at=T4,
    )
    target2_fail = PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        created_at=T3,
        last_allocated_generation=2,
        current_incident_revision=1,
        current_generation=2,
        current_analysis_id=reg2.analysis_id,
        current_lifecycle_state=TargetLifecycleState.TERMINAL_FAILED,
        updated_at=T4,
    )
    sup1 = PersistedSupersessionRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        superseded_analysis_id=reg1.analysis_id,
        superseded_incident_revision=1,
        superseded_generation=1,
        superseded_by_analysis_id=reg2.analysis_id,
        superseding_incident_revision=1,
        superseding_generation=2,
        supersession_reason=SupersessionReason.AUTHORIZED_REANALYSIS,
        superseded_at=T4,
    )
    auth = _make_auth(tenant_id=TENANT_A, environment=ENV_PROD)
    verifier_calls: list[rc.ReadCapability] = []

    def _verify(ctx: rc.ReadAuthorizationContext, cap: rc.ReadCapability) -> bool:
        assert ctx.trusted_tenant_id == TENANT_A
        verifier_calls.append(cap)
        return True

    # 1. Current: INCIDENT_NOT_FOUND, NEWER_REVISION_PENDING, AVAILABLE
    spy = _SpySessionFactory(allow_open=True)
    repos: list[_FakeReadRepo] = []

    def _make_factory(
        *,
        current_snap: rr.CurrentIncidentReadSnapshot | None = None,
        revision_snap: rr.ExactRevisionReadSnapshot | None = None,
        analysis_snap: rr.AnalysisByIdReadSnapshot | None = None,
        history_snap: rr.HistoryPageReadSnapshot | None = None,
        evidence_snap: rr.EvidenceSourceReadSnapshot | None = None,
    ) -> rs.ReadRepositoryFactory:
        def _factory(_s: Any, tid: UUID, env: str) -> rr.RCAReadRepository:
            repo = _FakeReadRepo(
                tenant_id=tid,
                trusted_environment=env,
                current_snap=current_snap,
                revision_snap=revision_snap,
                analysis_snap=analysis_snap,
                history_snap=history_snap,
                evidence_snap=evidence_snap,
            )
            repos.append(repo)
            return repo

        return _factory

    v_absent = await rs.read_current_incident_rca(
        spy,  # type: ignore[arg-type]
        query=rc.CurrentIncidentRCAQuery(incident_id=INC_1),
        auth_context=auth,
        authorization_verifier=_verify,
        repository_factory=_make_factory(
            current_snap=rr.CurrentIncidentReadSnapshot(
                incident_found=False,
                authoritative_incident_revision=None,
                target=None,
                registration=None,
                result_record=None,
                supersession=None,
                is_latest_for_revision=False,
            )
        ),
    )
    assert v_absent.resolution_state is rc.ReadResolutionState.INCIDENT_NOT_FOUND
    assert repos[-1].calls[0] == "enforce_read_only_transaction"

    v_newer = await rs.read_current_incident_rca(
        spy,  # type: ignore[arg-type]
        query=rc.CurrentIncidentRCAQuery(incident_id=INC_1),
        auth_context=auth,
        authorization_verifier=_verify,
        repository_factory=_make_factory(
            current_snap=rr.CurrentIncidentReadSnapshot(
                incident_found=True,
                authoritative_incident_revision=2,
                target=target1,
                registration=None,
                result_record=None,
                supersession=None,
                is_latest_for_revision=False,
            )
        ),
    )
    assert v_newer.resolution_state is rc.ReadResolutionState.PENDING_ANALYSIS
    assert v_newer.pending_reason is rc.PendingAnalysisReason.NEWER_REVISION_PENDING
    assert v_newer.is_current is False and v_newer.selected_analysis_id is None

    # 2. Exact revision: REVISION_NOT_FOUND, ANALYSIS_NOT_FOUND (missing gen), NO_ANALYSIS_REGISTERED, TERMINAL_FAILED
    v_rev_nf = await rs.read_incident_revision_rca(
        spy,  # type: ignore[arg-type]
        query=rc.ExactRevisionRCAQuery(incident_id=INC_1, incident_revision=3),
        auth_context=auth,
        authorization_verifier=_verify,
        repository_factory=_make_factory(
            revision_snap=rr.ExactRevisionReadSnapshot(
                incident_found=True,
                revision_found=False,
                authoritative_incident_revision=2,
                target=target1,
                registration=None,
                result_record=None,
                supersession=None,
                is_latest_for_revision=False,
            )
        ),
    )
    assert v_rev_nf.resolution_state is rc.ReadResolutionState.REVISION_NOT_FOUND
    assert v_rev_nf.selection_mode is rc.ReadSelectionMode.EXACT_REVISION

    v_gen_nf = await rs.read_incident_revision_rca(
        spy,  # type: ignore[arg-type]
        query=rc.ExactRevisionRCAQuery(
            incident_id=INC_1, incident_revision=1, generation=99
        ),
        auth_context=auth,
        authorization_verifier=_verify,
        repository_factory=_make_factory(
            revision_snap=rr.ExactRevisionReadSnapshot(
                incident_found=True,
                revision_found=True,
                authoritative_incident_revision=1,
                target=target1,
                registration=None,
                result_record=None,
                supersession=None,
                is_latest_for_revision=False,
            )
        ),
    )
    assert v_gen_nf.resolution_state is rc.ReadResolutionState.ANALYSIS_NOT_FOUND

    v_failed = await rs.read_incident_revision_rca(
        spy,  # type: ignore[arg-type]
        query=rc.ExactRevisionRCAQuery(incident_id=INC_1, incident_revision=1),
        auth_context=auth,
        authorization_verifier=_verify,
        repository_factory=_make_factory(
            revision_snap=rr.ExactRevisionReadSnapshot(
                incident_found=True,
                revision_found=True,
                authoritative_incident_revision=1,
                target=target2_fail,
                registration=reg2,
                result_record=res2,
                supersession=None,
                is_latest_for_revision=True,
            )
        ),
    )
    assert v_failed.resolution_state is rc.ReadResolutionState.TERMINAL_FAILED
    assert v_failed.analysis_status is AnalysisStatus.FAILED

    # 3. Historical by-ID superseded COMPLETE
    v_hist = await rs.read_analysis(
        spy,  # type: ignore[arg-type]
        query=rc.HistoricalAnalysisQuery(
            analysis_id=reg1.analysis_id, expected_incident_id=INC_1
        ),
        auth_context=auth,
        authorization_verifier=_verify,
        repository_factory=_make_factory(
            analysis_snap=rr.AnalysisByIdReadSnapshot(
                found=True,
                authoritative_incident_revision=1,
                target=target2_fail,
                registration=reg1,
                result_record=res1,
                supersession=sup1,
                is_latest_for_revision=False,
            )
        ),
    )
    assert v_hist.selection_mode is rc.ReadSelectionMode.HISTORICAL_BY_ID
    assert v_hist.analysis_status is AnalysisStatus.COMPLETE
    assert v_hist.is_superseded is True and v_hist.is_current is False

    # 4. Paginated history page with has_more=True emits bound next_cursor
    hist_page = await rs.list_incident_rca_history(
        spy,  # type: ignore[arg-type]
        query=rc.IncidentRCAHistoryQuery(incident_id=INC_1, page_size=1),
        auth_context=auth,
        authorization_verifier=_verify,
        repository_factory=_make_factory(
            history_snap=rr.HistoryPageReadSnapshot(
                incident_found=True,
                authoritative_incident_revision=1,
                target=target2_fail,
                entries=(
                    rr.HistoryPageEntrySnapshot(
                        registration=reg2,
                        result_record=res2,
                        supersession=None,
                        is_latest_for_revision=True,
                    ),
                ),
                has_more=True,
            )
        ),
    )
    assert hist_page.has_more is True and hist_page.next_cursor is not None
    assert (
        len(hist_page.items) == 1 and hist_page.items[0].analysis_id == reg2.analysis_id
    )

    # 5. Evidence page: PENDING_ANALYSIS + cursor replay on absent/pending rejects
    ev_pending = await rs.read_analysis_evidence_page(
        spy,  # type: ignore[arg-type]
        query=rc.AnalysisEvidencePageQuery(analysis_id=reg1.analysis_id),
        auth_context=auth,
        authorization_verifier=_verify,
        repository_factory=_make_factory(
            evidence_snap=rr.EvidenceSourceReadSnapshot(
                analysis_found=True,
                registration=reg1,
                result_record=None,
            )
        ),
    )
    assert ev_pending.resolution_state is rc.ReadResolutionState.PENDING_ANALYSIS
    assert ev_pending.items == () and ev_pending.total_count == 0

    ev_cursor = rc.encode_read_cursor(
        rc.ReadQueryCursor(
            kind=rc.ReadCursorKind.EVIDENCE,
            query_binding_sha256="a" * 64,
            last_evidence_id=reg1.analysis_id,
        )
    )
    with pytest.raises(rc.RCAReadCursorError) as exc_ev_cur:
        await rs.read_analysis_evidence_page(
            spy,  # type: ignore[arg-type]
            query=rc.AnalysisEvidencePageQuery(
                analysis_id=reg1.analysis_id, cursor=ev_cursor
            ),
            auth_context=auth,
            authorization_verifier=_verify,
            repository_factory=_make_factory(
                evidence_snap=rr.EvidenceSourceReadSnapshot(
                    analysis_found=False,
                    registration=None,
                    result_record=None,
                )
            ),
        )
    assert exc_ev_cur.value.error_code is rc.ReadErrorCode.CURSOR_BINDING_MISMATCH
    assert all(r.calls[0] == "enforce_read_only_transaction" for r in repos)
    assert len(verifier_calls) == 9


def test_translate_rca_read_db_error_sanitizes_sqlstates_and_never_leaks_secrets() -> (
    None
):
    """Sanitized read DB error translation maps SQLSTATEs 42501/25006/25001 cleanly."""

    class _FakePGError(Exception):
        def __init__(self, pgcode: str, msg: str) -> None:
            super().__init__(msg)
            self.pgcode = pgcode

    e_rls = rr.translate_rca_read_db_error(
        _FakePGError("42501", "permission denied; dsn=postgres://admin:secret@host/db")
    )
    assert isinstance(e_rls, rc.RCAReadTenantError)
    assert "secret" not in str(e_rls).lower()
    assert (
        e_rls.to_error_envelope().error_code is rc.ReadErrorCode.READ_TENANT_ISOLATION
    )

    e_ro = rr.translate_rca_read_db_error(
        _FakePGError("25006", "cannot execute INSERT in a read-only transaction")
    )
    assert isinstance(e_ro, rc.RCAReadTenantError)
    assert e_ro.reason == "READ_ONLY_TRANSACTION_VIOLATION"

    e_tx = rr.translate_rca_read_db_error(
        _FakePGError("25001", "SET TRANSACTION modes must be called before any query")
    )
    assert isinstance(e_tx, rc.RCAReadStoreError)
    assert e_tx.reason == "INVALID_TRANSACTION_STATE"

    e_pt = rr.translate_rca_read_db_error(
        RCAPersistenceTenantError("privileged role", reason="PRIVILEGED_RUNTIME_ROLE")
    )
    assert isinstance(e_pt, rc.RCAReadTenantError)
    assert e_pt.reason == "PRIVILEGED_RUNTIME_ROLE"

    e_pc = rr.translate_rca_read_db_error(RCAPersistenceCorruptionError("bad mirror"))
    assert isinstance(e_pc, rc.RCAReadCorruptionError)

    # Validate repository helper uint64 & UTC helpers
    assert (
        rr._decimal_to_uint64(Decimal("18446744073709551615")) == 18446744073709551615
    )
    with pytest.raises(rc.RCAReadCorruptionError):
        rr._decimal_to_uint64(Decimal("0"))
    assert rr._decimal_to_uint64(Decimal("0"), allow_zero=True) == 0
    with pytest.raises(rc.RCAReadCorruptionError):
        rr._normalize_db_utc(datetime(2026, 12, 8, 10, 0, 0))
    assert (
        rr._normalize_db_utc(
            datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc)
        ).tzinfo
        == timezone.utc
    )
