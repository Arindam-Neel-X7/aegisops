"""Task 5.13-I3 tests — Durable lifecycle, read/projection, and controlled-runtime hooks.

Covers all 10 A1-R1 I3 fixtures (F513-17..F513-25, F513-51) plus lease-loss,
concurrency (ALREADY_CLAIMED), recoverable-failure recovery, commit/rollback
isolation, pre-SQL reanalysis/read denial, history & evidence keyset pagination,
Phase 6 export & ineligibility, KafkaBroker & ControlledRCARuntime offset commit
attempts, and cross-process bounded observation IPC (valid, omitted, corrupt).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import time
from collections.abc import AsyncIterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import NAMESPACE_DNS, UUID, uuid5

import pytest

from app.correlation.config import (
    ConflictingSignalDisposition,
    CorrelationConfig,
    CorrelationScoreWeights,
    DisconnectedSignalDisposition,
    DuplicateSignalDisposition,
    InsufficientContextDisposition,
    LateSignalDisposition,
    SeverityAggregationPolicy,
    SUPPORTED_CORRELATION_CONFIG_SCHEMA_VERSION,
    compute_correlation_config_fingerprint,
)
from app.correlation.handoff import serialize_phase5_handoff
from app.correlation.models import (
    CorrelationWindowState,
    IncidentAggregate,
    IncidentSignalReference,
    IncidentStatus,
)
from app.correlation.publication import build_incident_publication
from app.correlation.serialization import serialize_incident_aggregate
from app.rca import context as rca_context
from app.rca import engine as rca_engine
from app.rca import handoff as rca_handoff
from app.rca import observability as ob
from app.rca import observability_contracts as oc
from app.rca import persistence_contracts as pc
from app.rca import read_contracts as read_c
from app.rca import read_repository as read_repo
from app.rca import read_service as rs
from app.rca import runtime as rt
from app.rca import runtime_contracts as rt_c
from app.rca import service as svc
from app.rca.config import build_baseline_rca_policy, compute_policy_fingerprint
from app.rca.context import (
    PinnedTopologySource,
    RCAContextAssemblyResult,
    admit_rca_handoff_and_graph,
    serialize_context_assembly_result,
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
    TopologyReference,
)
from app.rca.serialization import serialize_rca_contract
from app.telemetry.schemas import EventSeverity
from app.telemetry.transport.serialization import TelemetryExecutionContext
from tests.test_rca_observability_context import _build_admission_fixture
from tests.test_rca_read_contracts import (
    ENV_PROD,
    INC_1,
    T4,
    TENANT_A,
    _make_auth,
    _make_bundle as _make_read_pair,
)

BACKEND = Path(__file__).resolve().parents[1]
ROOT = BACKEND.parent
REFERENCE_PATH = BACKEND / "tests/fixtures/rca_explanation_oracles.json"
RUNTIME_PATH = BACKEND / "tests/fixtures/rca_runtime_oracles.json"
T0 = datetime(2026, 12, 10, 0, 0, tzinfo=timezone.utc)
REQUEST_EVENT = UUID("55555555-5555-4555-8555-555555555555")
TOKEN = UUID("66666666-6666-4666-8666-666666666666")
ATTEMPT_ID = UUID("77777777-7777-4777-8777-777777777777")


def _json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _uuid_for(ns: str, proj: dict[str, Any]) -> UUID:
    return uuid5(uuid5(NAMESPACE_DNS, ns), _sha(_json(proj)))


def _cfg(**values: Any) -> oc.RCAObserverConfig:
    return oc.default_observer_config().model_copy(update={"enabled": True, **values})


def _snap(obs: ob.RCAObserver) -> oc.RCAObserverSnapshot:
    res = obs.snapshot()
    assert res.value is not None, res.reason
    return res.value


def _until(predicate: Any, seconds: float = 2.0) -> None:
    deadline = time.monotonic() + seconds
    while not predicate() and time.monotonic() < deadline:
        time.sleep(0.002)
    assert predicate()


@pytest.fixture(autouse=True)
def _isolated_observer_registry():
    _until(lambda: not ob._REGISTRY.collectors)
    _until(
        lambda: all(
            lane.worker is None
            or lane.worker.thread is None
            or not lane.worker.thread.is_alive()
            for lane in (ob._REGISTRY.sync, ob._REGISTRY.async_)
        )
    )
    yield
    for collector in tuple(ob._REGISTRY.collectors.values()):
        collector.close(remaining_seconds=0.0)
    _until(lambda: not ob._REGISTRY.collectors)
    _until(
        lambda: all(
            lane.worker is None
            or lane.worker.thread is None
            or not lane.worker.thread.is_alive()
            for lane in (ob._REGISTRY.sync, ob._REGISTRY.async_)
        )
    )


def _make_read_bundle(
    *,
    revision: int = 1,
    generation: int = 1,
    policy_fp: str = "d" * 64,
) -> dict[str, Any]:
    reg, res_rec = _make_read_pair(
        rev=revision, generation=generation, policy_fp=policy_fp
    )
    target = pc.PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        created_at=T4,
        last_allocated_generation=generation,
        current_incident_revision=revision,
        current_analysis_id=reg.analysis_id,
        current_generation=generation,
        current_lifecycle_state=pc.TargetLifecycleState.COMPLETED,
        updated_at=T4,
    )
    return dict(
        aid=reg.analysis_id,
        analysis=res_rec.analysis,
        registration=reg,
        result_record=res_rec,
        target=target,
    )


def _assert_exact_counts(
    snapshot: oc.RCAObserverSnapshot, expected: dict[str, int]
) -> None:
    for op_name in oc._OPERATION_RULES:
        want = expected.get(op_name, 0)
        assert (
            snapshot.admitted_counts[op_name] == want
        ), f"{op_name}: expected {want}, got {snapshot.admitted_counts[op_name]}"


def _ops_of(snapshot: oc.RCAObserverSnapshot, name: str) -> list[oc.RCAOperationRecord]:
    return [o for o in snapshot.operations if o.operation == name]


def _fail_of(snapshot: oc.RCAObserverSnapshot, op_id: str) -> oc.RCAFailureRecord:
    rows = [f for f in snapshot.failures if f.operation_id == op_id]
    assert len(rows) == 1
    return rows[0]


# ---------------------------------------------------------------------------
# Deterministic session & repository test harnesses
# ---------------------------------------------------------------------------


class _JournalSessionFactory:
    """In-memory async session factory tracking exact begin/commit/rollback counts."""

    def __init__(self, *, allow_open: bool = True) -> None:
        self.allow_open = allow_open
        self.open_count = 0
        self.begin_count = 0
        self.commit_count = 0
        self.rollback_count = 0

    def __call__(self) -> Any:
        self.open_count += 1
        if not self.allow_open:
            raise AssertionError("DB session must NEVER be opened on pre-SQL denial")
        return self._session_cm()

    @contextlib.asynccontextmanager
    async def _session_cm(self) -> AsyncIterator[Any]:
        parent = self

        class _FakeSession:
            @contextlib.asynccontextmanager
            async def begin(self) -> AsyncIterator[None]:
                parent.begin_count += 1
                try:
                    yield
                except BaseException:
                    parent.rollback_count += 1
                    raise
                else:
                    parent.commit_count += 1

        yield _FakeSession()


def _make_persistence_fixture() -> dict[str, Any]:
    src = RCAInputReference(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=INC_1,
        incident_revision=1,
        incident_revision_fingerprint="a" * 64,
        handoff_id=UUID("55555555-5555-4555-8555-555555555551"),
        handoff_fingerprint="b" * 64,
        membership_fingerprint="1" * 64,
        topology_context_fingerprint="2" * 64,
        topology_truncated=False,
        topology_truncation_reasons=(),
        signal_ids=(UUID("44444444-4444-4444-8444-444444444441"),),
        member_service_ids=(UUID("33333333-3333-4333-8333-333333333331"),),
        started_at=T0,
        last_seen_at=T0 + timedelta(seconds=30),
        topology=TopologyReference(
            topology_id=UUID("66666666-6666-4666-8666-666666666661"),
            topology_version="topo/1.0",
            snapshot_fingerprint="3" * 64,
            captured_at=T0,
        ),
    )
    exe = ExecutionPins(
        policy_version="rca-policy/1.0",
        policy_fingerprint="d" * 64,
        algorithm_version="rca-baseline/1.0",
        executed_source_bundle_sha256="e" * 64,
        code_revision="f" * 40,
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
        context_fingerprint="0" * 64,
    )
    ctx_fp = compute_context_fingerprint(draft_ctx)
    ctx = RCAContextSnapshot(
        source=src, evidence=(), providers=providers, context_fingerprint=ctx_fp
    )
    ident = RCAAnalysisIdentity(
        tenant_id=TENANT_A,
        environment=ENV_PROD,
        incident_id=INC_1,
        incident_revision=1,
        incident_revision_fingerprint=src.incident_revision_fingerprint,
        handoff_fingerprint=src.handoff_fingerprint,
        context_fingerprint=ctx_fp,
        policy_fingerprint=exe.policy_fingerprint,
        algorithm_version=exe.algorithm_version,
        executed_source_bundle_sha256=exe.executed_source_bundle_sha256,
    )
    aid = derive_analysis_id(ident)
    rid = derive_request_id(
        DeliveryRequestIdentity(
            tenant_id=TENANT_A,
            environment=ENV_PROD,
            publication_event_id=REQUEST_EVENT,
        )
    )
    draft_an = RCAAnalysis.model_construct(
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
        result_fingerprint="0" * 64,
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
        result_fingerprint=compute_result_fingerprint(draft_an),
    )
    scope = pc.CallerScopeBinding(
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        expected_incident_id=INC_1,
        expected_incident_revision=1,
        expected_incident_revision_fingerprint=src.incident_revision_fingerprint,
        expected_handoff_fingerprint=src.handoff_fingerprint,
    )
    lease = pc.ClaimLease(
        claim_token=TOKEN,
        claimed_by="worker-1",
        claimed_at=T0,
        claim_expires_at=T0 + timedelta(seconds=35),
    )
    req_linked = pc.PersistedRequestRecord(
        tenant_id=TENANT_A,
        request_id=rid,
        command_kind=pc.CommandKind.DELIVERY,
        environment=ENV_PROD,
        incident_id=INC_1,
        incident_revision=1,
        incident_revision_fingerprint=src.incident_revision_fingerprint,
        publication_event_id=REQUEST_EVENT,
        request_token=None,
        context_mode=pc.ContextMode.DELIVERY_BIND,
        reused_context_fingerprint=None,
        authorized_actor_id=None,
        authorization_ref=None,
        rca_input=rca_input,
        request_payload_sha256=pc.compute_delivery_admission_digest(
            publication_event_id=REQUEST_EVENT, rca_input=rca_input
        ),
        created_at=T0,
        bound_context_fingerprint=ctx_fp,
        context_bound_at=T0 + timedelta(seconds=1),
        analysis_id=aid,
        analysis_linked_at=T0 + timedelta(seconds=2),
        request_state=pc.RequestState.ANALYSIS_LINKED,
        attempt_count=1,
        lease=lease,
        last_error_code=None,
        updated_at=T0 + timedelta(seconds=3),
    )
    req_completed = req_linked.model_copy(
        update={
            "request_state": pc.RequestState.COMPLETED,
            "lease": None,
            "updated_at": T0 + timedelta(seconds=4),
        }
    )
    registration = pc.PersistedAnalysisRecord(
        analysis_id=aid,
        identity=ident,
        generation=1,
        rca_input=rca_input,
        registered_at=T0 + timedelta(seconds=2),
    )
    ctx_rec = pc.PersistedContextSnapshotRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        incident_revision=1,
        context_fingerprint=ctx_fp,
        environment=ENV_PROD,
        incident_revision_fingerprint=src.incident_revision_fingerprint,
        handoff_fingerprint=src.handoff_fingerprint,
        evidence_count=0,
        provider_count=1,
        context=ctx,
        created_at=T0 + timedelta(seconds=1),
    )
    result_rec = pc.PersistedAnalysisResultRecord(
        analysis=analysis,
        committed_at=T0 + timedelta(seconds=4),
    )
    target = pc.PersistedIncidentTargetRecord(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        created_at=T0,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_analysis_id=aid,
        current_generation=1,
        current_lifecycle_state=pc.TargetLifecycleState.COMPLETED,
        updated_at=T0 + timedelta(seconds=4),
    )
    attempt_model = RCARunAttempt(
        attempt_id=ATTEMPT_ID,
        request_id=rid,
        analysis_id=aid,
        identity_unavailable_reason=None,
        started_at=T0,
        finished_at=T0 + timedelta(seconds=4),
        duration_seconds=4.0,
        failures=(),
    )
    return dict(
        src=src,
        exe=exe,
        rca_input=rca_input,
        ctx=ctx,
        ctx_fp=ctx_fp,
        ident=ident,
        aid=aid,
        rid=rid,
        analysis=analysis,
        scope=scope,
        lease=lease,
        req_linked=req_linked,
        req_completed=req_completed,
        registration=registration,
        ctx_rec=ctx_rec,
        result_rec=result_rec,
        target=target,
        attempt_model=attempt_model,
    )


class _FakePersistenceRepo:
    """Configurable in-memory RCAPersistenceRepository with call journal."""

    def __init__(
        self,
        *,
        journal: list[str],
        commit_outcome: pc.CommitAnalysisResultOutcome | None = None,
        commit_error: BaseException | None = None,
        admit_result: pc.RequestAdmissionResult | None = None,
        claim_result: pc.ClaimRequestResult | None = None,
        bind_result: pc.BindContextResult | None = None,
        register_result: pc.AnalysisRegistrationResult | None = None,
        failure_result: pc.RecordAttemptFailureResult | None = None,
        loaded_request: pc.PersistedRequestRecord | None = None,
        loaded_context: pc.PersistedContextSnapshotRecord | None = None,
        loaded_analysis: pc.PersistedAnalysisRecord | None = None,
        loaded_result: pc.PersistedAnalysisResultRecord | None = None,
        loaded_target: pc.PersistedIncidentTargetRecord | None = None,
    ) -> None:
        self.journal = journal
        self._commit_outcome = commit_outcome
        self._commit_error = commit_error
        self._admit_result = admit_result
        self._claim_result = claim_result
        self._bind_result = bind_result
        self._register_result = register_result
        self._failure_result = failure_result
        self._loaded_request = loaded_request
        self._loaded_context = loaded_context
        self._loaded_analysis = loaded_analysis
        self._loaded_result = loaded_result
        self._loaded_target = loaded_target

    async def verify_runtime_role_and_isolation(self) -> None:
        self.journal.append("verify_runtime_role_and_isolation")

    async def bind_tenant_context(self) -> None:
        self.journal.append("bind_tenant_context")

    async def admit_delivery_request(self, **_kw: Any) -> pc.RequestAdmissionResult:
        self.journal.append("admit_delivery_request")
        assert self._admit_result is not None
        return self._admit_result

    async def admit_reanalysis_request(self, **_kw: Any) -> pc.RequestAdmissionResult:
        self.journal.append("admit_reanalysis_request")
        assert self._admit_result is not None
        return self._admit_result

    async def claim_request(self, **_kw: Any) -> pc.ClaimRequestResult:
        self.journal.append("claim_request")
        assert self._claim_result is not None
        return self._claim_result

    async def bind_context_snapshot(self, **_kw: Any) -> pc.BindContextResult:
        self.journal.append("bind_context_snapshot")
        assert self._bind_result is not None
        return self._bind_result

    async def register_or_link_analysis(
        self, **_kw: Any
    ) -> pc.AnalysisRegistrationResult:
        self.journal.append("register_or_link_analysis")
        assert self._register_result is not None
        return self._register_result

    async def commit_analysis_result(
        self, **_kw: Any
    ) -> pc.CommitAnalysisResultOutcome:
        self.journal.append("commit_analysis_result")
        if self._commit_error is not None:
            raise self._commit_error
        assert self._commit_outcome is not None
        return self._commit_outcome

    async def record_attempt_failure(self, **_kw: Any) -> pc.RecordAttemptFailureResult:
        self.journal.append("record_attempt_failure")
        assert self._failure_result is not None
        return self._failure_result

    async def load_request(self, **_kw: Any) -> pc.PersistedRequestRecord | None:
        self.journal.append("load_request")
        return self._loaded_request

    async def load_context_snapshot(
        self, **_kw: Any
    ) -> pc.PersistedContextSnapshotRecord | None:
        self.journal.append("load_context_snapshot")
        return self._loaded_context

    async def load_analysis(self, **_kw: Any) -> pc.PersistedAnalysisRecord | None:
        self.journal.append("load_analysis")
        return self._loaded_analysis

    async def load_analysis_result(
        self, **_kw: Any
    ) -> pc.PersistedAnalysisResultRecord | None:
        self.journal.append("load_analysis_result")
        return self._loaded_result

    async def load_incident_target(
        self, **_kw: Any
    ) -> pc.PersistedIncidentTargetRecord | None:
        self.journal.append("load_incident_target")
        return self._loaded_target


class _FakeReadRepo:
    def __init__(
        self,
        *,
        journal: list[str],
        current_snap: read_repo.CurrentIncidentReadSnapshot | None = None,
        revision_snap: read_repo.ExactRevisionReadSnapshot | None = None,
        analysis_snap: read_repo.AnalysisByIdReadSnapshot | None = None,
        history_snap: read_repo.HistoryPageReadSnapshot | None = None,
        evidence_snap: read_repo.EvidenceSourceReadSnapshot | None = None,
        error: BaseException | None = None,
    ) -> None:
        self.journal = journal
        self._current_snap = current_snap
        self._revision_snap = revision_snap
        self._analysis_snap = analysis_snap
        self._history_snap = history_snap
        self._evidence_snap = evidence_snap
        self._error = error

    async def enforce_read_only_transaction(self) -> None:
        self.journal.append("enforce_read_only_transaction")

    async def load_current_incident_rca(
        self, *, incident_id: UUID
    ) -> read_repo.CurrentIncidentReadSnapshot:
        self.journal.append("load_current_incident_rca")
        if self._error is not None:
            raise self._error
        assert self._current_snap is not None
        return self._current_snap

    async def load_incident_revision_rca(
        self, **_kw: Any
    ) -> read_repo.ExactRevisionReadSnapshot:
        self.journal.append("load_incident_revision_rca")
        if self._error is not None:
            raise self._error
        assert self._revision_snap is not None
        return self._revision_snap

    async def load_analysis_by_id(
        self, **_kw: Any
    ) -> read_repo.AnalysisByIdReadSnapshot:
        self.journal.append("load_analysis_by_id")
        if self._error is not None:
            raise self._error
        assert self._analysis_snap is not None
        return self._analysis_snap

    async def list_incident_analyses_page(
        self, **_kw: Any
    ) -> read_repo.HistoryPageReadSnapshot:
        self.journal.append("list_incident_analyses_page")
        if self._error is not None:
            raise self._error
        assert self._history_snap is not None
        return self._history_snap

    async def load_analysis_for_evidence_page(
        self, **_kw: Any
    ) -> read_repo.EvidenceSourceReadSnapshot:
        self.journal.append("load_analysis_for_evidence_page")
        if self._error is not None:
            raise self._error
        assert self._evidence_snap is not None
        return self._evidence_snap

    async def load_current_incident_for_handoff(
        self, *, incident_id: UUID
    ) -> read_repo.CurrentIncidentReadSnapshot:
        self.journal.append("load_current_incident_for_handoff")
        if self._error is not None:
            raise self._error
        assert self._current_snap is not None
        return self._current_snap

    async def load_analysis_for_handoff(
        self, **_kw: Any
    ) -> read_repo.AnalysisByIdReadSnapshot:
        self.journal.append("load_analysis_for_handoff")
        if self._error is not None:
            raise self._error
        assert self._analysis_snap is not None
        return self._analysis_snap


def _build_r01_checkpoint_case() -> (
    tuple[
        svc.AnalysisComputationInput,
        rt_c.RuntimeCheckpointRecord,
        rt_c.RuntimeCheckpointPins,
        RCAContextAssemblyResult,
    ]
):
    refs = {
        r["id"]: r
        for r in json.loads(REFERENCE_PATH.read_bytes())["retained_runtime_references"]
    }
    assembly = RCAContextAssemblyResult.model_validate_json(
        _json(refs["R01"]["given"]["assembly"])
    )
    rca_input = assembly.admitted.rca_input
    source = rca_input.source
    execution = rca_input.execution
    fields = dict(
        tenant_id=str(source.tenant_id),
        environment=source.environment,
        incident_id=str(source.incident_id),
        incident_revision=source.incident_revision,
        incident_revision_fingerprint=source.incident_revision_fingerprint,
        handoff_fingerprint=source.handoff_fingerprint,
        context_fingerprint=assembly.context.context_fingerprint,
        policy_fingerprint=execution.policy_fingerprint,
        algorithm_version=execution.algorithm_version,
        executed_source_bundle_sha256=execution.executed_source_bundle_sha256,
    )
    identity = RCAAnalysisIdentity.model_validate_json(_json(fields))
    aid = _uuid_for("aegisops.rca.analysis/v1", fields)
    rid = _uuid_for(
        "aegisops.rca.request/v1",
        dict(
            command_kind="DELIVERY",
            tenant_id=str(source.tenant_id),
            environment=source.environment,
            publication_event_id=str(REQUEST_EVENT),
        ),
    )
    request = pc.PersistedRequestRecord(
        tenant_id=source.tenant_id,
        request_id=rid,
        command_kind=pc.CommandKind.DELIVERY,
        environment=source.environment,
        incident_id=source.incident_id,
        incident_revision=source.incident_revision,
        incident_revision_fingerprint=source.incident_revision_fingerprint,
        publication_event_id=REQUEST_EVENT,
        request_token=None,
        context_mode=pc.ContextMode.DELIVERY_BIND,
        reused_context_fingerprint=None,
        authorized_actor_id=None,
        authorization_ref=None,
        rca_input=rca_input,
        request_payload_sha256=pc.compute_delivery_admission_digest(
            publication_event_id=REQUEST_EVENT, rca_input=rca_input
        ),
        created_at=T0,
        bound_context_fingerprint=assembly.context.context_fingerprint,
        context_bound_at=T0 + timedelta(seconds=1),
        analysis_id=aid,
        analysis_linked_at=T0 + timedelta(seconds=2),
        request_state=pc.RequestState.ANALYSIS_LINKED,
        attempt_count=1,
        lease=pc.ClaimLease(
            claim_token=TOKEN,
            claimed_by="resume-worker",
            claimed_at=T0,
            claim_expires_at=T0 + timedelta(seconds=35),
        ),
        last_error_code=None,
        updated_at=T0 + timedelta(seconds=3),
    )
    registration = pc.PersistedAnalysisRecord(
        analysis_id=aid,
        identity=identity,
        generation=7,
        rca_input=rca_input,
        registered_at=T0 + timedelta(seconds=2),
    )
    ctx_rec = pc.PersistedContextSnapshotRecord(
        tenant_id=source.tenant_id,
        incident_id=source.incident_id,
        incident_revision=source.incident_revision,
        context_fingerprint=assembly.context.context_fingerprint,
        environment=source.environment,
        incident_revision_fingerprint=source.incident_revision_fingerprint,
        handoff_fingerprint=source.handoff_fingerprint,
        evidence_count=len(assembly.context.evidence),
        provider_count=len(assembly.context.providers),
        context=assembly.context,
        created_at=T0 + timedelta(seconds=1),
    )
    headers = tuple(
        (k, v.encode())
        for k, v in json.loads(RUNTIME_PATH.read_bytes())["wire_oracles"][
            "FIX-01-REV1"
        ]["kafka_headers"]
    )
    wire_rec = rt_c.RuntimeWireRecord(
        coordinate=rt_c.RuntimeCoordinate(partition=0, offset=100),
        key=b"fixture-key",
        value=b'{"fixture":"retained-computation"}',
        headers=headers,
    )
    wire = rt_c.compute_runtime_wire_identity(wire_rec)
    asm_bytes = serialize_context_assembly_result(assembly)
    asm_fp = _sha(asm_bytes)
    payload = rt_c.RuntimeCheckpointPayload(
        original_key_base64=_b64(wire_rec.key),
        original_value_base64=_b64(wire_rec.value),
        original_headers_base64=tuple((k, _b64(v)) for k, v in wire_rec.headers),
        original_wire_sha256=wire.wire_sha256,
        serialized_context_assembly_base64=_b64(asm_bytes),
        policy_fingerprint=assembly.admitted.policy_fingerprint,
        admitted_context_fingerprint=assembly.admitted.admitted_context_fingerprint,
        assembly_fingerprint=asm_fp,
        source_bundle_sha256=execution.executed_source_bundle_sha256,
    )
    checkpoint = rt_c.RuntimeCheckpointRecord(
        tenant_id=source.tenant_id,
        request_id=rid,
        incident_id=source.incident_id,
        incident_revision=source.incident_revision,
        context_fingerprint=assembly.context.context_fingerprint,
        assembly_fingerprint=asm_fp,
        source_bundle_sha256=execution.executed_source_bundle_sha256,
        checkpoint_bytes=rt_c.serialize_runtime_contract(payload),
        created_at=T0 + timedelta(seconds=1),
    )
    pins = rt_c.RuntimeCheckpointPins(
        request_id=rid,
        source=source,
        context_fingerprint=assembly.context.context_fingerprint,
        assembly_fingerprint=asm_fp,
        execution=execution,
        wire=wire,
    )
    return (
        svc.AnalysisComputationInput(request, registration, ctx_rec),
        checkpoint,
        pins,
        assembly,
    )


# ---------------------------------------------------------------------------
# 1. F513-17 — Atomic result commit & sink failure isolation + facade parity
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_17_atomic_result_commit_and_sink_failure_isolation() -> None:
    fx = _make_persistence_fixture()
    expected_outcome = pc.CommitAnalysisResultOutcome(
        disposition=pc.CompletionDisposition.COMMITTED_NEW,
        request=fx["req_completed"],
        result=fx["result_rec"],
        target=fx["target"],
    )
    cmd = pc.CommitAnalysisResultCommand(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        request_id=fx["rid"],
        claim_token=TOKEN,
        analysis=fx["analysis"],
        attempt=fx["attempt_model"],
    )

    async def _run(
        observer: ob.RCAObserver | None, *, via_facade: bool = False
    ) -> tuple[pc.CommitAnalysisResultOutcome, _JournalSessionFactory, list[str]]:
        sf = _JournalSessionFactory()
        journal: list[str] = []
        repo = _FakePersistenceRepo(journal=journal, commit_outcome=expected_outcome)
        if via_facade:
            out = await svc.commit_analysis_result(
                session_factory=sf,  # type: ignore[arg-type]
                command=cmd,
                caller_scope=fx["scope"],
                repository_factory=lambda _s, _t: repo,  # type: ignore[arg-type,return-value]
                observer=observer,
            )
        else:
            service = svc.RCAPersistenceService(
                sf,  # type: ignore[arg-type]
                repository_factory=lambda _s, _t: repo,  # type: ignore[arg-type,return-value]
                observer=observer,
            )
            out = await service.commit_analysis_result(
                command=cmd, caller_scope=fx["scope"]
            )
        return out, sf, journal

    base_out, base_sf, base_journal = await _run(None)
    assert (base_sf.begin_count, base_sf.commit_count, base_sf.rollback_count) == (
        1,
        1,
        0,
    )

    obs_ok = ob.RCAObserver(_cfg())
    ok_out, ok_sf, ok_journal = await _run(obs_ok)
    obs_ok.close()
    assert serialize_rca_contract(ok_out.result.analysis) == serialize_rca_contract(
        base_out.result.analysis
    )
    assert (ok_sf.begin_count, ok_sf.commit_count, ok_sf.rollback_count) == (1, 1, 0)
    assert ok_journal == base_journal

    s_ok = _snap(obs_ok)
    assert s_ok.cardinality_status == "COMPLETE"
    _assert_exact_counts(
        s_ok, {"persistence.commit_analysis_result": 1, "persistence.transaction": 1}
    )
    c_op = _ops_of(s_ok, "persistence.commit_analysis_result")[0]
    tx_op = _ops_of(s_ok, "persistence.transaction")[0]
    assert tx_op.parent_operation_id.value == c_op.operation_id
    assert c_op.provenance.native_attempt_id.value == str(ATTEMPT_ID)
    assert c_op.provenance.analysis_id.value == str(fx["aid"])
    assert c_op.business_reason.value == "COMMITTED_NEW"

    # Module-level facade adds ZERO duplicate spans
    obs_fac = ob.RCAObserver(_cfg())
    fac_out, fac_sf, _ = await _run(obs_fac, via_facade=True)
    obs_fac.close()
    assert serialize_rca_contract(fac_out.result.analysis) == serialize_rca_contract(
        base_out.result.analysis
    )
    assert (fac_sf.begin_count, fac_sf.commit_count, fac_sf.rollback_count) == (1, 1, 0)
    _assert_exact_counts(
        _snap(obs_fac),
        {"persistence.commit_analysis_result": 1, "persistence.transaction": 1},
    )

    # Failing sync + async sinks never alter commit/rollback journal or output hashes
    obs_bad = ob.RCAObserver(
        _cfg(),
        sync_sink=lambda _b: (_ for _ in ()).throw(RuntimeError("sync sink boom")),
        async_sink=lambda _b: (_ for _ in ()).throw(RuntimeError("async sink boom")),
    )
    bad_out, bad_sf, bad_journal = await _run(obs_bad)
    obs_bad.close(remaining_seconds=0.5)
    assert serialize_rca_contract(bad_out.result.analysis) == serialize_rca_contract(
        base_out.result.analysis
    )
    assert (bad_sf.begin_count, bad_sf.commit_count, bad_sf.rollback_count) == (1, 1, 0)
    assert bad_journal == base_journal
    s_bad = _snap(obs_bad)
    assert s_bad.cardinality_status == "COMPLETE"
    assert "SINK_FAILED" in s_bad.loss_reason
    _assert_exact_counts(
        s_bad, {"persistence.commit_analysis_result": 1, "persistence.transaction": 1}
    )


# ---------------------------------------------------------------------------
# 2. F513-18 — Result commit conflict preserves exception, cause, and rollback
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_18_result_commit_conflict_preserves_exception_cause_and_rollback() -> (
    None
):
    fx = _make_persistence_fixture()
    cause = ValueError("unique violation detail")
    injected = pc.RCAAnalysisIdentityConflictError("analysis conflict")
    injected.__cause__ = cause
    cmd = pc.CommitAnalysisResultCommand(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        request_id=fx["rid"],
        claim_token=TOKEN,
        analysis=fx["analysis"],
        attempt=fx["attempt_model"],
    )

    async def _run(
        observer: ob.RCAObserver | None,
    ) -> tuple[BaseException, _JournalSessionFactory]:
        sf = _JournalSessionFactory()
        repo = _FakePersistenceRepo(journal=[], commit_error=injected)
        service = svc.RCAPersistenceService(
            sf,  # type: ignore[arg-type]
            repository_factory=lambda _s, _t: repo,  # type: ignore[arg-type,return-value]
            observer=observer,
        )
        with pytest.raises(pc.RCAAnalysisIdentityConflictError) as exc_info:
            await service.commit_analysis_result(command=cmd, caller_scope=fx["scope"])
        return exc_info.value, sf

    base_exc, base_sf = await _run(None)
    assert base_exc is injected and base_exc.__cause__ is cause
    assert (base_sf.begin_count, base_sf.commit_count, base_sf.rollback_count) == (
        1,
        0,
        1,
    )

    obs = ob.RCAObserver(
        _cfg(),
        sync_sink=lambda _b: (_ for _ in ()).throw(RuntimeError("sink failed")),
    )
    obs_exc, obs_sf = await _run(obs)
    obs.close(remaining_seconds=0.5)
    assert obs_exc is injected and obs_exc.__cause__ is cause
    assert (obs_sf.begin_count, obs_sf.commit_count, obs_sf.rollback_count) == (
        1,
        0,
        1,
    )

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(
        s, {"persistence.commit_analysis_result": 1, "persistence.transaction": 1}
    )
    for op_name in ("persistence.commit_analysis_result", "persistence.transaction"):
        op = _ops_of(s, op_name)[0]
        assert op.status == "FAILURE"
        f = _fail_of(s, op.operation_id)
        assert f.failure_code == "PERSISTENCE_CONFLICT"
        assert f.recoverability.value is False


# ---------------------------------------------------------------------------
# 3. F513-19 — Terminal replay: zero claim, context, or compute spans
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_19_terminal_replay_zero_compute_and_zero_context() -> None:
    fx = _make_persistence_fixture()
    admit_res = pc.RequestAdmissionResult(
        disposition=pc.AdmissionDisposition.RETURN_RETAINED_RESULT,
        request=fx["req_completed"],
        retained_analysis=fx["analysis"],
    )
    cmd = svc.build_delivery_admission_command(
        publication_event_id=REQUEST_EVENT,
        rca_input=fx["rca_input"],
    )
    sf = _JournalSessionFactory()
    journal: list[str] = []
    repo = _FakePersistenceRepo(journal=journal, admit_result=admit_res)

    async def _forbid_context(_i: Any) -> Any:
        raise AssertionError("Context provider must never run on terminal replay")

    async def _forbid_compute(_i: Any) -> Any:
        raise AssertionError("Analysis computer must never run on terminal replay")

    obs = ob.RCAObserver(_cfg())
    service = svc.RCAPersistenceService(
        sf,  # type: ignore[arg-type]
        repository_factory=lambda _s, _t: repo,  # type: ignore[arg-type,return-value]
        observer=obs,
    )
    res = await service.execute_delivery_lifecycle(
        command=cmd,
        caller_scope=fx["scope"],
        analysis_computer=_forbid_compute,
        context_provider=_forbid_context,
    )
    obs.close()

    assert res.outcome is svc.LifecycleOutcome.RETURNED_RETAINED_RESULT
    assert res.context_queries == 0 and res.computation_invocations == 0
    assert (sf.begin_count, sf.commit_count, sf.rollback_count) == (1, 1, 0)
    assert journal.count("admit_delivery_request") == 1
    assert "claim_request" not in journal and "commit_analysis_result" not in journal

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    assert s.failures == ()
    _assert_exact_counts(
        s,
        {
            "lifecycle.execute_delivery_lifecycle": 1,
            "persistence.transaction": 1,
        },
    )
    lc_op = _ops_of(s, "lifecycle.execute_delivery_lifecycle")[0]
    assert lc_op.business_reason.value == "RETURNED_RETAINED_RESULT"
    assert lc_op.provenance.analysis_id.value == str(fx["aid"])


# ---------------------------------------------------------------------------
# 4. F513-20 — Checkpoint resume compute: zero context providers, real compute
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_20_checkpoint_resume_compute_zero_context_providers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    comp_in, ckpt, pins, _assembly = _build_r01_checkpoint_case()
    req = comp_in.request
    reg = comp_in.analysis_registration
    ctx_rec = comp_in.bound_context
    src = req.rca_input.source
    scope = pc.CallerScopeBinding(
        trusted_tenant_id=src.tenant_id,
        trusted_environment=src.environment,
        expected_incident_id=src.incident_id,
        expected_incident_revision=src.incident_revision,
        expected_incident_revision_fingerprint=src.incident_revision_fingerprint,
        expected_handoff_fingerprint=src.handoff_fingerprint,
    )

    # Forbid any context assembly/provider calls during resume
    monkeypatch.setattr(
        rca_context,
        "assemble_rca_context",
        lambda **_kw: (_ for _ in ()).throw(AssertionError("No context assembly")),
    )

    # Pre-compute expected terminal result for fake commit outcome
    baseline_out = rca_engine.compute_analysis(
        comp_in,
        checkpoint=ckpt,
        expected=pins,
        executed_source_bundle_sha256=pins.execution.executed_source_bundle_sha256,
    )
    completed_req = req.model_copy(
        update={"request_state": pc.RequestState.COMPLETED, "lease": None}
    )
    result_rec = pc.PersistedAnalysisResultRecord(
        analysis=baseline_out.analysis,
        committed_at=T0 + timedelta(seconds=5),
    )
    target = pc.PersistedIncidentTargetRecord(
        tenant_id=src.tenant_id,
        incident_id=src.incident_id,
        created_at=T0,
        last_allocated_generation=reg.generation,
        current_incident_revision=src.incident_revision,
        current_analysis_id=reg.analysis_id,
        current_generation=reg.generation,
        current_lifecycle_state=pc.TargetLifecycleState.COMPLETED,
        updated_at=T0 + timedelta(seconds=5),
    )

    sf = _JournalSessionFactory()
    journal: list[str] = []
    repo = _FakePersistenceRepo(
        journal=journal,
        loaded_request=req,
        loaded_context=ctx_rec,
        loaded_analysis=reg,
        loaded_target=target,
        claim_result=pc.ClaimRequestResult(
            disposition=pc.ClaimDisposition.CLAIMED,
            request=req,
            lease=req.lease,
        ),
        commit_outcome=pc.CommitAnalysisResultOutcome(
            disposition=pc.CompletionDisposition.COMMITTED_NEW,
            request=completed_req,
            result=result_rec,
            target=target,
        ),
    )
    obs = ob.RCAObserver(_cfg())
    computer = rca_engine.RCAAnalysisComputer(
        checkpoint=ckpt,
        expected=pins,
        executed_source_bundle_sha256=pins.execution.executed_source_bundle_sha256,
        observer=obs,
    )
    service = svc.RCAPersistenceService(
        sf,  # type: ignore[arg-type]
        repository_factory=lambda _s, _t: repo,  # type: ignore[arg-type,return-value]
        observer=obs,
    )
    res = await service.resume_request_lifecycle(
        request_id=req.request_id,
        caller_scope=scope,
        worker_execution=pins.execution,
        analysis_computer=computer,
        context_provider=None,
    )
    obs.close()

    assert res.outcome is svc.LifecycleOutcome.COMMITTED_RESULT
    assert res.context_queries == 0 and res.computation_invocations == 1
    assert res.analysis is not None
    assert res.analysis.result_fingerprint == baseline_out.analysis.result_fingerprint

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    assert s.failures == ()
    _assert_exact_counts(
        s,
        {
            "lifecycle.resume_request_lifecycle": 1,
            "persistence.transaction": 5,  # load_req + claim + load_ctx + load_linked + commit
            "persistence.claim_rca_request": 1,
            "persistence.commit_analysis_result": 1,
            "input.revalidate_computation": 1,
            "candidate.generate": 1,
            "score.compute": 1,
            "ranking.decide": 1,
            "explanation.build": 1,
            "explanation.validate": 1,
            "result.bind": 1,
        },
    )


# ---------------------------------------------------------------------------
# 5. F513-21 — Historical read success & facade zero duplication
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_21_historical_read_success_and_facade_no_duplicate() -> None:
    bundle = _make_read_bundle()
    auth = _make_auth()
    verifier = lambda a, c: a == auth and c in a.allowed_capabilities  # noqa: E731
    query = read_c.HistoricalAnalysisQuery(
        analysis_id=bundle["aid"], expected_incident_id=INC_1
    )
    snap = read_repo.AnalysisByIdReadSnapshot(
        found=True,
        authoritative_incident_revision=1,
        registration=bundle["registration"],
        result_record=bundle["result_record"],
        target=bundle["target"],
        supersession=None,
        is_latest_for_revision=True,
    )

    async def _run(
        observer: ob.RCAObserver | None, *, via_facade: bool = False
    ) -> tuple[read_c.RCAAnalysisReadView, _JournalSessionFactory, list[str]]:
        sf = _JournalSessionFactory()
        journal: list[str] = []
        repo = _FakeReadRepo(journal=journal, analysis_snap=snap)
        if via_facade:
            view = await rs.read_analysis(
                sf,  # type: ignore[arg-type]
                query=query,
                auth_context=auth,
                authorization_verifier=verifier,
                repository_factory=lambda _s, _t, _e: repo,  # type: ignore[arg-type,return-value]
                observer=observer,
            )
        else:
            service = rs.RCAReadService(
                sf,  # type: ignore[arg-type]
                repository_factory=lambda _s, _t, _e: repo,  # type: ignore[arg-type,return-value]
                observer=observer,
            )
            view = await service.read_analysis(
                query=query, auth_context=auth, authorization_verifier=verifier
            )
        return view, sf, journal

    base_view, base_sf, base_journal = await _run(None)
    assert (base_sf.begin_count, base_sf.commit_count) == (1, 1)
    assert base_journal == ["enforce_read_only_transaction", "load_analysis_by_id"]

    obs_svc = ob.RCAObserver(_cfg())
    svc_view, svc_sf, svc_journal = await _run(obs_svc)
    obs_svc.close()
    assert svc_view == base_view and svc_journal == base_journal
    assert svc_sf.begin_count == 1
    s_svc = _snap(obs_svc)
    assert s_svc.cardinality_status == "COMPLETE"
    _assert_exact_counts(
        s_svc,
        {
            "read.read_analysis": 1,
            "read.transaction": 1,
            "projection.project_persisted_analysis_to_read_view": 1,
        },
    )

    obs_fac = ob.RCAObserver(
        _cfg(),
        sync_sink=lambda _b: (_ for _ in ()).throw(RuntimeError("sink boom")),
    )
    fac_view, _, _ = await _run(obs_fac, via_facade=True)
    obs_fac.close(remaining_seconds=0.5)
    assert fac_view == base_view
    s_fac = _snap(obs_fac)
    assert s_fac.cardinality_status == "COMPLETE"
    assert "SINK_FAILED" in s_fac.loss_reason
    _assert_exact_counts(
        s_fac,
        {
            "read.read_analysis": 1,
            "read.transaction": 1,
            "projection.project_persisted_analysis_to_read_view": 1,
        },
    )


# ---------------------------------------------------------------------------
# 6. F513-22 — Read denial before transaction: 0 SQL, unauthenticated tenant
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_22_read_denial_before_transaction_zero_sql_unauthenticated() -> (
    None
):
    bundle = _make_read_bundle()
    auth = _make_auth()
    query = read_c.HistoricalAnalysisQuery(analysis_id=bundle["aid"])
    sf = _JournalSessionFactory(allow_open=False)

    obs = ob.RCAObserver(_cfg())
    service = rs.RCAReadService(sf, observer=obs)  # type: ignore[arg-type]
    with pytest.raises(read_c.RCAReadAuthorizationError):
        await service.read_analysis(
            query=query,
            auth_context=auth,
            authorization_verifier=lambda _a, _c: False,
        )
    obs.close()

    assert sf.open_count == 0 and sf.begin_count == 0
    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(s, {"read.read_analysis": 1})
    op = _ops_of(s, "read.read_analysis")[0]
    assert op.status == "FAILURE"
    assert op.provenance.tenant_id.reason == "not_authenticated"
    assert _fail_of(s, op.operation_id).failure_code == "READ_DENIED"


# ---------------------------------------------------------------------------
# 7. F513-23 — Read corruption preserves exception/cause and 0 projections
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_23_read_corruption_preserves_original_exception_and_zero_projection() -> (
    None
):
    bundle = _make_read_bundle()
    auth = _make_auth()
    verifier = lambda a, c: a == auth and c in a.allowed_capabilities  # noqa: E731
    query = read_c.HistoricalAnalysisQuery(analysis_id=bundle["aid"])
    cause = ValueError("corrupt payload checksum")
    injected = read_c.RCAReadCorruptionError("stored analysis corrupted")
    injected.__cause__ = cause

    sf = _JournalSessionFactory()
    repo = _FakeReadRepo(journal=[], error=injected)
    obs = ob.RCAObserver(_cfg())
    service = rs.RCAReadService(
        sf,  # type: ignore[arg-type]
        repository_factory=lambda _s, _t, _e: repo,  # type: ignore[arg-type,return-value]
        observer=obs,
    )
    with pytest.raises(read_c.RCAReadCorruptionError) as exc_info:
        await service.read_analysis(
            query=query, auth_context=auth, authorization_verifier=verifier
        )
    obs.close()

    assert exc_info.value is injected and exc_info.value.__cause__ is cause
    assert (sf.begin_count, sf.commit_count, sf.rollback_count) == (1, 0, 1)
    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(s, {"read.read_analysis": 1, "read.transaction": 1})
    for op_name in ("read.read_analysis", "read.transaction"):
        op = _ops_of(s, op_name)[0]
        assert op.status == "FAILURE"
        assert _fail_of(s, op.operation_id).failure_code == "READ_FAILURE"


# ---------------------------------------------------------------------------
# 8. F513-24 — Three history items: 1 query, 1 tx, 3 projections
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_24_three_history_items_exact_projections_and_single_tx() -> None:
    b1 = _make_read_bundle(revision=3, generation=1, policy_fp="d" * 64)
    b2 = _make_read_bundle(revision=2, generation=1, policy_fp="e" * 64)
    b3 = _make_read_bundle(revision=1, generation=1, policy_fp="f" * 64)
    auth = _make_auth()
    verifier = lambda a, c: a == auth and c in a.allowed_capabilities  # noqa: E731

    entries = (
        read_repo.HistoryPageEntrySnapshot(
            registration=b1["registration"],
            result_record=b1["result_record"],
            supersession=None,
            is_latest_for_revision=True,
        ),
        read_repo.HistoryPageEntrySnapshot(
            registration=b2["registration"],
            result_record=b2["result_record"],
            supersession=None,
            is_latest_for_revision=True,
        ),
        read_repo.HistoryPageEntrySnapshot(
            registration=b3["registration"],
            result_record=b3["result_record"],
            supersession=None,
            is_latest_for_revision=True,
        ),
    )
    hist_snap = read_repo.HistoryPageReadSnapshot(
        incident_found=True,
        authoritative_incident_revision=3,
        target=b1["target"],
        entries=entries,
        has_more=False,
    )
    sf = _JournalSessionFactory()
    repo = _FakeReadRepo(journal=[], history_snap=hist_snap)
    obs = ob.RCAObserver(_cfg())
    service = rs.RCAReadService(
        sf,  # type: ignore[arg-type]
        repository_factory=lambda _s, _t, _e: repo,  # type: ignore[arg-type,return-value]
        observer=obs,
    )
    page = await service.list_incident_rca_history(
        query=read_c.IncidentRCAHistoryQuery(incident_id=INC_1, page_size=10),
        auth_context=auth,
        authorization_verifier=verifier,
    )
    obs.close()

    assert len(page.items) == 3
    assert sf.begin_count == 1
    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(
        s,
        {
            "read.list_incident_rca_history": 1,
            "read.transaction": 1,
            "projection.project_history_item": 3,
        },
    )
    item_aids = {
        op.provenance.analysis_id.value
        for op in _ops_of(s, "projection.project_history_item")
    }
    assert item_aids == {str(b1["aid"]), str(b2["aid"]), str(b3["aid"])}


# ---------------------------------------------------------------------------
# 9. F513-25 — Phase 6 export (analysis & current) + ineligible build count
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f513_25_phase6_export_exact_query_and_projection() -> None:
    bundle = _make_read_bundle()
    auth = _make_auth()
    verifier = lambda a, c: a == auth and c in a.allowed_capabilities  # noqa: E731
    by_id_snap = read_repo.AnalysisByIdReadSnapshot(
        found=True,
        authoritative_incident_revision=1,
        registration=bundle["registration"],
        result_record=bundle["result_record"],
        target=bundle["target"],
        supersession=None,
        is_latest_for_revision=True,
    )
    curr_snap = read_repo.CurrentIncidentReadSnapshot(
        incident_found=True,
        authoritative_incident_revision=1,
        registration=bundle["registration"],
        result_record=bundle["result_record"],
        target=bundle["target"],
        supersession=None,
        is_latest_for_revision=True,
    )

    sf_base = _JournalSessionFactory()
    base_handoff = await rs.export_phase6_handoff_for_analysis(
        sf_base,  # type: ignore[arg-type]
        query=read_c.Phase6HandoffExportQuery(analysis_id=bundle["aid"]),
        auth_context=auth,
        authorization_verifier=verifier,
        repository_factory=lambda _s, _t, _e: _FakeReadRepo(  # type: ignore[arg-type,return-value]
            journal=[], analysis_snap=by_id_snap
        ),
    )

    obs_a = ob.RCAObserver(
        _cfg(),
        sync_sink=lambda _b: (_ for _ in ()).throw(RuntimeError("sink failed")),
    )
    obs_handoff = await rs.export_phase6_handoff_for_analysis(
        _JournalSessionFactory(),  # type: ignore[arg-type]
        query=read_c.Phase6HandoffExportQuery(analysis_id=bundle["aid"]),
        auth_context=auth,
        authorization_verifier=verifier,
        repository_factory=lambda _s, _t, _e: _FakeReadRepo(  # type: ignore[arg-type,return-value]
            journal=[], analysis_snap=by_id_snap
        ),
        observer=obs_a,
    )
    obs_a.close(remaining_seconds=0.5)
    assert rca_handoff.serialize_phase6_handoff(
        obs_handoff
    ) == rca_handoff.serialize_phase6_handoff(base_handoff)
    s_a = _snap(obs_a)
    assert s_a.cardinality_status == "COMPLETE"
    _assert_exact_counts(
        s_a,
        {
            "read.export_phase6_handoff_for_analysis": 1,
            "read.transaction": 1,
            "projection.phase6": 1,
        },
    )
    assert _ops_of(s_a, "projection.phase6")[0].route == "PHASE6_EXPORT_ANALYSIS"

    # Current Phase 6 export uses PHASE6_EXPORT_CURRENT route
    obs_c = ob.RCAObserver(_cfg())
    curr_handoff = await rs.export_current_phase6_handoff(
        _JournalSessionFactory(),  # type: ignore[arg-type]
        query=read_c.Phase6HandoffExportQuery(incident_id=INC_1),
        auth_context=auth,
        authorization_verifier=verifier,
        repository_factory=lambda _s, _t, _e: _FakeReadRepo(  # type: ignore[arg-type,return-value]
            journal=[], current_snap=curr_snap
        ),
        observer=obs_c,
    )
    obs_c.close()
    assert rca_handoff.serialize_phase6_handoff(
        curr_handoff
    ) == rca_handoff.serialize_phase6_handoff(base_handoff)
    s_c = _snap(obs_c)
    _assert_exact_counts(
        s_c,
        {
            "read.export_current_phase6_handoff": 1,
            "read.transaction": 1,
            "projection.phase6": 1,
        },
    )
    assert _ops_of(s_c, "projection.phase6")[0].route == "PHASE6_EXPORT_CURRENT"

    # Raising ineligible build_phase6_handoff still counts projection.phase6 = 1 (FAILURE)
    stale_snap = read_repo.AnalysisByIdReadSnapshot(
        found=True,
        authoritative_incident_revision=2,  # stale analysis rev 1 < auth rev 2 -> ineligible
        registration=bundle["registration"],
        result_record=bundle["result_record"],
        target=bundle["target"],
        supersession=None,
        is_latest_for_revision=True,
    )
    obs_inel = ob.RCAObserver(_cfg())
    with pytest.raises(read_c.RCAPhase6HandoffIneligibleError):
        await rs.export_phase6_handoff_for_analysis(
            _JournalSessionFactory(),  # type: ignore[arg-type]
            query=read_c.Phase6HandoffExportQuery(analysis_id=bundle["aid"]),
            auth_context=auth,
            authorization_verifier=verifier,
            repository_factory=lambda _s, _t, _e: _FakeReadRepo(  # type: ignore[arg-type,return-value]
                journal=[], analysis_snap=stale_snap
            ),
            observer=obs_inel,
        )
    obs_inel.close()
    s_inel = _snap(obs_inel)
    _assert_exact_counts(
        s_inel,
        {
            "read.export_phase6_handoff_for_analysis": 1,
            "read.transaction": 1,
            "projection.phase6": 1,
        },
    )
    p6_op = _ops_of(s_inel, "projection.phase6")[0]
    assert p6_op.status == "FAILURE"
    assert _fail_of(s_inel, p6_op.operation_id).failure_code == "PROJECTION_FAILURE"


# ---------------------------------------------------------------------------
# 10. F513-51 — Full SQLDeliveryExecutor fresh path (all 25 ops) + IPC loss
# ---------------------------------------------------------------------------


async def _build_real_delivery_bundle(
    *,
    limits: rt_c.RuntimeLimits | None = None,
) -> dict[str, Any]:
    bundle = rt.measure_source_bundle(ROOT)
    digest = hashlib.sha256(rt_c.serialize_runtime_contract(bundle)).hexdigest()
    policy = build_baseline_rca_policy()
    req, snap_obj = _build_admission_fixture(rca_policy=policy)
    exec_pins = req.execution.model_copy(
        update={
            "policy_fingerprint": compute_policy_fingerprint(policy),
            "executed_source_bundle_sha256": digest,
        }
    )
    req = req.model_copy(update={"execution": exec_pins})
    corr_cfg = CorrelationConfig(
        schema_version=SUPPORTED_CORRELATION_CONFIG_SCHEMA_VERSION,
        policy_version="corr-policy/1.0",
        window_seconds=300,
        allowed_lateness_seconds=60,
        quiet_period_seconds=30,
        hop_limit=2,
        score_weights=CorrelationScoreWeights(
            temporal=0.25, service=0.25, topology=0.25, symptom=0.15, context=0.10
        ),
        acceptance_threshold=0.5,
        severity_aggregation=SeverityAggregationPolicy.MAXIMUM,
        maximum_group_size=100,
        late_signal_disposition=LateSignalDisposition.REJECT,
        duplicate_signal_disposition=DuplicateSignalDisposition.IGNORE,
        conflicting_signal_disposition=ConflictingSignalDisposition.REJECT,
        disconnected_signal_disposition=DisconnectedSignalDisposition.ISOLATE,
        insufficient_context_disposition=InsufficientContextDisposition.ISOLATE,
    )
    b_policy = req.expected_blast_policy
    admitted = (
        await admit_rca_handoff_and_graph(
            request=req, topology_source=PinnedTopologySource(snapshot=snap_obj)
        )
    ).admitted
    source = admitted.rca_input.source
    signals = tuple(
        IncidentSignalReference(
            signal_id=sid,
            semantic_fingerprint=f"{idx:064x}",
            tenant_id=source.tenant_id,
            environment=source.environment,
            service="order-service",
            event_time=source.started_at + timedelta(seconds=idx),
            severity=EventSeverity.ERROR,
            anomaly_score=0.9,
        )
        for idx, sid in enumerate(source.signal_ids)
    )
    incident = IncidentAggregate.create(
        incident_id=source.incident_id,
        incident_number="INC-2026-0001",
        tenant_id=source.tenant_id,
        environment=source.environment,
        revision=source.incident_revision,
        status=IncidentStatus.OPEN,
        correlation_state=CorrelationWindowState.FINALIZED,
        severity=EventSeverity.ERROR,
        severity_policy_version="max-member-severity/v1",
        primary_service="order-service",
        affected_services=("order-service",),
        signal_references=signals,
        correlation_evidence=(),
        started_at=source.started_at,
        last_seen_at=source.last_seen_at,
        created_at=source.started_at,
        updated_at=source.last_seen_at,
        topology_snapshot=req.expected_topology,
    )
    pub_exec = TelemetryExecutionContext(
        run_id=uuid5(NAMESPACE_DNS, "run-i3-deliv"),
        scenario_id="scen-i3-deliv",
        scenario_version="1.0.0",
        reproducibility_key="rep-i3-deliv",
        seed=42,
    )
    publication = build_incident_publication(
        incident=incident,
        snapshot=snap_obj,
        expected_topology=req.expected_topology,
        blast_radius_policy=b_policy,
        correlation_config=corr_cfg,
        execution_context=pub_exec,
        producer_version="corr-prod/1.0",
        intent_time=source.last_seen_at,
    )
    coord = rt_c.RuntimeCoordinate(topic="aegis.incidents", partition=0, offset=0)
    wire_rec = rt_c.RuntimeWireRecord(
        coordinate=coord,
        key=publication.kafka_key,
        value=publication.kafka_value,
        headers=publication.kafka_headers,
    )
    wire_id = rt_c.compute_runtime_wire_identity(wire_rec)
    # Revalidate source against exact publication handoff
    validated_in = ob.observe_validate_rca_input(
        raw_handoff=serialize_phase5_handoff(publication.handoff),
        expected_tenant_id=incident.tenant_id,
        expected_environment=incident.environment,
        expected_incident_id=incident.incident_id,
        expected_revision=incident.revision,
        expected_revision_fingerprint=incident.revision_fingerprint,
        expected_handoff_fingerprint=publication.handoff.handoff_fingerprint,
        snapshot=snap_obj,
        expected_topology=publication.handoff.topology_context.topology_snapshot,
        expected_blast_policy=b_policy,
        execution=exec_pins,
    )
    source = validated_in.source
    pin = rt_c.RuntimeDeliveryPin(
        coordinate=coord,
        publication_event_id=publication.event_id,
        source=source,
        execution=exec_pins,
        wire=wire_id,
        correlation_config_fingerprint=compute_correlation_config_fingerprint(corr_cfg),
        blast_policy_fingerprint=hashlib.sha256(
            _json(b_policy.model_dump(mode="json"))
        ).hexdigest(),
        expected_producer_version="corr-prod/1.0",
    )
    plan = rt_c.ControlledRCAInvocation(
        invocation_id=UUID("99999999-9999-4999-8999-999999999999"),
        cluster_id="cluster-1",
        consumer_group="group-1",
        partition=0,
        start_offset=0,
        end_offset_exclusive=1,
        trusted_tenant_id=source.tenant_id,
        trusted_environment=source.environment,
        deliveries=(pin,),
        limits=limits if limits is not None else rt_c.RuntimeLimits(),
        host_id="host-1",
    )
    read_auth = read_c.ReadAuthorizationContext(
        principal_id="operator-1",
        principal_kind=read_c.ReadPrincipalKind.OPERATOR_CONTROLLED,
        trusted_tenant_id=source.tenant_id,
        trusted_environment=source.environment,
        allowed_capabilities=tuple(
            sorted(
                (
                    read_c.ReadCapability.RCA_READ_HISTORY,
                    read_c.ReadCapability.RCA_EXPORT_PHASE6_HANDOFF,
                ),
                key=lambda x: x.value,
            )
        ),
        authorization_ref="auth-1",
        authorized=True,
        source_trust_mechanism=read_c.ReadTrustMechanism.OPERATOR_VALIDATED_RUNTIME,
    )
    descriptor = dict(
        snapshot=snap_obj.model_dump(mode="json"),
        correlation_config=corr_cfg.model_dump(mode="json"),
        blast_policy=b_policy.model_dump(mode="json"),
        rca_policy=policy.model_dump(mode="json"),
    )
    return dict(
        bundle=bundle,
        digest=digest,
        policy=policy,
        snap_obj=snap_obj,
        corr_cfg=corr_cfg,
        b_policy=b_policy,
        incident=incident,
        publication=publication,
        wire_rec=wire_rec,
        pin=pin,
        source=source,
        plan=plan,
        read_auth=read_auth,
        descriptor=descriptor,
    )


@pytest.mark.asyncio
async def test_f513_51_process_ipc_evidence_loss_and_full_delivery_executor_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # --- Part A: Full fresh _SQLDeliveryExecutor.execute exercises all 25 F513-51 ops ---
    deliv = await _build_real_delivery_bundle()
    bundle = deliv["bundle"]
    digest = deliv["digest"]
    snap_obj = deliv["snap_obj"]
    pub = deliv["publication"]
    wire_rec = deliv["wire_rec"]
    pin = deliv["pin"]
    source = deliv["source"]
    plan = deliv["plan"]
    read_auth = deliv["read_auth"]
    descriptor = deliv["descriptor"]

    # Build in-memory SQL + repository state driving the real _SQLDeliveryExecutor.execute
    state_store: dict[str, Any] = {
        "request": None,
        "context": None,
        "checkpoint": None,
        "registration": None,
        "result": None,
        "target": None,
        "source_journal": [],
    }

    class _FakeExecSession:
        @contextlib.asynccontextmanager
        async def begin(self) -> AsyncIterator[None]:
            state_store["source_journal"].append("tx_begin")
            yield

        async def scalar(self, stmt: Any) -> Any:
            s_text = str(stmt)
            if "incident_publication_intents" in s_text:
                return SimpleNamespace(
                    aggregate_payload=serialize_incident_aggregate(pub.incident),
                    intent_time=pub.payload.intent_time,
                )
            if "rca_runtime_checkpoints" in s_text:
                ckpt = state_store["checkpoint"]
                return ckpt.assembly_fingerprint if ckpt is not None else None
            return None

    class _FakeSF:
        def __call__(self) -> Any:
            @contextlib.asynccontextmanager
            async def _cm() -> AsyncIterator[Any]:
                yield _FakeExecSession()

            return _cm()

    class _MemWriteRepo:
        def __init__(self, _session: Any, _tenant: UUID, **kw: Any) -> None:
            self._expected = kw.get("expected")
            self._payload = kw.get("payload")

        async def verify_runtime_role_and_isolation(self) -> None:
            return None

        async def bind_tenant_context(self) -> None:
            return None

        async def verify_phase4_anchor(self, _scope: Any) -> None:
            return None

        async def load_request(self, **_kw: Any) -> pc.PersistedRequestRecord | None:
            return state_store["request"]

        async def admit_delivery_request(
            self, *, command: pc.AdmitDeliveryCommand, caller_scope: Any
        ) -> pc.RequestAdmissionResult:
            rid = command.request_id
            req = pc.PersistedRequestRecord(
                tenant_id=source.tenant_id,
                request_id=rid,
                command_kind=pc.CommandKind.DELIVERY,
                environment=source.environment,
                incident_id=source.incident_id,
                incident_revision=source.incident_revision,
                incident_revision_fingerprint=source.incident_revision_fingerprint,
                publication_event_id=command.identity.publication_event_id,
                request_token=None,
                context_mode=pc.ContextMode.DELIVERY_BIND,
                reused_context_fingerprint=None,
                authorized_actor_id=None,
                authorization_ref=None,
                rca_input=command.rca_input,
                request_payload_sha256=command.request_payload_sha256,
                created_at=T0,
                bound_context_fingerprint=None,
                context_bound_at=None,
                analysis_id=None,
                analysis_linked_at=None,
                request_state=pc.RequestState.ADMITTED,
                attempt_count=0,
                lease=None,
                last_error_code=None,
                updated_at=T0,
            )
            state_store["request"] = req
            return pc.RequestAdmissionResult(
                disposition=pc.AdmissionDisposition.ADMITTED, request=req
            )

        async def claim_request(
            self, *, command: pc.ClaimRequestCommand, caller_scope: Any
        ) -> pc.ClaimRequestResult:
            lease = pc.ClaimLease(
                claim_token=TOKEN,
                claimed_by=command.worker_id,
                claimed_at=T0,
                claim_expires_at=T0 + timedelta(seconds=command.lease_seconds),
            )
            req = state_store["request"].model_copy(
                update={
                    "attempt_count": 1,
                    "lease": lease,
                }
            )
            state_store["request"] = req
            return pc.ClaimRequestResult(
                disposition=pc.ClaimDisposition.CLAIMED, request=req, lease=lease
            )

        async def bind_context_snapshot(
            self, *, command: pc.BindContextCommand, caller_scope: Any
        ) -> pc.BindContextResult:
            snap_rec = pc.PersistedContextSnapshotRecord(
                tenant_id=source.tenant_id,
                incident_id=source.incident_id,
                incident_revision=source.incident_revision,
                context_fingerprint=command.context.context_fingerprint,
                environment=source.environment,
                incident_revision_fingerprint=source.incident_revision_fingerprint,
                handoff_fingerprint=source.handoff_fingerprint,
                evidence_count=len(command.context.evidence),
                provider_count=len(command.context.providers),
                context=command.context,
                created_at=T0 + timedelta(seconds=1),
            )
            req = state_store["request"].model_copy(
                update={
                    "request_state": pc.RequestState.CONTEXT_BOUND,
                    "bound_context_fingerprint": command.context.context_fingerprint,
                    "context_bound_at": T0 + timedelta(seconds=1),
                    "updated_at": T0 + timedelta(seconds=1),
                }
            )
            state_store["request"] = req
            state_store["context"] = snap_rec
            if self._payload is not None and self._expected is not None:
                state_store["checkpoint"] = rt_c.RuntimeCheckpointRecord(
                    tenant_id=source.tenant_id,
                    request_id=req.request_id,
                    incident_id=source.incident_id,
                    incident_revision=source.incident_revision,
                    context_fingerprint=command.context.context_fingerprint,
                    assembly_fingerprint=self._payload.assembly_fingerprint,
                    source_bundle_sha256=digest,
                    checkpoint_bytes=rt_c.serialize_runtime_contract(self._payload),
                    created_at=T0 + timedelta(seconds=1),
                )
            return pc.BindContextResult(
                disposition=pc.ContextBindDisposition.BOUND,
                request=req,
                snapshot=snap_rec,
            )

        async def load_runtime_checkpoint(
            self, **_kw: Any
        ) -> rt_c.RuntimeCheckpointRecord:
            return state_store["checkpoint"]

        async def register_or_link_analysis(
            self, *, command: pc.RegisterAnalysisCommand, caller_scope: Any
        ) -> pc.AnalysisRegistrationResult:
            reg = pc.PersistedAnalysisRecord(
                analysis_id=command.expected_analysis_id,
                identity=command.expected_identity,
                generation=1,
                rca_input=state_store["request"].rca_input,
                registered_at=T0 + timedelta(seconds=2),
            )
            req = state_store["request"].model_copy(
                update={
                    "request_state": pc.RequestState.ANALYSIS_LINKED,
                    "analysis_id": reg.analysis_id,
                    "analysis_linked_at": T0 + timedelta(seconds=2),
                    "updated_at": T0 + timedelta(seconds=2),
                }
            )
            target = pc.PersistedIncidentTargetRecord(
                tenant_id=source.tenant_id,
                incident_id=source.incident_id,
                created_at=T0,
                last_allocated_generation=1,
                current_incident_revision=source.incident_revision,
                current_analysis_id=reg.analysis_id,
                current_generation=1,
                current_lifecycle_state=pc.TargetLifecycleState.PENDING_RESULT,
                updated_at=T0 + timedelta(seconds=2),
            )
            state_store["request"] = req
            state_store["registration"] = reg
            state_store["target"] = target
            return pc.AnalysisRegistrationResult(
                disposition=pc.RegistrationDisposition.REGISTERED_NEW,
                request=req,
                analysis=reg,
                target=target,
            )

        async def commit_analysis_result(
            self,
            *,
            command: pc.CommitAnalysisResultCommand,
            caller_scope: Any,
            **_kw: Any,
        ) -> pc.CommitAnalysisResultOutcome:
            res_rec = pc.PersistedAnalysisResultRecord(
                analysis=command.analysis,
                committed_at=T0 + timedelta(seconds=4),
            )
            req = state_store["request"].model_copy(
                update={
                    "request_state": pc.RequestState.COMPLETED,
                    "lease": None,
                    "updated_at": T0 + timedelta(seconds=4),
                }
            )
            target = state_store["target"].model_copy(
                update={
                    "current_lifecycle_state": pc.TargetLifecycleState.COMPLETED,
                    "updated_at": T0 + timedelta(seconds=4),
                }
            )
            state_store["request"] = req
            state_store["result"] = res_rec
            state_store["target"] = target
            return pc.CommitAnalysisResultOutcome(
                disposition=pc.CompletionDisposition.COMMITTED_NEW,
                request=req,
                result=res_rec,
                target=target,
            )

    class _MemReadRepo:
        def __init__(self, _session: Any, _tenant: UUID, _env: str) -> None:
            pass

        async def enforce_read_only_transaction(self) -> None:
            return None

        async def load_analysis_by_id(
            self, **_kw: Any
        ) -> read_repo.AnalysisByIdReadSnapshot:
            return read_repo.AnalysisByIdReadSnapshot(
                found=True,
                authoritative_incident_revision=source.incident_revision,
                registration=state_store["registration"],
                result_record=state_store["result"],
                target=state_store["target"],
                supersession=None,
                is_latest_for_revision=True,
            )

        async def load_analysis_for_handoff(
            self, **_kw: Any
        ) -> read_repo.AnalysisByIdReadSnapshot:
            return await self.load_analysis_by_id()

    import httpx
    import app.rca.read_repository as read_repo_mod
    import app.rca.repository as write_repo_mod
    import app.rca.runtime_checkpoint as ckpt_mod
    from app.correlation.topology_canonical import CanonicalTopologyProvider

    def _mock_http_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/api/v1/export"):
            return httpx.Response(200, content=b"")
        return httpx.Response(
            200,
            json={"hits": {"total": {"value": 0}, "hits": []}},
        )

    topo_prov = CanonicalTopologyProvider()
    topo_prov._snapshot = snap_obj  # noqa: SLF001

    _orig_read_service_cls = rs.RCAReadService

    class _PatchedReadService(_orig_read_service_cls):  # type: ignore[valid-type,misc]
        def __init__(self, session_factory: Any, **kw: Any) -> None:
            kw.setdefault("repository_factory", _MemReadRepo)
            super().__init__(session_factory, **kw)

    monkeypatch.setattr(write_repo_mod, "SqlAlchemyRCARepository", _MemWriteRepo)
    monkeypatch.setattr(
        ckpt_mod, "SqlAlchemyRuntimeCheckpointRepository", _MemWriteRepo
    )
    monkeypatch.setattr(read_repo_mod, "SqlAlchemyRCAReadRepository", _MemReadRepo)
    monkeypatch.setattr(rs, "SqlAlchemyRCAReadRepository", _MemReadRepo)
    monkeypatch.setattr(rs, "RCAReadService", _PatchedReadService)

    executor = object.__new__(rt._SQLDeliveryExecutor)
    executor.config = dict(
        postgres_url="postgresql+asyncpg://u:p@localhost/db",
        read_postgres_url="postgresql+asyncpg://u:p@localhost/db",
        read_auth=read_auth.model_dump(mode="json"),
        neo4j_uri="bolt://localhost:7687",
        neo4j_user="neo4j",
        neo4j_password="pw",
        metrics_url="http://127.0.0.1:1",
        logs_url="http://127.0.0.1:1",
    )
    executor.plan = plan
    executor.bundle = bundle
    executor.repository = ROOT
    executor.auth = read_auth
    executor._read_verifier = (
        lambda a, c: a == read_auth and c in read_auth.allowed_capabilities
    )
    executor.engines = []
    executor.http = httpx.AsyncClient(
        transport=httpx.MockTransport(_mock_http_handler),
        follow_redirects=False,
    )
    executor.topology = topo_prov
    executor.observer = None
    executor.sf = _FakeSF()  # type: ignore[assignment]
    executor.read_sf = _FakeSF()  # type: ignore[assignment]

    progress_events: list[str] = []

    child_obs = ob.RCAObserver(_cfg())
    try:
        delivery_res = await executor.execute(
            wire_rec, pin, descriptor, progress_events.append, observer=child_obs
        )
    finally:
        executor.topology = None
        await executor.close()
    child_obs.close()

    assert delivery_res.offset_commit_eligible is True
    assert progress_events == ["CONTEXT", "COMPUTATION"]
    # Exact 10 total SQL transactions in independent source journal: 3 runtime + 5 persistence + 2 read
    assert state_store["source_journal"].count("tx_begin") == 10

    s_child = _snap(child_obs)
    assert s_child.cardinality_status == "COMPLETE"
    expected_f513_51 = {
        "runtime.delivery": 1,
        "input.validate_delivery": 1,
        "lifecycle.execute_delivery_lifecycle": 1,
        "persistence.transaction": 5,
        "persistence.claim_rca_request": 1,
        "persistence.bind_request_context": 1,
        "persistence.register_or_link_analysis": 1,
        "persistence.commit_analysis_result": 1,
        "runtime.transaction": 3,
        "context.assembly": 1,
        "context.admission": 1,
        "context.topology_read": 1,
        "provider.metrics_read": 1,
        "provider.evidence_read": 1,
        "provider.metric_attempt": 4,
        "provider.evidence_attempt": 1,
        "input.validate_handoff": 1,
        "input.revalidate_computation": 1,
        "candidate.generate": 1,
        "score.compute": 1,
        "ranking.decide": 1,
        "explanation.build": 1,
        "explanation.validate": 1,
        "result.bind": 1,
        "read.read_analysis": 1,
        "read.export_phase6_handoff_for_analysis": 1,
        "read.transaction": 2,
        "projection.project_persisted_analysis_to_read_view": 2,
        "projection.phase6": 2,
    }
    _assert_exact_counts(s_child, expected_f513_51)
    assert {op.route for op in _ops_of(s_child, "runtime.transaction")} == {
        "RUNTIME_DELIVERY_TRANSACTION",
        "RUNTIME_CHECKPOINT_TRANSACTION",
        "RUNTIME_DURABLE_VERIFY",
    }
    assert {
        op.route
        for op in _ops_of(s_child, "projection.project_persisted_analysis_to_read_view")
    } == {"RUNTIME_DURABLE_VERIFY", "READ_PROJECT_ANALYSIS"}
    assert {op.route for op in _ops_of(s_child, "projection.phase6")} == {
        "RUNTIME_DURABLE_VERIFY",
        "PHASE6_EXPORT_ANALYSIS",
    }

    # --- Part B: Bounded cross-process IPC ingestion (valid, omitted, corrupt, oversized) ---
    raw_child_snap = oc.serialize_observation_contract(s_child, config=child_obs.config)
    res_value = delivery_res.model_dump(mode="json")

    class _FakeChildProc:
        def __init__(self, lines: list[bytes]) -> None:
            self.stdin = SimpleNamespace(
                written=[],
                write=lambda b: self.stdin.written.append(b),
                drain=self._noop,
            )
            self._lines = list(lines)
            self.stdout = SimpleNamespace(readline=self._readline)

        async def _noop(self) -> None:
            return None

        async def _readline(self) -> bytes:
            return self._lines.pop(0) if self._lines else b""

    async def _run_ipc_case(
        result_msg: dict[str, Any],
    ) -> tuple[
        rt_c.RuntimeDeliveryResult,
        oc.RCAObserverSnapshot,
        tuple[oc.RCAObserverSnapshot, ...],
    ]:
        parent_obs = ob.RCAObserver(_cfg())
        worker = rt.IsolatedDeliveryWorker(ROOT, {}, plan, bundle)
        worker.observer = parent_obs
        worker.process = _FakeChildProc(  # type: ignore[assignment]
            [
                _json(dict(event="PROGRESS", sequence=1, kind="CONTEXT")) + b"\n",
                _json(dict(event="PROGRESS", sequence=2, kind="COMPUTATION")) + b"\n",
                _json(result_msg) + b"\n",
            ]
        )
        got = await worker.execute(wire_rec, pin, descriptor)
        parent_obs.close()
        return got, _snap(parent_obs), parent_obs.child_snapshots()

    # 1. Valid child snapshot arrives over IPC -> retained separately, parent COMPLETE
    got_ok, p_ok, children_ok = await _run_ipc_case(
        dict(
            event="RESULT",
            value=res_value,
            observation_snapshot_b64=_b64(raw_child_snap),
        )
    )
    assert got_ok == delivery_res
    assert p_ok.cardinality_status == "COMPLETE"
    assert len(children_ok) == 1
    assert children_ok[0].admitted_counts == s_child.admitted_counts

    # 2. Omitted observation IPC -> native result UNCHANGED, parent INCOMPLETE + IPC_UNAVAILABLE
    got_omit, p_omit, children_omit = await _run_ipc_case(
        dict(event="RESULT", value=res_value)
    )
    assert got_omit == delivery_res
    assert p_omit.cardinality_status == "INCOMPLETE"
    assert "IPC_UNAVAILABLE" in p_omit.loss_reason
    assert children_omit == ()
    assert sum(p_omit.admitted_counts.values()) == 0  # zero fabricated spans

    # 3. Corrupted / truncated observation IPC -> native result UNCHANGED, parent INCOMPLETE + IPC_CORRUPT
    got_bad, p_bad, children_bad = await _run_ipc_case(
        dict(
            event="RESULT",
            value=res_value,
            observation_snapshot_b64=_b64(raw_child_snap[:32]),
        )
    )
    assert got_bad == delivery_res
    assert p_bad.cardinality_status == "INCOMPLETE"
    assert "IPC_CORRUPT" in p_bad.loss_reason
    assert children_bad == ()


# ---------------------------------------------------------------------------
# 11. Lease-loss, concurrency, recoverable failure & reanalysis lifecycle
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_lease_loss_concurrency_recoverable_failure_and_reanalysis() -> None:
    fx = _make_persistence_fixture()

    # A) Lease loss (RCAClaimLostError) -> PERSISTENCE_CONFLICT + rollback
    claim_lost = pc.RCAClaimLostError("lease expired")
    sf_lost = _JournalSessionFactory()
    repo_lost = _FakePersistenceRepo(journal=[], commit_error=claim_lost)
    obs_lost = ob.RCAObserver(_cfg())
    service_lost = svc.RCAPersistenceService(
        sf_lost,  # type: ignore[arg-type]
        repository_factory=lambda _s, _t: repo_lost,  # type: ignore[arg-type,return-value]
        observer=obs_lost,
    )
    cmd_commit = pc.CommitAnalysisResultCommand(
        tenant_id=TENANT_A,
        incident_id=INC_1,
        request_id=fx["rid"],
        claim_token=TOKEN,
        analysis=fx["analysis"],
        attempt=None,
    )
    with pytest.raises(pc.RCAClaimLostError) as e_lost:
        await service_lost.commit_analysis_result(
            command=cmd_commit, caller_scope=fx["scope"]
        )
    obs_lost.close()
    assert e_lost.value is claim_lost
    assert sf_lost.rollback_count == 1
    s_lost = _snap(obs_lost)
    assert (
        _fail_of(
            s_lost,
            _ops_of(s_lost, "persistence.commit_analysis_result")[0].operation_id,
        ).failure_code
        == "PERSISTENCE_CONFLICT"
    )

    # B) Concurrency: ALREADY_CLAIMED stops lifecycle with 0 context/compute
    req_admitted = fx["req_linked"].model_copy(
        update={
            "request_state": pc.RequestState.ADMITTED,
            "bound_context_fingerprint": None,
            "context_bound_at": None,
            "analysis_id": None,
            "analysis_linked_at": None,
            "attempt_count": 0,
            "lease": None,
        }
    )
    repo_conc = _FakePersistenceRepo(
        journal=[],
        admit_result=pc.RequestAdmissionResult(
            disposition=pc.AdmissionDisposition.EXISTING_UNFINISHED,
            request=req_admitted,
        ),
        claim_result=pc.ClaimRequestResult(
            disposition=pc.ClaimDisposition.ALREADY_CLAIMED,
            request=fx["req_linked"],
            lease=None,
        ),
    )
    obs_conc = ob.RCAObserver(_cfg())
    service_conc = svc.RCAPersistenceService(
        _JournalSessionFactory(),  # type: ignore[arg-type]
        repository_factory=lambda _s, _t: repo_conc,  # type: ignore[arg-type,return-value]
        observer=obs_conc,
    )
    res_conc = await service_conc.execute_delivery_lifecycle(
        command=svc.build_delivery_admission_command(
            publication_event_id=REQUEST_EVENT, rca_input=fx["rca_input"]
        ),
        caller_scope=fx["scope"],
        analysis_computer=lambda _i: (_ for _ in ()).throw(
            AssertionError("no compute")
        ),
        context_provider=lambda _i: (_ for _ in ()).throw(AssertionError("no context")),
    )
    obs_conc.close()
    assert res_conc.outcome is svc.LifecycleOutcome.ALREADY_CLAIMED
    s_conc = _snap(obs_conc)
    _assert_exact_counts(
        s_conc,
        {
            "lifecycle.execute_delivery_lifecycle": 1,
            "persistence.claim_rca_request": 1,
            "persistence.transaction": 2,
        },
    )
    assert (
        _ops_of(s_conc, "persistence.claim_rca_request")[0].business_reason.value
        == "ALREADY_CLAIMED"
    )

    # C) Recoverable failure records attempt & releases lease
    rec_attempt_rec = pc.PersistedRunAttemptRecord(
        tenant_id=TENANT_A,
        attempt_id=ATTEMPT_ID,
        request_id=fx["rid"],
        attempt_number=1,
        claim_token=TOKEN,
        worker_id="worker-1",
        analysis_id=None,
        identity_unavailable_reason="CONTEXT_NOT_BOUND",
        outcome=pc.AttemptOutcome.RECOVERABLE_FAILURE,
        failure_stage="CONTEXT",
        failure_code=FailureCode.CONTEXT_FAILURE,
        attempt=RCARunAttempt(
            attempt_id=ATTEMPT_ID,
            request_id=fx["rid"],
            analysis_id=None,
            identity_unavailable_reason="CONTEXT_NOT_BOUND",
            started_at=T0,
            finished_at=T0 + timedelta(seconds=2),
            duration_seconds=2.0,
            failures=(
                RCAFailure(
                    stage="CONTEXT",
                    code=FailureCode.CONTEXT_FAILURE,
                    recoverable=True,
                ),
            ),
        ),
        recorded_at=T0 + timedelta(seconds=2),
    )
    req_claimed = req_admitted.model_copy(
        update={
            "request_state": pc.RequestState.ADMITTED,
            "attempt_count": 1,
            "lease": fx["lease"],
        }
    )
    req_released = req_claimed.model_copy(
        update={
            "request_state": pc.RequestState.ADMITTED,
            "lease": None,
            "last_error_code": FailureCode.CONTEXT_FAILURE,
        }
    )
    repo_rec = _FakePersistenceRepo(
        journal=[],
        admit_result=pc.RequestAdmissionResult(
            disposition=pc.AdmissionDisposition.ADMITTED, request=req_admitted
        ),
        claim_result=pc.ClaimRequestResult(
            disposition=pc.ClaimDisposition.CLAIMED,
            request=req_claimed,
            lease=fx["lease"],
        ),
        failure_result=svc.RecordAttemptFailureResult(
            request=req_released, attempt=rec_attempt_rec
        ),
    )
    obs_rec = ob.RCAObserver(_cfg())
    service_rec = svc.RCAPersistenceService(
        _JournalSessionFactory(),  # type: ignore[arg-type]
        repository_factory=lambda _s, _t: repo_rec,  # type: ignore[arg-type,return-value]
        observer=obs_rec,
    )

    async def _recoverable_ctx(_i: Any) -> Any:
        raise svc.RCALifecycleExecutionError(
            "temp provider outage",
            stage="CONTEXT",
            code=FailureCode.CONTEXT_FAILURE,
            recoverable=True,
        )

    res_rec = await service_rec.execute_delivery_lifecycle(
        command=svc.build_delivery_admission_command(
            publication_event_id=REQUEST_EVENT, rca_input=fx["rca_input"]
        ),
        caller_scope=fx["scope"],
        analysis_computer=lambda _i: (_ for _ in ()).throw(
            AssertionError("no compute")
        ),
        context_provider=_recoverable_ctx,
    )
    obs_rec.close()
    assert res_rec.outcome is svc.LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED
    s_rec = _snap(obs_rec)
    _assert_exact_counts(
        s_rec,
        {
            "lifecycle.execute_delivery_lifecycle": 1,
            "persistence.claim_rca_request": 1,
            "persistence.record_recoverable_attempt_failure": 1,
            "persistence.transaction": 3,
        },
    )
    rec_op = _ops_of(s_rec, "persistence.record_recoverable_attempt_failure")[0]
    assert rec_op.provenance.native_attempt_id.value is not None
    assert UUID(rec_op.provenance.native_attempt_id.value)
    assert rec_op.reported_failure_count.value == 1

    # D) Reanalysis pre-SQL authorization denial -> 0 transactions, READ_DENIED
    re_auth = pc.ReanalysisAuthorization(
        authorized_actor_id="operator-1",
        authorization_ref="ticket-1",
        trusted_tenant_id=TENANT_A,
        trusted_environment=ENV_PROD,
        authorized=True,
    )
    re_cmd = svc.build_reanalysis_admission_command(
        request_token=UUID("88888888-8888-4888-8888-888888888888"),
        context_mode=pc.ContextMode.REUSE_BOUND,
        reused_context_fingerprint=fx["ctx_fp"],
        authorization=re_auth,
        rca_input=fx["rca_input"],
    )
    sf_denied = _JournalSessionFactory(allow_open=False)
    obs_denied = ob.RCAObserver(_cfg())
    service_denied = svc.RCAPersistenceService(sf_denied, observer=obs_denied)  # type: ignore[arg-type]
    with pytest.raises(pc.RCAReanalysisUnauthorizedError):
        await service_denied.execute_reanalysis_lifecycle(
            command=re_cmd,
            caller_scope=fx["scope"],
            authorization_verifier=lambda _a: False,
            analysis_computer=lambda _i: (_ for _ in ()).throw(AssertionError("no")),
        )
    obs_denied.close()
    assert sf_denied.open_count == 0
    s_den = _snap(obs_denied)
    _assert_exact_counts(s_den, {"lifecycle.execute_reanalysis_lifecycle": 1})
    den_op = _ops_of(s_den, "lifecycle.execute_reanalysis_lifecycle")[0]
    assert den_op.status == "FAILURE"
    assert _fail_of(s_den, den_op.operation_id).failure_code == "READ_DENIED"


# ---------------------------------------------------------------------------
# 12. Current read, exact-revision read & keyset evidence pagination
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_read_current_exact_revision_and_evidence_pagination() -> None:
    bundle = _make_read_bundle()
    aid_ev = bundle["aid"]
    auth = _make_auth()
    verifier = lambda a, c: a == auth and c in a.allowed_capabilities  # noqa: E731

    curr_snap = read_repo.CurrentIncidentReadSnapshot(
        incident_found=True,
        authoritative_incident_revision=1,
        registration=bundle["registration"],
        result_record=bundle["result_record"],
        target=bundle["target"],
        supersession=None,
        is_latest_for_revision=True,
    )
    rev_snap = read_repo.ExactRevisionReadSnapshot(
        incident_found=True,
        revision_found=True,
        authoritative_incident_revision=1,
        registration=bundle["registration"],
        result_record=bundle["result_record"],
        target=bundle["target"],
        supersession=None,
        is_latest_for_revision=True,
    )
    ev_snap = read_repo.EvidenceSourceReadSnapshot(
        analysis_found=True,
        registration=bundle["registration"],
        result_record=bundle["result_record"],
    )

    sf = _JournalSessionFactory()
    repo = _FakeReadRepo(
        journal=[],
        current_snap=curr_snap,
        revision_snap=rev_snap,
        evidence_snap=ev_snap,
    )
    obs = ob.RCAObserver(_cfg())
    service = rs.RCAReadService(
        sf,  # type: ignore[arg-type]
        repository_factory=lambda _s, _t, _e: repo,  # type: ignore[arg-type,return-value]
        observer=obs,
    )
    v_curr = await service.read_current_incident_rca(
        query=read_c.CurrentIncidentRCAQuery(incident_id=INC_1),
        auth_context=auth,
        authorization_verifier=verifier,
    )
    v_rev = await service.read_incident_revision_rca(
        query=read_c.ExactRevisionRCAQuery(incident_id=INC_1, incident_revision=1),
        auth_context=auth,
        authorization_verifier=verifier,
    )
    p1 = await service.read_analysis_evidence_page(
        query=read_c.AnalysisEvidencePageQuery(analysis_id=aid_ev, page_size=2),
        auth_context=auth,
        authorization_verifier=verifier,
    )
    assert p1.has_more and p1.next_cursor is not None and len(p1.items) == 2
    p2 = await service.read_analysis_evidence_page(
        query=read_c.AnalysisEvidencePageQuery(
            analysis_id=aid_ev, page_size=2, cursor=p1.next_cursor
        ),
        auth_context=auth,
        authorization_verifier=verifier,
    )
    assert not p2.has_more and len(p2.items) == 2
    p6_curr = await service.export_current_phase6_handoff(
        query=read_c.Phase6HandoffExportQuery(incident_id=INC_1),
        auth_context=auth,
        authorization_verifier=verifier,
    )
    assert p6_curr.handoff_id is not None
    obs.close()

    assert v_curr.resolution_state is read_c.ReadResolutionState.AVAILABLE
    assert v_rev.resolution_state is read_c.ReadResolutionState.AVAILABLE
    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(
        s,
        {
            "read.read_current_incident_rca": 1,
            "read.read_incident_revision_rca": 1,
            "read.read_analysis_evidence_page": 2,
            "read.export_current_phase6_handoff": 1,
            "read.transaction": 5,
            "projection.project_persisted_analysis_to_read_view": 2,
            "projection.project_evidence_page": 2,
            "projection.phase6": 1,
        },
    )
    assert _ops_of(s, "projection.phase6")[0].route == "PHASE6_EXPORT_CURRENT"


# ---------------------------------------------------------------------------
# 13. KafkaBroker & ControlledRCARuntime offset commit attempts + sink isolation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_kafka_broker_and_controlled_runtime_offset_commit_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A) Direct KafkaBroker.commit: attempt 1 success + pre-send assignment loss
    broker = rt.KafkaBroker("unreachable:9092")
    tp = rt.TopicPartition("aegis.incidents", 0)
    broker.tp = tp
    commits: list[dict[Any, int]] = []
    assigned = {tp}

    class _MockConsumer:
        def assignment(self) -> set[Any]:
            return set(assigned)

        async def commit(self, offsets: dict[Any, int]) -> None:
            commits.append(offsets)

    broker.consumer = _MockConsumer()  # type: ignore[assignment]
    obs_b = ob.RCAObserver(_cfg())
    await broker.commit(101, attempt_number=1, observer=obs_b)
    assigned.clear()
    with pytest.raises(rt_c.RuntimeContractError) as e_loss:
        await broker.commit(102, attempt_number=2, observer=obs_b)
    obs_b.close()

    assert commits == [{tp: 101}]
    assert e_loss.value.reason is rt_c.RuntimeReason.INVOCATION_OWNERSHIP_DENIED
    s_b = _snap(obs_b)
    assert s_b.cardinality_status == "COMPLETE"
    _assert_exact_counts(s_b, {"runtime.offset_commit_attempt": 2})
    ops_b = sorted(
        _ops_of(s_b, "runtime.offset_commit_attempt"),
        key=lambda o: o.attempt_number.value or 0,
    )
    assert ops_b[0].attempt_number.value == 1
    assert ops_b[0].network_send_started.value is True
    assert ops_b[0].status == "SUCCESS"
    assert ops_b[1].attempt_number.value == 2
    assert ops_b[1].network_send_started.value is False
    assert ops_b[1].status == "FAILURE"
    assert _fail_of(s_b, ops_b[1].operation_id).failure_code == "PERSISTENCE_CONFLICT"

    # B) ControlledRCARuntime.run with 1 commit retry (attempt 1 fails, attempt 2 succeeds)
    # and failing observer sink: settlement and confirmed_next_offset unchanged.
    deliv = await _build_real_delivery_bundle(
        limits=rt_c.RuntimeLimits(
            max_offset_commit_attempts=2, offset_commit_retry_delay_ms=100
        )
    )
    wire_rec = deliv["wire_rec"]
    raw_key = wire_rec.key
    raw_value = wire_rec.value
    headers_t = wire_rec.headers
    bundle = deliv["bundle"]
    pin = deliv["pin"]
    source = deliv["source"]
    plan = deliv["plan"]
    auth = deliv["read_auth"]
    authority = rt_c.TrustedRuntimeAuthority(
        operator_id="operator-1",
        tenant_id=source.tenant_id,
        environment=source.environment,
        host_id="host-1",
        cluster_id="cluster-1",
        consumer_group="group-1",
        expected_plan_sha256=hashlib.sha256(
            rt_c.serialize_runtime_contract(plan)
        ).hexdigest(),
        expected_executor_bundle_sha256=hashlib.sha256(
            rt_c.serialize_runtime_contract(bundle)
        ).hexdigest(),
    )
    expected_req_id = derive_request_id(
        DeliveryRequestIdentity(
            tenant_id=source.tenant_id,
            environment=source.environment,
            publication_event_id=pin.publication_event_id,
        )
    )

    commit_failures = [1]

    class _StubBroker:
        def __init__(self, _bs: str) -> None:
            self._polled = False

        async def start(self, _plan: Any) -> int:
            return 0

        async def poll(self, _timeout_ms: int) -> Any:
            if not self._polled:
                self._polled = True
                return SimpleNamespace(
                    topic="aegis.incidents",
                    partition=0,
                    offset=0,
                    key=raw_key,
                    value=raw_value,
                    headers=headers_t,
                )
            return None

        async def commit(self, _target: int) -> None:
            if commit_failures[0] > 0:
                commit_failures[0] -= 1
                raise RuntimeError("transient broker error")

        async def close(self) -> None:
            return None

    class _StubWorker:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            self.progress: dict[str, int] = {}
            self._sequence = 0

        async def start(self) -> None:
            return None

        async def check_readiness(self) -> dict[str, Any]:
            return {"status": "PASS"}

        async def execute(
            self, _rec: Any, _pin: Any, _desc: Any
        ) -> rt_c.RuntimeDeliveryResult:
            return rt_c.RuntimeDeliveryResult(
                coordinate=wire_rec.coordinate,
                outcome=rt_c.DeliveryOutcome.COMMITTED_RESULT,
                request_id=expected_req_id,
                analysis_id=UUID("38bdc1eb-bbaf-5c07-8888-46aa4b6c8798"),
                generation=1,
                result_fingerprint="a" * 64,
                terminal_analysis_status=AnalysisStatus.COMPLETE,
                offset_commit_eligible=True,
                context_queries=0,
                computation_invocations=0,
            )

        async def close(self) -> None:
            return None

    monkeypatch.setattr(rt, "KafkaBroker", _StubBroker)
    monkeypatch.setattr(rt, "IsolatedDeliveryWorker", _StubWorker)

    obs_rt = ob.RCAObserver(
        _cfg(),
        sync_sink=lambda _b: (_ for _ in ()).throw(RuntimeError("sink failed")),
    )
    runtime = rt.ControlledRCARuntime(
        repository=ROOT,
        lock_directory=tmp_path / "locks",
        bootstrap_servers="unreachable:9092",
        worker_config=dict(read_auth=auth.model_dump(mode="json")),
        observer=obs_rt,
    )
    run = await runtime.run(
        plan,
        authority=authority,
        authorization_verifier=lambda a: a == authority,
        bundle=bundle,
        descriptors={0: {}},
        read_authorization_verifier=lambda a, c: a == auth
        and c in a.allowed_capabilities,
        actual_host_id="host-1",
    )
    obs_rt.close(remaining_seconds=0.5)

    assert run.result.status == "COMPLETE", (run.result, run.observations)
    assert run.result.confirmed_next_offset == 1
    assert run.result.cleanup_complete is True
    s_rt = _snap(obs_rt)
    assert s_rt.cardinality_status == "COMPLETE"
    assert "SINK_FAILED" in s_rt.loss_reason
    # Exact 2 commit attempts and the one now-authorized native runtime close.
    _assert_exact_counts(s_rt, {"runtime.offset_commit_attempt": 2, "runtime.close": 1})
    c_ops = sorted(
        _ops_of(s_rt, "runtime.offset_commit_attempt"),
        key=lambda o: o.attempt_number.value or 0,
    )
    assert [(o.attempt_number.value, o.status) for o in c_ops] == [
        (1, "FAILURE"),
        (2, "SUCCESS"),
    ]
