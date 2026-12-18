"""Task 5.13-I2 tests — Computation and explanation hooks.

Covers all 9 I2 frozen fixture oracles (F513-01..F513-08, F513-52), zero/equivalent/
multiple candidates, contradiction, missing context, ambiguous/insufficient abstention,
failures at every computation boundary (input revalidation, candidate, scoring, ranking,
confidence signal, explanation build, explanation validate, result bind), RCAAnalysisComputer
non-duplication, bounded loss accounting, hostile exception isolation, and exact no-op/sink
output & fingerprint equivalence.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import time
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_DNS, UUID, uuid5

import pytest

from app.rca import context as rca_context
from app.rca import engine
from app.rca import observability as ob
from app.rca import observability_contracts as oc
from app.rca import persistence_contracts as pc
from app.rca import runtime_contracts as rc
from app.rca.context import RCAContextAssemblyResult, serialize_context_assembly_result
from app.rca.errors import RCAContractError, RCALimitError
from app.rca.models import AnalysisStatus, RCAAnalysisIdentity
from app.rca.serialization import serialize_rca_contract
from app.rca.service import AnalysisComputationInput

BACKEND = Path(__file__).resolve().parents[1]
REFERENCE_PATH = BACKEND / "tests/fixtures/rca_explanation_oracles.json"
RUNTIME_PATH = BACKEND / "tests/fixtures/rca_runtime_oracles.json"
T0 = datetime(2026, 12, 10, 0, 0, tzinfo=timezone.utc)
REQUEST_EVENT = UUID("55555555-5555-4555-8555-555555555555")
TOKEN = UUID("66666666-6666-4666-8666-666666666666")

ALL_SEVEN_I2_OPS = (
    "input.revalidate_computation",
    "candidate.generate",
    "score.compute",
    "ranking.decide",
    "explanation.build",
    "explanation.validate",
    "result.bind",
)


def _json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _uuid_for(namespace: str, projection: dict[str, Any]) -> UUID:
    return uuid5(uuid5(NAMESPACE_DNS, namespace), _sha(_json(projection)))


def _cfg(**values: Any) -> oc.RCAObserverConfig:
    return oc.default_observer_config().model_copy(update={"enabled": True, **values})


def _snap(collector: ob.RCAObserver) -> oc.RCAObserverSnapshot:
    exported = collector.snapshot()
    assert exported.value is not None, exported.reason
    return exported.value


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


@pytest.fixture(scope="module")
def references() -> dict[str, dict[str, Any]]:
    return {
        r["id"]: r
        for r in json.loads(REFERENCE_PATH.read_bytes())["retained_runtime_references"]
    }


def _build_case(
    reference: dict[str, Any],
    *,
    generation: int = 7,
    assembly_override: RCAContextAssemblyResult | None = None,
) -> tuple[
    AnalysisComputationInput,
    rc.RuntimeCheckpointRecord,
    rc.RuntimeCheckpointPins,
]:
    assembly = (
        assembly_override
        if assembly_override is not None
        else RCAContextAssemblyResult.model_validate_json(
            _json(reference["given"]["assembly"])
        )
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
    request_identity = dict(
        command_kind="DELIVERY",
        tenant_id=str(source.tenant_id),
        environment=source.environment,
        publication_event_id=str(REQUEST_EVENT),
    )
    rid = _uuid_for("aegisops.rca.request/v1", request_identity)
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
            claimed_by="fixture-worker",
            claimed_at=T0,
            claim_expires_at=T0 + timedelta(seconds=35),
        ),
        last_error_code=None,
        updated_at=T0 + timedelta(seconds=3),
    )
    registration = pc.PersistedAnalysisRecord(
        analysis_id=aid,
        identity=identity,
        generation=generation,
        rca_input=rca_input,
        registered_at=T0 + timedelta(seconds=2),
    )
    ctx = pc.PersistedContextSnapshotRecord(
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
    wire_rec = rc.RuntimeWireRecord(
        coordinate=rc.RuntimeCoordinate(partition=0, offset=100),
        key=b"fixture-key",
        value=b'{"fixture":"retained-computation"}',
        headers=headers,
    )
    wire = rc.compute_runtime_wire_identity(wire_rec)
    asm_bytes = serialize_context_assembly_result(assembly)
    asm_fp = _sha(asm_bytes)
    payload = rc.RuntimeCheckpointPayload(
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
    ckpt_bytes = rc.serialize_runtime_contract(payload)
    checkpoint = rc.RuntimeCheckpointRecord(
        tenant_id=source.tenant_id,
        request_id=rid,
        incident_id=source.incident_id,
        incident_revision=source.incident_revision,
        context_fingerprint=assembly.context.context_fingerprint,
        assembly_fingerprint=asm_fp,
        source_bundle_sha256=execution.executed_source_bundle_sha256,
        checkpoint_bytes=ckpt_bytes,
        created_at=T0 + timedelta(seconds=1),
    )
    pins = rc.RuntimeCheckpointPins(
        request_id=rid,
        source=source,
        context_fingerprint=assembly.context.context_fingerprint,
        assembly_fingerprint=asm_fp,
        execution=execution,
        wire=wire,
    )
    return AnalysisComputationInput(request, registration, ctx), checkpoint, pins


def _compute(
    case: tuple[
        AnalysisComputationInput,
        rc.RuntimeCheckpointRecord,
        rc.RuntimeCheckpointPins,
    ],
    *,
    observer: ob.RCAObserver | None = None,
    parent_operation_id: str | None = None,
    observation_provenance: oc.RCAObservationProvenance | None = None,
) -> Any:
    item, checkpoint, pins = case
    return engine.compute_analysis(
        item,
        checkpoint=checkpoint,
        expected=pins,
        executed_source_bundle_sha256=pins.execution.executed_source_bundle_sha256,
        observer=observer,
        parent_operation_id=parent_operation_id,
        observation_provenance=observation_provenance,
    )


@contextlib.contextmanager
def _stage_journal(
    extra_patch: tuple[str, Any] | None = None,
) -> Iterator[dict[str, int]]:
    journal = {op: 0 for op in ALL_SEVEN_I2_OPS}
    orig_own = engine._own_computation_input
    orig_gen = engine.generate_candidates_from_assembly
    orig_score = engine.score_candidates_from_assembly
    orig_rank = engine.rank_hypotheses
    orig_build = engine.build_hypothesis_explanations
    orig_val = engine.validate_hypothesis_explanations
    orig_fp = engine.compute_result_fingerprint

    def _own(value: Any) -> Any:
        journal["input.revalidate_computation"] += 1
        return orig_own(value)

    def _gen(*args: Any, **kwargs: Any) -> Any:
        journal["candidate.generate"] += 1
        return orig_gen(*args, **kwargs)

    def _score(*args: Any, **kwargs: Any) -> Any:
        journal["score.compute"] += 1
        return orig_score(*args, **kwargs)

    def _rank(*args: Any, **kwargs: Any) -> Any:
        journal["ranking.decide"] += 1
        return orig_rank(*args, **kwargs)

    def _build(*args: Any, **kwargs: Any) -> Any:
        journal["explanation.build"] += 1
        return orig_build(*args, **kwargs)

    def _val(*args: Any, **kwargs: Any) -> Any:
        journal["explanation.validate"] += 1
        return orig_val(*args, **kwargs)

    def _fp(*args: Any, **kwargs: Any) -> Any:
        journal["result.bind"] += 1
        return orig_fp(*args, **kwargs)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(engine, "_own_computation_input", _own)
        mp.setattr(engine, "generate_candidates_from_assembly", _gen)
        mp.setattr(engine, "score_candidates_from_assembly", _score)
        mp.setattr(engine, "rank_hypotheses", _rank)
        mp.setattr(engine, "build_hypothesis_explanations", _build)
        mp.setattr(engine, "validate_hypothesis_explanations", _val)
        mp.setattr(engine, "compute_result_fingerprint", _fp)
        if extra_patch is not None:
            mp.setattr(engine, extra_patch[0], extra_patch[1])
        yield journal


def _assert_exact_counts(
    snapshot: oc.RCAObserverSnapshot, expected: dict[str, int]
) -> None:
    for op_name in oc._OPERATION_RULES:
        want = expected.get(op_name, 0)
        assert (
            snapshot.admitted_counts[op_name] == want
        ), f"{op_name}: expected {want}, got {snapshot.admitted_counts[op_name]}"


def _op_one(snapshot: oc.RCAObserverSnapshot, name: str) -> oc.RCAOperationRecord:
    rows = [o for o in snapshot.operations if o.operation == name]
    assert len(rows) == 1, (name, len(rows))
    return rows[0]


def _fail_one(snapshot: oc.RCAObserverSnapshot, op_id: str) -> oc.RCAFailureRecord:
    rows = [f for f in snapshot.failures if f.operation_id == op_id]
    assert len(rows) == 1
    return rows[0]


# ---------------------------------------------------------------------------
# 1. F513-01 — Retained checkpoint compute success + sink/no-op equivalence
# ---------------------------------------------------------------------------


def test_f513_01_retained_checkpoint_compute_success_and_sink_equivalence(
    references: dict[str, dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = _build_case(references["R01"])
    item, _ckpt, _pins = case

    # Forbid any provider/context reassembly during retained-checkpoint computation
    monkeypatch.setattr(
        rca_context,
        "assemble_rca_context",
        lambda **_kw: (_ for _ in ()).throw(
            AssertionError("No provider calls allowed")
        ),
    )

    with _stage_journal() as journal_base:
        base_out = _compute(case, observer=None)
    assert journal_base == dict.fromkeys(ALL_SEVEN_I2_OPS, 1)

    with _stage_journal() as journal_dis:
        disabled_obs = ob.RCAObserver()
        dis_out = _compute(case, observer=disabled_obs)
    assert journal_dis == dict.fromkeys(ALL_SEVEN_I2_OPS, 1)
    assert _snap(disabled_obs).cardinality_status == "DISABLED"
    disabled_obs.close()

    with _stage_journal() as journal_en:
        enabled_obs = ob.RCAObserver(_cfg())
        en_out = _compute(case, observer=enabled_obs)
        enabled_obs.close()
    assert journal_en == dict.fromkeys(ALL_SEVEN_I2_OPS, 1)

    def _bad_sync(_b: bytes) -> None:
        raise RuntimeError("sync sink exploded")

    async def _bad_async(_b: bytes) -> None:
        raise RuntimeError("async sink exploded")

    with _stage_journal() as journal_fail:
        failing_obs = ob.RCAObserver(_cfg(), sync_sink=_bad_sync, async_sink=_bad_async)
        fail_out = _compute(case, observer=failing_obs)
        failing_obs.close(remaining_seconds=0.5)
    assert journal_fail == dict.fromkeys(ALL_SEVEN_I2_OPS, 1)

    # Exact outputs & approved fingerprints identical under absent, disabled, healthy, and failing sinks
    base_bytes = serialize_rca_contract(base_out.analysis)
    for other in (dis_out, en_out, fail_out):
        assert serialize_rca_contract(other.analysis) == base_bytes
        assert other.analysis.result_fingerprint == base_out.analysis.result_fingerprint
        assert other.explanation_bundle.result == base_out.explanation_bundle.result
        assert (
            other.explanation_bundle.expected_pins
            == base_out.explanation_bundle.expected_pins
        )

    expected_counts = dict.fromkeys(ALL_SEVEN_I2_OPS, 1)
    s_en = _snap(enabled_obs)
    assert s_en.cardinality_status == "COMPLETE"
    assert s_en.failures == ()
    _assert_exact_counts(s_en, expected_counts)

    s_fail = _snap(failing_obs)
    assert s_fail.cardinality_status == "COMPLETE"
    assert "SINK_FAILED" in s_fail.loss_reason
    _assert_exact_counts(s_fail, expected_counts)

    # Verify authoritative provenance & metadata across all 7 operations
    expected_input_fp = _sha(
        serialize_rca_contract(item.analysis_registration.rca_input)
    )
    for op_name in ALL_SEVEN_I2_OPS:
        op = _op_one(s_en, op_name)
        assert op.route == "ENGINE_COMPUTE"
        assert op.status == "SUCCESS"
        assert op.provenance.tenant_id.value == str(item.request.tenant_id)
        assert op.provenance.environment.value == item.request.environment
        assert op.provenance.incident_id.value == str(item.request.incident_id)
        assert op.provenance.request_id.value == str(item.request.request_id)
        assert op.provenance.analysis_id.value == str(
            item.analysis_registration.analysis_id
        )
        assert op.provenance.input_fingerprint.value == expected_input_fp
        assert (
            op.provenance.context_fingerprint.value
            == item.bound_context.context_fingerprint
        )
        assert op.provenance.native_attempt_id.reason == "not_started"

    rk_op = _op_one(s_en, "ranking.decide")
    assert rk_op.business_reason.value == "COMPLETE"
    assert rk_op.reported_failure_count.value == 0
    bind_op = _op_one(s_en, "result.bind")
    assert bind_op.business_reason.value == "COMPLETE"


# ---------------------------------------------------------------------------
# 2-7. F513-02..F513-07 — Stage failure oracles with passthrough RCAEngineError
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fixture_id,target_attr,reason,expected_failure_code,expected_ops,confidence_signal",
    [
        (
            "F513-02",
            "generate_candidates_from_assembly",
            engine.EngineReason.CANDIDATE_FAILURE,
            "CANDIDATE_FAILURE",
            ["input.revalidate_computation", "candidate.generate"],
            False,
        ),
        (
            "F513-03",
            "score_candidates_from_assembly",
            engine.EngineReason.SCORING_FAILURE,
            "SCORING_FAILURE",
            ["input.revalidate_computation", "candidate.generate", "score.compute"],
            False,
        ),
        (
            "F513-04",
            "rank_hypotheses",
            engine.EngineReason.RANKING_FAILURE,
            "RANKING_FAILURE",
            [
                "input.revalidate_computation",
                "candidate.generate",
                "score.compute",
                "ranking.decide",
            ],
            False,
        ),
        (
            "F513-05",
            "rank_hypotheses",
            engine.EngineReason.RANKING_FAILURE,
            "CONFIDENCE_FAILURE",
            [
                "input.revalidate_computation",
                "candidate.generate",
                "score.compute",
                "ranking.decide",
            ],
            True,
        ),
        (
            "F513-06",
            "build_hypothesis_explanations",
            engine.EngineReason.EXPLANATION_FAILURE,
            "EXPLANATION_FAILURE",
            [
                "input.revalidate_computation",
                "candidate.generate",
                "score.compute",
                "ranking.decide",
                "explanation.build",
            ],
            False,
        ),
        (
            "F513-07",
            "validate_hypothesis_explanations",
            engine.EngineReason.EXPLANATION_FAILURE,
            "EXPLANATION_FAILURE",
            [
                "input.revalidate_computation",
                "candidate.generate",
                "score.compute",
                "ranking.decide",
                "explanation.build",
                "explanation.validate",
            ],
            False,
        ),
    ],
)
def test_f513_02_through_07_stage_failures_passthrough_and_suppress_later_spans(
    references: dict[str, dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    fixture_id: str,
    target_attr: str,
    reason: engine.EngineReason,
    expected_failure_code: str,
    expected_ops: list[str],
    confidence_signal: bool,
) -> None:
    case = _build_case(references["R01"])
    cause = ValueError(f"root cause {fixture_id}")
    injected = engine.RCAEngineError(reason)
    injected.__cause__ = cause
    if confidence_signal:
        setattr(injected, "observation_failure_code", "CONFIDENCE_FAILURE")

    def _run_with(
        observer: ob.RCAObserver | None,
    ) -> tuple[BaseException, dict[str, int]]:
        failing_op = expected_ops[-1]
        captured_journal: dict[str, int] = {}

        def _failing(*args: Any, **kwargs: Any) -> Any:
            captured_journal[failing_op] += 1
            raise injected

        with _stage_journal(extra_patch=(target_attr, _failing)) as journal:
            captured_journal = journal
            with pytest.raises(engine.RCAEngineError) as exc_info:
                _compute(case, observer=observer)
        return exc_info.value, captured_journal

    base_exc, base_journal = _run_with(None)
    assert base_exc is injected and base_exc.__cause__ is cause

    obs = ob.RCAObserver(
        _cfg(),
        sync_sink=lambda _b: (_ for _ in ()).throw(RuntimeError("sink boom")),
    )
    obs_exc, obs_journal = _run_with(obs)
    obs.close(remaining_seconds=0.5)

    assert obs_exc is injected and obs_exc.__cause__ is cause
    assert obs_journal == base_journal
    expected_map = {op: 1 for op in expected_ops}
    for op in ALL_SEVEN_I2_OPS:
        assert obs_journal[op] == expected_map.get(op, 0), (fixture_id, op)

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(s, expected_map)
    assert len(s.failures) == 1
    failing_op_name = expected_ops[-1]
    for op_name in expected_ops[:-1]:
        assert _op_one(s, op_name).status == "SUCCESS"
    failed_op = _op_one(s, failing_op_name)
    assert failed_op.status == "FAILURE"
    fail = _fail_one(s, failed_op.operation_id)
    assert fail.failure_code == expected_failure_code
    assert fail.failure_type == "RCAEngineError"
    assert fail.recoverability.value is injected.recoverable
    assert fail.message == "RCA operation failed"


# ---------------------------------------------------------------------------
# 8. F513-08 — Abstention, zero/equiv/multi candidates, contradiction, missing context
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ref_id,expected_status,expected_ranking_reason,expected_cand_reason",
    [
        ("R04", AnalysisStatus.COMPLETE, "COMPLETE", None),  # contradiction + complete
        (
            "R05",
            AnalysisStatus.INSUFFICIENT_CONTEXT,
            "INSUFFICIENT_CONTEXT:NO_DIRECT_SUPPORT",
            None,
        ),
        (
            "R06",
            AnalysisStatus.AMBIGUOUS,
            "AMBIGUOUS:TIE_OR_MARGIN",
            None,
        ),  # equivalent 2 candidates
        (
            "R07",
            AnalysisStatus.INSUFFICIENT_CONTEXT,
            "INSUFFICIENT_CONTEXT:MISSING_CONTEXT",
            None,
        ),  # 3 candidates + missing context
        (
            "R08",
            AnalysisStatus.INSUFFICIENT_CONTEXT,
            "INSUFFICIENT_CONTEXT:MISSING_CONTEXT",
            None,
        ),  # missing context
        (
            "R09",
            AnalysisStatus.INSUFFICIENT_CONTEXT,
            "INSUFFICIENT_CONTEXT:BELOW_THRESHOLD",
            None,
        ),
        (
            "R10",
            AnalysisStatus.INSUFFICIENT_CONTEXT,
            "INSUFFICIENT_CONTEXT:TRUNCATED",
            None,
        ),  # 3 candidates + truncated
        (
            "R11",
            AnalysisStatus.INSUFFICIENT_CONTEXT,
            "INSUFFICIENT_CONTEXT:NO_CANDIDATES",
            "NO_CANDIDATES",
        ),  # zero candidates
        (
            "R13",
            AnalysisStatus.INSUFFICIENT_CONTEXT,
            "INSUFFICIENT_CONTEXT:BELOW_THRESHOLD",
            None,
        ),  # contradiction + below threshold
    ],
)
def test_f513_08_abstention_candidates_contradiction_missing_context_valid_results(
    references: dict[str, dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    ref_id: str,
    expected_status: AnalysisStatus,
    expected_ranking_reason: str,
    expected_cand_reason: str | None,
) -> None:
    case = _build_case(references[ref_id])

    with _stage_journal() as journal_base:
        base_out = _compute(case, observer=None)
    assert journal_base == dict.fromkeys(ALL_SEVEN_I2_OPS, 1)

    with _stage_journal() as journal_obs:
        obs = ob.RCAObserver(_cfg())
        obs_out = _compute(case, observer=obs)
        obs.close()
    assert journal_obs == dict.fromkeys(ALL_SEVEN_I2_OPS, 1)

    assert obs_out.analysis.status is expected_status
    assert serialize_rca_contract(obs_out.analysis) == serialize_rca_contract(
        base_out.analysis
    )
    assert obs_out.analysis.result_fingerprint == base_out.analysis.result_fingerprint

    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    assert s.failures == ()  # Valid abstention NEVER fabricates a failure record
    _assert_exact_counts(s, dict.fromkeys(ALL_SEVEN_I2_OPS, 1))
    assert all(op.status == "SUCCESS" for op in s.operations)
    rk_op = _op_one(s, "ranking.decide")
    assert rk_op.business_reason.value == expected_ranking_reason
    cand_op = _op_one(s, "candidate.generate")
    if expected_cand_reason is not None:
        assert cand_op.business_reason.value == expected_cand_reason
    bind_op = _op_one(s, "result.bind")
    assert bind_op.business_reason.value == expected_ranking_reason


# ---------------------------------------------------------------------------
# 9. F513-52 — Native translated exception compatibility
# ---------------------------------------------------------------------------


def test_f513_52_native_translated_exception_compatibility(
    references: dict[str, dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = _build_case(references["R01"])
    injected = RCAContractError("raw scoring contract failure")
    combined_journal = {op: 0 for op in ALL_SEVEN_I2_OPS}
    inner_seen_on_enabled: list[BaseException] = []

    orig_own = engine._own_computation_input
    orig_gen = engine.generate_candidates_from_assembly
    orig_checked = engine._checked

    def _own(v: Any) -> Any:
        combined_journal["input.revalidate_computation"] += 1
        return orig_own(v)

    def _gen(*args: Any, **kwargs: Any) -> Any:
        combined_journal["candidate.generate"] += 1
        return orig_gen(*args, **kwargs)

    def _score_fail(*_args: Any, **_kwargs: Any) -> Any:
        combined_journal["score.compute"] += 1
        raise injected

    monkeypatch.setattr(engine, "_own_computation_input", _own)
    monkeypatch.setattr(engine, "generate_candidates_from_assembly", _gen)
    monkeypatch.setattr(engine, "score_candidates_from_assembly", _score_fail)

    # Arm 1: disabled observer
    disabled_obs = ob.RCAObserver()
    with pytest.raises(engine.RCAEngineError) as dis_exc:
        _compute(case, observer=disabled_obs)
    assert _snap(disabled_obs).cardinality_status == "DISABLED"
    disabled_obs.close()

    # Arm 2: enabled observer; inspect original inner passthrough before _checked translates it
    def _spy_checked(reason: engine.EngineReason, operation: Any) -> Any:
        def _wrapped() -> Any:
            try:
                return operation()
            except BaseException as exc:
                if reason is engine.EngineReason.SCORING_FAILURE:
                    inner_seen_on_enabled.append(exc)
                raise

        return orig_checked(reason, _wrapped)

    monkeypatch.setattr(engine, "_checked", _spy_checked)
    enabled_obs = ob.RCAObserver(_cfg())
    with pytest.raises(engine.RCAEngineError) as en_exc:
        _compute(case, observer=enabled_obs)
    enabled_obs.close()

    # Exact 2 executions across the pair; 0 downstream calls
    assert combined_journal == {
        "input.revalidate_computation": 2,
        "candidate.generate": 2,
        "score.compute": 2,
        "ranking.decide": 0,
        "explanation.build": 0,
        "explanation.validate": 0,
        "result.bind": 0,
    }
    # Inner wrapper rethrew exact original injected RCAContractError before translation
    assert len(inner_seen_on_enabled) == 1
    assert inner_seen_on_enabled[0] is injected

    # Outer translated exception matches disabled baseline: RCAEngineError, __cause__ None, __suppress_context__ True
    assert en_exc.value.reason == dis_exc.value.reason == "SCORING_FAILURE"
    assert en_exc.value.__cause__ is None and dis_exc.value.__cause__ is None
    assert en_exc.value.__suppress_context__ is True
    assert dis_exc.value.__suppress_context__ is True

    s = _snap(enabled_obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(
        s,
        {
            "input.revalidate_computation": 1,
            "candidate.generate": 1,
            "score.compute": 1,
        },
    )
    score_op = _op_one(s, "score.compute")
    assert score_op.status == "FAILURE"
    fail = _fail_one(s, score_op.operation_id)
    assert fail.failure_code == "SCORING_FAILURE"
    assert fail.failure_type == "RCAContractError"


# ---------------------------------------------------------------------------
# 10. Early input.revalidate_computation, pre-candidate, and result.bind failures
# ---------------------------------------------------------------------------


def test_early_revalidation_pre_candidate_and_result_bind_failures(
    references: dict[str, dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = _build_case(references["R01"])
    item, checkpoint, pins = case

    # A) Early failure at input.revalidate_computation -> 0 downstream spans, no forged provenance
    obs_in = ob.RCAObserver(_cfg())
    with pytest.raises(engine.RCAEngineError) as exc_in:
        engine.compute_analysis(
            "not-computation-input",  # type: ignore[arg-type]
            checkpoint=checkpoint,
            expected=pins,
            executed_source_bundle_sha256=pins.execution.executed_source_bundle_sha256,
            observer=obs_in,
        )
    obs_in.close()
    assert exc_in.value.reason == "INVALID_INPUT"
    s_in = _snap(obs_in)
    _assert_exact_counts(s_in, {"input.revalidate_computation": 1})
    reval_op = _op_one(s_in, "input.revalidate_computation")
    assert reval_op.status == "FAILURE"
    assert reval_op.provenance.tenant_id.reason == "not_authenticated"
    assert reval_op.provenance.request_id.reason == "not_started"
    assert _fail_one(s_in, reval_op.operation_id).failure_code == "INVALID_HANDOFF"

    # B) Execution pin mismatch after revalidation -> input.revalidate_computation=1 (SUCCESS), 0 compute spans
    obs_pin = ob.RCAObserver(_cfg())
    with pytest.raises(engine.RCAEngineError) as exc_pin:
        engine.compute_analysis(
            item,
            checkpoint=checkpoint,
            expected=pins,
            executed_source_bundle_sha256="0" * 64,
            observer=obs_pin,
        )
    obs_pin.close()
    assert exc_pin.value.reason == "EXECUTION_PIN_MISMATCH"
    s_pin = _snap(obs_pin)
    _assert_exact_counts(s_pin, {"input.revalidate_computation": 1})
    assert _op_one(s_pin, "input.revalidate_computation").status == "SUCCESS"

    # C) Recoverable context failure -> input.revalidate_computation=1 (SUCCESS), 0 candidate..result spans
    rec_ref = json.loads(_json(references["R07"]))
    rec_assembly = rec_ref["given"]["assembly"]
    rec_failure = dict(
        schema_version="rca-failure/1.0",
        stage="CONTEXT",
        code="CONTEXT_FAILURE",
        recoverable=True,
    )
    for coverage in rec_assembly["context"]["providers"]:
        if coverage["provider"] == "victoriametrics":
            coverage["reason"] = "PROVIDER_FAILURE"
    for diagnostic in rec_assembly["diagnostics"]:
        if diagnostic["provider"] == "victoriametrics":
            diagnostic.update(
                failure=rec_failure, requests_charged=1, requests_dispatched=1
            )
    rec_assembly["failures"] = [rec_failure]
    rec_assembly["total_requests_charged"] += 1
    rec_ctx = rec_assembly["context"]
    rec_ctx["context_fingerprint"] = _sha(
        _json({k: v for k, v in rec_ctx.items() if k != "context_fingerprint"})
    )
    rec_case = _build_case(rec_ref)
    obs_rec = ob.RCAObserver(_cfg())
    with pytest.raises(engine.RCAEngineError) as exc_rec:
        _compute(rec_case, observer=obs_rec)
    obs_rec.close()
    assert exc_rec.value.reason == "RECOVERABLE_CONTEXT"
    _assert_exact_counts(_snap(obs_rec), {"input.revalidate_computation": 1})

    # D) Failure at result.bind -> 6 earlier SUCCESS, result.bind FAILURE
    monkeypatch.setattr(
        engine,
        "compute_result_fingerprint",
        lambda _draft: (_ for _ in ()).throw(RCALimitError("too big")),
    )
    obs_bind = ob.RCAObserver(_cfg())
    with pytest.raises(engine.RCAEngineError) as exc_bind:
        _compute(case, observer=obs_bind)
    obs_bind.close()
    assert exc_bind.value.reason == "LIMIT_EXCEEDED"
    s_bind = _snap(obs_bind)
    _assert_exact_counts(s_bind, dict.fromkeys(ALL_SEVEN_I2_OPS, 1))
    for op_name in ALL_SEVEN_I2_OPS[:-1]:
        assert _op_one(s_bind, op_name).status == "SUCCESS"
    bind_op = _op_one(s_bind, "result.bind")
    assert bind_op.status == "FAILURE"
    assert _fail_one(s_bind, bind_op.operation_id).failure_code == "EXPLANATION_FAILURE"


# ---------------------------------------------------------------------------
# 11. RCAAnalysisComputer wrapper does not double-count any stage
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rca_analysis_computer_wrapper_counts_each_operation_once(
    references: dict[str, dict[str, Any]],
) -> None:
    case = _build_case(references["R01"])
    item, checkpoint, pins = case
    baseline = _compute(case, observer=None)

    obs = ob.RCAObserver(_cfg())
    computer = engine.RCAAnalysisComputer(
        checkpoint=checkpoint,
        expected=pins,
        executed_source_bundle_sha256=pins.execution.executed_source_bundle_sha256,
        observer=obs,
    )
    actual = await computer(item)
    obs.close()

    assert serialize_rca_contract(actual.analysis) == serialize_rca_contract(
        baseline.analysis
    )
    s = _snap(obs)
    assert s.cardinality_status == "COMPLETE"
    _assert_exact_counts(s, dict.fromkeys(ALL_SEVEN_I2_OPS, 1))


# ---------------------------------------------------------------------------
# 12. Bounded loss accounting & hostile exception __str__/__repr__ isolation
# ---------------------------------------------------------------------------


def test_bounded_loss_accounting_and_hostile_exception_isolation(
    references: dict[str, dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = _build_case(references["R01"])
    baseline = _compute(case, observer=None)

    # Local record cap = 3 -> INCOMPLETE + 4 explicit drops; native output unchanged
    obs_cap = ob.RCAObserver(_cfg(max_operation_records=3))
    out_cap = _compute(case, observer=obs_cap)
    obs_cap.close()
    assert serialize_rca_contract(out_cap.analysis) == serialize_rca_contract(
        baseline.analysis
    )
    s_cap = _snap(obs_cap)
    assert s_cap.cardinality_status == "INCOMPLETE"
    assert "LOCAL_RECORD_CAP" in s_cap.loss_reason
    assert len(s_cap.operations) == 3
    dropped = sum(
        v.value for v in s_cap.local_drop_counts.values() if v.value is not None
    )
    assert dropped == 4

    # Hostile __str__ / __repr__ on injected RCAEngineError & __cause__ never formatted
    str_calls = 0

    class _HostileCause(ValueError):
        def __str__(self) -> str:
            nonlocal str_calls
            str_calls += 1
            raise RuntimeError("DO NOT FORMAT CAUSE")

        def __repr__(self) -> str:
            nonlocal str_calls
            str_calls += 1
            raise RuntimeError("DO NOT REPR CAUSE")

    class _HostileEngineErr(engine.RCAEngineError):
        def __str__(self) -> str:
            nonlocal str_calls
            str_calls += 1
            raise RuntimeError("DO NOT FORMAT ERR")

        def __repr__(self) -> str:
            nonlocal str_calls
            str_calls += 1
            raise RuntimeError("DO NOT REPR ERR")

    cause = _HostileCause("secret_password_xyz")
    err = _HostileEngineErr(engine.EngineReason.RANKING_FAILURE)
    err.__cause__ = cause
    monkeypatch.setattr(
        engine, "rank_hypotheses", lambda **_kw: (_ for _ in ()).throw(err)
    )

    obs_h = ob.RCAObserver(_cfg())
    with pytest.raises(engine.RCAEngineError) as caught:
        _compute(case, observer=obs_h)
    obs_h.close()
    assert caught.value is err and caught.value.__cause__ is cause
    assert str_calls == 0
    raw = oc.serialize_observation_contract(_snap(obs_h))
    assert b"secret_password" not in raw
