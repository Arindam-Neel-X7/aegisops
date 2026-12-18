"""O1 collector/isolation qualification; no production runtime hooks or services."""

from __future__ import annotations

import asyncio
import contextvars
import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import pytest

from app.rca import observability as ob
from app.rca import observability_contracts as oc


def config(**values):
    return oc.default_observer_config().model_copy(update={"enabled": True, **values})


def pins(**values):
    data = {
        key: {"value": None, "reason": "not_available"}
        for key in oc.RCAObservationProvenance.model_fields
    }
    data.update(
        {key: {"value": value, "reason": None} for key, value in values.items()}
    )
    return oc.RCAObservationProvenance.model_validate(data)


def scope(c, **values):
    return c.operation(
        "score.compute", route="ENGINE_COMPUTE", provenance=pins(), **values
    )


def snapshot(c):
    result = c.snapshot()
    assert result.value is not None, result.reason
    return result.value


def until(predicate, seconds=2.0):
    deadline = time.monotonic() + seconds
    while not predicate() and time.monotonic() < deadline:
        time.sleep(0.002)
    assert predicate()


@pytest.fixture(autouse=True)
def isolated_registry():
    """Every test proves real thread completion; never reset a living worker."""
    until(lambda: not ob._REGISTRY.collectors)
    until(
        lambda: all(
            lane.worker is None or not lane.worker.thread.is_alive()
            for lane in (ob._REGISTRY.sync, ob._REGISTRY.async_)
        )
    )
    yield
    for collector in tuple(ob._REGISTRY.collectors.values()):
        collector.close(remaining_seconds=0.0)
    until(lambda: not ob._REGISTRY.collectors)
    until(
        lambda: all(
            lane.worker is None or not lane.worker.thread.is_alive()
            for lane in (ob._REGISTRY.sync, ob._REGISTRY.async_)
        )
    )


def test_default_noop_allocates_no_registry_or_workers():
    before = (ob._REGISTRY.sync.worker, ob._REGISTRY.async_.worker)
    c = ob.RCAObserver()
    with scope(c):
        result = object()
    s = snapshot(c)
    assert s.cardinality_status == "DISABLED"
    assert s.operations == s.failures == s.resources == s.active_operations == ()
    assert set(s.admitted_counts.values()) == {0}
    assert all(v.reason == "not_applicable" for v in s.local_drop_counts.values())
    assert (ob._REGISTRY.sync.worker, ob._REGISTRY.async_.worker) == before
    assert result is not None
    c.close()


def test_exact_monotonic_timing_and_detached_snapshot():
    times = iter((100, 160))
    utc_times = iter(
        ("2026-12-16T00:00:00Z", "2026-12-16T00:00:00Z", "2026-12-16T00:00:05Z")
    )
    c = ob.RCAObserver(
        config(), clock_ns=lambda: next(times), utc_clock=lambda: next(utc_times)
    )
    with scope(c):
        assert len(snapshot(c).active_operations) == 1
    s = snapshot(c)
    assert len(s.operations) == 1 and not s.active_operations
    op = s.operations[0]
    assert (op.start_monotonic_ns, op.end_monotonic_ns, op.elapsed_ns) == (100, 160, 60)
    assert op.started_utc != op.ended_utc
    assert s.admitted_counts["score.compute"] == 1
    assert s.retained_bytes == len(oc.serialize_observation_contract(op))
    with pytest.raises((TypeError, ValueError)):
        s.admitted_counts["score.compute"] = 88
    c.close()


@pytest.mark.parametrize("operation,rules", list(ob._RULES.items()))
def test_all_45_operation_owners(operation, rules):
    timing, routes = rules
    c = ob.RCAObserver(config())
    kwargs = {"attempt_number": 1} if timing == "attempt" else {}
    with c.operation(operation, route=routes[0], provenance=pins(), **kwargs):
        pass
    s = snapshot(c)
    assert len(s.operations) == 1
    assert s.operations[0].timing_scope == timing
    assert s.admitted_counts[operation] == 1
    assert sum(s.admitted_counts.values()) == 1
    c.close()


@pytest.mark.parametrize(
    "exc,status,label",
    [
        (ValueError("secret-value"), "FAILURE", "ValueError"),
        (TimeoutError("secret-value"), "TIMEOUT", "TimeoutError"),
        (asyncio.CancelledError("secret-value"), "CANCELLED", "CancelledError"),
    ],
)
def test_exact_business_exception_and_cause_identity(exc, status, label):
    c = ob.RCAObserver(config())
    cause = RuntimeError("private-cause")
    try:
        with scope(c):
            raise exc from cause
    except BaseException as caught:
        assert caught is exc and caught.__cause__ is cause
    s = snapshot(c)
    assert s.operations[0].status == status and s.failures[0].failure_type == label
    wire = oc.serialize_observation_contract(s)
    assert b"secret-value" not in wire and b"private-cause" not in wire
    assert s.failures[0].provenance == s.operations[0].provenance
    c.close()


def test_exception_formatting_never_invoked():
    class Hostile(Exception):
        def __str__(self):
            raise AssertionError("formatter called")

        def __repr__(self):
            raise AssertionError("formatter called")

    c = ob.RCAObserver(config())
    error = Hostile()
    try:
        with scope(c):
            raise error
    except Hostile as caught:
        assert caught is error
    assert snapshot(c).failures[0].failure_type == "Exception"
    c.close()


def test_returned_typed_failure_is_observed_without_replacement():
    c = ob.RCAObserver(config())
    native = object()
    with scope(c) as span:
        span.fail(failure_code="SCORING_FAILURE", recoverable=False)
        returned = native
    assert returned is native
    failure = snapshot(c).failures[0]
    assert failure.failure_type == "RCAFailure"
    assert failure.recoverability.value is False
    c.close()


def test_nested_and_repeated_terminal_no_double_measurement():
    clock = iter((100, 110, 120, 130))
    c = ob.RCAObserver(config(), clock_ns=lambda: next(clock))
    with scope(c) as outer:
        with scope(c, parent_operation_id=outer.operation_id):
            pass
    outer.__exit__(None, None, None)
    s = snapshot(c)
    assert len(s.operations) == 2
    assert s.operations[1].parent_operation_id.value == s.operations[0].operation_id
    assert s.cardinality_status == "COMPLETE"
    c.close()


def test_wrong_parent_pin_and_missing_parent_are_honest():
    c = ob.RCAObserver(config())
    with c.operation(
        "score.compute", route="ENGINE_COMPUTE", provenance=pins(environment="first")
    ) as parent:
        with c.operation(
            "score.compute",
            route="ENGINE_COMPUTE",
            provenance=pins(environment="other"),
            parent_operation_id=parent.operation_id,
        ):
            pass
    with scope(c, parent_operation_id="11111111-1111-4111-8111-111111111111"):
        pass
    s = snapshot(c)
    assert len(s.operations) == 2 and s.cardinality_status == "INCOMPLETE"
    assert {"INVALID_OBSERVATION", "PARENT_UNAVAILABLE"} <= set(s.loss_reason)
    c.close()


@pytest.mark.parametrize("mode", ["sync", "async", "both"])
def test_delivery_bytes_and_worker_loop_isolation(mode):
    seen = []
    business = threading.get_ident()

    def sink(raw):
        seen.append((threading.get_ident(), raw))

    async def async_sink(raw):
        seen.append((threading.get_ident(), raw))

    c = ob.RCAObserver(
        config(),
        sync_sink=sink if mode != "async" else None,
        async_sink=async_sink if mode != "sync" else None,
    )
    with scope(c):
        pass
    until(lambda: len(seen) == (2 if mode == "both" else 1))
    c.close()
    s = snapshot(c)
    assert s is not None and s.cardinality_status == "COMPLETE"
    expected = json.loads(oc.serialize_observation_contract(s.operations[0]))
    for thread, raw in seen:
        assert thread != business
        assert json.loads(raw) == {"operation": expected, "failure": None}
    assert all(r.completion == "COMPLETED" and r.stop_attempted for r in s.resources)
    assert all(r.launched_pid.reason == "not_applicable" for r in s.resources)


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize("error", [RuntimeError, asyncio.CancelledError, SystemExit])
def test_sink_base_failures_preserve_local_success_and_business_identity(kind, error):
    def bad(_):
        raise error("do not log this secret")

    async def abad(_):
        raise error("do not log this secret")

    c = ob.RCAObserver(config(), **{kind + "_sink": bad if kind == "sync" else abad})
    result = object()
    with scope(c):
        got = result
    until(lambda: c._counts[kind]["failed"] == 1 and not c._deliveries)
    c.close()
    s = snapshot(c)
    assert got is result and s.cardinality_status == "COMPLETE"
    assert len(s.operations) == 1 and not s.failures
    assert "SINK_FAILED" in s.loss_reason


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_stuck_sink_deadline_keeps_same_handle_and_late_completion(kind):
    entered = threading.Event()
    release = threading.Event()

    def blocked(_):
        entered.set()
        release.wait(2)

    async def ablocked(_):
        entered.set()
        release.wait(2)  # deliberately blocks before await

    c = ob.RCAObserver(
        config(drain_budget_seconds=0.02),
        **{kind + "_sink": blocked if kind == "sync" else ablocked},
    )
    try:
        with scope(c):
            pass
        assert entered.wait(1)
        before = time.monotonic()
        c.close()
        elapsed = time.monotonic() - before
        assert elapsed < 0.12
        s = snapshot(c)
        assert s is not None and len(s.operations) == 1
        counts = s.delivery_counts.sync if kind == "sync" else s.delivery_counts.async_
        assert counts.timed_out.value == 1 and counts.pending.value == 0
        assert s.resources[0].completion == "PENDING"
        owner = s.resources[0].resource_id
        assert c.collector_id in ob._REGISTRY.collectors
        c.close(remaining_seconds=0.0)
        again = snapshot(c)
        assert again.resources[0].resource_id == owner
        assert (
            again.resources[0].cleanup_attempt_count
            >= s.resources[0].cleanup_attempt_count
        )
    finally:
        release.set()
    until(lambda: c.collector_id not in ob._REGISTRY.collectors)
    until(lambda: all(not w.thread.is_alive() for w in c._workers.values()))
    final = snapshot(c)
    assert (
        final.resources[0].resource_id == owner
        and final.resources[0].completion == "COMPLETED"
    )
    counts = (
        final.delivery_counts.sync if kind == "sync" else final.delivery_counts.async_
    )
    assert counts.timed_out.value == 1 and counts.succeeded.value == 0


@pytest.mark.asyncio
async def test_async_business_loop_heartbeat_and_expired_deadline_no_await():
    entered = threading.Event()
    release = threading.Event()
    beats = []

    async def blocked(_):
        entered.set()
        release.wait(2)

    c = ob.RCAObserver(config(), async_sink=blocked)
    try:
        async with scope(c):
            await asyncio.sleep(0)
        for _ in range(5):
            beats.append(time.monotonic())
            await asyncio.sleep(0.001)
        assert len(beats) == 5 and entered.is_set()
        start = time.monotonic()
        await c.aclose(remaining_seconds=0.0)
        assert time.monotonic() - start < 0.1
        assert snapshot(c).resources[0].completion == "PENDING"
    finally:
        release.set()


@pytest.mark.asyncio
async def test_cancelled_close_keeps_original_cause_and_owned_callback():
    entered = threading.Event()
    release = threading.Event()

    async def blocked(_):
        entered.set()
        release.wait(2)

    c = ob.RCAObserver(config(), async_sink=blocked)
    try:
        with scope(c):
            pass
        while not entered.is_set():
            await asyncio.sleep(0.001)
        closer = asyncio.create_task(c.aclose())
        await asyncio.sleep(0.005)
        closer.cancel("same cancellation")
        with pytest.raises(asyncio.CancelledError) as caught:
            await closer
        assert caught.value.args == ("same cancellation",)
        assert snapshot(c).delivery_counts.async_.timed_out.value == 1
        assert c.collector_id in ob._REGISTRY.collectors
    finally:
        release.set()


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_queue_count_and_bytes_bounded_across_collectors(kind):
    entered = threading.Event()
    release = threading.Event()

    def blocked(_):
        entered.set()
        release.wait(2)

    async def ablocked(_):
        entered.set()
        release.wait(2)

    sinks = {kind + "_sink": blocked if kind == "sync" else ablocked}
    a = ob.RCAObserver(config(max_pending_sync=1, max_pending_async=1), **sinks)
    b = ob.RCAObserver(config(max_pending_sync=1, max_pending_async=1), **sinks)
    try:
        with scope(a):
            pass
        assert entered.wait(1)
        with scope(b):
            pass
        s = snapshot(b)
        counts = s.delivery_counts.sync if kind == "sync" else s.delivery_counts.async_
        assert counts.enqueued.value == 0 and counts.dropped.value == 1
        assert len(s.operations) == 1 and s.cardinality_status == "COMPLETE"
        assert s.loss_reason == ("SINK_QUEUE_CAP",)
    finally:
        a.close(remaining_seconds=0.0)
        b.close(remaining_seconds=0.0)
        release.set()
    until(lambda: not ob._REGISTRY.collectors)


def test_queue_byte_limit_does_not_remove_local_record():
    c = ob.RCAObserver(config(max_pending_bytes_per_sink=1), sync_sink=lambda _: None)
    with scope(c):
        pass
    s = snapshot(c)
    assert s.delivery_counts.sync.dropped.value == 1 and len(s.operations) == 1
    assert not s.resources
    c.close()


def test_collector_capacity_does_not_allocate_extra_workers_or_reject_work():
    observers = [ob.RCAObserver(config()) for _ in range(17)]
    try:
        with scope(observers[-1]):
            result = 42
        s = snapshot(observers[-1])
        assert result == 42 and s.cardinality_status == "INCOMPLETE"
        assert s.loss_reason == ("OBSERVER_CAPACITY",) and not s.operations
        assert len(ob._REGISTRY.collectors) == 16
    finally:
        for c in observers:
            c.close(remaining_seconds=0.0)


@pytest.mark.parametrize("cap", ["max_operation_records", "max_failure_records"])
def test_atomic_operation_failure_pair_on_count_overflow(cap):
    c = ob.RCAObserver(config(**{cap: 1}))
    for _ in range(2):
        with scope(c) as span:
            span.fail(failure_code="SCORING_FAILURE")
    s = snapshot(c)
    assert len(s.operations) == len(s.failures) == 1
    assert s.failures[0].operation_id == s.operations[0].operation_id
    assert s.local_drop_counts["score.compute"].value == 1
    assert s.cardinality_status == "INCOMPLETE"
    c.close()


def test_atomic_pair_byte_limit_not_individual_record_limit():
    measure = ob.RCAObserver(config(), clock_ns=lambda: 0)
    with scope(measure) as span:
        span.fail(failure_code="SCORING_FAILURE")
    s = snapshot(measure)
    pair = s.retained_bytes
    record = max(
        len(oc.serialize_observation_contract(s.operations[0])),
        len(oc.serialize_observation_contract(s.failures[0])),
    )
    measure.close()
    c = ob.RCAObserver(
        config(max_record_bytes=record, max_retained_bytes=pair - 1), clock_ns=lambda: 0
    )
    with scope(c) as span:
        span.fail(failure_code="SCORING_FAILURE")
    s = snapshot(c)
    assert not s.operations and not s.failures and s.retained_bytes == 0
    assert "LOCAL_BYTE_CAP" in s.loss_reason
    c.close()


def test_active_span_bound_and_lost_parent():
    c = ob.RCAObserver(config(max_active_spans=1))
    with scope(c):
        with scope(c):
            pass
        assert len(snapshot(c).active_operations) == 1
    s = snapshot(c)
    assert s.local_drop_counts["score.compute"].value == 1
    assert "ACTIVE_SPAN_CAP" in s.loss_reason
    c.close()


@pytest.mark.parametrize("where", ["start", "finish", "snapshot", "close"])
def test_nonblocking_contention_never_fabricates_complete_or_forgets_ended_span(where):
    c = ob.RCAObserver(config())
    span = scope(c)
    if where != "start":
        span.__enter__()
    c._lock.acquire()
    try:
        start = time.monotonic()
        if where == "start":
            span.__enter__()
            span.__exit__(None, None, None)
        elif where == "finish":
            span.__exit__(None, None, None)
        elif where == "snapshot":
            assert c.snapshot().reason == "not_measured"
        else:
            c.close(remaining_seconds=0.0)
        assert time.monotonic() - start < 0.1
    finally:
        c._lock.release()
    if where in ("snapshot", "close"):
        span.__exit__(None, None, None)
    s = snapshot(c)
    assert s.cardinality_status == "INCOMPLETE" and "LOCK_CONTENTION" in s.loss_reason
    assert all(v.reason == "not_measured" for v in s.local_drop_counts.values())
    assert not s.active_operations
    c.close()


def test_counter_overflow_is_saturated_and_explicit():
    c = ob.RCAObserver(config())
    c._drops["score.compute"] = (1 << 63) - 1
    with scope(c):
        pass
    with c._lock:
        c._drop("score.compute", "LOCAL_RECORD_CAP")
    s = snapshot(c)
    assert s.counter_overflow and s.cardinality_status == "INCOMPLETE"
    assert s.local_drop_counts["score.compute"].value == (1 << 63) - 1
    c.close()


def test_small_snapshot_envelope_does_not_prune_retained_records():
    c = ob.RCAObserver(
        config(
            max_ledger_bytes=4096,
            max_retained_bytes=4096,
            max_record_bytes=4096,
            max_resource_record_bytes=256,
        )
    )
    with scope(c):
        pass
    result = c.snapshot()
    assert result.value is None and result.reason == "dropped"
    assert len(c._ops) == 1
    assert (
        oc.serialize_observation_contract(result)
        == b'{"reason":"dropped","value":null}'
    )
    c.close()


@pytest.mark.parametrize(
    "invalid",
    [
        {"max_operation_records": True},
        {"drain_budget_seconds": float("nan")},
        {"max_pending_sync": 65},
    ],
)
def test_explicit_bad_config_fails_preflight(invalid):
    with pytest.raises(oc.ObservationContractError):
        ob.RCAObserver(config(**invalid))


def test_bad_optional_metadata_does_not_override_result_or_exception():
    c = ob.RCAObserver(config())
    with c.operation("not-approved", route="ENGINE_COMPUTE", provenance=pins()):
        result = 7
    with c.operation(
        "score.compute",
        route="ENGINE_COMPUTE",
        provenance=pins().model_copy(
            update={"environment": {"value": "Bearer-secret", "reason": None}}
        ),
    ):
        pass
    with scope(c) as span:
        span.fail(failure_code="made-up")
    s = snapshot(c)
    assert result == 7 and not s.operations and "INVALID_OBSERVATION" in s.loss_reason
    c.close()


def test_malformed_optional_clock_does_not_override_native_error():
    c = ob.RCAObserver(config(), clock_ns=lambda: -1)
    error = ValueError("native")
    with pytest.raises(ValueError) as caught:
        with scope(c):
            raise error
    assert caught.value is error and not snapshot(c).operations
    c.close()


def test_concurrent_close_retains_one_worker_and_does_not_double_settle():
    entered = threading.Event()
    release = threading.Event()

    def blocked(_):
        entered.set()
        release.wait(2)

    c = ob.RCAObserver(config(), sync_sink=blocked)
    try:
        with scope(c):
            pass
        assert entered.wait(1)
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(lambda _: c.close(remaining_seconds=0.0), range(8)))
        s = snapshot(c)
        assert len(c._workers) == 1 and s.delivery_counts.sync.timed_out.value == 1
        assert results == [None] * 8
    finally:
        release.set()


def test_callback_reentrancy_and_closed_business_loop():
    observed = []

    async def sink(_):
        observed.append(snapshot(c).collector_id)

    c = ob.RCAObserver(config(), async_sink=sink)

    async def business():
        async with scope(c):
            await asyncio.sleep(0)

    asyncio.run(business())
    until(lambda: len(observed) == 1)
    assert observed == [c.collector_id]
    c.close()


def test_wrong_sink_return_is_failed_without_unawaited_coroutine():
    async def unexpected():
        pass

    c = ob.RCAObserver(
        config(), sync_sink=lambda _: unexpected(), async_sink=lambda _: None
    )
    with scope(c):
        pass
    until(
        lambda: c._counts["sync"]["failed"] == 1
        and c._counts["async"]["failed"] == 1
        and not c._deliveries
    )
    c.close()


def test_expired_close_does_not_serialize_full_ledger_on_shutdown_deadline():
    c = ob.RCAObserver(config())
    for _ in range(200):
        with scope(c):
            pass
    start = time.monotonic()
    c.close(remaining_seconds=0.0)
    assert time.monotonic() - start < 0.1
    assert len(snapshot(c).operations) == 200


@pytest.mark.parametrize(
    "mode",
    [
        "sync_ok",
        "sync_raise",
        "async_ok",
        "async_raise",
        "sync_block",
        "async_block",
        "async_cancel",
    ],
    ids=["F513-30", "F513-31", "F513-32", "F513-33", "F513-34", "F513-35", "F513-36"],
)
def test_real_retained_engine_outputs_equal_noop_and_independent_calls(
    mode, monkeypatch
):
    from tests import test_rca_engine as retained
    from app.rca import engine
    from app.rca.persistence_contracts import serialize_persistence_contract
    from app.rca.serialization import serialize_rca_contract

    reference = json.loads(retained.REFERENCE_PATH.read_bytes())[
        "retained_runtime_references"
    ][0]
    case = retained._case(reference)
    source_before = [
        serialize_persistence_contract(row)
        for row in (
            case[0].request,
            case[0].analysis_registration,
            case[0].bound_context,
        )
    ]
    journal = []
    active = None
    mapping = {
        "_own_computation_input": "input.revalidate_computation",
        "generate_candidates_from_assembly": "candidate.generate",
        "score_candidates_from_assembly": "score.compute",
        "rank_hypotheses": "ranking.decide",
        "build_hypothesis_explanations": "explanation.build",
        "validate_hypothesis_explanations": "explanation.validate",
    }
    for name, operation in mapping.items():
        original = getattr(engine, name)

        def measured(*args, _original=original, _operation=operation, **kwargs):
            journal.append(_operation)
            with active.operation(
                _operation, route="ENGINE_COMPUTE", provenance=pins()
            ):
                return _original(*args, **kwargs)

        monkeypatch.setattr(engine, name, measured)
    checked = engine._checked

    def measured_checked(reason, work):
        if reason is engine.EngineReason.RESULT_BINDING_FAILURE:
            journal.append("result.bind")
            with active.operation(
                "result.bind", route="ENGINE_COMPUTE", provenance=pins()
            ):
                return checked(reason, work)
        return checked(reason, work)

    monkeypatch.setattr(engine, "_checked", measured_checked)
    disabled = ob.RCAObserver()
    active = disabled
    baseline = retained._compute(case)
    disabled.close()
    release = threading.Event()

    def callback(raw):
        assert isinstance(raw, bytes)
        if mode.endswith("block"):
            release.wait(5)
        if mode.endswith("raise"):
            raise ValueError("sink private value")

    async def acallback(raw):
        callback(raw)
        if mode == "async_cancel":
            raise asyncio.CancelledError("sink only")

    kind = "sync" if mode.startswith("sync") else "async"
    observed = ob.RCAObserver(
        config(drain_budget_seconds=0.02),
        **{kind + "_sink": callback if kind == "sync" else acallback},
    )
    try:
        active = observed
        output = retained._compute(case)
        assert serialize_rca_contract(output.analysis) == serialize_rca_contract(
            baseline.analysis
        )
        assert source_before == [
            serialize_persistence_contract(row)
            for row in (
                case[0].request,
                case[0].analysis_registration,
                case[0].bound_context,
            )
        ]
        counts = {op: journal.count(op) for op in (*mapping.values(), "result.bind")}
        assert counts == dict.fromkeys(counts, 2)
        observed.close()
        s = snapshot(observed)
        assert s.cardinality_status == "COMPLETE"
        assert {op: s.admitted_counts[op] for op in counts} == dict.fromkeys(counts, 1)
        assert sum(s.admitted_counts.values()) == 7 and len(s.operations) == 7
    finally:
        observed.close(remaining_seconds=0.0)
        release.set()


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_raising_sink_does_not_change_business_exception_or_original_cause(kind):
    def failed(_):
        raise ValueError("sink")

    async def afailed(_):
        raise ValueError("sink")

    c = ob.RCAObserver(
        config(), **{kind + "_sink": failed if kind == "sync" else afailed}
    )
    error = ValueError("business")
    cause = RuntimeError("original")
    baseline = ob.RCAObserver()
    journal = []
    for observer in (baseline, c):
        try:
            with scope(observer):
                journal.append("score.compute")
                raise error from cause
        except ValueError as caught:
            assert caught is error and caught.__cause__ is cause
    baseline.close()
    assert journal == ["score.compute", "score.compute"]
    until(lambda: c._counts[kind]["failed"] == 1 and not c._deliveries)
    c.close()
    assert snapshot(c).failures[0].failure_type == "ValueError"


def resource(c, **updates):
    data = dict(
        schema_version="rca-resource/1.0",
        resource_id=str(uuid4()),
        resource_kind="task",
        owner_id=c.collector_id,
        operation_id=ob._available(),
        child_id=ob._available(),
        launched_pid=ob._available(),
        worker_pid=ob._available(),
        created_at="2026-12-16T00:00:00Z",
        cleanup_attempt_count=0,
        stop_attempted=False,
        completion="PENDING",
        availability_reason=None,
    )
    return oc.RCAResourceOwnershipRecord.model_validate({**data, **updates})


def test_resource_update_bundle_reuses_identity_and_keeps_native_owner():
    received = []
    c = ob.RCAObserver(config(), sync_sink=received.append)
    row = resource(c)
    before = oc.serialize_observation_contract(row)
    c.record_resource(row)
    finished = row.model_copy(
        update={
            "completion": "COMPLETED",
            "cleanup_attempt_count": 1,
            "stop_attempted": True,
        }
    )
    c.record_resource(finished)
    c.record_resource(finished)
    until(lambda: c._counts["sync"]["succeeded"] == 2 and not c._deliveries)
    c.close()
    s = snapshot(c)
    actual = next(r for r in s.resources if r.resource_id == row.resource_id)
    assert actual == finished and actual.owner_id == c.collector_id
    assert before == oc.serialize_observation_contract(row)
    assert len(received) == 2
    assert json.loads(received[-1]) == {
        "resource": json.loads(oc.serialize_observation_contract(finished))
    }


def test_resource_cap_and_invalid_cleanup_keep_original_and_mark_loss():
    c = ob.RCAObserver(config(max_resource_records=1))
    original = resource(c)
    c.record_resource(original)
    c.record_resource(resource(c))
    c.record_resource(original.model_copy(update={"owner_id": str(uuid4())}))
    s = snapshot(c)
    assert s.resources == (original,)
    assert s.cardinality_status == "INCOMPLETE"
    assert {"RESOURCE_CAP", "INVALID_OBSERVATION"} <= set(s.loss_reason)
    c.close()


def test_worker_cancellation_cleanup_retains_loop_and_does_not_extend_close():
    entered = threading.Event()
    release = threading.Event()

    async def child():
        try:
            await asyncio.sleep(100)
        except asyncio.CancelledError:
            entered.set()
            while not release.is_set():
                await asyncio.sleep(0.001)

    async def callback(_):
        asyncio.create_task(child())
        await asyncio.sleep(0)

    c = ob.RCAObserver(config(drain_budget_seconds=0.02), async_sink=callback)
    try:
        with scope(c):
            pass
        assert entered.wait(1)
        start = time.monotonic()
        c.close()
        elapsed = time.monotonic() - start
        assert elapsed < 0.12
        assert snapshot(c).resources[0].completion == "PENDING"
        assert c.collector_id in ob._REGISTRY.collectors
    finally:
        release.set()


def test_async_loop_creation_failure_settles_queue_and_releases_slot(monkeypatch):
    def failed():
        raise RuntimeError("loop unavailable")

    monkeypatch.setattr(ob.asyncio, "new_event_loop", failed)
    c = ob.RCAObserver(config(), async_sink=lambda _: None)
    with scope(c):
        pass
    until(lambda: c._counts["async"]["failed"] == 1 and not c._deliveries)
    c.close()
    s = snapshot(c)
    assert len(s.operations) == 1 and "SINK_FAILED" in s.loss_reason


def test_sink_queue_lock_contention_is_explicit_not_zero_loss():
    c = ob.RCAObserver(config(), sync_sink=lambda _: None)
    ob._REGISTRY.sync.lock.acquire()
    try:
        with scope(c):
            pass
    finally:
        ob._REGISTRY.sync.lock.release()
    s = snapshot(c)
    assert (
        s.cardinality_status == "INCOMPLETE"
        and s.delivery_counts.sync.dropped.reason == "not_measured"
    )
    assert len(s.operations) == 1
    c.close()


def test_late_native_binding_only_fills_unavailable_pins():
    c = ob.RCAObserver(config())
    with c.operation(
        "score.compute", route="ENGINE_COMPUTE", provenance=pins(environment="dev")
    ) as span:
        span.bind(pins(environment="dev", run_id="actual-run"))
        span.bind(pins(environment="dev"))
    s = snapshot(c)
    assert s.operations[0].provenance.run_id.value == "actual-run"
    assert (
        s.cardinality_status == "INCOMPLETE" and "INVALID_OBSERVATION" in s.loss_reason
    )
    c.close()


@pytest.mark.parametrize(
    "delegation", ["default_executor", "to_thread", "set_default", "custom_executor"]
)
def test_o1_b01_executor_delegation_rejected_before_thread_creation(delegation):
    entered = threading.Event()
    release = threading.Event()
    native: dict[str, object] = {}
    external_pool = (
        ThreadPoolExecutor(max_workers=1)
        if delegation in ("set_default", "custom_executor")
        else None
    )

    def blocking():
        entered.set()
        release.wait(5)

    async def sink(_):
        loop = asyncio.get_running_loop()
        native["loop"] = loop
        if delegation == "default_executor":
            future = loop.run_in_executor(None, blocking)
            await asyncio.wait_for(future, 0.02)
        elif delegation == "to_thread":
            await asyncio.wait_for(asyncio.to_thread(blocking), 0.02)
        elif delegation == "set_default":
            assert external_pool is not None
            loop.set_default_executor(external_pool)
        else:
            assert external_pool is not None
            future = loop.run_in_executor(external_pool, blocking)
            await asyncio.wait_for(future, 0.02)

    c = ob.RCAObserver(config(), async_sink=sink)
    try:
        with scope(c):
            result = 42
        until(lambda: not c._deliveries)
        c.close()
        s = snapshot(c)
        loop = native["loop"]
        assert isinstance(loop, asyncio.AbstractEventLoop)
        assert result == 42
        assert not entered.is_set()
        assert getattr(loop, "_default_executor", None) is None
        assert loop.is_closed()
        assert s.cardinality_status == "COMPLETE"
        assert s.delivery_counts.async_.failed.value == 1
        assert s.delivery_counts.async_.succeeded.value == 0
        assert "SINK_FAILED" in s.loss_reason
        assert not s.failures
        assert all(r.completion == "COMPLETED" for r in s.resources)
        assert c.collector_id not in ob._REGISTRY.collectors
    finally:
        release.set()
        if external_pool is not None:
            external_pool.shutdown(wait=True)


def test_o1_b01_defensive_default_executor_shutdown_waits_for_actual_completion():
    entered = threading.Event()
    release = threading.Event()
    pool = ThreadPoolExecutor(max_workers=1)
    native: dict[str, object] = {}

    def blocking():
        entered.set()
        release.wait(5)

    async def sink(_):
        loop = asyncio.get_running_loop()
        native["loop"] = loop
        # Simulate a loop-attached default executor bypassing set_default_executor.
        setattr(loop, "_default_executor", pool)
        pool.submit(blocking)
        await asyncio.sleep(0)

    c = ob.RCAObserver(config(drain_budget_seconds=0.02), async_sink=sink)
    try:
        with scope(c):
            result = 42
        assert entered.wait(1)
        until(lambda: not c._deliveries)
        before = time.monotonic()
        c.close()
        assert time.monotonic() - before < 0.12
        s = snapshot(c)
        assert result == 42
        assert any(t.is_alive() for t in pool._threads)
        assert s.resources[0].completion == "PENDING"
        assert c.collector_id in ob._REGISTRY.collectors
    finally:
        release.set()
    until(lambda: c.collector_id not in ob._REGISTRY.collectors)
    until(lambda: all(not w.thread.is_alive() for w in c._workers.values()))
    assert all(not t.is_alive() for t in pool._threads)
    loop = native["loop"]
    assert isinstance(loop, asyncio.AbstractEventLoop) and loop.is_closed()
    final = snapshot(c)
    assert all(r.completion == "COMPLETED" for r in final.resources)


def test_o1_b01_async_generator_finalized_before_completion():
    finalized = threading.Event()
    native: dict[str, object] = {}

    async def stream():
        try:
            yield b"one"
        finally:
            finalized.set()

    async def sink(_):
        generator = stream()
        native["generator"] = generator
        await generator.__anext__()

    c = ob.RCAObserver(config(), async_sink=sink)
    try:
        with scope(c):
            result = 42
        until(lambda: not c._deliveries)
        c.close()
        s = snapshot(c)
        assert result == 42
        assert finalized.is_set()
        assert s.cardinality_status == "COMPLETE"
        assert s.delivery_counts.async_.succeeded.value == 1
        assert s.delivery_counts.async_.failed.value == 0
        assert all(r.completion == "COMPLETED" for r in s.resources)
        assert c.collector_id not in ob._REGISTRY.collectors
    finally:
        if "generator" in native:
            asyncio.run(native["generator"].aclose())  # type: ignore[union-attr]


def test_o1_b01_blocking_async_generator_finalizer_keeps_owner_pending():
    entered = threading.Event()
    release = threading.Event()
    finalized = threading.Event()

    async def stream():
        try:
            yield b"one"
        finally:
            entered.set()
            while not release.is_set():
                await asyncio.sleep(0.001)
            finalized.set()

    async def sink(_):
        generator = stream()
        await generator.__anext__()

    c = ob.RCAObserver(config(drain_budget_seconds=0.02), async_sink=sink)
    try:
        with scope(c):
            result = 42
        assert entered.wait(1)
        before = time.monotonic()
        c.close()
        assert time.monotonic() - before < 0.12
        s = snapshot(c)
        assert result == 42
        assert not finalized.is_set()
        assert s.resources[0].completion == "PENDING"
        assert s.delivery_counts.async_.timed_out.value == 1
        assert c.collector_id in ob._REGISTRY.collectors
    finally:
        release.set()
    until(lambda: finalized.is_set())
    until(lambda: c.collector_id not in ob._REGISTRY.collectors)
    until(lambda: all(not w.thread.is_alive() for w in c._workers.values()))
    final = snapshot(c)
    assert all(r.completion == "COMPLETED" for r in final.resources)


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_o1_b02_sink_reentry_blocked_across_collectors_and_resources(kind):
    callbacks: list[int] = []
    other_callbacks: list[bytes] = []
    inner_native = object()
    inner_seen: list[object] = []
    inner_error = ValueError("sink-local-native")
    inner_cause = RuntimeError("sink-local-cause")
    other = ob.RCAObserver(config(), sync_sink=other_callbacks.append)

    def sink(_):
        callbacks.append(1)
        if len(callbacks) < 4:
            with scope(c) as inner:
                assert inner.operation_id is None
                inner.bind(pins(environment="dev"))
                inner_seen.append(inner_native)

            # Bypass attempt with empty ContextVar context must still be blocked.
            def fresh_ctx():
                with scope(c):
                    pass
                with scope(other):
                    pass

            contextvars.Context().run(fresh_ctx)
            c.record_resource(resource(c))
            other.record_resource(resource(other))
            try:
                with scope(other):
                    raise inner_error from inner_cause
            except ValueError as caught:
                assert caught is inner_error and caught.__cause__ is inner_cause

    async def asink(raw):
        sink(raw)

    c = ob.RCAObserver(config(), **{kind + "_sink": sink if kind == "sync" else asink})
    try:
        with scope(c):
            native_calls = 1
        until(lambda: not c._deliveries)
        c.close()
        other.close()
        s = snapshot(c)
        osnap = snapshot(other)
        assert native_calls == 1
        assert len(callbacks) == 1
        assert inner_seen == [inner_native]
        assert s.admitted_counts["score.compute"] == 1
        assert s.local_drop_counts["score.compute"].value == 0
        assert s.cardinality_status == "COMPLETE"
        assert not s.loss_reason
        assert not c._external_resources
        counts = s.delivery_counts.sync if kind == "sync" else s.delivery_counts.async_
        assert counts.enqueued.value == 1 and counts.succeeded.value == 1
        assert not other_callbacks
        assert osnap.admitted_counts["score.compute"] == 0
        assert osnap.local_drop_counts["score.compute"].value == 0
        assert not osnap.operations and not osnap.resources
        assert osnap.cardinality_status == "COMPLETE"
    finally:
        c.close(remaining_seconds=0.0)
        other.close(remaining_seconds=0.0)


def test_o1_b03_completed_child_exception_sanitized_in_native_subprocess():
    marker = "O1_REVIEW_UNSANITIZED_CHILD_SENTINEL_"
    script = f"""
import asyncio, json, time
from app.rca import observability as ob
from app.rca import observability_contracts as oc
marker = {marker!r}
async def child():
    raise ValueError(marker * 3000)
async def sink(_):
    asyncio.create_task(child())
    await asyncio.sleep(0)
c = ob.RCAObserver(
    oc.default_observer_config().model_copy(update={{'enabled': True}}),
    async_sink=sink,
)
p = oc.RCAObservationProvenance.model_validate(
    {{k: dict(value=None, reason='not_available') for k in oc.RCAObservationProvenance.model_fields}}
)
with c.operation('score.compute', route='ENGINE_COMPUTE', provenance=p):
    result = 42
deadline = time.monotonic() + 2
while c._deliveries and time.monotonic() < deadline:
    time.sleep(0.002)
c.close()
s = c.snapshot().value
print(json.dumps(dict(
    business_result=result,
    local_cardinality=s.cardinality_status,
    delivered_success=s.delivery_counts.async_.succeeded.value,
    delivered_failure=s.delivery_counts.async_.failed.value,
    failures=len(s.failures),
    loss_reason=list(s.loss_reason),
    owned_thread_completed=all(r.completion == 'COMPLETED' for r in s.resources),
)))
"""
    backend_dir = Path(__file__).resolve().parents[1]
    proc = subprocess.run(
        [sys.executable, "-B", "-c", script],
        cwd=str(backend_dir),
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        timeout=15,
    )
    assert proc.returncode == 0
    assert marker.encode() not in proc.stderr
    assert len(proc.stderr) == 0
    payload = json.loads(proc.stdout.decode("utf-8"))
    assert payload == {
        "business_result": 42,
        "local_cardinality": "COMPLETE",
        "delivered_success": 0,
        "delivered_failure": 1,
        "failures": 0,
        "loss_reason": ["SINK_FAILED"],
        "owned_thread_completed": True,
    }


@pytest.mark.parametrize("case", ["child_task", "call_soon", "asyncgen_finalizer"])
def test_o1_b03_loop_diagnostics_never_format_hostile_exceptions(case):
    class Hostile(Exception):
        def __str__(self):
            raise AssertionError("exception formatter must never be called")

        def __repr__(self):
            raise AssertionError("exception formatter must never be called")

    async def bad_child():
        raise Hostile()

    async def bad_stream():
        try:
            yield b"one"
        finally:
            raise Hostile()

    async def sink(_):
        if case == "child_task":
            asyncio.create_task(bad_child())
            await asyncio.sleep(0)
        elif case == "call_soon":
            loop = asyncio.get_running_loop()

            def boom():
                raise Hostile()

            loop.call_soon(boom)
        else:
            gen = bad_stream()
            await gen.__anext__()

    c = ob.RCAObserver(config(), async_sink=sink)
    with scope(c):
        result = 42
    until(lambda: not c._deliveries)
    c.close()
    s = snapshot(c)
    assert result == 42
    assert s.cardinality_status == "COMPLETE"
    assert not s.failures
    assert s.delivery_counts.async_.succeeded.value == 0
    assert s.delivery_counts.async_.failed.value == 1
    assert "SINK_FAILED" in s.loss_reason
    assert all(r.completion == "COMPLETED" for r in s.resources)


def test_o1_b03_handled_child_exception_still_counts_delivery_succeeded():
    async def bad_child():
        raise ValueError("handled-by-sink")

    async def sink(_):
        task = asyncio.create_task(bad_child())
        try:
            await task
        except ValueError:
            pass

    c = ob.RCAObserver(config(), async_sink=sink)
    with scope(c):
        result = 42
    until(lambda: not c._deliveries)
    c.close()
    s = snapshot(c)
    assert result == 42
    assert s.cardinality_status == "COMPLETE"
    assert s.delivery_counts.async_.succeeded.value == 1
    assert s.delivery_counts.async_.failed.value == 0
    assert not s.loss_reason
    assert all(r.completion == "COMPLETED" for r in s.resources)


@pytest.mark.parametrize(
    "kind", ["call_later", "call_at", "chained_call_soon", "base_call_later_bypass"]
)
def test_o1_r1_b01_leaked_loop_handles_cancelled_between_collectors(kind):
    seen_b: list[bytes] = []
    boom_fired: list[int] = []

    def boom():
        boom_fired.append(1)
        raise ValueError("leaked-handle-from-collector-a")

    async def sink_a(_):
        loop = asyncio.get_running_loop()
        if kind == "call_later":
            loop.call_later(0.02, boom)
        elif kind == "call_at":
            loop.call_at(loop.time() + 0.02, boom)
        elif kind == "chained_call_soon":
            loop.call_soon(lambda: loop.call_soon(lambda: loop.call_soon(boom)))
        else:
            asyncio.BaseEventLoop.call_later(loop, 0.02, boom)

    async def sink_b(raw):
        await asyncio.sleep(0.04)
        seen_b.append(raw)

    ca = ob.RCAObserver(config(), async_sink=sink_a)
    cb = ob.RCAObserver(config(), async_sink=sink_b)
    try:
        with scope(ca):
            pass
        until(lambda: not ca._deliveries)
        with scope(cb):
            pass
        until(lambda: not cb._deliveries)
        ca.close()
        cb.close()
        sb = snapshot(cb)
        assert not boom_fired
        assert len(seen_b) == 1
        assert sb.cardinality_status == "COMPLETE"
        assert sb.delivery_counts.async_.succeeded.value == 1
        assert sb.delivery_counts.async_.failed.value == 0
        assert not sb.loss_reason
        assert all(r.completion == "COMPLETED" for r in sb.resources)
    finally:
        ca.close(remaining_seconds=0.0)
        cb.close(remaining_seconds=0.0)
