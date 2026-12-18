"""RT1 cancellation/shutdown qualification; no infrastructure or held-out run."""

from __future__ import annotations

import asyncio
import copy
import json
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from app.rca import observability as ob
from app.rca import observability_contracts as oc
from app.rca import runtime as rt
from tests import test_rca_observability_contracts as c1
from tests import test_rca_runtime as native

pytest_plugins = ("tests.test_rca_runtime_contracts",)
rig = native.rig
ROOT = Path(__file__).resolve().parents[2]


def cfg(**changes):
    return oc.default_observer_config().model_copy(update={"enabled": True, **changes})


def capture(case, **values):
    print("RT1_CAPTURE " + json.dumps(dict(case=case, **values), sort_keys=True))


def snapshot(observer):
    result = observer.snapshot()
    assert result.value is not None, result.reason
    return result.value


def until(predicate, seconds=3.0):
    end = time.monotonic() + seconds
    while not predicate() and time.monotonic() < end:
        time.sleep(0.002)
    assert predicate()


async def auntil(predicate, seconds=3.0):
    end = asyncio.get_running_loop().time() + seconds
    while not predicate() and asyncio.get_running_loop().time() < end:
        await asyncio.sleep(0.002)
    assert predicate()


@pytest.fixture(autouse=True)
def no_forgotten_observer_workers():
    until(lambda: not ob._REGISTRY.collectors)
    yield
    for observer in tuple(ob._REGISTRY.collectors.values()):
        observer.close(remaining_seconds=0.0)
    until(lambda: not ob._REGISTRY.collectors)
    until(
        lambda: all(
            lane.worker is None or not lane.worker.thread.is_alive()
            for lane in (ob._REGISTRY.sync, ob._REGISTRY.async_)
        )
    )


def runtime(tmp_path, observer=None):
    return rt.ControlledRCARuntime(
        repository=ROOT,
        lock_directory=tmp_path / "locks",
        bootstrap_servers="unused:1",
        worker_config={},
        observer=observer,
    )


async def seed_resource(observer):
    """An actual inert asyncio Task, outside the selected RCA close window."""
    task = asyncio.create_task(asyncio.sleep(60))
    row = oc.RCAResourceOwnershipRecord.model_validate(
        dict(
            schema_version="rca-resource/1.0",
            resource_id=str(uuid4()),
            resource_kind="task",
            owner_id=observer.collector_id,
            operation_id=ob._available(),
            child_id=ob._available(),
            launched_pid=ob._available(),
            worker_pid=ob._available(),
            created_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            cleanup_attempt_count=0,
            stop_attempted=False,
            completion="PENDING",
            availability_reason=None,
        )
    )
    observer.record_resource(row)
    return task, row


async def finish_seed(observer, task, row):
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert task.done()
    observer.record_resource(
        row.model_copy(
            update=dict(
                completion="COMPLETED", stop_attempted=True, cleanup_attempt_count=1
            )
        )
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [False, True])
async def test_actual_close_one_entry_empty_resource_result(tmp_path, enabled):
    observer = ob.RCAObserver(cfg(enabled=enabled))
    coordinator = runtime(tmp_path, observer)
    journal = ["ControlledRCARuntime.close"]
    assert await coordinator.close() is True
    s = snapshot(observer)
    assert s.admitted_counts["runtime.close"] == int(enabled)
    assert sum(s.admitted_counts.values()) == int(enabled)
    if enabled:
        op = s.operations[0]
        assert op.route == "RUNTIME_CLOSE" and op.status == "SUCCESS"
        assert op.business_reason.value == "CLEANUP_COMPLETE"
        assert op.provenance.tenant_id.reason == "not_authenticated"
    capture(
        "actual_close",
        enabled=enabled,
        source_journal=journal,
        retained=s.admitted_counts["runtime.close"],
        native_result=True,
    )
    observer.close(remaining_seconds=0.0)


@pytest.mark.asyncio
@pytest.mark.parametrize("expired", [False, True], ids=["F513-41", "F513-42"])
async def test_runtime_close_never_waits_for_slow_observer_cleanup(tmp_path, expired):
    cleanup_started = threading.Event()
    completed = threading.Event()
    release = threading.Event()

    async def child():
        try:
            await asyncio.sleep(60)
        finally:
            cleanup_started.set()
            if expired:
                while not release.is_set():
                    await asyncio.sleep(0.002)
            else:
                await asyncio.sleep(0.5)
            completed.set()

    async def sink(_):
        asyncio.create_task(child())
        await asyncio.sleep(0)

    observer = ob.RCAObserver(cfg(), async_sink=sink)
    task, seed = await seed_resource(observer)
    try:
        await auntil(cleanup_started.is_set)
        before = snapshot(observer)
        owners = {r.resource_id for r in before.resources}
        coordinator = runtime(tmp_path, observer)
        loop = asyncio.get_running_loop()
        callbacks = []
        loop.call_soon(callbacks.append, "business-loop-turn")
        start = time.perf_counter_ns()
        result = await coordinator.close(
            deadline=loop.time() + (-1 if expired else 0.05)
        )
        elapsed = time.perf_counter_ns() - start
        assert result is True and elapsed < (100_000_000 if expired else 150_000_000)
        assert not callbacks  # no observer await on the business close path
        s = snapshot(observer)
        assert s.admitted_counts["runtime.close"] == 1
        assert sum(s.admitted_counts.values()) == 1
        assert any(r.completion == "PENDING" for r in s.resources)
        assert owners <= {r.resource_id for r in s.resources}
        assert not completed.is_set()
        capture(
            "F513-42" if expired else "F513-41",
            elapsed_ns=elapsed,
            remaining_seconds=0 if expired else 0.05,
            native_result=result,
            runtime_close_records=1,
            retained_owner_ids=sorted(owners),
            cleanup_finished=False,
        )
    finally:
        release.set()
        await finish_seed(observer, task, seed)
        await observer.aclose(remaining_seconds=0.0)
        await auntil(completed.is_set)
        await auntil(lambda: not observer._pending())
    await observer.aclose(remaining_seconds=0.0)
    assert all(r.completion == "COMPLETED" for r in snapshot(observer).resources)


@pytest.mark.asyncio
async def test_F513_43_concurrent_collector_close_retains_one_cleanup_owner():
    entered = threading.Event()
    release = threading.Event()

    async def sink(_):
        entered.set()
        while not release.is_set():
            await asyncio.sleep(0.002)

    observer = ob.RCAObserver(cfg(), async_sink=sink)
    task, seed = await seed_resource(observer)
    try:
        await auntil(entered.is_set)
        handles = dict(observer._workers)
        start = time.perf_counter_ns()
        await asyncio.gather(
            observer.aclose(remaining_seconds=0.02),
            observer.aclose(remaining_seconds=0.02),
        )
        elapsed = time.perf_counter_ns() - start
        assert elapsed < 120_000_000 and handles == observer._workers
        s = snapshot(observer)
        assert s.delivery_counts.async_.timed_out.value == 1
        assert observer.collector_id in ob._REGISTRY.collectors
        assert sum(s.admitted_counts.values()) == 0
        assert all(worker.thread.is_alive() for worker in handles.values())
        capture(
            "F513-43",
            elapsed_ns=elapsed,
            actual_sink_workers=len(handles),
            stable_owner_ids=sorted(handles),
            timed_out_deliveries=1,
            domain_operation_count=0,
        )
    finally:
        release.set()
        await finish_seed(observer, task, seed)
        await auntil(lambda: not observer._pending())
        observer.close(remaining_seconds=0.0)
    assert all(r.completion == "COMPLETED" for r in snapshot(observer).resources)


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["collector", "delivery", "registry"])
@pytest.mark.parametrize("kind", ["sync", "async"])
async def test_expired_observer_close_is_nonblocking_under_lock_contention(
    target, kind
):
    observer = ob.RCAObserver(cfg())
    lock = (
        observer._lock
        if target == "collector"
        else observer._delivery_lock
        if target == "delivery"
        else ob._REGISTRY.lock
    )
    held = threading.Event()
    release = threading.Event()

    def hold():
        with lock:
            held.set()
            release.wait(2)

    thread = threading.Thread(target=hold)
    thread.start()
    assert held.wait(1)
    try:
        start = time.perf_counter_ns()
        if kind == "sync":
            observer.close(remaining_seconds=0.0)
        else:
            await observer.aclose(remaining_seconds=0.0)
        elapsed = time.perf_counter_ns() - start
        assert elapsed < 100_000_000
        capture("expired_lock", target=target, kind=kind, elapsed_ns=elapsed)
    finally:
        release.set()
        thread.join(2)
        observer.close(remaining_seconds=0.0)


@pytest.mark.asyncio
async def test_close_hook_retains_local_record_when_delivery_accounting_contended(
    tmp_path,
):
    observer = ob.RCAObserver(cfg(), sync_sink=lambda _: None)
    coordinator = runtime(tmp_path, observer)
    held = threading.Event()
    release = threading.Event()

    def hold():
        with observer._delivery_lock:
            held.set()
            release.wait(2)

    thread = threading.Thread(target=hold)
    thread.start()
    assert held.wait(1)
    try:
        start = time.perf_counter_ns()
        assert await coordinator.close(deadline=asyncio.get_running_loop().time() - 1)
        elapsed = time.perf_counter_ns() - start
        assert elapsed < 100_000_000
    finally:
        release.set()
        thread.join(2)
    s = snapshot(observer)
    assert (
        s.admitted_counts["runtime.close"] == 1 and s.cardinality_status == "INCOMPLETE"
    )
    assert s.delivery_counts.sync.dropped.reason == "not_measured"
    assert "LOCK_CONTENTION" in s.loss_reason
    observer.close(remaining_seconds=0.0)


@pytest.mark.asyncio
@pytest.mark.parametrize("observed", [False, True])
async def test_native_slow_stop_pending_handles_and_lock_are_preserved(
    tmp_path, observed
):
    observer = ob.RCAObserver(cfg()) if observed else None
    coordinator = runtime(tmp_path, observer)
    entered = asyncio.Event()
    cleaned = asyncio.Event()
    effects = []

    class Slow:
        async def close(self):
            if cleaned.is_set():
                return
            effects.append("begin-close")
            entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await asyncio.sleep(0.5)
                cleaned.set()
                effects.append("cleanup-complete")

    class Lock:
        async def close(self):
            effects.append("lock-close")

    worker = Slow()
    lock = Lock()
    coordinator.resources = [
        rt.OwnedResource("invocation_lock", lock),
        rt.OwnedResource("delivery_worker", worker),
    ]
    try:
        start = time.perf_counter_ns()
        result = await coordinator.close(
            deadline=asyncio.get_running_loop().time() + 0.05
        )
        elapsed = time.perf_counter_ns() - start
        assert result is False and elapsed < 150_000_000
        assert entered.is_set() and coordinator.pending
        assert (
            coordinator.resources[1].handle is worker
            and not coordinator.resources[0].closed
        )
        assert "lock-close" not in effects
        if observer:
            s = snapshot(observer)
            assert s.admitted_counts["runtime.close"] == 1
            assert s.operations[0].business_reason.value == "CLEANUP_PENDING"
        capture(
            "native_slow_stop",
            observed=observed,
            result=result,
            elapsed_ns=elapsed,
            retained_resources=[r.name for r in coordinator.resources if not r.closed],
            stop_effects=list(effects),
        )
    finally:
        await asyncio.gather(
            *(p.task for p in coordinator.pending), return_exceptions=True
        )
        await asyncio.sleep(0)
        assert await coordinator.close()
        if observer:
            observer.close(remaining_seconds=0.0)
    assert effects == ["begin-close", "cleanup-complete", "lock-close"]


@pytest.mark.asyncio
async def test_two_actual_close_calls_do_not_launch_duplicate_resource_cleanup(
    tmp_path,
):
    observer = ob.RCAObserver(cfg())
    coordinator = runtime(tmp_path, observer)
    release = asyncio.Event()
    calls = []

    class Handle:
        async def close(self):
            calls.append(1)
            try:
                await release.wait()
            except asyncio.CancelledError:
                await release.wait()

    handle = Handle()
    coordinator.resources = [rt.OwnedResource("consumer", handle)]
    try:
        deadline = asyncio.get_running_loop().time() + 0.02
        assert await asyncio.gather(
            coordinator.close(deadline=deadline), coordinator.close(deadline=deadline)
        ) == [False, False]
        assert len(calls) == 1 and len(coordinator.pending) == 1
        assert snapshot(observer).admitted_counts["runtime.close"] == 2
    finally:
        release.set()
        await asyncio.gather(
            *(p.task for p in coordinator.pending), return_exceptions=True
        )
        await asyncio.sleep(0)
        await coordinator.close()
        observer.close(remaining_seconds=0.0)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["disabled", "sync_raise", "async_raise", "saturated"])
async def test_sink_variants_do_not_change_native_close_result_or_order(tmp_path, mode):
    def bad(_):
        raise ValueError("private sink data")

    async def abad(_):
        raise asyncio.CancelledError("sink only")

    observer = ob.RCAObserver(
        cfg(
            enabled=mode != "disabled",
            max_pending_bytes_per_sink=1 if mode == "saturated" else 1048576,
        ),
        sync_sink=bad if mode in ("sync_raise", "saturated") else None,
        async_sink=abad if mode == "async_raise" else None,
    )
    coordinator = runtime(tmp_path, observer)
    trace = []

    class Handle:
        def __init__(self, name):
            self.name = name

        async def close(self):
            trace.append(self.name)

    coordinator.resources = [
        rt.OwnedResource("invocation_lock", Handle("lock")),
        rt.OwnedResource("consumer", Handle("consumer")),
    ]
    assert await coordinator.close() is True
    assert trace == ["consumer", "lock"]
    assert all(r.closed for r in coordinator.resources)
    await observer.aclose()
    s = snapshot(observer)
    assert s.admitted_counts["runtime.close"] == int(mode != "disabled")
    capture("sink_close_variant", mode=mode, native_trace=trace, result=True)


@pytest.mark.asyncio
async def test_business_exception_and_cause_identity_through_cancelled_sink():
    async def sink(_):
        raise asyncio.CancelledError("sink only")

    observer = ob.RCAObserver(cfg(), async_sink=sink)
    cause = ValueError("native cause")
    original = asyncio.CancelledError("native cancellation")
    # Synthetic collector boundary only; no native runtime.delivery coverage claim.
    with pytest.raises(asyncio.CancelledError) as caught:
        async with observer.operation(
            "runtime.delivery",
            route="RUNTIME_DELIVERY",
            provenance=ob.default_unauthenticated_provenance(),
        ):
            raise original from cause
    assert caught.value is original and caught.value.__cause__ is cause
    await observer.aclose()
    s = snapshot(observer)
    assert (
        s.operations[0].status == "CANCELLED"
        and s.failures[0].failure_code == "CANCELLED"
    )


@pytest.mark.asyncio
async def test_cancellation_before_business_entry_has_no_fictitious_span(tmp_path):
    observer = ob.RCAObserver(cfg())
    coordinator = runtime(tmp_path, observer)
    task = asyncio.create_task(coordinator.close())
    task.cancel("before entry")
    with pytest.raises(asyncio.CancelledError) as caught:
        await task
    assert caught.value.args == ("before entry",)
    assert sum(snapshot(observer).admitted_counts.values()) == 0
    observer.close(remaining_seconds=0.0)


@pytest.mark.asyncio
async def test_cancelled_collector_drain_preserves_business_task_and_handle():
    entered = threading.Event()
    release = threading.Event()

    async def sink(_):
        entered.set()
        while not release.is_set():
            await asyncio.sleep(0.002)

    observer = ob.RCAObserver(cfg(), async_sink=sink)
    task, row = await seed_resource(observer)
    try:
        await auntil(entered.is_set)
        closer = asyncio.create_task(observer.aclose())
        await asyncio.sleep(0.005)
        closer.cancel("observer only")
        with pytest.raises(asyncio.CancelledError) as caught:
            await closer
        assert caught.value.args == ("observer only",)
        assert not task.cancelled() and not task.done()
        assert observer.collector_id in ob._REGISTRY.collectors
    finally:
        release.set()
        await finish_seed(observer, task, row)
        await auntil(lambda: not observer._pending())
        observer.close(remaining_seconds=0.0)


@pytest.mark.asyncio
async def test_actual_run_cancellation_preserves_native_resources_and_close_scope(
    rig, monkeypatch
):
    observer = ob.RCAObserver(cfg())
    entered = asyncio.Event()
    original = rt.IsolatedDeliveryWorker

    class Worker(original):
        async def start(self):
            entered.set()
            await asyncio.Event().wait()

    monkeypatch.setattr(rt, "IsolatedDeliveryWorker", Worker)
    task = asyncio.create_task(
        rig.runtime.run(rig.plan, observer=observer, **rig.args())
    )
    await entered.wait()
    task.cancel("native runtime")
    with pytest.raises(asyncio.CancelledError) as caught:
        await task
    assert caught.value.args == ("native runtime",)
    assert rig.state.worker.closed and all(r.closed for r in rig.runtime.resources)
    assert not rig.runtime.pending and not rig.runtime._running
    s = snapshot(observer)
    assert s.admitted_counts["runtime.close"] == 1
    assert s.operations[-1].provenance.tenant_id.value == str(
        rig.plan.trusted_tenant_id
    )
    assert s.operations[-1].provenance.run_id.value == str(rig.plan.invocation_id)
    observer.close(remaining_seconds=0.0)


@pytest.mark.asyncio
async def test_actual_delivery_worker_process_is_killed_and_owned_lock_closes(
    tmp_path, plan
):
    observer = ob.RCAObserver(cfg())
    coordinator = runtime(tmp_path, observer)
    worker = rt.IsolatedDeliveryWorker(ROOT, {}, plan, rt.measure_source_bundle(ROOT))
    process = await asyncio.create_subprocess_exec(
        getattr(sys, "_base_executable", sys.executable),
        "-I",
        "-B",
        "-c",
        "import json,os,time;print(json.dumps(dict(pid=os.getpid())),flush=True);time.sleep(30)",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    hello = json.loads(await process.stdout.readline())
    assert hello["pid"] == process.pid
    worker.process = process
    lock = rt.InvocationLock(tmp_path / "real-lock", plan)
    await lock.start()
    coordinator.resources = [
        rt.OwnedResource("invocation_lock", lock),
        rt.OwnedResource("delivery_worker", worker),
    ]
    try:
        assert await coordinator.close(deadline=asyncio.get_running_loop().time() + 2)
        assert (
            process.returncode is not None
            and worker.process is None
            and lock.handle is None
        )
        capture(
            "native_process_termination",
            launched_pid=process.pid,
            returncode=process.returncode,
            worker_handle_cleared_after_exit=True,
            lock_released=True,
        )
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
        await worker.close()
        await lock.close()
        observer.close(remaining_seconds=0.0)


@pytest.fixture
def inert_native_process():
    child_id = "inert-" + uuid4().hex
    owner = str(uuid4())
    child = subprocess.Popen(
        [
            getattr(sys, "_base_executable", sys.executable),
            "-I",
            "-B",
            "-u",
            "-c",
            "import json,os,sys,time;print(json.dumps(dict(pid=os.getpid(),child_id=sys.argv[1])),flush=True);time.sleep(30)",
            child_id,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        hello = json.loads(child.stdout.readline())
        assert hello == dict(pid=child.pid, child_id=child_id)
        child.terminate()
        child.wait(timeout=3)
        assert child.returncode is not None
        row = oc.RCAResourceOwnershipRecord.model_validate(
            dict(
                schema_version="rca-resource/1.0",
                resource_id=str(uuid4()),
                resource_kind="business_worker",
                owner_id=owner,
                operation_id=ob._available(),
                child_id=ob._available(child_id),
                launched_pid=ob._available(child.pid),
                worker_pid=ob._available(hello["pid"]),
                created_at=datetime.now(timezone.utc)
                .isoformat()
                .replace("+00:00", "Z"),
                cleanup_attempt_count=1,
                stop_attempted=True,
                completion="COMPLETED",
                availability_reason=None,
            )
        )
        capture(
            "inert_native_owner",
            child_id=child_id,
            launched_pid=child.pid,
            worker_pid=hello["pid"],
            returncode=child.returncode,
            domain_operation_count=0,
        )
        yield row
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=3)
        child.stdout.close()
        child.stderr.close()


@pytest.mark.parametrize(
    "mutation",
    ["missing", "foreign_child", "pid_zero", "duplicate"],
    ids=["F513-44-empty", "F513-44-foreign", "F513-44-pid0", "F513-44-duplicate"],
)
def test_F513_44_independent_native_owner_rejects_forged_completeness(
    inert_native_process, mutation
):
    native_owner = inert_native_process
    native_payload = json.loads(oc.serialize_observation_contract(native_owner))
    actual_payload = c1._snapshot(resources=[native_payload])
    valid, expected = c1._bound_ledger(actual_payload)
    assert oc.validate_reproducibility_bindings(valid, **expected) == valid
    changed = copy.deepcopy(actual_payload)
    if mutation == "missing":
        changed = c1._snapshot(resources=[])
    elif mutation == "foreign_child":
        foreign = copy.deepcopy(native_payload)
        foreign["child_id"] = dict(value="foreign-child", reason=None)
        changed = c1._snapshot(resources=[foreign])
    elif mutation == "pid_zero":
        foreign = copy.deepcopy(native_payload)
        foreign["launched_pid"] = dict(value=0, reason=None)
        changed = c1._snapshot(resources=[foreign])
    else:
        changed = c1._snapshot(resources=[native_payload, native_payload])
    with pytest.raises(oc.ObservationContractError):
        forged, args = c1._bound_ledger(changed)
        args["expected_resources"] = expected["expected_resources"]
        args["expected_cleanup"] = expected["expected_cleanup"]
        oc.validate_reproducibility_bindings(forged, **args)
    capture(
        "F513-44",
        mutation=mutation,
        rejected=True,
        actual_owned_pid=native_owner.launched_pid.value,
    )


def test_F513_44_zero_launch_is_a_valid_complete_cleanup_control():
    value, expected = c1._bound_ledger(c1._snapshot(resources=[]))
    assert oc.validate_reproducibility_bindings(value, **expected) == value
    assert value.cleanup_summary.left.expected_started.value == 0
    capture("F513-44-zero-launch", actual_launches=0, cleanup_complete=True)
