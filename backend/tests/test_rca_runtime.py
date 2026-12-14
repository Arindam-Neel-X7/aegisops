"""RT1 coordinator qualification without a real incident-to-RCA invocation.

Broker/SQL readiness are simulated here. Native subprocess and OS-lock controls
are real; infrastructure delivery qualification remains T1/I1 work.
"""

from __future__ import annotations

import asyncio
from dataclasses import replace
from contextlib import asynccontextmanager
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.rca import runtime as rt
from app.rca import runtime_contracts as rc
from app.rca.identity import derive_request_id
from app.rca.models import DeliveryRequestIdentity, AnalysisStatus
from app.rca.read_contracts import (
    ReadAuthorizationContext,
    ReadCapability,
    ReadPrincipalKind,
    ReadTrustMechanism,
)

pytest_plugins = ("tests.test_rca_runtime_contracts",)

ROOT = Path(__file__).resolve().parents[2]


def sha(value):
    return hashlib.sha256(value).hexdigest()


def record_result(pin, outcome=rc.DeliveryOutcome.COMMITTED_RESULT, **changes):
    terminal = outcome in rc.SETTLEABLE_OUTCOMES
    value = dict(
        coordinate=pin.coordinate,
        outcome=outcome,
        request_id=derive_request_id(
            DeliveryRequestIdentity(
                tenant_id=pin.source.tenant_id,
                environment=pin.source.environment,
                publication_event_id=pin.publication_event_id,
            )
        ),
        analysis_id=uuid4() if terminal else None,
        generation=1 if terminal else None,
        result_fingerprint="1" * 64 if terminal else None,
        terminal_analysis_status=AnalysisStatus.FAILED
        if outcome is rc.DeliveryOutcome.TERMINAL_FAILED_COMMITTED
        else AnalysisStatus.COMPLETE
        if terminal
        else None,
        offset_commit_eligible=terminal,
    )
    value.update(changes)
    return rc.RuntimeDeliveryResult(**value)


@pytest.fixture
def rig(plan, wire, tmp_path, monkeypatch):
    bundle = rt.measure_source_bundle(ROOT)
    auth = ReadAuthorizationContext(
        principal_id="controlled-operator",
        principal_kind=ReadPrincipalKind.OPERATOR_CONTROLLED,
        trusted_tenant_id=plan.trusted_tenant_id,
        trusted_environment=plan.trusted_environment,
        allowed_capabilities=tuple(
            sorted(
                (
                    ReadCapability.RCA_READ_HISTORY,
                    ReadCapability.RCA_EXPORT_PHASE6_HANDOFF,
                ),
                key=lambda x: x.value,
            )
        ),
        authorization_ref="rt1-fixture",
        authorized=True,
        source_trust_mechanism=ReadTrustMechanism.OPERATOR_VALIDATED_RUNTIME,
    )
    state = SimpleNamespace(
        rows=[
            SimpleNamespace(
                topic=wire.coordinate.topic,
                partition=wire.coordinate.partition,
                offset=wire.coordinate.offset,
                key=wire.key,
                value=wire.value,
                headers=list(wire.headers),
            )
        ],
        events=[],
        commits=[],
        commit_failures=0,
        worker_outcome=rc.DeliveryOutcome.COMMITTED_RESULT,
        readiness=True,
        worker_error=None,
        start_error=None,
        close_failure=False,
        delay=0,
        result_mutator=None,
    )

    class Broker:
        def __init__(self, *args):
            self.closed = False
            state.broker = self

        async def start(self, p):
            state.events.append("broker_start")
            if state.start_error:
                raise state.start_error
            return p.start_offset

        async def poll(self, timeout_ms):
            state.events.append("poll")
            if state.rows:
                return state.rows.pop(0)
            await asyncio.sleep(timeout_ms / 1000)
            return None

        async def commit(self, target):
            state.events.append("commit")
            state.commits.append(target)
            if state.commit_failures:
                state.commit_failures -= 1
                raise RuntimeError("private failure must not leak")

        async def close(self):
            state.events.append("broker_close")
            self.closed = True

    class Worker:
        def __init__(self, *args):
            self.progress = {}
            self._sequence = 0
            self.closed = False
            state.worker = self

        async def start(self):
            state.events.append("worker_start")

        async def check_readiness(self):
            state.events.append("readiness")
            return dict(status="PASS" if state.readiness else "FAIL")

        async def execute(self, record, pin, descriptor):
            state.events.append("execute")
            if state.delay:
                await asyncio.sleep(state.delay)
            if state.worker_error:
                raise state.worker_error
            result = record_result(pin, state.worker_outcome)
            return state.result_mutator(result) if state.result_mutator else result

        async def close(self):
            state.events.append("worker_close")
            if state.close_failure:
                raise RuntimeError("close failed")
            self.closed = True

    monkeypatch.setattr(rt, "KafkaBroker", Broker)
    monkeypatch.setattr(rt, "IsolatedDeliveryWorker", Worker)
    runtime = rt.ControlledRCARuntime(
        repository=ROOT,
        lock_directory=tmp_path / "locks",
        bootstrap_servers="unreachable:1",
        worker_config=dict(read_auth=auth.model_dump(mode="json")),
    )

    def arguments(p=plan, b=bundle):
        authority = rc.TrustedRuntimeAuthority(
            operator_id="controlled-operator",
            tenant_id=p.trusted_tenant_id,
            environment=p.trusted_environment,
            host_id=p.host_id,
            cluster_id=p.cluster_id,
            consumer_group=p.consumer_group,
            expected_plan_sha256=sha(rc.serialize_runtime_contract(p)),
            expected_executor_bundle_sha256=sha(rc.serialize_runtime_contract(b)),
        )
        return dict(
            authority=authority,
            authorization_verifier=lambda _: True,
            read_authorization_verifier=lambda a, c: a == auth
            and c in auth.allowed_capabilities,
            bundle=b,
            descriptors={d.coordinate.offset: {} for d in p.deliveries},
            actual_host_id=p.host_id,
        )

    return SimpleNamespace(
        runtime=runtime,
        state=state,
        plan=plan,
        bundle=bundle,
        args=arguments,
        auth=auth,
        tmp=tmp_path,
    )


@pytest.mark.asyncio
async def test_serial_order_durable_outcome_precedes_commit_and_resources_close(rig):
    run = await rig.runtime.run(rig.plan, **rig.args())
    assert run.result.status == "COMPLETE" and run.result.confirmed_next_offset == 101
    assert (
        rig.state.events.index("readiness")
        < rig.state.events.index("broker_start")
        < rig.state.events.index("execute")
        < rig.state.events.index("commit")
    )
    assert run.result.cleanup_complete and run.counters_finalized
    assert all(r.stop_attempted and r.closed for r in run.result.resources)
    assert all("private" not in str(x) for x in run.observations)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcome", sorted(rc.SETTLEABLE_OUTCOMES, key=lambda x: x.value)
)
async def test_only_closed_terminal_set_is_settleable(rig, outcome):
    rig.state.worker_outcome = outcome
    run = await rig.runtime.run(rig.plan, **rig.args())
    assert run.result.status == "COMPLETE" and rig.state.commits == [101]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcome",
    [
        x
        for x in rc.DeliveryOutcome
        if x not in rc.SETTLEABLE_OUTCOMES
        and x is not rc.DeliveryOutcome.OFFSET_COMMIT_UNCERTAIN
    ],
)
async def test_unsettled_worker_outcomes_never_commit(rig, outcome):
    rig.state.worker_outcome = outcome
    run = await rig.runtime.run(rig.plan, **rig.args())
    assert (
        run.result.status != "COMPLETE"
        and rig.state.commits == []
        and run.result.confirmed_next_offset == 100
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reason",
    [
        rc.RuntimeReason.RESTART_BINDING_MISSING,
        rc.RuntimeReason.RESTART_BINDING_CONFLICT,
        rc.RuntimeReason.CLAIM_LOST,
        rc.RuntimeReason.INVOCATION_OWNERSHIP_DENIED,
    ],
)
async def test_native_worker_error_preserves_restart_and_ownership_disposition(
    rig, reason
):
    rig.state.worker_error = rc.RuntimeContractError(reason)
    run = await rig.runtime.run(rig.plan, **rig.args())
    assert run.result.deliveries[0].outcome is rc.DeliveryOutcome(reason.value)
    assert run.result.deliveries[0].failure.reason is reason
    assert not rig.state.commits and run.result.cleanup_complete


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field",
    [
        "operator_id",
        "tenant_id",
        "environment",
        "host_id",
        "cluster_id",
        "consumer_group",
        "expected_plan_sha256",
        "expected_executor_bundle_sha256",
    ],
)
async def test_authority_rejects_before_any_acquisition(rig, field):
    args = rig.args()
    value = (
        uuid4()
        if field == "tenant_id"
        else "0" * 64
        if field.endswith("sha256")
        else "wrong-authority"
    )
    args["authority"] = replace(args["authority"], **{field: value})
    if field == "operator_id":
        args["authorization_verifier"] = lambda _: False
    with pytest.raises(rc.RuntimeContractError):
        await rig.runtime.run(rig.plan, **args)
    assert rig.state.events == [] and not rig.runtime.resources


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutation", ["scope", "principal", "denied", "descriptor", "source"]
)
async def test_read_auth_and_source_and_descriptor_fail_before_start(rig, mutation):
    args = rig.args()
    if mutation == "scope":
        rig.runtime.worker_config["read_auth"] = {
            **rig.auth.model_dump(mode="json"),
            "trusted_environment": "wrong",
        }
    elif mutation == "principal":
        rig.runtime.worker_config["read_auth"] = {
            **rig.auth.model_dump(mode="json"),
            "principal_id": "wrong",
        }
    elif mutation == "denied":
        args["read_authorization_verifier"] = lambda *_: False
    elif mutation == "descriptor":
        args["descriptors"] = {}
    else:
        args["bundle"] = rc.RuntimeSourceBundle(files=(rig.bundle.files[0],))
    with pytest.raises(Exception):
        await rig.runtime.run(rig.plan, **args)
    assert rig.state.events == []


@pytest.mark.asyncio
async def test_readiness_failure_never_starts_consumer(rig):
    rig.state.readiness = False
    run = await rig.runtime.run(rig.plan, **rig.args())
    assert (
        run.result.status == "STARTUP_FAILED" and "broker_start" not in rig.state.events
    )
    assert (
        run.result.cleanup_complete
        and run.observations[-1]["failure"]["reason"] == "READINESS_REJECTED"
    )


@pytest.mark.asyncio
async def test_partial_consumer_start_failure_still_gets_stop_attempt(rig):
    rig.state.start_error = RuntimeError("postgres://private@host/db")
    run = await rig.runtime.run(rig.plan, **rig.args())
    assert (
        run.result.status == "STARTUP_FAILED"
        and rig.state.broker.closed
        and rig.state.worker.closed
    )
    assert "private" not in str(run)


@pytest.mark.asyncio
async def test_failed_cleanup_retains_handle_lock_and_repeated_close(rig):
    rig.state.close_failure = True
    run = await rig.runtime.run(rig.plan, **rig.args())
    assert run.result.status == "STOPPED_CLEANUP_PENDING"
    assert rig.runtime.resources[0].handle.handle is not None
    with pytest.raises(rc.RuntimeContractError) as error:
        await rig.runtime.run(rig.plan, **rig.args())
    assert error.value.reason is rc.RuntimeReason.CLEANUP_PENDING
    rig.state.close_failure = False
    assert await rig.runtime.close() and rig.state.worker.closed
    assert all(r.closed for r in rig.runtime.resources)


@pytest.mark.asyncio
@pytest.mark.parametrize("failures", [1, 2])
async def test_commit_retry_bound_and_uncertainty_preserve_durable_result(
    rig, failures
):
    rig.state.commit_failures = failures
    run = await rig.runtime.run(rig.plan, **rig.args())
    assert len(rig.state.commits) == 2
    if failures == 1:
        assert (
            run.result.status == "COMPLETE" and run.result.confirmed_next_offset == 101
        )
    else:
        result = run.result.deliveries[0]
        assert result.outcome is rc.DeliveryOutcome.OFFSET_COMMIT_UNCERTAIN
        assert (
            result.result_fingerprint == "1" * 64
            and run.result.confirmed_next_offset == 100
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field,value",
    [
        ("value", b"changed"),
        ("key", None),
        ("headers", []),
        ("partition", 2),
        ("offset", 99),
        ("topic", "wrong"),
    ],
    ids=["value", "null-key", "headers", "partition", "offset", "topic"],
)
async def test_original_wire_and_coordinate_poison_never_settles(rig, field, value):
    setattr(rig.state.rows[0], field, value)
    run = await rig.runtime.run(rig.plan, **rig.args())
    assert run.result.status != "COMPLETE" and not rig.state.commits
    assert "execute" not in rig.state.events and run.result.cleanup_complete


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field,value",
    [
        ("request_id", uuid4()),
        ("offset_commit_eligible", False),
        ("generation", True),
        ("result_fingerprint", "broken"),
    ],
    ids=["wrong-request", "eligibility", "boolean-generation", "fingerprint"],
)
async def test_native_result_mutations_are_not_laundered_before_commit(
    rig, field, value
):
    rig.state.result_mutator = lambda result: result.model_copy(update={field: value})
    run = await rig.runtime.run(rig.plan, **rig.args())
    assert run.result.status != "COMPLETE" and not rig.state.commits


@pytest.mark.asyncio
async def test_observed_compacted_gaps_commit_only_processed_prefix(rig):
    pin = rig.plan.deliveries[0]
    second = pin.model_copy(
        update={"coordinate": rc.RuntimeCoordinate(partition=0, offset=104)}
    )
    plan = rig.plan.model_copy(
        update={"deliveries": (pin, second), "end_offset_exclusive": 105}
    )
    row = rig.state.rows[0]
    rig.state.rows.append(SimpleNamespace(**{**vars(row), "offset": 104}))
    run = await rig.runtime.run(plan, **rig.args(plan))
    assert run.result.status == "COMPLETE" and rig.state.commits == [101, 105]


@pytest.mark.asyncio
async def test_second_record_failure_does_not_cross_first_confirmed_position(rig):
    pin = rig.plan.deliveries[0]
    second = pin.model_copy(
        update={"coordinate": rc.RuntimeCoordinate(partition=0, offset=101)}
    )
    plan = rig.plan.model_copy(
        update={"deliveries": (pin, second), "end_offset_exclusive": 102}
    )
    row = rig.state.rows[0]
    rig.state.rows.append(
        SimpleNamespace(**{**vars(row), "offset": 101, "value": b"poison"})
    )
    run = await rig.runtime.run(plan, **rig.args(plan))
    assert rig.state.commits == [101] and run.result.confirmed_next_offset == 101
    assert (
        len(run.result.deliveries) == 2
        and not run.result.deliveries[-1].offset_commit_eligible
    )


@pytest.mark.asyncio
async def test_deadline_does_not_wait_for_cancellation_bookkeeping():
    pending = []
    release = asyncio.Event()

    async def operation():
        try:
            await asyncio.sleep(60)
        finally:
            await release.wait()

    start = time.monotonic()
    with pytest.raises(rc.RuntimeContractError):
        await rt.await_before_deadline(
            operation(),
            deadline=asyncio.get_running_loop().time() + 0.02,
            pending=pending,
            name="owned",
        )
    assert time.monotonic() - start < 0.2 and len(pending) == 1
    release.set()
    await asyncio.gather(*(p.task for p in pending), return_exceptions=True)
    await asyncio.sleep(0)
    assert pending == []


@pytest.mark.asyncio
async def test_await_helper_preserves_business_exception_identity():
    original = RuntimeError("fixed business exception")

    async def operation():
        raise original

    with pytest.raises(RuntimeError) as result:
        await rt.await_before_deadline(
            operation(),
            deadline=asyncio.get_running_loop().time() + 1,
            pending=[],
            name="test",
        )
    assert result.value is original


@pytest.mark.asyncio
async def test_per_delivery_deadline_stops_without_offset_commit(rig):
    limits = rc.RuntimeLimits(
        invocation_deadline_seconds=7,
        readiness_max_seconds=1,
        per_delivery_deadline_seconds=1,
        provider_query_budget_seconds=1,
        offset_commit_total_timeout_seconds=1,
    )
    plan = rig.plan.model_copy(update={"limits": limits})
    rig.state.delay = 5
    tick = time.monotonic()
    run = await rig.runtime.run(plan, **rig.args(plan))
    assert time.monotonic() - tick < 3
    assert (
        run.result.status == "DEADLINE_EXCEEDED"
        and not rig.state.commits
        and run.result.cleanup_complete
    )


@pytest.mark.asyncio
async def test_real_same_host_lock_excludes_second_owner_and_releases(plan, tmp_path):
    first = rt.InvocationLock(tmp_path, plan)
    second = rt.InvocationLock(tmp_path, plan)
    await first.start()
    with pytest.raises(rc.RuntimeContractError):
        await second.start()
    await first.close()
    await second.start()
    await second.close()
    assert first.path.exists() and first.path == second.path


def test_worker_resource_contract_and_duplicate_rejection():
    state = rc.RuntimeResourceState(
        name="delivery_worker", acquired=True, stop_attempted=True, closed=False
    )
    assert (
        rc.deserialize_runtime_contract(
            rc.serialize_runtime_contract(state), rc.RuntimeResourceState
        )
        == state
    )
    with pytest.raises(Exception):
        rc.RuntimeResourceState(
            name="delivery_worker", acquired=False, stop_attempted=True, closed=True
        )


@pytest.mark.parametrize(
    "raw", [b'{"a":1,"a":2}', b'{"x":NaN}', b"[]", b"null", b"no-json"]
)
def test_ipc_rejects_duplicate_nonfinite_or_nonobject_payloads(raw):
    with pytest.raises(rc.RuntimeContractError):
        rt._decode(raw)


def test_source_bundle_is_complete_and_mutation_sensitive(tmp_path):
    root = tmp_path / "repository"
    path = root / "backend/app/rca"
    path.mkdir(parents=True)
    (path / "runtime.py").write_text("value=1\n")
    (path / "engine.py").write_text("value=2\n")
    bundle = rt.measure_source_bundle(root)
    assert len(bundle.files) == 2
    rt.validate_source_bundle(root, bundle)
    (path / "engine.py").write_text("value=3\n")
    with pytest.raises(rc.RuntimeContractError):
        rt.validate_source_bundle(root, bundle)


@pytest.mark.asyncio
async def test_worker_progress_sequence_is_closed_and_bounded():
    worker = object.__new__(rt.IsolatedDeliveryWorker)
    worker._sequence = 0
    worker.progress = {}
    worker._progress(dict(sequence=1, kind="CONTEXT"))
    with pytest.raises(rc.RuntimeContractError):
        worker._progress(dict(sequence=1, kind="CONTEXT"))
    with pytest.raises(rc.RuntimeContractError):
        worker._progress(dict(sequence=2, kind="SECRET"))


@pytest.mark.asyncio
async def test_cumulative_wire_overrun_retains_actual_measurement_and_cleanup(rig):
    limits = rc.RuntimeLimits(max_cumulative_wire_bytes=1)
    altered = rig.plan.model_copy(update={"limits": limits})
    with pytest.raises(rc.RuntimeContractError) as caught:
        await rig.runtime.run(altered, **rig.args(altered))
    assert caught.value.reason is rc.RuntimeReason.LIMIT_EXCEEDED
    diagnostics = caught.value.execution_diagnostics
    assert diagnostics["wire_bytes_consumed"] > 1
    assert diagnostics["confirmed_next_offset"] == 100
    assert diagnostics["cleanup_complete"] and not rig.state.commits
    assert "execute" not in rig.state.events


def native_capture(name, **values):
    root = os.environ.get("AEGISOPS_RT1_CAPTURE_DIR")
    if root:
        destination = Path(root)
        destination.mkdir(parents=True, exist_ok=True)
        (destination / (name + ".json")).write_text(
            json.dumps(values, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )


def read_auth(plan):
    return ReadAuthorizationContext(
        principal_id="controlled-operator",
        principal_kind=ReadPrincipalKind.OPERATOR_CONTROLLED,
        trusted_tenant_id=plan.trusted_tenant_id,
        trusted_environment=plan.trusted_environment,
        allowed_capabilities=tuple(
            sorted(
                (
                    ReadCapability.RCA_READ_HISTORY,
                    ReadCapability.RCA_EXPORT_PHASE6_HANDOFF,
                ),
                key=lambda x: x.value,
            )
        ),
        authorization_ref="native-rt1-qualification",
        authorized=True,
        source_trust_mechanism=ReadTrustMechanism.OPERATOR_VALIDATED_RUNTIME,
    )


@pytest.mark.asyncio
async def test_native_worker_initializes_without_connecting_to_unreachable_database(
    plan,
):
    bundle = rt.measure_source_bundle(ROOT)
    config = dict(
        postgres_url="postgresql+asyncpg://unused:unused@127.0.0.1:1/unused",
        read_postgres_url="postgresql+asyncpg://unused:unused@127.0.0.1:1/unused",
        read_auth=read_auth(plan).model_dump(mode="json"),
    )
    worker = rt.IsolatedDeliveryWorker(ROOT, config, plan, bundle)
    started = datetime.now(timezone.utc).isoformat()
    tick = time.monotonic()
    process = None
    try:
        await asyncio.wait_for(worker.start(), timeout=35)
        process = worker.process
        assert process is not None and process.returncode is None
        assert worker.progress == {}
    finally:
        await asyncio.wait_for(worker.close(), timeout=5)
    assert process is not None and process.returncode is not None
    native_capture(
        "worker_initialize",
        started_utc=started,
        ended_utc=datetime.now(timezone.utc).isoformat(),
        elapsed_seconds=time.monotonic() - tick,
        child_pid=process.pid,
        child_exit=process.returncode,
        context_queries=0,
        computation_invocations=0,
        readiness_invoked=False,
        delivery_invoked=False,
        process_reaped=worker.process is None,
    )


@pytest.mark.asyncio
async def test_native_uncooperative_worker_is_killed_reaped_and_progress_retained(plan):
    worker = rt.IsolatedDeliveryWorker(ROOT, {}, plan, rt.measure_source_bundle(ROOT))
    code = 'import sys; print(\'{"event":"PROGRESS","sequence":1,"kind":"CONTEXT"}\',flush=True)\nwhile True: pass'
    process = await asyncio.create_subprocess_exec(
        sys._base_executable,
        "-I",
        "-B",
        "-c",
        code,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    worker.process = process
    worker.stderr_task = asyncio.create_task(worker._discard_stderr())
    line = await asyncio.wait_for(process.stdout.readline(), timeout=5)
    worker._progress(rt._decode(line))
    tick = time.monotonic()
    await asyncio.wait_for(worker.close(), timeout=2)
    assert time.monotonic() - tick < 2 and process.returncode is not None
    assert worker.progress == {"CONTEXT": 1} and worker.process is None
    native_capture(
        "uncooperative_worker",
        child_pid=process.pid,
        child_exit=process.returncode,
        elapsed_seconds=time.monotonic() - tick,
        progress=worker.progress,
        process_reaped=True,
        stdout_hex=line.hex(),
        stderr_bytes=0,
    )


@pytest.mark.asyncio
async def test_cancelled_worker_spawn_retains_late_process_until_close(
    plan, monkeypatch
):
    worker = rt.IsolatedDeliveryWorker(ROOT, {}, plan, rt.measure_source_bundle(ROOT))
    release = asyncio.Event()

    class Process:
        returncode = None
        stdout = asyncio.StreamReader()
        stderr = asyncio.StreamReader()

        def kill(self):
            self.returncode = -1
            self.stdout.feed_eof()
            self.stderr.feed_eof()

        async def wait(self):
            return self.returncode

    process = Process()

    async def spawn(*args, **kwargs):
        await release.wait()
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    task = asyncio.create_task(worker.start())
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert worker._spawn_task is not None and not worker._spawn_task.cancelled()
    release.set()
    await worker.close()
    assert (
        process.returncode == -1
        and worker.process is None
        and worker._spawn_task is None
    )


@pytest.fixture
def sdk(plan, monkeypatch):
    state = SimpleNamespace(
        committed=None,
        assignment=None,
        kwargs=None,
        events=[],
        cluster=plan.cluster_id,
        partitions=[{"partition": plan.partition}],
        records=[],
        start_error=False,
        stop_error=False,
    )

    class Admin:
        def __init__(self, **kwargs):
            state.admin = self

        async def start(self):
            state.events.append("admin_start")

        async def describe_cluster(self):
            return {"cluster_id": state.cluster}

        async def describe_topics(self, topics):
            return [{"partitions": state.partitions}]

        async def close(self):
            state.events.append("admin_close")

    class Consumer:
        def __init__(self, **kwargs):
            state.consumer = self
            state.kwargs = kwargs

        async def start(self):
            state.events.append("consumer_start")
            if state.start_error:
                raise RuntimeError("start failed")

        def assign(self, partitions):
            state.assignment = set(partitions)

        def assignment(self):
            return state.assignment

        async def committed(self, tp):
            return state.committed

        def seek(self, tp, offset):
            state.events.append(("seek", offset))

        async def getmany(self, *args, **kwargs):
            return {next(iter(state.assignment)): state.records}

        async def commit(self, offsets):
            state.events.append(("commit", offsets))

        async def stop(self):
            state.events.append("consumer_stop")
            if state.stop_error:
                raise RuntimeError("stop failed")

    monkeypatch.setattr(rt, "AIOKafkaAdminClient", Admin)
    monkeypatch.setattr(rt, "AIOKafkaConsumer", Consumer)
    return state


@pytest.mark.asyncio
async def test_broker_uses_manual_assignment_and_no_auto_commit(plan, sdk):
    broker = rt.KafkaBroker("isolated:1")
    assert await broker.start(plan) == 100
    assert (
        sdk.kwargs["enable_auto_commit"] is False
        and sdk.kwargs["auto_offset_reset"] == "none"
    )
    assert sdk.assignment == {rt.TopicPartition("aegis.incidents", 0)}
    assert await broker.poll(1) is None
    await broker.commit(101)
    await broker.close()
    assert broker.consumer is None and broker.admin is None


@pytest.mark.asyncio
@pytest.mark.parametrize("defect", ["cluster", "partition", "committed", "start"])
async def test_broker_readiness_errors_retain_handles_for_cleanup(plan, sdk, defect):
    if defect == "cluster":
        sdk.cluster = "wrong"
    if defect == "partition":
        sdk.partitions = []
    if defect == "committed":
        sdk.committed = 101
    if defect == "start":
        sdk.start_error = True
    broker = rt.KafkaBroker("isolated:1")
    with pytest.raises((rc.RuntimeContractError, RuntimeError)):
        await broker.start(plan)
    await broker.close()
    assert "admin_close" in sdk.events
    if defect in ("committed", "start"):
        assert "consumer_stop" in sdk.events


@pytest.mark.asyncio
async def test_broker_assignment_loss_and_stop_failure_are_recoverable(plan, sdk):
    broker = rt.KafkaBroker("isolated:1")
    await broker.start(plan)
    sdk.assignment = set()
    with pytest.raises(rc.RuntimeContractError):
        await broker.commit(101)
    assert not any(isinstance(x, tuple) and x[0] == "commit" for x in sdk.events)
    sdk.stop_error = True
    with pytest.raises(RuntimeError):
        await broker.close()
    assert broker.consumer is not None and broker.admin is None
    sdk.stop_error = False
    await broker.close()
    assert broker.consumer is None and broker.admin is None


@pytest.fixture
def readback(monkeypatch):
    from app.rca import read_contracts as read
    from app.rca import read_repository, read_service
    from app.rca.handoff import build_phase6_handoff, Phase6HandoffBuildContext
    from app.rca.persistence_contracts import (
        CallerScopeBinding,
        PersistedIncidentTargetRecord,
        TargetLifecycleState,
    )
    from tests.test_rca_read_contracts import _make_bundle, T3, T4

    registration, result = _make_bundle()
    analysis = result.analysis
    source = analysis.input.source
    scope = CallerScopeBinding(
        trusted_tenant_id=source.tenant_id,
        trusted_environment=source.environment,
        expected_incident_id=source.incident_id,
        expected_incident_revision=source.incident_revision,
        expected_incident_revision_fingerprint=source.incident_revision_fingerprint,
        expected_handoff_fingerprint=source.handoff_fingerprint,
    )
    target = PersistedIncidentTargetRecord(
        tenant_id=source.tenant_id,
        incident_id=source.incident_id,
        created_at=T3,
        last_allocated_generation=1,
        current_incident_revision=1,
        current_generation=1,
        current_analysis_id=analysis.analysis_id,
        current_lifecycle_state=TargetLifecycleState.COMPLETED,
        updated_at=T4,
    )
    snapshot = read_repository.AnalysisByIdReadSnapshot(
        found=True,
        authoritative_incident_revision=1,
        target=target,
        registration=registration,
        result_record=result,
        supersession=None,
        is_latest_for_revision=True,
    )
    expected = read.project_persisted_analysis_to_read_view(
        selection_mode=read.ReadSelectionMode.HISTORICAL_BY_ID,
        trusted_tenant_id=source.tenant_id,
        trusted_environment=source.environment,
        authoritative_incident_revision=1,
        target=target,
        registration=registration,
        result_record=result,
        supersession=None,
        is_latest_for_revision=True,
    )
    handoff = build_phase6_handoff(
        analysis=analysis,
        build_context=Phase6HandoffBuildContext(
            trusted_tenant_id=source.tenant_id,
            trusted_environment=source.environment,
            authoritative_incident_revision=1,
            is_current=True,
        ),
    )
    state = SimpleNamespace(
        view=expected, handoff=handoff, snapshot=snapshot, export_calls=0
    )

    class Session:
        @asynccontextmanager
        async def begin(self):
            yield self

    @asynccontextmanager
    async def sf():
        yield Session()

    class Repository:
        def __init__(self, *args):
            pass

        async def enforce_read_only_transaction(self):
            pass

        async def load_analysis_for_handoff(self, **kwargs):
            return state.snapshot

    class Reader:
        def __init__(self, *args):
            pass

        async def read_analysis(self, **kwargs):
            return state.view

        async def export_phase6_handoff_for_analysis(self, **kwargs):
            state.export_calls += 1
            if isinstance(state.handoff, Exception):
                raise state.handoff
            return state.handoff

    monkeypatch.setattr(read_repository, "SqlAlchemyRCAReadRepository", Repository)
    monkeypatch.setattr(read_service, "RCAReadService", Reader)
    executor = object.__new__(rt._SQLDeliveryExecutor)
    executor.read_sf = sf
    executor.auth = None
    executor._read_verifier = lambda *args: True
    return SimpleNamespace(
        executor=executor, state=state, analysis=analysis, scope=scope
    )


@pytest.mark.asyncio
async def test_complete_durable_read_and_handoff_are_compared(readback):
    assert await readback.executor.verify_durable_result(
        readback.analysis, readback.scope
    )
    assert readback.state.export_calls == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field,value",
    [
        ("confidence_semantics", None),
        ("hypotheses", ()),
        ("result_fingerprint", "0" * 64),
        ("is_current", False),
        ("evidence_slice", None),
        ("selected_generation", 2),
    ],
)
async def test_public_read_field_mutation_rejects_before_handoff(
    readback, field, value
):
    assert getattr(readback.state.view, field) != value
    readback.state.view = readback.state.view.model_copy(update={field: value})
    with pytest.raises(rc.RuntimeContractError) as caught:
        await readback.executor.verify_durable_result(readback.analysis, readback.scope)
    assert (
        caught.value.reason is rc.RuntimeReason.READ_LINEAGE_MISMATCH
        and readback.state.export_calls == 0
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field,value",
    [("is_current", False), ("limitations", ()), ("execution_authority", True)],
)
async def test_handoff_projection_mutation_rejects(readback, field, value):
    readback.state.handoff = readback.state.handoff.model_copy(update={field: value})
    with pytest.raises(Exception):
        await readback.executor.verify_durable_result(readback.analysis, readback.scope)


@pytest.mark.asyncio
async def test_invented_handoff_ineligibility_cannot_replace_verified_result(readback):
    from app.rca.read_contracts import (
        RCAPhase6HandoffIneligibleError,
        Phase6HandoffIneligibleReason,
    )

    readback.state.handoff = RCAPhase6HandoffIneligibleError(
        Phase6HandoffIneligibleReason.ANALYSIS_PENDING
    )
    with pytest.raises(rc.RuntimeContractError) as caught:
        await readback.executor.verify_durable_result(readback.analysis, readback.scope)
    assert caught.value.reason is rc.RuntimeReason.HANDOFF_REJECTED


@pytest.mark.asyncio
async def test_pending_stop_keeps_ownership_and_blocks_reuse_until_repeated_close(rig):
    entered = asyncio.Event()
    release = asyncio.Event()

    class Handle:
        async def close(self):
            entered.set()
            try:
                await release.wait()
            except asyncio.CancelledError:
                await release.wait()

    handle = Handle()
    rig.runtime.resources = [rt.OwnedResource("delivery_worker", handle)]
    assert not await rig.runtime.close(
        deadline=asyncio.get_running_loop().time() + 0.02
    )
    assert (
        entered.is_set()
        and rig.runtime.pending
        and rig.runtime.resources[0].handle is handle
    )
    with pytest.raises(rc.RuntimeContractError):
        await rig.runtime.run(rig.plan, **rig.args())
    release.set()
    await asyncio.gather(*(p.task for p in rig.runtime.pending), return_exceptions=True)
    await asyncio.sleep(0)
    assert await rig.runtime.close() and rig.runtime.resources[0].closed


@pytest.mark.asyncio
async def test_child_cleanup_attempts_all_handles_and_retains_failures():
    executor = object.__new__(rt._SQLDeliveryExecutor)
    calls = []
    original = RuntimeError("private cleanup error")

    class Handle:
        def __init__(self, name, fail=False):
            self.name = name
            self.fail = fail

        async def close(self):
            calls.append(self.name)
            if self.fail:
                raise original

        aclose = close
        dispose = close

    topology = Handle("topology", True)
    http = Handle("http")
    first = Handle("engine1", True)
    second = Handle("engine2")
    executor.topology = topology
    executor.http = http
    executor.engines = [first, second]
    with pytest.raises(RuntimeError) as error:
        await executor.close()
    assert error.value is original and calls == [
        "topology",
        "http",
        "engine1",
        "engine2",
    ]
    assert (
        executor.topology is topology
        and executor.http is None
        and executor.engines == [first]
    )
    topology.fail = False
    first.fail = False
    await executor.close()
    assert executor.topology is None and executor.engines == []


# Task 5.11-T1 adds protocol/fault qualification only. RT1 bodies remain intact.
@pytest.mark.asyncio
async def test_t1_three_record_range_and_one_inflight_are_exact(rig, monkeypatch):
    original = rt.IsolatedDeliveryWorker
    running = 0
    maximum = 0
    calls = []

    class Worker(original):
        async def execute(self, record, pin, descriptor):
            nonlocal running, maximum
            running += 1
            maximum = max(maximum, running)
            calls.append(record.coordinate.offset)
            try:
                await asyncio.sleep(0)
                return await super().execute(record, pin, descriptor)
            finally:
                running -= 1

    monkeypatch.setattr(rt, "IsolatedDeliveryWorker", Worker)
    pins = tuple(
        p.model_copy(
            update={"coordinate": rc.RuntimeCoordinate(partition=0, offset=100 + i)}
        )
        for i, p in enumerate([rig.plan.deliveries[0]] * 3)
    )
    limits = rc.RuntimeLimits(max_consumed_records=3)
    plan = rig.plan.model_copy(
        update={"deliveries": pins, "end_offset_exclusive": 103, "limits": limits}
    )
    row = rig.state.rows[0]
    rig.state.rows = [
        SimpleNamespace(**{**vars(row), "offset": 100 + i}) for i in range(3)
    ]
    result = await rig.runtime.run(plan, **rig.args(plan))
    assert (
        maximum == 1
        and calls == [100, 101, 102]
        and rig.state.commits == [101, 102, 103]
    )
    assert (
        result.result.status == "COMPLETE"
        and result.result.confirmed_next_offset == 103
    )
    native_capture(
        "t1_serial_range",
        observed_offsets=calls,
        maximum_inflight=maximum,
        commits=rig.state.commits,
        final=result.result.model_dump(mode="json"),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "offsets", [(100, 101, 102), (100, 102, 108), (100, 1000, 10000)]
)
async def test_t1_compacted_offsets_preserve_prefix_under_gap_transform(rig, offsets):
    base = rig.plan.deliveries[0]
    pins = tuple(
        base.model_copy(
            update={"coordinate": rc.RuntimeCoordinate(partition=0, offset=o)}
        )
        for o in offsets
    )
    plan = rig.plan.model_copy(
        update={"deliveries": pins, "end_offset_exclusive": offsets[-1] + 1}
    )
    row = rig.state.rows[0]
    rig.state.rows = [SimpleNamespace(**{**vars(row), "offset": o}) for o in offsets]
    result = await rig.runtime.run(plan, **rig.args(plan))
    assert result.result.status == "COMPLETE" and rig.state.commits == [
        o + 1 for o in offsets
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["max_consumed_records", "max_inflight_records"])
async def test_t1_unsafe_native_limits_reject_before_resource_acquisition(rig, field):
    value = True if field == "max_consumed_records" else 2
    limits = rig.plan.limits.model_copy(update={field: value})
    plan = rig.plan.model_copy(update={"limits": limits})
    with pytest.raises(Exception):
        await rig.runtime.run(plan, **rig.args(plan))
    assert rig.state.events == [] and rig.runtime.resources == []


@pytest.mark.asyncio
async def test_t1_duplicate_run_header_never_dispatches_or_settles(rig):
    raw = rig.state.rows[0]
    raw.headers = raw.headers + [("run_id", b"duplicate-run")]
    result = await rig.runtime.run(rig.plan, **rig.args())
    assert result.result.deliveries[0].outcome is rc.DeliveryOutcome.INPUT_REJECTED
    assert "execute" not in rig.state.events and rig.state.commits == []


@pytest.mark.asyncio
@pytest.mark.parametrize("point", ["before_run", "after_poll", "after_execute"])
async def test_t1_source_mutation_cannot_cross_dispatch_or_settlement(
    rig, monkeypatch, point
):
    root = rig.tmp / "repository"
    source = root / "backend/app/rca/runtime.py"
    source.parent.mkdir(parents=True)
    source.write_text("value = 1\n")
    bundle = rt.measure_source_bundle(root)
    rig.runtime.repository = root
    if point == "before_run":
        source.write_text("value = 2\n")
    elif point == "after_poll":
        original = rt.KafkaBroker.poll

        async def changed(self, *args, **kwargs):
            value = await original(self, *args, **kwargs)
            source.write_text("value = 2\n")
            return value

        monkeypatch.setattr(rt.KafkaBroker, "poll", changed)
    else:
        original = rt.IsolatedDeliveryWorker.execute

        async def changed(self, *args, **kwargs):
            value = await original(self, *args, **kwargs)
            source.write_text("value = 2\n")
            return value

        monkeypatch.setattr(rt.IsolatedDeliveryWorker, "execute", changed)
    args = rig.args(b=bundle)
    if point == "before_run":
        with pytest.raises(rc.RuntimeContractError):
            await rig.runtime.run(rig.plan, **args)
        assert rig.state.events == []
    else:
        result = await rig.runtime.run(rig.plan, **args)
        assert (
            result.result.deliveries[0].outcome
            is rc.DeliveryOutcome.EXECUTION_PIN_MISMATCH
        )
        assert result.result.cleanup_complete
    assert rig.state.commits == []


@pytest.mark.asyncio
async def test_t1_real_held_lock_denies_dispatch_and_preserves_first_owner(rig):
    owner = rt.InvocationLock(rig.runtime.lock_directory, rig.plan)
    await owner.start()
    try:
        result = await rig.runtime.run(rig.plan, **rig.args())
        assert (
            rig.state.events == []
            and rig.state.commits == []
            and owner.handle is not None
        )
        assert (
            result.result.status == "STARTUP_FAILED" and result.result.cleanup_complete
        )
        assert (
            result.observations[-1]["failure"]["reason"]
            == rc.RuntimeReason.INVOCATION_OWNERSHIP_DENIED.value
        )
    finally:
        await owner.close()


@pytest.mark.asyncio
async def test_t1_cancel_during_worker_start_cleans_acquired_handles(rig, monkeypatch):
    original = rt.IsolatedDeliveryWorker
    entered = asyncio.Event()

    class Worker(original):
        async def start(self):
            entered.set()
            await asyncio.Event().wait()

    monkeypatch.setattr(rt, "IsolatedDeliveryWorker", Worker)
    task = asyncio.create_task(rig.runtime.run(rig.plan, **rig.args()))
    await asyncio.wait_for(entered.wait(), timeout=3)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert rig.state.worker.closed and all(r.closed for r in rig.runtime.resources)
    assert (
        not rig.runtime.pending
        and not rig.runtime._running
        and "broker_start" not in rig.state.events
    )


@pytest.mark.asyncio
async def test_t1_hung_commit_has_no_overlap_and_retains_ownership(rig, monkeypatch):
    original = rt.KafkaBroker
    release = asyncio.Event()
    entered = asyncio.Event()
    cancelled = asyncio.Event()
    attempts = []

    class Broker(original):
        async def commit(self, target):
            attempts.append(target)
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()
                await release.wait()

    monkeypatch.setattr(rt, "KafkaBroker", Broker)
    limits = rc.RuntimeLimits(
        invocation_deadline_seconds=7,
        readiness_max_seconds=1,
        per_delivery_deadline_seconds=1,
        provider_query_budget_seconds=1,
        offset_commit_total_timeout_seconds=1,
    )
    plan = rig.plan.model_copy(update={"limits": limits})
    tick = time.perf_counter_ns()
    try:
        result = await rig.runtime.run(plan, **rig.args(plan))
        assert entered.is_set() and cancelled.is_set() and attempts == [101]
        assert (
            result.result.status == "STOPPED_CLEANUP_PENDING"
            and not result.counters_finalized
        )
        assert (
            result.result.deliveries[0].outcome
            is rc.DeliveryOutcome.OFFSET_COMMIT_UNCERTAIN
        )
        assert result.result.confirmed_next_offset == 100
        handles = [r for r in rig.runtime.resources if not r.closed]
        assert {r.name for r in handles} == {"consumer", "invocation_lock"}
        with pytest.raises(rc.RuntimeContractError):
            await rig.runtime.run(plan, **rig.args(plan))
        native_capture(
            "t1_hung_commit",
            elapsed_ns=time.perf_counter_ns() - tick,
            attempts=attempts,
            retained_resources=[r.name for r in handles],
            run=result.result.model_dump(mode="json"),
        )
    finally:
        release.set()
        await asyncio.gather(
            *(p.task for p in rig.runtime.pending), return_exceptions=True
        )
        await asyncio.sleep(0)
        assert await rig.runtime.close()


@pytest.mark.asyncio
async def test_t1_cancellation_resistant_stop_returns_bounded_then_retries(
    rig, monkeypatch
):
    original = rt.IsolatedDeliveryWorker
    release = asyncio.Event()
    cancelled = asyncio.Event()

    class Worker(original):
        async def close(self):
            if self.closed:
                return
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                await release.wait()
            self.closed = True

    monkeypatch.setattr(rt, "IsolatedDeliveryWorker", Worker)
    limits = rc.RuntimeLimits(
        invocation_deadline_seconds=7,
        readiness_max_seconds=1,
        per_delivery_deadline_seconds=1,
        provider_query_budget_seconds=1,
        offset_commit_total_timeout_seconds=1,
    )
    plan = rig.plan.model_copy(update={"limits": limits})
    tick = time.perf_counter_ns()
    try:
        result = await rig.runtime.run(plan, **rig.args(plan))
        elapsed = time.perf_counter_ns() - tick
        await asyncio.sleep(0)
        assert (
            result.result.status == "STOPPED_CLEANUP_PENDING"
            and elapsed < 8_000_000_000
        )
        assert (
            cancelled.is_set()
            and rig.runtime.pending
            and rig.runtime._worker is rig.state.worker
        )
        assert not next(
            r for r in rig.runtime.resources if r.name == "invocation_lock"
        ).closed
        native_capture(
            "t1_stop_deadline",
            elapsed_ns=elapsed,
            limits=limits.model_dump(mode="json"),
            run=result.result.model_dump(mode="json"),
            handles_retained=True,
        )
    finally:
        release.set()
        await asyncio.gather(
            *(p.task for p in rig.runtime.pending), return_exceptions=True
        )
        await asyncio.sleep(0)
        assert await rig.runtime.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "key", ["expected_root_cause", "fault_injection", "calibration_labels"]
)
async def test_t1_truth_descriptor_rejects_before_sql_or_provider_ports(
    plan, wire, key
):
    executor = object.__new__(rt._SQLDeliveryExecutor)
    sql_calls = []
    provider_calls = []

    def forbidden():
        sql_calls.append(True)
        raise AssertionError("No SQL permitted")

    executor.sf = forbidden
    with pytest.raises(rc.RuntimeContractError) as caught:
        await executor.execute(
            wire, plan.deliveries[0], {key: "forbidden"}, provider_calls.append
        )
    assert (
        caught.value.reason is rc.RuntimeReason.TRUTH_BOUNDARY_REJECTED
        and sql_calls == provider_calls == []
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("token", ["execution_token", "approval_grant", "tool_calls"])
async def test_t1_execution_authority_in_handoff_is_rejected(readback, token):
    readback.state.handoff = readback.state.handoff.model_copy(
        update={token: "injected-authority"}
    )
    with pytest.raises(Exception):
        await readback.executor.verify_durable_result(readback.analysis, readback.scope)


@pytest.mark.asyncio
@pytest.mark.parametrize("position", [100, 101])
async def test_t1_restart_uses_authorized_broker_confirmed_position(
    plan, sdk, position
):
    sdk.committed = position
    next_pin = plan.deliveries[0].model_copy(
        update={"coordinate": rc.RuntimeCoordinate(partition=0, offset=position)}
    )
    authorized = plan.model_copy(
        update={
            "start_offset": position,
            "end_offset_exclusive": position + 1,
            "deliveries": (next_pin,),
        }
    )
    broker = rt.KafkaBroker("isolated:1")
    assert await broker.start(authorized) == position
    assert ("seek", position) in sdk.events
    await broker.close()


@pytest.mark.asyncio
async def test_t1_assignment_changed_during_poll_rejects_before_delivery(plan, sdk):
    broker = rt.KafkaBroker("isolated:1")
    await broker.start(plan)

    async def rebalance(*args, **kwargs):
        sdk.assignment = set()
        return {}

    sdk.consumer.getmany = rebalance
    with pytest.raises(rc.RuntimeContractError):
        await broker.poll(1)
    assert not any(isinstance(x, tuple) and x[0] == "commit" for x in sdk.events)
    await broker.close()


@pytest.mark.parametrize(
    "message",
    [
        {"sequence": True, "kind": "CONTEXT"},
        {"sequence": 0, "kind": "CONTEXT"},
        {"sequence": 2, "kind": "CONTEXT"},
        {"sequence": 1, "kind": "SCORED"},
    ],
)
def test_t1_progress_type_order_and_closed_kind_fail_closed(message):
    worker = object.__new__(rt.IsolatedDeliveryWorker)
    worker._sequence = 0
    worker.progress = {}
    with pytest.raises(rc.RuntimeContractError):
        worker._progress(message)


@pytest.mark.asyncio
@pytest.mark.parametrize("token", ["execution_token", "approval_grant", "tool_calls"])
async def test_t1_exact_handoff_failure_reaches_coordinator(
    rig, readback, monkeypatch, token
):
    original = rt.IsolatedDeliveryWorker
    readback.state.handoff = readback.state.handoff.model_copy(
        update={token: "injected-authority"}
    )

    class Worker(original):
        async def execute(self, record, pin, descriptor):
            # Exercise the actual SQL delivery adapter's retained-read/handoff
            # verification with isolated read ports, then the actual coordinator.
            await readback.executor.verify_durable_result(
                readback.analysis, readback.scope
            )
            return await super().execute(record, pin, descriptor)

    monkeypatch.setattr(rt, "IsolatedDeliveryWorker", Worker)
    run = await rig.runtime.run(rig.plan, **rig.args())
    observed = run.result.deliveries[0]
    native_capture(
        "t1_exact_handoff_" + token,
        token=token,
        result=run.result.model_dump(mode="json"),
        offset_commits=rig.state.commits,
        expected_reason=rc.RuntimeReason.HANDOFF_REJECTED.value,
    )
    assert not rig.state.commits and run.result.cleanup_complete
    assert (
        observed.failure is not None
        and observed.failure.reason is rc.RuntimeReason.HANDOFF_REJECTED
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("site", ["build", "export", "serialize", "validate"])
async def test_t1_r1_typed_handoff_failures_preserve_specific_reason(
    readback, monkeypatch, site
):
    from app.rca import handoff
    from app.rca.read_contracts import RCAPhase6HandoffValidationError

    error = RCAPhase6HandoffValidationError(
        "private-handoff-detail", reason="PRIVATE_REASON"
    )

    def reject(*args, **kwargs):
        raise error

    if site == "export":
        readback.state.handoff = error
    else:
        target = {
            "build": "build_phase6_handoff",
            "serialize": "serialize_phase6_handoff",
            "validate": "validate_phase6_handoff",
        }[site]
        monkeypatch.setattr(handoff, target, reject)
    with pytest.raises(rc.RuntimeContractError) as caught:
        await readback.executor.verify_durable_result(readback.analysis, readback.scope)
    assert caught.value.reason is rc.RuntimeReason.HANDOFF_REJECTED
    assert (
        "private-handoff-detail" not in str(caught.value)
        and caught.value.__cause__ is None
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["read_failure", "cancellation", "runtime_reason"])
async def test_t1_r1_unrelated_errors_and_cancellation_keep_identity(
    readback, monkeypatch, kind
):
    from app.rca import read_service
    from app.rca.read_contracts import RCAReadStoreError

    original = {
        "read_failure": RCAReadStoreError(),
        "cancellation": asyncio.CancelledError(),
        "runtime_reason": rc.RuntimeContractError(
            rc.RuntimeReason.READ_LINEAGE_MISMATCH
        ),
    }[kind]

    async def reject(*args, **kwargs):
        raise original

    monkeypatch.setattr(read_service.RCAReadService, "read_analysis", reject)
    with pytest.raises(type(original)) as caught:
        await readback.executor.verify_durable_result(readback.analysis, readback.scope)
    assert caught.value is original


@pytest.mark.asyncio
async def test_t1_r1_expected_handoff_ineligibility_remains_false(readback):
    from app.rca import handoff, read_contracts as read

    current = replace(readback.state.snapshot, target=None)
    readback.state.snapshot = current
    readback.state.view = read.project_persisted_analysis_to_read_view(
        selection_mode=read.ReadSelectionMode.HISTORICAL_BY_ID,
        trusted_tenant_id=readback.scope.trusted_tenant_id,
        trusted_environment=readback.scope.trusted_environment,
        authoritative_incident_revision=current.authoritative_incident_revision,
        registration=current.registration,
        result_record=current.result_record,
        target=None,
        supersession=current.supersession,
        is_latest_for_revision=current.is_latest_for_revision,
    )
    with pytest.raises(read.RCAPhase6HandoffIneligibleError) as expected:
        handoff.build_phase6_handoff(
            analysis=readback.analysis,
            build_context=handoff.Phase6HandoffBuildContext(
                trusted_tenant_id=readback.scope.trusted_tenant_id,
                trusted_environment=readback.scope.trusted_environment,
                authoritative_incident_revision=current.authoritative_incident_revision,
                is_current=False,
            ),
        )
    readback.state.handoff = expected.value
    assert (
        await readback.executor.verify_durable_result(readback.analysis, readback.scope)
        is False
    )


def test_t1_r1_native_worker_ipc_preserves_all_three_handoff_rejections(
    plan, wire, tmp_path
):
    import subprocess

    bundle = rt.measure_source_bundle(ROOT)
    tokens = ("execution_token", "approval_grant", "tool_calls")
    script = """import sys,os,pytest
from app.rca import runtime as rt
from tests.test_rca_runtime import readback
original=rt._SQLDeliveryExecutor
class IsolatedReadExecutor(original):
    def __init__(self,config,plan,bundle,repository):
        self.plan=plan;self.bundle=bundle;self.repository=repository
        self.patch=pytest.MonkeyPatch();self.read=readback.__wrapped__(self.patch)
        self.good=self.read.state.handoff
    async def execute(self,record,pin,descriptor,progress):
        self.read.state.handoff=self.good.model_copy(update={descriptor['token']:'injected-authority'})
        return await original.verify_durable_result(self.read.executor,self.read.analysis,self.read.scope)
    async def close(self):self.patch.undo()
rt._SQLDeliveryExecutor=IsolatedReadExecutor
print('T1_R1_PID='+str(os.getpid()),file=sys.stderr,flush=True)
rt._worker_main()
"""
    bootstrap = "import sys;sys.path[:]= " + repr(sys.path) + "\n"
    command = [sys._base_executable, "-I", "-B", "-c", bootstrap + script]
    messages = [
        dict(
            action="initialize",
            config={},
            plan=plan.model_dump(mode="json"),
            bundle=bundle.model_dump(mode="json"),
            repository=str(ROOT),
        )
    ]
    messages.extend(
        dict(
            action="delivery",
            record=wire.model_dump(mode="json"),
            pin=plan.deliveries[0].model_dump(mode="json"),
            descriptor={"token": token},
        )
        for token in tokens
    )
    raw = b"\n".join(rt._json(m) for m in messages) + b"\n"
    started = datetime.now(timezone.utc).isoformat()
    tick = time.perf_counter_ns()
    child = subprocess.Popen(
        command,
        cwd=ROOT / "backend",
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        stdout, stderr = child.communicate(raw, timeout=45)
    except subprocess.TimeoutExpired:
        child.kill()
        stdout, stderr = child.communicate()
        raise
    finally:
        destination = (
            Path(os.environ.get("AEGISOPS_T1_R1_CAPTURE_DIR", str(tmp_path)))
            / "handoff_ipc"
        )
        destination.mkdir(parents=True, exist_ok=False)
        (destination / "stdout.bin").write_bytes(stdout)
        (destination / "stderr.bin").write_bytes(stderr)
        (destination / "capture.json").write_text(
            json.dumps(
                dict(
                    command=command,
                    pid=child.pid,
                    exit_code=child.returncode,
                    started_utc=started,
                    ended_utc=datetime.now(timezone.utc).isoformat(),
                    elapsed_ns=time.perf_counter_ns() - tick,
                    stdin_sha256=sha(raw),
                    stdout_sha256=sha(stdout),
                    stderr_sha256=sha(stderr),
                    tokens=tokens,
                    real_database_access=False,
                    real_kafka_access=False,
                ),
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    assert child.returncode == 0
    assert ("T1_R1_PID=" + str(child.pid)).encode() in stderr
    answers = [rt._decode(line) for line in stdout.splitlines()]
    assert answers == [
        {"event": "RESULT", "value": {"initialized": True}},
        *[{"event": "RESULT", "error": "HANDOFF_REJECTED"} for _ in tokens],
    ]
    assert b"injected-authority" not in stdout and b"Traceback" not in stderr
