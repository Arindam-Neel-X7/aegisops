"""Explicit, serial incident-to-RCA execution. Importing this module starts nothing.

All database/provider/computation work runs in one killable child process. The
parent alone owns Kafka settlement and the host-local invocation lock. Child
death cannot undo committed data and never acknowledges an input offset.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import sysconfig
import time
from typing import Any, BinaryIO, Literal, TypeVar

from aiokafka import AIOKafkaConsumer
from aiokafka.admin import AIOKafkaAdminClient
from aiokafka.structs import TopicPartition

from app.correlation.blast_radius import _fresh
from app.correlation.runtime import DeliverySettlementState, PartitionOffsetTracker
from app.rca.runtime_contracts import (
    ControlledRCAInvocation,
    DeliveryOutcome,
    RuntimeContractError,
    RuntimeCoordinate,
    RuntimeDeliveryPin,
    RuntimeDeliveryResult,
    RuntimeFailureRecord,
    RuntimeReason,
    RuntimeResourceState,
    RuntimeRunResult,
    RuntimeSourceBundle,
    RuntimeWireRecord,
    SourceFilePin,
    TrustedRuntimeAuthority,
    serialize_runtime_contract,
    validate_runtime_delivery,
    validate_runtime_invocation,
)

MAX_IPC_BYTES = 24 * 1024 * 1024
T = TypeVar("T")
ResourceName = Literal[
    "consumer", "postgres", "neo4j", "http", "invocation_lock", "delivery_worker"
]
RunStatus = Literal[
    "COMPLETE",
    "STOPPED_UNSETTLED",
    "STOPPED_CLEANUP_PENDING",
    "STARTUP_FAILED",
    "DEADLINE_EXCEEDED",
]


def _json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def _decode(raw: bytes) -> dict[str, Any]:
    def unique(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError("Duplicate key")
            result[k] = v
        return result

    try:
        if type(raw) is not bytes or len(raw) > MAX_IPC_BYTES:  # noqa: E721
            raise ValueError
        result = json.loads(
            raw,
            object_pairs_hook=unique,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
        )
        if type(result) is not dict:  # noqa: E721
            raise ValueError
        return result
    except Exception:
        raise RuntimeContractError(RuntimeReason.INVALID_CONTRACT) from None


def measure_source_bundle(repository: Path) -> RuntimeSourceBundle:
    """Hash the entire named application source set, including the executor."""
    root = repository.resolve(strict=True)
    app = root / "backend/app"
    pins = []
    for path in sorted(app.rglob("*.py")):
        if path.is_symlink() or not path.resolve(strict=True).is_relative_to(root):
            raise RuntimeContractError(RuntimeReason.AUTHORITY_REJECTED)
        pins.append(
            SourceFilePin(
                path=path.relative_to(root).as_posix(),
                sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            )
        )
    return RuntimeSourceBundle(files=tuple(pins))


def validate_source_bundle(repository: Path, expected: RuntimeSourceBundle) -> None:
    if measure_source_bundle(repository) != _fresh(expected, RuntimeSourceBundle):
        raise RuntimeContractError(RuntimeReason.EXECUTION_PIN_MISMATCH)


@dataclass
class PendingOperation:
    name: str
    task: asyncio.Task[Any]


async def await_before_deadline(
    operation: Awaitable[T],
    *,
    deadline: float,
    pending: list[PendingOperation],
    name: str,
) -> T:
    """Cancel without waiting past the deadline; retain unfinished cleanup work."""
    task = asyncio.ensure_future(operation)
    record = PendingOperation(name, task)
    pending.append(record)

    def finished(done):
        if record in pending:
            pending.remove(record)
        if not done.cancelled():
            done.exception()

    task.add_done_callback(finished)
    try:
        done, _ = await asyncio.wait(
            {task}, timeout=max(0, deadline - asyncio.get_running_loop().time())
        )
        if task not in done:
            task.cancel()
            raise RuntimeContractError(RuntimeReason.DEADLINE_EXCEEDED)
        return task.result()
    except asyncio.CancelledError:
        task.cancel()
        raise


class InvocationLock:
    def __init__(self, directory: Path, plan: ControlledRCAInvocation):
        self.path = directory / (
            hashlib.sha256(
                _json([plan.cluster_id, plan.consumer_group, plan.partition])
            ).hexdigest()
            + ".lock"
        )
        self.handle: BinaryIO | None = None

    async def start(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.path.open("a+b")
        self.handle = handle
        try:
            if os.name == "nt":
                import importlib

                msvcrt = importlib.import_module("msvcrt")

                handle.seek(0, 2)
                if handle.tell() == 0:
                    handle.write(b"0")
                    handle.flush()
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import importlib

                fcntl = importlib.import_module("fcntl")

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            self.handle = None
            raise RuntimeContractError(
                RuntimeReason.INVOCATION_OWNERSHIP_DENIED
            ) from None

    async def close(self) -> None:
        if self.handle is not None:
            self.handle.close()
            self.handle = None
        # Keep the stable lock inode. Unlinking it permits split ownership.


def _classify_runtime_exception(exc: BaseException) -> tuple[str, bool | None]:
    rec: bool | None = None
    try:
        if isinstance(exc, RuntimeContractError):
            reason = exc.reason
            if reason is RuntimeReason.DEADLINE_EXCEEDED:
                return "QUERY_TIMEOUT", True
            if reason in (
                RuntimeReason.CLAIM_LOST,
                RuntimeReason.INVOCATION_OWNERSHIP_DENIED,
                RuntimeReason.RESTART_BINDING_CONFLICT,
            ):
                return "PERSISTENCE_CONFLICT", True
            if reason is RuntimeReason.EXECUTION_PIN_MISMATCH:
                return "TENANT_OR_VERSION_MISMATCH", True
            if reason in (
                RuntimeReason.INPUT_REJECTED,
                RuntimeReason.INVALID_CONTRACT,
                RuntimeReason.TRUTH_BOUNDARY_REJECTED,
                RuntimeReason.AUTHORITY_REJECTED,
            ):
                return "INVALID_HANDOFF", False
            if reason is RuntimeReason.HANDOFF_REJECTED:
                return "PROJECTION_FAILURE", False
            if reason is RuntimeReason.READ_LINEAGE_MISMATCH:
                return "READ_FAILURE", False
            return "PERSISTENCE_FAILURE", True
        raw_rec = getattr(exc, "recoverable", None)
        if type(raw_rec) is bool:  # noqa: E721
            rec = raw_rec
    except Exception:
        rec = None
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return "QUERY_TIMEOUT", rec
    return "PERSISTENCE_FAILURE", rec


def _ingest_child_observation(obs: Any, message: Mapping[str, Any]) -> bool:
    """Bounded non-throwing parent-side ingestion of child observation IPC."""
    try:
        if "observation_snapshot_b64" in message:
            raw_b64 = message.get("observation_snapshot_b64")
            if type(raw_b64) is not str or not raw_b64:  # noqa: E721
                obs.record_ipc_loss("IPC_CORRUPT")
                return True
            try:
                raw_bytes = base64.b64decode(raw_b64.encode("ascii"), validate=True)
            except Exception:
                obs.record_ipc_loss("IPC_CORRUPT")
                return True
            obs.record_child_snapshot(raw_bytes)
            return True
        obs.record_ipc_loss("IPC_UNAVAILABLE")
        return True
    except Exception:
        try:
            obs.record_ipc_loss("IPC_CORRUPT")
        except Exception:
            pass
        return True


class KafkaBroker:
    """No subscribe, auto-commit, group rebalancing or implicit offset reset."""

    def __init__(self, bootstrap_servers: str, *, observer: Any | None = None):
        self.bootstrap_servers = bootstrap_servers
        self.consumer: AIOKafkaConsumer | None = None
        self.admin: AIOKafkaAdminClient | None = None
        self.tp: TopicPartition | None = None
        self.observer = observer

    async def start(self, plan: ControlledRCAInvocation) -> int:
        self.admin = AIOKafkaAdminClient(bootstrap_servers=self.bootstrap_servers)
        await self.admin.start()
        cluster = await self.admin.describe_cluster()
        topics = await self.admin.describe_topics(["aegis.incidents"])
        if (
            cluster.get("cluster_id") != plan.cluster_id
            or len(topics) != 1
            or plan.partition not in {p["partition"] for p in topics[0]["partitions"]}
        ):
            raise RuntimeContractError(RuntimeReason.READINESS_REJECTED)
        self.consumer = AIOKafkaConsumer(
            bootstrap_servers=self.bootstrap_servers,
            group_id=plan.consumer_group,
            enable_auto_commit=False,
            auto_offset_reset="none",
            max_poll_records=1,
        )
        await self.consumer.start()
        self.tp = TopicPartition("aegis.incidents", plan.partition)
        self.consumer.assign([self.tp])
        committed = await self.consumer.committed(self.tp)
        if committed is not None and committed != plan.start_offset:
            raise RuntimeContractError(RuntimeReason.READINESS_REJECTED)
        self.consumer.seek(self.tp, plan.start_offset)
        return plan.start_offset

    def _assignment(self) -> None:
        if self.consumer is None or self.consumer.assignment() != {self.tp}:
            raise RuntimeContractError(RuntimeReason.INVOCATION_OWNERSHIP_DENIED)

    async def poll(self, timeout_ms: int) -> Any:
        self._assignment()
        assert self.consumer is not None
        rows = await self.consumer.getmany(
            self.tp, timeout_ms=timeout_ms, max_records=1
        )
        self._assignment()
        records = [r for group in rows.values() for r in group]
        if len(records) > 1:
            raise RuntimeContractError(RuntimeReason.INPUT_REJECTED)
        return records[0] if records else None

    async def commit(
        self,
        next_offset: int,
        *,
        attempt_number: int = 1,
        observer: Any | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: Any | None = None,
    ) -> None:
        from app.rca.observability import active_observer, safe_merge_provenance

        obs = active_observer(
            observer if observer is not None else getattr(self, "observer", None)
        )
        if obs is None:
            self._assignment()
            assert self.consumer is not None
            await self.consumer.commit({self.tp: next_offset})
            self._assignment()
            return

        prov = safe_merge_provenance(observation_provenance)
        with obs.operation(
            "runtime.offset_commit_attempt",
            route="RUNTIME_OFFSET_COMMIT",
            provenance=prov,
            parent_operation_id=parent_operation_id,
            attempt_number=attempt_number if attempt_number >= 1 else 1,
            network_send_started=False,
        ) as span:
            try:
                self._assignment()
                assert self.consumer is not None
                span.set_fields(network_send_started=True)
                await self.consumer.commit({self.tp: next_offset})
                self._assignment()
            except BaseException as exc:
                try:
                    code, rec = _classify_runtime_exception(exc)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise
            try:
                span.set_fields(reported_failure_count=0)
            except Exception:
                pass

    async def close(self) -> None:
        # Handles remain available if either stop fails or is cancelled.
        failure = None
        if self.consumer is not None:
            try:
                await self.consumer.stop()
                self.consumer = None
            except (Exception, asyncio.CancelledError) as exc:
                failure = exc
        if self.admin is not None:
            try:
                await self.admin.close()
                self.admin = None
            except (Exception, asyncio.CancelledError) as exc:
                failure = failure or exc
        if failure is not None:
            raise failure


_KAFKA_BROKER_COMMIT_FN = KafkaBroker.commit


class IsolatedDeliveryWorker:
    """One fixed entry point; bounded private JSON, never pickle or shell code."""

    def __init__(
        self,
        repository: Path,
        config: Mapping[str, Any],
        plan: ControlledRCAInvocation,
        bundle: RuntimeSourceBundle,
    ):
        self.repository = repository
        self.config = dict(config)
        self.plan = plan
        self.bundle = bundle
        self.process: asyncio.subprocess.Process | None = None
        self.stderr_task: asyncio.Task[None] | None = None
        self.progress: dict[str, int] = {}
        self._sequence = 0
        self._spawn_task: asyncio.Task[asyncio.subprocess.Process] | None = None
        self.observer: Any | None = None
        self._last_delivery_observation_received: bool = False

    async def start(self) -> None:
        from app.rca.observability import active_observer

        paths = [
            str(self.repository / "backend"),
            sysconfig.get_path("purelib"),
            sysconfig.get_path("platlib"),
        ]
        script = (
            "import sys;sys.path[:0]="
            + repr(paths)
            + ";from app.rca.runtime import _worker_main;_worker_main()"
        )
        self._spawn_task = asyncio.create_task(
            asyncio.create_subprocess_exec(
                getattr(sys, "_base_executable", sys.executable),
                "-I",
                "-B",
                "-c",
                script,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=MAX_IPC_BYTES + 1,
                cwd=self.repository / "backend",
            )
        )
        self.process = await asyncio.shield(self._spawn_task)
        self.stderr_task = asyncio.create_task(self._discard_stderr())
        init_payload: dict[str, Any] = dict(
            action="initialize",
            config=self.config,
            plan=self.plan.model_dump(mode="json"),
            bundle=self.bundle.model_dump(mode="json"),
            repository=str(self.repository),
        )
        obs = active_observer(getattr(self, "observer", None))
        if obs is not None:
            init_payload["observer_config"] = obs.config.model_dump(mode="json")
        await self._request(init_payload)

    async def check_readiness(self) -> dict[str, Any]:
        return await self._request(dict(action="readiness"))

    async def _discard_stderr(self) -> None:
        total = 0
        assert self.process is not None and self.process.stderr is not None
        while data := await self.process.stderr.read(4096):
            total += len(data)
            if total > 65536:
                self.process.kill()
                return

    def _progress(self, message: dict[str, Any]) -> None:
        sequence = message.get("sequence")
        kind = message.get("kind")
        if (
            type(sequence) is not int  # noqa: E721
            or sequence != self._sequence + 1
            or kind not in ("CONTEXT", "COMPUTATION")
        ):
            raise RuntimeContractError(RuntimeReason.INVALID_CONTRACT)
        self._sequence = sequence
        self.progress[kind] = self.progress.get(kind, 0) + 1
        if (
            self.progress.get("CONTEXT", 0) > 1
            or self.progress.get("COMPUTATION", 0) > 1
        ):
            raise RuntimeContractError(RuntimeReason.INVALID_CONTRACT)

    async def _request(self, value: dict[str, Any]) -> dict[str, Any]:
        from app.rca.observability import active_observer

        assert (
            self.process is not None
            and self.process.stdin is not None
            and self.process.stdout is not None
        )
        is_delivery = value.get("action") == "delivery"
        if is_delivery:
            self._last_delivery_observation_received = False
        obs = active_observer(getattr(self, "observer", None)) if is_delivery else None
        raw = _json(value)
        if len(raw) > MAX_IPC_BYTES:
            raise RuntimeContractError(RuntimeReason.LIMIT_EXCEEDED)
        self.process.stdin.write(raw + b"\n")
        await self.process.stdin.drain()
        for _ in range(4):
            line = await self.process.stdout.readline()
            if not line:
                raise RuntimeContractError(RuntimeReason.INPUT_REJECTED)
            message = _decode(line)
            if message.get("event") == "PROGRESS":
                self._progress(message)
                continue
            if message.get("event") != "RESULT":
                raise RuntimeContractError(RuntimeReason.INVALID_CONTRACT)
            if obs is not None:
                self._last_delivery_observation_received = _ingest_child_observation(
                    obs, message
                )
            if message.get("error"):
                try:
                    reason = RuntimeReason(message["error"])
                except ValueError:
                    reason = RuntimeReason.INVALID_CONTRACT
                raise RuntimeContractError(reason)
            value = message["value"]
            if type(value) is not dict:  # noqa: E721
                raise RuntimeContractError(RuntimeReason.INVALID_CONTRACT)
            return value
        raise RuntimeContractError(RuntimeReason.INVALID_CONTRACT)

    async def execute(
        self,
        record: RuntimeWireRecord,
        pin: RuntimeDeliveryPin,
        descriptor: Mapping[str, Any],
    ) -> RuntimeDeliveryResult:
        self.progress = {}
        self._sequence = 0
        value = await self._request(
            dict(
                action="delivery",
                record=record.model_dump(mode="json"),
                pin=pin.model_dump(mode="json"),
                descriptor=dict(descriptor),
            )
        )
        result = RuntimeDeliveryResult.model_validate_json(_json(value))
        if (
            result.coordinate != record.coordinate
            or result.context_queries != self.progress.get("CONTEXT", 0)
            or result.computation_invocations != self.progress.get("COMPUTATION", 0)
        ):
            raise RuntimeContractError(RuntimeReason.INVALID_CONTRACT)
        return result

    async def close(self) -> None:
        if self.process is None and self._spawn_task is not None:
            self.process = await asyncio.shield(self._spawn_task)
        if self.process is None:
            return
        if self.stderr_task is None:
            self.stderr_task = asyncio.create_task(self._discard_stderr())
        if self.process.returncode is None:
            try:
                self.process.kill()
            except ProcessLookupError:
                pass
        await self.process.wait()
        assert self.process.stdout is not None
        # Drain progress emitted before entry to an operation, even on timeout.
        while line := await self.process.stdout.readline():
            message = _decode(line)
            if message.get("event") == "PROGRESS":
                self._progress(message)
        if self.stderr_task is not None:
            await self.stderr_task
        self.process = None
        self.stderr_task = None
        self._spawn_task = None


@dataclass
class OwnedResource:
    name: ResourceName
    handle: Any
    stop_attempted: bool = False
    closed: bool = False


@dataclass(frozen=True)
class RuntimeExecution:
    result: RuntimeRunResult
    observations: tuple[dict[str, Any], ...]
    counters_finalized: bool


_ISOLATED_WORKER_CLS = IsolatedDeliveryWorker


class ControlledRCARuntime:
    def __init__(
        self,
        *,
        repository: Path,
        lock_directory: Path,
        bootstrap_servers: str,
        worker_config: Mapping[str, Any],
        observer: Any | None = None,
    ):
        self.repository = repository.resolve()
        self.lock_directory = lock_directory
        self.bootstrap_servers = bootstrap_servers
        self.worker_config = dict(worker_config)
        self.observer = observer
        self.resources: list[OwnedResource] = []
        self.pending: list[PendingOperation] = []
        self._running = False
        self._worker: IsolatedDeliveryWorker | None = None

    async def close(
        self,
        *,
        deadline: float | None = None,
        observer: Any | None = None,
        observation_provenance: Any | None = None,
    ) -> bool:
        """Observe native close once; sink drain is never business shutdown work."""
        from app.rca.observability import (
            active_observer,
            default_unauthenticated_provenance,
        )

        obs = active_observer(
            observer if observer is not None else getattr(self, "observer", None)
        )
        if obs is None:
            return await self._close_resources(deadline=deadline)
        end = (
            deadline if deadline is not None else asyncio.get_running_loop().time() + 5
        )
        provenance = (
            observation_provenance
            if observation_provenance is not None
            else default_unauthenticated_provenance()
        )
        with obs.operation(
            "runtime.close", route="RUNTIME_CLOSE", provenance=provenance
        ) as span:
            result = await self._close_resources(deadline=end)
            # Native False means cleanup is still pending, not a newly raised
            # RCAFailure. Keep that return and its native ownership unchanged.
            span.set_fields(
                business_reason="CLEANUP_COMPLETE" if result else "CLEANUP_PENDING"
            )
            if result:
                span.set_fields(reported_failure_count=0)
            return result

    async def _close_resources(self, *, deadline: float | None = None) -> bool:
        end = (
            deadline if deadline is not None else asyncio.get_running_loop().time() + 5
        )
        for resource in reversed(self.resources):
            if resource.closed:
                continue
            resource.stop_attempted = True
            # Keep the invocation lock while any other resource/operation remains.
            if resource.name == "invocation_lock" and (
                any(not r.closed for r in self.resources if r is not resource)
                or self.pending
            ):
                continue
            try:
                existing = next(
                    (
                        p.task
                        for p in self.pending
                        if p.name == "close:" + resource.name
                    ),
                    None,
                )
                if existing is not None:
                    done, _ = await asyncio.wait(
                        {existing},
                        timeout=max(0, end - asyncio.get_running_loop().time()),
                    )
                    if existing not in done:
                        continue
                    existing.result()
                else:
                    await await_before_deadline(
                        resource.handle.close(),
                        deadline=end,
                        pending=self.pending,
                        name="close:" + resource.name,
                    )
                resource.closed = not any(p.name == resource.name for p in self.pending)
            except (Exception, asyncio.CancelledError):
                # Cancellation of close must not discard its resource handle.
                resource.closed = False
        return all(r.closed for r in self.resources) and not self.pending

    async def run(
        self,
        plan: ControlledRCAInvocation,
        *,
        authority: TrustedRuntimeAuthority,
        authorization_verifier: Callable[[TrustedRuntimeAuthority], bool],
        bundle: RuntimeSourceBundle,
        descriptors: Mapping[int, Mapping[str, Any]],
        read_authorization_verifier: Callable[..., bool],
        actual_host_id: str | None = None,
        observer: Any | None = None,
    ) -> RuntimeExecution:
        from app.rca.observability import (
            active_observer,
            merge_provenance_from_delivery_pin,
            safe_merge_provenance,
        )

        active_obs = active_observer(
            observer if observer is not None else getattr(self, "observer", None)
        )
        if self._running or any(not r.closed for r in self.resources) or self.pending:
            raise RuntimeContractError(RuntimeReason.CLEANUP_PENDING)
        validate_source_bundle(self.repository, bundle)
        owned = validate_runtime_invocation(
            plan,
            authority=authority,
            authorization_verifier=authorization_verifier,
            executor_bundle=bundle,
            actual_host_id=actual_host_id or socket.gethostname(),
        )
        from app.rca.read_contracts import (
            ReadAuthorizationContext,
            ReadCapability,
            authorize_read_context,
        )

        auth = ReadAuthorizationContext.model_validate_json(
            _json(self.worker_config.get("read_auth"))
        )
        if (auth.principal_id, auth.trusted_tenant_id, auth.trusted_environment) != (
            authority.operator_id,
            owned.trusted_tenant_id,
            owned.trusted_environment,
        ):
            raise RuntimeContractError(RuntimeReason.AUTHORITY_REJECTED)
        for cap in (
            ReadCapability.RCA_READ_HISTORY,
            ReadCapability.RCA_EXPORT_PHASE6_HANDOFF,
        ):
            authorize_read_context(
                auth_context=auth,
                required_capability=cap,
                authorization_verifier=read_authorization_verifier,
            )
        if set(descriptors) != {p.coordinate.offset for p in owned.deliveries}:
            raise RuntimeContractError(RuntimeReason.AUTHORITY_REJECTED)
        start = time.monotonic_ns()
        loop = asyncio.get_running_loop()
        end = loop.time() + owned.limits.invocation_deadline_seconds
        active = end - owned.limits.cleanup_reserved_seconds
        self._running = True
        self.resources = []
        results = []
        observations: list[dict[str, Any]] = []
        wire_bytes = 0
        confirmed = owned.start_offset
        status: RunStatus = "STARTUP_FAILED"
        deadline_exceeded = False
        lock = InvocationLock(self.lock_directory, owned)
        broker = KafkaBroker(self.bootstrap_servers)
        worker = IsolatedDeliveryWorker(
            self.repository, self.worker_config, owned, bundle
        )
        if active_obs is not None and isinstance(worker, _ISOLATED_WORKER_CLS):
            worker.observer = active_obs
        self._worker = worker

        async def wait(op, name, until=active):
            return await await_before_deadline(
                op, deadline=until, pending=self.pending, name=name
            )

        try:
            self.resources.append(OwnedResource("invocation_lock", lock))
            await wait(lock.start(), "invocation_lock")
            self.resources.append(OwnedResource("delivery_worker", worker))
            await wait(worker.start(), "delivery_worker")
            ready_end = min(active, loop.time() + owned.limits.readiness_max_seconds)
            ready = await wait(worker.check_readiness(), "delivery_worker", ready_end)
            if ready.get("status") != "PASS":
                raise RuntimeContractError(RuntimeReason.READINESS_REJECTED)
            self.resources.append(OwnedResource("consumer", broker))
            confirmed = await wait(broker.start(owned), "consumer", ready_end)
            if type(confirmed) is not int or confirmed != owned.start_offset:  # noqa: E721
                raise RuntimeContractError(RuntimeReason.READINESS_REJECTED)
            tp = TopicPartition("aegis.incidents", owned.partition)
            tracker = PartitionOffsetTracker({tp: confirmed})
            status = "STOPPED_UNSETTLED"
            for pin in owned.deliveries:
                worker.progress = {}
                worker._sequence = 0
                raw = None
                while raw is None:
                    raw = await wait(
                        broker.poll(
                            min(
                                owned.limits.poll_timeout_ms,
                                max(1, int((active - loop.time()) * 1000)),
                            )
                        ),
                        "consumer",
                    )
                coordinate = RuntimeCoordinate(
                    topic=raw.topic, partition=raw.partition, offset=raw.offset
                )
                if coordinate != pin.coordinate:
                    raise RuntimeContractError(RuntimeReason.INPUT_REJECTED)
                tracker.observe(tp, coordinate.offset)
                observations.append(
                    dict(
                        coordinate=coordinate.model_dump(mode="json"),
                        value_sha256=hashlib.sha256(raw.value).hexdigest()
                        if isinstance(raw.value, bytes)
                        else None,
                        key_sha256=hashlib.sha256(raw.key).hexdigest()
                        if isinstance(raw.key, bytes)
                        else None,
                    )
                )
                try:
                    if (
                        not isinstance(raw.key, bytes)
                        or not isinstance(raw.value, bytes)
                        or len(raw.headers or ()) > owned.limits.max_headers
                    ):
                        raise RuntimeContractError(RuntimeReason.INPUT_REJECTED)
                    size = (
                        len(raw.key)
                        + len(raw.value)
                        + sum(len(k.encode()) + len(v) for k, v in raw.headers or ())
                    )
                    wire_bytes += size
                    observations[-1]["wire_bytes"] = size
                    if wire_bytes > owned.limits.max_cumulative_wire_bytes:
                        raise RuntimeContractError(RuntimeReason.LIMIT_EXCEEDED)
                    record = RuntimeWireRecord(
                        coordinate=coordinate,
                        key=raw.key,
                        value=raw.value,
                        headers=tuple(raw.headers or ()),
                    )
                    record = validate_runtime_delivery(
                        record, expected=pin, limits=owned.limits
                    )
                    validate_source_bundle(self.repository, bundle)
                    result = await wait(
                        worker.execute(record, pin, descriptors[coordinate.offset]),
                        "delivery_worker",
                        min(
                            active,
                            loop.time() + owned.limits.per_delivery_deadline_seconds,
                        ),
                    )
                    result = _fresh(result, RuntimeDeliveryResult)
                    from app.rca.identity import derive_request_id
                    from app.rca.models import DeliveryRequestIdentity

                    expected_request = derive_request_id(
                        DeliveryRequestIdentity(
                            tenant_id=pin.source.tenant_id,
                            environment=pin.source.environment,
                            publication_event_id=pin.publication_event_id,
                        )
                    )
                    if result.coordinate != coordinate or (
                        result.request_id is not None
                        and result.request_id != expected_request
                    ):
                        raise RuntimeContractError(RuntimeReason.READ_LINEAGE_MISMATCH)
                    validate_source_bundle(self.repository, bundle)
                except Exception as exc:
                    if active_obs is not None and isinstance(
                        worker, _ISOLATED_WORKER_CLS
                    ):
                        if not getattr(
                            worker, "_last_delivery_observation_received", False
                        ):
                            active_obs.record_ipc_loss("IPC_UNAVAILABLE")
                    reason = (
                        exc.reason
                        if isinstance(exc, RuntimeContractError)
                        else RuntimeReason.INPUT_REJECTED
                    )
                    outcome = {
                        RuntimeReason.DEADLINE_EXCEEDED: DeliveryOutcome.DEADLINE_EXCEEDED,
                        RuntimeReason.EXECUTION_PIN_MISMATCH: DeliveryOutcome.EXECUTION_PIN_MISMATCH,
                        RuntimeReason.RESTART_BINDING_MISSING: DeliveryOutcome.RESTART_BINDING_MISSING,
                        RuntimeReason.RESTART_BINDING_CONFLICT: DeliveryOutcome.RESTART_BINDING_CONFLICT,
                        RuntimeReason.CLAIM_LOST: DeliveryOutcome.CLAIM_LOST,
                        RuntimeReason.INVOCATION_OWNERSHIP_DENIED: DeliveryOutcome.INVOCATION_OWNERSHIP_DENIED,
                    }.get(reason, DeliveryOutcome.INPUT_REJECTED)
                    result = RuntimeDeliveryResult(
                        coordinate=coordinate,
                        outcome=outcome,
                        offset_commit_eligible=False,
                        context_queries=worker.progress.get("CONTEXT", 0),
                        computation_invocations=worker.progress.get("COMPUTATION", 0),
                        failure=RuntimeFailureRecord(
                            reason=reason, stage="INPUT", recoverable=True
                        ),
                    )
                results.append(result)
                if not result.offset_commit_eligible:
                    break
                tracker.mark_settled(
                    tp, coordinate.offset, DeliverySettlementState.SETTLED_ACKNOWLEDGED
                )
                target = tracker.compute_committable_offsets()[tp]
                commit_end = min(
                    active,
                    loop.time() + owned.limits.offset_commit_total_timeout_seconds,
                )
                settled = False
                commit_prov = None
                if active_obs is not None:
                    commit_extra: dict[str, Any] = {
                        "tenant_id": str(pin.source.tenant_id),
                        "environment": pin.source.environment,
                        "incident_id": str(pin.source.incident_id),
                        "incident_revision": pin.source.incident_revision,
                        "incident_revision_fingerprint": pin.source.incident_revision_fingerprint,
                        "handoff_fingerprint": pin.source.handoff_fingerprint,
                    }
                    if result.request_id is not None:
                        commit_extra["request_id"] = str(result.request_id)
                    if result.analysis_id is not None:
                        commit_extra["analysis_id"] = str(result.analysis_id)
                    commit_prov = safe_merge_provenance(
                        merge_provenance_from_delivery_pin(
                            pin, invocation_id=str(owned.invocation_id)
                        ),
                        **commit_extra,
                    )
                for attempt in range(owned.limits.max_offset_commit_attempts):
                    try:
                        if active_obs is None:
                            await wait(broker.commit(target), "consumer", commit_end)
                        elif (
                            getattr(type(broker), "commit", None)
                            is _KAFKA_BROKER_COMMIT_FN
                        ):
                            await wait(
                                broker.commit(
                                    target,
                                    attempt_number=attempt + 1,
                                    observer=active_obs,
                                    observation_provenance=commit_prov,
                                ),
                                "consumer",
                                commit_end,
                            )
                        else:
                            assert commit_prov is not None
                            with active_obs.operation(
                                "runtime.offset_commit_attempt",
                                route="RUNTIME_OFFSET_COMMIT",
                                provenance=commit_prov,
                                attempt_number=attempt + 1,
                                network_send_started=True,
                            ) as commit_span:
                                try:
                                    await wait(
                                        broker.commit(target), "consumer", commit_end
                                    )
                                except BaseException as commit_exc:
                                    try:
                                        c_code, c_rec = _classify_runtime_exception(
                                            commit_exc
                                        )
                                        commit_span.classify_failure(
                                            failure_code=c_code, recoverable=c_rec
                                        )
                                    except Exception:
                                        pass
                                    raise
                                try:
                                    commit_span.set_fields(reported_failure_count=0)
                                except Exception:
                                    pass
                        tracker.record_committed({tp: target})
                        confirmed = target
                        settled = True
                        break
                    except Exception:
                        # Do not overlap a timed-out commit with another attempt.
                        if any(p.name == "consumer" for p in self.pending):
                            break
                        if attempt + 1 < owned.limits.max_offset_commit_attempts:
                            await wait(
                                asyncio.sleep(
                                    owned.limits.offset_commit_retry_delay_ms / 1000
                                ),
                                "retry",
                                commit_end,
                            )
                if not settled:
                    results[-1] = result.model_copy(
                        update=dict(
                            outcome=DeliveryOutcome.OFFSET_COMMIT_UNCERTAIN,
                            offset_commit_eligible=False,
                            failure=RuntimeFailureRecord(
                                reason=RuntimeReason.SETTLEMENT_REJECTED,
                                stage="OFFSET",
                                recoverable=True,
                            ),
                        )
                    )
                    break
            if (
                len(results) == len(owned.deliveries)
                and results
                and all(r.offset_commit_eligible for r in results)
            ):
                status = "COMPLETE"
        except asyncio.CancelledError:
            status = "DEADLINE_EXCEEDED"
            deadline_exceeded = True
            raise
        except Exception as exc:
            reason = (
                exc.reason
                if isinstance(exc, RuntimeContractError)
                else RuntimeReason.INPUT_REJECTED
            )
            observations.append(
                dict(
                    failure=RuntimeFailureRecord(
                        reason=reason,
                        stage="READINESS" if status == "STARTUP_FAILED" else "INPUT",
                        recoverable=True,
                    ).model_dump(mode="json")
                )
            )
            if (
                isinstance(exc, RuntimeContractError)
                and exc.reason is RuntimeReason.DEADLINE_EXCEEDED
            ):
                status = "DEADLINE_EXCEEDED"
                deadline_exceeded = True
        finally:
            if active_obs is None:
                clean = await self.close(deadline=end)
            else:
                clean = await self.close(
                    deadline=end,
                    observer=active_obs,
                    observation_provenance=safe_merge_provenance(
                        tenant_id=str(owned.trusted_tenant_id),
                        environment=owned.trusted_environment,
                        run_id=str(owned.invocation_id),
                    ),
                )
            self._running = False
        # Finalize any progress drained from a killed worker before reporting it.
        if results and not results[-1].offset_commit_eligible:
            results[-1] = results[-1].model_copy(
                update=dict(
                    context_queries=worker.progress.get("CONTEXT", 0),
                    computation_invocations=worker.progress.get("COMPUTATION", 0),
                )
            )
        elapsed = time.monotonic_ns() - start
        deadline_exceeded = (
            deadline_exceeded
            or elapsed > owned.limits.invocation_deadline_seconds * 1_000_000_000
            or any(r.outcome is DeliveryOutcome.DEADLINE_EXCEEDED for r in results)
        )
        if not clean:
            status = "STOPPED_CLEANUP_PENDING"
        elif deadline_exceeded:
            status = "DEADLINE_EXCEEDED"
        if wire_bytes > owned.limits.max_cumulative_wire_bytes:
            # The bounded C1 success/result contract cannot represent this actual
            # overrun. Retain the measured failure instead of clamping its count.
            failure = RuntimeContractError(RuntimeReason.LIMIT_EXCEEDED)
            failure.execution_diagnostics = dict(  # type: ignore[attr-defined]
                wire_bytes_consumed=wire_bytes,
                confirmed_next_offset=confirmed,
                cleanup_complete=clean,
                observations=tuple(observations),
            )
            raise failure
        return RuntimeExecution(
            RuntimeRunResult(
                invocation_id=owned.invocation_id,
                status=status,
                deliveries=tuple(results),
                resources=tuple(
                    RuntimeResourceState(
                        name=r.name,
                        acquired=True,
                        stop_attempted=r.stop_attempted,
                        closed=r.closed,
                    )
                    for r in self.resources
                ),
                elapsed_ns=elapsed,
                deadline_exceeded=deadline_exceeded,
                cleanup_complete=clean,
                limits=owned.limits,
                start_position=owned.start_offset,
                confirmed_next_offset=confirmed,
                wire_bytes_consumed=wire_bytes,
            ),
            tuple(observations),
            clean,
        )


class _SQLDeliveryExecutor:
    """Child-only concrete wiring of the approved lifecycle, M1 and E1."""

    def __init__(
        self,
        config: dict[str, Any],
        plan: ControlledRCAInvocation,
        bundle: RuntimeSourceBundle,
        repository: Path,
        *,
        observer: Any | None = None,
    ):
        from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
        from app.rca.read_contracts import (
            ReadAuthorizationContext,
            ReadCapability,
            authorize_read_context,
        )

        allowed = {
            "postgres_url",
            "read_postgres_url",
            "read_auth",
            "neo4j_uri",
            "neo4j_user",
            "neo4j_password",
            "neo4j_database",
            "metrics_url",
            "logs_url",
            "logs_user",
            "logs_password",
        }
        if set(config) - allowed or not {
            "postgres_url",
            "read_postgres_url",
            "read_auth",
        } <= set(config):
            raise RuntimeContractError(RuntimeReason.AUTHORITY_REJECTED)
        self.config = config
        self.plan = plan
        self.bundle = bundle
        self.repository = repository
        self.auth = ReadAuthorizationContext.model_validate_json(
            _json(config["read_auth"])
        )
        if (self.auth.trusted_tenant_id, self.auth.trusted_environment) != (
            plan.trusted_tenant_id,
            plan.trusted_environment,
        ):
            raise RuntimeContractError(RuntimeReason.AUTHORITY_REJECTED)
        self._read_verifier = (
            lambda auth, cap: auth == self.auth
            and cap in self.auth.allowed_capabilities
        )
        for cap in (
            ReadCapability.RCA_READ_HISTORY,
            ReadCapability.RCA_EXPORT_PHASE6_HANDOFF,
        ):
            authorize_read_context(
                auth_context=self.auth,
                required_capability=cap,
                authorization_verifier=self._read_verifier,
            )
        self.engines = []
        self.http = None
        self.topology = None
        self.observer = observer
        for field_name in ("postgres_url", "read_postgres_url"):
            if type(config[field_name]) is not str or len(config[field_name]) > 4096:  # noqa: E721
                raise RuntimeContractError(RuntimeReason.AUTHORITY_REJECTED)
        settings = dict(
            command_timeout=30,
            server_settings={"statement_timeout": "30000", "lock_timeout": "5000"},
        )
        self.engine = create_async_engine(config["postgres_url"], connect_args=settings)
        self.engines.append(self.engine)
        self.read_engine = create_async_engine(
            config["read_postgres_url"], connect_args=settings
        )
        self.engines.append(self.read_engine)
        self.sf = async_sessionmaker(self.engine, expire_on_commit=False)
        self.read_sf = async_sessionmaker(self.read_engine, expire_on_commit=False)

    async def readiness(self) -> dict[str, Any]:
        from sqlalchemy import text
        from app.rca.repository import SqlAlchemyRCARepository
        from app.rca.read_repository import SqlAlchemyRCAReadRepository

        async with self.sf() as session, session.begin():
            repo = SqlAlchemyRCARepository(session, self.plan.trusted_tenant_id)
            await repo.verify_runtime_role_and_isolation()
            await repo.bind_tenant_context()
            schema_head = await session.scalar(
                text("SELECT version_num FROM alembic_version")
            )
            if schema_head not in {"20261210_0005", "20261223_0006"}:
                raise RuntimeContractError(RuntimeReason.READINESS_REJECTED)
            privileges = (
                await session.execute(
                    text(
                        "SELECT has_table_privilege(current_user,'rca_runtime_checkpoints','SELECT'),has_table_privilege(current_user,'rca_runtime_checkpoints','INSERT'),has_table_privilege(current_user,'rca_runtime_checkpoints','UPDATE'),has_table_privilege(current_user,'rca_runtime_checkpoints','DELETE'),has_table_privilege(current_user,'rca_runtime_checkpoints','TRUNCATE')"
                    )
                )
            ).one()
            if tuple(privileges) != (True, True, False, False, False):
                raise RuntimeContractError(RuntimeReason.READINESS_REJECTED)
        async with self.read_sf() as session, session.begin():
            read_repo = SqlAlchemyRCAReadRepository(
                session, self.plan.trusted_tenant_id, self.plan.trusted_environment
            )
            await read_repo.enforce_read_only_transaction()
        return dict(
            status="PASS",
            postgres=True,
            read_role=True,
            schema_head=schema_head,
            provider_warmup_queries=0,
        )

    async def execute(
        self,
        record: RuntimeWireRecord,
        pin: RuntimeDeliveryPin,
        descriptor: dict[str, Any],
        progress: Callable[[str], None],
        *,
        observer: Any | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: Any | None = None,
    ) -> RuntimeDeliveryResult:
        from decimal import Decimal
        from sqlalchemy import select
        import httpx
        from app.correlation.blast_radius import BlastRadiusPolicy
        from app.correlation.config import (
            CorrelationConfig,
            compute_correlation_config_fingerprint,
        )
        from app.correlation.handoff import serialize_phase5_handoff
        from app.correlation.publication import (
            validate_incident_publication,
            decode_incident_publication_structural,
        )
        from app.correlation.serialization import serialize_incident_aggregate
        from app.correlation.topology import TopologySnapshot
        from app.correlation.topology_neo4j import Neo4jTopologyProvider
        from app.models.incident import IncidentPublicationIntentRecord
        from app.models.rca_runtime import RCARuntimeCheckpointRecord
        from app.rca.adapters import ScopedMetricReader, ScopedEvidenceReader
        from app.rca.config import RCAPolicyConfig, compute_policy_fingerprint
        from app.rca.context import (
            RCAContextAssemblyRequest,
            RCAContextProviders,
            PinnedTopologySource,
            assemble_rca_context,
        )
        from app.rca.engine import compute_analysis
        from app.rca.identity import derive_request_id
        from app.rca.models import DeliveryRequestIdentity, FailureCode
        from app.rca.persistence_contracts import (
            CallerScopeBinding,
            TERMINAL_REQUEST_STATES,
        )
        from app.rca.repository import SqlAlchemyRCARepository
        from app.rca.runtime_checkpoint import (
            SqlAlchemyRuntimeCheckpointRepository,
            build_runtime_checkpoint_payload,
            RuntimeCheckpointError,
        )
        from app.rca.observability import (
            active_observer,
            merge_provenance_from_delivery_pin,
            observe_validate_rca_input,
            provenance_from_validated_input,
            safe_merge_provenance,
        )
        from app.rca.runtime_contracts import (
            RuntimeCheckpointPins,
        )
        from app.rca.service import (
            RCAPersistenceService,
            build_delivery_admission_command,
            RCALifecycleExecutionError,
        )

        active_obs = active_observer(
            observer if observer is not None else getattr(self, "observer", None)
        )

        async def _execute_body(
            delivery_span: Any | None,
            delivery_prov: Any | None,
        ) -> RuntimeDeliveryResult:
            if set(descriptor) != {
                "snapshot",
                "correlation_config",
                "blast_policy",
                "rca_policy",
            }:
                raise RuntimeContractError(RuntimeReason.TRUTH_BOUNDARY_REJECTED)
            snapshot = TopologySnapshot.model_validate_json(
                _json(descriptor["snapshot"])
            )
            correlation = CorrelationConfig.model_validate_json(
                _json(descriptor["correlation_config"])
            )
            blast = BlastRadiusPolicy.model_validate_json(
                _json(descriptor["blast_policy"])
            )
            policy = RCAPolicyConfig.model_validate_json(
                _json(descriptor["rca_policy"])
            )
            if (
                compute_correlation_config_fingerprint(correlation)
                != pin.correlation_config_fingerprint
                or hashlib.sha256(_json(blast.model_dump(mode="json"))).hexdigest()
                != pin.blast_policy_fingerprint
                or compute_policy_fingerprint(policy)
                != pin.execution.policy_fingerprint
            ):
                raise RuntimeContractError(RuntimeReason.INPUT_REJECTED)
            structural = decode_incident_publication_structural(
                raw_key=record.key,
                raw_value=record.value,
                headers=record.headers,
                require_canonical_bytes=True,
            )
            reference = structural.handoff.topology_context.topology_snapshot
            # Execution headers are bound by the independently authenticated complete
            # wire digest; they are never used as tenant/operator authorization.
            publication = validate_incident_publication(
                raw_key=record.key,
                raw_value=record.value,
                headers=record.headers,
                snapshot=snapshot,
                expected_topology=reference,
                expected_blast_radius_policy=blast,
                expected_correlation_config=correlation,
                expected_execution_context=structural.execution_context,
                expected_producer_version=pin.expected_producer_version,
                expected_tenant_id=pin.source.tenant_id,
                require_canonical_bytes=True,
            )
            if delivery_span is not None and delivery_prov is not None:
                plan_obj = getattr(self, "plan", None)
                delivery_prov = merge_provenance_from_delivery_pin(
                    pin,
                    invocation_id=(
                        str(plan_obj.invocation_id) if plan_obj is not None else None
                    ),
                    base=delivery_prov,
                )
                delivery_span.bind(delivery_prov)
            source = pin.source
            rca_input = observe_validate_rca_input(
                raw_handoff=serialize_phase5_handoff(publication.handoff),
                expected_tenant_id=source.tenant_id,
                expected_environment=source.environment,
                expected_incident_id=source.incident_id,
                expected_revision=source.incident_revision,
                expected_revision_fingerprint=source.incident_revision_fingerprint,
                expected_handoff_fingerprint=source.handoff_fingerprint,
                snapshot=snapshot,
                expected_topology=reference,
                expected_blast_policy=blast,
                execution=pin.execution,
                observer=active_obs,
                operation="input.validate_delivery",
                route="INPUT_VALIDATE_DELIVERY",
                parent_operation_id=(
                    delivery_span.operation_id
                    if delivery_span is not None
                    else parent_operation_id
                ),
                provenance=delivery_prov,
            )
            if (
                rca_input.source != source
                or publication.event_id != pin.publication_event_id
            ):
                raise RuntimeContractError(RuntimeReason.INPUT_REJECTED)
            scope = CallerScopeBinding(
                trusted_tenant_id=source.tenant_id,
                trusted_environment=source.environment,
                expected_incident_id=source.incident_id,
                expected_incident_revision=source.incident_revision,
                expected_incident_revision_fingerprint=source.incident_revision_fingerprint,
                expected_handoff_fingerprint=source.handoff_fingerprint,
            )
            request_id = derive_request_id(
                DeliveryRequestIdentity(
                    tenant_id=source.tenant_id,
                    environment=source.environment,
                    publication_event_id=publication.event_id,
                )
            )
            if delivery_span is not None and delivery_prov is not None:
                delivery_prov = safe_merge_provenance(
                    provenance_from_validated_input(rca_input, base=delivery_prov),
                    request_id=str(request_id),
                )
                delivery_span.bind(delivery_prov)
            state: dict[str, Any] = {}

            async def _run_delivery_tx(session: Any) -> Any:
                async with session.begin():
                    base = SqlAlchemyRCARepository(session, source.tenant_id)
                    await base.verify_runtime_role_and_isolation()
                    await base.bind_tenant_context()
                    await base.verify_phase4_anchor(scope)
                    intent = await session.scalar(
                        select(IncidentPublicationIntentRecord).where(
                            IncidentPublicationIntentRecord.tenant_id
                            == source.tenant_id,
                            IncidentPublicationIntentRecord.incident_id
                            == source.incident_id,
                            IncidentPublicationIntentRecord.revision
                            == Decimal(source.incident_revision),
                        )
                    )
                    if (
                        intent is None
                        or bytes(intent.aggregate_payload)
                        != serialize_incident_aggregate(publication.incident)
                        or intent.intent_time != publication.payload.intent_time
                    ):
                        raise RuntimeContractError(RuntimeReason.INPUT_REJECTED)
                    return await base.load_request(
                        request_id=request_id, caller_scope=scope
                    )

            async with self.sf() as session:
                if active_obs is not None and delivery_prov is not None:
                    with active_obs.operation(
                        "runtime.transaction",
                        route="RUNTIME_DELIVERY_TRANSACTION",
                        provenance=delivery_prov,
                        parent_operation_id=(
                            delivery_span.operation_id
                            if delivery_span is not None
                            else parent_operation_id
                        ),
                    ) as tx_span:
                        try:
                            previous = await _run_delivery_tx(session)
                        except BaseException as tx_exc:
                            try:
                                t_code, t_rec = _classify_runtime_exception(tx_exc)
                                tx_span.classify_failure(
                                    failure_code=t_code, recoverable=t_rec
                                )
                            except Exception:
                                pass
                            raise
                else:
                    previous = await _run_delivery_tx(session)

            digest = hashlib.sha256(serialize_runtime_contract(self.bundle)).hexdigest()
            if previous is not None:
                if (
                    previous.rca_input.source != source
                    or previous.rca_input.execution != pin.execution
                ):
                    raise RuntimeContractError(RuntimeReason.EXECUTION_PIN_MISMATCH)
                rca_input = previous.rca_input
            terminal = (
                previous is not None
                and previous.request_state in TERMINAL_REQUEST_STATES
            )
            if (
                not terminal
                and rca_input.execution.executed_source_bundle_sha256 != digest
            ):
                raise RuntimeContractError(RuntimeReason.EXECUTION_PIN_MISMATCH)

            async def checkpoint():
                async def _run_ckpt_tx(session: Any):
                    async with session.begin():
                        base = SqlAlchemyRCARepository(session, source.tenant_id)
                        await base.verify_runtime_role_and_isolation()
                        await base.bind_tenant_context()
                        req = await base.load_request(
                            request_id=request_id, caller_scope=scope
                        )
                        if req is None or req.bound_context_fingerprint is None:
                            raise RuntimeCheckpointError("RESTART_BINDING_MISSING")
                        assembly_fp = await session.scalar(
                            select(
                                RCARuntimeCheckpointRecord.assembly_fingerprint
                            ).where(
                                RCARuntimeCheckpointRecord.tenant_id
                                == source.tenant_id,
                                RCARuntimeCheckpointRecord.request_id == request_id,
                            )
                        )
                        if assembly_fp is None:
                            raise RuntimeCheckpointError("RESTART_BINDING_MISSING")
                        # Assembly digest is authoritative immutable PG metadata, while
                        # scope/execution/original-wire pins are independently supplied.
                        pins = RuntimeCheckpointPins(
                            request_id,
                            source,
                            req.bound_context_fingerprint,
                            assembly_fp,
                            req.rca_input.execution,
                            pin.wire,
                        )
                        repo = SqlAlchemyRuntimeCheckpointRepository(
                            session, source.tenant_id, expected=pins
                        )
                        retained = await repo.load_runtime_checkpoint(
                            request_id=request_id, caller_scope=scope
                        )
                        state["pins"] = pins
                        return retained, pins

                nonlocal delivery_prov
                async with self.sf() as session:
                    if active_obs is not None and delivery_prov is not None:
                        with active_obs.operation(
                            "runtime.transaction",
                            route="RUNTIME_CHECKPOINT_TRANSACTION",
                            provenance=delivery_prov,
                            parent_operation_id=(
                                delivery_span.operation_id
                                if delivery_span is not None
                                else parent_operation_id
                            ),
                        ) as ck_span:
                            try:
                                retained, pins = await _run_ckpt_tx(session)
                            except BaseException as ck_exc:
                                try:
                                    c_code, c_rec = _classify_runtime_exception(ck_exc)
                                    ck_span.classify_failure(
                                        failure_code=c_code, recoverable=c_rec
                                    )
                                except Exception:
                                    pass
                                raise
                            try:
                                delivery_prov = safe_merge_provenance(
                                    delivery_prov,
                                    context_fingerprint=pins.context_fingerprint,
                                )
                                ck_span.bind(delivery_prov)
                                if delivery_span is not None:
                                    delivery_span.bind(delivery_prov)
                            except Exception:
                                pass
                            return retained, pins
                    return await _run_ckpt_tx(session)

            if (
                previous is not None
                and previous.bound_context_fingerprint is not None
                and not terminal
            ):
                await checkpoint()

            def factory(session, tenant):
                if "pins" not in state:
                    return SqlAlchemyRCARepository(session, tenant)
                return SqlAlchemyRuntimeCheckpointRepository(
                    session,
                    tenant,
                    expected=state["pins"],
                    payload=state.get("payload"),
                )

            if active_obs is not None:
                service = RCAPersistenceService(
                    self.sf,
                    default_lease_seconds=35,
                    repository_factory=factory,
                    observer=active_obs,
                )
            else:
                service = RCAPersistenceService(
                    self.sf,
                    default_lease_seconds=35,
                    repository_factory=factory,
                )

            async def provide(admitted):
                nonlocal delivery_prov
                progress("CONTEXT")
                if not all(
                    self.config.get(k)
                    for k in (
                        "neo4j_uri",
                        "neo4j_user",
                        "neo4j_password",
                        "metrics_url",
                        "logs_url",
                    )
                ):
                    raise RCALifecycleExecutionError(
                        stage="CONTEXT",
                        code=FailureCode.CONTEXT_FAILURE,
                        recoverable=True,
                    )
                if self.http is None:
                    self.http = httpx.AsyncClient(follow_redirects=False)
                if self.topology is None:
                    self.topology = Neo4jTopologyProvider(
                        uri=self.config["neo4j_uri"],
                        username=self.config["neo4j_user"],
                        password=self.config["neo4j_password"],
                        database=self.config.get("neo4j_database"),
                        topology_id=source.topology.topology_id,
                        topology_version=source.topology.topology_version,
                    )
                request = RCAContextAssemblyRequest(
                    raw_handoff=serialize_phase5_handoff(publication.handoff),
                    expected_tenant_id=source.tenant_id,
                    expected_environment=source.environment,
                    expected_incident_id=source.incident_id,
                    expected_revision=source.incident_revision,
                    expected_revision_fingerprint=source.incident_revision_fingerprint,
                    expected_handoff_fingerprint=source.handoff_fingerprint,
                    expected_topology=reference,
                    expected_blast_policy=blast,
                    execution=admitted.execution,
                    policy=policy,
                )
                if active_obs is not None:
                    assembly = await assemble_rca_context(
                        request=request,
                        providers=RCAContextProviders(
                            topology=PinnedTopologySource(provider=self.topology),
                            metrics=ScopedMetricReader(
                                self.config["metrics_url"], client=self.http
                            ),
                            logs=ScopedEvidenceReader(
                                self.config["logs_url"],
                                user=self.config.get("logs_user"),
                                password=self.config.get("logs_password"),
                                client=self.http,
                            ),
                            changes=ScopedEvidenceReader(
                                self.config["logs_url"],
                                user=self.config.get("logs_user"),
                                password=self.config.get("logs_password"),
                                client=self.http,
                            ),
                        ),
                        remaining_query_budget_seconds=min(
                            10, self.plan.limits.provider_query_budget_seconds
                        ),
                        remaining_run_deadline_seconds=self.plan.limits.per_delivery_deadline_seconds,
                        observer=active_obs,
                        parent_operation_id=(
                            delivery_span.operation_id
                            if delivery_span is not None
                            else parent_operation_id
                        ),
                        observation_provenance=delivery_prov,
                    )
                else:
                    assembly = await assemble_rca_context(
                        request=request,
                        providers=RCAContextProviders(
                            topology=PinnedTopologySource(provider=self.topology),
                            metrics=ScopedMetricReader(
                                self.config["metrics_url"], client=self.http
                            ),
                            logs=ScopedEvidenceReader(
                                self.config["logs_url"],
                                user=self.config.get("logs_user"),
                                password=self.config.get("logs_password"),
                                client=self.http,
                            ),
                            changes=ScopedEvidenceReader(
                                self.config["logs_url"],
                                user=self.config.get("logs_user"),
                                password=self.config.get("logs_password"),
                                client=self.http,
                            ),
                        ),
                        remaining_query_budget_seconds=min(
                            10, self.plan.limits.provider_query_budget_seconds
                        ),
                        remaining_run_deadline_seconds=self.plan.limits.per_delivery_deadline_seconds,
                    )
                if any(f.recoverable for f in assembly.failures):
                    raise RCALifecycleExecutionError(
                        stage="CONTEXT",
                        code=FailureCode.CONTEXT_FAILURE,
                        recoverable=True,
                    )
                payload = build_runtime_checkpoint_payload(
                    assembly=assembly, wire=record
                )
                state.update(
                    payload=payload,
                    pins=RuntimeCheckpointPins(
                        request_id,
                        source,
                        assembly.context.context_fingerprint,
                        payload.assembly_fingerprint,
                        admitted.execution,
                        pin.wire,
                    ),
                )
                if delivery_span is not None and delivery_prov is not None:
                    try:
                        delivery_prov = safe_merge_provenance(
                            delivery_prov,
                            context_fingerprint=assembly.context.context_fingerprint,
                        )
                        delivery_span.bind(delivery_prov)
                    except Exception:
                        pass
                return assembly.context

            async def compute(value):
                progress("COMPUTATION")
                retained, pins = await checkpoint()
                validate_source_bundle(self.repository, self.bundle)
                if active_obs is not None:
                    out = compute_analysis(
                        value,
                        checkpoint=retained,
                        expected=pins,
                        executed_source_bundle_sha256=digest,
                        observer=active_obs,
                        parent_operation_id=(
                            delivery_span.operation_id
                            if delivery_span is not None
                            else parent_operation_id
                        ),
                        observation_provenance=delivery_prov,
                    )
                else:
                    out = compute_analysis(
                        value,
                        checkpoint=retained,
                        expected=pins,
                        executed_source_bundle_sha256=digest,
                    )
                validate_source_bundle(self.repository, self.bundle)
                return out

            if active_obs is not None:
                outcome = await service.execute_delivery_lifecycle(
                    command=build_delivery_admission_command(
                        publication_event_id=publication.event_id,
                        rca_input=rca_input,
                    ),
                    caller_scope=scope,
                    context_provider=provide,
                    analysis_computer=compute,
                    lease_seconds=35,
                    observer=active_obs,
                    parent_operation_id=(
                        delivery_span.operation_id
                        if delivery_span is not None
                        else parent_operation_id
                    ),
                    observation_provenance=delivery_prov,
                )
            else:
                outcome = await service.execute_delivery_lifecycle(
                    command=build_delivery_admission_command(
                        publication_event_id=publication.event_id,
                        rca_input=rca_input,
                    ),
                    caller_scope=scope,
                    context_provider=provide,
                    analysis_computer=compute,
                    lease_seconds=35,
                )
            result_outcome = DeliveryOutcome(outcome.outcome.value)
            analysis = outcome.analysis
            registration = outcome.registration
            if (
                analysis is None
                and outcome.request.analysis_id is not None
                and registration is None
            ):
                registration = await service.load_analysis(
                    tenant_id=source.tenant_id,
                    analysis_id=outcome.request.analysis_id,
                    caller_scope=scope,
                )
                if registration is None:
                    raise RuntimeContractError(RuntimeReason.READ_LINEAGE_MISMATCH)
            if delivery_span is not None and delivery_prov is not None:
                try:
                    extra_d: dict[str, Any] = {}
                    if outcome.bound_context is not None:
                        extra_d["context_fingerprint"] = (
                            outcome.bound_context.context_fingerprint
                        )
                    if analysis is not None:
                        extra_d["analysis_id"] = str(analysis.analysis_id)
                        extra_d["context_fingerprint"] = (
                            analysis.identity.context_fingerprint
                        )
                    elif outcome.request.analysis_id is not None:
                        extra_d["analysis_id"] = str(outcome.request.analysis_id)
                    if extra_d:
                        delivery_prov = safe_merge_provenance(delivery_prov, **extra_d)
                        delivery_span.bind(delivery_prov)
                except Exception:
                    pass
            if analysis is not None:
                if active_obs is not None:
                    eligible_handoff = await self.verify_durable_result(
                        analysis,
                        scope,
                        observer=active_obs,
                        parent_operation_id=(
                            delivery_span.operation_id
                            if delivery_span is not None
                            else parent_operation_id
                        ),
                        observation_provenance=delivery_prov,
                    )
                else:
                    eligible_handoff = await self.verify_durable_result(analysis, scope)
                if analysis.status.value == "FAILED":
                    result_outcome = DeliveryOutcome.TERMINAL_FAILED_COMMITTED
                elif not eligible_handoff:
                    result_outcome = (
                        DeliveryOutcome.HANDOFF_INELIGIBLE_AFTER_TERMINAL_RESULT
                    )
            if delivery_span is not None:
                try:
                    delivery_span.set_fields(
                        business_reason=result_outcome.value,
                        reported_failure_count=1 if outcome.failure is not None else 0,
                    )
                except Exception:
                    pass
            return RuntimeDeliveryResult(
                coordinate=record.coordinate,
                outcome=result_outcome,
                request_id=outcome.request.request_id,
                analysis_id=analysis.analysis_id
                if analysis is not None
                else outcome.request.analysis_id,
                generation=analysis.generation
                if analysis is not None
                else registration.generation
                if registration
                else None,
                result_fingerprint=analysis.result_fingerprint
                if analysis is not None
                else None,
                terminal_analysis_status=analysis.status
                if analysis is not None
                else None,
                offset_commit_eligible=analysis is not None,
                context_queries=outcome.context_queries,
                computation_invocations=outcome.computation_invocations,
            )

        if active_obs is None:
            return await _execute_body(None, None)

        initial_prov = safe_merge_provenance(observation_provenance)
        with active_obs.operation(
            "runtime.delivery",
            route="RUNTIME_DELIVERY",
            provenance=initial_prov,
            parent_operation_id=parent_operation_id,
        ) as delivery_span:
            try:
                return await _execute_body(delivery_span, initial_prov)
            except BaseException as exc:
                try:
                    code, rec = _classify_runtime_exception(exc)
                    delivery_span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise

    async def verify_durable_result(
        self,
        analysis,
        scope,
        *,
        observer: Any | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: Any | None = None,
    ) -> bool:
        from app.rca.read_contracts import RCAPhase6HandoffError

        try:
            if (
                observer is None
                and parent_operation_id is None
                and observation_provenance is None
            ):
                return await self._verify_durable_result(analysis, scope)
            return await self._verify_durable_result(
                analysis,
                scope,
                observer=observer,
                parent_operation_id=parent_operation_id,
                observation_provenance=observation_provenance,
            )
        except RCAPhase6HandoffError:
            # The coordinator and private worker preserve RuntimeContractError
            # reasons. Keep typed handoff failures out of their input fallback.
            raise RuntimeContractError(RuntimeReason.HANDOFF_REJECTED) from None

    async def _verify_durable_result(
        self,
        analysis,
        scope,
        *,
        observer: Any | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: Any | None = None,
    ) -> bool:
        from app.rca.read_contracts import (
            HistoricalAnalysisQuery,
            Phase6HandoffExportQuery,
            Phase6HandoffValidationPins,
            RCAPhase6HandoffIneligibleError,
            ReadSelectionMode,
            ReadResolutionState,
            project_persisted_analysis_to_read_view,
        )
        from app.rca.observability import active_observer, safe_merge_provenance
        from app.rca.read_repository import SqlAlchemyRCAReadRepository
        from app.rca.read_service import RCAReadService
        from app.rca.serialization import serialize_rca_contract
        from app.rca.handoff import (
            validate_phase6_handoff,
            serialize_phase6_handoff,
            build_phase6_handoff,
            Phase6HandoffBuildContext,
        )

        active_obs = active_observer(
            observer if observer is not None else getattr(self, "observer", None)
        )
        verify_prov = (
            safe_merge_provenance(
                observation_provenance,
                tenant_id=str(scope.trusted_tenant_id),
                environment=scope.trusted_environment,
                incident_id=str(scope.expected_incident_id),
                incident_revision=scope.expected_incident_revision,
                analysis_id=str(analysis.analysis_id),
            )
            if active_obs is not None
            else None
        )

        async def _load_saved(session: Any):
            async with session.begin():
                repo = SqlAlchemyRCAReadRepository(
                    session, scope.trusted_tenant_id, scope.trusted_environment
                )
                await repo.enforce_read_only_transaction()
                saved_row = await repo.load_analysis_for_handoff(
                    analysis_id=analysis.analysis_id,
                    expected_incident_id=scope.expected_incident_id,
                )
                if (
                    saved_row.registration is None
                    or saved_row.authoritative_incident_revision is None
                    or saved_row.result_record is None
                    or serialize_rca_contract(saved_row.result_record.analysis)
                    != serialize_rca_contract(analysis)
                ):
                    raise RuntimeContractError(RuntimeReason.READ_LINEAGE_MISMATCH)
                return saved_row

        async with self.read_sf() as session:
            if active_obs is not None and verify_prov is not None:
                with active_obs.operation(
                    "runtime.transaction",
                    route="RUNTIME_DURABLE_VERIFY",
                    provenance=verify_prov,
                    parent_operation_id=parent_operation_id,
                ) as vtx_span:
                    try:
                        saved = await _load_saved(session)
                    except BaseException as vtx_exc:
                        try:
                            v_code, v_rec = _classify_runtime_exception(vtx_exc)
                            vtx_span.classify_failure(
                                failure_code=v_code, recoverable=v_rec
                            )
                        except Exception:
                            pass
                        raise
            else:
                saved = await _load_saved(session)

        if active_obs is not None and verify_prov is not None:
            with active_obs.operation(
                "projection.project_persisted_analysis_to_read_view",
                route="RUNTIME_DURABLE_VERIFY",
                provenance=verify_prov,
                parent_operation_id=parent_operation_id,
            ) as pview_span:
                try:
                    expected_view = project_persisted_analysis_to_read_view(
                        selection_mode=ReadSelectionMode.HISTORICAL_BY_ID,
                        trusted_tenant_id=scope.trusted_tenant_id,
                        trusted_environment=scope.trusted_environment,
                        authoritative_incident_revision=saved.authoritative_incident_revision,
                        registration=saved.registration,
                        result_record=saved.result_record,
                        target=saved.target,
                        supersession=saved.supersession,
                        is_latest_for_revision=saved.is_latest_for_revision,
                    )
                except BaseException as pv_exc:
                    try:
                        pv_rec = getattr(pv_exc, "recoverable", None)
                        pview_span.classify_failure(
                            failure_code="PROJECTION_FAILURE",
                            recoverable=pv_rec if type(pv_rec) is bool else None,  # noqa: E721
                        )
                    except Exception:
                        pass
                    raise
                try:
                    pview_span.set_fields(reported_failure_count=0)
                except Exception:
                    pass
        else:
            expected_view = project_persisted_analysis_to_read_view(
                selection_mode=ReadSelectionMode.HISTORICAL_BY_ID,
                trusted_tenant_id=scope.trusted_tenant_id,
                trusted_environment=scope.trusted_environment,
                authoritative_incident_revision=saved.authoritative_incident_revision,
                registration=saved.registration,
                result_record=saved.result_record,
                target=saved.target,
                supersession=saved.supersession,
                is_latest_for_revision=saved.is_latest_for_revision,
            )

        if active_obs is not None:
            reader = RCAReadService(self.read_sf, observer=active_obs)
            view = await reader.read_analysis(
                query=HistoricalAnalysisQuery(
                    analysis_id=analysis.analysis_id,
                    expected_incident_id=scope.expected_incident_id,
                ),
                auth_context=self.auth,
                authorization_verifier=self._read_verifier,
                observer=active_obs,
                parent_operation_id=parent_operation_id,
                observation_provenance=verify_prov,
            )
        else:
            reader = RCAReadService(self.read_sf)
            view = await reader.read_analysis(
                query=HistoricalAnalysisQuery(
                    analysis_id=analysis.analysis_id,
                    expected_incident_id=scope.expected_incident_id,
                ),
                auth_context=self.auth,
                authorization_verifier=self._read_verifier,
            )
        if view != expected_view:
            raise RuntimeContractError(RuntimeReason.READ_LINEAGE_MISMATCH)
        expected_ineligible = None
        try:
            if active_obs is not None and verify_prov is not None:
                with active_obs.operation(
                    "projection.phase6",
                    route="RUNTIME_DURABLE_VERIFY",
                    provenance=verify_prov,
                    parent_operation_id=parent_operation_id,
                ) as p6_span:
                    try:
                        expected_handoff = build_phase6_handoff(
                            analysis=analysis,
                            build_context=Phase6HandoffBuildContext(
                                trusted_tenant_id=scope.trusted_tenant_id,
                                trusted_environment=scope.trusted_environment,
                                authoritative_incident_revision=saved.authoritative_incident_revision,
                                is_current=expected_view.is_current,
                                superseded_by_analysis_id=(
                                    saved.supersession.superseded_by_analysis_id
                                    if saved.supersession
                                    else None
                                ),
                                supersession_reason=(
                                    saved.supersession.supersession_reason
                                    if saved.supersession
                                    else None
                                ),
                            ),
                            resolution_state=ReadResolutionState.TERMINAL_FAILED
                            if analysis.status.value == "FAILED"
                            else ReadResolutionState.AVAILABLE,
                        )
                    except BaseException as p6_exc:
                        try:
                            p6_rec = getattr(p6_exc, "recoverable", None)
                            p6_span.classify_failure(
                                failure_code="PROJECTION_FAILURE",
                                recoverable=p6_rec if type(p6_rec) is bool else None,  # noqa: E721
                            )
                        except Exception:
                            pass
                        raise
                    try:
                        p6_span.set_fields(reported_failure_count=0)
                    except Exception:
                        pass
            else:
                expected_handoff = build_phase6_handoff(
                    analysis=analysis,
                    build_context=Phase6HandoffBuildContext(
                        trusted_tenant_id=scope.trusted_tenant_id,
                        trusted_environment=scope.trusted_environment,
                        authoritative_incident_revision=saved.authoritative_incident_revision,
                        is_current=expected_view.is_current,
                        superseded_by_analysis_id=(
                            saved.supersession.superseded_by_analysis_id
                            if saved.supersession
                            else None
                        ),
                        supersession_reason=(
                            saved.supersession.supersession_reason
                            if saved.supersession
                            else None
                        ),
                    ),
                    resolution_state=ReadResolutionState.TERMINAL_FAILED
                    if analysis.status.value == "FAILED"
                    else ReadResolutionState.AVAILABLE,
                )
        except RCAPhase6HandoffIneligibleError as exc:
            expected_handoff = None
            expected_ineligible = exc.reason
        try:
            if active_obs is not None:
                handoff = await reader.export_phase6_handoff_for_analysis(
                    query=Phase6HandoffExportQuery(analysis_id=analysis.analysis_id),
                    auth_context=self.auth,
                    authorization_verifier=self._read_verifier,
                    observer=active_obs,
                    parent_operation_id=parent_operation_id,
                    observation_provenance=verify_prov,
                )
            else:
                handoff = await reader.export_phase6_handoff_for_analysis(
                    query=Phase6HandoffExportQuery(analysis_id=analysis.analysis_id),
                    auth_context=self.auth,
                    authorization_verifier=self._read_verifier,
                )
        except RCAPhase6HandoffIneligibleError as exc:
            if expected_ineligible is None or expected_ineligible != exc.reason:
                raise RuntimeContractError(RuntimeReason.HANDOFF_REJECTED) from None
            return False
        if expected_handoff is None or serialize_phase6_handoff(
            handoff
        ) != serialize_phase6_handoff(expected_handoff):
            raise RuntimeContractError(RuntimeReason.HANDOFF_REJECTED)
        pins = Phase6HandoffValidationPins(
            expected_tenant_id=scope.trusted_tenant_id,
            expected_environment=scope.trusted_environment,
            expected_incident_id=scope.expected_incident_id,
            expected_incident_revision=scope.expected_incident_revision,
            expected_incident_revision_fingerprint=scope.expected_incident_revision_fingerprint,
            expected_input_handoff_fingerprint=scope.expected_handoff_fingerprint,
            expected_analysis_id=analysis.analysis_id,
            expected_generation=analysis.generation,
            expected_result_fingerprint=analysis.result_fingerprint,
        )
        restored = validate_phase6_handoff(serialize_phase6_handoff(handoff), pins=pins)
        if serialize_rca_contract(restored.analysis) != serialize_rca_contract(
            analysis
        ):
            raise RuntimeContractError(RuntimeReason.HANDOFF_REJECTED)
        return True

    async def close(self) -> None:
        failure = None
        if self.topology is not None:
            try:
                await self.topology.close()
                self.topology = None
            except (Exception, asyncio.CancelledError) as exc:
                failure = exc
        if self.http is not None:
            try:
                await self.http.aclose()
                self.http = None
            except (Exception, asyncio.CancelledError) as exc:
                failure = failure or exc
        remaining = []
        for engine in self.engines:
            try:
                await engine.dispose()
            except (Exception, asyncio.CancelledError) as exc:
                remaining.append(engine)
                failure = failure or exc
        self.engines = remaining
        if failure is not None:
            raise failure


def _worker_main() -> None:
    """Private fixed subprocess entry point; catches errors without raw messages."""
    from app.rca.runtime_checkpoint import RuntimeCheckpointError
    from app.rca.persistence_contracts import (
        RCAClaimLostError,
        RCAExecutionPinMismatchError,
    )

    def emit(message):
        raw = _json(message)
        if len(raw) > MAX_IPC_BYTES:
            raise RuntimeContractError(RuntimeReason.LIMIT_EXCEEDED)
        sys.stdout.buffer.write(raw + b"\n")
        sys.stdout.buffer.flush()

    async def main():
        from app.rca.observability import RCAObserver
        from app.rca.observability_contracts import (
            RCAObserverConfig,
            serialize_observation_contract,
        )

        executor = None
        child_obs_config: RCAObserverConfig | None = None

        def _pack_child_observation(obs: RCAObserver | None) -> dict[str, Any]:
            if obs is None:
                return {}
            try:
                obs.close(remaining_seconds=0.0)
                exported = obs.snapshot()
                if exported.value is None:
                    return {
                        "observation_snapshot_unavailable": exported.reason
                        or "not_measured"
                    }
                raw_snap = serialize_observation_contract(
                    exported.value, config=obs.config
                )
                if len(raw_snap) > obs.config.max_ledger_bytes:
                    return {"observation_snapshot_unavailable": "SNAPSHOT_CAP"}
                return {
                    "observation_snapshot_b64": base64.b64encode(raw_snap).decode(
                        "ascii"
                    )
                }
            except Exception:
                return {"observation_snapshot_unavailable": "INVALID_OBSERVATION"}

        try:
            while raw := sys.stdin.buffer.readline(MAX_IPC_BYTES + 1):
                child_obs: RCAObserver | None = None
                try:
                    message = _decode(raw)
                    action = message.get("action")
                    if action == "initialize" and executor is None:
                        plan = ControlledRCAInvocation.model_validate_json(
                            _json(message["plan"])
                        )
                        bundle = RuntimeSourceBundle.model_validate_json(
                            _json(message["bundle"])
                        )
                        root = Path(message["repository"]).resolve()
                        validate_source_bundle(root, bundle)
                        if "observer_config" in message:
                            try:
                                parsed_cfg = RCAObserverConfig.model_validate_json(
                                    _json(message["observer_config"])
                                )
                                if parsed_cfg.enabled:
                                    child_obs_config = parsed_cfg
                            except Exception:
                                child_obs_config = None
                        executor = _SQLDeliveryExecutor(
                            message["config"], plan, bundle, root
                        )
                        value = {"initialized": True}
                    elif action == "readiness" and executor is not None:
                        value = await executor.readiness()
                    elif action == "delivery" and executor is not None:
                        sequence = 0

                        def progress(kind):
                            nonlocal sequence
                            sequence += 1
                            emit(dict(event="PROGRESS", sequence=sequence, kind=kind))

                        record = RuntimeWireRecord.model_validate_json(
                            _json(message["record"])
                        )
                        pin = RuntimeDeliveryPin.model_validate_json(
                            _json(message["pin"])
                        )
                        if pin not in executor.plan.deliveries:
                            raise RuntimeContractError(RuntimeReason.AUTHORITY_REJECTED)
                        validate_runtime_delivery(
                            record, expected=pin, limits=executor.plan.limits
                        )
                        validate_source_bundle(executor.repository, executor.bundle)
                        if child_obs_config is not None:
                            try:
                                child_obs = RCAObserver(child_obs_config)
                            except Exception:
                                child_obs = None
                        if child_obs is not None:
                            result = await executor.execute(
                                record,
                                pin,
                                message["descriptor"],
                                progress,
                                observer=child_obs,
                            )
                        else:
                            result = await executor.execute(
                                record, pin, message["descriptor"], progress
                            )
                        value = result.model_dump(mode="json")
                    else:
                        raise RuntimeContractError(RuntimeReason.INVALID_CONTRACT)
                    emit(
                        dict(
                            event="RESULT",
                            value=value,
                            **_pack_child_observation(child_obs),
                        )
                    )
                except Exception as exc:
                    if isinstance(exc, RuntimeContractError):
                        reason = exc.reason
                    elif isinstance(exc, RuntimeCheckpointError):
                        reason = RuntimeReason(exc.reason)
                    elif isinstance(exc, RCAExecutionPinMismatchError):
                        reason = RuntimeReason.EXECUTION_PIN_MISMATCH
                    elif isinstance(exc, RCAClaimLostError):
                        reason = RuntimeReason.CLAIM_LOST
                    else:
                        reason = RuntimeReason.INPUT_REJECTED
                    emit(
                        dict(
                            event="RESULT",
                            error=reason.value,
                            **_pack_child_observation(child_obs),
                        )
                    )
        finally:
            if executor is not None:
                await executor.close()

    asyncio.run(main())
