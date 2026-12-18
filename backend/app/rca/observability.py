"""Optional, bounded operational evidence. No RCA caller is instrumented here.

Local retention is independent of delivery. Sinks receive detached canonical
bytes on process-wide daemon workers, never on the caller's loop or under locks.
Timed-out callbacks retain their worker/collector ownership until they finish.
"""

from __future__ import annotations

import asyncio
import hashlib
import heapq
import inspect
import math
import sys
import threading
import time
import weakref
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field as dataclass_field
from datetime import datetime, timezone
from types import TracebackType
from typing import TYPE_CHECKING, Any, Literal, cast
from uuid import UUID, uuid4

from app.rca import observability_contracts as contracts

if TYPE_CHECKING:
    from app.correlation.blast_radius import BlastRadiusPolicy
    from app.correlation.models import TopologySnapshotReference
    from app.correlation.topology import TopologySnapshot
    from app.rca.models import ExecutionPins, RCAInput

_UNSET = object()
_MUTABLE_SPAN_FIELDS = frozenset(
    ("network_send_started", "reported_failure_count", "business_reason", "provider_id")
)

Sink = Callable[[bytes], object]
Kind = Literal["sync", "async"]
_CLOCK_ID = str(uuid4())
_MAX = (1 << 63) - 1
_SINK_EXECUTION = threading.local()
_IN_SINK_CALLBACK: ContextVar[bool] = ContextVar(
    "rca_observer_in_sink_callback", default=False
)
_LOCAL_REASONS = frozenset(contracts._LOCAL_LOSS_REASONS)
_RULES = dict(contracts._OPERATION_RULES)
_FAILURE_CLASSES = (
    ("app.rca.engine", "RCAEngineError"),
    ("app.rca.evaluation_runtime", "EvaluationRuntimeError"),
    ("app.rca.runtime_contracts", "RuntimeContractError"),
    ("app.rca.persistence_contracts", "RCAPersistenceError"),
    ("app.rca.read_contracts", "RCAReadError"),
    ("app.rca.errors", "RCAContractError"),
)


def _utc() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _available(value: object = None, reason: str = "not_applicable") -> dict[str, Any]:
    return {"value": value, "reason": None if value is not None else reason}


def _failure_type(exc: BaseException) -> str:
    # Only actual approved classes; never str/repr/name/cause of the exception.
    if isinstance(exc, asyncio.CancelledError):
        return "CancelledError"
    if isinstance(exc, TimeoutError):
        return "TimeoutError"
    for module_name, class_name in _FAILURE_CLASSES:
        module = sys.modules.get(module_name)
        cls = vars(module).get(class_name) if module is not None else None
        if isinstance(cls, type) and isinstance(exc, cls):
            return class_name
    for cls, label in (
        (PermissionError, "PermissionError"),
        (ValueError, "ValueError"),
        (TypeError, "TypeError"),
    ):
        if isinstance(exc, cls):
            return label
    return "Exception"


def _in_sink_execution() -> bool:
    return getattr(_SINK_EXECUTION, "depth", 0) > 0 or _IN_SINK_CALLBACK.get()


@contextmanager
def _sink_execution_guard() -> Iterator[None]:
    depth = getattr(_SINK_EXECUTION, "depth", 0)
    _SINK_EXECUTION.depth = depth + 1
    token = _IN_SINK_CALLBACK.set(True)
    try:
        yield
    finally:
        _IN_SINK_CALLBACK.reset(token)
        _SINK_EXECUTION.depth = depth


@dataclass
class _AsyncDeliveryState:
    tasks: set[asyncio.Task[Any]]
    finalizer_tasks: set[asyncio.Task[Any]]
    failed: bool = False
    last_failure_type: str | None = None


@dataclass
class _Worker:
    resource_id: str
    kind: Kind
    created_at: str
    thread: threading.Thread | None = None
    stop_attempts: int = 0
    retired: bool = False
    cleanup_complete: bool = False
    diagnostic_failure_count: int = 0
    last_diagnostic_type: str | None = None

    def record(self, owner: str) -> contracts.RCAResourceOwnershipRecord:
        return contracts.RCAResourceOwnershipRecord.model_validate(
            dict(
                schema_version="rca-resource/1.0",
                resource_id=self.resource_id,
                resource_kind="sync_sink_thread"
                if self.kind == "sync"
                else "async_sink_loop",
                owner_id=owner,
                operation_id=_available(),
                child_id=_available(),
                launched_pid=_available(),
                worker_pid=_available(),
                created_at=self.created_at,
                cleanup_attempt_count=self.stop_attempts,
                stop_attempted=self.stop_attempts > 0,
                completion="COMPLETED"
                if self.cleanup_complete
                and self.thread is not None
                and not self.thread.is_alive()
                else "PENDING",
                availability_reason=None,
            )
        )


@dataclass
class _Delivery:
    collector: RCAObserver
    kind: Kind
    callback: Sink
    payload: bytes
    settled: bool = False
    ready: threading.Event = dataclass_field(default_factory=threading.Event)
    completion: bool | None = None
    worker: _Worker | None = None


class _Lane:
    """One serial worker and one bounded outstanding queue per sink kind."""

    def __init__(self, kind: Kind) -> None:
        self.kind = kind
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.queue: deque[_Delivery] = deque()
        self.pending = 0
        self.pending_bytes = 0
        self.worker: _Worker | None = None
        self.stopping = False

    def enqueue(self, item: _Delivery) -> tuple[_Worker | None, str | None]:
        # Bounded acquisition avoids false contention with O(1) worker queue pops
        # while remaining strictly bounded if the queue lock is externally held.
        if not self.lock.acquire(timeout=0.005):
            return None, "LOCK_CONTENTION"
        try:
            cfg = item.collector.config
            cap = cfg.max_pending_sync if self.kind == "sync" else cfg.max_pending_async
            if (
                self.pending >= cap
                or self.pending_bytes + len(item.payload)
                > cfg.max_pending_bytes_per_sink
            ):
                return None, "SINK_QUEUE_CAP"
            current = self.worker
            if (
                current is not None
                and current.thread is not None
                and current.thread.is_alive()
                and current.retired
            ):
                return None, "SINK_QUEUE_CAP"
            self.stopping = False
            if (
                current is None
                or current.thread is None
                or not current.thread.is_alive()
            ):
                current = _Worker(str(uuid4()), self.kind, _utc())
                current.thread = threading.Thread(
                    target=self._run,
                    args=(current,),
                    name="rca-observer-" + self.kind,
                    daemon=True,
                )
                self.worker = current
                item.worker = current
                try:
                    current.thread.start()
                except Exception:
                    current.retired = True
                    return None, "SINK_FAILED"
            item.worker = current
            self.queue.append(item)
            self.pending += 1
            self.pending_bytes += len(item.payload)
            self.wake.set()
            return current, None
        finally:
            self.lock.release()

    def stop_when_idle(self) -> None:
        # Cleanup caller may retry; hot business paths never wait on this lock.
        if not self.lock.acquire(blocking=False):
            return
        try:
            if (
                self.worker is not None
                and self.worker.thread is not None
                and self.worker.thread.is_alive()
            ):
                self.worker.stop_attempts = min(_MAX, self.worker.stop_attempts + 1)
                self.stopping = True
                self.wake.set()
        finally:
            self.lock.release()

    def _run(self, worker: _Worker) -> None:
        loop: asyncio.AbstractEventLoop | None = None
        active_state: _AsyncDeliveryState | None = None
        loop_finalizer_tasks: set[asyncio.Task[Any]] = set()
        try:
            if self.kind == "async":
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)

                # Enforce max_sink_loop_threads_per_process = 1: reject executor
                # delegation before spawning unaccounted threads on this loop.
                def reject_executor(
                    _executor: Any, _func: Any, *_args: Any
                ) -> asyncio.Future[Any]:
                    raise RuntimeError(
                        "Executor delegation is not supported on observer async loop"
                    )

                def reject_default_executor(_executor: Any) -> None:
                    raise RuntimeError(
                        "Default executor is not supported on observer async loop"
                    )

                def task_factory(
                    target_loop: asyncio.AbstractEventLoop,
                    coro: Any,
                    **kwargs: Any,
                ) -> asyncio.Task[Any]:
                    task = asyncio.Task(coro, loop=target_loop, **kwargs)
                    if active_state is not None:
                        active_state.tasks.add(task)
                    return task

                def asyncgen_finalizer_hook(agen: Any) -> None:
                    asyncgens = getattr(loop, "_asyncgens", None)
                    if isinstance(asyncgens, (set, weakref.WeakSet)):
                        asyncgens.discard(agen)
                    if loop is not None and not loop.is_closed():

                        def _schedule_aclose() -> None:
                            if loop is None or loop.is_closed():
                                return
                            task = loop.create_task(agen.aclose())
                            loop_finalizer_tasks.add(task)
                            if active_state is not None:
                                active_state.finalizer_tasks.add(task)

                        loop.call_soon_threadsafe(_schedule_aclose)

                def exception_handler(
                    _target_loop: asyncio.AbstractEventLoop,
                    context: dict[str, Any],
                ) -> None:
                    exc = context.get("exception")
                    label = (
                        _failure_type(exc)
                        if isinstance(exc, BaseException)
                        else "Exception"
                    )
                    worker.diagnostic_failure_count = min(
                        _MAX, worker.diagnostic_failure_count + 1
                    )
                    worker.last_diagnostic_type = label
                    if active_state is not None:
                        active_state.failed = True
                        active_state.last_failure_type = label

                setattr(loop, "run_in_executor", reject_executor)
                setattr(loop, "set_default_executor", reject_default_executor)
                setattr(loop, "_asyncgen_finalizer_hook", asyncgen_finalizer_hook)
                loop.set_task_factory(task_factory)
                loop.set_exception_handler(exception_handler)

            while True:
                self.wake.wait()
                with self.lock:
                    if not self.queue:
                        self.wake.clear()
                        if self.stopping:
                            worker.retired = True
                            break
                        continue
                    item = self.queue.popleft()
                ok = False
                try:
                    if item.collector._begin_delivery(item):
                        with _sink_execution_guard():
                            if loop is None:
                                returned = item.callback(item.payload)
                                # A sync sink returning a coroutine is a failed sink,
                                # never schedule it on the business event loop.
                                if inspect.isawaitable(returned):
                                    if inspect.iscoroutine(returned):
                                        returned.close()
                                    raise TypeError(
                                        "Invalid synchronous observation sink"
                                    )
                                ok = True
                            else:
                                state = _AsyncDeliveryState(
                                    tasks=set(),
                                    finalizer_tasks=set(),
                                )
                                active_state = state
                                try:
                                    callback_ok = loop.run_until_complete(
                                        self._async_call(
                                            item, state, loop_finalizer_tasks
                                        )
                                    )
                                    ok = callback_ok and not state.failed
                                finally:
                                    # If SystemExit/KeyboardInterrupt aborted
                                    # run_until_complete mid-flight, finish
                                    # draining live tasks before cancelling
                                    # leftover callback handles.
                                    self._drain_aborted_loop_tasks(
                                        loop, loop_finalizer_tasks
                                    )
                                    self._cancel_loop_handles(loop)
                                    active_state = None
                                    state.tasks.clear()
                                    state.finalizer_tasks.clear()
                                    loop_finalizer_tasks.difference_update(
                                        {t for t in loop_finalizer_tasks if t.done()}
                                    )
                except BaseException:
                    # Includes sink-local cancellation/SystemExit. Never retain it.
                    pass
                finally:
                    payload_bytes = len(item.payload)
                    try:
                        # Publish completion before freeing this admission
                        # slot; otherwise one extra outcome can overtake a cap.
                        item.collector._end_delivery(item, ok)
                    finally:
                        with self.lock:
                            self.pending -= 1
                            self.pending_bytes -= payload_bytes
                    del item
        except BaseException:
            # Loop construction failure must settle, rather than strand, queued work.
            with self.lock:
                abandoned = tuple(self.queue)
                self.queue.clear()
                self.pending -= len(abandoned)
                self.pending_bytes -= sum(len(x.payload) for x in abandoned)
                worker.retired = True
            for item in abandoned:
                item.collector._end_delivery(item, False)
        finally:
            if loop is not None:
                # Cleanup may be uncooperative, but stays on this same owned
                # daemon. Never forget a loop/task/generator/executor or recycle
                # its living slot.
                executor_clean = True
                with _sink_execution_guard():
                    while True:
                        all_pending = asyncio.all_tasks(loop)
                        finalizers = all_pending & loop_finalizer_tasks
                        others = all_pending - finalizers
                        for task in others:
                            task.cancel()
                        if others:
                            try:
                                loop.run_until_complete(
                                    asyncio.gather(*others, return_exceptions=True)
                                )
                            except BaseException:
                                pass
                        if finalizers:
                            try:
                                loop.run_until_complete(
                                    asyncio.gather(*finalizers, return_exceptions=True)
                                )
                            except BaseException:
                                pass
                        if getattr(loop, "_asyncgens", None):
                            try:
                                loop.run_until_complete(
                                    self._shutdown_loop_asyncgens(loop, None)
                                )
                            except BaseException:
                                pass
                        if not asyncio.all_tasks(loop) and not getattr(
                            loop, "_asyncgens", None
                        ):
                            break
                    default_executor = getattr(loop, "_default_executor", None)
                    if default_executor is not None:
                        try:
                            default_executor.shutdown(wait=True)
                        except BaseException:
                            executor_clean = False
                        try:
                            setattr(loop, "_default_executor", None)
                        except BaseException:
                            pass
                        if any(
                            t.is_alive()
                            for t in tuple(getattr(default_executor, "_threads", ()))
                        ):
                            executor_clean = False
                    self._cancel_loop_handles(loop)
                    loop.close()
                worker.cleanup_complete = loop.is_closed() and executor_clean
            else:
                worker.cleanup_complete = True
            _REGISTRY.reconcile(blocking=True)

    @staticmethod
    def _drain_aborted_loop_tasks(
        loop: asyncio.AbstractEventLoop,
        loop_finalizer_tasks: set[asyncio.Task[Any]],
    ) -> None:
        while asyncio.all_tasks(loop) or getattr(loop, "_asyncgens", None):
            all_pending = asyncio.all_tasks(loop)
            finalizers = all_pending & loop_finalizer_tasks
            others = all_pending - finalizers
            for task in others:
                task.cancel()
            if others:
                try:
                    loop.run_until_complete(
                        asyncio.gather(*others, return_exceptions=True)
                    )
                except BaseException:
                    pass
            if finalizers:
                try:
                    loop.run_until_complete(
                        asyncio.gather(*finalizers, return_exceptions=True)
                    )
                except BaseException:
                    pass
            if getattr(loop, "_asyncgens", None):
                try:
                    loop.run_until_complete(_Lane._shutdown_loop_asyncgens(loop, None))
                except BaseException:
                    pass

    @staticmethod
    def _cancel_loop_handles(loop: asyncio.AbstractEventLoop) -> None:
        """Cancel leftover callback-scheduled handles without disturbing loop internals."""
        if asyncio.all_tasks(loop):
            return
        scheduled = getattr(loop, "_scheduled", None)
        if isinstance(scheduled, list):
            kept: list[Any] = []
            for handle in scheduled:
                cb = getattr(handle, "_callback", None)
                if getattr(cb, "__self__", None) is loop and not handle.cancelled():
                    kept.append(handle)
                elif not handle.cancelled():
                    handle.cancel()
            if len(kept) > 1:
                heapq.heapify(kept)
            scheduled[:] = kept
            if hasattr(loop, "_timer_cancelled_count"):
                setattr(loop, "_timer_cancelled_count", 0)
        ready = getattr(loop, "_ready", None)
        if isinstance(ready, deque):
            for handle in tuple(ready):
                cb = getattr(handle, "_callback", None)
                if not handle.cancelled() and getattr(cb, "__self__", None) is not loop:
                    handle.cancel()

    @staticmethod
    async def _shutdown_loop_asyncgens(
        loop: asyncio.AbstractEventLoop,
        state: _AsyncDeliveryState | None,
    ) -> None:
        asyncgens = getattr(loop, "_asyncgens", None)
        if not asyncgens:
            return
        closing = list(asyncgens)
        asyncgens.clear()
        results = await asyncio.gather(
            *(agen.aclose() for agen in closing), return_exceptions=True
        )
        for res in results:
            if isinstance(res, BaseException):
                if state is not None:
                    state.failed = True
                    state.last_failure_type = _failure_type(res)
                loop.call_exception_handler({"exception": res})
        del results

    @staticmethod
    async def _drain_async_callback_resources(
        loop: asyncio.AbstractEventLoop,
        own: asyncio.Task[Any] | None,
        state: _AsyncDeliveryState,
        loop_finalizer_tasks: set[asyncio.Task[Any]],
    ) -> None:
        # Flush one loop turn so already-scheduled call_soon / asyncgen-finalizer
        # callbacks execute under this delivery state, then drain tasks and
        # loop-owned async generators without cancelling generator finalizers.
        try:
            await asyncio.sleep(0)
        except BaseException as exc:
            state.failed = True
            state.last_failure_type = _failure_type(exc)
            del exc
        while True:
            all_children = (asyncio.all_tasks(loop) | set(state.tasks)) - (
                {own} if own is not None else set()
            )
            state.tasks.clear()
            pending_cancel: list[asyncio.Task[Any]] = []
            pending_finalizers: list[asyncio.Task[Any]] = []
            for task in all_children:
                if task.done():
                    if not task.cancelled() and getattr(task, "_log_traceback", True):
                        task_exc = task.exception()
                        if task_exc is not None:
                            state.failed = True
                            state.last_failure_type = _failure_type(task_exc)
                        del task_exc
                elif task in state.finalizer_tasks or task in loop_finalizer_tasks:
                    pending_finalizers.append(task)
                else:
                    task.cancel()
                    pending_cancel.append(task)
            if pending_cancel:
                try:
                    results = await asyncio.gather(
                        *pending_cancel, return_exceptions=True
                    )
                except BaseException as exc:
                    state.failed = True
                    state.last_failure_type = _failure_type(exc)
                    del exc
                else:
                    for res in results:
                        if isinstance(res, BaseException) and not isinstance(
                            res, asyncio.CancelledError
                        ):
                            state.failed = True
                            state.last_failure_type = _failure_type(res)
                    del results
            if pending_finalizers:
                try:
                    fin_results = await asyncio.gather(
                        *pending_finalizers, return_exceptions=True
                    )
                except BaseException as exc:
                    state.failed = True
                    state.last_failure_type = _failure_type(exc)
                    del exc
                else:
                    for res in fin_results:
                        if isinstance(res, BaseException):
                            state.failed = True
                            state.last_failure_type = _failure_type(res)
                    del fin_results
            if getattr(loop, "_asyncgens", None):
                try:
                    await _Lane._shutdown_loop_asyncgens(loop, state)
                except BaseException as exc:
                    state.failed = True
                    state.last_failure_type = _failure_type(exc)
                    del exc
            remaining = (asyncio.all_tasks(loop) | set(state.tasks)) - (
                {own} if own is not None else set()
            )
            if not remaining and not getattr(loop, "_asyncgens", None):
                break

    @staticmethod
    async def _async_call(
        item: _Delivery,
        state: _AsyncDeliveryState,
        loop_finalizer_tasks: set[asyncio.Task[Any]],
    ) -> bool:
        callback_ok = False
        own = asyncio.current_task()
        if own is not None:
            state.tasks.discard(own)
        try:
            result = item.callback(item.payload)
            if not inspect.isawaitable(result):
                raise TypeError("Invalid asynchronous observation sink")
            await result
            callback_ok = True
        except BaseException as exc:
            state.failed = True
            state.last_failure_type = _failure_type(exc)
            del exc
        finally:
            if own is not None:
                state.tasks.discard(own)
                if own.cancelling() > 0:
                    state.failed = True
                    state.last_failure_type = "CancelledError"
                    while own.cancelling() > 0:
                        own.uncancel()
            await _Lane._drain_async_callback_resources(
                asyncio.get_running_loop(), own, state, loop_finalizer_tasks
            )
        return callback_ok and not state.failed


class _Registry:
    def __init__(self) -> None:
        self.owner_id = str(uuid4())
        self.lock = threading.Lock()
        self.collectors: dict[str, RCAObserver] = {}
        self.sync = _Lane("sync")
        self.async_ = _Lane("async")

    def register(self, collector: RCAObserver) -> bool:
        if not self.lock.acquire(blocking=False):
            return False
        try:
            if len(self.collectors) >= collector.config.max_collectors_per_process:
                return False
            self.collectors[collector.collector_id] = collector
            return True
        finally:
            self.lock.release()

    def reconcile(self, *, blocking: bool = False) -> None:
        if not self.lock.acquire(blocking=blocking):
            return
        try:
            stop = all(c._closed for c in self.collectors.values())
            for key, collector in tuple(self.collectors.items()):
                # A live collector cannot be retired. Do not compete with its
                # authoritative operations merely to rediscover that fact.
                if not collector._closed:
                    continue
                # Retirement only reads native ownership. Workers must not take
                # a collector's hot locks to inspect or publish completion.
                # Closed collectors cannot admit new scopes. Callback handles
                # remain owned until the original cleanup conditions hold.
                workers_ready = all(
                    w.cleanup_complete or (not stop and not w.retired)
                    for w in tuple(collector._workers.values())
                )
                if (
                    not collector._opens
                    and not collector._deliveries
                    and workers_ready
                    and not collector._lock.locked()
                ):
                    del self.collectors[key]
            stop = all(c._closed for c in self.collectors.values())
        finally:
            self.lock.release()
        if stop:
            self.sync.stop_when_idle()
            self.async_.stop_when_idle()


_REGISTRY = _Registry()


@dataclass
class _Open:
    active: contracts.ActiveOperation
    started_utc: str
    provenance: contracts.RCAObservationProvenance
    fields: dict[str, Any]


class OperationScope:
    """Explicit authoritative entry; no decorators or implicit nested work."""

    def __init__(self, collector: RCAObserver, options: dict[str, Any]) -> None:
        self._collector = collector
        self._options = options
        self.operation_id: str | None = None
        self._entered = False
        self._ended = False
        self._outcome: dict[str, Any] = {}
        self._exception_outcome: dict[str, Any] = {}

    def __enter__(self) -> OperationScope:
        if not self._entered:
            self._entered = True
            self.operation_id = self._collector._start(self._options)
            self._options = {}
        return self

    async def __aenter__(self) -> OperationScope:
        return self.__enter__()

    def fail(
        self,
        *,
        failure_code: str,
        failure_type: str = "RCAFailure",
        status: str = "FAILURE",
        recoverable: bool | None = None,
    ) -> None:
        """Record a native returned failure without replacing that returned object."""
        self._outcome = dict(
            failure_code=failure_code,
            failure_type=failure_type,
            status=status,
            recoverable=recoverable,
        )

    def classify_failure(
        self,
        *,
        failure_code: str,
        status: str | None = None,
        recoverable: bool | None = None,
    ) -> None:
        """Record typed failure classification for an exception exiting this scope."""
        self._exception_outcome = dict(
            failure_code=failure_code,
            status=status,
            recoverable=recoverable,
        )

    def set_fields(
        self,
        *,
        network_send_started: Any = _UNSET,
        reported_failure_count: Any = _UNSET,
        business_reason: Any = _UNSET,
        provider_id: Any = _UNSET,
    ) -> None:
        """Update late-known bounded operation metadata on an active span."""
        if self.operation_id is None:
            return
        updates: dict[str, Any] = {}
        for name, value in (
            ("network_send_started", network_send_started),
            ("reported_failure_count", reported_failure_count),
            ("business_reason", business_reason),
            ("provider_id", provider_id),
        ):
            if value is not _UNSET:
                updates[name] = value
        if updates:
            self._collector._set_fields(self.operation_id, updates)

    def bind(self, provenance: contracts.RCAObservationProvenance) -> None:
        """Later caller-authenticated native pins; never query or infer authority."""
        if self.operation_id is not None:
            self._collector._bind(self.operation_id, provenance)

    def __exit__(
        self,
        typ: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> Literal[False]:
        if self._ended:
            return False
        self._ended = True
        outcome = self._outcome
        exc_hint = self._exception_outcome
        self._outcome = {}
        self._exception_outcome = {}
        if exc is not None:
            if isinstance(exc, asyncio.CancelledError):
                status = "CANCELLED"
                failure_code = "CANCELLED"
                recoverable = None
            else:
                hinted_status = exc_hint.get("status")
                status = (
                    hinted_status
                    if isinstance(hinted_status, str)
                    else "TIMEOUT"
                    if isinstance(exc, TimeoutError)
                    else "FAILURE"
                )
                hinted_code = exc_hint.get("failure_code")
                failure_code = (
                    hinted_code
                    if isinstance(hinted_code, str)
                    else self._collector._failure_code(self.operation_id, status)
                )
                recoverable = exc_hint.get("recoverable")
            outcome = dict(
                status=status,
                failure_type=_failure_type(exc),
                failure_code=failure_code,
                recoverable=recoverable,
            )
        self._collector._finish(self.operation_id, outcome)
        return False

    async def __aexit__(
        self,
        typ: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> Literal[False]:
        return self.__exit__(typ, exc, tb)


class RCAObserver:
    """Bounded local collector. Optional observation rejection never rejects work.

    Construction validates explicit config/sink shape. The operation provenance
    is supplied by the existing authenticated caller, not derived from raw input.
    Snapshot export is explicit and separate from deadline-bounded close/drain.
    It returns SnapshotExportResult; null is unavailable, never zero.
    """

    def __init__(
        self,
        config: contracts.RCAObserverConfig | None = None,
        *,
        sync_sink: Sink | None = None,
        async_sink: Sink | None = None,
        clock_ns: Callable[[], int] = time.monotonic_ns,
        utc_clock: Callable[[], str] = _utc,
    ) -> None:
        self.config = contracts.deserialize_observation_contract(
            contracts.serialize_observation_contract(
                config if config is not None else contracts.default_observer_config()
            ),
            contracts.RCAObserverConfig,
        )
        if any(s is not None and not callable(s) for s in (sync_sink, async_sink)):
            raise ValueError("Invalid observation sink")
        self.collector_id = str(uuid4())
        self._lock = threading.Lock()
        self._delivery_lock = threading.Lock()
        self._clock = clock_ns
        self._utc = utc_clock
        self._sinks = {"sync": sync_sink, "async": async_sink}
        self._ops: list[contracts.RCAOperationRecord] = []
        self._failures: list[contracts.RCAFailureRecord] = []
        self._opens: dict[str, _Open] = {}
        self._abandoned: set[str] = set()
        self._workers: dict[str, _Worker] = {}
        self._external_resources: dict[str, contracts.RCAResourceOwnershipRecord] = {}
        self._deliveries: dict[int, _Delivery] = {}
        # Each native callback appends exactly once, before releasing its lane
        # slot. Admission drains this handoff before enqueueing more work, so
        # its size is bounded by the existing two lane pending-count caps.
        self._completed: deque[tuple[_Delivery, bool]] = deque()
        self._admitted = dict.fromkeys(_RULES, 0)
        self._drops = dict.fromkeys(_RULES, 0)
        self._delivery_counts = {
            k: dict.fromkeys(
                ("enqueued", "succeeded", "failed", "timed_out", "dropped", "pending"),
                0,
            )
            for k in ("sync", "async")
        }
        self._sink_unknown: set[str] = set()
        self._deadline_accounting_unavailable = False
        self._sink_reasons: set[str] = set()
        self._delivery_overflow = False
        self._reasons: set[str] = set()
        self._contended = False
        self._overflow = False
        self._closed = False
        self._bytes = 0
        self._child_snapshots: list[contracts.RCAObserverSnapshot] = []
        self._child_snapshot_bytes = 0
        self._registered = self.config.enabled and _REGISTRY.register(self)
        if self.config.enabled and not self._registered:
            self._reasons.add("OBSERVER_CAPACITY")

    def operation(
        self,
        operation: str,
        *,
        route: str,
        provenance: contracts.RCAObservationProvenance,
        parent_operation_id: str | None = None,
        attempt_number: int | None = None,
        provider_id: str | None = None,
        request_index: int | None = None,
        page_index: int | None = None,
        network_send_started: bool | None = None,
        reported_failure_count: int | None = None,
        business_reason: str | None = None,
    ) -> OperationScope:
        return OperationScope(
            self,
            dict(
                operation=operation,
                route=route,
                provenance=provenance,
                parent_operation_id=parent_operation_id,
                attempt_number=attempt_number,
                provider_id=provider_id,
                request_index=request_index,
                page_index=page_index,
                network_send_started=network_send_started,
                reported_failure_count=reported_failure_count,
                business_reason=business_reason,
            ),
        )

    def _inc(self, mapping: dict[str, int], name: str) -> None:
        if mapping[name] == _MAX:
            self._overflow = True
            self._reasons.add("COUNTER_OVERFLOW")
        else:
            mapping[name] += 1

    def _drop(self, operation: str, reason: str) -> None:
        self._reasons.add(reason)
        if type(operation) is str and operation in self._drops:  # noqa: E721 - exact optional boundary
            self._inc(self._drops, operation)

    def _reap_abandoned(self) -> None:
        for key in tuple(self._abandoned):
            self._opens.pop(key, None)
            self._abandoned.discard(key)

    def _start(self, options: dict[str, Any]) -> str | None:
        if not self._registered or _in_sink_execution():
            return None
        if not self._lock.acquire(blocking=False):
            self._contended = True
            return None
        try:
            operation = options.get("operation")
            if not isinstance(operation, str):
                self._reasons.add("INVALID_OBSERVATION")
                return None
            self._reap_abandoned()
            if self._closed:
                self._drop(operation, "INVALID_OBSERVATION")
                return None
            if len(self._opens) >= self.config.max_active_spans:
                self._drop(operation, "ACTIVE_SPAN_CAP")
                return None
            started = self._clock()
            active = contracts.ActiveOperation.model_validate(
                dict(
                    operation_id=str(uuid4()),
                    parent_operation_id=_available(options["parent_operation_id"]),
                    operation=operation,
                    route=options["route"],
                    start_monotonic_ns=started,
                )
            )
            provenance = self._validated_provenance(options["provenance"])
            parent_id = active.parent_operation_id.value
            if parent_id is not None:
                parent = self._opens.get(parent_id)
                prior = next(
                    (op for op in self._ops if op.operation_id == parent_id), None
                )
                if parent is None and prior is None:
                    self._reasons.add("PARENT_UNAVAILABLE")
                else:
                    self._check_pins(
                        provenance,
                        parent.provenance
                        if parent is not None
                        else cast(contracts.RCAOperationRecord, prior).provenance,
                    )
            fields = {
                k: _available(options[k])
                for k in (
                    "attempt_number",
                    "provider_id",
                    "request_index",
                    "page_index",
                    "network_send_started",
                    "reported_failure_count",
                    "business_reason",
                )
            }
            # Validate attempt and selected bounds before retaining the active span.
            preview = contracts.RCAOperationRecord.model_validate(
                dict(
                    schema_version="rca-operation/1.0",
                    **active.model_dump(),
                    process_local_clock_id=_CLOCK_ID,
                    provenance=provenance,
                    started_utc=self._utc(),
                    ended_utc=self._utc(),
                    end_monotonic_ns=started,
                    elapsed_ns=0,
                    timing_scope=_RULES[operation][0],
                    status="SUCCESS",
                    **fields,
                )
            )
            contracts.serialize_observation_contract(preview, config=self.config)
            self._opens[active.operation_id] = _Open(
                active, preview.started_utc, provenance, fields
            )
            return active.operation_id
        except Exception:
            self._drop(options.get("operation", ""), "INVALID_OBSERVATION")
            return None
        finally:
            self._lock.release()

    def _validated_provenance(
        self, value: contracts.RCAObservationProvenance
    ) -> contracts.RCAObservationProvenance:
        return contracts.deserialize_observation_contract(
            contracts.serialize_observation_contract(value, config=self.config),
            contracts.RCAObservationProvenance,
            config=self.config,
        )

    @staticmethod
    def _check_pins(
        left: contracts.RCAObservationProvenance,
        right: contracts.RCAObservationProvenance,
    ) -> None:
        for name in (
            "tenant_id",
            "environment",
            "incident_id",
            "incident_revision",
            "incident_revision_fingerprint",
            "handoff_fingerprint",
            "input_fingerprint",
            "context_fingerprint",
            "topology_fingerprint",
            "config_version",
            "config_fingerprint",
            "code_revision",
            "executed_source_bundle_sha256",
            "delivery_reference",
        ):
            a, b = getattr(left, name), getattr(right, name)
            if a.value is not None and b.value is not None and a.value != b.value:
                raise ValueError("Inconsistent observation scope")

    def _bind(self, key: str, provenance: contracts.RCAObservationProvenance) -> None:
        if _in_sink_execution():
            return
        if not self._lock.acquire(blocking=False):
            self._contended = True
            return
        try:
            current = self._opens.get(key)
            if current is not None:
                fresh = self._validated_provenance(provenance)
                for field in type(fresh).model_fields:
                    previous = getattr(current.provenance, field)
                    if previous.value is not None and previous != getattr(fresh, field):
                        raise ValueError("Rewritten observation provenance")
                current.provenance = fresh
        except Exception:
            self._reasons.add("INVALID_OBSERVATION")
        finally:
            self._lock.release()

    def _set_fields(self, key: str, updates: dict[str, Any]) -> None:
        if _in_sink_execution():
            return
        if not self._lock.acquire(blocking=False):
            self._contended = True
            return
        try:
            current = self._opens.get(key)
            if current is None:
                return
            merged = dict(current.fields)
            for name, value in updates.items():
                if name not in _MUTABLE_SPAN_FIELDS:
                    raise ValueError("Unsupported mutable observation field")
                merged[name] = _available(value)
            preview = contracts.RCAOperationRecord.model_validate(
                dict(
                    schema_version="rca-operation/1.0",
                    **current.active.model_dump(),
                    process_local_clock_id=_CLOCK_ID,
                    provenance=current.provenance,
                    started_utc=current.started_utc,
                    ended_utc=current.started_utc,
                    end_monotonic_ns=current.active.start_monotonic_ns,
                    elapsed_ns=0,
                    timing_scope=_RULES[current.active.operation][0],
                    status="SUCCESS",
                    **merged,
                )
            )
            contracts.serialize_observation_contract(preview, config=self.config)
            current.fields = merged
        except Exception:
            self._reasons.add("INVALID_OBSERVATION")
        finally:
            self._lock.release()

    def _failure_code(self, key: str | None, status: str) -> str:
        current = self._opens.get(key or "")
        op = current.active.operation if current is not None else ""
        if status == "TIMEOUT":
            return (
                "EVALUATION_TIMEOUT"
                if op.startswith("evaluation.")
                else "QUERY_TIMEOUT"
                if op.startswith(("provider.", "context."))
                else "OBSERVER_INTERNAL"
            )
        return {
            "input": "INVALID_HANDOFF",
            "context": "CONTEXT_FAILURE",
            "provider": "CONTEXT_FAILURE",
            "candidate": "CANDIDATE_FAILURE",
            "score": "SCORING_FAILURE",
            "ranking": "RANKING_FAILURE",
            "explanation": "EXPLANATION_FAILURE",
            "result": "EXPLANATION_FAILURE",
            "persistence": "PERSISTENCE_FAILURE",
            "lifecycle": "PERSISTENCE_FAILURE",
            "read": "READ_FAILURE",
            "projection": "PROJECTION_FAILURE",
            "evaluation": "EVALUATION_FAILURE",
        }.get(op.split(".")[0], "OBSERVER_INTERNAL")

    def _finish(self, key: str | None, outcome: dict[str, Any]) -> None:
        if key is None or _in_sink_execution():
            return
        if not self._lock.acquire(blocking=False):
            self._contended = True
            self._abandoned.add(key)
            return
        operation = ""
        try:
            entered = self._opens.pop(key, None)
            if entered is None:
                return
            active = entered.active
            operation = active.operation
            end = self._clock()
            status = outcome.get("status", "SUCCESS")
            op = contracts.RCAOperationRecord.model_validate(
                dict(
                    schema_version="rca-operation/1.0",
                    **active.model_dump(),
                    process_local_clock_id=_CLOCK_ID,
                    provenance=entered.provenance,
                    started_utc=entered.started_utc,
                    ended_utc=self._utc(),
                    end_monotonic_ns=end,
                    elapsed_ns=end - active.start_monotonic_ns,
                    timing_scope=_RULES[active.operation][0],
                    status=status,
                    **entered.fields,
                )
            )
            failure = None
            if status != "SUCCESS":
                message = {
                    "FAILURE": "RCA operation failed",
                    "CANCELLED": "RCA operation cancelled",
                    "TIMEOUT": "RCA operation timed out",
                }[status]
                failure = contracts.RCAFailureRecord.model_validate(
                    dict(
                        schema_version="rca-failure/1.0",
                        operation_id=key,
                        failure_code=outcome["failure_code"],
                        failure_type=outcome["failure_type"],
                        message=message,
                        provenance=entered.provenance,
                        recoverability=_available(
                            outcome.get("recoverable"), "not_available"
                        ),
                    )
                )
            encoded = contracts.serialize_observation_contract(op, config=self.config)
            failure_bytes = (
                b""
                if failure is None
                else contracts.serialize_observation_contract(
                    failure, config=self.config
                )
            )
            if len(self._ops) >= self.config.max_operation_records or (
                failure is not None
                and len(self._failures) >= self.config.max_failure_records
            ):
                self._drop(active.operation, "LOCAL_RECORD_CAP")
                self._lost_parent(key)
                return
            size = len(encoded) + len(failure_bytes)
            resources = self._resource_rows()
            resource_bytes = sum(
                len(contracts.serialize_observation_contract(r, config=self.config))
                for r in resources
            )
            if self._bytes + resource_bytes + size > self.config.max_retained_bytes:
                self._drop(active.operation, "LOCAL_BYTE_CAP")
                self._lost_parent(key)
                return
            self._ops.append(op)
            if failure is not None:
                self._failures.append(failure)
            self._bytes += size
            self._inc(self._admitted, active.operation)
            # The unit is one detached atomic operation/failure bundle.
            payload = (
                b'{"failure":'
                + (failure_bytes or b"null")
                + b',"operation":'
                + encoded
                + b"}"
            )
            self._deliver(payload)
        except Exception:
            self._drop(operation, "INVALID_OBSERVATION")
        finally:
            self._lock.release()
            _REGISTRY.reconcile()

    def _lost_parent(self, key: str) -> None:
        if any(op.parent_operation_id.value == key for op in self._ops) or any(
            row.active.parent_operation_id.value == key for row in self._opens.values()
        ):
            self._reasons.add("PARENT_UNAVAILABLE")

    def _inc_delivery(self, mapping: dict[str, int], name: str) -> None:
        if mapping[name] == _MAX:
            self._delivery_overflow = True
            self._sink_reasons.add("COUNTER_OVERFLOW")
        else:
            mapping[name] += 1

    def _deliver(self, payload: bytes) -> None:
        if _in_sink_execution():
            return
        # Called with the local lock. Workers publish completion without taking
        # either collector lock; user callbacks never run under these locks.
        if not self._delivery_lock.acquire(blocking=False):
            self._contended = True
            self._deadline_accounting_unavailable = True
            return
        try:
            self._settle_completions()
            for kind, sink in self._sinks.items():
                if sink is None:
                    continue
                delivery = _Delivery(self, cast(Kind, kind), sink, payload)
                lane = _REGISTRY.sync if kind == "sync" else _REGISTRY.async_
                try:
                    try:
                        worker, reason = lane.enqueue(delivery)
                    finally:
                        # Enqueue can fail after starting a worker or inserting
                        # this frame. Its explicit owner survives that failure;
                        # an unrelated lane worker is never borrowed as proof.
                        owner = delivery.worker
                        if (
                            owner is not None
                            and owner.thread is not None
                            and owner.thread.ident is not None
                        ):
                            self._workers[owner.resource_id] = owner
                    counts = self._delivery_counts[kind]
                    if worker is None:
                        delivery.settled = True
                        self._inc_delivery(counts, "dropped")
                        self._sink_reasons.add(reason or "SINK_FAILED")
                        if reason == "LOCK_CONTENTION":
                            self._sink_unknown.add(kind)
                    else:
                        self._inc_delivery(counts, "enqueued")
                        self._inc_delivery(counts, "pending")
                        self._deliveries[id(delivery)] = delivery
                except BaseException:
                    # Abort before releasing the worker: no unregistered
                    # callback and no fabricated terminal delivery counters.
                    delivery.settled = True
                    self._sink_unknown.add(kind)
                    self._reasons.add("INVALID_OBSERVATION")
                    raise
                finally:
                    # Cover enqueue itself, not only successful registration.
                    delivery.ready.set()
        finally:
            self._delivery_lock.release()

    def record_resource(self, resource: contracts.RCAResourceOwnershipRecord) -> None:
        """Copy an existing owner's cleanup journal; never acquire that resource.

        The business owner remains responsible for the native handle. Repeated
        updates retain the same resource identity, never reinterpret mirror
        agreement as independently authenticated ownership.
        """
        if not self._registered or _in_sink_execution():
            return
        if not self._lock.acquire(blocking=False):
            self._contended = True
            return
        try:
            raw = contracts.serialize_observation_contract(resource, config=self.config)
            row = contracts.deserialize_observation_contract(
                raw, contracts.RCAResourceOwnershipRecord, config=self.config
            )
            old = self._external_resources.get(row.resource_id)
            if row.resource_id in self._workers:
                raise ValueError("Foreign observer worker update")
            if old is not None:
                for field in (
                    "resource_kind",
                    "owner_id",
                    "operation_id",
                    "child_id",
                    "launched_pid",
                    "worker_pid",
                    "created_at",
                ):
                    if getattr(row, field) != getattr(old, field):
                        raise ValueError("Changed resource identity")
                if (
                    row.cleanup_attempt_count < old.cleanup_attempt_count
                    or old.completion == "COMPLETED"
                    and row != old
                ):
                    raise ValueError("Reversed resource cleanup")
                if row == old:
                    return
            resources = self._resource_rows()
            retained = (
                self._bytes
                + sum(
                    len(contracts.serialize_observation_contract(r, config=self.config))
                    for r in resources
                    if r.resource_id != row.resource_id
                )
                + len(raw)
            )
            if (
                old is None
                and len(self._external_resources) + len(self._workers)
                >= self.config.max_resource_records
            ) or retained > self.config.max_retained_bytes:
                self._reasons.add("RESOURCE_CAP")
                return
            self._external_resources[row.resource_id] = row
            if not self._closed:
                self._deliver(b'{"resource":' + raw + b"}")
        except Exception:
            self._reasons.add("INVALID_OBSERVATION")
        finally:
            self._lock.release()
            _REGISTRY.reconcile()

    def _begin_delivery(self, delivery: _Delivery) -> bool:
        delivery.ready.wait()
        return not delivery.settled

    def _end_delivery(self, delivery: _Delivery, success: bool) -> None:
        # Startup failures can reach completion without _begin_delivery.
        delivery.ready.wait()
        if delivery.completion is not None:
            return
        delivery.completion = success
        # Completion needs identity/outcome only, not another retained copy of
        # the finished wire payload. The lane cached its charged byte count.
        delivery.payload = b""
        # deque append/pop and dict pop are atomic under the pinned CPython
        # runtime. No user code or shared accounting lock runs on this path.
        self._completed.append((delivery, success))
        self._deliveries.pop(id(delivery), None)
        _REGISTRY.reconcile()

    def _settle_completions(self) -> None:
        """Materialize worker outcomes while the caller owns _delivery_lock."""
        while self._completed:
            delivery, success = self._completed.popleft()
            if delivery.settled:
                continue  # A deadline already settled this exact delivery.
            counts = self._delivery_counts[delivery.kind]
            counts["pending"] -= 1
            self._inc_delivery(counts, "succeeded" if success else "failed")
            if not success:
                self._sink_reasons.add("SINK_FAILED")
            delivery.settled = True

    @property
    def _counts(self) -> dict[str, dict[str, int]]:
        # Preserve diagnostic access without letting a sink worker compete
        # with native operation admission. Production reads use the same drain.
        if self._delivery_lock.acquire(blocking=False):
            try:
                self._settle_completions()
            finally:
                self._delivery_lock.release()
        return self._delivery_counts

    def _resource_rows(self) -> tuple[contracts.RCAResourceOwnershipRecord, ...]:
        rows: list[contracts.RCAResourceOwnershipRecord] = []
        size = self._bytes
        # Every writer of _workers holds the collector lock already held by
        # callers here. Worker completion updates only the referenced handles.
        # Do not wait on delivery accounting merely to project those handles.
        workers = tuple(self._workers.values())
        candidates = [
            *self._external_resources.values(),
            *(worker.record(_REGISTRY.owner_id) for worker in workers),
        ]
        for row in sorted(candidates, key=lambda r: r.resource_id):
            try:
                encoded = contracts.serialize_observation_contract(
                    row, config=self.config
                )
                if (
                    len(rows) >= self.config.max_resource_records
                    or size + len(encoded) > self.config.max_retained_bytes
                ):
                    raise ValueError("Resource evidence capacity")
            except Exception:
                self._reasons.add("RESOURCE_CAP")
                continue
            rows.append(row)
            size += len(encoded)
        return tuple(rows)

    def snapshot(self) -> contracts.SnapshotExportResult:
        if not self._lock.acquire(blocking=False):
            self._contended = True
            return contracts.SnapshotExportResult(value=None, reason="not_measured")
        try:
            self._reap_abandoned()
            disabled = not self.config.enabled
            resources = () if disabled else self._resource_rows()
            if not self._delivery_lock.acquire(blocking=False):
                self._contended = True
                return contracts.SnapshotExportResult(value=None, reason="not_measured")
            try:
                self._settle_completions()
                counts_copy = {k: dict(v) for k, v in self._delivery_counts.items()}
                sink_unknown = set(self._sink_unknown)
                sink_reasons = set(self._sink_reasons)
                delivery_overflow = self._delivery_overflow
            finally:
                self._delivery_lock.release()
            if self._deadline_accounting_unavailable:
                sink_unknown.update(
                    k for k, sink in self._sinks.items() if sink is not None
                )
            reasons = set(self._reasons) | sink_reasons
            if self._contended:
                reasons.add("LOCK_CONTENTION")
            counters = {}
            for kind in ("sync", "async"):
                counters[kind] = {
                    name: _available(None, "not_applicable")
                    if disabled or self._sinks[kind] is None
                    else _available(None, "not_measured")
                    if kind in sink_unknown
                    else _available(count)
                    for name, count in counts_copy[kind].items()
                }
            drops = {
                key: _available(None, "not_applicable")
                if disabled
                else _available(None, "not_measured")
                if self._contended
                else _available(count)
                for key, count in self._drops.items()
            }
            snapshot = contracts.RCAObserverSnapshot.model_validate(
                dict(
                    schema_version="rca-observer-snapshot/1.0",
                    collector_id=self.collector_id,
                    process_local_clock_id=_CLOCK_ID,
                    operations=sorted(
                        self._ops, key=lambda o: (o.start_monotonic_ns, o.operation_id)
                    ),
                    failures=sorted(self._failures, key=lambda f: f.operation_id),
                    resources=resources,
                    active_operations=sorted(
                        (o.active for o in self._opens.values()),
                        key=lambda o: (o.start_monotonic_ns, o.operation_id),
                    ),
                    admitted_counts=self._admitted,
                    local_drop_counts=drops,
                    delivery_counts=counters,
                    retained_bytes=self._bytes
                    + sum(
                        len(
                            contracts.serialize_observation_contract(
                                r, config=self.config
                            )
                        )
                        for r in resources
                    ),
                    cardinality_status="DISABLED"
                    if disabled
                    else "INCOMPLETE"
                    if reasons & _LOCAL_REASONS or sink_unknown
                    else "COMPLETE",
                    loss_reason=["DISABLED"] if disabled else sorted(reasons),
                    counter_overflow=self._overflow or delivery_overflow,
                    closed=self._closed,
                )
            )
            result = contracts.export_observation_snapshot(snapshot, config=self.config)
            if result.value is None:
                self._reasons.add("SNAPSHOT_CAP")
            return result
        except Exception:
            self._reasons.add("INVALID_OBSERVATION")
            return contracts.SnapshotExportResult(value=None, reason="not_measured")
        finally:
            self._lock.release()

    def _close_start(self, remaining_seconds: float | None) -> float:
        started = time.monotonic()
        if remaining_seconds is not None and (
            type(remaining_seconds) is not float or not math.isfinite(remaining_seconds)  # noqa: E721 - exclude bool/int
        ):
            remaining_seconds = 0.0
        budget = min(
            self.config.drain_budget_seconds,
            1.0,
            max(0.0, remaining_seconds) if remaining_seconds is not None else 1.0,
        )
        # Closing is monotonic even if capture is contended. Existing scopes may finish.
        self._closed = True
        _REGISTRY.reconcile()
        return started + budget

    def _pending(self) -> bool:
        if not self._delivery_lock.acquire(blocking=False):
            return True
        try:
            self._settle_completions()
            return bool(self._deliveries) or any(
                w.thread is not None and w.thread.is_alive()
                for w in tuple(self._workers.values())
            )
        finally:
            self._delivery_lock.release()

    def _expire(self) -> None:
        if not self._lock.acquire(blocking=False):
            self._contended = True
            return
        try:
            self._reap_abandoned()
            if not self._delivery_lock.acquire(blocking=False):
                self._contended = True
                self._deadline_accounting_unavailable = True
                return
            try:
                self._settle_completions()
                for item in tuple(self._deliveries.values()):
                    if not item.settled:
                        item.settled = True
                        counts = self._delivery_counts[item.kind]
                        counts["pending"] -= 1
                        self._inc_delivery(counts, "timed_out")
                        self._sink_reasons.add("SINK_TIMEOUT")
            finally:
                self._delivery_lock.release()
        finally:
            self._lock.release()
        _REGISTRY.reconcile()

    def record_ipc_loss(
        self, reason: Literal["IPC_UNAVAILABLE", "IPC_CORRUPT"]
    ) -> None:
        """Record explicit cross-process observation IPC unavailability or corruption."""
        if not self._registered or _in_sink_execution():
            return
        if not self._lock.acquire(blocking=False):
            self._contended = True
            return
        try:
            self._reasons.add(
                reason
                if reason in ("IPC_UNAVAILABLE", "IPC_CORRUPT")
                else "INVALID_OBSERVATION"
            )
        finally:
            self._lock.release()

    def record_child_snapshot(
        self,
        raw_snapshot: bytes | None,
        *,
        max_bytes: int | None = None,
    ) -> contracts.RCAObserverSnapshot | None:
        """Validate and retain a bounded cross-process child snapshot separately.

        Child snapshots retain their own process_local_clock_id and are never
        merged into the parent's local clock domain. Missing, oversized, or
        corrupt payloads record explicit IPC_UNAVAILABLE / IPC_CORRUPT loss
        without ever throwing or altering native business outcomes.
        """
        if not self._registered or _in_sink_execution():
            return None
        if raw_snapshot is None:
            self.record_ipc_loss("IPC_UNAVAILABLE")
            return None
        if type(raw_snapshot) is not bytes or not raw_snapshot:  # noqa: E721
            self.record_ipc_loss("IPC_CORRUPT")
            return None
        cap = (
            min(self.config.max_ledger_bytes, max_bytes)
            if type(max_bytes) is int and max_bytes > 0  # noqa: E721
            else self.config.max_ledger_bytes
        )
        if len(raw_snapshot) > cap:
            self.record_ipc_loss("IPC_CORRUPT")
            return None
        try:
            snap = contracts.deserialize_observation_contract(
                raw_snapshot,
                contracts.RCAObserverSnapshot,
                config=self.config,
            )
        except Exception:
            self.record_ipc_loss("IPC_CORRUPT")
            return None
        if not self._lock.acquire(blocking=False):
            self._contended = True
            return snap
        try:
            if len(self._child_snapshots) >= self.config.max_operation_records:
                self._reasons.add("LOCAL_RECORD_CAP")
                return snap
            if (
                self._child_snapshot_bytes + len(raw_snapshot)
                > self.config.max_ledger_bytes
            ):
                self._reasons.add("LOCAL_BYTE_CAP")
                return snap
            self._child_snapshots.append(snap)
            self._child_snapshot_bytes += len(raw_snapshot)
            return snap
        finally:
            self._lock.release()

    def child_snapshots(self) -> tuple[contracts.RCAObserverSnapshot, ...]:
        """Return retained validated child process snapshots without blocking."""
        if not self._registered or _in_sink_execution():
            return ()
        if not self._lock.acquire(blocking=False):
            self._contended = True
            return ()
        try:
            return tuple(self._child_snapshots)
        finally:
            self._lock.release()

    def close(self, *, remaining_seconds: float | None = None) -> None:
        """Bounded drain, no serialization/join. Export evidence separately."""
        deadline = self._close_start(remaining_seconds)
        while self._pending() and time.monotonic() < deadline:
            time.sleep(min(0.001, max(0.0, deadline - time.monotonic())))
        if self._pending() or self._opens:
            self._expire()

    async def aclose(self, *, remaining_seconds: float | None = None) -> None:
        """No wait_for cleanup/export overrun; cancellation stays unchanged."""
        deadline = self._close_start(remaining_seconds)
        try:
            while self._pending() and time.monotonic() < deadline:
                await asyncio.sleep(min(0.001, max(0.0, deadline - time.monotonic())))
        finally:
            if self._pending() or self._opens:
                self._expire()


def active_observer(observer: object) -> RCAObserver | None:
    """Return an enabled RCAObserver or None without altering business behavior."""
    if isinstance(observer, RCAObserver) and observer.config.enabled:
        return observer
    return None


def default_unauthenticated_provenance() -> contracts.RCAObservationProvenance:
    """Baseline provenance before input, graph, config, or persistence authority."""
    data: dict[str, dict[str, Any]] = {
        field: {"value": None, "reason": "not_authenticated"}
        for field in contracts.RCAObservationProvenance.model_fields
    }
    for field in (
        "context_fingerprint",
        "request_id",
        "analysis_id",
        "native_attempt_id",
    ):
        data[field] = {"value": None, "reason": "not_started"}
    for field in ("delivery_reference", "correlation_id", "run_id", "scenario_id"):
        data[field] = {"value": None, "reason": "not_applicable"}
    return contracts.RCAObservationProvenance.model_validate(data)


def merge_observation_provenance(
    base: contracts.RCAObservationProvenance | None = None,
    **values: Any,
) -> contracts.RCAObservationProvenance:
    """Merge newly authenticated pins on top of existing provenance without forging values."""
    seed = (
        base
        if isinstance(base, contracts.RCAObservationProvenance)
        else default_unauthenticated_provenance()
    )
    data: dict[str, Any] = {
        field: getattr(seed, field).model_dump()
        for field in contracts.RCAObservationProvenance.model_fields
    }
    for field, value in values.items():
        if value is not None and field in data:
            data[field] = {"value": value, "reason": None}
    return contracts.RCAObservationProvenance.model_validate(data)


def safe_merge_provenance(
    base: contracts.RCAObservationProvenance | None = None,
    **values: Any,
) -> contracts.RCAObservationProvenance:
    """Non-throwing wrapper around merge_observation_provenance for business hooks."""
    try:
        return merge_observation_provenance(base, **values)
    except Exception:
        return (
            base
            if isinstance(base, contracts.RCAObservationProvenance)
            else default_unauthenticated_provenance()
        )


def provenance_from_validated_input(
    rca_input: RCAInput,
    *,
    base: contracts.RCAObservationProvenance | None = None,
) -> contracts.RCAObservationProvenance:
    """Bind authoritative pins from a validated RCAInput plus observer-only input hash."""
    from app.rca.serialization import serialize_rca_contract

    source = rca_input.source
    execution = rca_input.execution
    input_fp = hashlib.sha256(serialize_rca_contract(rca_input)).hexdigest()
    return safe_merge_provenance(
        base,
        tenant_id=str(source.tenant_id),
        environment=source.environment,
        incident_id=str(source.incident_id),
        incident_revision=source.incident_revision,
        incident_revision_fingerprint=source.incident_revision_fingerprint,
        handoff_fingerprint=source.handoff_fingerprint,
        input_fingerprint=input_fp,
        topology_fingerprint=source.topology.snapshot_fingerprint,
        config_version=execution.policy_version,
        config_fingerprint=execution.policy_fingerprint,
        code_revision=execution.code_revision,
        executed_source_bundle_sha256=execution.executed_source_bundle_sha256,
    )


def _has_exception_cause(
    exc: BaseException, target_types: tuple[type[BaseException], ...]
) -> bool:
    seen: set[int] = set()
    cursor: BaseException | None = exc
    while cursor is not None and id(cursor) not in seen:
        seen.add(id(cursor))
        if isinstance(cursor, target_types):
            return True
        cursor = cursor.__cause__ or cursor.__context__
    return False


def observe_validate_rca_input(
    *,
    raw_handoff: bytes,
    expected_tenant_id: UUID,
    expected_environment: str,
    expected_incident_id: UUID,
    expected_revision: int,
    expected_revision_fingerprint: str,
    expected_handoff_fingerprint: str,
    snapshot: TopologySnapshot,
    expected_topology: TopologySnapshotReference,
    expected_blast_policy: BlastRadiusPolicy,
    execution: ExecutionPins,
    observer: RCAObserver | None = None,
    operation: Literal[
        "input.validate_handoff", "input.validate_delivery"
    ] = "input.validate_handoff",
    route: Literal[
        "INPUT_VALIDATE_HANDOFF", "INPUT_VALIDATE_DELIVERY"
    ] = "INPUT_VALIDATE_HANDOFF",
    parent_operation_id: str | None = None,
    provenance: contracts.RCAObservationProvenance | None = None,
) -> RCAInput:
    """Single shared observed boundary around frozen validate_rca_input.

    Leaves app/rca/serialization.py untouched, never forges unauthenticated
    provenance on failure, and preserves exact native return/exception identity.
    """
    from app.correlation.blast_radius import BlastRadiusTopologyMismatchError
    from app.correlation.errors import TopologyVersionMismatchError
    from app.rca.serialization import validate_rca_input

    obs = active_observer(observer)
    if obs is None:
        return validate_rca_input(
            raw_handoff=raw_handoff,
            expected_tenant_id=expected_tenant_id,
            expected_environment=expected_environment,
            expected_incident_id=expected_incident_id,
            expected_revision=expected_revision,
            expected_revision_fingerprint=expected_revision_fingerprint,
            expected_handoff_fingerprint=expected_handoff_fingerprint,
            snapshot=snapshot,
            expected_topology=expected_topology,
            expected_blast_policy=expected_blast_policy,
            execution=execution,
        )

    initial_prov = (
        provenance
        if isinstance(provenance, contracts.RCAObservationProvenance)
        else default_unauthenticated_provenance()
    )
    with obs.operation(
        operation,
        route=route,
        provenance=initial_prov,
        parent_operation_id=parent_operation_id,
    ) as span:
        try:
            validated = validate_rca_input(
                raw_handoff=raw_handoff,
                expected_tenant_id=expected_tenant_id,
                expected_environment=expected_environment,
                expected_incident_id=expected_incident_id,
                expected_revision=expected_revision,
                expected_revision_fingerprint=expected_revision_fingerprint,
                expected_handoff_fingerprint=expected_handoff_fingerprint,
                snapshot=snapshot,
                expected_topology=expected_topology,
                expected_blast_policy=expected_blast_policy,
                execution=execution,
            )
        except BaseException as exc:
            if not isinstance(exc, asyncio.CancelledError):
                code = (
                    "TENANT_OR_VERSION_MISMATCH"
                    if _has_exception_cause(
                        exc,
                        (
                            BlastRadiusTopologyMismatchError,
                            TopologyVersionMismatchError,
                        ),
                    )
                    else "INVALID_HANDOFF"
                )
                span.classify_failure(failure_code=code, recoverable=False)
            raise
        try:
            span.bind(provenance_from_validated_input(validated, base=initial_prov))
        except Exception:
            pass
        return validated


def delivery_reference_from_pin(
    pin: Any,
    *,
    invocation_id: str | None = None,
) -> contracts.DeliveryReference:
    """Build an authoritative DeliveryReference from a reconciled RuntimeDeliveryPin."""
    inv_id = invocation_id if type(invocation_id) is str else str(uuid4())  # noqa: E721
    return contracts.DeliveryReference(
        invocation_id=inv_id,
        coordinate=contracts.DeliveryReferenceCoordinate(
            topic=pin.coordinate.topic,
            partition=pin.coordinate.partition,
            offset=pin.coordinate.offset,
        ),
        publication_event_id=str(pin.publication_event_id),
        wire=contracts.DeliveryReferenceWire(
            key_sha256=pin.wire.key_sha256,
            value_sha256=pin.wire.value_sha256,
            headers_sha256=pin.wire.headers_sha256,
            wire_sha256=pin.wire.wire_sha256,
        ),
    )


def merge_provenance_from_delivery_pin(
    pin: Any,
    *,
    invocation_id: str | None = None,
    base: contracts.RCAObservationProvenance | None = None,
) -> contracts.RCAObservationProvenance:
    """Non-throwing helper attaching a reconciled delivery reference to provenance."""
    try:
        ref = delivery_reference_from_pin(pin, invocation_id=invocation_id)
        return safe_merge_provenance(base, delivery_reference=ref)
    except Exception:
        return (
            base
            if isinstance(base, contracts.RCAObservationProvenance)
            else default_unauthenticated_provenance()
        )


def _ledger_iso(value: Any) -> str | None:
    if isinstance(value, datetime):
        return (
            value.astimezone(timezone.utc)
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )
    if type(value) is str:  # noqa: E721
        return value
    return None


def _ledger_failure_entry(
    failure: contracts.RCAFailureRecord | None,
) -> dict[str, Any] | None:
    if failure is None:
        return None
    return {
        "failure_code": failure.failure_code,
        "failure_type": failure.failure_type,
        "message": failure.message,
        "operation_id": failure.operation_id,
        "recoverable": failure.recoverability.value,
        "recoverable_reason": failure.recoverability.reason,
    }


def _ledger_operation_entry(
    op: contracts.RCAOperationRecord,
    failures_by_op: dict[str, contracts.RCAFailureRecord],
) -> dict[str, Any]:
    return {
        "attempt_number": op.attempt_number.value,
        "business_reason": op.business_reason.value,
        "elapsed_ns": op.elapsed_ns,
        "failure": _ledger_failure_entry(failures_by_op.get(op.operation_id)),
        "operation": op.operation,
        "operation_id": op.operation_id,
        "parent_operation_id": op.parent_operation_id.value,
        "process_local_clock_id": op.process_local_clock_id,
        "reported_failure_count": op.reported_failure_count.value,
        "route": op.route,
        "status": op.status,
        "timing_scope": op.timing_scope,
    }


def _ledger_resource_entry(
    resource: contracts.RCAResourceOwnershipRecord,
) -> dict[str, Any]:
    return {
        "availability_reason": resource.availability_reason,
        "child_id": resource.child_id.value,
        "cleanup_attempt_count": resource.cleanup_attempt_count,
        "completion": resource.completion,
        "launched_pid": resource.launched_pid.value,
        "operation_id": resource.operation_id.value,
        "owner_id": resource.owner_id,
        "resource_id": resource.resource_id,
        "resource_kind": resource.resource_kind,
        "stop_attempted": resource.stop_attempted,
        "worker_pid": resource.worker_pid.value,
    }


def build_evaluation_stage_ledger(
    outcomes: Sequence[Any],
    *,
    parent_snapshot: contracts.RCAObserverSnapshot | None = None,
    child_snapshots: Sequence[contracts.RCAObserverSnapshot] = (),
    reduction_snapshot: contracts.RCAObserverSnapshot | None = None,
    verification_snapshot: contracts.RCAObserverSnapshot | None = None,
) -> dict[str, Any]:
    """Build a detached, read-only stage/failure ledger for evaluation trials.

    Joins native RawTrialOutcome / QualificationRawTrialOutcome records with
    parent/child/reduction/verification observer snapshots while preserving:
    - Parent, child, attempt, and source identities;
    - Successful, partial, failed, timed-out, unlaunched, and censored trials;
    - Existing authoritative Task 5.12 timing scopes separately from observer
      operation scopes (never summing overlapping intervals or merging clocks).
    """
    parent_ops = parent_snapshot.operations if parent_snapshot is not None else ()
    parent_failures = (
        {f.operation_id: f for f in parent_snapshot.failures}
        if parent_snapshot is not None
        else {}
    )
    parent_resources = parent_snapshot.resources if parent_snapshot is not None else ()
    parent_obs_disabled = (
        parent_snapshot is not None and parent_snapshot.cardinality_status == "DISABLED"
    )

    trial_ops_by_key: dict[tuple[str, str], contracts.RCAOperationRecord] = {}
    worker_ops_by_key: dict[tuple[str, str, str], contracts.RCAOperationRecord] = {}
    for op in parent_ops:
        run_id = op.provenance.run_id.value
        att_id = op.provenance.native_attempt_id.value
        corr_id = op.provenance.correlation_id.value
        if (
            op.operation == "evaluation.trial"
            and run_id is not None
            and att_id is not None
        ):
            trial_ops_by_key[(run_id, att_id)] = op
        elif (
            op.operation == "evaluation.worker_attempt"
            and run_id is not None
            and att_id is not None
            and corr_id is not None
        ):
            worker_ops_by_key[(run_id, att_id, corr_id)] = op

    resources_by_child: dict[tuple[str, int], contracts.RCAResourceOwnershipRecord] = {}
    for res in parent_resources:
        if (
            res.resource_kind == "business_worker"
            and res.child_id.value is not None
            and res.launched_pid.value is not None
        ):
            resources_by_child[(res.child_id.value, res.launched_pid.value)] = res

    child_snaps_by_key: dict[
        tuple[str, str, str | None], contracts.RCAObserverSnapshot
    ] = {}
    child_snaps_by_pair: dict[tuple[str, str], contracts.RCAObserverSnapshot] = {}
    for snap in child_snapshots:
        for op in snap.operations:
            run_id = op.provenance.run_id.value
            corr_id = op.provenance.correlation_id.value
            att_id = op.provenance.native_attempt_id.value
            if run_id is not None and corr_id is not None:
                child_snaps_by_key[(run_id, corr_id, att_id)] = snap
                child_snaps_by_pair[(run_id, corr_id)] = snap
                break

    trial_entries: list[dict[str, Any]] = []
    trial_status_counts: dict[str, int] = {}
    source_identities_set: set[tuple[str, str]] = set()
    cat_successful = 0
    cat_partial = 0
    cat_failed = 0
    cat_timed_out = 0
    cat_unlaunched_children = 0
    cat_censored_children = 0
    cat_zero_emission = 0

    for outcome in outcomes:
        trial_id = str(outcome.plan.trial_id)
        attempt_id = str(outcome.attempt_id)
        parent_status = str(outcome.status)
        trial_status_counts[parent_status] = (
            trial_status_counts.get(parent_status, 0) + 1
        )
        source_identities_set.add(
            (str(outcome.code_revision), str(outcome.executed_source_bundle_sha256))
        )

        matched_trial_op = trial_ops_by_key.get((trial_id, attempt_id))
        trial_op_entry = (
            _ledger_operation_entry(matched_trial_op, parent_failures)
            if matched_trial_op is not None
            else None
        )
        trial_op_unavail: str | None = (
            None
            if trial_op_entry is not None
            else "disabled"
            if parent_obs_disabled
            else "not_provided"
            if parent_snapshot is None
            else "not_captured"
        )

        child_entries: list[dict[str, Any]] = []
        any_child_timeout = False
        any_child_unlaunched = False
        any_child_censored = False

        for child in outcome.children:
            child_id = str(child.child_id)
            launched_pid = child.capture.launched_pid
            launched = launched_pid is not None
            if not launched:
                any_child_unlaunched = True
                cat_unlaunched_children += 1
            if str(child.status) == "TIMEOUT":
                any_child_timeout = True

            native_timings = [
                {
                    "availability": str(t.availability),
                    "censor_lower_bound_ns": t.censor_lower_bound_ns,
                    "reason": str(t.reason) if t.reason is not None else None,
                    "scope": str(t.scope),
                    "value_ns": t.value_ns,
                }
                for t in child.timings
            ]
            censored = any(
                t["availability"] == "RIGHT_CENSORED" for t in native_timings
            )
            if censored:
                any_child_censored = True
                cat_censored_children += 1

            matched_worker_op = worker_ops_by_key.get((trial_id, attempt_id, child_id))
            worker_op_entry = (
                _ledger_operation_entry(matched_worker_op, parent_failures)
                if matched_worker_op is not None
                else None
            )
            worker_op_unavail: str | None = (
                None
                if worker_op_entry is not None
                else "not_launched"
                if not launched
                else "disabled"
                if parent_obs_disabled
                else "not_provided"
                if parent_snapshot is None
                else "not_captured"
            )

            matched_res = (
                resources_by_child.get((child_id, launched_pid))
                if launched_pid is not None
                else None
            )

            matched_child_snap = child_snaps_by_key.get(
                (trial_id, child_id, attempt_id)
            ) or child_snaps_by_pair.get((trial_id, child_id))
            if matched_child_snap is not None:
                c_fail = {f.operation_id: f for f in matched_child_snap.failures}
                child_obs_block: dict[str, Any] = {
                    "cardinality_status": matched_child_snap.cardinality_status,
                    "collector_id": matched_child_snap.collector_id,
                    "loss_reason": list(matched_child_snap.loss_reason),
                    "process_local_clock_id": matched_child_snap.process_local_clock_id,
                    "stages": [
                        _ledger_operation_entry(op, c_fail)
                        for op in matched_child_snap.operations
                    ],
                    "status": matched_child_snap.cardinality_status,
                }
            else:
                child_obs_status = (
                    "NOT_LAUNCHED"
                    if not launched
                    else "DISABLED"
                    if parent_obs_disabled
                    else "NOT_PROVIDED"
                    if parent_snapshot is None
                    else "IPC_UNAVAILABLE"
                )
                child_obs_block = {
                    "cardinality_status": None,
                    "collector_id": None,
                    "loss_reason": [],
                    "process_local_clock_id": None,
                    "stages": [],
                    "status": child_obs_status,
                }

            child_entries.append(
                {
                    "censored": censored,
                    "child_id": child_id,
                    "child_process_observation": child_obs_block,
                    "child_status": str(child.status),
                    "context_fingerprint": child.context_fingerprint,
                    "context_unavailable_reason": (
                        str(child.context_unavailable_reason)
                        if child.context_unavailable_reason is not None
                        else None
                    ),
                    "exit_code": child.capture.exit_code,
                    "failure_code": child.failure_code,
                    "handoff_fingerprint": str(child.handoff_fingerprint),
                    "incident_id": str(child.incident_id),
                    "incident_revision": int(child.incident_revision),
                    "launched": launched,
                    "launched_pid": launched_pid,
                    "logical_analysis_id": (
                        str(child.logical_analysis_id)
                        if child.logical_analysis_id is not None
                        else None
                    ),
                    "logical_analysis_unavailable_reason": (
                        str(child.logical_analysis_unavailable_reason)
                        if child.logical_analysis_unavailable_reason is not None
                        else None
                    ),
                    "native_child_process_capture_elapsed_ns": int(
                        child.capture.elapsed_ns
                    ),
                    "native_timings": native_timings,
                    "resource_ownership": (
                        _ledger_resource_entry(matched_res)
                        if matched_res is not None
                        else None
                    ),
                    "runtime_input_fingerprint": str(child.runtime_input_fingerprint),
                    "unlaunched_reason": (
                        str(child.capture.worker_unavailable_reason)
                        if not launched
                        else None
                    ),
                    "worker_attempt_operation": worker_op_entry,
                    "worker_attempt_unavailable_reason": worker_op_unavail,
                    "worker_pid": child.capture.worker_pid,
                }
            )

        valid_child_statuses = ("COMPLETE", "INSUFFICIENT_CONTEXT", "AMBIGUOUS")
        is_successful = parent_status in (
            "COMPLETE",
            "INSUFFICIENT_CONTEXT",
            "AMBIGUOUS",
            "NO_INCIDENT",
        )
        has_mixed_child_outcomes = (
            len(outcome.children) > 1
            and any(str(c.status) in valid_child_statuses for c in outcome.children)
            and any(str(c.status) not in valid_child_statuses for c in outcome.children)
        )
        is_partial = parent_status == "PARTIAL_FAILURE" or has_mixed_child_outcomes
        is_failed = parent_status in (
            "RUNTIME_ERROR",
            "CAPACITY_REJECTED",
            "UPSTREAM_FAILURE",
            "PARTIAL_FAILURE",
        )
        is_timed_out = parent_status == "TIMEOUT" or any_child_timeout
        zero_emission = len(outcome.children) == 0

        if is_successful:
            cat_successful += 1
        if is_partial:
            cat_partial += 1
        if is_failed:
            cat_failed += 1
        if is_timed_out:
            cat_timed_out += 1
        if zero_emission:
            cat_zero_emission += 1

        trial_entries.append(
            {
                "attempt_id": attempt_id,
                "case_id": str(outcome.plan.key.case_id),
                "children": child_entries,
                "classification": {
                    "has_censored_timing": any_child_censored,
                    "has_unlaunched_child": any_child_unlaunched,
                    "is_failed": is_failed,
                    "is_partial": is_partial,
                    "is_successful": is_successful,
                    "is_timed_out": is_timed_out,
                    "zero_emission_parent": zero_emission,
                },
                "cleanup_verified": bool(outcome.cleanup_verified),
                "code_revision": str(outcome.code_revision),
                "executed_source_bundle_sha256": str(
                    outcome.executed_source_bundle_sha256
                ),
                "method_id": str(outcome.plan.key.method_id),
                "native_parent_capture": {
                    "elapsed_ns": int(outcome.capture.elapsed_ns),
                    "ended_utc": _ledger_iso(outcome.capture.ended_utc),
                    "scope": "native_parent_capture_ns",
                    "started_utc": _ledger_iso(outcome.capture.started_utc),
                },
                "observer_trial_operation": trial_op_entry,
                "observer_trial_unavailable_reason": trial_op_unavail,
                "output_unavailable_reason": (
                    str(outcome.output_unavailable_reason)
                    if outcome.output_unavailable_reason is not None
                    else None
                ),
                "parent_status": parent_status,
                "partition": str(outcome.plan.key.partition),
                "protocol_fingerprint": str(outcome.protocol_fingerprint),
                "repetition": int(outcome.plan.key.repetition),
                "runtime_input_fingerprint": str(outcome.runtime_input_fingerprint),
                "semantic_output_fingerprint": outcome.semantic_output_fingerprint,
                "source_hashes_after": str(outcome.source_hashes_after),
                "source_hashes_before": str(outcome.source_hashes_before),
                "source_observations_sha256": str(outcome.source_observations.sha256),
                "trial_id": trial_id,
                "warmup": bool(outcome.plan.key.warmup),
            }
        )

    def _collect_aux_ops(
        op_name: str, extra_snap: contracts.RCAObserverSnapshot | None
    ) -> list[dict[str, Any]]:
        seen: set[str] = set()
        rows: list[dict[str, Any]] = []
        for snap in (parent_snapshot, extra_snap):
            if snap is None:
                continue
            f_map = {f.operation_id: f for f in snap.failures}
            for op in snap.operations:
                if op.operation == op_name and op.operation_id not in seen:
                    seen.add(op.operation_id)
                    entry = _ledger_operation_entry(op, f_map)
                    entry["code_revision"] = op.provenance.code_revision.value
                    entry["executed_source_bundle_sha256"] = (
                        op.provenance.executed_source_bundle_sha256.value
                    )
                    entry["run_id"] = op.provenance.run_id.value
                    rows.append(entry)
        return rows

    return {
        "schema_version": "rca-evaluation-stage-ledger/1.0",
        "observer_cardinality_status": (
            parent_snapshot.cardinality_status
            if parent_snapshot is not None
            else "NOT_PROVIDED"
        ),
        "observer_loss_reason": (
            list(parent_snapshot.loss_reason) if parent_snapshot is not None else []
        ),
        "child_snapshot_count": len(child_snapshots),
        "summary": {
            "category_counts": {
                "censored_children": cat_censored_children,
                "failed": cat_failed,
                "partial": cat_partial,
                "successful": cat_successful,
                "timed_out": cat_timed_out,
                "unlaunched_children": cat_unlaunched_children,
                "zero_emission_parents": cat_zero_emission,
            },
            "source_identities": [
                {
                    "code_revision": rev,
                    "executed_source_bundle_sha256": bundle,
                }
                for rev, bundle in sorted(source_identities_set)
            ],
            "total_trials": len(trial_entries),
            "trial_status_counts": dict(sorted(trial_status_counts.items())),
        },
        "trials": trial_entries,
        "reduction_operations": _collect_aux_ops(
            "evaluation.reduce", reduction_snapshot
        ),
        "verification_operations": _collect_aux_ops(
            "evaluation.verify", verification_snapshot
        ),
    }
