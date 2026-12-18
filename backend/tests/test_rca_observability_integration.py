"""Task 5.13-V1 / V1-R1 — Real-path operational evidence integration and regression suite.

Exercises the unmodified Task 5.13 observability instrumentation across all four
controlled real infrastructure layers:
1. Isolated Apache Kafka 3.7.0 KRaft broker retaining ``aegis.incidents`` (shared
   Compose Kafka is verified untouched before and after).
2. Disposable PostgreSQL 16 database migrated to Alembic head ``20261210_0005``
   with three least-privilege ``NOSUPERUSER NOBYPASSRLS`` roles (Phase 4 seed,
   RCA write runtime, and SELECT-only 6-table RCA read role), plus equivalent
   ``TEMPLATE`` clones for isolated cross-arm sink-mode and IPC-loss parity.
3. Live Neo4j 5.26.30 with a run-owned disposable topology namespace cloned from
   the canonical service graph (canonical topology verified byte-identical before
   and after).
4. Live VictoriaMetrics v1.99.0 and live OpenSearch 2.13.0 seeded with run-owned
   operational telemetry and cleaned up after verification.

Covers (including V1-R1 resolution of IR513-V1-01, IR513-V1-02, IR513-V1-03):
- F513-47 (A513-T1-R1-01): Approved baseline no-op + enabled live assembly pair
  with required live VictoriaMetrics and OpenSearch logs (cap 1 request each,
  optional changes disabled, embedded topology), independent per-arm
  SOURCE_CALL_JOURNAL_V1 + wire parity (7 ops/arm, 0 no-op records, 7 enabled
  records, 14 aggregate source entries), plus separately labeled failing-sink arm.
- F513-48: Real durable original commit + committed replay across Kafka,
  PostgreSQL (RLS), Neo4j, VictoriaMetrics, and OpenSearch across all four
  equivalent-input sink modes (absent, healthy, sync_failing, async_failing) on
  identical initial durable states and identical Kafka publication bytes, with
  independent parent + child SOURCE_CALL_JOURNAL_V1 tracing, exact provider
  attempt reconciliation, transaction BEGIN==COMMIT / ROLLBACK==0 and HTTP
  DISPATCH corroboration, immutable replay row hashes, and full canonical
  semantic-output parity across all four modes.
- F513-51: Real subprocess cross-process observation IPC loss on an equivalent
  isolated initial durable state with a separate child SOURCE_CALL_JOURNAL_V1
  channel independent of lost observation IPC, reconciling the exact original
  work oracle and baseline canonical outputs/row hashes while parent observer
  honestly reports INCOMPLETE / IPC_UNAVAILABLE.
- Real recoverable attempt failure, read/projection/Phase 6 export, cross-tenant
  RLS authorization denial, and injected sink-fault parity on real PostgreSQL.
- Repeated development fixtures (RETAINED_CHECKPOINT and LIVE_REASSEMBLY) with
  independently checked closed RCAReproducibilityLedger artifacts and real
  monotonic timing scopes.
- Dedicated V1-R1 rejection and mutation controls for missing/tampered/duplicate
  source journals, IPC loss without source journal, tampered provider attempt
  counts, and changed semantic outputs across equivalent sink modes.
"""

from __future__ import annotations

import asyncio
import base64
from collections import Counter
from collections.abc import AsyncGenerator, Mapping, Sequence
from contextlib import asynccontextmanager
import copy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from typing import Any
from uuid import UUID, uuid4

import asyncpg
import httpx
from neo4j import AsyncGraphDatabase
import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.correlation.handoff import build_phase5_handoff, serialize_phase5_handoff
from app.correlation.models import (
    CorrelationWindowState,
    IncidentAggregate,
    IncidentSignalReference,
    IncidentStatus,
)
from app.correlation.topology_neo4j import Neo4jTopologyProvider
from app.models.rca_runtime import RCARuntimeCheckpointRecord
from app.rca import context as context_mod
from app.rca import observability as ob
from app.rca import observability_contracts as oc
from app.rca import runtime as rt_mod
from app.rca import serialization as rca_ser_mod
from app.rca.adapters import (
    ScopedEvidenceReader,
    ScopedMetricReader,
)
from app.rca.config import (
    RCAProviderId,
    build_baseline_rca_policy,
    compute_policy_fingerprint,
)
from app.rca.context import (
    PinnedTopologySource,
    RCAContextAssemblyRequest,
    RCAContextAssemblyResult,
    RCAContextProviders,
    assemble_rca_context,
    deserialize_context_assembly_result,
    serialize_context_assembly_result,
)
from app.rca.engine import AnalysisComputationInput, compute_analysis
from app.rca.handoff import (
    Phase6HandoffBuildContext,
    build_phase6_handoff,
    serialize_phase6_handoff,
)
from app.rca.identity import compute_phase6_fingerprint, derive_request_id
from app.rca.models import (
    AnalysisStatus,
    DeliveryRequestIdentity,
    ExecutionPins,
    FailureCode,
)
from app.rca.observability import RCAObserver
from app.rca.observability_contracts import (
    RCAReproducibilityLedger,
    default_observer_config,
    deserialize_observation_contract,
    serialize_observation_contract,
)
from app.rca.persistence_contracts import CallerScopeBinding, RequestState
from app.rca.read_contracts import (
    AnalysisEvidencePageQuery,
    CurrentIncidentRCAQuery,
    ExactRevisionRCAQuery,
    HistoricalAnalysisQuery,
    IncidentRCAHistoryQuery,
    Phase6HandoffExportQuery,
    RCAReadAuthorizationError,
    serialize_read_contract,
)
from app.rca.read_service import RCAReadService
from app.rca.repository import SqlAlchemyRCARepository
from app.rca.runtime import (
    ControlledRCARuntime,
    measure_source_bundle,
)
from app.rca.runtime_checkpoint import SqlAlchemyRuntimeCheckpointRepository
from app.rca.runtime_contracts import (
    DeliveryOutcome,
    RuntimeCheckpointPayload,
    RuntimeCheckpointPins,
    restore_runtime_checkpoint,
    serialize_runtime_contract,
)
from app.rca.serialization import serialize_rca_contract
from app.rca.service import (
    LifecycleOutcome,
    RCALifecycleExecutionError,
    RCAPersistenceService,
    build_delivery_admission_command,
)
from app.telemetry.persistence.search import CONCRETE_INDEX_V1, EVIDENCE_ALIAS
from app.telemetry.schemas import EventSeverity
from tests.test_rca_persistence_schema_integration import (
    PLAN_ID,
    _replace_db_in_dsn,
    _resolve_admin_dsn,
    _run_alembic,
    grant_phase4_sentinel_privileges,
    grant_rca_runtime_privileges,
)
from tests.test_rca_read_integration import grant_rca_readonly_privileges
from tests.test_rca_runtime_integration import (
    ALGORITHM_VERSION,
    CODE_REVISION,
    ENVIRONMENT_NAME,
    EXPECTED_ALEMBIC_HEAD,
    INCIDENT_PUBLICATION_TOPIC,
    REPO_ROOT,
    _I1LiveEnvironment,
    _OwnedInventory,
    _build_anomaly_signal,
    _build_delivery_pin_and_descriptor,
    _build_invocation_and_authority,
    _build_worker_config,
    _delete_consumer_groups,
    _make_read_auth,
    _neo4j_params,
    _os_config,
    _persist_and_publish_revision,
    _pinned_blast_policy,
    _pinned_rca_policy,
    _read_group_committed_offset,
    _reconcile_persisted_read_and_handoff,
    _seed_disposable_neo4j_topology,
    _seed_live_telemetry,
    _sha256_bytes,
    _snapshot_infrastructure_inventory,
    _snapshot_pg_tables,
    _start_isolated_kafka_broker,
    _vm_url,
)

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(scope="module")]

RCA_TABLES: tuple[str, ...] = (
    "rca_incident_targets",
    "rca_requests",
    "rca_run_attempts",
    "rca_context_snapshots",
    "rca_analyses",
    "rca_analysis_results",
    "rca_analysis_supersessions",
    "rca_runtime_checkpoints",
)

# Deterministic pinned signal identities used across all equivalent F513-48 / F513-51 arms.
PINNED_SIGNAL_ORDER_ID = UUID("11111111-1111-4111-8111-111111111101")
PINNED_SIGNAL_DB_ID = UUID("11111111-1111-4111-8111-111111111102")

# Approved A513-T1-R1-01 F513-47 exact per-arm counts and route expectations.
F513_47_PER_ARM_EXACT: dict[str, int] = {
    "context.assembly": 1,
    "context.admission": 1,
    "input.validate_handoff": 1,
    "provider.metrics_read": 1,
    "provider.metric_attempt": 1,
    "provider.evidence_read": 1,
    "provider.evidence_attempt": 1,
}

F513_47_AGGREGATE_EXACT: dict[str, int] = {
    k: 2 * v for k, v in F513_47_PER_ARM_EXACT.items()
}

F513_47_ROUTES: dict[str, str] = {
    "context.assembly": "CONTEXT_ASSEMBLY_LIVE",
    "context.admission": "CONTEXT_ADMISSION",
    "input.validate_handoff": "INPUT_VALIDATE_HANDOFF",
    "provider.metrics_read": "METRIC_READER",
    "provider.metric_attempt": "METRIC_BATCH_ATTEMPT",
    "provider.evidence_read": "EVIDENCE_READER",
    "provider.evidence_attempt": "EVIDENCE_PAGE_ATTEMPT",
}

# Frozen A1-R1 F513-48 exact positive counts (original + replay combined).
F513_48_EXACT_COUNTS: dict[str, int] = {
    "input.validate_delivery": 2,
    "input.validate_handoff": 1,
    "input.revalidate_computation": 1,
    "context.admission": 1,
    "context.assembly": 1,
    "context.topology_read": 1,
    "candidate.generate": 1,
    "score.compute": 1,
    "ranking.decide": 1,
    "explanation.build": 1,
    "explanation.validate": 1,
    "result.bind": 1,
    "lifecycle.execute_delivery_lifecycle": 2,
    "persistence.transaction": 6,
    "persistence.claim_rca_request": 1,
    "persistence.bind_request_context": 1,
    "persistence.register_or_link_analysis": 1,
    "persistence.commit_analysis_result": 1,
    "read.transaction": 4,
    "read.read_analysis": 2,
    "read.export_phase6_handoff_for_analysis": 2,
    "projection.project_persisted_analysis_to_read_view": 4,
    "projection.phase6": 4,
    "runtime.delivery": 2,
    "runtime.offset_commit_attempt": 2,
    "runtime.transaction": 5,
}

# Frozen A1-R1 F513-48 / F513-51 original-only child exact positive counts.
F513_ORIGINAL_CHILD_EXACT: dict[str, int] = {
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

# Frozen A1-R1 F513-48 replay-only child exact positive counts.
F513_REPLAY_CHILD_EXACT: dict[str, int] = {
    "input.validate_delivery": 1,
    "lifecycle.execute_delivery_lifecycle": 1,
    "persistence.transaction": 1,
    "read.transaction": 2,
    "read.read_analysis": 1,
    "read.export_phase6_handoff_for_analysis": 1,
    "projection.project_persisted_analysis_to_read_view": 2,
    "projection.phase6": 2,
    "runtime.delivery": 1,
    "runtime.transaction": 2,
}

F513_48_ZERO_KEYS: tuple[str, ...] = (
    "persistence.record_recoverable_attempt_failure",
    "read.read_current_incident_rca",
    "read.read_incident_revision_rca",
    "read.list_incident_rca_history",
    "read.read_analysis_evidence_page",
    "read.export_current_phase6_handoff",
    "projection.project_evidence_page",
    "projection.project_history_item",
)

F513_PROVIDER_OPS: tuple[str, ...] = (
    "provider.metrics_read",
    "provider.evidence_read",
    "provider.metric_attempt",
    "provider.evidence_attempt",
)

F513_48_RECORD_ROUTES: dict[str, frozenset[str]] = {
    "input.validate_delivery": frozenset({"INPUT_VALIDATE_DELIVERY"}),
    "input.validate_handoff": frozenset({"INPUT_VALIDATE_HANDOFF"}),
    "input.revalidate_computation": frozenset({"ENGINE_COMPUTE"}),
    "context.admission": frozenset({"CONTEXT_ADMISSION"}),
    "context.assembly": frozenset(
        {"CONTEXT_ASSEMBLY_LIVE", "EVALUATION_CHILD_OFFLINE"}
    ),
    "context.topology_read": frozenset({"TOPOLOGY_PROVIDER_CALL"}),
    "provider.metrics_read": frozenset({"METRIC_READER"}),
    "provider.evidence_read": frozenset({"EVIDENCE_READER"}),
    "provider.metric_attempt": frozenset({"METRIC_BATCH_ATTEMPT"}),
    "provider.evidence_attempt": frozenset({"EVIDENCE_PAGE_ATTEMPT"}),
    "candidate.generate": frozenset({"ENGINE_COMPUTE", "EVALUATION_CHILD_OFFLINE"}),
    "score.compute": frozenset({"ENGINE_COMPUTE", "EVALUATION_CHILD_OFFLINE"}),
    "ranking.decide": frozenset({"ENGINE_COMPUTE", "EVALUATION_CHILD_OFFLINE"}),
    "explanation.build": frozenset({"ENGINE_COMPUTE", "EVALUATION_CHILD_OFFLINE"}),
    "explanation.validate": frozenset({"ENGINE_COMPUTE", "EVALUATION_CHILD_OFFLINE"}),
    "result.bind": frozenset({"ENGINE_COMPUTE", "EVALUATION_CHILD_OFFLINE"}),
    "lifecycle.execute_delivery_lifecycle": frozenset({"DELIVERY_LIFECYCLE"}),
    "persistence.transaction": frozenset({"PERSISTENCE_TRANSACTION"}),
    "persistence.claim_rca_request": frozenset({"PERSISTENCE_CLAIM_RCA_REQUEST"}),
    "persistence.bind_request_context": frozenset({"PERSISTENCE_BIND_REQUEST_CONTEXT"}),
    "persistence.register_or_link_analysis": frozenset(
        {"PERSISTENCE_REGISTER_OR_LINK_ANALYSIS"}
    ),
    "persistence.commit_analysis_result": frozenset(
        {"PERSISTENCE_COMMIT_ANALYSIS_RESULT"}
    ),
    "read.transaction": frozenset({"READ_TRANSACTION"}),
    "read.read_analysis": frozenset({"READ_READ_ANALYSIS"}),
    "read.export_phase6_handoff_for_analysis": frozenset(
        {"READ_EXPORT_PHASE6_HANDOFF_FOR_ANALYSIS"}
    ),
    "projection.project_persisted_analysis_to_read_view": frozenset(
        {"READ_PROJECT_ANALYSIS", "RUNTIME_DURABLE_VERIFY"}
    ),
    "projection.phase6": frozenset(
        {"PHASE6_EXPORT_ANALYSIS", "PHASE6_EXPORT_CURRENT", "RUNTIME_DURABLE_VERIFY"}
    ),
    "runtime.delivery": frozenset({"RUNTIME_DELIVERY"}),
    "runtime.offset_commit_attempt": frozenset({"RUNTIME_OFFSET_COMMIT"}),
    "runtime.transaction": frozenset(
        {
            "RUNTIME_DELIVERY_TRANSACTION",
            "RUNTIME_DURABLE_VERIFY",
            "RUNTIME_CHECKPOINT_TRANSACTION",
        }
    ),
    "runtime.close": frozenset({"RUNTIME_CLOSE"}),
}

# Explicit non-semantic DB-server commit-time keys separated from read views;
# every semantic field (including start_at/end_at) remains checked verbatim.
_PERMITTED_CLOCK_FIELDS: frozenset[str] = frozenset(
    {
        "created_at",
        "updated_at",
        "completed_at",
        "persisted_at",
        "claimed_at",
        "registered_at",
        "committed_at",
        "superseded_at",
    }
)


class SourceJournalVerificationError(AssertionError):
    """Raised when an independent SOURCE_CALL_JOURNAL_V1 check fails or is incomplete."""

    def __init__(
        self,
        message: str,
        *,
        status: str = "INCOMPLETE",
        reason: str = "SOURCE_JOURNAL_INCOMPLETE",
        unavailable_operations: Sequence[str] = (),
    ) -> None:
        super().__init__(message)
        self.status = status
        self.reason = reason
        self.unavailable_operations = tuple(sorted(set(unavailable_operations)))


class SemanticParityVerificationError(AssertionError):
    """Raised when equivalent sink/IPC arms diverge on any semantic output field."""


def _enabled_cfg(**updates: Any) -> oc.RCAObserverConfig:
    return default_observer_config().model_copy(update={"enabled": True, **updates})


def _utc_now_str() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _write_v1_evidence(label: str, payload: Any) -> None:
    root = os.environ.get("AEGISOPS_V1_CAPTURE_DIR")
    if not root:
        return
    target = Path(root) / f"{label}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )


def _write_v1_blob(subdir: str, filename: str, raw: bytes) -> dict[str, Any]:
    root = os.environ.get("AEGISOPS_V1_CAPTURE_DIR")
    meta: dict[str, Any] = {
        "bytes": len(raw),
        "sha256": _sha256_bytes(raw),
        "path": None,
    }
    if root:
        target = Path(root) / subdir / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        meta["path"] = str(target)
    return meta


def _combined_counts(
    parent_snap: oc.RCAObserverSnapshot,
    child_snaps: Sequence[oc.RCAObserverSnapshot],
) -> dict[str, int]:
    total: Counter[str] = Counter()
    for snap in (parent_snap, *child_snaps):
        for op_name, count in snap.admitted_counts.items():
            total[op_name] += int(count)
    return dict(total)


def _nonzero(counts: Mapping[str, int]) -> dict[str, int]:
    return {k: v for k, v in sorted(counts.items()) if v > 0}


def _poetry_lock_sha256() -> str:
    return _sha256_bytes((REPO_ROOT / "backend/poetry.lock").read_bytes())


def _python_version_tag() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"


async def _wait_observer_registry_clean(timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        workers_idle = all(
            lane.worker is None
            or lane.worker.thread is None
            or not lane.worker.thread.is_alive()
            for lane in (ob._REGISTRY.sync, ob._REGISTRY.async_)
        )
        if not ob._REGISTRY.collectors and workers_idle:
            return
        await asyncio.sleep(0.02)
    raise AssertionError(
        f"Observer registry/workers did not drain cleanly: "
        f"collectors={len(ob._REGISTRY.collectors)}"
    )


# ---------------------------------------------------------------------------
# Independent SOURCE_CALL_JOURNAL_V1 helpers (test-only; 0 edits to app/**)
# ---------------------------------------------------------------------------


class _SourceJournalWriter:
    """In-process SOURCE_CALL_JOURNAL_V1 recorder strictly separate from RCAObserver."""

    def __init__(
        self,
        *,
        fixture_id: str,
        arm: str,
        delivery_kind: str,
        binding: str,
        path: Path | None = None,
    ) -> None:
        self.fixture_id = fixture_id
        self.arm = arm
        self.delivery_kind = delivery_kind
        self.binding = binding
        self.process_instance_id = str(uuid4())
        self.pid = os.getpid()
        self.path = path
        self._seq = 0
        self.entries: list[dict[str, Any]] = []
        self.emit(
            operation="marker.capture_start",
            phase="CAPTURE_START",
            boundary_kind="lifecycle_marker",
            source_ref="tests/test_rca_observability_integration.py:_SourceJournalWriter:1",
        )

    def emit(
        self,
        *,
        operation: str,
        phase: str,
        boundary_kind: str,
        source_ref: str,
        token: str | None = None,
        delivery_kind: str | None = None,
        extra: Mapping[str, Any] | None = None,
    ) -> str:
        self._seq += 1
        entry_token = token or str(uuid4())
        row: dict[str, Any] = {
            "schema_version": "SOURCE_CALL_JOURNAL_V1",
            "sequence": self._seq,
            "fixture_id": self.fixture_id,
            "arm": self.arm,
            "delivery_original_or_replay": delivery_kind or self.delivery_kind,
            "process_instance_id": self.process_instance_id,
            "pid": self.pid,
            "native_child_or_delivery_binding": self.binding,
            "source_path_symbol_ast_line": source_ref,
            "boundary_kind": boundary_kind,
            "operation": operation,
            "phase": phase,
            "harness_entry_token": entry_token,
            "monotonic_ns": time.monotonic_ns(),
        }
        if extra:
            row["extra"] = dict(extra)
        self.entries.append(row)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                fh.flush()
        return entry_token

    def close(self) -> list[dict[str, Any]]:
        self.emit(
            operation="marker.capture_end",
            phase="CAPTURE_END",
            boundary_kind="lifecycle_marker",
            source_ref="tests/test_rca_observability_integration.py:_SourceJournalWriter:1",
            extra={"complete": True, "total_entries_before_end": self._seq},
        )
        return list(self.entries)


# Test-only bootstrap module written into lock_dir for the isolated worker
# subprocess. Traces ONLY native app/sqlalchemy/httpx boundaries directly into a
# separate JSONL file on disk, completely independent of RCAObserver and stdout
# observation IPC, and flushes CAPTURE_END before _SQLDeliveryExecutor.execute
# returns (prior to worker.close() killing the child).
_CHILD_SOURCE_JOURNAL_HELPER_CODE = r"""
from __future__ import annotations

import functools
import inspect
import json
import os
from pathlib import Path
import time
import uuid


class _ChildJournal:
    def __init__(self, path: str, fixture_id: str, arm: str, delivery_kind: str, binding: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fixture_id = fixture_id
        self.arm = arm
        self.delivery_kind = delivery_kind
        self.binding = binding
        self.proc_id = str(uuid.uuid4())
        self.pid = os.getpid()
        self.seq = 0
        self.in_delivery = False
        self._fh = self.path.open("w", encoding="utf-8")
        self.emit("marker.capture_start", "CAPTURE_START", "lifecycle_marker", "child_journal:init:1")

    def emit(
        self,
        operation: str,
        phase: str,
        boundary_kind: str,
        source_ref: str,
        *,
        token: str | None = None,
        delivery_kind: str | None = None,
        extra: dict | None = None,
    ) -> str:
        self.seq += 1
        tok = token or str(uuid.uuid4())
        row = {
            "schema_version": "SOURCE_CALL_JOURNAL_V1",
            "sequence": self.seq,
            "fixture_id": self.fixture_id,
            "arm": self.arm,
            "delivery_original_or_replay": delivery_kind or self.delivery_kind,
            "process_instance_id": self.proc_id,
            "pid": self.pid,
            "native_child_or_delivery_binding": self.binding,
            "source_path_symbol_ast_line": source_ref,
            "boundary_kind": boundary_kind,
            "operation": operation,
            "phase": phase,
            "harness_entry_token": tok,
            "monotonic_ns": time.monotonic_ns(),
        }
        if extra:
            row["extra"] = extra
        self._fh.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
        self._fh.flush()
        os.fsync(self._fh.fileno())
        return tok

    def finish(self) -> None:
        if not self._fh.closed:
            self.emit(
                "marker.capture_end",
                "CAPTURE_END",
                "lifecycle_marker",
                "child_journal:finish:1",
                extra={"complete": True, "total_entries_before_end": self.seq},
            )
            self._fh.close()


def _src_ref(fn, fallback: str) -> str:
    try:
        co = getattr(fn, "__code__", None)
        if co is not None:
            rel = Path(co.co_filename).name
            return f"{rel}:{getattr(fn, '__qualname__', fallback)}:{co.co_firstlineno}"
    except Exception:
        pass
    return fallback


def install(path: str, fixture_id: str, arm: str, delivery_kind: str, binding: str) -> None:
    import httpx
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.correlation import topology_neo4j
    from app.rca import adapters, context, engine, handoff, read_contracts, read_service, runtime, serialization, service

    j = _ChildJournal(path, fixture_id, arm, delivery_kind, binding)

    def _wrap_sync(owner, attr: str, op: str, bkind: str = "native_function"):
        orig = getattr(owner, attr)
        ref = _src_ref(orig, f"{owner}:{attr}")

        @functools.wraps(orig)
        def _wrapped(*args, **kwargs):
            tok = j.emit(op, "ENTRY", bkind, ref)
            try:
                out = orig(*args, **kwargs)
            except BaseException as exc:
                j.emit(op, "RAISE", bkind, ref, token=tok, extra={"exc_type": type(exc).__name__})
                raise
            j.emit(op, "EXIT", bkind, ref, token=tok)
            return out

        setattr(owner, attr, _wrapped)
        return _wrapped

    def _wrap_async(owner, attr: str, op: str, bkind: str = "native_function"):
        orig = getattr(owner, attr)
        ref = _src_ref(orig, f"{owner}:{attr}")

        @functools.wraps(orig)
        async def _wrapped(*args, **kwargs):
            tok = j.emit(op, "ENTRY", bkind, ref)
            try:
                out = await orig(*args, **kwargs)
            except BaseException as exc:
                j.emit(op, "RAISE", bkind, ref, token=tok, extra={"exc_type": type(exc).__name__})
                raise
            j.emit(op, "EXIT", bkind, ref, token=tok)
            return out

        setattr(owner, attr, _wrapped)
        return _wrapped

    # 1. Runtime delivery root + flush CAPTURE_END before returning to _worker_main.
    orig_exec = runtime._SQLDeliveryExecutor.execute
    exec_ref = _src_ref(orig_exec, "_SQLDeliveryExecutor.execute")

    @functools.wraps(orig_exec)
    async def _wrapped_execute(self, *args, **kwargs):
        j.in_delivery = True
        tok = j.emit("runtime.delivery", "ENTRY", "native_function", exec_ref)
        try:
            out = await orig_exec(self, *args, **kwargs)
            j.emit("runtime.delivery", "EXIT", "native_function", exec_ref, token=tok)
            return out
        except BaseException as exc:
            j.emit("runtime.delivery", "RAISE", "native_function", exec_ref, token=tok, extra={"exc_type": type(exc).__name__})
            raise
        finally:
            j.in_delivery = False
            j.finish()

    runtime._SQLDeliveryExecutor.execute = _wrapped_execute

    # 2. validate_rca_input attributed by real native caller frame (never observability.py).
    orig_validate = serialization.validate_rca_input
    val_ref = _src_ref(orig_validate, "validate_rca_input")

    @functools.wraps(orig_validate)
    def _wrapped_validate(*args, **kwargs):
        caller_op = "aux.validate_rca_input_other"
        caller_ref = val_ref
        frame = inspect.currentframe()
        try:
            cur = frame.f_back if frame is not None else None
            while cur is not None:
                fname = Path(cur.f_code.co_filename).name
                if fname == "runtime.py":
                    caller_op = "input.validate_delivery"
                    caller_ref = f"runtime.py:{cur.f_code.co_name}:{cur.f_lineno}"
                    break
                if fname == "context.py":
                    caller_op = "input.validate_handoff"
                    caller_ref = f"context.py:{cur.f_code.co_name}:{cur.f_lineno}"
                    break
                if fname == "runtime_checkpoint.py":
                    caller_op = "aux.checkpoint_validate_input"
                    caller_ref = f"runtime_checkpoint.py:{cur.f_code.co_name}:{cur.f_lineno}"
                    break
                cur = cur.f_back
        finally:
            del frame
        tok = j.emit(caller_op, "ENTRY", "native_function", caller_ref)
        try:
            out = orig_validate(*args, **kwargs)
        except BaseException as exc:
            j.emit(caller_op, "RAISE", "native_function", caller_ref, token=tok, extra={"exc_type": type(exc).__name__})
            raise
        j.emit(caller_op, "EXIT", "native_function", caller_ref, token=tok)
        return out

    serialization.validate_rca_input = _wrapped_validate

    # 3. Context assembly, admission, topology, and provider readers/attempts.
    _wrap_async(context, "assemble_rca_context", "context.assembly")
    _wrap_async(context, "admit_rca_handoff_and_graph", "context.admission")
    _wrap_async(topology_neo4j.Neo4jTopologyProvider, "get_snapshot", "context.topology_read")
    _wrap_async(adapters.ScopedMetricReader, "read_metrics", "provider.metrics_read")
    _wrap_async(adapters.ScopedMetricReader, "_stream_single_batch", "provider.metric_attempt")
    _wrap_async(adapters.ScopedEvidenceReader, "read_evidence", "provider.evidence_read")
    _wrap_async(adapters.ScopedEvidenceReader, "_stream_single_page", "provider.evidence_attempt")

    # 4. Real HTTP transport dispatch corroboration.
    orig_send = httpx.AsyncClient.send
    send_ref = _src_ref(orig_send, "httpx.AsyncClient.send")

    @functools.wraps(orig_send)
    async def _wrapped_http_send(self, request, *args, **kwargs):
        tok = j.emit(
            "aux.http_dispatch",
            "DISPATCH",
            "http_transport",
            send_ref,
            extra={"method": request.method, "url": str(request.url)},
        )
        try:
            resp = await orig_send(self, request, *args, **kwargs)
        except BaseException as exc:
            j.emit("aux.http_dispatch", "RAISE", "http_transport", send_ref, token=tok, extra={"exc_type": type(exc).__name__})
            raise
        j.emit("aux.http_dispatch", "EXIT", "http_transport", send_ref, token=tok, extra={"status_code": resp.status_code})
        return resp

    httpx.AsyncClient.send = _wrapped_http_send

    # 5. Core computation stages.
    _wrap_sync(engine, "_own_computation_input", "input.revalidate_computation")
    _wrap_sync(engine, "generate_candidates_from_assembly", "candidate.generate")
    _wrap_sync(engine, "score_candidates_from_assembly", "score.compute")
    _wrap_sync(engine, "rank_hypotheses", "ranking.decide")
    _wrap_sync(engine, "build_hypothesis_explanations", "explanation.build")
    _wrap_sync(engine, "validate_hypothesis_explanations", "explanation.validate")
    _wrap_sync(engine, "compute_result_fingerprint", "result.bind")

    # 6. Persistence lifecycle and write methods.
    _wrap_async(service.RCAPersistenceService, "execute_delivery_lifecycle", "lifecycle.execute_delivery_lifecycle")
    _wrap_async(service.RCAPersistenceService, "admit_delivery_request", "aux.admit_delivery_request")
    _wrap_async(service.RCAPersistenceService, "claim_rca_request", "persistence.claim_rca_request")
    _wrap_async(service.RCAPersistenceService, "bind_request_context", "persistence.bind_request_context")
    _wrap_async(service.RCAPersistenceService, "register_or_link_analysis", "persistence.register_or_link_analysis")
    _wrap_async(service.RCAPersistenceService, "commit_analysis_result", "persistence.commit_analysis_result")
    _wrap_async(service.RCAPersistenceService, "record_recoverable_attempt_failure", "persistence.record_recoverable_attempt_failure")

    # 7. All 7 read methods and all 4 projection boundaries.
    for rm in (
        "read_current_incident_rca",
        "read_incident_revision_rca",
        "read_analysis",
        "list_incident_rca_history",
        "read_analysis_evidence_page",
        "export_current_phase6_handoff",
        "export_phase6_handoff_for_analysis",
    ):
        _wrap_async(read_service.RCAReadService, rm, f"read.{rm}")

    wrapped_proj_view = _wrap_sync(read_contracts, "project_persisted_analysis_to_read_view", "projection.project_persisted_analysis_to_read_view")
    read_service.project_persisted_analysis_to_read_view = wrapped_proj_view
    wrapped_proj_ev = _wrap_sync(read_contracts, "project_evidence_page", "projection.project_evidence_page")
    read_service.project_evidence_page = wrapped_proj_ev
    wrapped_proj_hist = _wrap_sync(read_contracts, "project_history_item", "projection.project_history_item")
    read_service.project_history_item = wrapped_proj_hist
    wrapped_p6 = _wrap_sync(handoff, "build_phase6_handoff", "projection.phase6")
    read_service.build_phase6_handoff = wrapped_p6

    # 8. Pass-through SQLAlchemy AsyncSession.begin -> BEGIN / COMMIT / ROLLBACK.
    orig_begin = AsyncSession.begin

    class _TrackedTx:
        def __init__(self, inner, op_name: str, src_ref: str, tx_dk: str, caller_fn: str) -> None:
            self._inner = inner
            self._op = op_name
            self._ref = src_ref
            self._dk = tx_dk
            self._caller_fn = caller_fn
            self._tok: str | None = None

        async def __aenter__(self):
            res = await self._inner.__aenter__()
            self._tok = j.emit(
                self._op,
                "BEGIN",
                "session_transaction",
                self._ref,
                delivery_kind=self._dk,
                extra={"caller_fn": self._caller_fn},
            )
            return res

        async def __aexit__(self, exc_type, exc_val, exc_tb):
            out = await self._inner.__aexit__(exc_type, exc_val, exc_tb)
            phase = "COMMIT" if exc_type is None else "ROLLBACK"
            j.emit(
                self._op,
                phase,
                "session_transaction",
                self._ref,
                token=self._tok,
                delivery_kind=self._dk,
                extra={"caller_fn": self._caller_fn},
            )
            return out

    def _wrapped_begin(self, *args, **kwargs):
        inner = orig_begin(self, *args, **kwargs)
        op_name = "aux.other_transaction"
        src_ref = "AsyncSession.begin"
        caller_fn = "unknown"
        tx_dk = j.delivery_kind if j.in_delivery else "readiness_exclusion"
        frame = inspect.currentframe()
        try:
            cur = frame.f_back if frame is not None else None
            while cur is not None:
                fname = Path(cur.f_code.co_filename).name
                fn = cur.f_code.co_name
                if fname == "service.py":
                    op_name = "persistence.transaction" if j.in_delivery else "aux.readiness_transaction"
                    src_ref = f"service.py:{fn}:{cur.f_lineno}"
                    caller_fn = fn
                    break
                if fname == "read_service.py":
                    op_name = "read.transaction" if j.in_delivery else "aux.readiness_transaction"
                    src_ref = f"read_service.py:{fn}:{cur.f_lineno}"
                    caller_fn = fn
                    break
                if fname == "runtime.py":
                    op_name = "runtime.transaction" if j.in_delivery else "aux.readiness_transaction"
                    src_ref = f"runtime.py:{fn}:{cur.f_lineno}"
                    caller_fn = fn
                    break
                cur = cur.f_back
        finally:
            del frame
        return _TrackedTx(inner, op_name, src_ref, tx_dk, caller_fn)

    AsyncSession.begin = _wrapped_begin
"""


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise SourceJournalVerificationError(
            f"Independent source journal missing: {path}",
            status="INCOMPLETE",
            reason="SOURCE_JOURNAL_INCOMPLETE",
            unavailable_operations=tuple(F513_ORIGINAL_CHILD_EXACT) + F513_PROVIDER_OPS,
        )
    raw_lines = [
        ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()
    ]
    if not raw_lines:
        raise SourceJournalVerificationError(
            f"Independent source journal empty: {path}",
            status="INCOMPLETE",
            reason="SOURCE_JOURNAL_INCOMPLETE",
            unavailable_operations=tuple(F513_ORIGINAL_CHILD_EXACT) + F513_PROVIDER_OPS,
        )
    return [json.loads(ln) for ln in raw_lines]


def _validate_single_source_journal(
    entries: Sequence[Mapping[str, Any]],
    *,
    expected_fixture_id: str,
    expected_pid: int | None = None,
    expected_delivery_kind: str | None = None,
    required_operations_if_incomplete: Sequence[str] = (),
) -> dict[str, Any]:
    """Validate SOURCE_CALL_JOURNAL_V1 completeness, continuity, PID, transactions, and tokens."""
    if not entries:
        raise SourceJournalVerificationError(
            "Source journal has zero entries",
            unavailable_operations=required_operations_if_incomplete,
        )
    if entries[0].get("phase") != "CAPTURE_START":
        raise SourceJournalVerificationError(
            "Source journal missing leading CAPTURE_START marker",
            unavailable_operations=required_operations_if_incomplete,
        )
    if entries[-1].get("phase") != "CAPTURE_END" or not (
        isinstance(entries[-1].get("extra"), Mapping)
        and entries[-1]["extra"].get("complete") is True
    ):
        raise SourceJournalVerificationError(
            "Source journal truncated or missing complete CAPTURE_END marker",
            unavailable_operations=required_operations_if_incomplete,
        )

    proc_id = entries[0].get("process_instance_id")
    pid = entries[0].get("pid")
    if expected_pid is not None and pid != expected_pid:
        raise SourceJournalVerificationError(
            f"Source journal PID mismatch: expected {expected_pid}, got {pid}",
            unavailable_operations=required_operations_if_incomplete,
        )

    seen_token_phase: set[tuple[str, str, str]] = set()
    op_counts: Counter[str] = Counter()
    tx_begins: Counter[str] = Counter()
    tx_commits: Counter[str] = Counter()
    tx_rollbacks: Counter[str] = Counter()
    runtime_tx_by_caller: Counter[str] = Counter()
    http_dispatches: list[dict[str, Any]] = []
    exclusions: Counter[str] = Counter()

    for expected_seq, row in enumerate(entries, start=1):
        if row.get("schema_version") != "SOURCE_CALL_JOURNAL_V1":
            raise SourceJournalVerificationError(
                f"Invalid journal schema at seq={expected_seq}"
            )
        if row.get("sequence") != expected_seq:
            raise SourceJournalVerificationError(
                f"Sequence discontinuity: expected {expected_seq}, got {row.get('sequence')}",
                unavailable_operations=required_operations_if_incomplete,
            )
        if row.get("fixture_id") != expected_fixture_id:
            raise SourceJournalVerificationError(
                f"Fixture mismatch at seq={expected_seq}: {row.get('fixture_id')}"
            )
        if row.get("process_instance_id") != proc_id or row.get("pid") != pid:
            raise SourceJournalVerificationError(
                f"Process binding drift at seq={expected_seq}"
            )
        op = str(row["operation"])
        phase = str(row["phase"])
        tok = str(row["harness_entry_token"])
        key = (op, phase, tok)
        if key in seen_token_phase:
            raise SourceJournalVerificationError(
                f"Duplicate harness_entry_token detected for {key}",
                unavailable_operations=required_operations_if_incomplete,
            )
        seen_token_phase.add(key)

        dk = str(row.get("delivery_original_or_replay", ""))
        if dk in ("readiness_exclusion", "cleanup"):
            if phase in ("BEGIN", "ENTRY"):
                exclusions[op] += 1
            if phase == "BEGIN":
                tx_begins[op] += 1
            elif phase == "COMMIT":
                tx_commits[op] += 1
            elif phase == "ROLLBACK":
                tx_rollbacks[op] += 1
            continue

        if expected_delivery_kind is not None and phase not in (
            "CAPTURE_START",
            "CAPTURE_END",
        ):
            if dk != expected_delivery_kind:
                raise SourceJournalVerificationError(
                    f"Unexpected delivery selector {dk} != {expected_delivery_kind}"
                )

        bkind = str(row.get("boundary_kind", ""))
        if bkind == "native_function" and phase == "ENTRY":
            op_counts[op] += 1
        elif bkind == "session_transaction":
            if phase == "BEGIN":
                op_counts[op] += 1
                tx_begins[op] += 1
                if op == "runtime.transaction":
                    caller_fn = str((row.get("extra") or {}).get("caller_fn", ""))
                    runtime_tx_by_caller[caller_fn] += 1
            elif phase == "COMMIT":
                tx_commits[op] += 1
            elif phase == "ROLLBACK":
                tx_rollbacks[op] += 1
        elif bkind == "broker_commit" and phase == "COMMIT":
            op_counts[op] += 1
        elif bkind == "http_transport" and phase == "DISPATCH":
            http_dispatches.append(dict(row.get("extra") or {}))

    for tx_op, began in tx_begins.items():
        if tx_commits[tx_op] != began or tx_rollbacks[tx_op] != 0:
            raise SourceJournalVerificationError(
                f"Transaction begin/commit/rollback mismatch for {tx_op}: "
                f"begin={began}, commit={tx_commits[tx_op]}, rollback={tx_rollbacks[tx_op]}",
                unavailable_operations=(tx_op,),
            )

    return {
        "complete": True,
        "pid": pid,
        "process_instance_id": proc_id,
        "entry_count": len(entries),
        "operation_counts": dict(op_counts),
        "tx_begins": dict(tx_begins),
        "tx_commits": dict(tx_commits),
        "tx_rollbacks": dict(tx_rollbacks),
        "runtime_tx_by_caller": dict(runtime_tx_by_caller),
        "http_dispatch_count": len(http_dispatches),
        "http_dispatches": http_dispatches,
        "exclusions": dict(exclusions),
    }


def _reconcile_delivery_journal_and_observer(
    *,
    fixture_id: str,
    child_entries: Sequence[Mapping[str, Any]] | None,
    parent_entries: Sequence[Mapping[str, Any]],
    expected_child_pid: int | None,
    delivery_kind: str,
    expected_child_exact: Mapping[str, int],
    zero_reachable_keys: Sequence[str],
    child_snapshot: oc.RCAObserverSnapshot | None,
    parent_snapshot: oc.RCAObserverSnapshot | None,
    expect_observer_enabled: bool,
    expect_ipc_lost: bool = False,
) -> dict[str, Any]:
    """Independently verify SOURCE_CALL_JOURNAL_V1 first, then reconcile exact observer counts."""
    req_ops = tuple(expected_child_exact) + F513_PROVIDER_OPS
    if child_entries is None:
        raise SourceJournalVerificationError(
            "Child independent source journal unavailable",
            status="INCOMPLETE",
            reason="SOURCE_JOURNAL_INCOMPLETE",
            unavailable_operations=req_ops,
        )

    child_summary = _validate_single_source_journal(
        child_entries,
        expected_fixture_id=fixture_id,
        expected_pid=expected_child_pid,
        expected_delivery_kind=delivery_kind,
        required_operations_if_incomplete=req_ops,
    )
    parent_summary = _validate_single_source_journal(
        parent_entries,
        expected_fixture_id=fixture_id,
        expected_pid=os.getpid(),
        expected_delivery_kind=delivery_kind,
        required_operations_if_incomplete=("runtime.offset_commit_attempt",),
    )

    child_counts = child_summary["operation_counts"]
    parent_counts = parent_summary["operation_counts"]

    # 1. Verify exact positive child work from independent source journal.
    for op_name, exp in expected_child_exact.items():
        actual = child_counts.get(op_name, 0)
        if actual != exp:
            raise SourceJournalVerificationError(
                f"{fixture_id} ({delivery_kind}) source journal mismatch for {op_name}: "
                f"expected {exp}, got {actual}",
                unavailable_operations=(op_name,),
            )

    # 2. Verify zero-reachable operations had zero source entries.
    for zop in zero_reachable_keys:
        if child_counts.get(zop, 0) != 0:
            raise SourceJournalVerificationError(
                f"{fixture_id} ({delivery_kind}) zero-reachable op {zop} entered "
                f"{child_counts[zop]} times in source journal"
            )

    # 3. Corroborate provider attempt counts against real HTTP transport DISPATCHES.
    metric_attempts = child_counts.get("provider.metric_attempt", 0)
    evidence_attempts = child_counts.get("provider.evidence_attempt", 0)
    if metric_attempts + evidence_attempts != child_summary["http_dispatch_count"]:
        raise SourceJournalVerificationError(
            f"{fixture_id} ({delivery_kind}) provider attempt sum "
            f"({metric_attempts}+{evidence_attempts}) != HTTP dispatches "
            f"({child_summary['http_dispatch_count']})",
            unavailable_operations=(
                "provider.metric_attempt",
                "provider.evidence_attempt",
            ),
        )
    if delivery_kind == "original":
        if child_counts.get("provider.metrics_read", 0) != 1:
            raise SourceJournalVerificationError("Original must read metrics once")
        if child_counts.get("provider.evidence_read", 0) != 1:
            raise SourceJournalVerificationError("Original must read logs once")
        if metric_attempts < 1 or evidence_attempts < 1:
            raise SourceJournalVerificationError(
                "Original must execute live provider attempts"
            )
    elif delivery_kind == "replay":
        for pop in F513_PROVIDER_OPS:
            if child_counts.get(pop, 0) != 0:
                raise SourceJournalVerificationError(
                    f"Replay performed forbidden provider work {pop}={child_counts[pop]}"
                )
        if child_summary["http_dispatch_count"] != 0:
            raise SourceJournalVerificationError(
                f"Replay performed {child_summary['http_dispatch_count']} HTTP dispatches"
            )

    # 4. Verify parent native broker commit == 1 and close exclusion == 1.
    if parent_counts.get("runtime.offset_commit_attempt", 0) != 1:
        raise SourceJournalVerificationError(
            f"Expected 1 broker commit in parent journal, got {parent_counts.get('runtime.offset_commit_attempt', 0)}"
        )

    # Derive exact expected canonical 45-op source counts for this delivery window.
    canonical_child_source = {
        op: child_counts.get(op, 0)
        for op in (
            set(expected_child_exact)
            | set(F513_PROVIDER_OPS)
            | set(zero_reachable_keys)
        )
    }

    # 5. Reconcile observer snapshot(s) strictly against independent source journal!
    if not expect_observer_enabled:
        assert child_snapshot is None and parent_snapshot is None
    elif expect_ipc_lost:
        assert child_snapshot is None
        assert parent_snapshot is not None
        assert parent_snapshot.cardinality_status == "INCOMPLETE"
        assert "IPC_UNAVAILABLE" in parent_snapshot.loss_reason
        assert (
            parent_snapshot.admitted_counts["runtime.offset_commit_attempt"]
            == parent_counts["runtime.offset_commit_attempt"]
        )
    else:
        assert child_snapshot is not None and parent_snapshot is not None
        assert child_snapshot.cardinality_status == "COMPLETE"
        assert parent_snapshot.cardinality_status == "COMPLETE"
        # Exact equality for EVERY operation including journal-derived provider attempts!
        for op_name, src_count in canonical_child_source.items():
            obs_count = child_snapshot.admitted_counts[op_name]
            if obs_count != src_count:
                raise SourceJournalVerificationError(
                    f"{fixture_id} ({delivery_kind}) observer/source count mismatch for "
                    f"{op_name}: observer={obs_count}, source_journal={src_count}",
                    status="MISMATCH",
                    reason="OBSERVER_SOURCE_COUNT_MISMATCH",
                    unavailable_operations=(op_name,),
                )
        # Verify zero extra unexpected child operations outside the canonical set.
        for op_name, obs_count in child_snapshot.admitted_counts.items():
            if obs_count > 0 and op_name not in canonical_child_source:
                raise SourceJournalVerificationError(
                    f"Unexpected observer child op {op_name}={obs_count}"
                )
        # Verify every retained record route satisfies A1-R1 record_route_expectations.
        for snap in (child_snapshot, parent_snapshot):
            for rec in snap.operations:
                allowed = F513_48_RECORD_ROUTES.get(rec.operation)
                assert (
                    allowed is not None and rec.route in allowed
                ), f"Route {rec.route} disallowed for {rec.operation}"

    return {
        "child": child_summary,
        "parent": parent_summary,
        "canonical_child_source_counts": _nonzero(canonical_child_source),
        "provider_attempts": {
            "provider.metrics_read": child_counts.get("provider.metrics_read", 0),
            "provider.evidence_read": child_counts.get("provider.evidence_read", 0),
            "provider.metric_attempt": metric_attempts,
            "provider.evidence_attempt": evidence_attempts,
        },
        "auxiliary_native": {
            "admit_delivery_request": child_counts.get("aux.admit_delivery_request", 0),
            "readiness_transactions_excluded": child_summary["exclusions"].get(
                "aux.readiness_transaction", 0
            ),
            "runtime_close_excluded": parent_summary["exclusions"].get(
                "runtime.close", 0
            ),
            "runtime_tx_by_caller": child_summary["runtime_tx_by_caller"],
        },
    }


def _strip_permitted_clock_fields(
    value: Any, *, extracted: dict[str, Any], prefix: str = ""
) -> Any:
    """Separate explicit DB-server commit-time fields without stripping any semantic field."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            path = f"{prefix}.{k}" if prefix else k
            if k in _PERMITTED_CLOCK_FIELDS:
                extracted[path] = v
            else:
                out[k] = _strip_permitted_clock_fields(
                    v, extracted=extracted, prefix=path
                )
        return out
    if isinstance(value, list):
        return [
            _strip_permitted_clock_fields(
                item, extracted=extracted, prefix=f"{prefix}[{idx}]"
            )
            for idx, item in enumerate(value)
        ]
    return value


async def _capture_arm_semantic_bundle(
    env: _I1LiveEnvironment,
    *,
    arm_label: str,
    analysis_id: UUID,
    source: Any,
    offset: int,
    consumer_group_orig: str,
    consumer_group_replay: str | None = None,
) -> dict[str, Any]:
    """Capture complete canonical persisted, read, Phase 6, and PG semantic digests for one arm."""
    read_auth = _make_read_auth(tenant_id=env.tenant_id)
    read_verifier = _make_read_verifier(read_auth)
    scope = CallerScopeBinding(
        trusted_tenant_id=source.tenant_id,
        trusted_environment=source.environment,
        expected_incident_id=source.incident_id,
        expected_incident_revision=source.incident_revision,
        expected_incident_revision_fingerprint=source.incident_revision_fingerprint,
        expected_handoff_fingerprint=source.handoff_fingerprint,
    )

    # 1. Load complete persisted RCAAnalysis and context from PostgreSQL.
    async with env.runtime_sf() as session, session.begin():
        repo = SqlAlchemyRCARepository(session, env.tenant_id)
        await repo.verify_runtime_role_and_isolation()
        await repo.bind_tenant_context()
        reg = await repo.load_analysis(analysis_id=analysis_id, caller_scope=scope)
        assert reg is not None
        res_rec = await repo.load_analysis_result(
            analysis_id=analysis_id, expected_analysis=reg, caller_scope=scope
        )
        assert res_rec is not None
        persisted_analysis = res_rec.analysis

    canonical_analysis_bytes = serialize_rca_contract(persisted_analysis)
    canonical_context_bytes = serialize_rca_contract(persisted_analysis.context)

    # 2. Read all views + Phase 6 exports via least-privilege SELECT-only role.
    svc = RCAReadService(env.read_sf)
    cur_view = await svc.read_current_incident_rca(
        query=CurrentIncidentRCAQuery(incident_id=source.incident_id),
        auth_context=read_auth,
        authorization_verifier=read_verifier,
    )
    rev_view = await svc.read_incident_revision_rca(
        query=ExactRevisionRCAQuery(
            incident_id=source.incident_id,
            incident_revision=source.incident_revision,
        ),
        auth_context=read_auth,
        authorization_verifier=read_verifier,
    )
    hist_view = await svc.read_analysis(
        query=HistoricalAnalysisQuery(
            analysis_id=analysis_id, expected_incident_id=source.incident_id
        ),
        auth_context=read_auth,
        authorization_verifier=read_verifier,
    )
    history_view = await svc.list_incident_rca_history(
        query=IncidentRCAHistoryQuery(incident_id=source.incident_id),
        auth_context=read_auth,
        authorization_verifier=read_verifier,
    )
    ev_page_view = await svc.read_analysis_evidence_page(
        query=AnalysisEvidencePageQuery(analysis_id=analysis_id),
        auth_context=read_auth,
        authorization_verifier=read_verifier,
    )
    p6_cur = await svc.export_current_phase6_handoff(
        query=Phase6HandoffExportQuery(incident_id=source.incident_id),
        auth_context=read_auth,
        authorization_verifier=read_verifier,
    )
    p6_an = await svc.export_phase6_handoff_for_analysis(
        query=Phase6HandoffExportQuery(analysis_id=analysis_id),
        auth_context=read_auth,
        authorization_verifier=read_verifier,
    )

    p6_cur_bytes = serialize_phase6_handoff(p6_cur)
    p6_an_bytes = serialize_phase6_handoff(p6_an)
    assert p6_cur_bytes == p6_an_bytes

    raw_read_views = {
        "current": json.loads(serialize_read_contract(cur_view).decode("utf-8")),
        "revision": json.loads(serialize_read_contract(rev_view).decode("utf-8")),
        "historical": json.loads(serialize_read_contract(hist_view).decode("utf-8")),
        "history": json.loads(serialize_read_contract(history_view).decode("utf-8")),
        "evidence_page": json.loads(
            serialize_read_contract(ev_page_view).decode("utf-8")
        ),
    }
    extracted_clocks: dict[str, Any] = {}
    semantic_read_views = _strip_permitted_clock_fields(
        raw_read_views, extracted=extracted_clocks
    )
    semantic_read_bytes = json.dumps(
        semantic_read_views, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

    # 3. Canonical semantic PostgreSQL row projection across all 8 RCA tables
    #    (separating only DB-server clock columns, ephemeral attempt/claim metadata,
    #    and monotonic elapsed_assembly_ns inside rca_runtime_checkpoints while
    #    verifying all decoded checkpoint semantic payloads verbatim).
    pg_excluded_cols = {
        "created_at",
        "updated_at",
        "registered_at",
        "committed_at",
        "superseded_at",
        "context_bound_at",
        "analysis_linked_at",
        "completed_at",
        "claimed_at",
        "claim_expires_at",
        "claim_token",
        "claimed_by",
        "worker_id",
        "started_at",
        "finished_at",
        "duration_seconds",
        "recorded_at",
        "attempt_id",
        "attempt_payload",
    }
    pg_semantic_tables: dict[str, Any] = {}
    pg_physical_fields: dict[str, list[dict[str, Any]]] = {}
    conn = await asyncpg.connect(env.admin_db_dsn)
    try:
        for table in RCA_TABLES:
            rows = await conn.fetch(f'SELECT * FROM public."{table}"')
            sem_rows = []
            phys_rows = []
            for r in rows:
                d = dict(r)
                sem_d: dict[str, Any] = {}
                phys_d: dict[str, Any] = {}
                for k, v in sorted(d.items()):
                    if k in pg_excluded_cols:
                        phys_d[k] = str(v)
                    elif table == "rca_runtime_checkpoints" and k in (
                        "assembly_fingerprint",
                        "checkpoint_bytes",
                    ):
                        phys_d[k] = (
                            _sha256_bytes(bytes(v))
                            if isinstance(v, (bytes, bytearray, memoryview))
                            else str(v)
                        )
                        if k == "checkpoint_bytes":
                            cp_payload = RuntimeCheckpointPayload.model_validate_json(
                                bytes(v)
                            )
                            asm_raw = base64.b64decode(
                                cp_payload.serialized_context_assembly_base64,
                                validate=True,
                            )
                            asm_obj = deserialize_context_assembly_result(asm_raw)
                            phys_d["checkpoint_elapsed_assembly_ns"] = (
                                asm_obj.elapsed_assembly_ns
                            )
                            sem_d["checkpoint_semantic"] = {
                                "original_wire_sha256": cp_payload.original_wire_sha256,
                                "policy_fingerprint": cp_payload.policy_fingerprint,
                                "admitted_context_fingerprint": (
                                    cp_payload.admitted_context_fingerprint
                                ),
                                "source_bundle_sha256": cp_payload.source_bundle_sha256,
                                "assembly_context_sha256": _sha256_bytes(
                                    serialize_rca_contract(asm_obj.context)
                                ),
                            }
                    else:
                        sem_d[k] = (
                            _sha256_bytes(bytes(v))
                            if isinstance(v, (bytes, bytearray, memoryview))
                            else str(v)
                        )
                sem_rows.append(sem_d)
                phys_rows.append(phys_d)
            sem_rows.sort(key=lambda item: json.dumps(item, sort_keys=True))
            pg_semantic_tables[table] = {
                "row_count": len(sem_rows),
                "sha256": _sha256_bytes(
                    json.dumps(sem_rows, sort_keys=True, separators=(",", ":")).encode(
                        "utf-8"
                    )
                ),
            }
            pg_physical_fields[table] = phys_rows
    finally:
        await conn.close()

    pg_semantic_bytes = json.dumps(
        pg_semantic_tables, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

    # Retain raw canonical analysis & Phase 6 artifacts for auditability.
    analysis_blob = _write_v1_blob(
        "semantic_outputs", f"{arm_label}_analysis.json", canonical_analysis_bytes
    )
    phase6_blob = _write_v1_blob(
        "semantic_outputs", f"{arm_label}_phase6.json", p6_an_bytes
    )

    return {
        "arm": arm_label,
        "semantic": {
            "tenant_id": str(source.tenant_id),
            "environment": source.environment,
            "incident_id": str(source.incident_id),
            "incident_revision": source.incident_revision,
            "incident_revision_fingerprint": source.incident_revision_fingerprint,
            "handoff_fingerprint": source.handoff_fingerprint,
            "analysis_id": str(persisted_analysis.analysis_id),
            "generation": persisted_analysis.generation,
            "status": persisted_analysis.status.value,
            "context_fingerprint": persisted_analysis.context.context_fingerprint,
            "result_fingerprint": persisted_analysis.result_fingerprint,
            "canonical_analysis_sha256": _sha256_bytes(canonical_analysis_bytes),
            "canonical_context_sha256": _sha256_bytes(canonical_context_bytes),
            "phase6_handoff_id": str(p6_an.handoff_id),
            "phase6_handoff_fingerprint": p6_an.handoff_fingerprint,
            "canonical_phase6_sha256": _sha256_bytes(p6_an_bytes),
            "semantic_read_views_sha256": _sha256_bytes(semantic_read_bytes),
            "pg_semantic_rows_sha256": _sha256_bytes(pg_semantic_bytes),
            "pg_semantic_tables": pg_semantic_tables,
        },
        "permitted_physical_differences": {
            "db_name": env.db_name,
            "kafka_offset": offset,
            "consumer_group_orig": consumer_group_orig,
            "consumer_group_replay": consumer_group_replay,
            "read_view_server_clock_fields": extracted_clocks,
            "pg_ephemeral_row_count": {
                t: len(v) for t, v in pg_physical_fields.items()
            },
        },
        "retained_blobs": {
            "analysis": analysis_blob,
            "phase6": phase6_blob,
        },
    }


def _assert_equivalent_arm_semantic_parity(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
) -> None:
    """Require complete canonical semantic-output equality across equivalent arms."""
    b_sem = baseline["semantic"]
    c_sem = candidate["semantic"]
    if set(b_sem.keys()) != set(c_sem.keys()):
        raise SemanticParityVerificationError("Semantic field key sets differ")
    diffs: dict[str, tuple[Any, Any]] = {}
    for key in sorted(b_sem.keys()):
        if b_sem[key] != c_sem[key]:
            diffs[key] = (b_sem[key], c_sem[key])
    if diffs:
        raise SemanticParityVerificationError(
            f"Semantic output divergence between {baseline.get('arm')} and "
            f"{candidate.get('arm')}: {sorted(diffs.keys())}"
        )


@asynccontextmanager
async def _cloned_equivalent_env(
    v1_env: _I1LiveEnvironment,
    *,
    template_db: str,
    arm_suffix: str,
) -> AsyncGenerator[_I1LiveEnvironment, None]:
    """Clone an equivalent initial durable PostgreSQL DB from template_db and drop it on exit."""
    arm_db = f"v1_rca_{v1_env.token}_{arm_suffix}"
    v1_env.records.setdefault("extra_pg_dbs", []).append(arm_db)
    maint = await asyncpg.connect(v1_env.admin_dsn)
    try:
        await maint.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname = $1 AND pid <> pg_backend_pid()",
            template_db,
        )
        await maint.execute(f'CREATE DATABASE "{arm_db}" TEMPLATE "{template_db}"')
    finally:
        await maint.close()

    def _swap_db(url: str, new_db: str) -> str:
        prefix, _old = url.rsplit("/", 1)
        return f"{prefix}/{new_db}"

    arm_admin_db_dsn = _replace_db_in_dsn(v1_env.admin_dsn, db_name=arm_db)
    arm_p4_url = _swap_db(v1_env.phase4_async_url, arm_db)
    arm_rt_url = _swap_db(v1_env.runtime_async_url, arm_db)
    arm_ro_url = _swap_db(v1_env.read_async_url, arm_db)

    p4_eng = create_async_engine(arm_p4_url, poolclass=NullPool)
    rt_eng = create_async_engine(arm_rt_url, poolclass=NullPool)
    ro_eng = create_async_engine(arm_ro_url, poolclass=NullPool)
    try:
        yield _I1LiveEnvironment(
            token=v1_env.token,
            admin_dsn=v1_env.admin_dsn,
            db_name=arm_db,
            admin_db_dsn=arm_admin_db_dsn,
            phase4_async_url=arm_p4_url,
            runtime_async_url=arm_rt_url,
            read_async_url=arm_ro_url,
            kafka_bootstrap=v1_env.kafka_bootstrap,
            kafka_cluster_id=v1_env.kafka_cluster_id,
            kafka_container=v1_env.kafka_container,
            tenant_id=v1_env.tenant_id,
            foreign_tenant_id=v1_env.foreign_tenant_id,
            run_id=v1_env.run_id,
            topology_id=v1_env.topology_id,
            topology_version=v1_env.topology_version,
            topology_snapshot=v1_env.topology_snapshot,
            topology_ref=v1_env.topology_ref,
            started_at=v1_env.started_at,
            last_seen_at=v1_env.last_seen_at,
            telemetry_info=v1_env.telemetry_info,
            lock_dir=v1_env.lock_dir,
            phase4_engine=p4_eng,
            phase4_sf=async_sessionmaker(p4_eng, expire_on_commit=False),
            runtime_engine=rt_eng,
            runtime_sf=async_sessionmaker(rt_eng, expire_on_commit=False),
            read_engine=ro_eng,
            read_sf=async_sessionmaker(ro_eng, expire_on_commit=False),
            owned=v1_env.owned,
            before_inventory=v1_env.before_inventory,
            source_bundle_sha256=v1_env.source_bundle_sha256,
            records=v1_env.records,
        )
    finally:
        for eng in (p4_eng, rt_eng, ro_eng):
            await eng.dispose()
        drop_conn = await asyncpg.connect(v1_env.admin_dsn)
        try:
            await drop_conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = $1 AND pid <> pg_backend_pid()",
                arm_db,
            )
            await drop_conn.execute(f'DROP DATABASE IF EXISTS "{arm_db}"')
            gone = not await drop_conn.fetchval(
                "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)", arm_db
            )
            assert gone is True, f"Cloned arm DB not removed: {arm_db}"
            if arm_db in v1_env.records.get("extra_pg_dbs", []):
                v1_env.records["extra_pg_dbs"].remove(arm_db)
        finally:
            await drop_conn.close()


async def _run_controlled_delivery_with_independent_journal(
    *,
    env: _I1LiveEnvironment,
    monkeypatch: pytest.MonkeyPatch,
    fixture_id: str,
    arm: str,
    delivery_kind: str,
    consumer_group: str,
    offset: int,
    pin: Any,
    descriptor: Any,
    read_auth: Any,
    read_verifier: Any,
    observer: RCAObserver | None,
    use_unreachable_providers: bool,
    drop_observation_ipc: bool = False,
) -> dict[str, Any]:
    """Execute one ControlledRCARuntime.run() with independent parent+child SOURCE_CALL_JOURNAL_V1."""
    plan, authority, bundle = _build_invocation_and_authority(
        env,
        consumer_group=consumer_group,
        start_offset=offset,
        end_offset_exclusive=offset + 1,
        deliveries=[pin],
    )
    binding = f"inv={plan.invocation_id}:offset={offset}:{delivery_kind}"
    child_journal_path = (
        env.lock_dir
        / f"child_journal_{fixture_id}_{arm}_{delivery_kind}_{uuid4().hex[:8]}.jsonl"
    )
    helper_module_path = env.lock_dir / "_v1r1_child_journal.py"
    if not helper_module_path.exists():
        helper_module_path.write_text(
            _CHILD_SOURCE_JOURNAL_HELPER_CODE, encoding="utf-8"
        )

    parent_journal = _SourceJournalWriter(
        fixture_id=fixture_id,
        arm=arm,
        delivery_kind=delivery_kind,
        binding=binding,
    )
    launched_pids: list[int] = []
    ipc_dropped_frames = 0

    orig_create_subproc = asyncio.create_subprocess_exec
    orig_kafka_commit = rt_mod.KafkaBroker.commit
    orig_rt_close = ControlledRCARuntime.close
    orig_decode = rt_mod._decode

    async def _wrapped_create_subproc(*args: Any, **kwargs: Any) -> Any:
        mod_args = list(args)
        if "-c" in mod_args:
            c_idx = mod_args.index("-c")
            orig_script = str(mod_args[c_idx + 1])
            marker = ";from app.rca.runtime import _worker_main;_worker_main()"
            assert orig_script.endswith(marker)
            inject = (
                f";sys.path.insert(0,{str(env.lock_dir)!r})"
                f";import _v1r1_child_journal as _cj"
                f";_cj.install({str(child_journal_path)!r},{fixture_id!r},{arm!r},{delivery_kind!r},{binding!r})"
            )
            mod_args[c_idx + 1] = orig_script[: -len(marker)] + inject + marker
        proc = await orig_create_subproc(*mod_args, **kwargs)
        launched_pids.append(int(proc.pid))
        parent_journal.emit(
            operation="aux.worker_launch",
            phase="LAUNCH",
            boundary_kind="process_launch",
            source_ref="app/rca/runtime.py:IsolatedDeliveryWorker.start:420",
            extra={"launched_pid": int(proc.pid)},
        )
        return proc

    async def _wrapped_kafka_commit(
        self: Any, next_offset: int, *args: Any, **kwargs: Any
    ) -> Any:
        tok = parent_journal.emit(
            operation="runtime.offset_commit_attempt",
            phase="ENTRY",
            boundary_kind="broker_commit",
            source_ref="app/rca/runtime.py:KafkaBroker.commit:315",
            extra={"next_offset": next_offset},
        )
        try:
            res = await orig_kafka_commit(self, next_offset, *args, **kwargs)
        except BaseException as exc:
            parent_journal.emit(
                operation="runtime.offset_commit_attempt",
                phase="RAISE",
                boundary_kind="broker_commit",
                source_ref="app/rca/runtime.py:KafkaBroker.commit:315",
                token=tok,
                extra={"exc_type": type(exc).__name__},
            )
            raise
        parent_journal.emit(
            operation="runtime.offset_commit_attempt",
            phase="COMMIT",
            boundary_kind="broker_commit",
            source_ref="app/rca/runtime.py:KafkaBroker.commit:315",
            token=tok,
            extra={"next_offset": next_offset},
        )
        return res

    async def _wrapped_rt_close(self: Any, *args: Any, **kwargs: Any) -> Any:
        tok = parent_journal.emit(
            operation="runtime.close",
            phase="ENTRY",
            boundary_kind="runtime_close",
            source_ref="app/rca/runtime.py:ControlledRCARuntime.close:609",
            delivery_kind="cleanup",
        )
        try:
            res = await orig_rt_close(self, *args, **kwargs)
        except BaseException as exc:
            parent_journal.emit(
                operation="runtime.close",
                phase="RAISE",
                boundary_kind="runtime_close",
                source_ref="app/rca/runtime.py:ControlledRCARuntime.close:609",
                token=tok,
                delivery_kind="cleanup",
                extra={"exc_type": type(exc).__name__},
            )
            raise
        parent_journal.emit(
            operation="runtime.close",
            phase="EXIT",
            boundary_kind="runtime_close",
            source_ref="app/rca/runtime.py:ControlledRCARuntime.close:609",
            token=tok,
            delivery_kind="cleanup",
        )
        return res

    def _decode_dropping_obs_ipc(raw: bytes) -> dict[str, Any]:
        nonlocal ipc_dropped_frames
        msg = orig_decode(raw)
        if msg.get("event") == "RESULT" and "observation_snapshot_b64" in msg:
            stripped = dict(msg)
            stripped.pop("observation_snapshot_b64", None)
            stripped["observation_snapshot_unavailable"] = "IPC_UNAVAILABLE"
            ipc_dropped_frames += 1
            return stripped
        return msg

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", _wrapped_create_subproc)
        mp.setattr(rt_mod.KafkaBroker, "commit", _wrapped_kafka_commit)
        mp.setattr(rt_mod, "_KAFKA_BROKER_COMMIT_FN", _wrapped_kafka_commit)
        mp.setattr(ControlledRCARuntime, "close", _wrapped_rt_close)
        if drop_observation_ipc:
            mp.setattr(rt_mod, "_decode", _decode_dropping_obs_ipc)

        rt = ControlledRCARuntime(
            repository=REPO_ROOT,
            bootstrap_servers=env.kafka_bootstrap,
            worker_config=_build_worker_config(
                env,
                read_auth=read_auth,
                use_unreachable_providers=use_unreachable_providers,
            ),
            lock_directory=env.lock_dir,
            observer=observer,
        )
        execution = await rt.run(
            plan,
            authority=authority,
            authorization_verifier=lambda a: a == authority,
            bundle=bundle,
            descriptors={offset: descriptor},
            read_authorization_verifier=read_verifier,
            observer=observer,
        )

    parent_entries = parent_journal.close()
    child_entries = _load_jsonl(child_journal_path)
    child_blob = _write_v1_blob(
        "source_journals",
        f"{fixture_id}_{arm}_{delivery_kind}_child.jsonl",
        child_journal_path.read_bytes(),
    )
    parent_blob = _write_v1_blob(
        "source_journals",
        f"{fixture_id}_{arm}_{delivery_kind}_parent.jsonl",
        (
            "\n".join(
                json.dumps(r, sort_keys=True, separators=(",", ":"))
                for r in parent_entries
            )
            + "\n"
        ).encode("utf-8"),
    )
    try:
        child_journal_path.unlink()
    except OSError:
        pass

    assert len(launched_pids) == 1
    return {
        "execution": execution,
        "launched_pid": launched_pids[0],
        "child_entries": child_entries,
        "parent_entries": parent_entries,
        "child_blob": child_blob,
        "parent_blob": parent_blob,
        "ipc_dropped_frames": ipc_dropped_frames,
    }


@pytest_asyncio.fixture(scope="module")
async def v1_env() -> AsyncGenerator[_I1LiveEnvironment, None]:
    """Isolated V1 real-infrastructure fixture across Kafka, PostgreSQL, Neo4j, VM, and OpenSearch."""
    admin_dsn = _resolve_admin_dsn()
    token = secrets.token_hex(4)
    db_name = f"v1_rca_{token}"
    p4_role = f"v1_p4_{token}"
    rt_role = f"v1_rca_rt_{token}"
    ro_role = f"v1_rca_ro_{token}"
    p4_pw = f"v1_p4_{secrets.token_hex(12)}"
    rt_pw = f"v1_rt_{secrets.token_hex(12)}"
    ro_pw = f"v1_ro_{secrets.token_hex(12)}"

    tenant_id = uuid4()
    foreign_tenant_id = uuid4()
    run_id = uuid4()
    topology_id = uuid4()
    topology_version = f"v1-topo-{token}/1.0"
    started_at = datetime(2026, 8, 10, 12, 10, 0, tzinfo=timezone.utc)
    last_seen_at = started_at + timedelta(seconds=45)
    window_start = started_at - timedelta(seconds=300)
    window_end = last_seen_at + timedelta(seconds=60)
    lock_dir = Path(tempfile.mkdtemp(prefix=f"aegisops_v1_locks_{token}_"))

    # 1. Pre-run shared infrastructure inventory (authenticated readiness).
    before_inventory = await _snapshot_infrastructure_inventory(
        admin_dsn=admin_dsn,
        run_id=run_id,
        window_start=window_start,
        window_end=window_end,
    )
    _write_v1_evidence("01_before_inventory", before_inventory)

    # 2. Isolated disposable Kafka 3.7.0 KRaft broker.
    (
        kafka_bootstrap,
        kafka_cluster_id,
        kafka_container,
    ) = await _start_isolated_kafka_broker(f"v1-{token}")

    owned = _OwnedInventory(
        token=token,
        pg_database=db_name,
        pg_roles={p4_role, rt_role, ro_role},
        kafka_container=kafka_container,
        kafka_groups=set(),
        neo4j_topology_id=str(topology_id),
        vm_run_id=str(run_id),
        os_run_id=str(run_id),
        os_doc_ids=[],
        lock_dir=lock_dir,
    )

    maint_conn = await asyncpg.connect(admin_dsn)
    phase4_engine: AsyncEngine | None = None
    runtime_engine: AsyncEngine | None = None
    read_engine: AsyncEngine | None = None
    neo4j_seeded = False
    telemetry_seeded = False
    records: dict[str, Any] = {"extra_pg_dbs": []}

    try:
        # 3. Disposable PostgreSQL 16 DB migrated to Alembic head + 3 least-privilege roles.
        await maint_conn.execute(f'CREATE DATABASE "{db_name}"')
        for role_name, role_pw in (
            (p4_role, p4_pw),
            (rt_role, rt_pw),
            (ro_role, ro_pw),
        ):
            await maint_conn.execute(
                f"CREATE ROLE \"{role_name}\" LOGIN PASSWORD '{role_pw}' "
                "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
            )

        admin_db_dsn = _replace_db_in_dsn(admin_dsn, db_name=db_name)
        admin_async_url = _replace_db_in_dsn(
            admin_dsn, db_name=db_name, asyncpg_scheme=True
        )
        phase4_async_url = _replace_db_in_dsn(
            admin_dsn,
            db_name=db_name,
            user=p4_role,
            password=p4_pw,
            asyncpg_scheme=True,
        )
        runtime_async_url = _replace_db_in_dsn(
            admin_dsn,
            db_name=db_name,
            user=rt_role,
            password=rt_pw,
            asyncpg_scheme=True,
        )
        read_async_url = _replace_db_in_dsn(
            admin_dsn,
            db_name=db_name,
            user=ro_role,
            password=ro_pw,
            asyncpg_scheme=True,
        )

        upgrade = await asyncio.to_thread(
            _run_alembic, admin_async_url, "upgrade", "head"
        )
        assert upgrade.returncode == 0, upgrade.stderr

        db_conn = await asyncpg.connect(admin_db_dsn)
        try:
            head = await db_conn.fetchval("SELECT version_num FROM alembic_version")
            assert head == EXPECTED_ALEMBIC_HEAD
            await grant_phase4_sentinel_privileges(
                db_conn, db_name=db_name, role_name=p4_role
            )
            await grant_rca_runtime_privileges(
                db_conn, db_name=db_name, role_name=rt_role
            )
            await db_conn.execute(
                f'GRANT SELECT, INSERT ON TABLE rca_runtime_checkpoints TO "{rt_role}"'
            )
            await db_conn.execute(
                f'GRANT SELECT ON TABLE alembic_version TO "{rt_role}"'
            )
            await grant_rca_readonly_privileges(
                db_conn, db_name=db_name, role_name=ro_role
            )
            for tid, slug in (
                (tenant_id, f"v1-tenant-{token}"),
                (foreign_tenant_id, f"v1-foreign-{token}"),
            ):
                await db_conn.execute(
                    "INSERT INTO tenants(id, name, slug, plan_id) VALUES($1, $2, $3, $4)",
                    tid,
                    f"V1 Disposable {slug}",
                    slug,
                    PLAN_ID,
                )
        finally:
            await db_conn.close()

        # 4. Disposable Neo4j topology namespace.
        neo4j_seeded = True
        topo_snap = await _seed_disposable_neo4j_topology(
            topology_id=topology_id, topology_version=topology_version
        )
        from app.correlation.models import TopologySnapshotReference

        topo_ref = TopologySnapshotReference(
            topology_id=topology_id,
            topology_version=topology_version,
            snapshot_fingerprint=topo_snap.snapshot_fingerprint,
            captured_at=started_at - timedelta(seconds=120),
            provider="neo4j",
        )

        # 5. Live VictoriaMetrics & OpenSearch telemetry seeded under run_id.
        telemetry_seeded = True
        telemetry_info = await _seed_live_telemetry(
            run_id=run_id,
            tenant_id=tenant_id,
            foreign_tenant_id=foreign_tenant_id,
            started_at=started_at,
            last_seen_at=last_seen_at,
        )
        owned.os_doc_ids.extend(telemetry_info["os_doc_ids"])

        phase4_engine = create_async_engine(phase4_async_url, poolclass=NullPool)
        runtime_engine = create_async_engine(runtime_async_url, poolclass=NullPool)
        read_engine = create_async_engine(read_async_url, poolclass=NullPool)

        bundle = measure_source_bundle(REPO_ROOT)
        source_bundle_sha = _sha256_bytes(serialize_runtime_contract(bundle))

        _write_v1_evidence(
            "02_provisioned_owned_inventory",
            {
                "token": token,
                "postgresql": {
                    "database": db_name,
                    "phase4_role": p4_role,
                    "runtime_role": rt_role,
                    "read_role": ro_role,
                    "alembic_head": EXPECTED_ALEMBIC_HEAD,
                },
                "isolated_kafka": {
                    "container_name": kafka_container,
                    "bootstrap": kafka_bootstrap,
                    "cluster_id": kafka_cluster_id,
                    "topic": INCIDENT_PUBLICATION_TOPIC,
                },
                "neo4j": {
                    "disposable_topology_id": str(topology_id),
                    "disposable_topology_version": topology_version,
                    "snapshot_fingerprint": topo_snap.snapshot_fingerprint,
                },
                "telemetry": {
                    "run_id": str(run_id),
                    "vm_series_count": telemetry_info["vm_series_count"],
                    "vm_digest": telemetry_info["vm_digest"],
                    "os_doc_count": telemetry_info["os_doc_count"],
                    "os_digest": telemetry_info["os_digest"],
                },
                "source_bundle_sha256": source_bundle_sha,
            },
        )

        yield _I1LiveEnvironment(
            token=token,
            admin_dsn=admin_dsn,
            db_name=db_name,
            admin_db_dsn=admin_db_dsn,
            phase4_async_url=phase4_async_url,
            runtime_async_url=runtime_async_url,
            read_async_url=read_async_url,
            kafka_bootstrap=kafka_bootstrap,
            kafka_cluster_id=kafka_cluster_id,
            kafka_container=kafka_container,
            tenant_id=tenant_id,
            foreign_tenant_id=foreign_tenant_id,
            run_id=run_id,
            topology_id=topology_id,
            topology_version=topology_version,
            topology_snapshot=topo_snap,
            topology_ref=topo_ref,
            started_at=started_at,
            last_seen_at=last_seen_at,
            telemetry_info=telemetry_info,
            lock_dir=lock_dir,
            phase4_engine=phase4_engine,
            phase4_sf=async_sessionmaker(phase4_engine, expire_on_commit=False),
            runtime_engine=runtime_engine,
            runtime_sf=async_sessionmaker(runtime_engine, expire_on_commit=False),
            read_engine=read_engine,
            read_sf=async_sessionmaker(read_engine, expire_on_commit=False),
            owned=owned,
            before_inventory=before_inventory,
            source_bundle_sha256=source_bundle_sha,
            records=records,
        )
    finally:
        cleanup_report: dict[str, Any] = {}
        for eng in (phase4_engine, runtime_engine, read_engine):
            if eng is not None:
                await eng.dispose()

        if owned.kafka_groups:
            for gid in sorted(owned.kafka_groups):
                owned.assert_owned("kafka_group", gid)
            cleanup_report["kafka_groups"] = await _delete_consumer_groups(
                kafka_bootstrap, sorted(owned.kafka_groups)
            )
        if kafka_container is not None:
            owned.assert_owned("kafka_container", kafka_container)
            rm = subprocess.run(
                ["docker", "rm", "-f", kafka_container],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            chk = subprocess.run(
                [
                    "docker",
                    "ps",
                    "-a",
                    "--filter",
                    f"name=^{kafka_container}$",
                    "--format",
                    "{{.Names}}",
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            cleanup_report["kafka_container"] = {
                "name": kafka_container,
                "rm_returncode": rm.returncode,
                "removed": chk.stdout.strip() == "",
            }

        if telemetry_seeded:
            owned.assert_owned("vm_run_id", str(run_id))
            owned.assert_owned("os_run_id", str(run_id))
            vm_url = _vm_url()
            os_url, _, _, auth = _os_config()
            async with httpx.AsyncClient(timeout=15.0, auth=auth) as client:
                del_vm = await client.post(
                    f"{vm_url}/api/v1/admin/tsdb/delete_series",
                    data={"match[]": f'{{run_id="{run_id}"}}'},
                )
                rem_vm = await client.post(
                    f"{vm_url}/api/v1/export",
                    data={
                        "match[]": f'{{run_id="{run_id}"}}',
                        "start": (window_start - timedelta(seconds=60))
                        .isoformat()
                        .replace("+00:00", "Z"),
                        "end": (window_end + timedelta(seconds=60))
                        .isoformat()
                        .replace("+00:00", "Z"),
                    },
                )
                cleanup_report["victoriametrics"] = {
                    "delete_status": del_vm.status_code,
                    "remaining_series": len(
                        [ln for ln in rem_vm.content.splitlines() if ln.strip()]
                    ),
                }
                deleted_os = 0
                for doc_id in owned.os_doc_ids:
                    resp = await client.delete(
                        f"{os_url}/{CONCRETE_INDEX_V1}/_doc/{doc_id}"
                    )
                    if resp.status_code in (200, 404):
                        deleted_os += 1
                await client.post(f"{os_url}/{CONCRETE_INDEX_V1}/_refresh")
                rem_os = await client.post(
                    f"{os_url}/{EVIDENCE_ALIAS}/_search",
                    json={
                        "size": 0,
                        "track_total_hits": True,
                        "query": {"term": {"run_id": str(run_id)}},
                    },
                )
                cleanup_report["opensearch"] = {
                    "deleted_docs": deleted_os,
                    "remaining_run_docs": int(rem_os.json()["hits"]["total"]["value"]),
                }

        if neo4j_seeded:
            owned.assert_owned("neo4j_topology_id", str(topology_id))
            cfg = _neo4j_params()
            driver = AsyncGraphDatabase.driver(
                cfg["uri"], auth=(cfg["user"], cfg["password"])
            )
            try:
                async with driver.session(database=cfg["database"]) as session:
                    res = await session.run(
                        "MATCH (s:Service) WHERE s.topology_id = $tid DETACH DELETE s",
                        {"tid": str(topology_id)},
                    )
                    await res.consume()
                    rem = await session.run(
                        "MATCH (s:Service) WHERE s.topology_id = $tid RETURN count(s) AS cnt",
                        {"tid": str(topology_id)},
                    )
                    single = await rem.single()
                    rem_cnt = int(single["cnt"]) if single is not None else -1
                cleanup_report["neo4j"] = {
                    "topology_id": str(topology_id),
                    "remaining_nodes": rem_cnt,
                }
            finally:
                await driver.close()

        try:
            extra_dropped: dict[str, bool] = {}
            for extra_db in list(records.get("extra_pg_dbs", [])):
                assert extra_db.startswith(f"v1_rca_{token}_"), extra_db
                await maint_conn.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = $1 AND pid <> pg_backend_pid()",
                    extra_db,
                )
                await maint_conn.execute(f'DROP DATABASE IF EXISTS "{extra_db}"')
                extra_dropped[extra_db] = not await maint_conn.fetchval(
                    "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)",
                    extra_db,
                )
            owned.assert_owned("pg_database", db_name)
            await maint_conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = $1 AND pid <> pg_backend_pid()",
                db_name,
            )
            await maint_conn.execute(f'DROP DATABASE IF EXISTS "{db_name}"')
            for role_name in sorted(owned.pg_roles):
                owned.assert_owned("pg_role", role_name)
                await maint_conn.execute(f'DROP ROLE IF EXISTS "{role_name}"')
            db_gone = not await maint_conn.fetchval(
                "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)", db_name
            )
            roles_gone = {
                role_name: not await maint_conn.fetchval(
                    "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = $1)",
                    role_name,
                )
                for role_name in sorted(owned.pg_roles)
            }
            cleanup_report["postgresql"] = {
                "database": db_name,
                "database_removed": db_gone,
                "extra_databases_removed": extra_dropped,
                "roles_removed": roles_gone,
            }
        finally:
            await maint_conn.close()

        for child in lock_dir.rglob("*"):
            if child.is_file():
                try:
                    child.unlink()
                except OSError:
                    pass
        for child_dir in sorted(
            (p for p in lock_dir.rglob("*") if p.is_dir()), reverse=True
        ):
            try:
                child_dir.rmdir()
            except OSError:
                pass
        try:
            lock_dir.rmdir()
        except OSError:
            pass
        cleanup_report["lock_dir_removed"] = not lock_dir.exists()

        # Verify observer process-wide registry and worker threads drained completely.
        await _wait_observer_registry_clean()
        cleanup_report["observer_registry_empty"] = not ob._REGISTRY.collectors

        after_inventory = await _snapshot_infrastructure_inventory(
            admin_dsn=admin_dsn,
            run_id=run_id,
            window_start=window_start,
            window_end=window_end,
        )
        shared_invariance = {
            "pg_databases_unchanged": after_inventory["postgresql"]["databases"]
            == before_inventory["postgresql"]["databases"],
            "pg_roles_unchanged": after_inventory["postgresql"]["roles"]
            == before_inventory["postgresql"]["roles"],
            "shared_kafka_unchanged": after_inventory["shared_kafka"]
            == before_inventory["shared_kafka"],
            "neo4j_topologies_unchanged": after_inventory["neo4j"]["topologies"]
            == before_inventory["neo4j"]["topologies"],
            "neo4j_canonical_snapshot_unchanged": (
                after_inventory["neo4j"]["canonical_snapshot_sha256"]
                == before_inventory["neo4j"]["canonical_snapshot_sha256"]
            ),
            "vm_run_series_zero": after_inventory["victoriametrics"][
                "run_id_series_count"
            ]
            == 0,
            "os_run_docs_zero": after_inventory["opensearch"]["run_id_doc_count"] == 0,
            "os_total_docs_unchanged": (
                after_inventory["opensearch"]["evidence_alias_total_docs"]
                == before_inventory["opensearch"]["evidence_alias_total_docs"]
            ),
        }
        _write_v1_evidence(
            "07_after_inventory_and_cleanup",
            {
                "cleanup": cleanup_report,
                "after_inventory": after_inventory,
                "shared_invariance": shared_invariance,
            },
        )
        assert all(
            shared_invariance.values()
        ), f"Shared infrastructure invariance failed: {shared_invariance}"
        assert cleanup_report["postgresql"]["database_removed"] is True
        assert all(cleanup_report["postgresql"]["extra_databases_removed"].values())
        assert all(cleanup_report["postgresql"]["roles_removed"].values())
        if kafka_container is not None:
            assert cleanup_report["kafka_container"]["removed"] is True
        assert cleanup_report["neo4j"]["remaining_nodes"] == 0
        assert cleanup_report["victoriametrics"]["remaining_series"] == 0
        assert cleanup_report["opensearch"]["remaining_run_docs"] == 0
        assert cleanup_report["observer_registry_empty"] is True


def _f513_47_approved_policy() -> Any:
    """A513-T1-R1-01 approved policy: required metrics + logs capped at 1 request each, optional changes disabled."""
    base = build_baseline_rca_policy()
    updated_providers = tuple(
        p.model_copy(update={"enabled": False})
        if p.provider == RCAProviderId.OPENSEARCH_CHANGES
        else p.model_copy(update={"max_requests": 1})
        if p.provider in (RCAProviderId.VICTORIAMETRICS, RCAProviderId.OPENSEARCH_LOGS)
        else p
        for p in base.providers
    )
    return base.model_copy(update={"providers": updated_providers})


def _build_handoff_admission_request(
    v1_env: _I1LiveEnvironment,
    *,
    incident_id: UUID,
    policy: Any,
) -> RCAContextAssemblyRequest:
    incident = IncidentAggregate.create(
        incident_id=incident_id,
        incident_number=f"INC-V1-{incident_id.hex[:6]}",
        tenant_id=v1_env.tenant_id,
        environment=ENVIRONMENT_NAME,
        revision=1,
        status=IncidentStatus.OPEN,
        correlation_state=CorrelationWindowState.FINALIZED,
        severity=EventSeverity.ERROR,
        severity_policy_version="max-member-severity/v1",
        primary_service="order-service",
        affected_services=("order-service",),
        signal_references=(
            IncidentSignalReference(
                signal_id=uuid4(),
                semantic_fingerprint="3" * 64,
                tenant_id=v1_env.tenant_id,
                environment=ENVIRONMENT_NAME,
                service="order-service",
                event_time=v1_env.started_at,
                severity=EventSeverity.ERROR,
                anomaly_score=0.92,
            ),
        ),
        correlation_evidence=(),
        started_at=v1_env.started_at,
        last_seen_at=v1_env.last_seen_at,
        created_at=v1_env.started_at,
        updated_at=v1_env.last_seen_at,
        topology_snapshot=v1_env.topology_ref,
    )
    blast = _pinned_blast_policy()
    handoff = build_phase5_handoff(
        incident=incident,
        snapshot=v1_env.topology_snapshot,
        expected_topology=v1_env.topology_ref,
        policy=blast,
        as_of=v1_env.last_seen_at,
    )
    return RCAContextAssemblyRequest(
        raw_handoff=serialize_phase5_handoff(handoff),
        expected_tenant_id=v1_env.tenant_id,
        expected_environment=ENVIRONMENT_NAME,
        expected_incident_id=incident.incident_id,
        expected_revision=incident.revision,
        expected_revision_fingerprint=incident.revision_fingerprint,
        expected_handoff_fingerprint=handoff.handoff_fingerprint,
        expected_topology=v1_env.topology_ref,
        expected_blast_policy=blast,
        execution=ExecutionPins(
            policy_version=policy.policy_version,
            policy_fingerprint=compute_policy_fingerprint(policy),
            algorithm_version=ALGORITHM_VERSION,
            executed_source_bundle_sha256=v1_env.source_bundle_sha256,
            code_revision=CODE_REVISION,
        ),
        policy=policy,
    )


def _make_read_verifier(read_auth: Any) -> Any:
    def _verify(auth: Any, cap: Any) -> bool:
        return bool(auth == read_auth and cap in read_auth.allowed_capabilities)

    return _verify


async def test_v1_f513_47_live_assembly_reproducibility_real_victoriametrics(
    v1_env: _I1LiveEnvironment, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F513-47 (A513-T1-R1-01): Live VM + OpenSearch logs pair (1 no-op + 1 enabled, 7 ops/arm, 14 aggregate)."""
    policy = _f513_47_approved_policy()
    incident_id = uuid4()
    req = _build_handoff_admission_request(
        v1_env, incident_id=incident_id, policy=policy
    )
    os_url, os_user, os_pass, os_auth = _os_config()

    async def _run_journaled_arm(
        *, arm_name: str, observer: RCAObserver | None
    ) -> dict[str, Any]:
        journal = _SourceJournalWriter(
            fixture_id="F513-47",
            arm=arm_name,
            delivery_kind="assembly",
            binding=f"incident={incident_id}:{arm_name}",
        )
        wire: list[dict[str, Any]] = []

        orig_admit = context_mod.admit_rca_handoff_and_graph
        orig_validate = rca_ser_mod.validate_rca_input
        orig_neo4j = Neo4jTopologyProvider.get_snapshot

        async def _traced_admit(*args: Any, **kwargs: Any) -> Any:
            tok = journal.emit(
                operation="context.admission",
                phase="ENTRY",
                boundary_kind="native_function",
                source_ref="app/rca/context.py:admit_rca_handoff_and_graph",
            )
            out = await orig_admit(*args, **kwargs)
            journal.emit(
                operation="context.admission",
                phase="EXIT",
                boundary_kind="native_function",
                source_ref="app/rca/context.py:admit_rca_handoff_and_graph",
                token=tok,
            )
            return out

        def _traced_validate(*args: Any, **kwargs: Any) -> Any:
            tok = journal.emit(
                operation="input.validate_handoff",
                phase="ENTRY",
                boundary_kind="native_function",
                source_ref="app/rca/serialization.py:validate_rca_input",
            )
            out = orig_validate(*args, **kwargs)
            journal.emit(
                operation="input.validate_handoff",
                phase="EXIT",
                boundary_kind="native_function",
                source_ref="app/rca/serialization.py:validate_rca_input",
                token=tok,
            )
            return out

        async def _traced_neo4j(self: Any, *args: Any, **kwargs: Any) -> Any:
            journal.emit(
                operation="context.topology_read",
                phase="ENTRY",
                boundary_kind="native_function",
                source_ref="app/correlation/topology_neo4j.py:Neo4jTopologyProvider.get_snapshot",
            )
            return await orig_neo4j(self, *args, **kwargs)

        async def _on_response(response: httpx.Response) -> None:
            raw_body = await response.aread()
            req_obj = response.request
            req_body = req_obj.content
            url_str = str(req_obj.url)
            server_took_ms: int | None = None
            if url_str.endswith("/_search"):
                dsl = json.loads(req_body.decode("utf-8"))
                assert {"term": {"event_type": "log"}} in dsl["query"]["bool"]["filter"]
                parsed = json.loads(raw_body.decode("utf-8"))
                server_took_ms = parsed.pop("took", None)
                canonical_resp = json.dumps(
                    parsed, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
            else:
                # Live VictoriaMetrics /api/v1/export streams NDJSON lines in concurrent
                # block order; sort parsed lines canonically to verify exact series/sample set.
                vm_lines = sorted(
                    json.dumps(json.loads(ln), sort_keys=True, separators=(",", ":"))
                    for ln in raw_body.decode("utf-8").splitlines()
                    if ln.strip()
                )
                canonical_resp = ("\n".join(vm_lines)).encode("utf-8")
            wire.append(
                {
                    "method": req_obj.method,
                    "url": url_str,
                    "status_code": response.status_code,
                    "request_sha256": _sha256_bytes(req_body),
                    "canonical_response_sha256": _sha256_bytes(canonical_resp),
                    "raw_response_sha256": _sha256_bytes(raw_body),
                    "server_took_ms": server_took_ms,
                }
            )
            journal.emit(
                operation="aux.http_dispatch",
                phase="DISPATCH",
                boundary_kind="http_transport",
                source_ref="httpx.AsyncClient:response",
                extra={"method": req_obj.method, "url": url_str},
            )

        with monkeypatch.context() as mp:
            mp.setattr(context_mod, "admit_rca_handoff_and_graph", _traced_admit)
            mp.setattr(rca_ser_mod, "validate_rca_input", _traced_validate)
            mp.setattr(Neo4jTopologyProvider, "get_snapshot", _traced_neo4j)

            async with httpx.AsyncClient(
                timeout=15.0,
                auth=os_auth,
                event_hooks={"response": [_on_response]},
            ) as client:
                metrics = ScopedMetricReader(_vm_url(), client=client)
                logs = ScopedEvidenceReader(
                    os_url, user=os_user, password=os_pass, client=client
                )
                for obj, meth, op_name in (
                    (metrics, "read_metrics", "provider.metrics_read"),
                    (metrics, "_stream_single_batch", "provider.metric_attempt"),
                    (logs, "read_evidence", "provider.evidence_read"),
                    (logs, "_stream_single_page", "provider.evidence_attempt"),
                ):
                    orig_m = getattr(obj, meth)

                    async def _counted(
                        *args: Any,
                        _orig: Any = orig_m,
                        _op: str = op_name,
                        _meth: str = meth,
                        **kwargs: Any,
                    ) -> Any:
                        tok = journal.emit(
                            operation=_op,
                            phase="ENTRY",
                            boundary_kind="native_function",
                            source_ref=f"app/rca/adapters.py:{_meth}",
                        )
                        out = await _orig(*args, **kwargs)
                        journal.emit(
                            operation=_op,
                            phase="EXIT",
                            boundary_kind="native_function",
                            source_ref=f"app/rca/adapters.py:{_meth}",
                            token=tok,
                        )
                        return out

                    mp.setattr(obj, meth, _counted)

                asm_tok = journal.emit(
                    operation="context.assembly",
                    phase="ENTRY",
                    boundary_kind="native_function",
                    source_ref="app/rca/context.py:assemble_rca_context",
                )
                res: RCAContextAssemblyResult = await assemble_rca_context(
                    request=req,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(
                            snapshot=v1_env.topology_snapshot
                        ),
                        metrics=metrics,
                        logs=logs,
                    ),
                    observer=observer,
                )
                journal.emit(
                    operation="context.assembly",
                    phase="EXIT",
                    boundary_kind="native_function",
                    source_ref="app/rca/context.py:assemble_rca_context",
                    token=asm_tok,
                )

        entries = journal.close()
        validated = _validate_single_source_journal(
            entries,
            expected_fixture_id="F513-47",
            expected_pid=os.getpid(),
            expected_delivery_kind="assembly",
            required_operations_if_incomplete=tuple(F513_47_PER_ARM_EXACT),
        )
        assert validated["operation_counts"] == F513_47_PER_ARM_EXACT
        assert validated["operation_counts"].get("context.topology_read", 0) == 0
        assert validated["http_dispatch_count"] == 2
        assert len(wire) == 2
        assert res.failures == ()
        assert res.total_requests_charged == 2

        context_bytes = serialize_rca_contract(res.context)
        _write_v1_blob(
            "source_journals",
            f"F513-47_{arm_name}.jsonl",
            (
                "\n".join(
                    json.dumps(r, sort_keys=True, separators=(",", ":"))
                    for r in entries
                )
                + "\n"
            ).encode("utf-8"),
        )
        return {
            "arm": arm_name,
            "result": res,
            "context_fingerprint": res.context.context_fingerprint,
            "context_sha256": _sha256_bytes(context_bytes),
            "context_bytes": context_bytes,
            "evidence_count": len(res.context.evidence),
            "elapsed_assembly_ns": res.elapsed_assembly_ns,
            "source_counts": validated["operation_counts"],
            "http_dispatch_count": validated["http_dispatch_count"],
            "wire": wire,
            "journal_summary": validated,
        }

    # --- Approved A513-T1-R1-01 F513-47 pair: EXACTLY 1 baseline no-op + 1 enabled ---
    arm_noop = await _run_journaled_arm(arm_name="baseline_noop", observer=None)

    obs_enabled = RCAObserver(_enabled_cfg())
    try:
        arm_enabled = await _run_journaled_arm(arm_name="enabled", observer=obs_enabled)
    finally:
        await obs_enabled.aclose(remaining_seconds=0.25)
    snap_enabled = obs_enabled.snapshot().value
    assert snap_enabled is not None
    assert snap_enabled.cardinality_status == "COMPLETE"
    assert snap_enabled.loss_reason == ()
    assert len(snap_enabled.operations) == 7
    assert _nonzero(snap_enabled.admitted_counts) == F513_47_PER_ARM_EXACT
    assert snap_enabled.admitted_counts["context.topology_read"] == 0
    for rec in snap_enabled.operations:
        assert rec.route == F513_47_ROUTES[rec.operation]
        assert rec.status == "SUCCESS"
        assert rec.elapsed_ns >= 0
        if rec.operation == "context.assembly":
            assert rec.timing_scope == "inclusive"
        if rec.operation == "provider.metric_attempt":
            assert rec.attempt_number.value == 1
            assert rec.request_index.value == 1
            assert rec.network_send_started.value is True
        if rec.operation == "provider.evidence_attempt":
            assert rec.attempt_number.value == 1
            assert rec.page_index.value == 1
            assert rec.network_send_started.value is True

    def _canonical_wire(entries: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "method": e["method"],
                "url": e["url"],
                "status_code": e["status_code"],
                "request_sha256": e["request_sha256"],
                "canonical_response_sha256": e["canonical_response_sha256"],
            }
            for e in entries
        ]

    # Per-arm source parity + exact canonical wire/context parity + 14-operation aggregate source work.
    assert (
        arm_noop["source_counts"]
        == arm_enabled["source_counts"]
        == F513_47_PER_ARM_EXACT
    )
    assert arm_noop["context_fingerprint"] == arm_enabled["context_fingerprint"]
    assert arm_noop["context_bytes"] == arm_enabled["context_bytes"]
    assert _canonical_wire(arm_noop["wire"]) == _canonical_wire(arm_enabled["wire"])
    assert arm_noop["evidence_count"] > 0

    aggregate_source_counts = {
        op: arm_noop["source_counts"][op] + arm_enabled["source_counts"][op]
        for op in F513_47_PER_ARM_EXACT
    }
    assert aggregate_source_counts == F513_47_AGGREGATE_EXACT
    assert sum(aggregate_source_counts.values()) == 14

    # --- Separately labeled supplementary failing-sink arm (outside the 2-arm pair) ---
    def _bad_sync(_payload: bytes) -> None:
        raise RuntimeError("f513-47 sync sink failure")

    async def _bad_async(_payload: bytes) -> None:
        raise RuntimeError("f513-47 async sink failure")

    obs_fault = RCAObserver(_enabled_cfg(), sync_sink=_bad_sync, async_sink=_bad_async)
    try:
        arm_fault = await _run_journaled_arm(
            arm_name="sink_fault_supplement", observer=obs_fault
        )
    finally:
        await obs_fault.aclose(remaining_seconds=0.25)
    snap_fault = obs_fault.snapshot().value
    assert snap_fault is not None
    assert snap_fault.cardinality_status == "COMPLETE"
    assert "SINK_FAILED" in snap_fault.loss_reason
    assert _nonzero(snap_fault.admitted_counts) == F513_47_PER_ARM_EXACT
    assert arm_fault["context_fingerprint"] == arm_noop["context_fingerprint"]
    assert arm_fault["context_bytes"] == arm_noop["context_bytes"]
    assert _canonical_wire(arm_fault["wire"]) == _canonical_wire(arm_noop["wire"])

    await _wait_observer_registry_clean()
    _write_v1_evidence(
        "03_f513_47_live_assembly_reproducibility",
        {
            "fixture_id": "F513-47",
            "amendment": "A513-T1-R1-01",
            "approved_pair": {
                "baseline_noop": {
                    "source_counts": arm_noop["source_counts"],
                    "retained_observer_records": 0,
                    "http_dispatch_count": arm_noop["http_dispatch_count"],
                    "context_fingerprint": arm_noop["context_fingerprint"],
                    "context_sha256": arm_noop["context_sha256"],
                    "elapsed_assembly_ns": arm_noop["elapsed_assembly_ns"],
                    "wire": arm_noop["wire"],
                },
                "enabled": {
                    "source_counts": arm_enabled["source_counts"],
                    "retained_observer_records": len(snap_enabled.operations),
                    "observer_admitted_counts": _nonzero(snap_enabled.admitted_counts),
                    "local_loss": 0,
                    "http_dispatch_count": arm_enabled["http_dispatch_count"],
                    "context_fingerprint": arm_enabled["context_fingerprint"],
                    "context_sha256": arm_enabled["context_sha256"],
                    "elapsed_assembly_ns": arm_enabled["elapsed_assembly_ns"],
                    "wire": arm_enabled["wire"],
                },
                "aggregate_source_counts": aggregate_source_counts,
                "aggregate_source_total": sum(aggregate_source_counts.values()),
                "zero_confirmed": {"context.topology_read": 0},
                "context_bytes_equal": arm_noop["context_bytes"]
                == arm_enabled["context_bytes"],
                "canonical_wire_equal": _canonical_wire(arm_noop["wire"])
                == _canonical_wire(arm_enabled["wire"]),
            },
            "supplementary_sink_fault_arm": {
                "source_counts": arm_fault["source_counts"],
                "observer_admitted_counts": _nonzero(snap_fault.admitted_counts),
                "loss_reason": list(snap_fault.loss_reason),
                "context_fingerprint": arm_fault["context_fingerprint"],
                "context_sha256": arm_fault["context_sha256"],
                "matches_baseline_context_bytes": arm_fault["context_bytes"]
                == arm_noop["context_bytes"],
                "matches_baseline_canonical_wire": _canonical_wire(arm_fault["wire"])
                == _canonical_wire(arm_noop["wire"]),
            },
        },
    )


async def test_v1_f513_48_real_durable_commit_replay_and_sink_faults(
    v1_env: _I1LiveEnvironment, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F513-48: Equivalent-input real Kafka+PG+Neo4j+VM+OS commit/replay across 4 sink modes with independent journals."""
    read_auth = _make_read_auth(tenant_id=v1_env.tenant_id)
    read_verifier = _make_read_verifier(read_auth)

    # 1. Seed ONE pinned deterministic Phase 4 incident + Kafka publication into v1_env,
    #    then freeze an identical post-Phase-4 / pre-RCA TEMPLATE database so every sink
    #    mode (and F513-51) executes on byte-identical initial durable state & wire record!
    pinned_signals = [
        _build_anomaly_signal(
            env=v1_env,
            signal_id=PINNED_SIGNAL_ORDER_ID,
            service="order-service",
            event_time=v1_env.started_at,
            metric="simulated_effective_latency_ms",
            score=0.94,
        ),
        _build_anomaly_signal(
            env=v1_env,
            signal_id=PINNED_SIGNAL_DB_ID,
            service="database",
            event_time=v1_env.started_at - timedelta(seconds=5),
            metric="simulated_cpu_utilization_pct",
            score=0.97,
        ),
    ]
    published = await _persist_and_publish_revision(
        v1_env,
        signals=pinned_signals,
        processing_time=v1_env.last_seen_at,
        desired_state=CorrelationWindowState.FINALIZED,
    )
    pin, descriptor = _build_delivery_pin_and_descriptor(v1_env, published=published)
    offset = int(published["offset"])

    # Clone v1_env's post-Phase-4 / pre-RCA state into a frozen template DB.
    tpl_db = f"v1_rca_{v1_env.token}_p4tpl"
    v1_env.records.setdefault("extra_pg_dbs", []).append(tpl_db)
    for eng in (v1_env.phase4_engine, v1_env.runtime_engine, v1_env.read_engine):
        await eng.dispose()
    maint = await asyncpg.connect(v1_env.admin_dsn)
    try:
        await maint.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname = $1 AND pid <> pg_backend_pid()",
            v1_env.db_name,
        )
        await maint.execute(f'CREATE DATABASE "{tpl_db}" TEMPLATE "{v1_env.db_name}"')
    finally:
        await maint.close()

    v1_env.records["f513_48_template_db"] = tpl_db
    v1_env.records["f513_48_published"] = published
    v1_env.records["f513_48_pin"] = pin
    v1_env.records["f513_48_descriptor"] = descriptor
    v1_env.records["f513_48_offset"] = offset
    v1_env.records["f513_48_source"] = pin.source

    async def _run_arm_original_and_replay(
        *,
        arm_env: _I1LiveEnvironment,
        arm_label: str,
        observer: RCAObserver | None,
        expect_sink_failed: bool,
    ) -> dict[str, Any]:
        group_orig = v1_env.register_group(f"f48-{arm_label}-orig")
        orig_run = await _run_controlled_delivery_with_independent_journal(
            env=arm_env,
            monkeypatch=monkeypatch,
            fixture_id="F513-48",
            arm=arm_label,
            delivery_kind="original",
            consumer_group=group_orig,
            offset=offset,
            pin=pin,
            descriptor=descriptor,
            read_auth=read_auth,
            read_verifier=read_verifier,
            observer=observer,
            use_unreachable_providers=False,
        )
        exec_orig = orig_run["execution"]
        assert exec_orig.result.status == "COMPLETE"
        assert len(exec_orig.result.deliveries) == 1
        res_orig = exec_orig.result.deliveries[0]
        assert res_orig.outcome is DeliveryOutcome.COMMITTED_RESULT
        assert res_orig.analysis_id is not None
        assert res_orig.request_id is not None
        assert res_orig.result_fingerprint is not None
        assert res_orig.context_queries == 1
        assert res_orig.computation_invocations == 1
        assert (
            await _read_group_committed_offset(
                arm_env.kafka_bootstrap, group_id=group_orig
            )
            == offset + 1
        )

        conn = await asyncpg.connect(arm_env.admin_db_dsn)
        try:
            pg_after_orig = await _snapshot_pg_tables(conn, RCA_TABLES)
        finally:
            await conn.close()

        # Window 2: Committed replay with UNREACHABLE providers.
        group_replay = v1_env.register_group(f"f48-{arm_label}-replay")
        replay_run = await _run_controlled_delivery_with_independent_journal(
            env=arm_env,
            monkeypatch=monkeypatch,
            fixture_id="F513-48",
            arm=arm_label,
            delivery_kind="replay",
            consumer_group=group_replay,
            offset=offset,
            pin=pin,
            descriptor=descriptor,
            read_auth=read_auth,
            read_verifier=read_verifier,
            observer=observer,
            use_unreachable_providers=True,
        )
        exec_replay = replay_run["execution"]
        assert exec_replay.result.status == "COMPLETE"
        assert len(exec_replay.result.deliveries) == 1
        res_replay = exec_replay.result.deliveries[0]
        assert res_replay.outcome is DeliveryOutcome.RETURNED_RETAINED_RESULT
        assert res_replay.analysis_id == res_orig.analysis_id
        assert res_replay.result_fingerprint == res_orig.result_fingerprint
        assert res_replay.context_queries == 0
        assert res_replay.computation_invocations == 0
        assert (
            await _read_group_committed_offset(
                arm_env.kafka_bootstrap, group_id=group_replay
            )
            == offset + 1
        )

        conn = await asyncpg.connect(arm_env.admin_db_dsn)
        try:
            pg_after_replay = await _snapshot_pg_tables(conn, RCA_TABLES)
        finally:
            await conn.close()
        assert pg_after_replay == pg_after_orig

        # Full persisted/read/Phase 6 lineage reconciliation.
        reconciled = await _reconcile_persisted_read_and_handoff(
            arm_env,
            analysis_id=res_orig.analysis_id,
            expected_source=pin.source,
            expect_is_current=True,
        )
        expected_req_id = derive_request_id(
            DeliveryRequestIdentity(
                tenant_id=pin.source.tenant_id,
                environment=pin.source.environment,
                publication_event_id=pin.publication_event_id,
            )
        )
        assert res_orig.request_id == expected_req_id

        semantic_bundle = await _capture_arm_semantic_bundle(
            arm_env,
            arm_label=f"f513_48_{arm_label}",
            analysis_id=res_orig.analysis_id,
            source=pin.source,
            offset=offset,
            consumer_group_orig=group_orig,
            consumer_group_replay=group_replay,
        )

        # Reconcile independent source journals first, then observer snapshots (when enabled).
        parent_snap: oc.RCAObserverSnapshot | None = None
        orig_child_snap: oc.RCAObserverSnapshot | None = None
        replay_child_snap: oc.RCAObserverSnapshot | None = None
        if observer is not None:
            await observer.aclose(remaining_seconds=0.25)
            parent_snap = observer.snapshot().value
            child_snaps = observer.child_snapshots()
            assert parent_snap is not None
            assert len(child_snaps) == 2
            orig_child_snap, replay_child_snap = child_snaps[0], child_snaps[1]
            if expect_sink_failed:
                assert "SINK_FAILED" in parent_snap.loss_reason
            else:
                assert parent_snap.loss_reason == ()

        orig_reconcile = _reconcile_delivery_journal_and_observer(
            fixture_id="F513-48",
            child_entries=orig_run["child_entries"],
            parent_entries=orig_run["parent_entries"],
            expected_child_pid=orig_run["launched_pid"],
            delivery_kind="original",
            expected_child_exact=F513_ORIGINAL_CHILD_EXACT,
            zero_reachable_keys=F513_48_ZERO_KEYS,
            child_snapshot=orig_child_snap,
            parent_snapshot=parent_snap,
            expect_observer_enabled=observer is not None,
        )
        replay_reconcile = _reconcile_delivery_journal_and_observer(
            fixture_id="F513-48",
            child_entries=replay_run["child_entries"],
            parent_entries=replay_run["parent_entries"],
            expected_child_pid=replay_run["launched_pid"],
            delivery_kind="replay",
            expected_child_exact=F513_REPLAY_CHILD_EXACT,
            zero_reachable_keys=F513_48_ZERO_KEYS,
            child_snapshot=replay_child_snap,
            parent_snapshot=parent_snap,
            expect_observer_enabled=observer is not None,
        )

        # Combine independent source counts across original + replay (parent + child).
        combined_source: Counter[str] = Counter()
        for part in (
            orig_reconcile["canonical_child_source_counts"],
            replay_reconcile["canonical_child_source_counts"],
        ):
            combined_source.update(part)
        combined_source["runtime.offset_commit_attempt"] = (
            orig_reconcile["parent"]["operation_counts"][
                "runtime.offset_commit_attempt"
            ]
            + replay_reconcile["parent"]["operation_counts"][
                "runtime.offset_commit_attempt"
            ]
        )
        for op_name, exp_val in F513_48_EXACT_COUNTS.items():
            assert (
                combined_source[op_name] == exp_val
            ), f"{arm_label}: source combined {op_name} expected {exp_val}, got {combined_source[op_name]}"
        for zop in F513_48_ZERO_KEYS:
            assert combined_source.get(zop, 0) == 0

        combined_obs_nonzero: dict[str, int] | None = None
        if observer is not None:
            assert (
                parent_snap is not None
                and orig_child_snap is not None
                and replay_child_snap is not None
            )
            assert parent_snap.admitted_counts["runtime.offset_commit_attempt"] == 2
            assert parent_snap.admitted_counts["runtime.close"] == 2
            combined_obs = _combined_counts(
                parent_snap, (orig_child_snap, replay_child_snap)
            )
            for op_name, src_val in combined_source.items():
                assert (
                    combined_obs[op_name] == src_val
                ), f"{arm_label}: observer combined {op_name}={combined_obs[op_name]} != source={src_val}"
            combined_obs_nonzero = _nonzero(combined_obs)

        return {
            "arm": arm_label,
            "observer_enabled": observer is not None,
            "analysis_id": str(res_orig.analysis_id),
            "request_id": str(res_orig.request_id),
            "result_fingerprint": res_orig.result_fingerprint,
            "context_fingerprint": reconciled["context_fingerprint"],
            "reconciled_analysis_status": reconciled["status"],
            "pg_tables_immutable_across_replay": pg_after_replay == pg_after_orig,
            "combined_source_counts": _nonzero(combined_source),
            "combined_observer_counts": combined_obs_nonzero,
            "original_journal_reconciliation": orig_reconcile,
            "replay_journal_reconciliation": replay_reconcile,
            "parent_loss_reason": (
                list(parent_snap.loss_reason) if parent_snap is not None else None
            ),
            "semantic_bundle": semantic_bundle,
            "raw_runs": {"original": orig_run, "replay": replay_run},
            "snapshots": {
                "parent": parent_snap,
                "orig_child": orig_child_snap,
                "replay_child": replay_child_snap,
            },
        }

    # --- Arm 1: Absent observer (baseline on cloned equivalent DB) ---
    async with _cloned_equivalent_env(
        v1_env, template_db=tpl_db, arm_suffix="absent"
    ) as absent_env:
        arm_absent = await _run_arm_original_and_replay(
            arm_env=absent_env,
            arm_label="absent",
            observer=None,
            expect_sink_failed=False,
        )

    # --- Arm 2: Healthy observer (on v1_env so committed rows remain for tests 4 & 5) ---
    obs_healthy = RCAObserver(_enabled_cfg())
    try:
        arm_healthy = await _run_arm_original_and_replay(
            arm_env=v1_env,
            arm_label="healthy",
            observer=obs_healthy,
            expect_sink_failed=False,
        )
    finally:
        await obs_healthy.aclose(remaining_seconds=0.25)

    # Record healthy IDs & baseline objects for subsequent tests and rejection controls.
    v1_env.records["f513_48_analysis_id"] = UUID(arm_healthy["analysis_id"])
    v1_env.records["f513_48_request_id"] = UUID(arm_healthy["request_id"])
    v1_env.records["f513_48_context_fingerprint"] = arm_healthy["context_fingerprint"]
    v1_env.records["f513_48_baseline_semantic_bundle"] = arm_healthy["semantic_bundle"]
    v1_env.records["f513_48_healthy_orig_run"] = arm_healthy["raw_runs"]["original"]
    v1_env.records["f513_48_healthy_snapshots"] = arm_healthy["snapshots"]

    # --- Arm 3: Sync-failing sink (on cloned equivalent DB) ---
    def _bad_sync(_payload: bytes) -> None:
        raise RuntimeError("f513-48 sync sink failure")

    obs_sync_fault = RCAObserver(_enabled_cfg(), sync_sink=_bad_sync)
    try:
        async with _cloned_equivalent_env(
            v1_env, template_db=tpl_db, arm_suffix="syncfault"
        ) as sync_env:
            arm_sync_fault = await _run_arm_original_and_replay(
                arm_env=sync_env,
                arm_label="sync_failing",
                observer=obs_sync_fault,
                expect_sink_failed=True,
            )
    finally:
        await obs_sync_fault.aclose(remaining_seconds=0.25)

    # --- Arm 4: Async-failing sink (on cloned equivalent DB) ---
    async def _bad_async(_payload: bytes) -> None:
        raise RuntimeError("f513-48 async sink failure")

    obs_async_fault = RCAObserver(_enabled_cfg(), async_sink=_bad_async)
    try:
        async with _cloned_equivalent_env(
            v1_env, template_db=tpl_db, arm_suffix="asyncfault"
        ) as async_env:
            arm_async_fault = await _run_arm_original_and_replay(
                arm_env=async_env,
                arm_label="async_failing",
                observer=obs_async_fault,
                expect_sink_failed=True,
            )
    finally:
        await obs_async_fault.aclose(remaining_seconds=0.25)

    v1_env.records["f513_48_sync_fault_semantic_bundle"] = arm_sync_fault[
        "semantic_bundle"
    ]
    v1_env.records["f513_48_async_fault_semantic_bundle"] = arm_async_fault[
        "semantic_bundle"
    ]

    # --- Complete cross-arm semantic & source-count parity across ALL FOUR modes! ---
    all_arms = (arm_absent, arm_healthy, arm_sync_fault, arm_async_fault)
    for other in (arm_healthy, arm_sync_fault, arm_async_fault):
        _assert_equivalent_arm_semantic_parity(
            arm_absent["semantic_bundle"], other["semantic_bundle"]
        )
        assert other["combined_source_counts"] == arm_absent["combined_source_counts"]
    assert (
        arm_healthy["combined_observer_counts"]
        == arm_sync_fault["combined_observer_counts"]
        == arm_async_fault["combined_observer_counts"]
    )
    assert arm_healthy["reconciled_analysis_status"] in {
        AnalysisStatus.COMPLETE.value,
        AnalysisStatus.AMBIGUOUS.value,
        AnalysisStatus.INSUFFICIENT_CONTEXT.value,
    }

    await _wait_observer_registry_clean()

    def _serialize_arm(a: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "arm": a["arm"],
            "observer_enabled": a["observer_enabled"],
            "analysis_id": a["analysis_id"],
            "request_id": a["request_id"],
            "result_fingerprint": a["result_fingerprint"],
            "context_fingerprint": a["context_fingerprint"],
            "reconciled_analysis_status": a["reconciled_analysis_status"],
            "pg_tables_immutable_across_replay": a["pg_tables_immutable_across_replay"],
            "combined_source_counts": a["combined_source_counts"],
            "combined_observer_counts": a["combined_observer_counts"],
            "parent_loss_reason": a["parent_loss_reason"],
            "original_provider_attempts": a["original_journal_reconciliation"][
                "provider_attempts"
            ],
            "original_http_dispatch_count": a["original_journal_reconciliation"][
                "child"
            ]["http_dispatch_count"],
            "original_auxiliary_native": a["original_journal_reconciliation"][
                "auxiliary_native"
            ],
            "replay_http_dispatch_count": a["replay_journal_reconciliation"]["child"][
                "http_dispatch_count"
            ],
            "replay_auxiliary_native": a["replay_journal_reconciliation"][
                "auxiliary_native"
            ],
            "journal_blobs": {
                "original_child": a["raw_runs"]["original"]["child_blob"],
                "original_parent": a["raw_runs"]["original"]["parent_blob"],
                "replay_child": a["raw_runs"]["replay"]["child_blob"],
                "replay_parent": a["raw_runs"]["replay"]["parent_blob"],
            },
            "semantic": a["semantic_bundle"]["semantic"],
            "permitted_physical_differences": a["semantic_bundle"][
                "permitted_physical_differences"
            ],
            "retained_blobs": a["semantic_bundle"]["retained_blobs"],
        }

    _write_v1_evidence(
        "04_f513_48_real_durable_commit_replay_and_sink_faults",
        {
            "fixture_id": "F513-48",
            "equivalent_initial_state_template_db": tpl_db,
            "shared_kafka_offset": offset,
            "all_four_arms_semantic_equal": True,
            "all_four_arms_source_counts_equal": True,
            "arms": {a["arm"]: _serialize_arm(a) for a in all_arms},
        },
    )


async def test_v1_f513_51_real_subprocess_ipc_evidence_loss_preserves_durable_commit(
    v1_env: _I1LiveEnvironment, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F513-51 real-path proof: lost observation IPC with separate child SOURCE_CALL_JOURNAL_V1 and baseline parity."""
    read_auth = _make_read_auth(tenant_id=v1_env.tenant_id)
    read_verifier = _make_read_verifier(read_auth)

    tpl_db: str = v1_env.records["f513_48_template_db"]
    pin = v1_env.records["f513_48_pin"]
    descriptor = v1_env.records["f513_48_descriptor"]
    offset: int = v1_env.records["f513_48_offset"]
    baseline_bundle = v1_env.records["f513_48_baseline_semantic_bundle"]

    obs = RCAObserver(_enabled_cfg())
    group_id = v1_env.register_group("f513-51-ipc-loss")
    try:
        async with _cloned_equivalent_env(
            v1_env, template_db=tpl_db, arm_suffix="ipcloss"
        ) as ipc_env:
            ipc_run = await _run_controlled_delivery_with_independent_journal(
                env=ipc_env,
                monkeypatch=monkeypatch,
                fixture_id="F513-51",
                arm="ipc_loss",
                delivery_kind="original",
                consumer_group=group_id,
                offset=offset,
                pin=pin,
                descriptor=descriptor,
                read_auth=read_auth,
                read_verifier=read_verifier,
                observer=obs,
                use_unreachable_providers=False,
                drop_observation_ipc=True,
            )
            execution = ipc_run["execution"]
            assert ipc_run["ipc_dropped_frames"] == 1
            assert execution.result.status == "COMPLETE"
            assert len(execution.result.deliveries) == 1
            res = execution.result.deliveries[0]
            assert res.outcome is DeliveryOutcome.COMMITTED_RESULT
            assert res.analysis_id is not None
            assert (
                await _read_group_committed_offset(
                    ipc_env.kafka_bootstrap, group_id=group_id
                )
                == offset + 1
            )
            await _reconcile_persisted_read_and_handoff(
                ipc_env,
                analysis_id=res.analysis_id,
                expected_source=pin.source,
                expect_is_current=True,
            )
            ipc_semantic_bundle = await _capture_arm_semantic_bundle(
                ipc_env,
                arm_label="f513_51_ipc_loss",
                analysis_id=res.analysis_id,
                source=pin.source,
                offset=offset,
                consumer_group_orig=group_id,
            )
    finally:
        await obs.aclose(remaining_seconds=0.25)

    snap = obs.snapshot().value
    assert snap is not None
    assert snap.cardinality_status == "INCOMPLETE"
    assert "IPC_UNAVAILABLE" in snap.loss_reason
    assert obs.child_snapshots() == ()
    assert snap.admitted_counts["runtime.offset_commit_attempt"] == 1
    assert snap.admitted_counts["runtime.close"] == 1

    # Reconcile separate child SOURCE_CALL_JOURNAL_V1 (independent of lost observation IPC)
    # against the full frozen F513-51 original-work oracle!
    ipc_reconcile = _reconcile_delivery_journal_and_observer(
        fixture_id="F513-51",
        child_entries=ipc_run["child_entries"],
        parent_entries=ipc_run["parent_entries"],
        expected_child_pid=ipc_run["launched_pid"],
        delivery_kind="original",
        expected_child_exact=F513_ORIGINAL_CHILD_EXACT,
        zero_reachable_keys=F513_48_ZERO_KEYS,
        child_snapshot=None,
        parent_snapshot=snap,
        expect_observer_enabled=True,
        expect_ipc_lost=True,
    )

    # Prove native result / canonical bytes / read views / Phase 6 / PG semantic row hashes
    # match the equivalent F513-48 baseline 100%!
    _assert_equivalent_arm_semantic_parity(baseline_bundle, ipc_semantic_bundle)

    v1_env.records["f513_51_ipc_run"] = ipc_run
    v1_env.records["f513_51_parent_snap"] = snap

    await _wait_observer_registry_clean()
    _write_v1_evidence(
        "05_f513_51_real_ipc_loss",
        {
            "fixture_id": "F513-51",
            "ipc_dropped_frames": ipc_run["ipc_dropped_frames"],
            "delivery_outcome": res.outcome.value,
            "analysis_id": str(res.analysis_id),
            "cardinality_status": snap.cardinality_status,
            "loss_reason": list(snap.loss_reason),
            "child_snapshots_retained": len(obs.child_snapshots()),
            "parent_observer_counts": _nonzero(snap.admitted_counts),
            "independent_child_source_counts": ipc_reconcile[
                "canonical_child_source_counts"
            ],
            "independent_provider_attempts": ipc_reconcile["provider_attempts"],
            "independent_http_dispatch_count": ipc_reconcile["child"][
                "http_dispatch_count"
            ],
            "independent_child_pid": ipc_reconcile["child"]["pid"],
            "independent_auxiliary_native": ipc_reconcile["auxiliary_native"],
            "separate_channel_journal_blobs": {
                "child": ipc_run["child_blob"],
                "parent": ipc_run["parent_blob"],
            },
            "matches_baseline_semantic_and_pg_rows": True,
            "semantic": ipc_semantic_bundle["semantic"],
            "permitted_physical_differences": ipc_semantic_bundle[
                "permitted_physical_differences"
            ],
            "retained_blobs": ipc_semantic_bundle["retained_blobs"],
        },
    )


async def test_v1_real_recoverable_failure_read_projection_rls_denial_and_sink_faults(
    v1_env: _I1LiveEnvironment,
) -> None:
    """Real PostgreSQL RLS recoverable failure, all 7 read/projection methods, denial, and sink faults."""
    analysis_id: UUID = v1_env.records["f513_48_analysis_id"]
    source = v1_env.records["f513_48_source"]
    read_auth = _make_read_auth(tenant_id=v1_env.tenant_id)
    read_verifier = _make_read_verifier(read_auth)

    # 1. All 7 RCAReadService methods on real SELECT-only role across absent, healthy, and failing-sink arms.
    async def _run_all_reads(observer: RCAObserver | None) -> dict[str, str]:
        svc = RCAReadService(v1_env.read_sf, observer=observer)
        cur = await svc.read_current_incident_rca(
            query=CurrentIncidentRCAQuery(incident_id=source.incident_id),
            auth_context=read_auth,
            authorization_verifier=read_verifier,
        )
        rev = await svc.read_incident_revision_rca(
            query=ExactRevisionRCAQuery(
                incident_id=source.incident_id,
                incident_revision=source.incident_revision,
            ),
            auth_context=read_auth,
            authorization_verifier=read_verifier,
        )
        hist_single = await svc.read_analysis(
            query=HistoricalAnalysisQuery(
                analysis_id=analysis_id, expected_incident_id=source.incident_id
            ),
            auth_context=read_auth,
            authorization_verifier=read_verifier,
        )
        history = await svc.list_incident_rca_history(
            query=IncidentRCAHistoryQuery(incident_id=source.incident_id),
            auth_context=read_auth,
            authorization_verifier=read_verifier,
        )
        ev_page = await svc.read_analysis_evidence_page(
            query=AnalysisEvidencePageQuery(analysis_id=analysis_id),
            auth_context=read_auth,
            authorization_verifier=read_verifier,
        )
        p6_cur = await svc.export_current_phase6_handoff(
            query=Phase6HandoffExportQuery(incident_id=source.incident_id),
            auth_context=read_auth,
            authorization_verifier=read_verifier,
        )
        p6_an = await svc.export_phase6_handoff_for_analysis(
            query=Phase6HandoffExportQuery(analysis_id=analysis_id),
            auth_context=read_auth,
            authorization_verifier=read_verifier,
        )
        return {
            "current": _sha256_bytes(serialize_read_contract(cur)),
            "revision": _sha256_bytes(serialize_read_contract(rev)),
            "analysis": _sha256_bytes(serialize_read_contract(hist_single)),
            "history": _sha256_bytes(serialize_read_contract(history)),
            "history_items": str(len(history.items)),
            "evidence": _sha256_bytes(serialize_read_contract(ev_page)),
            "phase6_current": _sha256_bytes(serialize_phase6_handoff(p6_cur)),
            "phase6_analysis": _sha256_bytes(serialize_phase6_handoff(p6_an)),
        }

    digests_none = await _run_all_reads(None)

    obs_read_ok = RCAObserver(_enabled_cfg())
    try:
        digests_ok = await _run_all_reads(obs_read_ok)
    finally:
        await obs_read_ok.aclose(remaining_seconds=0.2)
    snap_read_ok = obs_read_ok.snapshot().value

    def _bad_sync(_payload: bytes) -> None:
        raise RuntimeError("read sync sink failure")

    async def _bad_async(_payload: bytes) -> None:
        raise RuntimeError("read async sink failure")

    obs_read_fault = RCAObserver(
        _enabled_cfg(), sync_sink=_bad_sync, async_sink=_bad_async
    )
    try:
        digests_fault = await _run_all_reads(obs_read_fault)
    finally:
        await obs_read_fault.aclose(remaining_seconds=0.25)
    snap_read_fault = obs_read_fault.snapshot().value

    assert digests_ok == digests_none
    assert digests_fault == digests_none
    assert snap_read_ok is not None and snap_read_ok.cardinality_status == "COMPLETE"
    assert (
        snap_read_fault is not None and snap_read_fault.cardinality_status == "COMPLETE"
    )
    assert "SINK_FAILED" in snap_read_fault.loss_reason
    expected_read_counts = {
        "read.transaction": 7,
        "read.read_current_incident_rca": 1,
        "read.read_incident_revision_rca": 1,
        "read.read_analysis": 1,
        "read.list_incident_rca_history": 1,
        "read.read_analysis_evidence_page": 1,
        "read.export_current_phase6_handoff": 1,
        "read.export_phase6_handoff_for_analysis": 1,
        "projection.project_persisted_analysis_to_read_view": 3,
        "projection.project_history_item": int(digests_none["history_items"]),
        "projection.project_evidence_page": 1,
        "projection.phase6": 2,
    }
    assert _nonzero(snap_read_ok.admitted_counts) == expected_read_counts
    assert _nonzero(snap_read_fault.admitted_counts) == expected_read_counts

    # 2. Cross-tenant authorization denial before SQL under failing sink -> READ_DENIED, read.transaction=0.
    foreign_auth = _make_read_auth(tenant_id=v1_env.foreign_tenant_id)
    obs_deny = RCAObserver(_enabled_cfg(), sync_sink=_bad_sync)
    try:
        svc_deny = RCAReadService(v1_env.read_sf, observer=obs_deny)
        with pytest.raises(RCAReadAuthorizationError):
            await svc_deny.read_analysis(
                query=HistoricalAnalysisQuery(
                    analysis_id=analysis_id, expected_incident_id=source.incident_id
                ),
                auth_context=foreign_auth,
                authorization_verifier=lambda _a, _c: False,
            )
    finally:
        await obs_deny.aclose(remaining_seconds=0.2)
    snap_deny = obs_deny.snapshot().value
    assert snap_deny is not None and snap_deny.cardinality_status == "COMPLETE"
    assert _nonzero(snap_deny.admitted_counts) == {"read.read_analysis": 1}
    assert snap_deny.admitted_counts["read.transaction"] == 0
    assert snap_deny.failures[0].failure_code == "READ_DENIED"
    assert snap_deny.operations[0].provenance.tenant_id.reason == "not_authenticated"

    # 3. Real PostgreSQL recoverable attempt failure + sink fault isolation via RCAPersistenceService.
    sig = _build_anomaly_signal(
        env=v1_env,
        signal_id=uuid4(),
        service="order-service",
        event_time=v1_env.started_at + timedelta(seconds=6),
        metric="simulated_effective_latency_ms",
        score=0.91,
    )
    pub_rec = await _persist_and_publish_revision(
        v1_env,
        signals=[sig],
        processing_time=v1_env.last_seen_at,
        desired_state=CorrelationWindowState.FINALIZED,
    )
    pin_rec, _ = _build_delivery_pin_and_descriptor(v1_env, published=pub_rec)
    policy = _pinned_rca_policy()
    req_rec = RCAContextAssemblyRequest(
        raw_handoff=serialize_phase5_handoff(pub_rec["publication"].handoff),
        expected_tenant_id=pin_rec.source.tenant_id,
        expected_environment=pin_rec.source.environment,
        expected_incident_id=pin_rec.source.incident_id,
        expected_revision=pin_rec.source.incident_revision,
        expected_revision_fingerprint=pin_rec.source.incident_revision_fingerprint,
        expected_handoff_fingerprint=pin_rec.source.handoff_fingerprint,
        expected_topology=v1_env.topology_ref,
        expected_blast_policy=_pinned_blast_policy(),
        execution=pin_rec.execution,
        policy=policy,
    )
    os_url, os_user, os_pass, os_auth = _os_config()
    async with httpx.AsyncClient(timeout=15.0, auth=os_auth) as client:
        real_asm = await assemble_rca_context(
            request=req_rec,
            providers=RCAContextProviders(
                topology=PinnedTopologySource(snapshot=v1_env.topology_snapshot),
                metrics=ScopedMetricReader(_vm_url(), client=client),
                logs=ScopedEvidenceReader(
                    os_url, user=os_user, password=os_pass, client=client
                ),
                changes=ScopedEvidenceReader(
                    os_url, user=os_user, password=os_pass, client=client
                ),
            ),
        )
    rca_input = real_asm.admitted.rca_input
    scope_binding = CallerScopeBinding(
        trusted_tenant_id=pin_rec.source.tenant_id,
        trusted_environment=pin_rec.source.environment,
        expected_incident_id=pin_rec.source.incident_id,
        expected_incident_revision=pin_rec.source.incident_revision,
        expected_incident_revision_fingerprint=pin_rec.source.incident_revision_fingerprint,
        expected_handoff_fingerprint=pin_rec.source.handoff_fingerprint,
    )
    rec_err = RCALifecycleExecutionError(
        "injected real-path recoverable provider outage",
        stage="CONTEXT",
        code=FailureCode.CONTEXT_FAILURE,
        recoverable=True,
    )

    async def _fail_context(_inp: Any) -> Any:
        raise rec_err

    async def _unused_compute(_comp_in: Any) -> Any:
        raise AssertionError("compute must not run when context assembly fails")

    obs_rec = RCAObserver(_enabled_cfg(), sync_sink=_bad_sync, async_sink=_bad_async)
    try:
        pers_svc = RCAPersistenceService(v1_env.runtime_sf, observer=obs_rec)
        rec_outcome = await pers_svc.execute_delivery_lifecycle(
            command=build_delivery_admission_command(
                publication_event_id=pub_rec["publication"].event_id,
                rca_input=rca_input,
            ),
            caller_scope=scope_binding,
            context_provider=_fail_context,
            analysis_computer=_unused_compute,
            lease_seconds=35,
            observer=obs_rec,
        )
    finally:
        await obs_rec.aclose(remaining_seconds=0.25)
    assert rec_outcome.outcome is LifecycleOutcome.RECOVERABLE_FAILURE_RECORDED
    assert rec_outcome.recorded_attempt is not None
    assert rec_outcome.failure is not None
    assert rec_outcome.failure.code is FailureCode.CONTEXT_FAILURE
    assert rec_outcome.failure.recoverable is True
    snap_rec = obs_rec.snapshot().value
    assert snap_rec is not None and snap_rec.cardinality_status == "COMPLETE"
    assert "SINK_FAILED" in snap_rec.loss_reason
    assert snap_rec.admitted_counts["lifecycle.execute_delivery_lifecycle"] == 1
    assert snap_rec.admitted_counts["persistence.claim_rca_request"] == 1
    assert (
        snap_rec.admitted_counts["persistence.record_recoverable_attempt_failure"] == 1
    )
    assert snap_rec.admitted_counts["persistence.commit_analysis_result"] == 0

    nonrec_err = RCALifecycleExecutionError(
        "injected real-path non-recoverable context error",
        stage="CONTEXT",
        code=FailureCode.CONTEXT_FAILURE,
        recoverable=False,
    )

    async def _fail_nonrec(_inp: Any) -> Any:
        raise nonrec_err

    obs_nonrec = RCAObserver(_enabled_cfg(), sync_sink=_bad_sync, async_sink=_bad_async)
    try:
        pers_nonrec = RCAPersistenceService(v1_env.runtime_sf, observer=obs_nonrec)
        with pytest.raises(RCALifecycleExecutionError) as caught_nonrec:
            await pers_nonrec.execute_delivery_lifecycle(
                command=build_delivery_admission_command(
                    publication_event_id=pub_rec["publication"].event_id,
                    rca_input=rca_input,
                ),
                caller_scope=scope_binding,
                context_provider=_fail_nonrec,
                analysis_computer=_unused_compute,
                lease_seconds=35,
                observer=obs_nonrec,
            )
    finally:
        await obs_nonrec.aclose(remaining_seconds=0.25)
    assert caught_nonrec.value is nonrec_err
    snap_nonrec = obs_nonrec.snapshot().value
    assert snap_nonrec is not None and snap_nonrec.cardinality_status == "COMPLETE"
    assert "SINK_FAILED" in snap_nonrec.loss_reason

    await _wait_observer_registry_clean()
    _write_v1_evidence(
        "05b_real_recoverable_read_denial_and_sink_faults",
        {
            "read_digests_parity": digests_ok == digests_none == digests_fault,
            "read_counts_healthy": _nonzero(snap_read_ok.admitted_counts),
            "read_counts_sink_fault": _nonzero(snap_read_fault.admitted_counts),
            "read_fault_loss_reason": list(snap_read_fault.loss_reason),
            "rls_denial_counts": _nonzero(snap_deny.admitted_counts),
            "rls_denial_failure_code": snap_deny.failures[0].failure_code,
            "recoverable_failure_outcome": rec_outcome.outcome.value,
            "recoverable_failure_counts": _nonzero(snap_rec.admitted_counts),
            "recoverable_failure_loss_reason": list(snap_rec.loss_reason),
            "nonrecoverable_error_identity_preserved": caught_nonrec.value
            is nonrec_err,
            "nonrecoverable_loss_reason": list(snap_nonrec.loss_reason),
        },
    )


async def test_v1_repeated_development_reproducibility_ledger_and_real_monotonic_timings(
    v1_env: _I1LiveEnvironment,
) -> None:
    """Repeated pinned development fixtures yield closed MATCH RCAReproducibilityLedger artifacts."""
    analysis_id: UUID = v1_env.records["f513_48_analysis_id"]
    request_id: UUID = v1_env.records["f513_48_request_id"]
    pin = v1_env.records["f513_48_pin"]
    source = v1_env.records["f513_48_source"]
    scope = CallerScopeBinding(
        trusted_tenant_id=source.tenant_id,
        trusted_environment=source.environment,
        expected_incident_id=source.incident_id,
        expected_incident_revision=source.incident_revision,
        expected_incident_revision_fingerprint=source.incident_revision_fingerprint,
        expected_handoff_fingerprint=source.handoff_fingerprint,
    )

    async with v1_env.runtime_sf() as session, session.begin():
        repo = SqlAlchemyRCARepository(session, v1_env.tenant_id)
        await repo.verify_runtime_role_and_isolation()
        await repo.bind_tenant_context()
        req_rec = await repo.load_request(request_id=request_id, caller_scope=scope)
        an_rec = await repo.load_analysis(analysis_id=analysis_id, caller_scope=scope)
        assert req_rec is not None and an_rec is not None
        assert req_rec.bound_context_fingerprint is not None
        ctx_rec = await repo.load_context_snapshot(
            incident_id=source.incident_id,
            incident_revision=source.incident_revision,
            context_fingerprint=req_rec.bound_context_fingerprint,
            caller_scope=scope,
        )
        assert ctx_rec is not None
        assembly_fp = await session.scalar(
            select(RCARuntimeCheckpointRecord.assembly_fingerprint).where(
                RCARuntimeCheckpointRecord.tenant_id == source.tenant_id,
                RCARuntimeCheckpointRecord.request_id == request_id,
            )
        )
        assert assembly_fp is not None
        cp_pins = RuntimeCheckpointPins(
            request_id,
            source,
            req_rec.bound_context_fingerprint,
            assembly_fp,
            req_rec.rca_input.execution,
            pin.wire,
        )
        cp_repo = SqlAlchemyRuntimeCheckpointRepository(
            session, v1_env.tenant_id, expected=cp_pins
        )
        checkpoint = await cp_repo.load_runtime_checkpoint(
            request_id=request_id, caller_scope=scope
        )
        assert checkpoint is not None

    restored_assembly = restore_runtime_checkpoint(checkpoint, expected=cp_pins)
    req_for_compute = req_rec.model_copy(
        update={"request_state": RequestState.ANALYSIS_LINKED}
    )
    comp_input = AnalysisComputationInput(
        request=req_for_compute,
        analysis_registration=an_rec,
        bound_context=ctx_rec,
    )

    arms: list[dict[str, Any]] = []
    for side in ("left", "right"):
        obs = RCAObserver(_enabled_cfg())
        started_utc = _utc_now_str()
        t0 = time.monotonic_ns()
        try:
            comp_out = compute_analysis(
                comp_input,
                checkpoint=checkpoint,
                expected=cp_pins,
                executed_source_bundle_sha256=v1_env.source_bundle_sha256,
                observer=obs,
            )
            elapsed_ns = time.monotonic_ns() - t0
            ended_utc = _utc_now_str()
        finally:
            await obs.aclose(remaining_seconds=0.2)
        snap = obs.snapshot().value
        assert snap is not None and snap.cardinality_status == "COMPLETE"
        snap_bytes = serialize_observation_contract(snap)
        _write_v1_blob("reproducibility", f"{side}_retained_snapshot.json", snap_bytes)

        phase6 = build_phase6_handoff(
            analysis=comp_out.analysis,
            build_context=Phase6HandoffBuildContext(
                trusted_tenant_id=v1_env.tenant_id,
                trusted_environment=ENVIRONMENT_NAME,
                authoritative_incident_revision=source.incident_revision,
                is_current=True,
            ),
        )
        phase6_bytes = serialize_phase6_handoff(phase6)
        analysis_bytes = serialize_rca_contract(comp_out.analysis)
        context_bytes = serialize_rca_contract(ctx_rec.context)

        arms.append(
            {
                "side": side,
                "snap": snap,
                "snap_bytes": snap_bytes,
                "started_utc": started_utc,
                "ended_utc": ended_utc,
                "elapsed_ns": elapsed_ns,
                "analysis": comp_out.analysis,
                "analysis_bytes": analysis_bytes,
                "context_bytes": context_bytes,
                "phase6_bytes": phase6_bytes,
                "phase6_fp": compute_phase6_fingerprint(phase6),
            }
        )

    left, right = arms[0], arms[1]
    assert left["analysis_bytes"] == right["analysis_bytes"]
    assert left["phase6_bytes"] == right["phase6_bytes"]
    assert left["analysis"].result_fingerprint == right["analysis"].result_fingerprint
    assert left["elapsed_ns"] > 0 and right["elapsed_ns"] > 0

    def _avail(val: Any) -> dict[str, Any]:
        return {"value": val, "reason": None}

    input_hash = _sha256_bytes(serialize_rca_contract(req_rec.rca_input))
    source_receipt_sha = _sha256_bytes(
        json.dumps(
            {
                "source_bundle_sha256": v1_env.source_bundle_sha256,
                "code_revision": CODE_REVISION,
                "poetry_lock_sha256": _poetry_lock_sha256(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    )
    checkpoint_manifest_sha = _sha256_bytes(checkpoint.checkpoint_bytes)

    def _side_pins(arm: dict[str, Any]) -> dict[str, Any]:
        snap: oc.RCAObserverSnapshot = arm["snap"]
        return {
            "input": {
                "tenant_id": _avail(str(source.tenant_id)),
                "environment": _avail(source.environment),
                "incident_id": _avail(str(source.incident_id)),
                "incident_revision": _avail(source.incident_revision),
                "handoff_fingerprint": _avail(source.handoff_fingerprint),
                "input_fingerprint": _avail(input_hash),
                "incident_revision_fingerprint": _avail(
                    source.incident_revision_fingerprint
                ),
                "runtime_package_manifest_sha256": _avail(checkpoint_manifest_sha),
            },
            "context": {
                "admitted_context_fingerprint": _avail(
                    restored_assembly.admitted.admitted_context_fingerprint
                ),
                "context_fingerprint": _avail(ctx_rec.context_fingerprint),
                "topology_fingerprint": _avail(source.topology.snapshot_fingerprint),
                "topology_id": _avail(str(source.topology.topology_id)),
                "topology_version": _avail(source.topology.topology_version),
            },
            "config": {
                "policy_version": _avail(pin.execution.policy_version),
                "policy_fingerprint": _avail(pin.execution.policy_fingerprint),
                "algorithm_version": _avail(pin.execution.algorithm_version),
            },
            "code": {
                "code_revision": _avail(CODE_REVISION),
                "executed_source_bundle_sha256": _avail(v1_env.source_bundle_sha256),
            },
            "dependency": {
                "python_version": _avail(_python_version_tag()),
                "poetry_lock_sha256": _avail(_poetry_lock_sha256()),
            },
            "output": {
                "context_payload_sha256": _avail(_sha256_bytes(arm["context_bytes"])),
                "analysis_payload_sha256": _avail(_sha256_bytes(arm["analysis_bytes"])),
                "result_fingerprint": _avail(arm["analysis"].result_fingerprint),
                "phase6_eligible": _avail(True),
                "phase6_payload_sha256": _avail(_sha256_bytes(arm["phase6_bytes"])),
                "phase6_fingerprint": _avail(arm["phase6_fp"]),
            },
            "volatile": {
                "snapshot": _avail(
                    {
                        "artifact_key": f"{arm['side']}_snapshot",
                        "artifact_sha256": _sha256_bytes(arm["snap_bytes"]),
                        "artifact_bytes": len(arm["snap_bytes"]),
                        "collector_id": snap.collector_id,
                        "process_local_clock_id": snap.process_local_clock_id,
                        "cardinality_status": snap.cardinality_status,
                    }
                ),
                "assembly_diagnostic_sha256": {
                    "value": None,
                    "reason": "not_applicable",
                },
                "capture_started_utc": _avail(arm["started_utc"]),
                "capture_ended_utc": _avail(arm["ended_utc"]),
                "measured_scope_ns": _avail(arm["elapsed_ns"]),
                "source_receipt_sha256": _avail(source_receipt_sha),
            },
            "counts": {k: _avail(v) for k, v in snap.admitted_counts.items()},
            "cleanup": {
                "expected_started": _avail(0),
                "matched_owners": _avail(0),
                "completed": _avail(0),
                "pending": _avail(0),
                "status": "COMPLETE",
            },
        }

    l_pins, r_pins = _side_pins(left), _side_pins(right)
    ledger = RCAReproducibilityLedger.model_validate(
        {
            "schema_version": "rca-reproducibility/1.0",
            "comparison_id": str(uuid4()),
            "comparison_mode": "RETAINED_CHECKPOINT",
            "input_pins": {"left": l_pins["input"], "right": r_pins["input"]},
            "context_pins": {"left": l_pins["context"], "right": r_pins["context"]},
            "config_pins": {"left": l_pins["config"], "right": r_pins["config"]},
            "code_pins": {"left": l_pins["code"], "right": r_pins["code"]},
            "dependency_pins": {
                "left": l_pins["dependency"],
                "right": r_pins["dependency"],
            },
            "semantic_output_pins": {
                "left": l_pins["output"],
                "right": r_pins["output"],
            },
            "volatile_observations": {
                "left": l_pins["volatile"],
                "right": r_pins["volatile"],
            },
            "operation_cardinalities": {
                "left": l_pins["counts"],
                "right": r_pins["counts"],
                "expected_relation": "EQUAL",
                "fixture_id": "V1-RETAINED-CHECKPOINT-REPRO",
                "status": "MATCH",
            },
            "cleanup_summary": {
                "left": l_pins["cleanup"],
                "right": r_pins["cleanup"],
            },
            "comparison_status": "MATCH",
            "unavailable_reason": "NONE",
        }
    )
    raw_ledger = serialize_observation_contract(ledger)
    roundtripped = deserialize_observation_contract(
        raw_ledger, RCAReproducibilityLedger
    )
    assert roundtripped.comparison_status == "MATCH"
    assert roundtripped.unavailable_reason == "NONE"

    os_url, os_user, os_pass, os_auth = _os_config()
    policy = _pinned_rca_policy()
    live_req = _build_handoff_admission_request(
        v1_env, incident_id=uuid4(), policy=policy
    )
    neo = _neo4j_params()

    live_fps: list[str] = []
    live_elapsed: list[int] = []
    for _ in range(2):
        obs_live = RCAObserver(_enabled_cfg())
        neo_prov = Neo4jTopologyProvider(
            uri=neo["uri"],
            username=neo["user"],
            password=neo["password"],
            database=neo["database"],
            timeout_seconds=10.0,
            topology_id=v1_env.topology_id,
            topology_version=v1_env.topology_version,
        )
        try:
            async with httpx.AsyncClient(timeout=15.0, auth=os_auth) as client:
                asm = await assemble_rca_context(
                    request=live_req,
                    providers=RCAContextProviders(
                        topology=PinnedTopologySource(provider=neo_prov),
                        metrics=ScopedMetricReader(_vm_url(), client=client),
                        logs=ScopedEvidenceReader(
                            os_url, user=os_user, password=os_pass, client=client
                        ),
                        changes=ScopedEvidenceReader(
                            os_url, user=os_user, password=os_pass, client=client
                        ),
                    ),
                    observer=obs_live,
                )
        finally:
            await neo_prov.close()
            await obs_live.aclose(remaining_seconds=0.2)
        lsnap = obs_live.snapshot().value
        assert lsnap is not None and lsnap.cardinality_status == "COMPLETE"
        assert lsnap.admitted_counts["context.topology_read"] == 1
        assert lsnap.admitted_counts["provider.metrics_read"] == 1
        assert lsnap.admitted_counts["provider.evidence_read"] == 1
        asm_op = next(
            op for op in lsnap.operations if op.operation == "context.assembly"
        )
        assert asm_op.elapsed_ns > 0
        assert serialize_context_assembly_result(asm)
        live_fps.append(asm.context.context_fingerprint)
        live_elapsed.append(asm_op.elapsed_ns)

    assert live_fps[0] == live_fps[1]
    await _wait_observer_registry_clean()
    _write_v1_evidence(
        "06_reproducibility_ledgers",
        {
            "retained_checkpoint_ledger": json.loads(raw_ledger.decode("utf-8")),
            "live_reassembly_context_fingerprints": live_fps,
            "live_reassembly_elapsed_ns": live_elapsed,
            "live_reassembly_match": live_fps[0] == live_fps[1],
        },
    )


async def test_v1_r1_source_journal_and_ipc_loss_rejection_controls(
    v1_env: _I1LiveEnvironment,
) -> None:
    """IR513-V1-02 rejection controls: missing/truncated/tampered/duplicate journals, PID drift, attempt tamper, IPC without source trace."""
    orig_run = v1_env.records["f513_48_healthy_orig_run"]
    snaps = v1_env.records["f513_48_healthy_snapshots"]
    ipc_run = v1_env.records["f513_51_ipc_run"]
    ipc_snap = v1_env.records["f513_51_parent_snap"]

    child_entries = copy.deepcopy(orig_run["child_entries"])
    parent_entries = copy.deepcopy(orig_run["parent_entries"])
    launched_pid: int = orig_run["launched_pid"]
    controls: dict[str, dict[str, Any]] = {}

    # 1. Missing child journal on F513-51 IPC loss -> SOURCE_JOURNAL_INCOMPLETE, blocks exact qualification.
    with pytest.raises(SourceJournalVerificationError) as caught_missing:
        _reconcile_delivery_journal_and_observer(
            fixture_id="F513-51",
            child_entries=None,
            parent_entries=ipc_run["parent_entries"],
            expected_child_pid=ipc_run["launched_pid"],
            delivery_kind="original",
            expected_child_exact=F513_ORIGINAL_CHILD_EXACT,
            zero_reachable_keys=F513_48_ZERO_KEYS,
            child_snapshot=None,
            parent_snapshot=ipc_snap,
            expect_observer_enabled=True,
            expect_ipc_lost=True,
        )
    assert caught_missing.value.status == "INCOMPLETE"
    assert caught_missing.value.reason == "SOURCE_JOURNAL_INCOMPLETE"
    assert len(caught_missing.value.unavailable_operations) >= len(
        F513_ORIGINAL_CHILD_EXACT
    )
    controls["ipc_loss_missing_source_journal"] = {
        "rejected": True,
        "status": caught_missing.value.status,
        "reason": caught_missing.value.reason,
        "unavailable_count": len(caught_missing.value.unavailable_operations),
    }

    # 2. Truncated journal (missing CAPTURE_END).
    with pytest.raises(SourceJournalVerificationError) as caught_trunc:
        _reconcile_delivery_journal_and_observer(
            fixture_id="F513-48",
            child_entries=child_entries[:-1],
            parent_entries=parent_entries,
            expected_child_pid=launched_pid,
            delivery_kind="original",
            expected_child_exact=F513_ORIGINAL_CHILD_EXACT,
            zero_reachable_keys=F513_48_ZERO_KEYS,
            child_snapshot=snaps["orig_child"],
            parent_snapshot=snaps["parent"],
            expect_observer_enabled=True,
        )
    controls["truncated_missing_capture_end"] = {
        "rejected": True,
        "reason": caught_trunc.value.reason,
    }

    # 3. Sequence gap tampering.
    seq_gap = copy.deepcopy(child_entries)
    seq_gap[2]["sequence"] = 999
    with pytest.raises(SourceJournalVerificationError) as caught_gap:
        _reconcile_delivery_journal_and_observer(
            fixture_id="F513-48",
            child_entries=seq_gap,
            parent_entries=parent_entries,
            expected_child_pid=launched_pid,
            delivery_kind="original",
            expected_child_exact=F513_ORIGINAL_CHILD_EXACT,
            zero_reachable_keys=F513_48_ZERO_KEYS,
            child_snapshot=snaps["orig_child"],
            parent_snapshot=snaps["parent"],
            expect_observer_enabled=True,
        )
    controls["sequence_gap"] = {"rejected": True, "reason": caught_gap.value.reason}

    # 4. Duplicate harness_entry_token tampering.
    dup_entries = copy.deepcopy(child_entries)
    dup_row = copy.deepcopy(dup_entries[1])
    dup_entries.insert(2, dup_row)
    for idx, row in enumerate(dup_entries, start=1):
        row["sequence"] = idx
    with pytest.raises(SourceJournalVerificationError) as caught_dup:
        _reconcile_delivery_journal_and_observer(
            fixture_id="F513-48",
            child_entries=dup_entries,
            parent_entries=parent_entries,
            expected_child_pid=launched_pid,
            delivery_kind="original",
            expected_child_exact=F513_ORIGINAL_CHILD_EXACT,
            zero_reachable_keys=F513_48_ZERO_KEYS,
            child_snapshot=snaps["orig_child"],
            parent_snapshot=snaps["parent"],
            expect_observer_enabled=True,
        )
    controls["duplicate_entry_token"] = {
        "rejected": True,
        "reason": caught_dup.value.reason,
    }

    # 5. Child PID mismatch vs launched PID.
    with pytest.raises(SourceJournalVerificationError) as caught_pid:
        _reconcile_delivery_journal_and_observer(
            fixture_id="F513-48",
            child_entries=child_entries,
            parent_entries=parent_entries,
            expected_child_pid=launched_pid + 77777,
            delivery_kind="original",
            expected_child_exact=F513_ORIGINAL_CHILD_EXACT,
            zero_reachable_keys=F513_48_ZERO_KEYS,
            child_snapshot=snaps["orig_child"],
            parent_snapshot=snaps["parent"],
            expect_observer_enabled=True,
        )
    controls["child_pid_mismatch"] = {
        "rejected": True,
        "reason": caught_pid.value.reason,
    }

    # 6. Provider attempt tampering: (4000, 999) and (1, 1) against real journal (4, 1) MUST REJECT!
    for label, (m_att, e_att) in (
        ("provider_attempts_4000_999", (4000, 999)),
        ("provider_attempts_1_1", (1, 1)),
    ):
        mut_counts = dict(snaps["orig_child"].admitted_counts)
        mut_counts["provider.metric_attempt"] = m_att
        mut_counts["provider.evidence_attempt"] = e_att
        mut_child_snap = snaps["orig_child"].model_copy(
            update={"admitted_counts": mut_counts}
        )
        with pytest.raises(SourceJournalVerificationError) as caught_att:
            _reconcile_delivery_journal_and_observer(
                fixture_id="F513-48",
                child_entries=child_entries,
                parent_entries=parent_entries,
                expected_child_pid=launched_pid,
                delivery_kind="original",
                expected_child_exact=F513_ORIGINAL_CHILD_EXACT,
                zero_reachable_keys=F513_48_ZERO_KEYS,
                child_snapshot=mut_child_snap,
                parent_snapshot=snaps["parent"],
                expect_observer_enabled=True,
            )
        assert caught_att.value.reason == "OBSERVER_SOURCE_COUNT_MISMATCH"
        controls[label] = {
            "rejected": True,
            "mutated_pair": [m_att, e_att],
            "reason": caught_att.value.reason,
        }

    _write_v1_evidence("06b_source_journal_rejection_controls", controls)


async def test_v1_r1_semantic_parity_changed_result_mutation_controls(
    v1_env: _I1LiveEnvironment,
) -> None:
    """IR513-V1-03 mutation controls: replacing any semantic digest/ID across equivalent sink arms MUST REJECT."""
    baseline = v1_env.records["f513_48_baseline_semantic_bundle"]
    sync_bundle = v1_env.records["f513_48_sync_fault_semantic_bundle"]
    async_bundle = v1_env.records["f513_48_async_fault_semantic_bundle"]

    # Sanity: unmutated equivalent arms pass.
    _assert_equivalent_arm_semantic_parity(baseline, sync_bundle)
    _assert_equivalent_arm_semantic_parity(baseline, async_bundle)

    mutations = (
        ("result_fingerprint", "f" * 64),
        ("context_fingerprint", "e" * 64),
        ("canonical_analysis_sha256", "d" * 64),
        ("canonical_context_sha256", "c" * 64),
        ("canonical_phase6_sha256", "b" * 64),
        ("phase6_handoff_fingerprint", "a" * 64),
        ("semantic_read_views_sha256", "9" * 64),
        ("pg_semantic_rows_sha256", "8" * 64),
        ("analysis_id", str(uuid4())),
    )
    results: dict[str, dict[str, Any]] = {}
    for field_name, bogus_val in mutations:
        mutated = copy.deepcopy(sync_bundle)
        assert mutated["semantic"][field_name] != bogus_val
        mutated["semantic"][field_name] = bogus_val
        with pytest.raises(SemanticParityVerificationError) as caught:
            _assert_equivalent_arm_semantic_parity(baseline, mutated)
        assert field_name in str(caught.value)
        results[field_name] = {"rejected": True, "mutated_field": field_name}

    _write_v1_evidence("06c_semantic_parity_mutation_controls", results)
