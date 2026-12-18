"""Bounded execution, truth-boundary controls, and raw capture harness for Task 5.12-E1.

Implements serial, isolated-process execution for both:
- Track A (isolated RCA cases and development qualification cases), and
- Track B (actual retained Phase 4 upstream incident outputs, preserving all
  emitted incident revisions and zero-emission absence/upstream-failure cases).

Strict separation guarantees:
- This module NEVER imports ``app.rca.fixtures`` or any truth sidecar at module
  scope, and the worker execution path (``execute_runtime_trial``) never opens
  truth files, never imports truth loaders, and rejects any forbidden truth
  keys, oracle metadata, simulator fault-control markers, or credentials.
- No metric calculation, figure rendering, report generation, or official
  held-out benchmark execution occurs here.
"""

# Exact type checks reject bool-as-int and forged subclasses.
# ruff: noqa: E721

from __future__ import annotations

import asyncio
import base64
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from fractions import Fraction
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Annotated, Any, Literal, Self, cast
from uuid import NAMESPACE_DNS, UUID, uuid4, uuid5

from pydantic import Field, model_validator

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    BlastRadiusPolicy,
    _canonical_bytes,
    _decode_object,
)
from app.correlation.handoff import (
    Phase5InvestigationHandoff,
    build_phase5_handoff,
    decode_phase5_handoff_structural,
    serialize_phase5_handoff,
)
from app.correlation.models import (
    SUPPORTED_INCIDENT_SCHEMA_VERSION,
    SUPPORTED_INCIDENT_SEVERITY_POLICY_VERSION,
    CorrelationWindowState,
    IncidentAggregate,
    IncidentSignalReference,
    IncidentStatus,
    TopologySnapshotReference,
)
from app.correlation.topology import (
    SUPPORTED_TOPOLOGY_SCHEMA_VERSION,
    DirectedTopologyEdge,
    TopologyServiceNode,
    TopologySnapshot,
    TopologyVersion,
    TraversalDirection,
    compute_snapshot_fingerprint,
)
from app.rca import evaluation as ev
from app.rca.candidates import (
    RCACandidateGenerationError,
    RCACandidateLimitError,
    generate_candidates_from_assembly,
    serialize_candidate_generation_result,
)
from app.rca.config import (
    CauseCategory,
    RCAPolicyConfig,
    RCAProviderId,
    SymptomCategory,
    build_ablation_rca_policies,
    compute_policy_fingerprint,
    contains_unsafe_rca_text,
    find_forbidden_truth_keys,
    is_forbidden_simulator_marker,
    validate_rca_policy_before_dispatch,
)
from app.rca.context import (
    PinnedTopologySource,
    RCAContextAdmissionRequest,
    RCAContextAssemblyError,
    RCAContextAssemblyResult,
    RCAContextLimitError,
    RCAProviderDiagnostic,
    admit_rca_handoff_and_graph,
    serialize_context_assembly_result,
)
from app.rca.errors import RCAContractError, RCALimitError
from app.rca.explanation import (
    ExplanationSourcePins,
    RCAExplanationError,
    RCAExplanationLimitError,
    build_hypothesis_explanations,
    serialize_explanation_contract,
    validate_hypothesis_explanations,
)
from app.rca.handoff import (
    Phase6HandoffBuildContext,
    RCAPhase6HandoffIneligibleError,
    build_phase6_handoff,
)
from app.rca.identity import (
    compute_context_fingerprint,
    compute_result_fingerprint,
    derive_analysis_id,
)
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    UTC,
    AnalysisStatus,
    CanonicalUUID,
    Contract,
    EvidenceItem,
    ExecutionPins,
    FailureCode,
    Fingerprint,
    Identifier,
    MissingReason,
    ProviderCoverage,
    RCAAnalysis,
    RCAAnalysisIdentity,
    RCAContextSnapshot,
    RCAFailure,
)
from app.rca.ranking import (
    RCARankingError,
    RCARankingLimitError,
    rank_hypotheses,
    serialize_ranking_decision,
)
from app.rca.read_contracts import PHASE6_ELIGIBLE_STATUSES
from app.rca.runtime import measure_source_bundle
from app.rca.scoring import (
    RCAScoringError,
    RCAScoringLimitError,
    score_candidates_from_assembly,
    serialize_scoring_result,
)
from app.rca.serialization import serialize_rca_contract
from app.simulator.interfaces import DependencyType, ServiceType
from app.simulator.workload.deterministic import derive_child_seed
from app.telemetry.schemas import EventSeverity

# ============================================================================
# FROZEN CONSTANTS & BOUNDED ERROR TYPES
# ============================================================================

REFERENCE_EPOCH_UTC: datetime = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
EVAL_RUNTIME_NAMESPACE: UUID = uuid5(
    NAMESPACE_DNS, "aegisops.rca.evaluation-runtime/v1"
)
EVAL_TENANT_ID: UUID = uuid5(EVAL_RUNTIME_NAMESPACE, "tenant")
EVAL_ENVIRONMENT: str = "evaluation"
ALGORITHM_VERSION: str = "rca-v1/1.0"

ORIGINAL_PHASE4_RAW_RELATIVE_PATH: str = (
    "outputs/Task_4.11-V1-official-package/raw_outcomes.json"
)
ORIGINAL_PHASE4_RAW_BYTES: int = 22_879_693
ORIGINAL_PHASE4_RAW_SHA256: str = (
    "1580c2bb77f604e5fd2fb0ab0a38b7b594d9710e7d39ecf61b8beac5103f0821"
)

WORKER_REQUEST_SCHEMA_VERSION: Literal["rca-evaluation-worker-request/1.0"] = (
    "rca-evaluation-worker-request/1.0"
)
WORKER_RESULT_SCHEMA_VERSION: Literal["rca-evaluation-worker-result/1.0"] = (
    "rca-evaluation-worker-result/1.0"
)
QUALIFICATION_RAW_SCHEMA_VERSION: Literal["rca-evaluation-qualification-raw/1.0"] = (
    "rca-evaluation-qualification-raw/1.0"
)

DEFAULT_CHILD_WORK_SECONDS: float = 30.0
DEFAULT_CHILD_CLEANUP_RESERVED_SECONDS: float = 5.0
DEFAULT_CHILD_TOTAL_MAX_SECONDS: float = 60.0
DEFAULT_MAX_STDOUT_BYTES: int = 1_048_576
DEFAULT_MAX_STDERR_BYTES: int = 1_048_576
DEFAULT_MAX_PAYLOAD_BLOB_BYTES: int = 16_777_216
DEFAULT_MAX_RAW_RECORD_BYTES: int = 131_072
DEFAULT_MAX_PACKAGE_FILES: int = 16_384
DEFAULT_MAX_PACKAGE_BYTES: int = 17_179_869_184
DEFAULT_MAX_PARENT_ROWS: int = 3_000
DEFAULT_AUTOMATIC_RETRIES: Literal[0] = 0

_FORBIDDEN_DISPATCH_TEXT_RE = re.compile(
    r"(?i)(?:"
    r"\bfault[_-]?inject(?:ed|ion)?\b"
    r"|\bfault[_-]?recover(?:ed|y)?\b"
    r"|\bscenario[_-]?start(?:ed)?\b"
    r"|\bscenario[_-]?complet(?:ed)?\b"
    r"|\bexpected[_-]?root[_-]?cause\b"
    r"|\bexpected[_-]?oracle\b"
    r"|\btruth[_-]?(?:dev|cal|eval_isolated|eval_upstream|groups|causes|sidecar)\b"
    r"|\bqualification[_-]?controls\b"
    r"|\boracle[_-]?provenance\b"
    r"|\binjected[_-]?fault\b"
    r"|\bground[_-]?truth\b"
    r")"
)
_EXTRA_FORBIDDEN_KEYS: frozenset[str] = frozenset(
    {
        "truth",
        "truth_status",
        "truth_kind",
        "truth_causes",
        "truth_file",
        "truth_path",
        "truth_sidecar",
        "expected_oracle",
        "expected_oracle_baseline",
        "expected_oracle_with_changes",
        "expected_status",
        "expected_status_baseline",
        "expected_status_with_changes",
        "expected_rank1_service",
        "expected_rank1_cause",
        "expected_rank1_score",
        "expected_root_cause_catalogue_text",
        "oracle_provenance",
        "fault_injection",
        "fault_injection_instructions",
        "fault_instance_id",
        "leakage_group_id",
        "inject_fault",
        "inject_delay",
        "inject_crash",
    }
)
_SENSITIVE_ARGV_FLAGS: frozenset[str] = frozenset(
    {"--password", "--token", "--secret", "--dsn"}
)
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

QualificationPartition = Literal[
    "development",
    "qualification_fault_controls",
    "qualification_upstream_phase4",
]
TrackKind = Literal["isolated", "upstream_phase4"]


class EvaluationRuntimeError(RCAContractError):
    """Bounded harness runtime failure; never exposes raw secrets or tracebacks."""


class TruthBoundaryViolationError(EvaluationRuntimeError):
    """Raised whenever truth sidecars, oracle metadata, or fault instructions cross boundary."""


class CleanupVerificationError(EvaluationRuntimeError):
    """Raised when child cleanup/join verification fails, blocking subsequent trials."""


class SourceMutationError(EvaluationRuntimeError):
    """Raised when observed source file hashes mutate during trial execution."""


# ============================================================================
# CANONICAL JSON & BOUNDED HELPERS
# ============================================================================


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _decode_strict_json_object(raw: bytes, cap: int) -> dict[str, Any]:
    def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, val in items:
            if key in out:
                raise ValueError("Duplicate JSON key")
            out[key] = val
        return out

    if type(raw) is not bytes or len(raw) > cap:
        raise ValueError("Bounded UTF-8 JSON bytes required")
    parsed = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Non-finite JSON")),
    )
    if type(parsed) is not dict:
        raise ValueError("JSON object required")
    return parsed


def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _reject_negative_zero(value: float | None) -> None:
    if value is not None and value == 0.0 and math.copysign(1.0, value) < 0.0:
        raise ValueError("Negative zero float is not canonical")


def _ordered_unique(
    values: tuple[Any, ...], key: Callable[[Any], Any] = str
) -> tuple[Any, ...]:
    keys = [key(v) for v in values]
    if len(keys) != len(set(keys)):
        raise ValueError("Duplicate canonical key")
    return tuple(sorted(values, key=key))


def redact_argv(argv: Sequence[str]) -> tuple[str, ...]:
    """Produce portable, single-line, credential-redacted argv for ProcessCapture."""
    out: list[str] = []
    redact_next = False
    for raw_arg in argv:
        if type(raw_arg) is not str:
            raise EvaluationRuntimeError("Process argv entries must be strings")
        arg = raw_arg.strip()
        if not arg or any(ord(c) < 32 or ord(c) == 127 for c in arg):
            raise EvaluationRuntimeError("Unsafe control character in argv")
        if redact_next:
            out.append("<redacted>")
            redact_next = False
            continue
        lower = arg.lower()
        if lower in _SENSITIVE_ARGV_FLAGS:
            out.append(arg)
            redact_next = True
            continue
        if re.search(
            r"(?i)(?:password|token|secret|dsn)=|://[^/@\s]*:[^/@\s]*@|bearer\s+|sk-[a-z0-9]{12}",
            arg,
        ):
            if "=" in arg:
                prefix, _ = arg.split("=", 1)
                out.append(f"{prefix}=<redacted>")
            else:
                out.append("<redacted>")
            continue
        out.append(arg[:512])
    if redact_next:
        out.append("<redacted>")
    return tuple(out)


def assert_truth_free_dispatch_payload(
    raw_bytes: bytes,
    *,
    max_bytes: int = ev.MAX_EVALUATION_BYTES,
) -> dict[str, Any]:
    """Fail-closed truth-boundary guard run by BOTH coordinator and worker.

    Rejects duplicate keys, non-finite numbers, forbidden truth keys,
    oracle fields, simulator fault-control markers, masquerade tokens,
    and unsafe credential/traceback text anywhere in the dispatched bytes.
    """
    try:
        parsed = _decode_strict_json_object(raw_bytes, max_bytes)
    except Exception as exc:
        raise TruthBoundaryViolationError(
            "Invalid or oversized runtime dispatch payload"
        ) from exc

    forbidden = find_forbidden_truth_keys(parsed)
    if forbidden:
        raise TruthBoundaryViolationError(
            f"Forbidden truth key in runtime dispatch payload: {', '.join(forbidden)}"
        )

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                if type(key) is not str:
                    raise TruthBoundaryViolationError("Non-string object key rejected")
                key_norm = key.strip().lower()
                if key_norm in _EXTRA_FORBIDDEN_KEYS:
                    raise TruthBoundaryViolationError(
                        f"Forbidden truth/control key in runtime payload: {key}"
                    )
                if (
                    key_norm in ("marker", "marker_name", "category")
                    and isinstance(val, str)
                    and is_forbidden_simulator_marker(val)
                ):
                    raise TruthBoundaryViolationError(
                        f"Forbidden simulator marker in runtime payload: {val}"
                    )
                _walk(val, f"{path}.{key}")
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")
        elif isinstance(node, str):
            # Base64 handoff payload is verified structurally after decode, not regex-scanned as prose.
            if path.endswith(".raw_handoff_b64"):
                return
            if is_forbidden_simulator_marker(node):
                raise TruthBoundaryViolationError(
                    f"Forbidden simulator marker value in runtime payload at {path}"
                )
            if _FORBIDDEN_DISPATCH_TEXT_RE.search(node) is not None:
                raise TruthBoundaryViolationError(
                    f"Forbidden truth/fault-control token in runtime payload at {path}"
                )
            if contains_unsafe_rca_text(node) is not None:
                raise TruthBoundaryViolationError(
                    f"Unsafe credential/traceback text in runtime payload at {path}"
                )

    _walk(parsed, "$")
    return parsed


# ============================================================================
# CLOSED WORKER DISPATCH & RESULT CONTRACTS (TRUTH-FREE)
# ============================================================================


@dataclass(frozen=True)
class ExecutionBudgets:
    """Bounded execution limits; automatic retries are strictly fixed to zero."""

    child_work_seconds: float = DEFAULT_CHILD_WORK_SECONDS
    child_cleanup_reserved_seconds: float = DEFAULT_CHILD_CLEANUP_RESERVED_SECONDS
    child_total_max_seconds: float = DEFAULT_CHILD_TOTAL_MAX_SECONDS
    max_stdout_bytes: int = DEFAULT_MAX_STDOUT_BYTES
    max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES
    max_payload_blob_bytes: int = DEFAULT_MAX_PAYLOAD_BLOB_BYTES
    max_raw_record_bytes: int = DEFAULT_MAX_RAW_RECORD_BYTES
    max_package_files: int = DEFAULT_MAX_PACKAGE_FILES
    max_package_bytes: int = DEFAULT_MAX_PACKAGE_BYTES
    max_parent_rows: int = DEFAULT_MAX_PARENT_ROWS
    automatic_retries: Literal[0] = DEFAULT_AUTOMATIC_RETRIES

    def __post_init__(self) -> None:
        if (
            self.automatic_retries != 0
            or self.child_work_seconds <= 0
            or self.child_work_seconds > DEFAULT_CHILD_WORK_SECONDS
            or self.child_cleanup_reserved_seconds <= 0
            or self.child_cleanup_reserved_seconds > DEFAULT_CHILD_TOTAL_MAX_SECONDS
            or self.child_total_max_seconds <= 0
            or self.child_total_max_seconds > DEFAULT_CHILD_TOTAL_MAX_SECONDS
            or self.child_work_seconds + self.child_cleanup_reserved_seconds
            > self.child_total_max_seconds
            or not 0 < self.max_stdout_bytes <= DEFAULT_MAX_STDOUT_BYTES
            or not 0 < self.max_stderr_bytes <= DEFAULT_MAX_STDERR_BYTES
            or not 0 < self.max_payload_blob_bytes <= DEFAULT_MAX_PAYLOAD_BLOB_BYTES
            or not 0 < self.max_raw_record_bytes <= DEFAULT_MAX_RAW_RECORD_BYTES
            or not 0 < self.max_package_files <= DEFAULT_MAX_PACKAGE_FILES
            or not 0 < self.max_package_bytes <= DEFAULT_MAX_PACKAGE_BYTES
            or not 0 < self.max_parent_rows <= DEFAULT_MAX_PARENT_ROWS
        ):
            raise EvaluationRuntimeError(
                "Execution budgets exceed frozen Task 5.12 bounds"
            )


class WorkerObservation(Contract):
    """Closed truth-free observation passed to worker processes."""

    observation_token: Identifier
    service_name: Identifier
    source: Literal["METRIC", "LOG", "OPERATIONAL_CHANGE"]
    provider: RCAProviderId
    category: SymptomCategory
    offset_seconds: Annotated[int, Field(strict=True, ge=-300, le=3600)]
    observed_value: Annotated[float, Field(strict=True, allow_inf_nan=False)] | None
    unit: Identifier | None
    missing_reason: MissingReason | None
    redacted: bool

    @model_validator(mode="after")
    def _validate(self) -> Self:
        _reject_negative_zero(self.observed_value)
        if self.observed_value is None:
            if self.missing_reason is None:
                raise ValueError("Missing observation requires missing_reason")
        elif self.missing_reason is not None or self.unit is None or self.redacted:
            raise ValueError(
                "Observed value requires unit and no missing/redacted flag"
            )
        if self.redacted != (self.missing_reason == MissingReason.REDACTED):
            raise ValueError("Redaction mirror mismatch")
        return self


class WorkerProviderState(Contract):
    provider: RCAProviderId
    available: bool
    reason: MissingReason | None
    truncated: bool
    watermark_offset_seconds: (
        Annotated[int, Field(strict=True, ge=-7200, le=3600)] | None
    ) = None

    @model_validator(mode="after")
    def _validate(self) -> Self:
        if self.available != (self.reason is None):
            raise ValueError("Provider availability/reason mismatch")
        return self


class WorkerTopologyNode(Contract):
    service_id: CanonicalUUID
    name: Identifier
    service_type: ServiceType


class WorkerTopologyEdge(Contract):
    upstream_service_id: CanonicalUUID
    downstream_service_id: CanonicalUUID
    dependency_type: DependencyType


class WorkerTopologyPayload(Contract):
    topology_key: Identifier
    topology_id: CanonicalUUID
    topology_version: Identifier
    snapshot_fingerprint: Fingerprint
    nodes: Annotated[
        tuple[WorkerTopologyNode, ...], Field(min_length=1, max_length=256)
    ]
    edges: Annotated[tuple[WorkerTopologyEdge, ...], Field(max_length=1024)]

    @model_validator(mode="after")
    def _verify_snapshot(self) -> Self:
        ordered_nodes = _ordered_unique(self.nodes, lambda n: str(n.service_id))
        ordered_edges = _ordered_unique(
            self.edges,
            lambda e: (
                str(e.upstream_service_id),
                str(e.downstream_service_id),
                e.dependency_type.value,
            ),
        )
        object.__setattr__(self, "nodes", ordered_nodes)
        object.__setattr__(self, "edges", ordered_edges)
        computed = compute_snapshot_fingerprint(
            SUPPORTED_TOPOLOGY_SCHEMA_VERSION,
            TopologyVersion(
                topology_id=self.topology_id,
                topology_version=self.topology_version,
            ),
            tuple(
                TopologyServiceNode(
                    service_id=n.service_id,
                    name=n.name,
                    service_type=n.service_type,
                )
                for n in ordered_nodes
            ),
            tuple(
                DirectedTopologyEdge(
                    upstream_service_id=e.upstream_service_id,
                    downstream_service_id=e.downstream_service_id,
                    dependency_type=e.dependency_type,
                )
                for e in ordered_edges
            ),
        )
        if computed != self.snapshot_fingerprint:
            raise ValueError("Worker topology snapshot_fingerprint mismatch")
        return self

    def to_snapshot(self) -> TopologySnapshot:
        return TopologySnapshot(
            schema_version=SUPPORTED_TOPOLOGY_SCHEMA_VERSION,
            version=TopologyVersion(
                topology_id=self.topology_id,
                topology_version=self.topology_version,
            ),
            nodes=tuple(
                TopologyServiceNode(
                    service_id=n.service_id,
                    name=n.name,
                    service_type=n.service_type,
                )
                for n in self.nodes
            ),
            edges=tuple(
                DirectedTopologyEdge(
                    upstream_service_id=e.upstream_service_id,
                    downstream_service_id=e.downstream_service_id,
                    dependency_type=e.dependency_type,
                )
                for e in self.edges
            ),
            snapshot_fingerprint=self.snapshot_fingerprint,
        )


class WorkerRuntimeCasePayload(Contract):
    """Truth-free runtime case payload dispatched to workers."""

    case_id: Identifier
    track: TrackKind
    topology_key: Identifier
    topology_captured_offset_seconds: Annotated[
        int, Field(strict=True, ge=-86400, le=3600)
    ]
    incident_started_offset_seconds: Annotated[int, Field(strict=True, ge=0, le=3600)]
    incident_last_seen_offset_seconds: Annotated[int, Field(strict=True, ge=0, le=3600)]
    member_services: Annotated[tuple[Identifier, ...], Field(max_length=64)]
    observations: Annotated[tuple[WorkerObservation, ...], Field(max_length=256)]
    providers: Annotated[
        tuple[WorkerProviderState, ...], Field(min_length=1, max_length=4)
    ]

    @model_validator(mode="after")
    def _validate(self) -> Self:
        object.__setattr__(
            self, "member_services", _ordered_unique(self.member_services)
        )
        object.__setattr__(
            self,
            "observations",
            _ordered_unique(self.observations, lambda o: o.observation_token),
        )
        object.__setattr__(
            self,
            "providers",
            _ordered_unique(self.providers, lambda p: p.provider.value),
        )
        if self.track == "isolated" and not self.member_services:
            raise ValueError("Isolated RCA case requires at least one member service")
        if (
            self.incident_last_seen_offset_seconds
            < self.incident_started_offset_seconds
        ):
            raise ValueError("Reversed incident window")
        return self


class WorkerDispatchRequest(Contract):
    """Closed stdin payload for one child worker process (zero truth/oracle fields)."""

    schema_version: Literal["rca-evaluation-worker-request/1.0"] = (
        WORKER_REQUEST_SCHEMA_VERSION
    )
    child_id: Fingerprint
    method_id: ev.MethodId
    policy_version: Identifier
    policy_fingerprint: Fingerprint
    code_revision: Annotated[str, Field(strict=True, pattern=r"^[0-9a-f]{40}$")]
    executed_source_bundle_sha256: Fingerprint
    track: TrackKind
    runtime_case: WorkerRuntimeCasePayload
    topology: WorkerTopologyPayload
    raw_handoff_b64: Annotated[str, Field(strict=True, min_length=16)]
    expected_tenant_id: CanonicalUUID
    expected_environment: Identifier
    expected_incident_id: CanonicalUUID
    expected_revision: ev.PositiveCount
    expected_revision_fingerprint: Fingerprint
    expected_membership_fingerprint: Fingerprint
    expected_handoff_fingerprint: Fingerprint
    expected_topology_captured_at: UTC
    expected_topology_provider: Identifier
    expected_blast_policy: BlastRadiusPolicy
    runtime_input_fingerprint: Fingerprint

    @model_validator(mode="after")
    def _validate_policy_and_handoff(self) -> Self:
        policies = build_ablation_rca_policies()
        policy = policies[self.method_id]
        expected_fp = compute_policy_fingerprint(policy)
        if (
            self.policy_version != policy.policy_version
            or self.policy_fingerprint != expected_fp
        ):
            raise ValueError("Worker method policy differs from frozen pin")
        if self.runtime_case.topology_key != self.topology.topology_key:
            raise ValueError("Runtime case topology_key differs from topology payload")
        return self


class WorkerArtifactRecord(Contract):
    filename: Identifier
    bytes: ev.Count
    sha256: Fingerprint


class WorkerExecutionResult(Contract):
    """Structured result emitted by the worker on stdout (validated by parent)."""

    schema_version: Literal["rca-evaluation-worker-result/1.0"] = (
        WORKER_RESULT_SCHEMA_VERSION
    )
    child_id: Fingerprint
    worker_pid: ev.PositiveCount
    incident_id: CanonicalUUID
    incident_revision: ev.PositiveCount
    membership_fingerprint: Fingerprint
    handoff_fingerprint: Fingerprint
    runtime_input_fingerprint: Fingerprint
    logical_analysis_id: CanonicalUUID | None
    logical_analysis_unavailable_reason: ev.UnavailableReason | None
    context_fingerprint: Fingerprint | None
    context_unavailable_reason: ev.UnavailableReason | None
    status: ev.TerminalStatus
    analysis_status: AnalysisStatus | None
    failure_stage: Identifier | None
    failure_code: Identifier | None
    diagnostic_candidates: Annotated[
        tuple[ev.CandidateObservation, ...], Field(max_length=64)
    ]
    artifacts: Annotated[
        tuple[tuple[Identifier, WorkerArtifactRecord], ...], Field(max_length=16)
    ]
    timings: Annotated[tuple[ev.TimingObservation, ...], Field(max_length=5)]
    semantic_child_digest: Fingerprint | None


# ============================================================================
# QUALIFICATION TRIAL CONTRACTS (PARALLEL TO HELD-OUT CONTRACTS IN evaluation.py)
# ============================================================================


class QualificationTrialKey(ev.EvaluationContract):
    """Scheduled key for development and fault-control qualification (non-held-out)."""

    partition: QualificationPartition
    case_id: Identifier
    method_id: ev.MethodId
    warmup: Annotated[bool, Field(strict=True)]
    repetition: Annotated[int, Field(strict=True, ge=0, le=9)]

    @model_validator(mode="after")
    def _validate(self) -> Self:
        if self.warmup and self.repetition != 0:
            raise ValueError("Only warmup ordinal zero is scheduled")
        return self


def compute_qualification_trial_id(key: QualificationTrialKey) -> str:
    owned = QualificationTrialKey.model_validate_json(
        _canonical_json(key.model_dump(mode="json"))
    )
    fields = [
        owned.partition,
        owned.case_id,
        owned.method_id,
        "warmup" if owned.warmup else "measured",
        owned.repetition,
    ]
    return _sha256_hex(_canonical_json(fields))


class QualificationTrialPlan(ev.EvaluationContract):
    """Trial plan for development and qualification tracks with frozen deadlines."""

    key: QualificationTrialKey
    trial_id: Fingerprint
    policy_fingerprint: Fingerprint
    case_seed: Annotated[int, Field(strict=True, ge=0, le=(1 << 64) - 1)]
    planned_child_slots: Annotated[int, Field(strict=True, ge=0, le=6)]
    parent_deadline_seconds: Annotated[int, Field(strict=True, ge=1, le=365)]

    @model_validator(mode="after")
    def _validate(self) -> Self:
        if self.trial_id != compute_qualification_trial_id(self.key):
            raise ValueError("Qualification trial_id differs from key")
        policies = build_ablation_rca_policies()
        if self.policy_fingerprint != compute_policy_fingerprint(
            policies[self.key.method_id]
        ):
            raise ValueError("Qualification policy_fingerprint mismatch")
        if self.key.partition == "development" and self.planned_child_slots != 1:
            raise ValueError(
                "Development isolated trial requires exactly one child slot"
            )
        return self


class QualificationRawTrialOutcome(ev.EvaluationContract):
    """Reconciled raw trial ledger record for development & qualification runs.

    Mirrors ``ev.RawTrialOutcome`` invariants 1:1 while explicitly marking
    ``heldout_evaluation=False`` and forbidding truth labels.
    """

    schema_version: Literal["rca-evaluation-qualification-raw/1.0"] = (
        QUALIFICATION_RAW_SCHEMA_VERSION
    )
    heldout_evaluation: Literal[False] = False
    plan: QualificationTrialPlan
    protocol_fingerprint: Fingerprint
    executed_source_bundle_sha256: Fingerprint
    code_revision: Annotated[str, Field(strict=True, pattern=r"^[0-9a-f]{40}$")]
    environment_fingerprint: Fingerprint
    attempt_id: CanonicalUUID
    runtime_input_fingerprint: Fingerprint
    source_observations: ev.ArtifactBinding
    semantic_output_fingerprint: Fingerprint | None
    output_unavailable_reason: ev.UnavailableReason | None
    original_phase4_raw: ev.OptionalArtifact
    phase4_run_locator: Identifier | None
    status: ev.TerminalStatus
    children: Annotated[tuple[ev.ChildOutcome, ...], Field(max_length=6)]
    capture: ev.ProcessCapture
    cleanup_verified: Annotated[bool, Field(strict=True)]
    cleanup_evidence: ev.ArtifactBinding
    source_hashes_before: Fingerprint
    source_hashes_after: Fingerprint

    @model_validator(mode="after")
    def _reconcile(self) -> Self:
        if len(self.children) != self.plan.planned_child_slots:
            raise ValueError("Every planned child slot needs a terminal record")
        if len({c.child_id for c in self.children}) != len(self.children) or len(
            {(c.incident_id, c.incident_revision) for c in self.children}
        ) != len(self.children):
            raise ValueError("Duplicate child identity")
        if (self.semantic_output_fingerprint is None) != (
            self.output_unavailable_reason is not None
        ):
            raise ValueError("Output availability mirror mismatch")
        if self.plan.key.partition == "qualification_upstream_phase4":
            if (
                self.original_phase4_raw.value is None
                or self.phase4_run_locator is None
            ):
                raise ValueError("Upstream qualification track needs Phase 4 lineage")
        elif (
            self.original_phase4_raw.value is not None
            or self.phase4_run_locator is not None
        ):
            raise ValueError(
                "Isolated qualification track cannot claim upstream lineage"
            )
        statuses = {c.status for c in self.children}
        if not statuses:
            if (
                self.status not in ("NO_INCIDENT", "UPSTREAM_FAILURE")
                or self.capture.launched_pid is not None
            ):
                raise ValueError(
                    "Zero-incidence trial needs explicit absence and no child launch"
                )
        else:
            expected = reconcile_parent_status(
                tuple(c.status for c in self.children), upstream_terminal_status=None
            )
            if self.status != expected:
                raise ValueError("Parent status hides a child outcome")
        if self.status == "COMPLETE" and (
            self.semantic_output_fingerprint is None
            or not self.cleanup_verified
            or self.capture.launched_pid is None
            or self.capture.exit_code != 0
        ):
            raise ValueError("Successful trial needs output and completed cleanup")
        if self.source_hashes_before != self.source_hashes_after:
            raise ValueError("Source mutation during evaluation")
        if self.capture.elapsed_ns > self.plan.parent_deadline_seconds * 1_000_000_000:
            raise ValueError("Capture exceeds the total deadline")
        if (
            any(
                stream and stream.truncated
                for stream in (self.capture.stdout, self.capture.stderr)
            )
            and self.status != "CAPACITY_REJECTED"
        ):
            raise ValueError("Truncated diagnostics cannot claim normal completion")
        return self


# ============================================================================
# UPSTREAM PHASE 4 LINEAGE & HANDOFF CONSTRUCTION
# ============================================================================


@dataclass(frozen=True)
class PreparedIncidentSlot:
    """One prepared truth-free incident slot ready for worker dispatch."""

    slot_index: int
    incident_id: UUID
    incident_revision: int
    revision_fingerprint: str
    membership_fingerprint: str
    handoff_fingerprint: str
    tenant_id: UUID
    environment: str
    topology_captured_at: datetime
    topology_provider: str
    blast_policy: BlastRadiusPolicy
    raw_handoff: bytes


@dataclass(frozen=True)
class PreparedCaseInputs:
    """Truth-free per-case runtime realization shared identically across all 6 methods."""

    case_id: str
    track: TrackKind
    runtime_case: WorkerRuntimeCasePayload
    topology: WorkerTopologyPayload
    incident_slots: tuple[PreparedIncidentSlot, ...]
    upstream_terminal_status: Literal["SUCCESS", "CONTEXT_UNAVAILABLE"] | None = None
    original_phase4_raw: ev.OptionalArtifact = ev.OptionalArtifact(
        value=None, reason="not_applicable"
    )
    phase4_run_locator: str | None = None


def build_isolated_handoff(
    runtime_case: WorkerRuntimeCasePayload,
    topology: WorkerTopologyPayload,
) -> PreparedIncidentSlot:
    """Build deterministic Phase5InvestigationHandoff from truth-free isolated runtime inputs."""
    snapshot = topology.to_snapshot()
    captured_at = REFERENCE_EPOCH_UTC + timedelta(
        seconds=runtime_case.topology_captured_offset_seconds
    )
    started_at = REFERENCE_EPOCH_UTC + timedelta(
        seconds=runtime_case.incident_started_offset_seconds
    )
    last_seen_at = REFERENCE_EPOCH_UTC + timedelta(
        seconds=runtime_case.incident_last_seen_offset_seconds
    )
    topo_ref = TopologySnapshotReference(
        topology_id=topology.topology_id,
        topology_version=topology.topology_version,
        snapshot_fingerprint=topology.snapshot_fingerprint,
        captured_at=captured_at,
        provider="canonical",
    )
    blast_policy = BlastRadiusPolicy(
        direction=TraversalDirection.BOTH,
        max_hops=3,
        max_services=64,
        max_edges=128,
        max_snapshot_age_seconds=None,
    )
    inc_id = uuid5(
        EVAL_RUNTIME_NAMESPACE,
        f"isolated-incident:{runtime_case.case_id}:{','.join(runtime_case.member_services)}",
    )
    signals = tuple(
        IncidentSignalReference(
            signal_id=uuid5(
                EVAL_RUNTIME_NAMESPACE,
                f"isolated-signal:{runtime_case.case_id}:{service}",
            ),
            semantic_fingerprint=_sha256_hex(
                f"isolated-signal:{runtime_case.case_id}:{service}".encode("utf-8")
            ),
            tenant_id=EVAL_TENANT_ID,
            environment=EVAL_ENVIRONMENT,
            service=service,
            severity=EventSeverity.WARNING,
            event_time=started_at,
            anomaly_score=0.95,
        )
        for service in runtime_case.member_services
    )
    incident = IncidentAggregate.create(
        schema_version=SUPPORTED_INCIDENT_SCHEMA_VERSION,
        incident_id=inc_id,
        incident_number=f"INC-{runtime_case.case_id}",
        tenant_id=EVAL_TENANT_ID,
        environment=EVAL_ENVIRONMENT,
        status=IncidentStatus.OPEN,
        correlation_state=CorrelationWindowState.FINALIZED,
        severity=EventSeverity.WARNING,
        severity_policy_version=SUPPORTED_INCIDENT_SEVERITY_POLICY_VERSION,
        started_at=started_at,
        last_seen_at=last_seen_at,
        created_at=started_at,
        updated_at=last_seen_at,
        revision=1,
        primary_service=runtime_case.member_services[0],
        affected_services=runtime_case.member_services,
        signal_references=signals,
        topology_snapshot=topo_ref,
    )
    handoff = build_phase5_handoff(
        incident=incident,
        snapshot=snapshot,
        expected_topology=topo_ref,
        policy=blast_policy,
        as_of=last_seen_at,
    )
    raw_handoff = serialize_phase5_handoff(handoff)
    return PreparedIncidentSlot(
        slot_index=0,
        incident_id=incident.incident_id,
        incident_revision=incident.revision,
        revision_fingerprint=incident.revision_fingerprint,
        membership_fingerprint=handoff.membership_fingerprint,
        handoff_fingerprint=handoff.handoff_fingerprint,
        tenant_id=incident.tenant_id,
        environment=incident.environment,
        topology_captured_at=captured_at,
        topology_provider="canonical",
        blast_policy=blast_policy,
        raw_handoff=raw_handoff,
    )


def extract_phase4_upstream_handoffs(
    *,
    phase4_raw_path: Path,
    phase4_case_id: str,
    expected_raw_sha256: str = ORIGINAL_PHASE4_RAW_SHA256,
    expected_incident_pins: Sequence[tuple[UUID, int, str, str]] | None = None,
) -> tuple[
    Literal["SUCCESS", "CONTEXT_UNAVAILABLE"],
    str,
    ev.ArtifactBinding,
    tuple[PreparedIncidentSlot, ...],
]:
    """Authenticate original Phase 4 raw archive and extract verbatim emitted handoffs.

    Never synthesizes ideal membership or regenerates Phase 4 handoffs. Preserves
    every emitted incident revision (and zero-emission cases with 0 slots).
    """
    if not phase4_raw_path.is_file():
        raise EvaluationRuntimeError("Original Phase 4 raw_outcomes.json missing")
    raw_bytes = phase4_raw_path.read_bytes()
    actual_sha = _sha256_hex(raw_bytes)
    if actual_sha != expected_raw_sha256:
        raise EvaluationRuntimeError(
            "Original Phase 4 raw_outcomes.json SHA-256 mismatch"
        )

    payload = json.loads(raw_bytes.decode("utf-8"))
    runs = payload.get("runs")
    if not isinstance(runs, list):
        raise EvaluationRuntimeError("Original Phase 4 raw_outcomes.json missing runs")

    locator = f"{phase4_case_id}.reference.measured.000"
    matched_run: dict[str, Any] | None = None
    for run in runs:
        if isinstance(run, dict) and isinstance(run.get("plan"), dict):
            if run["plan"].get("run") == locator:
                matched_run = run
                break
    if matched_run is None:
        raise EvaluationRuntimeError(
            f"Original Phase 4 run locator not found: {locator}"
        )

    raw_status = matched_run.get("terminal_status")
    if raw_status not in ("SUCCESS", "CONTEXT_UNAVAILABLE"):
        raise EvaluationRuntimeError(
            f"Unexpected Phase 4 terminal status for {locator}: {raw_status!r}"
        )
    terminal_status = cast(Literal["SUCCESS", "CONTEXT_UNAVAILABLE"], raw_status)

    enrichments = matched_run.get("enrichments", [])
    if not isinstance(enrichments, list):
        raise EvaluationRuntimeError("Malformed Phase 4 enrichments list")

    extracted: list[tuple[tuple[str, str], PreparedIncidentSlot]] = []
    for item in enrichments:
        if not isinstance(item, dict) or item.get("handoff") is None:
            continue
        handoff_obj = item["handoff"]
        raw_handoff = _canonical_bytes(handoff_obj, ev.MAX_EVALUATION_BYTES)
        handoff: Phase5InvestigationHandoff = decode_phase5_handoff_structural(
            raw_handoff
        )
        inc = handoff.incident
        topo_ref = handoff.topology_context.topology_snapshot
        slot = PreparedIncidentSlot(
            slot_index=0,
            incident_id=inc.incident_id,
            incident_revision=inc.revision,
            revision_fingerprint=inc.revision_fingerprint,
            membership_fingerprint=handoff.membership_fingerprint,
            handoff_fingerprint=handoff.handoff_fingerprint,
            tenant_id=inc.tenant_id,
            environment=inc.environment,
            topology_captured_at=topo_ref.captured_at,
            topology_provider=topo_ref.provider,
            blast_policy=handoff.topology_context.policy,
            raw_handoff=serialize_phase5_handoff(handoff),
        )
        extracted.append(((inc.primary_service, str(inc.incident_id)), slot))

    # Match UpstreamPhase4GroupingOutcome canonical incident ordering.
    extracted.sort(key=lambda pair: pair[0])
    ordered_slots = tuple(
        PreparedIncidentSlot(
            slot_index=idx,
            incident_id=slot.incident_id,
            incident_revision=slot.incident_revision,
            revision_fingerprint=slot.revision_fingerprint,
            membership_fingerprint=slot.membership_fingerprint,
            handoff_fingerprint=slot.handoff_fingerprint,
            tenant_id=slot.tenant_id,
            environment=slot.environment,
            topology_captured_at=slot.topology_captured_at,
            topology_provider=slot.topology_provider,
            blast_policy=slot.blast_policy,
            raw_handoff=slot.raw_handoff,
        )
        for idx, (_, slot) in enumerate(extracted)
    )

    if expected_incident_pins is not None:
        actual_pins = tuple(
            (
                s.incident_id,
                s.incident_revision,
                s.handoff_fingerprint,
                s.membership_fingerprint,
            )
            for s in ordered_slots
        )
        if actual_pins != tuple(expected_incident_pins):
            raise EvaluationRuntimeError(
                f"Extracted Phase 4 handoffs disagree with pinned upstream lineage for {phase4_case_id}"
            )

    binding = ev.ArtifactBinding(
        relative_path=ORIGINAL_PHASE4_RAW_RELATIVE_PATH,
        bytes=len(raw_bytes),
        sha256=actual_sha,
    )
    return terminal_status, locator, binding, ordered_slots


# ============================================================================
# IDENTICAL-INPUT FINGERPRINTING & DISPATCH CONSTRUCTION
# ============================================================================


def compute_runtime_input_fingerprint(
    *,
    runtime_case: WorkerRuntimeCasePayload,
    topology: WorkerTopologyPayload,
    raw_handoff: bytes | None = None,
    slot_handoffs: Sequence[bytes] | None = None,
) -> str:
    """Canonical SHA-256 over truth-free runtime inputs (method- and attempt-invariant)."""
    projection: dict[str, Any] = {
        "runtime_case": runtime_case.model_dump(mode="json"),
        "topology": topology.model_dump(mode="json"),
    }
    if raw_handoff is not None:
        projection["handoff_sha256"] = _sha256_hex(raw_handoff)
    if slot_handoffs is not None:
        projection["slot_handoff_sha256s"] = [_sha256_hex(h) for h in slot_handoffs]
    return _sha256_hex(_canonical_json(projection))


def compute_child_id(trial_id: str, incident_id: UUID, incident_revision: int) -> str:
    return _sha256_hex(_canonical_json([trial_id, str(incident_id), incident_revision]))


def build_worker_dispatch_request(
    *,
    trial_id: str,
    method_id: ev.MethodId,
    code_revision: str,
    executed_source_bundle_sha256: str,
    prepared: PreparedCaseInputs,
    slot: PreparedIncidentSlot,
) -> tuple[WorkerDispatchRequest, bytes]:
    """Build and truth-boundary-verify one closed WorkerDispatchRequest."""
    policies = build_ablation_rca_policies()
    policy = validate_rca_policy_before_dispatch(policies[method_id])
    policy_fp = compute_policy_fingerprint(policy)

    child_id = compute_child_id(trial_id, slot.incident_id, slot.incident_revision)
    rt_input_fp = compute_runtime_input_fingerprint(
        runtime_case=prepared.runtime_case,
        topology=prepared.topology,
        raw_handoff=slot.raw_handoff,
    )
    request = WorkerDispatchRequest(
        child_id=child_id,
        method_id=method_id,
        policy_version=policy.policy_version,
        policy_fingerprint=policy_fp,
        code_revision=code_revision,
        executed_source_bundle_sha256=executed_source_bundle_sha256,
        track=prepared.track,
        runtime_case=prepared.runtime_case,
        topology=prepared.topology,
        raw_handoff_b64=base64.b64encode(slot.raw_handoff).decode("ascii"),
        expected_tenant_id=slot.tenant_id,
        expected_environment=slot.environment,
        expected_incident_id=slot.incident_id,
        expected_revision=slot.incident_revision,
        expected_revision_fingerprint=slot.revision_fingerprint,
        expected_membership_fingerprint=slot.membership_fingerprint,
        expected_handoff_fingerprint=slot.handoff_fingerprint,
        expected_topology_captured_at=slot.topology_captured_at,
        expected_topology_provider=slot.topology_provider,
        expected_blast_policy=slot.blast_policy,
        runtime_input_fingerprint=rt_input_fp,
    )
    wire = _canonical_json(request.model_dump(mode="json"))
    assert_truth_free_dispatch_payload(wire)
    return request, wire


# ============================================================================
# WORKER EXECUTION ENGINE (WRK — APPROVED PUBLIC ENTRY POINTS ONLY)
# ============================================================================


def _resolve_provider_state(
    pid: RCAProviderId,
    provider_states: Mapping[RCAProviderId, WorkerProviderState],
) -> WorkerProviderState | None:
    if pid in provider_states:
        return provider_states[pid]
    # Optional opensearch_changes shares OpenSearch cluster availability when omitted
    # from case.providers (zero change rows returned from an available cluster).
    if (
        pid == RCAProviderId.OPENSEARCH_CHANGES
        and RCAProviderId.OPENSEARCH_LOGS in provider_states
    ):
        logs_state = provider_states[RCAProviderId.OPENSEARCH_LOGS]
        return WorkerProviderState(
            provider=RCAProviderId.OPENSEARCH_CHANGES,
            available=logs_state.available,
            reason=logs_state.reason,
            truncated=False,
            watermark_offset_seconds=logs_state.watermark_offset_seconds,
        )
    return None


_OBS_ENV_CONFIG: str = "AEGISOPS_RCA_OBSERVER_CONFIG_B64"
_OBS_ENV_SNAPSHOT_PATH: str = "AEGISOPS_RCA_OBSERVER_SNAPSHOT_PATH"
_OBS_ENV_TRIAL_ID: str = "AEGISOPS_RCA_OBSERVER_TRIAL_ID"
_OBS_ENV_ATTEMPT_ID: str = "AEGISOPS_RCA_OBSERVER_ATTEMPT_ID"
_OBS_ENV_KEYS: tuple[str, ...] = (
    _OBS_ENV_CONFIG,
    _OBS_ENV_SNAPSHOT_PATH,
    _OBS_ENV_TRIAL_ID,
    _OBS_ENV_ATTEMPT_ID,
)


def _eval_recoverable_of(exc: BaseException) -> bool | None:
    try:
        failure = getattr(exc, "failure", None)
        rec = getattr(failure, "recoverable", None) if failure is not None else None
        return rec if type(rec) is bool else None
    except Exception:
        return None


def _eval_ranking_failure_code(exc: BaseException) -> str:
    try:
        for attr in ("observation_failure_code", "reason"):
            marker = getattr(exc, attr, None)
            if type(marker) is str and marker == "CONFIDENCE_FAILURE":
                return "CONFIDENCE_FAILURE"
    except Exception:
        pass
    return "RANKING_FAILURE"


def _eval_context_failure_code(exc: BaseException) -> str:
    if isinstance(exc, TimeoutError):
        return "QUERY_TIMEOUT"
    if isinstance(exc, RCAContextAssemblyError):
        code = exc.failure.code
        if code is FailureCode.TOPOLOGY_MISMATCH:
            return "TENANT_OR_VERSION_MISMATCH"
        if code is FailureCode.INVALID_HANDOFF:
            return "INVALID_HANDOFF"
        if code is FailureCode.CONTEXT_FAILURE:
            return "CONTEXT_FAILURE"
    return "CONTEXT_FAILURE"


def _observe_offline_stage(
    obs: Any | None,
    operation: str,
    provenance: Any | None,
    parent_operation_id: str | None,
    call: Callable[[], Any],
    *,
    failure_code: str | Callable[[BaseException], str],
    on_success: Callable[[Any, Any], None] | None = None,
) -> Any:
    if obs is None or provenance is None:
        return call()
    with obs.operation(
        operation,
        route="EVALUATION_CHILD_OFFLINE",
        provenance=provenance,
        parent_operation_id=parent_operation_id,
    ) as span:
        try:
            result = call()
        except BaseException as exc:
            try:
                code = failure_code(exc) if callable(failure_code) else failure_code
                span.classify_failure(
                    failure_code=code, recoverable=_eval_recoverable_of(exc)
                )
            except Exception:
                pass
            raise
        if on_success is not None:
            try:
                on_success(span, result)
            except Exception:
                pass
        return result


def _open_env_child_observer() -> (
    tuple[Any | None, Path | None, Any | None, str | None, str | None]
):
    cfg_b64 = os.environ.get(_OBS_ENV_CONFIG, "")
    snap_path_raw = os.environ.get(_OBS_ENV_SNAPSHOT_PATH, "")
    if not cfg_b64 or not snap_path_raw:
        return (None, None, None, None, None)
    try:
        from app.rca.observability import RCAObserver
        from app.rca.observability_contracts import (
            RCAObserverConfig,
            deserialize_observation_contract,
        )

        raw_cfg = base64.b64decode(cfg_b64.encode("ascii"), validate=True)
        parsed_cfg = deserialize_observation_contract(raw_cfg, RCAObserverConfig)
        if not parsed_cfg.enabled:
            return (None, None, None, None, None)
        child_obs = RCAObserver(parsed_cfg)
        env_trial_id = os.environ.get(_OBS_ENV_TRIAL_ID) or None
        env_attempt_id = os.environ.get(_OBS_ENV_ATTEMPT_ID) or None
        return (
            child_obs,
            Path(snap_path_raw),
            parsed_cfg,
            env_trial_id,
            env_attempt_id,
        )
    except Exception:
        return (None, None, None, None, None)


def _flush_env_child_observer(
    child_obs: Any | None,
    snap_path: Path | None,
    child_cfg: Any | None,
) -> None:
    if child_obs is None or snap_path is None or child_cfg is None:
        return
    try:
        from app.rca.observability_contracts import serialize_observation_contract

        exported = child_obs.snapshot()
        child_obs.close(remaining_seconds=0.0)
        if exported.value is None:
            return
        raw = serialize_observation_contract(exported.value, config=child_cfg)
        if len(raw) <= child_cfg.max_ledger_bytes:
            snap_path.write_bytes(raw)
    except Exception:
        return


async def _assemble_offline_context(
    *,
    request: WorkerDispatchRequest,
    policy: RCAPolicyConfig,
    raw_handoff: bytes,
    snapshot: TopologySnapshot,
    observer: Any | None = None,
    parent_operation_id: str | None = None,
    observation_provenance: Any | None = None,
) -> RCAContextAssemblyResult:
    """Compose approved admission + bounded offline evidence snapshot."""
    from contextlib import nullcontext

    from app.rca.observability import (
        active_observer,
        provenance_from_validated_input,
        safe_merge_provenance,
    )

    obs = active_observer(observer)
    asm_prov = (
        safe_merge_provenance(observation_provenance) if obs is not None else None
    )
    asm_cm: Any = (
        obs.operation(
            "context.assembly",
            route="EVALUATION_CHILD_OFFLINE",
            provenance=asm_prov,
            parent_operation_id=parent_operation_id,
        )
        if obs is not None and asm_prov is not None
        else nullcontext(None)
    )
    with asm_cm as asm_span:
        try:
            t0 = time.perf_counter_ns()
            topo_ref = TopologySnapshotReference(
                topology_id=request.topology.topology_id,
                topology_version=request.topology.topology_version,
                snapshot_fingerprint=request.topology.snapshot_fingerprint,
                captured_at=request.expected_topology_captured_at,
                provider=request.expected_topology_provider,
            )
            execution_pins = ExecutionPins(
                algorithm_version=ALGORITHM_VERSION,
                policy_version=policy.policy_version,
                policy_fingerprint=request.policy_fingerprint,
                code_revision=request.code_revision,
                executed_source_bundle_sha256=request.executed_source_bundle_sha256,
            )
            admission_req = RCAContextAdmissionRequest(
                raw_handoff=raw_handoff,
                expected_tenant_id=request.expected_tenant_id,
                expected_environment=request.expected_environment,
                expected_incident_id=request.expected_incident_id,
                expected_revision=request.expected_revision,
                expected_revision_fingerprint=request.expected_revision_fingerprint,
                expected_handoff_fingerprint=request.expected_handoff_fingerprint,
                expected_topology=topo_ref,
                expected_blast_policy=request.expected_blast_policy,
                execution=execution_pins,
                policy=policy,
            )
            admission_outcome = await admit_rca_handoff_and_graph(
                request=admission_req,
                topology_source=PinnedTopologySource(snapshot=snapshot),
                observer=obs,
                parent_operation_id=asm_span.operation_id
                if asm_span is not None
                else None,
                observation_provenance=asm_prov,
            )
            admitted = admission_outcome.admitted
            if asm_span is not None:
                try:
                    asm_prov = provenance_from_validated_input(
                        admitted.rca_input, base=asm_prov
                    )
                    asm_span.bind(asm_prov)
                except Exception:
                    pass
            by_name = {
                m.service_name: m.service_id for m in admitted.service_name_to_id
            }
            registry = {p.provider: p for p in policy.providers}
            pstate_map = {p.provider: p for p in request.runtime_case.providers}
            window = admitted.evidence_window
            source = admitted.rca_input.source
            max_wm_lag = timedelta(
                seconds=policy.freshness.max_provider_watermark_lag_seconds
            )

            coverages: dict[str, ProviderCoverage] = {
                RCAProviderId.TOPOLOGY.value: admitted.topology_coverage
            }
            diagnostics: list[RCAProviderDiagnostic] = [
                RCAProviderDiagnostic(
                    provider=RCAProviderId.TOPOLOGY,
                    enabled=True,
                    requests_charged=0,
                    requests_dispatched=0,
                    watermark_at=source.topology.captured_at,
                    watermark_status="FRESH"
                    if admitted.topology_coverage.available
                    else "STALE",
                    staleness_reason=admitted.topology_staleness_reason,
                )
            ]

            candidate_items: list[EvidenceItem] = []
            for pid in (
                RCAProviderId.VICTORIAMETRICS,
                RCAProviderId.OPENSEARCH_LOGS,
                RCAProviderId.OPENSEARCH_CHANGES,
            ):
                reg_entry = registry[pid]
                if not reg_entry.enabled:
                    diagnostics.append(
                        RCAProviderDiagnostic(provider=pid, enabled=False)
                    )
                    continue

                st = _resolve_provider_state(pid, pstate_map)
                if st is None:
                    coverages[pid.value] = ProviderCoverage(
                        provider=pid.value,
                        available=False,
                        reason=MissingReason.UNAVAILABLE,
                        truncated=False,
                    )
                    diagnostics.append(
                        RCAProviderDiagnostic(provider=pid, enabled=True)
                    )
                    continue

                wm_at = (
                    REFERENCE_EPOCH_UTC + timedelta(seconds=st.watermark_offset_seconds)
                    if st.watermark_offset_seconds is not None
                    else None
                )
                is_stale = wm_at is not None and (
                    wm_at < source.last_seen_at - max_wm_lag
                )

                if not st.available:
                    if st.reason == MissingReason.PROVIDER_FAILURE:
                        failure = RCAFailure(
                            stage="CONTEXT",
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=False,
                        )
                        coverages[pid.value] = ProviderCoverage(
                            provider=pid.value,
                            available=False,
                            reason=MissingReason.PROVIDER_FAILURE,
                            truncated=False,
                        )
                        diagnostics.append(
                            RCAProviderDiagnostic(
                                provider=pid,
                                enabled=True,
                                requests_charged=1,
                                requests_dispatched=1,
                                raw_rows=0,
                                retained_rows=0,
                                response_bytes=0,
                                watermark_at=None,
                                watermark_status="NOT_REPORTED",
                                staleness_reason=None,
                                failure=failure,
                            )
                        )
                    elif is_stale and wm_at is not None:
                        coverages[pid.value] = ProviderCoverage(
                            provider=pid.value,
                            available=False,
                            reason=MissingReason.UNAVAILABLE,
                            truncated=False,
                        )
                        diagnostics.append(
                            RCAProviderDiagnostic(
                                provider=pid,
                                enabled=True,
                                requests_charged=0,
                                requests_dispatched=0,
                                watermark_at=wm_at,
                                watermark_status="STALE",
                                staleness_reason="PROVIDER_WATERMARK_STALE",
                                failure=None,
                            )
                        )
                    else:
                        coverages[pid.value] = ProviderCoverage(
                            provider=pid.value,
                            available=False,
                            reason=MissingReason.UNAVAILABLE,
                            truncated=False,
                        )
                        diagnostics.append(
                            RCAProviderDiagnostic(provider=pid, enabled=True)
                        )
                    continue

                if is_stale and wm_at is not None:
                    coverages[pid.value] = ProviderCoverage(
                        provider=pid.value,
                        available=False,
                        reason=MissingReason.UNAVAILABLE,
                        truncated=False,
                    )
                    diagnostics.append(
                        RCAProviderDiagnostic(
                            provider=pid,
                            enabled=True,
                            requests_charged=0,
                            requests_dispatched=0,
                            watermark_at=wm_at,
                            watermark_status="STALE",
                            staleness_reason="PROVIDER_WATERMARK_STALE",
                            failure=None,
                        )
                    )
                    continue

                provider_obs = [
                    o
                    for o in request.runtime_case.observations
                    if o.provider == pid
                    and o.source == reg_entry.source
                    and o.service_name in admitted.eligible_service_names
                ]
                built_for_provider: list[EvidenceItem] = []
                for o in provider_obs:
                    ts = REFERENCE_EPOCH_UTC + timedelta(seconds=o.offset_seconds)
                    if not (window.window_start <= ts <= window.effective_window_end):
                        continue
                    ev_id = uuid5(
                        EVAL_RUNTIME_NAMESPACE,
                        f"ev:{request.runtime_case.case_id}:{request.expected_incident_id}:{o.observation_token}",
                    )
                    item = EvidenceItem(
                        evidence_id=ev_id,
                        tenant_id=source.tenant_id,
                        environment=source.environment,
                        service_id=by_name[o.service_name],
                        source=o.source,
                        provider=pid.value,
                        source_version=f"{pid.value}/retained-v1",
                        source_record_id=f"{request.runtime_case.case_id}:{o.observation_token}",
                        provenance_fingerprint=_sha256_hex(
                            _canonical_json(o.model_dump(mode="json"))
                        ),
                        category=o.category.value,
                        start_at=ts,
                        end_at=ts,
                        observed_value=o.observed_value,
                        unit=o.unit,
                        missing_reason=o.missing_reason,
                        redacted=o.redacted,
                    )
                    built_for_provider.append(item)

                candidate_items.extend(built_for_provider)
                raw_bytes_len = (
                    len(
                        _canonical_json(
                            [o.model_dump(mode="json") for o in provider_obs]
                        )
                    )
                    if built_for_provider
                    else 0
                )
                coverages[pid.value] = ProviderCoverage(
                    provider=pid.value,
                    available=True,
                    reason=None,
                    truncated=st.truncated,
                )
                diagnostics.append(
                    RCAProviderDiagnostic(
                        provider=pid,
                        enabled=True,
                        requests_charged=1,
                        requests_dispatched=1,
                        raw_rows=len(built_for_provider),
                        retained_rows=len(built_for_provider),
                        response_bytes=raw_bytes_len,
                        watermark_at=wm_at,
                        watermark_status="FRESH"
                        if wm_at is not None
                        else "NOT_REPORTED",
                        staleness_reason=None,
                        failure=None,
                    )
                )

            # Apply policy.limits.max_evidence_items truncation identically to _freeze_rca_context.
            ordered_ev = sorted(
                candidate_items, key=lambda e: (e.start_at, str(e.evidence_id))
            )
            limit = policy.limits.max_evidence_items
            kept_slice = ordered_ev[:limit]
            dropped_slice = ordered_ev[limit:]
            for dropped_item in dropped_slice:
                prev_cov = coverages[dropped_item.provider]
                coverages[dropped_item.provider] = prev_cov.model_copy(
                    update={"truncated": True}
                )

            kept_ids = {e.evidence_id for e in kept_slice}
            retained_evidence = tuple(
                sorted(kept_slice, key=lambda e: str(e.evidence_id))
            )
            retained_providers = tuple(
                sorted(coverages.values(), key=lambda p: p.provider)
            )

            provisional = RCAContextSnapshot.model_construct(
                source=source,
                evidence=retained_evidence,
                providers=retained_providers,
                context_fingerprint="0" * 64,
            )
            context = RCAContextSnapshot(
                source=source,
                evidence=retained_evidence,
                providers=retained_providers,
                context_fingerprint=compute_context_fingerprint(provisional),
            )

            final_diagnostics: list[RCAProviderDiagnostic] = []
            for diag in diagnostics:
                dropped_count = sum(
                    1
                    for e in candidate_items
                    if e.provider == diag.provider.value
                    and e.evidence_id not in kept_ids
                )
                final_diagnostics.append(
                    diag.model_copy(update={"dropped_evidence_items": dropped_count})
                )
            final_diagnostics.sort(key=lambda d: d.provider.value)
            failures = tuple(
                d.failure for d in final_diagnostics if d.failure is not None
            )
            elapsed_ns = max(1, time.perf_counter_ns() - t0)

            assembly = RCAContextAssemblyResult(
                admitted=admitted,
                topology_source_kind="provided_snapshot",
                context=context,
                diagnostics=tuple(final_diagnostics),
                failures=failures,
                total_requests_charged=sum(
                    d.requests_charged for d in final_diagnostics
                ),
                total_response_bytes=sum(d.response_bytes for d in final_diagnostics),
                elapsed_assembly_ns=elapsed_ns,
            )
            serialize_context_assembly_result(assembly)
        except BaseException as exc:
            if asm_span is not None:
                try:
                    asm_span.classify_failure(
                        failure_code=_eval_context_failure_code(exc),
                        recoverable=_eval_recoverable_of(exc),
                    )
                except Exception:
                    pass
            raise

        if asm_span is not None:
            try:
                asm_prov = safe_merge_provenance(
                    asm_prov, context_fingerprint=context.context_fingerprint
                )
                asm_span.bind(asm_prov)
                asm_span.set_fields(reported_failure_count=len(failures))
            except Exception:
                pass
        return assembly


def _write_worker_artifact(
    output_dir: Path,
    name: str,
    raw: bytes,
    *,
    max_blob_bytes: int = DEFAULT_MAX_PAYLOAD_BLOB_BYTES,
) -> WorkerArtifactRecord:
    if len(raw) > max_blob_bytes:
        raise RCALimitError(f"Artifact {name} exceeds payload blob ceiling")
    filename = f"{name}.json"
    target = output_dir / filename
    with target.open("xb") as handle:
        handle.write(raw)
    return WorkerArtifactRecord(
        filename=filename,
        bytes=len(raw),
        sha256=_sha256_hex(raw),
    )


def execute_runtime_trial(
    request: WorkerDispatchRequest,
    *,
    artifact_output_dir: Path,
    max_payload_blob_bytes: int = DEFAULT_MAX_PAYLOAD_BLOB_BYTES,
    observer: Any | None = None,
    parent_operation_id: str | None = None,
    observation_provenance: Any | None = None,
) -> WorkerExecutionResult:
    """Execute one truth-free child RCA trial using approved public stage functions.

    WRK entry point. Never imports fixtures or truth sidecars. Never manufactures
    synthetic RCAAnalysis records on failure.
    """
    from app.rca.observability import (
        active_observer,
        provenance_from_validated_input,
        safe_merge_provenance,
    )

    env_snap_path: Path | None = None
    env_obs_cfg: Any | None = None
    env_trial_id: str | None = None
    env_attempt_id: str | None = None
    owns_env_obs = False
    if observer is not None:
        obs = active_observer(observer)
    else:
        obs, env_snap_path, env_obs_cfg, env_trial_id, env_attempt_id = (
            _open_env_child_observer()
        )
        owns_env_obs = obs is not None

    try:
        raw_req = _canonical_json(request.model_dump(mode="json"))
        assert_truth_free_dispatch_payload(raw_req)
        owned_req = WorkerDispatchRequest.model_validate_json(raw_req)

        output_dir = Path(artifact_output_dir)
        if not output_dir.is_dir():
            raise EvaluationRuntimeError(
                "Worker artifact output directory does not exist"
            )

        policies = build_ablation_rca_policies()
        policy = validate_rca_policy_before_dispatch(
            policies[owned_req.method_id],
            expected_fingerprint=owned_req.policy_fingerprint,
        )

        try:
            raw_handoff = base64.b64decode(owned_req.raw_handoff_b64, validate=True)
        except Exception as exc:
            raise EvaluationRuntimeError("Invalid base64 handoff payload") from exc

        # Re-authenticate handoff structural integrity before admission.
        handoff = decode_phase5_handoff_structural(raw_handoff)
        if (
            handoff.incident.incident_id != owned_req.expected_incident_id
            or handoff.incident.revision != owned_req.expected_revision
            or handoff.membership_fingerprint
            != owned_req.expected_membership_fingerprint
            or handoff.handoff_fingerprint != owned_req.expected_handoff_fingerprint
        ):
            raise EvaluationRuntimeError(
                "Dispatched handoff differs from expected pins"
            )

        snapshot = owned_req.topology.to_snapshot()

        artifacts: dict[str, WorkerArtifactRecord] = {}
        artifacts["runtime_input"] = _write_worker_artifact(
            output_dir,
            "runtime_input",
            raw_req,
            max_blob_bytes=max_payload_blob_bytes,
        )

        child_prov: Any | None = None
        if obs is not None:
            child_prov = safe_merge_provenance(
                observation_provenance,
                correlation_id=owned_req.child_id,
                scenario_id=owned_req.runtime_case.case_id,
                run_id=env_trial_id,
                native_attempt_id=env_attempt_id,
            )

        # Stage 1: Context Assembly
        ctx_t0 = time.perf_counter_ns()
        assembly = asyncio.run(
            _assemble_offline_context(
                request=owned_req,
                policy=policy,
                raw_handoff=raw_handoff,
                snapshot=snapshot,
                observer=obs,
                parent_operation_id=parent_operation_id,
                observation_provenance=child_prov,
            )
        )
        ctx_elapsed_ns = max(0, time.perf_counter_ns() - ctx_t0)
        context_bytes = serialize_context_assembly_result(assembly)
        artifacts["context"] = _write_worker_artifact(
            output_dir,
            "context",
            context_bytes,
            max_blob_bytes=max_payload_blob_bytes,
        )

        stage_prov: Any | None = None
        if obs is not None:
            stage_prov = safe_merge_provenance(
                provenance_from_validated_input(
                    assembly.admitted.rca_input, base=child_prov
                ),
                context_fingerprint=assembly.context.context_fingerprint,
            )

        # Stage 2: Core RCA Compute (candidates -> scoring -> ranking -> explanation -> RCAAnalysis)
        core_t0 = time.perf_counter_ns()
        generation = _observe_offline_stage(
            obs,
            "candidate.generate",
            stage_prov,
            parent_operation_id,
            lambda: generate_candidates_from_assembly(assembly),
            failure_code="CANDIDATE_FAILURE",
            on_success=lambda span, gen: span.set_fields(
                reported_failure_count=0,
                business_reason="NO_CANDIDATES"
                if not gen.candidates
                else "TRUNCATED"
                if gen.truncated
                else None,
            ),
        )
        scoring = _observe_offline_stage(
            obs,
            "score.compute",
            stage_prov,
            parent_operation_id,
            lambda: score_candidates_from_assembly(
                generation=generation, assembly=assembly
            ),
            failure_code="SCORING_FAILURE",
            on_success=lambda span, _sc: span.set_fields(reported_failure_count=0),
        )
        ranking = _observe_offline_stage(
            obs,
            "ranking.decide",
            stage_prov,
            parent_operation_id,
            lambda: rank_hypotheses(
                scoring=scoring, generation=generation, assembly=assembly
            ),
            failure_code=_eval_ranking_failure_code,
            on_success=lambda span, rk: span.set_fields(
                reported_failure_count=len(rk.failures),
                business_reason=f"{rk.status.value}:{rk.reason.value}"
                if rk.reason is not None
                else rk.status.value,
            ),
        )
        explanation_pins = ExplanationSourcePins(
            input=assembly.admitted.rca_input,
            admitted_context_fingerprint=assembly.admitted.admitted_context_fingerprint,
            context_fingerprint=assembly.context.context_fingerprint,
            generation_fingerprint=generation.generation_fingerprint,
            ranking_fingerprint=ranking.decision_fingerprint,
        )
        explanation = _observe_offline_stage(
            obs,
            "explanation.build",
            stage_prov,
            parent_operation_id,
            lambda: build_hypothesis_explanations(
                ranking=ranking,
                generation=generation,
                assembly=assembly,
                expected=explanation_pins,
            ),
            failure_code="EXPLANATION_FAILURE",
            on_success=lambda span, _exp: span.set_fields(reported_failure_count=0),
        )
        explanation = _observe_offline_stage(
            obs,
            "explanation.validate",
            stage_prov,
            parent_operation_id,
            lambda: validate_hypothesis_explanations(
                result=explanation,
                generation=generation,
                assembly=assembly,
                expected=explanation_pins,
            ),
            failure_code="EXPLANATION_FAILURE",
            on_success=lambda span, _exp: span.set_fields(reported_failure_count=0),
        )

        def _bind_offline_analysis() -> tuple[Any, RCAAnalysis, bytes]:
            src = assembly.admitted.rca_input.source
            exec_pins = assembly.admitted.rca_input.execution
            identity = RCAAnalysisIdentity(
                tenant_id=src.tenant_id,
                environment=src.environment,
                incident_id=src.incident_id,
                incident_revision=src.incident_revision,
                incident_revision_fingerprint=src.incident_revision_fingerprint,
                handoff_fingerprint=src.handoff_fingerprint,
                context_fingerprint=assembly.context.context_fingerprint,
                policy_fingerprint=exec_pins.policy_fingerprint,
                algorithm_version=exec_pins.algorithm_version,
                executed_source_bundle_sha256=exec_pins.executed_source_bundle_sha256,
            )
            analysis_id = derive_analysis_id(identity)
            analysis_fields: dict[str, Any] = dict(
                schema_version="rca-analysis/1.0",
                analysis_id=analysis_id,
                identity=identity,
                generation=1,
                input=assembly.admitted.rca_input,
                context=assembly.context,
                candidates=tuple(
                    sorted(
                        generation.candidates,
                        key=lambda c: (str(c.service_id), c.category),
                    )
                ),
                scores=tuple(
                    sorted(
                        (row.components for row in scoring.candidate_ledgers),
                        key=lambda c: str(c.candidate_id),
                    )
                ),
                hypotheses=explanation.hypotheses,
                runner_up_candidate_id=ranking.runner_up.candidate_id,
                runner_up_score=ranking.runner_up.score,
                runner_up_reason=ranking.runner_up.reason,
                status=ranking.status,
                reason=ranking.reason,
                truncated=bool(ranking.coverage.providers.truncated_ids)
                or ranking.coverage.candidates.truncated
                or src.topology_truncated,
                failures=ranking.failures,
            )
            draft_analysis = RCAAnalysis.model_construct(
                **analysis_fields, result_fingerprint="0" * 64
            )
            bound_analysis = RCAAnalysis(
                **analysis_fields,
                result_fingerprint=compute_result_fingerprint(draft_analysis),
            )
            bound_bytes = serialize_rca_contract(bound_analysis)
            if len(bound_bytes) > min(
                MAX_ANALYSIS_BYTES, policy.limits.max_analysis_bytes
            ):
                raise RCALimitError("Analysis exceeds selected policy byte cap")
            return (src, bound_analysis, bound_bytes)

        def _on_bind_success(
            span: Any, bound_tuple: tuple[Any, RCAAnalysis, bytes]
        ) -> None:
            _src, bound_analysis, _bound_bytes = bound_tuple
            span.bind(
                safe_merge_provenance(
                    stage_prov, analysis_id=str(bound_analysis.analysis_id)
                )
            )
            span.set_fields(
                reported_failure_count=len(bound_analysis.failures),
                business_reason=f"{bound_analysis.status.value}:{bound_analysis.reason.value}"
                if bound_analysis.reason is not None
                else bound_analysis.status.value,
            )

        source, analysis, analysis_bytes = _observe_offline_stage(
            obs,
            "result.bind",
            stage_prov,
            parent_operation_id,
            _bind_offline_analysis,
            failure_code="EXPLANATION_FAILURE",
            on_success=_on_bind_success,
        )
        core_elapsed_ns = max(0, time.perf_counter_ns() - core_t0)

        artifacts["candidate_ledger"] = _write_worker_artifact(
            output_dir,
            "candidate_ledger",
            serialize_candidate_generation_result(generation),
            max_blob_bytes=max_payload_blob_bytes,
        )
        artifacts["component_ledger"] = _write_worker_artifact(
            output_dir,
            "component_ledger",
            serialize_scoring_result(scoring),
            max_blob_bytes=max_payload_blob_bytes,
        )
        artifacts["ranking"] = _write_worker_artifact(
            output_dir,
            "ranking",
            serialize_ranking_decision(ranking),
            max_blob_bytes=max_payload_blob_bytes,
        )
        artifacts["analysis"] = _write_worker_artifact(
            output_dir,
            "analysis",
            analysis_bytes,
            max_blob_bytes=max_payload_blob_bytes,
        )
        artifacts["explanation"] = _write_worker_artifact(
            output_dir,
            "explanation",
            serialize_explanation_contract(explanation),
            max_blob_bytes=max_payload_blob_bytes,
        )

        # Optional detached Phase 6 handoff for eligible analyses.
        if analysis.status in PHASE6_ELIGIBLE_STATUSES and not analysis.failures:
            try:
                phase6 = build_phase6_handoff(
                    analysis=analysis,
                    build_context=Phase6HandoffBuildContext(
                        trusted_tenant_id=source.tenant_id,
                        trusted_environment=source.environment,
                        authoritative_incident_revision=source.incident_revision,
                        is_current=True,
                    ),
                )
                artifacts["handoff"] = _write_worker_artifact(
                    output_dir,
                    "handoff",
                    serialize_rca_contract(phase6),
                    max_blob_bytes=max_payload_blob_bytes,
                )
            except RCAPhase6HandoffIneligibleError:
                pass

        # Extract diagnostic candidates in canonical frozen order.
        sorted_ranked = sorted(
            ranking.ranked_candidates,
            key=lambda c: (
                -Fraction(c.score),
                str(c.service_id),
                c.category.value,
            ),
        )
        diagnostic_candidates = tuple(
            ev.CandidateObservation(
                candidate_id=cand.candidate_id,
                service_id=cand.service_id,
                cause_category=CauseCategory(cand.category.value),
                rank=idx,
                score=cand.score,
                confidence=cand.confidence,
            )
            for idx, cand in enumerate(sorted_ranked, start=1)
        )

        if analysis.status is AnalysisStatus.FAILED:
            terminal_status: ev.TerminalStatus = "RUNTIME_ERROR"
            failure_stage: str | None = (
                analysis.failures[0].stage if analysis.failures else "SCORING"
            )
            failure_code: str | None = (
                analysis.reason.value
                if analysis.reason is not None
                else (
                    analysis.failures[0].code.value
                    if analysis.failures
                    else FailureCode.CONTEXT_FAILURE.value
                )
            )
        else:
            terminal_status = cast(ev.TerminalStatus, analysis.status.value)
            failure_stage = None
            failure_code = None

        timings = (
            ev.TimingObservation(
                scope="rca_context_assembly_ns",
                availability="MEASURED_COMPLETE",
                value_ns=ctx_elapsed_ns,
                reason=None,
                censor_lower_bound_ns=None,
            ),
            ev.TimingObservation(
                scope="rca_core_compute_ns",
                availability="MEASURED_COMPLETE",
                value_ns=core_elapsed_ns,
                reason=None,
                censor_lower_bound_ns=None,
            ),
            ev.TimingObservation(
                scope="rca_persistence_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="not_applicable",
                censor_lower_bound_ns=None,
            ),
            ev.TimingObservation(
                scope="rca_projection_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="not_applicable",
                censor_lower_bound_ns=None,
            ),
            ev.TimingObservation(
                scope="rca_end_to_end_live_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="not_measured",
                censor_lower_bound_ns=None,
            ),
        )

        semantic_projection = {
            "analysis_sha256": artifacts["analysis"].sha256,
            "analysis_status": analysis.status.value,
            "context_fingerprint": assembly.context.context_fingerprint,
            "diagnostic_candidates": [
                c.model_dump(mode="json") for c in diagnostic_candidates
            ],
            "handoff_fingerprint": owned_req.expected_handoff_fingerprint,
            "incident_id": str(owned_req.expected_incident_id),
            "incident_revision": owned_req.expected_revision,
            "status": terminal_status,
        }
        semantic_digest = _sha256_hex(_canonical_json(semantic_projection))

        return WorkerExecutionResult(
            child_id=owned_req.child_id,
            worker_pid=os.getpid(),
            incident_id=owned_req.expected_incident_id,
            incident_revision=owned_req.expected_revision,
            membership_fingerprint=owned_req.expected_membership_fingerprint,
            handoff_fingerprint=owned_req.expected_handoff_fingerprint,
            runtime_input_fingerprint=owned_req.runtime_input_fingerprint,
            logical_analysis_id=analysis.analysis_id,
            logical_analysis_unavailable_reason=None,
            context_fingerprint=assembly.context.context_fingerprint,
            context_unavailable_reason=None,
            status=terminal_status,
            analysis_status=analysis.status,
            failure_stage=failure_stage,
            failure_code=failure_code,
            diagnostic_candidates=diagnostic_candidates,
            artifacts=tuple(sorted(artifacts.items(), key=lambda kv: kv[0])),
            timings=timings,
            semantic_child_digest=semantic_digest,
        )
    finally:
        if owns_env_obs:
            _flush_env_child_observer(obs, env_snap_path, env_obs_cfg)


def classify_worker_exception(exc: BaseException) -> tuple[ev.TerminalStatus, str, str]:
    """Map worker exceptions to bounded terminal status + safe stage/code."""
    if isinstance(exc, TruthBoundaryViolationError):
        return ("RUNTIME_ERROR", "INPUT", "TRUTH_LEAKAGE")
    if isinstance(
        exc,
        (
            RCALimitError,
            BlastRadiusLimitError,
            RCAContextLimitError,
            RCACandidateLimitError,
            RCAScoringLimitError,
            RCARankingLimitError,
            RCAExplanationLimitError,
        ),
    ):
        return ("CAPACITY_REJECTED", "LIMITS", FailureCode.LIMIT_EXCEEDED.value)
    if isinstance(exc, RCAContextAssemblyError):
        return ("RUNTIME_ERROR", exc.failure.stage, exc.failure.code.value)
    if isinstance(exc, RCACandidateGenerationError):
        return ("RUNTIME_ERROR", "CANDIDATES", FailureCode.INVALID_HANDOFF.value)
    if isinstance(exc, RCAScoringError):
        return ("RUNTIME_ERROR", "SCORING", FailureCode.SCORING_FAILURE.value)
    if isinstance(exc, RCARankingError):
        return ("RUNTIME_ERROR", "RANKING", FailureCode.SCORING_FAILURE.value)
    if isinstance(exc, RCAExplanationError):
        return ("RUNTIME_ERROR", "EXPLANATION", FailureCode.INVALID_HANDOFF.value)
    if isinstance(exc, RCAContractError):
        return ("RUNTIME_ERROR", "INPUT", FailureCode.INVALID_HANDOFF.value)
    return ("RUNTIME_ERROR", "RUNTIME", "WORKER_EXCEPTION")


# ============================================================================
# PARENT PROCESS SUPERVISION, BOUNDED STREAMS, TIMEOUT & CLEANUP
# ============================================================================


@dataclass
class _StreamBuffer:
    limit: int
    data: bytearray
    observed_bytes: int = 0
    truncated: bool = False
    overflow_event: threading.Event | None = None


def _drain_stream_bounded(stream: Any, buf: _StreamBuffer) -> None:
    try:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            buf.observed_bytes += len(chunk)
            remaining = buf.limit - len(buf.data)
            if remaining > 0:
                buf.data.extend(chunk[:remaining])
            if buf.observed_bytes > buf.limit:
                buf.truncated = True
                if buf.overflow_event is not None:
                    buf.overflow_event.set()
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _kill_process_tree(proc: subprocess.Popen[bytes], grace_seconds: float) -> bool:
    """Terminate then force-kill child process tree; return True iff joined."""
    if proc.poll() is not None:
        return True
    try:
        proc.terminate()
    except OSError:
        pass
    deadline = time.monotonic() + max(0.05, grace_seconds * 0.4)
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return True
        time.sleep(0.02)
    try:
        proc.kill()
    except OSError:
        pass
    if os.name == "nt" and proc.poll() is None:
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=max(1.0, grace_seconds * 0.5),
            )
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        proc.wait(timeout=max(0.2, grace_seconds * 0.6))
    except subprocess.TimeoutExpired:
        return proc.poll() is not None
    return proc.poll() is not None


def reconcile_parent_status(
    child_statuses: Sequence[ev.TerminalStatus],
    *,
    upstream_terminal_status: Literal["SUCCESS", "CONTEXT_UNAVAILABLE"] | None,
) -> ev.TerminalStatus:
    """Frozen parent status precedence (D512-10 / evaluation.py RawTrialOutcome._trial)."""
    if not child_statuses:
        if upstream_terminal_status == "CONTEXT_UNAVAILABLE":
            return "UPSTREAM_FAILURE"
        return "NO_INCIDENT"
    statuses = set(child_statuses)
    for dominant in ("TIMEOUT", "RUNTIME_ERROR", "CAPACITY_REJECTED"):
        if dominant in statuses:
            return cast(ev.TerminalStatus, dominant)
    if len(statuses) == 1:
        return next(iter(statuses))
    return "PARTIAL_FAILURE"


def capture_git_code_revision(repo_root: Path) -> str:
    """Read live 40-hex Git HEAD SHA from repository."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise EvaluationRuntimeError("Failed to read Git HEAD revision") from exc
    if proc.returncode != 0:
        raise EvaluationRuntimeError("Git rev-parse HEAD failed")
    rev = proc.stdout.decode("ascii", errors="strict").strip().lower()
    if _HEX40_RE.fullmatch(rev) is None:
        raise EvaluationRuntimeError("Invalid Git HEAD commit SHA")
    return rev


def compute_environment_fingerprint() -> str:
    """Deterministic fingerprint of runtime interpreter & platform."""
    info = {
        "machine": platform.machine(),
        "platform": platform.platform(),
        "python_implementation": platform.python_implementation(),
        "python_version": platform.python_version(),
        "system": platform.system(),
    }
    return _sha256_hex(_canonical_json(info))


def compute_source_hashes_digest(
    repo_root: Path,
    extra_files: Sequence[Path] = (),
) -> tuple[str, str]:
    """Measure executed source bundle SHA-256 and combined source+inputs hash digest."""
    bundle = measure_source_bundle(repo_root)
    bundle_sha = _sha256_hex(_canonical_json(bundle.model_dump(mode="json")))
    entries: list[list[Any]] = [[pin.path, pin.sha256] for pin in bundle.files]
    resolved_root = repo_root.resolve()
    for path in sorted(set(extra_files), key=lambda p: str(p)):
        resolved = path.resolve(strict=True)
        rel = (
            resolved.relative_to(resolved_root).as_posix()
            if resolved.is_relative_to(resolved_root)
            else resolved.name
        )
        entries.append([rel, _sha256_hex(resolved.read_bytes())])
    entries.sort(key=lambda item: (item[0], item[1]))
    return bundle_sha, _sha256_hex(_canonical_json(entries))


# ============================================================================
# RAW CAPTURE LEDGER (APPEND-ONLY, BOUNDED, EXCLUSIVE ROOT)
# ============================================================================


class RawCaptureLedger:
    """Bounded, append-only raw capture ledger with cleanup-blocking invariant."""

    def __init__(
        self,
        root_dir: Path,
        *,
        budgets: ExecutionBudgets = ExecutionBudgets(),
    ) -> None:
        if root_dir.exists():
            raise FileExistsError(f"Capture ledger root already exists: {root_dir}")
        self._root = root_dir
        self._budgets = budgets
        self._root.mkdir(parents=True, exist_ok=False)
        for sub in ("inputs", "payloads", "streams", "cleanup"):
            (self._root / sub).mkdir(exist_ok=False)
        self._file_count = 0
        self._total_bytes = 0
        self._parent_rows = 0
        self._seen_trial_ids: set[str] = set()
        self._seen_source_obs_cases: dict[str, ev.ArtifactBinding] = {}
        self._cleanup_blocked = False
        self._raw_jsonl = self._root / "raw_outcomes.jsonl"
        self._source_obs_jsonl = self._root / "source_observations.jsonl"
        self._raw_jsonl.touch(exist_ok=False)
        self._source_obs_jsonl.touch(exist_ok=False)
        self._file_count += 2

    @property
    def root(self) -> Path:
        return self._root

    @property
    def budgets(self) -> ExecutionBudgets:
        return self._budgets

    @property
    def cleanup_blocked(self) -> bool:
        return self._cleanup_blocked

    def mark_cleanup_blocked(self) -> None:
        """Permanently block further trial dispatch on this ledger after cleanup/source failure."""
        self._cleanup_blocked = True

    @property
    def parent_row_count(self) -> int:
        return self._parent_rows

    def _account_write(self, size: int, *, is_new_file: bool) -> None:
        next_files = self._file_count + (1 if is_new_file else 0)
        next_bytes = self._total_bytes + size
        if next_files > self._budgets.max_package_files:
            raise EvaluationRuntimeError("Capture ledger max_package_files exceeded")
        if next_bytes > self._budgets.max_package_bytes:
            raise EvaluationRuntimeError("Capture ledger max_package_bytes exceeded")
        self._file_count = next_files
        self._total_bytes = next_bytes

    def store_content_addressed_blob(
        self, folder: Literal["inputs", "payloads"], raw: bytes
    ) -> ev.ArtifactBinding:
        if len(raw) > self._budgets.max_payload_blob_bytes:
            raise EvaluationRuntimeError(
                f"Blob exceeds max_payload_blob_bytes ({len(raw)})"
            )
        digest = _sha256_hex(raw)
        rel = f"{folder}/{digest}.json"
        target = self._root / rel
        if not target.exists():
            self._account_write(len(raw), is_new_file=True)
            with target.open("xb") as handle:
                handle.write(raw)
        return ev.ArtifactBinding(relative_path=rel, bytes=len(raw), sha256=digest)

    def store_content_addressed_stream(self, raw: bytes) -> ev.ArtifactBinding:
        """Store a captured stream blob content-addressed under streams/<sha256>.bin."""
        if len(raw) > self._budgets.max_payload_blob_bytes:
            raise EvaluationRuntimeError(
                f"Stream exceeds max_payload_blob_bytes ({len(raw)})"
            )
        digest = _sha256_hex(raw)
        rel = f"streams/{digest}.bin"
        target = self._root / rel
        if not target.exists():
            self._account_write(len(raw), is_new_file=True)
            with target.open("xb") as handle:
                handle.write(raw)
        return ev.ArtifactBinding(relative_path=rel, bytes=len(raw), sha256=digest)

    def store_unique_file(self, relative_path: str, raw: bytes) -> ev.ArtifactBinding:
        if len(raw) > self._budgets.max_payload_blob_bytes:
            raise EvaluationRuntimeError(
                f"File {relative_path} exceeds max_payload_blob_bytes"
            )
        target = self._root / relative_path
        self._account_write(len(raw), is_new_file=True)
        with target.open("xb") as handle:
            handle.write(raw)
        return ev.ArtifactBinding(
            relative_path=relative_path,
            bytes=len(raw),
            sha256=_sha256_hex(raw),
        )

    def record_source_observations(
        self, prepared: PreparedCaseInputs
    ) -> ev.ArtifactBinding:
        """Record truth-free case source observations once and return ArtifactBinding."""
        if prepared.case_id in self._seen_source_obs_cases:
            return self._seen_source_obs_cases[prepared.case_id]
        obs_payload = {
            "case_id": prepared.case_id,
            "runtime_case": prepared.runtime_case.model_dump(mode="json"),
            "topology": prepared.topology.model_dump(mode="json"),
            "track": prepared.track,
        }
        raw = _canonical_json(obs_payload)
        assert_truth_free_dispatch_payload(raw)
        binding = self.store_content_addressed_blob("inputs", raw)
        line = (
            _canonical_json(
                {
                    "artifact": binding.model_dump(mode="json"),
                    "case_id": prepared.case_id,
                    "track": prepared.track,
                }
            )
            + b"\n"
        )
        self._account_write(len(line), is_new_file=False)
        with self._source_obs_jsonl.open("ab") as handle:
            handle.write(line)
        self._seen_source_obs_cases[prepared.case_id] = binding
        return binding

    def append_raw_outcome(
        self, outcome: ev.RawTrialOutcome | QualificationRawTrialOutcome
    ) -> ev.ArtifactBinding:
        """Validate, cap-check, and append exactly one terminal record per trial_id."""
        if self._cleanup_blocked:
            raise CleanupVerificationError(
                "Prior trial failed cleanup verification; refusing further dispatch"
            )
        trial_id = outcome.plan.trial_id
        if trial_id in self._seen_trial_ids:
            raise EvaluationRuntimeError(f"Duplicate terminal trial record: {trial_id}")
        if self._parent_rows + 1 > self._budgets.max_parent_rows:
            raise EvaluationRuntimeError("Capture ledger max_parent_rows exceeded")

        if isinstance(outcome, ev.RawTrialOutcome):
            raw = ev.serialize_evaluation_contract(outcome)
        else:
            raw = _canonical_json(outcome.model_dump(mode="json"))
            QualificationRawTrialOutcome.model_validate_json(raw)

        if len(raw) > self._budgets.max_raw_record_bytes:
            raise EvaluationRuntimeError(
                f"Serialized raw trial record exceeds {self._budgets.max_raw_record_bytes} bytes"
            )
        line = raw + b"\n"
        self._account_write(len(line), is_new_file=False)
        with self._raw_jsonl.open("ab") as handle:
            handle.write(line)
        self._seen_trial_ids.add(trial_id)
        self._parent_rows += 1
        if not outcome.cleanup_verified:
            self._cleanup_blocked = True
        return ev.ArtifactBinding(
            relative_path="raw_outcomes.jsonl",
            bytes=len(raw),
            sha256=_sha256_hex(raw),
        )

    def write_summary(self, summary: Mapping[str, Any]) -> ev.ArtifactBinding:
        raw = (
            json.dumps(
                dict(summary),
                sort_keys=True,
                indent=2,
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
            + b"\n"
        )
        return self.store_unique_file("ledger_summary.json", raw)


# ============================================================================
# CHILD EXECUTION SUPERVISOR & TRIAL RUNNER (RUN)
# ============================================================================


def _build_child_failure_outcome(
    *,
    child_id: str,
    slot: PreparedIncidentSlot,
    rt_input_fp: str,
    rt_input_binding: ev.ArtifactBinding,
    status: ev.TerminalStatus,
    failure_code: str,
    capture: ev.ProcessCapture,
    censor_lower_bound_ns: int | None,
) -> ev.ChildOutcome:
    if status == "TIMEOUT" and censor_lower_bound_ns is not None:
        timings: tuple[ev.TimingObservation, ...] = (
            ev.TimingObservation(
                scope="rca_context_assembly_ns",
                availability="RIGHT_CENSORED",
                value_ns=None,
                reason="right_censored",
                censor_lower_bound_ns=censor_lower_bound_ns,
            ),
            ev.TimingObservation(
                scope="rca_core_compute_ns",
                availability="RIGHT_CENSORED",
                value_ns=None,
                reason="right_censored",
                censor_lower_bound_ns=censor_lower_bound_ns,
            ),
            ev.TimingObservation(
                scope="rca_persistence_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="not_applicable",
                censor_lower_bound_ns=None,
            ),
            ev.TimingObservation(
                scope="rca_projection_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="not_applicable",
                censor_lower_bound_ns=None,
            ),
            ev.TimingObservation(
                scope="rca_end_to_end_live_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="not_measured",
                censor_lower_bound_ns=None,
            ),
        )
    else:
        timings = (
            ev.TimingObservation(
                scope="rca_context_assembly_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="process_failure",
                censor_lower_bound_ns=None,
            ),
            ev.TimingObservation(
                scope="rca_core_compute_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="process_failure",
                censor_lower_bound_ns=None,
            ),
            ev.TimingObservation(
                scope="rca_persistence_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="not_applicable",
                censor_lower_bound_ns=None,
            ),
            ev.TimingObservation(
                scope="rca_projection_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="not_applicable",
                censor_lower_bound_ns=None,
            ),
            ev.TimingObservation(
                scope="rca_end_to_end_live_ns",
                availability="UNAVAILABLE",
                value_ns=None,
                reason="not_measured",
                censor_lower_bound_ns=None,
            ),
        )
    missing = ev.OptionalArtifact(value=None, reason="process_failure")
    not_app = ev.OptionalArtifact(value=None, reason="not_applicable")
    return ev.ChildOutcome(
        child_id=child_id,
        incident_id=slot.incident_id,
        incident_revision=slot.incident_revision,
        membership_fingerprint=slot.membership_fingerprint,
        handoff_fingerprint=slot.handoff_fingerprint,
        runtime_input_fingerprint=rt_input_fp,
        logical_analysis_id=None,
        logical_analysis_unavailable_reason="process_failure",
        delivery_coordinates=None,
        delivery_unavailable_reason="not_applicable",
        context_fingerprint=None,
        context_unavailable_reason="process_failure",
        status=status,
        analysis_status=None,
        failure_code=failure_code,
        diagnostic_candidates=(),
        artifacts=ev.OutcomeArtifacts(
            runtime_input=ev.OptionalArtifact(value=rt_input_binding, reason=None),
            context=missing,
            candidate_ledger=missing,
            component_ledger=missing,
            ranking=missing,
            analysis=missing,
            explanation=missing,
            read_projection=not_app,
            handoff=not_app,
        ),
        confidence_metadata=ev.ConfidenceMetadata(),
        timings=timings,
        capture=capture,
    )


def _run_one_child_subprocess(
    *,
    trial_id: str,
    attempt_id: UUID,
    method_id: ev.MethodId,
    code_revision: str,
    executed_source_bundle_sha256: str,
    prepared: PreparedCaseInputs,
    slot: PreparedIncidentSlot,
    ledger: RawCaptureLedger,
    worker_command: Sequence[str],
    worker_cwd: Path,
    budgets: ExecutionBudgets,
    parent_start_ns: int,
    parent_deadline_mono_ns: int,
    cleanup_report_out: dict[str, Any],
    cleanup_verifier: Callable[[Path, bool], bool] | None = None,
    observer: Any | None = None,
    parent_operation_id: str | None = None,
    observation_provenance: Any | None = None,
) -> tuple[ev.ChildOutcome, str | None]:
    """Spawn one isolated worker subprocess, enforce bounds, capture raw streams & artifacts."""
    from contextlib import nullcontext

    from app.rca.observability import active_observer, safe_merge_provenance
    from app.rca.observability_contracts import (
        RCAResourceOwnershipRecord,
        serialize_observation_contract,
    )

    obs = active_observer(observer)
    temp_dir = Path(
        tempfile.mkdtemp(prefix=f"rca_eval_{trial_id[:8]}_{slot.slot_index}_")
    )
    obs_ipc_dir: Path | None = None
    temp_removed = False
    proc: subprocess.Popen[bytes] | None = None
    t_out: threading.Thread | None = None
    t_err: threading.Thread | None = None
    proc_joined = True
    threads_joined = True
    launched_pid: int | None = None
    worker_pid: int | None = None
    worker_op_id: str | None = None
    kill_attempts = 0
    dispatch_req: WorkerDispatchRequest | None = None
    started_utc: datetime | None = None
    cleanup_reserved_ns = int(budgets.child_cleanup_reserved_seconds * 1_000_000_000)

    try:
        dispatch_req, dispatch_wire = build_worker_dispatch_request(
            trial_id=trial_id,
            method_id=method_id,
            code_revision=code_revision,
            executed_source_bundle_sha256=executed_source_bundle_sha256,
            prepared=prepared,
            slot=slot,
        )
        rt_input_binding = ledger.store_content_addressed_blob("inputs", dispatch_wire)

        started_utc = _utc_now()
        start_ns = time.perf_counter_ns()
        work_deadline_ns = min(
            parent_deadline_mono_ns - cleanup_reserved_ns,
            start_ns + int(budgets.child_work_seconds * 1_000_000_000),
        )

        # If parent deadline (less cleanup reserve) is already exhausted before launch,
        # record an unlaunched TIMEOUT without spawning past the parent budget.
        if work_deadline_ns <= start_ns:
            ended_utc = _utc_now()
            if ended_utc < started_utc:
                ended_utc = started_utc
            censor_ns = max(0, start_ns - parent_start_ns)
            unlaunched_capture = ev.ProcessCapture(
                argv_redacted=(),
                launched_pid=None,
                worker_pid=None,
                worker_unavailable_reason="not_launched",
                exit_code=None,
                unavailable_reason="not_launched",
                stdout=None,
                stderr=None,
                started_utc=started_utc,
                ended_utc=ended_utc,
                elapsed_ns=0,
            )
            child_outcome = _build_child_failure_outcome(
                child_id=dispatch_req.child_id,
                slot=slot,
                rt_input_fp=dispatch_req.runtime_input_fingerprint,
                rt_input_binding=rt_input_binding,
                status="TIMEOUT",
                failure_code="PARENT_DEADLINE_EXHAUSTED",
                capture=unlaunched_capture,
                censor_lower_bound_ns=censor_ns,
            )
            cleanup_report_out.update(
                {
                    "child_id": dispatch_req.child_id,
                    "launched_pid": None,
                    "process_joined": True,
                    "threads_joined": True,
                    "temp_dir_removed": False,
                    "timed_out": True,
                    "stream_truncated": False,
                }
            )
            return child_outcome, None

        # Clean worker environment: remove any accidental truth/eval override variables
        # and any ambient observer IPC variables.
        child_env = {
            k: v
            for k, v in os.environ.items()
            if k not in _OBS_ENV_KEYS
            and not any(
                tok in k.upper()
                for tok in ("TRUTH", "ORACLE", "FAULT_INJECT", "HELDOUT")
            )
        }
        child_env["PYTHONDONTWRITEBYTECODE"] = "1"
        child_env["PYTHONIOENCODING"] = "utf-8"
        child_env["AEGISOPS_WORKER_ARTIFACT_DIR"] = str(temp_dir)
        obs_snapshot_file: Path | None = None
        if obs is not None:
            try:
                obs_ipc_dir = Path(
                    tempfile.mkdtemp(
                        prefix=f"rca_eval_obs_{trial_id[:8]}_{slot.slot_index}_"
                    )
                )
                obs_snapshot_file = obs_ipc_dir / "child_snapshot.json"
                child_env[_OBS_ENV_CONFIG] = base64.b64encode(
                    serialize_observation_contract(obs.config)
                ).decode("ascii")
                child_env[_OBS_ENV_SNAPSHOT_PATH] = str(obs_snapshot_file)
                child_env[_OBS_ENV_TRIAL_ID] = trial_id
                child_env[_OBS_ENV_ATTEMPT_ID] = str(attempt_id)
            except Exception:
                obs_snapshot_file = None

        portable_argv = redact_argv(
            ("python", "-B", "scripts/run_phase5_rca_evaluation.py", "--worker")
            if len(worker_command) >= 3
            and str(worker_command[-1]) == "--worker"
            and "run_phase5_rca_evaluation.py" in str(worker_command[-2])
            else tuple(worker_command)
        )

        overflow_event = threading.Event()
        stdout_buf = _StreamBuffer(
            limit=budgets.max_stdout_bytes,
            data=bytearray(),
            overflow_event=overflow_event,
        )
        stderr_buf = _StreamBuffer(
            limit=budgets.max_stderr_bytes,
            data=bytearray(),
            overflow_event=overflow_event,
        )

        proc = subprocess.Popen(
            list(worker_command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(worker_cwd),
            env=child_env,
        )
        launched_pid = proc.pid
        assert proc.stdin is not None
        assert proc.stdout is not None
        assert proc.stderr is not None

        worker_prov = (
            safe_merge_provenance(
                observation_provenance,
                tenant_id=str(dispatch_req.expected_tenant_id),
                environment=dispatch_req.expected_environment,
                incident_id=str(dispatch_req.expected_incident_id),
                incident_revision=dispatch_req.expected_revision,
                incident_revision_fingerprint=dispatch_req.expected_revision_fingerprint,
                handoff_fingerprint=dispatch_req.expected_handoff_fingerprint,
                topology_fingerprint=dispatch_req.topology.snapshot_fingerprint,
                config_version=dispatch_req.policy_version,
                config_fingerprint=dispatch_req.policy_fingerprint,
                code_revision=dispatch_req.code_revision,
                executed_source_bundle_sha256=dispatch_req.executed_source_bundle_sha256,
                run_id=trial_id,
                scenario_id=prepared.case_id,
                correlation_id=dispatch_req.child_id,
                native_attempt_id=str(attempt_id),
            )
            if obs is not None
            else None
        )
        worker_cm: Any = (
            obs.operation(
                "evaluation.worker_attempt",
                route="EVALUATION_WORKER_ATTEMPT",
                provenance=worker_prov,
                parent_operation_id=parent_operation_id,
                attempt_number=1,
            )
            if obs is not None and worker_prov is not None
            else nullcontext(None)
        )

        with worker_cm as worker_span:
            if worker_span is not None:
                worker_op_id = worker_span.operation_id
            try:
                t_out = threading.Thread(
                    target=_drain_stream_bounded,
                    args=(proc.stdout, stdout_buf),
                    daemon=True,
                )
                t_err = threading.Thread(
                    target=_drain_stream_bounded,
                    args=(proc.stderr, stderr_buf),
                    daemon=True,
                )
                t_out.start()
                t_err.start()

                try:
                    proc.stdin.write(dispatch_wire)
                    proc.stdin.flush()
                except BrokenPipeError:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass

                timed_out = False
                stream_overflow = False
                while True:
                    if proc.poll() is not None:
                        break
                    if overflow_event.is_set():
                        stream_overflow = True
                        kill_attempts += 1
                        proc_joined = _kill_process_tree(
                            proc, budgets.child_cleanup_reserved_seconds
                        )
                        break
                    now_ns = time.perf_counter_ns()
                    if now_ns >= work_deadline_ns:
                        timed_out = True
                        kill_attempts += 1
                        proc_joined = _kill_process_tree(
                            proc, budgets.child_cleanup_reserved_seconds
                        )
                        break
                    remaining_s = (work_deadline_ns - now_ns) / 1_000_000_000
                    time.sleep(min(0.02, max(0.002, remaining_s)))

                join_budget = min(2.0, budgets.child_cleanup_reserved_seconds)
                t_out.join(timeout=join_budget)
                t_err.join(timeout=join_budget)
                threads_joined = (not t_out.is_alive()) and (not t_err.is_alive())
                if proc.poll() is None:
                    kill_attempts += 1
                    proc_joined = _kill_process_tree(
                        proc, budgets.child_cleanup_reserved_seconds
                    )
                else:
                    proc_joined = True

                elapsed_ns = max(0, time.perf_counter_ns() - start_ns)
                ended_utc = _utc_now()
                if ended_utc < started_utc:
                    ended_utc = started_utc

                stdout_binding = ledger.store_content_addressed_stream(
                    bytes(stdout_buf.data)
                )
                stderr_binding = ledger.store_content_addressed_stream(
                    bytes(stderr_buf.data)
                )
                stdout_capture = ev.StreamCapture(
                    artifact=stdout_binding,
                    observed_bytes=stdout_buf.observed_bytes,
                    truncated=stdout_buf.truncated,
                )
                stderr_capture = ev.StreamCapture(
                    artifact=stderr_binding,
                    observed_bytes=stderr_buf.observed_bytes,
                    truncated=stderr_buf.truncated,
                )
                exit_code = proc.returncode
                stream_truncated = (
                    stdout_buf.truncated or stderr_buf.truncated or stream_overflow
                )

                # Parse structured terminal worker frame from stdout if clean and non-truncated.
                parsed_frame: dict[str, Any] | None = None
                if not timed_out and not stream_truncated:
                    for line in bytes(stdout_buf.data).splitlines():
                        stripped = line.strip()
                        if not stripped:
                            continue
                        try:
                            candidate = _decode_strict_json_object(
                                stripped, budgets.max_stdout_bytes
                            )
                            if candidate.get("kind") in ("result", "failure"):
                                parsed_frame = candidate
                        except Exception:
                            continue

                worker_pid_reason: ev.UnavailableReason | None = "process_failure"
                if (
                    parsed_frame is not None
                    and isinstance(parsed_frame.get("worker_pid"), int)
                    and type(parsed_frame["worker_pid"]) is int
                    and parsed_frame["worker_pid"] > 0
                ):
                    worker_pid = parsed_frame["worker_pid"]
                    worker_pid_reason = None
                elif exit_code == 0 and launched_pid is not None:
                    worker_pid = launched_pid
                    worker_pid_reason = None

                process_capture = ev.ProcessCapture(
                    argv_redacted=portable_argv,
                    launched_pid=launched_pid,
                    worker_pid=worker_pid,
                    worker_unavailable_reason=worker_pid_reason,
                    exit_code=exit_code,
                    unavailable_reason=None
                    if exit_code is not None
                    else "process_failure",
                    stdout=stdout_capture,
                    stderr=stderr_capture,
                    started_utc=started_utc,
                    ended_utc=ended_utc,
                    elapsed_ns=elapsed_ns,
                )

                semantic_child_digest: str | None = None
                if timed_out:
                    child_outcome = _build_child_failure_outcome(
                        child_id=dispatch_req.child_id,
                        slot=slot,
                        rt_input_fp=dispatch_req.runtime_input_fingerprint,
                        rt_input_binding=rt_input_binding,
                        status="TIMEOUT",
                        failure_code="TIMEOUT",
                        capture=process_capture,
                        censor_lower_bound_ns=elapsed_ns,
                    )
                elif stream_truncated:
                    child_outcome = _build_child_failure_outcome(
                        child_id=dispatch_req.child_id,
                        slot=slot,
                        rt_input_fp=dispatch_req.runtime_input_fingerprint,
                        rt_input_binding=rt_input_binding,
                        status="CAPACITY_REJECTED",
                        failure_code="STREAM_CAP_EXCEEDED",
                        capture=process_capture,
                        censor_lower_bound_ns=None,
                    )
                elif (
                    exit_code == 0
                    and parsed_frame is not None
                    and parsed_frame.get("kind") == "result"
                    and isinstance(parsed_frame.get("value"), dict)
                ):
                    try:
                        worker_res = WorkerExecutionResult.model_validate_json(
                            _canonical_json(parsed_frame["value"])
                        )
                        if (
                            worker_res.child_id != dispatch_req.child_id
                            or worker_res.incident_id != slot.incident_id
                            or worker_res.incident_revision != slot.incident_revision
                            or worker_res.runtime_input_fingerprint
                            != dispatch_req.runtime_input_fingerprint
                        ):
                            raise EvaluationRuntimeError(
                                "Worker result identity mismatch"
                            )

                        # Copy content-addressed artifacts from temp_dir into ledger payloads/.
                        artifact_map = dict(worker_res.artifacts)
                        bound_artifacts: dict[str, ev.OptionalArtifact] = {}
                        for field_name in (
                            "runtime_input",
                            "context",
                            "candidate_ledger",
                            "component_ledger",
                            "ranking",
                            "analysis",
                            "explanation",
                            "read_projection",
                            "handoff",
                        ):
                            if field_name == "runtime_input":
                                bound_artifacts[field_name] = ev.OptionalArtifact(
                                    value=rt_input_binding, reason=None
                                )
                                continue
                            rec = artifact_map.get(field_name)
                            if rec is None:
                                bound_artifacts[field_name] = ev.OptionalArtifact(
                                    value=None, reason="not_applicable"
                                )
                                continue
                            src_file = temp_dir / rec.filename
                            if not src_file.is_file():
                                raise EvaluationRuntimeError(
                                    f"Worker declared missing artifact: {rec.filename}"
                                )
                            blob_raw = src_file.read_bytes()
                            if (
                                len(blob_raw) != rec.bytes
                                or _sha256_hex(blob_raw) != rec.sha256
                            ):
                                raise EvaluationRuntimeError(
                                    f"Worker artifact digest mismatch: {rec.filename}"
                                )
                            binding = ledger.store_content_addressed_blob(
                                "payloads", blob_raw
                            )
                            bound_artifacts[field_name] = ev.OptionalArtifact(
                                value=binding, reason=None
                            )

                        child_outcome = ev.ChildOutcome(
                            child_id=worker_res.child_id,
                            incident_id=worker_res.incident_id,
                            incident_revision=worker_res.incident_revision,
                            membership_fingerprint=worker_res.membership_fingerprint,
                            handoff_fingerprint=worker_res.handoff_fingerprint,
                            runtime_input_fingerprint=worker_res.runtime_input_fingerprint,
                            logical_analysis_id=worker_res.logical_analysis_id,
                            logical_analysis_unavailable_reason=worker_res.logical_analysis_unavailable_reason,
                            delivery_coordinates=None,
                            delivery_unavailable_reason="not_applicable",
                            context_fingerprint=worker_res.context_fingerprint,
                            context_unavailable_reason=worker_res.context_unavailable_reason,
                            status=worker_res.status,
                            analysis_status=worker_res.analysis_status,
                            failure_code=worker_res.failure_code,
                            diagnostic_candidates=worker_res.diagnostic_candidates,
                            artifacts=ev.OutcomeArtifacts(**bound_artifacts),
                            confidence_metadata=ev.ConfidenceMetadata(),
                            timings=worker_res.timings,
                            capture=process_capture,
                        )
                        semantic_child_digest = worker_res.semantic_child_digest
                    except Exception:
                        child_outcome = _build_child_failure_outcome(
                            child_id=dispatch_req.child_id,
                            slot=slot,
                            rt_input_fp=dispatch_req.runtime_input_fingerprint,
                            rt_input_binding=rt_input_binding,
                            status="RUNTIME_ERROR",
                            failure_code="INVALID_WORKER_OUTPUT",
                            capture=process_capture,
                            censor_lower_bound_ns=None,
                        )
                else:
                    fail_status: ev.TerminalStatus = "RUNTIME_ERROR"
                    fail_code = "WORKER_EXIT_NONZERO"
                    if (
                        parsed_frame is not None
                        and parsed_frame.get("kind") == "failure"
                    ):
                        declared_status = parsed_frame.get("status")
                        if declared_status in (
                            "CAPACITY_REJECTED",
                            "RUNTIME_ERROR",
                            "TIMEOUT",
                        ):
                            fail_status = cast(ev.TerminalStatus, declared_status)
                        declared_code = parsed_frame.get("failure_code")
                        if isinstance(declared_code, str) and declared_code.strip():
                            fail_code = declared_code.strip()[:128]
                    child_outcome = _build_child_failure_outcome(
                        child_id=dispatch_req.child_id,
                        slot=slot,
                        rt_input_fp=dispatch_req.runtime_input_fingerprint,
                        rt_input_binding=rt_input_binding,
                        status=fail_status,
                        failure_code=fail_code,
                        capture=process_capture,
                        censor_lower_bound_ns=None,
                    )

                cleanup_report_out.update(
                    {
                        "child_id": dispatch_req.child_id,
                        "launched_pid": launched_pid,
                        "process_joined": proc_joined,
                        "threads_joined": threads_joined,
                        "temp_dir_removed": False,
                        "timed_out": timed_out,
                        "stream_truncated": stream_truncated,
                    }
                )
            except BaseException:
                if worker_span is not None:
                    try:
                        worker_span.classify_failure(
                            failure_code="EVALUATION_FAILURE", recoverable=False
                        )
                    except Exception:
                        pass
                raise

            if obs is not None:
                try:
                    if (
                        obs_snapshot_file is not None
                        and obs_snapshot_file.is_file()
                        and not obs_snapshot_file.is_symlink()
                    ):
                        with obs_snapshot_file.open("rb") as snap_fh:
                            raw_snap = snap_fh.read(obs.config.max_ledger_bytes + 1)
                        obs.record_child_snapshot(raw_snap)
                    else:
                        obs.record_ipc_loss("IPC_UNAVAILABLE")
                except Exception:
                    try:
                        obs.record_ipc_loss("IPC_UNAVAILABLE")
                    except Exception:
                        pass

            if worker_span is not None:
                try:
                    if child_outcome.status in (
                        "COMPLETE",
                        "INSUFFICIENT_CONTEXT",
                        "AMBIGUOUS",
                    ):
                        bind_updates: dict[str, Any] = {}
                        if child_outcome.logical_analysis_id is not None:
                            bind_updates["analysis_id"] = str(
                                child_outcome.logical_analysis_id
                            )
                        if child_outcome.context_fingerprint is not None:
                            bind_updates["context_fingerprint"] = (
                                child_outcome.context_fingerprint
                            )
                        if bind_updates:
                            worker_span.bind(
                                safe_merge_provenance(worker_prov, **bind_updates)
                            )
                        worker_span.set_fields(
                            business_reason=child_outcome.status,
                            reported_failure_count=0,
                        )
                    elif child_outcome.status == "TIMEOUT":
                        worker_span.set_fields(
                            business_reason=child_outcome.failure_code or "TIMEOUT",
                            reported_failure_count=1,
                        )
                        worker_span.fail(
                            failure_code="EVALUATION_TIMEOUT",
                            failure_type="TimeoutError",
                            status="TIMEOUT",
                            recoverable=False,
                        )
                    else:
                        worker_span.set_fields(
                            business_reason=child_outcome.failure_code
                            or child_outcome.status,
                            reported_failure_count=1,
                        )
                        worker_span.fail(
                            failure_code="EVALUATION_FAILURE",
                            failure_type="EvaluationRuntimeError",
                            status="FAILURE",
                            recoverable=False,
                        )
                except Exception:
                    pass
            return child_outcome, semantic_child_digest
    finally:
        if proc is not None and proc.poll() is None:
            kill_attempts += 1
            proc_joined = _kill_process_tree(
                proc, budgets.child_cleanup_reserved_seconds
            )
            cleanup_report_out["process_joined"] = proc_joined
        if t_out is not None and t_out.is_alive():
            t_out.join(timeout=1.0)
        if t_err is not None and t_err.is_alive():
            t_err.join(timeout=1.0)
        if t_out is not None or t_err is not None:
            cleanup_report_out["threads_joined"] = (
                t_out is None or not t_out.is_alive()
            ) and (t_err is None or not t_err.is_alive())
        try:
            shutil.rmtree(temp_dir, ignore_errors=False)
            temp_removed = not temp_dir.exists()
        except OSError:
            temp_removed = not temp_dir.exists()
        if cleanup_verifier is not None:
            temp_removed = bool(cleanup_verifier(temp_dir, temp_removed))
        cleanup_report_out["temp_dir_removed"] = temp_removed
        if obs_ipc_dir is not None:
            shutil.rmtree(obs_ipc_dir, ignore_errors=True)
        if (
            obs is not None
            and launched_pid is not None
            and dispatch_req is not None
            and started_utc is not None
        ):
            try:
                created_utc = (
                    started_utc.astimezone(timezone.utc)
                    .isoformat(timespec="microseconds")
                    .replace("+00:00", "Z")
                )
                obs.record_resource(
                    RCAResourceOwnershipRecord.model_validate(
                        dict(
                            schema_version="rca-resource/1.0",
                            resource_id=str(uuid4()),
                            resource_kind="business_worker",
                            owner_id=obs.collector_id,
                            operation_id={
                                "value": worker_op_id,
                                "reason": None
                                if worker_op_id is not None
                                else "not_available",
                            },
                            child_id={"value": dispatch_req.child_id, "reason": None},
                            launched_pid={"value": launched_pid, "reason": None},
                            worker_pid={
                                "value": worker_pid,
                                "reason": None
                                if worker_pid is not None
                                else "not_available",
                            },
                            created_at=created_utc,
                            cleanup_attempt_count=kill_attempts,
                            stop_attempted=kill_attempts > 0,
                            completion="COMPLETED"
                            if (proc_joined and threads_joined and temp_removed)
                            else "PENDING",
                            availability_reason=None,
                        )
                    )
                )
            except Exception:
                pass


def _combine_parent_capture(
    *,
    trial_id: str,
    attempt_id: UUID,
    children: Sequence[ev.ChildOutcome],
    started_utc: datetime,
    ended_utc: datetime,
    elapsed_ns: int,
    ledger: RawCaptureLedger,
) -> ev.ProcessCapture:
    if not children:
        return ev.ProcessCapture(
            argv_redacted=(),
            launched_pid=None,
            worker_pid=None,
            worker_unavailable_reason="not_launched",
            exit_code=None,
            unavailable_reason="not_launched",
            stdout=None,
            stderr=None,
            started_utc=started_utc,
            ended_utc=ended_utc,
            elapsed_ns=elapsed_ns,
        )
    if len(children) == 1:
        cap = children[0].capture
        return cap.model_copy(
            update={
                "started_utc": min(started_utc, cap.started_utc),
                "ended_utc": max(ended_utc, cap.ended_utc),
                "elapsed_ns": max(elapsed_ns, cap.elapsed_ns),
            }
        )

    # Multi-child Track B fanout: retain canonical index over child streams without
    # discarding any child's individual ProcessCapture.
    first_cap = children[0].capture
    exit_codes = [c.capture.exit_code for c in children]
    if any(code is None for code in exit_codes):
        parent_exit: int | None = None
        parent_unavail: ev.UnavailableReason | None = "process_failure"
    elif all(code == 0 for code in exit_codes):
        parent_exit = 0
        parent_unavail = None
    else:
        parent_exit = next(
            code for code in exit_codes if code is not None and code != 0
        )
        parent_unavail = None

    stdout_index = _canonical_json(
        [
            {
                "child_id": c.child_id,
                "stdout": c.capture.stdout.model_dump(mode="json")
                if c.capture.stdout
                else None,
            }
            for c in children
        ]
    )
    stderr_index = _canonical_json(
        [
            {
                "child_id": c.child_id,
                "stderr": c.capture.stderr.model_dump(mode="json")
                if c.capture.stderr
                else None,
            }
            for c in children
        ]
    )
    stdout_binding = ledger.store_content_addressed_stream(stdout_index)
    stderr_binding = ledger.store_content_addressed_stream(stderr_index)

    return ev.ProcessCapture(
        argv_redacted=first_cap.argv_redacted,
        launched_pid=first_cap.launched_pid,
        worker_pid=first_cap.worker_pid,
        worker_unavailable_reason=first_cap.worker_unavailable_reason,
        exit_code=parent_exit,
        unavailable_reason=parent_unavail,
        stdout=ev.StreamCapture(
            artifact=stdout_binding,
            observed_bytes=len(stdout_index),
            truncated=False,
        ),
        stderr=ev.StreamCapture(
            artifact=stderr_binding,
            observed_bytes=len(stderr_index),
            truncated=False,
        ),
        started_utc=started_utc,
        ended_utc=ended_utc,
        elapsed_ns=elapsed_ns,
    )


def run_evaluation_trial(
    *,
    plan: ev.TrialPlan | QualificationTrialPlan,
    prepared: PreparedCaseInputs,
    protocol_fingerprint: str,
    repo_root: Path,
    ledger: RawCaptureLedger,
    worker_command: Sequence[str] | None = None,
    worker_cwd: Path | None = None,
    budgets: ExecutionBudgets | None = None,
    extra_source_files: Sequence[Path] = (),
    cleanup_verifier: Callable[[Path, bool], bool] | None = None,
    observer: Any | None = None,
    parent_operation_id: str | None = None,
    observation_provenance: Any | None = None,
) -> ev.RawTrialOutcome | QualificationRawTrialOutcome:
    """RUN entry point: execute one scheduled trial serially with zero retries.

    Enforces:
    - Cleanup blocking if any prior trial left unresolved cleanup;
    - Exact slot-count reconciliation (`len(prepared.incident_slots) == plan.planned_child_slots`);
    - Zero subprocess launches on zero-emission Track B cases (`NO_INCIDENT` / `UPSTREAM_FAILURE`);
    - Hard child work + cleanup deadlines and parent total deadline;
    - Before/after source hash verification;
    - Truth-free dispatch and bounded raw capture ledger recording.
    """
    from contextlib import nullcontext

    from app.rca.observability import active_observer, safe_merge_provenance

    obs = active_observer(observer)
    trial_prov = (
        safe_merge_provenance(
            observation_provenance,
            run_id=getattr(plan, "trial_id", None),
            scenario_id=getattr(getattr(plan, "key", None), "case_id", None),
        )
        if obs is not None
        else None
    )
    trial_cm: Any = (
        obs.operation(
            "evaluation.trial",
            route="EVALUATION_TRIAL",
            provenance=trial_prov,
            parent_operation_id=parent_operation_id,
        )
        if obs is not None and trial_prov is not None
        else nullcontext(None)
    )
    parent_deadline_exceeded = False

    with trial_cm as trial_span:
        try:
            if ledger.cleanup_blocked:
                raise CleanupVerificationError(
                    "Cannot dispatch trial while prior cleanup remains unresolved"
                )
            if len(prepared.incident_slots) != plan.planned_child_slots:
                raise EvaluationRuntimeError(
                    f"Planned child slots ({plan.planned_child_slots}) differ from prepared incident slots ({len(prepared.incident_slots)})"
                )

            active_budgets = budgets or ledger.budgets
            script_path = repo_root / "scripts/run_phase5_rca_evaluation.py"
            resolved_worker_cmd = (
                tuple(worker_command)
                if worker_command is not None
                else (sys.executable, "-B", str(script_path), "--worker")
            )
            resolved_cwd = worker_cwd or (repo_root / "backend")

            # Authenticate live source bundle + extra pinned files BEFORE execution.
            source_files_to_hash = list(extra_source_files)
            if script_path.is_file():
                source_files_to_hash.append(script_path)
            bundle_sha_before, source_hashes_before = compute_source_hashes_digest(
                repo_root, source_files_to_hash
            )
            code_revision = capture_git_code_revision(repo_root)
            env_fingerprint = compute_environment_fingerprint()
            attempt_id = uuid4()

            if trial_span is not None:
                try:
                    slot_tenants = {str(s.tenant_id) for s in prepared.incident_slots}
                    slot_envs = {s.environment for s in prepared.incident_slots}
                    trial_bind: dict[str, Any] = {
                        "run_id": plan.trial_id,
                        "scenario_id": plan.key.case_id,
                        "topology_fingerprint": prepared.topology.snapshot_fingerprint,
                        "config_fingerprint": plan.policy_fingerprint,
                        "code_revision": code_revision,
                        "executed_source_bundle_sha256": bundle_sha_before,
                        "native_attempt_id": str(attempt_id),
                    }
                    if len(slot_tenants) == 1:
                        trial_bind["tenant_id"] = next(iter(slot_tenants))
                    if len(slot_envs) == 1:
                        trial_bind["environment"] = next(iter(slot_envs))
                    trial_prov = safe_merge_provenance(trial_prov, **trial_bind)
                    trial_span.bind(trial_prov)
                except Exception:
                    pass

            source_obs_binding = ledger.record_source_observations(prepared)
            parent_rt_input_fp = compute_runtime_input_fingerprint(
                runtime_case=prepared.runtime_case,
                topology=prepared.topology,
                slot_handoffs=tuple(s.raw_handoff for s in prepared.incident_slots),
            )

            started_utc = _utc_now()
            parent_start_ns = time.perf_counter_ns()
            parent_deadline_mono_ns = parent_start_ns + (
                plan.parent_deadline_seconds * 1_000_000_000
            )

            children: list[ev.ChildOutcome] = []
            child_semantic_digests: list[tuple[str, str | None]] = []
            child_cleanup_reports: list[dict[str, Any]] = []

            for slot in prepared.incident_slots:
                cleanup_info: dict[str, Any] = {}
                child_outcome, child_sem_digest = _run_one_child_subprocess(
                    trial_id=plan.trial_id,
                    attempt_id=attempt_id,
                    method_id=plan.key.method_id,
                    code_revision=code_revision,
                    executed_source_bundle_sha256=bundle_sha_before,
                    prepared=prepared,
                    slot=slot,
                    ledger=ledger,
                    worker_command=resolved_worker_cmd,
                    worker_cwd=resolved_cwd,
                    budgets=active_budgets,
                    parent_start_ns=parent_start_ns,
                    parent_deadline_mono_ns=parent_deadline_mono_ns,
                    cleanup_report_out=cleanup_info,
                    cleanup_verifier=cleanup_verifier,
                    observer=obs,
                    parent_operation_id=trial_span.operation_id
                    if trial_span is not None
                    else None,
                    observation_provenance=trial_prov,
                )
                children.append(child_outcome)
                child_semantic_digests.append(
                    (child_outcome.child_id, child_sem_digest)
                )
                child_cleanup_reports.append(cleanup_info)

            parent_elapsed_ns = max(0, time.perf_counter_ns() - parent_start_ns)
            ended_utc = _utc_now()
            if ended_utc < started_utc:
                ended_utc = started_utc

            # Re-verify source hashes AFTER execution to catch any mid-run source mutation.
            bundle_sha_after, source_hashes_after = compute_source_hashes_digest(
                repo_root, source_files_to_hash
            )
            source_unchanged = (
                bundle_sha_before == bundle_sha_after
                and source_hashes_before == source_hashes_after
            )

            all_children_cleaned = all(
                report["process_joined"]
                and report["threads_joined"]
                and report["temp_dir_removed"]
                for report in child_cleanup_reports
            )
            cleanup_verified = all_children_cleaned and source_unchanged

            cleanup_payload = _canonical_json(
                {
                    "attempt_id": str(attempt_id),
                    "automatic_retries": active_budgets.automatic_retries,
                    "child_reports": child_cleanup_reports,
                    "cleanup_verified": cleanup_verified,
                    "source_hashes_after": source_hashes_after,
                    "source_hashes_before": source_hashes_before,
                    "source_unchanged": source_unchanged,
                    "trial_id": plan.trial_id,
                }
            )
            cleanup_binding = ledger.store_unique_file(
                f"cleanup/{plan.trial_id[:16]}_{attempt_id.hex[:8]}.json",
                cleanup_payload,
            )

            parent_status = reconcile_parent_status(
                tuple(c.status for c in children),
                upstream_terminal_status=prepared.upstream_terminal_status,
            )
            parent_capture = _combine_parent_capture(
                trial_id=plan.trial_id,
                attempt_id=attempt_id,
                children=children,
                started_utc=started_utc,
                ended_utc=ended_utc,
                elapsed_ns=parent_elapsed_ns,
                ledger=ledger,
            )
            if parent_capture.elapsed_ns > plan.parent_deadline_seconds * 1_000_000_000:
                ledger.mark_cleanup_blocked()
                parent_deadline_exceeded = True
                raise EvaluationRuntimeError(
                    "Observed parent wall duration exceeded frozen parent_deadline_seconds"
                )

            # Semantic output fingerprint: present iff at least one child produced a validated semantic output.
            semantic_fp: str | None
            output_unavail: ev.UnavailableReason | None
            if not children:
                semantic_fp = None
                output_unavail = (
                    "expected_upstream_failure"
                    if parent_status == "UPSTREAM_FAILURE"
                    else "not_applicable"
                )
            elif any(digest is not None for _, digest in child_semantic_digests):
                semantic_fp = _sha256_hex(
                    _canonical_json(
                        {
                            "children": [
                                {
                                    "incident_id": str(c.incident_id),
                                    "incident_revision": c.incident_revision,
                                    "semantic_child_digest": digest,
                                    "status": c.status,
                                }
                                for c, (_, digest) in zip(
                                    children, child_semantic_digests
                                )
                            ],
                            "parent_status": parent_status,
                        }
                    )
                )
                output_unavail = None
            else:
                semantic_fp = None
                output_unavail = "process_failure"

            if not source_unchanged:
                ledger.mark_cleanup_blocked()
                raise SourceMutationError(
                    "Source hashes mutated during evaluation trial"
                )

            # If cleanup failed on an otherwise COMPLETE trial, downgrade to RUNTIME_ERROR
            # before recording so RawTrialOutcome invariant holds and ledger blocks next trial.
            if parent_status == "COMPLETE" and not cleanup_verified:
                parent_status = "RUNTIME_ERROR"
                children = [
                    _build_child_failure_outcome(
                        child_id=c.child_id,
                        slot=prepared.incident_slots[idx],
                        rt_input_fp=c.runtime_input_fingerprint,
                        rt_input_binding=c.artifacts.runtime_input.value
                        or source_obs_binding,
                        status="RUNTIME_ERROR",
                        failure_code="CLEANUP_VERIFICATION_FAILED",
                        capture=c.capture,
                        censor_lower_bound_ns=None,
                    )
                    for idx, c in enumerate(children)
                ]
                semantic_fp = None
                output_unavail = "process_failure"

            common_kwargs: dict[str, Any] = dict(
                protocol_fingerprint=protocol_fingerprint,
                executed_source_bundle_sha256=bundle_sha_before,
                code_revision=code_revision,
                environment_fingerprint=env_fingerprint,
                attempt_id=attempt_id,
                runtime_input_fingerprint=parent_rt_input_fp,
                source_observations=source_obs_binding,
                semantic_output_fingerprint=semantic_fp,
                output_unavailable_reason=output_unavail,
                original_phase4_raw=prepared.original_phase4_raw,
                phase4_run_locator=prepared.phase4_run_locator,
                status=parent_status,
                children=tuple(children),
                capture=parent_capture,
                cleanup_verified=cleanup_verified,
                cleanup_evidence=cleanup_binding,
                source_hashes_before=source_hashes_before,
                source_hashes_after=source_hashes_after,
            )

            outcome: ev.RawTrialOutcome | QualificationRawTrialOutcome
            if isinstance(plan, ev.TrialPlan):
                outcome = ev.RawTrialOutcome(plan=plan, **common_kwargs)
            else:
                outcome = QualificationRawTrialOutcome(plan=plan, **common_kwargs)

            ledger.append_raw_outcome(outcome)
            if not cleanup_verified:
                raise CleanupVerificationError(
                    "Trial cleanup verification failed; blocking subsequent dispatch"
                )
        except BaseException:
            if trial_span is not None:
                try:
                    if parent_deadline_exceeded:
                        trial_span.classify_failure(
                            failure_code="EVALUATION_TIMEOUT",
                            status="TIMEOUT",
                            recoverable=False,
                        )
                    else:
                        trial_span.classify_failure(
                            failure_code="EVALUATION_FAILURE", recoverable=False
                        )
                except Exception:
                    pass
            raise

        if trial_span is not None:
            try:
                failed_children = sum(
                    1
                    for c in outcome.children
                    if c.status not in ("COMPLETE", "INSUFFICIENT_CONTEXT", "AMBIGUOUS")
                )
                if outcome.status in (
                    "COMPLETE",
                    "INSUFFICIENT_CONTEXT",
                    "AMBIGUOUS",
                    "NO_INCIDENT",
                ):
                    trial_span.set_fields(
                        business_reason=outcome.status,
                        reported_failure_count=0,
                    )
                elif outcome.status == "TIMEOUT":
                    trial_span.set_fields(
                        business_reason="TIMEOUT",
                        reported_failure_count=failed_children or 1,
                    )
                    trial_span.fail(
                        failure_code="EVALUATION_TIMEOUT",
                        failure_type="TimeoutError",
                        status="TIMEOUT",
                        recoverable=False,
                    )
                else:
                    trial_span.set_fields(
                        business_reason=outcome.status,
                        reported_failure_count=failed_children
                        if outcome.children
                        else 1,
                    )
                    trial_span.fail(
                        failure_code="EVALUATION_FAILURE",
                        failure_type="RCAFailure",
                        status="FAILURE",
                        recoverable=False,
                    )
            except Exception:
                pass
        return outcome


# ============================================================================
# RECONCILIATION & IDENTICAL-INPUT / REPEAT-EQUALITY VERIFIERS
# ============================================================================


def verify_identical_method_inputs(
    outcomes: Sequence[ev.RawTrialOutcome | QualificationRawTrialOutcome],
) -> dict[str, str]:
    """Verify every method on the same (partition, case_id) received identical runtime inputs."""
    by_case: dict[tuple[str, str], tuple[str, str]] = {}
    for rec in outcomes:
        case_key = (rec.plan.key.partition, rec.plan.key.case_id)
        observed = (rec.runtime_input_fingerprint, rec.source_observations.sha256)
        prior = by_case.get(case_key)
        if prior is None:
            by_case[case_key] = observed
        elif prior != observed:
            raise EvaluationRuntimeError(
                f"Identical-input violation on {case_key}: methods saw different runtime inputs"
            )
    return {f"{p}:{c}": fp for (p, c), (fp, _) in sorted(by_case.items())}


def verify_repeat_semantic_equality(
    outcomes: Sequence[ev.RawTrialOutcome | QualificationRawTrialOutcome],
) -> dict[str, str | None]:
    """Verify repeated trials for the same (partition, case_id, method_id) match semantically."""
    by_pair: dict[tuple[str, str, str], tuple[str, str | None]] = {}
    for rec in outcomes:
        pair_key = (
            rec.plan.key.partition,
            rec.plan.key.case_id,
            rec.plan.key.method_id,
        )
        observed = (rec.status, rec.semantic_output_fingerprint)
        prior = by_pair.get(pair_key)
        if prior is None:
            by_pair[pair_key] = observed
        elif prior != observed:
            raise EvaluationRuntimeError(
                f"Repeat semantic drift detected on {pair_key}: {prior} vs {observed}"
            )
    return {f"{p}:{c}:{m}": fp for (p, c, m), (_, fp) in sorted(by_pair.items())}


# ============================================================================
# COORDINATOR-ONLY LOADERS (LAZY IMPORT — NEVER REACHED BY WORKER PROCESS)
# ============================================================================


def _topology_record_to_worker_payload(record: Any) -> WorkerTopologyPayload:
    return WorkerTopologyPayload(
        topology_key=record.topology_key,
        topology_id=record.topology_id,
        topology_version=record.topology_version,
        snapshot_fingerprint=record.snapshot_fingerprint,
        nodes=tuple(
            WorkerTopologyNode(
                service_id=n.service_id,
                name=n.name,
                service_type=ServiceType(n.service_type),
            )
            for n in record.nodes
        ),
        edges=tuple(
            WorkerTopologyEdge(
                upstream_service_id=e.upstream_service_id,
                downstream_service_id=e.downstream_service_id,
                dependency_type=DependencyType(e.dependency_type),
            )
            for e in record.edges
        ),
    )


def _runtime_case_to_worker_payload(
    case: Any, *, track: TrackKind
) -> WorkerRuntimeCasePayload:
    return WorkerRuntimeCasePayload(
        case_id=case.case_id,
        track=track,
        topology_key=case.topology_key,
        topology_captured_offset_seconds=case.topology_captured_offset_seconds,
        incident_started_offset_seconds=case.incident_started_offset_seconds,
        incident_last_seen_offset_seconds=case.incident_last_seen_offset_seconds,
        member_services=tuple(case.member_services),
        observations=tuple(
            WorkerObservation(
                observation_token=o.observation_token,
                service_name=o.service_name,
                source=o.source,
                provider=o.provider,
                category=o.category,
                offset_seconds=o.offset_seconds,
                observed_value=o.observed_value,
                unit=o.unit,
                missing_reason=o.missing_reason,
                redacted=o.redacted,
            )
            for o in case.observations
        ),
        providers=tuple(
            WorkerProviderState(
                provider=p.provider,
                available=p.available,
                reason=p.reason,
                truncated=p.truncated,
                watermark_offset_seconds=p.watermark_offset_seconds,
            )
            for p in case.providers
        ),
    )


def load_development_qualification_inputs(
    repo_root: Path,
    *,
    case_ids: Sequence[str] | None = None,
) -> tuple[ev.ReportingProtocol, str, dict[str, PreparedCaseInputs]]:
    """Coordinator-only loader for frozen development cases (never opens held-out!)."""
    # Lazy import keeps app.rca.fixtures completely absent from worker processes.
    from app.rca.fixtures import (
        Phase5RCAEvaluationConfig,
        Phase5TopologiesDataset,
        RCASplitManifest,
        RuntimeSplitDataset,
        validate_runtime_truth_isolation,
    )

    protocol_path = repo_root / "research/configs/phase5_rca_reporting_protocol.json"
    protocol_raw = protocol_path.read_bytes()
    protocol = ev.deserialize_evaluation_contract(protocol_raw, ev.ReportingProtocol)
    protocol_fp = ev.compute_evaluation_fingerprint(protocol)

    cfg_path = repo_root / protocol.base_config.relative_path
    cfg_raw = cfg_path.read_bytes()
    if (
        len(cfg_raw) != protocol.base_config.bytes
        or _sha256_hex(cfg_raw) != protocol.base_config.sha256
    ):
        raise EvaluationRuntimeError("Base evaluation config pin mismatch")
    cfg = Phase5RCAEvaluationConfig.model_validate_json(
        _canonical_bytes(
            _decode_object(cfg_raw, ev.MAX_EVALUATION_BYTES), ev.MAX_EVALUATION_BYTES
        )
    )

    manifest_path = repo_root / cfg.splits_manifest.relative_path
    manifest_raw = manifest_path.read_bytes()
    if (
        len(manifest_raw) != cfg.splits_manifest.bytes
        or _sha256_hex(manifest_raw) != cfg.splits_manifest.sha256
    ):
        raise EvaluationRuntimeError("Split manifest pin mismatch")
    manifest = RCASplitManifest.model_validate_json(
        _canonical_bytes(
            _decode_object(manifest_raw, ev.MAX_EVALUATION_BYTES),
            ev.MAX_EVALUATION_BYTES,
        )
    )

    if cfg.topologies_pin is None:
        raise EvaluationRuntimeError("Missing topologies_pin in base evaluation config")
    topo_path = repo_root / cfg.topologies_pin.relative_path
    topo_raw = topo_path.read_bytes()
    if (
        len(topo_raw) != cfg.topologies_pin.bytes
        or _sha256_hex(topo_raw) != cfg.topologies_pin.sha256
    ):
        raise EvaluationRuntimeError("Topologies dataset pin mismatch")
    topos = Phase5TopologiesDataset.model_validate_json(
        _canonical_bytes(
            _decode_object(topo_raw, ev.MAX_EVALUATION_BYTES), ev.MAX_EVALUATION_BYTES
        )
    )
    topo_by_key = {
        t.topology_key: _topology_record_to_worker_payload(t) for t in topos.topologies
    }

    dev_part = next(p for p in manifest.partitions if p.partition_id == "development")
    assert dev_part.runtime_file is not None
    dev_rt_path = repo_root / dev_part.runtime_file.relative_path
    dev_rt_raw = dev_rt_path.read_bytes()
    if (
        len(dev_rt_raw) != dev_part.runtime_file.bytes
        or _sha256_hex(dev_rt_raw) != dev_part.runtime_file.sha256
    ):
        raise EvaluationRuntimeError("Development runtime dataset pin mismatch")
    validate_runtime_truth_isolation(json.loads(dev_rt_raw.decode("utf-8")))
    dev_ds = RuntimeSplitDataset.model_validate_json(
        _canonical_bytes(
            _decode_object(dev_rt_raw, ev.MAX_EVALUATION_BYTES), ev.MAX_EVALUATION_BYTES
        )
    )

    selected_filter = set(case_ids) if case_ids is not None else None
    prepared_by_id: dict[str, PreparedCaseInputs] = {}
    for rt_case in dev_ds.cases:
        if selected_filter is not None and rt_case.case_id not in selected_filter:
            continue
        worker_case = _runtime_case_to_worker_payload(rt_case, track="isolated")
        topo = topo_by_key[rt_case.topology_key]
        slot = build_isolated_handoff(worker_case, topo)
        prepared_by_id[rt_case.case_id] = PreparedCaseInputs(
            case_id=rt_case.case_id,
            track="isolated",
            runtime_case=worker_case,
            topology=topo,
            incident_slots=(slot,),
        )
    if selected_filter is not None and set(prepared_by_id) != selected_filter:
        missing = sorted(selected_filter - set(prepared_by_id))
        raise EvaluationRuntimeError(f"Unknown development case_id(s): {missing}")
    return protocol, protocol_fp, prepared_by_id


def build_development_trial_plans(
    *,
    case_ids: Sequence[str],
    method_ids: Sequence[ev.MethodId],
    warmups: int = 1,
    measured: int = 1,
    parent_deadline_seconds: int = 65,
) -> tuple[QualificationTrialPlan, ...]:
    """Build deterministic qualification trial schedule for development cases."""
    policies = build_ablation_rca_policies()
    plans: list[QualificationTrialPlan] = []
    for case_id in case_ids:
        case_seed = derive_child_seed(101, f"phase5-rca:development:{case_id}")
        for method_id in method_ids:
            pfp = compute_policy_fingerprint(policies[method_id])
            for warmup, count in ((True, warmups), (False, measured)):
                for rep in range(count):
                    key = QualificationTrialKey(
                        partition="development",
                        case_id=case_id,
                        method_id=method_id,
                        warmup=warmup,
                        repetition=rep,
                    )
                    plans.append(
                        QualificationTrialPlan(
                            key=key,
                            trial_id=compute_qualification_trial_id(key),
                            policy_fingerprint=pfp,
                            case_seed=case_seed,
                            planned_child_slots=1,
                            parent_deadline_seconds=parent_deadline_seconds,
                        )
                    )
    return tuple(plans)


def load_official_track_inputs(
    *,
    repo_root: Path,
    workspace_root: Path,
    track: Literal["isolated", "upstream"],
    reporting_protocol_path: Path,
    base_config_path: Path,
    expected_protocol_sha256: str,
    expected_a1_sha256: str,
) -> tuple[ev.ReportingProtocol, str, dict[str, PreparedCaseInputs]]:
    """Coordinator-only loader for V1 official held-out tracks (never run in E1)."""
    from app.rca.fixtures import (
        Phase5RCAEvaluationConfig,
        Phase5TopologiesDataset,
        RCASplitManifest,
        RuntimeSplitDataset,
    )

    reporting_raw = reporting_protocol_path.read_bytes()
    base_raw = base_config_path.read_bytes()
    protocol = ev.deserialize_evaluation_contract(reporting_raw, ev.ReportingProtocol)
    cfg = Phase5RCAEvaluationConfig.model_validate_json(
        _canonical_bytes(
            _decode_object(base_raw, ev.MAX_EVALUATION_BYTES), ev.MAX_EVALUATION_BYTES
        )
    )
    split_raw = (repo_root / cfg.splits_manifest.relative_path).read_bytes()
    manifest = RCASplitManifest.model_validate_json(
        _canonical_bytes(
            _decode_object(split_raw, ev.MAX_EVALUATION_BYTES), ev.MAX_EVALUATION_BYTES
        )
    )
    partition_id: ev.Partition = (
        "heldout_eval_isolated"
        if track == "isolated"
        else "heldout_eval_upstream_phase4"
    )
    part = next(p for p in manifest.partitions if p.partition_id == partition_id)
    assert part.runtime_file is not None
    runtime_raw = (repo_root / part.runtime_file.relative_path).read_bytes()

    admission = ev.validate_evaluation_admission(
        base_config_raw=base_raw,
        reporting_protocol_raw=reporting_raw,
        expected_protocol_sha256=expected_protocol_sha256,
        expected_a1_sha256=expected_a1_sha256,
        split_manifest_raw=split_raw,
        runtime_dataset_raw=runtime_raw,
    )

    if cfg.topologies_pin is None:
        raise EvaluationRuntimeError("Missing topologies_pin in base evaluation config")
    topo_raw = (repo_root / cfg.topologies_pin.relative_path).read_bytes()
    if (
        len(topo_raw) != cfg.topologies_pin.bytes
        or _sha256_hex(topo_raw) != cfg.topologies_pin.sha256
    ):
        raise EvaluationRuntimeError("Topologies dataset pin mismatch")
    topos = Phase5TopologiesDataset.model_validate_json(
        _canonical_bytes(
            _decode_object(topo_raw, ev.MAX_EVALUATION_BYTES), ev.MAX_EVALUATION_BYTES
        )
    )
    topo_by_key = {
        t.topology_key: _topology_record_to_worker_payload(t) for t in topos.topologies
    }
    rt_ds = RuntimeSplitDataset.model_validate_json(
        _canonical_bytes(
            _decode_object(runtime_raw, ev.MAX_EVALUATION_BYTES),
            ev.MAX_EVALUATION_BYTES,
        )
    )

    phase4_raw_path = workspace_root / ORIGINAL_PHASE4_RAW_RELATIVE_PATH
    prepared_by_id: dict[str, PreparedCaseInputs] = {}
    for rt_case in rt_ds.cases:
        topo = topo_by_key[rt_case.topology_key]
        if track == "isolated":
            worker_case = _runtime_case_to_worker_payload(rt_case, track="isolated")
            slot = build_isolated_handoff(worker_case, topo)
            prepared_by_id[rt_case.case_id] = PreparedCaseInputs(
                case_id=rt_case.case_id,
                track="isolated",
                runtime_case=worker_case,
                topology=topo,
                incident_slots=(slot,),
            )
        else:
            assert rt_case.phase4_source_case_id is not None
            assert rt_case.upstream_grouping_outcome is not None
            expected_pins = tuple(
                (
                    inc.incident_id,
                    inc.revision,
                    inc.handoff_fingerprint,
                    inc.membership_fingerprint,
                )
                for inc in rt_case.upstream_grouping_outcome.incidents
            )
            term_status, locator, p4_binding, slots = extract_phase4_upstream_handoffs(
                phase4_raw_path=phase4_raw_path,
                phase4_case_id=rt_case.phase4_source_case_id,
                expected_incident_pins=expected_pins,
            )
            if term_status != rt_case.upstream_grouping_outcome.terminal_status:
                raise EvaluationRuntimeError(
                    f"Phase 4 terminal status mismatch on {rt_case.case_id}"
                )
            worker_case = _runtime_case_to_worker_payload(
                rt_case, track="upstream_phase4"
            )
            prepared_by_id[rt_case.case_id] = PreparedCaseInputs(
                case_id=rt_case.case_id,
                track="upstream_phase4",
                runtime_case=worker_case,
                topology=topo,
                incident_slots=slots,
                upstream_terminal_status=term_status,
                original_phase4_raw=ev.OptionalArtifact(value=p4_binding, reason=None),
                phase4_run_locator=locator,
            )

    return protocol, admission.reporting_protocol_fingerprint, prepared_by_id
