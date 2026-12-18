"""Bounded immutable operational-evidence contracts; no collector or runtime hooks.

Wire validation is structural. The explicit binding helpers additionally compare
caller-authenticated native pins/artifact bytes; this module never authenticates
raw tenant claims, opens files, queries services, allocates attempts or runs sinks.
All business identities and serializers remain owned by their existing modules.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from copy import deepcopy
from datetime import datetime
from typing import Annotated, Any, Final, Generic, Literal, TypeVar, cast, get_args
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationInfo,
    model_validator,
)


class ObservationContractError(ValueError):
    """A fixed-message structural/binding rejection, never a business outcome."""


class ObservationLimitError(ObservationContractError):
    """A configured or hard evidence ceiling was exceeded."""


_READY = False
_MODEL_CLASSES: tuple[type[BaseModel], ...] = ()
_MAX_WIRE: Final = 4 * 1024 * 1024
_SECRET = re.compile(
    r"(?i)(?:authorization|credential|password|passwd|bearer|secret|api[-_]?key|token)|^sk-[A-Za-z0-9]{12,}$|^0x[0-9a-f]{24,}$"
)
AvailabilityReason = Literal[
    "not_authenticated",
    "not_started",
    "not_applicable",
    "not_available",
    "not_measured",
    "dropped",
    "cancelled_before_start",
]
T = TypeVar("T")
M = TypeVar("M", bound="ObservationContract")


def _uuid(v: str) -> str:
    if str(UUID(v)) != v:
        raise ValueError("Invalid observation UUID")
    return v


def _safe(v: str) -> str:
    if _SECRET.search(v):
        raise ValueError("Unsafe observation identifier")
    return v


def _utc(v: str) -> str:
    datetime.fromisoformat(v.replace("Z", "+00:00"))
    return v


def _float(v: object) -> float:
    if (
        type(v) is not float  # noqa: E721 - exact frozen wire types
        or not math.isfinite(v)
        or v == 0
        and math.copysign(1, v) < 0
    ):
        raise ValueError("Invalid observation seconds")
    return v


UUIDText = Annotated[
    str,
    Field(
        strict=True,
        min_length=36,
        max_length=36,
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    ),
    AfterValidator(_uuid),
]
Fingerprint = Annotated[
    str, Field(strict=True, min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
]
CodeRevision = Annotated[
    str, Field(strict=True, min_length=40, max_length=40, pattern=r"^[0-9a-f]{40}$")
]
SafeIdentifier = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:/-]*$",
    ),
    AfterValidator(_safe),
]
UTCText = Annotated[
    str,
    Field(
        strict=True,
        min_length=20,
        max_length=27,
        pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$",
    ),
    AfterValidator(_utc),
]


class _FrozenDict(dict[str, Any]):
    def __copy__(self) -> _FrozenDict:
        return _FrozenDict(self)

    def __deepcopy__(self, memo: dict[int, Any]) -> _FrozenDict:
        duplicate = _FrozenDict()
        memo[id(self)] = duplicate
        for key, value in self.items():
            dict.__setitem__(duplicate, key, deepcopy(value, memo))
        return duplicate

    def _deny(self, *args: object, **kwargs: object) -> Any:
        raise TypeError("Immutable observation mapping")

    __setitem__ = _deny
    __delitem__ = _deny
    clear = _deny
    pop = _deny
    popitem = _deny
    setdefault = _deny
    update = _deny
    __ior__ = _deny


def _array(v: object) -> tuple[object, ...]:
    if type(v) not in (list, tuple):
        raise ValueError("Invalid observation array")
    return tuple(cast(list[object] | tuple[object, ...], v))


def _operation_map(v: object) -> dict[str, object]:
    if type(v) not in (dict, _FrozenDict):
        raise ValueError("Invalid operation counter keys")
    mapping = cast(dict[str, object], v)
    if set(mapping) != set(_OPERATION_RULES):
        raise ValueError("Invalid operation counter keys")
    return dict(mapping)


def _freeze_map(v: dict[str, Any]) -> dict[str, Any]:
    return _FrozenDict(v)


class ObservationContract(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, revalidate_instances="always"
    )

    @model_validator(mode="before")
    @classmethod
    def _detached(cls, value: object) -> object:
        # Pydantic's instance revalidation can otherwise expose Python names
        # such as async_ instead of the required wire alias async.
        return _data(value)

    @model_validator(mode="after")
    def _rules(self, info: ValidationInfo) -> ObservationContract:
        if _READY and not any(type(self) is cls for cls in _MODEL_CLASSES):
            raise ValueError("Unsupported observation model")
        _semantic(self, info.context)
        return self


class FieldAvailability(ObservationContract, Generic[T]):
    """Exactly one available typed value or a bounded unavailable reason."""

    value: T | None
    reason: AvailabilityReason | None

    @model_validator(mode="before")
    @classmethod
    def _default_value(cls, v: object) -> object:
        if cls is FieldAvailability and type(v) is dict and "value" in v:  # noqa: E721 - exact frozen wire types
            data = dict(v)
            item = data["value"]
            if type(item) is dict:  # noqa: E721 - exact frozen wire types
                data["value"] = DeliveryReference.model_validate(item)
            elif item is not None and type(item) not in (
                str,
                int,
                bool,
                DeliveryReference,
            ):
                raise ValueError("Invalid available value")
            return data
        return v


_OPERATION_RULES: Final = {
    "input.validate_delivery": ("inclusive", ("INPUT_VALIDATE_DELIVERY",)),
    "input.validate_handoff": ("inclusive", ("INPUT_VALIDATE_HANDOFF",)),
    "input.revalidate_computation": ("exclusive", ("ENGINE_COMPUTE",)),
    "context.admission": ("inclusive", ("CONTEXT_ADMISSION",)),
    "context.assembly": (
        "inclusive",
        ("CONTEXT_ASSEMBLY_LIVE", "EVALUATION_CHILD_OFFLINE"),
    ),
    "context.topology_read": ("provider-call", ("TOPOLOGY_PROVIDER_CALL",)),
    "provider.metrics_read": ("logical-provider", ("METRIC_READER",)),
    "provider.evidence_read": ("logical-provider", ("EVIDENCE_READER",)),
    "provider.metric_attempt": ("attempt", ("METRIC_BATCH_ATTEMPT",)),
    "provider.evidence_attempt": ("attempt", ("EVIDENCE_PAGE_ATTEMPT",)),
    "candidate.generate": (
        "exclusive-call",
        ("ENGINE_COMPUTE", "EVALUATION_CHILD_OFFLINE"),
    ),
    "score.compute": ("exclusive-call", ("ENGINE_COMPUTE", "EVALUATION_CHILD_OFFLINE")),
    "ranking.decide": (
        "exclusive-call",
        ("ENGINE_COMPUTE", "EVALUATION_CHILD_OFFLINE"),
    ),
    "explanation.build": (
        "exclusive-call",
        ("ENGINE_COMPUTE", "EVALUATION_CHILD_OFFLINE"),
    ),
    "explanation.validate": (
        "exclusive-call",
        ("ENGINE_COMPUTE", "EVALUATION_CHILD_OFFLINE"),
    ),
    "result.bind": ("exclusive", ("ENGINE_COMPUTE", "EVALUATION_CHILD_OFFLINE")),
    "lifecycle.execute_delivery_lifecycle": ("inclusive", ("DELIVERY_LIFECYCLE",)),
    "lifecycle.execute_reanalysis_lifecycle": (
        "inclusive",
        ("PERSISTENCE_REANALYSIS",),
    ),
    "lifecycle.resume_request_lifecycle": ("inclusive", ("PERSISTENCE_RESUME",)),
    "persistence.transaction": ("transaction", ("PERSISTENCE_TRANSACTION",)),
    "persistence.claim_rca_request": (
        "inclusive-call",
        ("PERSISTENCE_CLAIM_RCA_REQUEST",),
    ),
    "persistence.bind_request_context": (
        "inclusive-call",
        ("PERSISTENCE_BIND_REQUEST_CONTEXT",),
    ),
    "persistence.register_or_link_analysis": (
        "inclusive-call",
        ("PERSISTENCE_REGISTER_OR_LINK_ANALYSIS",),
    ),
    "persistence.commit_analysis_result": (
        "inclusive-call",
        ("PERSISTENCE_COMMIT_ANALYSIS_RESULT",),
    ),
    "persistence.record_recoverable_attempt_failure": (
        "inclusive-call",
        ("PERSISTENCE_RECORD_RECOVERABLE_ATTEMPT_FAILURE",),
    ),
    "read.transaction": ("transaction", ("READ_TRANSACTION",)),
    "read.read_current_incident_rca": (
        "inclusive",
        ("READ_READ_CURRENT_INCIDENT_RCA",),
    ),
    "read.read_incident_revision_rca": (
        "inclusive",
        ("READ_READ_INCIDENT_REVISION_RCA",),
    ),
    "read.read_analysis": ("inclusive", ("READ_READ_ANALYSIS",)),
    "read.list_incident_rca_history": (
        "inclusive",
        ("READ_LIST_INCIDENT_RCA_HISTORY",),
    ),
    "read.read_analysis_evidence_page": (
        "inclusive",
        ("READ_READ_ANALYSIS_EVIDENCE_PAGE",),
    ),
    "read.export_current_phase6_handoff": (
        "inclusive",
        ("READ_EXPORT_CURRENT_PHASE6_HANDOFF",),
    ),
    "read.export_phase6_handoff_for_analysis": (
        "inclusive",
        ("READ_EXPORT_PHASE6_HANDOFF_FOR_ANALYSIS",),
    ),
    "projection.project_persisted_analysis_to_read_view": (
        "exclusive-call",
        ("READ_PROJECT_ANALYSIS", "RUNTIME_DURABLE_VERIFY"),
    ),
    "projection.project_evidence_page": ("exclusive-call", ("READ_PROJECT_EVIDENCE",)),
    "projection.project_history_item": ("exclusive-call", ("READ_PROJECT_HISTORY",)),
    "projection.phase6": (
        "exclusive-call",
        ("PHASE6_EXPORT_ANALYSIS", "PHASE6_EXPORT_CURRENT", "RUNTIME_DURABLE_VERIFY"),
    ),
    "runtime.delivery": ("inclusive", ("RUNTIME_DELIVERY",)),
    "runtime.offset_commit_attempt": ("attempt", ("RUNTIME_OFFSET_COMMIT",)),
    "runtime.close": ("inclusive", ("RUNTIME_CLOSE",)),
    "evaluation.trial": ("inclusive", ("EVALUATION_TRIAL",)),
    "evaluation.worker_attempt": ("attempt", ("EVALUATION_WORKER_ATTEMPT",)),
    "evaluation.reduce": ("inclusive", ("EVALUATION_REDUCTION",)),
    "evaluation.verify": ("inclusive", ("EVALUATION_VERIFICATION",)),
    "runtime.transaction": (
        "transaction",
        (
            "RUNTIME_DELIVERY_TRANSACTION",
            "RUNTIME_DURABLE_VERIFY",
            "RUNTIME_CHECKPOINT_TRANSACTION",
        ),
    ),
}
FAILURE_CODES = (
    "INVALID_HANDOFF",
    "STALE_GRAPH",
    "TENANT_OR_VERSION_MISMATCH",
    "QUERY_TIMEOUT",
    "CONTEXT_FAILURE",
    "CANDIDATE_FAILURE",
    "SCORING_FAILURE",
    "RANKING_FAILURE",
    "CONFIDENCE_FAILURE",
    "EXPLANATION_FAILURE",
    "PERSISTENCE_CONFLICT",
    "PERSISTENCE_FAILURE",
    "READ_DENIED",
    "READ_FAILURE",
    "PROJECTION_FAILURE",
    "EVALUATION_FAILURE",
    "EVALUATION_TIMEOUT",
    "CANCELLED",
    "SINK_FAILURE",
    "OBSERVER_CAPACITY",
    "OBSERVER_INTERNAL",
)
FAILURE_TYPES = (
    "Exception",
    "RCAFailure",
    "RCAContractError",
    "RCAEngineError",
    "RCAPersistenceError",
    "RCAReadError",
    "RuntimeContractError",
    "EvaluationRuntimeError",
    "TimeoutError",
    "CancelledError",
    "PermissionError",
    "ValueError",
    "TypeError",
)
LOSS_REASONS = (
    "LOCAL_RECORD_CAP",
    "LOCAL_BYTE_CAP",
    "ACTIVE_SPAN_CAP",
    "RESOURCE_CAP",
    "LOCK_CONTENTION",
    "COUNTER_OVERFLOW",
    "OBSERVER_CAPACITY",
    "INVALID_OBSERVATION",
    "PARENT_UNAVAILABLE",
    "IPC_UNAVAILABLE",
    "IPC_CORRUPT",
    "SNAPSHOT_CAP",
    "SINK_QUEUE_CAP",
    "SINK_TIMEOUT",
    "SINK_FAILED",
    "DISABLED",
)
_LOCAL_LOSS_REASONS: Final = frozenset(
    (
        "LOCAL_RECORD_CAP",
        "LOCAL_BYTE_CAP",
        "ACTIVE_SPAN_CAP",
        "RESOURCE_CAP",
        "LOCK_CONTENTION",
        "COUNTER_OVERFLOW",
        "OBSERVER_CAPACITY",
        "INVALID_OBSERVATION",
        "PARENT_UNAVAILABLE",
        "IPC_UNAVAILABLE",
        "IPC_CORRUPT",
        "SNAPSHOT_CAP",
    )
)
_DEFAULT_VALUES: Final = {
    "enabled": False,
    "max_operation_records": 256,
    "max_failure_records": 128,
    "max_active_spans": 128,
    "max_record_bytes": 8192,
    "max_retained_bytes": 3145728,
    "max_pending_sync": 64,
    "max_pending_async": 64,
    "max_pending_bytes_per_sink": 1048576,
    "max_resource_records": 64,
    "max_resource_record_bytes": 2048,
    "max_ledger_bytes": 4194304,
    "max_message_chars": 256,
    "max_identifier_chars": 128,
    "max_environment_chars": 64,
    "max_version_chars": 64,
    "max_correlation_id_chars": 128,
    "max_sink_workers_sync_per_process": 1,
    "max_sink_loop_threads_per_process": 1,
    "max_concurrent_async_callbacks": 1,
    "max_collectors_per_process": 16,
    "drain_budget_seconds": 0.25,
    "max_drain_budget_seconds": 1.0,
    "max_sink_attempts": 1,
    "counter_max": 9223372036854775807,
}
_FIXED_VALUES: Final = {
    "max_sink_workers_sync_per_process": 1,
    "max_sink_loop_threads_per_process": 1,
    "max_concurrent_async_callbacks": 1,
    "max_sink_attempts": 1,
    "max_drain_budget_seconds": 1.0,
    "counter_max": 9223372036854775807,
}


class DeliveryReference(ObservationContract):
    """Approved closed DeliveryReference projection."""

    invocation_id: UUIDText
    coordinate: DeliveryReferenceCoordinate
    publication_event_id: UUIDText
    wire: DeliveryReferenceWire


class DeliveryReferenceCoordinate(ObservationContract):
    """Approved closed DeliveryReferenceCoordinate projection."""

    topic: Literal["aegis.incidents"]
    partition: Annotated[int, Field(strict=True, ge=0, le=2147483647)]
    offset: Annotated[int, Field(strict=True, ge=0, le=9223372036854775806)]


class DeliveryReferenceWire(ObservationContract):
    """Approved closed DeliveryReferenceWire projection."""

    key_sha256: Fingerprint
    value_sha256: Fingerprint
    headers_sha256: Fingerprint
    wire_sha256: Fingerprint


class RCAObserverConfig(ObservationContract):
    """Approved closed RCAObserverConfig projection."""

    schema_version: Literal["rca-observability-config/1.0"]
    enabled: bool
    max_operation_records: Annotated[int, Field(strict=True, ge=1, le=1024)]
    max_failure_records: Annotated[int, Field(strict=True, ge=1, le=512)]
    max_active_spans: Annotated[int, Field(strict=True, ge=1, le=128)]
    max_record_bytes: Annotated[int, Field(strict=True, ge=1, le=8192)]
    max_retained_bytes: Annotated[int, Field(strict=True, ge=1, le=3145728)]
    max_pending_sync: Annotated[int, Field(strict=True, ge=1, le=64)]
    max_pending_async: Annotated[int, Field(strict=True, ge=1, le=64)]
    max_pending_bytes_per_sink: Annotated[int, Field(strict=True, ge=1, le=1048576)]
    max_resource_records: Annotated[int, Field(strict=True, ge=1, le=64)]
    max_resource_record_bytes: Annotated[int, Field(strict=True, ge=1, le=2048)]
    max_ledger_bytes: Annotated[int, Field(strict=True, ge=256, le=4194304)]
    max_message_chars: Annotated[int, Field(strict=True, ge=1, le=256)]
    max_identifier_chars: Annotated[int, Field(strict=True, ge=1, le=128)]
    max_environment_chars: Annotated[int, Field(strict=True, ge=1, le=64)]
    max_version_chars: Annotated[int, Field(strict=True, ge=1, le=64)]
    max_correlation_id_chars: Annotated[int, Field(strict=True, ge=1, le=128)]
    max_sink_workers_sync_per_process: Annotated[int, Field(strict=True, ge=1, le=1)]
    max_sink_loop_threads_per_process: Annotated[int, Field(strict=True, ge=1, le=1)]
    max_concurrent_async_callbacks: Annotated[int, Field(strict=True, ge=1, le=1)]
    max_collectors_per_process: Annotated[int, Field(strict=True, ge=1, le=16)]
    drain_budget_seconds: Annotated[
        float, BeforeValidator(_float), Field(ge=0.0, le=1.0)
    ]
    max_drain_budget_seconds: Annotated[
        float, BeforeValidator(_float), Field(ge=1e-06, le=1.0)
    ]
    max_sink_attempts: Annotated[int, Field(strict=True, ge=1, le=1)]
    counter_max: Annotated[int, Field(strict=True, ge=1, le=9223372036854775807)]


class RCAObservationProvenance(ObservationContract):
    """Approved closed RCAObservationProvenance projection."""

    tenant_id: FieldAvailability[UUIDText]
    incident_id: FieldAvailability[UUIDText]
    request_id: FieldAvailability[UUIDText]
    analysis_id: FieldAvailability[UUIDText]
    incident_revision_fingerprint: FieldAvailability[Fingerprint]
    handoff_fingerprint: FieldAvailability[Fingerprint]
    input_fingerprint: FieldAvailability[Fingerprint]
    context_fingerprint: FieldAvailability[Fingerprint]
    topology_fingerprint: FieldAvailability[Fingerprint]
    config_fingerprint: FieldAvailability[Fingerprint]
    executed_source_bundle_sha256: FieldAvailability[Fingerprint]
    environment: FieldAvailability[Annotated[SafeIdentifier, Field(max_length=64)]]
    config_version: FieldAvailability[Annotated[SafeIdentifier, Field(max_length=64)]]
    correlation_id: FieldAvailability[Annotated[SafeIdentifier, Field(max_length=128)]]
    run_id: FieldAvailability[Annotated[SafeIdentifier, Field(max_length=128)]]
    scenario_id: FieldAvailability[Annotated[SafeIdentifier, Field(max_length=128)]]
    incident_revision: FieldAvailability[
        Annotated[int, Field(strict=True, ge=1, le=18446744073709551615)]
    ]
    code_revision: FieldAvailability[CodeRevision]
    delivery_reference: FieldAvailability[DeliveryReference]
    native_attempt_id: FieldAvailability[UUIDText]


class RCAOperationRecord(ObservationContract):
    """Approved closed RCAOperationRecord projection."""

    schema_version: Literal["rca-operation/1.0"]
    operation_id: UUIDText
    process_local_clock_id: UUIDText
    parent_operation_id: FieldAvailability[UUIDText]
    operation: Literal[
        "input.validate_delivery",
        "input.validate_handoff",
        "input.revalidate_computation",
        "context.admission",
        "context.assembly",
        "context.topology_read",
        "provider.metrics_read",
        "provider.evidence_read",
        "provider.metric_attempt",
        "provider.evidence_attempt",
        "candidate.generate",
        "score.compute",
        "ranking.decide",
        "explanation.build",
        "explanation.validate",
        "result.bind",
        "lifecycle.execute_delivery_lifecycle",
        "lifecycle.execute_reanalysis_lifecycle",
        "lifecycle.resume_request_lifecycle",
        "persistence.transaction",
        "persistence.claim_rca_request",
        "persistence.bind_request_context",
        "persistence.register_or_link_analysis",
        "persistence.commit_analysis_result",
        "persistence.record_recoverable_attempt_failure",
        "read.transaction",
        "read.read_current_incident_rca",
        "read.read_incident_revision_rca",
        "read.read_analysis",
        "read.list_incident_rca_history",
        "read.read_analysis_evidence_page",
        "read.export_current_phase6_handoff",
        "read.export_phase6_handoff_for_analysis",
        "projection.project_persisted_analysis_to_read_view",
        "projection.project_evidence_page",
        "projection.project_history_item",
        "projection.phase6",
        "runtime.delivery",
        "runtime.offset_commit_attempt",
        "runtime.close",
        "evaluation.trial",
        "evaluation.worker_attempt",
        "evaluation.reduce",
        "evaluation.verify",
        "runtime.transaction",
    ]
    route: Literal[
        "CONTEXT_ADMISSION",
        "CONTEXT_ASSEMBLY_LIVE",
        "DELIVERY_LIFECYCLE",
        "ENGINE_COMPUTE",
        "EVALUATION_CHILD_OFFLINE",
        "EVALUATION_REDUCTION",
        "EVALUATION_TRIAL",
        "EVALUATION_VERIFICATION",
        "EVALUATION_WORKER_ATTEMPT",
        "EVIDENCE_PAGE_ATTEMPT",
        "EVIDENCE_READER",
        "INPUT_VALIDATE_DELIVERY",
        "INPUT_VALIDATE_HANDOFF",
        "METRIC_BATCH_ATTEMPT",
        "METRIC_READER",
        "PERSISTENCE_BIND_REQUEST_CONTEXT",
        "PERSISTENCE_CLAIM_RCA_REQUEST",
        "PERSISTENCE_COMMIT_ANALYSIS_RESULT",
        "PERSISTENCE_REANALYSIS",
        "PERSISTENCE_RECORD_RECOVERABLE_ATTEMPT_FAILURE",
        "PERSISTENCE_REGISTER_OR_LINK_ANALYSIS",
        "PERSISTENCE_RESUME",
        "PERSISTENCE_TRANSACTION",
        "PHASE6_EXPORT_ANALYSIS",
        "PHASE6_EXPORT_CURRENT",
        "READ_EXPORT_CURRENT_PHASE6_HANDOFF",
        "READ_EXPORT_PHASE6_HANDOFF_FOR_ANALYSIS",
        "READ_LIST_INCIDENT_RCA_HISTORY",
        "READ_PROJECT_ANALYSIS",
        "READ_PROJECT_EVIDENCE",
        "READ_PROJECT_HISTORY",
        "READ_READ_ANALYSIS",
        "READ_READ_ANALYSIS_EVIDENCE_PAGE",
        "READ_READ_CURRENT_INCIDENT_RCA",
        "READ_READ_INCIDENT_REVISION_RCA",
        "READ_TRANSACTION",
        "RUNTIME_CHECKPOINT_TRANSACTION",
        "RUNTIME_CLOSE",
        "RUNTIME_DELIVERY",
        "RUNTIME_DELIVERY_TRANSACTION",
        "RUNTIME_DURABLE_VERIFY",
        "RUNTIME_OFFSET_COMMIT",
        "TOPOLOGY_PROVIDER_CALL",
    ]
    attempt_number: FieldAvailability[
        Annotated[int, Field(strict=True, ge=1, le=18446744073709551615)]
    ]
    provenance: RCAObservationProvenance
    started_utc: UTCText
    ended_utc: UTCText
    start_monotonic_ns: Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    end_monotonic_ns: Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    elapsed_ns: Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    timing_scope: Literal[
        "attempt",
        "exclusive",
        "exclusive-call",
        "inclusive",
        "inclusive-call",
        "logical-provider",
        "provider-call",
        "transaction",
    ]
    status: Literal["SUCCESS", "FAILURE", "CANCELLED", "TIMEOUT"]
    business_reason: FieldAvailability[Annotated[SafeIdentifier, Field(max_length=128)]]
    provider_id: FieldAvailability[
        Literal["topology", "victoriametrics", "opensearch_logs", "opensearch_changes"]
    ]
    request_index: FieldAvailability[
        Annotated[int, Field(strict=True, ge=1, le=18446744073709551615)]
    ]
    page_index: FieldAvailability[
        Annotated[int, Field(strict=True, ge=1, le=18446744073709551615)]
    ]
    network_send_started: FieldAvailability[bool]
    reported_failure_count: FieldAvailability[
        Annotated[int, Field(strict=True, ge=0, le=18446744073709551615)]
    ]


class RCAFailureRecord(ObservationContract):
    """Approved closed RCAFailureRecord projection."""

    schema_version: Literal["rca-failure/1.0"]
    operation_id: UUIDText
    failure_code: Literal[
        "INVALID_HANDOFF",
        "STALE_GRAPH",
        "TENANT_OR_VERSION_MISMATCH",
        "QUERY_TIMEOUT",
        "CONTEXT_FAILURE",
        "CANDIDATE_FAILURE",
        "SCORING_FAILURE",
        "RANKING_FAILURE",
        "CONFIDENCE_FAILURE",
        "EXPLANATION_FAILURE",
        "PERSISTENCE_CONFLICT",
        "PERSISTENCE_FAILURE",
        "READ_DENIED",
        "READ_FAILURE",
        "PROJECTION_FAILURE",
        "EVALUATION_FAILURE",
        "EVALUATION_TIMEOUT",
        "CANCELLED",
        "SINK_FAILURE",
        "OBSERVER_CAPACITY",
        "OBSERVER_INTERNAL",
    ]
    failure_type: Literal[
        "Exception",
        "RCAFailure",
        "RCAContractError",
        "RCAEngineError",
        "RCAPersistenceError",
        "RCAReadError",
        "RuntimeContractError",
        "EvaluationRuntimeError",
        "TimeoutError",
        "CancelledError",
        "PermissionError",
        "ValueError",
        "TypeError",
    ]
    message: Literal[
        "RCA operation failed", "RCA operation cancelled", "RCA operation timed out"
    ]
    provenance: RCAObservationProvenance
    recoverability: FieldAvailability[bool]


class ActiveOperation(ObservationContract):
    """Approved closed ActiveOperation projection."""

    operation_id: UUIDText
    parent_operation_id: FieldAvailability[UUIDText]
    operation: Literal[
        "input.validate_delivery",
        "input.validate_handoff",
        "input.revalidate_computation",
        "context.admission",
        "context.assembly",
        "context.topology_read",
        "provider.metrics_read",
        "provider.evidence_read",
        "provider.metric_attempt",
        "provider.evidence_attempt",
        "candidate.generate",
        "score.compute",
        "ranking.decide",
        "explanation.build",
        "explanation.validate",
        "result.bind",
        "lifecycle.execute_delivery_lifecycle",
        "lifecycle.execute_reanalysis_lifecycle",
        "lifecycle.resume_request_lifecycle",
        "persistence.transaction",
        "persistence.claim_rca_request",
        "persistence.bind_request_context",
        "persistence.register_or_link_analysis",
        "persistence.commit_analysis_result",
        "persistence.record_recoverable_attempt_failure",
        "read.transaction",
        "read.read_current_incident_rca",
        "read.read_incident_revision_rca",
        "read.read_analysis",
        "read.list_incident_rca_history",
        "read.read_analysis_evidence_page",
        "read.export_current_phase6_handoff",
        "read.export_phase6_handoff_for_analysis",
        "projection.project_persisted_analysis_to_read_view",
        "projection.project_evidence_page",
        "projection.project_history_item",
        "projection.phase6",
        "runtime.delivery",
        "runtime.offset_commit_attempt",
        "runtime.close",
        "evaluation.trial",
        "evaluation.worker_attempt",
        "evaluation.reduce",
        "evaluation.verify",
        "runtime.transaction",
    ]
    route: Literal[
        "CONTEXT_ADMISSION",
        "CONTEXT_ASSEMBLY_LIVE",
        "DELIVERY_LIFECYCLE",
        "ENGINE_COMPUTE",
        "EVALUATION_CHILD_OFFLINE",
        "EVALUATION_REDUCTION",
        "EVALUATION_TRIAL",
        "EVALUATION_VERIFICATION",
        "EVALUATION_WORKER_ATTEMPT",
        "EVIDENCE_PAGE_ATTEMPT",
        "EVIDENCE_READER",
        "INPUT_VALIDATE_DELIVERY",
        "INPUT_VALIDATE_HANDOFF",
        "METRIC_BATCH_ATTEMPT",
        "METRIC_READER",
        "PERSISTENCE_BIND_REQUEST_CONTEXT",
        "PERSISTENCE_CLAIM_RCA_REQUEST",
        "PERSISTENCE_COMMIT_ANALYSIS_RESULT",
        "PERSISTENCE_REANALYSIS",
        "PERSISTENCE_RECORD_RECOVERABLE_ATTEMPT_FAILURE",
        "PERSISTENCE_REGISTER_OR_LINK_ANALYSIS",
        "PERSISTENCE_RESUME",
        "PERSISTENCE_TRANSACTION",
        "PHASE6_EXPORT_ANALYSIS",
        "PHASE6_EXPORT_CURRENT",
        "READ_EXPORT_CURRENT_PHASE6_HANDOFF",
        "READ_EXPORT_PHASE6_HANDOFF_FOR_ANALYSIS",
        "READ_LIST_INCIDENT_RCA_HISTORY",
        "READ_PROJECT_ANALYSIS",
        "READ_PROJECT_EVIDENCE",
        "READ_PROJECT_HISTORY",
        "READ_READ_ANALYSIS",
        "READ_READ_ANALYSIS_EVIDENCE_PAGE",
        "READ_READ_CURRENT_INCIDENT_RCA",
        "READ_READ_INCIDENT_REVISION_RCA",
        "READ_TRANSACTION",
        "RUNTIME_CHECKPOINT_TRANSACTION",
        "RUNTIME_CLOSE",
        "RUNTIME_DELIVERY",
        "RUNTIME_DELIVERY_TRANSACTION",
        "RUNTIME_DURABLE_VERIFY",
        "RUNTIME_OFFSET_COMMIT",
        "TOPOLOGY_PROVIDER_CALL",
    ]
    start_monotonic_ns: Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]


class DeliveryCounters(ObservationContract):
    """Approved closed DeliveryCounters projection."""

    enqueued: FieldAvailability[
        Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    ]
    succeeded: FieldAvailability[
        Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    ]
    failed: FieldAvailability[
        Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    ]
    timed_out: FieldAvailability[
        Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    ]
    dropped: FieldAvailability[
        Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    ]
    pending: FieldAvailability[
        Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    ]


class RCAResourceOwnershipRecord(ObservationContract):
    """Approved closed RCAResourceOwnershipRecord projection."""

    schema_version: Literal["rca-resource/1.0"]
    resource_id: UUIDText
    resource_kind: Literal[
        "sync_sink_thread",
        "async_sink_loop",
        "sink_task",
        "business_worker",
        "broker",
        "transport",
        "task",
        "lock",
    ]
    owner_id: UUIDText
    operation_id: FieldAvailability[UUIDText]
    child_id: FieldAvailability[Annotated[SafeIdentifier, Field(max_length=128)]]
    launched_pid: FieldAvailability[
        Annotated[int, Field(strict=True, ge=1, le=9223372036854775807)]
    ]
    worker_pid: FieldAvailability[
        Annotated[int, Field(strict=True, ge=1, le=9223372036854775807)]
    ]
    created_at: UTCText
    cleanup_attempt_count: Annotated[
        int, Field(strict=True, ge=0, le=9223372036854775807)
    ]
    stop_attempted: bool
    completion: Literal[
        "PENDING", "COMPLETED", "CANCEL_REQUESTED", "ABANDONED_TO_DAEMON", "UNAVAILABLE"
    ]
    availability_reason: (
        Literal[
            "not_authenticated",
            "not_started",
            "not_applicable",
            "not_available",
            "not_measured",
            "dropped",
            "cancelled_before_start",
        ]
        | None
    )


class RCAObserverSnapshot(ObservationContract):
    """Approved closed RCAObserverSnapshot projection."""

    schema_version: Literal["rca-observer-snapshot/1.0"]
    collector_id: UUIDText
    process_local_clock_id: UUIDText
    operations: Annotated[
        tuple[RCAOperationRecord, ...], BeforeValidator(_array), Field(max_length=1024)
    ]
    failures: Annotated[
        tuple[RCAFailureRecord, ...], BeforeValidator(_array), Field(max_length=512)
    ]
    resources: Annotated[
        tuple[RCAResourceOwnershipRecord, ...],
        BeforeValidator(_array),
        Field(max_length=64),
    ]
    active_operations: Annotated[
        tuple[ActiveOperation, ...], BeforeValidator(_array), Field(max_length=128)
    ]
    admitted_counts: Annotated[
        dict[str, Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]],
        BeforeValidator(_operation_map),
        AfterValidator(_freeze_map),
    ]
    local_drop_counts: Annotated[
        dict[
            str,
            FieldAvailability[
                Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
            ],
        ],
        BeforeValidator(_operation_map),
        AfterValidator(_freeze_map),
    ]
    delivery_counts: RCAObserverSnapshotDeliveryCounts
    retained_bytes: Annotated[int, Field(strict=True, ge=0, le=3145728)]
    cardinality_status: Literal["COMPLETE", "INCOMPLETE", "DISABLED"]
    loss_reason: Annotated[
        tuple[
            Literal[
                "LOCAL_RECORD_CAP",
                "LOCAL_BYTE_CAP",
                "ACTIVE_SPAN_CAP",
                "RESOURCE_CAP",
                "LOCK_CONTENTION",
                "COUNTER_OVERFLOW",
                "OBSERVER_CAPACITY",
                "INVALID_OBSERVATION",
                "PARENT_UNAVAILABLE",
                "IPC_UNAVAILABLE",
                "IPC_CORRUPT",
                "SNAPSHOT_CAP",
                "SINK_QUEUE_CAP",
                "SINK_TIMEOUT",
                "SINK_FAILED",
                "DISABLED",
            ],
            ...,
        ],
        BeforeValidator(_array),
        Field(max_length=16),
    ]
    counter_overflow: bool
    closed: bool


class RCAObserverSnapshotDeliveryCounts(ObservationContract):
    """Approved closed RCAObserverSnapshotDeliveryCounts projection."""

    sync: DeliveryCounters
    async_: DeliveryCounters = Field(alias="async")


class SnapshotExportResult(FieldAvailability[RCAObserverSnapshot]):
    """A bounded optional snapshot export; absence never means completeness."""


class InputPinSet(ObservationContract):
    """Approved closed InputPinSet projection."""

    tenant_id: FieldAvailability[UUIDText]
    environment: FieldAvailability[Annotated[SafeIdentifier, Field(max_length=64)]]
    incident_id: FieldAvailability[UUIDText]
    incident_revision: FieldAvailability[
        Annotated[int, Field(strict=True, ge=1, le=18446744073709551615)]
    ]
    incident_revision_fingerprint: FieldAvailability[Fingerprint]
    handoff_fingerprint: FieldAvailability[Fingerprint]
    input_fingerprint: FieldAvailability[Fingerprint]
    runtime_package_manifest_sha256: FieldAvailability[Fingerprint]


class InputPinSetPair(ObservationContract):
    """Approved closed InputPinSetPair projection."""

    left: InputPinSet
    right: InputPinSet


class ContextPinSet(ObservationContract):
    """Approved closed ContextPinSet projection."""

    context_fingerprint: FieldAvailability[Fingerprint]
    admitted_context_fingerprint: FieldAvailability[Fingerprint]
    topology_fingerprint: FieldAvailability[Fingerprint]
    topology_id: FieldAvailability[UUIDText]
    topology_version: FieldAvailability[Annotated[SafeIdentifier, Field(max_length=64)]]


class ContextPinSetPair(ObservationContract):
    """Approved closed ContextPinSetPair projection."""

    left: ContextPinSet
    right: ContextPinSet


class ConfigPinSet(ObservationContract):
    """Approved closed ConfigPinSet projection."""

    policy_version: FieldAvailability[Annotated[SafeIdentifier, Field(max_length=64)]]
    policy_fingerprint: FieldAvailability[Fingerprint]
    algorithm_version: FieldAvailability[
        Annotated[SafeIdentifier, Field(max_length=64)]
    ]


class ConfigPinSetPair(ObservationContract):
    """Approved closed ConfigPinSetPair projection."""

    left: ConfigPinSet
    right: ConfigPinSet


class CodePinSet(ObservationContract):
    """Approved closed CodePinSet projection."""

    code_revision: FieldAvailability[CodeRevision]
    executed_source_bundle_sha256: FieldAvailability[Fingerprint]


class CodePinSetPair(ObservationContract):
    """Approved closed CodePinSetPair projection."""

    left: CodePinSet
    right: CodePinSet


class DependencyPinSet(ObservationContract):
    """Approved closed DependencyPinSet projection."""

    python_version: FieldAvailability[Annotated[SafeIdentifier, Field(max_length=64)]]
    poetry_lock_sha256: FieldAvailability[Fingerprint]


class DependencyPinSetPair(ObservationContract):
    """Approved closed DependencyPinSetPair projection."""

    left: DependencyPinSet
    right: DependencyPinSet


class SemanticOutputPinSet(ObservationContract):
    """Approved closed SemanticOutputPinSet projection."""

    context_payload_sha256: FieldAvailability[Fingerprint]
    analysis_payload_sha256: FieldAvailability[Fingerprint]
    result_fingerprint: FieldAvailability[Fingerprint]
    phase6_eligible: FieldAvailability[bool]
    phase6_payload_sha256: FieldAvailability[Fingerprint]
    phase6_fingerprint: FieldAvailability[Fingerprint]


class SemanticOutputPinSetPair(ObservationContract):
    """Approved closed SemanticOutputPinSetPair projection."""

    left: SemanticOutputPinSet
    right: SemanticOutputPinSet


class CardinalityComparison(ObservationContract):
    """Approved closed CardinalityComparison projection."""

    left: Annotated[
        dict[
            str,
            FieldAvailability[
                Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
            ],
        ],
        BeforeValidator(_operation_map),
        AfterValidator(_freeze_map),
    ]
    right: Annotated[
        dict[
            str,
            FieldAvailability[
                Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
            ],
        ],
        BeforeValidator(_operation_map),
        AfterValidator(_freeze_map),
    ]
    expected_relation: Literal["EQUAL", "SINK_DISABLED_PAIR", "DECLARED_VARIANT"]
    fixture_id: Annotated[SafeIdentifier, Field(max_length=128)]
    status: Literal["MATCH", "MISMATCH", "INCOMPLETE"]


class CleanupSummary(ObservationContract):
    """Approved closed CleanupSummary projection."""

    expected_started: FieldAvailability[
        Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    ]
    matched_owners: FieldAvailability[
        Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    ]
    completed: FieldAvailability[
        Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    ]
    pending: FieldAvailability[
        Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    ]
    status: Literal["COMPLETE", "INCOMPLETE"]


class SnapshotArtifactReference(ObservationContract):
    """Approved closed SnapshotArtifactReference projection."""

    artifact_key: Literal["left_snapshot", "right_snapshot"]
    artifact_sha256: Fingerprint
    artifact_bytes: Annotated[int, Field(strict=True, ge=1, le=4194304)]
    collector_id: UUIDText
    process_local_clock_id: UUIDText
    cardinality_status: Literal["COMPLETE", "INCOMPLETE", "DISABLED"]


class VolatileSide(ObservationContract):
    """Approved closed VolatileSide projection."""

    snapshot: FieldAvailability[SnapshotArtifactReference]
    assembly_diagnostic_sha256: FieldAvailability[Fingerprint]
    capture_started_utc: FieldAvailability[UTCText]
    capture_ended_utc: FieldAvailability[UTCText]
    measured_scope_ns: FieldAvailability[
        Annotated[int, Field(strict=True, ge=0, le=9223372036854775807)]
    ]
    source_receipt_sha256: FieldAvailability[Fingerprint]


class RCAReproducibilityLedger(ObservationContract):
    """Approved closed RCAReproducibilityLedger projection."""

    schema_version: Literal["rca-reproducibility/1.0"]
    comparison_id: UUIDText
    comparison_mode: Literal["RETAINED_CHECKPOINT", "LIVE_REASSEMBLY"]
    input_pins: InputPinSetPair
    context_pins: ContextPinSetPair
    config_pins: ConfigPinSetPair
    code_pins: CodePinSetPair
    dependency_pins: DependencyPinSetPair
    semantic_output_pins: SemanticOutputPinSetPair
    volatile_observations: RCAReproducibilityLedgerVolatileObservations
    operation_cardinalities: CardinalityComparison
    cleanup_summary: RCAReproducibilityLedgerCleanupSummary
    comparison_status: Literal["MATCH", "MISMATCH", "INCOMPARABLE", "INCOMPLETE"]
    unavailable_reason: Literal[
        "NONE",
        "MISSING_COMPARISON_PIN",
        "DIFFERENT_INPUT",
        "DIFFERENT_CONTEXT",
        "DIFFERENT_CONFIG",
        "DIFFERENT_CODE",
        "DIFFERENT_DEPENDENCY",
        "SEMANTIC_OUTPUT_DIFFERENT",
        "OBSERVATION_INCOMPLETE",
        "CARDINALITY_DIFFERENT",
        "CLEANUP_INCOMPLETE",
    ]


class RCAReproducibilityLedgerVolatileObservations(ObservationContract):
    """Approved closed RCAReproducibilityLedgerVolatileObservations projection."""

    left: VolatileSide
    right: VolatileSide


class RCAReproducibilityLedgerCleanupSummary(ObservationContract):
    """Approved closed RCAReproducibilityLedgerCleanupSummary projection."""

    left: CleanupSummary
    right: CleanupSummary


def _availability(value: FieldAvailability[Any]) -> None:
    if (value.value is None) == (value.reason is None):
        raise ValueError("Invalid availability pair")
    if type(value) is FieldAvailability and value.value is not None:
        item = value.value
        if type(item) is int and not 0 <= item <= 18446744073709551615:  # noqa: E721 - exact frozen wire types
            raise ValueError("Invalid available integer")
        if type(item) is str:  # noqa: E721 - exact frozen wire types
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}", item):
                raise ValueError("Invalid available identifier")
            _safe(item)


def _data(value: object, active: set[int] | None = None) -> Any:
    """Read only known model fields/primitive containers, rejecting unsafe copies."""
    if active is None:
        active = set()
    kind = type(value)
    if kind in (str, int, bool, float, type(None)):
        if kind is float and not math.isfinite(value):  # type: ignore[arg-type]
            raise ValueError("Nonfinite observation scalar")
        return value
    if id(value) in active:
        raise ValueError("Cyclic observation input")
    active.add(id(value))
    try:
        if any(kind is cls for cls in _MODEL_CLASSES):
            fields = cast(type[ObservationContract], kind).model_fields
            stored = object.__getattribute__(value, "__dict__")
            extra = object.__getattribute__(value, "__pydantic_extra__")
            if extra or set(stored) != set(fields):
                raise ValueError("Unsafe observation model copy")
            return {f.alias or k: _data(stored[k], active) for k, f in fields.items()}
        if kind in (dict, _FrozenDict):
            mapping = cast(dict[str, object], value)
            if not all(type(k) is str for k in mapping):  # noqa: E721 - exact frozen wire types
                raise ValueError("Invalid observation object key")
            return {k: _data(v, active) for k, v in mapping.items()}
        if kind in (tuple, list):
            return [
                _data(v, active) for v in cast(tuple[object, ...] | list[object], value)
            ]
        raise ValueError("Unsupported observation value")
    finally:
        active.remove(id(value))


def _canonical(data: object) -> bytes:
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _same(left: object, right: object) -> bool:
    return bool(_data(left) == _data(right))


def _fresh(value: M, context: object = None) -> M:
    return type(value).model_validate(_data(value), context=context)


def _relation(value: CardinalityComparison, context: object) -> str:
    left = [value.left[key].value for key in _OPERATION_RULES]
    right = [value.right[key].value for key in _OPERATION_RULES]
    if any(x is None for x in left + right):
        return "INCOMPLETE"
    if value.expected_relation == "EQUAL":
        return "MATCH" if left == right else "MISMATCH"
    if value.expected_relation == "SINK_DISABLED_PAIR":
        return (
            "MATCH"
            if all(x == 0 for x in left) or all(x == 0 for x in right)
            else "MISMATCH"
        )
    # A named variant's expected counts must be independently supplied, never
    # reverse-engineered from the observed maps or a claimed MATCH label.
    if type(context) is not dict:  # noqa: E721 - exact frozen wire types
        return "INCOMPLETE"
    expected = context.get("declared_cardinalities")
    if type(expected) is not dict or value.fixture_id not in expected:  # noqa: E721 - exact frozen wire types
        return "INCOMPLETE"
    pair = expected[value.fixture_id]
    if type(pair) is not dict or set(pair) != {"left", "right"}:  # noqa: E721 - exact frozen wire types
        raise ValueError("Invalid independent cardinality oracle")
    for side in ("left", "right"):
        counts = _operation_map(pair[side])
        if not all(
            type(v) is int and 0 <= v <= 9223372036854775807  # noqa: E721 - exact frozen wire types
            for v in counts.values()
        ):
            raise ValueError("Invalid independent counts")
        observed = getattr(value, side)
        if any(observed[k].value != counts[k] for k in counts):
            return "MISMATCH"
    return "MATCH"


def _comparison(value: RCAReproducibilityLedger) -> tuple[str, str]:
    for group in (
        value.input_pins,
        value.context_pins,
        value.config_pins,
        value.code_pins,
        value.dependency_pins,
    ):
        if any(
            x.value is None
            for side in (group.left, group.right)
            for x in side.__dict__.values()
        ):
            return "INCOMPLETE", "MISSING_COMPARISON_PIN"
    for group, reason in (
        (value.code_pins, "DIFFERENT_CODE"),
        (value.config_pins, "DIFFERENT_CONFIG"),
        (value.dependency_pins, "DIFFERENT_DEPENDENCY"),
        (value.input_pins, "DIFFERENT_INPUT"),
        (value.context_pins, "DIFFERENT_CONTEXT"),
    ):
        if not _same(group.left, group.right):
            return "INCOMPARABLE", reason
    left, right = value.semantic_output_pins.left, value.semantic_output_pins.right
    for key in type(left).model_fields:
        a, b = getattr(left, key), getattr(right, key)
        if a.value is not None and b.value is not None and a.value != b.value:
            return "MISMATCH", "SEMANTIC_OUTPUT_DIFFERENT"
    for side in (left, right):
        for key in type(side).model_fields:
            field = getattr(side, key)
            if (
                key.startswith("phase6_")
                and key != "phase6_eligible"
                and side.phase6_eligible.value is False
            ):
                if field.value is not None or field.reason != "not_applicable":
                    raise ValueError("Invalid ineligible Phase6 pins")
            elif field.value is None:
                return "INCOMPLETE", "MISSING_COMPARISON_PIN"
    disabled = []
    for observation in (
        value.volatile_observations.left,
        value.volatile_observations.right,
    ):
        if any(
            x.value is None
            for x in (
                observation.capture_started_utc,
                observation.capture_ended_utc,
                observation.measured_scope_ns,
                observation.source_receipt_sha256,
            )
        ):
            return "INCOMPLETE", "OBSERVATION_INCOMPLETE"
        start, end = (
            observation.capture_started_utc.value,
            observation.capture_ended_utc.value,
        )
        if start is None or end is None:
            return "INCOMPLETE", "OBSERVATION_INCOMPLETE"
        if _instant(end) < _instant(start):
            raise ValueError("Reversed capture interval")
        off = (
            observation.snapshot.value is None
            and observation.snapshot.reason == "not_applicable"
        ) or (
            observation.snapshot.value is not None
            and observation.snapshot.value.cardinality_status == "DISABLED"
        )
        disabled.append(off)
        if observation.snapshot.value is None and not off:
            return "INCOMPLETE", "OBSERVATION_INCOMPLETE"
        if (
            observation.snapshot.value is not None
            and observation.snapshot.value.cardinality_status == "INCOMPLETE"
        ):
            return "INCOMPLETE", "OBSERVATION_INCOMPLETE"
    relation = value.operation_cardinalities
    if relation.expected_relation == "SINK_DISABLED_PAIR":
        if sum(disabled) != 1:
            raise ValueError("Invalid disabled comparison arms")
        off_counts = relation.left if disabled[0] else relation.right
        if not all(v.value == 0 for v in off_counts.values()):
            raise ValueError("Disabled collection has records")
    elif any(disabled):
        return "INCOMPLETE", "OBSERVATION_INCOMPLETE"
    if relation.status == "INCOMPLETE":
        return "INCOMPLETE", "OBSERVATION_INCOMPLETE"
    if (
        value.cleanup_summary.left.status != "COMPLETE"
        or value.cleanup_summary.right.status != "COMPLETE"
    ):
        return "INCOMPLETE", "CLEANUP_INCOMPLETE"
    if relation.status == "MISMATCH":
        return "MISMATCH", "CARDINALITY_DIFFERENT"
    return "MATCH", "NONE"


def _snapshot(value: RCAObserverSnapshot) -> None:
    operations = {x.operation_id: x for x in value.operations}
    active = {x.operation_id: x for x in value.active_operations}
    failures = {x.operation_id: x for x in value.failures}
    if (
        len(operations) != len(value.operations)
        or len(active) != len(value.active_operations)
        or operations.keys() & active.keys()
    ):
        raise ValueError("Duplicate operation identity")
    failed = {k for k, op in operations.items() if op.status != "SUCCESS"}
    if set(failures) != failed or len(failures) != len(value.failures):
        raise ValueError("Invalid operation failure links")
    messages = {
        "FAILURE": "RCA operation failed",
        "CANCELLED": "RCA operation cancelled",
        "TIMEOUT": "RCA operation timed out",
    }
    for key, op in operations.items():
        if op.process_local_clock_id != value.process_local_clock_id:
            raise ValueError("Cross-clock operation")
        if key in failures and (
            failures[key].message != messages[op.status]
            or not _same(failures[key].provenance, op.provenance)
        ):
            raise ValueError("Invalid failure projection")
    all_ops: dict[str, RCAOperationRecord | ActiveOperation] = {**operations, **active}
    for span in all_ops.values():
        if span.route not in _OPERATION_RULES[span.operation][1]:
            raise ValueError("Invalid active operation route")
        visited = {span.operation_id}
        parent = span.parent_operation_id.value
        while parent is not None:
            if parent in visited:
                raise ValueError("Cyclic operation ancestry")
            visited.add(parent)
            if parent not in all_ops:
                if (
                    value.cardinality_status != "INCOMPLETE"
                    or "PARENT_UNAVAILABLE" not in value.loss_reason
                ):
                    raise ValueError("Unresolved operation parent")
                break
            parent_record = all_ops[parent]
            if isinstance(span, RCAOperationRecord) and isinstance(
                parent_record, RCAOperationRecord
            ):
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
                    child_pin = getattr(span.provenance, name)
                    parent_pin = getattr(parent_record.provenance, name)
                    if (
                        child_pin.value is not None
                        and parent_pin.value is not None
                        and not _same(child_pin.value, parent_pin.value)
                    ):
                        raise ValueError("Mismatched parent operation scope")
            parent = all_ops[parent].parent_operation_id.value
    if len({x.resource_id for x in value.resources}) != len(value.resources):
        raise ValueError("Duplicate resource identity")
    if tuple(sorted(value.loss_reason)) != value.loss_reason or len(
        set(value.loss_reason)
    ) != len(value.loss_reason):
        raise ValueError("Invalid loss reason ordering")
    if (
        tuple(
            sorted(
                value.operations, key=lambda x: (x.start_monotonic_ns, x.operation_id)
            )
        )
        != value.operations
    ):
        raise ValueError("Invalid operation ordering")
    if (
        tuple(sorted(value.failures, key=lambda x: x.operation_id)) != value.failures
        or tuple(sorted(value.resources, key=lambda x: x.resource_id))
        != value.resources
    ):
        raise ValueError("Invalid record ordering")
    for operation in _OPERATION_RULES:
        if value.admitted_counts[operation] != sum(
            op.operation == operation for op in value.operations
        ):
            raise ValueError("Invalid retained counter")
    if value.cardinality_status == "DISABLED":
        if (
            value.operations
            or value.failures
            or value.resources
            or value.active_operations
            or value.loss_reason != ("DISABLED",)
        ):
            raise ValueError("Invalid disabled snapshot")
        if any(v.reason != "not_applicable" for v in value.local_drop_counts.values()):
            raise ValueError("Invalid disabled drop counters")
        for sink in (value.delivery_counts.sync, value.delivery_counts.async_):
            if any(v.reason != "not_applicable" for v in sink.__dict__.values()):
                raise ValueError("Invalid disabled delivery counters")
    elif value.cardinality_status == "COMPLETE":
        if (
            any(x.value != 0 for x in value.local_drop_counts.values())
            or set(value.loss_reason) & _LOCAL_LOSS_REASONS
        ):
            raise ValueError("False complete local evidence")
        for sink in (value.delivery_counts.sync, value.delivery_counts.async_):
            if not all(
                v.reason == "not_applicable" for v in sink.__dict__.values()
            ) and any(v.value is None for v in sink.__dict__.values()):
                raise ValueError("Incomplete sink counters")
    elif not value.loss_reason or "DISABLED" in value.loss_reason:
        raise ValueError("Missing incomplete evidence reason")
    if value.counter_overflow and (
        value.cardinality_status != "INCOMPLETE"
        or "COUNTER_OVERFLOW" not in value.loss_reason
    ):
        raise ValueError("Unreported counter overflow")
    retained = sum(
        len(_canonical(_data(x)))
        for x in (*value.operations, *value.failures, *value.resources)
    )
    if retained != value.retained_bytes:
        raise ValueError("Invalid retained byte counter")


def _semantic(value: ObservationContract, context: object) -> None:
    if isinstance(value, FieldAvailability):
        _availability(value)
        if (
            isinstance(value, SnapshotExportResult)
            and value.value is None
            and value.reason not in ("dropped", "not_measured")
        ):
            raise ValueError("Invalid snapshot export reason")
    elif isinstance(value, RCAObserverConfig):
        if any(getattr(value, k) != v for k, v in _FIXED_VALUES.items()):
            raise ValueError("Invalid fixed observation option")
        if (
            not value.max_record_bytes
            <= value.max_retained_bytes
            <= value.max_ledger_bytes
            or value.max_resource_record_bytes > value.max_ledger_bytes
            or value.drain_budget_seconds > value.max_drain_budget_seconds
        ):
            raise ValueError("Impossible observation budget")
    elif isinstance(value, RCAOperationRecord):
        expected_scope, routes = _OPERATION_RULES[value.operation]
        if value.route not in routes or value.timing_scope != expected_scope:
            raise ValueError("Invalid operation scope")
        if (
            value.end_monotonic_ns < value.start_monotonic_ns
            or value.elapsed_ns != value.end_monotonic_ns - value.start_monotonic_ns
            or _instant(value.ended_utc) < _instant(value.started_utc)
        ):
            raise ValueError("Invalid operation interval")
        if expected_scope == "attempt":
            if value.attempt_number.value is None:
                raise ValueError("Missing actual attempt ordinal")
        elif value.attempt_number.reason != "not_applicable":
            raise ValueError("Fictitious operation attempt")
        if value.parent_operation_id.value == value.operation_id:
            raise ValueError("Self-parent operation")
    elif isinstance(value, ActiveOperation):
        if (
            value.route not in _OPERATION_RULES[value.operation][1]
            or value.parent_operation_id.value == value.operation_id
        ):
            raise ValueError("Invalid active operation scope")
    elif isinstance(value, SemanticOutputPinSet):
        if value.phase6_eligible.value is False and any(
            field.value is not None or field.reason != "not_applicable"
            for field in (value.phase6_payload_sha256, value.phase6_fingerprint)
        ):
            raise ValueError("Invalid ineligible Phase6 pins")
    elif isinstance(value, VolatileSide):
        start, end = value.capture_started_utc.value, value.capture_ended_utc.value
        if start is not None and end is not None and _instant(end) < _instant(start):
            raise ValueError("Reversed capture interval")
    elif isinstance(value, DeliveryCounters):
        values = tuple(value.__dict__.values())
        if any(v.reason == "not_applicable" for v in values) and not all(
            v.reason == "not_applicable" for v in values
        ):
            raise ValueError("Mixed disabled delivery counters")
        if all(v.value is not None for v in values):
            if value.enqueued.value != sum(
                cast(int, v.value)
                for v in (value.succeeded, value.failed, value.timed_out, value.pending)
            ):
                raise ValueError("Invalid delivery counters")
    elif isinstance(value, RCAObserverSnapshot):
        _snapshot(value)
    elif isinstance(value, RCAResourceOwnershipRecord):
        if value.stop_attempted != (value.cleanup_attempt_count > 0):
            raise ValueError("Invalid cleanup attempt accounting")
        if value.completion == "UNAVAILABLE" and value.availability_reason is None:
            raise ValueError("Missing resource availability reason")
        if value.resource_kind in ("sync_sink_thread", "async_sink_loop") and any(
            p.reason != "not_applicable" for p in (value.launched_pid, value.worker_pid)
        ):
            raise ValueError("Thread cannot invent process ownership")
        if (
            value.resource_kind == "business_worker"
            and value.completion == "COMPLETED"
            and (value.launched_pid.value is None or value.child_id.value is None)
        ):
            raise ValueError("Incomplete completed process evidence")
    elif isinstance(value, CleanupSummary):
        started, matched, completed, pending = (
            value.expected_started.value,
            value.matched_owners.value,
            value.completed.value,
            value.pending.value,
        )
        complete = (
            started is not None
            and matched is not None
            and completed is not None
            and pending is not None
            and started == matched == completed + pending
            and pending == 0
        )
        if (value.status == "COMPLETE") != complete:
            raise ValueError("Invalid cleanup completeness")
    elif isinstance(value, CardinalityComparison):
        if value.status != _relation(value, context):
            raise ValueError("Invalid cardinality comparison label")
    elif isinstance(value, RCAReproducibilityLedger):
        for side in ("left", "right"):
            reference = getattr(value.volatile_observations, side).snapshot.value
            if reference is not None and reference.artifact_key != side + "_snapshot":
                raise ValueError("Invalid snapshot-side binding")
        if (value.comparison_status, value.unavailable_reason) != _comparison(value):
            raise ValueError("Invalid reproducibility label")


def _instant(v: str) -> datetime:
    return datetime.fromisoformat(v.replace("Z", "+00:00"))


def _initialize_registry() -> None:
    global _READY, _MODEL_CLASSES
    found: list[type[BaseModel]] = []

    def visit(annotation: object) -> None:
        if isinstance(annotation, type) and issubclass(annotation, ObservationContract):
            if annotation in found:
                return
            found.append(annotation)
            for field in annotation.model_fields.values():
                visit(field.annotation)
        for arg in get_args(annotation):
            visit(arg)

    for model in _NAMED_MODELS:
        visit(model)
    _MODEL_CLASSES = tuple(found)
    _READY = True


def default_observer_config() -> RCAObserverConfig:
    """Return a fresh immutable no-op configuration; allocate no resources."""
    return _fresh(_DEFAULT_CONFIG)


def _selected(value: ObservationContract, config: RCAObserverConfig) -> None:
    if isinstance(value, SnapshotExportResult) and value.value is not None:
        _selected(value.value, config)
    if isinstance(value, RCAObserverSnapshot):
        if (
            len(value.operations) > config.max_operation_records
            or len(value.failures) > config.max_failure_records
            or len(value.active_operations) > config.max_active_spans
            or len(value.resources) > config.max_resource_records
            or value.retained_bytes > config.max_retained_bytes
        ):
            raise ObservationLimitError("Observation capacity exceeded")
        for record in (*value.operations, *value.failures, *value.resources):
            _selected(record, config)
    caps = {
        "environment": config.max_environment_chars,
        "config_version": config.max_version_chars,
        "policy_version": config.max_version_chars,
        "algorithm_version": config.max_version_chars,
        "topology_version": config.max_version_chars,
        "python_version": config.max_version_chars,
        "correlation_id": config.max_correlation_id_chars,
        "message": config.max_message_chars,
        "run_id": config.max_identifier_chars,
        "scenario_id": config.max_identifier_chars,
        "business_reason": config.max_identifier_chars,
        "child_id": config.max_identifier_chars,
        "fixture_id": config.max_identifier_chars,
        "failure_type": config.max_identifier_chars,
    }

    def scan(data: object, key: str = "") -> None:
        if type(data) is dict:  # noqa: E721 - exact frozen wire types
            if set(data) == {"value", "reason"}:
                scan(data["value"], key)
            else:
                for k, v in data.items():
                    scan(v, k)
        elif type(data) is list:  # noqa: E721 - exact frozen wire types
            for v in data:
                scan(v, key)
        elif type(data) is str and key in caps and len(data) > caps[key]:  # noqa: E721 - exact frozen wire types
            raise ObservationLimitError("Observation text capacity exceeded")

    scan(_data(value))
    size = len(_canonical(_data(value)))
    limit = (
        config.max_ledger_bytes
        if isinstance(
            value, (RCAObserverSnapshot, RCAReproducibilityLedger, SnapshotExportResult)
        )
        else min(config.max_resource_record_bytes, 2048)
        if isinstance(value, RCAResourceOwnershipRecord)
        else min(config.max_record_bytes, 8192)
    )
    if size > limit:
        raise ObservationLimitError("Observation bytes exceeded")


def _class_allowed(cls: object) -> bool:
    return any(cls is known for known in _NAMED_MODELS)


def serialize_observation_contract(
    value: ObservationContract,
    *,
    config: RCAObserverConfig | None = None,
    context: object = None,
) -> bytes:
    """Canonical detached bytes, with fresh validation of every unsafe model copy."""
    try:
        if not _class_allowed(type(value)):
            raise ValueError("Unknown observation contract")
        fresh = _fresh(value, context)
        cfg = _fresh(config) if config is not None else _DEFAULT_CONFIG
        _selected(fresh, cfg)
        return _canonical(_data(fresh))
    except ObservationLimitError:
        raise
    except Exception:
        raise ObservationContractError("Invalid observation contract") from None


def _decode(raw: bytes, limit: int) -> object:
    if type(raw) is not bytes:  # noqa: E721 - exact frozen wire types
        raise ValueError("Invalid observation wire type")
    if len(raw) > limit:
        raise ObservationLimitError("Observation raw bytes exceeded")

    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for k, v in items:
            if k in result:
                raise ValueError("Duplicate observation field")
            result[k] = v
        return result

    def nonfinite(_: str) -> Any:
        raise ValueError("Nonfinite observation value")

    def number(s: str) -> float:
        f = float(s)
        if not math.isfinite(f):
            raise ValueError("Nonfinite observation value")
        return f

    value = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=pairs,
        parse_constant=nonfinite,
        parse_float=number,
    )
    _canonical(value)  # Reject unpaired surrogates before validation.
    return value


def deserialize_observation_contract(
    raw: bytes,
    cls: type[M],
    *,
    config: RCAObserverConfig | None = None,
    context: object = None,
) -> M:
    """Structural decoding never establishes source/auth authority from mirrors."""
    try:
        if not _class_allowed(cls):
            raise ValueError("Unknown observation contract")
        hard = (
            _MAX_WIRE
            if cls
            in (RCAObserverSnapshot, RCAReproducibilityLedger, SnapshotExportResult)
            else 2048
            if cls is RCAResourceOwnershipRecord
            else 8192
        )
        value = cls.model_validate(_decode(raw, hard), context=context)
        serialize_observation_contract(value, config=config, context=context)
        return value
    except ObservationLimitError:
        raise
    except Exception:
        raise ObservationContractError("Invalid observation wire") from None


def export_observation_snapshot(
    value: RCAObserverSnapshot, *, config: RCAObserverConfig | None = None
) -> SnapshotExportResult:
    """Pure bounded projection; never collect, prune, deliver or close anything."""
    try:
        snapshot = _fresh(value)
        cfg = _fresh(config) if config is not None else _DEFAULT_CONFIG
        result = SnapshotExportResult(value=snapshot, reason=None)
        try:
            serialize_observation_contract(result, config=cfg)
        except ObservationLimitError:
            # No mutation of the snapshot or its retained records; the wrapper
            # counts against the budget too. Its exact fallback is 33 bytes.
            return SnapshotExportResult(value=None, reason="dropped")
        return result
    except ObservationContractError:
        raise
    except Exception:
        raise ObservationContractError("Invalid snapshot export") from None


def validate_provenance_bindings(
    value: RCAObservationProvenance,
    *,
    expected_native: RCAObservationProvenance,
    native_attempt: dict[str, str | None] | None = None,
) -> RCAObservationProvenance:
    """Compare independent caller-authenticated pins; perform no authentication/I/O."""
    try:
        fresh, expected = _fresh(value), _fresh(expected_native)
        for name in type(fresh).model_fields:
            got, pin = getattr(fresh, name), getattr(expected, name)
            if got.value is not None and (
                pin.value is None or not _same(got.value, pin.value)
            ):
                raise ValueError("Observation identity differs from native authority")
        if fresh.native_attempt_id.value is not None:
            if type(native_attempt) is not dict or set(native_attempt) != {  # noqa: E721 - exact frozen wire types
                "attempt_id",
                "request_id",
                "analysis_id",
            }:
                raise ValueError("Missing native attempt authority")
            for key in ("attempt_id", "request_id"):
                native_id = native_attempt[key]
                if type(native_id) is not str:  # noqa: E721 - exact source types
                    raise ValueError("Invalid native attempt authority")
                _uuid(native_id)
            if native_attempt["analysis_id"] is not None:
                _uuid(native_attempt["analysis_id"])
            for field, native in (
                ("native_attempt_id", "attempt_id"),
                ("request_id", "request_id"),
                ("analysis_id", "analysis_id"),
            ):
                actual = getattr(fresh, field).value
                if actual is not None and actual != native_attempt[native]:
                    raise ValueError("Invalid native attempt join")
        return fresh
    except Exception:
        raise ObservationContractError("Invalid observation source binding") from None


def _resource_capture(
    observed: tuple[RCAResourceOwnershipRecord, ...] | None,
    expected: dict[str, RCAResourceOwnershipRecord],
    cleanup: CleanupSummary,
    expected_cleanup: CleanupSummary,
) -> None:
    native = {key: _fresh(row) for key, row in expected.items()}
    if any(key != row.resource_id for key, row in native.items()):
        raise ValueError("Invalid native resource identity")
    if observed is not None:
        resources = {row.resource_id: row for row in observed}
        if set(resources) != set(native) or any(
            not _same(row, native[key]) for key, row in resources.items()
        ):
            raise ValueError("Missing or foreign resource owner")
    if not _same(cleanup, _fresh(expected_cleanup)):
        raise ValueError("Independent cleanup mismatch")
    if (
        cleanup.expected_started.value is not None
        and cleanup.expected_started.value > len(native)
    ):
        raise ValueError("Missing launched resource evidence")
    if cleanup.status == "COMPLETE" and any(
        row.completion != "COMPLETED"
        and not (
            row.completion == "UNAVAILABLE" and row.availability_reason == "not_started"
        )
        for row in native.values()
    ):
        raise ValueError("Unfinished resource cannot be cleaned")


def validate_reproducibility_bindings(
    value: RCAReproducibilityLedger,
    *,
    expected_pins: dict[str, ObservationContract],
    snapshot_references: dict[str, SnapshotArtifactReference],
    snapshot_bytes: dict[str, bytes],
    source_receipt_hashes: dict[str, str],
    native_call_counts: dict[str, dict[str, int]],
    expected_resources: dict[str, dict[str, RCAResourceOwnershipRecord]] | None = None,
    expected_cleanup: dict[str, CleanupSummary] | None = None,
    expected_operation_provenance: dict[str, dict[str, RCAObservationProvenance]]
    | None = None,
    native_attempts: dict[str, dict[str, str | None]] | None = None,
    context: object = None,
) -> RCAReproducibilityLedger:
    """Validate independent native pins and actual bytes, never just scalar mirrors.

    All expected arguments must come from the caller's authenticated frozen source
    and receipt/native-call journal. This pure helper does not establish that trust.
    """
    try:
        fresh = _fresh(value, context)
        fields = (
            "input_pins",
            "context_pins",
            "config_pins",
            "code_pins",
            "dependency_pins",
            "semantic_output_pins",
        )
        if type(expected_pins) is not dict or set(expected_pins) != set(fields):  # noqa: E721 - exact frozen wire types
            raise ValueError("Missing native reproduction pins")
        for name in fields:
            actual = getattr(fresh, name)
            expected = expected_pins[name]
            if type(expected) is not type(actual) or not _same(
                actual, _fresh(expected)
            ):
                raise ValueError("Native reproduction pin mismatch")
        if expected_resources is None or expected_cleanup is None:
            raise ValueError("Missing independent resource journal")
        for side in ("left", "right"):
            volatile = getattr(fresh.volatile_observations, side)
            if (
                volatile.source_receipt_sha256.value is not None
                and volatile.source_receipt_sha256.value != source_receipt_hashes[side]
            ):
                raise ValueError("Capture receipt mismatch")
            observed = getattr(fresh.operation_cardinalities, side)
            independent = _operation_map(native_call_counts[side])
            if not all(
                type(v) is int and 0 <= v <= 9223372036854775807  # noqa: E721 - exact frozen wire types
                for v in independent.values()
            ):
                raise ValueError("Invalid native call journal")
            if volatile.snapshot.value is None:
                if volatile.snapshot.reason != "not_applicable" or any(
                    v.value != 0 for v in observed.values()
                ):
                    raise ValueError("Unavailable capture cannot prove work")
                # Disabled observation does not imply zero business resources;
                # reconcile their independent native cleanup journal instead.
                _resource_capture(
                    None,
                    expected_resources[side],
                    getattr(fresh.cleanup_summary, side),
                    expected_cleanup[side],
                )
                continue
            reference = volatile.snapshot.value
            expected_ref = _fresh(snapshot_references[side])
            if not _same(reference, expected_ref):
                raise ValueError("Snapshot authority mismatch")
            raw = snapshot_bytes[side]
            if (
                type(raw) is not bytes  # noqa: E721 - exact frozen wire types
                or len(raw) != reference.artifact_bytes
                or hashlib.sha256(raw).hexdigest() != reference.artifact_sha256
            ):
                raise ValueError("Snapshot bytes mismatch")
            snapshot = deserialize_observation_contract(raw, RCAObserverSnapshot)
            if (
                snapshot.collector_id,
                snapshot.process_local_clock_id,
                snapshot.cardinality_status,
            ) != (
                reference.collector_id,
                reference.process_local_clock_id,
                reference.cardinality_status,
            ):
                raise ValueError("Snapshot mirror mismatch")
            if any(
                observed[k].value != snapshot.admitted_counts[k]
                for k in _OPERATION_RULES
            ):
                raise ValueError("Snapshot cardinality mirror mismatch")
            if snapshot.cardinality_status != "DISABLED" and any(
                snapshot.admitted_counts[k] != independent[k] for k in _OPERATION_RULES
            ):
                raise ValueError("Native call count mismatch")
            cleanup = getattr(fresh.cleanup_summary, side)
            _resource_capture(
                None
                if snapshot.cardinality_status == "DISABLED"
                else snapshot.resources,
                expected_resources[side],
                cleanup,
                expected_cleanup[side],
            )
            if snapshot.operations:
                if expected_operation_provenance is None:
                    raise ValueError("Missing native operation provenance")
                native_provenance = expected_operation_provenance[side]
                if set(native_provenance) != {
                    op.operation_id for op in snapshot.operations
                }:
                    raise ValueError("Missing operation provenance join")
                input_side = getattr(fresh.input_pins, side)
                context_side = getattr(fresh.context_pins, side)
                code_side = getattr(fresh.code_pins, side)
                config_side = getattr(fresh.config_pins, side)
                shared_pins = {
                    "tenant_id": input_side.tenant_id,
                    "environment": input_side.environment,
                    "incident_id": input_side.incident_id,
                    "incident_revision": input_side.incident_revision,
                    "incident_revision_fingerprint": input_side.incident_revision_fingerprint,
                    "handoff_fingerprint": input_side.handoff_fingerprint,
                    "input_fingerprint": input_side.input_fingerprint,
                    "context_fingerprint": context_side.context_fingerprint,
                    "topology_fingerprint": context_side.topology_fingerprint,
                    "code_revision": code_side.code_revision,
                    "executed_source_bundle_sha256": code_side.executed_source_bundle_sha256,
                    "config_version": config_side.policy_version,
                    "config_fingerprint": config_side.policy_fingerprint,
                }
                for operation in snapshot.operations:
                    provenance = operation.provenance
                    attempt = provenance.native_attempt_id.value
                    validate_provenance_bindings(
                        provenance,
                        expected_native=native_provenance[operation.operation_id],
                        native_attempt=native_attempts.get(attempt)
                        if native_attempts is not None and attempt is not None
                        else None,
                    )
                    for key, pin in shared_pins.items():
                        observed_pin = getattr(provenance, key)
                        if (
                            observed_pin.value is not None
                            and observed_pin.value != pin.value
                        ):
                            raise ValueError("Foreign scope inside snapshot")
        if (
            fresh.operation_cardinalities.expected_relation == "SINK_DISABLED_PAIR"
            and native_call_counts["left"] != native_call_counts["right"]
        ):
            raise ValueError("Sink altered native call journal")
        return fresh
    except Exception:
        raise ObservationContractError(
            "Invalid reproducibility source binding"
        ) from None


_NAMED_MODELS: Final = (
    FieldAvailability,
    DeliveryReference,
    DeliveryReferenceCoordinate,
    DeliveryReferenceWire,
    RCAObserverConfig,
    RCAObservationProvenance,
    RCAOperationRecord,
    RCAFailureRecord,
    ActiveOperation,
    DeliveryCounters,
    RCAResourceOwnershipRecord,
    RCAObserverSnapshot,
    RCAObserverSnapshotDeliveryCounts,
    SnapshotExportResult,
    InputPinSet,
    InputPinSetPair,
    ContextPinSet,
    ContextPinSetPair,
    ConfigPinSet,
    ConfigPinSetPair,
    CodePinSet,
    CodePinSetPair,
    DependencyPinSet,
    DependencyPinSetPair,
    SemanticOutputPinSet,
    SemanticOutputPinSetPair,
    CardinalityComparison,
    CleanupSummary,
    SnapshotArtifactReference,
    VolatileSide,
    RCAReproducibilityLedger,
    RCAReproducibilityLedgerVolatileObservations,
    RCAReproducibilityLedgerCleanupSummary,
)
for _model in _NAMED_MODELS:
    _model.model_rebuild()
_initialize_registry()
_DEFAULT_CONFIG = RCAObserverConfig.model_validate(
    dict(schema_version="rca-observability-config/1.0", **_DEFAULT_VALUES)
)
