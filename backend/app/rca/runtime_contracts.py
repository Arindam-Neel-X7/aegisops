"""Pure Task 5.11 runtime contracts; no consumer, database or resource ownership.

Decoding establishes structure and declared digest consistency only. Dispatch,
operator authentication, committed intent lookup and claim fencing belong to the
later coordinator/checkpoint adapter. Trusted bindings never enter the codec.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
import hashlib
import re
from typing import Annotated, Any, Literal, Self, TypeVar
from uuid import UUID

from pydantic import (
    BeforeValidator,
    Field,
    PlainSerializer,
    TypeAdapter,
    ValidationInfo,
    field_validator,
    model_validator,
)

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _canonical_bytes,
    _decode_object,
    _fresh,
)
from app.correlation.publication import (
    MAX_KAFKA_HEADER_VALUE_BYTES,
    MAX_KAFKA_KEY_BYTES,
    MAX_KAFKA_RECORD_ESTIMATED_BYTES,
    MAX_KAFKA_VALUE_BYTES,
    parse_and_validate_publication_headers,
)
from app.rca.config import contains_unsafe_rca_text
from app.rca.context import (
    RCAContextAssemblyResult,
    deserialize_context_assembly_result,
)
from app.rca.errors import RCAContractError, RCALimitError
from app.rca.models import (
    UTC,
    AnalysisStatus,
    CanonicalUUID,
    Contract,
    ExecutionPins,
    Fingerprint,
    Identifier,
    RCAInputReference,
    Revision,
)

MAX_INT32 = 2_147_483_647
MAX_INT64 = 9_223_372_036_854_775_807
MAX_INVOCATION_BYTES = 1024 * 1024
MAX_CHECKPOINT_BYTES = 16 * 1024 * 1024
MAX_SMALL_RUNTIME_BYTES = 64 * 1024
MAX_WIRE_CONTRACT_BYTES = 2 * 1024 * 1024
MAX_RUN_RESULT_BYTES = 1024 * 1024
MAX_SOURCE_FILES = 512
MAX_RECORDS = 32
_FP = TypeAdapter(Fingerprint)
_IDENTIFIER = TypeAdapter(Identifier)


class RuntimeReason(StrEnum):
    INVALID_CONTRACT = "INVALID_CONTRACT"
    LIMIT_EXCEEDED = "LIMIT_EXCEEDED"
    AUTHORITY_REJECTED = "AUTHORITY_REJECTED"
    CONFIGURATION_REJECTED = "CONFIGURATION_REJECTED"
    INPUT_REJECTED = "INPUT_REJECTED"
    ANCHOR_REJECTED = "ANCHOR_REJECTED"
    REQUEST_IDENTITY_CONFLICT = "REQUEST_IDENTITY_CONFLICT"
    EXECUTION_PIN_MISMATCH = "EXECUTION_PIN_MISMATCH"
    RESTART_BINDING_MISSING = "RESTART_BINDING_MISSING"
    RESTART_BINDING_CONFLICT = "RESTART_BINDING_CONFLICT"
    COMPUTATION_BINDING_REJECTED = "COMPUTATION_BINDING_REJECTED"
    SETTLEMENT_REJECTED = "SETTLEMENT_REJECTED"
    INVOCATION_OWNERSHIP_DENIED = "INVOCATION_OWNERSHIP_DENIED"
    CLAIM_LOST = "CLAIM_LOST"
    READINESS_REJECTED = "READINESS_REJECTED"
    DEADLINE_EXCEEDED = "DEADLINE_EXCEEDED"
    CLEANUP_PENDING = "CLEANUP_PENDING"
    READ_LINEAGE_MISMATCH = "READ_LINEAGE_MISMATCH"
    HANDOFF_REJECTED = "HANDOFF_REJECTED"
    TRUTH_BOUNDARY_REJECTED = "TRUTH_BOUNDARY_REJECTED"


class RuntimeContractError(RCAContractError):
    """Sanitized public boundary failure; no caller text is interpolated."""

    def __init__(self, reason: RuntimeReason = RuntimeReason.INVALID_CONTRACT):
        if type(reason) is not RuntimeReason:
            reason = RuntimeReason.INVALID_CONTRACT
        self.reason = reason
        super().__init__("RCA runtime contract rejected: " + reason.value)


class RuntimeContractLimitError(RuntimeContractError, RCALimitError):
    def __init__(self) -> None:
        super().__init__(RuntimeReason.LIMIT_EXCEEDED)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _safe_identifier(value: str) -> str:
    value = _IDENTIFIER.validate_python(value)
    if contains_unsafe_rca_text(value):
        raise ValueError("Unsafe identifier")
    return value


def _raw_bytes(value: Any, info: ValidationInfo) -> bytes:
    if info.mode == "json":
        if type(value) is not str or len(value) > 4 * ((MAX_CHECKPOINT_BYTES + 2) // 3):  # noqa: E721
            raise ValueError("Bounded canonical base64 required")
        raw = base64.b64decode(value, validate=True)
        if base64.b64encode(raw).decode("ascii") != value:
            raise ValueError("Noncanonical base64")
        return raw
    if type(value) is not bytes:  # noqa: E721
        raise ValueError("Exact bytes required")
    return value


WireBytes = Annotated[
    bytes,
    BeforeValidator(_raw_bytes),
    PlainSerializer(
        lambda b: base64.b64encode(b).decode("ascii"),
        return_type=str,
        when_used="json",
    ),
]


def _decode_base64(value: str, limit: int) -> bytes:
    if type(value) is not str or len(value) > 4 * ((limit + 2) // 3):  # noqa: E721
        raise ValueError("Bounded base64 required")
    raw = base64.b64decode(value, validate=True)
    if len(raw) > limit or base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("Noncanonical or oversized base64")
    return raw


class RuntimeLimits(Contract):
    schema_version: Literal["rca-runtime-limits/1.0"] = "rca-runtime-limits/1.0"
    max_assigned_partitions: Literal[1] = 1
    max_inflight_records: Literal[1] = 1
    max_consumed_records: Annotated[int, Field(strict=True, ge=1, le=32)] = 32
    max_cumulative_wire_bytes: Annotated[
        int, Field(strict=True, ge=1, le=32 * 1024 * 1024)
    ] = 32 * 1024 * 1024
    max_raw_record_bytes: Annotated[
        int, Field(strict=True, ge=1, le=8 * 1024 * 1024)
    ] = 8 * 1024 * 1024
    max_headers: Annotated[int, Field(strict=True, ge=5, le=64)] = 64
    invocation_deadline_seconds: Annotated[int, Field(strict=True, ge=6, le=60)] = 60
    cleanup_reserved_seconds: Literal[5] = 5
    readiness_max_seconds: Annotated[int, Field(strict=True, ge=1, le=10)] = 10
    per_delivery_deadline_seconds: Annotated[int, Field(strict=True, ge=1, le=30)] = 30
    provider_query_budget_seconds: Annotated[int, Field(strict=True, ge=1, le=10)] = 10
    provider_initial_retries: Literal[0] = 0
    max_analysis_attempts_in_invocation_per_delivery: Literal[1] = 1
    max_offset_commit_attempts: Annotated[int, Field(strict=True, ge=1, le=2)] = 2
    offset_commit_total_timeout_seconds: Annotated[
        int, Field(strict=True, ge=1, le=3)
    ] = 3
    offset_commit_retry_delay_ms: Literal[100] = 100
    poll_timeout_ms: Annotated[int, Field(strict=True, ge=1, le=1000)] = 1000
    claim_lease_seconds: Literal[35] = 35
    claim_settlement_margin_seconds: Literal[5] = 5

    @model_validator(mode="before")
    @classmethod
    def _literal_integers(cls, value: Any) -> Any:
        # Literal[1] alone accepts True in Pydantic; reject every boolean counter.
        if isinstance(value, dict):
            for k, v in value.items():
                if k != "schema_version" and type(v) is not int:  # noqa: E721
                    raise ValueError("Runtime bounds require exact integers")
        return value

    @model_validator(mode="after")
    def _budgets(self) -> Self:
        active = self.invocation_deadline_seconds - self.cleanup_reserved_seconds
        if (
            self.readiness_max_seconds >= active
            or self.per_delivery_deadline_seconds > active
            or self.provider_query_budget_seconds > self.per_delivery_deadline_seconds
            or self.offset_commit_total_timeout_seconds > active
            or self.poll_timeout_ms > active * 1000
            or self.claim_lease_seconds
            < self.per_delivery_deadline_seconds + self.claim_settlement_margin_seconds
        ):
            raise ValueError("Impossible runtime budget")
        return self


class RuntimeCoordinate(Contract):
    topic: Literal["aegis.incidents"] = "aegis.incidents"
    partition: Annotated[int, Field(strict=True, ge=0, le=MAX_INT32)]
    offset: Annotated[int, Field(strict=True, ge=0, lt=MAX_INT64)]


class RuntimeWireRecord(Contract):
    """Original raw bytes; this is not semantic incident admission."""

    schema_version: Literal["rca-runtime-wire/1.0"] = "rca-runtime-wire/1.0"
    coordinate: RuntimeCoordinate
    key: Annotated[WireBytes, Field(min_length=1, max_length=MAX_KAFKA_KEY_BYTES)]
    value: Annotated[WireBytes, Field(min_length=1, max_length=MAX_KAFKA_VALUE_BYTES)]
    headers: Annotated[
        tuple[tuple[str, WireBytes], ...], Field(min_length=5, max_length=6)
    ]

    @model_validator(mode="after")
    def _headers(self) -> Self:
        parse_and_validate_publication_headers(self.headers)
        size = (
            len(self.key)
            + len(self.value)
            + sum(len(k.encode("utf-8")) + len(v) for k, v in self.headers)
        )
        # The publisher also reserves protocol framing overhead.
        if size + 128 > MAX_KAFKA_RECORD_ESTIMATED_BYTES:
            raise ValueError("Record exceeds publisher ceiling")
        return self


class RuntimeWireIdentity(Contract):
    key_sha256: Fingerprint
    value_sha256: Fingerprint
    headers_sha256: Fingerprint
    wire_sha256: Fingerprint


def _wire_identity(record: RuntimeWireRecord) -> RuntimeWireIdentity:
    headers = [[k, base64.b64encode(v).decode("ascii")] for k, v in record.headers]
    body = {
        "original_key_base64": base64.b64encode(record.key).decode("ascii"),
        "original_value_base64": base64.b64encode(record.value).decode("ascii"),
        "original_headers_base64": headers,
    }
    return RuntimeWireIdentity(
        key_sha256=_sha(record.key),
        value_sha256=_sha(record.value),
        headers_sha256=_sha(_canonical_bytes(headers, MAX_SMALL_RUNTIME_BYTES)),
        wire_sha256=_sha(_canonical_bytes(body, MAX_WIRE_CONTRACT_BYTES)),
    )


def compute_runtime_wire_identity(record: RuntimeWireRecord) -> RuntimeWireIdentity:
    try:
        if type(record) is not RuntimeWireRecord:
            raise ValueError("Exact wire record required")
        return _wire_identity(_fresh(record, RuntimeWireRecord))
    except Exception:
        raise RuntimeContractError(RuntimeReason.INPUT_REJECTED) from None


class RuntimeDeliveryPin(Contract):
    coordinate: RuntimeCoordinate
    publication_event_id: CanonicalUUID
    source: RCAInputReference
    execution: ExecutionPins
    wire: RuntimeWireIdentity
    correlation_config_fingerprint: Fingerprint
    blast_policy_fingerprint: Fingerprint
    expected_producer_version: Identifier | None


def validate_runtime_delivery(
    record: RuntimeWireRecord, *, expected: RuntimeDeliveryPin, limits: RuntimeLimits
) -> RuntimeWireRecord:
    """Bind original bytes to an independently admitted plan, not their mirrors.

    The existing semantic publication decoder and committed intent check remain
    mandatory in RT1; this helper performs no source admission or database work.
    """
    try:
        if (
            type(record) is not RuntimeWireRecord
            or type(expected) is not RuntimeDeliveryPin
            or type(limits) is not RuntimeLimits
        ):
            raise ValueError("Exact delivery contracts required")
        owned = _fresh(record, RuntimeWireRecord)
        pin = _fresh(expected, RuntimeDeliveryPin)
        bound = _fresh(limits, RuntimeLimits)
        _, producer, _, header_bytes = parse_and_validate_publication_headers(
            owned.headers
        )
        raw_size = len(owned.key) + len(owned.value) + header_bytes
        if (
            raw_size > min(bound.max_raw_record_bytes, bound.max_cumulative_wire_bytes)
            or len(owned.headers) > bound.max_headers
        ):
            raise RuntimeContractLimitError()
        if (
            owned.coordinate != pin.coordinate
            or _wire_identity(owned) != pin.wire
            or producer != pin.expected_producer_version
        ):
            raise ValueError("Original wire differs from admitted digest")
        return owned
    except RuntimeContractLimitError:
        raise
    except Exception:
        raise RuntimeContractError(RuntimeReason.INPUT_REJECTED) from None


class ControlledRCAInvocation(Contract):
    schema_version: Literal["rca-controlled-runtime-plan/1.0"] = (
        "rca-controlled-runtime-plan/1.0"
    )
    invocation_id: CanonicalUUID
    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier
    host_id: Identifier
    cluster_id: Identifier
    consumer_group: Identifier
    partition: Annotated[int, Field(strict=True, ge=0, le=MAX_INT32)]
    start_offset: Annotated[int, Field(strict=True, ge=0, lt=MAX_INT64)]
    end_offset_exclusive: Annotated[int, Field(strict=True, ge=1, le=MAX_INT64)]
    limits: RuntimeLimits
    deliveries: Annotated[
        tuple[RuntimeDeliveryPin, ...], Field(min_length=1, max_length=32)
    ]

    @field_validator("trusted_environment", "host_id", "cluster_id", "consumer_group")
    @classmethod
    def _identifiers(cls, value: str) -> str:
        return _safe_identifier(value)

    @model_validator(mode="after")
    def _scope(self) -> Self:
        offsets = [d.coordinate.offset for d in self.deliveries]
        if self.start_offset >= self.end_offset_exclusive:
            raise ValueError("Empty or reversed partition range")
        if offsets != sorted(set(offsets)):
            raise ValueError("Delivery coordinates require strict unique ordering")
        if len(offsets) > self.limits.max_consumed_records:
            raise ValueError("Too many planned records")
        events: dict[
            UUID, tuple[RCAInputReference, ExecutionPins, RuntimeWireIdentity]
        ] = {}
        revisions: dict[tuple[UUID, int], UUID] = {}
        for d in self.deliveries:
            if (
                d.coordinate.partition != self.partition
                or not self.start_offset
                <= d.coordinate.offset
                < self.end_offset_exclusive
                or (d.source.tenant_id, d.source.environment)
                != (self.trusted_tenant_id, self.trusted_environment)
            ):
                raise ValueError("Delivery differs from invocation scope")
            event_binding = (d.source, d.execution, d.wire)
            if (
                d.publication_event_id in events
                and events[d.publication_event_id] != event_binding
            ):
                raise ValueError("Publication identity has conflicting immutable pins")
            events[d.publication_event_id] = event_binding
            revision = (d.source.incident_id, d.source.incident_revision)
            if revision in revisions and revisions[revision] != d.publication_event_id:
                raise ValueError("One automatic publication per incident revision")
            revisions[revision] = d.publication_event_id
        return self


class SourceFilePin(Contract):
    path: Annotated[str, Field(strict=True, min_length=1, max_length=256)]
    sha256: Fingerprint

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        if not re.fullmatch(r"backend/app/(?:[a-zA-Z0-9_]+/)*[a-zA-Z0-9_]+\.py", value):
            raise ValueError("Canonical application source path required")
        return value


class RuntimeSourceBundle(Contract):
    schema_version: Literal["rca-runtime-source-bundle/1.0"] = (
        "rca-runtime-source-bundle/1.0"
    )
    files: Annotated[tuple[SourceFilePin, ...], Field(min_length=1, max_length=512)]

    @model_validator(mode="after")
    def _paths(self) -> Self:
        paths = [p.path for p in self.files]
        if paths != sorted(set(paths)):
            raise ValueError("Source manifest must be uniquely path ordered")
        return self


@dataclass(frozen=True)
class TrustedRuntimeAuthority:
    """Independent operator binding, never accepted by the JSON codec."""

    operator_id: str
    tenant_id: UUID
    environment: str
    host_id: str
    cluster_id: str
    consumer_group: str
    expected_plan_sha256: str
    expected_executor_bundle_sha256: str


def validate_runtime_invocation(
    plan: ControlledRCAInvocation,
    *,
    authority: TrustedRuntimeAuthority,
    authorization_verifier: Callable[[TrustedRuntimeAuthority], bool],
    executor_bundle: RuntimeSourceBundle,
    actual_host_id: str,
) -> ControlledRCAInvocation:
    """Validate a trusted caller binding; no header/UUID authenticates itself.

    The coordinator must independently measure executor file hashes. Per-delivery
    admitted source pins are intentionally not replaced by this executor bundle:
    a completed replay may return old results without executing the old bundle.
    """
    try:
        if type(authority) is not TrustedRuntimeAuthority or not callable(
            authorization_verifier
        ):
            raise ValueError("Independent authority and verifier required")
        for value in (
            authority.operator_id,
            authority.environment,
            authority.host_id,
            authority.cluster_id,
            authority.consumer_group,
            actual_host_id,
        ):
            _safe_identifier(value)
        if type(authority.tenant_id) is not UUID:
            raise ValueError("Exact tenant UUID required")
        _FP.validate_python(authority.expected_plan_sha256)
        _FP.validate_python(authority.expected_executor_bundle_sha256)
        if authorization_verifier(authority) is not True:
            raise ValueError("Operator denied")
        if (
            type(plan) is not ControlledRCAInvocation
            or type(executor_bundle) is not RuntimeSourceBundle
        ):
            raise ValueError("Exact contracts required")
        owned = _fresh(plan, ControlledRCAInvocation)
        bundle = _fresh(executor_bundle, RuntimeSourceBundle)
        if (
            (
                owned.trusted_tenant_id,
                owned.trusted_environment,
                owned.host_id,
                owned.cluster_id,
                owned.consumer_group,
            )
            != (
                authority.tenant_id,
                authority.environment,
                authority.host_id,
                authority.cluster_id,
                authority.consumer_group,
            )
            or actual_host_id != authority.host_id
            or _sha(serialize_runtime_contract(owned)) != authority.expected_plan_sha256
            or _sha(serialize_runtime_contract(bundle))
            != authority.expected_executor_bundle_sha256
        ):
            raise ValueError("Independent pins differ")
        return owned
    except Exception:
        raise RuntimeContractError(RuntimeReason.AUTHORITY_REJECTED) from None


class RuntimeCheckpointPayload(Contract):
    """Exact nine-field checkpoint body; original bytes stay base64, not text."""

    original_key_base64: Annotated[str, Field(strict=True, max_length=684)]
    original_value_base64: Annotated[str, Field(strict=True, max_length=1_310_720)]
    original_headers_base64: Annotated[
        tuple[tuple[str, str], ...], Field(min_length=5, max_length=6)
    ]
    original_wire_sha256: Fingerprint
    serialized_context_assembly_base64: Annotated[
        str, Field(strict=True, max_length=5_679_788)
    ]
    policy_fingerprint: Fingerprint
    admitted_context_fingerprint: Fingerprint
    assembly_fingerprint: Fingerprint
    source_bundle_sha256: Fingerprint

    @model_validator(mode="after")
    def _bindings(self) -> Self:
        record = RuntimeWireRecord(
            coordinate=RuntimeCoordinate(partition=0, offset=0),
            key=_decode_base64(self.original_key_base64, MAX_KAFKA_KEY_BYTES),
            value=_decode_base64(self.original_value_base64, MAX_KAFKA_VALUE_BYTES),
            headers=tuple(
                (k, _decode_base64(v, MAX_KAFKA_HEADER_VALUE_BYTES))
                for k, v in self.original_headers_base64
            ),
        )
        assembly_raw = _decode_base64(
            self.serialized_context_assembly_base64, 2 * 2 * 1024 * 1024 + 65536
        )
        assembly = deserialize_context_assembly_result(assembly_raw)
        if (
            _wire_identity(record).wire_sha256 != self.original_wire_sha256
            or _sha(assembly_raw) != self.assembly_fingerprint
            or assembly.admitted.policy_fingerprint != self.policy_fingerprint
            or assembly.admitted.admitted_context_fingerprint
            != self.admitted_context_fingerprint
            or assembly.admitted.rca_input.execution.executed_source_bundle_sha256
            != self.source_bundle_sha256
        ):
            raise ValueError("Checkpoint payload mirrors differ")
        return self


class RuntimeCheckpointRecord(Contract):
    """Ten proposed database columns; no ORM or SQL implementation in C1."""

    tenant_id: CanonicalUUID
    request_id: CanonicalUUID
    incident_id: CanonicalUUID
    incident_revision: Revision
    context_fingerprint: Fingerprint
    assembly_fingerprint: Fingerprint
    source_bundle_sha256: Fingerprint
    checkpoint_schema_version: Literal["rca-runtime-checkpoint/1.0"] = (
        "rca-runtime-checkpoint/1.0"
    )
    checkpoint_bytes: Annotated[
        WireBytes, Field(min_length=1, max_length=MAX_CHECKPOINT_BYTES)
    ]
    created_at: UTC

    @model_validator(mode="after")
    def _payload(self) -> Self:
        payload = _parse_checkpoint_payload(self.checkpoint_bytes)
        assembly = deserialize_context_assembly_result(
            _decode_base64(
                payload.serialized_context_assembly_base64, 4 * 1024 * 1024 + 65536
            )
        )
        source = assembly.context.source
        if (
            (
                self.tenant_id,
                self.incident_id,
                self.incident_revision,
                self.context_fingerprint,
            )
            != (
                source.tenant_id,
                source.incident_id,
                source.incident_revision,
                assembly.context.context_fingerprint,
            )
            or self.assembly_fingerprint != payload.assembly_fingerprint
            or self.source_bundle_sha256 != payload.source_bundle_sha256
        ):
            raise ValueError("Checkpoint row mirrors differ")
        return self


def _parse_checkpoint_payload(raw: bytes) -> RuntimeCheckpointPayload:
    value = _decode_object(raw, MAX_CHECKPOINT_BYTES)
    canonical = _canonical_bytes(value, MAX_CHECKPOINT_BYTES)
    if raw != canonical:
        raise ValueError("Canonical checkpoint bytes required")
    return RuntimeCheckpointPayload.model_validate_json(canonical)


@dataclass(frozen=True)
class RuntimeCheckpointPins:
    """Caller-authenticated PG request/context plus independent dispatch bindings."""

    request_id: UUID
    source: RCAInputReference
    context_fingerprint: str
    assembly_fingerprint: str
    execution: ExecutionPins
    wire: RuntimeWireIdentity


def restore_runtime_checkpoint(
    record: RuntimeCheckpointRecord, *, expected: RuntimeCheckpointPins
) -> RCAContextAssemblyResult:
    """No provider fallback; a structurally decoded checkpoint is not authority."""
    try:
        if (
            type(record) is not RuntimeCheckpointRecord
            or type(expected) is not RuntimeCheckpointPins
        ):
            raise ValueError("Exact checkpoint and independent bindings required")
        if type(expected.request_id) is not UUID:
            raise ValueError("Exact request identity required")
        source = _fresh(expected.source, RCAInputReference)
        execution = _fresh(expected.execution, ExecutionPins)
        wire = _fresh(expected.wire, RuntimeWireIdentity)
        context_fp = _FP.validate_python(expected.context_fingerprint)
        assembly_fp = _FP.validate_python(expected.assembly_fingerprint)
        owned = _fresh(record, RuntimeCheckpointRecord)
        payload = _parse_checkpoint_payload(owned.checkpoint_bytes)
        raw = _decode_base64(
            payload.serialized_context_assembly_base64, 4 * 1024 * 1024 + 65536
        )
        assembly = deserialize_context_assembly_result(raw)
        original = RuntimeWireRecord(
            coordinate=RuntimeCoordinate(partition=0, offset=0),
            key=_decode_base64(payload.original_key_base64, MAX_KAFKA_KEY_BYTES),
            value=_decode_base64(payload.original_value_base64, MAX_KAFKA_VALUE_BYTES),
            headers=tuple(
                (k, _decode_base64(v, MAX_KAFKA_HEADER_VALUE_BYTES))
                for k, v in payload.original_headers_base64
            ),
        )
        if (
            owned.request_id != expected.request_id
            or assembly.context.source != source
            or assembly.admitted.rca_input.execution != execution
            or owned.context_fingerprint != context_fp
            or owned.assembly_fingerprint != assembly_fp
            or _wire_identity(original) != wire
        ):
            raise ValueError("Independent checkpoint bindings differ")
        return assembly
    except Exception:
        raise RuntimeContractError(RuntimeReason.RESTART_BINDING_CONFLICT) from None


class DeliveryOutcome(StrEnum):
    COMMITTED_RESULT = "COMMITTED_RESULT"
    LINKED_EXISTING_RESULT = "LINKED_EXISTING_RESULT"
    RETURNED_RETAINED_RESULT = "RETURNED_RETAINED_RESULT"
    TERMINAL_FAILED_COMMITTED = "TERMINAL_FAILED_COMMITTED"
    ALREADY_CLAIMED = "ALREADY_CLAIMED"
    RECOVERABLE_FAILURE_RECORDED = "RECOVERABLE_FAILURE_RECORDED"
    INPUT_REJECTED = "INPUT_REJECTED"
    EXECUTION_PIN_MISMATCH = "EXECUTION_PIN_MISMATCH"
    RESTART_BINDING_MISSING = "RESTART_BINDING_MISSING"
    RESTART_BINDING_CONFLICT = "RESTART_BINDING_CONFLICT"
    CLAIM_LOST = "CLAIM_LOST"
    INVOCATION_OWNERSHIP_DENIED = "INVOCATION_OWNERSHIP_DENIED"
    OFFSET_COMMIT_UNCERTAIN = "OFFSET_COMMIT_UNCERTAIN"
    DEADLINE_EXCEEDED = "DEADLINE_EXCEEDED"
    HANDOFF_INELIGIBLE_AFTER_TERMINAL_RESULT = (
        "HANDOFF_INELIGIBLE_AFTER_TERMINAL_RESULT"
    )


SETTLEABLE_OUTCOMES = frozenset(
    {
        DeliveryOutcome.COMMITTED_RESULT,
        DeliveryOutcome.LINKED_EXISTING_RESULT,
        DeliveryOutcome.RETURNED_RETAINED_RESULT,
        DeliveryOutcome.TERMINAL_FAILED_COMMITTED,
        DeliveryOutcome.HANDOFF_INELIGIBLE_AFTER_TERMINAL_RESULT,
    }
)


class RuntimeFailureRecord(Contract):
    reason: RuntimeReason
    stage: Literal[
        "INPUT",
        "READINESS",
        "CONTEXT",
        "COMPUTATION",
        "PERSISTENCE",
        "OFFSET",
        "CLEANUP",
        "HANDOFF",
    ]
    recoverable: bool
    # No caller-supplied error string, exception, DSN or header is retained.


class RuntimeDeliveryResult(Contract):
    schema_version: Literal["rca-runtime-delivery-result/1.0"] = (
        "rca-runtime-delivery-result/1.0"
    )
    coordinate: RuntimeCoordinate
    outcome: DeliveryOutcome
    request_id: CanonicalUUID | None = None
    analysis_id: CanonicalUUID | None = None
    generation: Revision | None = None
    result_fingerprint: Fingerprint | None = None
    terminal_analysis_status: AnalysisStatus | None = None
    offset_commit_eligible: bool
    context_queries: Annotated[int, Field(strict=True, ge=0, le=8)] = 0
    computation_invocations: Annotated[int, Field(strict=True, ge=0, le=1)] = 0
    failure: RuntimeFailureRecord | None = None

    @model_validator(mode="after")
    def _settlement(self) -> Self:
        eligible = self.outcome in SETTLEABLE_OUTCOMES
        if self.offset_commit_eligible != eligible:
            raise ValueError("Settlement eligibility differs from closed outcome table")
        if (self.analysis_id is None) != (self.generation is None):
            raise ValueError("Analysis/generation pair required")
        terminal = self.result_fingerprint is not None
        if terminal != (self.terminal_analysis_status is not None):
            raise ValueError("Terminal fingerprint/status pair required")
        if terminal and (self.analysis_id is None or self.request_id is None):
            raise ValueError("Terminal result requires durable identities")
        if self.terminal_analysis_status is AnalysisStatus.SUPERSEDED:
            raise ValueError("Immutable terminal results do not store SUPERSEDED")
        if eligible and not terminal:
            raise ValueError("Settlement requires a durable terminal result")
        if (
            self.outcome is DeliveryOutcome.TERMINAL_FAILED_COMMITTED
            and self.terminal_analysis_status is not AnalysisStatus.FAILED
        ):
            raise ValueError("Terminal failure requires FAILED")
        if self.outcome is DeliveryOutcome.OFFSET_COMMIT_UNCERTAIN and not terminal:
            raise ValueError("Commit uncertainty preserves a committed result")
        if self.outcome is DeliveryOutcome.RETURNED_RETAINED_RESULT and (
            self.context_queries or self.computation_invocations
        ):
            raise ValueError("Retained replay performs no provider/computation work")
        if (
            self.outcome is DeliveryOutcome.LINKED_EXISTING_RESULT
            and self.computation_invocations
        ):
            raise ValueError("Linking an existing result performs no computation")
        return self


class RuntimeResourceState(Contract):
    name: Literal[
        "consumer", "postgres", "neo4j", "http", "invocation_lock", "delivery_worker"
    ]
    acquired: bool
    stop_attempted: bool
    closed: bool

    @model_validator(mode="after")
    def _ownership(self) -> Self:
        if (self.stop_attempted or self.closed) and not self.acquired:
            raise ValueError("Unowned resource cannot be stopped")
        if self.closed and not self.stop_attempted:
            raise ValueError("Closed resource requires a stop attempt")
        return self


class RuntimeRunResult(Contract):
    schema_version: Literal["rca-runtime-run-result/1.0"] = "rca-runtime-run-result/1.0"
    invocation_id: CanonicalUUID
    status: Literal[
        "COMPLETE",
        "STOPPED_UNSETTLED",
        "STOPPED_CLEANUP_PENDING",
        "STARTUP_FAILED",
        "DEADLINE_EXCEEDED",
    ]
    deliveries: Annotated[tuple[RuntimeDeliveryResult, ...], Field(max_length=32)]
    resources: Annotated[tuple[RuntimeResourceState, ...], Field(max_length=6)]
    elapsed_ns: Annotated[int, Field(strict=True, ge=0, le=MAX_INT64)]
    deadline_exceeded: bool
    cleanup_complete: bool
    limits: RuntimeLimits
    start_position: Annotated[int, Field(strict=True, ge=0, lt=MAX_INT64)]
    confirmed_next_offset: Annotated[int, Field(strict=True, ge=0, le=MAX_INT64)]
    wire_bytes_consumed: Annotated[int, Field(strict=True, ge=0, le=32 * 1024 * 1024)]

    @model_validator(mode="after")
    def _honesty(self) -> Self:
        coordinates = [
            (d.coordinate.partition, d.coordinate.offset) for d in self.deliveries
        ]
        if (
            coordinates != sorted(set(coordinates))
            or len({p for p, _ in coordinates}) > 1
        ):
            raise ValueError("Run must contain one ordered unique partition")
        names = [r.name for r in self.resources]
        if len(names) != len(set(names)):
            raise ValueError("Duplicate resource ownership")
        clean = all(not r.acquired or r.closed for r in self.resources)
        if self.cleanup_complete != clean:
            raise ValueError("Cleanup mirror differs from owned resources")
        if (
            self.elapsed_ns > self.limits.invocation_deadline_seconds * 1_000_000_000
            and not self.deadline_exceeded
        ):
            raise ValueError("Deadline overrun must remain visible")
        if (
            len(self.deliveries) > self.limits.max_consumed_records
            or self.wire_bytes_consumed > self.limits.max_cumulative_wire_bytes
        ):
            raise ValueError("Run exceeds its invocation limits")
        if any(d.coordinate.offset < self.start_position for d in self.deliveries):
            raise ValueError("Observed offsets cannot precede authorized start")
        allowed_positions = {self.start_position}
        for delivery in self.deliveries:
            if not delivery.offset_commit_eligible:
                break
            allowed_positions.add(delivery.coordinate.offset + 1)
        if self.confirmed_next_offset not in allowed_positions:
            raise ValueError("Confirmed offset crosses unsettled or unobserved work")
        if any(r.acquired and not r.stop_attempted for r in self.resources):
            raise ValueError("Every owned resource requires a bounded stop attempt")
        if not clean and self.status != "STOPPED_CLEANUP_PENDING":
            raise ValueError("Unresolved ownership must remain visible")
        if self.status == "STOPPED_CLEANUP_PENDING" and clean:
            raise ValueError("Cleanup pending needs an owned unclosed resource")
        if self.status == "COMPLETE" and (
            self.deadline_exceeded
            or not clean
            or any(not d.offset_commit_eligible for d in self.deliveries)
        ):
            raise ValueError("Complete run cannot hide unsettled work")
        if self.status == "COMPLETE" and (
            not self.deliveries
            or self.confirmed_next_offset != self.deliveries[-1].coordinate.offset + 1
        ):
            raise ValueError("Complete run requires confirmed settlement")
        if self.status == "DEADLINE_EXCEEDED" and not self.deadline_exceeded:
            raise ValueError("Deadline status requires a measured deadline flag")
        return self


T = TypeVar("T", bound=Contract)
_LIMITS: dict[type[Contract], int] = {
    RuntimeLimits: MAX_SMALL_RUNTIME_BYTES,
    RuntimeCoordinate: MAX_SMALL_RUNTIME_BYTES,
    RuntimeWireRecord: MAX_WIRE_CONTRACT_BYTES,
    RuntimeWireIdentity: MAX_SMALL_RUNTIME_BYTES,
    RuntimeDeliveryPin: MAX_SMALL_RUNTIME_BYTES,
    ControlledRCAInvocation: MAX_INVOCATION_BYTES,
    SourceFilePin: MAX_SMALL_RUNTIME_BYTES,
    RuntimeSourceBundle: MAX_INVOCATION_BYTES,
    RuntimeCheckpointPayload: MAX_CHECKPOINT_BYTES,
    RuntimeCheckpointRecord: 24 * 1024 * 1024,
    RuntimeFailureRecord: 4096,
    RuntimeDeliveryResult: MAX_SMALL_RUNTIME_BYTES,
    RuntimeResourceState: 4096,
    RuntimeRunResult: MAX_RUN_RESULT_BYTES,
}


def serialize_runtime_contract(value: Contract) -> bytes:
    """Deep-revalidate unsafe native copies before canonical finite JSON output."""
    try:
        cls = type(value)
        if cls not in _LIMITS:
            raise ValueError("Unsupported runtime contract")
        owned = _fresh(value, cls)
        return _canonical_bytes(owned.model_dump(mode="json"), _LIMITS[cls])
    except (BlastRadiusLimitError, RCALimitError):
        raise RuntimeContractLimitError() from None
    except Exception:
        raise RuntimeContractError() from None


def deserialize_runtime_contract(raw: bytes, cls: type[T]) -> T:
    """Structural codec only; never authenticates dispatch or persisted state."""
    try:
        if cls not in _LIMITS or type(raw) is not bytes:  # noqa: E721
            raise ValueError("Exact registered contract and bytes required")
        value = _decode_object(raw, _LIMITS[cls])
        canonical = _canonical_bytes(value, _LIMITS[cls])
        owned = cls.model_validate_json(canonical)
        serialize_runtime_contract(owned)
        return owned
    except (BlastRadiusLimitError, RCALimitError):
        raise RuntimeContractLimitError() from None
    except Exception:
        raise RuntimeContractError() from None
