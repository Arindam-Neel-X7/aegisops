"""Task 5.3-TB1 — Strict allowlisted runtime/truth separation projections and guards.

Implements explicit-allowlist operational projections from Phase 2 query records,
Phase 1/2 simulator telemetry events, and frozen runtime fixture payloads while
keeping ground-truth annotations and simulator control markers in separate sidecars.

Removing a few known forbidden keys is never sufficient: every runtime admission
boundary enforces closed key allowlists, rejects undeclared and nested fields,
preserves legitimate operational changes (``deployment_changed``), and blocks
simulated fault-control markers from masquerading as deployment evidence.
"""

from __future__ import annotations

import hashlib
import math
import re
from datetime import timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import Field, TypeAdapter, field_validator, model_validator

from app.correlation.blast_radius import _canonical_bytes, _decode_object
from app.rca.config import (
    ALLOWED_OPERATIONAL_CHANGE_MARKERS,
    FORBIDDEN_SIMULATOR_SYSTEM_MARKERS,
    FORBIDDEN_TRUTH_KEYS,
    MAX_APPROVED_NEGATIVE_INGESTED_SKEW_SECONDS,
    contains_unsafe_rca_text,
    find_forbidden_truth_keys,
    is_allowed_operational_change,
    is_forbidden_simulator_marker,
)
from app.rca.errors import RCAContractError, RCALimitError, RCASerializationError
from app.rca.fixtures import (
    RCARuntimeCase,
    RuntimeSplitDataset,
    validate_runtime_truth_isolation,
)
from app.rca.models import (
    MAX_INPUT_BYTES,
    UTC,
    CanonicalUUID,
    Contract,
    Fingerprint,
    Identifier,
    Text,
)
from app.simulator.runtime.result import ScenarioRunResult
from app.telemetry.query.models import EvidenceRecord, MetricSample
from app.telemetry.schemas import EventType, TelemetryEvent

SUPPORTED_TB_SCHEMA_VERSION: Literal["rca-truth-boundary/1.0"] = (
    "rca-truth-boundary/1.0"
)

MAX_RUNTIME_PROJECTION_METRICS: int = 10_000
MAX_RUNTIME_PROJECTION_LOGS: int = 10_000
MAX_RUNTIME_PROJECTION_CHANGES: int = 256
MAX_CONTROL_SIDECAR_MARKERS: int = 2_048

# ---------------------------------------------------------------------------
# Explicit closed operational allowlists (denylists alone are never sufficient)
# ---------------------------------------------------------------------------

ALLOWED_METRIC_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "metric_name",
        "value",
        "status_code",
        "outcome",
        "request_id",
        "service_id",
        "unit",
    }
)

ALLOWED_LOG_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "message",
        "request_id",
        "route",
        "status_code",
        "outcome",
        "latency_ms",
        "error",
        "error_type",
        "resource_kind",
        "category",
    }
)

ALLOWED_SYSTEM_CHANGE_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "marker",
        "change_type",
        "deployment_version",
    }
)

ALLOWED_RUNTIME_OBSERVATION_KEYS: frozenset[str] = frozenset(
    {
        "observation_token",
        "service_name",
        "source",
        "provider",
        "category",
        "offset_seconds",
        "observed_value",
        "unit",
        "missing_reason",
        "redacted",
    }
)

ALLOWED_RUNTIME_PROVIDER_KEYS: frozenset[str] = frozenset(
    {
        "provider",
        "available",
        "reason",
        "truncated",
        "watermark_offset_seconds",
    }
)

ALLOWED_UPSTREAM_INCIDENT_KEYS: frozenset[str] = frozenset(
    {
        "incident_id",
        "revision",
        "revision_fingerprint",
        "handoff_id",
        "handoff_fingerprint",
        "membership_fingerprint",
        "primary_service",
        "affected_services",
        "started_offset_seconds",
        "last_seen_offset_seconds",
        "signal_count",
    }
)

ALLOWED_UPSTREAM_OUTCOME_KEYS: frozenset[str] = frozenset(
    {
        "phase4_case_id",
        "phase4_policy_name",
        "phase4_policy_fingerprint",
        "terminal_status",
        "grouping_outcome_kind",
        "emitted_incident_count",
        "incidents",
    }
)

ALLOWED_RUNTIME_CASE_KEYS: frozenset[str] = frozenset(
    {
        "case_id",
        "partition",
        "topology_key",
        "topology_captured_offset_seconds",
        "incident_started_offset_seconds",
        "incident_last_seen_offset_seconds",
        "member_services",
        "observations",
        "providers",
        "phase4_source_case_id",
        "upstream_grouping_outcome",
    }
)

ALLOWED_RUNTIME_DATASET_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "partition",
        "cases",
    }
)

ALLOWED_PROJECTED_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "event_id",
        "tenant_id",
        "environment",
        "service",
        "timestamp",
        "metric",
        "value",
        "status_code",
        "outcome",
    }
)

ALLOWED_PROJECTED_LOG_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "event_id",
        "event_time",
        "tenant_id",
        "environment",
        "service",
        "severity",
        "trace_id",
        "message",
        "status_code",
        "outcome",
        "latency_ms",
        "error",
        "category",
        "redacted",
    }
)

ALLOWED_PROJECTED_CHANGE_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "event_id",
        "event_time",
        "tenant_id",
        "environment",
        "service",
        "severity",
        "trace_id",
        "marker",
        "change_type",
        "deployment_version",
    }
)

ALLOWED_RUNTIME_PROJECTION_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "tenant_id",
        "environment",
        "metrics",
        "logs",
        "operational_changes",
    }
)

# Anti-masquerade patterns blocking simulator fault-control text disguised inside
# operational deployment_version or operational string fields.
_MASQUERADE_CONTROL_PATTERN: re.Pattern[str] = re.compile(
    r"(?:fault[_-]?inject(?:ed|ion)?|fault[_-]?recover(?:ed|y)?|"
    r"scenario[_-]?start(?:ed)?|scenario[_-]?complet(?:ed)?|"
    r"scenario[_-]?id|scenario[_-]?version|scenario[_-]?truth|"
    r"reproducibility[_-]?key|blast[_-]?truth|injection[_-]?result|"
    r"recovery[_-]?condition|truth[_-]?groups|expected[_-]?affected[_-]?services|"
    r"traffic[_-]?surge[_-]?(?:start(?:ed)?|end(?:ed)?)|"
    r"injected[_-]?fault|inject[_-]?fault|fault[_-]?id|fault[_-]?type|"
    r"fault[_-]?param|simulator[_-]?control|ground[_-]?truth|"
    r"expected[_-]?root[_-]?cause|expected[_-]?symptom)",
    re.IGNORECASE,
)

_IDENTIFIER_ADAPTER = TypeAdapter(Identifier)


def _reject_negative_zero(value: float | None) -> None:
    if value is not None and value == 0.0 and math.copysign(1.0, value) < 0.0:
        raise ValueError("Negative zero float is not canonical")


def _reject_masquerade_token(value: str, field_name: str) -> str:
    if is_forbidden_simulator_marker(value) or (
        _MASQUERADE_CONTROL_PATTERN.search(value) is not None
    ):
        raise RCAContractError(
            f"Simulated fault-control token forbidden in operational field {field_name!r}: {value!r}"
        )
    return value


def _assert_no_nested_containers(mapping: dict[str, Any], *, context: str) -> None:
    """Reject nested dicts or non-primitive list items inside flat operational payloads."""
    for key, val in mapping.items():
        if isinstance(val, dict):
            raise RCAContractError(f"Nested object rejected in {context}.{key}")
        if isinstance(val, (list, tuple)):
            for idx, item in enumerate(val):
                if isinstance(item, (dict, list, tuple)):
                    raise RCAContractError(
                        f"Nested container rejected in {context}.{key}[{idx}]"
                    )


def assert_allowlisted_dict_tree(
    payload: Any,
    *,
    allowed_keys: frozenset[str],
    nested_schemas: dict[str, Any] | None = None,
    path: str = "$",
) -> None:
    """Recursively enforce an explicit closed key allowlist across dicts and lists.

    Any undeclared key (known forbidden truth key OR novel unapproved key) at any
    nesting depth raises RCAContractError with the exact offending path.
    """
    if not isinstance(payload, dict):
        raise RCAContractError(f"Expected JSON object at {path}")

    schemas = nested_schemas or {}
    for key, value in payload.items():
        if type(key) is not str:  # noqa: E721
            raise RCAContractError(f"Non-string key at {path}")
        if key in FORBIDDEN_TRUTH_KEYS:
            raise RCAContractError(
                f"Forbidden truth/control key {key!r} rejected at {path}.{key}"
            )
        if key not in allowed_keys:
            raise RCAContractError(
                f"Undeclared field {key!r} rejected by explicit runtime allowlist at {path}.{key}"
            )
        if key in schemas:
            child_spec = schemas[key]
            if value is None:
                continue
            if child_spec["kind"] == "object":
                assert_allowlisted_dict_tree(
                    value,
                    allowed_keys=child_spec["allowed_keys"],
                    nested_schemas=child_spec.get("nested"),
                    path=f"{path}.{key}",
                )
            elif child_spec["kind"] == "list_of_objects":
                if not isinstance(value, list):
                    raise RCAContractError(f"Expected list at {path}.{key}")
                for idx, elem in enumerate(value):
                    assert_allowlisted_dict_tree(
                        elem,
                        allowed_keys=child_spec["allowed_keys"],
                        nested_schemas=child_spec.get("nested"),
                        path=f"{path}.{key}[{idx}]",
                    )
        else:
            # Scalar or list-of-scalars leaf: reject hidden nested objects and
            # masqueraded simulator fault-control tokens anywhere in the tree.
            if isinstance(value, dict):
                raise RCAContractError(
                    f"Undeclared nested object rejected at {path}.{key}"
                )
            if isinstance(value, str):
                _reject_masquerade_token(value, f"{path}.{key}")
            if isinstance(value, (list, tuple)):
                for idx, elem in enumerate(value):
                    if isinstance(elem, (dict, list, tuple)):
                        raise RCAContractError(
                            f"Undeclared nested container rejected at {path}.{key}[{idx}]"
                        )
                    if isinstance(elem, str):
                        _reject_masquerade_token(elem, f"{path}.{key}[{idx}]")


_RUNTIME_CASE_NESTED_SCHEMA: dict[str, Any] = {
    "observations": {
        "kind": "list_of_objects",
        "allowed_keys": ALLOWED_RUNTIME_OBSERVATION_KEYS,
    },
    "providers": {
        "kind": "list_of_objects",
        "allowed_keys": ALLOWED_RUNTIME_PROVIDER_KEYS,
    },
    "upstream_grouping_outcome": {
        "kind": "object",
        "allowed_keys": ALLOWED_UPSTREAM_OUTCOME_KEYS,
        "nested": {
            "incidents": {
                "kind": "list_of_objects",
                "allowed_keys": ALLOWED_UPSTREAM_INCIDENT_KEYS,
            }
        },
    },
}

_RUNTIME_DATASET_NESTED_SCHEMA: dict[str, Any] = {
    "cases": {
        "kind": "list_of_objects",
        "allowed_keys": ALLOWED_RUNTIME_CASE_KEYS,
        "nested": _RUNTIME_CASE_NESTED_SCHEMA,
    }
}

_RUNTIME_PROJECTION_NESTED_SCHEMA: dict[str, Any] = {
    "metrics": {
        "kind": "list_of_objects",
        "allowed_keys": ALLOWED_PROJECTED_METRIC_KEYS,
    },
    "logs": {
        "kind": "list_of_objects",
        "allowed_keys": ALLOWED_PROJECTED_LOG_KEYS,
    },
    "operational_changes": {
        "kind": "list_of_objects",
        "allowed_keys": ALLOWED_PROJECTED_CHANGE_KEYS,
    },
}


# ---------------------------------------------------------------------------
# Strict allowlisted runtime projection contracts
# ---------------------------------------------------------------------------


class ProjectedRuntimeMetric(Contract):
    """Allowlisted operational metric observation; excludes seed, scenario_id, run_id."""

    schema_version: Literal["rca-runtime-metric/1.0"] = "rca-runtime-metric/1.0"
    event_id: CanonicalUUID
    tenant_id: CanonicalUUID
    environment: Identifier
    service: Identifier
    timestamp: UTC
    metric: Identifier
    value: Annotated[float, Field(strict=True, allow_inf_nan=False)]
    status_code: Identifier | None = None
    outcome: Identifier | None = None

    @model_validator(mode="after")
    def _validate_operational(self) -> ProjectedRuntimeMetric:
        _reject_negative_zero(self.value)
        _reject_masquerade_token(self.environment, "environment")
        _reject_masquerade_token(self.service, "service")
        _reject_masquerade_token(self.metric, "metric")
        if self.outcome is not None:
            _reject_masquerade_token(self.outcome, "outcome")
        if self.status_code is not None:
            _reject_masquerade_token(self.status_code, "status_code")
        return self


class ProjectedRuntimeLog(Contract):
    """Allowlisted operational log projection; flat fields only, no arbitrary payload dict."""

    schema_version: Literal["rca-runtime-log/1.0"] = "rca-runtime-log/1.0"
    event_id: CanonicalUUID
    event_time: UTC
    tenant_id: CanonicalUUID
    environment: Identifier
    service: Identifier
    severity: Literal["debug", "info", "warning", "error", "critical"]
    trace_id: Identifier | None = None
    message: Text | None = None
    status_code: Annotated[int, Field(strict=True, ge=100, le=599)] | None = None
    outcome: Identifier | None = None
    latency_ms: (
        Annotated[float, Field(strict=True, ge=0.0, allow_inf_nan=False)] | None
    ) = None
    error: Text | None = None
    category: Identifier | None = None
    redacted: bool = False

    @model_validator(mode="after")
    def _validate_operational(self) -> ProjectedRuntimeLog:
        _reject_negative_zero(self.latency_ms)
        _reject_masquerade_token(self.environment, "environment")
        _reject_masquerade_token(self.service, "service")
        if self.trace_id is not None:
            _reject_masquerade_token(self.trace_id, "trace_id")
        if self.redacted and (self.message is not None or self.error is not None):
            raise ValueError("Redacted log projection cannot retain message or error")
        if (
            self.message is not None
            and contains_unsafe_rca_text(self.message) is not None
        ):
            raise ValueError("Unsafe text in projected log message")
        if self.error is not None and contains_unsafe_rca_text(self.error) is not None:
            raise ValueError("Unsafe text in projected log error")
        if self.category is not None:
            _reject_masquerade_token(self.category, "category")
        if self.outcome is not None:
            _reject_masquerade_token(self.outcome, "outcome")
        return self


class ProjectedOperationalChange(Contract):
    """Allowlisted operational change projection (deployment_changed only)."""

    schema_version: Literal["rca-runtime-change/1.0"] = "rca-runtime-change/1.0"
    event_id: CanonicalUUID
    event_time: UTC
    tenant_id: CanonicalUUID
    environment: Identifier
    service: Identifier
    severity: Literal["debug", "info", "warning", "error", "critical"]
    trace_id: Identifier | None = None
    marker: Literal["deployment_changed"] = "deployment_changed"
    change_type: Literal["configuration", "release", "rollback", "scaling"]
    deployment_version: Identifier

    @model_validator(mode="after")
    def _validate_change(self) -> ProjectedOperationalChange:
        if not is_allowed_operational_change(self.marker, self.change_type):
            raise ValueError("Disallowed operational change marker or change_type")
        if contains_unsafe_rca_text(self.deployment_version) is not None:
            raise ValueError("Unsafe text in deployment_version")
        _reject_masquerade_token(self.environment, "environment")
        _reject_masquerade_token(self.service, "service")
        if self.trace_id is not None:
            _reject_masquerade_token(self.trace_id, "trace_id")
        _reject_masquerade_token(self.deployment_version, "deployment_version")
        return self


class RuntimeTelemetryProjection(Contract):
    """Truth-free, control-free operational telemetry bundle for RCA runtime admission."""

    schema_version: Literal["rca-runtime-projection/1.0"] = "rca-runtime-projection/1.0"
    tenant_id: CanonicalUUID
    environment: Identifier
    metrics: Annotated[
        tuple[ProjectedRuntimeMetric, ...],
        Field(max_length=MAX_RUNTIME_PROJECTION_METRICS),
    ] = ()
    logs: Annotated[
        tuple[ProjectedRuntimeLog, ...],
        Field(max_length=MAX_RUNTIME_PROJECTION_LOGS),
    ] = ()
    operational_changes: Annotated[
        tuple[ProjectedOperationalChange, ...],
        Field(max_length=MAX_RUNTIME_PROJECTION_CHANGES),
    ] = ()

    @field_validator("metrics")
    @classmethod
    def _sort_metrics(
        cls, value: tuple[ProjectedRuntimeMetric, ...]
    ) -> tuple[ProjectedRuntimeMetric, ...]:
        seen = {m.event_id for m in value}
        if len(seen) != len(value):
            raise ValueError("Duplicate metric event_id in runtime projection")
        return tuple(
            sorted(
                value,
                key=lambda m: (m.timestamp, m.service, m.metric, str(m.event_id)),
            )
        )

    @field_validator("logs")
    @classmethod
    def _sort_logs(
        cls, value: tuple[ProjectedRuntimeLog, ...]
    ) -> tuple[ProjectedRuntimeLog, ...]:
        seen = {lg.event_id for lg in value}
        if len(seen) != len(value):
            raise ValueError("Duplicate log event_id in runtime projection")
        return tuple(
            sorted(value, key=lambda lg: (lg.event_time, lg.service, str(lg.event_id)))
        )

    @field_validator("operational_changes")
    @classmethod
    def _sort_changes(
        cls, value: tuple[ProjectedOperationalChange, ...]
    ) -> tuple[ProjectedOperationalChange, ...]:
        seen = {ch.event_id for ch in value}
        if len(seen) != len(value):
            raise ValueError("Duplicate change event_id in runtime projection")
        return tuple(
            sorted(value, key=lambda ch: (ch.event_time, ch.service, str(ch.event_id)))
        )

    @model_validator(mode="after")
    def _scope_match(self) -> RuntimeTelemetryProjection:
        _reject_masquerade_token(self.environment, "environment")
        for m in self.metrics:
            if (m.tenant_id, m.environment) != (self.tenant_id, self.environment):
                raise ValueError("Foreign metric tenant/environment scope")
        for lg in self.logs:
            if (lg.tenant_id, lg.environment) != (self.tenant_id, self.environment):
                raise ValueError("Foreign log tenant/environment scope")
        for ch in self.operational_changes:
            if (ch.tenant_id, ch.environment) != (self.tenant_id, self.environment):
                raise ValueError("Foreign operational change tenant/environment scope")
        return self


class QuarantinedControlMarker(Contract):
    """Simulator control marker segregated into the evaluation-only sidecar."""

    event_id: CanonicalUUID
    event_time: UTC
    service: Identifier
    marker_name: Identifier
    payload_keys: Annotated[tuple[Identifier, ...], Field(max_length=32)]

    @model_validator(mode="after")
    def _must_be_control(self) -> QuarantinedControlMarker:
        if self.marker_name not in FORBIDDEN_SIMULATOR_SYSTEM_MARKERS:
            raise ValueError("Only forbidden simulator control markers belong here")
        return self


class SimulatorControlSidecar(Contract):
    """Evaluation-only sidecar holding excluded simulator control markers (never passed to RCA)."""

    schema_version: Literal["rca-control-sidecar/1.0"] = "rca-control-sidecar/1.0"
    quarantined_markers: Annotated[
        tuple[QuarantinedControlMarker, ...],
        Field(max_length=MAX_CONTROL_SIDECAR_MARKERS),
    ] = ()

    @field_validator("quarantined_markers")
    @classmethod
    def _sort_markers(
        cls, value: tuple[QuarantinedControlMarker, ...]
    ) -> tuple[QuarantinedControlMarker, ...]:
        return tuple(
            sorted(
                value,
                key=lambda q: (q.event_time, q.marker_name, str(q.event_id)),
            )
        )


# ---------------------------------------------------------------------------
# Strict runtime admission, serialization, and fingerprinting
# ---------------------------------------------------------------------------


def serialize_runtime_payload(
    runtime_obj: RuntimeTelemetryProjection | RCARuntimeCase | RuntimeSplitDataset,
    *,
    max_bytes: int = MAX_INPUT_BYTES,
) -> bytes:
    """Serialize an approved runtime projection to canonical UTF-8 JSON bytes."""
    if not isinstance(
        runtime_obj, (RuntimeTelemetryProjection, RCARuntimeCase, RuntimeSplitDataset)
    ):
        raise RCAContractError("Approved runtime contract instance required")
    dumped = runtime_obj.model_dump(mode="json")
    if isinstance(runtime_obj, RuntimeTelemetryProjection):
        assert_allowlisted_dict_tree(
            dumped,
            allowed_keys=ALLOWED_RUNTIME_PROJECTION_KEYS,
            nested_schemas=_RUNTIME_PROJECTION_NESTED_SCHEMA,
        )
    elif isinstance(runtime_obj, RCARuntimeCase):
        assert_allowlisted_dict_tree(
            dumped,
            allowed_keys=ALLOWED_RUNTIME_CASE_KEYS,
            nested_schemas=_RUNTIME_CASE_NESTED_SCHEMA,
        )
    else:
        assert_allowlisted_dict_tree(
            dumped,
            allowed_keys=ALLOWED_RUNTIME_DATASET_KEYS,
            nested_schemas=_RUNTIME_DATASET_NESTED_SCHEMA,
        )
    validate_runtime_truth_isolation(dumped)
    try:
        return _canonical_bytes(dumped, max_bytes)
    except Exception as exc:
        raise RCALimitError("Runtime payload exceeds allowed byte ceiling") from exc


def compute_runtime_fingerprint(
    runtime_obj: RuntimeTelemetryProjection | RCARuntimeCase | RuntimeSplitDataset,
    *,
    max_bytes: int = MAX_INPUT_BYTES,
) -> str:
    """Compute canonical lowercase 64-hex SHA-256 over a truth-free runtime projection."""
    return hashlib.sha256(
        serialize_runtime_payload(runtime_obj, max_bytes=max_bytes)
    ).hexdigest()


def admit_runtime_case_payload(raw_payload: dict[str, Any] | bytes) -> RCARuntimeCase:
    """Admit a candidate/scoring runtime case using explicit closed allowlists only.

    Rejects undeclared keys, nested truth/control keys, simulator control markers,
    duplicate JSON keys, non-finite numbers, and contract violations.
    """
    if isinstance(raw_payload, bytes):
        try:
            parsed = _decode_object(raw_payload, MAX_INPUT_BYTES)
        except Exception as exc:
            raise RCASerializationError("Invalid runtime case wire bytes") from exc
    elif isinstance(raw_payload, dict):
        parsed = raw_payload
    else:
        raise RCAContractError("Runtime case payload must be dict or bytes")

    assert_allowlisted_dict_tree(
        parsed,
        allowed_keys=ALLOWED_RUNTIME_CASE_KEYS,
        nested_schemas=_RUNTIME_CASE_NESTED_SCHEMA,
    )
    validate_runtime_truth_isolation(parsed)
    try:
        canonical = _canonical_bytes(parsed, MAX_INPUT_BYTES)
        return RCARuntimeCase.model_validate_json(canonical)
    except Exception as exc:
        raise RCAContractError(
            "Runtime case failed strict contract validation"
        ) from exc


def admit_runtime_dataset_payload(
    raw_payload: dict[str, Any] | bytes,
) -> RuntimeSplitDataset:
    """Admit a runtime split dataset using explicit closed allowlists only."""
    if isinstance(raw_payload, bytes):
        try:
            parsed = _decode_object(raw_payload, MAX_INPUT_BYTES)
        except Exception as exc:
            raise RCASerializationError("Invalid runtime dataset wire bytes") from exc
    elif isinstance(raw_payload, dict):
        parsed = raw_payload
    else:
        raise RCAContractError("Runtime dataset payload must be dict or bytes")

    assert_allowlisted_dict_tree(
        parsed,
        allowed_keys=ALLOWED_RUNTIME_DATASET_KEYS,
        nested_schemas=_RUNTIME_DATASET_NESTED_SCHEMA,
    )
    validate_runtime_truth_isolation(parsed)
    try:
        canonical = _canonical_bytes(parsed, MAX_INPUT_BYTES)
        return RuntimeSplitDataset.model_validate_json(canonical)
    except Exception as exc:
        raise RCAContractError(
            "Runtime dataset failed strict contract validation"
        ) from exc


def admit_runtime_projection_payload(
    raw_payload: dict[str, Any] | bytes,
) -> RuntimeTelemetryProjection:
    """Admit a serialized RuntimeTelemetryProjection using explicit closed allowlists only."""
    if isinstance(raw_payload, bytes):
        try:
            parsed = _decode_object(raw_payload, MAX_INPUT_BYTES)
        except Exception as exc:
            raise RCASerializationError(
                "Invalid runtime projection wire bytes"
            ) from exc
    elif isinstance(raw_payload, dict):
        parsed = raw_payload
    else:
        raise RCAContractError("Runtime projection payload must be dict or bytes")

    assert_allowlisted_dict_tree(
        parsed,
        allowed_keys=ALLOWED_RUNTIME_PROJECTION_KEYS,
        nested_schemas=_RUNTIME_PROJECTION_NESTED_SCHEMA,
    )
    validate_runtime_truth_isolation(parsed)
    try:
        canonical = _canonical_bytes(parsed, MAX_INPUT_BYTES)
        return RuntimeTelemetryProjection.model_validate_json(canonical)
    except Exception as exc:
        raise RCAContractError(
            "Runtime telemetry projection failed strict contract validation"
        ) from exc


# ---------------------------------------------------------------------------
# Upstream operational projections (MetricSample, EvidenceRecord, TelemetryEvent)
# ---------------------------------------------------------------------------


def _normalize_optional_identifier(val: Any, field_name: str) -> str | None:
    if val is None:
        return None
    if isinstance(val, bool):
        raise RCAContractError(f"Boolean rejected for operational field {field_name!r}")
    text = str(val)
    try:
        ident = _IDENTIFIER_ADAPTER.validate_python(text)
    except Exception as exc:
        raise RCAContractError(
            f"Invalid identifier in operational field {field_name!r}"
        ) from exc
    _reject_masquerade_token(ident, field_name)
    return ident


def _validate_envelope_fields(
    *,
    environment: str,
    service: str,
    trace_id: str | None = None,
) -> None:
    _reject_masquerade_token(environment, "environment")
    _reject_masquerade_token(service, "service")
    if trace_id is not None:
        _reject_masquerade_token(trace_id, "trace_id")


def project_metric_sample(sample: MetricSample) -> ProjectedRuntimeMetric:
    """Project ONLY approved operational fields from a Phase 2 MetricSample.

    Explicitly strips ``seed``, ``scenario_id``, and ``run_id``.
    """
    if not isinstance(sample, MetricSample):
        raise RCAContractError("MetricSample instance required")
    _validate_envelope_fields(
        environment=sample.environment,
        service=sample.service,
    )
    _reject_masquerade_token(sample.metric, "metric")
    val = float(sample.value)
    if not math.isfinite(val):
        raise RCAContractError("Non-finite metric sample value rejected")
    if val == 0.0 and math.copysign(1.0, val) < 0.0:
        raise RCAContractError("Negative zero float rejected in metric sample")
    return ProjectedRuntimeMetric(
        event_id=sample.event_id,
        tenant_id=sample.tenant_id,
        environment=sample.environment,
        service=sample.service,
        timestamp=sample.timestamp,
        metric=sample.metric,
        value=val,
        status_code=_normalize_optional_identifier(sample.status_code, "status_code"),
        outcome=_normalize_optional_identifier(sample.outcome, "outcome"),
    )


def _project_system_payload(
    *,
    event_id: UUID,
    event_time: Any,
    tenant_id: UUID,
    environment: str,
    service: str,
    severity: str,
    trace_id: str | None,
    payload: dict[str, Any],
) -> tuple[ProjectedOperationalChange | None, QuarantinedControlMarker | None]:
    if not isinstance(payload, dict):
        raise RCAContractError("SYSTEM event payload must be a dict")
    marker = payload.get("marker")
    if type(marker) is not str or not marker:  # noqa: E721
        raise RCAContractError("SYSTEM event requires non-empty string marker")

    # 1. Known simulator fault/lifecycle control markers -> quarantine to sidecar
    if is_forbidden_simulator_marker(marker):
        valid_keys: list[str] = []
        for k in sorted(k for k in payload if type(k) is str and k):  # noqa: E721
            try:
                valid_keys.append(_IDENTIFIER_ADAPTER.validate_python(k))
            except Exception:
                continue
        safe_keys = tuple(valid_keys[:32])
        return (
            None,
            QuarantinedControlMarker(
                event_id=event_id,
                event_time=event_time,
                service=service,
                marker_name=marker,
                payload_keys=safe_keys,
            ),
        )

    # 2. Only deployment_changed is allowlisted as operational change
    if marker != "deployment_changed":
        raise RCAContractError(
            f"Unallowlisted SYSTEM marker rejected at truth boundary: {marker!r}"
        )

    # 3. Strict closed allowlist on deployment_changed payload (zero extra/nested keys!)
    forbidden_found = find_forbidden_truth_keys(payload)
    if forbidden_found:
        raise RCAContractError(
            f"Forbidden truth/fault-control keys in deployment_changed payload: {', '.join(forbidden_found)}"
        )
    _assert_no_nested_containers(payload, context="system.payload")
    actual_keys = set(payload.keys())
    undeclared = sorted(actual_keys - ALLOWED_SYSTEM_CHANGE_PAYLOAD_KEYS)
    if undeclared:
        raise RCAContractError(
            f"Undeclared field(s) in deployment_changed payload: {', '.join(undeclared)}"
        )
    if actual_keys != ALLOWED_SYSTEM_CHANGE_PAYLOAD_KEYS:
        raise RCAContractError(
            "deployment_changed payload must provide exact allowlisted keys: marker, change_type, deployment_version"
        )

    change_type = payload["change_type"]
    deployment_version = payload["deployment_version"]
    if type(change_type) is not str or not is_allowed_operational_change(  # noqa: E721
        marker, change_type
    ):
        raise RCAContractError(
            f"Disallowed operational change_type in deployment_changed: {change_type!r}"
        )
    if type(deployment_version) is not str or not deployment_version:  # noqa: E721
        raise RCAContractError("Non-empty string deployment_version required")
    if contains_unsafe_rca_text(deployment_version) is not None:
        raise RCAContractError("Unsafe text in deployment_version rejected")
    _validate_envelope_fields(
        environment=environment,
        service=service,
        trace_id=trace_id,
    )
    _reject_masquerade_token(deployment_version, "deployment_version")

    assert marker in ALLOWED_OPERATIONAL_CHANGE_MARKERS
    return (
        ProjectedOperationalChange(
            event_id=event_id,
            event_time=event_time,
            tenant_id=tenant_id,
            environment=environment,
            service=service,
            severity=severity,  # type: ignore[arg-type]
            trace_id=trace_id,
            marker="deployment_changed",
            change_type=change_type,  # type: ignore[arg-type]
            deployment_version=deployment_version,
        ),
        None,
    )


def _project_log_payload(
    *,
    event_id: UUID,
    event_time: Any,
    tenant_id: UUID,
    environment: str,
    service: str,
    severity: str,
    trace_id: str | None,
    payload: dict[str, Any],
) -> ProjectedRuntimeLog:
    if not isinstance(payload, dict):
        raise RCAContractError("LOG event payload must be a dict")
    _validate_envelope_fields(
        environment=environment,
        service=service,
        trace_id=trace_id,
    )
    forbidden_found = find_forbidden_truth_keys(payload)
    if forbidden_found:
        raise RCAContractError(
            f"Forbidden truth/control keys in LOG payload: {', '.join(forbidden_found)}"
        )
    _assert_no_nested_containers(payload, context="log.payload")
    undeclared = sorted(set(payload.keys()) - ALLOWED_LOG_PAYLOAD_KEYS)
    if undeclared:
        raise RCAContractError(
            f"Undeclared field(s) in LOG payload rejected by allowlist: {', '.join(undeclared)}"
        )

    raw_msg = payload.get("message")
    raw_err = payload.get("error")
    if raw_msg is not None and type(raw_msg) is not str:  # noqa: E721
        raise RCAContractError("LOG payload message must be a string or None")
    if raw_err is not None and type(raw_err) is not str:  # noqa: E721
        raise RCAContractError("LOG payload error must be a string or None")

    # Reject simulator control markers smuggled into message/error/category/outcome
    for text_field, text_val in (("message", raw_msg), ("error", raw_err)):
        if text_val is not None:
            _reject_masquerade_token(text_val, text_field)

    redacted = False
    clean_msg: str | None = None
    clean_err: str | None = None
    if raw_msg is not None and raw_msg != "":
        if contains_unsafe_rca_text(raw_msg) is not None:
            redacted = True
        else:
            trimmed = raw_msg[:512].rstrip()
            clean_msg = trimmed if trimmed else None
    if raw_err is not None and raw_err != "":
        if contains_unsafe_rca_text(raw_err) is not None:
            redacted = True
        else:
            trimmed = raw_err[:512].rstrip()
            clean_err = trimmed if trimmed else None
    if redacted:
        clean_msg = None
        clean_err = None

    raw_status = payload.get("status_code")
    status_code: int | None = None
    if raw_status is not None:
        if type(raw_status) is not int:  # noqa: E721
            raise RCAContractError("LOG payload status_code must be int or None")
        status_code = raw_status

    raw_latency = payload.get("latency_ms")
    latency_ms: float | None = None
    if raw_latency is not None:
        if isinstance(raw_latency, bool) or not isinstance(raw_latency, (int, float)):
            raise RCAContractError("LOG payload latency_ms must be finite number")
        latency_ms = float(raw_latency)
        if not math.isfinite(latency_ms):
            raise RCAContractError("Non-finite latency_ms rejected")
        _reject_negative_zero(latency_ms)

    return ProjectedRuntimeLog(
        event_id=event_id,
        event_time=event_time,
        tenant_id=tenant_id,
        environment=environment,
        service=service,
        severity=severity,  # type: ignore[arg-type]
        trace_id=trace_id,
        message=clean_msg,
        status_code=status_code,
        outcome=_normalize_optional_identifier(payload.get("outcome"), "outcome"),
        latency_ms=latency_ms,
        error=clean_err,
        category=_normalize_optional_identifier(payload.get("category"), "category"),
        redacted=redacted,
    )


def _project_metric_event_payload(
    *,
    event_id: UUID,
    event_time: Any,
    tenant_id: UUID,
    environment: str,
    service: str,
    payload: dict[str, Any],
) -> ProjectedRuntimeMetric:
    if not isinstance(payload, dict):
        raise RCAContractError("METRIC event payload must be a dict")
    _validate_envelope_fields(
        environment=environment,
        service=service,
    )
    forbidden_found = find_forbidden_truth_keys(payload)
    if forbidden_found:
        raise RCAContractError(
            f"Forbidden truth/control keys in METRIC payload: {', '.join(forbidden_found)}"
        )
    _assert_no_nested_containers(payload, context="metric.payload")
    undeclared = sorted(set(payload.keys()) - ALLOWED_METRIC_PAYLOAD_KEYS)
    if undeclared:
        raise RCAContractError(
            f"Undeclared field(s) in METRIC payload rejected by allowlist: {', '.join(undeclared)}"
        )
    metric_name = payload.get("metric_name")
    raw_val = payload.get("value")
    if type(metric_name) is not str or not metric_name:  # noqa: E721
        raise RCAContractError("METRIC payload requires non-empty metric_name")
    if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
        raise RCAContractError("METRIC payload requires numeric value")
    val = float(raw_val)
    if not math.isfinite(val):
        raise RCAContractError("Non-finite METRIC value rejected")
    if val == 0.0 and math.copysign(1.0, val) < 0.0:
        raise RCAContractError("Negative zero float rejected in METRIC payload")

    return ProjectedRuntimeMetric(
        event_id=event_id,
        tenant_id=tenant_id,
        environment=environment,
        service=service,
        timestamp=event_time,
        metric=metric_name,
        value=val,
        status_code=_normalize_optional_identifier(
            payload.get("status_code"), "status_code"
        ),
        outcome=_normalize_optional_identifier(payload.get("outcome"), "outcome"),
    )


def project_evidence_record(
    record: EvidenceRecord,
) -> tuple[
    ProjectedRuntimeLog | ProjectedOperationalChange | None,
    QuarantinedControlMarker | None,
]:
    """Project an OpenSearch EvidenceRecord to an allowlisted operational record.

    Strips ``scenario_id``, ``scenario_version``, ``reproducibility_key``, ``seed``,
    and ``run_id``; enforces P02 negative ingest-skew check; quarantines simulator
    control markers; preserves valid ``deployment_changed`` records; rejects any
    undeclared/nested fields or masqueraded fault-control markers.
    """
    if not isinstance(record, EvidenceRecord):
        raise RCAContractError("EvidenceRecord instance required")
    if record.ingested_at < record.event_time - timedelta(
        seconds=MAX_APPROVED_NEGATIVE_INGESTED_SKEW_SECONDS
    ):
        raise RCAContractError(
            "Malformed EvidenceRecord: ingested_at precedes event_time beyond 60s skew"
        )
    if record.event_type == EventType.SYSTEM:
        return _project_system_payload(
            event_id=record.event_id,
            event_time=record.event_time,
            tenant_id=record.tenant_id,
            environment=record.environment,
            service=record.service,
            severity=record.severity.value,
            trace_id=record.trace_id,
            payload=record.payload,
        )
    if record.event_type == EventType.LOG:
        return (
            _project_log_payload(
                event_id=record.event_id,
                event_time=record.event_time,
                tenant_id=record.tenant_id,
                environment=record.environment,
                service=record.service,
                severity=record.severity.value,
                trace_id=record.trace_id,
                payload=record.payload,
            ),
            None,
        )
    raise RCAContractError(
        f"Unsupported EvidenceRecord event_type for RCA runtime projection: {record.event_type!r}"
    )


def project_telemetry_event(
    event: TelemetryEvent,
) -> tuple[
    ProjectedRuntimeMetric | ProjectedRuntimeLog | ProjectedOperationalChange | None,
    QuarantinedControlMarker | None,
]:
    """Project a canonical TelemetryEvent to an allowlisted operational record or control sidecar."""
    if not isinstance(event, TelemetryEvent):
        raise RCAContractError("TelemetryEvent instance required")
    if event.event_type == EventType.METRIC:
        return (
            _project_metric_event_payload(
                event_id=event.event_id,
                event_time=event.event_time,
                tenant_id=event.tenant_id,
                environment=event.environment,
                service=event.service,
                payload=event.payload,
            ),
            None,
        )
    if event.event_type == EventType.LOG:
        return (
            _project_log_payload(
                event_id=event.event_id,
                event_time=event.event_time,
                tenant_id=event.tenant_id,
                environment=event.environment,
                service=event.service,
                severity=event.severity.value,
                trace_id=event.trace_id,
                payload=event.payload,
            ),
            None,
        )
    if event.event_type == EventType.SYSTEM:
        return _project_system_payload(
            event_id=event.event_id,
            event_time=event.event_time,
            tenant_id=event.tenant_id,
            environment=event.environment,
            service=event.service,
            severity=event.severity.value,
            trace_id=event.trace_id,
            payload=event.payload,
        )
    raise RCAContractError(
        f"Unsupported TelemetryEvent type for RCA runtime projection: {event.event_type!r}"
    )


def project_scenario_run_to_runtime(
    run_result: ScenarioRunResult,
) -> tuple[RuntimeTelemetryProjection, SimulatorControlSidecar]:
    """Separate a completed ScenarioRunResult into a truth-free runtime projection
    and a detached simulator control sidecar.

    Reads ONLY ``run_result.telemetry_events`` for operational projection; never
    reads ``scenario_truth``, ``scenario_id``, ``seed``, ``reproducibility_key``,
    or ``transitions`` into the runtime projection.
    """
    if not isinstance(run_result, ScenarioRunResult):
        raise RCAContractError("ScenarioRunResult instance required")
    if not run_result.telemetry_events:
        raise RCAContractError("ScenarioRunResult has no telemetry_events to project")

    first = run_result.telemetry_events[0]
    tenant_id = first.tenant_id
    environment = first.environment

    metrics: list[ProjectedRuntimeMetric] = []
    logs: list[ProjectedRuntimeLog] = []
    changes: list[ProjectedOperationalChange] = []
    controls: list[QuarantinedControlMarker] = []

    for ev in run_result.telemetry_events:
        projected, quarantined = project_telemetry_event(ev)
        if quarantined is not None:
            controls.append(quarantined)
        elif isinstance(projected, ProjectedRuntimeMetric):
            metrics.append(projected)
        elif isinstance(projected, ProjectedRuntimeLog):
            logs.append(projected)
        elif isinstance(projected, ProjectedOperationalChange):
            changes.append(projected)

    runtime_projection = RuntimeTelemetryProjection(
        tenant_id=tenant_id,
        environment=environment,
        metrics=tuple(metrics),
        logs=tuple(logs),
        operational_changes=tuple(changes),
    )
    control_sidecar = SimulatorControlSidecar(quarantined_markers=tuple(controls))
    return runtime_projection, control_sidecar


def assert_truth_mutation_invariance(
    *,
    runtime_bytes_before: bytes,
    runtime_bytes_after: bytes,
    fingerprint_before: Fingerprint,
    fingerprint_after: Fingerprint,
) -> None:
    """Assert that a truth-only or simulator-control-only mutation leaves runtime
    canonical bytes and semantic SHA-256 fingerprint strictly unchanged."""
    if runtime_bytes_before != runtime_bytes_after:
        raise RCAContractError(
            "Truth-only mutation altered runtime canonical bytes (truth boundary breach)"
        )
    if fingerprint_before != fingerprint_after:
        raise RCAContractError(
            "Truth-only mutation altered runtime fingerprint (truth boundary breach)"
        )
    if hashlib.sha256(runtime_bytes_before).hexdigest() != fingerprint_before:
        raise RCAContractError("Runtime fingerprint does not match canonical bytes")
