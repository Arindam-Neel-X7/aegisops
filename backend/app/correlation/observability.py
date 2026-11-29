"""Versioned operation, failure, provenance, collector, and reproducibility contracts
for Phase 4 incident correlation observability.
"""
# ruff: noqa: E721 -- strict builtin type checks are part of the observability contract

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Awaitable, Callable, Mapping, Sequence
from concurrent.futures import Future
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import hashlib
import importlib.metadata
import json
import logging
import math
import os
from pathlib import Path
import platform
import queue
import re
import threading
import time
from types import TracebackType
from typing import Any, Literal, Protocol, TypeVar, cast, runtime_checkable
import uuid

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidationInfo,
    field_validator,
    model_validator,
)
import structlog

from app.correlation.blast_radius import (
    BlastRadiusPolicy,
    BlastRadiusTopologyMismatchError,
)
from app.correlation.consumer import (
    AnomalyCorrelationInput,
    AnomalyDedupeStore,
    AnomalyDownstreamHandler,
    AnomalyIntakeDisposition,
    AnomalyIntakeProcessor,
    AnomalyIntakeResult,
    DownstreamCallable,
)
from app.correlation.errors import (
    AggregateStateError,
    AnomalyIdentityConflictError,
    CorrelationError,
    IncidentPersistenceConflictError,
    TopologyError,
)
from app.correlation.handoff import (
    Phase5InvestigationHandoff,
    build_phase5_handoff,
    prepare_phase5_handoff,
)
from app.correlation.models import (
    MAX_UINT64,
    IncidentAggregate,
    TopologySnapshotReference,
)
from app.correlation.topology import TopologySnapshot
from app.correlation.topology_canonical import CanonicalTopologyProvider
from app.correlation.topology_neo4j import Neo4jTopologyProvider
from app.telemetry.transport.consumer import TelemetryEnvelope

# ============================================================================
# FROZEN SCHEMA VERSIONS, BOUNDS, AND CONSTANTS
# ============================================================================

SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION: Literal[
    "correlation-observability/1.0"
] = "correlation-observability/1.0"
SUPPORTED_CORRELATION_REPRODUCIBILITY_SCHEMA_VERSION: Literal[
    "correlation-reproducibility/1.0"
] = "correlation-reproducibility/1.0"

FINGERPRINT_LENGTH = 64
MAX_IDENTIFIER_LENGTH = 128
MAX_CORRELATION_ID_LENGTH = 128
MAX_VERSION_LENGTH = 64
MAX_REPRODUCIBILITY_KEY_LENGTH = 256
MAX_FAILURE_TYPE_LENGTH = 128
MAX_FAILURE_MESSAGE_LENGTH = 500
MAX_RECORD_SERIALIZED_BYTES = 16_384
MAX_LEDGER_SERIALIZED_BYTES = 4_194_304
MIN_ATTEMPT_NUMBER = 1
MAX_ATTEMPT_NUMBER = 10

SAFE_FAILURE_TYPE_FALLBACK = "Exception"
SAFE_FAILURE_MESSAGE_FALLBACK = "Operation failed"

DEFAULT_MAX_OPERATION_RECORDS = 1_000
MIN_MAX_OPERATION_RECORDS = 1
MAX_MAX_OPERATION_RECORDS = 10_000

DEFAULT_MAX_FAILURE_RECORDS = 500
MIN_MAX_FAILURE_RECORDS = 1
MAX_MAX_FAILURE_RECORDS = 5_000

DEFAULT_MAX_PENDING_SYNC_DELIVERIES = 256
MIN_MAX_PENDING_SYNC_DELIVERIES = 1
MAX_MAX_PENDING_SYNC_DELIVERIES = 2_048

DEFAULT_SYNC_STUCK_THRESHOLD_SECONDS = 1.0
MIN_SYNC_STUCK_THRESHOLD_SECONDS = 0.05
MAX_SYNC_STUCK_THRESHOLD_SECONDS = 10.0

DEFAULT_MAX_PENDING_ASYNC_DELIVERIES = 256
MIN_MAX_PENDING_ASYNC_DELIVERIES = 1
MAX_MAX_PENDING_ASYNC_DELIVERIES = 2_048

DEFAULT_MAX_CONCURRENT_ASYNC_DELIVERIES = 1
MIN_MAX_CONCURRENT_ASYNC_DELIVERIES = 1
MAX_MAX_CONCURRENT_ASYNC_DELIVERIES = 16

DEFAULT_SINK_TIMEOUT_SECONDS = 1.0
MIN_SINK_TIMEOUT_SECONDS = 0.05
MAX_SINK_TIMEOUT_SECONDS = 10.0

DEFAULT_MAX_UNRESOLVED_ASYNC_TASKS = 64
MIN_MAX_UNRESOLVED_ASYNC_TASKS = 1
MAX_MAX_UNRESOLVED_ASYNC_TASKS = 512

DEFAULT_SHUTDOWN_TIMEOUT_SECONDS = 5.0
MIN_SHUTDOWN_TIMEOUT_SECONDS = 0.05
MAX_SHUTDOWN_TIMEOUT_SECONDS = 30.0

DEFAULT_CORRELATION_DEPENDENCY_NAMES: tuple[str, ...] = (
    "aiokafka",
    "asyncpg",
    "neo4j",
    "pydantic",
    "sqlalchemy",
    "structlog",
)

EXCLUDED_VOLATILE_REPRODUCIBILITY_FIELDS: frozenset[str] = frozenset(
    {
        "output_broker_partition",
        "output_broker_offset",
        "broker_timestamp_ms",
        "kafka_timestamp_ms",
        "consumed_at",
        "attempt_count",
        "claim_token",
        "claimed_by",
        "claimed_at",
        "acknowledged_at",
        "physical_duplicate_count",
        "started_at",
        "completed_at",
        "observed_at",
        "latency_ms",
        "elapsed_wall_seconds",
        "elapsed_ns",
        "worker_pid",
        "execution_host",
        "sink_failure_count",
        "sink_timeout_count",
        "sink_dropped_count",
        "unresolved_sync_worker",
        "unresolved_async_task_count",
        "dropped_operations_count",
        "dropped_failures_count",
    }
)

_HEX_LOWER_CHARS = frozenset("0123456789abcdef")
_FAILURE_TYPE_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_CODE_REVISION_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
_DISALLOWED_MESSAGE_CONTROL_CHAR = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_UNSAFE_MESSAGE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # 1. Python tracebacks or file/line references
    re.compile(r"\btraceback\b", re.IGNORECASE),
    re.compile(r"\bmost\s+recent\s+call\s+last\b", re.IGNORECASE),
    re.compile(r'\bfile\s+["\'][^"\']+["\']\s*,\s*line\s+\d+', re.IGNORECASE),
    re.compile(r"\bline\s+\d+\s*,\s*in\s+\S+", re.IGNORECASE),
    # 2. Credentials, secrets, tokens, DSN/connection URIs
    re.compile(
        r"\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
        r"private[_-]?key|client[_-]?secret|credential|authorization|bearer|"
        r"jwt|cookie|dsn)s?\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|"
        r"amqp|amqps|bolt(?:\+s(?:sc)?)?|neo4j(?:\+s(?:sc)?)?|https?|kafka|sasl)"
        r"://[^\s]+",
        re.IGNORECASE,
    ),
    re.compile(r"://[^\s/@]+:[^\s/@]*@"),
    re.compile(
        r"\b(?:sk-[A-Za-z0-9]{8,}|gh[pousr]_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16})\b"
    ),
    re.compile(r"-----\s*BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY\s*-----", re.IGNORECASE),
    # 3. Windows drive, UNC, and relative backslash paths
    re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/][^\s]*"),
    re.compile(r"\\\\[^\\/\s]+[\\/][^\s]+"),
    re.compile(r"(?<!\w)\.\.?\\[^\s]+"),
    # 4. POSIX absolute and relative paths
    re.compile(r"(?<![\w:])/(?:[^/\s]+/)*[^/\s]+"),
    re.compile(r"(?<!\w)\.\.?/[^\s]+"),
    # 5. Python object reprs or hex memory addresses
    re.compile(
        r"<[^>]*(?:\bobject\b|\binstance\b|\bfunction\b|\bmethod\b|\bmodule\b|"
        r"\bclass\b|\bframe\b|\btraceback\b|\bat\s+0x[0-9a-f]+)[^>]*>",
        re.IGNORECASE,
    ),
    re.compile(r"\b0x[0-9A-Fa-f]+\b"),
    # 6. Raw JSON, dict, or list payloads
    re.compile(r"^[\[{].*[\]}]$"),
    re.compile(r"\{\s*[\"'][^\"']+[\"']\s*:"),
    re.compile(r"\[\s*(?:\{|[\"'][^\"']+[\"']\s*,|-?\d+(?:\.\d+)?\s*,)"),
    # 7. SQL DML, DDL, or SELECT fragments
    re.compile(r"\bSELECT\b.+\bFROM\b", re.IGNORECASE),
    re.compile(r"\bINSERT\s+INTO\b", re.IGNORECASE),
    re.compile(r"\bUPDATE\s+[A-Za-z_\"`][^\s]*\s+SET\b", re.IGNORECASE),
    re.compile(r"\bDELETE\s+FROM\b", re.IGNORECASE),
    re.compile(
        r"\b(?:DROP|ALTER|TRUNCATE|CREATE)\s+"
        r"(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW|ROLE|USER)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bUNION\s+(?:ALL\s+)?SELECT\b", re.IGNORECASE),
)

_UNSET = object()
_SYNC_STOP_SENTINEL = object()

T = TypeVar("T")
M = TypeVar("M", bound=BaseModel)
E = TypeVar("E", bound=StrEnum)


# ============================================================================
# MODULE EXCEPTIONS
# ============================================================================


class ObservabilityContractError(CorrelationError):
    """Raised when observability contract serialization or validation fails."""


class CorrelationReproducibilityError(CorrelationError):
    """Raised when verified reproducibility ledger capture or comparison fails."""


# ============================================================================
# FROZEN ENUMS AND BIDIRECTIONAL STAGE-CATEGORY LEGALITY
# ============================================================================


class CorrelationStage(StrEnum):
    ANOMALY_INTAKE = "anomaly_intake"
    TOPOLOGY_SNAPSHOT = "topology_snapshot"
    CANDIDATE_SCORING = "candidate_scoring"
    GROUPING = "grouping"
    PERSISTENCE = "persistence"
    BLAST_RADIUS = "blast_radius"
    PUBLICATION = "publication"
    EVALUATION = "evaluation"


class OperationStatus(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"


class CorrelationFailureCategory(StrEnum):
    HANDOFF_FAILURE = "handoff_failure"
    IDENTITY_CONFLICT = "identity_conflict"
    TOPOLOGY_FAILURE = "topology_failure"
    SCORING_FAILURE = "scoring_failure"
    GROUPING_FAILURE = "grouping_failure"
    PERSISTENCE_CONFLICT = "persistence_conflict"
    PERSISTENCE_FAILURE = "persistence_failure"
    OUTPUT_INVALID = "output_invalid"
    PUBLICATION_FAILURE = "publication_failure"
    EVALUATION_FAILURE = "evaluation_failure"


class ExecutionMode(StrEnum):
    LIVE = "live"
    RETRY = "retry"
    RECOVERY = "recovery"
    HISTORICAL_REPLAY = "historical_replay"
    CAS_REREAD_REPLAY = "cas_reread_replay"
    HISTORY_REREAD = "history_reread"
    UNPLANNED_MALFORMED = "unplanned_malformed"
    STANDALONE = "standalone"
    EVALUATION_WORKER = "evaluation_worker"
    EVALUATION_REDUCTION = "evaluation_reduction"
    EVALUATION_RENDERING = "evaluation_rendering"
    EVALUATION_PUBLICATION = "evaluation_publication"


STAGE_ALLOWED_FAILURE_CATEGORIES: Mapping[
    CorrelationStage, frozenset[CorrelationFailureCategory]
] = {
    CorrelationStage.ANOMALY_INTAKE: frozenset(
        {
            CorrelationFailureCategory.HANDOFF_FAILURE,
            CorrelationFailureCategory.IDENTITY_CONFLICT,
        }
    ),
    CorrelationStage.TOPOLOGY_SNAPSHOT: frozenset(
        {CorrelationFailureCategory.TOPOLOGY_FAILURE}
    ),
    CorrelationStage.CANDIDATE_SCORING: frozenset(
        {CorrelationFailureCategory.SCORING_FAILURE}
    ),
    CorrelationStage.GROUPING: frozenset({CorrelationFailureCategory.GROUPING_FAILURE}),
    CorrelationStage.PERSISTENCE: frozenset(
        {
            CorrelationFailureCategory.PERSISTENCE_CONFLICT,
            CorrelationFailureCategory.PERSISTENCE_FAILURE,
        }
    ),
    CorrelationStage.BLAST_RADIUS: frozenset(
        {
            CorrelationFailureCategory.TOPOLOGY_FAILURE,
            CorrelationFailureCategory.OUTPUT_INVALID,
        }
    ),
    CorrelationStage.PUBLICATION: frozenset(
        {CorrelationFailureCategory.PUBLICATION_FAILURE}
    ),
    CorrelationStage.EVALUATION: frozenset(
        {CorrelationFailureCategory.EVALUATION_FAILURE}
    ),
}

FAILURE_CATEGORY_ALLOWED_STAGES: Mapping[
    CorrelationFailureCategory, frozenset[CorrelationStage]
] = {
    CorrelationFailureCategory.HANDOFF_FAILURE: frozenset(
        {CorrelationStage.ANOMALY_INTAKE}
    ),
    CorrelationFailureCategory.IDENTITY_CONFLICT: frozenset(
        {CorrelationStage.ANOMALY_INTAKE}
    ),
    CorrelationFailureCategory.TOPOLOGY_FAILURE: frozenset(
        {CorrelationStage.TOPOLOGY_SNAPSHOT, CorrelationStage.BLAST_RADIUS}
    ),
    CorrelationFailureCategory.SCORING_FAILURE: frozenset(
        {CorrelationStage.CANDIDATE_SCORING}
    ),
    CorrelationFailureCategory.GROUPING_FAILURE: frozenset({CorrelationStage.GROUPING}),
    CorrelationFailureCategory.PERSISTENCE_CONFLICT: frozenset(
        {CorrelationStage.PERSISTENCE}
    ),
    CorrelationFailureCategory.PERSISTENCE_FAILURE: frozenset(
        {CorrelationStage.PERSISTENCE}
    ),
    CorrelationFailureCategory.OUTPUT_INVALID: frozenset(
        {CorrelationStage.BLAST_RADIUS}
    ),
    CorrelationFailureCategory.PUBLICATION_FAILURE: frozenset(
        {CorrelationStage.PUBLICATION}
    ),
    CorrelationFailureCategory.EVALUATION_FAILURE: frozenset(
        {CorrelationStage.EVALUATION}
    ),
}

_STAGE_METRIC_FIELDS: Mapping[CorrelationStage, frozenset[str]] = {
    CorrelationStage.ANOMALY_INTAKE: frozenset(
        {"validated_count", "deduplicated_count", "quarantined_count"}
    ),
    CorrelationStage.TOPOLOGY_SNAPSHOT: frozenset({"node_count", "edge_count"}),
    CorrelationStage.CANDIDATE_SCORING: frozenset({"pair_count", "accepted_count"}),
    CorrelationStage.GROUPING: frozenset(
        {"group_count", "member_count", "rejected_edge_count"}
    ),
    CorrelationStage.PERSISTENCE: frozenset(
        {"incident_revision", "dml_performed", "signal_count", "timeline_event_count"}
    ),
    CorrelationStage.BLAST_RADIUS: frozenset(
        {"member_service_count", "reachable_service_count", "path_count", "truncated"}
    ),
    CorrelationStage.PUBLICATION: frozenset(
        {"topic", "partition", "offset", "serialized_bytes", "attempt_number"}
    ),
    CorrelationStage.EVALUATION: frozenset(
        {"unit_count", "decision_count", "artifact_count", "terminal_status"}
    ),
}


# ============================================================================
# SHARED VALIDATION, SANITIZATION, AND CANONICAL SERIALIZATION HELPERS
# ============================================================================


def _contains_control_char(text: str) -> bool:
    return any(
        ord(ch) < 32 or ord(ch) == 127 or (0x80 <= ord(ch) <= 0x9F) for ch in text
    )


def _assert_no_exception_or_traceback(value: Any, seen: set[int] | None = None) -> None:
    if isinstance(value, (BaseException, TracebackType)):
        raise ValueError("Exception and traceback objects cannot be stored in records")
    if isinstance(
        value, (str, bytes, int, float, bool, uuid.UUID, datetime, type(None))
    ):
        return
    if seen is None:
        seen = set()
    obj_id = id(value)
    if obj_id in seen:
        raise ValueError("Cyclic value is not allowed in observability contracts")
    if isinstance(value, BaseModel):
        seen.add(obj_id)
        try:
            for item in value.__dict__.values():
                _assert_no_exception_or_traceback(item, seen)
            if value.__pydantic_extra__:
                for item in value.__pydantic_extra__.values():
                    _assert_no_exception_or_traceback(item, seen)
        finally:
            seen.discard(obj_id)
        return
    if isinstance(value, Mapping):
        seen.add(obj_id)
        try:
            for k, v in value.items():
                _assert_no_exception_or_traceback(k, seen)
                _assert_no_exception_or_traceback(v, seen)
        finally:
            seen.discard(obj_id)
        return
    if isinstance(value, (tuple, list, set, frozenset)):
        seen.add(obj_id)
        try:
            for item in value:
                _assert_no_exception_or_traceback(item, seen)
        finally:
            seen.discard(obj_id)


def _validate_identifier(
    value: object,
    *,
    field_name: str,
    max_length: int,
    optional: bool = True,
) -> str | None:
    if value is None:
        if optional:
            return None
        raise ValueError(f"{field_name} is required")
    if isinstance(value, (BaseException, TracebackType)):
        raise ValueError(f"{field_name} cannot hold exception or traceback objects")
    if type(value) is not str:
        raise ValueError(f"{field_name} must be a string")
    if _contains_control_char(value):
        raise ValueError(f"{field_name} must not contain control characters")
    if not value or value != value.strip():
        raise ValueError(
            f"{field_name} must be non-empty without leading or trailing whitespace"
        )
    if len(value) > max_length:
        raise ValueError(f"{field_name} exceeds maximum length {max_length}")
    return value


def _validate_hex64(
    value: object, *, field_name: str, optional: bool = True
) -> str | None:
    if value is None:
        if optional:
            return None
        raise ValueError(f"{field_name} is required")
    if type(value) is not str:
        raise ValueError(f"{field_name} must be a string")
    if len(value) != FINGERPRINT_LENGTH or any(
        c not in _HEX_LOWER_CHARS for c in value
    ):
        raise ValueError(f"{field_name} must be 64 lowercase hexadecimal characters")
    return value


def _validate_bounded_int(
    value: object,
    *,
    field_name: str,
    min_value: int,
    max_value: int,
    optional: bool = True,
) -> int | None:
    if value is None:
        if optional:
            return None
        raise ValueError(f"{field_name} is required")
    if isinstance(value, bool) or type(value) is not int:
        raise ValueError(f"{field_name} must be an exact non-boolean integer")
    if value < min_value or value > max_value:
        raise ValueError(f"{field_name} must be between {min_value} and {max_value}")
    return value


def _validate_bounded_float(
    value: object, *, field_name: str, min_value: float, max_value: float
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite non-boolean number")
    numeric = float(value)
    if not math.isfinite(numeric):
        raise ValueError(f"{field_name} must be finite")
    if numeric < min_value or numeric > max_value:
        raise ValueError(f"{field_name} must be between {min_value} and {max_value}")
    return 0.0 if numeric == 0.0 else numeric


def _validate_uuid_value(
    value: object, info: ValidationInfo, *, field_name: str, optional: bool = True
) -> uuid.UUID | None:
    if value is None:
        if optional:
            return None
        raise ValueError(f"{field_name} is required")
    if isinstance(value, uuid.UUID):
        return value
    if info.mode == "json" and type(value) is str:
        if _contains_control_char(value) or value != value.strip():
            raise ValueError(f"{field_name} must be a canonical UUID string")
        try:
            parsed = uuid.UUID(value)
        except ValueError as exc:
            raise ValueError(f"Invalid {field_name} UUID string") from exc
        if str(parsed) != value.lower():
            raise ValueError(f"{field_name} must use canonical hyphenated UUID format")
        return parsed
    raise ValueError(f"{field_name} requires a UUID object in Python mode")


def _validate_enum_value(
    value: object, enum_cls: type[E], info: ValidationInfo, *, optional: bool = False
) -> E | None:
    if value is None:
        if optional:
            return None
        raise ValueError(f"{enum_cls.__name__} value is required")
    if isinstance(value, enum_cls):
        return value
    if info.mode == "json" and type(value) is str:
        try:
            return enum_cls(value)
        except ValueError as exc:
            raise ValueError(f"Invalid {enum_cls.__name__} value") from exc
    raise ValueError(f"{enum_cls.__name__} member required in Python mode")


def _validate_utc_timestamp(value: object, info: ValidationInfo) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamp must be timezone-aware")
        if value.utcoffset() != timedelta(0):
            raise ValueError("Timestamp must be UTC")
        return value
    if info.mode == "json" and type(value) is str:
        if _contains_control_char(value) or value != value.strip():
            raise ValueError("Timestamp string must not contain control characters")
        iso_text = f"{value[:-1]}+00:00" if value.endswith("Z") else value
        try:
            parsed = datetime.fromisoformat(iso_text)
        except ValueError as exc:
            raise ValueError("Invalid ISO-8601 UTC timestamp") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("Timestamp must be timezone-aware")
        if parsed.utcoffset() != timedelta(0):
            raise ValueError("Timestamp must be UTC")
        return parsed
    raise ValueError("UTC datetime object required in Python mode")


def sanitize_failure_type(raw: object) -> str:
    """Return a bounded simple ASCII identifier type name or static fallback."""
    if type(raw) is str and _FAILURE_TYPE_PATTERN.fullmatch(raw):
        return raw
    return SAFE_FAILURE_TYPE_FALLBACK


def sanitize_failure_message(raw: str) -> str:
    """Normalize to a bounded single-line safe message, redacting unsafe content."""
    if len(raw) > MAX_RECORD_SERIALIZED_BYTES:
        return SAFE_FAILURE_MESSAGE_FALLBACK
    if _DISALLOWED_MESSAGE_CONTROL_CHAR.search(raw):
        return SAFE_FAILURE_MESSAGE_FALLBACK
    text = re.sub(r"\s+", " ", raw).strip()
    if not text:
        return ""
    if any(pattern.search(text) for pattern in _UNSAFE_MESSAGE_PATTERNS):
        return SAFE_FAILURE_MESSAGE_FALLBACK
    if len(text) > MAX_FAILURE_MESSAGE_LENGTH:
        return f"{text[: MAX_FAILURE_MESSAGE_LENGTH - 3]}..."
    return text


_MAX_SAFE_EXCEPTION_ARGS = 8
_MAX_SAFE_EXCEPTION_INT_BITS = 256


def _format_primitive_exception_arg(arg: object) -> str | None:
    """Format only exact builtin primitives without invoking arbitrary __str__/__repr__."""
    arg_type = type(arg)
    if arg_type is str:
        text = cast(str, arg)
        if len(text) > MAX_RECORD_SERIALIZED_BYTES:
            return None
        return text
    if arg_type is bool:
        return "True" if arg else "False"
    if arg_type is int:
        int_val = cast(int, arg)
        if int_val.bit_length() > _MAX_SAFE_EXCEPTION_INT_BITS:
            return None
        return int.__str__(int_val)
    if arg_type is float:
        float_val = cast(float, arg)
        if not math.isfinite(float_val):
            return None
        return float.__str__(float_val)
    return None


def safe_exception_type(exc: BaseException) -> str:
    """Extract a safe bounded type name without retaining exc or calling user hooks."""
    if not isinstance(exc, BaseException):
        return SAFE_FAILURE_TYPE_FALLBACK
    try:
        raw_name = type.__dict__["__name__"].__get__(type(exc))
    except Exception:
        return SAFE_FAILURE_TYPE_FALLBACK
    return sanitize_failure_type(raw_name)


def safe_exception_message(exc: BaseException) -> str:
    """Extract a bounded sanitized message from primitive C-level args only.

    Never invokes ``str(exc)``, ``repr(exc)``, custom ``__str__``/``__repr__``,
    or overridden ``args`` properties so untrusted or blocking exception
    formatters can never stall business paths, readiness, or collector locks.
    """
    if not isinstance(exc, BaseException):
        return SAFE_FAILURE_MESSAGE_FALLBACK
    try:
        raw_args = BaseException.__dict__["args"].__get__(exc)
    except Exception:
        return SAFE_FAILURE_MESSAGE_FALLBACK
    if type(raw_args) is not tuple or not raw_args:
        return SAFE_FAILURE_MESSAGE_FALLBACK
    if len(raw_args) > _MAX_SAFE_EXCEPTION_ARGS:
        return SAFE_FAILURE_MESSAGE_FALLBACK
    parts: list[str] = []
    total_len = 0
    for arg in raw_args:
        formatted = _format_primitive_exception_arg(arg)
        if formatted is None:
            return SAFE_FAILURE_MESSAGE_FALLBACK
        total_len += len(formatted) + 2
        if total_len > MAX_RECORD_SERIALIZED_BYTES:
            return SAFE_FAILURE_MESSAGE_FALLBACK
        parts.append(formatted)
    raw_message = parts[0] if len(parts) == 1 else ": ".join(parts)
    sanitized = sanitize_failure_message(raw_message)
    return sanitized or SAFE_FAILURE_MESSAGE_FALLBACK


def _canonical_json_bytes(payload: Any, limit: int) -> bytes:
    """Encode canonical sorted-key UTF-8 JSON with incremental byte-limit enforcement."""
    buffer = bytearray()
    encoder = json.JSONEncoder(
        sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    for fragment in encoder.iterencode(payload):
        for start in range(0, len(fragment), 4096):
            chunk = fragment[start : start + 4096].encode("utf-8")
            if len(buffer) + len(chunk) > limit:
                raise ObservabilityContractError(
                    f"Canonical JSON payload exceeds maximum {limit} bytes"
                )
            buffer.extend(chunk)
    return bytes(buffer)


def _decode_json_object(raw: bytes, limit: int) -> dict[str, Any]:
    if type(raw) is not bytes:
        raise ObservabilityContractError("Serialized payload must be bytes")
    if len(raw) > limit:
        raise ObservabilityContractError(
            f"Serialized payload exceeds maximum {limit} bytes"
        )

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON key: {key!r}")
            result[key] = value
        return result

    def _reject_nonfinite(constant: str) -> None:
        raise ValueError(f"Non-finite JSON constant: {constant!r}")

    try:
        decoded = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except Exception as exc:
        raise ObservabilityContractError("Invalid UTF-8 JSON payload") from exc
    if type(decoded) is not dict:
        raise ObservabilityContractError(
            "Serialized payload root must be a JSON object"
        )
    return decoded


def _fresh_model(value: M, cls: type[M]) -> M:
    """Revalidate raw model state to block unsafe model_construct/model_copy bypasses."""

    def _extract(item: Any, ancestors: frozenset[int]) -> Any:
        if isinstance(item, (BaseException, TracebackType)):
            raise ValueError("Exception or traceback object cannot be serialized")
        if isinstance(item, (BaseModel, tuple, list, dict)):
            if id(item) in ancestors:
                raise ValueError("Cyclic contract value")
            ancestors = ancestors | {id(item)}
        if isinstance(item, BaseModel):
            fields = type(item).model_fields
            if set(item.__dict__) != set(fields) or item.__pydantic_extra__:
                raise ValueError("Missing or undeclared model fields")
            return {key: _extract(item.__dict__[key], ancestors) for key in fields}
        if isinstance(item, tuple):
            return tuple(_extract(v, ancestors) for v in item)
        if isinstance(item, list):
            return [_extract(v, ancestors) for v in item]
        if isinstance(item, dict):
            return {k: _extract(v, ancestors) for k, v in item.items()}
        return item

    if type(value) is not cls:
        raise ValueError(f"Expected exact {cls.__name__} instance")
    return cls.model_validate(_extract(value, frozenset()))


def _canonical_sha256(payload: Any, limit: int = MAX_LEDGER_SERIALIZED_BYTES) -> str:
    return hashlib.sha256(_canonical_json_bytes(payload, limit)).hexdigest()


def _validate_relative_posix_path(value: object) -> str:
    if type(value) is not str:
        raise ValueError("Portable file path must be a string")
    if _contains_control_char(value) or not value or value != value.strip():
        raise ValueError("Portable file path must be non-empty canonical text")
    if "\\" in value:
        raise ValueError("Portable file path must use POSIX '/' separators")
    if value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        raise ValueError("Portable file path must be relative")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(
            "Portable file path must not contain empty or traversal segments"
        )
    if len(value) > 512:
        raise ValueError("Portable file path exceeds maximum length")
    return value


def _check_regular_non_reparse_file(
    workspace_root: Path, relative_posix: str
) -> tuple[Path, bytes]:
    root = workspace_root.resolve()
    parts = relative_posix.split("/")
    current = root
    for idx, part in enumerate(parts):
        current = current / part
        try:
            st = current.lstat()
        except OSError as exc:
            raise CorrelationReproducibilityError(
                f"Cannot inspect source path: {relative_posix}"
            ) from exc
        if current.is_symlink() or bool(getattr(st, "st_file_attributes", 0) & 0x400):
            raise CorrelationReproducibilityError(
                f"Symlink or reparse point rejected: {relative_posix}"
            )
        is_last = idx == len(parts) - 1
        if is_last:
            if not current.is_file():
                raise CorrelationReproducibilityError(
                    f"Expected regular file: {relative_posix}"
                )
        else:
            if not current.is_dir():
                raise CorrelationReproducibilityError(
                    f"Expected regular directory component: {relative_posix}"
                )
    resolved = current.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise CorrelationReproducibilityError(
            f"Path escapes workspace root: {relative_posix}"
        ) from exc
    return current, current.read_bytes()


# ============================================================================
# STRICT VERSIONED OBSERVABILITY CONTRACTS (C1-01, C1-02)
# ============================================================================


class _StrictObservabilityModel(BaseModel):
    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        strict=True,
        revalidate_instances="always",
    )

    @model_validator(mode="before")
    @classmethod
    def _reject_exceptions_in_input(cls, data: Any) -> Any:
        _assert_no_exception_or_traceback(data)
        return data


class CorrelationObservabilityContext(_StrictObservabilityModel):
    """Frozen, strict provenance context propagated across correlation stages.

    Fields that are not yet available at an earlier stage (for example
    ``incident_id`` and ``incident_revision`` during ``anomaly_intake``,
    ``topology_snapshot``, ``candidate_scoring``, or ``grouping``) are explicitly
    represented as ``None`` while enforcing pairwise coupling invariants whenever
    dependent fields are populated.
    """

    correlation_id: str | None = None
    tenant_id: uuid.UUID | None = None
    environment: str | None = None
    run_id: uuid.UUID | None = None
    scenario_id: str | None = None
    scenario_version: str | None = None
    seed: int | None = None
    reproducibility_key: str | None = None
    signal_id: uuid.UUID | None = None
    signal_fingerprint: str | None = None
    incident_id: uuid.UUID | None = None
    incident_revision: int | None = None
    semantic_fingerprint: str | None = None
    topology_id: uuid.UUID | None = None
    topology_version: str | None = None
    topology_snapshot_fingerprint: str | None = None
    config_version: str | None = None
    config_fingerprint: str | None = None
    code_revision: str | None = None
    package_id: str | None = None
    package_version: str | None = None
    execution_mode: ExecutionMode | None = None
    attempt_number: int | None = None

    @field_validator(
        "correlation_id",
        "environment",
        "scenario_id",
        "topology_version",
        "package_id",
        mode="before",
    )
    @classmethod
    def _validate_identifier_128(
        cls, value: object, info: ValidationInfo
    ) -> str | None:
        return _validate_identifier(
            value,
            field_name=info.field_name or "identifier",
            max_length=MAX_IDENTIFIER_LENGTH,
            optional=True,
        )

    @field_validator(
        "scenario_version",
        "config_version",
        "package_version",
        mode="before",
    )
    @classmethod
    def _validate_version_64(cls, value: object, info: ValidationInfo) -> str | None:
        return _validate_identifier(
            value,
            field_name=info.field_name or "version",
            max_length=MAX_VERSION_LENGTH,
            optional=True,
        )

    @field_validator("code_revision", mode="before")
    @classmethod
    def _validate_code_revision(cls, value: object) -> str | None:
        checked = _validate_identifier(
            value,
            field_name="code_revision",
            max_length=MAX_VERSION_LENGTH,
            optional=True,
        )
        if checked is not None and not _CODE_REVISION_PATTERN.fullmatch(checked):
            raise ValueError("code_revision must match ^[A-Za-z0-9._-]{1,64}$")
        return checked

    @field_validator("reproducibility_key", mode="before")
    @classmethod
    def _validate_reproducibility_key(cls, value: object) -> str | None:
        return _validate_identifier(
            value,
            field_name="reproducibility_key",
            max_length=MAX_REPRODUCIBILITY_KEY_LENGTH,
            optional=True,
        )

    @field_validator(
        "tenant_id",
        "run_id",
        "signal_id",
        "incident_id",
        "topology_id",
        mode="before",
    )
    @classmethod
    def _validate_uuids(cls, value: object, info: ValidationInfo) -> uuid.UUID | None:
        return _validate_uuid_value(
            value,
            info,
            field_name=info.field_name or "uuid",
            optional=True,
        )

    @field_validator(
        "signal_fingerprint",
        "semantic_fingerprint",
        "topology_snapshot_fingerprint",
        "config_fingerprint",
        mode="before",
    )
    @classmethod
    def _validate_fingerprints(cls, value: object, info: ValidationInfo) -> str | None:
        return _validate_hex64(
            value,
            field_name=info.field_name or "fingerprint",
            optional=True,
        )

    @field_validator("seed", mode="before")
    @classmethod
    def _validate_seed(cls, value: object) -> int | None:
        return _validate_bounded_int(
            value, field_name="seed", min_value=0, max_value=MAX_UINT64, optional=True
        )

    @field_validator("incident_revision", mode="before")
    @classmethod
    def _validate_incident_revision(cls, value: object) -> int | None:
        return _validate_bounded_int(
            value,
            field_name="incident_revision",
            min_value=1,
            max_value=MAX_UINT64,
            optional=True,
        )

    @field_validator("attempt_number", mode="before")
    @classmethod
    def _validate_attempt_number(cls, value: object) -> int | None:
        return _validate_bounded_int(
            value,
            field_name="attempt_number",
            min_value=MIN_ATTEMPT_NUMBER,
            max_value=MAX_ATTEMPT_NUMBER,
            optional=True,
        )

    @field_validator("execution_mode", mode="before")
    @classmethod
    def _validate_execution_mode(
        cls, value: object, info: ValidationInfo
    ) -> ExecutionMode | None:
        return _validate_enum_value(value, ExecutionMode, info, optional=True)

    @model_validator(mode="after")
    def _validate_coupling_invariants(self) -> CorrelationObservabilityContext:
        if self.scenario_version is not None and self.scenario_id is None:
            raise ValueError("scenario_version requires scenario_id")
        if (self.package_id is None) != (self.package_version is None):
            raise ValueError(
                "package_id and package_version must both be present or both absent"
            )
        if self.package_id is not None and self.code_revision is None:
            raise ValueError(
                "package_id and package_version require code_revision when present"
            )
        if (
            self.topology_snapshot_fingerprint is not None
            and self.topology_version is None
        ):
            raise ValueError("topology_snapshot_fingerprint requires topology_version")
        if self.incident_revision is not None and self.incident_id is None:
            raise ValueError("incident_revision requires incident_id")
        if self.signal_fingerprint is not None and self.signal_id is None:
            raise ValueError("signal_fingerprint requires signal_id")
        if self.config_fingerprint is not None and self.config_version is None:
            raise ValueError("config_fingerprint requires config_version")
        return self


def merge_observability_context(
    base: CorrelationObservabilityContext | None,
    **updates: Any,
) -> CorrelationObservabilityContext:
    """Create a validated new context by overlaying non-None updates on ``base``."""
    data: dict[str, Any] = dict(base.__dict__) if base is not None else {}
    for key, value in updates.items():
        if value is not None:
            data[key] = value
    return CorrelationObservabilityContext.model_validate(data)


class StageMetrics(_StrictObservabilityModel):
    """Typed, bounded, per-stage operational measurement fields."""

    # anomaly_intake
    validated_count: int | None = None
    deduplicated_count: int | None = None
    quarantined_count: int | None = None
    # topology_snapshot
    node_count: int | None = None
    edge_count: int | None = None
    # candidate_scoring
    pair_count: int | None = None
    accepted_count: int | None = None
    # grouping
    group_count: int | None = None
    member_count: int | None = None
    rejected_edge_count: int | None = None
    # persistence
    incident_revision: int | None = None
    dml_performed: bool | None = None
    signal_count: int | None = None
    timeline_event_count: int | None = None
    # blast_radius
    member_service_count: int | None = None
    reachable_service_count: int | None = None
    path_count: int | None = None
    truncated: bool | None = None
    # publication
    topic: str | None = None
    partition: int | None = None
    offset: int | None = None
    serialized_bytes: int | None = None
    attempt_number: int | None = None
    # evaluation
    unit_count: int | None = None
    decision_count: int | None = None
    artifact_count: int | None = None
    terminal_status: str | None = None

    @field_validator(
        "validated_count",
        "deduplicated_count",
        "quarantined_count",
        "node_count",
        "edge_count",
        "pair_count",
        "accepted_count",
        "group_count",
        "member_count",
        "rejected_edge_count",
        "signal_count",
        "timeline_event_count",
        "member_service_count",
        "reachable_service_count",
        "path_count",
        "partition",
        "offset",
        "serialized_bytes",
        "unit_count",
        "decision_count",
        "artifact_count",
        mode="before",
    )
    @classmethod
    def _validate_non_negative_ints(
        cls, value: object, info: ValidationInfo
    ) -> int | None:
        return _validate_bounded_int(
            value,
            field_name=info.field_name or "metric",
            min_value=0,
            max_value=MAX_UINT64,
            optional=True,
        )

    @field_validator("incident_revision", mode="before")
    @classmethod
    def _validate_revision(cls, value: object) -> int | None:
        return _validate_bounded_int(
            value,
            field_name="incident_revision",
            min_value=1,
            max_value=MAX_UINT64,
            optional=True,
        )

    @field_validator("attempt_number", mode="before")
    @classmethod
    def _validate_attempt(cls, value: object) -> int | None:
        return _validate_bounded_int(
            value,
            field_name="attempt_number",
            min_value=MIN_ATTEMPT_NUMBER,
            max_value=MAX_ATTEMPT_NUMBER,
            optional=True,
        )

    @field_validator("topic", "terminal_status", mode="before")
    @classmethod
    def _validate_metric_strings(
        cls, value: object, info: ValidationInfo
    ) -> str | None:
        return _validate_identifier(
            value,
            field_name=info.field_name or "metric_string",
            max_length=MAX_IDENTIFIER_LENGTH,
            optional=True,
        )


class CorrelationOperationRecord(_StrictObservabilityModel):
    """Strict, frozen, versioned operational stage measurement record."""

    schema_version: Literal["correlation-observability/1.0"] = Field(
        default=SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION
    )
    stage: CorrelationStage
    status: OperationStatus
    started_at: AwareDatetime
    completed_at: AwareDatetime
    latency_ms: float
    context: CorrelationObservabilityContext | None = None
    metrics: StageMetrics | None = None

    @field_validator("schema_version", mode="before")
    @classmethod
    def _validate_schema_version(cls, value: object) -> str:
        if (
            type(value) is not str
            or value != SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION
        ):
            raise ValueError("Unsupported correlation observability schema_version")
        return value

    @field_validator("stage", mode="before")
    @classmethod
    def _validate_stage(cls, value: object, info: ValidationInfo) -> CorrelationStage:
        validated = _validate_enum_value(value, CorrelationStage, info, optional=False)
        assert validated is not None
        return validated

    @field_validator("status", mode="before")
    @classmethod
    def _validate_status(cls, value: object, info: ValidationInfo) -> OperationStatus:
        validated = _validate_enum_value(value, OperationStatus, info, optional=False)
        assert validated is not None
        return validated

    @field_validator("started_at", "completed_at", mode="before")
    @classmethod
    def _validate_timestamps(cls, value: object, info: ValidationInfo) -> datetime:
        return _validate_utc_timestamp(value, info)

    @field_validator("latency_ms", mode="before")
    @classmethod
    def _validate_latency_ms(cls, value: object) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("latency_ms must be numeric and non-boolean")
        latency = float(value)
        if not math.isfinite(latency) or latency < 0.0:
            raise ValueError("latency_ms must be finite and non-negative")
        return 0.0 if latency == 0.0 else latency

    @model_validator(mode="after")
    def _validate_operation_invariants(self) -> CorrelationOperationRecord:
        if self.completed_at < self.started_at:
            raise ValueError("completed_at must be greater than or equal to started_at")
        if self.metrics is not None:
            allowed_fields = _STAGE_METRIC_FIELDS[self.stage]
            for field_name in type(self.metrics).model_fields:
                if (
                    getattr(self.metrics, field_name) is not None
                    and field_name not in allowed_fields
                ):
                    raise ValueError(
                        f"Metric field {field_name!r} is not valid for stage {self.stage.value!r}"
                    )
        try:
            _canonical_json_bytes(
                self.model_dump(mode="json"), MAX_RECORD_SERIALIZED_BYTES
            )
        except ObservabilityContractError as exc:
            raise ValueError(str(exc)) from exc
        return self


class CorrelationFailureRecord(_StrictObservabilityModel):
    """Strict, frozen, versioned failure record with bidirectional stage-category legality."""

    schema_version: Literal["correlation-observability/1.0"] = Field(
        default=SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION
    )
    stage: CorrelationStage
    category: CorrelationFailureCategory
    failure_type: str
    failure_message: str
    observed_at: AwareDatetime
    context: CorrelationObservabilityContext | None = None

    @field_validator("schema_version", mode="before")
    @classmethod
    def _validate_schema_version(cls, value: object) -> str:
        if (
            type(value) is not str
            or value != SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION
        ):
            raise ValueError("Unsupported correlation observability schema_version")
        return value

    @field_validator("stage", mode="before")
    @classmethod
    def _validate_stage(cls, value: object, info: ValidationInfo) -> CorrelationStage:
        validated = _validate_enum_value(value, CorrelationStage, info, optional=False)
        assert validated is not None
        return validated

    @field_validator("category", mode="before")
    @classmethod
    def _validate_category(
        cls, value: object, info: ValidationInfo
    ) -> CorrelationFailureCategory:
        validated = _validate_enum_value(
            value, CorrelationFailureCategory, info, optional=False
        )
        assert validated is not None
        return validated

    @field_validator("failure_type", mode="before")
    @classmethod
    def _validate_failure_type(cls, value: object) -> str:
        if type(value) is not str or not _FAILURE_TYPE_PATTERN.fullmatch(value):
            raise ValueError("failure_type must match [A-Za-z_][A-Za-z0-9_]{0,127}")
        return value

    @field_validator("failure_message", mode="before")
    @classmethod
    def _validate_failure_message(cls, value: object) -> str:
        if type(value) is not str:
            raise ValueError("failure_message must be a string")
        sanitized = sanitize_failure_message(value)
        if not sanitized:
            raise ValueError("failure_message cannot be blank")
        return sanitized

    @field_validator("observed_at", mode="before")
    @classmethod
    def _validate_observed_at(cls, value: object, info: ValidationInfo) -> datetime:
        return _validate_utc_timestamp(value, info)

    @model_validator(mode="after")
    def _validate_failure_invariants(self) -> CorrelationFailureRecord:
        allowed_categories = STAGE_ALLOWED_FAILURE_CATEGORIES[self.stage]
        allowed_stages = FAILURE_CATEGORY_ALLOWED_STAGES[self.category]
        if self.category not in allowed_categories or self.stage not in allowed_stages:
            raise ValueError(
                f"Failure category {self.category.value!r} is illegal for stage {self.stage.value!r}"
            )
        try:
            _canonical_json_bytes(
                self.model_dump(mode="json"), MAX_RECORD_SERIALIZED_BYTES
            )
        except ObservabilityContractError as exc:
            raise ValueError(str(exc)) from exc
        return self


def serialize_observability_context(context: CorrelationObservabilityContext) -> bytes:
    """Serialize a validated context to canonical UTF-8 JSON bytes."""
    try:
        fresh = _fresh_model(context, CorrelationObservabilityContext)
        return _canonical_json_bytes(
            fresh.model_dump(mode="json"), MAX_RECORD_SERIALIZED_BYTES
        )
    except ObservabilityContractError:
        raise
    except Exception as exc:
        raise ObservabilityContractError("Invalid observability context") from exc


def deserialize_observability_context(raw: bytes) -> CorrelationObservabilityContext:
    """Strictly deserialize a canonical UTF-8 JSON observability context."""
    payload = _decode_json_object(raw, MAX_RECORD_SERIALIZED_BYTES)
    try:
        canonical = _canonical_json_bytes(payload, MAX_RECORD_SERIALIZED_BYTES)
        model = CorrelationObservabilityContext.model_validate_json(canonical)
        serialize_observability_context(model)
        return model
    except ObservabilityContractError:
        raise
    except Exception as exc:
        raise ObservabilityContractError(
            "Invalid serialized observability context"
        ) from exc


def serialize_operation_record(record: CorrelationOperationRecord) -> bytes:
    """Serialize a validated operation record to canonical UTF-8 JSON bytes."""
    try:
        fresh = _fresh_model(record, CorrelationOperationRecord)
        return _canonical_json_bytes(
            fresh.model_dump(mode="json"), MAX_RECORD_SERIALIZED_BYTES
        )
    except ObservabilityContractError:
        raise
    except Exception as exc:
        raise ObservabilityContractError("Invalid operation record") from exc


def deserialize_operation_record(raw: bytes) -> CorrelationOperationRecord:
    """Strictly deserialize a canonical UTF-8 JSON operation record."""
    payload = _decode_json_object(raw, MAX_RECORD_SERIALIZED_BYTES)
    try:
        canonical = _canonical_json_bytes(payload, MAX_RECORD_SERIALIZED_BYTES)
        model = CorrelationOperationRecord.model_validate_json(canonical)
        serialize_operation_record(model)
        return model
    except ObservabilityContractError:
        raise
    except Exception as exc:
        raise ObservabilityContractError("Invalid serialized operation record") from exc


def serialize_failure_record(record: CorrelationFailureRecord) -> bytes:
    """Serialize a validated failure record to canonical UTF-8 JSON bytes."""
    try:
        fresh = _fresh_model(record, CorrelationFailureRecord)
        return _canonical_json_bytes(
            fresh.model_dump(mode="json"), MAX_RECORD_SERIALIZED_BYTES
        )
    except ObservabilityContractError:
        raise
    except Exception as exc:
        raise ObservabilityContractError("Invalid failure record") from exc


def deserialize_failure_record(raw: bytes) -> CorrelationFailureRecord:
    """Strictly deserialize a canonical UTF-8 JSON failure record."""
    payload = _decode_json_object(raw, MAX_RECORD_SERIALIZED_BYTES)
    try:
        canonical = _canonical_json_bytes(payload, MAX_RECORD_SERIALIZED_BYTES)
        model = CorrelationFailureRecord.model_validate_json(canonical)
        serialize_failure_record(model)
        return model
    except ObservabilityContractError:
        raise
    except Exception as exc:
        raise ObservabilityContractError("Invalid serialized failure record") from exc


def classify_correlation_exception(
    stage: CorrelationStage, exc: BaseException
) -> CorrelationFailureCategory:
    """Classify an exception deterministically within the stage's legal categories."""
    cause = exc.__cause__
    if stage is CorrelationStage.ANOMALY_INTAKE:
        if isinstance(exc, AnomalyIdentityConflictError) or isinstance(
            cause, AnomalyIdentityConflictError
        ):
            return CorrelationFailureCategory.IDENTITY_CONFLICT
        return CorrelationFailureCategory.HANDOFF_FAILURE
    if stage is CorrelationStage.TOPOLOGY_SNAPSHOT:
        return CorrelationFailureCategory.TOPOLOGY_FAILURE
    if stage is CorrelationStage.CANDIDATE_SCORING:
        return CorrelationFailureCategory.SCORING_FAILURE
    if stage is CorrelationStage.GROUPING:
        return CorrelationFailureCategory.GROUPING_FAILURE
    if stage is CorrelationStage.PERSISTENCE:
        if isinstance(
            exc, (IncidentPersistenceConflictError, AggregateStateError)
        ) or isinstance(cause, (IncidentPersistenceConflictError, AggregateStateError)):
            return CorrelationFailureCategory.PERSISTENCE_CONFLICT
        return CorrelationFailureCategory.PERSISTENCE_FAILURE
    if stage is CorrelationStage.BLAST_RADIUS:
        if isinstance(
            exc, (BlastRadiusTopologyMismatchError, TopologyError)
        ) or isinstance(cause, (BlastRadiusTopologyMismatchError, TopologyError)):
            return CorrelationFailureCategory.TOPOLOGY_FAILURE
        if (
            isinstance(cause, ValueError)
            and "topology pin mismatch" in safe_exception_message(cause).lower()
        ):
            return CorrelationFailureCategory.TOPOLOGY_FAILURE
        return CorrelationFailureCategory.OUTPUT_INVALID
    if stage is CorrelationStage.PUBLICATION:
        return CorrelationFailureCategory.PUBLICATION_FAILURE
    if stage is CorrelationStage.EVALUATION:
        return CorrelationFailureCategory.EVALUATION_FAILURE
    raise ValueError(f"Unsupported correlation stage: {stage!r}")


# ============================================================================
# COLLECTOR SUMMARY, HEALTH, AND SHUTDOWN REPORT MODELS (C1-03, C1-04, C1-05)
# ============================================================================


class CorrelationObservabilitySummary(_StrictObservabilityModel):
    schema_version: Literal["correlation-observability/1.0"] = Field(
        default=SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION
    )
    max_operation_records: int
    max_failure_records: int
    retained_operations_count: int
    retained_failures_count: int
    dropped_operations_count: int
    dropped_failures_count: int
    total_operations_recorded: int
    total_failures_recorded: int
    operations_by_stage: dict[str, int]
    failures_by_category: dict[str, int]
    sink_failure_count: int
    sink_timeout_count: int
    sink_dropped_count: int
    sync_queue_overflow_count: int
    async_queue_overflow_count: int = 0
    async_saturation_drop_count: int = 0
    async_no_loop_drop_count: int = 0
    closed_drop_count: int = 0
    abandoned_sync_queue_count: int = 0
    abandoned_async_queue_count: int = 0
    unresolved_async_task_count: int
    async_sink_saturated: bool
    sync_worker_blocked: bool
    owns_sink: bool = False
    pending_owned_sink_cleanup: int = 0
    closed: bool


class CorrelationObservabilityHealth(_StrictObservabilityModel):
    schema_version: Literal["correlation-observability/1.0"] = Field(
        default=SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION
    )
    healthy: bool
    degraded: bool
    closed: bool
    sink_failure_count: int
    sink_timeout_count: int
    sink_dropped_count: int
    sync_queue_overflow_count: int
    async_queue_overflow_count: int = 0
    async_saturation_drop_count: int = 0
    async_no_loop_drop_count: int = 0
    closed_drop_count: int = 0
    abandoned_sync_queue_count: int = 0
    abandoned_async_queue_count: int = 0
    sync_worker_blocked: bool
    sync_delivery_in_flight: bool
    async_sink_saturated: bool
    unresolved_async_task_count: int
    dropped_operations_count: int
    dropped_failures_count: int
    owns_sink: bool = False
    pending_owned_sink_cleanup: int = 0
    degraded_reasons: tuple[str, ...] = ()
    last_sink_error_type: str | None = None
    last_sink_error_message: str | None = None


class ObservabilityShutdownReport(_StrictObservabilityModel):
    schema_version: Literal["correlation-observability/1.0"] = Field(
        default=SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION
    )
    drained_sync_count: int
    abandoned_sync_queue_count: int
    unresolved_sync_worker: bool
    drained_async_count: int
    abandoned_async_queue_count: int = 0
    cancelled_async_task_count: int
    unresolved_async_task_count: int
    sink_errors: int
    closed_owned_sinks: int
    elapsed_seconds: float
    pending_owned_sink_cleanup: int = 0


# ============================================================================
# SINK PROTOCOLS AND DEFAULT STRUCTLOG SINK (C1-04, O1)
# ============================================================================


@runtime_checkable
class SyncObservabilitySink(Protocol):
    """Synchronous observability sink executed on a decoupled daemon worker."""

    def emit_operation(self, record: CorrelationOperationRecord) -> None: ...

    def emit_failure(self, record: CorrelationFailureRecord) -> None: ...


@runtime_checkable
class AsyncObservabilitySink(Protocol):
    """Sink executed on the collector-owned daemon event loop.

    Initialize loop-affine resources inside sink methods. Signal them from other
    threads via their owning loop; no sink task is owned by the business loop.
    """

    async def emit_operation(self, record: CorrelationOperationRecord) -> None: ...

    async def emit_failure(self, record: CorrelationFailureRecord) -> None: ...


class StructlogObservabilitySink:
    """Default structured logging adapter over the existing structlog/stdlib stack.

    Integrates with ``app.core.logging.configure_logging()`` without modifying
    logging configuration or tearing down process-shared handlers. Revalidates
    records on direct invocation, propagates ``correlation_id`` explicitly so
    off-thread worker emissions retain correlation metadata without relying on
    caller-thread contextvars, and flushes attached stdlib logging handlers on
    ``flush()``. Intentionally does not implement ``close()`` because shared
    logging handlers are process-owned.
    """

    def __init__(
        self, logger: Any | None = None, *, logger_name: str = __name__
    ) -> None:
        validated_name = _validate_identifier(
            logger_name,
            field_name="logger_name",
            max_length=MAX_IDENTIFIER_LENGTH,
            optional=False,
        )
        assert validated_name is not None
        self._logger_name = validated_name
        self._uses_default_logger = logger is None
        self._logger = (
            logger if logger is not None else structlog.get_logger(validated_name)
        )

    def emit_operation(self, record: CorrelationOperationRecord) -> None:
        validated = _fresh_model(record, CorrelationOperationRecord)
        self._logger.info(
            "correlation_operation",
            schema_version=validated.schema_version,
            stage=validated.stage.value,
            status=validated.status.value,
            started_at=validated.started_at.isoformat(),
            completed_at=validated.completed_at.isoformat(),
            latency_ms=validated.latency_ms,
            correlation_id=(
                validated.context.correlation_id if validated.context else None
            ),
            context=(
                validated.context.model_dump(mode="json") if validated.context else None
            ),
            metrics=(
                validated.metrics.model_dump(mode="json") if validated.metrics else None
            ),
        )

    def emit_failure(self, record: CorrelationFailureRecord) -> None:
        validated = _fresh_model(record, CorrelationFailureRecord)
        self._logger.error(
            "correlation_failure",
            schema_version=validated.schema_version,
            stage=validated.stage.value,
            category=validated.category.value,
            failure_type=validated.failure_type,
            failure_message=validated.failure_message,
            observed_at=validated.observed_at.isoformat(),
            correlation_id=(
                validated.context.correlation_id if validated.context else None
            ),
            context=(
                validated.context.model_dump(mode="json") if validated.context else None
            ),
        )

    def flush(self) -> None:
        target: logging.Logger | None = None
        if isinstance(self._logger, logging.Logger):
            target = self._logger
        else:
            inner = getattr(self._logger, "_logger", None)
            if isinstance(inner, logging.Logger):
                target = inner
            elif self._uses_default_logger:
                target = logging.getLogger(self._logger_name)
        seen_handlers: set[int] = set()
        current = target
        while current is not None:
            for handler in list(current.handlers):
                handler_id = id(handler)
                if handler_id not in seen_handlers:
                    seen_handlers.add(handler_id)
                    handler.flush()
            if not current.propagate:
                break
            current = current.parent


# ============================================================================
# BOUNDED THREAD-SAFE COLLECTOR WITH DECOUPLED SINKS & BOUNDED SHUTDOWN
# (C1-03, C1-04, C1-05)
# ============================================================================


class CorrelationObservabilityCollector:
    """Thread-safe bounded correlation observability collector.

    - In-memory recording is O(1) non-blocking under ``threading.RLock`` with
      FIFO ring-buffer eviction and exact fixed-key counters.
    - Synchronous sinks run on one dedicated daemon worker thread fed strictly
      via ``queue.put_nowait`` (never blocking business threads).
    - Asynchronous sinks run on a decoupled bounded async dispatcher enforcing
      ``sink_timeout_seconds`` strictly via ``asyncio.wait`` (never
      ``asyncio.wait_for``) with an unresolved-task circuit breaker.
    - ``aclose`` and ``close`` are idempotent, enforce one monotonic deadline,
      never wait past budget for blocked sync threads or cancellation-resistant
      async tasks, and close sinks only when ``owns_sink=True``.
    """

    def __init__(
        self,
        *,
        max_operation_records: int = DEFAULT_MAX_OPERATION_RECORDS,
        max_failure_records: int = DEFAULT_MAX_FAILURE_RECORDS,
        sync_sink: SyncObservabilitySink | None | object = _UNSET,
        async_sink: AsyncObservabilitySink | None = None,
        owns_sink: bool = False,
        max_pending_sync_deliveries: int = DEFAULT_MAX_PENDING_SYNC_DELIVERIES,
        sync_stuck_threshold_seconds: float = DEFAULT_SYNC_STUCK_THRESHOLD_SECONDS,
        max_pending_async_deliveries: int = DEFAULT_MAX_PENDING_ASYNC_DELIVERIES,
        max_concurrent_async_deliveries: int = DEFAULT_MAX_CONCURRENT_ASYNC_DELIVERIES,
        sink_timeout_seconds: float = DEFAULT_SINK_TIMEOUT_SECONDS,
        max_unresolved_async_tasks: int = DEFAULT_MAX_UNRESOLVED_ASYNC_TASKS,
    ) -> None:
        self._max_operation_records = cast(
            int,
            _validate_bounded_int(
                max_operation_records,
                field_name="max_operation_records",
                min_value=MIN_MAX_OPERATION_RECORDS,
                max_value=MAX_MAX_OPERATION_RECORDS,
                optional=False,
            ),
        )
        self._max_failure_records = cast(
            int,
            _validate_bounded_int(
                max_failure_records,
                field_name="max_failure_records",
                min_value=MIN_MAX_FAILURE_RECORDS,
                max_value=MAX_MAX_FAILURE_RECORDS,
                optional=False,
            ),
        )
        self._max_pending_sync_deliveries = cast(
            int,
            _validate_bounded_int(
                max_pending_sync_deliveries,
                field_name="max_pending_sync_deliveries",
                min_value=MIN_MAX_PENDING_SYNC_DELIVERIES,
                max_value=MAX_MAX_PENDING_SYNC_DELIVERIES,
                optional=False,
            ),
        )
        self._sync_stuck_threshold_seconds = _validate_bounded_float(
            sync_stuck_threshold_seconds,
            field_name="sync_stuck_threshold_seconds",
            min_value=MIN_SYNC_STUCK_THRESHOLD_SECONDS,
            max_value=MAX_SYNC_STUCK_THRESHOLD_SECONDS,
        )
        self._max_pending_async_deliveries = cast(
            int,
            _validate_bounded_int(
                max_pending_async_deliveries,
                field_name="max_pending_async_deliveries",
                min_value=MIN_MAX_PENDING_ASYNC_DELIVERIES,
                max_value=MAX_MAX_PENDING_ASYNC_DELIVERIES,
                optional=False,
            ),
        )
        self._max_concurrent_async_deliveries = cast(
            int,
            _validate_bounded_int(
                max_concurrent_async_deliveries,
                field_name="max_concurrent_async_deliveries",
                min_value=MIN_MAX_CONCURRENT_ASYNC_DELIVERIES,
                max_value=MAX_MAX_CONCURRENT_ASYNC_DELIVERIES,
                optional=False,
            ),
        )
        self._sink_timeout_seconds = _validate_bounded_float(
            sink_timeout_seconds,
            field_name="sink_timeout_seconds",
            min_value=MIN_SINK_TIMEOUT_SECONDS,
            max_value=MAX_SINK_TIMEOUT_SECONDS,
        )
        self._max_unresolved_async_tasks = cast(
            int,
            _validate_bounded_int(
                max_unresolved_async_tasks,
                field_name="max_unresolved_async_tasks",
                min_value=MIN_MAX_UNRESOLVED_ASYNC_TASKS,
                max_value=MAX_MAX_UNRESOLVED_ASYNC_TASKS,
                optional=False,
            ),
        )
        if type(owns_sink) is not bool:
            raise ValueError("owns_sink must be a boolean")
        self._owns_sink = owns_sink

        resolved_sync_sink: SyncObservabilitySink | None
        if sync_sink is _UNSET:
            resolved_sync_sink = (
                StructlogObservabilitySink() if async_sink is None else None
            )
        elif sync_sink is None:
            resolved_sync_sink = None
        else:
            if not isinstance(sync_sink, SyncObservabilitySink):
                raise TypeError("sync_sink must implement SyncObservabilitySink")
            resolved_sync_sink = sync_sink
        if async_sink is not None and not isinstance(
            async_sink, AsyncObservabilitySink
        ):
            raise TypeError("async_sink must implement AsyncObservabilitySink")

        self._sync_sink: SyncObservabilitySink | None = resolved_sync_sink
        self._async_sink: AsyncObservabilitySink | None = async_sink

        self._lock = threading.RLock()
        self._operations: deque[CorrelationOperationRecord] = deque(
            maxlen=self._max_operation_records
        )
        self._failures: deque[CorrelationFailureRecord] = deque(
            maxlen=self._max_failure_records
        )
        self._total_operations_recorded = 0
        self._total_failures_recorded = 0
        self._dropped_operations_count = 0
        self._dropped_failures_count = 0
        self._operations_by_stage: dict[str, int] = {
            stage.value: 0 for stage in CorrelationStage
        }
        self._failures_by_category: dict[str, int] = {
            category.value: 0 for category in CorrelationFailureCategory
        }

        # Sink diagnostics (disjoint drop accounting summing to _sink_dropped_count)
        self._sink_failure_count = 0
        self._sink_timeout_count = 0
        self._sink_dropped_count = 0
        self._sync_queue_overflow_count = 0
        self._async_queue_overflow_count = 0
        self._async_saturation_drop_count = 0
        self._async_no_loop_drop_count = 0
        self._closed_drop_count = 0
        self._last_sink_error_type: str | None = None
        self._last_sink_error_message: str | None = None

        # Decoupled sync worker state
        self._sync_queue: queue.Queue[
            tuple[
                Literal["op", "fail"],
                CorrelationOperationRecord | CorrelationFailureRecord,
            ]
            | object
        ] = queue.Queue(maxsize=self._max_pending_sync_deliveries)
        self._sync_worker: threading.Thread | None = None
        self._sync_delivery_in_flight = False
        self._sync_delivery_started_monotonic: float | None = None
        self._drained_sync_count = 0
        self._unresolved_sync_worker = False

        # Decoupled async dispatcher state
        self._async_queue: deque[
            tuple[
                Literal["op", "fail"],
                CorrelationOperationRecord | CorrelationFailureRecord,
            ]
        ] = deque()
        self._async_loop: asyncio.AbstractEventLoop | None = None
        self._async_wakeup: asyncio.Event | None = None
        self._async_dispatchers: set[asyncio.Task[None]] = set()
        self._active_async_deliveries: set[asyncio.Task[None]] = set()
        self._unresolved_async_tasks: set[asyncio.Task[Any]] = set()
        self._async_sink_saturated = False
        self._drained_async_count = 0

        self._closed = False
        # Sink coroutines never become children of a business event loop.
        self._async_thread: threading.Thread | None = None
        self._close_future: Future[None] | None = None
        self._close_deadline = 0.0
        self._close_driver: asyncio.Task[None] | None = None
        self._sync_controls: dict[str, Future[bool]] = {}
        self._async_controls: dict[str, asyncio.Task[Any]] = {}
        self._sync_owned_close_done = False
        self._async_owned_close_done = False
        self._sync_flush_done = False
        self._async_flush_done = False
        self._abandoned_sync_count = 0
        self._abandoned_async_count = 0
        self._cancelled_async_count = 0

    # ------------------------------------------------------------------
    # Properties & Read-Only Snapshots
    # ------------------------------------------------------------------

    @property
    def owns_sink(self) -> bool:
        return self._owns_sink

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    def snapshot_operations(self) -> tuple[CorrelationOperationRecord, ...]:
        with self._lock:
            return tuple(self._operations)

    def snapshot_failures(self) -> tuple[CorrelationFailureRecord, ...]:
        with self._lock:
            return tuple(self._failures)

    def _is_sync_worker_blocked_locked(self) -> bool:
        if self._unresolved_sync_worker:
            return True
        if (
            self._sync_delivery_in_flight
            and self._sync_delivery_started_monotonic is not None
        ):
            elapsed = time.monotonic() - self._sync_delivery_started_monotonic
            return elapsed >= self._sync_stuck_threshold_seconds
        return False

    def _prune_done_unresolved_locked(self) -> int:
        done_tasks = [task for task in self._unresolved_async_tasks if task.done()]
        for task in done_tasks:
            self._unresolved_async_tasks.discard(task)
            if not task.cancelled():
                try:
                    task.exception()
                except Exception:
                    pass
        if len(self._unresolved_async_tasks) < self._max_unresolved_async_tasks:
            self._async_sink_saturated = False
        return len(self._unresolved_async_tasks)

    def _pending_owned_sink_cleanup_locked(self) -> int:
        if not self._owns_sink or not self._closed:
            return 0
        return int(
            self._sync_sink is not None and not self._sync_owned_close_done
        ) + int(self._async_sink is not None and not self._async_owned_close_done)

    def summary(self) -> CorrelationObservabilitySummary:
        with self._lock:
            unresolved_async = self._prune_done_unresolved_locked()
            return CorrelationObservabilitySummary(
                max_operation_records=self._max_operation_records,
                max_failure_records=self._max_failure_records,
                retained_operations_count=len(self._operations),
                retained_failures_count=len(self._failures),
                dropped_operations_count=self._dropped_operations_count,
                dropped_failures_count=self._dropped_failures_count,
                total_operations_recorded=self._total_operations_recorded,
                total_failures_recorded=self._total_failures_recorded,
                operations_by_stage=dict(self._operations_by_stage),
                failures_by_category=dict(self._failures_by_category),
                sink_failure_count=self._sink_failure_count,
                sink_timeout_count=self._sink_timeout_count,
                sink_dropped_count=self._sink_dropped_count,
                sync_queue_overflow_count=self._sync_queue_overflow_count,
                async_queue_overflow_count=self._async_queue_overflow_count,
                async_saturation_drop_count=self._async_saturation_drop_count,
                async_no_loop_drop_count=self._async_no_loop_drop_count,
                closed_drop_count=self._closed_drop_count,
                abandoned_sync_queue_count=self._abandoned_sync_count,
                abandoned_async_queue_count=self._abandoned_async_count,
                unresolved_async_task_count=unresolved_async,
                async_sink_saturated=self._async_sink_saturated,
                sync_worker_blocked=self._is_sync_worker_blocked_locked(),
                owns_sink=self._owns_sink,
                pending_owned_sink_cleanup=self._pending_owned_sink_cleanup_locked(),
                closed=self._closed,
            )

    def health(self) -> CorrelationObservabilityHealth:
        with self._lock:
            sync_blocked = self._is_sync_worker_blocked_locked()
            unresolved_async = self._prune_done_unresolved_locked()
            pending_cleanup = self._pending_owned_sink_cleanup_locked()
            reasons: list[str] = []
            if self._sink_failure_count > 0:
                reasons.append("sink_failure")
            if self._sink_timeout_count > 0:
                reasons.append("sink_timeout")
            if self._sink_dropped_count > 0:
                reasons.append("sink_dropped")
            if self._sync_queue_overflow_count > 0:
                reasons.append("sync_queue_overflow")
            if self._async_queue_overflow_count > 0:
                reasons.append("async_queue_overflow")
            if sync_blocked:
                reasons.append("sync_worker_blocked")
            if self._async_sink_saturated:
                reasons.append("async_sink_saturated")
            if unresolved_async > 0:
                reasons.append("unresolved_async_tasks")
            if pending_cleanup > 0:
                reasons.append("pending_owned_sink_cleanup")
            if self._closed:
                reasons.append("collector_closed")
            degraded = bool(reasons)
            return CorrelationObservabilityHealth(
                healthy=not degraded,
                degraded=degraded,
                closed=self._closed,
                sink_failure_count=self._sink_failure_count,
                sink_timeout_count=self._sink_timeout_count,
                sink_dropped_count=self._sink_dropped_count,
                sync_queue_overflow_count=self._sync_queue_overflow_count,
                async_queue_overflow_count=self._async_queue_overflow_count,
                async_saturation_drop_count=self._async_saturation_drop_count,
                async_no_loop_drop_count=self._async_no_loop_drop_count,
                closed_drop_count=self._closed_drop_count,
                abandoned_sync_queue_count=self._abandoned_sync_count,
                abandoned_async_queue_count=self._abandoned_async_count,
                sync_worker_blocked=sync_blocked,
                sync_delivery_in_flight=self._sync_delivery_in_flight,
                async_sink_saturated=self._async_sink_saturated,
                unresolved_async_task_count=unresolved_async,
                dropped_operations_count=self._dropped_operations_count,
                dropped_failures_count=self._dropped_failures_count,
                owns_sink=self._owns_sink,
                pending_owned_sink_cleanup=pending_cleanup,
                degraded_reasons=tuple(reasons),
                last_sink_error_type=self._last_sink_error_type,
                last_sink_error_message=self._last_sink_error_message,
            )

    # ------------------------------------------------------------------
    # O(1) Non-Blocking Recording & Decoupled Sink Admission
    # ------------------------------------------------------------------

    def record_operation(self, record: CorrelationOperationRecord) -> None:
        if type(record) is not CorrelationOperationRecord:
            raise TypeError("record must be a CorrelationOperationRecord")
        record = _fresh_model(record, CorrelationOperationRecord)
        with self._lock:
            if len(self._operations) == self._max_operation_records:
                self._dropped_operations_count += 1
            self._operations.append(record)
            self._total_operations_recorded += 1
            self._operations_by_stage[record.stage.value] += 1
        self._enqueue_sinks(("op", record))

    def record_failure(self, record: CorrelationFailureRecord) -> None:
        if type(record) is not CorrelationFailureRecord:
            raise TypeError("record must be a CorrelationFailureRecord")
        record = _fresh_model(record, CorrelationFailureRecord)
        with self._lock:
            if len(self._failures) == self._max_failure_records:
                self._dropped_failures_count += 1
            self._failures.append(record)
            self._total_failures_recorded += 1
            self._failures_by_category[record.category.value] += 1
        self._enqueue_sinks(("fail", record))

    def _enqueue_sinks(
        self,
        item: tuple[
            Literal["op", "fail"],
            CorrelationOperationRecord | CorrelationFailureRecord,
        ],
    ) -> None:
        if self._sync_sink is not None:
            self._enqueue_sync(item)
        if self._async_sink is not None:
            self._enqueue_async(item)

    def _ensure_sync_worker_locked(self) -> None:
        if self._sync_worker is None and self._sync_sink is not None:
            worker = threading.Thread(
                target=self._sync_worker_loop,
                name="aegis-correlation-observability-sync-worker",
                daemon=True,
            )
            self._sync_worker = worker
            worker.start()

    def _enqueue_sync(
        self,
        item: tuple[
            Literal["op", "fail"],
            CorrelationOperationRecord | CorrelationFailureRecord,
        ],
    ) -> None:
        with self._lock:
            if self._closed:
                self._closed_drop_count += 1
                self._sink_dropped_count += 1
                return
            self._ensure_sync_worker_locked()
            try:
                self._sync_queue.put_nowait(item)
            except queue.Full:
                self._sink_dropped_count += 1
                self._sync_queue_overflow_count += 1

    def _record_sink_error_locked(self, safe_type: str, safe_message: str) -> None:
        self._sink_failure_count += 1
        self._last_sink_error_type = safe_type
        self._last_sink_error_message = safe_message

    def _record_sink_error(self, error_type: str, error_message: str) -> None:
        safe_type = sanitize_failure_type(error_type)
        sanitized = sanitize_failure_message(error_message)
        safe_message = sanitized or SAFE_FAILURE_MESSAGE_FALLBACK
        with self._lock:
            self._record_sink_error_locked(safe_type, safe_message)

    def _record_sink_exception(self, exc: BaseException) -> None:
        error_type = safe_exception_type(exc)
        error_message = safe_exception_message(exc)
        with self._lock:
            self._record_sink_error_locked(error_type, error_message)

    def _sync_worker_loop(self) -> None:
        sink = self._sync_sink
        if sink is None:
            return
        while True:
            item = self._sync_queue.get()
            if item is _SYNC_STOP_SENTINEL:
                self._sync_queue.task_done()
                with self._lock:
                    self._unresolved_sync_worker = False
                return
            kind, record = cast(
                tuple[
                    Literal["op", "fail"],
                    CorrelationOperationRecord | CorrelationFailureRecord,
                ],
                item,
            )
            with self._lock:
                self._sync_delivery_in_flight = True
                self._sync_delivery_started_monotonic = time.monotonic()
            try:
                if kind == "op":
                    sink.emit_operation(cast(CorrelationOperationRecord, record))
                else:
                    sink.emit_failure(cast(CorrelationFailureRecord, record))
            except (Exception, asyncio.CancelledError) as exc:
                self._record_sink_exception(exc)
            else:
                with self._lock:
                    self._drained_sync_count += 1
            finally:
                with self._lock:
                    self._sync_delivery_in_flight = False
                    self._sync_delivery_started_monotonic = None
                self._sync_queue.task_done()

    def _ensure_async_worker_locked(self) -> None:
        if self._async_thread is None or not self._async_thread.is_alive():
            self._async_thread = threading.Thread(
                target=self._async_worker_main,
                name="aegis-correlation-observability-async-worker",
                daemon=True,
            )
            self._async_thread.start()

    def _async_worker_main(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with self._lock:
            self._async_loop = loop
            self._async_wakeup = asyncio.Event()
            future = self._close_future
            deadline = self._close_deadline
        loop.call_soon(self._signal_async_dispatcher_on_loop, loop)
        if future is not None and not future.done():
            loop.call_soon(self._launch_close_on_loop, future, deadline)
        try:
            loop.run_forever()
        finally:
            loop.close()
            with self._lock:
                if self._async_loop is loop:
                    self._async_loop = None
                    self._async_wakeup = None

    def _maybe_stop_async_worker(self) -> None:
        # A permanently stuck sink stays on this bounded daemon, never on
        # asyncio.run's caller-owned shutdown/gather path. Retain its ownership.
        with self._lock:
            if not self._closed or self._async_loop is None:
                return
            if self._close_future is not None and not self._close_future.done():
                return
            flush_future = getattr(self, "_flush_future", None)
            if flush_future is not None and not flush_future.done():
                return
            if (
                self._async_queue
                or self._async_dispatchers
                or self._async_owned_tasks_locked()
            ):
                return
            if (
                self._owns_sink
                and self._async_sink is not None
                and not self._async_owned_close_done
            ):
                return  # An explicit later close can resume deferred cleanup.
            loop = self._async_loop
            self._async_loop = None
            self._async_wakeup = None
            self._async_thread = None
            loop.stop()

    def _async_owned_tasks_locked(self) -> set[asyncio.Task[Any]]:
        return {
            task
            for task in self._active_async_deliveries
            | self._unresolved_async_tasks
            | set(self._async_controls.values())
            if not task.done()
        }

    def _enqueue_async(
        self,
        item: tuple[
            Literal["op", "fail"], CorrelationOperationRecord | CorrelationFailureRecord
        ],
    ) -> None:
        try:
            asyncio.get_running_loop()
            has_caller_loop = True
        except RuntimeError:
            has_caller_loop = False
        with self._lock:
            if self._closed:
                self._closed_drop_count += 1
                self._sink_dropped_count += 1
                return
            if self._prune_done_unresolved_locked() >= self._max_unresolved_async_tasks:
                self._async_sink_saturated = True
                self._async_saturation_drop_count += 1
                self._sink_dropped_count += 1
                return
            if len(self._async_queue) >= self._max_pending_async_deliveries:
                self._async_queue_overflow_count += 1
                self._sink_dropped_count += 1
                return
            if not has_caller_loop and self._async_loop is None:
                self._async_no_loop_drop_count += 1
                self._sink_dropped_count += 1
                return
            self._async_queue.append(item)
            self._ensure_async_worker_locked()
            loop = self._async_loop
        if loop is not None:
            try:
                loop.call_soon_threadsafe(self._signal_async_dispatcher_on_loop, loop)
            except RuntimeError:
                with self._lock:
                    if not (
                        self._closed
                        and self._async_loop is not loop
                        and loop.is_closed()
                    ):
                        raise
                # Shutdown already drained or accounted for the admitted item.
                # A notification to its retired loop must not count it twice.

    def _signal_async_dispatcher_on_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        if loop.is_closed():
            return
        with self._lock:
            if self._async_loop is not loop:
                return
            if self._async_wakeup is None:
                self._async_wakeup = asyncio.Event()
            needed = self._max_concurrent_async_deliveries - len(
                self._async_dispatchers
            )
            for _ in range(max(0, needed)):
                dispatcher = loop.create_task(self._async_dispatcher_loop())
                self._async_dispatchers.add(dispatcher)
                dispatcher.add_done_callback(self._on_dispatcher_done)
            self._async_wakeup.set()

    def _on_dispatcher_done(self, task: asyncio.Task[None]) -> None:
        with self._lock:
            self._async_dispatchers.discard(task)
        self._maybe_stop_async_worker()
        if not task.cancelled():
            try:
                task.exception()
            except Exception:
                pass

    def _register_unresolved_async_task(self, task: asyncio.Task[Any]) -> None:
        with self._lock:
            self._unresolved_async_tasks.add(task)
            if len(self._unresolved_async_tasks) >= self._max_unresolved_async_tasks:
                self._async_sink_saturated = True
        task.add_done_callback(self._on_unresolved_async_task_done)

    def _on_unresolved_async_task_done(self, task: asyncio.Task[Any]) -> None:
        if not task.cancelled():
            try:
                task.exception()
            except Exception:
                pass
        with self._lock:
            self._unresolved_async_tasks.discard(task)
            if len(self._unresolved_async_tasks) < self._max_unresolved_async_tasks:
                self._async_sink_saturated = False
            if self._async_wakeup is not None:
                self._async_wakeup.set()
        self._maybe_stop_async_worker()

    async def _deliver_async_item(
        self,
        item: tuple[
            Literal["op", "fail"],
            CorrelationOperationRecord | CorrelationFailureRecord,
        ],
    ) -> None:
        sink = self._async_sink
        if sink is None:
            return
        kind, record = item
        if kind == "op":
            await sink.emit_operation(cast(CorrelationOperationRecord, record))
        else:
            await sink.emit_failure(cast(CorrelationFailureRecord, record))

    async def _async_dispatcher_loop(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            item: (
                tuple[
                    Literal["op", "fail"],
                    CorrelationOperationRecord | CorrelationFailureRecord,
                ]
                | None
            ) = None
            wait_event: asyncio.Event | None = None
            with self._lock:
                if self._async_queue:
                    if (
                        self._prune_done_unresolved_locked()
                        >= self._max_unresolved_async_tasks
                    ):
                        self._async_sink_saturated = True
                        self._async_queue.popleft()
                        self._async_saturation_drop_count += 1
                        self._sink_dropped_count += 1
                        continue
                    if (
                        len(self._async_owned_tasks_locked())
                        >= self._max_unresolved_async_tasks
                    ):
                        assert self._async_wakeup is not None
                        self._async_wakeup.clear()
                        wait_event = self._async_wakeup
                    else:
                        item = self._async_queue.popleft()
                else:
                    if self._closed:
                        return
                    if self._async_wakeup is None:
                        self._async_wakeup = asyncio.Event()
                    self._async_wakeup.clear()
                    wait_event = self._async_wakeup
            if item is None:
                assert wait_event is not None
                await wait_event.wait()
                continue

            delivery_task = loop.create_task(self._deliver_async_item(item))
            with self._lock:
                self._active_async_deliveries.add(delivery_task)
            try:
                # Strictly use asyncio.wait (NEVER asyncio.wait_for) so a
                # cancellation-resistant sink cannot block past timeout.
                done, pending = await asyncio.wait(
                    {delivery_task}, timeout=self._sink_timeout_seconds
                )
            except asyncio.CancelledError:
                with self._lock:
                    self._active_async_deliveries.discard(delivery_task)
                if not delivery_task.done():
                    delivery_task.cancel()
                    self._register_unresolved_async_task(delivery_task)
                else:
                    if not delivery_task.cancelled():
                        try:
                            delivery_task.exception()
                        except Exception:
                            pass
                raise

            with self._lock:
                self._active_async_deliveries.discard(delivery_task)

            if delivery_task in pending:
                delivery_task.cancel()
                self._register_unresolved_async_task(delivery_task)
                with self._lock:
                    self._sink_timeout_count += 1
                    self._record_sink_error_locked(
                        "TimeoutError", "Async observability sink timed out"
                    )
                # Yield one worker-loop turn so cooperatively cancellable sinks
                # can settle immediately without awaiting delivery_task.
                await asyncio.sleep(0)
            else:
                assert delivery_task in done
                try:
                    delivery_task.result()
                except asyncio.CancelledError:
                    with self._lock:
                        self._record_sink_error_locked(
                            "CancelledError",
                            "Async observability sink cancelled internally",
                        )
                except Exception as exc:
                    self._record_sink_exception(exc)
                else:
                    with self._lock:
                        self._drained_async_count += 1
            if self._async_wakeup is not None:
                self._async_wakeup.set()

    # ------------------------------------------------------------------
    # Measured Sync & Async Execution Helpers
    # ------------------------------------------------------------------

    def sync_measured_call(
        self,
        stage: CorrelationStage,
        *,
        action: Callable[[], T],
        context: CorrelationObservabilityContext | None = None,
        failure_category: CorrelationFailureCategory | None = None,
        metrics_builder: Callable[[T], StageMetrics | None] | None = None,
        context_builder: Callable[[T], CorrelationObservabilityContext | None]
        | None = None,
    ) -> T:
        _validate_measured_call_inputs(stage, failure_category, context)
        started_at = datetime.now(timezone.utc)
        started_mono = time.monotonic()
        try:
            result = action()
        except Exception as exc:
            completed_mono = time.monotonic()
            completed_at = max(datetime.now(timezone.utc), started_at)
            self._record_failure_pair(
                stage=stage,
                category=failure_category,
                started_at=started_at,
                completed_at=completed_at,
                latency_ms=max(0.0, (completed_mono - started_mono) * 1000.0),
                context=context,
                exc=exc,
            )
            raise
        completed_mono = time.monotonic()
        completed_at = max(datetime.now(timezone.utc), started_at)
        final_context = context
        final_metrics: StageMetrics | None = None
        try:
            if context_builder is not None:
                built_context = context_builder(result)
                if built_context is not None:
                    final_context = built_context
            if metrics_builder is not None:
                final_metrics = metrics_builder(result)
            self.record_operation(
                CorrelationOperationRecord(
                    stage=stage,
                    status=OperationStatus.SUCCESS,
                    started_at=started_at,
                    completed_at=completed_at,
                    latency_ms=max(0.0, (completed_mono - started_mono) * 1000.0),
                    context=final_context,
                    metrics=final_metrics,
                )
            )
        except Exception as obs_exc:
            self._record_sink_exception(obs_exc)
        return result

    async def async_measured_call(
        self,
        stage: CorrelationStage,
        *,
        action: Callable[[], Awaitable[T]],
        context: CorrelationObservabilityContext | None = None,
        failure_category: CorrelationFailureCategory | None = None,
        metrics_builder: Callable[[T], StageMetrics | None] | None = None,
        context_builder: Callable[[T], CorrelationObservabilityContext | None]
        | None = None,
    ) -> T:
        _validate_measured_call_inputs(stage, failure_category, context)
        started_at = datetime.now(timezone.utc)
        started_mono = time.monotonic()
        try:
            result = await action()
        except asyncio.CancelledError as exc:
            completed_mono = time.monotonic()
            completed_at = max(datetime.now(timezone.utc), started_at)
            self._record_failure_pair(
                stage=stage,
                category=failure_category,
                started_at=started_at,
                completed_at=completed_at,
                latency_ms=max(0.0, (completed_mono - started_mono) * 1000.0),
                context=context,
                exc=exc,
            )
            raise
        except Exception as exc:
            completed_mono = time.monotonic()
            completed_at = max(datetime.now(timezone.utc), started_at)
            self._record_failure_pair(
                stage=stage,
                category=failure_category,
                started_at=started_at,
                completed_at=completed_at,
                latency_ms=max(0.0, (completed_mono - started_mono) * 1000.0),
                context=context,
                exc=exc,
            )
            raise
        completed_mono = time.monotonic()
        completed_at = max(datetime.now(timezone.utc), started_at)
        final_context = context
        final_metrics: StageMetrics | None = None
        try:
            if context_builder is not None:
                built_context = context_builder(result)
                if built_context is not None:
                    final_context = built_context
            if metrics_builder is not None:
                final_metrics = metrics_builder(result)
            self.record_operation(
                CorrelationOperationRecord(
                    stage=stage,
                    status=OperationStatus.SUCCESS,
                    started_at=started_at,
                    completed_at=completed_at,
                    latency_ms=max(0.0, (completed_mono - started_mono) * 1000.0),
                    context=final_context,
                    metrics=final_metrics,
                )
            )
        except Exception as obs_exc:
            self._record_sink_exception(obs_exc)
        return result

    def _record_failure_pair(
        self,
        *,
        stage: CorrelationStage,
        category: CorrelationFailureCategory | None,
        started_at: datetime,
        completed_at: datetime,
        latency_ms: float,
        context: CorrelationObservabilityContext | None,
        exc: BaseException,
    ) -> None:
        try:
            resolved_category = (
                category
                if category is not None
                else classify_correlation_exception(stage, exc)
            )
            self.record_operation(
                CorrelationOperationRecord(
                    stage=stage,
                    status=OperationStatus.FAILURE,
                    started_at=started_at,
                    completed_at=completed_at,
                    latency_ms=latency_ms,
                    context=context,
                )
            )
            self.record_failure(
                CorrelationFailureRecord(
                    stage=stage,
                    category=resolved_category,
                    failure_type=safe_exception_type(exc),
                    failure_message=safe_exception_message(exc),
                    observed_at=completed_at,
                    context=context,
                )
            )
        except Exception as obs_exc:
            self._record_sink_exception(obs_exc)

    # ------------------------------------------------------------------
    # Bounded Flush & Single-Deadline Idempotent Shutdown (C1-05)
    # ------------------------------------------------------------------

    async def _sync_control(
        self, operation: str, fn: Callable[[], Any], deadline: float
    ) -> bool:
        with self._lock:
            future = self._sync_controls.get(operation)
            if future is None:
                future = Future()
                self._sync_controls[operation] = future

                def run() -> None:
                    try:
                        fn()
                    except (Exception, asyncio.CancelledError) as exc:
                        self._record_sink_exception(exc)
                        future.set_result(False)
                    else:
                        with self._lock:
                            if operation == "close":
                                self._sync_owned_close_done = True
                            else:
                                self._sync_flush_done = True
                        future.set_result(True)

                threading.Thread(
                    target=run, name="aegis-observability-sync-control", daemon=True
                ).start()
        while not future.done() and time.monotonic() < deadline:
            await asyncio.sleep(min(0.005, max(0.0, deadline - time.monotonic())))
        return future.done() and future.result()

    async def _async_control(
        self, operation: str, fn: Callable[[], Any], deadline: float
    ) -> bool:
        with self._lock:
            task = self._async_controls.get(operation)
            if task is None:
                if (
                    len(self._async_owned_tasks_locked())
                    >= self._max_unresolved_async_tasks
                ):
                    return (
                        False  # Defer; active/abandoned work already owns the budget.
                    )

                async def invoke() -> None:
                    result = fn()
                    if isinstance(result, Awaitable):
                        await result

                task = asyncio.get_running_loop().create_task(invoke())
                self._async_controls[operation] = task

                def completed(done: asyncio.Task[None]) -> None:
                    if not done.cancelled():
                        error = done.exception()
                        if error is None:
                            with self._lock:
                                if operation == "close":
                                    self._async_owned_close_done = True
                                else:
                                    self._async_flush_done = True
                        else:
                            self._record_sink_exception(error)
                    if self._async_wakeup is not None:
                        self._async_wakeup.set()
                    self._maybe_stop_async_worker()

                task.add_done_callback(completed)
        if not task.done() and time.monotonic() < deadline:
            await asyncio.wait({task}, timeout=max(0.0, deadline - time.monotonic()))
        if not task.done():
            if task not in self._unresolved_async_tasks:
                task.cancel()
                self._register_unresolved_async_task(task)
                with self._lock:
                    self._sink_timeout_count += 1
                    self._record_sink_error_locked(
                        "TimeoutError", "Sink control operation timed out"
                    )
            return False
        return not task.cancelled() and task.exception() is None

    def _launch_close_on_loop(self, future: Future[None], deadline: float) -> None:
        with self._lock:
            if future.done() or self._close_driver is not None:
                return

            async def drive() -> None:
                try:
                    await self._finish_close(deadline)
                except Exception as exc:
                    self._record_sink_exception(exc)
                finally:
                    with self._lock:
                        self._close_driver = None
                    future.set_result(None)
                    asyncio.get_running_loop().call_soon(self._maybe_stop_async_worker)

            self._close_driver = asyncio.get_running_loop().create_task(drive())

    def _request_close(self, deadline: float) -> tuple[Future[None], bool]:
        with self._lock:
            already_closed = self._closed
            self._closed = True  # Admission stops once, cleanup can resume later.
            if self._close_future is not None and not self._close_future.done():
                return self._close_future, False
            owned_pending = self._owns_sink and (
                (self._sync_sink is not None and not self._sync_owned_close_done)
                or (self._async_sink is not None and not self._async_owned_close_done)
            )
            if already_closed and not owned_pending and self._close_future is not None:
                return self._close_future, True
            # Retry completed failures only; never duplicate an unfinished close.
            for key, control in list(self._sync_controls.items()):
                if control.done() and not control.result():
                    self._sync_controls.pop(key)
            for key, task in list(self._async_controls.items()):
                if task.done() and (task.cancelled() or task.exception() is not None):
                    self._async_controls.pop(key)
            future: Future[None] = Future()
            self._close_future = future
            self._close_deadline = deadline
            self._ensure_async_worker_locked()
            loop = self._async_loop
        if loop is not None:
            loop.call_soon_threadsafe(self._launch_close_on_loop, future, deadline)
        return future, True

    async def _finish_close(self, deadline: float) -> None:
        worker = self._sync_worker
        sentinel_sent = False
        if worker is not None:
            while worker.is_alive():
                if not sentinel_sent:
                    with self._lock:
                        try:
                            self._sync_queue.put_nowait(_SYNC_STOP_SENTINEL)
                            sentinel_sent = True
                        except queue.Full:
                            pass
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                await asyncio.sleep(min(0.005, remaining))
            if worker.is_alive():
                with self._lock:
                    self._unresolved_sync_worker = True
                    self._abandon_sync_queue_locked()
            else:
                with self._lock:
                    self._unresolved_sync_worker = False

        if self._async_wakeup is not None:
            self._async_wakeup.set()
        dispatchers = set(self._async_dispatchers)
        if dispatchers and time.monotonic() < deadline:
            await asyncio.wait(
                dispatchers, timeout=max(0.0, deadline - time.monotonic())
            )
        for task in dispatchers:
            if not task.done():
                task.cancel()
                self._cancelled_async_count += 1
        for task in list(self._active_async_deliveries):
            if not task.done():
                task.cancel()
                self._register_unresolved_async_task(task)
                self._cancelled_async_count += 1
        with self._lock:
            self._abandon_async_queue_locked()

        if self._sync_sink is not None and not self._unresolved_sync_worker:
            fn = getattr(self._sync_sink, "flush", None)
            if callable(fn) and time.monotonic() < deadline:
                await self._sync_control("flush", fn, deadline)
            if self._owns_sink and not self._sync_owned_close_done:
                fn = getattr(self._sync_sink, "close", None)
                if callable(fn) and time.monotonic() < deadline:
                    await self._sync_control("close", fn, deadline)
                elif not callable(fn):
                    self._sync_owned_close_done = True
        if self._async_sink is not None:
            fn = getattr(self._async_sink, "flush", None)
            if callable(fn) and time.monotonic() < deadline:
                await self._async_control("flush", fn, deadline)
            if self._owns_sink and not self._async_owned_close_done:
                fn = getattr(self._async_sink, "close", None)
                if callable(fn) and time.monotonic() < deadline:
                    await self._async_control("close", fn, deadline)
                elif not callable(fn):
                    self._async_owned_close_done = True

    def _abandon_async_queue_locked(self) -> None:
        abandoned = len(self._async_queue)
        self._abandoned_async_count += abandoned
        self._sink_dropped_count += abandoned
        self._async_queue.clear()

    def _abandon_sync_queue_locked(self) -> None:
        abandoned = 0
        while True:
            try:
                item = self._sync_queue.get_nowait()
            except queue.Empty:
                break
            self._sync_queue.task_done()
            abandoned += item is not _SYNC_STOP_SENTINEL
        self._abandoned_sync_count += abandoned
        self._sink_dropped_count += abandoned
        # Preserve eventual worker termination after a blocked emit settles.
        self._sync_queue.put_nowait(_SYNC_STOP_SENTINEL)

    def _shutdown_report(
        self, started: float, previously_closed: int
    ) -> ObservabilityShutdownReport:
        with self._lock:
            # The caller's deadline can expire before the worker runs its close
            # driver. Settle still-queued records here under the same lock so
            # the returned report is final regardless of worker scheduling.
            self._abandon_async_queue_locked()
            if self._sync_worker is not None:
                self._unresolved_sync_worker = self._sync_worker.is_alive()
                if self._unresolved_sync_worker:
                    self._abandon_sync_queue_locked()
            closed = int(self._sync_owned_close_done) + int(
                self._async_owned_close_done
            )
            pending = self._pending_owned_sink_cleanup_locked()
            return ObservabilityShutdownReport(
                drained_sync_count=self._drained_sync_count,
                abandoned_sync_queue_count=self._abandoned_sync_count,
                unresolved_sync_worker=self._unresolved_sync_worker,
                drained_async_count=self._drained_async_count,
                abandoned_async_queue_count=self._abandoned_async_count,
                cancelled_async_task_count=self._cancelled_async_count,
                unresolved_async_task_count=len(self._async_owned_tasks_locked()),
                sink_errors=self._sink_failure_count,
                closed_owned_sinks=max(0, closed - previously_closed),
                pending_owned_sink_cleanup=pending,
                elapsed_seconds=max(0.0, time.monotonic() - started),
            )

    def close(
        self, timeout_seconds: float = DEFAULT_SHUTDOWN_TIMEOUT_SECONDS
    ) -> ObservabilityShutdownReport:
        budget = _validate_bounded_float(
            timeout_seconds,
            field_name="timeout_seconds",
            min_value=MIN_SHUTDOWN_TIMEOUT_SECONDS,
            max_value=MAX_SHUTDOWN_TIMEOUT_SECONDS,
        )
        started = time.monotonic()
        deadline = started + budget
        with self._lock:
            previous = int(self._sync_owned_close_done) + int(
                self._async_owned_close_done
            )
        while True:
            future, own_request = self._request_close(deadline)
            try:
                future.result(timeout=max(0.0, deadline - time.monotonic()))
            except TimeoutError:
                break
            if own_request or time.monotonic() >= deadline:
                break
            with self._lock:
                if self._pending_owned_sink_cleanup_locked() == 0:
                    break
        return self._shutdown_report(started, previous)

    async def aclose(
        self, timeout_seconds: float = DEFAULT_SHUTDOWN_TIMEOUT_SECONDS
    ) -> ObservabilityShutdownReport:
        budget = _validate_bounded_float(
            timeout_seconds,
            field_name="timeout_seconds",
            min_value=MIN_SHUTDOWN_TIMEOUT_SECONDS,
            max_value=MAX_SHUTDOWN_TIMEOUT_SECONDS,
        )
        started = time.monotonic()
        deadline = started + budget
        with self._lock:
            previous = int(self._sync_owned_close_done) + int(
                self._async_owned_close_done
            )
        while True:
            future, own_request = self._request_close(deadline)
            while not future.done() and time.monotonic() < deadline:
                await asyncio.sleep(min(0.005, max(0.0, deadline - time.monotonic())))
            if not future.done() or own_request or time.monotonic() >= deadline:
                break
            with self._lock:
                if self._pending_owned_sink_cleanup_locked() == 0:
                    break
        return self._shutdown_report(started, previous)

    async def aflush(
        self, timeout_seconds: float = DEFAULT_SHUTDOWN_TIMEOUT_SECONDS
    ) -> None:
        budget = _validate_bounded_float(
            timeout_seconds,
            field_name="timeout_seconds",
            min_value=MIN_SHUTDOWN_TIMEOUT_SECONDS,
            max_value=MAX_SHUTDOWN_TIMEOUT_SECONDS,
        )
        deadline = time.monotonic() + budget
        with self._lock:
            if self._closed:
                return
            self._ensure_async_worker_locked()
        while self._async_loop is None and time.monotonic() < deadline:
            await asyncio.sleep(0.001)
        loop = self._async_loop
        if loop is None:
            return

        async def flush() -> None:
            while time.monotonic() < deadline:
                with self._lock:
                    idle = (
                        self._sync_queue.empty()
                        and not self._sync_delivery_in_flight
                        and not self._async_queue
                        and not self._active_async_deliveries
                    )
                if idle:
                    break
                await asyncio.sleep(min(0.005, max(0.0, deadline - time.monotonic())))
            for operation, sink, control in [
                ("flush", self._sync_sink, self._sync_control),
                ("flush", self._async_sink, self._async_control),
            ]:
                fn = getattr(sink, operation, None)
                if callable(fn) and time.monotonic() < deadline:
                    await control(operation, fn, deadline)

        # One pending flush driver per collector; retries cannot accumulate callbacks.
        with self._lock:
            # Close can retire the captured loop before this admission lock.
            # Check ownership before constructing a coroutine, not only on entry.
            if self._closed or self._async_loop is not loop or loop.is_closed():
                return
            existing = getattr(self, "_flush_future", None)
            if existing is None or existing.done():
                old_sync = self._sync_controls.get("flush")
                if old_sync is not None and old_sync.done():
                    self._sync_controls.pop("flush", None)
                old = self._async_controls.get("flush")
                if old is not None and old.done():
                    self._async_controls.pop("flush", None)
                coroutine = flush()
                try:
                    self._flush_future = asyncio.run_coroutine_threadsafe(
                        coroutine, loop
                    )
                except BaseException:
                    coroutine.close()
                    raise
                self._flush_future.add_done_callback(
                    lambda _: loop.call_soon_threadsafe(self._maybe_stop_async_worker)
                )
            future_flush = self._flush_future
        while not future_flush.done() and time.monotonic() < deadline:
            await asyncio.sleep(min(0.005, max(0.0, deadline - time.monotonic())))
        if future_flush.done():
            try:
                future_flush.result()
            except Exception as exc:
                self._record_sink_exception(exc)


def _incident_observation_fields(
    incident: IncidentAggregate, **fields: Any
) -> dict[str, Any]:
    """Best-effort provenance only; never used to construct business inputs."""
    try:
        fields.update(
            tenant_id=incident.tenant_id,
            environment=incident.environment,
            incident_id=incident.incident_id,
            incident_revision=incident.revision,
            semantic_fingerprint=incident.revision_fingerprint,
        )
        if incident.topology_snapshot is not None:
            fields.update(
                topology_id=incident.topology_snapshot.topology_id,
                topology_version=incident.topology_snapshot.topology_version,
                topology_snapshot_fingerprint=incident.topology_snapshot.snapshot_fingerprint,
            )
        return fields
    except (Exception, asyncio.CancelledError):
        return {}


def _record_operational_observation(
    collector: CorrelationObservabilityCollector | None,
    *,
    stage: CorrelationStage,
    started_at: datetime,
    started_mono: float,
    fields: Mapping[str, Any] | None = None,
    metrics: Mapping[str, Any] | None = None,
    error: BaseException | None = None,
    category: CorrelationFailureCategory | None = None,
) -> None:
    """A shared evidence-only boundary for durable operation owners.

    Call only after the owned business operation has produced its result/error.
    Validation, diagnostic extraction and sink admission cannot replace it.
    """
    if collector is None:
        return
    try:
        try:
            context = CorrelationObservabilityContext.model_validate(dict(fields or {}))
        except (Exception, asyncio.CancelledError):
            context = None
        completed_at = max(datetime.now(timezone.utc), started_at)
        collector.record_operation(
            CorrelationOperationRecord(
                stage=stage,
                status=OperationStatus.SUCCESS
                if error is None
                else OperationStatus.FAILURE,
                started_at=started_at,
                completed_at=completed_at,
                latency_ms=max(0.0, time.monotonic() - started_mono) * 1000.0,
                context=context,
                metrics=StageMetrics.model_validate(dict(metrics))
                if metrics is not None
                else None,
            )
        )
        if error is not None:
            collector.record_failure(
                CorrelationFailureRecord(
                    stage=stage,
                    category=category or classify_correlation_exception(stage, error),
                    failure_type=safe_exception_type(error),
                    failure_message=safe_exception_message(error),
                    observed_at=completed_at,
                    context=context,
                )
            )
    except (Exception, asyncio.CancelledError) as obs_error:
        try:
            collector._record_sink_exception(obs_error)
        except (Exception, asyncio.CancelledError):
            pass


def check_correlation_observability_readiness(
    collector: CorrelationObservabilityCollector,
) -> CorrelationObservabilityHealth:
    """Return non-blocking diagnostic readiness health for a collector."""
    if not isinstance(collector, CorrelationObservabilityCollector):
        raise TypeError("collector must be a CorrelationObservabilityCollector")
    return collector.health()


def _validate_measured_call_inputs(
    stage: CorrelationStage,
    failure_category: CorrelationFailureCategory | None,
    context: CorrelationObservabilityContext | None,
) -> None:
    if not isinstance(stage, CorrelationStage):
        raise TypeError("stage must be a CorrelationStage")
    if failure_category is not None:
        if not isinstance(failure_category, CorrelationFailureCategory):
            raise TypeError(
                "failure_category must be a CorrelationFailureCategory or None"
            )
        if failure_category not in STAGE_ALLOWED_FAILURE_CATEGORIES[stage]:
            raise ValueError(
                f"Failure category {failure_category.value!r} is illegal for stage {stage.value!r}"
            )
    if context is not None and not isinstance(context, CorrelationObservabilityContext):
        raise TypeError("context must be a CorrelationObservabilityContext or None")


# ============================================================================
# CRYPTOGRAPHICALLY VERIFIED REPRODUCIBILITY LEDGER (C1-06)
# ============================================================================


class PortableFileIdentity(_StrictObservabilityModel):
    path: str
    bytes: int
    sha256: str

    @field_validator("path", mode="before")
    @classmethod
    def _validate_path(cls, value: object) -> str:
        return _validate_relative_posix_path(value)

    @field_validator("bytes", mode="before")
    @classmethod
    def _validate_bytes(cls, value: object) -> int:
        checked = _validate_bounded_int(
            value, field_name="bytes", min_value=0, max_value=MAX_UINT64, optional=False
        )
        assert checked is not None
        return checked

    @field_validator("sha256", mode="before")
    @classmethod
    def _validate_sha256(cls, value: object) -> str:
        checked = _validate_hex64(value, field_name="sha256", optional=False)
        assert checked is not None
        return checked


class PinnedDependencyVersion(_StrictObservabilityModel):
    name: str
    version: str

    @field_validator("name", mode="before")
    @classmethod
    def _validate_name(cls, value: object) -> str:
        checked = _validate_identifier(
            value, field_name="name", max_length=MAX_IDENTIFIER_LENGTH, optional=False
        )
        assert checked is not None
        return checked

    @field_validator("version", mode="before")
    @classmethod
    def _validate_version(cls, value: object) -> str:
        checked = _validate_identifier(
            value, field_name="version", max_length=MAX_VERSION_LENGTH, optional=False
        )
        assert checked is not None
        return checked


class VerifiedCodeIdentity(_StrictObservabilityModel):
    code_revision: str
    source_files: tuple[PortableFileIdentity, ...]
    code_bundle_sha256: str

    @field_validator("code_revision", mode="before")
    @classmethod
    def _validate_code_revision(cls, value: object) -> str:
        checked = _validate_identifier(
            value,
            field_name="code_revision",
            max_length=MAX_VERSION_LENGTH,
            optional=False,
        )
        assert checked is not None
        if not _CODE_REVISION_PATTERN.fullmatch(checked):
            raise ValueError("code_revision must match ^[A-Za-z0-9._-]{1,64}$")
        return checked

    @field_validator("source_files", mode="before")
    @classmethod
    def _validate_source_files(cls, value: object) -> object:
        if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
            raise ValueError("source_files must be a non-empty list or tuple")
        return tuple(value)

    @field_validator("code_bundle_sha256", mode="before")
    @classmethod
    def _validate_bundle_sha(cls, value: object) -> str:
        checked = _validate_hex64(
            value, field_name="code_bundle_sha256", optional=False
        )
        assert checked is not None
        return checked

    @model_validator(mode="after")
    def _validate_bundle(self) -> VerifiedCodeIdentity:
        if not self.source_files:
            raise ValueError("source_files must be non-empty")
        paths = [item.path for item in self.source_files]
        if len(paths) != len(set(paths)):
            raise ValueError("source_files paths must be unique")
        if paths != sorted(paths):
            raise ValueError("source_files must be sorted by path")
        expected = _canonical_sha256(
            [item.model_dump(mode="json") for item in self.source_files]
        )
        if self.code_bundle_sha256 != expected:
            raise ValueError("code_bundle_sha256 does not match source_files")
        return self


class SourceRecordDigest(_StrictObservabilityModel):
    delivery_id: str
    topic: str
    partition: int
    offset: int
    key_sha256: str
    value_sha256: str
    headers_sha256: str
    signal_id: uuid.UUID
    semantic_fingerprint: str

    @field_validator("delivery_id", "topic", mode="before")
    @classmethod
    def _validate_strings(cls, value: object, info: ValidationInfo) -> str:
        checked = _validate_identifier(
            value,
            field_name=info.field_name or "field",
            max_length=MAX_IDENTIFIER_LENGTH,
            optional=False,
        )
        assert checked is not None
        return checked

    @field_validator("partition", "offset", mode="before")
    @classmethod
    def _validate_coords(cls, value: object, info: ValidationInfo) -> int:
        checked = _validate_bounded_int(
            value,
            field_name=info.field_name or "coord",
            min_value=0,
            max_value=MAX_UINT64,
            optional=False,
        )
        assert checked is not None
        return checked

    @field_validator(
        "key_sha256",
        "value_sha256",
        "headers_sha256",
        "semantic_fingerprint",
        mode="before",
    )
    @classmethod
    def _validate_hashes(cls, value: object, info: ValidationInfo) -> str:
        checked = _validate_hex64(
            value, field_name=info.field_name or "hash", optional=False
        )
        assert checked is not None
        return checked

    @field_validator("signal_id", mode="before")
    @classmethod
    def _validate_signal_id(cls, value: object, info: ValidationInfo) -> uuid.UUID:
        checked = _validate_uuid_value(
            value, info, field_name="signal_id", optional=False
        )
        assert checked is not None
        return checked


def _source_record_sort_key(item: SourceRecordDigest) -> tuple[str, int, int, str]:
    return (item.topic, item.partition, item.offset, item.delivery_id)


class VerifiedInputIdentity(_StrictObservabilityModel):
    input_kind: Literal[
        "controlled_runtime_plan", "evaluation_package", "standalone_fixture"
    ]
    plan_sha256: str | None = None
    source_record_digests: tuple[SourceRecordDigest, ...] = ()
    input_artifacts: tuple[PortableFileIdentity, ...] = ()
    input_bundle_sha256: str
    package_id: str | None = None
    package_version: str | None = None

    @field_validator("plan_sha256", mode="before")
    @classmethod
    def _validate_plan_sha(cls, value: object) -> str | None:
        return _validate_hex64(value, field_name="plan_sha256", optional=True)

    @field_validator("input_bundle_sha256", mode="before")
    @classmethod
    def _validate_input_bundle_sha(cls, value: object) -> str:
        checked = _validate_hex64(
            value, field_name="input_bundle_sha256", optional=False
        )
        assert checked is not None
        return checked

    @field_validator("package_id", mode="before")
    @classmethod
    def _validate_package_id(cls, value: object) -> str | None:
        return _validate_identifier(
            value,
            field_name="package_id",
            max_length=MAX_IDENTIFIER_LENGTH,
            optional=True,
        )

    @field_validator("package_version", mode="before")
    @classmethod
    def _validate_package_version(cls, value: object) -> str | None:
        return _validate_identifier(
            value,
            field_name="package_version",
            max_length=MAX_VERSION_LENGTH,
            optional=True,
        )

    @field_validator("source_record_digests", "input_artifacts", mode="before")
    @classmethod
    def _validate_tuples(cls, value: object) -> object:
        if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
            raise ValueError("Input digest collections must be lists or tuples")
        return tuple(value)

    @model_validator(mode="after")
    def _validate_input_identity(self) -> VerifiedInputIdentity:
        if (self.package_id is None) != (self.package_version is None):
            raise ValueError(
                "package_id and package_version must both be present or both absent"
            )
        if self.input_kind == "controlled_runtime_plan" and self.plan_sha256 is None:
            raise ValueError("controlled_runtime_plan requires mandatory plan_sha256")
        if self.input_kind == "evaluation_package" and not self.input_artifacts:
            raise ValueError("evaluation_package requires non-empty input_artifacts")
        if (
            self.plan_sha256 is None
            and not self.source_record_digests
            and not self.input_artifacts
        ):
            raise ValueError(
                "VerifiedInputIdentity requires at least one cryptographic input digest"
            )

        rec_keys = [
            _source_record_sort_key(item) for item in self.source_record_digests
        ]
        if len(rec_keys) != len(set(rec_keys)):
            raise ValueError("source_record_digests must be unique")
        if rec_keys != sorted(rec_keys):
            raise ValueError("source_record_digests must be sorted")

        art_paths = [item.path for item in self.input_artifacts]
        if len(art_paths) != len(set(art_paths)):
            raise ValueError("input_artifacts paths must be unique")
        if art_paths != sorted(art_paths):
            raise ValueError("input_artifacts must be sorted by path")

        expected = _canonical_sha256(
            {
                "input_kind": self.input_kind,
                "plan_sha256": self.plan_sha256,
                "source_record_digests": [
                    item.model_dump(mode="json") for item in self.source_record_digests
                ],
                "input_artifacts": [
                    item.model_dump(mode="json") for item in self.input_artifacts
                ],
            }
        )
        if self.input_bundle_sha256 != expected:
            raise ValueError(
                "input_bundle_sha256 does not match verified input digests"
            )
        return self


class VerifiedExecutionPins(_StrictObservabilityModel):
    seed: int
    run_id: uuid.UUID
    scenario_id: str
    scenario_version: str
    reproducibility_key: str
    correlation_policy_version: str
    correlation_config_fingerprint: str
    topology_id: uuid.UUID
    topology_version: str
    topology_snapshot_fingerprint: str
    blast_radius_policy_version: str
    blast_radius_policy_fingerprint: str

    @field_validator("seed", mode="before")
    @classmethod
    def _validate_seed(cls, value: object) -> int:
        checked = _validate_bounded_int(
            value, field_name="seed", min_value=0, max_value=MAX_UINT64, optional=False
        )
        assert checked is not None
        return checked

    @field_validator("run_id", "topology_id", mode="before")
    @classmethod
    def _validate_uuids(cls, value: object, info: ValidationInfo) -> uuid.UUID:
        checked = _validate_uuid_value(
            value, info, field_name=info.field_name or "uuid", optional=False
        )
        assert checked is not None
        return checked

    @field_validator("scenario_id", "topology_version", mode="before")
    @classmethod
    def _validate_id_128(cls, value: object, info: ValidationInfo) -> str:
        checked = _validate_identifier(
            value,
            field_name=info.field_name or "identifier",
            max_length=MAX_IDENTIFIER_LENGTH,
            optional=False,
        )
        assert checked is not None
        return checked

    @field_validator(
        "scenario_version",
        "correlation_policy_version",
        "blast_radius_policy_version",
        mode="before",
    )
    @classmethod
    def _validate_versions(cls, value: object, info: ValidationInfo) -> str:
        checked = _validate_identifier(
            value,
            field_name=info.field_name or "version",
            max_length=MAX_VERSION_LENGTH,
            optional=False,
        )
        assert checked is not None
        return checked

    @field_validator("reproducibility_key", mode="before")
    @classmethod
    def _validate_repro_key(cls, value: object) -> str:
        checked = _validate_identifier(
            value,
            field_name="reproducibility_key",
            max_length=MAX_REPRODUCIBILITY_KEY_LENGTH,
            optional=False,
        )
        assert checked is not None
        return checked

    @field_validator(
        "correlation_config_fingerprint",
        "topology_snapshot_fingerprint",
        "blast_radius_policy_fingerprint",
        mode="before",
    )
    @classmethod
    def _validate_fps(cls, value: object, info: ValidationInfo) -> str:
        checked = _validate_hex64(
            value, field_name=info.field_name or "fingerprint", optional=False
        )
        assert checked is not None
        return checked


class VerifiedDependencyIdentity(_StrictObservabilityModel):
    python_version: str
    platform_system: str
    dependencies: tuple[PinnedDependencyVersion, ...]
    lockfile_identity: PortableFileIdentity | None = None
    dependency_bundle_sha256: str

    @field_validator("python_version", "platform_system", mode="before")
    @classmethod
    def _validate_runtime_strings(cls, value: object, info: ValidationInfo) -> str:
        checked = _validate_identifier(
            value,
            field_name=info.field_name or "runtime",
            max_length=MAX_VERSION_LENGTH,
            optional=False,
        )
        assert checked is not None
        return checked

    @field_validator("dependencies", mode="before")
    @classmethod
    def _validate_dependencies(cls, value: object) -> object:
        if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
            raise ValueError("dependencies must be a non-empty list or tuple")
        return tuple(value)

    @field_validator("dependency_bundle_sha256", mode="before")
    @classmethod
    def _validate_dep_bundle_sha(cls, value: object) -> str:
        checked = _validate_hex64(
            value, field_name="dependency_bundle_sha256", optional=False
        )
        assert checked is not None
        return checked

    @model_validator(mode="after")
    def _validate_dependency_bundle(self) -> VerifiedDependencyIdentity:
        if not self.dependencies:
            raise ValueError("dependencies must be non-empty")
        names = [dep.name for dep in self.dependencies]
        if len(names) != len(set(names)):
            raise ValueError("dependencies names must be unique")
        if names != sorted(names):
            raise ValueError("dependencies must be sorted by name")
        expected = _canonical_sha256(
            {
                "python_version": self.python_version,
                "dependencies": [
                    dep.model_dump(mode="json") for dep in self.dependencies
                ],
                "lockfile_identity": (
                    self.lockfile_identity.model_dump(mode="json")
                    if self.lockfile_identity is not None
                    else None
                ),
            }
        )
        if self.dependency_bundle_sha256 != expected:
            raise ValueError(
                "dependency_bundle_sha256 does not match verified dependency state"
            )
        return self


class SemanticIncidentIdentity(_StrictObservabilityModel):
    tenant_id: uuid.UUID
    incident_id: uuid.UUID
    revision: int
    revision_fingerprint: str
    membership_fingerprint: str
    aggregate_sha256: str

    @field_validator("tenant_id", "incident_id", mode="before")
    @classmethod
    def _validate_uuids(cls, value: object, info: ValidationInfo) -> uuid.UUID:
        checked = _validate_uuid_value(
            value, info, field_name=info.field_name or "uuid", optional=False
        )
        assert checked is not None
        return checked

    @field_validator("revision", mode="before")
    @classmethod
    def _validate_rev(cls, value: object) -> int:
        checked = _validate_bounded_int(
            value,
            field_name="revision",
            min_value=1,
            max_value=MAX_UINT64,
            optional=False,
        )
        assert checked is not None
        return checked

    @field_validator(
        "revision_fingerprint",
        "membership_fingerprint",
        "aggregate_sha256",
        mode="before",
    )
    @classmethod
    def _validate_hashes(cls, value: object, info: ValidationInfo) -> str:
        checked = _validate_hex64(
            value, field_name=info.field_name or "hash", optional=False
        )
        assert checked is not None
        return checked


class SemanticHandoffIdentity(_StrictObservabilityModel):
    incident_id: uuid.UUID
    revision: int
    handoff_id: uuid.UUID
    handoff_fingerprint: str
    blast_context_fingerprint: str

    @field_validator("incident_id", "handoff_id", mode="before")
    @classmethod
    def _validate_uuids(cls, value: object, info: ValidationInfo) -> uuid.UUID:
        checked = _validate_uuid_value(
            value, info, field_name=info.field_name or "uuid", optional=False
        )
        assert checked is not None
        return checked

    @field_validator("revision", mode="before")
    @classmethod
    def _validate_rev(cls, value: object) -> int:
        checked = _validate_bounded_int(
            value,
            field_name="revision",
            min_value=1,
            max_value=MAX_UINT64,
            optional=False,
        )
        assert checked is not None
        return checked

    @field_validator("handoff_fingerprint", "blast_context_fingerprint", mode="before")
    @classmethod
    def _validate_hashes(cls, value: object, info: ValidationInfo) -> str:
        checked = _validate_hex64(
            value, field_name=info.field_name or "hash", optional=False
        )
        assert checked is not None
        return checked


class SemanticPublicationIdentity(_StrictObservabilityModel):
    incident_id: uuid.UUID
    revision: int
    event_id: uuid.UUID
    publication_fingerprint: str
    kafka_key_sha256: str
    kafka_value_sha256: str
    kafka_headers_sha256: str

    @field_validator("incident_id", "event_id", mode="before")
    @classmethod
    def _validate_uuids(cls, value: object, info: ValidationInfo) -> uuid.UUID:
        checked = _validate_uuid_value(
            value, info, field_name=info.field_name or "uuid", optional=False
        )
        assert checked is not None
        return checked

    @field_validator("revision", mode="before")
    @classmethod
    def _validate_rev(cls, value: object) -> int:
        checked = _validate_bounded_int(
            value,
            field_name="revision",
            min_value=1,
            max_value=MAX_UINT64,
            optional=False,
        )
        assert checked is not None
        return checked

    @field_validator(
        "publication_fingerprint",
        "kafka_key_sha256",
        "kafka_value_sha256",
        "kafka_headers_sha256",
        mode="before",
    )
    @classmethod
    def _validate_hashes(cls, value: object, info: ValidationInfo) -> str:
        checked = _validate_hex64(
            value, field_name=info.field_name or "hash", optional=False
        )
        assert checked is not None
        return checked


def _incident_sort_key(item: SemanticIncidentIdentity) -> tuple[str, str, int]:
    return (str(item.tenant_id), str(item.incident_id), item.revision)


def _handoff_sort_key(item: SemanticHandoffIdentity) -> tuple[str, int, str]:
    return (str(item.incident_id), item.revision, str(item.handoff_id))


def _publication_sort_key(item: SemanticPublicationIdentity) -> tuple[str, int, str]:
    return (str(item.incident_id), item.revision, str(item.event_id))


class VerifiedSemanticOutputs(_StrictObservabilityModel):
    incidents: tuple[SemanticIncidentIdentity, ...] = ()
    handoffs: tuple[SemanticHandoffIdentity, ...] = ()
    publications: tuple[SemanticPublicationIdentity, ...] = ()
    evaluation_semantic_sha256: str | None = None
    semantic_bundle_fingerprint: str

    @field_validator("incidents", "handoffs", "publications", mode="before")
    @classmethod
    def _validate_collections(cls, value: object) -> object:
        if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
            raise ValueError("Semantic output collections must be lists or tuples")
        return tuple(value)

    @field_validator("evaluation_semantic_sha256", mode="before")
    @classmethod
    def _validate_eval_sha(cls, value: object) -> str | None:
        return _validate_hex64(
            value, field_name="evaluation_semantic_sha256", optional=True
        )

    @field_validator("semantic_bundle_fingerprint", mode="before")
    @classmethod
    def _validate_bundle_fp(cls, value: object) -> str:
        checked = _validate_hex64(
            value, field_name="semantic_bundle_fingerprint", optional=False
        )
        assert checked is not None
        return checked

    @model_validator(mode="after")
    def _validate_semantic_bundle(self) -> VerifiedSemanticOutputs:
        inc_keys = [_incident_sort_key(i) for i in self.incidents]
        if len(inc_keys) != len(set(inc_keys)) or inc_keys != sorted(inc_keys):
            raise ValueError("incidents must be unique and canonically sorted")
        hof_keys = [_handoff_sort_key(h) for h in self.handoffs]
        if len(hof_keys) != len(set(hof_keys)) or hof_keys != sorted(hof_keys):
            raise ValueError("handoffs must be unique and canonically sorted")
        pub_keys = [_publication_sort_key(p) for p in self.publications]
        if len(pub_keys) != len(set(pub_keys)) or pub_keys != sorted(pub_keys):
            raise ValueError("publications must be unique and canonically sorted")
        expected = _canonical_sha256(
            {
                "incidents": [i.model_dump(mode="json") for i in self.incidents],
                "handoffs": [h.model_dump(mode="json") for h in self.handoffs],
                "publications": [p.model_dump(mode="json") for p in self.publications],
                "evaluation_semantic_sha256": self.evaluation_semantic_sha256,
            }
        )
        if self.semantic_bundle_fingerprint != expected:
            raise ValueError(
                "semantic_bundle_fingerprint does not match canonical semantic outputs"
            )
        return self


class CorrelationReproducibilityLedger(_StrictObservabilityModel):
    """Cryptographically verified reproducibility ledger binding all 5 dimensions."""

    schema_version: Literal["correlation-reproducibility/1.0"] = Field(
        default=SUPPORTED_CORRELATION_REPRODUCIBILITY_SCHEMA_VERSION
    )
    code_identity: VerifiedCodeIdentity
    code_identity_after: VerifiedCodeIdentity
    input_identity: VerifiedInputIdentity
    execution_pins: VerifiedExecutionPins
    dependency_identity: VerifiedDependencyIdentity
    semantic_outputs: VerifiedSemanticOutputs

    @field_validator("schema_version", mode="before")
    @classmethod
    def _validate_schema_version(cls, value: object) -> str:
        if (
            type(value) is not str
            or value != SUPPORTED_CORRELATION_REPRODUCIBILITY_SCHEMA_VERSION
        ):
            raise ValueError("Unsupported correlation reproducibility schema_version")
        return value

    @model_validator(mode="after")
    def _validate_source_invariance(self) -> CorrelationReproducibilityLedger:
        if self.code_identity_after != self.code_identity:
            raise ValueError(
                "Mid-run source mutation detected: code_identity != code_identity_after"
            )
        return self


class ReproducibilityComparisonResult(_StrictObservabilityModel):
    equivalent: bool
    code_matched: bool
    input_matched: bool
    pins_matched: bool
    dependency_matched: bool
    semantic_matched: bool
    platform_checked: bool
    platform_matched: bool
    mismatches: tuple[str, ...] = ()


def capture_verified_code_identity(
    workspace_root: Path,
    relative_paths: Sequence[str],
    *,
    code_revision: str,
    expected_source_hashes: Mapping[str, str] | None = None,
) -> VerifiedCodeIdentity:
    """Reopen executed source files directly from disk and bind their SHA-256 bundle."""
    if not isinstance(workspace_root, Path):
        raise CorrelationReproducibilityError("workspace_root must be a Path")
    if not relative_paths:
        raise CorrelationReproducibilityError("relative_paths must be non-empty")

    normalized = [_validate_relative_posix_path(path) for path in relative_paths]
    if len(normalized) != len(set(normalized)):
        raise CorrelationReproducibilityError("relative_paths must be unique")

    identities: list[PortableFileIdentity] = []
    for rel in sorted(normalized):
        _, raw = _check_regular_non_reparse_file(workspace_root, rel)
        digest = hashlib.sha256(raw).hexdigest()
        if expected_source_hashes is not None:
            if rel not in expected_source_hashes:
                raise CorrelationReproducibilityError(
                    f"Missing expected SHA-256 pin for {rel}"
                )
            if digest != expected_source_hashes[rel].lower():
                raise CorrelationReproducibilityError(
                    f"Source file SHA-256 mismatch for {rel}"
                )
        identities.append(PortableFileIdentity(path=rel, bytes=len(raw), sha256=digest))

    bundle_sha = _canonical_sha256(
        [item.model_dump(mode="json") for item in identities]
    )
    return VerifiedCodeIdentity(
        code_revision=code_revision,
        source_files=tuple(identities),
        code_bundle_sha256=bundle_sha,
    )


def verify_code_identity_unchanged(
    before: VerifiedCodeIdentity, workspace_root: Path
) -> VerifiedCodeIdentity:
    """Re-capture executed source files after a run and fail closed on any drift."""
    after = capture_verified_code_identity(
        workspace_root,
        [item.path for item in before.source_files],
        code_revision=before.code_revision,
    )
    if after != before:
        raise CorrelationReproducibilityError(
            "Mid-run source mutation detected between before and after capture"
        )
    return after


def capture_verified_dependency_identity(
    *,
    package_names: Sequence[str] = DEFAULT_CORRELATION_DEPENDENCY_NAMES,
    lockfile_path: Path | None = None,
    workspace_root: Path | None = None,
) -> VerifiedDependencyIdentity:
    """Capture live Python version, installed package versions, and optional lockfile digest."""
    if not package_names:
        raise CorrelationReproducibilityError("package_names must be non-empty")
    unique_names = sorted({name.strip() for name in package_names if name.strip()})
    if len(unique_names) != len(package_names):
        raise CorrelationReproducibilityError(
            "package_names must be unique non-empty names"
        )

    deps: list[PinnedDependencyVersion] = []
    for name in unique_names:
        try:
            version = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError as exc:
            raise CorrelationReproducibilityError(
                f"Required dependency package not installed: {name}"
            ) from exc
        deps.append(PinnedDependencyVersion(name=name, version=version))

    lockfile_identity: PortableFileIdentity | None = None
    if lockfile_path is not None:
        if not isinstance(lockfile_path, Path):
            raise CorrelationReproducibilityError("lockfile_path must be a Path")
        if workspace_root is not None:
            try:
                rel = lockfile_path.resolve().relative_to(workspace_root.resolve())
            except ValueError as exc:
                raise CorrelationReproducibilityError(
                    "lockfile_path must reside inside workspace_root"
                ) from exc
            rel_posix = _validate_relative_posix_path(rel.as_posix())
            _, raw = _check_regular_non_reparse_file(workspace_root, rel_posix)
        else:
            st = lockfile_path.lstat()
            if (
                lockfile_path.is_symlink()
                or bool(getattr(st, "st_file_attributes", 0) & 0x400)
                or not lockfile_path.is_file()
            ):
                raise CorrelationReproducibilityError(
                    "lockfile_path must be a regular non-reparse file"
                )
            rel_posix = _validate_relative_posix_path(lockfile_path.name)
            raw = lockfile_path.read_bytes()
        lockfile_identity = PortableFileIdentity(
            path=rel_posix,
            bytes=len(raw),
            sha256=hashlib.sha256(raw).hexdigest(),
        )

    python_ver = platform.python_version()
    plat_sys = platform.system() or os.name
    bundle_sha = _canonical_sha256(
        {
            "python_version": python_ver,
            "dependencies": [dep.model_dump(mode="json") for dep in deps],
            "lockfile_identity": (
                lockfile_identity.model_dump(mode="json")
                if lockfile_identity is not None
                else None
            ),
        }
    )
    return VerifiedDependencyIdentity(
        python_version=python_ver,
        platform_system=plat_sys,
        dependencies=tuple(deps),
        lockfile_identity=lockfile_identity,
        dependency_bundle_sha256=bundle_sha,
    )


def build_verified_input_identity(
    *,
    input_kind: Literal[
        "controlled_runtime_plan", "evaluation_package", "standalone_fixture"
    ],
    plan_sha256: str | None = None,
    source_record_digests: Sequence[SourceRecordDigest] = (),
    input_artifacts: Sequence[PortableFileIdentity] = (),
    package_id: str | None = None,
    package_version: str | None = None,
) -> VerifiedInputIdentity:
    """Build a canonical ``VerifiedInputIdentity`` with computed ``input_bundle_sha256``."""
    sorted_records = tuple(sorted(source_record_digests, key=_source_record_sort_key))
    sorted_artifacts = tuple(sorted(input_artifacts, key=lambda item: item.path))
    bundle_sha = _canonical_sha256(
        {
            "input_kind": input_kind,
            "plan_sha256": plan_sha256,
            "source_record_digests": [
                item.model_dump(mode="json") for item in sorted_records
            ],
            "input_artifacts": [
                item.model_dump(mode="json") for item in sorted_artifacts
            ],
        }
    )
    return VerifiedInputIdentity(
        input_kind=input_kind,
        plan_sha256=plan_sha256,
        source_record_digests=sorted_records,
        input_artifacts=sorted_artifacts,
        input_bundle_sha256=bundle_sha,
        package_id=package_id,
        package_version=package_version,
    )


def build_verified_semantic_outputs(
    *,
    incidents: Sequence[SemanticIncidentIdentity] = (),
    handoffs: Sequence[SemanticHandoffIdentity] = (),
    publications: Sequence[SemanticPublicationIdentity] = (),
    evaluation_semantic_sha256: str | None = None,
) -> VerifiedSemanticOutputs:
    """Build canonical ``VerifiedSemanticOutputs`` with computed bundle fingerprint."""
    sorted_incidents = tuple(sorted(incidents, key=_incident_sort_key))
    sorted_handoffs = tuple(sorted(handoffs, key=_handoff_sort_key))
    sorted_publications = tuple(sorted(publications, key=_publication_sort_key))
    bundle_fp = _canonical_sha256(
        {
            "incidents": [i.model_dump(mode="json") for i in sorted_incidents],
            "handoffs": [h.model_dump(mode="json") for h in sorted_handoffs],
            "publications": [p.model_dump(mode="json") for p in sorted_publications],
            "evaluation_semantic_sha256": evaluation_semantic_sha256,
        }
    )
    return VerifiedSemanticOutputs(
        incidents=sorted_incidents,
        handoffs=sorted_handoffs,
        publications=sorted_publications,
        evaluation_semantic_sha256=evaluation_semantic_sha256,
        semantic_bundle_fingerprint=bundle_fp,
    )


def serialize_reproducibility_ledger(
    ledger: CorrelationReproducibilityLedger,
) -> bytes:
    """Serialize a verified reproducibility ledger to canonical UTF-8 JSON bytes."""
    try:
        fresh = _fresh_model(ledger, CorrelationReproducibilityLedger)
        return _canonical_json_bytes(
            fresh.model_dump(mode="json"), MAX_LEDGER_SERIALIZED_BYTES
        )
    except ObservabilityContractError:
        raise
    except Exception as exc:
        raise ObservabilityContractError("Invalid reproducibility ledger") from exc


def deserialize_reproducibility_ledger(
    raw: bytes,
) -> CorrelationReproducibilityLedger:
    """Strictly deserialize a verified reproducibility ledger."""
    payload = _decode_json_object(raw, MAX_LEDGER_SERIALIZED_BYTES)
    try:
        canonical = _canonical_json_bytes(payload, MAX_LEDGER_SERIALIZED_BYTES)
        model = CorrelationReproducibilityLedger.model_validate_json(canonical)
        serialize_reproducibility_ledger(model)
        return model
    except ObservabilityContractError:
        raise
    except Exception as exc:
        raise ObservabilityContractError(
            "Invalid serialized reproducibility ledger"
        ) from exc


def compare_correlation_reproducibility(
    expected: CorrelationReproducibilityLedger,
    candidate: CorrelationReproducibilityLedger,
    *,
    require_same_platform: bool = False,
) -> ReproducibilityComparisonResult:
    """Compare two verified reproducibility ledgers across all five dimensions."""
    if (
        type(expected) is not CorrelationReproducibilityLedger
        or type(candidate) is not CorrelationReproducibilityLedger
    ):
        raise TypeError(
            "expected and candidate must be CorrelationReproducibilityLedger"
        )
    if type(require_same_platform) is not bool:
        raise ValueError("require_same_platform must be a boolean")

    expected = _fresh_model(expected, CorrelationReproducibilityLedger)
    candidate = _fresh_model(candidate, CorrelationReproducibilityLedger)

    mismatches: list[str] = []

    code_matched = (
        expected.code_identity == candidate.code_identity
        and expected.code_identity_after == candidate.code_identity_after
        and expected.code_identity.code_bundle_sha256
        == candidate.code_identity.code_bundle_sha256
    )
    if not code_matched:
        mismatches.append("code_identity")

    input_matched = (
        expected.input_identity.input_kind == candidate.input_identity.input_kind
        and expected.input_identity.plan_sha256 == candidate.input_identity.plan_sha256
        and expected.input_identity.source_record_digests
        == candidate.input_identity.source_record_digests
        and expected.input_identity.input_artifacts
        == candidate.input_identity.input_artifacts
        and expected.input_identity.input_bundle_sha256
        == candidate.input_identity.input_bundle_sha256
    )
    if not input_matched:
        mismatches.append("input_identity")

    pins_matched = expected.execution_pins == candidate.execution_pins
    if not pins_matched:
        mismatches.append("execution_pins")

    platform_matched = (
        expected.dependency_identity.platform_system
        == candidate.dependency_identity.platform_system
    )
    dependency_matched = (
        expected.dependency_identity.python_version
        == candidate.dependency_identity.python_version
        and expected.dependency_identity.dependencies
        == candidate.dependency_identity.dependencies
        and expected.dependency_identity.lockfile_identity
        == candidate.dependency_identity.lockfile_identity
        and expected.dependency_identity.dependency_bundle_sha256
        == candidate.dependency_identity.dependency_bundle_sha256
        and (platform_matched or not require_same_platform)
    )
    if not dependency_matched:
        mismatches.append("dependency_identity")

    semantic_matched = (
        expected.semantic_outputs == candidate.semantic_outputs
        and expected.semantic_outputs.semantic_bundle_fingerprint
        == candidate.semantic_outputs.semantic_bundle_fingerprint
    )
    if not semantic_matched:
        mismatches.append("semantic_outputs")

    equivalent = (
        code_matched
        and input_matched
        and pins_matched
        and dependency_matched
        and semantic_matched
    )
    return ReproducibilityComparisonResult(
        equivalent=equivalent,
        code_matched=code_matched,
        input_matched=input_matched,
        pins_matched=pins_matched,
        dependency_matched=dependency_matched,
        semantic_matched=semantic_matched,
        platform_checked=require_same_platform,
        platform_matched=platform_matched,
        mismatches=tuple(mismatches),
    )


def require_correlation_reproducibility(
    expected: CorrelationReproducibilityLedger,
    candidate: CorrelationReproducibilityLedger,
    *,
    require_same_platform: bool = False,
) -> ReproducibilityComparisonResult:
    """Assert exact five-dimension reproducibility or raise ``CorrelationReproducibilityError``."""
    result = compare_correlation_reproducibility(
        expected, candidate, require_same_platform=require_same_platform
    )
    if not result.equivalent:
        raise CorrelationReproducibilityError(
            f"Reproducibility verification failed across dimensions: {', '.join(result.mismatches)}"
        )
    return result


# ============================================================================
# STANDALONE WRAPPERS OVER FROZEN consumer.py AND handoff.py (C1-07)
# ============================================================================


class InstrumentedAnomalyIntakeProcessor:
    """Standalone observability wrapper over frozen ``AnomalyIntakeProcessor``.

    Preserves SHA-256-pinned ``consumer.py`` unmodified. Emits exactly one
    ``anomaly_intake`` record per ``process()`` call (with ``incident_id=None``
    and ``incident_revision=None`` since incident identity is not yet available
    at intake), and never misattributes downstream handler exceptions to
    ``anomaly_intake``.
    """

    def __init__(
        self,
        dedupe_store: AnomalyDedupeStore,
        downstream: AnomalyDownstreamHandler | DownstreamCallable,
        *,
        observability: CorrelationObservabilityCollector | None = None,
        observability_context: CorrelationObservabilityContext | None = None,
    ) -> None:
        if observability is not None and not isinstance(
            observability, CorrelationObservabilityCollector
        ):
            raise TypeError(
                "observability must be a CorrelationObservabilityCollector or None"
            )
        if observability_context is not None and not isinstance(
            observability_context, CorrelationObservabilityContext
        ):
            raise TypeError(
                "observability_context must be a CorrelationObservabilityContext or None"
            )
        self._dedupe_store = dedupe_store
        self._downstream = downstream
        self._observability = observability
        self._base_context = observability_context

    async def _invoke_user_downstream(
        self, correlation_input: AnomalyCorrelationInput
    ) -> None:
        target = self._downstream
        handle = getattr(target, "handle", None)
        if (
            callable(handle)
            and not isinstance(target, type)
            and hasattr(target, "handle")
        ):
            result = handle(correlation_input)
            if isinstance(result, Awaitable):
                await result
            return
        if callable(target):
            result = target(correlation_input)
            if isinstance(result, Awaitable):
                await result
            return
        raise TypeError("Downstream must be callable or expose an async handle()")

    async def process(self, envelope: TelemetryEnvelope) -> AnomalyIntakeResult:
        if self._observability is None:
            processor = AnomalyIntakeProcessor(
                dedupe_store=self._dedupe_store,
                downstream=self._downstream,
            )
            return await processor.process(envelope)

        started_at = datetime.now(timezone.utc)
        started_mono = time.monotonic()
        intake_context = self._base_context
        downstream_exc_ref: BaseException | None = None
        downstream_started_mono: float | None = None
        downstream_elapsed_seconds = 0.0
        captured_input: AnomalyCorrelationInput | None = None

        async def _guarded_downstream(
            correlation_input: AnomalyCorrelationInput,
        ) -> None:
            nonlocal captured_input, downstream_exc_ref
            nonlocal downstream_started_mono, downstream_elapsed_seconds
            captured_input = correlation_input
            downstream_started_mono = time.monotonic()
            try:
                await self._invoke_user_downstream(correlation_input)
            except BaseException as exc:
                downstream_exc_ref = exc
                raise
            finally:
                downstream_elapsed_seconds = max(
                    0.0, time.monotonic() - downstream_started_mono
                )

        processor = AnomalyIntakeProcessor(
            dedupe_store=self._dedupe_store,
            downstream=_guarded_downstream,
        )
        try:
            result = await processor.process(envelope)
        except BaseException as exc:
            completed_mono = time.monotonic()
            completed_at = max(datetime.now(timezone.utc), started_at)
            # If the exact exception originated from the downstream handler
            # (and dedupe_store.release succeeded), do NOT misattribute it to
            # anomaly_intake: record the completed intake validation as SUCCESS.
            if downstream_exc_ref is not None and exc is downstream_exc_ref:
                intake_elapsed_ms = max(
                    0.0,
                    ((completed_mono - started_mono) - downstream_elapsed_seconds)
                    * 1000.0,
                )
                ctx = _enrich_intake_context(intake_context, captured_input, envelope)
                try:
                    self._observability.record_operation(
                        CorrelationOperationRecord(
                            stage=CorrelationStage.ANOMALY_INTAKE,
                            status=OperationStatus.SUCCESS,
                            started_at=started_at,
                            completed_at=completed_at,
                            latency_ms=intake_elapsed_ms,
                            context=ctx,
                            metrics=StageMetrics(
                                validated_count=1,
                                deduplicated_count=0,
                                quarantined_count=0,
                            ),
                        )
                    )
                except Exception as obs_exc:
                    self._observability._record_sink_exception(obs_exc)
                raise

            # Otherwise the failure belongs to anomaly_intake itself.
            ctx = _enrich_intake_context(intake_context, captured_input, envelope)
            category = classify_correlation_exception(
                CorrelationStage.ANOMALY_INTAKE, exc
            )
            self._observability._record_failure_pair(
                stage=CorrelationStage.ANOMALY_INTAKE,
                category=category,
                started_at=started_at,
                completed_at=completed_at,
                latency_ms=max(0.0, (completed_mono - started_mono) * 1000.0),
                context=ctx,
                exc=exc,
            )
            raise

        completed_mono = time.monotonic()
        completed_at = max(datetime.now(timezone.utc), started_at)
        intake_elapsed_ms = max(
            0.0,
            ((completed_mono - started_mono) - downstream_elapsed_seconds) * 1000.0,
        )
        is_duplicate = result.disposition is AnomalyIntakeDisposition.DUPLICATE
        ctx = _enrich_intake_context(
            intake_context, result.correlation_input or captured_input, envelope
        )
        try:
            self._observability.record_operation(
                CorrelationOperationRecord(
                    stage=CorrelationStage.ANOMALY_INTAKE,
                    status=OperationStatus.SUCCESS,
                    started_at=started_at,
                    completed_at=completed_at,
                    latency_ms=intake_elapsed_ms,
                    context=ctx,
                    metrics=StageMetrics(
                        validated_count=0 if is_duplicate else 1,
                        deduplicated_count=1 if is_duplicate else 0,
                        quarantined_count=0,
                    ),
                )
            )
        except Exception as obs_exc:
            self._observability._record_sink_exception(obs_exc)
        return result

    async def handle(self, envelope: TelemetryEnvelope) -> None:
        await self.process(envelope)


def _enrich_intake_context(
    base: CorrelationObservabilityContext | None,
    correlation_input: AnomalyCorrelationInput | None,
    envelope: Any,
) -> CorrelationObservabilityContext | None:
    """Populate available intake provenance while keeping incident_id/revision absent."""
    try:
        updates: dict[str, Any] = {}
        if base is None or base.execution_mode is None:
            updates["execution_mode"] = ExecutionMode.STANDALONE
        if correlation_input is not None:
            sig = correlation_input.signal
            lin = correlation_input.lineage
            updates.update(
                tenant_id=sig.tenant_id,
                environment=sig.environment,
                run_id=lin.run_id,
                scenario_id=lin.scenario_id,
                scenario_version=lin.scenario_version,
                seed=lin.seed,
                reproducibility_key=lin.reproducibility_key,
                signal_id=sig.signal_id,
                signal_fingerprint=lin.semantic_fingerprint,
            )
        elif isinstance(envelope, TelemetryEnvelope):
            event = getattr(envelope, "event", None)
            if event is not None:
                tenant_id = getattr(event, "tenant_id", None)
                environment = getattr(event, "environment", None)
                if isinstance(tenant_id, uuid.UUID):
                    updates["tenant_id"] = tenant_id
                if (
                    type(environment) is str
                    and environment.strip() == environment
                    and environment
                ):
                    updates["environment"] = environment
        return merge_observability_context(base, **updates)
    except Exception:
        # Provenance is evidence: never replace a business result or exception.
        return None


def _enrich_handoff_context(
    base: CorrelationObservabilityContext | None,
    *,
    incident: Any = None,
    expected_topology: Any = None,
    snapshot: TopologySnapshot | None = None,
    handoff: Phase5InvestigationHandoff | None = None,
) -> CorrelationObservabilityContext | None:
    try:
        updates: dict[str, Any] = {}
        if base is None or base.execution_mode is None:
            updates["execution_mode"] = ExecutionMode.STANDALONE
        if isinstance(incident, IncidentAggregate):
            updates.update(
                tenant_id=incident.tenant_id,
                environment=incident.environment,
                incident_id=incident.incident_id,
                incident_revision=incident.revision,
            )
        if isinstance(expected_topology, TopologySnapshotReference):
            updates.update(
                topology_id=expected_topology.topology_id,
                topology_version=expected_topology.topology_version,
                topology_snapshot_fingerprint=expected_topology.snapshot_fingerprint,
            )
        if isinstance(snapshot, TopologySnapshot):
            updates.update(
                topology_id=snapshot.version.topology_id,
                topology_version=snapshot.version.topology_version,
                topology_snapshot_fingerprint=snapshot.snapshot_fingerprint,
            )
        if isinstance(handoff, Phase5InvestigationHandoff):
            updates["semantic_fingerprint"] = handoff.handoff_fingerprint
        return merge_observability_context(base, **updates)
    except Exception:
        # Provenance is evidence: never replace a business result or exception.
        return None


def observe_build_phase5_handoff(
    *,
    incident: IncidentAggregate,
    snapshot: TopologySnapshot,
    expected_topology: TopologySnapshotReference,
    policy: BlastRadiusPolicy,
    as_of: datetime,
    observability: CorrelationObservabilityCollector | None = None,
    observability_context: CorrelationObservabilityContext | None = None,
) -> Phase5InvestigationHandoff:
    """Standalone wrapper over frozen ``build_phase5_handoff`` (OBS-FIX-09A).

    Emits exactly 1 ``blast_radius`` record and 0 ``topology_snapshot`` records
    (snapshot is caller-supplied). Keeps ``handoff.py`` 100% unmodified.
    """
    if observability is None:
        return build_phase5_handoff(
            incident=incident,
            snapshot=snapshot,
            expected_topology=expected_topology,
            policy=policy,
            as_of=as_of,
        )
    if not isinstance(observability, CorrelationObservabilityCollector):
        raise TypeError(
            "observability must be a CorrelationObservabilityCollector or None"
        )
    if observability_context is not None and not isinstance(
        observability_context, CorrelationObservabilityContext
    ):
        raise TypeError(
            "observability_context must be a CorrelationObservabilityContext or None"
        )

    started_at = datetime.now(timezone.utc)
    started_mono = time.monotonic()
    try:
        handoff = build_phase5_handoff(
            incident=incident,
            snapshot=snapshot,
            expected_topology=expected_topology,
            policy=policy,
            as_of=as_of,
        )
    except Exception as exc:
        completed_mono = time.monotonic()
        completed_at = max(datetime.now(timezone.utc), started_at)
        ctx = _enrich_handoff_context(
            observability_context,
            incident=incident,
            expected_topology=expected_topology,
            snapshot=snapshot,
        )
        category = classify_correlation_exception(CorrelationStage.BLAST_RADIUS, exc)
        observability._record_failure_pair(
            stage=CorrelationStage.BLAST_RADIUS,
            category=category,
            started_at=started_at,
            completed_at=completed_at,
            latency_ms=max(0.0, (completed_mono - started_mono) * 1000.0),
            context=ctx,
            exc=exc,
        )
        raise

    completed_mono = time.monotonic()
    completed_at = max(datetime.now(timezone.utc), started_at)
    ctx = _enrich_handoff_context(
        observability_context,
        incident=incident,
        expected_topology=expected_topology,
        snapshot=snapshot,
        handoff=handoff,
    )
    tc = handoff.topology_context
    try:
        observability.record_operation(
            CorrelationOperationRecord(
                stage=CorrelationStage.BLAST_RADIUS,
                status=OperationStatus.SUCCESS,
                started_at=started_at,
                completed_at=completed_at,
                latency_ms=max(0.0, (completed_mono - started_mono) * 1000.0),
                context=ctx,
                metrics=StageMetrics(
                    member_service_count=len(tc.member_services),
                    reachable_service_count=len(tc.reachable_services),
                    path_count=len(tc.paths),
                    truncated=tc.truncated,
                ),
            )
        )
    except Exception as obs_exc:
        observability._record_sink_exception(obs_exc)
    return handoff


async def observe_prepare_phase5_handoff(
    *,
    incident: IncidentAggregate,
    provider: CanonicalTopologyProvider | Neo4jTopologyProvider,
    expected_topology: TopologySnapshotReference,
    policy: BlastRadiusPolicy,
    as_of: datetime,
    observability: CorrelationObservabilityCollector | None = None,
    observability_context: CorrelationObservabilityContext | None = None,
) -> Phase5InvestigationHandoff:
    """Standalone wrapper over frozen ``prepare_phase5_handoff`` (OBS-FIX-09B..09E).

    Uses a fresh per-call non-mutating exact-type single-shot proxy
    (``object.__new__(type(provider))``) so frozen ``handoff.py`` stays byte-identical,
    caller's provider instance is never mutated, ``HandoffProvenance`` matches
    identically, and ``topology_snapshot`` and ``blast_radius`` are measured
    separately with non-overlapping latencies.
    """
    if observability is None:
        return await prepare_phase5_handoff(
            incident=incident,
            provider=provider,
            expected_topology=expected_topology,
            policy=policy,
            as_of=as_of,
        )
    if not isinstance(observability, CorrelationObservabilityCollector):
        raise TypeError(
            "observability must be a CorrelationObservabilityCollector or None"
        )
    if observability_context is not None and not isinstance(
        observability_context, CorrelationObservabilityContext
    ):
        raise TypeError(
            "observability_context must be a CorrelationObservabilityContext or None"
        )

    call_started_at = datetime.now(timezone.utc)
    call_started_mono = time.monotonic()

    fetch_called = False
    fetch_succeeded = False
    fetch_failed = False
    fetch_completed_at: datetime | None = None
    fetch_completed_mono: float | None = None
    fetched_snapshot: TopologySnapshot | None = None

    dispatch_provider: Any = provider
    if type(provider) in (CanonicalTopologyProvider, Neo4jTopologyProvider):
        proxy = object.__new__(type(provider))

        async def _single_shot_get_snapshot(
            *, expected_version: str | None = None
        ) -> TopologySnapshot:
            nonlocal fetch_called, fetch_succeeded, fetch_failed
            nonlocal fetch_completed_at, fetch_completed_mono, fetched_snapshot
            if fetch_called:
                raise RuntimeError("Single-shot topology proxy invoked more than once")
            fetch_called = True
            fetch_started_at = datetime.now(timezone.utc)
            fetch_started_mono = time.monotonic()
            try:
                snapshot = await provider.get_snapshot(
                    expected_version=expected_version
                )
            except BaseException as fetch_exc:
                fetch_failed = True
                fetch_end_mono = time.monotonic()
                fetch_end_at = max(datetime.now(timezone.utc), fetch_started_at)
                topo_ctx = _enrich_handoff_context(
                    observability_context,
                    incident=incident,
                    expected_topology=expected_topology,
                )
                observability._record_failure_pair(
                    stage=CorrelationStage.TOPOLOGY_SNAPSHOT,
                    category=CorrelationFailureCategory.TOPOLOGY_FAILURE,
                    started_at=fetch_started_at,
                    completed_at=fetch_end_at,
                    latency_ms=max(0.0, (fetch_end_mono - fetch_started_mono) * 1000.0),
                    context=topo_ctx,
                    exc=fetch_exc,
                )
                raise

            fetch_succeeded = True
            fetched_snapshot = snapshot
            fetch_completed_mono = time.monotonic()
            fetch_completed_at = max(datetime.now(timezone.utc), fetch_started_at)
            topo_ctx = _enrich_handoff_context(
                observability_context,
                incident=incident,
                expected_topology=expected_topology,
                snapshot=snapshot,
            )
            try:
                observability.record_operation(
                    CorrelationOperationRecord(
                        stage=CorrelationStage.TOPOLOGY_SNAPSHOT,
                        status=OperationStatus.SUCCESS,
                        started_at=fetch_started_at,
                        completed_at=fetch_completed_at,
                        latency_ms=max(
                            0.0, (fetch_completed_mono - fetch_started_mono) * 1000.0
                        ),
                        context=topo_ctx,
                        metrics=StageMetrics(
                            node_count=len(snapshot.nodes),
                            edge_count=len(snapshot.edges),
                        ),
                    )
                )
            except Exception as obs_exc:
                observability._record_sink_exception(obs_exc)
            return snapshot

        proxy.get_snapshot = _single_shot_get_snapshot  # type: ignore[method-assign]
        dispatch_provider = proxy

    try:
        handoff = await prepare_phase5_handoff(
            incident=incident,
            provider=dispatch_provider,
            expected_topology=expected_topology,
            policy=policy,
            as_of=as_of,
        )
    except Exception as exc:
        completed_mono = time.monotonic()
        if fetch_failed:
            # OBS-FIX-09C: provider fetch failed -> 1 topology_snapshot FAILURE,
            # 0 blast_radius records. Propagate Phase5HandoffContractError intact.
            raise
        if fetch_succeeded:
            # OBS-FIX-09D: fetch succeeded (1 topology_snapshot SUCCESS already
            # emitted); downstream blast_radius/handoff assembly failed.
            assert fetch_completed_at is not None and fetch_completed_mono is not None
            blast_started_at = fetch_completed_at
            blast_completed_at = max(datetime.now(timezone.utc), blast_started_at)
            blast_latency_ms = max(
                0.0, (completed_mono - fetch_completed_mono) * 1000.0
            )
        else:
            # OBS-FIX-09E: pre-fetch input validation failed before provider
            # dispatch -> 0 topology_snapshot records, 1 blast_radius FAILURE.
            blast_started_at = call_started_at
            blast_completed_at = max(datetime.now(timezone.utc), blast_started_at)
            blast_latency_ms = max(0.0, (completed_mono - call_started_mono) * 1000.0)

        blast_ctx = _enrich_handoff_context(
            observability_context,
            incident=incident,
            expected_topology=expected_topology,
            snapshot=fetched_snapshot,
        )
        category = classify_correlation_exception(CorrelationStage.BLAST_RADIUS, exc)
        observability._record_failure_pair(
            stage=CorrelationStage.BLAST_RADIUS,
            category=category,
            started_at=blast_started_at,
            completed_at=blast_completed_at,
            latency_ms=blast_latency_ms,
            context=blast_ctx,
            exc=exc,
        )
        raise

    # OBS-FIX-09B: fetch succeeded (1 topology_snapshot SUCCESS already emitted)
    # and post-fetch blast_radius + handoff assembly succeeded.
    completed_mono = time.monotonic()
    assert fetch_completed_at is not None and fetch_completed_mono is not None
    blast_completed_at = max(datetime.now(timezone.utc), fetch_completed_at)
    blast_latency_ms = max(0.0, (completed_mono - fetch_completed_mono) * 1000.0)
    blast_ctx = _enrich_handoff_context(
        observability_context,
        incident=incident,
        expected_topology=expected_topology,
        snapshot=fetched_snapshot,
        handoff=handoff,
    )
    tc = handoff.topology_context
    try:
        observability.record_operation(
            CorrelationOperationRecord(
                stage=CorrelationStage.BLAST_RADIUS,
                status=OperationStatus.SUCCESS,
                started_at=fetch_completed_at,
                completed_at=blast_completed_at,
                latency_ms=blast_latency_ms,
                context=blast_ctx,
                metrics=StageMetrics(
                    member_service_count=len(tc.member_services),
                    reachable_service_count=len(tc.reachable_services),
                    path_count=len(tc.paths),
                    truncated=tc.truncated,
                ),
            )
        )
    except Exception as obs_exc:
        observability._record_sink_exception(obs_exc)
    return handoff


# ============================================================================
# EXPLICIT PUBLIC EXPORTS
# ============================================================================

__all__ = [
    "DEFAULT_CORRELATION_DEPENDENCY_NAMES",
    "DEFAULT_MAX_CONCURRENT_ASYNC_DELIVERIES",
    "DEFAULT_MAX_FAILURE_RECORDS",
    "DEFAULT_MAX_OPERATION_RECORDS",
    "DEFAULT_MAX_PENDING_ASYNC_DELIVERIES",
    "DEFAULT_MAX_PENDING_SYNC_DELIVERIES",
    "DEFAULT_MAX_UNRESOLVED_ASYNC_TASKS",
    "DEFAULT_SHUTDOWN_TIMEOUT_SECONDS",
    "DEFAULT_SINK_TIMEOUT_SECONDS",
    "DEFAULT_SYNC_STUCK_THRESHOLD_SECONDS",
    "EXCLUDED_VOLATILE_REPRODUCIBILITY_FIELDS",
    "FAILURE_CATEGORY_ALLOWED_STAGES",
    "FINGERPRINT_LENGTH",
    "MAX_ATTEMPT_NUMBER",
    "MAX_CORRELATION_ID_LENGTH",
    "MAX_FAILURE_MESSAGE_LENGTH",
    "MAX_FAILURE_TYPE_LENGTH",
    "MAX_IDENTIFIER_LENGTH",
    "MAX_LEDGER_SERIALIZED_BYTES",
    "MAX_MAX_CONCURRENT_ASYNC_DELIVERIES",
    "MAX_MAX_FAILURE_RECORDS",
    "MAX_MAX_OPERATION_RECORDS",
    "MAX_MAX_PENDING_ASYNC_DELIVERIES",
    "MAX_MAX_PENDING_SYNC_DELIVERIES",
    "MAX_MAX_UNRESOLVED_ASYNC_TASKS",
    "MAX_RECORD_SERIALIZED_BYTES",
    "MAX_REPRODUCIBILITY_KEY_LENGTH",
    "MAX_SHUTDOWN_TIMEOUT_SECONDS",
    "MAX_SINK_TIMEOUT_SECONDS",
    "MAX_SYNC_STUCK_THRESHOLD_SECONDS",
    "MAX_VERSION_LENGTH",
    "MIN_ATTEMPT_NUMBER",
    "MIN_MAX_CONCURRENT_ASYNC_DELIVERIES",
    "MIN_MAX_FAILURE_RECORDS",
    "MIN_MAX_OPERATION_RECORDS",
    "MIN_MAX_PENDING_ASYNC_DELIVERIES",
    "MIN_MAX_PENDING_SYNC_DELIVERIES",
    "MIN_MAX_UNRESOLVED_ASYNC_TASKS",
    "MIN_SHUTDOWN_TIMEOUT_SECONDS",
    "MIN_SINK_TIMEOUT_SECONDS",
    "MIN_SYNC_STUCK_THRESHOLD_SECONDS",
    "SAFE_FAILURE_MESSAGE_FALLBACK",
    "SAFE_FAILURE_TYPE_FALLBACK",
    "STAGE_ALLOWED_FAILURE_CATEGORIES",
    "SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION",
    "SUPPORTED_CORRELATION_REPRODUCIBILITY_SCHEMA_VERSION",
    "AsyncObservabilitySink",
    "CorrelationFailureCategory",
    "CorrelationFailureRecord",
    "CorrelationObservabilityCollector",
    "CorrelationObservabilityContext",
    "CorrelationObservabilityHealth",
    "CorrelationObservabilitySummary",
    "CorrelationOperationRecord",
    "CorrelationReproducibilityError",
    "CorrelationReproducibilityLedger",
    "CorrelationStage",
    "ExecutionMode",
    "InstrumentedAnomalyIntakeProcessor",
    "ObservabilityContractError",
    "ObservabilityShutdownReport",
    "OperationStatus",
    "PinnedDependencyVersion",
    "PortableFileIdentity",
    "ReproducibilityComparisonResult",
    "SemanticHandoffIdentity",
    "SemanticIncidentIdentity",
    "SemanticPublicationIdentity",
    "SourceRecordDigest",
    "StageMetrics",
    "StructlogObservabilitySink",
    "SyncObservabilitySink",
    "VerifiedCodeIdentity",
    "VerifiedDependencyIdentity",
    "VerifiedExecutionPins",
    "VerifiedInputIdentity",
    "VerifiedSemanticOutputs",
    "build_verified_input_identity",
    "build_verified_semantic_outputs",
    "capture_verified_code_identity",
    "capture_verified_dependency_identity",
    "check_correlation_observability_readiness",
    "classify_correlation_exception",
    "compare_correlation_reproducibility",
    "deserialize_failure_record",
    "deserialize_observability_context",
    "deserialize_operation_record",
    "deserialize_reproducibility_ledger",
    "merge_observability_context",
    "observe_build_phase5_handoff",
    "observe_prepare_phase5_handoff",
    "require_correlation_reproducibility",
    "safe_exception_message",
    "safe_exception_type",
    "sanitize_failure_message",
    "sanitize_failure_type",
    "serialize_failure_record",
    "serialize_observability_context",
    "serialize_operation_record",
    "serialize_reproducibility_ledger",
    "verify_code_identity_unchanged",
]
