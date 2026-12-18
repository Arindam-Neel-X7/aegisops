"""Task 5.4-M1 / 5.4-L1 — Bounded read-only RCA telemetry readers and normalization.

Implements:
- Task 5.4-M1: RCA metrics-reading boundary against VictoriaMetrics using
  read-only form-encoded ``POST /api/v1/export``;
- Task 5.4-L1: RCA OpenSearch logs and operational-change reading boundary using
  read-only ``POST /<alias>/_search``, reusing approved ``build_evidence_dsl``
  and ``parse_evidence_response`` while injecting mandatory server-side
  ``tenant_id``, ``environment``, ``terms(service)``, ``event_type``,
  ``range(event_time)``, and ``payload.marker="deployment_changed"`` predicates,
  applying ``project_evidence_record`` truth-boundary projection and redaction
  rules (``RED-01``..``RED-08``), normalizing allowlisted log signatures and
  genuine operational deployment records into ``EvidenceItem``s, and keeping
  the optional ``opensearch_changes`` provider disabled whenever policy disables
  it.

Shared controls across both readers:
- Pre-dispatch enforcement of tenant, environment, approved service scope,
  inclusive UTC time window, and validated RCA policy;
- Strict pre-dispatch request accounting with monotonic deadlines, zero
  automatic retries, and zero cross-provider slot borrowing;
- Streaming 64 KiB chunk reading with 2 MiB byte-limit abort BEFORE full
  response allocation or JSON parsing, plus strict row-cap enforcement;
- Deterministic pagination/batching, canonical sorting, exact deduplication for
  identical duplicate ``event_id`` records, and fail-closed rejection of
  conflicting duplicates, foreign scope, out-of-window timestamps, malformed
  payloads, unsorted wire hits, and undeclared/truth fields;
- Deterministic watermark freshness enforcement against ``reference_last_seen_at``
  (zero ``datetime.now()``) and caller-owned ``httpx.AsyncClient`` preservation.

No cross-provider ``RCAContextSnapshot`` assembly (Task 5.4-S1), candidate
generation, scoring, or writes occur in this module.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
import time
from collections.abc import AsyncGenerator, Callable, Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Annotated, Any, Literal, TypeVar, cast
from urllib.parse import urlparse
from uuid import NAMESPACE_DNS, UUID, uuid5

import httpx
from pydantic import Field, field_validator, model_validator

from app.core.config import settings
from app.correlation.blast_radius import _canonical_bytes, _fresh
from app.rca.config import (
    RCAPolicyConfig,
    RCAProviderId,
    SymptomCategory,
    compute_policy_fingerprint,
    contains_unsafe_rca_text,
    compute_redacted_provenance_fingerprint,
    validate_rca_policy_before_dispatch,
)
from app.rca.context import (
    MAX_ELIGIBLE_QUERY_SERVICES,
    AdmittedGraphContext,
    RCAContextAssemblyError,
    RCAContextLimitError,
    ServiceIdentityMapping,
    _validate_budget_seconds,
)
from app.rca.errors import RCAContractError, RCALimitError
from app.rca.models import (
    MAX_CONTEXT_BYTES,
    UTC,
    CanonicalUUID,
    Contract,
    EvidenceItem,
    FailureCode,
    Identifier,
    MissingReason,
    ProviderCoverage,
    RCAFailure,
)
from app.rca.truth_boundary import (
    ProjectedOperationalChange,
    ProjectedRuntimeLog,
    ProjectedRuntimeMetric,
    QuarantinedControlMarker,
    _reject_masquerade_token,
    project_evidence_record,
    project_metric_sample,
)

if TYPE_CHECKING:
    from app.rca.observability import RCAObserver
    from app.rca.observability_contracts import RCAObservationProvenance
from app.simulator.interfaces import ServiceType
from app.telemetry.persistence.search import EVIDENCE_ALIAS
from app.telemetry.query.errors import QueryResponseValidationError
from app.telemetry.query.evidence import build_evidence_dsl, parse_evidence_response
from app.telemetry.query.metrics import escape_label_value
from app.telemetry.query.models import (
    METRIC_NAME_REGEX,
    EvidenceQuery,
    EvidenceRecord,
    MetricSample,
)
from app.telemetry.schemas import EventType
from app.telemetry.transport.serialization import MAX_UINT64

SUPPORTED_METRIC_READ_SCHEMA_VERSION: Literal["rca-metric-read/1.0"] = (
    "rca-metric-read/1.0"
)
SUPPORTED_EVIDENCE_READ_SCHEMA_VERSION: Literal["rca-evidence-read/1.0"] = (
    "rca-evidence-read/1.0"
)
EVIDENCE_NAMESPACE: UUID = uuid5(NAMESPACE_DNS, "aegisops.rca.evidence/v1")
VICTORIAMETRICS_SOURCE_VERSION: Literal["victoriametrics/v1"] = "victoriametrics/v1"
OPENSEARCH_LOGS_SOURCE_VERSION: Literal["opensearch-logs/v1"] = "opensearch-logs/v1"
OPENSEARCH_CHANGES_SOURCE_VERSION: Literal["opensearch-changes/v1"] = (
    "opensearch-changes/v1"
)
WATERMARK_HEADER_NAME: str = "X-Aegis-Provider-Watermark"
_UNSET = object()
_EvidenceProjection = TypeVar(
    "_EvidenceProjection", ProjectedRuntimeLog, ProjectedOperationalChange
)

METRIC_STATE_BATCH_A: tuple[str, ...] = (
    "simulated_connection_pool_used",
    "simulated_cpu_utilization_pct",
    "simulated_effective_latency_ms",
    "simulated_memory_utilization_pct",
)
METRIC_STATE_BATCH_B: tuple[str, ...] = (
    "simulated_error_rate",
    "simulated_is_available",
    "simulated_is_crashed",
    "simulated_network_reachable",
    "simulated_timeout_rate",
)
METRIC_REQUEST_BATCH_COUNT: tuple[str, ...] = ("http_requests_total",)
METRIC_REQUEST_BATCH_DURATION: tuple[str, ...] = ("http_request_duration_ms",)

APPROVED_RCA_METRIC_NAMES: tuple[str, ...] = tuple(
    sorted(
        (
            *METRIC_STATE_BATCH_A,
            *METRIC_STATE_BATCH_B,
            *METRIC_REQUEST_BATCH_COUNT,
            *METRIC_REQUEST_BATCH_DURATION,
        )
    )
)
_APPROVED_RCA_METRIC_SET: frozenset[str] = frozenset(APPROVED_RCA_METRIC_NAMES)

# Exact Phase 2 VictoriaMetrics persistence label schema (app/telemetry/persistence/metrics.py).
# Wire-only ingestion labels (seed, scenario_id, run_id) are stripped by project_metric_sample.
REQUIRED_METRIC_WIRE_LABELS: frozenset[str] = frozenset(
    {
        "__name__",
        "service",
        "tenant_id",
        "environment",
        "run_id",
        "seed",
        "event_id",
    }
)
ALLOWED_METRIC_WIRE_LABELS: frozenset[str] = REQUIRED_METRIC_WIRE_LABELS | frozenset(
    {
        "scenario_id",
        "status_code",
        "outcome",
    }
)
_EXPORT_OBJECT_KEYS: frozenset[str] = frozenset({"metric", "values", "timestamps"})
_UINT_REGEX = re.compile(r"^[0-9]+$")
_TRANSIENT_HTTP_STATUSES: frozenset[int] = frozenset({408, 429, 500, 502, 503, 504})


def _ordered_unique(
    values: tuple[Any, ...], key: Callable[[Any], Any] = str
) -> tuple[Any, ...]:
    keys = [key(v) for v in values]
    if len(keys) != len(set(keys)):
        raise ValueError("Duplicate canonical key in RCA adapter collection")
    return tuple(sorted(values, key=key))


def _format_utc_z(dt: datetime) -> str:
    """Format timezone-aware UTC datetime as canonical RFC3339 Z string."""
    if not isinstance(dt, datetime) or dt.utcoffset() != timedelta(0):
        raise ValueError("Timezone-aware UTC datetime required")
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_watermark_header(raw_value: str) -> datetime:
    """Strictly parse X-Aegis-Provider-Watermark as timezone-aware UTC."""
    if type(raw_value) is not str:  # noqa: E721
        raise QueryResponseValidationError("Watermark header must be a string")
    if not raw_value or raw_value != raw_value.strip():
        raise QueryResponseValidationError(
            "Watermark header cannot be empty or contain surrounding whitespace"
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_value):
        raise QueryResponseValidationError(
            "Watermark header contains control characters"
        )
    if "T" not in raw_value and "t" not in raw_value:
        raise QueryResponseValidationError(
            "Watermark header must be an ISO-8601 UTC timestamp"
        )
    normalized = (
        f"{raw_value[:-1]}+00:00" if raw_value.endswith(("Z", "z")) else raw_value
    )
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise QueryResponseValidationError(
            f"Malformed watermark timestamp header: {exc}"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise QueryResponseValidationError(
            "Watermark timestamp header must be timezone-aware UTC"
        )
    return parsed.astimezone(timezone.utc)


def _reject_json_constant(token: str) -> Any:
    raise QueryResponseValidationError(f"Non-finite JSON constant rejected: {token}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise QueryResponseValidationError(
                f"Duplicate JSON object key rejected: {key!r}"
            )
        obj[key] = value
    return obj


def _ms_to_utc(ts_ms: Any) -> datetime:
    """Convert exact integer epoch milliseconds to UTC datetime without float drift."""
    if type(ts_ms) is not int:  # noqa: E721
        raise QueryResponseValidationError(
            f"VictoriaMetrics export timestamp must be integer epoch milliseconds, got {type(ts_ms).__name__}"
        )
    sec, ms = divmod(ts_ms, 1000)
    try:
        return datetime.fromtimestamp(sec, tz=timezone.utc) + timedelta(milliseconds=ms)
    except (OverflowError, OSError, ValueError) as exc:
        raise QueryResponseValidationError(
            f"Out-of-range VictoriaMetrics export timestamp: {ts_ms}"
        ) from exc


class ProviderWatermarkInput(Contract):
    """Caller-supplied deterministic provider watermark metadata (0 extra HTTP calls)."""

    provider: RCAProviderId
    watermark_at: UTC | None = None


class ProviderRequestAccounting(Contract):
    """Immutable per-provider operational request, row, byte, and timing accounting."""

    provider: RCAProviderId
    requests_charged: Annotated[int, Field(strict=True, ge=0)]
    requests_dispatched: Annotated[int, Field(strict=True, ge=0)]
    batches_planned: Annotated[int, Field(strict=True, ge=0)]
    batches_completed: Annotated[int, Field(strict=True, ge=0)]
    raw_samples_parsed: Annotated[int, Field(strict=True, ge=0)]
    unique_samples_retained: Annotated[int, Field(strict=True, ge=0)]
    duplicate_samples_deduped: Annotated[int, Field(strict=True, ge=0)]
    total_bytes_read: Annotated[int, Field(strict=True, ge=0)]
    max_single_response_bytes: Annotated[int, Field(strict=True, ge=0)]
    elapsed_ns: Annotated[int, Field(strict=True, ge=0)]

    @model_validator(mode="after")
    def _reconcile_counts(self) -> ProviderRequestAccounting:
        if self.requests_dispatched > self.requests_charged:
            raise ValueError("requests_dispatched cannot exceed requests_charged")
        if self.batches_completed > self.batches_planned:
            raise ValueError("batches_completed cannot exceed batches_planned")
        if self.max_single_response_bytes > self.total_bytes_read:
            raise ValueError("max_single_response_bytes cannot exceed total_bytes_read")
        if self.unique_samples_retained > self.raw_samples_parsed:
            raise ValueError("unique_samples_retained cannot exceed raw_samples_parsed")
        if self.duplicate_samples_deduped > self.raw_samples_parsed:
            raise ValueError(
                "duplicate_samples_deduped cannot exceed raw_samples_parsed"
            )
        return self


class ScopedMetricReadRequest(Contract):
    """Strict pre-dispatch scoped request for bounded VictoriaMetrics export reading."""

    tenant_id: CanonicalUUID
    environment: Identifier
    eligible_service_names: Annotated[
        tuple[Identifier, ...],
        Field(min_length=1, max_length=MAX_ELIGIBLE_QUERY_SERVICES),
    ]
    window_start: UTC
    effective_window_end: UTC
    reference_last_seen_at: UTC
    policy: RCAPolicyConfig
    metric_names: Annotated[
        tuple[Identifier, ...], Field(min_length=1, max_length=64)
    ] = APPROVED_RCA_METRIC_NAMES
    watermark_input: ProviderWatermarkInput | None = None

    @field_validator("eligible_service_names")
    @classmethod
    def _sort_services(cls, value: tuple[Identifier, ...]) -> tuple[Identifier, ...]:
        return _ordered_unique(value)

    @field_validator("metric_names")
    @classmethod
    def _validate_metric_names(
        cls, value: tuple[Identifier, ...]
    ) -> tuple[Identifier, ...]:
        ordered = _ordered_unique(value)
        for name in ordered:
            if (
                not METRIC_NAME_REGEX.match(name)
                or name not in _APPROVED_RCA_METRIC_SET
            ):
                raise ValueError(
                    f"Metric name {name!r} is outside the approved RCA metric allowlist"
                )
        return ordered

    @model_validator(mode="after")
    def _validate_scope_and_window(self) -> ScopedMetricReadRequest:
        if self.window_start > self.effective_window_end:
            raise ValueError("window_start cannot exceed effective_window_end")
        if (
            self.reference_last_seen_at < self.window_start
            or self.reference_last_seen_at > self.effective_window_end
        ):
            raise ValueError(
                "reference_last_seen_at must lie within [window_start, effective_window_end]"
            )
        max_window_end = self.reference_last_seen_at + timedelta(
            seconds=self.policy.window.lookahead_seconds
        )
        if self.effective_window_end > max_window_end:
            raise ValueError(
                "effective_window_end exceeds reference_last_seen_at + policy.window.lookahead_seconds"
            )
        if (
            self.watermark_input is not None
            and self.watermark_input.provider != RCAProviderId.VICTORIAMETRICS
        ):
            raise ValueError(
                "watermark_input.provider must be 'victoriametrics' for metric reads"
            )
        return self

    @classmethod
    def from_admitted_context(
        cls,
        admitted: AdmittedGraphContext,
        *,
        watermark_input: ProviderWatermarkInput | None = None,
        metric_names: tuple[str, ...] | None = None,
    ) -> ScopedMetricReadRequest:
        """Build a validated metric read request directly from an AdmittedGraphContext."""
        try:
            if type(admitted) is not AdmittedGraphContext:
                raise ValueError("AdmittedGraphContext instance required")
            fresh_admitted = _fresh(admitted, AdmittedGraphContext)
            kwargs: dict[str, Any] = {
                "tenant_id": fresh_admitted.rca_input.source.tenant_id,
                "environment": fresh_admitted.rca_input.source.environment,
                "eligible_service_names": fresh_admitted.eligible_service_names,
                "window_start": fresh_admitted.evidence_window.window_start,
                "effective_window_end": fresh_admitted.evidence_window.effective_window_end,
                "reference_last_seen_at": fresh_admitted.rca_input.source.last_seen_at,
                "policy": fresh_admitted.policy,
                "watermark_input": watermark_input,
            }
            if metric_names is not None:
                kwargs["metric_names"] = metric_names
            return cls(**kwargs)
        except Exception as exc:
            raise RCAContextAssemblyError(
                "Failed to build scoped metric read request from AdmittedGraphContext",
                failure=RCAFailure(
                    stage="INPUT",
                    code=FailureCode.INVALID_HANDOFF,
                    recoverable=False,
                ),
            ) from exc


class ScopedMetricReadResult(Contract):
    """Frozen result of bounded VictoriaMetrics export reading."""

    schema_version: Literal["rca-metric-read/1.0"] = (
        SUPPORTED_METRIC_READ_SCHEMA_VERSION
    )
    provider: Literal["victoriametrics"] = "victoriametrics"
    coverage: ProviderCoverage
    samples: tuple[ProjectedRuntimeMetric, ...]
    failure: RCAFailure | None = None
    watermark_at: UTC | None = None
    watermark_status: Literal["FRESH", "STALE", "NOT_REPORTED"]
    staleness_reason: Literal["PROVIDER_WATERMARK_STALE"] | None = None
    accounting: ProviderRequestAccounting

    @model_validator(mode="after")
    def _reconcile_result(self) -> ScopedMetricReadResult:
        if self.coverage.provider != RCAProviderId.VICTORIAMETRICS.value:
            raise ValueError("coverage.provider must be 'victoriametrics'")
        if self.accounting.provider != RCAProviderId.VICTORIAMETRICS:
            raise ValueError(
                "accounting.provider must be RCAProviderId.VICTORIAMETRICS"
            )

        if self.watermark_status == "NOT_REPORTED":
            if self.watermark_at is not None or self.staleness_reason is not None:
                raise ValueError(
                    "NOT_REPORTED watermark cannot carry watermark_at or staleness_reason"
                )
        elif self.watermark_status == "FRESH":
            if self.watermark_at is None or self.staleness_reason is not None:
                raise ValueError(
                    "FRESH watermark requires watermark_at and no staleness_reason"
                )
        else:
            if (
                self.watermark_at is None
                or self.staleness_reason != "PROVIDER_WATERMARK_STALE"
            ):
                raise ValueError(
                    "STALE watermark requires watermark_at and PROVIDER_WATERMARK_STALE"
                )

        if self.coverage.available:
            if self.failure is not None:
                raise ValueError("Available metric coverage cannot carry RCAFailure")
            if self.watermark_status == "STALE":
                raise ValueError("Stale metric provider cannot report available=True")
            if self.accounting.unique_samples_retained != len(self.samples):
                raise ValueError(
                    "accounting.unique_samples_retained must equal len(samples)"
                )
            if (
                self.accounting.unique_samples_retained
                + self.accounting.duplicate_samples_deduped
                != self.accounting.raw_samples_parsed
            ):
                raise ValueError(
                    "Retained + deduplicated samples must equal raw_samples_parsed"
                )
        else:
            if len(self.samples) != 0:
                raise ValueError(
                    "Unavailable metric provider must retain 0 samples (models.py:393)"
                )
            if self.accounting.unique_samples_retained != 0:
                raise ValueError(
                    "Unavailable metric provider must record unique_samples_retained == 0"
                )
            if self.staleness_reason == "PROVIDER_WATERMARK_STALE":
                if (
                    self.coverage.reason != MissingReason.UNAVAILABLE
                    or self.coverage.truncated
                    or self.failure is not None
                ):
                    raise ValueError("Stale watermark result violates FS-06 invariants")
            else:
                if (
                    self.coverage.reason != MissingReason.PROVIDER_FAILURE
                    or self.coverage.truncated
                    or self.failure is None
                ):
                    raise ValueError(
                        "Failed metric provider result must carry PROVIDER_FAILURE and RCAFailure"
                    )
                if self.failure.stage != "CONTEXT" or self.failure.code not in (
                    FailureCode.CONTEXT_FAILURE,
                    FailureCode.LIMIT_EXCEEDED,
                ):
                    raise ValueError(
                        "Metric reader RCAFailure must use CONTEXT stage and CONTEXT_FAILURE|LIMIT_EXCEEDED"
                    )

        # Verify canonical deterministic ordering & uniqueness of retained samples
        seen_ids: set[UUID] = set()
        prev_key: tuple[datetime, str] | None = None
        for sample in self.samples:
            if sample.event_id in seen_ids:
                raise ValueError("Duplicate event_id in retained metric samples")
            seen_ids.add(sample.event_id)
            cur_key = (sample.timestamp, str(sample.event_id))
            if prev_key is not None and cur_key < prev_key:
                raise ValueError(
                    "Metric samples must be sorted canonically by (timestamp ASC, event_id ASC)"
                )
            prev_key = cur_key
        return self


class ProviderRequestBudget:
    """Pre-dispatch request cap & monotonic deadline tracker with zero slot borrowing.

    Charges slots strictly BEFORE dispatch with zero refund on failure/timeout,
    enforces per-provider caps independently from the global total cap (so unused
    topology slots can never be borrowed by metrics or logs), and computes
    effective per-request timeouts strictly from ``clock_ns`` (default
    ``time.monotonic_ns``).
    """

    def __init__(
        self,
        policy: RCAPolicyConfig,
        *,
        initial_charged: Mapping[RCAProviderId, int] | None = None,
        remaining_query_budget_seconds: float | None = None,
        remaining_run_deadline_seconds: float | None = None,
        clock_ns: Callable[[], int] = time.monotonic_ns,
    ) -> None:
        try:
            validated_policy = validate_rca_policy_before_dispatch(policy)
        except RCALimitError as exc:
            raise RCAContextLimitError(
                "RCA policy exceeds 256 KiB ceiling",
                failure=RCAFailure(
                    stage="INPUT",
                    code=FailureCode.LIMIT_EXCEEDED,
                    recoverable=False,
                ),
            ) from exc
        except Exception as exc:
            raise RCAContextAssemblyError(
                "Invalid RCA policy supplied to ProviderRequestBudget",
                failure=RCAFailure(
                    stage="INPUT",
                    code=FailureCode.INVALID_HANDOFF,
                    recoverable=False,
                ),
            ) from exc

        validated_query_s = _validate_budget_seconds(
            remaining_query_budget_seconds, name="remaining_query_budget_seconds"
        )
        validated_run_s = _validate_budget_seconds(
            remaining_run_deadline_seconds, name="remaining_run_deadline_seconds"
        )
        if not callable(clock_ns):
            raise RCAContextAssemblyError(
                "clock_ns must be callable",
                failure=RCAFailure(
                    stage="INPUT",
                    code=FailureCode.INVALID_HANDOFF,
                    recoverable=False,
                ),
            )

        self._policy = validated_policy
        self._clock_ns = clock_ns
        self._caps: dict[RCAProviderId, int] = {
            p.provider: p.max_requests for p in validated_policy.providers
        }
        self._enabled: dict[RCAProviderId, bool] = {
            p.provider: p.enabled for p in validated_policy.providers
        }
        self._max_total: int = validated_policy.query_budget.max_total_provider_requests
        self._per_request_timeout_s: float = (
            validated_policy.query_budget.per_request_timeout_seconds
        )
        self._charged: dict[RCAProviderId, int] = {p: 0 for p in RCAProviderId}

        if initial_charged is not None:
            for prov, count in initial_charged.items():
                if not isinstance(prov, RCAProviderId) or type(count) is not int:  # noqa: E721
                    raise RCAContextAssemblyError(
                        "initial_charged must map RCAProviderId to strict int",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.INVALID_HANDOFF,
                            recoverable=False,
                        ),
                    )
                if count < 0 or count > self._caps[prov]:
                    raise RCAContextAssemblyError(
                        f"initial_charged[{prov.value}]={count} violates provider cap {self._caps[prov]}",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.INVALID_HANDOFF,
                            recoverable=False,
                        ),
                    )
                self._charged[prov] = count

        self._total_charged: int = sum(self._charged.values())
        if self._total_charged > self._max_total:
            raise RCAContextAssemblyError(
                "initial_charged sum exceeds max_total_provider_requests",
                failure=RCAFailure(
                    stage="INPUT",
                    code=FailureCode.INVALID_HANDOFF,
                    recoverable=False,
                ),
            )

        query_budget_s = (
            validated_policy.query_budget.total_query_budget_seconds
            if validated_query_s is None
            else min(
                validated_query_s,
                validated_policy.query_budget.total_query_budget_seconds,
            )
        )
        run_deadline_s = (
            validated_policy.query_budget.run_deadline_seconds
            if validated_run_s is None
            else min(
                validated_run_s,
                validated_policy.query_budget.run_deadline_seconds,
            )
        )
        start_ns = int(self._clock_ns())
        self._query_deadline_ns: int = start_ns + int(query_budget_s * 1_000_000_000)
        self._run_deadline_ns: int = start_ns + int(run_deadline_s * 1_000_000_000)

    @property
    def policy(self) -> RCAPolicyConfig:
        return self._policy

    @property
    def max_total_requests(self) -> int:
        return self._max_total

    @property
    def total_charged(self) -> int:
        return self._total_charged

    def now_ns(self) -> int:
        return int(self._clock_ns())

    def provider_cap(self, provider: RCAProviderId) -> int:
        return self._caps[provider]

    def provider_enabled(self, provider: RCAProviderId) -> bool:
        return self._enabled[provider]

    def charged_for(self, provider: RCAProviderId) -> int:
        return self._charged[provider]

    def remaining_for(self, provider: RCAProviderId) -> int:
        """Remaining slots for ``provider`` without borrowing from any other provider."""
        if not self._enabled[provider]:
            return 0
        per_provider_rem = max(0, self._caps[provider] - self._charged[provider])
        global_rem = max(0, self._max_total - self._total_charged)
        return min(per_provider_rem, global_rem)

    def remaining_query_seconds(self) -> float:
        return (self._query_deadline_ns - self.now_ns()) / 1_000_000_000.0

    def remaining_run_seconds(self) -> float:
        return (self._run_deadline_ns - self.now_ns()) / 1_000_000_000.0

    def effective_timeout_seconds(self) -> float:
        return min(
            self._per_request_timeout_s,
            self.remaining_query_seconds(),
            self.remaining_run_seconds(),
        )

    def reserve_request(
        self, provider: RCAProviderId
    ) -> tuple[
        Literal["RESERVED", "CAP_EXHAUSTED", "DEADLINE_EXPIRED", "PROVIDER_DISABLED"],
        float,
    ]:
        """Atomically check deadline + caps and charge 1 slot pre-dispatch (no refund)."""
        if not self._enabled[provider]:
            return ("PROVIDER_DISABLED", 0.0)
        effective_timeout = self.effective_timeout_seconds()
        if effective_timeout <= 0.0:
            return ("DEADLINE_EXPIRED", 0.0)
        if (
            self._charged[provider] >= self._caps[provider]
            or self._total_charged >= self._max_total
        ):
            return ("CAP_EXHAUSTED", 0.0)
        self._charged[provider] += 1
        self._total_charged += 1
        return ("RESERVED", effective_timeout)


def plan_metric_export_batches(
    metric_names: tuple[str, ...],
    vm_cap: int,
) -> tuple[tuple[str, ...], ...]:
    """Deterministically partition approved RCA metrics into <= vm_cap export batches.

    Follows frozen Task 5.4-A1-R1 B1/D54-05 partitioning:
    - ``vm_cap >= 4``: 4 fixed batches ([4 state], [5 state], [http_requests_total],
      [http_request_duration_ms]), keeping every canonical scenario including
      ``traffic-surge`` strictly under 1,000 samples per batch.
    - ``vm_cap == 3``: 3 fixed batches ([4 state], [5 state], [2 request]).
    - ``vm_cap == 2`` (``budget_tight_variant``): 2 fixed batches ([9 state], [2 request]).
    - ``vm_cap == 1``: 1 fixed batch (all requested metrics).
    """
    if type(vm_cap) is not int or vm_cap < 1:  # noqa: E721
        raise ValueError("vm_cap must be a positive integer")
    if not metric_names:
        raise ValueError("At least one approved metric name is required")
    requested = set(metric_names)
    unknown = requested - _APPROVED_RCA_METRIC_SET
    if unknown:
        raise ValueError(
            f"Unapproved metric names cannot be planned: {sorted(unknown)}"
        )

    if vm_cap >= 4:
        canonical_groups: tuple[tuple[str, ...], ...] = (
            METRIC_STATE_BATCH_A,
            METRIC_STATE_BATCH_B,
            METRIC_REQUEST_BATCH_COUNT,
            METRIC_REQUEST_BATCH_DURATION,
        )
    elif vm_cap == 3:
        canonical_groups = (
            METRIC_STATE_BATCH_A,
            METRIC_STATE_BATCH_B,
            tuple(
                sorted((*METRIC_REQUEST_BATCH_COUNT, *METRIC_REQUEST_BATCH_DURATION))
            ),
        )
    elif vm_cap == 2:
        canonical_groups = (
            tuple(sorted((*METRIC_STATE_BATCH_A, *METRIC_STATE_BATCH_B))),
            tuple(
                sorted((*METRIC_REQUEST_BATCH_COUNT, *METRIC_REQUEST_BATCH_DURATION))
            ),
        )
    else:
        canonical_groups = (APPROVED_RCA_METRIC_NAMES,)

    batches: list[tuple[str, ...]] = []
    for group in canonical_groups:
        filtered = tuple(sorted(m for m in group if m in requested))
        if filtered:
            batches.append(filtered)
    return tuple(batches)


def _promql_anchored_regex_alternation(values: tuple[str, ...]) -> str:
    """Build an exact anchored PromQL regex alternation reusing escape_label_value."""
    escaped_parts = [re.escape(v) for v in values]
    raw_regex = f"^(?:{'|'.join(escaped_parts)})$"
    return escape_label_value(raw_regex)


def build_scoped_metric_export_selector(
    *,
    tenant_id: UUID,
    environment: str,
    eligible_service_names: tuple[str, ...],
    batch_metrics: tuple[str, ...],
) -> str:
    """Construct a mandatory server-side scoped MetricQL selector for /api/v1/export.

    Reuses ``escape_label_value`` from ``app.telemetry.query.metrics`` and always
    emits all four mandatory filters in canonical sorted key order:
    ``__name__``, ``environment``, ``service``, ``tenant_id``.
    """
    if type(tenant_id) is not UUID:
        raise ValueError("Canonical UUID required for tenant_id")
    if not environment:
        raise ValueError("Non-empty environment required")
    if not eligible_service_names:
        raise ValueError("At least one eligible service name required")
    if not batch_metrics:
        raise ValueError("At least one batch metric name required")

    sorted_metrics = tuple(sorted(set(batch_metrics)))
    sorted_services = tuple(sorted(set(eligible_service_names)))

    name_regex = _promql_anchored_regex_alternation(sorted_metrics)
    env_escaped = escape_label_value(environment)
    service_regex = _promql_anchored_regex_alternation(sorted_services)
    return (
        f'{{__name__=~"{name_regex}",'
        f'environment="{env_escaped}",'
        f'service=~"{service_regex}",'
        f'tenant_id="{tenant_id}"}}'
    )


def build_metric_export_form_data(
    *,
    selector: str,
    window_start: datetime,
    effective_window_end: datetime,
) -> dict[str, str]:
    """Build read-only form-encoded payload for VictoriaMetrics POST /api/v1/export."""
    if not selector or not selector.strip():
        raise ValueError("Non-empty MetricQL selector required")
    if window_start > effective_window_end:
        raise ValueError("window_start cannot exceed effective_window_end")
    return {
        "match[]": selector,
        "start": _format_utc_z(window_start),
        "end": _format_utc_z(effective_window_end),
    }


@dataclass
class _BatchProgress:
    """Mutable per-batch progress so accounting captures bytes/rows/dispatch even on abort."""

    bytes_read: int = 0
    raw_count: int = 0
    dispatched: bool = False
    timed_out: bool = False


def _parse_canonical_uuid_label(raw_value: str, field_name: str) -> UUID:
    parsed = UUID(raw_value)
    if str(parsed) != raw_value:
        raise ValueError(f"Non-canonical UUID string in label {field_name!r}")
    return parsed


class _StreamByteLimitExceeded(Exception):
    """Internal signal when raw streamed HTTP response bytes exceed max_streamed_response_bytes."""


class _RowLimitExceeded(Exception):
    """Internal signal when single-request parsed sample count exceeds max_rows_per_request."""


class _TransientMetricBackendError(Exception):
    """Internal signal for FS-11 transient network, timeout, budget, or 408/429/5xx failures."""


class _PermanentMetricBackendError(Exception):
    """Internal signal for FS-12/FS-14/FS-15 permanent validation, scope, or truth failures."""


def _parse_and_validate_export_line(
    line_bytes: bytes,
    *,
    request: ScopedMetricReadRequest,
    batch_metric_set: frozenset[str],
    eligible_service_set: frozenset[str],
    progress: _BatchProgress,
    max_rows_per_request: int,
) -> list[ProjectedRuntimeMetric]:
    """Parse one VictoriaMetrics /api/v1/export NDJSON line into ProjectedRuntimeMetrics.

    Enforces:
    - Strict UTF-8 and duplicate-key / non-finite JSON rejection;
    - Closed Phase 2 wire label allowlist (rejecting undeclared / truth labels, FS-15);
    - Immediate early abort on the (max_rows_per_request + 1)-th sample (FS-13);
    - Phase 2 ``MetricSample`` construction -> ``project_metric_sample`` (FS-15);
    - Post-fetch tenant, environment, eligible service, requested metric, and
      inclusive UTC window enforcement (FS-14).
    """
    try:
        line_text = line_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _PermanentMetricBackendError(
            f"Invalid UTF-8 in VictoriaMetrics export stream: {exc}"
        ) from exc

    try:
        raw_obj = json.loads(
            line_text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (json.JSONDecodeError, QueryResponseValidationError, ValueError) as exc:
        raise _PermanentMetricBackendError(
            f"Malformed JSON line in VictoriaMetrics export stream: {exc}"
        ) from exc

    if not isinstance(raw_obj, dict) or set(raw_obj.keys()) != _EXPORT_OBJECT_KEYS:
        raise _PermanentMetricBackendError(
            "VictoriaMetrics export line must be an object with exact keys {metric, values, timestamps}"
        )

    labels = raw_obj["metric"]
    values = raw_obj["values"]
    timestamps = raw_obj["timestamps"]
    if (
        not isinstance(labels, dict)
        or not isinstance(values, list)
        or not isinstance(timestamps, list)
    ):
        raise _PermanentMetricBackendError(
            "VictoriaMetrics export line has invalid metric/values/timestamps types"
        )
    if len(values) != len(timestamps):
        raise _PermanentMetricBackendError(
            "VictoriaMetrics export line values/timestamps length mismatch"
        )

    # Strict label type and closed-allowlist check (FS-15 truth/undeclared label guard)
    for k, v in labels.items():
        if type(k) is not str or type(v) is not str:  # noqa: E721
            raise _PermanentMetricBackendError(
                "VictoriaMetrics metric labels must be string-to-string mappings"
            )
    label_keys = set(labels.keys())
    undeclared_keys = label_keys - ALLOWED_METRIC_WIRE_LABELS
    if undeclared_keys:
        raise _PermanentMetricBackendError(
            f"Undeclared or forbidden labels rejected in metric response: {sorted(undeclared_keys)}"
        )
    missing_keys = REQUIRED_METRIC_WIRE_LABELS - label_keys
    if missing_keys:
        raise _PermanentMetricBackendError(
            f"Missing required Phase 2 metric labels: {sorted(missing_keys)}"
        )

    try:
        metric_name = labels["__name__"]
        event_id = _parse_canonical_uuid_label(labels["event_id"], "event_id")
        run_id = _parse_canonical_uuid_label(labels["run_id"], "run_id")
        tenant_id = _parse_canonical_uuid_label(labels["tenant_id"], "tenant_id")
        service = labels["service"]
        environment = labels["environment"]
        raw_seed = labels["seed"]
        if not _UINT_REGEX.match(raw_seed):
            raise ValueError(f"Non-canonical seed label: {raw_seed!r}")
        seed = int(raw_seed)
        if seed < 0 or seed > MAX_UINT64:
            raise ValueError(f"Seed label out of uint64 range: {seed}")
        scenario_id = labels.get("scenario_id")
        status_code = labels.get("status_code")
        outcome = labels.get("outcome")
    except (KeyError, ValueError, TypeError) as exc:
        raise _PermanentMetricBackendError(
            f"Failed to parse required metric sample labels: {exc}"
        ) from exc

    # Verify scope on series metadata even when values/timestamps are empty
    if tenant_id != request.tenant_id or environment != request.environment:
        raise _PermanentMetricBackendError(
            "Foreign tenant_id or environment rejected in VictoriaMetrics response"
        )
    if service not in eligible_service_set:
        raise _PermanentMetricBackendError(
            "Unknown or out-of-scope service rejected in VictoriaMetrics response"
        )
    if metric_name not in batch_metric_set:
        raise _PermanentMetricBackendError(
            "Unrequested metric name rejected in VictoriaMetrics response"
        )

    projected_batch: list[ProjectedRuntimeMetric] = []
    for raw_ts, raw_val in zip(timestamps, values, strict=True):
        progress.raw_count += 1
        if progress.raw_count > max_rows_per_request:
            raise _RowLimitExceeded(
                f"VictoriaMetrics export batch exceeded max_rows_per_request ({max_rows_per_request})"
            )

        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
            raise _PermanentMetricBackendError(
                f"Invalid metric sample value type: {type(raw_val).__name__}"
            )
        val = float(raw_val)
        if not math.isfinite(val):
            raise _PermanentMetricBackendError("Non-finite float value rejected")
        if val == 0.0 and math.copysign(1.0, val) < 0.0:
            raise _PermanentMetricBackendError("Negative zero float value rejected")

        try:
            timestamp = _ms_to_utc(raw_ts)
        except QueryResponseValidationError as exc:
            raise _PermanentMetricBackendError(str(exc)) from exc

        if timestamp < request.window_start or timestamp > request.effective_window_end:
            raise _PermanentMetricBackendError(
                "Out-of-window metric timestamp rejected fail-closed"
            )

        try:
            sample = MetricSample(
                metric=metric_name,
                event_id=event_id,
                run_id=run_id,
                service=service,
                tenant_id=tenant_id,
                environment=environment,
                seed=seed,
                timestamp=timestamp,
                value=val,
                scenario_id=scenario_id,
                status_code=status_code,
                outcome=outcome,
            )
            projected = project_metric_sample(sample)
        except (RCAContractError, ValueError, TypeError) as exc:
            raise _PermanentMetricBackendError(
                f"Metric sample rejected by truth boundary or schema validation: {exc}"
            ) from exc

        projected_batch.append(projected)

    return projected_batch


def _validate_base_url(base_url: str) -> str:
    if type(base_url) is not str or not base_url.strip():  # noqa: E721
        raise ValueError("base_url must be a non-empty http(s) URL string")
    parsed = urlparse(base_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("base_url must include http/https scheme and host")
    if parsed.query or parsed.fragment:
        raise ValueError("base_url cannot include query parameters or fragments")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("base_url cannot include embedded userinfo credentials")
    return base_url.strip().rstrip("/")


class ScopedMetricReader:
    """Bounded read-only RCA metrics reader backed by VictoriaMetrics POST /api/v1/export.

    Preserves caller ownership of any injected ``httpx.AsyncClient`` across
    success, HTTP/network errors, timeouts, stream aborts, and task cancellation.
    """

    def __init__(
        self,
        base_url: str = settings.VICTORIAMETRICS_URL,
        *,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if client is not None and not isinstance(client, httpx.AsyncClient):
            raise TypeError("client must be an httpx.AsyncClient instance or None")
        self.base_url = _validate_base_url(base_url)
        self.export_url = f"{self.base_url}/api/v1/export"
        self._external_client = client
        self._client: httpx.AsyncClient | None = client

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(follow_redirects=False)
        return self._client

    async def close(self) -> None:
        """Close the HTTP client ONLY if created internally by this reader."""
        if self._client is not None and self._client is not self._external_client:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> ScopedMetricReader:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: Any,
    ) -> None:
        await self.close()

    async def _stream_single_batch(
        self,
        *,
        client: httpx.AsyncClient,
        request: ScopedMetricReadRequest,
        batch_metrics: tuple[str, ...],
        eligible_service_set: frozenset[str],
        effective_timeout: float,
        budget: ProviderRequestBudget,
        max_stream_bytes: int,
        stream_chunk_bytes: int,
        max_rows_per_request: int,
        progress: _BatchProgress,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
        request_index: int | None = None,
    ) -> tuple[list[ProjectedRuntimeMetric], datetime | None]:
        """Stream and validate one form-encoded POST /api/v1/export batch."""
        from app.rca.observability import (
            active_observer,
            default_unauthenticated_provenance,
        )

        obs = active_observer(observer)
        attempt_ordinal = (
            request_index
            if type(request_index) is int and request_index >= 1  # noqa: E721
            else 1
        )
        attempt_prov = (
            observation_provenance
            if obs is not None and observation_provenance is not None
            else default_unauthenticated_provenance()
            if obs is not None
            else None
        )
        attempt_cm: AbstractContextManager[Any] = (
            obs.operation(
                "provider.metric_attempt",
                route="METRIC_BATCH_ATTEMPT",
                provenance=attempt_prov,
                parent_operation_id=parent_operation_id,
                attempt_number=attempt_ordinal,
                request_index=attempt_ordinal,
                provider_id="victoriametrics",
                network_send_started=False,
            )
            if obs is not None and attempt_prov is not None
            else nullcontext(None)
        )

        with attempt_cm as attempt_span:
            try:
                selector = build_scoped_metric_export_selector(
                    tenant_id=request.tenant_id,
                    environment=request.environment,
                    eligible_service_names=request.eligible_service_names,
                    batch_metrics=batch_metrics,
                )
                form_data = build_metric_export_form_data(
                    selector=selector,
                    window_start=request.window_start,
                    effective_window_end=request.effective_window_end,
                )
                batch_metric_set = frozenset(batch_metrics)
                request_deadline_ns = budget.now_ns() + int(
                    effective_timeout * 1_000_000_000
                )

                def _step_timeout() -> float:
                    rem_req = (request_deadline_ns - budget.now_ns()) / 1_000_000_000.0
                    return min(rem_req, budget.effective_timeout_seconds())

                header_watermark: datetime | None = None
                batch_samples: list[ProjectedRuntimeMetric] = []

                stream_cm = client.stream(
                    "POST",
                    self.export_url,
                    data=form_data,
                    headers={
                        "Accept": "application/json",
                        "Accept-Encoding": "identity",
                    },
                    timeout=httpx.Timeout(effective_timeout),
                    follow_redirects=False,
                )

                step_t = _step_timeout()
                if step_t <= 0.0:
                    progress.timed_out = True
                    raise _TransientMetricBackendError(
                        "Monotonic deadline expired before batch dispatch"
                    )

                progress.dispatched = True
                if attempt_span is not None:
                    attempt_span.set_fields(network_send_started=True)
                try:
                    async with asyncio.timeout(step_t):
                        response = await stream_cm.__aenter__()
                except (
                    TimeoutError,
                    httpx.TimeoutException,
                    httpx.NetworkError,
                ) as exc:
                    if isinstance(exc, (TimeoutError, httpx.TimeoutException)):
                        progress.timed_out = True
                    raise _TransientMetricBackendError(
                        f"VictoriaMetrics export request failed or timed out: {exc}"
                    ) from exc
                except httpx.HTTPError as exc:
                    raise _PermanentMetricBackendError(
                        f"VictoriaMetrics export HTTP protocol error: {exc}"
                    ) from exc

                try:
                    status = response.status_code
                    if status != 200:
                        if status == 408:
                            progress.timed_out = True
                        if status in _TRANSIENT_HTTP_STATUSES or 500 <= status <= 599:
                            raise _TransientMetricBackendError(
                                f"VictoriaMetrics export transient HTTP {status}"
                            )
                        raise _PermanentMetricBackendError(
                            f"VictoriaMetrics export permanent HTTP {status}"
                        )

                    raw_wm = response.headers.get(WATERMARK_HEADER_NAME)
                    if raw_wm is not None:
                        try:
                            header_watermark = _parse_watermark_header(raw_wm)
                        except QueryResponseValidationError as exc:
                            raise _PermanentMetricBackendError(str(exc)) from exc

                    raw_content_length = response.headers.get("Content-Length")
                    if raw_content_length is not None:
                        try:
                            declared_len = int(raw_content_length.strip())
                        except ValueError as exc:
                            raise _PermanentMetricBackendError(
                                "Invalid Content-Length header from VictoriaMetrics"
                            ) from exc
                        if declared_len < 0:
                            raise _PermanentMetricBackendError(
                                "Negative Content-Length header from VictoriaMetrics"
                            )
                        if declared_len > max_stream_bytes:
                            raise _StreamByteLimitExceeded(
                                f"Declared Content-Length {declared_len} exceeds {max_stream_bytes} bytes"
                            )

                    pending = bytearray()
                    byte_iter = response.aiter_bytes(chunk_size=stream_chunk_bytes)
                    try:
                        while True:
                            step_t = _step_timeout()
                            if step_t <= 0.0:
                                progress.timed_out = True
                                raise _TransientMetricBackendError(
                                    "Monotonic deadline expired while streaming VictoriaMetrics response"
                                )
                            try:
                                async with asyncio.timeout(step_t):
                                    chunk = await byte_iter.__anext__()
                            except StopAsyncIteration:
                                break
                            except (
                                TimeoutError,
                                httpx.TimeoutException,
                                httpx.NetworkError,
                            ) as exc:
                                if isinstance(
                                    exc, (TimeoutError, httpx.TimeoutException)
                                ):
                                    progress.timed_out = True
                                raise _TransientMetricBackendError(
                                    f"VictoriaMetrics stream interrupted or timed out: {exc}"
                                ) from exc
                            except httpx.HTTPError as exc:
                                raise _PermanentMetricBackendError(
                                    f"VictoriaMetrics stream protocol error: {exc}"
                                ) from exc

                            if not chunk:
                                continue
                            progress.bytes_read += len(chunk)
                            # Enforce 2 MiB ceiling BEFORE extending pending buffer or parsing JSON.
                            if progress.bytes_read > max_stream_bytes:
                                raise _StreamByteLimitExceeded(
                                    f"Streamed VictoriaMetrics response exceeded {max_stream_bytes} bytes"
                                )
                            pending.extend(chunk)

                            while True:
                                nl_idx = pending.find(b"\n")
                                if nl_idx == -1:
                                    break
                                line_bytes = bytes(pending[:nl_idx])
                                del pending[: nl_idx + 1]
                                if not line_bytes.strip():
                                    continue
                                parsed_samples = _parse_and_validate_export_line(
                                    line_bytes,
                                    request=request,
                                    batch_metric_set=batch_metric_set,
                                    eligible_service_set=eligible_service_set,
                                    progress=progress,
                                    max_rows_per_request=max_rows_per_request,
                                )
                                batch_samples.extend(parsed_samples)
                    finally:
                        if isinstance(byte_iter, AsyncGenerator):
                            await byte_iter.aclose()

                    if pending.strip():
                        parsed_samples = _parse_and_validate_export_line(
                            bytes(pending),
                            request=request,
                            batch_metric_set=batch_metric_set,
                            eligible_service_set=eligible_service_set,
                            progress=progress,
                            max_rows_per_request=max_rows_per_request,
                        )
                        batch_samples.extend(parsed_samples)

                    return batch_samples, header_watermark
                finally:
                    # Close ONLY the response stream; never close the caller's AsyncClient.
                    await stream_cm.__aexit__(None, None, None)
            except BaseException as exc:
                if attempt_span is not None and not isinstance(
                    exc, asyncio.CancelledError
                ):
                    if progress.timed_out or isinstance(exc, TimeoutError):
                        attempt_span.classify_failure(
                            failure_code="QUERY_TIMEOUT",
                            status="TIMEOUT",
                            recoverable=True,
                        )
                    elif isinstance(exc, _TransientMetricBackendError):
                        attempt_span.classify_failure(
                            failure_code="CONTEXT_FAILURE",
                            recoverable=True,
                        )
                    else:
                        attempt_span.classify_failure(
                            failure_code="CONTEXT_FAILURE",
                            recoverable=False,
                        )
                raise

    async def read_metrics(
        self,
        request: ScopedMetricReadRequest,
        *,
        budget: ProviderRequestBudget | None = None,
        remaining_query_budget_seconds: float | None = None,
        remaining_run_deadline_seconds: float | None = None,
        clock_ns: Callable[[], int] | None = None,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> ScopedMetricReadResult:
        """Execute a bounded, strictly scoped VictoriaMetrics read.

        Pre-dispatch contract/scope/policy errors raise ``RCAContextAssemblyError``
        or ``RCAContextLimitError`` with 0 HTTP calls dispatched. Post-dispatch
        provider failures, limits, scope rejections, and stale watermarks return a
        fail-closed ``ScopedMetricReadResult`` with 0 retained samples.
        """
        from app.rca.observability import (
            active_observer,
            default_unauthenticated_provenance,
            safe_merge_provenance,
        )

        obs = active_observer(observer)
        obs_prov = (
            observation_provenance
            if obs is not None and observation_provenance is not None
            else default_unauthenticated_provenance()
            if obs is not None
            else None
        )
        read_cm: AbstractContextManager[Any] = (
            obs.operation(
                "provider.metrics_read",
                route="METRIC_READER",
                provenance=obs_prov,
                parent_operation_id=parent_operation_id,
                provider_id="victoriametrics",
            )
            if obs is not None and obs_prov is not None
            else nullcontext(None)
        )

        with read_cm as read_span:
            try:
                # 1. Pre-dispatch strict revalidation of request, policy, and budget inputs
                if type(request) is not ScopedMetricReadRequest:
                    raise RCAContextAssemblyError(
                        "ScopedMetricReadRequest instance required",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.INVALID_HANDOFF,
                            recoverable=False,
                        ),
                    )
                try:
                    validated_request = _fresh(request, ScopedMetricReadRequest)
                except Exception as exc:
                    raise RCAContextAssemblyError(
                        "Invalid or tampered ScopedMetricReadRequest",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.INVALID_HANDOFF,
                            recoverable=False,
                        ),
                    ) from exc

                try:
                    validated_policy = validate_rca_policy_before_dispatch(
                        validated_request.policy
                    )
                except RCALimitError as exc:
                    raise RCAContextLimitError(
                        "RCA policy exceeds 256 KiB ceiling",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.LIMIT_EXCEEDED,
                            recoverable=False,
                        ),
                    ) from exc
                except Exception as exc:
                    raise RCAContextAssemblyError(
                        "RCA policy failed pre-dispatch validation",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.INVALID_HANDOFF,
                            recoverable=False,
                        ),
                    ) from exc

                if read_span is not None:
                    obs_prov = safe_merge_provenance(
                        obs_prov,
                        tenant_id=str(validated_request.tenant_id),
                        environment=validated_request.environment,
                        config_version=validated_policy.policy_version,
                        config_fingerprint=compute_policy_fingerprint(validated_policy),
                    )
                    read_span.bind(obs_prov)

                if budget is not None:
                    if (
                        remaining_query_budget_seconds is not None
                        or remaining_run_deadline_seconds is not None
                        or clock_ns is not None
                    ):
                        raise RCAContextAssemblyError(
                            "Cannot pass remaining_query_budget_seconds, remaining_run_deadline_seconds, "
                            "or clock_ns alongside an explicit ProviderRequestBudget",
                            failure=RCAFailure(
                                stage="INPUT",
                                code=FailureCode.INVALID_HANDOFF,
                                recoverable=False,
                            ),
                        )
                    if not isinstance(budget, ProviderRequestBudget):
                        raise RCAContextAssemblyError(
                            "ProviderRequestBudget instance required when budget is supplied",
                            failure=RCAFailure(
                                stage="INPUT",
                                code=FailureCode.INVALID_HANDOFF,
                                recoverable=False,
                            ),
                        )
                    if budget.policy != validated_policy:
                        raise RCAContextAssemblyError(
                            "ProviderRequestBudget policy does not match request policy",
                            failure=RCAFailure(
                                stage="INPUT",
                                code=FailureCode.INVALID_HANDOFF,
                                recoverable=False,
                            ),
                        )
                    active_budget = budget
                else:
                    active_budget = ProviderRequestBudget(
                        validated_policy,
                        remaining_query_budget_seconds=remaining_query_budget_seconds,
                        remaining_run_deadline_seconds=remaining_run_deadline_seconds,
                        clock_ns=time.monotonic_ns if clock_ns is None else clock_ns,
                    )

                start_ns = active_budget.now_ns()
                vm_cap = active_budget.provider_cap(RCAProviderId.VICTORIAMETRICS)
                max_rows = validated_policy.query_budget.max_rows_per_request
                max_stream_bytes = (
                    validated_policy.query_budget.max_streamed_response_bytes
                )
                stream_chunk_bytes = validated_policy.query_budget.stream_chunk_bytes
                max_watermark_lag = timedelta(
                    seconds=validated_policy.freshness.max_provider_watermark_lag_seconds
                )
                min_fresh_watermark = (
                    validated_request.reference_last_seen_at - max_watermark_lag
                )

                batches = plan_metric_export_batches(
                    validated_request.metric_names, vm_cap
                )
                eligible_service_set = frozenset(
                    validated_request.eligible_service_names
                )

                requests_charged = 0
                requests_dispatched = 0
                batches_completed = 0
                raw_samples_parsed = 0
                duplicate_samples_deduped = 0
                total_bytes_read = 0
                max_single_response_bytes = 0
                truncated = False

                observed_watermark: datetime | None = (
                    validated_request.watermark_input.watermark_at
                    if validated_request.watermark_input is not None
                    else None
                )

                def _make_accounting(retained: int) -> ProviderRequestAccounting:
                    return ProviderRequestAccounting(
                        provider=RCAProviderId.VICTORIAMETRICS,
                        requests_charged=requests_charged,
                        requests_dispatched=requests_dispatched,
                        batches_planned=len(batches),
                        batches_completed=batches_completed,
                        raw_samples_parsed=raw_samples_parsed,
                        unique_samples_retained=retained,
                        duplicate_samples_deduped=duplicate_samples_deduped,
                        total_bytes_read=total_bytes_read,
                        max_single_response_bytes=max_single_response_bytes,
                        elapsed_ns=max(0, active_budget.now_ns() - start_ns),
                    )

                def _record_result(
                    res: ScopedMetricReadResult, *, timed_out: bool = False
                ) -> ScopedMetricReadResult:
                    if read_span is not None:
                        if res.failure is not None:
                            read_span.set_fields(reported_failure_count=1)
                            read_span.fail(
                                failure_code="QUERY_TIMEOUT"
                                if timed_out
                                else "CONTEXT_FAILURE",
                                failure_type="RCAFailure",
                                status="FAILURE",
                                recoverable=res.failure.recoverable,
                            )
                        else:
                            reason = (
                                res.staleness_reason
                                if res.staleness_reason is not None
                                else "TRUNCATED"
                                if res.coverage.truncated
                                else None
                            )
                            read_span.set_fields(
                                reported_failure_count=0,
                                business_reason=reason,
                            )
                    return res

                def _stale_result(stale_wm: datetime) -> ScopedMetricReadResult:
                    return _record_result(
                        ScopedMetricReadResult(
                            coverage=ProviderCoverage(
                                provider=RCAProviderId.VICTORIAMETRICS.value,
                                available=False,
                                reason=MissingReason.UNAVAILABLE,
                                truncated=False,
                            ),
                            samples=(),
                            failure=None,
                            watermark_at=stale_wm,
                            watermark_status="STALE",
                            staleness_reason="PROVIDER_WATERMARK_STALE",
                            accounting=_make_accounting(0),
                        )
                    )

                def _failure_result(
                    *,
                    code: FailureCode,
                    recoverable: bool,
                    timed_out: bool = False,
                ) -> ScopedMetricReadResult:
                    wm_status: Literal["FRESH", "NOT_REPORTED"] = (
                        "FRESH" if observed_watermark is not None else "NOT_REPORTED"
                    )
                    return _record_result(
                        ScopedMetricReadResult(
                            coverage=ProviderCoverage(
                                provider=RCAProviderId.VICTORIAMETRICS.value,
                                available=False,
                                reason=MissingReason.PROVIDER_FAILURE,
                                truncated=False,
                            ),
                            samples=(),
                            failure=RCAFailure(
                                stage="CONTEXT",
                                code=code,
                                recoverable=recoverable,
                            ),
                            watermark_at=observed_watermark,
                            watermark_status=wm_status,
                            staleness_reason=None,
                            accounting=_make_accounting(0),
                        ),
                        timed_out=timed_out,
                    )

                # 2. Pre-dispatch deterministic watermark freshness gate (FS-06: 0 HTTP calls)
                if (
                    observed_watermark is not None
                    and observed_watermark < min_fresh_watermark
                ):
                    return _stale_result(observed_watermark)

                client = await self._get_client()
                seen_by_event_id: dict[UUID, ProjectedRuntimeMetric] = {}

                # 3. Deterministic batch execution (zero retries, pre-dispatch slot charging)
                for batch_metrics in batches:
                    status, effective_timeout = active_budget.reserve_request(
                        RCAProviderId.VICTORIAMETRICS
                    )
                    if status == "DEADLINE_EXPIRED":
                        # FS-11: dispatch 0 calls, discard any partial batches
                        return _failure_result(
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=True,
                            timed_out=True,
                        )
                    if status == "CAP_EXHAUSTED":
                        if batches_completed == 0:
                            # Global request budget was already exhausted before batch 1
                            return _failure_result(
                                code=FailureCode.CONTEXT_FAILURE,
                                recoverable=False,
                            )
                        # FS-07: request cap exhausted with remaining planned batches -> truncated
                        truncated = True
                        break
                    if status == "PROVIDER_DISABLED":
                        return _failure_result(
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=False,
                        )

                    requests_charged += 1
                    progress = _BatchProgress()

                    try:
                        if obs is not None:
                            batch_samples, header_wm = await self._stream_single_batch(
                                client=client,
                                request=validated_request,
                                batch_metrics=batch_metrics,
                                eligible_service_set=eligible_service_set,
                                effective_timeout=effective_timeout,
                                budget=active_budget,
                                max_stream_bytes=max_stream_bytes,
                                stream_chunk_bytes=stream_chunk_bytes,
                                max_rows_per_request=max_rows,
                                progress=progress,
                                observer=obs,
                                parent_operation_id=read_span.operation_id
                                if read_span is not None
                                else None,
                                observation_provenance=obs_prov,
                                request_index=requests_charged,
                            )
                        else:
                            batch_samples, header_wm = await self._stream_single_batch(
                                client=client,
                                request=validated_request,
                                batch_metrics=batch_metrics,
                                eligible_service_set=eligible_service_set,
                                effective_timeout=effective_timeout,
                                budget=active_budget,
                                max_stream_bytes=max_stream_bytes,
                                stream_chunk_bytes=stream_chunk_bytes,
                                max_rows_per_request=max_rows,
                                progress=progress,
                            )
                    except (_StreamByteLimitExceeded, _RowLimitExceeded):
                        if progress.dispatched:
                            requests_dispatched += 1
                        total_bytes_read += progress.bytes_read
                        if progress.bytes_read > max_single_response_bytes:
                            max_single_response_bytes = progress.bytes_read
                        raw_samples_parsed += progress.raw_count
                        # FS-13: >2 MiB stream or >1,000 samples in one request -> LIMIT_EXCEEDED
                        return _failure_result(
                            code=FailureCode.LIMIT_EXCEEDED,
                            recoverable=False,
                        )
                    except _TransientMetricBackendError:
                        if progress.dispatched:
                            requests_dispatched += 1
                        total_bytes_read += progress.bytes_read
                        if progress.bytes_read > max_single_response_bytes:
                            max_single_response_bytes = progress.bytes_read
                        raw_samples_parsed += progress.raw_count
                        # FS-11: outage, timeout, 408/429/5xx -> recoverable CONTEXT_FAILURE
                        return _failure_result(
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=True,
                            timed_out=progress.timed_out,
                        )
                    except _PermanentMetricBackendError:
                        if progress.dispatched:
                            requests_dispatched += 1
                        total_bytes_read += progress.bytes_read
                        if progress.bytes_read > max_single_response_bytes:
                            max_single_response_bytes = progress.bytes_read
                        raw_samples_parsed += progress.raw_count
                        # FS-12 / FS-14 / FS-15: 4xx, malformed, foreign scope, truth leak
                        return _failure_result(
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=False,
                        )

                    if progress.dispatched:
                        requests_dispatched += 1
                    raw_samples_parsed += progress.raw_count
                    total_bytes_read += progress.bytes_read
                    if progress.bytes_read > max_single_response_bytes:
                        max_single_response_bytes = progress.bytes_read

                    if header_wm is not None:
                        if observed_watermark is None or header_wm < observed_watermark:
                            observed_watermark = header_wm
                        if observed_watermark < min_fresh_watermark:
                            # FS-06: short-circuit immediately on stale provider watermark & discard rows
                            return _stale_result(observed_watermark)

                    # Conservative equal-row-cap truncation (FS-07)
                    if (
                        validated_policy.query_budget.equal_row_cap_is_truncated
                        and progress.raw_count == max_rows
                    ):
                        truncated = True

                    # Deduplicate identical event_ids; fail closed on conflicting duplicates (FS-12)
                    for sample in batch_samples:
                        existing = seen_by_event_id.get(sample.event_id)
                        if existing is not None:
                            if existing != sample:
                                return _failure_result(
                                    code=FailureCode.CONTEXT_FAILURE,
                                    recoverable=False,
                                )
                            duplicate_samples_deduped += 1
                        else:
                            seen_by_event_id[sample.event_id] = sample

                    batches_completed += 1

                # 4. Post-fetch header watermark freshness check (FS-06 discards all fetched rows)
                if (
                    observed_watermark is not None
                    and observed_watermark < min_fresh_watermark
                ):
                    return _stale_result(observed_watermark)

                ordered_samples = tuple(
                    sorted(
                        seen_by_event_id.values(),
                        key=lambda s: (s.timestamp, str(s.event_id)),
                    )
                )
                wm_status_final: Literal["FRESH", "NOT_REPORTED"] = (
                    "FRESH" if observed_watermark is not None else "NOT_REPORTED"
                )
                return _record_result(
                    ScopedMetricReadResult(
                        coverage=ProviderCoverage(
                            provider=RCAProviderId.VICTORIAMETRICS.value,
                            available=True,
                            reason=None,
                            truncated=truncated,
                        ),
                        samples=ordered_samples,
                        failure=None,
                        watermark_at=observed_watermark,
                        watermark_status=wm_status_final,
                        staleness_reason=None,
                        accounting=_make_accounting(len(ordered_samples)),
                    )
                )
            except BaseException as exc:
                if read_span is not None and not isinstance(
                    exc, asyncio.CancelledError
                ):
                    if isinstance(exc, (RCAContextAssemblyError, RCAContextLimitError)):
                        read_span.classify_failure(
                            failure_code="INVALID_HANDOFF"
                            if exc.failure.stage == "INPUT"
                            else "CONTEXT_FAILURE",
                            recoverable=exc.failure.recoverable,
                        )
                raise


# ---------------------------------------------------------------------------
# Task 5.4-L1 — Scoped OpenSearch logs and operational-change reader
# ---------------------------------------------------------------------------

# Exact Phase 2 OpenSearch document schema (app/telemetry/persistence/search.py).
# Wire-only envelope fields (run_id, scenario_id, scenario_version,
# reproducibility_key, seed, ingested_at) are stripped by project_evidence_record.
ALLOWED_EVIDENCE_DOCUMENT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "event_id",
        "event_time",
        "tenant_id",
        "environment",
        "service",
        "event_type",
        "severity",
        "trace_id",
        "payload",
        "run_id",
        "scenario_id",
        "scenario_version",
        "reproducibility_key",
        "seed",
        "ingested_at",
    }
)
_INDEX_ALIAS_REGEX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

# Closed allowlisted log signature classifiers per Task 5.3-A1-R1 P05/M2 & 5.4-A1-R1 D54-07.
_LOG_RESOURCE_EXHAUSTION_TOKENS: frozenset[str] = frozenset(
    {
        "log.resource_exhaustion",
        "resource_exhaustion",
        "oom",
        "out_of_memory",
        "cpu_throttle",
        "cpu_throttled",
        "pool_exhausted",
        "connection_pool_exhausted",
    }
)
_LOG_RESOURCE_EXHAUSTION_PATTERN: re.Pattern[str] = re.compile(
    r"\b(?:oom|out[ _-]?of[ _-]?memory|cpu[ _-]?throttl(?:e|ed|ing)|"
    r"(?:connection[ _-]?)?pool[ _-]?exhaust(?:ed|ion)|"
    r"resource[ _-]?exhaust(?:ed|ion))\b",
    re.IGNORECASE,
)
_LOG_TIMEOUT_TOKENS: frozenset[str] = frozenset(
    {
        "log.dependency_timeout",
        "dependency_timeout",
        "timeout",
        "upstream_timeout",
        "gateway_timeout",
    }
)
_LOG_TIMEOUT_PATTERN: re.Pattern[str] = re.compile(
    r"\b(?:dependency[ _-]?timeout|upstream[ _-]?timeout|"
    r"gateway[ _-]?timeout|request[ _-]?timeout|"
    r"(?:connection|read|socket|db)[ _-]?timeout|timed[ _-]?out)\b",
    re.IGNORECASE,
)
_LOG_APP_ERROR_TOKENS: frozenset[str] = frozenset(
    {
        "log.application_error",
        "application_error",
    }
)
_LOG_APP_ERROR_OUTCOMES: frozenset[str] = frozenset({"error", "failure", "failed"})
_LOG_CATEGORY_SLUGS: dict[SymptomCategory, str] = {
    SymptomCategory.LOG_APPLICATION_ERROR: "application_error",
    SymptomCategory.LOG_DEPENDENCY_TIMEOUT: "dependency_timeout",
    SymptomCategory.LOG_RESOURCE_EXHAUSTION: "resource_exhaustion",
    SymptomCategory.LOG_UNCLASSIFIED: "unclassified",
}


class _TransientEvidenceBackendError(Exception):
    """Internal signal for FS-11 transient OpenSearch network, timeout, budget, or 408/429/5xx failures."""


class _PermanentEvidenceBackendError(Exception):
    """Internal signal for FS-12/FS-14/FS-15 permanent OpenSearch validation, scope, order, or truth failures."""


def _validate_index_alias(index_alias: str) -> str:
    if (
        type(index_alias) is not str  # noqa: E721
        or not _INDEX_ALIAS_REGEX.match(index_alias)
        or ".." in index_alias
    ):
        raise ValueError("index_alias must be a safe OpenSearch alias identifier")
    return index_alias


def _parse_utc_iso_strict(raw_value: Any, field_name: str) -> datetime:
    """Strictly parse a timezone-aware UTC ISO-8601 timestamp string."""
    if type(raw_value) is not str:  # noqa: E721
        raise ValueError(f"Field {field_name!r} must be an ISO-8601 UTC string")
    if not raw_value or raw_value != raw_value.strip():
        raise ValueError(f"Field {field_name!r} cannot be empty or padded")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_value):
        raise ValueError(f"Field {field_name!r} contains control characters")
    if "T" not in raw_value and "t" not in raw_value:
        raise ValueError(f"Field {field_name!r} must contain a time component")
    normalized = (
        f"{raw_value[:-1]}+00:00" if raw_value.endswith(("Z", "z")) else raw_value
    )
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError(f"Field {field_name!r} must be timezone-aware UTC")
    return parsed.astimezone(timezone.utc)


def derive_evidence_id(
    *,
    tenant_id: UUID,
    environment: str,
    service_id: UUID,
    source: Literal["METRIC", "LOG", "OPERATIONAL_CHANGE", "TOPOLOGY"],
    provider: str,
    source_version: str,
    source_record_id: str,
    category: str,
    redacted: bool,
) -> UUID:
    """Derive deterministic UUIDv5 evidence_id under aegisops.rca.evidence/v1."""
    projection = {
        "category": category,
        "environment": environment,
        "provider": provider,
        "redacted": redacted,
        "service_id": str(service_id),
        "source": source,
        "source_record_id": source_record_id,
        "source_version": source_version,
        "tenant_id": str(tenant_id),
    }
    digest = hashlib.sha256(_canonical_bytes(projection, MAX_CONTEXT_BYTES)).hexdigest()
    return uuid5(EVIDENCE_NAMESPACE, digest)


def _fresh_evidence_projection(
    record: _EvidenceProjection, cls: type[_EvidenceProjection]
) -> _EvidenceProjection:
    try:
        if type(record) is not cls:
            raise ValueError("Exact projected record type required")
        fresh = _fresh(record, cls)
        if fresh.trace_id is not None and contains_unsafe_rca_text(fresh.trace_id):
            raise ValueError("Unsafe trace identifier")
        return fresh
    except (ValueError, TypeError, RCAContractError) as exc:
        raise RCAContractError("Invalid projected evidence record") from exc


def _validated_projected_records(
    records: tuple[_EvidenceProjection, ...],
    cls: type[_EvidenceProjection],
    service_name_to_id: Mapping[str, UUID],
) -> tuple[_EvidenceProjection, ...]:
    if not isinstance(service_name_to_id, Mapping) or any(
        type(name) is not str or not name or type(service_id) is not UUID  # noqa: E721
        for name, service_id in service_name_to_id.items()
    ):
        raise RCAContractError("Strict str-to-UUID service mapping required")
    if len(set(service_name_to_id.values())) != len(service_name_to_id):
        raise RCAContractError("Service mapping must be one-to-one")
    if type(records) is not tuple:
        raise RCAContractError("Projected records must be a tuple")
    seen: dict[UUID, _EvidenceProjection] = {}
    scope: tuple[UUID, str] | None = None
    for record in records:
        fresh = _fresh_evidence_projection(record, cls)
        if fresh.service not in service_name_to_id:
            raise RCAContractError("Projected service is not mapped")
        current_scope = (fresh.tenant_id, fresh.environment)
        if scope is not None and current_scope != scope:
            raise RCAContractError("Projected records contain mixed scopes")
        scope = current_scope
        if fresh.event_id in seen and seen[fresh.event_id] != fresh:
            raise RCAContractError("Conflicting duplicate projected event_id")
        seen[fresh.event_id] = fresh
    return tuple(sorted(seen.values(), key=lambda v: (v.event_time, str(v.event_id))))


def classify_projected_log(
    log: ProjectedRuntimeLog,
) -> tuple[SymptomCategory, bool] | None:
    """Classify a truth-projected log into an allowlisted RCA log symptom category.

    Returns ``(category, is_redacted)`` for operational symptom or redacted logs,
    or ``None`` for normal/benign operational logs (which emit zero items and
    never fabricate healthy counterevidence).
    """
    log = _fresh_evidence_projection(log, ProjectedRuntimeLog)

    # Redacted logs (RED-01..RED-08) always map to redacted log.unclassified (FS-10)
    if log.redacted:
        return (SymptomCategory.LOG_UNCLASSIFIED, True)

    is_error_severity = log.severity in ("error", "critical")
    is_5xx = log.status_code is not None and log.status_code >= 500
    cat_lower = log.category.lower() if log.category is not None else ""
    outcome_lower = log.outcome.lower() if log.outcome is not None else ""
    text_blob = " ".join(part for part in (log.error, log.message) if part is not None)

    # 1. Normalized resource exhaustion signature (oom / cpu_throttle / pool_exhausted)
    if cat_lower in _LOG_RESOURCE_EXHAUSTION_TOKENS or (
        (is_error_severity or is_5xx)
        and (
            outcome_lower in _LOG_RESOURCE_EXHAUSTION_TOKENS
            or (
                bool(text_blob)
                and _LOG_RESOURCE_EXHAUSTION_PATTERN.search(text_blob) is not None
            )
        )
    ):
        return (SymptomCategory.LOG_RESOURCE_EXHAUSTION, False)

    # 2. Dependency timeout signature (status_code == 504 or outcome == 'timeout')
    if (
        log.status_code == 504
        or outcome_lower in _LOG_TIMEOUT_TOKENS
        or cat_lower in _LOG_TIMEOUT_TOKENS
        or (
            (is_error_severity or is_5xx)
            and bool(text_blob)
            and _LOG_TIMEOUT_PATTERN.search(text_blob) is not None
        )
    ):
        return (SymptomCategory.LOG_DEPENDENCY_TIMEOUT, False)

    # 3. Application error signature (status_code >= 500 or outcome == 'error')
    if (
        is_5xx
        or outcome_lower in _LOG_APP_ERROR_OUTCOMES
        or cat_lower in _LOG_APP_ERROR_TOKENS
    ):
        return (SymptomCategory.LOG_APPLICATION_ERROR, False)

    # 4. Valid ERROR/CRITICAL log outside closed specific signatures -> log.unclassified (M2)
    if is_error_severity:
        return (SymptomCategory.LOG_UNCLASSIFIED, False)

    # Normal INFO/DEBUG/WARNING operational log -> 0 EvidenceItems (never counterevidence)
    return None


def normalize_projected_logs(
    logs: tuple[ProjectedRuntimeLog, ...],
    *,
    service_name_to_id: Mapping[str, UUID],
) -> tuple[EvidenceItem, ...]:
    """Normalize truth-projected logs into bounded, deduplicated EvidenceItems.

    Per Task 5.4-A1-R1 D54-07 / M2 & 5.3-A1-R1 P04/P05:
    - Aggregates per ``(service_id, category, redacted)`` so repeated logs never
      inflate evidence counts or caps;
    - Maps redacted logs (RED-01..RED-08) to ``observed_value=None``,
      ``unit=None``, ``missing_reason=REDACTED``, ``redacted=True``, and opaque
      ``compute_redacted_provenance_fingerprint``;
    - Emits bounded ``<= 128``-char ``oslog:<service_id.hex>:<slug>:<event_id.hex[:16]>``
      identifiers and pinned ``source_version="opensearch-logs/v1"``;
    - Produces truth-free ``evidence_id`` and ``provenance_fingerprint`` invariant
      under seed/scenario_id/truth mutations and repeated-log duplication.
    """
    ordered_logs = _validated_projected_records(
        logs, ProjectedRuntimeLog, service_name_to_id
    )
    grouped: dict[tuple[UUID, SymptomCategory, bool], list[ProjectedRuntimeLog]] = {}

    for lg in ordered_logs:
        if lg.service not in service_name_to_id:
            raise RCAContractError(
                f"Projected log service {lg.service!r} missing from service_name_to_id bijection"
            )
        classification = classify_projected_log(lg)
        if classification is None:
            continue
        category, is_redacted = classification
        service_id = service_name_to_id[lg.service]
        grouped.setdefault((service_id, category, is_redacted), []).append(lg)

    items: list[EvidenceItem] = []
    for (service_id, category, is_redacted), bucket in grouped.items():
        first = bucket[0]
        start_at = bucket[0].event_time
        end_at = max(lg.event_time for lg in bucket)
        slug = "redacted" if is_redacted else _LOG_CATEGORY_SLUGS[category]
        source_record_id = f"oslog:{service_id.hex}:{slug}:{first.event_id.hex[:16]}"

        if is_redacted:
            provenance_fp = compute_redacted_provenance_fingerprint(
                tenant_id=first.tenant_id,
                environment=first.environment,
                provider=RCAProviderId.OPENSEARCH_LOGS.value,
                source_record_id=source_record_id,
            )
            observed_value: float | None = None
            unit: str | None = None
            missing_reason: MissingReason | None = MissingReason.REDACTED
        else:
            provenance_projection = {
                "category": category.value,
                "environment": first.environment,
                "first_event_id": str(first.event_id),
                "provider": RCAProviderId.OPENSEARCH_LOGS.value,
                "redacted": False,
                "service_id": str(service_id),
                "source": "LOG",
                "source_record_id": source_record_id,
                "source_version": OPENSEARCH_LOGS_SOURCE_VERSION,
                "tenant_id": str(first.tenant_id),
            }
            provenance_fp = hashlib.sha256(
                _canonical_bytes(provenance_projection, MAX_CONTEXT_BYTES)
            ).hexdigest()
            observed_value = float(len(bucket))
            unit = "count"
            missing_reason = None

        evidence_id = derive_evidence_id(
            tenant_id=first.tenant_id,
            environment=first.environment,
            service_id=service_id,
            source="LOG",
            provider=RCAProviderId.OPENSEARCH_LOGS.value,
            source_version=OPENSEARCH_LOGS_SOURCE_VERSION,
            source_record_id=source_record_id,
            category=category.value,
            redacted=is_redacted,
        )
        items.append(
            EvidenceItem(
                evidence_id=evidence_id,
                tenant_id=first.tenant_id,
                environment=first.environment,
                service_id=service_id,
                source="LOG",
                provider=RCAProviderId.OPENSEARCH_LOGS.value,
                source_version=OPENSEARCH_LOGS_SOURCE_VERSION,
                source_record_id=source_record_id,
                provenance_fingerprint=provenance_fp,
                category=category.value,
                start_at=start_at,
                end_at=end_at,
                observed_value=observed_value,
                unit=unit,
                missing_reason=missing_reason,
                redacted=is_redacted,
            )
        )

    items.sort(key=lambda item: (item.start_at, str(item.evidence_id)))
    return tuple(items)


def normalize_projected_operational_changes(
    changes: tuple[ProjectedOperationalChange, ...],
    *,
    service_name_to_id: Mapping[str, UUID],
) -> tuple[EvidenceItem, ...]:
    """Normalize genuine allowlisted operational deployment records to EvidenceItems.

    Only genuine ``ProjectedOperationalChange`` records (``marker=="deployment_changed"``)
    produce ``change.deployment_config`` items. Absence of operational records returns
    ``()`` and never fabricates ``change.deployment_config`` or
    ``counter.no_operational_change``.
    """
    ordered_changes = _validated_projected_records(
        changes, ProjectedOperationalChange, service_name_to_id
    )
    items: list[EvidenceItem] = []

    for ch in ordered_changes:
        if type(ch) is not ProjectedOperationalChange:
            raise RCAContractError("ProjectedOperationalChange instance required")
        if ch.service not in service_name_to_id:
            raise RCAContractError(
                f"Projected operational change service {ch.service!r} missing from service_name_to_id bijection"
            )
        service_id = service_name_to_id[ch.service]
        source_record_id = f"oschg:{ch.event_id}"
        category = SymptomCategory.CHANGE_DEPLOYMENT_CONFIG.value
        provenance_projection = {
            "category": category,
            "change_type": ch.change_type,
            "deployment_version": ch.deployment_version,
            "environment": ch.environment,
            "event_id": str(ch.event_id),
            "event_time": _format_utc_z(ch.event_time),
            "marker": ch.marker,
            "provider": RCAProviderId.OPENSEARCH_CHANGES.value,
            "service_id": str(service_id),
            "source": "OPERATIONAL_CHANGE",
            "source_record_id": source_record_id,
            "source_version": OPENSEARCH_CHANGES_SOURCE_VERSION,
            "tenant_id": str(ch.tenant_id),
        }
        provenance_fp = hashlib.sha256(
            _canonical_bytes(provenance_projection, MAX_CONTEXT_BYTES)
        ).hexdigest()
        evidence_id = derive_evidence_id(
            tenant_id=ch.tenant_id,
            environment=ch.environment,
            service_id=service_id,
            source="OPERATIONAL_CHANGE",
            provider=RCAProviderId.OPENSEARCH_CHANGES.value,
            source_version=OPENSEARCH_CHANGES_SOURCE_VERSION,
            source_record_id=source_record_id,
            category=category,
            redacted=False,
        )
        items.append(
            EvidenceItem(
                evidence_id=evidence_id,
                tenant_id=ch.tenant_id,
                environment=ch.environment,
                service_id=service_id,
                source="OPERATIONAL_CHANGE",
                provider=RCAProviderId.OPENSEARCH_CHANGES.value,
                source_version=OPENSEARCH_CHANGES_SOURCE_VERSION,
                source_record_id=source_record_id,
                provenance_fingerprint=provenance_fp,
                category=category,
                start_at=ch.event_time,
                end_at=ch.event_time,
                observed_value=1.0,
                unit="count",
                missing_reason=None,
                redacted=False,
            )
        )

    items.sort(key=lambda item: (item.start_at, str(item.evidence_id)))
    return tuple(items)


def build_scoped_evidence_dsl(
    *,
    provider: Literal[RCAProviderId.OPENSEARCH_LOGS, RCAProviderId.OPENSEARCH_CHANGES],
    tenant_id: UUID,
    environment: str,
    eligible_service_names: tuple[str, ...],
    window_start: datetime,
    effective_window_end: datetime,
    max_rows_per_request: int,
    search_after: list[int | str] | None = None,
) -> dict[str, Any]:
    """Build mandatory server-side scoped OpenSearch DSL reusing ``build_evidence_dsl``.

    Injects server-side ``tenant_id``, ``environment``, and ``terms(service)``
    predicates alongside ``event_type``, ``range(event_time)``, and (for
    ``opensearch_changes``) ``payload.marker="deployment_changed"`` BEFORE HTTP
    dispatch, enforces deterministic ``sort=[event_time ASC, event_id ASC]``,
    and attaches validated ``search_after`` for pagination.
    """
    if provider not in (
        RCAProviderId.OPENSEARCH_LOGS,
        RCAProviderId.OPENSEARCH_CHANGES,
    ):
        raise ValueError(
            "Scoped OpenSearch DSL only supports opensearch_logs or opensearch_changes"
        )
    if type(tenant_id) is not UUID:
        raise ValueError("Canonical UUID required for tenant_id")
    if not environment:
        raise ValueError("Non-empty environment required")
    if not eligible_service_names:
        raise ValueError("At least one eligible service name required")
    if (
        not isinstance(window_start, datetime)
        or window_start.utcoffset() != timedelta(0)
        or not isinstance(effective_window_end, datetime)
        or effective_window_end.utcoffset() != timedelta(0)
    ):
        raise ValueError("Timezone-aware UTC window bounds required")
    if window_start > effective_window_end:
        raise ValueError("window_start cannot exceed effective_window_end")
    if type(max_rows_per_request) is not int or not (1 <= max_rows_per_request <= 1000):  # noqa: E721
        raise ValueError("max_rows_per_request must be an integer in [1, 1000]")

    sorted_services = tuple(sorted(set(eligible_service_names)))
    expected_event_type = (
        EventType.LOG if provider == RCAProviderId.OPENSEARCH_LOGS else EventType.SYSTEM
    )
    marker_filter = (
        "deployment_changed" if provider == RCAProviderId.OPENSEARCH_CHANGES else None
    )

    # Reuse approved Phase 2 DSL builder without calling EvidenceQueryAdapter.query
    base_query = EvidenceQuery(
        start_time=window_start.astimezone(timezone.utc),
        end_time=effective_window_end.astimezone(timezone.utc),
        event_type=expected_event_type,
        marker=marker_filter,
        limit=max_rows_per_request,
    )
    dsl = build_evidence_dsl(base_query)

    base_filters = list(dsl["query"]["bool"]["filter"])
    scoped_filters: list[dict[str, Any]] = [
        {"term": {"tenant_id": str(tenant_id)}},
        {"term": {"environment": environment}},
        {"terms": {"service": list(sorted_services)}},
        *base_filters,
    ]
    dsl["query"] = {"bool": {"filter": scoped_filters}}
    dsl["size"] = max_rows_per_request
    dsl["sort"] = [
        {"event_time": {"order": "asc"}},
        {"event_id": {"order": "asc"}},
    ]

    if search_after is not None:
        if (
            not isinstance(search_after, list)
            or len(search_after) != 2
            or isinstance(search_after[0], bool)
            or not isinstance(search_after[0], (int, str))
            or (isinstance(search_after[0], str) and not search_after[0].strip())
            or type(search_after[1]) is not str  # noqa: E721
        ):
            raise ValueError(
                "search_after must be a 2-element [timestamp, event_id] list"
            )
        _parse_canonical_uuid_label(search_after[1], "search_after[1]")
        dsl["search_after"] = [search_after[0], search_after[1]]

    return dsl


class ScopedEvidenceReadRequest(Contract):
    """Strict pre-dispatch scoped request for bounded OpenSearch log/change reading."""

    provider: Literal[RCAProviderId.OPENSEARCH_LOGS, RCAProviderId.OPENSEARCH_CHANGES]
    tenant_id: CanonicalUUID
    environment: Identifier
    eligible_service_names: Annotated[
        tuple[Identifier, ...],
        Field(min_length=1, max_length=MAX_ELIGIBLE_QUERY_SERVICES),
    ]
    service_name_to_id: Annotated[
        tuple[ServiceIdentityMapping, ...],
        Field(min_length=1, max_length=4096),
    ]
    window_start: UTC
    effective_window_end: UTC
    reference_last_seen_at: UTC
    policy: RCAPolicyConfig
    watermark_input: ProviderWatermarkInput | None = None

    @field_validator("eligible_service_names")
    @classmethod
    def _sort_services(cls, value: tuple[Identifier, ...]) -> tuple[Identifier, ...]:
        return _ordered_unique(value)

    @field_validator("service_name_to_id")
    @classmethod
    def _sort_mappings(
        cls, value: tuple[ServiceIdentityMapping, ...]
    ) -> tuple[ServiceIdentityMapping, ...]:
        ordered = _ordered_unique(value, lambda m: m.service_name)
        if len({m.service_id for m in ordered}) != len(ordered):
            raise ValueError("Duplicate service_id in service_name_to_id bijection")
        return ordered

    @model_validator(mode="after")
    def _validate_scope_and_window(self) -> ScopedEvidenceReadRequest:
        by_name = {m.service_name: m for m in self.service_name_to_id}
        for svc_name in self.eligible_service_names:
            mapping = by_name.get(svc_name)
            if mapping is None:
                raise ValueError(
                    f"Eligible service {svc_name!r} missing from service_name_to_id bijection"
                )
            if mapping.service_type == ServiceType.EXTERNAL:
                raise ValueError(
                    f"EXTERNAL service {svc_name!r} is forbidden in eligible_service_names"
                )
        if self.window_start > self.effective_window_end:
            raise ValueError("window_start cannot exceed effective_window_end")
        if (
            self.reference_last_seen_at < self.window_start
            or self.reference_last_seen_at > self.effective_window_end
        ):
            raise ValueError(
                "reference_last_seen_at must lie within [window_start, effective_window_end]"
            )
        max_window_end = self.reference_last_seen_at + timedelta(
            seconds=self.policy.window.lookahead_seconds
        )
        if self.effective_window_end > max_window_end:
            raise ValueError(
                "effective_window_end exceeds reference_last_seen_at + policy.window.lookahead_seconds"
            )
        if (
            self.watermark_input is not None
            and self.watermark_input.provider != self.provider
        ):
            raise ValueError(
                f"watermark_input.provider must be {self.provider.value!r}"
            )
        return self

    @classmethod
    def from_admitted_context(
        cls,
        admitted: AdmittedGraphContext,
        *,
        provider: Literal[
            RCAProviderId.OPENSEARCH_LOGS, RCAProviderId.OPENSEARCH_CHANGES
        ],
        watermark_input: ProviderWatermarkInput | None = None,
    ) -> ScopedEvidenceReadRequest:
        """Build a validated OpenSearch read request directly from AdmittedGraphContext."""
        try:
            if type(admitted) is not AdmittedGraphContext:
                raise ValueError("AdmittedGraphContext instance required")
            fresh_admitted = _fresh(admitted, AdmittedGraphContext)
            return cls(
                provider=provider,
                tenant_id=fresh_admitted.rca_input.source.tenant_id,
                environment=fresh_admitted.rca_input.source.environment,
                eligible_service_names=fresh_admitted.eligible_service_names,
                service_name_to_id=fresh_admitted.service_name_to_id,
                window_start=fresh_admitted.evidence_window.window_start,
                effective_window_end=fresh_admitted.evidence_window.effective_window_end,
                reference_last_seen_at=fresh_admitted.rca_input.source.last_seen_at,
                policy=fresh_admitted.policy,
                watermark_input=watermark_input,
            )
        except Exception as exc:
            raise RCAContextAssemblyError(
                "Failed to build scoped evidence read request from AdmittedGraphContext",
                failure=RCAFailure(
                    stage="INPUT",
                    code=FailureCode.INVALID_HANDOFF,
                    recoverable=False,
                ),
            ) from exc


class ScopedEvidenceReadResult(Contract):
    """Frozen result of bounded OpenSearch log or operational-change reading & normalization."""

    schema_version: Literal["rca-evidence-read/1.0"] = (
        SUPPORTED_EVIDENCE_READ_SCHEMA_VERSION
    )
    provider: Literal[RCAProviderId.OPENSEARCH_LOGS, RCAProviderId.OPENSEARCH_CHANGES]
    enabled: bool
    coverage: ProviderCoverage | None = None
    projected_logs: tuple[ProjectedRuntimeLog, ...] = ()
    projected_changes: tuple[ProjectedOperationalChange, ...] = ()
    evidence: tuple[EvidenceItem, ...] = ()
    quarantined_control_marker_count: Annotated[int, Field(strict=True, ge=0)] = 0
    failure: RCAFailure | None = None
    watermark_at: UTC | None = None
    watermark_status: Literal["FRESH", "STALE", "NOT_REPORTED"]
    staleness_reason: Literal["PROVIDER_WATERMARK_STALE"] | None = None
    accounting: ProviderRequestAccounting

    @model_validator(mode="after")
    def _reconcile_result(self) -> ScopedEvidenceReadResult:
        if self.accounting.provider != self.provider:
            raise ValueError("accounting.provider must match result.provider")

        if (
            self.provider == RCAProviderId.OPENSEARCH_LOGS
            and self.quarantined_control_marker_count != 0
        ):
            raise ValueError("Log provider cannot quarantine SYSTEM control markers")

        if not self.enabled:
            if self.provider != RCAProviderId.OPENSEARCH_CHANGES:
                raise ValueError(
                    "Only optional opensearch_changes provider can be disabled"
                )
            if self.coverage is not None:
                raise ValueError(
                    "Disabled optional provider must omit coverage (FS-01)"
                )
            if (
                self.projected_logs
                or self.projected_changes
                or self.evidence
                or self.quarantined_control_marker_count != 0
                or self.failure is not None
                or self.watermark_at is not None
                or self.watermark_status != "NOT_REPORTED"
                or self.staleness_reason is not None
            ):
                raise ValueError(
                    "Disabled optional provider must emit zero items/failures"
                )
            if (
                self.accounting.requests_charged != 0
                or self.accounting.requests_dispatched != 0
                or self.accounting.batches_planned != 0
                or self.accounting.batches_completed != 0
                or self.accounting.raw_samples_parsed != 0
                or self.accounting.unique_samples_retained != 0
                or self.accounting.duplicate_samples_deduped != 0
            ):
                raise ValueError("Disabled optional provider must dispatch 0 requests")
            return self

        if self.coverage is None:
            raise ValueError("Enabled OpenSearch provider must record ProviderCoverage")
        if self.coverage.provider != self.provider.value:
            raise ValueError("coverage.provider must match result.provider")

        if self.provider == RCAProviderId.OPENSEARCH_LOGS and self.projected_changes:
            raise ValueError("opensearch_logs result cannot carry projected_changes")
        if self.provider == RCAProviderId.OPENSEARCH_CHANGES and self.projected_logs:
            raise ValueError("opensearch_changes result cannot carry projected_logs")

        if self.watermark_status == "NOT_REPORTED":
            if self.watermark_at is not None or self.staleness_reason is not None:
                raise ValueError(
                    "NOT_REPORTED watermark cannot carry watermark_at or staleness_reason"
                )
        elif self.watermark_status == "FRESH":
            if self.watermark_at is None or self.staleness_reason is not None:
                raise ValueError(
                    "FRESH watermark requires watermark_at and no staleness_reason"
                )
        else:
            if (
                self.watermark_at is None
                or self.staleness_reason != "PROVIDER_WATERMARK_STALE"
            ):
                raise ValueError(
                    "STALE watermark requires watermark_at and PROVIDER_WATERMARK_STALE"
                )

        if self.coverage.available:
            if self.failure is not None:
                raise ValueError("Available evidence coverage cannot carry RCAFailure")
            if self.watermark_status == "STALE":
                raise ValueError("Stale evidence provider cannot report available=True")
            retained_count = (
                len(self.projected_logs)
                if self.provider == RCAProviderId.OPENSEARCH_LOGS
                else len(self.projected_changes)
            )
            if self.accounting.unique_samples_retained != retained_count:
                raise ValueError(
                    "accounting.unique_samples_retained must equal retained projected count"
                )
            if (
                self.accounting.unique_samples_retained
                + self.accounting.duplicate_samples_deduped
                + self.quarantined_control_marker_count
                != self.accounting.raw_samples_parsed
            ):
                raise ValueError(
                    "Retained + deduplicated + quarantined must equal raw_samples_parsed"
                )
            expected_source = (
                "LOG"
                if self.provider == RCAProviderId.OPENSEARCH_LOGS
                else "OPERATIONAL_CHANGE"
            )
            for item in self.evidence:
                if (
                    item.provider != self.provider.value
                    or item.source != expected_source
                ):
                    raise ValueError(
                        "Normalized EvidenceItem provider/source disagrees with reader provider"
                    )
        else:
            if (
                self.projected_logs
                or self.projected_changes
                or self.evidence
                or self.accounting.unique_samples_retained != 0
            ):
                raise ValueError(
                    "Unavailable evidence provider must retain 0 items (models.py:393)"
                )
            if self.staleness_reason == "PROVIDER_WATERMARK_STALE":
                if (
                    self.coverage.reason != MissingReason.UNAVAILABLE
                    or self.coverage.truncated
                    or self.failure is not None
                ):
                    raise ValueError("Stale watermark result violates FS-06 invariants")
            else:
                if (
                    self.coverage.reason != MissingReason.PROVIDER_FAILURE
                    or self.coverage.truncated
                    or self.failure is None
                ):
                    raise ValueError(
                        "Failed evidence provider result must carry PROVIDER_FAILURE and RCAFailure"
                    )
                if self.failure.stage != "CONTEXT" or self.failure.code not in (
                    FailureCode.CONTEXT_FAILURE,
                    FailureCode.LIMIT_EXCEEDED,
                ):
                    raise ValueError(
                        "Evidence reader RCAFailure must use CONTEXT stage and CONTEXT_FAILURE|LIMIT_EXCEEDED"
                    )

        # Verify canonical deterministic ordering & uniqueness
        seen_log_ids: set[UUID] = set()
        prev_log_key: tuple[datetime, str] | None = None
        for lg in self.projected_logs:
            if lg.event_id in seen_log_ids:
                raise ValueError("Duplicate event_id in projected_logs")
            seen_log_ids.add(lg.event_id)
            cur_log_key = (lg.event_time, str(lg.event_id))
            if prev_log_key is not None and cur_log_key < prev_log_key:
                raise ValueError(
                    "projected_logs must be sorted canonically by (event_time ASC, event_id ASC)"
                )
            prev_log_key = cur_log_key

        seen_chg_ids: set[UUID] = set()
        prev_chg_key: tuple[datetime, str] | None = None
        for ch in self.projected_changes:
            if ch.event_id in seen_chg_ids:
                raise ValueError("Duplicate event_id in projected_changes")
            seen_chg_ids.add(ch.event_id)
            cur_chg_key = (ch.event_time, str(ch.event_id))
            if prev_chg_key is not None and cur_chg_key < prev_chg_key:
                raise ValueError(
                    "projected_changes must be sorted canonically by (event_time ASC, event_id ASC)"
                )
            prev_chg_key = cur_chg_key

        seen_ev_ids: set[UUID] = set()
        prev_ev_key: tuple[datetime, str] | None = None
        for item in self.evidence:
            if item.evidence_id in seen_ev_ids:
                raise ValueError("Duplicate evidence_id in normalized evidence")
            seen_ev_ids.add(item.evidence_id)
            cur_ev_key = (item.start_at, str(item.evidence_id))
            if prev_ev_key is not None and cur_ev_key < prev_ev_key:
                raise ValueError(
                    "Normalized evidence must be sorted canonically by (start_at ASC, evidence_id ASC)"
                )
            prev_ev_key = cur_ev_key

        return self


def _validate_raw_evidence_response_before_parse(
    body: Any,
    *,
    max_rows_per_request: int,
    prev_page_last_key: tuple[int | datetime, str] | None,
    progress: _BatchProgress | None = None,
) -> tuple[int, tuple[int | datetime, str] | None, list[int | str] | None]:
    """Inspect raw OpenSearch hits BEFORE ``parse_evidence_response`` (B3 / FS-12 / FS-13 / FS-15).

    Enforces:
    - Exact hits envelope shape and ``len(hits) <= max_rows_per_request`` (FS-13);
    - Closed Phase 2 top-level ``_source`` allowlist (blocking undeclared/truth keys);
    - Strict UTC timestamps, canonical UUIDs, non-bool uint64 seeds, dict payload;
    - Non-decreasing wire order on ``(event_time ASC, str(event_id) ASC)``;
    - Validated wire ``sort`` arrays when present;
    - Strict cross-page monotonicity relative to ``prev_page_last_key``;
    - Native 2-element ``hits[-1]["sort"]`` forwarding (fallback ``[iso, uuid]``
      ONLY when a unit-test mock omits ``"sort"``).
    """
    if not isinstance(body, dict):
        raise _PermanentEvidenceBackendError(
            f"Expected JSON object from OpenSearch, got {type(body).__name__}"
        )
    hits_block = body.get("hits")
    if not isinstance(hits_block, dict):
        raise _PermanentEvidenceBackendError(
            "Missing 'hits' object in OpenSearch response"
        )
    hits_list = hits_block.get("hits")
    if not isinstance(hits_list, list):
        raise _PermanentEvidenceBackendError(
            "Missing 'hits.hits' list in OpenSearch response"
        )

    hit_count = len(hits_list)
    if progress is not None:
        progress.raw_count = hit_count
    if hit_count > max_rows_per_request:
        raise _RowLimitExceeded(
            f"OpenSearch page returned {hit_count} hits exceeding max_rows_per_request ({max_rows_per_request})"
        )
    if hit_count == 0:
        return (0, None, None)

    first_wire_key: tuple[int | datetime, str] | None = None
    prev_wire_key: tuple[int | datetime, str] | None = None
    has_sort: bool | None = None

    for hit in hits_list:
        if not isinstance(hit, dict):
            raise _PermanentEvidenceBackendError(
                "Malformed hit entry in OpenSearch response"
            )
        source = hit.get("_source")
        if not isinstance(source, dict):
            raise _PermanentEvidenceBackendError(
                "Missing or invalid '_source' object in OpenSearch hit"
            )

        undeclared_source = set(source.keys()) - ALLOWED_EVIDENCE_DOCUMENT_KEYS
        if undeclared_source:
            raise _PermanentEvidenceBackendError(
                f"Undeclared or forbidden top-level _source keys rejected: {sorted(undeclared_source)}"
            )

        raw_payload = source.get("payload", {})
        if not isinstance(raw_payload, dict):
            raise _PermanentEvidenceBackendError(
                "OpenSearch _source.payload must be a JSON object"
            )

        try:
            for field in (
                "schema_version",
                "environment",
                "service",
                "event_type",
                "severity",
                "scenario_id",
                "scenario_version",
                "reproducibility_key",
            ):
                value = (
                    source.get(field, "1.0")
                    if field == "schema_version"
                    else source[field]
                )
                if type(value) is not str or not value:  # noqa: E721
                    raise ValueError(f"{field} must be a nonempty string")
            if (
                source.get("trace_id") is not None
                and type(source["trace_id"]) is not str  # noqa: E721
            ):
                raise ValueError("trace_id must be a string or None")
            raw_event_id = source["event_id"]
            if type(raw_event_id) is not str:  # noqa: E721
                raise ValueError("event_id must be a canonical UUID string")
            event_id = _parse_canonical_uuid_label(raw_event_id, "event_id")

            raw_tenant_id = source["tenant_id"]
            if type(raw_tenant_id) is not str:  # noqa: E721
                raise ValueError("tenant_id must be a canonical UUID string")
            _parse_canonical_uuid_label(raw_tenant_id, "tenant_id")

            raw_run_id = source["run_id"]
            if type(raw_run_id) is not str:  # noqa: E721
                raise ValueError("run_id must be a canonical UUID string")
            _parse_canonical_uuid_label(raw_run_id, "run_id")

            event_time_utc = _parse_utc_iso_strict(source["event_time"], "event_time")
            _parse_utc_iso_strict(source["ingested_at"], "ingested_at")

            raw_seed = source["seed"]
            if isinstance(raw_seed, bool):
                raise ValueError("seed cannot be boolean")
            if isinstance(raw_seed, int):
                seed_val = raw_seed
            elif isinstance(raw_seed, str) and _UINT_REGEX.match(raw_seed):
                seed_val = int(raw_seed)
            else:
                raise ValueError("seed must be uint64 integer or decimal string")
            if seed_val < 0 or seed_val > MAX_UINT64:
                raise ValueError("seed out of uint64 range")
        except (KeyError, ValueError, TypeError) as exc:
            raise _PermanentEvidenceBackendError(
                f"Malformed OpenSearch _source fields: {exc}"
            ) from exc

        if has_sort is not None and has_sort != ("sort" in hit):
            raise _PermanentEvidenceBackendError(
                "Inconsistent hit.sort presence across page"
            )
        has_sort = "sort" in hit
        cur_wire_key: tuple[int | datetime, str] = (event_time_utc, str(event_id))
        if has_sort:
            raw_sort = hit["sort"]
            if not isinstance(raw_sort, list) or len(raw_sort) != 2:
                raise _PermanentEvidenceBackendError(
                    "OpenSearch hit.sort must be a 2-element [event_time, event_id] list"
                )
            raw_sort_ts, raw_sort_id = raw_sort[0], raw_sort[1]
            if type(raw_sort_id) is not str or raw_sort_id != str(event_id):  # noqa: E721
                raise _PermanentEvidenceBackendError(
                    "OpenSearch hit.sort[1] must equal canonical event_id"
                )
            if isinstance(raw_sort_ts, bool):
                raise _PermanentEvidenceBackendError(
                    "OpenSearch hit.sort[0] cannot be boolean"
                )
            if isinstance(raw_sort_ts, int):
                expected_ms = (event_time_utc - _UNIX_EPOCH) // timedelta(
                    milliseconds=1
                )
                if raw_sort_ts != expected_ms:
                    raise _PermanentEvidenceBackendError(
                        "OpenSearch hit.sort[0] epoch-ms disagrees with _source.event_time"
                    )
                cur_wire_key = (raw_sort_ts, raw_sort_id)
            elif isinstance(raw_sort_ts, str):
                try:
                    sort_dt = _parse_utc_iso_strict(raw_sort_ts, "hit.sort[0]")
                except ValueError as exc:
                    raise _PermanentEvidenceBackendError(str(exc)) from exc
                if sort_dt != event_time_utc:
                    raise _PermanentEvidenceBackendError(
                        "OpenSearch hit.sort[0] ISO timestamp disagrees with _source.event_time"
                    )
                cur_wire_key = (sort_dt, raw_sort_id)
            else:
                raise _PermanentEvidenceBackendError(
                    "OpenSearch hit.sort[0] must be epoch-ms int or UTC ISO string"
                )
        if first_wire_key is None:
            first_wire_key = cur_wire_key
        if prev_wire_key is not None:
            if type(cur_wire_key[0]) is not type(prev_wire_key[0]):  # noqa: E721
                raise _PermanentEvidenceBackendError(
                    "Inconsistent hit.sort[0] types across page"
                )
            if cur_wire_key < prev_wire_key:  # type: ignore[operator]
                raise _PermanentEvidenceBackendError("Unsorted OpenSearch wire hits")
        prev_wire_key = cur_wire_key

    assert first_wire_key is not None and prev_wire_key is not None
    if prev_page_last_key is not None:
        if type(first_wire_key[0]) is not type(prev_page_last_key[0]):  # noqa: E721
            raise _PermanentEvidenceBackendError(
                "Inconsistent cursor timestamp types across pages"
            )
        if first_wire_key <= prev_page_last_key:  # type: ignore[operator]
            raise _PermanentEvidenceBackendError(
                "OpenSearch page failed to advance strictly beyond previous page cursor"
            )

    last_hit = hits_list[-1]
    if has_sort:
        next_cursor: list[int | str] = [last_hit["sort"][0], last_hit["sort"][1]]
    else:
        next_cursor = [event_time_utc.isoformat(), prev_wire_key[1]]

    return (hit_count, prev_wire_key, next_cursor)


class ScopedEvidenceReader:
    """Bounded read-only RCA OpenSearch reader for logs and operational changes.

    Reuses ``build_evidence_dsl`` and ``parse_evidence_response`` while enforcing
    mandatory server-side ``tenant_id``, ``environment``, ``terms(service)``,
    ``event_type``, ``range(event_time)``, and ``payload.marker`` predicates,
    64 KiB/2 MiB streaming limits, wire-order & ``search_after`` monotonicity,
    ``project_evidence_record`` truth-boundary projection + redaction, and
    normalization into ``EvidenceItem``s.

    Never closes caller-owned ``httpx.AsyncClient`` instances.
    """

    def __init__(
        self,
        base_url: str = settings.OPENSEARCH_URL,
        *,
        user: str | None | object = _UNSET,
        password: str | None | object = _UNSET,
        index_alias: str = EVIDENCE_ALIAS,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if client is not None and not isinstance(client, httpx.AsyncClient):
            raise TypeError("client must be an httpx.AsyncClient instance or None")
        self.base_url = _validate_base_url(base_url)
        self.index_alias = _validate_index_alias(index_alias)
        self.search_url = f"{self.base_url}/{self.index_alias}/_search"
        if (user is _UNSET) != (password is _UNSET):
            raise ValueError("Both user and password must be supplied together")
        explicit_auth = user is not _UNSET
        if not explicit_auth:
            user = settings.OPENSEARCH_USER if client is None else None
            password = settings.OPENSEARCH_PASSWORD if client is None else None
        if (user is None) != (password is None) or any(
            value is not None and type(value) is not str  # noqa: E721
            for value in (user, password)
        ):
            raise ValueError("Credentials must be two strings or both None")
        self.user = cast(str | None, user)
        self.password = cast(str | None, password)
        self._request_auth = (
            (self._get_auth() or httpx.Auth())
            if explicit_auth or client is None
            else httpx.USE_CLIENT_DEFAULT
        )
        self._external_client = client
        self._client: httpx.AsyncClient | None = client

    def _get_auth(self) -> httpx.BasicAuth | None:
        if self.user is not None and self.password is not None:
            return httpx.BasicAuth(self.user, self.password)
        return None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                auth=self._get_auth(),
                follow_redirects=False,
            )
        return self._client

    async def close(self) -> None:
        """Close the HTTP client ONLY if created internally by this reader."""
        if self._client is not None and self._client is not self._external_client:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> ScopedEvidenceReader:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: Any,
    ) -> None:
        await self.close()

    async def _stream_single_page(
        self,
        *,
        client: httpx.AsyncClient,
        request: ScopedEvidenceReadRequest,
        dsl: dict[str, Any],
        effective_timeout: float,
        budget: ProviderRequestBudget,
        max_stream_bytes: int,
        stream_chunk_bytes: int,
        max_rows_per_request: int,
        prev_page_last_key: tuple[int | datetime, str] | None,
        progress: _BatchProgress,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
        page_index: int | None = None,
    ) -> tuple[
        list[EvidenceRecord],
        int,
        tuple[int | datetime, str] | None,
        list[int | str] | None,
        datetime | None,
    ]:
        """Execute and stream one read-only POST /<alias>/_search page."""
        from app.rca.observability import (
            active_observer,
            default_unauthenticated_provenance,
        )

        obs = active_observer(observer)
        page_ordinal = (
            page_index
            if type(page_index) is int and page_index >= 1  # noqa: E721
            else 1
        )
        attempt_prov = (
            observation_provenance
            if obs is not None and observation_provenance is not None
            else default_unauthenticated_provenance()
            if obs is not None
            else None
        )
        attempt_cm: AbstractContextManager[Any] = (
            obs.operation(
                "provider.evidence_attempt",
                route="EVIDENCE_PAGE_ATTEMPT",
                provenance=attempt_prov,
                parent_operation_id=parent_operation_id,
                attempt_number=page_ordinal,
                page_index=page_ordinal,
                provider_id=request.provider.value,
                network_send_started=False,
            )
            if obs is not None and attempt_prov is not None
            else nullcontext(None)
        )

        with attempt_cm as attempt_span:
            try:
                request_deadline_ns = budget.now_ns() + int(
                    effective_timeout * 1_000_000_000
                )

                def _step_timeout() -> float:
                    rem_req = (request_deadline_ns - budget.now_ns()) / 1_000_000_000.0
                    return min(rem_req, budget.effective_timeout_seconds())

                header_watermark: datetime | None = None
                stream_cm = client.stream(
                    "POST",
                    self.search_url,
                    json=dsl,
                    headers={
                        "Accept": "application/json",
                        "Accept-Encoding": "identity",
                        "Content-Type": "application/json",
                    },
                    timeout=httpx.Timeout(effective_timeout),
                    auth=self._request_auth,
                    follow_redirects=False,
                )

                step_t = _step_timeout()
                if step_t <= 0.0:
                    progress.timed_out = True
                    raise _TransientEvidenceBackendError(
                        "Monotonic deadline expired before OpenSearch page dispatch"
                    )

                progress.dispatched = True
                if attempt_span is not None:
                    attempt_span.set_fields(network_send_started=True)
                try:
                    async with asyncio.timeout(step_t):
                        response = await stream_cm.__aenter__()
                except (
                    TimeoutError,
                    httpx.TimeoutException,
                    httpx.NetworkError,
                ) as exc:
                    if isinstance(exc, (TimeoutError, httpx.TimeoutException)):
                        progress.timed_out = True
                    raise _TransientEvidenceBackendError(
                        f"OpenSearch search request failed or timed out: {exc}"
                    ) from exc
                except httpx.HTTPError as exc:
                    raise _PermanentEvidenceBackendError(
                        f"OpenSearch HTTP protocol error: {exc}"
                    ) from exc

                try:
                    status = response.status_code
                    if status != 200:
                        if status == 408:
                            progress.timed_out = True
                        if status in _TRANSIENT_HTTP_STATUSES or 500 <= status <= 599:
                            raise _TransientEvidenceBackendError(
                                f"OpenSearch transient HTTP {status}"
                            )
                        raise _PermanentEvidenceBackendError(
                            f"OpenSearch permanent HTTP {status}"
                        )

                    raw_wm = response.headers.get(WATERMARK_HEADER_NAME)
                    if raw_wm is not None:
                        try:
                            header_watermark = _parse_watermark_header(raw_wm)
                        except QueryResponseValidationError as exc:
                            raise _PermanentEvidenceBackendError(str(exc)) from exc

                    raw_content_length = response.headers.get("Content-Length")
                    if raw_content_length is not None:
                        try:
                            declared_len = int(raw_content_length.strip())
                        except ValueError as exc:
                            raise _PermanentEvidenceBackendError(
                                "Invalid Content-Length header from OpenSearch"
                            ) from exc
                        if declared_len < 0:
                            raise _PermanentEvidenceBackendError(
                                "Negative Content-Length header from OpenSearch"
                            )
                        if declared_len > max_stream_bytes:
                            raise _StreamByteLimitExceeded(
                                f"Declared Content-Length {declared_len} exceeds {max_stream_bytes} bytes"
                            )

                    chunks: list[bytes] = []
                    byte_iter = response.aiter_bytes(chunk_size=stream_chunk_bytes)
                    try:
                        while True:
                            step_t = _step_timeout()
                            if step_t <= 0.0:
                                progress.timed_out = True
                                raise _TransientEvidenceBackendError(
                                    "Monotonic deadline expired while streaming OpenSearch response"
                                )
                            try:
                                async with asyncio.timeout(step_t):
                                    chunk = await byte_iter.__anext__()
                            except StopAsyncIteration:
                                break
                            except (
                                TimeoutError,
                                httpx.TimeoutException,
                                httpx.NetworkError,
                            ) as exc:
                                if isinstance(
                                    exc, (TimeoutError, httpx.TimeoutException)
                                ):
                                    progress.timed_out = True
                                raise _TransientEvidenceBackendError(
                                    f"OpenSearch stream interrupted or timed out: {exc}"
                                ) from exc
                            except httpx.HTTPError as exc:
                                raise _PermanentEvidenceBackendError(
                                    f"OpenSearch stream protocol error: {exc}"
                                ) from exc

                            if not chunk:
                                continue
                            progress.bytes_read += len(chunk)
                            # Enforce 2 MiB ceiling BEFORE concatenating or parsing JSON.
                            if progress.bytes_read > max_stream_bytes:
                                raise _StreamByteLimitExceeded(
                                    f"Streamed OpenSearch response exceeded {max_stream_bytes} bytes"
                                )
                            chunks.append(chunk)
                    finally:
                        if isinstance(byte_iter, AsyncGenerator):
                            await byte_iter.aclose()

                    raw_bytes = b"".join(chunks)
                    try:
                        raw_text = raw_bytes.decode("utf-8")
                    except UnicodeDecodeError as exc:
                        raise _PermanentEvidenceBackendError(
                            f"Invalid UTF-8 in OpenSearch response: {exc}"
                        ) from exc

                    try:
                        body = json.loads(
                            raw_text,
                            parse_constant=_reject_json_constant,
                            object_pairs_hook=_reject_duplicate_json_keys,
                        )
                    except (
                        json.JSONDecodeError,
                        QueryResponseValidationError,
                        ValueError,
                    ) as exc:
                        raise _PermanentEvidenceBackendError(
                            f"Malformed JSON in OpenSearch response: {exc}"
                        ) from exc

                    hit_count, last_wire_key, next_cursor = (
                        _validate_raw_evidence_response_before_parse(
                            body,
                            max_rows_per_request=max_rows_per_request,
                            prev_page_last_key=prev_page_last_key,
                            progress=progress,
                        )
                    )

                    try:
                        records = parse_evidence_response(body)
                    except (QueryResponseValidationError, ValueError, TypeError) as exc:
                        raise _PermanentEvidenceBackendError(
                            f"OpenSearch response failed parse_evidence_response: {exc}"
                        ) from exc

                    if len(records) != hit_count:
                        raise _PermanentEvidenceBackendError(
                            "Parsed EvidenceRecord count disagreed with raw hit count"
                        )

                    return (
                        records,
                        hit_count,
                        last_wire_key,
                        next_cursor,
                        header_watermark,
                    )
                finally:
                    # Close ONLY the response stream; never close the caller's AsyncClient.
                    await stream_cm.__aexit__(None, None, None)
            except BaseException as exc:
                if attempt_span is not None and not isinstance(
                    exc, asyncio.CancelledError
                ):
                    if progress.timed_out or isinstance(exc, TimeoutError):
                        attempt_span.classify_failure(
                            failure_code="QUERY_TIMEOUT",
                            status="TIMEOUT",
                            recoverable=True,
                        )
                    elif isinstance(exc, _TransientEvidenceBackendError):
                        attempt_span.classify_failure(
                            failure_code="CONTEXT_FAILURE",
                            recoverable=True,
                        )
                    else:
                        attempt_span.classify_failure(
                            failure_code="CONTEXT_FAILURE",
                            recoverable=False,
                        )
                raise

    async def read_evidence(
        self,
        request: ScopedEvidenceReadRequest,
        *,
        budget: ProviderRequestBudget | None = None,
        remaining_query_budget_seconds: float | None = None,
        remaining_run_deadline_seconds: float | None = None,
        clock_ns: Callable[[], int] | None = None,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> ScopedEvidenceReadResult:
        """Execute a bounded, strictly scoped OpenSearch log or change read.

        Pre-dispatch contract/scope/policy errors raise ``RCAContextAssemblyError``
        or ``RCAContextLimitError`` with 0 HTTP calls dispatched. Disabled optional
        ``opensearch_changes`` returns cleanly with ``enabled=False``,
        ``coverage=None``, and 0 HTTP calls dispatched (FS-01). Post-dispatch
        provider failures, limits, scope rejections, truth violations, and stale
        watermarks return a fail-closed ``ScopedEvidenceReadResult`` with 0
        retained records or evidence items.
        """
        from app.rca.observability import (
            active_observer,
            default_unauthenticated_provenance,
            safe_merge_provenance,
        )

        obs = active_observer(observer)
        obs_prov = (
            observation_provenance
            if obs is not None and observation_provenance is not None
            else default_unauthenticated_provenance()
            if obs is not None
            else None
        )
        read_cm: AbstractContextManager[Any] = (
            obs.operation(
                "provider.evidence_read",
                route="EVIDENCE_READER",
                provenance=obs_prov,
                parent_operation_id=parent_operation_id,
            )
            if obs is not None and obs_prov is not None
            else nullcontext(None)
        )

        with read_cm as read_span:
            try:
                # 1. Pre-dispatch strict revalidation of request, policy, and budget inputs
                if type(request) is not ScopedEvidenceReadRequest:
                    raise RCAContextAssemblyError(
                        "ScopedEvidenceReadRequest instance required",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.INVALID_HANDOFF,
                            recoverable=False,
                        ),
                    )
                try:
                    validated_request = _fresh(request, ScopedEvidenceReadRequest)
                except Exception as exc:
                    raise RCAContextAssemblyError(
                        "Invalid or tampered ScopedEvidenceReadRequest",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.INVALID_HANDOFF,
                            recoverable=False,
                        ),
                    ) from exc

                try:
                    validated_policy = validate_rca_policy_before_dispatch(
                        validated_request.policy
                    )
                except RCALimitError as exc:
                    raise RCAContextLimitError(
                        "RCA policy exceeds 256 KiB ceiling",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.LIMIT_EXCEEDED,
                            recoverable=False,
                        ),
                    ) from exc
                except Exception as exc:
                    raise RCAContextAssemblyError(
                        "RCA policy failed pre-dispatch validation",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.INVALID_HANDOFF,
                            recoverable=False,
                        ),
                    ) from exc

                if read_span is not None:
                    obs_prov = safe_merge_provenance(
                        obs_prov,
                        tenant_id=str(validated_request.tenant_id),
                        environment=validated_request.environment,
                        config_version=validated_policy.policy_version,
                        config_fingerprint=compute_policy_fingerprint(validated_policy),
                    )
                    read_span.bind(obs_prov)
                    read_span.set_fields(provider_id=validated_request.provider.value)

                if budget is not None:
                    if (
                        remaining_query_budget_seconds is not None
                        or remaining_run_deadline_seconds is not None
                        or clock_ns is not None
                    ):
                        raise RCAContextAssemblyError(
                            "Cannot pass remaining_query_budget_seconds, remaining_run_deadline_seconds, "
                            "or clock_ns alongside an explicit ProviderRequestBudget",
                            failure=RCAFailure(
                                stage="INPUT",
                                code=FailureCode.INVALID_HANDOFF,
                                recoverable=False,
                            ),
                        )
                    if not isinstance(budget, ProviderRequestBudget):
                        raise RCAContextAssemblyError(
                            "ProviderRequestBudget instance required when budget is supplied",
                            failure=RCAFailure(
                                stage="INPUT",
                                code=FailureCode.INVALID_HANDOFF,
                                recoverable=False,
                            ),
                        )
                    if budget.policy != validated_policy:
                        raise RCAContextAssemblyError(
                            "ProviderRequestBudget policy does not match request policy",
                            failure=RCAFailure(
                                stage="INPUT",
                                code=FailureCode.INVALID_HANDOFF,
                                recoverable=False,
                            ),
                        )
                    active_budget = budget
                else:
                    active_budget = ProviderRequestBudget(
                        validated_policy,
                        remaining_query_budget_seconds=remaining_query_budget_seconds,
                        remaining_run_deadline_seconds=remaining_run_deadline_seconds,
                        clock_ns=time.monotonic_ns if clock_ns is None else clock_ns,
                    )

                provider = validated_request.provider
                start_ns = active_budget.now_ns()

                def _record_result(
                    res: ScopedEvidenceReadResult, *, timed_out: bool = False
                ) -> ScopedEvidenceReadResult:
                    if read_span is not None:
                        if res.failure is not None:
                            read_span.set_fields(reported_failure_count=1)
                            read_span.fail(
                                failure_code="QUERY_TIMEOUT"
                                if timed_out
                                else "CONTEXT_FAILURE",
                                failure_type="RCAFailure",
                                status="FAILURE",
                                recoverable=res.failure.recoverable,
                            )
                        else:
                            reason = (
                                "PROVIDER_DISABLED"
                                if not res.enabled
                                else res.staleness_reason
                                if res.staleness_reason is not None
                                else "TRUNCATED"
                                if res.coverage is not None and res.coverage.truncated
                                else None
                            )
                            read_span.set_fields(
                                reported_failure_count=0,
                                business_reason=reason,
                            )
                    return res

                # 2. FS-01: Optional opensearch_changes remains disabled when policy disables it
                if not active_budget.provider_enabled(provider):
                    return _record_result(
                        ScopedEvidenceReadResult(
                            provider=provider,
                            enabled=False,
                            coverage=None,
                            projected_logs=(),
                            projected_changes=(),
                            evidence=(),
                            quarantined_control_marker_count=0,
                            failure=None,
                            watermark_at=None,
                            watermark_status="NOT_REPORTED",
                            staleness_reason=None,
                            accounting=ProviderRequestAccounting(
                                provider=provider,
                                requests_charged=0,
                                requests_dispatched=0,
                                batches_planned=0,
                                batches_completed=0,
                                raw_samples_parsed=0,
                                unique_samples_retained=0,
                                duplicate_samples_deduped=0,
                                total_bytes_read=0,
                                max_single_response_bytes=0,
                                elapsed_ns=max(0, active_budget.now_ns() - start_ns),
                            ),
                        )
                    )

                provider_cap = active_budget.provider_cap(provider)
                max_rows = validated_policy.query_budget.max_rows_per_request
                max_stream_bytes = (
                    validated_policy.query_budget.max_streamed_response_bytes
                )
                stream_chunk_bytes = validated_policy.query_budget.stream_chunk_bytes
                max_watermark_lag = timedelta(
                    seconds=validated_policy.freshness.max_provider_watermark_lag_seconds
                )
                max_negative_ingested_skew = timedelta(
                    seconds=validated_policy.freshness.max_negative_ingested_skew_seconds
                )
                min_fresh_watermark = (
                    validated_request.reference_last_seen_at - max_watermark_lag
                )

                eligible_service_set = frozenset(
                    validated_request.eligible_service_names
                )
                service_map: dict[str, UUID] = {
                    m.service_name: m.service_id
                    for m in validated_request.service_name_to_id
                }
                expected_event_type = (
                    EventType.LOG
                    if provider == RCAProviderId.OPENSEARCH_LOGS
                    else EventType.SYSTEM
                )

                requests_charged = 0
                requests_dispatched = 0
                pages_completed = 0
                raw_hits_parsed = 0
                duplicate_records_deduped = 0
                total_bytes_read = 0
                max_single_response_bytes = 0
                truncated = False

                observed_watermark: datetime | None = (
                    validated_request.watermark_input.watermark_at
                    if validated_request.watermark_input is not None
                    else None
                )

                def _make_accounting(retained: int) -> ProviderRequestAccounting:
                    return ProviderRequestAccounting(
                        provider=provider,
                        requests_charged=requests_charged,
                        requests_dispatched=requests_dispatched,
                        batches_planned=provider_cap,
                        batches_completed=pages_completed,
                        raw_samples_parsed=raw_hits_parsed,
                        unique_samples_retained=retained,
                        duplicate_samples_deduped=duplicate_records_deduped,
                        total_bytes_read=total_bytes_read,
                        max_single_response_bytes=max_single_response_bytes,
                        elapsed_ns=max(0, active_budget.now_ns() - start_ns),
                    )

                def _stale_result(stale_wm: datetime) -> ScopedEvidenceReadResult:
                    return _record_result(
                        ScopedEvidenceReadResult(
                            provider=provider,
                            enabled=True,
                            coverage=ProviderCoverage(
                                provider=provider.value,
                                available=False,
                                reason=MissingReason.UNAVAILABLE,
                                truncated=False,
                            ),
                            projected_logs=(),
                            projected_changes=(),
                            evidence=(),
                            quarantined_control_marker_count=0,
                            failure=None,
                            watermark_at=stale_wm,
                            watermark_status="STALE",
                            staleness_reason="PROVIDER_WATERMARK_STALE",
                            accounting=_make_accounting(0),
                        )
                    )

                def _failure_result(
                    *,
                    code: FailureCode,
                    recoverable: bool,
                    timed_out: bool = False,
                ) -> ScopedEvidenceReadResult:
                    wm_status: Literal["FRESH", "NOT_REPORTED"] = (
                        "FRESH" if observed_watermark is not None else "NOT_REPORTED"
                    )
                    return _record_result(
                        ScopedEvidenceReadResult(
                            provider=provider,
                            enabled=True,
                            coverage=ProviderCoverage(
                                provider=provider.value,
                                available=False,
                                reason=MissingReason.PROVIDER_FAILURE,
                                truncated=False,
                            ),
                            projected_logs=(),
                            projected_changes=(),
                            evidence=(),
                            quarantined_control_marker_count=0,
                            failure=RCAFailure(
                                stage="CONTEXT",
                                code=code,
                                recoverable=recoverable,
                            ),
                            watermark_at=observed_watermark,
                            watermark_status=wm_status,
                            staleness_reason=None,
                            accounting=_make_accounting(0),
                        ),
                        timed_out=timed_out,
                    )

                # 3. Pre-dispatch deterministic watermark freshness gate (FS-06: 0 HTTP calls)
                if (
                    observed_watermark is not None
                    and observed_watermark < min_fresh_watermark
                ):
                    return _stale_result(observed_watermark)

                client = await self._get_client()
                seen_logs: dict[UUID, ProjectedRuntimeLog] = {}
                seen_changes: dict[UUID, ProjectedOperationalChange] = {}
                seen_quarantined: dict[UUID, QuarantinedControlMarker] = {}

                prev_page_last_key: tuple[int | datetime, str] | None = None
                search_after: list[int | str] | None = None

                # 4. Deterministic search_after pagination up to provider_cap (0 retries)
                while pages_completed < provider_cap:
                    status, effective_timeout = active_budget.reserve_request(provider)
                    if status == "DEADLINE_EXPIRED":
                        # FS-11: dispatch 0 calls, discard any earlier page rows
                        return _failure_result(
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=True,
                            timed_out=True,
                        )
                    if status == "CAP_EXHAUSTED":
                        if pages_completed == 0:
                            return _failure_result(
                                code=FailureCode.CONTEXT_FAILURE,
                                recoverable=False,
                            )
                        # FS-07: cap exhausted with remaining pages -> truncated
                        truncated = True
                        break
                    if status == "PROVIDER_DISABLED":
                        return _failure_result(
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=False,
                        )

                    requests_charged += 1
                    progress = _BatchProgress()
                    dsl = build_scoped_evidence_dsl(
                        provider=provider,
                        tenant_id=validated_request.tenant_id,
                        environment=validated_request.environment,
                        eligible_service_names=validated_request.eligible_service_names,
                        window_start=validated_request.window_start,
                        effective_window_end=validated_request.effective_window_end,
                        max_rows_per_request=max_rows,
                        search_after=search_after,
                    )

                    try:
                        if obs is not None:
                            (
                                page_records,
                                hit_count,
                                last_wire_key,
                                next_cursor,
                                header_wm,
                            ) = await self._stream_single_page(
                                client=client,
                                request=validated_request,
                                dsl=dsl,
                                effective_timeout=effective_timeout,
                                budget=active_budget,
                                max_stream_bytes=max_stream_bytes,
                                stream_chunk_bytes=stream_chunk_bytes,
                                max_rows_per_request=max_rows,
                                prev_page_last_key=prev_page_last_key,
                                progress=progress,
                                observer=obs,
                                parent_operation_id=read_span.operation_id
                                if read_span is not None
                                else None,
                                observation_provenance=obs_prov,
                                page_index=requests_charged,
                            )
                        else:
                            (
                                page_records,
                                hit_count,
                                last_wire_key,
                                next_cursor,
                                header_wm,
                            ) = await self._stream_single_page(
                                client=client,
                                request=validated_request,
                                dsl=dsl,
                                effective_timeout=effective_timeout,
                                budget=active_budget,
                                max_stream_bytes=max_stream_bytes,
                                stream_chunk_bytes=stream_chunk_bytes,
                                max_rows_per_request=max_rows,
                                prev_page_last_key=prev_page_last_key,
                                progress=progress,
                            )
                    except (_StreamByteLimitExceeded, _RowLimitExceeded):
                        if progress.dispatched:
                            requests_dispatched += 1
                        total_bytes_read += progress.bytes_read
                        if progress.bytes_read > max_single_response_bytes:
                            max_single_response_bytes = progress.bytes_read
                        raw_hits_parsed += progress.raw_count
                        return _failure_result(
                            code=FailureCode.LIMIT_EXCEEDED,
                            recoverable=False,
                        )
                    except _TransientEvidenceBackendError:
                        if progress.dispatched:
                            requests_dispatched += 1
                        total_bytes_read += progress.bytes_read
                        if progress.bytes_read > max_single_response_bytes:
                            max_single_response_bytes = progress.bytes_read
                        raw_hits_parsed += progress.raw_count
                        return _failure_result(
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=True,
                            timed_out=progress.timed_out,
                        )
                    except _PermanentEvidenceBackendError:
                        if progress.dispatched:
                            requests_dispatched += 1
                        total_bytes_read += progress.bytes_read
                        if progress.bytes_read > max_single_response_bytes:
                            max_single_response_bytes = progress.bytes_read
                        raw_hits_parsed += progress.raw_count
                        return _failure_result(
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=False,
                        )

                    if progress.dispatched:
                        requests_dispatched += 1
                    raw_hits_parsed += hit_count
                    total_bytes_read += progress.bytes_read
                    if progress.bytes_read > max_single_response_bytes:
                        max_single_response_bytes = progress.bytes_read

                    if header_wm is not None:
                        if observed_watermark is None or header_wm < observed_watermark:
                            observed_watermark = header_wm
                        if observed_watermark < min_fresh_watermark:
                            # FS-06: short-circuit immediately on stale header watermark & discard rows
                            return _stale_result(observed_watermark)

                    # 5. Post-fetch scope, window, ingest-skew, and truth-boundary projection
                    for record in page_records:
                        if (
                            record.tenant_id != validated_request.tenant_id
                            or record.environment != validated_request.environment
                            or record.service not in eligible_service_set
                            or record.event_type != expected_event_type
                        ):
                            # FS-14: foreign scope or wrong event_type rejects entire response
                            return _failure_result(
                                code=FailureCode.CONTEXT_FAILURE,
                                recoverable=False,
                            )
                        if record.event_time.utcoffset() != timedelta(
                            0
                        ) or record.ingested_at.utcoffset() != timedelta(0):
                            return _failure_result(
                                code=FailureCode.CONTEXT_FAILURE,
                                recoverable=False,
                            )
                        if (
                            record.event_time < validated_request.window_start
                            or record.event_time
                            > validated_request.effective_window_end
                        ):
                            # FS-14: out-of-window record rejects fail-closed
                            return _failure_result(
                                code=FailureCode.CONTEXT_FAILURE,
                                recoverable=False,
                            )
                        if (
                            record.ingested_at
                            < record.event_time - max_negative_ingested_skew
                        ):
                            # FS-12 / P02: impossible negative ingested_at skew fails closed
                            return _failure_result(
                                code=FailureCode.CONTEXT_FAILURE,
                                recoverable=False,
                            )

                        try:
                            # Validate operational fields that the frozen projection strips.
                            for field in (
                                "request_id",
                                "route",
                                "error_type",
                                "resource_kind",
                            ):
                                value = record.payload.get(field)
                                if value is not None:
                                    if type(value) is not str:  # noqa: E721
                                        raise RCAContractError(
                                            "Invalid operational metadata type"
                                        )
                                    _reject_masquerade_token(value, field)
                            if record.trace_id is not None and contains_unsafe_rca_text(
                                record.trace_id
                            ):
                                raise RCAContractError("Unsafe trace identifier")
                            projected, quarantined = project_evidence_record(record)
                        except (RCAContractError, ValueError, TypeError):
                            # FS-15 / FS-12: forbidden truth key, undeclared field, unallowlisted
                            # marker, masquerade token, or invalid skew fails closed
                            return _failure_result(
                                code=FailureCode.CONTEXT_FAILURE,
                                recoverable=False,
                            )

                        if quarantined is not None:
                            # 6 known simulator control markers are quarantined and never
                            # become runtime or deployment evidence (D54-07 / FS-15).
                            if (
                                quarantined.event_id in seen_logs
                                or quarantined.event_id in seen_changes
                            ):
                                return _failure_result(
                                    code=FailureCode.CONTEXT_FAILURE,
                                    recoverable=False,
                                )
                            existing_q = seen_quarantined.get(quarantined.event_id)
                            if existing_q is not None:
                                if existing_q != quarantined:
                                    return _failure_result(
                                        code=FailureCode.CONTEXT_FAILURE,
                                        recoverable=False,
                                    )
                                duplicate_records_deduped += 1
                            else:
                                seen_quarantined[quarantined.event_id] = quarantined
                            continue

                        if provider == RCAProviderId.OPENSEARCH_LOGS:
                            if not isinstance(projected, ProjectedRuntimeLog):
                                return _failure_result(
                                    code=FailureCode.CONTEXT_FAILURE,
                                    recoverable=False,
                                )
                            if projected.event_id in seen_quarantined:
                                return _failure_result(
                                    code=FailureCode.CONTEXT_FAILURE,
                                    recoverable=False,
                                )
                            existing_lg = seen_logs.get(projected.event_id)
                            if existing_lg is not None:
                                if existing_lg != projected:
                                    return _failure_result(
                                        code=FailureCode.CONTEXT_FAILURE,
                                        recoverable=False,
                                    )
                                duplicate_records_deduped += 1
                            else:
                                seen_logs[projected.event_id] = projected
                        else:
                            if not isinstance(projected, ProjectedOperationalChange):
                                return _failure_result(
                                    code=FailureCode.CONTEXT_FAILURE,
                                    recoverable=False,
                                )
                            if projected.event_id in seen_quarantined:
                                return _failure_result(
                                    code=FailureCode.CONTEXT_FAILURE,
                                    recoverable=False,
                                )
                            existing_ch = seen_changes.get(projected.event_id)
                            if existing_ch is not None:
                                if existing_ch != projected:
                                    return _failure_result(
                                        code=FailureCode.CONTEXT_FAILURE,
                                        recoverable=False,
                                    )
                                duplicate_records_deduped += 1
                            else:
                                seen_changes[projected.event_id] = projected

                    pages_completed += 1

                    # Pagination stop / truncation decision (FS-07)
                    if hit_count < max_rows:
                        break

                    # hit_count == max_rows: check whether another page is permitted
                    if (
                        pages_completed >= provider_cap
                        or active_budget.remaining_for(provider) == 0
                    ):
                        if validated_policy.query_budget.equal_row_cap_is_truncated:
                            truncated = True
                        break

                    prev_page_last_key = last_wire_key
                    search_after = next_cursor

                # 6. Post-fetch watermark freshness gate (FS-06 discards all fetched rows)
                if (
                    observed_watermark is not None
                    and observed_watermark < min_fresh_watermark
                ):
                    return _stale_result(observed_watermark)

                ordered_logs = tuple(
                    sorted(
                        seen_logs.values(),
                        key=lambda lg: (lg.event_time, str(lg.event_id)),
                    )
                )
                ordered_changes = tuple(
                    sorted(
                        seen_changes.values(),
                        key=lambda ch: (ch.event_time, str(ch.event_id)),
                    )
                )

                if provider == RCAProviderId.OPENSEARCH_LOGS:
                    normalized_evidence = normalize_projected_logs(
                        ordered_logs,
                        service_name_to_id=service_map,
                    )
                    retained_count = len(ordered_logs)
                else:
                    normalized_evidence = normalize_projected_operational_changes(
                        ordered_changes,
                        service_name_to_id=service_map,
                    )
                    retained_count = len(ordered_changes)

                wm_status_final: Literal["FRESH", "NOT_REPORTED"] = (
                    "FRESH" if observed_watermark is not None else "NOT_REPORTED"
                )
                return _record_result(
                    ScopedEvidenceReadResult(
                        provider=provider,
                        enabled=True,
                        coverage=ProviderCoverage(
                            provider=provider.value,
                            available=True,
                            reason=None,
                            truncated=truncated,
                        ),
                        projected_logs=ordered_logs,
                        projected_changes=ordered_changes,
                        evidence=normalized_evidence,
                        quarantined_control_marker_count=len(seen_quarantined),
                        failure=None,
                        watermark_at=observed_watermark,
                        watermark_status=wm_status_final,
                        staleness_reason=None,
                        accounting=_make_accounting(retained_count),
                    )
                )
            except BaseException as exc:
                if read_span is not None and not isinstance(
                    exc, asyncio.CancelledError
                ):
                    if isinstance(exc, (RCAContextAssemblyError, RCAContextLimitError)):
                        read_span.classify_failure(
                            failure_code="INVALID_HANDOFF"
                            if exc.failure.stage == "INPUT"
                            else "CONTEXT_FAILURE",
                            recoverable=exc.failure.recoverable,
                        )
                raise
