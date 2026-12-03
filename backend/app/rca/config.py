"""Versioned RCA v1 policy contracts, redaction rules, and symptom/cause compatibility map.

Pure configuration and validation module: zero queries, zero inference, zero storage.
"""

from __future__ import annotations

import hashlib
import math
import re
from decimal import Decimal
from enum import StrEnum
from fractions import Fraction
from typing import Annotated, Any, Literal
from uuid import NAMESPACE_DNS, UUID, uuid5

from pydantic import Field, TypeAdapter, field_validator, model_validator

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _canonical_bytes,
    _decode_object,
    _fresh,
)
from app.rca.errors import RCAContractError, RCALimitError, RCASerializationError
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    MAX_CONTEXT_BYTES,
    MAX_INPUT_BYTES,
    MAX_PHASE6_BYTES,
    Contract,
    Fingerprint,
    Identifier,
    Score,
)

SUPPORTED_RCA_POLICY_SCHEMA_VERSION: Literal["rca-policy/1.0"] = "rca-policy/1.0"
POLICY_NAMESPACE: UUID = uuid5(NAMESPACE_DNS, "aegisops.rca.policy/v1")

MAX_POLICY_BYTES: int = 256 * 1024
MAX_APPROVED_HOPS: int = 3
MAX_APPROVED_NODES_PER_PATH: int = 4
MAX_APPROVED_CANDIDATES: int = 64
MAX_APPROVED_EVIDENCE_ITEMS: int = 256
MAX_APPROVED_TOPOLOGY_PATHS: int = 128
MAX_APPROVED_TOP_K: int = 3
APPROVED_LOOKBACK_SECONDS: int = 300
APPROVED_LOOKAHEAD_SECONDS: int = 60

MAX_APPROVED_PROVIDER_REQUESTS: int = 8
MAX_APPROVED_ROWS_PER_REQUEST: int = 1000
MAX_APPROVED_STREAM_BYTES: int = 2 * 1024 * 1024
DEFAULT_STREAM_CHUNK_BYTES: int = 65_536
MAX_APPROVED_QUERY_BUDGET_SECONDS: float = 10.0
MAX_APPROVED_RUN_DEADLINE_SECONDS: float = 30.0
DEFAULT_PER_REQUEST_TIMEOUT_SECONDS: float = 3.0
APPROVED_INITIAL_RETRIES: Literal[0] = 0

MAX_APPROVED_TOPOLOGY_AGE_SECONDS: int = 3600
MAX_APPROVED_FUTURE_SKEW_SECONDS: int = 60
MAX_APPROVED_WATERMARK_LAG_SECONDS: int = 60
MAX_APPROVED_ONSET_STALENESS_SECONDS: int = 300
MAX_APPROVED_NEGATIVE_INGESTED_SKEW_SECONDS: int = 60

SAFE_OBSERVABILITY_FALLBACK: str = "Operation failed"
MAX_OBSERVABILITY_MESSAGE_LENGTH: int = 500
MAX_RCA_TEXT_LENGTH: int = 512


class RCAProviderId(StrEnum):
    TOPOLOGY = "topology"
    VICTORIAMETRICS = "victoriametrics"
    OPENSEARCH_LOGS = "opensearch_logs"
    OPENSEARCH_CHANGES = "opensearch_changes"


class RCAProviderTier(StrEnum):
    REQUIRED = "REQUIRED"
    OPTIONAL = "OPTIONAL"


class CauseCategory(StrEnum):
    CPU_SATURATION = "cpu_saturation"
    MEMORY_EXHAUSTION = "memory_exhaustion"
    CONNECTION_EXHAUSTION = "connection_exhaustion"
    DEPENDENCY_LATENCY = "dependency_latency"
    DEPENDENCY_FAILURE = "dependency_failure"
    ERROR_RATE_SPIKE = "error_rate_spike"
    TRAFFIC_SURGE = "traffic_surge"
    BAD_DEPLOYMENT_CONFIG = "bad_deployment_config"
    UNKNOWN_CAUSE = "unknown_cause"


class SymptomCategory(StrEnum):
    METRIC_CPU_SATURATION = "metric.cpu_saturation"
    METRIC_MEMORY_EXHAUSTION = "metric.memory_exhaustion"
    METRIC_CONNECTION_POOL_SATURATION = "metric.connection_pool_saturation"
    METRIC_LATENCY_DEGRADATION = "metric.latency_degradation"
    METRIC_ERROR_RATE_SPIKE = "metric.error_rate_spike"
    METRIC_TIMEOUT_RATE_SPIKE = "metric.timeout_rate_spike"
    METRIC_NETWORK_UNREACHABLE = "metric.network_unreachable"
    METRIC_SERVICE_UNAVAILABLE = "metric.service_unavailable"
    METRIC_REQUEST_RATE_SURGE = "metric.request_rate_surge"
    LOG_APPLICATION_ERROR = "log.application_error"
    LOG_DEPENDENCY_TIMEOUT = "log.dependency_timeout"
    LOG_RESOURCE_EXHAUSTION = "log.resource_exhaustion"
    CHANGE_DEPLOYMENT_CONFIG = "change.deployment_config"
    SYMPTOM_UNCLASSIFIED = "symptom.unclassified"
    LOG_UNCLASSIFIED = "log.unclassified"
    COUNTER_CPU_HEALTHY = "counter.cpu_healthy"
    COUNTER_MEMORY_HEALTHY = "counter.memory_healthy"
    COUNTER_CONNECTION_POOL_HEALTHY = "counter.connection_pool_healthy"
    COUNTER_LATENCY_HEALTHY = "counter.latency_healthy"
    COUNTER_AVAILABILITY_HEALTHY = "counter.availability_healthy"
    COUNTER_ERROR_RATE_HEALTHY = "counter.error_rate_healthy"
    COUNTER_TRAFFIC_NOMINAL = "counter.traffic_nominal"
    COUNTER_NO_OPERATIONAL_CHANGE = "counter.no_operational_change"


class SymptomRole(StrEnum):
    SYMPTOM = "SYMPTOM"
    UNCLASSIFIED_SYMPTOM = "UNCLASSIFIED_SYMPTOM"
    COUNTEREVIDENCE = "COUNTEREVIDENCE"


class ScoreComponentName(StrEnum):
    TEMPORAL = "temporal"
    GRAPH = "graph"
    SYMPTOM = "symptom"
    CONTRADICTION = "contradiction"


class RCAOperationStage(StrEnum):
    RCA_INPUT_VALIDATION = "rca_input_validation"
    RCA_CONTEXT_ASSEMBLY = "rca_context_assembly"
    RCA_CANDIDATE_GENERATION = "rca_candidate_generation"
    RCA_EVIDENCE_SCORING = "rca_evidence_scoring"
    RCA_RANKING_CONFIDENCE = "rca_ranking_confidence"
    RCA_EXPLANATION_VALIDATION = "rca_explanation_validation"
    RCA_PERSISTENCE = "rca_persistence"
    RCA_READ_PROJECTION = "rca_read_projection"
    RCA_EVALUATION = "rca_evaluation"


REQUIRED_PROVIDERS: frozenset[RCAProviderId] = frozenset(
    {
        RCAProviderId.TOPOLOGY,
        RCAProviderId.VICTORIAMETRICS,
        RCAProviderId.OPENSEARCH_LOGS,
    }
)
OPTIONAL_PROVIDERS: frozenset[RCAProviderId] = frozenset(
    {RCAProviderId.OPENSEARCH_CHANGES}
)
PROVIDER_EXPECTED_SOURCE: dict[
    RCAProviderId, Literal["TOPOLOGY", "METRIC", "LOG", "OPERATIONAL_CHANGE"]
] = {
    RCAProviderId.TOPOLOGY: "TOPOLOGY",
    RCAProviderId.VICTORIAMETRICS: "METRIC",
    RCAProviderId.OPENSEARCH_LOGS: "LOG",
    RCAProviderId.OPENSEARCH_CHANGES: "OPERATIONAL_CHANGE",
}

FORBIDDEN_TRUTH_KEYS: frozenset[str] = frozenset(
    {
        "blast_truth",
        "expected_affected_services",
        "expected_root_cause",
        "expected_symptoms",
        "fault_id",
        "fault_parameters",
        "fault_type",
        "ground_truth",
        "injected_fault",
        "injection_result",
        "recovery_condition",
        "reproducibility_key",
        "scenario_id",
        "scenario_truth",
        "scenario_version",
        "seed",
        "truth_groups",
    }
)

FORBIDDEN_SIMULATOR_SYSTEM_MARKERS: frozenset[str] = frozenset(
    {
        "fault_injected",
        "fault_recovered",
        "scenario_completed",
        "scenario_started",
        "traffic_surge_ended",
        "traffic_surge_started",
    }
)

ALLOWED_OPERATIONAL_CHANGE_MARKERS: dict[str, frozenset[str]] = {
    "deployment_changed": frozenset(
        {"configuration", "release", "rollback", "scaling"}
    ),
}

_REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "RED-01",
        re.compile(
            r"\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
            r"private[_-]?key|client[_-]?secret|credential|authorization|bearer|"
            r"jwt|cookie|dsn|session_id)s?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "RED-02",
        re.compile(
            r"(?:\b(?:sk-[A-Za-z0-9]{8,}|gh[pousr]_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16})\b|"
            r"-----\s*BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY\s*-----)",
            re.IGNORECASE,
        ),
    ),
    (
        "RED-03",
        re.compile(
            r"(?:\b(?:postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|"
            r"amqp|amqps|bolt(?:\+s(?:sc)?)?|neo4j(?:\+s(?:sc)?)?|https?|kafka|sasl)"
            r"://[^\s]+|://[^\s/@]+:[^\s/@]*@)",
            re.IGNORECASE,
        ),
    ),
    (
        "RED-04",
        re.compile(
            r"(?:\btraceback\b|\bmost\s+recent\s+call\s+last\b|"
            r'\bfile\s+["\'][^"\']+["\']\s*,\s*line\s+\d+|\bline\s+\d+\s*,\s*in\s+\S+)',
            re.IGNORECASE,
        ),
    ),
    (
        "RED-05",
        re.compile(
            r"(?:(?<![A-Za-z0-9_])[A-Za-z]:[\\/][^\s]*|\\\\[^\\/\s]+[\\/][^\s]+|"
            r"(?<!\w)\.\.?\\[^\s]+|(?<![\w:])/(?:[^/\s]+/)*[^/\s]+|(?<!\w)\.\.?/[^\s]+)"
        ),
    ),
    (
        "RED-06",
        re.compile(
            r"(?:<[^>]*(?:\bobject\b|\binstance\b|\bfunction\b|\bmethod\b|\bmodule\b|"
            r"\bclass\b|\bframe\b|\btraceback\b|\bat\s+0x[0-9a-f]+)[^>]*>|"
            r"\b0x[0-9A-Fa-f]+\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "RED-07",
        re.compile(
            r"(?:^[\[{].*[\]}]$|\{\s*[\"'][^\"']+[\"']\s*:|"
            r"\[\s*(?:\{|[\"'][^\"']+[\"']\s*,|-?\d+(?:\.\d+)?\s*,)|"
            r"\bSELECT\b.+\bFROM\b|\bINSERT\s+INTO\b|"
            r"\bUPDATE\s+[A-Za-z_\"`][^\s]*\s+SET\b|\bDELETE\s+FROM\b|"
            r"\b(?:DROP|ALTER|TRUNCATE|CREATE)\s+"
            r"(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW|ROLE|USER)\b|"
            r"\bUNION\s+(?:ALL\s+)?SELECT\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "RED-08",
        re.compile(r"[\x00-\x1f\x7f-\x9f]"),
    ),
)


def contains_unsafe_rca_text(value: str) -> str | None:
    """Return the first matched redaction family ID, or None if text is safe."""
    if type(value) is not str:  # noqa: E721
        raise RCAContractError("Strict string required for RCA redaction check")
    if value != value.strip():
        return "RED-08"
    for family_id, pattern in _REDACTION_PATTERNS:
        if pattern.search(value) is not None:
            return family_id
    return None


def validate_safe_rca_text(value: str, *, max_length: int = MAX_RCA_TEXT_LENGTH) -> str:
    """Validate bounded single-line RCA text against all 8 redaction families."""
    if type(value) is not str:  # noqa: E721
        raise RCAContractError("Strict string required")
    if not value or len(value) > max_length:
        raise RCAContractError("RCA text empty or exceeds maximum length")
    matched = contains_unsafe_rca_text(value)
    if matched is not None:
        raise RCAContractError(f"RCA text violated redaction policy ({matched})")
    return value


def sanitize_observability_message(
    value: str, *, max_length: int = MAX_OBSERVABILITY_MESSAGE_LENGTH
) -> str:
    """Sanitize observability text with bounded Task 4.13 fallback semantics."""
    if type(value) is not str:  # noqa: E721
        return SAFE_OBSERVABILITY_FALLBACK
    trimmed = value.strip()
    if not trimmed or contains_unsafe_rca_text(trimmed) is not None:
        return SAFE_OBSERVABILITY_FALLBACK
    return trimmed[:max_length]


def is_forbidden_simulator_marker(marker: str) -> bool:
    """Return True if a SYSTEM event marker belongs to simulator control metadata."""
    return type(marker) is str and marker in FORBIDDEN_SIMULATOR_SYSTEM_MARKERS  # noqa: E721


def is_allowed_operational_change(marker: str, change_type: str | None) -> bool:
    """Return True iff marker and change_type satisfy the closed operational allowlist."""
    if type(marker) is not str or type(change_type) is not str:  # noqa: E721
        return False
    allowed_types = ALLOWED_OPERATIONAL_CHANGE_MARKERS.get(marker)
    return allowed_types is not None and change_type in allowed_types


def compute_redacted_provenance_fingerprint(
    *,
    tenant_id: UUID,
    environment: str,
    provider: str,
    source_record_id: str,
) -> str:
    """Compute opaque SHA-256 provenance for a redacted EvidenceItem without raw secrets."""
    if type(tenant_id) is not UUID:
        raise RCAContractError("Canonical UUID required for tenant_id")
    env = TypeAdapter(Identifier).validate_python(environment)
    prov = TypeAdapter(Identifier).validate_python(provider)
    rec = TypeAdapter(Identifier).validate_python(source_record_id)
    projection = {
        "environment": env,
        "provider": prov,
        "redaction_state": "REDACTED",
        "source_record_id": rec,
        "tenant_id": str(tenant_id),
    }
    return hashlib.sha256(_canonical_bytes(projection, 4096)).hexdigest()


def find_forbidden_truth_keys(payload: Any) -> tuple[str, ...]:
    """Recursively scan nested structures for forbidden truth/fault-control keys."""
    found: set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                if isinstance(key, str) and key in FORBIDDEN_TRUTH_KEYS:
                    found.add(key)
                _walk(val)
        elif isinstance(node, (list, tuple)):
            for item in node:
                _walk(item)

    _walk(payload)
    return tuple(sorted(found))


def _ordered_unique(
    values: tuple[Any, ...], key: Any = lambda v: str(v)
) -> tuple[Any, ...]:
    keys = [key(v) for v in values]
    if len(keys) != len(set(keys)):
        raise ValueError("Duplicate canonical key in policy collection")
    return tuple(sorted(values, key=key))


class RCAProviderConfig(Contract):
    provider: RCAProviderId
    source: Literal["TOPOLOGY", "METRIC", "LOG", "OPERATIONAL_CHANGE"]
    tier: RCAProviderTier
    enabled: bool
    max_requests: Annotated[
        int, Field(strict=True, ge=0, le=MAX_APPROVED_PROVIDER_REQUESTS)
    ]

    @model_validator(mode="after")
    def _validate_provider(self) -> RCAProviderConfig:
        if PROVIDER_EXPECTED_SOURCE[self.provider] != self.source:
            raise ValueError("Provider/source mismatch")
        expected_tier = (
            RCAProviderTier.REQUIRED
            if self.provider in REQUIRED_PROVIDERS
            else RCAProviderTier.OPTIONAL
        )
        if self.tier != expected_tier:
            raise ValueError("Provider tier violates closed registry")
        if self.tier == RCAProviderTier.REQUIRED and not self.enabled:
            raise ValueError("Required provider cannot be disabled")
        if not self.enabled and self.max_requests != 0:
            raise ValueError("Disabled optional provider must have max_requests == 0")
        if self.provider == RCAProviderId.TOPOLOGY:
            if self.max_requests not in (0, 1):
                raise ValueError("Topology provider max_requests must be 0 or 1")
        elif self.enabled and self.max_requests < 1:
            raise ValueError("Enabled non-topology provider requires max_requests >= 1")
        return self


class RCAWindowPolicy(Contract):
    lookback_seconds: Annotated[
        int, Field(strict=True, ge=1, le=APPROVED_LOOKBACK_SECONDS)
    ] = APPROVED_LOOKBACK_SECONDS
    lookahead_seconds: Annotated[
        int, Field(strict=True, ge=1, le=APPROVED_LOOKAHEAD_SECONDS)
    ] = APPROVED_LOOKAHEAD_SECONDS


class RCATraversalPolicy(Contract):
    candidate_direction: Literal["DOWNSTREAM"] = "DOWNSTREAM"
    impact_direction: Literal["UPSTREAM"] = "UPSTREAM"
    max_hops: Annotated[int, Field(strict=True, ge=0, le=MAX_APPROVED_HOPS)] = (
        MAX_APPROVED_HOPS
    )
    max_nodes_per_path: Annotated[
        int, Field(strict=True, ge=1, le=MAX_APPROVED_NODES_PER_PATH)
    ] = MAX_APPROVED_NODES_PER_PATH
    exclude_service_types: Annotated[
        tuple[Literal["external"], ...], Field(min_length=1, max_length=1)
    ] = ("external",)
    admit_nonmember_dependencies: Literal[True] = True

    @model_validator(mode="after")
    def _validate_hops(self) -> RCATraversalPolicy:
        if self.max_nodes_per_path != self.max_hops + 1:
            raise ValueError("max_nodes_per_path must equal max_hops + 1")
        return self


class RCALimitsPolicy(Contract):
    max_candidates: Annotated[
        int, Field(strict=True, ge=1, le=MAX_APPROVED_CANDIDATES)
    ] = MAX_APPROVED_CANDIDATES
    max_evidence_items: Annotated[
        int, Field(strict=True, ge=1, le=MAX_APPROVED_EVIDENCE_ITEMS)
    ] = MAX_APPROVED_EVIDENCE_ITEMS
    max_topology_paths: Annotated[
        int, Field(strict=True, ge=1, le=MAX_APPROVED_TOPOLOGY_PATHS)
    ] = MAX_APPROVED_TOPOLOGY_PATHS
    top_k: Annotated[int, Field(strict=True, ge=1, le=MAX_APPROVED_TOP_K)] = (
        MAX_APPROVED_TOP_K
    )
    max_input_bytes: Annotated[int, Field(strict=True, ge=1024, le=MAX_INPUT_BYTES)] = (
        MAX_INPUT_BYTES
    )
    max_context_bytes: Annotated[
        int, Field(strict=True, ge=1024, le=MAX_CONTEXT_BYTES)
    ] = MAX_CONTEXT_BYTES
    max_analysis_bytes: Annotated[
        int, Field(strict=True, ge=1024, le=MAX_ANALYSIS_BYTES)
    ] = MAX_ANALYSIS_BYTES
    max_phase6_bytes: Annotated[
        int, Field(strict=True, ge=1024, le=MAX_PHASE6_BYTES)
    ] = MAX_PHASE6_BYTES
    max_policy_bytes: Annotated[
        int, Field(strict=True, ge=1024, le=MAX_POLICY_BYTES)
    ] = MAX_POLICY_BYTES

    @model_validator(mode="after")
    def _validate_limits(self) -> RCALimitsPolicy:
        if self.top_k > self.max_candidates:
            raise ValueError("top_k cannot exceed max_candidates")
        if self.max_context_bytes > self.max_analysis_bytes:
            raise ValueError("max_context_bytes cannot exceed max_analysis_bytes")
        if self.max_analysis_bytes > self.max_phase6_bytes:
            raise ValueError("max_analysis_bytes cannot exceed max_phase6_bytes")
        return self


def _reject_negative_zero(value: float | None) -> None:
    if value is not None and value == 0.0 and math.copysign(1.0, value) < 0.0:
        raise ValueError("Negative zero float is not canonical")


class RCAQueryBudgetPolicy(Contract):
    max_total_provider_requests: Annotated[
        int, Field(strict=True, ge=1, le=MAX_APPROVED_PROVIDER_REQUESTS)
    ] = MAX_APPROVED_PROVIDER_REQUESTS
    max_rows_per_request: Annotated[
        int, Field(strict=True, ge=1, le=MAX_APPROVED_ROWS_PER_REQUEST)
    ] = MAX_APPROVED_ROWS_PER_REQUEST
    equal_row_cap_is_truncated: Literal[True] = True
    max_streamed_response_bytes: Annotated[
        int, Field(strict=True, ge=1024, le=MAX_APPROVED_STREAM_BYTES)
    ] = MAX_APPROVED_STREAM_BYTES
    stream_chunk_bytes: Annotated[int, Field(strict=True, ge=4096, le=262_144)] = (
        DEFAULT_STREAM_CHUNK_BYTES
    )
    per_request_timeout_seconds: Annotated[
        float,
        Field(
            strict=True,
            gt=0.0,
            le=MAX_APPROVED_QUERY_BUDGET_SECONDS,
            allow_inf_nan=False,
        ),
    ] = DEFAULT_PER_REQUEST_TIMEOUT_SECONDS
    total_query_budget_seconds: Annotated[
        float,
        Field(
            strict=True,
            gt=0.0,
            le=MAX_APPROVED_QUERY_BUDGET_SECONDS,
            allow_inf_nan=False,
        ),
    ] = MAX_APPROVED_QUERY_BUDGET_SECONDS
    run_deadline_seconds: Annotated[
        float,
        Field(
            strict=True,
            gt=0.0,
            le=MAX_APPROVED_RUN_DEADLINE_SECONDS,
            allow_inf_nan=False,
        ),
    ] = MAX_APPROVED_RUN_DEADLINE_SECONDS
    initial_retries: Literal[0] = APPROVED_INITIAL_RETRIES

    @model_validator(mode="after")
    def _validate_budgets(self) -> RCAQueryBudgetPolicy:
        for val in (
            self.per_request_timeout_seconds,
            self.total_query_budget_seconds,
            self.run_deadline_seconds,
        ):
            if not math.isfinite(val):
                raise ValueError("Budget timeouts must be finite")
            _reject_negative_zero(val)
        if self.per_request_timeout_seconds > self.total_query_budget_seconds:
            raise ValueError(
                "per_request_timeout_seconds exceeds total_query_budget_seconds"
            )
        if self.total_query_budget_seconds > self.run_deadline_seconds:
            raise ValueError("total_query_budget_seconds exceeds run_deadline_seconds")
        if self.stream_chunk_bytes > self.max_streamed_response_bytes:
            raise ValueError("stream_chunk_bytes exceeds max_streamed_response_bytes")
        return self


class RCAFreshnessPolicy(Contract):
    max_topology_age_seconds: Annotated[
        int, Field(strict=True, ge=1, le=MAX_APPROVED_TOPOLOGY_AGE_SECONDS)
    ] = MAX_APPROVED_TOPOLOGY_AGE_SECONDS
    max_future_clock_skew_seconds: Annotated[
        int, Field(strict=True, ge=0, le=MAX_APPROVED_FUTURE_SKEW_SECONDS)
    ] = MAX_APPROVED_FUTURE_SKEW_SECONDS
    max_provider_watermark_lag_seconds: Annotated[
        int, Field(strict=True, ge=0, le=MAX_APPROVED_WATERMARK_LAG_SECONDS)
    ] = MAX_APPROVED_WATERMARK_LAG_SECONDS
    max_candidate_onset_staleness_seconds: Annotated[
        int, Field(strict=True, ge=1, le=MAX_APPROVED_ONSET_STALENESS_SECONDS)
    ] = MAX_APPROVED_ONSET_STALENESS_SECONDS
    max_negative_ingested_skew_seconds: Annotated[
        int, Field(strict=True, ge=0, le=MAX_APPROVED_NEGATIVE_INGESTED_SKEW_SECONDS)
    ] = MAX_APPROVED_NEGATIVE_INGESTED_SKEW_SECONDS


class RCAScoringPolicy(Contract):
    weight_temporal: Literal[40] = 40
    weight_graph: Literal[30] = 30
    weight_symptom: Literal[30] = 30
    weight_contradiction: Literal[30] = 30
    deployment_bonus: Literal[0] = 0
    llm_bonus: Literal[0] = 0
    arithmetic: Literal["EXACT_RATIONAL_FRACTION"] = "EXACT_RATIONAL_FRACTION"
    rounding_mode: Literal["ROUND_HALF_EVEN"] = "ROUND_HALF_EVEN"
    active_components: Annotated[
        tuple[ScoreComponentName, ...], Field(min_length=1, max_length=4)
    ] = (
        ScoreComponentName.CONTRADICTION,
        ScoreComponentName.GRAPH,
        ScoreComponentName.SYMPTOM,
        ScoreComponentName.TEMPORAL,
    )
    unavailable_components: Annotated[
        tuple[ScoreComponentName, ...], Field(max_length=3)
    ] = ()

    @field_validator(
        "weight_temporal",
        "weight_graph",
        "weight_symptom",
        "weight_contradiction",
        "deployment_bonus",
        "llm_bonus",
        mode="before",
    )
    @classmethod
    def _strict_int_weight(cls, value: Any) -> Any:
        if type(value) is not int:  # noqa: E721
            raise ValueError("Exact integer required for scoring weight or bonus")
        return value

    @field_validator("active_components", "unavailable_components")
    @classmethod
    def _sort_components(
        cls, value: tuple[ScoreComponentName, ...]
    ) -> tuple[ScoreComponentName, ...]:
        return _ordered_unique(value, lambda v: v.value)

    @model_validator(mode="after")
    def _partition(self) -> RCAScoringPolicy:
        active = set(self.active_components)
        unavailable = set(self.unavailable_components)
        all_components = set(ScoreComponentName)
        if active & unavailable or (active | unavailable) != all_components:
            raise ValueError(
                "active/unavailable components must partition all four components"
            )
        return self


class RCAConfidencePolicy(Contract):
    confidence_semantics: Literal["HEURISTIC_UNCALIBRATED"] = "HEURISTIC_UNCALIBRATED"
    validation_status: Literal["EVIDENCE_CHECKED"] = "EVIDENCE_CHECKED"
    complete_min_score: Score = Decimal("60.00")
    complete_min_margin: Score = Decimal("10.00")
    require_direct_support: Literal[True] = True
    require_nontruncated_context: Literal[True] = True
    single_candidate_runner_up_reason: Literal["NO_ALTERNATIVE"] = "NO_ALTERNATIVE"
    calibration_fitting_enabled: Literal[False] = False

    @model_validator(mode="after")
    def _bounds(self) -> RCAConfidencePolicy:
        if Fraction(self.complete_min_score) != Fraction(60, 1):
            raise ValueError("Approved v1 complete_min_score must be 60.00")
        if Fraction(self.complete_min_margin) != Fraction(10, 1):
            raise ValueError("Approved v1 complete_min_margin must be 10.00")
        return self


class SymptomThresholdRule(Contract):
    category: SymptomCategory
    role: SymptomRole
    source: Literal["METRIC", "LOG", "OPERATIONAL_CHANGE"]
    provider: RCAProviderId
    unit: Identifier
    degraded_threshold: Annotated[float, Field(strict=True, allow_inf_nan=False)] | None
    healthy_threshold: Annotated[float, Field(strict=True, allow_inf_nan=False)] | None

    @model_validator(mode="after")
    def _validate_thresholds(self) -> SymptomThresholdRule:
        _reject_negative_zero(self.degraded_threshold)
        _reject_negative_zero(self.healthy_threshold)
        if PROVIDER_EXPECTED_SOURCE[self.provider] != self.source:
            raise ValueError("Symptom rule provider/source mismatch")
        if self.degraded_threshold is not None and self.healthy_threshold is not None:
            if self.unit == "boolean_flag":
                if not (self.degraded_threshold < self.healthy_threshold):
                    raise ValueError(
                        "Boolean degraded_threshold must be < healthy_threshold"
                    )
            elif not (self.healthy_threshold < self.degraded_threshold):
                raise ValueError(
                    "healthy_threshold must be strictly < degraded_threshold"
                )
        return self


class CauseCompatibilityEntry(Contract):
    cause_category: CauseCategory
    compatible_symptoms: Annotated[tuple[SymptomCategory, ...], Field(max_length=16)]
    contradictory_symptoms: Annotated[tuple[SymptomCategory, ...], Field(max_length=8)]

    @field_validator("compatible_symptoms", "contradictory_symptoms")
    @classmethod
    def _sort_syms(
        cls, value: tuple[SymptomCategory, ...]
    ) -> tuple[SymptomCategory, ...]:
        return _ordered_unique(value, lambda v: v.value)

    @model_validator(mode="after")
    def _validate_cause(self) -> CauseCompatibilityEntry:
        if self.cause_category == CauseCategory.UNKNOWN_CAUSE:
            if self.compatible_symptoms or self.contradictory_symptoms:
                raise ValueError(
                    "unknown_cause must have empty symptom/contradiction lists"
                )
        else:
            if not self.compatible_symptoms:
                raise ValueError("Specific cause category requires compatible symptoms")
        if set(self.compatible_symptoms) & set(self.contradictory_symptoms):
            raise ValueError("Symptom cannot both support and contradict one cause")
        return self


class RCAPolicyConfig(Contract):
    schema_version: Literal["rca-policy/1.0"] = SUPPORTED_RCA_POLICY_SCHEMA_VERSION
    policy_version: Identifier
    window: RCAWindowPolicy = Field(default_factory=RCAWindowPolicy)
    traversal: RCATraversalPolicy = Field(default_factory=RCATraversalPolicy)
    limits: RCALimitsPolicy = Field(default_factory=RCALimitsPolicy)
    query_budget: RCAQueryBudgetPolicy = Field(default_factory=RCAQueryBudgetPolicy)
    freshness: RCAFreshnessPolicy = Field(default_factory=RCAFreshnessPolicy)
    scoring: RCAScoringPolicy = Field(default_factory=RCAScoringPolicy)
    confidence: RCAConfidencePolicy = Field(default_factory=RCAConfidencePolicy)
    providers: Annotated[
        tuple[RCAProviderConfig, ...], Field(min_length=4, max_length=4)
    ]
    symptom_rules: Annotated[
        tuple[SymptomThresholdRule, ...], Field(min_length=23, max_length=23)
    ]
    compatibility_map: Annotated[
        tuple[CauseCompatibilityEntry, ...], Field(min_length=9, max_length=9)
    ]
    operation_stages: Annotated[
        tuple[RCAOperationStage, ...], Field(min_length=9, max_length=9)
    ] = tuple(sorted(RCAOperationStage, key=lambda s: s.value))

    @field_validator("providers")
    @classmethod
    def _sort_providers(
        cls, value: tuple[RCAProviderConfig, ...]
    ) -> tuple[RCAProviderConfig, ...]:
        return _ordered_unique(value, lambda p: p.provider.value)

    @field_validator("symptom_rules")
    @classmethod
    def _sort_rules(
        cls, value: tuple[SymptomThresholdRule, ...]
    ) -> tuple[SymptomThresholdRule, ...]:
        return _ordered_unique(value, lambda r: r.category.value)

    @field_validator("compatibility_map")
    @classmethod
    def _sort_compat(
        cls, value: tuple[CauseCompatibilityEntry, ...]
    ) -> tuple[CauseCompatibilityEntry, ...]:
        return _ordered_unique(value, lambda c: c.cause_category.value)

    @field_validator("operation_stages")
    @classmethod
    def _sort_stages(
        cls, value: tuple[RCAOperationStage, ...]
    ) -> tuple[RCAOperationStage, ...]:
        return _ordered_unique(value, lambda s: s.value)

    @model_validator(mode="after")
    def _cross_validate(self) -> RCAPolicyConfig:
        if {p.provider for p in self.providers} != set(RCAProviderId):
            raise ValueError("Policy must declare exact closed 4-provider registry")
        total_caps = sum(p.max_requests for p in self.providers)
        if total_caps > self.query_budget.max_total_provider_requests:
            raise ValueError(
                "Sum of provider_request_caps exceeds max_total_provider_requests"
            )
        rule_map = {r.category: r for r in self.symptom_rules}
        if set(rule_map) != set(SymptomCategory):
            raise ValueError(
                "Policy must declare exact closed 23-category symptom vocabulary"
            )
        if {c.cause_category for c in self.compatibility_map} != set(CauseCategory):
            raise ValueError(
                "Policy must declare exact closed 9-category cause compatibility map"
            )
        if set(self.operation_stages) != set(RCAOperationStage):
            raise ValueError(
                "Policy must declare exact closed 9-stage RCA operation enum"
            )
        if (
            self.freshness.max_candidate_onset_staleness_seconds
            > self.window.lookback_seconds
        ):
            raise ValueError(
                "max_candidate_onset_staleness_seconds cannot exceed window.lookback_seconds"
            )
        for entry in self.compatibility_map:
            for sym in entry.compatible_symptoms:
                if rule_map[sym].role != SymptomRole.SYMPTOM:
                    raise ValueError("Compatible symptom must have role SYMPTOM")
            for cnt in entry.contradictory_symptoms:
                if rule_map[cnt].role != SymptomRole.COUNTEREVIDENCE:
                    raise ValueError(
                        "Contradictory symptom must have role COUNTEREVIDENCE"
                    )
        try:
            _canonical_bytes(self.model_dump(mode="json"), self.limits.max_policy_bytes)
        except BlastRadiusLimitError as exc:
            raise ValueError(
                "Serialized policy exceeds limits.max_policy_bytes"
            ) from exc
        return self


def default_symptom_rules() -> tuple[SymptomThresholdRule, ...]:
    """Return the frozen 23-category operational symptom & counterevidence threshold rules."""
    return (
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_CPU_SATURATION,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="percent",
            degraded_threshold=80.0,
            healthy_threshold=50.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_MEMORY_EXHAUSTION,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="percent",
            degraded_threshold=80.0,
            healthy_threshold=50.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_CONNECTION_POOL_SATURATION,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="count",
            degraded_threshold=80.0,
            healthy_threshold=50.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_LATENCY_DEGRADATION,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="ms",
            degraded_threshold=100.0,
            healthy_threshold=25.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_ERROR_RATE_SPIKE,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="ratio",
            degraded_threshold=0.05,
            healthy_threshold=0.01,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_TIMEOUT_RATE_SPIKE,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="ratio",
            degraded_threshold=0.05,
            healthy_threshold=0.01,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_NETWORK_UNREACHABLE,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="boolean_flag",
            degraded_threshold=0.0,
            healthy_threshold=1.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_SERVICE_UNAVAILABLE,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="boolean_flag",
            degraded_threshold=0.0,
            healthy_threshold=1.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.METRIC_REQUEST_RATE_SURGE,
            role=SymptomRole.SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="rps",
            degraded_threshold=25.0,
            healthy_threshold=15.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.LOG_APPLICATION_ERROR,
            role=SymptomRole.SYMPTOM,
            source="LOG",
            provider=RCAProviderId.OPENSEARCH_LOGS,
            unit="count",
            degraded_threshold=1.0,
            healthy_threshold=None,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.LOG_DEPENDENCY_TIMEOUT,
            role=SymptomRole.SYMPTOM,
            source="LOG",
            provider=RCAProviderId.OPENSEARCH_LOGS,
            unit="count",
            degraded_threshold=1.0,
            healthy_threshold=None,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.LOG_RESOURCE_EXHAUSTION,
            role=SymptomRole.SYMPTOM,
            source="LOG",
            provider=RCAProviderId.OPENSEARCH_LOGS,
            unit="count",
            degraded_threshold=1.0,
            healthy_threshold=None,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.CHANGE_DEPLOYMENT_CONFIG,
            role=SymptomRole.SYMPTOM,
            source="OPERATIONAL_CHANGE",
            provider=RCAProviderId.OPENSEARCH_CHANGES,
            unit="count",
            degraded_threshold=1.0,
            healthy_threshold=None,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.SYMPTOM_UNCLASSIFIED,
            role=SymptomRole.UNCLASSIFIED_SYMPTOM,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="count",
            degraded_threshold=None,
            healthy_threshold=None,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.LOG_UNCLASSIFIED,
            role=SymptomRole.UNCLASSIFIED_SYMPTOM,
            source="LOG",
            provider=RCAProviderId.OPENSEARCH_LOGS,
            unit="count",
            degraded_threshold=1.0,
            healthy_threshold=None,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.COUNTER_CPU_HEALTHY,
            role=SymptomRole.COUNTEREVIDENCE,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="percent",
            degraded_threshold=None,
            healthy_threshold=50.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.COUNTER_MEMORY_HEALTHY,
            role=SymptomRole.COUNTEREVIDENCE,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="percent",
            degraded_threshold=None,
            healthy_threshold=50.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.COUNTER_CONNECTION_POOL_HEALTHY,
            role=SymptomRole.COUNTEREVIDENCE,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="count",
            degraded_threshold=None,
            healthy_threshold=50.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.COUNTER_LATENCY_HEALTHY,
            role=SymptomRole.COUNTEREVIDENCE,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="ms",
            degraded_threshold=None,
            healthy_threshold=25.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.COUNTER_AVAILABILITY_HEALTHY,
            role=SymptomRole.COUNTEREVIDENCE,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="boolean_flag",
            degraded_threshold=None,
            healthy_threshold=1.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.COUNTER_ERROR_RATE_HEALTHY,
            role=SymptomRole.COUNTEREVIDENCE,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="ratio",
            degraded_threshold=None,
            healthy_threshold=0.01,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.COUNTER_TRAFFIC_NOMINAL,
            role=SymptomRole.COUNTEREVIDENCE,
            source="METRIC",
            provider=RCAProviderId.VICTORIAMETRICS,
            unit="rps",
            degraded_threshold=None,
            healthy_threshold=15.0,
        ),
        SymptomThresholdRule(
            category=SymptomCategory.COUNTER_NO_OPERATIONAL_CHANGE,
            role=SymptomRole.COUNTEREVIDENCE,
            source="OPERATIONAL_CHANGE",
            provider=RCAProviderId.OPENSEARCH_CHANGES,
            unit="boolean_flag",
            degraded_threshold=None,
            healthy_threshold=1.0,
        ),
    )


def default_compatibility_map() -> tuple[CauseCompatibilityEntry, ...]:
    """Return the frozen 9-category symptom/cause compatibility map."""
    return (
        CauseCompatibilityEntry(
            cause_category=CauseCategory.CPU_SATURATION,
            compatible_symptoms=(
                SymptomCategory.METRIC_CPU_SATURATION,
                SymptomCategory.LOG_RESOURCE_EXHAUSTION,
            ),
            contradictory_symptoms=(SymptomCategory.COUNTER_CPU_HEALTHY,),
        ),
        CauseCompatibilityEntry(
            cause_category=CauseCategory.MEMORY_EXHAUSTION,
            compatible_symptoms=(
                SymptomCategory.METRIC_MEMORY_EXHAUSTION,
                SymptomCategory.LOG_RESOURCE_EXHAUSTION,
            ),
            contradictory_symptoms=(SymptomCategory.COUNTER_MEMORY_HEALTHY,),
        ),
        CauseCompatibilityEntry(
            cause_category=CauseCategory.CONNECTION_EXHAUSTION,
            compatible_symptoms=(
                SymptomCategory.METRIC_CONNECTION_POOL_SATURATION,
                SymptomCategory.LOG_RESOURCE_EXHAUSTION,
            ),
            contradictory_symptoms=(SymptomCategory.COUNTER_CONNECTION_POOL_HEALTHY,),
        ),
        CauseCompatibilityEntry(
            cause_category=CauseCategory.DEPENDENCY_LATENCY,
            compatible_symptoms=(
                SymptomCategory.METRIC_LATENCY_DEGRADATION,
                SymptomCategory.METRIC_TIMEOUT_RATE_SPIKE,
                SymptomCategory.LOG_DEPENDENCY_TIMEOUT,
            ),
            contradictory_symptoms=(SymptomCategory.COUNTER_LATENCY_HEALTHY,),
        ),
        CauseCompatibilityEntry(
            cause_category=CauseCategory.DEPENDENCY_FAILURE,
            compatible_symptoms=(
                SymptomCategory.METRIC_NETWORK_UNREACHABLE,
                SymptomCategory.METRIC_SERVICE_UNAVAILABLE,
                SymptomCategory.LOG_DEPENDENCY_TIMEOUT,
            ),
            contradictory_symptoms=(SymptomCategory.COUNTER_AVAILABILITY_HEALTHY,),
        ),
        CauseCompatibilityEntry(
            cause_category=CauseCategory.ERROR_RATE_SPIKE,
            compatible_symptoms=(
                SymptomCategory.METRIC_ERROR_RATE_SPIKE,
                SymptomCategory.LOG_APPLICATION_ERROR,
            ),
            contradictory_symptoms=(SymptomCategory.COUNTER_ERROR_RATE_HEALTHY,),
        ),
        CauseCompatibilityEntry(
            cause_category=CauseCategory.TRAFFIC_SURGE,
            compatible_symptoms=(SymptomCategory.METRIC_REQUEST_RATE_SURGE,),
            contradictory_symptoms=(SymptomCategory.COUNTER_TRAFFIC_NOMINAL,),
        ),
        CauseCompatibilityEntry(
            cause_category=CauseCategory.BAD_DEPLOYMENT_CONFIG,
            compatible_symptoms=(SymptomCategory.CHANGE_DEPLOYMENT_CONFIG,),
            contradictory_symptoms=(
                SymptomCategory.COUNTER_ERROR_RATE_HEALTHY,
                SymptomCategory.COUNTER_NO_OPERATIONAL_CHANGE,
            ),
        ),
        CauseCompatibilityEntry(
            cause_category=CauseCategory.UNKNOWN_CAUSE,
            compatible_symptoms=(),
            contradictory_symptoms=(),
        ),
    )


def _providers_for(
    *,
    topology_cap: int = 1,
    vm_cap: int = 4,
    logs_cap: int = 2,
    changes_enabled: bool = False,
    changes_cap: int = 0,
) -> tuple[RCAProviderConfig, ...]:
    return (
        RCAProviderConfig(
            provider=RCAProviderId.TOPOLOGY,
            source="TOPOLOGY",
            tier=RCAProviderTier.REQUIRED,
            enabled=True,
            max_requests=topology_cap,
        ),
        RCAProviderConfig(
            provider=RCAProviderId.VICTORIAMETRICS,
            source="METRIC",
            tier=RCAProviderTier.REQUIRED,
            enabled=True,
            max_requests=vm_cap,
        ),
        RCAProviderConfig(
            provider=RCAProviderId.OPENSEARCH_LOGS,
            source="LOG",
            tier=RCAProviderTier.REQUIRED,
            enabled=True,
            max_requests=logs_cap,
        ),
        RCAProviderConfig(
            provider=RCAProviderId.OPENSEARCH_CHANGES,
            source="OPERATIONAL_CHANGE",
            tier=RCAProviderTier.OPTIONAL,
            enabled=changes_enabled,
            max_requests=changes_cap,
        ),
    )


def build_baseline_rca_policy() -> RCAPolicyConfig:
    """Build the frozen primary baseline RCA policy (rca-policy/1.0-baseline)."""
    return RCAPolicyConfig(
        policy_version="rca-policy/1.0-baseline",
        providers=_providers_for(changes_enabled=False, changes_cap=0),
        symptom_rules=default_symptom_rules(),
        compatibility_map=default_compatibility_map(),
    )


def build_change_aware_rca_policy() -> RCAPolicyConfig:
    """Build the frozen change-aware RCA policy enabling opensearch_changes."""
    return RCAPolicyConfig(
        policy_version="rca-policy/1.0-with-changes",
        providers=_providers_for(changes_enabled=True, changes_cap=1),
        symptom_rules=default_symptom_rules(),
        compatibility_map=default_compatibility_map(),
    )


def build_ablation_rca_policies() -> dict[str, RCAPolicyConfig]:
    """Build all six frozen comparison/ablation RCA policies keyed by method_id."""
    return {
        "full_topology_rca": build_baseline_rca_policy(),
        "full_topology_with_changes": build_change_aware_rca_policy(),
        "ablation_symptom_only": RCAPolicyConfig(
            policy_version="rca-policy/1.0-ablation-symptom-only",
            traversal=RCATraversalPolicy(max_hops=0, max_nodes_per_path=1),
            scoring=RCAScoringPolicy(
                active_components=(ScoreComponentName.SYMPTOM,),
                unavailable_components=(
                    ScoreComponentName.CONTRADICTION,
                    ScoreComponentName.GRAPH,
                    ScoreComponentName.TEMPORAL,
                ),
            ),
            providers=_providers_for(changes_enabled=False, changes_cap=0),
            symptom_rules=default_symptom_rules(),
            compatibility_map=default_compatibility_map(),
        ),
        "ablation_time_symptom": RCAPolicyConfig(
            policy_version="rca-policy/1.0-ablation-time-symptom",
            traversal=RCATraversalPolicy(max_hops=0, max_nodes_per_path=1),
            scoring=RCAScoringPolicy(
                active_components=(
                    ScoreComponentName.SYMPTOM,
                    ScoreComponentName.TEMPORAL,
                ),
                unavailable_components=(
                    ScoreComponentName.CONTRADICTION,
                    ScoreComponentName.GRAPH,
                ),
            ),
            providers=_providers_for(changes_enabled=False, changes_cap=0),
            symptom_rules=default_symptom_rules(),
            compatibility_map=default_compatibility_map(),
        ),
        "ablation_no_contradiction": RCAPolicyConfig(
            policy_version="rca-policy/1.0-ablation-no-contradiction",
            scoring=RCAScoringPolicy(
                active_components=(
                    ScoreComponentName.GRAPH,
                    ScoreComponentName.SYMPTOM,
                    ScoreComponentName.TEMPORAL,
                ),
                unavailable_components=(ScoreComponentName.CONTRADICTION,),
            ),
            providers=_providers_for(changes_enabled=False, changes_cap=0),
            symptom_rules=default_symptom_rules(),
            compatibility_map=default_compatibility_map(),
        ),
        "budget_tight_variant": RCAPolicyConfig(
            policy_version="rca-policy/1.0-budget-tight",
            traversal=RCATraversalPolicy(max_hops=1, max_nodes_per_path=2),
            limits=RCALimitsPolicy(max_candidates=16, max_evidence_items=64),
            query_budget=RCAQueryBudgetPolicy(max_total_provider_requests=4),
            providers=_providers_for(
                topology_cap=1,
                vm_cap=2,
                logs_cap=1,
                changes_enabled=False,
                changes_cap=0,
            ),
            symptom_rules=default_symptom_rules(),
            compatibility_map=default_compatibility_map(),
        ),
    }


def serialize_rca_policy(policy: RCAPolicyConfig) -> bytes:
    """Revalidate and emit canonical UTF-8 JSON policy bytes within 256 KiB."""
    try:
        if type(policy) is not RCAPolicyConfig:
            raise ValueError("RCAPolicyConfig instance required")
        fresh = _fresh(policy, RCAPolicyConfig)
        return _canonical_bytes(
            fresh.model_dump(mode="json"), fresh.limits.max_policy_bytes
        )
    except BlastRadiusLimitError as exc:
        raise RCALimitError("RCA policy exceeds 256 KiB byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, RCALimitError):
            raise
        raise RCASerializationError("Invalid RCA policy configuration") from exc


def deserialize_rca_policy(raw: bytes) -> RCAPolicyConfig:
    """Decode and strictly revalidate canonical UTF-8 JSON policy bytes."""
    try:
        if type(raw) is not bytes:  # noqa: E721
            raise ValueError("Policy wire payload must be bytes")
        payload = _decode_object(raw, MAX_POLICY_BYTES)
        policy = RCAPolicyConfig.model_validate_json(
            _canonical_bytes(payload, MAX_POLICY_BYTES)
        )
        serialize_rca_policy(policy)
        return policy
    except BlastRadiusLimitError as exc:
        raise RCALimitError("RCA policy exceeds 256 KiB byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, RCALimitError):
            raise
        raise RCASerializationError("Invalid RCA policy wire payload") from exc


def compute_policy_fingerprint(policy: RCAPolicyConfig) -> str:
    """Return lowercase 64-hex SHA-256 fingerprint over canonical policy bytes."""
    return hashlib.sha256(serialize_rca_policy(policy)).hexdigest()


def derive_policy_id(policy: RCAPolicyConfig) -> UUID:
    """Derive deterministic UUIDv5 policy identifier under aegisops.rca.policy/v1."""
    return uuid5(POLICY_NAMESPACE, compute_policy_fingerprint(policy))


def validate_rca_policy_before_dispatch(
    policy: RCAPolicyConfig | bytes,
    *,
    expected_fingerprint: str | None = None,
) -> RCAPolicyConfig:
    """Strictly validate a policy instance or canonical wire payload before any dispatch.

    Rejects wrong types, tampered model_construct instances, unsupported policy changes,
    impossible budgets, unbounded settings, or fingerprint mismatches before any
    provider, database, or worker call can occur.
    """
    if type(policy) is bytes:  # noqa: E721
        validated = deserialize_rca_policy(policy)
    elif type(policy) is RCAPolicyConfig:
        serialize_rca_policy(policy)
        validated = _fresh(policy, RCAPolicyConfig)
    else:
        raise RCAContractError("RCAPolicyConfig instance or canonical bytes required")

    if expected_fingerprint is not None:
        if type(expected_fingerprint) is not str:  # noqa: E721
            raise RCAContractError("Expected fingerprint must be a 64-hex string")
        try:
            pinned = TypeAdapter(Fingerprint).validate_python(expected_fingerprint)
        except Exception as exc:
            raise RCAContractError("Malformed expected policy fingerprint") from exc
        actual = compute_policy_fingerprint(validated)
        if actual != pinned:
            raise RCAContractError("Policy fingerprint mismatch before dispatch")
    return validated
