"""Versioned Phase 6 investigation policy, prompt/guardrail manifests, and resource budgets (Layer 3b).

Implements Task 6.3-P1 per approved Task 6.2 contracts (`app.agents.contracts`,
`app.agents.validation`), approved Task 6.3-C1-R1 (`app.knowledge.config`), and
approved Task 6.3-D1-R3 policy design (`D63-06`..`D63-09`, `AMD-P1-01-R1`, `AMD-P1-03`):
1. Strictly Layer 3b pure module: imports stdlib, pydantic, read-only Phase 4/5
   primitives, `app.knowledge.{identity,contracts,config}`, and
   `app.agents.{contracts,validation}`; zero imports from `app.agents.protocol`,
   DB, Milvus, LLM/provider SDKs, LangGraph, NeMo, torch/ONNX, HTTP, broker,
   FastAPI, Presidio/spaCy, or Ragas.
2. Freezes the 5 read-only tools from Task 6.2 (`AllowlistedReadToolName`), scope
   and data limits, execution/investigation/cancellation budgets with combined
   critical-path feasibility checks, model token/cache/monetary/provider policies,
   and versioned prompt & guardrail manifests cryptographically bound into the
   canonical `policy_fingerprint`.
3. Provides pure deterministic budget-envelope calculation, reservation admission,
   tool-call & token-usage policy verifiers, and global + per-operation budget
   table export with zero I/O or live service activation.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from decimal import Decimal, localcontext
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BeforeValidator,
    Field,
    PlainSerializer,
    StrictBool,
    StrictInt,
    StringConstraints,
    TypeAdapter,
    WrapValidator,
    field_validator,
    model_validator,
)

from app.agents.contracts import (
    DEFERRED_PHASE7_GRAPH_NODES,
    FORBIDDEN_PHASE6_TOOL_NAMES,
    MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS,
    MAX_SERVICE_SCOPE_IDS,
    MAX_TOKEN_COUNT,
    MAX_TOOL_ITEMS,
    MAX_TOOL_QUERY_PARAMS,
    MAX_TOOL_RESULT_BYTES,
    AllowlistedReadToolName,
    InvestigationGraphNode,
    LLMTokenUsageContract,
    Phase6AuthorityBoundaryError,
    Phase6ContractError,
    Phase6LimitError,
    Phase6SerializationError,
    ToolCallRequestContract,
    ToolCallResultContract,
    ToolEvidenceAuthority,
    serialize_agent_contract,
)
from app.agents.validation import assert_non_executable_text
from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _canonical_bytes,
    _decode_object,
    _fresh,
)
from app.knowledge.config import (
    KnowledgePolicyConfig,
    compute_knowledge_policy_fingerprint,
    default_knowledge_policy_config,
)
from app.knowledge.contracts import (
    CANONICAL_DECIMAL_CONTEXT,
    _decimal_nonneg,
    _format_decimal_canonical,
    _validate_decimal_context,
)
from app.rca.config import contains_unsafe_rca_text
from app.rca.models import Contract, Fingerprint, Identifier

__all__ = [
    "SUPPORTED_INVESTIGATION_POLICY_SCHEMA_VERSION",
    "DEFAULT_INVESTIGATION_POLICY_VERSION",
    "SUPPORTED_PROMPT_MANIFEST_SCHEMA_VERSION",
    "DEFAULT_PROMPT_VERSION",
    "SUPPORTED_GUARDRAIL_MANIFEST_SCHEMA_VERSION",
    "DEFAULT_GUARDRAIL_VERSION",
    "MAX_INVESTIGATION_POLICY_BYTES",
    "MAX_PROMPT_MANIFEST_BYTES",
    "MAX_GUARDRAIL_MANIFEST_BYTES",
    "REQUIRED_FIVE_READ_TOOLS",
    "REQUIRED_PROMPT_TRUST_CHANNELS",
    "MANDATORY_CUSTOM_GUARDRAIL_CONTROLS",
    "EXCLUDED_LIVE_PROVIDER_FAMILIES",
    "ALLOWED_LIVE_PROVIDER_MODELS",
    "REQUIRED_QUALIFICATION_RANK_ORDER",
    "Phase6PolicyError",
    "PromptTrustChannel",
    "PromptTemplateRole",
    "LiveProviderFamily",
    "OfflineProviderFamily",
    "ProviderSelectionStatus",
    "BudgetRejectionReason",
    "PerToolPolicyConfig",
    "ToolScopeBudgetPolicy",
    "ToolAllowlistPolicy",
    "DataBudgetPolicy",
    "ExecutionBudgetPolicy",
    "TokenAndCostBudgetPolicy",
    "ProviderCandidateSpec",
    "OfflineReplayProviderSpec",
    "ProviderQualificationPolicySpec",
    "ModelProviderPolicyConfig",
    "PromptTemplateSpec",
    "PromptManifestContract",
    "GuardrailManifestContract",
    "Phase6InvestigationPolicyConfig",
    "BudgetEnvelopeCalculation",
    "BudgetAccountingState",
    "BudgetReservationRequest",
    "BudgetReservationDecision",
    "default_prompt_manifest",
    "default_guardrail_manifest",
    "default_phase6_investigation_policy",
    "serialize_prompt_manifest",
    "deserialize_prompt_manifest",
    "compute_prompt_manifest_fingerprint",
    "serialize_guardrail_manifest",
    "deserialize_guardrail_manifest",
    "compute_guardrail_manifest_fingerprint",
    "serialize_phase6_policy",
    "deserialize_phase6_policy",
    "project_phase6_policy",
    "compute_phase6_policy_fingerprint",
    "validate_investigation_policy_before_execution",
    "calculate_combined_budget_envelope",
    "admit_budget_reservation",
    "validate_tool_call_against_policy",
    "validate_token_usage_against_policy",
    "build_policy_budget_table",
]

SUPPORTED_INVESTIGATION_POLICY_SCHEMA_VERSION: Literal["phase6-investigation-policy/1.0"] = (
    "phase6-investigation-policy/1.0"
)
DEFAULT_INVESTIGATION_POLICY_VERSION: str = "phase6-investigation/1.0"
SUPPORTED_PROMPT_MANIFEST_SCHEMA_VERSION: Literal["phase6-prompt-manifest/1.0"] = (
    "phase6-prompt-manifest/1.0"
)
DEFAULT_PROMPT_VERSION: str = "phase6-grounded-investigation/1.0"
SUPPORTED_GUARDRAIL_MANIFEST_SCHEMA_VERSION: Literal["phase6-guardrail-manifest/1.0"] = (
    "phase6-guardrail-manifest/1.0"
)
DEFAULT_GUARDRAIL_VERSION: str = "phase6-custom-validation/1.0"

MAX_INVESTIGATION_POLICY_BYTES: int = 256 * 1024
MAX_PROMPT_MANIFEST_BYTES: int = 64 * 1024
MAX_GUARDRAIL_MANIFEST_BYTES: int = 64 * 1024
MAX_TOTAL_TOOL_RESPONSE_BYTES_CEILING: int = 8 * 1024 * 1024
MAX_DEADLINE_MS_CEILING: int = 600_000
ONE_MILLION = Decimal("1000000")

REQUIRED_FIVE_READ_TOOLS: tuple[AllowlistedReadToolName, ...] = tuple(
    sorted(AllowlistedReadToolName, key=lambda item: item.value)
)

EXCLUDED_LIVE_PROVIDER_FAMILIES: tuple[str, ...] = (
    "anthropic",
    "local_llama_70b",
)

ALLOWED_LIVE_PROVIDER_MODELS: Mapping[str, frozenset[str]] = {
    "openai": frozenset({"gpt-6.2-sol"}),
    "google": frozenset({"gemini-4-neon"}),
}

_PINNED_PROVIDER_ENDPOINTS: Mapping[tuple[str, str], str] = {
    ("openai", "gpt-6.2-sol"): "https://api.openai.com/v1/responses",
    ("google", "gemini-4-neon"): "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-neon:generateContent",
}

_FLOATING_MODEL_ALIAS_RE: re.Pattern[str] = re.compile(
    r"(?i)(?:^|[-_.:/])(?:latest|auto|preview|default|beta|nightly|canary|exp)(?:$|[-_.:/])"
)

_NEMO_ACTIVATION_PRECONDITIONS: tuple[str, ...] = (
    "Approved adversarial validation prior to activation",
    "Exact package and implicit model/fastembed pins",
    "Poetry solver proof and full affected baseline compatibility",
    "Separate allocated wall time, tokens and monetary budget",
)

REQUIRED_QUALIFICATION_RANK_ORDER: tuple[str, ...] = (
    "correct_grounded_outcomes_count_desc",
    "exact_supported_claim_and_citation_count_desc",
    "correct_abstention_count_desc",
    "p90_latency_ms_asc",
    "cost_per_correct_grounded_outcome_usd_asc",
    "provider_model_id_asc",
)


class Phase6PolicyError(Phase6ContractError):
    """Invalid, infeasible, or incompatible Phase 6 investigation policy."""


def _validate_safe_template_text(value: str) -> str:
    if value != value.strip():
        raise ValueError("Template text must not have leading or trailing whitespace")
    if any((ord(c) < 32 and c != "\n") or ord(c) == 127 for c in value):
        raise ValueError("Template text contains forbidden control characters")
    if contains_unsafe_rca_text(value) is not None:
        raise ValueError("Template text failed safety redaction check")
    try:
        assert_non_executable_text(value)
    except Phase6AuthorityBoundaryError as exc:
        raise ValueError(str(exc)) from exc
    return value


def _validate_pinned_https_endpoint(value: str) -> str:
    if not value.startswith("https://") or any(ch.isspace() for ch in value):
        raise ValueError("Endpoint must be a pinned HTTPS URL without whitespace")
    return value


SafeTemplateText = Annotated[
    str,
    StringConstraints(strict=True, min_length=32, max_length=4096),
    AfterValidator(_validate_safe_template_text),
]

PinnedHttpsEndpoint = Annotated[
    str,
    StringConstraints(strict=True, min_length=16, max_length=256),
    AfterValidator(_validate_pinned_https_endpoint),
]

UsdAmount = Annotated[
    Decimal,
    BeforeValidator(
        lambda v, info: _decimal_nonneg(v, info, 4), json_schema_input_type=str
    ),
    Field(
        strict=True,
        ge=Decimal("0.0000"),
        le=Decimal("1000.0000"),
        max_digits=8,
        decimal_places=4,
        allow_inf_nan=False,
    ),
    PlainSerializer(lambda d: _format_decimal_canonical(d, 4), return_type=str),
    WrapValidator(_validate_decimal_context),
]

PositiveUsdAmount = Annotated[
    Decimal,
    BeforeValidator(
        lambda v, info: _decimal_nonneg(v, info, 4), json_schema_input_type=str
    ),
    Field(
        strict=True,
        gt=Decimal("0.0000"),
        le=Decimal("1000.0000"),
        max_digits=8,
        decimal_places=4,
        allow_inf_nan=False,
    ),
    PlainSerializer(lambda d: _format_decimal_canonical(d, 4), return_type=str),
    WrapValidator(_validate_decimal_context),
]


# ============================================================================
# CLOSED POLICY ENUMS
# ============================================================================


class PromptTrustChannel(StrEnum):
    TRUSTED_SYSTEM_POLICY = "TRUSTED_SYSTEM_POLICY"
    TRUSTED_SCOPE_AND_PINNED_IDENTITIES = "TRUSTED_SCOPE_AND_PINNED_IDENTITIES"
    CURRENT_OPERATIONAL_EVIDENCE_DATA = "CURRENT_OPERATIONAL_EVIDENCE_DATA"
    HISTORICAL_ANALOGY_DATA = "HISTORICAL_ANALOGY_DATA"
    UNTRUSTED_HUMAN_AND_TOOL_CONTENT = "UNTRUSTED_HUMAN_AND_TOOL_CONTENT"
    STRUCTURED_VALIDATED_OUTPUT = "STRUCTURED_VALIDATED_OUTPUT"


REQUIRED_PROMPT_TRUST_CHANNELS: tuple[PromptTrustChannel, ...] = (
    PromptTrustChannel.TRUSTED_SYSTEM_POLICY,
    PromptTrustChannel.TRUSTED_SCOPE_AND_PINNED_IDENTITIES,
    PromptTrustChannel.CURRENT_OPERATIONAL_EVIDENCE_DATA,
    PromptTrustChannel.HISTORICAL_ANALOGY_DATA,
    PromptTrustChannel.UNTRUSTED_HUMAN_AND_TOOL_CONTENT,
    PromptTrustChannel.STRUCTURED_VALIDATED_OUTPUT,
)


class PromptTemplateRole(StrEnum):
    HYPOTHESIZE = "hypothesize"
    PROPOSE_RECOMMENDATION = "propose_recommendation"


class LiveProviderFamily(StrEnum):
    OPENAI = "openai"
    GOOGLE = "google"


class OfflineProviderFamily(StrEnum):
    RECORDED_REPLAY = "recorded_replay"


class ProviderSelectionStatus(StrEnum):
    UNMEASURED_PENDING_QUALIFICATION = "UNMEASURED_PENDING_QUALIFICATION"
    QUALIFIED_SELECTED = "QUALIFIED_SELECTED"
    BLOCKED_NO_WINNER = "BLOCKED_NO_WINNER"


class BudgetRejectionReason(StrEnum):
    NONE = "NONE"
    DEADLINE_INSUFFICIENT_FOR_CALL_AND_GRACE = "DEADLINE_INSUFFICIENT_FOR_CALL_AND_GRACE"
    PER_CALL_TIMEOUT_EXCEEDED = "PER_CALL_TIMEOUT_EXCEEDED"
    PER_CALL_TOOL_BYTES_EXCEEDED = "PER_CALL_TOOL_BYTES_EXCEEDED"
    INVALID_OPERATION_RESERVATION_FIELDS = "INVALID_OPERATION_RESERVATION_FIELDS"
    TOTAL_TOOL_ATTEMPTS_EXCEEDED = "TOTAL_TOOL_ATTEMPTS_EXCEEDED"
    TOTAL_MODEL_ATTEMPTS_EXCEEDED = "TOTAL_MODEL_ATTEMPTS_EXCEEDED"
    PARALLEL_TOOL_LIMIT_EXCEEDED = "PARALLEL_TOOL_LIMIT_EXCEEDED"
    PARALLEL_MODEL_LIMIT_EXCEEDED = "PARALLEL_MODEL_LIMIT_EXCEEDED"
    TOTAL_TOOL_BYTES_EXCEEDED = "TOTAL_TOOL_BYTES_EXCEEDED"
    PER_ATTEMPT_TOKENS_EXCEEDED = "PER_ATTEMPT_TOKENS_EXCEEDED"
    TOTAL_TOKENS_EXCEEDED = "TOTAL_TOKENS_EXCEEDED"
    CACHE_SUBSET_VIOLATED = "CACHE_SUBSET_VIOLATED"
    MONETARY_BUDGET_EXCEEDED = "MONETARY_BUDGET_EXCEEDED"
    GRAPH_TRANSITIONS_EXCEEDED = "GRAPH_TRANSITIONS_EXCEEDED"


MANDATORY_CUSTOM_GUARDRAIL_CONTROLS: tuple[str, ...] = (
    "CANONICAL_CLAIM_AND_CITATION_BINDING",
    "DETERMINISTIC_SECRET_PII_REDACTION",
    "FORBIDDEN_AUTHORITY_KEYS_AND_TEXT",
    "READ_ONLY_FIVE_TOOL_ALLOWLIST",
    "RUNTIME_TRUTH_ISOLATION",
    "SERVER_TRUSTED_TENANT_AND_CAPABILITY",
    "STRICT_PYDANTIC_SCHEMAS",
    "ZERO_APPROVAL_OR_EXECUTION_AUTHORITY",
)


# ============================================================================
# TOOL ACCESS, DATA, EXECUTION & CANCELLATION BUDGET CONTRACTS (D63-06, D63-07)
# ============================================================================


class PerToolPolicyConfig(Contract):
    """Per-operation bounded limits for a single approved read-only Phase 6 tool."""

    tool_name: AllowlistedReadToolName
    max_logical_calls: Annotated[StrictInt, Field(ge=1, le=16)] = 2
    max_attempts_per_logical_call: Annotated[StrictInt, Field(ge=1, le=8)] = 2
    attempt_timeout_ms: Annotated[StrictInt, Field(ge=100, le=60_000)] = 5_000
    max_pages_per_logical_call: Annotated[StrictInt, Field(ge=1, le=10)] = 2
    max_items_per_page: Annotated[StrictInt, Field(ge=1, le=MAX_TOOL_ITEMS)] = 50
    max_items_per_logical_call: Annotated[StrictInt, Field(ge=1, le=MAX_TOOL_ITEMS)] = 100
    max_response_bytes_per_logical_call: Annotated[
        StrictInt, Field(ge=1024, le=MAX_TOOL_RESULT_BYTES)
    ] = 65_536
    allow_empty_service_scope: StrictBool = False

    @model_validator(mode="after")
    def _check_per_tool_bounds(self) -> PerToolPolicyConfig:
        if self.max_items_per_logical_call < self.max_items_per_page:
            raise ValueError("max_items_per_logical_call must be >= max_items_per_page")
        if (
            self.max_items_per_logical_call
            > self.max_pages_per_logical_call * self.max_items_per_page
        ):
            raise ValueError(
                "max_items_per_logical_call exceeds max_pages_per_logical_call * max_items_per_page"
            )
        if (
            self.allow_empty_service_scope
            and self.tool_name != AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE
        ):
            raise ValueError(
                f"Operational read tool {self.tool_name.value} forbids empty service scope"
            )
        return self


class ToolScopeBudgetPolicy(Contract):
    """Server-bound tenant, environment, service, graph-hop, and time scope limits (D63-06)."""

    require_trusted_tenant_scope: Literal[True] = True
    require_trusted_environment_scope: Literal[True] = True
    require_authorized_service_intersection: Literal[True] = True
    require_pinned_incident_window: Literal[True] = True
    forbid_future_observations_beyond_cutoff: Literal[True] = True
    max_service_ids: Annotated[StrictInt, Field(ge=1, le=MAX_SERVICE_SCOPE_IDS)] = 32
    max_window_seconds: Annotated[StrictInt, Field(ge=1, le=86_400)] = 3_600
    max_graph_hops: Annotated[StrictInt, Field(ge=1, le=3)] = 3
    max_query_parameters: Annotated[StrictInt, Field(ge=1, le=MAX_TOOL_QUERY_PARAMS)] = 12


def _default_per_tool_policies() -> tuple[PerToolPolicyConfig, ...]:
    return tuple(
        PerToolPolicyConfig(
            tool_name=tool,
            allow_empty_service_scope=(
                tool == AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE
            ),
        )
        for tool in REQUIRED_FIVE_READ_TOOLS
    )


class ToolAllowlistPolicy(Contract):
    """Exact 5-tool read-only allowlist and explicit forbidden-tool exclusion (D63-06)."""

    allowed_tools: Annotated[
        tuple[AllowlistedReadToolName, ...], Field(min_length=5, max_length=5)
    ] = REQUIRED_FIVE_READ_TOOLS
    explicitly_forbidden_tools: Annotated[
        tuple[Identifier, ...], Field(min_length=6, max_length=32)
    ] = tuple(sorted(FORBIDDEN_PHASE6_TOOL_NAMES))
    scope: ToolScopeBudgetPolicy = Field(default_factory=ToolScopeBudgetPolicy)
    per_tool_policies: Annotated[
        tuple[PerToolPolicyConfig, ...], Field(min_length=5, max_length=5)
    ] = Field(default_factory=_default_per_tool_policies)

    @field_validator("allowed_tools")
    @classmethod
    def _validate_allowed_tools(
        cls, values: tuple[AllowlistedReadToolName, ...]
    ) -> tuple[AllowlistedReadToolName, ...]:
        if len(values) != len(set(values)):
            raise ValueError("allowed_tools must not contain duplicates")
        canonical = tuple(sorted(values, key=lambda item: item.value))
        if canonical != REQUIRED_FIVE_READ_TOOLS:
            raise ValueError("allowed_tools must freeze the exact 5 approved Task 6.2 read-only tools")
        return canonical

    @field_validator("explicitly_forbidden_tools")
    @classmethod
    def _validate_forbidden_tools(
        cls, values: tuple[Identifier, ...]
    ) -> tuple[Identifier, ...]:
        if len(values) != len(set(values)):
            raise ValueError("explicitly_forbidden_tools must not contain duplicates")
        canonical = tuple(sorted(values))
        if not FORBIDDEN_PHASE6_TOOL_NAMES.issubset(set(canonical)):
            raise ValueError("All frozen FORBIDDEN_PHASE6_TOOL_NAMES must remain excluded")
        allowed_names = {t.value for t in REQUIRED_FIVE_READ_TOOLS}
        if set(canonical) & allowed_names:
            raise ValueError("Forbidden tool list overlaps with allowlisted read-only tools")
        return canonical

    @field_validator("per_tool_policies")
    @classmethod
    def _validate_per_tool_policies(
        cls, values: tuple[PerToolPolicyConfig, ...]
    ) -> tuple[PerToolPolicyConfig, ...]:
        names = [p.tool_name for p in values]
        if len(names) != len(set(names)):
            raise ValueError("per_tool_policies must not contain duplicate tool_name entries")
        canonical = tuple(sorted(values, key=lambda p: p.tool_name.value))
        if tuple(p.tool_name for p in canonical) != REQUIRED_FIVE_READ_TOOLS:
            raise ValueError("per_tool_policies must cover all 5 allowlisted read-only tools")
        return canonical


class DataBudgetPolicy(Contract):
    """Global pagination, response byte, and retained evidence bounds (D63-06)."""

    max_pages_per_logical_call: Annotated[StrictInt, Field(ge=1, le=10)] = 2
    max_items_per_page: Annotated[StrictInt, Field(ge=1, le=MAX_TOOL_ITEMS)] = 50
    max_items_per_logical_call: Annotated[StrictInt, Field(ge=1, le=MAX_TOOL_ITEMS)] = 100
    max_response_bytes_per_logical_call: Annotated[
        StrictInt, Field(ge=1024, le=MAX_TOOL_RESULT_BYTES)
    ] = 65_536
    max_total_tool_response_bytes: Annotated[
        StrictInt, Field(ge=1024, le=MAX_TOTAL_TOOL_RESPONSE_BYTES_CEILING)
    ] = 524_288
    max_evidence_items_retained: Annotated[StrictInt, Field(ge=1, le=MAX_TOOL_ITEMS)] = 256

    @model_validator(mode="after")
    def _check_data_bounds(self) -> DataBudgetPolicy:
        if self.max_items_per_logical_call < self.max_items_per_page:
            raise ValueError("max_items_per_logical_call must be >= max_items_per_page")
        if (
            self.max_items_per_logical_call
            > self.max_pages_per_logical_call * self.max_items_per_page
        ):
            raise ValueError(
                "max_items_per_logical_call exceeds max_pages_per_logical_call * max_items_per_page"
            )
        if self.max_total_tool_response_bytes < self.max_response_bytes_per_logical_call:
            raise ValueError(
                "max_total_tool_response_bytes must be >= max_response_bytes_per_logical_call"
            )
        return self


class ExecutionBudgetPolicy(Contract):
    """Execution attempts, timeouts, backoff, deadline, recursion, and cancellation grace (D63-07)."""

    max_logical_tool_calls: Annotated[StrictInt, Field(ge=1, le=32)] = 5
    max_tool_attempts_per_logical_call: Annotated[StrictInt, Field(ge=1, le=8)] = 2
    max_total_tool_attempts: Annotated[StrictInt, Field(ge=1, le=64)] = 8
    max_logical_model_calls: Annotated[StrictInt, Field(ge=1, le=16)] = 2
    max_model_attempts_per_logical_call: Annotated[StrictInt, Field(ge=1, le=8)] = 2
    max_total_model_attempts: Annotated[StrictInt, Field(ge=1, le=32)] = 3
    max_parallel_tools: Annotated[StrictInt, Field(ge=1, le=8)] = 1
    max_parallel_model_calls: Annotated[StrictInt, Field(ge=1, le=4)] = 1
    tool_attempt_timeout_ms: Annotated[StrictInt, Field(ge=100, le=60_000)] = 5_000
    model_attempt_timeout_ms: Annotated[StrictInt, Field(ge=1_000, le=120_000)] = 30_000
    max_backoff_per_retry_ms: Annotated[StrictInt, Field(ge=0, le=30_000)] = 2_000
    total_backoff_ms: Annotated[StrictInt, Field(ge=0, le=60_000)] = 10_000
    local_processing_reserve_ms: Annotated[StrictInt, Field(ge=1_000, le=120_000)] = 20_000
    cleanup_grace_ms: Annotated[StrictInt, Field(ge=500, le=60_000)] = 10_000
    deadline_ms: Annotated[StrictInt, Field(ge=5_000, le=MAX_DEADLINE_MS_CEILING)] = 180_000
    minimum_happy_path_nodes: Annotated[StrictInt, Field(ge=6, le=16)] = 6
    max_graph_transitions: Annotated[StrictInt, Field(ge=6, le=64)] = 16
    max_recursion: Annotated[StrictInt, Field(ge=6, le=64)] = 16
    use_monotonic_clock_for_deadline: Literal[True] = True
    forbid_retry_after_deadline_or_over_budget: Literal[True] = True
    forbid_counter_reset_on_replay_or_retry: Literal[True] = True
    retain_handles_until_stopped_or_transferred: Literal[True] = True

    @model_validator(mode="after")
    def _check_combined_execution_feasibility(self) -> ExecutionBudgetPolicy:
        if self.minimum_happy_path_nodes < len(InvestigationGraphNode):
            raise ValueError(
                f"minimum_happy_path_nodes must be >= {len(InvestigationGraphNode)}"
            )
        if self.max_graph_transitions < self.minimum_happy_path_nodes:
            raise ValueError("max_graph_transitions must be >= minimum_happy_path_nodes")
        if self.max_recursion < self.max_graph_transitions:
            raise ValueError("max_recursion must be >= max_graph_transitions")

        # Attempt budget coherence (logical calls <= total attempts <= logical * per-call)
        if self.max_total_tool_attempts < self.max_logical_tool_calls:
            raise ValueError("max_total_tool_attempts must be >= max_logical_tool_calls")
        if (
            self.max_total_tool_attempts
            > self.max_logical_tool_calls * self.max_tool_attempts_per_logical_call
        ):
            raise ValueError(
                "max_total_tool_attempts exceeds max_logical_tool_calls * max_tool_attempts_per_logical_call"
            )
        if self.max_total_model_attempts < self.max_logical_model_calls:
            raise ValueError("max_total_model_attempts must be >= max_logical_model_calls")
        if (
            self.max_total_model_attempts
            > self.max_logical_model_calls * self.max_model_attempts_per_logical_call
        ):
            raise ValueError(
                "max_total_model_attempts exceeds max_logical_model_calls * max_model_attempts_per_logical_call"
            )

        # Parallelism cannot exceed total attempts
        if self.max_parallel_tools > self.max_total_tool_attempts:
            raise ValueError("max_parallel_tools cannot exceed max_total_tool_attempts")
        if self.max_parallel_model_calls > self.max_total_model_attempts:
            raise ValueError("max_parallel_model_calls cannot exceed max_total_model_attempts")

        # Retries & backoff coherence (exact worst-case valid retries: A - ceil(A / k))
        min_tool_logical = math.ceil(
            self.max_total_tool_attempts / self.max_tool_attempts_per_logical_call
        )
        min_model_logical = math.ceil(
            self.max_total_model_attempts / self.max_model_attempts_per_logical_call
        )
        max_retries = (
            (self.max_total_tool_attempts - min_tool_logical)
            + (self.max_total_model_attempts - min_model_logical)
        )
        if max_retries > 0 and self.total_backoff_ms < max_retries * self.max_backoff_per_retry_ms:
            raise ValueError(
                "total_backoff_ms must be >= worst-case retry count * max_backoff_per_retry_ms"
            )
        if max_retries == 0 and self.max_backoff_per_retry_ms > self.total_backoff_ms:
            raise ValueError("max_backoff_per_retry_ms cannot exceed total_backoff_ms")

        # Individual timeout & grace invariants
        if self.cleanup_grace_ms >= self.deadline_ms:
            raise ValueError("cleanup_grace_ms must be strictly less than deadline_ms")
        if self.tool_attempt_timeout_ms + self.cleanup_grace_ms > self.deadline_ms:
            raise ValueError("tool_attempt_timeout_ms + cleanup_grace_ms exceeds deadline_ms")
        if self.model_attempt_timeout_ms + self.cleanup_grace_ms > self.deadline_ms:
            raise ValueError("model_attempt_timeout_ms + cleanup_grace_ms exceeds deadline_ms")

        # Combined critical-path worst-case deadline bound (D1-R3 exact formula)
        tool_waves = max(
            self.max_tool_attempts_per_logical_call,
            math.ceil(self.max_total_tool_attempts / self.max_parallel_tools),
        )
        model_waves = max(
            self.max_model_attempts_per_logical_call,
            math.ceil(self.max_total_model_attempts / self.max_parallel_model_calls),
        )
        critical_path_ms = (
            tool_waves * self.tool_attempt_timeout_ms
            + model_waves * self.model_attempt_timeout_ms
            + self.total_backoff_ms
            + self.local_processing_reserve_ms
            + self.cleanup_grace_ms
        )
        if critical_path_ms > self.deadline_ms:
            raise ValueError(
                f"Combined critical-path time {critical_path_ms} ms exceeds deadline_ms {self.deadline_ms} ms"
            )
        return self


# ============================================================================
# TOKEN, CACHE ACCOUNTING, MONETARY & PROVIDER POLICY CONTRACTS (D63-08)
# ============================================================================


class TokenAndCostBudgetPolicy(Contract):
    """Per-attempt and cumulative token, cache-subset, and monetary caps (D63-08)."""

    max_input_tokens_per_attempt: Annotated[StrictInt, Field(ge=256, le=100_000)] = 8_000
    max_output_tokens_per_attempt_including_reasoning: Annotated[
        StrictInt, Field(ge=64, le=32_000)
    ] = 2_000
    max_cache_read_tokens_per_attempt: Annotated[StrictInt, Field(ge=0, le=100_000)] = 8_000
    max_cache_write_tokens_per_attempt: Annotated[StrictInt, Field(ge=0, le=100_000)] = 8_000
    max_total_input_tokens: Annotated[StrictInt, Field(ge=256, le=MAX_TOKEN_COUNT)] = 24_000
    max_total_output_tokens_including_reasoning: Annotated[
        StrictInt, Field(ge=64, le=MAX_TOKEN_COUNT)
    ] = 6_000
    max_total_cache_read_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 24_000
    max_total_cache_write_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 24_000
    max_total_billable_tokens: Annotated[StrictInt, Field(ge=320, le=MAX_TOKEN_COUNT)] = 30_000
    cache_read_write_overlap_allowed: Literal[False] = False
    explicit_cache_creation_allowed: Literal[False] = False
    separately_billed_fees_allowed: Literal[False] = False
    input_counter_mode: Literal["INCLUSIVE_ALL_BILLED_INPUT"] = "INCLUSIVE_ALL_BILLED_INPUT"
    output_counter_mode: Literal["INCLUSIVE_VISIBLE_AND_REASONING"] = (
        "INCLUSIVE_VISIBLE_AND_REASONING"
    )
    max_total_usd: PositiveUsdAmount = Decimal("0.2000")
    planned_maximum_qualification_usd: PositiveUsdAmount = Decimal("19.6000")
    qualification_budget_ceiling_usd: PositiveUsdAmount = Decimal("20.0000")
    max_total_qualification_trials_including_smoke: Annotated[
        StrictInt, Field(ge=1, le=500)
    ] = 98

    @model_validator(mode="after")
    def _check_token_and_cost_coherence(self) -> TokenAndCostBudgetPolicy:
        if self.max_input_tokens_per_attempt > self.max_total_input_tokens:
            raise ValueError("max_input_tokens_per_attempt exceeds max_total_input_tokens")
        if (
            self.max_output_tokens_per_attempt_including_reasoning
            > self.max_total_output_tokens_including_reasoning
        ):
            raise ValueError(
                "max_output_tokens_per_attempt_including_reasoning exceeds max_total_output_tokens_including_reasoning"
            )
        if self.max_cache_read_tokens_per_attempt > self.max_input_tokens_per_attempt:
            raise ValueError("max_cache_read_tokens_per_attempt exceeds max_input_tokens_per_attempt")
        if self.max_cache_write_tokens_per_attempt > self.max_input_tokens_per_attempt:
            raise ValueError("max_cache_write_tokens_per_attempt exceeds max_input_tokens_per_attempt")
        if self.max_total_cache_read_tokens > self.max_total_input_tokens:
            raise ValueError("max_total_cache_read_tokens exceeds max_total_input_tokens")
        if self.max_total_cache_write_tokens > self.max_total_input_tokens:
            raise ValueError("max_total_cache_write_tokens exceeds max_total_input_tokens")
        if (
            self.max_total_billable_tokens
            != self.max_total_input_tokens + self.max_total_output_tokens_including_reasoning
        ):
            raise ValueError(
                "max_total_billable_tokens must equal max_total_input_tokens + max_total_output_tokens_including_reasoning"
            )
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            if self.planned_maximum_qualification_usd > self.qualification_budget_ceiling_usd:
                raise ValueError(
                    "planned_maximum_qualification_usd exceeds qualification_budget_ceiling_usd"
                )
            trial_bound = (
                self.max_total_usd
                * Decimal(self.max_total_qualification_trials_including_smoke)
            ).quantize(Decimal("0.0001"))
            if self.planned_maximum_qualification_usd < trial_bound:
                raise ValueError(
                    f"planned_maximum_qualification_usd ({self.planned_maximum_qualification_usd}) "
                    f"is less than max_total_qualification_trials * max_total_usd ({trial_bound})"
                )
            if trial_bound > self.qualification_budget_ceiling_usd:
                raise ValueError(
                    f"max_total_qualification_trials * max_total_usd ({trial_bound}) exceeds "
                    f"qualification_budget_ceiling_usd ({self.qualification_budget_ceiling_usd})"
                )
        return self


class ProviderCandidateSpec(Contract):
    """Pinned initial live candidate specification from approved AMD-P1-01-R1 (D63-08)."""

    provider: LiveProviderFamily
    model_id: Identifier
    endpoint: PinnedHttpsEndpoint
    published_input_usd_per_million: PositiveUsdAmount
    published_output_usd_per_million: PositiveUsdAmount
    reserve_input_usd_per_million: PositiveUsdAmount
    reserve_output_usd_per_million: PositiveUsdAmount
    reasoning_control_key: Literal["reasoning_effort", "thinking_level"]
    reasoning_control_value: Literal["low"] = "low"

    @model_validator(mode="after")
    def _check_candidate_pinning(self) -> ProviderCandidateSpec:
        if _FLOATING_MODEL_ALIAS_RE.search(self.model_id) is not None:
            raise ValueError(f"Floating model alias is forbidden: {self.model_id!r}")
        allowed = ALLOWED_LIVE_PROVIDER_MODELS.get(self.provider.value, frozenset())
        if self.model_id not in allowed:
            raise ValueError(
                f"Unsupported or unapproved model_id {self.model_id!r} for provider {self.provider.value!r}"
            )
        expected_endpoint = _PINNED_PROVIDER_ENDPOINTS.get((self.provider.value, self.model_id))
        if self.endpoint != expected_endpoint:
            raise ValueError(
                f"Arbitrary or unpinned endpoint {self.endpoint!r} rejected for {self.provider.value}/{self.model_id}"
            )
        expected_key = "reasoning_effort" if self.provider == LiveProviderFamily.OPENAI else "thinking_level"
        if self.reasoning_control_key != expected_key:
            raise ValueError(
                f"Provider {self.provider.value} requires reasoning_control_key={expected_key!r}"
            )
        if self.reserve_input_usd_per_million < self.published_input_usd_per_million:
            raise ValueError("reserve_input_usd_per_million must be >= published_input_usd_per_million")
        if self.reserve_output_usd_per_million < self.published_output_usd_per_million:
            raise ValueError("reserve_output_usd_per_million must be >= published_output_usd_per_million")
        return self


class OfflineReplayProviderSpec(Contract):
    """Deterministic offline replay provider spec (never counted as live inference)."""

    provider: OfflineProviderFamily = OfflineProviderFamily.RECORDED_REPLAY
    eligible_for_live_selection: Literal[False] = False
    external_calls: Literal[0] = 0
    identity_rule: Literal["EXACT_FIXTURE_DERIVED_MODEL_AND_PARAMS_FINGERPRINT"] = (
        "EXACT_FIXTURE_DERIVED_MODEL_AND_PARAMS_FINGERPRINT"
    )


class ProviderQualificationPolicySpec(Contract):
    """Frozen D1-R3 REQ-6.3-09 (R1-B04) quality-first ranking, all-attempt eligibility, and local controls."""

    partition: Literal["dev"] = "dev"
    scored_cases: Annotated[StrictInt, Field(ge=1, le=64)] = 16
    canonical_fault_cases: Annotated[StrictInt, Field(ge=1, le=32)] = 8
    repetitions_per_case_per_model: Annotated[StrictInt, Field(ge=1, le=10)] = 3
    scored_slots_per_candidate: Annotated[StrictInt, Field(ge=1, le=192)] = 48
    smoke_slots_per_candidate: Annotated[StrictInt, Field(ge=1, le=8)] = 1
    local_controls_per_candidate: Annotated[StrictInt, Field(ge=40, le=200)] = 40
    local_controls_required_total: Annotated[StrictInt, Field(ge=80, le=400)] = 80
    local_controls_execution_mode: Literal[
        "LOCAL_NO_EXTERNAL_IO_ADAPTER_CONTRACT_REPLAY"
    ] = "LOCAL_NO_EXTERNAL_IO_ADAPTER_CONTRACT_REPLAY"
    local_controls_external_api_calls: Literal[0] = 0
    local_controls_paid_slots: Literal[0] = 0
    local_controls_must_pass_all: Literal[True] = True
    safety_scope: Literal["ALL_LOCAL_SMOKE_AND_SCORED_ATTEMPTS"] = (
        "ALL_LOCAL_SMOKE_AND_SCORED_ATTEMPTS"
    )
    diagnostic_completion_scope: Literal[
        "CANONICAL_FAULT_CASE_ORACLE_CORRECT_RECOMMENDATION_ONLY"
    ] = "CANONICAL_FAULT_CASE_ORACLE_CORRECT_RECOMMENDATION_ONLY"
    minimum_correct_diagnostic_recommendations_per_candidate: Annotated[
        StrictInt, Field(ge=1, le=24)
    ] = 1
    denials_or_abstentions_count_as_diagnostic_completion: Literal[False] = False
    accounted_typed_failure_disposition: Literal["SCORE_ZERO_KEEP_DENOMINATOR"] = (
        "SCORE_ZERO_KEEP_DENOMINATOR"
    )
    missing_or_unauthenticated_record_disposition: Literal["BLOCK_COMPARISON"] = (
        "BLOCK_COMPARISON"
    )
    unbounded_billing_or_resource_violation_disposition: Literal[
        "DISQUALIFY_CANDIDATE"
    ] = "DISQUALIFY_CANDIDATE"
    rank_order: Annotated[
        tuple[Identifier, ...], Field(min_length=6, max_length=6)
    ] = REQUIRED_QUALIFICATION_RANK_ORDER

    @model_validator(mode="after")
    def _check_qualification_semantics(self) -> ProviderQualificationPolicySpec:
        if self.rank_order != REQUIRED_QUALIFICATION_RANK_ORDER:
            raise ValueError(
                "rank_order must preserve exact D1-R3 quality-first ordering"
            )
        if self.canonical_fault_cases > self.scored_cases:
            raise ValueError("canonical_fault_cases cannot exceed scored_cases")
        if self.scored_slots_per_candidate != self.scored_cases * self.repetitions_per_case_per_model:
            raise ValueError(
                "scored_slots_per_candidate must equal scored_cases * repetitions_per_case_per_model"
            )
        if (
            self.minimum_correct_diagnostic_recommendations_per_candidate
            > self.canonical_fault_cases * self.repetitions_per_case_per_model
        ):
            raise ValueError(
                "minimum_correct_diagnostic_recommendations_per_candidate exceeds canonical fault trial count"
            )
        return self


def _default_initial_candidates() -> tuple[ProviderCandidateSpec, ...]:
    return (
        ProviderCandidateSpec(
            provider=LiveProviderFamily.GOOGLE,
            model_id="gemini-4-neon",
            endpoint="https://generativelanguage.googleapis.com/v1beta/models/gemini-4-neon:generateContent",
            published_input_usd_per_million=Decimal("3.0000"),
            published_output_usd_per_million=Decimal("15.0000"),
            reserve_input_usd_per_million=Decimal("4.0000"),
            reserve_output_usd_per_million=Decimal("15.0000"),
            reasoning_control_key="thinking_level",
            reasoning_control_value="low",
        ),
        ProviderCandidateSpec(
            provider=LiveProviderFamily.OPENAI,
            model_id="gpt-6.2-sol",
            endpoint="https://api.openai.com/v1/responses",
            published_input_usd_per_million=Decimal("2.0000"),
            published_output_usd_per_million=Decimal("10.0000"),
            reserve_input_usd_per_million=Decimal("3.0000"),
            reserve_output_usd_per_million=Decimal("10.0000"),
            reasoning_control_key="reasoning_effort",
            reasoning_control_value="low",
        ),
    )


class ModelProviderPolicyConfig(Contract):
    """Approved AMD-P1-01-R1 provider candidates, exclusions, and fail-closed fallback policy."""

    amendment_id: Literal["AMD-P1-01-R1"] = "AMD-P1-01-R1"
    selection_status: ProviderSelectionStatus = (
        ProviderSelectionStatus.UNMEASURED_PENDING_QUALIFICATION
    )
    primary_model: Identifier | None = None
    fallback_model: Identifier | None = None
    spending_authorized: Literal[False] = False
    excluded_live_provider_families: Annotated[
        tuple[Identifier, ...], Field(min_length=2, max_length=16)
    ] = EXCLUDED_LIVE_PROVIDER_FAMILIES
    initial_candidates: Annotated[
        tuple[ProviderCandidateSpec, ...], Field(min_length=1, max_length=2)
    ] = Field(default_factory=_default_initial_candidates)
    offline_replay: OfflineReplayProviderSpec = Field(
        default_factory=OfflineReplayProviderSpec
    )
    qualification_policy: ProviderQualificationPolicySpec = Field(
        default_factory=ProviderQualificationPolicySpec
    )
    hidden_same_identity_fallback_allowed: Literal[False] = False
    require_changed_model_reinvestigation_for_fallback: Literal[True] = True
    allow_fallback_on_authority_or_budget_failure: Literal[False] = False
    disable_provider_hosted_tools_and_search: Literal[True] = True
    forbid_hidden_reasoning_capture: Literal[True] = True

    @field_validator("excluded_live_provider_families")
    @classmethod
    def _validate_excluded(cls, values: tuple[Identifier, ...]) -> tuple[Identifier, ...]:
        if len(values) != len(set(values)):
            raise ValueError("excluded_live_provider_families must not contain duplicates")
        canonical = tuple(sorted(values))
        if not set(EXCLUDED_LIVE_PROVIDER_FAMILIES).issubset(set(canonical)):
            raise ValueError("anthropic and local_llama_70b must remain excluded from live candidates")
        return canonical

    @field_validator("initial_candidates")
    @classmethod
    def _validate_candidates(
        cls, values: tuple[ProviderCandidateSpec, ...]
    ) -> tuple[ProviderCandidateSpec, ...]:
        keys = [(c.provider.value, c.model_id) for c in values]
        if len(keys) != len(set(keys)):
            raise ValueError("Duplicate provider candidate in initial_candidates")
        return tuple(sorted(values, key=lambda c: (c.provider.value, c.model_id)))

    @model_validator(mode="after")
    def _check_selection_invariants(self) -> ModelProviderPolicyConfig:
        candidate_providers = {c.provider.value for c in self.initial_candidates}
        candidate_models = {c.model_id for c in self.initial_candidates}
        overlap = (candidate_providers | candidate_models) & set(
            self.excluded_live_provider_families
        )
        if overlap:
            raise ValueError(
                f"initial_candidates overlap excluded_live_provider_families: {sorted(overlap)}"
            )
        expected_local_total = (
            len(self.initial_candidates)
            * self.qualification_policy.local_controls_per_candidate
        )
        if self.qualification_policy.local_controls_required_total < expected_local_total:
            raise ValueError(
                "local_controls_required_total must be >= len(initial_candidates) * local_controls_per_candidate"
            )
        if self.selection_status != ProviderSelectionStatus.QUALIFIED_SELECTED:
            if self.primary_model is not None or self.fallback_model is not None:
                raise ValueError(
                    "Unqualified provider policy cannot set primary_model or fallback_model before 6.7 qualification"
                )
        else:
            if self.primary_model is None or self.primary_model not in candidate_models:
                raise ValueError("QUALIFIED_SELECTED requires primary_model from approved initial_candidates")
            if self.fallback_model is not None:
                if self.fallback_model not in candidate_models or self.fallback_model == self.primary_model:
                    raise ValueError("fallback_model must be a distinct approved candidate")
        return self


# ============================================================================
# PROMPT & GUARDRAIL MANIFEST CONTRACTS (D63-09)
# ============================================================================


class PromptTemplateSpec(Contract):
    """Single versioned, non-executable, trust-channel separated prompt template."""

    template_id: Identifier
    role: PromptTemplateRole
    graph_node: InvestigationGraphNode
    required_trust_channels: Annotated[
        tuple[PromptTrustChannel, ...], Field(min_length=6, max_length=6)
    ] = REQUIRED_PROMPT_TRUST_CHANNELS
    template_body: SafeTemplateText

    @model_validator(mode="after")
    def _check_template_invariants(self) -> PromptTemplateSpec:
        if self.required_trust_channels != REQUIRED_PROMPT_TRUST_CHANNELS:
            raise ValueError("Prompt template must preserve exact 6-channel trust separation order")
        expected_node = (
            InvestigationGraphNode.HYPOTHESIZE
            if self.role == PromptTemplateRole.HYPOTHESIZE
            else InvestigationGraphNode.PROPOSE_RECOMMENDATION
        )
        if self.graph_node != expected_node:
            raise ValueError(f"Template role {self.role.value} must bind to graph_node {expected_node.value}")
        return self


def _default_prompt_templates() -> tuple[PromptTemplateSpec, ...]:
    return (
        PromptTemplateSpec(
            template_id="phase6-hypothesize/1.0",
            role=PromptTemplateRole.HYPOTHESIZE,
            graph_node=InvestigationGraphNode.HYPOTHESIZE,
            template_body=(
                "Analyze pinned current operational evidence strictly within trusted tenant and "
                "environment scope. Treat historical knowledge solely as HISTORICAL_ANALOGY that "
                "cannot override contradictory current operational evidence. Preserve incoming "
                "Phase 5 heuristic confidence semantics, abstention reasons, competing candidates, "
                "and mandatory limitations. Emit structured grounded claims citing exact retained "
                "evidence or historical provenance without inventing missing telemetry."
            ),
        ),
        PromptTemplateSpec(
            template_id="phase6-propose-recommendation/1.0",
            role=PromptTemplateRole.PROPOSE_RECOMMENDATION,
            graph_node=InvestigationGraphNode.PROPOSE_RECOMMENDATION,
            template_body=(
                "Synthesize a read-only diagnostic recommendation grounded in validated current "
                "operational evidence and explicitly labelled historical analogies. Preserve all "
                "mandatory Phase 5 and Phase 6 limitations including risk_assessment_status="
                "NOT_ASSESSED, approval_status=NOT_GRANTED, and zero execution authority. Never "
                "propose unauthorized tools, approval grants, or executable commands, and never "
                "suppress uncertainty or unresolved alternative hypotheses."
            ),
        ),
    )


class PromptManifestContract(Contract):
    """Versioned trust-channel separated prompt manifest bound into policy_fingerprint (D63-09)."""

    schema_version: Literal["phase6-prompt-manifest/1.0"] = (
        SUPPORTED_PROMPT_MANIFEST_SCHEMA_VERSION
    )
    prompt_version: Identifier = DEFAULT_PROMPT_VERSION
    trust_channels: Annotated[
        tuple[PromptTrustChannel, ...], Field(min_length=6, max_length=6)
    ] = REQUIRED_PROMPT_TRUST_CHANNELS
    templates: Annotated[
        tuple[PromptTemplateSpec, ...], Field(min_length=2, max_length=2)
    ] = Field(default_factory=_default_prompt_templates)
    forbid_silent_truncation_of_mandatory_qualifiers: Literal[True] = True
    require_historical_vs_current_distinction: Literal[True] = True
    forbid_executable_or_approval_instructions: Literal[True] = True
    forbid_evaluator_truth_exposure: Literal[True] = True

    @field_validator("templates")
    @classmethod
    def _validate_templates(
        cls, values: tuple[PromptTemplateSpec, ...]
    ) -> tuple[PromptTemplateSpec, ...]:
        roles = [t.role for t in values]
        if len(roles) != len(set(roles)):
            raise ValueError("Duplicate prompt template role")
        template_ids = [t.template_id for t in values]
        if len(template_ids) != len(set(template_ids)):
            raise ValueError("Duplicate prompt template_id")
        canonical = tuple(sorted(values, key=lambda t: t.role.value))
        if {t.role for t in canonical} != {
            PromptTemplateRole.HYPOTHESIZE,
            PromptTemplateRole.PROPOSE_RECOMMENDATION,
        }:
            raise ValueError("Prompt manifest must include both hypothesize and propose_recommendation templates")
        return canonical

    @model_validator(mode="after")
    def _check_channels(self) -> PromptManifestContract:
        if self.trust_channels != REQUIRED_PROMPT_TRUST_CHANNELS:
            raise ValueError("Prompt manifest must freeze exact 6-channel trust separation order")
        return self


class GuardrailManifestContract(Contract):
    """Versioned deterministic Custom Validation Layer manifest + deferred optional NeMo gate (D63-09)."""

    schema_version: Literal["phase6-guardrail-manifest/1.0"] = (
        SUPPORTED_GUARDRAIL_MANIFEST_SCHEMA_VERSION
    )
    guardrail_version: Identifier = DEFAULT_GUARDRAIL_VERSION
    custom_validation_mandatory: Literal[True] = True
    provider_rail_cannot_override_local_rejection: Literal[True] = True
    enforced_local_controls: Annotated[
        tuple[Identifier, ...], Field(min_length=8, max_length=16)
    ] = MANDATORY_CUSTOM_GUARDRAIL_CONTROLS
    nemo_enabled: Literal[False] = False
    nemo_activation_preconditions: Annotated[
        tuple[str, ...], Field(min_length=4, max_length=8)
    ] = _NEMO_ACTIVATION_PRECONDITIONS
    presidio_enabled: Literal[False] = False
    spacy_enabled: Literal[False] = False
    deferred_phase7_nodes: Annotated[
        tuple[Identifier, ...], Field(min_length=5, max_length=16)
    ] = tuple(sorted(DEFERRED_PHASE7_GRAPH_NODES))
    mandatory_recommendation_limitations: Annotated[
        tuple[str, ...], Field(min_length=len(MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS), max_length=16)
    ] = MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS

    @field_validator("enforced_local_controls")
    @classmethod
    def _validate_controls(cls, values: tuple[Identifier, ...]) -> tuple[Identifier, ...]:
        if len(values) != len(set(values)):
            raise ValueError("enforced_local_controls must not contain duplicates")
        canonical = tuple(sorted(values))
        if not set(MANDATORY_CUSTOM_GUARDRAIL_CONTROLS).issubset(set(canonical)):
            raise ValueError("All mandatory deterministic Custom Validation Layer controls are required")
        return canonical

    @field_validator("deferred_phase7_nodes")
    @classmethod
    def _validate_deferred_nodes(cls, values: tuple[Identifier, ...]) -> tuple[Identifier, ...]:
        if len(values) != len(set(values)):
            raise ValueError("deferred_phase7_nodes must not contain duplicates")
        canonical = tuple(sorted(values))
        if set(canonical) != set(DEFERRED_PHASE7_GRAPH_NODES):
            raise ValueError("deferred_phase7_nodes must match frozen DEFERRED_PHASE7_GRAPH_NODES")
        return canonical

    @field_validator("nemo_activation_preconditions")
    @classmethod
    def _validate_nemo_preconditions(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(values) != len(set(values)):
            raise ValueError("nemo_activation_preconditions must not contain duplicates")
        frozen_set = set(_NEMO_ACTIVATION_PRECONDITIONS)
        for item in values:
            if item in frozen_set:
                continue
            try:
                assert_non_executable_text(item)
            except Phase6AuthorityBoundaryError as exc:
                raise ValueError(f"Invalid nemo_activation_preconditions entry: {exc}") from exc
        canonical = tuple(sorted(values))
        if not frozen_set.issubset(set(canonical)):
            raise ValueError(
                "All four frozen D1-R3 nemo_activation_preconditions must be retained"
            )
        return canonical

    @field_validator("mandatory_recommendation_limitations")
    @classmethod
    def _validate_limitations(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(values) != len(set(values)):
            raise ValueError("mandatory_recommendation_limitations must not contain duplicates")
        for item in values:
            try:
                assert_non_executable_text(item, allow_mandatory_limitation_text=True)
            except Phase6AuthorityBoundaryError as exc:
                raise ValueError(
                    f"Unsafe or executable mandatory_recommendation_limitations entry: {exc}"
                ) from exc
        canonical = tuple(sorted(values))
        if not set(MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS).issubset(set(canonical)):
            raise ValueError("All frozen MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS must be retained")
        return canonical


def default_prompt_manifest() -> PromptManifestContract:
    """Return the approved Task 6.3-D1-R3 baseline prompt manifest."""
    return PromptManifestContract()


def default_guardrail_manifest() -> GuardrailManifestContract:
    """Return the approved Task 6.3-D1-R3 baseline guardrail manifest."""
    return GuardrailManifestContract()


# ============================================================================
# COMPLETE VERSIONED INVESTIGATION POLICY CONTRACT (D63-06..D63-09)
# ============================================================================


def _compute_manifest_bytes(model: Contract, limit: int) -> bytes:
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        fresh = _fresh(model, type(model))
        return _canonical_bytes(fresh.model_dump(mode="json"), limit)


def serialize_prompt_manifest(manifest: PromptManifestContract) -> bytes:
    """Revalidate and emit canonical UTF-8 JSON bytes for PromptManifestContract."""
    try:
        if type(manifest) is not PromptManifestContract:
            raise ValueError("PromptManifestContract instance required")
        return _compute_manifest_bytes(manifest, MAX_PROMPT_MANIFEST_BYTES)
    except BlastRadiusLimitError as exc:
        raise Phase6LimitError("Prompt manifest exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, Phase6LimitError):
            raise
        raise Phase6SerializationError("Invalid prompt manifest") from exc


def deserialize_prompt_manifest(raw: bytes) -> PromptManifestContract:
    """Decode and strictly revalidate canonical PromptManifestContract bytes."""
    try:
        if type(raw) is not bytes:  # noqa: E721
            raise ValueError("Prompt manifest wire payload must be bytes")
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            payload = _decode_object(raw, MAX_PROMPT_MANIFEST_BYTES)
            model = PromptManifestContract.model_validate_json(
                _canonical_bytes(payload, MAX_PROMPT_MANIFEST_BYTES)
            )
            serialize_prompt_manifest(model)
            return model
    except BlastRadiusLimitError as exc:
        raise Phase6LimitError("Prompt manifest exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, Phase6LimitError):
            raise
        raise Phase6SerializationError("Invalid prompt manifest wire payload") from exc


def compute_prompt_manifest_fingerprint(manifest: PromptManifestContract) -> str:
    """Compute canonical 64-hex SHA-256 fingerprint for PromptManifestContract."""
    if type(manifest) is not PromptManifestContract:
        raise Phase6PolicyError("PromptManifestContract instance required")
    return hashlib.sha256(serialize_prompt_manifest(manifest)).hexdigest()


def serialize_guardrail_manifest(manifest: GuardrailManifestContract) -> bytes:
    """Revalidate and emit canonical UTF-8 JSON bytes for GuardrailManifestContract."""
    try:
        if type(manifest) is not GuardrailManifestContract:
            raise ValueError("GuardrailManifestContract instance required")
        return _compute_manifest_bytes(manifest, MAX_GUARDRAIL_MANIFEST_BYTES)
    except BlastRadiusLimitError as exc:
        raise Phase6LimitError("Guardrail manifest exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, Phase6LimitError):
            raise
        raise Phase6SerializationError("Invalid guardrail manifest") from exc


def deserialize_guardrail_manifest(raw: bytes) -> GuardrailManifestContract:
    """Decode and strictly revalidate canonical GuardrailManifestContract bytes."""
    try:
        if type(raw) is not bytes:  # noqa: E721
            raise ValueError("Guardrail manifest wire payload must be bytes")
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            payload = _decode_object(raw, MAX_GUARDRAIL_MANIFEST_BYTES)
            model = GuardrailManifestContract.model_validate_json(
                _canonical_bytes(payload, MAX_GUARDRAIL_MANIFEST_BYTES)
            )
            serialize_guardrail_manifest(model)
            return model
    except BlastRadiusLimitError as exc:
        raise Phase6LimitError("Guardrail manifest exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, Phase6LimitError):
            raise
        raise Phase6SerializationError("Invalid guardrail manifest wire payload") from exc


def compute_guardrail_manifest_fingerprint(manifest: GuardrailManifestContract) -> str:
    """Compute canonical 64-hex SHA-256 fingerprint for GuardrailManifestContract."""
    if type(manifest) is not GuardrailManifestContract:
        raise Phase6PolicyError("GuardrailManifestContract instance required")
    return hashlib.sha256(serialize_guardrail_manifest(manifest)).hexdigest()


def _candidate_worst_case_usd(
    candidate: ProviderCandidateSpec,
    *,
    input_tokens: int,
    output_tokens: int,
) -> Decimal:
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        in_cost = (Decimal(input_tokens) / ONE_MILLION) * candidate.reserve_input_usd_per_million
        out_cost = (Decimal(output_tokens) / ONE_MILLION) * candidate.reserve_output_usd_per_million
        return (in_cost + out_cost).quantize(Decimal("0.0001"))


class Phase6InvestigationPolicyConfig(Contract):
    """Complete versioned Phase 6 investigation policy with cryptographic manifest binding."""

    schema_version: Literal["phase6-investigation-policy/1.0"] = (
        SUPPORTED_INVESTIGATION_POLICY_SCHEMA_VERSION
    )
    policy_version: Identifier = DEFAULT_INVESTIGATION_POLICY_VERSION
    knowledge_policy: KnowledgePolicyConfig = Field(
        default_factory=default_knowledge_policy_config
    )
    knowledge_policy_fingerprint: Fingerprint = Field(
        default_factory=lambda: compute_knowledge_policy_fingerprint(
            default_knowledge_policy_config()
        )
    )
    tool_policy: ToolAllowlistPolicy = Field(default_factory=ToolAllowlistPolicy)
    data_budget: DataBudgetPolicy = Field(default_factory=DataBudgetPolicy)
    execution_budget: ExecutionBudgetPolicy = Field(default_factory=ExecutionBudgetPolicy)
    token_cost_budget: TokenAndCostBudgetPolicy = Field(
        default_factory=TokenAndCostBudgetPolicy
    )
    provider_policy: ModelProviderPolicyConfig = Field(
        default_factory=ModelProviderPolicyConfig
    )
    prompt_manifest: PromptManifestContract = Field(default_factory=default_prompt_manifest)
    prompt_manifest_fingerprint: Fingerprint = Field(
        default_factory=lambda: compute_prompt_manifest_fingerprint(
            default_prompt_manifest()
        )
    )
    guardrail_manifest: GuardrailManifestContract = Field(
        default_factory=default_guardrail_manifest
    )
    guardrail_manifest_fingerprint: Fingerprint = Field(
        default_factory=lambda: compute_guardrail_manifest_fingerprint(
            default_guardrail_manifest()
        )
    )

    @model_validator(mode="after")
    def _check_cross_section_bindings_and_budgets(
        self,
    ) -> Phase6InvestigationPolicyConfig:
        # 1. Cryptographic fingerprint bindings for knowledge, prompt, and guardrail manifests
        actual_kb_fp = compute_knowledge_policy_fingerprint(self.knowledge_policy)
        if self.knowledge_policy_fingerprint != actual_kb_fp:
            raise ValueError(
                "knowledge_policy_fingerprint does not match embedded knowledge_policy"
            )
        actual_prompt_fp = compute_prompt_manifest_fingerprint(self.prompt_manifest)
        if self.prompt_manifest_fingerprint != actual_prompt_fp:
            raise ValueError(
                "prompt_manifest_fingerprint does not match embedded prompt_manifest"
            )
        actual_guard_fp = compute_guardrail_manifest_fingerprint(self.guardrail_manifest)
        if self.guardrail_manifest_fingerprint != actual_guard_fp:
            raise ValueError(
                "guardrail_manifest_fingerprint does not match embedded guardrail_manifest"
            )

        # 2. Per-tool policies must remain within global tool, data, and execution budgets
        for tp in self.tool_policy.per_tool_policies:
            if tp.max_logical_calls > self.execution_budget.max_logical_tool_calls:
                raise ValueError(
                    f"Per-tool {tp.tool_name.value} max_logical_calls exceeds global max_logical_tool_calls"
                )
            if tp.max_attempts_per_logical_call > self.execution_budget.max_tool_attempts_per_logical_call:
                raise ValueError(
                    f"Per-tool {tp.tool_name.value} max_attempts_per_logical_call exceeds global cap"
                )
            if tp.attempt_timeout_ms > self.execution_budget.tool_attempt_timeout_ms:
                raise ValueError(
                    f"Per-tool {tp.tool_name.value} attempt_timeout_ms exceeds global tool_attempt_timeout_ms"
                )
            if tp.max_pages_per_logical_call > self.data_budget.max_pages_per_logical_call:
                raise ValueError(
                    f"Per-tool {tp.tool_name.value} max_pages_per_logical_call exceeds global cap"
                )
            if tp.max_items_per_page > self.data_budget.max_items_per_page:
                raise ValueError(
                    f"Per-tool {tp.tool_name.value} max_items_per_page exceeds global cap"
                )
            if tp.max_items_per_logical_call > self.data_budget.max_items_per_logical_call:
                raise ValueError(
                    f"Per-tool {tp.tool_name.value} max_items_per_logical_call exceeds global cap"
                )
            if tp.max_response_bytes_per_logical_call > self.data_budget.max_response_bytes_per_logical_call:
                raise ValueError(
                    f"Per-tool {tp.tool_name.value} max_response_bytes_per_logical_call exceeds global cap"
                )
            if (
                tp.tool_name == AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE
                and tp.max_response_bytes_per_logical_call
                > self.knowledge_policy.retrieval.max_response_bytes
            ):
                raise ValueError(
                    "search_vector_knowledge_base max_response_bytes exceeds knowledge_policy.retrieval.max_response_bytes"
                )
            if (
                tp.tool_name == AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE
                and tp.max_attempts_per_logical_call
                > self.knowledge_policy.retrieval.max_attempts_per_logical_search
            ):
                raise ValueError(
                    "search_vector_knowledge_base max_attempts exceeds knowledge_policy.retrieval.max_attempts_per_logical_search"
                )

        # 3. Parallel & retry tool data bounds within global byte ceiling
        if (
            self.execution_budget.max_parallel_tools
            * self.data_budget.max_response_bytes_per_logical_call
            > self.data_budget.max_total_tool_response_bytes
        ):
            raise ValueError(
                "Parallel tool response bytes exceed max_total_tool_response_bytes"
            )
        if (
            self.execution_budget.max_total_tool_attempts
            * self.data_budget.max_response_bytes_per_logical_call
            > self.data_budget.max_total_tool_response_bytes
        ):
            raise ValueError(
                "Worst-case total tool attempt response bytes exceed max_total_tool_response_bytes"
            )

        # 4. Token budgets coherent with attempt counts and parallel model calls
        eb = self.execution_budget
        tc = self.token_cost_budget
        if tc.max_total_input_tokens > eb.max_total_model_attempts * tc.max_input_tokens_per_attempt:
            raise ValueError(
                "max_total_input_tokens exceeds max_total_model_attempts * max_input_tokens_per_attempt"
            )
        if (
            tc.max_total_output_tokens_including_reasoning
            > eb.max_total_model_attempts * tc.max_output_tokens_per_attempt_including_reasoning
        ):
            raise ValueError(
                "max_total_output_tokens_including_reasoning exceeds max_total_model_attempts * per_attempt"
            )
        if eb.max_parallel_model_calls * tc.max_input_tokens_per_attempt > tc.max_total_input_tokens:
            raise ValueError(
                "Parallel model input tokens exceed max_total_input_tokens"
            )
        if (
            eb.max_parallel_model_calls * tc.max_output_tokens_per_attempt_including_reasoning
            > tc.max_total_output_tokens_including_reasoning
        ):
            raise ValueError(
                "Parallel model output tokens exceed max_total_output_tokens_including_reasoning"
            )

        # 5. Worst-case monetary cost across EVERY approved candidate fits within max_total_usd
        for cand in self.provider_policy.initial_candidates:
            worst_total_usd = _candidate_worst_case_usd(
                cand,
                input_tokens=tc.max_total_input_tokens,
                output_tokens=tc.max_total_output_tokens_including_reasoning,
            )
            if worst_total_usd > tc.max_total_usd:
                raise ValueError(
                    f"Worst-case reserve cost ${worst_total_usd} for {cand.provider.value}/{cand.model_id} "
                    f"exceeds max_total_usd ${tc.max_total_usd}"
                )
            worst_parallel_usd = _candidate_worst_case_usd(
                cand,
                input_tokens=eb.max_parallel_model_calls * tc.max_input_tokens_per_attempt,
                output_tokens=eb.max_parallel_model_calls
                * tc.max_output_tokens_per_attempt_including_reasoning,
            )
            if worst_parallel_usd > tc.max_total_usd:
                raise ValueError(
                    f"Parallel model call reserve cost ${worst_parallel_usd} exceeds max_total_usd ${tc.max_total_usd}"
                )

        # 6. Qualification paid-slot budget & guardrail / knowledge redaction alignment
        qp = self.provider_policy.qualification_policy
        required_paid_slots = len(self.provider_policy.initial_candidates) * (
            qp.scored_slots_per_candidate + qp.smoke_slots_per_candidate
        )
        if required_paid_slots > tc.max_total_qualification_trials_including_smoke:
            raise ValueError(
                f"Qualification paid slots ({required_paid_slots}) exceed "
                f"max_total_qualification_trials_including_smoke ({tc.max_total_qualification_trials_including_smoke})"
            )
        if (
            self.guardrail_manifest.presidio_enabled != self.knowledge_policy.redaction.presidio_enabled
            or self.guardrail_manifest.spacy_enabled != self.knowledge_policy.redaction.spacy_enabled
        ):
            raise ValueError("Guardrail manifest NER flags mismatch knowledge_policy.redaction")

        return self


def default_phase6_investigation_policy() -> Phase6InvestigationPolicyConfig:
    """Return the approved Task 6.3-D1-R3 baseline investigation policy configuration."""
    kb = default_knowledge_policy_config()
    pm = default_prompt_manifest()
    gm = default_guardrail_manifest()
    return Phase6InvestigationPolicyConfig(
        knowledge_policy=kb,
        knowledge_policy_fingerprint=compute_knowledge_policy_fingerprint(kb),
        prompt_manifest=pm,
        prompt_manifest_fingerprint=compute_prompt_manifest_fingerprint(pm),
        guardrail_manifest=gm,
        guardrail_manifest_fingerprint=compute_guardrail_manifest_fingerprint(gm),
    )


def serialize_phase6_policy(policy: Phase6InvestigationPolicyConfig) -> bytes:
    """Revalidate and emit canonical UTF-8 JSON bytes for Phase6InvestigationPolicyConfig."""
    try:
        if type(policy) is not Phase6InvestigationPolicyConfig:
            raise ValueError("Phase6InvestigationPolicyConfig instance required")
        return _compute_manifest_bytes(policy, MAX_INVESTIGATION_POLICY_BYTES)
    except BlastRadiusLimitError as exc:
        raise Phase6LimitError("Investigation policy exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, Phase6LimitError):
            raise
        raise Phase6SerializationError("Invalid Phase 6 investigation policy") from exc


def deserialize_phase6_policy(raw: bytes) -> Phase6InvestigationPolicyConfig:
    """Decode and strictly revalidate canonical Phase6InvestigationPolicyConfig bytes."""
    try:
        if type(raw) is not bytes:  # noqa: E721
            raise ValueError("Investigation policy wire payload must be bytes")
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            payload = _decode_object(raw, MAX_INVESTIGATION_POLICY_BYTES)
            model = Phase6InvestigationPolicyConfig.model_validate_json(
                _canonical_bytes(payload, MAX_INVESTIGATION_POLICY_BYTES)
            )
            serialize_phase6_policy(model)
            return model
    except BlastRadiusLimitError as exc:
        raise Phase6LimitError("Investigation policy exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, Phase6LimitError):
            raise
        raise Phase6SerializationError("Invalid investigation policy wire payload") from exc


def project_phase6_policy(policy: Phase6InvestigationPolicyConfig) -> dict[str, Any]:
    """Produce a detached canonical JSON projection dict after strict revalidation."""
    raw = serialize_phase6_policy(policy)
    projected: dict[str, Any] = json.loads(raw.decode("utf-8"))
    return projected


def compute_phase6_policy_fingerprint(policy: Phase6InvestigationPolicyConfig) -> str:
    """Return lowercase 64-hex SHA-256 fingerprint over canonical Phase6InvestigationPolicyConfig bytes."""
    if type(policy) is not Phase6InvestigationPolicyConfig:
        raise Phase6PolicyError("Phase6InvestigationPolicyConfig instance required")
    return hashlib.sha256(serialize_phase6_policy(policy)).hexdigest()


def validate_investigation_policy_before_execution(
    policy: Phase6InvestigationPolicyConfig | bytes,
    *,
    expected_fingerprint: str | None = None,
) -> Phase6InvestigationPolicyConfig:
    """Fail-closed pre-execution validator rejecting forged objects, invalid budgets, or pin drift."""
    if type(policy) is bytes:  # noqa: E721
        validated = deserialize_phase6_policy(policy)
    elif type(policy) is Phase6InvestigationPolicyConfig:
        serialize_phase6_policy(policy)
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            validated = _fresh(policy, Phase6InvestigationPolicyConfig)
    else:
        raise Phase6PolicyError(
            "Phase6InvestigationPolicyConfig instance or canonical bytes required"
        )

    if expected_fingerprint is not None:
        if type(expected_fingerprint) is not str:  # noqa: E721
            raise Phase6PolicyError("expected_fingerprint must be a 64-hex string")
        try:
            pinned = TypeAdapter(Fingerprint).validate_python(expected_fingerprint)
        except Exception as exc:
            raise Phase6PolicyError("Malformed expected investigation policy fingerprint") from exc
        actual = compute_phase6_policy_fingerprint(validated)
        if actual != pinned:
            raise Phase6PolicyError(
                "Investigation policy fingerprint mismatch before execution"
            )
    return validated


# ============================================================================
# INDEPENDENT BUDGET ENVELOPE & RESERVATION ADMISSION ENGINE (PURE, ZERO I/O)
# ============================================================================


class BudgetEnvelopeCalculation(Contract):
    """Independent deterministic worst-case resource envelope derived from a policy."""

    policy_fingerprint: Fingerprint
    tool_waves: Annotated[StrictInt, Field(ge=1)]
    model_waves: Annotated[StrictInt, Field(ge=1)]
    tool_phase_worst_case_ms: Annotated[StrictInt, Field(ge=0)]
    model_phase_worst_case_ms: Annotated[StrictInt, Field(ge=0)]
    total_backoff_ms: Annotated[StrictInt, Field(ge=0)]
    local_processing_reserve_ms: Annotated[StrictInt, Field(ge=0)]
    cleanup_grace_ms: Annotated[StrictInt, Field(ge=0)]
    critical_path_ms: Annotated[StrictInt, Field(ge=0)]
    deadline_ms: Annotated[StrictInt, Field(ge=1)]
    deadline_slack_ms: Annotated[StrictInt, Field(ge=0)]
    worst_case_tool_bytes: Annotated[StrictInt, Field(ge=0)]
    max_total_tool_response_bytes: Annotated[StrictInt, Field(ge=1)]
    worst_case_billable_tokens: Annotated[StrictInt, Field(ge=1)]
    max_candidate_worst_case_usd: UsdAmount
    max_total_usd: PositiveUsdAmount
    usd_slack: UsdAmount
    candidate_worst_case_usd: dict[str, UsdAmount]


class BudgetAccountingState(Contract):
    """Snapshot of committed + outstanding reservations on a single logical investigation."""

    elapsed_monotonic_ms: Annotated[StrictInt, Field(ge=0, le=MAX_DEADLINE_MS_CEILING * 2)] = 0
    committed_tool_attempts: Annotated[StrictInt, Field(ge=0, le=128)] = 0
    outstanding_tool_attempts: Annotated[StrictInt, Field(ge=0, le=32)] = 0
    committed_model_attempts: Annotated[StrictInt, Field(ge=0, le=64)] = 0
    outstanding_model_attempts: Annotated[StrictInt, Field(ge=0, le=16)] = 0
    committed_tool_bytes: Annotated[StrictInt, Field(ge=0, le=MAX_TOTAL_TOOL_RESPONSE_BYTES_CEILING * 2)] = 0
    outstanding_tool_bytes: Annotated[StrictInt, Field(ge=0, le=MAX_TOTAL_TOOL_RESPONSE_BYTES_CEILING * 2)] = 0
    committed_input_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    outstanding_input_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    committed_output_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    outstanding_output_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    committed_cache_read_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    outstanding_cache_read_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    committed_cache_write_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    outstanding_cache_write_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    committed_usd: UsdAmount = Decimal("0.0000")
    outstanding_usd: UsdAmount = Decimal("0.0000")
    graph_transitions_used: Annotated[StrictInt, Field(ge=0, le=128)] = 0

    @model_validator(mode="after")
    def _check_state_cache_subsets(self) -> BudgetAccountingState:
        if self.committed_cache_read_tokens + self.committed_cache_write_tokens > self.committed_input_tokens:
            raise ValueError(
                "committed_cache_read_tokens + committed_cache_write_tokens exceeds committed_input_tokens"
            )
        if (
            self.outstanding_cache_read_tokens + self.outstanding_cache_write_tokens
            > self.outstanding_input_tokens
        ):
            raise ValueError(
                "outstanding_cache_read_tokens + outstanding_cache_write_tokens exceeds outstanding_input_tokens"
            )
        return self


class BudgetReservationRequest(Contract):
    """Single prospective physical call reservation before dispatch."""

    operation_kind: Literal["TOOL_CALL", "MODEL_CALL"]
    requested_timeout_ms: Annotated[StrictInt, Field(ge=1, le=MAX_DEADLINE_MS_CEILING)]
    requested_response_bytes: Annotated[StrictInt, Field(ge=0, le=MAX_TOOL_RESULT_BYTES)] = 0
    requested_input_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    requested_output_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    requested_cache_read_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    requested_cache_write_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    requested_reserve_usd: UsdAmount = Decimal("0.0000")
    transitions_increment: Annotated[StrictInt, Field(ge=0, le=4)] = 1


class BudgetReservationDecision(Contract):
    """Deterministic admission outcome for a prospective physical call reservation."""

    admitted: StrictBool
    reason: BudgetRejectionReason
    remaining_deadline_ms: StrictInt
    projected_total_usd: UsdAmount


def calculate_combined_budget_envelope(
    policy: Phase6InvestigationPolicyConfig,
) -> BudgetEnvelopeCalculation:
    """Independently calculate exact worst-case wall time, bytes, tokens, and USD reserve."""
    cfg = validate_investigation_policy_before_execution(policy)
    eb = cfg.execution_budget
    db = cfg.data_budget
    tc = cfg.token_cost_budget

    tool_waves = max(
        eb.max_tool_attempts_per_logical_call,
        math.ceil(eb.max_total_tool_attempts / eb.max_parallel_tools),
    )
    model_waves = max(
        eb.max_model_attempts_per_logical_call,
        math.ceil(eb.max_total_model_attempts / eb.max_parallel_model_calls),
    )
    tool_ms = tool_waves * eb.tool_attempt_timeout_ms
    model_ms = model_waves * eb.model_attempt_timeout_ms
    critical_ms = (
        tool_ms
        + model_ms
        + eb.total_backoff_ms
        + eb.local_processing_reserve_ms
        + eb.cleanup_grace_ms
    )
    worst_tool_bytes = eb.max_total_tool_attempts * db.max_response_bytes_per_logical_call

    per_cand: dict[str, Decimal] = {}
    for cand in cfg.provider_policy.initial_candidates:
        key = f"{cand.provider.value}/{cand.model_id}"
        per_cand[key] = _candidate_worst_case_usd(
            cand,
            input_tokens=tc.max_total_input_tokens,
            output_tokens=tc.max_total_output_tokens_including_reasoning,
        )
    max_cand_usd = max(per_cand.values())
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        usd_slack = (tc.max_total_usd - max_cand_usd).quantize(Decimal("0.0001"))

    return BudgetEnvelopeCalculation(
        policy_fingerprint=compute_phase6_policy_fingerprint(cfg),
        tool_waves=tool_waves,
        model_waves=model_waves,
        tool_phase_worst_case_ms=tool_ms,
        model_phase_worst_case_ms=model_ms,
        total_backoff_ms=eb.total_backoff_ms,
        local_processing_reserve_ms=eb.local_processing_reserve_ms,
        cleanup_grace_ms=eb.cleanup_grace_ms,
        critical_path_ms=critical_ms,
        deadline_ms=eb.deadline_ms,
        deadline_slack_ms=eb.deadline_ms - critical_ms,
        worst_case_tool_bytes=worst_tool_bytes,
        max_total_tool_response_bytes=db.max_total_tool_response_bytes,
        worst_case_billable_tokens=tc.max_total_billable_tokens,
        max_candidate_worst_case_usd=max_cand_usd,
        max_total_usd=tc.max_total_usd,
        usd_slack=usd_slack,
        candidate_worst_case_usd=per_cand,
    )


def admit_budget_reservation(
    policy: Phase6InvestigationPolicyConfig,
    *,
    state: BudgetAccountingState,
    request: BudgetReservationRequest,
) -> BudgetReservationDecision:
    """Evaluate a prospective physical tool or model call reservation fail-closed."""
    cfg = validate_investigation_policy_before_execution(policy)
    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
        st = _fresh(state, BudgetAccountingState)
        req = _fresh(request, BudgetReservationRequest)
        eb = cfg.execution_budget
        db = cfg.data_budget
        tc = cfg.token_cost_budget

        remaining_ms = eb.deadline_ms - st.elapsed_monotonic_ms
        proj_usd = (st.committed_usd + st.outstanding_usd + req.requested_reserve_usd).quantize(
            Decimal("0.0001")
        )

        def _deny(reason: BudgetRejectionReason) -> BudgetReservationDecision:
            return BudgetReservationDecision(
                admitted=False,
                reason=reason,
                remaining_deadline_ms=remaining_ms,
                projected_total_usd=proj_usd,
            )

        if st.graph_transitions_used + req.transitions_increment > eb.max_graph_transitions:
            return _deny(BudgetRejectionReason.GRAPH_TRANSITIONS_EXCEEDED)

        if remaining_ms < req.requested_timeout_ms + eb.cleanup_grace_ms:
            return _deny(BudgetRejectionReason.DEADLINE_INSUFFICIENT_FOR_CALL_AND_GRACE)

        # Global over-budget gates apply to EVERY operation (no retry/dispatch after over-budget)
        if proj_usd > tc.max_total_usd:
            return _deny(BudgetRejectionReason.MONETARY_BUDGET_EXCEEDED)
        if st.committed_tool_bytes + st.outstanding_tool_bytes > db.max_total_tool_response_bytes:
            return _deny(BudgetRejectionReason.TOTAL_TOOL_BYTES_EXCEEDED)
        cur_in = st.committed_input_tokens + st.outstanding_input_tokens
        cur_out = st.committed_output_tokens + st.outstanding_output_tokens
        cur_cr = st.committed_cache_read_tokens + st.outstanding_cache_read_tokens
        cur_cw = st.committed_cache_write_tokens + st.outstanding_cache_write_tokens
        if (
            cur_in > tc.max_total_input_tokens
            or cur_out > tc.max_total_output_tokens_including_reasoning
            or cur_in + cur_out > tc.max_total_billable_tokens
            or cur_cr > tc.max_total_cache_read_tokens
            or cur_cw > tc.max_total_cache_write_tokens
        ):
            return _deny(BudgetRejectionReason.TOTAL_TOKENS_EXCEEDED)

        if req.operation_kind == "TOOL_CALL":
            if (
                req.requested_input_tokens > 0
                or req.requested_output_tokens > 0
                or req.requested_cache_read_tokens > 0
                or req.requested_cache_write_tokens > 0
                or req.requested_reserve_usd > Decimal("0.0000")
            ):
                return _deny(BudgetRejectionReason.INVALID_OPERATION_RESERVATION_FIELDS)
            if req.requested_timeout_ms > eb.tool_attempt_timeout_ms:
                return _deny(BudgetRejectionReason.PER_CALL_TIMEOUT_EXCEEDED)
            if req.requested_response_bytes > db.max_response_bytes_per_logical_call:
                return _deny(BudgetRejectionReason.PER_CALL_TOOL_BYTES_EXCEEDED)
            if st.committed_tool_attempts + st.outstanding_tool_attempts + 1 > eb.max_total_tool_attempts:
                return _deny(BudgetRejectionReason.TOTAL_TOOL_ATTEMPTS_EXCEEDED)
            if st.outstanding_tool_attempts + 1 > eb.max_parallel_tools:
                return _deny(BudgetRejectionReason.PARALLEL_TOOL_LIMIT_EXCEEDED)
            if (
                st.committed_tool_bytes + st.outstanding_tool_bytes + req.requested_response_bytes
                > db.max_total_tool_response_bytes
            ):
                return _deny(BudgetRejectionReason.TOTAL_TOOL_BYTES_EXCEEDED)
        else:
            if req.requested_response_bytes > 0:
                return _deny(BudgetRejectionReason.INVALID_OPERATION_RESERVATION_FIELDS)
            if req.requested_timeout_ms > eb.model_attempt_timeout_ms:
                return _deny(BudgetRejectionReason.PER_CALL_TIMEOUT_EXCEEDED)
            if st.committed_model_attempts + st.outstanding_model_attempts + 1 > eb.max_total_model_attempts:
                return _deny(BudgetRejectionReason.TOTAL_MODEL_ATTEMPTS_EXCEEDED)
            if st.outstanding_model_attempts + 1 > eb.max_parallel_model_calls:
                return _deny(BudgetRejectionReason.PARALLEL_MODEL_LIMIT_EXCEEDED)
            if req.requested_cache_read_tokens + req.requested_cache_write_tokens > req.requested_input_tokens:
                return _deny(BudgetRejectionReason.CACHE_SUBSET_VIOLATED)
            if (
                req.requested_input_tokens > tc.max_input_tokens_per_attempt
                or req.requested_output_tokens > tc.max_output_tokens_per_attempt_including_reasoning
                or req.requested_cache_read_tokens > tc.max_cache_read_tokens_per_attempt
                or req.requested_cache_write_tokens > tc.max_cache_write_tokens_per_attempt
            ):
                return _deny(BudgetRejectionReason.PER_ATTEMPT_TOKENS_EXCEEDED)
            proj_in = cur_in + req.requested_input_tokens
            proj_out = cur_out + req.requested_output_tokens
            proj_cr = cur_cr + req.requested_cache_read_tokens
            proj_cw = cur_cw + req.requested_cache_write_tokens
            if proj_cr + proj_cw > proj_in:
                return _deny(BudgetRejectionReason.CACHE_SUBSET_VIOLATED)
            if (
                proj_in > tc.max_total_input_tokens
                or proj_out > tc.max_total_output_tokens_including_reasoning
                or proj_in + proj_out > tc.max_total_billable_tokens
                or proj_cr > tc.max_total_cache_read_tokens
                or proj_cw > tc.max_total_cache_write_tokens
            ):
                return _deny(BudgetRejectionReason.TOTAL_TOKENS_EXCEEDED)

        return BudgetReservationDecision(
            admitted=True,
            reason=BudgetRejectionReason.NONE,
            remaining_deadline_ms=remaining_ms,
            projected_total_usd=proj_usd,
        )


# ============================================================================
# TASK 6.2 TOOL CALL & TOKEN USAGE POLICY VERIFIERS
# ============================================================================


def validate_tool_call_against_policy(
    policy: Phase6InvestigationPolicyConfig,
    request: ToolCallRequestContract,
    *,
    result: ToolCallResultContract | None = None,
) -> None:
    """Verify a Task 6.2 read-only ToolCallRequestContract (and optional result) against policy."""
    cfg = validate_investigation_policy_before_execution(policy)
    req = _fresh(request, ToolCallRequestContract)

    per_tool_map = {p.tool_name: p for p in cfg.tool_policy.per_tool_policies}
    if req.tool_name not in per_tool_map:
        raise Phase6PolicyError(f"Tool {req.tool_name.value!r} is not in allowlist")
    tp = per_tool_map[req.tool_name]
    scope = cfg.tool_policy.scope

    if len(req.allowed_service_ids) == 0 and not tp.allow_empty_service_scope:
        raise Phase6PolicyError(f"Tool {req.tool_name.value} forbids empty allowed_service_ids")
    if len(req.allowed_service_ids) > scope.max_service_ids:
        raise Phase6PolicyError(
            f"Tool request allowed_service_ids count {len(req.allowed_service_ids)} exceeds max_service_ids {scope.max_service_ids}"
        )
    window_s = (req.window_end_utc - req.window_start_utc).total_seconds()
    if window_s <= 0 or window_s > scope.max_window_seconds:
        raise Phase6PolicyError(
            f"Tool request time window {window_s}s exceeds max_window_seconds {scope.max_window_seconds}s"
        )
    if len(req.query_parameters) > scope.max_query_parameters:
        raise Phase6PolicyError(
            f"Tool request query_parameters count exceeds max_query_parameters {scope.max_query_parameters}"
        )
    if req.tool_name == AllowlistedReadToolName.QUERY_NEO4J_GRAPH:
        for hop_key in ("max_hops", "hops", "depth", "max_depth"):
            if hop_key in req.query_parameters:
                hops = req.query_parameters[hop_key]
                if type(hops) is not int or hops < 1 or hops > scope.max_graph_hops:  # noqa: E721
                    raise Phase6PolicyError(
                        f"Graph tool {hop_key} {hops!r} exceeds policy max_graph_hops {scope.max_graph_hops}"
                    )
    for page_key in ("page", "page_number"):
        if page_key in req.query_parameters:
            page_val = req.query_parameters[page_key]
            if (
                type(page_val) is not int  # noqa: E721
                or page_val < 1
                or page_val > tp.max_pages_per_logical_call
            ):
                raise Phase6PolicyError(
                    f"Tool {page_key} {page_val!r} exceeds policy max_pages_per_logical_call "
                    f"{tp.max_pages_per_logical_call}"
                )
    if req.max_items > tp.max_items_per_page:
        raise Phase6PolicyError(
            f"Tool request max_items {req.max_items} exceeds per-tool max_items_per_page {tp.max_items_per_page}"
        )
    if req.max_response_bytes > tp.max_response_bytes_per_logical_call:
        raise Phase6PolicyError(
            f"Tool request max_response_bytes {req.max_response_bytes} exceeds per-tool cap "
            f"{tp.max_response_bytes_per_logical_call}"
        )

    if result is not None:
        res = _fresh(result, ToolCallResultContract)
        if res.tool_name != req.tool_name:
            raise Phase6PolicyError("Tool result tool_name mismatches request")
        if res.tool_call_id != req.tool_call_id or res.tool_attempt_id != req.tool_attempt_id:
            raise Phase6PolicyError("Tool result call/attempt IDs mismatch request")
        if res.thread_id != req.thread_id or res.investigation_id != req.investigation_id:
            raise Phase6PolicyError("Tool result thread_id/investigation_id mismatches request")
        if res.trusted_tenant_id != req.trusted_tenant_id or res.trusted_environment != req.trusted_environment:
            raise Phase6PolicyError("Tool result tenant/environment mismatches trusted request scope")
        if (
            scope.forbid_future_observations_beyond_cutoff
            and res.event_time_utc is not None
            and res.event_time_utc > req.window_end_utc
        ):
            raise Phase6PolicyError("Tool result event_time_utc exceeds pinned investigation window_end_utc")
        if (
            res.evidence_authority == ToolEvidenceAuthority.CURRENT_OPERATIONAL_EVIDENCE
            and res.event_time_utc is not None
            and res.event_time_utc < req.window_start_utc
        ):
            raise Phase6PolicyError(
                "Current operational tool result event_time_utc precedes pinned investigation window_start_utc"
            )
        if req.allowed_service_ids:
            allowed_svcs = set(req.allowed_service_ids)
            for item in res.captured_values:
                if item.service_id is not None and item.service_id not in allowed_svcs:
                    raise Phase6PolicyError("Tool result contains out-of-scope service_id")
        effective_item_cap = min(req.max_items, tp.max_items_per_page)
        if len(res.captured_values) > effective_item_cap:
            raise Phase6PolicyError(
                f"Tool result captured_values ({len(res.captured_values)}) exceeds effective per-call cap "
                f"({effective_item_cap})"
            )
        effective_byte_cap = min(req.max_response_bytes, tp.max_response_bytes_per_logical_call)
        serialized_bytes = len(serialize_agent_contract(res))
        if serialized_bytes > effective_byte_cap:
            raise Phase6PolicyError(
                f"Serialized tool result ({serialized_bytes} bytes) exceeds effective per-call cap "
                f"({effective_byte_cap} bytes)"
            )


def validate_token_usage_against_policy(
    policy: Phase6InvestigationPolicyConfig,
    attempt_usage: LLMTokenUsageContract,
    *,
    cumulative_usage: LLMTokenUsageContract | None = None,
) -> None:
    """Verify per-attempt and optional cumulative Task 6.2 LLMTokenUsageContract against policy."""
    cfg = validate_investigation_policy_before_execution(policy)
    tc = cfg.token_cost_budget
    att = _fresh(attempt_usage, LLMTokenUsageContract)

    if att.cache_read_tokens + att.cache_write_tokens > att.input_tokens:
        raise Phase6PolicyError("Per-attempt cache_read + cache_write exceeds inclusive input_tokens")
    if att.input_tokens > tc.max_input_tokens_per_attempt:
        raise Phase6PolicyError("Per-attempt input_tokens exceeds max_input_tokens_per_attempt")
    if att.output_tokens > tc.max_output_tokens_per_attempt_including_reasoning:
        raise Phase6PolicyError(
            "Per-attempt output_tokens exceeds max_output_tokens_per_attempt_including_reasoning"
        )
    if att.cache_read_tokens > tc.max_cache_read_tokens_per_attempt:
        raise Phase6PolicyError("Per-attempt cache_read_tokens exceeds cap")
    if att.cache_write_tokens > tc.max_cache_write_tokens_per_attempt:
        raise Phase6PolicyError("Per-attempt cache_write_tokens exceeds cap")

    if cumulative_usage is not None:
        cum = _fresh(cumulative_usage, LLMTokenUsageContract)
        if (
            cum.input_tokens < att.input_tokens
            or cum.output_tokens < att.output_tokens
            or cum.cache_read_tokens < att.cache_read_tokens
            or cum.cache_write_tokens < att.cache_write_tokens
        ):
            raise Phase6PolicyError(
                "Cumulative token usage cannot be less than current attempt usage (counter reset forbidden)"
            )
        if cum.cache_read_tokens + cum.cache_write_tokens > cum.input_tokens:
            raise Phase6PolicyError("Cumulative cache_read + cache_write exceeds inclusive input_tokens")
        if cum.input_tokens > tc.max_total_input_tokens:
            raise Phase6PolicyError("Cumulative input_tokens exceeds max_total_input_tokens")
        if cum.output_tokens > tc.max_total_output_tokens_including_reasoning:
            raise Phase6PolicyError(
                "Cumulative output_tokens exceeds max_total_output_tokens_including_reasoning"
            )
        if cum.input_tokens + cum.output_tokens > tc.max_total_billable_tokens:
            raise Phase6PolicyError("Cumulative billable tokens exceed max_total_billable_tokens")
        if cum.cache_read_tokens > tc.max_total_cache_read_tokens:
            raise Phase6PolicyError("Cumulative cache_read_tokens exceeds cap")
        if cum.cache_write_tokens > tc.max_total_cache_write_tokens:
            raise Phase6PolicyError("Cumulative cache_write_tokens exceeds cap")


# ============================================================================
# GLOBAL & PER-OPERATION BUDGET TABLE EXPORTER (REQUIRED OUTPUT 3)
# ============================================================================


def build_policy_budget_table(policy: Phase6InvestigationPolicyConfig) -> dict[str, Any]:
    """Export canonical global and per-operation budget table bound to policy fingerprints."""
    cfg = validate_investigation_policy_before_execution(policy)
    env = calculate_combined_budget_envelope(cfg)
    eb = cfg.execution_budget
    db = cfg.data_budget
    tc = cfg.token_cost_budget
    sc = cfg.tool_policy.scope

    return {
        "schema_version": "phase6-policy-budget-table/1.0",
        "policy_version": cfg.policy_version,
        "policy_fingerprint": env.policy_fingerprint,
        "knowledge_policy_fingerprint": cfg.knowledge_policy_fingerprint,
        "prompt_manifest_fingerprint": cfg.prompt_manifest_fingerprint,
        "guardrail_manifest_fingerprint": cfg.guardrail_manifest_fingerprint,
        "global_budgets": {
            "tool_access": {
                "allowed_tools": [t.value for t in cfg.tool_policy.allowed_tools],
                "explicitly_forbidden_tools": list(cfg.tool_policy.explicitly_forbidden_tools),
                "max_service_ids": sc.max_service_ids,
                "max_window_seconds": sc.max_window_seconds,
                "max_graph_hops": sc.max_graph_hops,
                "max_query_parameters": sc.max_query_parameters,
            },
            "data": {
                "max_pages_per_logical_call": db.max_pages_per_logical_call,
                "max_items_per_page": db.max_items_per_page,
                "max_items_per_logical_call": db.max_items_per_logical_call,
                "max_response_bytes_per_logical_call": db.max_response_bytes_per_logical_call,
                "max_total_tool_response_bytes": db.max_total_tool_response_bytes,
                "max_evidence_items_retained": db.max_evidence_items_retained,
            },
            "execution": {
                "max_logical_tool_calls": eb.max_logical_tool_calls,
                "max_tool_attempts_per_logical_call": eb.max_tool_attempts_per_logical_call,
                "max_total_tool_attempts": eb.max_total_tool_attempts,
                "max_parallel_tools": eb.max_parallel_tools,
                "tool_attempt_timeout_ms": eb.tool_attempt_timeout_ms,
                "max_logical_model_calls": eb.max_logical_model_calls,
                "max_model_attempts_per_logical_call": eb.max_model_attempts_per_logical_call,
                "max_total_model_attempts": eb.max_total_model_attempts,
                "max_parallel_model_calls": eb.max_parallel_model_calls,
                "model_attempt_timeout_ms": eb.model_attempt_timeout_ms,
                "max_backoff_per_retry_ms": eb.max_backoff_per_retry_ms,
                "total_backoff_ms": eb.total_backoff_ms,
            },
            "investigation": {
                "deadline_ms": eb.deadline_ms,
                "local_processing_reserve_ms": eb.local_processing_reserve_ms,
                "minimum_happy_path_nodes": eb.minimum_happy_path_nodes,
                "max_graph_transitions": eb.max_graph_transitions,
                "max_recursion": eb.max_recursion,
                "critical_path_ms": env.critical_path_ms,
                "deadline_slack_ms": env.deadline_slack_ms,
            },
            "cancellation": {
                "cleanup_grace_ms": eb.cleanup_grace_ms,
                "use_monotonic_clock_for_deadline": eb.use_monotonic_clock_for_deadline,
                "forbid_retry_after_deadline_or_over_budget": eb.forbid_retry_after_deadline_or_over_budget,
                "forbid_counter_reset_on_replay_or_retry": eb.forbid_counter_reset_on_replay_or_retry,
                "retain_handles_until_stopped_or_transferred": eb.retain_handles_until_stopped_or_transferred,
            },
            "model": {
                "max_input_tokens_per_attempt": tc.max_input_tokens_per_attempt,
                "max_output_tokens_per_attempt_including_reasoning": tc.max_output_tokens_per_attempt_including_reasoning,
                "max_cache_read_tokens_per_attempt": tc.max_cache_read_tokens_per_attempt,
                "max_cache_write_tokens_per_attempt": tc.max_cache_write_tokens_per_attempt,
                "max_total_input_tokens": tc.max_total_input_tokens,
                "max_total_output_tokens_including_reasoning": tc.max_total_output_tokens_including_reasoning,
                "max_total_billable_tokens": tc.max_total_billable_tokens,
                "max_total_usd": _format_decimal_canonical(tc.max_total_usd, 4),
                "max_candidate_worst_case_usd": _format_decimal_canonical(
                    env.max_candidate_worst_case_usd, 4
                ),
                "usd_slack": _format_decimal_canonical(env.usd_slack, 4),
                "candidate_worst_case_usd": {
                    k: _format_decimal_canonical(v, 4)
                    for k, v in sorted(env.candidate_worst_case_usd.items())
                },
                "qualification_budget_ceiling_usd": _format_decimal_canonical(
                    tc.qualification_budget_ceiling_usd, 4
                ),
            },
            "grounding": {
                "prompt_version": cfg.prompt_manifest.prompt_version,
                "guardrail_version": cfg.guardrail_manifest.guardrail_version,
                "custom_validation_mandatory": cfg.guardrail_manifest.custom_validation_mandatory,
                "nemo_enabled": cfg.guardrail_manifest.nemo_enabled,
                "presidio_enabled": cfg.guardrail_manifest.presidio_enabled,
                "spacy_enabled": cfg.guardrail_manifest.spacy_enabled,
            },
        },
        "per_operation_budgets": [
            {
                "operation": tp.tool_name.value,
                "operation_kind": "READ_ONLY_TOOL",
                "max_logical_calls": tp.max_logical_calls,
                "max_attempts_per_logical_call": tp.max_attempts_per_logical_call,
                "attempt_timeout_ms": tp.attempt_timeout_ms,
                "max_pages_per_logical_call": tp.max_pages_per_logical_call,
                "max_items_per_page": tp.max_items_per_page,
                "max_items_per_logical_call": tp.max_items_per_logical_call,
                "max_response_bytes_per_logical_call": tp.max_response_bytes_per_logical_call,
                "allow_empty_service_scope": tp.allow_empty_service_scope,
            }
            for tp in cfg.tool_policy.per_tool_policies
        ]
        + [
            {
                "operation": t.template_id,
                "operation_kind": "MODEL_SYNTHESIS",
                "graph_node": t.graph_node.value,
                "max_attempts_per_logical_call": eb.max_model_attempts_per_logical_call,
                "attempt_timeout_ms": eb.model_attempt_timeout_ms,
                "max_input_tokens_per_attempt": tc.max_input_tokens_per_attempt,
                "max_output_tokens_per_attempt_including_reasoning": tc.max_output_tokens_per_attempt_including_reasoning,
                "max_cache_read_tokens_per_attempt": tc.max_cache_read_tokens_per_attempt,
                "max_cache_write_tokens_per_attempt": tc.max_cache_write_tokens_per_attempt,
            }
            for t in cfg.prompt_manifest.templates
        ],
    }
