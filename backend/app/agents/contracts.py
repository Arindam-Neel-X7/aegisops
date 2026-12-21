"""Immutable Phase 6 tool, investigation, identity, checkpoint, message, and event contracts (Layer 2).

Implements Task 6.2-X1 (A-ID-01, A-CT-01..A-CT-06, A-CT-09) per frozen Task 6.2-A1-R1:
1. Strictly acyclic Layer 2 module: imports stdlib, pydantic, read-only Phase 4/5
   primitives, and `app.knowledge.contracts`; zero imports from `app.agents.validation`,
   database, Milvus, LLM, LangGraph, NeMo, broker, or network libraries.
2. Enforces 5-layer identity separation (20-field semantic identity, 1:1 thread
   identity, idempotent request identity, transport delivery metadata, and physical
   execution attempt / token usage identity) across disjoint Phase 6 UUIDv5 namespaces.
3. Represents bounded read-only tool requests/results without granting execution
   capabilities, distinguishes missing evidence (`None` + `MissingReason`) from
   measured zero (`Decimal("0.0000")` + `unit`), and rejects credentials, live
   resources, exception objects, private chain-of-thought, and forged instances.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from decimal import localcontext
from enum import StrEnum
from typing import Annotated, Any, Literal, TypeVar
from uuid import NAMESPACE_DNS, UUID, uuid5

from pydantic import (
    AfterValidator,
    Field,
    StrictBool,
    StrictInt,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _canonical_bytes,
    _decode_object,
    _fresh,
)
from app.knowledge.contracts import (
    CANONICAL_DECIMAL_CONTEXT,
    FiniteNonNegativeDecimal,
    FiniteSignedDecimal,
    KnowledgeCitationContract,
)
from app.rca.config import contains_unsafe_rca_text
from app.rca.handoff import (
    BASELINE_PHASE6_LIMITATIONS,
    LIMITATION_ZERO_EXECUTION_AUTHORITY,
)
from app.rca.models import (
    MAX_UINT64,
    AnalysisStatus,
    CanonicalUUID,
    CodeRevision,
    Contract,
    DispositionReason,
    Fingerprint,
    Identifier,
    MissingReason,
    Revision,
    Text,
    UTC,
)
from app.rca.persistence_contracts import SupersessionReason

__all__ = [
    "INVESTIGATION_NAMESPACE",
    "THREAD_NAMESPACE",
    "REQUEST_NAMESPACE",
    "PHASE7_HANDOFF_NAMESPACE",
    "Phase6ContractError",
    "Phase6IdentityError",
    "Phase6LimitError",
    "Phase6SerializationError",
    "Phase6AuthorizationError",
    "Phase6AuthorityBoundaryError",
    "Phase6ConflictError",
    "Phase6ClaimValidationError",
    "Phase6ConsistencyError",
    "Phase6Role",
    "Phase6Capability",
    "FORBIDDEN_PHASE6_CAPABILITIES",
    "ROLE_CAPABILITIES",
    "Phase6TrustMechanism",
    "TrustedPhase6Principal",
    "InvestigationLifecycleState",
    "InvestigationGraphNode",
    "DEFERRED_PHASE7_GRAPH_NODES",
    "InvestigationTriggerMode",
    "ReinvestigationReason",
    "AttemptKind",
    "AttemptOutcome",
    "AllowlistedReadToolName",
    "FORBIDDEN_PHASE6_TOOL_NAMES",
    "ToolResultStatus",
    "ToolFailureCode",
    "ToolEvidenceAuthority",
    "ToolTruncationReason",
    "MessageRole",
    "AgentEventType",
    "InvestigationSemanticIdentity",
    "ThreadIdentity",
    "InvestigationRequestIdentity",
    "InvestigationDeliveryIdentity",
    "LLMTokenUsageContract",
    "ExecutionAttemptIdentity",
    "StartInvestigationRequest",
    "ReinvestigateRequest",
    "ToolCallRequestContract",
    "ToolEvidenceValueContract",
    "ToolCallResultContract",
    "InvestigationCheckpointContract",
    "InvestigationMessageContract",
    "AgentEventProjectionContract",
    "LIMITATION_PHASE6_NOT_ASSESSED_NOT_GRANTED",
    "MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS",
    "ClaimKind",
    "ClaimValidationStatus",
    "GroundedClaimContract",
    "AlternativeHypothesisNote",
    "InvestigationRecommendationContract",
    "Phase7InvestigationHandoffContract",
    "derive_investigation_id",
    "derive_thread_id",
    "derive_request_id",
    "compute_request_payload_fingerprint",
    "compute_checkpoint_fingerprint",
    "compute_message_content_sha256",
    "compute_phase7_handoff_fingerprint",
    "derive_phase7_handoff_id",
    "verify_tool_call_result_consistency",
    "verify_thread_checkpoint_message_event_consistency",
    "serialize_agent_contract",
    "deserialize_agent_contract",
    "project_agent_contract",
]

# ============================================================================
# DISJOINT PHASE 6 AGENT / PHASE 7 UUIDv5 NAMESPACES (A-ID-01)
# ============================================================================

INVESTIGATION_NAMESPACE: UUID = uuid5(
    NAMESPACE_DNS, "aegisops.phase6.investigation/v1"
)
THREAD_NAMESPACE: UUID = uuid5(NAMESPACE_DNS, "aegisops.phase6.thread/v1")
REQUEST_NAMESPACE: UUID = uuid5(NAMESPACE_DNS, "aegisops.phase6.request/v1")
PHASE7_HANDOFF_NAMESPACE: UUID = uuid5(
    NAMESPACE_DNS, "aegisops.phase6.phase7-handoff/v1"
)

# ============================================================================
# BYTE & COLLECTION CEILINGS
# ============================================================================

MAX_IDENTITY_BYTES = 16 * 1024
MAX_REQUEST_BYTES = 32 * 1024
MAX_TOOL_REQUEST_BYTES = 32 * 1024
MAX_TOOL_RESULT_BYTES = 1 * 1024 * 1024
MAX_CHECKPOINT_BYTES = 4 * 1024 * 1024
MAX_MESSAGE_BYTES = 1 * 1024 * 1024
MAX_EVENT_BYTES = 64 * 1024
MAX_RECOMMENDATION_BYTES = 4 * 1024 * 1024
MAX_PHASE7_HANDOFF_BYTES = 8 * 1024 * 1024
MAX_TOKEN_COUNT = 10_000_000
MAX_TOOL_ITEMS = 500
MAX_TOOL_QUERY_PARAMS = 16
MAX_SERVICE_SCOPE_IDS = 256
MAX_SOURCE_REFS = 256
MAX_COMMITTED_TOOL_CALL_IDS = 128

# ============================================================================
# TYPED ERROR HIERARCHY (A-CT-09)
# ============================================================================


class Phase6ContractError(ValueError):
    """Base error for Phase 6 agent and investigation contract violations."""

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


class Phase6IdentityError(Phase6ContractError):
    """Invalid input to deterministic Phase 6 identity or fingerprint derivation."""


class Phase6LimitError(Phase6ContractError):
    """A Phase 6 contract exceeded its hard byte or collection ceiling."""


class Phase6SerializationError(Phase6ContractError):
    """A Phase 6 contract failed canonical serialization or wire decoding."""


class Phase6AuthorizationError(Phase6ContractError):
    """Principal authorization, anti-spoofing, or capability check failed."""


class Phase6AuthorityBoundaryError(Phase6ContractError):
    """Forbidden execution, approval, credential, or private-CoT payload rejected."""


class Phase6ConflictError(Phase6ContractError):
    """Idempotency key payload mismatch or fenced writer state conflict."""


class Phase6ClaimValidationError(Phase6ContractError):
    """Claim grounding, citation, or epistemic precedence check failed."""


class Phase6ConsistencyError(Phase6ContractError):
    """Cross-contract state, reference, or bounded-result consistency check failed."""


# ============================================================================
# SECURITY TEXT & KEY GUARDS (NO CREDENTIALS, EXECUTABLES, OR PRIVATE CoT)
# ============================================================================

_FORBIDDEN_AUTHORITY_TEXT_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:kubectl|helm|terraform|ansible|systemctl|docker|podman|ssh|scp|curl|wget|bash|sh\s+-c|powershell|cmd\.exe)\b"
    r"|\b(?:python3?|perl|ruby|node)\s+-[ce]\b"
    r"|\b(?:sudo|rm\s+-rf|chmod\s+|chown\s+|kill\s+-\d+|pkill|killall)\b"
    r"|\b(?:aws|gcloud|az)\s+[a-z0-9_-]+\s+[a-z0-9_-]*(?:reboot|terminate|stop|delete|destroy|update|put|create|apply|restart|reset|deploy|scale)\b"
    r"|\b(?:remediation_action|execute_command|auto_remediate|runbook_action|approval_grant|approval_id|tool_calls?)\b"
    r"|\b(?:execute_ansible_playbook|rollback_deployment|shell_exec|arbitrary_sql|arbitrary_cypher|unrestricted_http_fetch|auto_approve|grant_approval)\b"
    r"|\b(?:restart\s+(?:the\s+)?(?:pod|service|deployment|container|node)|rollback\s+(?:the\s+)?(?:deployment|release)|scale\s+(?:up|down|replicas)|drain\s+node|delete\s+pod|execute\s+remediation|grant\s+approval|approve\s+remediation)\b"
    r")"
)

_FORBIDDEN_HTML_SCRIPT_RE = re.compile(
    r"(?i)(?:"
    r"<\s*/?\s*(?:script|iframe|object|embed|svg|img|style|link|meta|form|input|body|a)\b"
    r"|\bon(?:error|load|click|mouseover|focus|submit)\s*="
    r"|\bjavascript\s*:"
    r")"
)

_FORBIDDEN_QUERY_VALUE_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:select\s+.+\s+from|insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s+table|alter\s+table)\b"
    r"|\b(?:match\s*\(|create\s*\(|merge\s*\(|detach\s+delete)\b"
    r"|\bhttps?://|file://|ftp://"
    r")"
)

_FORBIDDEN_WIRE_KEYS: frozenset[str] = frozenset(
    {
        "action",
        "actions",
        "api_key",
        "approval",
        "approval_grant",
        "approval_id",
        "approval_token",
        "approve",
        "approved",
        "auto_remediate",
        "chain_of_thought",
        "command",
        "commands",
        "credential",
        "credentials",
        "exception",
        "exception_obj",
        "exec",
        "execute",
        "execute_command",
        "hidden_reasoning",
        "password",
        "private_reasoning",
        "raw_exception",
        "raw_provider_response",
        "remediate",
        "remediation",
        "remediation_action",
        "remediation_actions",
        "remediation_command",
        "remediation_plan",
        "risk_score",
        "runbook_action",
        "runbook_command",
        "secret_key",
        "shell_command",
        "system_prompt",
        "tool_call",
        "tool_calls",
        "tool_execution",
        "traceback",
    }
)

_OUTGOING_SENTINEL_LITERALS: Mapping[str, str] = {
    "approval_status": "NOT_GRANTED",
    "execution_authority": "NONE",
    "risk_assessment_status": "NOT_ASSESSED",
}

LIMITATION_PHASE6_NOT_ASSESSED_NOT_GRANTED: str = (
    "Phase 6 recommendation carries risk_assessment_status=NOT_ASSESSED and "
    "approval_status=NOT_GRANTED; Phase 7 risk assessment and human approval are "
    "mandatory before any action."
)

MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS: tuple[str, ...] = tuple(
    sorted(
        (
            *BASELINE_PHASE6_LIMITATIONS,
            LIMITATION_PHASE6_NOT_ASSESSED_NOT_GRANTED,
        )
    )
)

_ALLOWED_MANDATORY_NEGATION_LIMITATIONS: frozenset[str] = frozenset(
    {
        LIMITATION_ZERO_EXECUTION_AUTHORITY,
        LIMITATION_PHASE6_NOT_ASSESSED_NOT_GRANTED,
    }
)

_ELIGIBLE_PHASE5_HANDOFF_STATUSES: frozenset[AnalysisStatus] = frozenset(
    {
        AnalysisStatus.COMPLETE,
        AnalysisStatus.AMBIGUOUS,
        AnalysisStatus.INSUFFICIENT_CONTEXT,
    }
)

_PHASE5_INSUFFICIENT_REASONS: frozenset[DispositionReason] = frozenset(
    {
        DispositionReason.MISSING_CONTEXT,
        DispositionReason.NO_DIRECT_SUPPORT,
        DispositionReason.NO_CANDIDATES,
        DispositionReason.BELOW_THRESHOLD,
        DispositionReason.TRUNCATED,
    }
)

_FORBIDDEN_QUERY_PARAM_KEYS: frozenset[str] = _FORBIDDEN_WIRE_KEYS | frozenset(
    {
        "approval",
        "authorization",
        "bearer",
        "command",
        "commands",
        "cypher",
        "dsn",
        "endpoint",
        "exec",
        "execute",
        "filter_expression",
        "raw_cypher",
        "raw_sql",
        "secret",
        "shell",
        "sql",
        "token",
        "uri",
        "url",
    }
)

_CURSOR_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,256}$")

_FORBIDDEN_QUERY_PARAM_KEY_RE = re.compile(
    r"(?i)(?:"
    r"api_?key|secret|passw(?:or)?d|credential|private_?key|signing_?key|ssh_?key"
    r"|\bjwt\b|jwt_|_jwt"
    r"|(?:access|auth|oauth|private|refresh|session|bearer|id|csrf|api)_?token"
    r"|bearer|cookie|dsn|raw_?sql|raw_?cypher|shell|exec(?:ute)?|command|approval|remediat|filter_?expr"
    r")"
)


def _safe_single_line_text(value: str) -> str:
    if value != value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Unpadded single-line text without control characters required")
    if (
        contains_unsafe_rca_text(value) is not None
        or _FORBIDDEN_HTML_SCRIPT_RE.search(value) is not None
        or _FORBIDDEN_AUTHORITY_TEXT_RE.search(value) is not None
    ):
        raise ValueError("Unsafe, secret-bearing, HTML, or executable text rejected")
    return value


def _safe_multiline_text(value: str) -> str:
    if value != value.strip():
        raise ValueError("Text must not have leading or trailing whitespace")
    if any((ord(c) < 32 and c not in ("\n", "\t")) or ord(c) == 127 for c in value):
        raise ValueError("Text contains forbidden control characters or CR")
    if (
        contains_unsafe_rca_text(value) is not None
        or _FORBIDDEN_HTML_SCRIPT_RE.search(value) is not None
        or _FORBIDDEN_AUTHORITY_TEXT_RE.search(value) is not None
    ):
        raise ValueError("Unsafe, secret-bearing, HTML, or executable text rejected")
    return value


BoundedSafeSummary = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=2048),
    AfterValidator(_safe_multiline_text),
]

BoundedSafeMessage = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=16_384),
    AfterValidator(_safe_multiline_text),
]

BoundedSafeFailureText = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=512),
    AfterValidator(_safe_single_line_text),
]

CursorToken = Annotated[
    str,
    StringConstraints(
        strict=True, min_length=1, max_length=256, pattern=_CURSOR_TOKEN_RE.pattern
    ),
]


def _safe_limitation_text(value: str) -> str:
    if value != value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Unpadded single-line limitation text required")
    if (
        contains_unsafe_rca_text(value) is not None
        or _FORBIDDEN_HTML_SCRIPT_RE.search(value) is not None
    ):
        raise ValueError("Unsafe, secret-bearing, or HTML limitation text rejected")
    if (
        value not in _ALLOWED_MANDATORY_NEGATION_LIMITATIONS
        and _FORBIDDEN_AUTHORITY_TEXT_RE.search(value) is not None
    ):
        raise ValueError("Limitation text contains forbidden executable or approval language")
    return value


BoundedSafeLimitation = Annotated[
    Text,
    AfterValidator(_safe_limitation_text),
]


def _assert_no_forbidden_wire_keys(
    obj: Any,
    *,
    path: tuple[str, ...] = (),
    allow_top_level_sentinels: bool = False,
) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if type(k) is str:  # noqa: E721
                lowered = k.strip().lower()
                if lowered in _FORBIDDEN_WIRE_KEYS:
                    raise Phase6AuthorityBoundaryError(
                        f"Payload contains forbidden credential, authority, exception, or private-CoT key: {k}"
                    )
                if lowered in _OUTGOING_SENTINEL_LITERALS:
                    allowed_paths = ((), ("recommendation",))
                    if (
                        not allow_top_level_sentinels
                        or path not in allowed_paths
                        or type(v) is not str  # noqa: E721
                        or v != _OUTGOING_SENTINEL_LITERALS[lowered]
                    ):
                        raise Phase6AuthorityBoundaryError(
                            f"Forbidden or non-sentinel authority key '{k}' at path {path}"
                        )
                _assert_no_forbidden_wire_keys(
                    v,
                    path=(*path, lowered),
                    allow_top_level_sentinels=allow_top_level_sentinels,
                )
            else:
                _assert_no_forbidden_wire_keys(
                    v,
                    path=path,
                    allow_top_level_sentinels=allow_top_level_sentinels,
                )
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_forbidden_wire_keys(
                item,
                path=(*path, "[]"),
                allow_top_level_sentinels=allow_top_level_sentinels,
            )


def _assert_no_live_or_exception_objects(obj: Any) -> None:
    if isinstance(obj, BaseException):
        raise Phase6AuthorityBoundaryError("Raw exception objects are forbidden in contracts")
    if callable(obj):
        raise Phase6AuthorityBoundaryError("Callable/live handles are forbidden in contracts")


# ============================================================================
# CLOSED ENUMS & AUTHORIZATION CONSTANTS (A-CT-01, A-CT-05, A-CT-06)
# ============================================================================


class Phase6Role(StrEnum):
    VIEWER = "viewer"
    SRE = "sre"
    ADMIN = "admin"


class Phase6Capability(StrEnum):
    RCA_READ_CURRENT = "RCA_READ_CURRENT"
    RCA_READ_HISTORY = "RCA_READ_HISTORY"
    RCA_READ_EVIDENCE = "RCA_READ_EVIDENCE"
    RCA_EXPORT_PHASE6_HANDOFF = "RCA_EXPORT_PHASE6_HANDOFF"
    KB_READ_METADATA = "KB_READ_METADATA"
    KB_SEARCH = "KB_SEARCH"
    KB_INGEST_SOURCE = "KB_INGEST_SOURCE"
    KB_ACTIVATE_GENERATION = "KB_ACTIVATE_GENERATION"
    KB_SOFT_DELETE_SOURCE = "KB_SOFT_DELETE_SOURCE"
    INVESTIGATION_READ_THREAD = "INVESTIGATION_READ_THREAD"
    INVESTIGATION_READ_RECOMMENDATION = "INVESTIGATION_READ_RECOMMENDATION"
    INVESTIGATION_START = "INVESTIGATION_START"
    INVESTIGATION_START_SUPERSEDED = "INVESTIGATION_START_SUPERSEDED"
    INVESTIGATION_POST_MESSAGE = "INVESTIGATION_POST_MESSAGE"
    INVESTIGATION_REINVESTIGATE = "INVESTIGATION_REINVESTIGATE"
    INVESTIGATION_CANCEL = "INVESTIGATION_CANCEL"
    INVESTIGATION_EXPORT_PHASE7_HANDOFF = "INVESTIGATION_EXPORT_PHASE7_HANDOFF"


FORBIDDEN_PHASE6_CAPABILITIES: frozenset[str] = frozenset(
    {
        "RISK_APPROVE",
        "RISK_SCORE_OVERRIDE",
        "REMEDIATION_EXECUTE",
        "REMEDIATION_ROLLBACK",
        "INCIDENT_MUTATE",
        "RCA_MUTATE",
        "CROSS_TENANT_OVERRIDE",
    }
)

_VIEWER_CAPS: frozenset[Phase6Capability] = frozenset(
    {
        Phase6Capability.RCA_READ_CURRENT,
        Phase6Capability.RCA_READ_HISTORY,
        Phase6Capability.RCA_READ_EVIDENCE,
        Phase6Capability.KB_READ_METADATA,
        Phase6Capability.INVESTIGATION_READ_THREAD,
        Phase6Capability.INVESTIGATION_READ_RECOMMENDATION,
    }
)

_SRE_CAPS: frozenset[Phase6Capability] = _VIEWER_CAPS | frozenset(
    {
        Phase6Capability.RCA_EXPORT_PHASE6_HANDOFF,
        Phase6Capability.KB_SEARCH,
        Phase6Capability.INVESTIGATION_START,
        Phase6Capability.INVESTIGATION_POST_MESSAGE,
        Phase6Capability.INVESTIGATION_REINVESTIGATE,
        Phase6Capability.INVESTIGATION_CANCEL,
        Phase6Capability.INVESTIGATION_EXPORT_PHASE7_HANDOFF,
    }
)

_ADMIN_CAPS: frozenset[Phase6Capability] = _SRE_CAPS | frozenset(
    {
        Phase6Capability.KB_INGEST_SOURCE,
        Phase6Capability.KB_ACTIVATE_GENERATION,
        Phase6Capability.KB_SOFT_DELETE_SOURCE,
        Phase6Capability.INVESTIGATION_START_SUPERSEDED,
    }
)

ROLE_CAPABILITIES: Mapping[Phase6Role, frozenset[Phase6Capability]] = {
    Phase6Role.VIEWER: _VIEWER_CAPS,
    Phase6Role.SRE: _SRE_CAPS,
    Phase6Role.ADMIN: _ADMIN_CAPS,
}


class Phase6TrustMechanism(StrEnum):
    SERVER_VERIFIED_SESSION_OR_JWT = "SERVER_VERIFIED_SESSION_OR_JWT"
    OPERATOR_VALIDATED_RUNTIME = "OPERATOR_VALIDATED_RUNTIME"
    INTERNAL_TRUSTED_CALLER = "INTERNAL_TRUSTED_CALLER"


class InvestigationLifecycleState(StrEnum):
    ADMITTED = "ADMITTED"
    RUNNING = "RUNNING"
    WAITING_FOR_PHASE7 = "WAITING_FOR_PHASE7"
    INSUFFICIENT_CONTEXT = "INSUFFICIENT_CONTEXT"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"


_TERMINAL_LIFECYCLE_STATES: frozenset[InvestigationLifecycleState] = frozenset(
    {
        InvestigationLifecycleState.WAITING_FOR_PHASE7,
        InvestigationLifecycleState.INSUFFICIENT_CONTEXT,
        InvestigationLifecycleState.CANCELLED,
        InvestigationLifecycleState.FAILED,
    }
)


class InvestigationGraphNode(StrEnum):
    INITIALIZE = "initialize"
    GATHER_CONTEXT = "gather_context"
    HYPOTHESIZE = "hypothesize"
    VALIDATE_HYPOTHESIS = "validate_hypothesis"
    PROPOSE_RECOMMENDATION = "propose_recommendation"
    FINALIZE = "finalize"


DEFERRED_PHASE7_GRAPH_NODES: frozenset[str] = frozenset(
    {
        "score_risk",
        "await_approval",
        "execute_remediation",
        "verify_outcome",
        "rollback",
    }
)


class InvestigationTriggerMode(StrEnum):
    EXPLICIT_AUTHORIZED_INVOCATION = "EXPLICIT_AUTHORIZED_INVOCATION"


class ReinvestigationReason(StrEnum):
    CHANGED_CONTEXT = "CHANGED_CONTEXT"
    CHANGED_CORPUS_GENERATION = "CHANGED_CORPUS_GENERATION"
    CHANGED_POLICY = "CHANGED_POLICY"
    CHANGED_PROMPT = "CHANGED_PROMPT"
    CHANGED_MODEL = "CHANGED_MODEL"
    EXPLICIT_REANALYSIS_DISCRIMINATOR = "EXPLICIT_REANALYSIS_DISCRIMINATOR"


class AttemptKind(StrEnum):
    GRAPH_STEP = "GRAPH_STEP"
    TOOL_CALL = "TOOL_CALL"
    LLM_CALL = "LLM_CALL"


class AttemptOutcome(StrEnum):
    COMMITTED = "COMMITTED"
    RECOVERABLE_FAILURE = "RECOVERABLE_FAILURE"
    FENCED_STALE = "FENCED_STALE"
    CANCELLED = "CANCELLED"
    TIMED_OUT = "TIMED_OUT"
    UNKNOWN_INTERRUPTED = "UNKNOWN_INTERRUPTED"


class AllowlistedReadToolName(StrEnum):
    QUERY_PROMETHEUS = "query_prometheus"
    QUERY_OPENSEARCH = "query_opensearch"
    QUERY_NEO4J_GRAPH = "query_neo4j_graph"
    SEARCH_VECTOR_KNOWLEDGE_BASE = "search_vector_knowledge_base"
    GET_DEPLOYMENT_HISTORY = "get_deployment_history"


FORBIDDEN_PHASE6_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "execute_ansible_playbook",
        "rollback_deployment",
        "arbitrary_sql",
        "arbitrary_cypher",
        "shell_exec",
        "unrestricted_http_fetch",
    }
)


class ToolResultStatus(StrEnum):
    OBSERVED = "OBSERVED"
    MISSING = "MISSING"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class ToolFailureCode(StrEnum):
    TIMEOUT = "TIMEOUT"
    PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
    RATE_LIMITED = "RATE_LIMITED"
    SCOPE_DENIED = "SCOPE_DENIED"
    INVALID_RESPONSE = "INVALID_RESPONSE"
    RESPONSE_LIMIT_EXCEEDED = "RESPONSE_LIMIT_EXCEEDED"
    UNKNOWN_INTERRUPTED = "UNKNOWN_INTERRUPTED"


class ToolEvidenceAuthority(StrEnum):
    CURRENT_OPERATIONAL_EVIDENCE = "CURRENT_OPERATIONAL_EVIDENCE"
    HISTORICAL_ANALOGY = "HISTORICAL_ANALOGY"


class ToolTruncationReason(StrEnum):
    MAX_ITEMS_LIMIT = "MAX_ITEMS_LIMIT"
    BYTE_BUDGET_LIMIT = "BYTE_BUDGET_LIMIT"
    PROVIDER_PAGE_LIMIT = "PROVIDER_PAGE_LIMIT"


class MessageRole(StrEnum):
    SYSTEM_NOTICE = "system_notice"
    AGENT = "agent"
    HUMAN = "human"
    TOOL_RECEIPT = "tool_receipt"


class AgentEventType(StrEnum):
    THREAD_ADMITTED = "THREAD_ADMITTED"
    CHECKPOINT_COMMITTED = "CHECKPOINT_COMMITTED"
    TOOL_RECEIPT_RECORDED = "TOOL_RECEIPT_RECORDED"
    MESSAGE_APPENDED = "MESSAGE_APPENDED"
    RECOMMENDATION_COMMITTED = "RECOMMENDATION_COMMITTED"
    THREAD_CANCELLED = "THREAD_CANCELLED"
    THREAD_FAILED = "THREAD_FAILED"


# ============================================================================
# TRUSTED PRINCIPAL CONTRACT (A-CT-01)
# ============================================================================


class TrustedPhase6Principal(Contract):
    """Server-derived immutable principal; never constructed from client headers."""

    schema_version: Literal["phase6-trusted-principal/1.0"] = (
        "phase6-trusted-principal/1.0"
    )
    principal_id: Identifier
    role: Phase6Role
    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier
    allowed_capabilities: Annotated[
        tuple[Phase6Capability, ...], Field(max_length=17)
    ]
    authorization_ref: Identifier
    source_trust_mechanism: Phase6TrustMechanism
    authorized: StrictBool

    @field_validator("allowed_capabilities")
    @classmethod
    def _unique_sorted_caps(
        cls, values: tuple[Phase6Capability, ...]
    ) -> tuple[Phase6Capability, ...]:
        if len(values) != len(set(values)):
            raise ValueError("Duplicate capabilities forbidden")
        return tuple(sorted(values, key=lambda c: c.value))

    @model_validator(mode="after")
    def _check_role_capabilities(self) -> TrustedPhase6Principal:
        if not self.authorized:
            if self.allowed_capabilities:
                raise ValueError(
                    "Unauthorized principal (authorized=False) cannot hold allowed_capabilities"
                )
            return self
        if not self.allowed_capabilities:
            raise ValueError(
                "Authorized principal (authorized=True) requires at least one allowed capability"
            )
        allowed_for_role = ROLE_CAPABILITIES[self.role]
        for cap in self.allowed_capabilities:
            if cap.value in FORBIDDEN_PHASE6_CAPABILITIES:
                raise ValueError(f"Forbidden Phase 6 capability: {cap.value}")
            if cap not in allowed_for_role:
                raise ValueError(
                    f"Capability {cap.value} exceeds role {self.role.value}"
                )
        return self


# ============================================================================
# FIVE-LAYER IDENTITY CONTRACTS (A-CT-02, A-CT-03)
# ============================================================================


class InvestigationSemanticIdentity(Contract):
    """Exact 20-field semantic identity (D61-09/D61-10); excludes delivery/attempt/token fields."""

    tenant_id: CanonicalUUID
    environment: Identifier
    incident_id: CanonicalUUID
    incident_revision: Revision
    incident_revision_fingerprint: Fingerprint
    input_handoff_fingerprint: Fingerprint
    analysis_id: CanonicalUUID
    analysis_result_fingerprint: Fingerprint
    rca_context_fingerprint: Fingerprint
    phase5_handoff_fingerprint: Fingerprint
    corpus_generation_id: CanonicalUUID | None
    corpus_manifest_fingerprint: Fingerprint | None
    policy_version: Identifier
    policy_fingerprint: Fingerprint
    prompt_template_version: Identifier
    prompt_bundle_fingerprint: Fingerprint
    model_provider: Identifier
    model_id: Identifier
    model_params_fingerprint: Fingerprint
    reanalysis_discriminator: CanonicalUUID | None = None

    @model_validator(mode="after")
    def _check_paired_corpus_pins(self) -> InvestigationSemanticIdentity:
        if (self.corpus_generation_id is None) != (
            self.corpus_manifest_fingerprint is None
        ):
            raise ValueError(
                "corpus_generation_id and corpus_manifest_fingerprint must be paired null or non-null"
            )
        return self


class ThreadIdentity(Contract):
    """1:1 durable investigation thread container identity."""

    thread_id: CanonicalUUID
    tenant_id: CanonicalUUID
    environment: Identifier
    investigation_id: CanonicalUUID
    incident_id: CanonicalUUID
    incident_revision: Revision
    analysis_id: CanonicalUUID
    state_revision: Annotated[StrictInt, Field(ge=1, le=MAX_UINT64)]
    lifecycle_state: InvestigationLifecycleState
    historical_non_current: StrictBool = False
    supersedes_investigation_id: CanonicalUUID | None = None
    reinvestigation_reason: ReinvestigationReason | None = None

    @model_validator(mode="after")
    def _check_thread_invariants(self) -> ThreadIdentity:
        expected_tid = derive_thread_id(self.tenant_id, self.investigation_id)
        if self.thread_id != expected_tid:
            raise ValueError("thread_id does not match canonical derived UUIDv5")
        if self.supersedes_investigation_id is not None:
            if self.supersedes_investigation_id == self.investigation_id:
                raise ValueError("supersedes_investigation_id cannot equal investigation_id")
            if self.reinvestigation_reason is None:
                raise ValueError(
                    "supersedes_investigation_id requires explicit reinvestigation_reason"
                )
        elif self.reinvestigation_reason is not None:
            raise ValueError(
                "reinvestigation_reason requires non-null supersedes_investigation_id"
            )
        if (
            self.lifecycle_state == InvestigationLifecycleState.ADMITTED
            and self.state_revision != 1
        ):
            raise ValueError("ADMITTED thread must have state_revision == 1")
        if (
            self.lifecycle_state
            in (
                InvestigationLifecycleState.RUNNING,
                InvestigationLifecycleState.WAITING_FOR_PHASE7,
                InvestigationLifecycleState.INSUFFICIENT_CONTEXT,
            )
            and self.state_revision < 2
        ):
            raise ValueError(
                f"{self.lifecycle_state.value} thread requires state_revision >= 2"
            )
        return self


class InvestigationRequestIdentity(Contract):
    """Client/API/runner idempotency request identity, separate from semantic identity."""

    request_id: CanonicalUUID
    tenant_id: CanonicalUUID
    environment: Identifier
    idempotency_key: Identifier
    request_payload_fingerprint: Fingerprint
    principal_id: Identifier
    authorization_ref: Identifier
    bound_investigation_id: CanonicalUUID
    bound_thread_id: CanonicalUUID

    @model_validator(mode="after")
    def _check_request_bindings(self) -> InvestigationRequestIdentity:
        expected_rid = derive_request_id(
            self.tenant_id, self.environment, self.idempotency_key
        )
        if self.request_id != expected_rid:
            raise ValueError("request_id does not match canonical derived UUIDv5")
        expected_tid = derive_thread_id(self.tenant_id, self.bound_investigation_id)
        if self.bound_thread_id != expected_tid:
            raise ValueError("bound_thread_id mismatches bound_investigation_id")
        return self


class InvestigationDeliveryIdentity(Contract):
    """Transport delivery metadata; never confers or impersonates semantic completion."""

    delivery_id: CanonicalUUID
    http_request_id: Identifier | None = None
    correlation_id: Identifier
    agent_event_id: CanonicalUUID | None = None
    received_at_utc: UTC
    semantic_completion_authority: Literal[False] = False


class LLMTokenUsageContract(Contract):
    """Bounded token counts for LLM_CALL attempts; strictly excluded from semantic identity (BLK-6.2-A1-02)."""

    input_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)]
    output_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)]
    cache_read_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0
    cache_write_tokens: Annotated[StrictInt, Field(ge=0, le=MAX_TOKEN_COUNT)] = 0


class ExecutionAttemptIdentity(Contract):
    """Physical execution/retry attempt ledger record; never impersonates completed semantic work."""

    attempt_id: CanonicalUUID
    attempt_number: Annotated[StrictInt, Field(ge=1, le=10_000)]
    attempt_kind: AttemptKind
    claim_token: CanonicalUUID
    lease_expires_at_utc: UTC
    graph_transition_id: CanonicalUUID | None = None
    tool_call_id: CanonicalUUID | None = None
    tool_attempt_id: CanonicalUUID | None = None
    llm_call_id: CanonicalUUID | None = None
    provider_request_id: Identifier | None = None
    token_usage: LLMTokenUsageContract | None = None
    attempt_outcome: AttemptOutcome
    started_at_utc: UTC
    finished_at_utc: UTC
    duration_seconds: FiniteNonNegativeDecimal
    completes_semantic_investigation: Literal[False] = False

    @model_validator(mode="after")
    def _check_attempt_invariants(self) -> ExecutionAttemptIdentity:
        if self.finished_at_utc < self.started_at_utc:
            raise ValueError("finished_at_utc must be >= started_at_utc")
        if self.lease_expires_at_utc <= self.started_at_utc:
            raise ValueError("lease_expires_at_utc must be > started_at_utc")

        if self.attempt_kind == AttemptKind.GRAPH_STEP:
            if self.graph_transition_id is None:
                raise ValueError("GRAPH_STEP attempt requires graph_transition_id")
            if any(
                v is not None
                for v in (
                    self.tool_call_id,
                    self.tool_attempt_id,
                    self.llm_call_id,
                    self.provider_request_id,
                    self.token_usage,
                )
            ):
                raise ValueError(
                    "GRAPH_STEP attempt forbids tool, LLM, provider, and token_usage fields"
                )
        elif self.attempt_kind == AttemptKind.TOOL_CALL:
            if self.tool_call_id is None or self.tool_attempt_id is None:
                raise ValueError(
                    "TOOL_CALL attempt requires tool_call_id and tool_attempt_id"
                )
            if any(
                v is not None
                for v in (
                    self.graph_transition_id,
                    self.llm_call_id,
                    self.provider_request_id,
                    self.token_usage,
                )
            ):
                raise ValueError(
                    "TOOL_CALL attempt forbids graph_transition_id, LLM, and token_usage fields"
                )
        elif self.attempt_kind == AttemptKind.LLM_CALL:
            if self.llm_call_id is None:
                raise ValueError("LLM_CALL attempt requires llm_call_id")
            if any(
                v is not None
                for v in (
                    self.graph_transition_id,
                    self.tool_call_id,
                    self.tool_attempt_id,
                )
            ):
                raise ValueError(
                    "LLM_CALL attempt forbids graph_transition_id and tool ID fields"
                )
        return self


# ============================================================================
# START & REINVESTIGATE REQUEST CONTRACTS (A-CT-04)
# ============================================================================


class StartInvestigationRequest(Contract):
    """Explicit authorized investigation start request (forbids auto-subscription)."""

    schema_version: Literal["phase6-start-investigation-request/1.0"] = (
        "phase6-start-investigation-request/1.0"
    )
    idempotency_key: Identifier
    trigger_mode: Literal[
        InvestigationTriggerMode.EXPLICIT_AUTHORIZED_INVOCATION
    ] = InvestigationTriggerMode.EXPLICIT_AUTHORIZED_INVOCATION
    incident_id: CanonicalUUID | None = None
    analysis_id: CanonicalUUID | None = None
    allow_superseded: StrictBool = False
    corpus_generation_id: CanonicalUUID | None = None
    corpus_manifest_fingerprint: Fingerprint | None = None
    policy_version: Identifier
    policy_fingerprint: Fingerprint
    prompt_template_version: Identifier
    prompt_bundle_fingerprint: Fingerprint
    model_provider: Identifier
    model_id: Identifier
    model_params_fingerprint: Fingerprint
    request_payload_fingerprint: Fingerprint

    @model_validator(mode="after")
    def _check_start_request(self) -> StartInvestigationRequest:
        if (self.incident_id is None) == (self.analysis_id is None):
            raise ValueError("Provide exactly one of incident_id or analysis_id")
        if self.incident_id is not None and self.allow_superseded:
            raise ValueError("incident_id current selector forbids allow_superseded=True")
        if (self.corpus_generation_id is None) != (
            self.corpus_manifest_fingerprint is None
        ):
            raise ValueError(
                "corpus_generation_id and corpus_manifest_fingerprint must be paired"
            )
        expected_fp = compute_request_payload_fingerprint(self)
        if self.request_payload_fingerprint != expected_fp:
            raise ValueError("request_payload_fingerprint mismatch")
        return self


class ReinvestigateRequest(Contract):
    """Explicit authorized deliberate reinvestigation request (D61-10)."""

    schema_version: Literal["phase6-reinvestigate-request/1.0"] = (
        "phase6-reinvestigate-request/1.0"
    )
    idempotency_key: Identifier
    trigger_mode: Literal[
        InvestigationTriggerMode.EXPLICIT_AUTHORIZED_INVOCATION
    ] = InvestigationTriggerMode.EXPLICIT_AUTHORIZED_INVOCATION
    supersedes_investigation_id: CanonicalUUID
    reinvestigation_reason: ReinvestigationReason
    reanalysis_discriminator: CanonicalUUID | None = None
    incident_id: CanonicalUUID | None = None
    analysis_id: CanonicalUUID | None = None
    allow_superseded: StrictBool = False
    corpus_generation_id: CanonicalUUID | None = None
    corpus_manifest_fingerprint: Fingerprint | None = None
    policy_version: Identifier
    policy_fingerprint: Fingerprint
    prompt_template_version: Identifier
    prompt_bundle_fingerprint: Fingerprint
    model_provider: Identifier
    model_id: Identifier
    model_params_fingerprint: Fingerprint
    request_payload_fingerprint: Fingerprint

    @model_validator(mode="after")
    def _check_reinvestigate_request(self) -> ReinvestigateRequest:
        if (self.incident_id is None) == (self.analysis_id is None):
            raise ValueError("Provide exactly one of incident_id or analysis_id")
        if self.incident_id is not None and self.allow_superseded:
            raise ValueError("incident_id current selector forbids allow_superseded=True")
        if (self.corpus_generation_id is None) != (
            self.corpus_manifest_fingerprint is None
        ):
            raise ValueError(
                "corpus_generation_id and corpus_manifest_fingerprint must be paired"
            )
        if (
            self.reinvestigation_reason
            == ReinvestigationReason.EXPLICIT_REANALYSIS_DISCRIMINATOR
            and self.reanalysis_discriminator is None
        ):
            raise ValueError(
                "EXPLICIT_REANALYSIS_DISCRIMINATOR requires non-null reanalysis_discriminator"
            )
        expected_fp = compute_request_payload_fingerprint(self)
        if self.request_payload_fingerprint != expected_fp:
            raise ValueError("request_payload_fingerprint mismatch")
        return self


# ============================================================================
# BOUNDED READ-ONLY TOOL CALL & RESULT CONTRACTS (A-CT-05)
# ============================================================================

ToolQueryParamValue = (
    Annotated[str, StringConstraints(strict=True, min_length=1, max_length=256)]
    | StrictInt
    | StrictBool
)


class ToolCallRequestContract(Contract):
    """Allowlisted, server-scoped, read-only tool invocation request (zero execution authority)."""

    schema_version: Literal["phase6-tool-call-request/1.0"] = (
        "phase6-tool-call-request/1.0"
    )
    tool_call_id: CanonicalUUID
    tool_attempt_id: CanonicalUUID
    thread_id: CanonicalUUID
    investigation_id: CanonicalUUID
    tool_name: AllowlistedReadToolName
    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier
    allowed_service_ids: Annotated[
        tuple[CanonicalUUID, ...], Field(max_length=MAX_SERVICE_SCOPE_IDS)
    ] = ()
    window_start_utc: UTC
    window_end_utc: UTC
    max_items: Annotated[StrictInt, Field(ge=1, le=MAX_TOOL_ITEMS)]
    max_response_bytes: Annotated[
        StrictInt, Field(ge=1024, le=MAX_TOOL_RESULT_BYTES)
    ]
    query_parameters: dict[Identifier, ToolQueryParamValue] = Field(
        default_factory=dict
    )
    read_only_capability: Literal[True] = True

    @field_validator("allowed_service_ids")
    @classmethod
    def _unique_sorted_services(
        cls, values: tuple[CanonicalUUID, ...]
    ) -> tuple[CanonicalUUID, ...]:
        rendered = [str(v) for v in values]
        if len(rendered) != len(set(rendered)):
            raise ValueError("allowed_service_ids must be unique")
        return tuple(sorted(values, key=str))

    @field_validator("query_parameters")
    @classmethod
    def _validate_query_params(
        cls, params: dict[str, ToolQueryParamValue]
    ) -> dict[str, ToolQueryParamValue]:
        if len(params) > MAX_TOOL_QUERY_PARAMS:
            raise ValueError(
                f"query_parameters exceeds maximum of {MAX_TOOL_QUERY_PARAMS} entries"
            )
        cleaned: dict[str, ToolQueryParamValue] = {}
        for key in sorted(params):
            lowered = key.strip().lower()
            if (
                lowered in _FORBIDDEN_QUERY_PARAM_KEYS
                or _FORBIDDEN_QUERY_PARAM_KEY_RE.search(lowered) is not None
            ):
                raise ValueError(f"Forbidden tool query parameter key: {key}")
            val = params[key]
            _assert_no_live_or_exception_objects(val)
            if isinstance(val, str):
                _safe_single_line_text(val)
                if _FORBIDDEN_QUERY_VALUE_RE.search(val) is not None:
                    raise ValueError(
                        f"Tool query parameter '{key}' contains forbidden raw query or URL"
                    )
            cleaned[key] = val
        return cleaned

    @model_validator(mode="after")
    def _check_tool_request(self) -> ToolCallRequestContract:
        if self.window_end_utc <= self.window_start_utc:
            raise ValueError("window_end_utc must be strictly greater than window_start_utc")
        expected_tid = derive_thread_id(self.trusted_tenant_id, self.investigation_id)
        if self.thread_id != expected_tid:
            raise ValueError("thread_id does not match (trusted_tenant_id, investigation_id)")
        return self


class ToolEvidenceValueContract(Contract):
    """Single measurement or typed absence: measured 0.0000 != missing (None + MissingReason)."""

    metric_or_field: Identifier
    service_id: CanonicalUUID | None = None
    observed_value: FiniteSignedDecimal | None = None
    unit: Identifier | None = None
    missing_reason: MissingReason | None = None
    source_ref: Identifier

    @model_validator(mode="after")
    def _check_absence_vs_measured_zero(self) -> ToolEvidenceValueContract:
        if self.observed_value is None:
            if self.missing_reason is None:
                raise ValueError(
                    "Missing tool observation (observed_value=None) requires explicit missing_reason"
                )
            if self.unit is not None:
                raise ValueError("Missing tool observation must have unit=None")
        else:
            if self.missing_reason is not None:
                raise ValueError(
                    "Measured tool observation (including zero) must have missing_reason=None"
                )
            if self.unit is None:
                raise ValueError(
                    "Measured tool observation (including zero) requires explicit unit"
                )
        return self


class ToolCallResultContract(Contract):
    """Validated read-only tool observation, typed absence, or redacted failure."""

    schema_version: Literal["phase6-tool-call-result/1.0"] = (
        "phase6-tool-call-result/1.0"
    )
    tool_call_id: CanonicalUUID
    tool_attempt_id: CanonicalUUID
    thread_id: CanonicalUUID
    investigation_id: CanonicalUUID
    tool_name: AllowlistedReadToolName
    trusted_tenant_id: CanonicalUUID
    trusted_environment: Identifier
    status: ToolResultStatus
    evidence_authority: ToolEvidenceAuthority
    native_source_refs: Annotated[
        tuple[Identifier, ...], Field(max_length=MAX_SOURCE_REFS)
    ] = ()
    captured_values: Annotated[
        tuple[ToolEvidenceValueContract, ...], Field(max_length=MAX_TOOL_ITEMS)
    ] = ()
    event_time_utc: UTC | None = None
    queried_at_utc: UTC
    freshness_seconds: FiniteNonNegativeDecimal | None = None
    truncated: StrictBool = False
    truncation_reason: ToolTruncationReason | None = None
    missing_reason: MissingReason | None = None
    failure_code: ToolFailureCode | None = None
    failure_summary: BoundedSafeFailureText | None = None

    @field_validator("native_source_refs")
    @classmethod
    def _unique_sorted_refs(
        cls, values: tuple[Identifier, ...]
    ) -> tuple[Identifier, ...]:
        if len(values) != len(set(values)):
            raise ValueError("native_source_refs must be unique")
        return tuple(sorted(values))

    @model_validator(mode="after")
    def _check_tool_result_invariants(self) -> ToolCallResultContract:
        expected_tid = derive_thread_id(self.trusted_tenant_id, self.investigation_id)
        if self.thread_id != expected_tid:
            raise ValueError("thread_id does not match (trusted_tenant_id, investigation_id)")

        expected_auth = (
            ToolEvidenceAuthority.HISTORICAL_ANALOGY
            if self.tool_name == AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE
            else ToolEvidenceAuthority.CURRENT_OPERATIONAL_EVIDENCE
        )
        if self.evidence_authority != expected_auth:
            raise ValueError(
                f"Tool {self.tool_name.value} requires evidence_authority={expected_auth.value}"
            )

        if self.event_time_utc is not None and self.event_time_utc > self.queried_at_utc:
            raise ValueError("event_time_utc cannot be later than queried_at_utc")
        if self.event_time_utc is None and self.freshness_seconds is not None:
            raise ValueError("freshness_seconds requires non-null event_time_utc")

        if self.truncated and self.truncation_reason is None:
            raise ValueError("truncated=True requires explicit truncation_reason")
        if not self.truncated and self.truncation_reason is not None:
            raise ValueError("truncated=False forbids setting truncation_reason")

        declared_refs = set(self.native_source_refs)
        for item in self.captured_values:
            if item.source_ref not in declared_refs:
                raise ValueError(
                    f"captured_values item source_ref '{item.source_ref}' is absent from native_source_refs"
                )

        if self.status == ToolResultStatus.OBSERVED:
            if not self.captured_values or not self.native_source_refs:
                raise ValueError(
                    "OBSERVED tool result requires non-empty captured_values and native_source_refs"
                )
            if not any(v.observed_value is not None for v in self.captured_values):
                raise ValueError(
                    "OBSERVED tool result requires at least one measured observed_value (missing cannot masquerade as OBSERVED)"
                )
            if (
                self.missing_reason is not None
                or self.failure_code is not None
                or self.failure_summary is not None
            ):
                raise ValueError(
                    "OBSERVED tool result forbids missing_reason, failure_code, and failure_summary"
                )
        elif self.status == ToolResultStatus.MISSING:
            if self.missing_reason is None:
                raise ValueError("MISSING tool result requires explicit missing_reason")
            if (
                self.captured_values
                or self.failure_code is not None
                or self.failure_summary is not None
                or self.truncated
            ):
                raise ValueError(
                    "MISSING tool result forbids captured_values, failure fields, and truncated=True"
                )
        elif self.status == ToolResultStatus.PARTIAL:
            if not self.captured_values or not self.native_source_refs:
                raise ValueError(
                    "PARTIAL tool result requires at least one captured_value and native_source_ref"
                )
            if not any(v.observed_value is not None for v in self.captured_values):
                raise ValueError(
                    "PARTIAL tool result requires at least one measured observed_value (missing cannot masquerade as PARTIAL)"
                )
            if self.missing_reason is None and self.failure_code is None and not self.truncated:
                raise ValueError(
                    "PARTIAL tool result requires missing_reason, failure_code, or truncated=True"
                )
            if self.failure_summary is not None and self.failure_code is None:
                raise ValueError("failure_summary requires failure_code")
        elif self.status == ToolResultStatus.FAILED:
            if self.failure_code is None:
                raise ValueError("FAILED tool result requires explicit failure_code")
            if self.captured_values or self.truncated or self.missing_reason is not None:
                raise ValueError(
                    "FAILED tool result forbids captured_values, missing_reason, and truncated=True"
                )
        return self


# ============================================================================
# CHECKPOINT, MESSAGE & POST-COMMIT EVENT CONTRACTS (A-CT-06)
# ============================================================================


class InvestigationCheckpointContract(Contract):
    """Immutable bounded LangGraph transition checkpoint (zero private CoT or secrets)."""

    schema_version: Literal["phase6-investigation-checkpoint/1.0"] = (
        "phase6-investigation-checkpoint/1.0"
    )
    thread_id: CanonicalUUID
    investigation_id: CanonicalUUID
    tenant_id: CanonicalUUID
    environment: Identifier
    state_revision: Annotated[StrictInt, Field(ge=1, le=MAX_UINT64)]
    graph_transition_id: CanonicalUUID
    node_name: InvestigationGraphNode
    lifecycle_state: InvestigationLifecycleState
    claim_token: CanonicalUUID | None = None
    historical_non_current: StrictBool = False
    committed_tool_call_ids: Annotated[
        tuple[CanonicalUUID, ...], Field(max_length=MAX_COMMITTED_TOOL_CALL_IDS)
    ] = ()
    validated_summary_text: BoundedSafeSummary
    checkpoint_fingerprint: Fingerprint
    committed_at_utc: UTC

    @field_validator("committed_tool_call_ids")
    @classmethod
    def _unique_sorted_tool_ids(
        cls, values: tuple[CanonicalUUID, ...]
    ) -> tuple[CanonicalUUID, ...]:
        rendered = [str(v) for v in values]
        if len(rendered) != len(set(rendered)):
            raise ValueError("committed_tool_call_ids must be unique")
        return tuple(sorted(values, key=str))

    @model_validator(mode="after")
    def _check_checkpoint_invariants(self) -> InvestigationCheckpointContract:
        expected_tid = derive_thread_id(self.tenant_id, self.investigation_id)
        if self.thread_id != expected_tid:
            raise ValueError("thread_id does not match (tenant_id, investigation_id)")

        if self.lifecycle_state in _TERMINAL_LIFECYCLE_STATES:
            if self.claim_token is not None:
                raise ValueError(
                    f"Terminal checkpoint state {self.lifecycle_state.value} must release claim_token (None)"
                )
        elif self.claim_token is None:
            raise ValueError(
                f"Active checkpoint state {self.lifecycle_state.value} requires non-null claim_token"
            )

        if self.lifecycle_state == InvestigationLifecycleState.ADMITTED:
            if self.node_name != InvestigationGraphNode.INITIALIZE or self.state_revision != 1:
                raise ValueError(
                    "ADMITTED checkpoint requires node_name='initialize' and state_revision == 1"
                )
            if self.committed_tool_call_ids:
                raise ValueError(
                    "ADMITTED checkpoint cannot carry committed_tool_call_ids"
                )
        if (self.node_name == InvestigationGraphNode.INITIALIZE) != (
            self.state_revision == 1
        ):
            raise ValueError(
                "node_name='initialize' is required and exclusively valid at state_revision == 1"
            )
        if (
            self.node_name == InvestigationGraphNode.FINALIZE
            and self.lifecycle_state not in _TERMINAL_LIFECYCLE_STATES
        ):
            raise ValueError(
                "node_name='finalize' requires a terminal lifecycle_state"
            )
        if self.lifecycle_state == InvestigationLifecycleState.RUNNING and (
            self.state_revision < 2
            or self.node_name
            in (InvestigationGraphNode.INITIALIZE, InvestigationGraphNode.FINALIZE)
        ):
            raise ValueError(
                "RUNNING checkpoint requires state_revision >= 2 on a non-initialize/non-finalize node"
            )
        if self.lifecycle_state in (
            InvestigationLifecycleState.WAITING_FOR_PHASE7,
            InvestigationLifecycleState.INSUFFICIENT_CONTEXT,
        ) and (
            self.node_name != InvestigationGraphNode.FINALIZE or self.state_revision < 2
        ):
            raise ValueError(
                f"{self.lifecycle_state.value} checkpoint requires node_name='finalize' and state_revision >= 2"
            )

        expected_fp = compute_checkpoint_fingerprint(self)
        if self.checkpoint_fingerprint != expected_fp:
            raise ValueError("checkpoint_fingerprint mismatch")
        return self


class InvestigationMessageContract(Contract):
    """Append-only validated thread message or read-only tool receipt."""

    schema_version: Literal["phase6-investigation-message/1.0"] = (
        "phase6-investigation-message/1.0"
    )
    message_id: CanonicalUUID
    thread_id: CanonicalUUID
    tenant_id: CanonicalUUID
    message_seq: Annotated[StrictInt, Field(ge=1, le=MAX_UINT64)]
    state_revision: Annotated[StrictInt, Field(ge=1, le=MAX_UINT64)]
    role: MessageRole
    tool_name: AllowlistedReadToolName | None = None
    tool_call_id: CanonicalUUID | None = None
    content_text: BoundedSafeMessage
    content_sha256: Fingerprint
    created_at_utc: UTC

    @model_validator(mode="after")
    def _check_message_invariants(self) -> InvestigationMessageContract:
        if self.role == MessageRole.TOOL_RECEIPT:
            if self.tool_name is None or self.tool_call_id is None:
                raise ValueError(
                    "tool_receipt message requires both tool_name and tool_call_id"
                )
            if self.state_revision < 2:
                raise ValueError(
                    "tool_receipt message requires post-admission state_revision >= 2"
                )
        elif self.tool_name is not None or self.tool_call_id is not None:
            raise ValueError(
                f"Non-tool message role '{self.role.value}' forbids tool_name and tool_call_id"
            )
        expected_sha = compute_message_content_sha256(self.content_text)
        if self.content_sha256 != expected_sha:
            raise ValueError("content_sha256 does not match content_text digest")
        return self


class AgentEventProjectionContract(Contract):
    """Post-commit recoverable aegis.agent.events projection; never an authoritative state store."""

    schema_version: Literal["phase6-agent-event/1.0"] = "phase6-agent-event/1.0"
    event_id: CanonicalUUID
    topic: Literal["aegis.agent.events"] = "aegis.agent.events"
    tenant_id: CanonicalUUID
    environment: Identifier
    thread_id: CanonicalUUID
    investigation_id: CanonicalUUID
    state_revision: Annotated[StrictInt, Field(ge=1, le=MAX_UINT64)]
    lifecycle_state: InvestigationLifecycleState
    event_type: AgentEventType
    correlation_id: Identifier
    cursor_token: CursorToken
    occurred_at_utc: UTC
    committed_before_emit: Literal[True] = True
    authoritative_state_store: Literal[False] = False

    @model_validator(mode="after")
    def _check_event_invariants(self) -> AgentEventProjectionContract:
        expected_tid = derive_thread_id(self.tenant_id, self.investigation_id)
        if self.thread_id != expected_tid:
            raise ValueError("thread_id does not match (tenant_id, investigation_id)")

        if self.event_type == AgentEventType.THREAD_ADMITTED and (
            self.lifecycle_state != InvestigationLifecycleState.ADMITTED
            or self.state_revision != 1
        ):
            raise ValueError(
                "THREAD_ADMITTED event requires lifecycle_state=ADMITTED and state_revision == 1"
            )
        if self.event_type == AgentEventType.TOOL_RECEIPT_RECORDED and (
            self.lifecycle_state == InvestigationLifecycleState.ADMITTED
            or self.state_revision < 2
        ):
            raise ValueError(
                "TOOL_RECEIPT_RECORDED event requires post-admission state_revision >= 2"
            )
        if self.event_type == AgentEventType.RECOMMENDATION_COMMITTED and (
            self.lifecycle_state
            not in (
                InvestigationLifecycleState.WAITING_FOR_PHASE7,
                InvestigationLifecycleState.INSUFFICIENT_CONTEXT,
            )
            or self.state_revision < 2
        ):
            raise ValueError(
                "RECOMMENDATION_COMMITTED event requires WAITING_FOR_PHASE7 or INSUFFICIENT_CONTEXT at state_revision >= 2"
            )
        if (
            self.event_type == AgentEventType.THREAD_CANCELLED
            and self.lifecycle_state != InvestigationLifecycleState.CANCELLED
        ):
            raise ValueError("THREAD_CANCELLED event requires lifecycle_state=CANCELLED")
        if (
            self.event_type == AgentEventType.THREAD_FAILED
            and self.lifecycle_state != InvestigationLifecycleState.FAILED
        ):
            raise ValueError("THREAD_FAILED event requires lifecycle_state=FAILED")
        return self


# ============================================================================
# DETERMINISTIC IDENTITY & FINGERPRINT FUNCTIONS (A-ID-01)
# ============================================================================


def _derive_uuid5(namespace: UUID, projection: dict[str, Any]) -> UUID:
    try:
        canonical = _canonical_bytes(projection, MAX_IDENTITY_BYTES)
        return uuid5(namespace, hashlib.sha256(canonical).hexdigest())
    except Exception as exc:
        raise Phase6IdentityError("Failed to derive deterministic Phase 6 ID") from exc


def derive_investigation_id(identity: InvestigationSemanticIdentity) -> UUID:
    """Derive UUIDv5 under INVESTIGATION_NAMESPACE from exact 20-field semantic identity."""
    try:
        if type(identity) is not InvestigationSemanticIdentity:
            raise ValueError("Strict InvestigationSemanticIdentity required")
        fresh = _fresh(identity, InvestigationSemanticIdentity)
        return _derive_uuid5(INVESTIGATION_NAMESPACE, fresh.model_dump(mode="json"))
    except Phase6IdentityError:
        raise
    except Exception as exc:
        raise Phase6IdentityError("Invalid InvestigationSemanticIdentity") from exc


def derive_thread_id(tenant_id: UUID, investigation_id: UUID) -> UUID:
    """Derive 1:1 thread_id under THREAD_NAMESPACE from (tenant_id, investigation_id)."""
    if type(tenant_id) is not UUID or type(investigation_id) is not UUID:
        raise Phase6IdentityError("Strict UUIDs required for derive_thread_id")
    return _derive_uuid5(
        THREAD_NAMESPACE,
        {"investigation_id": str(investigation_id), "tenant_id": str(tenant_id)},
    )


def derive_request_id(
    tenant_id: UUID, environment: str, idempotency_key: str
) -> UUID:
    """Derive request_id under REQUEST_NAMESPACE from (tenant_id, environment, idempotency_key)."""
    if (
        type(tenant_id) is not UUID
        or type(environment) is not str  # noqa: E721
        or type(idempotency_key) is not str  # noqa: E721
    ):
        raise Phase6IdentityError("Strict UUID and strings required for derive_request_id")
    if not environment or not idempotency_key:
        raise Phase6IdentityError("Non-empty environment and idempotency_key required")
    return _derive_uuid5(
        REQUEST_NAMESPACE,
        {
            "environment": environment,
            "idempotency_key": idempotency_key,
            "tenant_id": str(tenant_id),
        },
    )


def compute_request_payload_fingerprint(
    request: StartInvestigationRequest | ReinvestigateRequest,
) -> str:
    """Compute canonical SHA-256 over request payload excluding idempotency_key & fingerprint."""
    if type(request) not in (StartInvestigationRequest, ReinvestigateRequest):
        raise Phase6IdentityError("StartInvestigationRequest or ReinvestigateRequest required")
    payload = request.model_dump(mode="json")
    projection = {
        k: v
        for k, v in payload.items()
        if k not in ("idempotency_key", "request_payload_fingerprint")
    }
    return hashlib.sha256(_canonical_bytes(projection, MAX_REQUEST_BYTES)).hexdigest()


def compute_checkpoint_fingerprint(checkpoint: InvestigationCheckpointContract) -> str:
    """Compute canonical SHA-256 over checkpoint state excluding checkpoint_fingerprint."""
    if type(checkpoint) is not InvestigationCheckpointContract:
        raise Phase6IdentityError("Strict InvestigationCheckpointContract required")
    payload = checkpoint.model_dump(mode="json")
    projection = {k: v for k, v in payload.items() if k != "checkpoint_fingerprint"}
    return hashlib.sha256(_canonical_bytes(projection, MAX_CHECKPOINT_BYTES)).hexdigest()


def compute_message_content_sha256(content_text: str) -> str:
    """Compute canonical 64-char lowercase hex SHA-256 over validated message content."""
    if type(content_text) is not str or not content_text:  # noqa: E721
        raise Phase6IdentityError("Non-empty strict str required for message digest")
    return hashlib.sha256(content_text.encode("utf-8")).hexdigest()


# ============================================================================
# CROSS-CONTRACT STATE & REFERENCE CONSISTENCY VERIFIERS
# ============================================================================


def verify_tool_call_result_consistency(
    request: ToolCallRequestContract,
    result: ToolCallResultContract,
) -> None:
    """Verify tool result strictly matches requested operation, scope, and response bounds."""
    req = _fresh(request, ToolCallRequestContract)
    res = _fresh(result, ToolCallResultContract)

    if res.tool_call_id != req.tool_call_id or res.tool_attempt_id != req.tool_attempt_id:
        raise Phase6ConsistencyError("Tool result call/attempt IDs mismatch request")
    if res.thread_id != req.thread_id or res.investigation_id != req.investigation_id:
        raise Phase6ConsistencyError("Tool result thread/investigation IDs mismatch request")
    if res.tool_name != req.tool_name:
        raise Phase6ConsistencyError("Tool result tool_name mismatches request")
    if (
        res.trusted_tenant_id != req.trusted_tenant_id
        or res.trusted_environment != req.trusted_environment
    ):
        raise Phase6ConsistencyError("Tool result tenant/environment mismatches request")
    if len(res.captured_values) > req.max_items:
        raise Phase6ConsistencyError("Tool result captured_values count exceeds request max_items")

    if req.allowed_service_ids:
        allowed_svcs = set(req.allowed_service_ids)
        for item in res.captured_values:
            if item.service_id is not None and item.service_id not in allowed_svcs:
                raise Phase6ConsistencyError(
                    "Tool result references service_id outside request allowed_service_ids"
                )

    if res.event_time_utc is not None and (
        res.event_time_utc < req.window_start_utc
        or res.event_time_utc > req.window_end_utc
    ):
        raise Phase6ConsistencyError(
            "Tool result event_time_utc falls outside requested [window_start_utc, window_end_utc]"
        )

    serialized_bytes = len(serialize_agent_contract(res))
    if serialized_bytes > req.max_response_bytes:
        raise Phase6ConsistencyError(
            "Serialized tool result exceeds request max_response_bytes"
        )


def verify_thread_checkpoint_message_event_consistency(
    *,
    semantic_identity: InvestigationSemanticIdentity,
    thread: ThreadIdentity,
    request: InvestigationRequestIdentity,
    checkpoints: Sequence[InvestigationCheckpointContract],
    messages: Sequence[InvestigationMessageContract],
    events: Sequence[AgentEventProjectionContract],
    attempts: Sequence[ExecutionAttemptIdentity] = (),
) -> None:
    """Verify full cross-reference and state consistency across thread, checkpoints, messages, events, and attempts."""
    sem = _fresh(semantic_identity, InvestigationSemanticIdentity)
    thr = _fresh(thread, ThreadIdentity)
    req = _fresh(request, InvestigationRequestIdentity)
    chks = tuple(_fresh(c, InvestigationCheckpointContract) for c in checkpoints)
    msgs = tuple(_fresh(m, InvestigationMessageContract) for m in messages)
    evts = tuple(_fresh(e, AgentEventProjectionContract) for e in events)
    atts = tuple(_fresh(a, ExecutionAttemptIdentity) for a in attempts)

    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(sem.tenant_id, inv_id)

    if thr.investigation_id != inv_id or thr.thread_id != tid:
        raise Phase6ConsistencyError("Thread identity mismatches derived semantic investigation/thread ID")
    if (
        thr.tenant_id != sem.tenant_id
        or thr.environment != sem.environment
        or thr.incident_id != sem.incident_id
        or thr.incident_revision != sem.incident_revision
        or thr.analysis_id != sem.analysis_id
    ):
        raise Phase6ConsistencyError("Thread scope or incident/analysis refs mismatch semantic identity")
    if (
        req.tenant_id != sem.tenant_id
        or req.environment != sem.environment
        or req.bound_investigation_id != inv_id
        or req.bound_thread_id != tid
    ):
        raise Phase6ConsistencyError("Request identity binding mismatches thread/investigation")

    if not chks:
        raise Phase6ConsistencyError("At least one committed checkpoint is required")
    if len(chks) != thr.state_revision:
        raise Phase6ConsistencyError("Checkpoint count must equal thread state_revision")
    if chks[0].node_name != InvestigationGraphNode.INITIALIZE:
        raise Phase6ConsistencyError("First checkpoint must execute node_name='initialize'")

    seen_transitions: set[UUID] = set()
    committed_tools_by_rev: dict[int, set[UUID]] = {}
    prev_committed_at = None
    for idx, chk in enumerate(chks, start=1):
        if (
            chk.thread_id != tid
            or chk.investigation_id != inv_id
            or chk.tenant_id != sem.tenant_id
            or chk.environment != sem.environment
        ):
            raise Phase6ConsistencyError("Checkpoint thread/investigation/scope mismatch")
        if chk.state_revision != idx:
            raise Phase6ConsistencyError("Checkpoints must have contiguous state_revision 1..N")
        if chk.historical_non_current != thr.historical_non_current:
            raise Phase6ConsistencyError("Checkpoint mutated historical_non_current flag")
        if chk.graph_transition_id in seen_transitions:
            raise Phase6ConsistencyError("Duplicate graph_transition_id across checkpoints")
        seen_transitions.add(chk.graph_transition_id)
        if idx < len(chks) and chk.lifecycle_state in _TERMINAL_LIFECYCLE_STATES:
            raise Phase6ConsistencyError("Terminal checkpoint cannot be followed by further transitions")
        if prev_committed_at is not None and chk.committed_at_utc < prev_committed_at:
            raise Phase6ConsistencyError("Checkpoint committed_at_utc regressed")
        prev_committed_at = chk.committed_at_utc
        committed_tools_by_rev[idx] = set(chk.committed_tool_call_ids)
        if idx > 1 and not committed_tools_by_rev[idx - 1].issubset(committed_tools_by_rev[idx]):
            raise Phase6ConsistencyError("Committed tool_call_ids must be monotonically retained across checkpoints")

    last_chk = chks[-1]
    if last_chk.lifecycle_state != thr.lifecycle_state:
        raise Phase6ConsistencyError("Latest checkpoint lifecycle_state mismatches thread lifecycle_state")

    all_committed_tools = committed_tools_by_rev[len(chks)]
    seen_message_ids: set[UUID] = set()
    message_revs: set[int] = set()
    for seq, msg in enumerate(msgs, start=1):
        if msg.thread_id != tid or msg.tenant_id != sem.tenant_id:
            raise Phase6ConsistencyError("Message thread/tenant mismatch")
        if msg.message_id in seen_message_ids:
            raise Phase6ConsistencyError("Duplicate message_id in investigation messages")
        seen_message_ids.add(msg.message_id)
        if msg.message_seq != seq:
            raise Phase6ConsistencyError("Messages must have contiguous message_seq 1..M")
        if msg.state_revision > thr.state_revision:
            raise Phase6ConsistencyError("Message references uncommitted future state_revision")
        if (
            msg.role == MessageRole.TOOL_RECEIPT
            and msg.tool_call_id not in committed_tools_by_rev[msg.state_revision]
        ):
            raise Phase6ConsistencyError(
                "tool_receipt message references tool_call_id not committed at its state_revision"
            )
        message_revs.add(msg.state_revision)

    seen_events: set[UUID] = set()
    chk_by_rev = {c.state_revision: c for c in chks}
    for evt in evts:
        if (
            evt.thread_id != tid
            or evt.investigation_id != inv_id
            or evt.tenant_id != sem.tenant_id
            or evt.environment != sem.environment
        ):
            raise Phase6ConsistencyError("Event projection thread/investigation/scope mismatch")
        if evt.event_id in seen_events:
            raise Phase6ConsistencyError("Duplicate event_id in event projections")
        seen_events.add(evt.event_id)
        if evt.state_revision not in chk_by_rev:
            raise Phase6ConsistencyError(
                "Transport event references uncommitted state_revision (cannot impersonate completed work)"
            )
        committed_chk = chk_by_rev[evt.state_revision]
        if evt.lifecycle_state != committed_chk.lifecycle_state:
            raise Phase6ConsistencyError(
                "Transport event lifecycle_state contradicts committed checkpoint"
            )
        if evt.occurred_at_utc < committed_chk.committed_at_utc:
            raise Phase6ConsistencyError(
                "Post-commit transport event occurred_at_utc precedes checkpoint committed_at_utc"
            )
        if (
            evt.event_type == AgentEventType.TOOL_RECEIPT_RECORDED
            and not committed_tools_by_rev[evt.state_revision]
        ):
            raise Phase6ConsistencyError(
                "TOOL_RECEIPT_RECORDED event references state_revision with zero committed tool calls"
            )
        if (
            evt.event_type == AgentEventType.MESSAGE_APPENDED
            and evt.state_revision not in message_revs
        ):
            raise Phase6ConsistencyError(
                "MESSAGE_APPENDED event references state_revision with no committed messages"
            )

    seen_attempt_nums: set[int] = set()
    seen_attempt_ids: set[UUID] = set()
    committed_graph_transitions: set[UUID] = set()
    committed_tool_attempt_calls: set[UUID] = set()
    for att in atts:
        if att.attempt_id in seen_attempt_ids:
            raise Phase6ConsistencyError("Duplicate attempt_id in execution attempts")
        seen_attempt_ids.add(att.attempt_id)
        if att.attempt_number in seen_attempt_nums:
            raise Phase6ConsistencyError("Duplicate attempt_number in execution attempts")
        seen_attempt_nums.add(att.attempt_number)
        if (
            att.attempt_kind == AttemptKind.GRAPH_STEP
            and att.attempt_outcome == AttemptOutcome.COMMITTED
        ):
            if att.graph_transition_id not in seen_transitions:
                raise Phase6ConsistencyError(
                    "Committed GRAPH_STEP attempt references transition absent from committed checkpoints"
                )
            assert att.graph_transition_id is not None
            if att.graph_transition_id in committed_graph_transitions:
                raise Phase6ConsistencyError(
                    "Duplicate COMMITTED GRAPH_STEP attempt for the same graph_transition_id"
                )
            committed_graph_transitions.add(att.graph_transition_id)
        if (
            att.attempt_kind == AttemptKind.TOOL_CALL
            and att.attempt_outcome == AttemptOutcome.COMMITTED
        ):
            if att.tool_call_id not in all_committed_tools:
                raise Phase6ConsistencyError(
                    "Committed TOOL_CALL attempt references tool_call_id absent from committed checkpoints"
                )
            assert att.tool_call_id is not None
            if att.tool_call_id in committed_tool_attempt_calls:
                raise Phase6ConsistencyError(
                    "Duplicate COMMITTED TOOL_CALL attempt for the same tool_call_id"
                )
            committed_tool_attempt_calls.add(att.tool_call_id)


# ============================================================================
# RECOMMENDATION & DETACHED PHASE 7 HANDOFF CONTRACTS (A-CT-07, A-CT-08)
# ============================================================================


class ClaimKind(StrEnum):
    DIAGNOSTIC_FACT = "DIAGNOSTIC_FACT"
    HISTORICAL_ANALOGY = "HISTORICAL_ANALOGY"
    GENERATED_INTERPRETATION = "GENERATED_INTERPRETATION"
    PROPOSED_NEXT_STEP = "PROPOSED_NEXT_STEP"
    UNSUPPORTED_CLAIM = "UNSUPPORTED_CLAIM"


class ClaimValidationStatus(StrEnum):
    GROUNDED = "GROUNDED"
    PARTIALLY_GROUNDED = "PARTIALLY_GROUNDED"
    UNSUPPORTED = "UNSUPPORTED"
    CONTESTED_BY_CONTRADICTION = "CONTESTED_BY_CONTRADICTION"


class GroundedClaimContract(Contract):
    """Single claim with strict epistemic separation and zero executable authority."""

    claim_id: CanonicalUUID
    claim_kind: ClaimKind
    statement: BoundedSafeSummary
    supporting_tier1_refs: Annotated[
        tuple[Identifier, ...], Field(max_length=64)
    ] = ()
    historical_citations: Annotated[
        tuple[KnowledgeCitationContract, ...], Field(max_length=16)
    ] = ()
    contradictory_tier1_refs: Annotated[
        tuple[Identifier, ...], Field(max_length=64)
    ] = ()
    validation_status: ClaimValidationStatus

    @field_validator("supporting_tier1_refs", "contradictory_tier1_refs")
    @classmethod
    def _unique_sorted_refs(cls, values: tuple[Identifier, ...]) -> tuple[Identifier, ...]:
        if len(values) != len(set(values)):
            raise ValueError("Claim evidence refs must be unique")
        return tuple(sorted(values))

    @field_validator("historical_citations")
    @classmethod
    def _unique_citations(
        cls, values: tuple[KnowledgeCitationContract, ...]
    ) -> tuple[KnowledgeCitationContract, ...]:
        chunk_ids = [c.chunk_id for c in values]
        if len(chunk_ids) != len(set(chunk_ids)):
            raise ValueError("Claim historical_citations must have unique chunk_id")
        return tuple(sorted(values, key=lambda c: str(c.chunk_id)))

    @model_validator(mode="after")
    def _check_claim_epistemic_invariants(self) -> GroundedClaimContract:
        if set(self.supporting_tier1_refs) & set(self.contradictory_tier1_refs):
            raise ValueError(
                "Evidence reference cannot simultaneously support and contradict a claim"
            )

        if self.claim_kind == ClaimKind.UNSUPPORTED_CLAIM:
            if self.validation_status != ClaimValidationStatus.UNSUPPORTED:
                raise ValueError(
                    "UNSUPPORTED_CLAIM must carry validation_status=UNSUPPORTED"
                )
            if self.supporting_tier1_refs or self.historical_citations:
                raise ValueError(
                    "UNSUPPORTED_CLAIM cannot carry supporting_tier1_refs or historical_citations"
                )
            return self

        if self.validation_status == ClaimValidationStatus.UNSUPPORTED:
            raise ValueError(
                f"{self.claim_kind.value} cannot have validation_status=UNSUPPORTED; represent unsupported claims as UNSUPPORTED_CLAIM"
            )
        if (
            self.contradictory_tier1_refs
            and self.validation_status != ClaimValidationStatus.CONTESTED_BY_CONTRADICTION
        ):
            raise ValueError(
                "Any claim contested by contradictory_tier1_refs must carry CONTESTED_BY_CONTRADICTION"
            )

        if self.claim_kind == ClaimKind.DIAGNOSTIC_FACT:
            if not self.supporting_tier1_refs:
                raise ValueError(
                    "DIAGNOSTIC_FACT requires at least one supporting_tier1_ref (historical analogy alone cannot establish diagnostic fact)"
                )
            if self.historical_citations:
                raise ValueError(
                    "DIAGNOSTIC_FACT cannot carry historical_citations (use HISTORICAL_ANALOGY or GENERATED_INTERPRETATION for Tier 2 citations)"
                )
            if self.contradictory_tier1_refs:
                if self.validation_status != ClaimValidationStatus.CONTESTED_BY_CONTRADICTION:
                    raise ValueError(
                        "DIAGNOSTIC_FACT with contradictory_tier1_refs must carry CONTESTED_BY_CONTRADICTION"
                    )
            elif self.validation_status not in (
                ClaimValidationStatus.GROUNDED,
                ClaimValidationStatus.PARTIALLY_GROUNDED,
            ):
                raise ValueError(
                    "Uncontested DIAGNOSTIC_FACT must carry GROUNDED or PARTIALLY_GROUNDED"
                )
        elif self.claim_kind == ClaimKind.HISTORICAL_ANALOGY:
            if not self.historical_citations:
                raise ValueError(
                    "HISTORICAL_ANALOGY requires at least one KnowledgeCitationContract"
                )
            if self.supporting_tier1_refs:
                raise ValueError(
                    "HISTORICAL_ANALOGY cannot carry supporting_tier1_refs (use DIAGNOSTIC_FACT for Tier 1 observations)"
                )
        elif self.claim_kind == ClaimKind.GENERATED_INTERPRETATION:
            if not (self.supporting_tier1_refs or self.historical_citations):
                raise ValueError(
                    "GENERATED_INTERPRETATION requires at least one supporting Tier 1 ref or Tier 2 citation; ungrounded text must be UNSUPPORTED_CLAIM"
                )
            if self.validation_status == ClaimValidationStatus.GROUNDED:
                raise ValueError(
                    "GENERATED_INTERPRETATION (Tier 3) cannot claim validation_status=GROUNDED"
                )
        elif self.claim_kind == ClaimKind.PROPOSED_NEXT_STEP:
            if self.validation_status == ClaimValidationStatus.GROUNDED and not (
                self.supporting_tier1_refs or self.historical_citations
            ):
                raise ValueError(
                    "GROUNDED PROPOSED_NEXT_STEP requires at least one Tier 1 ref or Tier 2 citation"
                )
        return self


class AlternativeHypothesisNote(Contract):
    """Bounded record of a competing diagnostic alternative preserved for transparency."""

    hypothesis_ref: Identifier
    service_id: CanonicalUUID
    summary: BoundedSafeSummary
    supporting_tier1_refs: Annotated[
        tuple[Identifier, ...], Field(max_length=32)
    ] = ()
    contradictory_tier1_refs: Annotated[
        tuple[Identifier, ...], Field(max_length=32)
    ] = ()
    reason_not_selected: BoundedSafeSummary

    @field_validator("supporting_tier1_refs", "contradictory_tier1_refs")
    @classmethod
    def _unique_sorted_alt_refs(
        cls, values: tuple[Identifier, ...]
    ) -> tuple[Identifier, ...]:
        if len(values) != len(set(values)):
            raise ValueError("Alternative hypothesis refs must be unique")
        return tuple(sorted(values))

    @model_validator(mode="after")
    def _check_alt_refs_disjoint(self) -> AlternativeHypothesisNote:
        if set(self.supporting_tier1_refs) & set(self.contradictory_tier1_refs):
            raise ValueError("Alternative hypothesis supporting and contradictory refs must be disjoint")
        return self


class InvestigationRecommendationContract(Contract):
    """Non-executable, evidence-grounded Phase 6 advisory recommendation (A-CT-07)."""

    schema_version: Literal["phase6-investigation-recommendation/1.0"] = (
        "phase6-investigation-recommendation/1.0"
    )
    recommendation_id: CanonicalUUID
    thread_id: CanonicalUUID
    investigation_id: CanonicalUUID
    tenant_id: CanonicalUUID
    environment: Identifier
    incident_id: CanonicalUUID
    incident_revision: Revision
    analysis_id: CanonicalUUID
    outcome_state: Literal["WAITING_FOR_PHASE7", "INSUFFICIENT_CONTEXT"]
    hypothesis_links: Annotated[
        tuple[CanonicalUUID, ...], Field(max_length=16)
    ] = ()
    claims: Annotated[
        tuple[GroundedClaimContract, ...], Field(min_length=1, max_length=64)
    ]
    observed_current_evidence_refs: Annotated[
        tuple[Identifier, ...], Field(max_length=256)
    ] = ()
    contradictory_evidence_refs: Annotated[
        tuple[Identifier, ...], Field(max_length=256)
    ] = ()
    historical_citations: Annotated[
        tuple[KnowledgeCitationContract, ...], Field(max_length=32)
    ] = ()
    competing_alternatives: Annotated[
        tuple[AlternativeHypothesisNote, ...], Field(max_length=16)
    ] = ()
    diagnostic_next_steps: Annotated[
        tuple[BoundedSafeSummary, ...], Field(max_length=16)
    ] = ()
    validation_status: ClaimValidationStatus
    historical_non_current: StrictBool = False
    stale_against_latest_incident_revision: StrictBool = False
    upstream_confidence_method: Literal["HEURISTIC_UNCALIBRATED"] = (
        "HEURISTIC_UNCALIBRATED"
    )
    upstream_validation_status: Literal["EVIDENCE_CHECKED"] = "EVIDENCE_CHECKED"
    affected_scope_semantics: Literal["POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"] = (
        "POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"
    )
    risk_assessment_status: Literal["NOT_ASSESSED"] = "NOT_ASSESSED"
    approval_status: Literal["NOT_GRANTED"] = "NOT_GRANTED"
    execution_authority: Literal["NONE"] = "NONE"
    requires_phase7_governance: Literal[True] = True
    limitations: Annotated[
        tuple[BoundedSafeLimitation, ...], Field(min_length=5, max_length=32)
    ]
    generated_at_utc: UTC

    @field_validator("hypothesis_links")
    @classmethod
    def _unique_sorted_links(
        cls, values: tuple[CanonicalUUID, ...]
    ) -> tuple[CanonicalUUID, ...]:
        if len(values) != len(set(values)):
            raise ValueError("hypothesis_links must be unique")
        return tuple(sorted(values, key=str))

    @field_validator("observed_current_evidence_refs", "contradictory_evidence_refs")
    @classmethod
    def _unique_sorted_evidence_refs(
        cls, values: tuple[Identifier, ...]
    ) -> tuple[Identifier, ...]:
        if len(values) != len(set(values)):
            raise ValueError("Recommendation evidence refs must be unique")
        return tuple(sorted(values))

    @field_validator("historical_citations")
    @classmethod
    def _unique_sorted_citations(
        cls, values: tuple[KnowledgeCitationContract, ...]
    ) -> tuple[KnowledgeCitationContract, ...]:
        chunk_ids = [c.chunk_id for c in values]
        if len(chunk_ids) != len(set(chunk_ids)):
            raise ValueError("Recommendation historical_citations must have unique chunk_id")
        return tuple(sorted(values, key=lambda c: str(c.chunk_id)))

    @field_validator("limitations")
    @classmethod
    def _unique_sorted_limitations(
        cls, values: tuple[BoundedSafeLimitation, ...]
    ) -> tuple[BoundedSafeLimitation, ...]:
        if len(values) != len(set(values)):
            raise ValueError("Recommendation limitations must be unique")
        return tuple(sorted(values))

    @model_validator(mode="after")
    def _check_recommendation_invariants(self) -> InvestigationRecommendationContract:
        expected_tid = derive_thread_id(self.tenant_id, self.investigation_id)
        if self.thread_id != expected_tid:
            raise ValueError("thread_id does not match (tenant_id, investigation_id)")

        if set(self.observed_current_evidence_refs) & set(
            self.contradictory_evidence_refs
        ):
            raise ValueError(
                "observed_current_evidence_refs and contradictory_evidence_refs must be disjoint"
            )

        claim_ids = [c.claim_id for c in self.claims]
        if len(claim_ids) != len(set(claim_ids)):
            raise ValueError("Duplicate claim_id in recommendation claims")

        top_citations_by_chunk = {c.chunk_id: c for c in self.historical_citations}
        for cit in self.historical_citations:
            if cit.tenant_id != self.tenant_id:
                raise ValueError("Recommendation historical_citation tenant_id mismatch")

        obs_set = set(self.observed_current_evidence_refs)
        contra_set = set(self.contradictory_evidence_refs)
        for claim in self.claims:
            for ref in claim.supporting_tier1_refs:
                if ref not in obs_set:
                    raise ValueError(
                        f"Claim supporting_tier1_ref '{ref}' absent from observed_current_evidence_refs"
                    )
            for ref in claim.contradictory_tier1_refs:
                if ref not in contra_set:
                    raise ValueError(
                        f"Claim contradictory_tier1_ref '{ref}' absent from contradictory_evidence_refs"
                    )
            for cit in claim.historical_citations:
                if cit.tenant_id != self.tenant_id:
                    raise ValueError("Claim historical_citation tenant_id mismatch")
                top_cit = top_citations_by_chunk.get(cit.chunk_id)
                if top_cit is None or top_cit != cit:
                    raise ValueError(
                        "Claim historical_citation must exactly match an entry in recommendation.historical_citations"
                    )

        for alt in self.competing_alternatives:
            for ref in alt.supporting_tier1_refs:
                if ref not in obs_set:
                    raise ValueError(
                        f"Alternative hypothesis supporting ref '{ref}' absent from observed_current_evidence_refs"
                    )
            for ref in alt.contradictory_tier1_refs:
                if ref not in contra_set:
                    raise ValueError(
                        f"Alternative hypothesis contradictory ref '{ref}' absent from contradictory_evidence_refs"
                    )

        missing_mandatory = set(MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS) - set(
            self.limitations
        )
        if missing_mandatory:
            raise ValueError(
                "Recommendation is missing one or more mandatory Phase 5/6 limitations"
            )

        if self.historical_non_current and not any(
            ("non-current" in lim.lower() or "superseded" in lim.lower())
            for lim in self.limitations
        ):
            raise ValueError(
                "historical_non_current=True requires an explicit non-current/superseded limitation notice"
            )

        has_diagnostic_fact = any(
            c.claim_kind == ClaimKind.DIAGNOSTIC_FACT for c in self.claims
        )
        has_non_grounded = any(
            c.validation_status != ClaimValidationStatus.GROUNDED for c in self.claims
        )
        all_unsupported = all(
            c.claim_kind == ClaimKind.UNSUPPORTED_CLAIM for c in self.claims
        )
        if has_non_grounded and self.validation_status == ClaimValidationStatus.GROUNDED:
            raise ValueError(
                "Recommendation containing UNSUPPORTED, CONTESTED_BY_CONTRADICTION, or PARTIALLY_GROUNDED claims cannot carry top-level validation_status=GROUNDED"
            )
        if all_unsupported and self.validation_status != ClaimValidationStatus.UNSUPPORTED:
            raise ValueError(
                "Recommendation with only UNSUPPORTED_CLAIM entries must carry validation_status=UNSUPPORTED"
            )
        if self.outcome_state == "WAITING_FOR_PHASE7":
            if not has_diagnostic_fact or not self.observed_current_evidence_refs:
                raise ValueError(
                    "WAITING_FOR_PHASE7 recommendation requires at least one DIAGNOSTIC_FACT and observed_current_evidence_refs"
                )
            if self.validation_status == ClaimValidationStatus.UNSUPPORTED:
                raise ValueError(
                    "WAITING_FOR_PHASE7 recommendation cannot carry validation_status=UNSUPPORTED"
                )
        return self


class Phase7InvestigationHandoffContract(Contract):
    """Detached immutable Phase 6 -> Phase 7 governance handoff (A-CT-08 / BLK-6.2-A1-01)."""

    schema_version: Literal["phase7-investigation-handoff/1.0"] = (
        "phase7-investigation-handoff/1.0"
    )
    handoff_id: CanonicalUUID
    handoff_fingerprint: Fingerprint
    semantic_identity: InvestigationSemanticIdentity
    thread_id: CanonicalUUID
    phase5_handoff_id: CanonicalUUID
    phase5_input_handoff_id: CanonicalUUID
    rca_policy_fingerprint: Fingerprint
    rca_executed_source_bundle_sha256: Fingerprint
    rca_code_revision: CodeRevision
    phase5_analysis_status: AnalysisStatus
    phase5_abstention_reason: DispositionReason | None = None
    recommendation: InvestigationRecommendationContract
    historical_non_current: StrictBool
    stale_against_latest_incident_revision: StrictBool
    superseded_by_analysis_id: CanonicalUUID | None = None
    supersession_reason: SupersessionReason | None = None
    upstream_confidence_method: Literal["HEURISTIC_UNCALIBRATED"] = (
        "HEURISTIC_UNCALIBRATED"
    )
    upstream_validation_status: Literal["EVIDENCE_CHECKED"] = "EVIDENCE_CHECKED"
    affected_scope_semantics: Literal["POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"] = (
        "POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"
    )
    risk_assessment_status: Literal["NOT_ASSESSED"] = "NOT_ASSESSED"
    approval_status: Literal["NOT_GRANTED"] = "NOT_GRANTED"
    execution_authority: Literal["NONE"] = "NONE"
    requires_phase7_governance: Literal[True] = True
    limitations: Annotated[
        tuple[BoundedSafeLimitation, ...], Field(min_length=5, max_length=32)
    ]
    exported_at_utc: UTC

    @field_validator("limitations")
    @classmethod
    def _unique_sorted_handoff_limitations(
        cls, values: tuple[BoundedSafeLimitation, ...]
    ) -> tuple[BoundedSafeLimitation, ...]:
        if len(values) != len(set(values)):
            raise ValueError("Phase 7 handoff limitations must be unique")
        return tuple(sorted(values))

    @model_validator(mode="after")
    def _check_phase7_handoff_invariants(self) -> Phase7InvestigationHandoffContract:
        if self.phase5_analysis_status not in _ELIGIBLE_PHASE5_HANDOFF_STATUSES:
            raise ValueError(
                f"Ineligible phase5_analysis_status: {self.phase5_analysis_status.value}"
            )
        if self.phase5_analysis_status == AnalysisStatus.COMPLETE:
            if self.phase5_abstention_reason is not None:
                raise ValueError(
                    "COMPLETE phase5_analysis_status requires phase5_abstention_reason=None"
                )
        elif self.phase5_analysis_status == AnalysisStatus.AMBIGUOUS:
            if self.phase5_abstention_reason != DispositionReason.TIE_OR_MARGIN:
                raise ValueError(
                    "AMBIGUOUS phase5_analysis_status requires phase5_abstention_reason=TIE_OR_MARGIN"
                )
        elif self.phase5_analysis_status == AnalysisStatus.INSUFFICIENT_CONTEXT:
            if self.phase5_abstention_reason not in _PHASE5_INSUFFICIENT_REASONS:
                raise ValueError(
                    "INSUFFICIENT_CONTEXT phase5_analysis_status requires a valid insufficient DispositionReason"
                )

        inv_id = derive_investigation_id(self.semantic_identity)
        expected_tid = derive_thread_id(self.semantic_identity.tenant_id, inv_id)
        if self.thread_id != expected_tid:
            raise ValueError("Phase 7 handoff thread_id mismatches semantic_identity")

        rec = self.recommendation
        if (
            rec.thread_id != self.thread_id
            or rec.investigation_id != inv_id
            or rec.tenant_id != self.semantic_identity.tenant_id
            or rec.environment != self.semantic_identity.environment
            or rec.incident_id != self.semantic_identity.incident_id
            or rec.incident_revision != self.semantic_identity.incident_revision
            or rec.analysis_id != self.semantic_identity.analysis_id
            or rec.historical_non_current != self.historical_non_current
            or rec.stale_against_latest_incident_revision
            != self.stale_against_latest_incident_revision
        ):
            raise ValueError(
                "Phase 7 handoff recommendation lineage or non-current flags mismatch semantic_identity/top-level"
            )

        if (self.superseded_by_analysis_id is None) != (
            self.supersession_reason is None
        ):
            raise ValueError(
                "superseded_by_analysis_id and supersession_reason must be paired null or non-null"
            )
        if self.superseded_by_analysis_id is not None:
            if self.superseded_by_analysis_id == self.semantic_identity.analysis_id:
                raise ValueError(
                    "superseded_by_analysis_id cannot equal semantic_identity.analysis_id"
                )
            if not self.historical_non_current:
                raise ValueError(
                    "Superseded Phase 7 handoff MUST set historical_non_current=True"
                )
        if self.historical_non_current and (
            self.superseded_by_analysis_id is None
            and not self.stale_against_latest_incident_revision
        ):
            raise ValueError(
                "historical_non_current=True requires supersession pins or stale_against_latest_incident_revision=True"
            )

        if self.semantic_identity.corpus_generation_id is None:
            if rec.historical_citations:
                raise ValueError(
                    "No-RAG semantic_identity (corpus_generation_id=None) forbids historical_citations in recommendation"
                )
        else:
            for cit in rec.historical_citations:
                if cit.corpus_generation_id != self.semantic_identity.corpus_generation_id:
                    raise ValueError(
                        "Recommendation historical_citation corpus_generation_id conflicts with semantic_identity.corpus_generation_id"
                    )

        required_lims = set(MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS) | set(
            rec.limitations
        )
        if not required_lims.issubset(set(self.limitations)):
            raise ValueError(
                "Phase 7 handoff limitations must retain all mandatory and recommendation limitations verbatim"
            )

        expected_fp = compute_phase7_handoff_fingerprint(self)
        if self.handoff_fingerprint != expected_fp:
            raise ValueError("Phase 7 handoff_fingerprint mismatch")
        expected_hid = derive_phase7_handoff_id(self.handoff_fingerprint)
        if self.handoff_id != expected_hid:
            raise ValueError("Phase 7 handoff_id mismatch")
        return self


# ============================================================================
# CANONICAL BOUNDED CODECS (A-CT-09)
# ============================================================================


def compute_phase7_handoff_fingerprint(
    handoff: Phase7InvestigationHandoffContract,
) -> str:
    """Compute canonical SHA-256 over Phase 7 handoff excluding handoff_id & handoff_fingerprint."""
    if type(handoff) is not Phase7InvestigationHandoffContract:
        raise Phase6IdentityError("Strict Phase7InvestigationHandoffContract required")
    payload = handoff.model_dump(mode="json")
    projection = {
        k: v
        for k, v in payload.items()
        if k not in ("handoff_id", "handoff_fingerprint")
    }
    return hashlib.sha256(
        _canonical_bytes(projection, MAX_PHASE7_HANDOFF_BYTES)
    ).hexdigest()


def derive_phase7_handoff_id(handoff_fingerprint: str) -> UUID:
    """Derive deterministic UUIDv5 under PHASE7_HANDOFF_NAMESPACE from 64-hex fingerprint."""
    if (
        type(handoff_fingerprint) is not str  # noqa: E721
        or re.fullmatch(r"[0-9a-f]{64}", handoff_fingerprint) is None
    ):
        raise Phase6IdentityError("64-char lowercase hex handoff_fingerprint required")
    return uuid5(PHASE7_HANDOFF_NAMESPACE, handoff_fingerprint)


AT = TypeVar("AT", bound=Contract)

_SENTINEL_CONTRACT_TYPES: frozenset[type[Contract]] = frozenset(
    {
        InvestigationRecommendationContract,
        Phase7InvestigationHandoffContract,
    }
)

_AGENT_LIMITS: dict[type[Contract], int] = {
    TrustedPhase6Principal: MAX_IDENTITY_BYTES,
    InvestigationSemanticIdentity: MAX_IDENTITY_BYTES,
    ThreadIdentity: MAX_IDENTITY_BYTES,
    InvestigationRequestIdentity: MAX_IDENTITY_BYTES,
    InvestigationDeliveryIdentity: MAX_IDENTITY_BYTES,
    LLMTokenUsageContract: 4096,
    ExecutionAttemptIdentity: MAX_IDENTITY_BYTES,
    StartInvestigationRequest: MAX_REQUEST_BYTES,
    ReinvestigateRequest: MAX_REQUEST_BYTES,
    ToolCallRequestContract: MAX_TOOL_REQUEST_BYTES,
    ToolEvidenceValueContract: 8192,
    ToolCallResultContract: MAX_TOOL_RESULT_BYTES,
    InvestigationCheckpointContract: MAX_CHECKPOINT_BYTES,
    InvestigationMessageContract: MAX_MESSAGE_BYTES,
    AgentEventProjectionContract: MAX_EVENT_BYTES,
    GroundedClaimContract: 65_536,
    AlternativeHypothesisNote: 32_768,
    InvestigationRecommendationContract: MAX_RECOMMENDATION_BYTES,
    Phase7InvestigationHandoffContract: MAX_PHASE7_HANDOFF_BYTES,
}


def serialize_agent_contract(value: Contract) -> bytes:
    """Revalidate Python types, forged instances, and security boundaries under an owned decimal context."""
    try:
        cls = type(value)
        if cls not in _AGENT_LIMITS:
            raise ValueError("Unsupported Phase 6 agent contract type")
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            fresh = _fresh(value, cls)
            payload = fresh.model_dump(mode="json")
            _assert_no_forbidden_wire_keys(
                payload, allow_top_level_sentinels=(cls in _SENTINEL_CONTRACT_TYPES)
            )
            return _canonical_bytes(payload, _AGENT_LIMITS[cls])
    except BlastRadiusLimitError as exc:
        raise Phase6LimitError("Phase 6 agent payload exceeds byte ceiling") from exc
    except (Phase6LimitError, Phase6AuthorityBoundaryError):
        raise
    except Exception as exc:
        raise Phase6SerializationError("Invalid Phase 6 agent contract") from exc


def deserialize_agent_contract(raw: bytes, cls: type[AT]) -> AT:
    """Decode strict canonical UTF-8 JSON under an owned decimal context without external I/O."""
    try:
        if cls not in _AGENT_LIMITS or type(raw) is not bytes:  # noqa: E721
            raise ValueError("Unsupported Phase 6 agent wire type")
        with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()):
            payload = _decode_object(raw, _AGENT_LIMITS[cls])
            _assert_no_forbidden_wire_keys(
                payload, allow_top_level_sentinels=(cls in _SENTINEL_CONTRACT_TYPES)
            )
            model = cls.model_validate_json(
                _canonical_bytes(payload, _AGENT_LIMITS[cls])
            )
            serialize_agent_contract(model)
            return model
    except BlastRadiusLimitError as exc:
        raise Phase6LimitError("Phase 6 agent payload exceeds byte ceiling") from exc
    except (Phase6LimitError, Phase6AuthorityBoundaryError):
        raise
    except Exception as exc:
        raise Phase6SerializationError("Invalid Phase 6 agent wire payload") from exc


def project_agent_contract(value: Contract) -> dict[str, Any]:
    """Produce a detached canonical full-field JSON projection dict after strict revalidation."""
    raw = serialize_agent_contract(value)
    projected: dict[str, Any] = json.loads(raw.decode("utf-8"))
    return projected
