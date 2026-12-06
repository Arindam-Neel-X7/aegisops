"""Immutable explanation contracts, bounded codecs, E1 builder, and H1 validation.

Decoding is not evidence authentication. The public E1 builder and H1 validators
own fresh native inputs, check projected-text safety, verify caller-owned source
pins, invoke approved Task 5.7 ranking binding once, reconcile every retained
reference, observed value, unit, path, score, confidence, and deterministic claim,
and derive matching machine-readable and human-readable projections from the same
validated facts.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from decimal import Decimal
from types import MappingProxyType
from typing import Annotated, Any, Literal, Self, TypeVar
from uuid import UUID

from pydantic import (
    Field,
    StringConstraints,
    TypeAdapter,
    field_validator,
    model_validator,
)

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _canonical_bytes,
    _decode_object,
    _fresh,
)
from app.rca.candidates import (
    MAX_CANDIDATE_GENERATION_BYTES,
    CandidateGenerationResult,
)
from app.rca.config import CauseCategory, RCAPolicyConfig, contains_unsafe_rca_text
from app.rca.context import RCAContextAssemblyResult
from app.rca.errors import RCAContractError, RCALimitError
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    MAX_CONTEXT_BYTES,
    MAX_INPUT_BYTES,
    AnalysisStatus,
    CandidateCause,
    Confidence,
    Contract,
    DispositionReason,
    EvidenceItem,
    ExecutionPins,
    FailureCode,
    Fingerprint,
    RCAFailure,
    RCAHypothesis,
    RCAInput,
    RCAInputReference,
    RCAPath,
    Score,
    Text,
)
from app.rca.ranking import (
    RCARankingError,
    RCARankingLimitError,
    RankingDecision,
    validate_ranking_binding,
)
from app.rca.scoring import CandidateScoreLedger

TEMPLATE_VERSION: Literal["rca-explanation-template/1.0"] = (
    "rca-explanation-template/1.0"
)
TEMPLATE_CATALOG_FINGERPRINT: Literal[
    "376e2249b0c21a9b9459d8992eff067857653d8c9b4a2335fb2a3c66953f0186"
] = "376e2249b0c21a9b9459d8992eff067857653d8c9b4a2335fb2a3c66953f0186"
MAX_EXPLANATION_PINS_BYTES = 65536
MAX_NARRATIVE_CHARS = 512
MAX_HUMAN_LINES = 32768
MAX_HUMAN_LINE_CHARS = 1024
MAX_HYPOTHESIS_AFFECTED_SERVICES = 512
MAX_HYPOTHESIS_EVIDENCE = 256
MAX_HYPOTHESIS_PATHS = 128
MAX_RESULT_EVIDENCE_RECORDS = 1000

_CAUSE_LABELS: Mapping[CauseCategory, str] = MappingProxyType(
    {
        CauseCategory.CPU_SATURATION: "CPU saturation",
        CauseCategory.MEMORY_EXHAUSTION: "memory exhaustion",
        CauseCategory.CONNECTION_EXHAUSTION: "connection exhaustion",
        CauseCategory.DEPENDENCY_LATENCY: "dependency latency",
        CauseCategory.DEPENDENCY_FAILURE: "dependency failure",
        CauseCategory.ERROR_RATE_SPIKE: "error-rate increase",
        CauseCategory.TRAFFIC_SURGE: "traffic surge",
        CauseCategory.BAD_DEPLOYMENT_CONFIG: "deployment or configuration change",
        CauseCategory.UNKNOWN_CAUSE: "unresolved cause",
    }
)
_ROOT_CAUSE_TEMPLATE = "Hypothesis: {label} at service {service_id}."
_EXPLANATION_TEMPLATE = (
    "Heuristic support {score}/100; uncalibrated confidence {confidence}. "
    "Direct evidence {direct}; counterevidence {counter}; dependency paths {paths}. "
    "Potential service scope {services}; causality unproven. "
    "Status {status}; reason {reason}. "
    "Signal attribution unavailable; see retained references and limitations."
)
_ABSTENTION_TEMPLATE = (
    "No accepted cause: {reason}. Status {status}; {retained} candidates retained "
    "and {displayed} displayed. Heuristic confidence is not proof. "
    "Signal attribution unavailable; see retained limitations."
)
_HUMAN_RULE_TEXT = (
    "Sorted JSON-pointer scalar leaves of the complete validated ExplanationResult. "
    'Each line is pointer + " = " + canonical JSON scalar; empty objects/arrays '
    "emit {} or []; lists retain semantic order. Escape pointer components ~ as ~0 "
    "and / as ~1. No Markdown/HTML or executable interpretation."
)
TEMPLATE_CATALOG: Mapping[str, Any] = MappingProxyType(
    {
        "template_version": TEMPLATE_VERSION,
        "labels": MappingProxyType(
            {category.value: label for category, label in _CAUSE_LABELS.items()}
        ),
        "root_cause": _ROOT_CAUSE_TEMPLATE,
        "explanation": _EXPLANATION_TEMPLATE,
        "abstention": _ABSTENTION_TEMPLATE,
        "signal_attribution_reason": "NO_RETAINED_EVIDENCE_SIGNAL_LINK",
        "affected_scope_semantics": "POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT",
        "human_rule": _HUMAN_RULE_TEXT,
        "max_narrative_chars": MAX_NARRATIVE_CHARS,
        "max_human_line_chars": MAX_HUMAN_LINE_CHARS,
        "max_human_lines": MAX_HUMAN_LINES,
    }
)
_SCORE_ADAPTER = TypeAdapter(Score)
_CONFIDENCE_ADAPTER = TypeAdapter(Confidence)

ExplanationReason = Literal[
    "INVALID_CONTRACT",
    "SOURCE_PIN_MISMATCH",
    "EXECUTION_PIN_MISMATCH",
    "TOPOLOGY_PIN_MISMATCH",
    "REFERENCE_MISMATCH",
    "CLAIM_MISMATCH",
    "UNSAFE_PROJECTION",
    "LIMIT_EXCEEDED",
    "INTERNAL_FAILURE",
    "SOURCE_BINDING_FAILURE",
    "UPSTREAM_FAILURE",
]
_REASON_CODES: dict[ExplanationReason, FailureCode] = {
    "INVALID_CONTRACT": FailureCode.INVALID_HANDOFF,
    "SOURCE_PIN_MISMATCH": FailureCode.INVALID_HANDOFF,
    "EXECUTION_PIN_MISMATCH": FailureCode.EXECUTION_PIN_MISMATCH,
    "TOPOLOGY_PIN_MISMATCH": FailureCode.TOPOLOGY_MISMATCH,
    "REFERENCE_MISMATCH": FailureCode.INVALID_HANDOFF,
    "CLAIM_MISMATCH": FailureCode.INVALID_HANDOFF,
    "UNSAFE_PROJECTION": FailureCode.INVALID_HANDOFF,
    "LIMIT_EXCEEDED": FailureCode.LIMIT_EXCEEDED,
    "INTERNAL_FAILURE": FailureCode.INVALID_HANDOFF,
    "SOURCE_BINDING_FAILURE": FailureCode.INVALID_HANDOFF,
    "UPSTREAM_FAILURE": FailureCode.SCORING_FAILURE,
}


class RCAExplanationError(RCAContractError):
    """Closed typed reason; no caller-supplied diagnostic or exception retained."""

    _reason: ExplanationReason
    _failure: RCAFailure

    def __init__(self, reason: ExplanationReason) -> None:
        if (
            type(reason) is not str  # noqa: E721
            or reason not in _REASON_CODES
            or reason == "LIMIT_EXCEEDED"
        ):
            raise ValueError("Invalid explanation error reason")
        super().__init__("Explanation validation failed")
        self._reason = reason
        self._failure = RCAFailure(
            stage="HANDOFF", code=_REASON_CODES[reason], recoverable=False
        )

    @property
    def reason(self) -> ExplanationReason:
        return self._reason

    @property
    def failure(self) -> RCAFailure:
        return self._failure


class RCAExplanationLimitError(RCALimitError):
    _failure: RCAFailure

    def __init__(self) -> None:
        super().__init__("Explanation byte limit exceeded")
        self._failure = RCAFailure(
            stage="HANDOFF", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
        )

    @property
    def reason(self) -> Literal["LIMIT_EXCEEDED"]:
        return "LIMIT_EXCEEDED"

    @property
    def failure(self) -> RCAFailure:
        return self._failure


class ExplanationSourcePins(Contract):
    """Expected authority supplied independently by the owning caller."""

    schema_version: Literal["rca-explanation-pins/1.0"] = "rca-explanation-pins/1.0"
    input: RCAInput
    admitted_context_fingerprint: Fingerprint
    context_fingerprint: Fingerprint
    generation_fingerprint: Fingerprint
    ranking_fingerprint: Fingerprint


class HypothesisTrace(Contract):
    candidate: CandidateCause
    score_ledger: CandidateScoreLedger
    affected_scope_semantics: Literal["POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"] = (
        "POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"
    )
    signal_attribution_reason: Literal["NO_RETAINED_EVIDENCE_SIGNAL_LINK"] = (
        "NO_RETAINED_EVIDENCE_SIGNAL_LINK"
    )


class ExplanationResult(Contract):
    schema_version: Literal["rca-explanation-result/1.0"] = "rca-explanation-result/1.0"
    template_version: Literal["rca-explanation-template/1.0"] = TEMPLATE_VERSION
    template_catalog_fingerprint: Literal[
        "376e2249b0c21a9b9459d8992eff067857653d8c9b4a2335fb2a3c66953f0186"
    ] = TEMPLATE_CATALOG_FINGERPRINT
    pins: ExplanationSourcePins
    ranking: RankingDecision
    hypotheses: Annotated[tuple[RCAHypothesis, ...], Field(max_length=3)]
    traces: Annotated[tuple[HypothesisTrace, ...], Field(max_length=3)]
    evidence_records: Annotated[tuple[EvidenceItem, ...], Field(max_length=1000)]
    abstention_explanation: Text | None
    result_fingerprint: Fingerprint

    @model_validator(mode="after")
    def _local_shape(self) -> Self:
        # Only local set shape and checksum: correspondence to ranking/context
        # belongs to H1, including rank prefix, role attribution and prose.
        for values in (self.hypotheses, self.traces):
            ids = [
                h.candidate_id
                if isinstance(h, RCAHypothesis)
                else h.candidate.candidate_id
                for h in values
            ]
            if len(ids) != len(set(ids)):
                raise ValueError("Duplicate explanation candidate")
        ranks = [h.rank for h in self.hypotheses]
        if len(ranks) != len(set(ranks)):
            raise ValueError("Duplicate hypothesis rank")
        evidence_ids = [str(e.evidence_id) for e in self.evidence_records]
        if evidence_ids != sorted(set(evidence_ids)):
            raise ValueError("Evidence records require sorted distinct IDs")
        payload = self.model_dump(mode="json", exclude={"result_fingerprint"})
        expected = hashlib.sha256(_canonical_bytes(payload, MAX_ANALYSIS_BYTES))
        if self.result_fingerprint != expected.hexdigest():
            raise ValueError("Explanation fingerprint mismatch")
        return self


HumanLine = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=MAX_HUMAN_LINE_CHARS),
]
_POINTER = re.compile(r"(?:/(?:[^~\s]|~[01])*)+\Z")


class HumanExplanationProjection(Contract):
    schema_version: Literal["rca-explanation-human/1.0"] = "rca-explanation-human/1.0"
    result_fingerprint: Fingerprint
    lines: Annotated[tuple[HumanLine, ...], Field(max_length=MAX_HUMAN_LINES)]

    @field_validator("lines")
    @classmethod
    def _line_grammar(cls, lines: tuple[str, ...]) -> tuple[str, ...]:
        pointers = set()
        for line in lines:
            if (
                line != line.strip()
                or len(line.splitlines()) != 1
                or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in line)
            ):
                raise ValueError("Human line must be unpadded single-line text")
            pointer, separator, raw = line.partition(" = ")
            if (
                separator != " = "
                or _POINTER.fullmatch(pointer) is None
                or pointer in pointers
            ):
                raise ValueError("Invalid or duplicate human pointer")
            # The existing bounded JSON reader rejects duplicate/nonfinite
            # values. Wrap the leaf without accepting arbitrary nested objects.
            leaf = _decode_object(b'{"v":' + raw.encode("utf-8") + b"}", 8192)["v"]
            if isinstance(leaf, (dict, list)) and leaf:
                raise ValueError("A human line must describe one leaf")
            if _canonical_bytes(leaf, 8192).decode("utf-8") != raw:
                raise ValueError("Human leaf must use canonical JSON")
            pointers.add(pointer)
        return lines


_T = TypeVar("_T", bound=Contract)
_LIMITS: dict[type[Contract], int] = {
    ExplanationSourcePins: MAX_EXPLANATION_PINS_BYTES,
    HypothesisTrace: MAX_ANALYSIS_BYTES,
    ExplanationResult: MAX_ANALYSIS_BYTES,
    HumanExplanationProjection: MAX_ANALYSIS_BYTES,
}


def serialize_explanation_contract(value: Contract) -> bytes:
    """Fresh exact native structure and bounded canonical bytes, not authority."""
    try:
        cls = type(value)
        if cls not in _LIMITS:
            raise ValueError("Unsupported explanation contract")
        owned = _fresh(value, cls)
        return _canonical_bytes(owned.model_dump(mode="json"), _LIMITS[cls])
    except (BlastRadiusLimitError, RCALimitError):
        raise RCAExplanationLimitError() from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise RCAExplanationError("INVALID_CONTRACT") from None
    except Exception:
        raise RCAExplanationError("INTERNAL_FAILURE") from None


def deserialize_explanation_contract(raw: bytes, cls: type[_T]) -> _T:
    """Structural admission only; never authenticate sources or explanation claims."""
    try:
        if cls not in _LIMITS or type(raw) is not bytes:  # noqa: E721
            raise ValueError("Exact bytes and declared explanation type required")
        payload = _decode_object(raw, _LIMITS[cls])
        owned = cls.model_validate_json(_canonical_bytes(payload, _LIMITS[cls]))
        serialize_explanation_contract(owned)
        return owned
    except (RCAExplanationError, RCAExplanationLimitError):
        raise
    except (BlastRadiusLimitError, RCALimitError):
        raise RCAExplanationLimitError() from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise RCAExplanationError("INVALID_CONTRACT") from None
    except Exception:
        raise RCAExplanationError("INTERNAL_FAILURE") from None


def _template_catalog_payload() -> dict[str, Any]:
    return {
        "template_version": TEMPLATE_VERSION,
        "labels": {category.value: label for category, label in _CAUSE_LABELS.items()},
        "root_cause": _ROOT_CAUSE_TEMPLATE,
        "explanation": _EXPLANATION_TEMPLATE,
        "abstention": _ABSTENTION_TEMPLATE,
        "signal_attribution_reason": "NO_RETAINED_EVIDENCE_SIGNAL_LINK",
        "affected_scope_semantics": "POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT",
        "human_rule": _HUMAN_RULE_TEXT,
        "max_narrative_chars": MAX_NARRATIVE_CHARS,
        "max_human_line_chars": MAX_HUMAN_LINE_CHARS,
        "max_human_lines": MAX_HUMAN_LINES,
    }


def _require_safe_projected_string(value: str) -> None:
    if type(value) is not str:  # noqa: E721
        raise RCAExplanationError("INVALID_CONTRACT")
    if contains_unsafe_rca_text(value) is not None:
        raise RCAExplanationError("UNSAFE_PROJECTION")


def _require_safe_narrative(value: str) -> str:
    if type(value) is not str or not 1 <= len(value) <= MAX_NARRATIVE_CHARS:  # noqa: E721
        raise RCAExplanationError("INVALID_CONTRACT")
    if contains_unsafe_rca_text(value) is not None:
        raise RCAExplanationError("UNSAFE_PROJECTION")
    return value


def _check_execution_text_safety(execution: ExecutionPins) -> None:
    for text in (
        execution.policy_version,
        execution.algorithm_version,
        execution.code_revision,
    ):
        _require_safe_projected_string(text)


def _check_input_text_safety(rca_input: RCAInput) -> None:
    for text in (
        rca_input.source.environment,
        rca_input.source.topology.topology_version,
    ):
        _require_safe_projected_string(text)
    _check_execution_text_safety(rca_input.execution)


def _check_evidence_item_text_safety(item: EvidenceItem) -> None:
    _require_safe_projected_string(item.environment)
    _require_safe_projected_string(item.provider)
    _require_safe_projected_string(item.source_version)
    _require_safe_projected_string(item.source_record_id)
    _require_safe_projected_string(item.category)
    if item.unit is not None:
        _require_safe_projected_string(item.unit)


def _check_projected_text_safety(
    *,
    expected: ExplanationSourcePins,
    assembly: RCAContextAssemblyResult,
    generation: CandidateGenerationResult,
    ranking: RankingDecision,
) -> None:
    """Reject unsafe free source strings using inherited RED-01..RED-08 rules."""
    _check_input_text_safety(expected.input)
    _check_input_text_safety(assembly.admitted.rca_input)
    _check_execution_text_safety(ranking.scoring_result.execution)
    for provider in assembly.context.providers:
        _require_safe_projected_string(provider.provider)
    for item in assembly.context.evidence:
        _check_evidence_item_text_safety(item)
    for candidate in generation.candidates:
        _require_safe_projected_string(candidate.category)
        for assumption in candidate.unresolved_assumptions:
            _require_safe_projected_string(assumption)
    for limitation in ranking.scoring_result.context_limitations:
        _require_safe_projected_string(limitation.key)
        if type(limitation.reference_id) is str:  # noqa: E721
            _require_safe_projected_string(limitation.reference_id)
    for ledger in ranking.scoring_result.candidate_ledgers:
        for disposition in ledger.assumption_dispositions:
            _require_safe_projected_string(disposition.key)


def _check_result_text_safety(result: ExplanationResult) -> None:
    """Reject unsafe free projected strings in a candidate ExplanationResult."""
    _check_input_text_safety(result.pins.input)
    for item in result.evidence_records:
        _check_evidence_item_text_safety(item)
    for trace in result.traces:
        _require_safe_projected_string(trace.candidate.category)
        for assumption in trace.candidate.unresolved_assumptions:
            _require_safe_projected_string(assumption)
        for disposition in trace.score_ledger.assumption_dispositions:
            _require_safe_projected_string(disposition.key)
    for hypothesis in result.hypotheses:
        _require_safe_narrative(hypothesis.root_cause)
        _require_safe_narrative(hypothesis.explanation)
    if result.abstention_explanation is not None:
        _require_safe_narrative(result.abstention_explanation)


def _render_root_cause(*, category: CauseCategory, service_id: UUID) -> str:
    """Render bounded hypothesis root-cause line from the closed category catalog."""
    if type(category) is not CauseCategory or type(service_id) is not UUID:
        raise RCAExplanationError("INVALID_CONTRACT")
    label = _CAUSE_LABELS.get(category)
    if label is None:
        raise RCAExplanationError("INVALID_CONTRACT")
    return _require_safe_narrative(
        _ROOT_CAUSE_TEMPLATE.format(label=label, service_id=str(service_id))
    )


def _render_explanation(
    *,
    score: Decimal,
    confidence: Decimal,
    direct_count: int,
    counter_count: int,
    path_count: int,
    service_count: int,
    status: AnalysisStatus,
    reason: DispositionReason | None,
) -> str:
    """Render deterministic hypothesis narrative without causal-proof language."""
    if type(score) is not Decimal or type(confidence) is not Decimal:
        raise RCAExplanationError("INVALID_CONTRACT")
    try:
        valid_score = _SCORE_ADAPTER.validate_python(score)
        valid_confidence = _CONFIDENCE_ADAPTER.validate_python(confidence)
    except ValueError:
        raise RCAExplanationError("INVALID_CONTRACT") from None
    if (
        type(direct_count) is not int  # noqa: E721
        or type(counter_count) is not int  # noqa: E721
        or type(path_count) is not int  # noqa: E721
        or type(service_count) is not int  # noqa: E721
        or direct_count < 0
        or counter_count < 0
        or path_count < 0
        or service_count < 1
    ):
        raise RCAExplanationError("INVALID_CONTRACT")
    if type(status) is not AnalysisStatus or status == AnalysisStatus.SUPERSEDED:
        raise RCAExplanationError("INVALID_CONTRACT")
    if reason is not None and (
        type(reason) is not DispositionReason or reason == DispositionReason.SUPERSEDED
    ):
        raise RCAExplanationError("INVALID_CONTRACT")
    if (status == AnalysisStatus.COMPLETE) != (reason is None):
        raise RCAExplanationError("INVALID_CONTRACT")
    reason_text = reason.value if reason is not None else "NONE"
    return _require_safe_narrative(
        _EXPLANATION_TEMPLATE.format(
            score=format(valid_score, ".2f"),
            confidence=format(valid_confidence, ".4f"),
            direct=direct_count,
            counter=counter_count,
            paths=path_count,
            services=service_count,
            status=status.value,
            reason=reason_text,
        )
    )


def _render_abstention(
    *,
    status: AnalysisStatus,
    reason: DispositionReason | None,
    retained_count: int,
    displayed_count: int,
) -> str | None:
    """Render deterministic abstention prose for every non-COMPLETE ranking."""
    if type(status) is not AnalysisStatus or status == AnalysisStatus.SUPERSEDED:
        raise RCAExplanationError("INVALID_CONTRACT")
    if reason is not None and (
        type(reason) is not DispositionReason or reason == DispositionReason.SUPERSEDED
    ):
        raise RCAExplanationError("INVALID_CONTRACT")
    if (
        type(retained_count) is not int  # noqa: E721
        or type(displayed_count) is not int  # noqa: E721
        or retained_count < 0
        or displayed_count < 0
        or displayed_count > retained_count
    ):
        raise RCAExplanationError("INVALID_CONTRACT")
    if status == AnalysisStatus.COMPLETE:
        if reason is not None:
            raise RCAExplanationError("INVALID_CONTRACT")
        return None
    if reason is None:
        raise RCAExplanationError("INVALID_CONTRACT")
    return _require_safe_narrative(
        _ABSTENTION_TEMPLATE.format(
            reason=reason.value,
            status=status.value,
            retained=retained_count,
            displayed=displayed_count,
        )
    )


def _affected_service_ids(
    *,
    candidate_service_id: UUID,
    covered_member_ids: tuple[UUID, ...],
    graph_available: bool,
) -> tuple[UUID, ...]:
    """Compute potential service scope without dropping members or claiming impact."""
    if (
        type(candidate_service_id) is not UUID
        or type(covered_member_ids) is not tuple
        or type(graph_available) is not bool  # noqa: E721
        or any(type(mid) is not UUID for mid in covered_member_ids)
    ):
        raise RCAExplanationError("INVALID_CONTRACT")
    if not graph_available:
        if covered_member_ids:
            raise RCAExplanationError("INVALID_CONTRACT")
        return (candidate_service_id,)
    unique = tuple(sorted({candidate_service_id, *covered_member_ids}, key=str))
    if len(unique) > MAX_HYPOTHESIS_AFFECTED_SERVICES:
        raise RCAExplanationLimitError()
    return unique


def _hypothesis_evidence_ids(
    *,
    supporting: tuple[UUID, ...],
    contradictory: tuple[UUID, ...],
) -> tuple[UUID, ...]:
    """Return sorted unique candidate evidence union; reject overflow without truncation."""
    if (
        type(supporting) is not tuple
        or type(contradictory) is not tuple
        or any(type(eid) is not UUID for eid in supporting)
        or any(type(eid) is not UUID for eid in contradictory)
    ):
        raise RCAExplanationError("INVALID_CONTRACT")
    support_set = set(supporting)
    contradictory_set = set(contradictory)
    if support_set & contradictory_set:
        raise RCAExplanationError("INVALID_CONTRACT")
    unique = tuple(sorted(support_set | contradictory_set, key=str))
    if len(unique) > MAX_HYPOTHESIS_EVIDENCE:
        raise RCAExplanationLimitError()
    return unique


def _hypothesis_topology_paths(paths: tuple[RCAPath, ...]) -> tuple[RCAPath, ...]:
    """Preserve exact candidate topology paths; reject overflow without dropping paths."""
    if type(paths) is not tuple or any(type(p) is not RCAPath for p in paths):
        raise RCAExplanationError("INVALID_CONTRACT")
    if len(paths) > MAX_HYPOTHESIS_PATHS:
        raise RCAExplanationLimitError()
    return tuple(_fresh(path, RCAPath) for path in paths)


def _topology_pins_differ(
    actual_source: RCAInputReference,
    expected_source: RCAInputReference,
) -> bool:
    return (
        actual_source.topology != expected_source.topology
        or actual_source.topology_context_fingerprint
        != expected_source.topology_context_fingerprint
        or actual_source.topology_truncated != expected_source.topology_truncated
        or actual_source.topology_truncation_reasons
        != expected_source.topology_truncation_reasons
    )


def _verify_source_pins(
    *,
    ranking: RankingDecision,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
    expected: ExplanationSourcePins,
    result_pins: ExplanationSourcePins | None = None,
) -> None:
    """Authenticate caller-owned execution, topology, and artifact pins."""
    actual_input = assembly.admitted.rca_input
    expected_input = expected.input
    if (
        actual_input.execution != expected_input.execution
        or ranking.scoring_result.execution != expected_input.execution
        or (
            result_pins is not None
            and result_pins.input.execution != expected_input.execution
        )
    ):
        raise RCAExplanationError("EXECUTION_PIN_MISMATCH")
    actual_source = actual_input.source
    expected_source = expected_input.source
    if _topology_pins_differ(actual_source, expected_source) or (
        result_pins is not None
        and _topology_pins_differ(result_pins.input.source, expected_source)
    ):
        raise RCAExplanationError("TOPOLOGY_PIN_MISMATCH")
    if (
        actual_source != expected_source
        or assembly.admitted.admitted_context_fingerprint
        != expected.admitted_context_fingerprint
        or assembly.context.context_fingerprint != expected.context_fingerprint
        or generation.generation_fingerprint != expected.generation_fingerprint
        or ranking.decision_fingerprint != expected.ranking_fingerprint
        or (result_pins is not None and result_pins != expected)
    ):
        raise RCAExplanationError("SOURCE_PIN_MISMATCH")


def _authenticate_ranking(
    *,
    ranking: RankingDecision,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
) -> RankingDecision:
    """Invoke approved Task 5.7 ranking source validation once with typed error mapping."""
    try:
        return validate_ranking_binding(
            result=ranking, generation=generation, assembly=assembly
        )
    except RCARankingLimitError:
        raise RCAExplanationLimitError() from None
    except RCARankingError as exc:
        if exc.failure.code == FailureCode.LIMIT_EXCEEDED:
            raise RCAExplanationLimitError() from None
        if exc.failure.code == FailureCode.SCORING_FAILURE:
            raise RCAExplanationError("UPSTREAM_FAILURE") from None
        raise RCAExplanationError("SOURCE_BINDING_FAILURE") from None


def _build_explanation_result_from_owned(
    *,
    ranking: RankingDecision,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
    expected: ExplanationSourcePins,
) -> ExplanationResult:
    """Derive complete ExplanationResult from already-owned, authenticated sources."""
    if (
        ranking.status == AnalysisStatus.SUPERSEDED
        or ranking.reason == DispositionReason.SUPERSEDED
    ):
        raise RCAExplanationError("INVALID_CONTRACT")
    policy = assembly.admitted.policy
    result_limit = min(policy.limits.max_analysis_bytes, MAX_ANALYSIS_BYTES)
    candidates_by_id = {c.candidate_id: c for c in generation.candidates}
    ledgers_by_id = {
        ledger.candidate_id: ledger
        for ledger in ranking.scoring_result.candidate_ledgers
    }
    evidence_by_id = {item.evidence_id: item for item in assembly.context.evidence}
    displayed_rows = ranking.ranked_candidates[: len(ranking.displayed_candidate_ids)]
    if (
        tuple(row.candidate_id for row in displayed_rows)
        != ranking.displayed_candidate_ids
    ):
        raise RCAExplanationError("REFERENCE_MISMATCH")

    hypotheses_list: list[RCAHypothesis] = []
    traces_list: list[HypothesisTrace] = []
    referenced_evidence_ids: set[UUID] = set()
    for ranked in displayed_rows:
        candidate = candidates_by_id.get(ranked.candidate_id)
        ledger = ledgers_by_id.get(ranked.candidate_id)
        if candidate is None or ledger is None:
            raise RCAExplanationError("REFERENCE_MISMATCH")
        affected_services = _affected_service_ids(
            candidate_service_id=candidate.service_id,
            covered_member_ids=tuple(
                member.member_service_id
                for member in ledger.graph_coverage.covered_members
            ),
            graph_available=ledger.graph_coverage.available,
        )
        evidence_ids = _hypothesis_evidence_ids(
            supporting=candidate.supporting_evidence,
            contradictory=candidate.contradictory_evidence,
        )
        paths = _hypothesis_topology_paths(candidate.topology_paths)
        root_cause = _render_root_cause(
            category=ranked.category, service_id=candidate.service_id
        )
        explanation_text = _render_explanation(
            score=ranked.score,
            confidence=ranked.confidence,
            direct_count=len(ranked.direct_support_ids),
            counter_count=len(ranked.contradictory_evidence_ids),
            path_count=len(paths),
            service_count=len(affected_services),
            status=ranking.status,
            reason=ranking.reason,
        )
        hypotheses_list.append(
            RCAHypothesis(
                schema_version="rca-hypothesis/1.0",
                rank=ranked.rank,
                candidate_id=ranked.candidate_id,
                root_cause=root_cause,
                confidence=ranked.confidence,
                confidence_semantics=ranking.method.confidence_semantics,
                affected_services=affected_services,
                evidence=evidence_ids,
                supporting_signals=(),
                contradictory_signals=(),
                topology_path=paths,
                explanation=explanation_text,
                validation_status=ranking.method.validation_status,
            )
        )
        traces_list.append(
            HypothesisTrace(
                candidate=candidate,
                score_ledger=ledger,
                affected_scope_semantics="POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT",
                signal_attribution_reason="NO_RETAINED_EVIDENCE_SIGNAL_LINK",
            )
        )
        referenced_evidence_ids.update(evidence_ids)

    missing_evidence = referenced_evidence_ids - set(evidence_by_id)
    if missing_evidence:
        raise RCAExplanationError("REFERENCE_MISMATCH")
    evidence_records = tuple(
        evidence_by_id[eid] for eid in sorted(referenced_evidence_ids, key=str)
    )
    if len(evidence_records) > MAX_RESULT_EVIDENCE_RECORDS:
        raise RCAExplanationLimitError()

    hypotheses = tuple(hypotheses_list)
    traces = tuple(traces_list)
    abstention_explanation = _render_abstention(
        status=ranking.status,
        reason=ranking.reason,
        retained_count=len(ranking.ranked_candidates),
        displayed_count=len(hypotheses),
    )

    provisional = ExplanationResult.model_construct(
        schema_version="rca-explanation-result/1.0",
        template_version=TEMPLATE_VERSION,
        template_catalog_fingerprint=TEMPLATE_CATALOG_FINGERPRINT,
        pins=expected,
        ranking=ranking,
        hypotheses=hypotheses,
        traces=traces,
        evidence_records=evidence_records,
        abstention_explanation=abstention_explanation,
        result_fingerprint="0" * 64,
    )
    payload_without_fp = provisional.model_dump(
        mode="json", exclude={"result_fingerprint"}
    )
    fingerprint = hashlib.sha256(
        _canonical_bytes(payload_without_fp, result_limit)
    ).hexdigest()
    full_payload = dict(payload_without_fp, result_fingerprint=fingerprint)
    _canonical_bytes(full_payload, result_limit)
    result = _fresh(
        ExplanationResult.model_construct(
            schema_version="rca-explanation-result/1.0",
            template_version=TEMPLATE_VERSION,
            template_catalog_fingerprint=TEMPLATE_CATALOG_FINGERPRINT,
            pins=expected,
            ranking=ranking,
            hypotheses=hypotheses,
            traces=traces,
            evidence_records=evidence_records,
            abstention_explanation=abstention_explanation,
            result_fingerprint=fingerprint,
        ),
        ExplanationResult,
    )
    _canonical_bytes(result.model_dump(mode="json"), result_limit)
    return result


def build_hypothesis_explanations(
    *,
    ranking: RankingDecision,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
    expected: ExplanationSourcePins,
) -> ExplanationResult:
    """Build deterministic evidence-referenced explanations from retained sources."""
    try:
        if (
            type(ranking) is not RankingDecision
            or type(generation) is not CandidateGenerationResult
            or type(assembly) is not RCAContextAssemblyResult
            or type(expected) is not ExplanationSourcePins
        ):
            raise ValueError(
                "Exact ranking, generation, assembly, and source pins required"
            )
        _canonical_bytes(expected.model_dump(mode="json"), MAX_EXPLANATION_PINS_BYTES)
        _canonical_bytes(
            assembly.model_dump(mode="json"), 2 * MAX_CONTEXT_BYTES + 65536
        )
        policy = _fresh(assembly.admitted.policy, RCAPolicyConfig)
        _canonical_bytes(
            assembly.admitted.rca_input.model_dump(mode="json"),
            min(MAX_INPUT_BYTES, policy.limits.max_input_bytes),
        )
        _canonical_bytes(
            assembly.context.model_dump(mode="json"),
            min(MAX_CONTEXT_BYTES, policy.limits.max_context_bytes),
        )
        _canonical_bytes(
            generation.model_dump(mode="json"), MAX_CANDIDATE_GENERATION_BYTES
        )
        _canonical_bytes(ranking.model_dump(mode="json"), MAX_ANALYSIS_BYTES)

        owned_expected = _fresh(expected, ExplanationSourcePins)
        owned_assembly = _fresh(assembly, RCAContextAssemblyResult)
        owned_generation = _fresh(generation, CandidateGenerationResult)
        owned_ranking = _fresh(ranking, RankingDecision)

        _check_projected_text_safety(
            expected=owned_expected,
            assembly=owned_assembly,
            generation=owned_generation,
            ranking=owned_ranking,
        )
        _verify_source_pins(
            ranking=owned_ranking,
            generation=owned_generation,
            assembly=owned_assembly,
            expected=owned_expected,
        )
        authenticated_ranking = _authenticate_ranking(
            ranking=owned_ranking,
            generation=owned_generation,
            assembly=owned_assembly,
        )
        return _build_explanation_result_from_owned(
            ranking=authenticated_ranking,
            generation=owned_generation,
            assembly=owned_assembly,
            expected=owned_expected,
        )
    except (RCAExplanationError, RCAExplanationLimitError):
        raise
    except (BlastRadiusLimitError, RCALimitError):
        raise RCAExplanationLimitError() from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise RCAExplanationError("INVALID_CONTRACT") from None
    except Exception:
        raise RCAExplanationError("INTERNAL_FAILURE") from None


def _own_explanation_validation_inputs(
    *,
    result: ExplanationResult,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
    expected: ExplanationSourcePins,
) -> tuple[
    ExplanationResult,
    CandidateGenerationResult,
    RCAContextAssemblyResult,
    ExplanationSourcePins,
    int,
]:
    """Check exact types and byte ceilings before owning fresh native inputs."""
    if (
        type(result) is not ExplanationResult
        or type(generation) is not CandidateGenerationResult
        or type(assembly) is not RCAContextAssemblyResult
        or type(expected) is not ExplanationSourcePins
    ):
        raise ValueError(
            "Exact explanation result, generation, assembly, and source pins required"
        )
    _canonical_bytes(expected.model_dump(mode="json"), MAX_EXPLANATION_PINS_BYTES)
    _canonical_bytes(assembly.model_dump(mode="json"), 2 * MAX_CONTEXT_BYTES + 65536)
    policy = _fresh(assembly.admitted.policy, RCAPolicyConfig)
    result_limit = min(policy.limits.max_analysis_bytes, MAX_ANALYSIS_BYTES)
    _canonical_bytes(
        assembly.admitted.rca_input.model_dump(mode="json"),
        min(MAX_INPUT_BYTES, policy.limits.max_input_bytes),
    )
    _canonical_bytes(
        assembly.context.model_dump(mode="json"),
        min(MAX_CONTEXT_BYTES, policy.limits.max_context_bytes),
    )
    _canonical_bytes(generation.model_dump(mode="json"), MAX_CANDIDATE_GENERATION_BYTES)
    _canonical_bytes(result.model_dump(mode="json"), result_limit)

    owned_expected = _fresh(expected, ExplanationSourcePins)
    owned_assembly = _fresh(assembly, RCAContextAssemblyResult)
    owned_generation = _fresh(generation, CandidateGenerationResult)
    owned_result = _fresh(result, ExplanationResult)
    return (
        owned_result,
        owned_generation,
        owned_assembly,
        owned_expected,
        result_limit,
    )


def _validate_explanation_result_from_owned(
    *,
    result: ExplanationResult,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
    expected: ExplanationSourcePins,
    result_limit: int,
) -> ExplanationResult:
    """Source-bind an owned ExplanationResult with fixed validation precedence."""
    _check_projected_text_safety(
        expected=expected,
        assembly=assembly,
        generation=generation,
        ranking=result.ranking,
    )
    _check_result_text_safety(result)
    _verify_source_pins(
        ranking=result.ranking,
        generation=generation,
        assembly=assembly,
        expected=expected,
        result_pins=result.pins,
    )
    authenticated_ranking = _authenticate_ranking(
        ranking=result.ranking,
        generation=generation,
        assembly=assembly,
    )
    expected_result = _build_explanation_result_from_owned(
        ranking=authenticated_ranking,
        generation=generation,
        assembly=assembly,
        expected=expected,
    )

    # Step 5: Reconcile retained references, observed values, units, services,
    # signal roles, paths, and traces before claim-text comparison.
    if _canonical_bytes(
        [item.model_dump(mode="json") for item in result.evidence_records],
        result_limit,
    ) != _canonical_bytes(
        [item.model_dump(mode="json") for item in expected_result.evidence_records],
        result_limit,
    ):
        raise RCAExplanationError("REFERENCE_MISMATCH")
    if _canonical_bytes(
        [trace.model_dump(mode="json") for trace in result.traces],
        result_limit,
    ) != _canonical_bytes(
        [trace.model_dump(mode="json") for trace in expected_result.traces],
        result_limit,
    ):
        raise RCAExplanationError("REFERENCE_MISMATCH")
    if len(result.hypotheses) != len(expected_result.hypotheses):
        raise RCAExplanationError("REFERENCE_MISMATCH")
    for actual_h, expected_h in zip(
        result.hypotheses, expected_result.hypotheses, strict=True
    ):
        if (
            actual_h.candidate_id != expected_h.candidate_id
            or actual_h.affected_services != expected_h.affected_services
            or actual_h.evidence != expected_h.evidence
            or actual_h.supporting_signals != expected_h.supporting_signals
            or actual_h.contradictory_signals != expected_h.contradictory_signals
            or _canonical_bytes(
                [path.model_dump(mode="json") for path in actual_h.topology_path],
                result_limit,
            )
            != _canonical_bytes(
                [path.model_dump(mode="json") for path in expected_h.topology_path],
                result_limit,
            )
        ):
            raise RCAExplanationError("REFERENCE_MISMATCH")

    # Step 6: Reconcile deterministic claims, prose, abstention, and canonical bytes.
    if result.result_fingerprint != expected_result.result_fingerprint or (
        _canonical_bytes(result.model_dump(mode="json"), result_limit)
        != _canonical_bytes(expected_result.model_dump(mode="json"), result_limit)
    ):
        raise RCAExplanationError("CLAIM_MISMATCH")
    return result


def _escape_pointer_token(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _flatten_human_leaves(
    value: Any,
    prefix: str,
    out: list[str],
    *,
    line_limit: int = MAX_HUMAN_LINE_CHARS,
    max_lines: int = MAX_HUMAN_LINES,
) -> None:
    if isinstance(value, dict):
        if not value:
            line = f"{prefix} = {{}}"
            if len(line) > line_limit or len(out) >= max_lines:
                raise RCAExplanationLimitError()
            out.append(line)
            return
        for key in sorted(value):
            token = _escape_pointer_token(key)
            _flatten_human_leaves(
                value[key],
                f"{prefix}/{token}",
                out,
                line_limit=line_limit,
                max_lines=max_lines,
            )
        return
    if isinstance(value, list):
        if not value:
            line = f"{prefix} = []"
            if len(line) > line_limit or len(out) >= max_lines:
                raise RCAExplanationLimitError()
            out.append(line)
            return
        for index, item in enumerate(value):
            _flatten_human_leaves(
                item,
                f"{prefix}/{index}",
                out,
                line_limit=line_limit,
                max_lines=max_lines,
            )
        return
    raw_scalar = _canonical_bytes(value, max(line_limit * 4, 8192)).decode("utf-8")
    line = f"{prefix} = {raw_scalar}"
    if len(line) > line_limit or len(out) >= max_lines:
        raise RCAExplanationLimitError()
    out.append(line)


def _project_human_from_owned(
    *,
    result: ExplanationResult,
    result_limit: int,
) -> HumanExplanationProjection:
    """Derive bounded deterministic HumanExplanationProjection from validated result."""
    lines: list[str] = []
    _flatten_human_leaves(result.model_dump(mode="json"), "", lines)
    payload = {
        "schema_version": "rca-explanation-human/1.0",
        "result_fingerprint": result.result_fingerprint,
        "lines": lines,
    }
    _canonical_bytes(payload, result_limit)
    projection = HumanExplanationProjection(
        schema_version="rca-explanation-human/1.0",
        result_fingerprint=result.result_fingerprint,
        lines=tuple(lines),
    )
    _canonical_bytes(projection.model_dump(mode="json"), result_limit)
    return projection


def validate_hypothesis_explanations(
    *,
    result: ExplanationResult,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
    expected: ExplanationSourcePins,
) -> ExplanationResult:
    """Validate an ExplanationResult against caller pins and retained sources."""
    try:
        (
            owned_result,
            owned_generation,
            owned_assembly,
            owned_expected,
            result_limit,
        ) = _own_explanation_validation_inputs(
            result=result,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
        return _validate_explanation_result_from_owned(
            result=owned_result,
            generation=owned_generation,
            assembly=owned_assembly,
            expected=owned_expected,
            result_limit=result_limit,
        )
    except (RCAExplanationError, RCAExplanationLimitError):
        raise
    except (BlastRadiusLimitError, RCALimitError):
        raise RCAExplanationLimitError() from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise RCAExplanationError("INVALID_CONTRACT") from None
    except Exception:
        raise RCAExplanationError("INTERNAL_FAILURE") from None


def project_hypothesis_explanations(
    *,
    result: ExplanationResult,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
    expected: ExplanationSourcePins,
) -> HumanExplanationProjection:
    """Source-validate an ExplanationResult and project its canonical human view."""
    try:
        (
            owned_result,
            owned_generation,
            owned_assembly,
            owned_expected,
            result_limit,
        ) = _own_explanation_validation_inputs(
            result=result,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
        validated = _validate_explanation_result_from_owned(
            result=owned_result,
            generation=owned_generation,
            assembly=owned_assembly,
            expected=owned_expected,
            result_limit=result_limit,
        )
        return _project_human_from_owned(
            result=validated,
            result_limit=result_limit,
        )
    except (RCAExplanationError, RCAExplanationLimitError):
        raise
    except (BlastRadiusLimitError, RCALimitError):
        raise RCAExplanationLimitError() from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise RCAExplanationError("INVALID_CONTRACT") from None
    except Exception:
        raise RCAExplanationError("INTERNAL_FAILURE") from None


def validate_human_explanation_projection(
    *,
    projection: HumanExplanationProjection,
    result: ExplanationResult,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
    expected: ExplanationSourcePins,
) -> HumanExplanationProjection:
    """Validate a HumanExplanationProjection against the source-validated result."""
    try:
        if type(projection) is not HumanExplanationProjection:
            raise ValueError("Exact HumanExplanationProjection required")
        (
            owned_result,
            owned_generation,
            owned_assembly,
            owned_expected,
            result_limit,
        ) = _own_explanation_validation_inputs(
            result=result,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
        _canonical_bytes(projection.model_dump(mode="json"), result_limit)
        owned_projection = _fresh(projection, HumanExplanationProjection)
        validated = _validate_explanation_result_from_owned(
            result=owned_result,
            generation=owned_generation,
            assembly=owned_assembly,
            expected=owned_expected,
            result_limit=result_limit,
        )
        expected_projection = _project_human_from_owned(
            result=validated,
            result_limit=result_limit,
        )
        if (
            owned_projection.result_fingerprint
            != expected_projection.result_fingerprint
            or owned_projection.lines != expected_projection.lines
            or _canonical_bytes(owned_projection.model_dump(mode="json"), result_limit)
            != _canonical_bytes(
                expected_projection.model_dump(mode="json"), result_limit
            )
        ):
            raise RCAExplanationError("CLAIM_MISMATCH")
        return owned_projection
    except (RCAExplanationError, RCAExplanationLimitError):
        raise
    except (BlastRadiusLimitError, RCALimitError):
        raise RCAExplanationLimitError() from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise RCAExplanationError("INVALID_CONTRACT") from None
    except Exception:
        raise RCAExplanationError("INTERNAL_FAILURE") from None
