"""Immutable RCA v1 contracts. No queries, inference, admission or storage.

Semantic collections have canonical stable-key ordering. Ranked hypotheses are
the exception: their rank is meaningful and must already be contiguous.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from decimal import (
    ROUND_HALF_EVEN,
    Context,
    Decimal,
    DivisionByZero,
    InvalidOperation,
    Overflow,
    localcontext,
)
from enum import StrEnum
from fractions import Fraction
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
    StringConstraints,
    ValidationInfo,
    ValidatorFunctionWrapHandler,
    WrapValidator,
    field_validator,
    model_validator,
)

from app.correlation.models import MAX_UINT64
from app.simulator.interfaces import DependencyType

MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_CONTEXT_BYTES = 2 * 1024 * 1024
MAX_ANALYSIS_BYTES = 4 * 1024 * 1024
MAX_PHASE6_BYTES = 8 * 1024 * 1024


def _uuid(value: Any, info: ValidationInfo) -> Any:
    if info.mode == "json" and (
        not isinstance(value, str) or str(UUID(value)) != value
    ):
        raise ValueError("Canonical lowercase UUID required")
    return value


def _utc(value: Any, info: ValidationInfo) -> datetime:
    if info.mode == "json":
        if not isinstance(value, str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", value
        ):
            raise ValueError("UTC ISO timestamp ending in Z required")
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not isinstance(value, datetime) or value.utcoffset() != timedelta(0):
        raise ValueError("UTC datetime required")
    return value


def _text(value: str) -> str:
    if value != value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Unpadded, single-line text required")
    return value


def _decimal(value: Any, info: ValidationInfo, places: int) -> Any:
    if info.mode == "json" and (
        type(value) is not str  # noqa: E721
        or re.fullmatch(r"(?:0|[1-9]\d*)\.\d{" + str(places) + r"}", value) is None
    ):
        raise ValueError("Canonical decimal string required")
    if isinstance(value, Decimal) and value.is_zero() and value.is_signed():
        raise ValueError("Negative zero is not canonical")
    return Decimal(value) if info.mode == "json" else value


def _validate_decimal_field(value: Any, handler: ValidatorFunctionWrapHandler) -> Any:
    # Pydantic's Decimal digit/place checks normalize values using the active
    # context. Own that context, including flags/traps and exponent bounds;
    # never derive it from mutable caller or DefaultContext settings.
    with localcontext(
        Context(
            prec=28,
            rounding=ROUND_HALF_EVEN,
            Emin=-999999,
            Emax=999999,
            capitals=1,
            clamp=0,
            flags=[],
            traps=[InvalidOperation, DivisionByZero, Overflow],
        )
    ):
        return handler(value)


Identifier = Annotated[
    str,
    StringConstraints(
        strict=True,
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:/-]*$",
    ),
    AfterValidator(_text),
]
Text = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=512),
    AfterValidator(_text),
]
Fingerprint = Annotated[
    str,
    StringConstraints(
        strict=True, min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$"
    ),
    AfterValidator(_text),
]
CodeRevision = Annotated[
    str,
    StringConstraints(
        strict=True, min_length=40, max_length=40, pattern=r"^[0-9a-f]{40}$"
    ),
    AfterValidator(_text),
]
CanonicalUUID = Annotated[UUID, BeforeValidator(_uuid)]
UTC = Annotated[
    datetime,
    BeforeValidator(_utc),
    PlainSerializer(lambda d: d.isoformat().replace("+00:00", "Z"), return_type=str),
]
Revision = Annotated[int, Field(strict=True, ge=1, le=MAX_UINT64)]
Score = Annotated[
    Decimal,
    BeforeValidator(lambda v, info: _decimal(v, info, 2), json_schema_input_type=str),
    Field(
        strict=True, ge=0, le=100, max_digits=5, decimal_places=2, allow_inf_nan=False
    ),
    PlainSerializer(lambda d: format(d, ".2f"), return_type=str),
    WrapValidator(_validate_decimal_field),
]
Confidence = Annotated[
    Decimal,
    BeforeValidator(lambda v, info: _decimal(v, info, 4), json_schema_input_type=str),
    Field(strict=True, ge=0, le=1, max_digits=5, decimal_places=4, allow_inf_nan=False),
    PlainSerializer(lambda d: format(d, ".4f"), return_type=str),
    WrapValidator(_validate_decimal_field),
]
UUIDs = Annotated[tuple[CanonicalUUID, ...], Field(max_length=256)]


def _ordered(values: tuple, key=lambda v: str(v)) -> tuple:
    keys = [key(v) for v in values]
    if len(keys) != len(set(keys)):
        raise ValueError("Duplicate stable key")
    return tuple(sorted(values, key=key))


class Contract(BaseModel):
    model_config = ConfigDict(
        strict=True, frozen=True, extra="forbid", revalidate_instances="always"
    )


class AnalysisStatus(StrEnum):
    COMPLETE = "COMPLETE"
    INSUFFICIENT_CONTEXT = "INSUFFICIENT_CONTEXT"
    AMBIGUOUS = "AMBIGUOUS"
    PARTIAL_FAILURE = "PARTIAL_FAILURE"
    FAILED = "FAILED"
    SUPERSEDED = "SUPERSEDED"


class MissingReason(StrEnum):
    NOT_OBSERVED = "NOT_OBSERVED"
    UNAVAILABLE = "UNAVAILABLE"
    REDACTED = "REDACTED"
    PROVIDER_FAILURE = "PROVIDER_FAILURE"


class DispositionReason(StrEnum):
    MISSING_CONTEXT = "MISSING_CONTEXT"
    NO_DIRECT_SUPPORT = "NO_DIRECT_SUPPORT"
    NO_CANDIDATES = "NO_CANDIDATES"
    BELOW_THRESHOLD = "BELOW_THRESHOLD"
    TIE_OR_MARGIN = "TIE_OR_MARGIN"
    TRUNCATED = "TRUNCATED"
    PROVIDER_FAILURE = "PROVIDER_FAILURE"
    PROCESSING_FAILURE = "PROCESSING_FAILURE"
    SUPERSEDED = "SUPERSEDED"


class FailureCode(StrEnum):
    INVALID_HANDOFF = "INVALID_HANDOFF"
    REQUEST_IDENTITY_CONFLICT = "REQUEST_IDENTITY_CONFLICT"
    EXECUTION_PIN_MISMATCH = "EXECUTION_PIN_MISMATCH"
    ANALYSIS_IDENTITY_CONFLICT = "ANALYSIS_IDENTITY_CONFLICT"
    REANALYSIS_NOT_AUTHORIZED = "REANALYSIS_NOT_AUTHORIZED"
    CONTEXT_FAILURE = "CONTEXT_FAILURE"
    TOPOLOGY_MISMATCH = "TOPOLOGY_MISMATCH"
    LIMIT_EXCEEDED = "LIMIT_EXCEEDED"
    SCORING_FAILURE = "SCORING_FAILURE"
    PERSISTENCE_FAILURE = "PERSISTENCE_FAILURE"


class RCAAnalysisIdentity(Contract):
    # Exactly the ten approved D10 fields. Attempt/timing fields cannot enter here.
    tenant_id: CanonicalUUID
    environment: Identifier
    incident_id: CanonicalUUID
    incident_revision: Revision
    incident_revision_fingerprint: Fingerprint
    handoff_fingerprint: Fingerprint
    context_fingerprint: Fingerprint
    policy_fingerprint: Fingerprint
    algorithm_version: Identifier
    executed_source_bundle_sha256: Fingerprint


class DeliveryRequestIdentity(Contract):
    command_kind: Literal["DELIVERY"] = "DELIVERY"
    tenant_id: CanonicalUUID
    environment: Identifier
    publication_event_id: CanonicalUUID


class ReanalysisRequestIdentity(Contract):
    command_kind: Literal["REANALYSE"] = "REANALYSE"
    tenant_id: CanonicalUUID
    environment: Identifier
    request_token: CanonicalUUID


class ExecutionPins(Contract):
    policy_version: Identifier
    policy_fingerprint: Fingerprint
    algorithm_version: Identifier
    executed_source_bundle_sha256: Fingerprint
    code_revision: CodeRevision


class TopologyReference(Contract):
    topology_id: CanonicalUUID
    topology_version: Identifier
    snapshot_fingerprint: Fingerprint
    captured_at: UTC


class RCAInputReference(Contract):
    schema_version: Literal["rca-input-reference/1.0"] = "rca-input-reference/1.0"
    tenant_id: CanonicalUUID
    environment: Identifier
    incident_id: CanonicalUUID
    incident_revision: Revision
    incident_revision_fingerprint: Fingerprint
    handoff_id: CanonicalUUID
    handoff_fingerprint: Fingerprint
    membership_fingerprint: Fingerprint
    topology_context_fingerprint: Fingerprint
    topology_truncated: bool
    topology_truncation_reasons: Annotated[
        tuple[Literal["edge_limit", "hop_limit", "service_limit"], ...],
        Field(max_length=3),
    ]
    signal_ids: Annotated[
        tuple[CanonicalUUID, ...], Field(min_length=1, max_length=1024)
    ]
    member_service_ids: Annotated[
        tuple[CanonicalUUID, ...], Field(min_length=1, max_length=512)
    ]
    started_at: UTC
    last_seen_at: UTC
    topology: TopologyReference

    @field_validator("signal_ids", "member_service_ids", "topology_truncation_reasons")
    @classmethod
    def _sets(cls, value: tuple) -> tuple:
        return _ordered(value)

    @model_validator(mode="after")
    def _window(self) -> RCAInputReference:
        if self.last_seen_at < self.started_at:
            raise ValueError("Reversed incident interval")
        if self.topology_truncated != bool(self.topology_truncation_reasons):
            raise ValueError("Topology truncation mirror mismatch")
        return self


class RCAInput(Contract):
    schema_version: Literal["rca-input/1.0"] = "rca-input/1.0"
    source: RCAInputReference
    execution: ExecutionPins


class EvidenceItem(Contract):
    schema_version: Literal["rca-evidence/1.0"] = "rca-evidence/1.0"
    evidence_id: CanonicalUUID
    tenant_id: CanonicalUUID
    environment: Identifier
    service_id: CanonicalUUID
    source: Literal["METRIC", "LOG", "OPERATIONAL_CHANGE", "TOPOLOGY"]
    provider: Identifier
    source_version: Identifier
    source_record_id: Identifier
    provenance_fingerprint: Fingerprint
    category: Identifier
    start_at: UTC
    end_at: UTC
    observed_value: Annotated[float, Field(strict=True, allow_inf_nan=False)] | None
    unit: Identifier | None
    missing_reason: MissingReason | None
    redacted: bool

    @model_validator(mode="after")
    def _measurement(self) -> EvidenceItem:
        if self.end_at < self.start_at:
            raise ValueError("Reversed evidence interval")
        if self.observed_value is None:
            if self.missing_reason is None:
                raise ValueError("Unavailable measurement needs a reason")
        elif self.missing_reason is not None or self.unit is None or self.redacted:
            raise ValueError(
                "Observed measurement needs a unit and no missing/redacted claim"
            )
        if self.redacted != (self.missing_reason == MissingReason.REDACTED):
            raise ValueError("Redaction mirror mismatch")
        return self


class RCAPath(Contract):
    nodes: Annotated[tuple[CanonicalUUID, ...], Field(min_length=1, max_length=4)]
    edge_types: Annotated[tuple[DependencyType, ...], Field(max_length=3)]
    direction: Literal["DOWNSTREAM", "UPSTREAM"]

    @model_validator(mode="after")
    def _shape(self) -> RCAPath:
        if len(self.edge_types) != len(self.nodes) - 1 or len(set(self.nodes)) != len(
            self.nodes
        ):
            raise ValueError("Invalid simple path")
        return self


class ProviderCoverage(Contract):
    provider: Identifier
    available: bool
    reason: MissingReason | None
    truncated: bool

    @model_validator(mode="after")
    def _availability(self) -> ProviderCoverage:
        if self.available != (self.reason is None):
            raise ValueError("Availability/reason mismatch")
        return self


class RCAContextSnapshot(Contract):
    schema_version: Literal["rca-context/1.0"] = "rca-context/1.0"
    source: RCAInputReference
    evidence: Annotated[tuple[EvidenceItem, ...], Field(max_length=256)]
    providers: Annotated[
        tuple[ProviderCoverage, ...], Field(min_length=1, max_length=8)
    ]
    context_fingerprint: Fingerprint

    @field_validator("evidence")
    @classmethod
    def _evidence(cls, value: tuple) -> tuple:
        return _ordered(value, lambda x: str(x.evidence_id))

    @field_validator("providers")
    @classmethod
    def _providers(cls, value: tuple) -> tuple:
        return _ordered(value, lambda x: x.provider)

    @model_validator(mode="after")
    def _scope(self) -> RCAContextSnapshot:
        providers = {p.provider: p for p in self.providers}
        for e in self.evidence:
            if (e.tenant_id, e.environment) != (
                self.source.tenant_id,
                self.source.environment,
            ):
                raise ValueError("Foreign evidence scope")
            if e.provider not in providers or not providers[e.provider].available:
                raise ValueError("Evidence has no available provider")
            if e.start_at < self.source.started_at - timedelta(
                seconds=300
            ) or e.end_at > self.source.last_seen_at + timedelta(seconds=60):
                raise ValueError("Evidence outside approved context window")
        # Execution pins are outside the retained context. Policy/code-only
        # reanalysis reuses identical context bytes as required by D10/D11.
        from app.rca.identity import compute_context_fingerprint

        if self.context_fingerprint != compute_context_fingerprint(self):
            raise ValueError("Context fingerprint mismatch")
        return self


class CandidateCause(Contract):
    schema_version: Literal["rca-candidate/1.0"] = "rca-candidate/1.0"
    candidate_id: CanonicalUUID
    service_id: CanonicalUUID
    category: Identifier
    origin: Literal["MEMBER", "DEPENDENCY"]
    supporting_evidence: UUIDs
    contradictory_evidence: UUIDs
    unresolved_assumptions: Annotated[tuple[Text, ...], Field(max_length=16)]
    topology_paths: Annotated[tuple[RCAPath, ...], Field(max_length=128)]

    @field_validator(
        "supporting_evidence", "contradictory_evidence", "unresolved_assumptions"
    )
    @classmethod
    def _sets(cls, value: tuple) -> tuple:
        return _ordered(value)

    @field_validator("topology_paths")
    @classmethod
    def _paths(cls, value: tuple) -> tuple:
        return _ordered(
            value,
            lambda p: (
                tuple(map(str, p.nodes)),
                tuple(e.value for e in p.edge_types),
                p.direction,
            ),
        )

    @model_validator(mode="after")
    def _identity(self) -> CandidateCause:
        from app.rca.identity import derive_candidate_id

        if self.candidate_id != derive_candidate_id(self.service_id, self.category):
            raise ValueError("Candidate identity mismatch")
        if set(self.supporting_evidence) & set(self.contradictory_evidence):
            raise ValueError(
                "Evidence cannot both support and contradict one candidate"
            )
        return self


class ScoreComponents(Contract):
    """Captured exact rational components, not a scoring implementation."""

    candidate_id: CanonicalUUID
    temporal: Annotated[tuple[int, int], Field(min_length=2, max_length=2)]
    graph: Annotated[tuple[int, int], Field(min_length=2, max_length=2)]
    symptom: Annotated[tuple[int, int], Field(min_length=2, max_length=2)]
    contradiction: Annotated[tuple[int, int], Field(min_length=2, max_length=2)]
    unavailable: Annotated[
        tuple[Literal["temporal", "graph", "symptom", "contradiction"], ...],
        Field(max_length=4),
    ]
    score: Score

    @field_validator("temporal", "graph", "symptom", "contradiction")
    @classmethod
    def _fraction(cls, value: tuple[int, int]) -> tuple[int, int]:
        if not 0 <= value[0] <= value[1] <= MAX_UINT64 or value[1] == 0:
            raise ValueError("Invalid bounded unit fraction")
        fraction = Fraction(*value)
        return fraction.numerator, fraction.denominator

    @field_validator("unavailable")
    @classmethod
    def _missing(cls, value: tuple) -> tuple:
        return _ordered(value)

    @model_validator(mode="after")
    def _recorded_score(self) -> ScoreComponents:
        for component in self.unavailable:
            if getattr(self, component) != (0, 1):
                raise ValueError("Unavailable component must be explicitly zero")
        # Reconcile captured values only; feature extraction belongs to 5.6.
        value = max(
            Fraction(0),
            min(
                Fraction(100),
                40 * Fraction(*self.temporal)
                + 30 * Fraction(*self.graph)
                + 30 * Fraction(*self.symptom)
                - 30 * Fraction(*self.contradiction),
            ),
        )
        scaled = value * 100
        q, r = divmod(scaled.numerator, scaled.denominator)
        q += int(
            2 * r > scaled.denominator or (2 * r == scaled.denominator and q % 2 == 1)
        )
        # Decimal.scaleb and ordinary Decimal arithmetic use the caller's
        # precision/rounding/traps. Compare exact rationals instead.
        if Fraction(self.score) != Fraction(q, 100):
            raise ValueError("Score/component mismatch")
        return self


class RCAHypothesis(Contract):
    schema_version: Literal["rca-hypothesis/1.0"] = "rca-hypothesis/1.0"
    rank: Annotated[int, Field(strict=True, ge=1, le=3)]
    candidate_id: CanonicalUUID
    root_cause: Text
    confidence: Confidence
    confidence_semantics: Literal["HEURISTIC_UNCALIBRATED"] = "HEURISTIC_UNCALIBRATED"
    affected_services: Annotated[
        tuple[CanonicalUUID, ...], Field(min_length=1, max_length=512)
    ]
    evidence: UUIDs
    supporting_signals: Annotated[tuple[CanonicalUUID, ...], Field(max_length=1024)]
    contradictory_signals: Annotated[tuple[CanonicalUUID, ...], Field(max_length=1024)]
    topology_path: Annotated[tuple[RCAPath, ...], Field(max_length=128)]
    explanation: Text
    validation_status: Literal["EVIDENCE_CHECKED"] = "EVIDENCE_CHECKED"

    @field_validator(
        "affected_services", "evidence", "supporting_signals", "contradictory_signals"
    )
    @classmethod
    def _sets(cls, value: tuple) -> tuple:
        return _ordered(value)

    @field_validator("topology_path")
    @classmethod
    def _paths(cls, value: tuple) -> tuple:
        return CandidateCause._paths(value)

    @model_validator(mode="after")
    def _signals(self) -> RCAHypothesis:
        if set(self.supporting_signals) & set(self.contradictory_signals):
            raise ValueError("Conflicting signal roles")
        return self


class RCAFailure(Contract):
    schema_version: Literal["rca-failure/1.0"] = "rca-failure/1.0"
    stage: Literal[
        "INPUT", "CONTEXT", "CANDIDATES", "SCORING", "PERSISTENCE", "HANDOFF"
    ]
    code: FailureCode
    recoverable: bool
    # No arbitrary exception message, traceback, raw payload or credentials.


class RCAAnalysis(Contract):
    schema_version: Literal["rca-analysis/1.0"] = "rca-analysis/1.0"
    analysis_id: CanonicalUUID
    identity: RCAAnalysisIdentity
    generation: Revision
    input: RCAInput
    context: RCAContextSnapshot
    candidates: Annotated[tuple[CandidateCause, ...], Field(max_length=64)]
    scores: Annotated[tuple[ScoreComponents, ...], Field(max_length=64)]
    hypotheses: Annotated[tuple[RCAHypothesis, ...], Field(max_length=3)]
    runner_up_candidate_id: CanonicalUUID | None
    runner_up_score: Score | None
    runner_up_reason: Literal["NO_ALTERNATIVE"] | None
    status: AnalysisStatus
    reason: DispositionReason | None
    truncated: bool
    failures: Annotated[tuple[RCAFailure, ...], Field(max_length=8)]
    result_fingerprint: Fingerprint

    @field_validator("candidates")
    @classmethod
    def _candidates(cls, value: tuple) -> tuple:
        return _ordered(value, lambda c: (str(c.service_id), c.category))

    @field_validator("scores")
    @classmethod
    def _scores(cls, value: tuple) -> tuple:
        return _ordered(value, lambda c: str(c.candidate_id))

    @model_validator(mode="after")
    def _references(self) -> RCAAnalysis:
        from app.rca.identity import compute_result_fingerprint, derive_analysis_id

        i, source, execution = self.identity, self.input.source, self.input.execution
        if self.context.source != source:
            raise ValueError("Context/input source mismatch")
        expected = dict(
            tenant_id=source.tenant_id,
            environment=source.environment,
            incident_id=source.incident_id,
            incident_revision=source.incident_revision,
            incident_revision_fingerprint=source.incident_revision_fingerprint,
            handoff_fingerprint=source.handoff_fingerprint,
            context_fingerprint=self.context.context_fingerprint,
            policy_fingerprint=execution.policy_fingerprint,
            algorithm_version=execution.algorithm_version,
            executed_source_bundle_sha256=execution.executed_source_bundle_sha256,
        )
        if i != RCAAnalysisIdentity.model_validate(
            expected
        ) or self.analysis_id != derive_analysis_id(i):
            raise ValueError("Analysis/input identity mirror mismatch")
        evidence = {e.evidence_id: e for e in self.context.evidence}
        candidates = {c.candidate_id: c for c in self.candidates}
        if len(candidates) != len(self.candidates):
            raise ValueError("Duplicate candidate identity")
        scores = {s.candidate_id: s for s in self.scores}
        if set(scores) != set(candidates):
            raise ValueError("Scores must cover each candidate exactly once")
        paths = sum(len(c.topology_paths) for c in self.candidates)
        if paths > 128:
            raise ValueError("Global path cap exceeded")
        for c in self.candidates:
            if (c.service_id in source.member_service_ids) != (c.origin == "MEMBER"):
                raise ValueError("Candidate origin mismatch")
            if (
                not (set(c.supporting_evidence) | set(c.contradictory_evidence))
                <= evidence.keys()
            ):
                raise ValueError("Dangling evidence reference")
            if c.origin == "DEPENDENCY" and not any(
                p.direction == "DOWNSTREAM" for p in c.topology_paths
            ):
                raise ValueError(
                    "Dependency candidate requires a downstream eligibility path"
                )
            for p in c.topology_paths:
                if p.direction == "DOWNSTREAM":
                    valid = (
                        p.nodes[0] in source.member_service_ids
                        and p.nodes[-1] == c.service_id
                    )
                else:
                    valid = (
                        p.nodes[0] == c.service_id
                        and p.nodes[-1] in source.member_service_ids
                    )
                if not valid:
                    raise ValueError("Candidate path endpoints mismatch")
        if [h.rank for h in self.hypotheses] != list(
            range(1, len(self.hypotheses) + 1)
        ):
            raise ValueError("Hypothesis ranks must be contiguous")
        if len({h.candidate_id for h in self.hypotheses}) != len(self.hypotheses):
            raise ValueError("Duplicate hypothesis candidate")
        ordered = sorted(
            self.candidates,
            key=lambda c: (
                -Fraction(scores[c.candidate_id].score),
                str(c.service_id),
                c.category,
            ),
        )
        if len(ordered) < 2:
            if (
                self.runner_up_candidate_id,
                self.runner_up_score,
                self.runner_up_reason,
            ) != (None, None, "NO_ALTERNATIVE"):
                raise ValueError("No alternative requires null runner-up with reason")
        elif (
            self.runner_up_candidate_id,
            self.runner_up_score,
            self.runner_up_reason,
        ) != (ordered[1].candidate_id, scores[ordered[1].candidate_id].score, None):
            raise ValueError("Runner-up mirror mismatch")
        if self.status == AnalysisStatus.AMBIGUOUS and (
            len(ordered) < 2
            or Fraction(scores[ordered[0].candidate_id].score)
            - Fraction(scores[ordered[1].candidate_id].score)
            >= 10
        ):
            raise ValueError("AMBIGUOUS requires a measured runner-up margin")
        if [h.candidate_id for h in self.hypotheses] != [
            c.candidate_id for c in ordered[: len(self.hypotheses)]
        ]:
            raise ValueError("Hypothesis score/tie ordering mismatch")
        known_services = (
            set(source.member_service_ids)
            | {e.service_id for e in evidence.values()}
            | {n for c in self.candidates for p in c.topology_paths for n in p.nodes}
            | {c.service_id for c in self.candidates}
        )
        for h in self.hypotheses:
            if h.candidate_id not in candidates:
                raise ValueError("Unknown hypothesis candidate")
            c = candidates[h.candidate_id]
            if set(h.evidence) != set(c.supporting_evidence) | set(
                c.contradictory_evidence
            ):
                raise ValueError("Hypothesis/evidence mirror mismatch")
            if h.topology_path != c.topology_paths:
                raise ValueError("Hypothesis/path mirror mismatch")
            if not (set(h.supporting_signals) | set(h.contradictory_signals)) <= set(
                source.signal_ids
            ):
                raise ValueError("Foreign hypothesis signal")
            if not set(h.affected_services) <= known_services:
                raise ValueError("Unknown affected service")
            if Fraction(h.confidence) != Fraction(scores[h.candidate_id].score) / 100:
                raise ValueError("Heuristic confidence/score mismatch")
        if (self.status == AnalysisStatus.COMPLETE) != (self.reason is None):
            raise ValueError("Status/reason mismatch")
        if self.status == AnalysisStatus.COMPLETE:
            if (
                not self.hypotheses
                or self.truncated
                or source.topology_truncated
                or self.failures
                or any(not p.available or p.truncated for p in self.context.providers)
            ):
                raise ValueError("COMPLETE needs nontruncated available context")
            best = self.hypotheses[0]
            direct = any(
                evidence[e].service_id == candidates[best.candidate_id].service_id
                and evidence[e].source != "TOPOLOGY"
                and evidence[e].observed_value is not None
                for e in candidates[best.candidate_id].supporting_evidence
            )
            if Fraction(scores[best.candidate_id].score) < 60 or not direct:
                raise ValueError("COMPLETE requires threshold and direct support")
            if (
                len(ordered) > 1
                and Fraction(scores[ordered[0].candidate_id].score)
                - Fraction(scores[ordered[1].candidate_id].score)
                < 10
            ):
                raise ValueError("COMPLETE requires a ten-point margin")
        if (
            self.status in (AnalysisStatus.FAILED, AnalysisStatus.PARTIAL_FAILURE)
            and not self.failures
        ):
            raise ValueError("Failure status needs a typed failure")
        if any(f.recoverable for f in self.failures):
            raise ValueError("Recoverable failure belongs to attempt lifecycle")
        if any(p.truncated for p in self.context.providers) and not self.truncated:
            raise ValueError("Truncation mirror mismatch")
        allowed_reasons = {
            AnalysisStatus.INSUFFICIENT_CONTEXT: {
                DispositionReason.MISSING_CONTEXT,
                DispositionReason.NO_DIRECT_SUPPORT,
                DispositionReason.NO_CANDIDATES,
                DispositionReason.BELOW_THRESHOLD,
                DispositionReason.TRUNCATED,
            },
            AnalysisStatus.AMBIGUOUS: {DispositionReason.TIE_OR_MARGIN},
            AnalysisStatus.PARTIAL_FAILURE: {
                DispositionReason.PROVIDER_FAILURE,
                DispositionReason.PROCESSING_FAILURE,
            },
            AnalysisStatus.FAILED: {
                DispositionReason.PROVIDER_FAILURE,
                DispositionReason.PROCESSING_FAILURE,
            },
            AnalysisStatus.SUPERSEDED: {DispositionReason.SUPERSEDED},
        }
        if (
            self.status != AnalysisStatus.COMPLETE
            and self.reason not in allowed_reasons[self.status]
        ):
            raise ValueError("Incompatible status reason")
        if self.result_fingerprint != compute_result_fingerprint(self):
            raise ValueError("Result fingerprint mismatch")
        return self


class RCARunAttempt(Contract):
    """Operational timing is deliberately outside every semantic fingerprint."""

    schema_version: Literal["rca-attempt/1.0"] = "rca-attempt/1.0"
    attempt_id: CanonicalUUID
    request_id: CanonicalUUID
    analysis_id: CanonicalUUID | None
    identity_unavailable_reason: Literal["CONTEXT_NOT_BOUND"] | None
    started_at: UTC
    finished_at: UTC
    duration_seconds: Annotated[float, Field(strict=True, ge=0, allow_inf_nan=False)]
    failures: Annotated[tuple[RCAFailure, ...], Field(max_length=8)] = ()

    @model_validator(mode="after")
    def _timing(self) -> RCARunAttempt:
        if self.finished_at < self.started_at:
            raise ValueError("Reversed attempt interval")
        if (self.analysis_id is None) != (
            self.identity_unavailable_reason == "CONTEXT_NOT_BOUND"
        ):
            raise ValueError("Attempt identity availability/reason mismatch")
        if self.analysis_id is None and any(
            f.stage not in ("INPUT", "CONTEXT") for f in self.failures
        ):
            raise ValueError("Unbound attempt cannot claim post-context work")
        return self


class Phase6RCAHandoff(Contract):
    schema_version: Literal["phase6-rca-handoff/1.0"] = "phase6-rca-handoff/1.0"
    handoff_id: CanonicalUUID
    handoff_fingerprint: Fingerprint
    analysis: RCAAnalysis
    limitations: Annotated[tuple[Text, ...], Field(min_length=1, max_length=32)]

    @field_validator("limitations")
    @classmethod
    def _limits(cls, value: tuple) -> tuple:
        return _ordered(value)

    @model_validator(mode="after")
    def _identity(self) -> Phase6RCAHandoff:
        from app.rca.identity import (
            compute_phase6_fingerprint,
            derive_phase6_handoff_id,
        )

        fp = compute_phase6_fingerprint(self)
        if (
            self.handoff_fingerprint != fp
            or self.handoff_id != derive_phase6_handoff_id(fp)
        ):
            raise ValueError("Phase 6 handoff identity mismatch")
        return self
