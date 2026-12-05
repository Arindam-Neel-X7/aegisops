"""Task 5.6 immutable ledgers, evidence preparation and pure exact scoring.

Local decoding establishes structural integrity only. External binding validates
the supplied context and generation; neither operation recomputes features.
Collections reject noncanonical order rather than silently discarding rows.
"""

from __future__ import annotations

import hashlib
from collections import deque
from datetime import datetime
from decimal import Decimal
from fractions import Fraction
from typing import Annotated, Any, Literal, Self, TypeVar
from uuid import UUID

from pydantic import (
    BaseModel,
    BeforeValidator,
    Field,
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
from app.correlation.models import MAX_UINT64
from app.rca.config import (
    CauseCategory,
    RCAPolicyConfig,
    SymptomCategory,
    SymptomRole,
    validate_safe_rca_text,
)
from app.rca.candidates import (
    CandidateGenerationResult,
    UNRESOLVED_ASSUMPTION_TEMPLATES,
    validate_candidate_generation_binding,
    validate_candidate_generation_binding_from_assembly,
)
from app.rca.context import AdmittedGraphContext, RCAContextAssemblyResult
from app.rca.errors import RCAContractError, RCALimitError
from app.rca.models import (
    UTC,
    MAX_ANALYSIS_BYTES,
    CandidateCause,
    CanonicalUUID,
    Contract,
    ExecutionPins,
    EvidenceItem,
    FailureCode,
    Fingerprint,
    Identifier,
    MissingReason,
    RCAFailure,
    RCAContextSnapshot,
    ScoreComponents,
)

Component = Literal["temporal", "graph", "symptom", "contradiction"]
EvidenceComponent = Literal["temporal", "symptom", "contradiction"]
Reason = Literal[
    "OBSERVED_SUPPORT",
    "OBSERVED_CONTRADICTION",
    "OBSERVED_ONSET",
    "SIMULTANEOUS_ONSET",
    "LATE_OR_STALE_ONSET",
    "REACHABILITY_MEASURED",
    "NO_MATCHING_SUPPORT",
    "NO_MATCHING_COUNTEREVIDENCE",
    "MISSING_ONSET",
    "MISSING_PROVIDER",
    "TRUNCATED_PROVIDER",
    "TOPOLOGY_UNAVAILABLE",
    "TOPOLOGY_STALE",
    "MEMBER_ABSENT",
    "POLICY_DISABLED",
    "NO_APPLICABLE_RULE",
    "NOT_CANDIDATE_SERVICE",
    "NOT_COMPATIBLE_CATEGORY",
    "MISSING_MEASUREMENT",
    "REDACTED",
    "CORRELATED_COPY",
    "RETAINED_CANDIDATE_LIMITATION",
    "TOPOLOGY_IS_NOT_CAUSAL_PROOF",
    "SCORE_IS_NOT_CALIBRATED_PROBABILITY",
    "NO_DEPLOYMENT_BONUS",
    "PRIMARY_SERVICE_NOT_CAUSAL",
    "DEPLOYMENT_IS_NOT_CAUSAL_PROOF",
    "MISSING_IS_NOT_HEALTHY",
    "MULTIPLICITY_IS_NOT_STRENGTH",
    "NO_FAULT_FABRICATION",
]
_WEIGHTS: dict[Component, int] = {
    "temporal": 40,
    "graph": 30,
    "symptom": 30,
    "contradiction": -30,
}
_UNAVAILABLE = frozenset(
    {
        "MISSING_ONSET",
        "MISSING_PROVIDER",
        "TRUNCATED_PROVIDER",
        "TOPOLOGY_UNAVAILABLE",
        "TOPOLOGY_STALE",
        "MEMBER_ABSENT",
        "POLICY_DISABLED",
        "NO_APPLICABLE_RULE",
        "MISSING_MEASUREMENT",
        "REDACTED",
    }
)
_AVAILABLE_REASONS = {
    "temporal": {"OBSERVED_ONSET", "SIMULTANEOUS_ONSET", "LATE_OR_STALE_ONSET"},
    "graph": {"REACHABILITY_MEASURED"},
    "symptom": {"OBSERVED_SUPPORT", "NO_MATCHING_SUPPORT"},
    "contradiction": {"OBSERVED_CONTRADICTION", "NO_MATCHING_COUNTEREVIDENCE"},
}
_RETAINED = frozenset(
    {
        "ASSUMP_NONMEMBER_DEPENDENCY",
        "ASSUMP_TOPOLOGY_ONLY",
        "ASSUMP_UNCLASSIFIED_SYMPTOMS",
        "ASSUMP_COUNTEREVIDENCE_ONLY",
        "ASSUMP_REDACTED_OR_UNAVAILABLE",
        "ASSUMP_TOPOLOGY_STALE",
        "ASSUMP_PARTIAL_PROVIDER_COVERAGE",
        "ASSUMP_TRUNCATED_UNIVERSE",
    }
)
_REJECTED: dict[str, Reason] = {
    "INFER_PRIMARY_SERVICE_IS_CAUSE": "PRIMARY_SERVICE_NOT_CAUSAL",
    "INFER_TOPOLOGY_PROVES_CAUSE": "TOPOLOGY_IS_NOT_CAUSAL_PROOF",
    "INFER_DEPLOYMENT_IS_CAUSE": "DEPLOYMENT_IS_NOT_CAUSAL_PROOF",
    "INFER_MISSING_IS_HEALTHY": "MISSING_IS_NOT_HEALTHY",
    "INFER_LOG_COUNT_IS_STRENGTH": "MULTIPLICITY_IS_NOT_STRENGTH",
    "INFER_SCORE_IS_PROBABILITY": "SCORE_IS_NOT_CALIBRATED_PROBABILITY",
    "INFER_UNOBSERVED_FAULT": "NO_FAULT_FABRICATION",
}
_T = TypeVar("_T")
IDs = Annotated[tuple[CanonicalUUID, ...], Field(max_length=256)]
Hashes = Annotated[tuple[Fingerprint, ...], Field(max_length=256)]


def _ordered(values: tuple[_T, ...], keys: tuple[Any, ...]) -> tuple[_T, ...]:
    if keys != tuple(sorted(keys)) or len(keys) != len(set(keys)):
        raise ValueError("Collection keys must be sorted and distinct")
    return values


def _integers(value: Any) -> Any:
    if not isinstance(value, (list, tuple)) or len(value) != 2:
        raise ValueError("Fraction requires exactly two integers")
    if any(type(n) is not int for n in value):  # noqa: E721
        raise ValueError("Fraction entries must be strict integers")
    n, d = value
    if not 0 < d <= MAX_UINT64 or abs(n) > 40 * MAX_UINT64:
        raise ValueError("Fraction exceeds bounded integer range")
    if Fraction(n, d).as_integer_ratio() != (n, d):
        raise ValueError("Fraction must be reduced")
    return value


def _rational(value: Any, info: ValidationInfo) -> Any:
    _integers(value)
    return tuple(value) if info.mode == "json" else value


Rational = Annotated[tuple[int, int], BeforeValidator(_rational)]


def _failure(code: FailureCode) -> RCAFailure:
    return RCAFailure(stage="SCORING", code=code, recoverable=False)


def _validate_failure(failure: RCAFailure, *, limit: bool = False) -> RCAFailure:
    if type(failure) is not RCAFailure:
        raise ValueError("Exact RCAFailure required")
    fresh = _fresh(failure, RCAFailure)
    allowed = (
        {FailureCode.LIMIT_EXCEEDED}
        if limit
        else {
            FailureCode.INVALID_HANDOFF,
            FailureCode.SCORING_FAILURE,
            FailureCode.LIMIT_EXCEEDED,
        }
    )
    if fresh.stage != "SCORING" or fresh.recoverable or fresh.code not in allowed:
        raise ValueError("Invalid immutable scoring failure")
    return fresh


class RCAScoringError(RCAContractError):
    """Bounded scoring failure; no arbitrary backend exception is retained."""

    def __init__(self, message: str, *, failure: RCAFailure) -> None:
        super().__init__(message)
        self._failure = _validate_failure(failure)

    @property
    def failure(self) -> RCAFailure:
        return self._failure


class RCAScoringLimitError(RCALimitError):
    def __init__(self, message: str, *, failure: RCAFailure) -> None:
        super().__init__(message)
        self._failure = _validate_failure(failure, limit=True)

    @property
    def failure(self) -> RCAFailure:
        return self._failure


class SourceRef(Contract):
    kind: Literal["EVIDENCE", "INCIDENT", "TOPOLOGY", "POLICY"]
    id: CanonicalUUID | None
    fingerprint: Fingerprint

    @model_validator(mode="after")
    def _id(self) -> Self:
        if self.kind != "POLICY" and self.id is None:
            raise ValueError("Non-policy reference requires an ID")
        return self


class ComponentContribution(Contract):
    component: Component
    value: Rational
    signed_weighted_value: Rational
    availability: Literal["AVAILABLE", "UNAVAILABLE"]
    reason: Reason
    evidence_ids: IDs
    group_ids: Hashes
    source_refs: Annotated[tuple[SourceRef, ...], Field(max_length=259)]

    @model_validator(mode="after")
    def _reconcile(self) -> Self:
        value = Fraction(*self.value)
        if not 0 <= value <= 1:
            raise ValueError("Component outside unit range")
        if Fraction(*self.signed_weighted_value) != _WEIGHTS[self.component] * value:
            raise ValueError("Signed contribution differs from frozen weight")
        if self.availability == "UNAVAILABLE":
            if self.value != (0, 1) or self.reason not in _UNAVAILABLE:
                raise ValueError(
                    "Unavailable component requires zero and explicit reason"
                )
        elif self.reason not in _AVAILABLE_REASONS[self.component]:
            raise ValueError("Available reason must describe this component")
        _ordered(self.evidence_ids, tuple(map(str, self.evidence_ids)))
        _ordered(self.group_ids, self.group_ids)
        _ordered(
            self.source_refs,
            tuple((r.kind, str(r.id or ""), r.fingerprint) for r in self.source_refs),
        )
        if self.component == "graph" and (self.evidence_ids or self.group_ids):
            raise ValueError("Graph component cannot claim operational evidence votes")
        return self


class EvidenceVoteGroup(Contract):
    group_id: Fingerprint
    candidate_id: CanonicalUUID
    role: Literal["SUPPORT", "CONTRADICTION"]
    category: SymptomCategory
    evidence_ids: Annotated[IDs, Field(min_length=1)]
    representative_evidence_id: CanonicalUUID
    earliest_observed_at: UTC
    observed_vote: Literal[1]

    @field_validator("observed_vote", mode="before")
    @classmethod
    def _vote(cls, value: Any) -> Any:
        if type(value) is not int:  # noqa: E721
            raise ValueError("Vote must be a strict integer")
        return value

    @model_validator(mode="after")
    def _group(self) -> Self:
        _ordered(self.evidence_ids, tuple(map(str, self.evidence_ids)))
        expected = hashlib.sha256(
            _canonical_bytes(
                [str(self.candidate_id), self.role, self.category.value], 4096
            )
        ).hexdigest()
        if (
            self.group_id != expected
            or self.representative_evidence_id != self.evidence_ids[0]
        ):
            raise ValueError("Group identity or representative mismatch")
        return self


class EvidenceDisposition(Contract):
    evidence_id: CanonicalUUID
    candidate_id: CanonicalUUID
    component_roles: Annotated[tuple[EvidenceComponent, ...], Field(max_length=3)]
    reason: Reason
    group_id: Fingerprint | None

    @model_validator(mode="after")
    def _roles(self) -> Self:
        _ordered(self.component_roles, self.component_roles)
        if bool(self.component_roles) != (self.group_id is not None):
            raise ValueError("Vote roles and group reference must agree")
        if "contradiction" in self.component_roles and len(self.component_roles) != 1:
            raise ValueError("Evidence cannot support and contradict simultaneously")
        return self


class AssumptionDisposition(Contract):
    key: Identifier
    disposition: Literal["RETAINED_LIMITATION", "REJECTED_INFERENCE"]
    reason: Reason
    evidence_ids: IDs

    @model_validator(mode="after")
    def _assumption(self) -> Self:
        expected = (
            ("RETAINED_LIMITATION", "RETAINED_CANDIDATE_LIMITATION")
            if self.key in _RETAINED
            else ("REJECTED_INFERENCE", _REJECTED.get(self.key))
        )
        if (self.disposition, self.reason) != expected:
            raise ValueError("Unknown assumption or inference disposition")
        _ordered(self.evidence_ids, tuple(map(str, self.evidence_ids)))
        return self


class CoveredMember(Contract):
    member_service_id: CanonicalUUID
    minimum_depth: Annotated[int, Field(ge=0, le=3)]


class GraphCoverage(Contract):
    direction: Literal["UPSTREAM"]
    max_hops: Annotated[int, Field(ge=0, le=3)]
    member_denominator: Annotated[int, Field(ge=1, le=512)]
    covered_members: Annotated[tuple[CoveredMember, ...], Field(max_length=512)]
    missing_member_ids: Annotated[tuple[CanonicalUUID, ...], Field(max_length=512)]
    graph_fingerprint: Fingerprint
    available: bool
    unavailable_reason: Reason | None

    @model_validator(mode="after")
    def _coverage(self) -> Self:
        ids = tuple(str(m.member_service_id) for m in self.covered_members)
        _ordered(self.covered_members, ids)
        _ordered(self.missing_member_ids, tuple(map(str, self.missing_member_ids)))
        if (
            set(ids) & set(map(str, self.missing_member_ids))
            or len(ids) + len(self.missing_member_ids) > self.member_denominator
        ):
            raise ValueError("Invalid member coverage partition")
        if any(m.minimum_depth > self.max_hops for m in self.covered_members):
            raise ValueError("Member depth exceeds selected hops")
        if self.available != (self.unavailable_reason is None):
            raise ValueError("Graph availability and reason disagree")
        if not self.available and (
            self.covered_members or self.unavailable_reason not in _UNAVAILABLE
        ):
            raise ValueError("Unavailable graph cannot retain coverage")
        if self.missing_member_ids and self.available:
            raise ValueError("Missing members cannot silently renormalize coverage")
        return self


class ContextLimitation(Contract):
    source: Literal["CANDIDATES", "PROVIDER", "TOPOLOGY"]
    key: Identifier
    reference_id: CanonicalUUID | Identifier | None

    @model_validator(mode="after")
    def _limitation(self) -> Self:
        from app.rca.candidates import CandidateTruncationReason

        if self.source == "CANDIDATES":
            valid = (
                self.key in {r.value for r in CandidateTruncationReason}
                and self.reference_id is None
            )
        elif self.source == "PROVIDER":
            valid = self.key in {r.value for r in MissingReason} | {
                "PROVIDER_TRUNCATED"
            } and isinstance(self.reference_id, str)
        else:
            from uuid import UUID

            valid = self.key == "TOPOLOGY_STALE" and isinstance(self.reference_id, UUID)
        if not valid:
            raise ValueError("Limitation source, key and reference disagree")
        return self


class ComponentAvailability(Contract):
    component: EvidenceComponent
    available: bool
    reason: Reason | None

    @model_validator(mode="after")
    def _availability(self) -> Self:
        if self.available != (self.reason is None) or (
            not self.available and self.reason not in _UNAVAILABLE
        ):
            raise ValueError("Component availability and reason disagree")
        return self


def _evidence_links(
    candidate_id: Any,
    groups: tuple[EvidenceVoteGroup, ...],
    dispositions: tuple[EvidenceDisposition, ...],
) -> None:
    _ordered(groups, tuple(g.group_id for g in groups))
    _ordered(dispositions, tuple(str(d.evidence_id) for d in dispositions))
    by_id = {g.group_id: g for g in groups}
    seen: set[Any] = set()
    linked: set[Any] = set()
    for group in groups:
        if group.candidate_id != candidate_id or seen.intersection(group.evidence_ids):
            raise ValueError("Group candidate or exclusive membership mismatch")
        seen.update(group.evidence_ids)
    for row in dispositions:
        if row.candidate_id != candidate_id:
            raise ValueError("Disposition candidate mismatch")
        if row.group_id is None:
            if row.evidence_id in seen:
                raise ValueError("Grouped evidence declared unused")
            continue
        linked_group = by_id.get(row.group_id)
        if linked_group is None or row.evidence_id not in linked_group.evidence_ids:
            raise ValueError("Unresolved evidence group reference")
        if (linked_group.role == "CONTRADICTION") != (
            row.component_roles == ("contradiction",)
        ):
            raise ValueError("Group role and component roles disagree")
        linked.add(row.evidence_id)
    if linked != seen:
        raise ValueError("Group evidence requires complete dispositions")


class PreparedScoringEvidence(Contract):
    candidate_id: CanonicalUUID
    evidence_groups: Annotated[tuple[EvidenceVoteGroup, ...], Field(max_length=256)]
    evidence_dispositions: Annotated[
        tuple[EvidenceDisposition, ...], Field(max_length=256)
    ]
    temporal_onset: UTC | None
    unavailable_reasons: Annotated[
        tuple[ComponentAvailability, ...], Field(min_length=3, max_length=3)
    ]

    @model_validator(mode="after")
    def _prepared(self) -> Self:
        _evidence_links(
            self.candidate_id, self.evidence_groups, self.evidence_dispositions
        )
        if tuple(r.component for r in self.unavailable_reasons) != (
            "contradiction",
            "symptom",
            "temporal",
        ):
            raise ValueError(
                "Exactly three ordered evidence availability rows required"
            )
        temporal = self.unavailable_reasons[-1]
        if temporal.available != (self.temporal_onset is not None):
            raise ValueError("Temporal availability requires an onset")
        return self


class CandidateScoreLedger(Contract):
    candidate_id: CanonicalUUID
    components: ScoreComponents
    contributions: Annotated[
        tuple[ComponentContribution, ...], Field(min_length=4, max_length=4)
    ]
    evidence_groups: Annotated[tuple[EvidenceVoteGroup, ...], Field(max_length=256)]
    evidence_dispositions: Annotated[
        tuple[EvidenceDisposition, ...], Field(max_length=256)
    ]
    assumption_dispositions: Annotated[
        tuple[AssumptionDisposition, ...], Field(max_length=16)
    ]
    graph_coverage: GraphCoverage

    @field_validator("components", mode="before")
    @classmethod
    def _strict_fractions(cls, value: Any, info: ValidationInfo) -> Any:
        fields = value.__dict__ if isinstance(value, BaseModel) else value
        if not isinstance(fields, dict) or set(fields) != set(
            ScoreComponents.model_fields
        ):
            raise ValueError("Exact ScoreComponents fields required")
        for name in _WEIGHTS:
            _integers(fields[name])
        if info.mode == "json":
            if type(fields["unavailable"]) is not list:  # noqa: E721
                raise ValueError("Unavailable components require a JSON array")
            return {
                **fields,
                **{name: tuple(fields[name]) for name in _WEIGHTS},
                "unavailable": tuple(fields["unavailable"]),
            }
        return value

    @model_validator(mode="after")
    def _ledger(self) -> Self:
        if self.components.candidate_id != self.candidate_id:
            raise ValueError("Component candidate mismatch")
        if tuple(c.component for c in self.contributions) != tuple(sorted(_WEIGHTS)):
            raise ValueError("Four ordered unique components required")
        missing = tuple(
            c.component for c in self.contributions if c.availability == "UNAVAILABLE"
        )
        if missing != self.components.unavailable:
            raise ValueError("Unavailable component mirror mismatch")
        _evidence_links(
            self.candidate_id, self.evidence_groups, self.evidence_dispositions
        )
        for contribution in self.contributions:
            name = contribution.component
            if contribution.value != getattr(self.components, name):
                raise ValueError("Component fraction mirror mismatch")
            rows = tuple(
                d for d in self.evidence_dispositions if name in d.component_roles
            )
            if contribution.evidence_ids != tuple(
                d.evidence_id for d in rows
            ) or contribution.group_ids != tuple(
                sorted({d.group_id for d in rows if d.group_id is not None})
            ):
                raise ValueError(
                    "Contribution references differ from disposition roles"
                )
        graph = next(c for c in self.contributions if c.component == "graph")
        g = self.graph_coverage
        expected = (
            Fraction(len(g.covered_members), g.member_denominator)
            if g.available
            else Fraction(0)
        )
        if (
            Fraction(*graph.value) != expected
            or (graph.availability == "AVAILABLE") != g.available
        ):
            raise ValueError("Graph coverage and component disagree")
        if not g.available and graph.reason != g.unavailable_reason:
            raise ValueError("Graph unavailable reason mirror mismatch")
        _ordered(
            self.assumption_dispositions,
            tuple(a.key for a in self.assumption_dispositions),
        )
        if {
            a.key
            for a in self.assumption_dispositions
            if a.disposition == "REJECTED_INFERENCE"
        } != set(_REJECTED):
            raise ValueError("All seven rejected inference boundaries required")
        known = {d.evidence_id for d in self.evidence_dispositions}
        if any(not set(a.evidence_ids) <= known for a in self.assumption_dispositions):
            raise ValueError("Unresolved assumption evidence reference")
        return self


class ScoringResult(Contract):
    schema_version: Literal["rca-scoring/1.0"] = "rca-scoring/1.0"
    execution: ExecutionPins
    source_context_fingerprint: Fingerprint
    admitted_context_fingerprint: Fingerprint
    policy_fingerprint: Fingerprint
    generation_fingerprint: Fingerprint
    context_limitations: Annotated[tuple[ContextLimitation, ...], Field(max_length=260)]
    candidate_ledgers: Annotated[tuple[CandidateScoreLedger, ...], Field(max_length=64)]
    scoring_fingerprint: Fingerprint

    @model_validator(mode="after")
    def _result(self) -> Self:
        if self.execution.policy_fingerprint != self.policy_fingerprint:
            raise ValueError("Execution policy mirror mismatch")
        _ordered(
            self.context_limitations,
            tuple(
                (r.source, r.key, str(r.reference_id or ""))
                for r in self.context_limitations
            ),
        )
        ids = tuple(r.candidate_id for r in self.candidate_ledgers)
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate candidate ledger")
        if self.scoring_fingerprint != _fingerprint(self):
            raise ValueError("Scoring fingerprint mismatch")
        return self

    @classmethod
    def create(cls, **fields: Any) -> Self:
        """Sign captured records without deriving any scoring features."""
        try:
            allowed = set(cls.model_fields) - {"scoring_fingerprint"}
            required = allowed - {"schema_version"}
            if set(fields) - allowed or not required <= set(fields):
                raise ValueError("Factory requires exact declared fields")
            provisional = cls.model_construct(**fields, scoring_fingerprint="0" * 64)
            payload = provisional.model_dump(mode="json")
            payload["scoring_fingerprint"] = _fingerprint(provisional)
            result = cls.model_validate_json(
                _canonical_bytes(payload, MAX_ANALYSIS_BYTES)
            )
            # Validate original native types too; JSON conversion must not hide coercions.
            _fresh(
                cls.model_construct(
                    **fields, scoring_fingerprint=result.scoring_fingerprint
                ),
                cls,
            )
            return result
        except BlastRadiusLimitError:
            raise RCAScoringLimitError(
                "Scoring byte limit exceeded",
                failure=_failure(FailureCode.LIMIT_EXCEEDED),
            ) from None
        except (ValueError, TypeError, AttributeError, RecursionError):
            raise RCAScoringError(
                "Invalid captured scoring contract",
                failure=_failure(FailureCode.INVALID_HANDOFF),
            ) from None


def _fingerprint(result: ScoringResult) -> str:
    payload = result.model_dump(mode="json", exclude={"scoring_fingerprint"})
    return hashlib.sha256(_canonical_bytes(payload, MAX_ANALYSIS_BYTES)).hexdigest()


def compute_scoring_fingerprint(result: ScoringResult) -> str:
    serialize_scoring_result(result)
    return _fingerprint(result)


def serialize_scoring_result(result: ScoringResult) -> bytes:
    try:
        if type(result) is not ScoringResult:
            raise ValueError("Exact ScoringResult required")
        # Apply the ceiling before model validators can wrap a limit error.
        _canonical_bytes(result.model_dump(mode="json"), MAX_ANALYSIS_BYTES)
        fresh = _fresh(result, ScoringResult)
        return _canonical_bytes(fresh.model_dump(mode="json"), MAX_ANALYSIS_BYTES)
    except BlastRadiusLimitError:
        raise RCAScoringLimitError(
            "Scoring byte limit exceeded", failure=_failure(FailureCode.LIMIT_EXCEEDED)
        ) from None
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise RCAScoringError(
            "Invalid captured scoring contract",
            failure=_failure(FailureCode.INVALID_HANDOFF),
        ) from None


def deserialize_scoring_result(raw: bytes) -> ScoringResult:
    try:
        if type(raw) is not bytes:  # noqa: E721
            raise ValueError("Wire input must be bytes")
        payload = _decode_object(raw, MAX_ANALYSIS_BYTES)
        result = ScoringResult.model_validate_json(
            _canonical_bytes(payload, MAX_ANALYSIS_BYTES)
        )
        serialize_scoring_result(result)
        return result
    except BlastRadiusLimitError:
        raise RCAScoringLimitError(
            "Scoring byte limit exceeded", failure=_failure(FailureCode.LIMIT_EXCEEDED)
        ) from None
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise RCAScoringError(
            "Invalid captured scoring contract",
            failure=_failure(FailureCode.INVALID_HANDOFF),
        ) from None


def validate_scoring_binding(
    *,
    result: ScoringResult,
    generation: CandidateGenerationResult,
    admitted: AdmittedGraphContext,
    context: RCAContextSnapshot,
) -> ScoringResult:
    """Authenticate declared references, mirrors and limits, without deriving features.

    The C1 binding proves provenance and ledger completeness; scoring correctness
    still requires the later independently qualified feature implementation.
    """
    try:
        serialize_scoring_result(result)
        fresh = _fresh(result, ScoringResult)
        generation = validate_candidate_generation_binding(
            result=generation, admitted=admitted, context=context
        )
        admitted = _fresh(admitted, AdmittedGraphContext)
        context = _fresh(context, RCAContextSnapshot)
        _canonical_bytes(
            fresh.model_dump(mode="json"),
            min(admitted.policy.limits.max_analysis_bytes, MAX_ANALYSIS_BYTES),
        )
        pins = (
            fresh.execution == admitted.rca_input.execution,
            fresh.source_context_fingerprint == context.context_fingerprint,
            fresh.admitted_context_fingerprint == admitted.admitted_context_fingerprint,
            fresh.policy_fingerprint == admitted.policy_fingerprint,
            fresh.generation_fingerprint == generation.generation_fingerprint,
        )
        if not all(pins):
            raise ValueError("Scoring source pins differ from authenticated inputs")
        if tuple(r.candidate_id for r in fresh.candidate_ledgers) != tuple(
            c.candidate_id for c in generation.candidates
        ):
            raise ValueError("Candidate ledger set or generation order mismatch")
        if len(fresh.candidate_ledgers) > admitted.policy.limits.max_candidates:
            raise BlastRadiusLimitError("Candidate count exceeds policy")
        limitations = {
            (r.source, r.key, str(r.reference_id or ""))
            for r in fresh.context_limitations
        }
        expected_limits = {
            ("CANDIDATES", r.value, "") for r in generation.truncation_reasons
        }
        for coverage in context.providers:
            if not coverage.available:
                assert coverage.reason is not None
                expected_limits.add(
                    ("PROVIDER", coverage.reason.value, coverage.provider)
                )
            if coverage.truncated:
                expected_limits.add(
                    ("PROVIDER", "PROVIDER_TRUNCATED", coverage.provider)
                )
        source = context.source
        if admitted.topology_staleness_reason:
            expected_limits.add(
                ("TOPOLOGY", "TOPOLOGY_STALE", str(source.topology.topology_id))
            )
        if limitations != expected_limits:
            raise ValueError("Context limitation projection mismatch")
        evidence = {e.evidence_id: e for e in context.evidence}
        for ledger, candidate in zip(
            fresh.candidate_ledgers, generation.candidates, strict=True
        ):
            if {d.evidence_id for d in ledger.evidence_dispositions} != set(evidence):
                raise ValueError("Evidence dispositions must cover the entire context")
            g = ledger.graph_coverage
            members = set(source.member_service_ids)
            if (
                g.member_denominator != len(members)
                or not {m.member_service_id for m in g.covered_members} <= members
            ):
                raise ValueError("Graph member identities or denominator mismatch")
            absent = members - {n.service_id for n in admitted.topology_snapshot.nodes}
            if (
                set(g.missing_member_ids) != absent
                or g.max_hops != admitted.policy.traversal.max_hops
                or g.graph_fingerprint != source.topology.snapshot_fingerprint
            ):
                raise ValueError(
                    "Graph policy, missing-member or snapshot binding mismatch"
                )
            expected_assumptions = {
                k.value
                for k, text in UNRESOLVED_ASSUMPTION_TEMPLATES.items()
                if text in candidate.unresolved_assumptions
            }
            if {
                a.key
                for a in ledger.assumption_dispositions
                if a.disposition == "RETAINED_LIMITATION"
            } != expected_assumptions:
                raise ValueError("Candidate assumptions mismatch")
            candidate_role_ids = set(candidate.supporting_evidence) | set(
                candidate.contradictory_evidence
            )
            if any(
                not set(row.evidence_ids) <= candidate_role_ids
                for row in ledger.assumption_dispositions
            ):
                raise ValueError(
                    "Assumption evidence does not belong to candidate roles"
                )
            for group in ledger.evidence_groups:
                role_ids = (
                    candidate.supporting_evidence
                    if group.role == "SUPPORT"
                    else candidate.contradictory_evidence
                )
                if not set(group.evidence_ids) <= set(role_ids):
                    raise ValueError("Group evidence does not belong to candidate role")
                records = tuple(evidence[eid] for eid in group.evidence_ids)
                if any(
                    e.category != group.category.value for e in records
                ) or group.earliest_observed_at != min(e.start_at for e in records):
                    raise ValueError("Group category or onset binding mismatch")
            for contribution in ledger.contributions:
                policy_disabled = contribution.component in {
                    c.value for c in admitted.policy.scoring.unavailable_components
                }
                if policy_disabled != (contribution.reason == "POLICY_DISABLED"):
                    raise ValueError("Policy-disabled reason differs from bound policy")
                if policy_disabled and contribution.availability != "UNAVAILABLE":
                    raise ValueError("Disabled policy component must be unavailable")
                for ref in contribution.source_refs:
                    if ref.kind == "EVIDENCE":
                        if (
                            ref.id not in contribution.evidence_ids
                            or ref.fingerprint
                            != evidence[ref.id].provenance_fingerprint
                        ):
                            raise ValueError("Evidence source reference mismatch")
                    elif ref.kind == "INCIDENT":
                        if (
                            ref.id != source.incident_id
                            or ref.fingerprint != source.incident_revision_fingerprint
                        ):
                            raise ValueError("Incident reference mismatch")
                    elif ref.kind == "TOPOLOGY":
                        if (
                            ref.id != source.topology.topology_id
                            or ref.fingerprint != source.topology.snapshot_fingerprint
                        ):
                            raise ValueError("Topology reference mismatch")
                    elif (
                        ref.id is not None
                        or ref.fingerprint != admitted.policy_fingerprint
                    ):
                        raise ValueError("Policy reference mismatch")
                kinds = {r.kind for r in contribution.source_refs}
                if (
                    "POLICY" not in kinds
                    or (
                        contribution.component == "temporal" and "INCIDENT" not in kinds
                    )
                    or (contribution.component == "graph" and "TOPOLOGY" not in kinds)
                ):
                    raise ValueError(
                        "Contribution requires independent policy and source anchors"
                    )
                if {
                    r.id for r in contribution.source_refs if r.kind == "EVIDENCE"
                } != set(contribution.evidence_ids):
                    raise ValueError("Operational evidence provenance must be complete")
        return fresh
    except (RCAScoringError, RCAScoringLimitError):
        raise
    except BlastRadiusLimitError:
        raise RCAScoringLimitError(
            "Scoring policy limit exceeded",
            failure=_failure(FailureCode.LIMIT_EXCEEDED),
        ) from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise RCAScoringError(
            "Invalid scoring input binding",
            failure=_failure(FailureCode.INVALID_HANDOFF),
        ) from None


def _validate_physical_observations(evidence: tuple[EvidenceItem, ...]) -> None:
    """Reject conflicting physical records before selecting any candidate roles."""
    physical: dict[tuple[Any, ...], tuple[Any, ...]] = {}
    for item in evidence:
        for label in (
            item.environment,
            item.provider,
            item.source_version,
            item.source_record_id,
        ):
            validate_safe_rca_text(label, max_length=128)
        key = (
            item.tenant_id,
            item.environment,
            item.service_id,
            item.source,
            item.provider,
            item.source_version,
            item.source_record_id,
        )
        observation = (
            item.category,
            item.unit,
            item.observed_value,
            item.start_at,
            item.end_at,
            item.missing_reason,
            item.redacted,
            item.provenance_fingerprint,
        )
        if key in physical and physical[key] != observation:
            raise ValueError("Conflicting observations for a physical evidence record")
        physical[key] = observation


def _evidence_availability(
    candidate: CandidateCause, policy: RCAPolicyConfig, context: RCAContextSnapshot
) -> tuple[ComponentAvailability, ...]:
    """Describe observation coverage, without computing any component value.

    Positive attached observations survive partial providers. For an absent vote,
    reason precedence is missing provider, truncated provider, redacted record,
    missing record. Every affected item still retains its own disposition.
    """
    compatibility = next(
        c
        for c in policy.compatibility_map
        if c.cause_category.value == candidate.category
    )
    rules = {r.category.value: r for r in policy.symptom_rules}
    enabled = {p.provider.value for p in policy.providers if p.enabled}
    coverage = {p.provider: p for p in context.providers}
    disabled = {c.value for c in policy.scoring.unavailable_components}
    rows = []
    components: tuple[EvidenceComponent, ...] = ("contradiction", "symptom", "temporal")
    for component in components:
        reason: Reason | None = None
        if component in disabled:
            reason = "POLICY_DISABLED"
        elif candidate.category == CauseCategory.UNKNOWN_CAUSE.value:
            reason = "NO_APPLICABLE_RULE"
        elif component == "temporal":
            if not candidate.supporting_evidence:
                reason = "MISSING_ONSET"
        else:
            categories = (
                compatibility.compatible_symptoms
                if component == "symptom"
                else compatibility.contradictory_symptoms
            )
            observed_ids = (
                candidate.supporting_evidence
                if component == "symptom"
                else candidate.contradictory_evidence
            )
            providers = {rules[c.value].provider.value for c in categories} & enabled
            if not providers:
                reason = "NO_APPLICABLE_RULE"
            elif not observed_ids:
                if any(
                    p not in coverage or not coverage[p].available for p in providers
                ):
                    reason = "MISSING_PROVIDER"
                elif any(coverage[p].truncated for p in providers):
                    reason = "TRUNCATED_PROVIDER"
                else:
                    category_values = {c.value for c in categories}
                    incomplete = tuple(
                        e
                        for e in context.evidence
                        if e.service_id == candidate.service_id
                        and e.provider in providers
                        and e.observed_value is None
                        and (
                            e.category in category_values
                            or rules[e.category].role
                            == SymptomRole.UNCLASSIFIED_SYMPTOM
                        )
                    )
                    if any(e.redacted for e in incomplete):
                        reason = "REDACTED"
                    elif incomplete:
                        reason = "MISSING_MEASUREMENT"
        rows.append(
            ComponentAvailability(
                component=component, available=reason is None, reason=reason
            )
        )
    return tuple(rows)


def _group_observed_evidence(
    candidate: CandidateCause,
    context: RCAContextSnapshot,
    availability: tuple[ComponentAvailability, ...],
) -> tuple[tuple[EvidenceVoteGroup, ...], tuple[EvidenceDisposition, ...]]:
    """One informational vote family per candidate, role and category; retain IDs."""
    evidence = {e.evidence_id: e for e in context.evidence}
    available = {a.component for a in availability if a.available}
    support_roles: tuple[EvidenceComponent, ...] = tuple(
        c for c in ("symptom", "temporal") if c in available
    )
    roles: dict[Literal["SUPPORT", "CONTRADICTION"], tuple[EvidenceComponent, ...]] = {
        "SUPPORT": support_roles,
        "CONTRADICTION": ("contradiction",) if "contradiction" in available else (),
    }
    buckets: dict[
        tuple[Literal["SUPPORT", "CONTRADICTION"], str], list[EvidenceItem]
    ] = {}
    selected = {
        "SUPPORT": candidate.supporting_evidence,
        "CONTRADICTION": candidate.contradictory_evidence,
    }
    for role, role_components in roles.items():
        if not role_components:
            continue
        for eid in selected[role]:
            item = evidence[eid]
            buckets.setdefault((role, item.category), []).append(item)
    groups = []
    membership: dict[UUID, tuple[EvidenceVoteGroup, tuple[EvidenceComponent, ...]]] = {}
    for (role, category), items in buckets.items():
        ids = tuple(sorted((item.evidence_id for item in items), key=str))
        group = EvidenceVoteGroup(
            group_id=hashlib.sha256(
                _canonical_bytes([str(candidate.candidate_id), role, category], 4096)
            ).hexdigest(),
            candidate_id=candidate.candidate_id,
            role=role,
            category=SymptomCategory(category),
            evidence_ids=ids,
            representative_evidence_id=ids[0],
            earliest_observed_at=min(item.start_at for item in items),
            observed_vote=1,
        )
        groups.append(group)
        for eid in ids:
            membership[eid] = group, roles[role]
    dispositions = []
    support = set(candidate.supporting_evidence)
    contradictory = set(candidate.contradictory_evidence)
    for item in context.evidence:
        group_id = None
        component_roles: tuple[EvidenceComponent, ...] = ()
        reason: Reason
        if item.evidence_id in membership:
            group, component_roles = membership[item.evidence_id]
            group_id = group.group_id
            if item.evidence_id != group.representative_evidence_id:
                reason = "CORRELATED_COPY"
            else:
                reason = (
                    "OBSERVED_SUPPORT"
                    if group.role == "SUPPORT"
                    else "OBSERVED_CONTRADICTION"
                )
        elif item.service_id != candidate.service_id:
            reason = "NOT_CANDIDATE_SERVICE"
        elif item.redacted:
            reason = "REDACTED"
        elif item.observed_value is None:
            reason = "MISSING_MEASUREMENT"
        elif candidate.category == CauseCategory.UNKNOWN_CAUSE.value:
            reason = "NO_APPLICABLE_RULE"
        elif item.evidence_id in support or item.evidence_id in contradictory:
            reason = "POLICY_DISABLED"
        else:
            reason = "NOT_COMPATIBLE_CATEGORY"
        dispositions.append(
            EvidenceDisposition(
                evidence_id=item.evidence_id,
                candidate_id=candidate.candidate_id,
                component_roles=component_roles,
                reason=reason,
                group_id=group_id,
            )
        )
    return tuple(sorted(groups, key=lambda g: g.group_id)), tuple(dispositions)


def prepare_scoring_evidence(
    *,
    candidate_id: UUID,
    generation: CandidateGenerationResult,
    admitted: AdmittedGraphContext,
    context: RCAContextSnapshot,
) -> PreparedScoringEvidence:
    """Authenticate, deduplicate and prepare observed evidence for one included candidate.

    No feature values, weighted scores, graph traversal or new candidates are
    produced. A distinct-ID copy is retained in its one-vote category family;
    inconsistent copies of a physical record reject the entire call.
    """
    try:
        if type(candidate_id) is not UUID:
            raise ValueError("Exact candidate UUID required")
        if (
            type(generation) is not CandidateGenerationResult
            or type(admitted) is not AdmittedGraphContext
            or type(context) is not RCAContextSnapshot
        ):
            raise ValueError("Exact bound input contracts required")
        # Bind owned revalidated snapshots, then use those same snapshots. Do not
        # reread caller-owned model internals after establishing their pins.
        admitted = _fresh(admitted, AdmittedGraphContext)
        context = _fresh(context, RCAContextSnapshot)
        generation = validate_candidate_generation_binding(
            result=generation, admitted=admitted, context=context
        )
        _validate_physical_observations(context.evidence)
        candidate = next(
            (c for c in generation.candidates if c.candidate_id == candidate_id), None
        )
        if candidate is None:
            raise ValueError("Candidate is not included in the bound generation")
    except (RCALimitError, BlastRadiusLimitError):
        raise RCAScoringLimitError(
            "Evidence preparation input limit exceeded",
            failure=_failure(FailureCode.LIMIT_EXCEEDED),
        ) from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise RCAScoringError(
            "Invalid evidence preparation input",
            failure=_failure(FailureCode.INVALID_HANDOFF),
        ) from None
    except Exception:
        raise RCAScoringError(
            "Evidence preparation failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None
    try:
        prepared = _prepare_candidate_evidence(candidate, admitted, context)
        fresh = _fresh(prepared, PreparedScoringEvidence)
        _canonical_bytes(
            fresh.model_dump(mode="json"),
            min(admitted.policy.limits.max_analysis_bytes, MAX_ANALYSIS_BYTES),
        )
        return fresh
    except (RCALimitError, BlastRadiusLimitError):
        raise RCAScoringLimitError(
            "Evidence preparation output limit exceeded",
            failure=_failure(FailureCode.LIMIT_EXCEEDED),
        ) from None
    except Exception:
        raise RCAScoringError(
            "Evidence preparation failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def _prepare_candidate_evidence(
    candidate: CandidateCause,
    admitted: AdmittedGraphContext,
    context: RCAContextSnapshot,
) -> PreparedScoringEvidence:
    """Operate only on the owned, authenticated inputs of a public entry point."""
    availability = _evidence_availability(candidate, admitted.policy, context)
    groups, dispositions = _group_observed_evidence(candidate, context, availability)
    temporal = next(a for a in availability if a.component == "temporal")
    observed = {e.evidence_id: e for e in context.evidence}
    return PreparedScoringEvidence(
        candidate_id=candidate.candidate_id,
        evidence_groups=groups,
        evidence_dispositions=dispositions,
        temporal_onset=(
            min(observed[eid].start_at for eid in candidate.supporting_evidence)
            if temporal.available
            else None
        ),
        unavailable_reasons=availability,
    )


def _temporal_fraction(anchor: datetime, onset: datetime | None) -> tuple[int, int]:
    """D56-03: exact microseconds, including the 300-second boundary."""
    if onset is None:
        return (0, 1)
    delta = anchor - onset
    micros = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    if micros == 0:
        return (1, 2)
    return (1, 1) if 0 < micros <= 300_000_000 else (0, 1)


def _component_score(values: dict[Component, tuple[int, int]]) -> Decimal:
    """Clamp once and round once using integers; never touch Decimal context."""
    if set(values) != set(_WEIGHTS):
        raise ValueError("Exactly four components required")
    for value in values.values():
        _integers(value)
        if not 0 <= Fraction(*value) <= 1:
            raise ValueError("Component outside unit range")
    total = sum(
        (Fraction(*values[name]) * weight for name, weight in _WEIGHTS.items()),
        Fraction(0),
    )
    scaled = max(Fraction(0), min(Fraction(100), total)) * 100
    q, r = divmod(scaled.numerator, scaled.denominator)
    q += int(2 * r > scaled.denominator or (2 * r == scaled.denominator and q % 2))
    return Decimal(f"{q // 100}.{q % 100:02d}")


def _reverse_adjacency(admitted: AdmittedGraphContext) -> dict[UUID, set[UUID]]:
    """Build once from the full pinned graph, excluding external bridges."""
    allowed = {
        node.service_id
        for node in admitted.topology_snapshot.nodes
        if node.service_type.value
        not in admitted.policy.traversal.exclude_service_types
    }
    reverse: dict[UUID, set[UUID]] = {sid: set() for sid in allowed}
    for edge in admitted.topology_snapshot.edges:
        if (
            edge.upstream_service_id in allowed
            and edge.downstream_service_id in allowed
        ):
            reverse[edge.downstream_service_id].add(edge.upstream_service_id)
    return reverse


def _graph_coverage(
    service_id: UUID,
    admitted: AdmittedGraphContext,
    reverse: dict[UUID, set[UUID]],
) -> GraphCoverage:
    source = admitted.rca_input.source
    members = set(source.member_service_ids)
    missing = members - {n.service_id for n in admitted.topology_snapshot.nodes}
    reason: Reason | None = None
    if "graph" in admitted.policy.scoring.unavailable_components:
        reason = "POLICY_DISABLED"
    elif admitted.topology_staleness_reason is not None:
        reason = "TOPOLOGY_STALE"
    elif not admitted.topology_coverage.available:
        reason = "TOPOLOGY_UNAVAILABLE"
    elif missing:
        reason = "MEMBER_ABSENT"
    depths: dict[UUID, int] = {}
    hops = admitted.policy.traversal.max_hops
    if reason is None and service_id in reverse:
        depths[service_id] = 0
        queue = deque([service_id])
        while queue:
            current = queue.popleft()
            if depths[current] == hops:
                continue
            for neighbor in reverse[current]:
                if neighbor not in depths:
                    depths[neighbor] = depths[current] + 1
                    queue.append(neighbor)
    return GraphCoverage(
        direction="UPSTREAM",
        max_hops=hops,
        member_denominator=len(members),
        covered_members=tuple(
            CoveredMember(member_service_id=sid, minimum_depth=depths[sid])
            for sid in sorted(members & depths.keys(), key=str)
        ),
        missing_member_ids=tuple(sorted(missing, key=str)),
        graph_fingerprint=source.topology.snapshot_fingerprint,
        available=reason is None,
        unavailable_reason=reason,
    )


def _score_ledger(
    candidate: CandidateCause,
    admitted: AdmittedGraphContext,
    context: RCAContextSnapshot,
    graph: GraphCoverage,
) -> CandidateScoreLedger:
    prepared = _prepare_candidate_evidence(candidate, admitted, context)
    availability = {a.component: a for a in prepared.unavailable_reasons}
    values: dict[Component, tuple[int, int]] = {
        "temporal": _temporal_fraction(
            context.source.started_at, prepared.temporal_onset
        ),
        "graph": Fraction(
            len(graph.covered_members) if graph.available else 0,
            graph.member_denominator,
        ).as_integer_ratio(),
        "symptom": (
            int(
                availability["symptom"].available
                and bool(candidate.supporting_evidence)
            ),
            1,
        ),
        "contradiction": (
            int(
                availability["contradiction"].available
                and bool(candidate.contradictory_evidence)
            ),
            1,
        ),
    }
    evidence = {e.evidence_id: e for e in context.evidence}
    source = context.source
    contributions = []
    for name in sorted(_WEIGHTS):
        component = name
        available = (
            graph.available
            if component == "graph"
            else availability[component].available
        )
        reason: Reason
        if not available:
            unavailable = (
                graph.unavailable_reason
                if component == "graph"
                else availability[component].reason
            )
            assert unavailable is not None
            reason = unavailable
        else:
            reasons: dict[Component, Reason] = {
                "graph": "REACHABILITY_MEASURED",
                "symptom": "OBSERVED_SUPPORT"
                if values[component][0]
                else "NO_MATCHING_SUPPORT",
                "contradiction": "OBSERVED_CONTRADICTION"
                if values[component][0]
                else "NO_MATCHING_COUNTEREVIDENCE",
                "temporal": "SIMULTANEOUS_ONSET"
                if values[component] == (1, 2)
                else (
                    "OBSERVED_ONSET" if values[component][0] else "LATE_OR_STALE_ONSET"
                ),
            }
            reason = reasons[component]
        rows = tuple(
            d for d in prepared.evidence_dispositions if component in d.component_roles
        )
        ids = tuple(d.evidence_id for d in rows)
        refs = [
            SourceRef(kind="POLICY", id=None, fingerprint=admitted.policy_fingerprint)
        ]
        refs.extend(
            SourceRef(
                kind="EVIDENCE",
                id=eid,
                fingerprint=evidence[eid].provenance_fingerprint,
            )
            for eid in ids
        )
        if component == "temporal":
            refs.append(
                SourceRef(
                    kind="INCIDENT",
                    id=source.incident_id,
                    fingerprint=source.incident_revision_fingerprint,
                )
            )
        if component == "graph":
            refs.append(
                SourceRef(
                    kind="TOPOLOGY",
                    id=source.topology.topology_id,
                    fingerprint=source.topology.snapshot_fingerprint,
                )
            )
        weighted = Fraction(*values[component]) * _WEIGHTS[component]
        contributions.append(
            ComponentContribution(
                component=component,
                value=values[component],
                signed_weighted_value=weighted.as_integer_ratio(),
                availability="AVAILABLE" if available else "UNAVAILABLE",
                reason=reason,
                evidence_ids=ids,
                group_ids=tuple(
                    sorted({d.group_id for d in rows if d.group_id is not None})
                ),
                source_refs=tuple(
                    sorted(refs, key=lambda r: (r.kind, str(r.id or ""), r.fingerprint))
                ),
            )
        )
    roles = tuple(
        sorted(
            set(candidate.supporting_evidence) | set(candidate.contradictory_evidence),
            key=str,
        )
    )
    assumptions = [
        AssumptionDisposition(
            key=key.value,
            disposition="RETAINED_LIMITATION",
            reason="RETAINED_CANDIDATE_LIMITATION",
            evidence_ids=roles,
        )
        for key, text in UNRESOLVED_ASSUMPTION_TEMPLATES.items()
        if text in candidate.unresolved_assumptions
    ]
    for key, reason in _REJECTED.items():
        linked = tuple(
            eid
            for eid in roles
            if (
                (
                    key == "INFER_DEPLOYMENT_IS_CAUSE"
                    and evidence[eid].category == "change.deployment_config"
                )
                or (
                    key == "INFER_LOG_COUNT_IS_STRENGTH"
                    and evidence[eid].source == "LOG"
                )
            )
        )
        assumptions.append(
            AssumptionDisposition(
                key=key,
                disposition="REJECTED_INFERENCE",
                reason=reason,
                evidence_ids=linked,
            )
        )
    return CandidateScoreLedger(
        candidate_id=candidate.candidate_id,
        components=ScoreComponents(
            candidate_id=candidate.candidate_id,
            **values,
            unavailable=tuple(
                c.component for c in contributions if c.availability == "UNAVAILABLE"
            ),
            score=_component_score(values),
        ),
        contributions=tuple(contributions),
        evidence_groups=prepared.evidence_groups,
        evidence_dispositions=prepared.evidence_dispositions,
        assumption_dispositions=tuple(sorted(assumptions, key=lambda a: a.key)),
        graph_coverage=graph,
    )


def _scoring_inputs(
    generation: CandidateGenerationResult,
    admitted: AdmittedGraphContext,
    context: RCAContextSnapshot,
) -> tuple[CandidateGenerationResult, AdmittedGraphContext, RCAContextSnapshot]:
    try:
        if (
            type(generation) is not CandidateGenerationResult
            or type(admitted) is not AdmittedGraphContext
            or type(context) is not RCAContextSnapshot
        ):
            raise ValueError("Exact scoring input contracts required")
        admitted = _fresh(admitted, AdmittedGraphContext)
        context = _fresh(context, RCAContextSnapshot)
        generation = validate_candidate_generation_binding(
            result=generation, admitted=admitted, context=context
        )
        _validate_physical_observations(context.evidence)
        return generation, admitted, context
    except (RCALimitError, BlastRadiusLimitError):
        raise RCAScoringLimitError(
            "Scoring input limit exceeded", failure=_failure(FailureCode.LIMIT_EXCEEDED)
        ) from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise RCAScoringError(
            "Invalid scoring input", failure=_failure(FailureCode.INVALID_HANDOFF)
        ) from None
    except Exception:
        raise RCAScoringError(
            "Scoring failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def score_candidate(
    *,
    candidate_id: UUID,
    generation: CandidateGenerationResult,
    admitted: AdmittedGraphContext,
    context: RCAContextSnapshot,
) -> CandidateScoreLedger:
    """Score one included candidate against fully authenticated operational inputs."""
    generation, admitted, context = _scoring_inputs(generation, admitted, context)
    candidate = next(
        (c for c in generation.candidates if c.candidate_id == candidate_id), None
    )
    if type(candidate_id) is not UUID or candidate is None:
        raise RCAScoringError(
            "Included candidate UUID required",
            failure=_failure(FailureCode.INVALID_HANDOFF),
        )
    try:
        graph = _graph_coverage(
            candidate.service_id, admitted, _reverse_adjacency(admitted)
        )
        ledger = _score_ledger(candidate, admitted, context, graph)
        _canonical_bytes(
            ledger.model_dump(mode="json"),
            min(admitted.policy.limits.max_analysis_bytes, MAX_ANALYSIS_BYTES),
        )
        return _fresh(ledger, CandidateScoreLedger)
    except (RCALimitError, BlastRadiusLimitError):
        raise RCAScoringLimitError(
            "Scoring output limit exceeded",
            failure=_failure(FailureCode.LIMIT_EXCEEDED),
        ) from None
    except Exception:
        raise RCAScoringError(
            "Scoring failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def score_candidates(
    *,
    generation: CandidateGenerationResult,
    admitted: AdmittedGraphContext,
    context: RCAContextSnapshot,
) -> ScoringResult:
    """Score every included candidate in generation identity order, without ranking."""
    generation, admitted, context = _scoring_inputs(generation, admitted, context)
    try:
        reverse = _reverse_adjacency(admitted)
        graph_by_service = {
            sid: _graph_coverage(sid, admitted, reverse)
            for sid in {c.service_id for c in generation.candidates}
        }
        ledgers = tuple(
            _score_ledger(c, admitted, context, graph_by_service[c.service_id])
            for c in generation.candidates
        )
        limits: set[
            tuple[Literal["CANDIDATES", "PROVIDER", "TOPOLOGY"], str, UUID | str | None]
        ] = {("CANDIDATES", r.value, None) for r in generation.truncation_reasons}
        for coverage in context.providers:
            if not coverage.available:
                assert coverage.reason is not None
                limits.add(("PROVIDER", coverage.reason.value, coverage.provider))
            if coverage.truncated:
                limits.add(("PROVIDER", "PROVIDER_TRUNCATED", coverage.provider))
        if admitted.topology_staleness_reason is not None:
            limits.add(
                ("TOPOLOGY", "TOPOLOGY_STALE", context.source.topology.topology_id)
            )
        result = ScoringResult.create(
            execution=admitted.rca_input.execution,
            source_context_fingerprint=context.context_fingerprint,
            admitted_context_fingerprint=admitted.admitted_context_fingerprint,
            policy_fingerprint=admitted.policy_fingerprint,
            generation_fingerprint=generation.generation_fingerprint,
            context_limitations=tuple(
                ContextLimitation(source=source, key=key, reference_id=ref)
                for source, key, ref in sorted(
                    limits, key=lambda row: (row[0], row[1], str(row[2] or ""))
                )
            ),
            candidate_ledgers=ledgers,
        )
        return validate_scoring_binding(
            result=result, generation=generation, admitted=admitted, context=context
        )
    except (RCALimitError, BlastRadiusLimitError):
        raise RCAScoringLimitError(
            "Scoring output limit exceeded",
            failure=_failure(FailureCode.LIMIT_EXCEEDED),
        ) from None
    except Exception:
        raise RCAScoringError(
            "Scoring failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def score_candidates_from_assembly(
    *,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
) -> ScoringResult:
    """Use the existing assembly binding; never requery or reconstruct context."""
    try:
        if type(assembly) is not RCAContextAssemblyResult:
            raise ValueError("Exact assembly contract required")
        assembly = _fresh(assembly, RCAContextAssemblyResult)
        generation = validate_candidate_generation_binding_from_assembly(
            result=generation, assembly=assembly
        )
    except (RCALimitError, BlastRadiusLimitError):
        raise RCAScoringLimitError(
            "Scoring assembly limit exceeded",
            failure=_failure(FailureCode.LIMIT_EXCEEDED),
        ) from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise RCAScoringError(
            "Invalid scoring assembly", failure=_failure(FailureCode.INVALID_HANDOFF)
        ) from None
    except Exception:
        raise RCAScoringError(
            "Scoring failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None
    return score_candidates(
        generation=generation, admitted=assembly.admitted, context=assembly.context
    )
