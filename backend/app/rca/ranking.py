"""Immutable ranking contracts, bounded codecs and internal ordering helpers.

Decoding checks structural consistency, not source authenticity. Service/category,
policy selection, support eligibility, provider states and generation mirrors need
the source-bound validator. Public decisions own and validate their inputs and
recompute the approved scorer before deriving hypotheses and abstention.
"""

from __future__ import annotations

import hashlib
from decimal import Decimal
from fractions import Fraction
from math import gcd
from typing import Annotated, Any, Literal, Self, TypeVar
from uuid import UUID

from pydantic import (
    BeforeValidator,
    Field,
    TypeAdapter,
    ValidationInfo,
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
    CandidateTruncationReason,
    validate_candidate_generation_binding_from_assembly,
)
from app.rca.config import (
    CauseCategory,
    RCAPolicyConfig,
    RCAProviderId,
    RCAProviderTier,
    ScoreComponentName,
    compute_policy_fingerprint,
)
from app.rca.errors import RCAContractError, RCALimitError
from app.rca.context import RCAContextAssemblyResult
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    MAX_CONTEXT_BYTES,
    AnalysisStatus,
    CanonicalUUID,
    Confidence,
    Contract,
    DispositionReason,
    FailureCode,
    Fingerprint,
    RCAFailure,
    RCAContextSnapshot,
    Score,
)
from app.rca.scoring import (
    CandidateScoreLedger,
    ScoringResult,
    RCAScoringError,
    score_candidates_from_assembly,
    serialize_scoring_result,
)

_T = TypeVar("_T")
_BLOCKERS = (
    DispositionReason.PROVIDER_FAILURE,
    DispositionReason.NO_CANDIDATES,
    DispositionReason.MISSING_CONTEXT,
    DispositionReason.TRUNCATED,
    DispositionReason.NO_DIRECT_SUPPORT,
    DispositionReason.BELOW_THRESHOLD,
    DispositionReason.TIE_OR_MARGIN,
)
IDs = Annotated[tuple[CanonicalUUID, ...], Field(max_length=256)]
ProviderIDs = Annotated[tuple[RCAProviderId, ...], Field(max_length=4)]
Components = Annotated[tuple[ScoreComponentName, ...], Field(max_length=4)]
_SCORE_ADAPTER = TypeAdapter(Score)


def _ordered(values: tuple[_T, ...]) -> tuple[_T, ...]:
    keys = tuple(str(v) for v in values)
    if keys != tuple(sorted(set(keys))):
        raise ValueError("Set fields require sorted distinct values")
    return values


def _fraction(value: Any, info: ValidationInfo) -> tuple[int, int]:
    container = list if info.mode == "json" else tuple
    if type(value) is not container or len(value) != 2:
        raise ValueError("Fraction requires exactly two strict integers")
    n, d = value
    if (
        type(n) is not int  # noqa: E721
        or type(d) is not int  # noqa: E721
        or not 0 <= n <= d <= 4
        or d == 0
        or gcd(n, d) != 1
    ):
        raise ValueError("Fraction must be bounded and reduced")
    return n, d


CoverageFraction = Annotated[tuple[int, int], BeforeValidator(_fraction)]


def _ratio_matches(value: tuple[int, int], numerator: int, denominator: int) -> None:
    if denominator == 0 or Fraction(*value) != Fraction(numerator, denominator):
        raise ValueError("Coverage fraction differs from retained sets")


def _failure(code: FailureCode) -> RCAFailure:
    return RCAFailure(stage="SCORING", code=code, recoverable=False)


def _checked_failure(failure: RCAFailure, *, limit: bool = False) -> RCAFailure:
    if type(failure) is not RCAFailure:
        raise ValueError("Exact immutable failure required")
    fresh = _fresh(failure, RCAFailure)
    allowed = (
        {FailureCode.LIMIT_EXCEEDED}
        if limit
        else {
            FailureCode.INVALID_HANDOFF,
            FailureCode.LIMIT_EXCEEDED,
            FailureCode.SCORING_FAILURE,
        }
    )
    if fresh.stage != "SCORING" or fresh.recoverable or fresh.code not in allowed:
        raise ValueError("Invalid ranking failure")
    return fresh


class RCARankingError(RCAContractError):
    """Bounded failure without retained arbitrary exception diagnostics."""

    def __init__(self, message: str, *, failure: RCAFailure) -> None:
        super().__init__(message)
        self._failure = _checked_failure(failure)

    @property
    def failure(self) -> RCAFailure:
        return self._failure


class RCARankingLimitError(RCALimitError):
    def __init__(self, message: str, *, failure: RCAFailure) -> None:
        super().__init__(message)
        self._failure = _checked_failure(failure, limit=True)

    @property
    def failure(self) -> RCAFailure:
        return self._failure


class DecisionMethod(Contract):
    method_id: Literal["score_div_100"]
    confidence_method_version: Literal["rca-confidence-score-div-100/1.0"]
    ranking_rule_version: Literal["rca-ranking-score-service-category/1.0"]
    coverage_rule_version: Literal["rca-coverage/1.0"]
    abstention_rule_version: Literal["rca-abstention/1.0"]
    confidence_semantics: Literal["HEURISTIC_UNCALIBRATED"]
    validation_status: Literal["EVIDENCE_CHECKED"]
    calibration_status: Literal["NOT_CALIBRATED"]
    calibration_record_fingerprint: Literal[
        "f52ed518dedfc744b12a806946e0ac558e94c4e973b323beeee80ec7792f8cfd"
    ]


class ProviderCompleteness(Contract):
    enabled_ids: Annotated[ProviderIDs, Field(min_length=1)]
    required_ids: Annotated[ProviderIDs, Field(min_length=1)]
    available_ids: ProviderIDs
    complete_ids: ProviderIDs
    unavailable_ids: ProviderIDs
    truncated_ids: ProviderIDs
    fraction: CoverageFraction

    @model_validator(mode="after")
    def _sets(self) -> Self:
        for name in (
            "enabled_ids",
            "required_ids",
            "available_ids",
            "complete_ids",
            "unavailable_ids",
            "truncated_ids",
        ):
            _ordered(getattr(self, name))
        enabled, available, unavailable, truncated = (
            set(self.enabled_ids),
            set(self.available_ids),
            set(self.unavailable_ids),
            set(self.truncated_ids),
        )
        if (
            not set(self.required_ids) <= enabled
            or available & unavailable
            or available | unavailable != enabled
            or not truncated <= enabled
            or set(self.complete_ids) != available - truncated
        ):
            raise ValueError("Provider coverage sets disagree")
        _ratio_matches(self.fraction, len(self.complete_ids), len(self.enabled_ids))
        return self


class ComponentCoverage(Contract):
    active_components: Annotated[Components, Field(min_length=1)]
    available_active_components: Components
    unavailable_active_components: Components
    disabled_components: Components
    fraction: CoverageFraction

    @model_validator(mode="after")
    def _sets(self) -> Self:
        for name in (
            "active_components",
            "available_active_components",
            "unavailable_active_components",
            "disabled_components",
        ):
            _ordered(getattr(self, name))
        active, available, unavailable, disabled = (
            set(self.active_components),
            set(self.available_active_components),
            set(self.unavailable_active_components),
            set(self.disabled_components),
        )
        if (
            active & disabled
            or active | disabled != set(ScoreComponentName)
            or available & unavailable
            or available | unavailable != active
        ):
            raise ValueError("Component coverage sets disagree")
        _ratio_matches(self.fraction, len(available), len(active))
        return self


class CandidateRetention(Contract):
    retained_count: Annotated[int, Field(ge=0, le=64)]
    candidate_enumeration_complete: bool
    path_enumeration_complete: bool
    ledger_complete: bool
    unexplored_frontier_present: bool
    truncated: bool
    truncation_reasons: Annotated[
        tuple[CandidateTruncationReason, ...], Field(max_length=16)
    ]

    @model_validator(mode="after")
    def _retention(self) -> Self:
        _ordered(self.truncation_reasons)
        if self.truncated != bool(self.truncation_reasons):
            raise ValueError("Truncation reason mirror mismatch")
        if not self.truncated and (
            not self.candidate_enumeration_complete
            or not self.path_enumeration_complete
            or not self.ledger_complete
            or self.unexplored_frontier_present
        ):
            raise ValueError("Incomplete enumeration cannot claim nontruncation")
        return self


class RankingCoverage(Contract):
    providers: ProviderCompleteness
    candidates: CandidateRetention


class RankedCandidate(Contract):
    rank: Annotated[int, Field(ge=1, le=64)]
    candidate_id: CanonicalUUID
    service_id: CanonicalUUID
    category: CauseCategory
    score: Score
    confidence: Confidence
    direct_support_ids: IDs
    contradictory_evidence_ids: IDs
    component_coverage: ComponentCoverage

    @model_validator(mode="after")
    def _candidate(self) -> Self:
        _ordered(self.direct_support_ids)
        _ordered(self.contradictory_evidence_ids)
        if set(self.direct_support_ids) & set(self.contradictory_evidence_ids):
            raise ValueError("Support and contradiction must be distinct")
        if Fraction(self.confidence) != Fraction(self.score) / 100:
            raise ValueError("Confidence must equal recorded score divided by 100")
        return self


class RunnerUpDecision(Contract):
    candidate_id: CanonicalUUID | None
    score: Score | None
    margin: Score | None
    reason: Literal["NO_ALTERNATIVE"] | None

    @model_validator(mode="after")
    def _alternative(self) -> Self:
        absent = (self.candidate_id is None, self.score is None, self.margin is None)
        if (self.reason == "NO_ALTERNATIVE" and not all(absent)) or (
            self.reason is None and any(absent)
        ):
            raise ValueError("Runner-up nullability mismatch")
        return self


class EligibilityDecision(Contract):
    blockers: Annotated[tuple[DispositionReason, ...], Field(max_length=7)]
    context_complete: bool
    direct_support_present: bool
    score_threshold_met: bool | None
    margin_threshold_met: bool | None

    @model_validator(mode="after")
    def _precedence(self) -> Self:
        if self.blockers != tuple(b for b in _BLOCKERS if b in self.blockers):
            raise ValueError("Blockers must be distinct and in precedence order")
        return self


class RankingDecision(Contract):
    schema_version: Literal["rca-ranking/1.0"] = "rca-ranking/1.0"
    scoring_result: ScoringResult
    method: DecisionMethod
    ranked_candidates: Annotated[tuple[RankedCandidate, ...], Field(max_length=64)]
    displayed_candidate_ids: Annotated[tuple[CanonicalUUID, ...], Field(max_length=3)]
    accepted_candidate_id: CanonicalUUID | None
    unresolved_candidate_ids: Annotated[tuple[CanonicalUUID, ...], Field(max_length=64)]
    runner_up: RunnerUpDecision
    status: AnalysisStatus
    reason: DispositionReason | None
    eligibility: EligibilityDecision
    coverage: RankingCoverage
    failures: Annotated[tuple[RCAFailure, ...], Field(max_length=4)]
    decision_fingerprint: Fingerprint

    @model_validator(mode="after")
    def _structure(self) -> Self:
        rows = self.ranked_candidates
        ids = tuple(r.candidate_id for r in rows)
        ledgers = {r.candidate_id: r for r in self.scoring_result.candidate_ledgers}
        keys = tuple((-Fraction(r.score), str(r.service_id), r.category) for r in rows)
        if (
            len(ids) != len(set(ids))
            or set(ids) != set(ledgers)
            or keys != tuple(sorted(keys))
            or len(keys) != len(set(keys))
            or tuple(r.rank for r in rows) != tuple(range(1, len(rows) + 1))
            or self.coverage.candidates.retained_count != len(rows)
        ):
            raise ValueError("Rank order, membership or retained-count mismatch")
        for row in rows:
            ledger = ledgers[row.candidate_id]
            if row.score != ledger.components.score:
                raise ValueError("Recorded score mirror mismatch")
            support = {
                eid
                for group in ledger.evidence_groups
                if group.role == "SUPPORT"
                for eid in group.evidence_ids
            }
            contradiction = {
                eid
                for group in ledger.evidence_groups
                if group.role == "CONTRADICTION"
                for eid in group.evidence_ids
            }
            if (
                not set(row.direct_support_ids) <= support
                or not set(row.contradictory_evidence_ids) <= contradiction
            ):
                raise ValueError("Unresolved evidence role reference")
            cov = row.component_coverage
            available = {
                c.component
                for c in ledger.contributions
                if c.availability == "AVAILABLE"
            }
            if (
                set(cov.available_active_components)
                != set(cov.active_components) & available
            ):
                raise ValueError("Component availability mirror mismatch")
        if self.displayed_candidate_ids != ids[: len(self.displayed_candidate_ids)] or (
            bool(ids) != bool(self.displayed_candidate_ids)
        ):
            raise ValueError("Displayed candidates must be a nonempty ranked prefix")
        up = self.runner_up
        if len(rows) < 2:
            if up.reason != "NO_ALTERNATIVE":
                raise ValueError("No runner-up exists")
        elif (
            up.candidate_id != ids[1]
            or up.score != rows[1].score
            or up.margin is None
            or Fraction(up.margin) != Fraction(rows[0].score) - Fraction(rows[1].score)
        ):
            raise ValueError("Runner-up must refer to the full ranking")
        eligibility = self.eligibility
        if eligibility.direct_support_present != bool(
            rows and rows[0].direct_support_ids
        ):
            raise ValueError("Top support mirror mismatch")
        if eligibility.score_threshold_met != (rows[0].score >= 60 if rows else None):
            raise ValueError("Score threshold mirror mismatch")
        if eligibility.margin_threshold_met != (
            up.margin >= 10 if up.margin is not None else None
        ):
            raise ValueError("Margin threshold mirror mismatch")
        providers, retained = self.coverage.providers, self.coverage.candidates
        if eligibility.context_complete and (
            providers.enabled_ids != providers.complete_ids
            or retained.truncated
            or any(
                r.source == "TOPOLOGY" for r in self.scoring_result.context_limitations
            )
        ):
            raise ValueError("Incomplete retained context cannot claim completeness")
        blockers = eligibility.blockers
        for reason, applies in (
            (DispositionReason.PROVIDER_FAILURE, bool(self.failures)),
            (DispositionReason.NO_CANDIDATES, not rows),
            (
                DispositionReason.NO_DIRECT_SUPPORT,
                bool(rows) and not eligibility.direct_support_present,
            ),
            (
                DispositionReason.BELOW_THRESHOLD,
                eligibility.score_threshold_met is False,
            ),
            (
                DispositionReason.TIE_OR_MARGIN,
                eligibility.margin_threshold_met is False,
            ),
        ):
            if (reason in blockers) != applies:
                raise ValueError("Blocker and retained diagnostic disagree")
        if (not eligibility.context_complete) != bool(
            {DispositionReason.MISSING_CONTEXT, DispositionReason.TRUNCATED}
            & set(blockers)
        ):
            raise ValueError("Context blocker mirror mismatch")
        if retained.truncated and DispositionReason.TRUNCATED not in blockers:
            raise ValueError("Truncated generation requires a blocker")
        if any(f.recoverable for f in self.failures):
            raise ValueError("Only terminal assembly failures may be retained")
        first = blockers[0] if blockers else None
        expected_status = (
            (
                AnalysisStatus.PARTIAL_FAILURE
                if any(r.direct_support_ids for r in rows)
                else AnalysisStatus.FAILED
            )
            if first == DispositionReason.PROVIDER_FAILURE
            else (
                AnalysisStatus.AMBIGUOUS
                if first == DispositionReason.TIE_OR_MARGIN
                else AnalysisStatus.INSUFFICIENT_CONTEXT
                if first is not None
                else AnalysisStatus.COMPLETE
            )
        )
        if self.reason != first or self.status != expected_status:
            raise ValueError("Status/reason precedence mismatch")
        accepted = ids[0] if self.status == AnalysisStatus.COMPLETE else None
        if (
            self.accepted_candidate_id != accepted
            or self.unresolved_candidate_ids
            != tuple(cid for cid in ids if cid != accepted)
        ):
            raise ValueError("Accepted/unresolved candidate mirror mismatch")
        if self.decision_fingerprint != _fingerprint(self):
            raise ValueError("Decision fingerprint mismatch")
        return self

    @classmethod
    def create(cls, **fields: Any) -> Self:
        """Validate and fingerprint a capture; never derive a runtime decision."""
        try:
            allowed = set(cls.model_fields) - {"decision_fingerprint"}
            if set(fields) - allowed or not allowed - {"schema_version"} <= set(fields):
                raise ValueError("Exact captured fields required")
            provisional = cls.model_construct(**fields, decision_fingerprint="0" * 64)
            fingerprint = _fingerprint(provisional)
            result = _fresh(
                cls.model_construct(**fields, decision_fingerprint=fingerprint), cls
            )
            serialize_ranking_decision(result)
            return result
        except RCARankingLimitError:
            raise
        except BlastRadiusLimitError:
            raise RCARankingLimitError(
                "Ranking byte limit exceeded",
                failure=_failure(FailureCode.LIMIT_EXCEEDED),
            ) from None
        except (ValueError, TypeError, AttributeError, RecursionError):
            raise RCARankingError(
                "Invalid captured ranking contract",
                failure=_failure(FailureCode.INVALID_HANDOFF),
            ) from None
        except Exception:
            raise RCARankingError(
                "Ranking failed", failure=_failure(FailureCode.SCORING_FAILURE)
            ) from None


def _fingerprint(result: RankingDecision) -> str:
    return hashlib.sha256(
        _canonical_bytes(
            result.model_dump(mode="json", exclude={"decision_fingerprint"}),
            MAX_ANALYSIS_BYTES,
        )
    ).hexdigest()


def serialize_ranking_decision(result: RankingDecision) -> bytes:
    try:
        if type(result) is not RankingDecision:
            raise ValueError("Exact RankingDecision required")
        _canonical_bytes(result.model_dump(mode="json"), MAX_ANALYSIS_BYTES)
        fresh = _fresh(result, RankingDecision)
        return _canonical_bytes(fresh.model_dump(mode="json"), MAX_ANALYSIS_BYTES)
    except BlastRadiusLimitError:
        raise RCARankingLimitError(
            "Ranking byte limit exceeded", failure=_failure(FailureCode.LIMIT_EXCEEDED)
        ) from None
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise RCARankingError(
            "Invalid captured ranking contract",
            failure=_failure(FailureCode.INVALID_HANDOFF),
        ) from None
    except Exception:
        raise RCARankingError(
            "Ranking failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def deserialize_ranking_decision(raw: bytes) -> RankingDecision:
    try:
        if type(raw) is not bytes:  # noqa: E721
            raise ValueError("Wire input must be bytes")
        payload = _decode_object(raw, MAX_ANALYSIS_BYTES)
        result = RankingDecision.model_validate_json(
            _canonical_bytes(payload, MAX_ANALYSIS_BYTES)
        )
        serialize_ranking_decision(result)
        return result
    except BlastRadiusLimitError:
        raise RCARankingLimitError(
            "Ranking byte limit exceeded", failure=_failure(FailureCode.LIMIT_EXCEEDED)
        ) from None
    except RCARankingLimitError:
        raise
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise RCARankingError(
            "Invalid captured ranking contract",
            failure=_failure(FailureCode.INVALID_HANDOFF),
        ) from None
    except Exception:
        raise RCARankingError(
            "Ranking failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def _ordered_candidate_ids(
    *,
    scoring: ScoringResult,
    generation: CandidateGenerationResult,
    max_candidates: int,
) -> tuple[UUID, ...]:
    """Order the complete locally reconciled set, without deriving scores.

    This internal helper does not authenticate operational sources or policy
    selection; the later AB1 entry owns that boundary and score recomputation.
    """
    try:
        if (
            type(scoring) is not ScoringResult
            or type(generation) is not CandidateGenerationResult
        ):
            raise ValueError("Exact scoring and generation contracts required")
        if type(max_candidates) is not int or not 1 <= max_candidates <= 64:  # noqa: E721
            raise ValueError("Invalid candidate limit")
        if (
            len(scoring.candidate_ledgers) > max_candidates
            or len(generation.candidates) > max_candidates
        ):
            raise RCARankingLimitError(
                "Candidate limit exceeded", failure=_failure(FailureCode.LIMIT_EXCEEDED)
            )
        scoring = _fresh(scoring, ScoringResult)
        generation = _fresh(generation, CandidateGenerationResult)
        if (
            scoring.generation_fingerprint != generation.generation_fingerprint
            or scoring.source_context_fingerprint
            != generation.source_context_fingerprint
            or scoring.admitted_context_fingerprint
            != generation.admitted_context_fingerprint
            or scoring.policy_fingerprint != generation.policy_fingerprint
        ):
            raise ValueError("Scoring/generation identity mismatch")
        by_id = {c.candidate_id: c for c in generation.candidates}
        if {c.candidate_id for c in scoring.candidate_ledgers} != set(by_id):
            raise ValueError("Complete candidate/score correspondence required")
        ordered = sorted(
            scoring.candidate_ledgers,
            key=lambda row: (
                -Fraction(row.components.score),
                str(by_id[row.candidate_id].service_id),
                by_id[row.candidate_id].category,
            ),
        )
        return tuple(row.candidate_id for row in ordered)
    except RCARankingLimitError:
        raise
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise RCARankingError(
            "Invalid ranking inputs", failure=_failure(FailureCode.INVALID_HANDOFF)
        ) from None
    except Exception:
        raise RCARankingError(
            "Ranking failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def _check_ranked_ids(ordered_ids: tuple[UUID, ...]) -> None:
    if type(ordered_ids) is not tuple or any(
        type(cid) is not UUID for cid in ordered_ids
    ):
        raise RCARankingError(
            "Native ranked UUID tuple required",
            failure=_failure(FailureCode.INVALID_HANDOFF),
        )
    if len(ordered_ids) > 64:
        raise RCARankingLimitError(
            "Candidate limit exceeded", failure=_failure(FailureCode.LIMIT_EXCEEDED)
        )
    if len(set(ordered_ids)) != len(ordered_ids):
        raise RCARankingError(
            "Duplicate ranked candidate", failure=_failure(FailureCode.INVALID_HANDOFF)
        )


def _displayed_candidate_ids(
    ordered_ids: tuple[UUID, ...], *, top_k: int
) -> tuple[UUID, ...]:
    """Return a prefix without dropping any IDs from the owned full ranking."""
    _check_ranked_ids(ordered_ids)
    if type(top_k) is not int or not 1 <= top_k <= 3:  # noqa: E721
        raise RCARankingError(
            "Invalid display limit", failure=_failure(FailureCode.INVALID_HANDOFF)
        )
    return ordered_ids[:top_k]


def _runner_up_decision(
    *,
    ordered_ids: tuple[UUID, ...],
    scoring: ScoringResult,
    generation: CandidateGenerationResult,
) -> RunnerUpDecision:
    """Measure the second of the complete order supplied by the ordering helper.

    Reconcile the entire canonical order, including service/category ties, so a
    display prefix or an independently reordered tied set cannot be substituted.
    """
    try:
        _check_ranked_ids(ordered_ids)
        if ordered_ids != _ordered_candidate_ids(
            scoring=scoring, generation=generation, max_candidates=64
        ):
            raise ValueError("Runner-up requires the complete canonical ranking")
        scoring = _fresh(scoring, ScoringResult)
        scores = {
            row.candidate_id: row.components.score for row in scoring.candidate_ledgers
        }
        values = tuple(Fraction(scores[cid]) for cid in ordered_ids)
        if len(ordered_ids) < 2:
            return RunnerUpDecision(
                candidate_id=None, score=None, margin=None, reason="NO_ALTERNATIVE"
            )
        cents = int((values[0] - values[1]) * 100)
        return RunnerUpDecision(
            candidate_id=ordered_ids[1],
            score=scores[ordered_ids[1]],
            margin=Decimal(f"{cents // 100}.{cents % 100:02d}"),
            reason=None,
        )
    except (RCARankingError, RCARankingLimitError):
        raise
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise RCARankingError(
            "Invalid runner-up inputs", failure=_failure(FailureCode.INVALID_HANDOFF)
        ) from None
    except Exception:
        raise RCARankingError(
            "Ranking failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def _confidence(score: Decimal) -> Decimal:
    """Exact score/100, without normalization, a floor, or calibration fitting."""
    try:
        if type(score) is not Decimal:
            raise ValueError("Native recorded Score required")
        value = _SCORE_ADAPTER.validate_python(score)
        cents = int(format(value, ".2f").replace(".", ""))
        return Decimal(f"{cents // 10000}.{cents % 10000:04d}")
    except (ValueError, TypeError, ArithmeticError):
        raise RCARankingError(
            "Invalid recorded score", failure=_failure(FailureCode.INVALID_HANDOFF)
        ) from None
    except Exception:
        raise RCARankingError(
            "Confidence calculation failed",
            failure=_failure(FailureCode.SCORING_FAILURE),
        ) from None


def _decision_method() -> DecisionMethod:
    """Portable frozen no-fit method identity, with no external artifact lookup."""
    return DecisionMethod(
        method_id="score_div_100",
        confidence_method_version="rca-confidence-score-div-100/1.0",
        ranking_rule_version="rca-ranking-score-service-category/1.0",
        coverage_rule_version="rca-coverage/1.0",
        abstention_rule_version="rca-abstention/1.0",
        confidence_semantics="HEURISTIC_UNCALIBRATED",
        validation_status="EVIDENCE_CHECKED",
        calibration_status="NOT_CALIBRATED",
        calibration_record_fingerprint="f52ed518dedfc744b12a806946e0ac558e94c4e973b323beeee80ec7792f8cfd",
    )


def _coverage_fraction(numerator: int, denominator: int) -> tuple[int, int]:
    value = Fraction(numerator, denominator)
    return value.numerator, value.denominator


def _provider_coverage(
    *, context: RCAContextSnapshot, policy: RCAPolicyConfig
) -> ProviderCompleteness:
    """Diagnostic completeness of the selected enabled provider set."""
    try:
        if (
            type(context) is not RCAContextSnapshot
            or type(policy) is not RCAPolicyConfig
        ):
            raise ValueError("Exact context and policy required")
        context = _fresh(context, RCAContextSnapshot)
        policy = _fresh(policy, RCAPolicyConfig)
        enabled = tuple(p.provider for p in policy.providers if p.enabled)
        by_id = {RCAProviderId(p.provider): p for p in context.providers}
        if set(by_id) != set(enabled):
            raise ValueError("Context must retain exactly the enabled providers")
        available = tuple(pid for pid in enabled if by_id[pid].available)
        complete = tuple(pid for pid in available if not by_id[pid].truncated)
        return ProviderCompleteness(
            enabled_ids=enabled,
            required_ids=tuple(
                p.provider
                for p in policy.providers
                if p.tier == RCAProviderTier.REQUIRED
            ),
            available_ids=available,
            complete_ids=complete,
            unavailable_ids=tuple(pid for pid in enabled if not by_id[pid].available),
            truncated_ids=tuple(pid for pid in enabled if by_id[pid].truncated),
            fraction=_coverage_fraction(len(complete), len(enabled)),
        )
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise RCARankingError(
            "Invalid provider coverage inputs",
            failure=_failure(FailureCode.INVALID_HANDOFF),
        ) from None
    except Exception:
        raise RCARankingError(
            "Provider coverage failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def _component_coverage(
    *, ledger: CandidateScoreLedger, policy: RCAPolicyConfig
) -> ComponentCoverage:
    """Measure availability of active rows, including available zero values."""
    try:
        if (
            type(ledger) is not CandidateScoreLedger
            or type(policy) is not RCAPolicyConfig
        ):
            raise ValueError("Exact score ledger and policy required")
        ledger = _fresh(ledger, CandidateScoreLedger)
        policy = _fresh(policy, RCAPolicyConfig)
        fingerprint = compute_policy_fingerprint(policy)
        for row in ledger.contributions:
            if tuple(
                ref.fingerprint for ref in row.source_refs if ref.kind == "POLICY"
            ) != (fingerprint,):
                raise ValueError("Contribution policy reference mismatch")
        active = policy.scoring.active_components
        available_rows = {
            row.component
            for row in ledger.contributions
            if row.availability == "AVAILABLE"
        }
        available = tuple(name for name in active if name.value in available_rows)
        return ComponentCoverage(
            active_components=active,
            available_active_components=available,
            unavailable_active_components=tuple(
                name for name in active if name not in available
            ),
            disabled_components=policy.scoring.unavailable_components,
            fraction=_coverage_fraction(len(available), len(active)),
        )
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise RCARankingError(
            "Invalid component coverage inputs",
            failure=_failure(FailureCode.INVALID_HANDOFF),
        ) from None
    except Exception:
        raise RCARankingError(
            "Component coverage failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def _candidate_retention(
    *,
    generation: CandidateGenerationResult,
    scoring: ScoringResult,
    policy: RCAPolicyConfig,
) -> CandidateRetention:
    """Retain exact bounded generation flags, without inventing a recall total."""
    try:
        if type(policy) is not RCAPolicyConfig:
            raise ValueError("Exact policy required")
        policy = _fresh(policy, RCAPolicyConfig)
        ordered = _ordered_candidate_ids(
            scoring=scoring,
            generation=generation,
            max_candidates=policy.limits.max_candidates,
        )
        generation = _fresh(generation, CandidateGenerationResult)
        if generation.policy_fingerprint != compute_policy_fingerprint(policy):
            raise ValueError("Selected policy fingerprint mismatch")
        ledger = generation.ledger
        return CandidateRetention(
            retained_count=len(ordered),
            candidate_enumeration_complete=ledger.candidate_enumeration_complete,
            path_enumeration_complete=ledger.path_enumeration_complete,
            ledger_complete=ledger.ledger_complete,
            unexplored_frontier_present=ledger.unexplored_frontier_present,
            truncated=generation.truncated,
            truncation_reasons=generation.truncation_reasons,
        )
    except (RCARankingError, RCARankingLimitError):
        raise
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise RCARankingError(
            "Invalid retention inputs", failure=_failure(FailureCode.INVALID_HANDOFF)
        ) from None
    except Exception:
        raise RCARankingError(
            "Candidate retention failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def _ranking_coverage(
    *,
    context: RCAContextSnapshot,
    generation: CandidateGenerationResult,
    scoring: ScoringResult,
    policy: RCAPolicyConfig,
) -> RankingCoverage:
    """Combine diagnostics only; no eligibility or accepted-answer decision."""
    try:
        providers = _provider_coverage(context=context, policy=policy)
        candidates = _candidate_retention(
            generation=generation, scoring=scoring, policy=policy
        )
        if scoring.source_context_fingerprint != context.context_fingerprint:
            raise ValueError("Context/scoring fingerprint mismatch")
        return RankingCoverage(providers=providers, candidates=candidates)
    except (RCARankingError, RCARankingLimitError):
        raise
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise RCARankingError(
            "Invalid ranking coverage inputs",
            failure=_failure(FailureCode.INVALID_HANDOFF),
        ) from None
    except Exception:
        raise RCARankingError(
            "Ranking coverage failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def _authenticated_ranking_inputs(
    *,
    scoring: ScoringResult,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
) -> tuple[ScoringResult, CandidateGenerationResult, RCAContextAssemblyResult]:
    """Own all inputs, bind them, and recompute the approved scorer once."""
    if (
        type(scoring) is not ScoringResult
        or type(generation) is not CandidateGenerationResult
        or type(assembly) is not RCAContextAssemblyResult
    ):
        raise ValueError("Exact scoring, generation and assembly required")
    # Enforce byte ceilings before Pydantic can wrap limit exceptions.
    _canonical_bytes(assembly.model_dump(mode="json"), 2 * MAX_CONTEXT_BYTES + 65536)
    policy = _fresh(assembly.admitted.policy, RCAPolicyConfig)
    _canonical_bytes(
        assembly.context.model_dump(mode="json"),
        min(MAX_CONTEXT_BYTES, policy.limits.max_context_bytes),
    )
    _canonical_bytes(generation.model_dump(mode="json"), MAX_CANDIDATE_GENERATION_BYTES)
    serialize_scoring_result(scoring)
    assembly = _fresh(assembly, RCAContextAssemblyResult)
    scoring = _fresh(scoring, ScoringResult)
    generation = _fresh(generation, CandidateGenerationResult)
    if any(f.recoverable for f in assembly.failures):
        raise ValueError("Only terminal assembly failures can enter a decision")
    generation = validate_candidate_generation_binding_from_assembly(
        result=generation, assembly=assembly
    )
    supplied = serialize_scoring_result(scoring)
    _canonical_bytes(
        scoring.model_dump(mode="json"),
        min(assembly.admitted.policy.limits.max_analysis_bytes, MAX_ANALYSIS_BYTES),
    )
    measured = score_candidates_from_assembly(generation=generation, assembly=assembly)
    if supplied != serialize_scoring_result(measured):
        raise ValueError("Scoring ledger differs from approved source recomputation")
    return scoring, generation, assembly


def _eligibility_decision(
    *,
    ranked: tuple[RankedCandidate, ...],
    runner_up: RunnerUpDecision,
    missing_context: bool,
    truncated: bool,
    failures: tuple[RCAFailure, ...],
    policy: RCAPolicyConfig,
) -> tuple[EligibilityDecision, AnalysisStatus, DispositionReason | None]:
    """Apply frozen precedence to already authenticated decision facts."""
    direct = bool(ranked and ranked[0].direct_support_ids)
    score_met = (
        ranked[0].score >= policy.confidence.complete_min_score if ranked else None
    )
    margin_met = (
        runner_up.margin >= policy.confidence.complete_min_margin
        if runner_up.margin is not None
        else None
    )
    applies = {
        DispositionReason.PROVIDER_FAILURE: bool(failures),
        DispositionReason.NO_CANDIDATES: not ranked,
        DispositionReason.MISSING_CONTEXT: missing_context,
        DispositionReason.TRUNCATED: truncated,
        DispositionReason.NO_DIRECT_SUPPORT: bool(ranked) and not direct,
        DispositionReason.BELOW_THRESHOLD: score_met is False,
        DispositionReason.TIE_OR_MARGIN: margin_met is False,
    }
    blockers = tuple(reason for reason in _BLOCKERS if applies[reason])
    eligibility = EligibilityDecision(
        blockers=blockers,
        context_complete=not (missing_context or truncated),
        direct_support_present=direct,
        score_threshold_met=score_met,
        margin_threshold_met=margin_met,
    )
    reason = blockers[0] if blockers else None
    if reason == DispositionReason.PROVIDER_FAILURE:
        status = (
            AnalysisStatus.PARTIAL_FAILURE
            if any(row.direct_support_ids for row in ranked)
            else AnalysisStatus.FAILED
        )
    elif reason == DispositionReason.TIE_OR_MARGIN:
        status = AnalysisStatus.AMBIGUOUS
    elif reason is not None:
        status = AnalysisStatus.INSUFFICIENT_CONTEXT
    else:
        status = AnalysisStatus.COMPLETE
    return eligibility, status, reason


def _ranking_decision_from_owned(
    *,
    scoring: ScoringResult,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
) -> RankingDecision:
    """Derive the full decision only after source authentication succeeds."""
    policy, context = assembly.admitted.policy, assembly.context
    ordered = _ordered_candidate_ids(
        scoring=scoring,
        generation=generation,
        max_candidates=policy.limits.max_candidates,
    )
    candidates = {row.candidate_id: row for row in generation.candidates}
    ledgers = {row.candidate_id: row for row in scoring.candidate_ledgers}
    evidence = {item.evidence_id: item for item in context.evidence}
    rows = []
    for rank, cid in enumerate(ordered, 1):
        candidate, ledger = candidates[cid], ledgers[cid]
        support = tuple(
            eid
            for eid in candidate.supporting_evidence
            if evidence[eid].service_id == candidate.service_id
            and evidence[eid].source != "TOPOLOGY"
            and not evidence[eid].redacted
            and evidence[eid].observed_value is not None
        )
        rows.append(
            RankedCandidate(
                rank=rank,
                candidate_id=cid,
                service_id=candidate.service_id,
                category=CauseCategory(candidate.category),
                score=ledger.components.score,
                confidence=_confidence(ledger.components.score),
                direct_support_ids=support,
                contradictory_evidence_ids=candidate.contradictory_evidence,
                component_coverage=_component_coverage(ledger=ledger, policy=policy),
            )
        )
    ranked = tuple(rows)
    runner = _runner_up_decision(
        ordered_ids=ordered, scoring=scoring, generation=generation
    )
    coverage = _ranking_coverage(
        context=context, generation=generation, scoring=scoring, policy=policy
    )
    missing = (
        bool(coverage.providers.unavailable_ids)
        or assembly.admitted.topology_staleness_reason is not None
    )
    truncated = (
        bool(coverage.providers.truncated_ids)
        or generation.truncated
        or context.source.topology_truncated
        or assembly.admitted.eligible_services_truncated
    )
    eligibility, status, reason = _eligibility_decision(
        ranked=ranked,
        runner_up=runner,
        missing_context=missing,
        truncated=truncated,
        failures=assembly.failures,
        policy=policy,
    )
    accepted = ordered[0] if status == AnalysisStatus.COMPLETE else None
    result = RankingDecision.create(
        scoring_result=scoring,
        method=_decision_method(),
        ranked_candidates=ranked,
        displayed_candidate_ids=_displayed_candidate_ids(
            ordered, top_k=policy.limits.top_k
        ),
        accepted_candidate_id=accepted,
        unresolved_candidate_ids=tuple(cid for cid in ordered if cid != accepted),
        runner_up=runner,
        status=status,
        reason=reason,
        eligibility=eligibility,
        coverage=coverage,
        failures=assembly.failures,
    )
    _canonical_bytes(
        result.model_dump(mode="json"),
        min(policy.limits.max_analysis_bytes, MAX_ANALYSIS_BYTES),
    )
    return result


def rank_hypotheses(
    *,
    scoring: ScoringResult,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
) -> RankingDecision:
    """Return an evidence-backed decision; perform no I/O, fitting or writes."""
    try:
        scoring, generation, assembly = _authenticated_ranking_inputs(
            scoring=scoring, generation=generation, assembly=assembly
        )
        return _ranking_decision_from_owned(
            scoring=scoring, generation=generation, assembly=assembly
        )
    except (RCARankingError, RCARankingLimitError):
        raise
    except (RCALimitError, BlastRadiusLimitError):
        raise RCARankingLimitError(
            "Ranking limit exceeded", failure=_failure(FailureCode.LIMIT_EXCEEDED)
        ) from None
    except RCAScoringError as exc:
        if exc.failure.code == FailureCode.LIMIT_EXCEEDED:
            raise RCARankingLimitError(
                "Scoring limit exceeded", failure=_failure(FailureCode.LIMIT_EXCEEDED)
            ) from None
        code = (
            FailureCode.SCORING_FAILURE
            if exc.failure.code == FailureCode.SCORING_FAILURE
            else FailureCode.INVALID_HANDOFF
        )
        raise RCARankingError(
            "Scoring authentication failed", failure=_failure(code)
        ) from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise RCARankingError(
            "Invalid ranking inputs", failure=_failure(FailureCode.INVALID_HANDOFF)
        ) from None
    except Exception:
        raise RCARankingError(
            "Ranking failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None


def validate_ranking_binding(
    *,
    result: RankingDecision,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
) -> RankingDecision:
    """Recompute source scoring once and compare every decision field."""
    try:
        if type(result) is not RankingDecision:
            raise ValueError("Exact ranking result required")
        serialize_ranking_decision(result)
        result = _fresh(result, RankingDecision)
        scoring, generation, assembly = _authenticated_ranking_inputs(
            scoring=result.scoring_result, generation=generation, assembly=assembly
        )
        expected = _ranking_decision_from_owned(
            scoring=scoring, generation=generation, assembly=assembly
        )
        if serialize_ranking_decision(result) != serialize_ranking_decision(expected):
            raise ValueError("Decision differs from authenticated sources")
        return result
    except (RCARankingError, RCARankingLimitError):
        raise
    except (RCALimitError, BlastRadiusLimitError):
        raise RCARankingLimitError(
            "Ranking limit exceeded", failure=_failure(FailureCode.LIMIT_EXCEEDED)
        ) from None
    except RCAScoringError as exc:
        if exc.failure.code == FailureCode.LIMIT_EXCEEDED:
            raise RCARankingLimitError(
                "Scoring limit exceeded", failure=_failure(FailureCode.LIMIT_EXCEEDED)
            ) from None
        code = (
            FailureCode.SCORING_FAILURE
            if exc.failure.code == FailureCode.SCORING_FAILURE
            else FailureCode.INVALID_HANDOFF
        )
        raise RCARankingError(
            "Scoring authentication failed", failure=_failure(code)
        ) from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise RCARankingError(
            "Invalid bound ranking", failure=_failure(FailureCode.INVALID_HANDOFF)
        ) from None
    except Exception:
        raise RCARankingError(
            "Ranking validation failed", failure=_failure(FailureCode.SCORING_FAILURE)
        ) from None
