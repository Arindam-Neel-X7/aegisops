"""Pure composition of the approved RCA stages over caller-bound durable inputs.

This module opens no database, provider, broker, worker or clock. The caller must
authenticate the checkpoint and independently measure the executed source bundle.
M1/RT1 own durable retrieval, claim fencing, execution deadlines and settlement.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any, TypeVar

from pydantic import TypeAdapter

from app.correlation.blast_radius import BlastRadiusLimitError, _fresh
from app.rca.candidates import generate_candidates_from_assembly
from app.rca.context import RCAContextAssemblyResult
from app.rca.errors import RCAContractError, RCALimitError
from app.rca.explanation import (
    ExplanationSourcePins,
    build_hypothesis_explanations,
    validate_hypothesis_explanations,
)
from app.rca.identity import compute_result_fingerprint
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    FailureCode,
    Fingerprint,
    RCAAnalysis,
)
from app.rca.persistence_contracts import (
    ExplanationValidationBundle,
    PersistedAnalysisRecord,
    PersistedContextSnapshotRecord,
    PersistedRequestRecord,
    RequestState,
)
from app.rca.ranking import rank_hypotheses
from app.rca.runtime_contracts import (
    RuntimeCheckpointPins,
    RuntimeCheckpointRecord,
    restore_runtime_checkpoint,
)
from app.rca.scoring import score_candidates_from_assembly
from app.rca.serialization import serialize_rca_contract
from app.rca.service import (
    AnalysisComputationInput,
    AnalysisComputationOutput,
    FailureStage,
    RCALifecycleExecutionError,
)

if TYPE_CHECKING:
    from app.rca.observability import RCAObserver
    from app.rca.observability_contracts import RCAObservationProvenance


class EngineReason(StrEnum):
    INVALID_INPUT = "INVALID_INPUT"
    EXECUTION_PIN_MISMATCH = "EXECUTION_PIN_MISMATCH"
    CHECKPOINT_MISMATCH = "CHECKPOINT_MISMATCH"
    CANDIDATE_FAILURE = "CANDIDATE_FAILURE"
    SCORING_FAILURE = "SCORING_FAILURE"
    RANKING_FAILURE = "RANKING_FAILURE"
    EXPLANATION_FAILURE = "EXPLANATION_FAILURE"
    RESULT_BINDING_FAILURE = "RESULT_BINDING_FAILURE"
    LIMIT_EXCEEDED = "LIMIT_EXCEEDED"
    PROCESSING_FAILURE = "PROCESSING_FAILURE"
    RECOVERABLE_CONTEXT = "RECOVERABLE_CONTEXT"


_ERRORS: dict[EngineReason, tuple[FailureStage, FailureCode, bool]] = {
    EngineReason.INVALID_INPUT: ("INPUT", FailureCode.INVALID_HANDOFF, False),
    EngineReason.EXECUTION_PIN_MISMATCH: (
        "INPUT",
        FailureCode.EXECUTION_PIN_MISMATCH,
        True,
    ),
    EngineReason.CHECKPOINT_MISMATCH: ("CONTEXT", FailureCode.CONTEXT_FAILURE, False),
    EngineReason.CANDIDATE_FAILURE: ("CANDIDATES", FailureCode.INVALID_HANDOFF, False),
    EngineReason.SCORING_FAILURE: ("SCORING", FailureCode.SCORING_FAILURE, False),
    EngineReason.RANKING_FAILURE: ("SCORING", FailureCode.SCORING_FAILURE, False),
    EngineReason.EXPLANATION_FAILURE: ("HANDOFF", FailureCode.INVALID_HANDOFF, False),
    EngineReason.RESULT_BINDING_FAILURE: (
        "HANDOFF",
        FailureCode.INVALID_HANDOFF,
        False,
    ),
    EngineReason.LIMIT_EXCEEDED: ("SCORING", FailureCode.LIMIT_EXCEEDED, False),
    EngineReason.PROCESSING_FAILURE: ("SCORING", FailureCode.SCORING_FAILURE, True),
    EngineReason.RECOVERABLE_CONTEXT: ("CONTEXT", FailureCode.CONTEXT_FAILURE, True),
}
_FINGERPRINT = TypeAdapter(Fingerprint)
T = TypeVar("T")


class RCAEngineError(RCALifecycleExecutionError):
    """Bounded lifecycle-compatible failure; never embeds an exception message."""

    def __init__(self, reason: EngineReason = EngineReason.INVALID_INPUT):
        if type(reason) is not EngineReason:
            reason = EngineReason.INVALID_INPUT
        stage, code, recoverable = _ERRORS[reason]
        super().__init__(
            "RCA computation rejected: " + reason.value,
            reason=reason.value,
            stage=stage,
            code=code,
            recoverable=recoverable,
        )


def _checked(reason: EngineReason, operation: Callable[[], T]) -> T:
    try:
        return operation()
    except (BlastRadiusLimitError, RCALimitError):
        raise RCAEngineError(EngineReason.LIMIT_EXCEEDED) from None
    except RCAEngineError:
        raise
    except (RCAContractError, ValueError, TypeError, AttributeError, KeyError):
        raise RCAEngineError(reason) from None
    except Exception:
        # A failed computation is an attempt outcome, not an invented immutable
        # FAILED result. The existing lifecycle can retain/retry this same work.
        raise RCAEngineError(EngineReason.PROCESSING_FAILURE) from None


def _own_computation_input(value: AnalysisComputationInput) -> AnalysisComputationInput:
    if type(value) is not AnalysisComputationInput:
        raise ValueError("Exact computation input required")
    for item, cls in (
        (value.request, PersistedRequestRecord),
        (value.analysis_registration, PersistedAnalysisRecord),
        (value.bound_context, PersistedContextSnapshotRecord),
    ):
        if type(item) is not cls:
            raise ValueError("Exact persisted record required")
    request = _fresh(value.request, PersistedRequestRecord)
    registration = _fresh(value.analysis_registration, PersistedAnalysisRecord)
    context = _fresh(value.bound_context, PersistedContextSnapshotRecord)
    if (
        request.request_state is not RequestState.ANALYSIS_LINKED
        or request.analysis_id != registration.analysis_id
        or request.rca_input != registration.rca_input
        or request.rca_input.source != context.context.source
        or request.bound_context_fingerprint != context.context_fingerprint
        or registration.identity.context_fingerprint != context.context_fingerprint
    ):
        raise ValueError("Request, registration and bound snapshot disagree")
    return AnalysisComputationInput(request, registration, context)


def _recoverable_of(exc: BaseException) -> bool | None:
    try:
        if isinstance(exc, RCAEngineError):
            engine_rec = exc.recoverable
            return engine_rec if type(engine_rec) is bool else None  # noqa: E721
        failure = getattr(exc, "failure", None)
        failure_rec = (
            getattr(failure, "recoverable", None) if failure is not None else None
        )
        return failure_rec if type(failure_rec) is bool else None  # noqa: E721
    except Exception:
        return None


def _ranking_failure_code(exc: BaseException) -> str:
    try:
        for attr in ("observation_failure_code", "reason"):
            marker = getattr(exc, attr, None)
            if type(marker) is str and marker == "CONFIDENCE_FAILURE":  # noqa: E721
                return "CONFIDENCE_FAILURE"
    except Exception:
        pass
    return "RANKING_FAILURE"


def _observe_stage(
    obs: RCAObserver | None,
    operation: str,
    provenance: RCAObservationProvenance | None,
    parent_operation_id: str | None,
    call: Callable[[], T],
    *,
    failure_code: str | Callable[[BaseException], str],
    on_success: Callable[[Any, T], None] | None = None,
) -> T:
    if obs is None or provenance is None:
        return call()
    with obs.operation(
        operation,
        route="ENGINE_COMPUTE",
        provenance=provenance,
        parent_operation_id=parent_operation_id,
    ) as span:
        try:
            result = call()
        except BaseException as exc:
            try:
                code = failure_code(exc) if callable(failure_code) else failure_code
                span.classify_failure(
                    failure_code=code, recoverable=_recoverable_of(exc)
                )
            except Exception:
                pass
            raise
        if on_success is not None:
            try:
                on_success(span, result)
            except Exception:
                pass
        return result


def compute_analysis(
    computation_input: AnalysisComputationInput,
    *,
    checkpoint: RuntimeCheckpointRecord,
    expected: RuntimeCheckpointPins,
    executed_source_bundle_sha256: str,
    observer: RCAObserver | None = None,
    parent_operation_id: str | None = None,
    observation_provenance: RCAObservationProvenance | None = None,
) -> AnalysisComputationOutput:
    """Compute once from exact retained inputs; never infer trusted pins.

    The explicit executed-source argument is measured by the caller, not copied
    from the request by default. A completed delivery bypasses computation in the
    persistence lifecycle; this function accepts only unfinished registered work.
    """
    from app.rca.observability import (
        active_observer,
        provenance_from_validated_input,
        safe_merge_provenance,
    )

    obs = active_observer(observer)
    obs_prov = (
        safe_merge_provenance(observation_provenance) if obs is not None else None
    )

    def _bind_owned_provenance(
        span: Any, owned_input: AnalysisComputationInput
    ) -> None:
        nonlocal obs_prov
        merged = provenance_from_validated_input(
            owned_input.analysis_registration.rca_input, base=obs_prov
        )
        obs_prov = safe_merge_provenance(
            merged,
            request_id=str(owned_input.request.request_id),
            analysis_id=str(owned_input.analysis_registration.analysis_id),
            context_fingerprint=owned_input.bound_context.context_fingerprint,
        )
        span.bind(obs_prov)

    owned = _checked(
        EngineReason.INVALID_INPUT,
        lambda: _observe_stage(
            obs,
            "input.revalidate_computation",
            obs_prov,
            parent_operation_id,
            lambda: _own_computation_input(computation_input),
            failure_code="INVALID_HANDOFF",
            on_success=_bind_owned_provenance,
        ),
    )
    registration = owned.analysis_registration
    actual_bundle = _checked(
        EngineReason.EXECUTION_PIN_MISMATCH,
        lambda: _FINGERPRINT.validate_python(executed_source_bundle_sha256),
    )
    if actual_bundle != registration.rca_input.execution.executed_source_bundle_sha256:
        raise RCAEngineError(EngineReason.EXECUTION_PIN_MISMATCH)

    def restore():
        if type(expected) is not RuntimeCheckpointPins:
            raise ValueError("Independent checkpoint pins required")
        assembly = _fresh(
            restore_runtime_checkpoint(checkpoint, expected=expected),
            RCAContextAssemblyResult,
        )
        if (
            checkpoint.request_id != owned.request.request_id
            or expected.request_id != owned.request.request_id
            or assembly.context != owned.bound_context.context
            or assembly.admitted.rca_input != registration.rca_input
        ):
            raise ValueError("Restored assembly differs from durable bindings")
        return assembly

    assembly = _checked(EngineReason.CHECKPOINT_MISMATCH, restore)
    if any(failure.recoverable for failure in assembly.failures):
        raise RCAEngineError(EngineReason.RECOVERABLE_CONTEXT)
    generation = _checked(
        EngineReason.CANDIDATE_FAILURE,
        lambda: _observe_stage(
            obs,
            "candidate.generate",
            obs_prov,
            parent_operation_id,
            lambda: generate_candidates_from_assembly(assembly),
            failure_code="CANDIDATE_FAILURE",
            on_success=lambda span, gen: span.set_fields(
                reported_failure_count=0,
                business_reason="NO_CANDIDATES"
                if not gen.candidates
                else "TRUNCATED"
                if gen.truncated
                else None,
            ),
        ),
    )
    scoring = _checked(
        EngineReason.SCORING_FAILURE,
        lambda: _observe_stage(
            obs,
            "score.compute",
            obs_prov,
            parent_operation_id,
            lambda: score_candidates_from_assembly(
                generation=generation, assembly=assembly
            ),
            failure_code="SCORING_FAILURE",
            on_success=lambda span, _sc: span.set_fields(reported_failure_count=0),
        ),
    )
    ranking = _checked(
        EngineReason.RANKING_FAILURE,
        lambda: _observe_stage(
            obs,
            "ranking.decide",
            obs_prov,
            parent_operation_id,
            lambda: rank_hypotheses(
                scoring=scoring, generation=generation, assembly=assembly
            ),
            failure_code=_ranking_failure_code,
            on_success=lambda span, rk: span.set_fields(
                reported_failure_count=len(rk.failures),
                business_reason=f"{rk.status.value}:{rk.reason.value}"
                if rk.reason is not None
                else rk.status.value,
            ),
        ),
    )
    # These pins come from the separately computed/validated stage outputs, not
    # from an untrusted explanation result that could rewrite its own authority.
    pins = _checked(
        EngineReason.EXPLANATION_FAILURE,
        lambda: ExplanationSourcePins(
            input=registration.rca_input,
            admitted_context_fingerprint=assembly.admitted.admitted_context_fingerprint,
            context_fingerprint=owned.bound_context.context_fingerprint,
            generation_fingerprint=generation.generation_fingerprint,
            ranking_fingerprint=ranking.decision_fingerprint,
        ),
    )
    explanation = _checked(
        EngineReason.EXPLANATION_FAILURE,
        lambda: _observe_stage(
            obs,
            "explanation.build",
            obs_prov,
            parent_operation_id,
            lambda: build_hypothesis_explanations(
                ranking=ranking, generation=generation, assembly=assembly, expected=pins
            ),
            failure_code="EXPLANATION_FAILURE",
            on_success=lambda span, _exp: span.set_fields(reported_failure_count=0),
        ),
    )
    explanation = _checked(
        EngineReason.EXPLANATION_FAILURE,
        lambda: _observe_stage(
            obs,
            "explanation.validate",
            obs_prov,
            parent_operation_id,
            lambda: validate_hypothesis_explanations(
                result=explanation,
                generation=generation,
                assembly=assembly,
                expected=pins,
            ),
            failure_code="EXPLANATION_FAILURE",
            on_success=lambda span, _exp: span.set_fields(reported_failure_count=0),
        ),
    )

    def assemble_result() -> AnalysisComputationOutput:
        payload = dict(
            schema_version="rca-analysis/1.0",
            analysis_id=registration.analysis_id,
            identity=registration.identity,
            generation=registration.generation,
            input=registration.rca_input,
            context=assembly.context,
            candidates=tuple(
                sorted(
                    generation.candidates, key=lambda c: (str(c.service_id), c.category)
                )
            ),
            scores=tuple(
                sorted(
                    (row.components for row in scoring.candidate_ledgers),
                    key=lambda c: str(c.candidate_id),
                )
            ),
            hypotheses=explanation.hypotheses,
            runner_up_candidate_id=ranking.runner_up.candidate_id,
            runner_up_score=ranking.runner_up.score,
            runner_up_reason=ranking.runner_up.reason,
            status=ranking.status,
            reason=ranking.reason,
            truncated=bool(ranking.coverage.providers.truncated_ids)
            or ranking.coverage.candidates.truncated
            or registration.rca_input.source.topology_truncated,
            failures=ranking.failures,
        )
        # A local draft exists only to call the existing fingerprint function.
        # The returned analysis always passes complete native validation/codecs.
        draft = RCAAnalysis.model_construct(**payload, result_fingerprint="0" * 64)
        analysis = RCAAnalysis(
            **payload, result_fingerprint=compute_result_fingerprint(draft)
        )
        raw = serialize_rca_contract(analysis)
        if len(raw) > min(
            MAX_ANALYSIS_BYTES, assembly.admitted.policy.limits.max_analysis_bytes
        ):
            raise RCALimitError("Analysis exceeds selected policy")
        return AnalysisComputationOutput(
            analysis=analysis,
            explanation_bundle=ExplanationValidationBundle(
                result=explanation,
                generation=generation,
                assembly=assembly,
                expected_pins=pins,
            ),
        )

    return _checked(
        EngineReason.RESULT_BINDING_FAILURE,
        lambda: _observe_stage(
            obs,
            "result.bind",
            obs_prov,
            parent_operation_id,
            assemble_result,
            failure_code="EXPLANATION_FAILURE",
            on_success=lambda span, _out: span.set_fields(
                reported_failure_count=len(ranking.failures),
                business_reason=f"{ranking.status.value}:{ranking.reason.value}"
                if ranking.reason is not None
                else ranking.status.value,
            ),
        ),
    )


@dataclass(frozen=True)
class RCAAnalysisComputer:
    """Await-compatible pure port for one authenticated retained checkpoint.

    It does not implement a worker or a wall-clock deadline. RT1 must choose and
    qualify bounded execution; no provider or database callback is accepted here.
    """

    checkpoint: RuntimeCheckpointRecord
    expected: RuntimeCheckpointPins
    executed_source_bundle_sha256: str
    observer: RCAObserver | None = None
    parent_operation_id: str | None = None
    observation_provenance: RCAObservationProvenance | None = None

    async def __call__(
        self, computation_input: AnalysisComputationInput
    ) -> AnalysisComputationOutput:
        return compute_analysis(
            computation_input,
            checkpoint=self.checkpoint,
            expected=self.expected,
            executed_source_bundle_sha256=self.executed_source_bundle_sha256,
            observer=self.observer,
            parent_operation_id=self.parent_operation_id,
            observation_provenance=self.observation_provenance,
        )
