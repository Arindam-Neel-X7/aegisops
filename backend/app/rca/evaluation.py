"""Closed evaluation contracts and receiving-boundary codecs for Task 5.12.

No worker, provider, metric reduction, rendering, storage or publication lives
here. Admission is coordinator-only. Runtime workers must receive its separate
runtime bytes, never the evaluator's truth/manifest side of the boundary.
"""

# Exact type checks reject bool-as-int and forged model subclasses.
# ruff: noqa: E721

from __future__ import annotations

from fractions import Fraction
from functools import lru_cache
import hashlib
import json
from math import gcd
import re
from typing import Annotated, Any, Literal, Self, TypeVar, cast

from pydantic import AfterValidator, Field, ValidationInfo, model_validator

from app.rca.config import CauseCategory, build_ablation_rca_policies
from app.rca.errors import RCAContractError
from app.rca.models import (
    AnalysisStatus,
    CanonicalUUID,
    Confidence,
    Contract,
    Fingerprint,
    Identifier,
    Score,
    UTC,
)
from app.simulator.workload.deterministic import derive_child_seed

MAX_EVALUATION_BYTES = 16 * 1024 * 1024
MAX_RAW_RECORD_BYTES = 128 * 1024
MAX_COUNT = (1 << 63) - 1
Count = Annotated[int, Field(strict=True, ge=0, le=MAX_COUNT)]
PositiveCount = Annotated[int, Field(strict=True, ge=1, le=MAX_COUNT)]
MethodId = Literal[
    "ablation_no_contradiction",
    "ablation_symptom_only",
    "ablation_time_symptom",
    "budget_tight_variant",
    "full_topology_rca",
    "full_topology_with_changes",
]
Partition = Literal["heldout_eval_isolated", "heldout_eval_upstream_phase4"]
TerminalStatus = Literal[
    "UPSTREAM_FAILURE",
    "NO_INCIDENT",
    "TIMEOUT",
    "RUNTIME_ERROR",
    "CAPACITY_REJECTED",
    "PARTIAL_FAILURE",
    "INSUFFICIENT_CONTEXT",
    "AMBIGUOUS",
    "COMPLETE",
]
UnavailableReason = Literal[
    "not_applicable",
    "not_launched",
    "not_reached",
    "not_measured",
    "not_calibrated",
    "empty_denominator",
    "unknown_truth",
    "ambiguous_truth",
    "empty_truth_cause_set",
    "expected_upstream_failure",
    "process_failure",
    "right_censored",
    "unavailable_source",
]
LatencyScope = Literal[
    "rca_core_compute_ns",
    "rca_context_assembly_ns",
    "rca_persistence_ns",
    "rca_projection_ns",
    "rca_end_to_end_live_ns",
]
METRIC_NAMES = (
    "top1_accuracy_unconditional",
    "topk_accuracy_unconditional",
    "mrr_unconditional",
    "top1_accuracy_success_conditioned",
    "topk_accuracy_success_conditioned",
    "mrr_success_conditioned",
    "candidate_recall_any_truth",
    "candidate_recall_all_truth",
    "candidate_cause_recall_micro",
    "multi_cause_set_precision",
    "multi_cause_set_recall",
    "multi_cause_exact_set",
    "ranked_top1_diagnostic",
    "ranked_topk_diagnostic",
    "ranked_mrr_diagnostic",
    "evidence_reference_correctness",
    "false_citation_count",
    "coverage_rate",
    "abstention_rate",
    "failure_rate",
    "false_certainty_rate_complete_conditioned",
    "false_certainty_rate_unconditional",
    "high_confidence_false_certainty",
    "no_cause_non_fabrication_rate",
    "expected_upstream_failure_rate",
    "brier_score_if_calibrated",
    "ece_if_calibrated",
    "latency_ns_p50_p90_p95_p99_by_scope",
)


class EvaluationContractError(RCAContractError):
    """Bounded failure; never retains an exception object or its source text."""


def _path(value: str) -> str:
    if (
        len(value) > 240
        or re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", value) is None
        or any(p in (".", "..", ".git") for p in value.split("/"))
    ):
        raise ValueError("Bounded relative POSIX path required")
    return value


RelativePath = Annotated[str, Field(strict=True), AfterValidator(_path)]


def _argument(value: str) -> str:
    if value != value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Single-line redacted argument required")
    if re.search(
        r"(?i)(bearer\s+|(?:password|token|secret|dsn)=([^<\[]|$)|://[^/@\s]*:[^/@\s]*@|sk-[a-z0-9]{12})",
        value,
    ):
        raise ValueError("Credential-bearing argument rejected")
    return value


RedactedArgument = Annotated[
    str, Field(strict=True, min_length=1, max_length=512), AfterValidator(_argument)
]


class EvaluationContract(Contract):
    @model_validator(mode="before")
    @classmethod
    def _builtin_numbers(cls, value: Any, info: ValidationInfo) -> Any:
        def walk(item: Any) -> None:
            if isinstance(item, float):
                raise ValueError(
                    "Evaluation numbers require exact integers or decimals"
                )
            if isinstance(item, dict):
                for nested in item.values():
                    walk(nested)
            elif isinstance(item, (list, tuple)):
                for nested in item:
                    walk(nested)

        walk(value)
        if isinstance(value, dict):
            for name, field in cls.model_fields.items():
                if name in value and type(field.default) in (bool, int):
                    if type(value[name]) is not type(field.default):
                        raise ValueError("Exact frozen scalar type required")

        def arrays(item: Any) -> Any:
            if isinstance(item, list):
                return tuple(arrays(n) for n in item)
            if isinstance(item, dict):
                return {k: arrays(v) for k, v in item.items()}
            return item

        return arrays(value) if info.mode == "json" else value


class ArtifactBinding(EvaluationContract):
    relative_path: RelativePath
    # Reference metadata can bind the larger original Phase4 raw archive.
    # Decoded payload bytes remain independently capped by their codec.
    bytes: Annotated[int, Field(strict=True, ge=0, le=17179869184)]
    sha256: Fingerprint


class OptionalArtifact(EvaluationContract):
    value: ArtifactBinding | None
    reason: UnavailableReason | None

    @model_validator(mode="after")
    def _availability(self) -> Self:
        if (self.value is None) != (self.reason is not None):
            raise ValueError("Artifact availability needs exactly one value or reason")
        return self


class EvaluationMethod(EvaluationContract):
    method_id: MethodId
    policy_version: Identifier
    policy_fingerprint: Fingerprint
    research_questions: Annotated[
        tuple[Literal["RQ5.1", "RQ5.2", "RQ5.3", "RQ5.4"], ...],
        Field(min_length=1, max_length=4),
    ]

    @model_validator(mode="after")
    def _questions(self) -> Self:
        if tuple(sorted(set(self.research_questions))) != self.research_questions:
            raise ValueError("Unique ordered research questions required")
        return self


@lru_cache(maxsize=1)
def _frozen_method_pins() -> tuple[tuple[MethodId, str, str], ...]:
    from app.rca.config import compute_policy_fingerprint

    return tuple(
        (cast(MethodId, key), policy.policy_version, compute_policy_fingerprint(policy))
        for key, policy in sorted(build_ablation_rca_policies().items())
    )


class FrozenEvaluationSettings(EvaluationContract):
    root_seed: Literal[42] = 42
    reference_top_k: Literal[3] = 3
    warmup_repetitions: Literal[1] = 1
    measured_repetitions: Literal[10] = 10
    percentile: Literal["nearest_rank"] = "nearest_rank"
    calibration: Literal["NOT_CALIBRATED"] = "NOT_CALIBRATED"
    fitting_enabled: Literal[False] = False
    heldout_tuning: Literal[False] = False


class EvaluationLimits(EvaluationContract):
    max_parent_rows: Literal[3000] = 3000
    max_children_per_case: Literal[6] = 6
    max_raw_record_bytes: Literal[131072] = 131072
    max_payload_blob_bytes: Literal[16777216] = 16777216
    max_package_files: Literal[16384] = 16384
    max_package_bytes: Literal[17179869184] = 17179869184
    max_stdout_bytes: Literal[1048576] = 1048576
    max_stderr_bytes: Literal[1048576] = 1048576
    max_message_chars: Literal[512] = 512
    child_work_seconds: Literal[30] = 30
    child_cleanup_reserved_seconds: Literal[5] = 5
    child_total_max_seconds: Literal[60] = 60


class ReportingProtocol(EvaluationContract):
    schema_version: Literal["rca-evaluation-reporting/1.0"] = (
        "rca-evaluation-reporting/1.0"
    )
    protocol_version: Literal["task5.12-evaluation-protocol/1.0"] = (
        "task5.12-evaluation-protocol/1.0"
    )
    a1_protocol_sha256: Fingerprint
    metric_contract_sha256: Fingerprint
    fixture_oracles_sha256: Fingerprint
    base_config: ArtifactBinding
    settings: FrozenEvaluationSettings
    limits: EvaluationLimits
    methods: Annotated[tuple[EvaluationMethod, ...], Field(min_length=6, max_length=6)]
    track_case_counts: tuple[Literal[24], Literal[16]] = (24, 16)
    measured_parent_trials: Literal[2400] = 2400
    warmup_parent_trials: Literal[240] = 240
    measured_child_slots: Literal[3840] = 3840
    calibration_min_sample_size: Literal[30] = 30
    calibration_case_count: Literal[12] = 12
    official_mode: Literal["RETAINED_INPUT_OFFLINE"] = "RETAINED_INPUT_OFFLINE"
    upstream_child_slots: Annotated[
        tuple[Count, ...], Field(min_length=16, max_length=16)
    ]

    @model_validator(mode="after")
    def _method_set(self) -> Self:
        if (
            tuple(
                (m.method_id, m.policy_version, m.policy_fingerprint)
                for m in self.methods
            )
            != _frozen_method_pins()
        ):
            raise ValueError("Exactly the six frozen ordered policy bindings required")
        if max(self.upstream_child_slots) > 6 or sum(self.upstream_child_slots) != 40:
            raise ValueError("Upstream fanout differs from its bounded population")
        return self


class TrialKey(EvaluationContract):
    partition: Partition
    case_id: Identifier
    method_id: MethodId
    warmup: Annotated[bool, Field(strict=True)]
    repetition: Annotated[int, Field(strict=True, ge=0, le=9)]

    @model_validator(mode="after")
    def _ordinal(self) -> Self:
        prefix = (
            "RCA-EVAL-ISO-"
            if self.partition == "heldout_eval_isolated"
            else "RCA-EVAL-UP-"
        )
        limit = 24 if self.partition == "heldout_eval_isolated" else 16
        suffix = self.case_id.removeprefix(prefix)
        if (
            not self.case_id.startswith(prefix)
            or re.fullmatch(r"\d{2}", suffix) is None
            or not 1 <= int(suffix) <= limit
        ):
            raise ValueError("Case ID outside its frozen partition")
        if self.warmup and self.repetition != 0:
            raise ValueError("Only warmup ordinal zero is scheduled")
        return self


def compute_trial_id(key: TrialKey) -> str:
    owned = TrialKey.model_validate_json(_json(key.model_dump(mode="json")))
    fields = [
        owned.partition,
        owned.case_id,
        owned.method_id,
        "warmup" if owned.warmup else "measured",
        owned.repetition,
    ]
    return hashlib.sha256(_json(fields)).hexdigest()


class TrialPlan(EvaluationContract):
    key: TrialKey
    trial_id: Fingerprint
    policy_fingerprint: Fingerprint
    case_seed: Annotated[int, Field(strict=True, ge=0, le=(1 << 64) - 1)]
    planned_child_slots: Annotated[int, Field(strict=True, ge=0, le=6)]
    parent_deadline_seconds: Annotated[int, Field(strict=True, ge=65, le=365)]

    @model_validator(mode="after")
    def _binding(self) -> Self:
        if self.trial_id != compute_trial_id(self.key):
            raise ValueError("Trial ID differs from the exact scheduled key")
        if (
            self.key.partition == "heldout_eval_isolated"
            and self.planned_child_slots != 1
        ):
            raise ValueError("Isolated trial requires exactly one child slot")
        if self.parent_deadline_seconds != 5 + 60 * max(1, self.planned_child_slots):
            raise ValueError("Parent deadline differs from frozen child budget")
        seed = 303 if self.key.partition == "heldout_eval_isolated" else 42
        if self.case_seed != derive_child_seed(
            seed, f"phase5-rca:{self.key.partition}:{self.key.case_id}"
        ):
            raise ValueError("Case seed differs from frozen derivation")
        expected_pin = next(
            pin
            for method, _, pin in _frozen_method_pins()
            if method == self.key.method_id
        )
        if self.policy_fingerprint != expected_pin:
            raise ValueError("Trial policy differs from its method")
        return self


class RunManifest(EvaluationContract):
    schema_version: Literal["rca-evaluation-runs/1.0"] = "rca-evaluation-runs/1.0"
    protocol_fingerprint: Fingerprint
    source_bundle_sha256: Fingerprint
    code_revision: Annotated[str, Field(strict=True, pattern=r"^[0-9a-f]{40}$")]
    trials: Annotated[tuple[TrialPlan, ...], Field(min_length=2640, max_length=2640)]

    @model_validator(mode="after")
    def _complete_schedule(self) -> Self:
        actual = {t.trial_id for t in self.trials}
        if len(actual) != 2640:
            raise ValueError("Duplicate scheduled trial")
        expected = {
            compute_trial_id(
                TrialKey(
                    partition=cast(Partition, partition),
                    case_id=f"{prefix}{case:02}",
                    method_id=method,
                    warmup=warmup,
                    repetition=rep,
                )
            )
            for partition, prefix, count in [
                ("heldout_eval_isolated", "RCA-EVAL-ISO-", 24),
                ("heldout_eval_upstream_phase4", "RCA-EVAL-UP-", 16),
            ]
            for case in range(1, count + 1)
            for method, _, _ in _frozen_method_pins()
            for warmup, reps in [(True, range(1)), (False, range(10))]
            for rep in reps
        }
        if actual != expected:
            raise ValueError(
                "Scheduled population differs from the frozen Cartesian set"
            )
        if sum(t.planned_child_slots for t in self.trials) != 4224:
            raise ValueError("Incident child slots do not reconcile")
        return self


class StreamCapture(EvaluationContract):
    artifact: ArtifactBinding
    observed_bytes: Count
    truncated: Annotated[bool, Field(strict=True)]

    @model_validator(mode="after")
    def _stream(self) -> Self:
        if self.artifact.bytes > 1048576 or self.observed_bytes < self.artifact.bytes:
            raise ValueError("Invalid stream size")
        if self.truncated != (self.observed_bytes > self.artifact.bytes):
            raise ValueError("Stream truncation mirror mismatch")
        return self


class ProcessCapture(EvaluationContract):
    argv_redacted: Annotated[tuple[RedactedArgument, ...], Field(max_length=128)]
    launched_pid: PositiveCount | None
    worker_pid: PositiveCount | None
    worker_unavailable_reason: UnavailableReason | None
    exit_code: Annotated[int, Field(strict=True, ge=-2147483648, le=2147483647)] | None
    unavailable_reason: UnavailableReason | None
    stdout: StreamCapture | None
    stderr: StreamCapture | None
    started_utc: UTC
    ended_utc: UTC
    elapsed_ns: Count

    @model_validator(mode="after")
    def _actual_process(self) -> Self:
        if (self.worker_pid is None) != (self.worker_unavailable_reason is not None):
            raise ValueError("Worker PID absence requires its own reason")
        for i, arg in enumerate(self.argv_redacted):
            if arg.lower() in ("--password", "--token", "--secret", "--dsn") and (
                i + 1 == len(self.argv_redacted)
                or self.argv_redacted[i + 1] != "<redacted>"
            ):
                raise ValueError("Sensitive argument value is not redacted")
        if self.launched_pid is None:
            if (
                self.argv_redacted
                or any(
                    x is not None
                    for x in (self.worker_pid, self.exit_code, self.stdout, self.stderr)
                )
                or self.unavailable_reason != "not_launched"
            ):
                raise ValueError("Unlaunched process cannot invent capture fields")
        elif not self.argv_redacted or self.stdout is None or self.stderr is None:
            raise ValueError("Launched command needs both raw streams")
        elif (self.exit_code is None) != (self.unavailable_reason is not None):
            raise ValueError("Missing exit requires an explicit reason")
        if self.ended_utc < self.started_utc:
            raise ValueError("UTC chronology reversed")
        return self


class TimingObservation(EvaluationContract):
    scope: LatencyScope
    availability: Literal["MEASURED_COMPLETE", "RIGHT_CENSORED", "UNAVAILABLE"]
    value_ns: Count | None
    reason: UnavailableReason | None
    censor_lower_bound_ns: Count | None

    @model_validator(mode="after")
    def _timing(self) -> Self:
        if self.availability == "MEASURED_COMPLETE":
            if (
                self.value_ns is None
                or self.reason is not None
                or self.censor_lower_bound_ns is not None
            ):
                raise ValueError("Completed timing requires a measured value only")
        elif self.value_ns is not None or self.reason is None:
            raise ValueError("Unavailable timing cannot invent a completed duration")
        elif self.availability == "RIGHT_CENSORED":
            if self.censor_lower_bound_ns is None or self.reason != "right_censored":
                raise ValueError("Censoring needs its actual lower bound")
        elif self.censor_lower_bound_ns is not None or self.reason == "right_censored":
            raise ValueError("Unavailable scope cannot invent a censoring bound")
        return self


class ConfidenceMetadata(EvaluationContract):
    method_id: Literal["score_div_100"] = "score_div_100"
    method_version: Literal["rca-confidence-score-div-100/1.0"] = (
        "rca-confidence-score-div-100/1.0"
    )
    semantics: Literal["HEURISTIC_UNCALIBRATED"] = "HEURISTIC_UNCALIBRATED"
    calibration_status: Literal["NOT_CALIBRATED"] = "NOT_CALIBRATED"
    fitted_sample_count: Literal[0] = 0
    fitting_enabled: Literal[False] = False


class CandidateObservation(EvaluationContract):
    candidate_id: CanonicalUUID
    service_id: CanonicalUUID
    cause_category: CauseCategory
    rank: Annotated[int, Field(strict=True, ge=1, le=64)]
    score: Score
    confidence: Confidence

    @model_validator(mode="after")
    def _confidence(self) -> Self:
        if Fraction(self.confidence) != Fraction(self.score) / 100:
            raise ValueError("Heuristic confidence differs from score/100")
        return self


class OutcomeArtifacts(EvaluationContract):
    runtime_input: OptionalArtifact
    context: OptionalArtifact
    candidate_ledger: OptionalArtifact
    component_ledger: OptionalArtifact
    ranking: OptionalArtifact
    analysis: OptionalArtifact
    explanation: OptionalArtifact
    read_projection: OptionalArtifact
    handoff: OptionalArtifact


class ChildOutcome(EvaluationContract):
    child_id: Fingerprint
    incident_id: CanonicalUUID
    incident_revision: PositiveCount
    membership_fingerprint: Fingerprint
    handoff_fingerprint: Fingerprint
    runtime_input_fingerprint: Fingerprint
    logical_analysis_id: CanonicalUUID | None
    logical_analysis_unavailable_reason: UnavailableReason | None
    delivery_coordinates: ArtifactBinding | None
    delivery_unavailable_reason: UnavailableReason | None
    context_fingerprint: Fingerprint | None
    context_unavailable_reason: UnavailableReason | None
    status: TerminalStatus
    analysis_status: AnalysisStatus | None
    failure_code: Identifier | None
    diagnostic_candidates: Annotated[
        tuple[CandidateObservation, ...], Field(max_length=64)
    ]
    artifacts: OutcomeArtifacts
    confidence_metadata: ConfidenceMetadata
    timings: Annotated[tuple[TimingObservation, ...], Field(max_length=5)]
    capture: ProcessCapture

    @model_validator(mode="after")
    def _outcome(self) -> Self:
        if (self.logical_analysis_id is None) != (
            self.logical_analysis_unavailable_reason is not None
        ):
            raise ValueError("Logical analysis identity availability mismatch")
        if (self.delivery_coordinates is None) != (
            self.delivery_unavailable_reason is not None
        ):
            raise ValueError("Kafka delivery availability mismatch")
        if (self.context_fingerprint is None) != (
            self.context_unavailable_reason is not None
        ):
            raise ValueError("Context availability mirror mismatch")
        if self.status in ("NO_INCIDENT", "UPSTREAM_FAILURE"):
            raise ValueError("Absence/upstream failures are parent outcomes")
        if self.status == "COMPLETE":
            if (
                self.context_fingerprint is None
                or self.analysis_status is not AnalysisStatus.COMPLETE
                or self.failure_code is not None
                or not self.diagnostic_candidates
            ):
                raise ValueError("COMPLETE requires actual accepted output")
            if any(
                getattr(self.artifacts, k).value is None
                for k in (
                    "runtime_input",
                    "context",
                    "candidate_ledger",
                    "component_ledger",
                    "ranking",
                    "analysis",
                    "explanation",
                )
            ):
                raise ValueError("COMPLETE output requires source-bound artifacts")
        elif self.status in ("AMBIGUOUS", "INSUFFICIENT_CONTEXT", "PARTIAL_FAILURE"):
            if (
                self.analysis_status is None
                or self.analysis_status.value != self.status
            ):
                raise ValueError("Analysis status differs from diagnostic outcome")
        elif self.failure_code is None or (
            self.analysis_status is not None and self.artifacts.analysis.value is None
        ):
            raise ValueError("Execution failure cannot manufacture an RCA analysis")
        if tuple(c.rank for c in self.diagnostic_candidates) != tuple(
            range(1, len(self.diagnostic_candidates) + 1)
        ):
            raise ValueError("Diagnostic ranks must be contiguous")
        if len({c.candidate_id for c in self.diagnostic_candidates}) != len(
            self.diagnostic_candidates
        ) or len(
            {(c.service_id, c.cause_category) for c in self.diagnostic_candidates}
        ) != len(self.diagnostic_candidates):
            raise ValueError("Duplicate logical candidate")
        if self.diagnostic_candidates != tuple(
            sorted(
                self.diagnostic_candidates,
                key=lambda c: (
                    -Fraction(c.score),
                    str(c.service_id),
                    c.cause_category.value,
                ),
            )
        ):
            raise ValueError(
                "Diagnostic candidate order differs from frozen tie-breaking"
            )
        if len({t.scope for t in self.timings}) != len(self.timings):
            raise ValueError("Duplicate timing scope")
        return self


class RawTrialOutcome(EvaluationContract):
    schema_version: Literal["rca-evaluation-raw/1.0"] = "rca-evaluation-raw/1.0"
    plan: TrialPlan
    protocol_fingerprint: Fingerprint
    executed_source_bundle_sha256: Fingerprint
    code_revision: Annotated[str, Field(strict=True, pattern=r"^[0-9a-f]{40}$")]
    environment_fingerprint: Fingerprint
    attempt_id: CanonicalUUID
    runtime_input_fingerprint: Fingerprint
    source_observations: ArtifactBinding
    semantic_output_fingerprint: Fingerprint | None
    output_unavailable_reason: UnavailableReason | None
    original_phase4_raw: OptionalArtifact
    phase4_run_locator: Identifier | None
    status: TerminalStatus
    children: Annotated[tuple[ChildOutcome, ...], Field(max_length=6)]
    capture: ProcessCapture
    cleanup_verified: Annotated[bool, Field(strict=True)]
    cleanup_evidence: ArtifactBinding
    source_hashes_before: Fingerprint
    source_hashes_after: Fingerprint

    @model_validator(mode="after")
    def _trial(self) -> Self:
        if len(self.children) != self.plan.planned_child_slots:
            raise ValueError("Every planned child slot needs a terminal record")
        if len({c.child_id for c in self.children}) != len(self.children) or len(
            {(c.incident_id, c.incident_revision) for c in self.children}
        ) != len(self.children):
            raise ValueError("Duplicate child identity")
        if (self.semantic_output_fingerprint is None) != (
            self.output_unavailable_reason is not None
        ):
            raise ValueError("Output availability mirror mismatch")
        if self.plan.key.partition == "heldout_eval_upstream_phase4":
            if (
                self.original_phase4_raw.value is None
                or self.phase4_run_locator is None
            ):
                raise ValueError("Upstream track needs actual Phase4 lineage")
        elif (
            self.original_phase4_raw.value is not None
            or self.phase4_run_locator is not None
        ):
            raise ValueError("Isolated track cannot claim upstream lineage")
        statuses = {c.status for c in self.children}
        if not statuses:
            if (
                self.status not in ("NO_INCIDENT", "UPSTREAM_FAILURE")
                or self.capture.launched_pid is not None
            ):
                raise ValueError(
                    "Zero-incidence trial needs explicit absence and no child launch"
                )
        else:
            dominant = next(
                (
                    s
                    for s in ("TIMEOUT", "RUNTIME_ERROR", "CAPACITY_REJECTED")
                    if s in statuses
                ),
                None,
            )
            expected = dominant or (
                next(iter(statuses)) if len(statuses) == 1 else "PARTIAL_FAILURE"
            )
            if self.status != expected:
                raise ValueError("Parent status hides a child outcome")
        if self.status == "COMPLETE" and (
            self.semantic_output_fingerprint is None
            or not self.cleanup_verified
            or self.capture.launched_pid is None
            or self.capture.exit_code != 0
        ):
            raise ValueError("Successful trial needs output and completed cleanup")
        if self.source_hashes_before != self.source_hashes_after:
            raise ValueError("Source mutation during evaluation")
        if self.capture.elapsed_ns > self.plan.parent_deadline_seconds * 1_000_000_000:
            raise ValueError("Capture exceeds the frozen total deadline")
        if (
            any(
                stream and stream.truncated
                for stream in (self.capture.stdout, self.capture.stderr)
            )
            and self.status != "CAPACITY_REJECTED"
        ):
            raise ValueError("Truncated diagnostics cannot claim normal completion")
        return self


class TruthDisposition(EvaluationContract):
    """Evaluator-only join, never a member of RawTrialOutcome/worker payload."""

    status: Literal["complete", "unknown", "ambiguous"]
    kind: Literal[
        "positive_cause_set",
        "empty_no_root_cause",
        "upstream_context_failure_expected",
        "unknown_truth",
        "ambiguous_truth",
    ]
    cause_count: Count | None
    unavailable_reason: UnavailableReason | None
    source: ArtifactBinding

    @model_validator(mode="after")
    def _truth(self) -> Self:
        if self.status != "complete":
            if (
                self.kind != self.status + "_truth"
                or self.cause_count is not None
                or self.unavailable_reason != self.status + "_truth"
            ):
                raise ValueError("Unavailable truth is not an empty cause set")
        elif self.cause_count is None or self.unavailable_reason is not None:
            raise ValueError("Complete truth needs an integer cause count")
        elif self.kind == "positive_cause_set" and self.cause_count == 0:
            raise ValueError("Positive cause truth is nonempty")
        elif (
            self.kind in ("empty_no_root_cause", "upstream_context_failure_expected")
            and self.cause_count != 0
        ):
            raise ValueError("Empty/context-failure truth requires zero cause count")
        elif self.kind in ("unknown_truth", "ambiguous_truth"):
            raise ValueError("Unavailable kind cannot claim complete truth")
        return self


class RationalValue(EvaluationContract):
    numerator: Count
    denominator: PositiveCount

    @model_validator(mode="after")
    def _reduced(self) -> Self:
        if gcd(self.numerator, self.denominator) != 1:
            raise ValueError("Canonical reduced ratio required")
        return self


class MetricObservation(EvaluationContract):
    name: Identifier
    population: Identifier
    input_fingerprint: Fingerprint
    unit: Literal["ratio", "count", "ns"]
    numerator: Count | None
    denominator: Count | None
    value: RationalValue | Count | None
    reason: UnavailableReason | None
    timing_scope: LatencyScope | None
    percentile: Literal["p50", "p90", "p95", "p99"] | None = None

    @model_validator(mode="after")
    def _metric(self) -> Self:
        if self.name not in METRIC_NAMES:
            raise ValueError("Unknown metric")
        expected_unit = (
            "ns"
            if self.name == "latency_ns_p50_p90_p95_p99_by_scope"
            else "count"
            if self.name == "false_citation_count"
            else "ratio"
        )
        if self.unit != expected_unit:
            raise ValueError("Metric unit differs from its frozen definition")
        if (self.value is None) != (self.reason is not None):
            raise ValueError("Metric availability mirror mismatch")
        if self.denominator == 0 and (
            self.value is not None
            or self.reason != "empty_denominator"
            or self.numerator != 0
        ):
            raise ValueError("Zero denominator is not a measured zero")
        if self.name in ("brier_score_if_calibrated", "ece_if_calibrated") and (
            self.value is not None or self.reason != "not_calibrated"
        ):
            raise ValueError("No calibrated probability model exists")
        if self.reason in ("unknown_truth", "ambiguous_truth", "not_calibrated") and (
            self.numerator is not None or self.denominator is not None
        ):
            raise ValueError("Unavailable truth/calibration counts cannot be invented")
        if self.value is not None:
            if self.numerator is None:
                raise ValueError("Measured metric requires its numerator")
            if self.unit == "ratio":
                if (
                    type(self.value) is not RationalValue
                    or self.denominator is None
                    or self.denominator == 0
                ):
                    raise ValueError(
                        "Ratio requires positive denominator and rational value"
                    )
                if (
                    self.value.numerator * self.denominator
                    != self.numerator * self.value.denominator
                ):
                    raise ValueError("Ratio differs from retained integer counts")
                if self.numerator > self.denominator:
                    raise ValueError("Unit-rate metric exceeds one")
            elif (
                type(self.value) is not int
                or self.value != self.numerator
                or self.denominator is not None
            ):
                raise ValueError("Count/duration needs exact count and no denominator")
        if (self.unit == "ns") != (self.timing_scope is not None):
            raise ValueError(
                "Latency needs a named scope; other metrics cannot claim one"
            )
        if (self.unit == "ns") != (self.percentile is not None):
            raise ValueError("Latency needs its explicit percentile")
        return self


class StatusCount(EvaluationContract):
    status: TerminalStatus
    count: Count


class ProcessedMethodResult(EvaluationContract):
    schema_version: Literal["rca-evaluation-processed/1.0"] = (
        "rca-evaluation-processed/1.0"
    )
    partition: Partition
    method_id: MethodId
    raw_outcomes_sha256: Fingerprint
    protocol_fingerprint: Fingerprint
    unique_cases: PositiveCount
    measured_trials: PositiveCount
    status_counts: Annotated[tuple[StatusCount, ...], Field(min_length=1, max_length=9)]
    metrics: Annotated[
        tuple[MetricObservation, ...], Field(min_length=47, max_length=47)
    ]

    @model_validator(mode="after")
    def _denominators(self) -> Self:
        cases = 24 if self.partition == "heldout_eval_isolated" else 16
        if self.unique_cases != cases or self.measured_trials != 10 * cases:
            raise ValueError("Cases and repetitions must remain separate")
        if (
            len({s.status for s in self.status_counts}) != len(self.status_counts)
            or sum(s.count for s in self.status_counts) != self.measured_trials
        ):
            raise ValueError("Status counts must reconcile every measured trial")
        if set(m.name for m in self.metrics) != set(METRIC_NAMES):
            raise ValueError("Missing or duplicate processed metric")
        ordinary = [m.name for m in self.metrics if m.timing_scope is None]
        latencies = {
            (m.timing_scope, m.percentile)
            for m in self.metrics
            if m.timing_scope is not None
        }
        expected = {
            (scope, percentile)
            for scope in (
                "rca_core_compute_ns",
                "rca_context_assembly_ns",
                "rca_persistence_ns",
                "rca_projection_ns",
                "rca_end_to_end_live_ns",
            )
            for percentile in ("p50", "p90", "p95", "p99")
        }
        if len(set(ordinary)) != 27 or len(ordinary) != 27 or latencies != expected:
            raise ValueError(
                "All five scopes/four percentiles and 27 other metrics required"
            )
        return self


class TargetAssessment(EvaluationContract):
    target_id: Literal["T512-01", "T512-02", "T512-03"]
    status: Literal["ACHIEVED", "MISSED", "UNMEASURED"]
    reason: UnavailableReason | None
    scope: Identifier
    measured_value: Count | RationalValue | None
    sample_count: Count
    evidence: OptionalArtifact
    calibrated: Literal[False] = False
    unresolved_censors: Count
    failed_runs: Count

    @model_validator(mode="after")
    def _honest_target(self) -> Self:
        if self.target_id == "T512-01" and (
            self.status != "UNMEASURED" or self.reason != "not_calibrated"
        ):
            raise ValueError("Heuristic confidence cannot establish probability target")
        if self.status == "UNMEASURED":
            if self.reason is None or self.measured_value is not None:
                raise ValueError("Unmeasured target needs reason and no invented value")
        else:
            if (
                self.measured_value is None
                or self.reason is not None
                or self.sample_count == 0
                or self.evidence.value is None
            ):
                raise ValueError("Measured target needs actual evidence and population")
            if self.target_id == "T512-03":
                if (
                    self.scope != "rca_end_to_end_live_ns"
                    or type(self.measured_value) is not int
                ):
                    raise ValueError("Offline timing cannot establish live SLA")
                if self.status == "ACHIEVED" and (
                    self.unresolved_censors or self.failed_runs
                ):
                    raise ValueError(
                        "Censored/failed population cannot establish live SLA"
                    )
                hit = self.measured_value < 45_000_000_000
            else:
                if self.scope != "blind_human_explanation_quality":
                    raise ValueError("Human target needs its actual rating scale")
                rating = (
                    Fraction(
                        self.measured_value.numerator, self.measured_value.denominator
                    )
                    if isinstance(self.measured_value, RationalValue)
                    else Fraction(self.measured_value)
                )
                if rating > 100:
                    raise ValueError("Human rating outside its scale")
                hit = rating > 85
            if (self.status == "ACHIEVED") != hit:
                raise ValueError("Target status differs from strict source threshold")
        return self


class ArtifactManifest(EvaluationContract):
    schema_version: Literal["rca-evaluation-manifest/1.0"] = (
        "rca-evaluation-manifest/1.0"
    )
    protocol_fingerprint: Fingerprint
    source_bundle_sha256: Fingerprint
    files: Annotated[tuple[ArtifactBinding, ...], Field(min_length=1, max_length=16384)]
    total_bytes: Count

    @model_validator(mode="after")
    def _files(self) -> Self:
        paths = tuple(f.relative_path for f in self.files)
        if paths != tuple(sorted(paths)) or len({p.casefold() for p in paths}) != len(
            paths
        ):
            raise ValueError("Manifest paths require unique canonical order")
        if (
            "manifest.json" in paths
            or sum(f.bytes for f in self.files) != self.total_bytes
            or self.total_bytes > 17179869184
        ):
            raise ValueError(
                "Manifest size/self-binding invalid; use an external receipt"
            )
        return self


class EvaluationAdmission(EvaluationContract):
    reporting_protocol_fingerprint: Fingerprint
    reporting_protocol_sha256: Fingerprint
    a1_protocol_sha256: Fingerprint
    base_config_sha256: Fingerprint
    runtime_sha256: Fingerprint | None
    runtime_case_ids: Annotated[tuple[Identifier, ...], Field(max_length=64)]


T = TypeVar("T", bound=EvaluationContract)
_MODELS = (
    ArtifactBinding,
    OptionalArtifact,
    EvaluationMethod,
    FrozenEvaluationSettings,
    EvaluationLimits,
    ReportingProtocol,
    TrialKey,
    TrialPlan,
    RunManifest,
    StreamCapture,
    ProcessCapture,
    TimingObservation,
    ConfidenceMetadata,
    CandidateObservation,
    OutcomeArtifacts,
    ChildOutcome,
    RawTrialOutcome,
    TruthDisposition,
    RationalValue,
    MetricObservation,
    StatusCount,
    ProcessedMethodResult,
    TargetAssessment,
    ArtifactManifest,
    EvaluationAdmission,
)


def _json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _object(raw: bytes, cap: int) -> dict[str, Any]:
    def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in values:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    if type(raw) is not bytes or len(raw) > cap:
        raise ValueError("Bounded bytes required")
    value = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON")),
    )
    if type(value) is not dict:
        raise ValueError("Object required")
    return value


def deserialize_evaluation_contract(raw: bytes, model: type[T]) -> T:
    try:
        if model not in _MODELS:
            raise ValueError("Unknown receiving contract")
        cap = MAX_RAW_RECORD_BYTES if model is RawTrialOutcome else MAX_EVALUATION_BYTES
        return model.model_validate_json(_json(_object(raw, cap)))
    except Exception:
        raise EvaluationContractError("Invalid evaluation contract") from None


def serialize_evaluation_contract(value: EvaluationContract) -> bytes:
    try:
        if type(value) not in _MODELS:
            raise ValueError("Exact evaluation contract required")
        raw = _json(value.model_dump(mode="json"))
        owned = deserialize_evaluation_contract(raw, type(value))
        return _json(owned.model_dump(mode="json"))
    except Exception:
        raise EvaluationContractError("Invalid evaluation contract") from None


def compute_evaluation_fingerprint(value: EvaluationContract) -> str:
    """Content fingerprint, not a claim that timing-bearing records are semantic."""
    return hashlib.sha256(serialize_evaluation_contract(value)).hexdigest()


def validate_run_manifest_binding(
    manifest: RunManifest,
    *,
    protocol: ReportingProtocol,
    expected_source_bundle_sha256: str,
    expected_code_revision: str,
) -> RunManifest:
    """Source-bound schedule admission; never executes or constructs trials."""
    try:
        owned = deserialize_evaluation_contract(
            serialize_evaluation_contract(manifest), RunManifest
        )
        selected = deserialize_evaluation_contract(
            serialize_evaluation_contract(protocol), ReportingProtocol
        )
        if (
            owned.protocol_fingerprint != compute_evaluation_fingerprint(selected)
            or owned.source_bundle_sha256 != expected_source_bundle_sha256
            or owned.code_revision != expected_code_revision
        ):
            raise ValueError("Independent schedule/source binding mismatch")
        for trial in owned.trials:
            count = (
                1
                if trial.key.partition == "heldout_eval_isolated"
                else selected.upstream_child_slots[
                    int(trial.key.case_id.rsplit("-", 1)[1]) - 1
                ]
            )
            if trial.planned_child_slots != count:
                raise ValueError("Wrong per-case original incident fanout")
        return owned
    except Exception:
        raise EvaluationContractError("Evaluation schedule binding rejected") from None


def validate_evaluation_admission(
    *,
    base_config_raw: bytes,
    reporting_protocol_raw: bytes,
    expected_protocol_sha256: str,
    expected_a1_sha256: str,
    split_manifest_raw: bytes,
    runtime_dataset_raw: bytes | None = None,
) -> EvaluationAdmission:
    """Pure coordinator-side byte admission; no file or provider read.

    Expected pins must come from independent caller authority. This function
    never supplies its own expected pin from the untrusted protocol payload.
    Lazy frozen fixture admission is intentionally outside the worker path.
    """
    try:
        if (
            hashlib.sha256(reporting_protocol_raw).hexdigest()
            != expected_protocol_sha256
        ):
            raise ValueError("Reporting protocol pin mismatch")
        protocol = deserialize_evaluation_contract(
            reporting_protocol_raw, ReportingProtocol
        )
        if protocol.a1_protocol_sha256 != expected_a1_sha256:
            raise ValueError("A1 authority mismatch")
        if (
            len(base_config_raw) != protocol.base_config.bytes
            or hashlib.sha256(base_config_raw).hexdigest()
            != protocol.base_config.sha256
        ):
            raise ValueError("Base config pin mismatch")
        from app.rca.fixtures import Phase5RCAEvaluationConfig, RCASplitManifest

        config = Phase5RCAEvaluationConfig.model_validate_json(
            _json(_object(base_config_raw, MAX_EVALUATION_BYTES))
        )
        if (
            len(split_manifest_raw) != config.splits_manifest.bytes
            or hashlib.sha256(split_manifest_raw).hexdigest()
            != config.splits_manifest.sha256
        ):
            raise ValueError("Split manifest pin mismatch")
        manifest = RCASplitManifest.model_validate_json(
            _json(_object(split_manifest_raw, MAX_EVALUATION_BYTES))
        )
        if tuple(m.model_dump(mode="json") for m in protocol.methods) != tuple(
            m.model_dump(mode="json") for m in config.methods
        ):
            raise ValueError("Method set differs from source config")
        ids: tuple[str, ...] = ()
        runtime_hash = None
        if runtime_dataset_raw is not None:
            from app.rca.truth_boundary import admit_runtime_dataset_payload

            runtime = admit_runtime_dataset_payload(
                _object(runtime_dataset_raw, MAX_EVALUATION_BYTES)
            )
            partition = next(
                p for p in manifest.partitions if p.partition_id == runtime.partition
            )
            expected = partition.runtime_file
            if (
                expected is None
                or expected.bytes != len(runtime_dataset_raw)
                or expected.sha256 != hashlib.sha256(runtime_dataset_raw).hexdigest()
            ):
                raise ValueError("Runtime dataset pin mismatch")
            ids = tuple(c.case_id for c in runtime.cases)
            if ids != tuple(e.case_id for e in partition.entries):
                raise ValueError("Runtime population differs from manifest")
            runtime_hash = expected.sha256
        return EvaluationAdmission(
            reporting_protocol_fingerprint=compute_evaluation_fingerprint(protocol),
            reporting_protocol_sha256=expected_protocol_sha256,
            a1_protocol_sha256=expected_a1_sha256,
            base_config_sha256=protocol.base_config.sha256,
            runtime_sha256=runtime_hash,
            runtime_case_ids=ids,
        )
    except Exception:
        raise EvaluationContractError("Evaluation admission rejected") from None
