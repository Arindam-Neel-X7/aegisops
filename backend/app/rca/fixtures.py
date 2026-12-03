"""Versioned Phase 5 RCA truth-boundary, split-manifest, topology, and oracle models.

Pure schema, leakage-group disjointness, realization-independence, truth-isolation,
and independent-oracle verification helpers. Zero RCA inference algorithm calls,
zero benchmark execution, zero tuning, and zero storage or network access.
"""

from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import NAMESPACE_DNS, UUID, uuid5

from pydantic import Field, field_validator, model_validator

from app.correlation.blast_radius import _canonical_bytes, _decode_object
from app.rca.config import (
    CauseCategory,
    RCAProviderId,
    SymptomCategory,
    build_ablation_rca_policies,
    compute_policy_fingerprint,
    find_forbidden_truth_keys,
    is_forbidden_simulator_marker,
)
from app.rca.errors import RCAContractError, RCASerializationError
from app.rca.models import (
    MAX_INPUT_BYTES,
    UTC,
    AnalysisStatus,
    CanonicalUUID,
    Contract,
    DispositionReason,
    Fingerprint,
    Identifier,
    MissingReason,
    Score,
    Text,
)
from app.simulator.scenarios.catalogue import INITIAL_SCENARIOS
from app.simulator.workload.deterministic import derive_child_seed

SUPPORTED_RCA_EVAL_SCHEMA_VERSION: Literal["phase5-rca-evaluation/1.0"] = (
    "phase5-rca-evaluation/1.0"
)
EVAL_FIXTURE_NAMESPACE: UUID = uuid5(
    NAMESPACE_DNS, "aegisops.rca.evaluation-fixture/v1"
)
ROOT_EVALUATION_SEED: Literal[42] = 42
REFERENCE_EPOCH_UTC: datetime = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

CANONICAL_SCENARIO_IDS: tuple[str, ...] = (
    "cpu-saturation",
    "memory-exhaustion",
    "connection-exhaustion",
    "dependency-latency",
    "dependency-failure",
    "error-rate-spike",
    "traffic-surge",
    "bad-deployment-config",
)

PartitionId = Literal[
    "development",
    "calibration",
    "heldout_eval_isolated",
    "heldout_eval_upstream_phase4",
    "qualification_fault_controls",
]

TopologyKey = Literal[
    "canonical",
    "cyclic",
    "disconnected",
    "stale-canonical",
    "wide-65-node",
]

VariantKind = Literal[
    "primary",
    "reordered_replay",
    "duplicate_log_replay",
    "shifted_window_variant",
    "late_arrival_variant",
    "control",
    "upstream_phase4",
    "qualification_control",
]

GroupingOutcomeKind = Literal[
    "exact_match",
    "false_split",
    "false_merge_and_split",
    "missed_incident",
    "false_alarm_background",
    "upstream_context_unavailable",
    "exact_empty",
]

PARTITION_SEEDS: dict[PartitionId, int] = {
    "development": 101,
    "calibration": 202,
    "heldout_eval_isolated": 303,
    "heldout_eval_upstream_phase4": 42,
    "qualification_fault_controls": 404,
}

EXPECTED_PARTITION_CASE_COUNTS: dict[PartitionId, int] = {
    "development": 16,
    "calibration": 12,
    "heldout_eval_isolated": 24,
    "heldout_eval_upstream_phase4": 16,
    "qualification_fault_controls": 12,
}


def derive_case_seed(partition: PartitionId, case_id: str) -> int:
    """Derive deterministic 64-bit case seed from frozen partition seed and case_id."""
    if partition not in PARTITION_SEEDS:
        raise RCAContractError(f"Unknown partition: {partition!r}")
    if type(case_id) is not str or not case_id.strip():  # noqa: E721
        raise RCAContractError("Non-empty case_id string required")
    return derive_child_seed(
        PARTITION_SEEDS[partition], f"phase5-rca:{partition}:{case_id}"
    )


def derive_fixture_uuid(
    kind: str, partition: PartitionId, case_id: str, token: str = ""
) -> UUID:
    """Derive deterministic UUIDv5 for fixture runtime entities (no uuid4)."""
    if partition not in PARTITION_SEEDS:
        raise RCAContractError(f"Unknown partition: {partition!r}")
    if type(kind) is not str or not kind or type(case_id) is not str or not case_id:  # noqa: E721
        raise RCAContractError("Non-empty kind and case_id required")
    return uuid5(EVAL_FIXTURE_NAMESPACE, f"{kind}:{partition}:{case_id}:{token}")


def validate_runtime_truth_isolation(raw_payload: Any) -> None:
    """Reject any runtime fixture payload containing truth keys or simulator control markers."""
    forbidden = find_forbidden_truth_keys(raw_payload)
    if forbidden:
        raise RCAContractError(
            f"Truth leakage detected in runtime payload: {', '.join(forbidden)}"
        )

    def _walk_markers(node: Any) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                if (
                    key in ("marker", "marker_name", "category")
                    and isinstance(val, str)
                    and is_forbidden_simulator_marker(val)
                ):
                    raise RCAContractError(
                        f"Simulator control marker forbidden in runtime payload: {val}"
                    )
                _walk_markers(val)
        elif isinstance(node, (list, tuple)):
            for item in node:
                _walk_markers(item)

    _walk_markers(raw_payload)


def _ordered_unique(
    values: tuple[Any, ...], key: Any = lambda v: str(v)
) -> tuple[Any, ...]:
    keys = [key(v) for v in values]
    if len(keys) != len(set(keys)):
        raise ValueError("Duplicate canonical key in fixture collection")
    return tuple(sorted(values, key=key))


def _reject_negative_zero(value: float | None) -> None:
    if value is not None and value == 0.0 and math.copysign(1.0, value) < 0.0:
        raise ValueError("Negative zero float is not canonical")


def _exact_expected_score(
    temporal: tuple[int, int],
    graph: tuple[int, int],
    symptom: tuple[int, int],
    contradiction: tuple[int, int],
) -> Fraction:
    """Reconcile exact clamped rational C06 score with ROUND_HALF_EVEN to 2 decimals."""
    raw = max(
        Fraction(0),
        min(
            Fraction(100),
            40 * Fraction(*temporal)
            + 30 * Fraction(*graph)
            + 30 * Fraction(*symptom)
            - 30 * Fraction(*contradiction),
        ),
    )
    scaled = raw * 100
    q, r = divmod(scaled.numerator, scaled.denominator)
    q += int(2 * r > scaled.denominator or (2 * r == scaled.denominator and q % 2 == 1))
    return Fraction(q, 100)


class RuntimeObservation(Contract):
    """Allowlisted operational observation; zero truth, fault, or simulator control fields."""

    observation_token: Identifier
    service_name: Identifier
    source: Literal["METRIC", "LOG", "OPERATIONAL_CHANGE"]
    provider: RCAProviderId
    category: SymptomCategory
    offset_seconds: Annotated[int, Field(strict=True, ge=-300, le=3600)]
    observed_value: Annotated[float, Field(strict=True, allow_inf_nan=False)] | None
    unit: Identifier | None
    missing_reason: MissingReason | None
    redacted: bool

    @model_validator(mode="after")
    def _measurement(self) -> RuntimeObservation:
        _reject_negative_zero(self.observed_value)
        if self.observed_value is None:
            if self.missing_reason is None:
                raise ValueError("Missing observation requires missing_reason")
        elif self.missing_reason is not None or self.unit is None or self.redacted:
            raise ValueError(
                "Observed value requires unit and no missing/redacted flag"
            )
        if self.redacted != (self.missing_reason == MissingReason.REDACTED):
            raise ValueError("Redaction mirror mismatch")
        return self


class RuntimeProviderState(Contract):
    provider: RCAProviderId
    available: bool
    reason: MissingReason | None
    truncated: bool
    watermark_offset_seconds: (
        Annotated[int, Field(strict=True, ge=-7200, le=3600)] | None
    ) = None

    @model_validator(mode="after")
    def _availability(self) -> RuntimeProviderState:
        if self.available != (self.reason is None):
            raise ValueError("Provider availability/reason mismatch")
        return self


class UpstreamPhase4Incident(Contract):
    """Allowlisted operational projection of an actual retained Phase 4 emitted incident."""

    incident_id: CanonicalUUID
    revision: Annotated[int, Field(strict=True, ge=1)]
    revision_fingerprint: Fingerprint
    handoff_id: CanonicalUUID
    handoff_fingerprint: Fingerprint
    membership_fingerprint: Fingerprint
    primary_service: Identifier
    affected_services: Annotated[
        tuple[Identifier, ...], Field(min_length=1, max_length=64)
    ]
    started_offset_seconds: Annotated[int, Field(strict=True, ge=0, le=3600)]
    last_seen_offset_seconds: Annotated[int, Field(strict=True, ge=0, le=3600)]
    signal_count: Annotated[int, Field(strict=True, ge=1, le=1024)]

    @field_validator("affected_services")
    @classmethod
    def _sort_affected(cls, value: tuple[Identifier, ...]) -> tuple[Identifier, ...]:
        return _ordered_unique(value)

    @model_validator(mode="after")
    def _window(self) -> UpstreamPhase4Incident:
        if self.last_seen_offset_seconds < self.started_offset_seconds:
            raise ValueError("Reversed upstream Phase 4 incident window")
        if self.primary_service not in self.affected_services:
            raise ValueError("primary_service must appear in affected_services")
        return self


class UpstreamPhase4GroupingOutcome(Contract):
    """Retained authentic Phase 4 grouping outcome without oracle substitution."""

    phase4_case_id: Identifier
    phase4_policy_name: Literal["reference"] = "reference"
    phase4_policy_fingerprint: Fingerprint
    terminal_status: Literal["SUCCESS", "CONTEXT_UNAVAILABLE"]
    grouping_outcome_kind: GroupingOutcomeKind
    emitted_incident_count: Annotated[int, Field(strict=True, ge=0, le=64)]
    incidents: Annotated[tuple[UpstreamPhase4Incident, ...], Field(max_length=64)]

    @field_validator("incidents")
    @classmethod
    def _sort_incidents(
        cls, value: tuple[UpstreamPhase4Incident, ...]
    ) -> tuple[UpstreamPhase4Incident, ...]:
        return _ordered_unique(value, lambda i: (i.primary_service, str(i.incident_id)))

    @model_validator(mode="after")
    def _consistency(self) -> UpstreamPhase4GroupingOutcome:
        if len(self.incidents) != self.emitted_incident_count:
            raise ValueError("emitted_incident_count mismatch with incidents length")
        if self.terminal_status == "CONTEXT_UNAVAILABLE" and self.incidents:
            raise ValueError(
                "CONTEXT_UNAVAILABLE outcome cannot carry emitted incidents"
            )
        return self


class RCARuntimeCase(Contract):
    """Truth-free runtime payload supplied to RCA evaluation workers."""

    case_id: Identifier
    partition: Literal[
        "development",
        "calibration",
        "heldout_eval_isolated",
        "heldout_eval_upstream_phase4",
    ]
    topology_key: TopologyKey
    topology_captured_offset_seconds: Annotated[
        int, Field(strict=True, ge=-86400, le=3600)
    ]
    incident_started_offset_seconds: Annotated[int, Field(strict=True, ge=0, le=3600)]
    incident_last_seen_offset_seconds: Annotated[int, Field(strict=True, ge=0, le=3600)]
    member_services: Annotated[tuple[Identifier, ...], Field(max_length=64)]
    observations: Annotated[tuple[RuntimeObservation, ...], Field(max_length=256)]
    providers: Annotated[
        tuple[RuntimeProviderState, ...], Field(min_length=1, max_length=4)
    ]
    phase4_source_case_id: Identifier | None = None
    upstream_grouping_outcome: UpstreamPhase4GroupingOutcome | None = None

    @field_validator("member_services")
    @classmethod
    def _sort_members(cls, value: tuple[Identifier, ...]) -> tuple[Identifier, ...]:
        return _ordered_unique(value)

    @field_validator("observations")
    @classmethod
    def _sort_obs(
        cls, value: tuple[RuntimeObservation, ...]
    ) -> tuple[RuntimeObservation, ...]:
        return _ordered_unique(value, lambda o: o.observation_token)

    @field_validator("providers")
    @classmethod
    def _sort_providers(
        cls, value: tuple[RuntimeProviderState, ...]
    ) -> tuple[RuntimeProviderState, ...]:
        return _ordered_unique(value, lambda p: p.provider.value)

    @model_validator(mode="after")
    def _bounds(self) -> RCARuntimeCase:
        if (
            self.incident_last_seen_offset_seconds
            < self.incident_started_offset_seconds
        ):
            raise ValueError("Reversed incident window")
        if self.partition == "heldout_eval_upstream_phase4":
            if self.phase4_source_case_id is None:
                raise ValueError("Track B case requires phase4_source_case_id")
            if self.upstream_grouping_outcome is not None:
                if (
                    self.upstream_grouping_outcome.phase4_case_id
                    != self.phase4_source_case_id
                ):
                    raise ValueError(
                        "upstream_grouping_outcome phase4_case_id mismatch"
                    )
                emitted_union = tuple(
                    sorted(
                        {
                            svc
                            for inc in self.upstream_grouping_outcome.incidents
                            for svc in inc.affected_services
                        }
                    )
                )
                if self.member_services != emitted_union:
                    raise ValueError(
                        "Track B member_services must equal exact union of retained Phase 4 emitted incidents"
                    )
        else:
            if self.upstream_grouping_outcome is not None:
                raise ValueError(
                    "Isolated RCA case must not carry upstream_grouping_outcome"
                )
            if not self.member_services:
                raise ValueError(
                    "Isolated RCA case requires at least one member service"
                )
        min_off = self.incident_started_offset_seconds - 300
        max_off = self.incident_last_seen_offset_seconds + 60
        for obs in self.observations:
            if not (min_off <= obs.offset_seconds <= max_off):
                raise ValueError("Observation outside approved [-300s, +60s] window")
        return self


def compute_realization_signature(case: RCARuntimeCase) -> str:
    """Compute a seed- and epoch-shift-invariant operational realization fingerprint.

    Used to enforce that changing a seed or applying a uniform time shift alone
    cannot establish cross-partition independence.
    """
    topology_age_bucket = (
        "stale"
        if (
            case.incident_last_seen_offset_seconds
            - case.topology_captured_offset_seconds
        )
        > 3600
        else "fresh"
    )
    ordered_obs = sorted(
        case.observations,
        key=lambda obs: (
            obs.service_name,
            obs.source,
            obs.category.value,
            obs.offset_seconds - case.incident_started_offset_seconds,
            str(obs.observed_value),
        ),
    )
    rel_obs = [
        [
            obs.service_name,
            obs.source,
            obs.provider.value,
            obs.category.value,
            obs.offset_seconds - case.incident_started_offset_seconds,
            obs.observed_value,
            obs.unit,
            obs.missing_reason.value if obs.missing_reason is not None else None,
            obs.redacted,
        ]
        for obs in ordered_obs
    ]
    projection = {
        "incident_duration_seconds": (
            case.incident_last_seen_offset_seconds
            - case.incident_started_offset_seconds
        ),
        "member_services": list(case.member_services),
        "observations": rel_obs,
        "providers": [
            [
                p.provider.value,
                p.available,
                p.reason.value if p.reason is not None else None,
                p.truncated,
            ]
            for p in case.providers
        ],
        "topology_age_bucket": topology_age_bucket,
        "topology_key": case.topology_key,
    }
    return hashlib.sha256(_canonical_bytes(projection, MAX_INPUT_BYTES)).hexdigest()


class TruthCause(Contract):
    service_name: Identifier
    cause_category: CauseCategory


class IndependentExpectedOracle(Contract):
    """Independently hand-specified expected outcome derived from frozen C01-C07/P01-P05 math."""

    expected_status: AnalysisStatus | None
    expected_reason: DispositionReason | None
    expected_rank1_service: Identifier | None
    expected_rank1_cause: CauseCategory | None
    expected_rank1_temporal: (
        Annotated[tuple[int, int], Field(min_length=2, max_length=2)] | None
    )
    expected_rank1_graph: (
        Annotated[tuple[int, int], Field(min_length=2, max_length=2)] | None
    )
    expected_rank1_symptom: (
        Annotated[tuple[int, int], Field(min_length=2, max_length=2)] | None
    )
    expected_rank1_contradiction: (
        Annotated[tuple[int, int], Field(min_length=2, max_length=2)] | None
    )
    expected_rank1_score: Score | None
    expected_runner_up_score: Score | None
    derivation_note: Text

    @field_validator(
        "expected_rank1_temporal",
        "expected_rank1_graph",
        "expected_rank1_symptom",
        "expected_rank1_contradiction",
    )
    @classmethod
    def _unit_fraction(cls, value: tuple[int, int] | None) -> tuple[int, int] | None:
        if value is None:
            return None
        num, den = value
        if den <= 0 or not (0 <= num <= den):
            raise ValueError("Invalid bounded unit fraction in oracle")
        frac = Fraction(num, den)
        return frac.numerator, frac.denominator

    @model_validator(mode="after")
    def _reconcile_oracle(self) -> IndependentExpectedOracle:
        if self.expected_status == AnalysisStatus.COMPLETE:
            if self.expected_reason is not None:
                raise ValueError("COMPLETE oracle must have expected_reason=None")
            if self.expected_rank1_service is None or self.expected_rank1_cause is None:
                raise ValueError("COMPLETE oracle requires rank-1 service and cause")
            if (
                self.expected_rank1_score is None
                or Fraction(self.expected_rank1_score) < 60
            ):
                raise ValueError(
                    "COMPLETE oracle requires expected_rank1_score >= 60.00"
                )
            if (
                self.expected_runner_up_score is not None
                and Fraction(self.expected_rank1_score)
                - Fraction(self.expected_runner_up_score)
                < 10
            ):
                raise ValueError("COMPLETE oracle requires margin >= 10.00")
        elif self.expected_status is not None and self.expected_reason is None:
            raise ValueError("Non-COMPLETE oracle requires explicit expected_reason")

        comps = (
            self.expected_rank1_temporal,
            self.expected_rank1_graph,
            self.expected_rank1_symptom,
            self.expected_rank1_contradiction,
        )
        if any(c is not None for c in comps):
            if (
                not all(c is not None for c in comps)
                or self.expected_rank1_score is None
            ):
                raise ValueError(
                    "Partial oracle score components require all 4 components and score"
                )
            assert (
                self.expected_rank1_temporal is not None
                and self.expected_rank1_graph is not None
                and self.expected_rank1_symptom is not None
                and self.expected_rank1_contradiction is not None
            )
            calc = _exact_expected_score(
                self.expected_rank1_temporal,
                self.expected_rank1_graph,
                self.expected_rank1_symptom,
                self.expected_rank1_contradiction,
            )
            if Fraction(self.expected_rank1_score) != calc:
                raise ValueError(
                    f"Oracle expected_rank1_score {self.expected_rank1_score} != exact C06 formula {float(calc):.2f}"
                )
        return self


class RCATruthSidecar(Contract):
    """Evaluator-only ground truth sidecar; never passed into RCA runtime code."""

    case_id: Identifier
    partition: Literal[
        "development",
        "calibration",
        "heldout_eval_isolated",
        "heldout_eval_upstream_phase4",
    ]
    fault_instance_id: Identifier
    leakage_group_id: Identifier | None = None
    scenario_family: Identifier
    section15_control_ids: Annotated[tuple[Identifier, ...], Field(max_length=8)] = ()
    truth_status: Literal["complete", "unknown", "ambiguous"]
    truth_cause_set_kind: Literal[
        "positive_cause_set",
        "empty_no_root_cause",
        "upstream_context_failure_expected",
        "unknown_truth",
    ]
    truth_causes: Annotated[tuple[TruthCause, ...], Field(max_length=8)]
    expected_root_cause_catalogue_text: Text | None
    expected_status_baseline: AnalysisStatus | None
    expected_status_with_changes: AnalysisStatus | None
    oracle_provenance: (
        Literal["independent_manual_specification_pre_algorithm"] | None
    ) = None
    expected_oracle_baseline: IndependentExpectedOracle | None = None
    expected_oracle_with_changes: IndependentExpectedOracle | None = None
    notes: Text

    @field_validator("truth_causes")
    @classmethod
    def _sort_causes(cls, value: tuple[TruthCause, ...]) -> tuple[TruthCause, ...]:
        return _ordered_unique(
            value, lambda c: (c.service_name, c.cause_category.value)
        )

    @field_validator("section15_control_ids")
    @classmethod
    def _sort_controls(cls, value: tuple[Identifier, ...]) -> tuple[Identifier, ...]:
        return _ordered_unique(value)

    @model_validator(mode="after")
    def _consistency(self) -> RCATruthSidecar:
        if self.truth_cause_set_kind == "unknown_truth":
            if self.truth_status != "unknown" or self.truth_causes:
                raise ValueError(
                    "unknown_truth requires truth_status='unknown' and empty causes"
                )
        elif self.truth_cause_set_kind == "empty_no_root_cause":
            if self.truth_status != "complete" or self.truth_causes:
                raise ValueError(
                    "empty_no_root_cause requires truth_status='complete' and empty causes"
                )
        elif self.truth_cause_set_kind == "upstream_context_failure_expected":
            if self.truth_status != "complete":
                raise ValueError(
                    "upstream_context_failure_expected requires truth_status='complete'"
                )
        else:
            if self.truth_status != "complete" or not self.truth_causes:
                raise ValueError(
                    "positive_cause_set requires truth_status='complete' and >=1 cause"
                )
        if (
            self.expected_oracle_baseline is not None
            and self.expected_oracle_baseline.expected_status
            != self.expected_status_baseline
        ):
            raise ValueError(
                "expected_oracle_baseline status mismatch with expected_status_baseline"
            )
        if (
            self.expected_oracle_with_changes is not None
            and self.expected_oracle_with_changes.expected_status
            != self.expected_status_with_changes
        ):
            raise ValueError(
                "expected_oracle_with_changes status mismatch with expected_status_with_changes"
            )
        return self


class QualificationControlCase(Contract):
    """Negative/security/fault control strictly excluded from official quality denominators.

    Runtime failure tests remain explicitly assigned to later owning stages and are never
    prematurely marked passed in Task 5.3-F1.
    """

    case_id: Identifier
    fault_instance_id: Identifier
    leakage_group_id: Identifier | None = None
    control_family: Identifier
    section15_control_id: Identifier | None = None
    owning_stage: Identifier
    execution_status: Literal["ASSIGNED_TO_OWNING_STAGE_NOT_EXECUTED"] = (
        "ASSIGNED_TO_OWNING_STAGE_NOT_EXECUTED"
    )
    runtime_execution_deferred: Literal[True] = True
    oracle_id: Identifier
    expected_rejection_code: Identifier
    payload_kind: Literal[
        "policy_rejection",
        "runtime_truth_leakage",
        "simulator_marker",
        "redaction_text",
        "byte_or_budget_cap",
        "downstream_stage_control",
    ]
    payload: dict[str, Any]


class RuntimeSplitDataset(Contract):
    schema_version: Literal["phase5-rca-evaluation/1.0"] = (
        SUPPORTED_RCA_EVAL_SCHEMA_VERSION
    )
    partition: Literal[
        "development",
        "calibration",
        "heldout_eval_isolated",
        "heldout_eval_upstream_phase4",
    ]
    cases: Annotated[tuple[RCARuntimeCase, ...], Field(min_length=1, max_length=64)]

    @field_validator("cases")
    @classmethod
    def _sort_cases(
        cls, value: tuple[RCARuntimeCase, ...]
    ) -> tuple[RCARuntimeCase, ...]:
        return _ordered_unique(value, lambda c: c.case_id)

    @model_validator(mode="after")
    def _partition_match(self) -> RuntimeSplitDataset:
        for case in self.cases:
            if case.partition != self.partition:
                raise ValueError("Runtime case partition mismatch")
        return self


class TruthSplitDataset(Contract):
    schema_version: Literal["phase5-rca-evaluation/1.0"] = (
        SUPPORTED_RCA_EVAL_SCHEMA_VERSION
    )
    partition: Literal[
        "development",
        "calibration",
        "heldout_eval_isolated",
        "heldout_eval_upstream_phase4",
    ]
    cases: Annotated[tuple[RCATruthSidecar, ...], Field(min_length=1, max_length=64)]

    @field_validator("cases")
    @classmethod
    def _sort_cases(
        cls, value: tuple[RCATruthSidecar, ...]
    ) -> tuple[RCATruthSidecar, ...]:
        return _ordered_unique(value, lambda c: c.case_id)

    @model_validator(mode="after")
    def _partition_match(self) -> TruthSplitDataset:
        for case in self.cases:
            if case.partition != self.partition:
                raise ValueError("Truth sidecar partition mismatch")
        return self


class QualificationDataset(Contract):
    schema_version: Literal["phase5-rca-evaluation/1.0"] = (
        SUPPORTED_RCA_EVAL_SCHEMA_VERSION
    )
    partition: Literal["qualification_fault_controls"] = "qualification_fault_controls"
    official_eval_denominator: Literal[False] = False
    controls: Annotated[
        tuple[QualificationControlCase, ...], Field(min_length=1, max_length=64)
    ]

    @field_validator("controls")
    @classmethod
    def _sort_controls(
        cls, value: tuple[QualificationControlCase, ...]
    ) -> tuple[QualificationControlCase, ...]:
        return _ordered_unique(value, lambda c: c.case_id)


class ArtifactPin(Contract):
    relative_path: Identifier
    bytes: Annotated[int, Field(strict=True, ge=1)]
    sha256: Fingerprint


class TopologyNodeRecord(Contract):
    service_id: CanonicalUUID
    name: Identifier
    service_type: Literal["external", "api", "worker", "database"]


class TopologyEdgeRecord(Contract):
    upstream_service_id: CanonicalUUID
    downstream_service_id: CanonicalUUID
    dependency_type: Literal["sync", "async", "data"]


class PinnedTopologyRecord(Contract):
    topology_key: TopologyKey
    topology_id: CanonicalUUID
    topology_version: Identifier
    snapshot_fingerprint: Fingerprint
    node_count: Annotated[int, Field(strict=True, ge=1, le=256)]
    edge_count: Annotated[int, Field(strict=True, ge=0, le=1024)]
    has_cycle: bool
    is_disconnected: bool
    breaches_candidate_cap: bool
    breaches_path_cap: bool
    nodes: Annotated[
        tuple[TopologyNodeRecord, ...], Field(min_length=1, max_length=256)
    ]
    edges: Annotated[tuple[TopologyEdgeRecord, ...], Field(max_length=1024)]

    @field_validator("nodes")
    @classmethod
    def _sort_nodes(
        cls, value: tuple[TopologyNodeRecord, ...]
    ) -> tuple[TopologyNodeRecord, ...]:
        return _ordered_unique(value, lambda n: str(n.service_id))

    @field_validator("edges")
    @classmethod
    def _sort_edges(
        cls, value: tuple[TopologyEdgeRecord, ...]
    ) -> tuple[TopologyEdgeRecord, ...]:
        return _ordered_unique(
            value,
            lambda e: (
                str(e.upstream_service_id),
                str(e.downstream_service_id),
                e.dependency_type,
            ),
        )

    @model_validator(mode="after")
    def _verify_topology_integrity(self) -> PinnedTopologyRecord:
        from app.correlation.topology import (
            SUPPORTED_TOPOLOGY_SCHEMA_VERSION,
            DirectedTopologyEdge,
            TopologyServiceNode,
            TopologyVersion,
            compute_snapshot_fingerprint,
        )
        from app.simulator.interfaces import DependencyType, ServiceType

        if len(self.nodes) != self.node_count or len(self.edges) != self.edge_count:
            raise ValueError("Topology node/edge count mismatch")
        node_ids = {n.service_id for n in self.nodes}
        for e in self.edges:
            if (
                e.upstream_service_id not in node_ids
                or e.downstream_service_id not in node_ids
            ):
                raise ValueError("Topology edge references unknown service_id")
        expected_fp = compute_snapshot_fingerprint(
            SUPPORTED_TOPOLOGY_SCHEMA_VERSION,
            TopologyVersion(
                topology_id=self.topology_id,
                topology_version=self.topology_version,
            ),
            tuple(
                TopologyServiceNode(
                    service_id=n.service_id,
                    name=n.name,
                    service_type=ServiceType(n.service_type),
                )
                for n in self.nodes
            ),
            tuple(
                DirectedTopologyEdge(
                    upstream_service_id=e.upstream_service_id,
                    downstream_service_id=e.downstream_service_id,
                    dependency_type=DependencyType(e.dependency_type),
                )
                for e in self.edges
            ),
        )
        if self.snapshot_fingerprint != expected_fp:
            raise ValueError("Topology snapshot_fingerprint mismatch")
        return self


class Phase5TopologiesDataset(Contract):
    schema_version: Literal["phase5-rca-evaluation/1.0"] = (
        SUPPORTED_RCA_EVAL_SCHEMA_VERSION
    )
    topologies: Annotated[
        tuple[PinnedTopologyRecord, ...], Field(min_length=5, max_length=5)
    ]

    @field_validator("topologies")
    @classmethod
    def _sort_topos(
        cls, value: tuple[PinnedTopologyRecord, ...]
    ) -> tuple[PinnedTopologyRecord, ...]:
        return _ordered_unique(value, lambda t: t.topology_key)

    @model_validator(mode="after")
    def _all_keys(self) -> Phase5TopologiesDataset:
        expected = {
            "canonical",
            "cyclic",
            "disconnected",
            "stale-canonical",
            "wide-65-node",
        }
        if {t.topology_key for t in self.topologies} != expected:
            raise ValueError(
                "Topologies dataset must contain all 5 pinned topology keys"
            )
        return self


class Phase4UpstreamOutcomesDataset(Contract):
    """Frozen operational projection of retained Phase 4 official evaluation grouping outcomes."""

    schema_version: Literal["phase5-rca-evaluation/1.0"] = (
        SUPPORTED_RCA_EVAL_SCHEMA_VERSION
    )
    source_raw_outcomes_relative_path: Identifier
    source_raw_outcomes_bytes: Annotated[int, Field(strict=True, ge=1)]
    source_raw_outcomes_sha256: Fingerprint
    source_processed_comparison_sha256: Fingerprint
    phase4_protocol_fingerprint: Fingerprint
    phase4_reference_policy_fingerprint: Fingerprint
    outcomes: Annotated[
        tuple[UpstreamPhase4GroupingOutcome, ...], Field(min_length=16, max_length=16)
    ]

    @field_validator("outcomes")
    @classmethod
    def _sort_outcomes(
        cls, value: tuple[UpstreamPhase4GroupingOutcome, ...]
    ) -> tuple[UpstreamPhase4GroupingOutcome, ...]:
        return _ordered_unique(value, lambda o: o.phase4_case_id)


class Section15ControlEntry(Contract):
    control_id: Identifier
    group: Literal[
        "canonical_scenario",
        "graph_control",
        "evidence_control",
        "outcome_control",
        "failure_control",
        "truth_boundary_control",
    ]
    label: Identifier
    mapped_case_ids: Annotated[
        tuple[Identifier, ...], Field(min_length=1, max_length=32)
    ]
    owning_stages: Annotated[tuple[Identifier, ...], Field(min_length=1, max_length=8)]
    f1_status: Literal[
        "MAPPED_TO_FROZEN_FIXTURES",
        "ASSIGNED_TO_LATER_STAGE_NOT_EXECUTED",
    ]
    description: Text

    @field_validator("mapped_case_ids", "owning_stages")
    @classmethod
    def _sort_ids(cls, value: tuple[Identifier, ...]) -> tuple[Identifier, ...]:
        return _ordered_unique(value)


class Section15CoverageManifest(Contract):
    schema_version: Literal["phase5-rca-evaluation/1.0"] = (
        SUPPORTED_RCA_EVAL_SCHEMA_VERSION
    )
    controls: Annotated[
        tuple[Section15ControlEntry, ...], Field(min_length=38, max_length=64)
    ]

    @field_validator("controls")
    @classmethod
    def _sort_entries(
        cls, value: tuple[Section15ControlEntry, ...]
    ) -> tuple[Section15ControlEntry, ...]:
        return _ordered_unique(value, lambda c: c.control_id)


class SourceIdentityEntry(Contract):
    scope: Literal["repo", "workspace"]
    relative_path: Identifier
    role: Identifier
    bytes: Annotated[int, Field(strict=True, ge=1)]
    sha256: Fingerprint


class Phase5SourceIdentitiesManifest(Contract):
    schema_version: Literal["phase5-rca-evaluation/1.0"] = (
        SUPPORTED_RCA_EVAL_SCHEMA_VERSION
    )
    sources: Annotated[
        tuple[SourceIdentityEntry, ...], Field(min_length=8, max_length=32)
    ]

    @field_validator("sources")
    @classmethod
    def _sort_sources(
        cls, value: tuple[SourceIdentityEntry, ...]
    ) -> tuple[SourceIdentityEntry, ...]:
        return _ordered_unique(value, lambda s: (s.scope, s.relative_path))


class SplitEntry(Contract):
    case_id: Identifier
    fault_instance_id: Identifier
    leakage_group_id: Identifier | None = None
    variant_kind: VariantKind = "primary"
    case_seed: Annotated[int, Field(strict=True, ge=0)]

    @property
    def effective_leakage_group_id(self) -> str:
        return self.leakage_group_id or self.fault_instance_id


class SplitPartitionRecord(Contract):
    partition_id: PartitionId
    partition_seed: Annotated[int, Field(strict=True, ge=0)]
    tuning_allowed: bool
    official_eval_denominator: bool
    runtime_file: ArtifactPin | None
    truth_file: ArtifactPin | None
    qualification_file: ArtifactPin | None = None
    entries: Annotated[tuple[SplitEntry, ...], Field(min_length=1, max_length=64)]

    @field_validator("entries")
    @classmethod
    def _sort_entries(cls, value: tuple[SplitEntry, ...]) -> tuple[SplitEntry, ...]:
        return _ordered_unique(value, lambda e: e.case_id)

    @model_validator(mode="after")
    def _validate_partition(self) -> SplitPartitionRecord:
        if self.partition_seed != PARTITION_SEEDS[self.partition_id]:
            raise ValueError("Partition seed does not match frozen seed table")
        if len(self.entries) != EXPECTED_PARTITION_CASE_COUNTS[self.partition_id]:
            raise ValueError("Partition case count does not match frozen split budget")
        if self.partition_id == "qualification_fault_controls":
            if (
                self.official_eval_denominator
                or self.tuning_allowed
                or self.qualification_file is None
                or self.runtime_file is not None
                or self.truth_file is not None
            ):
                raise ValueError("Invalid qualification partition metadata")
        else:
            if (
                self.runtime_file is None
                or self.truth_file is None
                or self.qualification_file is not None
            ):
                raise ValueError(
                    "Evaluation/dev/cal partition requires runtime and truth files"
                )
        if (
            self.partition_id
            in (
                "calibration",
                "heldout_eval_isolated",
                "heldout_eval_upstream_phase4",
            )
            and self.tuning_allowed
        ):
            raise ValueError("Tuning forbidden on calibration and held-out partitions")
        for entry in self.entries:
            if entry.case_seed != derive_case_seed(self.partition_id, entry.case_id):
                raise ValueError("Deterministic case_seed mismatch")
        return self


class RCASplitManifest(Contract):
    schema_version: Literal["phase5-rca-evaluation/1.0"] = (
        SUPPORTED_RCA_EVAL_SCHEMA_VERSION
    )
    root_seed: Literal[42] = ROOT_EVALUATION_SEED
    reference_epoch_utc: UTC = REFERENCE_EPOCH_UTC
    partitions: Annotated[
        tuple[SplitPartitionRecord, ...], Field(min_length=5, max_length=5)
    ]

    @field_validator("partitions")
    @classmethod
    def _sort_partitions(
        cls, value: tuple[SplitPartitionRecord, ...]
    ) -> tuple[SplitPartitionRecord, ...]:
        return _ordered_unique(value, lambda p: p.partition_id)

    @model_validator(mode="after")
    def _disjointness(self) -> RCASplitManifest:
        if {p.partition_id for p in self.partitions} != set(PARTITION_SEEDS):
            raise ValueError("Split manifest must contain all 5 frozen partitions")
        all_cases: list[str] = []
        all_faults: list[str] = []
        leakage_group_owner: dict[str, PartitionId] = {}
        for part in self.partitions:
            for e in part.entries:
                all_cases.append(e.case_id)
                all_faults.append(e.fault_instance_id)
                lg = e.effective_leakage_group_id
                prev = leakage_group_owner.get(lg)
                if prev is not None and prev != part.partition_id:
                    raise ValueError(
                        f"Cross-split leakage_group_id overlap detected: {lg} in {prev} and {part.partition_id}"
                    )
                leakage_group_owner[lg] = part.partition_id
        if len(all_cases) != len(set(all_cases)):
            raise ValueError("Cross-split case_id leakage detected")
        if len(all_faults) != len(set(all_faults)):
            raise ValueError("Cross-split fault_instance_id leakage detected")
        if len(all_cases) != 80:
            raise ValueError("Total planned split entries must equal 80")
        return self


class RCAMethodSpec(Contract):
    method_id: Identifier
    policy_version: Identifier
    policy_fingerprint: Fingerprint
    research_questions: Annotated[
        tuple[Identifier, ...], Field(min_length=1, max_length=4)
    ]


class Phase5RCAEvaluationConfig(Contract):
    schema_version: Literal["phase5-rca-evaluation/1.0"] = (
        SUPPORTED_RCA_EVAL_SCHEMA_VERSION
    )
    protocol_version: Literal["task5.3-measurement-protocol/1.1"] = (
        "task5.3-measurement-protocol/1.1"
    )
    root_seed: Literal[42] = ROOT_EVALUATION_SEED
    reference_epoch_utc: UTC = REFERENCE_EPOCH_UTC
    reference_top_k: Literal[3] = 3
    warmup_repetitions: Literal[1] = 1
    measured_repetitions: Literal[10] = 10
    percentile_method: Literal["nearest_rank"] = "nearest_rank"
    reported_percentiles: tuple[
        Literal["p50"], Literal["p90"], Literal["p95"], Literal["p99"]
    ] = ("p50", "p90", "p95", "p99")
    baseline_calibration_status: Literal["NOT_CALIBRATED"] = "NOT_CALIBRATED"
    calibration_min_sample_size: Literal[30] = 30
    require_repeat_semantic_equality: Literal[True] = True
    require_rank_ordered_diagnostic_view: Literal[True] = True
    empty_truth_cause_set_policy: Literal["NON_FABRICATION_ABSTENTION_PASS"] = (
        "NON_FABRICATION_ABSTENTION_PASS"
    )
    methods: Annotated[tuple[RCAMethodSpec, ...], Field(min_length=6, max_length=6)]
    splits_manifest: ArtifactPin
    catalogue_pin: ArtifactPin
    phase4_eval_config_pin: ArtifactPin
    topologies_pin: ArtifactPin | None = None
    phase4_upstream_outcomes_pin: ArtifactPin | None = None
    section15_coverage_pin: ArtifactPin | None = None
    source_identities_pin: ArtifactPin | None = None

    @field_validator("methods")
    @classmethod
    def _sort_methods(
        cls, value: tuple[RCAMethodSpec, ...]
    ) -> tuple[RCAMethodSpec, ...]:
        return _ordered_unique(value, lambda m: m.method_id)

    @model_validator(mode="after")
    def _verify_methods(self) -> Phase5RCAEvaluationConfig:
        frozen_policies = build_ablation_rca_policies()
        if {m.method_id for m in self.methods} != set(frozen_policies):
            raise ValueError(
                "Evaluation config methods must match all 6 frozen policies"
            )
        for m in self.methods:
            pol = frozen_policies[m.method_id]
            if m.policy_version != pol.policy_version:
                raise ValueError(f"Policy version mismatch for {m.method_id}")
            if m.policy_fingerprint != compute_policy_fingerprint(pol):
                raise ValueError(f"Policy fingerprint mismatch for {m.method_id}")
        return self


def _verify_pin(repo_root: Path, pin: ArtifactPin) -> bytes:
    target = (repo_root / pin.relative_path).resolve()
    if not target.is_relative_to(repo_root.resolve()) or not target.is_file():
        raise RCAContractError(
            f"Pinned artifact missing or outside repo: {pin.relative_path}"
        )
    raw = target.read_bytes()
    if len(raw) != pin.bytes:
        raise RCAContractError(f"Pinned byte length mismatch: {pin.relative_path}")
    if hashlib.sha256(raw).hexdigest() != pin.sha256:
        raise RCAContractError(f"Pinned SHA-256 mismatch: {pin.relative_path}")
    return raw


def _validate_f1_bundle_invariants(
    *,
    repo_root: Path,
    config: Phase5RCAEvaluationConfig,
    manifest: RCASplitManifest,
    runtime_by_part: dict[str, RuntimeSplitDataset],
    truth_by_part: dict[str, TruthSplitDataset],
    qualification: QualificationDataset,
) -> tuple[
    Phase5TopologiesDataset,
    Phase4UpstreamOutcomesDataset,
    Section15CoverageManifest,
    Phase5SourceIdentitiesManifest,
]:
    """Verify all Task 5.3-F1 fixture, leakage-group, topology, Phase 4, and oracle pins."""
    if (
        config.topologies_pin is None
        or config.phase4_upstream_outcomes_pin is None
        or config.section15_coverage_pin is None
        or config.source_identities_pin is None
    ):
        raise RCAContractError("Frozen F1 evaluation config missing required F1 pins")

    topos = Phase5TopologiesDataset.model_validate_json(
        _canonical_bytes(
            _decode_object(
                _verify_pin(repo_root, config.topologies_pin), MAX_INPUT_BYTES
            ),
            MAX_INPUT_BYTES,
        )
    )
    p4_outcomes = Phase4UpstreamOutcomesDataset.model_validate_json(
        _canonical_bytes(
            _decode_object(
                _verify_pin(repo_root, config.phase4_upstream_outcomes_pin),
                MAX_INPUT_BYTES,
            ),
            MAX_INPUT_BYTES,
        )
    )
    s15 = Section15CoverageManifest.model_validate_json(
        _canonical_bytes(
            _decode_object(
                _verify_pin(repo_root, config.section15_coverage_pin), MAX_INPUT_BYTES
            ),
            MAX_INPUT_BYTES,
        )
    )
    sources = Phase5SourceIdentitiesManifest.model_validate_json(
        _canonical_bytes(
            _decode_object(
                _verify_pin(repo_root, config.source_identities_pin), MAX_INPUT_BYTES
            ),
            MAX_INPUT_BYTES,
        )
    )

    # 1. Explicit non-null leakage_group_id on every manifest entry, truth sidecar, and qual control
    entry_lg: dict[str, str] = {}
    all_case_ids: set[str] = set()
    for part in manifest.partitions:
        for e in part.entries:
            if e.leakage_group_id is None:
                raise RCAContractError(
                    f"Missing explicit leakage_group_id for {e.case_id}"
                )
            entry_lg[e.case_id] = e.leakage_group_id
            all_case_ids.add(e.case_id)

    for tr_ds in truth_by_part.values():
        for tr in tr_ds.cases:
            if tr.leakage_group_id != entry_lg[tr.case_id]:
                raise RCAContractError(
                    f"Truth leakage_group_id mismatch for {tr.case_id}"
                )
            if tr.oracle_provenance != "independent_manual_specification_pre_algorithm":
                raise RCAContractError(
                    f"Missing independent oracle provenance on {tr.case_id}"
                )
            if (
                tr.expected_oracle_baseline is None
                or tr.expected_oracle_with_changes is None
            ):
                raise RCAContractError(
                    f"Missing independently specified expected oracle on {tr.case_id}"
                )

    for q in qualification.controls:
        if q.leakage_group_id != entry_lg[q.case_id]:
            raise RCAContractError(
                f"Qualification leakage_group_id mismatch for {q.case_id}"
            )
        if q.section15_control_id is None:
            raise RCAContractError(
                f"Qualification control missing section15_control_id: {q.case_id}"
            )
        if (
            q.execution_status != "ASSIGNED_TO_OWNING_STAGE_NOT_EXECUTED"
            or not q.runtime_execution_deferred
        ):
            raise RCAContractError(
                f"Runtime failure control prematurely marked executed: {q.case_id}"
            )

    # 2. Anti-seed-clone check across pure-incident partitions (dev, cal, eval_iso)
    sig_owner: dict[str, tuple[str, str]] = {}
    for pname in ("development", "calibration", "heldout_eval_isolated"):
        for rt_case in runtime_by_part[pname].cases:
            sig = compute_realization_signature(rt_case)
            prev = sig_owner.get(sig)
            if prev is not None and prev[0] != pname:
                raise RCAContractError(
                    f"Cross-partition seed/shift-only clone detected: {rt_case.case_id} ({pname}) duplicates {prev[1]} ({prev[0]})"
                )
            sig_owner[sig] = (pname, rt_case.case_id)

    # 3. Fresh provider watermark consistency for every case expected to achieve COMPLETE
    for pname, rt_ds in runtime_by_part.items():
        tr_map = {c.case_id: c for c in truth_by_part[pname].cases}
        for rt_case in rt_ds.cases:
            tr_case = tr_map[rt_case.case_id]
            expects_complete = (
                tr_case.expected_status_baseline == AnalysisStatus.COMPLETE
                or tr_case.expected_status_with_changes == AnalysisStatus.COMPLETE
            )
            if expects_complete:
                if (
                    rt_case.incident_last_seen_offset_seconds
                    - rt_case.topology_captured_offset_seconds
                    > 3600
                ):
                    raise RCAContractError(
                        f"Stale topology on COMPLETE-expected case {rt_case.case_id}"
                    )
                for p in rt_case.providers:
                    if not p.available or p.truncated:
                        raise RCAContractError(
                            f"Unavailable/truncated provider on COMPLETE-expected case {rt_case.case_id}"
                        )
                    if p.provider != RCAProviderId.TOPOLOGY:
                        if p.watermark_offset_seconds is None:
                            raise RCAContractError(
                                f"Missing watermark on {rt_case.case_id}:{p.provider.value}"
                            )
                        if (
                            rt_case.incident_last_seen_offset_seconds
                            - p.watermark_offset_seconds
                            > 60
                        ):
                            raise RCAContractError(
                                f"Stale provider watermark on COMPLETE-expected case {rt_case.case_id}:{p.provider.value}"
                            )

    # 4. Track B alignment with retained Phase 4 grouping outcomes
    p4_by_case = {o.phase4_case_id: o for o in p4_outcomes.outcomes}
    for rt_case in runtime_by_part["heldout_eval_upstream_phase4"].cases:
        if (
            rt_case.upstream_grouping_outcome is None
            or rt_case.phase4_source_case_id is None
        ):
            raise RCAContractError(
                f"Track B case missing retained Phase 4 grouping outcome: {rt_case.case_id}"
            )
        if (
            p4_by_case.get(rt_case.phase4_source_case_id)
            != rt_case.upstream_grouping_outcome
        ):
            raise RCAContractError(
                f"Track B retained Phase 4 outcome mismatch for {rt_case.case_id}"
            )

    # 5. Section 15 coverage completeness: all mapped case_ids exist, all 8 canonical scenarios mapped
    for ctrl in s15.controls:
        for cid in ctrl.mapped_case_ids:
            if cid not in all_case_ids:
                raise RCAContractError(
                    f"Section 15 control {ctrl.control_id} references unknown case_id {cid}"
                )
        if ctrl.group in ("failure_control", "truth_boundary_control"):
            if ctrl.f1_status != "ASSIGNED_TO_LATER_STAGE_NOT_EXECUTED":
                raise RCAContractError(
                    f"Failure/TB control {ctrl.control_id} must remain ASSIGNED_TO_LATER_STAGE_NOT_EXECUTED in F1"
                )
    mapped_canonical = {
        ctrl.label for ctrl in s15.controls if ctrl.group == "canonical_scenario"
    }
    if mapped_canonical != set(CANONICAL_SCENARIO_IDS):
        raise RCAContractError("Section 15 coverage missing canonical scenario(s)")

    return topos, p4_outcomes, s15, sources


def load_and_verify_phase5_evaluation_bundle(
    repo_root: Path,
) -> tuple[
    Phase5RCAEvaluationConfig,
    RCASplitManifest,
    dict[str, RuntimeSplitDataset],
    dict[str, TruthSplitDataset],
    QualificationDataset,
]:
    """Load and cryptographically verify the frozen Phase 5 config, split manifest,
    runtime-only datasets, truth sidecars, qualification controls, and F1 manifests."""
    cfg_path = repo_root / "research/configs/phase5_rca_evaluation.json"
    try:
        raw_cfg = cfg_path.read_bytes()
        parsed_cfg = _decode_object(raw_cfg, MAX_INPUT_BYTES)
        config = Phase5RCAEvaluationConfig.model_validate_json(
            _canonical_bytes(parsed_cfg, MAX_INPUT_BYTES)
        )
    except Exception as exc:
        raise RCASerializationError("Invalid Phase 5 evaluation config") from exc

    _verify_pin(repo_root, config.catalogue_pin)
    _verify_pin(repo_root, config.phase4_eval_config_pin)
    raw_manifest = _verify_pin(repo_root, config.splits_manifest)
    manifest = RCASplitManifest.model_validate_json(
        _canonical_bytes(_decode_object(raw_manifest, MAX_INPUT_BYTES), MAX_INPUT_BYTES)
    )

    catalogue_by_id = {s.scenario_id: s.expected_root_cause for s in INITIAL_SCENARIOS}
    if set(catalogue_by_id) != set(CANONICAL_SCENARIO_IDS):
        raise RCAContractError(
            "Canonical scenario catalogue does not match 8 pinned IDs"
        )

    runtime_by_part: dict[str, RuntimeSplitDataset] = {}
    truth_by_part: dict[str, TruthSplitDataset] = {}
    qualification: QualificationDataset | None = None

    for part in manifest.partitions:
        expected_ids = [e.case_id for e in part.entries]
        expected_faults = {e.case_id: e.fault_instance_id for e in part.entries}
        if part.partition_id == "qualification_fault_controls":
            assert part.qualification_file is not None
            raw_q = _verify_pin(repo_root, part.qualification_file)
            qualification = QualificationDataset.model_validate_json(
                _canonical_bytes(
                    _decode_object(raw_q, MAX_INPUT_BYTES), MAX_INPUT_BYTES
                )
            )
            if [c.case_id for c in qualification.controls] != expected_ids:
                raise RCAContractError("Qualification control case_id mismatch")
            for c in qualification.controls:
                if expected_faults[c.case_id] != c.fault_instance_id:
                    raise RCAContractError("Qualification fault_instance_id mismatch")
            continue

        assert part.runtime_file is not None and part.truth_file is not None
        raw_rt = _verify_pin(repo_root, part.runtime_file)
        rt_obj = json.loads(raw_rt.decode("utf-8"))
        validate_runtime_truth_isolation(rt_obj)
        rt_ds = RuntimeSplitDataset.model_validate_json(
            _canonical_bytes(_decode_object(raw_rt, MAX_INPUT_BYTES), MAX_INPUT_BYTES)
        )

        raw_tr = _verify_pin(repo_root, part.truth_file)
        tr_ds = TruthSplitDataset.model_validate_json(
            _canonical_bytes(_decode_object(raw_tr, MAX_INPUT_BYTES), MAX_INPUT_BYTES)
        )

        if [c.case_id for c in rt_ds.cases] != expected_ids:
            raise RCAContractError(
                f"Runtime case_id list mismatch for {part.partition_id}"
            )
        if [c.case_id for c in tr_ds.cases] != expected_ids:
            raise RCAContractError(
                f"Truth case_id list mismatch for {part.partition_id}"
            )

        for tr_case in tr_ds.cases:
            if expected_faults[tr_case.case_id] != tr_case.fault_instance_id:
                raise RCAContractError(
                    f"Truth fault_instance_id mismatch for {tr_case.case_id}"
                )
            if tr_case.expected_root_cause_catalogue_text is not None:
                expected_text = catalogue_by_id.get(tr_case.scenario_family)
                if expected_text != tr_case.expected_root_cause_catalogue_text:
                    raise RCAContractError(
                        f"Canonical catalogue string mismatch for {tr_case.case_id}"
                    )

        runtime_by_part[part.partition_id] = rt_ds
        truth_by_part[part.partition_id] = tr_ds

    assert qualification is not None
    _validate_f1_bundle_invariants(
        repo_root=repo_root,
        config=config,
        manifest=manifest,
        runtime_by_part=runtime_by_part,
        truth_by_part=truth_by_part,
        qualification=qualification,
    )
    return config, manifest, runtime_by_part, truth_by_part, qualification


def load_and_verify_f1_manifests(
    repo_root: Path,
) -> tuple[
    Phase5TopologiesDataset,
    Phase4UpstreamOutcomesDataset,
    Section15CoverageManifest,
    Phase5SourceIdentitiesManifest,
]:
    """Load and cryptographically verify the four F1 extension manifests."""
    config, manifest, rt_map, tr_map, qual = load_and_verify_phase5_evaluation_bundle(
        repo_root
    )
    return _validate_f1_bundle_invariants(
        repo_root=repo_root,
        config=config,
        manifest=manifest,
        runtime_by_part=rt_map,
        truth_by_part=tr_map,
        qualification=qual,
    )


def verify_source_identities(
    repo_root: Path,
    *,
    workspace_root: Path | None = None,
    include_workspace_sources: bool = True,
) -> Phase5SourceIdentitiesManifest:
    """Cryptographically verify all pinned upstream repo and workspace source identities."""
    _, _, _, sources = load_and_verify_f1_manifests(repo_root)
    ws_root = workspace_root if workspace_root is not None else repo_root.parent
    for src in sources.sources:
        if src.scope == "workspace":
            if not include_workspace_sources:
                continue
            base = ws_root
        else:
            base = repo_root
        target = (base / src.relative_path).resolve()
        if not target.is_relative_to(base.resolve()) or not target.is_file():
            raise RCAContractError(
                f"Pinned source missing or outside {src.scope}: {src.relative_path}"
            )
        raw = target.read_bytes()
        if len(raw) != src.bytes:
            raise RCAContractError(
                f"Pinned source byte length mismatch: {src.relative_path}"
            )
        if hashlib.sha256(raw).hexdigest() != src.sha256:
            raise RCAContractError(
                f"Pinned source SHA-256 mismatch: {src.relative_path}"
            )
    return sources
