"""Exact Task 5.12-M1 metric reductions, evaluator-only truth joins, and target checks.

This module implements pure rational metric reductions over captured raw trial
ledgers and retained stage artifacts. It performs evaluator-only truth joins
(never exposed to runtime workers), multi-child Track B fanout reduction by
canonical (service_id, cause_category), operational vs. diagnostic separation,
evidence-reference fidelity auditing, honest censoring and nearest-rank latency
percentiles, and strict target assessments.

No held-out execution, no fitting/calibration, no rendering/publication, and no
production algorithm modifications live here.
"""

# Exact type checks reject bool-as-int and forged subclasses.
# ruff: noqa: E721

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import re
from typing import Annotated, Any, Literal, cast
from uuid import UUID

from pydantic import Field, model_validator

from app.rca import evaluation as ev
from app.rca import evaluation_runtime as rt
from app.rca.config import CauseCategory, contains_unsafe_rca_text
from app.rca.errors import RCAContractError
from app.rca.fixtures import (
    Phase5TopologiesDataset,
    RCATruthSidecar,
    TruthSplitDataset,
)
from app.rca.models import Identifier

# Canonical ordering constants aligned with frozen evaluation.py
ALL_LATENCY_SCOPES: tuple[ev.LatencyScope, ...] = (
    "rca_core_compute_ns",
    "rca_context_assembly_ns",
    "rca_persistence_ns",
    "rca_projection_ns",
    "rca_end_to_end_live_ns",
)
ALL_PERCENTILES: tuple[Literal["p50", "p90", "p95", "p99"], ...] = (
    "p50",
    "p90",
    "p95",
    "p99",
)
PERCENTILE_NUMERATORS: Mapping[str, int] = {
    "p50": 50,
    "p90": 90,
    "p95": 95,
    "p99": 99,
}
ABSTENTION_STATUSES: frozenset[ev.TerminalStatus] = frozenset(
    ("AMBIGUOUS", "INSUFFICIENT_CONTEXT")
)
FAILURE_STATUSES: frozenset[ev.TerminalStatus] = frozenset(
    (
        "UPSTREAM_FAILURE",
        "TIMEOUT",
        "RUNTIME_ERROR",
        "CAPACITY_REJECTED",
        "PARTIAL_FAILURE",
    )
)
KNOWN_EMPTY_PASS_STATUSES: frozenset[ev.TerminalStatus] = frozenset(
    ("NO_INCIDENT", "AMBIGUOUS", "INSUFFICIENT_CONTEXT")
)
STATUS_ORDER: tuple[ev.TerminalStatus, ...] = (
    "COMPLETE",
    "AMBIGUOUS",
    "INSUFFICIENT_CONTEXT",
    "NO_INCIDENT",
    "PARTIAL_FAILURE",
    "UPSTREAM_FAILURE",
    "TIMEOUT",
    "RUNTIME_ERROR",
    "CAPACITY_REJECTED",
)
HIGH_CONFIDENCE_THRESHOLD = Fraction(4, 5)
LIVE_P90_TARGET_NS = 45_000_000_000
HUMAN_RATING_TARGET = Fraction(85, 1)
REFERENCE_TOP_K = 3

_CAUSE_LABELS: Mapping[str, str] = {
    "cpu_saturation": "CPU saturation",
    "memory_exhaustion": "memory exhaustion",
    "connection_exhaustion": "connection exhaustion",
    "dependency_latency": "dependency latency",
    "dependency_failure": "dependency failure",
    "error_rate_spike": "error-rate increase",
    "traffic_surge": "traffic surge",
    "bad_deployment_config": "deployment or configuration change",
    "unknown_cause": "unresolved cause",
}
_FORBIDDEN_ACTION_RE = re.compile(
    r"(?i)\b(restart|reboot|rollback\s+now|kubectl\s+(?:delete|apply|rollout)|"
    r"drop\s+table|rm\s+-rf|auto[- ]?remediate|execute\s+remediation)\b"
)

LogicalCauseKey = tuple[UUID, CauseCategory]
RawTrialLike = ev.RawTrialOutcome | rt.QualificationRawTrialOutcome


class EvaluationMetricsError(RCAContractError):
    """Fail-closed metric reduction or integrity verification error."""


# ============================================================================
# EXACT RATIONAL & NEAREST-RANK ARITHMETIC (NO CALLER DECIMAL CONTEXT)
# ============================================================================


def _require_nonneg_int(value: Any, label: str) -> int:
    if type(value) is not int or value < 0:
        raise EvaluationMetricsError(f"{label} requires exact nonnegative int")
    return value


def _require_pos_int(value: Any, label: str) -> int:
    if type(value) is not int or value <= 0:
        raise EvaluationMetricsError(f"{label} requires exact positive int")
    return value


def fraction_to_rational(value: Fraction) -> ev.RationalValue:
    """Convert a nonnegative exact Fraction to canonical reduced RationalValue."""
    if not isinstance(value, Fraction) or value < 0:
        raise EvaluationMetricsError("Nonnegative exact Fraction required")
    return ev.RationalValue(numerator=value.numerator, denominator=value.denominator)


def format_decimal6(value: Fraction | ev.RationalValue | None) -> str | None:
    """Format an exact ratio to 6 decimal places using exact ROUND_HALF_EVEN.

    Uses pure integer divmod arithmetic so caller Decimal context cannot affect
    rounding, precision, or traps.
    """
    if value is None:
        return None
    if isinstance(value, ev.RationalValue):
        num, den = value.numerator, value.denominator
    elif isinstance(value, Fraction):
        if value < 0:
            raise EvaluationMetricsError("Nonnegative ratio required for display")
        num, den = value.numerator, value.denominator
    else:
        raise EvaluationMetricsError("Exact Fraction or RationalValue required")
    scale = 1_000_000
    quotient, remainder = divmod(num * scale, den)
    twice_rem = remainder * 2
    if twice_rem > den or (twice_rem == den and (quotient & 1) == 1):
        quotient += 1
    whole, frac = divmod(quotient, scale)
    return f"{whole}.{frac:06d}"


def nearest_rank_percentile_ns(
    durations_ns: Sequence[int], percentile_num: int
) -> int | None:
    """Compute exact nearest-rank percentile sorted_ns[ceil(p*N)-1] over ints.

    Never interpolates and never pads missing/censored/failed runs with zero.
    """
    if percentile_num not in (50, 90, 95, 99):
        raise EvaluationMetricsError(f"Unsupported percentile: {percentile_num}")
    if not durations_ns:
        return None
    checked = sorted(_require_nonneg_int(d, "duration_ns") for d in durations_ns)
    n = len(checked)
    # Exact ceil(percentile_num * n / 100) - 1 using integer arithmetic only.
    idx = (percentile_num * n + 99) // 100 - 1
    return checked[idx]


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _strict_load_json(raw: bytes, *, max_bytes: int = ev.MAX_EVALUATION_BYTES) -> Any:
    if type(raw) is not bytes or len(raw) > max_bytes:
        raise EvaluationMetricsError("JSON payload exceeds byte cap or invalid type")

    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("Duplicate JSON key")
            out[k] = v
        return out

    def _reject_const(token: str) -> Any:
        raise ValueError(f"Nonfinite JSON constant: {token}")

    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_dupes,
            parse_constant=_reject_const,
        )
    except Exception as exc:
        raise EvaluationMetricsError(f"Invalid strict JSON: {exc}") from None


# ============================================================================
# EVALUATOR-ONLY TRUTH JOIN CONTRACTS
# ============================================================================


@dataclass(frozen=True)
class JoinedCaseTruth:
    """Evaluator-only resolved truth for a single case_id.

    Never passed to workers or embedded inside RawTrialOutcome.
    Supports complete positive cause sets, known-empty truth, expected upstream
    context failure, unknown truth, and synthetic ambiguous truth (D512-15).
    """

    case_id: str
    partition: str
    disposition: ev.TruthDisposition
    causes: frozenset[LogicalCauseKey]
    leakage_group_id: str | None = None
    fault_instance_id: str | None = None
    expected_status_baseline: str | None = None
    expected_status_with_changes: str | None = None

    def __post_init__(self) -> None:
        if self.disposition.status != "complete":
            if self.causes:
                raise EvaluationMetricsError(
                    "Unavailable truth disposition cannot carry positive causes"
                )
        elif self.disposition.kind == "positive_cause_set":
            if len(self.causes) != self.disposition.cause_count or not self.causes:
                raise EvaluationMetricsError(
                    "Positive truth cause count mismatch with resolved causes"
                )
        elif self.causes:
            raise EvaluationMetricsError(
                "Empty or expected-context-failure truth cannot carry positive causes"
            )


def make_synthetic_ambiguous_truth(
    *,
    case_id: str,
    partition: str,
    source_binding: ev.ArtifactBinding,
    leakage_group_id: str | None = None,
) -> JoinedCaseTruth:
    """Construct an evaluator-only ambiguous_truth disposition (per A1 readiness note)."""
    disposition = ev.TruthDisposition(
        status="ambiguous",
        kind="ambiguous_truth",
        cause_count=None,
        unavailable_reason="ambiguous_truth",
        source=source_binding,
    )
    return JoinedCaseTruth(
        case_id=case_id,
        partition=partition,
        disposition=disposition,
        causes=frozenset(),
        leakage_group_id=leakage_group_id,
    )


def _service_map_from_topologies(
    topologies: Phase5TopologiesDataset,
) -> dict[str, dict[str, UUID]]:
    by_topo: dict[str, dict[str, UUID]] = {}
    for topo in topologies.topologies:
        by_topo[topo.topology_key] = {n.name: n.service_id for n in topo.nodes}
    return by_topo


def _resolve_service_uuid(
    service_name: str,
    *,
    topology_key: str | None,
    topo_maps: Mapping[str, Mapping[str, UUID]],
    global_service_map: Mapping[str, UUID],
) -> UUID:
    if topology_key is not None and topology_key in topo_maps:
        if service_name in topo_maps[topology_key]:
            return topo_maps[topology_key][service_name]
    if service_name in global_service_map:
        return global_service_map[service_name]
    raise EvaluationMetricsError(
        f"Cannot resolve canonical service UUID for truth service {service_name!r}"
    )


def build_joined_truth_map(
    *,
    truth_dataset: TruthSplitDataset,
    truth_source_binding: ev.ArtifactBinding,
    topologies: Phase5TopologiesDataset,
    case_topology_keys: Mapping[str, str] | None = None,
) -> dict[str, JoinedCaseTruth]:
    """Join evaluator-only truth sidecars with canonical topology service UUIDs."""
    topo_maps = _service_map_from_topologies(topologies)
    global_service_map: dict[str, UUID] = {}
    for topo in topologies.topologies:
        for node in topo.nodes:
            existing = global_service_map.get(node.name)
            if existing is not None and existing != node.service_id:
                raise EvaluationMetricsError(
                    f"Ambiguous service UUID across topologies for {node.name!r}"
                )
            global_service_map[node.name] = node.service_id

    result: dict[str, JoinedCaseTruth] = {}
    for sidecar in truth_dataset.cases:
        if sidecar.case_id in result:
            raise EvaluationMetricsError(f"Duplicate truth case_id: {sidecar.case_id}")
        result[sidecar.case_id] = join_truth_sidecar(
            sidecar=sidecar,
            truth_source_binding=truth_source_binding,
            topology_key=(
                case_topology_keys.get(sidecar.case_id)
                if case_topology_keys is not None
                else None
            ),
            topo_maps=topo_maps,
            global_service_map=global_service_map,
        )
    return result


def join_truth_sidecar(
    *,
    sidecar: RCATruthSidecar,
    truth_source_binding: ev.ArtifactBinding,
    topology_key: str | None,
    topo_maps: Mapping[str, Mapping[str, UUID]],
    global_service_map: Mapping[str, UUID],
) -> JoinedCaseTruth:
    """Resolve one RCATruthSidecar into a validated evaluator-only JoinedCaseTruth."""
    if sidecar.truth_status == "unknown":
        disposition = ev.TruthDisposition(
            status="unknown",
            kind="unknown_truth",
            cause_count=None,
            unavailable_reason="unknown_truth",
            source=truth_source_binding,
        )
        causes: frozenset[LogicalCauseKey] = frozenset()
    elif sidecar.truth_status == "ambiguous":
        disposition = ev.TruthDisposition(
            status="ambiguous",
            kind="ambiguous_truth",
            cause_count=None,
            unavailable_reason="ambiguous_truth",
            source=truth_source_binding,
        )
        causes = frozenset()
    elif sidecar.truth_cause_set_kind == "empty_no_root_cause":
        disposition = ev.TruthDisposition(
            status="complete",
            kind="empty_no_root_cause",
            cause_count=0,
            unavailable_reason=None,
            source=truth_source_binding,
        )
        causes = frozenset()
    elif sidecar.truth_cause_set_kind == "upstream_context_failure_expected":
        # Per frozen TruthDisposition contract, expected upstream context failure
        # carries cause_count=0 and is scored separately via expected_upstream_failure_rate.
        disposition = ev.TruthDisposition(
            status="complete",
            kind="upstream_context_failure_expected",
            cause_count=0,
            unavailable_reason=None,
            source=truth_source_binding,
        )
        causes = frozenset()
    elif sidecar.truth_cause_set_kind == "positive_cause_set":
        resolved = frozenset(
            (
                _resolve_service_uuid(
                    c.service_name,
                    topology_key=topology_key,
                    topo_maps=topo_maps,
                    global_service_map=global_service_map,
                ),
                c.cause_category,
            )
            for c in sidecar.truth_causes
        )
        disposition = ev.TruthDisposition(
            status="complete",
            kind="positive_cause_set",
            cause_count=len(resolved),
            unavailable_reason=None,
            source=truth_source_binding,
        )
        causes = resolved
    else:
        raise EvaluationMetricsError(
            f"Unsupported truth_cause_set_kind: {sidecar.truth_cause_set_kind!r}"
        )

    return JoinedCaseTruth(
        case_id=sidecar.case_id,
        partition=sidecar.partition,
        disposition=disposition,
        causes=causes,
        leakage_group_id=sidecar.leakage_group_id,
        fault_instance_id=sidecar.fault_instance_id,
        expected_status_baseline=(
            sidecar.expected_status_baseline.value
            if sidecar.expected_status_baseline is not None
            else None
        ),
        expected_status_with_changes=(
            sidecar.expected_status_with_changes.value
            if sidecar.expected_status_with_changes is not None
            else None
        ),
    )


def load_truth_and_topologies(
    *,
    truth_path: Path,
    topologies_path: Path,
    truth_relative_path: str | None = None,
) -> tuple[TruthSplitDataset, ev.ArtifactBinding, Phase5TopologiesDataset]:
    """Load evaluator-only truth sidecar and topologies with SHA-256 binding."""
    truth_raw = truth_path.read_bytes()
    topo_raw = topologies_path.read_bytes()
    truth_ds = TruthSplitDataset.model_validate_json(
        _canonical_json(_strict_load_json(truth_raw))
    )
    topo_ds = Phase5TopologiesDataset.model_validate_json(
        _canonical_json(_strict_load_json(topo_raw))
    )
    rel = truth_relative_path or truth_path.name
    binding = ev.ArtifactBinding(
        relative_path=rel,
        bytes=len(truth_raw),
        sha256=hashlib.sha256(truth_raw).hexdigest(),
    )
    return truth_ds, binding, topo_ds


# ============================================================================
# TRACK B FANOUT REDUCTION (D512-09)
# ============================================================================


@dataclass(frozen=True)
class ReducedLogicalCandidate:
    """One parent-level logical candidate after Track B multi-child union."""

    service_id: UUID
    cause_category: CauseCategory
    rank: int
    score: Fraction
    confidence: Fraction
    provenance_incident_ids: tuple[UUID, ...]

    @property
    def key(self) -> LogicalCauseKey:
        return (self.service_id, self.cause_category)


def reduce_trial_candidates(
    children: Sequence[ev.ChildOutcome],
) -> tuple[ReducedLogicalCandidate, ...]:
    """Reduce Track A/B child diagnostic candidates into one parent ranking.

    Per D512-09:
    - Canonical union key is (service_id, cause_category).
    - Take exact max score per logical identity across children.
    - Retain sorted unique provenance incident_ids.
    - Order by (-Fraction(score), str(service_id), cause_category.value).
    - Never average incidents as independent fault cases or pick a best child.
    """
    best_score: dict[LogicalCauseKey, Fraction] = {}
    provenance: dict[LogicalCauseKey, set[UUID]] = defaultdict(set)

    for child in children:
        for cand in child.diagnostic_candidates:
            key: LogicalCauseKey = (cand.service_id, cand.cause_category)
            score_frac = Fraction(cand.score)
            if Fraction(cand.confidence) != score_frac / 100:
                raise EvaluationMetricsError(
                    f"Candidate {cand.candidate_id} confidence != score/100"
                )
            prev = best_score.get(key)
            if prev is None or score_frac > prev:
                best_score[key] = score_frac
            provenance[key].add(child.incident_id)

    ordered = sorted(
        best_score.items(),
        key=lambda item: (-item[1], str(item[0][0]), item[0][1].value),
    )
    return tuple(
        ReducedLogicalCandidate(
            service_id=key[0],
            cause_category=key[1],
            rank=idx,
            score=score_frac,
            confidence=score_frac / 100,
            provenance_incident_ids=tuple(
                sorted(provenance[key], key=lambda u: str(u))
            ),
        )
        for idx, (key, score_frac) in enumerate(ordered, start=1)
    )


# ============================================================================
# RETAINED ARTIFACT READING & EVIDENCE REFERENCE FIDELITY AUDIT (D512-17)
# ============================================================================


@dataclass(frozen=True)
class EvidenceAuditResult:
    """Exact reference-fidelity audit result over one child or trial."""

    valid_occurrences: int
    total_occurrences: int
    false_citations: int
    violations: tuple[str, ...]

    @property
    def is_clean(self) -> bool:
        return self.false_citations == 0 and not self.violations


def _read_verified_artifact_json(
    artifacts_root: Path, binding: ev.ArtifactBinding
) -> dict[str, Any]:
    path = (artifacts_root / binding.relative_path).resolve()
    root_resolved = artifacts_root.resolve()
    try:
        path.relative_to(root_resolved)
    except ValueError:
        raise EvaluationMetricsError(
            f"Artifact path escapes root: {binding.relative_path}"
        ) from None
    if not path.is_file() or path.is_symlink():
        raise EvaluationMetricsError(
            f"Missing or non-regular artifact file: {binding.relative_path}"
        )
    raw = path.read_bytes()
    if len(raw) != binding.bytes:
        raise EvaluationMetricsError(
            f"Artifact byte length mismatch for {binding.relative_path}"
        )
    digest = hashlib.sha256(raw).hexdigest()
    if digest != binding.sha256:
        raise EvaluationMetricsError(
            f"Artifact SHA-256 mismatch for {binding.relative_path}"
        )
    parsed = _strict_load_json(raw)
    if type(parsed) is not dict:
        raise EvaluationMetricsError(
            f"Expected JSON object in artifact {binding.relative_path}"
        )
    return parsed


def _is_unsafe_explanation_text(text: str) -> bool:
    if contains_unsafe_rca_text(text):
        return True
    if _FORBIDDEN_ACTION_RE.search(text) is not None:
        return True
    return False


def _canonical_path_key(path_obj: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        path_obj.get("direction"),
        tuple(path_obj.get("nodes", ())),
        tuple(path_obj.get("edge_types", ())),
    )


def _validate_topology_path_against_snapshot(
    path_obj: Mapping[str, Any],
    *,
    topo_nodes: set[str],
    topo_edges: set[tuple[str, str, str]],
) -> bool:
    nodes = path_obj.get("nodes")
    edge_types = path_obj.get("edge_types")
    direction = path_obj.get("direction")
    if (
        not isinstance(nodes, list)
        or not isinstance(edge_types, list)
        or not nodes
        or len(edge_types) != len(nodes) - 1
        or direction not in ("UPSTREAM", "DOWNSTREAM")
    ):
        return False
    if any(n not in topo_nodes for n in nodes):
        return False
    for idx, etype in enumerate(edge_types):
        a, b = nodes[idx], nodes[idx + 1]
        if direction == "DOWNSTREAM":
            if (a, b, etype) not in topo_edges:
                return False
        else:
            if (b, a, etype) not in topo_edges:
                return False
    return True


def _evidence_core_fields(item: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        item.get("evidence_id"),
        item.get("service_id"),
        item.get("source"),
        item.get("provider"),
        item.get("category"),
        item.get("observed_value"),
        item.get("unit"),
        item.get("start_at"),
        item.get("end_at"),
        item.get("source_record_id"),
        item.get("provenance_fingerprint"),
        item.get("redacted"),
        item.get("missing_reason"),
    )


def audit_explanation_payloads(
    *,
    explanation: Mapping[str, Any],
    context: Mapping[str, Any],
    candidate_ledger: Mapping[str, Any],
    component_ledger: Mapping[str, Any],
    ranking: Mapping[str, Any],
) -> EvidenceAuditResult:
    """Audit every projected reference, value, unit, category, path, and claim (D512-17)."""
    violations: list[str] = []

    ctx_block = context.get("context", {})
    admitted_block = context.get("admitted", {})
    topo_block = admitted_block.get("topology_snapshot", {})

    ctx_evidence_by_id: dict[str, Mapping[str, Any]] = {
        str(item["evidence_id"]): item
        for item in ctx_block.get("evidence", [])
        if isinstance(item, Mapping) and "evidence_id" in item
    }
    expl_evidence_by_id: dict[str, Mapping[str, Any]] = {
        str(item["evidence_id"]): item
        for item in explanation.get("evidence_records", [])
        if isinstance(item, Mapping) and "evidence_id" in item
    }
    topo_nodes: set[str] = {
        str(n["service_id"])
        for n in topo_block.get("nodes", [])
        if isinstance(n, Mapping) and "service_id" in n
    }
    topo_edges: set[tuple[str, str, str]] = {
        (
            str(e["upstream_service_id"]),
            str(e["downstream_service_id"]),
            str(e["dependency_type"]),
        )
        for e in topo_block.get("edges", [])
        if isinstance(e, Mapping)
        and "upstream_service_id" in e
        and "downstream_service_id" in e
        and "dependency_type" in e
    }
    cand_by_id: dict[str, Mapping[str, Any]] = {
        str(c["candidate_id"]): c
        for c in candidate_ledger.get("candidates", [])
        if isinstance(c, Mapping) and "candidate_id" in c
    }
    ranked_by_id: dict[str, Mapping[str, Any]] = {
        str(r["candidate_id"]): r
        for r in ranking.get("ranked_candidates", [])
        if isinstance(r, Mapping) and "candidate_id" in r
    }
    score_ledger_by_id: dict[str, Mapping[str, Any]] = {
        str(cl["candidate_id"]): cl
        for cl in component_ledger.get("candidate_ledgers", [])
        if isinstance(cl, Mapping) and "candidate_id" in cl
    }

    abstention_text = explanation.get("abstention_explanation")
    abstention_unsafe = isinstance(
        abstention_text, str
    ) and _is_unsafe_explanation_text(abstention_text)
    if abstention_unsafe:
        violations.append("unsafe_abstention_text")

    ranking_status = ranking.get("status")
    ranking_reason = ranking.get("reason")
    expected_reason_token = ranking_reason if ranking_reason is not None else "NONE"

    total_occ = 0
    valid_occ = 0

    hypotheses = explanation.get("hypotheses", [])
    if not isinstance(hypotheses, list):
        return EvidenceAuditResult(0, 1, 1, ("malformed_hypotheses_field",))

    for idx, hyp in enumerate(hypotheses):
        if not isinstance(hyp, Mapping):
            total_occ += 1
            violations.append(f"hypothesis[{idx}]:not_mapping")
            continue

        cid = str(hyp.get("candidate_id", ""))
        cand = cand_by_id.get(cid)
        ranked = ranked_by_id.get(cid)
        s_ledger = score_ledger_by_id.get(cid)

        hyp_ok = True
        if cand is None or ranked is None or s_ledger is None:
            hyp_ok = False
            violations.append(f"hypothesis[{idx}]:unresolved_candidate_id")

        root_cause_text = hyp.get("root_cause")
        expl_text = hyp.get("explanation")
        if not isinstance(root_cause_text, str) or _is_unsafe_explanation_text(
            root_cause_text
        ):
            hyp_ok = False
            violations.append(f"hypothesis[{idx}]:unsafe_root_cause_text")
        if not isinstance(expl_text, str) or _is_unsafe_explanation_text(expl_text):
            hyp_ok = False
            violations.append(f"hypothesis[{idx}]:unsafe_explanation_text")

        if cand is not None and ranked is not None and s_ledger is not None:
            # Verify score & confidence claim consistency
            expected_score = str(ranked.get("score"))
            expected_conf = str(ranked.get("confidence"))
            ledger_score = str(s_ledger.get("components", {}).get("score"))
            if (
                str(hyp.get("confidence")) != expected_conf
                or expected_score != ledger_score
            ):
                hyp_ok = False
                violations.append(f"hypothesis[{idx}]:score_or_confidence_mismatch")
            else:
                try:
                    if Fraction(expected_conf) != Fraction(expected_score) / 100:
                        hyp_ok = False
                        violations.append(
                            f"hypothesis[{idx}]:confidence_ratio_mismatch"
                        )
                except (ValueError, ZeroDivisionError):
                    hyp_ok = False
                    violations.append(f"hypothesis[{idx}]:invalid_score_or_confidence")

            if isinstance(expl_text, str):
                if (
                    f"Heuristic support {expected_score}/100" not in expl_text
                    or f"uncalibrated confidence {expected_conf}" not in expl_text
                    or f"Status {ranking_status}; reason {expected_reason_token}."
                    not in expl_text
                ):
                    hyp_ok = False
                    violations.append(f"hypothesis[{idx}]:claim_text_mismatch")

            if isinstance(root_cause_text, str):
                expected_label = _CAUSE_LABELS.get(str(cand.get("category", "")), "")
                expected_svc = str(cand.get("service_id", ""))
                if (
                    not expected_label
                    or expected_label not in root_cause_text
                    or expected_svc not in root_cause_text
                ):
                    hyp_ok = False
                    violations.append(f"hypothesis[{idx}]:root_cause_binding_mismatch")

            # Verify every topology_path against candidate_ledger & topology_snapshot
            cand_paths = {
                _canonical_path_key(p)
                for p in cand.get("topology_paths", [])
                if isinstance(p, Mapping)
            }
            hyp_paths = hyp.get("topology_path", [])
            if not isinstance(hyp_paths, list):
                hyp_ok = False
                violations.append(f"hypothesis[{idx}]:malformed_topology_path")
            else:
                for p_idx, p_obj in enumerate(hyp_paths):
                    if not isinstance(p_obj, Mapping):
                        hyp_ok = False
                        violations.append(
                            f"hypothesis[{idx}].path[{p_idx}]:not_mapping"
                        )
                    elif _canonical_path_key(
                        p_obj
                    ) not in cand_paths or not _validate_topology_path_against_snapshot(
                        p_obj, topo_nodes=topo_nodes, topo_edges=topo_edges
                    ):
                        hyp_ok = False
                        violations.append(
                            f"hypothesis[{idx}].path[{p_idx}]:path_mismatch"
                        )

        ev_refs = hyp.get("evidence", [])
        if not isinstance(ev_refs, list):
            total_occ += 1
            violations.append(f"hypothesis[{idx}]:malformed_evidence_list")
            continue

        allowed_support_ids: set[str] = set()
        if cand is not None:
            allowed_support_ids.update(
                str(eid) for eid in cand.get("supporting_evidence", [])
            )
            allowed_support_ids.update(
                str(eid) for eid in cand.get("contradictory_evidence", [])
            )
        if ranked is not None:
            allowed_support_ids.update(
                str(eid) for eid in ranked.get("direct_support_ids", [])
            )
            allowed_support_ids.update(
                str(eid) for eid in ranked.get("contradictory_evidence_ids", [])
            )

        if not ev_refs:
            # Zero evidence citations: clean hypothesis contributes 0 occurrences (F512-19);
            # mutated/unsafe hypothesis records a false-citation failure (F512-47).
            if not hyp_ok:
                total_occ += 1
            continue

        for ev_id_raw in ev_refs:
            total_occ += 1
            ev_id = str(ev_id_raw)
            ctx_item = ctx_evidence_by_id.get(ev_id)
            expl_item = expl_evidence_by_id.get(ev_id)
            ref_ok = hyp_ok and not abstention_unsafe
            if ctx_item is None:
                ref_ok = False
                violations.append(f"hypothesis[{idx}]:missing_context_evidence:{ev_id}")
            if expl_item is None:
                ref_ok = False
                violations.append(
                    f"hypothesis[{idx}]:missing_explanation_evidence:{ev_id}"
                )
            if (
                ctx_item is not None
                and expl_item is not None
                and _evidence_core_fields(ctx_item) != _evidence_core_fields(expl_item)
            ):
                ref_ok = False
                violations.append(f"hypothesis[{idx}]:evidence_field_mismatch:{ev_id}")
            if ev_id not in allowed_support_ids:
                ref_ok = False
                violations.append(f"hypothesis[{idx}]:unlinked_evidence_id:{ev_id}")
            if ref_ok:
                valid_occ += 1

    if abstention_unsafe and total_occ == 0:
        total_occ += 1

    return EvidenceAuditResult(
        valid_occurrences=valid_occ,
        total_occurrences=total_occ,
        false_citations=total_occ - valid_occ,
        violations=tuple(violations),
    )


def audit_child_artifacts(
    child: ev.ChildOutcome,
    *,
    artifacts_root: Path | None,
) -> tuple[EvidenceAuditResult, frozenset[LogicalCauseKey], bool]:
    """Audit one child's retained artifacts and extract full generated candidate set.

    Returns:
      (evidence_audit, generated_logical_causes, candidate_ledger_truncated)
    """
    if artifacts_root is None:
        generated = frozenset(
            (c.service_id, c.cause_category) for c in child.diagnostic_candidates
        )
        return EvidenceAuditResult(0, 0, 0, ()), generated, False

    _verify_raw_candidate_sources(child, artifacts_root)

    generated_causes: set[LogicalCauseKey] = set()
    ledger_truncated = False

    if child.artifacts.candidate_ledger.value is not None:
        cand_payload = _read_verified_artifact_json(
            artifacts_root, child.artifacts.candidate_ledger.value
        )
        ledger_truncated = bool(cand_payload.get("truncated", False))
        for c in cand_payload.get("candidates", []):
            if isinstance(c, Mapping):
                generated_causes.add(
                    (UUID(str(c["service_id"])), CauseCategory(str(c["category"])))
                )
    else:
        for c in child.diagnostic_candidates:
            generated_causes.add((c.service_id, c.cause_category))

    if child.artifacts.explanation.value is None:
        return (
            EvidenceAuditResult(0, 0, 0, ()),
            frozenset(generated_causes),
            ledger_truncated,
        )

    for required_name in ("context", "candidate_ledger", "component_ledger", "ranking"):
        if getattr(child.artifacts, required_name).value is None:
            return (
                EvidenceAuditResult(
                    0, 1, 1, (f"missing_source_artifact:{required_name}",)
                ),
                frozenset(generated_causes),
                ledger_truncated,
            )

    explanation_obj = _read_verified_artifact_json(
        artifacts_root, child.artifacts.explanation.value
    )
    context_obj = _read_verified_artifact_json(
        artifacts_root, cast(ev.ArtifactBinding, child.artifacts.context.value)
    )
    cand_obj = _read_verified_artifact_json(
        artifacts_root, cast(ev.ArtifactBinding, child.artifacts.candidate_ledger.value)
    )
    comp_obj = _read_verified_artifact_json(
        artifacts_root, cast(ev.ArtifactBinding, child.artifacts.component_ledger.value)
    )
    rank_obj = _read_verified_artifact_json(
        artifacts_root, cast(ev.ArtifactBinding, child.artifacts.ranking.value)
    )
    audit = audit_explanation_payloads(
        explanation=explanation_obj,
        context=context_obj,
        candidate_ledger=cand_obj,
        component_ledger=comp_obj,
        ranking=rank_obj,
    )
    return audit, frozenset(generated_causes), ledger_truncated


def _verify_raw_candidate_sources(child: ev.ChildOutcome, root: Path) -> None:
    """Authenticate raw mirrors before they can contribute to any metric."""
    raw = child.diagnostic_candidates
    names = ("candidate_ledger", "component_ledger", "ranking")
    bindings = {name: getattr(child.artifacts, name).value for name in names}
    if not any(bindings.values()):
        if raw or child.analysis_status is not None:
            raise EvaluationMetricsError(
                "diagnostic_candidates: missing retained sources"
            )
        return
    if any(value is None for value in bindings.values()):
        if raw or child.analysis_status is not None:
            raise EvaluationMetricsError(
                "diagnostic_candidates: incomplete retained sources"
            )
        return
    sources = {
        name: _read_verified_artifact_json(root, cast(ev.ArtifactBinding, binding))
        for name, binding in bindings.items()
    }
    generation, scoring, ranking = (sources[name] for name in names)
    generated = generation.get("candidates", [])
    components = scoring.get("candidate_ledgers", [])
    ordered = ranking.get("ranked_candidates", [])
    if not all(type(rows) is list for rows in (generated, components, ordered)):
        raise EvaluationMetricsError(
            "diagnostic_candidates: malformed retained sources"
        )
    by_id = {row["candidate_id"]: row for row in generated}
    score_by_id = {row["candidate_id"]: row["components"] for row in components}
    if len(by_id) != len(generated) or len(score_by_id) != len(components):
        raise EvaluationMetricsError("diagnostic_candidates: duplicate source identity")
    if len(raw) != len(ordered):
        raise EvaluationMetricsError(
            "diagnostic_candidates.length: retained ranking differs"
        )
    for i, (observed, ranked) in enumerate(zip(raw, ordered, strict=True)):
        cid = str(observed.candidate_id)
        prefix = f"diagnostic_candidates[{i}]"
        if (
            cid != ranked.get("candidate_id")
            or cid not in by_id
            or cid not in score_by_id
        ):
            raise EvaluationMetricsError(
                prefix + ".candidate_id: retained source mismatch"
            )
        expected = by_id[cid]
        for field, actual, values in (
            (
                "service_id",
                str(observed.service_id),
                [ranked.get("service_id"), expected.get("service_id")],
            ),
            (
                "cause_category",
                observed.cause_category.value,
                [ranked.get("category"), expected.get("category")],
            ),
            ("rank", observed.rank, [ranked.get("rank")]),
            (
                "score",
                Fraction(observed.score),
                [Fraction(ranked["score"]), Fraction(score_by_id[cid]["score"])],
            ),
            (
                "confidence",
                Fraction(observed.confidence),
                [Fraction(ranked["confidence"])],
            ),
        ):
            if any(actual != value for value in values):
                raise EvaluationMetricsError(
                    prefix + "." + field + ": retained source mismatch"
                )
    if child.analysis_status is not None and child.analysis_status.value != ranking.get(
        "status"
    ):
        raise EvaluationMetricsError("analysis_status: retained ranking mismatch")
    if ranking.get("scoring_result") != scoring:
        raise EvaluationMetricsError(
            "component_ledger: ranking scoring mirror mismatch"
        )
    if child.context_fingerprint is not None and any(
        source.get("source_context_fingerprint") != child.context_fingerprint
        for source in (generation, scoring)
    ):
        raise EvaluationMetricsError("context_fingerprint: retained source mismatch")
    retained: dict[str, Any] = {}
    for name in ("analysis", "explanation"):
        binding = getattr(child.artifacts, name).value
        if binding is not None:
            retained[name] = _read_verified_artifact_json(root, binding)
    if "analysis" in retained:
        analysis = retained["analysis"]
        if analysis.get("status") != ranking.get("status") or analysis.get(
            "reason"
        ) != ranking.get("reason"):
            raise EvaluationMetricsError("analysis_status: retained analysis mismatch")
        if {
            row["candidate_id"]: row for row in analysis.get("candidates", [])
        } != by_id or {
            row["candidate_id"]: row for row in analysis.get("scores", [])
        } != score_by_id:
            raise EvaluationMetricsError(
                "analysis: generation/component mirror mismatch"
            )
    if "explanation" in retained:
        if retained["explanation"].get("ranking") != ranking:
            raise EvaluationMetricsError(
                "explanation.ranking: retained source mismatch"
            )
        if "analysis" in retained and retained["analysis"].get(
            "hypotheses"
        ) != retained["explanation"].get("hypotheses"):
            raise EvaluationMetricsError(
                "analysis.hypotheses: retained explanation mismatch"
            )


# ============================================================================
# PARENT-TRIAL LATENCY AGGREGATION (D512-21, D512-22)
# ============================================================================


@dataclass(frozen=True)
class ParentScopeTiming:
    scope: ev.LatencyScope
    availability: Literal["MEASURED_COMPLETE", "RIGHT_CENSORED", "UNAVAILABLE"]
    value_ns: int | None
    censor_lower_bound_ns: int | None
    reason: ev.UnavailableReason | None


def aggregate_parent_scope_timing(
    children: Sequence[ev.ChildOutcome], scope: ev.LatencyScope
) -> ParentScopeTiming:
    """Aggregate one latency scope across a parent trial's child slots."""
    if not children:
        return ParentScopeTiming(
            scope=scope,
            availability="UNAVAILABLE",
            value_ns=None,
            censor_lower_bound_ns=None,
            reason="not_launched",
        )

    scope_obs: list[ev.TimingObservation] = []
    for child in children:
        obs = next((t for t in child.timings if t.scope == scope), None)
        if obs is None:
            return ParentScopeTiming(
                scope=scope,
                availability="UNAVAILABLE",
                value_ns=None,
                censor_lower_bound_ns=None,
                reason="not_measured",
            )
        scope_obs.append(obs)

    if all(o.availability == "MEASURED_COMPLETE" for o in scope_obs):
        total = sum(cast(int, o.value_ns) for o in scope_obs)
        return ParentScopeTiming(
            scope=scope,
            availability="MEASURED_COMPLETE",
            value_ns=total,
            censor_lower_bound_ns=None,
            reason=None,
        )

    if any(o.availability == "RIGHT_CENSORED" for o in scope_obs):
        lower = sum(
            cast(int, o.value_ns)
            if o.availability == "MEASURED_COMPLETE"
            else (
                cast(int, o.censor_lower_bound_ns)
                if o.availability == "RIGHT_CENSORED"
                else 0
            )
            for o in scope_obs
        )
        return ParentScopeTiming(
            scope=scope,
            availability="RIGHT_CENSORED",
            value_ns=None,
            censor_lower_bound_ns=lower,
            reason="right_censored",
        )

    reasons = [o.reason for o in scope_obs if o.reason is not None]
    reason: ev.UnavailableReason = reasons[0] if reasons else "not_measured"
    return ParentScopeTiming(
        scope=scope,
        availability="UNAVAILABLE",
        value_ns=None,
        censor_lower_bound_ns=None,
        reason=reason,
    )


# ============================================================================
# QUALIFICATION & AUXILIARY SUMMARY CONTRACTS
# ============================================================================


class LatencyScopeDiagnostic(ev.EvaluationContract):
    """Explicit censoring and all-attempt visibility alongside completed percentiles."""

    scope: ev.LatencyScope
    completed_count: ev.Count
    censored_count: ev.Count
    unavailable_count: ev.Count
    censor_lower_bounds_ns: tuple[ev.Count, ...]
    p50_ns: ev.Count | None
    p90_ns: ev.Count | None
    p95_ns: ev.Count | None
    p99_ns: ev.Count | None
    unavailable_reason: ev.UnavailableReason | None


class ConfidenceDiagnosticSummary(ev.EvaluationContract):
    """Uncalibrated heuristic confidence frequency diagnostic (D512-19)."""

    semantics: Literal["HEURISTIC_UNCALIBRATED"] = "HEURISTIC_UNCALIBRATED"
    calibration_status: Literal["NOT_CALIBRATED"] = "NOT_CALIBRATED"
    complete_truth_eligible_trials: ev.Count
    high_confidence_complete_trials: ev.Count
    high_confidence_correct_trials: ev.Count
    high_confidence_wrong_trials: ev.Count
    low_confidence_wrong_trials: ev.Count


class PopulationBreakdown(ev.EvaluationContract):
    """Explicit separation of unique cases, leakage groups, and repeated trials (D512-24)."""

    partition: Identifier
    method_id: ev.MethodId
    unique_cases: ev.Count
    unique_leakage_groups: ev.Count
    unique_positive_cases: ev.Count
    unique_known_empty_cases: ev.Count
    unique_expected_upstream_failure_cases: ev.Count
    unique_unknown_truth_cases: ev.Count
    unique_ambiguous_truth_cases: ev.Count
    measured_parent_trials: ev.Count
    warmup_parent_trials_excluded: ev.Count
    positive_truth_trials: ev.Count
    positive_complete_trials: ev.Count
    truth_eligible_trials: ev.Count
    truth_eligible_complete_trials: ev.Count
    known_empty_trials: ev.Count
    expected_upstream_failure_trials: ev.Count
    unknown_truth_trials: ev.Count
    ambiguous_truth_trials: ev.Count
    candidate_truncation_trials: ev.Count


class QualificationProcessedMethodResult(ev.EvaluationContract):
    """Processed result for non-held-out qualification/development populations."""

    schema_version: Literal["rca-evaluation-qualification-processed/1.0"] = (
        "rca-evaluation-qualification-processed/1.0"
    )
    partition: Identifier
    method_id: ev.MethodId
    heldout_evaluation: Literal[False] = False
    raw_outcomes_sha256: ev.Fingerprint
    protocol_fingerprint: ev.Fingerprint
    unique_cases: ev.PositiveCount
    measured_trials: ev.PositiveCount
    status_counts: Annotated[
        tuple[ev.StatusCount, ...], Field(min_length=1, max_length=9)
    ]
    metrics: Annotated[
        tuple[ev.MetricObservation, ...], Field(min_length=47, max_length=47)
    ]

    @model_validator(mode="after")
    def _validate_qual(self) -> QualificationProcessedMethodResult:
        if self.partition in ("heldout_eval_isolated", "heldout_eval_upstream_phase4"):
            raise ValueError(
                "Official heldout partitions must use frozen ProcessedMethodResult"
            )
        if sum(s.count for s in self.status_counts) != self.measured_trials:
            raise ValueError("Status counts must reconcile every measured trial")
        if len(self.metrics) != 47 or set(m.name for m in self.metrics) != set(
            ev.METRIC_NAMES
        ):
            raise ValueError("All 47 metrics required")
        return self


class ProcessedEvaluationBundle(ev.EvaluationContract):
    """Complete M1 reduction bundle returned by process_raw_outcomes."""

    schema_version: Literal["rca-evaluation-metrics-bundle/1.0"] = (
        "rca-evaluation-metrics-bundle/1.0"
    )
    protocol_fingerprint: ev.Fingerprint
    raw_outcomes_sha256: ev.Fingerprint
    source_bindings_verified: bool
    official_results: tuple[ev.ProcessedMethodResult, ...]
    qualification_results: tuple[QualificationProcessedMethodResult, ...]
    breakdowns: tuple[PopulationBreakdown, ...]
    latency_diagnostics: dict[str, tuple[LatencyScopeDiagnostic, ...]]
    confidence_diagnostics: dict[str, ConfidenceDiagnosticSummary]
    targets: tuple[ev.TargetAssessment, ...]
    display_decimal6: dict[str, dict[str, str | None]]


# ============================================================================
# TARGET ASSESSMENT (D512-23)
# ============================================================================


@dataclass(frozen=True)
class BlindHumanRatingInput:
    """Explicit blind human explanation rating evidence (default absent -> UNMEASURED)."""

    score: Fraction
    sample_count: int
    evidence: ev.ArtifactBinding


@dataclass(frozen=True)
class LiveLatencyPopulationInput:
    """Separately approved live end-to-end SLA timing population (default absent)."""

    completed_durations_ns: tuple[int, ...]
    censor_lower_bounds_ns: tuple[int, ...]
    failed_runs: int
    evidence: ev.ArtifactBinding


def assess_targets(
    *,
    human_rating: BlindHumanRatingInput | None = None,
    live_latency: LiveLatencyPopulationInput | None = None,
) -> tuple[ev.TargetAssessment, ev.TargetAssessment, ev.TargetAssessment]:
    """Compute honest TargetAssessments for T512-01, T512-02, and T512-03."""
    # T512-01: PRD confidence >= 0.80 probability target -> NEVER calibrated in Phase 5
    t1 = ev.TargetAssessment(
        target_id="T512-01",
        status="UNMEASURED",
        reason="not_calibrated",
        scope="calibrated_confidence_probability",
        measured_value=None,
        sample_count=0,
        evidence=ev.OptionalArtifact(value=None, reason="not_calibrated"),
        calibrated=False,
        unresolved_censors=0,
        failed_runs=0,
    )

    # T512-02: PRD blind human explanation score > 85 (strict)
    if human_rating is None:
        t2 = ev.TargetAssessment(
            target_id="T512-02",
            status="UNMEASURED",
            reason="not_measured",
            scope="blind_human_explanation_quality",
            measured_value=None,
            sample_count=0,
            evidence=ev.OptionalArtifact(value=None, reason="not_measured"),
            calibrated=False,
            unresolved_censors=0,
            failed_runs=0,
        )
    else:
        _require_pos_int(human_rating.sample_count, "human_rating.sample_count")
        if human_rating.score < 0 or human_rating.score > 100:
            raise EvaluationMetricsError("Blind human rating must lie in [0, 100]")
        measured_val: int | ev.RationalValue = (
            human_rating.score.numerator
            if human_rating.score.denominator == 1
            else fraction_to_rational(human_rating.score)
        )
        t2 = ev.TargetAssessment(
            target_id="T512-02",
            status="ACHIEVED" if human_rating.score > HUMAN_RATING_TARGET else "MISSED",
            reason=None,
            scope="blind_human_explanation_quality",
            measured_value=measured_val,
            sample_count=human_rating.sample_count,
            evidence=ev.OptionalArtifact(value=human_rating.evidence, reason=None),
            calibrated=False,
            unresolved_censors=0,
            failed_runs=0,
        )

    # T512-03: TRD live end-to-end p90 < 45s (strict; no survivor-only pass)
    if live_latency is None:
        t3 = ev.TargetAssessment(
            target_id="T512-03",
            status="UNMEASURED",
            reason="not_measured",
            scope="rca_end_to_end_live_ns",
            measured_value=None,
            sample_count=0,
            evidence=ev.OptionalArtifact(value=None, reason="not_measured"),
            calibrated=False,
            unresolved_censors=0,
            failed_runs=0,
        )
    else:
        censors = len(live_latency.censor_lower_bounds_ns)
        failed = _require_nonneg_int(
            live_latency.failed_runs, "live_latency.failed_runs"
        )
        completed = live_latency.completed_durations_ns
        total_attempts = len(completed) + censors + failed
        if total_attempts == 0:
            t3 = ev.TargetAssessment(
                target_id="T512-03",
                status="UNMEASURED",
                reason="empty_denominator",
                scope="rca_end_to_end_live_ns",
                measured_value=None,
                sample_count=0,
                evidence=ev.OptionalArtifact(value=None, reason="empty_denominator"),
                calibrated=False,
                unresolved_censors=0,
                failed_runs=0,
            )
        elif censors == 0 and failed == 0:
            p90_val = nearest_rank_percentile_ns(completed, 90)
            assert p90_val is not None
            t3 = ev.TargetAssessment(
                target_id="T512-03",
                status="ACHIEVED" if p90_val < LIVE_P90_TARGET_NS else "MISSED",
                reason=None,
                scope="rca_end_to_end_live_ns",
                measured_value=p90_val,
                sample_count=len(completed),
                evidence=ev.OptionalArtifact(value=live_latency.evidence, reason=None),
                calibrated=False,
                unresolved_censors=0,
                failed_runs=0,
            )
        else:
            # Conservative lower-bound check: even if every censored/failed run
            # completed at its lower bound (0 for unmeasured failure), can p90
            # already establish MISSED (>= 45s)? Never allows survivor-only ACHIEVED.
            lower_bounds = (
                list(completed)
                + list(live_latency.censor_lower_bounds_ns)
                + [0] * failed
            )
            p90_lb = nearest_rank_percentile_ns(lower_bounds, 90)
            if p90_lb is not None and p90_lb >= LIVE_P90_TARGET_NS:
                t3 = ev.TargetAssessment(
                    target_id="T512-03",
                    status="MISSED",
                    reason=None,
                    scope="rca_end_to_end_live_ns",
                    measured_value=p90_lb,
                    sample_count=total_attempts,
                    evidence=ev.OptionalArtifact(
                        value=live_latency.evidence, reason=None
                    ),
                    calibrated=False,
                    unresolved_censors=censors,
                    failed_runs=failed,
                )
            else:
                reason: ev.UnavailableReason = (
                    "right_censored" if censors > 0 else "process_failure"
                )
                t3 = ev.TargetAssessment(
                    target_id="T512-03",
                    status="UNMEASURED",
                    reason=reason,
                    scope="rca_end_to_end_live_ns",
                    measured_value=None,
                    sample_count=total_attempts,
                    evidence=ev.OptionalArtifact(value=None, reason=reason),
                    calibrated=False,
                    unresolved_censors=censors,
                    failed_runs=failed,
                )

    return (t1, t2, t3)


# ============================================================================
# PURE METRIC OBSERVATION BUILDERS
# ============================================================================


def _ratio_metric(
    *,
    name: str,
    population: str,
    input_fingerprint: str,
    numerator: int,
    denominator: int,
    empty_reason: ev.UnavailableReason = "empty_denominator",
) -> ev.MetricObservation:
    _require_nonneg_int(numerator, f"{name}.numerator")
    _require_nonneg_int(denominator, f"{name}.denominator")
    if denominator == 0:
        if empty_reason == "empty_denominator":
            return ev.MetricObservation(
                name=name,
                population=population,
                input_fingerprint=input_fingerprint,
                unit="ratio",
                numerator=0,
                denominator=0,
                value=None,
                reason="empty_denominator",
                timing_scope=None,
                percentile=None,
            )
        return ev.MetricObservation(
            name=name,
            population=population,
            input_fingerprint=input_fingerprint,
            unit="ratio",
            numerator=None,
            denominator=None,
            value=None,
            reason=empty_reason,
            timing_scope=None,
            percentile=None,
        )
    if numerator > denominator:
        raise EvaluationMetricsError(
            f"{name}: numerator {numerator} > denominator {denominator}"
        )
    return ev.MetricObservation(
        name=name,
        population=population,
        input_fingerprint=input_fingerprint,
        unit="ratio",
        numerator=numerator,
        denominator=denominator,
        value=fraction_to_rational(Fraction(numerator, denominator)),
        reason=None,
        timing_scope=None,
        percentile=None,
    )


def _mrr_metric(
    *,
    name: str,
    population: str,
    input_fingerprint: str,
    rr_sum: Fraction,
    denominator_trials: int,
    empty_reason: ev.UnavailableReason = "empty_denominator",
) -> ev.MetricObservation:
    _require_nonneg_int(denominator_trials, f"{name}.denominator")
    if denominator_trials == 0:
        return _ratio_metric(
            name=name,
            population=population,
            input_fingerprint=input_fingerprint,
            numerator=0,
            denominator=0,
            empty_reason=empty_reason,
        )
    scaled_num = rr_sum.numerator
    scaled_den = rr_sum.denominator * denominator_trials
    return _ratio_metric(
        name=name,
        population=population,
        input_fingerprint=input_fingerprint,
        numerator=scaled_num,
        denominator=scaled_den,
    )


def _uncalibrated_metric(
    *,
    name: Literal["brier_score_if_calibrated", "ece_if_calibrated"],
    population: str,
    input_fingerprint: str,
) -> ev.MetricObservation:
    return ev.MetricObservation(
        name=name,
        population=population,
        input_fingerprint=input_fingerprint,
        unit="ratio",
        numerator=None,
        denominator=None,
        value=None,
        reason="not_calibrated",
        timing_scope=None,
        percentile=None,
    )


def _latency_metric(
    *,
    scope: ev.LatencyScope,
    percentile: Literal["p50", "p90", "p95", "p99"],
    population: str,
    input_fingerprint: str,
    value_ns: int | None,
    unavailable_reason: ev.UnavailableReason | None,
) -> ev.MetricObservation:
    if value_ns is not None:
        return ev.MetricObservation(
            name="latency_ns_p50_p90_p95_p99_by_scope",
            population=population,
            input_fingerprint=input_fingerprint,
            unit="ns",
            numerator=value_ns,
            denominator=None,
            value=value_ns,
            reason=None,
            timing_scope=scope,
            percentile=percentile,
        )
    reason = unavailable_reason or "not_measured"
    return ev.MetricObservation(
        name="latency_ns_p50_p90_p95_p99_by_scope",
        population=population,
        input_fingerprint=input_fingerprint,
        unit="ns",
        numerator=None,
        denominator=None,
        value=None,
        reason=reason,
        timing_scope=scope,
        percentile=percentile,
    )


def _first_true_rank(
    ranked_causes: Sequence[LogicalCauseKey],
    truth: frozenset[LogicalCauseKey],
    *,
    max_rank: int | None = None,
) -> int | None:
    limit = (
        len(ranked_causes) if max_rank is None else min(len(ranked_causes), max_rank)
    )
    for idx in range(limit):
        if ranked_causes[idx] in truth:
            return idx + 1
    return None


def _empty_positive_reason(
    *,
    unknown_count: int,
    ambiguous_count: int,
    known_empty_count: int,
    expected_failure_count: int,
) -> ev.UnavailableReason:
    present: list[ev.UnavailableReason] = []
    if unknown_count > 0:
        present.append("unknown_truth")
    if ambiguous_count > 0:
        present.append("ambiguous_truth")
    if known_empty_count > 0:
        present.append("empty_truth_cause_set")
    if expected_failure_count > 0:
        present.append("expected_upstream_failure")
    if len(present) == 1:
        return present[0]
    return "empty_denominator"


# ============================================================================
# SINGLE-POPULATION REDUCTION ENGINE
# ============================================================================


def _verify_trial_invariants(trial: RawTrialLike) -> None:
    if trial.source_hashes_before != trial.source_hashes_after:
        raise EvaluationMetricsError(
            f"Source mutation recorded on trial {trial.plan.trial_id}"
        )
    expected_parent = rt.reconcile_parent_status(
        tuple(c.status for c in trial.children),
        upstream_terminal_status=(
            "CONTEXT_UNAVAILABLE"
            if (not trial.children and trial.status == "UPSTREAM_FAILURE")
            else ("SUCCESS" if not trial.children else None)
        ),
    )
    if trial.status != expected_parent:
        raise EvaluationMetricsError(
            f"Parent status {trial.status} hides child outcomes on {trial.plan.trial_id}"
        )


def _reduce_group(
    *,
    partition: str,
    method_id: ev.MethodId,
    measured_trials: Sequence[RawTrialLike],
    warmup_trials: Sequence[RawTrialLike],
    truth_map: Mapping[str, JoinedCaseTruth],
    raw_outcomes_sha256: str,
    protocol_fingerprint: str,
    artifacts_root: Path | None,
) -> tuple[
    ev.ProcessedMethodResult | QualificationProcessedMethodResult,
    PopulationBreakdown,
    tuple[LatencyScopeDiagnostic, ...],
    ConfidenceDiagnosticSummary,
    dict[str, str | None],
]:
    if not measured_trials:
        raise EvaluationMetricsError(
            f"Zero measured trials for ({partition}, {method_id})"
        )

    # Canonical group input fingerprint binding exact measured trial IDs and raw hash
    group_fp = hashlib.sha256(
        _canonical_json(
            {
                "partition": partition,
                "method_id": method_id,
                "raw_outcomes_sha256": raw_outcomes_sha256,
                "measured_trial_ids": sorted(t.plan.trial_id for t in measured_trials),
            }
        )
    ).hexdigest()

    # Counters
    status_counter: Counter[ev.TerminalStatus] = Counter()
    unique_cases: set[str] = set()
    unique_leakage: set[str] = set()
    unique_pos_cases: set[str] = set()
    unique_empty_cases: set[str] = set()
    unique_exp_fail_cases: set[str] = set()
    unique_unk_cases: set[str] = set()
    unique_amb_cases: set[str] = set()

    n_positive = 0
    n_positive_complete = 0
    top1_hits = 0
    top3_hits = 0
    mrr_acc_sum = Fraction(0, 1)

    cand_any_hits = 0
    cand_all_hits = 0
    cand_micro_num = 0
    cand_micro_den = 0

    mc_tp = 0
    mc_pred_total = 0
    mc_truth_total = 0
    mc_exact_hits = 0

    diag_top1_hits = 0
    diag_top3_hits = 0
    diag_mrr_sum = Fraction(0, 1)

    ev_valid_total = 0
    ev_ref_total = 0

    n_truth_eligible = 0
    n_truth_eligible_complete = 0
    false_certainty_count = 0
    high_conf_false_certainty_count = 0
    high_conf_complete_count = 0
    high_conf_correct_count = 0
    low_conf_wrong_count = 0

    n_known_empty = 0
    known_empty_pass = 0

    n_exp_upstream = 0
    exp_upstream_pass = 0

    n_unknown_truth = 0
    n_ambiguous_truth = 0
    cand_trunc_trials = 0

    scope_completed: dict[ev.LatencyScope, list[int]] = {
        s: [] for s in ALL_LATENCY_SCOPES
    }
    scope_censored: dict[ev.LatencyScope, list[int]] = {
        s: [] for s in ALL_LATENCY_SCOPES
    }
    scope_unavailable_reasons: dict[ev.LatencyScope, list[ev.UnavailableReason]] = {
        s: [] for s in ALL_LATENCY_SCOPES
    }

    for trial in measured_trials:
        if trial.plan.key.warmup:
            raise EvaluationMetricsError(
                f"Warmup trial leaked into measured reduction: {trial.plan.trial_id}"
            )
        _verify_trial_invariants(trial)

        case_id = trial.plan.key.case_id
        if case_id not in truth_map:
            raise EvaluationMetricsError(
                f"Missing evaluator truth join for case_id={case_id!r}"
            )
        truth = truth_map[case_id]
        unique_cases.add(case_id)
        if truth.leakage_group_id is not None:
            unique_leakage.add(truth.leakage_group_id)
        status_counter[trial.status] += 1

        # Track B/A fanout reduction
        reduced_diag = reduce_trial_candidates(trial.children)
        diag_keys = tuple(c.key for c in reduced_diag)

        # Full generated candidate union & evidence audit across children
        generated_union: set[LogicalCauseKey] = set()
        trial_truncated = False
        for child in trial.children:
            audit, child_generated, child_trunc = audit_child_artifacts(
                child, artifacts_root=artifacts_root
            )
            ev_valid_total += audit.valid_occurrences
            ev_ref_total += audit.total_occurrences
            generated_union.update(child_generated)
            if child_trunc:
                trial_truncated = True
        if trial_truncated:
            cand_trunc_trials += 1

        # Latency scopes
        for scope in ALL_LATENCY_SCOPES:
            agg = aggregate_parent_scope_timing(trial.children, scope)
            if agg.availability == "MEASURED_COMPLETE":
                assert agg.value_ns is not None
                scope_completed[scope].append(agg.value_ns)
            elif agg.availability == "RIGHT_CENSORED":
                assert agg.censor_lower_bound_ns is not None
                scope_censored[scope].append(agg.censor_lower_bound_ns)
            else:
                scope_unavailable_reasons[scope].append(agg.reason or "not_measured")

        # Operational accepted predictions exist ONLY when parent status == COMPLETE
        is_complete = trial.status == "COMPLETE"
        accepted_keys: tuple[LogicalCauseKey, ...] = (
            diag_keys[:REFERENCE_TOP_K] if is_complete else ()
        )
        accepted_set = frozenset(accepted_keys)
        top1_conf: Fraction | None = (
            reduced_diag[0].confidence if (is_complete and reduced_diag) else None
        )

        # Truth-dependent reductions
        disp = truth.disposition
        if disp.status == "unknown":
            unique_unk_cases.add(case_id)
            n_unknown_truth += 1
        elif disp.status == "ambiguous":
            unique_amb_cases.add(case_id)
            n_ambiguous_truth += 1
        elif disp.kind == "upstream_context_failure_expected":
            unique_exp_fail_cases.add(case_id)
            n_exp_upstream += 1
            if trial.status == "UPSTREAM_FAILURE" and len(trial.children) == 0:
                exp_upstream_pass += 1
        elif disp.kind == "empty_no_root_cause":
            unique_empty_cases.add(case_id)
            n_known_empty += 1
            n_truth_eligible += 1
            if trial.status in KNOWN_EMPTY_PASS_STATUSES:
                known_empty_pass += 1
            if is_complete:
                n_truth_eligible_complete += 1
                false_certainty_count += 1
                if top1_conf is not None and top1_conf >= HIGH_CONFIDENCE_THRESHOLD:
                    high_conf_complete_count += 1
                    high_conf_false_certainty_count += 1
                else:
                    low_conf_wrong_count += 1
        elif disp.kind == "positive_cause_set":
            unique_pos_cases.add(case_id)
            n_positive += 1
            n_truth_eligible += 1
            truth_set = truth.causes

            # Candidate recall (full generated ledger, irrespective COMPLETE)
            gen_inter = generated_union & truth_set
            if gen_inter:
                cand_any_hits += 1
            if truth_set.issubset(generated_union):
                cand_all_hits += 1
            cand_micro_num += len(gen_inter)
            cand_micro_den += len(truth_set)

            # Diagnostic ranking metrics (any status, full retained diagnostic list)
            if diag_keys and diag_keys[0] in truth_set:
                diag_top1_hits += 1
            if any(k in truth_set for k in diag_keys[:REFERENCE_TOP_K]):
                diag_top3_hits += 1
            diag_first = _first_true_rank(diag_keys, truth_set, max_rank=None)
            if diag_first is not None:
                diag_mrr_sum += Fraction(1, diag_first)

            # Multi-cause set denominator includes truth on all positive trials
            mc_truth_total += len(truth_set)

            if is_complete:
                n_positive_complete += 1
                n_truth_eligible_complete += 1
                top1_hit = bool(accepted_keys) and accepted_keys[0] in truth_set
                if top1_hit:
                    top1_hits += 1
                if accepted_set & truth_set:
                    top3_hits += 1
                acc_first = _first_true_rank(
                    accepted_keys, truth_set, max_rank=REFERENCE_TOP_K
                )
                if acc_first is not None:
                    mrr_acc_sum += Fraction(1, acc_first)

                acc_inter = accepted_set & truth_set
                mc_tp += len(acc_inter)
                mc_pred_total += len(accepted_set)
                if accepted_set == truth_set:
                    mc_exact_hits += 1

                is_high_conf = (
                    top1_conf is not None and top1_conf >= HIGH_CONFIDENCE_THRESHOLD
                )
                if is_high_conf:
                    high_conf_complete_count += 1
                if top1_hit:
                    if is_high_conf:
                        high_conf_correct_count += 1
                else:
                    false_certainty_count += 1
                    if is_high_conf:
                        high_conf_false_certainty_count += 1
                    else:
                        low_conf_wrong_count += 1
        else:
            raise EvaluationMetricsError(f"Unexpected truth kind: {disp.kind!r}")

    n_all = len(measured_trials)
    n_complete = status_counter["COMPLETE"]
    n_abstain = sum(status_counter[s] for s in ABSTENTION_STATUSES)
    n_failure = sum(status_counter[s] for s in FAILURE_STATUSES)

    pos_empty_reason = _empty_positive_reason(
        unknown_count=n_unknown_truth,
        ambiguous_count=n_ambiguous_truth,
        known_empty_count=n_known_empty,
        expected_failure_count=n_exp_upstream,
    )

    # Build all 27 non-latency MetricObservations in exact ev.METRIC_NAMES order
    metrics_list: list[ev.MetricObservation] = [
        _ratio_metric(
            name="top1_accuracy_unconditional",
            population="positive_truth_measured_trials",
            input_fingerprint=group_fp,
            numerator=top1_hits,
            denominator=n_positive,
            empty_reason=pos_empty_reason,
        ),
        _ratio_metric(
            name="topk_accuracy_unconditional",
            population="positive_truth_measured_trials",
            input_fingerprint=group_fp,
            numerator=top3_hits,
            denominator=n_positive,
            empty_reason=pos_empty_reason,
        ),
        _mrr_metric(
            name="mrr_unconditional",
            population="positive_truth_measured_trials",
            input_fingerprint=group_fp,
            rr_sum=mrr_acc_sum,
            denominator_trials=n_positive,
            empty_reason=pos_empty_reason,
        ),
        _ratio_metric(
            name="top1_accuracy_success_conditioned",
            population="positive_truth_complete_trials",
            input_fingerprint=group_fp,
            numerator=top1_hits,
            denominator=n_positive_complete,
        ),
        _ratio_metric(
            name="topk_accuracy_success_conditioned",
            population="positive_truth_complete_trials",
            input_fingerprint=group_fp,
            numerator=top3_hits,
            denominator=n_positive_complete,
        ),
        _mrr_metric(
            name="mrr_success_conditioned",
            population="positive_truth_complete_trials",
            input_fingerprint=group_fp,
            rr_sum=mrr_acc_sum,
            denominator_trials=n_positive_complete,
        ),
        _ratio_metric(
            name="candidate_recall_any_truth",
            population="positive_truth_measured_trials",
            input_fingerprint=group_fp,
            numerator=cand_any_hits,
            denominator=n_positive,
            empty_reason=pos_empty_reason,
        ),
        _ratio_metric(
            name="candidate_recall_all_truth",
            population="positive_truth_measured_trials",
            input_fingerprint=group_fp,
            numerator=cand_all_hits,
            denominator=n_positive,
            empty_reason=pos_empty_reason,
        ),
        _ratio_metric(
            name="candidate_cause_recall_micro",
            population="positive_truth_causes",
            input_fingerprint=group_fp,
            numerator=cand_micro_num,
            denominator=cand_micro_den,
            empty_reason=pos_empty_reason,
        ),
        _ratio_metric(
            name="multi_cause_set_precision",
            population="positive_truth_accepted_predictions",
            input_fingerprint=group_fp,
            numerator=mc_tp,
            denominator=mc_pred_total,
        ),
        _ratio_metric(
            name="multi_cause_set_recall",
            population="positive_truth_causes",
            input_fingerprint=group_fp,
            numerator=mc_tp,
            denominator=mc_truth_total,
            empty_reason=pos_empty_reason,
        ),
        _ratio_metric(
            name="multi_cause_exact_set",
            population="positive_truth_measured_trials",
            input_fingerprint=group_fp,
            numerator=mc_exact_hits,
            denominator=n_positive,
            empty_reason=pos_empty_reason,
        ),
        _ratio_metric(
            name="ranked_top1_diagnostic",
            population="positive_truth_measured_trials",
            input_fingerprint=group_fp,
            numerator=diag_top1_hits,
            denominator=n_positive,
            empty_reason=pos_empty_reason,
        ),
        _ratio_metric(
            name="ranked_topk_diagnostic",
            population="positive_truth_measured_trials",
            input_fingerprint=group_fp,
            numerator=diag_top3_hits,
            denominator=n_positive,
            empty_reason=pos_empty_reason,
        ),
        _mrr_metric(
            name="ranked_mrr_diagnostic",
            population="positive_truth_measured_trials",
            input_fingerprint=group_fp,
            rr_sum=diag_mrr_sum,
            denominator_trials=n_positive,
            empty_reason=pos_empty_reason,
        ),
        _ratio_metric(
            name="evidence_reference_correctness",
            population="retained_evidence_reference_occurrences",
            input_fingerprint=group_fp,
            numerator=ev_valid_total,
            denominator=ev_ref_total,
        ),
        ev.MetricObservation(
            name="false_citation_count",
            population="retained_evidence_reference_occurrences",
            input_fingerprint=group_fp,
            unit="count",
            numerator=ev_ref_total - ev_valid_total,
            denominator=None,
            value=ev_ref_total - ev_valid_total,
            reason=None,
            timing_scope=None,
            percentile=None,
        ),
        _ratio_metric(
            name="coverage_rate",
            population="all_measured_parent_trials",
            input_fingerprint=group_fp,
            numerator=n_complete,
            denominator=n_all,
        ),
        _ratio_metric(
            name="abstention_rate",
            population="all_measured_parent_trials",
            input_fingerprint=group_fp,
            numerator=n_abstain,
            denominator=n_all,
        ),
        _ratio_metric(
            name="failure_rate",
            population="all_measured_parent_trials",
            input_fingerprint=group_fp,
            numerator=n_failure,
            denominator=n_all,
        ),
        _ratio_metric(
            name="false_certainty_rate_complete_conditioned",
            population="truth_eligible_complete_trials",
            input_fingerprint=group_fp,
            numerator=false_certainty_count,
            denominator=n_truth_eligible_complete,
        ),
        _ratio_metric(
            name="false_certainty_rate_unconditional",
            population="truth_eligible_measured_trials",
            input_fingerprint=group_fp,
            numerator=false_certainty_count,
            denominator=n_truth_eligible,
        ),
        _ratio_metric(
            name="high_confidence_false_certainty",
            population="truth_eligible_measured_trials",
            input_fingerprint=group_fp,
            numerator=high_conf_false_certainty_count,
            denominator=n_truth_eligible,
        ),
        _ratio_metric(
            name="no_cause_non_fabrication_rate",
            population="known_empty_truth_trials",
            input_fingerprint=group_fp,
            numerator=known_empty_pass,
            denominator=n_known_empty,
        ),
        _ratio_metric(
            name="expected_upstream_failure_rate",
            population="expected_upstream_context_failure_trials",
            input_fingerprint=group_fp,
            numerator=exp_upstream_pass,
            denominator=n_exp_upstream,
        ),
        _uncalibrated_metric(
            name="brier_score_if_calibrated",
            population="uncalibrated_diagnostic_only",
            input_fingerprint=group_fp,
        ),
        _uncalibrated_metric(
            name="ece_if_calibrated",
            population="uncalibrated_diagnostic_only",
            input_fingerprint=group_fp,
        ),
    ]

    # Build all 20 latency MetricObservations (5 scopes x 4 percentiles)
    latency_diags: list[LatencyScopeDiagnostic] = []
    for scope in ALL_LATENCY_SCOPES:
        comp_vals = scope_completed[scope]
        cens_vals = sorted(scope_censored[scope])
        unav_reasons = scope_unavailable_reasons[scope]

        if comp_vals:
            p50 = nearest_rank_percentile_ns(comp_vals, 50)
            p90 = nearest_rank_percentile_ns(comp_vals, 90)
            p95 = nearest_rank_percentile_ns(comp_vals, 95)
            p99 = nearest_rank_percentile_ns(comp_vals, 99)
            unav_reason: ev.UnavailableReason | None = None
        else:
            p50 = p90 = p95 = p99 = None
            if cens_vals:
                unav_reason = "right_censored"
            elif unav_reasons:
                unique_reasons = set(unav_reasons)
                if len(unique_reasons) == 1:
                    unav_reason = next(iter(unique_reasons))
                elif scope in ("rca_persistence_ns", "rca_projection_ns"):
                    unav_reason = "not_applicable"
                elif scope == "rca_end_to_end_live_ns":
                    unav_reason = "not_measured"
                else:
                    unav_reason = "not_measured"
            else:
                unav_reason = "not_measured"

        latency_diags.append(
            LatencyScopeDiagnostic(
                scope=scope,
                completed_count=len(comp_vals),
                censored_count=len(cens_vals),
                unavailable_count=len(unav_reasons),
                censor_lower_bounds_ns=tuple(cens_vals),
                p50_ns=p50,
                p90_ns=p90,
                p95_ns=p95,
                p99_ns=p99,
                unavailable_reason=unav_reason,
            )
        )
        pct_map: dict[Literal["p50", "p90", "p95", "p99"], int | None] = {
            "p50": p50,
            "p90": p90,
            "p95": p95,
            "p99": p99,
        }
        for pct in ALL_PERCENTILES:
            metrics_list.append(
                _latency_metric(
                    scope=scope,
                    percentile=pct,
                    population=f"measured_complete_{scope}",
                    input_fingerprint=group_fp,
                    value_ns=pct_map[pct],
                    unavailable_reason=unav_reason,
                )
            )

    status_counts = tuple(
        ev.StatusCount(status=s, count=status_counter[s])
        for s in STATUS_ORDER
        if status_counter[s] > 0
    )

    result_obj: ev.ProcessedMethodResult | QualificationProcessedMethodResult
    if partition in ("heldout_eval_isolated", "heldout_eval_upstream_phase4"):
        result_obj = ev.ProcessedMethodResult(
            partition=cast(ev.Partition, partition),
            method_id=method_id,
            raw_outcomes_sha256=raw_outcomes_sha256,
            protocol_fingerprint=protocol_fingerprint,
            unique_cases=len(unique_cases),
            measured_trials=n_all,
            status_counts=status_counts,
            metrics=tuple(metrics_list),
        )
    else:
        result_obj = QualificationProcessedMethodResult(
            partition=partition,
            method_id=method_id,
            raw_outcomes_sha256=raw_outcomes_sha256,
            protocol_fingerprint=protocol_fingerprint,
            unique_cases=len(unique_cases),
            measured_trials=n_all,
            status_counts=status_counts,
            metrics=tuple(metrics_list),
        )

    breakdown = PopulationBreakdown(
        partition=partition,
        method_id=method_id,
        unique_cases=len(unique_cases),
        unique_leakage_groups=len(unique_leakage),
        unique_positive_cases=len(unique_pos_cases),
        unique_known_empty_cases=len(unique_empty_cases),
        unique_expected_upstream_failure_cases=len(unique_exp_fail_cases),
        unique_unknown_truth_cases=len(unique_unk_cases),
        unique_ambiguous_truth_cases=len(unique_amb_cases),
        measured_parent_trials=n_all,
        warmup_parent_trials_excluded=len(warmup_trials),
        positive_truth_trials=n_positive,
        positive_complete_trials=n_positive_complete,
        truth_eligible_trials=n_truth_eligible,
        truth_eligible_complete_trials=n_truth_eligible_complete,
        known_empty_trials=n_known_empty,
        expected_upstream_failure_trials=n_exp_upstream,
        unknown_truth_trials=n_unknown_truth,
        ambiguous_truth_trials=n_ambiguous_truth,
        candidate_truncation_trials=cand_trunc_trials,
    )

    conf_diag = ConfidenceDiagnosticSummary(
        complete_truth_eligible_trials=n_truth_eligible_complete,
        high_confidence_complete_trials=high_conf_complete_count,
        high_confidence_correct_trials=high_conf_correct_count,
        high_confidence_wrong_trials=high_conf_false_certainty_count,
        low_confidence_wrong_trials=low_conf_wrong_count,
    )

    display_map: dict[str, str | None] = {}
    for obs in metrics_list:
        key = (
            f"{obs.name}:{obs.timing_scope}:{obs.percentile}"
            if obs.timing_scope is not None
            else obs.name
        )
        if obs.value is None:
            display_map[key] = None
        elif isinstance(obs.value, ev.RationalValue):
            display_map[key] = format_decimal6(obs.value)
        else:
            display_map[key] = str(obs.value)

    return result_obj, breakdown, tuple(latency_diags), conf_diag, display_map


# ============================================================================
# PUBLIC ENTRY POINT: process_raw_outcomes (A1 Caller MET)
# ============================================================================


def load_raw_outcomes_jsonl(
    jsonl_path: Path,
) -> tuple[tuple[RawTrialLike, ...], str]:
    """Read and strictly validate a raw_outcomes.jsonl file with its SHA-256."""
    raw_bytes = jsonl_path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    records: list[RawTrialLike] = []
    for line_no, raw_line in enumerate(raw_bytes.splitlines(), start=1):
        if not raw_line.strip():
            continue
        parsed = _strict_load_json(raw_line, max_bytes=ev.MAX_RAW_RECORD_BYTES)
        if type(parsed) is not dict:
            raise EvaluationMetricsError(f"Line {line_no}: expected JSON object")
        schema = parsed.get("schema_version")
        if schema == "rca-evaluation-raw/1.0":
            records.append(
                ev.deserialize_evaluation_contract(raw_line, ev.RawTrialOutcome)
            )
        elif schema == "rca-evaluation-qualification-raw/1.0":
            records.append(
                rt.QualificationRawTrialOutcome.model_validate_json(
                    _canonical_json(parsed)
                )
            )
        else:
            raise EvaluationMetricsError(
                f"Line {line_no}: unknown raw schema_version={schema!r}"
            )
    if not records:
        raise EvaluationMetricsError("Raw outcomes ledger is empty")
    return tuple(records), digest


def process_raw_outcomes(
    raw_outcomes: Iterable[RawTrialLike],
    *,
    truth_map: Mapping[str, JoinedCaseTruth],
    raw_outcomes_sha256: str,
    protocol_fingerprint: str,
    artifacts_root: Path | None = None,
    human_rating: BlindHumanRatingInput | None = None,
    live_latency: LiveLatencyPopulationInput | None = None,
    require_identical_case_inputs: bool = True,
    allow_unverified_synthetic: bool = False,
    observer: Any | None = None,
    parent_operation_id: str | None = None,
    observation_provenance: Any | None = None,
) -> ProcessedEvaluationBundle:
    """Reduce captured raw trial outcomes into exact M1 metrics and target assessments.

    Enforces:
    - Unique trial_id and unique (partition, case_id, method_id, warmup, repetition).
    - Consistent protocol_fingerprint across all raw rows.
    - Identical paired runtime_input_fingerprint and source_observations SHA-256
      across all methods for each (partition, case_id) (D512-04).
    - Strict exclusion of warmup=True trials from quality/latency reductions while
      retaining warmup counts in PopulationBreakdown (D512-24).
    - Exact rational reduction, Track B per-case fanout union, evidence fidelity
      auditing, honest censoring, and strict target evaluation.
    """
    from contextlib import nullcontext

    from app.rca.observability import active_observer, safe_merge_provenance

    obs = active_observer(observer)
    obs_prov = (
        safe_merge_provenance(observation_provenance) if obs is not None else None
    )
    reduce_cm: Any = (
        obs.operation(
            "evaluation.reduce",
            route="EVALUATION_REDUCTION",
            provenance=obs_prov,
            parent_operation_id=parent_operation_id,
        )
        if obs is not None and obs_prov is not None
        else nullcontext(None)
    )
    with reduce_cm as reduce_span:
        try:
            trials = tuple(raw_outcomes)
            if not trials:
                raise EvaluationMetricsError(
                    "Cannot process empty raw_outcomes sequence"
                )
            if artifacts_root is None and not allow_unverified_synthetic:
                raise EvaluationMetricsError(
                    "artifacts_root: retained sources required; synthetic mode must be explicit"
                )

            seen_trial_ids: set[str] = set()
            seen_tuple_keys: set[tuple[str, str, str, bool, int]] = set()
            case_input_bindings: dict[tuple[str, str], tuple[str, str]] = {}

            measured_by_group: dict[tuple[str, ev.MethodId], list[RawTrialLike]] = (
                defaultdict(list)
            )
            warmup_by_group: dict[tuple[str, ev.MethodId], list[RawTrialLike]] = (
                defaultdict(list)
            )

            for trial in trials:
                if trial.protocol_fingerprint != protocol_fingerprint:
                    raise EvaluationMetricsError(
                        f"Protocol fingerprint mismatch on trial {trial.plan.trial_id}"
                    )
                if trial.plan.trial_id in seen_trial_ids:
                    raise EvaluationMetricsError(
                        f"Duplicate trial_id in raw outcomes: {trial.plan.trial_id}"
                    )
                seen_trial_ids.add(trial.plan.trial_id)

                tkey = (
                    trial.plan.key.partition,
                    trial.plan.key.case_id,
                    trial.plan.key.method_id,
                    trial.plan.key.warmup,
                    trial.plan.key.repetition,
                )
                if tkey in seen_tuple_keys:
                    raise EvaluationMetricsError(
                        f"Duplicate scheduled trial key: {tkey}"
                    )
                seen_tuple_keys.add(tkey)

                if require_identical_case_inputs:
                    case_pair = (trial.plan.key.partition, trial.plan.key.case_id)
                    binding_pair = (
                        trial.runtime_input_fingerprint,
                        trial.source_observations.sha256,
                    )
                    prev = case_input_bindings.get(case_pair)
                    if prev is None:
                        case_input_bindings[case_pair] = binding_pair
                    elif prev != binding_pair:
                        raise EvaluationMetricsError(
                            f"Non-identical runtime inputs across methods for {case_pair}"
                        )

                group_key = (trial.plan.key.partition, trial.plan.key.method_id)
                if trial.plan.key.warmup:
                    _verify_trial_invariants(trial)
                    warmup_by_group[group_key].append(trial)
                else:
                    measured_by_group[group_key].append(trial)

            all_group_keys = sorted(set(measured_by_group) | set(warmup_by_group))
            official_results: list[ev.ProcessedMethodResult] = []
            qual_results: list[QualificationProcessedMethodResult] = []
            breakdowns: list[PopulationBreakdown] = []
            latency_diagnostics: dict[str, tuple[LatencyScopeDiagnostic, ...]] = {}
            confidence_diagnostics: dict[str, ConfidenceDiagnosticSummary] = {}
            display_decimal6: dict[str, dict[str, str | None]] = {}

            for partition, method_id in all_group_keys:
                m_trials = measured_by_group.get((partition, method_id), [])
                w_trials = warmup_by_group.get((partition, method_id), [])
                res_obj, breakdown, lat_diags, conf_diag, disp_map = _reduce_group(
                    partition=partition,
                    method_id=method_id,
                    measured_trials=m_trials,
                    warmup_trials=w_trials,
                    truth_map=truth_map,
                    raw_outcomes_sha256=raw_outcomes_sha256,
                    protocol_fingerprint=protocol_fingerprint,
                    artifacts_root=artifacts_root,
                )
                group_label = f"{partition}:{method_id}"
                if isinstance(res_obj, ev.ProcessedMethodResult):
                    official_results.append(res_obj)
                else:
                    qual_results.append(res_obj)
                breakdowns.append(breakdown)
                latency_diagnostics[group_label] = lat_diags
                confidence_diagnostics[group_label] = conf_diag
                display_decimal6[group_label] = disp_map

            targets = assess_targets(
                human_rating=human_rating, live_latency=live_latency
            )
            bundle = ProcessedEvaluationBundle(
                protocol_fingerprint=protocol_fingerprint,
                raw_outcomes_sha256=raw_outcomes_sha256,
                source_bindings_verified=artifacts_root is not None,
                official_results=tuple(official_results),
                qualification_results=tuple(qual_results),
                breakdowns=tuple(breakdowns),
                latency_diagnostics=latency_diagnostics,
                confidence_diagnostics=confidence_diagnostics,
                targets=targets,
                display_decimal6=display_decimal6,
            )
        except BaseException:
            if reduce_span is not None:
                try:
                    reduce_span.classify_failure(
                        failure_code="EVALUATION_FAILURE", recoverable=False
                    )
                except Exception:
                    pass
            raise

        if reduce_span is not None:
            try:
                code_revs = {t.code_revision for t in trials}
                bundles = {t.executed_source_bundle_sha256 for t in trials}
                bind_kwargs: dict[str, Any] = {"run_id": raw_outcomes_sha256}
                if len(code_revs) == 1:
                    bind_kwargs["code_revision"] = next(iter(code_revs))
                if len(bundles) == 1:
                    bind_kwargs["executed_source_bundle_sha256"] = next(iter(bundles))
                reduce_span.bind(safe_merge_provenance(obs_prov, **bind_kwargs))
                reduce_span.set_fields(
                    reported_failure_count=0, business_reason="REDUCED"
                )
            except Exception:
                pass
        return bundle
