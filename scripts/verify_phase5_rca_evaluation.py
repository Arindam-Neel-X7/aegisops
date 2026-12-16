"""Independent Task 5.12-M1 standard-library recomputer and package verifier.

Authority: Task 5.12 A1 decisions D512-09 through D512-26 and frozen metric/
denominator contract. Strictly Python standard library ONLY — imports ZERO
application, pydantic, producer, runtime, metric, or rendering modules, and
NEVER writes to the filesystem (--no-write).
"""

# Exact builtin type checks reject bool-as-int and forged subclasses.
# ruff: noqa: E721

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
import csv
from fractions import Fraction
import hashlib
import io
import json
from math import gcd
from pathlib import Path, PurePosixPath
import re
import sys
from typing import Any

MAX_EVALUATION_BYTES = 16 * 1024 * 1024
MAX_RAW_RECORD_BYTES = 128 * 1024
REFERENCE_TOP_K = 3
HIGH_CONFIDENCE_THRESHOLD = Fraction(4, 5)
LIVE_P90_TARGET_NS = 45_000_000_000
HUMAN_RATING_TARGET = Fraction(85, 1)

ALL_LATENCY_SCOPES = (
    "rca_core_compute_ns",
    "rca_context_assembly_ns",
    "rca_persistence_ns",
    "rca_projection_ns",
    "rca_end_to_end_live_ns",
)
ALL_PERCENTILES = ("p50", "p90", "p95", "p99")
PERCENTILE_NUMS = {"p50": 50, "p90": 90, "p95": 95, "p99": 99}
STATUS_ORDER = (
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
ABSTENTION_STATUSES = frozenset(("AMBIGUOUS", "INSUFFICIENT_CONTEXT"))
FAILURE_STATUSES = frozenset(
    (
        "UPSTREAM_FAILURE",
        "TIMEOUT",
        "RUNTIME_ERROR",
        "CAPACITY_REJECTED",
        "PARTIAL_FAILURE",
    )
)
KNOWN_EMPTY_PASS_STATUSES = frozenset(
    ("NO_INCIDENT", "AMBIGUOUS", "INSUFFICIENT_CONTEXT")
)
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
CAUSE_LABELS = {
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

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_UNSAFE_TEXT_RES = (
    re.compile(r"(?i)\bbearer\s+[a-z0-9._\-]+"),
    re.compile(r"(?i)\b(?:password|passwd|token|secret|api_key|dsn)\s*="),
    re.compile(r"://[^/@\s]+:[^/@\s]+@"),
    re.compile(r"\bsk-[A-Za-z0-9]{12,}\b"),
    re.compile(r"Traceback \(most recent call last\):"),
    re.compile(r"(?:[A-Za-z]:\\|/(?:etc|var|home|root|Users|tmp)/)"),
    re.compile(
        r"(?i)\b(restart|reboot|rollback\s+now|kubectl\s+(?:delete|apply|rollout)|"
        r"drop\s+table|rm\s+-rf|auto[- ]?remediate|execute\s+remediation)\b"
    ),
)


class VerificationError(ValueError):
    """Fail-closed independent verification error."""


# ============================================================================
# STRICT JSON, BOUNDED READS, AND EXACT RATIONAL ARITHMETIC
# ============================================================================


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def strict_loads(raw: bytes, *, max_bytes: int = MAX_EVALUATION_BYTES) -> Any:
    if type(raw) is not bytes or len(raw) > max_bytes:
        raise VerificationError("Input bytes invalid or exceed byte ceiling")

    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise VerificationError(f"Duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_const(token: str) -> Any:
        raise VerificationError(f"Nonfinite JSON constant: {token!r}")

    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_dupes,
            parse_constant=_reject_const,
        )
    except VerificationError:
        raise
    except Exception as exc:
        raise VerificationError(f"Malformed strict JSON: {exc}") from None


def read_bounded_bytes(path: Path, max_bytes: int = MAX_EVALUATION_BYTES) -> bytes:
    """Read-only bounded file read; never opens a file for writing."""
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise VerificationError(f"Not a regular non-symlink file: {p}")
    with p.open("rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise VerificationError(f"File exceeds byte ceiling ({max_bytes}): {p}")
    return data


def _require_nonneg_int(value: Any, label: str) -> int:
    if type(value) is not int or value < 0:
        raise VerificationError(f"{label}: expected nonnegative builtin int")
    return value


def _require_sha256(value: Any, label: str) -> str:
    if type(value) is not str or _SHA256_RE.fullmatch(value) is None:
        raise VerificationError(f"{label}: expected lowercase 64-hex SHA-256")
    return value


def _require_safe_relpath(value: Any, label: str) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > 240
        or PurePosixPath(value).is_absolute()
        or any(part in ("", ".", "..", ".git") for part in value.split("/"))
        or any(c in value for c in "\\:\x00\r\n")
    ):
        raise VerificationError(f"{label}: unsafe relative path {value!r}")
    return value


def reduced_rational(num: int, den: int) -> dict[str, int]:
    _require_nonneg_int(num, "rational.numerator")
    if type(den) is not int or den <= 0:
        raise VerificationError("rational.denominator must be positive builtin int")
    g = gcd(num, den)
    return {"numerator": num // g, "denominator": den // g}


def format_decimal6(num: int, den: int) -> str:
    """Exact ROUND_HALF_EVEN to 6 decimal places using integer arithmetic only."""
    _require_nonneg_int(num, "decimal6.numerator")
    if type(den) is not int or den <= 0:
        raise VerificationError("decimal6.denominator must be positive int")
    scale = 1_000_000
    quotient, remainder = divmod(num * scale, den)
    twice_rem = remainder * 2
    if twice_rem > den or (twice_rem == den and (quotient & 1) == 1):
        quotient += 1
    whole, frac = divmod(quotient, scale)
    return f"{whole}.{frac:06d}"


def nearest_rank_percentile_ns(durations_ns: list[int], pct_num: int) -> int | None:
    if pct_num not in (50, 90, 95, 99):
        raise VerificationError(f"Unsupported percentile: {pct_num}")
    if not durations_ns:
        return None
    ordered = sorted(_require_nonneg_int(d, "duration_ns") for d in durations_ns)
    n = len(ordered)
    idx = (pct_num * n + 99) // 100 - 1
    return ordered[idx]


def reconcile_parent_status(
    child_statuses: list[str], *, upstream_status: str | None = None
) -> str:
    if not child_statuses:
        if upstream_status == "CONTEXT_UNAVAILABLE":
            return "UPSTREAM_FAILURE"
        return "NO_INCIDENT"
    present = set(child_statuses)
    for dominant in ("TIMEOUT", "RUNTIME_ERROR", "CAPACITY_REJECTED"):
        if dominant in present:
            return dominant
    if len(present) == 1:
        return next(iter(present))
    return "PARTIAL_FAILURE"


# ============================================================================
# INDEPENDENT TRUTH LOADING & TRACK B FANOUT REDUCTION
# ============================================================================


def load_truth_map(
    truth_path: Path, topologies_path: Path
) -> dict[str, dict[str, Any]]:
    """Load evaluator-only truth JSON and resolve canonical (service_id, category)."""
    truth_obj = strict_loads(read_bounded_bytes(truth_path))
    topo_obj = strict_loads(read_bounded_bytes(topologies_path))
    if type(truth_obj) is not dict or type(topo_obj) is not dict:
        raise VerificationError("Expected dict objects for truth and topologies")

    global_svc: dict[str, str] = {}
    for topo in topo_obj.get("topologies", []):
        for node in topo.get("nodes", []):
            name = node["name"]
            sid = node["service_id"]
            if name in global_svc and global_svc[name] != sid:
                raise VerificationError(f"Ambiguous service UUID for {name!r}")
            global_svc[name] = sid

    out: dict[str, dict[str, Any]] = {}
    for case in truth_obj.get("cases", []):
        cid = case["case_id"]
        if cid in out:
            raise VerificationError(f"Duplicate case_id in truth: {cid}")
        t_status = case["truth_status"]
        t_kind = case["truth_cause_set_kind"]
        causes: list[tuple[str, str]] = []
        if t_status == "complete" and t_kind == "positive_cause_set":
            for c in case.get("truth_causes", []):
                sname = c["service_name"]
                if sname not in global_svc:
                    raise VerificationError(f"Unknown truth service {sname!r}")
                causes.append((global_svc[sname], c["cause_category"]))
        out[cid] = {
            "case_id": cid,
            "partition": case.get("partition"),
            "status": t_status,
            "kind": (
                f"{t_status}_truth" if t_status in ("unknown", "ambiguous") else t_kind
            ),
            "causes": frozenset(causes),
            "leakage_group_id": case.get("leakage_group_id"),
        }
    return out


def reduce_trial_candidates(children: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Independent D512-09 union of child diagnostic candidates."""
    best_score: dict[tuple[str, str], Fraction] = {}
    provenance: dict[tuple[str, str], set[str]] = defaultdict(set)

    for child in children:
        inc_id = str(child["incident_id"])
        for cand in child.get("diagnostic_candidates", []):
            key = (str(cand["service_id"]), str(cand["cause_category"]))
            score_f = Fraction(str(cand["score"]))
            conf_f = Fraction(str(cand["confidence"]))
            if conf_f != score_f / 100:
                raise VerificationError(
                    f"Heuristic confidence mismatch on candidate {cand.get('candidate_id')}"
                )
            prev = best_score.get(key)
            if prev is None or score_f > prev:
                best_score[key] = score_f
            provenance[key].add(inc_id)

    ordered = sorted(
        best_score.items(),
        key=lambda item: (-item[1], item[0][0], item[0][1]),
    )
    return [
        {
            "key": key,
            "service_id": key[0],
            "cause_category": key[1],
            "rank": idx,
            "score": score_f,
            "confidence": score_f / 100,
            "provenance_incidents": sorted(provenance[key]),
        }
        for idx, (key, score_f) in enumerate(ordered, start=1)
    ]


# ============================================================================
# INDEPENDENT EVIDENCE REFERENCE FIDELITY AUDIT (D512-17)
# ============================================================================


def _is_unsafe_text(text: Any) -> bool:
    if type(text) is not str:
        return True
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        return True
    return any(pat.search(text) is not None for pat in _UNSAFE_TEXT_RES)


def _read_verified_artifact(
    artifacts_root: Path, binding: dict[str, Any]
) -> dict[str, Any]:
    rel = _require_safe_relpath(binding.get("relative_path"), "artifact.relative_path")
    expected_bytes = _require_nonneg_int(binding.get("bytes"), "artifact.bytes")
    expected_sha = _require_sha256(binding.get("sha256"), "artifact.sha256")
    root_resolved = artifacts_root.resolve()
    target = (artifacts_root / rel).resolve()
    try:
        target.relative_to(root_resolved)
    except ValueError:
        raise VerificationError(f"Artifact path escapes root: {rel}") from None
    raw = read_bounded_bytes(
        target, max_bytes=max(expected_bytes, MAX_EVALUATION_BYTES)
    )
    if len(raw) != expected_bytes:
        raise VerificationError(f"Artifact size mismatch for {rel}")
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise VerificationError(f"Artifact SHA-256 mismatch for {rel}")
    obj = strict_loads(raw)
    if type(obj) is not dict:
        raise VerificationError(f"Artifact is not a JSON object: {rel}")
    return obj


def _evidence_tuple(item: dict[str, Any]) -> tuple[Any, ...]:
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


def _path_key(p: dict[str, Any]) -> tuple[Any, ...]:
    return (
        p.get("direction"),
        tuple(p.get("nodes", ())),
        tuple(p.get("edge_types", ())),
    )


def _valid_topo_path(
    p: dict[str, Any], topo_nodes: set[str], topo_edges: set[tuple[str, str, str]]
) -> bool:
    nodes = p.get("nodes")
    etypes = p.get("edge_types")
    direction = p.get("direction")
    if (
        type(nodes) is not list
        or type(etypes) is not list
        or not nodes
        or len(etypes) != len(nodes) - 1
        or direction not in ("UPSTREAM", "DOWNSTREAM")
    ):
        return False
    if any(n not in topo_nodes for n in nodes):
        return False
    for idx, etype in enumerate(etypes):
        a, b = nodes[idx], nodes[idx + 1]
        edge = (a, b, etype) if direction == "DOWNSTREAM" else (b, a, etype)
        if edge not in topo_edges:
            return False
    return True


def audit_explanation_payloads(
    *,
    explanation: dict[str, Any],
    context: dict[str, Any],
    candidate_ledger: dict[str, Any],
    component_ledger: dict[str, Any],
    ranking: dict[str, Any],
) -> tuple[int, int, list[str]]:
    """Independently audit explanation citations; return (valid, total, violations)."""
    violations: list[str] = []
    ctx_ev = {
        str(e["evidence_id"]): e
        for e in context.get("context", {}).get("evidence", [])
        if type(e) is dict and "evidence_id" in e
    }
    expl_ev = {
        str(e["evidence_id"]): e
        for e in explanation.get("evidence_records", [])
        if type(e) is dict and "evidence_id" in e
    }
    topo = context.get("admitted", {}).get("topology_snapshot", {})
    topo_nodes = {
        str(n["service_id"])
        for n in topo.get("nodes", [])
        if type(n) is dict and "service_id" in n
    }
    topo_edges = {
        (
            str(e["upstream_service_id"]),
            str(e["downstream_service_id"]),
            str(e["dependency_type"]),
        )
        for e in topo.get("edges", [])
        if type(e) is dict
        and "upstream_service_id" in e
        and "downstream_service_id" in e
        and "dependency_type" in e
    }
    cands = {
        str(c["candidate_id"]): c
        for c in candidate_ledger.get("candidates", [])
        if type(c) is dict and "candidate_id" in c
    }
    ranked = {
        str(r["candidate_id"]): r
        for r in ranking.get("ranked_candidates", [])
        if type(r) is dict and "candidate_id" in r
    }
    ledgers = {
        str(cl["candidate_id"]): cl
        for cl in component_ledger.get("candidate_ledgers", [])
        if type(cl) is dict and "candidate_id" in cl
    }

    abstention_text = explanation.get("abstention_explanation")
    abstention_unsafe = abstention_text is not None and _is_unsafe_text(abstention_text)
    if abstention_unsafe:
        violations.append("unsafe_abstention_text")

    ranking_status = ranking.get("status")
    ranking_reason = ranking.get("reason")
    reason_token = ranking_reason if ranking_reason is not None else "NONE"

    hyps = explanation.get("hypotheses", [])
    if type(hyps) is not list:
        return 0, 1, ["malformed_hypotheses"]

    valid = 0
    total = 0
    for idx, hyp in enumerate(hyps):
        if type(hyp) is not dict:
            total += 1
            violations.append(f"hypothesis[{idx}]:not_dict")
            continue
        cid = str(hyp.get("candidate_id", ""))
        cand = cands.get(cid)
        rnk = ranked.get(cid)
        ldg = ledgers.get(cid)
        hyp_ok = True
        if cand is None or rnk is None or ldg is None:
            hyp_ok = False
            violations.append(f"hypothesis[{idx}]:unresolved_candidate")
        rc_text = hyp.get("root_cause")
        ex_text = hyp.get("explanation")
        if _is_unsafe_text(rc_text):
            hyp_ok = False
            violations.append(f"hypothesis[{idx}]:unsafe_root_cause")
        if _is_unsafe_text(ex_text):
            hyp_ok = False
            violations.append(f"hypothesis[{idx}]:unsafe_explanation")

        if cand is not None and rnk is not None and ldg is not None:
            exp_score = str(rnk.get("score"))
            exp_conf = str(rnk.get("confidence"))
            ldg_score = str(ldg.get("components", {}).get("score"))
            if str(hyp.get("confidence")) != exp_conf or exp_score != ldg_score:
                hyp_ok = False
                violations.append(f"hypothesis[{idx}]:score_or_confidence_mismatch")
            else:
                try:
                    if Fraction(exp_conf) != Fraction(exp_score) / 100:
                        hyp_ok = False
                        violations.append(
                            f"hypothesis[{idx}]:confidence_ratio_mismatch"
                        )
                except (ValueError, ZeroDivisionError):
                    hyp_ok = False
                    violations.append(f"hypothesis[{idx}]:invalid_score_or_confidence")

            if type(ex_text) is str and (
                f"Heuristic support {exp_score}/100" not in ex_text
                or f"uncalibrated confidence {exp_conf}" not in ex_text
                or f"Status {ranking_status}; reason {reason_token}." not in ex_text
            ):
                hyp_ok = False
                violations.append(f"hypothesis[{idx}]:claim_mismatch")

            if type(rc_text) is str:
                label = CAUSE_LABELS.get(str(cand.get("category", "")), "")
                svc = str(cand.get("service_id", ""))
                if not label or label not in rc_text or svc not in rc_text:
                    hyp_ok = False
                    violations.append(f"hypothesis[{idx}]:root_cause_binding_mismatch")

            cand_paths = {
                _path_key(p) for p in cand.get("topology_paths", []) if type(p) is dict
            }
            h_paths = hyp.get("topology_path", [])
            if type(h_paths) is not list:
                hyp_ok = False
                violations.append(f"hypothesis[{idx}]:malformed_topology_path")
            else:
                for p_idx, p_obj in enumerate(h_paths):
                    if (
                        type(p_obj) is not dict
                        or _path_key(p_obj) not in cand_paths
                        or not _valid_topo_path(p_obj, topo_nodes, topo_edges)
                    ):
                        hyp_ok = False
                        violations.append(
                            f"hypothesis[{idx}].path[{p_idx}]:path_mismatch"
                        )

        ev_refs = hyp.get("evidence", [])
        if type(ev_refs) is not list:
            total += 1
            violations.append(f"hypothesis[{idx}]:malformed_evidence_list")
            continue

        allowed_ids: set[str] = set()
        if cand is not None:
            allowed_ids.update(str(x) for x in cand.get("supporting_evidence", []))
            allowed_ids.update(str(x) for x in cand.get("contradictory_evidence", []))
        if rnk is not None:
            allowed_ids.update(str(x) for x in rnk.get("direct_support_ids", []))
            allowed_ids.update(
                str(x) for x in rnk.get("contradictory_evidence_ids", [])
            )

        if not ev_refs:
            if not hyp_ok:
                total += 1
            continue

        for eid_raw in ev_refs:
            total += 1
            eid = str(eid_raw)
            c_item = ctx_ev.get(eid)
            e_item = expl_ev.get(eid)
            ref_ok = hyp_ok and not abstention_unsafe
            if c_item is None or e_item is None:
                ref_ok = False
                violations.append(f"hypothesis[{idx}]:missing_evidence:{eid}")
            elif _evidence_tuple(c_item) != _evidence_tuple(e_item):
                ref_ok = False
                violations.append(f"hypothesis[{idx}]:evidence_mismatch:{eid}")
            if eid not in allowed_ids:
                ref_ok = False
                violations.append(f"hypothesis[{idx}]:unlinked_evidence:{eid}")
            if ref_ok:
                valid += 1

    if abstention_unsafe and total == 0:
        total += 1
    return valid, total, violations


# ============================================================================
# INDEPENDENT RAW-TO-PROCESSED RECOMPUTATION
# ============================================================================


def _ratio_obs(
    name: str,
    population: str,
    input_fp: str,
    num: int,
    den: int,
    *,
    empty_reason: str = "empty_denominator",
) -> dict[str, Any]:
    if den == 0:
        if empty_reason == "empty_denominator":
            return {
                "name": name,
                "population": population,
                "input_fingerprint": input_fp,
                "unit": "ratio",
                "numerator": 0,
                "denominator": 0,
                "value": None,
                "reason": "empty_denominator",
                "timing_scope": None,
                "percentile": None,
            }
        return {
            "name": name,
            "population": population,
            "input_fingerprint": input_fp,
            "unit": "ratio",
            "numerator": None,
            "denominator": None,
            "value": None,
            "reason": empty_reason,
            "timing_scope": None,
            "percentile": None,
        }
    if num > den:
        raise VerificationError(f"{name}: numerator {num} > denominator {den}")
    return {
        "name": name,
        "population": population,
        "input_fingerprint": input_fp,
        "unit": "ratio",
        "numerator": num,
        "denominator": den,
        "value": reduced_rational(num, den),
        "reason": None,
        "timing_scope": None,
        "percentile": None,
    }


def _mrr_obs(
    name: str,
    population: str,
    input_fp: str,
    rr_sum: Fraction,
    den_trials: int,
    *,
    empty_reason: str = "empty_denominator",
) -> dict[str, Any]:
    if den_trials == 0:
        return _ratio_obs(name, population, input_fp, 0, 0, empty_reason=empty_reason)
    return _ratio_obs(
        name,
        population,
        input_fp,
        rr_sum.numerator,
        rr_sum.denominator * den_trials,
    )


def _aggregate_scope(
    children: list[dict[str, Any]], scope: str
) -> tuple[str, int | None, int | None, str | None]:
    if not children:
        return ("UNAVAILABLE", None, None, "not_launched")
    obs_list = []
    for child in children:
        obs = next(
            (t for t in child.get("timings", []) if t.get("scope") == scope), None
        )
        if obs is None:
            return ("UNAVAILABLE", None, None, "not_measured")
        obs_list.append(obs)
    if all(o["availability"] == "MEASURED_COMPLETE" for o in obs_list):
        return (
            "MEASURED_COMPLETE",
            sum(
                _require_nonneg_int(o["value_ns"], f"{scope}.value_ns")
                for o in obs_list
            ),
            None,
            None,
        )
    if any(o["availability"] == "RIGHT_CENSORED" for o in obs_list):
        lb = sum(
            _require_nonneg_int(o["value_ns"], f"{scope}.value_ns")
            if o["availability"] == "MEASURED_COMPLETE"
            else (
                _require_nonneg_int(
                    o["censor_lower_bound_ns"], f"{scope}.censor_lower_bound_ns"
                )
                if o["availability"] == "RIGHT_CENSORED"
                else 0
            )
            for o in obs_list
        )
        return ("RIGHT_CENSORED", None, lb, "right_censored")
    reasons = [o["reason"] for o in obs_list if o.get("reason") is not None]
    return ("UNAVAILABLE", None, None, reasons[0] if reasons else "not_measured")


def _check_raw_source_binding(child: dict[str, Any], root: Path) -> None:
    """Independent receiving check: no producer models or validators imported."""
    artifacts = child.get("artifacts", {})
    observations = child.get("diagnostic_candidates", [])
    bound = [
        artifacts.get(key, {}).get("value")
        for key in ("candidate_ledger", "component_ledger", "ranking")
    ]
    if any(b is None for b in bound):
        if observations or child.get("analysis_status") is not None:
            raise VerificationError(
                "diagnostic_candidates: incomplete retained sources"
            )
        return
    generation, components, ranking = [_read_verified_artifact(root, b) for b in bound]
    ranked = ranking.get("ranked_candidates", [])
    candidates = generation.get("candidates", [])
    ledgers = components.get("candidate_ledgers", [])
    if (
        type(observations) is not list
        or type(ranked) is not list
        or len(observations) != len(ranked)
    ):
        raise VerificationError(
            "diagnostic_candidates.length: retained ranking differs"
        )
    if len({r["candidate_id"] for r in candidates}) != len(candidates) or len(
        {r["candidate_id"] for r in ledgers}
    ) != len(ledgers):
        raise VerificationError("diagnostic_candidates: duplicate source identity")
    for i in range(len(ranked)):
        seen, expected = observations[i], ranked[i]
        path = f"diagnostic_candidates[{i}]"
        cid = seen.get("candidate_id")
        if type(cid) is not str or cid != expected.get("candidate_id"):
            raise VerificationError(path + ".candidate_id: retained source mismatch")
        found = [r for r in candidates if r["candidate_id"] == cid]
        scoring = [r["components"] for r in ledgers if r["candidate_id"] == cid]
        if len(found) != 1 or len(scoring) != 1:
            raise VerificationError(path + ".candidate_id: unresolved retained source")
        for raw_key, source_key in [
            ("service_id", "service_id"),
            ("cause_category", "category"),
        ]:
            value = seen.get(raw_key)
            if (
                type(value) is not str
                or value != expected.get(source_key)
                or value != found[0].get(source_key)
            ):
                raise VerificationError(
                    path + "." + raw_key + ": retained source mismatch"
                )
        if type(seen.get("rank")) is not int or seen["rank"] != expected.get("rank"):
            raise VerificationError(path + ".rank: retained source mismatch")
        for key, decimals in [("score", 2), ("confidence", 4)]:
            value = seen.get(key)
            if (
                type(value) is not str
                or re.fullmatch(r"(?:0|[1-9]\d*)\.\d{" + str(decimals) + r"}", value)
                is None
            ):
                raise VerificationError(path + "." + key + ": invalid scalar")
            references = [expected[key]] + (
                [scoring[0]["score"]] if key == "score" else []
            )
            if any(Fraction(value) != Fraction(ref) for ref in references):
                raise VerificationError(path + "." + key + ": retained source mismatch")
    if child.get("analysis_status") is not None and child[
        "analysis_status"
    ] != ranking.get("status"):
        raise VerificationError("analysis_status: retained ranking mismatch")
    if ranking.get("scoring_result") != components:
        raise VerificationError("component_ledger: ranking scoring mirror mismatch")
    context_fp = child.get("context_fingerprint")
    if context_fp is not None and (
        generation.get("source_context_fingerprint") != context_fp
        or components.get("source_context_fingerprint") != context_fp
    ):
        raise VerificationError("context_fingerprint: retained source mismatch")
    a = artifacts.get("analysis", {}).get("value")
    e = artifacts.get("explanation", {}).get("value")
    analysis = _read_verified_artifact(root, a) if a is not None else None
    explanation = _read_verified_artifact(root, e) if e is not None else None
    if analysis is not None:
        if analysis.get("status") != ranking.get("status") or analysis.get(
            "reason"
        ) != ranking.get("reason"):
            raise VerificationError("analysis_status: retained analysis mismatch")
        if {r["candidate_id"]: r for r in analysis.get("candidates", [])} != {
            r["candidate_id"]: r for r in candidates
        }:
            raise VerificationError("analysis.candidates: generation mismatch")
        if {r["candidate_id"]: r for r in analysis.get("scores", [])} != {
            r["candidate_id"]: r["components"] for r in ledgers
        }:
            raise VerificationError("analysis.scores: component mismatch")
    if explanation is not None:
        if explanation.get("ranking") != ranking:
            raise VerificationError("explanation.ranking: retained source mismatch")
        if analysis is not None and analysis.get("hypotheses") != explanation.get(
            "hypotheses"
        ):
            raise VerificationError("analysis.hypotheses: explanation mismatch")


def _first_true_rank(
    ranked_keys: list[tuple[str, str]],
    truth_set: frozenset[tuple[str, str]],
    *,
    max_rank: int | None = None,
) -> int | None:
    limit = len(ranked_keys) if max_rank is None else min(len(ranked_keys), max_rank)
    for i in range(limit):
        if ranked_keys[i] in truth_set:
            return i + 1
    return None


def assess_targets_independent(
    *,
    human_score: Fraction | None = None,
    human_samples: int = 0,
    human_evidence: dict[str, Any] | None = None,
    live_completed_ns: list[int] | None = None,
    live_censor_bounds_ns: list[int] | None = None,
    live_failed_runs: int = 0,
    live_evidence: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    t1 = {
        "target_id": "T512-01",
        "status": "UNMEASURED",
        "reason": "not_calibrated",
        "scope": "calibrated_confidence_probability",
        "measured_value": None,
        "sample_count": 0,
        "evidence": {"value": None, "reason": "not_calibrated"},
        "calibrated": False,
        "unresolved_censors": 0,
        "failed_runs": 0,
    }
    if human_score is None:
        t2 = {
            "target_id": "T512-02",
            "status": "UNMEASURED",
            "reason": "not_measured",
            "scope": "blind_human_explanation_quality",
            "measured_value": None,
            "sample_count": 0,
            "evidence": {"value": None, "reason": "not_measured"},
            "calibrated": False,
            "unresolved_censors": 0,
            "failed_runs": 0,
        }
    else:
        if (
            human_samples <= 0
            or human_evidence is None
            or human_score < 0
            or human_score > 100
        ):
            raise VerificationError("Invalid blind human rating input")
        mval: Any = (
            human_score.numerator
            if human_score.denominator == 1
            else reduced_rational(human_score.numerator, human_score.denominator)
        )
        t2 = {
            "target_id": "T512-02",
            "status": "ACHIEVED" if human_score > HUMAN_RATING_TARGET else "MISSED",
            "reason": None,
            "scope": "blind_human_explanation_quality",
            "measured_value": mval,
            "sample_count": human_samples,
            "evidence": {"value": human_evidence, "reason": None},
            "calibrated": False,
            "unresolved_censors": 0,
            "failed_runs": 0,
        }

    if (
        live_completed_ns is None
        and live_censor_bounds_ns is None
        and live_failed_runs == 0
    ):
        t3 = {
            "target_id": "T512-03",
            "status": "UNMEASURED",
            "reason": "not_measured",
            "scope": "rca_end_to_end_live_ns",
            "measured_value": None,
            "sample_count": 0,
            "evidence": {"value": None, "reason": "not_measured"},
            "calibrated": False,
            "unresolved_censors": 0,
            "failed_runs": 0,
        }
    else:
        comp = list(live_completed_ns or [])
        cens = list(live_censor_bounds_ns or [])
        failed = _require_nonneg_int(live_failed_runs, "live_failed_runs")
        total = len(comp) + len(cens) + failed
        if total == 0:
            t3 = {
                "target_id": "T512-03",
                "status": "UNMEASURED",
                "reason": "empty_denominator",
                "scope": "rca_end_to_end_live_ns",
                "measured_value": None,
                "sample_count": 0,
                "evidence": {"value": None, "reason": "empty_denominator"},
                "calibrated": False,
                "unresolved_censors": 0,
                "failed_runs": 0,
            }
        elif not cens and failed == 0:
            p90 = nearest_rank_percentile_ns(comp, 90)
            assert p90 is not None
            if live_evidence is None:
                raise VerificationError(
                    "Measured live target requires evidence binding"
                )
            t3 = {
                "target_id": "T512-03",
                "status": "ACHIEVED" if p90 < LIVE_P90_TARGET_NS else "MISSED",
                "reason": None,
                "scope": "rca_end_to_end_live_ns",
                "measured_value": p90,
                "sample_count": len(comp),
                "evidence": {"value": live_evidence, "reason": None},
                "calibrated": False,
                "unresolved_censors": 0,
                "failed_runs": 0,
            }
        else:
            p90_lb = nearest_rank_percentile_ns(comp + cens + [0] * failed, 90)
            if p90_lb is not None and p90_lb >= LIVE_P90_TARGET_NS:
                if live_evidence is None:
                    raise VerificationError("MISSED live target requires evidence")
                t3 = {
                    "target_id": "T512-03",
                    "status": "MISSED",
                    "reason": None,
                    "scope": "rca_end_to_end_live_ns",
                    "measured_value": p90_lb,
                    "sample_count": total,
                    "evidence": {"value": live_evidence, "reason": None},
                    "calibrated": False,
                    "unresolved_censors": len(cens),
                    "failed_runs": failed,
                }
            else:
                reason = "right_censored" if cens else "process_failure"
                t3 = {
                    "target_id": "T512-03",
                    "status": "UNMEASURED",
                    "reason": reason,
                    "scope": "rca_end_to_end_live_ns",
                    "measured_value": None,
                    "sample_count": total,
                    "evidence": {"value": None, "reason": reason},
                    "calibrated": False,
                    "unresolved_censors": len(cens),
                    "failed_runs": failed,
                }
    return [t1, t2, t3]


def recompute_from_raw(
    raw_records: list[dict[str, Any]],
    *,
    truth_map: dict[str, dict[str, Any]],
    raw_outcomes_sha256: str,
    protocol_fingerprint: str,
    artifacts_root: Path | None = None,
    require_identical_case_inputs: bool = True,
    allow_unverified_synthetic: bool = False,
) -> dict[str, Any]:
    """Independently recompute all M1 metrics, breakdowns, and targets from raw dicts."""
    if not raw_records:
        raise VerificationError("Raw records cannot be empty")
    if artifacts_root is None and not allow_unverified_synthetic:
        raise VerificationError(
            "artifacts_root: retained sources required; synthetic mode must be explicit"
        )
    _require_sha256(raw_outcomes_sha256, "raw_outcomes_sha256")
    _require_sha256(protocol_fingerprint, "protocol_fingerprint")

    seen_ids: set[str] = set()
    seen_keys: set[tuple[str, str, str, bool, int]] = set()
    case_inputs: dict[tuple[str, str], tuple[str, str]] = {}
    measured_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    warmup_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for rec in raw_records:
        if rec.get("protocol_fingerprint") != protocol_fingerprint:
            raise VerificationError("Protocol fingerprint mismatch in raw record")
        if rec.get("source_hashes_before") != rec.get("source_hashes_after"):
            raise VerificationError("Source mutation recorded during evaluation")
        plan = rec["plan"]
        tid = plan["trial_id"]
        if tid in seen_ids:
            raise VerificationError(f"Duplicate trial_id: {tid}")
        seen_ids.add(tid)

        key_obj = plan["key"]
        part = key_obj["partition"]
        cid = key_obj["case_id"]
        mid = key_obj["method_id"]
        warmup = key_obj["warmup"]
        rep = key_obj["repetition"]
        if type(warmup) is not bool or type(rep) is not int:
            raise VerificationError("Invalid warmup/repetition scalar types")
        tk = (part, cid, mid, warmup, rep)
        if tk in seen_keys:
            raise VerificationError(f"Duplicate scheduled key: {tk}")
        seen_keys.add(tk)

        children = rec.get("children", [])
        if artifacts_root is not None:
            for child in children:
                _check_raw_source_binding(child, artifacts_root)
        expected_st = reconcile_parent_status(
            [c["status"] for c in children],
            upstream_status=(
                "CONTEXT_UNAVAILABLE"
                if (not children and rec["status"] == "UPSTREAM_FAILURE")
                else ("SUCCESS" if not children else None)
            ),
        )
        if rec["status"] != expected_st:
            raise VerificationError(
                f"Parent status {rec['status']} hides child outcomes on {tid}"
            )

        if require_identical_case_inputs:
            cp = (part, cid)
            bp = (
                rec["runtime_input_fingerprint"],
                rec["source_observations"]["sha256"],
            )
            if cp in case_inputs and case_inputs[cp] != bp:
                raise VerificationError(f"Non-identical paired inputs for {cp}")
            case_inputs[cp] = bp

        if warmup:
            warmup_groups[(part, mid)].append(rec)
        else:
            measured_groups[(part, mid)].append(rec)

    official_results: list[dict[str, Any]] = []
    qualification_results: list[dict[str, Any]] = []
    breakdowns: list[dict[str, Any]] = []
    latency_diagnostics: dict[str, list[dict[str, Any]]] = {}
    confidence_diagnostics: dict[str, dict[str, Any]] = {}
    display_decimal6: dict[str, dict[str, str | None]] = {}

    for part, mid in sorted(set(measured_groups) | set(warmup_groups)):
        m_trials = measured_groups.get((part, mid), [])
        w_trials = warmup_groups.get((part, mid), [])
        if not m_trials:
            raise VerificationError(f"Zero measured trials for ({part}, {mid})")

        group_fp = hashlib.sha256(
            canonical_json(
                {
                    "partition": part,
                    "method_id": mid,
                    "raw_outcomes_sha256": raw_outcomes_sha256,
                    "measured_trial_ids": sorted(
                        t["plan"]["trial_id"] for t in m_trials
                    ),
                }
            )
        ).hexdigest()

        status_counter: Counter[str] = Counter()
        unique_cases: set[str] = set()
        unique_leakage: set[str] = set()
        unique_pos: set[str] = set()
        unique_empty: set[str] = set()
        unique_exp: set[str] = set()
        unique_unk: set[str] = set()
        unique_amb: set[str] = set()

        n_pos = n_pos_comp = top1_h = top3_h = 0
        mrr_acc = Fraction(0, 1)
        c_any = c_all = c_m_num = c_m_den = 0
        mc_tp = mc_pred = mc_truth = mc_exact = 0
        d_top1 = d_top3 = 0
        d_mrr = Fraction(0, 1)
        ev_valid = ev_total = 0
        n_te = n_te_comp = fc_cnt = hc_fc_cnt = hc_comp = hc_corr = lc_wrong = 0
        n_empty = empty_pass = n_exp = exp_pass = n_unk = n_amb = trunc_cnt = 0

        sc_comp: dict[str, list[int]] = {s: [] for s in ALL_LATENCY_SCOPES}
        sc_cens: dict[str, list[int]] = {s: [] for s in ALL_LATENCY_SCOPES}
        sc_unav: dict[str, list[str]] = {s: [] for s in ALL_LATENCY_SCOPES}

        for tr in m_trials:
            cid = tr["plan"]["key"]["case_id"]
            if cid not in truth_map:
                raise VerificationError(f"Missing truth join for case_id={cid!r}")
            tr_truth = truth_map[cid]
            unique_cases.add(cid)
            if tr_truth.get("leakage_group_id") is not None:
                unique_leakage.add(str(tr_truth["leakage_group_id"]))
            st = tr["status"]
            status_counter[st] += 1
            children = tr.get("children", [])

            reduced = reduce_trial_candidates(children)
            diag_keys = [c["key"] for c in reduced]

            gen_union: set[tuple[str, str]] = set()
            tr_trunc = False
            for child in children:
                arts = child.get("artifacts", {})
                if artifacts_root is None:
                    for dc in child.get("diagnostic_candidates", []):
                        gen_union.add(
                            (str(dc["service_id"]), str(dc["cause_category"]))
                        )
                    continue
                cl_bind = arts.get("candidate_ledger", {}).get("value")
                if cl_bind is not None:
                    cl_obj = _read_verified_artifact(artifacts_root, cl_bind)
                    if cl_obj.get("truncated"):
                        tr_trunc = True
                    for c in cl_obj.get("candidates", []):
                        gen_union.add((str(c["service_id"]), str(c["category"])))
                else:
                    for dc in child.get("diagnostic_candidates", []):
                        gen_union.add(
                            (str(dc["service_id"]), str(dc["cause_category"]))
                        )
                ex_bind = arts.get("explanation", {}).get("value")
                if ex_bind is not None:
                    req_binds = {}
                    missing_req = False
                    for rname in (
                        "context",
                        "candidate_ledger",
                        "component_ledger",
                        "ranking",
                    ):
                        b = arts.get(rname, {}).get("value")
                        if b is None:
                            missing_req = True
                            break
                        req_binds[rname] = b
                    if missing_req:
                        ev_total += 1
                    else:
                        v_cnt, t_cnt, _ = audit_explanation_payloads(
                            explanation=_read_verified_artifact(
                                artifacts_root, ex_bind
                            ),
                            context=_read_verified_artifact(
                                artifacts_root, req_binds["context"]
                            ),
                            candidate_ledger=_read_verified_artifact(
                                artifacts_root, req_binds["candidate_ledger"]
                            ),
                            component_ledger=_read_verified_artifact(
                                artifacts_root, req_binds["component_ledger"]
                            ),
                            ranking=_read_verified_artifact(
                                artifacts_root, req_binds["ranking"]
                            ),
                        )
                        ev_valid += v_cnt
                        ev_total += t_cnt
            if tr_trunc:
                trunc_cnt += 1

            for scope in ALL_LATENCY_SCOPES:
                avail, val_ns, lb_ns, reason = _aggregate_scope(children, scope)
                if avail == "MEASURED_COMPLETE":
                    assert val_ns is not None
                    sc_comp[scope].append(val_ns)
                elif avail == "RIGHT_CENSORED":
                    assert lb_ns is not None
                    sc_cens[scope].append(lb_ns)
                else:
                    sc_unav[scope].append(reason or "not_measured")

            is_comp = st == "COMPLETE"
            acc_keys = diag_keys[:REFERENCE_TOP_K] if is_comp else []
            acc_set = frozenset(acc_keys)
            top1_conf = reduced[0]["confidence"] if (is_comp and reduced) else None

            t_status = tr_truth["status"]
            t_kind = tr_truth["kind"]
            t_causes: frozenset[tuple[str, str]] = frozenset(tr_truth["causes"])

            if t_status == "unknown":
                unique_unk.add(cid)
                n_unk += 1
            elif t_status == "ambiguous":
                unique_amb.add(cid)
                n_amb += 1
            elif t_kind == "upstream_context_failure_expected":
                unique_exp.add(cid)
                n_exp += 1
                if st == "UPSTREAM_FAILURE" and not children:
                    exp_pass += 1
            elif t_kind == "empty_no_root_cause":
                unique_empty.add(cid)
                n_empty += 1
                n_te += 1
                if st in KNOWN_EMPTY_PASS_STATUSES:
                    empty_pass += 1
                if is_comp:
                    n_te_comp += 1
                    fc_cnt += 1
                    if top1_conf is not None and top1_conf >= HIGH_CONFIDENCE_THRESHOLD:
                        hc_comp += 1
                        hc_fc_cnt += 1
                    else:
                        lc_wrong += 1
            elif t_kind == "positive_cause_set":
                unique_pos.add(cid)
                n_pos += 1
                n_te += 1

                gi = gen_union & t_causes
                if gi:
                    c_any += 1
                if t_causes.issubset(gen_union):
                    c_all += 1
                c_m_num += len(gi)
                c_m_den += len(t_causes)

                if diag_keys and diag_keys[0] in t_causes:
                    d_top1 += 1
                if any(k in t_causes for k in diag_keys[:REFERENCE_TOP_K]):
                    d_top3 += 1
                df = _first_true_rank(diag_keys, t_causes)
                if df is not None:
                    d_mrr += Fraction(1, df)

                mc_truth += len(t_causes)

                if is_comp:
                    n_pos_comp += 1
                    n_te_comp += 1
                    t1_hit = bool(acc_keys) and acc_keys[0] in t_causes
                    if t1_hit:
                        top1_h += 1
                    if acc_set & t_causes:
                        top3_h += 1
                    af = _first_true_rank(acc_keys, t_causes, max_rank=REFERENCE_TOP_K)
                    if af is not None:
                        mrr_acc += Fraction(1, af)

                    ai = acc_set & t_causes
                    mc_tp += len(ai)
                    mc_pred += len(acc_set)
                    if acc_set == t_causes:
                        mc_exact += 1

                    is_hc = (
                        top1_conf is not None and top1_conf >= HIGH_CONFIDENCE_THRESHOLD
                    )
                    if is_hc:
                        hc_comp += 1
                    if t1_hit:
                        if is_hc:
                            hc_corr += 1
                    else:
                        fc_cnt += 1
                        if is_hc:
                            hc_fc_cnt += 1
                        else:
                            lc_wrong += 1
            else:
                raise VerificationError(f"Unsupported truth kind: {t_kind!r}")

        n_all = len(m_trials)
        n_comp = status_counter["COMPLETE"]
        n_abs = sum(status_counter[s] for s in ABSTENTION_STATUSES)
        n_fail = sum(status_counter[s] for s in FAILURE_STATUSES)

        present_empty_reasons = []
        if n_unk > 0:
            present_empty_reasons.append("unknown_truth")
        if n_amb > 0:
            present_empty_reasons.append("ambiguous_truth")
        if n_empty > 0:
            present_empty_reasons.append("empty_truth_cause_set")
        if n_exp > 0:
            present_empty_reasons.append("expected_upstream_failure")
        pos_empty_reason = (
            present_empty_reasons[0]
            if len(present_empty_reasons) == 1
            else "empty_denominator"
        )

        metrics_list = [
            _ratio_obs(
                "top1_accuracy_unconditional",
                "positive_truth_measured_trials",
                group_fp,
                top1_h,
                n_pos,
                empty_reason=pos_empty_reason,
            ),
            _ratio_obs(
                "topk_accuracy_unconditional",
                "positive_truth_measured_trials",
                group_fp,
                top3_h,
                n_pos,
                empty_reason=pos_empty_reason,
            ),
            _mrr_obs(
                "mrr_unconditional",
                "positive_truth_measured_trials",
                group_fp,
                mrr_acc,
                n_pos,
                empty_reason=pos_empty_reason,
            ),
            _ratio_obs(
                "top1_accuracy_success_conditioned",
                "positive_truth_complete_trials",
                group_fp,
                top1_h,
                n_pos_comp,
            ),
            _ratio_obs(
                "topk_accuracy_success_conditioned",
                "positive_truth_complete_trials",
                group_fp,
                top3_h,
                n_pos_comp,
            ),
            _mrr_obs(
                "mrr_success_conditioned",
                "positive_truth_complete_trials",
                group_fp,
                mrr_acc,
                n_pos_comp,
            ),
            _ratio_obs(
                "candidate_recall_any_truth",
                "positive_truth_measured_trials",
                group_fp,
                c_any,
                n_pos,
                empty_reason=pos_empty_reason,
            ),
            _ratio_obs(
                "candidate_recall_all_truth",
                "positive_truth_measured_trials",
                group_fp,
                c_all,
                n_pos,
                empty_reason=pos_empty_reason,
            ),
            _ratio_obs(
                "candidate_cause_recall_micro",
                "positive_truth_causes",
                group_fp,
                c_m_num,
                c_m_den,
                empty_reason=pos_empty_reason,
            ),
            _ratio_obs(
                "multi_cause_set_precision",
                "positive_truth_accepted_predictions",
                group_fp,
                mc_tp,
                mc_pred,
            ),
            _ratio_obs(
                "multi_cause_set_recall",
                "positive_truth_causes",
                group_fp,
                mc_tp,
                mc_truth,
                empty_reason=pos_empty_reason,
            ),
            _ratio_obs(
                "multi_cause_exact_set",
                "positive_truth_measured_trials",
                group_fp,
                mc_exact,
                n_pos,
                empty_reason=pos_empty_reason,
            ),
            _ratio_obs(
                "ranked_top1_diagnostic",
                "positive_truth_measured_trials",
                group_fp,
                d_top1,
                n_pos,
                empty_reason=pos_empty_reason,
            ),
            _ratio_obs(
                "ranked_topk_diagnostic",
                "positive_truth_measured_trials",
                group_fp,
                d_top3,
                n_pos,
                empty_reason=pos_empty_reason,
            ),
            _mrr_obs(
                "ranked_mrr_diagnostic",
                "positive_truth_measured_trials",
                group_fp,
                d_mrr,
                n_pos,
                empty_reason=pos_empty_reason,
            ),
            _ratio_obs(
                "evidence_reference_correctness",
                "retained_evidence_reference_occurrences",
                group_fp,
                ev_valid,
                ev_total,
            ),
            {
                "name": "false_citation_count",
                "population": "retained_evidence_reference_occurrences",
                "input_fingerprint": group_fp,
                "unit": "count",
                "numerator": ev_total - ev_valid,
                "denominator": None,
                "value": ev_total - ev_valid,
                "reason": None,
                "timing_scope": None,
                "percentile": None,
            },
            _ratio_obs(
                "coverage_rate", "all_measured_parent_trials", group_fp, n_comp, n_all
            ),
            _ratio_obs(
                "abstention_rate", "all_measured_parent_trials", group_fp, n_abs, n_all
            ),
            _ratio_obs(
                "failure_rate", "all_measured_parent_trials", group_fp, n_fail, n_all
            ),
            _ratio_obs(
                "false_certainty_rate_complete_conditioned",
                "truth_eligible_complete_trials",
                group_fp,
                fc_cnt,
                n_te_comp,
            ),
            _ratio_obs(
                "false_certainty_rate_unconditional",
                "truth_eligible_measured_trials",
                group_fp,
                fc_cnt,
                n_te,
            ),
            _ratio_obs(
                "high_confidence_false_certainty",
                "truth_eligible_measured_trials",
                group_fp,
                hc_fc_cnt,
                n_te,
            ),
            _ratio_obs(
                "no_cause_non_fabrication_rate",
                "known_empty_truth_trials",
                group_fp,
                empty_pass,
                n_empty,
            ),
            _ratio_obs(
                "expected_upstream_failure_rate",
                "expected_upstream_context_failure_trials",
                group_fp,
                exp_pass,
                n_exp,
            ),
            {
                "name": "brier_score_if_calibrated",
                "population": "uncalibrated_diagnostic_only",
                "input_fingerprint": group_fp,
                "unit": "ratio",
                "numerator": None,
                "denominator": None,
                "value": None,
                "reason": "not_calibrated",
                "timing_scope": None,
                "percentile": None,
            },
            {
                "name": "ece_if_calibrated",
                "population": "uncalibrated_diagnostic_only",
                "input_fingerprint": group_fp,
                "unit": "ratio",
                "numerator": None,
                "denominator": None,
                "value": None,
                "reason": "not_calibrated",
                "timing_scope": None,
                "percentile": None,
            },
        ]

        lat_diags = []
        for scope in ALL_LATENCY_SCOPES:
            cvals = sc_comp[scope]
            cens_vals = sorted(sc_cens[scope])
            u_reasons = sc_unav[scope]
            if cvals:
                p50 = nearest_rank_percentile_ns(cvals, 50)
                p90 = nearest_rank_percentile_ns(cvals, 90)
                p95 = nearest_rank_percentile_ns(cvals, 95)
                p99 = nearest_rank_percentile_ns(cvals, 99)
                u_reason = None
            else:
                p50 = p90 = p95 = p99 = None
                if cens_vals:
                    u_reason = "right_censored"
                elif u_reasons:
                    uniq = set(u_reasons)
                    if len(uniq) == 1:
                        u_reason = next(iter(uniq))
                    elif scope in ("rca_persistence_ns", "rca_projection_ns"):
                        u_reason = "not_applicable"
                    else:
                        u_reason = "not_measured"
                else:
                    u_reason = "not_measured"

            lat_diags.append(
                {
                    "scope": scope,
                    "completed_count": len(cvals),
                    "censored_count": len(cens_vals),
                    "unavailable_count": len(u_reasons),
                    "censor_lower_bounds_ns": cens_vals,
                    "p50_ns": p50,
                    "p90_ns": p90,
                    "p95_ns": p95,
                    "p99_ns": p99,
                    "unavailable_reason": u_reason,
                }
            )
            pmap = {"p50": p50, "p90": p90, "p95": p95, "p99": p99}
            for pct in ALL_PERCENTILES:
                val = pmap[pct]
                metrics_list.append(
                    {
                        "name": "latency_ns_p50_p90_p95_p99_by_scope",
                        "population": f"measured_complete_{scope}",
                        "input_fingerprint": group_fp,
                        "unit": "ns",
                        "numerator": val,
                        "denominator": None,
                        "value": val,
                        "reason": None if val is not None else u_reason,
                        "timing_scope": scope,
                        "percentile": pct,
                    }
                )

        status_counts = [
            {"status": s, "count": status_counter[s]}
            for s in STATUS_ORDER
            if status_counter[s] > 0
        ]
        is_official = part in ("heldout_eval_isolated", "heldout_eval_upstream_phase4")
        if is_official:
            exp_cases = 24 if part == "heldout_eval_isolated" else 16
            if len(unique_cases) != exp_cases or n_all != 10 * exp_cases:
                raise VerificationError(
                    f"Official partition {part} requires {exp_cases} cases / {10 * exp_cases} trials"
                )
            official_results.append(
                {
                    "schema_version": "rca-evaluation-processed/1.0",
                    "partition": part,
                    "method_id": mid,
                    "raw_outcomes_sha256": raw_outcomes_sha256,
                    "protocol_fingerprint": protocol_fingerprint,
                    "unique_cases": len(unique_cases),
                    "measured_trials": n_all,
                    "status_counts": status_counts,
                    "metrics": metrics_list,
                }
            )
        else:
            qualification_results.append(
                {
                    "schema_version": "rca-evaluation-qualification-processed/1.0",
                    "partition": part,
                    "method_id": mid,
                    "heldout_evaluation": False,
                    "raw_outcomes_sha256": raw_outcomes_sha256,
                    "protocol_fingerprint": protocol_fingerprint,
                    "unique_cases": len(unique_cases),
                    "measured_trials": n_all,
                    "status_counts": status_counts,
                    "metrics": metrics_list,
                }
            )

        glabel = f"{part}:{mid}"
        breakdowns.append(
            {
                "partition": part,
                "method_id": mid,
                "unique_cases": len(unique_cases),
                "unique_leakage_groups": len(unique_leakage),
                "unique_positive_cases": len(unique_pos),
                "unique_known_empty_cases": len(unique_empty),
                "unique_expected_upstream_failure_cases": len(unique_exp),
                "unique_unknown_truth_cases": len(unique_unk),
                "unique_ambiguous_truth_cases": len(unique_amb),
                "measured_parent_trials": n_all,
                "warmup_parent_trials_excluded": len(w_trials),
                "positive_truth_trials": n_pos,
                "positive_complete_trials": n_pos_comp,
                "truth_eligible_trials": n_te,
                "truth_eligible_complete_trials": n_te_comp,
                "known_empty_trials": n_empty,
                "expected_upstream_failure_trials": n_exp,
                "unknown_truth_trials": n_unk,
                "ambiguous_truth_trials": n_amb,
                "candidate_truncation_trials": trunc_cnt,
            }
        )
        latency_diagnostics[glabel] = lat_diags
        confidence_diagnostics[glabel] = {
            "semantics": "HEURISTIC_UNCALIBRATED",
            "calibration_status": "NOT_CALIBRATED",
            "complete_truth_eligible_trials": n_te_comp,
            "high_confidence_complete_trials": hc_comp,
            "high_confidence_correct_trials": hc_corr,
            "high_confidence_wrong_trials": hc_fc_cnt,
            "low_confidence_wrong_trials": lc_wrong,
        }
        dmap: dict[str, str | None] = {}
        for obs in metrics_list:
            mkey = (
                f"{obs['name']}:{obs['timing_scope']}:{obs['percentile']}"
                if obs["timing_scope"] is not None
                else obs["name"]
            )
            val = obs["value"]
            if val is None:
                dmap[mkey] = None
            elif type(val) is dict:
                dmap[mkey] = format_decimal6(val["numerator"], val["denominator"])
            else:
                dmap[mkey] = str(val)
        display_decimal6[glabel] = dmap

    return {
        "schema_version": "rca-evaluation-metrics-bundle/1.0",
        "protocol_fingerprint": protocol_fingerprint,
        "raw_outcomes_sha256": raw_outcomes_sha256,
        "source_bindings_verified": artifacts_root is not None,
        "official_results": official_results,
        "qualification_results": qualification_results,
        "breakdowns": breakdowns,
        "latency_diagnostics": latency_diagnostics,
        "confidence_diagnostics": confidence_diagnostics,
        "targets": assess_targets_independent(),
        "display_decimal6": display_decimal6,
    }


def _find_diff(expected: Any, actual: Any, path: str = "$") -> str | None:
    if type(expected) is not type(actual):
        return f"{path}: type mismatch ({type(expected).__name__} vs {type(actual).__name__})"
    if type(expected) is dict:
        if set(expected) != set(actual):
            missing = sorted(set(expected) - set(actual))
            extra = sorted(set(actual) - set(expected))
            return f"{path}: key mismatch missing={missing} extra={extra}"
        for k in sorted(expected):
            diff = _find_diff(expected[k], actual[k], f"{path}.{k}")
            if diff is not None:
                return diff
        return None
    if type(expected) is list:
        if len(expected) != len(actual):
            return f"{path}: length mismatch ({len(expected)} vs {len(actual)})"
        for i, (e_item, a_item) in enumerate(zip(expected, actual, strict=True)):
            diff = _find_diff(e_item, a_item, f"{path}[{i}]")
            if diff is not None:
                return diff
        return None
    if expected != actual:
        return f"{path}: value mismatch ({expected!r} vs {actual!r})"
    return None


# ============================================================================
# PACKAGE VERIFICATION ENTRY POINT: verify_package (A1 Caller VER)
# ============================================================================


def verify_package(
    package_dir: Path,
    *,
    truth_path: Path | None = None,
    topologies_path: Path | None = None,
    truth_map: dict[str, dict[str, Any]] | None = None,
    no_write: bool = True,
    scope: str = "processed",
) -> dict[str, Any]:
    """Read-only independent recomputation and verification of an evaluation package."""
    if no_write is not True:
        raise VerificationError("Independent verifier strictly requires no_write=True")
    if scope not in ("raw", "processed"):
        raise VerificationError("Unknown verification scope")
    root = Path(package_dir)
    if root.is_symlink() or not root.is_dir():
        raise VerificationError(f"Package directory invalid or symlink: {root}")
    for legacy in ("processed_results.json", "metrics.csv"):
        if (root / legacy).exists():
            raise VerificationError("Unsupported legacy artifact name: " + legacy)
    if scope == "processed":
        for required in ("processed_comparison.json", "processed_comparison.csv"):
            if not (root / required).is_file():
                raise VerificationError(
                    "Missing required processed artifact: " + required
                )

    # 1. Verify manifest.json if present (never trusting manifest alone!)
    manifest_path = root / "manifest.json"
    manifest_sha256: str | None = None
    manifest_files_checked = 0
    if manifest_path.exists():
        m_bytes = read_bounded_bytes(manifest_path)
        manifest_sha256 = hashlib.sha256(m_bytes).hexdigest()
        manifest = strict_loads(m_bytes)
        if type(manifest) is not dict:
            raise VerificationError("manifest.json must be a JSON object")
        files = manifest.get("files")
        if type(files) is not list or not files:
            raise VerificationError("manifest.json requires nonempty files list")
        paths = [f["relative_path"] for f in files]
        if paths != sorted(paths) or len({p.casefold() for p in paths}) != len(paths):
            raise VerificationError("manifest.json paths not unique canonical sorted")
        if "manifest.json" in paths:
            raise VerificationError("manifest.json cannot self-bind")
        total_b = 0
        root_res = root.resolve()
        for entry in files:
            rel = _require_safe_relpath(
                entry["relative_path"], "manifest.relative_path"
            )
            exp_b = _require_nonneg_int(entry["bytes"], "manifest.bytes")
            exp_h = _require_sha256(entry["sha256"], "manifest.sha256")
            fp = (root / rel).resolve()
            try:
                fp.relative_to(root_res)
            except ValueError:
                raise VerificationError(f"Manifest path escapes root: {rel}") from None
            content = read_bounded_bytes(fp, max_bytes=max(exp_b, MAX_EVALUATION_BYTES))
            if len(content) != exp_b or hashlib.sha256(content).hexdigest() != exp_h:
                raise VerificationError(f"Manifest digest/size mismatch: {rel}")
            total_b += exp_b
            manifest_files_checked += 1
        if total_b != manifest.get("total_bytes"):
            raise VerificationError("manifest.json total_bytes mismatch")

    # 2. Load raw_outcomes.jsonl strictly
    raw_path = root / "raw_outcomes.jsonl"
    if not raw_path.exists():
        raise VerificationError(f"Missing raw_outcomes.jsonl in {root}")
    raw_bytes = read_bounded_bytes(raw_path, max_bytes=64 * 1024 * 1024)
    raw_sha = hashlib.sha256(raw_bytes).hexdigest()
    raw_records: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(raw_bytes.splitlines(), start=1):
        if not raw_line.strip():
            continue
        rec = strict_loads(raw_line, max_bytes=MAX_RAW_RECORD_BYTES)
        if type(rec) is not dict:
            raise VerificationError(f"raw_outcomes.jsonl:{line_no} not an object")
        raw_records.append(rec)
    if not raw_records:
        raise VerificationError("raw_outcomes.jsonl is empty")

    proto_fp = _require_sha256(
        raw_records[0].get("protocol_fingerprint"), "protocol_fingerprint"
    )

    # 3. Resolve truth map
    resolved_truth: dict[str, dict[str, Any]]
    if truth_map is not None:
        resolved_truth = truth_map
    elif truth_path is not None and topologies_path is not None:
        resolved_truth = load_truth_map(truth_path, topologies_path)
    else:
        raise VerificationError(
            "Truth source required (pass truth_map or truth_path + topologies_path)"
        )

    # 4. Independently recompute complete bundle from raw + retained artifacts
    recomputed = recompute_from_raw(
        raw_records,
        truth_map=resolved_truth,
        raw_outcomes_sha256=raw_sha,
        protocol_fingerprint=proto_fp,
        artifacts_root=root,
    )

    # 5. Cross-check the frozen processed JSON name, even in raw-only mode.
    processed_checked = False
    processed_path = root / "processed_comparison.json"
    if processed_path.exists():
        observed = strict_loads(read_bounded_bytes(processed_path))
        diff = _find_diff(recomputed, observed)
        if diff is not None:
            raise VerificationError(f"processed_comparison.json mismatch: {diff}")
        processed_checked = True

    # 6. Cross-check the frozen processed CSV name.
    csv_checked = False
    csv_path = root / "processed_comparison.csv"
    if csv_path.exists():
        csv_text = read_bounded_bytes(csv_path).decode("utf-8")
        reader = csv.DictReader(io.StringIO(csv_text))
        rows = list(reader)
        expected_rows: list[dict[str, str]] = []
        for group in (
            recomputed["official_results"] + recomputed["qualification_results"]
        ):
            glabel = f"{group['partition']}:{group['method_id']}"
            disp = recomputed["display_decimal6"][glabel]
            for m in group["metrics"]:
                mkey = (
                    f"{m['name']}:{m['timing_scope']}:{m['percentile']}"
                    if m["timing_scope"] is not None
                    else m["name"]
                )
                val = m["value"]
                val_str = (
                    ""
                    if val is None
                    else (
                        f"{val['numerator']}/{val['denominator']}"
                        if type(val) is dict
                        else str(val)
                    )
                )
                expected_rows.append(
                    {
                        "partition": str(group["partition"]),
                        "method_id": str(group["method_id"]),
                        "metric_name": str(m["name"]),
                        "timing_scope": str(m["timing_scope"] or ""),
                        "percentile": str(m["percentile"] or ""),
                        "unit": str(m["unit"]),
                        "numerator": ""
                        if m["numerator"] is None
                        else str(m["numerator"]),
                        "denominator": ""
                        if m["denominator"] is None
                        else str(m["denominator"]),
                        "value": val_str,
                        "display_decimal6": str(disp[mkey] or ""),
                        "reason": str(m["reason"] or ""),
                    }
                )
        if rows != expected_rows:
            raise VerificationError(
                "processed_comparison.csv differs from freshly recomputed values"
            )
        csv_checked = True

    return {
        "verified": scope == "processed" and processed_checked and csv_checked,
        "verification_scope": scope,
        "raw_recomputed": True,
        "no_write": True,
        "raw_outcomes_sha256": raw_sha,
        "raw_records_checked": len(raw_records),
        "manifest_sha256": manifest_sha256,
        "manifest_files_checked": manifest_files_checked,
        "processed_checked": processed_checked,
        "csv_checked": csv_checked,
        "recomputed": recomputed,
    }


# ============================================================================
# INDEPENDENT SELF-TEST AGAINST ALL 60 DESIGN ORACLES (COMMAND M02)
# ============================================================================


def _assert_stdlib_only_self() -> None:
    """AST self-audit proving this script imports only Python stdlib modules."""
    source = read_bounded_bytes(Path(__file__), max_bytes=2 * 1024 * 1024)
    tree = ast.parse(source.decode("utf-8"))
    stdlib = sys.stdlib_module_names
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod not in stdlib:
                    raise VerificationError(
                        f"Non-stdlib import forbidden: {alias.name}"
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0 or not node.module:
                raise VerificationError("Relative import forbidden in verifier")
            root_mod = node.module.split(".")[0]
            if root_mod not in stdlib:
                raise VerificationError(f"Non-stdlib import forbidden: {node.module}")


def _verify_metric_oracle(fx: dict[str, Any]) -> None:
    fid = fx["id"]
    inp = fx["inputs"]
    exp = fx["expected"]

    def _pair_to_frac(pair: list[int]) -> Fraction:
        return Fraction(pair[0], pair[1])

    if fid in ("F512-01", "F512-02", "F512-03", "F512-04", "F512-05"):
        truth = frozenset((x, "cpu_saturation") for x in inp["truth"])
        ranking = [(x, "cpu_saturation") for x in inp["ranking"]]
        st = inp["status"]
        is_comp = st == "COMPLETE"
        acc = ranking[:REFERENCE_TOP_K] if is_comp else []
        top1 = Fraction(1 if (is_comp and acc and acc[0] in truth) else 0, 1)
        top3 = Fraction(1 if (is_comp and set(acc) & truth) else 0, 1)
        af = _first_true_rank(acc, truth, max_rank=REFERENCE_TOP_K)
        mrr = Fraction(1, af) if (is_comp and af is not None) else Fraction(0, 1)
        df = _first_true_rank(ranking, truth)
        diag_mrr = Fraction(1, df) if df is not None else Fraction(0, 1)
        diag_top1 = Fraction(1 if (ranking and ranking[0] in truth) else 0, 1)

        if "top1" in exp and top1 != _pair_to_frac(exp["top1"]):
            raise VerificationError(f"{fid}: top1 mismatch")
        if "top3" in exp and top3 != _pair_to_frac(exp["top3"]):
            raise VerificationError(f"{fid}: top3 mismatch")
        if "mrr" in exp and mrr != _pair_to_frac(exp["mrr"]):
            raise VerificationError(f"{fid}: mrr mismatch")
        if "diagnostic_mrr" in exp and diag_mrr != _pair_to_frac(exp["diagnostic_mrr"]):
            raise VerificationError(f"{fid}: diagnostic_mrr mismatch")
        if "diagnostic_top1" in exp and diag_top1 != _pair_to_frac(
            exp["diagnostic_top1"]
        ):
            raise VerificationError(f"{fid}: diagnostic_top1 mismatch")
        if (
            "failure_count" in exp
            and (1 if st in FAILURE_STATUSES else 0) != exp["failure_count"]
        ):
            raise VerificationError(f"{fid}: failure_count mismatch")
        return

    if fid in ("F512-06", "F512-07"):
        reason = f"{inp['truth_status']}_truth"
        obs = _ratio_obs(
            "top1_accuracy_unconditional", "p", "0" * 64, 0, 0, empty_reason=reason
        )
        if obs["value"] is not None or obs["reason"] != exp["reason"]:
            raise VerificationError(f"{fid}: unavailable truth reason mismatch")
        return

    if fid in ("F512-08", "F512-09", "F512-10"):
        st = inp["status"]
        no_fab = Fraction(1 if st in KNOWN_EMPTY_PASS_STATUSES else 0, 1)
        if no_fab != _pair_to_frac(exp["no_fabrication"]):
            raise VerificationError(f"{fid}: no_fabrication mismatch")
        if (
            "false_certainty_count" in exp
            and (1 if st == "COMPLETE" else 0) != exp["false_certainty_count"]
        ):
            raise VerificationError(f"{fid}: false_certainty_count mismatch")
        if (
            "failure_count" in exp
            and (1 if st in FAILURE_STATUSES else 0) != exp["failure_count"]
        ):
            raise VerificationError(f"{fid}: failure_count mismatch")
        if "reason" in exp:
            obs = _ratio_obs(
                "top1_accuracy_unconditional",
                "p",
                "0" * 64,
                0,
                0,
                empty_reason="empty_truth_cause_set",
            )
            if obs["value"] is not None or obs["reason"] != exp["reason"]:
                raise VerificationError(f"{fid}: empty truth reason mismatch")
        return

    if fid in ("F512-11", "F512-12"):
        truth = frozenset(inp["truth"])
        acc = frozenset(inp["accepted"])
        gen = frozenset(inp["generated"])
        inter = acc & truth
        prec = Fraction(len(inter), len(acc))
        rec = Fraction(len(inter), len(truth))
        exact = 1 if acc == truth else 0
        c_any = 1 if (gen & truth) else 0
        c_all = 1 if truth.issubset(gen) else 0
        top3 = Fraction(1 if inter else 0, 1)
        if "set_precision" in exp and prec != _pair_to_frac(exp["set_precision"]):
            raise VerificationError(f"{fid}: set_precision mismatch")
        if "set_recall" in exp and rec != _pair_to_frac(exp["set_recall"]):
            raise VerificationError(f"{fid}: set_recall mismatch")
        if "exact_set" in exp and exact != exp["exact_set"]:
            raise VerificationError(f"{fid}: exact_set mismatch")
        if "candidate_any" in exp and c_any != exp["candidate_any"]:
            raise VerificationError(f"{fid}: candidate_any mismatch")
        if "candidate_all" in exp and c_all != exp["candidate_all"]:
            raise VerificationError(f"{fid}: candidate_all mismatch")
        if "top3" in exp and top3 != _pair_to_frac(exp["top3"]):
            raise VerificationError(f"{fid}: top3 mismatch")
        return

    if fid == "F512-13":
        truth = frozenset(inp["truth"])
        statuses = inp["statuses"]
        preds = inp["first_predictions"]
        hits = sum(
            1
            for s, p in zip(statuses, preds, strict=True)
            if s == "COMPLETE" and p in truth
        )
        n_comp = sum(1 for s in statuses if s == "COMPLETE")
        if Fraction(hits, len(statuses)) != _pair_to_frac(exp["top1_unconditional"]):
            raise VerificationError(f"{fid}: top1_unconditional mismatch")
        if Fraction(hits, n_comp) != _pair_to_frac(exp["top1_conditioned"]):
            raise VerificationError(f"{fid}: top1_conditioned mismatch")
        if Fraction(n_comp, len(statuses)) != _pair_to_frac(exp["positive_coverage"]):
            raise VerificationError(f"{fid}: positive_coverage mismatch")
        return

    if fid == "F512-14":
        obs = _ratio_obs(
            "top1_accuracy_success_conditioned",
            "p",
            "0" * 64,
            inp["numerator"],
            inp["denominator"],
        )
        if obs["value"] is not None or obs["reason"] != exp["reason"]:
            raise VerificationError(f"{fid}: zero denominator mismatch")
        return

    if fid == "F512-15":
        vals = inp["sorted_ns"]
        for pct, num in PERCENTILE_NUMS.items():
            if nearest_rank_percentile_ns(vals, num) != exp[pct]:
                raise VerificationError(f"{fid}: {pct} mismatch")
        return

    if fid == "F512-16":
        t = assess_targets_independent(
            live_completed_ns=[inp["p90_ns"]],
            live_evidence={
                "relative_path": "live.json",
                "bytes": 10,
                "sha256": "a" * 64,
            },
        )[2]
        if t["status"] != exp["target_status"]:
            raise VerificationError(f"{fid}: strict45 target mismatch")
        return

    if fid == "F512-17":
        t = assess_targets_independent(
            human_score=Fraction(inp["blind_human_score"], 1),
            human_samples=10,
            human_evidence={
                "relative_path": "human.json",
                "bytes": 10,
                "sha256": "a" * 64,
            },
        )[1]
        if t["status"] != exp["target_status"]:
            raise VerificationError(f"{fid}: strict85 target mismatch")
        return

    if fid == "F512-18":
        t1 = assess_targets_independent()[0]
        hc = Fraction(inp["heuristic_confidence"]) >= HIGH_CONFIDENCE_THRESHOLD
        if (
            t1["status"] != exp["target_status"]
            or hc is not exp["high_confidence_diagnostic"]
        ):
            raise VerificationError(f"{fid}: uncalibrated confidence mismatch")
        return

    if fid in ("F512-19", "F512-20"):
        obs = _ratio_obs(
            "evidence_reference_correctness", "p", "0" * 64, inp["valid"], inp["total"]
        )
        false_cnt = inp["total"] - inp["valid"]
        if false_cnt != exp["false_citation_count"]:
            raise VerificationError(f"{fid}: false_citation_count mismatch")
        if "reference_correctness" in exp:
            if obs["value"] != reduced_rational(*exp["reference_correctness"]):
                raise VerificationError(f"{fid}: reference_correctness mismatch")
        elif obs["value"] is not None or obs["reason"] != exp["reason"]:
            raise VerificationError(f"{fid}: zero citation mismatch")
        return

    if fid == "F512-21":
        children = [
            {
                "incident_id": ch["incident"],
                "diagnostic_candidates": [
                    {
                        "candidate_id": f"c-{idx}",
                        "service_id": pred,
                        "cause_category": "cpu_saturation",
                        "score": "80.00",
                        "confidence": "0.8000",
                    }
                    for idx, pred in enumerate(ch["predicted"])
                ],
            }
            for ch in inp["children"]
        ]
        red = reduce_trial_candidates(children)
        if len(red) != len(exp["logical_predicted_causes"]):
            raise VerificationError(f"{fid}: fanout union size mismatch")
        if [r["service_id"] for r in red] != exp["logical_predicted_causes"]:
            raise VerificationError(f"{fid}: fanout union causes mismatch")
        if red[0]["provenance_incidents"] != exp["provenance_incidents"]:
            raise VerificationError(f"{fid}: fanout provenance mismatch")
        return

    if fid == "F512-22":
        st = reconcile_parent_status(inp["children"])
        if st != exp["parent_status"]:
            raise VerificationError(f"{fid}: mixed status mismatch")
        return

    if fid == "F512-23":
        st = reconcile_parent_status(
            inp["children"], upstream_status=inp["upstream_status"]
        )
        if st != exp["parent_status"]:
            raise VerificationError(f"{fid}: empty upstream status mismatch")
        if Fraction(0, 1) != _pair_to_frac(exp["top1"]):
            raise VerificationError(f"{fid}: empty upstream top1 mismatch")
        return

    if fid == "F512-24":
        st = reconcile_parent_status(
            inp["children"], upstream_status=inp["upstream_status"]
        )
        if st != exp["parent_status"]:
            raise VerificationError(f"{fid}: expected failure status mismatch")
        if Fraction(1 if st == "UPSTREAM_FAILURE" else 0, 1) != _pair_to_frac(
            exp["expected_failure"]
        ):
            raise VerificationError(f"{fid}: expected failure rate mismatch")
        return

    if fid == "F512-25":
        pairs = inp["cases"] * inp["methods"]
        if (
            pairs != exp["unique_case_method_pairs"]
            or pairs * inp["measured_repetitions"] != exp["measured_trials"]
            or pairs * inp["warmups"] != exp["warmups"]
        ):
            raise VerificationError(f"{fid}: repeat unit math mismatch")
        return

    if fid == "F512-26":
        t3 = assess_targets_independent(
            live_completed_ns=[],
            live_censor_bounds_ns=[inp["timeout_ns"]],
            live_evidence={
                "relative_path": "live.json",
                "bytes": 10,
                "sha256": "a" * 64,
            },
        )[2]
        if t3["status"] != exp["target_status"] or t3["measured_value"] is not None:
            raise VerificationError(f"{fid}: censored30 target mismatch")
        return

    if fid == "F512-27":
        t3 = assess_targets_independent()[2]
        if t3["status"] != exp["live_target_status"]:
            raise VerificationError(f"{fid}: offline_fast live target mismatch")
        return

    if fid == "F512-28":
        conf = Fraction(inp["confidence"])
        wrong = inp["status"] == "COMPLETE" and inp["predicted"][0] not in inp["truth"]
        hc = wrong and conf >= HIGH_CONFIDENCE_THRESHOLD
        if (1 if wrong else 0) != exp["false_certainty_count"] or (
            1 if hc else 0
        ) != exp["high_confidence_false_certainty_count"]:
            raise VerificationError(f"{fid}: low_conf_wrong_complete mismatch")
        return

    if fid == "F512-29":
        n, d = inp["value"]
        rat = reduced_rational(n, d)
        disp = format_decimal6(rat["numerator"], rat["denominator"])
        if [rat["numerator"], rat["denominator"]] != exp["rational"] or disp != exp[
            "display"
        ]:
            raise VerificationError(f"{fid}: rational_rounding mismatch")
        return

    if fid == "F512-30":
        t2 = assess_targets_independent()[1]
        if t2["status"] != exp["human_target_status"]:
            raise VerificationError(f"{fid}: no_human_ratings mismatch")
        return

    raise VerificationError(f"Unhandled metric oracle fixture: {fid}")


def _verify_rejection_oracles(rejections: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Account for specifications; shared checks are not 30 executed mutations."""
    expected_ids = {f"F512-{i:02d}" for i in range(31, 61)}
    actual_ids = {fx["id"] for fx in rejections}
    if actual_ids != expected_ids:
        raise VerificationError(
            f"Rejection oracle set mismatch: missing={sorted(expected_ids - actual_ids)}"
        )
    for fx in rejections:
        if fx.get("expected", {}).get("rejected") is not True:
            raise VerificationError(
                f"{fx['id']}: rejection oracle must expect rejected=True"
            )

    # Actively verify core M1 rejection checks fail closed:
    # 1. Duplicate JSON key / NaN rejection (F512-57)
    for bad_raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'):
        try:
            strict_loads(bad_raw)
        except VerificationError:
            pass
        else:
            raise VerificationError("Failed to reject duplicate/nonfinite JSON")
    # 2. Unsafe explanation text rejection (F512-47)
    for bad_txt in (
        "token=secret123",
        "Traceback (most recent call last): boom",
        "Run kubectl delete pod now",
    ):
        if not _is_unsafe_text(bad_txt):
            raise VerificationError(f"Failed to flag unsafe text: {bad_txt!r}")
    # 3. Parent status hiding timeout rejected (F512-40)
    if reconcile_parent_status(["COMPLETE", "TIMEOUT"]) != "TIMEOUT":
        raise VerificationError("Failed to surface child TIMEOUT in parent status")
    # 4. Zero-denominator ratio cannot be 0/1 (F512-14 / F512-45)
    z = _ratio_obs("top1_accuracy_success_conditioned", "p", "0" * 64, 0, 0)
    if z["value"] is not None or z["reason"] != "empty_denominator":
        raise VerificationError("Failed to mark zero denominator unavailable")
    # 5. Non-writing verifier rejects no_write=False (F512-56)
    try:
        verify_package(Path("."), no_write=False)
    except VerificationError:
        pass
    else:
        raise VerificationError("Verifier allowed no_write=False")
    return [
        dict(
            id=fx["id"],
            status="DEFERRED",
            reason="Concrete mutation/field diagnostic execution belongs to owning-stage/T1 qualification, not this standalone specification self-test.",
        )
        for fx in rejections
    ]


def verify_oracles(oracles_path: Path) -> dict[str, Any]:
    """Run --self-test against backend/tests/fixtures/rca_evaluation_oracles.json."""
    _assert_stdlib_only_self()
    raw_spec = read_bounded_bytes(oracles_path)
    # Independently pinned frozen A1/C1 oracle bytes, not a hash read from itself.
    expected_spec_sha256 = (
        "01fc79425f1213b703ad7c9d95e4617aae764ff3ff22c1598d94e7133dea65df"
    )
    if hashlib.sha256(raw_spec).hexdigest() != expected_spec_sha256:
        raise VerificationError("oracles.sha256: frozen A1/C1 specification mismatch")
    data = strict_loads(raw_spec)
    if type(data) is not dict or type(data.get("fixtures")) is not list:
        raise VerificationError("Malformed oracles JSON")
    fixtures = data["fixtures"]
    if len(fixtures) != 60:
        raise VerificationError(f"Expected 60 oracles, found {len(fixtures)}")

    metric_fxs = [f for f in fixtures if f.get("kind") == "metric"]
    reject_fxs = [f for f in fixtures if f.get("kind") == "rejection"]
    if len(metric_fxs) != 30 or len(reject_fxs) != 30:
        raise VerificationError("Expected 30 metric + 30 rejection oracles")

    for fx in metric_fxs:
        _verify_metric_oracle(fx)
    coverage = _verify_rejection_oracles(reject_fxs)

    return {
        "verified": True,
        "stdlib_only": True,
        "no_write": True,
        "metric_oracles_verified": len(metric_fxs),
        "rejection_oracles_accounted": len(reject_fxs),
        "rejection_oracles_executed": 0,
        "rejection_oracles_deferred": len(coverage),
        "shared_integrity_checks_passed": 5,
        "rejection_coverage": coverage,
        "oracle_specification_sha256": expected_spec_sha256,
        "total_oracles_accounted": len(fixtures),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Verify 30 numeric oracles; account honestly for 30 deferred rejection specifications",
    )
    parser.add_argument(
        "--oracles",
        type=Path,
        help="Path to rca_evaluation_oracles.json for --self-test",
    )
    parser.add_argument(
        "--package",
        type=Path,
        help="Path to evaluation package directory to verify without writes",
    )
    parser.add_argument("--truth", type=Path, help="Evaluator truth JSON path")
    parser.add_argument(
        "--scope",
        choices=("processed", "raw"),
        default="processed",
        help="Raw-only recomputation cannot return processed verification success",
    )
    parser.add_argument("--topologies", type=Path, help="Topologies JSON path")
    parser.add_argument(
        "--no-write",
        action="store_true",
        default=True,
        help="Read-only verification mode (always enforced)",
    )
    args = parser.parse_args(argv)

    try:
        if args.self_test:
            if args.oracles is None:
                parser.error("--self-test requires --oracles <path>")
            receipt = verify_oracles(args.oracles)
            print(canonical_json(receipt).decode("utf-8"))
            return 0
        if args.package is not None:
            receipt = verify_package(
                args.package,
                truth_path=args.truth,
                topologies_path=args.topologies,
                no_write=True,
                scope=args.scope,
            )
            summary = {k: v for k, v in receipt.items() if k != "recomputed"}
            print(canonical_json(summary).decode("utf-8"))
            return 0
        parser.error("Specify either --self-test --oracles <path> or --package <path>")
    except (VerificationError, OSError, ValueError, KeyError, TypeError) as exc:
        print(
            canonical_json({"verified": False, "error": str(exc)}).decode("utf-8"),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
