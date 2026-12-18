"""Research-only RCA artifacts; no inference, infrastructure or implicit execution.

Render retained results, verify via a pinned independent stdlib recomputer, and
publish only a complete sibling staging directory with native no-replace rename.
The E1 runner and M1 source remain unchanged. CLI: python -B -m
app.rca.evaluation_artifacts --help (from backend, or with its path configured).
"""

# ruff: noqa: E721 -- exact builtin types reject coercion at the evidence boundary

from __future__ import annotations

import argparse
import csv
import ctypes
from datetime import datetime, timezone
from fractions import Fraction
from html import escape
import io
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import stat
import subprocess
import sys
import time
from typing import Any, Mapping, NoReturn, Sequence
from uuid import UUID
import xml.etree.ElementTree as ET

SCHEMA = "rca-evaluation-package/1.0"
PRIMARY = (
    "evaluation_config.json",
    "reporting_protocol.json",
    "split_manifest.json",
    "run_manifest.json",
    "raw_outcomes.jsonl",
    "source_observations.jsonl",
    "processed_comparison.json",
    "processed_comparison.csv",
    "figures/ranking.svg",
    "figures/coverage.svg",
    "figures/latency.svg",
    "report.md",
    "manifest.json",
)
CSV_COLUMNS = (
    "partition",
    "method_id",
    "metric_name",
    "timing_scope",
    "percentile",
    "unit",
    "numerator",
    "denominator",
    "value",
    "display_decimal6",
    "reason",
)
# A512-02: Raised from 16,384 to 32,768 for unified 2,640-trial OFFICIAL packaging
# (protected app/rca/context.py emits per-attempt elapsed_assembly_ns in context.json).
MAX_FILES = 32768
MAX_BYTES = 17179869184
MAX_BLOB = 16777216
MAX_RAW = 3000 * 131073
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
FIGURE_METRICS = {
    "ranking": (
        "top1_accuracy_unconditional",
        "topk_accuracy_unconditional",
        "mrr_unconditional",
    ),
    "coverage": ("coverage_rate", "abstention_rate", "failure_rate"),
    "latency": ("latency_ns_p50_p90_p95_p99_by_scope",),
}
DISCLAIMER = (
    "Heuristic confidence is NOT_CALIBRATED; it is not a calibrated probability.",
    "Unavailable truth, wrong causes, abstentions, failures and censored timings remain in their declared populations.",
    "Development/qualification results are not an official held-out benchmark or live SLA measurement.",
    "No tuning on held-out labels; no calibration fitting; independent sample counts exclude repeated trials.",
)


class EvaluationArtifactError(ValueError):
    """Bounded fail-closed package, staging or publication error."""


def _fail(message: str) -> NoReturn:
    raise EvaluationArtifactError(message[:512])


def _sha(raw: bytes) -> str:
    import hashlib

    return hashlib.sha256(raw).hexdigest()


def _pin(value: str) -> str:
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        _fail("Unresolved or invalid expected SHA-256 pin")
    return value


def _uuid(value: Any) -> str:
    if type(value) is not str:
        _fail("Invalid canonical UUID")
    try:
        parsed = UUID(value)
    except ValueError:
        _fail("Invalid canonical UUID")
    if str(parsed) != value:
        _fail("Non-canonical UUID string")
    return value


_RAW_OFFICIAL_KEYS = frozenset(
    (
        "attempt_id",
        "capture",
        "children",
        "cleanup_evidence",
        "cleanup_verified",
        "code_revision",
        "environment_fingerprint",
        "executed_source_bundle_sha256",
        "original_phase4_raw",
        "output_unavailable_reason",
        "phase4_run_locator",
        "plan",
        "protocol_fingerprint",
        "runtime_input_fingerprint",
        "schema_version",
        "semantic_output_fingerprint",
        "source_hashes_after",
        "source_hashes_before",
        "source_observations",
        "status",
    )
)
_RAW_QUAL_KEYS = _RAW_OFFICIAL_KEYS | {"heldout_evaluation"}
_PLAN_KEYS = frozenset(
    (
        "case_seed",
        "key",
        "parent_deadline_seconds",
        "planned_child_slots",
        "policy_fingerprint",
        "trial_id",
    )
)
_KEY_KEYS = frozenset(("case_id", "method_id", "partition", "repetition", "warmup"))
_CAPTURE_KEYS = frozenset(
    (
        "argv_redacted",
        "elapsed_ns",
        "ended_utc",
        "exit_code",
        "launched_pid",
        "started_utc",
        "stderr",
        "stdout",
        "unavailable_reason",
        "worker_pid",
        "worker_unavailable_reason",
    )
)
_STREAM_KEYS = frozenset(("artifact", "observed_bytes", "truncated"))
_CHILD_KEYS = frozenset(
    (
        "analysis_status",
        "artifacts",
        "capture",
        "child_id",
        "confidence_metadata",
        "context_fingerprint",
        "context_unavailable_reason",
        "delivery_coordinates",
        "delivery_unavailable_reason",
        "diagnostic_candidates",
        "failure_code",
        "handoff_fingerprint",
        "incident_id",
        "incident_revision",
        "logical_analysis_id",
        "logical_analysis_unavailable_reason",
        "membership_fingerprint",
        "runtime_input_fingerprint",
        "status",
        "timings",
    )
)
_TIMING_KEYS = frozenset(
    ("availability", "censor_lower_bound_ns", "reason", "scope", "value_ns")
)
_LATENCY_SCOPES = frozenset(
    (
        "rca_core_compute_ns",
        "rca_context_assembly_ns",
        "rca_persistence_ns",
        "rca_projection_ns",
        "rca_end_to_end_live_ns",
    )
)
_CLEANUP_KEYS = frozenset(
    (
        "attempt_id",
        "automatic_retries",
        "child_reports",
        "cleanup_verified",
        "source_hashes_after",
        "source_hashes_before",
        "source_unchanged",
        "trial_id",
    )
)
_CHILD_REPORT_KEYS = frozenset(
    (
        "child_id",
        "launched_pid",
        "process_joined",
        "stream_truncated",
        "temp_dir_removed",
        "threads_joined",
        "timed_out",
    )
)
_FROZEN_CONFIDENCE_METADATA = {
    "calibration_status": "NOT_CALIBRATED",
    "fitted_sample_count": 0,
    "fitting_enabled": False,
    "method_id": "score_div_100",
    "method_version": "rca-confidence-score-div-100/1.0",
    "semantics": "HEURISTIC_UNCALIBRATED",
}
_CREDENTIAL_ARG_RE = re.compile(
    r"(?i)(bearer\s+|(?:password|token|secret|dsn)=([^<\[]|$)|://[^/@\s]*:[^/@\s]*@|sk-[a-z0-9]{12})"
)


def _nonempty_str(value: Any, label: str) -> str:
    if type(value) is not str or not value.strip():
        _fail(f"Expected non-empty string for {label}")
    return value


def _utc(value: Any, label: str) -> datetime:
    if type(value) is not str or not value.endswith(("Z", "+00:00")):
        _fail(f"Invalid UTC timestamp for {label}")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        _fail(f"Invalid UTC timestamp for {label}")
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        _fail(f"Non-UTC timestamp for {label}")
    return parsed


def _validate_redacted_argv(argv: list[Any]) -> None:
    if len(argv) > 128:
        _fail("argv_redacted exceeds maximum length")
    for idx, arg in enumerate(argv):
        if (
            type(arg) is not str
            or not arg
            or len(arg) > 512
            or arg != arg.strip()
            or any(ord(c) < 32 or ord(c) == 127 for c in arg)
            or _CREDENTIAL_ARG_RE.search(arg) is not None
        ):
            _fail("Credential-bearing or malformed argv_redacted entry rejected")
        if arg.lower() in ("--password", "--token", "--secret", "--dsn") and (
            idx + 1 == len(argv) or argv[idx + 1] != "<redacted>"
        ):
            _fail("Sensitive argv_redacted flag is not redacted")


def _validate_timings(timings: Any) -> None:
    if type(timings) is not list or len(timings) > 5:
        _fail("Invalid child timings list")
    seen_scopes: set[str] = set()
    for obs in timings:
        if type(obs) is not dict or set(obs) != _TIMING_KEYS:
            _fail("Invalid or non-closed timing observation")
        scope = obs["scope"]
        avail = obs["availability"]
        val_ns = obs["value_ns"]
        reason = obs["reason"]
        lb_ns = obs["censor_lower_bound_ns"]
        if (
            type(scope) is not str
            or scope not in _LATENCY_SCOPES
            or scope in seen_scopes
        ):
            _fail("Invalid or duplicate timing scope")
        seen_scopes.add(scope)
        if avail == "MEASURED_COMPLETE":
            if (
                type(val_ns) is not int
                or val_ns < 0
                or reason is not None
                or lb_ns is not None
            ):
                _fail("Completed timing requires nonnegative int value_ns only")
        elif avail == "RIGHT_CENSORED":
            if (
                val_ns is not None
                or reason != "right_censored"
                or type(lb_ns) is not int
                or lb_ns < 0
            ):
                _fail("Right-censored timing requires exact censor_lower_bound_ns")
        elif avail == "UNAVAILABLE":
            if (
                val_ns is not None
                or type(reason) is not str
                or not reason.strip()
                or reason == "right_censored"
                or lb_ns is not None
            ):
                _fail("Unavailable timing requires non-empty non-censoring reason")
        else:
            _fail("Unknown timing availability")


def _validate_stream(stream: Any, label: str) -> bool:
    if type(stream) is not dict or set(stream) != _STREAM_KEYS:
        _fail(f"Invalid {label} stream capture")
    binding = stream.get("artifact")
    if (
        type(binding) is not dict
        or set(binding) != {"relative_path", "bytes", "sha256"}
        or type(binding.get("bytes")) is not int
        or not 0 <= binding["bytes"] <= 1048576
    ):
        _fail(f"Invalid {label} stream artifact binding")
    _rel(binding.get("relative_path", ""))
    _pin(binding.get("sha256", ""))
    obs = stream.get("observed_bytes")
    trunc = stream.get("truncated")
    if (
        type(obs) is not int
        or obs < binding["bytes"]
        or type(trunc) is not bool
        or trunc != (obs > binding["bytes"])
    ):
        _fail(f"Invalid {label} stream size or truncation mirror")
    return trunc


def _validate_capture(
    cap: Any, *, max_elapsed_ns: int | None = None
) -> tuple[int | None, int | None, bool]:
    if type(cap) is not dict or set(cap) != _CAPTURE_KEYS:
        _fail("Invalid or non-closed process capture")
    argv = cap.get("argv_redacted")
    launched_pid = cap.get("launched_pid")
    worker_pid = cap.get("worker_pid")
    worker_reason = cap.get("worker_unavailable_reason")
    exit_code = cap.get("exit_code")
    unavail_reason = cap.get("unavailable_reason")
    stdout = cap.get("stdout")
    stderr = cap.get("stderr")
    elapsed_ns = cap.get("elapsed_ns")
    started = _utc(cap.get("started_utc"), "started_utc")
    ended = _utc(cap.get("ended_utc"), "ended_utc")
    if ended < started:
        _fail("Process capture UTC chronology reversed")
    if (
        type(argv) is not list
        or type(elapsed_ns) is not int
        or elapsed_ns < 0
        or (max_elapsed_ns is not None and elapsed_ns > max_elapsed_ns)
    ):
        _fail("Invalid process capture argv or elapsed_ns")
    _validate_redacted_argv(argv)
    if worker_pid is not None and (type(worker_pid) is not int or worker_pid <= 0):
        _fail("Invalid worker_pid type")
    if (worker_pid is None) != (worker_reason is not None):
        _fail("Worker PID availability mismatch")
    if worker_reason is not None:
        _nonempty_str(worker_reason, "worker_unavailable_reason")
    if unavail_reason is not None:
        _nonempty_str(unavail_reason, "unavailable_reason")
    if launched_pid is None:
        if (
            argv
            or worker_pid is not None
            or exit_code is not None
            or stdout is not None
            or stderr is not None
            or unavail_reason != "not_launched"
        ):
            _fail("Unlaunched process capture cannot invent fields")
        return None, None, False
    if type(launched_pid) is not int or launched_pid <= 0:
        _fail("Invalid launched_pid type")
    if not argv or stdout is None or stderr is None:
        _fail("Launched process capture requires argv and both streams")
    if exit_code is not None and type(exit_code) is not int:
        _fail("Invalid process exit_code type")
    if (exit_code is None) != (unavail_reason is not None):
        _fail("Process exit_code availability mismatch")
    trunc = _validate_stream(stdout, "stdout") or _validate_stream(stderr, "stderr")
    return launched_pid, exit_code, trunc


def _validate_raw_row_and_cleanup(
    row: dict[str, Any],
    *,
    files: Mapping[str, bytes],
    scope: str,
    method_pins: Mapping[str, tuple[str, str]],
    source_plus_cli: str,
    upstream_child_slots: list[int] | None = None,
) -> None:
    if scope == "OFFICIAL":
        if (
            set(row) != _RAW_OFFICIAL_KEYS
            or row.get("schema_version") != "rca-evaluation-raw/1.0"
        ):
            _fail("Official raw row schema or closed field set mismatch")
    else:
        if (
            set(row) != _RAW_QUAL_KEYS
            or row.get("schema_version") != "rca-evaluation-qualification-raw/1.0"
            or row.get("heldout_evaluation") is not False
        ):
            _fail(
                "Qualification raw row schema, closed field set or heldout flag mismatch"
            )

    plan = row.get("plan")
    if type(plan) is not dict or set(plan) != _PLAN_KEYS:
        _fail("Invalid or non-closed raw trial plan")
    key = plan.get("key")
    if type(key) is not dict or set(key) != _KEY_KEYS:
        _fail("Invalid or non-closed raw trial key")
    partition = key.get("partition")
    case_id = key.get("case_id")
    method_id = key.get("method_id")
    if (
        type(partition) is not str
        or type(case_id) is not str
        or type(method_id) is not str
        or method_id not in method_pins
    ):
        _fail("Unknown raw trial partition, case_id or method_id")
    expected_policy_fp, expected_policy_ver = method_pins[method_id]
    if plan.get("policy_fingerprint") != expected_policy_fp:
        _fail("Raw trial policy_fingerprint differs from frozen protocol method")

    warmup = key.get("warmup")
    rep = key.get("repetition")
    if (
        type(warmup) is not bool
        or type(rep) is not int
        or not 0 <= rep <= 9
        or (warmup and rep != 0)
    ):
        _fail("Invalid raw trial warmup or repetition scalar")
    expected_trial_id = _sha(
        _json(
            [
                partition,
                case_id,
                method_id,
                "warmup" if warmup else "measured",
                rep,
            ]
        )
    )
    if plan.get("trial_id") != expected_trial_id:
        _fail("Raw trial_id differs from scheduled trial key")

    case_seed = plan.get("case_seed")
    planned_slots = plan.get("planned_child_slots")
    deadline_s = plan.get("parent_deadline_seconds")
    if (
        type(case_seed) is not int
        or not 0 <= case_seed <= (1 << 64) - 1
        or type(planned_slots) is not int
        or not 0 <= planned_slots <= 6
        or type(deadline_s) is not int
        or not 1 <= deadline_s <= 365
    ):
        _fail("Invalid raw trial plan bounds or scalar types")
    if partition in ("development", "heldout_eval_isolated") and planned_slots != 1:
        _fail("Isolated trial requires exactly one planned child slot")
    if scope == "OFFICIAL":
        if deadline_s != 5 + 60 * max(1, planned_slots):
            _fail("Official raw trial parent deadline differs from frozen child budget")
        if (
            partition == "heldout_eval_upstream_phase4"
            and upstream_child_slots is not None
        ):
            case_idx = int(case_id.rsplit("-", 1)[1]) - 1
            if (
                not 0 <= case_idx < len(upstream_child_slots)
                or planned_slots != upstream_child_slots[case_idx]
            ):
                _fail(
                    "Official upstream trial planned_child_slots differs from frozen fanout"
                )

    is_upstream = partition in (
        "heldout_eval_upstream_phase4",
        "qualification_upstream_phase4",
    )
    orig_p4 = row.get("original_phase4_raw")
    p4_loc = row.get("phase4_run_locator")
    if (
        type(orig_p4) is not dict
        or set(orig_p4) != {"value", "reason"}
        or (orig_p4["value"] is None) != (orig_p4["reason"] is not None)
    ):
        _fail("Invalid original_phase4_raw availability mirror")
    if orig_p4["reason"] is not None:
        _nonempty_str(orig_p4["reason"], "original_phase4_raw.reason")
    if is_upstream:
        p4_val = orig_p4["value"]
        if (
            type(p4_val) is not dict
            or set(p4_val) != {"relative_path", "bytes", "sha256"}
            or type(p4_val.get("bytes")) is not int
            or not 1 <= p4_val["bytes"] <= MAX_BYTES
            or type(p4_loc) is not str
            or not p4_loc.strip()
        ):
            _fail("Upstream track requires actual Phase 4 lineage")
        _rel(p4_val["relative_path"])
        _pin(p4_val["sha256"])
    elif orig_p4["value"] is not None or p4_loc is not None:
        _fail("Isolated track cannot claim upstream Phase 4 lineage")

    status = row.get("status")
    if type(status) is not str or status not in STATUS_ORDER:
        _fail("Invalid raw trial terminal status")
    if row.get("cleanup_verified") is not True:
        _fail("Raw trial cleanup_verified requires exact boolean True")
    if (
        row.get("source_hashes_before") != source_plus_cli
        or row.get("source_hashes_after") != source_plus_cli
    ):
        _fail("Capture source change or unresolved cleanup")
    code_rev = row.get("code_revision")
    if type(code_rev) is not str or re.fullmatch(r"[0-9a-f]{40}", code_rev) is None:
        _fail("Invalid raw trial code_revision")
    attempt_id = _uuid(row.get("attempt_id"))
    sem_fp = row.get("semantic_output_fingerprint")
    out_reason = row.get("output_unavailable_reason")
    if (sem_fp is None) != (out_reason is not None):
        _fail("Raw trial output availability mismatch")
    if sem_fp is not None:
        _pin(sem_fp)
    if out_reason is not None:
        _nonempty_str(out_reason, "output_unavailable_reason")
    row_fail_code = row.get("failure_code")
    row_fail_stage = row.get("failure_stage")
    if row_fail_code is not None:
        _nonempty_str(row_fail_code, "raw.failure_code")
    if row_fail_stage is not None:
        _nonempty_str(row_fail_stage, "raw.failure_stage")
    if status == "COMPLETE" and (
        row_fail_code is not None or row_fail_stage is not None
    ):
        _fail("COMPLETE raw trial cannot carry failure_code or failure_stage")

    parent_pid, parent_exit, parent_trunc = _validate_capture(
        row.get("capture"), max_elapsed_ns=deadline_s * 1_000_000_000
    )
    if parent_trunc and status != "CAPACITY_REJECTED":
        _fail("Truncated raw trial stream cannot claim non-capacity status")
    if status == "COMPLETE" and (
        row.get("semantic_output_fingerprint") is None
        or parent_pid is None
        or parent_exit != 0
    ):
        _fail("COMPLETE raw trial requires output, launched PID and exit_code 0")

    children = row.get("children")
    if type(children) is not list or len(children) != planned_slots:
        _fail("Raw trial children differ from planned_child_slots")
    if not children:
        if parent_pid is not None or status not in ("NO_INCIDENT", "UPSTREAM_FAILURE"):
            _fail("Zero-child raw trial requires absence status and no launched PID")
    else:
        first_child_cap = (
            children[0].get("capture") if type(children[0]) is dict else None
        )
        first_pid = (
            first_child_cap.get("launched_pid")
            if type(first_child_cap) is dict
            else None
        )
        if type(parent_pid) is not type(first_pid) or parent_pid != first_pid:
            _fail("Parent process ownership PID differs from first child capture")

    seen_child_ids: set[str] = set()
    seen_incidents: set[tuple[str, int]] = set()
    child_meta: list[tuple[str, int | None, str, bool]] = []
    for child in children:
        if type(child) is not dict or set(child) != _CHILD_KEYS:
            _fail("Invalid or non-closed child outcome record")
        c_status = child.get("status")
        if (
            type(c_status) is not str
            or c_status not in STATUS_ORDER
            or c_status in ("NO_INCIDENT", "UPSTREAM_FAILURE")
        ):
            _fail("Invalid child terminal status")
        inc_id = _uuid(child.get("incident_id"))
        inc_rev = child.get("incident_revision")
        if type(inc_rev) is not int or inc_rev < 1:
            _fail("Invalid child incident_revision")
        expected_child_id = _sha(_json([expected_trial_id, inc_id, inc_rev]))
        c_id = child.get("child_id")
        if (
            c_id != expected_child_id
            or c_id in seen_child_ids
            or (inc_id, inc_rev) in seen_incidents
        ):
            _fail("Child identity mismatch or duplicate child slot")
        seen_child_ids.add(c_id)
        seen_incidents.add((inc_id, inc_rev))
        if (
            (child["logical_analysis_id"] is None)
            != (child["logical_analysis_unavailable_reason"] is not None)
            or (child["delivery_coordinates"] is None)
            != (child["delivery_unavailable_reason"] is not None)
            or (child["context_fingerprint"] is None)
            != (child["context_unavailable_reason"] is not None)
        ):
            _fail("Child availability mirror mismatch")
        for rkey in (
            "logical_analysis_unavailable_reason",
            "delivery_unavailable_reason",
            "context_unavailable_reason",
        ):
            if child[rkey] is not None:
                _nonempty_str(child[rkey], rkey)
        c_fail = child.get("failure_code")
        if c_fail is not None:
            _nonempty_str(c_fail, "child.failure_code")
        if c_status == "COMPLETE" and c_fail is not None:
            _fail("COMPLETE child cannot carry non-null failure_code")
        cmeta = child.get("confidence_metadata")
        if (
            type(cmeta) is not dict
            or cmeta != _FROZEN_CONFIDENCE_METADATA
            or type(cmeta.get("fitted_sample_count")) is not int
            or type(cmeta.get("fitting_enabled")) is not bool
        ):
            _fail("Child confidence_metadata differs from frozen uncalibrated contract")
        _validate_timings(child.get("timings"))
        c_pid, c_exit, c_trunc = _validate_capture(child.get("capture"))
        if c_trunc and c_status != "CAPACITY_REJECTED":
            _fail("Truncated child stream cannot claim non-capacity status")
        if c_status == "COMPLETE" and (c_pid is None or c_exit != 0):
            _fail("COMPLETE child requires launched PID and exit_code 0")
        arts = child.get("artifacts")
        if type(arts) is not dict:
            _fail("Invalid child artifacts block")
        rt_opt = arts.get("runtime_input")
        if type(rt_opt) is dict and type(rt_opt.get("value")) is dict:
            ri_path = _rel(rt_opt["value"].get("relative_path", ""))
            ri = _parse(files[ri_path])
            if (
                type(ri) is not dict
                or ri.get("child_id") != expected_child_id
                or ri.get("method_id") != method_id
                or ri.get("policy_fingerprint") != expected_policy_fp
                or ri.get("policy_version") != expected_policy_ver
            ):
                _fail("Child runtime_input method or policy binding mismatch")
        child_meta.append((expected_child_id, c_pid, c_status, c_trunc))

    clean = _parse(files[row["cleanup_evidence"]["relative_path"]])
    if (
        type(clean) is not dict
        or set(clean) != _CLEANUP_KEYS
        or clean.get("trial_id") != expected_trial_id
        or clean.get("attempt_id") != attempt_id
        or clean.get("cleanup_verified") is not True
        or clean.get("source_unchanged") is not True
        or type(clean.get("automatic_retries")) is not int
        or clean.get("automatic_retries") != 0
        or clean.get("source_hashes_before") != source_plus_cli
        or clean.get("source_hashes_after") != source_plus_cli
    ):
        _fail("Cleanup evidence or process ownership mismatch")

    reports = clean.get("child_reports")
    if type(reports) is not list or len(reports) != len(child_meta):
        _fail("Cleanup child_reports count differs from trial children")
    for (exp_cid, exp_pid, exp_status, exp_trunc), rep_obj in zip(
        child_meta, reports, strict=True
    ):
        if type(rep_obj) is not dict or set(rep_obj) != _CHILD_REPORT_KEYS:
            _fail("Invalid or non-closed cleanup child report entry")
        rep_pid = rep_obj.get("launched_pid")
        if (
            rep_obj.get("child_id") != exp_cid
            or type(rep_pid) is not type(exp_pid)
            or rep_pid != exp_pid
            or rep_obj.get("process_joined") is not True
            or rep_obj.get("threads_joined") is not True
            or rep_obj.get("temp_dir_removed") is not True
            or type(rep_obj.get("timed_out")) is not bool
            or rep_obj.get("timed_out") != (exp_status == "TIMEOUT")
            or type(rep_obj.get("stream_truncated")) is not bool
            or rep_obj.get("stream_truncated") != exp_trunc
        ):
            _fail("Cleanup evidence or process ownership mismatch")


def _json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError):
        _fail("Nonfinite or nonserializable artifact value")
    raise AssertionError


def _parse(raw: bytes) -> Any:
    def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in values:
            if key in result:
                _fail("Duplicate JSON key")
            result[key] = value
        return result

    def number(value: str) -> float:
        result = float(value)
        if not math.isfinite(result):
            _fail("Nonfinite JSON number")
        return result

    def constant(value: str) -> Any:
        _fail("Nonfinite JSON constant")

    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=pairs,
            parse_float=number,
            parse_constant=constant,
        )
    except (UnicodeError, ValueError, TypeError, RecursionError):
        _fail("Strict JSON validation failed")


def _rel(value: str) -> str:
    if type(value) is not str or not value or len(value) > 240:
        _fail("Unsafe relative artifact path")
    parts = PurePosixPath(value).parts
    if (
        not parts
        or "/".join(parts) != value
        or any(
            p in (".", "..")
            or p.endswith((".", " "))
            or re.fullmatch(r"[A-Za-z0-9_.-]+", p) is None
            or p.split(".")[0].upper()
            in {
                "CON",
                "PRN",
                "AUX",
                "NUL",
                *(f"COM{i}" for i in range(1, 10)),
                *(f"LPT{i}" for i in range(1, 10)),
            }
            for p in parts
        )
    ):
        _fail("Unsafe relative artifact path")
    return value


def _no_links(path: Path) -> None:
    for p in (path, *path.parents):
        try:
            s = p.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(s.st_mode) or getattr(s, "st_file_attributes", 0) & 0x400:
            _fail("Symlink or reparse path rejected")


def _read(root: Path, rel: str, limit: int = MAX_BLOB) -> bytes:
    path = root / _rel(rel)
    _no_links(path)
    if not path.is_file() or path.stat().st_size > limit:
        _fail("Missing or oversized artifact: " + rel)
    with path.open("rb") as f:
        value = f.read(limit + 1)
    if len(value) > limit:
        _fail("Oversized artifact: " + rel)
    return value


def _rows(raw: bytes) -> list[dict[str, Any]]:
    result = []
    for line in raw.splitlines():
        if not line or len(line) > 131072:
            _fail("Blank or oversized raw row")
        value = _parse(line)
        if type(value) is not dict:
            _fail("Raw row is not an object")
        result.append(value)
        if len(result) > 3000:
            _fail("Too many raw rows")
    if not result:
        _fail("Empty raw ledger")
    return result


def _references(value: Any) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}

    def walk(v: Any) -> None:
        if type(v) is dict:
            if {"relative_path", "bytes", "sha256"} <= v.keys():
                rel = _rel(v["relative_path"])
                _pin(v["sha256"])
                if type(v["bytes"]) is not int or not 0 <= v["bytes"] <= MAX_BLOB:
                    _fail("Invalid artifact byte count")
                binding = {key: v[key] for key in ("relative_path", "bytes", "sha256")}
                if rel in result and result[rel] != binding:
                    _fail("Conflicting artifact reference")
                result[rel] = binding
            for key, item in v.items():
                if key == "original_phase4_raw":
                    # External Phase 4 lineage archive (SourceArchiveBinding, may exceed MAX_BLOB);
                    # validated explicitly in _validate_raw_row_and_cleanup, not copied into capture_root.
                    continue
                walk(item)
        elif type(v) is list:
            for item in v:
                walk(item)

    walk(value)
    return result


def _independent(path: Path, expected_sha256: str) -> dict[str, Any]:
    raw = _read(path.parent, path.name)
    if _sha(raw) != _pin(expected_sha256):
        _fail("Independent verifier source pin mismatch")
    # Only the explicitly authenticated M1 stdlib verifier is executed.
    return runpy.run_path(str(path), run_name="rca_evaluation_independent_verifier")


def _csv_rows(bundle: dict[str, Any]) -> list[dict[str, str]]:
    rows = []
    for group in bundle["official_results"] + bundle["qualification_results"]:
        label = group["partition"] + ":" + group["method_id"]
        for metric in group["metrics"]:
            value = metric["value"]
            key = (
                metric["name"]
                if metric["timing_scope"] is None
                else f"{metric['name']}:{metric['timing_scope']}:{metric['percentile']}"
            )
            rows.append(
                dict(
                    partition=group["partition"],
                    method_id=group["method_id"],
                    metric_name=metric["name"],
                    timing_scope=metric["timing_scope"] or "",
                    percentile=metric["percentile"] or "",
                    unit=metric["unit"],
                    numerator=""
                    if metric["numerator"] is None
                    else str(metric["numerator"]),
                    denominator=""
                    if metric["denominator"] is None
                    else str(metric["denominator"]),
                    value=""
                    if value is None
                    else f"{value['numerator']}/{value['denominator']}"
                    if type(value) is dict
                    else str(value),
                    display_decimal6=bundle["display_decimal6"][label][key] or "",
                    reason=metric["reason"] or "",
                )
            )
    return rows


def _csv_bytes(rows: list[dict[str, str]]) -> bytes:
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=list(CSV_COLUMNS), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode("utf-8")


def _facts(
    bundle: dict[str, Any], rows: list[dict[str, Any]], scope: str
) -> dict[str, Any]:
    return dict(
        schema_version=SCHEMA,
        scope=scope,
        raw_outcomes_sha256=bundle["raw_outcomes_sha256"],
        source_bundle_sha256=rows[0]["executed_source_bundle_sha256"],
        protocol_fingerprint=bundle["protocol_fingerprint"],
        calibration="NOT_CALIBRATED",
        fitting_enabled=False,
        heldout_tuning=False,
        raw_trials=len(rows),
        warmups=sum(r["plan"]["key"]["warmup"] for r in rows),
        status_counts={s: sum(r["status"] == s for r in rows) for s in STATUS_ORDER},
        populations=bundle["breakdowns"],
        metrics=_csv_rows(bundle),
        targets=bundle["targets"],
        latency_diagnostics=bundle["latency_diagnostics"],
        confidence_diagnostics=bundle["confidence_diagnostics"],
        outcomes=[
            dict(
                case=r["plan"]["key"]["case_id"],
                partition=r["plan"]["key"]["partition"],
                method=r["plan"]["key"]["method_id"],
                warmup=r["plan"]["key"]["warmup"],
                repetition=r["plan"]["key"]["repetition"],
                status=r["status"],
                child_statuses=[c["status"] for c in r["children"]],
            )
            for r in rows
        ],
    )


def _plot_data(facts: dict[str, Any], kind: str) -> list[dict[str, str]]:
    return [
        dict(row)
        for row in facts["metrics"]
        if row["metric_name"] in FIGURE_METRICS[kind]
        and (kind != "latency" or row["percentile"] == "p90")
    ]


def _figure(data: list[dict[str, str]], kind: str) -> bytes:
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="1400" height="{70 + 26 * len(data)}" role="img">',
        f"<title>{kind} measurements</title>",
        "<metadata>" + escape(_json(data).decode()) + "</metadata>",
        '<text x="10" y="24">Measured values; missing values retain their reason. Latency unit: ns.</text>',
    ]
    for i, row in enumerate(data):
        y = 54 + 26 * i
        value = Fraction(row["value"]) if row["value"] else None
        scale = 45_000_000_000 if kind == "latency" else 1
        width = (
            0
            if value is None
            else int(min(Fraction(1), max(Fraction(0), value / scale)) * 200)
        )
        label = f"{row['partition']}:{row['method_id']} {row['metric_name']} {row['timing_scope']} = {row['value'] or 'UNAVAILABLE'} {row['unit']} {row['reason']}"
        lines.extend(
            [
                f'<g data-row="{i}">',
                f'<rect x="1180" y="{y - 14}" width="{width}" height="14" fill="#236e94"/>',
                f'<text x="10" y="{y}">{escape(label)}</text>',
                "</g>",
            ]
        )
    return ("\n".join(lines) + "\n</svg>\n").encode()


def _report(facts: dict[str, Any]) -> bytes:
    lines = ["# RCA evaluation measurements", "", "Scope: " + facts["scope"], ""]
    lines += list(DISCLAIMER) + [
        "",
        "Raw trials: " + str(facts["raw_trials"]),
        "Warmups retained: " + str(facts["warmups"]),
        "Raw SHA-256: " + facts["raw_outcomes_sha256"],
        "Source bundle SHA-256: " + facts["source_bundle_sha256"],
        "",
        "## Status accounting",
        "",
        "Status | Count",
        "--- | ---",
    ]
    lines += [f"{s} | {facts['status_counts'][s]}" for s in STATUS_ORDER]
    lines += [
        "",
        "## Populations",
        "",
        "```json",
        _json(facts["populations"]).decode(),
        "```",
        "",
        "## Exact metrics",
        "",
        "Partition | Method | Metric | Scope | Percentile | Numerator | Denominator | Value | Display | Unit | Reason",
        "--- | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---",
    ]
    lines += [
        " | ".join(
            row[key]
            for key in (
                "partition",
                "method_id",
                "metric_name",
                "timing_scope",
                "percentile",
                "numerator",
                "denominator",
                "value",
                "display_decimal6",
                "unit",
                "reason",
            )
        )
        for row in facts["metrics"]
    ]
    lines += [
        "",
        "## Targets beside measurements",
        "",
        "Targets: calibrated confidence >= 0.80; blind human explanation > 85/100; live end-to-end p90 < 45000000000 ns.",
        "No target is an assumed pass. Offline compute is not the live end-to-end target.",
        "",
        "```json",
        _json(facts["targets"]).decode(),
        "```",
        "",
        "## Latency and confidence diagnostics",
        "",
        "```json",
        _json(
            dict(
                latency=facts["latency_diagnostics"],
                confidence=facts["confidence_diagnostics"],
            )
        ).decode(),
        "```",
        "",
        "## Every raw outcome (warmups included)",
        "",
        "```json",
        _json(facts["outcomes"]).decode(),
        "```",
        "",
    ]
    return "\n".join(lines).encode()


def _verify_projections(
    files: Mapping[str, bytes],
    bundle: dict[str, Any],
    rows: list[dict[str, Any]],
    scope: str,
) -> None:
    facts = _facts(bundle, rows, scope)
    if _parse(files["report_facts.json"]) != facts:
        _fail("report_facts.json differs from independent raw recomputation")
    if _parse(files["processed_comparison.json"]) != bundle:
        _fail("processed_comparison.json differs from independent raw recomputation")
    reader = csv.DictReader(
        io.StringIO(files["processed_comparison.csv"].decode("utf-8"), newline="")
    )
    if reader.fieldnames != list(CSV_COLUMNS) or list(reader) != facts["metrics"]:
        _fail("processed_comparison.csv differs from independent raw recomputation")
    # A closed report grammar: all prose, all 47 metrics, populations, raw outcomes
    # and target/diagnostic blocks are checked against independently reduced facts.
    report = files["report.md"].decode("utf-8").splitlines()
    expected = [
        "# RCA evaluation measurements",
        "",
        "Scope: " + scope,
        "",
        *DISCLAIMER,
        "",
        f"Raw trials: {len(rows)}",
        f"Warmups retained: {facts['warmups']}",
        "Raw SHA-256: " + bundle["raw_outcomes_sha256"],
        "Source bundle SHA-256: " + facts["source_bundle_sha256"],
        "",
        "## Status accounting",
        "",
        "Status | Count",
        "--- | ---",
    ]
    expected.extend(
        s + " | " + str(sum(r["status"] == s for r in rows)) for s in STATUS_ORDER
    )
    expected.extend(
        [
            "",
            "## Populations",
            "",
            "```json",
            _json(bundle["breakdowns"]).decode(),
            "```",
            "",
            "## Exact metrics",
            "",
            "Partition | Method | Metric | Scope | Percentile | Numerator | Denominator | Value | Display | Unit | Reason",
            "--- | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---",
        ]
    )
    for row in facts["metrics"]:
        expected.append(
            " | ".join(
                row[k]
                for k in (
                    "partition",
                    "method_id",
                    "metric_name",
                    "timing_scope",
                    "percentile",
                    "numerator",
                    "denominator",
                    "value",
                    "display_decimal6",
                    "unit",
                    "reason",
                )
            )
        )
    expected.extend(
        [
            "",
            "## Targets beside measurements",
            "",
            "Targets: calibrated confidence >= 0.80; blind human explanation > 85/100; live end-to-end p90 < 45000000000 ns.",
            "No target is an assumed pass. Offline compute is not the live end-to-end target.",
            "",
            "```json",
            _json(bundle["targets"]).decode(),
            "```",
            "",
            "## Latency and confidence diagnostics",
            "",
            "```json",
            _json(
                dict(
                    latency=bundle["latency_diagnostics"],
                    confidence=bundle["confidence_diagnostics"],
                )
            ).decode(),
            "```",
            "",
            "## Every raw outcome (warmups included)",
            "",
            "```json",
            _json(facts["outcomes"]).decode(),
            "```",
        ]
    )
    if report != expected:
        _fail("report.md claim or outcome mismatch")
    for kind in FIGURE_METRICS:
        raw = files[f"figures/{kind}.svg"]
        if b"<!" in raw or b"<?" in raw:
            _fail("Unsafe SVG markup")
        tree = ET.fromstring(raw)
        ns = "{http://www.w3.org/2000/svg}"
        data = [
            dict(row)
            for row in facts["metrics"]
            if row["metric_name"] in FIGURE_METRICS[kind]
            and (kind != "latency" or row["percentile"] == "p90")
        ]
        if tree.tag != ns + "svg" or tree.attrib != dict(
            width="1400", height=str(70 + 26 * len(data)), role="img"
        ):
            _fail("Figure root or size mismatch")
        children = list(tree)
        if (
            any(list(c) for c in children[:3])
            or (tree.text or "").strip()
            or any((node.tail or "").strip() for node in tree.iter())
            or any(
                (node.text or "").strip()
                for node in tree.iter()
                if node.tag == ns + "g"
            )
        ):
            _fail("Figure leaf nesting or stray text rejected")
        if len(children) != len(data) + 3 or [c.tag for c in children[:3]] != [
            ns + "title",
            ns + "metadata",
            ns + "text",
        ]:
            _fail("Figure element mismatch")
        if (
            children[0].text != kind + " measurements"
            or children[0].attrib
            or children[1].attrib
            or _parse((children[1].text or "").encode()) != data
        ):
            _fail("Figure data mismatch")
        if (
            children[2].attrib != dict(x="10", y="24")
            or children[2].text
            != "Measured values; missing values retain their reason. Latency unit: ns."
        ):
            _fail("Figure qualifier mismatch")
        for i, row in enumerate(data):
            group = children[i + 3]
            parts = list(group)
            y = 54 + 26 * i
            v = Fraction(row["value"]) if row["value"] else Fraction(0)
            width = int(
                200
                * min(
                    Fraction(1),
                    max(Fraction(0), v / (45_000_000_000 if kind == "latency" else 1)),
                )
            )
            label = f"{row['partition']}:{row['method_id']} {row['metric_name']} {row['timing_scope']} = {row['value'] or 'UNAVAILABLE'} {row['unit']} {row['reason']}"
            if (
                group.tag != ns + "g"
                or group.attrib != {"data-row": str(i)}
                or len(parts) != 2
                or parts[0].tag != ns + "rect"
                or parts[0].attrib
                != dict(
                    x="1180",
                    y=str(y - 14),
                    width=str(width),
                    height="14",
                    fill="#236e94",
                )
                or list(parts[0])
                or parts[0].text
                or parts[1].tag != ns + "text"
                or parts[1].attrib != dict(x="10", y=str(y))
                or parts[1].text != label
                or list(parts[1])
            ):
                _fail("Figure plotted value or label mismatch")


def _validate_memory(
    files: Mapping[str, bytes],
    *,
    expected_raw_sha256: str,
    expected_protocol_sha256: str,
    expected_source_sha256: str,
    expected_verifier_sha256: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    for expected_pin in (
        expected_raw_sha256,
        expected_protocol_sha256,
        expected_source_sha256,
        expected_verifier_sha256,
    ):
        _pin(expected_pin)
    if not set(PRIMARY) <= files.keys():
        _fail("Missing primary artifacts")
    if len(files) > MAX_FILES or len({n.casefold() for n in files}) != len(files):
        _fail("Package file count or case collision")
    total = 0
    for name, raw in files.items():
        _rel(name)
        if type(raw) is not bytes or len(raw) > (
            MAX_RAW
            if name in ("raw_outcomes.jsonl", "source_observations.jsonl")
            else MAX_BLOB
        ):
            _fail("Artifact byte cap exceeded")
        total += len(raw)
        if name.endswith(".json"):
            _parse(raw)
        elif name.endswith(".jsonl"):
            for line in raw.splitlines():
                if len(line) > 131072:
                    _fail("JSONL record cap exceeded")
                _parse(line)
    if total > MAX_BYTES:
        _fail("Package byte cap exceeded")
    context = _parse(files["package_context.json"])
    if context["schema_version"] != SCHEMA or context["scope"] not in (
        "QUALIFICATION",
        "OFFICIAL",
    ):
        _fail("Package scope invalid")
    manifest = _parse(files["manifest.json"])
    entries: list[dict[str, Any]] = [
        dict(relative_path=n, bytes=len(files[n]), sha256=_sha(files[n]))
        for n in sorted(files)
        if n != "manifest.json"
    ]
    if manifest != dict(
        schema_version="rca-evaluation-manifest/1.0",
        protocol_fingerprint=context["protocol_fingerprint"],
        source_bundle_sha256=expected_source_sha256,
        files=entries,
        total_bytes=sum(e["bytes"] for e in entries),
    ):
        _fail("Manifest closed file set or identity mismatch")
    if (
        _sha(files["raw_outcomes.jsonl"]) != expected_raw_sha256
        or _sha(files["reporting_protocol.json"]) != expected_protocol_sha256
        or _sha(files["verification/verify_phase5_rca_evaluation.py"])
        != expected_verifier_sha256
    ):
        _fail("Expected raw/protocol/verifier pin mismatch")
    rows = _rows(files["raw_outcomes.jsonl"])
    if len({r["plan"]["trial_id"] for r in rows}) != len(rows):
        _fail("Duplicate raw trial")
    proto = _parse(files["reporting_protocol.json"])
    if _sha(_json(proto)) != context["protocol_fingerprint"] or any(
        r["protocol_fingerprint"] != context["protocol_fingerprint"] for r in rows
    ):
        _fail("Protocol fingerprint mismatch")
    for key, name in (("base_config", "evaluation_config.json"),):
        binding = proto[key]
        if (
            len(files[name]) != binding["bytes"]
            or _sha(files[name]) != binding["sha256"]
        ):
            _fail("Frozen config binding mismatch")
    config = _parse(files["evaluation_config.json"])
    binding = config["splits_manifest"]
    if (
        len(files["split_manifest.json"]) != binding["bytes"]
        or _sha(files["split_manifest.json"]) != binding["sha256"]
    ):
        _fail("Frozen split binding mismatch")
    split = _parse(files["split_manifest.json"])
    partitions = {p["partition_id"]: p for p in split["partitions"]}
    actual_partitions = {r["plan"]["key"]["partition"] for r in rows}
    if sorted(actual_partitions) != context["partitions"]:
        _fail("Partition set mismatch")
    truth_files = []
    for partition in sorted(actual_partitions):
        part = partitions[partition]
        for kind in ("runtime_file", "truth_file"):
            b = part[kind]
            if b is None:
                _fail("Unsupported missing partition runtime/truth input")
            name = "evaluator_inputs/" + b["relative_path"]
            if (
                name not in files
                or len(files[name]) != b["bytes"]
                or _sha(files[name]) != b["sha256"]
            ):
                _fail("Frozen partition input mismatch")
            if kind == "truth_file":
                truth_files.append(name)
        known = {e["case_id"]: e for e in part["entries"]}
        if any(
            r["plan"]["key"]["case_id"] not in known
            or r["plan"]["case_seed"] != known[r["plan"]["key"]["case_id"]]["case_seed"]
            for r in rows
            if r["plan"]["key"]["partition"] == partition
        ):
            _fail("Case/split seed mismatch")
    if truth_files != context["truth_files"]:
        _fail("Evaluator truth file set mismatch")
    topology = config["topologies_pin"]
    if (
        _sha(files["evaluator_inputs/topologies.json"]) != topology["sha256"]
        or len(files["evaluator_inputs/topologies.json"]) != topology["bytes"]
    ):
        _fail("Topology input mismatch")
    refs = _references(rows)
    for name, pin in refs.items():
        if (
            name not in files
            or len(files[name]) != pin["bytes"]
            or _sha(files[name]) != pin["sha256"]
        ):
            _fail("Raw reference mismatch: " + name)
    observations = [
        _parse(line) for line in files["source_observations.jsonl"].splitlines()
    ]
    observation_refs = _references(observations)
    if not observation_refs or any(
        n not in refs or refs[n] != p for n, p in observation_refs.items()
    ):
        _fail("Source observation index mismatch")
    if {r["source_observations"]["relative_path"] for r in rows} != set(
        observation_refs
    ):
        _fail("Source observation coverage mismatch")
    observed_cases = {o["case_id"]: o for o in observations}
    if len(observed_cases) != len(observations) or set(observed_cases) != {
        r["plan"]["key"]["case_id"] for r in rows
    }:
        _fail("Source observation case coverage mismatch")
    for r in rows:
        obs = observed_cases[r["plan"]["key"]["case_id"]]
        if obs["artifact"] != r["source_observations"] or obs["track"] != (
            "upstream_phase4"
            if r["plan"]["key"]["partition"] == "heldout_eval_upstream_phase4"
            else "isolated"
        ):
            _fail("Source observation lineage mismatch")
    bundle = _parse(files["captured_sources/application_bundle.json"])
    if _sha(_json(bundle)) != expected_source_sha256 or any(
        r["executed_source_bundle_sha256"] != expected_source_sha256 for r in rows
    ):
        _fail("Captured source bundle mismatch")
    source_pins = bundle["files"]
    if not source_pins or len({p["path"].casefold() for p in source_pins}) != len(
        source_pins
    ):
        _fail("Duplicate captured source")
    for p in source_pins:
        if _sha(files["captured_sources/" + _rel(p["path"])]) != p["sha256"]:
            _fail("Captured source bytes mismatch")
    cli = "scripts/run_phase5_rca_evaluation.py"
    source_plus_cli = _sha(
        _json(
            sorted(
                [[p["path"], p["sha256"]] for p in source_pins]
                + [[cli, _sha(files["captured_sources/" + cli])]],
                key=lambda p: (p[0], p[1]),
            )
        )
    )
    if (
        type(proto.get("methods")) is not list
        or len(proto["methods"]) != 6
        or proto["methods"] != config.get("methods")
    ):
        _fail("Frozen protocol method bindings mismatch")
    method_pins: dict[str, tuple[str, str]] = {}
    for item in proto["methods"]:
        if (
            type(item) is not dict
            or type(item.get("method_id")) is not str
            or type(item.get("policy_version")) is not str
        ):
            _fail("Invalid protocol method entry")
        mid = item["method_id"]
        if mid in method_pins:
            _fail("Duplicate protocol method")
        method_pins[mid] = (_pin(item["policy_fingerprint"]), item["policy_version"])
    up_slots = proto.get("upstream_child_slots")
    for row in rows:
        _validate_raw_row_and_cleanup(
            row,
            files=files,
            scope=context["scope"],
            method_pins=method_pins,
            source_plus_cli=source_plus_cli,
            upstream_child_slots=up_slots if type(up_slots) is list else None,
        )
    run = _parse(files["run_manifest.json"])
    if (
        run["source_bundle_sha256"] != expected_source_sha256
        or run["protocol_fingerprint"] != context["protocol_fingerprint"]
        or run["trials"] != [r["plan"] for r in rows]
        or any(r["code_revision"] != run["code_revision"] for r in rows)
    ):
        _fail("Run manifest differs from complete raw schedule")
    official = actual_partitions == {
        "heldout_eval_isolated",
        "heldout_eval_upstream_phase4",
    }
    if context["scope"] == "OFFICIAL":
        if run["schema_version"] != "rca-evaluation-runs/1.0":
            _fail("Official run manifest schema mismatch")
        if (
            not official
            or len(rows) != 2640
            or sum(not r["plan"]["key"]["warmup"] for r in rows) != 2400
        ):
            _fail("Incomplete official population")
        expected = {
            (p, f"{prefix}{i:02}", method["method_id"], warmup, rep)
            for p, prefix, count in (
                ("heldout_eval_isolated", "RCA-EVAL-ISO-", 24),
                ("heldout_eval_upstream_phase4", "RCA-EVAL-UP-", 16),
            )
            for i in range(1, count + 1)
            for method in proto["methods"]
            for warmup, repeats in ((True, range(1)), (False, range(10)))
            for rep in repeats
        }
        seen = {
            (
                r["plan"]["key"]["partition"],
                r["plan"]["key"]["case_id"],
                r["plan"]["key"]["method_id"],
                r["plan"]["key"]["warmup"],
                r["plan"]["key"]["repetition"],
            )
            for r in rows
        }
        if (
            expected != seen
            or sum(r["plan"]["planned_child_slots"] for r in rows) != 4224
        ):
            _fail("Official frozen Cartesian schedule mismatch")
    elif actual_partitions & {"heldout_eval_isolated", "heldout_eval_upstream_phase4"}:
        _fail("Held-out capture cannot be labelled qualification")
    return context, rows


def merge_capture_roots(
    capture_roots: Sequence[Path],
    merged_root: Path,
) -> dict[str, Any]:
    """Deterministically combine disjoint track capture roots without mutating inputs.

    Validates all referenced files against their bindings, rejects duplicate trial_ids,
    duplicate case_ids, conflicting content on shared paths, cross-root identity drift,
    or package file/byte cap overflow BEFORE creating ``merged_root``.
    """
    if len(capture_roots) < 2:
        _fail("merge_capture_roots requires at least two disjoint capture roots")
    resolved_roots = [root.resolve() for root in capture_roots]
    if len(set(resolved_roots)) != len(resolved_roots):
        _fail("Duplicate capture root passed to merge_capture_roots")
    _no_links(merged_root)
    if (
        merged_root.exists()
        or merged_root.is_symlink()
        or not merged_root.parent.is_dir()
    ):
        _fail("Merged capture destination must be fresh with an existing parent")

    merged_rows: list[dict[str, Any]] = []
    seen_trials: set[str] = set()
    merged_obs: list[dict[str, Any]] = []
    seen_cases: set[str] = set()
    blobs: dict[str, bytes] = {}
    protocol_fp: str | None = None
    source_sha: str | None = None
    code_rev: str | None = None
    partitions: set[str] = set()

    for root in capture_roots:
        _no_links(root)
        if not root.is_dir():
            _fail("Capture root must be an existing directory")
        raw = _read(root, "raw_outcomes.jsonl", MAX_RAW)
        rows = _rows(raw)
        if not rows:
            _fail("Capture root raw_outcomes.jsonl cannot be empty")
        obs_raw = _read(root, "source_observations.jsonl", MAX_RAW)
        obs_rows = [_parse(line) for line in obs_raw.splitlines()]
        if not obs_rows:
            _fail("Capture root source_observations.jsonl cannot be empty")
        for row in rows:
            plan = row.get("plan")
            key = plan.get("key") if type(plan) is dict else None
            tid = plan.get("trial_id") if type(plan) is dict else None
            if type(tid) is not str or type(key) is not dict:
                _fail("Malformed trial plan in capture root")
            if tid in seen_trials:
                _fail("Duplicate trial_id across merged capture roots")
            seen_trials.add(tid)
            part = key.get("partition")
            if type(part) is not str:
                _fail("Malformed partition in capture root")
            partitions.add(part)
            pfp = row.get("protocol_fingerprint")
            ssha = row.get("executed_source_bundle_sha256")
            crev = row.get("code_revision")
            if protocol_fp is None:
                protocol_fp, source_sha, code_rev = pfp, ssha, crev
            elif pfp != protocol_fp or ssha != source_sha or crev != code_rev:
                _fail("Cross-track protocol, source bundle or code_revision mismatch")
            merged_rows.append(row)

        for obs in obs_rows:
            cid = obs.get("case_id")
            if type(cid) is not str or not cid:
                _fail("Malformed source observation entry")
            if cid in seen_cases:
                _fail("Duplicate case_id across merged source_observations.jsonl")
            seen_cases.add(cid)
            merged_obs.append(obs)

        refs = _references(rows)
        refs.update(_references(obs_rows))
        for rel, pin in refs.items():
            payload = _read(root, rel, MAX_BLOB)
            if len(payload) != pin["bytes"] or _sha(payload) != pin["sha256"]:
                _fail("Capture reference pin mismatch during merge: " + rel)
            if rel in blobs:
                if blobs[rel] != payload:
                    _fail("Conflicting artifact bytes across capture roots: " + rel)
            else:
                blobs[rel] = payload

    merged_rows.sort(
        key=lambda r: (
            r["plan"]["key"]["partition"],
            r["plan"]["key"]["case_id"],
            r["plan"]["key"]["method_id"],
            not r["plan"]["key"]["warmup"],
            r["plan"]["key"]["repetition"],
        )
    )
    merged_obs.sort(key=lambda o: o["case_id"])

    raw_bytes = b"\n".join(_json(r) for r in merged_rows) + b"\n"
    obs_bytes = b"\n".join(_json(o) for o in merged_obs) + b"\n"
    if len(raw_bytes) > MAX_RAW or len(obs_bytes) > MAX_RAW:
        _fail("Merged JSONL exceeds MAX_RAW ceiling")

    all_files: dict[str, bytes] = {
        "raw_outcomes.jsonl": raw_bytes,
        "source_observations.jsonl": obs_bytes,
        **blobs,
    }
    if len(all_files) > MAX_FILES or len({n.casefold() for n in all_files}) != len(
        all_files
    ):
        _fail("Merged capture exceeds MAX_FILES cap or collides on path casing")
    total_bytes = sum(len(v) for v in all_files.values())
    if total_bytes > MAX_BYTES:
        _fail("Merged capture exceeds MAX_BYTES cap")

    merged_root.mkdir()
    for name in sorted(all_files):
        target = merged_root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as handle:
            handle.write(all_files[name])
            handle.flush()
            os.fsync(handle.fileno())

    return dict(
        merged_root=str(merged_root),
        raw_outcomes_sha256=_sha(raw_bytes),
        source_observations_sha256=_sha(obs_bytes),
        total_trials=len(merged_rows),
        partitions=sorted(partitions),
        cases=len(merged_obs),
        file_count=len(all_files),
        total_bytes=total_bytes,
        source_capture_roots=[str(r) for r in capture_roots],
    )


def build_package(
    capture_root: Path,
    *,
    repo_root: Path,
    source_snapshot: Path,
    expected_raw_sha256: str,
    expected_protocol_sha256: str,
    expected_source_sha256: str,
    expected_verifier_sha256: str,
    scope: str = "QUALIFICATION",
) -> dict[str, bytes]:
    """Validate sources/recompute before producing any output bytes or directories."""
    from app.rca import evaluation_metrics as metrics

    files: dict[str, bytes] = {}
    verifier = _independent(
        repo_root / "scripts/verify_phase5_rca_evaluation.py", expected_verifier_sha256
    )
    raw = _read(capture_root, "raw_outcomes.jsonl", MAX_RAW)
    if _sha(raw) != _pin(expected_raw_sha256):
        _fail("Raw source pin mismatch")
    rows = _rows(raw)
    protocol_raw = _read(
        repo_root, "research/configs/phase5_rca_reporting_protocol.json"
    )
    if _sha(protocol_raw) != _pin(expected_protocol_sha256):
        _fail("Protocol source pin mismatch")
    proto = _parse(protocol_raw)
    config = _parse(_read(repo_root, proto["base_config"]["relative_path"]))
    split_raw = _read(repo_root, config["splits_manifest"]["relative_path"])
    partitions = {p["partition_id"]: p for p in _parse(split_raw)["partitions"]}
    used = sorted({r["plan"]["key"]["partition"] for r in rows})
    truth: dict[str, Any] = {}
    independent_truth: dict[str, Any] = {}
    truth_files = []
    topopath = repo_root / config["topologies_pin"]["relative_path"]
    for name in used:
        part = partitions[name]
        for kind in ("runtime_file", "truth_file"):
            binding = part[kind]
            if binding is None:
                _fail("Missing partition input")
            files["evaluator_inputs/" + binding["relative_path"]] = _read(
                repo_root, binding["relative_path"]
            )
        truth_path = repo_root / part["truth_file"]["relative_path"]
        ds, binding, topos = metrics.load_truth_and_topologies(
            truth_path=truth_path, topologies_path=topopath
        )
        joined = metrics.build_joined_truth_map(
            truth_dataset=ds, truth_source_binding=binding, topologies=topos
        )
        if truth.keys() & joined.keys():
            _fail("Duplicate truth case")
        truth.update(joined)
        independent_truth.update(verifier["load_truth_map"](truth_path, topopath))
        truth_files.append("evaluator_inputs/" + part["truth_file"]["relative_path"])
    records, loaded_sha = metrics.load_raw_outcomes_jsonl(
        capture_root / "raw_outcomes.jsonl"
    )
    bundle = metrics.process_raw_outcomes(
        records,
        truth_map=truth,
        raw_outcomes_sha256=loaded_sha,
        protocol_fingerprint=rows[0]["protocol_fingerprint"],
        artifacts_root=capture_root,
    ).model_dump(mode="json")
    independently = verifier["recompute_from_raw"](
        rows,
        truth_map=independent_truth,
        raw_outcomes_sha256=loaded_sha,
        protocol_fingerprint=rows[0]["protocol_fingerprint"],
        artifacts_root=capture_root,
    )
    if bundle != independently or not bundle["source_bindings_verified"]:
        _fail("Producer/independent comparison mismatch")
    for name, pin in _references(rows).items():
        value = _read(capture_root, name)
        if len(value) != pin["bytes"] or _sha(value) != pin["sha256"]:
            _fail("Capture reference pin mismatch")
        files[name] = value
    files.update(
        {
            "evaluation_config.json": _read(
                repo_root, proto["base_config"]["relative_path"]
            ),
            "reporting_protocol.json": protocol_raw,
            "split_manifest.json": split_raw,
            "raw_outcomes.jsonl": raw,
            "source_observations.jsonl": _read(
                capture_root, "source_observations.jsonl", MAX_RAW
            ),
            "evaluator_inputs/topologies.json": _read(
                repo_root, config["topologies_pin"]["relative_path"]
            ),
            "verification/verify_phase5_rca_evaluation.py": _read(
                repo_root, "scripts/verify_phase5_rca_evaluation.py"
            ),
            "captured_sources/application_bundle.json": _read(
                source_snapshot, "application_bundle.json"
            ),
        }
    )
    sources = _parse(files["captured_sources/application_bundle.json"])
    for pin in sources["files"]:
        files["captured_sources/" + _rel(pin["path"])] = _read(
            source_snapshot, pin["path"]
        )
    files["captured_sources/scripts/run_phase5_rca_evaluation.py"] = _read(
        source_snapshot, "scripts/run_phase5_rca_evaluation.py"
    )
    context = dict(
        schema_version=SCHEMA,
        scope=scope,
        partitions=used,
        truth_files=truth_files,
        protocol_fingerprint=bundle["protocol_fingerprint"],
    )
    files["package_context.json"] = _json(context)
    files["run_manifest.json"] = _json(
        dict(
            schema_version="rca-evaluation-runs/1.0"
            if scope == "OFFICIAL"
            else "rca-evaluation-qualification-package-runs/1.0",
            protocol_fingerprint=bundle["protocol_fingerprint"],
            source_bundle_sha256=expected_source_sha256,
            code_revision=rows[0]["code_revision"],
            trials=[r["plan"] for r in rows],
        )
    )
    files["processed_comparison.json"] = _json(bundle)
    files["processed_comparison.csv"] = _csv_bytes(_csv_rows(bundle))
    facts = _facts(bundle, rows, scope)
    files["report_facts.json"] = _json(facts)
    files["report.md"] = _report(facts)
    for kind in FIGURE_METRICS:
        files[f"figures/{kind}.svg"] = _figure(_plot_data(facts, kind), kind)
    entries = [
        dict(relative_path=n, bytes=len(files[n]), sha256=_sha(files[n]))
        for n in sorted(files)
    ]
    files["manifest.json"] = _json(
        dict(
            schema_version="rca-evaluation-manifest/1.0",
            protocol_fingerprint=bundle["protocol_fingerprint"],
            source_bundle_sha256=expected_source_sha256,
            files=entries,
            total_bytes=sum(r["bytes"] for r in entries),
        )
    )
    _validate_memory(
        files,
        expected_raw_sha256=expected_raw_sha256,
        expected_protocol_sha256=expected_protocol_sha256,
        expected_source_sha256=expected_source_sha256,
        expected_verifier_sha256=expected_verifier_sha256,
    )
    _verify_projections(files, independently, rows, scope)
    return files


def verify_package(
    root: Path,
    *,
    expected_raw_sha256: str,
    expected_protocol_sha256: str,
    expected_source_sha256: str,
    expected_verifier_sha256: str,
    expected_manifest_sha256: str,
    observer: Any | None = None,
    parent_operation_id: str | None = None,
    observation_provenance: Any | None = None,
) -> dict[str, Any]:
    """Read-only complete verification; never calls the producer metrics or renderer."""
    from contextlib import nullcontext

    from app.rca.observability import active_observer, safe_merge_provenance

    obs = active_observer(observer)
    obs_prov = (
        safe_merge_provenance(observation_provenance) if obs is not None else None
    )
    verify_cm: Any = (
        obs.operation(
            "evaluation.verify",
            route="EVALUATION_VERIFICATION",
            provenance=obs_prov,
            parent_operation_id=parent_operation_id,
        )
        if obs is not None and obs_prov is not None
        else nullcontext(None)
    )
    with verify_cm as verify_span:
        try:
            _no_links(root)
            manifest_raw = _read(root, "manifest.json")
            if _sha(manifest_raw) != _pin(expected_manifest_sha256):
                _fail("Manifest trust pin mismatch")
            manifest = _parse(manifest_raw)
            names = [r["relative_path"] for r in manifest["files"]]
            if (
                len(names) + 1 > MAX_FILES
                or names != sorted(names)
                or len(set(names)) != len(names)
            ):
                _fail("Manifest path order/count mismatch")
            if (
                type(manifest.get("total_bytes")) is not int
                or manifest["total_bytes"] > MAX_BYTES
                or sum(r["bytes"] for r in manifest["files"]) != manifest["total_bytes"]
            ):
                _fail("Manifest total byte cap mismatch")
            actual = set()
            for p in root.rglob("*"):
                _no_links(p)
                if p.is_file():
                    actual.add(p.relative_to(root).as_posix())
                elif not p.is_dir():
                    _fail("Nonregular package entry")
            if actual != set(names) | {"manifest.json"}:
                _fail("Package closed file set mismatch")
            files = {
                name: _read(
                    root,
                    name,
                    MAX_RAW
                    if name in ("raw_outcomes.jsonl", "source_observations.jsonl")
                    else MAX_BLOB,
                )
                for name in actual
            }
            context, rows = _validate_memory(
                files,
                expected_raw_sha256=expected_raw_sha256,
                expected_protocol_sha256=expected_protocol_sha256,
                expected_source_sha256=expected_source_sha256,
                expected_verifier_sha256=expected_verifier_sha256,
            )
            verifier = _independent(
                root / "verification/verify_phase5_rca_evaluation.py",
                expected_verifier_sha256,
            )
            truth: dict[str, Any] = {}
            for name in context["truth_files"]:
                joined = verifier["load_truth_map"](
                    root / name, root / "evaluator_inputs/topologies.json"
                )
                if truth.keys() & joined.keys():
                    _fail("Duplicate truth case")
                truth.update(joined)
            bundle = verifier["recompute_from_raw"](
                rows,
                truth_map=truth,
                raw_outcomes_sha256=expected_raw_sha256,
                protocol_fingerprint=context["protocol_fingerprint"],
                artifacts_root=root,
            )
            _verify_projections(files, bundle, rows, context["scope"])
            result = dict(
                verified=True,
                verification_scope="complete_package",
                non_writing=True,
                scope=context["scope"],
                manifest_sha256=expected_manifest_sha256,
                raw_sha256=expected_raw_sha256,
                source_bundle_sha256=expected_source_sha256,
                files_checked=len(files),
                raw_trials=len(rows),
                source_bindings_verified=bundle["source_bindings_verified"],
            )
        except BaseException:
            if verify_span is not None:
                try:
                    verify_span.classify_failure(
                        failure_code="EVALUATION_FAILURE", recoverable=False
                    )
                except Exception:
                    pass
            raise

        if verify_span is not None:
            try:
                code_revs = {
                    r.get("code_revision")
                    for r in rows
                    if isinstance(r, dict) and type(r.get("code_revision")) is str
                }
                bind_kwargs: dict[str, Any] = {
                    "run_id": expected_manifest_sha256,
                    "executed_source_bundle_sha256": expected_source_sha256,
                }
                if len(code_revs) == 1:
                    bind_kwargs["code_revision"] = next(iter(code_revs))
                verify_span.bind(safe_merge_provenance(obs_prov, **bind_kwargs))
                verify_span.set_fields(
                    reported_failure_count=0, business_reason="VERIFIED"
                )
            except Exception:
                pass
        return result


def write_staging(
    files: Mapping[str, bytes], destination: Path, *, capture_root: Path, **pins: str
) -> dict[str, Any]:
    """No staging creation until finite, closed-set and independent checks succeed."""
    _no_links(destination)
    if (
        destination.exists()
        or destination.is_symlink()
        or not destination.parent.is_dir()
    ):
        _fail("Staging destination must be fresh with an existing parent")
    context, rows = _validate_memory(files, **pins)
    # Authenticate every referenced raw artifact against the original immutable
    # capture before trusting its independent reduction, not a forged mirror.
    for name in ("raw_outcomes.jsonl", *_references(rows)):
        if files[name] != _read(
            capture_root, name, MAX_RAW if name == "raw_outcomes.jsonl" else MAX_BLOB
        ):
            _fail("Staging differs from authenticated capture")
    # Existing pinned verifier reads the original capture; no temp filesystem or
    # producer monkeypatch is used for the fail-before-write check.
    verifier_path = (
        Path(__file__).resolve().parents[3] / "scripts/verify_phase5_rca_evaluation.py"
    )
    verifier = _independent(verifier_path, pins["expected_verifier_sha256"])
    truth: dict[str, Any] = {}
    split = _parse(files["split_manifest.json"])
    repo = Path(__file__).resolve().parents[3]
    config = _parse(files["evaluation_config.json"])
    for partition in split["partitions"]:
        if partition["partition_id"] in context["partitions"]:
            truth.update(
                verifier["load_truth_map"](
                    repo / partition["truth_file"]["relative_path"],
                    repo / config["topologies_pin"]["relative_path"],
                )
            )
    independent = verifier["recompute_from_raw"](
        rows,
        truth_map=truth,
        raw_outcomes_sha256=pins["expected_raw_sha256"],
        protocol_fingerprint=context["protocol_fingerprint"],
        artifacts_root=capture_root,
    )
    _verify_projections(files, independent, rows, context["scope"])
    destination.mkdir()
    # Any write fault retains the private incomplete attempt; never an official root.
    for name in sorted(files, key=lambda n: (n == "manifest.json", n)):
        p = destination / name
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("xb") as f:
            f.write(files[name])
            f.flush()
            os.fsync(f.fileno())
    return verify_package(
        destination, expected_manifest_sha256=_sha(files["manifest.json"]), **pins
    )


def _identity(path: Path) -> dict[str, Any]:
    s = path.stat()
    raw = path.read_bytes()
    return dict(
        bytes=len(raw),
        lines=len(raw.splitlines()),
        sha256=_sha(raw),
        mtime_ns=s.st_mtime_ns,
        read_only=not bool(s.st_mode & stat.S_IWRITE),
    )


def _rename_no_replace(source: Path, target: Path) -> None:
    if os.name == "nt":
        os.rename(source, target)
    elif sys.platform.startswith("linux"):
        libc = ctypes.CDLL(None, use_errno=True)
        try:
            fn = libc.renameat2
        except AttributeError:
            _fail("Native no-replace rename is unavailable")
        fn.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        fn.restype = ctypes.c_int
        if fn(-100, os.fsencode(source), -100, os.fsencode(target), 1) != 0:
            raise OSError(ctypes.get_errno(), "Native no-replace rename failed")
    else:
        _fail("Native no-replace rename is unavailable")


def publish_staging(
    staging: Path,
    destination: Path,
    receipt_path: Path,
    *,
    expected_manifest_sha256: str,
    stop_before_rename: bool = False,
    post_verify_timeout_seconds: int = 900,
    **pins: str,
) -> dict[str, Any]:
    """Caller-authorized publication only. Tests use disposable qualification roots."""
    if (
        type(post_verify_timeout_seconds) is not int
        or not 1 <= post_verify_timeout_seconds <= 3600
    ):
        _fail("Invalid post_verify_timeout_seconds bound")
    staging = staging.absolute()
    destination = destination.absolute()
    receipt_path = receipt_path.absolute()
    streams = {
        k: receipt_path.with_name(receipt_path.stem + "." + k + ".bin")
        for k in ("stdout", "stderr")
    }
    for p in (staging, destination, receipt_path, *streams.values()):
        _no_links(p)
    if staging.parent != destination.parent or staging == destination:
        _fail("Publication requires distinct same-parent staging and destination")
    if (
        destination.exists()
        or receipt_path.exists()
        or any(p.exists() for p in streams.values())
    ):
        _fail("Publication destination/receipt collision")
    if (
        any(
            p.is_relative_to(staging) or p.is_relative_to(destination)
            for p in (receipt_path, *streams.values())
        )
        or not receipt_path.parent.is_dir()
    ):
        _fail("Receipt and streams must be external with an existing parent")
    summary = verify_package(
        staging, expected_manifest_sha256=expected_manifest_sha256, **pins
    )
    for p in staging.rglob("*"):
        if p.is_file():
            p.chmod(p.stat().st_mode & ~stat.S_IWRITE)
    intended = {
        p.relative_to(staging).as_posix(): _identity(p)
        for p in staging.rglob("*")
        if p.is_file()
    }
    verify_package(staging, expected_manifest_sha256=expected_manifest_sha256, **pins)
    if stop_before_rename:
        _fail("Stopped before rename; private staging retained")
    _rename_no_replace(staging, destination)
    argv = [
        sys.executable,
        "-B",
        "-m",
        "app.rca.evaluation_artifacts",
        "--verify",
        str(destination),
        "--expected-manifest-sha256",
        expected_manifest_sha256,
    ]
    for name, value in pins.items():
        argv += ["--" + name.replace("_", "-"), value]
    start = datetime.now(timezone.utc).isoformat()
    tick = time.perf_counter_ns()
    child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    timed_out = False
    try:
        out, err = child.communicate(timeout=post_verify_timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        child.kill()
        out, err = child.communicate()
    elapsed = time.perf_counter_ns() - tick
    end = datetime.now(timezone.utc).isoformat()
    if len(out) > 1048576 or len(err) > 1048576:
        _fail("Post-verifier stream bound exceeded; published package retained")
    after = {
        p.relative_to(destination).as_posix(): _identity(p)
        for p in destination.rglob("*")
        if p.is_file()
    }
    try:
        verified = _parse(out) == summary
    except EvaluationArtifactError:
        verified = False
    passed = (
        child.returncode == 0
        and not timed_out
        and not err
        and verified
        and after == intended
    )
    stream_bindings = {}
    for key, data in (("stdout", out), ("stderr", err)):
        with streams[key].open("xb") as f:
            f.write(data)
        streams[key].chmod(streams[key].stat().st_mode & ~stat.S_IWRITE)
        stream_bindings[key] = dict(
            path=str(streams[key]), identity=_identity(streams[key])
        )
    receipt = dict(
        schema_version="rca-evaluation-publication-receipt/1.0",
        verified=passed,
        root=str(destination),
        manifest_sha256=expected_manifest_sha256,
        files=intended,
        non_writing=after == intended,
        verifier=dict(
            argv=argv,
            pid=child.pid,
            exit_code=child.returncode,
            timed_out=timed_out,
            started_utc=start,
            ended_utc=end,
            elapsed_ns=elapsed,
            streams=stream_bindings,
        ),
        publisher_source_sha256=_sha(Path(__file__).read_bytes()),
        pins=pins,
        summary=summary,
    )
    with receipt_path.open("xb") as f:
        f.write(_json(receipt))
    receipt_path.chmod(receipt_path.stat().st_mode & ~stat.S_IWRITE)
    if not passed:
        _fail(
            "Published package failed post-validation; package and external receipt retained"
        )
    return receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify", type=Path)
    mode.add_argument(
        "--build", type=Path, help="Authenticated retained capture directory"
    )
    mode.add_argument("--publish-staging", type=Path)
    for name in ("raw", "protocol", "source", "verifier", "manifest"):
        parser.add_argument(
            "--expected-" + name + "-sha256", required=name != "manifest"
        )
    parser.add_argument("--destination", type=Path)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--source-snapshot", type=Path)
    parser.add_argument(
        "--repo-root", type=Path, default=Path(__file__).resolve().parents[3]
    )
    parser.add_argument(
        "--scope", choices=("QUALIFICATION", "OFFICIAL"), default="QUALIFICATION"
    )
    args = parser.parse_args(argv)
    pins = {
        "expected_" + n + "_sha256": getattr(args, "expected_" + n + "_sha256")
        for n in ("raw", "protocol", "source", "verifier")
    }
    try:
        if args.verify:
            result = verify_package(
                args.verify,
                expected_manifest_sha256=args.expected_manifest_sha256,
                **pins,
            )
        elif args.build:
            if args.destination is None or args.source_snapshot is None:
                parser.error("Build requires --destination and --source-snapshot")
            files = build_package(
                args.build,
                repo_root=args.repo_root,
                source_snapshot=args.source_snapshot,
                scope=args.scope,
                **pins,
            )
            result = write_staging(
                files, args.destination, capture_root=args.build, **pins
            )
        else:
            if args.destination is None or args.receipt is None:
                parser.error("Publication requires --destination and --receipt")
            result = publish_staging(
                args.publish_staging,
                args.destination,
                args.receipt,
                expected_manifest_sha256=args.expected_manifest_sha256,
                **pins,
            )
        print(_json(result).decode())
        return 0
    except (ValueError, OSError, KeyError, TypeError, ET.ParseError):
        print(
            _json(
                dict(
                    verified=False,
                    error="RCA artifact validation/publication failed; no success receipt is implied",
                )
            ).decode(),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
