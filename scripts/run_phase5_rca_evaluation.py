"""Bounded Phase 5 RCA evaluation runner and isolated truth-free worker (Task 5.12-E1).

Execution modes:
- ``--worker`` (internal): Executes one truth-free child trial from stdin using
  approved public RCA stages. Never imports ``app.rca.fixtures`` or opens truth.
- ``--qualify-development``: Runs E1 qualification across frozen development
  cases and fixed methods. Never touches held-out evaluation partitions.
- Official V1 track flags (``--config``, ``--protocol``, ``--track``,
  ``--run-manifest``, ``--output``, ``--expected-source-sha256``): Authenticates
  run manifest and source bundle before dispatch; requires explicit
  ``--authorize-heldout-v1`` so held-out evaluation remains unstarted during E1.

No metric calculation, report/figure publication, or M1 work occurs here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any, cast

REPO = Path(__file__).resolve().parents[1]
BACKEND = REPO / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from app.rca import evaluation as ev  # noqa: E402
from app.rca import evaluation_runtime as rt  # noqa: E402


def _emit_frame(frame: dict[str, Any]) -> None:
    print(
        json.dumps(
            frame,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ),
        flush=True,
    )


_FORBIDDEN_WORKER_FILE_TOKENS: tuple[str, ...] = (
    "truth_dev.json",
    "truth_cal.json",
    "truth_eval_isolated.json",
    "truth_eval_upstream.json",
    "qualification_controls.json",
    "rca_evaluation_oracles.json",
    "splits_manifest.json",
)


def _install_worker_truth_file_guard() -> None:
    """Block any filesystem open of truth/oracle/manifest files inside worker process."""

    def _audit(event: str, args: tuple[Any, ...]) -> None:
        if event == "open" and args:
            target = str(args[0]).replace("\\", "/").lower()
            if any(tok in target for tok in _FORBIDDEN_WORKER_FILE_TOKENS):
                raise rt.TruthBoundaryViolationError(
                    "Worker process attempted to open a forbidden truth or oracle file"
                )

    sys.addaudithook(_audit)


def worker_main() -> None:
    """Truth-free child process entry point; reads closed request bytes on stdin."""
    _install_worker_truth_file_guard()
    raw = sys.stdin.buffer.read(ev.MAX_EVALUATION_BYTES + 1)
    try:
        if len(raw) > ev.MAX_EVALUATION_BYTES:
            raise rt.EvaluationRuntimeError("Worker stdin payload exceeds ceiling")
        rt.assert_truth_free_dispatch_payload(raw)
        request = rt.WorkerDispatchRequest.model_validate_json(raw)
        artifact_dir_env = os.environ.get("AEGISOPS_WORKER_ARTIFACT_DIR", "")
        if not artifact_dir_env:
            raise rt.EvaluationRuntimeError(
                "Missing AEGISOPS_WORKER_ARTIFACT_DIR for worker output"
            )
        result = rt.execute_runtime_trial(
            request, artifact_output_dir=Path(artifact_dir_env)
        )
    except Exception as exc:
        status, stage, code = rt.classify_worker_exception(exc)
        _emit_frame(
            {
                "failure_code": code,
                "failure_stage": stage,
                "kind": "failure",
                "status": status,
                "worker_pid": os.getpid(),
            }
        )
        raise SystemExit(3 if status == "CAPACITY_REJECTED" else 2) from None

    _emit_frame(
        {
            "kind": "result",
            "value": result.model_dump(mode="json"),
            "worker_pid": os.getpid(),
        }
    )


def _run_development_qualification(args: argparse.Namespace) -> None:
    if args.output is None:
        raise SystemExit("--output is required for --qualify-development")
    all_methods = tuple(sorted(rt.build_ablation_rca_policies().keys()))
    if args.methods:
        chosen_methods = tuple(
            cast(ev.MethodId, m.strip()) for m in args.methods.split(",") if m.strip()
        )
        unknown = [m for m in chosen_methods if m not in all_methods]
        if unknown:
            raise SystemExit(f"Unknown method_id(s): {unknown}")
    else:
        chosen_methods = tuple(cast(ev.MethodId, m) for m in all_methods)

    chosen_cases = (
        tuple(c.strip() for c in args.cases.split(",") if c.strip())
        if args.cases
        else None
    )
    protocol, protocol_fp, prepared_map = rt.load_development_qualification_inputs(
        REPO, case_ids=chosen_cases
    )
    ordered_case_ids = tuple(sorted(prepared_map.keys()))
    plans = rt.build_development_trial_plans(
        case_ids=ordered_case_ids,
        method_ids=chosen_methods,
        warmups=args.warmups,
        measured=args.measured,
    )
    budgets = rt.ExecutionBudgets()
    ledger = rt.RawCaptureLedger(args.output, budgets=budgets)
    worker_cmd = (sys.executable, "-B", str(Path(__file__).resolve()), "--worker")

    outcomes: list[rt.QualificationRawTrialOutcome] = []
    for plan in plans:
        outcome = rt.run_evaluation_trial(
            plan=plan,
            prepared=prepared_map[plan.key.case_id],
            protocol_fingerprint=protocol_fp,
            repo_root=REPO,
            ledger=ledger,
            worker_command=worker_cmd,
            worker_cwd=BACKEND,
            budgets=budgets,
        )
        assert isinstance(outcome, rt.QualificationRawTrialOutcome)
        outcomes.append(outcome)

    input_proof = rt.verify_identical_method_inputs(outcomes)
    repeat_proof = rt.verify_repeat_semantic_equality(outcomes)
    status_counts: dict[str, int] = {}
    for rec in outcomes:
        status_counts[rec.status] = status_counts.get(rec.status, 0) + 1

    summary = {
        "cases": list(ordered_case_ids),
        "completed_trials": len(outcomes),
        "heldout_evaluation_started": False,
        "identical_input_fingerprints": input_proof,
        "m1_started": False,
        "methods": list(chosen_methods),
        "metrics_calculated": False,
        "planned_trials": len(plans),
        "protocol_fingerprint": protocol_fp,
        "protocol_version": protocol.protocol_version,
        "repeat_semantic_pairs_verified": len(repeat_proof),
        "scope": "E1_DEVELOPMENT_QUALIFICATION",
        "status_counts": dict(sorted(status_counts.items())),
    }
    ledger.write_summary(summary)
    print(json.dumps(summary, sort_keys=True))


def _run_official_track(args: argparse.Namespace) -> None:
    if not args.authorize_heldout_v1:
        raise SystemExit(
            "Held-out evaluation execution is blocked until explicit V1 authorization "
            "(--authorize-heldout-v1). In E1, held-out evaluation must remain unstarted."
        )
    missing = [
        flag
        for flag, val in (
            ("--config", args.config),
            ("--protocol", args.protocol),
            ("--track", args.track),
            ("--run-manifest", args.run_manifest),
            ("--output", args.output),
            ("--expected-source-sha256", args.expected_source_sha256),
            ("--expected-protocol-sha256", args.expected_protocol_sha256),
            ("--expected-a1-sha256", args.expected_a1_sha256),
        )
        if val is None
    ]
    if missing:
        raise SystemExit(f"Official V1 execution requires: {', '.join(missing)}")

    protocol_raw = args.protocol.read_bytes()
    if hashlib.sha256(protocol_raw).hexdigest() != args.expected_protocol_sha256:
        raise SystemExit("Reporting protocol SHA-256 differs from expected pin")
    protocol = ev.deserialize_evaluation_contract(protocol_raw, ev.ReportingProtocol)
    if protocol.a1_protocol_sha256 != args.expected_a1_sha256:
        raise SystemExit("Reporting protocol A1 authority pin mismatch")
    expected_protocol_sha = args.expected_protocol_sha256
    expected_a1_sha = args.expected_a1_sha256

    live_bundle_sha, _ = rt.compute_source_hashes_digest(
        REPO, (Path(__file__).resolve(),)
    )
    if live_bundle_sha != args.expected_source_sha256:
        raise SystemExit("Executed source bundle SHA-256 differs from expected pin")

    code_revision = rt.capture_git_code_revision(REPO)
    run_manifest = ev.deserialize_evaluation_contract(
        args.run_manifest.read_bytes(), ev.RunManifest
    )
    bound_manifest = ev.validate_run_manifest_binding(
        run_manifest,
        protocol=protocol,
        expected_source_bundle_sha256=args.expected_source_sha256,
        expected_code_revision=code_revision,
    )

    _, protocol_fp, prepared_map = rt.load_official_track_inputs(
        repo_root=REPO,
        workspace_root=args.workspace.resolve(),
        track=args.track,
        reporting_protocol_path=args.protocol,
        base_config_path=args.config,
        expected_protocol_sha256=expected_protocol_sha,
        expected_a1_sha256=expected_a1_sha,
    )
    target_partition: ev.Partition = (
        "heldout_eval_isolated"
        if args.track == "isolated"
        else "heldout_eval_upstream_phase4"
    )
    track_plans = tuple(
        t for t in bound_manifest.trials if t.key.partition == target_partition
    )
    budgets = rt.ExecutionBudgets()
    ledger = rt.RawCaptureLedger(args.output, budgets=budgets)
    worker_cmd = (sys.executable, "-B", str(Path(__file__).resolve()), "--worker")

    outcomes: list[ev.RawTrialOutcome] = []
    for plan in track_plans:
        outcome = rt.run_evaluation_trial(
            plan=plan,
            prepared=prepared_map[plan.key.case_id],
            protocol_fingerprint=protocol_fp,
            repo_root=REPO,
            ledger=ledger,
            worker_command=worker_cmd,
            worker_cwd=BACKEND,
            budgets=budgets,
        )
        assert isinstance(outcome, ev.RawTrialOutcome)
        outcomes.append(outcome)

    input_proof = rt.verify_identical_method_inputs(outcomes)
    repeat_proof = rt.verify_repeat_semantic_equality(outcomes)
    summary = {
        "completed_trials": len(outcomes),
        "heldout_evaluation_started": True,
        "identical_input_fingerprints": input_proof,
        "metrics_calculated": False,
        "planned_trials": len(track_plans),
        "protocol_fingerprint": protocol_fp,
        "repeat_semantic_pairs_verified": len(repeat_proof),
        "scope": f"V1_OFFICIAL_{args.track.upper()}",
        "track": args.track,
    }
    ledger.write_summary(summary)
    print(json.dumps(summary, sort_keys=True))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--qualify-development",
        action="store_true",
        help="Run E1 harness qualification on frozen development cases only.",
    )
    parser.add_argument("--cases", type=str, default=None)
    parser.add_argument("--methods", type=str, default=None)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--measured", type=int, default=1)
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--protocol", type=Path, default=None)
    parser.add_argument("--track", choices=("isolated", "upstream"), default=None)
    parser.add_argument("--run-manifest", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--workspace", type=Path, default=REPO.parent)
    parser.add_argument("--expected-source-sha256", type=str, default=None)
    parser.add_argument("--expected-protocol-sha256", type=str, default=None)
    parser.add_argument("--expected-a1-sha256", type=str, default=None)
    parser.add_argument(
        "--authorize-heldout-v1",
        action="store_true",
        help="Explicit V1 gate required to run held-out tracks.",
    )
    parser.add_argument("--publish-staging", type=Path, default=None)
    parser.add_argument("--destination", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.publish_staging is not None or args.destination is not None:
        raise SystemExit(
            "Publication (--publish-staging/--destination) belongs to P1/R1 and is not active in E1."
        )
    if args.worker:
        worker_main()
        return
    if args.qualify_development:
        _run_development_qualification(args)
        return
    if args.track is not None or args.run_manifest is not None:
        _run_official_track(args)
        return
    parser.error(
        "Specify --qualify-development for E1 qualification, or V1 official track arguments."
    )


if __name__ == "__main__":
    main()
