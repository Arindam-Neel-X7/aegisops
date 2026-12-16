"""P1 artifact, independent projection and atomic publication qualification.

Mandatory tests use the pinned portable regression payloads with an explicitly
synthetic unit-only source declaration, never a fabricated new worker execution.
Actual current-source development capture is qualified separately and retained
outside the repository. No scratch dependency, held-out run or network fixture.
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import stat
from typing import Any
import zipfile

import pytest

from app.rca import evaluation_artifacts as art

REPO = Path(__file__).resolve().parents[2]
ARCHIVE = REPO / "backend/tests/fixtures/rca_evaluation_dev_capture.zip"


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def data(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()


def rebind(files: dict[str, bytes]) -> dict[str, bytes]:
    result = dict(files)
    manifest = json.loads(result["manifest.json"])
    entries = [
        dict(relative_path=n, bytes=len(result[n]), sha256=sha(result[n]))
        for n in sorted(result)
        if n != "manifest.json"
    ]
    manifest.update(files=entries, total_bytes=sum(r["bytes"] for r in entries))
    result["manifest.json"] = data(manifest)
    return result


def save_unchecked(files: dict[str, bytes], root: Path) -> None:
    root.mkdir()
    for name, raw in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)


@pytest.fixture(scope="module")
def fixture(tmp_path_factory):
    root = tmp_path_factory.mktemp("p1_synthetic")
    capture = root / "capture"
    capture.mkdir()
    raw = ARCHIVE.read_bytes()
    assert (
        sha(raw) == "ebd95ac9fc6e2215e96ef9ee5234a16206ab4b2ee551437369b50ff6bbb269fd"
    )
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        manifest = json.loads(z.read("capture_manifest.json"))
        assert set(z.namelist()) == {r["relative_path"] for r in manifest["files"]} | {
            "capture_manifest.json"
        }
        for row in manifest["files"]:
            assert (
                ".." not in Path(row["relative_path"]).parts
                and not Path(row["relative_path"]).is_absolute()
            )
            content = z.read(row["relative_path"])
            assert len(content) == row["bytes"] and sha(content) == row["sha256"]
            p = capture / row["relative_path"]
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
    # This declaration is unit-test data, not a claim these bytes ran a worker.
    snapshot = root / "synthetic_sources"
    name = "backend/app/rca/unit_fixture.py"
    cli = "scripts/run_phase5_rca_evaluation.py"
    for rel in (name, cli):
        p = snapshot / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"# Synthetic unit fixture. Not an executed worker.\n")
    bundle = dict(
        schema_version="rca-runtime-source-bundle/1.0",
        files=[dict(path=name, sha256=sha((snapshot / name).read_bytes()))],
    )
    (snapshot / "application_bundle.json").write_bytes(data(bundle))
    bundle_sha = sha(data(bundle))
    combined = sha(
        data(
            sorted(
                [
                    [name, bundle["files"][0]["sha256"]],
                    [cli, sha((snapshot / cli).read_bytes())],
                ],
                key=lambda x: (x[0], x[1]),
            )
        )
    )
    rows = [
        json.loads(line)
        for line in (capture / "raw_outcomes.jsonl").read_bytes().splitlines()
    ]
    for row in rows:
        row.update(
            executed_source_bundle_sha256=bundle_sha,
            source_hashes_before=combined,
            source_hashes_after=combined,
        )
        p = capture / row["cleanup_evidence"]["relative_path"]
        clean = json.loads(p.read_bytes())
        clean.update(source_hashes_before=combined, source_hashes_after=combined)
        p.write_bytes(data(clean))
        row["cleanup_evidence"].update(
            bytes=p.stat().st_size, sha256=sha(p.read_bytes())
        )
    (capture / "raw_outcomes.jsonl").write_bytes(
        b"\n".join(data(row) for row in rows) + b"\n"
    )
    pins = dict(
        expected_raw_sha256=sha((capture / "raw_outcomes.jsonl").read_bytes()),
        expected_protocol_sha256=sha(
            (REPO / "research/configs/phase5_rca_reporting_protocol.json").read_bytes()
        ),
        expected_source_sha256=bundle_sha,
        expected_verifier_sha256=sha(
            (REPO / "scripts/verify_phase5_rca_evaluation.py").read_bytes()
        ),
    )
    files = art.build_package(capture, repo_root=REPO, source_snapshot=snapshot, **pins)
    return dict(root=root, capture=capture, snapshot=snapshot, pins=pins, files=files)


def test_exact_primary_outputs_and_independent_roundtrip(fixture, tmp_path):
    files = fixture["files"]
    assert set(art.PRIMARY) <= files.keys()
    assert all(
        name in files
        for name in (
            "report_facts.json",
            "package_context.json",
            "verification/verify_phase5_rca_evaluation.py",
        )
    )
    stage = tmp_path / "private"
    result = art.write_staging(
        files, stage, capture_root=fixture["capture"], **fixture["pins"]
    )
    assert (
        result["verified"]
        and result["verification_scope"] == "complete_package"
        and result["raw_trials"] == 24
    )
    before = {str(p): p.read_bytes() for p in stage.rglob("*") if p.is_file()}
    assert (
        art.verify_package(
            stage,
            expected_manifest_sha256=sha(files["manifest.json"]),
            **fixture["pins"],
        )
        == result
    )
    assert before == {str(p): p.read_bytes() for p in stage.rglob("*") if p.is_file()}
    assert json.loads(files["report_facts.json"])["status_counts"] == dict(
        COMPLETE=9,
        AMBIGUOUS=5,
        INSUFFICIENT_CONTEXT=10,
        NO_INCIDENT=0,
        PARTIAL_FAILURE=0,
        UPSTREAM_FAILURE=0,
        TIMEOUT=0,
        RUNTIME_ERROR=0,
        CAPACITY_REJECTED=0,
    )


@pytest.mark.parametrize("name", art.PRIMARY)
def test_missing_each_primary_fails_before_staging(fixture, tmp_path, name):
    files = dict(fixture["files"])
    files.pop(name)
    with pytest.raises(art.EvaluationArtifactError, match="primary"):
        art.write_staging(
            files,
            tmp_path / "absent",
            capture_root=fixture["capture"],
            **fixture["pins"],
        )
    assert not (tmp_path / "absent").exists()


@pytest.mark.parametrize(
    "name",
    [
        "processed_comparison.json",
        "processed_comparison.csv",
        "report_facts.json",
        "report.md",
        "figures/ranking.svg",
        "figures/coverage.svg",
        "figures/latency.svg",
    ],
)
def test_projection_mutations_with_matching_manifest_reject(fixture, tmp_path, name):
    files = dict(fixture["files"])
    if name.endswith(".json"):
        obj = json.loads(files[name])
        obj["raw_outcomes_sha256"] = "f" * 64
        files[name] = data(obj)
    elif name.endswith(".csv"):
        files[name] = files[name].replace(b",1/1,", b",17/13,", 1)
        assert files[name] != fixture["files"][name]
    elif name.endswith(".md"):
        files[name] = files[name].replace(b"Scope: QUALIFICATION", b"Scope: OFFICIAL")
    else:
        files[name] = (
            files[name].replace(b'width="0"', b'width="199"', 1)
            if b'width="0"' in files[name]
            else files[name].replace(b'width="200"', b'width="199"', 1)
        )
        assert files[name] != fixture["files"][name]
    files = rebind(files)
    root = tmp_path / "mutant"
    save_unchecked(files, root)
    with pytest.raises(art.EvaluationArtifactError):
        art.verify_package(
            root,
            expected_manifest_sha256=sha(files["manifest.json"]),
            **fixture["pins"],
        )


@pytest.mark.parametrize(
    "raw",
    [
        b'{"n":NaN}',
        b'{"n":Infinity}',
        b'{"n":-Infinity}',
        b'{"n":1e999}',
        b'{"n":1,"n":2}',
    ],
)
def test_nonfinite_duplicate_json_fails_before_write(fixture, tmp_path, raw):
    files = dict(fixture["files"])
    files["report_facts.json"] = raw
    files = rebind(files)
    with pytest.raises(art.EvaluationArtifactError):
        art.write_staging(
            files,
            tmp_path / "absent",
            capture_root=fixture["capture"],
            **fixture["pins"],
        )
    assert not (tmp_path / "absent").exists()


@pytest.mark.parametrize(
    "bad",
    [
        "../escape.json",
        "/absolute",
        "C:/alternate",
        "a\\b",
        "a/../b",
        "CON.json",
        "a/thing.",
        "a/thing ",
    ],
)
def test_unsafe_paths_fail_before_write(fixture, tmp_path, bad):
    files = dict(fixture["files"])
    files[bad] = b"{}"
    with pytest.raises(art.EvaluationArtifactError):
        art.write_staging(
            files,
            tmp_path / "absent",
            capture_root=fixture["capture"],
            **fixture["pins"],
        )
    assert not (tmp_path / "absent").exists()


def test_package_caps_and_case_collisions_fail_before_write(
    fixture, tmp_path, monkeypatch
):
    files = dict(fixture["files"])
    files["REPORT.md"] = files["report.md"]
    with pytest.raises(art.EvaluationArtifactError, match="collision"):
        art.write_staging(
            files,
            tmp_path / "absent",
            capture_root=fixture["capture"],
            **fixture["pins"],
        )
    monkeypatch.setattr(art, "MAX_BYTES", 1)
    with pytest.raises(art.EvaluationArtifactError, match="cap"):
        art.write_staging(
            fixture["files"],
            tmp_path / "absent",
            capture_root=fixture["capture"],
            **fixture["pins"],
        )
    assert not (tmp_path / "absent").exists()


def test_false_official_label_and_unresolved_pin_reject(fixture, tmp_path):
    files = dict(fixture["files"])
    context = json.loads(files["package_context.json"])
    context["scope"] = "OFFICIAL"
    files["package_context.json"] = data(context)
    files = rebind(files)
    with pytest.raises(art.EvaluationArtifactError, match="Official|official"):
        art.write_staging(
            files,
            tmp_path / "absent",
            capture_root=fixture["capture"],
            **fixture["pins"],
        )
    pins = dict(fixture["pins"])
    pins["expected_source_sha256"] = "<unresolved>"
    with pytest.raises(art.EvaluationArtifactError, match="pin"):
        art.write_staging(
            fixture["files"],
            tmp_path / "absent",
            capture_root=fixture["capture"],
            **pins,
        )
    assert not (tmp_path / "absent").exists()


def test_manifest_pin_extra_file_and_reference_reject(fixture, tmp_path):
    files = fixture["files"]
    root = tmp_path / "pkg"
    save_unchecked(files, root)
    with pytest.raises(art.EvaluationArtifactError, match="trust pin"):
        art.verify_package(root, expected_manifest_sha256="f" * 64, **fixture["pins"])
    (root / "extra.json").write_bytes(b"{}")
    with pytest.raises(art.EvaluationArtifactError, match="closed"):
        art.verify_package(
            root,
            expected_manifest_sha256=sha(files["manifest.json"]),
            **fixture["pins"],
        )
    (root / "extra.json").unlink()
    name = next(n for n in files if n.startswith("streams/"))
    (root / name).write_bytes(b"tampered")
    with pytest.raises(art.EvaluationArtifactError, match="identity"):
        art.verify_package(
            root,
            expected_manifest_sha256=sha(files["manifest.json"]),
            **fixture["pins"],
        )


def test_native_publication_preserves_all_five_identity_fields(fixture, tmp_path):
    files = fixture["files"]
    stage = tmp_path / "stage"
    save_unchecked(files, stage)
    dest = tmp_path / "published"
    receipt = tmp_path / "external_receipt.json"
    result = art.publish_staging(
        stage,
        dest,
        receipt,
        expected_manifest_sha256=sha(files["manifest.json"]),
        **fixture["pins"],
    )
    assert (
        not stage.exists()
        and result["verified"]
        and result["non_writing"]
        and result["verifier"]["exit_code"] == 0
    )
    assert result["verifier"]["pid"] > 0 and result["verifier"]["elapsed_ns"] > 0
    assert result["files"] == {
        p.relative_to(dest).as_posix(): art._identity(p)
        for p in dest.rglob("*")
        if p.is_file()
    }
    assert all(row["read_only"] for row in result["files"].values())
    assert not (receipt.stat().st_mode & stat.S_IWRITE)
    assert Path(result["verifier"]["streams"]["stderr"]["path"]).read_bytes() == b""


def test_existing_collision_and_stop_before_rename(fixture, tmp_path):
    files = fixture["files"]
    stage = tmp_path / "stage"
    save_unchecked(files, stage)
    dest = tmp_path / "exists"
    dest.mkdir()
    marker = dest / "marker"
    marker.write_bytes(b"preserve")
    with pytest.raises(art.EvaluationArtifactError, match="collision"):
        art.publish_staging(
            stage,
            dest,
            tmp_path / "receipt.json",
            expected_manifest_sha256=sha(files["manifest.json"]),
            **fixture["pins"],
        )
    assert marker.read_bytes() == b"preserve" and stage.exists()
    fresh = tmp_path / "fresh"
    with pytest.raises(art.EvaluationArtifactError, match="before rename"):
        art.publish_staging(
            stage,
            fresh,
            tmp_path / "receipt.json",
            stop_before_rename=True,
            expected_manifest_sha256=sha(files["manifest.json"]),
            **fixture["pins"],
        )
    assert (
        stage.exists()
        and not fresh.exists()
        and not (tmp_path / "receipt.json").exists()
    )


def test_native_late_collision_and_rename_fault(fixture, tmp_path, monkeypatch):
    files = fixture["files"]
    stage = tmp_path / "stage"
    save_unchecked(files, stage)
    dest = tmp_path / "late"
    original = art._rename_no_replace

    def collide(source, target):
        target.mkdir()
        (target / "marker").write_bytes(b"late")
        original(source, target)

    monkeypatch.setattr(art, "_rename_no_replace", collide)
    with pytest.raises(OSError):
        art.publish_staging(
            stage,
            dest,
            tmp_path / "receipt.json",
            expected_manifest_sha256=sha(files["manifest.json"]),
            **fixture["pins"],
        )
    assert (
        stage.exists()
        and (dest / "marker").read_bytes() == b"late"
        and not (tmp_path / "receipt.json").exists()
    )

    def fault(source, target):
        raise OSError("injected native fault")

    monkeypatch.setattr(art, "_rename_no_replace", fault)
    with pytest.raises(OSError):
        art.publish_staging(
            stage,
            tmp_path / "fresh",
            tmp_path / "receipt.json",
            expected_manifest_sha256=sha(files["manifest.json"]),
            **fixture["pins"],
        )
    assert stage.exists() and not (tmp_path / "fresh").exists()


def test_symlink_parent_rejected_if_available(fixture, tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        # Native symlinks need privilege on Windows. Exercise the actual reparse
        # predicate in that case, rather than claiming a symlink test passed.
        from types import SimpleNamespace

        link.mkdir()
        original = Path.lstat

        def flagged(path):
            if path == link:
                return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400)
            return original(path)

        monkeypatch.setattr(Path, "lstat", flagged)
        with pytest.raises(art.EvaluationArtifactError, match="reparse"):
            art.write_staging(
                fixture["files"],
                link / "absent",
                capture_root=fixture["capture"],
                **fixture["pins"],
            )
        assert not (target / "absent").exists()
        return
    with pytest.raises(art.EvaluationArtifactError, match="reparse"):
        art.write_staging(
            fixture["files"],
            link / "absent",
            capture_root=fixture["capture"],
            **fixture["pins"],
        )
    assert not (target / "absent").exists()


def test_build_is_deterministic_and_immutable(fixture):
    before = {
        str(p): sha(p.read_bytes())
        for p in fixture["capture"].rglob("*")
        if p.is_file()
    }
    again = art.build_package(
        fixture["capture"],
        repo_root=REPO,
        source_snapshot=fixture["snapshot"],
        **fixture["pins"],
    )
    assert again == fixture["files"]
    assert before == {
        str(p): sha(p.read_bytes())
        for p in fixture["capture"].rglob("*")
        if p.is_file()
    }
    facts = json.loads(again["report_facts.json"])
    assert (
        facts["calibration"] == "NOT_CALIBRATED"
        and not facts["fitting_enabled"]
        and not facts["heldout_tuning"]
    )
    assert all(t["status"] == "UNMEASURED" for t in facts["targets"])
    assert len(facts["outcomes"]) == 24


@pytest.mark.parametrize("leaf", ["title", "metadata", "text"])
def test_nested_svg_leaf_content_rejects_with_matching_manifest(
    fixture, tmp_path, leaf
):
    files = dict(fixture["files"])
    name = "figures/ranking.svg"
    close = ("</" + leaf + ">").encode()
    assert close in files[name]
    files[name] = files[name].replace(
        close, b"<script>unsupported()</script>" + close, 1
    )
    files = rebind(files)
    root = tmp_path / "nested_leaf"
    save_unchecked(files, root)
    with pytest.raises(art.EvaluationArtifactError, match="leaf nesting"):
        art.verify_package(
            root,
            expected_manifest_sha256=sha(files["manifest.json"]),
            **fixture["pins"],
        )


def _mutate_raw_or_cleanup(
    fixture: dict[str, Any], tmp_path: Path, mutation: str
) -> tuple[dict[str, bytes], Path, dict[str, str]]:
    """Build a self-consistent mutated package and matching capture root.

    Rebinds cleanup SHA/size, raw_outcomes.jsonl, run_manifest.json, manifest.json
    and expected_raw_sha256 so rejections must come from the exact P1-R1 contract
    and ownership checks rather than a stale digest mismatch.
    """
    files = dict(fixture["files"])
    capture_copy = tmp_path / f"cap_{mutation}"
    capture_copy.mkdir()
    for p in fixture["capture"].rglob("*"):
        if p.is_file():
            dst = capture_copy / p.relative_to(fixture["capture"])
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(p.read_bytes())

    rows = [json.loads(line) for line in files["raw_outcomes.jsonl"].splitlines()]
    row0 = rows[0]
    clean_rel = row0["cleanup_evidence"]["relative_path"]
    clean = json.loads(files[clean_rel])

    if mutation == "wrong_policy_fingerprint":
        # Substitute another frozen method's valid 64-hex fingerprint (mismatching method_id)
        proto = json.loads(files["reporting_protocol.json"])
        other_fp = next(
            m["policy_fingerprint"]
            for m in proto["methods"]
            if m["method_id"] != row0["plan"]["key"]["method_id"]
        )
        row0["plan"]["policy_fingerprint"] = other_fp
    elif mutation == "integer_raw_cleanup_verified":
        row0["cleanup_verified"] = 1
    elif mutation == "integer_cleanup_evidence_flag":
        clean["cleanup_verified"] = 1
    elif mutation == "integer_child_report_joined_flag":
        clean["child_reports"][0]["process_joined"] = 1
    elif mutation == "missing_cleanup_child_reports":
        clean["child_reports"] = []
    elif mutation == "mismatched_cleanup_child_id":
        clean["child_reports"][0]["child_id"] = rows[1]["children"][0]["child_id"]
    elif mutation == "mismatched_cleanup_launched_pid":
        clean["child_reports"][0]["launched_pid"] = (
            row0["children"][0]["capture"]["launched_pid"] + 1
        )
    elif mutation == "mismatched_parent_child_pid":
        row0["capture"]["launched_pid"] = (
            row0["children"][0]["capture"]["launched_pid"] + 1
        )
    elif mutation == "confidence_metadata_calibrated":
        row0["children"][0]["confidence_metadata"]["calibration_status"] = "CALIBRATED"
        row0["children"][0]["confidence_metadata"]["fitting_enabled"] = True
    elif mutation == "extra_raw_truth_key":
        row0["truth_causes"] = ["order-service"]
    elif mutation == "reversed_utc_chronology":
        row0["capture"]["started_utc"], row0["capture"]["ended_utc"] = (
            row0["capture"]["ended_utc"],
            "2020-01-01T00:00:00Z",
        )
    elif mutation == "unredacted_argv_secret":
        row0["capture"]["argv_redacted"].append("--password=supersecret")
    elif mutation == "forged_phase4_locator_on_isolated":
        row0["phase4_run_locator"] = "forged_upstream"
    elif mutation == "extra_cleanup_key":
        clean["extra"] = 1
    elif mutation == "timing_bool_value_ns":
        row0["children"][0]["timings"][0]["value_ns"] = True
    elif mutation == "timing_censored_missing_bound":
        row0["children"][0]["timings"][0] = {
            "availability": "RIGHT_CENSORED",
            "censor_lower_bound_ns": None,
            "reason": "right_censored",
            "scope": row0["children"][0]["timings"][0]["scope"],
            "value_ns": None,
        }
    elif mutation == "elapsed_exceeds_deadline":
        row0["capture"]["elapsed_ns"] = (
            row0["plan"]["parent_deadline_seconds"] * 1_000_000_000 + 1
        )
    elif mutation == "mismatched_trial_id":
        forged_tid = "a" * 64
        row0["plan"]["trial_id"] = forged_tid
        clean["trial_id"] = forged_tid
    elif mutation == "swapped_case_seed":
        row0["plan"]["case_seed"] += 1
    elif mutation == "duplicate_trial_row":
        rows.append(json.loads(data(row0)))
    elif mutation == "missing_trial_vs_run_manifest":
        # Drop row 0 from raw_outcomes while leaving the scheduled run_manifest intact.
        original_plans = [r["plan"] for r in rows]
        rows = rows[1:]
        raw_bytes = b"\n".join(data(r) for r in rows) + b"\n"
        files["raw_outcomes.jsonl"] = raw_bytes
        (capture_copy / "raw_outcomes.jsonl").write_bytes(raw_bytes)
        run_manifest = json.loads(files["run_manifest.json"])
        run_manifest["trials"] = original_plans
        files["run_manifest.json"] = data(run_manifest)
        files = rebind(files)
        pins = dict(fixture["pins"])
        pins["expected_raw_sha256"] = sha(raw_bytes)
        return files, capture_copy, pins
    elif mutation == "mutated_evidence_observed_value":
        comp_row = next(r for r in rows if r["status"] == "COMPLETE")
        exp_bind = comp_row["children"][0]["artifacts"]["explanation"]["value"]
        exp_rel = exp_bind["relative_path"]
        exp_obj = json.loads(files[exp_rel])
        exp_obj["evidence_records"][0]["observed_value"] = 999999.0
        exp_bytes = data(exp_obj)
        files[exp_rel] = exp_bytes
        (capture_copy / exp_rel).write_bytes(exp_bytes)
        exp_bind["bytes"] = len(exp_bytes)
        exp_bind["sha256"] = sha(exp_bytes)
    elif mutation == "mutated_prediction_candidate_service":
        comp_row = next(r for r in rows if r["status"] == "COMPLETE")
        child0 = comp_row["children"][0]
        rank_bind = child0["artifacts"]["ranking"]["value"]
        cand_bind = child0["artifacts"]["candidate_ledger"]["value"]
        anal_bind = child0["artifacts"]["analysis"]["value"]
        expl_bind = child0["artifacts"]["explanation"]["value"]
        rank_obj = json.loads(files[rank_bind["relative_path"]])
        cand_obj = json.loads(files[cand_bind["relative_path"]])
        anal_obj = json.loads(files[anal_bind["relative_path"]])
        expl_obj = json.loads(files[expl_bind["relative_path"]])
        forged_service_id = "00000000-0000-0000-0000-000000000000"
        cid0 = rank_obj["ranked_candidates"][0]["candidate_id"]
        rank_obj["ranked_candidates"][0]["service_id"] = forged_service_id
        child0["diagnostic_candidates"][0]["service_id"] = forged_service_id
        for item in cand_obj["candidates"]:
            if item["candidate_id"] == cid0:
                item["service_id"] = forged_service_id
        for item in anal_obj["candidates"]:
            if item["candidate_id"] == cid0:
                item["service_id"] = forged_service_id
        expl_obj["ranking"] = rank_obj
        for bind, obj in (
            (rank_bind, rank_obj),
            (cand_bind, cand_obj),
            (anal_bind, anal_obj),
            (expl_bind, expl_obj),
        ):
            raw_b = data(obj)
            rel = bind["relative_path"]
            files[rel] = raw_b
            (capture_copy / rel).write_bytes(raw_b)
            bind["bytes"] = len(raw_b)
            bind["sha256"] = sha(raw_b)
    else:
        raise AssertionError(f"Unhandled mutation: {mutation}")

    clean_bytes = data(clean)
    files[clean_rel] = clean_bytes
    (capture_copy / clean_rel).write_bytes(clean_bytes)
    row0["cleanup_evidence"]["bytes"] = len(clean_bytes)
    row0["cleanup_evidence"]["sha256"] = sha(clean_bytes)

    raw_bytes = b"\n".join(data(r) for r in rows) + b"\n"
    files["raw_outcomes.jsonl"] = raw_bytes
    (capture_copy / "raw_outcomes.jsonl").write_bytes(raw_bytes)

    run_manifest = json.loads(files["run_manifest.json"])
    run_manifest["trials"] = [r["plan"] for r in rows]
    files["run_manifest.json"] = data(run_manifest)

    files = rebind(files)
    pins = dict(fixture["pins"])
    pins["expected_raw_sha256"] = sha(raw_bytes)
    return files, capture_copy, pins


@pytest.mark.parametrize(
    ("mutation", "pattern"),
    [
        ("wrong_policy_fingerprint", "policy_fingerprint"),
        (
            "integer_raw_cleanup_verified",
            "cleanup_verified requires exact boolean True",
        ),
        ("integer_cleanup_evidence_flag", "Cleanup evidence or process ownership"),
        ("integer_child_report_joined_flag", "Cleanup evidence or process ownership"),
        ("missing_cleanup_child_reports", "child_reports count"),
        ("mismatched_cleanup_child_id", "Cleanup evidence or process ownership"),
        ("mismatched_cleanup_launched_pid", "Cleanup evidence or process ownership"),
        ("mismatched_parent_child_pid", "Parent process ownership PID"),
        ("confidence_metadata_calibrated", "confidence_metadata differs"),
        ("extra_raw_truth_key", "closed field set"),
        ("reversed_utc_chronology", "UTC chronology reversed"),
        ("unredacted_argv_secret", "Credential-bearing or malformed argv_redacted"),
        ("forged_phase4_locator_on_isolated", "cannot claim upstream Phase 4 lineage"),
        ("extra_cleanup_key", "Cleanup evidence or process ownership"),
        ("timing_bool_value_ns", "Completed timing requires nonnegative int"),
        ("timing_censored_missing_bound", "Right-censored timing requires exact"),
        ("elapsed_exceeds_deadline", "Invalid process capture argv or elapsed_ns"),
        ("mismatched_trial_id", "Raw trial_id differs from scheduled trial key"),
        ("swapped_case_seed", "Case/split seed mismatch"),
        ("duplicate_trial_row", "Duplicate raw trial"),
        (
            "missing_trial_vs_run_manifest",
            "Run manifest differs from complete raw schedule",
        ),
        (
            "mutated_evidence_observed_value",
            "differs from independent raw recomputation",
        ),
        (
            "mutated_prediction_candidate_service",
            "differs from independent raw recomputation",
        ),
    ],
)
def test_p1_r1_invalid_raw_fields_and_cleanup_ownership_reject_verify_and_staging(
    fixture, tmp_path, mutation, pattern
):
    """P1-R1 + T1: Both verify_package and write_staging fail closed before writing."""
    files, capture_copy, pins = _mutate_raw_or_cleanup(fixture, tmp_path, mutation)

    # 1. Public staging must reject before creating any destination directory.
    stage_dest = tmp_path / f"stage_{mutation}"
    with pytest.raises(art.EvaluationArtifactError, match=pattern):
        art.write_staging(files, stage_dest, capture_root=capture_copy, **pins)
    assert not stage_dest.exists()

    # 2. Complete package verification must reject even with a matching manifest.
    pkg_dir = tmp_path / f"pkg_{mutation}"
    save_unchecked(files, pkg_dir)
    with pytest.raises(art.EvaluationArtifactError, match=pattern):
        art.verify_package(
            pkg_dir,
            expected_manifest_sha256=sha(files["manifest.json"]),
            **pins,
        )


def test_t1_mutated_denominator_and_manifest_binding_reject(fixture, tmp_path):
    """T1: Mutated denominator or manifest total_bytes rejects with matching pin."""
    # 1. Mutate a metric denominator in processed_comparison.json and rebind manifest.
    files_den = dict(fixture["files"])
    comp = json.loads(files_den["processed_comparison.json"])
    comp["qualification_results"][0]["metrics"][0]["denominator"] = 999
    files_den["processed_comparison.json"] = data(comp)
    files_den = rebind(files_den)
    den_stage = tmp_path / "stage_den"
    with pytest.raises(
        art.EvaluationArtifactError,
        match="processed_comparison.json differs from independent raw recomputation",
    ):
        art.write_staging(
            files_den, den_stage, capture_root=fixture["capture"], **fixture["pins"]
        )
    assert not den_stage.exists()
    den_pkg = tmp_path / "pkg_den"
    save_unchecked(files_den, den_pkg)
    with pytest.raises(
        art.EvaluationArtifactError,
        match="processed_comparison.json differs from independent raw recomputation",
    ):
        art.verify_package(
            den_pkg,
            expected_manifest_sha256=sha(files_den["manifest.json"]),
            **fixture["pins"],
        )

    # 2. Forge manifest total_bytes while passing its own SHA-256 as trust pin.
    files_man = dict(fixture["files"])
    man = json.loads(files_man["manifest.json"])
    man["total_bytes"] += 1
    files_man["manifest.json"] = data(man)
    man_pkg = tmp_path / "pkg_man"
    save_unchecked(files_man, man_pkg)
    with pytest.raises(
        art.EvaluationArtifactError,
        match="Manifest total byte cap mismatch",
    ):
        art.verify_package(
            man_pkg,
            expected_manifest_sha256=sha(files_man["manifest.json"]),
            **fixture["pins"],
        )


def test_t1_interrupted_mid_write_staging_cannot_verify_or_publish(
    fixture, tmp_path, monkeypatch
):
    """T1: Mid-write I/O interruption leaves partial staging unpublishable."""
    files = fixture["files"]
    stage = tmp_path / "interrupted_stage"
    dest = tmp_path / "never_published"
    original_fsync = art.os.fsync
    calls = 0

    def fail_mid_write(fd: int) -> None:
        nonlocal calls
        calls += 1
        if calls > 5:
            raise OSError("injected mid-write interruption")
        original_fsync(fd)

    monkeypatch.setattr(art.os, "fsync", fail_mid_write)
    with pytest.raises(OSError, match="injected mid-write interruption"):
        art.write_staging(
            files, stage, capture_root=fixture["capture"], **fixture["pins"]
        )
    monkeypatch.undo()

    # The interrupted partial staging directory must fail verification and never publish.
    assert stage.exists()
    with pytest.raises(art.EvaluationArtifactError):
        art.verify_package(
            stage,
            expected_manifest_sha256=sha(files["manifest.json"]),
            **fixture["pins"],
        )
    with pytest.raises(art.EvaluationArtifactError):
        art.publish_staging(
            stage,
            dest,
            tmp_path / "receipt.json",
            expected_manifest_sha256=sha(files["manifest.json"]),
            **fixture["pins"],
        )
    assert not dest.exists()
    assert not (tmp_path / "receipt.json").exists()


def _split_capture_into_two_roots(
    fixture: dict[str, Any], tmp_path: Path
) -> tuple[Path, Path]:
    """Split the portable 24-trial capture into two disjoint case-subset roots."""
    cap = fixture["capture"]
    rows = [
        json.loads(line)
        for line in (cap / "raw_outcomes.jsonl").read_bytes().splitlines()
    ]
    obs = [
        json.loads(line)
        for line in (cap / "source_observations.jsonl").read_bytes().splitlines()
    ]
    cases = sorted({o["case_id"] for o in obs})
    half_a = set(cases[:2])
    half_b = set(cases[2:])
    root_a = tmp_path / "track_a"
    root_b = tmp_path / "track_b"
    for root, subset in ((root_a, half_a), (root_b, half_b)):
        root.mkdir()
        sub_rows = [r for r in rows if r["plan"]["key"]["case_id"] in subset]
        sub_obs = [o for o in obs if o["case_id"] in subset]
        # Content-address identical stderr streams to mirror T1-R1 runtime layout.
        for r in sub_rows:
            for cap_blk in (r["capture"], *(c["capture"] for c in r["children"])):
                for sname in ("stdout", "stderr"):
                    sb = cap_blk[sname]
                    if sb is not None:
                        old_rel = sb["artifact"]["relative_path"]
                        raw_stream = (cap / old_rel).read_bytes()
                        new_rel = f"streams/{sha(raw_stream)}.bin"
                        sb["artifact"]["relative_path"] = new_rel
                        dst = root / new_rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        if not dst.exists():
                            dst.write_bytes(raw_stream)
        (root / "raw_outcomes.jsonl").write_bytes(
            b"\n".join(data(r) for r in sub_rows) + b"\n"
        )
        (root / "source_observations.jsonl").write_bytes(
            b"\n".join(data(o) for o in sub_obs) + b"\n"
        )
        refs = art._references(sub_rows)
        refs.update(art._references(sub_obs))
        for rel in refs:
            dst = root / rel
            if not dst.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((cap / rel).read_bytes())
    return root_a, root_b


def test_t1_r1_merge_capture_roots_two_track_build_verify_and_budget(
    fixture, tmp_path, monkeypatch
):
    """T1-R1: Two disjoint capture roots merge deterministically, build, stage, and obey caps."""
    root_a, root_b = _split_capture_into_two_roots(fixture, tmp_path)
    before_a = {
        str(p.relative_to(root_a)): sha(p.read_bytes())
        for p in root_a.rglob("*")
        if p.is_file()
    }
    before_b = {
        str(p.relative_to(root_b)): sha(p.read_bytes())
        for p in root_b.rglob("*")
        if p.is_file()
    }

    merged_ab = tmp_path / "merged_ab"
    merged_ba = tmp_path / "merged_ba"
    rec_ab = art.merge_capture_roots([root_a, root_b], merged_ab)
    rec_ba = art.merge_capture_roots([root_b, root_a], merged_ba)

    # Merging is order-independent, deterministic, and leaves inputs immutable.
    assert rec_ab["raw_outcomes_sha256"] == rec_ba["raw_outcomes_sha256"]
    assert rec_ab["total_trials"] == 24 and rec_ab["cases"] == 4
    assert (merged_ab / "raw_outcomes.jsonl").read_bytes() == (
        merged_ba / "raw_outcomes.jsonl"
    ).read_bytes()
    assert before_a == {
        str(p.relative_to(root_a)): sha(p.read_bytes())
        for p in root_a.rglob("*")
        if p.is_file()
    }
    assert before_b == {
        str(p.relative_to(root_b)): sha(p.read_bytes())
        for p in root_b.rglob("*")
        if p.is_file()
    }

    # Build -> stage -> verify succeeds end-to-end on the merged capture root.
    pins = dict(fixture["pins"])
    pins["expected_raw_sha256"] = rec_ab["raw_outcomes_sha256"]
    built = art.build_package(
        merged_ab,
        repo_root=REPO,
        source_snapshot=fixture["snapshot"],
        **pins,
    )
    stage = tmp_path / "merged_stage"
    verified = art.write_staging(built, stage, capture_root=merged_ab, **pins)
    assert verified["verified"] is True and verified["raw_trials"] == 24

    # Negative guards on merge_capture_roots (all fail before creating destination):
    # 1. Duplicate trial/root
    dup_dest = tmp_path / "dup_root_dest"
    with pytest.raises(art.EvaluationArtifactError, match="Duplicate capture root"):
        art.merge_capture_roots([root_a, root_a], dup_dest)
    assert not dup_dest.exists()

    # 2. Existing destination
    with pytest.raises(art.EvaluationArtifactError, match="fresh"):
        art.merge_capture_roots([root_a, root_b], merged_ab)

    # 3. Conflicting bytes on a shared content-addressed path
    bad_b = tmp_path / "bad_b"
    bad_b.mkdir()
    for p in root_b.rglob("*"):
        if p.is_file():
            dst = bad_b / p.relative_to(root_b)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(p.read_bytes())
    shared_stream = next(
        p.relative_to(root_b).as_posix()
        for p in root_b.rglob("streams/*.bin")
        if (root_a / p.relative_to(root_b)).exists()
    )
    (bad_b / shared_stream).write_bytes(b"corrupted-shared-stream")
    conflict_dest = tmp_path / "conflict_dest"
    with pytest.raises(art.EvaluationArtifactError, match="pin mismatch"):
        art.merge_capture_roots([root_a, bad_b], conflict_dest)
    assert not conflict_dest.exists()

    # 4. MAX_FILES budget enforcement fails before creating merged destination
    monkeypatch.setattr(art, "MAX_FILES", 10)
    cap_dest = tmp_path / "cap_dest"
    with pytest.raises(art.EvaluationArtifactError, match="MAX_FILES"):
        art.merge_capture_roots([root_a, root_b], cap_dest)
    assert not cap_dest.exists()


@pytest.mark.parametrize(
    ("mutation", "pattern"),
    [
        (
            "complete_child_nonzero_failure_code",
            "COMPLETE child cannot carry non-null failure_code",
        ),
        (
            "timing_unavailable_empty_reason",
            "Unavailable timing requires non-empty non-censoring reason",
        ),
        ("non_hex_semantic_output_fp", "invalid expected SHA-256 pin"),
        (
            "non_string_worker_unavail_reason",
            "Expected non-empty string for worker_unavailable_reason",
        ),
    ],
)
def test_t1_r1_four_raw_field_edge_cases_reject_even_with_matched_projections(
    fixture, tmp_path, mutation, pattern
):
    """T1-R1: 4 tightened raw-field checks reject directly in _validate_memory/staging/verify."""
    files = dict(fixture["files"])
    capture_copy = tmp_path / f"cap_{mutation}"
    capture_copy.mkdir()
    for p in fixture["capture"].rglob("*"):
        if p.is_file():
            dst = capture_copy / p.relative_to(fixture["capture"])
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(p.read_bytes())

    rows = [json.loads(line) for line in files["raw_outcomes.jsonl"].splitlines()]
    comp = next(r for r in rows if r["status"] == "COMPLETE")
    if mutation == "complete_child_nonzero_failure_code":
        comp["children"][0]["failure_code"] = "FORGED_CHILD_ERR"
    elif mutation == "timing_unavailable_empty_reason":
        unavail = next(
            t
            for t in comp["children"][0]["timings"]
            if t["availability"] == "UNAVAILABLE"
        )
        unavail["reason"] = ""
    elif mutation == "non_hex_semantic_output_fp":
        comp["semantic_output_fingerprint"] = "not-a-64-hex-sha"
    elif mutation == "non_string_worker_unavail_reason":
        comp["capture"]["worker_pid"] = None
        comp["capture"]["worker_unavailable_reason"] = 12345
    else:
        raise AssertionError(mutation)

    raw_bytes = b"\n".join(data(r) for r in rows) + b"\n"
    files["raw_outcomes.jsonl"] = raw_bytes
    (capture_copy / "raw_outcomes.jsonl").write_bytes(raw_bytes)
    bundle = json.loads(files["processed_comparison.json"])
    bundle["raw_outcomes_sha256"] = sha(raw_bytes)
    files["processed_comparison.json"] = data(bundle)
    facts = art._facts(bundle, rows, "QUALIFICATION")
    files["report_facts.json"] = data(facts)
    files["report.md"] = art._report(facts)
    files = rebind(files)

    pins = dict(fixture["pins"])
    pins["expected_raw_sha256"] = sha(raw_bytes)

    stage_dest = tmp_path / f"stage_{mutation}"
    with pytest.raises(art.EvaluationArtifactError, match=pattern):
        art.write_staging(files, stage_dest, capture_root=capture_copy, **pins)
    assert not stage_dest.exists()

    pkg_dir = tmp_path / f"pkg_{mutation}"
    save_unchecked(files, pkg_dir)
    with pytest.raises(art.EvaluationArtifactError, match=pattern):
        art.verify_package(
            pkg_dir,
            expected_manifest_sha256=sha(files["manifest.json"]),
            **pins,
        )


def test_a512_02_external_phase4_archive_binding_and_32768_file_cap():
    """A512-02: External original_phase4_raw (>16 MiB) is excluded from capture refs; MAX_FILES=32768."""
    assert art.MAX_FILES == 32768
    sample_row = {
        "original_phase4_raw": {
            "reason": None,
            "value": {
                "bytes": 22879693,
                "relative_path": "outputs/Task_4.11-V1-official-package/raw_outcomes.json",
                "sha256": "1580c2bb77f604e5fd2fb0ab0a38b7b594d9710e7d39ecf61b8beac5103f0821",
            },
        },
        "cleanup_evidence": {
            "bytes": 128,
            "relative_path": "cleanup/sample.json",
            "sha256": "a" * 64,
        },
    }
    refs = art._references([sample_row])
    assert set(refs) == {"cleanup/sample.json"}

    # Capture-internal blobs > MAX_BLOB must still reject.
    oversized_internal = {
        "cleanup_evidence": {
            "bytes": art.MAX_BLOB + 1,
            "relative_path": "cleanup/too_big.json",
            "sha256": "b" * 64,
        }
    }
    with pytest.raises(
        art.EvaluationArtifactError, match="Invalid artifact byte count"
    ):
        art._references([oversized_internal])
