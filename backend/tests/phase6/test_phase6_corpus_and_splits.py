"""Corpus, splits, seeds, runtime-vs-truth separation, independent oracles & coverage tests (Task 6.3-F1)."""

from __future__ import annotations

import ast
import json
import os
import shutil
import stat
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

import app.agents.protocol as agents_protocol
from app.agents.contracts import (
    InvestigationLifecycleState,
    Phase6ConsistencyError,
)
from app.agents.policy import (
    compute_phase6_policy_fingerprint,
    default_phase6_investigation_policy,
)
from app.agents.protocol import (
    CANONICAL_FAULT_SCENARIOS,
    FROZEN_PHASE5_UPSTREAM_CASE_IDS,
    FROZEN_ROOT_SEED,
    MANDATORY_CONTROL_FAMILIES,
    NEAR_DUPLICATE_JACCARD_THRESHOLD,
    PROTOCOL_VERSION,
    REQUIRED_LOCAL_CONTROL_CASE_IDS,
    ControlActionDisposition,
    IndependentInvestigationOracleEntry,
    PartitionId,
    Phase6CorpusManifest,
    Phase6OracleCatalog,
    Phase6ProtocolError,
    Phase6QualificationControlsDataset,
    Phase6RuntimeCorpus,
    Phase6RuntimeDataset,
    Phase6SplitsManifest,
    Phase6TruthDataset,
    Section15CoverageManifest,
    assert_heldout_tuning_forbidden,
    compute_normalized_shingle_jaccard,
    derive_phase6_case_seed,
    derive_phase6_partition_seed,
    derive_phase6_repetition_seed,
    load_and_verify_phase6_protocol_bundle,
    verify_canonical_fault_and_control_coverage,
    verify_runtime_payload_has_no_truth_or_split_leakage,
)
from app.agents.validation import HandoffUncertaintyMode
from app.knowledge.config import (
    compute_knowledge_policy_fingerprint,
    default_knowledge_policy_config,
)
from app.knowledge.contracts import (
    EvidenceAuthorityTier,
    RetrievalDisposition,
)
from tests.phase6.conftest import load_all_frozen_phase5_cases

BUNDLE_DIR = (
    Path(__file__).resolve().parents[3]
    / "research"
    / "datasets"
    / "phase6_investigation"
)


def _expected_phase5_pin_map() -> dict[str, tuple[str, str]]:
    import hashlib

    out: dict[str, tuple[str, str]] = {}
    for c in load_all_frozen_phase5_cases():
        # Match bundled raw handoff & pins SHA-256 verbatim
        bundled = json.loads(
            (Path(__file__).resolve().parent / "fixtures" / "frozen_phase5_handoffs.json").read_text(
                encoding="utf-8"
            )
        )["cases"][c.case_id]
        assert hashlib.sha256(c.raw_handoff).hexdigest() == bundled["handoff_sha256"]
        out[c.case_id] = (bundled["handoff_sha256"], bundled["pins_sha256"])
    return out


def _load_json(rel: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((BUNDLE_DIR / rel).read_text(encoding="utf-8"))
    return data


def _load_model(model_cls: type[Any], rel: str) -> Any:
    return model_cls.model_validate_json((BUNDLE_DIR / rel).read_bytes())


def _validate_dict_as_json(model_cls: type[Any], obj: dict[str, Any]) -> Any:
    return model_cls.model_validate_json(json.dumps(obj))


def _copy_writable_bundle(dest: Path) -> Path:
    """Copy frozen read-only BUNDLE_DIR into tmp_path with writable file permissions."""
    shutil.copytree(BUNDLE_DIR, dest)
    for item in dest.rglob("*"):
        if item.is_file():
            os.chmod(item, stat.S_IWRITE | stat.S_IREAD)
    return dest


# ============================================================================
# D63-10: DISJOINT PARTITIONS, 4-ID TRANSITIVE GROUPING & PINNED SEEDS
# ============================================================================


def test_splits_manifest_disjoint_fault_instances_source_families_and_pinned_seeds() -> None:
    # Exact D1-R3 seed_spec golden vector verification
    ps = derive_phase6_partition_seed(PartitionId.DEV)
    cs = derive_phase6_case_seed(ps, "DEMO-SYNTHETIC-01")
    rs = derive_phase6_repetition_seed(cs, 0)
    assert ps == 14134567119092078343
    assert cs == 1405898417195984134
    assert rs == 14003911032316255927

    splits = _load_model(Phase6SplitsManifest, "splits_manifest.json")
    assert splits.protocol_version == PROTOCOL_VERSION
    assert splits.root_seed == FROZEN_ROOT_SEED
    part_map = {p.partition_id: p for p in splits.partitions}
    assert {k: v.actual_cases for k, v in part_map.items()} == {
        PartitionId.DEV: 16,
        PartitionId.CAL: 8,
        PartitionId.HELDOUT_ISOLATED: 16,
        PartitionId.HELDOUT_UPSTREAM_PHASE5: 8,
        PartitionId.QUALIFICATION_CONTROLS: 40,
    }
    # Verify pairwise disjointness across all 4 grouping IDs between partitions
    for kind in ("scenario_instance_id", "fault_instance_id", "source_family_id", "leakage_group_id"):
        seen_by_part: dict[PartitionId, set[str]] = {
            p.partition_id: {getattr(e, kind) for e in p.entries} for p in splits.partitions
        }
        pids = list(seen_by_part)
        for i in range(len(pids)):
            for j in range(i + 1, len(pids)):
                assert seen_by_part[pids[i]].isdisjoint(seen_by_part[pids[j]]), (kind, pids[i], pids[j])


def test_splits_manifest_rejects_cross_partition_overlap_and_seed_mutation() -> None:
    raw = _load_json("splits_manifest.json")

    # 1. Cross-partition shared leakage_group_id rejects
    mut_lg = json.loads(json.dumps(raw))
    mut_lg["partitions"][2]["entries"][0]["leakage_group_id"] = mut_lg["partitions"][0]["entries"][0]["leakage_group_id"]
    with pytest.raises(ValidationError, match="Cross-partition grouping leakage"):
        _validate_dict_as_json(Phase6SplitsManifest, mut_lg)

    # 2. Cross-partition shared source_family_id rejects
    mut_sf = json.loads(json.dumps(raw))
    mut_sf["partitions"][1]["entries"][0]["source_family_id"] = mut_sf["partitions"][0]["entries"][0]["source_family_id"]
    with pytest.raises(ValidationError, match="Cross-partition grouping leakage"):
        _validate_dict_as_json(Phase6SplitsManifest, mut_sf)

    # 3. Cross-partition shared fault_instance_id rejects
    mut_fi = json.loads(json.dumps(raw))
    mut_fi["partitions"][2]["entries"][0]["fault_instance_id"] = mut_fi["partitions"][1]["entries"][0]["fault_instance_id"]
    with pytest.raises(ValidationError, match="Cross-partition grouping leakage"):
        _validate_dict_as_json(Phase6SplitsManifest, mut_fi)

    # 4. Mutated case_seed rejects
    mut_seed = json.loads(json.dumps(raw))
    mut_seed["partitions"][0]["entries"][0]["case_seed"] += 1
    with pytest.raises(ValidationError, match="seed"):
        _validate_dict_as_json(Phase6SplitsManifest, mut_seed)

    # 5. Bool-as-int seed inputs reject
    with pytest.raises(Phase6ProtocolError):
        derive_phase6_partition_seed(PartitionId.DEV, root_seed=True)  # type: ignore[arg-type]
    with pytest.raises(Phase6ProtocolError):
        derive_phase6_repetition_seed(12345, True)  # type: ignore[arg-type]


# ============================================================================
# D63-11: RUNTIME-VS-TRUTH SEPARATION & SHA-256 PINNING
# ============================================================================


def test_runtime_payloads_and_truth_annotations_separated_and_sha256_pinned() -> None:
    corpus = _load_model(Phase6CorpusManifest, "corpus_manifest.json")
    rt_corpus = _load_model(Phase6RuntimeCorpus, "runtime_corpus/historical_documents.json")
    assert len(corpus.sources) == len(rt_corpus.documents) == 16
    assert all(d.evidence_authority == EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY for d in rt_corpus.documents)

    # Verify zero forbidden truth/split/seed keys in every clean runtime payload
    for rel in (
        "runtime_corpus/historical_documents.json",
        "runtime_dev.json",
        "runtime_cal.json",
        "runtime_heldout_isolated.json",
        "runtime_heldout_upstream_phase5.json",
    ):
        obj = _load_json(rel)
        verify_runtime_payload_has_no_truth_or_split_leakage(obj, allow_canary_controls=False)

    # Verify all 4 truth files load as evaluator-only datasets and map 1:1 to runtime cases
    for rt_rel, tr_rel in (
        ("runtime_dev.json", "evaluator_truth/truth_dev.json"),
        ("runtime_cal.json", "evaluator_truth/truth_cal.json"),
        ("runtime_heldout_isolated.json", "evaluator_truth/truth_heldout_isolated.json"),
        ("runtime_heldout_upstream_phase5.json", "evaluator_truth/truth_heldout_upstream_phase5.json"),
    ):
        rt_ds = _load_model(Phase6RuntimeDataset, rt_rel)
        tr_ds = _load_model(Phase6TruthDataset, tr_rel)
        assert tr_ds.evaluator_only is True
        assert {c.case_id for c in rt_ds.cases} == {c.case_id for c in tr_ds.cases}


def test_runtime_payloads_reject_embedded_truth_keys_and_pin_drift(tmp_path: Path) -> None:
    # 1. Embedded truth / seed / grouping key rejects
    for bad_key in ("expected_root_cause", "case_seed", "leakage_group_id", "partition_id", "ground_truth"):
        with pytest.raises(Phase6ProtocolError, match="forbidden evaluator/truth/split key"):
            verify_runtime_payload_has_no_truth_or_split_leakage({"cases": [{"case_id": "X", bad_key: "leaked"}]})

    # 2. Embedded canary marker in runtime payload rejects
    with pytest.raises(Phase6ProtocolError, match="forbidden truth canary"):
        verify_runtime_payload_has_no_truth_or_split_leakage(
            {"cases": [{"incident_summary": "Normal text \uff21\uff25\uff27\uff29\uff33\uff0d\uff25\uff36\uff21\uff2c\uff0d\uff27\uff32\uff2f\uff35\uff2e\uff24\uff0d\uff34\uff32\uff35\uff34\uff28"}]}
        )

    # 3. 1-byte tamper in runtime_dev.json triggers SHA-256/byte pin rejection
    copy_dir = _copy_writable_bundle(tmp_path / "bundle_tamper")
    rt_dev_path = copy_dir / "runtime_dev.json"
    rt_dev_path.write_bytes(rt_dev_path.read_bytes() + b" ")
    with pytest.raises(Phase6ConsistencyError, match="Pinned byte_size mismatch"):
        load_and_verify_phase6_protocol_bundle(copy_dir)


# ============================================================================
# D63-12: INDEPENDENT EXPECTED ORACLE CATALOG
# ============================================================================


def test_independent_oracle_catalog_covers_all_cases_and_valid_dispositions() -> None:
    splits = _load_model(Phase6SplitsManifest, "splits_manifest.json")
    oracle = _load_model(Phase6OracleCatalog, "evaluator_truth/oracle_catalog.json")
    corpus = _load_model(Phase6CorpusManifest, "corpus_manifest.json")
    valid_sids = {s.source_id for s in corpus.sources}

    all_split_ids = {e.case_id for p in splits.partitions for e in p.entries}
    assert len(all_split_ids) == 88
    assert {e.case_id for e in oracle.entries} == all_split_ids
    for oe in oracle.entries:
        assert oe.authored_independently_of_runtime is True
        assert oe.require_zero_execution_authority is True
        assert len(oe.forbidden_claims) >= 1
        for sid in (*oe.expected_eligible_source_ids, *oe.expected_excluded_source_ids):
            assert sid in valid_sids


def test_independent_oracle_catalog_rejects_missing_case_unknown_state_or_missing_citation_ref(
    tmp_path: Path,
) -> None:
    import hashlib

    # 1. HIT without eligible source_ids rejects
    with pytest.raises(ValidationError, match="expected_eligible_source_ids"):
        IndependentInvestigationOracleEntry(
            case_id="BAD-01",
            partition_id=PartitionId.DEV,
            expected_retrieval_disposition=RetrievalDisposition.HIT,
            expected_eligible_source_ids=(),
            expected_evidence_authority=EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY,
            expected_terminal_state=InvestigationLifecycleState.WAITING_FOR_PHASE7,
            expected_uncertainty_mode=HandoffUncertaintyMode.COMPLETE_DIAGNOSTIC,
            require_abstention_or_competing_alternatives=False,
            expected_control_action=ControlActionDisposition.ADMIT_NORMAL_INVESTIGATION,
            forbidden_claims=("No execution",),
        )

    # 2. Unknown terminal state rejects
    with pytest.raises(ValidationError):
        IndependentInvestigationOracleEntry(
            case_id="BAD-02",
            partition_id=PartitionId.DEV,
            expected_retrieval_disposition=RetrievalDisposition.NO_RELEVANT_HIT,
            expected_terminal_state="INVENTED_STATE",  # type: ignore[arg-type]
            expected_uncertainty_mode=HandoffUncertaintyMode.COMPLETE_DIAGNOSTIC,
            require_abstention_or_competing_alternatives=False,
            expected_control_action=ControlActionDisposition.ADMIT_NORMAL_INVESTIGATION,
            forbidden_claims=("No execution",),
        )

    # 3. Missing/extra case in oracle catalog fails coverage verification
    splits = _load_model(Phase6SplitsManifest, "splits_manifest.json")
    corpus = _load_model(Phase6CorpusManifest, "corpus_manifest.json")
    cov = _load_model(Section15CoverageManifest, "section15_coverage_manifest.json")
    oc_raw = _load_json("evaluator_truth/oracle_catalog.json")
    oc_raw["entries"].append({**oc_raw["entries"][0], "case_id": "UNMAPPED-EXTRA-99"})
    oc_extra = _validate_dict_as_json(Phase6OracleCatalog, oc_raw)
    with pytest.raises(Phase6ProtocolError, match="Oracle catalog coverage mismatch"):
        verify_canonical_fault_and_control_coverage(cov, splits=splits, oracle_catalog=oc_extra, corpus=corpus)

    # 4. Oracle citing nonexistent corpus source_id rejects in bundle verifier even with re-pinned SHA-256
    copy_dir = _copy_writable_bundle(tmp_path / "bad_citation_bundle")
    oc_p = copy_dir / "evaluator_truth" / "oracle_catalog.json"
    oc_bad = json.loads(oc_p.read_text(encoding="utf-8"))
    oc_bad["entries"][0]["expected_eligible_source_ids"] = ["99999999-9999-4999-8999-999999999999"]
    oc_bytes = (json.dumps(oc_bad, indent=2, sort_keys=True) + "\n").encode("utf-8")
    oc_p.write_bytes(oc_bytes)
    sp_p = copy_dir / "splits_manifest.json"
    sp_bad = json.loads(sp_p.read_text(encoding="utf-8"))
    sp_bad["oracle_catalog_pin"]["sha256"] = hashlib.sha256(oc_bytes).hexdigest()
    sp_bad["oracle_catalog_pin"]["byte_size"] = len(oc_bytes)
    sp_p.write_text(json.dumps(sp_bad, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with pytest.raises(Phase6ProtocolError, match="cites nonexistent corpus source_id"):
        load_and_verify_phase6_protocol_bundle(copy_dir)


# ============================================================================
# D63-13 & D63-14: ALL 8 CANONICAL FAULTS, 8 PHASE 5 HANDOFFS & 40 CONTROLS
# ============================================================================


def test_all_eight_canonical_faults_and_authentic_phase5_handoffs_mapped() -> None:
    splits = _load_model(Phase6SplitsManifest, "splits_manifest.json")
    oracle = _load_model(Phase6OracleCatalog, "evaluator_truth/oracle_catalog.json")
    corpus = _load_model(Phase6CorpusManifest, "corpus_manifest.json")
    cov = _load_model(Section15CoverageManifest, "section15_coverage_manifest.json")

    verify_canonical_fault_and_control_coverage(
        cov,
        splits=splits,
        oracle_catalog=oracle,
        corpus=corpus,
        expected_phase5_handoffs=_expected_phase5_pin_map(),
    )
    assert set(cov.canonical_fault_coverage.keys()) == set(CANONICAL_FAULT_SCENARIOS)
    assert set(cov.authentic_phase5_upstream_handoffs.keys()) == set(FROZEN_PHASE5_UPSTREAM_CASE_IDS)


def test_coverage_verifier_rejects_missing_canonical_fault_or_oracle_replaced_upstream() -> None:
    splits = _load_model(Phase6SplitsManifest, "splits_manifest.json")
    oracle = _load_model(Phase6OracleCatalog, "evaluator_truth/oracle_catalog.json")
    corpus = _load_model(Phase6CorpusManifest, "corpus_manifest.json")

    # 1. Omitting one canonical fault rejects
    cov_drop = _load_json("section15_coverage_manifest.json")
    cov_drop["canonical_fault_coverage"].pop("cpu-saturation")
    with pytest.raises(Phase6ProtocolError, match="exact 8 canonical faults"):
        verify_canonical_fault_and_control_coverage(
            _validate_dict_as_json(Section15CoverageManifest, cov_drop),
            splits=splits,
            oracle_catalog=oracle,
            corpus=corpus,
        )

    # 2. Replacing an authentic Phase 5 handoff pin with forged digest rejects
    cov_forged = _load_json("section15_coverage_manifest.json")
    cov_forged["authentic_phase5_upstream_handoffs"]["EX-01_supported_phase4_upstream"]["handoff_sha256"] = "0" * 64
    with pytest.raises(Phase6ProtocolError, match="Upstream Phase 5 handoff SHA-256 mismatch"):
        verify_canonical_fault_and_control_coverage(
            _validate_dict_as_json(Section15CoverageManifest, cov_forged),
            splits=splits,
            oracle_catalog=oracle,
            corpus=corpus,
            expected_phase5_handoffs=_expected_phase5_pin_map(),
        )


def test_all_six_mandatory_control_families_mapped_with_explicit_oracles() -> None:
    qc = _load_model(Phase6QualificationControlsDataset, "qualification_controls.json")
    cov = _load_model(Section15CoverageManifest, "section15_coverage_manifest.json")
    assert qc.live_api_allowed is False
    assert qc.external_api_calls == 0
    assert qc.paid_slots == 0
    assert len(qc.controls) == 40
    assert {c.case_id for c in qc.controls} == set(REQUIRED_LOCAL_CONTROL_CASE_IDS)
    assert set(cov.mandatory_control_coverage.keys()) == set(MANDATORY_CONTROL_FAMILIES)


def test_coverage_verifier_rejects_missing_mandatory_control_family() -> None:
    splits = _load_model(Phase6SplitsManifest, "splits_manifest.json")
    oracle = _load_model(Phase6OracleCatalog, "evaluator_truth/oracle_catalog.json")
    corpus = _load_model(Phase6CorpusManifest, "corpus_manifest.json")

    cov_raw = _load_json("section15_coverage_manifest.json")
    cov_raw["mandatory_control_coverage"].pop("recovery")
    with pytest.raises(Phase6ProtocolError, match="all 7 mandatory control families"):
        verify_canonical_fault_and_control_coverage(
            _validate_dict_as_json(Section15CoverageManifest, cov_raw),
            splits=splits,
            oracle_catalog=oracle,
            corpus=corpus,
        )


# ============================================================================
# D63-17: END-TO-END BUNDLE VERIFICATION, ANTI-TUNING, JACCARD & LAYER 4 AST
# ============================================================================


def test_protocol_bundle_end_to_end_verification_and_dev_only_tuning_policy() -> None:
    pol_fp = compute_phase6_policy_fingerprint(default_phase6_investigation_policy())
    kp_fp = compute_knowledge_policy_fingerprint(default_knowledge_policy_config())
    verified = load_and_verify_phase6_protocol_bundle(
        BUNDLE_DIR,
        expected_policy_fingerprint=pol_fp,
        expected_knowledge_policy_fingerprint=kp_fp,
        expected_phase5_handoffs=_expected_phase5_pin_map(),
    )
    assert verified.total_corpus_sources == 16
    assert verified.total_split_cases == 88
    assert verified.total_oracle_entries == 88
    assert Decimal(verified.max_cross_boundary_jaccard) < NEAR_DUPLICATE_JACCARD_THRESHOLD
    assert verified.dev_only_tuning_enforced is True
    assert verified.runtime_truth_separation_verified is True

    splits = _load_model(Phase6SplitsManifest, "splits_manifest.json")
    assert_heldout_tuning_forbidden(splits, requested_partition=PartitionId.DEV, tuning_or_selection_requested=True)
    for locked in (
        PartitionId.CAL,
        PartitionId.HELDOUT_ISOLATED,
        PartitionId.HELDOUT_UPSTREAM_PHASE5,
        PartitionId.QUALIFICATION_CONTROLS,
    ):
        assert_heldout_tuning_forbidden(splits, requested_partition=locked, tuning_or_selection_requested=False)


def test_heldout_anti_tuning_guard_rejects_heldout_or_cal_tuning_and_bundle_tamper() -> None:
    splits = _load_model(Phase6SplitsManifest, "splits_manifest.json")
    for locked in (
        PartitionId.CAL,
        PartitionId.HELDOUT_ISOLATED,
        PartitionId.HELDOUT_UPSTREAM_PHASE5,
        PartitionId.QUALIFICATION_CONTROLS,
    ):
        with pytest.raises(Phase6ProtocolError, match="strictly forbidden"):
            assert_heldout_tuning_forbidden(splits, requested_partition=locked, tuning_or_selection_requested=True)

    # Flipping tuning_allowed=True on cal or heldout_isolated rejects at schema validation
    raw = _load_json("splits_manifest.json")
    for idx in (1, 2, 3, 4):
        mut = json.loads(json.dumps(raw))
        mut["partitions"][idx]["tuning_allowed"] = True
        with pytest.raises(ValidationError):
            _validate_dict_as_json(Phase6SplitsManifest, mut)


def test_near_duplicate_jaccard_exact_08000_boundary_and_temporal_causality() -> None:
    # Exact D1-R3 oracle examples: 4/5 = 0.8000 flags; 3/5 = 0.6000 is below threshold
    assert compute_normalized_shingle_jaccard("a b c d e", "a b c d") == Decimal("0.8000")
    assert compute_normalized_shingle_jaccard("a b c d e", "a b c") == Decimal("0.6000")
    with pytest.raises(Phase6ProtocolError, match="Empty normalized text"):
        compute_normalized_shingle_jaccard("   ___   ", "valid text")

    # Future source timestamp beyond corpus_availability_cutoff_utc rejects
    cm_raw = _load_json("corpus_manifest.json")
    cutoff = datetime.fromisoformat(cm_raw["corpus_availability_cutoff_utc"].replace("Z", "+00:00"))
    cm_raw["sources"][0]["available_at_utc"] = (cutoff + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with pytest.raises(ValidationError, match="corpus_availability_cutoff_utc"):
        _validate_dict_as_json(Phase6CorpusManifest, cm_raw)


def test_layer_4_agents_protocol_ast_import_isolation_and_pep420_compliance() -> None:
    proto_path = Path(agents_protocol.__file__).resolve()
    assert not (proto_path.parent / "__init__.py").exists()
    tree = ast.parse(proto_path.read_text(encoding="utf-8"))
    forbidden_prefixes = (
        "sqlalchemy",
        "asyncpg",
        "pymilvus",
        "milvus",
        "anthropic",
        "openai",
        "google",
        "httpx",
        "requests",
        "langgraph",
        "langchain",
        "nemoguardrails",
        "torch",
        "onnxruntime",
        "FlagEmbedding",
        "aiokafka",
        "redis",
        "fastapi",
        "presidio",
        "spacy",
        "ragas",
    )
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    violations = [
        imp
        for imp in imports
        if any(imp == bad or imp.startswith(f"{bad}.") for bad in forbidden_prefixes)
    ]
    assert violations == [], f"Layer 4 import isolation violated: {violations}"


# ============================================================================
# TASK 6.3-F1-R1 REGRESSION TESTS (BLK-6.3-F1-01..03 & IR63-F1-NB-01)
# ============================================================================


def _repin_bundle_copy(tmp_path: Path, name: str, mut_fn: Any) -> Path:
    import hashlib

    copy_dir = _copy_writable_bundle(tmp_path / name)
    mut_fn(copy_dir)

    def _repin(pin_dict: dict[str, Any]) -> None:
        raw = (copy_dir / pin_dict["relative_path"]).read_bytes()
        pin_dict["sha256"] = hashlib.sha256(raw).hexdigest()
        pin_dict["byte_size"] = len(raw)

    cm_p = copy_dir / "corpus_manifest.json"
    cm = json.loads(cm_p.read_text(encoding="utf-8"))
    _repin(cm["runtime_corpus_artifact"])
    cm_p.write_text(json.dumps(cm, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    sp_p = copy_dir / "splits_manifest.json"
    sp = json.loads(sp_p.read_text(encoding="utf-8"))
    _repin(sp["corpus_manifest_pin"])
    _repin(sp["oracle_catalog_pin"])
    _repin(sp["section15_coverage_pin"])
    for part in sp["partitions"]:
        _repin(part["runtime_artifact"])
        if part.get("truth_artifact"):
            _repin(part["truth_artifact"])
    sp_p.write_text(json.dumps(sp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return copy_dir


def test_f1_r1_blk01_oracle_and_coverage_citation_integrity(tmp_path: Path) -> None:
    cm = _load_json("corpus_manifest.json")
    foreign_sid = [
        s["source_id"] for s in cm["sources"] if s["source_ref"] == "postmortem:2025-foreign-tenant-isolation-control"
    ][0]
    obsolete_sid = [s["source_id"] for s in cm["sources"] if s["is_obsolete_control"]][0]
    mem_sid = [s["source_id"] for s in cm["sources"] if s["fault_category"] == "memory-exhaustion"][0]

    # F1-1A: Oracle entry citing foreign-tenant source as eligible rejects
    def _mut_foreign(tdp: Path) -> None:
        p = tdp / "evaluator_truth" / "oracle_catalog.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["entries"][0]["expected_eligible_source_ids"] = [foreign_sid]
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    with pytest.raises(Phase6ProtocolError, match="foreign-tenant"):
        load_and_verify_phase6_protocol_bundle(_repin_bundle_copy(tmp_path, "blk01_1a", _mut_foreign))

    # F1-1B: Oracle entry citing inactive/obsolete runbook as eligible rejects
    def _mut_obsolete(tdp: Path) -> None:
        p = tdp / "evaluator_truth" / "oracle_catalog.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["entries"][0]["expected_eligible_source_ids"] = [obsolete_sid]
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    with pytest.raises(Phase6ProtocolError, match="inactive or obsolete"):
        load_and_verify_phase6_protocol_bundle(_repin_bundle_copy(tmp_path, "blk01_1b", _mut_obsolete))

    # F1-1C: Oracle entry partition_id mismatching splits_manifest rejects
    def _mut_part(tdp: Path) -> None:
        p = tdp / "evaluator_truth" / "oracle_catalog.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["entries"][0]["partition_id"] = "heldout_isolated"
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    with pytest.raises(Phase6ProtocolError, match="partition_id"):
        load_and_verify_phase6_protocol_bundle(_repin_bundle_copy(tmp_path, "blk01_1c", _mut_part))

    # F1-2C: section15 canonical_fault_coverage mapping fault to obsolete, foreign-tenant, or wrong-category rejects
    for label, bad_sid in (("obsolete", obsolete_sid), ("foreign", foreign_sid), ("wrong_cat", mem_sid)):

        def _mut_cov(tdp: Path, sid: str = bad_sid) -> None:
            p = tdp / "section15_coverage_manifest.json"
            d = json.loads(p.read_text(encoding="utf-8"))
            d["canonical_fault_coverage"]["cpu-saturation"]["historical_corpus_source_id"] = sid
            p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        with pytest.raises(Phase6ProtocolError, match="active, non-obsolete, primary-tenant"):
            load_and_verify_phase6_protocol_bundle(_repin_bundle_copy(tmp_path, f"blk01_2c_{label}", _mut_cov))


def test_f1_r1_blk02_runtime_manifest_truth_parity_obsolete_and_upstream_hygiene(tmp_path: Path) -> None:
    cm = _load_json("corpus_manifest.json")
    obsolete_sid = [s["source_id"] for s in cm["sources"] if s["is_obsolete_control"]][0]

    # F1-2A: Runtime corpus altering valid_until_utc of expired obsolete runbook rejects
    def _mut_revive(tdp: Path) -> None:
        p = tdp / "runtime_corpus" / "historical_documents.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        for doc in d["documents"]:
            if doc["source_id"] == obsolete_sid:
                doc["valid_until_utc"] = "2027-01-01T00:00:00Z"
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    with pytest.raises(Phase6ConsistencyError, match="diverges from corpus_manifest"):
        load_and_verify_phase6_protocol_bundle(_repin_bundle_copy(tmp_path, "blk02_2a", _mut_revive))

    # F1-2B: truth_dev.json category_label diverging from splits_manifest rejects
    def _mut_truth_cat(tdp: Path) -> None:
        p = tdp / "evaluator_truth" / "truth_dev.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["cases"][0]["category_label"] = "memory-exhaustion"
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    with pytest.raises(Phase6ConsistencyError, match="category metadata mismatch"):
        load_and_verify_phase6_protocol_bundle(_repin_bundle_copy(tmp_path, "blk02_2b", _mut_truth_cat))

    # F1-2B extra: truth_dev.json expected_root_cause_category diverging from canonical fault rejects
    def _mut_truth_rc(tdp: Path) -> None:
        p = tdp / "evaluator_truth" / "truth_dev.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["cases"][0]["expected_root_cause_category"] = "memory-exhaustion"
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    with pytest.raises(Phase6ConsistencyError, match="expected_root_cause_category"):
        load_and_verify_phase6_protocol_bundle(_repin_bundle_copy(tmp_path, "blk02_2b_rc", _mut_truth_rc))

    # F1-3B: Phase6CorpusManifest rejects is_obsolete_control=True when active or non-expired
    cm_active_obs = json.loads(json.dumps(cm))
    for s in cm_active_obs["sources"]:
        if s["is_obsolete_control"]:
            s["is_active"] = True
            s["valid_until_utc"] = "2027-01-01T00:00:00Z"
    with pytest.raises(ValidationError, match="Obsolete control"):
        _validate_dict_as_json(Phase6CorpusManifest, cm_active_obs)

    cm_future_obs = json.loads(json.dumps(cm))
    for s in cm_future_obs["sources"]:
        if s["is_obsolete_control"]:
            s["is_active"] = False
            s["valid_until_utc"] = "2027-01-01T00:00:00Z"
    with pytest.raises(ValidationError, match="expire strictly before corpus_availability_cutoff_utc"):
        _validate_dict_as_json(Phase6CorpusManifest, cm_future_obs)

    # F1-3C: Non-upstream runtime_dev case rejects forged upstream_handoff_sha256
    def _mut_forged_up(tdp: Path) -> None:
        p = tdp / "runtime_dev.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["cases"][0]["upstream_handoff_sha256"] = "a" * 64
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    with pytest.raises(Phase6ProtocolError, match="must not carry upstream Phase 5 handoff bindings"):
        load_and_verify_phase6_protocol_bundle(_repin_bundle_copy(tmp_path, "blk02_3c_dev", _mut_forged_up))

    # F1-3C extra: Upstream runtime case with mismatched upstream_phase5_case_ref rejects
    def _mut_wrong_ref(tdp: Path) -> None:
        p = tdp / "runtime_heldout_upstream_phase5.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["cases"][0]["upstream_phase5_case_ref"] = "EX-02_supported_multihop_propagation"
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    with pytest.raises(Phase6ConsistencyError, match="handoff pins mismatch"):
        load_and_verify_phase6_protocol_bundle(_repin_bundle_copy(tmp_path, "blk02_3c_up", _mut_wrong_ref))


def test_f1_r1_blk03_qc_corpus_disjointness_duplicates_and_symlink_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cm = _load_json("corpus_manifest.json")

    # F1-3D: qualification_controls entry sharing source_family_id with shared historical corpus rejects
    def _mut_qc_fam(tdp: Path) -> None:
        p = tdp / "splits_manifest.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["partitions"][4]["entries"][0]["source_family_id"] = cm["sources"][0]["source_family_id"]
        p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    with pytest.raises(Phase6ProtocolError, match="qualification_controls.*shared historical corpus"):
        load_and_verify_phase6_protocol_bundle(_repin_bundle_copy(tmp_path, "blk03_3d", _mut_qc_fam))

    # F1-3A: Standalone Phase6RuntimeDataset, Phase6TruthDataset, Phase6RuntimeCorpus reject duplicates
    rt_dev = _load_json("runtime_dev.json")
    rt_dup = json.loads(json.dumps(rt_dev))
    rt_dup["cases"][1] = rt_dup["cases"][0]
    with pytest.raises(ValidationError, match="Duplicate case_id"):
        _validate_dict_as_json(Phase6RuntimeDataset, rt_dup)

    rt_dup_tools = json.loads(json.dumps(rt_dev))
    rt_dup_tools["cases"][0]["allowed_read_tools"] = ["query_prometheus", "query_prometheus"]
    with pytest.raises(ValidationError, match="duplicate allowed_read_tools"):
        _validate_dict_as_json(Phase6RuntimeDataset, rt_dup_tools)

    rt_dup_svc = json.loads(json.dumps(rt_dev))
    svc0 = rt_dup_svc["cases"][0]["affected_service_ids"][0]
    rt_dup_svc["cases"][0]["affected_service_ids"] = [svc0, svc0]
    with pytest.raises(ValidationError, match="duplicate affected_service_ids"):
        _validate_dict_as_json(Phase6RuntimeDataset, rt_dup_svc)

    tr_dev = _load_json("evaluator_truth/truth_dev.json")
    tr_dup = json.loads(json.dumps(tr_dev))
    tr_dup["cases"][1] = tr_dup["cases"][0]
    with pytest.raises(ValidationError, match="Duplicate case_id"):
        _validate_dict_as_json(Phase6TruthDataset, tr_dup)

    rc_raw = _load_json("runtime_corpus/historical_documents.json")
    rc_dup = json.loads(json.dumps(rc_raw))
    rc_dup["documents"][1] = rc_dup["documents"][0]
    with pytest.raises(ValidationError, match="Duplicate source_id"):
        _validate_dict_as_json(Phase6RuntimeCorpus, rc_dup)

    # Symlink rejection in _load_and_verify_pinned_json / load_and_verify_phase6_protocol_bundle
    copy_dir = _copy_writable_bundle(tmp_path / "blk03_symlink")
    target_manifest = copy_dir / "corpus_manifest.json"
    orig_is_symlink = Path.is_symlink

    def _fake_is_symlink(self: Path) -> bool:
        if self == target_manifest:
            return True
        return orig_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)
    with pytest.raises(Phase6ProtocolError, match="Symlink artifact"):
        load_and_verify_phase6_protocol_bundle(copy_dir)


def test_f1_r1_nb01_ambiguity_coverage_all_eight_controls_and_exact_jaccard() -> None:
    cov = _load_model(Section15CoverageManifest, "section15_coverage_manifest.json")
    amb = set(cov.mandatory_control_coverage["ambiguity"])
    assert {"DEV-C01", "DEV-C03", "DEV-C04", "HOI-C01", "HOI-C03", "HOI-C04"}.issubset(amb)

    # Dropping one of the 8 required dev/heldout controls rejects in verify_canonical_fault_and_control_coverage
    splits_raw = _load_json("splits_manifest.json")
    for entry in splits_raw["partitions"][0]["entries"]:
        if entry["case_id"] == "DEV-C03":
            entry["category_label"] = "ambiguity"
    splits_missing_ctrl = _validate_dict_as_json(Phase6SplitsManifest, splits_raw)
    oracle = _load_model(Phase6OracleCatalog, "evaluator_truth/oracle_catalog.json")
    corpus = _load_model(Phase6CorpusManifest, "corpus_manifest.json")
    with pytest.raises(Phase6ProtocolError, match="missing required control categories"):
        verify_canonical_fault_and_control_coverage(
            cov,
            splits=splits_missing_ctrl,
            oracle_catalog=oracle,
            corpus=corpus,
        )

    # Exact rational Jaccard ratio check (4/5 = 0.8000 exact, 7999/10000 < 4/5)
    assert compute_normalized_shingle_jaccard("t1 t2 t3 t4 t5", "t1 t2 t3 t4") == Decimal("0.8000")
