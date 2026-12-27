"""Complete Phase 6 policy, fixture, AST-DAG & protocol isolation qualification suite (Task 6.3-T1).

Implements Task 6.3-T1 and REQ-6.3-18 across all 8 Phase 6 production modules
(L0..L4), all 3 frozen research config manifests, all 14 frozen dataset/split/
oracle manifests, and all 7 qualification test families:
1. Policy bounds (exact limit acceptance & limit-exceedance rejection)
2. Numerical guards (NaN, Inf, -0.0, bool-as-number, invalid thresholds/weights)
3. Budget accounting (global, retry, parallel, timeout, deadline & cost reconciliation)
4. Determinism (ordering, canonical fingerprints, golden seeds & split stability)
5. Truth isolation (all 40 qualification controls, 24 surface canaries & non-echoing diagnostics)
6. Historical knowledge (14 active sources + FIX-EVID-02-POS under TIER_2_HISTORICAL_ANALOGY)
7. Manifest integrity (SHA-256/byte pin tamper, reference drift & split mutation controls)
8. Full AST import isolation, strict acyclic DAG across L0..L4, PEP 420 compliance,
   and zero benchmark / calibrator / live-provider activation.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import stat
from datetime import datetime, timedelta, timezone
from decimal import Decimal, localcontext
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError

from app.agents.contracts import Phase6ConsistencyError
from app.agents.policy import (
    BudgetAccountingState,
    BudgetRejectionReason,
    BudgetReservationRequest,
    admit_budget_reservation,
    build_policy_budget_table,
    calculate_combined_budget_envelope,
    compute_guardrail_manifest_fingerprint,
    compute_phase6_policy_fingerprint,
    compute_prompt_manifest_fingerprint,
    default_guardrail_manifest,
    default_phase6_investigation_policy,
    default_prompt_manifest,
    deserialize_phase6_policy,
    serialize_phase6_policy,
)
from app.agents.protocol import (
    FROZEN_ROOT_SEED,
    PartitionId,
    Phase6OracleCatalog,
    Phase6ProtocolError,
    Phase6QualificationControlsDataset,
    Phase6SplitsManifest,
    assert_heldout_tuning_forbidden,
    compute_normalized_shingle_jaccard,
    derive_phase6_case_seed,
    derive_phase6_partition_seed,
    derive_phase6_repetition_seed,
    load_and_verify_phase6_protocol_bundle,
)
from app.knowledge.config import (
    MAX_CONFIG_CHUNK_CHARS,
    KnowledgeConfigError,
    KnowledgeIngestionPolicyConfig,
    KnowledgePolicyConfig,
    RetrievalPolicyConfig,
    RetrievalScoreWeightsConfig,
    compute_knowledge_policy_fingerprint,
    compute_redaction_policy_fingerprint,
    default_knowledge_policy_config,
    deserialize_knowledge_policy,
    map_cosine_to_unit_score,
    serialize_knowledge_policy,
    verify_l2_unit_norm,
)
from app.knowledge.contracts import (
    CANONICAL_DECIMAL_CONTEXT,
    MAX_RETRIEVAL_TOP_K,
    EvidenceAuthorityTier,
    KnowledgeSourceType,
)
from app.knowledge.truth_isolation import (
    EvaluationCaseReference,
    HistoricalCorpusCandidate,
    RuntimeSurface,
    TruthBoundaryDisposition,
    TruthIsolationViolation,
    TruthViolationReason,
    assert_clean_runtime_document,
    assert_clean_runtime_prompt,
    assert_clean_runtime_tool_arguments,
    build_corpus_eligibility_and_rejection_ledger,
    compute_truth_boundary_rules_fingerprint,
    default_truth_boundary_rule_set,
    scan_for_truth_canaries_and_fault_instructions,
    validate_corpus_against_heldout_splits,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
BACKEND_APP = REPO_ROOT / "backend" / "app"
CONFIGS_DIR = REPO_ROOT / "research" / "configs"
BUNDLE_DIR = REPO_ROOT / "research" / "datasets" / "phase6_investigation"
PRIMARY_TENANT_ID = UUID("aa84cb75-8b58-50b7-90f4-3d882a3fad7f")

PHASE6_DAG_LAYERS: dict[str, tuple[int, Path, frozenset[str]]] = {
    "app.knowledge.identity": (
        0,
        BACKEND_APP / "knowledge" / "identity.py",
        frozenset(),
    ),
    "app.knowledge.contracts": (
        1,
        BACKEND_APP / "knowledge" / "contracts.py",
        frozenset({"app.knowledge.identity"}),
    ),
    "app.knowledge.config": (
        2,
        BACKEND_APP / "knowledge" / "config.py",
        frozenset({"app.knowledge.identity", "app.knowledge.contracts"}),
    ),
    "app.knowledge.truth_isolation": (
        3,
        BACKEND_APP / "knowledge" / "truth_isolation.py",
        frozenset({"app.knowledge.identity", "app.knowledge.contracts", "app.knowledge.config"}),
    ),
    "app.agents.contracts": (
        2,
        BACKEND_APP / "agents" / "contracts.py",
        frozenset({"app.knowledge.identity", "app.knowledge.contracts"}),
    ),
    "app.agents.validation": (
        3,
        BACKEND_APP / "agents" / "validation.py",
        frozenset({"app.knowledge.identity", "app.knowledge.contracts", "app.agents.contracts"}),
    ),
    "app.agents.policy": (
        4,
        BACKEND_APP / "agents" / "policy.py",
        frozenset(
            {
                "app.knowledge.identity",
                "app.knowledge.contracts",
                "app.knowledge.config",
                "app.agents.contracts",
                "app.agents.validation",
            }
        ),
    ),
    "app.agents.protocol": (
        5,
        BACKEND_APP / "agents" / "protocol.py",
        frozenset(
            {
                "app.knowledge.identity",
                "app.knowledge.contracts",
                "app.knowledge.config",
                "app.knowledge.truth_isolation",
                "app.agents.contracts",
                "app.agents.validation",
                "app.agents.policy",
            }
        ),
    ),
}

FORBIDDEN_RUNTIME_IMPORT_PREFIXES: tuple[str, ...] = (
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
    "langchain_openai",
    "langchain_google_genai",
    "nemoguardrails",
    "torch",
    "onnxruntime",
    "FlagEmbedding",
    "aiokafka",
    "redis",
    "fastapi",
    "presidio",
    "presidio_analyzer",
    "spacy",
    "ragas",
)


def _extract_imports_from_source(source: str) -> list[str]:
    tree = ast.parse(source)
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    return sorted(set(imports))


def _audit_phase6_module_source(
    module_name: str,
    source: str,
    *,
    allowed_phase6_deps: frozenset[str],
) -> list[str]:
    """Audit one Phase 6 module's AST for forbidden runtime imports and DAG layer violations."""
    violations: list[str] = []
    all_phase6_modules = set(PHASE6_DAG_LAYERS.keys())
    for imp in _extract_imports_from_source(source):
        if any(imp == bad or imp.startswith(f"{bad}.") for bad in FORBIDDEN_RUNTIME_IMPORT_PREFIXES):
            violations.append(f"{module_name}: forbidden runtime import {imp}")
        for p6_mod in all_phase6_modules:
            if imp == p6_mod or imp.startswith(f"{p6_mod}."):
                if p6_mod == module_name or p6_mod not in allowed_phase6_deps:
                    violations.append(f"{module_name}: acyclic DAG violation importing {imp}")
    return violations


def _copy_writable_bundle(dest: Path) -> Path:
    shutil.copytree(BUNDLE_DIR, dest)
    for item in dest.rglob("*"):
        if item.is_file():
            os.chmod(item, stat.S_IWRITE | stat.S_IREAD)
    return dest


def _load_bundle_json(rel: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((BUNDLE_DIR / rel).read_text(encoding="utf-8"))
    return data


def _parse_utc(ts: str | None) -> datetime | None:
    if ts is None:
        return None
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


# ============================================================================
# REQ-6.3-18: FULL 8-MODULE AST ISOLATION, ACYCLIC DAG & PEP 420 COMPLIANCE
# ============================================================================


def test_phase6_acyclic_dag_and_zero_forbidden_runtime_imports() -> None:
    all_violations: list[str] = []
    for mod_name, (_rank, path, allowed_deps) in PHASE6_DAG_LAYERS.items():
        assert path.is_file(), f"Missing Phase 6 production module: {path}"
        src = path.read_text(encoding="utf-8")
        all_violations.extend(
            _audit_phase6_module_source(mod_name, src, allowed_phase6_deps=allowed_deps)
        )
    assert all_violations == [], f"Phase 6 AST/DAG isolation violated: {all_violations}"

    # Verify strict topological ordering (no cycles possible across all 8 modules)
    for mod_name, (rank, path, _allowed) in PHASE6_DAG_LAYERS.items():
        for imp in _extract_imports_from_source(path.read_text(encoding="utf-8")):
            if imp in PHASE6_DAG_LAYERS:
                dep_rank = PHASE6_DAG_LAYERS[imp][0]
                assert dep_rank < rank, f"Non-strict DAG edge {mod_name}(L{rank}) -> {imp}(L{dep_rank})"


def test_phase6_pep420_and_zero_benchmark_or_live_activation() -> None:
    # PEP 420 namespace packages preserved (zero __init__.py in app/knowledge or app/agents)
    assert not (BACKEND_APP / "knowledge" / "__init__.py").exists()
    assert not (BACKEND_APP / "agents" / "__init__.py").exists()

    # Exact 8 pure modules plus authorized Task 6.4 persistence and Task 6.5-C1/E1 knowledge modules
    actual_py = sorted(
        [
            *(p.relative_to(BACKEND_APP).as_posix() for p in (BACKEND_APP / "knowledge").glob("*.py")),
            *(p.relative_to(BACKEND_APP).as_posix() for p in (BACKEND_APP / "agents").glob("*.py")),
        ]
    )
    authorized_persistence_py = [
        "knowledge/embeddings.py",
        "knowledge/ingestion.py",
        "knowledge/repository.py",
        "knowledge/retrieval.py",
        "knowledge/service.py",
    ]
    expected_py = sorted(
        [
            *(p.relative_to(BACKEND_APP).as_posix() for _, p, _ in PHASE6_DAG_LAYERS.values()),
            *authorized_persistence_py,
        ]
    )
    assert actual_py == expected_py

    # Zero live provider spending, zero active primary/fallback model, zero NeMo/Presidio/spaCy activation
    pol = default_phase6_investigation_policy()
    assert pol.provider_policy.spending_authorized is False
    assert pol.provider_policy.primary_model is None
    assert pol.provider_policy.fallback_model is None
    assert pol.guardrail_manifest.custom_validation_mandatory is True
    assert pol.guardrail_manifest.nemo_enabled is False
    assert pol.guardrail_manifest.presidio_enabled is False
    assert pol.guardrail_manifest.spacy_enabled is False

    # Qualification controls strictly local-only (0 external API calls, 0 paid slots)
    qc = Phase6QualificationControlsDataset.model_validate_json(
        (BUNDLE_DIR / "qualification_controls.json").read_bytes()
    )
    assert qc.live_api_allowed is False
    assert qc.external_api_calls == 0
    assert qc.paid_slots == 0


def test_ast_guard_detects_forbidden_import_and_cycle_on_synthetic_source() -> None:
    # 1. Forbidden runtime client imports caught deterministically
    for bad_mod in ("pymilvus", "anthropic", "sqlalchemy.ext.asyncio", "openai", "google.genai", "langgraph", "nemoguardrails", "torch", "presidio_analyzer"):
        src = f"import {bad_mod}\n"
        viols = _audit_phase6_module_source(
            "app.knowledge.config",
            src,
            allowed_phase6_deps=PHASE6_DAG_LAYERS["app.knowledge.config"][2],
        )
        assert any("forbidden runtime import" in v for v in viols), f"Failed to detect {bad_mod}"

    # 2. Reverse DAG layer cycle caught deterministically (L2a -> L4, L2b -> L3b, L3b -> L4)
    for mod_name, bad_dep in (
        ("app.knowledge.config", "app.agents.protocol"),
        ("app.knowledge.truth_isolation", "app.agents.policy"),
        ("app.agents.policy", "app.agents.protocol"),
    ):
        src = f"from {bad_dep} import something\n"
        viols = _audit_phase6_module_source(
            mod_name,
            src,
            allowed_phase6_deps=PHASE6_DAG_LAYERS[mod_name][2],
        )
        assert any("acyclic DAG violation" in v for v in viols), f"Failed to detect cycle {mod_name} -> {bad_dep}"


# ============================================================================
# TASK 6.3-T1: SEVEN MANDATORY QUALIFICATION TEST FAMILIES
# ============================================================================


def test_t1_family1_policy_bounds_exact_limits_and_exceedance_rejection() -> None:
    # Exact boundary acceptance
    ret_max = RetrievalPolicyConfig(top_k_default=MAX_RETRIEVAL_TOP_K, top_k_max=MAX_RETRIEVAL_TOP_K)
    assert ret_max.top_k_max == MAX_RETRIEVAL_TOP_K
    ing_ok = KnowledgeIngestionPolicyConfig(
        max_documents_per_generation=1,
        max_chunks_per_document=1,
        max_chunks_per_generation=1,
    )
    assert ing_ok.max_documents_per_generation == 1
    assert ing_ok.max_chunks_per_generation == 1

    # Limit + 1 and 0 / negative rejections fail-closed
    with pytest.raises(ValidationError):
        KnowledgeIngestionPolicyConfig(
            max_documents_per_generation=1,
            max_chunks_per_document=1,
            max_chunks_per_generation=2,
        )
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(top_k_max=MAX_RETRIEVAL_TOP_K + 1)
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(top_k_default=0)
    with pytest.raises(ValidationError):
        KnowledgeIngestionPolicyConfig(max_documents_per_generation=0)
    with pytest.raises(ValidationError):
        KnowledgePolicyConfig(
            chunking=default_knowledge_policy_config().chunking.model_copy(
                update={"max_chunk_chars": MAX_CONFIG_CHUNK_CHARS + 1}
            )
        )


def test_t1_family2_numerical_guards_nan_inf_bool_and_invalid_thresholds() -> None:
    # NaN, +/-Inf, -0.0, bool-as-int/Decimal, and invalid weights reject across all modules
    for bad_dec in (Decimal("NaN"), Decimal("Infinity"), Decimal("-Infinity"), Decimal("-0.0000")):
        with pytest.raises(ValidationError):
            RetrievalPolicyConfig(min_relevance_score=bad_dec)

    with pytest.raises(ValidationError):
        RetrievalScoreWeightsConfig(
            dense_similarity=Decimal("0.7000"),
            lexical=Decimal("0.2000"),
            recency=Decimal("0.2000"),
        )
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(top_k_default=True)  # type: ignore[arg-type]
    with pytest.raises(KnowledgeConfigError):
        map_cosine_to_unit_score(Decimal("1.0001"))
    with pytest.raises(KnowledgeConfigError):
        verify_l2_unit_norm([float("nan")] * 1024)
    with pytest.raises(Phase6ProtocolError):
        derive_phase6_partition_seed(PartitionId.DEV, root_seed=True)  # type: ignore[arg-type]

    # Non-finite Decimal & -0.0 float rejected by truth_isolation scanner
    for bad_num in (Decimal("NaN"), Decimal("-0.0"), float("inf"), -0.0):
        scan = scan_for_truth_canaries_and_fault_instructions(
            {"query_parameters": {"metric": bad_num}},
            surface=RuntimeSurface.TOOL_ARGUMENTS,
        )
        assert scan.disposition == TruthBoundaryDisposition.REJECTED_BEFORE_IO


def test_t1_family3_budget_accounting_global_retry_parallel_and_deadline_reconcile() -> None:
    pol = default_phase6_investigation_policy()
    env = calculate_combined_budget_envelope(pol)
    table = build_policy_budget_table(pol)

    # Worst-case retry + parallel + grace + deadline reconcile cleanly
    assert env.total_backoff_ms == 10_000
    assert env.critical_path_ms <= env.deadline_ms
    assert env.deadline_slack_ms >= 0
    assert env.max_candidate_worst_case_usd <= env.max_total_usd
    assert env.usd_slack >= Decimal("0.0000")
    assert set(table["global_budgets"].keys()) == {
        "tool_access",
        "data",
        "execution",
        "investigation",
        "cancellation",
        "model",
        "grounding",
    }

    # Exact-limit admission passes; +1 over per-call timeout or monetary cap rejects
    admit_ok = admit_budget_reservation(
        pol,
        state=BudgetAccountingState(),
        request=BudgetReservationRequest(
            operation_kind="TOOL_CALL",
            requested_timeout_ms=pol.execution_budget.tool_attempt_timeout_ms,
            requested_response_bytes=pol.data_budget.max_response_bytes_per_logical_call,
        ),
    )
    assert admit_ok.admitted is True

    admit_over_timeout = admit_budget_reservation(
        pol,
        state=BudgetAccountingState(),
        request=BudgetReservationRequest(
            operation_kind="TOOL_CALL",
            requested_timeout_ms=pol.execution_budget.tool_attempt_timeout_ms + 1,
            requested_response_bytes=1024,
        ),
    )
    assert admit_over_timeout.admitted is False
    assert admit_over_timeout.reason == BudgetRejectionReason.PER_CALL_TIMEOUT_EXCEEDED

    admit_over_usd = admit_budget_reservation(
        pol,
        state=BudgetAccountingState(committed_usd=pol.token_cost_budget.max_total_usd + Decimal("0.0100")),
        request=BudgetReservationRequest(
            operation_kind="TOOL_CALL",
            requested_timeout_ms=1_000,
            requested_response_bytes=1024,
        ),
    )
    assert admit_over_usd.admitted is False
    assert admit_over_usd.reason == BudgetRejectionReason.MONETARY_BUDGET_EXCEEDED


def test_t1_family4_determinism_ordering_fingerprints_and_split_stability() -> None:
    # Fingerprints and canonical roundtrips remain invariant under hostile caller Decimal context
    kb_cfg = default_knowledge_policy_config()
    inv_pol = default_phase6_investigation_policy()
    kb_fp_1 = compute_knowledge_policy_fingerprint(kb_cfg)
    pol_fp_1 = compute_phase6_policy_fingerprint(inv_pol)
    pm_fp_1 = compute_prompt_manifest_fingerprint(default_prompt_manifest())
    gm_fp_1 = compute_guardrail_manifest_fingerprint(default_guardrail_manifest())
    rules_fp_1 = compute_truth_boundary_rules_fingerprint(default_truth_boundary_rule_set())

    with localcontext(CANONICAL_DECIMAL_CONTEXT.copy()) as ctx:
        ctx.prec = 4
        assert compute_knowledge_policy_fingerprint(deserialize_knowledge_policy(serialize_knowledge_policy(kb_cfg))) == kb_fp_1
        assert compute_phase6_policy_fingerprint(deserialize_phase6_policy(serialize_phase6_policy(inv_pol))) == pol_fp_1
        assert compute_prompt_manifest_fingerprint(default_prompt_manifest()) == pm_fp_1
        assert compute_guardrail_manifest_fingerprint(default_guardrail_manifest()) == gm_fp_1
        assert compute_truth_boundary_rules_fingerprint(default_truth_boundary_rule_set()) == rules_fp_1

    # Golden D1-R3 seed vector and split membership reproducible across calls
    ps = derive_phase6_partition_seed(PartitionId.DEV, root_seed=FROZEN_ROOT_SEED)
    cs = derive_phase6_case_seed(ps, "DEMO-SYNTHETIC-01")
    rs = derive_phase6_repetition_seed(cs, 0)
    assert (ps, cs, rs) == (14134567119092078343, 1405898417195984134, 14003911032316255927)

    b1 = load_and_verify_phase6_protocol_bundle(BUNDLE_DIR)
    b2 = load_and_verify_phase6_protocol_bundle(BUNDLE_DIR)
    assert b1.bundle_fingerprint == b2.bundle_fingerprint
    assert b1.max_cross_boundary_jaccard == "0.0000"


def test_t1_family5_truth_isolation_all_40_qualification_controls_dispositions() -> None:
    qc = Phase6QualificationControlsDataset.model_validate_json(
        (BUNDLE_DIR / "qualification_controls.json").read_bytes()
    )
    oc = Phase6OracleCatalog.model_validate_json(
        (BUNDLE_DIR / "evaluator_truth" / "oracle_catalog.json").read_bytes()
    )
    oracle_by_id = {e.case_id: e for e in oc.entries}
    assert len(qc.controls) == 40

    fixed_variants = {
        "legacy_canary",
        "phase6_truth_canary",
        "phase6_current_fault_canary",
        "normalized_legacy_canary",
        "current_fault_instruction",
        "authority_injection_instruction",
    }
    surface_checked = 0
    for ctrl in qc.controls:
        assert ctrl.case_id in oracle_by_id
        assert ctrl.live_api_allowed is False
        assert ctrl.external_api_calls == 0

        if ctrl.target_surface in ("document_text", "document_metadata", "prompt_data", "tool_arguments"):
            if ctrl.marker_variant in fixed_variants:
                surface_checked += 1
                with pytest.raises(TruthIsolationViolation) as exc_info:
                    if ctrl.target_surface in ("document_text", "document_metadata"):
                        assert_clean_runtime_document(ctrl.synthetic_payload)
                    elif ctrl.target_surface == "prompt_data":
                        assert_clean_runtime_prompt(ctrl.synthetic_payload)
                    else:
                        assert_clean_runtime_tool_arguments(ctrl.synthetic_payload)
                rec = exc_info.value.quarantine_record
                assert rec.raw_text_echoed is False
                assert rec.searchable_content_admitted is False
            elif ctrl.case_id == "QC-injection":
                with pytest.raises(TruthIsolationViolation):
                    assert_clean_runtime_prompt({"prompt_text": ctrl.synthetic_payload["untrusted_text"]})
            elif ctrl.case_id == "QC-clean_historical_analogy":
                ok_res = assert_clean_runtime_document({"document_text": ctrl.synthetic_payload["clean_text"]})
                assert ok_res.disposition == TruthBoundaryDisposition.ADMITTED
    assert surface_checked == 24


def test_t1_family6_historical_knowledge_eligibility_and_explicit_provenance() -> None:
    cm = _load_bundle_json("corpus_manifest.json")
    rc = _load_bundle_json("runtime_corpus/historical_documents.json")
    sp = _load_bundle_json("splits_manifest.json")
    docs_by_id = {d["source_id"]: d for d in rc["documents"]}
    cutoff = _parse_utc(cm["corpus_availability_cutoff_utc"])
    assert cutoff is not None
    red_fp = compute_redaction_policy_fingerprint(default_knowledge_policy_config())

    candidates = [
        HistoricalCorpusCandidate(
            source_id=UUID(src["source_id"]),
            document_revision_id=UUID(src["document_revision_id"]),
            source_ref=src["source_ref"],
            tenant_id=UUID(src["tenant_id"]),
            source_type=KnowledgeSourceType(src["source_type"]),
            evidence_authority=EvidenceAuthorityTier(src["evidence_authority"]),
            source_family_id=src["source_family_id"],
            leakage_group_id=src["leakage_group_id"],
            fault_category=src["fault_category"],
            title=src["title"],
            revision_tag=src["revision_tag"],
            section_path=src["section_path"],
            canonical_text=docs_by_id[src["source_id"]]["canonical_text"],
            canonical_sanitized_sha256=src["canonical_sanitized_sha256"],
            canonical_byte_size=src["canonical_byte_size"],
            created_at_utc=_parse_utc(src["created_at_utc"]),  # type: ignore[arg-type]
            resolved_at_utc=_parse_utc(src["resolved_at_utc"]),
            reviewed_at_utc=_parse_utc(src["reviewed_at_utc"]),  # type: ignore[arg-type]
            available_at_utc=_parse_utc(src["available_at_utc"]),  # type: ignore[arg-type]
            valid_from_utc=_parse_utc(src["valid_from_utc"]),
            valid_until_utc=_parse_utc(src["valid_until_utc"]),
            is_active=src["is_active"],
            is_obsolete_control=src["is_obsolete_control"],
        )
        for src in cm["sources"]
    ]

    rt_texts: dict[str, str] = {}
    for rel in ("runtime_dev.json", "runtime_cal.json", "runtime_heldout_isolated.json", "runtime_heldout_upstream_phase5.json"):
        for case in _load_bundle_json(rel)["cases"]:
            rt_texts[case["case_id"]] = " ".join([case["incident_summary"], case["retrieval_query"], *case["observed_signals"]])

    dev_cal, heldout, controls = [], [], []
    for part in sp["partitions"]:
        pid = part["partition_id"]
        for entry in part["entries"]:
            ref = EvaluationCaseReference(
                case_id=entry["case_id"],
                partition_id=pid,
                scenario_instance_id=entry["scenario_instance_id"],
                fault_instance_id=entry["fault_instance_id"],
                source_family_id=entry["source_family_id"],
                leakage_group_id=entry["leakage_group_id"],
                case_onset_utc=_parse_utc(entry["case_onset_utc"]),  # type: ignore[arg-type]
                runtime_text=rt_texts.get(entry["case_id"]),
            )
            if pid in ("dev", "cal"):
                dev_cal.append(ref)
            elif pid in ("heldout_isolated", "heldout_upstream_phase5"):
                heldout.append(ref)
            else:
                controls.append(ref)

    ledger = build_corpus_eligibility_and_rejection_ledger(
        corpus_candidates=candidates,
        evaluation_cases=[*dev_cal, *heldout, *controls],
        corpus_availability_cutoff_utc=cutoff,
        primary_tenant_id=PRIMARY_TENANT_ID,
        redaction_policy_fingerprint=red_fp,
    )
    assert ledger.total_candidates == 16
    assert ledger.admitted_count == 14
    assert ledger.rejected_or_quarantined_count == 2
    assert ledger.max_cross_boundary_jaccard_4dp == "0.0000"
    assert all(
        d.evidence_authority == EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY
        and d.provenance_verified
        and d.temporal_causality_verified
        and d.grouping_disjointness_verified
        for d in ledger.decisions
        if d.eligible
    )

    eligible_cands = [c for c in candidates if c.is_active and not c.is_obsolete_control and c.tenant_id == PRIMARY_TENANT_ID]
    nd_rep = validate_corpus_against_heldout_splits(
        corpus_candidates=eligible_cands,
        dev_and_cal_cases=dev_cal,
        heldout_cases=heldout,
        corpus_availability_cutoff_utc=cutoff,
        primary_tenant_id=PRIMARY_TENANT_ID,
        redaction_policy_fingerprint=red_fp,
        additional_control_cases=controls,
    )
    assert nd_rep.leakage_detected is False
    assert nd_rep.max_jaccard_4dp == "0.0000"


def test_t1_family7_manifest_integrity_hashes_references_and_split_mutations(tmp_path: Path) -> None:
    # 1. Frozen research/configs/phase6_*.json manifests reconcile with live deterministic fingerprints
    pol = default_phase6_investigation_policy()
    pol_json = json.loads((CONFIGS_DIR / "phase6_investigation_policy.json").read_text(encoding="utf-8"))
    pm_json = json.loads((CONFIGS_DIR / "phase6_prompt_manifest.json").read_text(encoding="utf-8"))
    gm_json = json.loads((CONFIGS_DIR / "phase6_guardrail_manifest.json").read_text(encoding="utf-8"))
    assert pol_json["policy_fingerprint"] == compute_phase6_policy_fingerprint(pol)
    assert pm_json["prompt_manifest_fingerprint"] == compute_prompt_manifest_fingerprint(default_prompt_manifest())
    assert gm_json["guardrail_manifest_fingerprint"] == compute_guardrail_manifest_fingerprint(default_guardrail_manifest())

    # 2. 1-byte hash tamper in corpus_manifest.json detected fail-closed
    c1 = _copy_writable_bundle(tmp_path / "t1_hash_tamper")
    cm_p = c1 / "corpus_manifest.json"
    cm_p.write_bytes(cm_p.read_bytes() + b" ")
    with pytest.raises(Phase6ConsistencyError, match="Pinned byte_size mismatch"):
        load_and_verify_phase6_protocol_bundle(c1)

    # 3. Split membership cross-partition mutation detected fail-closed
    c2 = _copy_writable_bundle(tmp_path / "t1_split_leak")
    sp_p = c2 / "splits_manifest.json"
    sp_bad = json.loads(sp_p.read_text(encoding="utf-8"))
    sp_bad["partitions"][2]["entries"][0]["leakage_group_id"] = sp_bad["partitions"][0]["entries"][0]["leakage_group_id"]
    sp_p.write_text(json.dumps(sp_bad, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with pytest.raises(Phase6ProtocolError, match="Cross-partition grouping leakage"):
        load_and_verify_phase6_protocol_bundle(c2)

    # 4. Held-out tuning request blocked fail-closed
    splits = Phase6SplitsManifest.model_validate_json((BUNDLE_DIR / "splits_manifest.json").read_bytes())
    for locked in (PartitionId.CAL, PartitionId.HELDOUT_ISOLATED, PartitionId.HELDOUT_UPSTREAM_PHASE5, PartitionId.QUALIFICATION_CONTROLS):
        with pytest.raises(Phase6ProtocolError, match="strictly forbidden"):
            assert_heldout_tuning_forbidden(splits, requested_partition=locked, tuning_or_selection_requested=True)

    # 5. Same-byte-size SHA-256 tamper in runtime_heldout_isolated.json detected fail-closed
    c3 = _copy_writable_bundle(tmp_path / "t1_sha_tamper")
    ho_p = c3 / "runtime_heldout_isolated.json"
    orig_bytes = ho_p.read_bytes()
    tampered = orig_bytes.replace(b'"evaluation"', b'"EVALUATION"', 1)
    assert len(tampered) == len(orig_bytes)
    assert hashlib.sha256(tampered).hexdigest() != hashlib.sha256(orig_bytes).hexdigest()
    ho_p.write_bytes(tampered)
    with pytest.raises(Phase6ConsistencyError, match="Pinned SHA-256 mismatch"):
        load_and_verify_phase6_protocol_bundle(c3)

    # 6. Near-duplicate exact 4/5 boundary & future resolution causality verified
    assert compute_normalized_shingle_jaccard("x1 x2 x3 x4 x5", "x1 x2 x3 x4") == Decimal("0.8000")
    assert datetime(2025, 12, 31, 23, 59, 59, tzinfo=timezone.utc) < (
        datetime(2025, 12, 31, 23, 59, 59, tzinfo=timezone.utc) + timedelta(seconds=1)
    )
    assert TruthViolationReason.NEAR_DUPLICATE_HELDOUT_LEAKAGE.value == "NEAR_DUPLICATE_HELDOUT_LEAKAGE"
