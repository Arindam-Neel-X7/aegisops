# Phase 5 — Evidence-Linked RCA Walkthrough and Detached Phase 6 Examples

Status: **Task 5.14-W1 release-candidate documentation — pending independent W1 review before S1.**

> **Scope and non-activation boundary:** This walkthrough is a reproducible, evidence-linked reference built exclusively from authenticated, frozen Phase 4 and Phase 5 captures (`Task_4.11-V1-official-package`, `Task_5.12-V1-official-package`, `Task_5.14-I1-evidence`, and `Task_5.14-E1-evidence`). Every detached `Phase6RCAHandoff` and read projection carries **zero execution, approval, or remediation authority**. No Phase 6 consumer, RAG/Milvus store, LangGraph agent thread, risk/remediation engine, mounted RCA HTTP route, or Incident/RCA UI is activated.

---

## 1. End-to-End Architecture Lineage and Pinned Source Index

Phase 5 executes a deterministic, read-only root-cause analysis pipeline over facts-only Phase 4 incident handoffs without mutating upstream incident, correlation, topology, or raw telemetry stores:

```text
Phase 4 Incident Handoff (facts-only, immutable)
  -> Bounded/Redacted Context Assembly (app/rca/context.py, rca-context-assembly/1.0)
  -> Deterministic Candidate Generation (app/rca/candidates.py, max 3 hops / 64 candidates)
  -> Rational Evidence Scoring T/G/S/C (app/rca/scoring.py, weights 40/30/30/-30)
  -> Ranking, Heuristic Confidence (score/100) & Abstention (app/rca/ranking.py)
  -> Machine & Human Evidence-Referenced Explanations (app/rca/explanation.py, rca-explanation-result/1.0 + rca-explanation-human/1.0)
  -> PostgreSQL Persistence, Supersession & Runtime Checkpoints (app/rca/repository.py, runtime.py)
  -> Typed Service/Contract Read Plane (app/rca/read_contracts.py, read_service.py — 0 mounted RCA HTTP routes)
  -> Detached Phase 6 Diagnostic Handoff (app/rca/handoff.py, phase6-rca-handoff/1.0 — zero execution authority)
```

### Pinned Source and Archive Index

Every artifact below is byte-pinned in `outputs/Task_5.14-W1-evidence/03_source_index.json` and authenticated against the frozen baseline (`HEAD` / `origin/master` `e3918543a23014b8853ecff348ad42403fd467db`):

| Source / Archive | Role in Walkthrough | Bytes | SHA-256 (prefix) |
|---|---|---:|---|
| `outputs/Task_4.11-V1-official-package/raw_outcomes.json` | Pinned authenticated source | 22,879,693 | `1580c2bb77f604e5...` |
| `outputs/Task_5.12-V1-official-package/manifest.json` | Pinned authenticated source | 3,514,478 | `41a62b3ee703e3cd...` |
| `outputs/Task_5.12-V1-official-package/raw_outcomes.jsonl` | Pinned authenticated source | 26,500,853 | `0dc953c79fa3b011...` |
| `outputs/Task_5.12-V1-official-package/processed_comparison.json` | Pinned authenticated source | 241,412 | `93bdb25a27a67d74...` |
| `outputs/Task_5.12-V1-official-package/report_facts.json` | Pinned authenticated source | 713,196 | `66797aadcd47429a...` |
| `research/datasets/phase5_rca/topologies.json` | Pinned authenticated source | 44,872 | `e035138313adaa04...` |
| `research/datasets/phase5_rca/splits_manifest.json` | Pinned authenticated source | 17,988 | `57d863cd82daee5a...` |
| `outputs/Task_5.14-I1-evidence/native_i1/03_e2e_revisions_and_lineage.json` | Pinned authenticated source | 8,840 | `970affbe99b63ea7...` |
| `outputs/Task_5.14-I1-evidence/native_i1/04_duplicate_delivery.json` | Pinned authenticated source | 2,412 | `27fbd33f94189e97...` |
| `outputs/Task_5.14-I1-evidence/native_i1/05_fresh_process_crash_restart.json` | Pinned authenticated source | 5,167 | `7bbc7528d44e7d65...` |
| `outputs/Task_5.14-I1-evidence/native_i1/06_negative_controls.json` | Pinned authenticated source | 936 | `b45f9e6149ab4b1c...` |
| `outputs/Task_5.14-I1-evidence/native_i1/08_post_result_commit_crash_restart.json` | Pinned authenticated source | 38,225 | `aea81f30c1384e63...` |
| `outputs/Task_5.14-I1-evidence/native_v1/05b_real_recoverable_read_denial_and_sink_faults.json` | Pinned authenticated source | 1,741 | `606278979a0306f4...` |
| `outputs/Task_5.14-I1-evidence/native_v1/05_f513_51_real_ipc_loss.json` | Pinned authenticated source | 6,872 | `b02847ed332b9774...` |
| `backend/app/rca/handoff.py` | Pinned authenticated source | 30,792 | `d7a9cc6ea91fe3c2...` |
| `backend/app/rca/explanation.py` | Pinned authenticated source | 48,091 | `a59df3e570e2b488...` |
| `backend/app/rca/read_contracts.py` | Pinned authenticated source | 118,452 | `1b053e781a962065...` |
| `backend/app/main.py` | Pinned authenticated source | 2,764 | `54aa9731dfddf419...` |

---

## 2. Example Selection Matrix (Including Retained Unsuccessful Cases)

All examples are selected from approved fixtures and authenticated captures; no observations are fabricated and unsuccessful or typed-failure cases are retained explicitly:

| Example | Category | Source Case / Capture | Outcome / Reason | Confidence Semantics & Calibration | Detached Phase 6 Handoff |
|---|---|---|---|---|---|
| **EX-01** | Supported hypothesis (real Phase 4 upstream) | `RCA-EVAL-UP-02` (`case-002.reference.measured.000`, `full_topology_rca`) | `COMPLETE` (`None`), Top-1 `notification-service` `memory_exhaustion` (`100.00`) | `score_div_100` / `rca-confidence-score-div-100/1.0`, `HEURISTIC_UNCALIBRATED`, `NOT_CALIBRATED` | Eligible (`7c01f400-8ce8-5c55-8acf-832544e6f98a`, 5 limitations, byte-identical round-trip) |
| **EX-02** | Supported multi-hop propagation | `RCA-EVAL-ISO-01` (`full_topology_rca`, rep 0) | `COMPLETE` (`None`), Top-1 `order-service` `cpu_saturation` (`82.00`) vs runner-up `api-gateway` (`36.00`) | `score_div_100` / `HEURISTIC_UNCALIBRATED` / `NOT_CALIBRATED` | Eligible (`fc157f80-1fc2-5168-a37a-6fa461672099`, 5 limitations, byte-identical round-trip) |
| **EX-03A** | Ambiguity + active contradiction penalty | `RCA-EVAL-ISO-22` (`full_topology_rca`, rep 0) | `AMBIGUOUS` (`TIE_OR_MARGIN`); rank-3 candidate carries `contradiction=[1, 1]` (`70.00`) | `score_div_100` / `HEURISTIC_UNCALIBRATED` / `NOT_CALIBRATED` | Eligible (`414e7215-f15c-547f-b19a-96f5b8950d8b`, 6 limitations incl. AMBIGUOUS) |
| **EX-03B** | Insufficient context abstention | `RCA-EVAL-ISO-15` (`full_topology_rca`, rep 0) | `INSUFFICIENT_CONTEXT` (`MISSING_CONTEXT`), 0 retained evidence items | `score_div_100` / `HEURISTIC_UNCALIBRATED` / `NOT_CALIBRATED` | Eligible (`ad7886e4-5bd7-579d-85d4-51dab0da35f1`, 6 limitations incl. MISSING_CONTEXT) |
| **EX-04** | Multiple-cause simultaneous faults | `RCA-EVAL-ISO-23` (`full_topology_rca`, rep 0) | `AMBIGUOUS` (`TIE_OR_MARGIN`): `payment-service` & `inventory-service` tied at `85.00` (both truth causes in top-2) | `score_div_100` / `HEURISTIC_UNCALIBRATED` / `NOT_CALIBRATED` | Eligible (`3a6a3cd3-9ce9-5179-b2ac-2d78465efc90`, 6 limitations incl. AMBIGUOUS) |
| **EX-05** | Live 4-infra persistence, supersession, replay & crash-restart | `Task_5.14-I1` (`native_i1` + `native_v1`) | Rev 1 superseded -> Rev 2 current (`AMBIGUOUS`), `lineage_differences=0`, duplicate `0` recompute, PID `16168` exit `137` recovered, IPC-loss parity | `score_div_100` / `HEURISTIC_UNCALIBRATED` / `NOT_CALIBRATED` | Eligible: current rev 2 (`735ec621-0806-5285-903c-cfc259b37b57`) + opted-in superseded rev 1 (`9ce8c382-e90c-5b6f-9145-9044199b3a76`, 7 limitations) |
| **EX-06A** | **Unsuccessful:** high-confidence wrong cause | `RCA-EVAL-ISO-08` & `UP-08` (`full_topology_rca` vs `with_changes`) | `COMPLETE` wrong category `error_rate_spike` at `1.0000` (true: `bad_deployment_config`; `10/10` reps) | `HEURISTIC_UNCALIBRATED` / `NOT_CALIBRATED` (empirical proof score/100 != probability) | Eligible (`483d46d9-7dff-5a0f-af67-1fc9cf088e3f`, carries mandatory non-calibrated limitation) |
| **EX-06B** | **Unsuccessful:** real Phase 4 false-split fanout | `RCA-EVAL-UP-01` (`case-001.reference.measured.000`) | Parent `PARTIAL_FAILURE` across 5 emitted incidents (1 `COMPLETE`, 4 `INSUFFICIENT_CONTEXT`/non-root) | Retained in Track B unconditional denominators | Per-child only; parent partial failure visible in evaluation denominators |
| **EX-06C** | **Typed failure:** real Phase 4 upstream failure | `RCA-EVAL-UP-15` (`case-015.reference.measured.000`) | `UPSTREAM_FAILURE` (`CONTEXT_UNAVAILABLE`, `unknown-observed-service`), 0 incidents emitted | Retained in Track B unconditional denominators (66 trials) | **Ineligible** (`ANALYSIS_NOT_FOUND`) |
| **EX-06D** | **Typed failure:** deterministic ablation runtime error | `RCA-EVAL-ISO-22` (`ablation_no_contradiction`, `L512-05`) | `RUNTIME_ERROR` (`SCORING_FAILURE`), worker exit non-zero, 33 trials across 3 ablations | Retained in unconditional denominators | **Ineligible** (`FAILURE_OUTCOME_INELIGIBLE`) |
| **EX-06E** | **Typed failure:** live wire & readiness rejections | `Task_5.14-I1` (`native_i1/06_negative_controls.json`) | Poison wire (offset 5) & uncommitted Phase 4 anchor (offset 6) -> `INPUT_REJECTED`; cluster mismatch -> `STARTUP_FAILED` | `request_delta=0`, `phase4_zero_mutation=true` | **Ineligible** (no analysis created) |

---

## 3. EX-01 — Supported Hypothesis End-to-End from Real Phase 4 Provenance (`RCA-EVAL-UP-02`)

### 3.1 Real Phase 4 Provenance to Phase 6 Handoff Identity Chain

- **Phase 4 raw archive:** `outputs/Task_4.11-V1-official-package/raw_outcomes.json` (`22,879,693` bytes, SHA-256 `1580c2bb77f604e5fd2fb0ab0a38b7b594d9710e7d39ecf61b8beac5103f0821`)
- **Phase 4 run locator:** `case-002.reference.measured.000` (`case_id=case-002`, `policy=reference`, `terminal_status=SUCCESS`, emitted incidents: `1`)
- **Phase 4 fingerprints:** `configuration_fingerprint=6c5b3957a84bc720b22052e1dbe556701d425dfee067f0cec79e7e8fa47c0052`, `topology_fingerprint=2d9f8e9a54a8d1ce103de39be842b4fcfa8e36b32b41f4f0d7abc1820d6779dd`
- **Incident identity:** `tenant_id=aa84cb75-8b58-50b7-90f4-3d882a3fad7f`, `environment=evaluation`, `incident_id=00f3f243-3dcd-5def-a71f-c8974a8a4b64`, `incident_revision=1`
- **Upstream handoff & revision pins:** `incident_revision_fingerprint=a88bbb8aeecd2c44d028641b55d90bad667aefd482c991a832558ce017445845`, `input_handoff_fingerprint=d5703e3aebde2ffd4f7774ccd90e47b47d021f6770786c6a0541bcf472b608c2`
- **Topology & policy pins:** `topology_id=77bb041d-fb4c-5370-9b99-45bef0082479` (`1.0.0`), `topology_fingerprint=2d9f8e9a54a8d1ce103de39be842b4fcfa8e36b32b41f4f0d7abc1820d6779dd`, `policy_fingerprint=9b2f09ba0c6bba7eaaf42d78ca8935820993141a8a88df152b354eff328fb7b6`
- **Context -> Analysis -> Explanation -> Phase 6 lineage:**
  - `context_fingerprint`: `b323caff380acc0e7316807bcef3f4885d55736fdf5a5cdc6b624650c57d8ee7`
  - `analysis_id`: `04244e6c-2c8d-5390-9fb3-59864cb832a8` (`generation=1`)
  - `result_fingerprint`: `a45267bef7ddcfc8fa18d22ea9f26be5c78d94ee1f8109fd1e8a6f6f730a5efe`
  - `ranking_decision_fingerprint`: `b3a6ce177ea463979d941f1c7b24faf2edc5957e02e0b03635f315d868060e17`
  - `explanation_result_fingerprint`: `0360343e0046baab06b6fab89e321897ec1b352965f6e96782d5549ded2f997f` (`template_version=rca-explanation-template/1.0`, `template_catalog_fingerprint=376e2249b0c21a9b9459d8992eff067857653d8c9b4a2335fb2a3c66953f0186`)
  - `phase6_handoff_id`: `7c01f400-8ce8-5c55-8acf-832544e6f98a`
  - `phase6_handoff_fingerprint`: `29d08bce3ac5c409dbaa57da4e733df915b695b95e2b0cee576ba92be3550fe7` (rebuilt via `build_phase6_handoff` and verified **byte-identical** to retained Task 5.12 payload `payloads/0cf6c238f629e5eb951a14886ab364d43115f3f3ecdf22862308a6bec488da64.json`)

### 3.2 Score Components, Ranking, Confidence Method & Calibration Status

| Candidate ID | Service | Cause Category | Temporal | Graph | Symptom | Contradiction | Score | Confidence | Semantics / Calibration |
|---|---|---|---|---|---|---|---|---|---|
| `7af3b4ee-c843-5602-9643-6e46efa39ab1` | `notification-service` (`10ed11a8-4faf-50f5-9903-2417c842278c`) | `memory_exhaustion` | `[1, 1]` | `[1, 1]` | `[1, 1]` | `[0, 1]` | `100.00` | `1.0000` | `HEURISTIC_UNCALIBRATED` / `NOT_CALIBRATED` |

- **Confidence method & versions:** `method_id=score_div_100`, `confidence_method_version=rca-confidence-score-div-100/1.0`, `calibration_record_fingerprint=f52ed518dedfc744b12a806946e0ac558e94c4e973b323beeee80ec7792f8cfd`, `validation_status=EVIDENCE_CHECKED`, `ranking_rule_version=rca-ranking-score-service-category/1.0`, `abstention_rule_version=rca-abstention/1.0`, `coverage_rule_version=rca-coverage/1.0`.
- **Read projection mode:** `DETACHED_IN_MEMORY_PROJECTION_FROM_RETAINED_ANALYSIS` (in-memory canonical `RCAAnalysisReadView` + `RCAEvidencePage` derived with zero DB writes; live PostgreSQL persistence & read projection equality is demonstrated separately in EX-05).
- **Offline measurement scope (strictly separated from live TRD <45s SLA):** `worker_elapsed_ns=7938078200`, `context_elapsed_assembly_ns=75342900` (`RETAINED_INPUT_OFFLINE`).

### 3.3 Matching Human Explanation Projection (`rca-explanation-human/1.0`, Selected Verified Lines)

Generated deterministically by `project_hypothesis_explanations` and verified by `validate_human_explanation_projection` (`408` total sorted JSON-pointer lines in `05_machine_payloads/EX-01_supported_phase4_upstream/07_human_explanation_projection.json`):

```text
/abstention_explanation = null
/hypotheses/0/confidence = "1.0000"
/hypotheses/0/confidence_semantics = "HEURISTIC_UNCALIBRATED"
/hypotheses/0/explanation = "Heuristic support 100.00/100; uncalibrated confidence 1.0000. Direct evidence 1; counterevidence 0; dependency paths 1. Potential service scope 1; causality unproven. Status COMPLETE; reason NONE. Signal attribution unavailable; see retained references and limitations."
/hypotheses/0/rank = 1
/hypotheses/0/root_cause = "Hypothesis: memory exhaustion at service 10ed11a8-4faf-50f5-9903-2417c842278c."
/hypotheses/0/validation_status = "EVIDENCE_CHECKED"
/ranking/method/calibration_status = "NOT_CALIBRATED"
/ranking/method/confidence_method_version = "rca-confidence-score-div-100/1.0"
/ranking/method/confidence_semantics = "HEURISTIC_UNCALIBRATED"
/ranking/method/method_id = "score_div_100"
/ranking/status = "COMPLETE"
/template_version = "rca-explanation-template/1.0"
```

### 3.4 Versioned Detached Phase 6 Handoff Machine Payload (`phase6-rca-handoff/1.0`) and Independent Validation Pins

Full canonical payload: `outputs/Task_5.14-W1-evidence/05_machine_payloads/EX-01_supported_phase4_upstream/11_phase6_handoff.json` (SHA-256 `0cf6c238f629e5eb951a14886ab364d43115f3f3ecdf22862308a6bec488da64`):

```json
{
  "analysis_summary": {
    "analysis_id": "04244e6c-2c8d-5390-9fb3-59864cb832a8",
    "generation": 1,
    "hypotheses": [
      {
        "affected_services": [
          "10ed11a8-4faf-50f5-9903-2417c842278c"
        ],
        "candidate_id": "7af3b4ee-c843-5602-9643-6e46efa39ab1",
        "confidence": "1.0000",
        "confidence_semantics": "HEURISTIC_UNCALIBRATED",
        "contradictory_signals": [],
        "evidence": [
          "10f13df4-9a21-5b60-b0ed-399265cbf255"
        ],
        "explanation": "Heuristic support 100.00/100; uncalibrated confidence 1.0000. Direct evidence 1; counterevidence 0; dependency paths 1. Potential service scope 1; causality unproven. Status COMPLETE; reason NONE. Signal attribution unavailable; see retained references and limitations.",
        "rank": 1,
        "root_cause": "Hypothesis: memory exhaustion at service 10ed11a8-4faf-50f5-9903-2417c842278c.",
        "schema_version": "rca-hypothesis/1.0",
        "supporting_signals": [],
        "topology_path": [
          {
            "direction": "DOWNSTREAM",
            "edge_types": [],
            "nodes": [
              "10ed11a8-4faf-50f5-9903-2417c842278c"
            ]
          }
        ],
        "validation_status": "EVIDENCE_CHECKED"
      }
    ],
    "identity": {
      "algorithm_version": "rca-v1/1.0",
      "context_fingerprint": "b323caff380acc0e7316807bcef3f4885d55736fdf5a5cdc6b624650c57d8ee7",
      "environment": "evaluation",
      "executed_source_bundle_sha256": "619952bba41d4cc62fc6fcc7876c6f3fca47eb7b2d938c2e05c4973fb24272e4",
      "handoff_fingerprint": "d5703e3aebde2ffd4f7774ccd90e47b47d021f6770786c6a0541bcf472b608c2",
      "incident_id": "00f3f243-3dcd-5def-a71f-c8974a8a4b64",
      "incident_revision": 1,
      "incident_revision_fingerprint": "a88bbb8aeecd2c44d028641b55d90bad667aefd482c991a832558ce017445845",
      "policy_fingerprint": "9b2f09ba0c6bba7eaaf42d78ca8935820993141a8a88df152b354eff328fb7b6",
      "tenant_id": "aa84cb75-8b58-50b7-90f4-3d882a3fad7f"
    },
    "reason": null,
    "result_fingerprint": "a45267bef7ddcfc8fa18d22ea9f26be5c78d94ee1f8109fd1e8a6f6f730a5efe",
    "schema_version": "rca-analysis/1.0",
    "scores": [
      {
        "candidate_id": "7af3b4ee-c843-5602-9643-6e46efa39ab1",
        "contradiction": [
          0,
          1
        ],
        "graph": [
          1,
          1
        ],
        "score": "100.00",
        "symptom": [
          1,
          1
        ],
        "temporal": [
          1,
          1
        ],
        "unavailable": []
      }
    ],
    "status": "COMPLETE"
  },
  "handoff_fingerprint": "29d08bce3ac5c409dbaa57da4e733df915b695b95e2b0cee576ba92be3550fe7",
  "handoff_id": "7c01f400-8ce8-5c55-8acf-832544e6f98a",
  "limitations": [
    "Affected services denote POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT.",
    "Confidence is HEURISTIC_UNCALIBRATED (score/100), not calibrated probability.",
    "Read-only diagnostic handoff: carries zero tool-execution, approval, or remediation authority.",
    "Signal attribution is unavailable (NO_RETAINED_EVIDENCE_SIGNAL_LINK).",
    "Validation status is EVIDENCE_CHECKED; graph reachability and temporal precedence do not prove causation."
  ],
  "schema_version": "phase6-rca-handoff/1.0"
}
```

Independent caller-owned validation pins (`rca-phase6-validation-pins/1.0`, verified by `validate_phase6_handoff`):

```json
{
  "expected_analysis_id": "04244e6c-2c8d-5390-9fb3-59864cb832a8",
  "expected_authoritative_incident_revision": null,
  "expected_environment": "evaluation",
  "expected_generation": 1,
  "expected_handoff_fingerprint": "29d08bce3ac5c409dbaa57da4e733df915b695b95e2b0cee576ba92be3550fe7",
  "expected_incident_id": "00f3f243-3dcd-5def-a71f-c8974a8a4b64",
  "expected_incident_revision": 1,
  "expected_incident_revision_fingerprint": "a88bbb8aeecd2c44d028641b55d90bad667aefd482c991a832558ce017445845",
  "expected_input_handoff_fingerprint": "d5703e3aebde2ffd4f7774ccd90e47b47d021f6770786c6a0541bcf472b608c2",
  "expected_result_fingerprint": "a45267bef7ddcfc8fa18d22ea9f26be5c78d94ee1f8109fd1e8a6f6f730a5efe",
  "expected_superseded_by_analysis_id": null,
  "expected_supersession_reason": null,
  "expected_tenant_id": "aa84cb75-8b58-50b7-90f4-3d882a3fad7f",
  "schema_version": "rca-phase6-validation-pins/1.0"
}
```

---

## 4. EX-02 — Supported Multi-Hop Propagation with Runner-Up Margin (`RCA-EVAL-ISO-01`)

- **Identities:** `analysis_id=9c943977-5521-504a-b12b-d15f897ee011`, `result_fingerprint=5feeca623ff4a6b8b1c4697e...`, `phase6_handoff_id=fc157f80-1fc2-5168-a37a-6fa461672099` (rebuilt byte-identical to retained payload).
- **Score ledger & ranking margin:**

| Rank / Candidate | Service | Category | Temporal | Graph | Symptom | Contradiction | Score | Confidence |
|---|---|---|---|---|---|---|---|---|
| Rank 2 (`142c9536...`) | `api-gateway` | `dependency_latency` | `[0, 1]` | `[1, 5]` | `[1, 1]` | `[0, 1]` | `36.00` | `0.3600` |
| Rank 1 (`b4fe443f...`) | `order-service` | `cpu_saturation` | `[1, 1]` | `[2, 5]` | `[1, 1]` | `[0, 1]` | `82.00` | `0.8200` |

- `order-service` (`cpu_saturation`, `score=82.00`, `2` topology paths) exceeds runner-up `api-gateway` (`dependency_latency`, `score=36.00`, `1` path) by `46.00` points, cleanly satisfying margin and support thresholds -> `status=COMPLETE`, `reason=None`, while still carrying `HEURISTIC_UNCALIBRATED` / `NOT_CALIBRATED` / `EVIDENCE_CHECKED` and all 5 mandatory Phase 6 limitations.

---

## 5. EX-03 — Ambiguity, Active Contradiction Penalty, and Insufficient Context Abstention

### 5.1 EX-03A — Ambiguity (`TIE_OR_MARGIN`) with Active Contradiction Penalty (`RCA-EVAL-ISO-22`)

- **Identities:** `analysis_id=c0ac910e-dd1e-568c-9b6b-b2d243cad939`, `result_fingerprint=3b05e5ff0b3c7497a7bb5d48...`, `phase6_handoff_id=414e7215-f15c-547f-b19a-96f5b8950d8b`.
- **Outcome:** `status=AMBIGUOUS`, `reason=TIE_OR_MARGIN`, `has_contradiction_penalty=true`.
- **Abstention explanation:** `No accepted cause: TIE_OR_MARGIN. Status AMBIGUOUS; 3 candidates retained and 3 displayed. Heuristic confidence is not proof. Signal attribution unavailable; see retained limitations.`

| Rank / Candidate | Service | Category | Temporal | Graph | Symptom | Contradiction | Score | Confidence |
|---|---|---|---|---|---|---|---|---|
| Rank 1 (`a8255f7f...`) | `order-service` | `connection_exhaustion` | `[1, 1]` | `[1, 1]` | `[1, 1]` | `[0, 1]` | `100.00` | `1.0000` |
| Rank 3 (`b4fe443f...`) | `order-service` | `cpu_saturation` | `[1, 1]` | `[1, 1]` | `[1, 1]` | `[1, 1]` | `70.00` | `0.7000` |
| Rank 2 (`b6a7f884...`) | `order-service` | `memory_exhaustion` | `[1, 1]` | `[1, 1]` | `[1, 1]` | `[0, 1]` | `100.00` | `1.0000` |

Notice candidate `b4fe443f-1c91-5841-935d-9919672adb5f` (`cpu_saturation` on `order-service`): its active counterevidence (`contradiction=[1, 1]`) deducts `30.00` points (`100.00 -> 70.00`), while ranks 1 and 2 (`connection_exhaustion` and `memory_exhaustion`) tie at `100.00`, forcing `AMBIGUOUS` (`TIE_OR_MARGIN`). Both the uncertainty and contradiction survive verbatim into the human projection (`rca-explanation-human/1.0`) and detached `Phase6RCAHandoff` (6 mandatory limitations):

```text
/abstention_explanation = "No accepted cause: TIE_OR_MARGIN. Status AMBIGUOUS; 3 candidates retained and 3 displayed. Heuristic confidence is not proof. Signal attribution unavailable; see retained limitations."
/hypotheses/0/confidence = "1.0000"
/hypotheses/0/confidence_semantics = "HEURISTIC_UNCALIBRATED"
/hypotheses/0/root_cause = "Hypothesis: connection exhaustion at service fdface04-c1df-5daa-ab47-23debcebb2fd."
/hypotheses/2/confidence = "0.7000"
/hypotheses/2/confidence_semantics = "HEURISTIC_UNCALIBRATED"
/hypotheses/2/explanation = "Heuristic support 70.00/100; uncalibrated confidence 0.7000. Direct evidence 1; counterevidence 1; dependency paths 1. Potential service scope 1; causality unproven. Status AMBIGUOUS; reason TIE_OR_MARGIN. Signal attribution unavailable; see retained references and limitations."
/hypotheses/2/root_cause = "Hypothesis: CPU saturation at service fdface04-c1df-5daa-ab47-23debcebb2fd."
/ranking/method/calibration_status = "NOT_CALIBRATED"
/ranking/method/confidence_method_version = "rca-confidence-score-div-100/1.0"
/ranking/reason = "TIE_OR_MARGIN"
/ranking/status = "AMBIGUOUS"
```

Mandatory Phase 6 limitations (`phase6-rca-handoff/1.0`):
- `Affected services denote POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT.`
- `Confidence is HEURISTIC_UNCALIBRATED (score/100), not calibrated probability.`
- `Outcome is AMBIGUOUS (TIE_OR_MARGIN); unresolved competing candidates remain.`
- `Read-only diagnostic handoff: carries zero tool-execution, approval, or remediation authority.`
- `Signal attribution is unavailable (NO_RETAINED_EVIDENCE_SIGNAL_LINK).`
- `Validation status is EVIDENCE_CHECKED; graph reachability and temporal precedence do not prove causation.`

### 5.2 EX-03B — Insufficient Context Abstention (`RCA-EVAL-ISO-15`, `MISSING_CONTEXT`)

- **Identities:** `analysis_id=0157d17a-8301-537f-b3a9-18b2150fe2ef`, `result_fingerprint=8713e3e761e8f7ffc1d247f9...`, `phase6_handoff_id=ad7886e4-5bd7-579d-85d4-51dab0da35f1`.
- **Outcome:** `status=INSUFFICIENT_CONTEXT`, `reason=MISSING_CONTEXT`, retained evidence items: `0`.
- **Abstention explanation:** `No accepted cause: MISSING_CONTEXT. Status INSUFFICIENT_CONTEXT; 1 candidates retained and 1 displayed. Heuristic confidence is not proof. Signal attribution unavailable; see retained limitations.`
- **Human projection excerpt (`rca-explanation-human/1.0`):**

```text
/abstention_explanation = "No accepted cause: MISSING_CONTEXT. Status INSUFFICIENT_CONTEXT; 1 candidates retained and 1 displayed. Heuristic confidence is not proof. Signal attribution unavailable; see retained limitations."
/hypotheses/0/confidence = "0.3000"
/hypotheses/0/confidence_semantics = "HEURISTIC_UNCALIBRATED"
/hypotheses/0/explanation = "Heuristic support 30.00/100; uncalibrated confidence 0.3000. Direct evidence 0; counterevidence 0; dependency paths 1. Potential service scope 1; causality unproven. Status INSUFFICIENT_CONTEXT; reason MISSING_CONTEXT. Signal attribution unavailable; see retained references and limitations."
/hypotheses/0/root_cause = "Hypothesis: unresolved cause at service fdface04-c1df-5daa-ab47-23debcebb2fd."
/ranking/method/calibration_status = "NOT_CALIBRATED"
/ranking/method/confidence_method_version = "rca-confidence-score-div-100/1.0"
/ranking/reason = "MISSING_CONTEXT"
/ranking/status = "INSUFFICIENT_CONTEXT"
```

- **Detached Phase 6 handoff:** Explicitly carries `Outcome is INSUFFICIENT_CONTEXT (MISSING_CONTEXT); no accepted deterministic root cause.` alongside all 5 baseline/signal-attribution limitations (`6` total). Stripping any mandatory limitation fails `validate_phase6_handoff` with `MISSING_MANDATORY_LIMITATIONS`.

---

## 6. EX-04 — Multiple-Cause Simultaneous Independent Faults (`RCA-EVAL-ISO-23`)

Pinned held-out multi-fault case (`scenario_family=multi-fault`, `fi-eval-iso-multi-cause-01`) where ground truth injects **two simultaneous independent root causes**:
- `inventory-service` (`936fb446-a6f1-5cf9-88d2-65789b6e6eae`) — `memory_exhaustion`
- `payment-service` (`2b8e9c49-61b0-5a53-821d-6193136b1db2`) — `error_rate_spike`

| Rank / Candidate | Service | Category | Temporal | Graph | Symptom | Contradiction | Score | Confidence |
|---|---|---|---|---|---|---|---|---|
| Rank 1 (`8ab97301...`) | `payment-service` | `error_rate_spike` | `[1, 1]` | `[1, 2]` | `[1, 1]` | `[0, 1]` | `85.00` | `0.8500` |
| Rank 2 (`b8b267b7...`) | `inventory-service` | `memory_exhaustion` | `[1, 1]` | `[1, 2]` | `[1, 1]` | `[0, 1]` | `85.00` | `0.8500` |

- **Honest abstention behavior:** Each cause scores `T=1/1 (40) + G=1/2 (15) + S=1/1 (30) - C=0/1 (0) = 85.00` (`confidence=0.8500` `HEURISTIC_UNCALIBRATED`). Rather than fabricating single-cause certainty, Phase 5 emits `status=AMBIGUOUS` (`TIE_OR_MARGIN`) with **both** true causes retained in top-2 (`analysis_id=09d263fd-6daf-5cdb-9062-ea5a441e757f`, `phase6_handoff_id=3a6a3cd3-9ce9-5179-b2ac-2d78465efc90`).
- **Phase 6 handoff limitations (`6`):** `Affected services denote POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT.; Confidence is HEURISTIC_UNCALIBRATED (score/100), not calibrated probability.; Outcome is AMBIGUOUS (TIE_OR_MARGIN); unresolved competing candidates remain.; Read-only diagnostic handoff: carries zero tool-execution, approval, or remediation authority.; Signal attribution is unavailable (NO_RETAINED_EVIDENCE_SIGNAL_LINK).; Validation status is EVIDENCE_CHECKED; graph reachability and temporal precedence do not prove causation.`

---

## 7. EX-05 — Live Four-Infrastructure Persistence, Read Projection, Supersession, Replay & Crash-Restart Recovery

Authenticated directly from **Task 5.14-I1** live integration captures (`fixture_substitutes_used=false`) running against real PostgreSQL `16.15` (Alembic head `20261210_0005`), Neo4j `5.26.30`, Kafka `3.7.0`, VictoriaMetrics `v1.99.0`, and OpenSearch `2.13.0`:

### 7.1 Persisted -> Read (`current` / `revision` / `historical`) -> Phase 6 Handoff Exact Equality and Supersession

- **Incident:** `c4f8443c-8853-5627-aab2-24f406668702` (Kafka consumer group `aegisops-i1-e2e-main-29ab42cf`, history order revisions `[2, 1]`)
- **Revision 1 (superseded):** `analysis_id=518f0d75-461f-5ad2-99b4-68805ace4ef6`, `generation=1`, `status=AMBIGUOUS` (`TIE_OR_MARGIN`), `result_fingerprint=78978925c304a23e4bbb7419...`, superseded by `2cd53d1f-5379-542d-b4d7-38bd778bb7cb` (`NEWER_INCIDENT_REVISION`), `lineage_differences=0`. Exported with explicit opt-in (`allow_superseded=True`) as `phase6_handoff_id=9ce8c382-e90c-5b6f-9145-9044199b3a76` carrying **7** mandatory limitations including:
  - `Historical superseded analysis: superseded by analysis 2cd53d1f-5379-542d-b4d7-38bd778bb7cb (reason NEWER_INCIDENT_REVISION); not current.`
- **Revision 2 (current):** `analysis_id=2cd53d1f-5379-542d-b4d7-38bd778bb7cb`, `generation=2`, `status=AMBIGUOUS` (`TIE_OR_MARGIN`), `result_fingerprint=1177dac29f13386238e8228f...`, `lineage_differences=0`, `phase6_handoff_id=735ec621-0806-5285-903c-cfc259b37b57` (`6` mandatory limitations). Both rev 1 and rev 2 handoffs rebuilt byte-identically and passed `validate_phase6_handoff` against independent pins.

### 7.2 Live Duplicate Delivery Replay, Crash-Restart & Operational Fault Isolation

- **Duplicate delivery replay (`native_i1/04_duplicate_delivery.json`):** Re-delivering current rev 2 (offset 2 vs 1) and late historical rev 1 both returned `RETURNED_RETAINED_RESULT` with `computation_invocations=0`, `context_queries=0`, identical `result_fingerprint`, and unchanged PostgreSQL table row counts (`counts_unchanged=True`).
- **Fresh-process crash-restart (`native_i1/05_fresh_process_crash_restart.json`):** Worker PID `16168` checkpointed live context (`context_fingerprint=3490de52e6c6a5562be3b96d...`) at Kafka offset `4` and terminated with exit `137` before compute/offset commit; a fresh OS worker process recovered cleanly and committed the result with exact fingerprint continuity.
- **Post-result commit-boundary crash recovery (`native_i1/08_post_result_commit_crash_restart.json`):** Worker PID `25648` crashed after durable DB result commit before broker offset settlement (offset `7`); same-group replay preserved byte-identical SHA-256 digests across all 7 RCA tables (`persisted_tables_byte_identical_across_replay=True`) and zero Phase 4 upstream mutation.
- **Operational evidence sink/IPC fault isolation (`native_v1/04`, `05b`, `05`):** Semantic parity held across all 4 replay/sink-fault arms (`True`), non-recoverable read error identity was preserved under sink failure (`True`), and intentional IPC loss (`{'cardinality_status': 'INCOMPLETE', 'ipc_dropped_frames': 1, 'loss_reason': ['IPC_UNAVAILABLE']}`) preserved byte-identical persisted/read/handoff business bytes.

---

## 8. EX-06 — Retained Unsuccessful Examples and Typed Failures

Unsuccessful hypotheses, upstream grouping limitations, and typed failures are retained visibly rather than omitted or laundered:

1. **EX-06A — High-Confidence Wrong Cause Category (`RCA-EVAL-ISO-08` & `RCA-EVAL-UP-08`):** Under `full_topology_rca` (operational change provider disabled), Phase 5 emits `COMPLETE` `error-rate increase` on `order-service` at `confidence=1.0000` (`HEURISTIC_UNCALIBRATED`) whereas ground truth is `bad_deployment_config` (`10/10` measured reps in both Track A and Track B -> `high_confidence_wrong_trials=10`). When optional operational changes are enabled (`full_topology_with_changes`), `bad_deployment_config` surfaces at rank 1 tied (`status=AMBIGUOUS`, `high_confidence_wrong_trials=0`). This is concrete empirical evidence that `score/100` is an uncalibrated heuristic, **not** calibrated probability.
2. **EX-06B — Real Phase 4 False-Split Multi-Incident Fanout (`RCA-EVAL-UP-01`, `case-001.reference.measured.000`):** Upstream Phase 4 emits `5` split incidents for a single `order-service` `cpu_saturation` fault (child 0 `COMPLETE` `order-service`, children 1–4 `INSUFFICIENT_CONTEXT`/non-root) -> parent trial `PARTIAL_FAILURE`, retained in Track B unconditional denominators (`50/130` Top-1 vs Track A `140/220`).
3. **EX-06C — Real Phase 4 Upstream Failure (`RCA-EVAL-UP-15`, `case-015.reference.measured.000`):** Phase 4 terminates `CONTEXT_UNAVAILABLE` (`unknown-observed-service` absent from topology), emitting `0` incidents -> Phase 5 records `UPSTREAM_FAILURE` (`66` trials across methods/reps); Phase 6 handoff is **ineligible** (`ANALYSIS_NOT_FOUND`).
4. **EX-06D — Deterministic Typed Ablation Runtime Failure (`RCA-EVAL-ISO-22`, `ablation_no_contradiction`, `L512-05`):** Component-disabled ablations raise deterministic `SCORING_FAILURE` (`parent_status=RUNTIME_ERROR`, worker exit `2`, `33` trials across 3 ablations); Phase 6 handoff is **ineligible** (`FAILURE_OUTCOME_INELIGIBLE`). All 33 trials stay in unconditional denominators.
5. **EX-06E — Live Typed Input & Readiness Rejections (`native_i1/06_negative_controls.json`):** Poison wire delivery (offset `5`) and uncommitted Phase 4 anchor (offset `6`) both return `outcome=INPUT_REJECTED`, `offset_commit_eligible=false`, `status=STOPPED_UNSETTLED`, `request_delta=0`, `phase4_zero_mutation=True`; cluster mismatch returns `STARTUP_FAILED` (`READINESS_REJECTED`).

---

## 9. Bounded/Redacted Evidence, Read/Query Contracts, and OpenAPI Surface

### 9.1 Live FastAPI OpenAPI Surface (Zero Mounted RCA / Phase 6 HTTP Routes)

- **OpenAPI version:** `3.1.0` (`full_openapi_sha256=20d2aed1757cf8d2bb6b2a65...`)
- **Mounted paths (`4`):** `/health, /ready, /ready/telemetry, /telemetry/metrics`
- **Mounted RCA HTTP routes:** `0` | **Mounted Phase 6 HTTP routes:** `0`
- **Boundary rule:** By approved Task 5.10 design, Phase 5 provides a pure typed service/contract read plane and detached Phase 6 handoff adapter with zero mounted RCA HTTP routes and zero UI implementation.

### 9.2 Versioned Read/Query/Error Contracts and Bounded Limits

All **20** Pydantic v2 JSON Schemas (OpenAPI 3.1.0 compatible) are exported in `outputs/Task_5.14-W1-evidence/06_openapi_and_read_examples.json`. Hard bounds enforced by `app/rca/models.py`, `config.py`, and `read_contracts.py`: `MAX_PHASE6_BYTES=8,388,608`, `MAX_ANALYSIS_BYTES=4,194,304`, `MAX_CONTEXT_BYTES=2,097,152`, `MAX_APPROVED_HOPS=3`, `MAX_APPROVED_CANDIDATES=64`, `MAX_APPROVED_EVIDENCE_ITEMS=256`, `MAX_APPROVED_TOP_K=3`, `MAX_HISTORY_PAGE_SIZE=50`, `MAX_EVIDENCE_PAGE_SIZE=64`, `MAX_CURSOR_ENCODED_BYTES=1024`, `MAX_RCA_TEXT_LENGTH=512`. Untrusted client identity headers (`15` explicit names plus prefix rules such as `x-tenant-id`, `authorization`, `x-forwarded-user`) are rejected pre-SQL with `UNTRUSTED_IDENTITY_SOURCE`.

Canonical validated read/query/authorization/error examples (`06_openapi_and_read_examples.json`):

```json
{
  "AnalysisEvidencePageQuery": {
    "analysis_id": "04244e6c-2c8d-5390-9fb3-59864cb832a8",
    "candidate_id": null,
    "cursor": null,
    "expected_incident_id": "00f3f243-3dcd-5def-a71f-c8974a8a4b64",
    "page_size": 25,
    "role_filter": "ALL",
    "schema_version": "rca-query-evidence/1.0",
    "source_filter": null
  },
  "CurrentIncidentRCAQuery": {
    "evidence_page_size": 25,
    "incident_id": "00f3f243-3dcd-5def-a71f-c8974a8a4b64",
    "include_evidence": true,
    "schema_version": "rca-query-current/1.0"
  },
  "Phase6HandoffExportQuery_ByAnalysis": {
    "allow_superseded": false,
    "analysis_id": "04244e6c-2c8d-5390-9fb3-59864cb832a8",
    "incident_id": null,
    "schema_version": "rca-query-phase6-export/1.0"
  },
  "ReadAuthorizationContext": {
    "allowed_capabilities": [
      "RCA_EXPORT_PHASE6_HANDOFF",
      "RCA_READ_CURRENT",
      "RCA_READ_EVIDENCE",
      "RCA_READ_HISTORY"
    ],
    "authorization_ref": "w1-walkthrough-auth-ref-01",
    "authorized": true,
    "principal_id": "operator-walkthrough-audit",
    "principal_kind": "OPERATOR_CONTROLLED",
    "schema_version": "rca-read-auth/1.0",
    "source_trust_mechanism": "OPERATOR_VALIDATED_RUNTIME",
    "trusted_environment": "evaluation",
    "trusted_tenant_id": "aa84cb75-8b58-50b7-90f4-3d882a3fad7f"
  },
  "ReadErrorEnvelope_UntrustedHeader": {
    "error_code": "UNTRUSTED_IDENTITY_SOURCE",
    "failure_code": "INVALID_HANDOFF",
    "message": "Client-supplied tenant or actor headers are forbidden as identity sources.",
    "reason": "UNTRUSTED_CLIENT_HEADER",
    "recoverable": false,
    "schema_version": "rca-read-error/1.0"
  }
}
```

---

## 10. Reproduction Instructions, Isolation/Cleanup, and Separated Measurement Scopes

### 10.1 Dependencies and Pinned Versions

- **Git baseline:** `e3918543a23014b8853ecff348ad42403fd467db`
- **Python / Poetry environment:** Owner stdlib `3.11.9 (stdlib verifier/harness)`; application venv `aegisops-backend-kervcPng-py3.11 (Python 3.11.9, Pydantic 2.13.0, FastAPI 0.104.1, SQLAlchemy 2.0.49, neo4j 6.4.0)`
- **Live infrastructure authenticated at Task 5.14-I1:** PostgreSQL `16.15 (postgres:16-alpine), Alembic head 20261210_0005`, Neo4j `5.26.30 Community (neo4j:5.26.30-community)`, Kafka `apache/kafka:3.7.0 + ephemeral isolated suite containers`, VictoriaMetrics `v1.99.0`, OpenSearch `2.13.0`.

### 10.2 Read-Only Offline Reproduction (Zero Services Required)

All walkthrough examples reuse authenticated frozen captures; no fresh held-out worker run or unapproved live demonstration command is needed:

```powershell
# 1. Re-run approved E01 stdlib verifier self-test (30/30 numeric oracles; 30 rejection specs explicitly deferred)
python -B aegisops/scripts/verify_phase5_rca_evaluation.py --self-test --oracles aegisops/backend/tests/fixtures/rca_evaluation_oracles.json

# 2. Re-run approved E02_r1 read-only raw-to-processed package verification (19,356 manifest files + 2,640 raw outcomes)
python -B outputs/Task_5.14-E1-evidence/execution_tools_e02_r1/recompute_package.py

# 3. Re-run non-writing W1 receipt, identity, and walkthrough candidate verifier
python -B outputs/Task_5.14-W1-evidence/execution_tools/post_verify.py
```

### 10.3 Live Four-Infrastructure Reproduction & Isolation/Cleanup Protocol

Live persistence, supersession, duplicate replay, crash-restart, and operational fault isolation are reproduced via the approved frozen **A1-R1** `I01`–`I05` command matrix (already executed and independently approved at Task 5.14-I1: **294/294** live integration tests passed, `0` skipped, `0` failed). Each Phase 5 suite provisions isolated per-run PostgreSQL databases and least-privilege roles, ephemeral isolated Kafka broker containers, unique Neo4j namespaces, and run-scoped VictoriaMetrics/OpenSearch identifiers, verifying strict `BEFORE == AFTER` shared-state invariance (`0` leaked DBs/roles/containers/Phase-5 groups/series/docs). Shared pre-existing broker groups and append-only earlier-phase test records are inventoried explicitly, never blanket-swept.

### 10.4 Clearly Separated Measurement Scopes, Targets, and Retained Limitations

| Target / Metric | Declared Scope & Threshold | Current Measured / Qualified Status | Non-Waiver Qualification |
|---|---|---|---|
| `T514-01` / `T512-01` | PRD calibrated RCA confidence `>= 80%` | **`NOT_CALIBRATED_UNMEASURED`** (`sample_count=0`, `fitting_enabled=false`) | Heuristic `score/100` is NOT a calibrated probability (proven by EX-06A `10/10` high-confidence wrong trials). |
| `T514-02` / `T512-02` | PRD blind human explanation quality `> 85/100` | **`UNMEASURED`** (`sample_count=0`) | 100% automated evidence-reference fidelity does NOT substitute for blind human scoring. |
| `T514-03` / `T512-03` | TRD live end-to-end RCA generation `p90 < 45s` | **`UNMEASURED_LIVE_END_TO_END`** | Offline `Task_5.12` compute/assembly timings and live `Task_5.14-I1` integration suite durations (`2442.734s` wall / `2404.530s` summed) are reported strictly in their own scopes. |
| Phase 4 quality proxy | `> 90%` known-pattern exact partition | **`MISSED_NOT_WAIVED`** (`1/8 = 0.125`) | Drives Track B multi-incident fanout (`50/130` vs Track A `140/220` Top-1). |
| Retained registers | Task 5.13 (`11`), Task 5.12 (`7`), npm audit (`37`) | **All retained without waiver** | `prior_target_misses_waived=false`; see `08_targets_and_limitations.json`. |

---

## 11. `AUD-WALKTHROUGH` Verification & Non-Activation Summary

- **Positive checks:** All **6** curated Task 5.12 examples + live **EX-05** (rev 1 & rev 2) + **5** retained unsuccessful/typed-failure examples verified (`all_services_evidence_scores_paths_resolved=true`, `all_13_hypothesis_fields_verified_every_example=true`, `all_phase6_handoffs_byte_identical_to_retained=true`, `upstream_records_unchanged=true`).
- **Fail-closed negative controls (`11/11` PASS):** Invented evidence citation (`RCAExplanationError`), tampered `result_fingerprint` (`STRUCTURAL_DECODE_FAILED`), stripped `HEURISTIC_UNCALIBRATED` limitation even when re-fingerprinted (`MISSING_MANDATORY_LIMITATIONS`), stripped `AMBIGUOUS` limitation even when re-fingerprinted (`MISSING_MANDATORY_LIMITATIONS`), mutated `confidence_semantics` (`STRUCTURAL_DECODE_FAILED`), injected `remediation_action` key (`FORBIDDEN_EXECUTION_AUTHORITY`), Bearer secret in limitation (`UNSAFE_HANDOFF_TEXT`), stale/superseded export without opt-in (`ANALYSIS_SUPERSEDED_OR_STALE`), untrusted `x-tenant-id` header (`UNTRUSTED_IDENTITY_SOURCE`), `TERMINAL_FAILED` export (`FAILURE_OUTCOME_INELIGIBLE`), and independent caller pin mismatch (`PIN_MISMATCH`).
- **Phase 6 non-activation audit:** Scanned `147` backend Python modules -> `0` forbidden Phase 6+ imports (`langgraph`, `langchain`, `pymilvus`, `milvus`, `openai`, `anthropic`, `temporalio`), `0` files in `agents/`, `knowledge/`, `remediation/`, `risk/`, `workflows/`, `0` mounted RCA/Phase 6 HTTP routes, and `0` Incident/RCA frontend UI files (`phase6_activated=false`).

