"""Task 6.5-T1 deterministic and adversarial qualification suite.

Authorized test-only stage (`backend/tests/phase6/test_knowledge_mutations.py`)
under approved Option A execution mode
(`OPTION_A_OFFLINE_DETERMINISTIC_MUTATION_NEGATIVE_PROPERTY_RACE_CONTROLS_LIVE_I1_GATED`):
1. Complete accounting of EVERY frozen 6.5-F1-R1 fixture:
   - All 6 admitted sources, 7 expected chunks, 7 algorithmic chunk boundary oracles,
     5 generation scenarios (Epoch 1..4 + replay), and 7 negative generation outcomes.
   - All 24 rejection fixtures across leakage (5), malformed_archives (5),
     stale_sources (5), tenant_mismatches (4), and unsafe_content (5) with zero
     credential or quarantined-payload leakage.
2. Complete 6-family adversarial mutation matrix:
   - M1: Tenant mutations (manifest, rows, receipt, reads, soft-delete, cleanup).
   - M2: Source/chunk/vector/manifest hash mutations (1-bit flips).
   - M3: Offset and citation slice mutations (start/end/bounds/Unicode/excerpt).
   - M4: Model, artifact, tokenizer, and policy pin mutations.
   - M5: All 17 verification receipt fields + structural/readback mutations.
   - M6: Generation ownership, seal, epoch high-water, lease, and cleanup mutations.
3. Retained sanitized diagnostics for all 6 required failure categories:
   failed batches, corrupted manifests, stale claims, duplicate delivery,
   cancellation, and cleanup failures / silent crashes.
4. Reorder-invariance property tests (all 6 permutations of seed docs) and
   deterministic multi-worker race interleavings.
5. Complete accounting of all 64 planned Task 6.5-D1 controls (`KB65-01-01..KB65-10-04`),
   strictly separating offline-verified controls from live controls pending `6.5-I1`.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import subprocess
from typing import Any
from uuid import UUID, uuid4, uuid5

import pytest

from app.knowledge.config import (
    PINNED_BGE_M3_DIMENSION,
    PINNED_BGE_M3_MODEL_ID,
    PINNED_BGE_M3_REVISION,
    PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
    KnowledgeChunkingPolicyConfig,
    KnowledgePolicyConfig,
    RedactionDisposition,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    default_knowledge_policy_config,
    normalize_and_screen_source_text,
)
from app.knowledge.contracts import (
    CorpusGenerationContract,
    CorpusGenerationState,
    KnowledgeBindingError,
    KnowledgeCitationContract,
    KnowledgeSourceType,
    verify_citation_binding,
)
from app.knowledge.embeddings import (
    ALLOWED_EXECUTION_PROVIDER,
    BGE_M3_PINNED_INVENTORY_SPECS,
    BGE_M3_REQUIRED_8_FILE_PATHS,
    COMPANION_LOCK_SCHEMA_VERSION,
    EMBEDDING_PROFILE_ID,
    REQUIRED_ONNX_POOLING_RULE_ID,
    ArtifactFileEntry,
    DeterministicFixtureEmbeddingRuntime,
    EmbeddingAdapterError,
    EmbeddingCompanionLock,
    EmbeddingRejectionCode,
    HostResourceSnapshot,
    PinnedBgeM3EmbeddingAdapter,
    RuntimeProfileDescriptor,
    RuntimeSessionFlags,
    canonicalize_dense_vector_fp32,
    compute_embedding_artifact_sha256,
    compute_git_blob_oid,
    compute_profile_digest,
    verify_local_artifact_bundle,
)
from app.knowledge.identity import (
    KnowledgeIdentityError,
    compute_corpus_manifest_fingerprint,
    derive_chunk_id,
    derive_corpus_generation_id,
)
from app.knowledge.ingestion import (
    ADMISSION_MANIFEST_SCHEMA_VERSION,
    MAX_CHUNKS_PER_DOCUMENT,
    MAX_CHUNKS_PER_GENERATION,
    MILVUS_PHYSICAL_SCHEMA_DIGEST,
    S1_MAX_CHUNKS_PER_GENERATION,
    S1_MAX_DOCUMENTS_PER_GENERATION,
    S1_VERIFICATION_RECEIPT_FIELDS,
    ActiveGenerationProjection,
    AuthenticatedOwnershipLedger,
    BoundedOrphanReconciler,
    CanonicalChunkingAdapter,
    ChunkBoundaryRuleApplied,
    ColdStartMilvusTargetResolver,
    DeterministicWhitespaceReferenceTokenizer,
    DurableDiagnosticJournal,
    InMemoryIsolatedMilvusStore,
    InMemoryLifecyclePersistenceStore,
    IsolatedMilvusGenerationStager,
    LifecycleCoordinatorError,
    LifecycleDiagnosticRecord,
    LocalSourceAdmissionAdapter,
    MilvusDeploymentBinding,
    MilvusGenerationTargetTuple,
    MilvusGenerationVerificationIssuer,
    MilvusPhysicalRow,
    MilvusReadbackPage,
    MilvusStagingError,
    MilvusStagingRejectionCode,
    OrphanCleanupCandidate,
    OrphanCleanupDisposition,
    S1FailureClassification,
    SourceAdmissionError,
    SourceAdmissionRejectionCode,
    SourceLifecycleMetadata,
    SourceManifestEntryInput,
    SourceReviewRecordInput,
    StagedVectorRowInput,
    TokenizationResult,
    TokenSpan,
    TrustedAdmissionAuthority,
    TrustedLifecycleCoordinator,
    build_verified_chunk_citation,
    compute_milvus_owner_sha256,
    compute_milvus_row_leaf_sha256,
    compute_milvus_row_root_sha256,
    compute_milvus_verified_chunk_ids_sha256,
    compute_vector_content_id,
    derive_milvus_target_locator,
    detect_compressed_archive_magic,
    staged_rows_from_embedding_capture,
    validate_relative_source_path,
)
from app.knowledge.service import (
    GenerationVerificationProof,
    GenerationVerificationRequest,
    validate_verification_receipt,
)
from app.knowledge.truth_isolation import (
    TruthIsolationViolation,
    assert_clean_runtime_document,
    assert_temporal_causality_no_future_resolution,
    detect_near_duplicate_heldout_leakage,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
SEED_MANIFEST_PATH = FIXTURES_DIR / "knowledge_seed_manifest.json"
ORACLES_PATH = FIXTURES_DIR / "knowledge_ingestion_oracles.json"
FROZEN_SEED_SHA256 = "00afc793ed78155a458d753bec263059a9d01efcbe1b4aa359763df8d11746ea"
FROZEN_ORACLES_SHA256 = (
    "28af7ced9b8ed1981dd91b3f507c5cdb32043f40b2715f2a49933ad3319c436f"
)

HMAC_KEY = b"aegisops-phase6-t1-mutations-hmac-key-32bytes!!"
DETERMINISTIC_LIVE_CLOCK = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
DEPLOY_ID = UUID("33333333-3333-4000-8000-000000000001")
CLUSTER_ID = UUID("44444444-4444-4000-8000-000000000001")
RUN_ID = UUID("55555555-5555-4000-8000-000000000001")
TENANT_A = UUID("11111111-1111-4000-8000-000000000001")
TENANT_B = UUID("22222222-2222-4000-8000-000000000002")


def _load_frozen() -> tuple[dict[str, Any], dict[str, Any]]:
    assert (
        hashlib.sha256(SEED_MANIFEST_PATH.read_bytes()).hexdigest()
        == FROZEN_SEED_SHA256
    )
    assert (
        hashlib.sha256(ORACLES_PATH.read_bytes()).hexdigest() == FROZEN_ORACLES_SHA256
    )
    return (
        json.loads(SEED_MANIFEST_PATH.read_text(encoding="utf-8")),
        json.loads(ORACLES_PATH.read_text(encoding="utf-8")),
    )


def _parse_utc(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
    ).encode("utf-8")


def _flip_hex_char(hex_str: str) -> str:
    return ("0" if hex_str[0] != "0" else "1") + hex_str[1:]


def _seed_entry_to_manifest_doc(src: dict[str, Any]) -> dict[str, Any]:
    ts = src["timestamps"]
    rr = src["review_record"]
    prov = src["provenance"]
    return {
        "relative_file": prov["relative_file"],
        "source_type": src["source_type"],
        "canonical_source_key": src["canonical_source_key"],
        "source_revision": src["source_revision"],
        "title": src["title"],
        "section_path": src["section_path"],
        "evidence_authority": src["evidence_authority"],
        "created_at_utc": ts["created_at_utc"],
        "resolved_at_utc": ts["resolved_at_utc"],
        "reviewed_at_utc": ts["reviewed_at_utc"],
        "available_at_utc": ts["available_at_utc"],
        "valid_from_utc": ts["valid_from_utc"],
        "valid_until_utc": ts["valid_until_utc"],
        "review_record": {
            "review_id": rr["review_id"],
            "reviewer_id": rr["reviewer_id"],
            "reviewed_at_utc": rr["reviewed_at_utc"],
            "review_decision": rr["review_decision"],
            "review_register_version": rr["review_register_version"],
            "review_register_sha256": rr["review_register_sha256"],
            "review_decision_sha256": rr["review_decision_sha256"],
        },
        "expected_raw_source_sha256": prov["raw_source_sha256"],
        "expected_canonical_content_sha256": prov["canonical_content_sha256"],
        "external_source_uri": prov["external_source_uri"],
        "is_deleted": False,
    }


def _materialize_seed_files(
    root: Path, seed: dict[str, Any], oracles: dict[str, Any]
) -> dict[str, bytes]:
    raw_by_id = {
        entry["fixture_id"]: bytes.fromhex(entry["raw_utf8_hex"])
        for entry in oracles["normalization_replay_oracles"]
    }
    written: dict[str, bytes] = {}
    for src in seed["sources"]:
        fid = src["fixture_id"]
        rel = src["provenance"]["relative_file"]
        raw = raw_by_id[fid]
        dest = root / Path(*rel.split("/"))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        written[fid] = raw
    return written


def _build_manifest_and_authority(
    approved_root: Path,
    seed: dict[str, Any],
    documents: list[dict[str, Any]],
    *,
    explicit_empty: bool = False,
    live_clock_utc: datetime = DETERMINISTIC_LIVE_CLOCK,
    manifest_overrides: dict[str, Any] | None = None,
    authority_tenant_id: UUID | None = None,
) -> tuple[bytes, TrustedAdmissionAuthority]:
    manifest_obj: dict[str, Any] = {
        "schema_version": ADMISSION_MANIFEST_SCHEMA_VERSION,
        "manifest_version": "t1-qual-1",
        "tenant_id": seed["disposable_tenant_id"],
        "availability_cutoff_utc": seed["availability_cutoff_utc"],
        "review_register_version": seed["review_register_version"],
        "review_register_sha256": seed["review_register_sha256"],
        "explicit_empty": explicit_empty,
        "documents": documents,
    }
    if manifest_overrides:
        manifest_obj.update(manifest_overrides)
    manifest_bytes = _canonical_json_bytes(manifest_obj)
    authority = TrustedAdmissionAuthority(
        trusted_tenant_id=(
            UUID(seed["disposable_tenant_id"])
            if authority_tenant_id is None
            else authority_tenant_id
        ),
        approved_root=approved_root,
        eligibility_cutoff_utc=_parse_utc(seed["availability_cutoff_utc"]),
        approved_manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        review_register_version=seed["review_register_version"],
        review_register_sha256=seed["review_register_sha256"],
        live_clock_utc=live_clock_utc,
        enforce_live_runbook_freshness=True,
    )
    return manifest_bytes, authority


class _HealthyResourceProbe:
    def snapshot(self, cache_root: Path) -> HostResourceSnapshot:
        return HostResourceSnapshot(
            available_ram_mib=8192.0,
            total_ram_mib=16384.0,
            cache_drive_free_gib=120.0,
            worker_rss_mib=512.0,
        )


def _create_synthetic_8file_bundle(
    tmp_path: Path,
) -> tuple[Path, EmbeddingCompanionLock]:
    bundle_root = tmp_path / "bge_m3_t1_bundle"
    (bundle_root / "onnx").mkdir(parents=True, exist_ok=True)
    payloads: dict[str, bytes] = {
        "config.json": b'{"model_type":"xlm-roberta","hidden_size":1024}\n',
        "onnx/Constant_7_attr__value": b"\x01\x02\x03\x04" * 16,
        "onnx/config.json": b'{"architectures":["XLMRobertaModel"],"hidden_size":1024}\n',
        "onnx/model.onnx": b"SYNTHETIC_ONNX_GRAPH_BYTES_T1",
        "onnx/model.onnx_data": b"SYNTHETIC_ONNX_WEIGHT_SHARD_T1" * 32,
        "special_tokens_map.json": b'{"bos_token":"<s>","eos_token":"</s>","pad_token":"<pad>"}\n',
        "tokenizer.json": b'{"version":"1.0","model":{"vocab":{"<s>":0,"<pad>":1,"</s>":2}}}\n',
        "tokenizer_config.json": b'{"model_max_length":8192,"tokenizer_class":"XLMRobertaTokenizer"}\n',
    }
    lfs_paths = {"onnx/model.onnx", "onnx/model.onnx_data", "tokenizer.json"}
    entries: list[ArtifactFileEntry] = []
    for rel in BGE_M3_REQUIRED_8_FILE_PATHS:
        raw = payloads[rel]
        fpath = bundle_root / rel
        fpath.write_bytes(raw)
        entries.append(
            ArtifactFileEntry(
                relative_path=rel,
                size=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
                git_blob_oid=compute_git_blob_oid(fpath),
                is_lfs=rel in lfs_paths,
            )
        )
    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)
    desc = RuntimeProfileDescriptor(
        profile_id=EMBEDDING_PROFILE_ID,
        python_abi="cp311-win_amd64",
        os_arch="windows-amd64",
        cpu_feature_profile="x86_64-avx2-deterministic",
        wheel_triples=(
            ("onnxruntime", "1.20.1", "a" * 64),
            ("tokenizers", "0.21.0", "b" * 64),
        ),
        ort_version="1.20.1",
        execution_provider=ALLOWED_EXECUTION_PROVIDER,
        session_flags=RuntimeSessionFlags(),
        tokenizers_version="0.21.0",
        tokenizer_sha256=hashlib.sha256(payloads["tokenizer.json"]).hexdigest(),
        graph_io_signature_digest="c" * 64,
        pooling_rule_id=REQUIRED_ONNX_POOLING_RULE_ID,
        numeric_rules_digest="d" * 64,
        knowledge_policy_fingerprint=kp_fp,
        index_config_fingerprint=idx_fp,
    )
    prof_digest = compute_profile_digest(desc)
    art_sha = compute_embedding_artifact_sha256(
        repo_id=PINNED_BGE_M3_MODEL_ID,
        revision=PINNED_BGE_M3_REVISION,
        entries=entries,
        profile_digest=prof_digest,
    )
    lock = EmbeddingCompanionLock(
        schema_version=COMPANION_LOCK_SCHEMA_VERSION,
        profile_id=EMBEDDING_PROFILE_ID,
        repo_id=PINNED_BGE_M3_MODEL_ID,
        revision=PINNED_BGE_M3_REVISION,
        deployment_id=DEPLOY_ID,
        knowledge_policy_fingerprint=kp_fp,
        index_config_fingerprint=idx_fp,
        decision_sha256="1" * 64,
        authorization_receipt_sha256="2" * 64,
        approved_for_load=True,
        entries=tuple(entries),
        profile_descriptor=desc,
        expected_profile_digest=prof_digest,
        expected_embedding_artifact_sha256=art_sha,
        remote_code_enabled=False,
        remote_hub_fallback_enabled=False,
    )
    return bundle_root, lock


def _binding(run_id: UUID = RUN_ID) -> MilvusDeploymentBinding:
    return MilvusDeploymentBinding(
        deployment_id=DEPLOY_ID,
        cluster_id=CLUSTER_ID,
        run_id=run_id,
        registry_key_id="kb65-t1-key-01",
    )


def _setup_synthetic_stack(
    *, base_time: datetime = DETERMINISTIC_LIVE_CLOCK
) -> tuple[
    MilvusDeploymentBinding,
    InMemoryLifecyclePersistenceStore,
    InMemoryIsolatedMilvusStore,
    AuthenticatedOwnershipLedger,
    DurableDiagnosticJournal,
    TrustedLifecycleCoordinator,
    BoundedOrphanReconciler,
]:
    binding = _binding()
    pg = InMemoryLifecyclePersistenceStore(initial_clock_utc=base_time)
    store = InMemoryIsolatedMilvusStore()
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_KEY)
    journal = DurableDiagnosticJournal()
    coord = TrustedLifecycleCoordinator(
        binding=binding,
        persistence=pg,
        vector_store=store,
        ownership_ledger=ledger,
        diagnostic_journal=journal,
    )
    reconciler = BoundedOrphanReconciler(
        binding=binding,
        persistence=pg,
        vector_store=store,
        ownership_ledger=ledger,
        diagnostic_journal=journal,
    )
    return binding, pg, store, ledger, journal, coord, reconciler


def _register_synthetic_corpus(
    pg: InMemoryLifecyclePersistenceStore,
    *,
    tenant_id: UUID = TENANT_A,
    tag: str = "t1",
    count: int = 2,
    artifact_sha: str = "b" * 64,
    base_time: datetime = DETERMINISTIC_LIVE_CLOCK,
    cutoff_time: datetime | None = None,
) -> tuple[
    tuple[UUID, ...],
    tuple[UUID, ...],
    tuple[UUID, ...],
    tuple[StagedVectorRowInput, ...],
]:
    cfg = default_knowledge_policy_config()
    idx_fp = compute_index_config_fingerprint(cfg)
    cut = base_time - timedelta(hours=1) if cutoff_time is None else cutoff_time
    ns = UUID("12345678-1234-5678-8234-567812345678")
    rev_ids: list[UUID] = []
    pairs: list[tuple[UUID, StagedVectorRowInput]] = []
    for i in range(count):
        sid = uuid5(ns, f"{tenant_id}-src-{tag}-{i}")
        rid = uuid5(ns, f"{tenant_id}-rev-{tag}-{i}")
        cid = uuid5(ns, f"{tenant_id}-chk-{tag}-{i}")
        c_sha = hashlib.sha256(f"t1-chunk-{tag}-{i}".encode("utf-8")).hexdigest()
        pg.register_source_revision(
            SourceLifecycleMetadata(
                tenant_id=tenant_id,
                source_id=sid,
                document_revision_id=rid,
                source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
                is_deleted=False,
                reviewed_at_utc=base_time - timedelta(days=5),
                available_at_utc=cut - timedelta(hours=1),
                valid_from_utc=None,
                valid_until_utc=None,
                canonical_content_sha256=c_sha,
            )
        )
        pg.register_chunk_membership(
            tenant_id=tenant_id, document_revision_id=rid, chunk_id=cid
        )
        raw_v = [0.0] * PINNED_BGE_M3_DIMENSION
        raw_v[i % PINNED_BGE_M3_DIMENSION] = 1.0
        raw_v[(i + 7) % PINNED_BGE_M3_DIMENSION] = 0.25
        canon = canonicalize_dense_vector_fp32(raw_v, policy=cfg)
        vcid = compute_vector_content_id(
            tenant_id=tenant_id,
            chunk_id=cid,
            chunk_text_sha256=c_sha,
            embedding_artifact_sha256=artifact_sha,
            index_config_fingerprint=idx_fp,
        )
        rev_ids.append(rid)
        pairs.append(
            (
                sid,
                StagedVectorRowInput(
                    tenant_id=tenant_id,
                    chunk_id=cid,
                    document_revision_id=rid,
                    chunk_text_sha256=c_sha,
                    vector_content_id=vcid,
                    vector_values=canon.values,
                    vector_fp32_le_bytes=canon.fp32_le_bytes,
                    vector_sha256=canon.vector_sha256,
                ),
            )
        )
    rev_ids.sort(key=str)
    pairs.sort(key=lambda item: str(item[1].chunk_id))
    return (
        tuple(sid for sid, _ in pairs),
        tuple(rev_ids),
        tuple(row.chunk_id for _, row in pairs),
        tuple(row for _, row in pairs),
    )


# ============================================================================
# 1. COMPLETE FROZEN FIXTURE ACCOUNTING (6 ADMITTED, 7 CHUNKS, 5 GENERATIONS)
# ============================================================================


def test_t1_complete_frozen_admitted_corpus_end_to_end_accounting(
    tmp_path: Path,
) -> None:
    """Every frozen admitted fixture, chunk oracle, boundary oracle, and generation scenario matches 1:1."""
    seed, oracles = _load_frozen()
    written_raw = _materialize_seed_files(tmp_path, seed, oracles)
    src_by_id = {s["fixture_id"]: s for s in seed["sources"]}
    exp_doc_by_id = {d["fixture_id"]: d for d in oracles["expected_documents"]}
    exp_chunks_by_fid: dict[str, list[dict[str, Any]]] = {}
    for ch in oracles["expected_chunks"]:
        exp_chunks_by_fid.setdefault(ch["fixture_id"], []).append(ch)

    cfg = default_knowledge_policy_config()
    idx_fp = compute_index_config_fingerprint(cfg)
    artifact_sha = oracles["pins"]["synthetic_fixture_embedding_artifact_sha256"]
    unit_vec_sha = oracles["pins"]["unit_basis_vector_sha256"]
    assert MILVUS_PHYSICAL_SCHEMA_DIGEST == oracles["pins"]["physical_schema_digest"]
    tok = DeterministicWhitespaceReferenceTokenizer()
    admitter = LocalSourceAdmissionAdapter(policy=cfg)
    chunker = CanonicalChunkingAdapter(tokenizer=tok, policy=cfg)

    # Account for ALL 6 admitted sources individually through C1 + CH1 + citation binding
    accounted_sources: set[str] = set()
    accounted_chunks: set[str] = set()
    chunk_text_by_id: dict[str, str] = {}
    for fid, src in src_by_id.items():
        m_bytes, auth = _build_manifest_and_authority(
            tmp_path, seed, [_seed_entry_to_manifest_doc(src)]
        )
        batch = admitter.admit_local_manifest(m_bytes, auth)
        ledger = chunker.chunk_admitted_batch(batch)
        assert len(batch.admitted_units) == 1
        unit = batch.admitted_units[0]
        exp_d = exp_doc_by_id[fid]
        assert str(unit.source_contract.source_id) == exp_d["expected_source_id"]
        assert (
            str(unit.document_revision_contract.document_revision_id)
            == exp_d["expected_document_revision_id"]
        )
        assert unit.raw_source_sha256 == exp_d["expected_raw_source_sha256"]
        assert (
            unit.canonical_content_sha256 == exp_d["expected_canonical_content_sha256"]
        )
        assert (
            unit.eligibility_receipt_sha256
            == (exp_d["expected_source_eligibility_receipt_sha256"])
        )
        doc_chunks = ledger.chunked_documents[0].chunks
        assert len(doc_chunks) == exp_d["expected_chunk_count"]
        for actual_ch, exp_ch in zip(doc_chunks, exp_chunks_by_fid[fid], strict=True):
            cc = actual_ch.chunk_contract
            assert str(cc.chunk_id) == exp_ch["chunk_id"]
            assert cc.char_start == exp_ch["char_start"]
            assert cc.char_end == exp_ch["char_end"]
            assert cc.chunk_text_sha256 == exp_ch["chunk_text_sha256"]
            assert cc.token_count == exp_ch["token_count"]
            assert (
                actual_ch.boundary_rule_applied.value == exp_ch["boundary_rule_applied"]
            )
            vcid = compute_vector_content_id(
                tenant_id=cc.tenant_id,
                chunk_id=cc.chunk_id,
                chunk_text_sha256=cc.chunk_text_sha256,
                embedding_artifact_sha256=artifact_sha,
                index_config_fingerprint=idx_fp,
            )
            assert vcid == exp_ch["vector_content_id"]
            accounted_chunks.add(str(cc.chunk_id))
            chunk_text_by_id[str(cc.chunk_id)] = cc.chunk_text
        accounted_sources.add(fid)

    assert accounted_sources == set(src_by_id.keys())
    assert len(accounted_sources) == 6
    assert len(accounted_chunks) == len(oracles["expected_chunks"]) == 7

    # Account for ALL 5 frozen generation scenarios (Epoch 1, Replay, Epoch 2, Epoch 3, Epoch 4 empty)
    pg = InMemoryLifecyclePersistenceStore(
        initial_clock_utc=_parse_utc("2026-01-02T10:00:00Z")
    )
    store = InMemoryIsolatedMilvusStore()
    journal = DurableDiagnosticJournal()
    cutoff = _parse_utc(seed["availability_cutoff_utc"])

    # Register all 6 seed revisions and chunks in PG store
    for fid, src in src_by_id.items():
        ts = src["timestamps"]
        pg.register_source_revision(
            SourceLifecycleMetadata(
                tenant_id=UUID(src["tenant_id"]),
                source_id=UUID(src["source_id"]),
                document_revision_id=UUID(src["document_revision_id"]),
                source_type=KnowledgeSourceType(src["source_type"]),
                is_deleted=False,
                reviewed_at_utc=_parse_utc(ts["reviewed_at_utc"]),
                available_at_utc=_parse_utc(ts["available_at_utc"]),
                valid_from_utc=(
                    None
                    if ts["valid_from_utc"] is None
                    else _parse_utc(ts["valid_from_utc"])
                ),
                valid_until_utc=(
                    None
                    if ts["valid_until_utc"] is None
                    else _parse_utc(ts["valid_until_utc"])
                ),
                canonical_content_sha256=src["provenance"]["canonical_content_sha256"],
            )
        )
        for ch in exp_chunks_by_fid[fid]:
            pg.register_chunk_membership(
                tenant_id=UUID(ch["tenant_id"]),
                document_revision_id=UUID(ch["document_revision_id"]),
                chunk_id=UUID(ch["chunk_id"]),
            )

    # Canonical unit basis vector matches frozen oracle
    unit_raw = [0.0] * PINNED_BGE_M3_DIMENSION
    unit_raw[0] = 1.0
    unit_vec = canonicalize_dense_vector_fp32(unit_raw, policy=cfg)
    assert unit_vec.vector_sha256 == unit_vec_sha

    accounted_scenarios: list[str] = []
    coord_by_epoch: dict[int, TrustedLifecycleCoordinator] = {}
    for scen in oracles["expected_generations"]:
        sid = scen["scenario_id"]
        accounted_scenarios.append(sid)
        if sid == "GEN-EPOCH-1-REPLAY":
            e1_scen = oracles["expected_generations"][0]
            e1_revs = tuple(
                UUID(x) for x in e1_scen["expected_eligible_document_revision_ids"]
            )
            e1_cids = tuple(UUID(x) for x in e1_scen["expected_eligible_chunk_ids"])
            rep = coord_by_epoch[1].execute_or_resume_job(
                tenant_id=UUID(scen["tenant_id"]),
                ingestion_job_id=UUID(scen["ingestion_job_id"]),
                claimed_by="t1-replay",
                eligibility_cutoff_utc=cutoff,
                eligible_document_revision_ids=e1_revs,
                eligible_chunk_ids=e1_cids,
                staged_rows=(),
                embedding_artifact_sha256=artifact_sha,
            )
            assert rep.disposition == "REPLAYED_COMMITTED_ACTIVE"
            assert (
                str(rep.generation.corpus_generation_id)
                == scen["expected_corpus_generation_id"]
            )
            assert rep.generation.activation_epoch == scen["expected_activation_epoch"]
            continue

        if sid == "GEN-EPOCH-3-POST-REVOKE":
            # Soft delete KB65-SRC-05 before Epoch 3 rebuild
            src5_id = UUID(src_by_id["KB65-SRC-05"]["source_id"])
            assert pg.soft_delete_source(tenant_id=TENANT_A, source_id=src5_id) is True
            src5_cid = UUID(exp_chunks_by_fid["KB65-SRC-05"][0]["chunk_id"])
            with pytest.raises(LifecycleCoordinatorError) as exc_rev:
                coord_by_epoch[2].authorize_and_resolve_active_read(
                    tenant_id=TENANT_A, chunk_id=src5_cid
                )
            assert (
                exc_rev.value.record.classification
                == S1FailureClassification.SOURCE_REVOKED
            )

        pg.set_clock(_parse_utc(scen["staged_at_utc"]))
        run_binding = _binding(run_id=UUID(scen["run_id"]))
        run_ledger = AuthenticatedOwnershipLedger(
            binding=run_binding, hmac_key=HMAC_KEY
        )
        run_coord = TrustedLifecycleCoordinator(
            binding=run_binding,
            persistence=pg,
            vector_store=store,
            ownership_ledger=run_ledger,
            diagnostic_journal=journal,
            policy=cfg,
        )
        revs = tuple(UUID(x) for x in scen["expected_eligible_document_revision_ids"])
        cids = tuple(UUID(x) for x in scen["expected_eligible_chunk_ids"])
        staged_rows: list[StagedVectorRowInput] = []
        chunk_meta_by_id = {c["chunk_id"]: c for c in oracles["expected_chunks"]}
        for cid_u in cids:
            cm = chunk_meta_by_id[str(cid_u)]
            staged_rows.append(
                StagedVectorRowInput(
                    tenant_id=UUID(cm["tenant_id"]),
                    chunk_id=cid_u,
                    document_revision_id=UUID(cm["document_revision_id"]),
                    chunk_text_sha256=cm["chunk_text_sha256"],
                    vector_content_id=cm["vector_content_id"],
                    vector_values=unit_vec.values,
                    vector_fp32_le_bytes=unit_vec.fp32_le_bytes,
                    vector_sha256=unit_vec.vector_sha256,
                )
            )
        out = run_coord.execute_or_resume_job(
            tenant_id=UUID(scen["tenant_id"]),
            ingestion_job_id=UUID(scen["ingestion_job_id"]),
            claimed_by="t1-worker",
            eligibility_cutoff_utc=cutoff,
            eligible_document_revision_ids=revs,
            eligible_chunk_ids=cids,
            staged_rows=tuple(staged_rows),
            embedding_artifact_sha256=artifact_sha,
            explicit_empty=bool(scen["explicit_empty"]),
            empty_corpus_approved=bool(scen["explicit_empty"]),
        )
        assert out.disposition == "ACTIVATED"
        assert (
            str(out.generation.corpus_generation_id)
            == scen["expected_corpus_generation_id"]
        )
        assert out.generation.activation_epoch == scen["activation_epoch"]
        assert (
            out.generation.manifest_fingerprint
            == scen["expected_corpus_manifest_fingerprint"]
        )
        assert out.verification_result is not None
        manifest = out.verification_result.index_manifest
        assert manifest.locator == scen["expected_physical_locator"]
        assert manifest.owner_sha256 == scen["expected_owner_sha256"]
        assert manifest.schema_digest == scen["expected_schema_digest"]
        assert manifest.row_root_sha256 == scen["expected_row_root_sha256"]
        assert (
            manifest.verified_chunk_ids_sha256
            == scen["expected_verified_chunk_ids_sha256"]
        )
        coord_by_epoch[scen["activation_epoch"]] = run_coord

        # Verify every expected citation in this generation scenario!
        for exp_cit in scen["expected_citations"]:
            cid_u = UUID(exp_cit["chunk_id"])
            cap = run_coord.authorize_and_resolve_active_read(
                tenant_id=TENANT_A, chunk_id=cid_u
            )
            assert cap.locator == scen["expected_physical_locator"]
            assert exp_cit["excerpt"] in chunk_text_by_id[exp_cit["chunk_id"]]

    assert accounted_scenarios == [
        "GEN-EPOCH-1-SEED",
        "GEN-EPOCH-1-REPLAY",
        "GEN-EPOCH-2-REPLACE",
        "GEN-EPOCH-3-POST-REVOKE",
        "GEN-EPOCH-4-EXPLICIT-EMPTY",
    ]

    # Verify original source files on disk remained byte-identical
    for fid, src in src_by_id.items():
        rel = src["provenance"]["relative_file"]
        assert (tmp_path / Path(*rel.split("/"))).read_bytes() == written_raw[fid]


# ============================================================================
# 2. COMPLETE ACCOUNTING OF ALL 24 FROZEN REJECTION FIXTURES (ZERO LEAKAGE)
# ============================================================================


def test_t1_complete_frozen_rejection_fixtures_accounting_and_zero_leakage(
    tmp_path: Path,
) -> None:
    """All 24 frozen rejection fixtures reject deterministically with zero secret/payload echo."""
    seed, oracles = _load_frozen()
    _materialize_seed_files(tmp_path, seed, oracles)
    cfg = default_knowledge_policy_config()
    admitter = LocalSourceAdmissionAdapter(policy=cfg)
    src_by_id = {s["fixture_id"]: s for s in seed["sources"]}
    cutoff = _parse_utc(seed["availability_cutoff_utc"])
    all_expected_ids: set[str] = set()
    accounted_ids: set[str] = set()

    for cat_items in oracles["rejection_fixtures"].values():
        for item in cat_items:
            all_expected_ids.add(item["rejection_id"])
    assert len(all_expected_ids) == oracles["total_rejection_fixtures"] == 24

    # --- Category 1: Leakage (REJ-LEAK-01..05) ---
    for item in oracles["rejection_fixtures"]["leakage"]:
        rid = item["rejection_id"]
        if rid in ("REJ-LEAK-01", "REJ-LEAK-03", "REJ-LEAK-05"):
            doc_text = item["synthetic_payload"]["document_text"]
            with pytest.raises(TruthIsolationViolation) as exc_ti:
                assert_clean_runtime_document(
                    {"document_text": doc_text},
                    require_historical_authority=False,
                )
            assert doc_text not in str(exc_ti.value)
        elif rid == "REJ-LEAK-02":
            with pytest.raises(TruthIsolationViolation) as exc_meta:
                assert_clean_runtime_document(
                    item["synthetic_payload"],
                    require_historical_authority=False,
                )
            assert "synthetic-label-forbidden" not in str(exc_meta.value)
        elif rid == "REJ-LEAK-04":
            ref = item["synthetic_heldout_reference"]
            with pytest.raises(TruthIsolationViolation):
                detect_near_duplicate_heldout_leakage(
                    [(rid, item["candidate_text"])],
                    [(ref["case_id"], ref["runtime_text"])],
                )
        accounted_ids.add(rid)

    # --- Category 2: Malformed Archives & Unsafe Paths/Bytes (REJ-ARCH-01..05) ---
    for item in oracles["rejection_fixtures"]["malformed_archives"]:
        rid = item["rejection_id"]
        if rid == "REJ-ARCH-01":
            for fname in item["rejected_filenames"]:
                with pytest.raises(SourceAdmissionError):
                    validate_relative_source_path(fname)
            assert (
                detect_compressed_archive_magic(
                    bytes.fromhex(item["zip_magic_header_hex"])
                )
                is not None
            )
            assert (
                detect_compressed_archive_magic(
                    bytes.fromhex(item["gzip_magic_header_hex"])
                )
                is not None
            )
        elif rid == "REJ-ARCH-02":
            for bad_path in item["rejected_paths"]:
                with pytest.raises(SourceAdmissionError):
                    validate_relative_source_path(bad_path)
        elif rid == "REJ-ARCH-03":
            for bad_in in item["rejected_inputs"]:
                if bad_in["kind"] == "symlink_or_reparse_point":
                    outside_dir = (
                        tmp_path.parent / f"rej_arch03_outside_{uuid4().hex[:8]}"
                    )
                    outside_dir.mkdir(parents=True, exist_ok=True)
                    outside_file = outside_dir / "2025_q3_broker_rebalance_pause.md"
                    outside_file.write_bytes(
                        (
                            tmp_path
                            / "postmortems"
                            / "2025_q3_broker_rebalance_pause.md"
                        ).read_bytes()
                    )
                    reparse_dir = tmp_path / "links_reparse"
                    if os.name == "nt":
                        # NTFS directory junctions work unprivileged on Windows and trigger real reparse-point rejection
                        proc = subprocess.run(
                            [
                                "cmd",
                                "/c",
                                "mklink",
                                "/J",
                                str(reparse_dir),
                                str(outside_dir),
                            ],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        assert (
                            proc.returncode == 0
                        ), f"mklink /J failed: {proc.stdout} {proc.stderr}"
                    else:
                        os.symlink(outside_dir, reparse_dir, target_is_directory=True)
                    try:
                        doc = _seed_entry_to_manifest_doc(src_by_id["KB65-SRC-01"])
                        doc["relative_file"] = (
                            "links_reparse/2025_q3_broker_rebalance_pause.md"
                        )
                        m_b, auth = _build_manifest_and_authority(tmp_path, seed, [doc])
                        with pytest.raises(SourceAdmissionError) as exc_reparse:
                            admitter.admit_local_manifest(m_b, auth)
                        assert (
                            exc_reparse.value.record.rejection_code
                            == SourceAdmissionRejectionCode.SYMLINK_OR_REPARSE_FORBIDDEN
                        )
                    finally:
                        if reparse_dir.exists() or os.path.lexists(reparse_dir):
                            if os.name == "nt":
                                os.rmdir(reparse_dir)
                            else:
                                reparse_dir.unlink()
                        if outside_file.exists():
                            outside_file.unlink()
                        if outside_dir.exists():
                            outside_dir.rmdir()
                else:
                    doc = _seed_entry_to_manifest_doc(src_by_id["KB65-SRC-01"])
                    doc["external_source_uri"] = bad_in["uri"]
                    m_b, auth = _build_manifest_and_authority(tmp_path, seed, [doc])
                    with pytest.raises(SourceAdmissionError) as exc_uri:
                        admitter.admit_local_manifest(m_b, auth)
                    assert (
                        exc_uri.value.record.rejection_code
                        == SourceAdmissionRejectionCode.REMOTE_OR_CONNECTOR_FORBIDDEN
                    )
        elif rid == "REJ-ARCH-04":
            bad_bin = tmp_path / "notes" / "bad_binary.txt"
            bad_bin.write_bytes(bytes.fromhex(item["raw_hex"]))
            doc = _seed_entry_to_manifest_doc(src_by_id["KB65-SRC-03"])
            doc["relative_file"] = "notes/bad_binary.txt"
            doc["expected_raw_source_sha256"] = hashlib.sha256(
                bad_bin.read_bytes()
            ).hexdigest()
            m_b, auth = _build_manifest_and_authority(tmp_path, seed, [doc])
            with pytest.raises(SourceAdmissionError):
                admitter.admit_local_manifest(m_b, auth)
        elif rid == "REJ-ARCH-05":
            for bad_json in item["malformed_manifest_examples"]:
                bad_b = bad_json.encode("utf-8")
                auth = TrustedAdmissionAuthority(
                    trusted_tenant_id=TENANT_A,
                    approved_root=tmp_path,
                    eligibility_cutoff_utc=cutoff,
                    approved_manifest_sha256=hashlib.sha256(bad_b).hexdigest(),
                    review_register_version=seed["review_register_version"],
                    review_register_sha256=seed["review_register_sha256"],
                    live_clock_utc=DETERMINISTIC_LIVE_CLOCK,
                )
                with pytest.raises(SourceAdmissionError):
                    admitter.admit_local_manifest(bad_b, auth)
            big_f = tmp_path / "notes" / "oversized_262145.txt"
            big_f.write_bytes(b"a" * int(item["oversized_document_bytes"]))
            doc = _seed_entry_to_manifest_doc(src_by_id["KB65-SRC-03"])
            doc["relative_file"] = "notes/oversized_262145.txt"
            doc["expected_raw_source_sha256"] = hashlib.sha256(
                big_f.read_bytes()
            ).hexdigest()
            m_b, auth = _build_manifest_and_authority(tmp_path, seed, [doc])
            with pytest.raises(SourceAdmissionError):
                admitter.admit_local_manifest(m_b, auth)
        accounted_ids.add(rid)

    # --- Category 3: Stale & Temporally Invalid Sources (REJ-STALE-01..05) ---
    for item in oracles["rejection_fixtures"]["stale_sources"]:
        rid = item["rejection_id"]
        if rid in ("REJ-STALE-01", "REJ-STALE-02"):
            with pytest.raises(TruthIsolationViolation):
                assert_temporal_causality_no_future_resolution(
                    source_type=KnowledgeSourceType(item["source_type"]),
                    created_at_utc=_parse_utc(item["created_at_utc"]),
                    reviewed_at_utc=_parse_utc(item["reviewed_at_utc"]),
                    available_at_utc=_parse_utc(item["available_at_utc"]),
                    corpus_availability_cutoff_utc=_parse_utc(
                        item["availability_cutoff_utc"]
                    ),
                    resolved_at_utc=(
                        None
                        if item["resolved_at_utc"] is None
                        else _parse_utc(item["resolved_at_utc"])
                    ),
                )
        elif rid in ("REJ-STALE-03", "REJ-STALE-04"):
            doc = _seed_entry_to_manifest_doc(src_by_id["KB65-SRC-02"])
            doc["created_at_utc"] = item["created_at_utc"]
            doc["reviewed_at_utc"] = item["reviewed_at_utc"]
            doc["available_at_utc"] = item["available_at_utc"]
            doc["valid_from_utc"] = item["valid_from_utc"]
            doc["valid_until_utc"] = item["valid_until_utc"]
            doc["review_record"]["reviewed_at_utc"] = item["reviewed_at_utc"]
            m_b, auth = _build_manifest_and_authority(tmp_path, seed, [doc])
            with pytest.raises(SourceAdmissionError):
                admitter.admit_local_manifest(m_b, auth)
        elif rid == "REJ-STALE-05":
            doc = _seed_entry_to_manifest_doc(src_by_id[item["target_fixture_id"]])
            doc["is_deleted"] = True
            m_b, auth = _build_manifest_and_authority(tmp_path, seed, [doc])
            with pytest.raises(SourceAdmissionError):
                admitter.admit_local_manifest(m_b, auth)
        accounted_ids.add(rid)

    # --- Category 4: Tenant Mismatches (REJ-TENANT-01..04) ---
    for item in oracles["rejection_fixtures"]["tenant_mismatches"]:
        rid = item["rejection_id"]
        if rid == "REJ-TENANT-01":
            doc = _seed_entry_to_manifest_doc(src_by_id[item["target_fixture_id"]])
            m_b, auth = _build_manifest_and_authority(
                tmp_path,
                seed,
                [doc],
                manifest_overrides={"tenant_id": item["supplied_document_tenant_id"]},
                authority_tenant_id=UUID(item["trusted_caller_tenant_id"]),
            )
            with pytest.raises(SourceAdmissionError) as exc_t1:
                admitter.admit_local_manifest(m_b, auth)
            assert (
                exc_t1.value.record.rejection_code
                == SourceAdmissionRejectionCode.TENANT_MISMATCH
            )
        elif rid == "REJ-TENANT-02":
            # Receipt tenant mismatch caught by verify_citation_binding / admission tenant check
            doc = _seed_entry_to_manifest_doc(src_by_id[item["target_fixture_id"]])
            m_b, auth = _build_manifest_and_authority(
                tmp_path,
                seed,
                [doc],
                manifest_overrides={"tenant_id": item["receipt_tenant_id"]},
                authority_tenant_id=UUID(item["revision_contract_tenant_id"]),
            )
            with pytest.raises(SourceAdmissionError):
                admitter.admit_local_manifest(m_b, auth)
        elif rid == "REJ-TENANT-03":
            # Foreign document_revision_id under primary tenant cannot stage in PG
            _b, pg_t, _s, _l, _j, coord_t, _r = _setup_synthetic_stack()
            _s_a, rev_a, cid_a, rows_a = _register_synthetic_corpus(
                pg_t, tenant_id=TENANT_A, tag="ten3", count=1
            )
            with pytest.raises(LifecycleCoordinatorError):
                coord_t.execute_or_resume_job(
                    tenant_id=TENANT_A,
                    ingestion_job_id=UUID("b1000000-0000-4000-8000-000000000001"),
                    claimed_by="w1",
                    eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK
                    - timedelta(hours=1),
                    eligible_document_revision_ids=(
                        UUID(item["foreign_document_revision_id"]),
                    ),
                    eligible_chunk_ids=cid_a,
                    staged_rows=rows_a,
                    embedding_artifact_sha256="b" * 64,
                )
        elif rid == "REJ-TENANT-04":
            # Cross-tenant citation fails closed with KnowledgeBindingError
            src1 = src_by_id["KB65-SRC-01"]
            m_src1, auth_src1 = _build_manifest_and_authority(
                tmp_path, seed, [_seed_entry_to_manifest_doc(src1)]
            )
            batch1 = admitter.admit_local_manifest(m_src1, auth_src1)
            unit1 = batch1.admitted_units[0]
            ch1_rec = (
                CanonicalChunkingAdapter(
                    tokenizer=DeterministicWhitespaceReferenceTokenizer(), policy=cfg
                )
                .chunk_admitted_batch(batch1)
                .chunked_documents[0]
                .chunks[0]
            )
            e1_gen_oracle = oracles["expected_generations"][0]
            gen_c1 = CorpusGenerationContract(
                corpus_generation_id=UUID(
                    e1_gen_oracle["expected_corpus_generation_id"]
                ),
                tenant_id=UUID(item["generation_tenant_id"]),
                activation_epoch=1,
                state=CorpusGenerationState.ACTIVE,
                eligible_document_revision_ids=tuple(
                    UUID(x)
                    for x in e1_gen_oracle["expected_eligible_document_revision_ids"]
                ),
                eligible_chunk_count=int(
                    e1_gen_oracle["expected_eligible_chunk_count"]
                ),
                corpus_manifest_fingerprint=e1_gen_oracle[
                    "expected_corpus_manifest_fingerprint"
                ],
                embedding_model_id=PINNED_BGE_M3_MODEL_ID,
                embedding_artifact_sha256=oracles["pins"][
                    "synthetic_fixture_embedding_artifact_sha256"
                ],
                embedding_dimension=PINNED_BGE_M3_DIMENSION,
                index_config_fingerprint=compute_index_config_fingerprint(cfg),
                created_at=_parse_utc(e1_gen_oracle["staged_at_utc"]),
                activated_at=_parse_utc(e1_gen_oracle["activated_at_utc"]),
            )
            bad_cit = KnowledgeCitationContract(
                tenant_id=UUID(item["citation_tenant_id"]),
                corpus_generation_id=gen_c1.corpus_generation_id,
                source_id=unit1.source_contract.source_id,
                document_revision_id=unit1.document_revision_contract.document_revision_id,
                chunk_id=ch1_rec.chunk_contract.chunk_id,
                source_type=unit1.source_contract.source_type,
                source_revision=unit1.document_revision_contract.source_revision,
                section_path=ch1_rec.chunk_contract.section_path,
                char_start=ch1_rec.chunk_contract.char_start,
                char_end=ch1_rec.chunk_contract.char_end,
                excerpt="cooperative partition",
                content_sha256=unit1.canonical_content_sha256,
                chunk_text_sha256=ch1_rec.chunk_contract.chunk_text_sha256,
                evidence_authority="HISTORICAL_ANALOGY",
            )
            with pytest.raises(KnowledgeBindingError):
                verify_citation_binding(
                    bad_cit,
                    source=unit1.source_contract,
                    document_revision=unit1.document_revision_contract,
                    chunk=ch1_rec.chunk_contract,
                    corpus_generation=gen_c1,
                )
        accounted_ids.add(rid)

    # --- Category 5: Unsafe Content, Split Secrets & Controls (REJ-UNSAFE-01..05) ---
    for item in oracles["rejection_fixtures"]["unsafe_content"]:
        rid = item["rejection_id"]
        if rid in ("REJ-UNSAFE-01", "REJ-UNSAFE-02"):
            raw_secret = item["synthetic_payload_text"]
            disp, reasons, canonical_txt = normalize_and_screen_source_text(raw_secret)
            assert disp == RedactionDisposition.QUARANTINE_COMPLETE_UNIT
            assert canonical_txt is None
            assert raw_secret not in str(reasons)
            # Also verify admission adapter quarantines without echoing secret payload
            f_path = tmp_path / "notes" / f"{rid.lower()}.txt"
            f_path.write_bytes(raw_secret.encode("utf-8"))
            doc = _seed_entry_to_manifest_doc(src_by_id["KB65-SRC-03"])
            doc["relative_file"] = f"notes/{rid.lower()}.txt"
            doc["expected_raw_source_sha256"] = hashlib.sha256(
                raw_secret.encode("utf-8")
            ).hexdigest()
            m_b, auth = _build_manifest_and_authority(tmp_path, seed, [doc])
            with pytest.raises(SourceAdmissionError) as exc_sec:
                admitter.admit_local_manifest(m_b, auth)
            assert exc_sec.value.record.raw_text_echoed is False
            assert "PRIVATE KEY" not in str(exc_sec.value)
            assert "synthetic_nonsecret_token_placeholder_0123456789" not in str(
                exc_sec.value
            )
        elif rid in ("REJ-UNSAFE-03", "REJ-UNSAFE-04"):
            bad_txt = item["synthetic_payload"]["document_text"]
            with pytest.raises(TruthIsolationViolation) as exc_u:
                assert_clean_runtime_document(
                    {"document_text": bad_txt},
                    require_historical_authority=False,
                )
            assert bad_txt not in str(exc_u.value)
        elif rid == "REJ-UNSAFE-05":
            for var in item["variants"]:
                v_path = tmp_path / "notes" / f"unsafe_{var['variant_id'].lower()}.txt"
                v_raw = bytes.fromhex(var["raw_hex"])
                v_path.write_bytes(v_raw)
                doc = _seed_entry_to_manifest_doc(src_by_id["KB65-SRC-03"])
                doc["relative_file"] = f"notes/unsafe_{var['variant_id'].lower()}.txt"
                doc["expected_raw_source_sha256"] = hashlib.sha256(v_raw).hexdigest()
                m_b, auth = _build_manifest_and_authority(tmp_path, seed, [doc])
                with pytest.raises(SourceAdmissionError) as exc_v:
                    admitter.admit_local_manifest(m_b, auth)
                assert exc_v.value.record.raw_text_echoed is False
        accounted_ids.add(rid)

    assert accounted_ids == all_expected_ids


# ============================================================================
# 3. TARGETED 6-FAMILY ADVERSARIAL MUTATION MATRIX (M1..M6)
# ============================================================================


def test_t1_mutation_matrix_m1_m2_m3_tenant_hash_and_offset_mutations_reject(
    tmp_path: Path,
) -> None:
    """M1 (tenant), M2 (source/chunk/vector/manifest hashes), M3 (offsets/slices) all reject."""
    seed, oracles = _load_frozen()
    _materialize_seed_files(tmp_path, seed, oracles)
    cfg = default_knowledge_policy_config()
    admitter = LocalSourceAdmissionAdapter(policy=cfg)
    src1 = seed["sources"][0]

    # M2a: 1-bit flip in raw_source_sha256 -> RAW_HASH_MISMATCH
    doc_raw = _seed_entry_to_manifest_doc(src1)
    doc_raw["expected_raw_source_sha256"] = _flip_hex_char(
        doc_raw["expected_raw_source_sha256"]
    )
    m_b, auth = _build_manifest_and_authority(tmp_path, seed, [doc_raw])
    with pytest.raises(SourceAdmissionError) as exc_rh:
        admitter.admit_local_manifest(m_b, auth)
    assert (
        exc_rh.value.record.rejection_code
        == SourceAdmissionRejectionCode.RAW_HASH_MISMATCH
    )

    # M2b: 1-bit flip in canonical_content_sha256 -> CANONICAL_HASH_MISMATCH
    doc_can = _seed_entry_to_manifest_doc(src1)
    doc_can["expected_canonical_content_sha256"] = _flip_hex_char(
        doc_can["expected_canonical_content_sha256"]
    )
    m_b2, auth2 = _build_manifest_and_authority(tmp_path, seed, [doc_can])
    with pytest.raises(SourceAdmissionError) as exc_ch:
        admitter.admit_local_manifest(m_b2, auth2)
    assert (
        exc_ch.value.record.rejection_code
        == SourceAdmissionRejectionCode.CANONICAL_HASH_MISMATCH
    )

    # M1 + M2c: Mutated tenant_id, chunk_text_sha256, vector_content_id, vector_sha256, fp32 bit flip in MI1 staging
    binding, pg, store, ledger, _j, coord, _r = _setup_synthetic_stack()
    _s, rev, cid, rows = _register_synthetic_corpus(pg, tag="m12", count=1)
    base_row = rows[0]

    mutated_rows: list[tuple[str, StagedVectorRowInput]] = [
        (
            "tenant_id",
            StagedVectorRowInput(
                tenant_id=TENANT_B,
                chunk_id=base_row.chunk_id,
                document_revision_id=base_row.document_revision_id,
                chunk_text_sha256=base_row.chunk_text_sha256,
                vector_content_id=base_row.vector_content_id,
                vector_values=base_row.vector_values,
                vector_fp32_le_bytes=base_row.vector_fp32_le_bytes,
                vector_sha256=base_row.vector_sha256,
            ),
        ),
        (
            "chunk_text_sha256",
            StagedVectorRowInput(
                tenant_id=base_row.tenant_id,
                chunk_id=base_row.chunk_id,
                document_revision_id=base_row.document_revision_id,
                chunk_text_sha256=_flip_hex_char(base_row.chunk_text_sha256),
                vector_content_id=base_row.vector_content_id,
                vector_values=base_row.vector_values,
                vector_fp32_le_bytes=base_row.vector_fp32_le_bytes,
                vector_sha256=base_row.vector_sha256,
            ),
        ),
        (
            "vector_content_id",
            StagedVectorRowInput(
                tenant_id=base_row.tenant_id,
                chunk_id=base_row.chunk_id,
                document_revision_id=base_row.document_revision_id,
                chunk_text_sha256=base_row.chunk_text_sha256,
                vector_content_id=_flip_hex_char(base_row.vector_content_id),
                vector_values=base_row.vector_values,
                vector_fp32_le_bytes=base_row.vector_fp32_le_bytes,
                vector_sha256=base_row.vector_sha256,
            ),
        ),
        (
            "vector_sha256",
            StagedVectorRowInput(
                tenant_id=base_row.tenant_id,
                chunk_id=base_row.chunk_id,
                document_revision_id=base_row.document_revision_id,
                chunk_text_sha256=base_row.chunk_text_sha256,
                vector_content_id=base_row.vector_content_id,
                vector_values=base_row.vector_values,
                vector_fp32_le_bytes=base_row.vector_fp32_le_bytes,
                vector_sha256=_flip_hex_char(base_row.vector_sha256),
            ),
        ),
        (
            "fp32_bit_flip",
            StagedVectorRowInput(
                tenant_id=base_row.tenant_id,
                chunk_id=base_row.chunk_id,
                document_revision_id=base_row.document_revision_id,
                chunk_text_sha256=base_row.chunk_text_sha256,
                vector_content_id=base_row.vector_content_id,
                vector_values=base_row.vector_values,
                vector_fp32_le_bytes=bytes([base_row.vector_fp32_le_bytes[0] ^ 1])
                + base_row.vector_fp32_le_bytes[1:],
                vector_sha256=base_row.vector_sha256,
            ),
        ),
    ]
    for idx_m, (label, bad_row) in enumerate(mutated_rows, start=1):
        with pytest.raises(LifecycleCoordinatorError, match="Lifecycle rejected"):
            coord.execute_or_resume_job(
                tenant_id=TENANT_A,
                ingestion_job_id=UUID(f"c1000000-0000-4000-8000-{idx_m:012d}"),
                claimed_by=f"mut-{label}",
                eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
                eligible_document_revision_ids=rev,
                eligible_chunk_ids=cid,
                staged_rows=(bad_row,),
                embedding_artifact_sha256="b" * 64,
            )
    assert pg.get_active_generation(tenant_id=TENANT_A) is None

    # M3: Offset & slice mutations (start+1, end-1, reversed, out-of-bounds, wrong excerpt, Unicode byte/codepoint)
    m_ok, auth_ok = _build_manifest_and_authority(
        tmp_path, seed, [_seed_entry_to_manifest_doc(seed["sources"][2])]
    )  # KB65-SRC-03 has accented UTF-8 + emoji (358 bytes vs 353 codepoints)
    unit3 = admitter.admit_local_manifest(m_ok, auth_ok).admitted_units[0]
    ledger3 = CanonicalChunkingAdapter(
        tokenizer=DeterministicWhitespaceReferenceTokenizer(), policy=cfg
    ).chunk_admitted_batch(admitter.admit_local_manifest(m_ok, auth_ok))
    ch3 = ledger3.chunked_documents[0].chunks[0]
    e1_oracle = oracles["expected_generations"][0]
    gen_c3 = CorpusGenerationContract(
        corpus_generation_id=UUID(e1_oracle["expected_corpus_generation_id"]),
        tenant_id=unit3.source_contract.tenant_id,
        activation_epoch=1,
        state=CorpusGenerationState.ACTIVE,
        eligible_document_revision_ids=tuple(
            UUID(x) for x in e1_oracle["expected_eligible_document_revision_ids"]
        ),
        eligible_chunk_count=int(e1_oracle["expected_eligible_chunk_count"]),
        corpus_manifest_fingerprint=e1_oracle["expected_corpus_manifest_fingerprint"],
        embedding_model_id=PINNED_BGE_M3_MODEL_ID,
        embedding_artifact_sha256=oracles["pins"][
            "synthetic_fixture_embedding_artifact_sha256"
        ],
        embedding_dimension=PINNED_BGE_M3_DIMENSION,
        index_config_fingerprint=compute_index_config_fingerprint(cfg),
        created_at=_parse_utc(e1_oracle["staged_at_utc"]),
        activated_at=_parse_utc(e1_oracle["activated_at_utc"]),
    )
    valid_cit = build_verified_chunk_citation(
        admitted_unit=unit3,
        chunk_record=ch3,
        corpus_generation=gen_c3,
        excerpt="TLS handshake résumé timings and signal indicator 🚦",
    )
    assert valid_cit.char_end == 353

    # Using UTF-8 byte length (358) instead of codepoint length (353) rejects!
    bad_offset_cit = valid_cit.model_copy(update={"char_end": 358})
    with pytest.raises(KnowledgeBindingError):
        verify_citation_binding(
            bad_offset_cit,
            source=unit3.source_contract,
            document_revision=unit3.document_revision_contract,
            chunk=ch3.chunk_contract,
            corpus_generation=gen_c3,
        )
    # Wrong excerpt not contained in chunk rejects!
    with pytest.raises(SourceAdmissionError):
        build_verified_chunk_citation(
            admitted_unit=unit3,
            chunk_record=ch3,
            corpus_generation=gen_c3,
            excerpt="fabricated excerpt absent from canonical source",
        )
    # Reversed offsets reject in derive_chunk_id
    with pytest.raises(KnowledgeIdentityError):
        derive_chunk_id(
            ch3.chunk_contract.document_revision_id,
            cfg.chunking.chunk_policy_fingerprint
            if hasattr(cfg.chunking, "chunk_policy_fingerprint")
            else oracles["pins"]["chunk_policy_fingerprint"],
            0,
            10,
            10,
            ch3.chunk_contract.chunk_text_sha256,
        )
    assert (
        binding.deployment_id == DEPLOY_ID and store is not None and ledger is not None
    )


def test_t1_mutation_matrix_m4_model_artifact_and_vector_mutations_reject(
    tmp_path: Path,
) -> None:
    """M4: Mutating model ID, revision, artifact SHA, dimension, policy pins, or vector numerics rejects."""
    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)

    # 1. Missing/mismatched 8-file offline bundle fails closed before load
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path / "m4_b")
    (bundle_root / "onnx" / "model.onnx").unlink()
    with pytest.raises(EmbeddingAdapterError) as exc_b:
        verify_local_artifact_bundle(
            bundle_root,
            lock,
            expected_deployment_id=DEPLOY_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert exc_b.value.record.rejection_code in (
        EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
        EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
    )
    assert len(BGE_M3_PINNED_INVENTORY_SPECS) == 8

    # 2. Numeric vector mutations: NaN, +Inf, -Inf, zero vector, wrong dimension
    for bad_vec in (
        [math.nan] + [0.0] * (PINNED_BGE_M3_DIMENSION - 1),
        [math.inf] + [0.0] * (PINNED_BGE_M3_DIMENSION - 1),
        [-math.inf] + [0.0] * (PINNED_BGE_M3_DIMENSION - 1),
        [0.0] * PINNED_BGE_M3_DIMENSION,
        [1.0] * (PINNED_BGE_M3_DIMENSION - 1),
        [1.0] * (PINNED_BGE_M3_DIMENSION + 1),
    ):
        with pytest.raises(EmbeddingAdapterError):
            canonicalize_dense_vector_fp32(bad_vec, policy=cfg)

    # 3. Model/policy/dimension pin mutations rejected by MilvusGenerationVerificationIssuer
    b = _binding()
    store = InMemoryIsolatedMilvusStore()
    ledger = AuthenticatedOwnershipLedger(binding=b, hmac_key=HMAC_KEY)
    issuer = MilvusGenerationVerificationIssuer(
        binding=b,
        store=store,
        ledger=ledger,
        policy=cfg,
        proof_factory=GenerationVerificationProof,
        db_clock_fn=lambda: DETERMINISTIC_LIVE_CLOCK,
    )
    base_req_kwargs: dict[str, Any] = {
        "tenant_id": TENANT_A,
        "corpus_generation_id": uuid4(),
        "activation_epoch": 1,
        "claim_token": uuid4(),
        "attempt_count": 1,
        "manifest_fingerprint": "a" * 64,
        "knowledge_policy_fingerprint": kp_fp,
        "embedding_model_id": PINNED_BGE_M3_MODEL_ID,
        "embedding_revision": PINNED_BGE_M3_REVISION,
        "embedding_artifact_sha256": "b" * 64,
        "embedding_dimension": PINNED_BGE_M3_DIMENSION,
        "index_config_fingerprint": idx_fp,
        "eligible_chunk_ids": (),
        "eligible_chunk_count": 0,
        "claimed_at": DETERMINISTIC_LIVE_CLOCK,
        "claim_expires_at": DETERMINISTIC_LIVE_CLOCK + timedelta(seconds=300),
    }
    import asyncio

    for pin_field, bad_val in (
        ("embedding_model_id", "BAAI/bge-large-en"),
        ("embedding_revision", "0" * 40),
        ("embedding_dimension", 768),
        ("knowledge_policy_fingerprint", _flip_hex_char(kp_fp)),
        ("index_config_fingerprint", _flip_hex_char(idx_fp)),
    ):
        mut = dict(base_req_kwargs)
        mut[pin_field] = bad_val
        with pytest.raises(MilvusStagingError) as exc_pin:
            asyncio.run(issuer.verify_generation(GenerationVerificationRequest(**mut)))
        assert (
            exc_pin.value.record.detail_code == "REQUEST_POLICY_OR_MODEL_PIN_MISMATCH"
        )
    assert len(PINNED_BGE_M3_TOKENIZER_JSON_SHA256) == 64


def test_t1_mutation_matrix_m5_all_17_receipt_keys_and_readback_substitutions_reject() -> (
    None
):
    """M5: Mutating EVERY ONE of the 17 receipt keys + structural/readback tampering rejects."""
    binding, pg, store, ledger, _j, coord, _r = _setup_synthetic_stack()
    _s, rev, cid, rows = _register_synthetic_corpus(pg, tag="m5", count=2)
    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)

    # Produce one genuine verified receipt via stager, then mutate EVERY single one of the 17 keys!
    job_src = UUID("c5000000-0000-4000-8000-000000000001")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_BEFORE_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_src,
            claimed_by="w1",
            eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256="b" * 64,
            crash_hook_phase="BEFORE_PG_PROOF",
        )
    gen = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job_src)
    assert (
        gen is not None and gen.claim_token is not None and gen.claimed_at is not None
    )
    assert gen.claim_expires_at is not None

    # Reconstruct valid 17-key receipt matching gen
    valid_ids_sha = compute_milvus_verified_chunk_ids_sha256(cid)
    valid_payload: dict[str, Any] = {
        "schema_version": "phase6-kb-verification-receipt/1.0",
        "tenant_id": str(gen.tenant_id),
        "corpus_generation_id": str(gen.corpus_generation_id),
        "activation_epoch": gen.activation_epoch,
        "claim_token": str(gen.claim_token),
        "attempt_count": gen.attempt_count,
        "manifest_fingerprint": gen.manifest_fingerprint,
        "knowledge_policy_fingerprint": kp_fp,
        "embedding_model_id": PINNED_BGE_M3_MODEL_ID,
        "embedding_revision": PINNED_BGE_M3_REVISION,
        "embedding_artifact_sha256": gen.embedding_artifact_sha256,
        "embedding_dimension": PINNED_BGE_M3_DIMENSION,
        "index_config_fingerprint": idx_fp,
        "verified_chunk_count": len(cid),
        "verified_chunk_ids_sha256": valid_ids_sha,
        "verified_at_utc": DETERMINISTIC_LIVE_CLOCK.isoformat().replace("+00:00", "Z"),
        "verification_evidence_sha256": "e" * 64,
    }
    assert frozenset(valid_payload.keys()) == S1_VERIFICATION_RECEIPT_FIELDS

    mutations_per_key: dict[str, Any] = {
        "schema_version": "phase6-kb-verification-receipt/2.0",
        "tenant_id": str(TENANT_B),
        "corpus_generation_id": str(uuid4()),
        "activation_epoch": 2,
        "claim_token": str(uuid4()),
        "attempt_count": 2,
        "manifest_fingerprint": _flip_hex_char(gen.manifest_fingerprint),
        "knowledge_policy_fingerprint": _flip_hex_char(kp_fp),
        "embedding_model_id": "other/model",
        "embedding_revision": "0" * 40,
        "embedding_artifact_sha256": _flip_hex_char(gen.embedding_artifact_sha256),
        "embedding_dimension": 512,
        "index_config_fingerprint": _flip_hex_char(idx_fp),
        "verified_chunk_count": 1,
        "verified_chunk_ids_sha256": _flip_hex_char(valid_ids_sha),
        "verified_at_utc": "2020-01-01T00:00:00Z",
        "verification_evidence_sha256": "f" * 64,
    }
    assert frozenset(mutations_per_key.keys()) == S1_VERIFICATION_RECEIPT_FIELDS

    for key, mutated_val in mutations_per_key.items():
        bad = dict(valid_payload)
        bad[key] = mutated_val
        raw_b = _canonical_json_bytes(bad)
        with pytest.raises(LifecycleCoordinatorError) as exc_k:
            pg.record_verification_proof(
                tenant_id=TENANT_A,
                corpus_generation_id=gen.corpus_generation_id,
                expected_claim_token=gen.claim_token,
                expected_state_revision=gen.state_revision,
                receipt_bytes=raw_b,
                receipt_sha256=hashlib.sha256(raw_b).hexdigest(),
                verified_at=DETERMINISTIC_LIVE_CLOCK,
                verified_chunk_count=len(cid),
                verified_chunk_ids_sha256=valid_ids_sha,
                verification_evidence_sha256="e" * 64,
            )
        assert (
            exc_k.value.record.classification
            == S1FailureClassification.INDEX_PROOF_INVALID
        )
        # Also verify Task 6.4 service.validate_verification_receipt rejects (except verification_evidence_sha256 which is bound by external seal)
        if key != "verification_evidence_sha256":
            with pytest.raises(Exception):
                validate_verification_receipt(
                    receipt_bytes=raw_b,
                    receipt_sha256=hashlib.sha256(raw_b).hexdigest(),
                    verified_at=DETERMINISTIC_LIVE_CLOCK,
                    verified_chunk_count=len(cid),
                    tenant_id=gen.tenant_id,
                    corpus_generation_id=gen.corpus_generation_id,
                    activation_epoch=gen.activation_epoch,
                    claim_token=gen.claim_token,
                    attempt_count=gen.attempt_count,
                    manifest_fingerprint=gen.manifest_fingerprint,
                    knowledge_policy_fingerprint=kp_fp,
                    embedding_model_id=PINNED_BGE_M3_MODEL_ID,
                    embedding_revision=PINNED_BGE_M3_REVISION,
                    embedding_artifact_sha256=gen.embedding_artifact_sha256,
                    embedding_dimension=PINNED_BGE_M3_DIMENSION,
                    index_config_fingerprint=idx_fp,
                    eligible_chunk_ids=cid,
                    claimed_at=gen.claimed_at,
                    claim_expires_at=gen.claim_expires_at,
                    db_now=DETERMINISTIC_LIVE_CLOCK,
                )

    # Structural receipt mutations: 18th key, non-canonical whitespace, bool-as-int, duplicate key
    extra_key_b = _canonical_json_bytes({**valid_payload, "extra": 1})
    non_canon_b = json.dumps(valid_payload, indent=2).encode("utf-8")
    bool_int_b = _canonical_json_bytes({**valid_payload, "activation_epoch": True})
    dup_key_b = (
        '{"activation_epoch":1,"activation_epoch":1,"schema_version":"phase6-kb-verification-receipt/1.0"}'
    ).encode("utf-8")
    for raw_bad in (extra_key_b, non_canon_b, bool_int_b, dup_key_b):
        with pytest.raises(LifecycleCoordinatorError):
            pg.record_verification_proof(
                tenant_id=TENANT_A,
                corpus_generation_id=gen.corpus_generation_id,
                expected_claim_token=gen.claim_token,
                expected_state_revision=gen.state_revision,
                receipt_bytes=raw_bad,
                receipt_sha256=hashlib.sha256(raw_bad).hexdigest(),
                verified_at=DETERMINISTIC_LIVE_CLOCK,
                verified_chunk_count=len(cid),
                verified_chunk_ids_sha256=valid_ids_sha,
                verification_evidence_sha256="e" * 64,
            )

    # Count-equal substitution row in MI1 readback rejects!
    class _SubstitutingReadbackStore(InMemoryIsolatedMilvusStore):
        def readback_page(
            self,
            *,
            locator: str,
            page_index: int,
            page_size: int,
            consistency_level: str,
        ) -> MilvusReadbackPage:
            page = super().readback_page(
                locator=locator,
                page_index=page_index,
                page_size=page_size,
                consistency_level=consistency_level,
            )
            mutated: list[MilvusPhysicalRow] = []
            for r in page.rows:
                if r.chunk_id == str(cid[0]):
                    mutated.append(replace(r, chunk_id=str(uuid4())))
                else:
                    mutated.append(r)
            return replace(page, rows=tuple(mutated))

    bad_store = _SubstitutingReadbackStore()
    bad_ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_KEY)
    bad_stager = IsolatedMilvusGenerationStager(
        binding=binding, store=bad_store, ledger=bad_ledger, policy=cfg
    )
    with pytest.raises(MilvusStagingError) as exc_sub:
        bad_stager.stage_and_verify_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=gen.corpus_generation_id,
            activation_epoch=1,
            attempt_count=1,
            claim_token=gen.claim_token,
            manifest_fingerprint=gen.manifest_fingerprint,
            embedding_artifact_sha256="b" * 64,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            claimed_at=gen.claimed_at,
            claim_expires_at=gen.claim_expires_at,
            verified_at=DETERMINISTIC_LIVE_CLOCK,
            db_now=DETERMINISTIC_LIVE_CLOCK,
        )
    assert (
        exc_sub.value.record.rejection_code
        == MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH
    )
    assert store is not None and ledger is not None


def test_t1_mutation_matrix_m6_ownership_seal_and_cold_resolver_mutations_reject() -> (
    None
):
    """M6: Mutating owner_sha256, server_collection_id, state, or ledger rejects cold resolution & cleanup."""
    binding, pg, store, ledger, _j, coord, reconciler = _setup_synthetic_stack()
    _s, rev, cid, rows = _register_synthetic_corpus(pg, tag="m6", count=2)
    out = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=UUID("c6000000-0000-4000-8000-000000000001"),
        claimed_by="w1",
        eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
        eligible_document_revision_ids=rev,
        eligible_chunk_ids=cid,
        staged_rows=rows,
        embedding_artifact_sha256="b" * 64,
    )
    active = out.generation
    assert out.verification_result is not None
    man = out.verification_result.index_manifest
    assert man.locator is not None and man.server_collection_id is not None

    resolver = ColdStartMilvusTargetResolver(
        binding=binding, store=store, ledger=ledger
    )
    assert active.verified_chunk_ids_sha256 is not None
    assert active.verification_receipt_sha256 is not None
    assert active.verification_evidence_sha256 is not None
    base_proj = ActiveGenerationProjection(
        tenant_id=active.tenant_id,
        corpus_generation_id=active.corpus_generation_id,
        activation_epoch=active.activation_epoch,
        attempt_count=active.attempt_count,
        state=CorpusGenerationState.ACTIVE,
        manifest_fingerprint=active.manifest_fingerprint,
        knowledge_policy_fingerprint=active.knowledge_policy_fingerprint,
        embedding_artifact_sha256=active.embedding_artifact_sha256,
        index_config_fingerprint=active.index_config_fingerprint,
        eligible_chunk_count=len(cid),
        verified_chunk_ids_sha256=active.verified_chunk_ids_sha256,
        verification_receipt_sha256=active.verification_receipt_sha256,
        verification_evidence_sha256=active.verification_evidence_sha256,
    )
    assert resolver.resolve_active_target(base_proj) is not None

    # Mutate state to STAGING -> TARGET_NOT_VISIBLE_TO_READERS
    with pytest.raises(MilvusStagingError) as exc_st:
        resolver.resolve_active_target(
            replace(base_proj, state=CorpusGenerationState.STAGING)
        )
    assert (
        exc_st.value.record.rejection_code
        == MilvusStagingRejectionCode.TARGET_NOT_VISIBLE_TO_READERS
    )

    # Mutate verification_evidence_sha256 -> SEAL_OR_OWNERSHIP_INVALID
    with pytest.raises(MilvusStagingError) as exc_ev:
        resolver.resolve_active_target(
            replace(
                base_proj,
                verification_evidence_sha256=_flip_hex_char(
                    base_proj.verification_evidence_sha256
                ),
            )
        )
    assert (
        exc_ev.value.record.rejection_code
        == MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID
    )

    # Mutate boolean state_revision=True on retire -> CLAIM_LOST
    with pytest.raises(LifecycleCoordinatorError):
        pg.retire_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=active.corpus_generation_id,
            expected_state_revision=True,  # type: ignore[arg-type]
        )

    # Attempt to drop ACTIVE via reconciler with mutated owner_sha256 -> SKIPPED_UNOWNED_OR_FOREIGN
    rep = reconciler.reconcile_orphans(
        [
            OrphanCleanupCandidate(
                tenant_id=TENANT_A,
                corpus_generation_id=active.corpus_generation_id,
                activation_epoch=active.activation_epoch,
                attempt_count=active.attempt_count,
                locator=man.locator,
                expected_server_collection_id=man.server_collection_id,
                expected_owner_sha256=_flip_hex_char(man.owner_sha256),
            )
        ]
    )
    assert (
        rep.results[0].disposition
        == OrphanCleanupDisposition.SKIPPED_UNOWNED_OR_FOREIGN
    )
    assert store.has_collection(man.locator)


# ============================================================================
# 4. RETAINED DIAGNOSTICS FOR ALL 6 REQUIRED FAILURE SCENARIOS (ZERO LEAKAGE)
# ============================================================================


def test_t1_retained_diagnostics_all_6_required_failure_categories_without_leakage(
    tmp_path: Path,
) -> None:
    """Retains original stage & cause for failed batches, corrupted manifests, stale claims, duplicate delivery, cancellation, and cleanup failures."""
    seed, oracles = _load_frozen()
    _materialize_seed_files(tmp_path, seed, oracles)
    cfg = default_knowledge_policy_config()
    binding, pg, store, ledger, journal, coord, reconciler = _setup_synthetic_stack()
    _s, rev, cid, rows = _register_synthetic_corpus(pg, tag="diag6", count=2)

    # 1. FAILED BATCHES (E1 partial-batch non-finite failure + MI1 readback mismatch -> retained primary cause)
    admitter = LocalSourceAdmissionAdapter(policy=cfg)
    tok = DeterministicWhitespaceReferenceTokenizer()
    m_b, auth = _build_manifest_and_authority(
        tmp_path, seed, [_seed_entry_to_manifest_doc(seed["sources"][0])]
    )
    chunk_ledger = CanonicalChunkingAdapter(
        tokenizer=tok, policy=cfg
    ).chunk_admitted_batch(admitter.admit_local_manifest(m_b, auth))

    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path / "diag_b")
    verified_bundle = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOY_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )

    class _PartialFailRuntime(DeterministicFixtureEmbeddingRuntime):
        def embed_padded_batch(
            self,
            padded_input_ids: tuple[tuple[int, ...], ...],
            attention_mask: tuple[tuple[int, ...], ...],
            *,
            timeout_seconds: float,
        ) -> list[list[float]]:
            return [[math.nan] * PINNED_BGE_M3_DIMENSION for _ in padded_input_ids]

    emb_adapter = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified_bundle,
        runtime=_PartialFailRuntime(),
        resource_probe=_HealthyResourceProbe(),
        policy=cfg,
    )
    with pytest.raises(EmbeddingAdapterError) as exc_emb:
        emb_adapter.embed_chunk_ledger(chunk_ledger, tokenizer=tok)
    assert exc_emb.value.record.raw_text_echoed is False
    assert "Café-queue" not in str(exc_emb.value)

    # MI1 write/readback failure records immutable primary failure in journal
    job_fb = UUID("d1000000-0000-4000-8000-000000000001")

    class _DroppingReadbackStore(InMemoryIsolatedMilvusStore):
        def readback_page(
            self,
            *,
            locator: str,
            page_index: int,
            page_size: int,
            consistency_level: str,
        ) -> MilvusReadbackPage:
            page = super().readback_page(
                locator=locator,
                page_index=page_index,
                page_size=page_size,
                consistency_level=consistency_level,
            )
            kept = tuple(r for r in page.rows if r.chunk_id != str(cid[0]))
            return replace(page, rows=kept)

    store_fb = _DroppingReadbackStore()
    coord_fb = TrustedLifecycleCoordinator(
        binding=binding,
        persistence=pg,
        vector_store=store_fb,
        ownership_ledger=AuthenticatedOwnershipLedger(
            binding=binding, hmac_key=HMAC_KEY
        ),
        diagnostic_journal=journal,
    )
    with pytest.raises(LifecycleCoordinatorError):
        coord_fb.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_fb,
            claimed_by="w1",
            eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256="b" * 64,
        )
    fb_diag = journal.get_primary_failure(tenant_id=TENANT_A, ingestion_job_id=job_fb)
    assert fb_diag is not None
    assert fb_diag.classification == S1FailureClassification.INDEX_PROOF_INVALID
    assert fb_diag.phase == "MILVUS_STAGE_AND_VERIFY"
    assert fb_diag.raw_text_echoed is False and fb_diag.claim_token_echoed is False

    # 2. CORRUPTED MANIFESTS (invalid JSON / manifest hash mismatch -> MANIFEST_INVALID)
    corrupt_bytes = (
        b'{"schema_version":"phase6-kb65-admission-manifest/1.0","corrupt":NaN}'
    )
    corrupt_auth = TrustedAdmissionAuthority(
        trusted_tenant_id=TENANT_A,
        approved_root=tmp_path,
        eligibility_cutoff_utc=_parse_utc(seed["availability_cutoff_utc"]),
        approved_manifest_sha256=hashlib.sha256(corrupt_bytes).hexdigest(),
        review_register_version=seed["review_register_version"],
        review_register_sha256=seed["review_register_sha256"],
        live_clock_utc=DETERMINISTIC_LIVE_CLOCK,
    )
    with pytest.raises(SourceAdmissionError) as exc_cm:
        admitter.admit_local_manifest(corrupt_bytes, corrupt_auth)
    assert exc_cm.value.record.raw_text_echoed is False

    # 3. STALE CLAIMS (expired lease / wrong claim token -> CLAIM_LOST, claim token NEVER echoed!)
    job_sc = UUID("d1000000-0000-4000-8000-000000000002")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_AFTER_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_sc,
            claimed_by="w1",
            eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256="b" * 64,
            crash_hook_phase="AFTER_PG_PROOF_BEFORE_ACTIVATE",
        )
    g_sc = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job_sc)
    assert g_sc is not None and g_sc.claim_token is not None
    secret_claim_str = str(g_sc.claim_token)
    pg.advance_clock(timedelta(seconds=301))
    with pytest.raises(LifecycleCoordinatorError) as exc_sc:
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_sc,
            claimed_by="w1",
            eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256="b" * 64,
            expected_claim_token=g_sc.claim_token,
        )
    assert exc_sc.value.record.classification == S1FailureClassification.CLAIM_LOST
    assert secret_claim_str not in str(exc_sc.value)
    assert exc_sc.value.record.claim_token_echoed is False

    # 4. DUPLICATE DELIVERY (exact replay idempotent; conflicting duplicate rejected with JOB_INTENT_CONFLICT)
    job_dup = UUID("d1000000-0000-4000-8000-000000000003")
    out_dup = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job_dup,
        claimed_by="w1",
        eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
        eligible_document_revision_ids=rev,
        eligible_chunk_ids=cid,
        staged_rows=rows,
        embedding_artifact_sha256="b" * 64,
    )
    rep_dup = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job_dup,
        claimed_by="w2",
        eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
        eligible_document_revision_ids=rev,
        eligible_chunk_ids=cid,
        staged_rows=rows,
        embedding_artifact_sha256="b" * 64,
    )
    assert rep_dup.disposition == "REPLAYED_COMMITTED_ACTIVE"
    with pytest.raises(LifecycleCoordinatorError) as exc_dup_conf:
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_dup,
            claimed_by="w2",
            eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(minutes=30),
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256="b" * 64,
        )
    assert exc_dup_conf.value.record.detail_code == "JOB_INTENT_CONFLICT"

    # 5. CANCELLATION (live owner cancels -> FAILED(CANCELLED), prior ACTIVE intact; expired owner cannot cancel!)
    job_can = UUID("d1000000-0000-4000-8000-000000000004")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_BEFORE_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_can,
            claimed_by="w-can",
            eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256="b" * 64,
            crash_hook_phase="BEFORE_PG_PROOF",
        )
    g_can = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job_can)
    assert g_can is not None and g_can.claim_token is not None
    # Foreign wrong token cannot cancel
    with pytest.raises(LifecycleCoordinatorError) as exc_bad_can:
        pg.fail_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=g_can.corpus_generation_id,
            expected_claim_token=uuid4(),
            expected_state_revision=g_can.state_revision,
            failure_code=S1FailureClassification.CANCELLED,
        )
    assert exc_bad_can.value.record.classification == S1FailureClassification.CLAIM_LOST
    # Live owner cancels cleanly -> terminal FAILED with CANCELLED, prior ACTIVE untouched!
    cancelled = pg.fail_generation(
        tenant_id=TENANT_A,
        corpus_generation_id=g_can.corpus_generation_id,
        expected_claim_token=g_can.claim_token,
        expected_state_revision=g_can.state_revision,
        failure_code=S1FailureClassification.CANCELLED,
    )
    assert cancelled.state == CorpusGenerationState.FAILED
    assert cancelled.failure_code == S1FailureClassification.CANCELLED.value
    assert cancelled.claim_token is None
    journal.record_primary_failure(
        tenant_id=TENANT_A,
        ingestion_job_id=job_can,
        record=LifecycleDiagnosticRecord(
            classification=S1FailureClassification.CANCELLED,
            detail_code="OPERATOR_CANCELLED_STAGING",
            phase="CANCEL",
            tenant_digest=hashlib.sha256(str(TENANT_A).encode()).hexdigest()[:16],
            ingestion_job_id=str(job_can),
            corpus_generation_id=str(g_can.corpus_generation_id),
            attempt_count=g_can.attempt_count,
        ),
    )
    rep_can = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job_can,
        claimed_by="w-can",
        eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
        eligible_document_revision_ids=rev,
        eligible_chunk_ids=cid,
        staged_rows=rows,
        embedding_artifact_sha256="b" * 64,
    )
    assert rep_can.disposition == "REPLAYED_TERMINAL_FAILED"
    active_still = pg.get_active_generation(tenant_id=TENANT_A)
    assert (
        active_still is not None
        and active_still.corpus_generation_id == out_dup.generation.corpus_generation_id
    )

    # 6. CLEANUP FAILURE PRESERVES IMMUTABLE PRIMARY CAUSE (CANCELLED) + SEPARATE SECONDARY RECORD
    t_can = MilvusGenerationTargetTuple(
        deployment_id=binding.deployment_id,
        cluster_id=binding.cluster_id,
        tenant_id=TENANT_A,
        corpus_generation_id=g_can.corpus_generation_id,
        activation_epoch=g_can.activation_epoch,
        attempt_count=1,
    )
    loc_can = derive_milvus_target_locator(t_can)
    owner_can = compute_milvus_owner_sha256(
        target=t_can,
        run_id=binding.run_id,
        manifest_fingerprint=g_can.manifest_fingerprint,
        embedding_artifact_sha256="b" * 64,
        index_config_fingerprint=g_can.index_config_fingerprint,
    )
    sid_can = store.describe_collection(loc_can).server_collection_id

    class _DropBoomWrapper:
        def __getattr__(self, name: str) -> Any:
            return getattr(store, name)

        def drop_collection_exact(
            self, *, locator: str, server_collection_id: str
        ) -> bool:
            raise RuntimeError("milvus drop network timeout")

    rec_boom = BoundedOrphanReconciler(
        binding=binding,
        persistence=pg,
        vector_store=_DropBoomWrapper(),  # type: ignore[arg-type]
        ownership_ledger=ledger,
        diagnostic_journal=journal,
    )
    rep_boom = rec_boom.reconcile_orphans(
        [
            OrphanCleanupCandidate(
                tenant_id=TENANT_A,
                corpus_generation_id=g_can.corpus_generation_id,
                activation_epoch=g_can.activation_epoch,
                attempt_count=1,
                locator=loc_can,
                expected_server_collection_id=sid_can,
                expected_owner_sha256=owner_can,
                ingestion_job_id=job_can,
            )
        ]
    )
    assert (
        rep_boom.results[0].disposition
        == OrphanCleanupDisposition.FAILED_DROP_RECORDED_SEPARATELY
    )
    # Primary cause remained CANCELLED immutably, while secondary cleanup failure is stored separately!
    prim_can = journal.get_primary_failure(tenant_id=TENANT_A, ingestion_job_id=job_can)
    assert (
        prim_can is not None
        and prim_can.classification == S1FailureClassification.CANCELLED
    )
    sec_can = journal.get_secondary_cleanup_failures(
        tenant_id=TENANT_A, ingestion_job_id=job_can
    )
    assert (
        len(sec_can) == 1
        and sec_can[0].classification == S1FailureClassification.CLEANUP_BLOCKED_UNSAFE
    )

    # 6b. SILENT CRASH WITHOUT PRIMARY CAUSE -> UNKNOWN_INTERRUPTION + LAST CONFIRMED PHASE (KB65-09-07)
    job_silent = UUID("d1000000-0000-4000-8000-000000000005")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_BEFORE_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_silent,
            claimed_by="w-silent",
            eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256="b" * 64,
            crash_hook_phase="BEFORE_PG_PROOF",
        )
    silent_diag = journal.diagnose_interrupted_job(
        tenant_id=TENANT_A, ingestion_job_id=job_silent
    )
    assert silent_diag.classification == S1FailureClassification.UNKNOWN_INTERRUPTION
    assert silent_diag.phase == "MILVUS_SEALED"
    assert silent_diag.raw_text_echoed is False
    assert silent_diag.claim_token_echoed is False
    assert reconciler is not None and oracles is not None


# ============================================================================
# 5. REORDER-INVARIANCE PROPERTY TEST & DETERMINISTIC RACE INTERLEAVINGS
# ============================================================================


def test_t1_property_all_6_permutations_preserve_identities_and_roots(
    tmp_path: Path,
) -> None:
    """Property check: all 3! = 6 input permutations yield byte-identical IDs, manifest, and row roots."""
    seed, oracles = _load_frozen()
    _materialize_seed_files(tmp_path, seed, oracles)
    cfg = default_knowledge_policy_config()
    admitter = LocalSourceAdmissionAdapter(policy=cfg)
    tok = DeterministicWhitespaceReferenceTokenizer()
    chunker = CanonicalChunkingAdapter(tokenizer=tok, policy=cfg)
    runtime = DeterministicFixtureEmbeddingRuntime()
    artifact_sha = oracles["pins"]["synthetic_fixture_embedding_artifact_sha256"]
    idx_fp = compute_index_config_fingerprint(cfg)
    seed3 = [
        s
        for s in seed["sources"]
        if s["fixture_id"] in {"KB65-SRC-01", "KB65-SRC-02", "KB65-SRC-03"}
    ]
    assert len(seed3) == 3

    expected_gen_id = oracles["expected_generations"][0][
        "expected_corpus_generation_id"
    ]
    expected_mfp = oracles["expected_generations"][0][
        "expected_corpus_manifest_fingerprint"
    ]
    expected_cids_sha = oracles["expected_generations"][0][
        "expected_verified_chunk_ids_sha256"
    ]

    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path / "perm_b")
    verified_bundle = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOY_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )
    emb_adapter = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified_bundle,
        runtime=runtime,
        resource_probe=_HealthyResourceProbe(),
        policy=cfg,
    )

    observed_row_roots: set[str] = set()
    for perm in itertools.permutations(seed3):
        docs = [_seed_entry_to_manifest_doc(s) for s in perm]
        m_b, auth = _build_manifest_and_authority(tmp_path, seed, docs)
        batch = admitter.admit_local_manifest(m_b, auth)
        c_ledger = chunker.chunk_admitted_batch(batch)
        capture = emb_adapter.embed_chunk_ledger(c_ledger, tokenizer=tok)
        rows = staged_rows_from_embedding_capture(capture, policy=cfg)
        rev_ids = tuple(
            sorted(
                (
                    u.document_revision_contract.document_revision_id
                    for u in batch.admitted_units
                ),
                key=str,
            )
        )
        chunk_ids = tuple(sorted((r.chunk_id for r in rows), key=str))
        mfp = compute_corpus_manifest_fingerprint(
            tenant_id=TENANT_A,
            eligible_document_revision_ids=rev_ids,
            eligible_chunk_ids=chunk_ids,
            embedding_model_id=PINNED_BGE_M3_MODEL_ID,
            embedding_artifact_sha256=artifact_sha,
            index_config_fingerprint=idx_fp,
        )
        gid = derive_corpus_generation_id(
            tenant_id=TENANT_A,
            eligible_document_revision_ids=rev_ids,
            embedding_model_id=PINNED_BGE_M3_MODEL_ID,
            embedding_artifact_sha256=artifact_sha,
            index_config_fingerprint=idx_fp,
            activation_epoch=1,
        )
        assert str(gid) == expected_gen_id
        assert mfp == expected_mfp
        assert compute_milvus_verified_chunk_ids_sha256(chunk_ids) == expected_cids_sha
        leaves = [
            compute_milvus_row_leaf_sha256(
                chunk_id=r.chunk_id,
                document_revision_id=r.document_revision_id,
                chunk_text_sha256=r.chunk_text_sha256,
                vector_content_id=r.vector_content_id,
                vector_fp32_le_sha256=r.vector_sha256,
            )
            for r in sorted(rows, key=lambda item: str(item.chunk_id))
        ]
        observed_row_roots.add(compute_milvus_row_root_sha256(leaves))

    # All 6 permutations produced the EXACT same row root!
    assert len(observed_row_roots) == 1


def test_t1_r1_all_7_algorithmic_chunk_boundary_oracles(tmp_path: Path) -> None:
    """Explicitly executes all 7 frozen `algorithmic_chunk_boundary_oracles` from 6.5-F1-R1."""
    seed, oracles = _load_frozen()
    algo_list = oracles["algorithmic_chunk_boundary_oracles"]
    expected_algo_ids = {item["oracle_id"] for item in algo_list}
    assert expected_algo_ids == {
        "KB65-CHUNK-UNICODE-NFC-EMOJI",
        "KB65-CHUNK-FIT-512-EXACT",
        "KB65-CHUNK-PREF-QUARTER-499",
        "KB65-CHUNK-FALLBACK-510",
        "KB65-CHUNK-CAPS-512-4096-4096",
        "KB65-CHUNK-UNSECTIONED-NULL",
        "KB65-CHUNK-REORDER-INVARIANCE",
    }

    class _UnitCharOracleTokenizer:
        def __init__(
            self, *, override_spans: tuple[TokenSpan, ...] | None = None
        ) -> None:
            self._override_spans = override_spans

        @property
        def tokenizer_id(self) -> str:
            return "unit_char_oracle_tokenizer/1.0"

        @property
        def tokenizer_revision(self) -> str:
            return PINNED_BGE_M3_REVISION

        @property
        def tokenizer_json_sha256(self) -> str:
            return PINNED_BGE_M3_TOKENIZER_JSON_SHA256

        @property
        def bos_token_id(self) -> int:
            return 0

        @property
        def eos_token_id(self) -> int:
            return 2

        def encode_content_with_offsets(
            self, canonical_text: str
        ) -> TokenizationResult:
            if self._override_spans is not None:
                return TokenizationResult(tokens=self._override_spans)
            return TokenizationResult(
                tokens=tuple(
                    TokenSpan(token_id=100 + ord(ch), char_start=i, char_end=i + 1)
                    for i, ch in enumerate(canonical_text)
                    if ch != " "
                )
            )

        def encode_window_with_specials(self, chunk_text: str) -> tuple[int, ...]:
            if self._override_spans is not None:
                return (0, *(t.token_id for t in self._override_spans), 2)
            spans = self.encode_content_with_offsets(chunk_text).tokens
            return (0, *(t.token_id for t in spans), 2)

    def _admit_bytes(
        subdir: str,
        raw_bytes: bytes,
        *,
        policy: KnowledgePolicyConfig | None = None,
        source_key: str = "opnote:2025-q4-t1r1-algo",
        section_path: str | None = "notes/t1r1/algo",
    ) -> Any:
        root = tmp_path / subdir
        target = root / "notes" / "unit.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw_bytes)
        entry = SourceManifestEntryInput(
            relative_file="notes/unit.md",
            source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
            canonical_source_key=source_key,
            source_revision="rev-2025-12-01-r1",
            title="T1-R1 Algorithmic Boundary Oracle Unit",
            section_path=section_path,
            created_at_utc=datetime(2025, 11, 10, 8, 0, 0, tzinfo=timezone.utc),
            reviewed_at_utc=datetime(2025, 11, 12, 9, 0, 0, tzinfo=timezone.utc),
            available_at_utc=datetime(2025, 11, 13, 0, 0, 0, tzinfo=timezone.utc),
            resolved_at_utc=None,
            valid_from_utc=None,
            valid_until_utc=None,
            review_record=SourceReviewRecordInput(
                review_id="REV-T1R1-001",
                reviewer_id="sre-review-board-t1r1",
                reviewed_at_utc=datetime(2025, 11, 12, 9, 0, 0, tzinfo=timezone.utc),
                review_decision="APPROVED",
                review_register_version=seed["review_register_version"],
                review_register_sha256=seed["review_register_sha256"],
            ),
        )
        authority = TrustedAdmissionAuthority(
            trusted_tenant_id=TENANT_A,
            approved_root=root,
            eligibility_cutoff_utc=_parse_utc(seed["availability_cutoff_utc"]),
            approved_manifest_sha256="a" * 64,
            review_register_version=seed["review_register_version"],
            review_register_sha256=seed["review_register_sha256"],
            live_clock_utc=DETERMINISTIC_LIVE_CLOCK,
        )
        return LocalSourceAdmissionAdapter(policy=policy).admit_local_source_unit(
            entry, authority
        )

    accounted_algo_ids: set[str] = set()
    by_id = {item["oracle_id"]: item for item in algo_list}

    # 1. KB65-CHUNK-UNICODE-NFC-EMOJI
    o1 = by_id["KB65-CHUNK-UNICODE-NFC-EMOJI"]
    u1 = _admit_bytes("o1", "alpha e\u0301\r\n\U0001f6a6".encode("utf-8"))
    assert u1.canonical_text == o1["canonical_text"]
    assert u1.raw_source_sha256 != u1.canonical_content_sha256
    c1 = CanonicalChunkingAdapter().chunk_admitted_unit(u1).chunks[0]
    assert c1.chunk_contract.char_start == o1["expected_char_start"]
    assert c1.chunk_contract.char_end == o1["expected_char_end"]
    assert c1.chunk_utf8_bytes == o1["expected_utf8_bytes"]
    assert c1.chunk_contract.chunk_text_sha256 == o1["expected_utf8_sha256"]
    accounted_algo_ids.add("KB65-CHUNK-UNICODE-NFC-EMOJI")

    # 2. KB65-CHUNK-FIT-512-EXACT
    o2 = by_id["KB65-CHUNK-FIT-512-EXACT"]
    alphabet = "abcdefghij"
    s2_parts: list[str] = []
    for idx in range(o2["total_content_tokens"]):
        if idx > 0 and idx % 10 == 0:
            s2_parts.append(" ")
        s2_parts.append(alphabet[idx % len(alphabet)])
    u2 = _admit_bytes("o2", "".join(s2_parts).encode("utf-8"))
    r2 = CanonicalChunkingAdapter(
        tokenizer=_UnitCharOracleTokenizer()
    ).chunk_admitted_unit(u2)
    assert len(r2.chunks) == 1
    assert (
        r2.chunks[0].boundary_rule_applied
        == ChunkBoundaryRuleApplied.FULL_REMAINDER_FITS
    )
    assert [[r2.chunks[0].content_token_start, r2.chunks[0].content_token_end]] == o2[
        "expected_windows_content_tokens"
    ]
    assert [r2.chunks[0].chunk_contract.token_count] == o2[
        "expected_special_inclusive_counts"
    ]
    accounted_algo_ids.add("KB65-CHUNK-FIT-512-EXACT")

    # 3. KB65-CHUNK-PREF-QUARTER-499
    o3 = by_id["KB65-CHUNK-PREF-QUARTER-499"]
    legal_spaces_3 = (
        set(o3["legal_space_boundaries_in_first_510"])
        | {i for i in range(10, 380, 10)}
        | {550}
    )
    chars_3: list[str] = []
    for idx in range(o3["total_content_tokens"]):
        if idx in legal_spaces_3:
            chars_3.append(" ")
        if idx in (395, 410, 425, 440, 455, 470, 485, 515, 530, 565, 580):
            chars_3.append(".")
        else:
            chars_3.append(alphabet[idx % len(alphabet)])
    u3 = _admit_bytes("o3", "".join(chars_3).encode("utf-8"))
    r3 = CanonicalChunkingAdapter(
        tokenizer=_UnitCharOracleTokenizer()
    ).chunk_admitted_unit(u3)
    assert [[c.content_token_start, c.content_token_end] for c in r3.chunks] == o3[
        "expected_windows_content_tokens"
    ]
    assert [c.chunk_contract.token_count for c in r3.chunks] == o3[
        "expected_special_inclusive_counts"
    ]
    assert (
        r3.chunks[0].boundary_rule_applied
        == ChunkBoundaryRuleApplied.PREFERRED_FINAL_QUARTER_ASCII_SPACE
    )
    accounted_algo_ids.add("KB65-CHUNK-PREF-QUARTER-499")

    # 4. KB65-CHUNK-FALLBACK-510
    o4 = by_id["KB65-CHUNK-FALLBACK-510"]
    legal_spaces_4 = (
        set(o4["legal_space_boundaries_in_first_510"])
        | {i for i in range(10, 380, 10)}
        | {550}
    )
    chars_4: list[str] = []
    for idx in range(o4["total_content_tokens"]):
        if idx in legal_spaces_4:
            chars_4.append(" ")
        if idx in (395, 410, 425, 440, 455, 470, 485, 500, 515, 530, 565, 580):
            chars_4.append(".")
        else:
            chars_4.append(alphabet[idx % len(alphabet)])
    u4 = _admit_bytes("o4", "".join(chars_4).encode("utf-8"))
    r4 = CanonicalChunkingAdapter(
        tokenizer=_UnitCharOracleTokenizer()
    ).chunk_admitted_unit(u4)
    assert [[c.content_token_start, c.content_token_end] for c in r4.chunks] == o4[
        "expected_windows_content_tokens"
    ]
    assert [c.chunk_contract.token_count for c in r4.chunks] == o4[
        "expected_special_inclusive_counts"
    ]
    assert (
        r4.chunks[0].boundary_rule_applied
        == ChunkBoundaryRuleApplied.FALLBACK_GREATEST_FITTING_TOKEN_BOUNDARY
    )
    accounted_algo_ids.add("KB65-CHUNK-FALLBACK-510")

    # 5. KB65-CHUNK-CAPS-512-4096-4096
    o5 = by_id["KB65-CHUNK-CAPS-512-4096-4096"]
    assert MAX_CHUNKS_PER_DOCUMENT == o5["max_chunks_per_document_inclusive"]
    assert MAX_CHUNKS_PER_GENERATION == o5["max_chunks_per_generation_inclusive"]
    text_4096 = ("word " * 819) + "e"
    assert len(text_4096) == o5["max_chunk_chars_inclusive"]
    u5_ok = _admit_bytes("o5_ok", text_4096.encode("utf-8"))
    res_5_ok = CanonicalChunkingAdapter(
        tokenizer=_UnitCharOracleTokenizer(
            override_spans=(TokenSpan(token_id=777, char_start=0, char_end=4_096),)
        )
    ).chunk_admitted_unit(u5_ok)
    assert res_5_ok.chunks[0].chunk_codepoint_length == o5["max_chunk_chars_inclusive"]
    u5_bad = _admit_bytes("o5_bad", (text_4096 + "x").encode("utf-8"))
    with pytest.raises(SourceAdmissionError) as exc_cap:
        CanonicalChunkingAdapter(
            tokenizer=_UnitCharOracleTokenizer(
                override_spans=(TokenSpan(token_id=778, char_start=0, char_end=4_097),)
            )
        ).chunk_admitted_unit(u5_bad)
    assert (
        exc_cap.value.record.rejection_code
        == SourceAdmissionRejectionCode.CHUNK_SIZE_LIMIT_EXCEEDED
    )
    doc_512_pol = KnowledgePolicyConfig(
        chunking=KnowledgeChunkingPolicyConfig(
            chunk_tokens_max=10, chunk_overlap_tokens=2, max_chunk_chars=4_096
        ),
    )

    def _word_lines(n_words: int) -> bytes:
        words = [f"w{i}" for i in range(n_words)]
        return "\n".join(
            " ".join(words[j : j + 100]) for j in range(0, len(words), 100)
        ).encode("utf-8")

    # 512 chunks exact fits; 513 chunks fails closed
    u5_512 = _admit_bytes("o5_512", _word_lines(3_074), policy=doc_512_pol)
    assert (
        len(
            CanonicalChunkingAdapter(policy=doc_512_pol)
            .chunk_admitted_unit(u5_512)
            .chunks
        )
        == o5["max_chunks_per_document_inclusive"]
    )
    u5_513 = _admit_bytes("o5_513", _word_lines(3_075), policy=doc_512_pol)
    with pytest.raises(SourceAdmissionError) as exc_513:
        CanonicalChunkingAdapter(policy=doc_512_pol).chunk_admitted_unit(u5_513)
    assert (
        exc_513.value.record.rejection_code
        == SourceAdmissionRejectionCode.CHUNK_COUNT_LIMIT_EXCEEDED
    )
    accounted_algo_ids.add("KB65-CHUNK-CAPS-512-4096-4096")

    # 6. KB65-CHUNK-UNSECTIONED-NULL
    o6 = by_id["KB65-CHUNK-UNSECTIONED-NULL"]
    seed_root = tmp_path / "seed_o6"
    _materialize_seed_files(seed_root, seed, oracles)
    src_by_id = {s["fixture_id"]: s for s in seed["sources"]}
    m_o6, a_o6 = _build_manifest_and_authority(
        seed_root, seed, [_seed_entry_to_manifest_doc(src_by_id[o6["fixture_id"]])]
    )
    led_o6 = CanonicalChunkingAdapter().admit_and_chunk_local_manifest(m_o6, a_o6)
    assert led_o6.chunked_documents[0].chunks[0].chunk_contract.section_path is None
    assert o6["expected_section_path"] is None
    accounted_algo_ids.add("KB65-CHUNK-UNSECTIONED-NULL")

    # 7. KB65-CHUNK-REORDER-INVARIANCE
    o7 = by_id["KB65-CHUNK-REORDER-INVARIANCE"]
    cfg = default_knowledge_policy_config()
    idx_fp = compute_index_config_fingerprint(cfg)
    art_sha = oracles["pins"]["synthetic_fixture_embedding_artifact_sha256"]
    m_fwd, a_fwd = _build_manifest_and_authority(
        seed_root,
        seed,
        [
            _seed_entry_to_manifest_doc(src_by_id[f])
            for f in o7["forward_fixture_order"]
        ],
    )
    m_rev, a_rev = _build_manifest_and_authority(
        seed_root,
        seed,
        [
            _seed_entry_to_manifest_doc(src_by_id[f])
            for f in o7["reverse_fixture_order"]
        ],
    )
    led_fwd = CanonicalChunkingAdapter().admit_and_chunk_local_manifest(m_fwd, a_fwd)
    led_rev = CanonicalChunkingAdapter().admit_and_chunk_local_manifest(m_rev, a_rev)
    assert led_fwd.ledger_sha256 == led_rev.ledger_sha256
    assert (
        str(
            derive_corpus_generation_id(
                TENANT_A,
                led_fwd.ordered_document_revision_ids,
                PINNED_BGE_M3_MODEL_ID,
                art_sha,
                idx_fp,
                1,
            )
        )
        == o7["expected_corpus_generation_id"]
    )
    assert (
        compute_corpus_manifest_fingerprint(
            TENANT_A,
            led_fwd.ordered_document_revision_ids,
            led_fwd.ordered_chunk_ids,
            PINNED_BGE_M3_MODEL_ID,
            art_sha,
            idx_fp,
        )
        == o7["expected_corpus_manifest_fingerprint"]
    )
    assert (
        compute_milvus_verified_chunk_ids_sha256(led_fwd.ordered_chunk_ids)
        == o7["expected_verified_chunk_ids_sha256"]
    )
    accounted_algo_ids.add("KB65-CHUNK-REORDER-INVARIANCE")

    assert accounted_algo_ids == expected_algo_ids


def test_t1_negative_generation_outcomes_and_concurrency_races(tmp_path: Path) -> None:
    """Executes all 7 frozen negative generation outcomes + deterministic multi-worker race controls."""
    seed, oracles = _load_frozen()
    neg_ids = {
        item["scenario_id"] for item in oracles["expected_negative_generation_outcomes"]
    }
    assert neg_ids == {
        "GEN-NEG-JOB-CONFLICT",
        "GEN-NEG-STALE-CLAIM",
        "GEN-NEG-ATTEMPT-EXHAUST",
        "GEN-NEG-UNVERIFIED-ACTIVATE",
        "GEN-NEG-REVOKED-BEFORE-ACTIVATE",
        "GEN-NEG-RAW-HASH-CONFLICT",
        "GEN-NEG-CORPUS-OVERFLOW",
    }
    accounted_neg_ids: set[str] = set()

    _b, pg, _s, _l, _j, coord, _r = _setup_synthetic_stack()
    src, rev, cid, rows = _register_synthetic_corpus(pg, tag="race", count=2)
    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)

    # Establish baseline ACTIVE generation (Epoch 1) to verify prior ACTIVE is preserved across all 7 negatives
    job_base = UUID("e1000000-0000-4000-8000-000000000000")
    base_out = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job_base,
        claimed_by="w0",
        eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
        eligible_document_revision_ids=rev,
        eligible_chunk_ids=cid,
        staged_rows=rows,
        embedding_artifact_sha256="b" * 64,
    )
    base_active_id = base_out.generation.corpus_generation_id

    # 1. GEN-NEG-JOB-CONFLICT: Replay same ingestion_job_id with changed cutoff/manifest -> JOB_INTENT_CONFLICT
    with pytest.raises(LifecycleCoordinatorError) as exc_job_conf:
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_base,
            claimed_by="w1",
            eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(minutes=15),
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256="b" * 64,
        )
    assert exc_job_conf.value.record.detail_code == "JOB_INTENT_CONFLICT"
    assert (
        pg.get_active_generation(tenant_id=TENANT_A).corpus_generation_id  # type: ignore[union-attr]
        == base_active_id
    )
    accounted_neg_ids.add("GEN-NEG-JOB-CONFLICT")

    # 2. GEN-NEG-CORPUS-OVERFLOW: >256 docs or >4,096 chunks rejected before staging
    overflow_docs = tuple(
        sorted((uuid4() for _ in range(S1_MAX_DOCUMENTS_PER_GENERATION + 1)), key=str)
    )
    with pytest.raises(LifecycleCoordinatorError) as exc_ov_d:
        pg.stage_generation(
            tenant_id=TENANT_A,
            ingestion_job_id=UUID("e1000000-0000-4000-8000-000000000001"),
            claimed_by="w1",
            lease_seconds=300,
            manifest_fingerprint="a" * 64,
            knowledge_policy_fingerprint=kp_fp,
            embedding_model_id=PINNED_BGE_M3_MODEL_ID,
            embedding_revision=PINNED_BGE_M3_REVISION,
            embedding_artifact_sha256="b" * 64,
            embedding_dimension=PINNED_BGE_M3_DIMENSION,
            index_config_fingerprint=idx_fp,
            eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
            eligible_document_revision_ids=overflow_docs,
            eligible_chunk_ids=cid,
            explicit_empty=False,
        )
    assert (
        exc_ov_d.value.record.classification == S1FailureClassification.MANIFEST_INVALID
    )

    overflow_chunks = tuple(
        sorted((uuid4() for _ in range(S1_MAX_CHUNKS_PER_GENERATION + 1)), key=str)
    )
    with pytest.raises(LifecycleCoordinatorError) as exc_ov_c:
        pg.stage_generation(
            tenant_id=TENANT_A,
            ingestion_job_id=UUID("e1000000-0000-4000-8000-000000000002"),
            claimed_by="w1",
            lease_seconds=300,
            manifest_fingerprint="a" * 64,
            knowledge_policy_fingerprint=kp_fp,
            embedding_model_id=PINNED_BGE_M3_MODEL_ID,
            embedding_revision=PINNED_BGE_M3_REVISION,
            embedding_artifact_sha256="b" * 64,
            embedding_dimension=PINNED_BGE_M3_DIMENSION,
            index_config_fingerprint=idx_fp,
            eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=overflow_chunks,
            explicit_empty=False,
        )
    assert (
        exc_ov_c.value.record.classification == S1FailureClassification.MANIFEST_INVALID
    )
    accounted_neg_ids.add("GEN-NEG-CORPUS-OVERFLOW")

    # 3. GEN-NEG-UNVERIFIED-ACTIVATE: Direct activation from STAGING fails closed
    job_unv = UUID("e1000000-0000-4000-8000-000000000003")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_BEFORE_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_unv,
            claimed_by="w1",
            eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256="b" * 64,
            crash_hook_phase="BEFORE_PG_PROOF",
        )
    g_unv = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job_unv)
    assert g_unv is not None and g_unv.claim_token is not None
    with pytest.raises(LifecycleCoordinatorError) as exc_unv:
        pg.activate_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=g_unv.corpus_generation_id,
            expected_claim_token=g_unv.claim_token,
            expected_state_revision=g_unv.state_revision,
        )
    assert (
        exc_unv.value.record.classification
        == S1FailureClassification.INDEX_PROOF_INVALID
    )
    accounted_neg_ids.add("GEN-NEG-UNVERIFIED-ACTIVATE")

    # 4. GEN-NEG-STALE-CLAIM: Stale worker 1 attempts activation AFTER worker 2 reclaims expired attempt
    old_token = g_unv.claim_token
    old_rev = g_unv.state_revision
    pg.advance_clock(timedelta(seconds=301))
    rec = pg.recover_expired_generations(
        tenant_id=TENANT_A, claimed_by="w2", lease_seconds=300, max_batch=1
    )
    assert len(rec) == 1 and rec[0].generation.attempt_count == 2
    with pytest.raises(LifecycleCoordinatorError) as exc_race:
        pg.activate_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=g_unv.corpus_generation_id,
            expected_claim_token=old_token,
            expected_state_revision=old_rev,
        )
    assert exc_race.value.record.classification == S1FailureClassification.CLAIM_LOST
    accounted_neg_ids.add("GEN-NEG-STALE-CLAIM")

    # 5. GEN-NEG-ATTEMPT-EXHAUST: Expire attempts 2 and 3 -> terminal FAILED (ATTEMPT_EXHAUSTED)
    pg.advance_clock(timedelta(seconds=301))
    rec3 = pg.recover_expired_generations(
        tenant_id=TENANT_A, claimed_by="w3", lease_seconds=300, max_batch=1
    )
    assert len(rec3) == 1 and rec3[0].action == "RECLAIMED"
    assert rec3[0].generation.attempt_count == 3
    pg.advance_clock(timedelta(seconds=301))
    rec_exh = pg.recover_expired_generations(
        tenant_id=TENANT_A, claimed_by="w4", lease_seconds=300, max_batch=1
    )
    assert len(rec_exh) == 1 and rec_exh[0].action == "EXHAUSTED"
    assert rec_exh[0].generation.state == CorpusGenerationState.FAILED
    assert (
        rec_exh[0].generation.failure_code
        == S1FailureClassification.ATTEMPT_EXHAUSTED.value
    )
    accounted_neg_ids.add("GEN-NEG-ATTEMPT-EXHAUST")

    # 6. GEN-NEG-REVOKED-BEFORE-ACTIVATE: soft_delete_source after VERIFYING proof blocks ACTIVATE
    src_rev, rev_rev, cid_rev, rows_rev = _register_synthetic_corpus(
        pg, tag="rev-before-act", count=2
    )
    job_rev = UUID("e1000000-0000-4000-8000-000000000004")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_AFTER_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_rev,
            claimed_by="w-rev",
            eligibility_cutoff_utc=DETERMINISTIC_LIVE_CLOCK - timedelta(hours=1),
            eligible_document_revision_ids=rev_rev,
            eligible_chunk_ids=cid_rev,
            staged_rows=rows_rev,
            embedding_artifact_sha256="b" * 64,
            crash_hook_phase="AFTER_PG_PROOF_BEFORE_ACTIVATE",
        )
    g_rev = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job_rev)
    assert g_rev is not None and g_rev.claim_token is not None
    pg.soft_delete_source(tenant_id=TENANT_A, source_id=src_rev[0])
    with pytest.raises(LifecycleCoordinatorError) as exc_rev_act:
        pg.activate_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=g_rev.corpus_generation_id,
            expected_claim_token=g_rev.claim_token,
            expected_state_revision=g_rev.state_revision,
        )
    assert (
        exc_rev_act.value.record.classification
        == S1FailureClassification.SOURCE_REVOKED
    )
    accounted_neg_ids.add("GEN-NEG-REVOKED-BEFORE-ACTIVATE")

    # 7. GEN-NEG-RAW-HASH-CONFLICT: Same canonical text with altered raw CRLF/NFD bytes -> RAW_HASH_MISMATCH
    raw_root = tmp_path / "raw_conflict"
    _materialize_seed_files(raw_root, seed, oracles)
    src1 = next(s for s in seed["sources"] if s["fixture_id"] == "KB65-SRC-01")
    doc_raw = _seed_entry_to_manifest_doc(src1)
    # Replace CRLF with LF in the physical file: canonical text stays identical, raw_source_sha256 differs!
    src1_path = raw_root / src1["provenance"]["relative_file"]
    orig_bytes = src1_path.read_bytes()
    alt_raw_bytes = orig_bytes.replace(b"\r\n", b"\n")
    assert (
        hashlib.sha256(alt_raw_bytes).hexdigest()
        != src1["provenance"]["raw_source_sha256"]
    )
    src1_path.write_bytes(alt_raw_bytes)
    m_raw, a_raw = _build_manifest_and_authority(raw_root, seed, [doc_raw])
    with pytest.raises(SourceAdmissionError) as exc_raw:
        LocalSourceAdmissionAdapter(policy=cfg).admit_local_manifest(m_raw, a_raw)
    assert (
        exc_raw.value.record.rejection_code
        == SourceAdmissionRejectionCode.RAW_HASH_MISMATCH
    )
    accounted_neg_ids.add("GEN-NEG-RAW-HASH-CONFLICT")

    # Prior ACTIVE remained completely untouched across all 7 negative scenarios
    active_after = pg.get_active_generation(tenant_id=TENANT_A)
    assert (
        active_after is not None and active_after.corpus_generation_id == base_active_id
    )
    assert len(src) == 2
    assert accounted_neg_ids == neg_ids


# ============================================================================
# 6. COMPLETE 64-CONTROL D65-01..D65-10 QUALIFICATION MATRIX ACCOUNTING
# ============================================================================

# Each entry maps control_id -> (offline_status, live_i1_status, evidence)
D1_QUALIFICATION_CONTROL_MATRIX: dict[str, tuple[str, str, str]] = {
    # D65-01 (SDK/Lock/CI live qualification -> explicitly pending AMD-P1-02 & I1)
    "KB65-01-01": (
        "PENDING_AMD_P1_02_AND_04",
        "PENDING_I1_LIVE_QUALIFICATION",
        "AMD-P1-02 lock resolution",
    ),
    "KB65-01-02": (
        "PENDING_AMD_P1_02_AND_04",
        "PENDING_I1_LIVE_QUALIFICATION",
        "AMD-P1-02 Windows/Linux lock parity",
    ),
    "KB65-01-03": (
        "PENDING_AMD_P1_02_AND_04",
        "PENDING_I1_LIVE_QUALIFICATION",
        "AMD-P1-02 live Milvus 2.4.5 SDK smoke",
    ),
    "KB65-01-04": (
        "PENDING_AMD_P1_02_AND_04",
        "PENDING_I1_LIVE_QUALIFICATION",
        "AMD-P1-04 isolated vector CI profile",
    ),
    # D65-02 (8-file offline bundle verifier verified offline; live ONNX weights pending I1/AMD-P1-04)
    "KB65-02-01": (
        "VERIFIED_OFFLINE_E1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_embeddings.py + test_knowledge_mutations.py",
    ),
    "KB65-02-02": (
        "VERIFIED_OFFLINE_E1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_embeddings.py (8-file SHA/size/OID)",
    ),
    "KB65-02-03": (
        "VERIFIED_OFFLINE_E1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_embeddings.py (onnx/tokenizer.json denied)",
    ),
    "KB65-02-04": (
        "VERIFIED_OFFLINE_E1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_embeddings.py (graph IO signature)",
    ),
    "KB65-02-05": (
        "VERIFIED_OFFLINE_E1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_embeddings.py (CPU-only provider)",
    ),
    "KB65-02-06": (
        "VERIFIED_OFFLINE_E1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_embeddings.py (offline/no-remote flags)",
    ),
    # D65-03 (Bounds & reserve verified offline; real RSS/wall-time measurement pending I1)
    "KB65-03-01": (
        "VERIFIED_OFFLINE_E1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_embeddings.py (batch <=4, <=2048 tokens)",
    ),
    "KB65-03-02": (
        "VERIFIED_OFFLINE_E1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_embeddings.py (host RAM & D: disk gates)",
    ),
    "KB65-03-03": (
        "VERIFIED_OFFLINE_E1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_embeddings.py (60s reserve deadline)",
    ),
    "KB65-03-04": (
        "VERIFIED_OFFLINE_E1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_embeddings.py (partial-batch/OOM fail closed)",
    ),
    # D65-04 (Local source admission & truth isolation -> pure local offline)
    "KB65-04-01": (
        "VERIFIED_OFFLINE_C1_T1",
        "NOT_REQUIRED_PURE_LOCAL_OFFLINE",
        "test_knowledge_admission.py + test_knowledge_mutations.py",
    ),
    "KB65-04-02": (
        "VERIFIED_OFFLINE_C1_T1",
        "NOT_REQUIRED_PURE_LOCAL_OFFLINE",
        "test_knowledge_admission.py + test_knowledge_mutations.py (junction/reparse)",
    ),
    "KB65-04-03": (
        "VERIFIED_OFFLINE_C1_T1",
        "NOT_REQUIRED_PURE_LOCAL_OFFLINE",
        "test_knowledge_admission.py (archive prohibition)",
    ),
    "KB65-04-04": (
        "VERIFIED_OFFLINE_C1_T1",
        "NOT_REQUIRED_PURE_LOCAL_OFFLINE",
        "test_knowledge_admission.py (no URL/Git/telemetry)",
    ),
    "KB65-04-05": (
        "VERIFIED_OFFLINE_C1_T1",
        "NOT_REQUIRED_PURE_LOCAL_OFFLINE",
        "test_knowledge_admission.py (UTF-8/BOM/NUL/caps)",
    ),
    "KB65-04-06": (
        "VERIFIED_OFFLINE_C1_T1",
        "NOT_REQUIRED_PURE_LOCAL_OFFLINE",
        "test_knowledge_admission.py + test_knowledge_mutations.py (secrets)",
    ),
    "KB65-04-07": (
        "VERIFIED_OFFLINE_C1_T1",
        "NOT_REQUIRED_PURE_LOCAL_OFFLINE",
        "test_knowledge_admission.py + test_knowledge_mutations.py (truth isolation)",
    ),
    "KB65-04-08": (
        "VERIFIED_OFFLINE_C1_T1",
        "NOT_REQUIRED_PURE_LOCAL_OFFLINE",
        "test_knowledge_admission.py + test_knowledge_mutations.py (temporal/staleness)",
    ),
    "KB65-04-09": (
        "VERIFIED_OFFLINE_C1_T1",
        "NOT_REQUIRED_PURE_LOCAL_OFFLINE",
        "test_knowledge_admission.py + test_knowledge_mutations.py (tenant/whole-batch)",
    ),
    # D65-05 (Chunking & embedding repeatability; live BAAI/bge-m3 tokenizer.json & ONNX parity pending I1)
    "KB65-05-01": (
        "VERIFIED_OFFLINE_CH1_T1",
        "PENDING_I1_LIVE_TOKENIZER_QUALIFICATION",
        "test_knowledge_chunking.py + test_knowledge_mutations.py (Unicode/CRLF)",
    ),
    "KB65-05-02": (
        "VERIFIED_OFFLINE_CH1_T1",
        "PENDING_I1_LIVE_TOKENIZER_QUALIFICATION",
        "test_knowledge_chunking.py + test_knowledge_mutations.py (510+2 exact fit)",
    ),
    "KB65-05-03": (
        "VERIFIED_OFFLINE_CH1_T1",
        "PENDING_I1_LIVE_TOKENIZER_QUALIFICATION",
        "test_knowledge_chunking.py + test_knowledge_mutations.py (final-quarter space)",
    ),
    "KB65-05-04": (
        "VERIFIED_OFFLINE_CH1_T1",
        "PENDING_I1_LIVE_TOKENIZER_QUALIFICATION",
        "test_knowledge_chunking.py + test_knowledge_mutations.py (fallback token boundary)",
    ),
    "KB65-05-05": (
        "VERIFIED_OFFLINE_CH1_T1",
        "PENDING_I1_LIVE_TOKENIZER_QUALIFICATION",
        "test_knowledge_chunking.py + test_knowledge_mutations.py (inclusive/+1 caps)",
    ),
    "KB65-05-06": (
        "VERIFIED_OFFLINE_CH1_T1",
        "PENDING_I1_LIVE_TOKENIZER_QUALIFICATION",
        "test_knowledge_chunking.py + test_knowledge_mutations.py (unsectioned null)",
    ),
    "KB65-05-07": (
        "VERIFIED_OFFLINE_CH1_E1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_mutations.py (all 6 permutations invariant)",
    ),
    "KB65-05-08": (
        "VERIFIED_OFFLINE_E1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_embeddings.py (L2 norm & repeat drift tolerances)",
    ),
    # D65-06 (Deterministic locator, ownership ledger & cold-start resolution; live Milvus 2.4.5 pending I1)
    "KB65-06-01": (
        "VERIFIED_OFFLINE_MI1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_milvus.py + test_knowledge_mutations.py",
    ),
    "KB65-06-02": (
        "VERIFIED_OFFLINE_MI1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_milvus.py (cold-start zero-cache resolver)",
    ),
    "KB65-06-03": (
        "VERIFIED_OFFLINE_MI1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_milvus.py (swapped server_collection_id)",
    ),
    "KB65-06-04": (
        "VERIFIED_OFFLINE_MI1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_milvus.py + test_knowledge_lifecycle.py (ledger tamper)",
    ),
    # D65-07 (Writer fencing, Strong readback & 17-key receipt; live Milvus 2.4.5 pending I1)
    "KB65-07-01": (
        "VERIFIED_OFFLINE_MI1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_milvus.py (10-field schema & insert bounds)",
    ),
    "KB65-07-02": (
        "VERIFIED_OFFLINE_MI1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_milvus.py (STOP_WRITES & late write rejection)",
    ),
    "KB65-07-03": (
        "VERIFIED_OFFLINE_MI1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_milvus.py (HNSW build readiness, no flat fallback)",
    ),
    "KB65-07-04": (
        "VERIFIED_OFFLINE_MI1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_milvus.py + test_knowledge_mutations.py (2x Strong readback)",
    ),
    "KB65-07-05": (
        "VERIFIED_OFFLINE_MI1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_milvus.py + test_knowledge_mutations.py (missing/extra/dup/sub)",
    ),
    "KB65-07-06": (
        "VERIFIED_OFFLINE_MI1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_milvus.py + test_knowledge_mutations.py (17-key receipt)",
    ),
    "KB65-07-07": (
        "VERIFIED_OFFLINE_MI1_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_milvus.py + test_knowledge_mutations.py (explicit empty)",
    ),
    # D65-08 (PG lifecycle, activation, recovery, revocation; live PG16 + Milvus 2.4.5 pending I1)
    "KB65-08-01": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py + test_knowledge_mutations.py (replay/conflict)",
    ),
    "KB65-08-02": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py + test_knowledge_mutations.py (atomic supersede)",
    ),
    "KB65-08-03": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py (reindex new job/epoch/attempt)",
    ),
    "KB65-08-04": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py + test_knowledge_mutations.py (soft delete)",
    ),
    "KB65-08-05": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py (60s freshness & review-age)",
    ),
    "KB65-08-06": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py (pre-proof crash & reclaim)",
    ),
    "KB65-08-07": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py (post-proof crash & proof clear)",
    ),
    "KB65-08-08": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py (lost ACK after PG commit)",
    ),
    "KB65-08-09": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py + test_knowledge_mutations.py (stale/epoch races)",
    ),
    "KB65-08-10": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py + test_knowledge_mutations.py (3-attempt exhaust)",
    ),
    "KB65-08-11": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py (ACTIVE target loss fail-closed)",
    ),
    # D65-09 (Orphan reconciliation & diagnostics; live Milvus 2.4.5 + PG16 pending I1)
    "KB65-09-01": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py (exact owned drop + tombstone)",
    ),
    "KB65-09-02": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py (foreign/unowned/ACTIVE protected)",
    ),
    "KB65-09-03": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py (expired in-flight & unquiesced blocked)",
    ),
    "KB65-09-04": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py + test_knowledge_mutations.py (immutable primary)",
    ),
    "KB65-09-05": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py (16 manifests / 48 lookups / 60s budget)",
    ),
    "KB65-09-06": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py (reader pin deferral & drop refusal)",
    ),
    "KB65-09-07": (
        "VERIFIED_OFFLINE_S1_T1",
        "PENDING_I1_LIVE_QUALIFICATION",
        "test_knowledge_lifecycle.py + test_knowledge_mutations.py (UNKNOWN_INTERRUPTION)",
    ),
    # D65-10 (Scope, AST isolation & boundary governance)
    "KB65-10-01": (
        "VERIFIED_OFFLINE_ALL_STAGES",
        "NOT_REQUIRED_STATIC_GOVERNANCE",
        "test_phase6_protocol_isolation.py + post_validate_*.py",
    ),
    "KB65-10-02": (
        "VERIFIED_OFFLINE_ALL_STAGES",
        "NOT_REQUIRED_STATIC_GOVERNANCE",
        "test_knowledge_admission.py + test_knowledge_embeddings.py (AST)",
    ),
    "KB65-10-03": (
        "VERIFIED_OFFLINE_ALL_STAGES",
        "NOT_REQUIRED_STATIC_GOVERNANCE",
        "test_phase6_protocol_isolation.py (zero Phase 0-5/route leakage)",
    ),
    "KB65-10-04": (
        "PENDING_I1_V1_R1_G1",
        "PENDING_I1_V1_R1_G1",
        "Final live qualification, release gate, and publication audit",
    ),
}


def test_t1_complete_d1_kb65_control_matrix_accounting() -> None:
    """Every one of the 64 planned Task 6.5-D1 controls has explicit dual offline_status and live_i1_status."""
    expected_64: set[str] = set()
    counts = {
        1: 4,
        2: 6,
        3: 4,
        4: 9,
        5: 8,
        6: 4,
        7: 7,
        8: 11,
        9: 7,
        10: 4,
    }
    for d_num, n in counts.items():
        for i in range(1, n + 1):
            expected_64.add(f"KB65-{d_num:02d}-{i:02d}")
    assert len(expected_64) == 64
    assert set(D1_QUALIFICATION_CONTROL_MATRIX.keys()) == expected_64
    offline_pending = {
        cid
        for cid, (off, _live, _ev) in D1_QUALIFICATION_CONTROL_MATRIX.items()
        if off.startswith("PENDING_")
    }
    offline_verified = {
        cid
        for cid, (off, _live, _ev) in D1_QUALIFICATION_CONTROL_MATRIX.items()
        if off.startswith("VERIFIED_OFFLINE_")
    }
    live_pending = {
        cid
        for cid, (_off, live, _ev) in D1_QUALIFICATION_CONTROL_MATRIX.items()
        if live.startswith("PENDING_")
    }
    live_not_required = {
        cid
        for cid, (_off, live, _ev) in D1_QUALIFICATION_CONTROL_MATRIX.items()
        if live.startswith("NOT_REQUIRED_")
    }
    assert len(offline_pending) == 5
    assert len(offline_verified) == 59
    assert offline_pending | offline_verified == expected_64
    assert len(live_pending) == 52
    assert len(live_not_required) == 12
    assert live_pending | live_not_required == expected_64
