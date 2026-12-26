"""Task 6.5-MI1 tests for isolated Milvus generation staging, Strong readback, sealing, and cold resolution.

Validates Task 6.5-MI1 required outputs, exit gates, and Task 6.5-D1 controls
(KB65-06-01..04, KB65-07-01..07) under approved Option A mode:
1. Exact D65-06 locator, schema, and empty-corpus digests matching frozen
   Task 6.5-D1 06_locator_and_numeric_oracles.json byte-for-byte.
2. Full C1->CH1->E1->MI1 isolated generation staging on the frozen 6.5-F1-R1
   seed corpus + multi-page (>64 row) pagination, 2x Strong readback with
   release/load, MilvusIndexManifest, and native 17-key receipt validated
   verbatim by app.knowledge.service.validate_verification_receipt.
3. Missing, extra, foreign-key equal-count substitution, duplicate PK, vector-byte
   tampering, and metadata corruption all fail closed and quarantine the target.
4. Strong consistency enforcement, finished HNSW index readiness (no flat fallback
   or pending rows), exhaustion page check, and 90 s readback budget enforcement.
5. Exclusive writer capability fencing, stale/revoked writer rejection (including
   active post-revoke probe), concurrent writer rejection, and strict invisibility
   of STAGING / VERIFYING / QUARANTINED / non-ACTIVE targets to readers.
6. Cold-start resolution without process cache or claim token, server collection ID
   swap rejection (KB65-06-03), HMAC ownership ledger tamper/rollback rejection
   (KB65-06-04), explicit empty corpus approval (KB65-07-07), and lazy pymilvus
   AMD-P1-02 deferral gate (zero static pymilvus import, zero network calls).
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import importlib
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid5

import pytest

from app.knowledge.config import (
    PINNED_BGE_M3_DIMENSION,
    PINNED_BGE_M3_MODEL_ID,
    PINNED_BGE_M3_REVISION,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    default_knowledge_policy_config,
)
from app.knowledge.contracts import CorpusGenerationState
from app.knowledge.embeddings import (
    ALLOWED_EXECUTION_PROVIDER,
    BGE_M3_REQUIRED_8_FILE_PATHS,
    COMPANION_LOCK_SCHEMA_VERSION,
    EMBEDDING_PROFILE_ID,
    REQUIRED_ONNX_POOLING_RULE_ID,
    ArtifactFileEntry,
    DeterministicFixtureEmbeddingRuntime,
    EmbeddingCompanionLock,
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
from app.knowledge.ingestion import (
    ADMISSION_MANIFEST_SCHEMA_VERSION,
    EMPTY_ROW_ROOT_SHA256,
    EMPTY_VERIFIED_CHUNK_IDS_SHA256,
    MILVUS_CONSISTENCY_LEVEL,
    MILVUS_INDEX_MANIFEST_SCHEMA_VERSION,
    MILVUS_MAX_READBACK_PASS_SECONDS,
    MILVUS_PHYSICAL_SCHEMA_DIGEST,
    MILVUS_REQUIRED_READBACK_PASSES,
    MILVUS_VERIFICATION_RECEIPT_SCHEMA,
    ActiveGenerationProjection,
    AuthenticatedOwnershipLedger,
    CanonicalChunkingAdapter,
    ColdStartMilvusTargetResolver,
    DeterministicWhitespaceReferenceTokenizer,
    InMemoryIsolatedMilvusStore,
    IsolatedMilvusGenerationStager,
    LazyPymilvusVectorStoreAdapter,
    MilvusDeploymentBinding,
    MilvusGenerationTargetTuple,
    MilvusIndexDescriptor,
    MilvusPhysicalRow,
    MilvusStagingError,
    MilvusStagingRejectionCode,
    StagedVectorRowInput,
    TrustedAdmissionAuthority,
    build_milvus_verification_receipt,
    compute_milvus_verified_chunk_ids_sha256,
    compute_vector_content_id,
    derive_milvus_target_locator,
    staged_rows_from_embedding_capture,
)
from app.knowledge.repository import KnowledgeLifecycleError
from app.knowledge.service import (
    compute_verified_chunk_ids_sha256,
    validate_verification_receipt,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
SEED_MANIFEST_PATH = FIXTURES_DIR / "knowledge_seed_manifest.json"
ORACLES_PATH = FIXTURES_DIR / "knowledge_ingestion_oracles.json"

# Exact frozen Task 6.5-D1 oracles from outputs/Task_6.5-D1-evidence/06_locator_and_numeric_oracles.json
FROZEN_ORACLE_LOCATOR = (
    "kb65_df41f6a66f57ced501ec330c96cc4f2bf2791bb9f04c59c8dfb11da3bfb7d0f3"
)
FROZEN_ORACLE_NEXT_ATTEMPT = (
    "kb65_3d1913441d6610e0b77904f9569d28126faf2cbd62956be1ada1fccfb4d7c26c"
)
FROZEN_ORACLE_CHANGED_TENANT = (
    "kb65_f423d9b83910eebe7656429ff816fcec63b9b16660486ca55528fafb1804c4c8"
)
FROZEN_ORACLE_EMPTY_ROW_ROOT = (
    "80e589cddad37af7a8558a9815e767d60acf19e2ae85386f7557b28f08746309"
)
FROZEN_ORACLE_EMPTY_VERIFIED_IDS = (
    "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
)

HMAC_TEST_KEY = b"aegisops-phase6-mi1-operator-hmac-key-32bytes!!"
ALT_HMAC_KEY = b"different-operator-hmac-key-must-fail-32bytes!!"
DEPLOYMENT_ID = UUID("00000000-0000-4000-8000-000000000001")
CLUSTER_ID = UUID("00000000-0000-4000-8000-000000000002")
TENANT_ID = UUID("00000000-0000-4000-8000-000000000003")
GEN_ID = UUID("00000000-0000-4000-8000-000000000004")
RUN_ID = UUID("00000000-0000-4000-8000-000000000099")
CLAIM_TOKEN = UUID("00000000-0000-4000-8000-000000000777")
MANIFEST_FP = "a" * 64
ARTIFACT_SHA = "b" * 64

CLAIMED_AT = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
VERIFIED_AT = datetime(2026, 12, 25, 12, 1, 30, tzinfo=timezone.utc)
DB_NOW = datetime(2026, 12, 25, 12, 2, 0, tzinfo=timezone.utc)
CLAIM_EXPIRES_AT = datetime(2026, 12, 25, 12, 5, 0, tzinfo=timezone.utc)


def _default_binding() -> MilvusDeploymentBinding:
    return MilvusDeploymentBinding(
        deployment_id=DEPLOYMENT_ID,
        cluster_id=CLUSTER_ID,
        run_id=RUN_ID,
        registry_key_id="kb65-op-key-01",
        namespace_version=1,
    )


def _make_synthetic_rows(
    *,
    tenant_id: UUID = TENANT_ID,
    count: int = 5,
    artifact_sha: str = ARTIFACT_SHA,
) -> tuple[tuple[UUID, ...], tuple[StagedVectorRowInput, ...]]:
    cfg = default_knowledge_policy_config()
    idx_fp = compute_index_config_fingerprint(cfg)
    ns = UUID("aaaaaaaa-bbbb-5ccc-8ddd-eeeeeeeeeeee")
    items: list[StagedVectorRowInput] = []
    for i in range(count):
        cid = uuid5(ns, f"mi1-chunk-{i:04d}")
        rev_id = uuid5(ns, f"mi1-rev-{i:04d}")
        chunk_sha = hashlib.sha256(f"canonical-chunk-{i}".encode("utf-8")).hexdigest()
        vec_raw = [0.0] * PINNED_BGE_M3_DIMENSION
        vec_raw[i % PINNED_BGE_M3_DIMENSION] = 1.0
        vec_raw[(i + 7) % PINNED_BGE_M3_DIMENSION] = 0.25
        canon = canonicalize_dense_vector_fp32(vec_raw, policy=cfg)
        vcid = compute_vector_content_id(
            tenant_id=tenant_id,
            chunk_id=cid,
            chunk_text_sha256=chunk_sha,
            embedding_artifact_sha256=artifact_sha,
            index_config_fingerprint=idx_fp,
        )
        items.append(
            StagedVectorRowInput(
                tenant_id=tenant_id,
                chunk_id=cid,
                document_revision_id=rev_id,
                chunk_text_sha256=chunk_sha,
                vector_content_id=vcid,
                vector_values=canon.values,
                vector_fp32_le_bytes=canon.fp32_le_bytes,
                vector_sha256=canon.vector_sha256,
            )
        )
    items.sort(key=lambda r: str(r.chunk_id))
    return tuple(r.chunk_id for r in items), tuple(items)


def _build_projection_from_result(
    res: Any,
    *,
    state: CorpusGenerationState = CorpusGenerationState.ACTIVE,
) -> ActiveGenerationProjection:
    m = res.index_manifest
    return ActiveGenerationProjection(
        tenant_id=m.tenant_id,
        corpus_generation_id=m.corpus_generation_id,
        activation_epoch=m.activation_epoch,
        attempt_count=m.attempt_count,
        state=state,
        manifest_fingerprint=m.manifest_fingerprint,
        knowledge_policy_fingerprint=m.knowledge_policy_fingerprint,
        embedding_artifact_sha256=m.embedding_artifact_sha256,
        index_config_fingerprint=m.index_config_fingerprint,
        eligible_chunk_count=m.verified_chunk_count,
        verified_chunk_ids_sha256=m.verified_chunk_ids_sha256,
        verification_receipt_sha256=res.receipt_sha256,
        verification_evidence_sha256=res.verification_evidence_sha256,
    )


def _build_synthetic_e1_bundle(tmp_path: Path) -> tuple[Path, EmbeddingCompanionLock]:
    broot = tmp_path / "bge_m3_bundle"
    (broot / "onnx").mkdir(parents=True, exist_ok=True)
    payloads = {
        "config.json": b'{"hidden_size":1024}\n',
        "onnx/Constant_7_attr__value": b"\x01\x02\x03\x04" * 8,
        "onnx/config.json": b'{"hidden_size":1024}\n',
        "onnx/model.onnx": b"SYNTHETIC_ONNX_BYTES_MI1_V1",
        "onnx/model.onnx_data": b"SYNTHETIC_SHARD_BYTES_MI1_V1" * 16,
        "special_tokens_map.json": b'{"bos_token":"<s>"}\n',
        "tokenizer.json": b'{"version":"1.0"}\n',
        "tokenizer_config.json": b'{"model_max_length":8192}\n',
    }
    lfs = {"onnx/model.onnx", "onnx/model.onnx_data", "tokenizer.json"}
    entries: list[ArtifactFileEntry] = []
    for rel in BGE_M3_REQUIRED_8_FILE_PATHS:
        raw = payloads[rel]
        fp = broot / rel
        fp.write_bytes(raw)
        entries.append(
            ArtifactFileEntry(
                relative_path=rel,
                size=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
                git_blob_oid=compute_git_blob_oid(fp),
                is_lfs=rel in lfs,
            )
        )
    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)
    desc = RuntimeProfileDescriptor(
        profile_id=EMBEDDING_PROFILE_ID,
        python_abi="cp311-win_amd64",
        os_arch="windows-amd64",
        cpu_feature_profile="x86_64-avx2",
        wheel_triples=(("onnxruntime", "1.32.0", "a" * 64),),
        ort_version="1.32.0",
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
    prof = compute_profile_digest(desc)
    art = compute_embedding_artifact_sha256(
        repo_id=PINNED_BGE_M3_MODEL_ID,
        revision=PINNED_BGE_M3_REVISION,
        entries=entries,
        profile_digest=prof,
    )
    lock = EmbeddingCompanionLock(
        schema_version=COMPANION_LOCK_SCHEMA_VERSION,
        profile_id=EMBEDDING_PROFILE_ID,
        repo_id=PINNED_BGE_M3_MODEL_ID,
        revision=PINNED_BGE_M3_REVISION,
        deployment_id=DEPLOYMENT_ID,
        knowledge_policy_fingerprint=kp_fp,
        index_config_fingerprint=idx_fp,
        decision_sha256="1" * 64,
        authorization_receipt_sha256="2" * 64,
        approved_for_load=True,
        entries=tuple(entries),
        profile_descriptor=desc,
        expected_profile_digest=prof,
        expected_embedding_artifact_sha256=art,
    )
    return broot, lock


# ============================================================================
# 1. FROZEN D65-06 LOCATOR, SCHEMA & EMPTY ORACLES (KB65-06-01..02)
# ============================================================================


def test_mi1_kb65_06_02_frozen_locator_and_empty_oracles_match_byte_for_byte() -> None:
    """KB65-06-02: Locator & empty digests match frozen 06_locator_and_numeric_oracles.json."""
    base = MilvusGenerationTargetTuple(
        deployment_id=DEPLOYMENT_ID,
        cluster_id=CLUSTER_ID,
        tenant_id=TENANT_ID,
        corpus_generation_id=GEN_ID,
        activation_epoch=1,
        attempt_count=1,
    )
    assert derive_milvus_target_locator(base) == FROZEN_ORACLE_LOCATOR
    assert (
        derive_milvus_target_locator(replace(base, attempt_count=2))
        == FROZEN_ORACLE_NEXT_ATTEMPT
    )
    assert (
        derive_milvus_target_locator(
            replace(base, tenant_id=UUID("00000000-0000-4000-8000-000000000005"))
        )
        == FROZEN_ORACLE_CHANGED_TENANT
    )
    assert EMPTY_ROW_ROOT_SHA256 == FROZEN_ORACLE_EMPTY_ROW_ROOT
    assert EMPTY_VERIFIED_CHUNK_IDS_SHA256 == FROZEN_ORACLE_EMPTY_VERIFIED_IDS
    assert compute_milvus_verified_chunk_ids_sha256(
        ()
    ) == compute_verified_chunk_ids_sha256(())

    # Mutating every single tuple component one at a time yields a distinct locator
    alt_uuid = UUID("00000000-0000-4000-8000-000000000009")
    variants = [
        derive_milvus_target_locator(base),
        derive_milvus_target_locator(replace(base, deployment_id=alt_uuid)),
        derive_milvus_target_locator(replace(base, cluster_id=alt_uuid)),
        derive_milvus_target_locator(replace(base, tenant_id=alt_uuid)),
        derive_milvus_target_locator(replace(base, corpus_generation_id=alt_uuid)),
        derive_milvus_target_locator(replace(base, activation_epoch=2)),
        derive_milvus_target_locator(replace(base, attempt_count=2)),
    ]
    assert len(set(variants)) == len(variants)

    # Invalid attempt / epoch / bool rejected
    for bad_tuple in (
        replace(base, attempt_count=0),
        replace(base, attempt_count=4),
        replace(base, attempt_count=True),  # type: ignore[arg-type]
        replace(base, activation_epoch=0),
    ):
        with pytest.raises(MilvusStagingError) as exc_info:
            derive_milvus_target_locator(bad_tuple)
        assert (
            exc_info.value.record.rejection_code
            == MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH
        )


# ============================================================================
# 2. END-TO-END C1->CH1->E1->MI1 STAGING, 2X STRONG READBACK & RECEIPT
# ============================================================================


def test_mi1_kb65_07_01_full_c1_ch1_e1_mi1_pipeline_and_native_service_receipt(
    tmp_path: Path,
) -> None:
    """KB65-07-01: Full pipeline emits index manifest & 17-key receipt accepted by service.py verbatim."""
    seed = json.loads(SEED_MANIFEST_PATH.read_text(encoding="utf-8"))
    oracles = json.loads(ORACLES_PATH.read_text(encoding="utf-8"))
    src_by_id = {s["fixture_id"]: s for s in seed["sources"]}
    rep_by_id = {r["fixture_id"]: r for r in oracles["normalization_replay_oracles"]}

    corpus_root = tmp_path / "seed_corpus"
    corpus_root.mkdir()
    docs: list[dict[str, Any]] = []
    for fid in [
        "KB65-SRC-01",
        "KB65-SRC-02",
        "KB65-SRC-03",
        "KB65-SRC-04",
        "KB65-SRC-05",
    ]:
        src = src_by_id[fid]
        raw = bytes.fromhex(rep_by_id[fid]["raw_utf8_hex"])
        fp = corpus_root / src["provenance"]["relative_file"]
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(raw)
        ts = src["timestamps"]
        rr = src["review_record"]
        prov = src["provenance"]
        docs.append(
            {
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
        )

    tenant_id = UUID(seed["disposable_tenant_id"])
    m_bytes = json.dumps(
        {
            "schema_version": ADMISSION_MANIFEST_SCHEMA_VERSION,
            "manifest_version": "mi1-e2e-1",
            "tenant_id": str(tenant_id),
            "availability_cutoff_utc": seed["availability_cutoff_utc"],
            "review_register_version": seed["review_register_version"],
            "review_register_sha256": seed["review_register_sha256"],
            "explicit_empty": False,
            "documents": docs,
        },
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    auth = TrustedAdmissionAuthority(
        trusted_tenant_id=tenant_id,
        approved_root=corpus_root,
        eligibility_cutoff_utc=datetime.fromisoformat(
            seed["availability_cutoff_utc"].replace("Z", "+00:00")
        ).astimezone(timezone.utc),
        approved_manifest_sha256=hashlib.sha256(m_bytes).hexdigest(),
        review_register_version=seed["review_register_version"],
        review_register_sha256=seed["review_register_sha256"],
        live_clock_utc=CLAIMED_AT,
        enforce_live_runbook_freshness=True,
    )
    chunk_ledger = CanonicalChunkingAdapter().admit_and_chunk_local_manifest(
        m_bytes, auth
    )

    broot, lock = _build_synthetic_e1_bundle(tmp_path)
    verified_bundle = verify_local_artifact_bundle(
        broot,
        lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )

    class _HealthyProbe:
        def snapshot(self, cache_root: Path) -> HostResourceSnapshot:
            return HostResourceSnapshot(8192.0, 16384.0, 100.0, 256.0)

    capture = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified_bundle,
        runtime=DeterministicFixtureEmbeddingRuntime(),
        resource_probe=_HealthyProbe(),
    ).embed_chunk_ledger(
        chunk_ledger, tokenizer=DeterministicWhitespaceReferenceTokenizer()
    )
    staged_rows = staged_rows_from_embedding_capture(capture)

    binding = _default_binding()
    store = InMemoryIsolatedMilvusStore()
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_TEST_KEY)
    stager = IsolatedMilvusGenerationStager(binding=binding, store=store, ledger=ledger)

    result = stager.stage_and_verify_generation(
        tenant_id=tenant_id,
        corpus_generation_id=GEN_ID,
        activation_epoch=1,
        attempt_count=1,
        claim_token=CLAIM_TOKEN,
        manifest_fingerprint=MANIFEST_FP,
        embedding_artifact_sha256=capture.embedding_artifact_sha256,
        eligible_chunk_ids=chunk_ledger.ordered_chunk_ids,
        staged_rows=staged_rows,
        claimed_at=CLAIMED_AT,
        claim_expires_at=CLAIM_EXPIRES_AT,
        verified_at=VERIFIED_AT,
        db_now=DB_NOW,
    )

    im = result.index_manifest
    assert im.schema_version == MILVUS_INDEX_MANIFEST_SCHEMA_VERSION
    assert im.consistency_level == MILVUS_CONSISTENCY_LEVEL
    assert im.readback_passes_completed == MILVUS_REQUIRED_READBACK_PASSES
    assert im.verified_chunk_count == 6
    assert im.schema_digest == MILVUS_PHYSICAL_SCHEMA_DIGEST
    assert im.locator is not None and im.server_collection_id is not None
    assert store.release_calls == 1
    assert store.load_calls == 2

    # Incomplete/unpromoted generation remains invisible to readers until ACTIVE promotion
    desc = store.describe_collection(im.locator)
    assert desc.reader_visible is False
    assert desc.quarantined is False

    # Native 17-key receipt passes service.py's validate_verification_receipt VERBATIM!
    cfg = default_knowledge_policy_config()
    parsed = validate_verification_receipt(
        receipt_bytes=result.receipt_bytes,
        receipt_sha256=result.receipt_sha256,
        verified_at=result.verified_at,
        verified_chunk_count=result.verified_chunk_count,
        tenant_id=tenant_id,
        corpus_generation_id=GEN_ID,
        activation_epoch=1,
        claim_token=CLAIM_TOKEN,
        attempt_count=1,
        manifest_fingerprint=MANIFEST_FP,
        knowledge_policy_fingerprint=compute_knowledge_policy_fingerprint(cfg),
        embedding_model_id=PINNED_BGE_M3_MODEL_ID,
        embedding_revision=PINNED_BGE_M3_REVISION,
        embedding_artifact_sha256=capture.embedding_artifact_sha256,
        embedding_dimension=PINNED_BGE_M3_DIMENSION,
        index_config_fingerprint=compute_index_config_fingerprint(cfg),
        eligible_chunk_ids=chunk_ledger.ordered_chunk_ids,
        claimed_at=CLAIMED_AT,
        claim_expires_at=CLAIM_EXPIRES_AT,
        db_now=DB_NOW,
    )
    assert parsed["schema_version"] == MILVUS_VERIFICATION_RECEIPT_SCHEMA
    assert parsed["verification_evidence_sha256"] == result.verification_evidence_sha256


def test_mi1_multipage_insert_and_strong_readback_over_64_rows() -> None:
    """Exit Gate 1/2: 70 chunks partition across 2 insert RPCs (64+6) and 2 readback pages + exhaustion."""
    cids, rows = _make_synthetic_rows(count=70)
    binding = _default_binding()
    store = InMemoryIsolatedMilvusStore()
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_TEST_KEY)
    stager = IsolatedMilvusGenerationStager(binding=binding, store=store, ledger=ledger)
    res = stager.stage_and_verify_generation(
        tenant_id=TENANT_ID,
        corpus_generation_id=GEN_ID,
        activation_epoch=1,
        attempt_count=1,
        claim_token=CLAIM_TOKEN,
        manifest_fingerprint=MANIFEST_FP,
        embedding_artifact_sha256=ARTIFACT_SHA,
        eligible_chunk_ids=cids,
        staged_rows=rows,
        claimed_at=CLAIMED_AT,
        claim_expires_at=CLAIM_EXPIRES_AT,
        verified_at=VERIFIED_AT,
        db_now=DB_NOW,
    )
    assert res.verified_chunk_count == 70
    assert res.index_manifest.readback_passes_completed == 2


# ============================================================================
# 3. MISSING, EXTRA, FOREIGN SUBSTITUTION, DUPLICATE PK & VECTOR TAMPER
# ============================================================================


@pytest.mark.parametrize(
    ("fault_mode", "expected_code"),
    [
        ("missing_row", MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH),
        ("extra_row", MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH),
        (
            "foreign_equal_count",
            MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH,
        ),
        ("duplicate_pk", MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH),
        (
            "vector_byte_tamper",
            MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
        ),
        (
            "metadata_tamper",
            MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH,
        ),
    ],
)
def test_mi1_kb65_07_03_readback_set_collision_duplicate_and_vector_tamper_quarantine(
    fault_mode: str,
    expected_code: MilvusStagingRejectionCode,
) -> None:
    """KB65-07-03: Missing, extra, foreign equal-count, duplicate PK, or 1-byte tamper fails & quarantines."""
    cids, rows = _make_synthetic_rows(count=5)
    binding = _default_binding()
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_TEST_KEY)

    class _FaultInjectedStore(InMemoryIsolatedMilvusStore):
        def flush_and_build_hnsw_index(
            self, *, locator: str, policy: Any
        ) -> MilvusIndexDescriptor:
            state = self._collections[locator]
            if fault_mode == "missing_row":
                state.rows.pop()
            elif fault_mode == "extra_row":
                extra_row = replace(
                    state.rows[0],
                    chunk_id="99999999-9999-4999-8999-999999999999",
                )
                state.rows.append(extra_row)
            elif fault_mode == "foreign_equal_count":
                # Keep count IDENTICAL (5) but substitute 1 foreign chunk UUID!
                state.rows[2] = replace(
                    state.rows[2],
                    chunk_id="88888888-8888-4888-8888-888888888888",
                )
            elif fault_mode == "duplicate_pk":
                # Keep count IDENTICAL (5) by duplicating row[0] over row[1]!
                state.rows[1] = state.rows[0]
            elif fault_mode == "vector_byte_tamper":
                # Perturb 1 float32 element while keeping count and keys identical!
                tampered = list(state.rows[0].embedding)
                tampered[0] = struct.unpack(
                    "<f", struct.pack("<f", tampered[0] + 1e-4)
                )[0]
                state.rows[0] = replace(state.rows[0], embedding=tuple(tampered))
            elif fault_mode == "metadata_tamper":
                state.rows[0] = replace(state.rows[0], chunk_sha256="c" * 64)
            return super().flush_and_build_hnsw_index(locator=locator, policy=policy)

    store = _FaultInjectedStore()
    stager = IsolatedMilvusGenerationStager(binding=binding, store=store, ledger=ledger)
    with pytest.raises(MilvusStagingError) as exc_info:
        stager.stage_and_verify_generation(
            tenant_id=TENANT_ID,
            corpus_generation_id=GEN_ID,
            activation_epoch=1,
            attempt_count=1,
            claim_token=CLAIM_TOKEN,
            manifest_fingerprint=MANIFEST_FP,
            embedding_artifact_sha256=ARTIFACT_SHA,
            eligible_chunk_ids=cids,
            staged_rows=rows,
            claimed_at=CLAIMED_AT,
            claim_expires_at=CLAIM_EXPIRES_AT,
            verified_at=VERIFIED_AT,
            db_now=DB_NOW,
        )
    assert exc_info.value.record.rejection_code == expected_code
    assert exc_info.value.record.raw_text_echoed is False
    desc = store.describe_collection(FROZEN_ORACLE_LOCATOR)
    assert desc.quarantined is True
    assert desc.reader_visible is False


# ============================================================================
# 4. CONSISTENCY, INDEX READINESS, SHAPE & READBACK BUDGET (KB65-07-02/06)
# ============================================================================


def test_mi1_kb65_07_02_and_06_consistency_index_exhaustion_shape_and_budget_gates() -> (
    None
):
    """KB65-07-02/06: Non-Strong, unfinished/flat index, missing exhaustion page, wrong pins, >90s fail closed."""
    cids, rows = _make_synthetic_rows(count=3)
    binding = _default_binding()

    # 1. Wrong model / revision / dimension / index fingerprint / knowledge policy fingerprint
    for bad_kw in (
        {"embedding_model_id": "other/model"},
        {"embedding_revision": "0" * 40},
        {"embedding_dimension": 768},
        {"index_config_fingerprint": "9" * 64},
        {"knowledge_policy_fingerprint": "9" * 64},
    ):
        stager = IsolatedMilvusGenerationStager(
            binding=binding,
            store=InMemoryIsolatedMilvusStore(),
            ledger=AuthenticatedOwnershipLedger(
                binding=binding, hmac_key=HMAC_TEST_KEY
            ),
        )
        with pytest.raises(MilvusStagingError) as exc_shape:
            stager.stage_and_verify_generation(
                tenant_id=TENANT_ID,
                corpus_generation_id=GEN_ID,
                activation_epoch=1,
                attempt_count=1,
                claim_token=CLAIM_TOKEN,
                manifest_fingerprint=MANIFEST_FP,
                embedding_artifact_sha256=ARTIFACT_SHA,
                eligible_chunk_ids=cids,
                staged_rows=rows,
                claimed_at=CLAIMED_AT,
                claim_expires_at=CLAIM_EXPIRES_AT,
                verified_at=VERIFIED_AT,
                db_now=DB_NOW,
                **bad_kw,  # type: ignore[arg-type]
            )
        assert (
            exc_shape.value.record.rejection_code
            == MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH
        )

    # 2. Non-Strong consistency page ("Bounded") fails closed
    class _WeakConsistencyStore(InMemoryIsolatedMilvusStore):
        def load_collection(self, locator: str) -> None:
            super().load_collection(locator)
            self._collections[locator].consistency_override = "Bounded"

    with pytest.raises(MilvusStagingError) as exc_weak:
        IsolatedMilvusGenerationStager(
            binding=binding,
            store=_WeakConsistencyStore(),
            ledger=AuthenticatedOwnershipLedger(
                binding=binding, hmac_key=HMAC_TEST_KEY
            ),
        ).stage_and_verify_generation(
            tenant_id=TENANT_ID,
            corpus_generation_id=GEN_ID,
            activation_epoch=1,
            attempt_count=1,
            claim_token=CLAIM_TOKEN,
            manifest_fingerprint=MANIFEST_FP,
            embedding_artifact_sha256=ARTIFACT_SHA,
            eligible_chunk_ids=cids,
            staged_rows=rows,
            claimed_at=CLAIMED_AT,
            claim_expires_at=CLAIM_EXPIRES_AT,
            verified_at=VERIFIED_AT,
            db_now=DB_NOW,
        )
    assert (
        exc_weak.value.record.rejection_code
        == MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY
    )

    # 3. Unfinished HNSW index (pending_rows > 0) AND flat fallback both fail closed
    for idx_patch, exp_code in (
        (
            {"state": "InProgress", "pending_rows": 1},
            MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY,
        ),
        (
            {"index_type": "FLAT"},
            MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH,
        ),
    ):

        class _BadIndexStore(InMemoryIsolatedMilvusStore):
            def flush_and_build_hnsw_index(
                self, *, locator: str, policy: Any
            ) -> MilvusIndexDescriptor:
                idx = super().flush_and_build_hnsw_index(locator=locator, policy=policy)
                bad_idx = replace(idx, **idx_patch)  # type: ignore[arg-type]
                self._collections[locator].index = bad_idx
                return bad_idx

        with pytest.raises(MilvusStagingError) as exc_idx:
            IsolatedMilvusGenerationStager(
                binding=binding,
                store=_BadIndexStore(),
                ledger=AuthenticatedOwnershipLedger(
                    binding=binding, hmac_key=HMAC_TEST_KEY
                ),
            ).stage_and_verify_generation(
                tenant_id=TENANT_ID,
                corpus_generation_id=GEN_ID,
                activation_epoch=1,
                attempt_count=1,
                claim_token=CLAIM_TOKEN,
                manifest_fingerprint=MANIFEST_FP,
                embedding_artifact_sha256=ARTIFACT_SHA,
                eligible_chunk_ids=cids,
                staged_rows=rows,
                claimed_at=CLAIMED_AT,
                claim_expires_at=CLAIM_EXPIRES_AT,
                verified_at=VERIFIED_AT,
                db_now=DB_NOW,
            )
        assert exc_idx.value.record.rejection_code == exp_code

    # 4. Omitted empty exhaustion page fails closed
    class _NoExhaustionStore(InMemoryIsolatedMilvusStore):
        def load_collection(self, locator: str) -> None:
            super().load_collection(locator)
            self._collections[locator].omit_exhaustion_page = True

    with pytest.raises(MilvusStagingError) as exc_exh:
        IsolatedMilvusGenerationStager(
            binding=binding,
            store=_NoExhaustionStore(),
            ledger=AuthenticatedOwnershipLedger(
                binding=binding, hmac_key=HMAC_TEST_KEY
            ),
        ).stage_and_verify_generation(
            tenant_id=TENANT_ID,
            corpus_generation_id=GEN_ID,
            activation_epoch=1,
            attempt_count=1,
            claim_token=CLAIM_TOKEN,
            manifest_fingerprint=MANIFEST_FP,
            embedding_artifact_sha256=ARTIFACT_SHA,
            eligible_chunk_ids=cids,
            staged_rows=rows,
            claimed_at=CLAIMED_AT,
            claim_expires_at=CLAIM_EXPIRES_AT,
            verified_at=VERIFIED_AT,
            db_now=DB_NOW,
        )
    assert (
        exc_exh.value.record.rejection_code
        == MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY
    )

    # 5. Readback pass > 90 s fails closed with READBACK_BUDGET_EXCEEDED
    ticks = iter([1000.0, 1000.0 + MILVUS_MAX_READBACK_PASS_SECONDS + 1.0])
    with pytest.raises(MilvusStagingError) as exc_slow:
        IsolatedMilvusGenerationStager(
            binding=binding,
            store=InMemoryIsolatedMilvusStore(),
            ledger=AuthenticatedOwnershipLedger(
                binding=binding, hmac_key=HMAC_TEST_KEY
            ),
            clock_monotonic=lambda: next(ticks),
        ).stage_and_verify_generation(
            tenant_id=TENANT_ID,
            corpus_generation_id=GEN_ID,
            activation_epoch=1,
            attempt_count=1,
            claim_token=CLAIM_TOKEN,
            manifest_fingerprint=MANIFEST_FP,
            embedding_artifact_sha256=ARTIFACT_SHA,
            eligible_chunk_ids=cids,
            staged_rows=rows,
            claimed_at=CLAIMED_AT,
            claim_expires_at=CLAIM_EXPIRES_AT,
            verified_at=VERIFIED_AT,
            db_now=DB_NOW,
        )
    assert (
        exc_slow.value.record.rejection_code
        == MilvusStagingRejectionCode.READBACK_BUDGET_EXCEEDED
    )


# ============================================================================
# 5. WRITER FENCING, STALE WORKERS & INCOMPLETE INVISIBILITY (EXIT GATE 3)
# ============================================================================


def test_mi1_kb65_07_04_stale_worker_concurrent_conflict_and_incomplete_invisibility() -> (
    None
):
    """KB65-07-04: Stale/revoked writers rejected; concurrent attempt rejected; non-ACTIVE invisible."""
    cids, rows = _make_synthetic_rows(count=3)
    binding = _default_binding()
    store = InMemoryIsolatedMilvusStore()
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_TEST_KEY)

    # Capture writer token during staging to simulate a stale worker attempting late write
    captured_writers: list[Any] = []
    orig_create = store.create_isolated_collection

    def _spy_create(**kwargs: Any) -> Any:
        sid, tok = orig_create(**kwargs)
        captured_writers.append(tok)
        return sid, tok

    store.create_isolated_collection = _spy_create  # type: ignore[method-assign]

    stager = IsolatedMilvusGenerationStager(binding=binding, store=store, ledger=ledger)
    res = stager.stage_and_verify_generation(
        tenant_id=TENANT_ID,
        corpus_generation_id=GEN_ID,
        activation_epoch=1,
        attempt_count=1,
        claim_token=CLAIM_TOKEN,
        manifest_fingerprint=MANIFEST_FP,
        embedding_artifact_sha256=ARTIFACT_SHA,
        eligible_chunk_ids=cids,
        staged_rows=rows,
        claimed_at=CLAIMED_AT,
        claim_expires_at=CLAIM_EXPIRES_AT,
        verified_at=VERIFIED_AT,
        db_now=DB_NOW,
    )
    stale_writer = captured_writers[0]
    sample_row = MilvusPhysicalRow(
        chunk_id=str(cids[0]),
        tenant_id=str(TENANT_ID),
        corpus_generation_id=str(GEN_ID),
        owner_sha256=res.index_manifest.owner_sha256,
        manifest_sha256=MANIFEST_FP,
        artifact_sha256=ARTIFACT_SHA,
        index_sha256=res.index_manifest.index_config_fingerprint,
        chunk_sha256=rows[0].chunk_text_sha256,
        vector_sha256=rows[0].vector_sha256,
        embedding=rows[0].vector_values,
    )

    # 1. Stale worker cannot modify verified target
    with pytest.raises(MilvusStagingError) as exc_stale:
        store.insert_batch(stale_writer, (sample_row,))
    assert (
        exc_stale.value.record.rejection_code
        == MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE
    )

    # 2. Second concurrent worker cannot re-create or overwrite the same attempt
    with pytest.raises(MilvusStagingError) as exc_dup:
        stager.stage_and_verify_generation(
            tenant_id=TENANT_ID,
            corpus_generation_id=GEN_ID,
            activation_epoch=1,
            attempt_count=1,
            claim_token=CLAIM_TOKEN,
            manifest_fingerprint=MANIFEST_FP,
            embedding_artifact_sha256=ARTIFACT_SHA,
            eligible_chunk_ids=cids,
            staged_rows=rows,
            claimed_at=CLAIMED_AT,
            claim_expires_at=CLAIM_EXPIRES_AT,
            verified_at=VERIFIED_AT,
            db_now=DB_NOW,
        )
    assert (
        exc_dup.value.record.rejection_code
        == MilvusStagingRejectionCode.CONCURRENT_OR_DUPLICATE_WRITER_CONFLICT
    )

    # 3. After ACTIVE promotion, stale worker STILL cannot modify active target
    assert res.index_manifest.locator is not None
    assert res.index_manifest.server_collection_id is not None
    store.mark_reader_visible_after_active_seal(
        locator=res.index_manifest.locator,
        server_collection_id=res.index_manifest.server_collection_id,
    )
    with pytest.raises(MilvusStagingError) as exc_stale_active:
        store.insert_batch(stale_writer, (sample_row,))
    assert (
        exc_stale_active.value.record.rejection_code
        == MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE
    )

    # 4. Incomplete / non-ACTIVE states remain strictly invisible to ColdStartMilvusTargetResolver
    resolver = ColdStartMilvusTargetResolver(
        binding=binding, store=store, ledger=ledger
    )
    for non_active_state in (
        CorpusGenerationState.STAGING,
        CorpusGenerationState.VERIFYING,
        CorpusGenerationState.FAILED,
        CorpusGenerationState.SUPERSEDED,
        CorpusGenerationState.RETIRED,
    ):
        proj = _build_projection_from_result(res, state=non_active_state)
        with pytest.raises(MilvusStagingError) as exc_vis:
            resolver.resolve_active_target(proj)
        assert (
            exc_vis.value.record.rejection_code
            == MilvusStagingRejectionCode.TARGET_NOT_VISIBLE_TO_READERS
        )

    # 5. Broken store failing to reject post-revoke write fails closed & quarantines
    class _BrokenFenceStore(InMemoryIsolatedMilvusStore):
        def stop_and_revoke_writes(self, writer: Any) -> None:
            # Deliberately leave active_writer_id intact!
            self._collections[writer.locator].writes_stopped = False

    broken_store = _BrokenFenceStore()
    with pytest.raises(MilvusStagingError) as exc_fence:
        IsolatedMilvusGenerationStager(
            binding=binding,
            store=broken_store,
            ledger=AuthenticatedOwnershipLedger(
                binding=binding, hmac_key=HMAC_TEST_KEY
            ),
        ).stage_and_verify_generation(
            tenant_id=TENANT_ID,
            corpus_generation_id=GEN_ID,
            activation_epoch=1,
            attempt_count=1,
            claim_token=CLAIM_TOKEN,
            manifest_fingerprint=MANIFEST_FP,
            embedding_artifact_sha256=ARTIFACT_SHA,
            eligible_chunk_ids=cids,
            staged_rows=rows,
            claimed_at=CLAIMED_AT,
            claim_expires_at=CLAIM_EXPIRES_AT,
            verified_at=VERIFIED_AT,
            db_now=DB_NOW,
        )
    assert (
        exc_fence.value.record.rejection_code
        == MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE
    )
    assert broken_store.describe_collection(FROZEN_ORACLE_LOCATOR).quarantined is True


# ============================================================================
# 6. COLD-START RESOLUTION, SEAL MUTATION & LEDGER TAMPER (KB65-06-01/03/04)
# ============================================================================


def test_mi1_kb65_06_01_03_04_cold_start_seal_swap_and_ledger_integrity() -> None:
    """KB65-06-01/03/04: Cold resolver works without claim secret; rejects collection ID swap & ledger tamper."""
    cids, rows = _make_synthetic_rows(count=4)
    binding = _default_binding()
    store = InMemoryIsolatedMilvusStore()
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_TEST_KEY)
    res = IsolatedMilvusGenerationStager(
        binding=binding, store=store, ledger=ledger
    ).stage_and_verify_generation(
        tenant_id=TENANT_ID,
        corpus_generation_id=GEN_ID,
        activation_epoch=1,
        attempt_count=1,
        claim_token=CLAIM_TOKEN,
        manifest_fingerprint=MANIFEST_FP,
        embedding_artifact_sha256=ARTIFACT_SHA,
        eligible_chunk_ids=cids,
        staged_rows=rows,
        claimed_at=CLAIMED_AT,
        claim_expires_at=CLAIM_EXPIRES_AT,
        verified_at=VERIFIED_AT,
        db_now=DB_NOW,
    )
    proj = _build_projection_from_result(res, state=CorpusGenerationState.ACTIVE)

    # Fresh cold-start resolver (no process cache, no claim_token!) succeeds
    cold_resolver = ColdStartMilvusTargetResolver(
        binding=binding, store=store, ledger=ledger
    )
    reader_cap = cold_resolver.resolve_active_target(proj)
    assert reader_cap is not None
    assert reader_cap.locator == FROZEN_ORACLE_LOCATOR
    assert reader_cap.server_collection_id == res.index_manifest.server_collection_id
    assert not hasattr(reader_cap, "claim_token")

    # KB65-06-04: Wrong HMAC key fails closed
    with pytest.raises(MilvusStagingError) as exc_key:
        cold_resolver.resolve_active_target(proj, hmac_key=ALT_HMAC_KEY)
    assert (
        exc_key.value.record.rejection_code
        == MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID
    )

    # KB65-06-03: Swapping server_collection_id while preserving locator & entity count fails closed
    assert res.index_manifest.locator is not None
    orig_sid = store._collections[res.index_manifest.locator].server_collection_id
    store._collections[
        res.index_manifest.locator
    ].server_collection_id = "999999999999999999"
    with pytest.raises(MilvusStagingError) as exc_swap:
        cold_resolver.resolve_active_target(proj)
    assert (
        exc_swap.value.record.rejection_code
        == MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID
    )
    store._collections[res.index_manifest.locator].server_collection_id = orig_sid

    # KB65-06-04: Anti-rollback anchor mismatch fails closed
    ledger._anchor_seq -= 1
    with pytest.raises(MilvusStagingError) as exc_roll:
        cold_resolver.resolve_active_target(proj)
    assert (
        exc_roll.value.record.rejection_code
        == MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID
    )


# ============================================================================
# 7. RECEIPT CORRUPTION, EXPLICIT EMPTY & LAZY PYMILVUS GATE (KB65-07-05/07)
# ============================================================================


def test_mi1_kb65_07_05_receipt_corruption_and_claim_window_rejected() -> None:
    """KB65-07-05: Every receipt mutation, deletion, extra field, or expired timestamp fails closed."""
    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)
    cids, _ = _make_synthetic_rows(count=2)
    cids_sha = compute_milvus_verified_chunk_ids_sha256(cids)
    ev_sha = "d" * 64

    # Verified_at == claim_expires_at (equality expires) rejected at build
    with pytest.raises(MilvusStagingError) as exc_win:
        build_milvus_verification_receipt(
            tenant_id=TENANT_ID,
            corpus_generation_id=GEN_ID,
            activation_epoch=1,
            claim_token=CLAIM_TOKEN,
            attempt_count=1,
            manifest_fingerprint=MANIFEST_FP,
            knowledge_policy_fingerprint=kp_fp,
            embedding_model_id=PINNED_BGE_M3_MODEL_ID,
            embedding_revision=PINNED_BGE_M3_REVISION,
            embedding_artifact_sha256=ARTIFACT_SHA,
            embedding_dimension=PINNED_BGE_M3_DIMENSION,
            index_config_fingerprint=idx_fp,
            verified_chunk_count=2,
            verified_chunk_ids_sha256=cids_sha,
            verified_at=CLAIM_EXPIRES_AT,
            verification_evidence_sha256=ev_sha,
            claimed_at=CLAIMED_AT,
            claim_expires_at=CLAIM_EXPIRES_AT,
            db_now=CLAIM_EXPIRES_AT + timedelta(seconds=1),
        )
    assert (
        exc_win.value.record.rejection_code
        == MilvusStagingRejectionCode.RECEIPT_VALIDATION_FAILED
    )

    valid_bytes, _ = build_milvus_verification_receipt(
        tenant_id=TENANT_ID,
        corpus_generation_id=GEN_ID,
        activation_epoch=1,
        claim_token=CLAIM_TOKEN,
        attempt_count=1,
        manifest_fingerprint=MANIFEST_FP,
        knowledge_policy_fingerprint=kp_fp,
        embedding_model_id=PINNED_BGE_M3_MODEL_ID,
        embedding_revision=PINNED_BGE_M3_REVISION,
        embedding_artifact_sha256=ARTIFACT_SHA,
        embedding_dimension=PINNED_BGE_M3_DIMENSION,
        index_config_fingerprint=idx_fp,
        verified_chunk_count=2,
        verified_chunk_ids_sha256=cids_sha,
        verified_at=VERIFIED_AT,
        verification_evidence_sha256=ev_sha,
        claimed_at=CLAIMED_AT,
        claim_expires_at=CLAIM_EXPIRES_AT,
        db_now=DB_NOW,
    )
    base_obj = json.loads(valid_bytes.decode("utf-8"))

    # Add unknown field OR delete any key -> service.validate_verification_receipt rejects even with recomputed outer SHA!
    corrupted_variants = [{**base_obj, "locator": FROZEN_ORACLE_LOCATOR}]
    for k in base_obj:
        mut = dict(base_obj)
        del mut[k]
        corrupted_variants.append(mut)

    for variant in corrupted_variants:
        raw = json.dumps(
            variant, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        with pytest.raises(KnowledgeLifecycleError):
            validate_verification_receipt(
                receipt_bytes=raw,
                receipt_sha256=hashlib.sha256(raw).hexdigest(),
                verified_at=VERIFIED_AT,
                verified_chunk_count=2,
                tenant_id=TENANT_ID,
                corpus_generation_id=GEN_ID,
                activation_epoch=1,
                claim_token=CLAIM_TOKEN,
                attempt_count=1,
                manifest_fingerprint=MANIFEST_FP,
                knowledge_policy_fingerprint=kp_fp,
                embedding_model_id=PINNED_BGE_M3_MODEL_ID,
                embedding_revision=PINNED_BGE_M3_REVISION,
                embedding_artifact_sha256=ARTIFACT_SHA,
                embedding_dimension=PINNED_BGE_M3_DIMENSION,
                index_config_fingerprint=idx_fp,
                eligible_chunk_ids=cids,
                claimed_at=CLAIMED_AT,
                claim_expires_at=CLAIM_EXPIRES_AT,
                db_now=DB_NOW,
            )


def test_mi1_kb65_07_07_explicit_empty_generation_and_lazy_pymilvus_deferral_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KB65-07-07 & Option A: Approved empty pair creates zero physical collection; pymilvus stays deferred."""
    binding = _default_binding()
    store = InMemoryIsolatedMilvusStore()
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_TEST_KEY)
    stager = IsolatedMilvusGenerationStager(binding=binding, store=store, ledger=ledger)

    # Unapproved empty or mismatched pair fails closed
    cids_1, rows_1 = _make_synthetic_rows(count=1)
    for bad_empty_kwargs in (
        {
            "explicit_empty": True,
            "empty_corpus_approved": False,
            "eligible_chunk_ids": (),
            "staged_rows": (),
        },
        {
            "explicit_empty": False,
            "empty_corpus_approved": True,
            "eligible_chunk_ids": (),
            "staged_rows": (),
        },
        {
            "explicit_empty": True,
            "empty_corpus_approved": True,
            "eligible_chunk_ids": cids_1,
            "staged_rows": (),
        },
        {
            "explicit_empty": True,
            "empty_corpus_approved": True,
            "eligible_chunk_ids": (),
            "staged_rows": rows_1,
        },
    ):
        with pytest.raises(MilvusStagingError) as exc_e:
            stager.stage_and_verify_generation(
                tenant_id=TENANT_ID,
                corpus_generation_id=GEN_ID,
                activation_epoch=1,
                attempt_count=1,
                claim_token=CLAIM_TOKEN,
                manifest_fingerprint=MANIFEST_FP,
                embedding_artifact_sha256=ARTIFACT_SHA,
                claimed_at=CLAIMED_AT,
                claim_expires_at=CLAIM_EXPIRES_AT,
                verified_at=VERIFIED_AT,
                db_now=DB_NOW,
                **bad_empty_kwargs,  # type: ignore[arg-type]
            )
        assert (
            exc_e.value.record.rejection_code
            == MilvusStagingRejectionCode.EXPLICIT_EMPTY_VIOLATION
        )

    # Approved empty pair succeeds with ZERO physical collection and valid native receipt
    empty_res = stager.stage_and_verify_generation(
        tenant_id=TENANT_ID,
        corpus_generation_id=GEN_ID,
        activation_epoch=1,
        attempt_count=1,
        claim_token=CLAIM_TOKEN,
        manifest_fingerprint=MANIFEST_FP,
        embedding_artifact_sha256=ARTIFACT_SHA,
        eligible_chunk_ids=(),
        staged_rows=(),
        claimed_at=CLAIMED_AT,
        claim_expires_at=CLAIM_EXPIRES_AT,
        verified_at=VERIFIED_AT,
        db_now=DB_NOW,
        explicit_empty=True,
        empty_corpus_approved=True,
    )
    assert empty_res.explicit_empty is True
    assert empty_res.index_manifest.locator is None
    assert empty_res.index_manifest.server_collection_id is None
    assert empty_res.index_manifest.schema_digest is None
    assert empty_res.index_manifest.row_root_sha256 == FROZEN_ORACLE_EMPTY_ROW_ROOT
    assert empty_res.verified_chunk_ids_sha256 == FROZEN_ORACLE_EMPTY_VERIFIED_IDS
    assert not store.has_collection(FROZEN_ORACLE_LOCATOR)

    cfg = default_knowledge_policy_config()
    validate_verification_receipt(
        receipt_bytes=empty_res.receipt_bytes,
        receipt_sha256=empty_res.receipt_sha256,
        verified_at=empty_res.verified_at,
        verified_chunk_count=0,
        tenant_id=TENANT_ID,
        corpus_generation_id=GEN_ID,
        activation_epoch=1,
        claim_token=CLAIM_TOKEN,
        attempt_count=1,
        manifest_fingerprint=MANIFEST_FP,
        knowledge_policy_fingerprint=compute_knowledge_policy_fingerprint(cfg),
        embedding_model_id=PINNED_BGE_M3_MODEL_ID,
        embedding_revision=PINNED_BGE_M3_REVISION,
        embedding_artifact_sha256=ARTIFACT_SHA,
        embedding_dimension=PINNED_BGE_M3_DIMENSION,
        index_config_fingerprint=compute_index_config_fingerprint(cfg),
        eligible_chunk_ids=(),
        claimed_at=CLAIMED_AT,
        claim_expires_at=CLAIM_EXPIRES_AT,
        db_now=DB_NOW,
    )
    resolver = ColdStartMilvusTargetResolver(
        binding=binding, store=store, ledger=ledger
    )
    assert (
        resolver.resolve_active_target(
            _build_projection_from_result(empty_res, state=CorpusGenerationState.ACTIVE)
        )
        is None
    )

    # Option A LazyPymilvusVectorStoreAdapter security & AMD-P1-02 deferral gates
    for bad_uri, bad_tok in (
        ("milvus_lite.db", "strong-operator-token-xyz"),
        ("http://10.20.30.40:19530", "strong-operator-token-xyz"),
        ("http://127.0.0.1:19530", "root:Milvus"),
        ("http://127.0.0.1:19530", ""),
    ):
        with pytest.raises(MilvusStagingError) as exc_cfg:
            LazyPymilvusVectorStoreAdapter(
                uri=bad_uri, auth_token=bad_tok, binding=binding
            )
        assert (
            exc_cfg.value.record.rejection_code
            == MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID
        )

    assert "pymilvus" not in sys.modules
    orig_import = importlib.import_module

    def _deny_pymilvus(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "pymilvus":
            raise ImportError("simulated missing pymilvus")
        return orig_import(name, *args, **kwargs)

    monkeypatch.setattr(importlib, "import_module", _deny_pymilvus)
    with pytest.raises(MilvusStagingError) as exc_def:
        LazyPymilvusVectorStoreAdapter(
            uri="http://127.0.0.1:19530",
            auth_token="isolated-operator-token-not-default",
            binding=binding,
        )
    assert (
        exc_def.value.record.rejection_code
        == MilvusStagingRejectionCode.RUNTIME_DEPENDENCY_DEFERRED
    )
    assert (
        exc_def.value.record.detail_code
        == "PYMILVUS_NOT_INSTALLED_DEFERRED_TO_AMD_P1_02"
    )


# ============================================================================
# 8. TASK 6.5-MI1-R1 REGRESSION TESTS (BLK-01..03, NB-01)
# ============================================================================


def test_mi1_r1_blk01_lazy_pymilvus_blocks_userinfo_ssrf_and_case_default_creds() -> (
    None
):
    """BLK-6.5-MI1-01: RFC 3986 @ userinfo SSRF URIs, bad ports, and uppercase default tokens fail closed."""
    binding = _default_binding()
    for bad_uri, bad_tok in (
        ("http://127.0.0.1:19530@evil.com", "isolated-operator-token-not-default"),
        ("http://[::1]:19530@evil.com", "isolated-operator-token-not-default"),
        ("http://localhost:19530/extra?x=1", "isolated-operator-token-not-default"),
        ("http://127.0.0.1:70000", "isolated-operator-token-not-default"),
        ("http://127.0.0.1:0", "isolated-operator-token-not-default"),
        ("http://127.0.0.1", "isolated-operator-token-not-default"),
        ("http://127.0.0.1:19530", "ROOT:MILVUS"),
        ("http://127.0.0.1:19530", "short-tok"),
        ("http://127.0.0.1:19530", "token with space 123456"),
    ):
        with pytest.raises(MilvusStagingError) as exc_info:
            LazyPymilvusVectorStoreAdapter(
                uri=bad_uri, auth_token=bad_tok, binding=binding
            )
        assert (
            exc_info.value.record.rejection_code
            == MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID
        )


def test_mi1_r1_blk02_cold_resolver_enforces_strict_int_policy_pins_and_hnsw_params() -> (
    None
):
    """BLK-6.5-MI1-02: Cold resolver rejects bool empty, wrong empty IDs/physical target, wrong pins & HNSW drift."""
    binding = _default_binding()

    # 1. Empty ACTIVE checks: bool count, wrong verified_chunk_ids_sha256, or rogue physical target
    store_e = InMemoryIsolatedMilvusStore()
    ledger_e = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_TEST_KEY)
    empty_res = IsolatedMilvusGenerationStager(
        binding=binding, store=store_e, ledger=ledger_e
    ).stage_and_verify_generation(
        tenant_id=TENANT_ID,
        corpus_generation_id=GEN_ID,
        activation_epoch=1,
        attempt_count=1,
        claim_token=CLAIM_TOKEN,
        manifest_fingerprint=MANIFEST_FP,
        embedding_artifact_sha256=ARTIFACT_SHA,
        eligible_chunk_ids=(),
        staged_rows=(),
        claimed_at=CLAIMED_AT,
        claim_expires_at=CLAIM_EXPIRES_AT,
        verified_at=VERIFIED_AT,
        db_now=DB_NOW,
        explicit_empty=True,
        empty_corpus_approved=True,
    )
    resolver_e = ColdStartMilvusTargetResolver(
        binding=binding, store=store_e, ledger=ledger_e
    )
    good_empty_proj = _build_projection_from_result(
        empty_res, state=CorpusGenerationState.ACTIVE
    )

    with pytest.raises(MilvusStagingError) as exc_bool:
        resolver_e.resolve_active_target(
            replace(good_empty_proj, eligible_chunk_count=False)  # type: ignore[arg-type]
        )
    assert (
        exc_bool.value.record.rejection_code
        == MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID
    )

    with pytest.raises(MilvusStagingError) as exc_eids:
        resolver_e.resolve_active_target(
            replace(good_empty_proj, verified_chunk_ids_sha256="f" * 64)
        )
    assert (
        exc_eids.value.record.rejection_code
        == MilvusStagingRejectionCode.EXPLICIT_EMPTY_VIOLATION
    )

    # Create a rogue physical collection at the empty target's locator -> MUST reject!
    store_e.create_isolated_collection(
        locator=FROZEN_ORACLE_LOCATOR,
        owner_sha256=empty_res.index_manifest.owner_sha256,
        schema_digest=MILVUS_PHYSICAL_SCHEMA_DIGEST,
        attempt_count=1,
    )
    with pytest.raises(MilvusStagingError) as exc_rogue:
        resolver_e.resolve_active_target(good_empty_proj)
    assert (
        exc_rogue.value.record.rejection_code
        == MilvusStagingRejectionCode.EXPLICIT_EMPTY_VIOLATION
    )

    # 2. Non-empty ACTIVE checks: wrong policy/index fp or mutated HNSW m/ef_construction rejected
    cids, rows = _make_synthetic_rows(count=2)
    store_ne = InMemoryIsolatedMilvusStore()
    ledger_ne = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_TEST_KEY)
    ne_res = IsolatedMilvusGenerationStager(
        binding=binding, store=store_ne, ledger=ledger_ne
    ).stage_and_verify_generation(
        tenant_id=TENANT_ID,
        corpus_generation_id=GEN_ID,
        activation_epoch=1,
        attempt_count=1,
        claim_token=CLAIM_TOKEN,
        manifest_fingerprint=MANIFEST_FP,
        embedding_artifact_sha256=ARTIFACT_SHA,
        eligible_chunk_ids=cids,
        staged_rows=rows,
        claimed_at=CLAIMED_AT,
        claim_expires_at=CLAIM_EXPIRES_AT,
        verified_at=VERIFIED_AT,
        db_now=DB_NOW,
    )
    resolver_ne = ColdStartMilvusTargetResolver(
        binding=binding, store=store_ne, ledger=ledger_ne
    )
    ne_proj = _build_projection_from_result(ne_res, state=CorpusGenerationState.ACTIVE)

    with pytest.raises(MilvusStagingError) as exc_fp:
        resolver_ne.resolve_active_target(
            replace(ne_proj, index_config_fingerprint="9" * 64)
        )
    assert (
        exc_fp.value.record.rejection_code
        == MilvusStagingRejectionCode.SCHEMA_OR_INDEX_MISMATCH
    )

    assert ne_res.index_manifest.locator is not None
    orig_idx = store_ne._collections[ne_res.index_manifest.locator].index
    assert orig_idx is not None
    store_ne._collections[ne_res.index_manifest.locator].index = replace(
        orig_idx, m=4, ef_construction=16
    )
    with pytest.raises(MilvusStagingError) as exc_hnsw:
        resolver_ne.resolve_active_target(ne_proj)
    assert (
        exc_hnsw.value.record.rejection_code
        == MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID
    )


def test_mi1_r1_blk03_and_nb01_forged_vcid_nonfinite_clock_and_immutable_ledger_entries() -> (
    None
):
    """BLK-6.5-MI1-03 & NB-6.5-MI1-01: Forged vector_content_id, NaN clock/score rejected; ledger entries deep-copied."""
    binding = _default_binding()
    cids, rows = _make_synthetic_rows(count=2)

    # 1. Forged vector_content_id rejected before collection creation
    forged_rows = (replace(rows[0], vector_content_id="e" * 64), rows[1])
    store_f = InMemoryIsolatedMilvusStore()
    ledger_f = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_TEST_KEY)
    with pytest.raises(MilvusStagingError) as exc_vcid:
        IsolatedMilvusGenerationStager(
            binding=binding, store=store_f, ledger=ledger_f
        ).stage_and_verify_generation(
            tenant_id=TENANT_ID,
            corpus_generation_id=GEN_ID,
            activation_epoch=1,
            attempt_count=1,
            claim_token=CLAIM_TOKEN,
            manifest_fingerprint=MANIFEST_FP,
            embedding_artifact_sha256=ARTIFACT_SHA,
            eligible_chunk_ids=cids,
            staged_rows=forged_rows,
            claimed_at=CLAIMED_AT,
            claim_expires_at=CLAIM_EXPIRES_AT,
            verified_at=VERIFIED_AT,
            db_now=DB_NOW,
        )
    assert (
        exc_vcid.value.record.rejection_code
        == MilvusStagingRejectionCode.READBACK_VECTOR_OR_METADATA_MISMATCH
    )
    assert exc_vcid.value.record.detail_code == "STAGED_ROW_VECTOR_CONTENT_ID_MISMATCH"
    assert not store_f.has_collection(FROZEN_ORACLE_LOCATOR)

    # 2. NaN start clock fails closed with READBACK_BUDGET_EXCEEDED
    with pytest.raises(MilvusStagingError) as exc_nan_clk:
        IsolatedMilvusGenerationStager(
            binding=binding,
            store=InMemoryIsolatedMilvusStore(),
            ledger=AuthenticatedOwnershipLedger(
                binding=binding, hmac_key=HMAC_TEST_KEY
            ),
            clock_monotonic=lambda: float("nan"),
        ).stage_and_verify_generation(
            tenant_id=TENANT_ID,
            corpus_generation_id=GEN_ID,
            activation_epoch=1,
            attempt_count=1,
            claim_token=CLAIM_TOKEN,
            manifest_fingerprint=MANIFEST_FP,
            embedding_artifact_sha256=ARTIFACT_SHA,
            eligible_chunk_ids=cids,
            staged_rows=rows,
            claimed_at=CLAIMED_AT,
            claim_expires_at=CLAIM_EXPIRES_AT,
            verified_at=VERIFIED_AT,
            db_now=DB_NOW,
        )
    assert (
        exc_nan_clk.value.record.rejection_code
        == MilvusStagingRejectionCode.READBACK_BUDGET_EXCEEDED
    )

    # 3. NB-6.5-MI1-01: Mutating returned entry.record dict cannot corrupt internal ledger state
    ledger_imm = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_TEST_KEY)
    returned = ledger_imm.append("CREATE_INTENT", {"locator": FROZEN_ORACLE_LOCATOR})
    returned.record["tampered"] = True
    ledger_imm.entries[0].record["tampered_again"] = True
    ledger_imm.verify_integrity()
    assert "tampered" not in ledger_imm.entries[0].record
    assert "tampered_again" not in ledger_imm.entries[0].record


# ============================================================================
# 9. TASK 6.5-MI1-R2 REAL PYMILVUS ADAPTER PORT IMPLEMENTATION TESTS
# ============================================================================


class _FakeMilvusSchema:
    def __init__(
        self,
        *,
        auto_id: bool,
        enable_dynamic_field: bool,
        description: str,
    ) -> None:
        self.auto_id = auto_id
        self.enable_dynamic_field = enable_dynamic_field
        self.description = description
        self.fields: list[dict[str, Any]] = []

    def add_field(
        self,
        *,
        field_name: str,
        datatype: Any,
        max_length: int | None = None,
        dim: int | None = None,
        is_primary: bool = False,
    ) -> None:
        params: dict[str, Any] = {}
        if max_length is not None:
            params["max_length"] = max_length
        if dim is not None:
            params["dim"] = dim
        self.fields.append(
            {
                "name": field_name,
                "type": datatype,
                "params": params,
                "is_primary": is_primary,
                "is_partition_key": False,
            }
        )


class _FakeIndexParams:
    def __init__(self) -> None:
        self.specs: list[dict[str, Any]] = []

    def add_index(
        self,
        *,
        field_name: str,
        index_type: str,
        metric_type: str,
        index_name: str,
        params: dict[str, Any],
    ) -> None:
        self.specs.append(
            {
                "field_name": field_name,
                "index_type": index_type,
                "metric_type": metric_type,
                "index_name": index_name,
                "params": dict(params),
            }
        )


class _FakeQueryIterator:
    def __init__(self, rows: list[dict[str, Any]], batch_size: int) -> None:
        self._rows = list(rows)
        self._batch_size = batch_size
        self._pos = 0
        self.closed = False

    def next(self) -> list[dict[str, Any]]:
        if self._pos >= len(self._rows):
            return []
        chunk = self._rows[self._pos : self._pos + self._batch_size]
        self._pos += len(chunk)
        return chunk

    def close(self) -> None:
        self.closed = True


class _FakeMilvusServerBackend:
    """In-process stateful Milvus 2.4.5 RPC backend faithfully mirroring pymilvus.MilvusClient."""

    def __init__(self) -> None:
        self.collections: dict[str, dict[str, Any]] = {}
        self._next_cid = 450000000000000100

    def make_client(
        self,
        _pymilvus_mod: Any,
        uri: str,
        token: str,
        db_name: str,
        timeout: float,
    ) -> Any:
        server = self

        class _Client:
            def __init__(self) -> None:
                self.uri = uri
                self.token = token
                self.db_name = db_name
                self.timeout = timeout
                self.closed = False

            def close(self) -> None:
                self.closed = True

            def has_collection(
                self, *, collection_name: str, timeout: float = 15.0
            ) -> bool:
                return collection_name in server.collections

            def create_schema(
                self,
                *,
                auto_id: bool,
                enable_dynamic_field: bool,
                description: str,
            ) -> _FakeMilvusSchema:
                return _FakeMilvusSchema(
                    auto_id=auto_id,
                    enable_dynamic_field=enable_dynamic_field,
                    description=description,
                )

            def create_collection(
                self,
                *,
                collection_name: str,
                schema: _FakeMilvusSchema,
                shards_num: int,
                consistency_level: str,
                timeout: float = 15.0,
            ) -> None:
                cid = server._next_cid
                server._next_cid += 1
                server.collections[collection_name] = {
                    "collection_id": cid,
                    "schema": schema,
                    "shards_num": shards_num,
                    "consistency_level": 0 if consistency_level == "Strong" else 2,
                    "partitions": ["_default"],
                    "properties": {},
                    "rows": [],
                    "flushed": False,
                    "loaded": False,
                    "indexes": {},
                }

            def insert(
                self,
                *,
                collection_name: str,
                data: list[dict[str, Any]],
                timeout: float = 15.0,
            ) -> dict[str, Any]:
                col = server.collections[collection_name]
                col["rows"].extend(data)
                return {
                    "insert_count": len(data),
                    "ids": [r["chunk_id"] for r in data],
                }

            def alter_collection_properties(
                self,
                *,
                collection_name: str,
                properties: dict[str, str],
                timeout: float = 15.0,
            ) -> None:
                server.collections[collection_name]["properties"].update(properties)

            def flush(self, *, collection_name: str, timeout: float = 15.0) -> None:
                server.collections[collection_name]["flushed"] = True

            def prepare_index_params(self) -> _FakeIndexParams:
                return _FakeIndexParams()

            def create_index(
                self,
                *,
                collection_name: str,
                index_params: _FakeIndexParams,
                timeout: float = 15.0,
            ) -> None:
                col = server.collections[collection_name]
                total = len(col["rows"])
                for spec in index_params.specs:
                    col["indexes"][spec["index_name"]] = {
                        "field_name": spec["field_name"],
                        "index_type": spec["index_type"],
                        "metric_type": spec["metric_type"],
                        "M": spec["params"]["M"],
                        "efConstruction": spec["params"]["efConstruction"],
                        "state": "Finished",
                        "indexed_rows": total,
                        "total_rows": total,
                        "pending_index_rows": 0,
                        "failed_rows": 0,
                    }

            def list_indexes(
                self, *, collection_name: str, timeout: float = 15.0
            ) -> list[str]:
                return list(server.collections[collection_name]["indexes"].keys())

            def describe_index(
                self,
                *,
                collection_name: str,
                index_name: str,
                timeout: float = 15.0,
            ) -> dict[str, Any]:
                return dict(server.collections[collection_name]["indexes"][index_name])

            def load_collection(
                self, *, collection_name: str, timeout: float = 15.0
            ) -> None:
                server.collections[collection_name]["loaded"] = True

            def release_collection(
                self, *, collection_name: str, timeout: float = 15.0
            ) -> None:
                server.collections[collection_name]["loaded"] = False

            def get_load_state(
                self, *, collection_name: str, timeout: float = 15.0
            ) -> dict[str, Any]:
                loaded = server.collections[collection_name]["loaded"]
                return {
                    "state": SimpleNamespace(name="Loaded" if loaded else "NotLoad")
                }

            def get_collection_stats(
                self, *, collection_name: str, timeout: float = 15.0
            ) -> dict[str, Any]:
                return {"row_count": len(server.collections[collection_name]["rows"])}

            def list_partitions(
                self, *, collection_name: str, timeout: float = 15.0
            ) -> list[str]:
                return list(server.collections[collection_name]["partitions"])

            def describe_collection(
                self, *, collection_name: str, timeout: float = 15.0
            ) -> dict[str, Any]:
                col = server.collections[collection_name]
                sch: _FakeMilvusSchema = col["schema"]
                return {
                    "collection_id": col["collection_id"],
                    "auto_id": sch.auto_id,
                    "enable_dynamic_field": sch.enable_dynamic_field,
                    "description": sch.description,
                    "num_shards": col["shards_num"],
                    "consistency_level": col["consistency_level"],
                    "fields": list(sch.fields),
                    "properties": dict(col["properties"]),
                }

            def query_iterator(
                self,
                *,
                collection_name: str,
                batch_size: int,
                filter: str,
                output_fields: list[str],
                consistency_level: str,
            ) -> _FakeQueryIterator:
                assert consistency_level == "Strong"
                assert filter == ""
                assert len(output_fields) == 10
                return _FakeQueryIterator(
                    server.collections[collection_name]["rows"], batch_size
                )

            def query(
                self,
                *,
                collection_name: str,
                filter: str,
                output_fields: list[str],
                consistency_level: str,
                offset: int = 0,
                limit: int = 64,
                timeout: float = 15.0,
            ) -> list[dict[str, Any]]:
                assert consistency_level == "Strong"
                rows = server.collections[collection_name]["rows"]
                if filter.startswith('chunk_id == "') and filter.endswith('"'):
                    target_cid = filter[len('chunk_id == "') : -1]
                    return [r for r in rows if r["chunk_id"] == target_cid]
                return rows[offset : offset + limit]

            def search(
                self,
                *,
                collection_name: str,
                data: list[list[float]],
                anns_field: str,
                search_params: dict[str, Any],
                limit: int,
                filter: str,
                output_fields: list[str],
                consistency_level: str,
                timeout: float = 15.0,
            ) -> list[list[dict[str, Any]]]:
                assert consistency_level == "Strong"
                assert anns_field == "embedding"
                assert search_params["metric_type"] == "COSINE"
                target_tid = filter[len('tenant_id == "') : -1]
                q = data[0]
                scored: list[dict[str, Any]] = []
                for row in server.collections[collection_name]["rows"]:
                    if row["tenant_id"] != target_tid:
                        continue
                    dot = sum(a * b for a, b in zip(q, row["embedding"], strict=True))
                    scored.append(
                        {
                            "id": row["chunk_id"],
                            "distance": float(dot),
                            "entity": {
                                "chunk_id": row["chunk_id"],
                                "tenant_id": row["tenant_id"],
                            },
                        }
                    )
                scored.sort(key=lambda h: (-h["distance"], h["id"]))
                return [scored[:limit]]

            def drop_collection(
                self, *, collection_name: str, timeout: float = 15.0
            ) -> None:
                del server.collections[collection_name]

        return _Client()


def _fake_pymilvus_module() -> Any:
    return SimpleNamespace(
        DataType=SimpleNamespace(VARCHAR=21, FLOAT_VECTOR=101),
    )


def test_mi1_r2_real_pymilvus_adapter_full_staging_cold_start_and_exact_drop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MI1-R2: Full D65-06/07 lifecycle through LazyPymilvusVectorStoreAdapter including cold-start resolver & exact drop."""
    orig_import = importlib.import_module
    fake_mod = _fake_pymilvus_module()

    def _inject_pymilvus(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "pymilvus":
            return fake_mod
        return orig_import(name, *args, **kwargs)

    monkeypatch.setattr(importlib, "import_module", _inject_pymilvus)

    binding = _default_binding()
    backend = _FakeMilvusServerBackend()
    adapter = LazyPymilvusVectorStoreAdapter(
        uri="http://127.0.0.1:19530",
        auth_token="isolated-operator-token-not-default",
        binding=binding,
        db_name="kb65_i1_isolated",
        timeout_seconds=15.0,
        client_factory=backend.make_client,
    )
    assert adapter.is_real_milvus_client is True
    assert adapter.db_name == "kb65_i1_isolated"
    assert adapter.uri == "http://127.0.0.1:19530"

    # 1. Stage 70 rows (>1 page of 64) end-to-end through IsolatedMilvusGenerationStager
    cids, rows = _make_synthetic_rows(count=70)
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_TEST_KEY)
    stager = IsolatedMilvusGenerationStager(
        binding=binding, store=adapter, ledger=ledger
    )
    res = stager.stage_and_verify_generation(
        tenant_id=TENANT_ID,
        corpus_generation_id=GEN_ID,
        activation_epoch=1,
        attempt_count=1,
        claim_token=CLAIM_TOKEN,
        manifest_fingerprint=MANIFEST_FP,
        embedding_artifact_sha256=ARTIFACT_SHA,
        eligible_chunk_ids=cids,
        staged_rows=rows,
        claimed_at=CLAIMED_AT,
        claim_expires_at=CLAIM_EXPIRES_AT,
        verified_at=VERIFIED_AT,
        db_now=DB_NOW,
    )
    assert res.verified_chunk_count == 70
    assert res.index_manifest.locator == FROZEN_ORACLE_LOCATOR
    assert res.index_manifest.schema_digest == MILVUS_PHYSICAL_SCHEMA_DIGEST
    assert res.index_manifest.server_collection_id is not None

    # Mark reader-visible after ACTIVE promotion
    adapter.mark_reader_visible_after_active_seal(
        locator=FROZEN_ORACLE_LOCATOR,
        server_collection_id=res.index_manifest.server_collection_id,
    )

    # 2. Cold-start resolution with a BRAND NEW adapter instance (zero local state!)
    cold_adapter = LazyPymilvusVectorStoreAdapter(
        uri="http://127.0.0.1:19530",
        auth_token="isolated-operator-token-not-default",
        binding=binding,
        db_name="kb65_i1_isolated",
        client_factory=backend.make_client,
    )
    resolver = ColdStartMilvusTargetResolver(
        binding=binding, store=cold_adapter, ledger=ledger
    )
    proj = _build_projection_from_result(res, state=CorpusGenerationState.ACTIVE)
    cap = resolver.resolve_active_target(proj)
    assert cap is not None
    assert cap.locator == FROZEN_ORACLE_LOCATOR
    assert cap.server_collection_id == res.index_manifest.server_collection_id

    # Lookup & HNSW smoke search work cleanly over Strong consistency
    found = cold_adapter.lookup_by_chunk_id(
        locator=FROZEN_ORACLE_LOCATOR,
        chunk_id=str(cids[0]),
        consistency_level="Strong",
    )
    assert len(found) == 1 and found[0].chunk_id == str(cids[0])
    hits = cold_adapter.smoke_search_hnsw(
        locator=FROZEN_ORACLE_LOCATOR,
        tenant_id=str(TENANT_ID),
        query_vector=rows[0].vector_values,
        limit=3,
        ef_search=64,
        consistency_level="Strong",
    )
    assert len(hits) >= 1 and hits[0].chunk_id == str(cids[0])

    # 3. Pin blocks drop; wrong server_collection_id blocks drop; exact drop succeeds
    cold_adapter.acquire_reader_pin(FROZEN_ORACLE_LOCATOR)
    assert cold_adapter.active_reader_pins(FROZEN_ORACLE_LOCATOR) == 1
    with pytest.raises(MilvusStagingError) as exc_pin:
        cold_adapter.drop_collection_exact(
            locator=FROZEN_ORACLE_LOCATOR,
            server_collection_id=res.index_manifest.server_collection_id,
        )
    assert (
        exc_pin.value.record.rejection_code
        == MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID
    )
    cold_adapter.release_reader_pin(FROZEN_ORACLE_LOCATOR)
    with pytest.raises(MilvusStagingError) as exc_sid:
        cold_adapter.drop_collection_exact(
            locator=FROZEN_ORACLE_LOCATOR,
            server_collection_id="999999999999999999",
        )
    assert (
        exc_sid.value.record.rejection_code
        == MilvusStagingRejectionCode.SEAL_OR_OWNERSHIP_INVALID
    )
    assert (
        cold_adapter.drop_collection_exact(
            locator=FROZEN_ORACLE_LOCATOR,
            server_collection_id=res.index_manifest.server_collection_id,
        )
        is True
    )
    assert cold_adapter.has_collection(FROZEN_ORACLE_LOCATOR) is False
    adapter.close()
    cold_adapter.close()


def test_mi1_r2_real_pymilvus_adapter_fail_closed_guards_schema_drift_and_fencing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MI1-R2: Rejects bad db_name/timeout, non-Strong consistency, filter injection, schema drift, and stale writers."""
    orig_import = importlib.import_module
    fake_mod = _fake_pymilvus_module()

    def _inject_pymilvus(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "pymilvus":
            return fake_mod
        return orig_import(name, *args, **kwargs)

    monkeypatch.setattr(importlib, "import_module", _inject_pymilvus)
    binding = _default_binding()
    backend = _FakeMilvusServerBackend()

    # Invalid db_name / timeout rejected
    for bad_kw in (
        {"db_name": "bad-db;drop"},
        {"db_name": ""},
        {"timeout_seconds": 0.0},
        {"timeout_seconds": 61.0},
        {"timeout_seconds": float("nan")},
    ):
        with pytest.raises(MilvusStagingError) as exc_cfg:
            LazyPymilvusVectorStoreAdapter(
                uri="http://127.0.0.1:19530",
                auth_token="isolated-operator-token-not-default",
                binding=binding,
                client_factory=backend.make_client,
                **bad_kw,  # type: ignore[arg-type]
            )
        assert (
            exc_cfg.value.record.rejection_code
            == MilvusStagingRejectionCode.DEPLOYMENT_BINDING_INVALID
        )

    adapter = LazyPymilvusVectorStoreAdapter(
        uri="http://127.0.0.1:19530",
        auth_token="isolated-operator-token-not-default",
        binding=binding,
        client_factory=backend.make_client,
    )
    sid, writer = adapter.create_isolated_collection(
        locator=FROZEN_ORACLE_LOCATOR,
        owner_sha256="a" * 64,
        schema_digest=MILVUS_PHYSICAL_SCHEMA_DIGEST,
        attempt_count=1,
    )
    assert sid.isdigit()

    # Duplicate collection create fails closed
    with pytest.raises(MilvusStagingError) as exc_dup:
        adapter.create_isolated_collection(
            locator=FROZEN_ORACLE_LOCATOR,
            owner_sha256="a" * 64,
            schema_digest=MILVUS_PHYSICAL_SCHEMA_DIGEST,
            attempt_count=1,
        )
    assert (
        exc_dup.value.record.rejection_code
        == MilvusStagingRejectionCode.CONCURRENT_OR_DUPLICATE_WRITER_CONFLICT
    )

    # Non-Strong consistency & UUID filter injection rejected
    with pytest.raises(MilvusStagingError) as exc_rb:
        adapter.readback_page(
            locator=FROZEN_ORACLE_LOCATOR,
            page_index=0,
            page_size=10,
            consistency_level="Bounded",
        )
    assert (
        exc_rb.value.record.rejection_code
        == MilvusStagingRejectionCode.CONSISTENCY_OR_INDEX_NOT_READY
    )
    with pytest.raises(MilvusStagingError) as exc_inj:
        adapter.lookup_by_chunk_id(
            locator=FROZEN_ORACLE_LOCATOR,
            chunk_id='not-a-uuid" or chunk_id != ""',
            consistency_level="Strong",
        )
    assert (
        exc_inj.value.record.rejection_code
        == MilvusStagingRejectionCode.READBACK_MEMBERSHIP_MISMATCH
    )

    # Server-side schema drift (enable_dynamic_field toggled to True) changes computed schema_digest!
    backend.collections[FROZEN_ORACLE_LOCATOR]["schema"].enable_dynamic_field = True
    drifted = adapter.describe_collection(FROZEN_ORACLE_LOCATOR)
    assert drifted.schema_digest != MILVUS_PHYSICAL_SCHEMA_DIGEST

    # Quarantine revokes writer irreversibly & marks server property
    adapter.quarantine_collection(FROZEN_ORACLE_LOCATOR)
    q_desc = adapter.describe_collection(FROZEN_ORACLE_LOCATOR)
    assert q_desc.quarantined is True and q_desc.writes_stopped is True
    with pytest.raises(MilvusStagingError) as exc_stale:
        adapter.insert_batch(writer, ())
    assert (
        exc_stale.value.record.rejection_code
        == MilvusStagingRejectionCode.WRITER_CAPABILITY_REVOKED_OR_STALE
    )
    adapter.close()
