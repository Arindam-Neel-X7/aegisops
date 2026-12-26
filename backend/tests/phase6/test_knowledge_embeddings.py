"""Task 6.5-E1 tests for pinned BGE-M3 offline artifact verification and bounded embedding adapter.

Validates Task 6.5-E1 required outputs, exit gates, and Task 6.5-D1 controls
(KB65-02-01..06, KB65-03-01..04, KB65-05-07..08) under approved Option A mode:
1. Exact 8-file offline bundle & companion lock authentication before load
   (missing/extra files, digest/size/OID mismatch, LFS pointers, onnx/tokenizer.json
   root substitution, symlinks/reparse points/hardlinks, remote flags, unapproved
   providers, graph IO mismatches, and AMD-P1-02 deferred live ONNX gate).
2. Canonical float32 little-endian L2 normalization (-0.0 -> +0.0, exact frozen
   unit-basis SHA-256 oracle) and reproducibility tolerances (same_profile <= 0.00001,
   cross_qualified_cpu <= 0.00010, cosine >= 0.99999) plus order-invariant CH1->E1
   captures over the frozen 6.5-F1-R1 seed corpus.
3. Bounded sequential CPU batching (<= 4 seqs, <= 2,048 padded tokens, 16 MiB vector
   buffer), host RAM/disk/RSS headroom, monotonic/lease deadlines with 60 s reserve
   (equality expires), timeouts, worker OOM, and atomic partial-batch failures with
   non-echoing rejection records.
4. Static AST hygiene & PEP 420 isolation for app/knowledge/embeddings.py.
"""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import importlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import types
from typing import Any
from uuid import UUID

import pytest

from app.knowledge.config import (
    PINNED_BGE_M3_DIMENSION,
    PINNED_BGE_M3_MODEL_ID,
    PINNED_BGE_M3_REVISION,
    PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    default_knowledge_policy_config,
)
from app.knowledge.contracts import EvidenceAuthorityTier, KnowledgeSourceType
from app.knowledge.embeddings import (
    ALLOWED_EXECUTION_PROVIDER,
    BGE_M3_PINNED_INVENTORY_SPECS,
    BGE_M3_REQUIRED_8_FILE_PATHS,
    BOS_TOKEN_ID,
    COMPANION_LOCK_SCHEMA_VERSION,
    DENIED_ONNX_TOKENIZER_RELPATH,
    EMBEDDING_CAPTURE_SCHEMA_VERSION,
    EMBEDDING_PROFILE_ID,
    EOS_TOKEN_ID,
    JOB_ELAPSED_CAP_SECONDS,
    MAX_BATCH_SEQUENCES,
    MAX_PADDED_TOKENS_PER_BATCH,
    MAX_SEQUENCE_TOKENS,
    MIN_AVAILABLE_HOST_RAM_MIB,
    MIN_CACHE_DRIVE_FREE_GIB,
    MIN_REMAINING_HOST_RAM_MIB,
    PADDING_TOKEN_ID,
    PUBLICATION_RESERVE_SECONDS,
    REQUIRED_ONNX_POOLING_RULE_ID,
    ArtifactFileEntry,
    DeterministicFixtureEmbeddingRuntime,
    EmbeddingAdapterError,
    EmbeddingCompanionLock,
    EmbeddingExecutionBudget,
    EmbeddingRejectionCode,
    HostResourceSnapshot,
    OnnxCpuDenseEmbeddingRuntime,
    OnnxGraphSignature,
    OSHostResourceProbe,
    PinnedBgeM3EmbeddingAdapter,
    RuntimeProfileDescriptor,
    RuntimeSessionFlags,
    canonicalize_dense_vector_fp32,
    compare_dense_vectors_reproducibility,
    compute_embedding_artifact_sha256,
    compute_git_blob_oid,
    compute_profile_digest,
    verify_local_artifact_bundle,
)
from app.knowledge.ingestion import (
    ADMISSION_MANIFEST_SCHEMA_VERSION,
    CanonicalChunkingAdapter,
    DeterministicWhitespaceReferenceTokenizer,
    SourceToChunkProvenanceLedger,
    TokenizationResult,
    TokenSpan,
    TrustedAdmissionAuthority,
)

EMBEDDINGS_MODULE_PATH = (
    Path(__file__).resolve().parents[2] / "app" / "knowledge" / "embeddings.py"
)
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
SEED_MANIFEST_PATH = FIXTURES_DIR / "knowledge_seed_manifest.json"
ORACLES_PATH = FIXTURES_DIR / "knowledge_ingestion_oracles.json"

FROZEN_SEED_MANIFEST_SHA256 = (
    "00afc793ed78155a458d753bec263059a9d01efcbe1b4aa359763df8d11746ea"
)
FROZEN_ORACLES_SHA256 = (
    "28af7ced9b8ed1981dd91b3f507c5cdb32043f40b2715f2a49933ad3319c436f"
)
# Exact frozen unit-basis float32 LE oracle from Task 6.5-D1 06_locator_and_numeric_oracles.json
FROZEN_UNIT_BASIS_FP32_LE_SHA256 = (
    "f7e4b7df98e2b9533216f4a9c1261224bda07083b93fe9357ea76c0f83477cee"
)
DETERMINISTIC_LIVE_CLOCK = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
DEPLOYMENT_ID = UUID("11111111-2222-5333-8444-555555555555")
OTHER_DEPLOYMENT_ID = UUID("99999999-2222-5333-8444-555555555555")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class _FixedResourceProbe:
    """Deterministic HostResourceProbePort test double."""

    def __init__(self, snapshots: list[HostResourceSnapshot]) -> None:
        self._snapshots = list(snapshots)
        self.calls = 0

    def snapshot(self, cache_root: Path) -> HostResourceSnapshot:
        idx = min(self.calls, len(self._snapshots) - 1)
        self.calls += 1
        return self._snapshots[idx]


def _healthy_probe() -> _FixedResourceProbe:
    return _FixedResourceProbe(
        [
            HostResourceSnapshot(
                available_ram_mib=8192.0,
                total_ram_mib=16384.0,
                cache_drive_free_gib=120.0,
                worker_rss_mib=512.0,
            )
        ]
    )


def _create_synthetic_8file_bundle(
    tmp_path: Path,
    *,
    deployment_id: UUID = DEPLOYMENT_ID,
    approved_for_load: bool = True,
    remote_code_enabled: bool = False,
    remote_hub_fallback_enabled: bool = False,
    execution_provider: str = ALLOWED_EXECUTION_PROVIDER,
    pooling_rule_id: str = REQUIRED_ONNX_POOLING_RULE_ID,
    session_flags: RuntimeSessionFlags | None = None,
) -> tuple[Path, EmbeddingCompanionLock]:
    """Build a valid synthetic 8-file offline bundle and exact companion lock."""
    bundle_root = tmp_path / "bge_m3_offline_bundle"
    (bundle_root / "onnx").mkdir(parents=True, exist_ok=True)

    payloads: dict[str, bytes] = {
        "config.json": b'{"model_type":"xlm-roberta","hidden_size":1024}\n',
        "onnx/Constant_7_attr__value": b"\x01\x02\x03\x04" * 16,
        "onnx/config.json": b'{"architectures":["XLMRobertaModel"],"hidden_size":1024}\n',
        "onnx/model.onnx": b"SYNTHETIC_ONNX_GRAPH_BYTES_FOR_CONTRACT_TEST_V1",
        "onnx/model.onnx_data": b"SYNTHETIC_ONNX_WEIGHT_SHARD_BYTES_V1" * 32,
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
                sha256=_sha256_bytes(raw),
                git_blob_oid=compute_git_blob_oid(fpath),
                is_lfs=rel in lfs_paths,
            )
        )

    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)
    tok_sha = _sha256_bytes(payloads["tokenizer.json"])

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
        execution_provider=execution_provider,
        session_flags=RuntimeSessionFlags() if session_flags is None else session_flags,
        tokenizers_version="0.21.0",
        tokenizer_sha256=tok_sha,
        graph_io_signature_digest="c" * 64,
        pooling_rule_id=pooling_rule_id,
        numeric_rules_digest="d" * 64,
        knowledge_policy_fingerprint=kp_fp,
        index_config_fingerprint=idx_fp,
    )

    if (
        execution_provider == ALLOWED_EXECUTION_PROVIDER
        and pooling_rule_id == REQUIRED_ONNX_POOLING_RULE_ID
        and session_flags is None
    ):
        prof_digest = compute_profile_digest(desc)
        art_sha = compute_embedding_artifact_sha256(
            repo_id=PINNED_BGE_M3_MODEL_ID,
            revision=PINNED_BGE_M3_REVISION,
            entries=entries,
            profile_digest=prof_digest,
        )
    else:
        prof_digest = "e" * 64
        art_sha = "f" * 64

    lock = EmbeddingCompanionLock(
        schema_version=COMPANION_LOCK_SCHEMA_VERSION,
        profile_id=EMBEDDING_PROFILE_ID,
        repo_id=PINNED_BGE_M3_MODEL_ID,
        revision=PINNED_BGE_M3_REVISION,
        deployment_id=deployment_id,
        knowledge_policy_fingerprint=kp_fp,
        index_config_fingerprint=idx_fp,
        decision_sha256="1" * 64,
        authorization_receipt_sha256="2" * 64,
        approved_for_load=approved_for_load,
        entries=tuple(entries),
        profile_descriptor=desc,
        expected_profile_digest=prof_digest,
        expected_embedding_artifact_sha256=art_sha,
        remote_code_enabled=remote_code_enabled,
        remote_hub_fallback_enabled=remote_hub_fallback_enabled,
    )
    return bundle_root, lock


def _parse_utc(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
    ).encode("utf-8")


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


def _build_manifest_and_authority(
    approved_root: Path,
    seed: dict[str, Any],
    documents: list[dict[str, Any]],
    *,
    explicit_empty: bool = False,
) -> tuple[bytes, TrustedAdmissionAuthority]:
    manifest_obj: dict[str, Any] = {
        "schema_version": ADMISSION_MANIFEST_SCHEMA_VERSION,
        "manifest_version": "e1-test-1",
        "tenant_id": seed["disposable_tenant_id"],
        "availability_cutoff_utc": seed["availability_cutoff_utc"],
        "review_register_version": seed["review_register_version"],
        "review_register_sha256": seed["review_register_sha256"],
        "explicit_empty": explicit_empty,
        "documents": documents,
    }
    manifest_bytes = _canonical_json_bytes(manifest_obj)
    authority = TrustedAdmissionAuthority(
        trusted_tenant_id=UUID(seed["disposable_tenant_id"]),
        approved_root=approved_root,
        eligibility_cutoff_utc=_parse_utc(seed["availability_cutoff_utc"]),
        approved_manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        review_register_version=seed["review_register_version"],
        review_register_sha256=seed["review_register_sha256"],
        live_clock_utc=DETERMINISTIC_LIVE_CLOCK,
        enforce_live_runbook_freshness=True,
    )
    return manifest_bytes, authority


def _load_frozen_seed_ledger(
    tmp_path: Path,
    *,
    reverse_entries: bool = False,
) -> tuple[
    SourceToChunkProvenanceLedger, dict[str, Any], dict[str, Any], dict[Path, str]
]:
    """Run C1 admission + CH1 chunking on frozen 6.5-F1-R1 cohort1 (KB65-SRC-01..05)."""
    assert _sha256_file(SEED_MANIFEST_PATH) == FROZEN_SEED_MANIFEST_SHA256
    assert _sha256_file(ORACLES_PATH) == FROZEN_ORACLES_SHA256
    seed = json.loads(SEED_MANIFEST_PATH.read_text(encoding="utf-8"))
    oracles = json.loads(ORACLES_PATH.read_text(encoding="utf-8"))

    corpus_root = tmp_path / ("seed_rev" if reverse_entries else "seed_fwd")
    corpus_root.mkdir(parents=True, exist_ok=True)
    src_by_id = {s["fixture_id"]: s for s in seed["sources"]}
    replay_by_id = {r["fixture_id"]: r for r in oracles["normalization_replay_oracles"]}

    fixture_ids = [
        "KB65-SRC-01",
        "KB65-SRC-02",
        "KB65-SRC-03",
        "KB65-SRC-04",
        "KB65-SRC-05",
    ]
    if reverse_entries:
        fixture_ids = list(reversed(fixture_ids))

    docs: list[dict[str, Any]] = []
    disk_hashes: dict[Path, str] = {}
    for fid in fixture_ids:
        src = src_by_id[fid]
        raw_bytes = bytes.fromhex(replay_by_id[fid]["raw_utf8_hex"])
        target = corpus_root / src["provenance"]["relative_file"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw_bytes)
        disk_hashes[target] = _sha256_bytes(raw_bytes)
        docs.append(_seed_entry_to_manifest_doc(src))

    manifest_bytes, authority = _build_manifest_and_authority(corpus_root, seed, docs)
    ledger = CanonicalChunkingAdapter().admit_and_chunk_local_manifest(
        manifest_bytes, authority
    )
    return ledger, seed, oracles, disk_hashes


def _make_multi_chunk_ledger(
    tmp_path: Path,
    *,
    num_chunks: int,
    words_per_chunk: int = 24,
) -> SourceToChunkProvenanceLedger:
    """Create a clean multi-chunk ledger with deterministic chunk count via C1+CH1."""
    seed = json.loads(SEED_MANIFEST_PATH.read_text(encoding="utf-8"))
    root = tmp_path / f"multi_{num_chunks}_{words_per_chunk}"
    (root / "notes").mkdir(parents=True, exist_ok=True)
    docs: list[dict[str, Any]] = []

    for idx in range(num_chunks):
        rel_file = f"notes/doc_{idx:03d}.md"
        text = f"# Operational Note {idx}\n\n" + " ".join(
            f"token{idx}_{j}" for j in range(words_per_chunk)
        )
        raw = text.encode("utf-8")
        (root / rel_file).write_bytes(raw)
        docs.append(
            {
                "relative_file": rel_file,
                "source_type": KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE.value,
                "canonical_source_key": f"opnote:2025-q4-e1-{idx:03d}",
                "source_revision": "rev-2025-12-01-r1",
                "title": f"E1 Synthetic Operational Note {idx}",
                "section_path": f"notes/e1/doc-{idx:03d}",
                "evidence_authority": EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value,
                "created_at_utc": "2025-11-10T08:00:00Z",
                "resolved_at_utc": None,
                "reviewed_at_utc": "2025-11-12T09:00:00Z",
                "available_at_utc": "2025-11-13T00:00:00Z",
                "valid_from_utc": None,
                "valid_until_utc": None,
                "review_record": {
                    "review_id": f"REV-E1-{idx:03d}",
                    "reviewer_id": "sre-review-board-e1",
                    "reviewed_at_utc": "2025-11-12T09:00:00Z",
                    "review_decision": "APPROVED",
                    "review_register_version": seed["review_register_version"],
                    "review_register_sha256": seed["review_register_sha256"],
                },
                "expected_raw_source_sha256": _sha256_bytes(raw),
                "is_deleted": False,
            }
        )

    manifest_bytes, authority = _build_manifest_and_authority(root, seed, docs)
    ledger = CanonicalChunkingAdapter().admit_and_chunk_local_manifest(
        manifest_bytes, authority
    )
    assert ledger.chunk_count == num_chunks
    return ledger


# ============================================================================
# 1. ARTIFACT & COMPANION LOCK AUTHENTICATION (KB65-02-01..06 / EXIT GATE 1)
# ============================================================================


def test_e1_valid_8file_bundle_authenticates_and_enforces_pinned_live_inventory(
    tmp_path: Path,
) -> None:
    """Exit Gate 1: Exact 8-file bundle authenticates and pinned live check fails closed on synthetic files."""
    assert len(BGE_M3_PINNED_INVENTORY_SPECS) == 8
    assert BGE_M3_REQUIRED_8_FILE_PATHS == (
        "config.json",
        "onnx/Constant_7_attr__value",
        "onnx/config.json",
        "onnx/model.onnx",
        "onnx/model.onnx_data",
        "special_tokens_map.json",
        "tokenizer.json",
        "tokenizer_config.json",
    )
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path)

    verified = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )
    assert verified.repo_id == PINNED_BGE_M3_MODEL_ID
    assert verified.revision == PINNED_BGE_M3_REVISION
    assert verified.profile_id == EMBEDDING_PROFILE_ID
    assert verified.deployment_id == DEPLOYMENT_ID
    assert verified.profile_digest == lock.expected_profile_digest
    assert verified.embedding_artifact_sha256 == lock.expected_embedding_artifact_sha256
    assert verified.tokenizer_json_path == bundle_root.resolve() / "tokenizer.json"
    assert verified.onnx_model_path == bundle_root.resolve() / "onnx" / "model.onnx"
    assert len(verified.verified_entries) == 8
    assert verified.is_live_pinned_8file_inventory is False

    # Default enforce_live_pinned_sizes_and_oids=True MUST reject synthetic sizes/OIDs!
    with pytest.raises(EmbeddingAdapterError) as exc_info:
        verify_local_artifact_bundle(
            bundle_root,
            lock,
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=True,
        )
    assert (
        exc_info.value.record.rejection_code
        == EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH
    )
    assert exc_info.value.record.detail_code == "PINNED_INVENTORY_SIZE_OR_OID_MISMATCH"


def test_e1_companion_lock_approval_deployment_and_digest_gates(tmp_path: Path) -> None:
    """KB65-02-01/05: Reject unapproved lock, cross-deployment replay, fake zero digest, policy drift."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path)

    # Unapproved lock
    with pytest.raises(EmbeddingAdapterError) as exc_unapproved:
        verify_local_artifact_bundle(
            bundle_root,
            replace(lock, approved_for_load=False),
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_unapproved.value.record.rejection_code
        == EmbeddingRejectionCode.COMPANION_LOCK_INVALID
    )

    # Cross-deployment replay
    with pytest.raises(EmbeddingAdapterError) as exc_deploy:
        verify_local_artifact_bundle(
            bundle_root,
            lock,
            expected_deployment_id=OTHER_DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_deploy.value.record.rejection_code
        == EmbeddingRejectionCode.COMPANION_LOCK_INVALID
    )
    assert exc_deploy.value.record.detail_code == "COMPANION_LOCK_DEPLOYMENT_MISMATCH"

    # Fake all-zero decision digest
    with pytest.raises(EmbeddingAdapterError) as exc_zero:
        verify_local_artifact_bundle(
            bundle_root,
            replace(lock, decision_sha256="0" * 64),
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_zero.value.record.rejection_code
        == EmbeddingRejectionCode.COMPANION_LOCK_INVALID
    )

    # Policy fingerprint mismatch
    with pytest.raises(EmbeddingAdapterError) as exc_pol:
        verify_local_artifact_bundle(
            bundle_root,
            replace(lock, knowledge_policy_fingerprint="9" * 64),
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_pol.value.record.rejection_code
        == EmbeddingRejectionCode.COMPANION_LOCK_INVALID
    )

    # Expected artifact SHA-256 mismatch
    with pytest.raises(EmbeddingAdapterError) as exc_art:
        verify_local_artifact_bundle(
            bundle_root,
            replace(lock, expected_embedding_artifact_sha256="8" * 64),
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_art.value.record.rejection_code
        == EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH
    )


def test_e1_kb65_02_02_root_tokenizer_substitution_and_onnx_sibling_forbidden(
    tmp_path: Path,
) -> None:
    """KB65-02-02: Presence of onnx/tokenizer.json or substituted root tokenizer.json fails closed."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path)

    # 1. Sibling onnx/tokenizer.json present on disk
    sibling = bundle_root / DENIED_ONNX_TOKENIZER_RELPATH
    sibling.write_bytes(b'{"bad":"sibling"}\n')
    with pytest.raises(EmbeddingAdapterError) as exc_sib:
        verify_local_artifact_bundle(
            bundle_root,
            lock,
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_sib.value.record.rejection_code
        == EmbeddingRejectionCode.ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN
    )
    sibling.unlink()

    # 2. Sibling onnx/tokenizer.json smuggled into companion lock entries
    bad_entries = list(lock.entries)
    bad_entries[0] = replace(
        bad_entries[0], relative_path=DENIED_ONNX_TOKENIZER_RELPATH
    )
    with pytest.raises(EmbeddingAdapterError) as exc_lock_sib:
        compute_embedding_artifact_sha256(
            repo_id=PINNED_BGE_M3_MODEL_ID,
            revision=PINNED_BGE_M3_REVISION,
            entries=bad_entries,
            profile_digest=lock.expected_profile_digest,
        )
    assert (
        exc_lock_sib.value.record.rejection_code
        == EmbeddingRejectionCode.ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN
    )

    # 3. Profile descriptor tokenizer_sha256 disagrees with root tokenizer.json
    tampered_desc = replace(lock.profile_descriptor, tokenizer_sha256="a" * 64)
    tampered_prof = compute_profile_digest(tampered_desc)
    tampered_art = compute_embedding_artifact_sha256(
        repo_id=PINNED_BGE_M3_MODEL_ID,
        revision=PINNED_BGE_M3_REVISION,
        entries=lock.entries,
        profile_digest=tampered_prof,
    )
    with pytest.raises(EmbeddingAdapterError) as exc_sub:
        verify_local_artifact_bundle(
            bundle_root,
            replace(
                lock,
                profile_descriptor=tampered_desc,
                expected_profile_digest=tampered_prof,
                expected_embedding_artifact_sha256=tampered_art,
            ),
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_sub.value.record.rejection_code
        == EmbeddingRejectionCode.ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN
    )


def test_e1_missing_extra_lfs_pointer_and_tampered_files_fail_closed(
    tmp_path: Path,
) -> None:
    """Exit Gate 1: Missing shard, extra file/subdir, LFS pointer, or byte tamper all fail closed."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path)

    # 1. Missing onnx/model.onnx_data
    shard = bundle_root / "onnx" / "model.onnx_data"
    orig_shard = shard.read_bytes()
    shard.unlink()
    with pytest.raises(EmbeddingAdapterError) as exc_miss:
        verify_local_artifact_bundle(
            bundle_root,
            lock,
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_miss.value.record.rejection_code
        == EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID
    )
    shard.write_bytes(orig_shard)

    # 2. Unresolved Git LFS pointer replacing shard
    shard.write_bytes(
        b"version https://git-lfs.github.com/spec/v1\noid sha256:1eebfb28\nsize 2266820608\n"
    )
    with pytest.raises(EmbeddingAdapterError) as exc_lfs:
        verify_local_artifact_bundle(
            bundle_root,
            lock,
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_lfs.value.record.rejection_code
        == EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID
    )
    assert exc_lfs.value.record.detail_code == "UNRESOLVED_GIT_LFS_POINTER_FORBIDDEN"
    shard.write_bytes(orig_shard)

    # 3. Same-length 1-byte tamper in onnx/model.onnx
    model_path = bundle_root / "onnx" / "model.onnx"
    orig_model = model_path.read_bytes()
    model_path.write_bytes(b"X" + orig_model[1:])
    with pytest.raises(EmbeddingAdapterError) as exc_sha:
        verify_local_artifact_bundle(
            bundle_root,
            lock,
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_sha.value.record.rejection_code
        == EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH
    )
    assert exc_sha.value.record.detail_code == "ARTIFACT_FILE_SHA256_MISMATCH"
    model_path.write_bytes(orig_model)

    # 4. Unexpected extra file
    extra = bundle_root / "extra.txt"
    extra.write_text("rogue", encoding="utf-8")
    with pytest.raises(EmbeddingAdapterError) as exc_extra:
        verify_local_artifact_bundle(
            bundle_root,
            lock,
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_extra.value.record.rejection_code
        == EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID
    )
    extra.unlink()

    # 5. Unexpected subdirectory
    bad_dir = bundle_root / "weights_extra"
    bad_dir.mkdir()
    with pytest.raises(EmbeddingAdapterError) as exc_dir:
        verify_local_artifact_bundle(
            bundle_root,
            lock,
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_dir.value.record.rejection_code
        == EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID
    )
    bad_dir.rmdir()


def test_e1_hardlink_and_directory_junction_or_symlink_rejected(tmp_path: Path) -> None:
    """Exit Gate 1: Hardlinks and directory junctions/symlinks fail closed before file read."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path)

    # 1. Hardlink on config.json (st_nlink == 2)
    hl_alias = tmp_path / "hardlink_alias_config.json"
    os.link(bundle_root / "config.json", hl_alias)
    try:
        with pytest.raises(EmbeddingAdapterError) as exc_hl:
            verify_local_artifact_bundle(
                bundle_root,
                lock,
                expected_deployment_id=DEPLOYMENT_ID,
                enforce_live_pinned_sizes_and_oids=False,
            )
        assert (
            exc_hl.value.record.rejection_code
            == EmbeddingRejectionCode.SYMLINK_OR_PATH_ESCAPE_FORBIDDEN
        )
        assert exc_hl.value.record.detail_code == "ARTIFACT_HARDLINK_FORBIDDEN"
    finally:
        hl_alias.unlink()

    # 2. Reparse point / directory junction (Windows) or symlink (POSIX) replacing onnx/
    real_onnx = tmp_path / "outside_onnx_target"
    (bundle_root / "onnx").rename(real_onnx)
    junction_path = bundle_root / "onnx"
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction_path), str(real_onnx)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"mklink /J failed: {proc.stderr}"
    else:
        os.symlink(real_onnx, junction_path, target_is_directory=True)

    try:
        with pytest.raises(EmbeddingAdapterError) as exc_junc:
            verify_local_artifact_bundle(
                bundle_root,
                lock,
                expected_deployment_id=DEPLOYMENT_ID,
                enforce_live_pinned_sizes_and_oids=False,
            )
        assert (
            exc_junc.value.record.rejection_code
            == EmbeddingRejectionCode.SYMLINK_OR_PATH_ESCAPE_FORBIDDEN
        )
        assert (
            exc_junc.value.record.detail_code == "ARTIFACT_SYMLINK_OR_REPARSE_FORBIDDEN"
        )
    finally:
        if os.name == "nt":
            subprocess.run(["cmd", "/c", "rmdir", str(junction_path)], check=False)
        else:
            junction_path.unlink()


def test_e1_remote_flags_provider_session_and_graph_io_gates(tmp_path: Path) -> None:
    """KB65-02-04/06: Remote access, CUDA provider, logits-only/custom-op graph all fail closed."""
    bundle_root, lock = _create_synthetic_8file_bundle(
        tmp_path / "r1", remote_code_enabled=True
    )
    with pytest.raises(EmbeddingAdapterError) as exc_rc:
        verify_local_artifact_bundle(
            bundle_root,
            lock,
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_rc.value.record.rejection_code
        == EmbeddingRejectionCode.REMOTE_ACCESS_FORBIDDEN
    )

    bundle_root2, lock2 = _create_synthetic_8file_bundle(
        tmp_path / "r2", remote_hub_fallback_enabled=True
    )
    with pytest.raises(EmbeddingAdapterError) as exc_hub:
        verify_local_artifact_bundle(
            bundle_root2,
            lock2,
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_hub.value.record.rejection_code
        == EmbeddingRejectionCode.REMOTE_ACCESS_FORBIDDEN
    )

    # Unapproved provider in profile
    bundle_root3, lock3 = _create_synthetic_8file_bundle(
        tmp_path / "r3", execution_provider="CUDAExecutionProvider"
    )
    with pytest.raises(EmbeddingAdapterError) as exc_cuda:
        verify_local_artifact_bundle(
            bundle_root3,
            lock3,
            expected_deployment_id=DEPLOYMENT_ID,
            enforce_live_pinned_sizes_and_oids=False,
        )
    assert (
        exc_cuda.value.record.rejection_code
        == EmbeddingRejectionCode.UNAPPROVED_EXECUTION_PROVIDER
    )

    # Valid bundle + adapter rejects logits-only, custom-op, wrong-dim, and GPU runtimes
    ok_root, ok_lock = _create_synthetic_8file_bundle(tmp_path / "ok")
    verified = verify_local_artifact_bundle(
        ok_root,
        ok_lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )

    for bad_rt, expected_code in [
        (
            DeterministicFixtureEmbeddingRuntime(
                execution_provider="CUDAExecutionProvider"
            ),
            EmbeddingRejectionCode.UNAPPROVED_EXECUTION_PROVIDER,
        ),
        (
            DeterministicFixtureEmbeddingRuntime(
                graph_signature=OnnxGraphSignature(
                    input_names=("input_ids", "attention_mask"),
                    output_names=("logits",),
                    dense_output_name="logits",
                    exposes_dense_cls_vector=False,
                )
            ),
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
        ),
        (
            DeterministicFixtureEmbeddingRuntime(
                graph_signature=OnnxGraphSignature(
                    input_names=("input_ids", "attention_mask"),
                    output_names=("dense_embedding",),
                    dense_output_name="dense_embedding",
                    has_unapproved_custom_ops=True,
                )
            ),
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
        ),
        (
            DeterministicFixtureEmbeddingRuntime(dimension=768),
            EmbeddingRejectionCode.VECTOR_DIMENSION_MISMATCH,
        ),
    ]:
        with pytest.raises(EmbeddingAdapterError) as exc_rt:
            PinnedBgeM3EmbeddingAdapter(
                verified_bundle=verified,
                runtime=bad_rt,
                resource_probe=_healthy_probe(),
            )
        assert exc_rt.value.record.rejection_code == expected_code


def test_e1_live_onnx_runtime_preflight_and_option_a_deferred_dependency_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Option A gate: Live ONNX runtime enforces pinned inventory, RAM/disk floors, and AMD-P1-02 defer."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path)
    verified = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )

    # 1. Default require_live_pinned_inventory=True blocks synthetic bundle
    with pytest.raises(EmbeddingAdapterError) as exc_syn:
        OnnxCpuDenseEmbeddingRuntime(verified, resource_probe=_healthy_probe())
    assert (
        exc_syn.value.record.rejection_code
        == EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID
    )
    assert (
        exc_syn.value.record.detail_code == "LIVE_ONNX_REQUIRES_PINNED_8FILE_INVENTORY"
    )

    # 2. Host RAM below 6 GiB fails closed before any import
    low_ram = _FixedResourceProbe(
        [
            HostResourceSnapshot(
                available_ram_mib=float(MIN_AVAILABLE_HOST_RAM_MIB - 1),
                total_ram_mib=16384.0,
                cache_drive_free_gib=100.0,
                worker_rss_mib=256.0,
            )
        ]
    )
    with pytest.raises(EmbeddingAdapterError) as exc_ram:
        OnnxCpuDenseEmbeddingRuntime(
            verified,
            resource_probe=low_ram,
            require_live_pinned_inventory=False,
        )
    assert (
        exc_ram.value.record.rejection_code
        == EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED
    )

    # 3. Cache drive free below 20 GiB fails closed before any import
    low_disk = _FixedResourceProbe(
        [
            HostResourceSnapshot(
                available_ram_mib=8192.0,
                total_ram_mib=16384.0,
                cache_drive_free_gib=float(MIN_CACHE_DRIVE_FREE_GIB - 1),
                worker_rss_mib=256.0,
            )
        ]
    )
    with pytest.raises(EmbeddingAdapterError) as exc_disk:
        OnnxCpuDenseEmbeddingRuntime(
            verified,
            resource_probe=low_disk,
            require_live_pinned_inventory=False,
        )
    assert (
        exc_disk.value.record.rejection_code
        == EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED
    )

    # 4. With healthy RAM/disk and onnxruntime missing, fails closed with DEFERRED code
    assert "onnxruntime" not in sys.modules
    orig_import = importlib.import_module

    def _deny_onnxruntime(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "onnxruntime":
            raise ImportError("simulated missing onnxruntime")
        return orig_import(name, *args, **kwargs)

    monkeypatch.setattr(importlib, "import_module", _deny_onnxruntime)
    with pytest.raises(EmbeddingAdapterError) as exc_def:
        OnnxCpuDenseEmbeddingRuntime(
            verified,
            resource_probe=_healthy_probe(),
            require_live_pinned_inventory=False,
        )
    assert (
        exc_def.value.record.rejection_code
        == EmbeddingRejectionCode.RUNTIME_DEPENDENCY_DEFERRED
    )
    assert (
        exc_def.value.record.detail_code
        == "ONNXRUNTIME_NOT_INSTALLED_DEFERRED_TO_AMD_P1_02"
    )

    # 5. Live OSHostResourceProbe returns real finite positive telemetry on current host
    live_snap = OSHostResourceProbe().snapshot(bundle_root)
    assert (
        math.isfinite(live_snap.available_ram_mib) and live_snap.available_ram_mib > 0.0
    )
    assert (
        math.isfinite(live_snap.total_ram_mib)
        and live_snap.total_ram_mib >= live_snap.available_ram_mib
    )
    assert (
        math.isfinite(live_snap.cache_drive_free_gib)
        and live_snap.cache_drive_free_gib > 0.0
    )
    assert math.isfinite(live_snap.worker_rss_mib) and live_snap.worker_rss_mib > 0.0


# ============================================================================
# 2. CANONICAL FLOAT32 L2 NORMALIZATION & REPRODUCIBILITY (EXIT GATE 2)
# ============================================================================


def test_e1_kb65_05_08_canonical_fp32_le_oracle_and_negative_zero_canonicalization() -> (
    None
):
    """KB65-05-08: Exact unit-basis SHA-256 matches frozen D1 oracle; -0.0 canonicalizes to +0.0."""
    raw_unit = [1.0] + [-0.0] * (PINNED_BGE_M3_DIMENSION - 1)
    canon = canonicalize_dense_vector_fp32(raw_unit)
    assert canon.dimension == PINNED_BGE_M3_DIMENSION
    assert len(canon.fp32_le_bytes) == PINNED_BGE_M3_DIMENSION * 4
    assert canon.vector_sha256 == FROZEN_UNIT_BASIS_FP32_LE_SHA256
    assert abs(canon.l2_norm - 1.0) <= 1e-6
    # Verify zero occurrences of IEEE-754 negative zero (0x00 0x00 0x00 0x80)
    for i in range(0, len(canon.fp32_le_bytes), 4):
        assert canon.fp32_le_bytes[i : i + 4] != b"\x00\x00\x00\x80"

    # Scaling invariance: [3.0, 4.0, 0, ...] -> [0.6, 0.8, 0, ...]
    scaled_a = canonicalize_dense_vector_fp32(
        [3.0, 4.0] + [0.0] * (PINNED_BGE_M3_DIMENSION - 2)
    )
    scaled_b = canonicalize_dense_vector_fp32(
        [30.0, 40.0] + [-0.0] * (PINNED_BGE_M3_DIMENSION - 2)
    )
    assert scaled_a.vector_sha256 == scaled_b.vector_sha256
    assert abs(scaled_a.l2_norm - 1.0) <= 1e-4


@pytest.mark.parametrize(
    ("bad_vec", "expected_code"),
    [
        ([1.0] * 1023, EmbeddingRejectionCode.VECTOR_DIMENSION_MISMATCH),
        ([1.0] * 1025, EmbeddingRejectionCode.VECTOR_DIMENSION_MISMATCH),
        ([0.0] * 1024, EmbeddingRejectionCode.VECTOR_NONFINITE_OR_ZERO),
        (
            [float("nan")] + [0.0] * 1023,
            EmbeddingRejectionCode.VECTOR_NONFINITE_OR_ZERO,
        ),
        (
            [float("inf")] + [0.0] * 1023,
            EmbeddingRejectionCode.VECTOR_NONFINITE_OR_ZERO,
        ),
        (
            [float("-inf")] + [0.0] * 1023,
            EmbeddingRejectionCode.VECTOR_NONFINITE_OR_ZERO,
        ),
        ([True] + [0.0] * 1023, EmbeddingRejectionCode.VECTOR_NONFINITE_OR_ZERO),
    ],
)
def test_e1_invalid_raw_vectors_fail_closed(
    bad_vec: list[Any],
    expected_code: EmbeddingRejectionCode,
) -> None:
    """Exit Gate 3: Wrong dimensions, NaN/Inf, bool, and zero vectors fail closed."""
    with pytest.raises(EmbeddingAdapterError) as exc_info:
        canonicalize_dense_vector_fp32(bad_vec, batch_index=0, chunk_id="chunk-test")
    assert exc_info.value.record.rejection_code == expected_code
    assert exc_info.value.record.raw_text_echoed is False


def test_e1_reproducibility_tolerances_same_profile_and_cross_cpu() -> None:
    """Exit Gate 2: Enforces same_profile (<= 1e-5), cross_qualified_cpu (<= 1e-4), cosine >= 0.99999."""
    base = canonicalize_dense_vector_fp32([1.0] + [0.0] * (PINNED_BGE_M3_DIMENSION - 1))
    # Exact repeat passes both modes
    rep_same = compare_dense_vectors_reproducibility(base, base, mode="same_profile")
    assert rep_same.passed is True
    assert rep_same.max_abs_diff == 0.0
    assert rep_same.cosine_similarity == pytest.approx(1.0)

    # Small drift ~5e-5: fails same_profile (> 1e-5), passes cross_qualified_cpu (<= 1e-4)
    mid_drift = canonicalize_dense_vector_fp32(
        [1.0, 0.00005] + [0.0] * (PINNED_BGE_M3_DIMENSION - 2)
    )
    with pytest.raises(EmbeddingAdapterError) as exc_same:
        compare_dense_vectors_reproducibility(base, mid_drift, mode="same_profile")
    assert (
        exc_same.value.record.rejection_code
        == EmbeddingRejectionCode.REPRODUCIBILITY_DRIFT_EXCEEDED
    )
    rep_cross = compare_dense_vectors_reproducibility(
        base, mid_drift, mode="cross_qualified_cpu"
    )
    assert rep_cross.passed is True
    assert rep_cross.cosine_similarity >= 0.99999

    # Drift > 1e-4 fails even cross_qualified_cpu
    large_drift = canonicalize_dense_vector_fp32(
        [1.0, 0.00025] + [0.0] * (PINNED_BGE_M3_DIMENSION - 2)
    )
    with pytest.raises(EmbeddingAdapterError) as exc_cross:
        compare_dense_vectors_reproducibility(
            base, large_drift, mode="cross_qualified_cpu"
        )
    assert (
        exc_cross.value.record.rejection_code
        == EmbeddingRejectionCode.REPRODUCIBILITY_DRIFT_EXCEEDED
    )


def test_e1_frozen_seed_corpus_capture_reproducible_order_invariant_and_explicit_empty(
    tmp_path: Path,
) -> None:
    """Exit Gate 2: Repeated CH1->E1 runs on frozen seed corpus preserve chunk IDs & exact vectors."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path / "bundle")
    verified = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )
    adapter = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified,
        runtime=DeterministicFixtureEmbeddingRuntime(),
        resource_probe=_healthy_probe(),
    )
    tokenizer = DeterministicWhitespaceReferenceTokenizer()

    ledger_fwd, _seed, oracles, disk_hashes_fwd = _load_frozen_seed_ledger(
        tmp_path / "corpus", reverse_entries=False
    )
    ledger_rev, _seed2, _oracles2, _disk_hashes_rev = _load_frozen_seed_ledger(
        tmp_path / "corpus", reverse_entries=True
    )

    cap_fwd_1 = adapter.embed_chunk_ledger(ledger_fwd, tokenizer=tokenizer)
    cap_fwd_2 = adapter.embed_chunk_ledger(ledger_fwd, tokenizer=tokenizer)
    cap_rev = adapter.embed_chunk_ledger(ledger_rev, tokenizer=tokenizer)

    assert cap_fwd_1.schema_version == EMBEDDING_CAPTURE_SCHEMA_VERSION
    assert cap_fwd_1.execution_provider == ALLOWED_EXECUTION_PROVIDER
    assert cap_fwd_1.is_real_onnx_qualified is False
    assert cap_fwd_1.explicit_empty is False
    assert (
        cap_fwd_1.chunk_count == 6
    )  # KB65-SRC-01..05 (KB65-SRC-04 splits into 2 chunks)
    assert cap_fwd_1.batches_executed == 2  # 6 chunks -> batch(4) + batch(2)
    assert cap_fwd_1.max_batch_sequences_observed == 4
    assert cap_fwd_1.max_padded_tokens_in_batch_observed <= MAX_PADDED_TOKENS_PER_BATCH
    assert cap_fwd_1.vector_buffer_bytes == 6 * PINNED_BGE_M3_DIMENSION * 4

    # Exact reproducibility across repeated run and reversed manifest ingestion order
    assert (
        cap_fwd_1.capture_sha256 == cap_fwd_2.capture_sha256 == cap_rev.capture_sha256
    )
    assert [str(r.chunk_id) for r in cap_fwd_1.records] == sorted(
        str(r.chunk_id) for r in cap_fwd_1.records
    )
    cohort1_fids = {
        "KB65-SRC-01",
        "KB65-SRC-02",
        "KB65-SRC-03",
        "KB65-SRC-04",
        "KB65-SRC-05",
    }
    expected_chunk_ids = sorted(
        c["chunk_id"]
        for c in oracles["expected_chunks"]
        if c["fixture_id"] in cohort1_fids
    )
    assert [str(r.chunk_id) for r in cap_fwd_1.records] == expected_chunk_ids

    for r1, r2 in zip(cap_fwd_1.records, cap_rev.records, strict=True):
        assert r1.chunk_id == r2.chunk_id
        assert r1.vector_content_id == r2.vector_content_id
        assert r1.vector.vector_sha256 == r2.vector.vector_sha256
        rep = compare_dense_vectors_reproducibility(
            r1.vector, r2.vector, mode="same_profile"
        )
        assert rep.max_abs_diff == 0.0
        assert rep.cosine_similarity == pytest.approx(1.0)

    # Original source files on disk remain byte-identical
    for fpath, expected_sha in disk_hashes_fwd.items():
        assert _sha256_file(fpath) == expected_sha

    # Explicit empty corpus skips inference cleanly
    empty_root = tmp_path / "empty_corpus"
    empty_root.mkdir()
    empty_manifest_bytes, auth_empty = _build_manifest_and_authority(
        empty_root, _seed, [], explicit_empty=True
    )
    empty_ledger = CanonicalChunkingAdapter().admit_and_chunk_local_manifest(
        empty_manifest_bytes, auth_empty
    )
    empty_cap = adapter.embed_chunk_ledger(empty_ledger, tokenizer=tokenizer)
    assert empty_cap.explicit_empty is True
    assert empty_cap.chunk_count == 0
    assert empty_cap.batches_executed == 0
    assert empty_cap.records == ()

    # Malformed implicit-empty ledger fails closed
    bad_empty_ledger = replace(empty_ledger, explicit_empty=False)
    with pytest.raises(EmbeddingAdapterError) as exc_imp:
        adapter.embed_chunk_ledger(bad_empty_ledger, tokenizer=tokenizer)
    assert (
        exc_imp.value.record.rejection_code
        == EmbeddingRejectionCode.TENANT_OR_CHUNK_MISMATCH
    )


# ============================================================================
# 3. BATCH LIMITS, PADDING, HEADROOM, DEADLINES & FAILURES (EXIT GATE 3)
# ============================================================================


def test_e1_kb65_03_01_batch_partitioning_padding_invariance_and_limits(
    tmp_path: Path,
) -> None:
    """KB65-03-01: Sequential 4-seq / 2,048-padded-token batches, right-pad=1/mask=0, seq>512 reject."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path / "b")
    verified = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )

    observed_batches: list[
        tuple[tuple[tuple[int, ...], ...], tuple[tuple[int, ...], ...]]
    ] = []
    inner = DeterministicFixtureEmbeddingRuntime()

    class _SpyRuntime:
        execution_provider = ALLOWED_EXECUTION_PROVIDER
        graph_signature = inner.graph_signature
        is_real_onnx_runtime = False

        def embed_padded_batch(
            self,
            padded_input_ids: tuple[tuple[int, ...], ...],
            attention_mask: tuple[tuple[int, ...], ...],
            *,
            timeout_seconds: float,
        ) -> Sequence[Sequence[float]]:
            observed_batches.append((padded_input_ids, attention_mask))
            return inner.embed_padded_batch(
                padded_input_ids, attention_mask, timeout_seconds=timeout_seconds
            )

    adapter = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified,
        runtime=_SpyRuntime(),
        resource_probe=_healthy_probe(),
    )
    tokenizer = DeterministicWhitespaceReferenceTokenizer()

    # 5 chunks -> 2 sequential batches (4 + 1)
    ledger_5 = _make_multi_chunk_ledger(tmp_path, num_chunks=5, words_per_chunk=20)
    cap_5 = adapter.embed_chunk_ledger(ledger_5, tokenizer=tokenizer)
    assert cap_5.batches_executed == 2
    assert len(observed_batches) == 2
    assert len(observed_batches[0][0]) == MAX_BATCH_SEQUENCES
    assert len(observed_batches[1][0]) == 1

    # Verify exact BOS=0, EOS=2, right-padding ID=1, mask=0 invariants on every sequence
    for ids_batch, mask_batch in observed_batches:
        seq_len = len(ids_batch[0])
        assert len(ids_batch) * seq_len <= MAX_PADDED_TOKENS_PER_BATCH
        for ids_row, mask_row in zip(ids_batch, mask_batch, strict=True):
            assert len(ids_row) == seq_len == len(mask_row)
            assert ids_row[0] == BOS_TOKEN_ID
            active_len = sum(mask_row)
            assert ids_row[active_len - 1] == EOS_TOKEN_ID
            assert all(m == 1 for m in mask_row[:active_len])
            assert all(m == 0 for m in mask_row[active_len:])
            assert all(t == PADDING_TOKEN_ID for t in ids_row[active_len:])

    # Sequence > 512 tokens fails closed with BATCH_BUDGET_EXCEEDED
    class _OversizeTokenizer:
        tokenizer_id = "oversize-test"
        tokenizer_revision = PINNED_BGE_M3_REVISION
        tokenizer_json_sha256 = PINNED_BGE_M3_TOKENIZER_JSON_SHA256
        bos_token_id = BOS_TOKEN_ID
        eos_token_id = EOS_TOKEN_ID

        def encode_content_with_offsets(
            self, canonical_text: str
        ) -> TokenizationResult:
            return TokenizationResult(
                tokens=(
                    TokenSpan(token_id=10, char_start=0, char_end=len(canonical_text)),
                )
            )

        def encode_window_with_specials(self, chunk_text: str) -> tuple[int, ...]:
            return (BOS_TOKEN_ID,) + (42,) * MAX_SEQUENCE_TOKENS + (EOS_TOKEN_ID,)

    with pytest.raises(EmbeddingAdapterError) as exc_seq:
        adapter.embed_chunk_ledger(ledger_5, tokenizer=_OversizeTokenizer())
    assert (
        exc_seq.value.record.rejection_code
        == EmbeddingRejectionCode.BATCH_BUDGET_EXCEEDED
    )
    assert exc_seq.value.record.detail_code == "SEQUENCE_EXCEEDS_512_TOKENS"

    # Planned vector buffer > 16 MiB (4,097 * 4,096 B > 16 MiB) fails closed before any inference
    oversize_ledger = replace(ledger_5, chunk_count=4097)
    with pytest.raises(EmbeddingAdapterError) as exc_buf:
        adapter.embed_chunk_ledger(oversize_ledger, tokenizer=tokenizer)
    assert (
        exc_buf.value.record.rejection_code
        == EmbeddingRejectionCode.VECTOR_BUFFER_LIMIT_EXCEEDED
    )


def test_e1_kb65_03_02_host_ram_rss_and_cache_drive_headroom_guards(
    tmp_path: Path,
) -> None:
    """KB65-03-02: Enforces 6 GiB start RAM, 20 GiB disk, 1.5 GiB inter-batch RAM, and 4 GiB RSS."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path / "b")
    verified = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )
    ledger_5 = _make_multi_chunk_ledger(tmp_path, num_chunks=5)
    tokenizer = DeterministicWhitespaceReferenceTokenizer()

    # 1. Start RAM < 6,144 MiB
    adapter_low_start = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified,
        runtime=DeterministicFixtureEmbeddingRuntime(),
        resource_probe=_FixedResourceProbe(
            [HostResourceSnapshot(6143.9, 16384.0, 100.0, 256.0)]
        ),
    )
    with pytest.raises(EmbeddingAdapterError) as exc_s:
        adapter_low_start.embed_chunk_ledger(ledger_5, tokenizer=tokenizer)
    assert (
        exc_s.value.record.rejection_code
        == EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED
    )
    assert exc_s.value.record.detail_code == "INITIAL_HOST_RAM_BELOW_6GIB_FLOOR"

    # 2. Remaining RAM drops below 1,536 MiB before batch 1
    adapter_low_mid = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified,
        runtime=DeterministicFixtureEmbeddingRuntime(),
        resource_probe=_FixedResourceProbe(
            [
                HostResourceSnapshot(8192.0, 16384.0, 100.0, 512.0),
                HostResourceSnapshot(
                    float(MIN_REMAINING_HOST_RAM_MIB - 1), 16384.0, 100.0, 1024.0
                ),
            ]
        ),
    )
    with pytest.raises(EmbeddingAdapterError) as exc_m:
        adapter_low_mid.embed_chunk_ledger(ledger_5, tokenizer=tokenizer)
    assert (
        exc_m.value.record.rejection_code
        == EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED
    )
    assert exc_m.value.record.detail_code == "REMAINING_HOST_RAM_BELOW_1536MIB_RESERVE"
    assert exc_m.value.record.batch_index == 1

    # 3. Worker RSS > 4,096 MiB
    adapter_rss = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified,
        runtime=DeterministicFixtureEmbeddingRuntime(),
        resource_probe=_FixedResourceProbe(
            [HostResourceSnapshot(8192.0, 16384.0, 100.0, 4096.5)]
        ),
    )
    with pytest.raises(EmbeddingAdapterError) as exc_rss:
        adapter_rss.embed_chunk_ledger(ledger_5, tokenizer=tokenizer)
    assert (
        exc_rss.value.record.rejection_code
        == EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED
    )
    assert exc_rss.value.record.detail_code == "WORKER_RSS_EXCEEDS_4GIB_CAP"


def test_e1_kb65_03_03_monotonic_deadline_and_60s_publication_reserve(
    tmp_path: Path,
) -> None:
    """KB65-03-03: 60 s reserve equality expires; 61 s allows bounded 1 s work; 1,200 s job cap."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path / "b")
    verified = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )
    ledger_1 = _make_multi_chunk_ledger(tmp_path, num_chunks=1)
    tokenizer = DeterministicWhitespaceReferenceTokenizer()

    # Exact equality at 60 s publication reserve expires!
    budget_eq = EmbeddingExecutionBudget(
        job_started_monotonic=1000.0,
        lease_expires_monotonic=1000.0 + float(PUBLICATION_RESERVE_SECONDS),
    )
    assert budget_eq.remaining_work_seconds(1000.0) == 0.0
    adapter_eq = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified,
        runtime=DeterministicFixtureEmbeddingRuntime(),
        resource_probe=_healthy_probe(),
        clock_monotonic=lambda: 1000.0,
    )
    with pytest.raises(EmbeddingAdapterError) as exc_eq:
        adapter_eq.embed_chunk_ledger(ledger_1, tokenizer=tokenizer, budget=budget_eq)
    assert (
        exc_eq.value.record.rejection_code
        == EmbeddingRejectionCode.DEADLINE_OR_LEASE_EXPIRED
    )

    # 61 s remaining -> exactly 1.0 s bounded call_timeout passed to runtime
    observed_timeouts: list[float] = []
    inner = DeterministicFixtureEmbeddingRuntime()

    class _TimeoutSpyRuntime:
        execution_provider = ALLOWED_EXECUTION_PROVIDER
        graph_signature = inner.graph_signature
        is_real_onnx_runtime = False

        def embed_padded_batch(
            self,
            padded_input_ids: tuple[tuple[int, ...], ...],
            attention_mask: tuple[tuple[int, ...], ...],
            *,
            timeout_seconds: float,
        ) -> Sequence[Sequence[float]]:
            observed_timeouts.append(timeout_seconds)
            return inner.embed_padded_batch(
                padded_input_ids, attention_mask, timeout_seconds=timeout_seconds
            )

    budget_61 = EmbeddingExecutionBudget(
        job_started_monotonic=1000.0,
        lease_expires_monotonic=1000.0 + float(PUBLICATION_RESERVE_SECONDS) + 1.0,
    )
    adapter_61 = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified,
        runtime=_TimeoutSpyRuntime(),
        resource_probe=_healthy_probe(),
        clock_monotonic=lambda: 1000.0,
    )
    cap = adapter_61.embed_chunk_ledger(ledger_1, tokenizer=tokenizer, budget=budget_61)
    assert cap.chunk_count == 1
    assert observed_timeouts == [1.0]

    # Job elapsed cap == 1,200 s expires even when lease is longer
    budget_job = EmbeddingExecutionBudget(
        job_started_monotonic=1000.0,
        lease_expires_monotonic=5000.0,
    )
    adapter_job = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified,
        runtime=DeterministicFixtureEmbeddingRuntime(),
        resource_probe=_healthy_probe(),
        clock_monotonic=lambda: 1000.0 + float(JOB_ELAPSED_CAP_SECONDS),
    )
    with pytest.raises(EmbeddingAdapterError) as exc_job:
        adapter_job.embed_chunk_ledger(ledger_1, tokenizer=tokenizer, budget=budget_job)
    assert (
        exc_job.value.record.rejection_code
        == EmbeddingRejectionCode.DEADLINE_OR_LEASE_EXPIRED
    )


def test_e1_timeouts_oom_and_partial_batch_failures_atomic_and_non_echoing(
    tmp_path: Path,
) -> None:
    """Exit Gate 3: Timeouts, worker OOM, wrong output count, and runtime errors fail atomically."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path / "b")
    verified = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )
    ledger_5 = _make_multi_chunk_ledger(tmp_path, num_chunks=5)
    tokenizer = DeterministicWhitespaceReferenceTokenizer()
    inner = DeterministicFixtureEmbeddingRuntime()

    def _make_faulty_runtime(mode: str) -> Any:
        class _FaultyRuntime:
            execution_provider = ALLOWED_EXECUTION_PROVIDER
            graph_signature = inner.graph_signature
            is_real_onnx_runtime = False
            calls = 0

            def embed_padded_batch(
                self,
                padded_input_ids: tuple[tuple[int, ...], ...],
                attention_mask: tuple[tuple[int, ...], ...],
                *,
                timeout_seconds: float,
            ) -> Sequence[Sequence[float]]:
                self.calls += 1
                if self.calls == 1 and mode != "wrong_dim_b0":
                    return inner.embed_padded_batch(
                        padded_input_ids,
                        attention_mask,
                        timeout_seconds=timeout_seconds,
                    )
                if mode == "timeout":
                    raise TimeoutError(
                        "simulated inference timeout on secret_chunk_text"
                    )
                if mode == "oom":
                    raise MemoryError("simulated worker OOM")
                if mode == "runtime_err":
                    raise RuntimeError("kernel failure with token0_0 leak")
                if mode == "short_output":
                    return []
                if mode == "wrong_dim_b0":
                    return [[1.0] * 512 for _ in padded_input_ids]
                if mode == "nan_b1":
                    return [[float("nan")] + [0.0] * (PINNED_BGE_M3_DIMENSION - 1)]
                raise AssertionError(f"Unexpected mode {mode}")

        return _FaultyRuntime()

    cases = [
        ("timeout", EmbeddingRejectionCode.CALL_TIMEOUT_EXCEEDED, 1),
        ("oom", EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED, 1),
        ("runtime_err", EmbeddingRejectionCode.PARTIAL_BATCH_FAILURE, 1),
        ("short_output", EmbeddingRejectionCode.PARTIAL_BATCH_FAILURE, 1),
        ("wrong_dim_b0", EmbeddingRejectionCode.VECTOR_DIMENSION_MISMATCH, 0),
        ("nan_b1", EmbeddingRejectionCode.VECTOR_NONFINITE_OR_ZERO, 1),
    ]
    for mode, expected_code, expected_batch_idx in cases:
        adapter = PinnedBgeM3EmbeddingAdapter(
            verified_bundle=verified,
            runtime=_make_faulty_runtime(mode),
            resource_probe=_healthy_probe(),
        )
        with pytest.raises(EmbeddingAdapterError) as exc_info:
            adapter.embed_chunk_ledger(ledger_5, tokenizer=tokenizer)
        rec = exc_info.value.record
        assert rec.rejection_code == expected_code
        assert rec.batch_index == expected_batch_idx
        assert rec.raw_text_echoed is False
        # Verify zero chunk text echoed into error message or detail code
        assert "token0_0" not in str(exc_info.value)
        assert "secret_chunk_text" not in str(exc_info.value)

    # Elapsed wall time > call_timeout also yields CALL_TIMEOUT_EXCEEDED
    ticks = iter([1000.0, 1000.0, 1000.0, 1000.0, 1020.0])
    adapter_slow = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified,
        runtime=DeterministicFixtureEmbeddingRuntime(),
        resource_probe=_healthy_probe(),
        clock_monotonic=lambda: next(ticks),
    )
    with pytest.raises(EmbeddingAdapterError) as exc_slow:
        adapter_slow.embed_chunk_ledger(ledger_5, tokenizer=tokenizer)
    assert (
        exc_slow.value.record.rejection_code
        == EmbeddingRejectionCode.CALL_TIMEOUT_EXCEEDED
    )
    assert exc_slow.value.record.detail_code == "BATCH_CALL_EXCEEDED_TIMEOUT_BOUND"


# ============================================================================
# 4. STATIC AST HYGIENE & PEP 420 ISOLATION
# ============================================================================


def test_e1_embeddings_module_ast_hygiene_and_pep420_isolation() -> None:
    """Verify embeddings.py has zero forbidden static imports and preserves PEP 420 namespace."""
    source = EMBEDDINGS_MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(EMBEDDINGS_MODULE_PATH))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])

    forbidden_static_modules = {
        "onnxruntime",
        "tokenizers",
        "torch",
        "transformers",
        "sentence_transformers",
        "pymilvus",
        "httpx",
        "requests",
        "urllib",
        "http",
        "socket",
        "aiohttp",
        "subprocess",
        "multiprocessing",
        "sqlalchemy",
        "asyncpg",
        "fastapi",
        "starlette",
        "redis",
        "aiokafka",
        "neo4j",
        "openai",
        "anthropic",
        "google",
        "langgraph",
        "presidio_analyzer",
        "spacy",
    }
    assert imported_roots.isdisjoint(
        forbidden_static_modules
    ), f"Forbidden static imports in embeddings.py: {imported_roots & forbidden_static_modules}"
    assert not (EMBEDDINGS_MODULE_PATH.parent / "__init__.py").exists()


# ============================================================================
# 5. TASK 6.5-E1-R1 REGRESSION TESTS (BLK-01..03, NB-01..02)
# ============================================================================


def test_e1_r1_blk01_onnx_runtime_inspects_real_graph_io_and_rejects_incompatible(
    tmp_path: Path,
) -> None:
    """BLK-6.5-E1-01 & NB-6.5-E1-02: OnnxCpuDenseEmbeddingRuntime inspects real inputs/outputs/dtypes/shapes."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path)
    verified = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )

    class _NodeArg:
        def __init__(self, name: str, shape: list[Any], typ: str) -> None:
            self.name = name
            self.shape = shape
            self.type = typ

    def _make_fake_ort(
        inputs: list[_NodeArg],
        outputs: list[_NodeArg],
        *,
        run_return: Any = None,
    ) -> types.ModuleType:
        mod = types.ModuleType("onnxruntime")

        class _ExecMode:
            ORT_SEQUENTIAL = 0

        class _OptLevel:
            ORT_DISABLE_ALL = 0

        class _SessOpts:
            execution_mode = None
            graph_optimization_level = None
            intra_op_num_threads = 0
            inter_op_num_threads = 0
            use_deterministic_compute = False

            def add_session_config_entry(self, k: str, v: str) -> None:
                pass

        class _FakeSession:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def get_providers(self) -> list[str]:
                return [ALLOWED_EXECUTION_PROVIDER]

            def get_inputs(self) -> list[_NodeArg]:
                return inputs

            def get_outputs(self) -> list[_NodeArg]:
                return outputs

            def run(self, output_names: list[str], feed: dict[str, Any]) -> Any:
                return run_return

        mod.ExecutionMode = _ExecMode  # type: ignore[attr-defined]
        mod.GraphOptimizationLevel = _OptLevel  # type: ignore[attr-defined]
        mod.SessionOptions = _SessOpts  # type: ignore[attr-defined]
        mod.InferenceSession = _FakeSession  # type: ignore[attr-defined]
        return mod

    valid_inputs = [
        _NodeArg("input_ids", ["batch", "seq"], "tensor(int64)"),
        _NodeArg("attention_mask", ["batch", "seq"], "tensor(int64)"),
    ]
    bad_cases = [
        (
            valid_inputs,
            [_NodeArg("logits", ["batch", "seq", 250002], "tensor(float16)")],
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
        ),
        (
            valid_inputs,
            [_NodeArg("dense_embedding", ["batch", "seq", 1024], "tensor(float16)")],
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
        ),
        (
            valid_inputs,
            [_NodeArg("dense_embedding", ["batch", 768], "tensor(float)")],
            EmbeddingRejectionCode.VECTOR_DIMENSION_MISMATCH,
        ),
        (
            [
                *valid_inputs,
                _NodeArg("unexpected_required_tensor", ["batch"], "tensor(int64)"),
            ],
            [_NodeArg("dense_embedding", ["batch", "seq", 1024], "tensor(float)")],
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
        ),
        (
            [
                _NodeArg("input_ids", ["batch", "seq"], "tensor(int32)"),
                _NodeArg("attention_mask", ["batch", "seq"], "tensor(int64)"),
            ],
            [_NodeArg("dense_embedding", ["batch", "seq", 1024], "tensor(float)")],
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
        ),
    ]
    for in_args, out_args, expected_code in bad_cases:
        sys.modules["onnxruntime"] = _make_fake_ort(in_args, out_args)
        try:
            with pytest.raises(EmbeddingAdapterError) as exc_info:
                OnnxCpuDenseEmbeddingRuntime(
                    verified,
                    resource_probe=_healthy_probe(),
                    require_live_pinned_inventory=False,
                )
            assert exc_info.value.record.rejection_code == expected_code
        finally:
            sys.modules.pop("onnxruntime", None)

    # Valid dense 3D float32 1024-d graph succeeds and extracts CLS row; empty row fails closed
    cls_vec = [1.0] + [0.0] * (PINNED_BGE_M3_DIMENSION - 1)
    sys.modules["onnxruntime"] = _make_fake_ort(
        valid_inputs,
        [_NodeArg("dense_embedding", ["batch", "seq", 1024], "tensor(float)")],
        run_return=[[[cls_vec, [0.5] * PINNED_BGE_M3_DIMENSION]]],
    )
    try:
        rt_ok = OnnxCpuDenseEmbeddingRuntime(
            verified,
            resource_probe=_healthy_probe(),
            require_live_pinned_inventory=False,
        )
        rows = rt_ok.embed_padded_batch(
            ((0, 42, 2),), ((1, 1, 1),), timeout_seconds=5.0
        )
        assert len(rows) == 1 and len(rows[0]) == PINNED_BGE_M3_DIMENSION
        assert rows[0][0] == 1.0
    finally:
        sys.modules.pop("onnxruntime", None)

    # NB-6.5-E1-02: empty output row raises PARTIAL_BATCH_FAILURE
    sys.modules["onnxruntime"] = _make_fake_ort(
        valid_inputs,
        [_NodeArg("dense_embedding", ["batch", "seq", 1024], "tensor(float)")],
        run_return=[[[]]],
    )
    try:
        rt_empty = OnnxCpuDenseEmbeddingRuntime(
            verified,
            resource_probe=_healthy_probe(),
            require_live_pinned_inventory=False,
        )
        with pytest.raises(EmbeddingAdapterError) as exc_empty_row:
            rt_empty.embed_padded_batch(
                ((0, 42, 2),), ((1, 1, 1),), timeout_seconds=5.0
            )
        assert (
            exc_empty_row.value.record.rejection_code
            == EmbeddingRejectionCode.PARTIAL_BATCH_FAILURE
        )
    finally:
        sys.modules.pop("onnxruntime", None)


def test_e1_r1_blk02_embed_chunk_ledger_authenticates_tokenizer_and_active_token_ids(
    tmp_path: Path,
) -> None:
    """BLK-6.5-E1-02: Substituted tokenizer rev/SHA/special-IDs or embedded padding/bool tokens fail closed."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path / "b")
    verified = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )
    adapter = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified,
        runtime=DeterministicFixtureEmbeddingRuntime(),
        resource_probe=_healthy_probe(),
    )
    ledger = _make_multi_chunk_ledger(tmp_path, num_chunks=1)

    def _make_tok(
        *,
        rev: str = PINNED_BGE_M3_REVISION,
        sha: str = PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
        bos: Any = BOS_TOKEN_ID,
        eos: Any = EOS_TOKEN_ID,
        encoded: tuple[Any, ...] = (BOS_TOKEN_ID, 42, EOS_TOKEN_ID),
    ) -> Any:
        class _Tok:
            tokenizer_id = "test-tok"
            tokenizer_revision = rev
            tokenizer_json_sha256 = sha
            bos_token_id = bos
            eos_token_id = eos

            def encode_content_with_offsets(
                self, canonical_text: str
            ) -> TokenizationResult:
                return TokenizationResult(
                    tokens=(TokenSpan(42, 0, len(canonical_text)),)
                )

            def encode_window_with_specials(self, chunk_text: str) -> tuple[Any, ...]:
                return encoded

        return _Tok()

    bad_tokenizers = [
        (
            _make_tok(rev="0" * 40),
            EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH,
        ),
        (
            _make_tok(sha="f" * 64),
            EmbeddingRejectionCode.ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN,
        ),
        (
            _make_tok(bos=999),
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
        ),
        (
            _make_tok(eos=True),
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
        ),
        (
            _make_tok(encoded=(BOS_TOKEN_ID, PADDING_TOKEN_ID, EOS_TOKEN_ID)),
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
        ),
        (
            _make_tok(encoded=(BOS_TOKEN_ID, -5, EOS_TOKEN_ID)),
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
        ),
        (
            _make_tok(encoded=(BOS_TOKEN_ID, True, EOS_TOKEN_ID)),
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
        ),
    ]
    for tok, expected_code in bad_tokenizers:
        with pytest.raises(EmbeddingAdapterError) as exc_info:
            adapter.embed_chunk_ledger(ledger, tokenizer=tok)
        assert exc_info.value.record.rejection_code == expected_code


def test_e1_r1_blk03_nan_and_cap_bypasses_closed_on_budget_and_host_resources(
    tmp_path: Path,
) -> None:
    """BLK-6.5-E1-03: NaN/Inf/bool/negative-skew/zero-reserve budgets & NaN host telemetry fail closed."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path / "b")
    verified = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )
    ledger = _make_multi_chunk_ledger(tmp_path, num_chunks=1)
    tokenizer = DeterministicWhitespaceReferenceTokenizer()

    bad_budgets = [
        EmbeddingExecutionBudget(
            job_started_monotonic=1000.0,
            lease_expires_monotonic=float("nan"),
        ),
        EmbeddingExecutionBudget(
            job_started_monotonic=1000.0,
            lease_expires_monotonic=1050.0,
            publication_reserve_seconds=0.0,
        ),
        EmbeddingExecutionBudget(
            job_started_monotonic=1000.0,
            lease_expires_monotonic=1050.0,
            clock_skew_buffer_seconds=-500.0,
        ),
        EmbeddingExecutionBudget(
            job_started_monotonic=1000.0,
            lease_expires_monotonic=5000.0,
            job_elapsed_cap_seconds=99999.0,
        ),
        EmbeddingExecutionBudget(
            job_started_monotonic=1000.0,
            lease_expires_monotonic=5000.0,
            max_call_seconds=999.0,
        ),
        EmbeddingExecutionBudget(
            job_started_monotonic=1100.0,  # clock regression: now=1000 < started=1100
            lease_expires_monotonic=1400.0,
        ),
    ]
    adapter_clock = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified,
        runtime=DeterministicFixtureEmbeddingRuntime(),
        resource_probe=_healthy_probe(),
        clock_monotonic=lambda: 1000.0,
    )
    for bad_budget in bad_budgets:
        assert bad_budget.remaining_work_seconds(1000.0) == 0.0
        with pytest.raises(EmbeddingAdapterError) as exc_b:
            adapter_clock.embed_chunk_ledger(
                ledger, tokenizer=tokenizer, budget=bad_budget
            )
        assert (
            exc_b.value.record.rejection_code
            == EmbeddingRejectionCode.DEADLINE_OR_LEASE_EXPIRED
        )

    # NaN / Inf / inconsistent / negative host telemetry fails closed in BOTH adapter & ONNX runtime
    bad_snaps = [
        HostResourceSnapshot(float("nan"), float("nan"), float("nan"), float("nan")),
        HostResourceSnapshot(float("inf"), float("inf"), 100.0, 256.0),
        HostResourceSnapshot(9000.0, 8000.0, 100.0, 256.0),  # avail > total
        HostResourceSnapshot(8192.0, 16384.0, 100.0, -1.0),
    ]
    for bad_snap in bad_snaps:
        bad_probe = _FixedResourceProbe([bad_snap])
        adapter_bad_res = PinnedBgeM3EmbeddingAdapter(
            verified_bundle=verified,
            runtime=DeterministicFixtureEmbeddingRuntime(),
            resource_probe=bad_probe,
        )
        with pytest.raises(EmbeddingAdapterError) as exc_r1:
            adapter_bad_res.embed_chunk_ledger(ledger, tokenizer=tokenizer)
        assert (
            exc_r1.value.record.rejection_code
            == EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED
        )

        with pytest.raises(EmbeddingAdapterError) as exc_r2:
            OnnxCpuDenseEmbeddingRuntime(
                verified,
                resource_probe=_FixedResourceProbe([bad_snap]),
                require_live_pinned_inventory=False,
            )
        assert (
            exc_r2.value.record.rejection_code
            == EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED
        )


def test_e1_r1_nb01_and_nb02_bool_thread_empty_profile_and_explicit_empty_docs_rejected(
    tmp_path: Path,
) -> None:
    """NB-6.5-E1-01 & NB-6.5-E1-02: bool thread flag, empty profile strings, and non-empty chunked_documents reject."""
    bundle_root, lock = _create_synthetic_8file_bundle(tmp_path / "b")
    desc = lock.profile_descriptor

    # bool inter_op_num_threads=True rejected
    bad_flags = RuntimeSessionFlags(inter_op_num_threads=True)  # type: ignore[arg-type]
    with pytest.raises(EmbeddingAdapterError) as exc_bool:
        compute_profile_digest(replace(desc, session_flags=bad_flags))
    assert (
        exc_bool.value.record.rejection_code
        == EmbeddingRejectionCode.COMPANION_LOCK_INVALID
    )

    # Empty profile metadata fields rejected
    for field_name in (
        "python_abi",
        "os_arch",
        "cpu_feature_profile",
        "ort_version",
        "tokenizers_version",
    ):
        with pytest.raises(EmbeddingAdapterError) as exc_empty_meta:
            compute_profile_digest(replace(desc, **{field_name: "   "}))
        assert (
            exc_empty_meta.value.record.rejection_code
            == EmbeddingRejectionCode.COMPANION_LOCK_INVALID
        )

    # NB-6.5-E1-02: explicit_empty=True with non-empty chunked_documents fails closed
    verified = verify_local_artifact_bundle(
        bundle_root,
        lock,
        expected_deployment_id=DEPLOYMENT_ID,
        enforce_live_pinned_sizes_and_oids=False,
    )
    adapter = PinnedBgeM3EmbeddingAdapter(
        verified_bundle=verified,
        runtime=DeterministicFixtureEmbeddingRuntime(),
        resource_probe=_healthy_probe(),
    )
    nonempty_ledger = _make_multi_chunk_ledger(tmp_path, num_chunks=1)
    malformed_empty = replace(
        nonempty_ledger,
        explicit_empty=True,
        chunk_count=0,
        entries=(),
    )
    with pytest.raises(EmbeddingAdapterError) as exc_me:
        adapter.embed_chunk_ledger(
            malformed_empty, tokenizer=DeterministicWhitespaceReferenceTokenizer()
        )
    assert (
        exc_me.value.record.rejection_code
        == EmbeddingRejectionCode.TENANT_OR_CHUNK_MISMATCH
    )
