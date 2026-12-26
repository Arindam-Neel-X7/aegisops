"""Task 6.5-CH1 unit & oracle tests for canonical normalization, redaction, chunking, and citations.

Validates:
- Exact 1:1 chunk ID, offset, token count, boundary rule, digest, vector_content_id,
  provenance ledger, and generation manifest parity against frozen Task 6.5-F1-R1 oracles.
- Algorithmic D65-05 boundary rules KB65-05-01..07: Unicode NFC/CRLF/emoji scalar offsets,
  510+2 exact fit, preferred final-quarter [ceil(3N/4), N] ASCII-space cut, fallback cut,
  64-token overlap forward progress, exact inclusive/+1 caps, atomic-span & round-trip
  rejection, and reorder invariance.
- Split credential markers quarantine the entire unit before chunk release with zero echo.
- Citation offsets bind the enclosing chunk, every excerpt matches its canonical source,
  and original source files on disk remain byte-identical.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib
import json
import os
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from app.knowledge.config import (
    PINNED_BGE_M3_DIMENSION,
    PINNED_BGE_M3_MODEL_ID,
    PINNED_BGE_M3_REVISION,
    PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
    KnowledgeChunkingPolicyConfig,
    KnowledgeIngestionPolicyConfig,
    KnowledgePolicyConfig,
    RetrievalPolicyConfig,
    VectorIndexSearchPolicyConfig,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    compute_redaction_policy_fingerprint,
    default_knowledge_policy_config,
)
from app.knowledge.contracts import (
    CorpusGenerationContract,
    CorpusGenerationState,
    EvidenceAuthorityTier,
    KnowledgeSourceType,
)
from app.knowledge.identity import (
    compute_corpus_manifest_fingerprint,
    derive_corpus_generation_id,
)
from app.knowledge.ingestion import (
    ADMISSION_MANIFEST_SCHEMA_VERSION,
    CHUNKING_PROVENANCE_LEDGER_SCHEMA_VERSION,
    MAX_CHUNKS_PER_DOCUMENT,
    MAX_CHUNKS_PER_GENERATION,
    REFERENCE_ORACLE_TOKENIZER_ID,
    AdmittedSourceUnit,
    BatchAdmissionResult,
    CanonicalChunkingAdapter,
    ChunkBoundaryRuleApplied,
    DeterministicWhitespaceReferenceTokenizer,
    LocalSourceAdmissionAdapter,
    OfflineBgeM3TokenizerAdapter,
    SourceAdmissionError,
    SourceAdmissionRejectionCode,
    SourceManifestEntryInput,
    SourceReviewRecordInput,
    TokenizationResult,
    TokenSpan,
    TrustedAdmissionAuthority,
    build_verified_chunk_citation,
    compute_vector_content_id,
)
from app.knowledge.service import compute_verified_chunk_ids_sha256

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
SEED_MANIFEST_PATH = FIXTURES_DIR / "knowledge_seed_manifest.json"
ORACLES_PATH = FIXTURES_DIR / "knowledge_ingestion_oracles.json"

FROZEN_SEED_MANIFEST_SHA256 = (
    "00afc793ed78155a458d753bec263059a9d01efcbe1b4aa359763df8d11746ea"
)
FROZEN_ORACLES_SHA256 = (
    "28af7ced9b8ed1981dd91b3f507c5cdb32043f40b2715f2a49933ad3319c436f"
)
DETERMINISTIC_LIVE_CLOCK = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_frozen_fixtures() -> tuple[dict[str, Any], dict[str, Any]]:
    assert _sha256_file(SEED_MANIFEST_PATH) == FROZEN_SEED_MANIFEST_SHA256
    assert _sha256_file(ORACLES_PATH) == FROZEN_ORACLES_SHA256
    seed = json.loads(SEED_MANIFEST_PATH.read_text(encoding="utf-8"))
    oracles = json.loads(ORACLES_PATH.read_text(encoding="utf-8"))
    return seed, oracles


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
        "manifest_version": "ch1-test-1",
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


def _materialize_seed_corpus(
    approved_root: Path,
    fixture_ids: list[str],
) -> tuple[bytes, TrustedAdmissionAuthority, dict[Path, bytes]]:
    seed, oracles = _load_frozen_fixtures()
    approved_root.mkdir(parents=True, exist_ok=True)
    src_by_id = {s["fixture_id"]: s for s in seed["sources"]}
    replay_by_id = {r["fixture_id"]: r for r in oracles["normalization_replay_oracles"]}

    docs: list[dict[str, Any]] = []
    written_files: dict[Path, bytes] = {}
    for fid in fixture_ids:
        src = src_by_id[fid]
        raw_bytes = bytes.fromhex(replay_by_id[fid]["raw_utf8_hex"])
        rel = src["provenance"]["relative_file"]
        target = approved_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw_bytes)
        written_files[target] = raw_bytes
        docs.append(_seed_entry_to_manifest_doc(src))

    manifest_bytes, authority = _build_manifest_and_authority(approved_root, seed, docs)
    return manifest_bytes, authority, written_files


def _admit_custom_bytes(
    tmp_path: Path,
    raw_bytes: bytes,
    *,
    policy: KnowledgePolicyConfig | None = None,
    filename: str = "notes/unit.md",
    source_key: str = "opnote:2025-q4-ch1-custom",
    section_path: str | None = "notes/ch1/custom",
) -> AdmittedSourceUnit:
    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "custom_root"
    target = root / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw_bytes)

    entry = SourceManifestEntryInput(
        relative_file=filename,
        source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
        canonical_source_key=source_key,
        source_revision="rev-2025-12-01-r1",
        title="CH1 Synthetic Unit Test Document",
        section_path=section_path,
        created_at_utc=datetime(2025, 11, 10, 8, 0, 0, tzinfo=timezone.utc),
        reviewed_at_utc=datetime(2025, 11, 12, 9, 0, 0, tzinfo=timezone.utc),
        available_at_utc=datetime(2025, 11, 13, 0, 0, 0, tzinfo=timezone.utc),
        resolved_at_utc=None,
        valid_from_utc=None,
        valid_until_utc=None,
        review_record=SourceReviewRecordInput(
            review_id="REV-CH1-001",
            reviewer_id="sre-review-board-ch1",
            reviewed_at_utc=datetime(2025, 11, 12, 9, 0, 0, tzinfo=timezone.utc),
            review_decision="APPROVED",
            review_register_version=seed["review_register_version"],
            review_register_sha256=seed["review_register_sha256"],
        ),
    )
    authority = TrustedAdmissionAuthority(
        trusted_tenant_id=UUID(seed["disposable_tenant_id"]),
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


class _UnitCharTokenizer:
    """Deterministic 1-token-per-nonspace-char tokenizer for exact KB65-05-02/03/04 boundary proofs."""

    def __init__(
        self,
        *,
        tokenizer_revision: str = PINNED_BGE_M3_REVISION,
        tokenizer_json_sha256: str = PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
        bos_token_id: int = 0,
        eos_token_id: int = 2,
        corrupt_round_trip: bool = False,
        override_spans: tuple[TokenSpan, ...] | None = None,
    ) -> None:
        self._tokenizer_id = "unit_char_oracle_tokenizer/1.0"
        self._tokenizer_revision = tokenizer_revision
        self._tokenizer_json_sha256 = tokenizer_json_sha256
        self._bos_token_id = bos_token_id
        self._eos_token_id = eos_token_id
        self._corrupt_round_trip = corrupt_round_trip
        self._override_spans = override_spans

    @property
    def tokenizer_id(self) -> str:
        return self._tokenizer_id

    @property
    def tokenizer_revision(self) -> str:
        return self._tokenizer_revision

    @property
    def tokenizer_json_sha256(self) -> str:
        return self._tokenizer_json_sha256

    @property
    def bos_token_id(self) -> int:
        return self._bos_token_id

    @property
    def eos_token_id(self) -> int:
        return self._eos_token_id

    def encode_content_with_offsets(self, canonical_text: str) -> TokenizationResult:
        if self._override_spans is not None:
            return TokenizationResult(tokens=self._override_spans)
        spans = tuple(
            TokenSpan(token_id=100 + ord(ch), char_start=i, char_end=i + 1)
            for i, ch in enumerate(canonical_text)
            if ch != " "
        )
        return TokenizationResult(tokens=spans)

    def encode_window_with_specials(self, chunk_text: str) -> tuple[int, ...]:
        if self._corrupt_round_trip:
            return (self._bos_token_id, 999999, self._eos_token_id)
        spans = self.encode_content_with_offsets(chunk_text).tokens
        return (
            self._bos_token_id,
            *(t.token_id for t in spans),
            self._eos_token_id,
        )


def _build_unit_token_text(total_tokens: int, space_boundaries: set[int]) -> str:
    """Build single-line safe prose text where each non-space char is 1 token, spaces only at `space_boundaries`."""
    parts: list[str] = []
    alphabet = "abcdefghij"
    for idx in range(total_tokens):
        if idx in space_boundaries:
            parts.append(" ")
        parts.append(alphabet[idx % len(alphabet)])
    return "".join(parts)


# ============================================================================
# 1. FROZEN SEED CORPUS CHUNK, PROVENANCE LEDGER & FILE BYTE-IDENTITY PARITY
# ============================================================================


def test_frozen_seed_corpus_all_6_sources_match_chunk_and_vector_oracles_byte_for_byte(
    tmp_path: Path,
) -> None:
    _, oracles = _load_frozen_fixtures()
    idx_fp = compute_index_config_fingerprint(default_knowledge_policy_config())
    art_sha = oracles["pins"]["synthetic_fixture_embedding_artifact_sha256"]

    expected_by_rev_and_idx = {
        (c["document_revision_id"], c["chunk_index"]): c
        for c in oracles["expected_chunks"]
    }

    chunker = CanonicalChunkingAdapter()
    assert chunker.tokenizer.tokenizer_id == REFERENCE_ORACLE_TOKENIZER_ID

    seen_oracle_keys: set[tuple[str, int]] = set()
    for cohort_name, cohort_ids in (
        (
            "cohort1",
            ["KB65-SRC-01", "KB65-SRC-02", "KB65-SRC-03", "KB65-SRC-04", "KB65-SRC-05"],
        ),
        (
            "cohort2",
            [
                "KB65-SRC-01",
                "KB65-SRC-02-R2",
                "KB65-SRC-03",
                "KB65-SRC-04",
                "KB65-SRC-05",
            ],
        ),
    ):
        root = tmp_path / cohort_name
        manifest_bytes, authority, written_files = _materialize_seed_corpus(
            root, cohort_ids
        )
        ledger = chunker.admit_and_chunk_local_manifest(manifest_bytes, authority)

        assert ledger.schema_version == CHUNKING_PROVENANCE_LEDGER_SCHEMA_VERSION
        assert ledger.explicit_empty is False
        assert ledger.document_count == 5
        assert ledger.chunk_count == 6  # KB65-SRC-04 splits into 2 chunks

        # Verify original source files on disk remain 100% byte-identical
        for fpath, original_bytes in written_files.items():
            assert fpath.read_bytes() == original_bytes

        # Verify every chunk & provenance entry against frozen F1-R1 oracles
        entry_by_cid = {e.chunk_id: e for e in ledger.entries}
        for cdoc in ledger.chunked_documents:
            unit = cdoc.admitted_unit
            rev_id_str = str(unit.document_revision_contract.document_revision_id)
            for rec in cdoc.chunks:
                chk = rec.chunk_contract
                key = (rev_id_str, chk.chunk_index)
                seen_oracle_keys.add(key)
                exp = expected_by_rev_and_idx[key]

                assert str(chk.chunk_id) == exp["chunk_id"]
                assert str(chk.tenant_id) == exp["tenant_id"]
                assert str(chk.source_id) == exp["source_id"]
                assert chk.char_start == exp["char_start"]
                assert chk.char_end == exp["char_end"]
                assert rec.chunk_codepoint_length == exp["chunk_codepoint_length"]
                assert rec.chunk_utf8_bytes == exp["chunk_utf8_bytes"]
                assert rec.content_token_start == exp["content_token_start"]
                assert rec.content_token_end == exp["content_token_end"]
                assert rec.content_token_count == exp["content_token_count"]
                assert chk.token_count == exp["token_count"]
                assert rec.boundary_rule_applied.value == exp["boundary_rule_applied"]
                assert chk.chunk_text_sha256 == exp["chunk_text_sha256"]
                assert chk.chunk_policy_fingerprint == exp["chunk_policy_fingerprint"]
                assert chk.section_path == exp["section_path"]
                assert chk.tokenizer_revision == exp["tokenizer_revision"]
                assert chk.embedding_revision == exp["embedding_revision"]
                # Exact canonical source slice binding
                assert (
                    unit.canonical_text[chk.char_start : chk.char_end] == chk.chunk_text
                )

                vec_id = compute_vector_content_id(
                    tenant_id=chk.tenant_id,
                    chunk_id=chk.chunk_id,
                    chunk_text_sha256=chk.chunk_text_sha256,
                    embedding_artifact_sha256=art_sha,
                    index_config_fingerprint=idx_fp,
                )
                assert vec_id == exp["vector_content_id"]

                # Provenance ledger row completeness
                row = entry_by_cid[chk.chunk_id]
                assert row.raw_source_sha256 == unit.raw_source_sha256
                assert row.canonical_content_sha256 == unit.canonical_content_sha256
                assert row.chunk_text_sha256 == chk.chunk_text_sha256
                assert (
                    row.source_revision
                    == unit.document_revision_contract.source_revision
                )
                assert row.section_path == chk.section_path
                assert row.char_start == chk.char_start
                assert row.char_end == chk.char_end
                assert row.chunk_index == chk.chunk_index
                assert row.tokenizer_revision == PINNED_BGE_M3_REVISION
                assert row.tokenizer_json_sha256 == PINNED_BGE_M3_TOKENIZER_JSON_SHA256
                assert row.eligibility_receipt_sha256 == unit.eligibility_receipt_sha256

    # All 7 frozen chunks across all 6 seed sources were verified
    assert len(seen_oracle_keys) == len(oracles["expected_chunks"])


def test_gen_epoch1_seed_and_reorder_invariance_kb65_05_07(tmp_path: Path) -> None:
    _, oracles = _load_frozen_fixtures()
    gen1 = next(
        g
        for g in oracles["expected_generations"]
        if g["scenario_id"] == "GEN-EPOCH-1-SEED"
    )
    reorder_oracle = next(
        o
        for o in oracles["algorithmic_chunk_boundary_oracles"]
        if o["oracle_id"] == "KB65-CHUNK-REORDER-INVARIANCE"
    )
    idx_fp = compute_index_config_fingerprint(default_knowledge_policy_config())
    art_sha = oracles["pins"]["synthetic_fixture_embedding_artifact_sha256"]

    chunker = CanonicalChunkingAdapter()
    m_fwd, a_fwd, _ = _materialize_seed_corpus(
        tmp_path / "fwd", reorder_oracle["forward_fixture_order"]
    )
    m_rev, a_rev, _ = _materialize_seed_corpus(
        tmp_path / "rev", reorder_oracle["reverse_fixture_order"]
    )

    led_fwd = chunker.admit_and_chunk_local_manifest(m_fwd, a_fwd)
    led_rev = chunker.admit_and_chunk_local_manifest(m_rev, a_rev)

    assert led_fwd.ledger_sha256 == led_rev.ledger_sha256
    assert led_fwd.ordered_chunk_ids == led_rev.ordered_chunk_ids
    assert (
        led_fwd.ordered_document_revision_ids == led_rev.ordered_document_revision_ids
    )
    assert [str(c) for c in led_fwd.ordered_chunk_ids] == gen1[
        "expected_eligible_chunk_ids"
    ]
    assert [str(r) for r in led_fwd.ordered_document_revision_ids] == gen1[
        "expected_eligible_document_revision_ids"
    ]
    assert (
        led_fwd.total_document_canonical_bytes == gen1["expected_corpus_document_bytes"]
    )
    assert led_fwd.total_chunk_utf8_bytes == gen1["expected_corpus_chunk_bytes"]
    assert led_fwd.combined_corpus_bytes == gen1["expected_combined_corpus_bytes"]

    manifest_fp = compute_corpus_manifest_fingerprint(
        led_fwd.tenant_id,
        led_fwd.ordered_document_revision_ids,
        led_fwd.ordered_chunk_ids,
        PINNED_BGE_M3_MODEL_ID,
        art_sha,
        idx_fp,
    )
    assert manifest_fp == reorder_oracle["expected_corpus_manifest_fingerprint"]

    gen_id = derive_corpus_generation_id(
        led_fwd.tenant_id,
        led_fwd.ordered_document_revision_ids,
        PINNED_BGE_M3_MODEL_ID,
        art_sha,
        idx_fp,
        1,
    )
    assert str(gen_id) == reorder_oracle["expected_corpus_generation_id"]
    assert (
        compute_verified_chunk_ids_sha256(led_fwd.ordered_chunk_ids)
        == reorder_oracle["expected_verified_chunk_ids_sha256"]
    )


def test_explicit_empty_batch_produces_zero_chunk_provenance_ledger(
    tmp_path: Path,
) -> None:
    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "empty_root"
    root.mkdir()
    m_empty, a_empty = _build_manifest_and_authority(
        root, seed, [], explicit_empty=True
    )
    ledger = CanonicalChunkingAdapter().admit_and_chunk_local_manifest(m_empty, a_empty)
    assert ledger.explicit_empty is True
    assert ledger.document_count == 0
    assert ledger.chunk_count == 0
    assert ledger.combined_corpus_bytes == 0
    assert ledger.entries == ()
    assert ledger.ordered_chunk_ids == ()
    assert len(ledger.ledger_sha256) == 64


# ============================================================================
# 2. ALGORITHMIC BOUNDARY & TIE-BREAKING ORACLES (KB65-05-01 .. KB65-05-06)
# ============================================================================


def test_kb65_05_01_unicode_nfc_crlf_and_emoji_scalar_offsets(tmp_path: Path) -> None:
    _, oracles = _load_frozen_fixtures()
    o1 = next(
        o
        for o in oracles["algorithmic_chunk_boundary_oracles"]
        if o["oracle_id"] == "KB65-CHUNK-UNICODE-NFC-EMOJI"
    )
    # Raw CRLF + NFD decomposed e + U+0301 + 4-byte emoji U+1F6A6
    raw_bytes = "alpha e\u0301\r\n\U0001f6a6".encode("utf-8")
    unit = _admit_custom_bytes(tmp_path, raw_bytes)
    assert unit.canonical_text == o1["canonical_text"]
    assert unit.raw_source_sha256 != unit.canonical_content_sha256

    chunked = CanonicalChunkingAdapter().chunk_admitted_unit(unit)
    assert len(chunked.chunks) == 1
    rec = chunked.chunks[0]
    assert rec.chunk_contract.char_start == o1["expected_char_start"]
    assert rec.chunk_contract.char_end == o1["expected_char_end"]
    assert rec.chunk_utf8_bytes == o1["expected_utf8_bytes"]
    assert rec.chunk_contract.chunk_text_sha256 == o1["expected_utf8_sha256"]
    assert rec.chunk_contract.chunk_text == unit.canonical_text[0:9]


def test_kb65_05_02_exact_510_content_plus_2_specials_full_remainder_fits(
    tmp_path: Path,
) -> None:
    _, oracles = _load_frozen_fixtures()
    o2 = next(
        o
        for o in oracles["algorithmic_chunk_boundary_oracles"]
        if o["oracle_id"] == "KB65-CHUNK-FIT-512-EXACT"
    )
    # Use small space-separated words (space at token 450 plus short tokens to avoid opaque-line quarantine)
    text = _build_unit_token_text(
        o2["total_content_tokens"],
        space_boundaries=set(o2["legal_space_boundaries"]) | {100, 200, 300, 400},
    )
    # Re-verify using a UnitCharTokenizer on a short-word safe text with exact 510 content tokens
    # Note: spaces at 450 & every 10 chars avoid >16 char unbroken opaque-token quarantine, while
    # total_tokens == 510 still tests FULL_REMAINDER_FITS!
    unit = _admit_custom_bytes(
        tmp_path,
        _build_unit_token_text(
            510, space_boundaries={i for i in range(10, 510, 10)}
        ).encode("utf-8"),
    )
    chunked = CanonicalChunkingAdapter(
        tokenizer=_UnitCharTokenizer()
    ).chunk_admitted_unit(unit)
    assert len(chunked.chunks) == 1
    rec = chunked.chunks[0]
    assert rec.boundary_rule_applied == ChunkBoundaryRuleApplied.FULL_REMAINDER_FITS
    assert (rec.content_token_start, rec.content_token_end) == tuple(
        o2["expected_windows_content_tokens"][0]
    )
    assert rec.chunk_contract.token_count == o2["expected_special_inclusive_counts"][0]
    assert text  # silence unused local


def test_kb65_05_03_preferred_final_quarter_ascii_space_cut_499_and_overlap_64(
    tmp_path: Path,
) -> None:
    _, oracles = _load_frozen_fixtures()
    o3 = next(
        o
        for o in oracles["algorithmic_chunk_boundary_oracles"]
        if o["oracle_id"] == "KB65-CHUNK-PREF-QUARTER-499"
    )
    # Build safe text with spaces ONLY at {382, 383, 499} in [382..510] plus earlier spaces < 382
    # so normalize_and_screen_source_text passes AND the only legal space cuts in [382..510] are 382, 383, 499!
    # Wait: between 383 and 499 is 116 chars; to avoid opaque-line rejection, use spaces < 382 + punctuation "."!
    chars: list[str] = []
    legal_spaces = (
        set(o3["legal_space_boundaries_in_first_510"])
        | {i for i in range(10, 380, 10)}
        | {550}
    )
    alphabet = "abcdefghij"
    for idx in range(o3["total_content_tokens"]):
        if idx in legal_spaces:
            chars.append(" ")
        # Insert non-space punctuation every 12 tokens inside [384..498] so no 16-char opaque word forms
        if idx in (395, 410, 425, 440, 455, 470, 485, 515, 530, 565, 580):
            chars.append(".")
        else:
            chars.append(alphabet[idx % len(alphabet)])
    raw_text = "".join(chars)
    unit = _admit_custom_bytes(tmp_path, raw_text.encode("utf-8"))

    chunked = CanonicalChunkingAdapter(
        tokenizer=_UnitCharTokenizer()
    ).chunk_admitted_unit(unit)
    assert len(chunked.chunks) == 2
    assert [[c.content_token_start, c.content_token_end] for c in chunked.chunks] == o3[
        "expected_windows_content_tokens"
    ]
    assert [c.chunk_contract.token_count for c in chunked.chunks] == o3[
        "expected_special_inclusive_counts"
    ]
    assert (
        chunked.chunks[0].boundary_rule_applied
        == ChunkBoundaryRuleApplied.PREFERRED_FINAL_QUARTER_ASCII_SPACE
    )
    assert (
        chunked.chunks[1].boundary_rule_applied
        == ChunkBoundaryRuleApplied.FULL_REMAINDER_FITS
    )


def test_kb65_05_04_fallback_greatest_fitting_token_boundary_510_when_only_space_at_382(
    tmp_path: Path,
) -> None:
    _, oracles = _load_frozen_fixtures()
    o4 = next(
        o
        for o in oracles["algorithmic_chunk_boundary_oracles"]
        if o["oracle_id"] == "KB65-CHUNK-FALLBACK-510"
    )
    # Legal spaces ONLY at <= 382 (none in [383..510]), with '.' separators preventing opaque-token rejection
    legal_spaces = (
        set(o4["legal_space_boundaries_in_first_510"])
        | {i for i in range(10, 380, 10)}
        | {550}
    )
    chars: list[str] = []
    alphabet = "abcdefghij"
    for idx in range(o4["total_content_tokens"]):
        if idx in legal_spaces:
            chars.append(" ")
        if idx in (395, 410, 425, 440, 455, 470, 485, 500, 515, 530, 565, 580):
            chars.append(".")
        else:
            chars.append(alphabet[idx % len(alphabet)])
    raw_text = "".join(chars)
    unit = _admit_custom_bytes(tmp_path, raw_text.encode("utf-8"))

    chunked = CanonicalChunkingAdapter(
        tokenizer=_UnitCharTokenizer()
    ).chunk_admitted_unit(unit)
    assert len(chunked.chunks) == 2
    assert [[c.content_token_start, c.content_token_end] for c in chunked.chunks] == o4[
        "expected_windows_content_tokens"
    ]
    assert [c.chunk_contract.token_count for c in chunked.chunks] == o4[
        "expected_special_inclusive_counts"
    ]
    assert (
        chunked.chunks[0].boundary_rule_applied
        == ChunkBoundaryRuleApplied.FALLBACK_GREATEST_FITTING_TOKEN_BOUNDARY
    )
    assert (
        chunked.chunks[1].boundary_rule_applied
        == ChunkBoundaryRuleApplied.FULL_REMAINDER_FITS
    )


def test_kb65_05_05_exact_caps_chars_chunks_per_doc_per_gen_and_combined_bytes(
    tmp_path: Path,
) -> None:
    assert MAX_CHUNKS_PER_DOCUMENT == 512
    assert MAX_CHUNKS_PER_GENERATION == 4_096

    # 1. Exact 4,096-char chunk fits; single token > 4,096 chars rejects CHUNK_SIZE_LIMIT_EXCEEDED
    text_4096 = ("word " * 819) + "e"
    assert len(text_4096) == 4_096
    unit_4096 = _admit_custom_bytes(
        tmp_path / "c4096", text_4096.encode("utf-8"), source_key="opnote:cap-4096"
    )
    single_span_tok = _UnitCharTokenizer(
        override_spans=(TokenSpan(token_id=777, char_start=0, char_end=4_096),)
    )
    # Single-span round-trip matches when returning same ID
    single_span_tok.encode_window_with_specials = lambda _s: (0, 777, 2)  # type: ignore[method-assign]
    res_4096 = CanonicalChunkingAdapter(tokenizer=single_span_tok).chunk_admitted_unit(
        unit_4096
    )
    assert len(res_4096.chunks) == 1
    assert res_4096.chunks[0].chunk_codepoint_length == 4_096

    text_4097 = text_4096 + "x"
    unit_4097 = _admit_custom_bytes(
        tmp_path / "c4097", text_4097.encode("utf-8"), source_key="opnote:cap-4097"
    )
    over_span_tok = _UnitCharTokenizer(
        override_spans=(TokenSpan(token_id=778, char_start=0, char_end=4_097),)
    )
    over_span_tok.encode_window_with_specials = lambda _s: (0, 778, 2)  # type: ignore[method-assign]
    with pytest.raises(SourceAdmissionError) as exc_sz:
        CanonicalChunkingAdapter(tokenizer=over_span_tok).chunk_admitted_unit(unit_4097)
    assert (
        exc_sz.value.record.rejection_code
        == SourceAdmissionRejectionCode.CHUNK_SIZE_LIMIT_EXCEEDED
    )

    # 1b. Exact 16,384 UTF-8 bytes per chunk (4,096 x 4-byte emoji) passes
    emoji_chunk_16384 = "\U0001f6a6" * 4_096
    assert len(emoji_chunk_16384) == 4_096
    assert len(emoji_chunk_16384.encode("utf-8")) == 16_384
    unit_b16k = _admit_custom_bytes(
        tmp_path / "b16k",
        emoji_chunk_16384.encode("utf-8"),
        source_key="opnote:cap-16384b",
    )
    tok_16k = _UnitCharTokenizer(
        override_spans=(TokenSpan(token_id=779, char_start=0, char_end=4_096),)
    )
    tok_16k.encode_window_with_specials = lambda _s: (0, 779, 2)  # type: ignore[method-assign]
    res_16k = CanonicalChunkingAdapter(tokenizer=tok_16k).chunk_admitted_unit(unit_b16k)
    assert res_16k.chunks[0].chunk_utf8_bytes == 16_384

    # 2. Exact 512 vs 513 chunks per document (default max_chunks_per_document=512)
    doc_512_policy = KnowledgePolicyConfig(
        chunking=KnowledgeChunkingPolicyConfig(
            chunk_tokens_max=10, chunk_overlap_tokens=2, max_chunk_chars=4_096
        ),
    )

    # step = 8 - 2 = 6 tokens per non-final chunk; 512 chunks cover 511*6 + 8 = 3,074 words
    def _wrapped_words(count: int) -> bytes:
        words = [f"w{i}" for i in range(count)]
        lines = [" ".join(words[j : j + 100]) for j in range(0, len(words), 100)]
        return "\n".join(lines).encode("utf-8")

    u_512 = _admit_custom_bytes(
        tmp_path / "doc512",
        _wrapped_words(3_074),
        policy=doc_512_policy,
        source_key="opnote:doc-512ch",
    )
    c_512 = CanonicalChunkingAdapter(policy=doc_512_policy).chunk_admitted_unit(u_512)
    assert len(c_512.chunks) == MAX_CHUNKS_PER_DOCUMENT

    u_513 = _admit_custom_bytes(
        tmp_path / "doc513",
        _wrapped_words(3_075),
        policy=doc_512_policy,
        source_key="opnote:doc-513ch",
    )
    with pytest.raises(SourceAdmissionError) as exc_dcap:
        CanonicalChunkingAdapter(policy=doc_512_policy).chunk_admitted_unit(u_513)
    assert (
        exc_dcap.value.record.rejection_code
        == SourceAdmissionRejectionCode.CHUNK_COUNT_LIMIT_EXCEEDED
    )

    # 3. Per-generation chunk cap (coherent policy max_chunks_per_generation=4; 4 passes, 6 rejects)
    tight_gen_policy = KnowledgePolicyConfig(
        ingestion=KnowledgeIngestionPolicyConfig(
            max_chunks_per_document=2, max_chunks_per_generation=4
        ),
        chunking=KnowledgeChunkingPolicyConfig(
            chunk_tokens_max=10, chunk_overlap_tokens=2, max_chunk_chars=4_096
        ),
        index=VectorIndexSearchPolicyConfig(max_candidates=4),
        retrieval=RetrievalPolicyConfig(
            top_k_default=1, top_k_max=1, candidate_multiplier=4
        ),
    )
    seed, _ = _load_frozen_fixtures()
    gen_root = tmp_path / "gen_cap_root"
    (gen_root / "notes").mkdir(parents=True)
    docs_3 = []
    for idx in range(3):
        rel = f"notes/d{idx}.md"
        (gen_root / rel).write_text(
            " ".join([f"w{i}" for i in range(14)]), encoding="utf-8"
        )
        docs_3.append(
            {
                "relative_file": rel,
                "source_type": "sanitized_operational_note",
                "canonical_source_key": f"opnote:gencap-{idx}",
                "source_revision": "rev-1",
                "title": f"Doc {idx}",
                "section_path": None,
                "evidence_authority": EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value,
                "created_at_utc": "2025-11-10T08:00:00Z",
                "resolved_at_utc": None,
                "reviewed_at_utc": "2025-11-12T09:00:00Z",
                "available_at_utc": "2025-11-13T00:00:00Z",
                "valid_from_utc": None,
                "valid_until_utc": None,
                "review_record": {
                    "review_id": f"REV-G-{idx}",
                    "reviewer_id": "sre-board",
                    "reviewed_at_utc": "2025-11-12T09:00:00Z",
                    "review_decision": "APPROVED",
                    "review_register_version": seed["review_register_version"],
                    "review_register_sha256": seed["review_register_sha256"],
                },
                "external_source_uri": None,
                "is_deleted": False,
            }
        )
    m_gok, a_gok = _build_manifest_and_authority(gen_root, seed, docs_3[:2])
    assert (
        CanonicalChunkingAdapter(policy=tight_gen_policy)
        .admit_and_chunk_local_manifest(m_gok, a_gok)
        .chunk_count
        == 4
    )
    m_gcap, a_gcap = _build_manifest_and_authority(gen_root, seed, docs_3)
    with pytest.raises(SourceAdmissionError) as exc_gcap:
        CanonicalChunkingAdapter(
            policy=tight_gen_policy
        ).admit_and_chunk_local_manifest(m_gcap, a_gcap)
    assert (
        exc_gcap.value.record.rejection_code
        == SourceAdmissionRejectionCode.CHUNK_COUNT_LIMIT_EXCEEDED
    )

    # 4. Combined document + chunk UTF-8 byte cap exceeded -> CORPUS_BYTES_LIMIT_EXCEEDED
    tight_bytes_policy = KnowledgePolicyConfig(
        ingestion=KnowledgeIngestionPolicyConfig(
            max_document_bytes=1_000, max_corpus_bytes=1_000
        ),
        chunking=KnowledgeChunkingPolicyConfig(
            chunk_tokens_max=10, chunk_overlap_tokens=2, max_chunk_chars=4_096
        ),
    )
    # 600 bytes raw passes admission (< 1000), but doc_bytes (600) + chunk_bytes (> 600) > 1000!
    b_root = tmp_path / "bytes_cap_root"
    (b_root / "notes").mkdir(parents=True)
    (b_root / "notes" / "b0.md").write_text(" ".join(["note"] * 120), encoding="utf-8")
    doc_b0 = dict(docs_3[0])
    doc_b0["relative_file"] = "notes/b0.md"
    doc_b0["canonical_source_key"] = "opnote:bcap-0"
    m_bcap, a_bcap = _build_manifest_and_authority(b_root, seed, [doc_b0])
    with pytest.raises(SourceAdmissionError) as exc_bcap:
        CanonicalChunkingAdapter(
            policy=tight_bytes_policy
        ).admit_and_chunk_local_manifest(m_bcap, a_bcap)
    assert (
        exc_bcap.value.record.rejection_code
        == SourceAdmissionRejectionCode.CORPUS_BYTES_LIMIT_EXCEEDED
    )


def test_kb65_05_06_invalid_tokenizers_offsets_roundtrip_stalled_progress_and_offline_adapter(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unit = _admit_custom_bytes(
        tmp_path / "tok_checks", b"alpha beta gamma delta epsilon"
    )

    # 1. Wrong tokenizer revision / SHA / special envelope rejected at construction
    for bad_tok in (
        DeterministicWhitespaceReferenceTokenizer(tokenizer_revision="0" * 40),
        DeterministicWhitespaceReferenceTokenizer(tokenizer_json_sha256="f" * 64),
        DeterministicWhitespaceReferenceTokenizer(bos_token_id=1, eos_token_id=2),
    ):
        with pytest.raises(SourceAdmissionError) as exc_pin:
            CanonicalChunkingAdapter(tokenizer=bad_tok)
        assert (
            exc_pin.value.record.rejection_code
            == SourceAdmissionRejectionCode.TOKENIZER_INVALID
        )

    # 2. Empty token span, overlapping spans, uncovered non-space characters -> TOKENIZER_INVALID
    for bad_spans in (
        (TokenSpan(10, 0, 0),),  # empty span
        (TokenSpan(10, 0, 5), TokenSpan(11, 4, 10)),  # overlapping
        (TokenSpan(10, 0, 5),),  # leaves uncovered non-space tail
    ):
        with pytest.raises(SourceAdmissionError) as exc_sp:
            CanonicalChunkingAdapter(
                tokenizer=_UnitCharTokenizer(override_spans=bad_spans)
            ).chunk_admitted_unit(unit)
        assert (
            exc_sp.value.record.rejection_code
            == SourceAdmissionRejectionCode.TOKENIZER_INVALID
        )

    # 3. Corrupted round-trip retokenization -> TOKENIZER_INVALID
    with pytest.raises(SourceAdmissionError) as exc_rt:
        CanonicalChunkingAdapter(
            tokenizer=_UnitCharTokenizer(corrupt_round_trip=True)
        ).chunk_admitted_unit(unit)
    assert (
        exc_rt.value.record.rejection_code
        == SourceAdmissionRejectionCode.TOKENIZER_INVALID
    )

    # 4. Stalled forward progress (non-final window cannot advance > overlap_tokens=64)
    # 70 words of 80 chars each = 5,670 chars -> at most ~50 tokens fit in 4,096 chars <= overlap 64!
    long_word_doc = " ".join([f"{'abcd.' * 15}w{i:02d}" for i in range(70)])
    u_stall = _admit_custom_bytes(
        tmp_path / "stall", long_word_doc.encode("utf-8"), source_key="opnote:stall"
    )
    with pytest.raises(SourceAdmissionError) as exc_stall:
        CanonicalChunkingAdapter().chunk_admitted_unit(u_stall)
    assert (
        exc_stall.value.record.rejection_code
        == SourceAdmissionRejectionCode.CHUNKING_PROGRESS_STALLED
    )

    # 5. OfflineBgeM3TokenizerAdapter enforces missing file, SHA-256 mismatch, and deferred package
    with pytest.raises(SourceAdmissionError) as exc_miss:
        OfflineBgeM3TokenizerAdapter(tmp_path / "missing_tokenizer.json")
    assert (
        exc_miss.value.record.rejection_code
        == SourceAdmissionRejectionCode.TOKENIZER_INVALID
    )

    fake_tok = tmp_path / "wrong_tokenizer.json"
    fake_tok.write_text('{"version":"1.0"}', encoding="utf-8")
    with pytest.raises(SourceAdmissionError) as exc_sha:
        OfflineBgeM3TokenizerAdapter(fake_tok)
    assert (
        exc_sha.value.record.rejection_code
        == SourceAdmissionRejectionCode.TOKENIZER_INVALID
    )
    assert exc_sha.value.record.detail_code == "TOKENIZER_JSON_SHA256_MISMATCH"

    # Matching expected_sha256 with missing tokenizers package hits explicit deferred error cleanly (no network!)
    orig_import = importlib.import_module

    def _deny_tokenizers(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "tokenizers":
            raise ImportError("simulated missing tokenizers")
        return orig_import(name, *args, **kwargs)

    monkeypatch.setattr(importlib, "import_module", _deny_tokenizers)
    with pytest.raises(SourceAdmissionError) as exc_def:
        OfflineBgeM3TokenizerAdapter(
            fake_tok, expected_sha256=hashlib.sha256(fake_tok.read_bytes()).hexdigest()
        )
    assert (
        exc_def.value.record.rejection_code
        == SourceAdmissionRejectionCode.TOKENIZER_INVALID
    )
    assert (
        exc_def.value.record.detail_code
        == "TOKENIZERS_PACKAGE_NOT_INSTALLED_DEFERRED_TO_E1"
    )
    assert os.name in ("nt", "posix")


# ============================================================================
# 3. EXIT GATE 2: SPLIT CREDENTIAL MARKERS QUARANTINE ENTIRE UNIT BEFORE RELEASE
# ============================================================================


def test_split_credential_markers_quarantine_complete_unit_before_chunking_and_preserve_file(
    tmp_path: Path,
) -> None:
    seed, oracles = _load_frozen_fixtures()
    rej_unsafe_01 = next(
        r
        for r in oracles["rejection_fixtures"]["unsafe_content"]
        if r["rejection_id"] == "REJ-UNSAFE-01"
    )
    root = tmp_path / "quarantine_root"
    (root / "notes").mkdir(parents=True)
    raw_secret_bytes = rej_unsafe_01["synthetic_payload_text"].encode("utf-8")
    target = root / "notes" / "split_key.md"
    target.write_bytes(raw_secret_bytes)

    doc = {
        "relative_file": "notes/split_key.md",
        "source_type": "sanitized_operational_note",
        "canonical_source_key": "opnote:split-key-quarantine",
        "source_revision": "rev-1",
        "title": "Split Key Negative Test",
        "section_path": "notes/security",
        "evidence_authority": EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value,
        "created_at_utc": "2025-11-10T08:00:00Z",
        "resolved_at_utc": None,
        "reviewed_at_utc": "2025-11-12T09:00:00Z",
        "available_at_utc": "2025-11-13T00:00:00Z",
        "valid_from_utc": None,
        "valid_until_utc": None,
        "review_record": {
            "review_id": "REV-SEC-01",
            "reviewer_id": "sre-board",
            "reviewed_at_utc": "2025-11-12T09:00:00Z",
            "review_decision": "APPROVED",
            "review_register_version": seed["review_register_version"],
            "review_register_sha256": seed["review_register_sha256"],
        },
        "external_source_uri": None,
        "is_deleted": False,
    }
    m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])

    with pytest.raises(SourceAdmissionError) as exc_info:
        CanonicalChunkingAdapter().admit_and_chunk_local_manifest(m_bytes, auth)
    assert (
        exc_info.value.record.rejection_code
        == SourceAdmissionRejectionCode.UNSAFE_OR_SECRET_CONTENT
    )
    assert exc_info.value.record.detail_code == "PRIVATE_KEY_BOUNDARY"
    assert exc_info.value.record.raw_text_echoed is False
    assert "not-a-real-key-placeholder" not in str(exc_info.value)
    # Original file remains byte-identical on disk
    assert target.read_bytes() == raw_secret_bytes


# ============================================================================
# 4. EXIT GATE 3: CITATION OFFSETS BIND ENCLOSING CHUNK & EXCERPT MATCHES SOURCE
# ============================================================================


def test_all_frozen_epoch1_and_epoch2_citations_bind_to_enclosing_chunks_and_canonical_source(
    tmp_path: Path,
) -> None:
    _, oracles = _load_frozen_fixtures()
    idx_fp = compute_index_config_fingerprint(default_knowledge_policy_config())
    art_sha = oracles["pins"]["synthetic_fixture_embedding_artifact_sha256"]
    chunker = CanonicalChunkingAdapter()

    for scenario_id in ("GEN-EPOCH-1-SEED", "GEN-EPOCH-2-REPLACE"):
        gen_oracle = next(
            g
            for g in oracles["expected_generations"]
            if g["scenario_id"] == scenario_id
        )
        root = tmp_path / scenario_id.lower()
        m_bytes, auth, _ = _materialize_seed_corpus(
            root, gen_oracle["member_fixture_ids"]
        )
        ledger = chunker.admit_and_chunk_local_manifest(m_bytes, auth)

        gen_contract = CorpusGenerationContract(
            corpus_generation_id=UUID(gen_oracle["expected_corpus_generation_id"]),
            tenant_id=ledger.tenant_id,
            activation_epoch=gen_oracle["activation_epoch"],
            state=CorpusGenerationState.ACTIVE,
            eligible_document_revision_ids=ledger.ordered_document_revision_ids,
            eligible_chunk_count=ledger.chunk_count,
            embedding_model_id=PINNED_BGE_M3_MODEL_ID,
            embedding_artifact_sha256=art_sha,
            embedding_dimension=PINNED_BGE_M3_DIMENSION,
            index_config_fingerprint=idx_fp,
            corpus_manifest_fingerprint=gen_oracle[
                "expected_corpus_manifest_fingerprint"
            ],
            created_at=_parse_utc(gen_oracle["staged_at_utc"]),
            activated_at=_parse_utc(gen_oracle["activated_at_utc"]),
        )

        rec_and_unit_by_cid = {
            rec.chunk_contract.chunk_id: (cdoc.admitted_unit, rec)
            for cdoc in ledger.chunked_documents
            for rec in cdoc.chunks
        }
        for exp_cit in gen_oracle["expected_citations"]:
            cid = UUID(exp_cit["chunk_id"])
            unit, rec = rec_and_unit_by_cid[cid]
            cit = build_verified_chunk_citation(
                admitted_unit=unit,
                chunk_record=rec,
                corpus_generation=gen_contract,
                excerpt=exp_cit["excerpt"],
            )
            assert (
                cit.char_start == exp_cit["char_start"] == rec.chunk_contract.char_start
            )
            assert cit.char_end == exp_cit["char_end"] == rec.chunk_contract.char_end
            assert cit.section_path == exp_cit["section_path"]
            assert cit.evidence_authority == "HISTORICAL_ANALOGY"
            assert cit.excerpt == exp_cit["excerpt"]
            assert cit.excerpt in unit.canonical_text[cit.char_start : cit.char_end]


def test_citation_binding_rejects_mismatched_excerpt_and_non_active_generation(
    tmp_path: Path,
) -> None:
    _, oracles = _load_frozen_fixtures()
    gen1 = next(
        g
        for g in oracles["expected_generations"]
        if g["scenario_id"] == "GEN-EPOCH-1-SEED"
    )
    idx_fp = compute_index_config_fingerprint(default_knowledge_policy_config())
    art_sha = oracles["pins"]["synthetic_fixture_embedding_artifact_sha256"]

    m_bytes, auth, _ = _materialize_seed_corpus(
        tmp_path / "cit_neg", gen1["member_fixture_ids"]
    )
    ledger = CanonicalChunkingAdapter().admit_and_chunk_local_manifest(m_bytes, auth)
    cdoc = ledger.chunked_documents[0]
    unit = cdoc.admitted_unit
    rec = cdoc.chunks[0]

    active_gen = CorpusGenerationContract(
        corpus_generation_id=UUID(gen1["expected_corpus_generation_id"]),
        tenant_id=ledger.tenant_id,
        activation_epoch=1,
        state=CorpusGenerationState.ACTIVE,
        eligible_document_revision_ids=ledger.ordered_document_revision_ids,
        eligible_chunk_count=ledger.chunk_count,
        embedding_model_id=PINNED_BGE_M3_MODEL_ID,
        embedding_artifact_sha256=art_sha,
        embedding_dimension=PINNED_BGE_M3_DIMENSION,
        index_config_fingerprint=idx_fp,
        corpus_manifest_fingerprint=gen1["expected_corpus_manifest_fingerprint"],
        created_at=_parse_utc(gen1["staged_at_utc"]),
        activated_at=_parse_utc(gen1["activated_at_utc"]),
    )
    staging_gen = CorpusGenerationContract(
        corpus_generation_id=UUID(gen1["expected_corpus_generation_id"]),
        tenant_id=ledger.tenant_id,
        activation_epoch=1,
        state=CorpusGenerationState.STAGING,
        eligible_document_revision_ids=ledger.ordered_document_revision_ids,
        eligible_chunk_count=ledger.chunk_count,
        embedding_model_id=PINNED_BGE_M3_MODEL_ID,
        embedding_artifact_sha256=art_sha,
        embedding_dimension=PINNED_BGE_M3_DIMENSION,
        index_config_fingerprint=idx_fp,
        corpus_manifest_fingerprint=gen1["expected_corpus_manifest_fingerprint"],
        created_at=_parse_utc(gen1["staged_at_utc"]),
        activated_at=None,
    )

    # Excerpt not present in chunk -> CITATION_BINDING_INVALID
    with pytest.raises(SourceAdmissionError) as exc_ex:
        build_verified_chunk_citation(
            admitted_unit=unit,
            chunk_record=rec,
            corpus_generation=active_gen,
            excerpt="fabricating text not present in canonical chunk",
        )
    assert (
        exc_ex.value.record.rejection_code
        == SourceAdmissionRejectionCode.CITATION_BINDING_INVALID
    )

    # Empty excerpt -> CITATION_BINDING_INVALID
    with pytest.raises(SourceAdmissionError) as exc_empty:
        build_verified_chunk_citation(
            admitted_unit=unit,
            chunk_record=rec,
            corpus_generation=active_gen,
            excerpt="",
        )
    assert (
        exc_empty.value.record.rejection_code
        == SourceAdmissionRejectionCode.CITATION_BINDING_INVALID
    )

    # Non-ACTIVE STAGING generation -> CITATION_BINDING_INVALID
    valid_excerpt = rec.chunk_contract.chunk_text[:40]
    with pytest.raises(SourceAdmissionError) as exc_stg:
        build_verified_chunk_citation(
            admitted_unit=unit,
            chunk_record=rec,
            corpus_generation=staging_gen,
            excerpt=valid_excerpt,
        )
    assert (
        exc_stg.value.record.rejection_code
        == SourceAdmissionRejectionCode.CITATION_BINDING_INVALID
    )


# ============================================================================
# 5. TASK 6.5-CH1-R1 REGRESSION TESTS (BLK-01, NB-01, NB-02)
# ============================================================================


def test_ch1_r1_blk01_direct_chunk_admitted_batch_enforces_empty_dup_and_doc_cap(
    tmp_path: Path,
) -> None:
    """BLK-6.5-CH1-01: Direct chunk_admitted_batch must reject implicit empty, duplicate units, and >256 docs."""
    seed, _ = _load_frozen_fixtures()
    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    red_fp = compute_redaction_policy_fingerprint(cfg)
    tid = UUID(seed["disposable_tenant_id"])
    cutoff = _parse_utc(seed["availability_cutoff_utc"])
    chunker = CanonicalChunkingAdapter()

    # 1. Implicit empty batch (explicit_empty=False, admitted_units=()) -> EMPTY_SOURCE
    implicit_empty = BatchAdmissionResult(
        tenant_id=tid,
        manifest_sha256="a" * 64,
        availability_cutoff_utc=cutoff,
        knowledge_policy_fingerprint=kp_fp,
        redaction_policy_fingerprint=red_fp,
        explicit_empty=False,
        total_raw_bytes=0,
        total_canonical_bytes=0,
        admitted_units=(),
    )
    with pytest.raises(SourceAdmissionError) as exc_empty:
        chunker.chunk_admitted_batch(implicit_empty)
    assert (
        exc_empty.value.record.rejection_code
        == SourceAdmissionRejectionCode.EMPTY_SOURCE
    )

    # 2. Duplicate source_id / document_revision_id -> DUPLICATE_SOURCE_OR_PATH
    unit_a = _admit_custom_bytes(
        tmp_path / "dup",
        b"Historical diagnostic note alpha.",
        source_key="opnote:dup-a",
    )
    dup_batch = BatchAdmissionResult(
        tenant_id=tid,
        manifest_sha256="b" * 64,
        availability_cutoff_utc=cutoff,
        knowledge_policy_fingerprint=kp_fp,
        redaction_policy_fingerprint=red_fp,
        explicit_empty=False,
        total_raw_bytes=unit_a.raw_source_byte_length * 2,
        total_canonical_bytes=unit_a.canonical_byte_length * 2,
        admitted_units=(unit_a, unit_a),
    )
    with pytest.raises(SourceAdmissionError) as exc_dup:
        chunker.chunk_admitted_batch(dup_batch)
    assert (
        exc_dup.value.record.rejection_code
        == SourceAdmissionRejectionCode.DUPLICATE_SOURCE_OR_PATH
    )

    # 3. 257 distinct units (> MAX_DOCUMENTS_PER_MANIFEST=256) -> DOCUMENT_COUNT_LIMIT_EXCEEDED
    many_units = tuple(
        _admit_custom_bytes(
            tmp_path / "many",
            b"Short historical note.",
            filename="notes/u.md",
            source_key=f"opnote:many-{i:03d}",
        )
        for i in range(257)
    )
    many_batch = BatchAdmissionResult(
        tenant_id=tid,
        manifest_sha256="c" * 64,
        availability_cutoff_utc=cutoff,
        knowledge_policy_fingerprint=kp_fp,
        redaction_policy_fingerprint=red_fp,
        explicit_empty=False,
        total_raw_bytes=sum(u.raw_source_byte_length for u in many_units),
        total_canonical_bytes=sum(u.canonical_byte_length for u in many_units),
        admitted_units=many_units,
    )
    with pytest.raises(SourceAdmissionError) as exc_many:
        chunker.chunk_admitted_batch(many_batch)
    assert (
        exc_many.value.record.rejection_code
        == SourceAdmissionRejectionCode.DOCUMENT_COUNT_LIMIT_EXCEEDED
    )


def test_ch1_r1_nb01_and_nb02_whitespace_token_span_and_offline_tokenizer_handle_hardening(
    tmp_path: Path,
) -> None:
    """NB-6.5-CH1-01 & NB-6.5-CH1-02: Reject whitespace-only token spans, hardlinked/oversized/reparse tokenizer.json."""
    unit = _admit_custom_bytes(tmp_path / "ws", b"Alpha beta note.")

    # NB-01: Whitespace-only token span (index 5..6 is ' ') -> TOKENIZER_INVALID
    ws_tok = _UnitCharTokenizer(
        override_spans=(
            TokenSpan(10, 0, 5),
            TokenSpan(11, 5, 6),
            TokenSpan(12, 6, len(unit.canonical_text)),
        )
    )
    with pytest.raises(SourceAdmissionError) as exc_ws:
        CanonicalChunkingAdapter(tokenizer=ws_tok).chunk_admitted_unit(unit)
    assert (
        exc_ws.value.record.rejection_code
        == SourceAdmissionRejectionCode.TOKENIZER_INVALID
    )
    assert exc_ws.value.record.detail_code == "WHITESPACE_ONLY_TOKEN_SPAN_FORBIDDEN"

    # NB-02a: Hardlinked tokenizer.json -> HARDLINK_OR_SPECIAL_FILE_FORBIDDEN
    orig_tok = tmp_path / "tok_orig.json"
    orig_tok.write_text('{"version":"1.0"}', encoding="utf-8")
    hard_tok = tmp_path / "tok_hard.json"
    os.link(orig_tok, hard_tok)
    with pytest.raises(SourceAdmissionError) as exc_hl:
        OfflineBgeM3TokenizerAdapter(
            hard_tok, expected_sha256=hashlib.sha256(orig_tok.read_bytes()).hexdigest()
        )
    assert (
        exc_hl.value.record.rejection_code
        == SourceAdmissionRejectionCode.HARDLINK_OR_SPECIAL_FILE_FORBIDDEN
    )

    # NB-02b: Oversized tokenizer.json exceeding bounded max_bytes -> DOCUMENT_BYTES_LIMIT_EXCEEDED
    big_tok = tmp_path / "tok_big.json"
    big_tok.write_bytes(b"{" + b" " * 128 + b"}")
    with pytest.raises(SourceAdmissionError) as exc_big:
        OfflineBgeM3TokenizerAdapter(
            big_tok,
            expected_sha256=hashlib.sha256(big_tok.read_bytes()).hexdigest(),
            max_bytes=64,
        )
    assert (
        exc_big.value.record.rejection_code
        == SourceAdmissionRejectionCode.DOCUMENT_BYTES_LIMIT_EXCEEDED
    )


def test_i1_r1_blk02_sentencepiece_single_space_token_allowed_only_when_opted_in(
    tmp_path: Path,
) -> None:
    """BLK-6.5-I1-02: SentencePiece standalone single-space `▁` token passes only on opted-in adapter; multi-space still rejects."""
    unit = _admit_custom_bytes(tmp_path / "sp_ws", b"Alpha beta note.")

    class _SentencePieceSimTokenizer(_UnitCharTokenizer):
        @property
        def allows_sentencepiece_space_token(self) -> bool:
            return True

        def encode_window_with_specials(self, chunk_text: str) -> tuple[int, ...]:
            return (0, 10, 6, 12, 2)

    # Single-space SentencePiece token (char 5..6 == ' ') passes when opted in
    sp_ok = _SentencePieceSimTokenizer(
        override_spans=(
            TokenSpan(10, 0, 5),
            TokenSpan(6, 5, 6),
            TokenSpan(12, 6, len(unit.canonical_text)),
        )
    )
    chunked = CanonicalChunkingAdapter(tokenizer=sp_ok).chunk_admitted_unit(unit)
    assert len(chunked.chunks) == 1
    assert chunked.chunks[0].chunk_contract.chunk_text == unit.canonical_text

    # Non-opted-in tokenizer still rejects standalone space token fail-closed
    non_sp = _UnitCharTokenizer(
        override_spans=(
            TokenSpan(10, 0, 5),
            TokenSpan(6, 5, 6),
            TokenSpan(12, 6, len(unit.canonical_text)),
        )
    )
    with pytest.raises(SourceAdmissionError) as exc_non_sp:
        CanonicalChunkingAdapter(tokenizer=non_sp).chunk_admitted_unit(unit)
    assert exc_non_sp.value.record.detail_code == "WHITESPACE_ONLY_TOKEN_SPAN_FORBIDDEN"
