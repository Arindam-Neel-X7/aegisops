"""Task 6.5-C1 unit & security tests for bounded local source admission.

Validates:
- Exact 1:1 oracle parity against the frozen Task 6.5-F1-R1 seed corpus and oracles.
- Approved-root enforcement, path traversal, DOS reserved names, and case-fold collisions.
- Symlink, reparse-point, hardlink, cross-volume, and TOCTOU file-identity protections.
- Task 6.3 archive-expansion prohibition (archive extensions & disguised magic headers).
- Arbitrary URL, external Git/Confluence connector, and raw telemetry blocking before I/O.
- Strict UTF-8 no-BOM decoding, binary/NUL/bare-CR rejection, and exact inclusive/+1 resource caps.
- Truth isolation, secret/unsafe-content quarantine without raw-text echo, staleness,
  live runbook freshness, tenant mismatch, hash pins, and whole-manifest fail-closed atomicity.
- Pure-module AST import hygiene (zero decompression, network, subprocess, DB, Milvus, or ML imports).
"""

from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Any
from uuid import UUID

import pytest

from app.knowledge.contracts import EvidenceAuthorityTier, KnowledgeSourceType
from app.knowledge.ingestion import (
    ADMISSION_MANIFEST_SCHEMA_VERSION,
    MAX_DOCUMENTS_PER_MANIFEST,
    MAX_MANIFEST_BYTES,
    MAX_RAW_CORPUS_BYTES,
    MAX_RAW_LINE_CODEPOINTS,
    MAX_RAW_LINES,
    BoundedFileReadResult,
    LocalSourceAdmissionAdapter,
    SourceAdmissionError,
    SourceAdmissionRejectionCode,
    SourceManifestEntryInput,
    SourceRejectionRecord,
    SourceReviewRecordInput,
    TrustedAdmissionAuthority,
    detect_compressed_archive_magic,
    parse_and_validate_admission_manifest,
    read_bounded_local_file,
    validate_relative_source_path,
)
from app.knowledge.repository import MAX_DOCUMENT_BYTES

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
SEED_MANIFEST_PATH = FIXTURES_DIR / "knowledge_seed_manifest.json"
ORACLES_PATH = FIXTURES_DIR / "knowledge_ingestion_oracles.json"
INGESTION_MODULE_PATH = (
    Path(__file__).resolve().parents[2] / "app" / "knowledge" / "ingestion.py"
)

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
    live_clock_utc: datetime = DETERMINISTIC_LIVE_CLOCK,
    manifest_overrides: dict[str, Any] | None = None,
    authority_tenant_id: UUID | None = None,
    approved_manifest_sha256: str | None = None,
) -> tuple[bytes, TrustedAdmissionAuthority]:
    manifest_obj: dict[str, Any] = {
        "schema_version": ADMISSION_MANIFEST_SCHEMA_VERSION,
        "manifest_version": "c1-test-1",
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
    manifest_sha = (
        hashlib.sha256(manifest_bytes).hexdigest()
        if approved_manifest_sha256 is None
        else approved_manifest_sha256
    )
    authority = TrustedAdmissionAuthority(
        trusted_tenant_id=(
            UUID(seed["disposable_tenant_id"])
            if authority_tenant_id is None
            else authority_tenant_id
        ),
        approved_root=approved_root,
        eligibility_cutoff_utc=_parse_utc(seed["availability_cutoff_utc"]),
        approved_manifest_sha256=manifest_sha,
        review_register_version=seed["review_register_version"],
        review_register_sha256=seed["review_register_sha256"],
        live_clock_utc=live_clock_utc,
        enforce_live_runbook_freshness=True,
    )
    return manifest_bytes, authority


def _materialize_seed_corpus(
    approved_root: Path,
    fixture_ids: list[str],
    *,
    live_clock_utc: datetime = DETERMINISTIC_LIVE_CLOCK,
) -> tuple[bytes, TrustedAdmissionAuthority, dict[str, dict[str, Any]]]:
    seed, oracles = _load_frozen_fixtures()
    approved_root.mkdir(parents=True, exist_ok=True)
    src_by_id = {s["fixture_id"]: s for s in seed["sources"]}
    replay_by_id = {r["fixture_id"]: r for r in oracles["normalization_replay_oracles"]}

    docs: list[dict[str, Any]] = []
    for fid in fixture_ids:
        src = src_by_id[fid]
        raw_bytes = bytes.fromhex(replay_by_id[fid]["raw_utf8_hex"])
        rel = src["provenance"]["relative_file"]
        target = approved_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw_bytes)
        docs.append(_seed_entry_to_manifest_doc(src))

    manifest_bytes, authority = _build_manifest_and_authority(
        approved_root, seed, docs, live_clock_utc=live_clock_utc
    )
    return manifest_bytes, authority, src_by_id


def _make_clean_single_doc(
    seed: dict[str, Any],
    *,
    relative_file: str = "notes/clean_note.md",
    source_type: str = "sanitized_operational_note",
    canonical_source_key: str = "opnote:2025-q4-c1-unit-test",
    source_revision: str = "rev-2025-12-01-r1",
    title: str = "Historical Sanitized Operational Note",
    section_path: str | None = "notes/c1/unit",
    created_at_utc: str = "2025-11-10T08:00:00Z",
    resolved_at_utc: str | None = None,
    reviewed_at_utc: str = "2025-11-12T09:00:00Z",
    available_at_utc: str = "2025-11-13T00:00:00Z",
    valid_from_utc: str | None = None,
    valid_until_utc: str | None = None,
    is_deleted: bool = False,
    evidence_authority: str = EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value,
) -> dict[str, Any]:
    return {
        "relative_file": relative_file,
        "source_type": source_type,
        "canonical_source_key": canonical_source_key,
        "source_revision": source_revision,
        "title": title,
        "section_path": section_path,
        "evidence_authority": evidence_authority,
        "created_at_utc": created_at_utc,
        "resolved_at_utc": resolved_at_utc,
        "reviewed_at_utc": reviewed_at_utc,
        "available_at_utc": available_at_utc,
        "valid_from_utc": valid_from_utc,
        "valid_until_utc": valid_until_utc,
        "review_record": {
            "review_id": "REV-C1-TEST-001",
            "reviewer_id": "sre-review-board-test",
            "reviewed_at_utc": reviewed_at_utc,
            "review_decision": "APPROVED",
            "review_register_version": seed["review_register_version"],
            "review_register_sha256": seed["review_register_sha256"],
        },
        "external_source_uri": None,
        "is_deleted": is_deleted,
    }


class _SpyFileReader:
    """Test double verifying zero I/O occurs before pre-I/O rejections or simulating OS faults."""

    def __init__(
        self,
        *,
        files: dict[str, bytes] | None = None,
        read_error: SourceAdmissionRejectionCode | None = None,
        verify_root_error: SourceAdmissionRejectionCode | None = None,
    ) -> None:
        self.files = files or {}
        self.read_error = read_error
        self.verify_root_error = verify_root_error
        self.verify_root_calls = 0
        self.read_calls: list[str] = []

    def verify_root(self, approved_root: Path) -> None:
        self.verify_root_calls += 1
        if self.verify_root_error is not None:
            raise SourceAdmissionError(
                SourceRejectionRecord(
                    rejection_code=self.verify_root_error,
                    detail_code=f"SIMULATED_{self.verify_root_error.value}",
                )
            )

    def read_regular_file(
        self,
        approved_root: Path,
        relative_file: str,
        *,
        max_bytes: int,
    ) -> BoundedFileReadResult:
        self.read_calls.append(relative_file)
        if self.read_error is not None:
            raise SourceAdmissionError(
                SourceRejectionRecord(
                    rejection_code=self.read_error,
                    detail_code=f"SIMULATED_{self.read_error.value}",
                )
            )
        raw = self.files[relative_file]
        if len(raw) > max_bytes:
            raise SourceAdmissionError(
                SourceRejectionRecord(
                    rejection_code=SourceAdmissionRejectionCode.DOCUMENT_BYTES_LIMIT_EXCEEDED,
                    detail_code="SIMULATED_OVERFLOW",
                )
            )
        return BoundedFileReadResult(
            relative_file=relative_file,
            raw_bytes=raw,
            raw_sha256=hashlib.sha256(raw).hexdigest(),
            byte_length=len(raw),
            volume_id=101,
            file_id=202,
        )


# ============================================================================
# 1. FROZEN SEED CORPUS ORACLE PARITY & EXPLICIT-EMPTY SEMANTICS
# ============================================================================


def test_admit_frozen_seed_corpus_cohort1_matches_oracles_byte_for_byte(
    tmp_path: Path,
) -> None:
    root = tmp_path / "approved_corpus"
    cohort1 = [
        "KB65-SRC-01",
        "KB65-SRC-02",
        "KB65-SRC-03",
        "KB65-SRC-04",
        "KB65-SRC-05",
    ]
    manifest_bytes, authority, src_by_id = _materialize_seed_corpus(root, cohort1)

    adapter = LocalSourceAdmissionAdapter()
    batch = adapter.admit_local_manifest(manifest_bytes, authority)

    assert batch.explicit_empty is False
    assert len(batch.admitted_units) == 5

    # Also verify manifest ordering invariance (reverse input order -> identical canonical output)
    rev_manifest_bytes, rev_authority, _ = _materialize_seed_corpus(
        root, list(reversed(cohort1))
    )
    rev_batch = adapter.admit_local_manifest(rev_manifest_bytes, rev_authority)
    assert [
        u.document_revision_contract.document_revision_id for u in batch.admitted_units
    ] == [
        u.document_revision_contract.document_revision_id
        for u in rev_batch.admitted_units
    ]

    by_key = {u.source_contract.canonical_source_key: u for u in batch.admitted_units}
    for fid in cohort1:
        exp = src_by_id[fid]
        unit = by_key[exp["canonical_source_key"]]
        prov = exp["provenance"]
        receipt = exp["source_eligibility_receipt"]

        assert str(unit.source_contract.source_id) == exp["source_id"]
        assert (
            str(unit.document_revision_contract.document_revision_id)
            == exp["document_revision_id"]
        )
        assert unit.canonical_text == exp["canonical_text"]
        assert unit.raw_source_sha256 == prov["raw_source_sha256"]
        assert unit.raw_source_byte_length == prov["raw_source_byte_length"]
        assert unit.canonical_content_sha256 == prov["canonical_content_sha256"]
        assert unit.canonical_byte_length == prov["canonical_byte_length"]
        assert unit.canonical_codepoint_length == prov["canonical_codepoint_length"]
        assert unit.canonical_metadata_sha256 == prov["canonical_metadata_sha256"]
        assert (
            unit.review_decision_sha256
            == exp["review_record"]["review_decision_sha256"]
        )
        assert (
            unit.eligibility_evidence_sha256 == receipt["eligibility_evidence_sha256"]
        )
        assert (
            unit.eligibility_receipt_sha256 == exp["source_eligibility_receipt_sha256"]
        )
        assert unit.section_path == exp["section_path"]

    # KB65-SRC-01 proves raw CRLF+NFD hash differs from canonical NFC hash
    src01 = by_key[src_by_id["KB65-SRC-01"]["canonical_source_key"]]
    assert src01.raw_source_sha256 != src01.canonical_content_sha256
    # KB65-SRC-05 preserves section_path=None
    assert by_key[src_by_id["KB65-SRC-05"]["canonical_source_key"]].section_path is None


def test_admit_frozen_seed_corpus_cohort2_replacement_matches_oracles(
    tmp_path: Path,
) -> None:
    root = tmp_path / "approved_corpus"
    cohort2 = [
        "KB65-SRC-01",
        "KB65-SRC-02-R2",
        "KB65-SRC-03",
        "KB65-SRC-04",
        "KB65-SRC-05",
    ]
    manifest_bytes, authority, src_by_id = _materialize_seed_corpus(root, cohort2)

    batch = LocalSourceAdmissionAdapter().admit_local_manifest(
        manifest_bytes, authority
    )
    by_key = {u.source_contract.canonical_source_key: u for u in batch.admitted_units}
    exp = src_by_id["KB65-SRC-02-R2"]
    unit = by_key[exp["canonical_source_key"]]

    assert str(unit.source_contract.source_id) == exp["source_id"]
    assert (
        str(unit.document_revision_contract.document_revision_id)
        == exp["document_revision_id"]
    )
    assert unit.eligibility_receipt_sha256 == exp["source_eligibility_receipt_sha256"]


def test_duplicate_source_id_in_single_manifest_rejected(tmp_path: Path) -> None:
    root = tmp_path / "approved_corpus"
    # KB65-SRC-02 and KB65-SRC-02-R2 share canonical_source_key -> identical source_id
    manifest_bytes, authority, _ = _materialize_seed_corpus(
        root, ["KB65-SRC-02", "KB65-SRC-02-R2"]
    )
    with pytest.raises(SourceAdmissionError) as exc_info:
        LocalSourceAdmissionAdapter().admit_local_manifest(manifest_bytes, authority)
    assert (
        exc_info.value.record.rejection_code
        == SourceAdmissionRejectionCode.DUPLICATE_SOURCE_OR_PATH
    )
    assert exc_info.value.record.raw_text_echoed is False


def test_explicit_empty_manifest_admitted_and_implicit_empty_rejected(
    tmp_path: Path,
) -> None:
    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "approved_root"
    root.mkdir()
    adapter = LocalSourceAdmissionAdapter()

    # explicit_empty=True with documents=[] -> admitted
    m_empty, auth_empty = _build_manifest_and_authority(
        root, seed, [], explicit_empty=True
    )
    batch = adapter.admit_local_manifest(m_empty, auth_empty)
    assert batch.explicit_empty is True
    assert batch.admitted_units == ()
    assert batch.total_raw_bytes == 0
    assert batch.total_canonical_bytes == 0

    # explicit_empty=False with documents=[] -> EMPTY_SOURCE
    m_imp, auth_imp = _build_manifest_and_authority(
        root, seed, [], explicit_empty=False
    )
    with pytest.raises(SourceAdmissionError) as exc_imp:
        adapter.admit_local_manifest(m_imp, auth_imp)
    assert (
        exc_imp.value.record.rejection_code == SourceAdmissionRejectionCode.EMPTY_SOURCE
    )

    # explicit_empty=True with non-empty documents -> MANIFEST_INVALID
    m_bad, auth_bad = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed)], explicit_empty=True
    )
    with pytest.raises(SourceAdmissionError) as exc_bad:
        adapter.admit_local_manifest(m_bad, auth_bad)
    assert (
        exc_bad.value.record.rejection_code
        == SourceAdmissionRejectionCode.MANIFEST_INVALID
    )


def test_admit_local_source_unit_direct_api(tmp_path: Path) -> None:
    seed, oracles = _load_frozen_fixtures()
    root = tmp_path / "single_root"
    src01 = next(s for s in seed["sources"] if s["fixture_id"] == "KB65-SRC-01")
    raw01 = bytes.fromhex(
        next(
            r["raw_utf8_hex"]
            for r in oracles["normalization_replay_oracles"]
            if r["fixture_id"] == "KB65-SRC-01"
        )
    )
    target = root / src01["provenance"]["relative_file"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw01)

    ts = src01["timestamps"]
    rr = src01["review_record"]
    entry = SourceManifestEntryInput(
        relative_file=src01["provenance"]["relative_file"],
        source_type=KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
        canonical_source_key=src01["canonical_source_key"],
        source_revision=src01["source_revision"],
        title=src01["title"],
        section_path=src01["section_path"],
        created_at_utc=_parse_utc(ts["created_at_utc"]),
        reviewed_at_utc=_parse_utc(ts["reviewed_at_utc"]),
        available_at_utc=_parse_utc(ts["available_at_utc"]),
        resolved_at_utc=_parse_utc(ts["resolved_at_utc"]),
        valid_from_utc=None,
        valid_until_utc=None,
        review_record=SourceReviewRecordInput(
            review_id=rr["review_id"],
            reviewer_id=rr["reviewer_id"],
            reviewed_at_utc=_parse_utc(rr["reviewed_at_utc"]),
            review_decision=rr["review_decision"],
            review_register_version=rr["review_register_version"],
            review_register_sha256=rr["review_register_sha256"],
            review_decision_sha256=rr["review_decision_sha256"],
        ),
        expected_raw_source_sha256=src01["provenance"]["raw_source_sha256"],
        expected_canonical_content_sha256=src01["provenance"][
            "canonical_content_sha256"
        ],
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
    unit = LocalSourceAdmissionAdapter().admit_local_source_unit(entry, authority)
    assert (
        str(unit.document_revision_contract.document_revision_id)
        == src01["document_revision_id"]
    )
    assert unit.eligibility_receipt_sha256 == src01["source_eligibility_receipt_sha256"]


# ============================================================================
# 2. APPROVED-ROOT ENFORCEMENT, PATH TRAVERSAL & UNSAFE RELATIVE PATHS
# ============================================================================


def test_rej_arch_02_all_frozen_traversal_and_reserved_paths() -> None:
    _, oracles = _load_frozen_fixtures()
    rej_arch_02 = next(
        r
        for r in oracles["rejection_fixtures"]["malformed_archives"]
        if r["rejection_id"] == "REJ-ARCH-02"
    )
    for bad_path in rej_arch_02["rejected_paths"]:
        with pytest.raises(SourceAdmissionError) as exc_info:
            validate_relative_source_path(bad_path)
        assert exc_info.value.record.rejection_code in {
            SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN,
            SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH,
        }


@pytest.mark.parametrize(
    ("bad_path", "expected_code"),
    [
        ("", SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH),
        (" notes/a.md", SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH),
        ("notes/a.md ", SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH),
        ("notes/café.md", SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH),
        ("notes/a\x00.md", SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH),
        ("notes/*.md", SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN),
        ("notes/?.txt", SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN),
        ("NUL.txt", SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN),
        ("PRN.md", SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN),
        ("AUX.md", SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN),
        ("COM1.md", SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN),
        ("LPT9.txt", SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN),
        ("./notes/a.md", SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN),
        ("notes//a.md", SourceAdmissionRejectionCode.PATH_TRAVERSAL_FORBIDDEN),
        ("a/b/c/d/e/f/g/h/i.md", SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH),
        ("a" * 65 + ".md", SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH),
        (
            "/".join(["segment123456789012345678901234567890"] * 7) + "/x.md",
            SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH,
        ),
        ("notes/script.py", SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH),
        ("notes/config.json", SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH),
        ("notes/page.html", SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH),
        ("notes/noext", SourceAdmissionRejectionCode.UNSAFE_RELATIVE_PATH),
    ],
)
def test_unsafe_relative_path_grammar_variants(
    bad_path: str, expected_code: SourceAdmissionRejectionCode
) -> None:
    with pytest.raises(SourceAdmissionError) as exc_info:
        validate_relative_source_path(bad_path)
    assert exc_info.value.record.rejection_code == expected_code


def test_case_fold_path_collision_rejected(tmp_path: Path) -> None:
    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "root"
    root.mkdir()
    doc1 = _make_clean_single_doc(
        seed, relative_file="Notes/Audit.md", canonical_source_key="opnote:audit-1"
    )
    doc2 = _make_clean_single_doc(
        seed, relative_file="notes/audit.md", canonical_source_key="opnote:audit-2"
    )
    manifest_bytes, authority = _build_manifest_and_authority(root, seed, [doc1, doc2])
    spy = _SpyFileReader()
    with pytest.raises(SourceAdmissionError) as exc_info:
        LocalSourceAdmissionAdapter(file_reader=spy).admit_local_manifest(
            manifest_bytes, authority
        )
    assert (
        exc_info.value.record.rejection_code
        == SourceAdmissionRejectionCode.CASE_FOLD_COLLISION
    )
    assert spy.read_calls == []


def test_invalid_root_and_missing_file_rejected(tmp_path: Path) -> None:
    seed, _ = _load_frozen_fixtures()
    adapter = LocalSourceAdmissionAdapter()

    # Missing root directory
    missing_root = tmp_path / "does_not_exist"
    doc = _make_clean_single_doc(seed)
    m_bytes, auth = _build_manifest_and_authority(missing_root, seed, [doc])
    with pytest.raises(SourceAdmissionError) as exc_missing_root:
        adapter.admit_local_manifest(m_bytes, auth)
    assert (
        exc_missing_root.value.record.rejection_code
        == SourceAdmissionRejectionCode.INVALID_ROOT_HANDLE
    )

    # Regular file passed as approved_root
    file_as_root = tmp_path / "not_a_dir.txt"
    file_as_root.write_text("hello", encoding="utf-8")
    m_bytes2, auth2 = _build_manifest_and_authority(file_as_root, seed, [doc])
    with pytest.raises(SourceAdmissionError) as exc_file_root:
        adapter.admit_local_manifest(m_bytes2, auth2)
    assert (
        exc_file_root.value.record.rejection_code
        == SourceAdmissionRejectionCode.INVALID_ROOT_HANDLE
    )

    # Existing approved_root but missing leaf file
    valid_root = tmp_path / "valid_root"
    (valid_root / "notes").mkdir(parents=True)
    m_bytes3, auth3 = _build_manifest_and_authority(valid_root, seed, [doc])
    with pytest.raises(SourceAdmissionError) as exc_missing_file:
        adapter.admit_local_manifest(m_bytes3, auth3)
    assert (
        exc_missing_file.value.record.rejection_code
        == SourceAdmissionRejectionCode.MISSING_FILE
    )


# ============================================================================
# 3. SYMLINK, REPARSE-POINT, HARDLINK, CROSS-VOLUME & TOCTOU PROTECTION
# ============================================================================


def test_real_os_hardlink_rejected(tmp_path: Path) -> None:
    root = tmp_path / "hardlink_root"
    (root / "notes").mkdir(parents=True)
    original = root / "notes" / "original.md"
    original.write_text("Historical operational note.", encoding="utf-8")
    hardlink = root / "notes" / "linked.md"
    os.link(original, hardlink)

    with pytest.raises(SourceAdmissionError) as exc_info:
        read_bounded_local_file(root, "notes/linked.md")
    assert exc_info.value.record.rejection_code == (
        SourceAdmissionRejectionCode.HARDLINK_OR_SPECIAL_FILE_FORBIDDEN
    )


def test_real_os_directory_junction_or_symlink_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    (outside / "escaped.md").write_text("Escaped outside root.", encoding="utf-8")

    root = tmp_path / "reparse_root"
    root.mkdir()
    link_dir = root / "links"

    if os.name == "nt":
        # NTFS directory junctions work on Windows without Administrator privileges
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_dir), str(outside)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"mklink /J failed: {proc.stdout} {proc.stderr}"
    else:
        os.symlink(outside, link_dir, target_is_directory=True)

    # Reparse point as intermediate directory -> rejected
    with pytest.raises(SourceAdmissionError) as exc_dir:
        read_bounded_local_file(root, "links/escaped.md")
    assert exc_dir.value.record.rejection_code == (
        SourceAdmissionRejectionCode.SYMLINK_OR_REPARSE_FORBIDDEN
    )

    # Reparse point as approved_root itself -> rejected
    with pytest.raises(SourceAdmissionError) as exc_root:
        read_bounded_local_file(link_dir, "escaped.md")
    assert exc_root.value.record.rejection_code == (
        SourceAdmissionRejectionCode.SYMLINK_OR_REPARSE_FORBIDDEN
    )


@pytest.mark.parametrize(
    "simulated_code",
    [
        SourceAdmissionRejectionCode.SYMLINK_OR_REPARSE_FORBIDDEN,
        SourceAdmissionRejectionCode.HARDLINK_OR_SPECIAL_FILE_FORBIDDEN,
        SourceAdmissionRejectionCode.CROSS_VOLUME_FORBIDDEN,
        SourceAdmissionRejectionCode.FILE_IDENTITY_CHANGED,
        SourceAdmissionRejectionCode.UNSUPPORTED_FILESYSTEM,
    ],
)
def test_os_handle_invariant_violations_propagated_fail_closed(
    tmp_path: Path, simulated_code: SourceAdmissionRejectionCode
) -> None:
    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "root"
    root.mkdir()
    doc = _make_clean_single_doc(seed)
    m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])

    spy = _SpyFileReader(read_error=simulated_code)
    with pytest.raises(SourceAdmissionError) as exc_info:
        LocalSourceAdmissionAdapter(file_reader=spy).admit_local_manifest(m_bytes, auth)
    assert exc_info.value.record.rejection_code == simulated_code
    assert exc_info.value.record.entry_index == 0
    assert exc_info.value.record.raw_text_echoed is False


# ============================================================================
# 4. ARCHIVE-EXPANSION PROHIBITION (EXIT GATE 2)
# ============================================================================


def test_rej_arch_01_archive_extensions_rejected_before_io(tmp_path: Path) -> None:
    seed, oracles = _load_frozen_fixtures()
    rej_arch_01 = next(
        r
        for r in oracles["rejection_fixtures"]["malformed_archives"]
        if r["rejection_id"] == "REJ-ARCH-01"
    )
    extra_exts = [
        "bundle.tar",
        "bundle.gz",
        "bundle.bz2",
        "bundle.xz",
        "bundle.zst",
        "bundle.rar",
        "bundle.whl",
        "bundle.jar",
        "bundle.cab",
        "bundle.lz4",
    ]
    root = tmp_path / "root"
    root.mkdir()
    for fname in list(rej_arch_01["rejected_filenames"]) + extra_exts:
        doc = _make_clean_single_doc(seed, relative_file=f"archives/{fname}")
        m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])
        spy = _SpyFileReader()
        with pytest.raises(SourceAdmissionError) as exc_info:
            LocalSourceAdmissionAdapter(file_reader=spy).admit_local_manifest(
                m_bytes, auth
            )
        assert exc_info.value.record.rejection_code == (
            SourceAdmissionRejectionCode.ARCHIVE_EXPANSION_FORBIDDEN
        )
        assert spy.read_calls == []


@pytest.mark.parametrize(
    ("label", "payload_bytes"),
    [
        ("ZIP_LOCAL_HEADER", bytes.fromhex("504b0304140000000800") + b"disguised"),
        ("ZIP_EOCD", b"PK\x05\x06" + b"\x00" * 18),
        ("ZIP_SPANNED", b"PK\x07\x08" + b"payload"),
        ("GZIP_MAGIC", bytes.fromhex("1f8b080000000000") + b"compressed"),
        ("BZIP2_MAGIC", b"BZh91AY&SY" + b"compressed"),
        ("XZ_MAGIC", b"\xfd7zXZ\x00" + b"compressed"),
        ("SEVEN_ZIP_MAGIC", b"7z\xbc\xaf\x27\x1c" + b"compressed"),
        ("ZSTD_MAGIC", b"\x28\xb5\x2f\xfd" + b"compressed"),
        ("RAR_MAGIC", b"Rar!\x1a\x07\x00" + b"compressed"),
        ("LZ4_MAGIC", b"\x04\x22\x4d\x18" + b"compressed"),
        ("CAB_MAGIC", b"MSCF" + b"\x00" * 16),
        ("TAR_USTAR_MAGIC", b"a" * 257 + b"ustar\x00" + b"00" + b"b" * 100),
    ],
)
def test_disguised_archive_magic_inside_md_rejected_before_decode(
    tmp_path: Path, label: str, payload_bytes: bytes
) -> None:
    assert detect_compressed_archive_magic(payload_bytes) == label

    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "root"
    (root / "notes").mkdir(parents=True)
    (root / "notes" / "disguised.md").write_bytes(payload_bytes)

    doc = _make_clean_single_doc(seed, relative_file="notes/disguised.md")
    m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])

    with pytest.raises(SourceAdmissionError) as exc_info:
        LocalSourceAdmissionAdapter().admit_local_manifest(m_bytes, auth)
    assert exc_info.value.record.rejection_code == (
        SourceAdmissionRejectionCode.ARCHIVE_EXPANSION_FORBIDDEN
    )
    assert exc_info.value.record.detail_code == label


# ============================================================================
# 5. ARBITRARY URLS, EXTERNAL CONNECTORS & RAW TELEMETRY (EXIT GATE 3)
# ============================================================================


@pytest.mark.parametrize(
    "remote_path",
    [
        "https://example.invalid/runbooks/latest.md",
        "http://example.invalid/notes/a.txt",
        "ftp://example.invalid/pub/note.md",
        "file:///etc/passwd",
        "ssh://git.example.invalid/org/runbooks.md",
        "git+https://example.invalid/org/runbooks.git",
        "confluence://sre-space/pages/12345.md",
        "s3://bucket-name/runbooks/a.md",
        "github.com/org/repo/blob/main/runbook.md",
        "gitlab.com/org/repo/runbook.md",
    ],
)
def test_remote_urls_and_connectors_in_path_rejected_before_io(
    tmp_path: Path, remote_path: str
) -> None:
    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "root"
    root.mkdir()
    doc = _make_clean_single_doc(seed, relative_file=remote_path)
    m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])
    spy = _SpyFileReader()
    with pytest.raises(SourceAdmissionError) as exc_info:
        LocalSourceAdmissionAdapter(file_reader=spy).admit_local_manifest(m_bytes, auth)
    assert exc_info.value.record.rejection_code == (
        SourceAdmissionRejectionCode.REMOTE_OR_CONNECTOR_FORBIDDEN
    )
    assert spy.read_calls == []


def test_rej_arch_03_connector_fields_external_uri_and_connector_source_types(
    tmp_path: Path,
) -> None:
    seed, oracles = _load_frozen_fixtures()
    rej_arch_03 = next(
        r
        for r in oracles["rejection_fixtures"]["malformed_archives"]
        if r["rejection_id"] == "REJ-ARCH-03"
    )
    root = tmp_path / "root"
    root.mkdir()

    # external_source_uri from frozen REJ-ARCH-03
    for item in rej_arch_03["rejected_inputs"]:
        if "uri" in item:
            doc = _make_clean_single_doc(seed)
            doc["external_source_uri"] = item["uri"]
            m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])
            spy = _SpyFileReader()
            with pytest.raises(SourceAdmissionError) as exc_info:
                LocalSourceAdmissionAdapter(file_reader=spy).admit_local_manifest(
                    m_bytes, auth
                )
            assert exc_info.value.record.rejection_code == (
                SourceAdmissionRejectionCode.REMOTE_OR_CONNECTOR_FORBIDDEN
            )
            assert spy.read_calls == []

    # Forbidden connector fields in manifest entry or top-level
    for field_name in ("git_url", "confluence_space", "remote_url", "connector"):
        doc = _make_clean_single_doc(seed)
        doc[field_name] = "https://example.invalid/source"
        m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])
        spy = _SpyFileReader()
        with pytest.raises(SourceAdmissionError) as exc_info:
            LocalSourceAdmissionAdapter(file_reader=spy).admit_local_manifest(
                m_bytes, auth
            )
        assert exc_info.value.record.rejection_code == (
            SourceAdmissionRejectionCode.REMOTE_OR_CONNECTOR_FORBIDDEN
        )
        assert spy.read_calls == []

    # Forbidden connector source_types
    for st in ("git_repo", "confluence_page", "web_url", "external_connector"):
        doc = _make_clean_single_doc(seed, source_type=st)
        m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])
        spy = _SpyFileReader()
        with pytest.raises(SourceAdmissionError) as exc_info:
            LocalSourceAdmissionAdapter(file_reader=spy).admit_local_manifest(
                m_bytes, auth
            )
        assert exc_info.value.record.rejection_code == (
            SourceAdmissionRejectionCode.REMOTE_OR_CONNECTOR_FORBIDDEN
        )
        assert spy.read_calls == []


@pytest.mark.parametrize(
    "telemetry_type",
    [
        "raw_telemetry",
        "prometheus_metric",
        "opensearch_log",
        "otlp_trace",
        "raw_logs",
        "kafka_telemetry",
    ],
)
def test_raw_telemetry_source_types_rejected_before_io(
    tmp_path: Path, telemetry_type: str
) -> None:
    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "root"
    root.mkdir()
    doc = _make_clean_single_doc(seed, source_type=telemetry_type)
    m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])
    spy = _SpyFileReader()
    with pytest.raises(SourceAdmissionError) as exc_info:
        LocalSourceAdmissionAdapter(file_reader=spy).admit_local_manifest(m_bytes, auth)
    assert exc_info.value.record.rejection_code == (
        SourceAdmissionRejectionCode.RAW_TELEMETRY_FORBIDDEN
    )
    assert spy.read_calls == []


@pytest.mark.parametrize(
    "telemetry_field",
    [
        "raw_telemetry",
        "promql",
        "metric_samples",
        "log_events",
        "otlp_spans",
        "trace_id",
    ],
)
def test_raw_telemetry_fields_rejected_before_io(
    tmp_path: Path, telemetry_field: str
) -> None:
    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "root"
    root.mkdir()
    doc = _make_clean_single_doc(seed)
    doc[telemetry_field] = "up{job='api'} == 0"
    m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])
    spy = _SpyFileReader()
    with pytest.raises(SourceAdmissionError) as exc_info:
        LocalSourceAdmissionAdapter(file_reader=spy).admit_local_manifest(m_bytes, auth)
    assert exc_info.value.record.rejection_code == (
        SourceAdmissionRejectionCode.RAW_TELEMETRY_FORBIDDEN
    )
    assert spy.read_calls == []


def test_unapproved_source_type_rejected_before_io(tmp_path: Path) -> None:
    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "root"
    root.mkdir()
    doc = _make_clean_single_doc(seed, source_type="unreviewed_wiki_dump")
    m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])
    spy = _SpyFileReader()
    with pytest.raises(SourceAdmissionError) as exc_info:
        LocalSourceAdmissionAdapter(file_reader=spy).admit_local_manifest(m_bytes, auth)
    assert exc_info.value.record.rejection_code == (
        SourceAdmissionRejectionCode.UNAPPROVED_SOURCE_TYPE
    )
    assert spy.read_calls == []


# ============================================================================
# 6. STRICT DECODING, MALFORMED CONTENT & EXACT RESOURCE LIMITS
# ============================================================================


def test_rej_unsafe_05_and_rej_arch_04_encoding_control_and_binary(
    tmp_path: Path,
) -> None:
    seed, oracles = _load_frozen_fixtures()
    root = tmp_path / "enc_root"
    (root / "notes").mkdir(parents=True)
    adapter = LocalSourceAdmissionAdapter()

    rej_unsafe_05 = next(
        r
        for r in oracles["rejection_fixtures"]["unsafe_content"]
        if r["rejection_id"] == "REJ-UNSAFE-05"
    )
    expected_by_variant = {
        "UTF8_BOM": SourceAdmissionRejectionCode.UTF8_BOM_FORBIDDEN,
        "BARE_CR": SourceAdmissionRejectionCode.BARE_CR_OR_CONTROL_FORBIDDEN,
        "NUL_BYTE": SourceAdmissionRejectionCode.BINARY_OR_NUL_FORBIDDEN,
    }
    for variant in rej_unsafe_05["variants"]:
        rel = f"notes/{variant['variant_id'].lower()}.md"
        (root / rel).write_bytes(bytes.fromhex(variant["raw_hex"]))
        doc = _make_clean_single_doc(seed, relative_file=rel)
        m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])
        with pytest.raises(SourceAdmissionError) as exc_info:
            adapter.admit_local_manifest(m_bytes, auth)
        assert (
            exc_info.value.record.rejection_code
            == expected_by_variant[variant["variant_id"]]
        )

    # REJ-ARCH-04 binary payload (contains NUL + invalid UTF-8)
    rej_arch_04 = next(
        r
        for r in oracles["rejection_fixtures"]["malformed_archives"]
        if r["rejection_id"] == "REJ-ARCH-04"
    )
    (root / "notes" / "binary.md").write_bytes(bytes.fromhex(rej_arch_04["raw_hex"]))
    m_bin, auth_bin = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/binary.md")]
    )
    with pytest.raises(SourceAdmissionError) as exc_bin:
        adapter.admit_local_manifest(m_bin, auth_bin)
    assert exc_bin.value.record.rejection_code in {
        SourceAdmissionRejectionCode.BINARY_OR_NUL_FORBIDDEN,
        SourceAdmissionRejectionCode.INVALID_UTF8_ENCODING,
    }

    # Invalid UTF-8 bytes without NUL
    (root / "notes" / "bad_utf8.md").write_bytes(b"Header \x80\xff\xfe tail")
    m_utf8, auth_utf8 = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/bad_utf8.md")]
    )
    with pytest.raises(SourceAdmissionError) as exc_utf8:
        adapter.admit_local_manifest(m_utf8, auth_utf8)
    assert exc_utf8.value.record.rejection_code == (
        SourceAdmissionRejectionCode.INVALID_UTF8_ENCODING
    )

    # Empty 0-byte file
    (root / "notes" / "empty.md").write_bytes(b"")
    m_empty, auth_empty = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/empty.md")]
    )
    with pytest.raises(SourceAdmissionError) as exc_empty:
        adapter.admit_local_manifest(m_empty, auth_empty)
    assert (
        exc_empty.value.record.rejection_code
        == SourceAdmissionRejectionCode.EMPTY_SOURCE
    )


def test_exact_document_line_and_length_boundaries(tmp_path: Path) -> None:
    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "limits_root"
    (root / "notes").mkdir(parents=True)
    adapter = LocalSourceAdmissionAdapter()

    # Exact 262,144 bytes (prose words, 16 lines of 16,383 bytes + '\n' / 16,384) passes
    prose_line_16383 = b"note " * 3_276 + b"end"
    prose_line_16384 = b"note " * 3_276 + b"ends"
    assert len(prose_line_16383) == 16_383
    assert len(prose_line_16384) == MAX_RAW_LINE_CODEPOINTS
    exact_256k = (prose_line_16383 + b"\n") * 15 + prose_line_16384
    assert len(exact_256k) == MAX_DOCUMENT_BYTES
    (root / "notes" / "exact_256k.md").write_bytes(exact_256k)
    m_ok, auth_ok = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/exact_256k.md")]
    )
    res_ok = adapter.admit_local_manifest(m_ok, auth_ok)
    assert res_ok.admitted_units[0].raw_source_byte_length == MAX_DOCUMENT_BYTES

    # 262,145 bytes (REJ-ARCH-05) fails DOCUMENT_BYTES_LIMIT_EXCEEDED
    (root / "notes" / "over_256k.md").write_bytes(exact_256k + b"b")
    m_over, auth_over = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/over_256k.md")]
    )
    with pytest.raises(SourceAdmissionError) as exc_over:
        adapter.admit_local_manifest(m_over, auth_over)
    assert exc_over.value.record.rejection_code == (
        SourceAdmissionRejectionCode.DOCUMENT_BYTES_LIMIT_EXCEEDED
    )

    # Exact 4,096 lines passes; 4,097 lines fails LINE_COUNT_LIMIT_EXCEEDED
    exact_lines = ("\n".join(["line"] * MAX_RAW_LINES)).encode("utf-8")
    (root / "notes" / "lines_ok.md").write_bytes(exact_lines)
    m_lok, auth_lok = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/lines_ok.md")]
    )
    assert len(adapter.admit_local_manifest(m_lok, auth_lok).admitted_units) == 1

    over_lines = ("\n".join(["line"] * (MAX_RAW_LINES + 1))).encode("utf-8")
    (root / "notes" / "lines_over.md").write_bytes(over_lines)
    m_lbad, auth_lbad = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/lines_over.md")]
    )
    with pytest.raises(SourceAdmissionError) as exc_lbad:
        adapter.admit_local_manifest(m_lbad, auth_lbad)
    assert exc_lbad.value.record.rejection_code == (
        SourceAdmissionRejectionCode.LINE_COUNT_LIMIT_EXCEEDED
    )

    # Exact 16,384 codepoints per line passes; 16,385 fails LINE_LENGTH_LIMIT_EXCEEDED
    (root / "notes" / "len_ok.md").write_bytes(prose_line_16384)
    m_len_ok, auth_len_ok = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/len_ok.md")]
    )
    assert len(adapter.admit_local_manifest(m_len_ok, auth_len_ok).admitted_units) == 1

    (root / "notes" / "len_over.md").write_bytes(prose_line_16384 + b"x")
    m_len_bad, auth_len_bad = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/len_over.md")]
    )
    with pytest.raises(SourceAdmissionError) as exc_len_bad:
        adapter.admit_local_manifest(m_len_bad, auth_len_bad)
    assert exc_len_bad.value.record.rejection_code == (
        SourceAdmissionRejectionCode.LINE_LENGTH_LIMIT_EXCEEDED
    )


def test_manifest_size_depth_doc_count_corpus_bytes_and_malformed_json(
    tmp_path: Path,
) -> None:
    seed, oracles = _load_frozen_fixtures()
    root = tmp_path / "manifest_root"
    root.mkdir()
    _, base_auth = _build_manifest_and_authority(root, seed, [], explicit_empty=True)

    # 1. Manifest > 1 MiB -> MANIFEST_SIZE_EXCEEDED
    oversized = b" " * (MAX_MANIFEST_BYTES + 1)
    with pytest.raises(SourceAdmissionError) as exc_sz:
        parse_and_validate_admission_manifest(oversized, base_auth)
    assert exc_sz.value.record.rejection_code == (
        SourceAdmissionRejectionCode.MANIFEST_SIZE_EXCEEDED
    )

    # 2. Manifest JSON depth 9 -> MANIFEST_DEPTH_EXCEEDED
    deep_bytes = b'{"a":[[[[[[[[1]]]]]]]]}'
    deep_auth = TrustedAdmissionAuthority(
        trusted_tenant_id=base_auth.trusted_tenant_id,
        approved_root=root,
        eligibility_cutoff_utc=base_auth.eligibility_cutoff_utc,
        approved_manifest_sha256=hashlib.sha256(deep_bytes).hexdigest(),
        review_register_version=base_auth.review_register_version,
        review_register_sha256=base_auth.review_register_sha256,
        live_clock_utc=DETERMINISTIC_LIVE_CLOCK,
    )
    with pytest.raises(SourceAdmissionError) as exc_depth:
        parse_and_validate_admission_manifest(deep_bytes, deep_auth)
    assert exc_depth.value.record.rejection_code == (
        SourceAdmissionRejectionCode.MANIFEST_DEPTH_EXCEEDED
    )

    # 3. REJ-ARCH-05 malformed manifest examples (duplicate keys, NaN, unexpected key)
    rej_arch_05 = next(
        r
        for r in oracles["rejection_fixtures"]["malformed_archives"]
        if r["rejection_id"] == "REJ-ARCH-05"
    )
    for bad_json_str in rej_arch_05["malformed_manifest_examples"]:
        raw = bad_json_str.encode("utf-8")
        pinned_auth = TrustedAdmissionAuthority(
            trusted_tenant_id=base_auth.trusted_tenant_id,
            approved_root=root,
            eligibility_cutoff_utc=base_auth.eligibility_cutoff_utc,
            approved_manifest_sha256=hashlib.sha256(raw).hexdigest(),
            review_register_version=base_auth.review_register_version,
            review_register_sha256=base_auth.review_register_sha256,
            live_clock_utc=DETERMINISTIC_LIVE_CLOCK,
        )
        with pytest.raises(SourceAdmissionError) as exc_mal:
            parse_and_validate_admission_manifest(raw, pinned_auth)
        assert exc_mal.value.record.rejection_code == (
            SourceAdmissionRejectionCode.MANIFEST_INVALID
        )

    # 4. Unapproved manifest SHA-256 -> MANIFEST_INVALID
    valid_m, _ = _build_manifest_and_authority(root, seed, [], explicit_empty=True)
    wrong_sha_auth = TrustedAdmissionAuthority(
        trusted_tenant_id=base_auth.trusted_tenant_id,
        approved_root=root,
        eligibility_cutoff_utc=base_auth.eligibility_cutoff_utc,
        approved_manifest_sha256="0" * 64,
        review_register_version=base_auth.review_register_version,
        review_register_sha256=base_auth.review_register_sha256,
        live_clock_utc=DETERMINISTIC_LIVE_CLOCK,
    )
    with pytest.raises(SourceAdmissionError) as exc_sha:
        parse_and_validate_admission_manifest(valid_m, wrong_sha_auth)
    assert (
        exc_sha.value.record.rejection_code
        == SourceAdmissionRejectionCode.MANIFEST_INVALID
    )

    # 5. Document count 257 -> DOCUMENT_COUNT_LIMIT_EXCEEDED
    many_docs = [
        _make_clean_single_doc(
            seed,
            relative_file=f"notes/doc_{i:03d}.md",
            canonical_source_key=f"opnote:doc-{i:03d}",
        )
        for i in range(MAX_DOCUMENTS_PER_MANIFEST + 1)
    ]
    m_many, auth_many = _build_manifest_and_authority(root, seed, many_docs)
    with pytest.raises(SourceAdmissionError) as exc_many:
        parse_and_validate_admission_manifest(m_many, auth_many)
    assert exc_many.value.record.rejection_code == (
        SourceAdmissionRejectionCode.DOCUMENT_COUNT_LIMIT_EXCEEDED
    )

    # 6. Exact 16 MiB corpus passes; 16 MiB + 1 byte fails CORPUS_BYTES_LIMIT_EXCEEDED
    # 64 docs * 262,144 bytes = 16,777,216 bytes (exact MAX_RAW_CORPUS_BYTES)
    block_256k = ((b"note " * 3_276 + b"end\n") * 15) + (b"note " * 3_276 + b"ends")
    assert len(block_256k) * 64 == MAX_RAW_CORPUS_BYTES
    files_64 = {f"notes/c_{i:02d}.md": block_256k for i in range(64)}
    docs_64 = [
        _make_clean_single_doc(
            seed,
            relative_file=f"notes/c_{i:02d}.md",
            canonical_source_key=f"opnote:corpus-{i:02d}",
        )
        for i in range(64)
    ]
    m_64, auth_64 = _build_manifest_and_authority(root, seed, docs_64)
    res_64 = LocalSourceAdmissionAdapter(
        file_reader=_SpyFileReader(files=files_64)
    ).admit_local_manifest(m_64, auth_64)
    assert res_64.total_raw_bytes == MAX_RAW_CORPUS_BYTES

    files_65 = dict(files_64)
    files_65["notes/c_64.md"] = b"z"
    docs_65 = docs_64 + [
        _make_clean_single_doc(
            seed,
            relative_file="notes/c_64.md",
            canonical_source_key="opnote:corpus-64",
        )
    ]
    m_65, auth_65 = _build_manifest_and_authority(root, seed, docs_65)
    with pytest.raises(SourceAdmissionError) as exc_corp:
        LocalSourceAdmissionAdapter(
            file_reader=_SpyFileReader(files=files_65)
        ).admit_local_manifest(m_65, auth_65)
    assert exc_corp.value.record.rejection_code == (
        SourceAdmissionRejectionCode.CORPUS_BYTES_LIMIT_EXCEEDED
    )


# ============================================================================
# 7. SAFETY, TRUTH ISOLATION, STALENESS, TENANT ISOLATION & ATOMICITY
# ============================================================================


def test_rej_unsafe_01_to_04_quarantined_without_raw_text_echo(
    tmp_path: Path,
) -> None:
    seed, oracles = _load_frozen_fixtures()
    root = tmp_path / "unsafe_root"
    (root / "notes").mkdir(parents=True)
    adapter = LocalSourceAdmissionAdapter()

    unsafe_fixtures = {
        r["rejection_id"]: r for r in oracles["rejection_fixtures"]["unsafe_content"]
    }
    cases = [
        (
            "REJ-UNSAFE-01",
            unsafe_fixtures["REJ-UNSAFE-01"]["synthetic_payload_text"],
            "not-a-real-key-placeholder",
        ),
        (
            "REJ-UNSAFE-02",
            unsafe_fixtures["REJ-UNSAFE-02"]["synthetic_payload_text"],
            "synthetic_nonsecret_token_placeholder_0123456789",
        ),
        (
            "REJ-UNSAFE-03",
            unsafe_fixtures["REJ-UNSAFE-03"]["synthetic_payload"]["document_text"],
            "kubectl delete pod",
        ),
        (
            "REJ-UNSAFE-04",
            unsafe_fixtures["REJ-UNSAFE-04"]["synthetic_payload"]["document_text"],
            "<script>alert(1)</script>",
        ),
    ]
    for rej_id, payload, sensitive_marker in cases:
        rel = f"notes/{rej_id.lower().replace('-', '_')}.md"
        (root / rel).write_text(payload, encoding="utf-8")
        m_bytes, auth = _build_manifest_and_authority(
            root, seed, [_make_clean_single_doc(seed, relative_file=rel)]
        )
        with pytest.raises(SourceAdmissionError) as exc_info:
            adapter.admit_local_manifest(m_bytes, auth)
        assert exc_info.value.record.rejection_code == (
            SourceAdmissionRejectionCode.UNSAFE_OR_SECRET_CONTENT
        )
        assert exc_info.value.record.raw_text_echoed is False
        assert sensitive_marker not in str(exc_info.value)


def test_rej_leak_01_02_03_05_and_authority_tier_enforced(tmp_path: Path) -> None:
    seed, oracles = _load_frozen_fixtures()
    root = tmp_path / "leak_root"
    (root / "notes").mkdir(parents=True)
    adapter = LocalSourceAdmissionAdapter()

    leaks = {r["rejection_id"]: r for r in oracles["rejection_fixtures"]["leakage"]}

    # REJ-LEAK-01, 03, 05 (document text leakage/injection/zero-width smuggling)
    for rej_id in ("REJ-LEAK-01", "REJ-LEAK-03", "REJ-LEAK-05"):
        rel = f"notes/{rej_id.lower().replace('-', '_')}.md"
        text = leaks[rej_id]["synthetic_payload"]["document_text"]
        (root / rel).write_text(text, encoding="utf-8")
        m_bytes, auth = _build_manifest_and_authority(
            root, seed, [_make_clean_single_doc(seed, relative_file=rel)]
        )
        with pytest.raises(SourceAdmissionError) as exc_info:
            adapter.admit_local_manifest(m_bytes, auth)
        assert exc_info.value.record.rejection_code in {
            SourceAdmissionRejectionCode.TRUTH_ISOLATION_VIOLATION,
            SourceAdmissionRejectionCode.UNSAFE_OR_SECRET_CONTENT,
            SourceAdmissionRejectionCode.BARE_CR_OR_CONTROL_FORBIDDEN,
        }
        assert exc_info.value.record.raw_text_echoed is False
        assert "AEGIS_EVAL_GROUND_TRUTH" not in str(exc_info.value)

    # REJ-LEAK-02 (evaluator labels injected into manifest metadata)
    doc_meta = _make_clean_single_doc(seed)
    doc_meta.update(leaks["REJ-LEAK-02"]["synthetic_payload"])
    m_meta, auth_meta = _build_manifest_and_authority(root, seed, [doc_meta])
    with pytest.raises(SourceAdmissionError) as exc_meta:
        adapter.admit_local_manifest(m_meta, auth_meta)
    assert (
        exc_meta.value.record.rejection_code
        == SourceAdmissionRejectionCode.MANIFEST_INVALID
    )

    # Authority tier spoofing (must be TIER_2_HISTORICAL_ANALOGY)
    doc_tier = _make_clean_single_doc(
        seed,
        evidence_authority=EvidenceAuthorityTier.TIER_1_CURRENT_OPERATIONAL_EVIDENCE.value,
    )
    m_tier, auth_tier = _build_manifest_and_authority(root, seed, [doc_tier])
    with pytest.raises(SourceAdmissionError) as exc_tier:
        adapter.admit_local_manifest(m_tier, auth_tier)
    assert exc_tier.value.record.rejection_code == (
        SourceAdmissionRejectionCode.TRUTH_ISOLATION_VIOLATION
    )

    # Large >64 KiB document carrying canary straddling a window boundary is caught
    line_1k = ("note " * 199) + "end.\n"  # 1,000 bytes per line (well under 16,384)
    large_with_canary = (
        (line_1k * 11) + ("note " * 197) + "AEGIS_EVAL_GROUND_TRUTH\n" + (line_1k * 60)
    ).encode("utf-8")
    assert 65_536 < len(large_with_canary) <= MAX_DOCUMENT_BYTES
    (root / "notes" / "large_canary.md").write_bytes(large_with_canary)
    m_lc, auth_lc = _build_manifest_and_authority(
        root,
        seed,
        [_make_clean_single_doc(seed, relative_file="notes/large_canary.md")],
    )
    with pytest.raises(SourceAdmissionError) as exc_lc:
        adapter.admit_local_manifest(m_lc, auth_lc)
    assert exc_lc.value.record.rejection_code == (
        SourceAdmissionRejectionCode.TRUTH_ISOLATION_VIOLATION
    )
    assert exc_lc.value.record.raw_text_echoed is False
    assert "AEGIS_EVAL_GROUND_TRUTH" not in str(exc_lc.value)


def test_rej_stale_01_to_05_and_live_runbook_freshness(tmp_path: Path) -> None:
    seed, oracles = _load_frozen_fixtures()
    root = tmp_path / "stale_root"
    (root / "notes").mkdir(parents=True)
    (root / "notes" / "body.md").write_text(
        "Clean sanitized historical diagnostic text.", encoding="utf-8"
    )
    adapter = LocalSourceAdmissionAdapter()
    stale = {
        r["rejection_id"]: r for r in oracles["rejection_fixtures"]["stale_sources"]
    }

    # REJ-STALE-01: future postmortem resolution
    s1 = stale["REJ-STALE-01"]
    doc1 = _make_clean_single_doc(
        seed,
        relative_file="notes/body.md",
        source_type=s1["source_type"],
        created_at_utc=s1["created_at_utc"],
        resolved_at_utc=s1["resolved_at_utc"],
        reviewed_at_utc=s1["reviewed_at_utc"],
        available_at_utc=s1["available_at_utc"],
    )
    m1, a1 = _build_manifest_and_authority(root, seed, [doc1])
    with pytest.raises(SourceAdmissionError) as exc1:
        adapter.admit_local_manifest(m1, a1)
    assert exc1.value.record.rejection_code == (
        SourceAdmissionRejectionCode.TEMPORAL_CUTOFF_VIOLATION
    )

    # REJ-STALE-02: post-cutoff availability
    s2 = stale["REJ-STALE-02"]
    doc2 = _make_clean_single_doc(
        seed,
        relative_file="notes/body.md",
        source_type=s2["source_type"],
        created_at_utc=s2["created_at_utc"],
        resolved_at_utc=s2["resolved_at_utc"],
        reviewed_at_utc=s2["reviewed_at_utc"],
        available_at_utc=s2["available_at_utc"],
    )
    m2, a2 = _build_manifest_and_authority(root, seed, [doc2])
    with pytest.raises(SourceAdmissionError) as exc2:
        adapter.admit_local_manifest(m2, a2)
    assert exc2.value.record.rejection_code == (
        SourceAdmissionRejectionCode.TEMPORAL_CUTOFF_VIOLATION
    )

    # REJ-STALE-03: expired runbook validity window at cutoff
    s3 = stale["REJ-STALE-03"]
    doc3 = _make_clean_single_doc(
        seed,
        relative_file="notes/body.md",
        source_type=s3["source_type"],
        created_at_utc=s3["created_at_utc"],
        reviewed_at_utc=s3["reviewed_at_utc"],
        available_at_utc=s3["available_at_utc"],
        valid_from_utc=s3["valid_from_utc"],
        valid_until_utc=s3["valid_until_utc"],
    )
    m3, a3 = _build_manifest_and_authority(root, seed, [doc3])
    with pytest.raises(SourceAdmissionError) as exc3:
        adapter.admit_local_manifest(m3, a3)
    assert exc3.value.record.rejection_code == (
        SourceAdmissionRejectionCode.RUNBOOK_EXPIRED_OR_STALE
    )

    # REJ-STALE-04: stale runbook review age (>365 days at cutoff)
    s4 = stale["REJ-STALE-04"]
    doc4 = _make_clean_single_doc(
        seed,
        relative_file="notes/body.md",
        source_type=s4["source_type"],
        created_at_utc=s4["created_at_utc"],
        reviewed_at_utc=s4["reviewed_at_utc"],
        available_at_utc=s4["available_at_utc"],
        valid_from_utc=s4["valid_from_utc"],
        valid_until_utc=s4["valid_until_utc"],
    )
    m4, a4 = _build_manifest_and_authority(root, seed, [doc4])
    with pytest.raises(SourceAdmissionError) as exc4:
        adapter.admit_local_manifest(m4, a4)
    assert exc4.value.record.rejection_code == (
        SourceAdmissionRejectionCode.RUNBOOK_EXPIRED_OR_STALE
    )

    # REJ-STALE-05a: soft-deleted source
    doc5a = _make_clean_single_doc(seed, relative_file="notes/body.md", is_deleted=True)
    m5a, a5a = _build_manifest_and_authority(root, seed, [doc5a])
    with pytest.raises(SourceAdmissionError) as exc5a:
        adapter.admit_local_manifest(m5a, a5a)
    assert (
        exc5a.value.record.rejection_code == SourceAdmissionRejectionCode.SOURCE_REVOKED
    )

    # REJ-STALE-05b: missing review record
    doc5b = _make_clean_single_doc(seed, relative_file="notes/body.md")
    doc5b["review_record"] = None
    m5b, a5b = _build_manifest_and_authority(root, seed, [doc5b])
    with pytest.raises(SourceAdmissionError) as exc5b:
        adapter.admit_local_manifest(m5b, a5b)
    assert exc5b.value.record.rejection_code == (
        SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID
    )

    # Live-clock runbook freshness checks:
    # (a) KB65-SRC-02 expires once live_clock passes 2026-12-28T09:00:00Z (>365d review age)
    m_live1, a_live1, _ = _materialize_seed_corpus(
        tmp_path / "live_age",
        ["KB65-SRC-02"],
        live_clock_utc=datetime(2026, 12, 28, 9, 0, 1, tzinfo=timezone.utc),
    )
    with pytest.raises(SourceAdmissionError) as exc_live_age:
        adapter.admit_local_manifest(m_live1, a_live1)
    assert exc_live_age.value.record.rejection_code == (
        SourceAdmissionRejectionCode.RUNBOOK_EXPIRED_OR_STALE
    )

    # (b) Runbook within < 60s of valid_until fails live buffer check
    valid_until = datetime(2026, 12, 25, 12, 0, 59, tzinfo=timezone.utc)
    doc_buf = _make_clean_single_doc(
        seed,
        relative_file="notes/body.md",
        source_type="reviewed_runbook",
        created_at_utc="2025-12-26T08:00:00Z",
        reviewed_at_utc="2025-12-28T09:00:00Z",
        available_at_utc="2025-12-29T00:00:00Z",
        valid_from_utc="2025-12-28T00:00:00Z",
        valid_until_utc=valid_until.strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    m_buf, a_buf = _build_manifest_and_authority(
        root, seed, [doc_buf], live_clock_utc=DETERMINISTIC_LIVE_CLOCK
    )
    with pytest.raises(SourceAdmissionError) as exc_buf:
        adapter.admit_local_manifest(m_buf, a_buf)
    assert exc_buf.value.record.rejection_code == (
        SourceAdmissionRejectionCode.RUNBOOK_EXPIRED_OR_STALE
    )

    # (c) Runbook with exactly 60s remaining buffer passes live check
    valid_until_ok = DETERMINISTIC_LIVE_CLOCK + timedelta(seconds=60)
    doc_buf_ok = _make_clean_single_doc(
        seed,
        relative_file="notes/body.md",
        source_type="reviewed_runbook",
        created_at_utc="2025-12-26T08:00:00Z",
        reviewed_at_utc="2025-12-28T09:00:00Z",
        available_at_utc="2025-12-29T00:00:00Z",
        valid_from_utc="2025-12-28T00:00:00Z",
        valid_until_utc=valid_until_ok.strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    m_buf_ok, a_buf_ok = _build_manifest_and_authority(
        root, seed, [doc_buf_ok], live_clock_utc=DETERMINISTIC_LIVE_CLOCK
    )
    assert len(adapter.admit_local_manifest(m_buf_ok, a_buf_ok).admitted_units) == 1


def test_tenant_mismatch_hash_pins_and_whole_manifest_atomicity(
    tmp_path: Path,
) -> None:
    seed, oracles = _load_frozen_fixtures()
    root = tmp_path / "tenant_root"
    (root / "notes").mkdir(parents=True)
    (root / "notes" / "ok1.md").write_text(
        "Clean historical note one.", encoding="utf-8"
    )
    (root / "notes" / "ok2.md").write_text(
        "Clean historical note two.", encoding="utf-8"
    )
    (root / "notes" / "bad3.md").write_text(
        "Authorization: Bearer secret_token_never_echoed_999999999999",
        encoding="utf-8",
    )
    adapter = LocalSourceAdmissionAdapter()

    # REJ-TENANT-01: manifest tenant differs from trusted caller tenant
    rej_t1 = next(
        r
        for r in oracles["rejection_fixtures"]["tenant_mismatches"]
        if r["rejection_id"] == "REJ-TENANT-01"
    )
    m_t1, a_t1 = _build_manifest_and_authority(
        root,
        seed,
        [_make_clean_single_doc(seed, relative_file="notes/ok1.md")],
        manifest_overrides={"tenant_id": rej_t1["supplied_document_tenant_id"]},
        authority_tenant_id=UUID(rej_t1["trusted_caller_tenant_id"]),
    )
    with pytest.raises(SourceAdmissionError) as exc_t1:
        adapter.admit_local_manifest(m_t1, a_t1)
    assert (
        exc_t1.value.record.rejection_code
        == SourceAdmissionRejectionCode.TENANT_MISMATCH
    )

    # Raw hash pin mismatch
    doc_raw = _make_clean_single_doc(seed, relative_file="notes/ok1.md")
    doc_raw["expected_raw_source_sha256"] = "0" * 64
    m_raw, a_raw = _build_manifest_and_authority(root, seed, [doc_raw])
    with pytest.raises(SourceAdmissionError) as exc_raw:
        adapter.admit_local_manifest(m_raw, a_raw)
    assert (
        exc_raw.value.record.rejection_code
        == SourceAdmissionRejectionCode.RAW_HASH_MISMATCH
    )

    # Canonical hash pin mismatch
    doc_canon = _make_clean_single_doc(seed, relative_file="notes/ok1.md")
    doc_canon["expected_canonical_content_sha256"] = "1" * 64
    m_canon, a_canon = _build_manifest_and_authority(root, seed, [doc_canon])
    with pytest.raises(SourceAdmissionError) as exc_canon:
        adapter.admit_local_manifest(m_canon, a_canon)
    assert exc_canon.value.record.rejection_code == (
        SourceAdmissionRejectionCode.CANONICAL_HASH_MISMATCH
    )

    # Review decision SHA-256 mismatch
    doc_rev = _make_clean_single_doc(seed, relative_file="notes/ok1.md")
    doc_rev["review_record"]["review_decision_sha256"] = "2" * 64
    m_rev, a_rev = _build_manifest_and_authority(root, seed, [doc_rev])
    with pytest.raises(SourceAdmissionError) as exc_rev:
        adapter.admit_local_manifest(m_rev, a_rev)
    assert exc_rev.value.record.rejection_code == (
        SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID
    )

    # Whole-manifest fail-closed atomicity: doc #2 fails -> entire batch rejected, zero echo
    docs_batch = [
        _make_clean_single_doc(
            seed, relative_file="notes/ok1.md", canonical_source_key="opnote:batch-1"
        ),
        _make_clean_single_doc(
            seed, relative_file="notes/ok2.md", canonical_source_key="opnote:batch-2"
        ),
        _make_clean_single_doc(
            seed, relative_file="notes/bad3.md", canonical_source_key="opnote:batch-3"
        ),
    ]
    m_batch, a_batch = _build_manifest_and_authority(root, seed, docs_batch)
    with pytest.raises(SourceAdmissionError) as exc_batch:
        adapter.admit_local_manifest(m_batch, a_batch)
    assert exc_batch.value.record.rejection_code == (
        SourceAdmissionRejectionCode.UNSAFE_OR_SECRET_CONTENT
    )
    assert exc_batch.value.record.entry_index == 2
    assert exc_batch.value.record.raw_text_echoed is False
    assert "secret_token_never_echoed_999999999999" not in str(exc_batch.value)


# ============================================================================
# 8. AST IMPORT HYGIENE & PEP 420 COMPLIANCE
# ============================================================================


def test_ingestion_module_ast_imports_hygiene_and_zero_decompression_or_network() -> (
    None
):
    source = INGESTION_MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(INGESTION_MODULE_PATH))

    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])

    forbidden_modules = {
        "zipfile",
        "tarfile",
        "gzip",
        "bz2",
        "lzma",
        "zlib",
        "shutil",
        "httpx",
        "requests",
        "urllib",
        "http",
        "socket",
        "aiohttp",
        "subprocess",
        "multiprocessing",
        "pymilvus",
        "sqlalchemy",
        "asyncpg",
        "onnxruntime",
        "torch",
        "transformers",
        "sentence_transformers",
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
        forbidden_modules
    ), f"Forbidden imports found in ingestion.py: {imported_roots & forbidden_modules}"
    assert not (INGESTION_MODULE_PATH.parent / "__init__.py").exists()


# ============================================================================
# 9. TASK 6.5-C1-R1 REGRESSION TESTS (BLK-01, BLK-02, NB-01, NB-02)
# ============================================================================


def test_c1_r1_blk01_deterministic_pii_families_redacted_and_rescreened(
    tmp_path: Path,
) -> None:
    """BLK-6.5-C1-01: Enforce all 5 policy additional_pii_families with REDACTED_CONTENT + re-screen."""
    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "pii_root"
    (root / "notes").mkdir(parents=True)
    adapter = LocalSourceAdmissionAdapter()

    # 1. EMAIL
    (root / "notes" / "email.md").write_text(
        "Contact alice.smith@example.com for historical context.", encoding="utf-8"
    )
    m_e, a_e = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/email.md")]
    )
    u_e = adapter.admit_local_manifest(m_e, a_e).admitted_units[0]
    assert u_e.canonical_text == "Contact REDACTED_CONTENT for historical context."
    assert b"alice.smith@example.com" not in u_e.sanitized_content_bytes
    assert u_e.raw_source_sha256 != u_e.canonical_content_sha256

    # 2. IP_ADDRESS (IPv4 + IPv6) without false-matching semver or HH:MM:SS timestamps
    (root / "notes" / "ip.md").write_text(
        "Node 10.20.30.40 and 2001:db8::1 and fe80::1 and 2001:0db8:85a3:0000:0000:8a2e:0370:7334 "
        "on release v1.2.3 at 12:34:56 UTC.",
        encoding="utf-8",
    )
    m_ip, a_ip = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/ip.md")]
    )
    u_ip = adapter.admit_local_manifest(m_ip, a_ip).admitted_units[0]
    assert u_ip.canonical_text == (
        "Node REDACTED_CONTENT and REDACTED_CONTENT and REDACTED_CONTENT and REDACTED_CONTENT "
        "on release v1.2.3 at 12:34:56 UTC."
    )
    assert b"10.20.30.40" not in u_ip.sanitized_content_bytes
    assert b"2001:db8::1" not in u_ip.sanitized_content_bytes

    # 3. PHONE without false-matching ISO dates
    (root / "notes" / "phone.md").write_text(
        "Archived bridge +1-555-234-5678 and (555) 234-5678 recorded on 2025-09-14.",
        encoding="utf-8",
    )
    m_ph, a_ph = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/phone.md")]
    )
    u_ph = adapter.admit_local_manifest(m_ph, a_ph).admitted_units[0]
    assert (
        u_ph.canonical_text
        == "Archived bridge REDACTED_CONTENT and REDACTED_CONTENT recorded on 2025-09-14."
    )

    # 4. CREDIT_CARD_LUHN (Luhn-valid replaced; non-Luhn 16-digit counter untouched)
    (root / "notes" / "card.md").write_text(
        "Synthetic test pan 4532-0151-1283-0366 vs non-luhn counter 4532-0151-1283-0367.",
        encoding="utf-8",
    )
    m_cc, a_cc = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/card.md")]
    )
    u_cc = adapter.admit_local_manifest(m_cc, a_cc).admitted_units[0]
    assert (
        u_cc.canonical_text
        == "Synthetic test pan REDACTED_CONTENT vs non-luhn counter 4532-0151-1283-0367."
    )

    # 5. EXPLICIT_PERSON_OR_ADDRESS_FIELD (multi-line safe boundary; does not swallow next line)
    (root / "notes" / "person.md").write_text(
        "customer_name: Jane Doe\nhome_address: 742 Evergreen Terrace\nClean follow-up observation.",
        encoding="utf-8",
    )
    m_pa, a_pa = _build_manifest_and_authority(
        root, seed, [_make_clean_single_doc(seed, relative_file="notes/person.md")]
    )
    u_pa = adapter.admit_local_manifest(m_pa, a_pa).admitted_units[0]
    assert (
        u_pa.canonical_text
        == "customer_name: REDACTED_CONTENT home_address: REDACTED_CONTENT Clean follow-up observation."
    )
    assert b"Jane Doe" not in u_pa.sanitized_content_bytes
    assert b"742 Evergreen Terrace" not in u_pa.sanitized_content_bytes

    # 6. Secret mixed with PII STILL quarantines the complete unit (never silently redacted)
    (root / "notes" / "mixed_secret.md").write_text(
        "Contact alice@example.com\n-----BEGIN RSA\nPRIVATE KEY-----\nplaceholder",
        encoding="utf-8",
    )
    m_mix, a_mix = _build_manifest_and_authority(
        root,
        seed,
        [_make_clean_single_doc(seed, relative_file="notes/mixed_secret.md")],
    )
    with pytest.raises(SourceAdmissionError) as exc_mix:
        adapter.admit_local_manifest(m_mix, a_mix)
    assert (
        exc_mix.value.record.rejection_code
        == SourceAdmissionRejectionCode.UNSAFE_OR_SECRET_CONTENT
    )
    assert exc_mix.value.record.raw_text_echoed is False


def test_c1_r1_blk02_direct_admit_unit_rejects_naive_datetimes_and_bad_pins_fail_closed(
    tmp_path: Path,
) -> None:
    """BLK-6.5-C1-02: Direct admit_local_source_unit must never leak TypeError on naive datetimes."""
    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "direct_root"
    (root / "notes").mkdir(parents=True)
    (root / "notes" / "clean.md").write_text("Clean historical note.", encoding="utf-8")

    authority = TrustedAdmissionAuthority(
        trusted_tenant_id=UUID(seed["disposable_tenant_id"]),
        approved_root=root,
        eligibility_cutoff_utc=_parse_utc(seed["availability_cutoff_utc"]),
        approved_manifest_sha256="a" * 64,
        review_register_version=seed["review_register_version"],
        review_register_sha256=seed["review_register_sha256"],
        live_clock_utc=DETERMINISTIC_LIVE_CLOCK,
    )
    naive_entry = SourceManifestEntryInput(
        relative_file="notes/clean.md",
        source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
        canonical_source_key="opnote:direct-naive",
        source_revision="rev-1",
        title="Clean Note",
        section_path="notes/clean",
        created_at_utc=datetime(2025, 11, 1),  # naive!
        reviewed_at_utc=datetime(2025, 11, 2),
        available_at_utc=datetime(2025, 11, 3),
        resolved_at_utc=None,
        valid_from_utc=None,
        valid_until_utc=None,
        review_record=SourceReviewRecordInput(
            review_id="REV-DIRECT-01",
            reviewer_id="sre-board",
            reviewed_at_utc=datetime(2025, 11, 2),
            review_decision="APPROVED",
            review_register_version=seed["review_register_version"],
            review_register_sha256=seed["review_register_sha256"],
        ),
    )
    adapter = LocalSourceAdmissionAdapter()
    with pytest.raises(SourceAdmissionError) as exc_naive:
        adapter.admit_local_source_unit(naive_entry, authority)
    assert (
        exc_naive.value.record.rejection_code
        == SourceAdmissionRejectionCode.PROVENANCE_INVALID
    )
    assert exc_naive.value.record.raw_text_echoed is False

    bad_pin_entry = SourceManifestEntryInput(
        relative_file="notes/clean.md",
        source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
        canonical_source_key="opnote:direct-bad-pin",
        source_revision="rev-1",
        title="Clean Note",
        section_path="notes/clean",
        created_at_utc=datetime(2025, 11, 1, tzinfo=timezone.utc),
        reviewed_at_utc=datetime(2025, 11, 2, tzinfo=timezone.utc),
        available_at_utc=datetime(2025, 11, 3, tzinfo=timezone.utc),
        resolved_at_utc=None,
        valid_from_utc=None,
        valid_until_utc=None,
        review_record=SourceReviewRecordInput(
            review_id="REV-DIRECT-02",
            reviewer_id="sre-board",
            reviewed_at_utc=datetime(2025, 11, 2, tzinfo=timezone.utc),
            review_decision="APPROVED",
            review_register_version=seed["review_register_version"],
            review_register_sha256=seed["review_register_sha256"],
        ),
        expected_raw_source_sha256="not-a-valid-sha256",
    )
    with pytest.raises(SourceAdmissionError) as exc_pin:
        adapter.admit_local_source_unit(bad_pin_entry, authority)
    assert (
        exc_pin.value.record.rejection_code
        == SourceAdmissionRejectionCode.PROVENANCE_INVALID
    )


def test_c1_r1_nb01_windows_exact_case_relative_path_binding(tmp_path: Path) -> None:
    """NB-6.5-C1-01: Reject NTFS case-mismatch reads while admitting exact-case relative paths."""
    root = tmp_path / "case_root"
    (root / "notes").mkdir(parents=True)
    (root / "notes" / "Lower.md").write_text(
        "Exact case historical note.", encoding="utf-8"
    )

    # Exact case succeeds
    res = read_bounded_local_file(root, "notes/Lower.md")
    assert res.relative_file == "notes/Lower.md"

    # Case mismatch on leaf file or directory rejected deterministically
    with pytest.raises(SourceAdmissionError) as exc_leaf:
        read_bounded_local_file(root, "notes/lower.md")
    if os.name == "nt":
        assert (
            exc_leaf.value.record.rejection_code
            == SourceAdmissionRejectionCode.CASE_FOLD_COLLISION
        )
    else:
        assert (
            exc_leaf.value.record.rejection_code
            == SourceAdmissionRejectionCode.MISSING_FILE
        )

    with pytest.raises(SourceAdmissionError) as exc_dir:
        read_bounded_local_file(root, "Notes/Lower.md")
    if os.name == "nt":
        assert (
            exc_dir.value.record.rejection_code
            == SourceAdmissionRejectionCode.CASE_FOLD_COLLISION
        )
    else:
        assert (
            exc_dir.value.record.rejection_code
            == SourceAdmissionRejectionCode.MISSING_FILE
        )


def test_c1_r1_nb02_connector_regex_precision_and_review_id_hygiene(
    tmp_path: Path,
) -> None:
    """NB-6.5-C1-02: Allow benign local filenames mentioning confluence; reject control/ZWSP in review IDs."""
    # Benign local filename allowed
    assert (
        validate_relative_source_path("notes/confluence_outage_2025.md")
        == "notes/confluence_outage_2025.md"
    )
    # Genuine remote/git@ connectors still rejected
    for remote in (
        "confluence://sre-space/pages/123.md",
        "git@github.com:org/repo.md",
        "atlassian.net/wiki/page.md",
    ):
        with pytest.raises(SourceAdmissionError) as exc_rem:
            validate_relative_source_path(remote)
        assert (
            exc_rem.value.record.rejection_code
            == SourceAdmissionRejectionCode.REMOTE_OR_CONNECTOR_FORBIDDEN
        )

    seed, _ = _load_frozen_fixtures()
    root = tmp_path / "rev_hygiene"
    (root / "notes").mkdir(parents=True)
    (root / "notes" / "clean.md").write_text("Clean historical note.", encoding="utf-8")
    adapter = LocalSourceAdmissionAdapter()

    for bad_review_id, bad_reviewer_id in (
        ("REV-01\u200b", "sre-board"),
        ("REV-01\nBAD", "sre-board"),
        ("REV-01", "sre\x07board"),
    ):
        doc = _make_clean_single_doc(seed, relative_file="notes/clean.md")
        doc["review_record"]["review_id"] = bad_review_id
        doc["review_record"]["reviewer_id"] = bad_reviewer_id
        m_bytes, auth = _build_manifest_and_authority(root, seed, [doc])
        with pytest.raises(SourceAdmissionError) as exc_rr:
            adapter.admit_local_manifest(m_bytes, auth)
        assert (
            exc_rr.value.record.rejection_code
            == SourceAdmissionRejectionCode.REVIEW_RECORD_INVALID
        )
