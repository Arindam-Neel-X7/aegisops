"""Task 6.4-T1 — Deterministic and adversarial qualification suite for Phase 6 KB metadata.

Exercises the frozen D1-R1 fixture oracle catalog (`fixtures/knowledge_metadata_oracles.json`)
across all seven required T1 qualification pillars:
1. Canonical identity and exact replay (F04, F05, F06, F24, F25, F26).
2. Conflicting content and forged provenance (F07, F08, F09, F10, F11, F12, F29, F33, F45).
3. Cross-tenant references and tenant isolation (F13, F15, F19, F27, F55).
4. Invalid lifecycle transitions and numeric exhaustion (F30, F33, F43, F53, F54).
5. Stale claims, lease recovery, and monotonic epochs (F34, F35, F36, F37, F39, F40, F41).
6. Soft-deleted sources and immediate citation revocation (F20, F21, F46).
7. Partial membership, policy caps, empty corpus, and transaction failures
   (F18, F28, F31, F38, F42, F44, F47, F50).
"""

from __future__ import annotations

import ast
import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from typing import Any
from urllib.parse import quote, unquote, urlsplit, urlunsplit
from uuid import UUID, uuid4

import asyncpg
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.knowledge.config import (
    compute_chunk_policy_fingerprint,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    compute_redaction_policy_fingerprint,
    default_knowledge_policy_config,
)
from app.knowledge.contracts import (
    CorpusGenerationContract,
    CorpusGenerationState,
    EvidenceAuthorityTier,
    KnowledgeBindingError,
    KnowledgeChunkContract,
    KnowledgeDocumentRevisionContract,
    KnowledgeSourceContract,
    KnowledgeSourceType,
    KnowledgeCitationContract,
    verify_citation_binding,
)
from app.knowledge.identity import (
    MAX_UINT64,
    compute_chunk_text_sha256,
    compute_content_sha256,
    compute_corpus_manifest_fingerprint,
    derive_chunk_id,
    derive_corpus_generation_id,
    derive_document_revision_id,
    derive_knowledge_source_id,
)
from app.knowledge.repository import (
    MAX_CHUNK_CHARS,
    MAX_CHUNK_TOKENS,
    MAX_CHUNKS_PER_DOCUMENT,
    MAX_DOCUMENT_BYTES,
    MAX_RUNBOOK_REVIEW_AGE_DAYS,
    SOURCE_ELIGIBILITY_RECEIPT_FIELDS,
    SOURCE_ELIGIBILITY_RECEIPT_SCHEMA,
    KnowledgeClaimLostError,
    KnowledgeContractValidationError,
    KnowledgeFailureCode,
    KnowledgeIdentityConflictError,
    KnowledgeLifecycleError,
    KnowledgeManifestConflictError,
    KnowledgeMetadataRepository,
    KnowledgeProvenanceError,
    KnowledgeRuntimeRoleError,
    KnowledgeSourceDeletedError,
    KnowledgeTenantError,
    KnowledgeTransactionError,
    PersistChunkInput,
    PersistDisposition,
    PersistDocumentRevisionInput,
    PersistSourceInput,
    StageGenerationChunkInput,
    bind_tenant_context,
    validate_source_eligibility_receipt,
    verify_caller_transaction_and_runtime_role,
)
from app.knowledge.service import (
    DEFAULT_LEASE_SECONDS,
    GENERATION_ELIGIBILITY_RECEIPT_FIELDS,
    GENERATION_ELIGIBILITY_RECEIPT_SCHEMA,
    GENERATION_TRANSITION_MATRIX,
    MAX_CHUNKS_PER_GENERATION,
    MAX_CORPUS_BYTES,
    MAX_DOCUMENTS_PER_GENERATION,
    MAX_GENERATION_ATTEMPTS,
    MAX_LEASE_SECONDS,
    MAX_RECOVERY_BATCH,
    MIN_LEASE_SECONDS,
    VERIFICATION_RECEIPT_FIELDS,
    VERIFICATION_RECEIPT_SCHEMA,
    ActivateGenerationInput,
    FailGenerationInput,
    GenerationFailureReason,
    GenerationTransitionOp,
    GenerationVerificationProof,
    GenerationVerificationRequest,
    KnowledgeMetadataService,
    RecoverGenerationsInput,
    RetireGenerationInput,
    StageGenerationInput,
    VerifyGenerationInput,
    build_corpus_eligibility_receipt,
    compute_verified_chunk_ids_sha256,
    validate_corpus_eligibility_receipt,
    validate_verification_receipt,
)
from app.knowledge.truth_isolation import CANARY_LITERALS
from app.models.knowledge import (
    KBChunkRecord,
    KBCorpusGenerationRecord,
    KBDocumentRevisionRecord,
    KBGenerationChunkRecord,
    KBSourceRecord,
    project_chunk_record,
    project_corpus_generation_record,
    project_document_revision_record,
    project_source_record,
    reconstruct_citation_from_records,
)

BACKEND_DIR = Path(__file__).resolve().parents[2]
ORACLE_PATH = (
    Path(__file__).resolve().parent / "fixtures" / "knowledge_metadata_oracles.json"
)
SYNTHETIC_ARTIFACT_SHA = "a" * 64


def _load_oracles() -> dict[str, Any]:
    return json.loads(ORACLE_PATH.read_text(encoding="utf-8"))


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fmt_utc_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc(raw: str) -> datetime:
    return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc)


def _canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _make_source_receipt(
    *,
    contract: KnowledgeDocumentRevisionContract,
    kp_fp: str,
    reviewed_at: datetime,
    available_at: datetime,
    resolved_at: datetime | None = None,
    valid_from: datetime | None = None,
    valid_until: datetime | None = None,
    evidence_sha: str = "e" * 64,
    authority: str = EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value,
) -> tuple[bytes, str]:
    payload = {
        "schema_version": SOURCE_ELIGIBILITY_RECEIPT_SCHEMA,
        "tenant_id": str(contract.tenant_id),
        "source_id": str(contract.source_id),
        "document_revision_id": str(contract.document_revision_id),
        "source_revision": contract.source_revision,
        "content_sha256": contract.content_sha256,
        "knowledge_policy_fingerprint": kp_fp,
        "redaction_policy_fingerprint": contract.redaction_policy_fingerprint,
        "created_at_utc": _fmt_utc_z(contract.created_at),
        "reviewed_at_utc": _fmt_utc_z(reviewed_at),
        "available_at_utc": _fmt_utc_z(available_at),
        "resolved_at_utc": None if resolved_at is None else _fmt_utc_z(resolved_at),
        "valid_from_utc": None if valid_from is None else _fmt_utc_z(valid_from),
        "valid_until_utc": None if valid_until is None else _fmt_utc_z(valid_until),
        "evidence_authority": authority,
        "eligibility_evidence_sha256": evidence_sha,
    }
    raw = _canonical_json(payload)
    return raw, _sha256_hex(raw)


class _CustomUUIDSubclass(UUID):
    """Adversarial UUID subclass that MUST be rejected by strict stdlib UUID checks."""


class _StubResult:
    def __init__(
        self,
        *,
        scalar: Any = None,
        scalars_list: list[Any] | None = None,
        rows: list[Any] | None = None,
        first_row: Any = None,
    ) -> None:
        self._scalar = scalar
        self._scalars_list = scalars_list if scalars_list is not None else []
        self._rows = rows if rows is not None else []
        self._first_row = first_row

    def scalar_one_or_none(self) -> Any:
        return self._scalar

    def scalar_one(self) -> Any:
        return self._scalar

    def first(self) -> Any:
        return self._first_row

    def all(self) -> list[Any]:
        return list(self._rows)

    def scalars(self) -> _StubResult:
        return self

    def __iter__(self) -> Any:
        return iter(self._scalars_list)


class _StubScalarsProxy:
    def __init__(self, items: list[Any]) -> None:
        self._items = items

    def all(self) -> list[Any]:
        return list(self._items)


class _QueuedStubSession(AsyncSession):
    """Deterministic in-memory AsyncSession stub for pre-DB/overflow/boundary tests."""

    def __init__(
        self,
        responses: list[Any],
        *,
        in_tx: bool = True,
    ) -> None:
        # Intentionally bypass AsyncSession.__init__ (no real engine needed)
        self._responses = list(responses)
        self._in_tx = in_tx
        self._no_autoflush_depth = 0

    def in_transaction(self) -> bool:
        return self._in_tx

    @property
    def no_autoflush(self) -> Any:  # type: ignore[override]
        @asynccontextmanager
        async def _unused() -> Any:
            yield

        class _SyncNoAutoflush:
            def __enter__(self_inner: Any) -> Any:
                return self

            def __exit__(self_inner: Any, *args: Any) -> None:
                return None

        return _SyncNoAutoflush()

    async def __aenter__(self) -> _QueuedStubSession:
        return self

    async def __aexit__(self, *args: Any) -> None:
        return None

    def begin(self, *args: Any, **kwargs: Any) -> Any:  # type: ignore[override]
        class _Tx:
            async def __aenter__(self_inner: Any) -> Any:
                self._in_tx = True
                return self_inner

            async def __aexit__(self_inner: Any, *exc_info: Any) -> None:
                return None

        return _Tx()

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:  # type: ignore[override]
        if not self._responses:
            raise AssertionError(f"Unexpected SQL execution: {statement}")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


# ============================================================================
# PART A — PURE DETERMINISTIC & ADVERSARIAL QUALIFICATION (NO DB REQUIRED)
# ============================================================================


def test_t1_oracle_catalog_completeness_policy_pins_and_matrix_reconciliation() -> None:
    """Reconcile all 55 fixture oracles, 24 requirements, policy pins, and 13 transitions."""
    oracles = _load_oracles()
    assert oracles["schema_version"] == "phase6-knowledge-metadata-oracles/1.0"
    assert oracles["fixture_count"] == 55
    assert len(oracles["fixture_oracles"]) == 55
    assert oracles["requirement_count"] == 24
    assert len(oracles["requirement_coverage_matrix"]) == 24

    fixture_ids = [f["id"] for f in oracles["fixture_oracles"]]
    assert fixture_ids == [f"F{i:02d}" for i in range(1, 56)]
    req_ids = [r["id"] for r in oracles["requirement_coverage_matrix"]]
    assert req_ids == [f"REQ-6.4-{i:02d}" for i in range(1, 25)]

    # Every requirement references valid fixture IDs
    fixture_id_set = set(fixture_ids)
    for req in oracles["requirement_coverage_matrix"]:
        assert req["fixture_ids"], req["id"]
        assert set(req["fixture_ids"]).issubset(fixture_id_set), req["id"]

    # Policy pins & numeric bounds match runtime code 1:1
    policy = default_knowledge_policy_config()
    pins = oracles["policy_pins"]
    assert (
        compute_knowledge_policy_fingerprint(policy)
        == pins["knowledge_policy_fingerprint"]
    )
    assert (
        compute_redaction_policy_fingerprint(policy)
        == pins["redaction_policy_fingerprint"]
    )
    assert compute_chunk_policy_fingerprint(policy) == pins["chunk_policy_fingerprint"]
    assert compute_index_config_fingerprint(policy) == pins["index_config_fingerprint"]
    assert policy.embedding.model_id == pins["embedding_model_id"]
    assert policy.embedding.revision == pins["embedding_revision"]
    assert policy.embedding.dimension == pins["embedding_dimension"]
    assert policy.chunking.tokenizer_revision == pins["tokenizer_revision"]
    assert MAX_DOCUMENT_BYTES == pins["max_document_bytes"] == 262_144
    assert MAX_CHUNK_CHARS == pins["max_chunk_chars"] == 4_096
    assert MAX_CHUNK_TOKENS == pins["max_chunk_tokens"] == 512
    assert MAX_CHUNKS_PER_DOCUMENT == pins["max_chunks_per_document"] == 512
    assert MAX_DOCUMENTS_PER_GENERATION == pins["max_documents_per_generation"] == 256
    assert MAX_CHUNKS_PER_GENERATION == pins["max_chunks_per_generation"] == 4_096
    assert MAX_CORPUS_BYTES == pins["max_corpus_bytes"] == 16_777_216
    assert MAX_UINT64 == oracles["uint64_max"] == 18_446_744_073_709_551_615

    # Lease bounds, closed failure codes/reasons, receipt schemas, and transition matrix
    lb = oracles["lease_bounds"]
    assert MIN_LEASE_SECONDS == lb["minimum_seconds"] == 1
    assert DEFAULT_LEASE_SECONDS == lb["default_seconds"] == 300
    assert MAX_LEASE_SECONDS == lb["maximum_seconds"] == 300
    assert MAX_GENERATION_ATTEMPTS == lb["max_attempts"] == 3
    assert MAX_RECOVERY_BATCH == lb["max_recovery_batch"] == 16

    assert [c.value for c in KnowledgeFailureCode] == oracles["closed_failure_codes"]
    assert [r.value for r in GenerationFailureReason] == oracles[
        "closed_failure_reasons"
    ]
    assert [s.value for s in CorpusGenerationState] == oracles["states"]

    rs = oracles["receipt_schemas"]
    assert SOURCE_ELIGIBILITY_RECEIPT_SCHEMA == rs["source_schema"]
    assert SOURCE_ELIGIBILITY_RECEIPT_FIELDS == frozenset(rs["source_fields"])
    assert GENERATION_ELIGIBILITY_RECEIPT_SCHEMA == rs["generation_schema"]
    assert GENERATION_ELIGIBILITY_RECEIPT_FIELDS == frozenset(rs["generation_fields"])
    assert VERIFICATION_RECEIPT_SCHEMA == rs["verification_schema"]
    assert VERIFICATION_RECEIPT_FIELDS == frozenset(rs["verification_fields"])

    actual_matrix = [
        {
            "op": r.op.value,
            "from_state": None if r.from_state is None else r.from_state.value,
            "to_state": r.to_state.value,
            "claim_mode": r.claim_mode,
        }
        for r in GENERATION_TRANSITION_MATRIX
    ]
    assert actual_matrix == oracles["canonical_transition_matrix"]


def test_t1_f04_f05_pinned_unicode_oracle_roundtrip_and_tenant_separation() -> None:
    """F04/F05: Exact deterministic 5-contract projection & tenant-scoped ID separation."""
    oracles = _load_oracles()
    fx = oracles["pinned_unicode_contract_oracle"]
    proj = fx["projections"]
    policy = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(policy)
    red_fp = compute_redaction_policy_fingerprint(policy)
    chk_fp = compute_chunk_policy_fingerprint(policy)
    idx_fp = compute_index_config_fingerprint(policy)

    canonical: str = fx["canonical"]
    canonical_bytes = canonical.encode("utf-8")
    assert len(canonical) == fx["source_codepoints"] == 31
    assert len(canonical_bytes) == fx["source_utf8_bytes"] == 32
    assert len(canonical) != len(
        canonical_bytes
    )  # UTF-8 bytes distinct from codepoints

    tenant_a = UUID(proj["KnowledgeSourceContract"]["tenant_id"])
    tenant_b = UUID("f6400000-0000-4000-8000-000000000002")
    t0 = _parse_utc(proj["KnowledgeSourceContract"]["created_at"])

    # Deterministic re-derivation (run twice to assert determinism)
    for _ in range(2):
        sid = derive_knowledge_source_id(
            tenant_a,
            KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
            proj["KnowledgeSourceContract"]["canonical_source_key"],
        )
        assert str(sid) == proj["KnowledgeSourceContract"]["source_id"]

        csha = compute_content_sha256(canonical_bytes)
        assert csha == proj["KnowledgeDocumentRevisionContract"]["content_sha256"]
        did = derive_document_revision_id(sid, "rev-1", csha, red_fp)
        assert (
            str(did)
            == proj["KnowledgeDocumentRevisionContract"]["document_revision_id"]
        )

        cs, ce = fx["chunk_span"]
        ct = canonical[cs:ce]
        assert ct == proj["KnowledgeChunkContract"]["chunk_text"]
        c_sha = compute_chunk_text_sha256(ct)
        assert c_sha == proj["KnowledgeChunkContract"]["chunk_text_sha256"]
        cid = derive_chunk_id(did, chk_fp, 0, cs, ce, c_sha)
        assert str(cid) == proj["KnowledgeChunkContract"]["chunk_id"]

        epoch = proj["CorpusGenerationContract"]["activation_epoch"]
        assert epoch == MAX_UINT64
        mfp = compute_corpus_manifest_fingerprint(
            tenant_a,
            (did,),
            (cid,),
            policy.embedding.model_id,
            fx["synthetic_artifact_sha256"],
            idx_fp,
        )
        assert mfp == proj["CorpusGenerationContract"]["corpus_manifest_fingerprint"]
        gid = derive_corpus_generation_id(
            tenant_a,
            (did,),
            policy.embedding.model_id,
            fx["synthetic_artifact_sha256"],
            idx_fp,
            epoch,
        )
        assert str(gid) == proj["CorpusGenerationContract"]["corpus_generation_id"]

    # F05: Identical source type & key in Tenant B produces a strictly distinct source_id
    sid_b = derive_knowledge_source_id(
        tenant_b,
        KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
        proj["KnowledgeSourceContract"]["canonical_source_key"],
    )
    assert sid_b != sid

    # Project all 5 ORM models and verify exact parity with frozen D1-R1 oracle projections
    doc_contract = KnowledgeDocumentRevisionContract(
        schema_version="phase6-knowledge-document-revision/1.0",
        document_revision_id=did,
        tenant_id=tenant_a,
        source_id=sid,
        source_revision="rev-1",
        content_sha256=csha,
        redaction_policy_fingerprint=red_fp,
        byte_length=len(canonical_bytes),
        tokenizer_revision=policy.chunking.tokenizer_revision,
        created_at=t0,
    )
    src_rcpt, src_rcpt_sha = _make_source_receipt(
        contract=doc_contract, kp_fp=kp_fp, reviewed_at=t0, available_at=t0
    )
    corp_rcpt, corp_rcpt_sha = build_corpus_eligibility_receipt(
        tenant_id=tenant_a,
        ingestion_job_id=uuid4(),
        eligible_document_revision_ids=(did,),
        source_eligibility_receipt_sha256s=(src_rcpt_sha,),
        manifest_fingerprint=mfp,
        knowledge_policy_fingerprint=kp_fp,
        eligibility_cutoff=t0,
        eligibility_evidence_sha256="e" * 64,
    )
    ver_payload = {
        "schema_version": VERIFICATION_RECEIPT_SCHEMA,
        "tenant_id": str(tenant_a),
        "corpus_generation_id": str(gid),
        "activation_epoch": epoch,
        "claim_token": str(uuid4()),
        "attempt_count": 1,
        "manifest_fingerprint": mfp,
        "knowledge_policy_fingerprint": kp_fp,
        "embedding_model_id": policy.embedding.model_id,
        "embedding_revision": policy.embedding.revision,
        "embedding_artifact_sha256": fx["synthetic_artifact_sha256"],
        "embedding_dimension": policy.embedding.dimension,
        "index_config_fingerprint": idx_fp,
        "verified_chunk_count": 1,
        "verified_chunk_ids_sha256": compute_verified_chunk_ids_sha256((cid,)),
        "verified_at_utc": _fmt_utc_z(t0),
        "verification_evidence_sha256": "c" * 64,
    }
    ver_rcpt = _canonical_json(ver_payload)
    ver_rcpt_sha = _sha256_hex(ver_rcpt)

    src_rec = KBSourceRecord(
        tenant_id=tenant_a,
        source_id=sid,
        schema_version="phase6-knowledge-source/1.0",
        source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE.value,
        canonical_source_key="notes/cafe-a",
        title="Historical observation",
        is_deleted=False,
        deleted_at=None,
        created_at=t0,
        updated_at=t0,
    )
    doc_rec = KBDocumentRevisionRecord(
        tenant_id=tenant_a,
        document_revision_id=did,
        source_id=sid,
        schema_version="phase6-knowledge-document-revision/1.0",
        source_revision="rev-1",
        content_sha256=csha,
        raw_source_sha256=fx["raw_source_sha256"],
        redaction_policy_fingerprint=red_fp,
        knowledge_policy_fingerprint=kp_fp,
        byte_length=len(canonical_bytes),
        sanitized_content_bytes=canonical_bytes,
        tokenizer_revision=policy.chunking.tokenizer_revision,
        created_at=t0,
        reviewed_at=t0,
        available_at=t0,
        resolved_at=None,
        valid_from=None,
        valid_until=None,
        eligibility_receipt_bytes=src_rcpt,
        eligibility_receipt_sha256=src_rcpt_sha,
    )
    chk_rec = KBChunkRecord(
        tenant_id=tenant_a,
        chunk_id=cid,
        document_revision_id=did,
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_policy_fingerprint=chk_fp,
        chunk_index=0,
        char_start=cs,
        char_end=ce,
        section_path="observations",
        token_count=5,
        tokenizer_revision=policy.chunking.tokenizer_revision,
        embedding_revision=policy.embedding.revision,
        chunk_text=ct,
        chunk_text_sha256=c_sha,
    )
    gen_rec = KBCorpusGenerationRecord(
        tenant_id=tenant_a,
        corpus_generation_id=gid,
        ingestion_job_id=uuid4(),
        schema_version="phase6-corpus-generation/1.0",
        activation_epoch=Decimal(epoch),
        state=CorpusGenerationState.ACTIVE.value,
        state_revision=Decimal(2),
        eligible_document_revision_ids=[did],
        eligible_chunk_ids=[cid],
        eligible_chunk_count=1,
        corpus_document_bytes=len(canonical_bytes),
        corpus_chunk_bytes=len(ct.encode("utf-8")),
        knowledge_policy_fingerprint=kp_fp,
        chunk_policy_fingerprint=chk_fp,
        tokenizer_revision=policy.chunking.tokenizer_revision,
        embedding_model_id=policy.embedding.model_id,
        embedding_revision=policy.embedding.revision,
        embedding_artifact_sha256=fx["synthetic_artifact_sha256"],
        embedding_dimension=policy.embedding.dimension,
        index_config_fingerprint=idx_fp,
        corpus_manifest_fingerprint=mfp,
        eligibility_cutoff=t0,
        eligibility_receipt_bytes=corp_rcpt,
        eligibility_receipt_sha256=corp_rcpt_sha,
        created_at=t0,
        updated_at=t0,
        attempt_count=1,
        claim_token=None,
        claimed_by=None,
        claimed_at=None,
        claim_expires_at=None,
        verified_at=t0,
        verified_chunk_count=1,
        verification_receipt_bytes=ver_rcpt,
        verification_receipt_sha256=ver_rcpt_sha,
        activated_at=t0,
        failed_at=None,
        failure_code=None,
    )
    mem_rec = KBGenerationChunkRecord(
        tenant_id=tenant_a,
        corpus_generation_id=gid,
        chunk_id=cid,
        created_at=t0,
        vector_indexed_at=None,
    )

    p_src = project_source_record(src_rec)
    p_doc = project_document_revision_record(doc_rec)
    p_chk = project_chunk_record(chk_rec, document_revision=doc_rec)
    p_gen = project_corpus_generation_record(gen_rec)
    p_cit = reconstruct_citation_from_records(
        source=src_rec,
        document_revision=doc_rec,
        chunk=chk_rec,
        corpus_generation=gen_rec,
        membership=mem_rec,
        excerpt=proj["KnowledgeCitationContract"]["excerpt"],
    )

    assert json.loads(p_src.model_dump_json()) == proj["KnowledgeSourceContract"]
    assert (
        json.loads(p_doc.model_dump_json()) == proj["KnowledgeDocumentRevisionContract"]
    )
    assert json.loads(p_chk.model_dump_json()) == proj["KnowledgeChunkContract"]
    assert json.loads(p_gen.model_dump_json()) == proj["CorpusGenerationContract"]
    assert json.loads(p_cit.model_dump_json()) == proj["KnowledgeCitationContract"]


@pytest.mark.asyncio
async def test_t1_f09_f11_f12_forged_identities_model_construct_and_citation_provenance() -> (
    None
):
    """F09/F11/F12: Reject forged derived UUIDs, model_construct bypasses, off-by-one Unicode, & bad citations."""
    oracles = _load_oracles()
    fx = oracles["pinned_unicode_contract_oracle"]
    proj = fx["projections"]
    policy = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(policy)
    red_fp = compute_redaction_policy_fingerprint(policy)
    chk_fp = compute_chunk_policy_fingerprint(policy)
    repo = KnowledgeMetadataRepository(policy=policy)

    tenant_a = UUID(proj["KnowledgeSourceContract"]["tenant_id"])
    sid = UUID(proj["KnowledgeSourceContract"]["source_id"])
    did = UUID(proj["KnowledgeDocumentRevisionContract"]["document_revision_id"])
    cid = UUID(proj["KnowledgeChunkContract"]["chunk_id"])
    t0 = _parse_utc(proj["KnowledgeSourceContract"]["created_at"])
    canonical = fx["canonical"]
    canonical_bytes = canonical.encode("utf-8")
    csha = proj["KnowledgeDocumentRevisionContract"]["content_sha256"]

    stub_session = _QueuedStubSession([])  # Must fail strictly pre-I/O (0 SQL queries!)

    # F09a: Forged source_id rejects INVALID_CONTRACT pre-I/O
    forged_src = KnowledgeSourceContract.model_construct(
        schema_version="phase6-knowledge-source/1.0",
        source_id=uuid4(),  # Forged!
        tenant_id=tenant_a,
        source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
        canonical_source_key="notes/cafe-a",
        title="Historical observation",
        is_deleted=False,
        deleted_at=None,
        created_at=t0,
        updated_at=t0,
    )
    with pytest.raises(KnowledgeContractValidationError):
        await repo.persist_source(
            stub_session,
            tenant_id=tenant_a,
            request=PersistSourceInput(contract=forged_src),
        )

    # F09b: Forged document_revision_id via model_construct rejects INVALID_CONTRACT pre-I/O
    forged_doc = KnowledgeDocumentRevisionContract.model_construct(
        schema_version="phase6-knowledge-document-revision/1.0",
        document_revision_id=uuid4(),  # Forged!
        tenant_id=tenant_a,
        source_id=sid,
        source_revision="rev-1",
        content_sha256=csha,
        redaction_policy_fingerprint=red_fp,
        byte_length=len(canonical_bytes),
        tokenizer_revision=policy.chunking.tokenizer_revision,
        created_at=t0,
    )
    rcpt, rcpt_sha = _make_source_receipt(
        contract=forged_doc, kp_fp=kp_fp, reviewed_at=t0, available_at=t0
    )
    with pytest.raises(KnowledgeContractValidationError):
        await repo.persist_document_revision(
            stub_session,
            tenant_id=tenant_a,
            request=PersistDocumentRevisionInput(
                contract=forged_doc,
                sanitized_content_bytes=canonical_bytes,
                raw_source_sha256=fx["raw_source_sha256"],
                knowledge_policy_fingerprint=kp_fp,
                reviewed_at=t0,
                available_at=t0,
                eligibility_receipt_bytes=rcpt,
                eligibility_receipt_sha256=rcpt_sha,
            ),
        )

    # F09c: Forged chunk_id via model_construct rejects INVALID_CONTRACT pre-I/O
    forged_chk = KnowledgeChunkContract.model_construct(
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_id=uuid4(),  # Forged!
        tenant_id=tenant_a,
        source_id=sid,
        document_revision_id=did,
        chunk_policy_fingerprint=chk_fp,
        chunk_index=0,
        char_start=18,
        char_end=31,
        section_path="observations",
        token_count=5,
        tokenizer_revision=policy.chunking.tokenizer_revision,
        embedding_revision=policy.embedding.revision,
        chunk_text="Queue stable.",
        chunk_text_sha256=proj["KnowledgeChunkContract"]["chunk_text_sha256"],
    )
    with pytest.raises(KnowledgeContractValidationError):
        await repo.persist_chunk(
            stub_session,
            tenant_id=tenant_a,
            request=PersistChunkInput(contract=forged_chk),
        )

    # F11: Off-by-one Unicode offset (char_start=17 instead of 18 -> " Queue stable" vs "Queue stable.")
    doc_rec = KBDocumentRevisionRecord(
        tenant_id=tenant_a,
        document_revision_id=did,
        source_id=sid,
        schema_version="phase6-knowledge-document-revision/1.0",
        source_revision="rev-1",
        content_sha256=csha,
        raw_source_sha256=fx["raw_source_sha256"],
        redaction_policy_fingerprint=red_fp,
        knowledge_policy_fingerprint=kp_fp,
        byte_length=len(canonical_bytes),
        sanitized_content_bytes=canonical_bytes,
        tokenizer_revision=policy.chunking.tokenizer_revision,
        created_at=t0,
        reviewed_at=t0,
        available_at=t0,
        resolved_at=None,
        valid_from=None,
        valid_until=None,
        eligibility_receipt_bytes=rcpt,
        eligibility_receipt_sha256=rcpt_sha,
    )
    bad_offset_chk = KBChunkRecord(
        tenant_id=tenant_a,
        chunk_id=derive_chunk_id(
            did, chk_fp, 0, 17, 30, compute_chunk_text_sha256("Queue stable.")
        ),
        document_revision_id=did,
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_policy_fingerprint=chk_fp,
        chunk_index=0,
        char_start=17,
        char_end=30,
        section_path="observations",
        token_count=5,
        tokenizer_revision=policy.chunking.tokenizer_revision,
        embedding_revision=policy.embedding.revision,
        chunk_text="Queue stable.",
        chunk_text_sha256=compute_chunk_text_sha256("Queue stable."),
    )
    with pytest.raises(KnowledgeBindingError):
        project_chunk_record(bad_offset_chk, document_revision=doc_rec)

    # F12: Excerpt-only coordinates, wrong chunk hash, and invented excerpt reject KnowledgeBindingError
    valid_chk = KBChunkRecord(
        tenant_id=tenant_a,
        chunk_id=cid,
        document_revision_id=did,
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_policy_fingerprint=chk_fp,
        chunk_index=0,
        char_start=18,
        char_end=31,
        section_path="observations",
        token_count=5,
        tokenizer_revision=policy.chunking.tokenizer_revision,
        embedding_revision=policy.embedding.revision,
        chunk_text="Queue stable.",
        chunk_text_sha256=proj["KnowledgeChunkContract"]["chunk_text_sha256"],
    )
    valid_src = KBSourceRecord(
        tenant_id=tenant_a,
        source_id=sid,
        schema_version="phase6-knowledge-source/1.0",
        source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE.value,
        canonical_source_key="notes/cafe-a",
        title="Historical observation",
        is_deleted=False,
        deleted_at=None,
        created_at=t0,
        updated_at=t0,
    )
    gid = UUID(proj["CorpusGenerationContract"]["corpus_generation_id"])
    mfp = proj["CorpusGenerationContract"]["corpus_manifest_fingerprint"]
    idx_fp = compute_index_config_fingerprint(policy)
    corp_rcpt, corp_sha = build_corpus_eligibility_receipt(
        tenant_id=tenant_a,
        ingestion_job_id=uuid4(),
        eligible_document_revision_ids=(did,),
        source_eligibility_receipt_sha256s=(rcpt_sha,),
        manifest_fingerprint=mfp,
        knowledge_policy_fingerprint=kp_fp,
        eligibility_cutoff=t0,
        eligibility_evidence_sha256="e" * 64,
    )
    ver_bytes = _canonical_json(
        {
            "schema_version": VERIFICATION_RECEIPT_SCHEMA,
            "tenant_id": str(tenant_a),
            "corpus_generation_id": str(gid),
            "activation_epoch": MAX_UINT64,
            "claim_token": str(uuid4()),
            "attempt_count": 1,
            "manifest_fingerprint": mfp,
            "knowledge_policy_fingerprint": kp_fp,
            "embedding_model_id": policy.embedding.model_id,
            "embedding_revision": policy.embedding.revision,
            "embedding_artifact_sha256": SYNTHETIC_ARTIFACT_SHA,
            "embedding_dimension": policy.embedding.dimension,
            "index_config_fingerprint": idx_fp,
            "verified_chunk_count": 1,
            "verified_chunk_ids_sha256": compute_verified_chunk_ids_sha256((cid,)),
            "verified_at_utc": _fmt_utc_z(t0),
            "verification_evidence_sha256": "c" * 64,
        }
    )
    valid_gen = KBCorpusGenerationRecord(
        tenant_id=tenant_a,
        corpus_generation_id=gid,
        ingestion_job_id=uuid4(),
        schema_version="phase6-corpus-generation/1.0",
        activation_epoch=Decimal(MAX_UINT64),
        state=CorpusGenerationState.ACTIVE.value,
        state_revision=Decimal(2),
        eligible_document_revision_ids=[did],
        eligible_chunk_ids=[cid],
        eligible_chunk_count=1,
        corpus_document_bytes=len(canonical_bytes),
        corpus_chunk_bytes=len(b"Queue stable."),
        knowledge_policy_fingerprint=kp_fp,
        chunk_policy_fingerprint=chk_fp,
        tokenizer_revision=policy.chunking.tokenizer_revision,
        embedding_model_id=policy.embedding.model_id,
        embedding_revision=policy.embedding.revision,
        embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
        embedding_dimension=policy.embedding.dimension,
        index_config_fingerprint=idx_fp,
        corpus_manifest_fingerprint=mfp,
        eligibility_cutoff=t0,
        eligibility_receipt_bytes=corp_rcpt,
        eligibility_receipt_sha256=corp_sha,
        created_at=t0,
        updated_at=t0,
        attempt_count=1,
        verified_at=t0,
        verified_chunk_count=1,
        verification_receipt_bytes=ver_bytes,
        verification_receipt_sha256=_sha256_hex(ver_bytes),
        activated_at=t0,
    )
    valid_mem = KBGenerationChunkRecord(
        tenant_id=tenant_a,
        corpus_generation_id=gid,
        chunk_id=cid,
        created_at=t0,
        vector_indexed_at=None,
    )

    # Excerpt-only coordinates [24, 31] instead of enclosing chunk [18, 31] reject KnowledgeBindingError (F12)
    excerpt_only_cit = KnowledgeCitationContract(
        schema_version="phase6-knowledge-citation/1.0",
        tenant_id=tenant_a,
        corpus_generation_id=gid,
        source_id=sid,
        source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
        source_revision="rev-1",
        document_revision_id=did,
        chunk_id=cid,
        content_sha256=csha,
        chunk_text_sha256=proj["KnowledgeChunkContract"]["chunk_text_sha256"],
        char_start=24,
        char_end=31,
        section_path="observations",
        excerpt="stable.",
    )
    with pytest.raises(KnowledgeBindingError):
        verify_citation_binding(
            excerpt_only_cit,
            source=project_source_record(valid_src),
            document_revision=project_document_revision_record(doc_rec),
            chunk=project_chunk_record(valid_chk, document_revision=doc_rec),
            corpus_generation=project_corpus_generation_record(valid_gen),
        )

    # Invented excerpt (<= chunk length so it reaches verify_citation_binding) rejects KnowledgeBindingError
    with pytest.raises(KnowledgeBindingError):
        reconstruct_citation_from_records(
            source=valid_src,
            document_revision=doc_rec,
            chunk=valid_chk,
            corpus_generation=valid_gen,
            membership=valid_mem,
            excerpt="Pool dead.",
        )

    # Tampered chunk_text_sha256 rejects KnowledgeBindingError
    tampered_chk = KBChunkRecord(
        tenant_id=tenant_a,
        chunk_id=cid,
        document_revision_id=did,
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_policy_fingerprint=chk_fp,
        chunk_index=0,
        char_start=18,
        char_end=31,
        section_path="observations",
        token_count=5,
        tokenizer_revision=policy.chunking.tokenizer_revision,
        embedding_revision=policy.embedding.revision,
        chunk_text="Queue stable.",
        chunk_text_sha256="0" * 64,
    )
    with pytest.raises(KnowledgeBindingError):
        reconstruct_citation_from_records(
            source=valid_src,
            document_revision=doc_rec,
            chunk=tampered_chk,
            corpus_generation=valid_gen,
            membership=valid_mem,
            excerpt="stable.",
        )


@pytest.mark.asyncio
async def test_t1_f27_f28_f29_exact_bounds_and_plus_one_policy_overflow_matrix() -> (
    None
):
    """F27/F28/F29: Exact limits pass; every +1 overflow (262145, 4097, 513, 257, 4097, 16777217) rejects."""
    policy = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(policy)
    red_fp = compute_redaction_policy_fingerprint(policy)
    chk_fp = compute_chunk_policy_fingerprint(policy)
    tok_rev = policy.chunking.tokenizer_revision
    emb_rev = policy.embedding.revision
    tenant_a = UUID("11111111-1111-4111-8111-111111111111")
    t0 = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    repo = KnowledgeMetadataRepository(policy=policy)
    svc = KnowledgeMetadataService(
        session_factory=lambda: (_ for _ in ()).throw(AssertionError("no DB expected")),
        policy=policy,
    )

    # --- F29: Exact document/chunk bounds vs +1 overflows (pre-I/O) ---
    sid = derive_knowledge_source_id(
        tenant_a, KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE, "cap/doc"
    )
    doc_262145 = b"a" * (MAX_DOCUMENT_BYTES + 1)
    csha_over = compute_content_sha256(doc_262145)
    did_over = derive_document_revision_id(sid, "rev-over", csha_over, red_fp)
    doc_over_contract = KnowledgeDocumentRevisionContract.model_construct(
        schema_version="phase6-knowledge-document-revision/1.0",
        document_revision_id=did_over,
        tenant_id=tenant_a,
        source_id=sid,
        source_revision="rev-over",
        content_sha256=csha_over,
        redaction_policy_fingerprint=red_fp,
        byte_length=len(doc_262145),
        tokenizer_revision=tok_rev,
        created_at=t0,
    )
    rcpt_over, rcpt_over_sha = _make_source_receipt(
        contract=doc_over_contract, kp_fp=kp_fp, reviewed_at=t0, available_at=t0
    )
    with pytest.raises(KnowledgeContractValidationError):
        await repo.persist_document_revision(
            _QueuedStubSession([]),
            tenant_id=tenant_a,
            request=PersistDocumentRevisionInput(
                contract=doc_over_contract,
                sanitized_content_bytes=doc_262145,
                raw_source_sha256=csha_over,
                knowledge_policy_fingerprint=kp_fp,
                reviewed_at=t0,
                available_at=t0,
                eligibility_receipt_bytes=rcpt_over,
                eligibility_receipt_sha256=rcpt_over_sha,
            ),
        )

    # Exact 4096-char chunk valid contract vs 4097-char & 513-token & chunk_index=512 reject INVALID_CONTRACT
    doc_262144 = b"b" * MAX_DOCUMENT_BYTES
    did_ok = derive_document_revision_id(
        sid, "rev-ok", compute_content_sha256(doc_262144), red_fp
    )
    c4096 = "b" * MAX_CHUNK_CHARS
    ok_chk = KnowledgeChunkContract(
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_id=derive_chunk_id(
            did_ok, chk_fp, 511, 0, MAX_CHUNK_CHARS, compute_chunk_text_sha256(c4096)
        ),
        tenant_id=tenant_a,
        source_id=sid,
        document_revision_id=did_ok,
        chunk_policy_fingerprint=chk_fp,
        chunk_index=511,
        char_start=0,
        char_end=MAX_CHUNK_CHARS,
        section_path=None,
        token_count=MAX_CHUNK_TOKENS,
        tokenizer_revision=tok_rev,
        embedding_revision=emb_rev,
        chunk_text=c4096,
        chunk_text_sha256=compute_chunk_text_sha256(c4096),
    )
    assert ok_chk.token_count == 512 and len(ok_chk.chunk_text) == 4096

    for bad_chk in (
        KnowledgeChunkContract.model_construct(
            **{
                **ok_chk.model_dump(),
                "char_end": MAX_CHUNK_CHARS + 1,
                "chunk_text": "b" * (MAX_CHUNK_CHARS + 1),
                "chunk_text_sha256": compute_chunk_text_sha256(
                    "b" * (MAX_CHUNK_CHARS + 1)
                ),
            }
        ),
        KnowledgeChunkContract.model_construct(
            **{**ok_chk.model_dump(), "token_count": MAX_CHUNK_TOKENS + 1}
        ),
        KnowledgeChunkContract.model_construct(
            **{**ok_chk.model_dump(), "chunk_index": MAX_CHUNKS_PER_DOCUMENT}
        ),
    ):
        with pytest.raises(KnowledgeContractValidationError):
            await repo.persist_chunk(
                _QueuedStubSession([]),
                tenant_id=tenant_a,
                request=PersistChunkInput(contract=bad_chk),
            )

    # --- F27: Invalid manifest UUID arrays (unsorted, duplicate, custom UUID subclass, empty/non-empty mismatch) ---
    u1 = UUID("00000000-0000-4000-8000-000000000001")
    u2 = UUID("00000000-0000-4000-8000-000000000002")
    for bad_docs, bad_chunks in (
        ((u2, u1), (u1,)),
        ((u1, u1), (u1,)),
        ((_CustomUUIDSubclass(str(u1)),), (u1,)),
        ((u1,), ()),
        ((), (u1,)),
    ):
        with pytest.raises(KnowledgeManifestConflictError):
            await svc.stage_generation(
                tenant_id=tenant_a,
                request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    eligible_document_revision_ids=bad_docs,
                    eligible_chunk_ids=bad_chunks,
                    embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                    eligibility_cutoff=t0,
                    eligibility_evidence_sha256="e" * 64,
                    claimed_by="w-f27",
                ),
            )

    # --- F28: 257 docs & 4097 chunks reject pre-I/O MANIFEST_CONFLICT ---
    sorted_257 = tuple(
        sorted((uuid4() for _ in range(MAX_DOCUMENTS_PER_GENERATION + 1)), key=str)
    )
    sorted_4097 = tuple(
        sorted((uuid4() for _ in range(MAX_CHUNKS_PER_GENERATION + 1)), key=str)
    )
    with pytest.raises(KnowledgeManifestConflictError):
        await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=sorted_257,
                eligible_chunk_ids=(u1,),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=t0,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-f28-doc",
            ),
        )
    with pytest.raises(KnowledgeManifestConflictError):
        await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(u1,),
                eligible_chunk_ids=sorted_4097,
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=t0,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-f28-chk",
            ),
        )

    # --- F28: 512/513 chunks per document & 16,777,216 / 16,777,217 combined doc+chunk bytes ---
    def _build_doc_src_pair(
        idx: int, byte_len: int
    ) -> tuple[KBDocumentRevisionRecord, KBSourceRecord, bytes]:
        s_id = derive_knowledge_source_id(
            tenant_a, KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE, f"cap/d{idx}"
        )
        raw_b = b"x" * byte_len
        c_sha = compute_content_sha256(raw_b)
        d_id = derive_document_revision_id(s_id, "rev-1", c_sha, red_fp)
        dc = KnowledgeDocumentRevisionContract(
            schema_version="phase6-knowledge-document-revision/1.0",
            document_revision_id=d_id,
            tenant_id=tenant_a,
            source_id=s_id,
            source_revision="rev-1",
            content_sha256=c_sha,
            redaction_policy_fingerprint=red_fp,
            byte_length=byte_len,
            tokenizer_revision=tok_rev,
            created_at=t0,
        )
        rb, rs = _make_source_receipt(
            contract=dc, kp_fp=kp_fp, reviewed_at=t0, available_at=t0
        )
        dr = KBDocumentRevisionRecord(
            tenant_id=tenant_a,
            document_revision_id=d_id,
            source_id=s_id,
            schema_version="phase6-knowledge-document-revision/1.0",
            source_revision="rev-1",
            content_sha256=c_sha,
            raw_source_sha256=c_sha,
            redaction_policy_fingerprint=red_fp,
            knowledge_policy_fingerprint=kp_fp,
            byte_length=byte_len,
            sanitized_content_bytes=raw_b,
            tokenizer_revision=tok_rev,
            created_at=t0,
            reviewed_at=t0,
            available_at=t0,
            resolved_at=None,
            valid_from=None,
            valid_until=None,
            eligibility_receipt_bytes=rb,
            eligibility_receipt_sha256=rs,
        )
        sr = KBSourceRecord(
            tenant_id=tenant_a,
            source_id=s_id,
            schema_version="phase6-knowledge-source/1.0",
            source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE.value,
            canonical_source_key=f"cap/d{idx}",
            title=f"Doc {idx}",
            is_deleted=False,
            deleted_at=None,
            created_at=t0,
            updated_at=t0,
        )
        return dr, sr, raw_b

    # 512 chunks on 1 doc passes; 513 chunks on 1 doc rejects MANIFEST_CONFLICT
    dr_one, sr_one, _ = _build_doc_src_pair(999, 1024)
    chunks_512 = [
        KBChunkRecord(
            tenant_id=tenant_a,
            chunk_id=derive_chunk_id(
                dr_one.document_revision_id,
                chk_fp,
                i,
                i,
                i + 1,
                compute_chunk_text_sha256("x"),
            ),
            document_revision_id=dr_one.document_revision_id,
            schema_version="phase6-knowledge-chunk/1.0",
            chunk_policy_fingerprint=chk_fp,
            chunk_index=i,
            char_start=i,
            char_end=i + 1,
            section_path=None,
            token_count=1,
            tokenizer_revision=tok_rev,
            embedding_revision=emb_rev,
            chunk_text="x",
            chunk_text_sha256=compute_chunk_text_sha256("x"),
        )
        for i in range(MAX_CHUNKS_PER_DOCUMENT)
    ]
    cids_512 = tuple(sorted((c.chunk_id for c in chunks_512), key=str))
    stub_512 = _QueuedStubSession(
        [
            _StubResult(rows=[(dr_one, sr_one)]),
            type("_R", (), {"scalars": lambda self: _StubScalarsProxy(chunks_512)})(),
        ]
    )
    db_tot, cb_tot, _ = await svc._validate_manifest_against_db(
        stub_512,
        tenant_id=tenant_a,
        eligible_doc_ids=(dr_one.document_revision_id,),
        eligible_chunk_ids=cids_512,
        eligibility_cutoff=t0,
        check_chunk_slices=True,
    )
    assert db_tot == 1024 and cb_tot == 512

    extra_513 = KBChunkRecord(
        tenant_id=tenant_a,
        chunk_id=uuid4(),
        document_revision_id=dr_one.document_revision_id,
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_policy_fingerprint=chk_fp,
        chunk_index=512,
        char_start=512,
        char_end=513,
        section_path=None,
        token_count=1,
        tokenizer_revision=tok_rev,
        embedding_revision=emb_rev,
        chunk_text="x",
        chunk_text_sha256=compute_chunk_text_sha256("x"),
    )
    chunks_513 = [*chunks_512, extra_513]
    cids_513 = tuple(sorted((c.chunk_id for c in chunks_513), key=str))
    stub_513 = _QueuedStubSession(
        [
            _StubResult(rows=[(dr_one, sr_one)]),
            type("_R", (), {"scalars": lambda self: _StubScalarsProxy(chunks_513)})(),
        ]
    )
    with pytest.raises(KnowledgeManifestConflictError):
        await svc._validate_manifest_against_db(
            stub_513,
            tenant_id=tenant_a,
            eligible_doc_ids=(dr_one.document_revision_id,),
            eligible_chunk_ids=cids_513,
            eligibility_cutoff=t0,
            check_chunk_slices=False,
        )

    # Combined 16 MiB exact cap: 64 docs * 262,143 bytes + 64 chunks * 1 byte = 16,777,216 (PASS)
    # Adding +1 byte (one 2-byte chunk) = 16,777,217 -> MANIFEST_CONFLICT!
    doc_src_64 = [_build_doc_src_pair(i, 262_143) for i in range(64)]
    doc_ids_64 = tuple(
        sorted((d.document_revision_id for d, _, _ in doc_src_64), key=str)
    )
    chunks_exact = [
        KBChunkRecord(
            tenant_id=tenant_a,
            chunk_id=derive_chunk_id(
                d.document_revision_id, chk_fp, 0, 0, 1, compute_chunk_text_sha256("x")
            ),
            document_revision_id=d.document_revision_id,
            schema_version="phase6-knowledge-chunk/1.0",
            chunk_policy_fingerprint=chk_fp,
            chunk_index=0,
            char_start=0,
            char_end=1,
            section_path=None,
            token_count=1,
            tokenizer_revision=tok_rev,
            embedding_revision=emb_rev,
            chunk_text="x",
            chunk_text_sha256=compute_chunk_text_sha256("x"),
        )
        for d, _, _ in doc_src_64
    ]
    cids_exact = tuple(sorted((c.chunk_id for c in chunks_exact), key=str))
    stub_exact = _QueuedStubSession(
        [
            _StubResult(rows=[(d, s) for d, s, _ in doc_src_64]),
            type("_R", (), {"scalars": lambda self: _StubScalarsProxy(chunks_exact)})(),
        ]
    )
    d_bytes, c_bytes, _ = await svc._validate_manifest_against_db(
        stub_exact,
        tenant_id=tenant_a,
        eligible_doc_ids=doc_ids_64,
        eligible_chunk_ids=cids_exact,
        eligibility_cutoff=t0,
        check_chunk_slices=False,
    )
    assert d_bytes + c_bytes == MAX_CORPUS_BYTES == 16_777_216

    # +1 byte overflow (16,777,217)
    chunks_plus1 = list(chunks_exact)
    first_doc_id = doc_src_64[0][0].document_revision_id
    chunks_plus1[0] = KBChunkRecord(
        tenant_id=tenant_a,
        chunk_id=derive_chunk_id(
            first_doc_id, chk_fp, 0, 0, 2, compute_chunk_text_sha256("xx")
        ),
        document_revision_id=first_doc_id,
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_policy_fingerprint=chk_fp,
        chunk_index=0,
        char_start=0,
        char_end=2,
        section_path=None,
        token_count=1,
        tokenizer_revision=tok_rev,
        embedding_revision=emb_rev,
        chunk_text="xx",
        chunk_text_sha256=compute_chunk_text_sha256("xx"),
    )
    cids_plus1 = tuple(sorted((c.chunk_id for c in chunks_plus1), key=str))
    stub_plus1 = _QueuedStubSession(
        [
            _StubResult(rows=[(d, s) for d, s, _ in doc_src_64]),
            type("_R", (), {"scalars": lambda self: _StubScalarsProxy(chunks_plus1)})(),
        ]
    )
    with pytest.raises(KnowledgeManifestConflictError):
        await svc._validate_manifest_against_db(
            stub_plus1,
            tenant_id=tenant_a,
            eligible_doc_ids=doc_ids_64,
            eligible_chunk_ids=cids_plus1,
            eligibility_cutoff=t0,
            check_chunk_slices=False,
        )


@pytest.mark.asyncio
async def test_t1_f30_f53_uint64_max_epoch_and_revision_exhaustion_and_terminal_transitions() -> (
    None
):
    """F30/F53: UINT64_MAX epoch & state_revision exhaustion, bool/fractional rejection, terminal immutability."""
    policy = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(policy)
    chk_fp = compute_chunk_policy_fingerprint(policy)
    idx_fp = compute_index_config_fingerprint(policy)
    tenant_a = UUID("11111111-1111-4111-8111-111111111111")
    t0 = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    mfp = compute_corpus_manifest_fingerprint(
        tenant_a, (), (), policy.embedding.model_id, SYNTHETIC_ARTIFACT_SHA, idx_fp
    )
    gid_max = derive_corpus_generation_id(
        tenant_a,
        (),
        policy.embedding.model_id,
        SYNTHETIC_ARTIFACT_SHA,
        idx_fp,
        MAX_UINT64,
    )

    # F30a: Bool, fractional, and MAX_UINT64+1 epochs reject on CorpusGenerationContract
    for bad_epoch in (True, False, 1.5, 0, -1, MAX_UINT64 + 1):
        with pytest.raises(Exception):
            CorpusGenerationContract(
                schema_version="phase6-corpus-generation/1.0",
                corpus_generation_id=gid_max,
                tenant_id=tenant_a,
                activation_epoch=bad_epoch,  # type: ignore[arg-type]
                state=CorpusGenerationState.STAGING,
                eligible_document_revision_ids=(),
                eligible_chunk_count=0,
                embedding_model_id=policy.embedding.model_id,
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                embedding_dimension=policy.embedding.dimension,
                index_config_fingerprint=idx_fp,
                corpus_manifest_fingerprint=mfp,
                created_at=t0,
                activated_at=None,
            )

    def _preamble(tid: UUID) -> list[Any]:
        return [
            _StubResult(scalar="read committed"),  # SHOW transaction_isolation
            _StubResult(
                first_row=(False, False, False, False, False, False)
            ),  # pg_roles
            _StubResult(scalar=None),  # existing tenant guc
            _StubResult(scalar=str(tid)),  # set_config
            _StubResult(scalar=str(tid)),  # readback
            _StubResult(scalar=None),  # pg_advisory_xact_lock
        ]

    # F30b: stage_generation at MAX_UINT64 rejects EPOCH_EXHAUSTED
    stub_epoch = _QueuedStubSession(
        [
            *_preamble(tenant_a),
            _StubResult(scalar=None),  # existing job lookup
            _StubResult(scalar=t0),  # capture_db_clock
            _StubResult(scalar=Decimal(MAX_UINT64)),  # MAX(activation_epoch)
        ]
    )
    svc_epoch = KnowledgeMetadataService(lambda: stub_epoch, policy=policy)
    with pytest.raises(KnowledgeLifecycleError) as exc_ep:
        await svc_epoch.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(),
                eligible_chunk_ids=(),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=t0,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-max",
            ),
        )
    assert exc_ep.value.code == KnowledgeFailureCode.EPOCH_EXHAUSTED

    # F53: state_revision == MAX_UINT64 rejects REVISION_EXHAUSTED across transitions
    tok = uuid4()
    job_id = uuid4()
    corp_rcpt, corp_sha = build_corpus_eligibility_receipt(
        tenant_id=tenant_a,
        ingestion_job_id=job_id,
        eligible_document_revision_ids=(),
        source_eligibility_receipt_sha256s=(),
        manifest_fingerprint=mfp,
        knowledge_policy_fingerprint=kp_fp,
        eligibility_cutoff=t0,
        eligibility_evidence_sha256="e" * 64,
    )
    ver_bytes = _canonical_json(
        {
            "schema_version": VERIFICATION_RECEIPT_SCHEMA,
            "tenant_id": str(tenant_a),
            "corpus_generation_id": str(gid_max),
            "activation_epoch": MAX_UINT64,
            "claim_token": str(tok),
            "attempt_count": 1,
            "manifest_fingerprint": mfp,
            "knowledge_policy_fingerprint": kp_fp,
            "embedding_model_id": policy.embedding.model_id,
            "embedding_revision": policy.embedding.revision,
            "embedding_artifact_sha256": SYNTHETIC_ARTIFACT_SHA,
            "embedding_dimension": policy.embedding.dimension,
            "index_config_fingerprint": idx_fp,
            "verified_chunk_count": 0,
            "verified_chunk_ids_sha256": compute_verified_chunk_ids_sha256(()),
            "verified_at_utc": _fmt_utc_z(t0),
            "verification_evidence_sha256": "c" * 64,
        }
    )

    def _make_row(
        state: CorpusGenerationState, rev: int, *, with_claim: bool, with_proof: bool
    ) -> KBCorpusGenerationRecord:
        return KBCorpusGenerationRecord(
            tenant_id=tenant_a,
            corpus_generation_id=gid_max,
            ingestion_job_id=job_id,
            schema_version="phase6-corpus-generation/1.0",
            activation_epoch=Decimal(MAX_UINT64),
            state=state.value,
            state_revision=Decimal(rev),
            eligible_document_revision_ids=[],
            eligible_chunk_ids=[],
            eligible_chunk_count=0,
            corpus_document_bytes=0,
            corpus_chunk_bytes=0,
            knowledge_policy_fingerprint=kp_fp,
            chunk_policy_fingerprint=chk_fp,
            tokenizer_revision=policy.chunking.tokenizer_revision,
            embedding_model_id=policy.embedding.model_id,
            embedding_revision=policy.embedding.revision,
            embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
            embedding_dimension=policy.embedding.dimension,
            index_config_fingerprint=idx_fp,
            corpus_manifest_fingerprint=mfp,
            eligibility_cutoff=t0,
            eligibility_receipt_bytes=corp_rcpt,
            eligibility_receipt_sha256=corp_sha,
            created_at=t0,
            updated_at=t0,
            attempt_count=1,
            claim_token=tok if with_claim else None,
            claimed_by="w1" if with_claim else None,
            claimed_at=t0 if with_claim else None,
            claim_expires_at=(t0 + timedelta(seconds=60)) if with_claim else None,
            verified_at=t0 if with_proof else None,
            verified_chunk_count=0 if with_proof else None,
            verification_receipt_bytes=ver_bytes if with_proof else None,
            verification_receipt_sha256=_sha256_hex(ver_bytes) if with_proof else None,
            activated_at=t0
            if state
            in (
                CorpusGenerationState.ACTIVE,
                CorpusGenerationState.SUPERSEDED,
                CorpusGenerationState.RETIRED,
            )
            else None,
            failed_at=t0 if state == CorpusGenerationState.FAILED else None,
            failure_code=GenerationFailureReason.INDEX_WORK_FAILED.value
            if state == CorpusGenerationState.FAILED
            else None,
        )

    # 1. record_verification_proof at MAX_UINT64 -> REVISION_EXHAUSTED
    stub_v = _QueuedStubSession(
        [
            *_preamble(tenant_a),
            _StubResult(
                scalar=_make_row(
                    CorpusGenerationState.STAGING,
                    MAX_UINT64,
                    with_claim=True,
                    with_proof=False,
                )
            ),
            _StubResult(scalar=t0),
        ]
    )
    with pytest.raises(KnowledgeLifecycleError) as exc_rv:
        await KnowledgeMetadataService(
            lambda: stub_v, policy=policy
        ).record_verification_proof(
            tenant_id=tenant_a,
            request=VerifyGenerationInput(
                corpus_generation_id=gid_max,
                expected_claim_token=tok,
                expected_state_revision=MAX_UINT64,
                proof=GenerationVerificationProof(
                    receipt_bytes=ver_bytes,
                    receipt_sha256=_sha256_hex(ver_bytes),
                    verified_at=t0,
                    verified_chunk_count=0,
                ),
            ),
        )
    assert exc_rv.value.code == KnowledgeFailureCode.REVISION_EXHAUSTED

    # 2. activate_generation at MAX_UINT64 -> REVISION_EXHAUSTED
    stub_a = _QueuedStubSession(
        [
            *_preamble(tenant_a),
            _StubResult(
                scalar=_make_row(
                    CorpusGenerationState.VERIFYING,
                    MAX_UINT64,
                    with_claim=True,
                    with_proof=True,
                )
            ),
            _StubResult(scalar=t0),
        ]
    )
    with pytest.raises(KnowledgeLifecycleError) as exc_ra:
        await KnowledgeMetadataService(
            lambda: stub_a, policy=policy
        ).activate_generation(
            tenant_id=tenant_a,
            request=ActivateGenerationInput(
                corpus_generation_id=gid_max,
                expected_claim_token=tok,
                expected_state_revision=MAX_UINT64,
            ),
        )
    assert exc_ra.value.code == KnowledgeFailureCode.REVISION_EXHAUSTED

    # 3. fail_generation at MAX_UINT64 -> REVISION_EXHAUSTED
    stub_f = _QueuedStubSession(
        [
            *_preamble(tenant_a),
            _StubResult(
                scalar=_make_row(
                    CorpusGenerationState.STAGING,
                    MAX_UINT64,
                    with_claim=True,
                    with_proof=False,
                )
            ),
            _StubResult(scalar=t0),
        ]
    )
    with pytest.raises(KnowledgeLifecycleError) as exc_rf:
        await KnowledgeMetadataService(lambda: stub_f, policy=policy).fail_generation(
            tenant_id=tenant_a,
            request=FailGenerationInput(
                corpus_generation_id=gid_max,
                expected_claim_token=tok,
                expected_state_revision=MAX_UINT64,
                failure_code=GenerationFailureReason.CANCELLED,
            ),
        )
    assert exc_rf.value.code == KnowledgeFailureCode.REVISION_EXHAUSTED

    # 4. retire_generation at MAX_UINT64 -> REVISION_EXHAUSTED
    stub_r = _QueuedStubSession(
        [
            *_preamble(tenant_a),
            _StubResult(
                scalar=_make_row(
                    CorpusGenerationState.ACTIVE,
                    MAX_UINT64,
                    with_claim=False,
                    with_proof=True,
                )
            ),
            _StubResult(scalar=t0),
        ]
    )
    with pytest.raises(KnowledgeLifecycleError) as exc_rr:
        await KnowledgeMetadataService(lambda: stub_r, policy=policy).retire_generation(
            tenant_id=tenant_a,
            request=RetireGenerationInput(
                corpus_generation_id=gid_max, expected_state_revision=MAX_UINT64
            ),
        )
    assert exc_rr.value.code == KnowledgeFailureCode.REVISION_EXHAUSTED

    # 5. Terminal states (FAILED, RETIRED) reject retire_generation with INVALID_TRANSITION
    for term_state in (CorpusGenerationState.FAILED, CorpusGenerationState.RETIRED):
        stub_term = _QueuedStubSession(
            [
                *_preamble(tenant_a),
                _StubResult(
                    scalar=_make_row(
                        term_state,
                        2,
                        with_claim=False,
                        with_proof=(term_state == CorpusGenerationState.RETIRED),
                    )
                ),
                _StubResult(scalar=t0),
            ]
        )
        with pytest.raises(KnowledgeLifecycleError) as exc_t:
            await KnowledgeMetadataService(
                lambda: stub_term, policy=policy
            ).retire_generation(
                tenant_id=tenant_a,
                request=RetireGenerationInput(
                    corpus_generation_id=gid_max, expected_state_revision=2
                ),
            )
        assert exc_t.value.code == KnowledgeFailureCode.INVALID_TRANSITION


@pytest.mark.asyncio
async def test_t1_f33_f45_adversarial_receipt_mutations_and_truth_canaries() -> None:
    """F33/F45: All 17 verification receipt mutations, corpus/source receipt mutations, canaries & split PEM."""
    policy = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(policy)
    red_fp = compute_redaction_policy_fingerprint(policy)
    chk_fp = compute_chunk_policy_fingerprint(policy)
    idx_fp = compute_index_config_fingerprint(policy)
    tenant_a = UUID("11111111-1111-4111-8111-111111111111")
    t0 = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    exp = t0 + timedelta(seconds=60)
    db_now = t0 + timedelta(seconds=5)
    gid = uuid4()
    tok = uuid4()
    c1 = UUID("00000000-0000-4000-8000-000000000001")
    mfp = "b" * 64

    base_ver: dict[str, Any] = {
        "schema_version": VERIFICATION_RECEIPT_SCHEMA,
        "tenant_id": str(tenant_a),
        "corpus_generation_id": str(gid),
        "activation_epoch": 1,
        "claim_token": str(tok),
        "attempt_count": 1,
        "manifest_fingerprint": mfp,
        "knowledge_policy_fingerprint": kp_fp,
        "embedding_model_id": policy.embedding.model_id,
        "embedding_revision": policy.embedding.revision,
        "embedding_artifact_sha256": SYNTHETIC_ARTIFACT_SHA,
        "embedding_dimension": policy.embedding.dimension,
        "index_config_fingerprint": idx_fp,
        "verified_chunk_count": 1,
        "verified_chunk_ids_sha256": compute_verified_chunk_ids_sha256((c1,)),
        "verified_at_utc": _fmt_utc_z(db_now),
        "verification_evidence_sha256": "1" * 64,
    }

    # F33: Mutate EVERY SINGLE ONE of the 17 fields individually -> UNVERIFIED_GENERATION
    single_field_mutations: list[tuple[str, Any]] = [
        ("schema_version", "phase6-kb-verification-receipt/9.9"),
        ("tenant_id", str(uuid4())),
        ("corpus_generation_id", str(uuid4())),
        ("activation_epoch", 2),
        ("claim_token", str(uuid4())),
        ("attempt_count", 2),
        ("manifest_fingerprint", "0" * 64),
        ("knowledge_policy_fingerprint", "0" * 64),
        ("embedding_model_id", "wrong/model"),
        ("embedding_revision", "0" * 40),
        ("embedding_artifact_sha256", "0" * 64),
        ("embedding_dimension", 512),
        ("index_config_fingerprint", "0" * 64),
        ("verified_chunk_count", 0),
        ("verified_chunk_ids_sha256", "0" * 64),
        ("verified_at_utc", _fmt_utc_z(t0)),
        ("verification_evidence_sha256", "not-hex"),
    ]
    assert len(single_field_mutations) == 17
    for field, bad_val in single_field_mutations:
        mut = dict(base_ver)
        mut[field] = bad_val
        raw = _canonical_json(mut)
        with pytest.raises(KnowledgeLifecycleError) as exc:
            validate_verification_receipt(
                receipt_bytes=raw,
                receipt_sha256=_sha256_hex(raw),
                verified_at=db_now,
                verified_chunk_count=1,
                tenant_id=tenant_a,
                corpus_generation_id=gid,
                activation_epoch=1,
                claim_token=tok,
                attempt_count=1,
                manifest_fingerprint=mfp,
                knowledge_policy_fingerprint=kp_fp,
                embedding_model_id=policy.embedding.model_id,
                embedding_revision=policy.embedding.revision,
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                embedding_dimension=policy.embedding.dimension,
                index_config_fingerprint=idx_fp,
                eligible_chunk_ids=(c1,),
                claimed_at=t0,
                claim_expires_at=exp,
                db_now=db_now,
            )
        assert exc.value.code == KnowledgeFailureCode.UNVERIFIED_GENERATION, field

    # Non-canonical whitespace & timestamp window violations -> UNVERIFIED_GENERATION
    pretty_raw = json.dumps(base_ver, sort_keys=True, indent=2).encode("utf-8")
    with pytest.raises(KnowledgeLifecycleError) as exc_nc:
        validate_verification_receipt(
            receipt_bytes=pretty_raw,
            receipt_sha256=_sha256_hex(pretty_raw),
            verified_at=db_now,
            verified_chunk_count=1,
            tenant_id=tenant_a,
            corpus_generation_id=gid,
            activation_epoch=1,
            claim_token=tok,
            attempt_count=1,
            manifest_fingerprint=mfp,
            knowledge_policy_fingerprint=kp_fp,
            embedding_model_id=policy.embedding.model_id,
            embedding_revision=policy.embedding.revision,
            embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
            embedding_dimension=policy.embedding.dimension,
            index_config_fingerprint=idx_fp,
            eligible_chunk_ids=(c1,),
            claimed_at=t0,
            claim_expires_at=exp,
            db_now=db_now,
        )
    assert exc_nc.value.code == KnowledgeFailureCode.UNVERIFIED_GENERATION

    # Corpus eligibility receipt: empty {} & all 9 single-field mutations reject PROVENANCE_INVALID
    job_c = uuid4()
    src_sha_c = "f" * 64
    corp_raw, corp_sha = build_corpus_eligibility_receipt(
        tenant_id=tenant_a,
        ingestion_job_id=job_c,
        eligible_document_revision_ids=(c1,),
        source_eligibility_receipt_sha256s=(src_sha_c,),
        manifest_fingerprint=mfp,
        knowledge_policy_fingerprint=kp_fp,
        eligibility_cutoff=t0,
        eligibility_evidence_sha256="e" * 64,
    )
    validate_corpus_eligibility_receipt(
        receipt_bytes=corp_raw,
        receipt_sha256=corp_sha,
        tenant_id=tenant_a,
        ingestion_job_id=job_c,
        eligible_document_revision_ids=(c1,),
        source_eligibility_receipt_sha256s=(src_sha_c,),
        manifest_fingerprint=mfp,
        knowledge_policy_fingerprint=kp_fp,
        eligibility_cutoff=t0,
    )
    base_corp = json.loads(corp_raw.decode("utf-8"))
    for corp_field, bad_cval in (
        ("schema_version", "phase6-kb-corpus-eligibility/9.9"),
        ("tenant_id", str(uuid4())),
        ("ingestion_job_id", str(uuid4())),
        ("eligible_document_revision_ids", []),
        ("source_eligibility_receipt_sha256s", ["0" * 64]),
        ("manifest_fingerprint", "0" * 64),
        ("knowledge_policy_fingerprint", "0" * 64),
        ("eligibility_cutoff_utc", _fmt_utc_z(t0 + timedelta(seconds=1))),
        ("eligibility_evidence_sha256", "not-hex"),
    ):
        mut_c = dict(base_corp)
        mut_c[corp_field] = bad_cval
        mut_c_raw = _canonical_json(mut_c)
        with pytest.raises(KnowledgeProvenanceError):
            validate_corpus_eligibility_receipt(
                receipt_bytes=mut_c_raw,
                receipt_sha256=_sha256_hex(mut_c_raw),
                tenant_id=tenant_a,
                ingestion_job_id=job_c,
                eligible_document_revision_ids=(c1,),
                source_eligibility_receipt_sha256s=(src_sha_c,),
                manifest_fingerprint=mfp,
                knowledge_policy_fingerprint=kp_fp,
                eligibility_cutoff=t0,
            )

    # Source eligibility receipt with non-TIER_2 authority rejects PROVENANCE_INVALID
    sid = derive_knowledge_source_id(
        tenant_a, KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE, "auth/test"
    )
    doc_bytes = b"Safe runbook text."
    csha = compute_content_sha256(doc_bytes)
    did = derive_document_revision_id(sid, "rev-1", csha, red_fp)
    doc_c = KnowledgeDocumentRevisionContract(
        schema_version="phase6-knowledge-document-revision/1.0",
        document_revision_id=did,
        tenant_id=tenant_a,
        source_id=sid,
        source_revision="rev-1",
        content_sha256=csha,
        redaction_policy_fingerprint=red_fp,
        byte_length=len(doc_bytes),
        tokenizer_revision=policy.chunking.tokenizer_revision,
        created_at=t0,
    )
    bad_auth_raw, bad_auth_sha = _make_source_receipt(
        contract=doc_c,
        kp_fp=kp_fp,
        reviewed_at=t0,
        available_at=t0,
        authority="TIER_1_LIVE_TELEMETRY",
    )
    with pytest.raises(KnowledgeProvenanceError):
        validate_source_eligibility_receipt(
            receipt_bytes=bad_auth_raw,
            receipt_sha256=bad_auth_sha,
            contract=doc_c,
            knowledge_policy_fingerprint=kp_fp,
            reviewed_at=t0,
            available_at=t0,
            resolved_at=None,
            valid_from=None,
            valid_until=None,
        )

    # F45: Truth canary in title/doc/section_path & split private-key marker reject pre-I/O INVALID_CONTRACT
    repo = KnowledgeMetadataRepository(policy=policy)
    canary_token = CANARY_LITERALS[0]
    canary_src = KnowledgeSourceContract(
        schema_version="phase6-knowledge-source/1.0",
        source_id=sid,
        tenant_id=tenant_a,
        source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
        canonical_source_key="auth/test",
        title=f"Leak {canary_token}",
        is_deleted=False,
        deleted_at=None,
        created_at=t0,
        updated_at=t0,
    )
    with pytest.raises(KnowledgeContractValidationError):
        await repo.persist_source(
            _QueuedStubSession([]),
            tenant_id=tenant_a,
            request=PersistSourceInput(contract=canary_src),
        )

    # Dynamically construct split PEM private-key marker so static scanners see zero literal secrets
    pem_marker = (
        "-----" + "BEGIN " + "PRIVATE " + "KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF"
    )
    pem_bytes = pem_marker.encode("utf-8")
    pem_csha = compute_content_sha256(pem_bytes)
    pem_did = derive_document_revision_id(sid, "rev-pem", pem_csha, red_fp)
    pem_doc = KnowledgeDocumentRevisionContract(
        schema_version="phase6-knowledge-document-revision/1.0",
        document_revision_id=pem_did,
        tenant_id=tenant_a,
        source_id=sid,
        source_revision="rev-pem",
        content_sha256=pem_csha,
        redaction_policy_fingerprint=red_fp,
        byte_length=len(pem_bytes),
        tokenizer_revision=policy.chunking.tokenizer_revision,
        created_at=t0,
    )
    pem_rcpt, pem_rcpt_sha = _make_source_receipt(
        contract=pem_doc, kp_fp=kp_fp, reviewed_at=t0, available_at=t0
    )
    with pytest.raises(KnowledgeContractValidationError):
        await repo.persist_document_revision(
            _QueuedStubSession([]),
            tenant_id=tenant_a,
            request=PersistDocumentRevisionInput(
                contract=pem_doc,
                sanitized_content_bytes=pem_bytes,
                raw_source_sha256=pem_csha,
                knowledge_policy_fingerprint=kp_fp,
                reviewed_at=t0,
                available_at=t0,
                eligibility_receipt_bytes=pem_rcpt,
                eligibility_receipt_sha256=pem_rcpt_sha,
            ),
        )

    # Canary smuggled in chunk.section_path rejects INVALID_CONTRACT pre-I/O
    chk_text = "Safe runbook text."
    chk_canary = KnowledgeChunkContract(
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_id=derive_chunk_id(
            did, chk_fp, 0, 0, len(chk_text), compute_chunk_text_sha256(chk_text)
        ),
        tenant_id=tenant_a,
        source_id=sid,
        document_revision_id=did,
        chunk_policy_fingerprint=chk_fp,
        chunk_index=0,
        char_start=0,
        char_end=len(chk_text),
        section_path=f"hidden/{canary_token}",
        token_count=3,
        tokenizer_revision=policy.chunking.tokenizer_revision,
        embedding_revision=policy.embedding.revision,
        chunk_text=chk_text,
        chunk_text_sha256=compute_chunk_text_sha256(chk_text),
    )
    with pytest.raises(KnowledgeContractValidationError):
        await repo.persist_chunk(
            _QueuedStubSession([]),
            tenant_id=tenant_a,
            request=PersistChunkInput(contract=chk_canary),
        )


@pytest.mark.asyncio
async def test_t1_f18_f50_transaction_role_guards_and_boundary_non_activation() -> None:
    """F18/F50: Transaction/isolation/role flags enforced; zero Milvus/LLM/API activation in Phase 6.4."""
    oracles = _load_oracles()

    # F18a: Inactive transaction -> TRANSACTION_REQUIRED
    with pytest.raises(KnowledgeTransactionError) as exc_tx:
        await verify_caller_transaction_and_runtime_role(
            _QueuedStubSession([], in_tx=False)
        )
    assert exc_tx.value.code == KnowledgeFailureCode.TRANSACTION_REQUIRED

    # F18b: REPEATABLE READ -> ISOLATION_REJECTED
    with pytest.raises(KnowledgeTransactionError) as exc_iso:
        await verify_caller_transaction_and_runtime_role(
            _QueuedStubSession([_StubResult(scalar="repeatable read")], in_tx=True)
        )
    assert exc_iso.value.code == KnowledgeFailureCode.ISOLATION_REJECTED

    # F18c: Each of the 6 forbidden role flags individually rejected with RUNTIME_ROLE_REJECTED
    for bit in range(6):
        flags = tuple(i == bit for i in range(6))
        with pytest.raises(KnowledgeRuntimeRoleError):
            await verify_caller_transaction_and_runtime_role(
                _QueuedStubSession(
                    [
                        _StubResult(scalar="read committed"),
                        _StubResult(first_row=flags),
                    ],
                    in_tx=True,
                )
            )

    # F50: AST check across all 3 Phase 6.4 production persistence modules
    forbidden = tuple(oracles["forbidden_production_imports"])
    for rel_mod in (
        "app/models/knowledge.py",
        "app/knowledge/repository.py",
        "app/knowledge/service.py",
    ):
        tree = ast.parse((BACKEND_DIR / rel_mod).read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        for bad in forbidden:
            assert not any(m == bad or m.startswith(bad + ".") for m in imported), (
                rel_mod,
                bad,
            )

    # F50: Service without injected GenerationVerificationPort cannot verify or invent readiness
    svc_no_port = KnowledgeMetadataService(
        lambda: (_ for _ in ()).throw(AssertionError("no DB expected")),
        verification_port=None,
    )
    with pytest.raises(KnowledgeLifecycleError) as exc_np:
        await svc_no_port.verify_and_record_generation(
            tenant_id=UUID("11111111-1111-4111-8111-111111111111"),
            corpus_generation_id=uuid4(),
            expected_claim_token=uuid4(),
            expected_state_revision=0,
        )
    assert exc_np.value.code == KnowledgeFailureCode.UNVERIFIED_GENERATION


# ============================================================================
# PART B — LIVE POSTGRESQL 16.15 ADVERSARIAL QUALIFICATION MATRIX
# ============================================================================


def _resolve_admin_dsn() -> str:
    env_dsn = os.environ.get("M1_POSTGRES_ADMIN_DSN")
    if env_dsn:
        return env_dsn.replace("postgresql+asyncpg://", "postgresql://")
    env_file = BACKEND_DIR / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("DATABASE_URL="):
                raw = line.split("=", 1)[1].strip().strip('"').strip("'")
                return raw.replace("postgresql+asyncpg://", "postgresql://")
    return "postgresql://postgres:postgres@localhost:5432/postgres"


def _make_dsn(
    base: str,
    db: str,
    *,
    alembic: bool = False,
    username: str | None = None,
    password: str | None = None,
) -> str:
    parsed = urlsplit(base)
    user = username if username is not None else unquote(parsed.username or "")
    pwd = password if password is not None else unquote(parsed.password or "")
    auth = f"{quote(user, safe='')}:{quote(pwd, safe='')}"
    host = parsed.hostname or "localhost"
    return urlunsplit(
        (
            "postgresql+asyncpg" if alembic else "postgresql",
            f"{auth}@{host}:{parsed.port or 5432}",
            f"/{db}",
            parsed.query,
            "",
        )
    )


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


class _QualificationVerificationPort:
    """Test-only metadata qualification verifier (no live Milvus or vector readiness claim)."""

    def __init__(self, clock_fn: Any) -> None:
        self._clock = clock_fn
        self.calls = 0

    async def verify_generation(
        self, req: GenerationVerificationRequest
    ) -> GenerationVerificationProof:
        self.calls += 1
        now = await self._clock()
        ver_at = max(req.claimed_at, now)
        if ver_at >= req.claim_expires_at:
            ver_at = req.claimed_at
        payload = {
            "schema_version": VERIFICATION_RECEIPT_SCHEMA,
            "tenant_id": str(req.tenant_id),
            "corpus_generation_id": str(req.corpus_generation_id),
            "activation_epoch": req.activation_epoch,
            "claim_token": str(req.claim_token),
            "attempt_count": req.attempt_count,
            "manifest_fingerprint": req.manifest_fingerprint,
            "knowledge_policy_fingerprint": req.knowledge_policy_fingerprint,
            "embedding_model_id": req.embedding_model_id,
            "embedding_revision": req.embedding_revision,
            "embedding_artifact_sha256": req.embedding_artifact_sha256,
            "embedding_dimension": req.embedding_dimension,
            "index_config_fingerprint": req.index_config_fingerprint,
            "verified_chunk_count": req.eligible_chunk_count,
            "verified_chunk_ids_sha256": compute_verified_chunk_ids_sha256(
                req.eligible_chunk_ids
            ),
            "verified_at_utc": _fmt_utc_z(ver_at),
            "verification_evidence_sha256": "c" * 64,
        }
        raw = _canonical_json(payload)
        return GenerationVerificationProof(
            receipt_bytes=raw,
            receipt_sha256=_sha256_hex(raw),
            verified_at=ver_at,
            verified_chunk_count=req.eligible_chunk_count,
        )


async def _wait_pg_clock(engine: Any, target: datetime) -> None:
    for _ in range(120):
        async with engine.connect() as conn:
            now = (
                await conn.execute(text("SELECT pg_catalog.clock_timestamp()"))
            ).scalar_one()
        if now.astimezone(timezone.utc) >= target:
            return
        await asyncio.sleep(0.05)
    raise AssertionError("PG clock did not reach target")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_t1_live_pg16_adversarial_qualification_matrix() -> None:
    """Live PG16 end-to-end adversarial qualification across all 7 T1 required pillars."""
    base_dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_t1_qual_{suffix}"
    role_name = f"aegisops_t1_rt_{suffix}"
    role_pwd = secrets.token_urlsafe(18)

    maint = await asyncpg.connect(base_dsn, timeout=10)
    admin: asyncpg.Connection | None = None
    engine = None
    try:
        await maint.execute(f"CREATE DATABASE {_ident(db_name)} TEMPLATE template0")
        await maint.execute(
            f"CREATE ROLE {_ident(role_name)} LOGIN PASSWORD '{role_pwd}' "
            "NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
        )
        await maint.execute(
            f"GRANT CONNECT ON DATABASE {_ident(db_name)} TO {_ident(role_name)}"
        )

        env = os.environ.copy()
        env["DATABASE_URL"] = _make_dsn(base_dsn, db_name, alembic=True)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = await asyncio.to_thread(
            subprocess.run,
            [sys.executable, "-B", "-m", "alembic", "upgrade", "head"],
            cwd=BACKEND_DIR,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr

        admin = await asyncpg.connect(_make_dsn(base_dsn, db_name), timeout=10)
        r = _ident(role_name)
        await admin.execute(f"GRANT USAGE ON SCHEMA public TO {r}")
        await admin.execute(f"GRANT SELECT ON public.tenants TO {r}")
        await admin.execute(
            f"GRANT SELECT, INSERT ON public.kb_sources, public.kb_document_revisions, "
            f"public.kb_chunks, public.kb_corpus_generations, public.kb_generation_chunks TO {r}"
        )
        await admin.execute(
            f"GRANT UPDATE (is_deleted, deleted_at, updated_at) ON public.kb_sources TO {r}"
        )
        await admin.execute(
            f"GRANT UPDATE (state, state_revision, attempt_count, claim_token, claimed_by, "
            f"claimed_at, claim_expires_at, verified_at, verified_chunk_count, "
            f"verification_receipt_bytes, verification_receipt_sha256, activated_at, "
            f"failed_at, failure_code, updated_at) ON public.kb_corpus_generations TO {r}"
        )
        await admin.execute(
            f"GRANT EXECUTE ON FUNCTION public.guard_kb_source_change(), "
            f"public.guard_kb_document_revision_change(), public.guard_kb_chunk_change(), "
            f"public.guard_kb_generation_change(), public.guard_kb_generation_chunk_change(), "
            f"public.guard_kb_supersession_commit() TO {r}"
        )
        now = datetime.now(timezone.utc)
        plan_id = await admin.fetchval("SELECT id FROM public.plans LIMIT 1")
        assert plan_id is not None
        tenant_a = UUID("f6400000-0000-4000-8000-000000000001")
        tenant_b = UUID("f6400000-0000-4000-8000-000000000002")
        for tid, slug in ((tenant_a, f"t1a-{suffix}"), (tenant_b, f"t1b-{suffix}")):
            await admin.execute(
                "INSERT INTO public.tenants (id, name, slug, plan_id, created_at, updated_at) "
                "VALUES ($1, $2, $3, $4, $5, $5)",
                tid,
                slug,
                slug,
                plan_id,
                now,
            )

        engine = create_async_engine(
            _make_dsn(
                base_dsn, db_name, alembic=True, username=role_name, password=role_pwd
            ),
            future=True,
        )

        async def db_now() -> datetime:
            async with engine.connect() as c:
                return (
                    (await c.execute(text("SELECT pg_catalog.clock_timestamp()")))
                    .scalar_one()
                    .astimezone(timezone.utc)
                )

        port = _QualificationVerificationPort(db_now)
        repo = KnowledgeMetadataRepository()
        svc = KnowledgeMetadataService(
            lambda: AsyncSession(engine, expire_on_commit=False),
            repository=repo,
            verification_port=port,
        )
        policy = svc.policy
        kp_fp = compute_knowledge_policy_fingerprint(policy)
        red_fp = compute_redaction_policy_fingerprint(policy)
        chk_fp = compute_chunk_policy_fingerprint(policy)
        idx_fp = compute_index_config_fingerprint(policy)
        tok_rev = policy.chunking.tokenizer_revision
        emb_rev = policy.embedding.revision

        # ------------------------------------------------------------------
        # 1. PILLAR 1: Canonical identity & exact replay (F04, F05, F06, F24, F25, F26)
        # ------------------------------------------------------------------
        t0 = (await db_now()) - timedelta(minutes=10)
        oracles = _load_oracles()
        fx = oracles["pinned_unicode_contract_oracle"]
        canon = fx["canonical"]
        canon_bytes = canon.encode("utf-8")
        csha = compute_content_sha256(canon_bytes)
        sid_a = derive_knowledge_source_id(
            tenant_a, KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE, "notes/cafe-a"
        )
        did_a = derive_document_revision_id(sid_a, "rev-1", csha, red_fp)
        ct_a = canon[18:31]
        c_sha_a = compute_chunk_text_sha256(ct_a)
        cid_a = derive_chunk_id(did_a, chk_fp, 0, 18, 31, c_sha_a)

        src_a_c = KnowledgeSourceContract(
            schema_version="phase6-knowledge-source/1.0",
            source_id=sid_a,
            tenant_id=tenant_a,
            source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
            canonical_source_key="notes/cafe-a",
            title="Historical observation",
            is_deleted=False,
            deleted_at=None,
            created_at=t0,
            updated_at=t0,
        )
        doc_a_c = KnowledgeDocumentRevisionContract(
            schema_version="phase6-knowledge-document-revision/1.0",
            document_revision_id=did_a,
            tenant_id=tenant_a,
            source_id=sid_a,
            source_revision="rev-1",
            content_sha256=csha,
            redaction_policy_fingerprint=red_fp,
            byte_length=len(canon_bytes),
            tokenizer_revision=tok_rev,
            created_at=t0,
        )
        rcpt_a, rcpt_a_sha = _make_source_receipt(
            contract=doc_a_c, kp_fp=kp_fp, reviewed_at=t0, available_at=t0
        )
        doc_a_in = PersistDocumentRevisionInput(
            contract=doc_a_c,
            sanitized_content_bytes=canon_bytes,
            raw_source_sha256=fx["raw_source_sha256"],
            knowledge_policy_fingerprint=kp_fp,
            reviewed_at=t0,
            available_at=t0,
            eligibility_receipt_bytes=rcpt_a,
            eligibility_receipt_sha256=rcpt_a_sha,
        )
        chk_a_c = KnowledgeChunkContract(
            schema_version="phase6-knowledge-chunk/1.0",
            chunk_id=cid_a,
            tenant_id=tenant_a,
            source_id=sid_a,
            document_revision_id=did_a,
            chunk_policy_fingerprint=chk_fp,
            chunk_index=0,
            char_start=18,
            char_end=31,
            section_path="observations",
            token_count=5,
            tokenizer_revision=tok_rev,
            embedding_revision=emb_rev,
            chunk_text=ct_a,
            chunk_text_sha256=c_sha_a,
        )

        assert (
            await svc.admit_source(
                tenant_id=tenant_a, request=PersistSourceInput(contract=src_a_c)
            )
        ).disposition == PersistDisposition.CREATED
        assert (
            await svc.admit_source(
                tenant_id=tenant_a, request=PersistSourceInput(contract=src_a_c)
            )
        ).disposition == PersistDisposition.REPLAYED
        assert (
            await svc.admit_document_revision(tenant_id=tenant_a, request=doc_a_in)
        ).disposition == PersistDisposition.CREATED
        assert (
            await svc.admit_document_revision(tenant_id=tenant_a, request=doc_a_in)
        ).disposition == PersistDisposition.REPLAYED
        assert (
            await svc.admit_chunk(
                tenant_id=tenant_a, request=PersistChunkInput(contract=chk_a_c)
            )
        ).disposition == PersistDisposition.CREATED
        assert (
            await svc.admit_chunk(
                tenant_id=tenant_a, request=PersistChunkInput(contract=chk_a_c)
            )
        ).disposition == PersistDisposition.REPLAYED

        # ------------------------------------------------------------------
        # 2. PILLAR 2: Conflicting content & forged provenance (F07, F08, F10, F45)
        # ------------------------------------------------------------------
        # F07: Same (source_id, rev-1) with different content -> IDENTITY_CONFLICT
        alt_bytes = b"Caf\xc3\xa9 observation. Queue degraded."
        alt_csha = compute_content_sha256(alt_bytes)
        alt_did = derive_document_revision_id(sid_a, "rev-1", alt_csha, red_fp)
        alt_doc_c = KnowledgeDocumentRevisionContract(
            schema_version="phase6-knowledge-document-revision/1.0",
            document_revision_id=alt_did,
            tenant_id=tenant_a,
            source_id=sid_a,
            source_revision="rev-1",
            content_sha256=alt_csha,
            redaction_policy_fingerprint=red_fp,
            byte_length=len(alt_bytes),
            tokenizer_revision=tok_rev,
            created_at=t0,
        )
        alt_rcpt, alt_rcpt_sha = _make_source_receipt(
            contract=alt_doc_c, kp_fp=kp_fp, reviewed_at=t0, available_at=t0
        )
        with pytest.raises(KnowledgeIdentityConflictError):
            await svc.admit_document_revision(
                tenant_id=tenant_a,
                request=PersistDocumentRevisionInput(
                    contract=alt_doc_c,
                    sanitized_content_bytes=alt_bytes,
                    raw_source_sha256=alt_csha,
                    knowledge_policy_fingerprint=kp_fp,
                    reviewed_at=t0,
                    available_at=t0,
                    eligibility_receipt_bytes=alt_rcpt,
                    eligibility_receipt_sha256=alt_rcpt_sha,
                ),
            )

        # F08: Same content hash but changed raw_source_sha256, receipt evidence, or created_at -> IDENTITY_CONFLICT
        with pytest.raises(KnowledgeIdentityConflictError):
            await svc.admit_document_revision(
                tenant_id=tenant_a,
                request=replace(doc_a_in, raw_source_sha256="9" * 64),
            )
        rcpt_a2, rcpt_a2_sha = _make_source_receipt(
            contract=doc_a_c,
            kp_fp=kp_fp,
            reviewed_at=t0,
            available_at=t0,
            evidence_sha="d" * 64,
        )
        with pytest.raises(KnowledgeIdentityConflictError):
            await svc.admit_document_revision(
                tenant_id=tenant_a,
                request=replace(
                    doc_a_in,
                    eligibility_receipt_bytes=rcpt_a2,
                    eligibility_receipt_sha256=rcpt_a2_sha,
                ),
            )
        t0_shifted = t0 + timedelta(seconds=1)
        doc_a_shifted = doc_a_c.model_copy(update={"created_at": t0_shifted})
        rs_sh, rs_sh_sha = _make_source_receipt(
            contract=doc_a_shifted,
            kp_fp=kp_fp,
            reviewed_at=t0_shifted,
            available_at=t0_shifted,
        )
        with pytest.raises(KnowledgeIdentityConflictError):
            await svc.admit_document_revision(
                tenant_id=tenant_a,
                request=PersistDocumentRevisionInput(
                    contract=doc_a_shifted,
                    sanitized_content_bytes=canon_bytes,
                    raw_source_sha256=fx["raw_source_sha256"],
                    knowledge_policy_fingerprint=kp_fp,
                    reviewed_at=t0_shifted,
                    available_at=t0_shifted,
                    eligibility_receipt_bytes=rs_sh,
                    eligibility_receipt_sha256=rs_sh_sha,
                ),
            )

        # F10: Same chunk natural key (doc, policy, chunk_index=0) with different valid span -> IDENTITY_CONFLICT
        alt_ct = canon[0:17]
        alt_c_sha = compute_chunk_text_sha256(alt_ct)
        alt_chk_c = KnowledgeChunkContract(
            schema_version="phase6-knowledge-chunk/1.0",
            chunk_id=derive_chunk_id(did_a, chk_fp, 0, 0, 17, alt_c_sha),
            tenant_id=tenant_a,
            source_id=sid_a,
            document_revision_id=did_a,
            chunk_policy_fingerprint=chk_fp,
            chunk_index=0,
            char_start=0,
            char_end=17,
            section_path="intro",
            token_count=3,
            tokenizer_revision=tok_rev,
            embedding_revision=emb_rev,
            chunk_text=alt_ct,
            chunk_text_sha256=alt_c_sha,
        )
        with pytest.raises(KnowledgeIdentityConflictError):
            await svc.admit_chunk(
                tenant_id=tenant_a, request=PersistChunkInput(contract=alt_chk_c)
            )

        # F45: Temporal eligibility violations — future cutoff, available_at > cutoff, expired runbook, >365d review age
        with pytest.raises(KnowledgeProvenanceError):
            await svc.stage_generation(
                tenant_id=tenant_a,
                request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    eligible_document_revision_ids=(did_a,),
                    eligible_chunk_ids=(cid_a,),
                    embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                    eligibility_cutoff=(await db_now()) + timedelta(hours=1),
                    eligibility_evidence_sha256="e" * 64,
                    claimed_by="w-f45-fut",
                ),
            )
        with pytest.raises(KnowledgeProvenanceError):
            await svc.stage_generation(
                tenant_id=tenant_a,
                request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    eligible_document_revision_ids=(did_a,),
                    eligible_chunk_ids=(cid_a,),
                    embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                    eligibility_cutoff=t0 - timedelta(seconds=1),
                    eligibility_evidence_sha256="e" * 64,
                    claimed_by="w-f45-pre",
                ),
            )

        # Reviewed runbook > 365 days old at cutoff rejects PROVENANCE_INVALID
        old_t = t0 - timedelta(days=MAX_RUNBOOK_REVIEW_AGE_DAYS + 5)
        sid_rb = derive_knowledge_source_id(
            tenant_a, KnowledgeSourceType.REVIEWED_RUNBOOK, "rb/stale-review"
        )
        did_rb = derive_document_revision_id(sid_rb, "rev-1", csha, red_fp)
        cid_rb = derive_chunk_id(did_rb, chk_fp, 0, 18, 31, c_sha_a)
        await svc.admit_source(
            tenant_id=tenant_a,
            request=PersistSourceInput(
                contract=KnowledgeSourceContract(
                    schema_version="phase6-knowledge-source/1.0",
                    source_id=sid_rb,
                    tenant_id=tenant_a,
                    source_type=KnowledgeSourceType.REVIEWED_RUNBOOK,
                    canonical_source_key="rb/stale-review",
                    title="Stale Runbook",
                    is_deleted=False,
                    deleted_at=None,
                    created_at=old_t,
                    updated_at=old_t,
                )
            ),
        )
        rb_doc_c = KnowledgeDocumentRevisionContract(
            schema_version="phase6-knowledge-document-revision/1.0",
            document_revision_id=did_rb,
            tenant_id=tenant_a,
            source_id=sid_rb,
            source_revision="rev-1",
            content_sha256=csha,
            redaction_policy_fingerprint=red_fp,
            byte_length=len(canon_bytes),
            tokenizer_revision=tok_rev,
            created_at=old_t,
        )
        rb_vf, rb_vu = old_t, t0 + timedelta(days=30)
        rb_rcpt, rb_rcpt_sha = _make_source_receipt(
            contract=rb_doc_c,
            kp_fp=kp_fp,
            reviewed_at=old_t,
            available_at=old_t,
            valid_from=rb_vf,
            valid_until=rb_vu,
        )
        await svc.admit_document_revision(
            tenant_id=tenant_a,
            request=PersistDocumentRevisionInput(
                contract=rb_doc_c,
                sanitized_content_bytes=canon_bytes,
                raw_source_sha256=fx["raw_source_sha256"],
                knowledge_policy_fingerprint=kp_fp,
                reviewed_at=old_t,
                available_at=old_t,
                valid_from=rb_vf,
                valid_until=rb_vu,
                eligibility_receipt_bytes=rb_rcpt,
                eligibility_receipt_sha256=rb_rcpt_sha,
            ),
        )
        await svc.admit_chunk(
            tenant_id=tenant_a,
            request=PersistChunkInput(
                contract=KnowledgeChunkContract(
                    schema_version="phase6-knowledge-chunk/1.0",
                    chunk_id=cid_rb,
                    tenant_id=tenant_a,
                    source_id=sid_rb,
                    document_revision_id=did_rb,
                    chunk_policy_fingerprint=chk_fp,
                    chunk_index=0,
                    char_start=18,
                    char_end=31,
                    section_path="observations",
                    token_count=5,
                    tokenizer_revision=tok_rev,
                    embedding_revision=emb_rev,
                    chunk_text=ct_a,
                    chunk_text_sha256=c_sha_a,
                )
            ),
        )
        with pytest.raises(KnowledgeProvenanceError):
            await svc.stage_generation(
                tenant_id=tenant_a,
                request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    eligible_document_revision_ids=(did_rb,),
                    eligible_chunk_ids=(cid_rb,),
                    embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                    eligibility_cutoff=await db_now(),
                    eligibility_evidence_sha256="e" * 64,
                    claimed_by="w-f45-age",
                ),
            )

        # ------------------------------------------------------------------
        # 3. PILLAR 3: Cross-tenant references & isolation (F13, F15, F19, F27, F55)
        # ------------------------------------------------------------------
        # F13: Tenant B cannot read Tenant A's source; rebinding tenant context in same tx raises TENANT_MISMATCH
        assert await svc.get_source(tenant_id=tenant_b, source_id=sid_a) is None
        async with AsyncSession(engine, expire_on_commit=False) as s_iso:
            async with s_iso.begin():
                await bind_tenant_context(s_iso, tenant_a)
                with pytest.raises(KnowledgeTenantError) as exc_tm:
                    await bind_tenant_context(s_iso, tenant_b)
                assert exc_tm.value.code == KnowledgeFailureCode.TENANT_MISMATCH

        # F19: Unbound transaction sees 0 KB rows under FORCE RLS
        async with AsyncSession(engine, expire_on_commit=False) as s_unb:
            async with s_unb.begin():
                cnt_unb = (
                    await s_unb.execute(text("SELECT count(*) FROM public.kb_sources"))
                ).scalar_one()
                assert cnt_unb == 0

        # F15/F27: Tenant B staging Tenant A's doc/chunk rejects MANIFEST_CONFLICT
        with pytest.raises(KnowledgeManifestConflictError):
            await svc.stage_generation(
                tenant_id=tenant_b,
                request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    eligible_document_revision_ids=(did_a,),
                    eligible_chunk_ids=(cid_a,),
                    embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                    eligibility_cutoff=await db_now(),
                    eligibility_evidence_sha256="e" * 64,
                    claimed_by="w-xtenant",
                ),
            )

        # F44/F55: Tenant B independently stages & activates epoch 1 (coherent empty ACTIVE corpus)
        st_b1 = await svc.stage_generation(
            tenant_id=tenant_b,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(),
                eligible_chunk_ids=(),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=await db_now(),
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-tb1",
            ),
        )
        assert (
            st_b1.generation.contract.activation_epoch == 1
            and st_b1.generation.claim_token is not None
        )
        vb1 = await svc.verify_and_record_generation(
            tenant_id=tenant_b,
            corpus_generation_id=st_b1.generation.contract.corpus_generation_id,
            expected_claim_token=st_b1.generation.claim_token,
            expected_state_revision=0,
        )
        ab1 = await svc.activate_generation(
            tenant_id=tenant_b,
            request=ActivateGenerationInput(
                corpus_generation_id=st_b1.generation.contract.corpus_generation_id,
                expected_claim_token=st_b1.generation.claim_token,
                expected_state_revision=vb1.generation.state_revision,
            ),
        )
        assert ab1.activated.contract.state == CorpusGenerationState.ACTIVE

        # ------------------------------------------------------------------
        # 4. PILLARS 4 & 5: Invalid lifecycle transitions, stale claims, epochs (F24-F26, F33-F41, F43, F54)
        # ------------------------------------------------------------------
        # F54: Direct genesis ACTIVE insert blocked by DB guard 55000
        with pytest.raises(asyncpg.exceptions.ObjectNotInPrerequisiteStateError):
            async with admin.transaction():
                await admin.execute(
                    "SELECT pg_catalog.set_config('app.current_tenant_id', $1, true)",
                    str(tenant_a),
                )
                await admin.execute(
                    "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('aegisops:phase6:kb:tenant/v1'), pg_catalog.hashtext($1))",
                    str(tenant_a),
                )
                mfp_empty = compute_corpus_manifest_fingerprint(
                    tenant_a,
                    (),
                    (),
                    policy.embedding.model_id,
                    SYNTHETIC_ARTIFACT_SHA,
                    idx_fp,
                )
                gid_bad = derive_corpus_generation_id(
                    tenant_a,
                    (),
                    policy.embedding.model_id,
                    SYNTHETIC_ARTIFACT_SHA,
                    idx_fp,
                    1,
                )
                now_g = await db_now()
                er_b, er_s = build_corpus_eligibility_receipt(
                    tenant_id=tenant_a,
                    ingestion_job_id=uuid4(),
                    eligible_document_revision_ids=(),
                    source_eligibility_receipt_sha256s=(),
                    manifest_fingerprint=mfp_empty,
                    knowledge_policy_fingerprint=kp_fp,
                    eligibility_cutoff=now_g,
                    eligibility_evidence_sha256="e" * 64,
                )
                await admin.execute(
                    """
                    INSERT INTO public.kb_corpus_generations (
                        tenant_id, corpus_generation_id, ingestion_job_id, schema_version,
                        activation_epoch, state, state_revision,
                        eligible_document_revision_ids, eligible_chunk_ids, eligible_chunk_count,
                        corpus_document_bytes, corpus_chunk_bytes,
                        knowledge_policy_fingerprint, chunk_policy_fingerprint, tokenizer_revision,
                        embedding_model_id, embedding_revision, embedding_artifact_sha256,
                        embedding_dimension, index_config_fingerprint, corpus_manifest_fingerprint,
                        eligibility_cutoff, eligibility_receipt_bytes, eligibility_receipt_sha256,
                        created_at, updated_at, attempt_count, activated_at
                    ) VALUES (
                        $1,$2,$3,'phase6-corpus-generation/1.0',
                        1,'ACTIVE',0,
                        ARRAY[]::uuid[],ARRAY[]::uuid[],0,
                        0,0,
                        $4,$5,$6,
                        $7,$8,$9,
                        $10,$11,$12,
                        $13,$14,$15,
                        $13,$13,1,$13
                    )
                    """,
                    tenant_a,
                    gid_bad,
                    uuid4(),
                    kp_fp,
                    chk_fp,
                    tok_rev,
                    policy.embedding.model_id,
                    emb_rev,
                    SYNTHETIC_ARTIFACT_SHA,
                    policy.embedding.dimension,
                    idx_fp,
                    mfp_empty,
                    now_g,
                    er_b,
                    er_s,
                )

        # Stage epoch 1 on Tenant A (F24), verify & activate (F32), reject bridge insert after VERIFYING (F43)
        cutoff = await db_now()
        job1 = uuid4()
        st_a1 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=job1,
                eligible_document_revision_ids=(did_a,),
                eligible_chunk_ids=(cid_a,),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-a1",
                lease_seconds=60,
            ),
        )
        assert st_a1.generation.claim_token is not None
        assert (
            await svc.get_active_generation(tenant_id=tenant_a) is None
        )  # F31: invisible!
        # F25: Replay exact job
        assert (
            await svc.stage_generation(
                tenant_id=tenant_a,
                request=StageGenerationInput(
                    ingestion_job_id=job1,
                    eligible_document_revision_ids=(did_a,),
                    eligible_chunk_ids=(cid_a,),
                    embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                    eligibility_cutoff=cutoff,
                    eligibility_evidence_sha256="e" * 64,
                    claimed_by="w-a1",
                    lease_seconds=60,
                ),
            )
        ).disposition == PersistDisposition.REPLAYED

        va1 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st_a1.generation.contract.corpus_generation_id,
            expected_claim_token=st_a1.generation.claim_token,
            expected_state_revision=0,
        )

        # F43: Attempting to insert membership bridge after VERIFYING rejects INVALID_TRANSITION
        async with AsyncSession(engine, expire_on_commit=False) as s_f43:
            async with s_f43.begin():
                with pytest.raises(KnowledgeLifecycleError) as exc_f43:
                    await repo.persist_generation_chunk(
                        s_f43,
                        tenant_id=tenant_a,
                        request=StageGenerationChunkInput(
                            corpus_generation_id=st_a1.generation.contract.corpus_generation_id,
                            chunk_id=cid_a,
                            expected_claim_token=st_a1.generation.claim_token,
                            expected_state_revision=va1.generation.state_revision,
                            created_at=await db_now(),
                        ),
                    )
                assert exc_f43.value.code == KnowledgeFailureCode.INVALID_TRANSITION

        aa1 = await svc.activate_generation(
            tenant_id=tenant_a,
            request=ActivateGenerationInput(
                corpus_generation_id=st_a1.generation.contract.corpus_generation_id,
                expected_claim_token=st_a1.generation.claim_token,
                expected_state_revision=va1.generation.state_revision,
            ),
        )
        assert aa1.activated.contract.activation_epoch == 1

        # F12 (service-level): invented excerpt raises PROVENANCE_INVALID with native KnowledgeBindingError cause
        with pytest.raises(KnowledgeProvenanceError) as exc_f12:
            await svc.reconstruct_active_citation(
                tenant_id=tenant_a,
                corpus_generation_id=aa1.activated.contract.corpus_generation_id,
                chunk_id=cid_a,
                excerpt="Pool dead.",
            )
        assert isinstance(exc_f12.value.__cause__, KnowledgeBindingError)

        # F26 + F34-F37: Controlled 1-second lease expiry -> reclaim STAGING -> reclaim VERIFYING -> exhaust
        st_exp = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(did_a,),
                eligible_chunk_ids=(cid_a,),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-e1",
                lease_seconds=1,
            ),
        )
        assert st_exp.generation.contract.activation_epoch == 2
        assert (
            st_exp.generation.claim_token is not None
            and st_exp.generation.claim_expires_at is not None
        )
        await _wait_pg_clock(engine, st_exp.generation.claim_expires_at)
        with pytest.raises(KnowledgeClaimLostError):
            await svc.verify_and_record_generation(
                tenant_id=tenant_a,
                corpus_generation_id=st_exp.generation.contract.corpus_generation_id,
                expected_claim_token=st_exp.generation.claim_token,
                expected_state_revision=0,
            )
        rec_a2 = await svc.recover_expired_generations(
            tenant_id=tenant_a,
            request=RecoverGenerationsInput(claimed_by="w-e2", lease_seconds=1),
        )
        assert rec_a2.entries[0].op == GenerationTransitionOp.RECLAIM_STAGING
        g2 = rec_a2.entries[0].generation
        assert g2.claim_token is not None
        v_g2 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=g2.contract.corpus_generation_id,
            expected_claim_token=g2.claim_token,
            expected_state_revision=g2.state_revision,
        )
        assert v_g2.generation.claim_expires_at is not None
        await _wait_pg_clock(engine, v_g2.generation.claim_expires_at)
        rec_a3 = await svc.recover_expired_generations(
            tenant_id=tenant_a,
            request=RecoverGenerationsInput(claimed_by="w-e3", lease_seconds=1),
        )
        assert rec_a3.entries[0].op == GenerationTransitionOp.RECLAIM_VERIFYING
        assert rec_a3.entries[0].generation.verified_at is None
        assert rec_a3.entries[0].generation.claim_expires_at is not None
        await _wait_pg_clock(engine, rec_a3.entries[0].generation.claim_expires_at)
        rec_exh = await svc.recover_expired_generations(
            tenant_id=tenant_a,
            request=RecoverGenerationsInput(claimed_by="w-reap", lease_seconds=1),
        )
        assert rec_exh.entries[0].op == GenerationTransitionOp.EXHAUST_EXPIRED
        assert (
            rec_exh.entries[0].generation.contract.state == CorpusGenerationState.FAILED
        )

        # F40 + F41: Epoch 3 & 4 race, retire epoch 4, verify epoch 3 (if unactivated) or new epoch 5 vs retired high-water
        st3 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(did_a,),
                eligible_chunk_ids=(cid_a,),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-3",
                lease_seconds=60,
            ),
        )
        st4 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(did_a,),
                eligible_chunk_ids=(cid_a,),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-4",
                lease_seconds=60,
            ),
        )
        assert (
            st3.generation.claim_token is not None
            and st4.generation.claim_token is not None
        )
        v3 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st3.generation.contract.corpus_generation_id,
            expected_claim_token=st3.generation.claim_token,
            expected_state_revision=0,
        )
        v4 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st4.generation.contract.corpus_generation_id,
            expected_claim_token=st4.generation.claim_token,
            expected_state_revision=0,
        )
        act4 = await svc.activate_generation(
            tenant_id=tenant_a,
            request=ActivateGenerationInput(
                corpus_generation_id=st4.generation.contract.corpus_generation_id,
                expected_claim_token=st4.generation.claim_token,
                expected_state_revision=v4.generation.state_revision,
            ),
        )
        # F39: Stale owner of superseded epoch 1 retrying with its cleared token gets CLAIM_LOST
        with pytest.raises(KnowledgeClaimLostError):
            await svc.activate_generation(
                tenant_id=tenant_a,
                request=ActivateGenerationInput(
                    corpus_generation_id=aa1.activated.contract.corpus_generation_id,
                    expected_claim_token=st_a1.generation.claim_token,
                    expected_state_revision=va1.generation.state_revision,
                ),
            )
        # F38: Explicit FAIL_LIVE on a failed candidate preserves active epoch 4 intact
        st_f38 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(did_a,),
                eligible_chunk_ids=(cid_a,),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-f38",
            ),
        )
        assert st_f38.generation.claim_token is not None
        fl_38 = await svc.fail_generation(
            tenant_id=tenant_a,
            request=FailGenerationInput(
                corpus_generation_id=st_f38.generation.contract.corpus_generation_id,
                expected_claim_token=st_f38.generation.claim_token,
                expected_state_revision=0,
                failure_code=GenerationFailureReason.INDEX_WORK_FAILED,
            ),
        )
        assert fl_38.generation.contract.state == CorpusGenerationState.FAILED
        still_4 = await svc.get_active_generation(tenant_id=tenant_a)
        assert still_4 is not None and still_4.contract.activation_epoch == 4

        await svc.retire_generation(
            tenant_id=tenant_a,
            request=RetireGenerationInput(
                corpus_generation_id=act4.activated.contract.corpus_generation_id,
                expected_state_revision=act4.activated.state_revision,
            ),
        )
        # F41: Retired epoch 4 preserves high-water=4 -> epoch 3 rejected STALE_GENERATION
        with pytest.raises(KnowledgeLifecycleError) as exc_hw:
            await svc.activate_generation(
                tenant_id=tenant_a,
                request=ActivateGenerationInput(
                    corpus_generation_id=st3.generation.contract.corpus_generation_id,
                    expected_claim_token=st3.generation.claim_token,
                    expected_state_revision=v3.generation.state_revision,
                ),
            )
        assert exc_hw.value.code == KnowledgeFailureCode.STALE_GENERATION

        # ------------------------------------------------------------------
        # 5. PILLARS 6 & 7: Partial membership, tx rollback (F47, F42), & soft-delete (F20, F21, F46)
        # ------------------------------------------------------------------
        # F47: Uncommitted source invisible to second session; rollback leaves zero rows
        sid_uncom = derive_knowledge_source_id(
            tenant_a,
            KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
            "notes/uncommitted",
        )
        async with AsyncSession(engine, expire_on_commit=False) as s_writer:
            tx = await s_writer.begin()
            await repo.persist_source(
                s_writer,
                tenant_id=tenant_a,
                request=PersistSourceInput(
                    contract=KnowledgeSourceContract(
                        schema_version="phase6-knowledge-source/1.0",
                        source_id=sid_uncom,
                        tenant_id=tenant_a,
                        source_type=KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
                        canonical_source_key="notes/uncommitted",
                        title="Uncommitted Note",
                        is_deleted=False,
                        deleted_at=None,
                        created_at=t0,
                        updated_at=t0,
                    )
                ),
            )
            # Second session sees NO uncommitted row (zero dirty read!)
            assert await svc.get_source(tenant_id=tenant_a, source_id=sid_uncom) is None
            await tx.rollback()
        assert await svc.get_source(tenant_id=tenant_a, source_id=sid_uncom) is None

        # F31: Direct STAGING generation with incomplete membership bridge (0 of 1 chunks) rejects MANIFEST_CONFLICT
        ep_f31 = await admin.fetchval(
            "SELECT COALESCE(MAX(activation_epoch), 0) + 1 FROM public.kb_corpus_generations WHERE tenant_id = $1",
            tenant_a,
        )
        gid_f31 = derive_corpus_generation_id(
            tenant_a,
            (did_a,),
            policy.embedding.model_id,
            SYNTHETIC_ARTIFACT_SHA,
            idx_fp,
            int(ep_f31),
        )
        mfp_a = compute_corpus_manifest_fingerprint(
            tenant_a,
            (did_a,),
            (cid_a,),
            policy.embedding.model_id,
            SYNTHETIC_ARTIFACT_SHA,
            idx_fp,
        )
        tok_f31 = uuid4()
        now_f31 = await db_now()
        job_f31 = uuid4()
        er_f31, er_f31_sha = build_corpus_eligibility_receipt(
            tenant_id=tenant_a,
            ingestion_job_id=job_f31,
            eligible_document_revision_ids=(did_a,),
            source_eligibility_receipt_sha256s=(rcpt_a_sha,),
            manifest_fingerprint=mfp_a,
            knowledge_policy_fingerprint=kp_fp,
            eligibility_cutoff=cutoff,
            eligibility_evidence_sha256="e" * 64,
        )
        async with admin.transaction():
            await admin.execute(
                "SELECT pg_catalog.set_config('app.current_tenant_id', $1, true)",
                str(tenant_a),
            )
            await admin.execute(
                "SELECT pg_catalog.pg_advisory_xact_lock("
                "pg_catalog.hashtext('aegisops:phase6:kb:tenant/v1'), "
                "pg_catalog.hashtext($1))",
                str(tenant_a),
            )
            await admin.execute(
                """
                INSERT INTO public.kb_corpus_generations (
                    tenant_id, corpus_generation_id, ingestion_job_id, schema_version,
                    activation_epoch, state, state_revision,
                    eligible_document_revision_ids, eligible_chunk_ids, eligible_chunk_count,
                    corpus_document_bytes, corpus_chunk_bytes,
                    knowledge_policy_fingerprint, chunk_policy_fingerprint, tokenizer_revision,
                    embedding_model_id, embedding_revision, embedding_artifact_sha256,
                    embedding_dimension, index_config_fingerprint, corpus_manifest_fingerprint,
                    eligibility_cutoff, eligibility_receipt_bytes, eligibility_receipt_sha256,
                    created_at, updated_at, attempt_count,
                    claim_token, claimed_by, claimed_at, claim_expires_at
                ) VALUES (
                    $1,$2,$3,'phase6-corpus-generation/1.0',
                    $4,'STAGING',0,
                    $5,$6,1,
                    $7,$8,
                    $9,$10,$11,
                    $12,$13,$14,
                    $15,$16,$17,
                    $18,$19,$20,
                    $21,$21,1,
                    $22,'w-f31',$21,$23
                )
                """,
                tenant_a,
                gid_f31,
                job_f31,
                Decimal(int(ep_f31)),
                [did_a],
                [cid_a],
                len(canon_bytes),
                len(ct_a.encode("utf-8")),
                kp_fp,
                chk_fp,
                tok_rev,
                policy.embedding.model_id,
                emb_rev,
                SYNTHETIC_ARTIFACT_SHA,
                policy.embedding.dimension,
                idx_fp,
                mfp_a,
                cutoff,
                er_f31,
                er_f31_sha,
                now_f31,
                tok_f31,
                now_f31 + timedelta(seconds=60),
            )
        with pytest.raises(KnowledgeManifestConflictError):
            await svc.verify_and_record_generation(
                tenant_id=tenant_a,
                corpus_generation_id=gid_f31,
                expected_claim_token=tok_f31,
                expected_state_revision=0,
            )

        # Activate next epoch, stage & verify successor, inject mid-activation fault (F42) -> rollback preserves prior ACTIVE!
        st5 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(did_a,),
                eligible_chunk_ids=(cid_a,),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-5",
            ),
        )
        assert st5.generation.claim_token is not None
        v5 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st5.generation.contract.corpus_generation_id,
            expected_claim_token=st5.generation.claim_token,
            expected_state_revision=0,
        )
        act5 = await svc.activate_generation(
            tenant_id=tenant_a,
            request=ActivateGenerationInput(
                corpus_generation_id=st5.generation.contract.corpus_generation_id,
                expected_claim_token=st5.generation.claim_token,
                expected_state_revision=v5.generation.state_revision,
            ),
        )
        st6 = await svc.stage_generation(
            tenant_id=tenant_a,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(did_a,),
                eligible_chunk_ids=(cid_a,),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="w-6",
            ),
        )
        assert st6.generation.claim_token is not None
        v6 = await svc.verify_and_record_generation(
            tenant_id=tenant_a,
            corpus_generation_id=st6.generation.contract.corpus_generation_id,
            expected_claim_token=st6.generation.claim_token,
            expected_state_revision=0,
        )

        class _FaultSession(AsyncSession):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                self._hit_first_update = False

            async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
                sql = str(statement)
                if self._hit_first_update and "UPDATE kb_corpus_generations" in sql:
                    raise RuntimeError("Injected fault after superseding old ACTIVE")
                res = await super().execute(statement, *args, **kwargs)
                if "UPDATE kb_corpus_generations" in sql:
                    self._hit_first_update = True
                return res

        with pytest.raises(Exception):
            await KnowledgeMetadataService(
                lambda: _FaultSession(engine, expire_on_commit=False),
                verification_port=port,
            ).activate_generation(
                tenant_id=tenant_a,
                request=ActivateGenerationInput(
                    corpus_generation_id=st6.generation.contract.corpus_generation_id,
                    expected_claim_token=st6.generation.claim_token,
                    expected_state_revision=v6.generation.state_revision,
                ),
            )
        act_after_fault = await svc.get_active_generation(tenant_id=tenant_a)
        assert (
            act_after_fault is not None
            and act_after_fault.contract.corpus_generation_id
            == act5.activated.contract.corpus_generation_id
        )

        # F20, F21, F46: Soft delete source -> idempotent retry -> blocks activation, staging, & active citation!
        del1 = await svc.soft_delete_source(tenant_id=tenant_a, source_id=sid_a)
        del2 = await svc.soft_delete_source(tenant_id=tenant_a, source_id=sid_a)
        assert del1.disposition == PersistDisposition.UPDATED
        assert del2.disposition == PersistDisposition.ALREADY_DELETED
        assert del1.contract.deleted_at == del2.contract.deleted_at

        with pytest.raises(KnowledgeSourceDeletedError):
            await svc.activate_generation(
                tenant_id=tenant_a,
                request=ActivateGenerationInput(
                    corpus_generation_id=st6.generation.contract.corpus_generation_id,
                    expected_claim_token=st6.generation.claim_token,
                    expected_state_revision=v6.generation.state_revision,
                ),
            )
        with pytest.raises(KnowledgeSourceDeletedError):
            await svc.stage_generation(
                tenant_id=tenant_a,
                request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    eligible_document_revision_ids=(did_a,),
                    eligible_chunk_ids=(cid_a,),
                    embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                    eligibility_cutoff=cutoff,
                    eligibility_evidence_sha256="e" * 64,
                    claimed_by="w-del",
                ),
            )
        with pytest.raises(KnowledgeSourceDeletedError):
            await svc.reconstruct_active_citation(
                tenant_id=tenant_a,
                corpus_generation_id=act5.activated.contract.corpus_generation_id,
                chunk_id=cid_a,
                excerpt="stable.",
            )
    finally:
        if engine is not None:
            await engine.dispose()
        if admin is not None:
            await admin.close()
        await maint.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
            db_name,
        )
        await maint.execute(f"DROP DATABASE IF EXISTS {_ident(db_name)}")
        await maint.execute(f"DROP ROLE IF EXISTS {_ident(role_name)}")
        assert not await maint.fetchval(
            "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)", db_name
        )
        assert not await maint.fetchval(
            "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = $1)", role_name
        )
        await maint.close()
