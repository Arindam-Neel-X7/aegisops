"""Task 6.4-C1 — Knowledge ORM-to-catalog parity and contract compatibility tests."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from typing import Any
from urllib.parse import quote, unquote, urlsplit, urlunsplit
from uuid import UUID, uuid4

import asyncpg
from asyncpg.pgproto import pgproto
import pytest
from sqlalchemy import (
    CheckConstraint,
    ForeignKeyConstraint,
    PrimaryKeyConstraint,
    UniqueConstraint,
    inspect as sa_inspect,
    select,
    text,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.knowledge.config import (
    compute_chunk_policy_fingerprint,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    compute_redaction_policy_fingerprint,
    default_knowledge_policy_config,
    normalize_and_screen_source_text,
    verify_knowledge_policy_contract_compatibility,
)
from app.knowledge.contracts import (
    CorpusGenerationContract,
    CorpusGenerationState,
    KnowledgeBindingError,
    KnowledgeChunkContract,
    KnowledgeCitationContract,
    KnowledgeDocumentRevisionContract,
    KnowledgeSourceContract,
    KnowledgeSourceType,
    deserialize_knowledge_contract,
    project_knowledge_contract,
    serialize_knowledge_contract,
    verify_citation_binding,
)
from app.knowledge.identity import (
    MAX_UINT64,
    KnowledgeContractError,
    compute_chunk_text_sha256,
    compute_content_sha256,
    compute_corpus_manifest_fingerprint,
    derive_chunk_id,
    derive_corpus_generation_id,
    derive_document_revision_id,
    derive_knowledge_source_id,
)
import app.models as models_pkg
from app.models import (
    Base,
    KBChunkRecord,
    KBCorpusGenerationRecord,
    KBDocumentRevisionRecord,
    KBGenerationChunkRecord,
    KBSourceRecord,
    Tenant,
)
from app.models.knowledge import (
    KB_ORM_MODELS,
    project_chunk_record,
    project_corpus_generation_record,
    project_document_revision_record,
    project_source_record,
    reconstruct_citation_from_records,
)

BACKEND_DIR = Path(__file__).resolve().parents[2]
KNOWLEDGE_MODELS_PATH = BACKEND_DIR / "app" / "models" / "knowledge.py"

TENANT_A = UUID("f6400000-0000-4000-8000-000000000001")
TENANT_B = UUID("f6400000-0000-4000-8000-000000000002")
T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
SYNTHETIC_ARTIFACT_SHA = "a" * 64

EXPECTED_TABLE_SHAPE: dict[str, dict[str, Any]] = {
    "kb_sources": {
        "columns": 10,
        "pk": ("pk_kb_sources", ("tenant_id", "source_id")),
        "uniques": {"uq_kb_sources_tenant_key"},
        "fks": {"fk_kb_sources_tenant"},
        "checks": {
            "ck_kb_sources_schema",
            "ck_kb_sources_type",
            "ck_kb_sources_identity",
            "ck_kb_sources_title",
            "ck_kb_sources_times",
            "ck_kb_sources_soft_delete",
        },
        "indexes": set(),
    },
    "kb_document_revisions": {
        "columns": 20,
        "pk": ("pk_kb_document_revisions", ("tenant_id", "document_revision_id")),
        "uniques": {"uq_kb_doc_rev_source_revision"},
        "fks": {"fk_kb_doc_tenant", "fk_kb_doc_source"},
        "checks": {
            "ck_kb_doc_schema",
            "ck_kb_doc_identifiers",
            "ck_kb_doc_hashes",
            "ck_kb_doc_bytes",
            "ck_kb_doc_eligibility",
            "ck_kb_doc_times",
            "ck_kb_doc_resolved",
            "ck_kb_doc_validity",
        },
        "indexes": set(),
    },
    "kb_chunks": {
        "columns": 14,
        "pk": ("pk_kb_chunks", ("tenant_id", "chunk_id")),
        "uniques": {"uq_kb_chunks_doc_policy_idx"},
        "fks": {"fk_kb_chunks_tenant", "fk_kb_chunks_doc"},
        "checks": {
            "ck_kb_chunks_schema",
            "ck_kb_chunks_hashes",
            "ck_kb_chunks_identifiers",
            "ck_kb_chunks_offsets",
            "ck_kb_chunks_bounds",
            "ck_kb_chunks_digest",
        },
        "indexes": set(),
    },
    "kb_corpus_generations": {
        "columns": 38,
        "pk": ("pk_kb_corpus_generations", ("tenant_id", "corpus_generation_id")),
        "uniques": {"uq_kb_corpus_gen_tenant_epoch", "uq_kb_corpus_gen_tenant_job"},
        "fks": {"fk_kb_gen_tenant"},
        "checks": {
            "ck_kb_gen_schema",
            "ck_kb_gen_epoch",
            "ck_kb_gen_revision",
            "ck_kb_gen_state",
            "ck_kb_gen_manifest_sizes",
            "ck_kb_gen_byte_caps",
            "ck_kb_gen_hashes",
            "ck_kb_gen_eligibility",
            "ck_kb_gen_pins",
            "ck_kb_gen_times",
            "ck_kb_gen_attempt",
            "ck_kb_gen_claim",
            "ck_kb_gen_owner",
            "ck_kb_gen_proof_tuple",
            "ck_kb_gen_proof_state",
            "ck_kb_gen_activated",
            "ck_kb_gen_failure",
        },
        "indexes": {
            "uq_kb_corpus_gen_one_active_per_tenant",
            "idx_kb_gen_recoverable",
            "idx_kb_gen_activated_epoch",
        },
    },
    "kb_generation_chunks": {
        "columns": 5,
        "pk": (
            "pk_kb_generation_chunks",
            ("tenant_id", "corpus_generation_id", "chunk_id"),
        ),
        "uniques": set(),
        "fks": {
            "fk_kb_gen_chunks_tenant",
            "fk_kb_gen_chunks_generation",
            "fk_kb_gen_chunks_chunk",
        },
        "checks": {"ck_kb_gen_chunks_times"},
        "indexes": {"idx_kb_gen_chunks_chunk"},
    },
}


def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _build_pinned_orm_chain(
    *,
    tenant_id: UUID = TENANT_A,
    epoch: Decimal | int = Decimal(MAX_UINT64),
    state: str = "ACTIVE",
    is_deleted: bool = False,
) -> dict[str, Any]:
    policy = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(policy)
    red_fp = compute_redaction_policy_fingerprint(policy)
    chk_fp = compute_chunk_policy_fingerprint(policy)
    idx_fp = compute_index_config_fingerprint(policy)
    tok_rev = policy.chunking.tokenizer_revision
    emb_rev = policy.embedding.revision
    emb_model = policy.embedding.model_id
    emb_dim = policy.embedding.dimension

    raw_source = "Caf\u00e9 observation.\r\n  Queue stable."
    disp, _reason, canonical = normalize_and_screen_source_text(raw_source, policy)
    assert str(disp) == "ACCEPT_CANONICAL_TEXT"
    assert canonical == "Caf\u00e9 observation. Queue stable."
    canonical_bytes = canonical.encode("utf-8")
    assert len(canonical) == 31 and len(canonical_bytes) == 32

    source_type = KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE
    source_key = "notes/cafe-a"
    source_id = derive_knowledge_source_id(tenant_id, source_type, source_key)
    source_rec = KBSourceRecord(
        tenant_id=tenant_id,
        source_id=source_id,
        schema_version="phase6-knowledge-source/1.0",
        source_type=source_type.value,
        canonical_source_key=source_key,
        title="Historical observation",
        is_deleted=is_deleted,
        deleted_at=T0 if is_deleted else None,
        created_at=T0,
        updated_at=T0,
    )

    content_sha = compute_content_sha256(canonical_bytes)
    raw_sha = compute_content_sha256(raw_source)
    doc_id = derive_document_revision_id(source_id, "rev-1", content_sha, red_fp)
    src_elig = json.dumps(
        {"schema_version": "phase6-kb-source-eligibility/1.0"}, sort_keys=True
    ).encode("utf-8")
    doc_rec = KBDocumentRevisionRecord(
        tenant_id=tenant_id,
        document_revision_id=doc_id,
        source_id=source_id,
        schema_version="phase6-knowledge-document-revision/1.0",
        source_revision="rev-1",
        content_sha256=content_sha,
        raw_source_sha256=raw_sha,
        redaction_policy_fingerprint=red_fp,
        knowledge_policy_fingerprint=kp_fp,
        byte_length=len(canonical_bytes),
        sanitized_content_bytes=canonical_bytes,
        tokenizer_revision=tok_rev,
        created_at=T0,
        reviewed_at=T0,
        available_at=T0,
        resolved_at=None,
        valid_from=None,
        valid_until=None,
        eligibility_receipt_bytes=src_elig,
        eligibility_receipt_sha256=_sha256_hex(src_elig),
    )

    char_start = canonical.index("Queue")
    char_end = len(canonical)
    chunk_text = canonical[char_start:char_end]
    chunk_sha = compute_chunk_text_sha256(chunk_text)
    chunk_id = derive_chunk_id(doc_id, chk_fp, 0, char_start, char_end, chunk_sha)
    chunk_rec = KBChunkRecord(
        tenant_id=tenant_id,
        chunk_id=chunk_id,
        document_revision_id=doc_id,
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_policy_fingerprint=chk_fp,
        chunk_index=0,
        char_start=char_start,
        char_end=char_end,
        section_path="observations",
        token_count=5,
        tokenizer_revision=tok_rev,
        embedding_revision=emb_rev,
        chunk_text=chunk_text,
        chunk_text_sha256=chunk_sha,
    )

    epoch_int = int(epoch)
    revs = (doc_id,)
    chunks = (chunk_id,)
    gen_id = derive_corpus_generation_id(
        tenant_id, revs, emb_model, SYNTHETIC_ARTIFACT_SHA, idx_fp, epoch_int
    )
    manifest_fp = compute_corpus_manifest_fingerprint(
        tenant_id, revs, chunks, emb_model, SYNTHETIC_ARTIFACT_SHA, idx_fp
    )
    gen_elig = json.dumps(
        {"schema_version": "phase6-kb-corpus-eligibility/1.0"}, sort_keys=True
    ).encode("utf-8")
    ver_rec = json.dumps(
        {"schema_version": "phase6-kb-verification-receipt/1.0"}, sort_keys=True
    ).encode("utf-8")
    activated = state in ("ACTIVE", "SUPERSEDED", "RETIRED")
    gen_rec = KBCorpusGenerationRecord(
        tenant_id=tenant_id,
        corpus_generation_id=gen_id,
        ingestion_job_id=uuid4(),
        schema_version="phase6-corpus-generation/1.0",
        activation_epoch=Decimal(epoch_int) if isinstance(epoch, int) else epoch,
        state=state,
        state_revision=Decimal(2 if activated else 0),
        eligible_document_revision_ids=[doc_id],
        eligible_chunk_ids=[chunk_id],
        eligible_chunk_count=1,
        corpus_document_bytes=len(canonical_bytes),
        corpus_chunk_bytes=len(chunk_text.encode("utf-8")),
        knowledge_policy_fingerprint=kp_fp,
        chunk_policy_fingerprint=chk_fp,
        tokenizer_revision=tok_rev,
        embedding_model_id=emb_model,
        embedding_revision=emb_rev,
        embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
        embedding_dimension=emb_dim,
        index_config_fingerprint=idx_fp,
        corpus_manifest_fingerprint=manifest_fp,
        eligibility_cutoff=T0,
        eligibility_receipt_bytes=gen_elig,
        eligibility_receipt_sha256=_sha256_hex(gen_elig),
        created_at=T0,
        updated_at=T0,
        attempt_count=1,
        claim_token=None if activated else uuid4(),
        claimed_by=None if activated else "worker-1",
        claimed_at=None if activated else T0,
        claim_expires_at=None if activated else T0,
        verified_at=T0 if activated else None,
        verified_chunk_count=1 if activated else None,
        verification_receipt_bytes=ver_rec if activated else None,
        verification_receipt_sha256=_sha256_hex(ver_rec) if activated else None,
        activated_at=T0 if activated else None,
        failed_at=None,
        failure_code=None,
    )

    membership_rec = KBGenerationChunkRecord(
        tenant_id=tenant_id,
        corpus_generation_id=gen_id,
        chunk_id=chunk_id,
        created_at=T0,
        vector_indexed_at=None,
    )

    return {
        "policy": policy,
        "source": source_rec,
        "doc": doc_rec,
        "chunk": chunk_rec,
        "gen": gen_rec,
        "membership": membership_rec,
    }


# ============================================================================
# ORM REGISTRATION, HYGIENE & STATIC METADATA PARITY TESTS
# ============================================================================


def test_kb_models_registered_on_foundation_base_and_exported() -> None:
    expected_exports = {
        "KBSourceRecord",
        "KBDocumentRevisionRecord",
        "KBChunkRecord",
        "KBCorpusGenerationRecord",
        "KBGenerationChunkRecord",
    }
    assert expected_exports.issubset(set(models_pkg.__all__))
    for sym in expected_exports:
        assert hasattr(models_pkg, sym)

    # All 19 inherited application tables + 5 KB tables = 24 tables on Base.metadata
    assert set(EXPECTED_TABLE_SHAPE).issubset(set(Base.metadata.tables))
    assert len(Base.metadata.tables) == 24

    # Hygiene: zero ORM relationships, zero cascades, zero SQLAlchemy event listeners
    source_text = KNOWLEDGE_MODELS_PATH.read_text(encoding="utf-8")
    for forbidden in (
        "relationship(",
        "cascade=",
        "ondelete='CASCADE'",
        'ondelete="CASCADE"',
        "event.listen",
        "@listens_for",
        "MapperEvents",
        "SessionEvents",
    ):
        assert forbidden not in source_text, forbidden

    for model_cls in KB_ORM_MODELS:
        assert len(sa_inspect(model_cls).relationships) == 0


def test_kb_orm_metadata_matches_frozen_migration_0006_shape() -> None:
    for model_cls in KB_ORM_MODELS:
        table = model_cls.__table__
        spec = EXPECTED_TABLE_SHAPE[table.name]
        assert len(table.columns) == spec["columns"], table.name
        assert list(table.columns.keys())[0] == "tenant_id", table.name

        pk_cons = [c for c in table.constraints if isinstance(c, PrimaryKeyConstraint)]
        assert len(pk_cons) == 1
        assert pk_cons[0].name == spec["pk"][0]
        assert tuple(col.name for col in pk_cons[0].columns) == spec["pk"][1]

        uqs = {c.name for c in table.constraints if isinstance(c, UniqueConstraint)}
        assert uqs == spec["uniques"], table.name

        fks = [c for c in table.constraints if isinstance(c, ForeignKeyConstraint)]
        assert {fk.name for fk in fks} == spec["fks"], table.name
        for fk in fks:
            assert fk.ondelete == "NO ACTION" and fk.onupdate == "NO ACTION"
            assert not fk.deferrable
            assert list(fk.column_keys)[0] == "tenant_id"

        checks = {
            c.name: str(c.sqltext)
            for c in table.constraints
            if isinstance(c, CheckConstraint)
        }
        assert set(checks) == spec["checks"], table.name
        for ck_name, expr in checks.items():
            assert "digest(" not in expr, (table.name, ck_name)

        idxs = {idx.name for idx in table.indexes}
        assert idxs == spec["indexes"], table.name

    # Verify hardened digest checks & 1s-300s claim floor on ORM CheckConstraints
    gen_checks = {
        c.name: str(c.sqltext)
        for c in KBCorpusGenerationRecord.__table__.constraints
        if isinstance(c, CheckConstraint)
    }
    assert "pg_catalog.sha256(" in gen_checks["ck_kb_gen_eligibility"]
    assert "pg_catalog.sha256(" in gen_checks["ck_kb_gen_proof_tuple"]
    assert "interval '1 second'" in gen_checks["ck_kb_gen_claim"]
    assert "interval '300 seconds'" in gen_checks["ck_kb_gen_claim"]


# ============================================================================
# CONTRACT PROJECTION, DETERMINISTIC IDENTITY & CITATION RECONSTRUCTION (F04/F05)
# ============================================================================


def test_f04_f05_orm_to_contract_roundtrip_unicode_and_tenant_isolation() -> None:
    chain = _build_pinned_orm_chain(tenant_id=TENANT_A, epoch=Decimal(MAX_UINT64))
    src = project_source_record(chain["source"])
    doc = project_document_revision_record(chain["doc"])
    chk = project_chunk_record(chain["chunk"], document_revision=chain["doc"])
    gen = project_corpus_generation_record(chain["gen"])
    cit = reconstruct_citation_from_records(
        source=chain["source"],
        document_revision=chain["doc"],
        chunk=chain["chunk"],
        corpus_generation=chain["gen"],
        membership=chain["membership"],
        excerpt="stable.",
    )

    assert isinstance(src, KnowledgeSourceContract)
    assert isinstance(doc, KnowledgeDocumentRevisionContract)
    assert isinstance(chk, KnowledgeChunkContract)
    assert isinstance(gen, CorpusGenerationContract)
    assert isinstance(cit, KnowledgeCitationContract)
    assert chk.source_id == src.source_id
    assert doc.byte_length == 32
    assert (chk.char_start, chk.char_end) == (18, 31)
    assert (cit.char_start, cit.char_end) == (18, 31)
    assert cit.evidence_authority == "HISTORICAL_ANALOGY"
    assert gen.activation_epoch == MAX_UINT64

    verify_citation_binding(
        cit, source=src, document_revision=doc, chunk=chk, corpus_generation=gen
    )
    verify_knowledge_policy_contract_compatibility(
        chain["policy"], corpus_generation=gen
    )

    for item in (src, doc, chk, gen, cit):
        raw = serialize_knowledge_contract(item)
        restored = deserialize_knowledge_contract(raw, type(item))
        assert serialize_knowledge_contract(restored) == raw
        assert project_knowledge_contract(restored) == project_knowledge_contract(item)

    # F05: Identical natural key in Tenant B produces a distinct canonical source_id
    chain_b = _build_pinned_orm_chain(tenant_id=TENANT_B, epoch=Decimal(1))
    src_b = project_source_record(chain_b["source"])
    assert src_b.source_id != src.source_id


# ============================================================================
# NEGATIVE CONTROLS: MALFORMED IDENTITIES, HASHES, OFFSETS & PROVENANCE
# ============================================================================


def test_f09_f30_forged_identities_hashes_and_uint64_bounds_reject() -> None:
    # Forged source_id
    c1 = _build_pinned_orm_chain()
    c1["source"].source_id = uuid4()
    with pytest.raises(KnowledgeContractError):
        project_source_record(c1["source"])

    # Forged document_revision_id
    c2 = _build_pinned_orm_chain()
    c2["doc"].document_revision_id = uuid4()
    with pytest.raises(KnowledgeContractError):
        project_document_revision_record(c2["doc"])

    # Content hash mismatch & byte_length mismatch & invalid UTF-8
    c3 = _build_pinned_orm_chain()
    c3["doc"].content_sha256 = "0" * 64
    with pytest.raises(KnowledgeBindingError):
        project_document_revision_record(c3["doc"])

    c4 = _build_pinned_orm_chain()
    c4["doc"].byte_length = 999
    with pytest.raises(KnowledgeBindingError):
        project_document_revision_record(c4["doc"])

    c5 = _build_pinned_orm_chain()
    c5["doc"].sanitized_content_bytes = b"\xff\xfe"
    c5["doc"].byte_length = 2
    with pytest.raises(KnowledgeContractError):
        project_document_revision_record(c5["doc"])

    # Tampered eligibility receipt hash
    c6 = _build_pinned_orm_chain()
    c6["doc"].eligibility_receipt_sha256 = "f" * 64
    with pytest.raises(KnowledgeBindingError):
        project_document_revision_record(c6["doc"])

    # Forged chunk_id & tampered chunk_text_sha256
    c7 = _build_pinned_orm_chain()
    c7["chunk"].chunk_id = uuid4()
    with pytest.raises(KnowledgeContractError):
        project_chunk_record(c7["chunk"], document_revision=c7["doc"])

    c8 = _build_pinned_orm_chain()
    c8["chunk"].chunk_text_sha256 = "0" * 64
    with pytest.raises(KnowledgeBindingError):
        project_chunk_record(c8["chunk"], document_revision=c8["doc"])

    # F30: Fractional, boolean, and overflow activation_epoch reject
    for bad_epoch in (Decimal("1.0"), Decimal("1.5"), True, Decimal(MAX_UINT64 + 1)):
        cg = _build_pinned_orm_chain()
        cg["gen"].activation_epoch = bad_epoch  # type: ignore[assignment]
        with pytest.raises(KnowledgeContractError):
            project_corpus_generation_record(cg["gen"])

    # Tampered corpus_manifest_fingerprint
    cm = _build_pinned_orm_chain()
    cm["gen"].corpus_manifest_fingerprint = "0" * 64
    with pytest.raises(KnowledgeBindingError):
        project_corpus_generation_record(cm["gen"])


def test_f11_f12_invalid_offsets_and_inconsistent_citation_provenance_reject() -> None:
    # F11: Off-by-one Unicode codepoint offset rejected
    c1 = _build_pinned_orm_chain()
    c1["chunk"].char_start = 17
    c1["chunk"].char_end = 30
    with pytest.raises(KnowledgeBindingError):
        project_chunk_record(c1["chunk"], document_revision=c1["doc"])

    # Cross-tenant chunk vs document rejected
    c2 = _build_pinned_orm_chain()
    c2["chunk"].tenant_id = TENANT_B
    with pytest.raises(KnowledgeBindingError):
        project_chunk_record(c2["chunk"], document_revision=c2["doc"])

    # Soft-deleted source cannot reconstruct active citation
    c_del = _build_pinned_orm_chain(is_deleted=True)
    with pytest.raises(KnowledgeBindingError):
        reconstruct_citation_from_records(
            source=c_del["source"],
            document_revision=c_del["doc"],
            chunk=c_del["chunk"],
            corpus_generation=c_del["gen"],
            membership=c_del["membership"],
            excerpt="stable.",
        )

    # Non-ACTIVE (STAGING) generation cannot reconstruct active citation
    c_stg = _build_pinned_orm_chain(state=CorpusGenerationState.STAGING.value)
    with pytest.raises(KnowledgeBindingError):
        reconstruct_citation_from_records(
            source=c_stg["source"],
            document_revision=c_stg["doc"],
            chunk=c_stg["chunk"],
            corpus_generation=c_stg["gen"],
            membership=c_stg["membership"],
            excerpt="stable.",
        )

    # Mismatched membership record rejected
    c_mem = _build_pinned_orm_chain()
    c_mem["membership"].chunk_id = uuid4()
    with pytest.raises(KnowledgeBindingError):
        reconstruct_citation_from_records(
            source=c_mem["source"],
            document_revision=c_mem["doc"],
            chunk=c_mem["chunk"],
            corpus_generation=c_mem["gen"],
            membership=c_mem["membership"],
            excerpt="stable.",
        )

    # F12: Invented excerpt, oversize excerpt, forbidden command text & excerpt-only offsets rejected
    c_ex = _build_pinned_orm_chain()
    with pytest.raises(KnowledgeBindingError):
        reconstruct_citation_from_records(
            source=c_ex["source"],
            document_revision=c_ex["doc"],
            chunk=c_ex["chunk"],
            corpus_generation=c_ex["gen"],
            membership=c_ex["membership"],
            excerpt="invented",
        )
    with pytest.raises(KnowledgeContractError):
        reconstruct_citation_from_records(
            source=c_ex["source"],
            document_revision=c_ex["doc"],
            chunk=c_ex["chunk"],
            corpus_generation=c_ex["gen"],
            membership=c_ex["membership"],
            excerpt="invented excerpt",
        )
    with pytest.raises(KnowledgeContractError):
        reconstruct_citation_from_records(
            source=c_ex["source"],
            document_revision=c_ex["doc"],
            chunk=c_ex["chunk"],
            corpus_generation=c_ex["gen"],
            membership=c_ex["membership"],
            excerpt="kubectl delete pod foo",
        )

    valid_cit = reconstruct_citation_from_records(
        source=c_ex["source"],
        document_revision=c_ex["doc"],
        chunk=c_ex["chunk"],
        corpus_generation=c_ex["gen"],
        membership=c_ex["membership"],
        excerpt="stable.",
    )
    excerpt_only_cit = KnowledgeCitationContract(
        **{
            **valid_cit.__dict__,
            "char_start": valid_cit.char_end - len(valid_cit.excerpt),
        }
    )
    with pytest.raises(KnowledgeBindingError):
        verify_citation_binding(
            excerpt_only_cit,
            source=project_source_record(c_ex["source"]),
            document_revision=project_document_revision_record(c_ex["doc"]),
            chunk=project_chunk_record(c_ex["chunk"], document_revision=c_ex["doc"]),
            corpus_generation=project_corpus_generation_record(c_ex["gen"]),
        )


# ============================================================================
# LIVE POSTGRESQL 16 ORM-TO-CATALOG 1:1 PARITY INTEGRATION TEST
# ============================================================================


def _resolve_admin_dsn() -> str:
    for key in (
        "M1_POSTGRES_ADMIN_DSN",
        "S1_R2_POSTGRES_ADMIN_DSN",
        "S1_POSTGRES_ADMIN_DSN",
        "P1_POSTGRES_ADMIN_DSN",
    ):
        val = os.environ.get(key)
        if val:
            parsed = urlsplit(val)
            assert parsed.hostname in ("localhost", "127.0.0.1", "::1")
            assert parsed.path == "/postgres"
            return val
    pytest.fail("M1_POSTGRES_ADMIN_DSN is required for live PG16 ORM parity test.")


def _ident(name: str) -> str:
    assert re.fullmatch(r"[a-z_][a-z0-9_]*", name)
    return f'"{name}"'


def _make_dsn(base: str, db: str, *, alembic: bool = False) -> str:
    parsed = urlsplit(base)
    auth = (
        quote(unquote(parsed.username or ""), safe="")
        + ":"
        + quote(unquote(parsed.password or ""), safe="")
    )
    host = parsed.hostname or "localhost"
    if ":" in host:
        host = f"[{host}]"
    return urlunsplit(
        (
            "postgresql+asyncpg" if alembic else "postgresql",
            f"{auth}@{host}:{parsed.port or 5432}",
            f"/{db}",
            parsed.query,
            "",
        )
    )


def _normalize_pg_type(compiled: str) -> str:
    mapping = {
        "UUID": "uuid",
        "UUID[]": "uuid[]",
        "BOOLEAN": "boolean",
        "INTEGER": "integer",
        "NUMERIC": "numeric",
        "BYTEA": "bytea",
        "TEXT": "text",
        "TIMESTAMP WITH TIME ZONE": "timestamp with time zone",
    }
    upper = compiled.upper()
    if upper in mapping:
        return mapping[upper]
    m = re.fullmatch(r"VARCHAR\((\d+)\)", upper)
    if m:
        return f"character varying({m.group(1)})"
    return compiled.lower()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_kb_orm_metadata_matches_live_pg16_catalog_1_to_1() -> None:
    """Reconcile all 5 KB ORM models 1:1 against live PostgreSQL 16 catalog at 0006."""
    base_dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_c1_orm_{suffix}"
    maint = await asyncpg.connect(base_dsn, timeout=10)
    conn: asyncpg.Connection | None = None
    created = False
    try:
        created = True
        await maint.execute(f"CREATE DATABASE {_ident(db_name)} TEMPLATE template0")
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

        conn = await asyncpg.connect(_make_dsn(base_dsn, db_name), timeout=10)
        assert (
            await conn.fetchval("SELECT version_num FROM public.alembic_version")
            == "20261223_0006"
        )

        dialect = postgresql.dialect()
        for model_cls in KB_ORM_MODELS:
            tbl = model_cls.__table__
            tname = tbl.name

            live_cols = [
                (
                    r["attname"],
                    r["data_type"],
                    bool(r["attnotnull"]),
                    r["default_expr"] is not None,
                )
                for r in await conn.fetch(
                    """
                    SELECT a.attname,
                           format_type(a.atttypid, a.atttypmod) AS data_type,
                           a.attnotnull,
                           pg_get_expr(d.adbin, d.adrelid) AS default_expr
                      FROM pg_attribute a
                      JOIN pg_class c ON c.oid = a.attrelid
                      JOIN pg_namespace n ON n.oid = c.relnamespace
                      LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
                     WHERE n.nspname = 'public' AND c.relname = $1
                       AND a.attnum > 0 AND NOT a.attisdropped
                     ORDER BY a.attnum
                    """,
                    tname,
                )
            ]
            orm_cols = [
                (
                    col.name,
                    _normalize_pg_type(col.type.compile(dialect=dialect)),
                    not bool(col.nullable),
                    col.server_default is not None,
                )
                for col in tbl.columns
            ]
            assert live_cols == orm_cols, (tname, live_cols, orm_cols)

            live_cons_all = {
                r["conname"]: r["kind"]
                for r in await conn.fetch(
                    """
                    SELECT con.conname, con.contype::text AS kind
                      FROM pg_constraint con
                      JOIN pg_class c ON c.oid = con.conrelid
                      JOIN pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = 'public' AND c.relname = $1
                    """,
                    tname,
                )
            }
            live_cons = {
                k: v for k, v in live_cons_all.items() if v in {"p", "u", "f", "c"}
            }
            live_trigger_cons = {k for k, v in live_cons_all.items() if v == "t"}
            expected_trigger_cons = (
                {"trg_kb_corpus_supersession_commit_guard"}
                if tname == "kb_corpus_generations"
                else set()
            )
            assert live_trigger_cons == expected_trigger_cons, (
                tname,
                live_trigger_cons,
            )

            orm_cons = {}
            for c in tbl.constraints:
                if isinstance(c, PrimaryKeyConstraint):
                    orm_cons[c.name] = "p"
                elif isinstance(c, UniqueConstraint):
                    orm_cons[c.name] = "u"
                elif isinstance(c, ForeignKeyConstraint):
                    orm_cons[c.name] = "f"
                elif isinstance(c, CheckConstraint):
                    orm_cons[c.name] = "c"
            assert live_cons == orm_cons, (tname, live_cons, orm_cons)

            live_explicit_idxs = {
                r["indexname"]
                for r in await conn.fetch(
                    "SELECT indexname FROM pg_indexes WHERE schemaname = 'public' AND tablename = $1",
                    tname,
                )
            } - set(live_cons)
            assert live_explicit_idxs == {idx.name for idx in tbl.indexes}, tname
    finally:
        if conn is not None:
            await conn.close()
        if created:
            await maint.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
                db_name,
            )
            await maint.execute(f"DROP DATABASE IF EXISTS {_ident(db_name)}")
            assert not await maint.fetchval(
                "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)", db_name
            )
        await maint.close()


def test_strict_uuid_normalizer_accepts_asyncpg_uuid_and_rejects_custom_subclass() -> (
    None
):
    """BLK-C1-01 regression: accept asyncpg.pgproto.pgproto.UUID; reject custom UUID subclasses."""
    chain = _build_pinned_orm_chain(tenant_id=TENANT_A, epoch=Decimal(1))
    pg_uuid = pgproto.UUID

    chain["source"].tenant_id = pg_uuid(str(chain["source"].tenant_id))
    chain["source"].source_id = pg_uuid(str(chain["source"].source_id))
    chain["doc"].tenant_id = pg_uuid(str(chain["doc"].tenant_id))
    chain["doc"].document_revision_id = pg_uuid(str(chain["doc"].document_revision_id))
    chain["doc"].source_id = pg_uuid(str(chain["doc"].source_id))
    chain["chunk"].tenant_id = pg_uuid(str(chain["chunk"].tenant_id))
    chain["chunk"].chunk_id = pg_uuid(str(chain["chunk"].chunk_id))
    chain["chunk"].document_revision_id = pg_uuid(
        str(chain["chunk"].document_revision_id)
    )
    chain["gen"].tenant_id = pg_uuid(str(chain["gen"].tenant_id))
    chain["gen"].corpus_generation_id = pg_uuid(str(chain["gen"].corpus_generation_id))
    chain["gen"].eligible_document_revision_ids = [
        pg_uuid(str(u)) for u in chain["gen"].eligible_document_revision_ids
    ]
    chain["gen"].eligible_chunk_ids = [
        pg_uuid(str(u)) for u in chain["gen"].eligible_chunk_ids
    ]
    chain["membership"].tenant_id = pg_uuid(str(chain["membership"].tenant_id))
    chain["membership"].corpus_generation_id = pg_uuid(
        str(chain["membership"].corpus_generation_id)
    )
    chain["membership"].chunk_id = pg_uuid(str(chain["membership"].chunk_id))

    assert type(chain["source"].tenant_id) is not UUID
    assert type(chain["gen"].eligible_chunk_ids[0]) is not UUID

    src = project_source_record(chain["source"])
    doc = project_document_revision_record(chain["doc"])
    chk = project_chunk_record(chain["chunk"], document_revision=chain["doc"])
    gen = project_corpus_generation_record(chain["gen"])
    cit = reconstruct_citation_from_records(
        source=chain["source"],
        document_revision=chain["doc"],
        chunk=chain["chunk"],
        corpus_generation=chain["gen"],
        membership=chain["membership"],
        excerpt="stable.",
    )
    for u in (
        src.tenant_id,
        src.source_id,
        doc.document_revision_id,
        chk.chunk_id,
        gen.corpus_generation_id,
        gen.eligible_document_revision_ids[0],
        cit.tenant_id,
        cit.chunk_id,
    ):
        assert type(u) is UUID  # noqa: E721
    verify_citation_binding(
        cit, source=src, document_revision=doc, chunk=chk, corpus_generation=gen
    )

    class _CustomUUID(UUID):
        pass

    # Arbitrary custom UUID subclasses and non-UUID primitives must still reject
    for bad_val in (_CustomUUID(str(TENANT_A)), str(TENANT_A), 12345, None):
        c_src = _build_pinned_orm_chain(tenant_id=TENANT_A, epoch=Decimal(1))
        c_src["source"].tenant_id = bad_val  # type: ignore[assignment]
        with pytest.raises(KnowledgeContractError):
            project_source_record(c_src["source"])

        c_doc = _build_pinned_orm_chain(tenant_id=TENANT_A, epoch=Decimal(1))
        c_doc["doc"].source_id = bad_val  # type: ignore[assignment]
        with pytest.raises(KnowledgeContractError):
            project_document_revision_record(c_doc["doc"])

        c_chk = _build_pinned_orm_chain(tenant_id=TENANT_A, epoch=Decimal(1))
        c_chk["chunk"].chunk_id = bad_val  # type: ignore[assignment]
        with pytest.raises(KnowledgeContractError):
            project_chunk_record(c_chk["chunk"], document_revision=c_chk["doc"])

        c_gen = _build_pinned_orm_chain(tenant_id=TENANT_A, epoch=Decimal(1))
        c_gen["gen"].eligible_document_revision_ids = [bad_val]  # type: ignore[list-item]
        with pytest.raises(KnowledgeContractError):
            project_corpus_generation_record(c_gen["gen"])

        c_mem = _build_pinned_orm_chain(tenant_id=TENANT_A, epoch=Decimal(1))
        c_mem["membership"].chunk_id = bad_val  # type: ignore[assignment]
        with pytest.raises(KnowledgeContractError):
            reconstruct_citation_from_records(
                source=c_mem["source"],
                document_revision=c_mem["doc"],
                chunk=c_mem["chunk"],
                corpus_generation=c_mem["gen"],
                membership=c_mem["membership"],
                excerpt="stable.",
            )


@pytest.mark.integration
@pytest.mark.asyncio
async def test_kb_orm_live_pg16_async_session_roundtrip_and_contract_projection() -> (
    None
):
    """Live PG16 SQLAlchemy AsyncSession INSERT -> STAGING->VERIFYING->ACTIVE -> SELECT -> project."""
    base_dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_c1r1_orm_{suffix}"
    maint = await asyncpg.connect(base_dsn, timeout=10)
    engine = None
    created = False
    try:
        created = True
        await maint.execute(f"CREATE DATABASE {_ident(db_name)} TEMPLATE template0")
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

        engine = create_async_engine(
            _make_dsn(base_dsn, db_name, alembic=True), future=True
        )
        tenant_id = uuid4()
        t0 = datetime.now(timezone.utc)
        policy = default_knowledge_policy_config()
        kp_fp = compute_knowledge_policy_fingerprint(policy)
        red_fp = compute_redaction_policy_fingerprint(policy)
        chk_fp = compute_chunk_policy_fingerprint(policy)
        idx_fp = compute_index_config_fingerprint(policy)
        tok_rev = policy.chunking.tokenizer_revision
        emb_rev = policy.embedding.revision
        emb_model = policy.embedding.model_id
        emb_dim = policy.embedding.dimension

        raw_source = "Caf\u00e9 \U0001f680 alert.\r\n  Queue stable."
        disp, _reason, canonical = normalize_and_screen_source_text(raw_source, policy)
        assert str(disp) == "ACCEPT_CANONICAL_TEXT"
        canonical_bytes = canonical.encode("utf-8")

        source_type = KnowledgeSourceType.REVIEWED_RUNBOOK
        source_key = "runbooks/live-async-roundtrip"
        source_id = derive_knowledge_source_id(tenant_id, source_type, source_key)
        content_sha = compute_content_sha256(canonical_bytes)
        raw_sha = compute_content_sha256(raw_source)
        doc_id = derive_document_revision_id(source_id, "rev-1", content_sha, red_fp)
        src_elig = json.dumps(
            {"schema_version": "phase6-kb-source-eligibility/1.0"}, sort_keys=True
        ).encode("utf-8")

        char_start = canonical.index("Queue")
        char_end = len(canonical)
        chunk_text = canonical[char_start:char_end]
        chunk_sha = compute_chunk_text_sha256(chunk_text)
        chunk_id = derive_chunk_id(doc_id, chk_fp, 0, char_start, char_end, chunk_sha)

        revs = (doc_id,)
        chunks = (chunk_id,)
        gen_id = derive_corpus_generation_id(
            tenant_id, revs, emb_model, SYNTHETIC_ARTIFACT_SHA, idx_fp, 1
        )
        manifest_fp = compute_corpus_manifest_fingerprint(
            tenant_id, revs, chunks, emb_model, SYNTHETIC_ARTIFACT_SHA, idx_fp
        )
        gen_elig = json.dumps(
            {"schema_version": "phase6-kb-corpus-eligibility/1.0"}, sort_keys=True
        ).encode("utf-8")
        claim_tok = uuid4()
        t1 = t0 + timedelta(seconds=1)
        t2 = t1 + timedelta(seconds=1)
        ver_receipt = json.dumps(
            {
                "schema_version": "phase6-kb-verification-receipt/1.0",
                "tenant_id": str(tenant_id),
                "corpus_generation_id": str(gen_id),
                "activation_epoch": 1,
                "claim_token": str(claim_tok),
                "attempt_count": 1,
                "manifest_fingerprint": manifest_fp,
                "knowledge_policy_fingerprint": kp_fp,
                "embedding_model_id": emb_model,
                "embedding_revision": emb_rev,
                "embedding_artifact_sha256": SYNTHETIC_ARTIFACT_SHA,
                "embedding_dimension": emb_dim,
                "index_config_fingerprint": idx_fp,
                "verified_chunk_count": 1,
                "verified_chunk_ids_sha256": _sha256_hex(
                    json.dumps([str(chunk_id)], separators=(",", ":")).encode("utf-8")
                ),
                "verification_evidence_sha256": "c" * 64,
                "verified_at_utc": t1.isoformat(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        source_rec = KBSourceRecord(
            tenant_id=tenant_id,
            source_id=source_id,
            schema_version="phase6-knowledge-source/1.0",
            source_type=source_type.value,
            canonical_source_key=source_key,
            title="Live Async Roundtrip Runbook",
            is_deleted=False,
            deleted_at=None,
            created_at=t0,
            updated_at=t0,
        )
        doc_rec = KBDocumentRevisionRecord(
            tenant_id=tenant_id,
            document_revision_id=doc_id,
            source_id=source_id,
            schema_version="phase6-knowledge-document-revision/1.0",
            source_revision="rev-1",
            content_sha256=content_sha,
            raw_source_sha256=raw_sha,
            redaction_policy_fingerprint=red_fp,
            knowledge_policy_fingerprint=kp_fp,
            byte_length=len(canonical_bytes),
            sanitized_content_bytes=canonical_bytes,
            tokenizer_revision=tok_rev,
            created_at=t0,
            reviewed_at=t0,
            available_at=t0,
            resolved_at=None,
            valid_from=t0,
            valid_until=t0 + timedelta(days=30),
            eligibility_receipt_bytes=src_elig,
            eligibility_receipt_sha256=_sha256_hex(src_elig),
        )
        chunk_rec = KBChunkRecord(
            tenant_id=tenant_id,
            chunk_id=chunk_id,
            document_revision_id=doc_id,
            schema_version="phase6-knowledge-chunk/1.0",
            chunk_policy_fingerprint=chk_fp,
            chunk_index=0,
            char_start=char_start,
            char_end=char_end,
            section_path="observations",
            token_count=4,
            tokenizer_revision=tok_rev,
            embedding_revision=emb_rev,
            chunk_text=chunk_text,
            chunk_text_sha256=chunk_sha,
        )
        gen_rec = KBCorpusGenerationRecord(
            tenant_id=tenant_id,
            corpus_generation_id=gen_id,
            ingestion_job_id=uuid4(),
            schema_version="phase6-corpus-generation/1.0",
            activation_epoch=Decimal(1),
            state="STAGING",
            state_revision=Decimal(0),
            eligible_document_revision_ids=[doc_id],
            eligible_chunk_ids=[chunk_id],
            eligible_chunk_count=1,
            corpus_document_bytes=len(canonical_bytes),
            corpus_chunk_bytes=len(chunk_text.encode("utf-8")),
            knowledge_policy_fingerprint=kp_fp,
            chunk_policy_fingerprint=chk_fp,
            tokenizer_revision=tok_rev,
            embedding_model_id=emb_model,
            embedding_revision=emb_rev,
            embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
            embedding_dimension=emb_dim,
            index_config_fingerprint=idx_fp,
            corpus_manifest_fingerprint=manifest_fp,
            eligibility_cutoff=t0,
            eligibility_receipt_bytes=gen_elig,
            eligibility_receipt_sha256=_sha256_hex(gen_elig),
            created_at=t0,
            updated_at=t0,
            attempt_count=1,
            claim_token=claim_tok,
            claimed_by="c1r1-worker-1",
            claimed_at=t0,
            claim_expires_at=t0 + timedelta(seconds=60),
            verified_at=None,
            verified_chunk_count=None,
            verification_receipt_bytes=None,
            verification_receipt_sha256=None,
            activated_at=None,
            failed_at=None,
            failure_code=None,
        )
        membership_rec = KBGenerationChunkRecord(
            tenant_id=tenant_id,
            corpus_generation_id=gen_id,
            chunk_id=chunk_id,
            created_at=t0,
            vector_indexed_at=None,
        )

        async with AsyncSession(engine, expire_on_commit=False) as session:
            async with session.begin():
                await session.execute(
                    text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                    {"tid": str(tenant_id)},
                )
                await session.execute(
                    text(
                        "SELECT pg_advisory_xact_lock("
                        "pg_catalog.hashtext('aegisops:phase6:kb:tenant/v1'), "
                        "pg_catalog.hashtext(:tid))"
                    ),
                    {"tid": str(tenant_id)},
                )
                plan_id = (
                    await session.execute(text("SELECT id FROM public.plans LIMIT 1"))
                ).scalar_one_or_none()
                if plan_id is None:
                    plan_id = uuid4()
                    await session.execute(
                        text(
                            "INSERT INTO public.plans (id, name, slug, max_seats, created_at, updated_at) "
                            "VALUES (:id, 'C1R1 Plan', 'c1r1-plan', 10, :t, :t)"
                        ),
                        {"id": plan_id, "t": t0},
                    )
                session.add(
                    Tenant(
                        id=tenant_id,
                        name="C1-R1 Live Tenant",
                        slug=f"c1r1-{suffix}",
                        plan_id=plan_id,
                        created_at=t0,
                        updated_at=t0,
                    )
                )
                await session.flush()

                session.add(source_rec)
                await session.flush()
                session.add(doc_rec)
                await session.flush()
                session.add(chunk_rec)
                await session.flush()
                session.add(gen_rec)
                await session.flush()

                await session.execute(
                    text(
                        "SELECT set_config('app.kb_expected_state_revision', '0', true)"
                    )
                )
                await session.execute(
                    text(
                        "SELECT set_config('app.kb_expected_claim_token', :tok, true)"
                    ),
                    {"tok": str(claim_tok)},
                )
                session.add(membership_rec)
                await session.flush()

                gen_rec.state = "VERIFYING"
                gen_rec.state_revision = Decimal(1)
                gen_rec.verified_at = t1
                gen_rec.verified_chunk_count = 1
                gen_rec.verification_receipt_bytes = ver_receipt
                gen_rec.verification_receipt_sha256 = _sha256_hex(ver_receipt)
                gen_rec.updated_at = t1
                await session.flush()

                await session.execute(
                    text(
                        "SELECT set_config('app.kb_expected_state_revision', '1', true)"
                    )
                )
                gen_rec.state = "ACTIVE"
                gen_rec.state_revision = Decimal(2)
                gen_rec.claim_token = None
                gen_rec.claimed_by = None
                gen_rec.claimed_at = None
                gen_rec.claim_expires_at = None
                gen_rec.activated_at = t2
                gen_rec.updated_at = t2
                await session.flush()

        # Fresh session SELECT: hydrate live asyncpg rows and project all 5 contracts
        async with AsyncSession(engine, expire_on_commit=False) as session:
            async with session.begin():
                await session.execute(
                    text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                    {"tid": str(tenant_id)},
                )
                db_src = (
                    await session.execute(
                        select(KBSourceRecord).where(
                            KBSourceRecord.tenant_id == tenant_id,
                            KBSourceRecord.source_id == source_id,
                        )
                    )
                ).scalar_one()
                db_doc = (
                    await session.execute(
                        select(KBDocumentRevisionRecord).where(
                            KBDocumentRevisionRecord.tenant_id == tenant_id,
                            KBDocumentRevisionRecord.document_revision_id == doc_id,
                        )
                    )
                ).scalar_one()
                db_chk = (
                    await session.execute(
                        select(KBChunkRecord).where(
                            KBChunkRecord.tenant_id == tenant_id,
                            KBChunkRecord.chunk_id == chunk_id,
                        )
                    )
                ).scalar_one()
                db_gen = (
                    await session.execute(
                        select(KBCorpusGenerationRecord).where(
                            KBCorpusGenerationRecord.tenant_id == tenant_id,
                            KBCorpusGenerationRecord.corpus_generation_id == gen_id,
                        )
                    )
                ).scalar_one()
                db_mem = (
                    await session.execute(
                        select(KBGenerationChunkRecord).where(
                            KBGenerationChunkRecord.tenant_id == tenant_id,
                            KBGenerationChunkRecord.corpus_generation_id == gen_id,
                            KBGenerationChunkRecord.chunk_id == chunk_id,
                        )
                    )
                ).scalar_one()

        # Confirm asyncpg actually hydrated pgproto.UUID (not stdlib UUID) on live PG16
        assert type(db_src.tenant_id) is not UUID
        assert type(db_gen.eligible_document_revision_ids[0]) is not UUID
        assert type(db_gen.eligible_chunk_ids[0]) is not UUID

        p_src = project_source_record(db_src)
        p_doc = project_document_revision_record(db_doc)
        p_chk = project_chunk_record(db_chk, document_revision=db_doc)
        p_gen = project_corpus_generation_record(db_gen)
        p_cit = reconstruct_citation_from_records(
            source=db_src,
            document_revision=db_doc,
            chunk=db_chk,
            corpus_generation=db_gen,
            membership=db_mem,
            excerpt="Queue stable.",
        )

        for strict_u in (
            p_src.tenant_id,
            p_src.source_id,
            p_doc.document_revision_id,
            p_chk.chunk_id,
            p_gen.corpus_generation_id,
            p_gen.eligible_document_revision_ids[0],
            p_cit.tenant_id,
            p_cit.chunk_id,
        ):
            assert type(strict_u) is UUID  # noqa: E721

        verify_citation_binding(
            p_cit,
            source=p_src,
            document_revision=p_doc,
            chunk=p_chk,
            corpus_generation=p_gen,
        )
        verify_knowledge_policy_contract_compatibility(policy, corpus_generation=p_gen)

        for item in (p_src, p_doc, p_chk, p_gen, p_cit):
            wire = serialize_knowledge_contract(item)
            restored = deserialize_knowledge_contract(wire, type(item))
            assert serialize_knowledge_contract(restored) == wire
    finally:
        if engine is not None:
            await engine.dispose()
        if created:
            await maint.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
                db_name,
            )
            await maint.execute(f"DROP DATABASE IF EXISTS {_ident(db_name)}")
            assert not await maint.fetchval(
                "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)", db_name
            )
        await maint.close()
