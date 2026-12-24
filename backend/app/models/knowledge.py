"""SQLAlchemy record models and pure contract projectors for Phase 6 knowledge metadata.

Implements Task 6.4-C1 against approved Task 6.4-D1-R1 and Task 6.4-M1
(`20261223_0006_phase6_knowledge_metadata.py`):
1. Declares the exact five additive KB tables on foundation `Base.metadata` with
   zero ORM relationships, zero cascades, and 1:1 column/constraint/index parity.
2. Provides pure, fail-closed ORM-to-contract projectors and citation
   reconstruction reusing approved Task 6.2/6.3 identity functions, contracts,
   binding verifier, and canonical codecs without database or network I/O.
"""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
import hashlib
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    PrimaryKeyConstraint,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Mapped, mapped_column

from app.knowledge.identity import (
    MAX_UINT64,
    KnowledgeContractError,
    compute_chunk_text_sha256,
    compute_content_sha256,
    compute_corpus_manifest_fingerprint,
)

from .base import Base

if TYPE_CHECKING:
    from app.knowledge.contracts import (
        CorpusGenerationContract,
        KnowledgeChunkContract,
        KnowledgeCitationContract,
        KnowledgeDocumentRevisionContract,
        KnowledgeSourceContract,
    )

__all__ = [
    "KBSourceRecord",
    "KBDocumentRevisionRecord",
    "KBChunkRecord",
    "KBCorpusGenerationRecord",
    "KBGenerationChunkRecord",
    "KB_ORM_MODELS",
    "project_source_record",
    "project_document_revision_record",
    "project_chunk_record",
    "project_corpus_generation_record",
    "reconstruct_citation_from_records",
]


class KBSourceRecord(Base):
    """Tenant-owned approved knowledge source registry with one-way soft delete."""

    __tablename__ = "kb_sources"
    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "source_id", name="pk_kb_sources"),
        UniqueConstraint(
            "tenant_id",
            "source_type",
            "canonical_source_key",
            name="uq_kb_sources_tenant_key",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_kb_sources_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "schema_version = 'phase6-knowledge-source/1.0'",
            name="ck_kb_sources_schema",
        ),
        CheckConstraint(
            "source_type IN ('local_incident_postmortem','reviewed_runbook','sanitized_operational_note')",
            name="ck_kb_sources_type",
        ),
        CheckConstraint(
            "canonical_source_key ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'",
            name="ck_kb_sources_identity",
        ),
        CheckConstraint(
            "char_length(title) BETWEEN 1 AND 256",
            name="ck_kb_sources_title",
        ),
        CheckConstraint(
            "isfinite(created_at) AND isfinite(updated_at) AND created_at <= updated_at",
            name="ck_kb_sources_times",
        ),
        CheckConstraint(
            "(NOT is_deleted AND deleted_at IS NULL) OR (is_deleted AND deleted_at IS NOT NULL AND isfinite(deleted_at) AND created_at <= deleted_at AND deleted_at <= updated_at)",
            name="ck_kb_sources_soft_delete",
        ),
    )

    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    source_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    schema_version: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        server_default=text("'phase6-knowledge-source/1.0'"),
    )
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    canonical_source_key: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    is_deleted: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class KBDocumentRevisionRecord(Base):
    """Append-only immutable redacted knowledge document revision with provenance."""

    __tablename__ = "kb_document_revisions"
    __table_args__ = (
        PrimaryKeyConstraint(
            "tenant_id", "document_revision_id", name="pk_kb_document_revisions"
        ),
        UniqueConstraint(
            "tenant_id",
            "source_id",
            "source_revision",
            name="uq_kb_doc_rev_source_revision",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_kb_doc_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "source_id"],
            ["kb_sources.tenant_id", "kb_sources.source_id"],
            name="fk_kb_doc_source",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "schema_version = 'phase6-knowledge-document-revision/1.0'",
            name="ck_kb_doc_schema",
        ),
        CheckConstraint(
            "source_revision ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND tokenizer_revision ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'",
            name="ck_kb_doc_identifiers",
        ),
        CheckConstraint(
            "content_sha256 ~ '^[0-9a-f]{64}$' AND raw_source_sha256 ~ '^[0-9a-f]{64}$' AND redaction_policy_fingerprint ~ '^[0-9a-f]{64}$' AND knowledge_policy_fingerprint ~ '^[0-9a-f]{64}$' AND eligibility_receipt_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_kb_doc_hashes",
        ),
        CheckConstraint(
            "byte_length BETWEEN 1 AND 262144 AND byte_length = octet_length(sanitized_content_bytes) AND content_sha256 = encode(pg_catalog.sha256(sanitized_content_bytes),'hex')",
            name="ck_kb_doc_bytes",
        ),
        CheckConstraint(
            "octet_length(eligibility_receipt_bytes) BETWEEN 1 AND 65536 AND eligibility_receipt_sha256 = encode(pg_catalog.sha256(eligibility_receipt_bytes),'hex')",
            name="ck_kb_doc_eligibility",
        ),
        CheckConstraint(
            "isfinite(created_at) AND isfinite(reviewed_at) AND isfinite(available_at) AND created_at <= reviewed_at AND reviewed_at <= available_at",
            name="ck_kb_doc_times",
        ),
        CheckConstraint(
            "resolved_at IS NULL OR (isfinite(resolved_at) AND created_at <= resolved_at AND resolved_at <= available_at)",
            name="ck_kb_doc_resolved",
        ),
        CheckConstraint(
            "(valid_from IS NULL AND valid_until IS NULL) OR (valid_from IS NOT NULL AND valid_until IS NOT NULL AND isfinite(valid_from) AND isfinite(valid_until) AND valid_from <= valid_until)",
            name="ck_kb_doc_validity",
        ),
    )

    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    document_revision_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    source_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        server_default=text("'phase6-knowledge-document-revision/1.0'"),
    )
    source_revision: Mapped[str] = mapped_column(String(128), nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_source_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    redaction_policy_fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    knowledge_policy_fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    byte_length: Mapped[int] = mapped_column(Integer, nullable=False)
    sanitized_content_bytes: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    tokenizer_revision: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    reviewed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    available_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    valid_from: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    valid_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    eligibility_receipt_bytes: Mapped[bytes] = mapped_column(
        LargeBinary, nullable=False
    )
    eligibility_receipt_sha256: Mapped[str] = mapped_column(String(64), nullable=False)


class KBChunkRecord(Base):
    """Append-only immutable canonical chunk with codepoint offsets and digest."""

    __tablename__ = "kb_chunks"
    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "chunk_id", name="pk_kb_chunks"),
        UniqueConstraint(
            "tenant_id",
            "document_revision_id",
            "chunk_policy_fingerprint",
            "chunk_index",
            name="uq_kb_chunks_doc_policy_idx",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_kb_chunks_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "document_revision_id"],
            [
                "kb_document_revisions.tenant_id",
                "kb_document_revisions.document_revision_id",
            ],
            name="fk_kb_chunks_doc",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "schema_version = 'phase6-knowledge-chunk/1.0'",
            name="ck_kb_chunks_schema",
        ),
        CheckConstraint(
            "chunk_policy_fingerprint ~ '^[0-9a-f]{64}$' AND chunk_text_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_kb_chunks_hashes",
        ),
        CheckConstraint(
            "tokenizer_revision ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND embedding_revision ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'",
            name="ck_kb_chunks_identifiers",
        ),
        CheckConstraint(
            "chunk_index BETWEEN 0 AND 511 AND char_start >= 0 AND char_end <= 262144 AND char_end > char_start AND char_end-char_start = char_length(chunk_text)",
            name="ck_kb_chunks_offsets",
        ),
        CheckConstraint(
            "token_count BETWEEN 1 AND 512 AND char_length(chunk_text) BETWEEN 1 AND 4096 AND octet_length(chunk_text) <= 16384 AND (section_path IS NULL OR char_length(section_path) BETWEEN 1 AND 256)",
            name="ck_kb_chunks_bounds",
        ),
        CheckConstraint(
            "chunk_text_sha256 = encode(pg_catalog.sha256(convert_to(chunk_text,'UTF8')),'hex')",
            name="ck_kb_chunks_digest",
        ),
    )

    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    chunk_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    document_revision_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        server_default=text("'phase6-knowledge-chunk/1.0'"),
    )
    chunk_policy_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    char_start: Mapped[int] = mapped_column(Integer, nullable=False)
    char_end: Mapped[int] = mapped_column(Integer, nullable=False)
    section_path: Mapped[str | None] = mapped_column(String(256), nullable=True)
    token_count: Mapped[int] = mapped_column(Integer, nullable=False)
    tokenizer_revision: Mapped[str] = mapped_column(String(128), nullable=False)
    embedding_revision: Mapped[str] = mapped_column(String(128), nullable=False)
    chunk_text: Mapped[str] = mapped_column(Text, nullable=False)
    chunk_text_sha256: Mapped[str] = mapped_column(String(64), nullable=False)


class KBCorpusGenerationRecord(Base):
    """Guarded corpus generation lifecycle registry with fencing and proof pins."""

    __tablename__ = "kb_corpus_generations"
    __table_args__ = (
        PrimaryKeyConstraint(
            "tenant_id", "corpus_generation_id", name="pk_kb_corpus_generations"
        ),
        UniqueConstraint(
            "tenant_id", "activation_epoch", name="uq_kb_corpus_gen_tenant_epoch"
        ),
        UniqueConstraint(
            "tenant_id", "ingestion_job_id", name="uq_kb_corpus_gen_tenant_job"
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_kb_gen_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "schema_version = 'phase6-corpus-generation/1.0'",
            name="ck_kb_gen_schema",
        ),
        CheckConstraint(
            "activation_epoch BETWEEN 1 AND 18446744073709551615 AND scale(activation_epoch)=0",
            name="ck_kb_gen_epoch",
        ),
        CheckConstraint(
            "state_revision BETWEEN 0 AND 18446744073709551615 AND scale(state_revision)=0",
            name="ck_kb_gen_revision",
        ),
        CheckConstraint(
            "state IN ('STAGING','VERIFYING','ACTIVE','SUPERSEDED','FAILED','RETIRED')",
            name="ck_kb_gen_state",
        ),
        CheckConstraint(
            "cardinality(eligible_document_revision_ids) BETWEEN 0 AND 256 AND cardinality(eligible_chunk_ids) BETWEEN 0 AND 4096 AND eligible_chunk_count=cardinality(eligible_chunk_ids) AND (cardinality(eligible_document_revision_ids)=0)=(eligible_chunk_count=0)",
            name="ck_kb_gen_manifest_sizes",
        ),
        CheckConstraint(
            "corpus_document_bytes BETWEEN 0 AND 16777216 AND corpus_chunk_bytes BETWEEN 0 AND 16777216 AND corpus_document_bytes+corpus_chunk_bytes <= 16777216 AND (eligible_chunk_count=0)=(corpus_document_bytes=0) AND (eligible_chunk_count=0)=(corpus_chunk_bytes=0)",
            name="ck_kb_gen_byte_caps",
        ),
        CheckConstraint(
            "knowledge_policy_fingerprint ~ '^[0-9a-f]{64}$' AND chunk_policy_fingerprint ~ '^[0-9a-f]{64}$' AND embedding_artifact_sha256 ~ '^[0-9a-f]{64}$' AND index_config_fingerprint ~ '^[0-9a-f]{64}$' AND corpus_manifest_fingerprint ~ '^[0-9a-f]{64}$' AND eligibility_receipt_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_kb_gen_hashes",
        ),
        CheckConstraint(
            "octet_length(eligibility_receipt_bytes) BETWEEN 1 AND 65536 AND eligibility_receipt_sha256 = encode(pg_catalog.sha256(eligibility_receipt_bytes),'hex')",
            name="ck_kb_gen_eligibility",
        ),
        CheckConstraint(
            "tokenizer_revision ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND embedding_model_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND embedding_revision ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND embedding_dimension=1024 AND embedding_model_id='BAAI/bge-m3'",
            name="ck_kb_gen_pins",
        ),
        CheckConstraint(
            "isfinite(created_at) AND isfinite(updated_at) AND isfinite(eligibility_cutoff) AND eligibility_cutoff <= created_at AND created_at <= updated_at",
            name="ck_kb_gen_times",
        ),
        CheckConstraint(
            "attempt_count BETWEEN 1 AND 3",
            name="ck_kb_gen_attempt",
        ),
        CheckConstraint(
            "((state IN ('STAGING','VERIFYING')) AND claim_token IS NOT NULL AND claimed_by IS NOT NULL AND claimed_at IS NOT NULL AND claim_expires_at IS NOT NULL AND isfinite(claimed_at) AND isfinite(claim_expires_at) AND created_at <= claimed_at AND claim_expires_at >= claimed_at + interval '1 second' AND claim_expires_at <= claimed_at + interval '300 seconds') OR ((state NOT IN ('STAGING','VERIFYING')) AND claim_token IS NULL AND claimed_by IS NULL AND claimed_at IS NULL AND claim_expires_at IS NULL)",
            name="ck_kb_gen_claim",
        ),
        CheckConstraint(
            "claimed_by IS NULL OR claimed_by ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'",
            name="ck_kb_gen_owner",
        ),
        CheckConstraint(
            "(verified_at IS NULL AND verified_chunk_count IS NULL AND verification_receipt_bytes IS NULL AND verification_receipt_sha256 IS NULL) OR (verified_at IS NOT NULL AND verified_chunk_count IS NOT NULL AND verification_receipt_bytes IS NOT NULL AND verification_receipt_sha256 IS NOT NULL AND isfinite(verified_at) AND created_at <= verified_at AND verified_at <= updated_at AND verified_chunk_count=eligible_chunk_count AND octet_length(verification_receipt_bytes) BETWEEN 1 AND 65536 AND verification_receipt_sha256 = encode(pg_catalog.sha256(verification_receipt_bytes),'hex'))",
            name="ck_kb_gen_proof_tuple",
        ),
        CheckConstraint(
            "(state IN ('STAGING','FAILED') AND verified_at IS NULL) OR (state='VERIFYING') OR (state IN ('ACTIVE','SUPERSEDED','RETIRED') AND verified_at IS NOT NULL)",
            name="ck_kb_gen_proof_state",
        ),
        CheckConstraint(
            "(state IN ('ACTIVE','SUPERSEDED','RETIRED') AND activated_at IS NOT NULL AND isfinite(activated_at) AND verified_at <= activated_at AND activated_at <= updated_at) OR (state IN ('STAGING','VERIFYING','FAILED') AND activated_at IS NULL)",
            name="ck_kb_gen_activated",
        ),
        CheckConstraint(
            "(state='FAILED' AND failed_at IS NOT NULL AND isfinite(failed_at) AND created_at <= failed_at AND failed_at <= updated_at AND failure_code IS NOT NULL AND failure_code IN ('INDEX_WORK_FAILED','INDEX_PROOF_INVALID','SOURCE_REVOKED','MANIFEST_INVALID','LEASE_EXPIRED','ATTEMPT_EXHAUSTED','CANCELLED')) OR (state<>'FAILED' AND failed_at IS NULL AND failure_code IS NULL)",
            name="ck_kb_gen_failure",
        ),
        Index(
            "uq_kb_corpus_gen_one_active_per_tenant",
            "tenant_id",
            unique=True,
            postgresql_where=text("state = 'ACTIVE'"),
        ),
        Index(
            "idx_kb_gen_recoverable",
            "tenant_id",
            "claim_expires_at",
            "activation_epoch",
            unique=False,
            postgresql_where=text("state IN ('STAGING','VERIFYING')"),
        ),
        Index(
            "idx_kb_gen_activated_epoch",
            "tenant_id",
            "activation_epoch",
            unique=False,
            postgresql_where=text("activated_at IS NOT NULL"),
        ),
    )

    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    corpus_generation_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    ingestion_job_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        server_default=text("'phase6-corpus-generation/1.0'"),
    )
    activation_epoch: Mapped[Decimal] = mapped_column(Numeric, nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    state_revision: Mapped[Decimal] = mapped_column(
        Numeric, nullable=False, server_default=text("0")
    )
    eligible_document_revision_ids: Mapped[list[UUID]] = mapped_column(
        postgresql.ARRAY(postgresql.UUID(as_uuid=True)), nullable=False
    )
    eligible_chunk_ids: Mapped[list[UUID]] = mapped_column(
        postgresql.ARRAY(postgresql.UUID(as_uuid=True)), nullable=False
    )
    eligible_chunk_count: Mapped[int] = mapped_column(Integer, nullable=False)
    corpus_document_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    corpus_chunk_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    knowledge_policy_fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    chunk_policy_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    tokenizer_revision: Mapped[str] = mapped_column(String(128), nullable=False)
    embedding_model_id: Mapped[str] = mapped_column(String(128), nullable=False)
    embedding_revision: Mapped[str] = mapped_column(String(128), nullable=False)
    embedding_artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    embedding_dimension: Mapped[int] = mapped_column(Integer, nullable=False)
    index_config_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    corpus_manifest_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    eligibility_cutoff: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    eligibility_receipt_bytes: Mapped[bytes] = mapped_column(
        LargeBinary, nullable=False
    )
    eligibility_receipt_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    claim_token: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    claimed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    claimed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    claim_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    verified_chunk_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    verification_receipt_bytes: Mapped[bytes | None] = mapped_column(
        LargeBinary, nullable=True
    )
    verification_receipt_sha256: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    activated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    failed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    failure_code: Mapped[str | None] = mapped_column(String(32), nullable=True)


class KBGenerationChunkRecord(Base):
    """Append-only generation membership bridge (never readiness authority in 6.4)."""

    __tablename__ = "kb_generation_chunks"
    __table_args__ = (
        PrimaryKeyConstraint(
            "tenant_id",
            "corpus_generation_id",
            "chunk_id",
            name="pk_kb_generation_chunks",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_kb_gen_chunks_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "corpus_generation_id"],
            [
                "kb_corpus_generations.tenant_id",
                "kb_corpus_generations.corpus_generation_id",
            ],
            name="fk_kb_gen_chunks_generation",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "chunk_id"],
            ["kb_chunks.tenant_id", "kb_chunks.chunk_id"],
            name="fk_kb_gen_chunks_chunk",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "isfinite(created_at) AND (vector_indexed_at IS NULL OR (isfinite(vector_indexed_at) AND vector_indexed_at >= created_at))",
            name="ck_kb_gen_chunks_times",
        ),
        Index(
            "idx_kb_gen_chunks_chunk",
            "tenant_id",
            "chunk_id",
            unique=False,
        ),
    )

    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    corpus_generation_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    chunk_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    vector_indexed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


KB_ORM_MODELS: tuple[type[Base], ...] = (
    KBSourceRecord,
    KBDocumentRevisionRecord,
    KBChunkRecord,
    KBCorpusGenerationRecord,
    KBGenerationChunkRecord,
)


# ============================================================================
# PURE FAIL-CLOSED ORM-TO-CONTRACT PROJECTORS & CITATION RECONSTRUCTION
# ============================================================================


def _require_strict_uuid(value: object, label: str) -> UUID:
    """Return an exact stdlib uuid.UUID, accepting only stdlib UUID or asyncpg's pgproto UUID."""
    if type(value) is UUID:  # noqa: E721
        return value
    if (
        isinstance(value, UUID)
        and type(value).__module__ == "asyncpg.pgproto.pgproto"
        and type(value).__name__ == "UUID"
    ):
        return UUID(bytes=value.bytes)
    raise KnowledgeContractError(f"{label} must be a strict UUID")


def _require_uint64_integer(value: Decimal | int, label: str, *, minimum: int) -> int:
    if isinstance(value, bool):
        raise KnowledgeContractError(f"{label} must not be boolean")
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise KnowledgeContractError(f"{label} must be finite")
        if value != value.to_integral_value() or value.as_tuple().exponent != 0:
            raise KnowledgeContractError(
                f"{label} must be an exact integer with scale 0"
            )
        parsed = int(value)
    elif type(value) is int:  # noqa: E721
        parsed = value
    else:
        raise KnowledgeContractError(f"{label} must be an integer or exact Decimal")
    if parsed < minimum or parsed > MAX_UINT64:
        raise KnowledgeContractError(
            f"{label} out of uint64 range [{minimum}, {MAX_UINT64}]"
        )
    return parsed


def _verify_sha256_bytes(raw: bytes, expected_hex: str, label: str) -> None:
    from app.knowledge.contracts import KnowledgeBindingError

    if type(raw) is not bytes or len(raw) == 0:  # noqa: E721
        raise KnowledgeContractError(f"{label} bytes must be non-empty bytes")
    if hashlib.sha256(raw).hexdigest() != expected_hex:
        raise KnowledgeBindingError(f"{label} digest mismatch")


def project_source_record(record: KBSourceRecord) -> KnowledgeSourceContract:
    """Project and strictly revalidate a KBSourceRecord to KnowledgeSourceContract."""
    from app.knowledge.contracts import (
        KnowledgeSourceContract,
        KnowledgeSourceType,
        deserialize_knowledge_contract,
        serialize_knowledge_contract,
    )

    if not isinstance(record, KBSourceRecord):
        raise KnowledgeContractError("Expected KBSourceRecord")
    if record.schema_version != "phase6-knowledge-source/1.0":
        raise KnowledgeContractError("Unsupported kb_sources schema_version")
    source_id = _require_strict_uuid(record.source_id, "source_id")
    tenant_id = _require_strict_uuid(record.tenant_id, "tenant_id")
    try:
        source_type = KnowledgeSourceType(record.source_type)
        contract = KnowledgeSourceContract(
            schema_version="phase6-knowledge-source/1.0",
            source_id=source_id,
            tenant_id=tenant_id,
            source_type=source_type,
            canonical_source_key=record.canonical_source_key,
            title=record.title,
            is_deleted=record.is_deleted,
            deleted_at=record.deleted_at,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )
        wire = serialize_knowledge_contract(contract)
        return deserialize_knowledge_contract(wire, KnowledgeSourceContract)
    except KnowledgeContractError:
        raise
    except Exception as exc:
        raise KnowledgeContractError(
            "Invalid KBSourceRecord contract projection"
        ) from exc


def project_document_revision_record(
    record: KBDocumentRevisionRecord,
) -> KnowledgeDocumentRevisionContract:
    """Project and verify canonical bytes, hashes, and identity for a document revision."""
    from app.knowledge.contracts import (
        KnowledgeBindingError,
        KnowledgeDocumentRevisionContract,
        deserialize_knowledge_contract,
        serialize_knowledge_contract,
    )

    if not isinstance(record, KBDocumentRevisionRecord):
        raise KnowledgeContractError("Expected KBDocumentRevisionRecord")
    if record.schema_version != "phase6-knowledge-document-revision/1.0":
        raise KnowledgeContractError("Unsupported kb_document_revisions schema_version")
    document_revision_id = _require_strict_uuid(
        record.document_revision_id, "document_revision_id"
    )
    tenant_id = _require_strict_uuid(record.tenant_id, "tenant_id")
    source_id = _require_strict_uuid(record.source_id, "source_id")
    if type(record.sanitized_content_bytes) is not bytes:  # noqa: E721
        raise KnowledgeContractError("sanitized_content_bytes must be bytes")
    if record.byte_length != len(record.sanitized_content_bytes):
        raise KnowledgeBindingError(
            "Document revision byte_length mismatches sanitized_content_bytes"
        )
    try:
        record.sanitized_content_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise KnowledgeContractError(
            "sanitized_content_bytes is not valid UTF-8"
        ) from exc
    if compute_content_sha256(record.sanitized_content_bytes) != record.content_sha256:
        raise KnowledgeBindingError(
            "Document revision content_sha256 mismatches sanitized_content_bytes"
        )
    _verify_sha256_bytes(
        record.eligibility_receipt_bytes,
        record.eligibility_receipt_sha256,
        "document eligibility_receipt",
    )
    try:
        contract = KnowledgeDocumentRevisionContract(
            schema_version="phase6-knowledge-document-revision/1.0",
            document_revision_id=document_revision_id,
            tenant_id=tenant_id,
            source_id=source_id,
            source_revision=record.source_revision,
            content_sha256=record.content_sha256,
            redaction_policy_fingerprint=record.redaction_policy_fingerprint,
            byte_length=record.byte_length,
            tokenizer_revision=record.tokenizer_revision,
            created_at=record.created_at,
        )
        wire = serialize_knowledge_contract(contract)
        return deserialize_knowledge_contract(wire, KnowledgeDocumentRevisionContract)
    except KnowledgeContractError:
        raise
    except Exception as exc:
        raise KnowledgeContractError(
            "Invalid KBDocumentRevisionRecord contract projection"
        ) from exc


def project_chunk_record(
    record: KBChunkRecord,
    *,
    document_revision: KBDocumentRevisionRecord,
) -> KnowledgeChunkContract:
    """Project KBChunkRecord using tenant-scoped document FK and exact codepoint slice."""
    from app.knowledge.contracts import (
        KnowledgeBindingError,
        KnowledgeChunkContract,
        deserialize_knowledge_contract,
        serialize_knowledge_contract,
    )

    if not isinstance(record, KBChunkRecord):
        raise KnowledgeContractError("Expected KBChunkRecord")
    if not isinstance(document_revision, KBDocumentRevisionRecord):
        raise KnowledgeContractError("Expected KBDocumentRevisionRecord")
    if record.schema_version != "phase6-knowledge-chunk/1.0":
        raise KnowledgeContractError("Unsupported kb_chunks schema_version")
    doc_contract = project_document_revision_record(document_revision)
    tenant_id = _require_strict_uuid(record.tenant_id, "tenant_id")
    chunk_id = _require_strict_uuid(record.chunk_id, "chunk_id")
    document_revision_id = _require_strict_uuid(
        record.document_revision_id, "document_revision_id"
    )
    if (
        tenant_id != doc_contract.tenant_id
        or document_revision_id != doc_contract.document_revision_id
    ):
        raise KnowledgeBindingError(
            "Chunk tenant_id or document_revision_id mismatches parent document revision"
        )
    if record.tokenizer_revision != document_revision.tokenizer_revision:
        raise KnowledgeBindingError(
            "Chunk tokenizer_revision mismatches parent document revision"
        )
    canonical_text = document_revision.sanitized_content_bytes.decode("utf-8")
    if (
        record.char_start < 0
        or record.char_end <= record.char_start
        or record.char_end > len(canonical_text)
    ):
        raise KnowledgeBindingError(
            "Chunk codepoint offsets out of bounds for parent document text"
        )
    if record.char_end - record.char_start != len(record.chunk_text):
        raise KnowledgeBindingError(
            "Chunk offset span does not equal codepoint length of chunk_text"
        )
    if canonical_text[record.char_start : record.char_end] != record.chunk_text:
        raise KnowledgeBindingError(
            "Chunk text does not match exact parent document codepoint slice"
        )
    if compute_chunk_text_sha256(record.chunk_text) != record.chunk_text_sha256:
        raise KnowledgeBindingError("Chunk chunk_text_sha256 mismatches chunk_text")
    try:
        contract = KnowledgeChunkContract(
            schema_version="phase6-knowledge-chunk/1.0",
            chunk_id=chunk_id,
            tenant_id=tenant_id,
            source_id=doc_contract.source_id,
            document_revision_id=document_revision_id,
            chunk_policy_fingerprint=record.chunk_policy_fingerprint,
            chunk_index=record.chunk_index,
            char_start=record.char_start,
            char_end=record.char_end,
            section_path=record.section_path,
            token_count=record.token_count,
            tokenizer_revision=record.tokenizer_revision,
            embedding_revision=record.embedding_revision,
            chunk_text=record.chunk_text,
            chunk_text_sha256=record.chunk_text_sha256,
        )
        wire = serialize_knowledge_contract(contract)
        return deserialize_knowledge_contract(wire, KnowledgeChunkContract)
    except KnowledgeContractError:
        raise
    except Exception as exc:
        raise KnowledgeContractError(
            "Invalid KBChunkRecord contract projection"
        ) from exc


def project_corpus_generation_record(
    record: KBCorpusGenerationRecord,
) -> CorpusGenerationContract:
    """Project KBCorpusGenerationRecord and verify uint64 bounds, manifest, and proof pins."""
    from app.knowledge.contracts import (
        CorpusGenerationContract,
        CorpusGenerationState,
        KnowledgeBindingError,
        deserialize_knowledge_contract,
        serialize_knowledge_contract,
    )

    if not isinstance(record, KBCorpusGenerationRecord):
        raise KnowledgeContractError("Expected KBCorpusGenerationRecord")
    if record.schema_version != "phase6-corpus-generation/1.0":
        raise KnowledgeContractError("Unsupported kb_corpus_generations schema_version")
    tenant_id = _require_strict_uuid(record.tenant_id, "tenant_id")
    corpus_generation_id = _require_strict_uuid(
        record.corpus_generation_id, "corpus_generation_id"
    )
    epoch = _require_uint64_integer(
        record.activation_epoch, "activation_epoch", minimum=1
    )
    _require_uint64_integer(record.state_revision, "state_revision", minimum=0)
    _verify_sha256_bytes(
        record.eligibility_receipt_bytes,
        record.eligibility_receipt_sha256,
        "generation eligibility_receipt",
    )
    if record.verification_receipt_bytes is not None:
        if record.verification_receipt_sha256 is None:
            raise KnowledgeBindingError("Missing verification_receipt_sha256")
        _verify_sha256_bytes(
            record.verification_receipt_bytes,
            record.verification_receipt_sha256,
            "generation verification_receipt",
        )
    elif record.verification_receipt_sha256 is not None:
        raise KnowledgeBindingError("Missing verification_receipt_bytes")

    if not isinstance(record.eligible_document_revision_ids, (list, tuple)):
        raise KnowledgeContractError(
            "eligible_document_revision_ids must be a list or tuple of UUIDs"
        )
    if not isinstance(record.eligible_chunk_ids, (list, tuple)):
        raise KnowledgeContractError(
            "eligible_chunk_ids must be a list or tuple of UUIDs"
        )
    revs = tuple(
        _require_strict_uuid(u, "eligible_document_revision_ids")
        for u in record.eligible_document_revision_ids
    )
    chunks = tuple(
        _require_strict_uuid(u, "eligible_chunk_ids") for u in record.eligible_chunk_ids
    )
    if [str(u) for u in revs] != sorted(str(u) for u in revs):
        raise KnowledgeBindingError(
            "eligible_document_revision_ids must be strictly sorted"
        )
    if [str(u) for u in chunks] != sorted(str(u) for u in chunks):
        raise KnowledgeBindingError("eligible_chunk_ids must be strictly sorted")
    if len(chunks) != record.eligible_chunk_count:
        raise KnowledgeBindingError(
            "eligible_chunk_count mismatches len(eligible_chunk_ids)"
        )
    expected_manifest_fp = compute_corpus_manifest_fingerprint(
        tenant_id,
        revs,
        chunks,
        record.embedding_model_id,
        record.embedding_artifact_sha256,
        record.index_config_fingerprint,
    )
    if expected_manifest_fp != record.corpus_manifest_fingerprint:
        raise KnowledgeBindingError(
            "corpus_manifest_fingerprint mismatches pinned manifest"
        )
    try:
        contract = CorpusGenerationContract(
            schema_version="phase6-corpus-generation/1.0",
            corpus_generation_id=corpus_generation_id,
            tenant_id=tenant_id,
            activation_epoch=epoch,
            state=CorpusGenerationState(record.state),
            eligible_document_revision_ids=revs,
            eligible_chunk_count=record.eligible_chunk_count,
            embedding_model_id=record.embedding_model_id,
            embedding_artifact_sha256=record.embedding_artifact_sha256,
            embedding_dimension=record.embedding_dimension,
            index_config_fingerprint=record.index_config_fingerprint,
            corpus_manifest_fingerprint=record.corpus_manifest_fingerprint,
            created_at=record.created_at,
            activated_at=record.activated_at,
        )
        wire = serialize_knowledge_contract(contract)
        return deserialize_knowledge_contract(wire, CorpusGenerationContract)
    except KnowledgeContractError:
        raise
    except Exception as exc:
        raise KnowledgeContractError(
            "Invalid KBCorpusGenerationRecord contract projection"
        ) from exc


def reconstruct_citation_from_records(
    *,
    source: KBSourceRecord,
    document_revision: KBDocumentRevisionRecord,
    chunk: KBChunkRecord,
    corpus_generation: KBCorpusGenerationRecord,
    membership: KBGenerationChunkRecord,
    excerpt: str,
) -> KnowledgeCitationContract:
    """Reconstruct and cryptographically bind a KnowledgeCitationContract from persisted rows."""
    from app.knowledge.contracts import (
        KnowledgeBindingError,
        KnowledgeCitationContract,
        deserialize_knowledge_contract,
        serialize_knowledge_contract,
        verify_citation_binding,
    )

    if not isinstance(membership, KBGenerationChunkRecord):
        raise KnowledgeContractError("Expected KBGenerationChunkRecord")
    src = project_source_record(source)
    doc = project_document_revision_record(document_revision)
    chk = project_chunk_record(chunk, document_revision=document_revision)
    gen = project_corpus_generation_record(corpus_generation)

    mem_tenant_id = _require_strict_uuid(membership.tenant_id, "membership.tenant_id")
    mem_gen_id = _require_strict_uuid(
        membership.corpus_generation_id, "membership.corpus_generation_id"
    )
    mem_chunk_id = _require_strict_uuid(membership.chunk_id, "membership.chunk_id")
    gen_chunk_ids = tuple(
        _require_strict_uuid(u, "eligible_chunk_ids")
        for u in corpus_generation.eligible_chunk_ids
    )

    if (
        mem_tenant_id != gen.tenant_id
        or mem_gen_id != gen.corpus_generation_id
        or mem_chunk_id != chk.chunk_id
    ):
        raise KnowledgeBindingError(
            "KBGenerationChunkRecord does not match tenant, generation, and chunk"
        )
    if chk.chunk_id not in gen_chunk_ids:
        raise KnowledgeBindingError(
            "Chunk is not present in corpus_generation.eligible_chunk_ids"
        )
    try:
        citation = KnowledgeCitationContract(
            schema_version="phase6-knowledge-citation/1.0",
            tenant_id=src.tenant_id,
            corpus_generation_id=gen.corpus_generation_id,
            source_id=src.source_id,
            source_type=src.source_type,
            source_revision=doc.source_revision,
            document_revision_id=doc.document_revision_id,
            chunk_id=chk.chunk_id,
            content_sha256=doc.content_sha256,
            chunk_text_sha256=chk.chunk_text_sha256,
            char_start=chk.char_start,
            char_end=chk.char_end,
            section_path=chk.section_path,
            excerpt=excerpt,
        )
    except Exception as exc:
        raise KnowledgeContractError("Invalid citation excerpt or fields") from exc

    verify_citation_binding(
        citation,
        source=src,
        document_revision=doc,
        chunk=chk,
        corpus_generation=gen,
    )
    wire = serialize_knowledge_contract(citation)
    return deserialize_knowledge_contract(wire, KnowledgeCitationContract)
