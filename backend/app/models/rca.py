"""SQLAlchemy record models for PostgreSQL-persisted Phase 5 RCA state."""

from datetime import datetime
from decimal import Decimal
from uuid import UUID

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Double,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    PrimaryKeyConstraint,
    String,
    UniqueConstraint,
    Uuid,
    desc,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base


class RCAContextSnapshotRecord(Base):
    """Append-only immutable content-addressed RCA context snapshot."""

    __tablename__ = "rca_context_snapshots"
    __table_args__ = (
        PrimaryKeyConstraint(
            "tenant_id",
            "incident_id",
            "incident_revision",
            "context_fingerprint",
            name="pk_rca_context_snapshots",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_context_snapshots_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "incident_id", "incident_revision"],
            [
                "incident_publication_intents.tenant_id",
                "incident_publication_intents.incident_id",
                "incident_publication_intents.revision",
            ],
            name="fk_rca_context_snapshots_intent",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "incident_revision = trunc(incident_revision) AND incident_revision BETWEEN 1 AND 18446744073709551615",
            name="ck_rca_context_snapshots_revision",
        ),
        CheckConstraint(
            "context_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_context_snapshots_ctx_fp",
        ),
        CheckConstraint(
            "incident_revision_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_context_snapshots_rev_fp",
        ),
        CheckConstraint(
            "handoff_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_context_snapshots_handoff_fp",
        ),
        CheckConstraint(
            "schema_version = 'rca-context/1.0'",
            name="ck_rca_context_snapshots_schema_ver",
        ),
        CheckConstraint(
            "evidence_count BETWEEN 0 AND 256 AND provider_count BETWEEN 1 AND 8",
            name="ck_rca_context_snapshots_counts",
        ),
        CheckConstraint(
            "octet_length(context_payload) BETWEEN 2 AND 2097152 AND jsonb_typeof(convert_from(context_payload, 'UTF8')::jsonb) = 'object'",
            name="ck_rca_context_snapshots_payload",
        ),
        Index(
            "ix_rca_context_snapshots_incident_created",
            "tenant_id",
            "incident_id",
            "incident_revision",
            desc("created_at"),
        ),
    )

    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    incident_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    incident_revision: Mapped[Decimal] = mapped_column(Numeric, primary_key=True)
    context_fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    environment: Mapped[str] = mapped_column(String(128), nullable=False)
    incident_revision_fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    handoff_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_count: Mapped[int] = mapped_column(Integer, nullable=False)
    provider_count: Mapped[int] = mapped_column(Integer, nullable=False)
    context_payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class RCAAnalysisRecord(Base):
    """Append-only immutable 10-field RCA analysis registration and generation record."""

    __tablename__ = "rca_analyses"
    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "analysis_id", name="pk_rca_analyses"),
        UniqueConstraint(
            "tenant_id",
            "environment",
            "incident_id",
            "incident_revision",
            "incident_revision_fingerprint",
            "handoff_fingerprint",
            "context_fingerprint",
            "policy_fingerprint",
            "algorithm_version",
            "executed_source_bundle_sha256",
            name="uq_rca_analyses_ten_field_identity",
        ),
        UniqueConstraint(
            "tenant_id",
            "incident_id",
            "generation",
            name="uq_rca_analyses_incident_generation",
        ),
        UniqueConstraint(
            "tenant_id",
            "incident_id",
            "incident_revision",
            "analysis_id",
            name="uq_rca_analyses_incident_rev_id",
        ),
        UniqueConstraint(
            "tenant_id",
            "incident_id",
            "incident_revision",
            "generation",
            "analysis_id",
            name="uq_rca_analyses_incident_rev_gen_id",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_analyses_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "incident_id", "incident_revision"],
            [
                "incident_publication_intents.tenant_id",
                "incident_publication_intents.incident_id",
                "incident_publication_intents.revision",
            ],
            name="fk_rca_analyses_intent",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "incident_id", "incident_revision", "context_fingerprint"],
            [
                "rca_context_snapshots.tenant_id",
                "rca_context_snapshots.incident_id",
                "rca_context_snapshots.incident_revision",
                "rca_context_snapshots.context_fingerprint",
            ],
            name="fk_rca_analyses_context",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "incident_revision = trunc(incident_revision) AND incident_revision BETWEEN 1 AND 18446744073709551615",
            name="ck_rca_analyses_revision",
        ),
        CheckConstraint(
            "generation = trunc(generation) AND generation BETWEEN 1 AND 18446744073709551615",
            name="ck_rca_analyses_generation",
        ),
        CheckConstraint(
            "incident_revision_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_analyses_rev_fp",
        ),
        CheckConstraint(
            "handoff_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_analyses_handoff_fp",
        ),
        CheckConstraint(
            "context_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_analyses_ctx_fp",
        ),
        CheckConstraint(
            "policy_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_analyses_policy_fp",
        ),
        CheckConstraint(
            "executed_source_bundle_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_rca_analyses_source_sha",
        ),
        CheckConstraint(
            "code_revision ~ '^[0-9a-f]{40}$'",
            name="ck_rca_analyses_code_rev",
        ),
        CheckConstraint(
            "input_schema_version = 'rca-input/1.0'",
            name="ck_rca_analyses_input_schema_ver",
        ),
        CheckConstraint(
            "octet_length(input_payload) BETWEEN 2 AND 8388608 AND jsonb_typeof(convert_from(input_payload, 'UTF8')::jsonb) = 'object'",
            name="ck_rca_analyses_input_payload",
        ),
        Index(
            "ix_rca_analyses_incident_rev_gen",
            "tenant_id",
            "incident_id",
            desc("incident_revision"),
            desc("generation"),
        ),
    )

    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    environment: Mapped[str] = mapped_column(String(128), nullable=False)
    incident_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    incident_revision: Mapped[Decimal] = mapped_column(Numeric, nullable=False)
    incident_revision_fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    handoff_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    context_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    algorithm_version: Mapped[str] = mapped_column(String(128), nullable=False)
    executed_source_bundle_sha256: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    analysis_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    generation: Mapped[Decimal] = mapped_column(Numeric, nullable=False)
    handoff_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    policy_version: Mapped[str] = mapped_column(String(128), nullable=False)
    code_revision: Mapped[str] = mapped_column(String(40), nullable=False)
    input_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    input_payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    registered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class RCAAnalysisResultRecord(Base):
    """Append-only immutable terminal RCAAnalysis outcome snapshot."""

    __tablename__ = "rca_analysis_results"
    __table_args__ = (
        PrimaryKeyConstraint(
            "tenant_id", "analysis_id", name="pk_rca_analysis_results"
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_analysis_results_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "analysis_id"],
            ["rca_analyses.tenant_id", "rca_analyses.analysis_id"],
            name="fk_rca_analysis_results_analysis",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "schema_version = 'rca-analysis/1.0'",
            name="ck_rca_analysis_results_schema_ver",
        ),
        CheckConstraint(
            "status IN ('COMPLETE', 'INSUFFICIENT_CONTEXT', 'AMBIGUOUS', 'PARTIAL_FAILURE', 'FAILED')",
            name="ck_rca_analysis_results_status",
        ),
        CheckConstraint(
            "( "
            "(status = 'COMPLETE' AND reason IS NULL) "
            "OR (status = 'INSUFFICIENT_CONTEXT' AND reason IN ("
            "'MISSING_CONTEXT', 'NO_DIRECT_SUPPORT', 'NO_CANDIDATES', "
            "'BELOW_THRESHOLD', 'TRUNCATED')) "
            "OR (status = 'AMBIGUOUS' AND reason = 'TIE_OR_MARGIN') "
            "OR (status IN ('PARTIAL_FAILURE', 'FAILED') AND reason IN ("
            "'PROVIDER_FAILURE', 'PROCESSING_FAILURE')) "
            ")",
            name="ck_rca_analysis_results_status_reason",
        ),
        CheckConstraint(
            "status <> 'COMPLETE' OR (NOT truncated AND hypothesis_count >= 1)",
            name="ck_rca_analysis_results_complete_guard",
        ),
        CheckConstraint(
            "hypothesis_count BETWEEN 0 AND 3",
            name="ck_rca_analysis_results_hyp_count",
        ),
        CheckConstraint(
            "result_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_analysis_results_fp",
        ),
        CheckConstraint(
            "octet_length(analysis_payload) BETWEEN 2 AND 4194304 AND jsonb_typeof(convert_from(analysis_payload, 'UTF8')::jsonb) = 'object'",
            name="ck_rca_analysis_results_payload",
        ),
        Index(
            "ix_rca_analysis_results_tenant_committed",
            "tenant_id",
            desc("committed_at"),
            "analysis_id",
        ),
    )

    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    analysis_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    truncated: Mapped[bool] = mapped_column(Boolean, nullable=False)
    hypothesis_count: Mapped[int] = mapped_column(Integer, nullable=False)
    result_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    analysis_payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    committed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class RCAAnalysisSupersessionRecord(Base):
    """Append-only immutable supersession audit edge between RCA analyses."""

    __tablename__ = "rca_analysis_supersessions"
    __table_args__ = (
        PrimaryKeyConstraint(
            "tenant_id",
            "superseded_analysis_id",
            name="pk_rca_analysis_supersessions",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_supersessions_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            [
                "tenant_id",
                "incident_id",
                "superseded_incident_revision",
                "superseded_generation",
                "superseded_analysis_id",
            ],
            [
                "rca_analyses.tenant_id",
                "rca_analyses.incident_id",
                "rca_analyses.incident_revision",
                "rca_analyses.generation",
                "rca_analyses.analysis_id",
            ],
            name="fk_rca_supersessions_superseded",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            [
                "tenant_id",
                "incident_id",
                "superseding_incident_revision",
                "superseding_generation",
                "superseded_by_analysis_id",
            ],
            [
                "rca_analyses.tenant_id",
                "rca_analyses.incident_id",
                "rca_analyses.incident_revision",
                "rca_analyses.generation",
                "rca_analyses.analysis_id",
            ],
            name="fk_rca_supersessions_superseding",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "( "
            "superseded_incident_revision = trunc(superseded_incident_revision) "
            "AND superseded_incident_revision BETWEEN 1 AND 18446744073709551615 "
            "AND superseded_generation = trunc(superseded_generation) "
            "AND superseded_generation BETWEEN 1 AND 18446744073709551615 "
            "AND superseding_incident_revision = trunc(superseding_incident_revision) "
            "AND superseding_incident_revision BETWEEN 1 AND 18446744073709551615 "
            "AND superseding_generation = trunc(superseding_generation) "
            "AND superseding_generation BETWEEN 1 AND 18446744073709551615 "
            ")",
            name="ck_rca_supersessions_uint64_bounds",
        ),
        CheckConstraint(
            "superseded_analysis_id <> superseded_by_analysis_id",
            name="ck_rca_supersessions_distinct",
        ),
        CheckConstraint(
            "(superseding_incident_revision > superseded_incident_revision) "
            "OR (superseding_incident_revision = superseded_incident_revision "
            "AND superseding_generation > superseded_generation)",
            name="ck_rca_supersessions_lex_order",
        ),
        CheckConstraint(
            "(supersession_reason = 'NEWER_INCIDENT_REVISION' "
            "AND superseding_incident_revision > superseded_incident_revision) "
            "OR (supersession_reason = 'AUTHORIZED_REANALYSIS' "
            "AND superseding_incident_revision = superseded_incident_revision "
            "AND superseding_generation > superseded_generation)",
            name="ck_rca_supersessions_reason_match",
        ),
        Index(
            "ix_rca_supersessions_by_superseding",
            "tenant_id",
            "incident_id",
            "superseded_by_analysis_id",
        ),
    )

    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    incident_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    superseded_analysis_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    superseded_incident_revision: Mapped[Decimal] = mapped_column(
        Numeric, nullable=False
    )
    superseded_generation: Mapped[Decimal] = mapped_column(Numeric, nullable=False)
    superseded_by_analysis_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    superseding_incident_revision: Mapped[Decimal] = mapped_column(
        Numeric, nullable=False
    )
    superseding_generation: Mapped[Decimal] = mapped_column(Numeric, nullable=False)
    supersession_reason: Mapped[str] = mapped_column(String(32), nullable=False)
    superseded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class RCAIncidentTargetRecord(Base):
    """Guarded mutable per-incident RCA lock anchor and current target pointer."""

    __tablename__ = "rca_incident_targets"
    __table_args__ = (
        PrimaryKeyConstraint(
            "tenant_id", "incident_id", name="pk_rca_incident_targets"
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_incident_targets_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "incident_id"],
            ["incidents.tenant_id", "incidents.incident_id"],
            name="fk_rca_incident_targets_incident",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            [
                "tenant_id",
                "incident_id",
                "current_incident_revision",
                "current_generation",
                "current_analysis_id",
            ],
            [
                "rca_analyses.tenant_id",
                "rca_analyses.incident_id",
                "rca_analyses.incident_revision",
                "rca_analyses.generation",
                "rca_analyses.analysis_id",
            ],
            name="fk_rca_incident_targets_current_analysis",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "last_allocated_generation = trunc(last_allocated_generation) "
            "AND last_allocated_generation BETWEEN 0 AND 18446744073709551615",
            name="ck_rca_incident_targets_last_gen",
        ),
        CheckConstraint(
            "(current_incident_revision IS NULL OR "
            "(current_incident_revision = trunc(current_incident_revision) "
            "AND current_incident_revision BETWEEN 1 AND 18446744073709551615)) "
            "AND (current_generation IS NULL OR "
            "(current_generation = trunc(current_generation) "
            "AND current_generation BETWEEN 1 AND 18446744073709551615))",
            name="ck_rca_incident_targets_current_uint64",
        ),
        CheckConstraint(
            "( "
            "(current_lifecycle_state = 'unregistered' AND last_allocated_generation = 0 "
            "AND current_incident_revision IS NULL AND current_generation IS NULL "
            "AND current_analysis_id IS NULL) "
            "OR (current_lifecycle_state IN ('pending_result', 'completed', 'terminal_failed') "
            "AND last_allocated_generation >= 1 AND current_incident_revision IS NOT NULL "
            "AND current_generation IS NOT NULL "
            "AND current_generation <= last_allocated_generation "
            "AND current_analysis_id IS NOT NULL) "
            ")",
            name="ck_rca_incident_targets_state_invariants",
        ),
        CheckConstraint(
            "created_at <= updated_at",
            name="ck_rca_incident_targets_time_order",
        ),
        Index(
            "ix_rca_incident_targets_state",
            "tenant_id",
            "current_lifecycle_state",
            desc("updated_at"),
            "incident_id",
        ),
    )

    # 3 immutable columns
    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    incident_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    # 6 mutable columns
    last_allocated_generation: Mapped[Decimal] = mapped_column(Numeric, nullable=False)
    current_incident_revision: Mapped[Decimal | None] = mapped_column(
        Numeric, nullable=True
    )
    current_generation: Mapped[Decimal | None] = mapped_column(Numeric, nullable=True)
    current_analysis_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    current_lifecycle_state: Mapped[str] = mapped_column(String(32), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class RCARequestRecord(Base):
    """Guarded mutable RCA admission ledger with write-once context/analysis links."""

    __tablename__ = "rca_requests"
    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "request_id", name="pk_rca_requests"),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_requests_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "incident_id", "incident_revision"],
            [
                "incident_publication_intents.tenant_id",
                "incident_publication_intents.incident_id",
                "incident_publication_intents.revision",
            ],
            name="fk_rca_requests_intent",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            [
                "tenant_id",
                "incident_id",
                "incident_revision",
                "bound_context_fingerprint",
            ],
            [
                "rca_context_snapshots.tenant_id",
                "rca_context_snapshots.incident_id",
                "rca_context_snapshots.incident_revision",
                "rca_context_snapshots.context_fingerprint",
            ],
            name="fk_rca_requests_bound_context",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "incident_id", "incident_revision", "analysis_id"],
            [
                "rca_analyses.tenant_id",
                "rca_analyses.incident_id",
                "rca_analyses.incident_revision",
                "rca_analyses.analysis_id",
            ],
            name="fk_rca_requests_analysis",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "incident_revision = trunc(incident_revision) AND incident_revision BETWEEN 1 AND 18446744073709551615",
            name="ck_rca_requests_revision",
        ),
        CheckConstraint(
            "( "
            "(command_kind = 'DELIVERY' AND publication_event_id IS NOT NULL "
            "AND request_token IS NULL AND context_mode = 'DELIVERY_BIND' "
            "AND reused_context_fingerprint IS NULL AND authorized_actor_id IS NULL "
            "AND authorization_ref IS NULL) "
            "OR (command_kind = 'REANALYSE' AND publication_event_id IS NULL "
            "AND request_token IS NOT NULL AND context_mode IN ('REUSE_BOUND', 'REFRESH') "
            "AND ((context_mode = 'REUSE_BOUND' AND reused_context_fingerprint IS NOT NULL) "
            "OR (context_mode = 'REFRESH' AND reused_context_fingerprint IS NULL)) "
            "AND authorized_actor_id IS NOT NULL AND authorization_ref IS NOT NULL) "
            ")",
            name="ck_rca_requests_command_shape",
        ),
        CheckConstraint(
            "context_mode <> 'REUSE_BOUND' OR (bound_context_fingerprint = reused_context_fingerprint AND context_bound_at IS NOT NULL)",
            name="ck_rca_requests_reuse_bound_match",
        ),
        CheckConstraint(
            "( "
            "(claim_token IS NULL AND claimed_by IS NULL AND claimed_at IS NULL "
            "AND claim_expires_at IS NULL) "
            "OR (claim_token IS NOT NULL AND claimed_by IS NOT NULL "
            "AND claimed_at IS NOT NULL AND claim_expires_at IS NOT NULL "
            "AND claim_expires_at > claimed_at AND attempt_count >= 1) "
            ")",
            name="ck_rca_requests_claim_tuple",
        ),
        CheckConstraint(
            "( "
            "(request_state = 'admitted' AND bound_context_fingerprint IS NULL "
            "AND context_bound_at IS NULL AND analysis_id IS NULL "
            "AND analysis_linked_at IS NULL) "
            "OR (request_state = 'context_bound' AND bound_context_fingerprint IS NOT NULL "
            "AND context_bound_at IS NOT NULL AND analysis_id IS NULL "
            "AND analysis_linked_at IS NULL) "
            "OR (request_state = 'analysis_linked' AND bound_context_fingerprint IS NOT NULL "
            "AND context_bound_at IS NOT NULL AND analysis_id IS NOT NULL "
            "AND analysis_linked_at IS NOT NULL) "
            "OR (request_state IN ('completed', 'terminal_failed') "
            "AND bound_context_fingerprint IS NOT NULL AND context_bound_at IS NOT NULL "
            "AND analysis_id IS NOT NULL AND analysis_linked_at IS NOT NULL "
            "AND claim_token IS NULL AND claimed_by IS NULL "
            "AND claimed_at IS NULL AND claim_expires_at IS NULL) "
            ")",
            name="ck_rca_requests_state_invariants",
        ),
        CheckConstraint(
            "incident_revision_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_rev_fp",
        ),
        CheckConstraint(
            "handoff_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_handoff_fp",
        ),
        CheckConstraint(
            "policy_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_policy_fp",
        ),
        CheckConstraint(
            "executed_source_bundle_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_source_sha",
        ),
        CheckConstraint(
            "request_payload_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_payload_sha",
        ),
        CheckConstraint(
            "reused_context_fingerprint IS NULL OR reused_context_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_reused_ctx_fp",
        ),
        CheckConstraint(
            "bound_context_fingerprint IS NULL OR bound_context_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_bound_ctx_fp",
        ),
        CheckConstraint(
            "code_revision ~ '^[0-9a-f]{40}$'",
            name="ck_rca_requests_code_rev",
        ),
        CheckConstraint(
            "octet_length(input_payload) BETWEEN 2 AND 8388608 AND jsonb_typeof(convert_from(input_payload, 'UTF8')::jsonb) = 'object'",
            name="ck_rca_requests_input_payload",
        ),
        CheckConstraint(
            "attempt_count >= 0",
            name="ck_rca_requests_attempt_count",
        ),
        CheckConstraint(
            "( "
            "created_at <= updated_at "
            "AND (context_bound_at IS NULL OR (context_bound_at >= created_at AND context_bound_at <= updated_at)) "
            "AND (analysis_linked_at IS NULL OR (context_bound_at IS NOT NULL "
            "AND analysis_linked_at >= context_bound_at AND analysis_linked_at <= updated_at)) "
            ")",
            name="ck_rca_requests_time_order",
        ),
        Index(
            "uq_rca_requests_one_delivery_per_revision",
            "tenant_id",
            "environment",
            "incident_id",
            "incident_revision",
            unique=True,
            postgresql_where=text("command_kind = 'DELIVERY'"),
        ),
        Index(
            "uq_rca_requests_delivery_event",
            "tenant_id",
            "environment",
            "publication_event_id",
            unique=True,
            postgresql_where=text("command_kind = 'DELIVERY'"),
        ),
        Index(
            "uq_rca_requests_reanalysis_token",
            "tenant_id",
            "environment",
            "request_token",
            unique=True,
            postgresql_where=text("command_kind = 'REANALYSE'"),
        ),
        Index(
            "ix_rca_requests_incident_rev",
            "tenant_id",
            "incident_id",
            "incident_revision",
            desc("created_at"),
        ),
        Index(
            "ix_rca_requests_recoverable",
            "tenant_id",
            "request_state",
            "claim_expires_at",
            "created_at",
        ),
        Index(
            "ix_rca_requests_analysis_id",
            "tenant_id",
            "analysis_id",
            postgresql_where=text("analysis_id IS NOT NULL"),
        ),
    )

    # 23 immutable columns
    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    request_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    command_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    environment: Mapped[str] = mapped_column(String(128), nullable=False)
    incident_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    incident_revision: Mapped[Decimal] = mapped_column(Numeric, nullable=False)
    incident_revision_fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    publication_event_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    request_token: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    context_mode: Mapped[str] = mapped_column(String(16), nullable=False)
    reused_context_fingerprint: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    authorized_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    authorization_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    handoff_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    handoff_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    algorithm_version: Mapped[str] = mapped_column(String(128), nullable=False)
    executed_source_bundle_sha256: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    code_revision: Mapped[str] = mapped_column(String(40), nullable=False)
    input_payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    request_payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    # 4 write-once linkage columns
    bound_context_fingerprint: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    context_bound_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    analysis_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    analysis_linked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # 8 mutable lifecycle and claim-fencing columns
    request_state: Mapped[str] = mapped_column(String(32), nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    claim_token: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    claimed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    claimed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    claim_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class RCARunAttemptRecord(Base):
    """Append-only immutable operational attempt lifecycle record."""

    __tablename__ = "rca_run_attempts"
    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "attempt_id", name="pk_rca_run_attempts"),
        UniqueConstraint(
            "tenant_id",
            "request_id",
            "attempt_number",
            name="uq_rca_run_attempts_req_num",
        ),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_run_attempts_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "request_id"],
            ["rca_requests.tenant_id", "rca_requests.request_id"],
            name="fk_rca_run_attempts_request",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "(analysis_id IS NULL AND identity_unavailable_reason = 'CONTEXT_NOT_BOUND') "
            "OR (analysis_id IS NOT NULL AND identity_unavailable_reason IS NULL)",
            name="ck_rca_run_attempts_identity_mirror",
        ),
        CheckConstraint(
            "(outcome = 'TERMINAL_COMMITTED' AND analysis_id IS NOT NULL "
            "AND failure_stage IS NULL AND failure_code IS NULL) "
            "OR (outcome = 'RECOVERABLE_FAILURE' AND failure_stage IS NOT NULL AND failure_code IS NOT NULL)",
            name="ck_rca_run_attempts_outcome_fields",
        ),
        CheckConstraint(
            "failure_stage IS NULL OR failure_stage IN ('INPUT', 'CONTEXT', 'CANDIDATES', 'SCORING', 'PERSISTENCE', 'HANDOFF')",
            name="ck_rca_run_attempts_failure_stage",
        ),
        CheckConstraint(
            "failure_code IS NULL OR failure_code IN ("
            "'INVALID_HANDOFF', 'REQUEST_IDENTITY_CONFLICT', 'EXECUTION_PIN_MISMATCH', "
            "'ANALYSIS_IDENTITY_CONFLICT', 'REANALYSIS_NOT_AUTHORIZED', 'CONTEXT_FAILURE', "
            "'TOPOLOGY_MISMATCH', 'LIMIT_EXCEEDED', 'SCORING_FAILURE', 'PERSISTENCE_FAILURE')",
            name="ck_rca_run_attempts_failure_code",
        ),
        CheckConstraint(
            "analysis_id IS NOT NULL OR failure_stage IS NULL OR failure_stage IN ('INPUT', 'CONTEXT')",
            name="ck_rca_run_attempts_unbound_stage",
        ),
        CheckConstraint(
            "finished_at >= started_at AND duration_seconds >= 0 "
            "AND duration_seconds <> 'NaN'::double precision "
            "AND duration_seconds < 'Infinity'::double precision "
            "AND attempt_number >= 1",
            name="ck_rca_run_attempts_timing",
        ),
        CheckConstraint(
            "octet_length(attempt_payload) BETWEEN 2 AND 4096 AND jsonb_typeof(convert_from(attempt_payload, 'UTF8')::jsonb) = 'object'",
            name="ck_rca_run_attempts_payload",
        ),
        Index(
            "ix_rca_run_attempts_request",
            "tenant_id",
            "request_id",
            desc("attempt_number"),
        ),
    )

    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    attempt_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    request_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    attempt_number: Mapped[int] = mapped_column(Integer, nullable=False)
    claim_token: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    worker_id: Mapped[str] = mapped_column(String(128), nullable=False)
    analysis_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    identity_unavailable_reason: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    failure_stage: Mapped[str | None] = mapped_column(String(16), nullable=True)
    failure_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    finished_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    duration_seconds: Mapped[float] = mapped_column(Double, nullable=False)
    attempt_payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
