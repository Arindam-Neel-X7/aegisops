"""Create Phase 5 RCA persistence tables, constraints, RLS, and immutability guards.

Revision ID: 20261207_0004
Revises: 20261127_0003
Create Date: 2026-12-07
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "20261207_0004"
down_revision: str | None = "20261127_0003"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


_RESULT_STATUS_REASON_SQL = """(
    (status = 'COMPLETE' AND reason IS NULL)
    OR (
        status = 'INSUFFICIENT_CONTEXT'
        AND reason IN (
            'MISSING_CONTEXT',
            'NO_DIRECT_SUPPORT',
            'NO_CANDIDATES',
            'BELOW_THRESHOLD',
            'TRUNCATED'
        )
    )
    OR (status = 'AMBIGUOUS' AND reason = 'TIE_OR_MARGIN')
    OR (
        status IN ('PARTIAL_FAILURE', 'FAILED')
        AND reason IN ('PROVIDER_FAILURE', 'PROCESSING_FAILURE')
    )
)"""

_TARGET_STATE_INVARIANTS_SQL = """(
    (
        current_lifecycle_state = 'unregistered'
        AND last_allocated_generation = 0
        AND current_incident_revision IS NULL
        AND current_generation IS NULL
        AND current_analysis_id IS NULL
    )
    OR (
        current_lifecycle_state IN ('pending_result', 'completed', 'terminal_failed')
        AND last_allocated_generation >= 1
        AND current_incident_revision IS NOT NULL
        AND current_generation IS NOT NULL
        AND current_generation <= last_allocated_generation
        AND current_analysis_id IS NOT NULL
    )
)"""

_REQUEST_COMMAND_SHAPE_SQL = """(
    (
        command_kind = 'DELIVERY'
        AND publication_event_id IS NOT NULL
        AND request_token IS NULL
        AND context_mode = 'DELIVERY_BIND'
        AND reused_context_fingerprint IS NULL
        AND authorized_actor_id IS NULL
        AND authorization_ref IS NULL
    )
    OR (
        command_kind = 'REANALYSE'
        AND publication_event_id IS NULL
        AND request_token IS NOT NULL
        AND context_mode IN ('REUSE_BOUND', 'REFRESH')
        AND (
            (context_mode = 'REUSE_BOUND' AND reused_context_fingerprint IS NOT NULL)
            OR (context_mode = 'REFRESH' AND reused_context_fingerprint IS NULL)
        )
        AND authorized_actor_id IS NOT NULL
        AND authorization_ref IS NOT NULL
    )
)"""

_REQUEST_CLAIM_TUPLE_SQL = """(
    (
        claim_token IS NULL
        AND claimed_by IS NULL
        AND claimed_at IS NULL
        AND claim_expires_at IS NULL
    )
    OR (
        claim_token IS NOT NULL
        AND claimed_by IS NOT NULL
        AND claimed_at IS NOT NULL
        AND claim_expires_at IS NOT NULL
        AND claim_expires_at > claimed_at
        AND attempt_count >= 1
    )
)"""

_REQUEST_STATE_INVARIANTS_SQL = """(
    (
        request_state = 'admitted'
        AND bound_context_fingerprint IS NULL
        AND context_bound_at IS NULL
        AND analysis_id IS NULL
        AND analysis_linked_at IS NULL
    )
    OR (
        request_state = 'context_bound'
        AND bound_context_fingerprint IS NOT NULL
        AND context_bound_at IS NOT NULL
        AND analysis_id IS NULL
        AND analysis_linked_at IS NULL
    )
    OR (
        request_state = 'analysis_linked'
        AND bound_context_fingerprint IS NOT NULL
        AND context_bound_at IS NOT NULL
        AND analysis_id IS NOT NULL
        AND analysis_linked_at IS NOT NULL
    )
    OR (
        request_state IN ('completed', 'terminal_failed')
        AND bound_context_fingerprint IS NOT NULL
        AND context_bound_at IS NOT NULL
        AND analysis_id IS NOT NULL
        AND analysis_linked_at IS NOT NULL
        AND claim_token IS NULL
        AND claimed_by IS NULL
        AND claimed_at IS NULL
        AND claim_expires_at IS NULL
    )
)"""

_REQUEST_TIME_ORDER_SQL = """(
    created_at <= updated_at
    AND (
        context_bound_at IS NULL
        OR (context_bound_at >= created_at AND context_bound_at <= updated_at)
    )
    AND (
        analysis_linked_at IS NULL
        OR (
            context_bound_at IS NOT NULL
            AND analysis_linked_at >= context_bound_at
            AND analysis_linked_at <= updated_at
        )
    )
)"""

_SUPERSESSIONS_UINT64_SQL = """(
    superseded_incident_revision = trunc(superseded_incident_revision)
    AND superseded_incident_revision BETWEEN 1 AND 18446744073709551615
    AND superseded_generation = trunc(superseded_generation)
    AND superseded_generation BETWEEN 1 AND 18446744073709551615
    AND superseding_incident_revision = trunc(superseding_incident_revision)
    AND superseding_incident_revision BETWEEN 1 AND 18446744073709551615
    AND superseding_generation = trunc(superseding_generation)
    AND superseding_generation BETWEEN 1 AND 18446744073709551615
)"""


def _enable_tenant_rls(table_name: str) -> None:
    op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY pol_{table_name}_tenant ON {table_name} "
        "USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid) "
        "WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)"
    )


def upgrade() -> None:
    # 1. Trigger functions (3 RCA-owned functions)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION reject_rca_immutable_change()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION '% operation is prohibited on append-only RCA table %', TG_OP, TG_TABLE_NAME
                USING ERRCODE = '55000';
        END;
        $$ LANGUAGE plpgsql;
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION guard_rca_incident_target_change()
        RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'DELETE operation is prohibited on rca_incident_targets table'
                    USING ERRCODE = '55000';
            ELSIF TG_OP = 'UPDATE' THEN
                IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
                    RAISE EXCEPTION 'Immutable field tenant_id cannot be changed'
                        USING ERRCODE = '55000';
                END IF;
                IF NEW.incident_id IS DISTINCT FROM OLD.incident_id THEN
                    RAISE EXCEPTION 'Immutable field incident_id cannot be changed'
                        USING ERRCODE = '55000';
                END IF;
                IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                    RAISE EXCEPTION 'Immutable field created_at cannot be changed'
                        USING ERRCODE = '55000';
                END IF;
                IF NEW.last_allocated_generation IS DISTINCT FROM OLD.last_allocated_generation
                   AND NEW.last_allocated_generation IS DISTINCT FROM (OLD.last_allocated_generation + 1) THEN
                    RAISE EXCEPTION 'last_allocated_generation must remain equal or increment by exactly 1 (old %, new %)',
                        OLD.last_allocated_generation, NEW.last_allocated_generation
                        USING ERRCODE = '55000';
                END IF;
                IF NEW.updated_at < OLD.updated_at THEN
                    RAISE EXCEPTION 'updated_at cannot regress (old %, new %)',
                        OLD.updated_at, NEW.updated_at
                        USING ERRCODE = '55000';
                END IF;

                IF OLD.current_analysis_id IS NOT NULL THEN
                    IF NEW.current_analysis_id IS NULL THEN
                        RAISE EXCEPTION 'current_analysis_id cannot regress to NULL'
                            USING ERRCODE = '55000';
                    END IF;
                    IF NEW.current_incident_revision IS NULL OR NEW.current_generation IS NULL THEN
                        RAISE EXCEPTION 'current target revision and generation cannot regress to NULL'
                            USING ERRCODE = '55000';
                    END IF;
                    IF NEW.current_incident_revision < OLD.current_incident_revision THEN
                        RAISE EXCEPTION 'current_incident_revision cannot regress (old %, new %)',
                            OLD.current_incident_revision, NEW.current_incident_revision
                            USING ERRCODE = '55000';
                    END IF;
                    IF NEW.current_incident_revision = OLD.current_incident_revision
                       AND NEW.current_generation < OLD.current_generation THEN
                        RAISE EXCEPTION 'current_generation cannot regress within same incident_revision (old %, new %)',
                            OLD.current_generation, NEW.current_generation
                            USING ERRCODE = '55000';
                    END IF;
                END IF;

                IF NEW.current_analysis_id IS DISTINCT FROM OLD.current_analysis_id THEN
                    IF NEW.current_analysis_id IS NULL THEN
                        RAISE EXCEPTION 'Target advancement requires non-NULL current_analysis_id'
                            USING ERRCODE = '55000';
                    END IF;
                    IF NEW.last_allocated_generation IS DISTINCT FROM (OLD.last_allocated_generation + 1) THEN
                        RAISE EXCEPTION 'Advancing current_analysis_id requires last_allocated_generation = old + 1'
                            USING ERRCODE = '55000';
                    END IF;
                    IF NEW.current_generation IS DISTINCT FROM NEW.last_allocated_generation THEN
                        RAISE EXCEPTION 'Advancing current_analysis_id requires current_generation = last_allocated_generation'
                            USING ERRCODE = '55000';
                    END IF;
                    IF NEW.current_lifecycle_state IS DISTINCT FROM 'pending_result' THEN
                        RAISE EXCEPTION 'Advancing current_analysis_id requires current_lifecycle_state = pending_result'
                            USING ERRCODE = '55000';
                    END IF;
                ELSE
                    IF NEW.current_incident_revision IS DISTINCT FROM OLD.current_incident_revision
                       OR NEW.current_generation IS DISTINCT FROM OLD.current_generation THEN
                        RAISE EXCEPTION 'Cannot alter current_incident_revision or current_generation without changing current_analysis_id'
                            USING ERRCODE = '55000';
                    END IF;
                    IF OLD.current_lifecycle_state = 'unregistered' THEN
                        RAISE EXCEPTION 'Cannot update unregistered rca_incident_targets row without registering an analysis'
                            USING ERRCODE = '55000';
                    ELSIF OLD.current_lifecycle_state = 'pending_result' THEN
                        IF NEW.current_lifecycle_state IN ('completed', 'terminal_failed') THEN
                            IF NEW.last_allocated_generation IS DISTINCT FROM OLD.last_allocated_generation THEN
                                RAISE EXCEPTION 'Settling pending_result target requires unchanged last_allocated_generation'
                                    USING ERRCODE = '55000';
                            END IF;
                        ELSIF NEW.current_lifecycle_state = 'pending_result' THEN
                            IF NEW.last_allocated_generation IS DISTINCT FROM (OLD.last_allocated_generation + 1) THEN
                                RAISE EXCEPTION 'Pending target update without advancement requires last_allocated_generation = old + 1'
                                    USING ERRCODE = '55000';
                            END IF;
                        ELSE
                            RAISE EXCEPTION 'Invalid lifecycle state transition from pending_result to %',
                                NEW.current_lifecycle_state
                                USING ERRCODE = '55000';
                        END IF;
                    ELSIF OLD.current_lifecycle_state IN ('completed', 'terminal_failed') THEN
                        IF NEW.current_lifecycle_state IS DISTINCT FROM OLD.current_lifecycle_state
                           OR NEW.last_allocated_generation IS DISTINCT FROM (OLD.last_allocated_generation + 1) THEN
                            RAISE EXCEPTION 'Settled target update without advancement is allowed only when state is unchanged and last_allocated_generation = old + 1'
                                USING ERRCODE = '55000';
                        END IF;
                    ELSE
                        RAISE EXCEPTION 'Unsupported current_lifecycle_state %',
                            OLD.current_lifecycle_state
                            USING ERRCODE = '55000';
                    END IF;
                END IF;

                RETURN NEW;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION guard_rca_request_change()
        RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'DELETE operation is prohibited on rca_requests table'
                    USING ERRCODE = '55000';
            ELSIF TG_OP = 'UPDATE' THEN
                IF OLD.request_state IN ('completed', 'terminal_failed') THEN
                    RAISE EXCEPTION 'Terminal % rca_requests row cannot be updated', OLD.request_state
                        USING ERRCODE = '55000';
                END IF;

                -- 23 immutable columns
                IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
                    RAISE EXCEPTION 'Immutable field tenant_id cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.request_id IS DISTINCT FROM OLD.request_id THEN
                    RAISE EXCEPTION 'Immutable field request_id cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.command_kind IS DISTINCT FROM OLD.command_kind THEN
                    RAISE EXCEPTION 'Immutable field command_kind cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.environment IS DISTINCT FROM OLD.environment THEN
                    RAISE EXCEPTION 'Immutable field environment cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.incident_id IS DISTINCT FROM OLD.incident_id THEN
                    RAISE EXCEPTION 'Immutable field incident_id cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.incident_revision IS DISTINCT FROM OLD.incident_revision THEN
                    RAISE EXCEPTION 'Immutable field incident_revision cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.incident_revision_fingerprint IS DISTINCT FROM OLD.incident_revision_fingerprint THEN
                    RAISE EXCEPTION 'Immutable field incident_revision_fingerprint cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.publication_event_id IS DISTINCT FROM OLD.publication_event_id THEN
                    RAISE EXCEPTION 'Immutable field publication_event_id cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.request_token IS DISTINCT FROM OLD.request_token THEN
                    RAISE EXCEPTION 'Immutable field request_token cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.context_mode IS DISTINCT FROM OLD.context_mode THEN
                    RAISE EXCEPTION 'Immutable field context_mode cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.reused_context_fingerprint IS DISTINCT FROM OLD.reused_context_fingerprint THEN
                    RAISE EXCEPTION 'Immutable field reused_context_fingerprint cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.authorized_actor_id IS DISTINCT FROM OLD.authorized_actor_id THEN
                    RAISE EXCEPTION 'Immutable field authorized_actor_id cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.authorization_ref IS DISTINCT FROM OLD.authorization_ref THEN
                    RAISE EXCEPTION 'Immutable field authorization_ref cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.handoff_id IS DISTINCT FROM OLD.handoff_id THEN
                    RAISE EXCEPTION 'Immutable field handoff_id cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.handoff_fingerprint IS DISTINCT FROM OLD.handoff_fingerprint THEN
                    RAISE EXCEPTION 'Immutable field handoff_fingerprint cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.policy_version IS DISTINCT FROM OLD.policy_version THEN
                    RAISE EXCEPTION 'Immutable field policy_version cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.policy_fingerprint IS DISTINCT FROM OLD.policy_fingerprint THEN
                    RAISE EXCEPTION 'Immutable field policy_fingerprint cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.algorithm_version IS DISTINCT FROM OLD.algorithm_version THEN
                    RAISE EXCEPTION 'Immutable field algorithm_version cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.executed_source_bundle_sha256 IS DISTINCT FROM OLD.executed_source_bundle_sha256 THEN
                    RAISE EXCEPTION 'Immutable field executed_source_bundle_sha256 cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.code_revision IS DISTINCT FROM OLD.code_revision THEN
                    RAISE EXCEPTION 'Immutable field code_revision cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.input_payload IS DISTINCT FROM OLD.input_payload THEN
                    RAISE EXCEPTION 'Immutable field input_payload cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.request_payload_sha256 IS DISTINCT FROM OLD.request_payload_sha256 THEN
                    RAISE EXCEPTION 'Immutable field request_payload_sha256 cannot be changed' USING ERRCODE = '55000';
                END IF;
                IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                    RAISE EXCEPTION 'Immutable field created_at cannot be changed' USING ERRCODE = '55000';
                END IF;

                -- 4 write-once linkage columns
                IF OLD.bound_context_fingerprint IS NOT NULL
                   AND NEW.bound_context_fingerprint IS DISTINCT FROM OLD.bound_context_fingerprint THEN
                    RAISE EXCEPTION 'Write-once field bound_context_fingerprint cannot be changed once set'
                        USING ERRCODE = '55000';
                END IF;
                IF OLD.context_bound_at IS NOT NULL
                   AND NEW.context_bound_at IS DISTINCT FROM OLD.context_bound_at THEN
                    RAISE EXCEPTION 'Write-once field context_bound_at cannot be changed once set'
                        USING ERRCODE = '55000';
                END IF;
                IF OLD.analysis_id IS NOT NULL
                   AND NEW.analysis_id IS DISTINCT FROM OLD.analysis_id THEN
                    RAISE EXCEPTION 'Write-once field analysis_id cannot be changed once set'
                        USING ERRCODE = '55000';
                END IF;
                IF OLD.analysis_linked_at IS NOT NULL
                   AND NEW.analysis_linked_at IS DISTINCT FROM OLD.analysis_linked_at THEN
                    RAISE EXCEPTION 'Write-once field analysis_linked_at cannot be changed once set'
                        USING ERRCODE = '55000';
                END IF;

                -- Forward-only state transitions
                IF OLD.request_state = 'admitted' THEN
                    IF NEW.request_state NOT IN ('admitted', 'context_bound') THEN
                        RAISE EXCEPTION 'Invalid request_state transition from admitted to %', NEW.request_state
                            USING ERRCODE = '55000';
                    END IF;
                ELSIF OLD.request_state = 'context_bound' THEN
                    IF NEW.request_state NOT IN ('context_bound', 'analysis_linked', 'completed', 'terminal_failed') THEN
                        RAISE EXCEPTION 'Invalid request_state transition from context_bound to %', NEW.request_state
                            USING ERRCODE = '55000';
                    END IF;
                ELSIF OLD.request_state = 'analysis_linked' THEN
                    IF NEW.request_state NOT IN ('analysis_linked', 'completed', 'terminal_failed') THEN
                        RAISE EXCEPTION 'Invalid request_state transition from analysis_linked to %', NEW.request_state
                            USING ERRCODE = '55000';
                    END IF;
                ELSE
                    RAISE EXCEPTION 'Unsupported request_state %', OLD.request_state
                        USING ERRCODE = '55000';
                END IF;

                IF NEW.attempt_count < OLD.attempt_count THEN
                    RAISE EXCEPTION 'attempt_count cannot regress (old %, new %)',
                        OLD.attempt_count, NEW.attempt_count
                        USING ERRCODE = '55000';
                END IF;
                IF NEW.updated_at < OLD.updated_at THEN
                    RAISE EXCEPTION 'updated_at cannot regress (old %, new %)',
                        OLD.updated_at, NEW.updated_at
                        USING ERRCODE = '55000';
                END IF;

                RETURN NEW;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        """
    )

    # 2. Table 1: rca_context_snapshots (100% Append-Only Immutable)
    op.create_table(
        "rca_context_snapshots",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_revision", sa.Numeric(), nullable=False),
        sa.Column("context_fingerprint", sa.String(64), nullable=False),
        sa.Column("schema_version", sa.String(32), nullable=False),
        sa.Column("environment", sa.String(128), nullable=False),
        sa.Column("incident_revision_fingerprint", sa.String(64), nullable=False),
        sa.Column("handoff_fingerprint", sa.String(64), nullable=False),
        sa.Column("evidence_count", sa.Integer(), nullable=False),
        sa.Column("provider_count", sa.Integer(), nullable=False),
        sa.Column("context_payload", postgresql.BYTEA(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint(
            "tenant_id",
            "incident_id",
            "incident_revision",
            "context_fingerprint",
            name="pk_rca_context_snapshots",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_context_snapshots_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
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
        sa.CheckConstraint(
            "incident_revision = trunc(incident_revision) AND incident_revision BETWEEN 1 AND 18446744073709551615",
            name="ck_rca_context_snapshots_revision",
        ),
        sa.CheckConstraint(
            "context_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_context_snapshots_ctx_fp",
        ),
        sa.CheckConstraint(
            "incident_revision_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_context_snapshots_rev_fp",
        ),
        sa.CheckConstraint(
            "handoff_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_context_snapshots_handoff_fp",
        ),
        sa.CheckConstraint(
            "schema_version = 'rca-context/1.0'",
            name="ck_rca_context_snapshots_schema_ver",
        ),
        sa.CheckConstraint(
            "evidence_count BETWEEN 0 AND 256 AND provider_count BETWEEN 1 AND 8",
            name="ck_rca_context_snapshots_counts",
        ),
        sa.CheckConstraint(
            "octet_length(context_payload) BETWEEN 2 AND 2097152 AND jsonb_typeof(convert_from(context_payload, 'UTF8')::jsonb) = 'object'",
            name="ck_rca_context_snapshots_payload",
        ),
    )

    op.create_index(
        "ix_rca_context_snapshots_incident_created",
        "rca_context_snapshots",
        ["tenant_id", "incident_id", "incident_revision", sa.text("created_at DESC")],
    )

    _enable_tenant_rls("rca_context_snapshots")

    op.execute(
        "CREATE TRIGGER trg_rca_context_snapshots_append "
        "BEFORE UPDATE OR DELETE ON rca_context_snapshots "
        "FOR EACH ROW EXECUTE FUNCTION reject_rca_immutable_change()"
    )

    # 3. Table 2: rca_analyses (100% Append-Only Immutable)
    op.create_table(
        "rca_analyses",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("environment", sa.String(128), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_revision", sa.Numeric(), nullable=False),
        sa.Column("incident_revision_fingerprint", sa.String(64), nullable=False),
        sa.Column("handoff_fingerprint", sa.String(64), nullable=False),
        sa.Column("context_fingerprint", sa.String(64), nullable=False),
        sa.Column("policy_fingerprint", sa.String(64), nullable=False),
        sa.Column("algorithm_version", sa.String(128), nullable=False),
        sa.Column("executed_source_bundle_sha256", sa.String(64), nullable=False),
        sa.Column("analysis_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("generation", sa.Numeric(), nullable=False),
        sa.Column("handoff_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("policy_version", sa.String(128), nullable=False),
        sa.Column("code_revision", sa.String(40), nullable=False),
        sa.Column("input_schema_version", sa.String(32), nullable=False),
        sa.Column("input_payload", postgresql.BYTEA(), nullable=False),
        sa.Column("registered_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "analysis_id", name="pk_rca_analyses"),
        sa.UniqueConstraint(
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
        sa.UniqueConstraint(
            "tenant_id",
            "incident_id",
            "generation",
            name="uq_rca_analyses_incident_generation",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "incident_id",
            "incident_revision",
            "analysis_id",
            name="uq_rca_analyses_incident_rev_id",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "incident_id",
            "incident_revision",
            "generation",
            "analysis_id",
            name="uq_rca_analyses_incident_rev_gen_id",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_analyses_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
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
        sa.ForeignKeyConstraint(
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
        sa.CheckConstraint(
            "incident_revision = trunc(incident_revision) AND incident_revision BETWEEN 1 AND 18446744073709551615",
            name="ck_rca_analyses_revision",
        ),
        sa.CheckConstraint(
            "generation = trunc(generation) AND generation BETWEEN 1 AND 18446744073709551615",
            name="ck_rca_analyses_generation",
        ),
        sa.CheckConstraint(
            "incident_revision_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_analyses_rev_fp",
        ),
        sa.CheckConstraint(
            "handoff_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_analyses_handoff_fp",
        ),
        sa.CheckConstraint(
            "context_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_analyses_ctx_fp",
        ),
        sa.CheckConstraint(
            "policy_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_analyses_policy_fp",
        ),
        sa.CheckConstraint(
            "executed_source_bundle_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_rca_analyses_source_sha",
        ),
        sa.CheckConstraint(
            "code_revision ~ '^[0-9a-f]{40}$'",
            name="ck_rca_analyses_code_rev",
        ),
        sa.CheckConstraint(
            "input_schema_version = 'rca-input/1.0'",
            name="ck_rca_analyses_input_schema_ver",
        ),
        sa.CheckConstraint(
            "octet_length(input_payload) BETWEEN 2 AND 8388608 AND jsonb_typeof(convert_from(input_payload, 'UTF8')::jsonb) = 'object'",
            name="ck_rca_analyses_input_payload",
        ),
    )

    op.create_index(
        "ix_rca_analyses_incident_rev_gen",
        "rca_analyses",
        [
            "tenant_id",
            "incident_id",
            sa.text("incident_revision DESC"),
            sa.text("generation DESC"),
        ],
    )

    _enable_tenant_rls("rca_analyses")

    op.execute(
        "CREATE TRIGGER trg_rca_analyses_append "
        "BEFORE UPDATE OR DELETE ON rca_analyses "
        "FOR EACH ROW EXECUTE FUNCTION reject_rca_immutable_change()"
    )

    # 4. Table 3: rca_analysis_results (100% Append-Only Immutable)
    op.create_table(
        "rca_analysis_results",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("analysis_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("schema_version", sa.String(32), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("reason", sa.String(32), nullable=True),
        sa.Column("truncated", sa.Boolean(), nullable=False),
        sa.Column("hypothesis_count", sa.Integer(), nullable=False),
        sa.Column("result_fingerprint", sa.String(64), nullable=False),
        sa.Column("analysis_payload", postgresql.BYTEA(), nullable=False),
        sa.Column("committed_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint(
            "tenant_id", "analysis_id", name="pk_rca_analysis_results"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_analysis_results_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "analysis_id"],
            ["rca_analyses.tenant_id", "rca_analyses.analysis_id"],
            name="fk_rca_analysis_results_analysis",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.CheckConstraint(
            "schema_version = 'rca-analysis/1.0'",
            name="ck_rca_analysis_results_schema_ver",
        ),
        sa.CheckConstraint(
            "status IN ('COMPLETE', 'INSUFFICIENT_CONTEXT', 'AMBIGUOUS', 'PARTIAL_FAILURE', 'FAILED')",
            name="ck_rca_analysis_results_status",
        ),
        sa.CheckConstraint(
            _RESULT_STATUS_REASON_SQL,
            name="ck_rca_analysis_results_status_reason",
        ),
        sa.CheckConstraint(
            "status <> 'COMPLETE' OR (NOT truncated AND hypothesis_count >= 1)",
            name="ck_rca_analysis_results_complete_guard",
        ),
        sa.CheckConstraint(
            "hypothesis_count BETWEEN 0 AND 3",
            name="ck_rca_analysis_results_hyp_count",
        ),
        sa.CheckConstraint(
            "result_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_analysis_results_fp",
        ),
        sa.CheckConstraint(
            "octet_length(analysis_payload) BETWEEN 2 AND 4194304 AND jsonb_typeof(convert_from(analysis_payload, 'UTF8')::jsonb) = 'object'",
            name="ck_rca_analysis_results_payload",
        ),
    )

    op.create_index(
        "ix_rca_analysis_results_tenant_committed",
        "rca_analysis_results",
        ["tenant_id", sa.text("committed_at DESC"), "analysis_id"],
    )

    _enable_tenant_rls("rca_analysis_results")

    op.execute(
        "CREATE TRIGGER trg_rca_analysis_results_append "
        "BEFORE UPDATE OR DELETE ON rca_analysis_results "
        "FOR EACH ROW EXECUTE FUNCTION reject_rca_immutable_change()"
    )

    # 5. Table 4: rca_analysis_supersessions (100% Append-Only Immutable)
    op.create_table(
        "rca_analysis_supersessions",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "superseded_analysis_id", postgresql.UUID(as_uuid=True), nullable=False
        ),
        sa.Column("superseded_incident_revision", sa.Numeric(), nullable=False),
        sa.Column("superseded_generation", sa.Numeric(), nullable=False),
        sa.Column(
            "superseded_by_analysis_id", postgresql.UUID(as_uuid=True), nullable=False
        ),
        sa.Column("superseding_incident_revision", sa.Numeric(), nullable=False),
        sa.Column("superseding_generation", sa.Numeric(), nullable=False),
        sa.Column("supersession_reason", sa.String(32), nullable=False),
        sa.Column("superseded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint(
            "tenant_id",
            "superseded_analysis_id",
            name="pk_rca_analysis_supersessions",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_supersessions_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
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
        sa.ForeignKeyConstraint(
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
        sa.CheckConstraint(
            _SUPERSESSIONS_UINT64_SQL,
            name="ck_rca_supersessions_uint64_bounds",
        ),
        sa.CheckConstraint(
            "superseded_analysis_id <> superseded_by_analysis_id",
            name="ck_rca_supersessions_distinct",
        ),
        sa.CheckConstraint(
            "(superseding_incident_revision > superseded_incident_revision) "
            "OR (superseding_incident_revision = superseded_incident_revision "
            "AND superseding_generation > superseded_generation)",
            name="ck_rca_supersessions_lex_order",
        ),
        sa.CheckConstraint(
            "(supersession_reason = 'NEWER_INCIDENT_REVISION' "
            "AND superseding_incident_revision > superseded_incident_revision) "
            "OR (supersession_reason = 'AUTHORIZED_REANALYSIS' "
            "AND superseding_incident_revision = superseded_incident_revision "
            "AND superseding_generation > superseded_generation)",
            name="ck_rca_supersessions_reason_match",
        ),
    )

    op.create_index(
        "ix_rca_supersessions_by_superseding",
        "rca_analysis_supersessions",
        ["tenant_id", "incident_id", "superseded_by_analysis_id"],
    )

    _enable_tenant_rls("rca_analysis_supersessions")

    op.execute(
        "CREATE TRIGGER trg_rca_analysis_supersessions_append "
        "BEFORE UPDATE OR DELETE ON rca_analysis_supersessions "
        "FOR EACH ROW EXECUTE FUNCTION reject_rca_immutable_change()"
    )

    # 6. Table 5: rca_incident_targets (Guarded Mutable Lifecycle & Lock Anchor)
    op.create_table(
        "rca_incident_targets",
        # 3 immutable columns
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        # 6 mutable columns
        sa.Column("last_allocated_generation", sa.Numeric(), nullable=False),
        sa.Column("current_incident_revision", sa.Numeric(), nullable=True),
        sa.Column("current_generation", sa.Numeric(), nullable=True),
        sa.Column("current_analysis_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("current_lifecycle_state", sa.String(32), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint(
            "tenant_id", "incident_id", name="pk_rca_incident_targets"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_incident_targets_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "incident_id"],
            ["incidents.tenant_id", "incidents.incident_id"],
            name="fk_rca_incident_targets_incident",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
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
        sa.CheckConstraint(
            "last_allocated_generation = trunc(last_allocated_generation) "
            "AND last_allocated_generation BETWEEN 0 AND 18446744073709551615",
            name="ck_rca_incident_targets_last_gen",
        ),
        sa.CheckConstraint(
            "(current_incident_revision IS NULL OR "
            "(current_incident_revision = trunc(current_incident_revision) "
            "AND current_incident_revision BETWEEN 1 AND 18446744073709551615)) "
            "AND (current_generation IS NULL OR "
            "(current_generation = trunc(current_generation) "
            "AND current_generation BETWEEN 1 AND 18446744073709551615))",
            name="ck_rca_incident_targets_current_uint64",
        ),
        sa.CheckConstraint(
            _TARGET_STATE_INVARIANTS_SQL,
            name="ck_rca_incident_targets_state_invariants",
        ),
        sa.CheckConstraint(
            "created_at <= updated_at",
            name="ck_rca_incident_targets_time_order",
        ),
    )

    op.create_index(
        "ix_rca_incident_targets_state",
        "rca_incident_targets",
        [
            "tenant_id",
            "current_lifecycle_state",
            sa.text("updated_at DESC"),
            "incident_id",
        ],
    )

    _enable_tenant_rls("rca_incident_targets")

    op.execute(
        "CREATE TRIGGER trg_rca_incident_targets_guard "
        "BEFORE UPDATE OR DELETE ON rca_incident_targets "
        "FOR EACH ROW EXECUTE FUNCTION guard_rca_incident_target_change()"
    )

    # 7. Table 6: rca_requests (Guarded Mutable Lifecycle with Write-Once Links)
    op.create_table(
        "rca_requests",
        # 23 immutable columns
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("request_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("command_kind", sa.String(16), nullable=False),
        sa.Column("environment", sa.String(128), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_revision", sa.Numeric(), nullable=False),
        sa.Column("incident_revision_fingerprint", sa.String(64), nullable=False),
        sa.Column("publication_event_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("request_token", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("context_mode", sa.String(16), nullable=False),
        sa.Column("reused_context_fingerprint", sa.String(64), nullable=True),
        sa.Column("authorized_actor_id", sa.String(128), nullable=True),
        sa.Column("authorization_ref", sa.String(128), nullable=True),
        sa.Column("handoff_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("handoff_fingerprint", sa.String(64), nullable=False),
        sa.Column("policy_version", sa.String(128), nullable=False),
        sa.Column("policy_fingerprint", sa.String(64), nullable=False),
        sa.Column("algorithm_version", sa.String(128), nullable=False),
        sa.Column("executed_source_bundle_sha256", sa.String(64), nullable=False),
        sa.Column("code_revision", sa.String(40), nullable=False),
        sa.Column("input_payload", postgresql.BYTEA(), nullable=False),
        sa.Column("request_payload_sha256", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        # 4 write-once linkage columns
        sa.Column("bound_context_fingerprint", sa.String(64), nullable=True),
        sa.Column("context_bound_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("analysis_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("analysis_linked_at", sa.DateTime(timezone=True), nullable=True),
        # 8 mutable lifecycle and claim-fencing columns
        sa.Column("request_state", sa.String(32), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("claim_token", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("claimed_by", sa.String(128), nullable=True),
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("claim_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error_code", sa.String(64), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "request_id", name="pk_rca_requests"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_requests_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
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
        sa.ForeignKeyConstraint(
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
        sa.ForeignKeyConstraint(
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
        sa.CheckConstraint(
            "incident_revision = trunc(incident_revision) AND incident_revision BETWEEN 1 AND 18446744073709551615",
            name="ck_rca_requests_revision",
        ),
        sa.CheckConstraint(
            _REQUEST_COMMAND_SHAPE_SQL,
            name="ck_rca_requests_command_shape",
        ),
        sa.CheckConstraint(
            "context_mode <> 'REUSE_BOUND' OR (bound_context_fingerprint = reused_context_fingerprint AND context_bound_at IS NOT NULL)",
            name="ck_rca_requests_reuse_bound_match",
        ),
        sa.CheckConstraint(
            _REQUEST_CLAIM_TUPLE_SQL,
            name="ck_rca_requests_claim_tuple",
        ),
        sa.CheckConstraint(
            _REQUEST_STATE_INVARIANTS_SQL,
            name="ck_rca_requests_state_invariants",
        ),
        sa.CheckConstraint(
            "incident_revision_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_rev_fp",
        ),
        sa.CheckConstraint(
            "handoff_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_handoff_fp",
        ),
        sa.CheckConstraint(
            "policy_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_policy_fp",
        ),
        sa.CheckConstraint(
            "executed_source_bundle_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_source_sha",
        ),
        sa.CheckConstraint(
            "request_payload_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_payload_sha",
        ),
        sa.CheckConstraint(
            "reused_context_fingerprint IS NULL OR reused_context_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_reused_ctx_fp",
        ),
        sa.CheckConstraint(
            "bound_context_fingerprint IS NULL OR bound_context_fingerprint ~ '^[0-9a-f]{64}$'",
            name="ck_rca_requests_bound_ctx_fp",
        ),
        sa.CheckConstraint(
            "code_revision ~ '^[0-9a-f]{40}$'",
            name="ck_rca_requests_code_rev",
        ),
        sa.CheckConstraint(
            "octet_length(input_payload) BETWEEN 2 AND 8388608 AND jsonb_typeof(convert_from(input_payload, 'UTF8')::jsonb) = 'object'",
            name="ck_rca_requests_input_payload",
        ),
        sa.CheckConstraint(
            "attempt_count >= 0",
            name="ck_rca_requests_attempt_count",
        ),
        sa.CheckConstraint(
            _REQUEST_TIME_ORDER_SQL,
            name="ck_rca_requests_time_order",
        ),
    )

    op.create_index(
        "uq_rca_requests_one_delivery_per_revision",
        "rca_requests",
        ["tenant_id", "environment", "incident_id", "incident_revision"],
        unique=True,
        postgresql_where=sa.text("command_kind = 'DELIVERY'"),
    )
    op.create_index(
        "uq_rca_requests_delivery_event",
        "rca_requests",
        ["tenant_id", "environment", "publication_event_id"],
        unique=True,
        postgresql_where=sa.text("command_kind = 'DELIVERY'"),
    )
    op.create_index(
        "uq_rca_requests_reanalysis_token",
        "rca_requests",
        ["tenant_id", "environment", "request_token"],
        unique=True,
        postgresql_where=sa.text("command_kind = 'REANALYSE'"),
    )
    op.create_index(
        "ix_rca_requests_incident_rev",
        "rca_requests",
        ["tenant_id", "incident_id", "incident_revision", sa.text("created_at DESC")],
    )
    op.create_index(
        "ix_rca_requests_recoverable",
        "rca_requests",
        ["tenant_id", "request_state", "claim_expires_at", "created_at"],
    )
    op.create_index(
        "ix_rca_requests_analysis_id",
        "rca_requests",
        ["tenant_id", "analysis_id"],
        postgresql_where=sa.text("analysis_id IS NOT NULL"),
    )

    _enable_tenant_rls("rca_requests")

    op.execute(
        "CREATE TRIGGER trg_rca_requests_guard "
        "BEFORE UPDATE OR DELETE ON rca_requests "
        "FOR EACH ROW EXECUTE FUNCTION guard_rca_request_change()"
    )

    # 8. Table 7: rca_run_attempts (100% Append-Only Immutable — no analysis FK per BLOCKING-01)
    op.create_table(
        "rca_run_attempts",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("attempt_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("request_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("claim_token", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("worker_id", sa.String(128), nullable=False),
        sa.Column("analysis_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("identity_unavailable_reason", sa.String(32), nullable=True),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("failure_stage", sa.String(16), nullable=True),
        sa.Column("failure_code", sa.String(64), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("duration_seconds", postgresql.DOUBLE_PRECISION(), nullable=False),
        sa.Column("attempt_payload", postgresql.BYTEA(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "attempt_id", name="pk_rca_run_attempts"),
        sa.UniqueConstraint(
            "tenant_id",
            "request_id",
            "attempt_number",
            name="uq_rca_run_attempts_req_num",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_rca_run_attempts_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "request_id"],
            ["rca_requests.tenant_id", "rca_requests.request_id"],
            name="fk_rca_run_attempts_request",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.CheckConstraint(
            "(analysis_id IS NULL AND identity_unavailable_reason = 'CONTEXT_NOT_BOUND') "
            "OR (analysis_id IS NOT NULL AND identity_unavailable_reason IS NULL)",
            name="ck_rca_run_attempts_identity_mirror",
        ),
        sa.CheckConstraint(
            "(outcome = 'TERMINAL_COMMITTED' AND analysis_id IS NOT NULL "
            "AND failure_stage IS NULL AND failure_code IS NULL) "
            "OR (outcome = 'RECOVERABLE_FAILURE' AND failure_stage IS NOT NULL AND failure_code IS NOT NULL)",
            name="ck_rca_run_attempts_outcome_fields",
        ),
        sa.CheckConstraint(
            "failure_stage IS NULL OR failure_stage IN ('INPUT', 'CONTEXT', 'CANDIDATES', 'SCORING', 'PERSISTENCE', 'HANDOFF')",
            name="ck_rca_run_attempts_failure_stage",
        ),
        sa.CheckConstraint(
            "failure_code IS NULL OR failure_code IN ("
            "'INVALID_HANDOFF', 'REQUEST_IDENTITY_CONFLICT', 'EXECUTION_PIN_MISMATCH', "
            "'ANALYSIS_IDENTITY_CONFLICT', 'REANALYSIS_NOT_AUTHORIZED', 'CONTEXT_FAILURE', "
            "'TOPOLOGY_MISMATCH', 'LIMIT_EXCEEDED', 'SCORING_FAILURE', 'PERSISTENCE_FAILURE')",
            name="ck_rca_run_attempts_failure_code",
        ),
        sa.CheckConstraint(
            "analysis_id IS NOT NULL OR failure_stage IS NULL OR failure_stage IN ('INPUT', 'CONTEXT')",
            name="ck_rca_run_attempts_unbound_stage",
        ),
        sa.CheckConstraint(
            "finished_at >= started_at AND duration_seconds >= 0 "
            "AND duration_seconds <> 'NaN'::double precision "
            "AND duration_seconds < 'Infinity'::double precision "
            "AND attempt_number >= 1",
            name="ck_rca_run_attempts_timing",
        ),
        sa.CheckConstraint(
            "octet_length(attempt_payload) BETWEEN 2 AND 4096 AND jsonb_typeof(convert_from(attempt_payload, 'UTF8')::jsonb) = 'object'",
            name="ck_rca_run_attempts_payload",
        ),
    )

    op.create_index(
        "ix_rca_run_attempts_request",
        "rca_run_attempts",
        ["tenant_id", "request_id", sa.text("attempt_number DESC")],
    )

    _enable_tenant_rls("rca_run_attempts")

    op.execute(
        "CREATE TRIGGER trg_rca_run_attempts_append "
        "BEFORE UPDATE OR DELETE ON rca_run_attempts "
        "FOR EACH ROW EXECUTE FUNCTION reject_rca_immutable_change()"
    )


def downgrade() -> None:
    # 1. Drop all 7 RCA triggers
    op.execute("DROP TRIGGER IF EXISTS trg_rca_run_attempts_append ON rca_run_attempts")
    op.execute(
        "DROP TRIGGER IF EXISTS trg_rca_analysis_supersessions_append ON rca_analysis_supersessions"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_rca_analysis_results_append ON rca_analysis_results"
    )
    op.execute("DROP TRIGGER IF EXISTS trg_rca_requests_guard ON rca_requests")
    op.execute(
        "DROP TRIGGER IF EXISTS trg_rca_incident_targets_guard ON rca_incident_targets"
    )
    op.execute("DROP TRIGGER IF EXISTS trg_rca_analyses_append ON rca_analyses")
    op.execute(
        "DROP TRIGGER IF EXISTS trg_rca_context_snapshots_append ON rca_context_snapshots"
    )

    # 2. Drop all 7 RCA tables in strict FK-safe reverse order (no CASCADE)
    op.drop_table("rca_run_attempts")
    op.drop_table("rca_analysis_supersessions")
    op.drop_table("rca_analysis_results")
    op.drop_table("rca_requests")
    op.drop_table("rca_incident_targets")
    op.drop_table("rca_analyses")
    op.drop_table("rca_context_snapshots")

    # 3. Drop all 3 RCA trigger functions (no CASCADE)
    op.execute("DROP FUNCTION IF EXISTS guard_rca_request_change()")
    op.execute("DROP FUNCTION IF EXISTS guard_rca_incident_target_change()")
    op.execute("DROP FUNCTION IF EXISTS reject_rca_immutable_change()")
