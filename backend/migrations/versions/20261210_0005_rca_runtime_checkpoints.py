"""Add immutable RCA assembly checkpoints (A511-01).

Revision ID: 20261210_0005
Revises: 20261207_0004
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "20261210_0005"
down_revision: str | None = "20261207_0004"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "rca_runtime_checkpoints",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("request_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_revision", sa.Numeric(), nullable=False),
        sa.Column("context_fingerprint", sa.String(64), nullable=False),
        sa.Column("assembly_fingerprint", sa.String(64), nullable=False),
        sa.Column("source_bundle_sha256", sa.String(64), nullable=False),
        sa.Column("checkpoint_schema_version", sa.String(64), nullable=False),
        sa.Column("checkpoint_bytes", sa.LargeBinary(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint(
            "tenant_id", "request_id", name="pk_rca_runtime_checkpoints"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "request_id"],
            ["rca_requests.tenant_id", "rca_requests.request_id"],
            name="fk_rca_runtime_checkpoints_request",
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
            name="fk_rca_runtime_checkpoints_context",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.CheckConstraint(
            "incident_revision = trunc(incident_revision) AND incident_revision BETWEEN 1 AND 18446744073709551615",
            name="ck_rca_runtime_checkpoints_revision",
        ),
        sa.CheckConstraint(
            "context_fingerprint ~ '^[0-9a-f]{64}$' AND assembly_fingerprint ~ '^[0-9a-f]{64}$' AND source_bundle_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_rca_runtime_checkpoints_fingerprints",
        ),
        sa.CheckConstraint(
            "checkpoint_schema_version = 'rca-runtime-checkpoint/1.0'",
            name="ck_rca_runtime_checkpoints_version",
        ),
        sa.CheckConstraint(
            "octet_length(checkpoint_bytes) BETWEEN 1 AND 16777216",
            name="ck_rca_runtime_checkpoints_bytes",
        ),
    )
    op.execute("ALTER TABLE rca_runtime_checkpoints ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE rca_runtime_checkpoints FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY pol_rca_runtime_checkpoints_tenant ON rca_runtime_checkpoints USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)"
    )
    op.execute(
        "CREATE TRIGGER trg_rca_runtime_checkpoints_append BEFORE UPDATE OR DELETE ON rca_runtime_checkpoints FOR EACH ROW EXECUTE FUNCTION reject_rca_immutable_change()"
    )


def downgrade() -> None:
    # Table-local policy and trigger disappear with this table. The existing
    # immutable trigger function and all historical tables remain untouched.
    op.drop_table("rca_runtime_checkpoints")
