"""Append-only retained assembly checkpoint; no incident ownership."""

from datetime import datetime
from decimal import Decimal
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    LargeBinary,
    Numeric,
    PrimaryKeyConstraint,
    String,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base


class RCARuntimeCheckpointRecord(Base):
    __tablename__ = "rca_runtime_checkpoints"
    __table_args__ = (
        PrimaryKeyConstraint(
            "tenant_id", "request_id", name="pk_rca_runtime_checkpoints"
        ),
        ForeignKeyConstraint(
            ["tenant_id", "request_id"],
            ["rca_requests.tenant_id", "rca_requests.request_id"],
            name="fk_rca_runtime_checkpoints_request",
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
            name="fk_rca_runtime_checkpoints_context",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        CheckConstraint(
            "incident_revision = trunc(incident_revision) AND incident_revision BETWEEN 1 AND 18446744073709551615",
            name="ck_rca_runtime_checkpoints_revision",
        ),
        CheckConstraint(
            "context_fingerprint ~ '^[0-9a-f]{64}$' AND assembly_fingerprint ~ '^[0-9a-f]{64}$' AND source_bundle_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_rca_runtime_checkpoints_fingerprints",
        ),
        CheckConstraint(
            "checkpoint_schema_version = 'rca-runtime-checkpoint/1.0'",
            name="ck_rca_runtime_checkpoints_version",
        ),
        CheckConstraint(
            "octet_length(checkpoint_bytes) BETWEEN 1 AND 16777216",
            name="ck_rca_runtime_checkpoints_bytes",
        ),
    )
    tenant_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    request_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    incident_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    incident_revision: Mapped[Decimal] = mapped_column(Numeric, nullable=False)
    context_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    assembly_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    source_bundle_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    checkpoint_schema_version: Mapped[str] = mapped_column(String(64), nullable=False)
    checkpoint_bytes: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("clock_timestamp()"),
    )
