"""Caller-transaction checkpoint extension; never reconstruct bound data live.

Inject this repository through the existing lifecycle repository_factory. An
exception requires caller rollback: this adapter owns no transaction/savepoint.
"""

from __future__ import annotations

import base64
import hashlib
from decimal import Decimal
from uuid import UUID

from sqlalchemy import func, literal, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.correlation.blast_radius import _fresh
from app.correlation.handoff import serialize_phase5_handoff
from app.correlation.publication import decode_incident_publication_structural
from app.correlation.serialization import serialize_incident_aggregate
from app.models.incident import IncidentPublicationIntentRecord
from app.models.rca import RCARequestRecord
from app.models.rca_runtime import RCARuntimeCheckpointRecord
from app.rca.context import RCAContextAssemblyResult, serialize_context_assembly_result
from app.rca.models import FailureCode
from app.rca.persistence_contracts import (
    BindContextCommand,
    BindContextResult,
    CallerScopeBinding,
    CommandKind,
    PersistedRequestRecord,
    RCAPersistenceError,
    RCAPersistenceTenantError,
    RCAClaimLostError,
)
from app.rca.repository import (
    SqlAlchemyRCARepository,
    _decimal_to_uint64,
    _normalize_db_utc,
    _to_native_uuid,
    translate_rca_db_error,
)
from app.rca.runtime_contracts import (
    RuntimeCheckpointPayload,
    RuntimeCheckpointPins,
    RuntimeCheckpointRecord,
    RuntimeWireRecord,
    compute_runtime_wire_identity,
    restore_runtime_checkpoint,
    serialize_runtime_contract,
)
from app.rca.serialization import validate_rca_input


class RuntimeCheckpointError(RCAPersistenceError):
    def __init__(self, reason: str = "RESTART_BINDING_CONFLICT") -> None:
        if reason not in ("RESTART_BINDING_CONFLICT", "RESTART_BINDING_MISSING"):
            reason = "RESTART_BINDING_CONFLICT"
        super().__init__(
            "RCA retained checkpoint rejected",
            code=FailureCode.CONTEXT_FAILURE,
            recoverable=False,
            stage="CONTEXT",
            reason=reason,
        )


def build_runtime_checkpoint_payload(
    *, assembly: RCAContextAssemblyResult, wire: RuntimeWireRecord
) -> RuntimeCheckpointPayload:
    """Freeze exact measured assembly/wire bytes; this grants no DB authority."""
    try:
        if (
            type(assembly) is not RCAContextAssemblyResult
            or type(wire) is not RuntimeWireRecord
        ):
            raise ValueError
        owned = _fresh(assembly, RCAContextAssemblyResult)
        wire = _fresh(wire, RuntimeWireRecord)
        raw = serialize_context_assembly_result(owned)

        def enc(b: bytes) -> str:
            return base64.b64encode(b).decode("ascii")

        result = RuntimeCheckpointPayload(
            original_key_base64=enc(wire.key),
            original_value_base64=enc(wire.value),
            original_headers_base64=tuple((k, enc(v)) for k, v in wire.headers),
            original_wire_sha256=compute_runtime_wire_identity(wire).wire_sha256,
            serialized_context_assembly_base64=enc(raw),
            policy_fingerprint=owned.admitted.policy_fingerprint,
            admitted_context_fingerprint=owned.admitted.admitted_context_fingerprint,
            assembly_fingerprint=hashlib.sha256(raw).hexdigest(),
            source_bundle_sha256=owned.admitted.rca_input.execution.executed_source_bundle_sha256,
        )
        serialize_runtime_contract(result)  # full ceiling, no truncation
        return result
    except Exception:
        raise RuntimeCheckpointError() from None


class SqlAlchemyRuntimeCheckpointRepository(SqlAlchemyRCARepository):
    """One independently pinned delivery per factory; tenant RLS is mandatory."""

    def __init__(
        self,
        session: AsyncSession,
        tenant_id: UUID,
        *,
        expected: RuntimeCheckpointPins,
        payload: RuntimeCheckpointPayload | None = None,
    ) -> None:
        super().__init__(session, tenant_id)
        if type(expected) is not RuntimeCheckpointPins:
            raise RuntimeCheckpointError()
        self._expected = expected
        try:
            self._payload = (
                None if payload is None else _fresh(payload, RuntimeCheckpointPayload)
            )
        except Exception:
            raise RuntimeCheckpointError() from None

    async def _gate(self, scope: CallerScopeBinding) -> CallerScopeBinding:
        try:
            if type(scope) is not CallerScopeBinding:
                raise ValueError
            owned = _fresh(scope, CallerScopeBinding)
        except Exception:
            raise RuntimeCheckpointError() from None
        if owned.trusted_tenant_id != self.tenant_id:
            raise RCAPersistenceTenantError("Checkpoint caller tenant mismatch")
        await self.verify_runtime_role_and_isolation()
        await self._verify_tenant_context()
        return owned

    async def _row(self, request_id: UUID) -> RuntimeCheckpointRecord | None:
        try:
            row = await self.session.scalar(
                select(RCARuntimeCheckpointRecord)
                .where(
                    RCARuntimeCheckpointRecord.tenant_id == self.tenant_id,
                    RCARuntimeCheckpointRecord.request_id == request_id,
                )
                .execution_options(populate_existing=True)
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from None
        if row is None:
            return None
        try:
            if row.checkpoint_schema_version != "rca-runtime-checkpoint/1.0":
                raise ValueError
            return RuntimeCheckpointRecord(
                tenant_id=_to_native_uuid(row.tenant_id),
                request_id=_to_native_uuid(row.request_id),
                incident_id=_to_native_uuid(row.incident_id),
                incident_revision=_decimal_to_uint64(row.incident_revision),
                context_fingerprint=row.context_fingerprint,
                assembly_fingerprint=row.assembly_fingerprint,
                source_bundle_sha256=row.source_bundle_sha256,
                checkpoint_schema_version="rca-runtime-checkpoint/1.0",
                checkpoint_bytes=bytes(row.checkpoint_bytes),
                created_at=_normalize_db_utc(row.created_at),
            )
        except Exception:
            raise RuntimeCheckpointError() from None

    async def _authenticate(
        self,
        record: RuntimeCheckpointRecord,
        req: PersistedRequestRecord,
        scope: CallerScopeBinding,
        *,
        bound: bool,
    ) -> RCAContextAssemblyResult:
        try:
            assembly = restore_runtime_checkpoint(record, expected=self._expected)
            if (
                req.command_kind is not CommandKind.DELIVERY
                or req.request_id != record.request_id
                or req.rca_input != assembly.admitted.rca_input
                or record.tenant_id != self.tenant_id
                or (
                    bound
                    and req.bound_context_fingerprint != record.context_fingerprint
                )
            ):
                raise ValueError
            payload = RuntimeCheckpointPayload.model_validate_json(
                record.checkpoint_bytes
            )
            publication = decode_incident_publication_structural(
                raw_key=base64.b64decode(payload.original_key_base64, validate=True),
                raw_value=base64.b64decode(
                    payload.original_value_base64, validate=True
                ),
                headers=tuple(
                    (k, base64.b64decode(v, validate=True))
                    for k, v in payload.original_headers_base64
                ),
                require_canonical_bytes=True,
            )
            source = assembly.admitted.rca_input.source
            if req.publication_event_id != publication.event_id:
                raise ValueError
            projected = validate_rca_input(
                raw_handoff=serialize_phase5_handoff(publication.handoff),
                expected_tenant_id=scope.trusted_tenant_id,
                expected_environment=scope.trusted_environment,
                expected_incident_id=scope.expected_incident_id,
                expected_revision=scope.expected_incident_revision,
                expected_revision_fingerprint=scope.expected_incident_revision_fingerprint,
                expected_handoff_fingerprint=scope.expected_handoff_fingerprint,
                snapshot=assembly.admitted.topology_snapshot,
                expected_topology=publication.handoff.topology_context.topology_snapshot,
                expected_blast_policy=publication.handoff.topology_context.policy,
                execution=assembly.admitted.rca_input.execution,
            )
            if projected.source != source:
                raise ValueError
        except Exception:
            raise RuntimeCheckpointError() from None
        await self.verify_phase4_anchor(scope)
        try:
            intent = await self.session.scalar(
                select(IncidentPublicationIntentRecord)
                .where(
                    IncidentPublicationIntentRecord.tenant_id == self.tenant_id,
                    IncidentPublicationIntentRecord.incident_id == source.incident_id,
                    IncidentPublicationIntentRecord.revision
                    == Decimal(source.incident_revision),
                )
                .execution_options(populate_existing=True)
            )
        except Exception as exc:
            raise translate_rca_db_error(exc) from None
        if (
            intent is None
            or bytes(intent.aggregate_payload)
            != serialize_incident_aggregate(publication.incident)
            or intent.revision_fingerprint != source.incident_revision_fingerprint
            or _normalize_db_utc(intent.intent_time) != publication.payload.intent_time
        ):
            raise RuntimeCheckpointError()
        if bound:
            snapshot = await self.load_context_snapshot(
                incident_id=source.incident_id,
                incident_revision=source.incident_revision,
                context_fingerprint=record.context_fingerprint,
                caller_scope=scope,
            )
            if snapshot is None or snapshot.context != assembly.context:
                raise RuntimeCheckpointError()
        return assembly

    async def load_runtime_checkpoint(
        self, *, request_id: UUID, caller_scope: CallerScopeBinding
    ) -> RuntimeCheckpointRecord:
        scope = await self._gate(caller_scope)
        if type(request_id) is not UUID or request_id != self._expected.request_id:
            raise RuntimeCheckpointError()
        req = await self.load_request(request_id=request_id, caller_scope=scope)
        row = await self._row(request_id)
        if req is None or row is None:
            raise RuntimeCheckpointError("RESTART_BINDING_MISSING")
        await self._authenticate(row, req, scope, bound=True)
        return row

    async def bind_context_snapshot(
        self, *, command: BindContextCommand, caller_scope: CallerScopeBinding
    ) -> BindContextResult:
        scope = await self._gate(caller_scope)
        if type(command) is not BindContextCommand:
            raise RuntimeCheckpointError()
        req = await self.load_request(
            request_id=command.request_id, caller_scope=scope, for_update=True
        )
        if req is None or self._payload is None:
            raise RuntimeCheckpointError("RESTART_BINDING_MISSING")
        try:
            proposed = RuntimeCheckpointRecord(
                tenant_id=self.tenant_id,
                request_id=req.request_id,
                incident_id=req.incident_id,
                incident_revision=req.incident_revision,
                context_fingerprint=command.context.context_fingerprint,
                assembly_fingerprint=self._payload.assembly_fingerprint,
                source_bundle_sha256=self._payload.source_bundle_sha256,
                checkpoint_bytes=serialize_runtime_contract(self._payload),
                created_at=await self.get_server_utc_time(),
            )
        except Exception:
            raise RuntimeCheckpointError() from None
        assembly = await self._authenticate(proposed, req, scope, bound=False)
        if assembly.context != command.context:
            raise RuntimeCheckpointError()
        existing = await self._row(req.request_id)
        if req.bound_context_fingerprint is not None and existing is None:
            raise RuntimeCheckpointError("RESTART_BINDING_MISSING")
        if existing is not None:
            await self._authenticate(existing, req, scope, bound=True)
            if existing.checkpoint_bytes != proposed.checkpoint_bytes:
                raise RuntimeCheckpointError()
        result = await super().bind_context_snapshot(
            command=command, caller_scope=scope
        )
        if existing is None:
            fields = [
                "tenant_id",
                "request_id",
                "incident_id",
                "incident_revision",
                "context_fingerprint",
                "assembly_fingerprint",
                "source_bundle_sha256",
                "checkpoint_schema_version",
                "checkpoint_bytes",
                "created_at",
            ]
            values = [
                literal(
                    getattr(proposed, k),
                    type_=RCARuntimeCheckpointRecord.__table__.c[k].type,
                )
                for k in fields[:-1]
            ] + [func.clock_timestamp()]
            conditional = (
                select(*values)
                .select_from(RCARequestRecord)
                .where(
                    RCARequestRecord.tenant_id == self.tenant_id,
                    RCARequestRecord.request_id == req.request_id,
                    RCARequestRecord.claim_token == command.claim_token,
                    RCARequestRecord.claim_expires_at > func.clock_timestamp(),
                    RCARequestRecord.bound_context_fingerprint
                    == proposed.context_fingerprint,
                )
            )
            try:
                inserted = await self.session.execute(
                    pg_insert(RCARuntimeCheckpointRecord)
                    .from_select(fields, conditional)
                    .on_conflict_do_nothing(index_elements=["tenant_id", "request_id"])
                    .returning(RCARuntimeCheckpointRecord.request_id)
                )
            except Exception as exc:
                raise translate_rca_db_error(exc) from None
            if inserted.scalar_one_or_none() != req.request_id:
                raise RCAClaimLostError()
        retained = await self.load_runtime_checkpoint(
            request_id=req.request_id, caller_scope=scope
        )
        if retained.checkpoint_bytes != proposed.checkpoint_bytes:
            raise RuntimeCheckpointError()
        return result
