"""Canonical bounded codecs and the explicit Phase 4 receiving trust boundary.

deserialize_rca_contract is structural only; it cannot authenticate graph reach,
source dispatch, persisted generation, or operator reanalysis authorization.
"""

from __future__ import annotations

from typing import TypeVar
from uuid import UUID

from pydantic import TypeAdapter

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    BlastRadiusPolicy,
    _canonical_bytes,
    _decode_object,
    _fresh,
)
from app.correlation.handoff import serialize_phase5_handoff, validate_phase5_handoff
from app.correlation.models import TopologySnapshotReference
from app.correlation.topology import TopologySnapshot
from app.rca.errors import RCAContractError, RCALimitError, RCASerializationError
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    MAX_CONTEXT_BYTES,
    MAX_INPUT_BYTES,
    MAX_PHASE6_BYTES,
    CandidateCause,
    Contract,
    DeliveryRequestIdentity,
    EvidenceItem,
    ExecutionPins,
    Fingerprint,
    Identifier,
    Phase6RCAHandoff,
    RCAAnalysis,
    RCAAnalysisIdentity,
    RCAContextSnapshot,
    RCAFailure,
    RCAHypothesis,
    RCAInput,
    RCAInputReference,
    RCARunAttempt,
    ReanalysisRequestIdentity,
    TopologyReference,
)

T = TypeVar("T", bound=Contract)
_LIMITS: dict[type[Contract], int] = {
    RCAInput: MAX_INPUT_BYTES,
    RCAInputReference: MAX_INPUT_BYTES,
    EvidenceItem: MAX_CONTEXT_BYTES,
    RCAContextSnapshot: MAX_CONTEXT_BYTES,
    CandidateCause: MAX_ANALYSIS_BYTES,
    RCAHypothesis: MAX_ANALYSIS_BYTES,
    RCAAnalysis: MAX_ANALYSIS_BYTES,
    RCAFailure: 4096,
    RCAAnalysisIdentity: 4096,
    DeliveryRequestIdentity: 4096,
    ReanalysisRequestIdentity: 4096,
    RCARunAttempt: 4096,
    Phase6RCAHandoff: MAX_PHASE6_BYTES,
}


def serialize_rca_contract(value: Contract) -> bytes:
    """Revalidate Python types and nested unsafe copies before serialization."""
    try:
        cls = type(value)
        if cls not in _LIMITS:
            raise ValueError("Unsupported contract type")
        fresh = _fresh(value, cls)
        if isinstance(fresh, RCAAnalysis):
            serialize_rca_contract(fresh.context)
        if isinstance(fresh, Phase6RCAHandoff):
            serialize_rca_contract(fresh.analysis)
        return _canonical_bytes(fresh.model_dump(mode="json"), _LIMITS[cls])
    except BlastRadiusLimitError as exc:
        raise RCALimitError("RCA payload exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, RCALimitError):
            raise
        raise RCASerializationError("Invalid RCA contract") from exc


def deserialize_rca_contract(raw: bytes, cls: type[T]) -> T:
    """Decode without establishing external trust. Exact keys and types required."""
    try:
        if cls not in _LIMITS or type(raw) is not bytes:  # noqa: E721
            raise ValueError("Unsupported wire type")
        payload = _decode_object(raw, _LIMITS[cls])
        model = cls.model_validate_json(_canonical_bytes(payload, _LIMITS[cls]))
        serialize_rca_contract(model)
        return model
    except BlastRadiusLimitError as exc:
        raise RCALimitError("RCA payload exceeds byte ceiling") from exc
    except Exception as exc:
        if isinstance(exc, RCALimitError):
            raise
        raise RCASerializationError("Invalid RCA wire payload") from exc


def validate_rca_input(
    *,
    raw_handoff: bytes,
    expected_tenant_id: UUID,
    expected_environment: str,
    expected_incident_id: UUID,
    expected_revision: int,
    expected_revision_fingerprint: str,
    expected_handoff_fingerprint: str,
    snapshot: TopologySnapshot,
    expected_topology: TopologySnapshotReference,
    expected_blast_policy: BlastRadiusPolicy,
    execution: ExecutionPins,
) -> RCAInput:
    """Authenticate the old handoff using independent caller-owned pins.

    This pure adapter does not query stores, admit a DELIVERY, allocate generation
    or authenticate a Kafka envelope (the latter remains the 5.11 entry path).
    """
    try:
        if type(raw_handoff) is not bytes:  # noqa: E721
            raise ValueError("Original handoff bytes required")
        if len(raw_handoff) > MAX_INPUT_BYTES:
            raise RCALimitError("RCA inbound handoff exceeds 8 MiB")
        if (
            type(expected_tenant_id) is not UUID
            or type(expected_incident_id) is not UUID
            or type(expected_revision) is not int  # noqa: E721
        ):  # noqa: E721
            raise ValueError("Typed independent scope and revision required")
        if any(
            type(v) is not str  # noqa: E721
            for v in (
                expected_environment,
                expected_revision_fingerprint,
                expected_handoff_fingerprint,
            )
        ):
            raise ValueError("Exact string pins required")
        TypeAdapter(Identifier).validate_python(expected_environment)
        TypeAdapter(Fingerprint).validate_python(expected_revision_fingerprint)
        TypeAdapter(Fingerprint).validate_python(expected_handoff_fingerprint)
        handoff = validate_phase5_handoff(
            raw=raw_handoff,
            snapshot=snapshot,
            expected_topology=expected_topology,
            expected_policy=expected_blast_policy,
        )
        incident = handoff.incident
        actual = (
            incident.tenant_id,
            incident.environment,
            incident.incident_id,
            incident.revision,
            incident.revision_fingerprint,
            handoff.handoff_fingerprint,
        )
        expected = (
            expected_tenant_id,
            expected_environment,
            expected_incident_id,
            expected_revision,
            expected_revision_fingerprint,
            expected_handoff_fingerprint,
        )
        if actual != expected:
            raise ValueError("Independent handoff pins mismatch")
        # Validate original bytes; never reconstruct a new handoff/generated_at.
        serialize_phase5_handoff(handoff)
        ref = handoff.topology_context.topology_snapshot
        source = RCAInputReference(
            tenant_id=incident.tenant_id,
            environment=incident.environment,
            incident_id=incident.incident_id,
            incident_revision=incident.revision,
            incident_revision_fingerprint=incident.revision_fingerprint,
            handoff_id=handoff.handoff_id,
            handoff_fingerprint=handoff.handoff_fingerprint,
            membership_fingerprint=handoff.membership_fingerprint,
            topology_context_fingerprint=handoff.topology_context.context_fingerprint,
            topology_truncated=handoff.topology_context.truncated,
            topology_truncation_reasons=handoff.topology_context.truncation_reasons,
            signal_ids=tuple(s.signal_id for s in incident.signal_references),
            member_service_ids=tuple(
                s.service_id for s in handoff.topology_context.member_services
            ),
            started_at=incident.started_at,
            last_seen_at=incident.last_seen_at,
            topology=TopologyReference(
                topology_id=ref.topology_id,
                topology_version=ref.topology_version,
                snapshot_fingerprint=ref.snapshot_fingerprint,
                captured_at=ref.captured_at,
            ),
        )
        return RCAInput(source=source, execution=_fresh(execution, ExecutionPins))
    except RCALimitError:
        raise
    except Exception as exc:
        raise RCAContractError("Invalid or unauthenticated RCA input") from exc
