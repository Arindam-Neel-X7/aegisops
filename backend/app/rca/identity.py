"""Pure logical identifiers. These functions never admit work or allocate generations."""

from __future__ import annotations

import hashlib
from typing import Any
from uuid import NAMESPACE_DNS, UUID, uuid5

from pydantic import TypeAdapter

from app.correlation.blast_radius import _canonical_bytes, _fresh
from app.rca.errors import RCAIdentityError
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    MAX_CONTEXT_BYTES,
    MAX_PHASE6_BYTES,
    Contract,
    DeliveryRequestIdentity,
    Fingerprint,
    Identifier,
    Phase6RCAHandoff,
    RCAAnalysis,
    RCAAnalysisIdentity,
    RCAContextSnapshot,
    ReanalysisRequestIdentity,
)

ANALYSIS_NAMESPACE = uuid5(NAMESPACE_DNS, "aegisops.rca.analysis/v1")
REQUEST_NAMESPACE = uuid5(NAMESPACE_DNS, "aegisops.rca.request/v1")
CANDIDATE_NAMESPACE = uuid5(NAMESPACE_DNS, "aegisops.rca.candidate/v1")
PHASE6_NAMESPACE = uuid5(NAMESPACE_DNS, "aegisops.rca.phase6-handoff/v1")


def _derive(namespace: UUID, projection: dict[str, Any]) -> UUID:
    return uuid5(
        namespace,
        hashlib.sha256(_canonical_bytes(projection, MAX_ANALYSIS_BYTES)).hexdigest(),
    )


def derive_analysis_id(identity: RCAAnalysisIdentity) -> UUID:
    try:
        if type(identity) is not RCAAnalysisIdentity:
            raise ValueError("Wrong identity type")
        return _derive(
            ANALYSIS_NAMESPACE,
            _fresh(identity, RCAAnalysisIdentity).model_dump(mode="json"),
        )
    except Exception as exc:
        raise RCAIdentityError("Invalid RCA analysis identity") from exc


def derive_request_id(
    identity: DeliveryRequestIdentity | ReanalysisRequestIdentity,
) -> UUID:
    try:
        if type(identity) not in (DeliveryRequestIdentity, ReanalysisRequestIdentity):
            raise ValueError("Wrong request identity type")
        return _derive(
            REQUEST_NAMESPACE, _fresh(identity, type(identity)).model_dump(mode="json")
        )
    except Exception as exc:
        raise RCAIdentityError("Invalid RCA request identity") from exc


def derive_candidate_id(service_id: UUID, category: str) -> UUID:
    try:
        if type(service_id) is not UUID:
            raise ValueError("UUID required")
        value = TypeAdapter(Identifier).validate_python(category)
        return _derive(
            CANDIDATE_NAMESPACE, {"service_id": str(service_id), "category": value}
        )
    except Exception as exc:
        raise RCAIdentityError("Invalid RCA candidate identity") from exc


def _fingerprint(
    value: Contract, cls: type[Contract], omit: tuple[str, ...], limit: int
) -> str:
    # Called inside model validation: no recursive model revalidation here. Public
    # serialization revalidates the complete tree before trusting these mirrors.
    if type(value) is not cls:
        raise RCAIdentityError("Wrong fingerprint contract type")
    payload = value.model_dump(mode="json")
    projection = {k: v for k, v in payload.items() if k not in omit}
    return hashlib.sha256(_canonical_bytes(projection, limit)).hexdigest()


def compute_context_fingerprint(context: RCAContextSnapshot) -> str:
    return _fingerprint(
        context, RCAContextSnapshot, ("context_fingerprint",), MAX_CONTEXT_BYTES
    )


def compute_result_fingerprint(analysis: RCAAnalysis) -> str:
    return _fingerprint(
        analysis, RCAAnalysis, ("result_fingerprint",), MAX_ANALYSIS_BYTES
    )


def compute_phase6_fingerprint(handoff: Phase6RCAHandoff) -> str:
    return _fingerprint(
        handoff,
        Phase6RCAHandoff,
        ("handoff_id", "handoff_fingerprint"),
        MAX_PHASE6_BYTES,
    )


def derive_phase6_handoff_id(fingerprint: str) -> UUID:
    try:
        return uuid5(
            PHASE6_NAMESPACE, TypeAdapter(Fingerprint).validate_python(fingerprint)
        )
    except Exception as exc:
        raise RCAIdentityError("Invalid Phase 6 handoff fingerprint") from exc
