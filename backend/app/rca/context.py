"""Task 5.4-C1 / S1 — Trusted admission and immutable evidence context assembly.

Authenticates raw Phase 4 handoff bytes against caller-owned tenant, environment,
incident revision, membership, topology, blast-radius policy, and RCA policy pins
before any downstream telemetry query dispatch can occur.

Reuses frozen ``validate_rca_input`` / ``validate_phase5_handoff`` and preserves
caller ownership of topology providers and existing graph edge orientation
(``upstream_service_id -> downstream_service_id`` = caller -> dependency).

C1 admission performs no telemetry queries. S1 delegates bounded read-only reads
to the approved adapters using a shared budget and freezes semantic snapshots.
Neither slice generates candidates, scores causes, or writes source records.
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import time
from collections import defaultdict, deque
from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Annotated, Any, Literal
from uuid import UUID

from pydantic import Field, TypeAdapter, field_validator, model_validator

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    BlastRadiusPolicy,
    BlastRadiusTopologyMismatchError,
    _canonical_bytes,
    _decode_object,
    _fresh,
)
from app.correlation.errors import (
    TopologyContractError,
    TopologyProviderError,
    TopologyQueryLimitError,
    TopologyVersionMismatchError,
)
from app.correlation.models import TopologySnapshotReference
from app.correlation.topology import TopologySnapshot
from app.correlation.topology_canonical import CanonicalTopologyProvider
from app.correlation.topology_neo4j import Neo4jTopologyProvider
from app.rca.config import (
    RCAPolicyConfig,
    RCAProviderId,
    compute_policy_fingerprint,
    validate_rca_policy_before_dispatch,
)
from app.rca.errors import RCAContractError, RCALimitError
from app.rca.models import (
    MAX_CONTEXT_BYTES,
    MAX_INPUT_BYTES,
    UTC,
    CanonicalUUID,
    Contract,
    ExecutionPins,
    EvidenceItem,
    FailureCode,
    Fingerprint,
    Identifier,
    MissingReason,
    ProviderCoverage,
    RCAFailure,
    RCAInput,
    RCAContextSnapshot,
    RCAInputReference,
    Revision,
)
from app.rca.serialization import (
    serialize_rca_contract,
    deserialize_rca_contract,
)
from app.rca.truth_boundary import ProjectedRuntimeMetric
from app.simulator.interfaces import ServiceType

if TYPE_CHECKING:
    from app.rca.adapters import ScopedMetricReader, ScopedEvidenceReader
    from app.rca.observability import RCAObserver
    from app.rca.observability_contracts import RCAObservationProvenance

SUPPORTED_ADMISSION_SCHEMA_VERSION: Literal["rca-admitted-context/1.0"] = (
    "rca-admitted-context/1.0"
)
MAX_ELIGIBLE_QUERY_SERVICES: int = 512

_IDENTIFIER_ADAPTER: TypeAdapter[str] = TypeAdapter(Identifier)
_FINGERPRINT_ADAPTER: TypeAdapter[str] = TypeAdapter(Fingerprint)


class RCAContextAssemblyError(RCAContractError):
    """Typed RCA context/admission error carrying an immutable RCAFailure (CR-05)."""

    def __init__(self, message: str, *, failure: RCAFailure) -> None:
        if type(failure) is not RCAFailure:
            raise ValueError("RCAFailure instance required")
        super().__init__(message)
        self._failure = failure

    @property
    def failure(self) -> RCAFailure:
        return self._failure


class RCAContextLimitError(RCALimitError):
    """Typed RCA context/admission limit error carrying an immutable RCAFailure (CR-05)."""

    def __init__(self, message: str, *, failure: RCAFailure) -> None:
        if type(failure) is not RCAFailure:
            raise ValueError("RCAFailure instance required")
        super().__init__(message)
        self._failure = failure

    @property
    def failure(self) -> RCAFailure:
        return self._failure


def _ordered_unique(
    values: tuple[Any, ...], key: Any = lambda v: str(v)
) -> tuple[Any, ...]:
    keys = [key(v) for v in values]
    if len(keys) != len(set(keys)):
        raise ValueError("Duplicate canonical key in admitted context collection")
    return tuple(sorted(values, key=key))


def _has_cause(exc: BaseException, target_type: type[BaseException]) -> bool:
    seen: set[int] = set()
    cursor: BaseException | None = exc
    while cursor is not None and id(cursor) not in seen:
        seen.add(id(cursor))
        if isinstance(cursor, target_type):
            return True
        cursor = cursor.__cause__ or cursor.__context__
    return False


class ServiceIdentityMapping(Contract):
    """One entry of the strict 1:1 service_name <-> service_id bijection from pinned topology."""

    service_name: Identifier
    service_id: CanonicalUUID
    service_type: ServiceType


class EffectiveEvidenceWindow(Contract):
    """Deterministic inclusive UTC evidence window and active-incident counterevidence bounds."""

    window_start: UTC
    policy_window_end: UTC
    effective_window_end: UTC
    observation_cutoff: UTC | None
    cutoff_clamped: bool
    active_interval_start: UTC
    active_interval_end: UTC

    @model_validator(mode="after")
    def _validate_bounds(self) -> EffectiveEvidenceWindow:
        if self.window_start > self.active_interval_start:
            raise ValueError("window_start cannot exceed active_interval_start")
        if self.active_interval_start > self.active_interval_end:
            raise ValueError("Reversed active incident interval")
        if self.active_interval_end > self.effective_window_end:
            raise ValueError("active_interval_end exceeds effective_window_end")
        if self.effective_window_end > self.policy_window_end:
            raise ValueError("effective_window_end exceeds policy_window_end")
        expected_clamped = (
            self.observation_cutoff is not None
            and self.observation_cutoff < self.policy_window_end
        )
        if self.cutoff_clamped != expected_clamped:
            raise ValueError("cutoff_clamped mirror mismatch")
        if self.cutoff_clamped and self.effective_window_end != self.observation_cutoff:
            raise ValueError(
                "Clamped effective_window_end must equal observation_cutoff"
            )
        if (
            not self.cutoff_clamped
            and self.effective_window_end != self.policy_window_end
        ):
            raise ValueError(
                "Unclamped effective_window_end must equal policy_window_end"
            )
        return self


@dataclass(frozen=True)
class PinnedTopologySource:
    """Caller-owned pinned topology handle bundle; Task 5.4 never closes caller handles."""

    snapshot: TopologySnapshot | None = None
    provider: CanonicalTopologyProvider | Neo4jTopologyProvider | None = None


class RCAContextAdmissionRequest(Contract):
    """Strict pre-dispatch admission request carrying caller-owned independent pins."""

    raw_handoff: bytes
    expected_tenant_id: CanonicalUUID
    expected_environment: Identifier
    expected_incident_id: CanonicalUUID
    expected_revision: Revision
    expected_revision_fingerprint: Fingerprint
    expected_handoff_fingerprint: Fingerprint
    expected_topology: TopologySnapshotReference
    expected_blast_policy: BlastRadiusPolicy
    execution: ExecutionPins
    policy: RCAPolicyConfig | bytes
    observation_cutoff: UTC | None = None


class AdmittedGraphContext(Contract):
    """Pure semantic admitted context; identical across equivalent pre-pinned, Canonical, and Neo4j views."""

    schema_version: Literal["rca-admitted-context/1.0"] = (
        SUPPORTED_ADMISSION_SCHEMA_VERSION
    )
    rca_input: RCAInput
    policy: RCAPolicyConfig
    policy_fingerprint: Fingerprint
    topology_snapshot: TopologySnapshot
    topology_coverage: ProviderCoverage
    topology_staleness_reason: Literal["TOPOLOGY_STALE"] | None
    service_name_to_id: Annotated[
        tuple[ServiceIdentityMapping, ...], Field(min_length=1, max_length=4096)
    ]
    member_service_names: Annotated[
        tuple[Identifier, ...], Field(min_length=1, max_length=512)
    ]
    eligible_service_ids: Annotated[
        tuple[CanonicalUUID, ...],
        Field(min_length=1, max_length=MAX_ELIGIBLE_QUERY_SERVICES),
    ]
    eligible_service_names: Annotated[
        tuple[Identifier, ...],
        Field(min_length=1, max_length=MAX_ELIGIBLE_QUERY_SERVICES),
    ]
    eligible_services_truncated: bool
    evidence_window: EffectiveEvidenceWindow
    admitted_context_fingerprint: Fingerprint

    @field_validator("service_name_to_id")
    @classmethod
    def _sort_mappings(
        cls, value: tuple[ServiceIdentityMapping, ...]
    ) -> tuple[ServiceIdentityMapping, ...]:
        ordered = _ordered_unique(value, lambda m: m.service_name)
        if len({m.service_id for m in ordered}) != len(ordered):
            raise ValueError("Duplicate service_id in service_name_to_id bijection")
        return ordered

    @field_validator("member_service_names", "eligible_service_names")
    @classmethod
    def _sort_names(cls, value: tuple[Identifier, ...]) -> tuple[Identifier, ...]:
        return _ordered_unique(value)

    @field_validator("eligible_service_ids")
    @classmethod
    def _sort_ids(cls, value: tuple[CanonicalUUID, ...]) -> tuple[CanonicalUUID, ...]:
        return _ordered_unique(value)

    @model_validator(mode="after")
    def _reconcile_admission(self) -> AdmittedGraphContext:
        if self.topology_coverage.provider != RCAProviderId.TOPOLOGY.value:
            raise ValueError("topology_coverage must target the topology provider")
        if (self.topology_staleness_reason == "TOPOLOGY_STALE") != (
            not self.topology_coverage.available
            and self.topology_coverage.reason == MissingReason.UNAVAILABLE
        ):
            raise ValueError("Topology staleness/coverage mismatch")
        expected_truncated = (
            self.rca_input.source.topology_truncated or self.eligible_services_truncated
        )
        if self.topology_coverage.truncated != expected_truncated:
            raise ValueError("topology_coverage.truncated mirror mismatch")

        computed_policy_fp = compute_policy_fingerprint(self.policy)
        if self.policy_fingerprint != computed_policy_fp:
            raise ValueError("policy_fingerprint does not match policy")
        if self.policy_fingerprint != self.rca_input.execution.policy_fingerprint:
            raise ValueError(
                "policy_fingerprint does not match rca_input.execution pin"
            )
        if self.policy.policy_version != self.rca_input.execution.policy_version:
            raise ValueError("policy_version does not match rca_input.execution pin")

        expected_topo = (
            self.rca_input.source.topology.topology_id,
            self.rca_input.source.topology.topology_version,
            self.rca_input.source.topology.snapshot_fingerprint,
        )
        actual_topo = (
            self.topology_snapshot.version.topology_id,
            self.topology_snapshot.version.topology_version,
            self.topology_snapshot.snapshot_fingerprint,
        )
        if actual_topo != expected_topo:
            raise ValueError(
                "topology_snapshot does not match rca_input.source.topology"
            )

        expected_nodes = {
            (n.name, n.service_id, n.service_type) for n in self.topology_snapshot.nodes
        }
        actual_nodes = {
            (m.service_name, m.service_id, m.service_type)
            for m in self.service_name_to_id
        }
        if (
            len(expected_nodes) != len(self.topology_snapshot.nodes)
            or actual_nodes != expected_nodes
        ):
            raise ValueError(
                "service_name_to_id does not match topology_snapshot.nodes"
            )

        by_id = {m.service_id: m.service_name for m in self.service_name_to_id}
        by_name = {m.service_name: m.service_id for m in self.service_name_to_id}
        if any(sid not in by_id for sid in self.rca_input.source.member_service_ids):
            raise ValueError(
                "Incident member_service_ids absent from topology bijection"
            )
        expected_member_names = tuple(
            sorted(by_id[sid] for sid in self.rca_input.source.member_service_ids)
        )
        if self.member_service_names != expected_member_names:
            raise ValueError(
                "member_service_names disagree with rca_input.source.member_service_ids"
            )

        if len(self.eligible_service_ids) != len(self.eligible_service_names):
            raise ValueError("Eligible service ID/name cardinality mismatch")
        if any(name not in by_name for name in self.eligible_service_names):
            raise ValueError(
                "Eligible service name absent from topology service_name_to_id bijection"
            )
        if {by_name[name] for name in self.eligible_service_names} != set(
            self.eligible_service_ids
        ):
            raise ValueError(
                "Eligible service names/IDs disagree with topology bijection"
            )
        if not set(self.rca_input.source.member_service_ids) <= set(
            self.eligible_service_ids
        ):
            raise ValueError("Member services must be included in eligible_service_ids")
        if self.admitted_context_fingerprint != compute_admitted_context_fingerprint(
            self
        ):
            raise ValueError("Admitted context fingerprint mismatch")
        return self


class RCAGraphAdmissionOutcome(Contract):
    """Complete C1 admission envelope separating pure semantic context from operational metadata."""

    admitted: AdmittedGraphContext
    topology_source_kind: Literal["provided_snapshot", "canonical", "neo4j"]
    topology_requests_charged: Literal[0, 1]
    elapsed_admission_ns: Annotated[int, Field(strict=True, ge=0)]


def compute_admitted_context_fingerprint(admitted: AdmittedGraphContext) -> str:
    """Compute canonical lowercase 64-hex SHA-256 over semantic admitted context fields."""
    if type(admitted) is not AdmittedGraphContext:
        raise RCAContextAssemblyError(
            "AdmittedGraphContext instance required",
            failure=RCAFailure(
                stage="CONTEXT",
                code=FailureCode.CONTEXT_FAILURE,
                recoverable=False,
            ),
        )
    try:
        payload = admitted.model_dump(mode="json")
        projection = {
            k: v for k, v in payload.items() if k != "admitted_context_fingerprint"
        }
        return hashlib.sha256(
            _canonical_bytes(projection, MAX_CONTEXT_BYTES)
        ).hexdigest()
    except BlastRadiusLimitError as exc:
        raise RCAContextLimitError(
            "Admitted graph context exceeds 2 MiB ceiling",
            failure=RCAFailure(
                stage="CONTEXT",
                code=FailureCode.LIMIT_EXCEEDED,
                recoverable=False,
            ),
        ) from exc
    except Exception as exc:
        raise RCAContextAssemblyError(
            "Failed to compute admitted context fingerprint",
            failure=RCAFailure(
                stage="CONTEXT",
                code=FailureCode.CONTEXT_FAILURE,
                recoverable=False,
            ),
        ) from exc


def serialize_admitted_graph_context(admitted: AdmittedGraphContext) -> bytes:
    """Revalidate and emit canonical UTF-8 JSON bytes for AdmittedGraphContext."""
    try:
        if type(admitted) is not AdmittedGraphContext:
            raise ValueError("AdmittedGraphContext instance required")
        # Check byte ceiling before full model revalidation so Pydantic never masks LIMIT_EXCEEDED.
        _canonical_bytes(admitted.model_dump(mode="json"), MAX_CONTEXT_BYTES)
        fresh = _fresh(admitted, AdmittedGraphContext)
        return _canonical_bytes(fresh.model_dump(mode="json"), MAX_CONTEXT_BYTES)
    except RCAContextLimitError:
        raise
    except BlastRadiusLimitError as exc:
        raise RCAContextLimitError(
            "Admitted graph context exceeds 2 MiB ceiling",
            failure=RCAFailure(
                stage="CONTEXT",
                code=FailureCode.LIMIT_EXCEEDED,
                recoverable=False,
            ),
        ) from exc
    except Exception as exc:
        raise RCAContextAssemblyError(
            "Invalid admitted graph context",
            failure=RCAFailure(
                stage="CONTEXT",
                code=FailureCode.CONTEXT_FAILURE,
                recoverable=False,
            ),
        ) from exc


def _validate_budget_seconds(value: float | None, *, name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RCAContextAssemblyError(
            f"{name} must be a finite numeric duration in seconds",
            failure=RCAFailure(
                stage="INPUT",
                code=FailureCode.INVALID_HANDOFF,
                recoverable=False,
            ),
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise RCAContextAssemblyError(
            f"{name} must be a finite numeric duration in seconds",
            failure=RCAFailure(
                stage="INPUT",
                code=FailureCode.INVALID_HANDOFF,
                recoverable=False,
            ),
        )
    return numeric


def _build_service_bijection(
    snapshot: TopologySnapshot,
) -> tuple[
    tuple[ServiceIdentityMapping, ...],
    dict[UUID, ServiceIdentityMapping],
    dict[str, ServiceIdentityMapping],
]:
    mappings: list[ServiceIdentityMapping] = []
    seen_names: set[str] = set()
    for node in snapshot.nodes:
        try:
            valid_name = _IDENTIFIER_ADAPTER.validate_python(node.name)
        except Exception as exc:
            raise RCAContextAssemblyError(
                "Topology node name is not a canonical RCA Identifier",
                failure=RCAFailure(
                    stage="INPUT",
                    code=FailureCode.TOPOLOGY_MISMATCH,
                    recoverable=False,
                ),
            ) from exc
        if valid_name in seen_names:
            raise RCAContextAssemblyError(
                "Duplicate service name prevents strict 1:1 topology bijection",
                failure=RCAFailure(
                    stage="INPUT",
                    code=FailureCode.TOPOLOGY_MISMATCH,
                    recoverable=False,
                ),
            )
        seen_names.add(valid_name)
        mappings.append(
            ServiceIdentityMapping(
                service_name=valid_name,
                service_id=node.service_id,
                service_type=node.service_type,
            )
        )
    ordered = tuple(sorted(mappings, key=lambda m: m.service_name))
    by_id = {m.service_id: m for m in ordered}
    by_name = {m.service_name: m for m in ordered}
    return ordered, by_id, by_name


def _compute_eligible_services_downstream(
    *,
    snapshot: TopologySnapshot,
    member_service_ids: tuple[UUID, ...],
    by_id: dict[UUID, ServiceIdentityMapping],
    max_hops: int,
    max_services: int = MAX_ELIGIBLE_QUERY_SERVICES,
) -> tuple[tuple[UUID, ...], tuple[str, ...], bool]:
    """Dedicated bounded DOWNSTREAM BFS skipping ServiceType.EXTERNAL during traversal (B3)."""
    for member_id in member_service_ids:
        if member_id not in by_id:
            raise RCAContextAssemblyError(
                "Incident member service absent from pinned topology snapshot",
                failure=RCAFailure(
                    stage="INPUT",
                    code=FailureCode.TOPOLOGY_MISMATCH,
                    recoverable=False,
                ),
            )

    downstream_adj: dict[UUID, list[UUID]] = {sid: [] for sid in by_id}
    for edge in snapshot.edges:
        downstream_adj[edge.upstream_service_id].append(edge.downstream_service_id)
    for sid in downstream_adj:
        downstream_adj[sid] = sorted(set(downstream_adj[sid]), key=str)

    # Members are always retained at depth 0; traversal never enters or crosses EXTERNAL nodes.
    member_set = set(member_service_ids)
    visited_depth: dict[UUID, int] = {sid: 0 for sid in member_service_ids}
    queue: deque[UUID] = deque(sorted(member_service_ids, key=str))

    while queue:
        current = queue.popleft()
        depth = visited_depth[current]
        if depth >= max_hops:
            continue
        if by_id[current].service_type == ServiceType.EXTERNAL:
            continue
        for target in downstream_adj[current]:
            if by_id[target].service_type == ServiceType.EXTERNAL:
                continue
            if target not in visited_depth:
                visited_depth[target] = depth + 1
                queue.append(target)

    nonmembers = sorted(
        (sid for sid in visited_depth if sid not in member_set),
        key=lambda sid: (visited_depth[sid], str(sid)),
    )
    truncated = False
    if len(member_set) + len(nonmembers) > max_services:
        truncated = True
        allowed_nonmembers = max(0, max_services - len(member_set))
        kept_ids = tuple(
            sorted(member_set | set(nonmembers[:allowed_nonmembers]), key=str)
        )
    else:
        kept_ids = tuple(sorted(visited_depth.keys(), key=str))

    kept_names = tuple(sorted(by_id[sid].service_name for sid in kept_ids))
    return kept_ids, kept_names, truncated


async def admit_rca_handoff_and_graph(
    *,
    request: RCAContextAdmissionRequest,
    topology_source: PinnedTopologySource,
    remaining_query_budget_seconds: float | None = None,
    remaining_run_deadline_seconds: float | None = None,
    observer: RCAObserver | None = None,
    parent_operation_id: str | None = None,
    observation_provenance: RCAObservationProvenance | None = None,
) -> RCAGraphAdmissionOutcome:
    """Authenticate a raw Phase 4 handoff and pinned topology before any telemetry dispatch.

    - Validates policy before dispatch (``validate_rca_policy_before_dispatch``).
    - Reconciles caller-owned independent scope, revision, membership, topology, and
      blast-radius policy pins via frozen ``validate_rca_input`` / ``validate_phase5_handoff``.
    - Accepts either a pre-pinned ``TopologySnapshot`` (0 topology requests) or a
      caller-owned ``CanonicalTopologyProvider`` / ``Neo4jTopologyProvider`` (1 request,
      never closed by this function).
    - Produces an ``AdmittedGraphContext`` that is byte-identical across equivalent
      pre-pinned, Canonical, and Neo4j graph views.
    """
    from app.rca.observability import (
        active_observer,
        default_unauthenticated_provenance,
        observe_validate_rca_input,
        provenance_from_validated_input,
        safe_merge_provenance,
    )

    obs = active_observer(observer)
    obs_prov = (
        observation_provenance
        if obs is not None and observation_provenance is not None
        else default_unauthenticated_provenance()
        if obs is not None
        else None
    )
    admission_cm: AbstractContextManager[Any] = (
        obs.operation(
            "context.admission",
            route="CONTEXT_ADMISSION",
            provenance=obs_prov,
            parent_operation_id=parent_operation_id,
        )
        if obs is not None and obs_prov is not None
        else nullcontext(None)
    )
    failure_hint: tuple[str, str | None, bool | None] | None = None

    with admission_cm as admission_span:
        try:
            start_ns = time.monotonic_ns()

            # 1. Strict request type & raw handoff 8 MiB ceiling check before any parse/dispatch
            if type(request) is not RCAContextAdmissionRequest:
                raise RCAContextAssemblyError(
                    "RCAContextAdmissionRequest instance required",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.INVALID_HANDOFF,
                        recoverable=False,
                    ),
                )
            if type(topology_source) is not PinnedTopologySource:
                raise RCAContextAssemblyError(
                    "PinnedTopologySource instance required",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.INVALID_HANDOFF,
                        recoverable=False,
                    ),
                )
            if type(request.raw_handoff) is not bytes:  # noqa: E721
                raise RCAContextAssemblyError(
                    "Original raw_handoff bytes required",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.INVALID_HANDOFF,
                        recoverable=False,
                    ),
                )
            if len(request.raw_handoff) > MAX_INPUT_BYTES:
                raise RCAContextLimitError(
                    "RCA inbound handoff exceeds 8 MiB ceiling",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.LIMIT_EXCEEDED,
                        recoverable=False,
                    ),
                )
            validated_query_budget = _validate_budget_seconds(
                remaining_query_budget_seconds, name="remaining_query_budget_seconds"
            )
            validated_run_deadline = _validate_budget_seconds(
                remaining_run_deadline_seconds, name="remaining_run_deadline_seconds"
            )

            # 2. Revalidate independent execution pins and policy BEFORE any provider dispatch
            try:
                if (
                    type(request.expected_tenant_id) is not UUID
                    or type(request.expected_incident_id) is not UUID
                    or type(request.expected_revision) is not int  # noqa: E721
                    or request.expected_revision < 1
                ):
                    raise ValueError("Typed UUID/revision caller pins required")
                execution = _fresh(request.execution, ExecutionPins)
                expected_topology = _fresh(
                    request.expected_topology, TopologySnapshotReference
                )
                expected_blast_policy = _fresh(
                    request.expected_blast_policy, BlastRadiusPolicy
                )
                expected_env = _IDENTIFIER_ADAPTER.validate_python(
                    request.expected_environment
                )
                expected_rev_fp = _FINGERPRINT_ADAPTER.validate_python(
                    request.expected_revision_fingerprint
                )
                expected_handoff_fp = _FINGERPRINT_ADAPTER.validate_python(
                    request.expected_handoff_fingerprint
                )
            except Exception as exc:
                raise RCAContextAssemblyError(
                    "Malformed caller-owned independent admission pins",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.INVALID_HANDOFF,
                        recoverable=False,
                    ),
                ) from exc

            try:
                validated_policy = validate_rca_policy_before_dispatch(
                    request.policy,
                    expected_fingerprint=execution.policy_fingerprint,
                )
                policy_fp = compute_policy_fingerprint(validated_policy)
            except RCALimitError as exc:
                raise RCAContextLimitError(
                    "RCA policy exceeds 256 KiB ceiling",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.LIMIT_EXCEEDED,
                        recoverable=False,
                    ),
                ) from exc
            except Exception as exc:
                raise RCAContextAssemblyError(
                    "RCA policy failed pre-dispatch validation or fingerprint check",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.INVALID_HANDOFF,
                        recoverable=False,
                    ),
                ) from exc

            if validated_policy.policy_version != execution.policy_version:
                failure_hint = ("TENANT_OR_VERSION_MISMATCH", None, False)
                raise RCAContextAssemblyError(
                    "RCA policy_version does not match execution.policy_version pin",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.INVALID_HANDOFF,
                        recoverable=False,
                    ),
                )

            if admission_span is not None:
                obs_prov = safe_merge_provenance(
                    obs_prov,
                    config_version=validated_policy.policy_version,
                    config_fingerprint=policy_fp,
                    code_revision=execution.code_revision,
                    executed_source_bundle_sha256=execution.executed_source_bundle_sha256,
                )
                admission_span.bind(obs_prov)

            # Validate optional observation_cutoff UTCness pre-dispatch
            observation_cutoff = request.observation_cutoff
            if observation_cutoff is not None and (
                not isinstance(observation_cutoff, datetime)
                or observation_cutoff.utcoffset() != timedelta(0)
            ):
                raise RCAContextAssemblyError(
                    "observation_cutoff must be timezone-aware UTC",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.INVALID_HANDOFF,
                        recoverable=False,
                    ),
                )

            # 3. Validate exclusive pinned topology source (snapshot XOR provider)
            has_snapshot = topology_source.snapshot is not None
            has_provider = topology_source.provider is not None
            if has_snapshot == has_provider:
                raise RCAContextAssemblyError(
                    "Exactly one of topology_source.snapshot or topology_source.provider is required",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.TOPOLOGY_MISMATCH,
                        recoverable=False,
                    ),
                )

            topology_requests_charged: Literal[0, 1]
            topology_source_kind: Literal["provided_snapshot", "canonical", "neo4j"]
            if has_snapshot:
                if type(topology_source.snapshot) is not TopologySnapshot:
                    raise RCAContextAssemblyError(
                        "Exact TopologySnapshot instance required",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.TOPOLOGY_MISMATCH,
                            recoverable=False,
                        ),
                    )
                try:
                    snapshot = _fresh(topology_source.snapshot, TopologySnapshot)
                except Exception as exc:
                    raise RCAContextAssemblyError(
                        "Invalid or tampered pinned TopologySnapshot",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.TOPOLOGY_MISMATCH,
                            recoverable=False,
                        ),
                    ) from exc
                topology_requests_charged = 0
                topology_source_kind = "provided_snapshot"
            else:
                provider = topology_source.provider
                if type(provider) not in (
                    CanonicalTopologyProvider,
                    Neo4jTopologyProvider,
                ):
                    raise RCAContextAssemblyError(
                        "Unsupported topology provider; CanonicalTopologyProvider or Neo4jTopologyProvider required",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.TOPOLOGY_MISMATCH,
                            recoverable=False,
                        ),
                    )
                assert provider is not None
                topo_cfg = next(
                    p
                    for p in validated_policy.providers
                    if p.provider == RCAProviderId.TOPOLOGY
                )
                if topo_cfg.max_requests < 1:
                    raise RCAContextAssemblyError(
                        "Policy topology max_requests == 0 forbids remote topology provider fetch",
                        failure=RCAFailure(
                            stage="CONTEXT",
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=False,
                        ),
                    )
                rem_query = (
                    validated_policy.query_budget.total_query_budget_seconds
                    if validated_query_budget is None
                    else validated_query_budget
                )
                rem_run = (
                    validated_policy.query_budget.run_deadline_seconds
                    if validated_run_deadline is None
                    else validated_run_deadline
                )
                effective_timeout = min(
                    validated_policy.query_budget.per_request_timeout_seconds,
                    rem_query,
                    rem_run,
                )
                if effective_timeout <= 0.0:
                    raise RCAContextAssemblyError(
                        "Monotonic query or run budget exhausted before topology fetch",
                        failure=RCAFailure(
                            stage="CONTEXT",
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=True,
                        ),
                    )
                topology_requests_charged = 1
                topology_source_kind = (
                    "canonical"
                    if type(provider) is CanonicalTopologyProvider
                    else "neo4j"
                )
                topo_cm: AbstractContextManager[Any] = (
                    obs.operation(
                        "context.topology_read",
                        route="TOPOLOGY_PROVIDER_CALL",
                        provenance=obs_prov,
                        parent_operation_id=admission_span.operation_id
                        if admission_span is not None
                        else None,
                        provider_id="topology",
                        network_send_started=True,
                    )
                    if obs is not None and obs_prov is not None
                    else nullcontext(None)
                )
                try:
                    with topo_cm as topo_span:
                        try:
                            fetched = await asyncio.wait_for(
                                provider.get_snapshot(
                                    expected_version=expected_topology.topology_version
                                ),
                                timeout=effective_timeout,
                            )
                        except BaseException as exc:
                            if topo_span is not None and not isinstance(
                                exc, asyncio.CancelledError
                            ):
                                if isinstance(exc, TopologyVersionMismatchError):
                                    topo_span.classify_failure(
                                        failure_code="TENANT_OR_VERSION_MISMATCH",
                                        recoverable=False,
                                    )
                                elif isinstance(exc, TopologyContractError):
                                    topo_span.classify_failure(
                                        failure_code="STALE_GRAPH",
                                        recoverable=False,
                                    )
                                elif isinstance(exc, TopologyQueryLimitError):
                                    topo_span.classify_failure(
                                        failure_code="CONTEXT_FAILURE",
                                        recoverable=False,
                                    )
                                elif isinstance(exc, TimeoutError):
                                    topo_span.classify_failure(
                                        failure_code="QUERY_TIMEOUT",
                                        status="TIMEOUT",
                                        recoverable=True,
                                    )
                                else:
                                    topo_span.classify_failure(
                                        failure_code="CONTEXT_FAILURE",
                                        recoverable=True,
                                    )
                            raise
                except (TopologyVersionMismatchError, TopologyContractError) as exc:
                    failure_hint = (
                        "TENANT_OR_VERSION_MISMATCH"
                        if isinstance(exc, TopologyVersionMismatchError)
                        else "STALE_GRAPH",
                        None,
                        False,
                    )
                    raise RCAContextAssemblyError(
                        "Topology provider version or contract mismatch",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.TOPOLOGY_MISMATCH,
                            recoverable=False,
                        ),
                    ) from exc
                except TopologyQueryLimitError as exc:
                    raise RCAContextLimitError(
                        "Topology provider exceeded graph size limit",
                        failure=RCAFailure(
                            stage="CONTEXT",
                            code=FailureCode.LIMIT_EXCEEDED,
                            recoverable=False,
                        ),
                    ) from exc
                except (asyncio.TimeoutError, TopologyProviderError) as exc:
                    if isinstance(exc, TimeoutError):
                        failure_hint = ("QUERY_TIMEOUT", "TIMEOUT", True)
                    raise RCAContextAssemblyError(
                        "Topology provider fetch failed or timed out",
                        failure=RCAFailure(
                            stage="CONTEXT",
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=True,
                        ),
                    ) from exc
                except Exception as exc:
                    raise RCAContextAssemblyError(
                        "Unexpected topology provider failure",
                        failure=RCAFailure(
                            stage="CONTEXT",
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=True,
                        ),
                    ) from exc
                try:
                    if type(fetched) is not TopologySnapshot:
                        raise ValueError(
                            "Topology provider returned non-TopologySnapshot"
                        )
                    snapshot = _fresh(fetched, TopologySnapshot)
                except Exception as exc:
                    failure_hint = ("STALE_GRAPH", None, False)
                    raise RCAContextAssemblyError(
                        "Topology provider returned invalid TopologySnapshot",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.TOPOLOGY_MISMATCH,
                            recoverable=False,
                        ),
                    ) from exc

            # 4. Reconcile snapshot identity and fingerprint against independent expected_topology pin
            actual_topo_pin = (
                snapshot.version.topology_id,
                snapshot.version.topology_version,
                snapshot.snapshot_fingerprint,
            )
            expected_topo_pin = (
                expected_topology.topology_id,
                expected_topology.topology_version,
                expected_topology.snapshot_fingerprint,
            )
            if actual_topo_pin != expected_topo_pin:
                failure_hint = (
                    "TENANT_OR_VERSION_MISMATCH"
                    if actual_topo_pin[:2] != expected_topo_pin[:2]
                    else "STALE_GRAPH",
                    None,
                    False,
                )
                raise RCAContextAssemblyError(
                    "Topology snapshot does not match caller-owned expected_topology pin",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.TOPOLOGY_MISMATCH,
                        recoverable=False,
                    ),
                )

            # 5. Authenticate raw Phase 4 handoff via frozen validate_rca_input -> validate_phase5_handoff
            try:
                rca_input = observe_validate_rca_input(
                    raw_handoff=request.raw_handoff,
                    expected_tenant_id=request.expected_tenant_id,
                    expected_environment=expected_env,
                    expected_incident_id=request.expected_incident_id,
                    expected_revision=request.expected_revision,
                    expected_revision_fingerprint=expected_rev_fp,
                    expected_handoff_fingerprint=expected_handoff_fp,
                    snapshot=snapshot,
                    expected_topology=expected_topology,
                    expected_blast_policy=expected_blast_policy,
                    execution=execution,
                    observer=obs,
                    operation="input.validate_handoff",
                    route="INPUT_VALIDATE_HANDOFF",
                    parent_operation_id=admission_span.operation_id
                    if admission_span is not None
                    else None,
                    provenance=obs_prov,
                )
            except RCALimitError as exc:
                raise RCAContextLimitError(
                    "RCA handoff exceeded 8 MiB ceiling",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.LIMIT_EXCEEDED,
                        recoverable=False,
                    ),
                ) from exc
            except Exception as exc:
                code = (
                    FailureCode.TOPOLOGY_MISMATCH
                    if _has_cause(exc, BlastRadiusTopologyMismatchError)
                    else FailureCode.INVALID_HANDOFF
                )
                if code == FailureCode.TOPOLOGY_MISMATCH:
                    failure_hint = ("TENANT_OR_VERSION_MISMATCH", None, False)
                raise RCAContextAssemblyError(
                    "Phase 4 handoff failed trusted pin or graph-semantic validation",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=code,
                        recoverable=False,
                    ),
                ) from exc

            if admission_span is not None:
                obs_prov = provenance_from_validated_input(rca_input, base=obs_prov)
                admission_span.bind(obs_prov)

            source = rca_input.source

            # 6. Validate deterministic observation_cutoff and build inclusive UTC evidence window
            if (
                observation_cutoff is not None
                and observation_cutoff < source.last_seen_at
            ):
                raise RCAContextAssemblyError(
                    "observation_cutoff cannot precede incident last_seen_at",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.INVALID_HANDOFF,
                        recoverable=False,
                    ),
                )
            window_start = source.started_at - timedelta(
                seconds=validated_policy.window.lookback_seconds
            )
            policy_window_end = source.last_seen_at + timedelta(
                seconds=validated_policy.window.lookahead_seconds
            )
            if (
                observation_cutoff is not None
                and observation_cutoff < policy_window_end
            ):
                effective_window_end = observation_cutoff
                cutoff_clamped = True
            else:
                effective_window_end = policy_window_end
                cutoff_clamped = False
            evidence_window = EffectiveEvidenceWindow(
                window_start=window_start,
                policy_window_end=policy_window_end,
                effective_window_end=effective_window_end,
                observation_cutoff=observation_cutoff,
                cutoff_clamped=cutoff_clamped,
                active_interval_start=source.started_at,
                active_interval_end=min(source.last_seen_at, effective_window_end),
            )

            # 7. Deterministic topology freshness against source.last_seen_at (zero datetime.now())
            future_skew = source.topology.captured_at - source.last_seen_at
            if future_skew > timedelta(
                seconds=validated_policy.freshness.max_future_clock_skew_seconds
            ):
                failure_hint = ("STALE_GRAPH", None, False)
                raise RCAContextAssemblyError(
                    "Topology snapshot captured_at exceeds max_future_clock_skew_seconds",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.TOPOLOGY_MISMATCH,
                        recoverable=False,
                    ),
                )
            topology_age = source.last_seen_at - source.topology.captured_at
            topology_stale = topology_age > timedelta(
                seconds=validated_policy.freshness.max_topology_age_seconds
            )
            if admission_span is not None and topology_stale:
                admission_span.set_fields(business_reason="TOPOLOGY_STALE")

            # 8. Strict 1:1 service_name <-> service_id bijection from authenticated snapshot
            mappings, by_id, _ = _build_service_bijection(snapshot)
            member_service_names = tuple(
                sorted(by_id[sid].service_name for sid in source.member_service_ids)
            )

            # 9. Dedicated bounded DOWNSTREAM BFS skipping EXTERNAL (cap MAX_ELIGIBLE_QUERY_SERVICES=512)
            eligible_ids, eligible_names, eligible_truncated = (
                _compute_eligible_services_downstream(
                    snapshot=snapshot,
                    member_service_ids=source.member_service_ids,
                    by_id=by_id,
                    max_hops=validated_policy.traversal.max_hops,
                    max_services=MAX_ELIGIBLE_QUERY_SERVICES,
                )
            )

            # 10. Assemble pure semantic AdmittedGraphContext + canonical fingerprint
            topo_truncated = source.topology_truncated or eligible_truncated
            if topology_stale:
                topology_coverage = ProviderCoverage(
                    provider=RCAProviderId.TOPOLOGY.value,
                    available=False,
                    reason=MissingReason.UNAVAILABLE,
                    truncated=topo_truncated,
                )
                staleness_reason: Literal["TOPOLOGY_STALE"] | None = "TOPOLOGY_STALE"
            else:
                topology_coverage = ProviderCoverage(
                    provider=RCAProviderId.TOPOLOGY.value,
                    available=True,
                    reason=None,
                    truncated=topo_truncated,
                )
                staleness_reason = None

            placeholder_fp = "0" * 64
            provisional = AdmittedGraphContext.model_construct(
                schema_version=SUPPORTED_ADMISSION_SCHEMA_VERSION,
                rca_input=rca_input,
                policy=validated_policy,
                policy_fingerprint=policy_fp,
                topology_snapshot=snapshot,
                topology_coverage=topology_coverage,
                topology_staleness_reason=staleness_reason,
                service_name_to_id=mappings,
                member_service_names=member_service_names,
                eligible_service_ids=eligible_ids,
                eligible_service_names=eligible_names,
                eligible_services_truncated=eligible_truncated,
                evidence_window=evidence_window,
                admitted_context_fingerprint=placeholder_fp,
            )
            admitted_fp = compute_admitted_context_fingerprint(provisional)
            admitted = AdmittedGraphContext(
                rca_input=rca_input,
                policy=validated_policy,
                policy_fingerprint=policy_fp,
                topology_snapshot=snapshot,
                topology_coverage=topology_coverage,
                topology_staleness_reason=staleness_reason,
                service_name_to_id=mappings,
                member_service_names=member_service_names,
                eligible_service_ids=eligible_ids,
                eligible_service_names=eligible_names,
                eligible_services_truncated=eligible_truncated,
                evidence_window=evidence_window,
                admitted_context_fingerprint=admitted_fp,
            )
            # Enforce 2 MiB ceiling on admitted graph context bytes
            serialize_admitted_graph_context(admitted)

            elapsed_ns = max(0, time.monotonic_ns() - start_ns)
            return RCAGraphAdmissionOutcome(
                admitted=admitted,
                topology_source_kind=topology_source_kind,
                topology_requests_charged=topology_requests_charged,
                elapsed_admission_ns=elapsed_ns,
            )
        except BaseException as exc:
            if admission_span is not None and not isinstance(
                exc, asyncio.CancelledError
            ):
                if failure_hint is not None:
                    admission_span.classify_failure(
                        failure_code=failure_hint[0],
                        status=failure_hint[1],
                        recoverable=failure_hint[2],
                    )
                elif isinstance(exc, (RCAContextAssemblyError, RCAContextLimitError)):
                    obs_code = (
                        "INVALID_HANDOFF"
                        if exc.failure.stage == "INPUT"
                        and exc.failure.code != FailureCode.TOPOLOGY_MISMATCH
                        else "STALE_GRAPH"
                        if exc.failure.code == FailureCode.TOPOLOGY_MISMATCH
                        else "CONTEXT_FAILURE"
                    )
                    admission_span.classify_failure(
                        failure_code=obs_code,
                        recoverable=exc.failure.recoverable,
                    )
            raise


class RCAContextAssemblyRequest(RCAContextAdmissionRequest):
    """Independent admission pins plus optional, explicitly supplied provider watermarks."""

    provider_watermarks: Annotated[
        tuple[tuple[RCAProviderId, UTC | None], ...], Field(max_length=3)
    ] = ()

    @field_validator("provider_watermarks")
    @classmethod
    def _watermarks(cls, value: tuple) -> tuple:
        if any(p == RCAProviderId.TOPOLOGY for p, _ in value):
            raise ValueError("Topology freshness comes from its authenticated snapshot")
        return _ordered_unique(value, lambda v: v[0].value)


@dataclass(frozen=True)
class RCAContextProviders:
    """Caller-owned handles. Assembly never opens a replacement or closes these handles."""

    topology: PinnedTopologySource
    metrics: ScopedMetricReader | None = None
    logs: ScopedEvidenceReader | None = None
    changes: ScopedEvidenceReader | None = None


class RCAProviderDiagnostic(Contract):
    provider: RCAProviderId
    enabled: bool
    requests_charged: Annotated[int, Field(strict=True, ge=0)] = 0
    requests_dispatched: Annotated[int, Field(strict=True, ge=0)] = 0
    raw_rows: Annotated[int, Field(strict=True, ge=0)] = 0
    retained_rows: Annotated[int, Field(strict=True, ge=0)] = 0
    response_bytes: Annotated[int, Field(strict=True, ge=0)] = 0
    dropped_evidence_items: Annotated[int, Field(strict=True, ge=0)] = 0
    watermark_at: UTC | None = None
    watermark_status: Literal["FRESH", "STALE", "NOT_REPORTED"] = "NOT_REPORTED"
    staleness_reason: Literal["TOPOLOGY_STALE", "PROVIDER_WATERMARK_STALE"] | None = (
        None
    )
    failure: RCAFailure | None = None

    @model_validator(mode="after")
    def _counts(self) -> RCAProviderDiagnostic:
        if (
            self.requests_dispatched > self.requests_charged
            or self.retained_rows > self.raw_rows
        ):
            raise ValueError("Inconsistent provider accounting")
        if self.watermark_status == "NOT_REPORTED":
            if self.watermark_at is not None or self.staleness_reason is not None:
                raise ValueError(
                    "Unreported watermark cannot carry freshness assertions"
                )
        elif self.watermark_at is None or (
            (self.watermark_status == "STALE") != (self.staleness_reason is not None)
        ):
            raise ValueError("Inconsistent watermark state")
        if not self.enabled and (
            self.requests_charged
            or self.raw_rows
            or self.response_bytes
            or self.failure
            or self.dropped_evidence_items
            or self.watermark_at is not None
        ):
            raise ValueError("Disabled provider must perform no work")
        return self


class RCAContextAssemblyResult(Contract):
    """Operational envelope; only context's semantic bytes define context_fingerprint."""

    schema_version: Literal["rca-context-assembly/1.0"] = "rca-context-assembly/1.0"
    admitted: AdmittedGraphContext
    topology_source_kind: Literal["provided_snapshot", "canonical", "neo4j"]
    context: RCAContextSnapshot
    diagnostics: Annotated[
        tuple[RCAProviderDiagnostic, ...], Field(min_length=4, max_length=4)
    ]
    failures: Annotated[tuple[RCAFailure, ...], Field(max_length=4)]
    total_requests_charged: Annotated[int, Field(strict=True, ge=0, le=8)]
    total_response_bytes: Annotated[int, Field(strict=True, ge=0)]
    elapsed_assembly_ns: Annotated[int, Field(strict=True, ge=0)]

    @field_validator("diagnostics")
    @classmethod
    def _diagnostics(cls, value: tuple) -> tuple:
        return _ordered_unique(value, lambda d: d.provider.value)

    @model_validator(mode="after")
    def _reconcile(self) -> RCAContextAssemblyResult:
        policy = self.admitted.policy
        if self.elapsed_assembly_ns >= int(
            policy.query_budget.run_deadline_seconds * 1_000_000_000
        ):
            raise ValueError("Assembly completed outside the selected run deadline")
        registry = {p.provider.value: p for p in policy.providers}
        if self.context.source != self.admitted.rca_input.source:
            raise ValueError("Context source differs from admitted pins")
        if len(self.context.evidence) > policy.limits.max_evidence_items:
            raise ValueError("Context exceeds selected policy's evidence cap")
        coverages = {p.provider: p for p in self.context.providers}
        if set(coverages) != {k for k, p in registry.items() if p.enabled}:
            raise ValueError("Context must record exactly its enabled providers")
        if {d.provider.value for d in self.diagnostics} != set(registry):
            raise ValueError("Diagnostics must cover the closed provider registry")
        if self.failures != tuple(
            d.failure for d in self.diagnostics if d.failure is not None
        ):
            raise ValueError("Failure list differs from provider diagnostics")
        if self.total_requests_charged != sum(
            d.requests_charged for d in self.diagnostics
        ):
            raise ValueError("Shared request total mismatch")
        if (
            self.total_requests_charged
            > policy.query_budget.max_total_provider_requests
        ):
            raise ValueError("Shared request budget exceeded")
        if self.total_response_bytes != sum(d.response_bytes for d in self.diagnostics):
            raise ValueError("Response byte total mismatch")
        for d in self.diagnostics:
            p = registry[d.provider.value]
            if d.enabled != p.enabled or d.requests_charged > p.max_requests:
                raise ValueError("Provider enabled/cap mismatch")
            if not d.enabled:
                continue
            c = coverages[d.provider.value]
            if (c.reason == MissingReason.PROVIDER_FAILURE) != (d.failure is not None):
                raise ValueError("Provider failure coverage requires its typed failure")
            if d.failure is not None:
                if (
                    c.available
                    or d.failure.stage != "CONTEXT"
                    or d.failure.code
                    not in (
                        FailureCode.CONTEXT_FAILURE,
                        FailureCode.LIMIT_EXCEEDED,
                    )
                ):
                    raise ValueError(
                        "Provider failure must use CONTEXT and CONTEXT_FAILURE|LIMIT_EXCEEDED"
                    )
            if d.dropped_evidence_items and not coverages[d.provider.value].truncated:
                raise ValueError("Dropped evidence requires provider truncation")
            if d.provider == RCAProviderId.TOPOLOGY and d.requests_charged != (
                0 if self.topology_source_kind == "provided_snapshot" else 1
            ):
                raise ValueError(
                    "Topology accounting disagrees with actual admission dispatch"
                )
            if d.provider == RCAProviderId.TOPOLOGY:
                expected_stale = self.admitted.topology_staleness_reason is not None
                if (
                    d.watermark_at
                    != self.admitted.rca_input.source.topology.captured_at
                    or d.watermark_status != ("STALE" if expected_stale else "FRESH")
                    or d.staleness_reason != self.admitted.topology_staleness_reason
                ):
                    raise ValueError("Topology watermark disagrees with admitted graph")
            elif d.watermark_at is not None:
                stale = (
                    d.watermark_at
                    < self.admitted.rca_input.source.last_seen_at
                    - timedelta(
                        seconds=policy.freshness.max_provider_watermark_lag_seconds
                    )
                )
                if d.watermark_status != (
                    "STALE" if stale else "FRESH"
                ) or d.staleness_reason != (
                    "PROVIDER_WATERMARK_STALE" if stale else None
                ):
                    raise ValueError(
                        "Provider watermark disagrees with admitted freshness policy"
                    )
            if d.watermark_status == "STALE" and (
                coverages[d.provider.value].available
                or coverages[d.provider.value].reason != MissingReason.UNAVAILABLE
                or d.failure is not None
            ):
                raise ValueError(
                    "Stale provider must be unavailable without a failure assertion"
                )
            if d.provider != RCAProviderId.TOPOLOGY:
                has_evidence = any(
                    e.provider == d.provider.value for e in self.context.evidence
                )
                if c.available and not d.requests_dispatched:
                    raise ValueError(
                        "Available telemetry requires an observed dispatch"
                    )
                if (
                    d.raw_rows
                    or d.retained_rows
                    or has_evidence
                    or d.dropped_evidence_items
                ) and (not d.requests_dispatched or not d.response_bytes):
                    raise ValueError(
                        "Telemetry observations require dispatched work and bytes"
                    )
                if (has_evidence or d.dropped_evidence_items) and not d.retained_rows:
                    raise ValueError(
                        "Normalized evidence requires retained source rows"
                    )
                if not c.available and (d.retained_rows or d.dropped_evidence_items):
                    raise ValueError("Unavailable telemetry cannot retain source rows")
                if (
                    c.reason == MissingReason.UNAVAILABLE
                    and d.watermark_status != "STALE"
                    and (
                        d.requests_charged
                        or d.raw_rows
                        or d.response_bytes
                        or d.watermark_at is not None
                    )
                ):
                    raise ValueError(
                        "Missing reader cannot claim observed work or freshness"
                    )
        if coverages["topology"] != self.admitted.topology_coverage:
            raise ValueError("Topology coverage differs from admitted graph")
        for item in self.context.evidence:
            if (
                item.provider == "topology"
                or item.service_id not in self.admitted.eligible_service_ids
                or item.source != registry[item.provider].source
                or not self.admitted.evidence_window.window_start
                <= item.start_at
                <= item.end_at
                <= self.admitted.evidence_window.effective_window_end
            ):
                raise ValueError("Evidence differs from admitted scope or cutoff")
        _canonical_bytes(
            self.context.model_dump(mode="json"), policy.limits.max_context_bytes
        )
        return self


# Metric name, symptom, counter, degraded bound, healthy bound, comparison.
# Alternate latency/crash encodings are defined by the frozen P05 compatibility matrix.
_METRIC_RULES = (
    (
        "simulated_cpu_utilization_pct",
        "metric.cpu_saturation",
        "counter.cpu_healthy",
        80.0,
        50.0,
        "high",
    ),
    (
        "simulated_memory_utilization_pct",
        "metric.memory_exhaustion",
        "counter.memory_healthy",
        80.0,
        50.0,
        "high",
    ),
    (
        "simulated_connection_pool_used",
        "metric.connection_pool_saturation",
        "counter.connection_pool_healthy",
        80.0,
        50.0,
        "high",
    ),
    (
        "simulated_effective_latency_ms",
        "metric.latency_degradation",
        "counter.latency_healthy",
        100.0,
        25.0,
        "high",
    ),
    (
        "http_request_duration_ms",
        "metric.latency_degradation",
        "counter.latency_healthy",
        150.0,
        80.0,
        "high",
    ),
    (
        "simulated_timeout_rate",
        "metric.timeout_rate_spike",
        "counter.latency_healthy",
        0.05,
        0.01,
        "high",
    ),
    (
        "simulated_error_rate",
        "metric.error_rate_spike",
        "counter.error_rate_healthy",
        0.05,
        0.01,
        "high",
    ),
    (
        "simulated_network_reachable",
        "metric.network_unreachable",
        "counter.availability_healthy",
        0.0,
        1.0,
        "low",
    ),
    (
        "simulated_is_available",
        "metric.service_unavailable",
        "counter.availability_healthy",
        0.0,
        1.0,
        "low",
    ),
    (
        "simulated_is_crashed",
        "metric.service_unavailable",
        "counter.availability_healthy",
        1.0,
        0.0,
        "crashed",
    ),
    (
        "http_requests_total",
        "metric.request_rate_surge",
        "counter.traffic_nominal",
        25.0,
        15.0,
        "high",
    ),
)


def normalize_projected_metrics(
    samples: tuple[ProjectedRuntimeMetric, ...], *, admitted: AdmittedGraphContext
) -> tuple[EvidenceItem, ...]:
    """Normalize measured, deduplicated values; absent/neutral data creates no evidence."""
    from app.rca.adapters import VICTORIAMETRICS_SOURCE_VERSION, derive_evidence_id

    try:
        if type(admitted) is not AdmittedGraphContext or type(samples) is not tuple:
            raise ValueError("Exact admitted context and tuple of samples required")
        admitted = _fresh(admitted, AdmittedGraphContext)
        seen: dict[UUID, ProjectedRuntimeMetric] = {}
        source, window = admitted.rca_input.source, admitted.evidence_window
        known_names = {r[0] for r in _METRIC_RULES}
        for raw in samples:
            if type(raw) is not ProjectedRuntimeMetric:
                raise ValueError("Exact projected metric type required")
            sample = _fresh(raw, ProjectedRuntimeMetric)
            if (
                (sample.tenant_id, sample.environment)
                != (source.tenant_id, source.environment)
                or sample.service not in admitted.eligible_service_names
                or sample.metric not in known_names
                or not window.window_start
                <= sample.timestamp
                <= window.effective_window_end
                or sample.value < 0.0
            ):
                raise ValueError("Invalid metric scope, window, name or value")
            if sample.metric in {
                "simulated_is_available",
                "simulated_is_crashed",
                "simulated_network_reachable",
            } and sample.value not in (0.0, 1.0):
                raise ValueError("Boolean metric must be zero or one")
            if (
                sample.metric in {"simulated_error_rate", "simulated_timeout_rate"}
                and sample.value > 1.0
            ):
                raise ValueError("Ratio metric exceeds one")
            if (
                sample.metric
                in {"simulated_cpu_utilization_pct", "simulated_memory_utilization_pct"}
                and sample.value > 100.0
            ):
                raise ValueError("Percentage metric exceeds 100")
            if sample.event_id in seen and seen[sample.event_id] != sample:
                raise ValueError("Conflicting duplicate metric event_id")
            seen[sample.event_id] = sample
        ordered = sorted(seen.values(), key=lambda s: (s.timestamp, str(s.event_id)))
        by_metric: dict[tuple[str, str], list[ProjectedRuntimeMetric]] = defaultdict(
            list
        )
        for sample in ordered:
            by_metric[sample.service, sample.metric].append(sample)
        rules = {r.category.value: r for r in admitted.policy.symptom_rules}
        services = {m.service_name: m.service_id for m in admitted.service_name_to_id}
        items: list[EvidenceItem] = []

        def emit(
            service: str,
            category: str,
            rows: list[ProjectedRuntimeMetric],
            start: datetime,
            end: datetime,
            value: float,
        ) -> None:
            rows = sorted(
                {s.event_id: s for s in rows}.values(),
                key=lambda s: (s.timestamp, str(s.event_id)),
            )
            record_id = f"vm:{services[service].hex}:{category.replace('.', '_')}:{rows[0].event_id.hex[:16]}"
            provenance = hashlib.sha256(
                _canonical_bytes(
                    [s.model_dump(mode="json") for s in rows], 16 * MAX_CONTEXT_BYTES
                )
            ).hexdigest()
            clipped_start = max(start, window.window_start)
            clipped_end = max(clipped_start, min(end, window.effective_window_end))
            item = EvidenceItem(
                evidence_id=derive_evidence_id(
                    tenant_id=source.tenant_id,
                    environment=source.environment,
                    service_id=services[service],
                    source="METRIC",
                    provider="victoriametrics",
                    source_version=VICTORIAMETRICS_SOURCE_VERSION,
                    source_record_id=record_id,
                    category=category,
                    redacted=False,
                ),
                tenant_id=source.tenant_id,
                environment=source.environment,
                service_id=services[service],
                source="METRIC",
                provider="victoriametrics",
                source_version=VICTORIAMETRICS_SOURCE_VERSION,
                source_record_id=record_id,
                provenance_fingerprint=provenance,
                category=category,
                start_at=clipped_start,
                end_at=clipped_end,
                observed_value=value,
                unit=rules[category].unit,
                missing_reason=None,
                redacted=False,
            )
            items.append(item)

        for service in sorted({s.service for s in ordered}):
            breaches: dict[
                str, list[tuple[datetime, float, list[ProjectedRuntimeMetric]]]
            ] = defaultdict(list)
            healthy: dict[str, list[bool]] = defaultdict(list)
            counter_rows: dict[str, list[ProjectedRuntimeMetric]] = defaultdict(list)
            for name, category, counter, bad_bound, good_bound, mode in _METRIC_RULES:
                rows = by_metric.get((service, name), [])
                observations: list[
                    tuple[datetime, float, list[ProjectedRuntimeMetric]]
                ] = []
                if name == "http_requests_total":
                    buckets: dict[int, list[ProjectedRuntimeMetric]] = defaultdict(list)
                    for row in rows:
                        buckets[
                            (row.timestamp - datetime(1970, 1, 1, tzinfo=timezone.utc))
                            // timedelta(seconds=1)
                        ].append(row)
                    for second, bucket in sorted(buckets.items()):
                        observations.append(
                            (
                                datetime(1970, 1, 1, tzinfo=timezone.utc)
                                + timedelta(seconds=second),
                                math.fsum(s.value for s in bucket),
                                bucket,
                            )
                        )
                else:
                    observations = [(s.timestamp, s.value, [s]) for s in rows]
                bad = [
                    o
                    for o in observations
                    if (o[1] <= bad_bound if mode == "low" else o[1] >= bad_bound)
                ]
                if bad:
                    # An observed crashed flag is the inverse availability measurement.
                    breaches[category].extend(
                        (t, 0.0 if mode == "crashed" else v, rs) for t, v, rs in bad
                    )
                active = [
                    o
                    for o in observations
                    if window.active_interval_start
                    <= o[0]
                    <= window.active_interval_end
                ]
                if name == "http_requests_total":
                    # Healthy counts use only observed active-interval requests,
                    # including fractional boundary buckets without lookback rows.
                    active_buckets: dict[int, list[ProjectedRuntimeMetric]] = (
                        defaultdict(list)
                    )
                    for row in rows:
                        if (
                            window.active_interval_start
                            <= row.timestamp
                            <= window.active_interval_end
                        ):
                            active_buckets[
                                (
                                    row.timestamp
                                    - datetime(1970, 1, 1, tzinfo=timezone.utc)
                                )
                                // timedelta(seconds=1)
                            ].append(row)
                    active = [
                        (
                            datetime(1970, 1, 1, tzinfo=timezone.utc)
                            + timedelta(seconds=n),
                            math.fsum(s.value for s in rs),
                            rs,
                        )
                        for n, rs in sorted(active_buckets.items())
                    ]
                healthy[counter].append(
                    bool(active)
                    and not bad
                    and all(
                        v >= good_bound if mode == "low" else v <= good_bound
                        for _, v, _ in active
                    )
                )
                counter_rows[counter].extend(s for _, _, rs in active for s in rs)
            for category, observations in sorted(breaches.items()):
                rows = [s for _, _, rs in observations for s in rs]
                values = [v for _, v, _ in observations]
                emit(
                    service,
                    category,
                    rows,
                    min(t for t, _, _ in observations),
                    max(t for t, _, _ in observations),
                    min(values)
                    if category
                    in ("metric.network_unreachable", "metric.service_unavailable")
                    else max(values),
                )
            for category, checks in sorted(healthy.items()):
                if not all(checks):
                    continue
                if category == "counter.error_rate_healthy" and any(
                    (
                        s.status_code is not None
                        and s.status_code.isdigit()
                        and int(s.status_code) >= 500
                    )
                    or s.outcome in ("error", "failure", "failed")
                    for s in ordered
                    if s.service == service
                ):
                    continue
                rows = counter_rows[category]
                value = (
                    1.0
                    if category == "counter.availability_healthy"
                    else max(s.value for s in rows)
                )
                if category == "counter.traffic_nominal":
                    bucket_values: dict[int, list[float]] = defaultdict(list)
                    for s in rows:
                        bucket_values[
                            (s.timestamp - datetime(1970, 1, 1, tzinfo=timezone.utc))
                            // timedelta(seconds=1)
                        ].append(s.value)
                    value = max(math.fsum(v) for v in bucket_values.values())
                elif category == "counter.latency_healthy":
                    value = max(
                        s.value for s in rows if s.metric != "simulated_timeout_rate"
                    )
                emit(
                    service,
                    category,
                    rows,
                    min(s.timestamp for s in rows),
                    max(s.timestamp for s in rows),
                    value,
                )
        return tuple(sorted(items, key=lambda e: (e.start_at, str(e.evidence_id))))
    except (ValueError, TypeError, OverflowError, BlastRadiusLimitError) as exc:
        raise RCAContractError("Invalid operational metric normalization") from exc


def _freeze_rca_context(
    admitted: AdmittedGraphContext,
    evidence: tuple[EvidenceItem, ...],
    coverage: tuple[ProviderCoverage, ...],
) -> RCAContextSnapshot:
    from app.rca.identity import compute_context_fingerprint

    admitted = _fresh(admitted, AdmittedGraphContext)
    expected = {p.provider.value: p for p in admitted.policy.providers if p.enabled}
    covers = {p.provider: _fresh(p, ProviderCoverage) for p in coverage}
    if len(covers) != len(coverage) or set(covers) != set(expected):
        raise RCAContractError("Exactly the enabled provider coverages are required")
    unique: dict[UUID, EvidenceItem] = {}
    for raw in evidence:
        if type(raw) is not EvidenceItem:
            raise RCAContractError("Exact EvidenceItem required")
        item = _fresh(raw, EvidenceItem)
        if (
            item.provider not in covers
            or not covers[item.provider].available
            or item.service_id not in admitted.eligible_service_ids
            or (item.tenant_id, item.environment)
            != (
                admitted.rca_input.source.tenant_id,
                admitted.rca_input.source.environment,
            )
            or not admitted.evidence_window.window_start
            <= item.start_at
            <= item.end_at
            <= admitted.evidence_window.effective_window_end
            or item.source != expected[item.provider].source
        ):
            raise RCAContractError(
                "Evidence does not match admitted provider, scope or window"
            )
        if item.evidence_id in unique and unique[item.evidence_id] != item:
            raise RCAContractError("Conflicting duplicate evidence identity")
        unique[item.evidence_id] = item
    ordered = sorted(unique.values(), key=lambda e: (e.start_at, str(e.evidence_id)))
    limit = admitted.policy.limits.max_evidence_items
    for item in ordered[limit:]:
        covers[item.provider] = covers[item.provider].model_copy(
            update={"truncated": True}
        )
    # Match the frozen contract's canonical collection order BEFORE fingerprinting.
    retained_evidence = tuple(sorted(ordered[:limit], key=lambda e: str(e.evidence_id)))
    retained_providers = tuple(sorted(covers.values(), key=lambda p: p.provider))
    try:
        provisional = RCAContextSnapshot.model_construct(
            source=admitted.rca_input.source,
            evidence=retained_evidence,
            providers=retained_providers,
            context_fingerprint="0" * 64,
        )
        context = RCAContextSnapshot(
            source=admitted.rca_input.source,
            evidence=retained_evidence,
            providers=retained_providers,
            context_fingerprint=compute_context_fingerprint(provisional),
        )
        _canonical_bytes(
            context.model_dump(mode="json"), admitted.policy.limits.max_context_bytes
        )
        serialize_rca_contract(context)
        return context
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAContextLimitError(
            "Context snapshot exceeds byte ceiling",
            failure=RCAFailure(
                stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
            ),
        ) from exc


async def assemble_rca_context(
    *,
    request: RCAContextAssemblyRequest,
    providers: RCAContextProviders,
    remaining_query_budget_seconds: float | None = None,
    remaining_run_deadline_seconds: float | None = None,
    clock_ns: Callable[[], int] = time.monotonic_ns,
    observer: RCAObserver | None = None,
    parent_operation_id: str | None = None,
    observation_provenance: RCAObservationProvenance | None = None,
) -> RCAContextAssemblyResult:
    """Assemble once, sequentially, with a single shared budget and no durable writes.

    Admission errors retain the approved C1 typed exception surface. Only after
    authenticated graph admission can provider failures yield a non-null snapshot.
    """
    from app.rca.adapters import (
        ProviderRequestBudget,
        ProviderWatermarkInput,
        ScopedMetricReader,
        ScopedEvidenceReader,
        ScopedMetricReadRequest,
        ScopedEvidenceReadRequest,
        ScopedMetricReadResult,
        ScopedEvidenceReadResult,
    )
    from app.rca.observability import (
        active_observer,
        default_unauthenticated_provenance,
        provenance_from_validated_input,
        safe_merge_provenance,
    )

    obs = active_observer(observer)
    obs_prov = (
        observation_provenance
        if obs is not None and observation_provenance is not None
        else default_unauthenticated_provenance()
        if obs is not None
        else None
    )
    assembly_cm: AbstractContextManager[Any] = (
        obs.operation(
            "context.assembly",
            route="CONTEXT_ASSEMBLY_LIVE",
            provenance=obs_prov,
            parent_operation_id=parent_operation_id,
        )
        if obs is not None and obs_prov is not None
        else nullcontext(None)
    )
    failure_hint: tuple[str, str | None, bool | None] | None = None

    with assembly_cm as assembly_span:
        try:
            try:
                if (
                    type(request) is not RCAContextAssemblyRequest
                    or type(providers) is not RCAContextProviders
                ):
                    raise ValueError(
                        "Exact assembly request and caller-owned providers required"
                    )
                if type(request.raw_handoff) is not bytes:  # noqa: E721
                    raise ValueError(
                        "Original handoff bytes are required before revalidation"
                    )
                if len(request.raw_handoff) > MAX_INPUT_BYTES:
                    raise RCAContextLimitError(
                        "RCA inbound handoff exceeds 8 MiB ceiling",
                        failure=RCAFailure(
                            stage="INPUT",
                            code=FailureCode.LIMIT_EXCEEDED,
                            recoverable=False,
                        ),
                    )
                if type(providers.topology) is not PinnedTopologySource:
                    raise ValueError("Pinned topology source required")
                for handle, cls in (
                    (providers.metrics, ScopedMetricReader),
                    (providers.logs, ScopedEvidenceReader),
                    (providers.changes, ScopedEvidenceReader),
                ):
                    if handle is not None and not isinstance(handle, cls):
                        raise ValueError("Invalid reader handle")
                if not callable(clock_ns):
                    raise ValueError("Monotonic clock required")
                start = clock_ns()
                request = _fresh(request, RCAContextAssemblyRequest)
                policy = validate_rca_policy_before_dispatch(
                    request.policy,
                    expected_fingerprint=request.execution.policy_fingerprint,
                )
                if policy.policy_version != request.execution.policy_version:
                    failure_hint = ("TENANT_OR_VERSION_MISMATCH", None, False)
                    raise ValueError("Policy version mismatch")
            except RCAContextLimitError:
                raise
            except RCALimitError as exc:
                raise RCAContextLimitError(
                    "RCA policy exceeds byte ceiling",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.LIMIT_EXCEEDED,
                        recoverable=False,
                    ),
                ) from exc
            except (ValueError, TypeError) as exc:
                raise RCAContextAssemblyError(
                    "Invalid assembly admission",
                    failure=RCAFailure(
                        stage="INPUT",
                        code=FailureCode.INVALID_HANDOFF,
                        recoverable=False,
                    ),
                ) from exc

            if assembly_span is not None:
                obs_prov = safe_merge_provenance(
                    obs_prov,
                    config_version=policy.policy_version,
                    config_fingerprint=request.execution.policy_fingerprint,
                    code_revision=request.execution.code_revision,
                    executed_source_bundle_sha256=request.execution.executed_source_bundle_sha256,
                )
                assembly_span.bind(obs_prov)

            query = _validate_budget_seconds(
                remaining_query_budget_seconds, name="remaining_query_budget_seconds"
            )
            run = _validate_budget_seconds(
                remaining_run_deadline_seconds, name="remaining_run_deadline_seconds"
            )
            run_deadline_ns = start + int(
                min(
                    policy.query_budget.run_deadline_seconds,
                    run
                    if run is not None
                    else policy.query_budget.run_deadline_seconds,
                )
                * 1_000_000_000
            )

            def elapsed_before_deadline() -> int:
                now = clock_ns()
                if now >= run_deadline_ns:
                    raise RCAContextAssemblyError(
                        "RCA context assembly run deadline expired",
                        failure=RCAFailure(
                            stage="CONTEXT",
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=True,
                        ),
                    )
                return max(0, now - start)

            spent = max(0, clock_ns() - start) / 1_000_000_000
            budget = ProviderRequestBudget(
                policy,
                remaining_query_budget_seconds=max(
                    0.0,
                    min(
                        policy.query_budget.total_query_budget_seconds,
                        query
                        if query is not None
                        else policy.query_budget.total_query_budget_seconds,
                    )
                    - spent,
                ),
                remaining_run_deadline_seconds=max(
                    0.0,
                    min(
                        policy.query_budget.run_deadline_seconds,
                        run
                        if run is not None
                        else policy.query_budget.run_deadline_seconds,
                    )
                    - spent,
                ),
                clock_ns=clock_ns,
            )
            if providers.topology.provider is not None:
                status, _ = budget.reserve_request(RCAProviderId.TOPOLOGY)
                if status != "RESERVED":
                    if status == "DEADLINE_EXPIRED":
                        failure_hint = ("QUERY_TIMEOUT", "TIMEOUT", True)
                    raise RCAContextAssemblyError(
                        "Topology request budget unavailable",
                        failure=RCAFailure(
                            stage="CONTEXT",
                            code=FailureCode.CONTEXT_FAILURE,
                            recoverable=status == "DEADLINE_EXPIRED",
                        ),
                    )
            admission = await admit_rca_handoff_and_graph(
                request=RCAContextAdmissionRequest(
                    **{
                        k: getattr(request, k)
                        for k in RCAContextAdmissionRequest.model_fields
                    }
                ),
                topology_source=providers.topology,
                remaining_query_budget_seconds=max(
                    0.0, budget.remaining_query_seconds()
                ),
                remaining_run_deadline_seconds=max(0.0, budget.remaining_run_seconds()),
                observer=obs,
                parent_operation_id=assembly_span.operation_id
                if assembly_span is not None
                else None,
                observation_provenance=obs_prov,
            )
            admitted = admission.admitted
            if assembly_span is not None:
                obs_prov = provenance_from_validated_input(
                    admitted.rca_input, base=obs_prov
                )
                assembly_span.bind(obs_prov)
            coverage = [admitted.topology_coverage]
            diagnostics = [
                RCAProviderDiagnostic(
                    provider=RCAProviderId.TOPOLOGY,
                    enabled=True,
                    requests_charged=admission.topology_requests_charged,
                    requests_dispatched=admission.topology_requests_charged,
                    watermark_at=admitted.rca_input.source.topology.captured_at,
                    watermark_status="FRESH"
                    if admitted.topology_coverage.available
                    else "STALE",
                    staleness_reason=admitted.topology_staleness_reason,
                )
            ]
            evidence: list[EvidenceItem] = []
            watermarks = dict(request.provider_watermarks)
            registry = {p.provider: p for p in policy.providers}
            result: ScopedMetricReadResult | ScopedEvidenceReadResult
            for provider, reader in (
                (RCAProviderId.VICTORIAMETRICS, providers.metrics),
                (RCAProviderId.OPENSEARCH_LOGS, providers.logs),
                (RCAProviderId.OPENSEARCH_CHANGES, providers.changes),
            ):
                if not registry[provider].enabled:
                    diagnostics.append(
                        RCAProviderDiagnostic(provider=provider, enabled=False)
                    )
                    continue
                if reader is None:
                    coverage.append(
                        ProviderCoverage(
                            provider=provider.value,
                            available=False,
                            reason=MissingReason.UNAVAILABLE,
                            truncated=False,
                        )
                    )
                    diagnostics.append(
                        RCAProviderDiagnostic(provider=provider, enabled=True)
                    )
                    continue
                wm = (
                    ProviderWatermarkInput(
                        provider=provider, watermark_at=watermarks[provider]
                    )
                    if provider in watermarks
                    else None
                )
                if provider == RCAProviderId.VICTORIAMETRICS:
                    assert isinstance(reader, ScopedMetricReader)
                    read_request = ScopedMetricReadRequest.from_admitted_context(
                        admitted, watermark_input=wm
                    )
                    if obs is not None:
                        raw_metric_result = await reader.read_metrics(
                            read_request,
                            budget=budget,
                            observer=obs,
                            parent_operation_id=assembly_span.operation_id
                            if assembly_span is not None
                            else None,
                            observation_provenance=obs_prov,
                        )
                    else:
                        raw_metric_result = await reader.read_metrics(
                            read_request, budget=budget
                        )
                    result = _fresh(raw_metric_result, ScopedMetricReadResult)
                    provider_coverage = result.coverage
                    try:
                        items = (
                            normalize_projected_metrics(
                                result.samples, admitted=admitted
                            )
                            if provider_coverage.available
                            else ()
                        )
                    except RCAContractError:
                        result = result.model_copy(
                            update={
                                "samples": (),
                                "coverage": ProviderCoverage(
                                    provider=provider.value,
                                    available=False,
                                    reason=MissingReason.PROVIDER_FAILURE,
                                    truncated=False,
                                ),
                                "failure": RCAFailure(
                                    stage="CONTEXT",
                                    code=FailureCode.CONTEXT_FAILURE,
                                    recoverable=False,
                                ),
                                "accounting": result.accounting.model_copy(
                                    update={"unique_samples_retained": 0}
                                ),
                            }
                        )
                        result = _fresh(result, ScopedMetricReadResult)
                        provider_coverage = result.coverage
                        items = ()
                else:
                    assert isinstance(reader, ScopedEvidenceReader)
                    assert provider in (
                        RCAProviderId.OPENSEARCH_LOGS,
                        RCAProviderId.OPENSEARCH_CHANGES,
                    )
                    evidence_request = ScopedEvidenceReadRequest.from_admitted_context(
                        admitted, provider=provider, watermark_input=wm
                    )
                    if obs is not None:
                        raw_evidence_result = await reader.read_evidence(
                            evidence_request,
                            budget=budget,
                            observer=obs,
                            parent_operation_id=assembly_span.operation_id
                            if assembly_span is not None
                            else None,
                            observation_provenance=obs_prov,
                        )
                    else:
                        raw_evidence_result = await reader.read_evidence(
                            evidence_request, budget=budget
                        )
                    evidence_result = _fresh(
                        raw_evidence_result, ScopedEvidenceReadResult
                    )
                    assert evidence_result.coverage is not None
                    provider_coverage = evidence_result.coverage
                    items = evidence_result.evidence
                    result = evidence_result
                coverage.append(provider_coverage)
                evidence.extend(items)
                a = result.accounting
                diagnostics.append(
                    RCAProviderDiagnostic(
                        provider=provider,
                        enabled=True,
                        requests_charged=a.requests_charged,
                        requests_dispatched=a.requests_dispatched,
                        raw_rows=a.raw_samples_parsed,
                        retained_rows=a.unique_samples_retained
                        if provider_coverage.available
                        else 0,
                        response_bytes=a.total_bytes_read,
                        watermark_at=result.watermark_at,
                        watermark_status=result.watermark_status,
                        staleness_reason=result.staleness_reason,
                        failure=result.failure,
                    )
                )
            context = _freeze_rca_context(admitted, tuple(evidence), tuple(coverage))
            kept = {e.evidence_id for e in context.evidence}
            diagnostics = [
                d.model_copy(
                    update={
                        "dropped_evidence_items": len(
                            {
                                e.evidence_id
                                for e in evidence
                                if e.provider == d.provider.value
                                and e.evidence_id not in kept
                            }
                        )
                    }
                )
                for d in diagnostics
            ]
            diagnostics.sort(key=lambda d: d.provider.value)
            assembled = RCAContextAssemblyResult(
                admitted=admitted,
                topology_source_kind=admission.topology_source_kind,
                context=context,
                diagnostics=tuple(diagnostics),
                failures=tuple(d.failure for d in diagnostics if d.failure is not None),
                total_requests_charged=budget.total_charged,
                total_response_bytes=sum(d.response_bytes for d in diagnostics),
                elapsed_assembly_ns=elapsed_before_deadline(),
            )
            # Include the result's own validation/fingerprint work in the same deadline.
            final_assembled = assembled.model_copy(
                update={"elapsed_assembly_ns": elapsed_before_deadline()}
            )
            if assembly_span is not None:
                obs_prov = safe_merge_provenance(
                    obs_prov,
                    context_fingerprint=final_assembled.context.context_fingerprint,
                )
                assembly_span.bind(obs_prov)
                is_partial = bool(final_assembled.failures) or any(
                    not c.available for c in final_assembled.context.providers
                )
                assembly_span.set_fields(
                    reported_failure_count=len(final_assembled.failures),
                    business_reason="PARTIAL_CONTEXT" if is_partial else None,
                )
            return final_assembled
        except BaseException as exc:
            if assembly_span is not None and not isinstance(
                exc, asyncio.CancelledError
            ):
                if failure_hint is not None:
                    assembly_span.classify_failure(
                        failure_code=failure_hint[0],
                        status=failure_hint[1],
                        recoverable=failure_hint[2],
                    )
                elif isinstance(exc, (RCAContextAssemblyError, RCAContextLimitError)):
                    if _has_cause(exc, TimeoutError):
                        assembly_span.classify_failure(
                            failure_code="QUERY_TIMEOUT",
                            status="TIMEOUT",
                            recoverable=exc.failure.recoverable,
                        )
                    elif _has_cause(exc, TopologyVersionMismatchError) or _has_cause(
                        exc, BlastRadiusTopologyMismatchError
                    ):
                        assembly_span.classify_failure(
                            failure_code="TENANT_OR_VERSION_MISMATCH",
                            recoverable=exc.failure.recoverable,
                        )
                    else:
                        obs_code = (
                            "INVALID_HANDOFF"
                            if exc.failure.stage == "INPUT"
                            and exc.failure.code != FailureCode.TOPOLOGY_MISMATCH
                            else "STALE_GRAPH"
                            if exc.failure.code == FailureCode.TOPOLOGY_MISMATCH
                            else "CONTEXT_FAILURE"
                        )
                        assembly_span.classify_failure(
                            failure_code=obs_code,
                            recoverable=exc.failure.recoverable,
                        )
            raise


def serialize_context_assembly_result(result: RCAContextAssemblyResult) -> bytes:
    """Bounded operational wrapper; the frozen context schema is unchanged."""
    try:
        if type(result) is not RCAContextAssemblyResult:
            raise ValueError("Exact assembly result required")
        result = _fresh(result, RCAContextAssemblyResult)
        return _canonical_bytes(
            result.model_dump(mode="json"), 2 * MAX_CONTEXT_BYTES + 65536
        )
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAContextLimitError(
            "Assembly wrapper exceeds byte ceiling",
            failure=RCAFailure(
                stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
            ),
        ) from exc
    except (ValueError, TypeError) as exc:
        raise RCAContextAssemblyError(
            "Invalid assembly result",
            failure=RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
            ),
        ) from exc


def deserialize_context_assembly_result(raw: bytes) -> RCAContextAssemblyResult:
    try:
        if type(raw) is not bytes:  # noqa: E721
            raise ValueError("Canonical wrapper bytes required")
        value = _decode_object(raw, 2 * MAX_CONTEXT_BYTES + 65536)
        result = RCAContextAssemblyResult.model_validate_json(
            _canonical_bytes(value, 2 * MAX_CONTEXT_BYTES + 65536)
        )
        serialize_context_assembly_result(result)
        return result
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAContextLimitError(
            "Assembly wrapper exceeds byte ceiling",
            failure=RCAFailure(
                stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
            ),
        ) from exc
    except (ValueError, TypeError) as exc:
        raise RCAContextAssemblyError(
            "Invalid assembly wire result",
            failure=RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
            ),
        ) from exc


def restore_rca_context_snapshot(
    raw: bytes, *, expected_source: RCAInputReference, expected_context_fingerprint: str
) -> RCAContextSnapshot:
    """Restore authenticated retained bytes without fetching or silently refreshing providers.

    The caller owns durable binding/authorization (Task 5.9). These independent
    expected pins must come from that binding, not from mirrors in the payload.
    """
    try:
        source = _fresh(expected_source, RCAInputReference)
        fingerprint = _FINGERPRINT_ADAPTER.validate_python(expected_context_fingerprint)
        context = deserialize_rca_contract(raw, RCAContextSnapshot)
        if context.source != source or context.context_fingerprint != fingerprint:
            raise ValueError("Retained context differs from independent binding")
        return context
    except RCALimitError as exc:
        raise RCAContextLimitError(
            "Retained context exceeds byte ceiling",
            failure=RCAFailure(
                stage="CONTEXT", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
            ),
        ) from exc
    except (ValueError, TypeError) as exc:
        raise RCAContextAssemblyError(
            "Invalid retained context binding",
            failure=RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
            ),
        ) from exc
