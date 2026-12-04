"""Task 5.5-C1 unit and adversarial tests for candidate-generation result and disposition contracts.

Verifies ONLY the approved A1-R2 bounded generation-result envelope, disposition ledger
records, closed enums, typed errors, canonical serialization/fingerprinting, cross-contract
binding authentication, and pure-domain / pre-T1 boundaries.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_DNS, UUID, uuid5

import pytest
from pydantic import ValidationError

from app.correlation.blast_radius import BlastRadiusPolicy
from app.correlation.handoff import build_phase5_handoff, serialize_phase5_handoff
from app.correlation.models import (
    CorrelationWindowState,
    IncidentAggregate,
    IncidentSignalReference,
    IncidentStatus,
    TopologySnapshotReference,
)
from app.correlation.topology import (
    DirectedTopologyEdge,
    TopologyServiceNode,
    TopologySnapshot,
    TopologyVersion,
)
from app.rca.candidates import (
    MAX_CANDIDATE_GENERATION_BYTES,
    MAX_DISPOSITION_EXCLUDED_ENTRIES,
    MAX_DISPOSITION_INCLUDED_ENTRIES,
    SUPPORTED_CANDIDATE_GENERATION_SCHEMA_VERSION,
    UNRESOLVED_ASSUMPTION_TEMPLATES,
    CandidateAssumptionKey,
    CandidateDispositionLedger,
    CandidateExclusionReason,
    CandidateGenerationResult,
    CandidateTruncationReason,
    ExcludedDispositionEntry,
    ExclusionReasonCount,
    IncludedCandidateEntry,
    RCACandidateGenerationError,
    RCACandidateLimitError,
    build_candidate_generation_result,
    compute_candidate_generation_fingerprint,
    deserialize_candidate_generation_result,
    generate_candidates,
    generate_candidates_from_assembly,
    serialize_candidate_generation_result,
    validate_candidate_generation_binding,
    validate_candidate_generation_binding_from_assembly,
)
from app.rca.config import (
    CauseCategory,
    RCAProviderId,
    build_ablation_rca_policies,
    build_baseline_rca_policy,
    build_change_aware_rca_policy,
    compute_policy_fingerprint,
    contains_unsafe_rca_text,
    validate_safe_rca_text,
)
from app.rca.context import (
    AdmittedGraphContext,
    PinnedTopologySource,
    RCAContextAdmissionRequest,
    RCAContextAssemblyResult,
    RCAProviderDiagnostic,
    admit_rca_handoff_and_graph,
)
from app.rca.errors import RCAContractError, RCALimitError
from app.rca.identity import compute_context_fingerprint, derive_candidate_id
from app.rca.models import (
    CandidateCause,
    EvidenceItem,
    ExecutionPins,
    FailureCode,
    MissingReason,
    ProviderCoverage,
    RCAContextSnapshot,
    RCAFailure,
    RCAPath,
)
from app.simulator.interfaces import DependencyType, ServiceType
from app.simulator.topology.canonical import (
    CANONICAL_TOPOLOGY_VERSION,
    build_canonical_topology,
    canonical_service_id,
)
from app.telemetry.schemas import EventSeverity

_NS = uuid5(NAMESPACE_DNS, "aegisops.test.task5_5_c1")
_TENANT = uuid5(_NS, "tenant-prod")
_EPOCH = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
_REPO_ROOT = Path(__file__).resolve().parents[2]


def _canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _independent_generation_fingerprint(payload: dict[str, Any]) -> str:
    projection = {k: v for k, v in payload.items() if k != "generation_fingerprint"}
    return hashlib.sha256(_canonical_json(projection)).hexdigest()


def _canonical_snapshot() -> TopologySnapshot:
    topo = build_canonical_topology()
    return TopologySnapshot.create(
        version=TopologyVersion(
            topology_id=topo.topology_id,
            topology_version=CANONICAL_TOPOLOGY_VERSION,
        ),
        nodes=[
            TopologyServiceNode(
                service_id=s.service_id, name=s.name, service_type=s.service_type
            )
            for s in topo.services
        ],
        edges=[
            DirectedTopologyEdge(
                upstream_service_id=e.upstream_service_id,
                downstream_service_id=e.downstream_service_id,
                dependency_type=e.dependency_type,
            )
            for e in topo.dependencies
        ],
    )


async def _admit_canonical(
    *,
    member_services: tuple[str, ...] = ("order-service",),
    policy: Any = None,
    topology_captured_at: datetime = _EPOCH,
    blast_policy: BlastRadiusPolicy | None = None,
    snapshot: TopologySnapshot | None = None,
) -> AdmittedGraphContext:
    snap = snapshot if snapshot is not None else _canonical_snapshot()
    policy_obj = policy if policy is not None else build_baseline_rca_policy()
    policy_fp = compute_policy_fingerprint(policy_obj)
    b_policy = blast_policy if blast_policy is not None else BlastRadiusPolicy()
    incident_started = _EPOCH + timedelta(seconds=250)
    incident_last_seen = _EPOCH + timedelta(seconds=265)
    topo_ref = TopologySnapshotReference(
        topology_id=snap.version.topology_id,
        topology_version=snap.version.topology_version,
        snapshot_fingerprint=snap.snapshot_fingerprint,
        captured_at=topology_captured_at,
        provider="canonical",
    )
    signals = tuple(
        IncidentSignalReference(
            signal_id=uuid5(_NS, f"sig:{svc}:{idx}"),
            semantic_fingerprint=f"{idx:064x}",
            tenant_id=_TENANT,
            environment="production",
            service=svc,
            event_time=incident_started + timedelta(seconds=idx),
            severity=EventSeverity.ERROR,
            anomaly_score=0.9,
        )
        for idx, svc in enumerate(member_services)
    )
    incident = IncidentAggregate.create(
        incident_id=uuid5(
            _NS, f"inc:{member_services}:{topology_captured_at.isoformat()}"
        ),
        incident_number="INC-2026-5501",
        tenant_id=_TENANT,
        environment="production",
        revision=1,
        status=IncidentStatus.OPEN,
        correlation_state=CorrelationWindowState.FINALIZED,
        severity=EventSeverity.ERROR,
        severity_policy_version="max-member-severity/v1",
        primary_service=member_services[0],
        affected_services=member_services,
        signal_references=signals,
        correlation_evidence=(),
        started_at=incident_started,
        last_seen_at=incident_last_seen,
        created_at=incident_started,
        updated_at=incident_last_seen,
        topology_snapshot=topo_ref,
    )
    handoff = build_phase5_handoff(
        incident=incident,
        snapshot=snap,
        expected_topology=topo_ref,
        policy=b_policy,
        as_of=max(incident_last_seen, topology_captured_at),
    )
    execution = ExecutionPins(
        policy_version=policy_obj.policy_version,
        policy_fingerprint=policy_fp,
        algorithm_version="rca-baseline/1.0",
        executed_source_bundle_sha256="a" * 64,
        code_revision="133308f28a06f062638bbb539a106cfa1541a7e8",
    )
    req = RCAContextAdmissionRequest(
        raw_handoff=serialize_phase5_handoff(handoff),
        expected_tenant_id=_TENANT,
        expected_environment="production",
        expected_incident_id=incident.incident_id,
        expected_revision=1,
        expected_revision_fingerprint=incident.revision_fingerprint,
        expected_handoff_fingerprint=handoff.handoff_fingerprint,
        expected_topology=topo_ref,
        expected_blast_policy=b_policy,
        execution=execution,
        policy=policy_obj,
    )
    outcome = await admit_rca_handoff_and_graph(
        request=req, topology_source=PinnedTopologySource(snapshot=snap)
    )
    return outcome.admitted


def _make_evidence(
    *,
    key: str,
    service_id: UUID,
    category: str,
    source: Any = "METRIC",
    provider: str = "victoriametrics",
    observed_value: float | None = 92.5,
    unit: str | None = "percent",
    missing_reason: MissingReason | None = None,
    redacted: bool = False,
    start_at: datetime = _EPOCH + timedelta(seconds=240),
    end_at: datetime = _EPOCH + timedelta(seconds=260),
) -> EvidenceItem:
    return EvidenceItem(
        evidence_id=uuid5(_NS, f"ev:{key}"),
        tenant_id=_TENANT,
        environment="production",
        service_id=service_id,
        source=source,
        provider=provider,
        source_version="v1",
        source_record_id=f"rec-{key}",
        provenance_fingerprint=hashlib.sha256(key.encode("utf-8")).hexdigest(),
        category=category,
        start_at=start_at,
        end_at=end_at,
        observed_value=observed_value,
        unit=unit,
        missing_reason=missing_reason,
        redacted=redacted,
    )


def _make_context(
    admitted: AdmittedGraphContext,
    *,
    evidence: tuple[EvidenceItem, ...] = (),
    vm_truncated: bool = False,
    vm_available: bool = True,
    logs_truncated: bool = False,
) -> RCAContextSnapshot:
    providers = (
        admitted.topology_coverage,
        ProviderCoverage(
            provider=RCAProviderId.VICTORIAMETRICS.value,
            available=vm_available,
            reason=None if vm_available else MissingReason.UNAVAILABLE,
            truncated=vm_truncated,
        ),
        ProviderCoverage(
            provider=RCAProviderId.OPENSEARCH_LOGS.value,
            available=True,
            reason=None,
            truncated=logs_truncated,
        ),
    )
    ordered_providers = tuple(sorted(providers, key=lambda p: p.provider))
    ordered_evidence = tuple(sorted(evidence, key=lambda e: str(e.evidence_id)))
    provisional = RCAContextSnapshot.model_construct(
        schema_version="rca-context/1.0",
        source=admitted.rca_input.source,
        evidence=ordered_evidence,
        providers=ordered_providers,
        context_fingerprint="0" * 64,
    )
    fp = compute_context_fingerprint(provisional)
    return RCAContextSnapshot(
        source=admitted.rca_input.source,
        evidence=ordered_evidence,
        providers=ordered_providers,
        context_fingerprint=fp,
    )


def _make_canonical_member_and_dep_result(
    admitted: AdmittedGraphContext,
    context: RCAContextSnapshot,
    ev_db_conn: EvidenceItem,
    ev_order_cpu: EvidenceItem,
    ev_order_cpu_ctr: EvidenceItem,
) -> CandidateGenerationResult:
    sid_order = canonical_service_id("order-service")
    sid_pay = canonical_service_id("payment-service")
    sid_inv = canonical_service_id("inventory-service")
    sid_notif = canonical_service_id("notification-service")
    sid_db = canonical_service_id("database")
    sid_gw = canonical_service_id("api-gateway")
    sid_client = canonical_service_id("client")

    cand_db = CandidateCause(
        candidate_id=derive_candidate_id(
            sid_db, CauseCategory.CONNECTION_EXHAUSTION.value
        ),
        service_id=sid_db,
        category=CauseCategory.CONNECTION_EXHAUSTION.value,
        origin="DEPENDENCY",
        supporting_evidence=(ev_db_conn.evidence_id,),
        contradictory_evidence=(),
        unresolved_assumptions=(
            UNRESOLVED_ASSUMPTION_TEMPLATES[
                CandidateAssumptionKey.ASSUMP_NONMEMBER_DEPENDENCY
            ],
        ),
        topology_paths=(
            RCAPath(
                nodes=(sid_order, sid_pay, sid_db),
                edge_types=(DependencyType.SYNC, DependencyType.DATA),
                direction="DOWNSTREAM",
            ),
            RCAPath(
                nodes=(sid_order, sid_inv, sid_db),
                edge_types=(DependencyType.SYNC, DependencyType.DATA),
                direction="DOWNSTREAM",
            ),
        ),
    )
    cand_order = CandidateCause(
        candidate_id=derive_candidate_id(sid_order, CauseCategory.CPU_SATURATION.value),
        service_id=sid_order,
        category=CauseCategory.CPU_SATURATION.value,
        origin="MEMBER",
        supporting_evidence=(ev_order_cpu.evidence_id,),
        contradictory_evidence=(ev_order_cpu_ctr.evidence_id,),
        unresolved_assumptions=(),
        topology_paths=(
            RCAPath(nodes=(sid_order,), edge_types=(), direction="DOWNSTREAM"),
        ),
    )
    candidates = tuple(
        sorted((cand_db, cand_order), key=lambda c: (str(c.service_id), c.category))
    )

    included = tuple(
        sorted(
            (
                IncludedCandidateEntry(
                    candidate_id=cand_db.candidate_id,
                    service_id=sid_db,
                    service_name="database",
                    category=CauseCategory.CONNECTION_EXHAUSTION,
                    origin="DEPENDENCY",
                    min_hop_depth=2,
                    supporting_evidence_count=1,
                    contradictory_evidence_count=0,
                    retained_path_count=2,
                    paths_truncated=False,
                ),
                IncludedCandidateEntry(
                    candidate_id=cand_order.candidate_id,
                    service_id=sid_order,
                    service_name="order-service",
                    category=CauseCategory.CPU_SATURATION,
                    origin="MEMBER",
                    min_hop_depth=0,
                    supporting_evidence_count=1,
                    contradictory_evidence_count=1,
                    retained_path_count=1,
                    paths_truncated=False,
                ),
            ),
            key=lambda e: (str(e.service_id), e.category.value),
        )
    )
    excluded = tuple(
        sorted(
            (
                ExcludedDispositionEntry(
                    priority=3,
                    service_id=sid_pay,
                    service_name="payment-service",
                    category=None,
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                ),
                ExcludedDispositionEntry(
                    priority=3,
                    service_id=sid_inv,
                    service_name="inventory-service",
                    category=None,
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                ),
                ExcludedDispositionEntry(
                    priority=3,
                    service_id=sid_notif,
                    service_name="notification-service",
                    category=None,
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                ),
                ExcludedDispositionEntry(
                    priority=5,
                    service_id=sid_gw,
                    service_name="api-gateway",
                    category=None,
                    reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                ),
                ExcludedDispositionEntry(
                    priority=5,
                    service_id=sid_client,
                    service_name="client",
                    category=None,
                    reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                ),
            ),
            key=lambda e: (
                e.priority,
                str(e.service_id),
                e.category.value if e.category is not None else "",
                e.reason.value,
            ),
        )
    )
    counts = tuple(
        sorted(
            (
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    count=3,
                ),
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                    count=1,
                ),
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                    count=1,
                ),
            ),
            key=lambda c: c.reason.value,
        )
    )
    ledger = CandidateDispositionLedger(
        included=included,
        excluded=excluded,
        excluded_counts_by_reason=counts,
        excluded_entries_truncated=False,
        excluded_entries_omitted_count=0,
        retained_reachable_service_count=5,
        topology_available=admitted.topology_coverage.available,
        traversal_complete=True,
        path_enumeration_complete=True,
        candidate_enumeration_complete=True,
        ledger_complete=True,
        unexplored_frontier_present=False,
    )
    return build_candidate_generation_result(
        source_context_fingerprint=context.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=admitted.topology_coverage.available,
        candidates=candidates,
        ledger=ledger,
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=3,
    )


# ---------------------------------------------------------------------------
# 1. Closed Enums, Templates, Typed Errors & Separation From Analysis Verdict
# ---------------------------------------------------------------------------


def test_closed_enums_templates_and_no_verdict_or_score_fields() -> None:
    assert [r.value for r in CandidateExclusionReason] == [
        "EXCLUDED_SERVICE_TYPE",
        "SERVICE_ABSENT_FROM_TOPOLOGY",
        "NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS",
        "REACHABLE_SERVICE_CAP_EXCEEDED",
        "NO_COMPATIBLE_SYMPTOM_OBSERVED",
        "COUNTEREVIDENCE_ONLY",
        "REDACTED_OR_UNAVAILABLE_ONLY",
        "UNCLASSIFIED_ONLY_DEFERRED_TO_SPECIFIC_CAUSES",
        "CANDIDATE_CAP_EXCEEDED",
        "PATH_CAP_EXCEEDED",
    ]
    assert [r.value for r in CandidateTruncationReason] == [
        "PHASE4_TOPOLOGY_TRUNCATED",
        "CONTEXT_ELIGIBLE_SERVICES_TRUNCATED",
        "CONTEXT_PROVIDER_TRUNCATED",
        "REACHABLE_SERVICE_CAP",
        "CANDIDATE_CAP",
        "GRAPH_PATH_ENUMERATION_CAP",
        "GLOBAL_PATH_CAP",
    ]
    assert len(CandidateAssumptionKey) == 8
    assert set(UNRESOLVED_ASSUMPTION_TEMPLATES) == set(CandidateAssumptionKey)
    for text in UNRESOLVED_ASSUMPTION_TEMPLATES.values():
        assert contains_unsafe_rca_text(text) is None
        assert validate_safe_rca_text(text) == text

    with pytest.raises(TypeError):
        UNRESOLVED_ASSUMPTION_TEMPLATES[CandidateAssumptionKey.ASSUMP_TOPOLOGY_ONLY] = (
            "x"  # type: ignore[index]
        )

    forbidden_fields = {
        "score",
        "scores",
        "confidence",
        "confidence_semantics",
        "rank",
        "status",
        "verdict",
        "hypotheses",
        "runner_up_candidate_id",
        "runner_up_score",
        "explanation",
    }
    for model_cls in (
        ExclusionReasonCount,
        IncludedCandidateEntry,
        ExcludedDispositionEntry,
        CandidateDispositionLedger,
        CandidateGenerationResult,
    ):
        assert not (set(model_cls.model_fields) & forbidden_fields)


def test_typed_candidate_errors_enforce_immutable_failure_surface() -> None:
    err = RCACandidateGenerationError(
        "bad input",
        failure=RCAFailure(
            stage="CANDIDATES", code=FailureCode.INVALID_HANDOFF, recoverable=False
        ),
    )
    assert isinstance(err, RCAContractError)
    assert err.failure.stage == "CANDIDATES"
    assert err.failure.code == FailureCode.INVALID_HANDOFF
    assert err.failure.recoverable is False

    limit_err = RCACandidateLimitError(
        "too large",
        failure=RCAFailure(
            stage="CANDIDATES", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
        ),
    )
    assert isinstance(limit_err, RCALimitError)
    assert limit_err.failure.code == FailureCode.LIMIT_EXCEEDED

    with pytest.raises(ValueError):
        RCACandidateGenerationError("bad", failure="not-a-failure")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        RCACandidateGenerationError(
            "wrong stage",
            failure=RCAFailure(
                stage="CONTEXT", code=FailureCode.INVALID_HANDOFF, recoverable=False
            ),
        )
    with pytest.raises(ValueError):
        RCACandidateGenerationError(
            "recoverable forbidden",
            failure=RCAFailure(
                stage="CANDIDATES", code=FailureCode.INVALID_HANDOFF, recoverable=True
            ),
        )
    with pytest.raises(ValueError):
        RCACandidateLimitError(
            "wrong code",
            failure=RCAFailure(
                stage="CANDIDATES", code=FailureCode.INVALID_HANDOFF, recoverable=False
            ),
        )
    forged_failure = RCAFailure(
        stage="CANDIDATES",
        code=FailureCode.INVALID_HANDOFF,
        recoverable=False,
    ).model_copy(update={"extra_field": "boom"})
    with pytest.raises(ValueError, match="Missing or undeclared"):
        RCACandidateGenerationError("tampered", failure=forged_failure)


# ---------------------------------------------------------------------------
# 2. Exact Serialization Round-Trip, Fingerprints & Stale/Truncated Envelopes
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_exact_serialization_roundtrip_and_binding_success() -> None:
    admitted = await _admit_canonical(member_services=("order-service",))
    sid_order = canonical_service_id("order-service")
    sid_db = canonical_service_id("database")

    ev_db_conn = _make_evidence(
        key="db-conn",
        service_id=sid_db,
        category="metric.connection_pool_saturation",
        observed_value=96.0,
        unit="count",
    )
    ev_order_cpu = _make_evidence(
        key="order-cpu",
        service_id=sid_order,
        category="metric.cpu_saturation",
        observed_value=94.0,
        unit="percent",
    )
    ev_order_cpu_ctr = _make_evidence(
        key="order-cpu-ctr",
        service_id=sid_order,
        category="counter.cpu_healthy",
        observed_value=22.0,
        unit="percent",
    )
    context = _make_context(
        admitted, evidence=(ev_db_conn, ev_order_cpu, ev_order_cpu_ctr)
    )
    result = _make_canonical_member_and_dep_result(
        admitted, context, ev_db_conn, ev_order_cpu, ev_order_cpu_ctr
    )

    assert result.schema_version == SUPPORTED_CANDIDATE_GENERATION_SCHEMA_VERSION
    raw = serialize_candidate_generation_result(result)
    decoded_dict = json.loads(raw.decode("utf-8"))
    assert result.generation_fingerprint == _independent_generation_fingerprint(
        decoded_dict
    )
    assert (
        compute_candidate_generation_fingerprint(result)
        == result.generation_fingerprint
    )

    restored = deserialize_candidate_generation_result(raw)
    assert restored == result
    assert serialize_candidate_generation_result(restored) == raw

    bound = validate_candidate_generation_binding(
        result=restored, admitted=admitted, context=context
    )
    assert bound == result


@pytest.mark.asyncio
async def test_stale_topology_completeness_separated_from_truncation_and_verdict() -> (
    None
):
    # Stale topology (> 3600s old) sets topology_available=False while truncated=False
    # and ledger_complete=True (strict separation from later analysis verdict).
    admitted = await _admit_canonical(
        member_services=("order-service",),
        topology_captured_at=_EPOCH - timedelta(seconds=4265),
    )
    assert admitted.topology_coverage.available is False

    sid_order = canonical_service_id("order-service")
    sid_pay = canonical_service_id("payment-service")
    sid_inv = canonical_service_id("inventory-service")
    sid_notif = canonical_service_id("notification-service")
    sid_db = canonical_service_id("database")
    sid_gw = canonical_service_id("api-gateway")
    sid_client = canonical_service_id("client")

    ev_pay = _make_evidence(
        key="pay-lat",
        service_id=sid_pay,
        category="metric.latency_degradation",
        observed_value=950.0,
        unit="ms",
    )
    context = _make_context(admitted, evidence=(ev_pay,))
    cand = CandidateCause(
        candidate_id=derive_candidate_id(
            sid_pay, CauseCategory.DEPENDENCY_LATENCY.value
        ),
        service_id=sid_pay,
        category=CauseCategory.DEPENDENCY_LATENCY.value,
        origin="DEPENDENCY",
        supporting_evidence=(ev_pay.evidence_id,),
        contradictory_evidence=(),
        unresolved_assumptions=tuple(
            sorted(
                (
                    UNRESOLVED_ASSUMPTION_TEMPLATES[
                        CandidateAssumptionKey.ASSUMP_NONMEMBER_DEPENDENCY
                    ],
                    UNRESOLVED_ASSUMPTION_TEMPLATES[
                        CandidateAssumptionKey.ASSUMP_TOPOLOGY_STALE
                    ],
                )
            )
        ),
        topology_paths=(
            RCAPath(
                nodes=(sid_order, sid_pay),
                edge_types=(DependencyType.SYNC,),
                direction="DOWNSTREAM",
            ),
        ),
    )
    excluded = tuple(
        sorted(
            (
                ExcludedDispositionEntry(
                    priority=3,
                    service_id=sid_order,
                    service_name="order-service",
                    category=None,
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                ),
                ExcludedDispositionEntry(
                    priority=3,
                    service_id=sid_inv,
                    service_name="inventory-service",
                    category=None,
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                ),
                ExcludedDispositionEntry(
                    priority=3,
                    service_id=sid_notif,
                    service_name="notification-service",
                    category=None,
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                ),
                ExcludedDispositionEntry(
                    priority=3,
                    service_id=sid_db,
                    service_name="database",
                    category=None,
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                ),
                ExcludedDispositionEntry(
                    priority=5,
                    service_id=sid_gw,
                    service_name="api-gateway",
                    category=None,
                    reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                ),
                ExcludedDispositionEntry(
                    priority=5,
                    service_id=sid_client,
                    service_name="client",
                    category=None,
                    reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                ),
            ),
            key=lambda e: (e.priority, str(e.service_id), "", e.reason.value),
        )
    )
    ledger = CandidateDispositionLedger(
        included=(
            IncludedCandidateEntry(
                candidate_id=cand.candidate_id,
                service_id=sid_pay,
                service_name="payment-service",
                category=CauseCategory.DEPENDENCY_LATENCY,
                origin="DEPENDENCY",
                min_hop_depth=1,
                supporting_evidence_count=1,
                contradictory_evidence_count=0,
                retained_path_count=1,
                paths_truncated=False,
            ),
        ),
        excluded=excluded,
        excluded_counts_by_reason=(
            ExclusionReasonCount(
                reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE, count=1
            ),
            ExclusionReasonCount(
                reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                count=1,
            ),
            ExclusionReasonCount(
                reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED, count=4
            ),
        ),
        excluded_entries_truncated=False,
        excluded_entries_omitted_count=0,
        retained_reachable_service_count=5,
        topology_available=False,
        traversal_complete=True,
        path_enumeration_complete=True,
        candidate_enumeration_complete=True,
        ledger_complete=True,
        unexplored_frontier_present=False,
    )
    result = build_candidate_generation_result(
        source_context_fingerprint=context.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=False,
        candidates=(cand,),
        ledger=ledger,
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=1,
    )
    raw = serialize_candidate_generation_result(result)
    assert deserialize_candidate_generation_result(raw) == result
    assert (
        validate_candidate_generation_binding(
            result=result, admitted=admitted, context=context
        )
        == result
    )


def test_bounded_200_node_halted_frontier_and_empty_member_path_roundtrip() -> None:
    # Mirrors F55-19c: 64 retained services (1 included + 63 P3 NO_COMPATIBLE_SYMPTOM_OBSERVED)
    # and 136 P4 REACHABLE_SERVICE_CAP_EXCEEDED -> 128 stored excluded + 71 omitted.
    sid_root = canonical_service_id("order-service")
    ev_id = uuid5(_NS, "ev:fan-root")
    cand = CandidateCause(
        candidate_id=derive_candidate_id(sid_root, CauseCategory.CPU_SATURATION.value),
        service_id=sid_root,
        category=CauseCategory.CPU_SATURATION.value,
        origin="MEMBER",
        supporting_evidence=(ev_id,),
        contradictory_evidence=(),
        unresolved_assumptions=(
            UNRESOLVED_ASSUMPTION_TEMPLATES[
                CandidateAssumptionKey.ASSUMP_TRUNCATED_UNIVERSE
            ],
        ),
        topology_paths=(
            RCAPath(nodes=(sid_root,), edge_types=(), direction="DOWNSTREAM"),
        ),
    )
    p3_entries = sorted(
        (
            ExcludedDispositionEntry(
                priority=3,
                service_id=uuid5(_NS, f"p3-{i:03d}"),
                service_name=f"fan-svc-{i:03d}",
                category=None,
                reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
            )
            for i in range(63)
        ),
        key=lambda e: (e.priority, str(e.service_id), "", e.reason.value),
    )
    p4_entries = sorted(
        (
            ExcludedDispositionEntry(
                priority=4,
                service_id=uuid5(_NS, f"p4-{i:03d}"),
                service_name=f"overflow-svc-{i:03d}",
                category=None,
                reason=CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED,
            )
            for i in range(65)
        ),
        key=lambda e: (e.priority, str(e.service_id), "", e.reason.value),
    )
    excluded = tuple(p3_entries + p4_entries)
    assert len(excluded) == MAX_DISPOSITION_EXCLUDED_ENTRIES

    ledger = CandidateDispositionLedger(
        included=(
            IncludedCandidateEntry(
                candidate_id=cand.candidate_id,
                service_id=sid_root,
                service_name="order-service",
                category=CauseCategory.CPU_SATURATION,
                origin="MEMBER",
                min_hop_depth=0,
                supporting_evidence_count=1,
                contradictory_evidence_count=0,
                retained_path_count=1,
                paths_truncated=False,
            ),
        ),
        excluded=excluded,
        excluded_counts_by_reason=(
            ExclusionReasonCount(
                reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                count=63,
            ),
            ExclusionReasonCount(
                reason=CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED,
                count=136,
            ),
        ),
        excluded_entries_truncated=True,
        excluded_entries_omitted_count=71,
        retained_reachable_service_count=64,
        topology_available=True,
        traversal_complete=False,
        path_enumeration_complete=False,
        candidate_enumeration_complete=False,
        ledger_complete=False,
        unexplored_frontier_present=True,
    )
    result = build_candidate_generation_result(
        source_context_fingerprint="1" * 64,
        admitted_context_fingerprint="2" * 64,
        policy_fingerprint="3" * 64,
        topology_available=True,
        candidates=(cand,),
        ledger=ledger,
        truncated=True,
        truncation_reasons=(CandidateTruncationReason.REACHABLE_SERVICE_CAP,),
        total_retained_paths=1,
    )
    raw = serialize_candidate_generation_result(result)
    assert deserialize_candidate_generation_result(raw) == result

    # Also verify MEMBER retaining () paths under tight GLOBAL_PATH_CAP + paths_truncated=True.
    cand_empty_paths = CandidateCause(
        candidate_id=derive_candidate_id(sid_root, CauseCategory.UNKNOWN_CAUSE.value),
        service_id=sid_root,
        category=CauseCategory.UNKNOWN_CAUSE.value,
        origin="MEMBER",
        supporting_evidence=(),
        contradictory_evidence=(),
        unresolved_assumptions=tuple(
            sorted(
                (
                    UNRESOLVED_ASSUMPTION_TEMPLATES[
                        CandidateAssumptionKey.ASSUMP_TOPOLOGY_ONLY
                    ],
                    UNRESOLVED_ASSUMPTION_TEMPLATES[
                        CandidateAssumptionKey.ASSUMP_TRUNCATED_UNIVERSE
                    ],
                )
            )
        ),
        topology_paths=(),
    )
    ledger_empty_paths = CandidateDispositionLedger(
        included=(
            IncludedCandidateEntry(
                candidate_id=cand_empty_paths.candidate_id,
                service_id=sid_root,
                service_name="order-service",
                category=CauseCategory.UNKNOWN_CAUSE,
                origin="MEMBER",
                min_hop_depth=0,
                supporting_evidence_count=0,
                contradictory_evidence_count=0,
                retained_path_count=0,
                paths_truncated=True,
            ),
        ),
        excluded=(),
        excluded_counts_by_reason=(),
        excluded_entries_truncated=False,
        excluded_entries_omitted_count=0,
        retained_reachable_service_count=1,
        topology_available=True,
        traversal_complete=True,
        path_enumeration_complete=False,
        candidate_enumeration_complete=True,
        ledger_complete=False,
        unexplored_frontier_present=True,
    )
    res_empty_paths = build_candidate_generation_result(
        source_context_fingerprint="1" * 64,
        admitted_context_fingerprint="2" * 64,
        policy_fingerprint="3" * 64,
        topology_available=True,
        candidates=(cand_empty_paths,),
        ledger=ledger_empty_paths,
        truncated=True,
        truncation_reasons=(CandidateTruncationReason.GLOBAL_PATH_CAP,),
        total_retained_paths=0,
    )
    assert (
        deserialize_candidate_generation_result(
            serialize_candidate_generation_result(res_empty_paths)
        )
        == res_empty_paths
    )


# ---------------------------------------------------------------------------
# 3. Structural Validation Rejections: Identity, Reasons, Counts, Ordering, Truncation
# ---------------------------------------------------------------------------


def test_included_and_excluded_entry_malformed_records_reject() -> None:
    sid = canonical_service_id("order-service")
    good_id = derive_candidate_id(sid, CauseCategory.CPU_SATURATION.value)

    # Wrong candidate_id
    with pytest.raises(ValidationError, match="candidate_id mismatch"):
        IncludedCandidateEntry(
            candidate_id=uuid5(_NS, "wrong-id"),
            service_id=sid,
            service_name="order-service",
            category=CauseCategory.CPU_SATURATION,
            origin="MEMBER",
            min_hop_depth=0,
            supporting_evidence_count=1,
            contradictory_evidence_count=0,
            retained_path_count=1,
            paths_truncated=False,
        )

    # MEMBER with min_hop_depth > 0
    with pytest.raises(ValidationError, match="min_hop_depth == 0"):
        IncludedCandidateEntry(
            candidate_id=good_id,
            service_id=sid,
            service_name="order-service",
            category=CauseCategory.CPU_SATURATION,
            origin="MEMBER",
            min_hop_depth=1,
            supporting_evidence_count=1,
            contradictory_evidence_count=0,
            retained_path_count=1,
            paths_truncated=False,
        )

    # DEPENDENCY with min_hop_depth == 0 or retained_path_count == 0
    with pytest.raises(ValidationError, match="min_hop_depth >= 1"):
        IncludedCandidateEntry(
            candidate_id=good_id,
            service_id=sid,
            service_name="order-service",
            category=CauseCategory.CPU_SATURATION,
            origin="DEPENDENCY",
            min_hop_depth=0,
            supporting_evidence_count=1,
            contradictory_evidence_count=0,
            retained_path_count=1,
            paths_truncated=False,
        )
    with pytest.raises(ValidationError, match="retained_path_count >= 1"):
        IncludedCandidateEntry(
            candidate_id=good_id,
            service_id=sid,
            service_name="order-service",
            category=CauseCategory.CPU_SATURATION,
            origin="DEPENDENCY",
            min_hop_depth=1,
            supporting_evidence_count=1,
            contradictory_evidence_count=0,
            retained_path_count=0,
            paths_truncated=False,
        )

    # unknown_cause with evidence or specific cause without supporting evidence
    with pytest.raises(ValidationError, match="unknown_cause"):
        IncludedCandidateEntry(
            candidate_id=derive_candidate_id(sid, CauseCategory.UNKNOWN_CAUSE.value),
            service_id=sid,
            service_name="order-service",
            category=CauseCategory.UNKNOWN_CAUSE,
            origin="MEMBER",
            min_hop_depth=0,
            supporting_evidence_count=1,
            contradictory_evidence_count=0,
            retained_path_count=1,
            paths_truncated=False,
        )
    with pytest.raises(ValidationError, match="supporting_evidence_count >= 1"):
        IncludedCandidateEntry(
            candidate_id=good_id,
            service_id=sid,
            service_name="order-service",
            category=CauseCategory.CPU_SATURATION,
            origin="MEMBER",
            min_hop_depth=0,
            supporting_evidence_count=0,
            contradictory_evidence_count=0,
            retained_path_count=1,
            paths_truncated=False,
        )
    with pytest.raises(ValidationError, match="exceeds approved ceiling"):
        IncludedCandidateEntry(
            candidate_id=good_id,
            service_id=sid,
            service_name="order-service",
            category=CauseCategory.CPU_SATURATION,
            origin="MEMBER",
            min_hop_depth=0,
            supporting_evidence_count=200,
            contradictory_evidence_count=57,
            retained_path_count=1,
            paths_truncated=False,
        )

    # ExcludedDispositionEntry reason/name/category/priority invariants (including R1-B1)
    with pytest.raises(ValidationError, match="service_name must be None"):
        ExcludedDispositionEntry(
            priority=2,
            service_id=sid,
            service_name="ghost",
            category=None,
            reason=CandidateExclusionReason.SERVICE_ABSENT_FROM_TOPOLOGY,
        )
    with pytest.raises(ValidationError, match="service_name must be None"):
        ExcludedDispositionEntry(
            priority=3,
            service_id=sid,
            service_name=None,
            category=None,
            reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
        )
    with pytest.raises(ValidationError, match="category must be non-None"):
        ExcludedDispositionEntry(
            priority=3,
            service_id=sid,
            service_name="order-service",
            category=None,
            reason=CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED,
        )
    with pytest.raises(ValidationError, match="category must be non-None"):
        ExcludedDispositionEntry(
            priority=1,
            service_id=sid,
            service_name="order-service",
            category=CauseCategory.CPU_SATURATION,
            reason=CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED,
        )
    # R1-B1: P1 cannot use CANDIDATE_CAP_EXCEEDED
    with pytest.raises(ValidationError, match="not valid at priority P1"):
        ExcludedDispositionEntry(
            priority=1,
            service_id=sid,
            service_name="order-service",
            category=CauseCategory.CPU_SATURATION,
            reason=CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED,
        )
    with pytest.raises(ValidationError, match="not valid at priority P5"):
        ExcludedDispositionEntry(
            priority=5,
            service_id=sid,
            service_name="order-service",
            category=None,
            reason=CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED,
        )

    # Zero count or bool count rejects
    with pytest.raises(ValidationError):
        ExclusionReasonCount(
            reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE, count=0
        )
    with pytest.raises(ValidationError):
        ExclusionReasonCount(
            reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
            count=True,  # type: ignore[arg-type]
        )


def test_ledger_ordering_uniqueness_counts_and_halted_frontier_rejections() -> None:
    sid_a = UUID("00000000-0000-5000-8000-000000000001")
    sid_b = UUID("00000000-0000-5000-8000-000000000002")

    inc_a = IncludedCandidateEntry(
        candidate_id=derive_candidate_id(sid_a, CauseCategory.CPU_SATURATION.value),
        service_id=sid_a,
        service_name="svc-a",
        category=CauseCategory.CPU_SATURATION,
        origin="MEMBER",
        min_hop_depth=0,
        supporting_evidence_count=1,
        contradictory_evidence_count=0,
        retained_path_count=1,
        paths_truncated=False,
    )
    inc_b = IncludedCandidateEntry(
        candidate_id=derive_candidate_id(sid_b, CauseCategory.ERROR_RATE_SPIKE.value),
        service_id=sid_b,
        service_name="svc-b",
        category=CauseCategory.ERROR_RATE_SPIKE,
        origin="MEMBER",
        min_hop_depth=0,
        supporting_evidence_count=1,
        contradictory_evidence_count=0,
        retained_path_count=1,
        paths_truncated=False,
    )

    # Out-of-order included rejects
    with pytest.raises(ValidationError, match="canonical sorted order"):
        CandidateDispositionLedger(
            included=(inc_b, inc_a),
            excluded=(),
            excluded_counts_by_reason=(),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=2,
            topology_available=True,
            traversal_complete=True,
            path_enumeration_complete=True,
            candidate_enumeration_complete=True,
            ledger_complete=True,
            unexplored_frontier_present=False,
        )

    # Out-of-order excluded rejects (P5 before P3)
    excl_p3 = ExcludedDispositionEntry(
        priority=3,
        service_id=sid_b,
        service_name="svc-b",
        category=None,
        reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
    )
    excl_p5 = ExcludedDispositionEntry(
        priority=5,
        service_id=sid_a,
        service_name="svc-a",
        category=None,
        reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
    )
    with pytest.raises(ValidationError, match="canonical sorted order"):
        CandidateDispositionLedger(
            included=(),
            excluded=(excl_p5, excl_p3),
            excluded_counts_by_reason=(
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE, count=1
                ),
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    count=1,
                ),
            ),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=1,
            topology_available=True,
            traversal_complete=True,
            path_enumeration_complete=True,
            candidate_enumeration_complete=True,
            ledger_complete=True,
            unexplored_frontier_present=False,
        )

    # Out-of-order excluded_counts_by_reason rejects
    with pytest.raises(ValidationError, match="canonical sorted order"):
        CandidateDispositionLedger(
            included=(),
            excluded=(excl_p3, excl_p5),
            excluded_counts_by_reason=(
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    count=1,
                ),
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE, count=1
                ),
            ),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=1,
            topology_available=True,
            traversal_complete=True,
            path_enumeration_complete=True,
            candidate_enumeration_complete=True,
            ledger_complete=True,
            unexplored_frontier_present=False,
        )

    # Mixing unknown_cause with specific cause rejects
    inc_unknown = IncludedCandidateEntry(
        candidate_id=derive_candidate_id(sid_b, CauseCategory.UNKNOWN_CAUSE.value),
        service_id=sid_b,
        service_name="svc-b",
        category=CauseCategory.UNKNOWN_CAUSE,
        origin="MEMBER",
        min_hop_depth=0,
        supporting_evidence_count=0,
        contradictory_evidence_count=0,
        retained_path_count=1,
        paths_truncated=False,
    )
    with pytest.raises(ValidationError, match="cannot mix unknown_cause"):
        CandidateDispositionLedger(
            included=(inc_a, inc_unknown),
            excluded=(),
            excluded_counts_by_reason=(),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=2,
            topology_available=True,
            traversal_complete=True,
            path_enumeration_complete=True,
            candidate_enumeration_complete=True,
            ledger_complete=True,
            unexplored_frontier_present=False,
        )

    # Duplicate service-level exclusion across P2 and P4 rejects
    with pytest.raises(ValidationError, match="Duplicate service-level"):
        CandidateDispositionLedger(
            included=(),
            excluded=(
                ExcludedDispositionEntry(
                    priority=2,
                    service_id=sid_a,
                    service_name="svc-a",
                    category=None,
                    reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                ),
                ExcludedDispositionEntry(
                    priority=4,
                    service_id=sid_a,
                    service_name="svc-a",
                    category=None,
                    reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                ),
            ),
            excluded_counts_by_reason=(
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE, count=2
                ),
            ),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=0,
            topology_available=True,
            traversal_complete=True,
            path_enumeration_complete=True,
            candidate_enumeration_complete=True,
            ledger_complete=True,
            unexplored_frontier_present=False,
        )

    # Candidate in both included and excluded rejects
    with pytest.raises(
        ValidationError, match="both ledger.included and ledger.excluded"
    ):
        CandidateDispositionLedger(
            included=(inc_a,),
            excluded=(
                ExcludedDispositionEntry(
                    priority=3,
                    service_id=sid_a,
                    service_name="svc-a",
                    category=CauseCategory.CPU_SATURATION,
                    reason=CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED,
                ),
            ),
            excluded_counts_by_reason=(
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED, count=1
                ),
            ),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=1,
            topology_available=True,
            traversal_complete=True,
            path_enumeration_complete=True,
            candidate_enumeration_complete=False,
            ledger_complete=False,
            unexplored_frontier_present=False,
        )

    # Halted traversal with P5 or NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS rejects
    with pytest.raises(
        ValidationError, match="P5 unvisited-node exclusions are forbidden"
    ):
        CandidateDispositionLedger(
            included=(),
            excluded=(
                ExcludedDispositionEntry(
                    priority=5,
                    service_id=sid_a,
                    service_name="svc-a",
                    category=None,
                    reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                ),
            ),
            excluded_counts_by_reason=(
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                    count=1,
                ),
            ),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=0,
            topology_available=True,
            traversal_complete=False,
            path_enumeration_complete=False,
            candidate_enumeration_complete=False,
            ledger_complete=False,
            unexplored_frontier_present=True,
        )

    # excluded_entries_truncated=True with len(excluded) < 128 rejects
    with pytest.raises(ValidationError, match="reach its 128-entry ceiling"):
        CandidateDispositionLedger(
            included=(),
            excluded=(excl_p3,),
            excluded_counts_by_reason=(
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    count=5,
                ),
            ),
            excluded_entries_truncated=True,
            excluded_entries_omitted_count=4,
            retained_reachable_service_count=5,
            topology_available=True,
            traversal_complete=True,
            path_enumeration_complete=True,
            candidate_enumeration_complete=True,
            ledger_complete=False,
            unexplored_frontier_present=False,
        )

    # Exceeding 128 excluded ceiling rejects
    too_many_excluded = tuple(
        sorted(
            (
                ExcludedDispositionEntry(
                    priority=4,
                    service_id=uuid5(_NS, f"over-{i:03d}"),
                    service_name=f"over-{i:03d}",
                    category=None,
                    reason=CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED,
                )
                for i in range(MAX_DISPOSITION_EXCLUDED_ENTRIES + 1)
            ),
            key=lambda e: (e.priority, str(e.service_id), "", e.reason.value),
        )
    )
    with pytest.raises(ValidationError):
        CandidateDispositionLedger(
            included=(),
            excluded=too_many_excluded,
            excluded_counts_by_reason=(
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED,
                    count=MAX_DISPOSITION_EXCLUDED_ENTRIES + 1,
                ),
            ),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=0,
            topology_available=True,
            traversal_complete=False,
            path_enumeration_complete=False,
            candidate_enumeration_complete=False,
            ledger_complete=False,
            unexplored_frontier_present=True,
        )


@pytest.mark.asyncio
async def test_result_invariants_truncation_redaction_and_wire_tampering_reject() -> (
    None
):
    admitted = await _admit_canonical(member_services=("order-service",))
    sid_order = canonical_service_id("order-service")
    sid_db = canonical_service_id("database")
    ev_db_conn = _make_evidence(
        key="db-conn-2",
        service_id=sid_db,
        category="metric.connection_pool_saturation",
        unit="count",
    )
    ev_order_cpu = _make_evidence(
        key="order-cpu-2",
        service_id=sid_order,
        category="metric.cpu_saturation",
    )
    ev_order_cpu_ctr = _make_evidence(
        key="order-cpu-ctr-2",
        service_id=sid_order,
        category="counter.cpu_healthy",
        observed_value=20.0,
    )
    context = _make_context(
        admitted, evidence=(ev_db_conn, ev_order_cpu, ev_order_cpu_ctr)
    )
    result = _make_canonical_member_and_dep_result(
        admitted, context, ev_db_conn, ev_order_cpu, ev_order_cpu_ctr
    )
    base_payload = json.loads(
        serialize_candidate_generation_result(result).decode("utf-8")
    )

    # 1. Tampered generation_fingerprint rejects
    tampered = copy.deepcopy(base_payload)
    tampered["generation_fingerprint"] = "f" * 64
    with pytest.raises(RCACandidateGenerationError) as exc_info:
        deserialize_candidate_generation_result(_canonical_json(tampered))
    assert exc_info.value.failure == RCAFailure(
        stage="CANDIDATES", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )

    # 2. Extra field rejects
    extra_key = copy.deepcopy(base_payload)
    extra_key["confidence"] = "0.9500"
    with pytest.raises(RCACandidateGenerationError):
        deserialize_candidate_generation_result(_canonical_json(extra_key))

    # 3. Duplicate JSON keys reject
    raw_bytes = serialize_candidate_generation_result(result)
    dup_bytes = raw_bytes.replace(
        b'"truncated":false', b'"truncated":false,"truncated":false'
    )
    with pytest.raises(RCACandidateGenerationError):
        deserialize_candidate_generation_result(dup_bytes)

    # 4. Out-of-order candidates array on wire rejects even if re-signed
    swapped = copy.deepcopy(base_payload)
    swapped["candidates"] = list(reversed(swapped["candidates"]))
    swapped["generation_fingerprint"] = _independent_generation_fingerprint(swapped)
    with pytest.raises(RCACandidateGenerationError):
        deserialize_candidate_generation_result(_canonical_json(swapped))

    # 5. Out-of-order truncation_reasons rejects
    with pytest.raises(RCACandidateGenerationError):
        build_candidate_generation_result(
            source_context_fingerprint=result.source_context_fingerprint,
            admitted_context_fingerprint=result.admitted_context_fingerprint,
            policy_fingerprint=result.policy_fingerprint,
            topology_available=True,
            candidates=result.candidates,
            ledger=result.ledger,
            truncated=True,
            truncation_reasons=(
                CandidateTruncationReason.REACHABLE_SERVICE_CAP,
                CandidateTruncationReason.GLOBAL_PATH_CAP,
            ),
            total_retained_paths=result.total_retained_paths,
        )

    # 6. total_retained_paths mismatch rejects
    wrong_paths = copy.deepcopy(base_payload)
    wrong_paths["total_retained_paths"] = 99
    wrong_paths["generation_fingerprint"] = _independent_generation_fingerprint(
        wrong_paths
    )
    with pytest.raises(RCACandidateGenerationError):
        deserialize_candidate_generation_result(_canonical_json(wrong_paths))

    # 7. topology_available mismatch with ledger rejects
    topo_mismatch = copy.deepcopy(base_payload)
    topo_mismatch["topology_available"] = False
    topo_mismatch["generation_fingerprint"] = _independent_generation_fingerprint(
        topo_mismatch
    )
    with pytest.raises(RCACandidateGenerationError):
        deserialize_candidate_generation_result(_canonical_json(topo_mismatch))

    # 8. UPSTREAM direction path inside CandidateGenerationResult rejects
    bad_dir = copy.deepcopy(base_payload)
    bad_dir["candidates"][0]["topology_paths"][0]["direction"] = "UPSTREAM"
    bad_dir["generation_fingerprint"] = _independent_generation_fingerprint(bad_dir)
    with pytest.raises(RCACandidateGenerationError):
        deserialize_candidate_generation_result(_canonical_json(bad_dir))

    # 9. RED-01..RED-08 unsafe text in unresolved_assumptions rejects
    red_payload = copy.deepcopy(base_payload)
    red_payload["candidates"][0]["unresolved_assumptions"] = [
        "Bearer sk_live_secret_token_1234567890"
    ]
    red_payload["generation_fingerprint"] = _independent_generation_fingerprint(
        red_payload
    )
    with pytest.raises(RCACandidateGenerationError):
        deserialize_candidate_generation_result(_canonical_json(red_payload))

    # 10. Non-bytes & malformed JSON inputs reject
    for bad in (b"[]", b"null", b"{} trailing", b"\xff", "{}", None, bytearray(b"{}")):
        with pytest.raises(RCACandidateGenerationError):
            deserialize_candidate_generation_result(bad)  # type: ignore[arg-type]

    # 11. Unsafe model_copy / model_construct tampering rejects before encoding
    for tampered_obj in (
        result.model_copy(update={"unexpected": 1}),
        result.model_copy(update={"total_retained_paths": True}),
        result.model_copy(
            update={"ledger": result.ledger.model_copy(update={"unexpected": 1})}
        ),
        result.model_copy(update={"generation_fingerprint": "0" * 64}),
    ):
        with pytest.raises(RCACandidateGenerationError):
            serialize_candidate_generation_result(tampered_obj)

    # 12. > 4 MiB byte ceiling raises typed RCACandidateLimitError (never masked)
    oversized = b'{"x":"' + b"a" * MAX_CANDIDATE_GENERATION_BYTES + b'"}'
    with pytest.raises(RCACandidateLimitError) as limit_exc:
        deserialize_candidate_generation_result(oversized)
    assert limit_exc.value.failure == RCAFailure(
        stage="CANDIDATES", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
    )

    oversized_obj = result.model_copy(
        update={
            "source_context_fingerprint": "a" * (MAX_CANDIDATE_GENERATION_BYTES + 16)
        }
    )
    with pytest.raises(RCACandidateLimitError) as ser_limit_exc:
        serialize_candidate_generation_result(oversized_obj)
    assert ser_limit_exc.value.failure.code == FailureCode.LIMIT_EXCEEDED


# ---------------------------------------------------------------------------
# 4. Cross-Contract Binding: Admitted Graph, Context, Evidence, Policy Limits
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_binding_rejects_fingerprint_evidence_topology_and_limit_violations() -> (
    None
):
    admitted = await _admit_canonical(member_services=("order-service",))
    sid_order = canonical_service_id("order-service")
    sid_pay = canonical_service_id("payment-service")
    sid_db = canonical_service_id("database")
    sid_client = canonical_service_id("client")

    ev_db_conn = _make_evidence(
        key="bind-db-conn",
        service_id=sid_db,
        category="metric.connection_pool_saturation",
        unit="count",
    )
    ev_order_cpu = _make_evidence(
        key="bind-order-cpu",
        service_id=sid_order,
        category="metric.cpu_saturation",
    )
    ev_order_cpu_ctr = _make_evidence(
        key="bind-order-cpu-ctr",
        service_id=sid_order,
        category="counter.cpu_healthy",
        observed_value=15.0,
    )
    context = _make_context(
        admitted, evidence=(ev_db_conn, ev_order_cpu, ev_order_cpu_ctr)
    )
    valid = _make_canonical_member_and_dep_result(
        admitted, context, ev_db_conn, ev_order_cpu, ev_order_cpu_ctr
    )

    # 1. Wrong source_context_fingerprint, admitted_context_fingerprint, policy_fingerprint
    for field_name in (
        "source_context_fingerprint",
        "admitted_context_fingerprint",
        "policy_fingerprint",
    ):
        kwargs = {
            "source_context_fingerprint": valid.source_context_fingerprint,
            "admitted_context_fingerprint": valid.admitted_context_fingerprint,
            "policy_fingerprint": valid.policy_fingerprint,
            "topology_available": valid.topology_available,
            "candidates": valid.candidates,
            "ledger": valid.ledger,
            "truncated": valid.truncated,
            "truncation_reasons": valid.truncation_reasons,
            "total_retained_paths": valid.total_retained_paths,
        }
        kwargs[field_name] = "9" * 64
        mismatched = build_candidate_generation_result(**kwargs)  # type: ignore[arg-type]
        with pytest.raises(RCACandidateGenerationError) as exc_info:
            validate_candidate_generation_binding(
                result=mismatched, admitted=admitted, context=context
            )
        assert exc_info.value.failure.code == FailureCode.INVALID_HANDOFF

    # 2. Dangling evidence_id reference rejects
    dangling_cand = CandidateCause(
        candidate_id=derive_candidate_id(sid_order, CauseCategory.CPU_SATURATION.value),
        service_id=sid_order,
        category=CauseCategory.CPU_SATURATION.value,
        origin="MEMBER",
        supporting_evidence=(uuid5(_NS, "ghost-evidence"),),
        contradictory_evidence=(),
        unresolved_assumptions=(),
        topology_paths=(
            RCAPath(nodes=(sid_order,), edge_types=(), direction="DOWNSTREAM"),
        ),
    )
    dangling_ledger = valid.ledger.model_copy(
        update={
            "included": (
                IncludedCandidateEntry(
                    candidate_id=dangling_cand.candidate_id,
                    service_id=sid_order,
                    service_name="order-service",
                    category=CauseCategory.CPU_SATURATION,
                    origin="MEMBER",
                    min_hop_depth=0,
                    supporting_evidence_count=1,
                    contradictory_evidence_count=0,
                    retained_path_count=1,
                    paths_truncated=False,
                ),
            ),
            "excluded": tuple(
                sorted(
                    valid.ledger.excluded
                    + (
                        ExcludedDispositionEntry(
                            priority=3,
                            service_id=sid_db,
                            service_name="database",
                            category=None,
                            reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                        ),
                    ),
                    key=lambda e: (e.priority, str(e.service_id), "", e.reason.value),
                )
            ),
            "excluded_counts_by_reason": (
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE, count=1
                ),
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                    count=1,
                ),
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    count=4,
                ),
            ),
        }
    )
    dangling_res = build_candidate_generation_result(
        source_context_fingerprint=context.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=True,
        candidates=(dangling_cand,),
        ledger=dangling_ledger,
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=1,
    )
    with pytest.raises(RCACandidateGenerationError, match="unknown evidence_id"):
        validate_candidate_generation_binding(
            result=dangling_res, admitted=admitted, context=context
        )

    # 3. Cross-service evidence attachment rejects
    cross_cand = CandidateCause(
        candidate_id=derive_candidate_id(
            sid_order, CauseCategory.CONNECTION_EXHAUSTION.value
        ),
        service_id=sid_order,
        category=CauseCategory.CONNECTION_EXHAUSTION.value,
        origin="MEMBER",
        supporting_evidence=(ev_db_conn.evidence_id,),
        contradictory_evidence=(),
        unresolved_assumptions=(),
        topology_paths=(
            RCAPath(nodes=(sid_order,), edge_types=(), direction="DOWNSTREAM"),
        ),
    )
    cross_ledger = dangling_ledger.model_copy(
        update={
            "included": (
                IncludedCandidateEntry(
                    candidate_id=cross_cand.candidate_id,
                    service_id=sid_order,
                    service_name="order-service",
                    category=CauseCategory.CONNECTION_EXHAUSTION,
                    origin="MEMBER",
                    min_hop_depth=0,
                    supporting_evidence_count=1,
                    contradictory_evidence_count=0,
                    retained_path_count=1,
                    paths_truncated=False,
                ),
            )
        }
    )
    cross_res = build_candidate_generation_result(
        source_context_fingerprint=context.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=True,
        candidates=(cross_cand,),
        ledger=cross_ledger,
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=1,
    )
    with pytest.raises(RCACandidateGenerationError, match="different service"):
        validate_candidate_generation_binding(
            result=cross_res, admitted=admitted, context=context
        )

    # 4. Nonexistent topology edge in candidate path rejects with TOPOLOGY_MISMATCH
    forged_edge_cand = CandidateCause(
        candidate_id=derive_candidate_id(
            sid_db, CauseCategory.CONNECTION_EXHAUSTION.value
        ),
        service_id=sid_db,
        category=CauseCategory.CONNECTION_EXHAUSTION.value,
        origin="DEPENDENCY",
        supporting_evidence=(ev_db_conn.evidence_id,),
        contradictory_evidence=(),
        unresolved_assumptions=(
            UNRESOLVED_ASSUMPTION_TEMPLATES[
                CandidateAssumptionKey.ASSUMP_NONMEMBER_DEPENDENCY
            ],
        ),
        topology_paths=(
            # Direct order-service -> database edge does not exist in canonical topology
            RCAPath(
                nodes=(sid_order, sid_db),
                edge_types=(DependencyType.DATA,),
                direction="DOWNSTREAM",
            ),
        ),
    )
    forged_edge_ledger = CandidateDispositionLedger(
        included=(
            IncludedCandidateEntry(
                candidate_id=forged_edge_cand.candidate_id,
                service_id=sid_db,
                service_name="database",
                category=CauseCategory.CONNECTION_EXHAUSTION,
                origin="DEPENDENCY",
                min_hop_depth=1,
                supporting_evidence_count=1,
                contradictory_evidence_count=0,
                retained_path_count=1,
                paths_truncated=False,
            ),
        ),
        excluded=tuple(
            sorted(
                valid.ledger.excluded
                + (
                    ExcludedDispositionEntry(
                        priority=3,
                        service_id=sid_order,
                        service_name="order-service",
                        category=None,
                        reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    ),
                ),
                key=lambda e: (e.priority, str(e.service_id), "", e.reason.value),
            )
        ),
        excluded_counts_by_reason=(
            ExclusionReasonCount(
                reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE, count=1
            ),
            ExclusionReasonCount(
                reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                count=1,
            ),
            ExclusionReasonCount(
                reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED, count=4
            ),
        ),
        excluded_entries_truncated=False,
        excluded_entries_omitted_count=0,
        retained_reachable_service_count=5,
        topology_available=True,
        traversal_complete=True,
        path_enumeration_complete=True,
        candidate_enumeration_complete=True,
        ledger_complete=True,
        unexplored_frontier_present=False,
    )
    forged_edge_res = build_candidate_generation_result(
        source_context_fingerprint=context.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=True,
        candidates=(forged_edge_cand,),
        ledger=forged_edge_ledger,
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=1,
    )
    with pytest.raises(RCACandidateGenerationError) as topo_exc:
        validate_candidate_generation_binding(
            result=forged_edge_res, admitted=admitted, context=context
        )
    assert topo_exc.value.failure.code == FailureCode.TOPOLOGY_MISMATCH

    # 5. Smuggled disabled-provider symptom category (B2) rejects
    smuggled_ev = _make_evidence(
        key="smuggled-change",
        service_id=sid_order,
        category="change.deployment_config",
        source="METRIC",
        provider="victoriametrics",
        observed_value=1.0,
        unit="count",
    )
    smuggled_ctx = _make_context(
        admitted, evidence=(ev_db_conn, ev_order_cpu, ev_order_cpu_ctr, smuggled_ev)
    )
    smuggled_res = build_candidate_generation_result(
        source_context_fingerprint=smuggled_ctx.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=valid.topology_available,
        candidates=valid.candidates,
        ledger=valid.ledger,
        truncated=valid.truncated,
        truncation_reasons=valid.truncation_reasons,
        total_retained_paths=valid.total_retained_paths,
    )
    with pytest.raises(RCACandidateGenerationError, match="violates symptom rule"):
        validate_candidate_generation_binding(
            result=smuggled_res, admitted=admitted, context=smuggled_ctx
        )

    # 6. Policy hop-limit violation under budget_tight_variant (max_hops=1) rejects with LIMIT_EXCEEDED
    budget_tight = build_ablation_rca_policies()["budget_tight_variant"]
    admitted_tight = await _admit_canonical(
        member_services=("order-service",), policy=budget_tight
    )
    ctx_tight = _make_context(
        admitted_tight, evidence=(ev_db_conn, ev_order_cpu, ev_order_cpu_ctr)
    )
    res_depth2 = _make_canonical_member_and_dep_result(
        admitted_tight, ctx_tight, ev_db_conn, ev_order_cpu, ev_order_cpu_ctr
    )
    with pytest.raises(RCACandidateLimitError) as tight_exc:
        validate_candidate_generation_binding(
            result=res_depth2, admitted=admitted_tight, context=ctx_tight
        )
    assert tight_exc.value.failure.code == FailureCode.LIMIT_EXCEEDED

    # 6b. Incompatible supporting symptom and redacted supporting evidence both reject
    ev_redacted = _make_evidence(
        key="order-redacted",
        service_id=sid_order,
        category="log.unclassified",
        source="LOG",
        provider="opensearch_logs",
        observed_value=None,
        unit=None,
        missing_reason=MissingReason.REDACTED,
        redacted=True,
    )
    ctx_with_redacted = _make_context(
        admitted,
        evidence=(ev_db_conn, ev_order_cpu, ev_order_cpu_ctr, ev_redacted),
    )
    bad_sup_cand = CandidateCause(
        candidate_id=derive_candidate_id(
            sid_order, CauseCategory.MEMORY_EXHAUSTION.value
        ),
        service_id=sid_order,
        category=CauseCategory.MEMORY_EXHAUSTION.value,
        origin="MEMBER",
        supporting_evidence=(ev_order_cpu.evidence_id,),
        contradictory_evidence=(),
        unresolved_assumptions=(
            UNRESOLVED_ASSUMPTION_TEMPLATES[
                CandidateAssumptionKey.ASSUMP_REDACTED_OR_UNAVAILABLE
            ],
        ),
        topology_paths=(
            RCAPath(nodes=(sid_order,), edge_types=(), direction="DOWNSTREAM"),
        ),
    )
    bad_sup_res = build_candidate_generation_result(
        source_context_fingerprint=ctx_with_redacted.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=True,
        candidates=(bad_sup_cand,),
        ledger=dangling_ledger.model_copy(
            update={
                "included": (
                    IncludedCandidateEntry(
                        candidate_id=bad_sup_cand.candidate_id,
                        service_id=sid_order,
                        service_name="order-service",
                        category=CauseCategory.MEMORY_EXHAUSTION,
                        origin="MEMBER",
                        min_hop_depth=0,
                        supporting_evidence_count=1,
                        contradictory_evidence_count=0,
                        retained_path_count=1,
                        paths_truncated=False,
                    ),
                )
            }
        ),
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=1,
    )
    with pytest.raises(
        RCACandidateGenerationError, match="incompatible with candidate cause"
    ):
        validate_candidate_generation_binding(
            result=bad_sup_res, admitted=admitted, context=ctx_with_redacted
        )

    redacted_sup_cand = CandidateCause(
        candidate_id=derive_candidate_id(sid_order, CauseCategory.CPU_SATURATION.value),
        service_id=sid_order,
        category=CauseCategory.CPU_SATURATION.value,
        origin="MEMBER",
        supporting_evidence=(ev_redacted.evidence_id,),
        contradictory_evidence=(),
        unresolved_assumptions=(
            UNRESOLVED_ASSUMPTION_TEMPLATES[
                CandidateAssumptionKey.ASSUMP_REDACTED_OR_UNAVAILABLE
            ],
        ),
        topology_paths=(
            RCAPath(nodes=(sid_order,), edge_types=(), direction="DOWNSTREAM"),
        ),
    )
    redacted_sup_res = build_candidate_generation_result(
        source_context_fingerprint=ctx_with_redacted.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=True,
        candidates=(redacted_sup_cand,),
        ledger=dangling_ledger,
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=1,
    )
    with pytest.raises(
        RCACandidateGenerationError, match="directly observed non-redacted"
    ):
        validate_candidate_generation_binding(
            result=redacted_sup_res, admitted=admitted, context=ctx_with_redacted
        )

    # 7. R1-M2 disjointness: non-topology provider truncation requires CONTEXT_PROVIDER_TRUNCATED,
    #    whereas topology-only truncation (PHASE4_TOPOLOGY_TRUNCATED) must NOT co-emit it.
    admitted_p4_trunc = await _admit_canonical(
        member_services=("order-service",),
        blast_policy=BlastRadiusPolicy(max_hops=1, max_services=2),
    )
    assert admitted_p4_trunc.rca_input.source.topology_truncated is True
    assert admitted_p4_trunc.topology_coverage.truncated is True
    ctx_p4_trunc = _make_context(admitted_p4_trunc, evidence=(ev_order_cpu,))
    cand_p4 = CandidateCause(
        candidate_id=derive_candidate_id(sid_order, CauseCategory.CPU_SATURATION.value),
        service_id=sid_order,
        category=CauseCategory.CPU_SATURATION.value,
        origin="MEMBER",
        supporting_evidence=(ev_order_cpu.evidence_id,),
        contradictory_evidence=(),
        unresolved_assumptions=(
            UNRESOLVED_ASSUMPTION_TEMPLATES[
                CandidateAssumptionKey.ASSUMP_TRUNCATED_UNIVERSE
            ],
        ),
        topology_paths=(
            RCAPath(nodes=(sid_order,), edge_types=(), direction="DOWNSTREAM"),
        ),
    )
    ledger_p4 = CandidateDispositionLedger(
        included=(
            IncludedCandidateEntry(
                candidate_id=cand_p4.candidate_id,
                service_id=sid_order,
                service_name="order-service",
                category=CauseCategory.CPU_SATURATION,
                origin="MEMBER",
                min_hop_depth=0,
                supporting_evidence_count=1,
                contradictory_evidence_count=0,
                retained_path_count=1,
                paths_truncated=False,
            ),
        ),
        excluded=(),
        excluded_counts_by_reason=(),
        excluded_entries_truncated=False,
        excluded_entries_omitted_count=0,
        retained_reachable_service_count=1,
        topology_available=True,
        traversal_complete=False,
        path_enumeration_complete=False,
        candidate_enumeration_complete=False,
        ledger_complete=False,
        unexplored_frontier_present=True,
    )
    res_p4_only = build_candidate_generation_result(
        source_context_fingerprint=ctx_p4_trunc.context_fingerprint,
        admitted_context_fingerprint=admitted_p4_trunc.admitted_context_fingerprint,
        policy_fingerprint=admitted_p4_trunc.policy_fingerprint,
        topology_available=True,
        candidates=(cand_p4,),
        ledger=ledger_p4,
        truncated=True,
        truncation_reasons=(CandidateTruncationReason.PHASE4_TOPOLOGY_TRUNCATED,),
        total_retained_paths=1,
    )
    assert (
        validate_candidate_generation_binding(
            result=res_p4_only, admitted=admitted_p4_trunc, context=ctx_p4_trunc
        )
        == res_p4_only
    )
    res_spurious_prov = build_candidate_generation_result(
        source_context_fingerprint=ctx_p4_trunc.context_fingerprint,
        admitted_context_fingerprint=admitted_p4_trunc.admitted_context_fingerprint,
        policy_fingerprint=admitted_p4_trunc.policy_fingerprint,
        topology_available=True,
        candidates=(cand_p4,),
        ledger=ledger_p4,
        truncated=True,
        truncation_reasons=(
            CandidateTruncationReason.CONTEXT_PROVIDER_TRUNCATED,
            CandidateTruncationReason.PHASE4_TOPOLOGY_TRUNCATED,
        ),
        total_retained_paths=1,
    )
    with pytest.raises(RCACandidateGenerationError, match="CONTEXT_PROVIDER_TRUNCATED"):
        validate_candidate_generation_binding(
            result=res_spurious_prov, admitted=admitted_p4_trunc, context=ctx_p4_trunc
        )

    ctx_vm_trunc = _make_context(
        admitted,
        evidence=(ev_db_conn, ev_order_cpu, ev_order_cpu_ctr),
        vm_truncated=True,
    )
    res_missing_prov_trunc = build_candidate_generation_result(
        source_context_fingerprint=ctx_vm_trunc.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=True,
        candidates=valid.candidates,
        ledger=valid.ledger,
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=valid.total_retained_paths,
    )
    with pytest.raises(RCACandidateGenerationError, match="CONTEXT_PROVIDER_TRUNCATED"):
        validate_candidate_generation_binding(
            result=res_missing_prov_trunc, admitted=admitted, context=ctx_vm_trunc
        )

    # 8. SERVICE_ABSENT_FROM_TOPOLOGY accepted when ghost service_id is in context.evidence,
    #    and rejected when claiming an actual topology node is absent.
    ghost_sid = uuid5(_NS, "ghost-service")
    ev_ghost = _make_evidence(
        key="ghost-ev",
        service_id=ghost_sid,
        category="metric.cpu_saturation",
    )
    ctx_ghost = _make_context(
        admitted, evidence=(ev_db_conn, ev_order_cpu, ev_order_cpu_ctr, ev_ghost)
    )
    excl_with_ghost = tuple(
        sorted(
            valid.ledger.excluded
            + (
                ExcludedDispositionEntry(
                    priority=2,
                    service_id=ghost_sid,
                    service_name=None,
                    category=None,
                    reason=CandidateExclusionReason.SERVICE_ABSENT_FROM_TOPOLOGY,
                ),
            ),
            key=lambda e: (e.priority, str(e.service_id), "", e.reason.value),
        )
    )
    counts_with_ghost = tuple(
        sorted(
            valid.ledger.excluded_counts_by_reason
            + (
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.SERVICE_ABSENT_FROM_TOPOLOGY,
                    count=1,
                ),
            ),
            key=lambda c: c.reason.value,
        )
    )
    res_ghost = build_candidate_generation_result(
        source_context_fingerprint=ctx_ghost.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=True,
        candidates=valid.candidates,
        ledger=valid.ledger.model_copy(
            update={
                "excluded": excl_with_ghost,
                "excluded_counts_by_reason": counts_with_ghost,
            }
        ),
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=valid.total_retained_paths,
    )
    assert (
        validate_candidate_generation_binding(
            result=res_ghost, admitted=admitted, context=ctx_ghost
        )
        == res_ghost
    )

    # Rejects claiming real topology node `client` is not EXCLUDED_SERVICE_TYPE
    bad_client_excl = tuple(
        sorted(
            (
                e
                if e.service_id != sid_client
                else ExcludedDispositionEntry(
                    priority=5,
                    service_id=sid_client,
                    service_name="client",
                    category=None,
                    reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                )
                for e in valid.ledger.excluded
            ),
            key=lambda e: (e.priority, str(e.service_id), "", e.reason.value),
        )
    )
    bad_client_res = build_candidate_generation_result(
        source_context_fingerprint=context.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=True,
        candidates=valid.candidates,
        ledger=valid.ledger.model_copy(
            update={
                "excluded": bad_client_excl,
                "excluded_counts_by_reason": (
                    ExclusionReasonCount(
                        reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                        count=2,
                    ),
                    ExclusionReasonCount(
                        reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                        count=3,
                    ),
                ),
            }
        ),
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=valid.total_retained_paths,
    )
    with pytest.raises(RCACandidateGenerationError) as client_exc:
        validate_candidate_generation_binding(
            result=bad_client_res, admitted=admitted, context=context
        )
    assert client_exc.value.failure.code == FailureCode.TOPOLOGY_MISMATCH
    assert sid_pay != sid_client


# ---------------------------------------------------------------------------
# 4b. C1-R1 Remediation Tests (B1-B3, M1-M3)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_c1_r1_b1_closed_assumption_registry_and_d55_10_predicates() -> None:
    # B1: Non-template text, spurious ASSUMP_PARTIAL_PROVIDER_COVERAGE on stale-only
    # topology, ASSUMP_TOPOLOGY_ONLY on specific cause, or omitted required templates reject.
    admitted_stale = await _admit_canonical(
        member_services=("order-service",),
        topology_captured_at=_EPOCH - timedelta(seconds=4265),
    )
    sid_order = canonical_service_id("order-service")
    sid_pay = canonical_service_id("payment-service")
    sid_inv = canonical_service_id("inventory-service")
    sid_notif = canonical_service_id("notification-service")
    sid_db = canonical_service_id("database")
    sid_gw = canonical_service_id("api-gateway")
    sid_client = canonical_service_id("client")
    ev_pay = _make_evidence(
        key="b1-pay-lat",
        service_id=sid_pay,
        category="metric.latency_degradation",
        observed_value=950.0,
        unit="ms",
    )
    ctx_stale = _make_context(admitted_stale, evidence=(ev_pay,))

    def _stale_ledger() -> CandidateDispositionLedger:
        return CandidateDispositionLedger(
            included=(
                IncludedCandidateEntry(
                    candidate_id=derive_candidate_id(
                        sid_pay, CauseCategory.DEPENDENCY_LATENCY.value
                    ),
                    service_id=sid_pay,
                    service_name="payment-service",
                    category=CauseCategory.DEPENDENCY_LATENCY,
                    origin="DEPENDENCY",
                    min_hop_depth=1,
                    supporting_evidence_count=1,
                    contradictory_evidence_count=0,
                    retained_path_count=1,
                    paths_truncated=False,
                ),
            ),
            excluded=tuple(
                sorted(
                    (
                        ExcludedDispositionEntry(
                            priority=3,
                            service_id=sid_order,
                            service_name="order-service",
                            category=None,
                            reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                        ),
                        ExcludedDispositionEntry(
                            priority=3,
                            service_id=sid_inv,
                            service_name="inventory-service",
                            category=None,
                            reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                        ),
                        ExcludedDispositionEntry(
                            priority=3,
                            service_id=sid_notif,
                            service_name="notification-service",
                            category=None,
                            reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                        ),
                        ExcludedDispositionEntry(
                            priority=3,
                            service_id=sid_db,
                            service_name="database",
                            category=None,
                            reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                        ),
                        ExcludedDispositionEntry(
                            priority=5,
                            service_id=sid_gw,
                            service_name="api-gateway",
                            category=None,
                            reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                        ),
                        ExcludedDispositionEntry(
                            priority=5,
                            service_id=sid_client,
                            service_name="client",
                            category=None,
                            reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                        ),
                    ),
                    key=lambda e: (e.priority, str(e.service_id), "", e.reason.value),
                )
            ),
            excluded_counts_by_reason=(
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE, count=1
                ),
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                    count=1,
                ),
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    count=4,
                ),
            ),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=5,
            topology_available=False,
            traversal_complete=True,
            path_enumeration_complete=True,
            candidate_enumeration_complete=True,
            ledger_complete=True,
            unexplored_frontier_present=False,
        )

    # 1. Arbitrary non-template text rejects at envelope construction
    non_template_cand = CandidateCause(
        candidate_id=derive_candidate_id(
            sid_pay, CauseCategory.DEPENDENCY_LATENCY.value
        ),
        service_id=sid_pay,
        category=CauseCategory.DEPENDENCY_LATENCY.value,
        origin="DEPENDENCY",
        supporting_evidence=(ev_pay.evidence_id,),
        contradictory_evidence=(),
        unresolved_assumptions=(
            "Arbitrary non-template text",
            UNRESOLVED_ASSUMPTION_TEMPLATES[
                CandidateAssumptionKey.ASSUMP_NONMEMBER_DEPENDENCY
            ],
            UNRESOLVED_ASSUMPTION_TEMPLATES[
                CandidateAssumptionKey.ASSUMP_TOPOLOGY_STALE
            ],
        ),
        topology_paths=(
            RCAPath(
                nodes=(sid_order, sid_pay),
                edge_types=(DependencyType.SYNC,),
                direction="DOWNSTREAM",
            ),
        ),
    )
    with pytest.raises(RCACandidateGenerationError):
        build_candidate_generation_result(
            source_context_fingerprint=ctx_stale.context_fingerprint,
            admitted_context_fingerprint=admitted_stale.admitted_context_fingerprint,
            policy_fingerprint=admitted_stale.policy_fingerprint,
            topology_available=False,
            candidates=(non_template_cand,),
            ledger=_stale_ledger(),
            truncated=False,
            truncation_reasons=(),
            total_retained_paths=1,
        )

    # 2. Spurious ASSUMP_PARTIAL_PROVIDER_COVERAGE when only topology is stale rejects at binding
    spurious_partial_cand = CandidateCause(
        candidate_id=derive_candidate_id(
            sid_pay, CauseCategory.DEPENDENCY_LATENCY.value
        ),
        service_id=sid_pay,
        category=CauseCategory.DEPENDENCY_LATENCY.value,
        origin="DEPENDENCY",
        supporting_evidence=(ev_pay.evidence_id,),
        contradictory_evidence=(),
        unresolved_assumptions=tuple(
            sorted(
                (
                    UNRESOLVED_ASSUMPTION_TEMPLATES[
                        CandidateAssumptionKey.ASSUMP_NONMEMBER_DEPENDENCY
                    ],
                    UNRESOLVED_ASSUMPTION_TEMPLATES[
                        CandidateAssumptionKey.ASSUMP_PARTIAL_PROVIDER_COVERAGE
                    ],
                    UNRESOLVED_ASSUMPTION_TEMPLATES[
                        CandidateAssumptionKey.ASSUMP_TOPOLOGY_STALE
                    ],
                )
            )
        ),
        topology_paths=(
            RCAPath(
                nodes=(sid_order, sid_pay),
                edge_types=(DependencyType.SYNC,),
                direction="DOWNSTREAM",
            ),
        ),
    )
    spurious_partial_res = build_candidate_generation_result(
        source_context_fingerprint=ctx_stale.context_fingerprint,
        admitted_context_fingerprint=admitted_stale.admitted_context_fingerprint,
        policy_fingerprint=admitted_stale.policy_fingerprint,
        topology_available=False,
        candidates=(spurious_partial_cand,),
        ledger=_stale_ledger(),
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=1,
    )
    with pytest.raises(
        RCACandidateGenerationError, match="normative D55-10 predicates"
    ):
        validate_candidate_generation_binding(
            result=spurious_partial_res, admitted=admitted_stale, context=ctx_stale
        )

    # 3. Positive F55-20e shape (vm unavailable, topology fresh -> ASSUMP_PARTIAL_PROVIDER_COVERAGE + ASSUMP_TOPOLOGY_ONLY)
    admitted_fresh = await _admit_canonical(member_services=("order-service",))
    ctx_partial = _make_context(admitted_fresh, evidence=(), vm_available=False)
    cand_partial = CandidateCause(
        candidate_id=derive_candidate_id(sid_order, CauseCategory.UNKNOWN_CAUSE.value),
        service_id=sid_order,
        category=CauseCategory.UNKNOWN_CAUSE.value,
        origin="MEMBER",
        supporting_evidence=(),
        contradictory_evidence=(),
        unresolved_assumptions=tuple(
            sorted(
                (
                    UNRESOLVED_ASSUMPTION_TEMPLATES[
                        CandidateAssumptionKey.ASSUMP_PARTIAL_PROVIDER_COVERAGE
                    ],
                    UNRESOLVED_ASSUMPTION_TEMPLATES[
                        CandidateAssumptionKey.ASSUMP_TOPOLOGY_ONLY
                    ],
                )
            )
        ),
        topology_paths=(
            RCAPath(nodes=(sid_order,), edge_types=(), direction="DOWNSTREAM"),
        ),
    )
    ledger_partial = CandidateDispositionLedger(
        included=(
            IncludedCandidateEntry(
                candidate_id=cand_partial.candidate_id,
                service_id=sid_order,
                service_name="order-service",
                category=CauseCategory.UNKNOWN_CAUSE,
                origin="MEMBER",
                min_hop_depth=0,
                supporting_evidence_count=0,
                contradictory_evidence_count=0,
                retained_path_count=1,
                paths_truncated=False,
            ),
        ),
        excluded=tuple(
            sorted(
                (
                    ExcludedDispositionEntry(
                        priority=3,
                        service_id=sid_pay,
                        service_name="payment-service",
                        category=None,
                        reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    ),
                    ExcludedDispositionEntry(
                        priority=3,
                        service_id=sid_inv,
                        service_name="inventory-service",
                        category=None,
                        reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    ),
                    ExcludedDispositionEntry(
                        priority=3,
                        service_id=sid_notif,
                        service_name="notification-service",
                        category=None,
                        reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    ),
                    ExcludedDispositionEntry(
                        priority=3,
                        service_id=sid_db,
                        service_name="database",
                        category=None,
                        reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    ),
                    ExcludedDispositionEntry(
                        priority=5,
                        service_id=sid_gw,
                        service_name="api-gateway",
                        category=None,
                        reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                    ),
                    ExcludedDispositionEntry(
                        priority=5,
                        service_id=sid_client,
                        service_name="client",
                        category=None,
                        reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                    ),
                ),
                key=lambda e: (e.priority, str(e.service_id), "", e.reason.value),
            )
        ),
        excluded_counts_by_reason=(
            ExclusionReasonCount(
                reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE, count=1
            ),
            ExclusionReasonCount(
                reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                count=1,
            ),
            ExclusionReasonCount(
                reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED, count=4
            ),
        ),
        excluded_entries_truncated=False,
        excluded_entries_omitted_count=0,
        retained_reachable_service_count=5,
        topology_available=True,
        traversal_complete=True,
        path_enumeration_complete=True,
        candidate_enumeration_complete=True,
        ledger_complete=True,
        unexplored_frontier_present=False,
    )
    res_partial = build_candidate_generation_result(
        source_context_fingerprint=ctx_partial.context_fingerprint,
        admitted_context_fingerprint=admitted_fresh.admitted_context_fingerprint,
        policy_fingerprint=admitted_fresh.policy_fingerprint,
        topology_available=True,
        candidates=(cand_partial,),
        ledger=ledger_partial,
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=1,
    )
    assert (
        validate_candidate_generation_binding(
            result=res_partial, admitted=admitted_fresh, context=ctx_partial
        )
        == res_partial
    )


@pytest.mark.asyncio
async def test_c1_r1_b2_assembly_binding_and_pydantic_wrapped_limit_error() -> None:
    admitted = await _admit_canonical(member_services=("order-service",))
    sid_order = canonical_service_id("order-service")
    sid_db = canonical_service_id("database")
    ev_db_conn = _make_evidence(
        key="b2-db-conn",
        service_id=sid_db,
        category="metric.connection_pool_saturation",
        unit="count",
    )
    ev_order_cpu = _make_evidence(
        key="b2-order-cpu",
        service_id=sid_order,
        category="metric.cpu_saturation",
    )
    ev_order_cpu_ctr = _make_evidence(
        key="b2-order-cpu-ctr",
        service_id=sid_order,
        category="counter.cpu_healthy",
        observed_value=20.0,
    )
    context = _make_context(
        admitted, evidence=(ev_db_conn, ev_order_cpu, ev_order_cpu_ctr)
    )
    result = _make_canonical_member_and_dep_result(
        admitted, context, ev_db_conn, ev_order_cpu, ev_order_cpu_ctr
    )

    diagnostics = (
        RCAProviderDiagnostic(
            provider=RCAProviderId.OPENSEARCH_CHANGES,
            enabled=False,
            requests_dispatched=0,
            requests_charged=0,
            raw_rows=0,
            retained_rows=0,
            response_bytes=0,
            dropped_evidence_items=0,
            watermark_at=None,
            watermark_status="NOT_REPORTED",
            staleness_reason=None,
            failure=None,
        ),
        RCAProviderDiagnostic(
            provider=RCAProviderId.OPENSEARCH_LOGS,
            enabled=True,
            requests_dispatched=1,
            requests_charged=1,
            raw_rows=0,
            retained_rows=0,
            response_bytes=128,
            dropped_evidence_items=0,
            watermark_at=_EPOCH + timedelta(seconds=265),
            watermark_status="FRESH",
            staleness_reason=None,
            failure=None,
        ),
        RCAProviderDiagnostic(
            provider=RCAProviderId.TOPOLOGY,
            enabled=True,
            requests_dispatched=0,
            requests_charged=0,
            raw_rows=7,
            retained_rows=7,
            response_bytes=0,
            dropped_evidence_items=0,
            watermark_at=_EPOCH,
            watermark_status="FRESH",
            staleness_reason=None,
            failure=None,
        ),
        RCAProviderDiagnostic(
            provider=RCAProviderId.VICTORIAMETRICS,
            enabled=True,
            requests_dispatched=1,
            requests_charged=1,
            raw_rows=3,
            retained_rows=3,
            response_bytes=512,
            dropped_evidence_items=0,
            watermark_at=_EPOCH + timedelta(seconds=265),
            watermark_status="FRESH",
            staleness_reason=None,
            failure=None,
        ),
    )
    assembly = RCAContextAssemblyResult(
        admitted=admitted,
        topology_source_kind="provided_snapshot",
        context=context,
        diagnostics=diagnostics,
        failures=(),
        total_requests_charged=2,
        total_response_bytes=640,
        elapsed_assembly_ns=1_000_000,
    )
    assert (
        validate_candidate_generation_binding_from_assembly(
            result=result, assembly=assembly
        )
        == result
    )

    # B2: BlastRadiusLimitError raised inside RCAContextAssemblyResult._reconcile (wrapped in
    # Pydantic ValidationError with __cause__=None) must classify as RCACandidateLimitError.
    tiny_policy = build_baseline_rca_policy().model_copy(
        update={
            "limits": build_baseline_rca_policy().limits.model_copy(
                update={"max_context_bytes": 1024}
            )
        }
    )
    admitted_tiny = await _admit_canonical(
        member_services=("order-service",), policy=tiny_policy
    )
    ctx_tiny = _make_context(
        admitted_tiny, evidence=(ev_db_conn, ev_order_cpu, ev_order_cpu_ctr)
    )
    oversized_assembly = RCAContextAssemblyResult.model_construct(
        schema_version="rca-context-assembly/1.0",
        admitted=admitted_tiny,
        topology_source_kind="provided_snapshot",
        context=ctx_tiny,
        diagnostics=diagnostics,
        failures=(),
        total_requests_charged=2,
        total_response_bytes=640,
        elapsed_assembly_ns=1_000_000,
    )
    with pytest.raises(RCACandidateLimitError) as limit_exc:
        validate_candidate_generation_binding_from_assembly(
            result=result, assembly=oversized_assembly
        )
    assert limit_exc.value.failure == RCAFailure(
        stage="CANDIDATES", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
    )


@pytest.mark.asyncio
async def test_c1_r1_b3_m1_m2_m3_unknown_cause_priority_fingerprint_and_coverage() -> (
    None
):
    admitted = await _admit_canonical(member_services=("order-service",))
    sid_order = canonical_service_id("order-service")
    sid_pay = canonical_service_id("payment-service")
    sid_inv = canonical_service_id("inventory-service")
    sid_notif = canonical_service_id("notification-service")
    sid_db = canonical_service_id("database")
    sid_gw = canonical_service_id("api-gateway")
    sid_client = canonical_service_id("client")

    # B3.1: Unobserved DEPENDENCY emitting unknown_cause must reject in binding
    ctx_empty = _make_context(admitted, evidence=())
    cand_dep_unknown = CandidateCause(
        candidate_id=derive_candidate_id(sid_pay, CauseCategory.UNKNOWN_CAUSE.value),
        service_id=sid_pay,
        category=CauseCategory.UNKNOWN_CAUSE.value,
        origin="DEPENDENCY",
        supporting_evidence=(),
        contradictory_evidence=(),
        unresolved_assumptions=tuple(
            sorted(
                (
                    UNRESOLVED_ASSUMPTION_TEMPLATES[
                        CandidateAssumptionKey.ASSUMP_NONMEMBER_DEPENDENCY
                    ],
                    UNRESOLVED_ASSUMPTION_TEMPLATES[
                        CandidateAssumptionKey.ASSUMP_UNCLASSIFIED_SYMPTOMS
                    ],
                )
            )
        ),
        topology_paths=(
            RCAPath(
                nodes=(sid_order, sid_pay),
                edge_types=(DependencyType.SYNC,),
                direction="DOWNSTREAM",
            ),
        ),
    )
    ledger_dep_unknown = CandidateDispositionLedger(
        included=(
            IncludedCandidateEntry(
                candidate_id=cand_dep_unknown.candidate_id,
                service_id=sid_pay,
                service_name="payment-service",
                category=CauseCategory.UNKNOWN_CAUSE,
                origin="DEPENDENCY",
                min_hop_depth=1,
                supporting_evidence_count=0,
                contradictory_evidence_count=0,
                retained_path_count=1,
                paths_truncated=False,
            ),
        ),
        excluded=tuple(
            sorted(
                (
                    ExcludedDispositionEntry(
                        priority=3,
                        service_id=sid_order,
                        service_name="order-service",
                        category=None,
                        reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    ),
                    ExcludedDispositionEntry(
                        priority=3,
                        service_id=sid_inv,
                        service_name="inventory-service",
                        category=None,
                        reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    ),
                    ExcludedDispositionEntry(
                        priority=3,
                        service_id=sid_notif,
                        service_name="notification-service",
                        category=None,
                        reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    ),
                    ExcludedDispositionEntry(
                        priority=3,
                        service_id=sid_db,
                        service_name="database",
                        category=None,
                        reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    ),
                    ExcludedDispositionEntry(
                        priority=5,
                        service_id=sid_gw,
                        service_name="api-gateway",
                        category=None,
                        reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                    ),
                    ExcludedDispositionEntry(
                        priority=5,
                        service_id=sid_client,
                        service_name="client",
                        category=None,
                        reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                    ),
                ),
                key=lambda e: (e.priority, str(e.service_id), "", e.reason.value),
            )
        ),
        excluded_counts_by_reason=(
            ExclusionReasonCount(
                reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE, count=1
            ),
            ExclusionReasonCount(
                reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                count=1,
            ),
            ExclusionReasonCount(
                reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED, count=4
            ),
        ),
        excluded_entries_truncated=False,
        excluded_entries_omitted_count=0,
        retained_reachable_service_count=5,
        topology_available=True,
        traversal_complete=True,
        path_enumeration_complete=True,
        candidate_enumeration_complete=True,
        ledger_complete=True,
        unexplored_frontier_present=False,
    )
    res_dep_unknown = build_candidate_generation_result(
        source_context_fingerprint=ctx_empty.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=True,
        candidates=(cand_dep_unknown,),
        ledger=ledger_dep_unknown,
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=1,
    )
    with pytest.raises(
        RCACandidateGenerationError, match="directly observed unclassified symptom"
    ):
        validate_candidate_generation_binding(
            result=res_dep_unknown, admitted=admitted, context=ctx_empty
        )

    # B3.2: CANDIDATE_CAP_EXCEEDED on unknown_cause and mixing specific + unknown_cause reject
    with pytest.raises(ValidationError, match="CANDIDATE_CAP_EXCEEDED cannot apply"):
        CandidateDispositionLedger(
            included=(),
            excluded=(
                ExcludedDispositionEntry(
                    priority=3,
                    service_id=sid_pay,
                    service_name="payment-service",
                    category=CauseCategory.UNKNOWN_CAUSE,
                    reason=CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED,
                ),
            ),
            excluded_counts_by_reason=(
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED, count=1
                ),
            ),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=1,
            topology_available=True,
            traversal_complete=True,
            path_enumeration_complete=True,
            candidate_enumeration_complete=False,
            ledger_complete=False,
            unexplored_frontier_present=False,
        )

    with pytest.raises(
        ValidationError, match="UNCLASSIFIED_ONLY_DEFERRED_TO_SPECIFIC_CAUSES requires"
    ):
        CandidateDispositionLedger(
            included=(),
            excluded=(
                ExcludedDispositionEntry(
                    priority=3,
                    service_id=sid_order,
                    service_name="order-service",
                    category=None,
                    reason=CandidateExclusionReason.UNCLASSIFIED_ONLY_DEFERRED_TO_SPECIFIC_CAUSES,
                ),
            ),
            excluded_counts_by_reason=(
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.UNCLASSIFIED_ONLY_DEFERRED_TO_SPECIFIC_CAUSES,
                    count=1,
                ),
            ),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=1,
            topology_available=True,
            traversal_complete=True,
            path_enumeration_complete=True,
            candidate_enumeration_complete=True,
            ledger_complete=True,
            unexplored_frontier_present=False,
        )

    # B3.3: Member excluded at P5 (must be P1) and observed non-member at P5 (must be P2) reject
    admitted_ext_mem = await _admit_canonical(
        member_services=("client", "order-service")
    )
    ev_gw = _make_evidence(
        key="b3-gw-cpu", service_id=sid_gw, category="metric.cpu_saturation"
    )
    ev_ord = _make_evidence(
        key="b3-ord-cpu", service_id=sid_order, category="metric.cpu_saturation"
    )
    ctx_ext_mem = _make_context(admitted_ext_mem, evidence=(ev_gw, ev_ord))
    cand_ord = CandidateCause(
        candidate_id=derive_candidate_id(sid_order, CauseCategory.CPU_SATURATION.value),
        service_id=sid_order,
        category=CauseCategory.CPU_SATURATION.value,
        origin="MEMBER",
        supporting_evidence=(ev_ord.evidence_id,),
        contradictory_evidence=(),
        unresolved_assumptions=(),
        topology_paths=(
            RCAPath(nodes=(sid_order,), edge_types=(), direction="DOWNSTREAM"),
        ),
    )
    bad_prio_res = build_candidate_generation_result(
        source_context_fingerprint=ctx_ext_mem.context_fingerprint,
        admitted_context_fingerprint=admitted_ext_mem.admitted_context_fingerprint,
        policy_fingerprint=admitted_ext_mem.policy_fingerprint,
        topology_available=True,
        candidates=(cand_ord,),
        ledger=CandidateDispositionLedger(
            included=(
                IncludedCandidateEntry(
                    candidate_id=cand_ord.candidate_id,
                    service_id=sid_order,
                    service_name="order-service",
                    category=CauseCategory.CPU_SATURATION,
                    origin="MEMBER",
                    min_hop_depth=0,
                    supporting_evidence_count=1,
                    contradictory_evidence_count=0,
                    retained_path_count=1,
                    paths_truncated=False,
                ),
            ),
            excluded=tuple(
                sorted(
                    (
                        ExcludedDispositionEntry(
                            priority=3,
                            service_id=sid_pay,
                            service_name="payment-service",
                            category=None,
                            reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                        ),
                        ExcludedDispositionEntry(
                            priority=3,
                            service_id=sid_inv,
                            service_name="inventory-service",
                            category=None,
                            reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                        ),
                        ExcludedDispositionEntry(
                            priority=3,
                            service_id=sid_notif,
                            service_name="notification-service",
                            category=None,
                            reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                        ),
                        ExcludedDispositionEntry(
                            priority=3,
                            service_id=sid_db,
                            service_name="database",
                            category=None,
                            reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                        ),
                        ExcludedDispositionEntry(
                            priority=5,
                            service_id=sid_gw,
                            service_name="api-gateway",
                            category=None,
                            reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                        ),
                        ExcludedDispositionEntry(
                            priority=5,
                            service_id=sid_client,
                            service_name="client",
                            category=None,
                            reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                        ),
                    ),
                    key=lambda e: (e.priority, str(e.service_id), "", e.reason.value),
                )
            ),
            excluded_counts_by_reason=(
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.EXCLUDED_SERVICE_TYPE, count=1
                ),
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                    count=1,
                ),
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                    count=4,
                ),
            ),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=5,
            topology_available=True,
            traversal_complete=True,
            path_enumeration_complete=True,
            candidate_enumeration_complete=True,
            ledger_complete=True,
            unexplored_frontier_present=False,
        ),
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=1,
    )
    with pytest.raises(RCACandidateGenerationError, match="priority P1"):
        validate_candidate_generation_binding(
            result=bad_prio_res, admitted=admitted_ext_mem, context=ctx_ext_mem
        )

    # M1: compute_candidate_generation_fingerprint rejects model_copy with extra attributes
    with pytest.raises(RCACandidateGenerationError):
        compute_candidate_generation_fingerprint(
            res_dep_unknown.model_copy(update={"unexpected": 1})
        )

    # M2: D55-04 evidence completeness — omitting a directly observed compatible item rejects
    ev_ord_2 = _make_evidence(
        key="b3-ord-cpu-2", service_id=sid_order, category="metric.cpu_saturation"
    )
    ctx_two_cpu = _make_context(admitted, evidence=(ev_ord, ev_ord_2))
    res_omitted_ev = build_candidate_generation_result(
        source_context_fingerprint=ctx_two_cpu.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=True,
        candidates=(cand_ord,),
        ledger=bad_prio_res.ledger,
        truncated=False,
        truncation_reasons=(),
        total_retained_paths=1,
    )
    with pytest.raises(
        RCACandidateGenerationError, match="omits directly observed compatible"
    ):
        validate_candidate_generation_binding(
            result=res_omitted_ev, admitted=admitted, context=ctx_two_cpu
        )

    # M3: GRAPH_PATH_ENUMERATION_CAP requires paths_truncated=True on all included entries;
    #     CANDIDATE_CAP requires CANDIDATE_CAP_EXCEEDED; PATH_CAP_EXCEEDED rejects on MEMBER.
    with pytest.raises(RCACandidateGenerationError):
        build_candidate_generation_result(
            source_context_fingerprint="1" * 64,
            admitted_context_fingerprint="2" * 64,
            policy_fingerprint="3" * 64,
            topology_available=True,
            candidates=(
                cand_ord.model_copy(
                    update={
                        "unresolved_assumptions": (
                            UNRESOLVED_ASSUMPTION_TEMPLATES[
                                CandidateAssumptionKey.ASSUMP_TRUNCATED_UNIVERSE
                            ],
                        )
                    }
                ),
            ),
            ledger=CandidateDispositionLedger(
                included=(
                    IncludedCandidateEntry(
                        candidate_id=cand_ord.candidate_id,
                        service_id=sid_order,
                        service_name="order-service",
                        category=CauseCategory.CPU_SATURATION,
                        origin="MEMBER",
                        min_hop_depth=0,
                        supporting_evidence_count=1,
                        contradictory_evidence_count=0,
                        retained_path_count=1,
                        paths_truncated=False,
                    ),
                ),
                excluded=(),
                excluded_counts_by_reason=(),
                excluded_entries_truncated=False,
                excluded_entries_omitted_count=0,
                retained_reachable_service_count=1,
                topology_available=True,
                traversal_complete=True,
                path_enumeration_complete=False,
                candidate_enumeration_complete=True,
                ledger_complete=False,
                unexplored_frontier_present=True,
            ),
            truncated=True,
            truncation_reasons=(CandidateTruncationReason.GRAPH_PATH_ENUMERATION_CAP,),
            total_retained_paths=1,
        )

    # PATH_CAP_EXCEEDED on MEMBER rejects in binding
    mem_path_cap_res = build_candidate_generation_result(
        source_context_fingerprint=ctx_empty.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        topology_available=True,
        candidates=(),
        ledger=CandidateDispositionLedger(
            included=(),
            excluded=(
                ExcludedDispositionEntry(
                    priority=3,
                    service_id=sid_order,
                    service_name="order-service",
                    category=CauseCategory.CPU_SATURATION,
                    reason=CandidateExclusionReason.PATH_CAP_EXCEEDED,
                ),
            ),
            excluded_counts_by_reason=(
                ExclusionReasonCount(
                    reason=CandidateExclusionReason.PATH_CAP_EXCEEDED, count=1
                ),
            ),
            excluded_entries_truncated=False,
            excluded_entries_omitted_count=0,
            retained_reachable_service_count=1,
            topology_available=True,
            traversal_complete=True,
            path_enumeration_complete=False,
            candidate_enumeration_complete=False,
            ledger_complete=False,
            unexplored_frontier_present=True,
        ),
        truncated=True,
        truncation_reasons=(CandidateTruncationReason.GLOBAL_PATH_CAP,),
        total_retained_paths=0,
    )
    with pytest.raises(
        RCACandidateGenerationError, match="PATH_CAP_EXCEEDED applies only to nonmember"
    ):
        validate_candidate_generation_binding(
            result=mem_path_cap_res, admitted=admitted, context=ctx_empty
        )


# ---------------------------------------------------------------------------
# 5. Task 5.5-T1 Exhaustive Engine Suite (R55-01..R55-11 & F55-01..F55-20e)
# ---------------------------------------------------------------------------


def _load_frozen_topology(topology_key: str) -> TopologySnapshot:
    topo_file = _REPO_ROOT / "research/datasets/phase5_rca/topologies.json"
    data = json.loads(topo_file.read_text(encoding="utf-8"))
    for entry in data["topologies"]:
        if entry["topology_key"] == topology_key:
            return TopologySnapshot.create(
                version=TopologyVersion(
                    topology_id=UUID(entry["topology_id"]),
                    topology_version=entry["topology_version"],
                ),
                nodes=[
                    TopologyServiceNode(
                        service_id=UUID(n["service_id"]),
                        name=n["name"],
                        service_type=ServiceType(n["service_type"]),
                    )
                    for n in entry["nodes"]
                ],
                edges=[
                    DirectedTopologyEdge(
                        upstream_service_id=UUID(e["upstream_service_id"]),
                        downstream_service_id=UUID(e["downstream_service_id"]),
                        dependency_type=DependencyType(e["dependency_type"]),
                    )
                    for e in entry["edges"]
                ],
            )
    raise AssertionError(f"Unknown frozen topology_key: {topology_key}")


def _make_context_for_policy(
    admitted: AdmittedGraphContext,
    *,
    evidence: tuple[EvidenceItem, ...] = (),
    vm_available: bool = True,
    vm_truncated: bool = False,
    logs_available: bool = True,
    logs_truncated: bool = False,
    changes_available: bool = True,
    changes_truncated: bool = False,
) -> RCAContextSnapshot:
    providers: list[ProviderCoverage] = [admitted.topology_coverage]
    for cfg in admitted.policy.providers:
        if not cfg.enabled or cfg.provider == RCAProviderId.TOPOLOGY:
            continue
        if cfg.provider == RCAProviderId.VICTORIAMETRICS:
            avail, trunc = vm_available, vm_truncated
        elif cfg.provider == RCAProviderId.OPENSEARCH_LOGS:
            avail, trunc = logs_available, logs_truncated
        else:
            avail, trunc = changes_available, changes_truncated
        providers.append(
            ProviderCoverage(
                provider=cfg.provider.value,
                available=avail,
                reason=None if avail else MissingReason.UNAVAILABLE,
                truncated=trunc,
            )
        )
    ordered_providers = tuple(sorted(providers, key=lambda p: p.provider))
    ordered_evidence = tuple(sorted(evidence, key=lambda e: str(e.evidence_id)))
    provisional = RCAContextSnapshot.model_construct(
        schema_version="rca-context/1.0",
        source=admitted.rca_input.source,
        evidence=ordered_evidence,
        providers=ordered_providers,
        context_fingerprint="0" * 64,
    )
    return RCAContextSnapshot(
        source=admitted.rca_input.source,
        evidence=ordered_evidence,
        providers=ordered_providers,
        context_fingerprint=compute_context_fingerprint(provisional),
    )


def _assert_result_valid_and_roundtrips(
    result: CandidateGenerationResult,
    admitted: AdmittedGraphContext,
    context: RCAContextSnapshot,
) -> None:
    raw = serialize_candidate_generation_result(result)
    restored = deserialize_candidate_generation_result(raw)
    assert restored == result
    assert serialize_candidate_generation_result(restored) == raw
    assert (
        validate_candidate_generation_binding(
            result=restored, admitted=admitted, context=context
        )
        == result
    )


@pytest.mark.asyncio
async def test_entry_contract_rule_binding_and_typed_errors() -> None:
    """R55-01 / D55-01: Pure entry parity, zero mutation, symptom-rule binding & typed errors."""
    admitted = await _admit_canonical(member_services=("order-service",))
    sid_order = canonical_service_id("order-service")
    ev_cpu = _make_evidence(
        key="r55-01-cpu", service_id=sid_order, category="metric.cpu_saturation"
    )
    context = _make_context_for_policy(admitted, evidence=(ev_cpu,))

    before_admitted = admitted.model_dump(mode="json")
    before_context = context.model_dump(mode="json")

    res = generate_candidates(admitted=admitted, context=context)
    _assert_result_valid_and_roundtrips(res, admitted, context)
    assert admitted.model_dump(mode="json") == before_admitted
    assert context.model_dump(mode="json") == before_context

    # Parity with generate_candidates_from_assembly
    diagnostics = (
        RCAProviderDiagnostic(
            provider=RCAProviderId.OPENSEARCH_CHANGES,
            enabled=False,
            requests_dispatched=0,
            requests_charged=0,
            raw_rows=0,
            retained_rows=0,
            response_bytes=0,
            dropped_evidence_items=0,
            watermark_at=None,
            watermark_status="NOT_REPORTED",
            staleness_reason=None,
            failure=None,
        ),
        RCAProviderDiagnostic(
            provider=RCAProviderId.OPENSEARCH_LOGS,
            enabled=True,
            requests_dispatched=1,
            requests_charged=1,
            raw_rows=0,
            retained_rows=0,
            response_bytes=128,
            dropped_evidence_items=0,
            watermark_at=_EPOCH + timedelta(seconds=265),
            watermark_status="FRESH",
            staleness_reason=None,
            failure=None,
        ),
        RCAProviderDiagnostic(
            provider=RCAProviderId.TOPOLOGY,
            enabled=True,
            requests_dispatched=0,
            requests_charged=0,
            raw_rows=7,
            retained_rows=7,
            response_bytes=0,
            dropped_evidence_items=0,
            watermark_at=_EPOCH,
            watermark_status="FRESH",
            staleness_reason=None,
            failure=None,
        ),
        RCAProviderDiagnostic(
            provider=RCAProviderId.VICTORIAMETRICS,
            enabled=True,
            requests_dispatched=1,
            requests_charged=1,
            raw_rows=1,
            retained_rows=1,
            response_bytes=256,
            dropped_evidence_items=0,
            watermark_at=_EPOCH + timedelta(seconds=265),
            watermark_status="FRESH",
            staleness_reason=None,
            failure=None,
        ),
    )
    assembly = RCAContextAssemblyResult(
        admitted=admitted,
        topology_source_kind="provided_snapshot",
        context=context,
        diagnostics=diagnostics,
        failures=(),
        total_requests_charged=2,
        total_response_bytes=384,
        elapsed_assembly_ns=500_000,
    )
    res_asm = generate_candidates_from_assembly(assembly)
    assert res_asm == res
    assert res_asm.generation_fingerprint == res.generation_fingerprint

    # Negative: F55-20c / B2 smuggled disabled-provider category under victoriametrics/METRIC
    ev_smuggled = _make_evidence(
        key="r55-01-smuggled",
        service_id=sid_order,
        category="change.deployment_config",
        source="METRIC",
        provider="victoriametrics",
        observed_value=1.0,
        unit="count",
    )
    ctx_smuggled = _make_context_for_policy(admitted, evidence=(ev_smuggled,))
    with pytest.raises(RCACandidateGenerationError) as exc_info:
        generate_candidates(admitted=admitted, context=ctx_smuggled)
    assert exc_info.value.failure == RCAFailure(
        stage="CANDIDATES", code=FailureCode.INVALID_HANDOFF, recoverable=False
    )

    # Negative: wrong unit, undeclared category, topology provider, out-of-window
    bad_items = (
        _make_evidence(
            key="bad-unit",
            service_id=sid_order,
            category="metric.cpu_saturation",
            unit="ms",
        ),
        _make_evidence(
            key="undeclared-cat",
            service_id=sid_order,
            category="metric.made_up_signal",
        ),
        _make_evidence(
            key="topo-provider",
            service_id=sid_order,
            category="metric.cpu_saturation",
            provider="topology",
            source="TOPOLOGY",
        ),
    )
    for bad_ev in bad_items:
        bad_ctx = _make_context_for_policy(admitted, evidence=(bad_ev,))
        with pytest.raises(RCACandidateGenerationError) as err:
            generate_candidates(admitted=admitted, context=bad_ctx)
        assert err.value.failure.stage == "CANDIDATES"
        assert err.value.failure.code == FailureCode.INVALID_HANDOFF
        assert err.value.failure.recoverable is False

    # Negative: mismatched source vs admitted
    admitted_other = await _admit_canonical(member_services=("payment-service",))
    with pytest.raises(RCACandidateGenerationError):
        generate_candidates(admitted=admitted_other, context=context)

    # Negative: tampered model_construct
    with pytest.raises(RCACandidateGenerationError):
        generate_candidates(
            admitted=admitted.model_copy(update={"unexpected": 1}), context=context
        )


@pytest.mark.asyncio
async def test_downstream_universe_direction_guard_external_and_disconnected() -> None:
    """R55-02 / D55-02: F55-01, F55-02, F55-06, F55-07, F55-18a, F55-20b, F55-20c & EXTERNAL bridge."""
    sid_gw = canonical_service_id("api-gateway")
    sid_order = canonical_service_id("order-service")
    sid_pay = canonical_service_id("payment-service")
    sid_notif = canonical_service_id("notification-service")
    sid_db = canonical_service_id("database")

    # F55-01 (RCA-DEV-01): 2 members [api-gateway, order-service]
    admitted_f01 = await _admit_canonical(
        member_services=("api-gateway", "order-service")
    )
    ev_f01_gw = _make_evidence(
        key="f55-01-gw",
        service_id=sid_gw,
        category="metric.latency_degradation",
        observed_value=450.0,
        unit="ms",
    )
    ev_f01_ord = _make_evidence(
        key="f55-01-ord",
        service_id=sid_order,
        category="metric.cpu_saturation",
    )
    ctx_f01 = _make_context_for_policy(admitted_f01, evidence=(ev_f01_gw, ev_f01_ord))
    res_f01 = generate_candidates(admitted=admitted_f01, context=ctx_f01)
    _assert_result_valid_and_roundtrips(res_f01, admitted_f01, ctx_f01)
    assert [
        (c.service_id, c.category, len(c.topology_paths)) for c in res_f01.candidates
    ] == [
        (sid_gw, "dependency_latency", 1),
        (sid_order, "cpu_saturation", 2),
    ]
    assert res_f01.truncated is False
    assert res_f01.ledger.ledger_complete is True
    excl_map_f01 = {e.service_name: e.reason for e in res_f01.ledger.excluded}
    assert excl_map_f01["client"] == CandidateExclusionReason.EXCLUDED_SERVICE_TYPE
    assert (
        excl_map_f01["payment-service"]
        == CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED
    )

    # F55-02 (RCA-DEV-09): order-service only; nonmember database at depth 2
    admitted_f02 = await _admit_canonical(member_services=("order-service",))
    ev_f02_db = _make_evidence(
        key="f55-02-db",
        service_id=sid_db,
        category="metric.connection_pool_saturation",
        unit="count",
    )
    ctx_f02 = _make_context_for_policy(admitted_f02, evidence=(ev_f02_db,))
    res_f02 = generate_candidates(admitted=admitted_f02, context=ctx_f02)
    _assert_result_valid_and_roundtrips(res_f02, admitted_f02, ctx_f02)
    assert len(res_f02.candidates) == 1
    assert res_f02.candidates[0].service_id == sid_db
    assert res_f02.candidates[0].category == "connection_exhaustion"
    assert res_f02.candidates[0].origin == "DEPENDENCY"
    assert len(res_f02.candidates[0].topology_paths) == 2
    excl_map_f02 = {e.service_name: e.reason for e in res_f02.ledger.excluded}
    assert (
        excl_map_f02["api-gateway"]
        == CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS
    )
    assert excl_map_f02["client"] == CandidateExclusionReason.EXCLUDED_SERVICE_TYPE
    assert (
        excl_map_f02["order-service"]
        == CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED
    )

    # F55-06 (RCA-EVAL-ISO-11): disconnected notification-service excluded as P2
    disc_snap = _load_frozen_topology("disconnected")
    admitted_f06 = await _admit_canonical(
        member_services=("order-service",), snapshot=disc_snap
    )
    ev_f06_notif = _make_evidence(
        key="f55-06-notif",
        service_id=sid_notif,
        category="metric.memory_exhaustion",
    )
    ctx_f06 = _make_context_for_policy(admitted_f06, evidence=(ev_f06_notif,))
    res_f06 = generate_candidates(admitted=admitted_f06, context=ctx_f06)
    _assert_result_valid_and_roundtrips(res_f06, admitted_f06, ctx_f06)
    assert [(c.service_id, c.category) for c in res_f06.candidates] == [
        (sid_order, "unknown_cause")
    ]
    notif_excl = next(e for e in res_f06.ledger.excluded if e.service_id == sid_notif)
    assert notif_excl.priority == 2
    assert (
        notif_excl.reason
        == CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS
    )

    # F55-07: ghost service absent from topology recorded as P2 SERVICE_ABSENT_FROM_TOPOLOGY
    ghost_sid = uuid5(_NS, "f55-07-ghost")
    ev_ghost = _make_evidence(
        key="f55-07-ghost-ev",
        service_id=ghost_sid,
        category="metric.cpu_saturation",
    )
    ctx_f07 = _make_context_for_policy(admitted_f02, evidence=(ev_ghost,))
    res_f07 = generate_candidates(admitted=admitted_f02, context=ctx_f07)
    _assert_result_valid_and_roundtrips(res_f07, admitted_f02, ctx_f07)
    ghost_excl = next(e for e in res_f07.ledger.excluded if e.service_id == ghost_sid)
    assert ghost_excl.priority == 2
    assert ghost_excl.service_name is None
    assert ghost_excl.reason == CandidateExclusionReason.SERVICE_ABSENT_FROM_TOPOLOGY

    # F55-18a: max_hops=0 retains only non-excluded members with truncated=False
    sym_only = build_ablation_rca_policies()["ablation_symptom_only"]
    admitted_h0 = await _admit_canonical(
        member_services=("order-service",), policy=sym_only
    )
    ctx_h0 = _make_context_for_policy(admitted_h0, evidence=(ev_f02_db,))
    res_h0 = generate_candidates(admitted=admitted_h0, context=ctx_h0)
    _assert_result_valid_and_roundtrips(res_h0, admitted_h0, ctx_h0)
    assert [(c.service_id, c.category) for c in res_h0.candidates] == [
        (sid_order, "unknown_cause")
    ]
    assert res_h0.truncated is False
    assert res_h0.ledger.retained_reachable_service_count == 1
    db_excl_h0 = next(e for e in res_h0.ledger.excluded if e.service_id == sid_db)
    assert db_excl_h0.priority == 2
    assert (
        db_excl_h0.reason
        == CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS
    )

    # F55-20b: EXTERNAL member-only yields empty candidates=()
    admitted_ext = await _admit_canonical(
        member_services=("client",),
        blast_policy=BlastRadiusPolicy(max_hops=4),
    )
    ctx_ext = _make_context_for_policy(admitted_ext, evidence=())
    res_ext = generate_candidates(admitted=admitted_ext, context=ctx_ext)
    _assert_result_valid_and_roundtrips(res_ext, admitted_ext, ctx_ext)
    assert res_ext.candidates == ()
    assert res_ext.ledger.retained_reachable_service_count == 0
    assert res_ext.truncated is False
    assert res_ext.ledger.ledger_complete is True
    client_excl = next(e for e in res_ext.ledger.excluded if e.service_name == "client")
    assert client_excl.priority == 1
    assert client_excl.reason == CandidateExclusionReason.EXCLUDED_SERVICE_TYPE

    # EXTERNAL intermediate bridge node blocks traversal past it
    sid_bridge = uuid5(_NS, "ext-bridge")
    sid_beyond = uuid5(_NS, "beyond-bridge")
    bridge_snap = TopologySnapshot.create(
        version=TopologyVersion(
            topology_id=uuid5(_NS, "topo-bridge"), topology_version="bridge/1.0"
        ),
        nodes=[
            TopologyServiceNode(
                service_id=sid_order, name="order-service", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=sid_bridge,
                name="ext-bridge",
                service_type=ServiceType.EXTERNAL,
            ),
            TopologyServiceNode(
                service_id=sid_beyond,
                name="beyond-svc",
                service_type=ServiceType.API,
            ),
        ],
        edges=[
            DirectedTopologyEdge(
                upstream_service_id=sid_order,
                downstream_service_id=sid_bridge,
                dependency_type=DependencyType.SYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=sid_bridge,
                downstream_service_id=sid_beyond,
                dependency_type=DependencyType.SYNC,
            ),
        ],
    )
    admitted_bridge = await _admit_canonical(
        member_services=("order-service",), snapshot=bridge_snap
    )
    ev_beyond = _make_evidence(
        key="beyond-cpu", service_id=sid_beyond, category="metric.cpu_saturation"
    )
    ctx_bridge = _make_context_for_policy(admitted_bridge, evidence=(ev_beyond,))
    res_bridge = generate_candidates(admitted=admitted_bridge, context=ctx_bridge)
    _assert_result_valid_and_roundtrips(res_bridge, admitted_bridge, ctx_bridge)
    assert [(c.service_id, c.category) for c in res_bridge.candidates] == [
        (sid_order, "unknown_cause")
    ]
    bridge_excl = {
        e.service_id: (e.priority, e.reason) for e in res_bridge.ledger.excluded
    }
    assert bridge_excl[sid_bridge] == (
        4,
        CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
    )
    assert bridge_excl[sid_beyond] == (
        2,
        CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
    )

    # F55-20c / RCA-QUAL-08: tampered traversal direction rejects before traversal
    bad_trav = admitted_f02.policy.traversal.model_copy(
        update={"candidate_direction": "UPSTREAM"}
    )
    tampered_admitted = admitted_f02.model_copy(
        update={
            "policy": admitted_f02.policy.model_copy(update={"traversal": bad_trav})
        }
    )
    with pytest.raises(RCACandidateGenerationError) as dir_exc:
        generate_candidates(admitted=tampered_admitted, context=ctx_f02)
    assert dir_exc.value.failure.code == FailureCode.INVALID_HANDOFF
    assert sid_pay != sid_db


@pytest.mark.asyncio
async def test_specific_cause_eligibility_and_counterevidence_non_creation() -> None:
    """R55-03 / D55-03: F55-10, F55-11a (baseline/changes), F55-11b (baseline/changes)."""
    sid_order = canonical_service_id("order-service")

    # F55-10 (RCA-DEV-15): shared log.resource_exhaustion + counter.cpu_healthy -> 3 causes
    admitted = await _admit_canonical(member_services=("order-service",))
    ev_res = _make_evidence(
        key="f55-10-log",
        service_id=sid_order,
        category="log.resource_exhaustion",
        source="LOG",
        provider="opensearch_logs",
        observed_value=3.0,
        unit="count",
    )
    ev_cpu_ctr = _make_evidence(
        key="f55-10-ctr",
        service_id=sid_order,
        category="counter.cpu_healthy",
        observed_value=25.0,
        unit="percent",
    )
    ctx_f10 = _make_context_for_policy(admitted, evidence=(ev_res, ev_cpu_ctr))
    res_f10 = generate_candidates(admitted=admitted, context=ctx_f10)
    _assert_result_valid_and_roundtrips(res_f10, admitted, ctx_f10)
    assert [
        (c.category, len(c.supporting_evidence), len(c.contradictory_evidence))
        for c in res_f10.candidates
    ] == [
        ("connection_exhaustion", 1, 0),
        ("cpu_saturation", 1, 1),
        ("memory_exhaustion", 1, 0),
    ]

    # F55-11a (RCA-DEV-08): baseline vs with_changes
    admitted_base = await _admit_canonical(
        member_services=("api-gateway", "order-service")
    )
    ev_err_m = _make_evidence(
        key="f55-11a-m",
        service_id=sid_order,
        category="metric.error_rate_spike",
        observed_value=0.25,
        unit="ratio",
    )
    ev_err_l = _make_evidence(
        key="f55-11a-l",
        service_id=sid_order,
        category="log.application_error",
        source="LOG",
        provider="opensearch_logs",
        observed_value=5.0,
        unit="count",
    )
    ctx_11a_base = _make_context_for_policy(
        admitted_base, evidence=(ev_err_m, ev_err_l)
    )
    res_11a_base = generate_candidates(admitted=admitted_base, context=ctx_11a_base)
    _assert_result_valid_and_roundtrips(res_11a_base, admitted_base, ctx_11a_base)
    assert [
        (c.category, len(c.supporting_evidence)) for c in res_11a_base.candidates
    ] == [("error_rate_spike", 2)]

    admitted_chg = await _admit_canonical(
        member_services=("api-gateway", "order-service"),
        policy=build_change_aware_rca_policy(),
    )
    ev_chg = _make_evidence(
        key="f55-11a-chg",
        service_id=sid_order,
        category="change.deployment_config",
        source="OPERATIONAL_CHANGE",
        provider="opensearch_changes",
        observed_value=1.0,
        unit="count",
    )
    ctx_11a_chg = _make_context_for_policy(
        admitted_chg, evidence=(ev_err_m, ev_err_l, ev_chg)
    )
    res_11a_chg = generate_candidates(admitted=admitted_chg, context=ctx_11a_chg)
    _assert_result_valid_and_roundtrips(res_11a_chg, admitted_chg, ctx_11a_chg)
    assert [
        (c.category, len(c.supporting_evidence)) for c in res_11a_chg.candidates
    ] == [
        ("bad_deployment_config", 1),
        ("error_rate_spike", 2),
    ]

    # F55-11b (RCA-CAL-11): counter.error_rate_healthy alone -> unknown_cause; with change -> bad_deployment_config(sup=1, ctr=1)
    ev_err_ctr = _make_evidence(
        key="f55-11b-ctr",
        service_id=sid_order,
        category="counter.error_rate_healthy",
        observed_value=0.002,
        unit="ratio",
    )
    ctx_11b_base = _make_context_for_policy(admitted, evidence=(ev_err_ctr,))
    res_11b_base = generate_candidates(admitted=admitted, context=ctx_11b_base)
    _assert_result_valid_and_roundtrips(res_11b_base, admitted, ctx_11b_base)
    assert [
        (c.category, len(c.supporting_evidence), len(c.contradictory_evidence))
        for c in res_11b_base.candidates
    ] == [("unknown_cause", 0, 0)]
    assert res_11b_base.candidates[0].unresolved_assumptions == (
        UNRESOLVED_ASSUMPTION_TEMPLATES[
            CandidateAssumptionKey.ASSUMP_COUNTEREVIDENCE_ONLY
        ],
    )

    admitted_chg_ord = await _admit_canonical(
        member_services=("order-service",), policy=build_change_aware_rca_policy()
    )
    ctx_11b_chg = _make_context_for_policy(
        admitted_chg_ord, evidence=(ev_chg, ev_err_ctr)
    )
    res_11b_chg = generate_candidates(admitted=admitted_chg_ord, context=ctx_11b_chg)
    _assert_result_valid_and_roundtrips(res_11b_chg, admitted_chg_ord, ctx_11b_chg)
    assert [
        (c.category, len(c.supporting_evidence), len(c.contradictory_evidence))
        for c in res_11b_chg.candidates
    ] == [("bad_deployment_config", 1, 1)]


@pytest.mark.asyncio
async def test_supporting_contradictory_attachment_dedup_and_redaction() -> None:
    """R55-04 / D55-04: F55-15 duplicate log collapse, cross-service non-attachment & redaction."""
    admitted = await _admit_canonical(member_services=("order-service",))
    sid_order = canonical_service_id("order-service")
    sid_pay = canonical_service_id("payment-service")

    # F55-15 (RCA-EVAL-ISO-21): 3 duplicate log.application_error collapse into 1 CandidateCause
    dup_logs = tuple(
        _make_evidence(
            key=f"f55-15-dup-{i}",
            service_id=sid_order,
            category="log.application_error",
            source="LOG",
            provider="opensearch_logs",
            observed_value=2.0,
            unit="count",
        )
        for i in range(3)
    )
    ev_redacted = _make_evidence(
        key="f55-15-redacted",
        service_id=sid_order,
        category="log.unclassified",
        source="LOG",
        provider="opensearch_logs",
        observed_value=None,
        unit=None,
        missing_reason=MissingReason.REDACTED,
        redacted=True,
    )
    ev_pay_ctr = _make_evidence(
        key="f55-15-pay-ctr",
        service_id=sid_pay,
        category="counter.error_rate_healthy",
        observed_value=0.001,
        unit="ratio",
    )
    ctx = _make_context_for_policy(
        admitted, evidence=dup_logs + (ev_redacted, ev_pay_ctr)
    )
    res = generate_candidates(admitted=admitted, context=ctx)
    _assert_result_valid_and_roundtrips(res, admitted, ctx)
    assert len(res.candidates) == 1
    cand = res.candidates[0]
    assert cand.service_id == sid_order
    assert cand.category == "error_rate_spike"
    assert cand.candidate_id == derive_candidate_id(sid_order, "error_rate_spike")
    assert cand.supporting_evidence == tuple(
        sorted((e.evidence_id for e in dup_logs), key=str)
    )
    assert cand.contradictory_evidence == ()
    assert ev_redacted.evidence_id not in cand.supporting_evidence
    assert ev_pay_ctr.evidence_id not in cand.contradictory_evidence
    assert cand.unresolved_assumptions == (
        UNRESOLVED_ASSUMPTION_TEMPLATES[
            CandidateAssumptionKey.ASSUMP_REDACTED_OR_UNAVAILABLE
        ],
    )


@pytest.mark.asyncio
async def test_two_tier_unknown_cause_and_anti_margin_stealing() -> None:
    """R55-05 / D55-05: F55-12, F55-13, F55-14a anti-margin, F55-14b mixed Tier 2b, Tier 2a dep."""
    admitted = await _admit_canonical(member_services=("order-service",))
    sid_order = canonical_service_id("order-service")
    sid_pay = canonical_service_id("payment-service")

    # F55-12 (RCA-DEV-12): zero observations -> topology-only member unknown_cause
    ctx_f12 = _make_context_for_policy(admitted, evidence=())
    res_f12 = generate_candidates(admitted=admitted, context=ctx_f12)
    _assert_result_valid_and_roundtrips(res_f12, admitted, ctx_f12)
    assert [
        (c.service_id, c.category, c.supporting_evidence) for c in res_f12.candidates
    ] == [(sid_order, "unknown_cause", ())]
    assert res_f12.candidates[0].unresolved_assumptions == (
        UNRESOLVED_ASSUMPTION_TEMPLATES[CandidateAssumptionKey.ASSUMP_TOPOLOGY_ONLY],
    )

    # F55-13 (RCA-EVAL-ISO-24): symptom.unclassified on order-service
    ev_unclass = _make_evidence(
        key="f55-13-unclass",
        service_id=sid_order,
        category="symptom.unclassified",
        observed_value=1.0,
        unit="count",
    )
    ctx_f13 = _make_context_for_policy(admitted, evidence=(ev_unclass,))
    res_f13 = generate_candidates(admitted=admitted, context=ctx_f13)
    _assert_result_valid_and_roundtrips(res_f13, admitted, ctx_f13)
    assert res_f13.candidates[0].category == "unknown_cause"
    assert res_f13.candidates[0].supporting_evidence == ()
    assert res_f13.candidates[0].unresolved_assumptions == (
        UNRESOLVED_ASSUMPTION_TEMPLATES[
            CandidateAssumptionKey.ASSUMP_UNCLASSIFIED_SYMPTOMS
        ],
    )

    # F55-14a: order-service cpu_saturation + payment-service symptom.unclassified -> 0 unknown_cause
    ev_cpu = _make_evidence(
        key="f55-14a-cpu", service_id=sid_order, category="metric.cpu_saturation"
    )
    ev_pay_unclass = _make_evidence(
        key="f55-14a-unclass",
        service_id=sid_pay,
        category="symptom.unclassified",
        observed_value=1.0,
        unit="count",
    )
    ctx_f14a = _make_context_for_policy(admitted, evidence=(ev_cpu, ev_pay_unclass))
    res_f14a = generate_candidates(admitted=admitted, context=ctx_f14a)
    _assert_result_valid_and_roundtrips(res_f14a, admitted, ctx_f14a)
    assert [(c.service_id, c.category) for c in res_f14a.candidates] == [
        (sid_order, "cpu_saturation")
    ]
    pay_excl = next(e for e in res_f14a.ledger.excluded if e.service_id == sid_pay)
    assert (
        pay_excl.reason
        == CandidateExclusionReason.UNCLASSIFIED_ONLY_DEFERRED_TO_SPECIFIC_CAUSES
    )

    # F55-14b: redacted log.unclassified + counter.cpu_healthy -> Tier 2b with both assumptions
    ev_red = _make_evidence(
        key="f55-14b-red",
        service_id=sid_order,
        category="log.unclassified",
        source="LOG",
        provider="opensearch_logs",
        observed_value=None,
        unit=None,
        missing_reason=MissingReason.REDACTED,
        redacted=True,
    )
    ev_ctr = _make_evidence(
        key="f55-14b-ctr",
        service_id=sid_order,
        category="counter.cpu_healthy",
        observed_value=20.0,
    )
    ctx_f14b = _make_context_for_policy(admitted, evidence=(ev_red, ev_ctr))
    res_f14b = generate_candidates(admitted=admitted, context=ctx_f14b)
    _assert_result_valid_and_roundtrips(res_f14b, admitted, ctx_f14b)
    assert res_f14b.candidates[0].category == "unknown_cause"
    assert res_f14b.candidates[0].unresolved_assumptions == tuple(
        sorted(
            (
                UNRESOLVED_ASSUMPTION_TEMPLATES[
                    CandidateAssumptionKey.ASSUMP_COUNTEREVIDENCE_ONLY
                ],
                UNRESOLVED_ASSUMPTION_TEMPLATES[
                    CandidateAssumptionKey.ASSUMP_REDACTED_OR_UNAVAILABLE
                ],
            )
        )
    )

    # Tier 2a DEPENDENCY unclassified symptom (0 specific causes)
    ctx_dep_unclass = _make_context_for_policy(admitted, evidence=(ev_pay_unclass,))
    res_dep_unclass = generate_candidates(admitted=admitted, context=ctx_dep_unclass)
    _assert_result_valid_and_roundtrips(res_dep_unclass, admitted, ctx_dep_unclass)
    assert [
        (c.service_id, c.category, c.origin) for c in res_dep_unclass.candidates
    ] == [(sid_pay, "unknown_cause", "DEPENDENCY")]


@pytest.mark.asyncio
async def test_acyclic_downstream_paths_cycles_and_multi_edges() -> None:
    """R55-06 / D55-06: F55-03 (4 paths), F55-04 & F55-05 (cyclic) & multi-edges."""
    sid_order = canonical_service_id("order-service")
    sid_pay = canonical_service_id("payment-service")
    sid_db = canonical_service_id("database")

    # F55-03 (RCA-EVAL-ISO-09): members [api-gateway, order-service] -> 4 paths to database
    admitted_f03 = await _admit_canonical(
        member_services=("api-gateway", "order-service")
    )
    ev_db = _make_evidence(
        key="f55-03-db",
        service_id=sid_db,
        category="metric.connection_pool_saturation",
        unit="count",
    )
    ctx_f03 = _make_context_for_policy(admitted_f03, evidence=(ev_db,))
    res_f03 = generate_candidates(admitted=admitted_f03, context=ctx_f03)
    _assert_result_valid_and_roundtrips(res_f03, admitted_f03, ctx_f03)
    assert len(res_f03.candidates) == 1
    assert len(res_f03.candidates[0].topology_paths) == 4
    assert res_f03.total_retained_paths == 4

    # F55-04 & F55-05: cyclic topology terminates cleanly with acyclic paths
    cyclic_snap = _load_frozen_topology("cyclic")
    admitted_cyc = await _admit_canonical(
        member_services=("order-service",), snapshot=cyclic_snap
    )
    ev_pay_lat = _make_evidence(
        key="f55-04-lat",
        service_id=sid_pay,
        category="metric.latency_degradation",
        observed_value=500.0,
        unit="ms",
    )
    ctx_f04 = _make_context_for_policy(admitted_cyc, evidence=(ev_pay_lat,))
    res_f04 = generate_candidates(admitted=admitted_cyc, context=ctx_f04)
    _assert_result_valid_and_roundtrips(res_f04, admitted_cyc, ctx_f04)
    assert [
        (c.service_id, c.category, len(c.topology_paths)) for c in res_f04.candidates
    ] == [(sid_pay, "dependency_latency", 1)]

    ev_db_net = _make_evidence(
        key="f55-05-net",
        service_id=sid_db,
        category="metric.network_unreachable",
        observed_value=0.0,
        unit="boolean_flag",
    )
    ctx_f05 = _make_context_for_policy(admitted_cyc, evidence=(ev_db_net,))
    res_f05 = generate_candidates(admitted=admitted_cyc, context=ctx_f05)
    _assert_result_valid_and_roundtrips(res_f05, admitted_cyc, ctx_f05)
    assert [
        (c.service_id, c.category, len(c.topology_paths)) for c in res_f05.candidates
    ] == [(sid_db, "dependency_failure", 2)]

    # Distinct multi-edges between same u->v produce distinct paths
    multi_snap = TopologySnapshot.create(
        version=TopologyVersion(
            topology_id=uuid5(_NS, "topo-multi"), topology_version="multi/1.0"
        ),
        nodes=[
            TopologyServiceNode(
                service_id=sid_order, name="order-service", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=sid_pay, name="payment-service", service_type=ServiceType.API
            ),
        ],
        edges=[
            DirectedTopologyEdge(
                upstream_service_id=sid_order,
                downstream_service_id=sid_pay,
                dependency_type=DependencyType.SYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=sid_order,
                downstream_service_id=sid_pay,
                dependency_type=DependencyType.ASYNC,
            ),
        ],
    )
    admitted_multi = await _admit_canonical(
        member_services=("order-service",), snapshot=multi_snap
    )
    ctx_multi = _make_context_for_policy(admitted_multi, evidence=(ev_pay_lat,))
    res_multi = generate_candidates(admitted=admitted_multi, context=ctx_multi)
    _assert_result_valid_and_roundtrips(res_multi, admitted_multi, ctx_multi)
    assert [p.edge_types for p in res_multi.candidates[0].topology_paths] == [
        (DependencyType.ASYNC,),
        (DependencyType.SYNC,),
    ]


@pytest.mark.asyncio
async def test_level_sync_bfs_caps_path_allocation_and_stale_separation() -> None:
    """R55-07 / D55-07: F55-19d (B3), F55-17 (wide-65), F55-18b/c, F55-19a/b, P1 cap, F55-20a."""
    sid_order = canonical_service_id("order-service")
    sid_notif = canonical_service_id("notification-service")
    sid_pay = canonical_service_id("payment-service")
    sid_inv = canonical_service_id("inventory-service")
    sid_db = canonical_service_id("database")

    # 1. F55-19d (B3 level-sync BFS counterexample): M->A(0001)->Z(ffff), M->B(0002)->Y(aaaa), max_cand=4
    sid_m = UUID("00000000-0000-5000-8000-000000000000")
    sid_a = UUID("00010000-0000-5000-8000-000000000001")
    sid_b = UUID("00020000-0000-5000-8000-000000000002")
    sid_y = UUID("aaaa0000-0000-5000-8000-000000000003")
    sid_z = UUID("ffff0000-0000-5000-8000-000000000004")
    snap_19d = TopologySnapshot.create(
        version=TopologyVersion(
            topology_id=uuid5(_NS, "topo-19d"), topology_version="19d/1.0"
        ),
        nodes=[
            TopologyServiceNode(
                service_id=sid_m, name="svc-m", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=sid_a, name="svc-a", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=sid_b, name="svc-b", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=sid_y, name="svc-y", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=sid_z, name="svc-z", service_type=ServiceType.API
            ),
        ],
        edges=[
            DirectedTopologyEdge(
                upstream_service_id=sid_m,
                downstream_service_id=sid_a,
                dependency_type=DependencyType.SYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=sid_m,
                downstream_service_id=sid_b,
                dependency_type=DependencyType.SYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=sid_a,
                downstream_service_id=sid_z,
                dependency_type=DependencyType.SYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=sid_b,
                downstream_service_id=sid_y,
                dependency_type=DependencyType.SYNC,
            ),
        ],
    )
    base_pol = build_baseline_rca_policy()
    pol_19d = base_pol.model_copy(
        update={
            "traversal": base_pol.traversal.model_copy(
                update={"max_hops": 2, "max_nodes_per_path": 3}
            ),
            "limits": base_pol.limits.model_copy(update={"max_candidates": 4}),
        }
    )
    admitted_19d = await _admit_canonical(
        member_services=("svc-m",), policy=pol_19d, snapshot=snap_19d
    )
    ev_y = _make_evidence(
        key="f55-19d-y",
        service_id=sid_y,
        category="metric.error_rate_spike",
        observed_value=0.3,
        unit="ratio",
    )
    ev_z = _make_evidence(
        key="f55-19d-z",
        service_id=sid_z,
        category="metric.error_rate_spike",
        observed_value=0.3,
        unit="ratio",
    )
    ctx_19d = _make_context_for_policy(admitted_19d, evidence=(ev_y, ev_z))
    res_19d = generate_candidates(admitted=admitted_19d, context=ctx_19d)
    _assert_result_valid_and_roundtrips(res_19d, admitted_19d, ctx_19d)
    assert [(c.service_id, c.category) for c in res_19d.candidates] == [
        (sid_y, "error_rate_spike")
    ]
    assert res_19d.truncation_reasons == (
        CandidateTruncationReason.REACHABLE_SERVICE_CAP,
    )
    z_excl = next(e for e in res_19d.ledger.excluded if e.service_id == sid_z)
    assert z_excl.reason == CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED

    # 2. F55-17 (RCA-EVAL-ISO-13, wide-65-node): retains 64 up to wide-svc-16, drops wide-svc-24
    wide_snap = _load_frozen_topology("wide-65-node")
    admitted_wide = await _admit_canonical(
        member_services=("order-service",),
        snapshot=wide_snap,
        blast_policy=BlastRadiusPolicy(max_hops=3, max_services=100, max_edges=500),
    )
    ev_ord_cpu = _make_evidence(
        key="f55-17-cpu", service_id=sid_order, category="metric.cpu_saturation"
    )
    ctx_wide = _make_context_for_policy(admitted_wide, evidence=(ev_ord_cpu,))
    res_wide = generate_candidates(admitted=admitted_wide, context=ctx_wide)
    _assert_result_valid_and_roundtrips(res_wide, admitted_wide, ctx_wide)
    assert res_wide.ledger.retained_reachable_service_count == 64
    assert res_wide.truncation_reasons == (
        CandidateTruncationReason.GRAPH_PATH_ENUMERATION_CAP,
        CandidateTruncationReason.REACHABLE_SERVICE_CAP,
    )
    assert res_wide.ledger.included[0].paths_truncated is True
    wide_excl_by_name = {e.service_name: e for e in res_wide.ledger.excluded}
    assert (
        wide_excl_by_name["wide-svc-24"].reason
        == CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED
    )
    assert (
        wide_excl_by_name["wide-svc-16"].reason
        == CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED
    )

    # 3. F55-18b & F55-18c (budget_tight_variant)
    budget_tight = build_ablation_rca_policies()["budget_tight_variant"]
    admitted_18b = await _admit_canonical(
        member_services=("order-service",), policy=budget_tight
    )
    ev_18b_pay = _make_evidence(
        key="f55-18b-pay",
        service_id=sid_pay,
        category="metric.latency_degradation",
        observed_value=400.0,
        unit="ms",
    )
    ev_18b_db = _make_evidence(
        key="f55-18b-db",
        service_id=sid_db,
        category="metric.connection_pool_saturation",
        unit="count",
    )
    ctx_18b = _make_context_for_policy(admitted_18b, evidence=(ev_18b_pay, ev_18b_db))
    res_18b = generate_candidates(admitted=admitted_18b, context=ctx_18b)
    _assert_result_valid_and_roundtrips(res_18b, admitted_18b, ctx_18b)
    assert [(c.service_id, c.category) for c in res_18b.candidates] == [
        (sid_pay, "dependency_latency")
    ]
    assert res_18b.truncated is False

    admitted_18c = await _admit_canonical(
        member_services=("order-service",),
        policy=budget_tight,
        snapshot=wide_snap,
        blast_policy=BlastRadiusPolicy(max_hops=3, max_services=100, max_edges=500),
    )
    ctx_18c = _make_context_for_policy(admitted_18c, evidence=(ev_ord_cpu,))
    res_18c = generate_candidates(admitted=admitted_18c, context=ctx_18c)
    _assert_result_valid_and_roundtrips(res_18c, admitted_18c, ctx_18c)
    assert res_18c.ledger.retained_reachable_service_count == 16
    assert res_18c.truncation_reasons == (
        CandidateTruncationReason.REACHABLE_SERVICE_CAP,
    )
    excl_18c = {e.service_name: e.reason for e in res_18c.ledger.excluded}
    assert (
        excl_18c["wide-svc-48"]
        == CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED
    )
    assert (
        excl_18c["wide-svc-59"]
        == CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED
    )

    # 4. F55-19a (both path caps) & F55-19b (isolated GLOBAL_PATH_CAP)
    pol_paths_2 = base_pol.model_copy(
        update={"limits": base_pol.limits.model_copy(update={"max_topology_paths": 2})}
    )
    snap_19a = TopologySnapshot.create(
        version=TopologyVersion(
            topology_id=uuid5(_NS, "topo-19a"), topology_version="19a/1.0"
        ),
        nodes=[
            TopologyServiceNode(
                service_id=sid_order, name="order-service", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=sid_notif,
                name="notification-service",
                service_type=ServiceType.WORKER,
            ),
            TopologyServiceNode(
                service_id=sid_pay, name="payment-service", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=sid_inv,
                name="inventory-service",
                service_type=ServiceType.API,
            ),
        ],
        edges=[
            DirectedTopologyEdge(
                upstream_service_id=sid_order,
                downstream_service_id=sid_notif,
                dependency_type=DependencyType.ASYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=sid_order,
                downstream_service_id=sid_pay,
                dependency_type=DependencyType.SYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=sid_order,
                downstream_service_id=sid_inv,
                dependency_type=DependencyType.SYNC,
            ),
        ],
    )
    admitted_19a = await _admit_canonical(
        member_services=("order-service",), policy=pol_paths_2, snapshot=snap_19a
    )
    ev_19a_n = _make_evidence(
        key="19a-n", service_id=sid_notif, category="metric.memory_exhaustion"
    )
    ev_19a_p = _make_evidence(
        key="19a-p",
        service_id=sid_pay,
        category="metric.error_rate_spike",
        observed_value=0.3,
        unit="ratio",
    )
    ev_19a_i = _make_evidence(
        key="19a-i",
        service_id=sid_inv,
        category="metric.error_rate_spike",
        observed_value=0.3,
        unit="ratio",
    )
    ctx_19a = _make_context_for_policy(
        admitted_19a, evidence=(ev_19a_n, ev_19a_p, ev_19a_i)
    )
    res_19a = generate_candidates(admitted=admitted_19a, context=ctx_19a)
    _assert_result_valid_and_roundtrips(res_19a, admitted_19a, ctx_19a)
    assert [(c.service_id, c.category) for c in res_19a.candidates] == [
        (sid_notif, "memory_exhaustion"),
        (sid_pay, "error_rate_spike"),
    ]
    assert res_19a.total_retained_paths == 2
    assert res_19a.truncation_reasons == (
        CandidateTruncationReason.GLOBAL_PATH_CAP,
        CandidateTruncationReason.GRAPH_PATH_ENUMERATION_CAP,
    )
    inv_excl_19a = next(e for e in res_19a.ledger.excluded if e.service_id == sid_inv)
    assert inv_excl_19a.reason == CandidateExclusionReason.PATH_CAP_EXCEEDED
    assert inv_excl_19a.category == CauseCategory.ERROR_RATE_SPIKE

    snap_19b = TopologySnapshot.create(
        version=TopologyVersion(
            topology_id=uuid5(_NS, "topo-19b"), topology_version="19b/1.0"
        ),
        nodes=[
            TopologyServiceNode(
                service_id=sid_order, name="order-service", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=sid_pay, name="payment-service", service_type=ServiceType.API
            ),
            TopologyServiceNode(
                service_id=sid_inv,
                name="inventory-service",
                service_type=ServiceType.API,
            ),
        ],
        edges=[
            DirectedTopologyEdge(
                upstream_service_id=sid_order,
                downstream_service_id=sid_pay,
                dependency_type=DependencyType.SYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=sid_order,
                downstream_service_id=sid_inv,
                dependency_type=DependencyType.SYNC,
            ),
        ],
    )
    admitted_19b = await _admit_canonical(
        member_services=("order-service",), policy=pol_paths_2, snapshot=snap_19b
    )
    ctx_19b = _make_context_for_policy(
        admitted_19b, evidence=(ev_ord_cpu, ev_19a_p, ev_19a_i)
    )
    res_19b = generate_candidates(admitted=admitted_19b, context=ctx_19b)
    _assert_result_valid_and_roundtrips(res_19b, admitted_19b, ctx_19b)
    assert [(c.service_id, c.category) for c in res_19b.candidates] == [
        (sid_pay, "error_rate_spike"),
        (sid_order, "cpu_saturation"),
    ]
    assert res_19b.truncation_reasons == (CandidateTruncationReason.GLOBAL_PATH_CAP,)
    assert res_19b.total_retained_paths == 2

    # 5. P1 member overflow (> max_candidates) uses REACHABLE_SERVICE_CAP_EXCEEDED (R1-B1)
    pol_cap_1 = base_pol.model_copy(
        update={
            "limits": base_pol.limits.model_copy(
                update={"max_candidates": 1, "top_k": 1}
            )
        }
    )
    admitted_p1 = await _admit_canonical(
        member_services=("api-gateway", "order-service"), policy=pol_cap_1
    )
    ctx_p1 = _make_context_for_policy(admitted_p1, evidence=())
    res_p1 = generate_candidates(admitted=admitted_p1, context=ctx_p1)
    _assert_result_valid_and_roundtrips(res_p1, admitted_p1, ctx_p1)
    p1_excl = next(e for e in res_p1.ledger.excluded if e.priority == 1)
    assert p1_excl.service_id == sid_order
    assert p1_excl.category is None
    assert p1_excl.reason == CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED

    # 6. F55-20a (RCA-EVAL-ISO-16): stale topology keeps topology_available=False and truncated=False
    admitted_stale = await _admit_canonical(
        member_services=("order-service",),
        topology_captured_at=_EPOCH - timedelta(seconds=4265),
    )
    ctx_stale = _make_context_for_policy(admitted_stale, evidence=(ev_18b_pay,))
    res_stale = generate_candidates(admitted=admitted_stale, context=ctx_stale)
    _assert_result_valid_and_roundtrips(res_stale, admitted_stale, ctx_stale)
    assert res_stale.topology_available is False
    assert res_stale.truncated is False
    assert res_stale.ledger.ledger_complete is True
    assert res_stale.candidates[0].unresolved_assumptions == tuple(
        sorted(
            (
                UNRESOLVED_ASSUMPTION_TEMPLATES[
                    CandidateAssumptionKey.ASSUMP_NONMEMBER_DEPENDENCY
                ],
                UNRESOLVED_ASSUMPTION_TEMPLATES[
                    CandidateAssumptionKey.ASSUMP_TOPOLOGY_STALE
                ],
            )
        )
    )


@pytest.mark.asyncio
async def test_canonical_ordering_topk_preservation_and_permutation_invariance() -> (
    None
):
    """R55-08 / D55-08: F55-08, F55-09, F55-16 (> top_k=3), F55-20d permutation invariance & member cap priority."""
    sid_gw = canonical_service_id("api-gateway")
    sid_order = canonical_service_id("order-service")
    sid_notif = canonical_service_id("notification-service")
    sid_pay = canonical_service_id("payment-service")
    sid_inv = canonical_service_id("inventory-service")
    sid_db = canonical_service_id("database")

    # F55-08 (RCA-DEV-11): equal-distance siblings in canonical UUID order
    admitted = await _admit_canonical(member_services=("order-service",))
    ev_p = _make_evidence(
        key="f08-p",
        service_id=sid_pay,
        category="metric.error_rate_spike",
        observed_value=0.3,
        unit="ratio",
    )
    ev_i = _make_evidence(
        key="f08-i",
        service_id=sid_inv,
        category="metric.error_rate_spike",
        observed_value=0.3,
        unit="ratio",
    )
    ctx_f08 = _make_context_for_policy(admitted, evidence=(ev_i, ev_p))
    res_f08 = generate_candidates(admitted=admitted, context=ctx_f08)
    _assert_result_valid_and_roundtrips(res_f08, admitted, ctx_f08)
    assert [(c.service_id, c.category) for c in res_f08.candidates] == [
        (sid_pay, "error_rate_spike"),
        (sid_inv, "error_rate_spike"),
    ]

    # F55-09 (RCA-CAL-12): simultaneous multi-fault on incomparable members
    admitted_f09 = await _admit_canonical(
        member_services=("notification-service", "payment-service")
    )
    ev_n_mem = _make_evidence(
        key="f09-n", service_id=sid_notif, category="metric.memory_exhaustion"
    )
    ev_p_cpu = _make_evidence(
        key="f09-p", service_id=sid_pay, category="metric.cpu_saturation"
    )
    ctx_f09 = _make_context_for_policy(admitted_f09, evidence=(ev_p_cpu, ev_n_mem))
    res_f09 = generate_candidates(admitted=admitted_f09, context=ctx_f09)
    _assert_result_valid_and_roundtrips(res_f09, admitted_f09, ctx_f09)
    assert [(c.service_id, c.category) for c in res_f09.candidates] == [
        (sid_notif, "memory_exhaustion"),
        (sid_pay, "cpu_saturation"),
    ]

    # F55-16: 5 distinct candidates across all 5 reachable canonical services (> top_k=3)
    ev_16 = (
        _make_evidence(
            key="f16-n", service_id=sid_notif, category="metric.memory_exhaustion"
        ),
        _make_evidence(
            key="f16-p",
            service_id=sid_pay,
            category="metric.latency_degradation",
            observed_value=400.0,
            unit="ms",
        ),
        _make_evidence(
            key="f16-i",
            service_id=sid_inv,
            category="metric.error_rate_spike",
            observed_value=0.3,
            unit="ratio",
        ),
        _make_evidence(
            key="f16-d",
            service_id=sid_db,
            category="metric.connection_pool_saturation",
            unit="count",
        ),
        _make_evidence(
            key="f16-o", service_id=sid_order, category="metric.cpu_saturation"
        ),
    )
    ctx_f16 = _make_context_for_policy(admitted, evidence=ev_16)
    res_f16 = generate_candidates(admitted=admitted, context=ctx_f16)
    _assert_result_valid_and_roundtrips(res_f16, admitted, ctx_f16)
    assert len(res_f16.candidates) == 5
    assert res_f16.truncated is False
    assert [(c.service_id, c.category) for c in res_f16.candidates] == [
        (sid_notif, "memory_exhaustion"),
        (sid_pay, "dependency_latency"),
        (sid_inv, "error_rate_spike"),
        (sid_db, "connection_exhaustion"),
        (sid_order, "cpu_saturation"),
    ]

    # Candidate cap protects high-UUID MEMBER (order-service = fdface04-...) over depth-2 DB
    base_pol = build_baseline_rca_policy()
    pol_cap_5_with_6_cands = base_pol.model_copy(
        update={"limits": base_pol.limits.model_copy(update={"max_candidates": 5})}
    )
    admitted_cap5 = await _admit_canonical(
        member_services=("order-service",), policy=pol_cap_5_with_6_cands
    )
    ev_db_extra = _make_evidence(
        key="f16-d-cpu", service_id=sid_db, category="metric.cpu_saturation"
    )
    ctx_cap5 = _make_context_for_policy(admitted_cap5, evidence=ev_16 + (ev_db_extra,))
    res_cap5 = generate_candidates(admitted=admitted_cap5, context=ctx_cap5)
    _assert_result_valid_and_roundtrips(res_cap5, admitted_cap5, ctx_cap5)
    assert len(res_cap5.candidates) == 5
    assert (sid_order, "cpu_saturation") in {
        (c.service_id, c.category) for c in res_cap5.candidates
    }
    assert res_cap5.truncation_reasons == (CandidateTruncationReason.CANDIDATE_CAP,)
    dropped_cand = next(
        e
        for e in res_cap5.ledger.excluded
        if e.reason == CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED
    )
    assert dropped_cand.service_id == sid_db
    assert dropped_cand.category == CauseCategory.CPU_SATURATION

    # F55-20d: arbitrary permutations of nodes/edges/members/evidence produce byte-identical output
    topo = build_canonical_topology()
    rev_snap = TopologySnapshot.create(
        version=TopologyVersion(
            topology_id=topo.topology_id, topology_version=CANONICAL_TOPOLOGY_VERSION
        ),
        nodes=[
            TopologyServiceNode(
                service_id=s.service_id, name=s.name, service_type=s.service_type
            )
            for s in reversed(topo.services)
        ],
        edges=[
            DirectedTopologyEdge(
                upstream_service_id=e.upstream_service_id,
                downstream_service_id=e.downstream_service_id,
                dependency_type=e.dependency_type,
            )
            for e in reversed(topo.dependencies)
        ],
    )
    admitted_a = await _admit_canonical(
        member_services=("api-gateway", "order-service")
    )
    admitted_b = await _admit_canonical(
        member_services=("order-service", "api-gateway"), snapshot=rev_snap
    )
    ev_gw = _make_evidence(
        key="perm-gw",
        service_id=sid_gw,
        category="metric.latency_degradation",
        observed_value=300.0,
        unit="ms",
    )
    ev_ord = _make_evidence(
        key="perm-ord", service_id=sid_order, category="metric.cpu_saturation"
    )
    res_a = generate_candidates(
        admitted=admitted_a,
        context=_make_context_for_policy(admitted_a, evidence=(ev_gw, ev_ord)),
    )
    res_b = generate_candidates(
        admitted=admitted_b,
        context=_make_context_for_policy(admitted_b, evidence=(ev_ord, ev_gw)),
    )
    assert res_a.candidates == res_b.candidates
    assert res_a.ledger == res_b.ledger
    assert (
        serialize_candidate_generation_result(res_a) != b""
        and res_a.candidates == res_b.candidates
    )
    # Same admitted + reversed evidence order yields byte-identical bytes & fingerprint
    res_a2 = generate_candidates(
        admitted=admitted_a,
        context=_make_context_for_policy(admitted_a, evidence=(ev_ord, ev_gw)),
    )
    assert serialize_candidate_generation_result(
        res_a
    ) == serialize_candidate_generation_result(res_a2)
    assert res_a.generation_fingerprint == res_a2.generation_fingerprint


@pytest.mark.asyncio
async def test_immutable_bounded_ledger_precedence_and_halted_frontier() -> None:
    """R55-09 / D55-09: F55-19c (200-node fan-out), mixed-evidence precedence & dense clique cap."""
    sid_root = canonical_service_id("order-service")
    fixture_ns = uuid5(NAMESPACE_DNS, "aegisops.rca.evaluation-fixture/v1")

    # 1. F55-19c: exact 200-node 1-hop fan-out
    leaf_nodes = [
        TopologyServiceNode(
            service_id=uuid5(fixture_ns, f"f55-19c:service:fan-svc-{i:03d}"),
            name=f"fan-svc-{i:03d}",
            service_type=ServiceType.WORKER,
        )
        for i in range(1, 200)
    ]
    fan_snap = TopologySnapshot.create(
        version=TopologyVersion(
            topology_id=uuid5(_NS, "topo-fan200"), topology_version="fan200/1.0"
        ),
        nodes=[
            TopologyServiceNode(
                service_id=sid_root, name="order-service", service_type=ServiceType.API
            )
        ]
        + leaf_nodes,
        edges=[
            DirectedTopologyEdge(
                upstream_service_id=sid_root,
                downstream_service_id=leaf.service_id,
                dependency_type=DependencyType.SYNC,
            )
            for leaf in leaf_nodes
        ],
    )
    admitted_fan = await _admit_canonical(
        member_services=("order-service",),
        snapshot=fan_snap,
        blast_policy=BlastRadiusPolicy(max_hops=3, max_services=256, max_edges=512),
    )
    ev_root = _make_evidence(
        key="f55-19c-root", service_id=sid_root, category="metric.cpu_saturation"
    )
    ctx_fan = _make_context_for_policy(admitted_fan, evidence=(ev_root,))
    res_fan = generate_candidates(admitted=admitted_fan, context=ctx_fan)
    _assert_result_valid_and_roundtrips(res_fan, admitted_fan, ctx_fan)

    assert len(res_fan.ledger.excluded) == 128
    assert res_fan.ledger.excluded_entries_truncated is True
    assert res_fan.ledger.excluded_entries_omitted_count == 71
    assert res_fan.ledger.retained_reachable_service_count == 64
    assert res_fan.ledger.excluded_counts_by_reason == (
        ExclusionReasonCount(
            reason=CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED, count=63
        ),
        ExclusionReasonCount(
            reason=CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED, count=136
        ),
    )
    assert res_fan.ledger.unexplored_frontier_present is True
    assert res_fan.ledger.ledger_complete is False
    assert res_fan.truncation_reasons == (
        CandidateTruncationReason.REACHABLE_SERVICE_CAP,
    )
    assert all(
        e.reason != CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS
        for e in res_fan.ledger.excluded
    )
    fan_excl_map = {e.service_name: e.reason for e in res_fan.ledger.excluded}
    assert (
        fan_excl_map["fan-svc-039"]
        == CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED
    )
    assert (
        fan_excl_map["fan-svc-110"]
        == CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED
    )

    # 2. Dense 20-node clique terminates cleanly in O(max_topology_paths) work
    clique_nodes = [
        TopologyServiceNode(
            service_id=uuid5(_NS, f"clique-{i:02d}"),
            name=f"clique-{i:02d}",
            service_type=ServiceType.API,
        )
        for i in range(20)
    ]
    clique_edges = [
        DirectedTopologyEdge(
            upstream_service_id=u.service_id,
            downstream_service_id=v.service_id,
            dependency_type=DependencyType.SYNC,
        )
        for u in clique_nodes
        for v in clique_nodes
        if u.service_id != v.service_id
    ]
    clique_snap = TopologySnapshot.create(
        version=TopologyVersion(
            topology_id=uuid5(_NS, "topo-clique"), topology_version="clique/1.0"
        ),
        nodes=clique_nodes,
        edges=clique_edges,
    )
    admitted_clique = await _admit_canonical(
        member_services=("clique-00",),
        snapshot=clique_snap,
        blast_policy=BlastRadiusPolicy(max_hops=3, max_services=64, max_edges=512),
    )
    ctx_clique = _make_context_for_policy(admitted_clique, evidence=())
    res_clique = generate_candidates(admitted=admitted_clique, context=ctx_clique)
    _assert_result_valid_and_roundtrips(res_clique, admitted_clique, ctx_clique)
    assert (
        CandidateTruncationReason.GRAPH_PATH_ENUMERATION_CAP
        in res_clique.truncation_reasons
    )
    assert res_clique.total_retained_paths <= 128
    assert res_clique.ledger.included[0].paths_truncated is True


@pytest.mark.asyncio
async def test_normative_assumptions_serialization_roundtrip_and_fingerprint() -> None:
    """R55-10 / D55-10: F55-20e positive ASSUMP_PARTIAL_PROVIDER_COVERAGE & all 8/8 keys."""
    admitted = await _admit_canonical(member_services=("order-service",))
    sid_order = canonical_service_id("order-service")

    # F55-20e (RCA-EVAL-ISO-15): vm unavailable, topology/logs available -> PARTIAL_PROVIDER + TOPOLOGY_ONLY
    ctx_20e = _make_context_for_policy(admitted, evidence=(), vm_available=False)
    res_20e = generate_candidates(admitted=admitted, context=ctx_20e)
    _assert_result_valid_and_roundtrips(res_20e, admitted, ctx_20e)
    assert res_20e.topology_available is True
    assert res_20e.truncated is False
    assert [(c.service_id, c.category) for c in res_20e.candidates] == [
        (sid_order, "unknown_cause")
    ]
    assert res_20e.candidates[0].unresolved_assumptions == tuple(
        sorted(
            (
                UNRESOLVED_ASSUMPTION_TEMPLATES[
                    CandidateAssumptionKey.ASSUMP_PARTIAL_PROVIDER_COVERAGE
                ],
                UNRESOLVED_ASSUMPTION_TEMPLATES[
                    CandidateAssumptionKey.ASSUMP_TOPOLOGY_ONLY
                ],
            )
        )
    )


def test_pure_domain_ast_boundary_and_truth_invariance() -> None:
    """R55-11 / D55-11: Strict pure-domain AST audit (zero forbidden I/O, clock, RNG, scoring, truth)."""
    source_path = _REPO_ROOT / "backend/app/rca/candidates.py"
    tree = ast.parse(source_path.read_text(encoding="utf-8"))

    imported_modules: set[str] = set()
    imported_names: set[str] = set()
    defined_functions: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported_modules.add(node.module)
            for alias in node.names:
                imported_names.add(alias.name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defined_functions.add(node.name)

    forbidden_module_prefixes = (
        "httpx",
        "sqlalchemy",
        "neo4j",
        "aiokafka",
        "random",
        "time",
        "datetime",
        "app.rca.fixtures",
        "app.simulator.scenarios",
        "app.simulator.runtime",
        "app.correlation.topology_canonical",
    )
    for mod in imported_modules:
        for prefix in forbidden_module_prefixes:
            assert not (
                mod == prefix or mod.startswith(f"{prefix}.")
            ), f"Forbidden import in candidates.py: {mod}"

    forbidden_symbols = {
        "build_neighborhood",
        "find_snapshot_paths",
        "canonical_service_id",
        "RCATruthSidecar",
        "INITIAL_SCENARIOS",
        "ScenarioRunResult",
        "AnalysisStatus",
        "DispositionReason",
        "ScoreComponents",
        "RCAHypothesis",
        "RCAAnalysis",
        "uuid4",
    }
    assert not (imported_names & forbidden_symbols)

    # Confirm T1 pure entry points are exposed while keeping zero scoring/ranking/LLM symbols.
    assert "generate_candidates" in defined_functions
    assert "generate_candidates_from_assembly" in defined_functions
    assert MAX_DISPOSITION_INCLUDED_ENTRIES == 64
    assert MAX_DISPOSITION_EXCLUDED_ENTRIES == 128
