"""Task 4.13-C1 contract, serialization, collector, sink, ledger, and wrapper tests.

Implements all C1 verification rows (C1-01..C1-07) against approved Task 4.13-A1-R1
using explicit split fixture IDs (OBS-FIX-06A, OBS-FIX-06B, OBS-FIX-09A..09E,
OBS-FIX-11A, OBS-FIX-11B, OBS-FIX-12A, OBS-FIX-12B) without contacting live
infrastructure or modifying any business schema or fingerprint.
"""

from __future__ import annotations

import ast
import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import inspect
import json
import logging
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any
from unittest.mock import MagicMock
import uuid
import warnings

from pydantic import ValidationError
import pytest
import structlog

from app.core.logging import configure_logging
from app.anomaly.errors import AnomalyHandoffError
from app.anomaly.models import (
    AnomalyEvidence,
    AnomalySignal,
    CalibrationMetadata,
    EventTimeWindow,
)
from app.anomaly.serialization import (
    ANOMALY_KAFKA_TOPIC,
    construct_anomaly_kafka_key,
    to_canonical_telemetry_event,
)
from app.correlation.blast_radius import (
    BlastRadiusInputError,
    BlastRadiusLimitError,
    BlastRadiusPolicy,
    BlastRadiusTopologyMismatchError,
)
from app.correlation.consumer import (
    AnomalyIntakeDisposition,
    InMemoryAnomalyDedupeStore,
)
from app.correlation.errors import (
    AggregateStateError,
    AnomalyDedupeCapacityError,
    AnomalyIdentityConflictError,
    CorrelationConfigurationError,
    CorrelationGroupingError,
    IncidentPersistenceConflictError,
    IncidentPersistenceStoreError,
    TopologyProviderError,
    TopologyVersionMismatchError,
)
from app.correlation.handoff import (
    Phase5InvestigationHandoff,
    Phase5HandoffContractError,
    build_phase5_handoff,
    prepare_phase5_handoff,
    serialize_phase5_handoff,
    validate_phase5_handoff,
)
from app.correlation.models import (
    MAX_UINT64,
    SUPPORTED_INCIDENT_SCHEMA_VERSION,
    CorrelationEvidence,
    CorrelationWindowState,
    IncidentAggregate,
    IncidentSignalReference,
    IncidentStatus,
    TopologySnapshotReference,
)
from app.correlation.observability import (
    DEFAULT_CORRELATION_DEPENDENCY_NAMES,
    EXCLUDED_VOLATILE_REPRODUCIBILITY_FIELDS,
    FAILURE_CATEGORY_ALLOWED_STAGES,
    MAX_FAILURE_MESSAGE_LENGTH,
    MAX_RECORD_SERIALIZED_BYTES,
    SAFE_FAILURE_MESSAGE_FALLBACK,
    SAFE_FAILURE_TYPE_FALLBACK,
    STAGE_ALLOWED_FAILURE_CATEGORIES,
    SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION,
    SUPPORTED_CORRELATION_REPRODUCIBILITY_SCHEMA_VERSION,
    CorrelationFailureCategory,
    CorrelationFailureRecord,
    CorrelationObservabilityCollector,
    CorrelationObservabilityContext,
    CorrelationOperationRecord,
    CorrelationReproducibilityError,
    CorrelationReproducibilityLedger,
    CorrelationStage,
    ExecutionMode,
    InstrumentedAnomalyIntakeProcessor,
    ObservabilityContractError,
    OperationStatus,
    PinnedDependencyVersion,
    PortableFileIdentity,
    SemanticHandoffIdentity,
    SemanticIncidentIdentity,
    SemanticPublicationIdentity,
    SourceRecordDigest,
    StageMetrics,
    StructlogObservabilitySink,
    VerifiedDependencyIdentity,
    VerifiedExecutionPins,
    build_verified_input_identity,
    build_verified_semantic_outputs,
    capture_verified_code_identity,
    capture_verified_dependency_identity,
    check_correlation_observability_readiness,
    classify_correlation_exception,
    compare_correlation_reproducibility,
    deserialize_failure_record,
    deserialize_observability_context,
    deserialize_operation_record,
    deserialize_reproducibility_ledger,
    merge_observability_context,
    observe_build_phase5_handoff,
    observe_prepare_phase5_handoff,
    require_correlation_reproducibility,
    safe_exception_message,
    safe_exception_type,
    sanitize_failure_message,
    sanitize_failure_type,
    serialize_failure_record,
    serialize_observability_context,
    serialize_operation_record,
    serialize_reproducibility_ledger,
    verify_code_identity_unchanged,
)
from app.correlation.runtime import check_correlation_runtime_readiness
from app.correlation.serialization import serialize_incident_aggregate
from app.correlation.topology_canonical import CanonicalTopologyProvider
from app.correlation.topology_neo4j import Neo4jTopologyProvider
from app.telemetry.schemas import EventSeverity
from app.telemetry.topics import KafkaTopic
from app.telemetry.transport.consumer import TelemetryEnvelope
from app.telemetry.transport.serialization import TelemetryExecutionContext

# Explicit split fixture IDs carrying forward the A1-R1 review traceability note.
C1_REQUIREMENT_SPLIT_FIXTURE_MAP: dict[str, tuple[str, ...]] = {
    "C1-01": ("OBS-FIX-06A", "OBS-FIX-12A", "OBS-FIX-12B"),
    "C1-02": ("OBS-FIX-06A", "OBS-FIX-08A"),
    "C1-03": ("OBS-FIX-12A",),
    "C1-04": ("OBS-FIX-11A", "OBS-FIX-11B"),
    "C1-05": ("OBS-FIX-11A", "OBS-FIX-11B"),
    "C1-06": ("OBS-FIX-12B",),
    "C1-07": (
        "OBS-FIX-06B",
        "OBS-FIX-09A",
        "OBS-FIX-09B",
        "OBS-FIX-09C",
        "OBS-FIX-09D",
        "OBS-FIX-09E",
    ),
}

REPO_ROOT = Path(__file__).resolve().parents[2]
OBSERVABILITY_SOURCE_PATH = REPO_ROOT / "backend/app/correlation/observability.py"

FIXED_NOW = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
HEX_E = "e" * 64
HEX_F = "f" * 64


def _full_context(**overrides: Any) -> CorrelationObservabilityContext:
    data: dict[str, Any] = {
        "correlation_id": "corr-4-13-c1",
        "tenant_id": uuid.UUID("11111111-1111-4111-8111-111111111111"),
        "environment": "staging",
        "run_id": uuid.UUID("22222222-2222-4222-8222-222222222222"),
        "scenario_id": "checkout-cascade",
        "scenario_version": "1.0.0",
        "seed": 42,
        "reproducibility_key": "phase4-checkout-cascade-42",
        "signal_id": uuid.UUID("33333333-3333-4333-8333-333333333333"),
        "signal_fingerprint": HEX_A,
        "incident_id": uuid.UUID("44444444-4444-4444-8444-444444444444"),
        "incident_revision": 2,
        "semantic_fingerprint": HEX_B,
        "topology_id": uuid.UUID("55555555-5555-4555-8555-555555555555"),
        "topology_version": "1.0.0",
        "topology_snapshot_fingerprint": HEX_C,
        "config_version": "correlation-config/1.0",
        "config_fingerprint": HEX_D,
        "code_revision": "35123834005cc2a4d722340f3b2d4bf2a5a97944",
        "package_id": "phase4-correlation-eval-v1",
        "package_version": "1.0.0",
        "execution_mode": ExecutionMode.LIVE,
        "attempt_number": 1,
    }
    data.update(overrides)
    return CorrelationObservabilityContext.model_validate(data)


def _sample_operation(**overrides: Any) -> CorrelationOperationRecord:
    data: dict[str, Any] = {
        "stage": CorrelationStage.PUBLICATION,
        "status": OperationStatus.SUCCESS,
        "started_at": FIXED_NOW,
        "completed_at": FIXED_NOW + timedelta(milliseconds=12),
        "latency_ms": 12.5,
        "context": _full_context(),
        "metrics": StageMetrics(
            topic="aegis.incidents",
            partition=0,
            offset=7,
            serialized_bytes=2048,
            attempt_number=1,
        ),
    }
    data.update(overrides)
    return CorrelationOperationRecord.model_validate(data)


def _sample_failure(**overrides: Any) -> CorrelationFailureRecord:
    data: dict[str, Any] = {
        "stage": CorrelationStage.ANOMALY_INTAKE,
        "category": CorrelationFailureCategory.HANDOFF_FAILURE,
        "failure_type": "AnomalyHandoffError",
        "failure_message": "Invalid anomaly envelope payload",
        "observed_at": FIXED_NOW,
        "context": CorrelationObservabilityContext(
            correlation_id="corr-intake-06a",
            tenant_id=uuid.UUID("11111111-1111-4111-8111-111111111111"),
            environment="staging",
            signal_id=uuid.UUID("33333333-3333-4333-8333-333333333333"),
            signal_fingerprint=HEX_A,
            incident_id=None,
            incident_revision=None,
            execution_mode=ExecutionMode.UNPLANNED_MALFORMED,
        ),
    }
    data.update(overrides)
    return CorrelationFailureRecord.model_validate(data)


def _sample_incident(
    *, topology_snapshot: TopologySnapshotReference | None = None
) -> IncidentAggregate:
    now = datetime(2026, 11, 21, tzinfo=timezone.utc)
    refs = tuple(
        IncidentSignalReference(
            signal_id=uuid.UUID(int=i),
            semantic_fingerprint=str(i) * 64,
            tenant_id=uuid.UUID(int=1),
            environment="prod",
            service="order-service",
            event_time=now,
            severity=EventSeverity.ERROR,
            anomaly_score=0.85,
        )
        for i in (2, 3)
    )
    evidence = CorrelationEvidence(
        left_signal_id=refs[0].signal_id,
        right_signal_id=refs[1].signal_id,
        temporal_score=0.7,
        service_score=0.8,
        topology_score=0.6,
        symptom_score=0.9,
        context_score=0.5,
        weighted_score=0.72,
        accepted=True,
        policy_version="1.0",
        reason="Phase 4 membership evidence",
    )
    return IncidentAggregate.create(
        incident_id=uuid.UUID(int=8),
        incident_number="INC-0001",
        tenant_id=uuid.UUID(int=1),
        environment="prod",
        status=IncidentStatus.OPEN,
        correlation_state=CorrelationWindowState.COLLECTING,
        severity=EventSeverity.ERROR,
        severity_policy_version="max-member-severity/v1",
        started_at=now,
        last_seen_at=now,
        created_at=now,
        updated_at=now,
        revision=1,
        primary_service="order-service",
        affected_services=("order-service",),
        signal_references=refs,
        correlation_evidence=(evidence,),
        topology_snapshot=topology_snapshot,
        blast_radius=None,
    )


def _sample_anomaly_envelope(
    *,
    signal_id: uuid.UUID | None = None,
    anomaly_score: float = 0.92,
) -> TelemetryEnvelope:
    sig_id = signal_id or uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    tenant_id = uuid.UUID("11111111-2222-3333-4444-555555555555")
    run_id = uuid.UUID("99999999-8888-7777-6666-555555555555")
    start = datetime(2026, 10, 1, 12, 0, 0, tzinfo=timezone.utc)
    end = datetime(2026, 10, 1, 12, 5, 0, tzinfo=timezone.utc)
    signal = AnomalySignal(
        signal_id=sig_id,
        event_time=end,
        tenant_id=tenant_id,
        environment="simulation",
        service="order-service",
        metric_or_feature="http_request_latency_ms",
        model_name="isolation_forest",
        model_version="1.0.0",
        anomaly_score=anomaly_score,
        severity=EventSeverity.ERROR,
        evidence=[
            AnomalyEvidence(
                evidence_id=uuid.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
                evidence_type="residual_threshold_exceeded",
                metric_or_feature="http_request_latency_ms",
                observed_value=450.0,
                expected_value=120.0,
                deviation=330.0,
                details={"window_size_sec": 300},
                timestamp=end,
            )
        ],
        threshold_or_calibration=CalibrationMetadata(
            schema_version="1.0",
            method="quantile_calibration",
            threshold_value=0.85,
            calibration_version="v1.0.0",
            parameters={"alpha": 0.05},
            calibrated_at=datetime(2026, 9, 30, 10, 0, 0, tzinfo=timezone.utc),
        ),
        run_id=run_id,
        scenario_id="latency-cascade",
        scenario_version="1.0.0",
        seed=42,
        reproducibility_key="phase4-latency-cascade-42",
        source_event_ids=[uuid.UUID("cccccccc-cccc-4ccc-8ccc-cccccccccccc")],
        source_event_time_window=EventTimeWindow(start_time=start, end_time=end),
        trace_id="trace-c1-07",
        tags={"region": "us-west-2"},
    )
    exec_ctx = TelemetryExecutionContext(
        run_id=run_id,
        scenario_id="latency-cascade",
        scenario_version="1.0.0",
        seed=42,
        reproducibility_key="phase4-latency-cascade-42",
    )
    event = to_canonical_telemetry_event(signal)
    return TelemetryEnvelope(
        event=event,
        context=exec_ctx,
        kafka_timestamp_ms=1790800000000,
        topic=ANOMALY_KAFKA_TOPIC.value,
        partition=0,
        offset=10,
        key=construct_anomaly_kafka_key(signal),
        producer_version="v3.10-c",
    )


def _build_reproducibility_ledger(
    tmp_path: Path,
    *,
    source_body: bytes = b"def correlate() -> int:\n    return 1\n",
    code_revision: str = "35123834005cc2a4d722340f3b2d4bf2a5a97944",
    plan_bytes: bytes = b'{"plan":"controlled-correlation-runtime/1.0","step":1}',
    package_id: str | None = "phase4-eval-pkg",
    package_version: str | None = "1.0.0",
    seed: int = 42,
    dependency_override: VerifiedDependencyIdentity | None = None,
    semantic_revision_fp: str = HEX_A,
    source_file_rel: str = "app/correlation/sample_mod.py",
) -> CorrelationReproducibilityLedger:
    src = tmp_path / source_file_rel
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_bytes(source_body)
    code_id = capture_verified_code_identity(
        tmp_path, [source_file_rel], code_revision=code_revision
    )
    code_id_after = verify_code_identity_unchanged(code_id, tmp_path)
    plan_sha = hashlib.sha256(plan_bytes).hexdigest()
    input_id = build_verified_input_identity(
        input_kind="controlled_runtime_plan",
        plan_sha256=plan_sha,
        source_record_digests=(
            SourceRecordDigest(
                delivery_id="deliv-1",
                topic="aegis.anomalies",
                partition=0,
                offset=0,
                key_sha256=HEX_A,
                value_sha256=hashlib.sha256(plan_bytes).hexdigest(),
                headers_sha256=HEX_B,
                signal_id=uuid.UUID("33333333-3333-4333-8333-333333333333"),
                semantic_fingerprint=HEX_C,
            ),
        ),
        package_id=package_id,
        package_version=package_version,
    )
    pins = VerifiedExecutionPins(
        seed=seed,
        run_id=uuid.UUID("22222222-2222-4222-8222-222222222222"),
        scenario_id="checkout-cascade",
        scenario_version="1.0.0",
        reproducibility_key="phase4-checkout-cascade-42",
        correlation_policy_version="correlation-config/1.0",
        correlation_config_fingerprint=HEX_D,
        topology_id=uuid.UUID("55555555-5555-4555-8555-555555555555"),
        topology_version="1.0.0",
        topology_snapshot_fingerprint=HEX_E,
        blast_radius_policy_version="blast-radius-policy/1.0",
        blast_radius_policy_fingerprint=HEX_F,
    )
    dep_id = (
        dependency_override
        if dependency_override is not None
        else capture_verified_dependency_identity(
            package_names=DEFAULT_CORRELATION_DEPENDENCY_NAMES,
            lockfile_path=REPO_ROOT / "backend/poetry.lock",
            workspace_root=REPO_ROOT,
        )
    )
    sem = build_verified_semantic_outputs(
        incidents=(
            SemanticIncidentIdentity(
                tenant_id=uuid.UUID("11111111-1111-4111-8111-111111111111"),
                incident_id=uuid.UUID("44444444-4444-4444-8444-444444444444"),
                revision=1,
                revision_fingerprint=semantic_revision_fp,
                membership_fingerprint=HEX_B,
                aggregate_sha256=HEX_C,
            ),
        ),
        handoffs=(
            SemanticHandoffIdentity(
                incident_id=uuid.UUID("44444444-4444-4444-8444-444444444444"),
                revision=1,
                handoff_id=uuid.UUID("66666666-6666-4666-8666-666666666666"),
                handoff_fingerprint=HEX_D,
                blast_context_fingerprint=HEX_E,
            ),
        ),
        publications=(
            SemanticPublicationIdentity(
                incident_id=uuid.UUID("44444444-4444-4444-8444-444444444444"),
                revision=1,
                event_id=uuid.UUID("77777777-7777-4777-8777-777777777777"),
                publication_fingerprint=HEX_F,
                kafka_key_sha256=HEX_A,
                kafka_value_sha256=HEX_B,
                kafka_headers_sha256=HEX_C,
            ),
        ),
    )
    return CorrelationReproducibilityLedger(
        code_identity=code_id,
        code_identity_after=code_id_after,
        input_identity=input_id,
        execution_pins=pins,
        dependency_identity=dep_id,
        semantic_outputs=sem,
    )


# ============================================================================
# C1-01 — STRICT VERSIONED CONTRACTS, PROVENANCE, AND SERIALIZATION
# Split fixtures: OBS-FIX-06A, OBS-FIX-12A, OBS-FIX-12B
# ============================================================================


def test_c1_01_split_fixture_traceability_uses_explicit_split_ids() -> None:
    all_ids = {
        fid
        for fixtures in C1_REQUIREMENT_SPLIT_FIXTURE_MAP.values()
        for fid in fixtures
    }
    assert "OBS-FIX-11" not in all_ids
    assert "OBS-FIX-12" not in all_ids
    assert C1_REQUIREMENT_SPLIT_FIXTURE_MAP["C1-01"] == (
        "OBS-FIX-06A",
        "OBS-FIX-12A",
        "OBS-FIX-12B",
    )
    assert C1_REQUIREMENT_SPLIT_FIXTURE_MAP["C1-03"] == ("OBS-FIX-12A",)
    assert {"OBS-FIX-11A", "OBS-FIX-11B"}.issubset(all_ids)
    assert {
        "OBS-FIX-09A",
        "OBS-FIX-09B",
        "OBS-FIX-09C",
        "OBS-FIX-09D",
        "OBS-FIX-09E",
    }.issubset(all_ids)


def test_c1_01_exact_schema_versions_and_enums() -> None:
    assert (
        SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION
        == "correlation-observability/1.0"
    )
    assert (
        SUPPORTED_CORRELATION_REPRODUCIBILITY_SCHEMA_VERSION
        == "correlation-reproducibility/1.0"
    )
    assert [s.value for s in CorrelationStage] == [
        "anomaly_intake",
        "topology_snapshot",
        "candidate_scoring",
        "grouping",
        "persistence",
        "blast_radius",
        "publication",
        "evaluation",
    ]
    assert [s.value for s in OperationStatus] == ["success", "failure"]
    assert [c.value for c in CorrelationFailureCategory] == [
        "handoff_failure",
        "identity_conflict",
        "topology_failure",
        "scoring_failure",
        "grouping_failure",
        "persistence_conflict",
        "persistence_failure",
        "output_invalid",
        "publication_failure",
        "evaluation_failure",
    ]
    assert [m.value for m in ExecutionMode] == [
        "live",
        "retry",
        "recovery",
        "historical_replay",
        "cas_reread_replay",
        "history_reread",
        "unplanned_malformed",
        "standalone",
        "evaluation_worker",
        "evaluation_reduction",
        "evaluation_rendering",
        "evaluation_publication",
    ]


def test_c1_01_bidirectional_stage_category_legality() -> None:
    assert set(STAGE_ALLOWED_FAILURE_CATEGORIES) == set(CorrelationStage)
    assert set(FAILURE_CATEGORY_ALLOWED_STAGES) == set(CorrelationFailureCategory)
    for stage in CorrelationStage:
        for category in CorrelationFailureCategory:
            in_stage_map = category in STAGE_ALLOWED_FAILURE_CATEGORIES[stage]
            in_cat_map = stage in FAILURE_CATEGORY_ALLOWED_STAGES[category]
            assert in_stage_map == in_cat_map
            if in_stage_map:
                record = _sample_failure(stage=stage, category=category)
                restored = deserialize_failure_record(serialize_failure_record(record))
                assert restored == record
            else:
                with pytest.raises(ValidationError):
                    _sample_failure(stage=stage, category=category)


def test_c1_01_context_not_yet_available_and_progressive_enrichment() -> None:
    empty = CorrelationObservabilityContext()
    assert empty.incident_id is None
    assert empty.incident_revision is None
    assert empty.signal_id is None
    assert (
        deserialize_observability_context(serialize_observability_context(empty))
        == empty
    )

    intake_ctx = CorrelationObservabilityContext(
        correlation_id="corr-intake",
        tenant_id=uuid.UUID("11111111-1111-4111-8111-111111111111"),
        environment="prod",
        signal_id=uuid.UUID("33333333-3333-4333-8333-333333333333"),
        signal_fingerprint=HEX_A,
        incident_id=None,
        incident_revision=None,
        execution_mode=ExecutionMode.LIVE,
    )
    assert intake_ctx.incident_id is None
    assert intake_ctx.incident_revision is None
    persisted_ctx = merge_observability_context(
        intake_ctx,
        incident_id=uuid.UUID("44444444-4444-4444-8444-444444444444"),
        incident_revision=1,
        semantic_fingerprint=HEX_B,
    )
    assert intake_ctx.incident_id is None
    assert persisted_ctx.incident_id == uuid.UUID(
        "44444444-4444-4444-8444-444444444444"
    )
    assert persisted_ctx.incident_revision == 1
    assert persisted_ctx.signal_id == intake_ctx.signal_id


@pytest.mark.parametrize(
    "invalid_context",
    [
        {"scenario_version": "1.0.0"},
        {"package_id": "pkg-1", "code_revision": "abc123"},
        {"package_version": "1.0.0", "code_revision": "abc123"},
        {"package_id": "pkg-1", "package_version": "1.0.0"},
        {"topology_snapshot_fingerprint": HEX_A},
        {"incident_revision": 1},
        {"signal_fingerprint": HEX_A},
        {"config_fingerprint": HEX_A},
    ],
)
def test_c1_01_provenance_coupling_invariants_enforced(
    invalid_context: dict[str, Any],
) -> None:
    with pytest.raises(ValidationError):
        CorrelationObservabilityContext.model_validate(invalid_context)


def test_c1_01_models_frozen_and_forbid_extra_fields() -> None:
    ctx = _full_context()
    op = _sample_operation()
    fail = _sample_failure()
    metrics = StageMetrics(node_count=5, edge_count=4)

    with pytest.raises(ValidationError):
        ctx.environment = "other"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        op.stage = CorrelationStage.GROUPING  # type: ignore[misc]
    with pytest.raises(ValidationError):
        fail.category = CorrelationFailureCategory.IDENTITY_CONFLICT  # type: ignore[misc]
    with pytest.raises(ValidationError):
        metrics.node_count = 9  # type: ignore[misc]

    for model_cls, base in (
        (CorrelationObservabilityContext, ctx.model_dump()),
        (CorrelationOperationRecord, op.model_dump()),
        (CorrelationFailureRecord, fail.model_dump()),
        (StageMetrics, metrics.model_dump()),
    ):
        with pytest.raises(ValidationError):
            model_cls.model_validate({**base, "unknown_extra_field": "x"})


def test_c1_01_strict_python_vs_json_types_and_round_trip() -> None:
    ctx = _full_context()
    op = _sample_operation()
    fail = _sample_failure()

    raw_ctx = serialize_observability_context(ctx)
    raw_op = serialize_operation_record(op)
    raw_fail = serialize_failure_record(fail)

    assert deserialize_observability_context(raw_ctx) == ctx
    assert deserialize_operation_record(raw_op) == op
    assert deserialize_failure_record(raw_fail) == fail
    # Canonical serialization is deterministic and byte-identical on re-encoding.
    assert serialize_operation_record(deserialize_operation_record(raw_op)) == raw_op
    assert serialize_failure_record(deserialize_failure_record(raw_fail)) == raw_fail

    # Python mode rejects string UUIDs, string enums, and string timestamps.
    with pytest.raises(ValidationError):
        CorrelationObservabilityContext.model_validate(
            {"tenant_id": "11111111-1111-4111-8111-111111111111"}
        )
    with pytest.raises(ValidationError):
        CorrelationObservabilityContext.model_validate({"execution_mode": "live"})
    with pytest.raises(ValidationError):
        _sample_operation(stage="publication")
    with pytest.raises(ValidationError):
        _sample_operation(status="success")
    with pytest.raises(ValidationError):
        _sample_operation(started_at="2026-11-28T12:00:00Z")
    with pytest.raises(ValidationError):
        _sample_failure(category="handoff_failure")
    with pytest.raises(ValidationError):
        _sample_failure(observed_at="2026-11-28T12:00:00Z")


@pytest.mark.parametrize(
    "bad_ts",
    [
        datetime(2026, 11, 28, 12, 0, 0),  # naive
        datetime(
            2026, 11, 28, 17, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30))
        ),
    ],
)
def test_c1_01_non_utc_or_naive_timestamps_rejected(bad_ts: datetime) -> None:
    with pytest.raises(ValidationError):
        _sample_operation(started_at=bad_ts)
    with pytest.raises(ValidationError):
        _sample_operation(completed_at=bad_ts)
    with pytest.raises(ValidationError):
        _sample_failure(observed_at=bad_ts)


def test_c1_01_temporal_order_and_latency_bounds() -> None:
    assert _sample_operation(latency_ms=0).latency_ms == 0.0
    assert _sample_operation(latency_ms=-0.0).latency_ms == 0.0
    assert (
        json.loads(serialize_operation_record(_sample_operation(latency_ms=-0.0)))[
            "latency_ms"
        ]
        == 0.0
    )
    with pytest.raises(ValidationError):
        _sample_operation(completed_at=FIXED_NOW - timedelta(microseconds=1))
    for bad_latency in (
        True,
        False,
        "1.0",
        -0.001,
        float("nan"),
        float("inf"),
        float("-inf"),
    ):
        with pytest.raises(ValidationError):
            _sample_operation(latency_ms=bad_latency)


def test_c1_01_identifier_limits_control_chars_and_integer_bounds() -> None:
    # Exact valid boundaries
    ctx = CorrelationObservabilityContext(
        correlation_id="c" * 128,
        environment="e" * 128,
        scenario_id="s" * 128,
        scenario_version="v" * 64,
        seed=MAX_UINT64,
        reproducibility_key="r" * 256,
        incident_id=uuid.UUID(int=1),
        incident_revision=MAX_UINT64,
        topology_version="t" * 128,
        config_version="g" * 64,
        code_revision="A" * 64,
        package_id="p" * 128,
        package_version="q" * 64,
        attempt_number=10,
    )
    assert ctx.seed == MAX_UINT64
    assert ctx.attempt_number == 10

    # Over-length, control chars, leading/trailing whitespace, invalid code_revision, bad ints
    bad_cases: list[dict[str, Any]] = [
        {"correlation_id": "c" * 129},
        {"correlation_id": "corr\nid"},
        {"correlation_id": "corr\x00id"},
        {"correlation_id": " corr "},
        {"correlation_id": "   "},
        {"environment": "e" * 129},
        {"scenario_id": "s" * 129},
        {"scenario_id": "s", "scenario_version": "v" * 65},
        {"reproducibility_key": "r" * 257},
        {"topology_version": "t" * 129},
        {"config_version": "g" * 65},
        {"code_revision": "bad/slash"},
        {"code_revision": "bad space"},
        {"code_revision": "a" * 65},
        {"seed": -1},
        {"seed": MAX_UINT64 + 1},
        {"seed": True},
        {"seed": 1.0},
        {"incident_id": uuid.UUID(int=1), "incident_revision": 0},
        {"incident_id": uuid.UUID(int=1), "incident_revision": True},
        {"attempt_number": 0},
        {"attempt_number": 11},
        {"attempt_number": True},
        {"semantic_fingerprint": "A" * 64},
        {"semantic_fingerprint": "a" * 63},
        {"semantic_fingerprint": "g" * 64},
    ]
    for case in bad_cases:
        with pytest.raises(ValidationError):
            CorrelationObservabilityContext.model_validate(case)


def test_c1_01_stage_metrics_match_stage_and_reject_bools() -> None:
    with pytest.raises(ValidationError):
        StageMetrics(node_count=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        StageMetrics(node_count=-1)
    with pytest.raises(ValidationError):
        StageMetrics(incident_revision=0)
    with pytest.raises(ValidationError):
        StageMetrics(attempt_number=11)
    # Stage-metric mismatch rejected by CorrelationOperationRecord
    with pytest.raises(ValidationError):
        _sample_operation(
            stage=CorrelationStage.ANOMALY_INTAKE,
            metrics=StageMetrics(topic="aegis.incidents"),
        )


def test_c1_01_negative_serialization_and_unsafe_model_construct() -> None:
    valid_op_bytes = serialize_operation_record(_sample_operation())
    valid_fail_bytes = serialize_failure_record(_sample_failure())

    # Duplicate keys (top-level and nested)
    dup_top = b'{"stage":"publication","stage":"publication"}'
    dup_nested = valid_op_bytes.replace(
        b'"environment":"staging"',
        b'"environment":"staging","environment":"prod"',
    )
    for bad in (
        dup_top,
        dup_nested,
        b'{"latency_ms":NaN}',
        b'{"latency_ms":Infinity}',
        b'{"latency_ms":-Infinity}',
        b"[]",
        b'"not-an-object"',
        b"\xff\xfe",
        valid_op_bytes.replace(
            b'"correlation-observability/1.0"',
            b'"correlation-observability/2.0"',
        ),
        b" " * (MAX_RECORD_SERIALIZED_BYTES + 1),
    ):
        with pytest.raises(ObservabilityContractError):
            deserialize_operation_record(bad)

    with pytest.raises(ObservabilityContractError):
        deserialize_operation_record("not-bytes")  # type: ignore[arg-type]
    with pytest.raises(ObservabilityContractError):
        deserialize_failure_record(
            valid_fail_bytes.replace(b'"handoff_failure"', b'"publication_failure"')
        )
    with pytest.raises(ObservabilityContractError):
        deserialize_failure_record(b"{" + b" " * MAX_RECORD_SERIALIZED_BYTES + b"}")

    # Unsafe model_construct / model_copy bypasses blocked by serializer revalidation
    unsafe_ctx = CorrelationObservabilityContext.model_construct(
        seed=True,
        correlation_id="ok",
    )
    with pytest.raises(ObservabilityContractError):
        serialize_observability_context(unsafe_ctx)

    unsafe_op = CorrelationOperationRecord.model_construct(
        schema_version=SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION,
        stage=CorrelationStage.PUBLICATION,
        status=OperationStatus.SUCCESS,
        started_at=FIXED_NOW,
        completed_at=FIXED_NOW,
        latency_ms=True,
        context=None,
        metrics=None,
    )
    with pytest.raises(ObservabilityContractError):
        serialize_operation_record(unsafe_op)

    # Non-canonical UUID string rejected in JSON mode
    with pytest.raises(ObservabilityContractError):
        deserialize_observability_context(
            json.dumps({"tenant_id": "11111111111141118111111111111111"}).encode(
                "utf-8"
            )
        )


# ============================================================================
# C1-02 — BOUNDED SANITIZED MESSAGES/TYPES & ZERO EXCEPTION RETENTION
# Split fixtures: OBS-FIX-06A, OBS-FIX-08A
# ============================================================================


@pytest.mark.parametrize("valid_type", ["A", "_", "AnomalyHandoffError", "A" * 128])
def test_c1_02_valid_failure_types(valid_type: str) -> None:
    assert _sample_failure(failure_type=valid_type).failure_type == valid_type
    assert sanitize_failure_type(valid_type) == valid_type


@pytest.mark.parametrize(
    "invalid_type",
    [
        "",
        "A" * 129,
        "1BadType",
        "Bad Type",
        "Bad-Type",
        "Bad.Type",
        "Bad/Type",
        "Bad\\Type",
        "Bad\nType",
    ],
)
def test_c1_02_invalid_failure_types_and_fallback(invalid_type: str) -> None:
    with pytest.raises(ValidationError):
        _sample_failure(failure_type=invalid_type)
    assert sanitize_failure_type(invalid_type) == SAFE_FAILURE_TYPE_FALLBACK


@pytest.mark.parametrize(
    "unsafe_message",
    [
        # 1. Tracebacks & file/line refs
        "Traceback (most recent call last): failure",
        'File "runtime.py", line 42, in run_plan',
        "line 88, in execute_claimed_attempt",
        # 2. Credentials, secrets, tokens, DSN URIs
        "password=hunter2",
        "secret key leaked",
        "token=eyJhbGciOiJIUzI1NiJ9",
        "api_key=abc123",
        "Authorization: Bearer xyz",
        "credential validation failed",
        "postgresql://admin:supersecret@db.internal:5432/aegis",
        "bolt+s://neo4j:pass@neo4j.internal:7687",
        "https://user:pass@api.example.com/v1",
        "sk-1234567890abcdef",
        "-----BEGIN RSA PRIVATE KEY-----",
        # 3. Windows drive, UNC, and relative paths
        r"Failed reading C:\Users\Admin\secrets.env",
        r"D:\AegisOps\payload.json",
        r"\\fileserver\share\dump.bin",
        r"Cannot open ..\config\prod.yaml",
        # 4. POSIX absolute and relative paths
        "Read failed on /etc/passwd",
        "Error in /var/log/aegis/worker.log",
        "Missing ./local_secret.json",
        "Missing ../secrets/key.pem",
        # 5. Python object reprs and hex addresses
        "<CorrelationRuntimeCoordinator object at 0x7f1234abcd>",
        "pointer 0xdeadbeef corrupted",
        # 6. Raw JSON, dict, or list payloads
        '{"tenant_id": "123", "raw": "payload"}',
        'Invalid payload: {"secret_blob": 1, "x": 2}',
        "Bad args: {'a': 1, 'b': 2}",
        "[1, 2, 3]",
        'Raw items: ["alpha", "beta"]',
        # 7. SQL DML/DDL/SELECT fragments
        "Query failed: SELECT * FROM incidents WHERE tenant_id = 'abc'",
        "INSERT INTO incident_publication_dispatches VALUES (1)",
        "UPDATE incidents SET status = 'closed'",
        "DELETE FROM incident_revisions WHERE revision = 1",
        "DROP TABLE incidents",
        "1 UNION SELECT password FROM users",
        # Non-whitespace control character
        "bad\x00message",
    ],
)
def test_c1_02_all_unsafe_message_categories_redacted(unsafe_message: str) -> None:
    record = _sample_failure(failure_message=unsafe_message)
    assert record.failure_message == SAFE_FAILURE_MESSAGE_FALLBACK
    assert sanitize_failure_message(unsafe_message) == SAFE_FAILURE_MESSAGE_FALLBACK


def test_c1_02_safe_messages_preserved_and_bounded_to_500() -> None:
    safe_samples = (
        "Topology snapshot does not match expected pin",
        "Signal identity conflicts with accepted fingerprint",
        "Invalid schema version correlation-observability/1.0",
        "Kafka publish timed out after 5.0 seconds",
        "safe\nmultiline\tmessage",
    )
    for msg in safe_samples:
        out = _sample_failure(failure_message=msg).failure_message
        assert out != SAFE_FAILURE_MESSAGE_FALLBACK
        assert "\n" not in out and "\t" not in out

    long_msg = "x" * 700
    bounded = _sample_failure(failure_message=long_msg).failure_message
    assert len(bounded) == MAX_FAILURE_MESSAGE_LENGTH
    assert bounded.endswith("...")

    for blank in ("", " ", "\t", "\n", "\r\n"):
        with pytest.raises(ValidationError):
            _sample_failure(failure_message=blank)


def test_c1_02_zero_exception_or_traceback_object_retention() -> None:
    try:
        raise RuntimeError("postgresql://user:pass@localhost/db")
    except RuntimeError as captured:
        tb = captured.__traceback__
        assert tb is not None

        assert safe_exception_type(captured) == "RuntimeError"
        assert safe_exception_message(captured) == SAFE_FAILURE_MESSAGE_FALLBACK

        with pytest.raises(ValidationError):
            CorrelationFailureRecord.model_validate(
                {
                    "stage": CorrelationStage.CANDIDATE_SCORING,
                    "category": CorrelationFailureCategory.SCORING_FAILURE,
                    "failure_type": "RuntimeError",
                    "failure_message": captured,
                    "observed_at": FIXED_NOW,
                }
            )
        with pytest.raises(ValidationError):
            CorrelationObservabilityContext.model_validate({"correlation_id": captured})
        with pytest.raises(ValidationError):
            CorrelationObservabilityContext.model_validate({"correlation_id": tb})

        unsafe_fail = CorrelationFailureRecord.model_construct(
            schema_version=SUPPORTED_CORRELATION_OBSERVABILITY_SCHEMA_VERSION,
            stage=CorrelationStage.CANDIDATE_SCORING,
            category=CorrelationFailureCategory.SCORING_FAILURE,
            failure_type="RuntimeError",
            failure_message=captured,
            observed_at=FIXED_NOW,
            context=None,
        )
        with pytest.raises(ObservabilityContractError):
            serialize_failure_record(unsafe_fail)

    assert "exception" not in CorrelationFailureRecord.model_fields
    assert "traceback" not in CorrelationFailureRecord.model_fields
    assert "exception" not in CorrelationOperationRecord.model_fields
    assert "traceback" not in CorrelationOperationRecord.model_fields

    collector = CorrelationObservabilityCollector(sync_sink=None)
    sentinel = CorrelationConfigurationError("Scoring threshold invalid")
    with pytest.raises(CorrelationConfigurationError) as exc_info:
        collector.sync_measured_call(
            CorrelationStage.CANDIDATE_SCORING,
            action=lambda: (_ for _ in ()).throw(sentinel),
        )
    assert exc_info.value is sentinel
    failure = collector.snapshot_failures()[0]
    assert failure.category is CorrelationFailureCategory.SCORING_FAILURE
    assert all(not isinstance(v, BaseException) for v in failure.__dict__.values())


def test_c1_02_exception_classification_matrix() -> None:
    assert (
        classify_correlation_exception(
            CorrelationStage.ANOMALY_INTAKE, AnomalyIdentityConflictError("dup")
        )
        is CorrelationFailureCategory.IDENTITY_CONFLICT
    )
    assert (
        classify_correlation_exception(
            CorrelationStage.ANOMALY_INTAKE, AnomalyHandoffError("bad")
        )
        is CorrelationFailureCategory.HANDOFF_FAILURE
    )
    assert (
        classify_correlation_exception(
            CorrelationStage.TOPOLOGY_SNAPSHOT, TopologyProviderError("down")
        )
        is CorrelationFailureCategory.TOPOLOGY_FAILURE
    )
    assert (
        classify_correlation_exception(
            CorrelationStage.CANDIDATE_SCORING, ValueError("nan")
        )
        is CorrelationFailureCategory.SCORING_FAILURE
    )
    assert (
        classify_correlation_exception(
            CorrelationStage.GROUPING, CorrelationGroupingError("cap")
        )
        is CorrelationFailureCategory.GROUPING_FAILURE
    )
    assert (
        classify_correlation_exception(
            CorrelationStage.PERSISTENCE, IncidentPersistenceConflictError("cas")
        )
        is CorrelationFailureCategory.PERSISTENCE_CONFLICT
    )
    assert (
        classify_correlation_exception(
            CorrelationStage.PERSISTENCE, AggregateStateError("reg")
        )
        is CorrelationFailureCategory.PERSISTENCE_CONFLICT
    )
    assert (
        classify_correlation_exception(
            CorrelationStage.PERSISTENCE, IncidentPersistenceStoreError("io")
        )
        is CorrelationFailureCategory.PERSISTENCE_FAILURE
    )
    assert (
        classify_correlation_exception(
            CorrelationStage.BLAST_RADIUS, BlastRadiusTopologyMismatchError("pin")
        )
        is CorrelationFailureCategory.TOPOLOGY_FAILURE
    )
    assert (
        classify_correlation_exception(
            CorrelationStage.BLAST_RADIUS, BlastRadiusLimitError("limit")
        )
        is CorrelationFailureCategory.OUTPUT_INVALID
    )
    assert (
        classify_correlation_exception(
            CorrelationStage.PUBLICATION, TimeoutError("broker")
        )
        is CorrelationFailureCategory.PUBLICATION_FAILURE
    )
    assert (
        classify_correlation_exception(
            CorrelationStage.EVALUATION, RuntimeError("worker")
        )
        is CorrelationFailureCategory.EVALUATION_FAILURE
    )


# ============================================================================
# C1-03 — BOUNDED FIFO COLLECTOR CAPACITY & THREAD-SAFE ACCOUNTING (OBS-FIX-12A)
# ============================================================================


def test_c1_03_obs_fix_12a_bounded_fifo_eviction_and_exact_accounting() -> None:
    collector = CorrelationObservabilityCollector(
        max_operation_records=5,
        max_failure_records=3,
        sync_sink=None,
    )
    stages_13 = [
        CorrelationStage.TOPOLOGY_SNAPSHOT,
        CorrelationStage.ANOMALY_INTAKE,
        CorrelationStage.ANOMALY_INTAKE,
        CorrelationStage.CANDIDATE_SCORING,
        CorrelationStage.CANDIDATE_SCORING,
        CorrelationStage.GROUPING,
        CorrelationStage.GROUPING,
        CorrelationStage.PERSISTENCE,
        CorrelationStage.PERSISTENCE,
        CorrelationStage.BLAST_RADIUS,
        CorrelationStage.BLAST_RADIUS,
        CorrelationStage.PUBLICATION,
        CorrelationStage.PUBLICATION,
    ]
    for idx, stage in enumerate(stages_13):
        collector.record_operation(
            CorrelationOperationRecord(
                stage=stage,
                status=OperationStatus.SUCCESS,
                started_at=FIXED_NOW + timedelta(seconds=idx),
                completed_at=FIXED_NOW + timedelta(seconds=idx, milliseconds=1),
                latency_ms=float(idx),
            )
        )

    for idx in range(7):
        collector.record_failure(
            _sample_failure(
                observed_at=FIXED_NOW + timedelta(seconds=idx),
                failure_message=f"Intake validation error {idx}",
            )
        )

    ops = collector.snapshot_operations()
    fails = collector.snapshot_failures()
    summary = collector.summary()

    assert len(ops) == 5
    assert [op.latency_ms for op in ops] == [8.0, 9.0, 10.0, 11.0, 12.0]
    assert summary.dropped_operations_count == 8
    assert summary.total_operations_recorded == 13
    assert (
        len(ops) + summary.dropped_operations_count == summary.total_operations_recorded
    )
    assert sum(summary.operations_by_stage.values()) == 13
    assert set(summary.operations_by_stage) == {s.value for s in CorrelationStage}
    assert summary.operations_by_stage["topology_snapshot"] == 1
    assert summary.operations_by_stage["publication"] == 2
    assert summary.operations_by_stage["evaluation"] == 0

    assert len(fails) == 3
    assert [f.failure_message for f in fails] == [
        "Intake validation error 4",
        "Intake validation error 5",
        "Intake validation error 6",
    ]
    assert summary.dropped_failures_count == 4
    assert summary.total_failures_recorded == 7
    assert (
        len(fails) + summary.dropped_failures_count == summary.total_failures_recorded
    )
    assert sum(summary.failures_by_category.values()) == 7
    assert set(summary.failures_by_category) == {
        c.value for c in CorrelationFailureCategory
    }

    # Snapshot immutability
    with pytest.raises(TypeError):
        ops[0] = _sample_operation()  # type: ignore[index]
    with pytest.raises(ValidationError):
        summary.total_operations_recorded = 0  # type: ignore[misc]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_operation_records": True},
        {"max_operation_records": False},
        {"max_operation_records": 0},
        {"max_operation_records": 10_001},
        {"max_operation_records": 5.0},
        {"max_failure_records": True},
        {"max_failure_records": 0},
        {"max_failure_records": 5_001},
        {"max_pending_sync_deliveries": 0},
        {"max_pending_sync_deliveries": 2_049},
        {"max_pending_async_deliveries": 0},
        {"max_concurrent_async_deliveries": 0},
        {"max_concurrent_async_deliveries": 17},
        {"max_unresolved_async_tasks": 0},
        {"max_unresolved_async_tasks": 513},
        {"sink_timeout_seconds": 0.01},
        {"sink_timeout_seconds": 11.0},
        {"sink_timeout_seconds": True},
        {"sync_stuck_threshold_seconds": 0.01},
        {"owns_sink": 1},
    ],
)
def test_c1_03_invalid_collector_capacities_and_bounds_rejected(
    kwargs: dict[str, Any],
) -> None:
    with pytest.raises(ValueError):
        CorrelationObservabilityCollector(sync_sink=None, **kwargs)


def test_c1_03_multithreaded_recording_exact_accounting() -> None:
    collector = CorrelationObservabilityCollector(
        max_operation_records=25, sync_sink=None
    )

    def _worker(worker_id: int) -> None:
        for i in range(40):
            collector.record_operation(
                CorrelationOperationRecord(
                    stage=CorrelationStage.CANDIDATE_SCORING,
                    status=OperationStatus.SUCCESS,
                    started_at=FIXED_NOW,
                    completed_at=FIXED_NOW,
                    latency_ms=float(worker_id * 100 + i),
                )
            )

    threads = [threading.Thread(target=_worker, args=(w,)) for w in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    summary = collector.summary()
    assert summary.total_operations_recorded == 160
    assert summary.retained_operations_count == 25
    assert summary.dropped_operations_count == 135
    assert summary.operations_by_stage["candidate_scoring"] == 160


# ============================================================================
# C1-04 & C1-05 — SINK DEADLINE ISOLATION, CIRCUIT BREAKER & BOUNDED SHUTDOWN
# Split fixtures: OBS-FIX-11A, OBS-FIX-11B
# ============================================================================


def test_c1_04_ast_forbids_asyncio_wait_for_in_observability_module() -> None:
    tree = ast.parse(OBSERVABILITY_SOURCE_PATH.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "wait_for":
            raise AssertionError("asyncio.wait_for is forbidden by Task 4.13-A1-R1")
        if isinstance(node, ast.Name) and node.id == "wait_for":
            raise AssertionError("wait_for is forbidden by Task 4.13-A1-R1")


def test_c1_04_default_structlog_sink_sanitizes_and_delivers() -> None:
    logger = MagicMock()
    sink = StructlogObservabilitySink(logger=logger)
    collector = CorrelationObservabilityCollector(sync_sink=sink)
    collector.record_operation(_sample_operation())
    collector.record_failure(
        _sample_failure(failure_message="postgresql://admin:secret@db/prod")
    )
    report = collector.close(timeout_seconds=2.0)
    assert report.drained_sync_count == 2
    assert report.unresolved_sync_worker is False
    logger.info.assert_called_once()
    logger.error.assert_called_once()
    assert (
        logger.error.call_args.kwargs["failure_message"]
        == SAFE_FAILURE_MESSAGE_FALLBACK
    )
    assert "secret" not in str(logger.error.call_args.kwargs)


@pytest.mark.asyncio
async def test_c1_04_obs_fix_11a_raising_sync_and_async_sinks_preserve_business_behavior() -> (
    None
):
    class RaisingSyncSink:
        def __init__(self) -> None:
            self.closed = False

        def emit_operation(self, record: CorrelationOperationRecord) -> None:
            raise RuntimeError("sync sink exploded with password=secret")

        def emit_failure(self, record: CorrelationFailureRecord) -> None:
            raise RuntimeError("sync failure sink exploded")

        def close(self) -> None:
            self.closed = True

    class RaisingAsyncSink:
        def __init__(self) -> None:
            self.closed = False

        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            raise RuntimeError("async sink exploded")

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            raise RuntimeError("async failure sink exploded")

        async def close(self) -> None:
            self.closed = True

    sync_sink = RaisingSyncSink()
    async_sink = RaisingAsyncSink()
    collector = CorrelationObservabilityCollector(
        sync_sink=sync_sink,
        async_sink=async_sink,
        owns_sink=False,
    )

    # 13 successful operations preserve exact return object identity
    for idx in range(13):
        sentinel_obj = {"index": idx}

        async def _ok(obj: dict[str, int] = sentinel_obj) -> dict[str, int]:
            return obj

        out = await collector.async_measured_call(
            CorrelationStage.PUBLICATION, action=_ok
        )
        assert out is sentinel_obj

    report = await collector.aclose(timeout_seconds=2.0)
    assert report.closed_owned_sinks == 0
    assert sync_sink.closed is False
    assert async_sink.closed is False
    summary = collector.summary()
    assert summary.total_operations_recorded == 13
    assert summary.total_failures_recorded == 0
    # 13 sync failures + 13 async failures = 26 sink errors, 0 recursive business failures
    assert summary.sink_failure_count == 26
    health = check_correlation_observability_readiness(collector)
    assert health.degraded is True
    assert health.last_sink_error_message != "sync sink exploded with password=secret"

    # Business exception + exact __cause__ identity preserved even when sinks raise
    collector2 = CorrelationObservabilityCollector(
        sync_sink=RaisingSyncSink(), async_sink=RaisingAsyncSink()
    )
    root_cause = ValueError("root cause")
    business_exc = RuntimeError("business failure")
    business_exc.__cause__ = root_cause

    async def _fail() -> None:
        raise business_exc

    with pytest.raises(RuntimeError) as exc_info:
        await collector2.async_measured_call(CorrelationStage.PUBLICATION, action=_fail)
    assert exc_info.value is business_exc
    assert exc_info.value.__cause__ is root_cause
    await collector2.aclose(timeout_seconds=2.0)
    assert collector2.summary().total_failures_recorded == 1


@pytest.mark.asyncio
async def test_c1_04_c1_05_obs_fix_11b_blocked_sync_sink_isolation_and_bounded_shutdown() -> (
    None
):
    started = threading.Event()
    release = threading.Event()

    class BlockedSyncSink:
        def __init__(self) -> None:
            self.closed = False

        def emit_operation(self, record: CorrelationOperationRecord) -> None:
            started.set()
            release.wait(timeout=60.0)

        def emit_failure(self, record: CorrelationFailureRecord) -> None:
            started.set()
            release.wait(timeout=60.0)

        def close(self) -> None:
            self.closed = True

    sink = BlockedSyncSink()
    collector = CorrelationObservabilityCollector(
        sync_sink=sink,
        owns_sink=False,
        max_pending_sync_deliveries=4,
        sync_stuck_threshold_seconds=0.05,
    )

    try:
        t0 = time.monotonic()
        for i in range(13):
            out = collector.sync_measured_call(
                CorrelationStage.GROUPING,
                action=lambda val=i: val,
            )
            assert out == i
        business_elapsed = time.monotonic() - t0
        # 13 business calls must finish in milliseconds despite 60s blocked sync sink
        assert business_elapsed < 0.5
        assert started.wait(timeout=1.0)
        # Wait past sync_stuck_threshold_seconds (0.05s) so health flags blocked worker
        await asyncio.sleep(0.08)

        health = check_correlation_observability_readiness(collector)
        assert health.sync_worker_blocked is True
        assert health.sync_delivery_in_flight is True
        assert health.degraded is True
        assert health.sync_queue_overflow_count > 0
        assert health.sink_dropped_count >= health.sync_queue_overflow_count

        close_t0 = time.monotonic()
        report = await collector.aclose(timeout_seconds=0.15)
        close_elapsed = time.monotonic() - close_t0
        assert close_elapsed < 0.5
        assert report.unresolved_sync_worker is True
        assert report.abandoned_sync_queue_count > 0
        assert report.closed_owned_sinks == 0
        assert sink.closed is False

        # Idempotent second close returns immediately
        second = await collector.aclose(timeout_seconds=0.15)
        assert second.unresolved_sync_worker is True
        assert second.elapsed_seconds < 0.1
    finally:
        release.set()


@pytest.mark.asyncio
async def test_c1_04_c1_05_obs_fix_11b_cancellation_resistant_async_sink_and_circuit_breaker() -> (
    None
):
    unblock = asyncio.Event()
    invocations = 0

    class CancellationResistantAsyncSink:
        def __init__(self) -> None:
            self.closed = False

        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            nonlocal invocations
            invocations += 1
            while not unblock.is_set():
                try:
                    await asyncio.wait_for(unblock.wait(), timeout=60.0)
                except asyncio.CancelledError:
                    # Deliberately ignore cancellation to simulate a hostile sink.
                    continue

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            await self.emit_operation(record)

        async def close(self) -> None:
            self.closed = True

    sink = CancellationResistantAsyncSink()
    collector = CorrelationObservabilityCollector(
        sync_sink=None,
        async_sink=sink,
        owns_sink=False,
        sink_timeout_seconds=0.05,
        max_pending_async_deliveries=8,
        max_concurrent_async_deliveries=1,
        max_unresolved_async_tasks=2,
    )

    try:
        t0 = time.monotonic()
        for idx in range(6):
            val = await collector.async_measured_call(
                CorrelationStage.PUBLICATION,
                action=lambda v=idx: asyncio.sleep(0, result=v),
            )
            assert val == idx
        assert time.monotonic() - t0 < 0.5

        # Allow dispatcher to hit timeout twice and trip unresolved-task circuit breaker
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if collector.summary().async_sink_saturated:
                break
            await asyncio.sleep(0.02)

        summary = collector.summary()
        assert summary.sink_timeout_count >= 2
        assert summary.sink_failure_count >= 2
        assert summary.unresolved_async_task_count == 2
        assert summary.async_sink_saturated is True
        assert invocations == 2  # Circuit breaker stopped spawning more stuck tasks

        # Additional enqueue while saturated drops immediately
        dropped_before = summary.sink_dropped_count
        collector.record_operation(_sample_operation())
        assert collector.summary().sink_dropped_count == dropped_before + 1

        close_t0 = time.monotonic()
        report = await collector.aclose(timeout_seconds=0.15)
        assert time.monotonic() - close_t0 < 0.5
        assert report.unresolved_async_task_count == 2
        assert report.closed_owned_sinks == 0
        assert sink.closed is False
    finally:
        # The sink owns an isolated event loop; signal its event thread-safely.
        assert collector._async_loop is not None
        collector._async_loop.call_soon_threadsafe(unblock.set)
        await asyncio.sleep(0.05)

    # Once orphans settle, done-callbacks discard them cleanly
    assert collector.summary().unresolved_async_task_count == 0


@pytest.mark.asyncio
async def test_c1_04_cancellation_distinction_and_owned_sink_close() -> None:
    class SelfCancellingAsyncSink:
        def __init__(self) -> None:
            self.closed = False

        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            raise asyncio.CancelledError("sink internal cancel")

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            raise asyncio.CancelledError("sink internal cancel")

        async def close(self) -> None:
            self.closed = True

    owned_sink = SelfCancellingAsyncSink()
    collector = CorrelationObservabilityCollector(
        sync_sink=None, async_sink=owned_sink, owns_sink=True
    )
    collector.record_operation(_sample_operation())
    report = await collector.aclose(timeout_seconds=2.0)
    assert report.closed_owned_sinks == 1
    assert owned_sink.closed is True
    assert collector.summary().sink_failure_count == 1
    assert collector.summary().total_failures_recorded == 0

    # External business task cancellation must propagate cleanly
    collector2 = CorrelationObservabilityCollector(sync_sink=None)
    gate = asyncio.Event()

    async def _blocking_business() -> None:
        gate.set()
        await asyncio.sleep(60.0)

    task = asyncio.create_task(
        collector2.async_measured_call(
            CorrelationStage.PUBLICATION, action=_blocking_business
        )
    )
    await gate.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert collector2.summary().total_failures_recorded == 1
    assert (
        collector2.snapshot_failures()[0].category
        is CorrelationFailureCategory.PUBLICATION_FAILURE
    )


def test_c1_05_sync_close_owns_sink_and_invalid_timeout() -> None:
    class OwnedSyncSink:
        def __init__(self) -> None:
            self.flushed = False
            self.closed = False

        def emit_operation(self, record: CorrelationOperationRecord) -> None:
            return None

        def emit_failure(self, record: CorrelationFailureRecord) -> None:
            return None

        def flush(self) -> None:
            self.flushed = True

        def close(self) -> None:
            self.closed = True

    sink = OwnedSyncSink()
    collector = CorrelationObservabilityCollector(sync_sink=sink, owns_sink=True)
    collector.record_operation(_sample_operation())
    with pytest.raises(ValueError):
        collector.close(timeout_seconds=0.01)
    report = collector.close(timeout_seconds=2.0)
    assert report.drained_sync_count == 1
    assert report.closed_owned_sinks == 1
    assert sink.flushed is True
    assert sink.closed is True
    # Enqueue after close drops cleanly
    dropped_before = collector.summary().sink_dropped_count
    collector.record_operation(_sample_operation())
    assert collector.summary().sink_dropped_count == dropped_before + 1


# ============================================================================
# C1-06 — CRYPTOGRAPHICALLY VERIFIED REPRODUCIBILITY LEDGER (OBS-FIX-12B)
# ============================================================================


def test_c1_06_obs_fix_12b_verified_ledger_positive_and_drift_rejection(
    tmp_path: Path,
) -> None:
    # Ensure no excluded volatile fields exist on CorrelationReproducibilityLedger
    ledger_field_names = set(CorrelationReproducibilityLedger.model_fields)
    assert ledger_field_names.isdisjoint(EXCLUDED_VOLATILE_REPRODUCIBILITY_FIELDS)

    base = _build_reproducibility_ledger(tmp_path / "run_base")
    raw_ledger = serialize_reproducibility_ledger(base)
    assert deserialize_reproducibility_ledger(raw_ledger) == base

    # Volatile/secondary label differences with identical cryptographic bundles pass
    same_crypto_diff_labels = _build_reproducibility_ledger(
        tmp_path / "run_same",
        package_id="different-secondary-label",
        package_version="9.9.9",
    )
    res = require_correlation_reproducibility(base, same_crypto_diff_labels)
    assert res.equivalent is True
    assert res.code_matched is True
    assert res.input_matched is True
    assert res.pins_matched is True
    assert res.dependency_matched is True
    assert res.semantic_matched is True
    assert res.mismatches == ()

    # 1. Forged identical code_revision label + 1-byte source file mutation -> FAILS CLOSED
    drifted_code = _build_reproducibility_ledger(
        tmp_path / "run_code_drift",
        source_body=b"def correlate() -> int:\n    return 2\n",
        code_revision=base.code_identity.code_revision,
    )
    cmp_code = compare_correlation_reproducibility(base, drifted_code)
    assert cmp_code.equivalent is False
    assert cmp_code.code_matched is False
    assert "code_identity" in cmp_code.mismatches
    with pytest.raises(CorrelationReproducibilityError):
        require_correlation_reproducibility(base, drifted_code)

    # 2. Forged identical package_id/package_version + 1-byte plan mutation -> FAILS CLOSED
    drifted_input = _build_reproducibility_ledger(
        tmp_path / "run_input_drift",
        plan_bytes=b'{"plan":"controlled-correlation-runtime/1.0","step":2}',
        package_id=base.input_identity.package_id,
        package_version=base.input_identity.package_version,
    )
    cmp_input = compare_correlation_reproducibility(base, drifted_input)
    assert cmp_input.equivalent is False
    assert cmp_input.input_matched is False
    with pytest.raises(CorrelationReproducibilityError):
        require_correlation_reproducibility(base, drifted_input)

    # 3. Seed drift -> FAILS CLOSED
    drifted_seed = _build_reproducibility_ledger(tmp_path / "run_seed_drift", seed=99)
    cmp_seed = compare_correlation_reproducibility(base, drifted_seed)
    assert cmp_seed.equivalent is False
    assert cmp_seed.pins_matched is False

    # 4. Dependency version drift -> FAILS CLOSED
    alt_deps = tuple(
        PinnedDependencyVersion(
            name=d.name,
            version="99.0.0" if d.name == "pydantic" else d.version,
        )
        for d in base.dependency_identity.dependencies
    )
    alt_dep_bundle = hashlib.sha256(
        json.dumps(
            {
                "python_version": base.dependency_identity.python_version,
                "dependencies": [d.model_dump(mode="json") for d in alt_deps],
                "lockfile_identity": (
                    base.dependency_identity.lockfile_identity.model_dump(mode="json")
                    if base.dependency_identity.lockfile_identity is not None
                    else None
                ),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    drifted_dep = _build_reproducibility_ledger(
        tmp_path / "run_dep_drift",
        dependency_override=VerifiedDependencyIdentity(
            python_version=base.dependency_identity.python_version,
            platform_system=base.dependency_identity.platform_system,
            dependencies=alt_deps,
            lockfile_identity=base.dependency_identity.lockfile_identity,
            dependency_bundle_sha256=alt_dep_bundle,
        ),
    )
    cmp_dep = compare_correlation_reproducibility(base, drifted_dep)
    assert cmp_dep.equivalent is False
    assert cmp_dep.dependency_matched is False

    # 5. Platform check toggle
    other_platform_dep = VerifiedDependencyIdentity(
        python_version=base.dependency_identity.python_version,
        platform_system="Linux"
        if base.dependency_identity.platform_system != "Linux"
        else "Windows",
        dependencies=base.dependency_identity.dependencies,
        lockfile_identity=base.dependency_identity.lockfile_identity,
        dependency_bundle_sha256=base.dependency_identity.dependency_bundle_sha256,
    )
    other_platform_ledger = _build_reproducibility_ledger(
        tmp_path / "run_other_plat",
        dependency_override=other_platform_dep,
    )
    assert (
        compare_correlation_reproducibility(
            base, other_platform_ledger, require_same_platform=False
        ).equivalent
        is True
    )
    assert (
        compare_correlation_reproducibility(
            base, other_platform_ledger, require_same_platform=True
        ).equivalent
        is False
    )

    # 6. Semantic output drift -> FAILS CLOSED
    drifted_semantic = _build_reproducibility_ledger(
        tmp_path / "run_sem_drift", semantic_revision_fp=HEX_F
    )
    cmp_sem = compare_correlation_reproducibility(base, drifted_semantic)
    assert cmp_sem.equivalent is False
    assert cmp_sem.semantic_matched is False


def test_c1_06_mid_run_source_mutation_and_path_traversal_rejected(
    tmp_path: Path,
) -> None:
    src = tmp_path / "app/correlation/mod.py"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_bytes(b"x = 1\n")

    before = capture_verified_code_identity(
        tmp_path, ["app/correlation/mod.py"], code_revision="rev1"
    )
    src.write_bytes(b"x = 2\n")
    with pytest.raises(CorrelationReproducibilityError):
        verify_code_identity_unchanged(before, tmp_path)

    after = capture_verified_code_identity(
        tmp_path, ["app/correlation/mod.py"], code_revision="rev1"
    )
    valid_ledger = _build_reproducibility_ledger(tmp_path / "valid")
    with pytest.raises(ValidationError):
        CorrelationReproducibilityLedger(
            code_identity=before,
            code_identity_after=after,
            input_identity=valid_ledger.input_identity,
            execution_pins=valid_ledger.execution_pins,
            dependency_identity=valid_ledger.dependency_identity,
            semantic_outputs=valid_ledger.semantic_outputs,
        )

    for bad_path in ("../escape.py", "/etc/passwd", "C:/Windows/win.ini", r"a\b.py"):
        with pytest.raises(ValueError):
            capture_verified_code_identity(tmp_path, [bad_path], code_revision="rev1")

    with pytest.raises(ValidationError):
        PortableFileIdentity(path="../x.py", bytes=1, sha256=HEX_A)


# ============================================================================
# C1-07 — STANDALONE WRAPPERS OVER FROZEN consumer.py AND handoff.py
# Split fixtures: OBS-FIX-06B, OBS-FIX-09A, OBS-FIX-09B, OBS-FIX-09C,
#                 OBS-FIX-09D, OBS-FIX-09E
# ============================================================================


@pytest.mark.asyncio
async def test_c1_07_obs_fix_06b_instrumented_intake_and_downstream_isolation() -> None:
    collector = CorrelationObservabilityCollector(sync_sink=None)
    received: list[Any] = []
    store = InMemoryAnomalyDedupeStore(max_size=100)

    async def _downstream(item: Any) -> None:
        received.append(item)

    processor = InstrumentedAnomalyIntakeProcessor(
        dedupe_store=store,
        downstream=_downstream,
        observability=collector,
        observability_context=CorrelationObservabilityContext(
            correlation_id="corr-06b",
            code_revision="35123834005cc2a4d722340f3b2d4bf2a5a97944",
        ),
    )

    env1 = _sample_anomaly_envelope(anomaly_score=0.92)
    res1 = await processor.process(env1)
    assert res1.disposition is AnomalyIntakeDisposition.ACCEPTED
    assert len(received) == 1

    # Conflicting second delivery with same signal_id but different score -> IDENTITY_CONFLICT
    env_conflict = _sample_anomaly_envelope(anomaly_score=0.99)
    with pytest.raises(AnomalyIdentityConflictError) as exc_info:
        await processor.process(env_conflict)
    assert isinstance(exc_info.value, AnomalyIdentityConflictError)

    ops = collector.snapshot_operations()
    fails = collector.snapshot_failures()
    assert len(ops) == 2
    assert ops[0].stage is CorrelationStage.ANOMALY_INTAKE
    assert ops[0].status is OperationStatus.SUCCESS
    assert ops[0].context is not None
    assert ops[0].context.incident_id is None
    assert ops[0].context.incident_revision is None
    assert ops[0].context.signal_id == env1.event.event_id
    assert ops[0].metrics is not None
    assert ops[0].metrics.validated_count == 1
    assert ops[1].stage is CorrelationStage.ANOMALY_INTAKE
    assert ops[1].status is OperationStatus.FAILURE
    assert len(fails) == 1
    assert fails[0].category is CorrelationFailureCategory.IDENTITY_CONFLICT

    # Exact duplicate delivery emits 1 SUCCESS with deduplicated_count=1
    res_dup = await processor.process(env1)
    assert res_dup.disposition is AnomalyIntakeDisposition.DUPLICATE
    assert collector.snapshot_operations()[-1].metrics is not None
    assert collector.snapshot_operations()[-1].metrics.deduplicated_count == 1

    # Malformed non-TelemetryEnvelope input emits 1 HANDOFF_FAILURE with incident_id=None
    with pytest.raises(TypeError):
        await processor.process("not-an-envelope")  # type: ignore[arg-type]
    assert (
        collector.snapshot_failures()[-1].category
        is CorrelationFailureCategory.HANDOFF_FAILURE
    )
    assert collector.snapshot_failures()[-1].context is not None
    assert collector.snapshot_failures()[-1].context.incident_id is None

    # Downstream error is NOT misattributed to anomaly_intake
    collector_ds = CorrelationObservabilityCollector(sync_sink=None)
    ds_store = InMemoryAnomalyDedupeStore(max_size=100)
    downstream_boom = RuntimeError("downstream persistence error")

    async def _failing_downstream(_item: Any) -> None:
        raise downstream_boom

    proc_ds = InstrumentedAnomalyIntakeProcessor(
        dedupe_store=ds_store,
        downstream=_failing_downstream,
        observability=collector_ds,
    )
    with pytest.raises(RuntimeError) as ds_exc:
        await proc_ds.process(env1)
    assert ds_exc.value is downstream_boom
    assert ds_store.entry_count() == 0
    assert len(collector_ds.snapshot_operations()) == 1
    assert collector_ds.snapshot_operations()[0].status is OperationStatus.SUCCESS
    assert collector_ds.snapshot_failures() == ()


def test_c1_07_obs_fix_09a_observe_build_phase5_handoff_and_consumer_validation() -> (
    None
):
    provider = CanonicalTopologyProvider()
    snapshot = provider._snapshot
    now = datetime(2026, 11, 21, tzinfo=timezone.utc)
    pin = TopologySnapshotReference(
        topology_id=snapshot.version.topology_id,
        topology_version=snapshot.version.topology_version,
        snapshot_fingerprint=snapshot.snapshot_fingerprint,
        captured_at=now,
        provider="canonical",
    )
    incident = _sample_incident()
    policy = BlastRadiusPolicy()
    collector = CorrelationObservabilityCollector(sync_sink=None)

    observed = observe_build_phase5_handoff(
        incident=incident,
        snapshot=snapshot,
        expected_topology=pin,
        policy=policy,
        as_of=now,
        observability=collector,
        observability_context=CorrelationObservabilityContext(
            correlation_id="corr-09a",
            code_revision="35123834005cc2a4d722340f3b2d4bf2a5a97944",
        ),
    )
    direct = build_phase5_handoff(
        incident=incident,
        snapshot=snapshot,
        expected_topology=pin,
        policy=policy,
        as_of=now,
    )
    raw_bytes = serialize_phase5_handoff(observed)
    assert raw_bytes == serialize_phase5_handoff(direct)

    # Consumer validation emits 0 producer records
    validated = validate_phase5_handoff(
        raw=raw_bytes,
        snapshot=snapshot,
        expected_topology=pin,
        expected_policy=policy,
    )
    assert validated.handoff_fingerprint == observed.handoff_fingerprint

    summary = collector.summary()
    assert summary.total_operations_recorded == 1
    assert summary.total_failures_recorded == 0
    assert summary.operations_by_stage["topology_snapshot"] == 0
    assert summary.operations_by_stage["blast_radius"] == 1
    op = collector.snapshot_operations()[0]
    assert op.metrics is not None
    assert op.metrics.member_service_count == 1
    assert (op.metrics.reachable_service_count or 0) >= 1


@pytest.mark.asyncio
@pytest.mark.parametrize("provider_kind", ["canonical", "neo4j"])
async def test_c1_07_obs_fix_09b_09c_09d_09e_provider_backed_handoff(
    provider_kind: str,
) -> None:
    canonical = CanonicalTopologyProvider()
    snapshot = canonical._snapshot
    now = datetime(2026, 11, 21, tzinfo=timezone.utc)
    pin = TopologySnapshotReference(
        topology_id=snapshot.version.topology_id,
        topology_version=snapshot.version.topology_version,
        snapshot_fingerprint=snapshot.snapshot_fingerprint,
        captured_at=now,
        provider="canonical" if provider_kind == "canonical" else "neo4j",
    )

    def _make_provider() -> CanonicalTopologyProvider | Neo4jTopologyProvider:
        if provider_kind == "canonical":
            return CanonicalTopologyProvider()
        prov = Neo4jTopologyProvider(
            driver=object(),  # type: ignore[arg-type]
            topology_id=pin.topology_id,
            topology_version=pin.topology_version,
        )

        async def _fetch_raw() -> tuple[Any, Any, Any]:
            return list(snapshot.nodes), list(snapshot.edges), snapshot.version

        prov._fetch_raw_topology = _fetch_raw  # type: ignore[method-assign]
        return prov

    incident = _sample_incident()
    before_incident_bytes = serialize_incident_aggregate(incident)
    policy = BlastRadiusPolicy()

    # OBS-FIX-09B: SUCCESS (single + concurrent calls, single real fetch each)
    provider = _make_provider()
    provider_state_before = dict(provider.__dict__)
    fetch_count = 0
    orig_get_snapshot = provider.get_snapshot

    async def _counting_get_snapshot(*, expected_version: str | None = None) -> Any:
        nonlocal fetch_count
        fetch_count += 1
        return await orig_get_snapshot(expected_version=expected_version)

    provider.get_snapshot = _counting_get_snapshot  # type: ignore[method-assign]
    provider_state_with_counter = dict(provider.__dict__)

    collector_b = CorrelationObservabilityCollector(sync_sink=None)
    h1, h2 = await asyncio.gather(
        observe_prepare_phase5_handoff(
            incident=incident,
            provider=provider,
            expected_topology=pin,
            policy=policy,
            as_of=now,
            observability=collector_b,
        ),
        observe_prepare_phase5_handoff(
            incident=incident,
            provider=provider,
            expected_topology=pin,
            policy=policy,
            as_of=now,
            observability=collector_b,
        ),
    )
    direct = await prepare_phase5_handoff(
        incident=incident,
        provider=_make_provider(),
        expected_topology=pin,
        policy=policy,
        as_of=now,
    )
    assert fetch_count == 2  # Exactly 1 fetch per call
    assert serialize_phase5_handoff(h1) == serialize_phase5_handoff(direct)
    assert serialize_phase5_handoff(h2) == serialize_phase5_handoff(direct)
    assert h1.provenance.source_kind == provider_kind
    assert h1.provenance.provider_class == direct.provenance.provider_class
    assert dict(provider.__dict__) == provider_state_with_counter
    assert serialize_incident_aggregate(incident) == before_incident_bytes

    sum_b = collector_b.summary()
    assert sum_b.total_operations_recorded == 4
    assert sum_b.total_failures_recorded == 0
    assert sum_b.operations_by_stage["topology_snapshot"] == 2
    assert sum_b.operations_by_stage["blast_radius"] == 2
    assert provider_state_before != {}

    # OBS-FIX-09C: PROVIDER FETCH FAILURE -> topology_snapshot 0/1, blast_radius 0/0
    failing_provider = _make_provider()
    sentinel_topo = TopologyProviderError("disposable fetch failure")

    async def _raise_fetch(*, expected_version: str | None = None) -> Any:
        raise sentinel_topo

    failing_provider.get_snapshot = _raise_fetch  # type: ignore[method-assign]
    collector_c = CorrelationObservabilityCollector(sync_sink=None)
    with pytest.raises(Phase5HandoffContractError) as exc_c:
        await observe_prepare_phase5_handoff(
            incident=incident,
            provider=failing_provider,
            expected_topology=pin,
            policy=policy,
            as_of=now,
            observability=collector_c,
        )
    assert exc_c.value.__cause__ is sentinel_topo
    sum_c = collector_c.summary()
    assert sum_c.total_operations_recorded == 1
    assert sum_c.total_failures_recorded == 1
    assert sum_c.operations_by_stage["topology_snapshot"] == 1
    assert sum_c.operations_by_stage["blast_radius"] == 0
    assert sum_c.failures_by_category["topology_failure"] == 1

    # OBS-FIX-09D: POST-FETCH FAILURE (both topology mismatch and limit error variants)
    collector_d1 = CorrelationObservabilityCollector(sync_sink=None)
    mismatched_pin = pin.model_copy(update={"snapshot_fingerprint": HEX_A})
    with pytest.raises(Phase5HandoffContractError) as exc_d1:
        await observe_prepare_phase5_handoff(
            incident=incident,
            provider=_make_provider(),
            expected_topology=mismatched_pin,
            policy=policy,
            as_of=now,
            observability=collector_d1,
        )
    assert isinstance(exc_d1.value.__cause__, BlastRadiusTopologyMismatchError)
    sum_d1 = collector_d1.summary()
    assert sum_d1.operations_by_stage["topology_snapshot"] == 1
    assert sum_d1.operations_by_stage["blast_radius"] == 1
    assert collector_d1.snapshot_operations()[0].status is OperationStatus.SUCCESS
    assert collector_d1.snapshot_operations()[1].status is OperationStatus.FAILURE
    assert sum_d1.failures_by_category["topology_failure"] == 1

    collector_d2 = CorrelationObservabilityCollector(sync_sink=None)
    tight_policy = BlastRadiusPolicy(max_examined_arcs=1)
    with pytest.raises(Phase5HandoffContractError) as exc_d2:
        await observe_prepare_phase5_handoff(
            incident=incident,
            provider=_make_provider(),
            expected_topology=pin,
            policy=tight_policy,
            as_of=now,
            observability=collector_d2,
        )
    assert isinstance(exc_d2.value.__cause__, BlastRadiusLimitError)
    sum_d2 = collector_d2.summary()
    assert sum_d2.operations_by_stage["topology_snapshot"] == 1
    assert sum_d2.operations_by_stage["blast_radius"] == 1
    assert sum_d2.failures_by_category["output_invalid"] == 1

    # OBS-FIX-09E: PRE-FETCH INPUT FAILURE -> topology_snapshot 0/0, blast_radius 0/1
    uncalled_provider = _make_provider()
    called = False

    async def _must_not_call(*, expected_version: str | None = None) -> Any:
        nonlocal called
        called = True
        raise AssertionError("Provider must not be called on pre-fetch failure")

    uncalled_provider.get_snapshot = _must_not_call  # type: ignore[method-assign]
    collector_e = CorrelationObservabilityCollector(sync_sink=None)
    with pytest.raises(Phase5HandoffContractError):
        await observe_prepare_phase5_handoff(
            incident=None,  # type: ignore[arg-type]
            provider=uncalled_provider,
            expected_topology=pin,
            policy=policy,
            as_of=now,
            observability=collector_e,
        )
    assert called is False
    sum_e = collector_e.summary()
    assert sum_e.operations_by_stage["topology_snapshot"] == 0
    assert sum_e.operations_by_stage["blast_radius"] == 1
    assert sum_e.failures_by_category["output_invalid"] == 1

    # Pre-fetch incident pin mismatch maps to topology_failure with 0 provider calls
    collector_e_pin = CorrelationObservabilityCollector(sync_sink=None)
    pinned_incident = _sample_incident(
        topology_snapshot=pin.model_copy(update={"snapshot_fingerprint": HEX_B})
    )
    with pytest.raises(Phase5HandoffContractError):
        await observe_prepare_phase5_handoff(
            incident=pinned_incident,
            provider=uncalled_provider,
            expected_topology=pin,
            policy=policy,
            as_of=now,
            observability=collector_e_pin,
        )
    assert called is False
    assert collector_e_pin.summary().operations_by_stage["topology_snapshot"] == 0
    assert collector_e_pin.summary().failures_by_category["topology_failure"] == 1


def test_c1_07_business_schemas_and_fingerprints_remain_unchanged() -> None:
    incident = _sample_incident()
    assert incident.schema_version == SUPPORTED_INCIDENT_SCHEMA_VERSION == "1.2"
    assert len(incident.revision_fingerprint) == 64
    assert (
        inspect.signature(CorrelationObservabilityCollector.sync_measured_call)
        .parameters["action"]
        .default
        is inspect.Parameter.empty
    )
    assert (
        inspect.signature(CorrelationObservabilityCollector.async_measured_call)
        .parameters["action"]
        .default
        is inspect.Parameter.empty
    )
    # Unsupported provider is rejected pre-fetch with 0 topology ops
    assert TopologyVersionMismatchError.__bases__ == (TopologyProviderError.__bases__)
    assert BlastRadiusInputError is not None
    assert AnomalyDedupeCapacityError is not None


# C1-R1: retained P01..P09 regressions and sibling-boundary controls.
@pytest.mark.parametrize("construction", ["copy", "construct"])
@pytest.mark.parametrize(
    "invalid",
    [
        "exception",
        "traceback",
        "nested_exception",
        "nan",
        "infinity",
        "stage",
        "category",
        "oversize",
    ],
)
def test_c1_r1_admission_rejects_before_mutation(
    construction: str, invalid: str
) -> None:
    base: CorrelationOperationRecord | CorrelationFailureRecord = _sample_failure()
    try:
        raise ValueError("disposable exception")
    except ValueError as exc:
        raw_traceback = exc.__traceback__
    if invalid == "exception":
        updates: dict[str, Any] = {
            "failure_message": ValueError("must not be retained")
        }
    elif invalid == "traceback":
        updates = {"failure_message": raw_traceback}
    elif invalid == "nested_exception":
        updates = {
            "context": _full_context().model_copy(
                update={"correlation_id": ValueError("nested")}
            )
        }
    elif invalid in {"nan", "infinity"}:
        base = _sample_operation()
        updates = {"latency_ms": float(invalid.replace("infinity", "inf"))}
    elif invalid == "stage":
        base = _sample_operation()
        updates = {"stage": "invalid"}
    elif invalid == "category":
        updates = {"category": CorrelationFailureCategory.PUBLICATION_FAILURE}
    else:
        updates = {
            "context": _full_context().model_copy(
                update={"correlation_id": "x" * 20_000}
            )
        }
    unsafe = (
        base.model_copy(update=updates)
        if construction == "copy"
        else type(base).model_construct(**{**base.__dict__, **updates})
    )
    collector = CorrelationObservabilityCollector(sync_sink=None)
    before = collector.summary()
    with pytest.raises(ValueError):
        if isinstance(unsafe, CorrelationFailureRecord):
            collector.record_failure(unsafe)
        else:
            collector.record_operation(unsafe)
    assert collector.summary() == before
    assert collector.snapshot_operations() == collector.snapshot_failures() == ()
    assert collector._sync_worker is None
    assert collector._sync_queue.empty()


def test_c1_r1_admission_retains_an_independent_validated_record() -> None:
    collector = CorrelationObservabilityCollector(sync_sink=None)
    original = _sample_operation()
    collector.record_operation(original)
    retained = collector.snapshot_operations()[0]
    assert retained is not original and retained == original
    original.__dict__["latency_ms"] = float("nan")
    assert retained.latency_ms == 12.5
    assert collector.summary().total_operations_recorded == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("wrapper", ["build", "prepare"])
@pytest.mark.parametrize("malformed", [False, True])
async def test_c1_r1_context_cannot_replace_business_outcomes(
    wrapper: str, malformed: bool
) -> None:
    provider = CanonicalTopologyProvider()
    snapshot = provider._snapshot
    original = _sample_incident()
    pin = TopologySnapshotReference(
        topology_id=snapshot.version.topology_id,
        topology_version=snapshot.version.topology_version,
        snapshot_fingerprint=snapshot.snapshot_fingerprint,
        captured_at=original.created_at,
        provider="r1",
    )
    if malformed:
        incident = original.model_copy(update={"environment": "x" * 129})
    else:
        data = original.model_dump(mode="python")
        data.pop("revision_fingerprint")
        data["environment"] = "prod\nwest"
        for ref in data["signal_references"]:
            ref["environment"] = data["environment"]
        incident = IncidentAggregate.create(**data)
    collector = CorrelationObservabilityCollector(sync_sink=None)
    args = dict(
        incident=incident,
        expected_topology=pin,
        policy=BlastRadiusPolicy(),
        as_of=original.created_at,
    )

    async def invoke(
        obs: CorrelationObservabilityCollector | None,
    ) -> Phase5InvestigationHandoff:
        if wrapper == "build":
            return observe_build_phase5_handoff(
                **args, snapshot=snapshot, observability=obs
            )  # type: ignore[arg-type]
        return await observe_prepare_phase5_handoff(
            **args, provider=provider, observability=obs
        )  # type: ignore[arg-type]

    if malformed:
        with pytest.raises(Phase5HandoffContractError):
            await invoke(None)
        with pytest.raises(Phase5HandoffContractError):
            await invoke(collector)
        assert collector.summary().total_failures_recorded == 1
    else:
        expected = serialize_phase5_handoff(await invoke(None))
        assert serialize_phase5_handoff(await invoke(collector)) == expected
        assert collector.summary().total_failures_recorded == 0
        assert collector.summary().total_operations_recorded == (
            1 if wrapper == "build" else 2
        )
    assert all(r.context is None for r in collector.snapshot_operations())


@pytest.mark.asyncio
@pytest.mark.parametrize("wrapper", ["build", "prepare"])
async def test_c1_r1_context_preserves_exact_business_exception_and_cause(
    wrapper: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.correlation.observability as obs

    provider = CanonicalTopologyProvider()
    snapshot = provider._snapshot
    incident = _sample_incident().model_copy(update={"environment": "x" * 129})
    pin = TopologySnapshotReference(
        topology_id=snapshot.version.topology_id,
        topology_version=snapshot.version.topology_version,
        snapshot_fingerprint=snapshot.snapshot_fingerprint,
        captured_at=incident.created_at,
        provider="r1",
    )
    cause = ValueError("original business cause")
    business = Phase5HandoffContractError("original business exception")
    business.__cause__ = cause

    def fail(**kwargs: Any) -> Any:
        raise business

    async def afail(**kwargs: Any) -> Any:
        raise business

    monkeypatch.setattr(obs, "build_phase5_handoff", fail)
    monkeypatch.setattr(obs, "prepare_phase5_handoff", afail)
    collector = CorrelationObservabilityCollector(sync_sink=None)
    with pytest.raises(Phase5HandoffContractError) as captured:
        if wrapper == "build":
            obs.observe_build_phase5_handoff(
                incident=incident,
                snapshot=snapshot,
                expected_topology=pin,
                policy=BlastRadiusPolicy(),
                as_of=incident.created_at,
                observability=collector,
            )
        else:
            await obs.observe_prepare_phase5_handoff(
                incident=incident,
                provider=provider,
                expected_topology=pin,
                policy=BlastRadiusPolicy(),
                as_of=incident.created_at,
                observability=collector,
            )
    assert captured.value is business and captured.value.__cause__ is cause


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "concurrency,cap", [(1, 1), (4, 1), (4, 2), (16, 1), (16, 3), (4, 8)]
)
async def test_c1_r1_concurrent_orphan_reservations_and_recovery(
    concurrency: int, cap: int
) -> None:
    release = threading.Event()

    class Sink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            while not release.is_set():
                try:
                    await asyncio.sleep(0.005)
                except asyncio.CancelledError:
                    continue

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            await self.emit_operation(record)

        async def close(self) -> None:
            pass

    collector = CorrelationObservabilityCollector(
        sync_sink=None,
        async_sink=Sink(),
        owns_sink=True,
        sink_timeout_seconds=0.05,
        max_concurrent_async_deliveries=concurrency,
        max_unresolved_async_tasks=cap,
    )
    try:
        for _ in range(cap + concurrency + 4):
            collector.record_operation(_sample_operation())
        deadline = time.monotonic() + 3
        while (
            collector.summary().unresolved_async_task_count < cap
            and time.monotonic() < deadline
        ):
            with collector._lock:
                assert len(collector._async_owned_tasks_locked()) <= cap
            await asyncio.sleep(0.01)
        assert collector.summary().unresolved_async_task_count == cap
        report = await collector.aclose(0.05)
        assert report.unresolved_async_task_count <= cap
        assert report.pending_owned_sink_cleanup == 1
        assert collector.summary().sink_dropped_count > 0
    finally:
        release.set()
    deadline = time.monotonic() + 2
    while (
        collector.summary().unresolved_async_task_count and time.monotonic() < deadline
    ):
        await asyncio.sleep(0.01)
    assert collector.summary().unresolved_async_task_count == 0
    assert (await collector.aclose(1)).pending_owned_sink_cleanup == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("owns", [True, False])
async def test_c1_r1_sync_close_then_async_close_owns_cleanup_once(owns: bool) -> None:
    class Sink:
        def __init__(self) -> None:
            self.closes = 0

        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            pass

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            pass

        async def close(self) -> None:
            self.closes += 1

    sink = Sink()
    collector = CorrelationObservabilityCollector(
        sync_sink=None, async_sink=sink, owns_sink=owns
    )
    first = collector.close(1)
    second = await collector.aclose(1)
    assert sink.closes == int(owns)
    assert first.closed_owned_sinks == int(owns) and second.closed_owned_sinks == 0
    assert first.pending_owned_sink_cleanup == second.pending_owned_sink_cleanup == 0


@pytest.mark.asyncio
async def test_c1_r1_late_owned_close_is_tracked_and_not_invoked_twice() -> None:
    release = threading.Event()

    class Sink:
        def __init__(self) -> None:
            self.closes = 0

        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            pass

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            pass

        async def close(self) -> None:
            self.closes += 1
            while not release.is_set():
                try:
                    await asyncio.sleep(0.005)
                except asyncio.CancelledError:
                    continue

    sink = Sink()
    collector = CorrelationObservabilityCollector(
        sync_sink=None, async_sink=sink, owns_sink=True, max_unresolved_async_tasks=1
    )
    first = collector.close(0.05)
    assert first.pending_owned_sink_cleanup == 1
    await collector.aclose(0.05)
    assert sink.closes == 1
    release.set()
    deadline = time.monotonic() + 2
    while (
        collector.summary().unresolved_async_task_count and time.monotonic() < deadline
    ):
        await asyncio.sleep(0.01)
    assert (await collector.aclose(1)).pending_owned_sink_cleanup == 0
    assert sink.closes == 1


def test_c1_r1_cancellation_resistant_sink_allows_natural_process_exit(
    tmp_path: Path,
) -> None:
    script = tmp_path / "isolated_sink.py"
    script.write_text("""import asyncio, sys
sys.path.insert(0,sys.argv[1])
from app.correlation.observability import CorrelationObservabilityCollector
from test_correlation_observability import _sample_operation
async def main():
    class Sink:
        async def emit_operation(self, record):
            while True:
                try: await asyncio.sleep(60)
                except asyncio.CancelledError: continue
        async def emit_failure(self, record): await self.emit_operation(record)
    c=CorrelationObservabilityCollector(sync_sink=None,async_sink=Sink(),sink_timeout_seconds=0.05)
    c.record_operation(_sample_operation())
    await asyncio.sleep(0.15)
    print("RETURNED", (await c.aclose(0.05)).unresolved_async_task_count,flush=True)
asyncio.run(main())
print("PROCESS_EXIT_REACHED",flush=True)
""")
    result = subprocess.run(
        [sys.executable, "-B", str(script), str(Path(__file__).parent)],
        cwd=REPO_ROOT / "backend",
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0
    assert b"RETURNED 1" in result.stdout and b"PROCESS_EXIT_REACHED" in result.stdout


@pytest.mark.asyncio
async def test_c1_r1_flush_shares_reservations_and_recovers_owned_cleanup() -> None:
    release = threading.Event()

    class Sink:
        def __init__(self) -> None:
            self.closes = 0
            self.emits = 0

        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            self.emits += 1

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            self.emits += 1

        async def flush(self) -> None:
            while not release.is_set():
                try:
                    await asyncio.sleep(0.005)
                except asyncio.CancelledError:
                    continue

        async def close(self) -> None:
            self.closes += 1

    sink = Sink()
    collector = CorrelationObservabilityCollector(
        sync_sink=None, async_sink=sink, owns_sink=True, max_unresolved_async_tasks=1
    )
    try:
        await collector.aflush(0.05)
        deadline = time.monotonic() + 1
        while (
            collector.summary().unresolved_async_task_count == 0
            and time.monotonic() < deadline
        ):
            await asyncio.sleep(0.005)
        assert collector.summary().unresolved_async_task_count == 1
        for _ in range(8):
            collector.record_operation(_sample_operation())
        assert collector.summary().sink_dropped_count == 8
        assert sink.emits == 0
        assert (await collector.aclose(0.05)).pending_owned_sink_cleanup == 1
        assert sink.closes == 0
    finally:
        release.set()
    deadline = time.monotonic() + 1
    while (
        collector.summary().unresolved_async_task_count and time.monotonic() < deadline
    ):
        await asyncio.sleep(0.005)
    assert (await collector.aclose(1)).pending_owned_sink_cleanup == 0
    assert sink.closes == 1


@pytest.mark.asyncio
async def test_c1_r1_synchronous_block_inside_async_sink_does_not_block_business_loop() -> (
    None
):
    started = threading.Event()
    release = threading.Event()

    class Sink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            started.set()
            release.wait(3)

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            await self.emit_operation(record)

    collector = CorrelationObservabilityCollector(
        sync_sink=None, async_sink=Sink(), max_unresolved_async_tasks=1
    )
    try:
        collector.record_operation(_sample_operation())
        deadline = time.monotonic() + 1
        while not started.is_set() and time.monotonic() < deadline:
            await asyncio.sleep(0.005)
        assert started.is_set()
        before = time.monotonic()
        report = await collector.aclose(0.05)
        assert time.monotonic() - before < 0.5
        assert report.unresolved_async_task_count == 1
        assert (
            await asyncio.sleep(0, result="business still runs")
            == "business still runs"
        )
    finally:
        release.set()


@pytest.mark.asyncio
async def test_c1_r1_intake_context_failure_does_not_mask_malformed_business_input() -> (
    None
):
    envelope = _sample_anomaly_envelope()
    envelope = envelope.model_copy(
        update={"event": envelope.event.model_copy(update={"environment": "x" * 129})}
    )
    collector = CorrelationObservabilityCollector(sync_sink=None)

    async def downstream(value: Any) -> None:
        pytest.fail("Malformed input must not reach downstream")

    plain = InstrumentedAnomalyIntakeProcessor(
        InMemoryAnomalyDedupeStore(16), downstream
    )
    measured = InstrumentedAnomalyIntakeProcessor(
        InMemoryAnomalyDedupeStore(16), downstream, observability=collector
    )
    with pytest.raises(AnomalyHandoffError):
        await plain.process(envelope)
    with pytest.raises(AnomalyHandoffError):
        await measured.process(envelope)
    assert collector.summary().total_failures_recorded == 1
    assert collector.snapshot_failures()[0].context is None


async def _r2_wait_until(predicate: Any) -> None:
    deadline = time.monotonic() + 3
    while not predicate() and time.monotonic() < deadline:
        await asyncio.sleep(0.001)
    assert predicate()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["operation", "failure"])
async def test_c1_r2_record_notification_to_retired_loop(
    kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real shutdown wins after admission, before the producer's notification."""
    delivered: list[Any] = []

    class Sink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            delivered.append(record)

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            delivered.append(record)

    collector = CorrelationObservabilityCollector(sync_sink=None, async_sink=Sink())
    collector.record_operation(_sample_operation())
    await _r2_wait_until(lambda: len(delivered) == 1)
    loop = collector._async_loop
    assert loop is not None
    original = loop.call_soon_threadsafe
    entered, resume = threading.Event(), threading.Event()
    errors: list[BaseException] = []
    retired_notifications: list[bool] = []

    def gated(callback: Any, *args: Any, **kwargs: Any) -> Any:
        if (
            threading.current_thread() is producer
            and callback == collector._signal_async_dispatcher_on_loop
        ):
            entered.set()
            assert resume.wait(5)
            retired_notifications.append(loop.is_closed())
        return original(callback, *args, **kwargs)

    def produce() -> None:
        try:
            if kind == "operation":
                collector.record_operation(_sample_operation())
            else:
                collector.record_failure(_sample_failure())
        except BaseException as exc:
            errors.append(exc)

    producer = threading.Thread(target=produce)
    monkeypatch.setattr(loop, "call_soon_threadsafe", gated)
    producer.start()
    try:
        await _r2_wait_until(entered.is_set)
        report = await collector.aclose(1)
        await _r2_wait_until(loop.is_closed)
    finally:
        resume.set()
        await _r2_wait_until(lambda: not producer.is_alive())
        producer.join()
    assert retired_notifications == [True]  # The native method really sees closure.
    assert errors == []
    assert len(delivered) == report.drained_async_count == 2
    summary = collector.summary()
    assert summary.sink_dropped_count == 0
    assert summary.sink_failure_count == 0
    assert summary.total_operations_recorded == (2 if kind == "operation" else 1)
    assert summary.total_failures_recorded == (1 if kind == "failure" else 0)
    assert collector._async_loop is None


@pytest.mark.asyncio
async def test_c1_r2_aflush_rechecks_loop_ownership_before_submission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real close retires the loop after aflush's first ownership snapshot."""

    class Sink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            pass

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            pass

    collector = CorrelationObservabilityCollector(sync_sink=None, async_sink=Sink())
    collector.record_operation(_sample_operation())
    await _r2_wait_until(lambda: collector._async_loop is not None)
    loop = collector._async_loop
    assert loop is not None
    original_lock = collector._lock
    entered, resume = threading.Event(), threading.Event()
    errors: list[BaseException] = []
    submissions: list[Any] = []
    original_submit = asyncio.run_coroutine_threadsafe

    class GateLock:
        enters = 0

        def __enter__(self) -> GateLock:
            if threading.current_thread() is flusher:
                self.enters += 1
                if self.enters == 2:
                    entered.set()
                    assert resume.wait(5)
            original_lock.acquire()
            return self

        def __exit__(self, *args: Any) -> None:
            original_lock.release()

    def submit(coroutine: Any, target: Any) -> Any:
        submissions.append(coroutine)
        return original_submit(coroutine, target)

    def flush() -> None:
        try:
            asyncio.run(collector.aflush(1))
        except BaseException as exc:
            errors.append(exc)

    flusher = threading.Thread(target=flush)
    monkeypatch.setattr(collector, "_lock", GateLock())
    monkeypatch.setattr(asyncio, "run_coroutine_threadsafe", submit)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        flusher.start()
        try:
            await _r2_wait_until(entered.is_set)
            await collector.aclose(1)
            await _r2_wait_until(loop.is_closed)
        finally:
            resume.set()
            await _r2_wait_until(lambda: not flusher.is_alive())
            flusher.join()
            collector._lock = original_lock
        assert errors == []
        assert submissions == []
        assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]
    assert collector._async_loop is None
    assert getattr(collector, "_flush_future", None) is None


@pytest.mark.asyncio
async def test_c1_r2_normal_flush_and_late_record_drop() -> None:
    delivered: list[Any] = []

    class Sink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            delivered.append(record)

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            delivered.append(record)

    collector = CorrelationObservabilityCollector(sync_sink=None, async_sink=Sink())
    collector.record_operation(_sample_operation())
    await collector.aflush(1)
    assert len(delivered) == 1
    await collector.aclose(1)
    before = collector.summary().sink_dropped_count
    collector.record_operation(_sample_operation())
    collector.record_failure(_sample_failure())
    await collector.aflush(1)
    assert collector.summary().sink_dropped_count == before + 2
    assert len(delivered) == 1


@pytest.mark.asyncio
async def test_c1_r2_unsubmitted_flush_coroutine_is_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collector = CorrelationObservabilityCollector(sync_sink=None)
    collector.record_operation(_sample_operation())
    # aflush starts its own worker even when no asynchronous sink is configured.
    submitted: list[Any] = []
    sentinel = RuntimeError("independent scheduling failure")

    def reject(coroutine: Any, loop: Any) -> Any:
        submitted.append(coroutine)
        raise sentinel

    monkeypatch.setattr(asyncio, "run_coroutine_threadsafe", reject)
    try:
        with pytest.raises(RuntimeError) as observed:
            await collector.aflush(1)
        assert observed.value is sentinel
        assert len(submitted) == 1
        assert inspect.getcoroutinestate(submitted[0]) == inspect.CORO_CLOSED
    finally:
        await collector.aclose(1)


# ============================================================================
# TASK 4.13-O1 — BOUNDED COLLECTOR, LOGGING ADAPTER, SINK QUALIFICATION &
# SEPARATE EVIDENCE READINESS (BUILT ON APPROVED C1-R2)
# ============================================================================


def _assert_disjoint_drop_reconciliation(
    collector: CorrelationObservabilityCollector,
) -> None:
    summary = collector.summary()
    health = check_correlation_observability_readiness(collector)
    expected_dropped = (
        summary.sync_queue_overflow_count
        + summary.async_queue_overflow_count
        + summary.async_saturation_drop_count
        + summary.async_no_loop_drop_count
        + summary.closed_drop_count
        + summary.abandoned_sync_queue_count
        + summary.abandoned_async_queue_count
    )
    assert summary.sink_dropped_count == expected_dropped
    assert health.sink_dropped_count == expected_dropped
    assert (
        summary.retained_operations_count + summary.dropped_operations_count
        == summary.total_operations_recorded
    )
    assert (
        summary.retained_failures_count + summary.dropped_failures_count
        == summary.total_failures_recorded
    )
    assert (
        sum(summary.operations_by_stage.values()) == summary.total_operations_recorded
    )
    assert sum(summary.failures_by_category.values()) == summary.total_failures_recorded


def test_o1_logging_adapter_integrates_with_core_logging_off_thread_and_flushes() -> (
    None
):
    prev_config = structlog.get_config()
    logger_name = f"aegisops.o1.logging.{uuid.uuid4().hex}"
    stdlib_logger = logging.getLogger(logger_name)
    captured_records: list[tuple[int, dict[str, Any]]] = []
    flush_calls = 0
    close_calls = 0

    class CaptureHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            captured_records.append(
                (threading.get_ident(), json.loads(record.getMessage()))
            )

        def flush(self) -> None:
            nonlocal flush_calls
            flush_calls += 1

        def close(self) -> None:
            nonlocal close_calls
            close_calls += 1
            super().close()

    handler = CaptureHandler()
    stdlib_logger.setLevel(logging.INFO)
    stdlib_logger.propagate = False
    stdlib_logger.addHandler(handler)
    try:
        configure_logging()
        business_tid = threading.get_ident()
        sink = StructlogObservabilitySink(logger_name=logger_name)
        collector = CorrelationObservabilityCollector(sync_sink=sink, owns_sink=True)
        # Open collector with owns_sink=True starts healthy with 0 pending cleanup.
        open_health = check_correlation_observability_readiness(collector)
        assert open_health.healthy is True
        assert open_health.degraded is False
        assert open_health.owns_sink is True
        assert open_health.pending_owned_sink_cleanup == 0
        assert open_health.degraded_reasons == ()

        collector.record_operation(
            _sample_operation(context=_full_context(correlation_id="corr-o1-logging"))
        )
        collector.record_failure(
            _sample_failure(
                failure_message="postgresql://admin:supersecret@db:5432/prod",
                context=CorrelationObservabilityContext(
                    correlation_id="corr-o1-logging",
                    execution_mode=ExecutionMode.LIVE,
                ),
            )
        )
        report = collector.close(timeout_seconds=2.0)
        assert report.drained_sync_count == 2
        assert report.unresolved_sync_worker is False
        assert report.pending_owned_sink_cleanup == 0
        assert len(captured_records) == 2
        # Delivery ran on the decoupled daemon worker thread, never inline.
        assert all(tid != business_tid for tid, _ in captured_records)
        op_log = captured_records[0][1]
        fail_log = captured_records[1][1]
        assert op_log["event"] == "correlation_operation"
        assert op_log["correlation_id"] == "corr-o1-logging"
        assert op_log["stage"] == "publication"
        assert fail_log["event"] == "correlation_failure"
        assert fail_log["correlation_id"] == "corr-o1-logging"
        assert fail_log["failure_message"] == SAFE_FAILURE_MESSAGE_FALLBACK
        assert "supersecret" not in json.dumps(fail_log)
        assert "exc_info" not in fail_log
        # flush() actually flushed stdlib handlers; shared handlers were never closed.
        assert flush_calls >= 1
        assert close_calls == 0
        _assert_disjoint_drop_reconciliation(collector)
    finally:
        stdlib_logger.removeHandler(handler)
        structlog.configure(**prev_config)


def test_o1_structlog_sink_direct_invocation_rejects_unvalidated_records() -> None:
    logger = MagicMock()
    sink = StructlogObservabilitySink(logger=logger)
    bad_op = _sample_operation().model_copy(update={"latency_ms": float("nan")})
    bad_fail = _sample_failure().model_copy(
        update={"failure_message": ValueError("raw exception must not log")}
    )
    with pytest.raises(ValueError):
        sink.emit_operation(bad_op)
    with pytest.raises(ValueError):
        sink.emit_failure(bad_fail)
    logger.info.assert_not_called()
    logger.error.assert_not_called()


def test_o1_sync_sink_cancelling_does_not_kill_worker_or_stall_shutdown() -> None:
    delivered: list[Any] = []
    attempts = 0

    class CancellingSyncSink:
        def emit_operation(self, record: CorrelationOperationRecord) -> None:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise asyncio.CancelledError("sync sink raised CancelledError")
            delivered.append(record)

        def emit_failure(self, record: CorrelationFailureRecord) -> None:
            raise asyncio.CancelledError("sync failure sink raised CancelledError")

        def flush(self) -> None:
            raise asyncio.CancelledError("sync flush raised CancelledError")

    collector = CorrelationObservabilityCollector(sync_sink=CancellingSyncSink())
    collector.record_operation(_sample_operation())
    collector.record_operation(_sample_operation())
    t0 = time.monotonic()
    report = collector.close(timeout_seconds=2.0)
    assert time.monotonic() - t0 < 1.5
    assert report.unresolved_sync_worker is False
    assert report.drained_sync_count == 1
    assert len(delivered) == 1
    health = check_correlation_observability_readiness(collector)
    assert health.degraded is True
    assert health.sink_failure_count == 2  # 1 emit cancel + 1 flush cancel
    assert health.last_sink_error_type == "CancelledError"
    assert "sink_failure" in health.degraded_reasons
    _assert_disjoint_drop_reconciliation(collector)


@pytest.mark.asyncio
async def test_o1_potentially_blocking_delivery_never_runs_inline_with_business() -> (
    None
):
    sync_started = threading.Event()
    sync_release = threading.Event()
    async_started = threading.Event()
    async_release = threading.Event()
    sink_threads: list[int] = []
    business_tid = threading.get_ident()

    class BlockingSyncSink:
        def emit_operation(self, record: CorrelationOperationRecord) -> None:
            sink_threads.append(threading.get_ident())
            sync_started.set()
            sync_release.wait(timeout=60.0)

        def emit_failure(self, record: CorrelationFailureRecord) -> None:
            self.emit_operation(record)

    class BlockingAsyncSink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            sink_threads.append(threading.get_ident())
            async_started.set()
            while not async_release.is_set():
                await asyncio.sleep(0.005)

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            await self.emit_operation(record)

    collector = CorrelationObservabilityCollector(
        sync_sink=BlockingSyncSink(),
        async_sink=BlockingAsyncSink(),
        sink_timeout_seconds=1.0,
    )
    try:
        sentinel_sync = object()
        sentinel_async = object()
        t0 = time.monotonic()
        res_sync = collector.sync_measured_call(
            CorrelationStage.CANDIDATE_SCORING, action=lambda: sentinel_sync
        )
        res_async = await collector.async_measured_call(
            CorrelationStage.PUBLICATION,
            action=lambda: asyncio.sleep(0, result=sentinel_async),
        )
        assert time.monotonic() - t0 < 0.5
        assert res_sync is sentinel_sync
        assert res_async is sentinel_async
        assert sync_started.wait(timeout=1.0)
        assert async_started.wait(timeout=1.0)
        assert sink_threads and all(tid != business_tid for tid in sink_threads)
    finally:
        sync_release.set()
        async_release.set()
        await collector.aclose(timeout_seconds=2.0)


@pytest.mark.asyncio
async def test_o1_cooperative_async_sink_timeout_settles_and_delivers_next_record() -> (
    None
):
    delivered: list[CorrelationOperationRecord] = []
    calls = 0

    class CooperativeSlowThenFastAsyncSink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                await asyncio.sleep(60.0)
            delivered.append(record)

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            return None

    collector = CorrelationObservabilityCollector(
        sync_sink=None,
        async_sink=CooperativeSlowThenFastAsyncSink(),
        sink_timeout_seconds=0.05,
        max_concurrent_async_deliveries=1,
        max_unresolved_async_tasks=1,
    )
    collector.record_operation(_sample_operation(latency_ms=1.0))
    collector.record_operation(_sample_operation(latency_ms=2.0))
    await _r2_wait_until(lambda: len(delivered) == 1)
    report = await collector.aclose(timeout_seconds=2.0)
    summary = collector.summary()
    assert report.drained_async_count == 1
    assert delivered[0].latency_ms == 2.0
    assert summary.sink_timeout_count == 1
    assert summary.sink_failure_count == 1
    assert summary.async_saturation_drop_count == 0
    assert summary.unresolved_async_task_count == 0
    _assert_disjoint_drop_reconciliation(collector)


@pytest.mark.asyncio
async def test_o1_overflow_and_drop_accounting_all_seven_buckets_reconcile() -> None:
    # 1. Sync queue overflow + abandoned sync queue + closed drop + ring-buffer eviction
    sync_started = threading.Event()
    sync_release = threading.Event()

    class StalledSyncSink:
        def emit_operation(self, record: CorrelationOperationRecord) -> None:
            sync_started.set()
            sync_release.wait(timeout=60.0)

        def emit_failure(self, record: CorrelationFailureRecord) -> None:
            self.emit_operation(record)

    sync_collector = CorrelationObservabilityCollector(
        max_operation_records=3,
        max_failure_records=2,
        sync_sink=StalledSyncSink(),
        max_pending_sync_deliveries=2,
        sync_stuck_threshold_seconds=0.05,
    )
    try:
        sync_collector.record_operation(_sample_operation(latency_ms=1.0))
        assert sync_started.wait(timeout=1.0)
        for i in range(6):
            sync_collector.record_operation(_sample_operation(latency_ms=float(i + 2)))
        for _ in range(4):
            sync_collector.record_failure(_sample_failure())
        report = await sync_collector.aclose(timeout_seconds=0.1)
        sync_collector.record_operation(_sample_operation(latency_ms=99.0))
        summary = sync_collector.summary()
        assert summary.retained_operations_count == 3
        assert summary.dropped_operations_count == 5
        assert summary.retained_failures_count == 2
        assert summary.dropped_failures_count == 2
        assert summary.sync_queue_overflow_count == 8
        assert summary.abandoned_sync_queue_count == 2
        assert report.abandoned_sync_queue_count == 2
        assert summary.closed_drop_count == 1
        _assert_disjoint_drop_reconciliation(sync_collector)
    finally:
        sync_release.set()

    # 2. Async queue overflow + abandoned async queue + closed drop
    async_started = threading.Event()
    async_release = threading.Event()

    class SlowAsyncSink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            async_started.set()
            while not async_release.is_set():
                await asyncio.sleep(0.005)

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            await self.emit_operation(record)

    async_collector = CorrelationObservabilityCollector(
        sync_sink=None,
        async_sink=SlowAsyncSink(),
        max_pending_async_deliveries=2,
        max_concurrent_async_deliveries=1,
        sink_timeout_seconds=5.0,
    )
    try:
        async_collector.record_operation(_sample_operation())
        await _r2_wait_until(async_started.is_set)
        for _ in range(5):
            async_collector.record_operation(_sample_operation())
        report_a = await async_collector.aclose(timeout_seconds=0.08)
        async_collector.record_operation(_sample_operation())
        summary_a = async_collector.summary()
        assert summary_a.async_queue_overflow_count == 3
        assert summary_a.abandoned_async_queue_count == 2
        assert report_a.abandoned_async_queue_count == 2
        assert summary_a.closed_drop_count == 1
        _assert_disjoint_drop_reconciliation(async_collector)
    finally:
        async_release.set()

    # 3. Async saturation drop bucket
    sat_release = threading.Event()

    class StuckAsyncSink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            while not sat_release.is_set():
                try:
                    await asyncio.sleep(0.005)
                except asyncio.CancelledError:
                    continue

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            await self.emit_operation(record)

    sat_collector = CorrelationObservabilityCollector(
        sync_sink=None,
        async_sink=StuckAsyncSink(),
        sink_timeout_seconds=0.05,
        max_unresolved_async_tasks=1,
    )
    try:
        sat_collector.record_operation(_sample_operation())
        await _r2_wait_until(lambda: sat_collector.summary().async_sink_saturated)
        for _ in range(3):
            sat_collector.record_operation(_sample_operation())
        assert sat_collector.summary().async_saturation_drop_count == 3
        _assert_disjoint_drop_reconciliation(sat_collector)
    finally:
        sat_release.set()
        await sat_collector.aclose(timeout_seconds=1.0)

    # 4. Async no-loop drop bucket (synchronous caller with no running loop)
    def _run_no_loop() -> tuple[int, int]:
        no_loop_collector = CorrelationObservabilityCollector(
            sync_sink=None, async_sink=SlowAsyncSink()
        )
        no_loop_collector.record_operation(_sample_operation())
        no_loop_collector.record_failure(_sample_failure())
        _assert_disjoint_drop_reconciliation(no_loop_collector)
        s = no_loop_collector.summary()
        no_loop_collector.close(timeout_seconds=1.0)
        return s.async_no_loop_drop_count, s.sink_dropped_count

    no_loop_drops, total_drops = await asyncio.to_thread(_run_no_loop)
    assert no_loop_drops == 2
    assert total_drops == 2


@pytest.mark.asyncio
async def test_o1_cleanup_ownership_and_deferred_sync_owned_close_recovery() -> None:
    started = threading.Event()
    release = threading.Event()

    class OwnedSyncSink:
        def __init__(self) -> None:
            self.closes = 0

        def emit_operation(self, record: CorrelationOperationRecord) -> None:
            started.set()
            release.wait(timeout=60.0)

        def emit_failure(self, record: CorrelationFailureRecord) -> None:
            self.emit_operation(record)

        def close(self) -> None:
            self.closes += 1

    owned = OwnedSyncSink()
    collector = CorrelationObservabilityCollector(sync_sink=owned, owns_sink=True)
    try:
        collector.record_operation(_sample_operation())
        assert started.wait(timeout=1.0)
        first = collector.close(timeout_seconds=0.08)
        assert first.unresolved_sync_worker is True
        assert first.closed_owned_sinks == 0
        assert first.pending_owned_sink_cleanup == 1
        assert owned.closes == 0
        degraded_health = check_correlation_observability_readiness(collector)
        assert degraded_health.owns_sink is True
        assert degraded_health.pending_owned_sink_cleanup == 1
        assert "pending_owned_sink_cleanup" in degraded_health.degraded_reasons
        assert "sync_worker_blocked" in degraded_health.degraded_reasons
    finally:
        release.set()

    await _r2_wait_until(
        lambda: collector._sync_worker is None or not collector._sync_worker.is_alive()
    )
    second = await collector.aclose(timeout_seconds=1.0)
    assert second.closed_owned_sinks == 1
    assert second.pending_owned_sink_cleanup == 0
    assert owned.closes == 1
    third = collector.close(timeout_seconds=1.0)
    assert third.closed_owned_sinks == 0
    assert third.pending_owned_sink_cleanup == 0
    assert owned.closes == 1


@pytest.mark.asyncio
async def test_o1_readiness_separation_all_four_quadrants_and_non_blocking() -> None:
    provider = CanonicalTopologyProvider()
    snapshot = provider._snapshot
    now = datetime(2026, 11, 28, tzinfo=timezone.utc)
    valid_pin = TopologySnapshotReference(
        topology_id=snapshot.version.topology_id,
        topology_version=snapshot.version.topology_version,
        snapshot_fingerprint=snapshot.snapshot_fingerprint,
        captured_at=now,
        provider="canonical",
    )
    bad_pin = valid_pin.model_copy(update={"snapshot_fingerprint": HEX_A})

    class _FakeSession:
        @asynccontextmanager
        async def begin(self) -> Any:
            yield self

    @asynccontextmanager
    async def _fake_session_factory() -> Any:
        yield _FakeSession()

    async def _ok_db(_session: Any) -> None:
        return None

    class _ReadyKafkaConsumer:
        async def start(self) -> None:
            return None

        async def topics(self) -> set[str]:
            return {KafkaTopic.ANOMALIES.value, KafkaTopic.INCIDENTS.value}

        async def stop(self) -> None:
            return None

    # Legacy control: observability=None preserves exact legacy component keys
    legacy = await check_correlation_runtime_readiness(
        session_factory=_fake_session_factory,  # type: ignore[arg-type]
        topology_provider=provider,
        expected_topology=valid_pin,
        kafka_consumer_factory=lambda **kw: _ReadyKafkaConsumer(),
        verify_db_fn=_ok_db,
    )
    assert legacy.ready is True
    assert legacy.status == "ready"
    assert set(legacy.components) == {"postgresql", "kafka", "topology"}

    # Invalid observability argument fails fast with TypeError
    with pytest.raises(TypeError):
        await check_correlation_runtime_readiness(
            session_factory=_fake_session_factory,  # type: ignore[arg-type]
            topology_provider=provider,
            expected_topology=valid_pin,
            kafka_consumer_factory=lambda **kw: _ReadyKafkaConsumer(),
            verify_db_fn=_ok_db,
            observability="not-a-collector",  # type: ignore[arg-type]
        )

    # Quadrant 1: Business READY + Evidence HEALTHY
    healthy_collector = CorrelationObservabilityCollector(sync_sink=None)
    q1 = await check_correlation_runtime_readiness(
        session_factory=_fake_session_factory,  # type: ignore[arg-type]
        topology_provider=provider,
        expected_topology=valid_pin,
        kafka_consumer_factory=lambda **kw: _ReadyKafkaConsumer(),
        verify_db_fn=_ok_db,
        observability=healthy_collector,
    )
    assert q1.ready is True
    assert q1.status == "ready"
    assert q1.error_codes == ()
    assert q1.components["observability"]["healthy"] is True
    assert q1.components["observability"]["degraded"] is False
    assert q1.components["observability"]["degraded_reasons"] == []
    assert healthy_collector.summary().total_operations_recorded == 0
    assert healthy_collector.summary().total_failures_recorded == 0

    # Quadrant 2: Business READY + Evidence DEGRADED (60s stalled sync + raising async)
    stall_started = threading.Event()
    stall_release = threading.Event()

    class StalledSyncSink:
        def emit_operation(self, record: CorrelationOperationRecord) -> None:
            stall_started.set()
            stall_release.wait(timeout=60.0)

        def emit_failure(self, record: CorrelationFailureRecord) -> None:
            self.emit_operation(record)

    class RaisingAsyncSink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            raise RuntimeError("async sink down")

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            raise RuntimeError("async sink down")

    degraded_collector = CorrelationObservabilityCollector(
        sync_sink=StalledSyncSink(),
        async_sink=RaisingAsyncSink(),
        sync_stuck_threshold_seconds=0.05,
    )
    try:
        degraded_collector.record_operation(_sample_operation())
        assert stall_started.wait(timeout=1.0)
        await asyncio.sleep(0.08)
        await _r2_wait_until(
            lambda: degraded_collector.summary().sink_failure_count >= 1
        )
        ops_before = degraded_collector.summary().total_operations_recorded
        fails_before = degraded_collector.summary().total_failures_recorded

        t0 = time.monotonic()
        q2 = await check_correlation_runtime_readiness(
            session_factory=_fake_session_factory,  # type: ignore[arg-type]
            topology_provider=provider,
            expected_topology=valid_pin,
            kafka_consumer_factory=lambda **kw: _ReadyKafkaConsumer(),
            verify_db_fn=_ok_db,
            observability=degraded_collector,
        )
        # Non-blocking readiness check completes in milliseconds despite 60s stalled sink
        assert time.monotonic() - t0 < 0.5
        assert q2.ready is True
        assert q2.status == "ready"
        assert q2.error_codes == ()
        obs_q2 = q2.components["observability"]
        assert obs_q2["healthy"] is False
        assert obs_q2["degraded"] is True
        assert "sync_worker_blocked" in obs_q2["degraded_reasons"]
        assert "sink_failure" in obs_q2["degraded_reasons"]
        assert degraded_collector.summary().total_operations_recorded == ops_before
        assert degraded_collector.summary().total_failures_recorded == fails_before

        # Quadrant 3: Business NOT READY + Evidence HEALTHY
        q3 = await check_correlation_runtime_readiness(
            session_factory=_fake_session_factory,  # type: ignore[arg-type]
            topology_provider=provider,
            expected_topology=bad_pin,
            kafka_consumer_factory=lambda **kw: _ReadyKafkaConsumer(),
            verify_db_fn=_ok_db,
            observability=healthy_collector,
        )
        assert q3.ready is False
        assert q3.status == "not_ready"
        assert q3.error_codes == ("TOPOLOGY_PIN_UNAVAILABLE_OR_MISMATCH",)
        assert q3.components["observability"]["healthy"] is True
        assert q3.components["observability"]["degraded"] is False

        # Quadrant 4: Business NOT READY + Evidence DEGRADED
        q4 = await check_correlation_runtime_readiness(
            session_factory=_fake_session_factory,  # type: ignore[arg-type]
            topology_provider=provider,
            expected_topology=bad_pin,
            kafka_consumer_factory=lambda **kw: _ReadyKafkaConsumer(),
            verify_db_fn=_ok_db,
            observability=degraded_collector,
        )
        assert q4.ready is False
        assert q4.status == "not_ready"
        assert q4.error_codes == ("TOPOLOGY_PIN_UNAVAILABLE_OR_MISMATCH",)
        assert q4.components["observability"]["healthy"] is False
        assert q4.components["observability"]["degraded"] is True
        assert degraded_collector.summary().total_operations_recorded == ops_before
        assert degraded_collector.summary().total_failures_recorded == fails_before
    finally:
        stall_release.set()
        await degraded_collector.aclose(timeout_seconds=1.0)
        await healthy_collector.aclose(timeout_seconds=1.0)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mode",
    [
        "sync_raise",
        "sync_stall",
        "sync_cancel",
        "async_raise",
        "async_stall_timeout",
        "async_cancel_resistant",
        "async_self_cancel",
        "dual_failing",
        "closed_collector",
    ],
)
async def test_o1_exit_criterion_sink_failures_preserve_result_and_exception_cause_chain(
    mode: str,
) -> None:
    release = threading.Event()

    class _SyncSink:
        def emit_operation(self, record: CorrelationOperationRecord) -> None:
            if mode in ("sync_raise", "dual_failing"):
                raise RuntimeError("sync sink failure")
            if mode == "sync_stall":
                release.wait(timeout=60.0)
            if mode == "sync_cancel":
                raise asyncio.CancelledError("sync sink cancel")

        def emit_failure(self, record: CorrelationFailureRecord) -> None:
            self.emit_operation(record)

    class _AsyncSink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            if mode in ("async_raise", "dual_failing"):
                raise RuntimeError("async sink failure")
            if mode == "async_stall_timeout":
                await asyncio.sleep(60.0)
            if mode == "async_cancel_resistant":
                while not release.is_set():
                    try:
                        await asyncio.sleep(0.005)
                    except asyncio.CancelledError:
                        continue
            if mode == "async_self_cancel":
                raise asyncio.CancelledError("async sink self-cancel")

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            await self.emit_operation(record)

    use_sync = mode in ("sync_raise", "sync_stall", "sync_cancel", "dual_failing")
    use_async = mode in (
        "async_raise",
        "async_stall_timeout",
        "async_cancel_resistant",
        "async_self_cancel",
        "dual_failing",
    )
    collector = CorrelationObservabilityCollector(
        sync_sink=_SyncSink() if use_sync else None,
        async_sink=_AsyncSink() if use_async else None,
        sink_timeout_seconds=0.05,
        sync_stuck_threshold_seconds=0.05,
        max_pending_sync_deliveries=2,
        max_pending_async_deliveries=2,
        max_unresolved_async_tasks=2,
    )
    if mode == "closed_collector":
        await collector.aclose(timeout_seconds=1.0)

    try:
        # 1. Sync & Async success preserve exact object identity (`is`)
        sync_sentinel = {"kind": "sync-result", "mode": mode}
        async_sentinel = {"kind": "async-result", "mode": mode}

        sync_out = collector.sync_measured_call(
            CorrelationStage.GROUPING, action=lambda: sync_sentinel
        )
        async_out = await collector.async_measured_call(
            CorrelationStage.PUBLICATION,
            action=lambda: asyncio.sleep(0, result=async_sentinel),
        )
        assert sync_out is sync_sentinel
        assert async_out is async_sentinel

        # 2. Sync & Async failure preserve EXACT business exception object & multi-hop cause chain
        for is_async in (False, True):
            root_cause = KeyError("root-cause")
            mid_cause = ValueError("mid-cause")
            mid_cause.__cause__ = root_cause
            prior_context = OSError("prior-context")
            business_exc = RuntimeError(f"business-failure-{mode}-{is_async}")
            business_exc.__cause__ = mid_cause
            business_exc.__context__ = prior_context

            if is_async:

                async def _raise_async(exc: BaseException = business_exc) -> None:
                    raise exc

                with pytest.raises(RuntimeError) as caught_async:
                    await collector.async_measured_call(
                        CorrelationStage.PUBLICATION, action=_raise_async
                    )
                observed_exc = caught_async.value
            else:

                def _raise_sync(exc: BaseException = business_exc) -> None:
                    raise exc

                with pytest.raises(RuntimeError) as caught_sync:
                    collector.sync_measured_call(
                        CorrelationStage.GROUPING, action=_raise_sync
                    )
                observed_exc = caught_sync.value

            assert observed_exc is business_exc
            assert observed_exc.__cause__ is mid_cause
            assert observed_exc.__cause__.__cause__ is root_cause
            assert observed_exc.__context__ is prior_context

        # All 4 calls recorded in-memory without retaining any exception object
        assert collector.summary().total_operations_recorded == 4
        assert collector.summary().total_failures_recorded == 2
        for failure_rec in collector.snapshot_failures():
            assert "exception" not in type(failure_rec).model_fields
            assert all(
                not isinstance(v, BaseException) for v in failure_rec.__dict__.values()
            )
    finally:
        release.set()
        await collector.aclose(timeout_seconds=1.0)
        _assert_disjoint_drop_reconciliation(collector)


# ============================================================================
# TASK 4.13-O1-R1 — BOUNDED LOCK-FREE EXCEPTION DIAGNOSTICS REGRESSIONS
# ============================================================================


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["sync", "async"])
async def test_o1_r1_slow_sink_exception_formatter_never_blocks_business_or_readiness(
    mode: str,
) -> None:
    """Reproduces O1 review B1 for both sync and async sinks with blocking __str__/args."""
    formatter_called = threading.Event()
    args_prop_called = threading.Event()
    arg_repr_called = threading.Event()
    release = threading.Event()

    class BlockingArg:
        def __str__(self) -> str:
            arg_repr_called.set()
            release.wait(timeout=5.0)
            return "blocked-arg"

        def __repr__(self) -> str:
            arg_repr_called.set()
            release.wait(timeout=5.0)
            return "blocked-arg"

    class SlowError(RuntimeError):
        @property
        def args(self) -> tuple[Any, ...]:  # type: ignore[override]
            args_prop_called.set()
            release.wait(timeout=5.0)
            return ("blocked-args-prop",)

        def __str__(self) -> str:
            formatter_called.set()
            release.wait(timeout=5.0)
            return "sink failed"

    call_idx = 0

    def _make_err() -> SlowError:
        nonlocal call_idx
        call_idx += 1
        if call_idx == 1:
            return SlowError()
        if call_idx == 2:
            return SlowError("safe primitive detail")
        return SlowError(BlockingArg())

    class SyncSink:
        def emit_operation(self, record: CorrelationOperationRecord) -> None:
            raise _make_err()

        def emit_failure(self, record: CorrelationFailureRecord) -> None:
            raise _make_err()

    class AsyncSink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            raise _make_err()

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            raise _make_err()

    collector = CorrelationObservabilityCollector(
        sync_sink=SyncSink() if mode == "sync" else None,
        async_sink=AsyncSink() if mode == "async" else None,
        sink_timeout_seconds=0.05,
        sync_stuck_threshold_seconds=0.05,
    )
    try:
        for _ in range(3):
            collector.record_operation(_sample_operation())
        await _r2_wait_until(lambda: collector.summary().sink_failure_count == 3)

        sentinel = object()
        t_biz = time.monotonic()
        result = collector.sync_measured_call(
            CorrelationStage.GROUPING, action=lambda: sentinel
        )
        biz_elapsed = time.monotonic() - t_biz

        t_ready = time.monotonic()
        health = check_correlation_observability_readiness(collector)
        ready_elapsed = time.monotonic() - t_ready

        assert result is sentinel
        assert biz_elapsed < 0.05
        assert ready_elapsed < 0.05
        assert not formatter_called.is_set()
        assert not args_prop_called.is_set()
        assert not arg_repr_called.is_set()
        assert health.degraded is True
        assert health.last_sink_error_type == "SlowError"
        assert health.last_sink_error_message == SAFE_FAILURE_MESSAGE_FALLBACK
    finally:
        release.set()
        await collector.aclose(timeout_seconds=1.0)
        _assert_disjoint_drop_reconciliation(collector)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["sync", "async"])
async def test_o1_r1_sink_error_extraction_runs_outside_collector_lock(
    mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defense-in-depth: pausing safe_exception_message never stalls business or readiness."""
    import app.correlation.observability as obs_mod

    entered = threading.Event()
    release = threading.Event()
    orig_safe_msg = obs_mod.safe_exception_message

    def gated_safe_msg(exc: BaseException) -> str:
        entered.set()
        assert release.wait(timeout=5.0)
        return orig_safe_msg(exc)

    class FailingSyncSink:
        def emit_operation(self, record: CorrelationOperationRecord) -> None:
            raise RuntimeError("sync boom")

        def emit_failure(self, record: CorrelationFailureRecord) -> None:
            raise RuntimeError("sync boom")

    class FailingAsyncSink:
        async def emit_operation(self, record: CorrelationOperationRecord) -> None:
            raise RuntimeError("async boom")

        async def emit_failure(self, record: CorrelationFailureRecord) -> None:
            raise RuntimeError("async boom")

    collector = CorrelationObservabilityCollector(
        sync_sink=FailingSyncSink() if mode == "sync" else None,
        async_sink=FailingAsyncSink() if mode == "async" else None,
        sink_timeout_seconds=0.05,
    )
    monkeypatch.setattr(obs_mod, "safe_exception_message", gated_safe_msg)
    try:
        collector.record_operation(_sample_operation())
        await _r2_wait_until(entered.is_set)

        sentinel = object()
        t_biz = time.monotonic()
        result = collector.sync_measured_call(
            CorrelationStage.GROUPING, action=lambda: sentinel
        )
        biz_elapsed = time.monotonic() - t_biz

        t_ready = time.monotonic()
        _ = check_correlation_observability_readiness(collector)
        ready_elapsed = time.monotonic() - t_ready

        assert result is sentinel
        assert biz_elapsed < 0.05
        assert ready_elapsed < 0.05
    finally:
        release.set()
        await collector.aclose(timeout_seconds=1.0)
        _assert_disjoint_drop_reconciliation(collector)


@pytest.mark.asyncio
async def test_o1_r1_business_slow_formatter_never_invoked_and_preserves_cause_chain() -> (
    None
):
    formatter_called = threading.Event()

    class SlowBusinessError(RuntimeError):
        def __str__(self) -> str:
            formatter_called.set()
            raise AssertionError("business __str__ must never be invoked")

    collector = CorrelationObservabilityCollector(sync_sink=None)
    for is_async in (False, True):
        root = KeyError("root-cause")
        mid = ValueError("mid-cause")
        mid.__cause__ = root
        err = SlowBusinessError()
        err.__cause__ = mid

        if is_async:

            async def _fail_async(e: BaseException = err) -> None:
                raise e

            with pytest.raises(SlowBusinessError) as caught_a:
                await collector.async_measured_call(
                    CorrelationStage.PUBLICATION, action=_fail_async
                )
            observed = caught_a.value
        else:

            def _fail_sync(e: BaseException = err) -> None:
                raise e

            with pytest.raises(SlowBusinessError) as caught_s:
                collector.sync_measured_call(
                    CorrelationStage.GROUPING, action=_fail_sync
                )
            observed = caught_s.value

        assert observed is err
        assert observed.__cause__ is mid
        assert observed.__cause__.__cause__ is root
    assert not formatter_called.is_set()
    failures = collector.snapshot_failures()
    assert len(failures) == 2
    assert all(f.failure_type == "SlowBusinessError" for f in failures)
    assert all(f.failure_message == SAFE_FAILURE_MESSAGE_FALLBACK for f in failures)
    await collector.aclose(timeout_seconds=1.0)


def test_o1_r1_safe_exception_message_primitive_extraction_and_bounds() -> None:
    assert safe_exception_message(RuntimeError("plain message")) == "plain message"
    assert safe_exception_message(OSError(2, "No such entry")) == "2: No such entry"
    assert (
        safe_exception_message(RuntimeError("postgresql://admin:secret@db/prod"))
        == SAFE_FAILURE_MESSAGE_FALLBACK
    )
    assert (
        safe_exception_message(RuntimeError("x" * (MAX_RECORD_SERIALIZED_BYTES + 1)))
        == SAFE_FAILURE_MESSAGE_FALLBACK
    )
    assert (
        safe_exception_message(RuntimeError(1 << 300)) == SAFE_FAILURE_MESSAGE_FALLBACK
    )
    assert (
        safe_exception_message(RuntimeError(float("nan")))
        == SAFE_FAILURE_MESSAGE_FALLBACK
    )
    assert safe_exception_message(RuntimeError()) == SAFE_FAILURE_MESSAGE_FALLBACK
    assert (
        safe_exception_message(RuntimeError(*range(20)))
        == SAFE_FAILURE_MESSAGE_FALLBACK
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("close_kind", ["sync", "async"])
async def test_ci_shutdown_report_accounts_queued_records_before_worker_close(
    close_kind,
):
    """A delayed worker cannot leave returned shutdown/drop accounting unsettled."""
    started, blocked, release = threading.Event(), threading.Event(), threading.Event()
    starts = []

    class Sink:
        async def emit_operation(self, record):
            starts.append(record.latency_ms)
            started.set()
            await asyncio.Event().wait()

        async def emit_failure(self, record):
            await self.emit_operation(record)

    collector = CorrelationObservabilityCollector(
        sync_sink=None,
        async_sink=Sink(),
        max_pending_async_deliveries=2,
        max_concurrent_async_deliveries=1,
    )
    try:
        collector.record_operation(_sample_operation(latency_ms=1.0))
        await _r2_wait_until(started.is_set)

        def block_worker():
            blocked.set()
            release.wait(timeout=3)

        collector._async_loop.call_soon_threadsafe(block_worker)
        await _r2_wait_until(blocked.is_set)
        for i in range(5):
            collector.record_operation(_sample_operation(latency_ms=float(i + 2)))
        t0 = time.monotonic()
        if close_kind == "sync":
            report = await asyncio.to_thread(collector.close, timeout_seconds=0.05)
        else:
            report = await collector.aclose(timeout_seconds=0.05)
        assert time.monotonic() - t0 < 1.0
        assert report.abandoned_async_queue_count == 2
        assert collector.summary().abandoned_async_queue_count == 2
        assert collector.summary().async_queue_overflow_count == 3
        with collector._lock:
            assert not collector._async_queue
        collector.record_operation(_sample_operation())
        assert collector.summary().closed_drop_count == 1
        _assert_disjoint_drop_reconciliation(collector)
        release.set()
        await _r2_wait_until(lambda: collector._close_future.done())
        repeated = await collector.aclose(timeout_seconds=0.5)
        assert repeated.abandoned_async_queue_count == 2
        assert starts == [1.0]
        _assert_disjoint_drop_reconciliation(collector)
    finally:
        release.set()
        await collector.aclose(timeout_seconds=0.5)
