"""C1 pure contracts and independent receiving-boundary regressions.

No runtime, checkpoint SQL, broker, provider queries or migration is executed.
"""

from __future__ import annotations

import ast
import base64
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from uuid import UUID

from pydantic import ValidationError
import pytest

from app.rca import runtime_contracts as rc
from app.rca.context import RCAContextAssemblyResult, serialize_context_assembly_result
from app.rca.models import AnalysisStatus

BACKEND = Path(__file__).resolve().parents[1]
ORACLES = BACKEND / "tests/fixtures/rca_runtime_oracles.json"
T0 = datetime(2026, 12, 10, 0, 0, tzinfo=timezone.utc)
REQUEST = UUID("11111111-1111-4111-8111-111111111111")
ANALYSIS = UUID("22222222-2222-4222-8222-222222222222")
INVOCATION = UUID("33333333-3333-4333-8333-333333333333")
FP = "1" * 64


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _json(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


@pytest.fixture(scope="module")
def fixture_data():
    return json.loads(ORACLES.read_bytes())


@pytest.fixture(scope="module")
def assembly():
    # Original frozen R01 inputs, independent of the new implementation.
    source = json.loads(
        (BACKEND / "tests/fixtures/rca_explanation_oracles.json").read_bytes()
    )
    return RCAContextAssemblyResult.model_validate_json(
        _json(source["retained_runtime_references"][0]["given"]["assembly"])
    )


@pytest.fixture
def wire(fixture_data):
    oracle = fixture_data["wire_oracles"]["FIX-01-REV1"]
    return rc.RuntimeWireRecord(
        coordinate=rc.RuntimeCoordinate(partition=0, offset=100),
        key=oracle["kafka_key_utf8"].encode(),
        # C1 treats value as opaque original bytes. RT1 owns semantic decoding.
        value=b'{"opaque":"structural-only"}',
        headers=tuple((k, v.encode()) for k, v in oracle["kafka_headers"]),
    )


@pytest.fixture
def delivery(wire, assembly):
    return rc.RuntimeDeliveryPin(
        coordinate=wire.coordinate,
        publication_event_id=UUID("44444444-4444-4444-8444-444444444444"),
        source=assembly.context.source,
        execution=assembly.admitted.rca_input.execution,
        wire=rc.compute_runtime_wire_identity(wire),
        correlation_config_fingerprint="2" * 64,
        blast_policy_fingerprint="3" * 64,
        expected_producer_version="phase4-incident-publisher/1.0",
    )


@pytest.fixture
def plan(delivery):
    return rc.ControlledRCAInvocation(
        invocation_id=INVOCATION,
        trusted_tenant_id=delivery.source.tenant_id,
        trusted_environment=delivery.source.environment,
        host_id="approved-host-01",
        cluster_id="isolated-kafka-01",
        consumer_group="controlled-rca-01",
        partition=0,
        start_offset=100,
        end_offset_exclusive=101,
        limits=rc.RuntimeLimits(),
        deliveries=(delivery,),
    )


@pytest.fixture
def bundle():
    return rc.RuntimeSourceBundle(
        files=(
            rc.SourceFilePin(path="backend/app/rca/runtime_contracts.py", sha256=FP),
        )
    )


@pytest.fixture
def authority(plan, bundle):
    return rc.TrustedRuntimeAuthority(
        operator_id="controlled-operator",
        tenant_id=plan.trusted_tenant_id,
        environment=plan.trusted_environment,
        host_id=plan.host_id,
        cluster_id=plan.cluster_id,
        consumer_group=plan.consumer_group,
        expected_plan_sha256=_sha(_json(plan.model_dump(mode="json"))),
        expected_executor_bundle_sha256=_sha(_json(bundle.model_dump(mode="json"))),
    )


@pytest.fixture
def checkpoint(wire, assembly):
    raw = serialize_context_assembly_result(assembly)
    headers = tuple((k, _b64(v)) for k, v in wire.headers)
    original = dict(
        original_key_base64=_b64(wire.key),
        original_value_base64=_b64(wire.value),
        original_headers_base64=headers,
    )
    body = rc.RuntimeCheckpointPayload(
        **original,
        original_wire_sha256=_sha(_json(original)),
        serialized_context_assembly_base64=_b64(raw),
        policy_fingerprint=assembly.admitted.policy_fingerprint,
        admitted_context_fingerprint=assembly.admitted.admitted_context_fingerprint,
        assembly_fingerprint=_sha(raw),
        source_bundle_sha256=assembly.admitted.rca_input.execution.executed_source_bundle_sha256,
    )
    record = rc.RuntimeCheckpointRecord(
        tenant_id=assembly.context.source.tenant_id,
        request_id=REQUEST,
        incident_id=assembly.context.source.incident_id,
        incident_revision=assembly.context.source.incident_revision,
        context_fingerprint=assembly.context.context_fingerprint,
        assembly_fingerprint=_sha(raw),
        source_bundle_sha256=body.source_bundle_sha256,
        checkpoint_bytes=_json(body.model_dump(mode="json")),
        created_at=T0,
    )
    pins = rc.RuntimeCheckpointPins(
        request_id=REQUEST,
        source=assembly.context.source,
        context_fingerprint=assembly.context.context_fingerprint,
        assembly_fingerprint=_sha(raw),
        execution=assembly.admitted.rca_input.execution,
        wire=rc.compute_runtime_wire_identity(wire),
    )
    return body, record, pins


def _terminal(outcome=rc.DeliveryOutcome.COMMITTED_RESULT, offset=100, **updates):
    values = dict(
        coordinate=rc.RuntimeCoordinate(partition=0, offset=offset),
        outcome=outcome,
        request_id=REQUEST,
        analysis_id=ANALYSIS,
        generation=1,
        result_fingerprint=FP,
        terminal_analysis_status=AnalysisStatus.COMPLETE,
        offset_commit_eligible=outcome in rc.SETTLEABLE_OUTCOMES,
    )
    values.update(updates)
    return rc.RuntimeDeliveryResult(**values)


def _run(**updates):
    values = dict(
        invocation_id=INVOCATION,
        status="COMPLETE",
        deliveries=(_terminal(),),
        resources=(),
        elapsed_ns=1_000_000_000,
        deadline_exceeded=False,
        cleanup_complete=True,
        limits=rc.RuntimeLimits(),
        start_position=100,
        confirmed_next_offset=101,
        wire_bytes_consumed=1000,
    )
    values.update(updates)
    return rc.RuntimeRunResult(**values)


def test_frozen_oracle_portability_and_independent_wire_expected_values(fixture_data):
    # Standalone CI has no workspace authority tree; pin the copied file's bytes.
    assert _sha(ORACLES.read_bytes().replace(b"\r\n", b"\n")) == (
        "2de496fc350f64ff42e210a3d8f646b31333b2da11565d4c4f2903f6dc21ecad"
    )
    assert len(fixture_data["fixtures"]) == 60
    assert len(fixture_data["retained_pipeline_oracles"]) == 14
    assert set(fixture_data["wire_oracles"]) == {
        "FIX-01-REV1",
        "FIX-01-REV1-NO-PRODUCER-VERSION",
        "FIX-01-REV2",
    }
    for w in fixture_data["wire_oracles"].values():
        assert w["kafka_key_bytes"] == len(w["kafka_key_utf8"].encode())
        assert w["kafka_topic"] == "aegis.incidents"
    original = Path("D:/AegisOps/outputs/Task_5.11-A1-evidence/05_fixture_oracles.json")
    if original.exists():
        assert ORACLES.read_bytes() == original.read_bytes()


def test_all_registered_contract_shapes_roundtrip_without_mutation(
    plan, bundle, wire, delivery, checkpoint
):
    body, record, _ = checkpoint
    failure = rc.RuntimeFailureRecord(
        reason=rc.RuntimeReason.INPUT_REJECTED, stage="INPUT", recoverable=False
    )
    resource = rc.RuntimeResourceState(
        name="consumer", acquired=True, stop_attempted=True, closed=True
    )
    contracts = [
        rc.RuntimeLimits(),
        wire.coordinate,
        wire,
        delivery.wire,
        delivery,
        plan,
        bundle.files[0],
        bundle,
        body,
        record,
        failure,
        _terminal(),
        resource,
        _run(),
    ]
    for item in contracts:
        before = item.model_dump(mode="json")
        raw = rc.serialize_runtime_contract(item)
        restored = rc.deserialize_runtime_contract(raw, type(item))
        assert restored == item and restored is not item
        assert item.model_dump(mode="json") == before
        assert rc.serialize_runtime_contract(restored) == raw


@pytest.mark.parametrize(
    "field", [k for k in rc.RuntimeLimits.model_fields if k != "schema_version"]
)
@pytest.mark.parametrize("bad", [True, False, 1.0, "1", None])
def test_all_bound_fields_reject_coercion(field, bad):
    with pytest.raises(ValidationError):
        rc.RuntimeLimits.model_validate({field: bad})


@pytest.mark.parametrize(
    "change",
    [
        {"max_consumed_records": 0},
        {"max_consumed_records": 33},
        {"max_cumulative_wire_bytes": 32 * 1024 * 1024 + 1},
        {"max_raw_record_bytes": 8 * 1024 * 1024 + 1},
        {"max_headers": 65},
        {"invocation_deadline_seconds": 61},
        {"claim_lease_seconds": 30},
        {"cleanup_reserved_seconds": 0},
        {"provider_initial_retries": 1},
        {"max_inflight_records": 2},
        {"max_assigned_partitions": 2},
        {"max_analysis_attempts_in_invocation_per_delivery": 2},
        {"invocation_deadline_seconds": 20},
        {"per_delivery_deadline_seconds": 5},
        {"provider_query_budget_seconds": 11},
        {"offset_commit_total_timeout_seconds": 4},
        {"poll_timeout_ms": 1001},
        {"offset_commit_retry_delay_ms": 0},
    ],
)
def test_impossible_or_unbounded_runtime_budget_rejects(change):
    with pytest.raises(ValidationError):
        rc.RuntimeLimits.model_validate(change)


def test_reduced_valid_budgets_and_defaults_match_frozen_contract():
    limits = rc.RuntimeLimits()
    assert limits.invocation_deadline_seconds == 60
    assert limits.claim_lease_seconds == limits.per_delivery_deadline_seconds + 5 == 35
    lower = rc.RuntimeLimits(
        invocation_deadline_seconds=20,
        readiness_max_seconds=2,
        per_delivery_deadline_seconds=10,
        provider_query_budget_seconds=5,
        max_consumed_records=2,
    )
    assert (
        rc.deserialize_runtime_contract(
            rc.serialize_runtime_contract(lower), rc.RuntimeLimits
        )
        == lower
    )


@pytest.mark.parametrize(
    "change",
    [
        {"partition": True},
        {"partition": -1},
        {"offset": True},
        {"offset": -1},
        {"offset": rc.MAX_INT64},
        {"topic": "other.topic"},
    ],
)
def test_transport_coordinates_are_strict_and_leave_room_for_next_offset(change):
    with pytest.raises(ValidationError):
        rc.RuntimeCoordinate.model_validate({"partition": 0, "offset": 0, **change})
    assert (
        rc.RuntimeCoordinate(partition=rc.MAX_INT32, offset=rc.MAX_INT64 - 1).offset + 1
        == rc.MAX_INT64
    )


@pytest.mark.parametrize(
    "name",
    [
        "../escape",
        "backend/tests/test_rca.py",
        "C:/secret.py",
        "backend/app/rca/../models.py",
        "backend\\app\\rca\\models.py",
        "backend/app/rca/models.json",
        "backend/app/rca/a.py\n",
    ],
)
def test_source_bundle_cannot_name_external_or_nonproduction_files(name):
    with pytest.raises(ValidationError):
        rc.SourceFilePin(path=name, sha256=FP)


def test_source_bundle_requires_unique_canonical_path_order(bundle):
    item = bundle.files[0]
    with pytest.raises(ValidationError):
        rc.RuntimeSourceBundle(files=(item, item))
    with pytest.raises(ValidationError):
        rc.RuntimeSourceBundle(
            files=(
                item,
                rc.SourceFilePin(path="backend/app/rca/identity.py", sha256=FP),
            )
        )


def test_explicit_operator_authorization_and_independent_plan_hash(
    plan, bundle, authority
):
    seen = []
    result = rc.validate_runtime_invocation(
        plan,
        authority=authority,
        authorization_verifier=lambda a: seen.append(a) is None,
        executor_bundle=bundle,
        actual_host_id=plan.host_id,
    )
    assert result == plan and result is not plan and seen == [authority]
    assert rc.serialize_runtime_contract(result) == _json(plan.model_dump(mode="json"))


@pytest.mark.parametrize("answer", [False, None, 1, "true", [], {}])
def test_operator_verifier_requires_exact_true(plan, bundle, authority, answer):
    with pytest.raises(rc.RuntimeContractError) as e:
        rc.validate_runtime_invocation(
            plan,
            authority=authority,
            authorization_verifier=lambda _: answer,
            executor_bundle=bundle,
            actual_host_id=plan.host_id,
        )
    assert e.value.reason is rc.RuntimeReason.AUTHORITY_REJECTED


@pytest.mark.parametrize(
    "field,value",
    [
        ("tenant_id", UUID("99999999-9999-4999-8999-999999999999")),
        ("environment", "foreign"),
        ("host_id", "other-host"),
        ("cluster_id", "other-cluster"),
        ("consumer_group", "other-group"),
        ("expected_plan_sha256", "9" * 64),
        ("expected_executor_bundle_sha256", "9" * 64),
    ],
)
def test_authority_binding_cannot_be_replaced_by_payload_mirrors(
    plan, bundle, authority, field, value
):
    with pytest.raises(rc.RuntimeContractError):
        rc.validate_runtime_invocation(
            plan,
            authority=replace(authority, **{field: value}),
            authorization_verifier=lambda _: True,
            executor_bundle=bundle,
            actual_host_id=plan.host_id,
        )


def test_verifier_exceptions_are_sanitized_and_unserialized(plan, bundle, authority):
    def deny(_):
        raise ValueError("postgres://secret-password@host:5432/db")

    with pytest.raises(rc.RuntimeContractError) as e:
        rc.validate_runtime_invocation(
            plan,
            authority=authority,
            authorization_verifier=deny,
            executor_bundle=bundle,
            actual_host_id=plan.host_id,
        )
    assert "password" not in str(e.value) and "postgres" not in str(e.value)
    with pytest.raises(rc.RuntimeContractError):
        rc.serialize_runtime_contract(authority)


@pytest.mark.parametrize(
    "field,value",
    [
        ("host_id", "wrong-host"),
        ("start_offset", 101),
        ("end_offset_exclusive", 100),
        ("partition", 1),
        ("trusted_environment", "foreign"),
    ],
)
def test_unsafe_plan_copy_cannot_cross_public_boundary(
    plan, bundle, authority, field, value
):
    mutant = plan.model_copy(update={field: value})
    with pytest.raises(rc.RuntimeContractError):
        rc.validate_runtime_invocation(
            mutant,
            authority=authority,
            authorization_verifier=lambda _: True,
            executor_bundle=bundle,
            actual_host_id=plan.host_id,
        )


def test_delivery_plan_rejects_duplicate_unordered_and_conflicting_publications(
    plan, delivery
):
    later = delivery.model_copy(
        update={"coordinate": rc.RuntimeCoordinate(partition=0, offset=102)}
    )
    value = plan.model_dump(mode="python")
    for items in [
        (delivery, delivery),
        (later, delivery),
        (
            delivery,
            later.model_copy(
                update={
                    "execution": delivery.execution.model_copy(
                        update={"algorithm_version": "changed"}
                    )
                }
            ),
        ),
        (delivery, later.model_copy(update={"publication_event_id": ANALYSIS})),
    ]:
        with pytest.raises(ValidationError):
            rc.ControlledRCAInvocation.model_validate(
                {**value, "end_offset_exclusive": 103, "deliveries": items}
            )


def test_duplicate_transport_delivery_preserves_semantic_pins(plan, delivery):
    later = delivery.model_copy(
        update={"coordinate": rc.RuntimeCoordinate(partition=0, offset=102)}
    )
    accepted = rc.ControlledRCAInvocation.model_validate(
        {
            **plan.model_dump(mode="python"),
            "end_offset_exclusive": 103,
            "deliveries": (delivery, later),
        }
    )
    assert (
        accepted.deliveries[0].publication_event_id
        == accepted.deliveries[1].publication_event_id
    )
    assert accepted.deliveries[0].execution == accepted.deliveries[1].execution


def test_executor_bundle_is_not_silently_substituted_into_admitted_analysis(
    plan, bundle, authority
):
    assert (
        plan.deliveries[0].execution.executed_source_bundle_sha256
        != authority.expected_executor_bundle_sha256
    )
    assert (
        rc.validate_runtime_invocation(
            plan,
            authority=authority,
            authorization_verifier=lambda _: True,
            executor_bundle=bundle,
            actual_host_id=plan.host_id,
        )
        .deliveries[0]
        .execution
        == plan.deliveries[0].execution
    )


def test_original_wire_digest_and_canonical_base64_roundtrip(wire, delivery):
    actual = rc.compute_runtime_wire_identity(wire)
    original = dict(
        original_key_base64=_b64(wire.key),
        original_value_base64=_b64(wire.value),
        original_headers_base64=[(k, _b64(v)) for k, v in wire.headers],
    )
    assert actual.wire_sha256 == _sha(_json(original))
    assert actual.key_sha256 == _sha(wire.key) and actual.value_sha256 == _sha(
        wire.value
    )
    restored = rc.deserialize_runtime_contract(
        rc.serialize_runtime_contract(wire), rc.RuntimeWireRecord
    )
    assert restored == wire
    assert (
        rc.validate_runtime_delivery(wire, expected=delivery, limits=rc.RuntimeLimits())
        == wire
    )


@pytest.mark.parametrize(
    "name", ["FIX-01-REV1", "FIX-01-REV1-NO-PRODUCER-VERSION", "FIX-01-REV2"]
)
def test_all_original_header_variants_match_independent_byte_counts(
    fixture_data, delivery, name
):
    oracle = fixture_data["wire_oracles"][name]
    wire = rc.RuntimeWireRecord(
        coordinate=delivery.coordinate,
        key=oracle["kafka_key_utf8"].encode(),
        value=b"opaque-structural-only",
        headers=tuple((k, v.encode()) for k, v in oracle["kafka_headers"]),
    )
    assert (
        sum(len(k.encode()) + len(v) for k, v in wire.headers)
        == oracle["kafka_headers_total_bytes"]
    )
    assert len(wire.key) == oracle["kafka_key_bytes"]
    pin = delivery.model_copy(
        update={
            "wire": rc.compute_runtime_wire_identity(wire),
            "expected_producer_version": oracle["producer_version"],
        }
    )
    assert (
        rc.validate_runtime_delivery(wire, expected=pin, limits=rc.RuntimeLimits())
        == wire
    )


@pytest.mark.parametrize(
    "mutation",
    ["duplicate", "reordered", "missing", "unknown", "nonutf8", "value-too-large"],
)
def test_existing_exact_header_guards_cannot_be_bypassed(wire, mutation):
    headers = wire.headers
    if mutation == "duplicate":
        headers = (headers[0],) + headers
    elif mutation == "reordered":
        headers = tuple(reversed(headers))
    elif mutation == "missing":
        headers = headers[1:]
    elif mutation == "unknown":
        headers = headers[:-1] + (("authorization", b"untrusted"),)
    elif mutation == "nonutf8":
        headers = (headers[0], ("scenario_id", b"\xff")) + headers[2:]
    else:
        headers = headers[:-1] + ((headers[-1][0], b"x" * 257),)
    with pytest.raises(rc.RuntimeContractError):
        rc.serialize_runtime_contract(wire.model_copy(update={"headers": headers}))


@pytest.mark.parametrize(
    "field,value",
    [
        ("key", b"x" * 513),
        ("value", b"x" * (rc.MAX_KAFKA_VALUE_BYTES + 1)),
        ("key", bytearray(b"key")),
        ("value", "not-bytes"),
    ],
    ids=["oversized-key", "oversized-value", "mutable-key", "text-value"],
)
def test_publisher_limits_are_lower_than_invocation_preparse_cap(wire, field, value):
    with pytest.raises(rc.RuntimeContractError):
        rc.serialize_runtime_contract(wire.model_copy(update={field: value}))


def test_wire_pins_and_tighter_invocation_cap_are_independent(wire, delivery):
    with pytest.raises(rc.RuntimeContractError):
        rc.validate_runtime_delivery(
            wire.model_copy(update={"value": b"mutated"}),
            expected=delivery,
            limits=rc.RuntimeLimits(),
        )
    with pytest.raises(rc.RuntimeContractLimitError):
        rc.validate_runtime_delivery(
            wire, expected=delivery, limits=rc.RuntimeLimits(max_raw_record_bytes=1)
        )


def test_checkpoint_has_exact_schema_and_preserves_measured_assembly(
    checkpoint, assembly
):
    body, record, pins = checkpoint
    assert len(rc.RuntimeCheckpointPayload.model_fields) == 9
    assert len(rc.RuntimeCheckpointRecord.model_fields) == 10
    decoded = rc.deserialize_runtime_contract(
        rc.serialize_runtime_contract(record), rc.RuntimeCheckpointRecord
    )
    restored = rc.restore_runtime_checkpoint(decoded, expected=pins)
    assert restored == assembly and restored is not assembly
    assert serialize_context_assembly_result(restored) == base64.b64decode(
        body.serialized_context_assembly_base64
    )
    assert restored.diagnostics == assembly.diagnostics
    assert restored.elapsed_assembly_ns == assembly.elapsed_assembly_ns


@pytest.mark.parametrize(
    "field,value",
    [
        ("request_id", ANALYSIS),
        ("tenant_id", UUID("99999999-9999-4999-8999-999999999999")),
        ("incident_id", ANALYSIS),
        ("incident_revision", 2),
        ("context_fingerprint", "9" * 64),
        ("assembly_fingerprint", "9" * 64),
        ("source_bundle_sha256", "9" * 64),
        ("checkpoint_schema_version", "rca-runtime-checkpoint/2.0"),
    ],
)
def test_checkpoint_mutations_reject_even_unsafe_model_copies(checkpoint, field, value):
    _, record, pins = checkpoint
    with pytest.raises(rc.RuntimeContractError):
        rc.restore_runtime_checkpoint(
            record.model_copy(update={field: value}), expected=pins
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("request_id", ANALYSIS),
        ("context_fingerprint", "9" * 64),
        ("assembly_fingerprint", "9" * 64),
    ],
)
def test_checkpoint_requires_independent_expected_bindings(checkpoint, field, value):
    _, record, pins = checkpoint
    with pytest.raises(rc.RuntimeContractError) as e:
        rc.restore_runtime_checkpoint(record, expected=replace(pins, **{field: value}))
    assert e.value.reason is rc.RuntimeReason.RESTART_BINDING_CONFLICT


@pytest.mark.parametrize(
    "field",
    [
        "original_wire_sha256",
        "assembly_fingerprint",
        "policy_fingerprint",
        "admitted_context_fingerprint",
        "source_bundle_sha256",
    ],
)
def test_all_checkpoint_payload_pin_mirrors_are_validated(checkpoint, field):
    body, _, _ = checkpoint
    with pytest.raises(rc.RuntimeContractError):
        rc.serialize_runtime_contract(body.model_copy(update={field: "9" * 64}))


@pytest.mark.parametrize("encoded", ["YQ", "YR==", "YQ===", "Y Q==", "\nYQ==", "!!!!"])
def test_noncanonical_base64_is_not_laundered(checkpoint, encoded):
    body, _, _ = checkpoint
    with pytest.raises(rc.RuntimeContractError):
        rc.serialize_runtime_contract(
            body.model_copy(update={"original_key_base64": encoded})
        )


def test_checkpoint_rejects_missing_extra_and_noncanonical_body_keys(checkpoint):
    body, record, pins = checkpoint
    raw = body.model_dump(mode="json")
    mutants = [
        {**raw, "expected_root_cause": "database"},
        {k: v for k, v in raw.items() if k != "original_wire_sha256"},
    ]
    for value in mutants:
        with pytest.raises(rc.RuntimeContractError):
            rc.restore_runtime_checkpoint(
                record.model_copy(update={"checkpoint_bytes": _json(value)}),
                expected=pins,
            )
    with pytest.raises(rc.RuntimeContractError):
        rc.restore_runtime_checkpoint(
            record.model_copy(
                update={"checkpoint_bytes": b" " + record.checkpoint_bytes}
            ),
            expected=pins,
        )


@pytest.mark.parametrize(
    "raw",
    [
        b'{"max_consumed_records":1,"max_consumed_records":2}',
        b'{"max_consumed_records":NaN}',
        b'{"max_consumed_records":Infinity}',
        b"[]",
        b"null",
        b"{} trailing",
    ],
)
def test_json_duplicates_nonfinite_and_nonobjects_reject(raw):
    with pytest.raises(rc.RuntimeContractError):
        rc.deserialize_runtime_contract(raw, rc.RuntimeLimits)


def test_raw_decode_ceiling_and_unsupported_types_fail_before_work():
    with pytest.raises(rc.RuntimeContractLimitError):
        rc.deserialize_runtime_contract(
            b" " * (rc.MAX_SMALL_RUNTIME_BYTES + 1), rc.RuntimeLimits
        )
    for raw in ["{}", bytearray(b"{}"), memoryview(b"{}")]:
        with pytest.raises(rc.RuntimeContractError):
            rc.deserialize_runtime_contract(raw, rc.RuntimeLimits)
    with pytest.raises(rc.RuntimeContractError):
        rc.deserialize_runtime_contract(b"{}", rc.TrustedRuntimeAuthority)


@pytest.mark.parametrize("outcome", list(rc.DeliveryOutcome))
def test_settlement_closed_table_matches_independent_frozen_oracle(
    fixture_data, outcome
):
    settlement = {
        "COMMITTED_RESULT",
        "LINKED_EXISTING_RESULT",
        "RETURNED_RETAINED_RESULT",
        "TERMINAL_FAILED_COMMITTED",
        "HANDOFF_INELIGIBLE_AFTER_TERMINAL_RESULT",
    }
    is_terminal = (
        outcome.value in settlement
        or outcome is rc.DeliveryOutcome.OFFSET_COMMIT_UNCERTAIN
    )
    if is_terminal:
        status = (
            AnalysisStatus.FAILED
            if outcome is rc.DeliveryOutcome.TERMINAL_FAILED_COMMITTED
            else AnalysisStatus.COMPLETE
        )
        result = _terminal(outcome, terminal_analysis_status=status)
    else:
        result = rc.RuntimeDeliveryResult(
            coordinate=rc.RuntimeCoordinate(partition=0, offset=100),
            outcome=outcome,
            offset_commit_eligible=False,
        )
    assert result.offset_commit_eligible == (outcome.value in settlement)
    with pytest.raises(rc.RuntimeContractError):
        rc.serialize_runtime_contract(
            result.model_copy(
                update={"offset_commit_eligible": not result.offset_commit_eligible}
            )
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("request_id", None),
        ("analysis_id", None),
        ("generation", None),
        ("result_fingerprint", None),
        ("terminal_analysis_status", None),
        ("terminal_analysis_status", AnalysisStatus.SUPERSEDED),
    ],
)
def test_settleable_result_requires_all_durable_bindings(field, value):
    with pytest.raises(rc.RuntimeContractError):
        rc.serialize_runtime_contract(_terminal().model_copy(update={field: value}))


def test_retained_replay_has_no_queries_but_new_link_may_have_bound_context_query():
    with pytest.raises(ValidationError):
        _terminal(rc.DeliveryOutcome.RETURNED_RETAINED_RESULT, context_queries=1)
    assert (
        _terminal(
            rc.DeliveryOutcome.LINKED_EXISTING_RESULT, context_queries=1
        ).context_queries
        == 1
    )
    with pytest.raises(ValidationError):
        _terminal(rc.DeliveryOutcome.LINKED_EXISTING_RESULT, computation_invocations=1)


@pytest.mark.parametrize("next_offset", [0, 99, 102, rc.MAX_INT64])
def test_confirmed_offset_cannot_rewind_or_cross_unobserved_delivery(next_offset):
    with pytest.raises(ValidationError):
        _run(confirmed_next_offset=next_offset)


def test_compacted_gap_and_unsettled_prefix_match_independent_oracles(fixture_data):
    p = {f["id"]: f for f in fixture_data["fixtures"]}
    assert p["F511-15P"]["expected"]["commit_candidate"] == 103
    complete = _run(
        deliveries=(_terminal(offset=100), _terminal(offset=102)),
        confirmed_next_offset=103,
    )
    assert complete.confirmed_next_offset == 103
    unsettled = rc.RuntimeDeliveryResult(
        coordinate=rc.RuntimeCoordinate(partition=0, offset=100),
        outcome=rc.DeliveryOutcome.ALREADY_CLAIMED,
        offset_commit_eligible=False,
    )
    with pytest.raises(ValidationError):
        _run(
            status="STOPPED_UNSETTLED",
            deliveries=(unsettled, _terminal(offset=102)),
            confirmed_next_offset=103,
        )
    assert (
        _run(
            status="STOPPED_UNSETTLED",
            deliveries=(unsettled, _terminal(offset=102)),
            confirmed_next_offset=100,
        ).confirmed_next_offset
        == 100
    )


def test_deadline_overrun_is_recorded_not_clamped_or_hidden():
    with pytest.raises(ValidationError):
        _run(elapsed_ns=60_000_000_001)
    overrun = _run(
        status="DEADLINE_EXCEEDED", elapsed_ns=60_000_000_001, deadline_exceeded=True
    )
    assert overrun.elapsed_ns == 60_000_000_001
    assert (
        rc.deserialize_runtime_contract(
            rc.serialize_runtime_contract(overrun), rc.RuntimeRunResult
        )
        == overrun
    )


def test_cleanup_pending_retains_owned_resource_and_a_stop_attempt():
    owned = rc.RuntimeResourceState(
        name="consumer", acquired=True, stop_attempted=True, closed=False
    )
    pending = _run(
        status="STOPPED_CLEANUP_PENDING", cleanup_complete=False, resources=(owned,)
    )
    assert pending.resources[0].acquired and not pending.cleanup_complete
    for mutation in [
        {"cleanup_complete": True},
        {"status": "COMPLETE"},
        {"resources": (owned.model_copy(update={"stop_attempted": False}),)},
    ]:
        with pytest.raises(rc.RuntimeContractError):
            rc.serialize_runtime_contract(pending.model_copy(update=mutation))


def test_resource_and_run_counters_do_not_accept_boolean_or_duplicate_aliases():
    with pytest.raises(ValidationError):
        _run(elapsed_ns=True)
    with pytest.raises(ValidationError):
        _run(deliveries=(_terminal(), _terminal()))
    resource = rc.RuntimeResourceState(
        name="consumer", acquired=True, stop_attempted=True, closed=True
    )
    with pytest.raises(ValidationError):
        _run(resources=(resource, resource))
    with pytest.raises(ValidationError):
        rc.RuntimeResourceState(
            name="consumer", acquired=False, stop_attempted=True, closed=True
        )
    with pytest.raises(ValidationError):
        _run(deliveries=())


def test_failure_records_never_contain_messages_exception_objects_or_secrets():
    failure = rc.RuntimeFailureRecord(
        reason=rc.RuntimeReason.INPUT_REJECTED, stage="INPUT", recoverable=False
    )
    assert set(json.loads(rc.serialize_runtime_contract(failure))) == {
        "reason",
        "stage",
        "recoverable",
    }
    for extra in ["message", "exception", "dsn", "token", "traceback"]:
        with pytest.raises(ValidationError):
            rc.RuntimeFailureRecord.model_validate(
                {**failure.model_dump(), extra: RuntimeError("secret")}
            )


def test_c1_source_has_no_runtime_io_or_storage_implementation():
    path = BACKEND / "app/rca/runtime_contracts.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    forbidden = {
        "sqlalchemy",
        "asyncpg",
        "aiokafka",
        "httpx",
        "subprocess",
        "socket",
        "os",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not any(a.name.split(".")[0] in forbidden for a in node.names)
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in forbidden
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in {
                "execute",
                "commit",
                "begin",
                "rollback",
                "start",
                "stop",
                "query",
            }
