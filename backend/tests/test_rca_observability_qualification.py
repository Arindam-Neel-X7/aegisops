"""5.13-T1 independent mutations and native semantic-pair qualification.

Existing owner suites exercise all stages; these tests cross their trust boundaries.
Optional capture exports development inputs/results, never credentials or held-out truth.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.rca import observability as ob
from app.rca import observability_contracts as oc
from app.rca.config import RCAProviderId, RCAProviderTier, build_baseline_rca_policy
from app.rca import context as assembly_module
from app.rca.serialization import serialize_rca_contract
from tests import test_rca_observability as collector
from tests import test_rca_observability_compute as compute
from tests import test_rca_observability_context as context
from tests import test_rca_observability_contracts as contracts

UUID_B = "22222222-2222-4222-8222-222222222222"
HASH_B = "2" * 64
SCHEMA_CASES = contracts._ORACLES["schema_cases"]
STRICT_CASES = contracts._ORACLES["strict_raw_cases"]
REFERENCES = json.loads(compute.REFERENCE_PATH.read_bytes())[
    "retained_runtime_references"
]


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def plain(value: Any) -> Any:
    return json.loads(oc.serialize_observation_contract(value))


def authority_wire(value: Any) -> Any:
    """Capture the exact supplied join authorities, including raw bytes."""
    if isinstance(value, bytes):
        return {"raw_hex": value.hex()}
    if isinstance(value, dict):
        return {key: authority_wire(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [authority_wire(item) for item in value]
    if isinstance(value, oc.ObservationContract):
        return value.model_dump(mode="json")
    return value


@pytest.fixture(autouse=True)
def isolate_workers():
    collector.until(lambda: not ob._REGISTRY.collectors)
    yield
    for observer in tuple(ob._REGISTRY.collectors.values()):
        observer.close(remaining_seconds=0.0)
    collector.until(lambda: not ob._REGISTRY.collectors)
    collector.until(
        lambda: all(
            lane.worker is None
            or lane.worker.thread is None
            or not lane.worker.thread.is_alive()
            for lane in (ob._REGISTRY.sync, ob._REGISTRY.async_)
        )
    )


@pytest.fixture
def record(request):
    rows = []

    def append(**values):
        rows.append(values)

    yield append
    root = os.environ.get("AEGISOPS_T1_CAPTURE_DIR")
    if root:
        destination = Path(root)
        destination.mkdir(parents=True, exist_ok=True)
        key = hashlib.sha256(request.node.nodeid.encode()).hexdigest()
        with (destination / (key + ".json")).open("xb") as stream:
            stream.write(canonical(dict(node=request.node.nodeid, assertions=rows)))


def reject(work, record, **inputs):
    with pytest.raises(oc.ObservationContractError) as caught:
        work()
    # Public static diagnostics are safe. Never stringify arbitrary business errors.
    assert type(caught.value) is oc.ObservationContractError
    assert len(caught.value.args) == 1 and isinstance(caught.value.args[0], str)
    record(
        **inputs,
        result="REJECTED",
        diagnostic_type="ObservationContractError",
        diagnostic=caught.value.args[0],
    )


@pytest.mark.parametrize("case", SCHEMA_CASES, ids=lambda case: case["id"])
def test_frozen_schema_matrix_with_exact_input_capture(case, record):
    raw = canonical(case["payload"])
    cls = getattr(oc, case["schema"])
    if case["expected_valid"]:
        result = oc.deserialize_observation_contract(raw, cls)
        assert plain(result) == case["payload"]
        record(
            input=case,
            result="ACCEPTED",
            canonical_sha256=hashlib.sha256(raw).hexdigest(),
        )
    else:
        reject(
            lambda: oc.deserialize_observation_contract(raw, cls), record, input=case
        )


@pytest.mark.parametrize("case", STRICT_CASES, ids=lambda case: case["id"])
def test_strict_raw_bytes_with_exact_diagnostic(case, record):
    raw = (
        bytes.fromhex(case["raw_hex"])
        if "raw_hex" in case
        else case["raw_text"].encode()
    )
    reject(
        lambda: oc.deserialize_observation_contract(raw, oc.FieldAvailability),
        record,
        input=case,
        raw_hex=raw.hex(),
    )


@pytest.mark.parametrize(
    "axis",
    [
        "stage",
        "route",
        "parent",
        "attempt",
        "status",
        "timing",
        "type",
        "drop",
        "failure_link",
    ],
)
def test_operation_snapshot_mutations(axis, record):
    operation = contracts._operation()
    original = contracts._snapshot(operations=[operation])
    contracts.model("RCAObserverSnapshot", original)
    mutant = copy.deepcopy(original)
    row = mutant["operations"][0]
    if axis == "stage":
        row["operation"] = "phase6.agent_execute"
    elif axis == "route":
        row["route"] = "METRIC_READER"
    elif axis == "parent":
        row["parent_operation_id"] = contracts.avail(row["operation_id"])
    elif axis == "attempt":
        row["attempt_number"] = contracts.avail(1)
    elif axis == "status":
        row["status"] = "TIMEOUT"
    elif axis == "timing":
        row["elapsed_ns"] -= 1
    elif axis == "type":
        row["elapsed_ns"] = True
    elif axis == "drop":
        mutant["local_drop_counts"]["score.compute"] = contracts.avail(1)
    else:
        row["status"] = "FAILURE"
    # Recompute the byte mirror so inner semantic validation, not stale bytes,
    # rejects the mutated operation. Counter and dropped-record cases stay exact.
    mutant["retained_bytes"] = sum(len(canonical(r)) for r in mutant["operations"])
    reject(
        lambda: contracts.model("RCAObserverSnapshot", mutant),
        record,
        axis=axis,
        original=original,
        mutant=mutant,
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("tenant_id", UUID_B),
        ("environment", "foreign"),
        ("incident_id", UUID_B),
        ("incident_revision", 2),
        ("input_fingerprint", HASH_B),
        ("context_fingerprint", HASH_B),
        ("config_fingerprint", HASH_B),
        ("executed_source_bundle_sha256", HASH_B),
        ("code_revision", "2" * 40),
    ],
)
def test_independent_native_provenance_rejects_mirrored_tampering(field, value, record):
    raw = copy.deepcopy(contracts._EXAMPLES["RCAObservationProvenance"])
    raw[field] = contracts.avail(
        1
        if field == "incident_revision"
        else "fixture"
        if field == "environment"
        else "1" * 40
        if field == "code_revision"
        else "1" * 64
        if "fingerprint" in field or "sha256" in field
        else "11111111-1111-4111-8111-111111111111"
    )
    expected = contracts.model("RCAObservationProvenance", raw)
    oc.validate_provenance_bindings(expected, expected_native=expected)
    mutant = copy.deepcopy(raw)
    mutant[field] = contracts.avail(value)
    changed = contracts.model("RCAObservationProvenance", mutant)
    reject(
        lambda: oc.validate_provenance_bindings(changed, expected_native=expected),
        record,
        field=field,
        native=raw,
        mutant=mutant,
    )


@pytest.mark.parametrize(
    "axis",
    [
        "snapshot_bytes",
        "snapshot_reference",
        "receipt",
        "source",
        "counts",
        "cleanup",
        "operation_scope",
    ],
)
def test_reproduction_external_authority_mutations(axis, record):
    ledger, expected = contracts._bound_ledger(
        contracts._snapshot(operations=[contracts._operation()])
    )
    assert oc.validate_reproducibility_bindings(ledger, **expected) == ledger
    wrong = copy.deepcopy(expected)
    if axis == "snapshot_bytes":
        wrong["snapshot_bytes"]["right"] += b" "
    elif axis == "snapshot_reference":
        wrong["snapshot_references"]["right"] = wrong["snapshot_references"][
            "right"
        ].model_copy(update={"artifact_sha256": HASH_B})
    elif axis == "receipt":
        wrong["source_receipt_hashes"]["right"] = HASH_B
    elif axis == "source":
        wrong["expected_pins"]["code_pins"] = wrong["expected_pins"][
            "code_pins"
        ].model_copy(
            update={
                "right": wrong["expected_pins"]["code_pins"].right.model_copy(
                    update={
                        "code_revision": oc.FieldAvailability(
                            value="2" * 40, reason=None
                        )
                    }
                )
            }
        )
    elif axis == "counts":
        wrong["native_call_counts"]["right"]["score.compute"] = 2
    elif axis == "cleanup":
        wrong["expected_cleanup"]["right"] = wrong["expected_cleanup"][
            "right"
        ].model_copy(
            update={"expected_started": oc.FieldAvailability(value=1, reason=None)}
        )
    else:
        wrong["expected_operation_provenance"]["right"] = {}
    reject(
        lambda: oc.validate_reproducibility_bindings(ledger, **wrong),
        record,
        axis=axis,
        ledger=plain(ledger),
        original_authority=authority_wire(expected),
        mutated_authority=authority_wire(wrong),
        original_snapshot_hex=expected["snapshot_bytes"]["right"].hex(),
    )


@pytest.mark.parametrize("field", ["attempt_id", "request_id", "analysis_id"])
def test_native_attempt_join_rejects_foreign_existing_owner(field, record):
    raw = copy.deepcopy(contracts._EXAMPLES["RCAObservationProvenance"])
    raw.update(
        native_attempt_id=contracts.avail("33333333-3333-4333-8333-333333333333"),
        request_id=contracts.avail("44444444-4444-4444-8444-444444444444"),
        analysis_id=contracts.avail("55555555-5555-4555-8555-555555555555"),
    )
    provenance = contracts.model("RCAObservationProvenance", raw)
    native = {
        "attempt_id": raw["native_attempt_id"]["value"],
        "request_id": raw["request_id"]["value"],
        "analysis_id": raw["analysis_id"]["value"],
    }
    assert (
        oc.validate_provenance_bindings(
            provenance, expected_native=provenance, native_attempt=native
        )
        == provenance
    )
    mutant = {**native, field: UUID_B}
    reject(
        lambda: oc.validate_provenance_bindings(
            provenance, expected_native=provenance, native_attempt=mutant
        ),
        record,
        field=field,
        provenance=raw,
        original_native_attempt=native,
        mutant_native_attempt=mutant,
    )


@pytest.mark.parametrize(
    "field", ["key_sha256", "value_sha256", "headers_sha256", "wire_sha256"]
)
def test_delivery_wire_mirrors_cannot_override_independent_pin(field, record):
    raw = copy.deepcopy(
        next(case["payload"] for case in SCHEMA_CASES if case["id"] == "C513R1-039")
    )
    expected = contracts.model("RCAObservationProvenance", raw)
    changed = copy.deepcopy(raw)
    changed["delivery_reference"]["value"]["wire"][field] = HASH_B
    mutant = contracts.model("RCAObservationProvenance", changed)
    reject(
        lambda: oc.validate_provenance_bindings(mutant, expected_native=expected),
        record,
        field=field,
        native=raw,
        mutant=changed,
    )


@pytest.mark.parametrize(
    "axis",
    ["owner_id", "resource_id", "child_id", "launched_pid", "worker_pid", "completion"],
)
def test_resource_ownership_against_separate_native_journal(axis, record):
    native = copy.deepcopy(contracts._EXAMPLES["RCAResourceOwnershipRecord"])
    native.update(
        resource_kind="business_worker",
        child_id=contracts.avail("worker-a"),
        launched_pid=contracts.avail(123),
        worker_pid=contracts.avail(123),
    )
    resource = contracts.model("RCAResourceOwnershipRecord", native)
    ledger, expected = contracts._bound_ledger(contracts._snapshot(resources=[native]))
    # This is a typed join fixture, not a claim that PID 123 was actually launched.
    expected["expected_resources"] = {
        side: {resource.resource_id: resource} for side in ("left", "right")
    }
    assert oc.validate_reproducibility_bindings(ledger, **expected) == ledger
    mutant = copy.deepcopy(native)
    mutant[axis] = (
        contracts.avail(456)
        if axis.endswith("pid")
        else contracts.avail("foreign-worker")
        if axis == "child_id"
        else "PENDING"
        if axis == "completion"
        else UUID_B
    )
    wrong = copy.deepcopy(expected)
    changed = contracts.model("RCAResourceOwnershipRecord", mutant)
    wrong["expected_resources"]["right"] = {resource.resource_id: changed}
    reject(
        lambda: oc.validate_reproducibility_bindings(ledger, **wrong),
        record,
        axis=axis,
        original_native_journal=native,
        mutant_native_journal=mutant,
        ledger=plain(ledger),
    )


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda item: item["id"])
@pytest.mark.parametrize("mode", ["healthy", "sync_failure", "async_failure"])
def test_retained_checkpoint_pair_semantic_ledger(reference, mode, record):
    case = compute._build_case(reference)
    item = case[0]
    before = [
        compute.pc.serialize_persistence_contract(row)
        for row in (item.request, item.analysis_registration, item.bound_context)
    ]
    with compute._stage_journal() as baseline_journal:
        baseline = compute._compute(case)

    def sync_sink(_):
        raise ValueError("private diagnostic suppressed")

    async def async_sink(_):
        raise asyncio.CancelledError("private diagnostic suppressed")

    options = (
        {"sync_sink": sync_sink}
        if mode == "sync_failure"
        else {"async_sink": async_sink}
        if mode == "async_failure"
        else {}
    )
    observer = ob.RCAObserver(compute._cfg(), **options)
    try:
        with compute._stage_journal() as enabled_journal:
            observed = compute._compute(case, observer=observer)
        observer.close()
        snapshot = compute._snap(observer)
        expected_counts = dict.fromkeys(compute.ALL_SEVEN_I2_OPS, 1)
        assert baseline_journal == enabled_journal == expected_counts
        compute._assert_exact_counts(snapshot, expected_counts)
        assert snapshot.cardinality_status == "COMPLETE" and not snapshot.failures
        base_bytes = serialize_rca_contract(baseline.analysis)
        assert serialize_rca_contract(observed.analysis) == base_bytes
        assert (
            baseline.explanation_bundle.result.model_dump(mode="json")
            == reference["expected"]
        )
        assert (
            observed.analysis.result_fingerprint == baseline.analysis.result_fingerprint
        )
        assert before == [
            compute.pc.serialize_persistence_contract(row)
            for row in (item.request, item.analysis_registration, item.bound_context)
        ]
        record(
            fixture="F513-46",
            mode=mode,
            reference_id=reference["id"],
            native_checkpoint=compute.rc.serialize_runtime_contract(case[1]).hex(),
            baseline_journal=baseline_journal,
            enabled_journal=enabled_journal,
            aggregate_source_counts={k: 2 for k in expected_counts},
            independent_expected_result=reference["expected"],
            baseline_analysis=json.loads(base_bytes),
            observed_analysis=json.loads(serialize_rca_contract(observed.analysis)),
            retained_snapshot=plain(snapshot),
            result="MATCH",
            comparison_scope="FULL_NATIVE_ANALYSIS_BYTES",
            not_compared_as_semantic=["observer clock/IDs/timing/delivery diagnostics"],
            phase6_projection="NOT_INVOKED",
        )
    finally:
        observer.close(remaining_seconds=0.0)


def test_original_f513_47_impossible_policy_rejections(record):
    """Retain both fail-closed reproductions; this is NOT a passing F513-47 pair."""
    from app.rca.errors import RCASerializationError

    for variant in ("disabled_required", "reclassified_optional"):
        override = {"enabled": False}
        if variant == "reclassified_optional":
            override["tier"] = RCAProviderTier.OPTIONAL
        policy = context._policy_with_provider_overrides(
            build_baseline_rca_policy(),
            overrides={
                RCAProviderId.OPENSEARCH_LOGS: override,
                RCAProviderId.OPENSEARCH_CHANGES: {"enabled": False},
                RCAProviderId.VICTORIAMETRICS: {"max_requests": 1},
            },
        )
        with pytest.raises(RCASerializationError) as caught:
            context._build_admission_fixture(rca_policy=policy)
        errors = caught.value.__cause__.errors(
            include_url=False, include_context=False, include_input=False
        )
        expected = (
            "Required provider cannot be disabled"
            if variant == "disabled_required"
            else "Provider tier violates closed registry"
        )
        assert any(expected in error["msg"] for error in errors)
        record(
            fixture="F513-47",
            variant=variant,
            requested_overrides={
                str(k): v for k, v in {RCAProviderId.OPENSEARCH_LOGS: override}.items()
            },
            expected_diagnostic=expected,
            diagnostics=errors,
            result="BLOCKED_FROZEN_ORACLE",
            runtime_invocations=0,
            note="Passing negative reproduction; positive frozen fixture remains unqualified. No config or baseline amended.",
        )


@pytest.mark.asyncio
async def test_live_assembly_pair_exact_window(monkeypatch, record):
    """A513-T1-R1-01: keep required logs, count the real additional work."""
    policy = context._policy_with_provider_overrides(
        build_baseline_rca_policy(),
        overrides={
            RCAProviderId.OPENSEARCH_CHANGES: {"enabled": False},
            RCAProviderId.OPENSEARCH_LOGS: {"max_requests": 1},
            RCAProviderId.VICTORIAMETRICS: {"max_requests": 1},
        },
    )
    request, topology = context._build_admission_fixture(rca_policy=policy)
    request = context._to_assembly_request(request)
    before = context.serialize_topology_snapshot(topology)
    expected = dict.fromkeys(
        [
            "context.assembly",
            "context.admission",
            "input.validate_handoff",
            "provider.metrics_read",
            "provider.metric_attempt",
            "provider.evidence_read",
            "provider.evidence_attempt",
        ],
        1,
    )
    results = []
    for enabled in (False, True):
        journal = dict.fromkeys(expected, 0)
        wire = []
        original_admit = assembly_module.admit_rca_handoff_and_graph
        original_validate = context.rca_ser.validate_rca_input

        async def admitted(*args, **kwargs):
            journal["context.admission"] += 1
            return await original_admit(*args, **kwargs)

        def validate(*args, **kwargs):
            journal["input.validate_handoff"] += 1
            return original_validate(*args, **kwargs)

        def respond(req):
            if str(req.url).endswith("/api/v1/export"):
                response = context._vm_response_for_request(req, tag="r1-pair")
            else:
                assert str(req.url).endswith("/_search")
                dsl = json.loads(req.content)
                assert {"term": {"event_type": "log"}} in dsl["query"]["bool"]["filter"]
                hit = context._os_hit(
                    event_id=context.uuid5(context._NS, "r1-log"),
                    event_time=context._EPOCH + context.timedelta(seconds=255),
                )
                response = context._os_response([hit])
            wire.append(
                dict(
                    url=str(req.url),
                    request_hex=req.content.hex(),
                    response_hex=response.hex(),
                )
            )
            return httpx.Response(200, content=response)

        observer = ob.RCAObserver(context._cfg()) if enabled else None
        with monkeypatch.context() as patch:
            patch.setattr(assembly_module, "admit_rca_handoff_and_graph", admitted)
            patch.setattr(context.rca_ser, "validate_rca_input", validate)
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(respond)
            ) as client:
                metrics = context.ScopedMetricReader("http://vm.local", client=client)
                logs = context.ScopedEvidenceReader("http://os.local", client=client)
                for obj, name, operation in [
                    (metrics, "read_metrics", "provider.metrics_read"),
                    (metrics, "_stream_single_batch", "provider.metric_attempt"),
                    (logs, "read_evidence", "provider.evidence_read"),
                    (logs, "_stream_single_page", "provider.evidence_attempt"),
                ]:
                    original = getattr(obj, name)

                    async def counted(
                        *args, _original=original, _operation=operation, **kwargs
                    ):
                        journal[_operation] += 1
                        return await _original(*args, **kwargs)

                    patch.setattr(obj, name, counted)
                journal["context.assembly"] += 1
                result = await assembly_module.assemble_rca_context(
                    request=request,
                    providers=context.RCAContextProviders(
                        topology=context.PinnedTopologySource(snapshot=topology),
                        metrics=metrics,
                        logs=logs,
                    ),
                    observer=observer,
                )
        assert journal == expected
        assert result.failures == ()
        assert result.total_requests_charged == 2
        assert len(wire) == 2
        results.append(
            dict(
                context=json.loads(serialize_rca_contract(result.context)),
                journal=journal,
                wire=wire,
            )
        )
        if observer is not None:
            observer.close()
            snap = context._snap(observer)
            assert snap.cardinality_status == "COMPLETE"
            context._assert_exact_counts(snap, expected)
            assert {r.operation for r in snap.operations} == set(expected)
            routes = {
                "context.assembly": "CONTEXT_ASSEMBLY_LIVE",
                "context.admission": "CONTEXT_ADMISSION",
                "input.validate_handoff": "INPUT_VALIDATE_HANDOFF",
                "provider.metrics_read": "METRIC_READER",
                "provider.metric_attempt": "METRIC_BATCH_ATTEMPT",
                "provider.evidence_read": "EVIDENCE_READER",
                "provider.evidence_attempt": "EVIDENCE_PAGE_ATTEMPT",
            }
            assert all(row.route == routes[row.operation] for row in snap.operations)
            for row in snap.operations:
                assert row.status == "SUCCESS"
                if row.operation in (
                    "provider.metric_attempt",
                    "provider.evidence_attempt",
                ):
                    assert row.attempt_number.value == 1
                    assert row.network_send_started.value is True
    assert results[0] == results[1]
    assert context.serialize_topology_snapshot(topology) == before
    record(
        fixture="F513-47",
        amendment="A513-T1-R1-01",
        arms=results,
        aggregate_source_counts={k: 2 for k in expected},
        snapshot=plain(snap),
        result="MATCH",
        transport_kind="HTTP_MOCK_NATIVE_READER_ASSEMBLY",
        v1_executed=False,
    )


def test_r1_worker_completion_does_not_take_business_accounting_lock(record):
    entered = threading.Event()
    release = threading.Event()

    def sink(_):
        entered.set()
        assert release.wait(2)
        raise ValueError("controlled sink failure")

    observer = ob.RCAObserver(collector.config(), sync_sink=sink)
    try:
        with collector.scope(observer):
            pass
        assert entered.wait(1)
        with observer._delivery_lock:
            release.set()
            collector.until(lambda: not observer._deliveries, seconds=0.2)
        observer.close()
        snap = collector.snapshot(observer)
        assert snap.cardinality_status == "COMPLETE"
        counts = snap.delivery_counts.sync
        assert (counts.enqueued.value, counts.failed.value, counts.pending.value) == (
            1,
            1,
            0,
        )
        assert "LOCK_CONTENTION" not in snap.loss_reason
        record(
            result="PASS",
            snapshot=plain(snap),
            callback_completion_under_foreground_lock=True,
        )
    finally:
        release.set()
        observer.close()


@pytest.mark.parametrize("fault", ["wake", "after_return"])
@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize("business_fails", [False, True])
def test_r2_partial_enqueue_aborts_and_retains_worker(
    monkeypatch, record, fault, kind, business_fails
):
    """Both retained reproductions; public cleanup, no private gate rescue."""
    lane = ob._REGISTRY.sync if kind == "sync" else ob._REGISTRY.async_
    entered = threading.Event()
    release = threading.Event()
    callbacks = []
    frames = []
    fired = False
    native_enqueue = lane.enqueue
    native_wake = lane.wake.set

    def wake_failure():
        nonlocal fired
        native_wake()
        if not fired:
            fired = True
            raise RuntimeError("controlled post-append notification failure")

    def enqueue(delivery):
        frames.append(delivery)
        answer = native_enqueue(delivery)
        if fault == "after_return":
            raise RuntimeError("controlled accepted-enqueue return failure")
        return answer

    def sync_sink(_):
        callbacks.append("unexpected")

    async def async_sink(_):
        callbacks.append("unexpected")

    observer = ob.RCAObserver(
        collector.config(),
        **{kind + "_sink": sync_sink if kind == "sync" else async_sink},
    )
    native_begin = observer._begin_delivery

    def paused_begin(delivery):
        entered.set()
        assert release.wait(2)
        return native_begin(delivery)

    monkeypatch.setattr(observer, "_begin_delivery", paused_begin)
    monkeypatch.setattr(lane, "enqueue", enqueue)
    if fault == "wake":
        monkeypatch.setattr(lane.wake, "set", wake_failure)
    original_error = ValueError("business-original-private")
    original_cause = RuntimeError("cause-original-private")
    sentinel = object()
    try:
        try:
            with collector.scope(observer):
                if business_fails:
                    raise original_error from original_cause
                native_result = sentinel
        except ValueError as caught:
            assert business_fails
            assert caught is original_error and caught.__cause__ is original_cause
        else:
            assert not business_fails and native_result is sentinel
        assert entered.wait(1)
        assert len(frames) == 1
        frame = frames[0]
        assert frame.ready.is_set() and frame.settled
        worker = frame.worker
        assert worker is lane.worker and worker.thread.is_alive()
        assert observer._workers[worker.resource_id] is worker
        start = time.perf_counter_ns()
        observer.close(remaining_seconds=0.0)
        elapsed = time.perf_counter_ns() - start
        assert elapsed < 100_000_000
        pending = collector.snapshot(observer)
        assert observer.collector_id in ob._REGISTRY.collectors
        assert len(pending.resources) == 1
        assert pending.resources[0].resource_id == worker.resource_id
        assert pending.resources[0].completion == "PENDING"
        assert pending.cardinality_status == "INCOMPLETE"
        assert "INVALID_OBSERVATION" in pending.loss_reason
        counts = (
            pending.delivery_counts.sync
            if kind == "sync"
            else pending.delivery_counts.async_
        )
        assert counts.enqueued.reason == counts.pending.reason == "not_measured"
        assert not callbacks
        release.set()  # Scheduling gate only: never change ready/settled/frame state.
        observer.close()
        collector.until(lambda: not worker.thread.is_alive())
        collector.until(lambda: observer.collector_id not in ob._REGISTRY.collectors)
        final = collector.snapshot(observer)
        assert (
            len(final.resources) == 1 and final.resources[0].completion == "COMPLETED"
        )
        assert lane.pending == lane.pending_bytes == 0
        assert not observer._deliveries and not callbacks
        assert not observer._completed
        assert b"business-original-private" not in oc.serialize_observation_contract(
            final
        )
        record(
            fault=fault,
            kind=kind,
            business_fails=business_fails,
            exact_business_result_or_exception_identity=True,
            ready_released_by_production=True,
            callback_invocations=0,
            pending_snapshot=plain(pending),
            final_snapshot=plain(final),
            close_elapsed_ns=elapsed,
            native_lane_pending=lane.pending,
            native_lane_pending_bytes=lane.pending_bytes,
            public_cleanup_only=True,
            result="PASS",
        )
    finally:
        release.set()
        monkeypatch.setattr(lane.wake, "set", native_wake)
        monkeypatch.setattr(lane, "enqueue", native_enqueue)
        observer.close()


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_r2_pre_enqueue_failure_never_borrows_foreign_worker(monkeypatch, record, kind):
    lane = ob._REGISTRY.sync if kind == "sync" else ob._REGISTRY.async_
    entered = threading.Event()
    release = threading.Event()

    def peer_sink(_):
        entered.set()
        assert release.wait(2)

    async def async_peer_sink(_):
        peer_sink(_)

    peer = ob.RCAObserver(
        collector.config(),
        **{kind + "_sink": peer_sink if kind == "sync" else async_peer_sink},
    )
    own = ob.RCAObserver(collector.config(), **{kind + "_sink": lambda _: None})
    native_enqueue = lane.enqueue
    try:
        with collector.scope(peer):
            pass
        assert entered.wait(1)
        worker = lane.worker

        def before_enqueue(_):
            raise RuntimeError("controlled rejection before allocation")

        monkeypatch.setattr(lane, "enqueue", before_enqueue)
        with collector.scope(own):
            business_result = 42
        own.close(remaining_seconds=0.0)
        snapshot = collector.snapshot(own)
        assert business_result == 42 and snapshot.cardinality_status == "INCOMPLETE"
        assert snapshot.resources == () and own._workers == {}
        assert worker.thread.is_alive() and peer._workers[worker.resource_id] is worker
        assert own.collector_id not in ob._REGISTRY.collectors
        record(
            kind=kind,
            result="PASS",
            native_allocations=0,
            foreign_worker_not_claimed=True,
            snapshot=plain(snapshot),
        )
    finally:
        monkeypatch.setattr(lane, "enqueue", native_enqueue)
        release.set()
        peer.close()
        own.close()


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_r2_started_worker_is_owned_when_start_returns_failure(
    monkeypatch, record, kind
):
    """A started native handle stays visible even when start raises afterwards."""
    lane = ob._REGISTRY.sync if kind == "sync" else ob._REGISTRY.async_
    native_start = threading.Thread.start
    called = []

    def started_then_failed(thread):
        native_start(thread)
        if thread.name == "rca-observer-" + kind:
            raise RuntimeError("controlled failure after actual thread start")

    def sink(_):
        called.append("unexpected")

    async def async_sink(_):
        called.append("unexpected")

    observer = ob.RCAObserver(
        collector.config(), **{kind + "_sink": sink if kind == "sync" else async_sink}
    )
    monkeypatch.setattr(threading.Thread, "start", started_then_failed)
    try:
        with collector.scope(observer):
            native_result = 42
        worker = lane.worker
        assert native_result == 42
        assert worker.thread.ident is not None
        assert observer._workers[worker.resource_id] is worker
        observer.close()
        collector.until(lambda: not worker.thread.is_alive())
        snapshot = collector.snapshot(observer)
        assert len(snapshot.resources) == 1
        assert snapshot.resources[0].completion == "COMPLETED"
        assert not called and lane.pending == lane.pending_bytes == 0
        record(
            result="PASS",
            kind=kind,
            actual_native_thread_started=True,
            callback_invocations=0,
            snapshot=plain(snapshot),
        )
    finally:
        observer.close()


@pytest.mark.parametrize("kind", ["sync", "async"])
@pytest.mark.parametrize("phase", ["enqueued", "pending"])
def test_r2_partial_bookkeeping_stays_unavailable_without_blocking_cleanup(
    monkeypatch, record, kind, phase
):
    called = []

    def sink(_):
        called.append("unexpected")

    async def async_sink(_):
        called.append("unexpected")

    observer = ob.RCAObserver(
        collector.config(), **{kind + "_sink": sink if kind == "sync" else async_sink}
    )
    original = observer._inc_delivery
    tripped = False

    def partial(counts, field):
        nonlocal tripped
        original(counts, field)
        if field == phase and not tripped:
            tripped = True
            raise RuntimeError("controlled failure after partial bookkeeping")

    monkeypatch.setattr(observer, "_inc_delivery", partial)
    with collector.scope(observer):
        native_result = 42
    observer.close()
    collector.until(lambda: not ob._REGISTRY.collectors)
    snapshot = collector.snapshot(observer)
    assert native_result == 42 and not called
    assert snapshot.cardinality_status == "INCOMPLETE"
    counts = (
        snapshot.delivery_counts.sync
        if kind == "sync"
        else snapshot.delivery_counts.async_
    )
    assert counts.enqueued.reason == counts.pending.reason == "not_measured"
    assert (
        len(snapshot.resources) == 1 and snapshot.resources[0].completion == "COMPLETED"
    )
    lane = ob._REGISTRY.sync if kind == "sync" else ob._REGISTRY.async_
    assert lane.pending == lane.pending_bytes == 0 and not observer._deliveries
    record(
        result="PASS",
        phase=phase,
        kind=kind,
        native_result=42,
        callback_invocations=0,
        counters_honestly_unavailable=True,
        snapshot=plain(snapshot),
    )


def test_r1_callback_cannot_overtake_admission_registration(monkeypatch, record):
    entered = threading.Event()
    checks = []
    observer = None

    def sink(_):
        checks.append(len(observer._deliveries) == 1)
        checks.append(observer._counts["sync"]["enqueued"] == 1)
        entered.set()

    original = ob._Lane.enqueue

    def delayed_enqueue(lane, delivery):
        result = original(lane, delivery)
        assert not entered.wait(0.02)
        return result

    monkeypatch.setattr(ob._Lane, "enqueue", delayed_enqueue)
    observer = ob.RCAObserver(collector.config(), sync_sink=sink)
    try:
        with collector.scope(observer):
            pass
        assert entered.wait(1)
        observer.close()
        snapshot = collector.snapshot(observer)
        assert checks == [True, True]
        assert snapshot.delivery_counts.sync.succeeded.value == 1
        assert snapshot.cardinality_status == "COMPLETE"
        record(
            result="PASS", snapshot=plain(snapshot), registration_precedes_callback=True
        )
    finally:
        observer.close()


def test_r1_failed_admission_releases_owned_worker_without_callback(
    monkeypatch, record
):
    called = threading.Event()
    observer = ob.RCAObserver(collector.config(), sync_sink=lambda _: called.set())
    original = observer._inc_delivery

    def failed_admission(counts, name):
        if name == "enqueued":
            raise RuntimeError("controlled internal accounting fault")
        return original(counts, name)

    monkeypatch.setattr(observer, "_inc_delivery", failed_admission)
    with collector.scope(observer):
        business_result = object()
    observer.close()
    collector.until(lambda: not ob._REGISTRY.collectors)
    collector.until(lambda: not ob._REGISTRY.sync.worker.thread.is_alive())
    assert business_result is not None
    assert not called.is_set()
    snapshot = collector.snapshot(observer)
    assert snapshot.cardinality_status == "INCOMPLETE"
    assert "INVALID_OBSERVATION" in snapshot.loss_reason
    record(
        result="PASS",
        snapshot=plain(snapshot),
        callback_invocations=0,
        native_lane_thread_finished=True,
    )


def test_r1_completion_publication_precedes_slot_release(monkeypatch, record):
    publishing = threading.Event()
    release = threading.Event()
    retained_payloads = []
    observer = ob.RCAObserver(collector.config(), sync_sink=lambda _: None)
    original = observer._end_delivery

    def paused(delivery, success):
        publishing.set()
        assert release.wait(2)
        original(delivery, success)
        retained_payloads.append(delivery.payload)

    monkeypatch.setattr(observer, "_end_delivery", paused)
    try:
        with collector.scope(observer):
            pass
        assert publishing.wait(1)
        assert ob._REGISTRY.sync.pending == 1
        assert ob._REGISTRY.sync.pending_bytes > 0
        release.set()
        observer.close()
        snapshot = collector.snapshot(observer)
        assert snapshot.cardinality_status == "COMPLETE"
        assert snapshot.delivery_counts.sync.succeeded.value == 1
        assert retained_payloads == [b""]
        assert ob._REGISTRY.sync.pending_bytes == 0
        record(
            result="PASS",
            snapshot=plain(snapshot),
            slot_held_until_publication=True,
            completed_payload_bytes=0,
        )
    finally:
        release.set()
        observer.close()


@pytest.mark.parametrize("mode", ["sync", "async", "both"])
def test_r1_bounded_worker_completion_stress(mode, record):
    def bad(_):
        raise ValueError("controlled sink failure")

    async def abad(_):
        raise asyncio.CancelledError("controlled sink cancellation")

    statuses = []
    for iteration in range(10):
        observer = ob.RCAObserver(
            collector.config(),
            sync_sink=bad if mode in ("sync", "both") else None,
            async_sink=abad if mode in ("async", "both") else None,
        )
        try:
            for _ in range(12):
                with collector.scope(observer):
                    pass
                assert len(observer._completed) <= 128
            observer.close()
            snap = collector.snapshot(observer)
            assert snap.cardinality_status == "COMPLETE"
            assert len(snap.operations) == 12
            assert "LOCK_CONTENTION" not in snap.loss_reason
            for sink in (snap.delivery_counts.sync, snap.delivery_counts.async_):
                if sink.enqueued.value is not None:
                    assert (
                        sink.enqueued.value,
                        sink.failed.value,
                        sink.pending.value,
                    ) == (12, 12, 0)
            statuses.append(dict(iteration=iteration, snapshot=plain(snap)))
        finally:
            observer.close(remaining_seconds=0.0)
        collector.until(lambda: not ob._REGISTRY.collectors)
    record(mode=mode, result="PASS", iterations=statuses, completion_handoff_cap=128)


def test_r1_late_completion_cannot_resettle_expired_delivery(record):
    entered = threading.Event()
    release = threading.Event()

    def sink(_):
        entered.set()
        release.wait(2)

    observer = ob.RCAObserver(collector.config(), sync_sink=sink)
    try:
        with collector.scope(observer):
            pass
        assert entered.wait(1)
        start = time.monotonic()
        observer.close(remaining_seconds=0.0)
        assert time.monotonic() - start < 0.1
        before = collector.snapshot(observer)
        assert before.delivery_counts.sync.timed_out.value == 1
        release.set()
        collector.until(lambda: not observer._pending())
        observer.close(remaining_seconds=0.0)
        after = collector.snapshot(observer)
        assert (
            after.delivery_counts.sync.timed_out.value,
            after.delivery_counts.sync.succeeded.value,
            after.delivery_counts.sync.failed.value,
            after.delivery_counts.sync.pending.value,
        ) == (1, 0, 0, 0)
        assert all(r.completion == "COMPLETED" for r in after.resources)
        record(before=plain(before), after=plain(after), result="PASS")
    finally:
        release.set()
        observer.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("iteration", range(5))
@pytest.mark.parametrize("case", ["assembly", "commit", "read"])
async def test_r1_retained_completeness_reproductions(
    case, iteration, monkeypatch, record
):
    from tests import test_rca_observability_durable as durable

    if case == "assembly":
        await context.test_valid_full_context_assembly_cardinality_provenance_and_noop_equivalence(
            monkeypatch
        )
    elif case == "commit":
        await durable.test_f513_17_atomic_result_commit_and_sink_failure_isolation()
    else:
        await durable.test_f513_21_historical_read_success_and_facade_no_duplicate()
    record(
        case=case,
        iteration=iteration,
        result="PASS",
        assertions="unchanged inherited test function",
    )


def test_cross_tenant_sink_interleaving(record):
    delivered = []
    lock = threading.Lock()

    def sink(raw):
        with lock:
            delivered.append(json.loads(raw))

    observers = [ob.RCAObserver(collector.config(), sync_sink=sink) for _ in range(2)]
    tenants = ["11111111-1111-4111-8111-111111111111", UUID_B]
    try:
        for i in (0, 1, 1, 0):
            with observers[i].operation(
                "score.compute",
                route="ENGINE_COMPUTE",
                provenance=collector.pins(tenant_id=tenants[i]),
            ):
                pass  # synthetic target; no native scoring claim
        for observer in observers:
            observer.close()
        collector.until(lambda: len(delivered) == 4)
        for observer, tenant in zip(observers, tenants, strict=True):
            snap = collector.snapshot(observer)
            assert len(snap.operations) == 2
            assert all(
                row.provenance.tenant_id.value == tenant for row in snap.operations
            )
        assert [
            r["operation"]["provenance"]["tenant_id"]["value"] for r in delivered
        ] == [tenants[i] for i in (0, 1, 1, 0)]
        record(
            fixture="F513-49",
            input_tenant_sequence=[tenants[i] for i in (0, 1, 1, 0)],
            delivered=delivered,
            target_kind="SYNTHETIC_WRAPPER",
            result="MATCH",
        )
    finally:
        for observer in observers:
            observer.close(remaining_seconds=0.0)


@pytest.mark.parametrize(
    "change,status,reason",
    [
        ("code", "INCOMPARABLE", "DIFFERENT_CODE"),
        ("output", "MISMATCH", "SEMANTIC_OUTPUT_DIFFERENT"),
        ("missing", "INCOMPLETE", "MISSING_COMPARISON_PIN"),
        ("diagnostic", "MATCH", "NONE"),
    ],
)
def test_semantic_vs_volatile_metamorphic_precedence(change, status, reason, record):
    raw = contracts._ledger()
    if change == "code":
        raw["code_pins"]["right"]["code_revision"] = contracts.avail("2" * 40)
    elif change == "output":
        raw["semantic_output_pins"]["right"]["result_fingerprint"] = contracts.avail(
            HASH_B
        )
    elif change == "missing":
        raw["code_pins"]["left"]["executed_source_bundle_sha256"] = contracts.absent()
    else:
        raw["volatile_observations"]["right"]["assembly_diagnostic_sha256"] = (
            contracts.avail(HASH_B)
        )
    raw.update(comparison_status=status, unavailable_reason=reason)
    assert contracts.model("RCAReproducibilityLedger", raw).comparison_status == status
    # JSON object permutations are insignificant; list order and semantic bytes are not erased.
    permuted = dict(reversed(list(raw.items())))
    assert oc.serialize_observation_contract(
        contracts.model("RCAReproducibilityLedger", raw)
    ) == oc.serialize_observation_contract(
        contracts.model("RCAReproducibilityLedger", permuted)
    )
    record(
        change=change, expected_status=status, reason=reason, input=raw, result=status
    )
