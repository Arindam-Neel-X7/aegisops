"""E1 pure composition and fresh-process record reconstruction, without SQL/IO.

The child-process test executes code against sealed fixture records only. It is
not the later M1/RT1/I1 durable crash/restart qualification.
"""

from __future__ import annotations

import ast
import asyncio
import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import NAMESPACE_DNS, UUID, uuid5

import pytest

from app.rca import engine
from app.rca import persistence_contracts as pc
from app.rca import runtime_contracts as rc
from app.rca.context import RCAContextAssemblyResult, serialize_context_assembly_result
from app.rca.errors import RCALimitError
from app.rca.explanation import (
    project_hypothesis_explanations,
)
from app.rca.models import (
    RCAAnalysisIdentity,
)
from app.rca.serialization import serialize_rca_contract
from app.rca.service import (
    AnalysisComputationInput,
    AnalysisComputationOutput,
    AnalysisComputationPort,
)

BACKEND = Path(__file__).resolve().parents[1]
REFERENCE_PATH = BACKEND / "tests/fixtures/rca_explanation_oracles.json"
RUNTIME_PATH = BACKEND / "tests/fixtures/rca_runtime_oracles.json"
T0 = datetime(2026, 12, 10, 0, 0, tzinfo=timezone.utc)
REQUEST_EVENT = UUID("55555555-5555-4555-8555-555555555555")
TOKEN = UUID("66666666-6666-4666-8666-666666666666")


def _json(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _uuid_for(namespace, projection):
    return uuid5(uuid5(NAMESPACE_DNS, namespace), _sha(_json(projection)))


@pytest.fixture(scope="module")
def references():
    return {
        r["id"]: r
        for r in json.loads(REFERENCE_PATH.read_bytes())["retained_runtime_references"]
    }


def _case(reference, generation=7):
    assembly = RCAContextAssemblyResult.model_validate_json(
        _json(reference["given"]["assembly"])
    )
    rca_input = assembly.admitted.rca_input
    source = rca_input.source
    execution = rca_input.execution
    # Independent named-field identities, not values produced by the new engine.
    fields = dict(
        tenant_id=str(source.tenant_id),
        environment=source.environment,
        incident_id=str(source.incident_id),
        incident_revision=source.incident_revision,
        incident_revision_fingerprint=source.incident_revision_fingerprint,
        handoff_fingerprint=source.handoff_fingerprint,
        context_fingerprint=assembly.context.context_fingerprint,
        policy_fingerprint=execution.policy_fingerprint,
        algorithm_version=execution.algorithm_version,
        executed_source_bundle_sha256=execution.executed_source_bundle_sha256,
    )
    identity = RCAAnalysisIdentity.model_validate_json(_json(fields))
    aid = _uuid_for("aegisops.rca.analysis/v1", fields)
    request_identity = dict(
        command_kind="DELIVERY",
        tenant_id=str(source.tenant_id),
        environment=source.environment,
        publication_event_id=str(REQUEST_EVENT),
    )
    rid = _uuid_for("aegisops.rca.request/v1", request_identity)
    request = pc.PersistedRequestRecord(
        tenant_id=source.tenant_id,
        request_id=rid,
        command_kind=pc.CommandKind.DELIVERY,
        environment=source.environment,
        incident_id=source.incident_id,
        incident_revision=source.incident_revision,
        incident_revision_fingerprint=source.incident_revision_fingerprint,
        publication_event_id=REQUEST_EVENT,
        request_token=None,
        context_mode=pc.ContextMode.DELIVERY_BIND,
        reused_context_fingerprint=None,
        authorized_actor_id=None,
        authorization_ref=None,
        rca_input=rca_input,
        request_payload_sha256=pc.compute_delivery_admission_digest(
            publication_event_id=REQUEST_EVENT, rca_input=rca_input
        ),
        created_at=T0,
        bound_context_fingerprint=assembly.context.context_fingerprint,
        context_bound_at=T0 + timedelta(seconds=1),
        analysis_id=aid,
        analysis_linked_at=T0 + timedelta(seconds=2),
        request_state=pc.RequestState.ANALYSIS_LINKED,
        attempt_count=1,
        lease=pc.ClaimLease(
            claim_token=TOKEN,
            claimed_by="fixture-worker",
            claimed_at=T0,
            claim_expires_at=T0 + timedelta(seconds=35),
        ),
        last_error_code=None,
        updated_at=T0 + timedelta(seconds=3),
    )
    registration = pc.PersistedAnalysisRecord(
        analysis_id=aid,
        identity=identity,
        generation=generation,
        rca_input=rca_input,
        registered_at=T0 + timedelta(seconds=2),
    )
    ctx = pc.PersistedContextSnapshotRecord(
        tenant_id=source.tenant_id,
        incident_id=source.incident_id,
        incident_revision=source.incident_revision,
        context_fingerprint=assembly.context.context_fingerprint,
        environment=source.environment,
        incident_revision_fingerprint=source.incident_revision_fingerprint,
        handoff_fingerprint=source.handoff_fingerprint,
        evidence_count=len(assembly.context.evidence),
        provider_count=len(assembly.context.providers),
        context=assembly.context,
        created_at=T0 + timedelta(seconds=1),
    )
    headers = tuple(
        (k, v.encode())
        for k, v in json.loads(RUNTIME_PATH.read_bytes())["wire_oracles"][
            "FIX-01-REV1"
        ]["kafka_headers"]
    )
    # Opaque fixture bytes are used only for the declared C1 digest boundary.
    # No claim is made that this fixture ran the Phase 4 semantic decoder.
    wire = rc.RuntimeWireRecord(
        coordinate=rc.RuntimeCoordinate(partition=0, offset=100),
        key=b"fixture-key",
        value=b'{"fixture":"retained-computation"}',
        headers=headers,
    )
    assembly_raw = serialize_context_assembly_result(assembly)
    body = rc.RuntimeCheckpointPayload(
        original_key_base64=_b64(wire.key),
        original_value_base64=_b64(wire.value),
        original_headers_base64=tuple((k, _b64(v)) for k, v in headers),
        original_wire_sha256=rc.compute_runtime_wire_identity(wire).wire_sha256,
        serialized_context_assembly_base64=_b64(assembly_raw),
        policy_fingerprint=assembly.admitted.policy_fingerprint,
        admitted_context_fingerprint=assembly.admitted.admitted_context_fingerprint,
        assembly_fingerprint=_sha(assembly_raw),
        source_bundle_sha256=execution.executed_source_bundle_sha256,
    )
    checkpoint = rc.RuntimeCheckpointRecord(
        tenant_id=source.tenant_id,
        request_id=rid,
        incident_id=source.incident_id,
        incident_revision=source.incident_revision,
        context_fingerprint=assembly.context.context_fingerprint,
        assembly_fingerprint=_sha(assembly_raw),
        source_bundle_sha256=execution.executed_source_bundle_sha256,
        checkpoint_bytes=rc.serialize_runtime_contract(body),
        created_at=T0 + timedelta(seconds=1),
    )
    pins = rc.RuntimeCheckpointPins(
        request_id=rid,
        source=source,
        context_fingerprint=ctx.context_fingerprint,
        assembly_fingerprint=checkpoint.assembly_fingerprint,
        execution=execution,
        wire=rc.compute_runtime_wire_identity(wire),
    )
    return AnalysisComputationInput(request, registration, ctx), checkpoint, pins


def _compute(case):
    item, checkpoint, pins = case
    return engine.compute_analysis(
        item,
        checkpoint=checkpoint,
        expected=pins,
        executed_source_bundle_sha256=pins.execution.executed_source_bundle_sha256,
    )


@pytest.mark.parametrize("case_id", [f"R{i:02}" for i in range(1, 15)])
def test_all_fourteen_independent_pipeline_oracles_and_human_projections(
    references, case_id
):
    ref = references[case_id]
    case = _case(ref)
    item = case[0]
    before = [
        pc.serialize_persistence_contract(v)
        for v in (item.request, item.analysis_registration, item.bound_context)
    ]
    output = _compute(case)
    bundle = output.explanation_bundle
    assert type(output) is AnalysisComputationOutput and bundle is not None
    assert bundle.result.model_dump(mode="json") == ref["expected"]
    assert (
        _sha(_json(bundle.result.model_dump(mode="json")))
        == ref["expected_canonical_sha256"]
    )
    human = project_hypothesis_explanations(
        result=bundle.result,
        generation=bundle.generation,
        assembly=bundle.assembly,
        expected=bundle.expected_pins,
    )
    assert human.model_dump(mode="json") == ref["expected_human"]
    assert (
        _sha(_json(human.model_dump(mode="json")))
        == ref["expected_human_canonical_sha256"]
    )
    assert output.analysis.analysis_id == item.analysis_registration.analysis_id
    assert output.analysis.identity == item.analysis_registration.identity
    assert output.analysis.generation == 7
    assert output.analysis.context == item.bound_context.context
    assert output.analysis.status.value == ref["given"]["ranking"]["status"]
    assert output.analysis.reason == bundle.result.ranking.reason
    assert output.analysis.result_fingerprint == _sha(
        _json(output.analysis.model_dump(mode="json", exclude={"result_fingerprint"}))
    )
    assert before == [
        pc.serialize_persistence_contract(v)
        for v in (item.request, item.analysis_registration, item.bound_context)
    ]
    # Existing fail-closed pre-SQL validation authenticates the complete output.
    src = item.request.rca_input.source
    scope = pc.CallerScopeBinding(
        trusted_tenant_id=src.tenant_id,
        trusted_environment=src.environment,
        expected_incident_id=src.incident_id,
        expected_incident_revision=src.incident_revision,
        expected_incident_revision_fingerprint=src.incident_revision_fingerprint,
        expected_handoff_fingerprint=src.handoff_fingerprint,
    )
    cmd = pc.CommitAnalysisResultCommand(
        tenant_id=src.tenant_id,
        incident_id=src.incident_id,
        request_id=item.request.request_id,
        claim_token=TOKEN,
        analysis=output.analysis,
    )
    assert (
        pc.validate_analysis_completion(
            command=cmd,
            caller_scope=scope,
            expected_request=item.request,
            expected_registration=item.analysis_registration,
            explanation_bundle=bundle,
            reference_utc=T0 + timedelta(seconds=3),
        )
        == cmd
    )


@pytest.fixture
def case(references):
    return _case(references["R01"])


def test_stage_order_and_exactly_one_call_to_each_frozen_stage(case, monkeypatch):
    trace = []
    for name in [
        "generate_candidates_from_assembly",
        "score_candidates_from_assembly",
        "rank_hypotheses",
        "build_hypothesis_explanations",
        "validate_hypothesis_explanations",
    ]:
        original = getattr(engine, name)

        def wrap(*args, _original=original, _name=name, **kwargs):
            trace.append(_name)
            return _original(*args, **kwargs)

        monkeypatch.setattr(engine, name, wrap)
    _compute(case)
    assert trace == [
        "generate_candidates_from_assembly",
        "score_candidates_from_assembly",
        "rank_hypotheses",
        "build_hypothesis_explanations",
        "validate_hypothesis_explanations",
    ]


@pytest.mark.parametrize("generation", [1, 2, 2**64 - 1])
def test_generation_is_supplied_not_allocated_and_identity_is_stable(
    references, generation
):
    output = _compute(_case(references["R01"], generation=generation))
    assert output.analysis.generation == generation
    assert (
        output.analysis.analysis_id
        == _case(references["R01"])[0].analysis_registration.analysis_id
    )


@pytest.mark.parametrize("field", ["request", "analysis_registration", "bound_context"])
def test_wrong_native_input_types_reject_before_any_algorithm(case, monkeypatch, field):
    item, checkpoint, pins = case
    monkeypatch.setattr(
        engine,
        "generate_candidates_from_assembly",
        lambda _: pytest.fail("Must not compute"),
    )
    bad = replace(item, **{field: object()})
    with pytest.raises(engine.RCAEngineError) as e:
        engine.compute_analysis(
            bad,
            checkpoint=checkpoint,
            expected=pins,
            executed_source_bundle_sha256=pins.execution.executed_source_bundle_sha256,
        )
    assert e.value.reason == "INVALID_INPUT" and not e.value.recoverable


def test_wrong_input_dataclass_rejects_without_raw_exception(case):
    with pytest.raises(engine.RCAEngineError):
        engine.compute_analysis(
            object(),
            checkpoint=case[1],
            expected=case[2],
            executed_source_bundle_sha256="1" * 64,
        )


@pytest.mark.parametrize(
    "target,field,value",
    [
        ("request", "analysis_id", UUID("77777777-7777-4777-8777-777777777777")),
        ("request", "bound_context_fingerprint", "9" * 64),
        ("request", "request_payload_sha256", "9" * 64),
        ("request", "request_state", pc.RequestState.COMPLETED),
        (
            "analysis_registration",
            "analysis_id",
            UUID("77777777-7777-4777-8777-777777777777"),
        ),
        ("analysis_registration", "generation", True),
        ("bound_context", "tenant_id", UUID("77777777-7777-4777-8777-777777777777")),
        ("bound_context", "context_fingerprint", "9" * 64),
        ("bound_context", "evidence_count", 999),
    ],
)
def test_unsafe_persisted_input_mutations_reject(case, target, field, value):
    item, checkpoint, pins = case
    mutant = getattr(item, target).model_copy(update={field: value})
    with pytest.raises(engine.RCAEngineError):
        engine.compute_analysis(
            replace(item, **{target: mutant}),
            checkpoint=checkpoint,
            expected=pins,
            executed_source_bundle_sha256=pins.execution.executed_source_bundle_sha256,
        )


@pytest.mark.parametrize("digest", ["0" * 64, "bad", None, 1, True])
def test_explicit_execution_pin_mismatch_is_recoverable_and_does_no_computation(
    case, monkeypatch, digest
):
    item, checkpoint, pins = case
    monkeypatch.setattr(
        engine,
        "generate_candidates_from_assembly",
        lambda _: pytest.fail("Must not compute"),
    )
    with pytest.raises(engine.RCAEngineError) as e:
        engine.compute_analysis(
            item,
            checkpoint=checkpoint,
            expected=pins,
            executed_source_bundle_sha256=digest,
        )
    assert e.value.reason == "EXECUTION_PIN_MISMATCH" and e.value.recoverable
    assert e.value.code.value == "EXECUTION_PIN_MISMATCH"


@pytest.mark.parametrize(
    "field,value",
    [
        ("request_id", UUID("77777777-7777-4777-8777-777777777777")),
        ("assembly_fingerprint", "9" * 64),
        ("checkpoint_bytes", b"{}"),
    ],
)
def test_corrupted_checkpoint_rejects_without_fallback(case, monkeypatch, field, value):
    item, checkpoint, pins = case
    monkeypatch.setattr(
        engine,
        "generate_candidates_from_assembly",
        lambda _: pytest.fail("Must not compute"),
    )
    with pytest.raises(engine.RCAEngineError) as e:
        engine.compute_analysis(
            item,
            checkpoint=checkpoint.model_copy(update={field: value}),
            expected=pins,
            executed_source_bundle_sha256=pins.execution.executed_source_bundle_sha256,
        )
    assert e.value.reason == "CHECKPOINT_MISMATCH"


def test_missing_independent_checkpoint_pins_cannot_be_derived_from_payload(case):
    with pytest.raises(engine.RCAEngineError):
        engine.compute_analysis(
            case[0],
            checkpoint=case[1],
            expected=None,
            executed_source_bundle_sha256=case[
                2
            ].execution.executed_source_bundle_sha256,
        )


@pytest.mark.parametrize(
    "stage,field",
    [
        ("generate_candidates_from_assembly", "generation_fingerprint"),
        ("score_candidates_from_assembly", "scoring_fingerprint"),
        ("rank_hypotheses", "decision_fingerprint"),
    ],
)
def test_corrupted_intermediate_stage_is_rejected_by_next_frozen_boundary(
    case, monkeypatch, stage, field
):
    original = getattr(engine, stage)

    def mutate(*args, **kwargs):
        return original(*args, **kwargs).model_copy(update={field: "0" * 64})

    monkeypatch.setattr(engine, stage, mutate)
    with pytest.raises(engine.RCAEngineError):
        _compute(case)


def test_resealed_explanation_claim_mutation_is_rejected(case, monkeypatch):
    original = engine.build_hypothesis_explanations

    def mutate(**kwargs):
        result = original(**kwargs)
        changed = result.model_copy(
            update={
                "hypotheses": (
                    result.hypotheses[0].model_copy(
                        update={"root_cause": "Unsupported certainty"}
                    ),
                )
            }
        )
        value = changed.model_dump(mode="json", exclude={"result_fingerprint"})
        return changed.model_copy(update={"result_fingerprint": _sha(_json(value))})

    monkeypatch.setattr(engine, "build_hypothesis_explanations", mutate)
    with pytest.raises(engine.RCAEngineError) as e:
        _compute(case)
    assert e.value.reason == "EXPLANATION_FAILURE"


@pytest.mark.parametrize(
    "exception",
    [RuntimeError("postgres://secret@host/db"), RCALimitError("secret limit")],
    ids=["unexpected-fault", "bounded-limit"],
)
def test_faults_are_typed_attempt_outcomes_without_synthesizing_failed_results(
    case, monkeypatch, exception
):
    def fail(_):
        raise exception

    monkeypatch.setattr(engine, "generate_candidates_from_assembly", fail)
    with pytest.raises(engine.RCAEngineError) as e:
        _compute(case)
    assert "secret" not in str(e.value) and "postgres" not in str(e.value)
    assert e.value.recoverable == (not isinstance(exception, RCALimitError))


def test_cancellation_identity_is_preserved(case, monkeypatch):
    cancel = asyncio.CancelledError()

    def fail(_):
        raise cancel

    monkeypatch.setattr(engine, "generate_candidates_from_assembly", fail)
    with pytest.raises(asyncio.CancelledError) as e:
        _compute(case)
    assert e.value is cancel


def test_recoverable_provider_failure_does_not_become_immutable_failed_analysis(
    references, monkeypatch
):
    ref = json.loads(_json(references["R07"]))
    assembly = ref["given"]["assembly"]
    failure = dict(
        schema_version="rca-failure/1.0",
        stage="CONTEXT",
        code="CONTEXT_FAILURE",
        recoverable=True,
    )
    for coverage in assembly["context"]["providers"]:
        if coverage["provider"] == "victoriametrics":
            coverage["reason"] = "PROVIDER_FAILURE"
    for diagnostic in assembly["diagnostics"]:
        if diagnostic["provider"] == "victoriametrics":
            diagnostic.update(
                failure=failure, requests_charged=1, requests_dispatched=1
            )
    assembly["failures"] = [failure]
    assembly["total_requests_charged"] += 1
    context = assembly["context"]
    context["context_fingerprint"] = _sha(
        _json({k: v for k, v in context.items() if k != "context_fingerprint"})
    )
    case = _case(ref)
    monkeypatch.setattr(
        engine,
        "generate_candidates_from_assembly",
        lambda _: pytest.fail("Must retain retryable attempt"),
    )
    with pytest.raises(engine.RCAEngineError) as e:
        _compute(case)
    assert e.value.reason == "RECOVERABLE_CONTEXT" and e.value.recoverable
    assert (
        e.value.failure.stage == "CONTEXT" and e.value.code.value == "CONTEXT_FAILURE"
    )


@pytest.mark.asyncio
async def test_existing_async_computation_port_returns_same_pure_output(case):
    item, checkpoint, pins = case
    port = engine.RCAAnalysisComputer(
        checkpoint, pins, pins.execution.executed_source_bundle_sha256
    )
    assert isinstance(port, AnalysisComputationPort)
    actual = await port(item)
    expected = _compute(case)
    assert serialize_rca_contract(actual.analysis) == serialize_rca_contract(
        expected.analysis
    )
    assert actual.explanation_bundle.result == expected.explanation_bundle.result


def test_fresh_process_reconstructs_sealed_records_without_provider_queries(case):
    item, checkpoint, pins = case
    data = dict(
        request=pc.serialize_persistence_contract(item.request).decode(),
        registration=pc.serialize_persistence_contract(
            item.analysis_registration
        ).decode(),
        context=pc.serialize_persistence_contract(item.bound_context).decode(),
        checkpoint=rc.serialize_runtime_contract(checkpoint).decode(),
        wire=rc.serialize_runtime_contract(pins.wire).decode(),
        assembly_fingerprint=pins.assembly_fingerprint,
        declared_fixture_source_pin=pins.execution.executed_source_bundle_sha256,
    )
    script = """import json,sys,os
from app.rca import engine,persistence_contracts as pc,runtime_contracts as rc
from app.rca.service import AnalysisComputationInput
from app.rca.serialization import serialize_rca_contract
from app.rca import context as cx
def forbidden(**kwargs): raise AssertionError("No provider queries during sealed-record reconstruction")
cx.assemble_rca_context=forbidden
d=json.load(sys.stdin)
req=pc.deserialize_persistence_contract(d["request"].encode(),pc.PersistedRequestRecord)
reg=pc.deserialize_persistence_contract(d["registration"].encode(),pc.PersistedAnalysisRecord)
ctx=pc.deserialize_persistence_contract(d["context"].encode(),pc.PersistedContextSnapshotRecord)
checkpoint=rc.deserialize_runtime_contract(d["checkpoint"].encode(),rc.RuntimeCheckpointRecord)
wire=rc.deserialize_runtime_contract(d["wire"].encode(),rc.RuntimeWireIdentity)
pins=rc.RuntimeCheckpointPins(req.request_id,req.rca_input.source,ctx.context_fingerprint,d["assembly_fingerprint"],req.rca_input.execution,wire)
out=engine.compute_analysis(AnalysisComputationInput(req,reg,ctx),checkpoint=checkpoint,expected=pins,executed_source_bundle_sha256=d["declared_fixture_source_pin"])
print(json.dumps({"pid":os.getpid(),"analysis":json.loads(serialize_rca_contract(out.analysis))},sort_keys=True,separators=(",",":")))
"""
    # Windows venv python.exe is a redirector with a separate worker PID. Launch
    # the base executable directly with this test's resolved dependency paths,
    # so the observed OS process is exactly the one executing the reconstruction.
    bootstrap = "import sys;sys.path[:]=" + repr(sys.path) + "\n"
    argv = [
        getattr(sys, "_base_executable", sys.executable),
        "-B",
        "-c",
        bootstrap + script,
    ]
    started = datetime.now(timezone.utc).isoformat()
    tick = time.monotonic()
    child = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=BACKEND,
    )
    try:
        stdout, stderr = child.communicate(_json(data), timeout=90)
    except subprocess.TimeoutExpired:
        child.kill()
        stdout, stderr = child.communicate()
        raise
    finally:
        capture = os.environ.get("AEGISOPS_E1_CHILD_CAPTURE_DIR")
        if capture:
            root = Path(capture)
            root.mkdir(parents=True, exist_ok=False)
            (root / "stdout.bin").write_bytes(stdout)
            (root / "stderr.bin").write_bytes(stderr)
            (root / "capture.json").write_bytes(
                _json(
                    dict(
                        command=argv,
                        pid=child.pid,
                        parent_pid=os.getpid(),
                        exit_code=child.returncode,
                        started_utc=started,
                        ended_utc=datetime.now(timezone.utc).isoformat(),
                        elapsed_seconds=time.monotonic() - tick,
                        input_sha256=_sha(_json(data)),
                        stdout_sha256=_sha(stdout),
                        stderr_sha256=_sha(stderr),
                    )
                )
            )
    assert child.returncode == 0, stderr[-1000:]
    # Existing optional Prophet/Plotly import warning is retained verbatim;
    # this pure composition neither installs nor activates plotting.
    assert stderr in (
        b"",
        b"Importing plotly failed. Interactive plots will not work.\r\n",
        b"Importing plotly failed. Interactive plots will not work.\n",
    )
    observed = json.loads(stdout)
    assert observed["pid"] == child.pid and child.pid != os.getpid()
    assert observed["analysis"] == _compute(case).analysis.model_dump(mode="json")


def test_engine_source_owns_no_io_storage_or_runtime_activation():
    path = BACKEND / "app/rca/engine.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    forbidden = {
        "sqlalchemy",
        "asyncpg",
        "aiokafka",
        "httpx",
        "subprocess",
        "socket",
        "os",
        "time",
        "pathlib",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not any(x.name.split(".")[0] in forbidden for x in node.names)
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in forbidden
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in {
                "execute",
                "query",
                "commit",
                "rollback",
                "begin",
                "start",
                "stop",
                "now",
                "monotonic",
            }
