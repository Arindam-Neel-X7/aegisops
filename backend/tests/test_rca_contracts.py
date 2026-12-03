"""Portable contract fixtures; no RCA runtime, generation allocator or stores.

Hashes/UUID goldens are computed independently of app.rca fingerprint helpers.
Stateful R1 replay/concurrency oracles remain obligations of 5.9/5.11.
"""

from __future__ import annotations

import copy
from collections import UserString
from contextlib import contextmanager
import hashlib
import json
from datetime import datetime, timedelta, timezone
from decimal import Context, Decimal, Inexact, Rounded, getcontext, localcontext
from uuid import NAMESPACE_DNS, UUID, uuid5

import pytest
from pydantic import TypeAdapter, ValidationError

from app.correlation.handoff import build_phase5_handoff, serialize_phase5_handoff
from app.rca.errors import (
    RCAContractError,
    RCAIdentityError,
    RCALimitError,
    RCASerializationError,
)
from app.rca.identity import (
    compute_context_fingerprint,
    compute_phase6_fingerprint,
    compute_result_fingerprint,
    derive_analysis_id,
    derive_candidate_id,
    derive_phase6_handoff_id,
    derive_request_id,
)
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    MAX_CONTEXT_BYTES,
    MAX_INPUT_BYTES,
    CandidateCause,
    Confidence,
    DeliveryRequestIdentity,
    EvidenceItem,
    ExecutionPins,
    Phase6RCAHandoff,
    RCAAnalysis,
    RCAAnalysisIdentity,
    RCAContextSnapshot,
    RCAFailure,
    RCAHypothesis,
    RCAInput,
    RCAInputReference,
    RCAPath,
    RCARunAttempt,
    ReanalysisRequestIdentity,
    ScoreComponents,
    Score,
)
from app.rca.serialization import (
    deserialize_rca_contract,
    serialize_rca_contract,
    validate_rca_input,
)
from test_correlation_blast_radius import _calculator_inputs


def encode(p):
    return json.dumps(
        p, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def hash_projection(p, *omit):
    return hashlib.sha256(
        encode({k: v for k, v in p.items() if k not in omit})
    ).hexdigest()


def golden_id(label, p):
    return str(
        uuid5(uuid5(NAMESPACE_DNS, label), hashlib.sha256(encode(p)).hexdigest())
    )


def resign_context(p):
    p["context_fingerprint"] = hash_projection(p, "context_fingerprint")
    return p


def resign_analysis(p):
    resign_context(p["context"])
    p["identity"]["context_fingerprint"] = p["context"]["context_fingerprint"]
    p["analysis_id"] = golden_id("aegisops.rca.analysis/v1", p["identity"])
    p["result_fingerprint"] = hash_projection(p, "result_fingerprint")
    return p


@pytest.fixture
def old_input():
    args = _calculator_inputs("F01")
    handoff = build_phase5_handoff(**args)
    raw = serialize_phase5_handoff(handoff)
    pins = ExecutionPins(
        policy_version="rca-policy/1.0",
        policy_fingerprint="d" * 64,
        algorithm_version="rca-baseline/1.0",
        executed_source_bundle_sha256="e" * 64,
        code_revision="a" * 40,
    )
    kwargs = dict(
        raw_handoff=raw,
        expected_tenant_id=handoff.incident.tenant_id,
        expected_environment=handoff.incident.environment,
        expected_incident_id=handoff.incident.incident_id,
        expected_revision=handoff.incident.revision,
        expected_revision_fingerprint=handoff.incident.revision_fingerprint,
        expected_handoff_fingerprint=handoff.handoff_fingerprint,
        snapshot=args["snapshot"],
        expected_topology=args["expected_topology"],
        expected_blast_policy=args["policy"],
        execution=pins,
    )
    return validate_rca_input(**kwargs), kwargs, args


@pytest.fixture
def analysis_payload(old_input):
    source_input = old_input[0].model_dump(mode="json")
    source = source_input["source"]
    member = source["member_service_ids"][0]
    evidence = [
        dict(
            schema_version="rca-evidence/1.0",
            evidence_id=str(UUID(int=n)),
            tenant_id=source["tenant_id"],
            environment=source["environment"],
            service_id=member,
            source="METRIC",
            provider="metrics",
            source_version="metrics/1.0",
            source_record_id=f"sample-{n}",
            provenance_fingerprint=str(n) * 64,
            category="latency",
            start_at=source["started_at"],
            end_at=source["last_seen_at"],
            observed_value=0.75,
            unit="ratio",
            missing_reason=None,
            redacted=False,
        )
        for n in (1, 2)
    ]
    context = resign_context(
        dict(
            schema_version="rca-context/1.0",
            source=copy.deepcopy(source),
            evidence=evidence,
            providers=[
                dict(provider="metrics", available=True, reason=None, truncated=False)
            ],
        )
    )
    identity = {
        k: source[k]
        for k in [
            "tenant_id",
            "environment",
            "incident_id",
            "incident_revision",
            "incident_revision_fingerprint",
            "handoff_fingerprint",
        ]
    }
    identity.update(
        context_fingerprint=context["context_fingerprint"],
        policy_fingerprint=source_input["execution"]["policy_fingerprint"],
        algorithm_version=source_input["execution"]["algorithm_version"],
        executed_source_bundle_sha256=source_input["execution"][
            "executed_source_bundle_sha256"
        ],
    )
    candidate = dict(
        schema_version="rca-candidate/1.0",
        candidate_id=golden_id(
            "aegisops.rca.candidate/v1",
            dict(service_id=member, category="resource-pressure"),
        ),
        service_id=member,
        category="resource-pressure",
        origin="MEMBER",
        supporting_evidence=[e["evidence_id"] for e in evidence],
        contradictory_evidence=[],
        unresolved_assumptions=[],
        topology_paths=[dict(nodes=[member], edge_types=[], direction="DOWNSTREAM")],
    )
    scores = [
        dict(
            candidate_id=candidate["candidate_id"],
            temporal=[1, 1],
            graph=[1, 1],
            symptom=[1, 1],
            contradiction=[0, 1],
            unavailable=[],
            score="100.00",
        )
    ]
    hypothesis = dict(
        schema_version="rca-hypothesis/1.0",
        rank=1,
        candidate_id=candidate["candidate_id"],
        root_cause="Possible resource pressure",
        confidence="1.0000",
        confidence_semantics="HEURISTIC_UNCALIBRATED",
        affected_services=[member],
        evidence=candidate["supporting_evidence"],
        supporting_signals=source["signal_ids"],
        contradictory_signals=[],
        topology_path=copy.deepcopy(candidate["topology_paths"]),
        explanation="Observed operational evidence supports this hypothesis",
        validation_status="EVIDENCE_CHECKED",
    )
    return resign_analysis(
        dict(
            schema_version="rca-analysis/1.0",
            analysis_id=golden_id("aegisops.rca.analysis/v1", identity),
            identity=identity,
            generation=1,
            input=source_input,
            context=context,
            candidates=[candidate],
            scores=scores,
            hypotheses=[hypothesis],
            runner_up_candidate_id=None,
            runner_up_score=None,
            runner_up_reason="NO_ALTERNATIVE",
            status="COMPLETE",
            reason=None,
            truncated=False,
            failures=[],
        )
    )


def decode(p, cls=RCAAnalysis):
    return deserialize_rca_contract(encode(p), cls)


def assert_bad(p, cls=RCAAnalysis, diagnostic=None):
    with pytest.raises(RCASerializationError) as caught:
        decode(p, cls)
    if diagnostic:
        assert diagnostic in str(caught.value.__cause__)


def at(p, path):
    for key in path:
        p = p[key]
    return p


def test_roundtrip_full_analysis_and_phase6_preserve_every_field(
    analysis_payload, old_input
):
    before = copy.deepcopy(analysis_payload)
    analysis = decode(analysis_payload)
    assert analysis.model_dump(mode="json") == before
    raw = serialize_rca_contract(analysis)
    assert (
        raw
        == encode(before)
        == serialize_rca_contract(deserialize_rca_contract(raw, RCAAnalysis))
    )
    assert analysis_payload == before
    assert analysis.analysis_id == UUID(
        golden_id("aegisops.rca.analysis/v1", before["identity"])
    )
    assert compute_context_fingerprint(analysis.context) == hash_projection(
        before["context"], "context_fingerprint"
    )
    assert compute_result_fingerprint(analysis) == hash_projection(
        before, "result_fingerprint"
    )
    payload = dict(
        schema_version="phase6-rca-handoff/1.0",
        analysis=before,
        limitations=["Heuristic confidence is not calibrated probability"],
    )
    fp = hash_projection(payload)
    payload.update(
        handoff_fingerprint=fp,
        handoff_id=str(
            uuid5(uuid5(NAMESPACE_DNS, "aegisops.rca.phase6-handoff/v1"), fp)
        ),
    )
    handoff = decode(payload, Phase6RCAHandoff)
    assert compute_phase6_fingerprint(handoff) == fp
    assert derive_phase6_handoff_id(fp) == handoff.handoff_id
    assert serialize_rca_contract(handoff) == encode(payload)
    with pytest.raises(ValidationError):
        handoff.analysis.generation = 7
    assert old_input[1]["raw_handoff"] == serialize_phase5_handoff(
        build_phase5_handoff(**old_input[2])
    )


def test_all_public_contract_fragments_roundtrip(analysis_payload):
    p = analysis_payload
    failure = dict(
        schema_version="rca-failure/1.0",
        stage="CONTEXT",
        code="CONTEXT_FAILURE",
        recoverable=True,
    )
    for cls, payload in [
        (RCAInput, p["input"]),
        (RCAInputReference, p["input"]["source"]),
        (RCAAnalysisIdentity, p["identity"]),
        (EvidenceItem, p["context"]["evidence"][0]),
        (RCAContextSnapshot, p["context"]),
        (CandidateCause, p["candidates"][0]),
        (RCAHypothesis, p["hypotheses"][0]),
        (RCAFailure, failure),
    ]:
        assert serialize_rca_contract(decode(payload, cls)) == encode(payload)


@pytest.mark.parametrize(
    "field",
    [
        "tenant_id",
        "environment",
        "incident_id",
        "incident_revision",
        "incident_revision_fingerprint",
        "handoff_fingerprint",
        "context_fingerprint",
        "policy_fingerprint",
        "algorithm_version",
        "executed_source_bundle_sha256",
    ],
)
def test_each_full_identity_field_changes_uuid_and_missing_field_rejects(field):
    p = identity_base()
    baseline = derive_analysis_id(decode(p, RCAAnalysisIdentity))
    changed = copy.deepcopy(p)
    changed[field] = (
        2
        if field == "incident_revision"
        else (
            str(UUID(int=99))
            if field.endswith("_id")
            else (
                "f" * 64
                if "fingerprint" in field or "sha256" in field
                else "different/2.0"
            )
        )
    )
    assert derive_analysis_id(decode(changed, RCAAnalysisIdentity)) != baseline
    del p[field]
    assert_bad(p, RCAAnalysisIdentity)


def identity_base():
    return dict(
        tenant_id="11111111-1111-4111-8111-111111111111",
        environment="evaluation",
        incident_id="22222222-2222-4222-8222-222222222222",
        incident_revision=1,
        incident_revision_fingerprint="a" * 64,
        handoff_fingerprint="b" * 64,
        context_fingerprint="c" * 64,
        policy_fingerprint="d" * 64,
        algorithm_version="rca-baseline/1.0",
        executed_source_bundle_sha256="e" * 64,
    )


@pytest.mark.parametrize(
    "field,value,expected",
    [
        (None, None, "4fd8d101-df4a-5160-a69b-247054f92a3c"),
        ("context_fingerprint", "f" * 64, "ce797743-a154-5306-8fb9-e6bd253e4ba2"),
        ("policy_fingerprint", "f" * 64, "cb05d717-bd87-50cf-8b90-782909097bd1"),
        (
            "algorithm_version",
            "rca-baseline/2.0",
            "49fde3ec-bffe-5876-b37a-26a4b56bd142",
        ),
        (
            "executed_source_bundle_sha256",
            "f" * 64,
            "e2efc8fd-7a4c-5f66-aaed-aed095a3d9f7",
        ),
    ],
)
def test_approved_r1_identity_goldens(field, value, expected):
    p = identity_base()
    if field:
        p[field] = value
    assert golden_id("aegisops.rca.analysis/v1", p) == expected
    assert str(derive_analysis_id(decode(p, RCAAnalysisIdentity))) == expected


def test_request_namespaces_separate_delivery_and_explicit_reanalysis():
    common = dict(tenant_id=str(UUID(int=1)), environment="prod")
    delivery = dict(
        command_kind="DELIVERY", **common, publication_event_id=str(UUID(int=2))
    )
    reanalysis = dict(
        command_kind="REANALYSE", **common, request_token=str(UUID(int=2))
    )
    a = derive_request_id(decode(delivery, DeliveryRequestIdentity))
    b = derive_request_id(decode(reanalysis, ReanalysisRequestIdentity))
    assert str(a) == golden_id("aegisops.rca.request/v1", delivery)
    assert str(b) == golden_id("aegisops.rca.request/v1", reanalysis) and a != b
    for field in ["offset", "attempt_id", "timestamp", "context_fingerprint"]:
        assert_bad({**delivery, field: 1}, DeliveryRequestIdentity)


def test_policy_algorithm_source_changes_reuse_identical_context_bytes(
    analysis_payload,
):
    original = decode(analysis_payload)
    raw_context = serialize_rca_contract(original.context)
    for key, value in [
        ("policy_fingerprint", "f" * 64),
        ("algorithm_version", "rca-baseline/2.0"),
        ("executed_source_bundle_sha256", "f" * 64),
    ]:
        p = copy.deepcopy(analysis_payload)
        p["input"]["execution"][key] = p["identity"][key] = value
        p["analysis_id"] = golden_id("aegisops.rca.analysis/v1", p["identity"])
        p["generation"] = 2  # Fixture value only; no allocator is implemented.
        updated = decode(resign_analysis(p))
        assert updated.analysis_id != original.analysis_id
        assert serialize_rca_contract(updated.context) == raw_context


def test_attempt_timing_cannot_enter_semantic_identity(analysis_payload):
    analysis = decode(analysis_payload)
    start = datetime(2026, 12, 2, tzinfo=timezone.utc)
    attempt = RCARunAttempt(
        attempt_id=UUID(int=1),
        request_id=UUID(int=2),
        analysis_id=analysis.analysis_id,
        identity_unavailable_reason=None,
        started_at=start,
        finished_at=start + timedelta(seconds=1),
        duration_seconds=1.0,
    )
    second = attempt.model_copy(
        update={"attempt_id": UUID(int=2), "duration_seconds": 0.5}
    )
    assert serialize_rca_contract(attempt) != serialize_rca_contract(second)
    for key in ["attempt_id", "duration_seconds", "started_at", "offset", "generation"]:
        p = copy.deepcopy(analysis_payload["identity"])
        p[key] = 1
        assert_bad(p, RCAAnalysisIdentity)


@pytest.mark.parametrize(
    "path",
    [
        (),
        ("input",),
        ("input", "source"),
        ("input", "execution"),
        ("input", "source", "topology"),
        ("identity",),
        ("context",),
        ("context", "source"),
        ("context", "source", "topology"),
        ("context", "evidence", 0),
        ("context", "providers", 0),
        ("candidates", 0),
        ("candidates", 0, "topology_paths", 0),
        ("scores", 0),
        ("hypotheses", 0),
        ("hypotheses", 0, "topology_path", 0),
    ],
)
def test_unknown_nested_field_rejects_even_with_recomputed_hashes(
    analysis_payload, path
):
    at(analysis_payload, path)["expected_root_cause"] = "truth must not enter contracts"
    assert_bad(resign_analysis(analysis_payload))


@pytest.mark.parametrize(
    "key",
    [
        "tool_command",
        "remediation",
        "approval",
        "agent_thread",
        "risk",
        "expected_root_cause",
    ],
)
def test_downstream_contract_carries_no_action_authority(analysis_payload, key):
    p = dict(
        schema_version="phase6-rca-handoff/1.0",
        analysis=analysis_payload,
        limitations=["Uncalibrated heuristic"],
    )
    p[key] = "forbidden"
    fp = hash_projection(p)
    p.update(
        handoff_fingerprint=fp,
        handoff_id=str(
            uuid5(uuid5(NAMESPACE_DNS, "aegisops.rca.phase6-handoff/v1"), fp)
        ),
    )
    assert_bad(p, Phase6RCAHandoff)


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-12-02",
        "2026-12-02T00:00:00",
        "2026-12-02T00:00:00+01:00",
        "2026-12-02T00:00:00+00:00",
        "2026-12-02T00:00:00Z\n",
        "2026-12-02T00:00:00Zjunk",
        "2026-12-02T00:00:00.1234567Z",
        "2026-02-30T00:00:00Z",
        123,
        True,
    ],
)
def test_exact_utc_format_rejects_invalid_and_noncanonical_timestamps(
    analysis_payload, timestamp
):
    analysis_payload["context"]["evidence"][0]["start_at"] = timestamp
    assert_bad(resign_analysis(analysis_payload))


@pytest.mark.parametrize(
    "path,key,value",
    [
        (("identity",), "incident_revision", True),
        (("identity",), "incident_revision", "1"),
        (("identity",), "incident_revision", 0),
        (("identity",), "incident_revision", 2**64),
        ((), "generation", True),
        (("hypotheses", 0), "rank", True),
        (("context", "providers", 0), "available", 1),
        (("identity",), "tenant_id", "11111111111141118111111111111111"),
        (("identity",), "environment", "prod\n"),
        (("identity",), "policy_fingerprint", "D" * 64),
        (("identity",), "policy_fingerprint", "d" * 64 + "\n"),
        (("scores", 0), "temporal", [True, 1]),
        (("scores", 0), "graph", [1, 0]),
        (("scores", 0), "graph", [2, 1]),
        (("scores", 0), "score", "100.01"),
        (("scores", 0), "score", "1.001"),
        (("hypotheses", 0), "confidence", "1.0001"),
        (("hypotheses", 0), "confidence_semantics", "CALIBRATED"),
        (("hypotheses", 0), "validation_status", "CONFIRMED_CAUSE"),
    ],
)
def test_strict_types_ranges_and_confidence_semantics(
    analysis_payload, path, key, value
):
    at(analysis_payload, path)[key] = value
    assert_bad(resign_analysis(analysis_payload))


@pytest.mark.parametrize(
    "path,key",
    [
        (("input", "source"), "signal_ids"),
        (("input", "source"), "member_service_ids"),
        (("context",), "evidence"),
        (("context",), "providers"),
        ((), "candidates"),
        ((), "scores"),
        ((), "hypotheses"),
        (("candidates", 0), "supporting_evidence"),
        (("candidates", 0), "topology_paths"),
        (("hypotheses", 0), "supporting_signals"),
    ],
)
def test_duplicate_stable_keys_reject(analysis_payload, path, key):
    seq = at(analysis_payload, path)[key]
    seq.append(copy.deepcopy(seq[0]))
    assert_bad(resign_analysis(analysis_payload))


@pytest.mark.parametrize(
    "kind",
    [
        "tenant",
        "environment",
        "provider",
        "window",
        "missing_reason",
        "redaction",
        "evidence_link",
        "signal_link",
        "candidate_link",
        "confidence",
        "origin",
        "path",
        "affected",
        "score_coverage",
        "rank",
        "status_reason",
        "truncation",
        "direct_support",
        "unknown_measurement",
    ],
)
def test_coordinated_semantic_corruption_rejects_after_resigning(
    analysis_payload, kind
):
    p = analysis_payload
    evidence, c, h = p["context"]["evidence"][0], p["candidates"][0], p["hypotheses"][0]
    if kind == "tenant":
        evidence["tenant_id"] = str(UUID(int=99))
    elif kind == "environment":
        evidence["environment"] = "foreign"
    elif kind == "provider":
        evidence["provider"] = "not-observed"
    elif kind == "window":
        evidence["start_at"] = "2000-01-01T00:00:00Z"
    elif kind == "missing_reason":
        evidence["observed_value"] = None
    elif kind == "redaction":
        evidence["redacted"] = True
    elif kind == "evidence_link":
        c["supporting_evidence"] = h["evidence"] = [str(UUID(int=99))]
    elif kind == "signal_link":
        h["supporting_signals"] = [str(UUID(int=99))]
    elif kind == "candidate_link":
        h["candidate_id"] = str(UUID(int=99))
    elif kind == "confidence":
        h["confidence"] = "0.5000"
    elif kind == "origin":
        c["origin"] = "DEPENDENCY"
    elif kind == "path":
        c["topology_paths"][0]["nodes"] = h["topology_path"][0]["nodes"] = [
            str(UUID(int=99))
        ]
    elif kind == "affected":
        h["affected_services"] = [str(UUID(int=99))]
    elif kind == "score_coverage":
        p["scores"] = []
    elif kind == "rank":
        h["rank"] = 2
    elif kind == "status_reason":
        p["reason"] = "MISSING_CONTEXT"
    elif kind == "truncation":
        p["context"]["providers"][0]["truncated"] = True
    elif kind == "direct_support":
        for e in p["context"]["evidence"]:
            e["source"] = "TOPOLOGY"
    elif kind == "unknown_measurement":
        for e in p["context"]["evidence"]:
            e.update(observed_value=None, missing_reason="NOT_OBSERVED")
    diagnostics = {
        "tenant": "Foreign evidence scope",
        "environment": "Foreign evidence scope",
        "provider": "Evidence has no available provider",
        "window": "Evidence outside approved context window",
        "missing_reason": "Unavailable measurement needs a reason",
        "redaction": "Observed measurement needs a unit",
        "evidence_link": "Dangling evidence reference",
        "signal_link": "Foreign hypothesis signal",
        "candidate_link": "Hypothesis score/tie ordering mismatch",
        "confidence": "Heuristic confidence/score mismatch",
        "origin": "Candidate origin mismatch",
        "path": "Candidate path endpoints mismatch",
        "affected": "Unknown affected service",
        "score_coverage": "Scores must cover each candidate exactly once",
        "rank": "Hypothesis ranks must be contiguous",
        "status_reason": "Status/reason mismatch",
        "truncation": "COMPLETE needs nontruncated available context",
        "direct_support": "COMPLETE requires threshold and direct support",
        "unknown_measurement": "COMPLETE requires threshold and direct support",
    }
    assert_bad(resign_analysis(p), diagnostic=diagnostics[kind])


def test_missing_measurement_and_provider_are_explicit_not_fabricated_zero(
    analysis_payload,
):
    p = analysis_payload
    for e in p["context"]["evidence"]:
        e.update(observed_value=None, unit=None, missing_reason="NOT_OBSERVED")
    p.update(status="INSUFFICIENT_CONTEXT", reason="NO_DIRECT_SUPPORT", hypotheses=[])
    model = decode(resign_analysis(p))
    assert all(
        e.observed_value is None and e.missing_reason.value == "NOT_OBSERVED"
        for e in model.context.evidence
    )


@pytest.mark.parametrize(
    "status,reason,failures",
    [
        ("INSUFFICIENT_CONTEXT", "MISSING_CONTEXT", []),
        ("AMBIGUOUS", "TIE_OR_MARGIN", []),
        (
            "PARTIAL_FAILURE",
            "PROVIDER_FAILURE",
            [dict(stage="CONTEXT", code="CONTEXT_FAILURE", recoverable=False)],
        ),
        (
            "FAILED",
            "PROCESSING_FAILURE",
            [dict(stage="SCORING", code="SCORING_FAILURE", recoverable=False)],
        ),
        ("SUPERSEDED", "SUPERSEDED", []),
    ],
)
def test_non_success_statuses_remain_serializable(
    analysis_payload, status, reason, failures
):
    p = analysis_payload
    if status == "AMBIGUOUS":
        alternative = copy.deepcopy(p["candidates"][0])
        alternative["category"] = "z-alternative"
        alternative["candidate_id"] = golden_id(
            "aegisops.rca.candidate/v1",
            dict(
                service_id=alternative["service_id"], category=alternative["category"]
            ),
        )
        p["candidates"].append(alternative)
        score = copy.deepcopy(p["scores"][0])
        score["candidate_id"] = alternative["candidate_id"]
        p["scores"].append(score)
        # Scores use candidate UUID order, independently from hypothesis ranking.
        p["scores"].sort(key=lambda s: s["candidate_id"])
        p.update(
            runner_up_candidate_id=alternative["candidate_id"],
            runner_up_score="100.00",
            runner_up_reason=None,
        )
    for f in failures:
        f["schema_version"] = "rca-failure/1.0"
    p.update(status=status, reason=reason, failures=failures)
    assert decode(resign_analysis(p)).status.value == status


@pytest.mark.parametrize(
    "field", ["exception", "message", "traceback", "password", "dsn"]
)
def test_failure_records_cannot_retain_exception_objects_or_arbitrary_diagnostics(
    field,
):
    p = dict(
        schema_version="rca-failure/1.0",
        stage="CONTEXT",
        code="CONTEXT_FAILURE",
        recoverable=True,
    )
    p[field] = "forbidden diagnostic"
    assert_bad(p, RCAFailure)


@pytest.mark.parametrize("variant", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_nonfinite_json_rejects(analysis_payload, variant):
    raw = encode(analysis_payload).replace(
        b'"observed_value":0.75', ('"observed_value":' + variant).encode(), 1
    )
    with pytest.raises(RCASerializationError):
        deserialize_rca_contract(raw, RCAAnalysis)


@pytest.mark.parametrize(
    "needle", [b'"generation":1', b'"rank":1', b'"provider":"metrics"']
)
def test_duplicate_json_keys_reject_at_each_depth(analysis_payload, needle):
    raw = encode(analysis_payload).replace(needle, needle + b"," + needle, 1)
    with pytest.raises(RCASerializationError):
        deserialize_rca_contract(raw, RCAAnalysis)


@pytest.mark.parametrize(
    "bad", [b"[]", b"null", b"{} trailing", b"\xff", "{}", None, bytearray(b"{}")]
)
def test_invalid_wire_objects_reject(bad):
    with pytest.raises(RCASerializationError):
        deserialize_rca_contract(bad, RCAAnalysis)


def test_input_dictionary_and_unordered_collection_permutations_are_deterministic(
    analysis_payload,
):
    raw = serialize_rca_contract(decode(analysis_payload))
    p = copy.deepcopy(analysis_payload)
    p["context"]["evidence"].reverse()
    p["candidates"][0]["supporting_evidence"].reverse()
    p["hypotheses"][0]["evidence"].reverse()
    # Semantic collection order normalizes before its declared hash is checked.
    reordered = dict(reversed(list(p.items())))
    assert serialize_rca_contract(decode(reordered)) == raw


@pytest.mark.parametrize(
    "kind", ["extra", "bool", "nested", "cycle", "missing", "decimal_float", "nan"]
)
def test_unsafe_python_model_copies_are_revalidated_before_encoding(
    analysis_payload, kind
):
    m = decode(analysis_payload)
    if kind == "extra":
        m = m.model_copy(update={"unexpected": 1})
    elif kind == "bool":
        m = m.model_copy(update={"generation": True})
    elif kind == "nested":
        m = m.model_copy(
            update={"context": m.context.model_copy(update={"unexpected": 1})}
        )
    elif kind == "cycle":
        m = m.model_copy(update={"context": m})
    elif kind == "missing":
        m = m.model_copy()
        del m.__dict__["generation"]
    elif kind == "decimal_float":
        m = m.model_copy(
            update={"scores": (m.scores[0].model_copy(update={"score": 100.0}),)}
        )
    elif kind == "nan":
        m = m.model_copy(
            update={
                "context": m.context.model_copy(
                    update={
                        "evidence": (
                            m.context.evidence[0].model_copy(
                                update={"observed_value": float("nan")}
                            ),
                        )
                    }
                )
            }
        )
    with pytest.raises(RCASerializationError):
        serialize_rca_contract(m)


@pytest.mark.parametrize(
    "field",
    [
        "environment",
        "incident_revision_fingerprint",
        "handoff_fingerprint",
        "tenant_id",
        "incident_id",
        "incident_revision",
    ],
)
def test_authenticated_old_handoff_rejects_wrong_independent_pins(old_input, field):
    kwargs = old_input[1].copy()
    key = "expected_" + (
        "revision"
        if field == "incident_revision"
        else "revision_fingerprint"
        if field == "incident_revision_fingerprint"
        else field
    )
    kwargs[key] = (
        UUID(int=99)
        if field.endswith("_id")
        else (
            2
            if field == "incident_revision"
            else ("f" * 64 if "fingerprint" in field else "foreign")
        )
    )
    with pytest.raises(RCAContractError):
        validate_rca_input(**kwargs)


@pytest.mark.parametrize(
    "field", ["membership_fingerprint", "context_fingerprint", "topology_fingerprint"]
)
def test_old_handoff_altered_membership_and_topology_reject(old_input, field):
    kwargs = old_input[1].copy()
    p = json.loads(kwargs["raw_handoff"])
    if field == "membership_fingerprint":
        p[field] = "f" * 64
    elif field == "context_fingerprint":
        p["topology_context"][field] = "f" * 64
    else:
        p["topology_context"]["topology_snapshot"]["snapshot_fingerprint"] = "f" * 64
    kwargs["raw_handoff"] = encode(p)
    with pytest.raises(RCAContractError):
        validate_rca_input(**kwargs)


def test_self_consistent_old_handoff_cannot_override_external_graph_pin(old_input):
    kwargs = old_input[1].copy()
    kwargs["expected_topology"] = kwargs["expected_topology"].model_copy(
        update={"topology_version": "wrong/1.0"}
    )
    with pytest.raises(RCAContractError):
        validate_rca_input(**kwargs)


@pytest.mark.parametrize(
    "cls,part,limit",
    [
        (RCAInput, "input", MAX_INPUT_BYTES),
        (RCAContextSnapshot, "context", MAX_CONTEXT_BYTES),
        (RCAAnalysis, None, MAX_ANALYSIS_BYTES),
    ],
)
def test_exact_raw_byte_ceiling_and_one_byte_over(analysis_payload, cls, part, limit):
    raw = encode(analysis_payload[part] if part else analysis_payload)
    padded = raw + b" " * (limit - len(raw))
    assert serialize_rca_contract(deserialize_rca_contract(padded, cls)) == raw
    with pytest.raises(RCALimitError):
        deserialize_rca_contract(padded + b" ", cls)


def test_original_handoff_has_stricter_rca_eight_mib_ceiling(old_input):
    kwargs = old_input[1].copy()
    raw = kwargs["raw_handoff"]
    kwargs["raw_handoff"] = raw + b" " * (MAX_INPUT_BYTES - len(raw))
    assert validate_rca_input(**kwargs) == old_input[0]
    kwargs["raw_handoff"] += b" "
    with pytest.raises(RCALimitError):
        validate_rca_input(**kwargs)


@pytest.mark.parametrize("field,length", [("evidence", 257), ("providers", 9)])
def test_context_collection_cap_before_fingerprint_acceptance(
    analysis_payload, field, length
):
    p = analysis_payload["context"]
    p[field] = [copy.deepcopy(p[field][0]) for _ in range(length)]
    assert_bad(resign_context(p), RCAContextSnapshot)


@pytest.mark.parametrize(
    "field,length",
    [("candidates", 65), ("hypotheses", 4), ("scores", 65), ("failures", 9)],
)
def test_analysis_collection_caps(analysis_payload, field, length):
    if field == "failures":
        value = dict(
            schema_version="rca-failure/1.0",
            stage="CONTEXT",
            code="CONTEXT_FAILURE",
            recoverable=True,
        )
    else:
        value = analysis_payload[field][0]
    analysis_payload[field] = [copy.deepcopy(value) for _ in range(length)]
    assert_bad(resign_analysis(analysis_payload))


@pytest.mark.parametrize(
    "nodes,edges",
    [
        ([], []),
        ([str(UUID(int=n)) for n in range(5)], ["sync"] * 4),
        ([str(UUID(int=1)), str(UUID(int=1))], ["sync"]),
        ([str(UUID(int=1)), str(UUID(int=2))], []),
    ],
)
def test_invalid_path_shape_rejects(nodes, edges):
    with pytest.raises(ValidationError):
        RCAPath.model_validate_json(
            encode(dict(nodes=nodes, edge_types=edges, direction="DOWNSTREAM"))
        )


def test_identity_functions_reject_unvalidated_or_wrong_contract_types():
    with pytest.raises(RCAIdentityError):
        derive_analysis_id(identity_base())
    with pytest.raises(RCAIdentityError):
        derive_request_id(identity_base())
    with pytest.raises(RCAIdentityError):
        derive_candidate_id("not-a-uuid", "latency")
    model = decode(identity_base(), RCAAnalysisIdentity)
    with pytest.raises(RCAIdentityError):
        derive_analysis_id(model.model_copy(update={"incident_revision": True}))


def test_review_pin_types_before_equality(old_input):
    kwargs = old_input[1].copy()
    kwargs["expected_environment"] = UserString(kwargs["expected_environment"])
    with pytest.raises(RCAContractError):
        validate_rca_input(**kwargs)


def test_review_dependency_requires_downstream_eligibility_path(analysis_payload):
    p = analysis_payload
    service = str(UUID(int=99))
    c, h = p["candidates"][0], p["hypotheses"][0]
    c.update(service_id=service, origin="DEPENDENCY", topology_paths=[])
    c["candidate_id"] = golden_id(
        "aegisops.rca.candidate/v1", dict(service_id=service, category=c["category"])
    )
    p["scores"][0]["candidate_id"] = h["candidate_id"] = c["candidate_id"]
    h.update(affected_services=[service], topology_path=[])
    for e in p["context"]["evidence"]:
        e["service_id"] = service
    assert_bad(
        resign_analysis(p),
        diagnostic="Dependency candidate requires a downstream eligibility path",
    )


def test_review_score_must_match_exact_captured_components(analysis_payload):
    p = analysis_payload
    for name in ["temporal", "graph", "symptom", "contradiction"]:
        p["scores"][0][name] = [0, 1]
    assert_bad(resign_analysis(p), diagnostic="Score/component mismatch")


def test_review_recoverable_persistence_failure_is_attempt_only(analysis_payload):
    p = analysis_payload
    p.update(
        status="FAILED",
        reason="PROCESSING_FAILURE",
        failures=[
            dict(
                schema_version="rca-failure/1.0",
                stage="PERSISTENCE",
                code="PERSISTENCE_FAILURE",
                recoverable=True,
            )
        ],
    )
    assert_bad(
        resign_analysis(p),
        diagnostic="Recoverable failure belongs to attempt lifecycle",
    )


def test_review_json_decimal_fields_require_strings(analysis_payload):
    p = analysis_payload
    p["scores"][0]["score"] = 100
    p["hypotheses"][0]["confidence"] = 1
    assert_bad(p, diagnostic="Canonical decimal string required")


@pytest.mark.parametrize("case_id", [f"F{i:02d}" for i in range(1, 17)])
def test_all_retained_phase4_handoff_shapes_compatible(case_id, old_input):
    args = _calculator_inputs(case_id)
    handoff = build_phase5_handoff(**args)
    raw = serialize_phase5_handoff(handoff)
    before = args["snapshot"].model_dump_json()
    kwargs = old_input[1].copy()
    kwargs.update(
        raw_handoff=raw,
        expected_tenant_id=handoff.incident.tenant_id,
        expected_environment=handoff.incident.environment,
        expected_incident_id=handoff.incident.incident_id,
        expected_revision=handoff.incident.revision,
        expected_revision_fingerprint=handoff.incident.revision_fingerprint,
        expected_handoff_fingerprint=handoff.handoff_fingerprint,
        snapshot=args["snapshot"],
        expected_topology=args["expected_topology"],
        expected_blast_policy=args["policy"],
    )
    model = validate_rca_input(**kwargs)
    assert model.source.topology_truncated == handoff.topology_context.truncated
    assert (
        model.source.topology_context_fingerprint
        == handoff.topology_context.context_fingerprint
    )
    assert (
        model.source.topology_truncation_reasons
        == handoff.topology_context.truncation_reasons
    )
    assert raw == serialize_phase5_handoff(handoff)
    assert args["snapshot"].model_dump_json() == before


@pytest.mark.parametrize(
    "component,score,confidence",
    [("temporal", "60.00", "0.6000"), ("contradiction", "70.00", "0.7000")],
)
def test_exact_approved_component_oracles(
    analysis_payload, component, score, confidence
):
    p = analysis_payload
    p["scores"][0][component] = [0, 1] if component == "temporal" else [1, 1]
    p["scores"][0]["score"] = score
    p["hypotheses"][0]["confidence"] = confidence
    assert str(decode(resign_analysis(p)).scores[0].score) == score


def test_recoverable_failure_is_serialized_only_in_attempt(analysis_payload):
    analysis = decode(analysis_payload)
    p = dict(
        schema_version="rca-attempt/1.0",
        attempt_id=str(UUID(int=1)),
        request_id=str(UUID(int=2)),
        analysis_id=str(analysis.analysis_id),
        identity_unavailable_reason=None,
        started_at="2026-12-02T00:00:00Z",
        finished_at="2026-12-02T00:00:01Z",
        duration_seconds=1.0,
        failures=[
            dict(
                schema_version="rca-failure/1.0",
                stage="PERSISTENCE",
                code="PERSISTENCE_FAILURE",
                recoverable=True,
            )
        ],
    )
    m = decode(p, RCARunAttempt)
    assert m.failures[0].recoverable
    assert serialize_rca_contract(m) == encode(p)


def test_upstream_only_path_does_not_prove_dependency_eligibility(analysis_payload):
    p = analysis_payload
    c, h = p["candidates"][0], p["hypotheses"][0]
    member, service = c["service_id"], str(UUID(int=99))
    c.update(
        service_id=service,
        origin="DEPENDENCY",
        topology_paths=[
            dict(nodes=[service, member], edge_types=["sync"], direction="UPSTREAM")
        ],
    )
    c["candidate_id"] = golden_id(
        "aegisops.rca.candidate/v1", dict(service_id=service, category=c["category"])
    )
    h["candidate_id"] = p["scores"][0]["candidate_id"] = c["candidate_id"]
    h["topology_path"] = copy.deepcopy(c["topology_paths"])
    assert_bad(
        resign_analysis(p),
        diagnostic="Dependency candidate requires a downstream eligibility path",
    )


def test_input_truncation_forbids_complete_even_when_rehashed(analysis_payload):
    p = analysis_payload
    for source in [p["input"]["source"], p["context"]["source"]]:
        source.update(
            topology_truncated=True, topology_truncation_reasons=["hop_limit"]
        )
    assert_bad(
        resign_analysis(p), diagnostic="COMPLETE needs nontruncated available context"
    )


def test_final_review_negative_zero_is_not_encodable(analysis_payload):
    model = (
        decode(analysis_payload)
        .hypotheses[0]
        .model_copy(update={"confidence": Decimal("-0.0000")})
    )
    with pytest.raises(RCASerializationError):
        serialize_rca_contract(model)


def test_final_review_pre_context_attempt_has_request_without_analysis_id():
    p = dict(
        schema_version="rca-attempt/1.0",
        attempt_id=str(UUID(int=1)),
        request_id=str(UUID(int=2)),
        analysis_id=None,
        identity_unavailable_reason="CONTEXT_NOT_BOUND",
        started_at="2026-12-02T00:00:00Z",
        finished_at="2026-12-02T00:00:01Z",
        duration_seconds=1.0,
        failures=[
            dict(
                schema_version="rca-failure/1.0",
                stage="CONTEXT",
                code="CONTEXT_FAILURE",
                recoverable=True,
            )
        ],
    )
    assert serialize_rca_contract(decode(p, RCARunAttempt)) == encode(p)


def test_final_review_ambiguity_requires_real_runner_up(analysis_payload):
    p = analysis_payload
    p.update(status="AMBIGUOUS", reason="TIE_OR_MARGIN")
    assert_bad(
        resign_analysis(p), diagnostic="AMBIGUOUS requires a measured runner-up margin"
    )


def test_wire_schema_declares_decimal_strings():
    assert (
        RCAHypothesis.model_json_schema()["properties"]["confidence"]["type"]
        == "string"
    )
    assert (
        ScoreComponents.model_json_schema()["properties"]["score"]["type"] == "string"
    )


def r1_scored_payload(payload, score="85.55", confidence="0.8555", symptom=(311, 600)):
    p = copy.deepcopy(payload)
    p["scores"][0].update(
        temporal=[1, 1],
        graph=[1, 1],
        symptom=list(symptom),
        contradiction=[0, 1],
        score=score,
    )
    p["hypotheses"][0]["confidence"] = confidence
    return resign_analysis(p)


def test_r1_review_correct_8555_survives_precision_three(analysis_payload):
    p = r1_scored_payload(analysis_payload)
    with localcontext() as caller:
        caller.prec = 3
        assert serialize_rca_contract(decode(p)) == encode(p)


def test_r1_review_incorrect_8560_rejected_at_precision_three(analysis_payload):
    p = r1_scored_payload(analysis_payload, "85.60", "0.8560")
    with localcontext() as caller:
        caller.prec = 3
        assert_bad(p, diagnostic="Score/component mismatch")


_R1_CONTEXTS = [
    pytest.param(28, "ROUND_HALF_EVEN", False, False, id="default"),
    pytest.param(3, "ROUND_HALF_EVEN", False, False, id="precision3"),
    pytest.param(1, "ROUND_FLOOR", False, False, id="precision1-floor"),
    pytest.param(3, "ROUND_CEILING", False, False, id="ceiling"),
    pytest.param(50, "ROUND_DOWN", False, False, id="precision50-down"),
    pytest.param(3, "ROUND_HALF_UP", False, False, id="half-up"),
    pytest.param(3, "ROUND_HALF_EVEN", True, False, id="rounding-traps"),
    pytest.param(1, "ROUND_UP", True, True, id="tight-exponents-traps"),
]


def r1_context_state(ctx):
    return (
        ctx.prec,
        ctx.rounding,
        ctx.Emin,
        ctx.Emax,
        ctx.capitals,
        ctx.clamp,
        dict(ctx.flags),
        dict(ctx.traps),
    )


@contextmanager
def r1_caller_context(precision, rounding, traps, tight):
    outer = getcontext()
    outer_before = r1_context_state(outer)
    with localcontext(
        Context(
            prec=precision,
            rounding=rounding,
            Emin=-1 if tight else -999999,
            Emax=1 if tight else 999999,
            capitals=0,
            clamp=int(tight),
        )
    ) as caller:
        caller.traps[Inexact] = traps
        caller.traps[Rounded] = traps
        caller.flags[Inexact] = True  # Existing caller flags must not be cleared.
        before = r1_context_state(caller)
        try:
            yield caller
        finally:
            assert getcontext() is caller
            assert r1_context_state(caller) == before
    assert getcontext() is outer
    assert r1_context_state(outer) == outer_before


@pytest.mark.parametrize("precision,rounding,traps,tight", _R1_CONTEXTS)
@pytest.mark.parametrize(
    "incorrect", [False, True], ids=["valid-85.55", "invalid-85.60"]
)
def test_r1_score_validation_is_context_independent(
    analysis_payload, precision, rounding, traps, tight, incorrect
):
    p = r1_scored_payload(
        analysis_payload,
        "85.60" if incorrect else "85.55",
        "0.8560" if incorrect else "0.8555",
    )
    with r1_caller_context(precision, rounding, traps, tight):
        if incorrect:
            assert_bad(p, diagnostic="Score/component mismatch")
        else:
            decoded = decode(p)
            assert str(decoded.scores[0].score) == "85.55"
            assert str(decoded.hypotheses[0].confidence) == "0.8555"
            assert serialize_rca_contract(decoded) == encode(p)


@pytest.mark.parametrize("precision,rounding,traps,tight", _R1_CONTEXTS)
@pytest.mark.parametrize(
    "status,second_score,symptom,valid",
    [
        ("COMPLETE", "75.55", (37, 200), True),
        ("COMPLETE", "75.56", (139, 750), False),
        ("AMBIGUOUS", "75.56", (139, 750), True),
        ("AMBIGUOUS", "75.55", (37, 200), False),
    ],
)
def test_r1_ranking_and_margin_ignore_caller_context(
    analysis_payload,
    precision,
    rounding,
    traps,
    tight,
    status,
    second_score,
    symptom,
    valid,
):
    p = r1_scored_payload(analysis_payload)
    alternative = copy.deepcopy(p["candidates"][0])
    alternative["category"] = "z-alternative"
    alternative["candidate_id"] = golden_id(
        "aegisops.rca.candidate/v1",
        dict(service_id=alternative["service_id"], category=alternative["category"]),
    )
    p["candidates"].append(alternative)
    second = copy.deepcopy(p["scores"][0])
    second.update(
        candidate_id=alternative["candidate_id"],
        symptom=list(symptom),
        score=second_score,
    )
    p["scores"].append(second)
    p["scores"].sort(key=lambda s: s["candidate_id"])
    p.update(
        runner_up_candidate_id=alternative["candidate_id"],
        runner_up_score=second_score,
        runner_up_reason=None,
        status=status,
        reason=None if status == "COMPLETE" else "TIE_OR_MARGIN",
    )
    resign_analysis(p)
    with r1_caller_context(precision, rounding, traps, tight):
        if valid:
            result = decode(p)
            assert result.hypotheses[0].candidate_id != result.runner_up_candidate_id
            assert serialize_rca_contract(result) == encode(p)
        else:
            assert_bad(
                p,
                diagnostic="ten-point margin"
                if status == "COMPLETE"
                else "measured runner-up margin",
            )


@pytest.mark.parametrize("precision,rounding,traps,tight", _R1_CONTEXTS)
@pytest.mark.parametrize(
    "symptom,score,confidence",
    [((1, 6000), "70.00", "0.7000"), ((1, 2000), "70.02", "0.7002")],
)
def test_r1_half_even_policy_is_independent_of_caller_rounding(
    analysis_payload, precision, rounding, traps, tight, symptom, score, confidence
):
    p = r1_scored_payload(analysis_payload, score, confidence, symptom)
    with r1_caller_context(precision, rounding, traps, tight):
        assert serialize_rca_contract(decode(p)) == encode(p)


@pytest.mark.parametrize("precision,rounding,traps,tight", _R1_CONTEXTS)
@pytest.mark.parametrize(
    "annotation,raw,expected",
    [(Score, '"85.55"', "85.55"), (Confidence, '"0.8555"', "0.8555")],
    ids=["score", "confidence"],
)
def test_r1_decimal_field_validation_preserves_caller_context(
    precision, rounding, traps, tight, annotation, raw, expected
):
    with r1_caller_context(precision, rounding, traps, tight):
        assert str(TypeAdapter(annotation).validate_json(raw)) == expected


@pytest.mark.parametrize("precision,rounding,traps,tight", _R1_CONTEXTS)
def test_r1_incorrect_confidence_rejected_after_valid_score(
    analysis_payload, precision, rounding, traps, tight
):
    p = r1_scored_payload(analysis_payload, "85.55", "0.8556")
    with r1_caller_context(precision, rounding, traps, tight):
        assert_bad(p, diagnostic="Heuristic confidence/score mismatch")


@pytest.mark.parametrize("precision,rounding,traps,tight", _R1_CONTEXTS)
def test_r1_close_scores_beat_opposing_category_tie_break(
    analysis_payload, precision, rounding, traps, tight
):
    p = r1_scored_payload(analysis_payload)
    high = p["candidates"][0]
    high["category"] = "z-high"
    high["candidate_id"] = golden_id(
        "aegisops.rca.candidate/v1",
        dict(service_id=high["service_id"], category=high["category"]),
    )
    low = copy.deepcopy(high)
    low["category"] = "a-low"
    low["candidate_id"] = golden_id(
        "aegisops.rca.candidate/v1",
        dict(service_id=low["service_id"], category=low["category"]),
    )
    p["candidates"] = [low, high]
    p["scores"][0]["candidate_id"] = high["candidate_id"]
    second = copy.deepcopy(p["scores"][0])
    second.update(candidate_id=low["candidate_id"], symptom=[259, 500], score="85.54")
    p["scores"].append(second)
    p["scores"].sort(key=lambda s: s["candidate_id"])
    p["hypotheses"][0]["candidate_id"] = high["candidate_id"]
    p.update(
        status="AMBIGUOUS",
        reason="TIE_OR_MARGIN",
        runner_up_candidate_id=low["candidate_id"],
        runner_up_score="85.54",
        runner_up_reason=None,
    )
    resign_analysis(p)
    with r1_caller_context(precision, rounding, traps, tight):
        result = decode(p)
        assert result.hypotheses[0].candidate_id == UUID(high["candidate_id"])
        assert result.runner_up_candidate_id == UUID(low["candidate_id"])
        assert serialize_rca_contract(result) == encode(p)
