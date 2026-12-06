"""Contracts and internal ranking/confidence/coverage helper qualification."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import random
from decimal import (
    Decimal,
    Inexact,
    ROUND_DOWN,
    ROUND_HALF_EVEN,
    ROUND_UP,
    localcontext,
)
from fractions import Fraction
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError

from app.rca import ranking as r
from app.rca.candidates import (
    deserialize_candidate_generation_result,
    generate_candidates_from_assembly,
)
from app.rca.context import RCAContextAssemblyResult
from app.rca.config import compute_policy_fingerprint, deserialize_rca_policy
from app.rca.identity import derive_candidate_id
from app.rca.models import FailureCode, RCAContextSnapshot, RCAFailure
from app.rca.scoring import (
    CandidateScoreLedger,
    ScoringResult,
    deserialize_scoring_result,
    score_candidates_from_assembly as approved_score_from_assembly,
)

FIXTURE = Path(__file__).parent / "fixtures/rca_ranking_oracles.json"
ORACLES = json.loads(FIXTURE.read_bytes())
REFERENCES = ORACLES["retained_runtime_references"]
TYPES = (
    r.RankingDecision,
    r.DecisionMethod,
    r.RankedCandidate,
    r.RunnerUpDecision,
    r.EligibilityDecision,
    r.RankingCoverage,
    r.ProviderCompleteness,
    r.ComponentCoverage,
    r.CandidateRetention,
)


def canonical(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()


def seal(value: dict[str, Any]) -> bytes:
    payload = copy.deepcopy(value)
    payload.pop("decision_fingerprint", None)
    payload["decision_fingerprint"] = hashlib.sha256(canonical(payload)).hexdigest()
    return canonical(payload)


def ratio(n: int, d: int) -> list[int]:
    f = Fraction(n, d)
    return [f.numerator, f.denominator]


def capture(reference: dict[str, Any]) -> dict[str, Any]:
    """Populate a test capture from retained facts and independent expected order.

    This is fixture assembly, not a production ranking or source-binding claim.
    It performs no scoring, queries, calibration or policy tuning.
    """
    reference = copy.deepcopy(reference)
    given, expected = reference["given"], reference["expected_tuple"]
    policy = given["admitted"]["policy"]
    candidates = {c["candidate_id"]: c for c in given["generation"]["candidates"]}
    scores = {c["candidate_id"]: c for c in given["scoring"]["candidate_ledgers"]}
    evidence = {e["evidence_id"]: e for e in given["context"]["evidence"]}
    rows = []
    for rank, cid in enumerate(expected["ordered_ids"], 1):
        candidate, ledger = candidates[cid], scores[cid]
        active = policy["scoring"]["active_components"]
        available = [
            c["component"]
            for c in ledger["contributions"]
            if c["availability"] == "AVAILABLE" and c["component"] in active
        ]
        direct = [
            eid
            for eid in candidate["supporting_evidence"]
            if (
                not evidence[eid]["redacted"]
                and evidence[eid]["observed_value"] is not None
                and evidence[eid]["source"] != "TOPOLOGY"
                and evidence[eid]["service_id"] == candidate["service_id"]
            )
        ]
        score = ledger["components"]["score"]
        cents = int(score.replace(".", ""))
        rows.append(
            dict(
                rank=rank,
                candidate_id=cid,
                service_id=candidate["service_id"],
                category=candidate["category"],
                score=score,
                confidence=f"{cents // 10000}.{cents % 10000:04d}",
                direct_support_ids=direct,
                contradictory_evidence_ids=candidate["contradictory_evidence"],
                component_coverage=dict(
                    active_components=active,
                    available_active_components=available,
                    unavailable_active_components=[
                        c for c in active if c not in available
                    ],
                    disabled_components=policy["scoring"]["unavailable_components"],
                    fraction=ratio(len(available), len(active)),
                ),
            )
        )
    provider_rows = given["context"]["providers"]
    enabled = [p["provider"] for p in policy["providers"] if p["enabled"]]
    available_ids = [
        p["provider"]
        for p in provider_rows
        if p["provider"] in enabled and p["available"]
    ]
    complete_ids = [
        p["provider"]
        for p in provider_rows
        if p["provider"] in enabled and p["available"] and not p["truncated"]
    ]
    generation = given["generation"]
    retained = {
        k: generation["ledger"][k]
        for k in (
            "candidate_enumeration_complete",
            "path_enumeration_complete",
            "ledger_complete",
            "unexplored_frontier_present",
        )
    }
    retained.update(
        retained_count=len(rows),
        truncated=generation["truncated"],
        truncation_reasons=generation["truncation_reasons"],
    )
    return dict(
        schema_version="rca-ranking/1.0",
        scoring_result=given["scoring"],
        method={
            **ORACLES["method_semantic_record"]["method"],
            "calibration_record_fingerprint": "f52ed518dedfc744b12a806946e0ac558e94c4e973b323beeee80ec7792f8cfd",
        },
        ranked_candidates=rows,
        displayed_candidate_ids=expected["displayed_ids"],
        accepted_candidate_id=expected["accepted_id"],
        unresolved_candidate_ids=expected["unresolved_ids"],
        runner_up=expected["runner_up"],
        status=expected["status"],
        reason=expected["reason"],
        eligibility=dict(
            blockers=expected["blockers"],
            context_complete=not bool(
                {"MISSING_CONTEXT", "TRUNCATED"} & set(expected["blockers"])
            ),
            direct_support_present=bool(rows and rows[0]["direct_support_ids"]),
            score_threshold_met=Fraction(rows[0]["score"]) >= 60 if rows else None,
            margin_threshold_met=Fraction(expected["runner_up"]["margin"]) >= 10
            if len(rows) >= 2
            else None,
        ),
        coverage=dict(
            providers=dict(
                enabled_ids=enabled,
                required_ids=[
                    p["provider"]
                    for p in policy["providers"]
                    if p["tier"] == "REQUIRED"
                ],
                available_ids=available_ids,
                complete_ids=complete_ids,
                unavailable_ids=[p for p in enabled if p not in available_ids],
                truncated_ids=[
                    p["provider"]
                    for p in provider_rows
                    if p["provider"] in enabled and p["truncated"]
                ],
                fraction=ratio(len(complete_ids), len(enabled)),
            ),
            candidates=retained,
        ),
        failures=[],
    )


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda x: x["id"])
def test_retained_capture_roundtrip(reference):
    payload = capture(reference)
    raw = seal(payload)
    decision = r.deserialize_ranking_decision(raw)
    assert r.serialize_ranking_decision(decision) == raw
    assert (
        decision.scoring_result.model_dump(mode="json") == reference["given"]["scoring"]
    )
    fields = {k: v for k, v in decision.__dict__.items() if k != "decision_fingerprint"}
    assert r.RankingDecision.create(**fields) == decision
    assert callable(r.rank_hypotheses)


@pytest.mark.parametrize("model", TYPES, ids=lambda m: m.__name__)
def test_nine_closed_immutable_schemas(model):
    assert model.model_config["strict"] is True
    assert model.model_config["frozen"] is True
    assert model.model_config["extra"] == "forbid"
    assert model.model_config["revalidate_instances"] == "always"
    assert model.model_json_schema()["additionalProperties"] is False


@pytest.mark.parametrize("row", ORACLES["confidence_primitives"], ids=lambda x: x["id"])
def test_exact_confidence_contract_under_hostile_decimal(row):
    native = r.deserialize_ranking_decision(
        seal(capture(REFERENCES[0]))
    ).ranked_candidates[0]
    fields = {
        **native.__dict__,
        "score": Decimal(row["score"]),
        "confidence": Decimal(row["expected_confidence"]),
    }
    with localcontext() as ctx:
        ctx.prec = 1
        ctx.rounding = ROUND_UP
        ctx.traps[Inexact] = True
        before = ctx.copy()
        assert r.RankedCandidate(**fields).confidence == Decimal(
            row["expected_confidence"]
        )
        assert ctx.flags == before.flags
        assert ctx.prec == before.prec and ctx.rounding == before.rounding


@pytest.mark.parametrize("row", ORACLES["coverage_primitives"], ids=lambda x: x["id"])
def test_independent_coverage_contracts(row):
    given = row["given"]
    enabled = given["enabled_provider_ids"]
    unavailable = given["unavailable_provider_ids"]
    available = [v for v in enabled if v not in unavailable]
    provider = dict(
        enabled_ids=enabled,
        required_ids=enabled,
        available_ids=available,
        unavailable_ids=unavailable,
        truncated_ids=given["truncated_provider_ids"],
        complete_ids=given["complete_provider_ids"],
        fraction=row["expected"]["provider_fraction"],
    )
    assert (
        r.ProviderCompleteness.model_validate_json(canonical(provider)).model_dump(
            mode="json"
        )
        == provider
    )
    active, available = given["active_components"], given["available_active_components"]
    component = dict(
        active_components=active,
        available_active_components=available,
        unavailable_active_components=[c for c in active if c not in available],
        disabled_components=given["disabled_components"],
        fraction=row["expected"]["component_fraction"],
    )
    assert (
        r.ComponentCoverage.model_validate_json(canonical(component)).model_dump(
            mode="json"
        )
        == component
    )


def set_at(payload, path, value):
    node = payload
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value


MUTATIONS = [
    (("schema_version",), "rca-ranking/2.0"),
    (("ranked_candidates", 0, "rank"), True),
    (("ranked_candidates", 0, "rank"), 0),
    (("ranked_candidates", 0, "rank"), 65),
    (("ranked_candidates", 0, "rank"), "1"),
    (("ranked_candidates", 0, "confidence"), "0.8000"),
    (("ranked_candidates", 0, "confidence"), 1.0),
    (("ranked_candidates", 0, "score"), "Infinity"),
    (("ranked_candidates", 0, "candidate_id"), "not-a-uuid"),
    (("ranked_candidates", 0, "category"), "confirmed_cause"),
    (("ranked_candidates", 0, "service_id"), "NOT-A-UUID"),
    (("ranked_candidates", 0, "direct_support_ids"), []),
    (("ranked_candidates", 0, "contradictory_evidence_ids"), [str(UUID(int=99))]),
    (("displayed_candidate_ids",), []),
    (("displayed_candidate_ids",), [str(UUID(int=99))]),
    (("accepted_candidate_id",), None),
    (("unresolved_candidate_ids",), [str(UUID(int=99))]),
    (("runner_up", "reason"), None),
    (("runner_up", "margin"), "0.00"),
    (("status",), "SUPERSEDED"),
    (("reason",), "SUPERSEDED"),
    (("status",), "FAILED"),
    (("eligibility", "context_complete"), False),
    (("eligibility", "direct_support_present"), False),
    (("eligibility", "score_threshold_met"), False),
    (("eligibility", "margin_threshold_met"), True),
    (("eligibility", "blockers"), ["TIE_OR_MARGIN", "NO_CANDIDATES"]),
    (("eligibility", "blockers"), ["PROCESSING_FAILURE"]),
    (("eligibility", "blockers"), ["NO_CANDIDATES", "NO_CANDIDATES"]),
    (("coverage", "candidates", "retained_count"), True),
    (("coverage", "candidates", "retained_count"), 0),
    (("coverage", "candidates", "candidate_enumeration_complete"), False),
    (("coverage", "candidates", "path_enumeration_complete"), False),
    (("coverage", "candidates", "ledger_complete"), False),
    (("coverage", "candidates", "unexplored_frontier_present"), True),
    (("coverage", "candidates", "truncated"), True),
    (("coverage", "providers", "fraction"), [True, 1]),
    (("coverage", "providers", "fraction"), [1, True]),
    (("coverage", "providers", "fraction"), [2, 2]),
    (("coverage", "providers", "fraction"), [0, 0]),
    (("coverage", "providers", "fraction"), [0, 1]),
    (("coverage", "providers", "enabled_ids"), []),
    (("coverage", "providers", "complete_ids"), []),
    (("coverage", "providers", "truncated_ids"), ["topology"]),
    (("coverage", "providers", "unavailable_ids"), ["topology"]),
    (("ranked_candidates", 0, "component_coverage", "fraction"), [0, 1]),
    (
        ("ranked_candidates", 0, "component_coverage", "disabled_components"),
        ["symptom"],
    ),
    (("ranked_candidates", 0, "component_coverage", "active_components"), []),
    (("ranked_candidates", 0, "component_coverage", "available_active_components"), []),
    (("decision_fingerprint",), "0" * 64),
]


@pytest.mark.parametrize(
    "path,value",
    MUTATIONS,
    ids=["/".join(map(str, p)) + f"-{i}" for i, (p, _) in enumerate(MUTATIONS)],
)
def test_resealed_field_mutations_rejected(path, value):
    payload = capture(REFERENCES[0])
    set_at(payload, path, value)
    raw = canonical(payload) if path == ("decision_fingerprint",) else seal(payload)
    with pytest.raises(r.RCARankingError) as caught:
        r.deserialize_ranking_decision(raw)
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF
    assert (
        caught.value.failure.stage == "SCORING" and not caught.value.failure.recoverable
    )


@pytest.mark.parametrize("field", r.DecisionMethod.model_fields)
def test_method_field_cannot_be_changed(field):
    payload = capture(REFERENCES[0])
    payload["method"][field] = "tampered"
    with pytest.raises(r.RCARankingError):
        r.deserialize_ranking_decision(seal(payload))


@pytest.mark.parametrize("field", r.RankingDecision.model_fields)
def test_required_root_fields(field):
    payload = json.loads(seal(capture(REFERENCES[0])))
    if field == "schema_version":
        payload.pop(field)
        decoded = r.deserialize_ranking_decision(canonical(payload))
        assert decoded.schema_version == "rca-ranking/1.0"
        assert r.serialize_ranking_decision(decoded) == seal(capture(REFERENCES[0]))
        return
    payload.pop(field)
    with pytest.raises(r.RCARankingError):
        r.deserialize_ranking_decision(canonical(payload))


@pytest.mark.parametrize("reference_index", [5, 6, 9])
def test_rank_order_and_full_runner_up_not_display_prefix(reference_index):
    payload = capture(REFERENCES[reference_index])
    payload["displayed_candidate_ids"] = payload["displayed_candidate_ids"][:1]
    valid = r.deserialize_ranking_decision(seal(payload))
    assert len(valid.ranked_candidates) > 1
    assert valid.runner_up.candidate_id == valid.ranked_candidates[1].candidate_id
    payload["ranked_candidates"] = list(reversed(payload["ranked_candidates"]))
    for rank, row in enumerate(payload["ranked_candidates"], 1):
        row["rank"] = rank
    with pytest.raises(r.RCARankingError):
        r.deserialize_ranking_decision(seal(payload))


@pytest.mark.parametrize(
    "mutation",
    ["duplicate", "missing", "extra", "wrong_score", "bad_fraction", "bad_unavailable"],
)
def test_nested_scoring_rejections(mutation):
    payload = capture(REFERENCES[0])
    scoring = payload["scoring_result"]
    row = scoring["candidate_ledgers"][0]
    if mutation == "duplicate":
        scoring["candidate_ledgers"].append(copy.deepcopy(row))
    elif mutation == "missing":
        scoring["candidate_ledgers"] = []
    elif mutation == "extra":
        row["components"]["secret"] = "forbidden"
    elif mutation == "wrong_score":
        row["components"]["score"] = "99.00"
    elif mutation == "bad_fraction":
        row["components"]["temporal"] = [True, 1]
    else:
        row["components"]["unavailable"] = "symptom"
    scoring.pop("scoring_fingerprint")
    scoring["scoring_fingerprint"] = hashlib.sha256(canonical(scoring)).hexdigest()
    with pytest.raises(r.RCARankingError):
        r.deserialize_ranking_decision(seal(payload))


@pytest.mark.parametrize(
    "mutation",
    ["extra", "native_list", "bool_fraction", "rank_bool", "cycle", "missing"],
)
def test_unsafe_native_copies_cannot_bypass_codec(mutation):
    valid = r.deserialize_ranking_decision(seal(capture(REFERENCES[0])))
    if mutation == "extra":
        bad = valid.model_copy(update={"undeclared": "secret"})
    elif mutation == "native_list":
        bad = valid.model_copy(
            update={"ranked_candidates": list(valid.ranked_candidates)}
        )
    elif mutation == "bool_fraction":
        cov = valid.coverage.providers.model_copy(update={"fraction": (True, 1)})
        bad = valid.model_copy(
            update={"coverage": valid.coverage.model_copy(update={"providers": cov})}
        )
    elif mutation == "rank_bool":
        row = valid.ranked_candidates[0].model_copy(update={"rank": True})
        bad = valid.model_copy(update={"ranked_candidates": (row,)})
    elif mutation == "cycle":
        bad = valid.model_copy()
        bad.__dict__["scoring_result"] = bad
    else:
        bad = valid.model_copy()
        bad.__dict__.pop("reason")
    with pytest.raises(r.RCARankingError):
        r.serialize_ranking_decision(bad)
    fields = {k: v for k, v in bad.__dict__.items() if k != "decision_fingerprint"}
    with pytest.raises(r.RCARankingError):
        r.RankingDecision.create(**fields)


@pytest.mark.parametrize(
    "raw",
    [
        b"{}",
        b"[]",
        b"null",
        b'{"a":1,"a":2}',
        b'{"a":NaN}',
        b"\xff",
        "{}",
        bytearray(b"{}"),
    ],
)
def test_bad_wire_rejected(raw):
    with pytest.raises(r.RCARankingError):
        r.deserialize_ranking_decision(raw)


@pytest.mark.parametrize("location", ["root", "method", "nested"])
def test_duplicate_keys_at_all_depths(location):
    raw = seal(capture(REFERENCES[0]))
    key = {
        "root": b'"status":',
        "method": b'"method_id":',
        "nested": b'"observed_vote":',
    }[location]
    modified = raw.replace(key, key + b"null," + key, 1)
    with pytest.raises(r.RCARankingError):
        r.deserialize_ranking_decision(modified)


@pytest.mark.parametrize(
    "path",
    [
        (),
        ("method",),
        ("ranked_candidates", 0),
        ("coverage",),
        ("coverage", "providers"),
        ("coverage", "candidates"),
        ("eligibility",),
        ("runner_up",),
        ("ranked_candidates", 0, "component_coverage"),
    ],
)
def test_extra_fields_rejected_at_each_schema(path):
    payload = capture(REFERENCES[0])
    node = payload
    for key in path:
        node = node[key]
    node["expected_root_cause"] = "forbidden"
    with pytest.raises(r.RCARankingError):
        r.deserialize_ranking_decision(seal(payload))


@pytest.mark.parametrize(
    "field", ["enabled_ids", "required_ids", "available_ids", "complete_ids"]
)
def test_noncanonical_provider_sets_reject(field):
    payload = capture(REFERENCES[0])
    payload["coverage"]["providers"][field].reverse()
    with pytest.raises(r.RCARankingError):
        r.deserialize_ranking_decision(seal(payload))


def test_terminal_provider_failure_capture_and_recoverable_rejection():
    payload = capture(REFERENCES[0])
    payload["failures"] = [
        RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
        ).model_dump(mode="json")
    ]
    payload["eligibility"]["blockers"] = ["PROVIDER_FAILURE"]
    payload.update(
        status="PARTIAL_FAILURE",
        reason="PROVIDER_FAILURE",
        accepted_candidate_id=None,
        unresolved_candidate_ids=[payload["ranked_candidates"][0]["candidate_id"]],
    )
    assert r.deserialize_ranking_decision(seal(payload)).status == "PARTIAL_FAILURE"
    payload["failures"][0]["recoverable"] = True
    with pytest.raises(r.RCARankingError):
        r.deserialize_ranking_decision(seal(payload))


def test_global_wire_byte_limit_and_typed_failures():
    with pytest.raises(r.RCARankingLimitError) as caught:
        r.deserialize_ranking_decision(b" " * (r.MAX_ANALYSIS_BYTES + 1))
    assert caught.value.failure.code == FailureCode.LIMIT_EXCEEDED
    with pytest.raises(AttributeError):
        caught.value.failure = RCAFailure(
            stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
        )
    with pytest.raises(ValueError):
        r.RCARankingError(
            "invalid",
            failure=RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
            ),
        )


def test_factory_native_only_and_immutable_result():
    payload = capture(REFERENCES[0])
    with pytest.raises(r.RCARankingError):
        r.RankingDecision.create(**payload)
    native = r.deserialize_ranking_decision(seal(payload))
    with pytest.raises(ValidationError):
        native.status = "FAILED"
    with pytest.raises(r.RCARankingError):
        r.serialize_ranking_decision(payload)


def test_pinned_portable_oracles_method_and_stage_boundary():
    assert (
        hashlib.sha256(canonical(ORACLES)).hexdigest()
        == "158b46de0279f65095640cb267c60de68deaad1aa1e2a2e5f3831923562ee7de"
    )
    assert (
        hashlib.sha256(canonical(ORACLES["method_semantic_record"])).hexdigest()
        == "f52ed518dedfc744b12a806946e0ac558e94c4e973b323beeee80ec7792f8cfd"
    )
    assert ORACLES["total_declared_cases"] == 106
    assert callable(r.rank_hypotheses) and callable(r.validate_ranking_binding)
    tree = ast.parse(Path(r.__file__).read_text())
    classes = {n.name for n in tree.body if isinstance(n, ast.ClassDef)}
    assert classes == {t.__name__ for t in TYPES} | {
        "RCARankingError",
        "RCARankingLimitError",
    }
    forbidden = {"httpx", "sqlalchemy", "asyncio", "time", "random", "os", "subprocess"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not {alias.name.split(".")[0] for alias in node.names} & forbidden
    guard_tree = ast.parse(
        (Path(__file__).parent / "test_rca_fixtures.py").read_text(encoding="utf-8")
    )
    guard_function = next(
        node
        for node in guard_tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name
        == "test_f1_independent_pre_algorithm_oracles_and_no_algorithm_generation"
    )
    guard_loops = [
        node
        for node in ast.walk(guard_function)
        if isinstance(node, ast.For)
        and isinstance(node.target, ast.Name)
        and node.target.id == "future_module"
    ]
    assert len(guard_loops) == 1
    assert ast.literal_eval(guard_loops[0].iter) == ("engine.py",)


@pytest.mark.parametrize("field", ["direct_support_ids", "contradictory_evidence_ids"])
@pytest.mark.parametrize("kind", ["duplicate", "reverse", "overflow"])
def test_evidence_sets_are_canonical_and_bounded(field, kind):
    valid = r.deserialize_ranking_decision(
        seal(capture(REFERENCES[0]))
    ).ranked_candidates[0]
    ids = (
        (UUID(int=1), UUID(int=1))
        if kind == "duplicate"
        else (
            (UUID(int=2), UUID(int=1))
            if kind == "reverse"
            else tuple(UUID(int=i + 1) for i in range(257))
        )
    )
    with pytest.raises(ValidationError):
        r.RankedCandidate(**{**valid.__dict__, field: ids})


@pytest.mark.parametrize(
    "value",
    [
        [1.0, 1],
        [1, 1.0],
        ["1", 1],
        [1, "1"],
        [-1, 1],
        [1, -1],
        [5, 6],
        [1],
        [1, 1, 1],
        "1/1",
    ],
)
def test_fraction_raw_types_reject(value):
    payload = capture(REFERENCES[0])
    payload["coverage"]["providers"]["fraction"] = value
    with pytest.raises(r.RCARankingError):
        r.deserialize_ranking_decision(seal(payload))


@pytest.mark.parametrize(
    "field,value",
    [
        ("ranked_candidates", [{}] * 65),
        ("displayed_candidate_ids", [str(UUID(int=i + 1)) for i in range(4)]),
        ("unresolved_candidate_ids", [str(UUID(int=i + 1)) for i in range(65)]),
        (
            "failures",
            [
                {
                    "schema_version": "rca-failure/1.0",
                    "stage": "CONTEXT",
                    "code": "CONTEXT_FAILURE",
                    "recoverable": False,
                }
            ]
            * 5,
        ),
    ],
)
def test_envelope_collection_bounds(field, value):
    payload = capture(REFERENCES[0])
    payload[field] = value
    with pytest.raises(r.RCARankingError):
        r.deserialize_ranking_decision(seal(payload))


@pytest.mark.parametrize("kind", ["serialize", "create", "deserialize"])
def test_exact_full_output_limit_includes_fingerprint(monkeypatch, kind):
    raw = seal(capture(REFERENCES[0]))
    native = r.deserialize_ranking_decision(raw)
    fields = {k: v for k, v in native.__dict__.items() if k != "decision_fingerprint"}
    monkeypatch.setattr(r, "MAX_ANALYSIS_BYTES", len(raw))
    assert r.serialize_ranking_decision(native) == raw
    assert r.RankingDecision.create(**fields) == native
    assert r.deserialize_ranking_decision(raw) == native
    monkeypatch.setattr(r, "MAX_ANALYSIS_BYTES", len(raw) - 1)
    with pytest.raises(r.RCARankingLimitError) as caught:
        if kind == "serialize":
            r.serialize_ranking_decision(native)
        elif kind == "create":
            r.RankingDecision.create(**fields)
        else:
            r.deserialize_ranking_decision(raw)
    assert caught.value.failure.code == FailureCode.LIMIT_EXCEEDED


@pytest.mark.parametrize("kind", ["serialize", "create", "deserialize"])
def test_unexpected_pure_fault_is_typed_without_retained_message(monkeypatch, kind):
    raw = seal(capture(REFERENCES[0]))
    native = r.deserialize_ranking_decision(raw)

    def fail(*args, **kwargs):
        raise RuntimeError("secret-backend-detail")

    monkeypatch.setattr(r, "_canonical_bytes", fail)
    with pytest.raises(r.RCARankingError) as caught:
        if kind == "serialize":
            r.serialize_ranking_decision(native)
        elif kind == "create":
            r.RankingDecision.create(
                **{
                    k: v
                    for k, v in native.__dict__.items()
                    if k != "decision_fingerprint"
                }
            )
        else:
            r.deserialize_ranking_decision(raw)
    assert caught.value.failure.code == FailureCode.SCORING_FAILURE
    assert str(caught.value) == "Ranking failed"
    assert (
        "secret" not in canonical(caught.value.failure.model_dump(mode="json")).decode()
    )


@pytest.mark.parametrize(
    "kind", ["evidence_overlap", "confidence_drift", "upper_uuid", "unsupported_method"]
)
def test_standalone_candidate_and_method_boundaries(kind):
    payload = capture(REFERENCES[0])
    row = payload["ranked_candidates"][0]
    if kind == "evidence_overlap":
        row["contradictory_evidence_ids"] = row["direct_support_ids"]
    elif kind == "confidence_drift":
        row["confidence"] = "0.9999"
    elif kind == "upper_uuid":
        row["candidate_id"] = row["candidate_id"].upper()
    else:
        payload["method"]["probability"] = "STATISTICAL_CERTAINTY"
    with pytest.raises(r.RCARankingError):
        r.deserialize_ranking_decision(seal(payload))


def rk_inputs(reference):
    return (
        deserialize_scoring_result(canonical(reference["given"]["scoring"])),
        deserialize_candidate_generation_result(
            canonical(reference["given"]["generation"])
        ),
    )


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda x: x["id"])
def test_rk1_retained_exact_order_display_and_runner_up(reference):
    scoring, generation = rk_inputs(reference)
    before = canonical(reference)
    expected = reference["expected_tuple"]
    policy = reference["given"]["admitted"]["policy"]
    ordered = r._ordered_candidate_ids(
        scoring=scoring,
        generation=generation,
        max_candidates=policy["limits"]["max_candidates"],
    )
    displayed = r._displayed_candidate_ids(ordered, top_k=policy["limits"]["top_k"])
    runner = r._runner_up_decision(
        generation=generation, ordered_ids=ordered, scoring=scoring
    )
    assert [str(cid) for cid in ordered] == expected["ordered_ids"]
    assert [str(cid) for cid in displayed] == expected["displayed_ids"]
    assert runner.model_dump(mode="json") == expected["runner_up"]
    assert set(ordered) == {c.candidate_id for c in generation.candidates}
    assert canonical(reference) == before
    assert scoring.model_dump(mode="json") == reference["given"]["scoring"]
    assert generation.model_dump(mode="json") == reference["given"]["generation"]


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda x: x["id"])
def test_rk1_scoring_input_permutation_preserves_order(reference):
    scoring, generation = rk_inputs(reference)
    fields = {k: v for k, v in scoring.__dict__.items() if k != "scoring_fingerprint"}
    fields["candidate_ledgers"] = tuple(reversed(scoring.candidate_ledgers))
    permuted = ScoringResult.create(**fields)
    actual = r._ordered_candidate_ids(
        scoring=permuted, generation=generation, max_candidates=64
    )
    assert list(map(str, actual)) == reference["expected_tuple"]["ordered_ids"]


def bounded_equal_score_inputs(services):
    """Synthetic captured post-authentication facts, not operational scoring.

    Reuse a valid 100-point ledger, with native candidate identities derived by
    the frozen identity function. No claim of source-bound context is made.
    """
    given = copy.deepcopy(REFERENCES[0]["given"])
    generation = given["generation"]
    template_candidate = generation["candidates"][0]
    template_included = generation["ledger"]["included"][0]
    template_score = given["scoring"]["candidate_ledgers"][0]
    candidates, included, scores = [], [], []
    for index, (service_id, category) in enumerate(services):
        cid = str(derive_candidate_id(service_id, category))
        candidate = copy.deepcopy(template_candidate)
        candidate.update(
            candidate_id=cid,
            service_id=str(service_id),
            category=category,
            origin="MEMBER",
            unresolved_assumptions=[],
            topology_paths=[
                dict(nodes=[str(service_id)], edge_types=[], direction="DOWNSTREAM")
            ],
        )
        entry = copy.deepcopy(template_included)
        entry.update(
            candidate_id=cid,
            service_id=str(service_id),
            service_name=f"svc{service_id.hex}",
            category=category,
            origin="MEMBER",
            min_hop_depth=0,
        )
        candidates.append(candidate)
        included.append(entry)
        raw = canonical(template_score).replace(
            template_candidate["candidate_id"].encode(), cid.encode()
        )
        for group in template_score["evidence_groups"]:
            group_id = hashlib.sha256(
                canonical([cid, group["role"], group["category"]])
            ).hexdigest()
            raw = raw.replace(group["group_id"].encode(), group_id.encode())
        ledger = json.loads(raw)
        ledger["assumption_dispositions"] = [
            a
            for a in ledger["assumption_dispositions"]
            if a["key"] != "ASSUMP_NONMEMBER_DEPENDENCY"
        ]
        scores.append(ledger)

    def keys(c):
        return c["service_id"], c["category"]

    generation["candidates"] = sorted(candidates, key=keys)
    generation["ledger"]["included"] = sorted(included, key=keys)
    generation["ledger"]["excluded"] = []
    generation["ledger"]["excluded_counts_by_reason"] = []
    generation["ledger"]["retained_reachable_service_count"] = len(
        {s for s, _ in services}
    )
    generation["total_retained_paths"] = len(services)
    generation.pop("generation_fingerprint")
    generation["generation_fingerprint"] = hashlib.sha256(
        canonical(generation)
    ).hexdigest()
    scoring = given["scoring"]
    scoring["generation_fingerprint"] = generation["generation_fingerprint"]
    scoring["candidate_ledgers"] = scores
    scoring.pop("scoring_fingerprint")
    scoring["scoring_fingerprint"] = hashlib.sha256(canonical(scoring)).hexdigest()
    return deserialize_scoring_result(
        canonical(scoring)
    ), deserialize_candidate_generation_result(canonical(generation))


@pytest.mark.parametrize("count", [0, 1, 5, 64])
@pytest.mark.parametrize("top_k", [1, 2, 3])
def test_rk1_full_set_survives_display_and_exact_cap(count, top_k):
    services = [(UUID(int=i + 10), "cpu_saturation") for i in range(count)]
    scoring, generation = bounded_equal_score_inputs(services)
    ordered = r._ordered_candidate_ids(
        scoring=scoring, generation=generation, max_candidates=max(count, 1)
    )
    assert ordered == tuple(derive_candidate_id(s, c) for s, c in services)
    assert len(ordered) == count
    assert r._displayed_candidate_ids(ordered, top_k=top_k) == ordered[:top_k]
    runner = r._runner_up_decision(
        generation=generation, ordered_ids=ordered, scoring=scoring
    )
    if count < 2:
        assert runner.model_dump(mode="json") == dict(
            candidate_id=None, score=None, margin=None, reason="NO_ALTERNATIVE"
        )
    else:
        assert runner.candidate_id == ordered[1]
        assert runner.score == Decimal("100.00") and runner.margin == Decimal("0.00")
        if count > top_k:
            with pytest.raises(r.RCARankingError):
                r._runner_up_decision(
                    generation=generation, ordered_ids=ordered[:top_k], scoring=scoring
                )


@pytest.mark.parametrize("seed", range(8))
def test_rk1_service_then_category_ties_ignore_candidate_uuid(seed):
    services = [
        (UUID(int=10), c)
        for c in ("cpu_saturation", "dependency_failure", "memory_exhaustion")
    ]
    services += [(UUID(int=20), "cpu_saturation"), (UUID(int=30), "cpu_saturation")]
    scoring, generation = bounded_equal_score_inputs(services)
    shuffled = list(scoring.candidate_ledgers)
    random.Random(seed).shuffle(shuffled)
    scoring = ScoringResult.create(
        **{
            **{k: v for k, v in scoring.__dict__.items() if k != "scoring_fingerprint"},
            "candidate_ledgers": tuple(shuffled),
        }
    )
    expected = tuple(derive_candidate_id(s, c) for s, c in services)
    assert expected != tuple(sorted(expected, key=str))
    assert (
        r._ordered_candidate_ids(
            scoring=scoring, generation=generation, max_candidates=64
        )
        == expected
    )
    with pytest.raises(r.RCARankingError):
        r._runner_up_decision(
            generation=generation,
            scoring=scoring,
            ordered_ids=tuple(reversed(expected)),
        )


@pytest.mark.parametrize("value", [True, False, 0, -1, 65, "64", 64.0, None])
def test_rk1_invalid_selected_candidate_limit(value):
    scoring, generation = rk_inputs(REFERENCES[0])
    with pytest.raises(r.RCARankingError) as caught:
        r._ordered_candidate_ids(
            scoring=scoring, generation=generation, max_candidates=value
        )
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.parametrize("value", [True, False, 0, -1, 4, "1", 1.0, None])
def test_rk1_invalid_display_limit(value):
    with pytest.raises(r.RCARankingError):
        r._displayed_candidate_ids((UUID(int=1),), top_k=value)


@pytest.mark.parametrize(
    "kind",
    [
        "foreign_scoring",
        "foreign_generation",
        "missing_score",
        "extra_score",
        "native_list",
        "duplicate",
        "dict_scoring",
        "dict_generation",
    ],
)
def test_rk1_input_mismatches_and_unsafe_models_reject(kind):
    scoring, generation = rk_inputs(REFERENCES[5])
    if kind == "foreign_scoring":
        scoring = rk_inputs(REFERENCES[0])[0]
    elif kind == "foreign_generation":
        generation = rk_inputs(REFERENCES[0])[1]
    elif kind in {"missing_score", "extra_score"}:
        rows = (
            scoring.candidate_ledgers[:-1]
            if kind == "missing_score"
            else scoring.candidate_ledgers
            + rk_inputs(REFERENCES[0])[0].candidate_ledgers
        )
        scoring = ScoringResult.create(
            **{
                **{
                    k: v
                    for k, v in scoring.__dict__.items()
                    if k != "scoring_fingerprint"
                },
                "candidate_ledgers": rows,
            }
        )
    elif kind == "native_list":
        scoring = scoring.model_copy(
            update={"candidate_ledgers": list(scoring.candidate_ledgers)}
        )
    elif kind == "duplicate":
        generation = generation.model_copy(
            update={"candidates": generation.candidates + generation.candidates[:1]}
        )
    elif kind == "dict_scoring":
        scoring = scoring.model_dump(mode="python")
    else:
        generation = generation.model_dump(mode="python")
    with pytest.raises(r.RCARankingError) as caught:
        r._ordered_candidate_ids(
            scoring=scoring, generation=generation, max_candidates=64
        )
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.parametrize(
    "pin",
    [
        "generation_fingerprint",
        "source_context_fingerprint",
        "admitted_context_fingerprint",
        "policy_fingerprint",
    ],
)
def test_rk1_resealed_identity_mismatch(pin):
    scoring, generation = rk_inputs(REFERENCES[0])
    fields = {k: v for k, v in scoring.__dict__.items() if k != "scoring_fingerprint"}
    fields[pin] = "0" * 64
    if pin == "policy_fingerprint":
        fields["execution"] = scoring.execution.model_copy(
            update={"policy_fingerprint": "0" * 64}
        )
    scoring = ScoringResult.create(**fields)
    with pytest.raises(r.RCARankingError):
        r._ordered_candidate_ids(
            scoring=scoring, generation=generation, max_candidates=64
        )


@pytest.mark.parametrize(
    "ids", [[UUID(int=1)], (str(UUID(int=1)),), (UUID(int=1), UUID(int=1))]
)
def test_rk1_non_native_or_duplicate_id_sequences(ids):
    scoring, generation = rk_inputs(REFERENCES[0])
    with pytest.raises(r.RCARankingError):
        r._runner_up_decision(generation=generation, ordered_ids=ids, scoring=scoring)
    with pytest.raises(r.RCARankingError):
        r._displayed_candidate_ids(ids, top_k=1)


def test_rk1_selected_limit_and_overflow_are_typed_limits():
    scoring, generation = bounded_equal_score_inputs(
        [(UUID(int=i + 10), "cpu_saturation") for i in range(5)]
    )
    with pytest.raises(r.RCARankingLimitError) as caught:
        r._ordered_candidate_ids(
            scoring=scoring, generation=generation, max_candidates=4
        )
    assert caught.value.failure.code == FailureCode.LIMIT_EXCEEDED
    ids = tuple(UUID(int=i + 1) for i in range(65))
    with pytest.raises(r.RCARankingLimitError):
        r._displayed_candidate_ids(ids, top_k=1)
    with pytest.raises(r.RCARankingLimitError):
        r._runner_up_decision(generation=generation, ordered_ids=ids, scoring=scoring)


def unequal_score_inputs(second_score="90.00"):
    scoring, generation = bounded_equal_score_inputs(
        [(UUID(int=10), "cpu_saturation"), (UUID(int=20), "cpu_saturation")]
    )
    payload = scoring.model_dump(mode="json")
    second = payload["candidate_ledgers"][1]
    value = (Fraction(second_score) - 60) / 40
    fraction = [value.numerator, value.denominator]
    weighted = value * 40
    second["components"].update(temporal=fraction, score=second_score)
    next(c for c in second["contributions"] if c["component"] == "temporal").update(
        value=fraction, signed_weighted_value=[weighted.numerator, weighted.denominator]
    )
    payload.pop("scoring_fingerprint")
    payload["scoring_fingerprint"] = hashlib.sha256(canonical(payload)).hexdigest()
    return deserialize_scoring_result(canonical(payload)), generation


def test_rk1_increasing_score_order_rejected():
    scoring, generation = unequal_score_inputs()
    ordered = r._ordered_candidate_ids(
        scoring=scoring, generation=generation, max_candidates=64
    )
    with pytest.raises(r.RCARankingError):
        r._runner_up_decision(
            generation=generation, ordered_ids=tuple(reversed(ordered)), scoring=scoring
        )


@pytest.mark.parametrize(
    "score,margin", [("90.01", "9.99"), ("90.00", "10.00"), ("89.99", "10.01")]
)
def test_rk1_margin_is_decimal_context_independent(score, margin):
    scoring, generation = unequal_score_inputs(score)
    with localcontext() as ctx:
        ctx.prec = 1
        ctx.rounding = ROUND_UP
        ctx.traps[Inexact] = True
        before = ctx.copy()
        ordered = r._ordered_candidate_ids(
            scoring=scoring, generation=generation, max_candidates=64
        )
        actual = r._runner_up_decision(
            generation=generation, ordered_ids=ordered, scoring=scoring
        )
        assert actual.candidate_id == ordered[1]
        assert actual.score == Decimal(score) and actual.margin == Decimal(margin)
        assert actual.reason is None
        assert ctx.flags == before.flags
        assert ctx.prec == before.prec and ctx.rounding == before.rounding


def test_rk1_recorded_score_precedes_service_and_hidden_unrounded_values():
    scoring, generation = unequal_score_inputs()
    payload = scoring.model_dump(mode="json")
    first, second = payload["candidate_ledgers"]
    first["components"], second["components"] = (
        second["components"],
        first["components"],
    )
    first["contributions"], second["contributions"] = (
        second["contributions"],
        first["contributions"],
    )
    for row in (first, second):
        row["components"]["candidate_id"] = row["candidate_id"]
        # All support/group references are identical except the candidate-bound group ID.
        group = row["evidence_groups"][0]
        for c in row["contributions"]:
            if c["group_ids"]:
                c["group_ids"] = [group["group_id"]]
    payload.pop("scoring_fingerprint")
    payload["scoring_fingerprint"] = hashlib.sha256(canonical(payload)).hexdigest()
    scoring = deserialize_scoring_result(canonical(payload))
    expected = tuple(c.candidate_id for c in reversed(generation.candidates))
    assert (
        r._ordered_candidate_ids(
            scoring=scoring, generation=generation, max_candidates=64
        )
        == expected
    )

    for index, row in enumerate(payload["candidate_ledgers"]):
        fraction = [3, 4] if index == 0 else [30001, 40000]
        weighted = Fraction(*fraction) * 40
        row["components"].update(temporal=fraction, score="90.00")
        next(c for c in row["contributions"] if c["component"] == "temporal").update(
            value=fraction,
            signed_weighted_value=[weighted.numerator, weighted.denominator],
        )
    payload.pop("scoring_fingerprint")
    payload["scoring_fingerprint"] = hashlib.sha256(canonical(payload)).hexdigest()
    scoring = deserialize_scoring_result(canonical(payload))
    expected = tuple(c.candidate_id for c in generation.candidates)
    actual = r._ordered_candidate_ids(
        scoring=scoring, generation=generation, max_candidates=64
    )
    assert actual == expected
    assert r._runner_up_decision(
        generation=generation, ordered_ids=actual, scoring=scoring
    ).margin == Decimal("0.00")


@pytest.mark.parametrize("operation", ["order", "runner_up"])
def test_rk1_unexpected_fault_is_bounded_and_typed(monkeypatch, operation):
    scoring, generation = rk_inputs(REFERENCES[0])
    ordered = tuple(c.candidate_id for c in generation.candidates)
    original_fresh = r._fresh

    def fail(value, model):
        if model is ScoringResult:
            raise RuntimeError("secret operational detail")
        return original_fresh(value, model)

    monkeypatch.setattr(r, "_fresh", fail)
    with pytest.raises(r.RCARankingError) as caught:
        if operation == "order":
            r._ordered_candidate_ids(
                scoring=scoring, generation=generation, max_candidates=64
            )
        else:
            r._runner_up_decision(
                scoring=scoring, generation=generation, ordered_ids=ordered
            )
    assert caught.value.failure.code == FailureCode.SCORING_FAILURE
    assert str(caught.value) == "Ranking failed"
    assert (
        "secret" not in canonical(caught.value.failure.model_dump(mode="json")).decode()
    )


def cf_inputs(reference):
    scoring, generation = rk_inputs(reference)
    return (
        scoring,
        generation,
        RCAContextSnapshot.model_validate_json(
            canonical(reference["given"]["context"])
        ),
        deserialize_rca_policy(canonical(reference["given"]["admitted"]["policy"])),
    )


@pytest.mark.parametrize("row", ORACLES["confidence_primitives"], ids=lambda x: x["id"])
@pytest.mark.parametrize("rounding", [ROUND_UP, ROUND_DOWN, ROUND_HALF_EVEN])
def test_cf1_exact_confidence_from_independent_oracles(row, rounding):
    score = Decimal(row["score"])
    with localcontext() as ctx:
        ctx.prec, ctx.rounding, ctx.Emax, ctx.Emin = 1, rounding, 0, 0
        ctx.traps[Inexact] = True
        ctx.flags[Inexact] = True
        before = ctx.copy()
        actual = r._confidence(score)
        assert actual == Decimal(row["expected_confidence"])
        assert actual.as_tuple().exponent == -4
        assert ctx.flags == before.flags and ctx.traps == before.traps
        assert (ctx.prec, ctx.rounding, ctx.Emax, ctx.Emin) == (
            before.prec,
            before.rounding,
            before.Emax,
            before.Emin,
        )


def test_cf1_every_recorded_cent_matches_exact_rational_oracle():
    for cents in range(10001):
        score = Decimal(f"{cents // 100}.{cents % 100:02d}")
        actual = r._confidence(score)
        assert Fraction(actual) == Fraction(cents, 10000)
        assert actual.as_tuple().exponent == -4


@pytest.mark.parametrize(
    "score", [Decimal("0"), Decimal("0.0000"), Decimal("34.2900"), Decimal("1E+2")]
)
def test_cf1_valid_native_score_forms(score):
    assert Fraction(r._confidence(score)) == Fraction(score) / 100


@pytest.mark.parametrize(
    "score",
    [
        None,
        True,
        False,
        1,
        1.0,
        "90.00",
        Decimal("-0.00"),
        Decimal("-1.00"),
        Decimal("100.01"),
        Decimal("34.291"),
        Decimal("NaN"),
        Decimal("sNaN"),
        Decimal("Infinity"),
        Decimal("-Infinity"),
    ],
)
def test_cf1_invalid_score_rejects_without_result(score):
    with pytest.raises(r.RCARankingError) as caught:
        r._confidence(score)
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF
    assert (
        caught.value.failure.stage == "SCORING" and not caught.value.failure.recoverable
    )


def test_cf1_method_metadata_exact_no_fit_record():
    expected = {
        **ORACLES["method_semantic_record"]["method"],
        "calibration_record_fingerprint": hashlib.sha256(
            canonical(ORACLES["method_semantic_record"])
        ).hexdigest(),
    }
    method = r._decision_method()
    assert method.model_dump(mode="json") == expected
    assert method.calibration_status == "NOT_CALIBRATED"
    with pytest.raises(ValidationError):
        method.confidence_semantics = "PROBABILITY"
    assert r._confidence(Decimal("50.00")) == Decimal("0.5000")


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda x: x["id"])
def test_cf1_retained_provider_component_and_retention_mirrors(reference):
    scoring, generation, context, policy = cf_inputs(reference)
    before = tuple(
        model.model_dump(mode="json")
        for model in (scoring, generation, context, policy)
    )
    expected = capture(reference)
    assert (
        r._provider_coverage(context=context, policy=policy).model_dump(mode="json")
        == expected["coverage"]["providers"]
    )
    assert (
        r._candidate_retention(
            generation=generation, scoring=scoring, policy=policy
        ).model_dump(mode="json")
        == expected["coverage"]["candidates"]
    )
    assert (
        r._ranking_coverage(
            context=context, generation=generation, scoring=scoring, policy=policy
        ).model_dump(mode="json")
        == expected["coverage"]
    )
    by_id = {row["candidate_id"]: row for row in expected["ranked_candidates"]}
    for ledger in scoring.candidate_ledgers:
        result = r._component_coverage(ledger=ledger, policy=policy)
        assert (
            result.model_dump(mode="json")
            == by_id[str(ledger.candidate_id)]["component_coverage"]
        )
        assert r._confidence(ledger.components.score) == Decimal(
            by_id[str(ledger.candidate_id)]["confidence"]
        )
    assert before == tuple(
        model.model_dump(mode="json")
        for model in (scoring, generation, context, policy)
    )


def primitive_coverage_inputs(row):
    """Synthetic diagnostic records, not operational queries or scorer runs."""
    given = row["given"]
    source = copy.deepcopy(REFERENCES[0]["given"])
    policy = source["admitted"]["policy"]
    policy["policy_version"] = "cf1-fixture/" + row["id"]
    for provider in policy["providers"]:
        provider["enabled"] = provider["provider"] in given["enabled_provider_ids"]
        if provider["provider"] == "opensearch_changes":
            provider["max_requests"] = 1 if provider["enabled"] else 0
    policy["scoring"].update(
        active_components=given["active_components"],
        unavailable_components=given["disabled_components"],
    )
    policy = deserialize_rca_policy(canonical(policy))
    fingerprint = compute_policy_fingerprint(policy)
    context = source["context"]
    context["evidence"] = []
    context["providers"] = [
        dict(
            provider=pid,
            available=pid not in given["unavailable_provider_ids"],
            reason="UNAVAILABLE" if pid in given["unavailable_provider_ids"] else None,
            truncated=pid in given["truncated_provider_ids"],
        )
        for pid in given["enabled_provider_ids"]
    ]
    context.pop("context_fingerprint")
    context["context_fingerprint"] = hashlib.sha256(canonical(context)).hexdigest()
    context = RCAContextSnapshot.model_validate_json(canonical(context))
    ledger = source["scoring"]["candidate_ledgers"][0]
    unavailable = (
        set(given["active_components"]) - set(given["available_active_components"])
    ) | set(given["disabled_components"])
    for component in ledger["contributions"]:
        name = component["component"]
        for ref in component["source_refs"]:
            if ref["kind"] == "POLICY":
                ref["fingerprint"] = fingerprint
        if name in unavailable:
            component.update(
                availability="UNAVAILABLE",
                reason="POLICY_DISABLED"
                if name in given["disabled_components"]
                else "MISSING_PROVIDER",
                value=[0, 1],
                signed_weighted_value=[0, 1],
            )
            ledger["components"][name] = [0, 1]
    ledger["components"]["unavailable"] = sorted(unavailable)
    score = sum(
        weight * Fraction(*ledger["components"][name])
        for name, weight in {
            "temporal": 40,
            "graph": 30,
            "symptom": 30,
            "contradiction": -30,
        }.items()
    )
    ledger["components"]["score"] = f"{int(score)}.00"
    if "graph" in unavailable:
        ledger["graph_coverage"].update(
            available=False,
            unavailable_reason="POLICY_DISABLED"
            if "graph" in given["disabled_components"]
            else "MISSING_PROVIDER",
            covered_members=[],
        )
    return context, policy, CandidateScoreLedger.model_validate_json(canonical(ledger))


@pytest.mark.parametrize("row", ORACLES["coverage_primitives"], ids=lambda x: x["id"])
def test_cf1_independent_eight_coverage_oracles(row):
    context, policy, ledger = primitive_coverage_inputs(row)
    provider = r._provider_coverage(context=context, policy=policy)
    component = r._component_coverage(ledger=ledger, policy=policy)
    assert list(provider.fraction) == row["expected"]["provider_fraction"]
    assert list(component.fraction) == row["expected"]["component_fraction"]
    for field, given_key in (
        ("enabled_ids", "enabled_provider_ids"),
        ("complete_ids", "complete_provider_ids"),
        ("unavailable_ids", "unavailable_provider_ids"),
        ("truncated_ids", "truncated_provider_ids"),
    ):
        assert list(getattr(provider, field)) == row["given"][given_key]
    assert list(component.disabled_components) == row["given"]["disabled_components"]
    assert (
        list(component.available_active_components)
        == row["given"]["available_active_components"]
    )
    assert (
        Fraction(r._confidence(ledger.components.score))
        == Fraction(ledger.components.score) / 100
    )


@pytest.mark.parametrize("index", [1, 2, 4, 5, 7])
def test_cf1_context_and_policy_permutation_is_stable(index):
    context, policy, ledger = primitive_coverage_inputs(
        ORACLES["coverage_primitives"][index]
    )
    expected = r._provider_coverage(context=context, policy=policy)
    changed = context.model_copy(
        update={"providers": tuple(reversed(context.providers))}
    )
    changed_policy = policy.model_copy(
        update={"providers": tuple(reversed(policy.providers))}
    )
    assert r._provider_coverage(context=changed, policy=changed_policy) == expected
    assert r._component_coverage(
        ledger=ledger, policy=changed_policy
    ) == r._component_coverage(ledger=ledger, policy=policy)


@pytest.mark.parametrize(
    "operation", ["provider", "component", "retention", "combined"]
)
@pytest.mark.parametrize("kind", ["dict_input", "dict_policy", "unsafe_extra"])
def test_cf1_exact_native_inputs_reject_bypasses(operation, kind):
    scoring, generation, context, policy = cf_inputs(REFERENCES[0])
    target = {
        "provider": context,
        "component": scoring.candidate_ledgers[0],
        "retention": generation,
        "combined": context,
    }[operation]
    if kind == "dict_policy":
        policy = policy.model_dump(mode="python")
    elif kind == "dict_input":
        target = target.model_dump(mode="python")
    else:
        target = target.model_copy(update={"expected_cause": "forbidden"})
    with pytest.raises(r.RCARankingError) as caught:
        if operation == "provider":
            r._provider_coverage(context=target, policy=policy)
        elif operation == "component":
            r._component_coverage(ledger=target, policy=policy)
        elif operation == "retention":
            r._candidate_retention(generation=target, scoring=scoring, policy=policy)
        else:
            r._ranking_coverage(
                context=target, scoring=scoring, generation=generation, policy=policy
            )
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.parametrize("kind", ["missing", "disabled_extra", "duplicate", "unknown"])
def test_cf1_provider_set_cannot_be_omitted_or_invented(kind):
    _, _, context, policy = cf_inputs(REFERENCES[0])
    payload = context.model_dump(mode="json")
    payload["evidence"] = []
    if kind == "missing":
        payload["providers"].pop()
    elif kind == "duplicate":
        payload["providers"].append(copy.deepcopy(payload["providers"][0]))
    else:
        payload["providers"].append(
            dict(
                provider="opensearch_changes"
                if kind == "disabled_extra"
                else "invented",
                available=True,
                reason=None,
                truncated=False,
            )
        )
    if kind == "duplicate":
        bad = context.model_copy(
            update={"providers": context.providers + context.providers[:1]}
        )
    else:
        payload["providers"].sort(key=lambda p: p["provider"])
        payload.pop("context_fingerprint")
        payload["context_fingerprint"] = hashlib.sha256(canonical(payload)).hexdigest()
        bad = RCAContextSnapshot.model_validate_json(canonical(payload))
    with pytest.raises(r.RCARankingError):
        r._provider_coverage(context=bad, policy=policy)


def test_cf1_unavailable_and_truncated_overlap_stays_visible():
    row = copy.deepcopy(ORACLES["coverage_primitives"][2])
    row["given"]["truncated_provider_ids"] = ["victoriametrics"]
    context, policy, _ = primitive_coverage_inputs(row)
    actual = r._provider_coverage(context=context, policy=policy)
    assert (
        "victoriametrics" in actual.unavailable_ids
        and "victoriametrics" in actual.truncated_ids
    )
    assert actual.fraction == (2, 3)


@pytest.mark.parametrize(
    "kind",
    ["foreign_policy", "foreign_context", "foreign_generation", "component_policy_ref"],
)
def test_cf1_foreign_bindings_reject(kind):
    scoring, generation, context, policy = cf_inputs(REFERENCES[0])
    if kind == "foreign_policy":
        policy = cf_inputs(REFERENCES[8])[3]
    elif kind == "foreign_context":
        context = cf_inputs(REFERENCES[1])[2]
    elif kind == "foreign_generation":
        generation = cf_inputs(REFERENCES[1])[1]
    else:
        with pytest.raises(r.RCARankingError):
            r._component_coverage(
                ledger=scoring.candidate_ledgers[0], policy=cf_inputs(REFERENCES[8])[3]
            )
        return
    with pytest.raises(r.RCARankingError):
        r._ranking_coverage(
            scoring=scoring, generation=generation, context=context, policy=policy
        )


@pytest.mark.parametrize("reference_index", [9, 10])
def test_cf1_truncation_and_empty_frontier_are_never_hidden(reference_index):
    scoring, generation, _, policy = cf_inputs(REFERENCES[reference_index])
    actual = r._candidate_retention(
        scoring=scoring, generation=generation, policy=policy
    )
    assert (
        actual.truncated and actual.truncation_reasons == generation.truncation_reasons
    )
    assert actual.ledger_complete == generation.ledger.ledger_complete
    assert (
        actual.unexplored_frontier_present
        == generation.ledger.unexplored_frontier_present
    )
    assert actual.retained_count == len(scoring.candidate_ledgers)


def test_cf1_available_zero_is_distinct_from_unavailable_zero():
    scoring, _, _, policy = cf_inputs(REFERENCES[4])
    ledger = scoring.candidate_ledgers[0]
    actual = r._component_coverage(ledger=ledger, policy=policy)
    for row in ledger.contributions:
        if row.value == (0, 1):
            assert (row.component in actual.available_active_components) == (
                row.availability == "AVAILABLE"
            )
    assert r._confidence(ledger.components.score) == Decimal("0.3000")


@pytest.mark.parametrize(
    "operation", ["confidence", "provider", "component", "retention", "combined"]
)
def test_cf1_unexpected_fault_is_typed_and_does_not_retain_message(
    monkeypatch, operation
):
    scoring, generation, context, policy = cf_inputs(REFERENCES[0])
    original_fresh = r._fresh

    def fail_fresh(value, model):
        if model is not RCAFailure:
            raise RuntimeError("secret diagnostic")
        return original_fresh(value, model)

    def fail_score(*args, **kwargs):
        raise RuntimeError("secret diagnostic")

    monkeypatch.setattr(r, "_fresh", fail_fresh)
    monkeypatch.setattr(r._SCORE_ADAPTER, "validate_python", fail_score)
    with pytest.raises(r.RCARankingError) as caught:
        if operation == "confidence":
            r._confidence(Decimal("100.00"))
        elif operation == "provider":
            r._provider_coverage(context=context, policy=policy)
        elif operation == "component":
            r._component_coverage(ledger=scoring.candidate_ledgers[0], policy=policy)
        elif operation == "retention":
            r._candidate_retention(
                generation=generation, scoring=scoring, policy=policy
            )
        else:
            r._ranking_coverage(
                context=context, generation=generation, scoring=scoring, policy=policy
            )
    assert caught.value.failure.code == FailureCode.SCORING_FAILURE
    assert "secret" not in str(caught.value)


def test_cf1_coverage_never_renormalizes_confidence_or_creates_an_answer():
    high = Decimal("100.00")
    for row in ORACLES["coverage_primitives"]:
        context, policy, ledger = primitive_coverage_inputs(row)
        r._provider_coverage(context=context, policy=policy)
        r._component_coverage(ledger=ledger, policy=policy)
        assert r._confidence(high) == Decimal("1.0000")
        assert r._confidence(Decimal("59.99")) == Decimal("0.5999")
    assert callable(r.rank_hypotheses) and callable(r.validate_ranking_binding)


def test_cf1_correlated_evidence_copies_do_not_inflate_diagnostic_coverage():
    scoring, _, _, policy = cf_inputs(REFERENCES[0])
    original = scoring.candidate_ledgers[0]
    raw = original.model_dump(mode="json")
    extra = str(UUID(int=1234))
    original_disposition = raw["evidence_dispositions"][0]
    raw["evidence_dispositions"].append(
        {**original_disposition, "evidence_id": extra, "reason": "CORRELATED_COPY"}
    )
    raw["evidence_dispositions"].sort(key=lambda x: x["evidence_id"])
    group = raw["evidence_groups"][0]
    group["evidence_ids"] = sorted([*group["evidence_ids"], extra])
    group["representative_evidence_id"] = group["evidence_ids"][0]
    for row in raw["contributions"]:
        if row["evidence_ids"]:
            row["evidence_ids"] = sorted([*row["evidence_ids"], extra])
            ref = next(ref for ref in row["source_refs"] if ref["kind"] == "EVIDENCE")
            row["source_refs"].append({**ref, "id": extra})
            row["source_refs"].sort(
                key=lambda x: (x["kind"], x["id"] or "", x["fingerprint"])
            )
    copied = CandidateScoreLedger.model_validate_json(canonical(raw))
    assert r._component_coverage(ledger=copied, policy=policy) == r._component_coverage(
        ledger=original, policy=policy
    )
    assert r._confidence(copied.components.score) == r._confidence(
        original.components.score
    )


@pytest.mark.parametrize("operation", ["retention", "combined"])
def test_cf1_selected_candidate_overflow_retains_limit_error(operation):
    _, _, context, policy = cf_inputs(REFERENCES[0])
    scoring, generation = bounded_equal_score_inputs(
        [(UUID(int=i + 10), "cpu_saturation") for i in range(5)]
    )
    payload = policy.model_dump(mode="json")
    payload["limits"]["max_candidates"] = 4
    payload["policy_version"] = "cf1-fixture/cap-four"
    policy = deserialize_rca_policy(canonical(payload))
    with pytest.raises(r.RCARankingLimitError) as caught:
        if operation == "retention":
            r._candidate_retention(
                scoring=scoring, generation=generation, policy=policy
            )
        else:
            r._ranking_coverage(
                scoring=scoring, generation=generation, context=context, policy=policy
            )
    assert caught.value.failure.code == FailureCode.LIMIT_EXCEEDED


@pytest.mark.parametrize(
    "mutation",
    ["available_bool", "native_provider_list", "calibration_enabled", "fraction_bool"],
)
def test_cf1_nested_native_tampering_is_revalidated(mutation):
    scoring, generation, context, policy = cf_inputs(REFERENCES[0])
    if mutation == "available_bool":
        coverage = context.providers[0].model_copy(update={"available": 1})
        context = context.model_copy(
            update={"providers": (coverage, *context.providers[1:])}
        )
    elif mutation == "native_provider_list":
        context = context.model_copy(update={"providers": list(context.providers)})
    elif mutation == "calibration_enabled":
        confidence = policy.confidence.model_copy(
            update={"calibration_fitting_enabled": True}
        )
        policy = policy.model_copy(update={"confidence": confidence})
    else:
        ledger = scoring.candidate_ledgers[0]
        components = ledger.components.model_copy(update={"graph": (True, 1)})
        bad = ledger.model_copy(update={"components": components})
        with pytest.raises(r.RCARankingError):
            r._component_coverage(ledger=bad, policy=policy)
        return
    with pytest.raises(r.RCARankingError):
        r._ranking_coverage(
            scoring=scoring, generation=generation, context=context, policy=policy
        )


def assembly_from_given(given):
    """A1-ASSEMBLY-01 synthetic accounting, not provider measurements."""
    given = copy.deepcopy(given)
    admitted, context = given["admitted"], given["context"]
    providers = {p["provider"]: p for p in context["providers"]}
    diagnostics = []
    for config in admitted["policy"]["providers"]:
        pid = config["provider"]
        coverage = providers.get(pid)
        topology = pid == "topology"
        count = sum(e["provider"] == pid for e in context["evidence"])
        available = bool(coverage and coverage["available"])
        failed = bool(coverage and coverage["reason"] == "PROVIDER_FAILURE")
        dispatched = config["enabled"] and not topology and (available or failed)
        diagnostic = dict(
            provider=pid,
            enabled=config["enabled"],
            requests_charged=int(dispatched),
            requests_dispatched=int(dispatched),
            raw_rows=count if available else 0,
            retained_rows=count if available else 0,
            response_bytes=max(1, count) * 128 if dispatched and available else 0,
            dropped_evidence_items=0,
            watermark_at=None,
            watermark_status="NOT_REPORTED",
            staleness_reason=None,
            failure=None,
        )
        if topology:
            stale = admitted["topology_staleness_reason"] is not None
            diagnostic.update(
                watermark_at=context["source"]["topology"]["captured_at"],
                watermark_status="STALE" if stale else "FRESH",
                staleness_reason=admitted["topology_staleness_reason"],
            )
        if failed:
            diagnostic["failure"] = RCAFailure(
                stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False
            ).model_dump(mode="json")
        diagnostics.append(diagnostic)
    payload = dict(
        schema_version="rca-context-assembly/1.0",
        admitted=admitted,
        context=context,
        topology_source_kind="provided_snapshot",
        diagnostics=diagnostics,
        failures=[d["failure"] for d in diagnostics if d["failure"] is not None],
        total_requests_charged=sum(d["requests_charged"] for d in diagnostics),
        total_response_bytes=sum(d["response_bytes"] for d in diagnostics),
        elapsed_assembly_ns=1000000,
    )
    return RCAContextAssemblyResult.model_validate_json(canonical(payload))


def ab_inputs(reference):
    scoring, generation = rk_inputs(reference)
    return scoring, generation, assembly_from_given(reference["given"])


def decision_projection(result):
    return dict(
        ordered_ids=[str(row.candidate_id) for row in result.ranked_candidates],
        displayed_ids=list(map(str, result.displayed_candidate_ids)),
        accepted_id=str(result.accepted_candidate_id)
        if result.accepted_candidate_id
        else None,
        unresolved_ids=list(map(str, result.unresolved_candidate_ids)),
        status=result.status.value,
        reason=result.reason.value if result.reason else None,
        blockers=[b.value for b in result.eligibility.blockers],
        runner_up=result.runner_up.model_dump(mode="json"),
    )


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda x: x["id"])
def test_ab1_exact_public_decisions_and_full_binding(reference):
    scoring, generation, assembly = ab_inputs(reference)
    before = tuple(m.model_dump(mode="json") for m in (scoring, generation, assembly))
    result = r.rank_hypotheses(
        scoring=scoring, generation=generation, assembly=assembly
    )
    assert decision_projection(result) == reference["expected_tuple"]
    assert (
        r.validate_ranking_binding(
            result=result, generation=generation, assembly=assembly
        )
        == result
    )
    assert (
        r.deserialize_ranking_decision(r.serialize_ranking_decision(result)) == result
    )
    assert (
        result.scoring_result.model_dump(mode="json") == reference["given"]["scoring"]
    )
    assert (
        tuple(m.model_dump(mode="json") for m in (scoring, generation, assembly))
        == before
    )


@pytest.mark.parametrize("row", ORACLES["decision_primitives"], ids=lambda x: x["id"])
def test_ab1_independent_post_authentication_precedence_primitives(row):
    given = row["given"]
    policy = cf_inputs(REFERENCES[0])[3]
    all_components = tuple(sorted(r.ScoreComponentName, key=str))
    component = r.ComponentCoverage(
        active_components=all_components,
        available_active_components=all_components,
        unavailable_active_components=(),
        disabled_components=(),
        fraction=(1, 1),
    )
    facts = sorted(
        given["candidates"],
        key=lambda c: (-Fraction(c["score"]), c["service_id"], c["category"]),
    )
    ranked = tuple(
        r.RankedCandidate(
            rank=index,
            candidate_id=UUID(c["candidate_id"]),
            service_id=UUID(c["service_id"]),
            category=r.CauseCategory(c["category"]),
            score=Decimal(c["score"]),
            confidence=r._confidence(Decimal(c["score"])),
            direct_support_ids=(UUID(int=index),) if c["direct_support"] else (),
            contradictory_evidence_ids=(),
            component_coverage=component,
        )
        for index, c in enumerate(facts, 1)
    )
    if len(ranked) < 2:
        runner = r.RunnerUpDecision(
            candidate_id=None, score=None, margin=None, reason="NO_ALTERNATIVE"
        )
    else:
        delta = Fraction(facts[0]["score"]) - Fraction(facts[1]["score"])
        cents = delta.numerator * 100 // delta.denominator
        runner = r.RunnerUpDecision(
            candidate_id=ranked[1].candidate_id,
            score=ranked[1].score,
            margin=Decimal(f"{cents//100}.{cents%100:02d}"),
            reason=None,
        )
    failures = tuple(
        RCAFailure(stage="CONTEXT", code=FailureCode.CONTEXT_FAILURE, recoverable=False)
        for _ in range(given["provider_failure_count"])
    )
    eligibility, status, reason = r._eligibility_decision(
        ranked=ranked,
        runner_up=runner,
        missing_context=given["missing_context"],
        truncated=given["truncated"],
        failures=failures,
        policy=policy,
    )
    assert status.value == row["expected_tuple"]["status"]
    assert (reason.value if reason else None) == row["expected_tuple"]["reason"]
    assert [b.value for b in eligibility.blockers] == row["expected_tuple"]["blockers"]


@pytest.mark.parametrize("operation", ["rank", "validate"])
def test_ab1_recomputes_complete_scoring_once_from_owned_inputs(monkeypatch, operation):
    scoring, generation, assembly = ab_inputs(REFERENCES[0])
    clean = r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
    calls = []
    original = r.score_candidates_from_assembly

    def observed(*, generation, assembly):
        calls.append((generation, assembly))
        return original(generation=generation, assembly=assembly)

    monkeypatch.setattr(r, "score_candidates_from_assembly", observed)
    actual = (
        r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
        if operation == "rank"
        else r.validate_ranking_binding(
            result=clean, generation=generation, assembly=assembly
        )
    )
    assert actual == clean and len(calls) == 1
    assert calls[0][0] is not generation and calls[0][1] is not assembly
    assert calls[0][0] == generation and calls[0][1] == assembly


def forged_score_result(scoring):
    payload = scoring.model_dump(mode="json")
    first = payload["candidate_ledgers"][0]
    first["components"].update(temporal=[3, 4], score="90.00")
    next(c for c in first["contributions"] if c["component"] == "temporal").update(
        value=[3, 4], signed_weighted_value=[30, 1]
    )
    payload.pop("scoring_fingerprint")
    payload["scoring_fingerprint"] = hashlib.sha256(canonical(payload)).hexdigest()
    return deserialize_scoring_result(canonical(payload))


@pytest.mark.parametrize("operation", ["rank", "validate"])
def test_ab1_coordinated_valid_looking_score_forgery_rejects(monkeypatch, operation):
    scoring, generation, assembly = ab_inputs(REFERENCES[0])
    clean = r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
    forged = forged_score_result(scoring)
    payload = clean.model_dump(mode="json")
    payload["scoring_result"] = forged.model_dump(mode="json")
    payload["ranked_candidates"][0].update(score="90.00", confidence="0.9000")
    mutant = r.deserialize_ranking_decision(seal(payload))
    count = []
    original = r.score_candidates_from_assembly

    def observed(**kwargs):
        count.append(1)
        return original(**kwargs)

    monkeypatch.setattr(r, "score_candidates_from_assembly", observed)
    with pytest.raises(r.RCARankingError) as caught:
        if operation == "rank":
            r.rank_hypotheses(scoring=forged, generation=generation, assembly=assembly)
        else:
            r.validate_ranking_binding(
                result=mutant, generation=generation, assembly=assembly
            )
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF and len(count) == 1


@pytest.mark.parametrize(
    "kind",
    ["foreign_service", "coverage_status", "retention_truncation", "short_display"],
)
def test_ab1_source_binding_rejects_resealed_semantic_decision_changes(kind):
    reference = REFERENCES[6] if kind == "short_display" else REFERENCES[0]
    scoring, generation, assembly = ab_inputs(reference)
    clean = r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
    payload = clean.model_dump(mode="json")
    if kind == "foreign_service":
        payload["ranked_candidates"][0]["service_id"] = str(UUID(int=999))
    elif kind == "short_display":
        payload["displayed_candidate_ids"] = payload["displayed_candidate_ids"][:1]
    else:
        reason = "MISSING_CONTEXT" if kind == "coverage_status" else "TRUNCATED"
        payload.update(
            status="INSUFFICIENT_CONTEXT",
            reason=reason,
            accepted_candidate_id=None,
            unresolved_candidate_ids=[
                row["candidate_id"] for row in payload["ranked_candidates"]
            ],
        )
        payload["eligibility"].update(context_complete=False, blockers=[reason])
        if kind == "coverage_status":
            payload["coverage"]["providers"].update(
                available_ids=["opensearch_logs", "topology"],
                complete_ids=["opensearch_logs", "topology"],
                unavailable_ids=["victoriametrics"],
                fraction=[2, 3],
            )
        else:
            payload["coverage"]["candidates"].update(
                truncated=True, truncation_reasons=["CONTEXT_PROVIDER_TRUNCATED"]
            )
    mutant = r.deserialize_ranking_decision(seal(payload))
    with pytest.raises(r.RCARankingError) as caught:
        r.validate_ranking_binding(
            result=mutant, generation=generation, assembly=assembly
        )
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF


def operational_variant(reference_index=0, policy_update=None, failed_provider=None):
    """Fresh versioned in-memory fixture; no approved files or services change."""
    given = copy.deepcopy(REFERENCES[reference_index]["given"])
    admitted = given["admitted"]
    if policy_update:
        admitted["policy"]["limits"].update(policy_update)
        admitted["policy"]["policy_version"] = "ab1-fixture/controlled-limits"
    if failed_provider:
        entry = next(
            c for c in given["context"]["providers"] if c["provider"] == failed_provider
        )
        entry.update(available=False, reason="PROVIDER_FAILURE")
        assert not any(
            e["provider"] == failed_provider for e in given["context"]["evidence"]
        )
        given["context"].pop("context_fingerprint")
        given["context"]["context_fingerprint"] = hashlib.sha256(
            canonical(given["context"])
        ).hexdigest()
    policy = deserialize_rca_policy(canonical(admitted["policy"]))
    fp = compute_policy_fingerprint(policy)
    admitted["policy_fingerprint"] = fp
    admitted["rca_input"]["execution"].update(
        policy_version=policy.policy_version, policy_fingerprint=fp
    )
    admitted.pop("admitted_context_fingerprint")
    admitted["admitted_context_fingerprint"] = hashlib.sha256(
        canonical(admitted)
    ).hexdigest()
    assembly = assembly_from_given(given)
    generation = generate_candidates_from_assembly(assembly)
    scoring = approved_score_from_assembly(generation=generation, assembly=assembly)
    return scoring, generation, assembly


@pytest.mark.parametrize(
    "reference_index,expected_status", [(6, "PARTIAL_FAILURE"), (4, "FAILED")]
)
def test_ab1_terminal_provider_failure_is_explicit_and_never_accepted(
    reference_index, expected_status
):
    scoring, generation, assembly = operational_variant(
        reference_index, failed_provider="victoriametrics"
    )
    result = r.rank_hypotheses(
        scoring=scoring, generation=generation, assembly=assembly
    )
    assert (
        result.status.value == expected_status
        and result.reason.value == "PROVIDER_FAILURE"
    )
    assert result.accepted_candidate_id is None and result.failures == assembly.failures
    assert result.unresolved_candidate_ids == tuple(
        row.candidate_id for row in result.ranked_candidates
    )
    assert (
        r.validate_ranking_binding(
            result=result, generation=generation, assembly=assembly
        )
        == result
    )


def test_ab1_top_one_still_measures_the_full_runner_up():
    scoring, generation, assembly = operational_variant(6, policy_update={"top_k": 1})
    result = r.rank_hypotheses(
        scoring=scoring, generation=generation, assembly=assembly
    )
    assert (
        len(result.ranked_candidates) > 1 and len(result.displayed_candidate_ids) == 1
    )
    assert result.runner_up.candidate_id == result.ranked_candidates[1].candidate_id
    assert (
        result.runner_up.margin == Decimal("0.00")
        and "TIE_OR_MARGIN" in result.eligibility.blockers
    )


@pytest.mark.parametrize("field", ["scoring", "generation", "assembly"])
def test_ab1_public_entry_rejects_dict_inputs(field):
    scoring, generation, assembly = ab_inputs(REFERENCES[0])
    kwargs = dict(scoring=scoring, generation=generation, assembly=assembly)
    kwargs[field] = kwargs[field].model_dump(mode="python")
    with pytest.raises(r.RCARankingError) as caught:
        r.rank_hypotheses(**kwargs)
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.parametrize("kind", ["extra", "accounting", "recoverable"])
def test_ab1_unsafe_assembly_or_recoverable_failures_reject(kind):
    scoring, generation, assembly = (
        operational_variant(6, failed_provider="victoriametrics")
        if kind == "recoverable"
        else ab_inputs(REFERENCES[0])
    )
    if kind == "extra":
        bad = assembly.model_copy(update={"expected_cause": "forbidden"})
    elif kind == "accounting":
        bad = assembly.model_copy(update={"total_response_bytes": 0})
    else:
        failure = assembly.failures[0].model_copy(update={"recoverable": True})
        diagnostic = next(
            d for d in assembly.diagnostics if d.failure is not None
        ).model_copy(update={"failure": failure})
        bad = assembly.model_copy(
            update={
                "failures": (failure,),
                "diagnostics": tuple(
                    diagnostic if d.provider == diagnostic.provider else d
                    for d in assembly.diagnostics
                ),
            }
        )
    with pytest.raises(r.RCARankingError) as caught:
        r.rank_hypotheses(scoring=scoring, generation=generation, assembly=bad)
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.parametrize("operation", ["rank", "validate"])
def test_ab1_unexpected_scoring_fault_is_typed_without_diagnostics(
    monkeypatch, operation
):
    scoring, generation, assembly = ab_inputs(REFERENCES[0])
    clean = r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)

    def fail(**kwargs):
        raise RuntimeError("secret operation detail")

    monkeypatch.setattr(r, "score_candidates_from_assembly", fail)
    with pytest.raises(r.RCARankingError) as caught:
        if operation == "rank":
            r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
        else:
            r.validate_ranking_binding(
                result=clean, generation=generation, assembly=assembly
            )
    assert (
        caught.value.failure.code == FailureCode.SCORING_FAILURE
        and "secret" not in str(caught.value)
    )


def test_ab1_owned_inputs_are_isolated_from_caller_mutation(monkeypatch):
    scoring, generation, assembly = ab_inputs(REFERENCES[0])
    expected = r.rank_hypotheses(
        scoring=scoring, generation=generation, assembly=assembly
    )
    original = r.score_candidates_from_assembly
    old = scoring.__dict__["policy_fingerprint"]

    def mutate_caller(**kwargs):
        scoring.__dict__["policy_fingerprint"] = "0" * 64
        return original(**kwargs)

    monkeypatch.setattr(r, "score_candidates_from_assembly", mutate_caller)
    try:
        assert (
            r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
            == expected
        )
    finally:
        scoring.__dict__["policy_fingerprint"] = old


def test_ab1_selected_output_cap_rejects_before_return():
    scoring, generation, assembly = ab_inputs(REFERENCES[0])
    clean = r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
    cap = len(r.serialize_ranking_decision(clean)) - 1
    scoring, generation, assembly = operational_variant(
        policy_update={"max_analysis_bytes": cap, "max_context_bytes": cap}
    )
    with pytest.raises(r.RCARankingLimitError) as caught:
        r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
    assert caught.value.failure.code == FailureCode.LIMIT_EXCEEDED


@pytest.mark.parametrize("operation", ["rank", "validate"])
@pytest.mark.parametrize(
    "code",
    [
        FailureCode.SCORING_FAILURE,
        FailureCode.INVALID_HANDOFF,
        FailureCode.LIMIT_EXCEEDED,
    ],
)
def test_ab1_preserves_typed_upstream_scoring_outcome(monkeypatch, operation, code):
    scoring, generation, assembly = ab_inputs(REFERENCES[0])
    clean = r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)

    def fail(**kwargs):
        raise r.RCAScoringError(
            "secret upstream text",
            failure=RCAFailure(stage="SCORING", code=code, recoverable=False),
        )

    monkeypatch.setattr(r, "score_candidates_from_assembly", fail)
    error_type = (
        r.RCARankingLimitError
        if code == FailureCode.LIMIT_EXCEEDED
        else r.RCARankingError
    )
    with pytest.raises(error_type) as caught:
        if operation == "rank":
            r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
        else:
            r.validate_ranking_binding(
                result=clean, generation=generation, assembly=assembly
            )
    assert caught.value.failure.code == code and "secret" not in str(caught.value)


@pytest.mark.parametrize("field", ["scoring", "generation", "assembly"])
def test_ab1_rejects_foreign_valid_source_packages(field):
    scoring, generation, assembly = ab_inputs(REFERENCES[0])
    other = ab_inputs(REFERENCES[1])
    kwargs = dict(scoring=scoring, generation=generation, assembly=assembly)
    kwargs[field] = other[["scoring", "generation", "assembly"].index(field)]
    with pytest.raises(r.RCARankingError) as caught:
        r.rank_hypotheses(**kwargs)
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF


def test_ab1_redacted_measurement_never_becomes_direct_support():
    given = copy.deepcopy(REFERENCES[0]["given"])
    given["context"]["evidence"][0].update(
        observed_value=None, missing_reason="REDACTED", redacted=True, unit=None
    )
    given["context"].pop("context_fingerprint")
    given["context"]["context_fingerprint"] = hashlib.sha256(
        canonical(given["context"])
    ).hexdigest()
    assembly = assembly_from_given(given)
    generation = generate_candidates_from_assembly(assembly)
    scoring = approved_score_from_assembly(generation=generation, assembly=assembly)
    actual = r.rank_hypotheses(
        scoring=scoring, generation=generation, assembly=assembly
    )
    assert not any(row.direct_support_ids for row in actual.ranked_candidates)
    assert (
        actual.accepted_candidate_id is None
        and actual.status.value == "INSUFFICIENT_CONTEXT"
    )


def test_ab1_truth_sidecar_never_enters_runtime_inputs():
    source = copy.deepcopy(REFERENCES[0])
    scoring, generation, assembly = ab_inputs(source)
    baseline = r.rank_hypotheses(
        scoring=scoring, generation=generation, assembly=assembly
    )
    source["expected_tuple"] = {
        "expected_root_cause": "invented",
        "confidence": "1.0000",
    }
    source["truth"] = {
        "fault_injection": "do not execute",
        "ranked_causes": ["invented"],
    }
    scoring, generation, assembly = ab_inputs(source)
    changed = r.rank_hypotheses(
        scoring=scoring, generation=generation, assembly=assembly
    )
    assert r.serialize_ranking_decision(changed) == r.serialize_ranking_decision(
        baseline
    )


def test_ab1_complete_decision_under_hostile_decimal_context():
    scoring, generation, assembly = ab_inputs(REFERENCES[0])
    expected = r.rank_hypotheses(
        scoring=scoring, generation=generation, assembly=assembly
    )
    with localcontext() as ctx:
        ctx.prec = 1
        ctx.rounding = ROUND_UP
        ctx.Emax = 0
        ctx.Emin = 0
        ctx.traps[Inexact] = True
        before = ctx.copy()
        actual = r.rank_hypotheses(
            scoring=scoring, generation=generation, assembly=assembly
        )
        assert actual == expected
        assert (
            r.validate_ranking_binding(
                result=actual, generation=generation, assembly=assembly
            )
            == expected
        )
        assert ctx.flags == before.flags and ctx.traps == before.traps


@pytest.mark.parametrize("operation", ["rank", "validate"])
def test_ab1_input_limit_produces_no_partial_result(monkeypatch, operation):
    scoring, generation, assembly = ab_inputs(REFERENCES[0])
    clean = r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
    monkeypatch.setattr(
        r,
        "MAX_CANDIDATE_GENERATION_BYTES",
        len(canonical(generation.model_dump(mode="json"))) - 1,
    )
    with pytest.raises(r.RCARankingLimitError) as caught:
        if operation == "rank":
            r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
        else:
            r.validate_ranking_binding(
                result=clean, generation=generation, assembly=assembly
            )
    assert caught.value.failure.code == FailureCode.LIMIT_EXCEEDED


def test_ab1_source_validator_rejects_non_native_result():
    scoring, generation, assembly = ab_inputs(REFERENCES[0])
    clean = r.rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
    with pytest.raises(r.RCARankingError):
        r.validate_ranking_binding(
            result=clean.model_dump(mode="python"),
            generation=generation,
            assembly=assembly,
        )
