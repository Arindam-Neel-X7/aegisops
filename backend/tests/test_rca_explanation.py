"""C1 structural contracts/codecs, E1 builder, and H1 validation/projection tests."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
from decimal import Decimal, Inexact, ROUND_UP, localcontext
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError

from app.rca import explanation as e
from app.rca.candidates import (
    CandidateGenerationResult,
    generate_candidates_from_assembly,
)
from app.rca.config import CauseCategory
from app.rca.context import RCAContextAssemblyResult
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    AnalysisStatus,
    DispositionReason,
    FailureCode,
    MissingReason,
    RCAFailure,
    RCAHypothesis,
    RCAPath,
)
from app.rca.ranking import (
    RCARankingError,
    RCARankingLimitError,
    RankingDecision,
    rank_hypotheses,
)
from app.rca.scoring import score_candidates_from_assembly
from app.simulator.interfaces import DependencyType

FIXTURE = Path(__file__).parent / "fixtures/rca_explanation_oracles.json"
ORACLES = json.loads(FIXTURE.read_bytes())
REFERENCES = ORACLES["retained_runtime_references"]
TYPES = (
    e.ExplanationSourcePins,
    e.HypothesisTrace,
    e.ExplanationResult,
    e.HumanExplanationProjection,
)
H1_RUNTIME_NAMES = (
    "validate_hypothesis_explanations",
    "project_hypothesis_explanations",
    "validate_human_explanation_projection",
)


def canonical(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def seal(payload: dict[str, Any]) -> bytes:
    payload = copy.deepcopy(payload)
    payload.pop("result_fingerprint", None)
    payload["result_fingerprint"] = hashlib.sha256(canonical(payload)).hexdigest()
    return canonical(payload)


def payload(model: type, reference: dict[str, Any] = REFERENCES[0]) -> dict[str, Any]:
    if model is e.ExplanationSourcePins:
        return copy.deepcopy(reference["given"]["expected"])
    if model is e.HypothesisTrace:
        return copy.deepcopy(reference["expected"]["traces"][0])
    if model is e.ExplanationResult:
        return copy.deepcopy(reference["expected"])
    return copy.deepcopy(reference["expected_human"])


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda x: x["id"])
def test_retained_complete_result_is_a_structural_capture(reference):
    raw = canonical(reference["expected"])
    capture = e.deserialize_explanation_contract(raw, e.ExplanationResult)
    assert e.serialize_explanation_contract(capture) == raw
    assert capture.model_dump(mode="json") == reference["expected"]
    assert capture.ranking.model_dump(mode="json") == reference["given"]["ranking"]
    assert hashlib.sha256(raw).hexdigest() == reference["expected_canonical_sha256"]


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda x: x["id"])
def test_retained_human_capture_roundtrip_is_not_human_source_binding(reference):
    raw = canonical(reference["expected_human"])
    capture = e.deserialize_explanation_contract(raw, e.HumanExplanationProjection)
    assert e.serialize_explanation_contract(capture) == raw
    assert (
        hashlib.sha256(raw).hexdigest() == reference["expected_human_canonical_sha256"]
    )


@pytest.mark.parametrize("model", TYPES, ids=lambda x: x.__name__)
def test_four_closed_frozen_strict_contracts(model):
    assert model.model_config["strict"] is True
    assert model.model_config["frozen"] is True
    assert model.model_config["extra"] == "forbid"
    assert model.model_config["revalidate_instances"] == "always"
    assert model.model_json_schema()["additionalProperties"] is False
    capture = e.deserialize_explanation_contract(canonical(payload(model)), model)
    with pytest.raises(ValidationError):
        capture.some_extra = True


@pytest.mark.parametrize("model", TYPES, ids=lambda x: x.__name__)
def test_all_four_native_types_roundtrip_and_detach(model):
    raw = canonical(payload(model))
    first = e.deserialize_explanation_contract(raw, model)
    second = e.deserialize_explanation_contract(
        e.serialize_explanation_contract(first), model
    )
    assert first == second and first is not second
    if model is e.ExplanationResult:
        assert first.ranking is not second.ranking
        assert first.hypotheses[0] is not second.hypotheses[0]


@pytest.mark.parametrize("model", TYPES, ids=lambda x: x.__name__)
def test_unknown_fields_and_wrong_literals_reject(model):
    raw = payload(model)
    raw["remediation_advice"] = "synthetic unwanted data"
    with pytest.raises(e.RCAExplanationError) as caught:
        e.deserialize_explanation_contract(canonical(raw), model)
    assert caught.value.reason == "INVALID_CONTRACT"
    if "schema_version" in raw:
        raw = payload(model)
        raw["schema_version"] = "wrong-version"
        with pytest.raises(e.RCAExplanationError):
            e.deserialize_explanation_contract(canonical(raw), model)


@pytest.mark.parametrize("model", TYPES, ids=lambda x: x.__name__)
def test_unsafe_native_extra_fields_never_hide_in_model_dump(model):
    valid = e.deserialize_explanation_contract(canonical(payload(model)), model)
    unsafe = valid.model_copy(update={"expected_root_cause": "synthetic"})
    with pytest.raises(e.RCAExplanationError) as caught:
        e.serialize_explanation_contract(unsafe)
    assert caught.value.reason == "INVALID_CONTRACT"
    assert "synthetic" not in str(caught.value)


@pytest.mark.parametrize("model", TYPES, ids=lambda x: x.__name__)
def test_duplicate_nested_json_keys_reject(model):
    raw = canonical(payload(model))
    assert b'"schema_version":' in raw
    mutant = raw.replace(
        b'"schema_version":', b'"schema_version":null,"schema_version":', 1
    )
    with pytest.raises(e.RCAExplanationError) as caught:
        e.deserialize_explanation_contract(mutant, model)
    assert caught.value.reason == "INVALID_CONTRACT"


@pytest.mark.parametrize("raw", [b"null", b"[]", b"true", b"\xff", b"{", b'{"x":NaN}'])
def test_malformed_wire_types_are_typed(raw):
    with pytest.raises(e.RCAExplanationError) as caught:
        e.deserialize_explanation_contract(raw, e.ExplanationResult)
    assert caught.value.failure.model_dump(mode="json") == dict(
        schema_version="rca-failure/1.0",
        stage="HANDOFF",
        code="INVALID_HANDOFF",
        recoverable=False,
    )


@pytest.mark.parametrize("value", ["{}", bytearray(b"{}"), memoryview(b"{}"), {}, None])
def test_exact_wire_bytes_required(value):
    with pytest.raises(e.RCAExplanationError):
        e.deserialize_explanation_contract(value, e.ExplanationResult)


@pytest.mark.parametrize("model", TYPES, ids=lambda x: x.__name__)
def test_raw_caps_win_before_json_parse(model):
    limit = (
        e.MAX_EXPLANATION_PINS_BYTES
        if model is e.ExplanationSourcePins
        else MAX_ANALYSIS_BYTES
    )
    with pytest.raises(e.RCAExplanationLimitError) as caught:
        e.deserialize_explanation_contract(b"!" * (limit + 1), model)
    assert caught.value.reason == "LIMIT_EXCEEDED"
    assert caught.value.failure.code.value == "LIMIT_EXCEEDED"
    assert (
        caught.value.failure.stage == "HANDOFF"
        and caught.value.failure.recoverable is False
    )


@pytest.mark.parametrize("model", [dict, RCAHypothesis, None, [], "ExplanationResult"])
def test_unknown_contract_selector_rejects(model):
    with pytest.raises(e.RCAExplanationError):
        e.deserialize_explanation_contract(b"{}", model)


def test_wrong_native_selector_and_subclass_reject():
    valid = e.deserialize_explanation_contract(
        canonical(payload(e.ExplanationSourcePins)), e.ExplanationSourcePins
    )

    class OtherPins(e.ExplanationSourcePins):
        pass

    other = OtherPins.model_validate_json(e.serialize_explanation_contract(valid))
    for item in (valid.model_dump(mode="python"), None, other):
        with pytest.raises(e.RCAExplanationError):
            e.serialize_explanation_contract(item)


@pytest.mark.parametrize("row", ORACLES["field_mutations"], ids=lambda x: x["id"])
def test_field_mutations_demonstrate_the_structural_trust_boundary(row):
    raw = canonical(row["mutant_result"])
    if row["expected"]["reason"] == "INVALID_CONTRACT":
        with pytest.raises(e.RCAExplanationError):
            e.deserialize_explanation_contract(raw, e.ExplanationResult)
    else:
        # C1 structural decoding checks shape and checksum only; H1 source-bound
        # validation (tested below) rejects every resealed semantic mutation.
        capture = e.deserialize_explanation_contract(raw, e.ExplanationResult)
        assert e.serialize_explanation_contract(capture) == raw
        assert (
            capture.hypotheses[0].model_dump(mode="json")
            != REFERENCES[0]["expected"]["hypotheses"][0]
        )


@pytest.mark.parametrize("index", [0, 1, 2])
def test_nested_native_bool_rank_and_exception_objects_reject(index):
    capture = e.deserialize_explanation_contract(
        canonical(payload(e.ExplanationResult)), e.ExplanationResult
    )
    h = capture.hypotheses[0]
    changed = (
        h.model_copy(update={"rank": True}),
        h.model_copy(update={"explanation": RuntimeError("synthetic-not-for-records")}),
        h.model_copy(update={"unexpected": "synthetic"}),
    )[index]
    unsafe = capture.model_copy(update={"hypotheses": (changed,)})
    with pytest.raises(e.RCAExplanationError) as caught:
        e.serialize_explanation_contract(unsafe)
    assert "synthetic" not in str(caught.value)


@pytest.mark.parametrize("tag", [b"NaN", b"Infinity", b"-Infinity", b"1e309"])
def test_nonfinite_observation_json_rejects(tag):
    raw = canonical(payload(e.ExplanationResult))
    assert b'"observed_value":95.0' in raw
    raw = raw.replace(b'"observed_value":95.0', b'"observed_value":' + tag, 1)
    with pytest.raises(e.RCAExplanationError):
        e.deserialize_explanation_contract(raw, e.ExplanationResult)


@pytest.mark.parametrize("field", ["hypotheses", "traces", "evidence_records"])
def test_duplicate_semantic_keys_reject(field):
    data = payload(e.ExplanationResult)
    data[field].append(copy.deepcopy(data[field][0]))
    with pytest.raises(e.RCAExplanationError):
        e.deserialize_explanation_contract(seal(data), e.ExplanationResult)


def test_evidence_order_and_nested_wrong_unit_reject():
    data = payload(e.ExplanationResult, REFERENCES[3])
    assert len(data["evidence_records"]) == 2
    data["evidence_records"].reverse()
    with pytest.raises(e.RCAExplanationError):
        e.deserialize_explanation_contract(seal(data), e.ExplanationResult)
    data = payload(e.ExplanationResult)
    data["evidence_records"][0]["unit"] = None
    with pytest.raises(e.RCAExplanationError):
        e.deserialize_explanation_contract(seal(data), e.ExplanationResult)


def test_fingerprint_is_checked_but_never_confers_source_trust():
    data = payload(e.ExplanationResult)
    data["result_fingerprint"] = "0" * 64
    with pytest.raises(e.RCAExplanationError):
        e.deserialize_explanation_contract(canonical(data), e.ExplanationResult)
    data["hypotheses"][0]["root_cause"] = (
        "Hypothesis: unrelated but structurally valid."
    )
    valid_shape = e.deserialize_explanation_contract(seal(data), e.ExplanationResult)
    assert valid_shape.hypotheses[0].root_cause == data["hypotheses"][0]["root_cause"]


@pytest.mark.parametrize(
    "line",
    [
        "missing delimiter",
        "/x = NaN",
        "/x = Infinity",
        "/x = 1e309",
        "/x = 1.00",
        '/x = {"a":1}',
        "/x = [1]",
        "/~2 = 1",
        "x = 1",
        " /x = 1",
        "/x = 1 ",
        "/x = 1\n",
        '/x = "a\x85b"',
        '/x = "a\u2028b"',
        "/x = true true",
    ],
)
def test_invalid_human_pointer_or_leaf_grammar_rejects(line):
    data = dict(
        schema_version="rca-explanation-human/1.0",
        result_fingerprint="a" * 64,
        lines=[line],
    )
    with pytest.raises(e.RCAExplanationError):
        e.deserialize_explanation_contract(
            canonical(data), e.HumanExplanationProjection
        )


@pytest.mark.parametrize(
    "leaf", ["null", "[]", "{}", "true", "false", "0", "95.0", '"missing"']
)
def test_human_leaf_preserves_type_and_explicit_missingness(leaf):
    data = dict(
        schema_version="rca-explanation-human/1.0",
        result_fingerprint="a" * 64,
        lines=["/x = " + leaf],
    )
    capture = e.deserialize_explanation_contract(
        canonical(data), e.HumanExplanationProjection
    )
    assert capture.lines == ("/x = " + leaf,)


def test_human_duplicate_pointers_reject_even_with_different_values():
    data = payload(e.HumanExplanationProjection)
    data["lines"] = ["/same = 1", "/same = 2"]
    with pytest.raises(e.RCAExplanationError):
        e.deserialize_explanation_contract(
            canonical(data), e.HumanExplanationProjection
        )


def test_human_one_cell_mutation_is_only_structurally_admitted_in_c1():
    row = next(x for x in ORACLES["adversarial_mutations"] if x["id"] == "X11")
    clean, changed = (
        canonical(REFERENCES[0]["expected_human"]),
        canonical(row["mutant_projection"]),
    )
    assert (
        len(clean) == len(changed) and sum(a != b for a, b in zip(clean, changed)) == 1
    )
    capture = e.deserialize_explanation_contract(changed, e.HumanExplanationProjection)
    assert e.serialize_explanation_contract(capture) == changed
    assert callable(e.validate_human_explanation_projection)


@pytest.mark.parametrize("length,accepted", [(1024, True), (1025, False)])
def test_human_line_character_boundary(length, accepted):
    prefix = '/x = "'
    line = prefix + "q" * (length - len(prefix) - 1) + '"'
    data = dict(
        schema_version="rca-explanation-human/1.0",
        result_fingerprint="a" * 64,
        lines=[line],
    )
    if accepted:
        assert (
            len(
                e.deserialize_explanation_contract(
                    canonical(data), e.HumanExplanationProjection
                ).lines[0]
            )
            == length
        )
    else:
        with pytest.raises(e.RCAExplanationError):
            e.deserialize_explanation_contract(
                canonical(data), e.HumanExplanationProjection
            )


def test_complete_serialized_ceiling_exact_and_one_byte_over():
    data = dict(
        schema_version="rca-explanation-human/1.0",
        result_fingerprint="a" * 64,
        lines=[],
    )
    size = len(canonical(data))
    while MAX_ANALYSIS_BYTES - size > 128:
        prefix = f'/n{len(data["lines"])} = '
        overhead = len(canonical(prefix + '""')) + bool(data["lines"])
        count = min(990, MAX_ANALYSIS_BYTES - size - overhead - 128)
        if count < 0:
            break
        line = prefix + json.dumps("q" * count)
        data["lines"].append(line)
        size += len(canonical(line)) + (len(data["lines"]) > 1)
    prefix = f'/n{len(data["lines"])} = '
    count = MAX_ANALYSIS_BYTES - size - len(canonical(prefix + '""')) - 1
    assert 0 <= count < 990
    data["lines"].append(prefix + json.dumps("q" * count))
    exact = canonical(data)
    assert len(exact) == MAX_ANALYSIS_BYTES
    capture = e.deserialize_explanation_contract(exact, e.HumanExplanationProjection)
    assert e.serialize_explanation_contract(capture) == exact
    too_large = capture.model_copy(
        update={"lines": (*capture.lines[:-1], capture.lines[-1][:-1] + 'q"')}
    )
    with pytest.raises(e.RCAExplanationLimitError):
        e.serialize_explanation_contract(too_large)


def test_hostile_decimal_context_does_not_change_captured_values_or_flags():
    raw = canonical(payload(e.ExplanationResult))
    with localcontext() as ctx:
        ctx.prec = 1
        ctx.rounding = ROUND_UP
        ctx.Emax = 0
        ctx.Emin = 0
        ctx.traps[Inexact] = True
        ctx.flags[Inexact] = True
        before = ctx.copy()
        capture = e.deserialize_explanation_contract(raw, e.ExplanationResult)
        assert e.serialize_explanation_contract(capture) == raw
        assert ctx.flags == before.flags and ctx.traps == before.traps
        assert (ctx.prec, ctx.rounding, ctx.Emax, ctx.Emin) == (
            before.prec,
            before.rounding,
            before.Emax,
            before.Emin,
        )


@pytest.mark.parametrize("reason,code", list(e._REASON_CODES.items()))
def test_closed_failure_codes_and_immutable_bounded_records(reason, code):
    error = (
        e.RCAExplanationLimitError()
        if reason == "LIMIT_EXCEEDED"
        else e.RCAExplanationError(reason)
    )
    assert error.reason == reason and error.failure.code == code
    assert error.failure.stage == "HANDOFF" and error.failure.recoverable is False
    assert set(type(error.failure).model_fields) == {
        "schema_version",
        "stage",
        "code",
        "recoverable",
    }
    assert len(str(error)) < 128
    with pytest.raises(ValidationError):
        error.failure.recoverable = True


@pytest.mark.parametrize(
    "reason",
    ["synthetic-diagnostic", "LIMIT_EXCEEDED", RuntimeError("synthetic"), None, True],
)
def test_error_reason_does_not_accept_arbitrary_diagnostic(reason):
    with pytest.raises(ValueError):
        e.RCAExplanationError(reason)


def test_cyclic_native_and_unsafe_nested_extra_reject():
    result = e.deserialize_explanation_contract(
        canonical(payload(e.ExplanationResult)), e.ExplanationResult
    )
    cycle = result.model_copy()
    cycle.__dict__["ranking"] = cycle
    with pytest.raises(e.RCAExplanationError):
        e.serialize_explanation_contract(cycle)
    evidence = result.evidence_records[0].model_copy(update={"hidden": "synthetic"})
    with pytest.raises(e.RCAExplanationError):
        e.serialize_explanation_contract(
            result.model_copy(update={"evidence_records": (evidence,)})
        )


def test_oracle_copy_semantics_and_stage_guard():
    assert ORACLES["counts"] == dict(
        retained=14,
        primitives=8,
        fields=13,
        adversarial=27,
        boundaries=12,
        metamorphic=10,
        total=84,
    )
    assert (
        hashlib.sha256(canonical(ORACLES["template_catalog"])).hexdigest()
        == e.TEMPLATE_CATALOG_FINGERPRINT
    )
    crlf = FIXTURE.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    assert canonical(json.loads(crlf)) == canonical(ORACLES)
    assert set(RCAHypothesis.model_fields) == {
        row["field"] for row in ORACLES["field_mutations"]
    }
    assert callable(e.build_hypothesis_explanations)
    assert all(callable(getattr(e, name, None)) for name in H1_RUNTIME_NAMES)
    tree = ast.parse(Path(e.__file__).read_text(encoding="utf-8"))
    forbidden = {
        "os",
        "time",
        "asyncio",
        "random",
        "httpx",
        "subprocess",
        "sqlalchemy",
        "neo4j",
        "aiokafka",
    }
    imports = {
        n.module.split(".")[0]
        for n in ast.walk(tree)
        if isinstance(n, ast.ImportFrom) and n.module
    }
    imports |= {
        a.name.split(".")[0]
        for n in ast.walk(tree)
        if isinstance(n, ast.Import)
        for a in n.names
    }
    assert not imports & forbidden
    assert not (Path(e.__file__).parent / "engine.py").exists()


# ---------------------------------------------------------------------------
# E1: deterministic explanation builder, templates, facts, and boundary gates
# ---------------------------------------------------------------------------


def _load_native_inputs(
    reference: dict[str, Any],
) -> tuple[
    RankingDecision,
    CandidateGenerationResult,
    RCAContextAssemblyResult,
    e.ExplanationSourcePins,
]:
    given = reference["given"]
    ranking = RankingDecision.model_validate_json(canonical(given["ranking"]))
    generation = CandidateGenerationResult.model_validate_json(
        canonical(given["generation"])
    )
    assembly = RCAContextAssemblyResult.model_validate_json(
        canonical(given["assembly"])
    )
    expected = e.deserialize_explanation_contract(
        canonical(given["expected"]), e.ExplanationSourcePins
    )
    return ranking, generation, assembly, expected


def _pins_for(
    *,
    ranking: RankingDecision,
    generation: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
) -> e.ExplanationSourcePins:
    return e.ExplanationSourcePins(
        input=assembly.admitted.rca_input,
        admitted_context_fingerprint=assembly.admitted.admitted_context_fingerprint,
        context_fingerprint=assembly.context.context_fingerprint,
        generation_fingerprint=generation.generation_fingerprint,
        ranking_fingerprint=ranking.decision_fingerprint,
    )


def _rebuild_from_assembly_dict(
    assembly_dict: dict[str, Any],
) -> tuple[
    RankingDecision,
    CandidateGenerationResult,
    RCAContextAssemblyResult,
    e.ExplanationSourcePins,
]:
    from app.rca.config import RCAPolicyConfig, compute_policy_fingerprint

    data = copy.deepcopy(assembly_dict)
    policy = RCAPolicyConfig.model_validate_json(canonical(data["admitted"]["policy"]))
    policy_fp = compute_policy_fingerprint(policy)
    data["admitted"]["policy_fingerprint"] = policy_fp
    data["admitted"]["rca_input"]["execution"]["policy_fingerprint"] = policy_fp
    ctx_base = {k: v for k, v in data["context"].items() if k != "context_fingerprint"}
    data["context"]["context_fingerprint"] = hashlib.sha256(
        canonical(ctx_base)
    ).hexdigest()
    adm_base = {
        k: v for k, v in data["admitted"].items() if k != "admitted_context_fingerprint"
    }
    data["admitted"]["admitted_context_fingerprint"] = hashlib.sha256(
        canonical(adm_base)
    ).hexdigest()
    assembly = RCAContextAssemblyResult.model_validate_json(canonical(data))
    generation = generate_candidates_from_assembly(assembly=assembly)
    scoring = score_candidates_from_assembly(generation=generation, assembly=assembly)
    ranking = rank_hypotheses(scoring=scoring, generation=generation, assembly=assembly)
    pins = _pins_for(ranking=ranking, generation=generation, assembly=assembly)
    return ranking, generation, assembly, pins


def test_e1_template_catalog_fingerprint_and_immutability():
    catalog_bytes = canonical(e._template_catalog_payload())
    assert hashlib.sha256(catalog_bytes).hexdigest() == e.TEMPLATE_CATALOG_FINGERPRINT
    assert e._template_catalog_payload() == ORACLES["template_catalog"]
    assert e.TEMPLATE_CATALOG["template_version"] == e.TEMPLATE_VERSION
    assert set(e.TEMPLATE_CATALOG["labels"]) == {c.value for c in CauseCategory}
    with pytest.raises(TypeError):
        e.TEMPLATE_CATALOG["root_cause"] = "mutated"  # type: ignore[index]
    with pytest.raises(TypeError):
        e.TEMPLATE_CATALOG["labels"]["cpu_saturation"] = "mutated"


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda x: x["id"])
def test_e1_build_matches_all_retained_exact_expected_oracles(reference):
    ranking, generation, assembly, expected = _load_native_inputs(reference)
    ranking_before = canonical(ranking.model_dump(mode="json"))
    generation_before = canonical(generation.model_dump(mode="json"))
    assembly_before = canonical(assembly.model_dump(mode="json"))
    expected_before = e.serialize_explanation_contract(expected)

    built = e.build_hypothesis_explanations(
        ranking=ranking,
        generation=generation,
        assembly=assembly,
        expected=expected,
    )
    raw = e.serialize_explanation_contract(built)

    # Exact canonical output and fingerprint equality against independent A1 oracles.
    assert built.model_dump(mode="json") == reference["expected"]
    assert hashlib.sha256(raw).hexdigest() == reference["expected_canonical_sha256"]
    assert built.result_fingerprint == reference["expected"]["result_fingerprint"]

    # Replay produces identical bytes (M04).
    replayed = e.build_hypothesis_explanations(
        ranking=ranking,
        generation=generation,
        assembly=assembly,
        expected=expected,
    )
    assert e.serialize_explanation_contract(replayed) == raw
    assert built is not replayed

    # Caller inputs remain unchanged and returned objects are detached (M02).
    assert canonical(ranking.model_dump(mode="json")) == ranking_before
    assert canonical(generation.model_dump(mode="json")) == generation_before
    assert canonical(assembly.model_dump(mode="json")) == assembly_before
    assert e.serialize_explanation_contract(expected) == expected_before
    assert built.ranking is not ranking
    assert built.pins is not expected

    # Scores, confidence, ranking, blockers, and alternatives remain unchanged.
    assert built.ranking == ranking
    assert len(built.hypotheses) == len(ranking.displayed_candidate_ids)
    assert len(built.traces) == len(built.hypotheses)
    for hyp, trace, ranked in zip(
        built.hypotheses,
        built.traces,
        ranking.ranked_candidates[: len(ranking.displayed_candidate_ids)],
        strict=True,
    ):
        assert hyp.rank == ranked.rank
        assert hyp.candidate_id == ranked.candidate_id
        assert hyp.confidence == ranked.confidence
        assert hyp.confidence_semantics == "HEURISTIC_UNCALIBRATED"
        assert hyp.validation_status == "EVIDENCE_CHECKED"
        assert hyp.supporting_signals == ()
        assert hyp.contradictory_signals == ()
        assert trace.affected_scope_semantics == "POTENTIAL_SCOPE_NOT_CONFIRMED_IMPACT"
        assert trace.signal_attribution_reason == "NO_RETAINED_EVIDENCE_SIGNAL_LINK"
        assert trace.candidate.candidate_id == hyp.candidate_id
        assert trace.score_ledger.candidate_id == hyp.candidate_id
        assert hyp.topology_path == trace.candidate.topology_paths
        assert "causality unproven" in hyp.explanation
        assert "confirmed" not in hyp.root_cause.lower()
        assert "confirmed" not in hyp.explanation.lower()
        assert len(hyp.root_cause) <= 512
        assert len(hyp.explanation) <= 512

    if ranking.status == AnalysisStatus.COMPLETE:
        assert built.abstention_explanation is None
    else:
        assert built.abstention_explanation is not None
        assert "Heuristic confidence is not proof." in built.abstention_explanation
        assert len(built.abstention_explanation) <= 512


def test_e1_invokes_approved_ranking_binding_once_with_detached_copies(monkeypatch):
    ranking, generation, assembly, expected = _load_native_inputs(REFERENCES[0])
    calls: list[dict[str, Any]] = []
    real = e.validate_ranking_binding

    def spy(*, result, generation, assembly):
        calls.append(
            {
                "result_is_caller": result is ranking,
                "generation_is_caller": generation is generation_arg,
                "assembly_is_caller": assembly is assembly_arg,
            }
        )
        return real(result=result, generation=generation, assembly=assembly)

    generation_arg = generation
    assembly_arg = assembly
    monkeypatch.setattr(e, "validate_ranking_binding", spy)

    built = e.build_hypothesis_explanations(
        ranking=ranking,
        generation=generation,
        assembly=assembly,
        expected=expected,
    )
    assert built.model_dump(mode="json") == REFERENCES[0]["expected"]
    assert calls == [
        {
            "result_is_caller": False,
            "generation_is_caller": False,
            "assembly_is_caller": False,
        }
    ]


def test_e1_closed_root_cause_labels_and_rejects_arbitrary_template_selector():
    p03 = next(x for x in ORACLES["projection_primitives"] if x["id"] == "P03")
    service_id = UUID("638d6717-217a-5a32-afbc-58fa5fb0a725")
    for category_value, expected_label in p03["expected"]["root_labels"].items():
        category = CauseCategory(category_value)
        rendered = e._render_root_cause(category=category, service_id=service_id)
        assert rendered == f"Hypothesis: {expected_label} at service {service_id}."
        assert "proven" not in rendered.lower()
        assert "confirmed" not in rendered.lower()
    # Unknown cause stays unresolved.
    assert "unresolved cause" in e._render_root_cause(
        category=CauseCategory.UNKNOWN_CAUSE, service_id=service_id
    )
    # Arbitrary category string cannot select a template (D58-13).
    for invalid in ("cpu_saturation", "arbitrary_cause", None, 123):
        with pytest.raises(e.RCAExplanationError) as caught:
            e._render_root_cause(category=invalid, service_id=service_id)  # type: ignore[arg-type]
        assert caught.value.reason == "INVALID_CONTRACT"


def test_e1_abstention_templates_cover_b10_empty_partial_failure_and_failed():
    # B10 empty ranking (R11): zero hypotheses/traces/evidence, explicit abstention.
    ranking, generation, assembly, expected = _load_native_inputs(REFERENCES[10])
    built = e.build_hypothesis_explanations(
        ranking=ranking,
        generation=generation,
        assembly=assembly,
        expected=expected,
    )
    assert built.hypotheses == ()
    assert built.traces == ()
    assert built.evidence_records == ()
    assert built.abstention_explanation == (
        "No accepted cause: NO_CANDIDATES. Status INSUFFICIENT_CONTEXT; "
        "0 candidates retained and 0 displayed. Heuristic confidence is not proof. "
        "Signal attribution unavailable; see retained limitations."
    )

    # B10 named failure-template subcases (PARTIAL_FAILURE and FAILED).
    b10 = next(b for b in ORACLES["boundaries"] if b["id"] == "B10")
    for subcase in b10["failure_template_subcases"]:
        given = subcase["given"]
        rendered = e._render_abstention(
            status=AnalysisStatus(given["status"]),
            reason=DispositionReason(given["reason"]),
            retained_count=given["retained"],
            displayed_count=given["displayed"],
        )
        assert rendered == subcase["expected"]["abstention_explanation"]

    # COMPLETE returns None; SUPERSEDED rejects.
    assert (
        e._render_abstention(
            status=AnalysisStatus.COMPLETE,
            reason=None,
            retained_count=1,
            displayed_count=1,
        )
        is None
    )
    with pytest.raises(e.RCAExplanationError) as caught:
        e._render_abstention(
            status=AnalysisStatus.SUPERSEDED,
            reason=DispositionReason.SUPERSEDED,
            retained_count=1,
            displayed_count=1,
        )
    assert caught.value.reason == "INVALID_CONTRACT"


def test_e1_end_to_end_partial_failure_and_failed_provider_abstention():
    # PARTIAL_FAILURE: opensearch_logs fails terminally while VM metric provides direct support.
    partial_dict = copy.deepcopy(REFERENCES[0]["given"]["assembly"])
    for cov in partial_dict["context"]["providers"]:
        if cov["provider"] == "opensearch_logs":
            cov["available"] = False
            cov["reason"] = "PROVIDER_FAILURE"
            cov["truncated"] = False
    for diag in partial_dict["diagnostics"]:
        if diag["provider"] == "opensearch_logs":
            diag["requests_charged"] = 1
            diag["requests_dispatched"] = 1
            diag["raw_rows"] = 0
            diag["retained_rows"] = 0
            diag["response_bytes"] = 0
            diag["dropped_evidence_items"] = 0
            diag["watermark_at"] = None
            diag["watermark_status"] = "NOT_REPORTED"
            diag["staleness_reason"] = None
            diag["failure"] = {
                "schema_version": "rca-failure/1.0",
                "stage": "CONTEXT",
                "code": "CONTEXT_FAILURE",
                "recoverable": False,
            }
    partial_dict["failures"] = [
        {
            "schema_version": "rca-failure/1.0",
            "stage": "CONTEXT",
            "code": "CONTEXT_FAILURE",
            "recoverable": False,
        }
    ]
    partial_dict["total_requests_charged"] = sum(
        d["requests_charged"] for d in partial_dict["diagnostics"]
    )
    partial_dict["total_response_bytes"] = sum(
        d["response_bytes"] for d in partial_dict["diagnostics"]
    )
    ranking, generation, assembly, pins = _rebuild_from_assembly_dict(partial_dict)
    assert ranking.status == AnalysisStatus.PARTIAL_FAILURE
    assert ranking.reason == DispositionReason.PROVIDER_FAILURE
    built = e.build_hypothesis_explanations(
        ranking=ranking, generation=generation, assembly=assembly, expected=pins
    )
    assert built.ranking.accepted_candidate_id is None
    assert len(built.hypotheses) == 1
    assert built.abstention_explanation == (
        "No accepted cause: PROVIDER_FAILURE. Status PARTIAL_FAILURE; "
        "1 candidates retained and 1 displayed. Heuristic confidence is not proof. "
        "Signal attribution unavailable; see retained limitations."
    )
    assert "Status PARTIAL_FAILURE; reason PROVIDER_FAILURE." in (
        built.hypotheses[0].explanation
    )

    # FAILED: victoriametrics also fails terminally, leaving zero direct support.
    failed_dict = copy.deepcopy(partial_dict)
    failed_dict["context"]["evidence"] = []
    for cov in failed_dict["context"]["providers"]:
        if cov["provider"] == "victoriametrics":
            cov["available"] = False
            cov["reason"] = "PROVIDER_FAILURE"
            cov["truncated"] = False
    for diag in failed_dict["diagnostics"]:
        if diag["provider"] == "victoriametrics":
            diag["requests_charged"] = 1
            diag["requests_dispatched"] = 1
            diag["raw_rows"] = 0
            diag["retained_rows"] = 0
            diag["response_bytes"] = 0
            diag["dropped_evidence_items"] = 0
            diag["watermark_at"] = None
            diag["watermark_status"] = "NOT_REPORTED"
            diag["staleness_reason"] = None
            diag["failure"] = {
                "schema_version": "rca-failure/1.0",
                "stage": "CONTEXT",
                "code": "CONTEXT_FAILURE",
                "recoverable": False,
            }
    failed_dict["failures"] = [
        d["failure"] for d in failed_dict["diagnostics"] if d["failure"] is not None
    ]
    failed_dict["total_requests_charged"] = sum(
        d["requests_charged"] for d in failed_dict["diagnostics"]
    )
    failed_dict["total_response_bytes"] = sum(
        d["response_bytes"] for d in failed_dict["diagnostics"]
    )
    ranking_f, generation_f, assembly_f, pins_f = _rebuild_from_assembly_dict(
        failed_dict
    )
    assert ranking_f.status == AnalysisStatus.FAILED
    assert ranking_f.reason == DispositionReason.PROVIDER_FAILURE
    built_f = e.build_hypothesis_explanations(
        ranking=ranking_f,
        generation=generation_f,
        assembly=assembly_f,
        expected=pins_f,
    )
    assert built_f.ranking.accepted_candidate_id is None
    assert built_f.abstention_explanation == (
        f"No accepted cause: PROVIDER_FAILURE. Status FAILED; "
        f"{len(ranking_f.ranked_candidates)} candidates retained and "
        f"{len(built_f.hypotheses)} displayed. Heuristic confidence is not proof. "
        "Signal attribution unavailable; see retained limitations."
    )


def test_e1_missing_units_and_redacted_records_are_preserved_never_guessed():
    # B09 / P07 / D58-06 (end-to-end): assembly with an observed symptom plus valid
    # UNAVAILABLE (observed_value=None, unit=None) and REDACTED (redacted=True) items.
    r_data = copy.deepcopy(REFERENCES[0]["given"]["assembly"])
    base_ev = copy.deepcopy(r_data["context"]["evidence"][0])
    unavail_id = UUID("00000000-0000-5000-8000-00000000b091")
    redacted_id = UUID("00000000-0000-5000-8000-00000000b092")
    unavail_ev = copy.deepcopy(base_ev)
    unavail_ev.update(
        {
            "evidence_id": str(unavail_id),
            "source_record_id": "vm-unavail-001",
            "observed_value": None,
            "unit": None,
            "missing_reason": "UNAVAILABLE",
            "redacted": False,
        }
    )
    redacted_ev = copy.deepcopy(base_ev)
    redacted_ev.update(
        {
            "evidence_id": str(redacted_id),
            "source": "LOG",
            "provider": "opensearch_logs",
            "source_record_id": "log-redacted-001",
            "category": "log.unclassified",
            "observed_value": None,
            "unit": None,
            "missing_reason": "REDACTED",
            "redacted": True,
        }
    )
    r_data["context"]["evidence"].extend([unavail_ev, redacted_ev])
    r_data["context"]["evidence"].sort(key=lambda item: item["evidence_id"])
    for diag in r_data["diagnostics"]:
        if diag["provider"] == "victoriametrics":
            diag["raw_rows"] += 1
            diag["retained_rows"] += 1
        elif diag["provider"] == "opensearch_logs":
            diag["raw_rows"] = max(diag["raw_rows"], 1)
            diag["retained_rows"] = max(diag["retained_rows"], 1)
            diag["requests_charged"] = max(diag["requests_charged"], 1)
            diag["requests_dispatched"] = max(diag["requests_dispatched"], 1)
            diag["response_bytes"] = max(diag["response_bytes"], 128)
    r_data["total_requests_charged"] = sum(
        d["requests_charged"] for d in r_data["diagnostics"]
    )
    r_data["total_response_bytes"] = sum(
        d["response_bytes"] for d in r_data["diagnostics"]
    )
    ranking, generation, assembly, pins = _rebuild_from_assembly_dict(r_data)
    built = e.build_hypothesis_explanations(
        ranking=ranking, generation=generation, assembly=assembly, expected=pins
    )
    assert len(built.hypotheses) == 1
    assert "Direct evidence 1;" in built.hypotheses[0].explanation
    assert (
        "Redacted or unavailable evidence was excluded from direct operational support."
        in built.traces[0].candidate.unresolved_assumptions
    )
    dispositions = {
        d.evidence_id: d for d in built.traces[0].score_ledger.evidence_dispositions
    }
    assert unavail_id in dispositions and dispositions[unavail_id].component_roles == ()
    assert (
        redacted_id in dispositions and dispositions[redacted_id].component_roles == ()
    )

    # B09 / P07 / D58-06 (post-authentication evidence_records projection):
    # candidate evidence retaining UNAVAILABLE and REDACTED records preserves null
    # observed_value/unit and exact missing_reason/redacted flags without guessing units
    # or inflating ranked direct support count.
    cand = generation.candidates[0]
    augmented_cand = cand.model_copy(
        update={
            "supporting_evidence": tuple(
                sorted((*cand.supporting_evidence, unavail_id, redacted_id), key=str)
            )
        }
    )
    augmented_gen = generation.model_copy(update={"candidates": (augmented_cand,)})
    built_direct = e._build_explanation_result_from_owned(
        ranking=ranking,
        generation=augmented_gen,
        assembly=assembly,
        expected=pins,
    )
    by_id = {item.evidence_id: item for item in built_direct.evidence_records}
    assert unavail_id in by_id
    assert by_id[unavail_id].observed_value is None
    assert by_id[unavail_id].unit is None
    assert by_id[unavail_id].missing_reason == MissingReason.UNAVAILABLE
    assert by_id[unavail_id].redacted is False
    assert redacted_id in by_id
    assert by_id[redacted_id].observed_value is None
    assert by_id[redacted_id].unit is None
    assert by_id[redacted_id].missing_reason == MissingReason.REDACTED
    assert by_id[redacted_id].redacted is True
    assert "Direct evidence 1;" in built_direct.hypotheses[0].explanation
    assert set(built_direct.hypotheses[0].evidence) == set(by_id)

    # X06: observed_value without unit rejects (never infers a unit).
    ranking0, generation0, assembly0, expected0 = _load_native_inputs(REFERENCES[0])
    bad_unit_ev = assembly0.context.evidence[0].model_copy(
        update={"unit": None, "missing_reason": None}
    )
    bad_ctx = assembly0.context.model_copy(update={"evidence": (bad_unit_ev,)})
    bad_asm = assembly0.model_copy(update={"context": bad_ctx})
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=ranking0,
            generation=generation0,
            assembly=bad_asm,
            expected=expected0,
        )
    assert caught.value.reason == "INVALID_CONTRACT"

    # X19: nonfinite float NaN in source evidence rejects.
    nan_ev = assembly0.context.evidence[0].model_copy(
        update={"observed_value": float("nan")}
    )
    nan_asm = assembly0.model_copy(
        update={"context": assembly0.context.model_copy(update={"evidence": (nan_ev,)})}
    )
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=ranking0,
            generation=generation0,
            assembly=nan_asm,
            expected=expected0,
        )
    assert caught.value.reason == "INVALID_CONTRACT"

    # X22: redacted item with observed_value or wrong missing_reason rejects.
    for update in (
        {"redacted": True, "observed_value": 1.0, "missing_reason": None},
        {
            "redacted": True,
            "observed_value": None,
            "unit": None,
            "missing_reason": MissingReason.UNAVAILABLE,
        },
    ):
        bad_red = assembly0.context.evidence[0].model_copy(update=update)
        bad_red_asm = assembly0.model_copy(
            update={
                "context": assembly0.context.model_copy(update={"evidence": (bad_red,)})
            }
        )
        with pytest.raises(e.RCAExplanationError) as caught:
            e.build_hypothesis_explanations(
                ranking=ranking0,
                generation=generation0,
                assembly=bad_red_asm,
                expected=expected0,
            )
        assert caught.value.reason == "INVALID_CONTRACT"


def test_e1_independent_pin_verification_x01_x15_x16_x17():
    ranking, generation, assembly, expected = _load_native_inputs(REFERENCES[0])

    # X01: source value tampered 95.0 -> 94.0 and rebuilt, original expected pins fixed.
    tampered_dict = copy.deepcopy(REFERENCES[0]["given"]["assembly"])
    tampered_dict["context"]["evidence"][0]["observed_value"] = 94.0
    t_ranking, t_generation, t_assembly, _ = _rebuild_from_assembly_dict(tampered_dict)
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=t_ranking,
            generation=t_generation,
            assembly=t_assembly,
            expected=expected,
        )
    assert caught.value.reason == "SOURCE_PIN_MISMATCH"
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF

    # X15: wrong tenant in expected pins.
    x15_pins = e.ExplanationSourcePins(
        input=expected.input.model_copy(
            update={
                "source": expected.input.source.model_copy(
                    update={"tenant_id": UUID("00000000-0000-0000-0000-00000001869f")}
                )
            }
        ),
        admitted_context_fingerprint=expected.admitted_context_fingerprint,
        context_fingerprint=expected.context_fingerprint,
        generation_fingerprint=expected.generation_fingerprint,
        ranking_fingerprint=expected.ranking_fingerprint,
    )
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=ranking,
            generation=generation,
            assembly=assembly,
            expected=x15_pins,
        )
    assert caught.value.reason == "SOURCE_PIN_MISMATCH"
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF

    # X16: wrong topology snapshot_fingerprint in expected pins.
    x16_pins = e.ExplanationSourcePins(
        input=expected.input.model_copy(
            update={
                "source": expected.input.source.model_copy(
                    update={
                        "topology": expected.input.source.topology.model_copy(
                            update={"snapshot_fingerprint": "f" * 64}
                        )
                    }
                )
            }
        ),
        admitted_context_fingerprint=expected.admitted_context_fingerprint,
        context_fingerprint=expected.context_fingerprint,
        generation_fingerprint=expected.generation_fingerprint,
        ranking_fingerprint=expected.ranking_fingerprint,
    )
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=ranking,
            generation=generation,
            assembly=assembly,
            expected=x16_pins,
        )
    assert caught.value.reason == "TOPOLOGY_PIN_MISMATCH"
    assert caught.value.failure.code == FailureCode.TOPOLOGY_MISMATCH

    # X17: wrong execution code_revision in expected pins.
    x17_pins = e.ExplanationSourcePins(
        input=expected.input.model_copy(
            update={
                "execution": expected.input.execution.model_copy(
                    update={"code_revision": "0" * 40}
                )
            }
        ),
        admitted_context_fingerprint=expected.admitted_context_fingerprint,
        context_fingerprint=expected.context_fingerprint,
        generation_fingerprint=expected.generation_fingerprint,
        ranking_fingerprint=expected.ranking_fingerprint,
    )
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=ranking,
            generation=generation,
            assembly=assembly,
            expected=x17_pins,
        )
    assert caught.value.reason == "EXECUTION_PIN_MISMATCH"
    assert caught.value.failure.code == FailureCode.EXECUTION_PIN_MISMATCH


def test_e1_forged_ranking_and_upstream_failure_adaptation_x03_b03(monkeypatch):
    ranking, generation, assembly, expected = _load_native_inputs(REFERENCES[0])

    # X03: forged scoring ledger with matching claimed ranking_fingerprint still rejects
    # because build_hypothesis_explanations invokes validate_ranking_binding.
    x03_row = next(x for x in ORACLES["adversarial_mutations"] if x["id"] == "X03")
    forged_scoring = copy.deepcopy(x03_row["forged_scoring"])
    forged_ledger = forged_scoring["candidate_ledgers"][0]
    forged_score = forged_ledger["components"]["score"]
    forged_conf = format(Decimal(forged_score) / Decimal("100"), ".4f")
    rk_data = copy.deepcopy(REFERENCES[0]["given"]["ranking"])
    rk_data["scoring_result"] = forged_scoring
    rk_data["ranked_candidates"][0]["score"] = forged_score
    rk_data["ranked_candidates"][0]["confidence"] = forged_conf
    rk_data.pop("decision_fingerprint", None)
    rk_data["decision_fingerprint"] = hashlib.sha256(canonical(rk_data)).hexdigest()
    forged_ranking = RankingDecision.model_validate_json(canonical(rk_data))
    forged_pins = e.ExplanationSourcePins(
        input=expected.input,
        admitted_context_fingerprint=expected.admitted_context_fingerprint,
        context_fingerprint=expected.context_fingerprint,
        generation_fingerprint=expected.generation_fingerprint,
        ranking_fingerprint=forged_ranking.decision_fingerprint,
    )
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=forged_ranking,
            generation=generation,
            assembly=assembly,
            expected=forged_pins,
        )
    assert caught.value.reason == "SOURCE_BINDING_FAILURE"
    assert caught.value.failure.code == FailureCode.INVALID_HANDOFF
    assert caught.value.failure.stage == "HANDOFF"
    assert caught.value.failure.recoverable is False

    # B03: typed upstream SCORING_FAILURE maps cleanly without leaking diagnostics.
    def raise_scoring_failure(*, result, generation, assembly):
        raise RCARankingError(
            "secret-internal-scoring-trace",
            failure=RCAFailure(
                stage="SCORING", code=FailureCode.SCORING_FAILURE, recoverable=False
            ),
        )

    monkeypatch.setattr(e, "validate_ranking_binding", raise_scoring_failure)
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=ranking,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    assert caught.value.reason == "UPSTREAM_FAILURE"
    assert caught.value.failure.code == FailureCode.SCORING_FAILURE
    assert caught.value.failure.stage == "HANDOFF"
    assert caught.value.failure.recoverable is False
    assert "secret-internal-scoring-trace" not in str(caught.value)

    # Upstream limit maps to RCAExplanationLimitError.
    def raise_limit(*, result, generation, assembly):
        raise RCARankingLimitError(
            "secret-limit-detail",
            failure=RCAFailure(
                stage="SCORING", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
            ),
        )

    monkeypatch.setattr(e, "validate_ranking_binding", raise_limit)
    with pytest.raises(e.RCAExplanationLimitError) as caught_limit:
        e.build_hypothesis_explanations(
            ranking=ranking,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    assert caught_limit.value.reason == "LIMIT_EXCEEDED"
    assert "secret-limit-detail" not in str(caught_limit.value)

    # Unexpected exception maps to INTERNAL_FAILURE with zero leaked text.
    def raise_unexpected(*, result, generation, assembly):
        raise RuntimeError("secret-db-password-leak")

    monkeypatch.setattr(e, "validate_ranking_binding", raise_unexpected)
    with pytest.raises(e.RCAExplanationError) as caught_internal:
        e.build_hypothesis_explanations(
            ranking=ranking,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    assert caught_internal.value.reason == "INTERNAL_FAILURE"
    assert caught_internal.value.failure.code == FailureCode.INVALID_HANDOFF
    assert "secret-db-password-leak" not in str(caught_internal.value)


def test_e1_unsafe_source_strings_and_invalid_native_inputs_reject():
    ranking, generation, assembly, expected = _load_native_inputs(REFERENCES[0])

    # X02: wrong native input type (dict instead of RankingDecision).
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=ranking.model_dump(mode="json"),  # type: ignore[arg-type]
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    assert caught.value.reason == "INVALID_CONTRACT"

    # X27: SUPERSEDED lifecycle status rejects before projection.
    superseded = ranking.model_copy(
        update={
            "status": AnalysisStatus.SUPERSEDED,
            "reason": DispositionReason.SUPERSEDED,
        }
    )
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=superseded,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    assert caught.value.reason == "INVALID_CONTRACT"

    # Extra truth key injected via unsafe model_copy rejects (X13).
    truth_leaked = expected.model_copy(update={"expected_root_cause": "synthetic"})
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=ranking,
            generation=generation,
            assembly=assembly,
            expected=truth_leaked,
        )
    assert caught.value.reason == "INVALID_CONTRACT"
    assert "synthetic" not in str(caught.value)

    # RED-02 secret token in projected source_record_id rejects with UNSAFE_PROJECTION
    # before source pins or ranking recomputation run.
    unsafe_dict = copy.deepcopy(REFERENCES[0]["given"]["assembly"])
    unsafe_dict["context"]["evidence"][0]["source_record_id"] = "sk-Abcdefgh12345678"
    ctx_base = {
        k: v for k, v in unsafe_dict["context"].items() if k != "context_fingerprint"
    }
    unsafe_dict["context"]["context_fingerprint"] = hashlib.sha256(
        canonical(ctx_base)
    ).hexdigest()
    u_assembly = RCAContextAssemblyResult.model_validate_json(canonical(unsafe_dict))
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=ranking,
            generation=generation,
            assembly=u_assembly,
            expected=expected,
        )
    assert caught.value.reason == "UNSAFE_PROJECTION"
    assert "sk-Abcdefgh12345678" not in str(caught.value)

    # RED-02 secret token in ranking.scoring_result.execution.policy_version rejects
    # at Step 2 (UNSAFE_PROJECTION) before Step 3 pins or Step 4 ranking binding.
    rk_unsafe = copy.deepcopy(REFERENCES[0]["given"]["ranking"])
    rk_unsafe["scoring_result"]["execution"]["policy_version"] = "sk-Abcdefgh12345678"
    sc_base = {
        k: v
        for k, v in rk_unsafe["scoring_result"].items()
        if k != "scoring_fingerprint"
    }
    rk_unsafe["scoring_result"]["scoring_fingerprint"] = hashlib.sha256(
        canonical(sc_base)
    ).hexdigest()
    rk_base = {k: v for k, v in rk_unsafe.items() if k != "decision_fingerprint"}
    rk_unsafe["decision_fingerprint"] = hashlib.sha256(canonical(rk_base)).hexdigest()
    unsafe_ranking = RankingDecision.model_validate_json(canonical(rk_unsafe))
    with pytest.raises(e.RCAExplanationError) as caught:
        e.build_hypothesis_explanations(
            ranking=unsafe_ranking,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    assert caught.value.reason == "UNSAFE_PROJECTION"
    assert "sk-Abcdefgh12345678" not in str(caught.value)

    # RED-01/RED-03/RED-05/RED-06 identifier-shaped unsafe values in source_record_id
    # reject through build_hypothesis_explanations with UNSAFE_PROJECTION.
    for unsafe_id in (
        "password",
        "https://evil.example/leak",
        "C:/Windows/System32",
        "0xdeadbeef",
    ):
        unsafe_dict = copy.deepcopy(REFERENCES[0]["given"]["assembly"])
        unsafe_dict["context"]["evidence"][0]["source_record_id"] = unsafe_id
        ctx_base = {
            k: v
            for k, v in unsafe_dict["context"].items()
            if k != "context_fingerprint"
        }
        unsafe_dict["context"]["context_fingerprint"] = hashlib.sha256(
            canonical(ctx_base)
        ).hexdigest()
        u_asm = RCAContextAssemblyResult.model_validate_json(canonical(unsafe_dict))
        with pytest.raises(e.RCAExplanationError) as caught:
            e.build_hypothesis_explanations(
                ranking=ranking,
                generation=generation,
                assembly=u_asm,
                expected=expected,
            )
        assert caught.value.reason == "UNSAFE_PROJECTION"
        assert unsafe_id not in str(caught.value)

    # RED-03 credential URI / RED-04 traceback reject in the safe-text guard.
    for unsafe_val in (
        "postgres://user:pass@host/db",
        "Traceback (most recent call last):",
    ):
        with pytest.raises(e.RCAExplanationError) as caught:
            e._require_safe_projected_string(unsafe_val)
        assert caught.value.reason == "UNSAFE_PROJECTION"
        assert unsafe_val not in str(caught.value)


def test_e1_field_limit_helpers_reject_without_dropping_b05_b06_b11():
    # B05: 256 allowed; 129 supporting + 128 contradictory = 257 -> LIMIT_EXCEEDED.
    ids_257 = tuple(UUID(int=i + 1) for i in range(257))
    assert (
        len(
            e._hypothesis_evidence_ids(
                supporting=ids_257[:128], contradictory=ids_257[128:256]
            )
        )
        == 256
    )
    with pytest.raises(e.RCAExplanationLimitError) as caught_b05:
        e._hypothesis_evidence_ids(
            supporting=ids_257[:129], contradictory=ids_257[129:257]
        )
    assert caught_b05.value.reason == "LIMIT_EXCEEDED"

    # B06: graph unavailable gives candidate alone; 512 allowed; 513 -> LIMIT_EXCEEDED.
    candidate_svc = UUID(int=1)
    members_512 = tuple(UUID(int=i + 2) for i in range(512))
    assert e._affected_service_ids(
        candidate_service_id=candidate_svc,
        covered_member_ids=(),
        graph_available=False,
    ) == (candidate_svc,)
    assert (
        len(
            e._affected_service_ids(
                candidate_service_id=candidate_svc,
                covered_member_ids=members_512[:511],
                graph_available=True,
            )
        )
        == 512
    )
    with pytest.raises(e.RCAExplanationLimitError) as caught_b06:
        e._affected_service_ids(
            candidate_service_id=candidate_svc,
            covered_member_ids=members_512,
            graph_available=True,
        )
    assert caught_b06.value.reason == "LIMIT_EXCEEDED"

    # B11: 128 valid simple paths retained; 129 -> LIMIT_EXCEEDED.
    paths_129 = tuple(
        RCAPath(
            nodes=(UUID(int=1000), UUID(int=2000 + i)),
            edge_types=(DependencyType.SYNC,),
            direction="DOWNSTREAM",
        )
        for i in range(129)
    )
    assert len(e._hypothesis_topology_paths(paths_129[:128])) == 128
    with pytest.raises(e.RCAExplanationLimitError) as caught_b11:
        e._hypothesis_topology_paths(paths_129)
    assert caught_b11.value.reason == "LIMIT_EXCEEDED"


def test_e1_configured_byte_ceiling_exact_and_one_byte_overflow_b02():
    # Measure exact serialized length L for a valid policy-capped R01 assembly.
    base = copy.deepcopy(REFERENCES[0]["given"]["assembly"])
    base["admitted"]["policy"]["limits"]["max_context_bytes"] = 8192
    base["admitted"]["policy"]["limits"]["max_analysis_bytes"] = 65536
    ranking, generation, assembly, pins = _rebuild_from_assembly_dict(base)
    full = e.build_hypothesis_explanations(
        ranking=ranking, generation=generation, assembly=assembly, expected=pins
    )
    exact_len = len(e.serialize_explanation_contract(full))
    assert exact_len >= 10000

    # Policy cap == exact_len succeeds without dropping anything.
    exact_cap_dict = copy.deepcopy(base)
    exact_cap_dict["admitted"]["policy"]["limits"]["max_analysis_bytes"] = exact_len
    rk_ok, gen_ok, asm_ok, pins_ok = _rebuild_from_assembly_dict(exact_cap_dict)
    built_ok = e.build_hypothesis_explanations(
        ranking=rk_ok, generation=gen_ok, assembly=asm_ok, expected=pins_ok
    )
    assert len(e.serialize_explanation_contract(built_ok)) == exact_len

    # Policy cap == exact_len - 1 raises LIMIT_EXCEEDED (never drops references).
    under_cap_dict = copy.deepcopy(base)
    under_cap_dict["admitted"]["policy"]["limits"]["max_analysis_bytes"] = exact_len - 1
    rk_over, gen_over, asm_over, pins_over = _rebuild_from_assembly_dict(under_cap_dict)
    with pytest.raises(e.RCAExplanationLimitError) as caught:
        e.build_hypothesis_explanations(
            ranking=rk_over,
            generation=gen_over,
            assembly=asm_over,
            expected=pins_over,
        )
    assert caught.value.reason == "LIMIT_EXCEEDED"
    assert caught.value.failure.code == FailureCode.LIMIT_EXCEEDED
    assert caught.value.failure.stage == "HANDOFF"
    assert caught.value.failure.recoverable is False


def test_e1_hostile_decimal_context_leaves_builder_bytes_and_caller_unchanged_b12():
    ranking, generation, assembly, expected = _load_native_inputs(REFERENCES[0])
    expected_bytes = canonical(REFERENCES[0]["expected"])
    with localcontext() as ctx:
        ctx.prec = 1
        ctx.rounding = ROUND_UP
        ctx.Emax = 0
        ctx.Emin = 0
        ctx.traps[Inexact] = True
        ctx.flags[Inexact] = True
        before = ctx.copy()
        built = e.build_hypothesis_explanations(
            ranking=ranking,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
        assert e.serialize_explanation_contract(built) == expected_bytes
        assert ctx.flags == before.flags and ctx.traps == before.traps
        assert (ctx.prec, ctx.rounding, ctx.Emax, ctx.Emin) == (
            before.prec,
            before.rounding,
            before.Emax,
            before.Emin,
        )


def test_e1_top_k_1_retains_full_ranking_and_unresolved_alternatives_m05():
    # R06 has 2 ranked candidates (AMBIGUOUS / TIE_OR_MARGIN). Lower top_k to 1.
    top1_dict = copy.deepcopy(REFERENCES[5]["given"]["assembly"])
    top1_dict["admitted"]["policy"]["limits"]["top_k"] = 1
    ranking, generation, assembly, pins = _rebuild_from_assembly_dict(top1_dict)
    assert len(ranking.ranked_candidates) >= 2
    assert len(ranking.displayed_candidate_ids) == 1

    built = e.build_hypothesis_explanations(
        ranking=ranking, generation=generation, assembly=assembly, expected=pins
    )
    assert len(built.hypotheses) == 1
    assert len(built.traces) == 1
    assert len(built.ranking.ranked_candidates) == len(ranking.ranked_candidates)
    assert built.ranking.runner_up == ranking.runner_up
    assert built.ranking.unresolved_candidate_ids == ranking.unresolved_candidate_ids
    assert built.abstention_explanation is not None
    assert (
        f"{len(ranking.ranked_candidates)} candidates retained and 1 displayed."
        in built.abstention_explanation
    )


def test_e1_truth_sidecar_is_excluded_from_builder_signature_and_output_m01():
    ranking, generation, assembly, expected = _load_native_inputs(REFERENCES[0])
    sidecar_a = {"expected_root_cause": "cpu_saturation", "seed": 1}
    sidecar_b = {"expected_root_cause": "memory_exhaustion", "seed": 999}
    assert sidecar_a != sidecar_b
    out_a = e.serialize_explanation_contract(
        e.build_hypothesis_explanations(
            ranking=ranking,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    )
    out_b = e.serialize_explanation_contract(
        e.build_hypothesis_explanations(
            ranking=ranking,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    )
    assert out_a == out_b
    assert set(
        e.build_hypothesis_explanations.__code__.co_varnames[
            : e.build_hypothesis_explanations.__code__.co_kwonlyargcount
        ]
    ) == {"ranking", "generation", "assembly", "expected"}


# ---------------------------------------------------------------------------
# H1: source-bound validation, complete projections, and adversarial gates
# ---------------------------------------------------------------------------


def _reconstruct_from_human_lines(lines: tuple[str, ...]) -> Any:
    """Reconstruct the complete typed JSON structure from sorted JSON-pointer lines."""
    root: dict[str, Any] = {}

    def _unescape(token: str) -> str:
        return token.replace("~1", "/").replace("~0", "~")

    def _set_path(container: Any, tokens: list[str], value: Any) -> Any:
        token = tokens[0]
        is_last = len(tokens) == 1
        if token.isdigit() and isinstance(container, list):
            idx = int(token)
            while len(container) <= idx:
                container.append(None)
            if is_last:
                container[idx] = value
            else:
                next_is_idx = tokens[1].isdigit()
                if container[idx] is None:
                    container[idx] = [] if next_is_idx else {}
                _set_path(container[idx], tokens[1:], value)
            return container
        assert isinstance(container, dict)
        if is_last:
            container[token] = value
        else:
            next_is_idx = tokens[1].isdigit()
            if token not in container:
                container[token] = [] if next_is_idx else {}
            _set_path(container[token], tokens[1:], value)
        return container

    for line in lines:
        pointer, sep, raw_value = line.partition(" = ")
        assert sep == " = "
        assert pointer.startswith("/")
        tokens = [_unescape(tok) for tok in pointer[1:].split("/")]
        leaf = json.loads(raw_value)
        _set_path(root, tokens, leaf)
    return root


def _load_h1_bundle(
    reference: dict[str, Any],
) -> tuple[
    e.ExplanationResult,
    e.HumanExplanationProjection,
    CandidateGenerationResult,
    RCAContextAssemblyResult,
    e.ExplanationSourcePins,
]:
    _, generation, assembly, expected = _load_native_inputs(reference)
    result = e.deserialize_explanation_contract(
        canonical(reference["expected"]), e.ExplanationResult
    )
    projection = e.deserialize_explanation_contract(
        canonical(reference["expected_human"]), e.HumanExplanationProjection
    )
    return result, projection, generation, assembly, expected


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda x: x["id"])
def test_h1_validate_project_and_reconstruct_all_retained_references(reference):
    result, expected_human, generation, assembly, expected = _load_h1_bundle(reference)
    result_before = e.serialize_explanation_contract(result)
    human_before = e.serialize_explanation_contract(expected_human)
    generation_before = canonical(generation.model_dump(mode="json"))
    assembly_before = canonical(assembly.model_dump(mode="json"))
    expected_before = e.serialize_explanation_contract(expected)

    validated = e.validate_hypothesis_explanations(
        result=result,
        generation=generation,
        assembly=assembly,
        expected=expected,
    )
    validated_raw = e.serialize_explanation_contract(validated)
    assert validated_raw == result_before
    assert (
        hashlib.sha256(validated_raw).hexdigest()
        == reference["expected_canonical_sha256"]
    )
    assert validated is not result
    assert validated.ranking is not result.ranking
    assert validated.pins is not expected

    projected = e.project_hypothesis_explanations(
        result=result,
        generation=generation,
        assembly=assembly,
        expected=expected,
    )
    projected_raw = e.serialize_explanation_contract(projected)
    assert projected_raw == human_before
    assert (
        hashlib.sha256(projected_raw).hexdigest()
        == reference["expected_human_canonical_sha256"]
    )
    assert projected.result_fingerprint == validated.result_fingerprint

    validated_human = e.validate_human_explanation_projection(
        projection=expected_human,
        result=result,
        generation=generation,
        assembly=assembly,
        expected=expected,
    )
    assert e.serialize_explanation_contract(validated_human) == human_before
    assert validated_human is not expected_human

    # Replay invariance (M04).
    replayed_human = e.project_hypothesis_explanations(
        result=result,
        generation=generation,
        assembly=assembly,
        expected=expected,
    )
    assert e.serialize_explanation_contract(replayed_human) == projected_raw
    assert replayed_human is not projected

    # Full machine/human agreement: reconstructing JSON from human lines recovers
    # every single field, all 13 hypothesis fields, alternatives, and missingness (M09).
    reconstructed = _reconstruct_from_human_lines(projected.lines)
    assert reconstructed == validated.model_dump(mode="json")
    for hyp_dict in reconstructed["hypotheses"]:
        assert set(hyp_dict) == set(RCAHypothesis.model_fields)
        assert len(hyp_dict) == 13

    # Caller-owned inputs remain completely unchanged (M02).
    assert e.serialize_explanation_contract(result) == result_before
    assert e.serialize_explanation_contract(expected_human) == human_before
    assert canonical(generation.model_dump(mode="json")) == generation_before
    assert canonical(assembly.model_dump(mode="json")) == assembly_before
    assert e.serialize_explanation_contract(expected) == expected_before


def test_h1_invokes_approved_ranking_binding_once_with_detached_copies(monkeypatch):
    result, human, generation, assembly, expected = _load_h1_bundle(REFERENCES[0])
    real = e.validate_ranking_binding
    calls: list[dict[str, Any]] = []

    def spy(*, result: RankingDecision, generation, assembly):
        calls.append(
            {
                "result_is_caller": result is result_arg.ranking,
                "generation_is_caller": generation is generation_arg,
                "assembly_is_caller": assembly is assembly_arg,
            }
        )
        return real(result=result, generation=generation, assembly=assembly)

    result_arg = result
    generation_arg = generation
    assembly_arg = assembly
    monkeypatch.setattr(e, "validate_ranking_binding", spy)

    e.validate_hypothesis_explanations(
        result=result, generation=generation, assembly=assembly, expected=expected
    )
    assert calls == [
        {
            "result_is_caller": False,
            "generation_is_caller": False,
            "assembly_is_caller": False,
        }
    ]

    calls.clear()
    e.project_hypothesis_explanations(
        result=result, generation=generation, assembly=assembly, expected=expected
    )
    assert calls == [
        {
            "result_is_caller": False,
            "generation_is_caller": False,
            "assembly_is_caller": False,
        }
    ]

    calls.clear()
    e.validate_human_explanation_projection(
        projection=human,
        result=result,
        generation=generation,
        assembly=assembly,
        expected=expected,
    )
    assert calls == [
        {
            "result_is_caller": False,
            "generation_is_caller": False,
            "assembly_is_caller": False,
        }
    ]


@pytest.mark.parametrize("row", ORACLES["field_mutations"], ids=lambda x: x["id"])
def test_h1_all_thirteen_field_mutations_reject_with_exact_reason_and_failure(row):
    valid_result, _, generation, assembly, expected = _load_h1_bundle(REFERENCES[0])
    expected_reason = row["expected"]["reason"]
    expected_failure = row["expected"]["failure"]
    field = row["field"]

    if expected_reason == "INVALID_CONTRACT":
        bad_value = row["mutant_result"]["hypotheses"][0][field]
        bad_hyp = valid_result.hypotheses[0].model_copy(update={field: bad_value})
        mutant = valid_result.model_copy(update={"hypotheses": (bad_hyp,)})
    else:
        mutant = e.deserialize_explanation_contract(
            canonical(row["mutant_result"]), e.ExplanationResult
        )

    for fn in (e.validate_hypothesis_explanations, e.project_hypothesis_explanations):
        with pytest.raises(e.RCAExplanationError) as caught:
            fn(
                result=mutant,
                generation=generation,
                assembly=assembly,
                expected=expected,
            )
        assert caught.value.reason == expected_reason
        assert caught.value.failure.model_dump(mode="json") == expected_failure


@pytest.mark.parametrize(
    "row",
    [row for row in ORACLES["adversarial_mutations"] if "mutant_result" in row],
    ids=lambda x: x["id"],
)
def test_h1_adversarial_mutant_results_reject_with_exact_reason(row):
    valid_result, _, generation, assembly, expected = _load_h1_bundle(REFERENCES[0])
    expected_reason = row["expected"]["reason"]
    expected_failure = row["expected"]["failure"]

    if expected_reason == "INVALID_CONTRACT":
        mutant = valid_result.model_copy(
            update={"template_version": row["mutant_result"]["template_version"]}
        )
    else:
        mutant = e.deserialize_explanation_contract(
            canonical(row["mutant_result"]), e.ExplanationResult
        )

    for fn in (e.validate_hypothesis_explanations, e.project_hypothesis_explanations):
        with pytest.raises(e.RCAExplanationError) as caught:
            fn(
                result=mutant,
                generation=generation,
                assembly=assembly,
                expected=expected,
            )
        assert caught.value.reason == expected_reason
        assert caught.value.failure.model_dump(mode="json") == expected_failure
        if "mutation" in row and isinstance(row["mutation"].get("value"), str):
            assert row["mutation"]["value"] not in str(caught.value)


def test_h1_coordinated_forged_scoring_ledger_x03_rejects_despite_matching_ranking_pin():
    _, generation, assembly, expected = _load_native_inputs(REFERENCES[0])
    x03_row = next(x for x in ORACLES["adversarial_mutations"] if x["id"] == "X03")
    forged_scoring = copy.deepcopy(x03_row["forged_scoring"])
    forged_ledger = forged_scoring["candidate_ledgers"][0]
    forged_score = forged_ledger["components"]["score"]
    forged_conf = format(Decimal(forged_score) / Decimal("100"), ".4f")

    rk_data = copy.deepcopy(REFERENCES[0]["given"]["ranking"])
    rk_data["scoring_result"] = forged_scoring
    rk_data["ranked_candidates"][0]["score"] = forged_score
    rk_data["ranked_candidates"][0]["confidence"] = forged_conf
    rk_data.pop("decision_fingerprint", None)
    rk_data["decision_fingerprint"] = hashlib.sha256(canonical(rk_data)).hexdigest()
    forged_ranking = RankingDecision.model_validate_json(canonical(rk_data))

    forged_pins = e.ExplanationSourcePins(
        input=expected.input,
        admitted_context_fingerprint=expected.admitted_context_fingerprint,
        context_fingerprint=expected.context_fingerprint,
        generation_fingerprint=expected.generation_fingerprint,
        ranking_fingerprint=forged_ranking.decision_fingerprint,
    )
    res_data = copy.deepcopy(REFERENCES[0]["expected"])
    res_data["pins"] = forged_pins.model_dump(mode="json")
    res_data["ranking"] = rk_data
    res_data["traces"][0]["score_ledger"] = forged_ledger
    res_data["hypotheses"][0]["confidence"] = forged_conf
    res_data["hypotheses"][0]["explanation"] = res_data["hypotheses"][0][
        "explanation"
    ].replace(
        "100.00/100; uncalibrated confidence 1.0000",
        f"{forged_score}/100; uncalibrated confidence {forged_conf}",
    )
    forged_result = e.deserialize_explanation_contract(
        seal(res_data), e.ExplanationResult
    )
    forged_human = e._project_human_from_owned(
        result=forged_result, result_limit=MAX_ANALYSIS_BYTES
    )

    with pytest.raises(e.RCAExplanationError) as caught_val:
        e.validate_hypothesis_explanations(
            result=forged_result,
            generation=generation,
            assembly=assembly,
            expected=forged_pins,
        )
    assert caught_val.value.reason == "SOURCE_BINDING_FAILURE"
    assert caught_val.value.failure.code == FailureCode.INVALID_HANDOFF
    assert caught_val.value.failure.stage == "HANDOFF"
    assert caught_val.value.failure.recoverable is False

    with pytest.raises(e.RCAExplanationError) as caught_proj:
        e.project_hypothesis_explanations(
            result=forged_result,
            generation=generation,
            assembly=assembly,
            expected=forged_pins,
        )
    assert caught_proj.value.reason == "SOURCE_BINDING_FAILURE"

    with pytest.raises(e.RCAExplanationError) as caught_human:
        e.validate_human_explanation_projection(
            projection=forged_human,
            result=forged_result,
            generation=generation,
            assembly=assembly,
            expected=forged_pins,
        )
    assert caught_human.value.reason == "SOURCE_BINDING_FAILURE"


def test_h1_coordinated_tampering_x01_x05_x10_x21_and_unit_trace_abstention():
    # X01: coordinated source tamper + full rebuild while caller holds original expected pins.
    _, _, _, _, orig_expected = _load_h1_bundle(REFERENCES[0])
    tampered_dict = copy.deepcopy(REFERENCES[0]["given"]["assembly"])
    tampered_dict["context"]["evidence"][0]["observed_value"] = 94.0
    t_rk, t_gen, t_asm, t_pins = _rebuild_from_assembly_dict(tampered_dict)
    t_result = e.build_hypothesis_explanations(
        ranking=t_rk, generation=t_gen, assembly=t_asm, expected=t_pins
    )
    with pytest.raises(e.RCAExplanationError) as caught_x01:
        e.validate_hypothesis_explanations(
            result=t_result,
            generation=t_gen,
            assembly=t_asm,
            expected=orig_expected,
        )
    assert caught_x01.value.reason == "SOURCE_PIN_MISMATCH"

    # X05: on R11 empty result, inserting a fabricated hypothesis or evidence record rejects.
    _, _, gen11, asm11, exp11 = _load_h1_bundle(REFERENCES[10])
    fake_hyp = copy.deepcopy(REFERENCES[0]["expected"]["hypotheses"][0])
    fake_hyp["candidate_id"] = "00000000-0000-0000-0000-00000001869f"
    r11_with_hyp = copy.deepcopy(REFERENCES[10]["expected"])
    r11_with_hyp["hypotheses"] = [fake_hyp]
    mutant_r11_hyp = e.deserialize_explanation_contract(
        seal(r11_with_hyp), e.ExplanationResult
    )
    with pytest.raises(e.RCAExplanationError) as caught_x05a:
        e.validate_hypothesis_explanations(
            result=mutant_r11_hyp,
            generation=gen11,
            assembly=asm11,
            expected=exp11,
        )
    assert caught_x05a.value.reason == "REFERENCE_MISMATCH"

    fake_ev = copy.deepcopy(REFERENCES[0]["expected"]["evidence_records"][0])
    fake_ev["evidence_id"] = "00000000-0000-0000-0000-00000001869f"
    r11_with_ev = copy.deepcopy(REFERENCES[10]["expected"])
    r11_with_ev["evidence_records"] = [fake_ev]
    mutant_r11_ev = e.deserialize_explanation_contract(
        seal(r11_with_ev), e.ExplanationResult
    )
    with pytest.raises(e.RCAExplanationError) as caught_x05b:
        e.validate_hypothesis_explanations(
            result=mutant_r11_ev,
            generation=gen11,
            assembly=asm11,
            expected=exp11,
        )
    assert caught_x05b.value.reason == "REFERENCE_MISMATCH"

    # X10: coordinated tamper of root_cause AND explanation consistently, then resealed.
    _, _, gen0, asm0, exp0 = _load_h1_bundle(REFERENCES[0])
    x10_data = copy.deepcopy(REFERENCES[0]["expected"])
    x10_data["hypotheses"][0]["root_cause"] = (
        "Hypothesis: memory exhaustion at service "
        "638d6717-217a-5a32-afbc-58fa5fb0a725."
    )
    x10_data["hypotheses"][0]["explanation"] = (
        "Heuristic support 100.00/100; uncalibrated confidence 1.0000. "
        "Direct evidence 1; counterevidence 0; dependency paths 1. "
        "Potential service scope 2; causality unproven. "
        "Status COMPLETE; reason NONE. "
        "Signal attribution unavailable; memory exhaustion noted."
    )
    mutant_x10 = e.deserialize_explanation_contract(seal(x10_data), e.ExplanationResult)
    with pytest.raises(e.RCAExplanationError) as caught_x10:
        e.validate_hypothesis_explanations(
            result=mutant_x10, generation=gen0, assembly=asm0, expected=exp0
        )
    assert caught_x10.value.reason == "CLAIM_MISMATCH"

    # X21: topology_path edge_type substitution sync -> async, resealed.
    x21_data = copy.deepcopy(REFERENCES[0]["expected"])
    assert x21_data["hypotheses"][0]["topology_path"][0]["edge_types"] == ["sync"]
    x21_data["hypotheses"][0]["topology_path"][0]["edge_types"] = ["async"]
    mutant_x21 = e.deserialize_explanation_contract(seal(x21_data), e.ExplanationResult)
    with pytest.raises(e.RCAExplanationError) as caught_x21:
        e.validate_hypothesis_explanations(
            result=mutant_x21, generation=gen0, assembly=asm0, expected=exp0
        )
    assert caught_x21.value.reason == "REFERENCE_MISMATCH"

    # Evidence unit substitution ("percent" -> "count") rejects with REFERENCE_MISMATCH.
    unit_data = copy.deepcopy(REFERENCES[0]["expected"])
    assert unit_data["evidence_records"][0]["unit"] == "percent"
    unit_data["evidence_records"][0]["unit"] = "count"
    mutant_unit = e.deserialize_explanation_contract(
        seal(unit_data), e.ExplanationResult
    )
    with pytest.raises(e.RCAExplanationError) as caught_unit:
        e.validate_hypothesis_explanations(
            result=mutant_unit, generation=gen0, assembly=asm0, expected=exp0
        )
    assert caught_unit.value.reason == "REFERENCE_MISMATCH"

    # Trace score_ledger tamper while ranking stays intact rejects with REFERENCE_MISMATCH.
    x03_row = next(x for x in ORACLES["adversarial_mutations"] if x["id"] == "X03")
    trace_data = copy.deepcopy(REFERENCES[0]["expected"])
    trace_data["traces"][0]["score_ledger"] = copy.deepcopy(
        x03_row["forged_scoring"]["candidate_ledgers"][0]
    )
    mutant_trace = e.deserialize_explanation_contract(
        seal(trace_data), e.ExplanationResult
    )
    with pytest.raises(e.RCAExplanationError) as caught_trace:
        e.validate_hypothesis_explanations(
            result=mutant_trace, generation=gen0, assembly=asm0, expected=exp0
        )
    assert caught_trace.value.reason == "REFERENCE_MISMATCH"

    # Abstention prose mutation on R11 rejects with CLAIM_MISMATCH.
    abs_data = copy.deepcopy(REFERENCES[10]["expected"])
    abs_data["abstention_explanation"] = (
        "No accepted cause: NO_CANDIDATES. Status INSUFFICIENT_CONTEXT; "
        "1 candidates retained and 0 displayed. Heuristic confidence is not proof. "
        "Signal attribution unavailable; see retained limitations."
    )
    mutant_abs = e.deserialize_explanation_contract(seal(abs_data), e.ExplanationResult)
    with pytest.raises(e.RCAExplanationError) as caught_abs:
        e.validate_hypothesis_explanations(
            result=mutant_abs, generation=gen11, assembly=asm11, expected=exp11
        )
    assert caught_abs.value.reason == "CLAIM_MISMATCH"


def test_h1_human_projection_mutations_x11_x23_x24_and_ordering():
    result, human, generation, assembly, expected = _load_h1_bundle(REFERENCES[0])

    for oracle_id in ("X11", "X23", "X24"):
        row = next(x for x in ORACLES["adversarial_mutations"] if x["id"] == oracle_id)
        mutant_proj = e.deserialize_explanation_contract(
            canonical(row["mutant_projection"]), e.HumanExplanationProjection
        )
        with pytest.raises(e.RCAExplanationError) as caught:
            e.validate_human_explanation_projection(
                projection=mutant_proj,
                result=result,
                generation=generation,
                assembly=assembly,
                expected=expected,
            )
        assert caught.value.reason == row["expected"]["reason"]
        assert (
            caught.value.failure.model_dump(mode="json") == row["expected"]["failure"]
        )

    # Swapping line order rejects with CLAIM_MISMATCH.
    swapped_lines = (human.lines[1], human.lines[0], *human.lines[2:])
    swapped_proj = e.HumanExplanationProjection(
        schema_version="rca-explanation-human/1.0",
        result_fingerprint=human.result_fingerprint,
        lines=swapped_lines,
    )
    with pytest.raises(e.RCAExplanationError) as caught_order:
        e.validate_human_explanation_projection(
            projection=swapped_proj,
            result=result,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    assert caught_order.value.reason == "CLAIM_MISMATCH"

    # Altered result_fingerprint on projection rejects with CLAIM_MISMATCH.
    wrong_fp_proj = e.HumanExplanationProjection(
        schema_version="rca-explanation-human/1.0",
        result_fingerprint="0" * 64,
        lines=human.lines,
    )
    with pytest.raises(e.RCAExplanationError) as caught_fp:
        e.validate_human_explanation_projection(
            projection=wrong_fp_proj,
            result=result,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    assert caught_fp.value.reason == "CLAIM_MISMATCH"

    # Subclass, dict, extra field, and exception object on projection reject INVALID_CONTRACT.
    class OtherHuman(e.HumanExplanationProjection):
        pass

    subclass_proj = OtherHuman.model_validate_json(
        e.serialize_explanation_contract(human)
    )
    extra_proj = human.model_copy(update={"remediation_advice": "restart"})
    exc_proj = human.model_copy(update={"lines": (RuntimeError("secret-human-error"),)})
    for bad_proj in (
        human.model_dump(mode="json"),
        None,
        subclass_proj,
        extra_proj,
        exc_proj,
    ):
        with pytest.raises(e.RCAExplanationError) as caught_bad:
            e.validate_human_explanation_projection(
                projection=bad_proj,  # type: ignore[arg-type]
                result=result,
                generation=generation,
                assembly=assembly,
                expected=expected,
            )
        assert caught_bad.value.reason == "INVALID_CONTRACT"
        assert "secret-human-error" not in str(caught_bad.value)


def test_h1_unsafe_native_contracts_and_validation_precedence_x02_x12_x13_x14_x15_x16_x17():
    result, human, generation, assembly, expected = _load_h1_bundle(REFERENCES[0])

    # X02: dict or subclass instead of exact native ExplanationResult.
    class OtherResult(e.ExplanationResult):
        pass

    subclass_result = OtherResult.model_validate_json(
        e.serialize_explanation_contract(result)
    )
    for bad_result in (result.model_dump(mode="json"), None, subclass_result):
        with pytest.raises(e.RCAExplanationError) as caught:
            e.validate_hypothesis_explanations(
                result=bad_result,  # type: ignore[arg-type]
                generation=generation,
                assembly=assembly,
                expected=expected,
            )
        assert caught.value.reason == "INVALID_CONTRACT"

    # X12: RuntimeError injected via unsafe model_copy never stringifies or leaks.
    exc_hyp = result.hypotheses[0].model_copy(
        update={"explanation": RuntimeError("secret-runtime-exception-msg")}
    )
    exc_result = result.model_copy(update={"hypotheses": (exc_hyp,)})
    with pytest.raises(e.RCAExplanationError) as caught_x12:
        e.validate_hypothesis_explanations(
            result=exc_result,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    assert caught_x12.value.reason == "INVALID_CONTRACT"
    assert "secret-runtime-exception-msg" not in str(caught_x12.value)

    # X13 & X14: truth leakage / unknown fields via unsafe model_copy.
    for extra_key in ("expected_root_cause", "injected_fault", "remediation_advice"):
        extra_res = result.model_copy(update={extra_key: "synthetic"})
        with pytest.raises(e.RCAExplanationError) as caught_extra:
            e.validate_hypothesis_explanations(
                result=extra_res,
                generation=generation,
                assembly=assembly,
                expected=expected,
            )
        assert caught_extra.value.reason == "INVALID_CONTRACT"
        assert "synthetic" not in str(caught_extra.value)

    extra_hyp = result.hypotheses[0].model_copy(
        update={"remediation_advice": "restart"}
    )
    with pytest.raises(e.RCAExplanationError) as caught_extra_h:
        e.validate_hypothesis_explanations(
            result=result.model_copy(update={"hypotheses": (extra_hyp,)}),
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    assert caught_extra_h.value.reason == "INVALID_CONTRACT"

    # X15 / X16 / X17: pin mismatches via expected AND via tampered result.pins.
    x15_pins = e.ExplanationSourcePins(
        input=expected.input.model_copy(
            update={
                "source": expected.input.source.model_copy(
                    update={"tenant_id": UUID("00000000-0000-0000-0000-00000001869f")}
                )
            }
        ),
        admitted_context_fingerprint=expected.admitted_context_fingerprint,
        context_fingerprint=expected.context_fingerprint,
        generation_fingerprint=expected.generation_fingerprint,
        ranking_fingerprint=expected.ranking_fingerprint,
    )
    x16_pins = e.ExplanationSourcePins(
        input=expected.input.model_copy(
            update={
                "source": expected.input.source.model_copy(
                    update={
                        "topology": expected.input.source.topology.model_copy(
                            update={"snapshot_fingerprint": "f" * 64}
                        )
                    }
                )
            }
        ),
        admitted_context_fingerprint=expected.admitted_context_fingerprint,
        context_fingerprint=expected.context_fingerprint,
        generation_fingerprint=expected.generation_fingerprint,
        ranking_fingerprint=expected.ranking_fingerprint,
    )
    x17_pins = e.ExplanationSourcePins(
        input=expected.input.model_copy(
            update={
                "execution": expected.input.execution.model_copy(
                    update={"code_revision": "0" * 40}
                )
            }
        ),
        admitted_context_fingerprint=expected.admitted_context_fingerprint,
        context_fingerprint=expected.context_fingerprint,
        generation_fingerprint=expected.generation_fingerprint,
        ranking_fingerprint=expected.ranking_fingerprint,
    )
    for bad_pins, exp_reason, exp_code in (
        (x15_pins, "SOURCE_PIN_MISMATCH", FailureCode.INVALID_HANDOFF),
        (x16_pins, "TOPOLOGY_PIN_MISMATCH", FailureCode.TOPOLOGY_MISMATCH),
        (x17_pins, "EXECUTION_PIN_MISMATCH", FailureCode.EXECUTION_PIN_MISMATCH),
    ):
        # Mismatch on caller expected pins.
        with pytest.raises(e.RCAExplanationError) as caught_exp:
            e.validate_hypothesis_explanations(
                result=result,
                generation=generation,
                assembly=assembly,
                expected=bad_pins,
            )
        assert caught_exp.value.reason == exp_reason
        assert caught_exp.value.failure.code == exp_code

        # Mismatch on resealed result.pins while caller expected pins remain valid.
        res_data = copy.deepcopy(REFERENCES[0]["expected"])
        res_data["pins"] = bad_pins.model_dump(mode="json")
        tampered_res_pins = e.deserialize_explanation_contract(
            seal(res_data), e.ExplanationResult
        )
        with pytest.raises(e.RCAExplanationError) as caught_rp:
            e.validate_hypothesis_explanations(
                result=tampered_res_pins,
                generation=generation,
                assembly=assembly,
                expected=expected,
            )
        assert caught_rp.value.reason == exp_reason
        assert caught_rp.value.failure.code == exp_code

    # Fixed precedence check 1: UNSAFE_PROJECTION precedes pin mismatch.
    x07_row = next(x for x in ORACLES["adversarial_mutations"] if x["id"] == "X07")
    x07_res = e.deserialize_explanation_contract(
        canonical(x07_row["mutant_result"]), e.ExplanationResult
    )
    with pytest.raises(e.RCAExplanationError) as caught_p1:
        e.validate_hypothesis_explanations(
            result=x07_res,
            generation=generation,
            assembly=assembly,
            expected=x15_pins,
        )
    assert caught_p1.value.reason == "UNSAFE_PROJECTION"

    # Fixed precedence check 2: SOURCE_PIN_MISMATCH precedes REFERENCE_MISMATCH.
    x04_row = next(x for x in ORACLES["adversarial_mutations"] if x["id"] == "X04")
    x04_res = e.deserialize_explanation_contract(
        canonical(x04_row["mutant_result"]), e.ExplanationResult
    )
    with pytest.raises(e.RCAExplanationError) as caught_p2:
        e.validate_hypothesis_explanations(
            result=x04_res,
            generation=generation,
            assembly=assembly,
            expected=x15_pins,
        )
    assert caught_p2.value.reason == "SOURCE_PIN_MISMATCH"

    # Fixed precedence check 3: REFERENCE_MISMATCH precedes CLAIM_MISMATCH.
    both_data = copy.deepcopy(REFERENCES[0]["expected"])
    both_data["hypotheses"][0]["evidence"] = ["00000000-0000-0000-0000-00000001869f"]
    both_data["hypotheses"][0]["explanation"] = "Restart the database now."
    both_res = e.deserialize_explanation_contract(seal(both_data), e.ExplanationResult)
    with pytest.raises(e.RCAExplanationError) as caught_p3:
        e.validate_hypothesis_explanations(
            result=both_res,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    assert caught_p3.value.reason == "REFERENCE_MISMATCH"

    # Human validation also respects upstream failure on tampered result before human check.
    with pytest.raises(e.RCAExplanationError) as caught_p4:
        e.validate_human_explanation_projection(
            projection=human,
            result=both_res,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
    assert caught_p4.value.reason == "REFERENCE_MISMATCH"


def test_h1_machine_and_human_agree_on_missingness_abstention_and_top_k_alternatives():
    # 1. Missingness (UNAVAILABLE + REDACTED): exact null/unit/flag agreement in human lines.
    r_data = copy.deepcopy(REFERENCES[0]["given"]["assembly"])
    base_ev = copy.deepcopy(r_data["context"]["evidence"][0])
    unavail_id = UUID("00000000-0000-5000-8000-00000000b091")
    redacted_id = UUID("00000000-0000-5000-8000-00000000b092")
    unavail_ev = copy.deepcopy(base_ev)
    unavail_ev.update(
        {
            "evidence_id": str(unavail_id),
            "source_record_id": "vm-unavail-001",
            "observed_value": None,
            "unit": None,
            "missing_reason": "UNAVAILABLE",
            "redacted": False,
        }
    )
    redacted_ev = copy.deepcopy(base_ev)
    redacted_ev.update(
        {
            "evidence_id": str(redacted_id),
            "source": "LOG",
            "provider": "opensearch_logs",
            "source_record_id": "log-redacted-001",
            "category": "log.unclassified",
            "observed_value": None,
            "unit": None,
            "missing_reason": "REDACTED",
            "redacted": True,
        }
    )
    r_data["context"]["evidence"].extend([unavail_ev, redacted_ev])
    r_data["context"]["evidence"].sort(key=lambda item: item["evidence_id"])
    for diag in r_data["diagnostics"]:
        if diag["provider"] == "victoriametrics":
            diag["raw_rows"] += 1
            diag["retained_rows"] += 1
        elif diag["provider"] == "opensearch_logs":
            diag["raw_rows"] = max(diag["raw_rows"], 1)
            diag["retained_rows"] = max(diag["retained_rows"], 1)
            diag["requests_charged"] = max(diag["requests_charged"], 1)
            diag["requests_dispatched"] = max(diag["requests_dispatched"], 1)
            diag["response_bytes"] = max(diag["response_bytes"], 128)
    r_data["total_requests_charged"] = sum(
        d["requests_charged"] for d in r_data["diagnostics"]
    )
    r_data["total_response_bytes"] = sum(
        d["response_bytes"] for d in r_data["diagnostics"]
    )
    rk, gen, asm, pins = _rebuild_from_assembly_dict(r_data)
    built = e.build_hypothesis_explanations(
        ranking=rk, generation=gen, assembly=asm, expected=pins
    )
    validated = e.validate_hypothesis_explanations(
        result=built, generation=gen, assembly=asm, expected=pins
    )
    projected = e.project_hypothesis_explanations(
        result=validated, generation=gen, assembly=asm, expected=pins
    )
    assert (
        e.validate_human_explanation_projection(
            projection=projected,
            result=validated,
            generation=gen,
            assembly=asm,
            expected=pins,
        )
        == projected
    )
    reconstructed = _reconstruct_from_human_lines(projected.lines)
    assert reconstructed == validated.model_dump(mode="json")

    # Post-authentication direct projection with UNAVAILABLE + REDACTED in evidence_records:
    cand = gen.candidates[0]
    aug_cand = cand.model_copy(
        update={
            "supporting_evidence": tuple(
                sorted((*cand.supporting_evidence, unavail_id, redacted_id), key=str)
            )
        }
    )
    aug_gen = gen.model_copy(update={"candidates": (aug_cand,)})
    built_missing = e._build_explanation_result_from_owned(
        ranking=rk, generation=aug_gen, assembly=asm, expected=pins
    )
    human_missing = e._project_human_from_owned(
        result=built_missing, result_limit=MAX_ANALYSIS_BYTES
    )
    assert any(line.endswith("/observed_value = null") for line in human_missing.lines)
    assert any(line.endswith("/unit = null") for line in human_missing.lines)
    assert any(
        line.endswith('/missing_reason = "UNAVAILABLE"') for line in human_missing.lines
    )
    assert any(
        line.endswith('/missing_reason = "REDACTED"') for line in human_missing.lines
    )
    assert any(line.endswith("/redacted = true") for line in human_missing.lines)
    assert _reconstruct_from_human_lines(
        human_missing.lines
    ) == built_missing.model_dump(mode="json")

    # 2. M05: AMBIGUOUS with top_k=1 preserves full ranking, runner-up, and unresolved alternatives.
    top1_dict = copy.deepcopy(REFERENCES[5]["given"]["assembly"])
    top1_dict["admitted"]["policy"]["limits"]["top_k"] = 1
    rk_t1, gen_t1, asm_t1, pins_t1 = _rebuild_from_assembly_dict(top1_dict)
    built_t1 = e.build_hypothesis_explanations(
        ranking=rk_t1, generation=gen_t1, assembly=asm_t1, expected=pins_t1
    )
    val_t1 = e.validate_hypothesis_explanations(
        result=built_t1, generation=gen_t1, assembly=asm_t1, expected=pins_t1
    )
    hum_t1 = e.project_hypothesis_explanations(
        result=val_t1, generation=gen_t1, assembly=asm_t1, expected=pins_t1
    )
    rec_t1 = _reconstruct_from_human_lines(hum_t1.lines)
    assert len(rec_t1["hypotheses"]) == 1
    assert len(rec_t1["ranking"]["ranked_candidates"]) == len(rk_t1.ranked_candidates)
    assert rec_t1["ranking"]["accepted_candidate_id"] is None
    assert rec_t1["ranking"]["runner_up"] == rk_t1.runner_up.model_dump(mode="json")
    assert rec_t1["abstention_explanation"] == val_t1.abstention_explanation
    assert rec_t1 == val_t1.model_dump(mode="json")

    # 3. M07: dropping required provider turns COMPLETE into INSUFFICIENT_CONTEXT abstention.
    m07_dict = copy.deepcopy(REFERENCES[0]["given"]["assembly"])
    for cov in m07_dict["context"]["providers"]:
        if cov["provider"] == "opensearch_logs":
            cov["available"] = False
            cov["reason"] = "UNAVAILABLE"
            cov["truncated"] = False
    for diag in m07_dict["diagnostics"]:
        if diag["provider"] == "opensearch_logs":
            diag["requests_charged"] = 0
            diag["requests_dispatched"] = 0
            diag["raw_rows"] = 0
            diag["retained_rows"] = 0
            diag["response_bytes"] = 0
            diag["dropped_evidence_items"] = 0
            diag["watermark_at"] = None
            diag["watermark_status"] = "NOT_REPORTED"
            diag["staleness_reason"] = None
    m07_dict["total_requests_charged"] = sum(
        d["requests_charged"] for d in m07_dict["diagnostics"]
    )
    m07_dict["total_response_bytes"] = sum(
        d["response_bytes"] for d in m07_dict["diagnostics"]
    )
    rk_m7, gen_m7, asm_m7, pins_m7 = _rebuild_from_assembly_dict(m07_dict)
    assert rk_m7.status == AnalysisStatus.INSUFFICIENT_CONTEXT
    assert rk_m7.accepted_candidate_id is None
    built_m7 = e.build_hypothesis_explanations(
        ranking=rk_m7, generation=gen_m7, assembly=asm_m7, expected=pins_m7
    )
    val_m7 = e.validate_hypothesis_explanations(
        result=built_m7, generation=gen_m7, assembly=asm_m7, expected=pins_m7
    )
    hum_m7 = e.project_hypothesis_explanations(
        result=val_m7, generation=gen_m7, assembly=asm_m7, expected=pins_m7
    )
    assert (
        e.validate_human_explanation_projection(
            projection=hum_m7,
            result=val_m7,
            generation=gen_m7,
            assembly=asm_m7,
            expected=pins_m7,
        )
        == hum_m7
    )
    rec_m7 = _reconstruct_from_human_lines(hum_m7.lines)
    assert rec_m7["ranking"]["accepted_candidate_id"] is None
    assert rec_m7["abstention_explanation"] == val_m7.abstention_explanation
    assert rec_m7 == val_m7.model_dump(mode="json")


def test_h1_policy_byte_ceiling_and_human_projection_limits():
    # Measure exact human projection byte length for a policy-capped R01 assembly.
    base = copy.deepcopy(REFERENCES[0]["given"]["assembly"])
    base["admitted"]["policy"]["limits"]["max_context_bytes"] = 8192
    base["admitted"]["policy"]["limits"]["max_analysis_bytes"] = 65536
    rk, gen, asm, pins = _rebuild_from_assembly_dict(base)
    full_res = e.build_hypothesis_explanations(
        ranking=rk, generation=gen, assembly=asm, expected=pins
    )
    full_human = e.project_hypothesis_explanations(
        result=full_res, generation=gen, assembly=asm, expected=pins
    )
    human_len = len(e.serialize_explanation_contract(full_human))
    res_len = len(e.serialize_explanation_contract(full_res))
    assert human_len > res_len

    # Policy cap == human_len succeeds for validation and human projection.
    exact_cap = copy.deepcopy(base)
    exact_cap["admitted"]["policy"]["limits"]["max_analysis_bytes"] = human_len
    rk_ok, gen_ok, asm_ok, pins_ok = _rebuild_from_assembly_dict(exact_cap)
    res_ok = e.build_hypothesis_explanations(
        ranking=rk_ok, generation=gen_ok, assembly=asm_ok, expected=pins_ok
    )
    hum_ok = e.project_hypothesis_explanations(
        result=res_ok, generation=gen_ok, assembly=asm_ok, expected=pins_ok
    )
    assert len(e.serialize_explanation_contract(hum_ok)) == human_len
    assert (
        e.validate_human_explanation_projection(
            projection=hum_ok,
            result=res_ok,
            generation=gen_ok,
            assembly=asm_ok,
            expected=pins_ok,
        )
        == hum_ok
    )

    # Policy cap == human_len - 1 still allows machine result (since human_len > res_len),
    # but project_hypothesis_explanations rejects with LIMIT_EXCEEDED without dropping lines.
    under_human_cap = copy.deepcopy(base)
    under_human_cap["admitted"]["policy"]["limits"]["max_analysis_bytes"] = (
        human_len - 1
    )
    rk_u, gen_u, asm_u, pins_u = _rebuild_from_assembly_dict(under_human_cap)
    res_u = e.build_hypothesis_explanations(
        ranking=rk_u, generation=gen_u, assembly=asm_u, expected=pins_u
    )
    assert (
        e.validate_hypothesis_explanations(
            result=res_u, generation=gen_u, assembly=asm_u, expected=pins_u
        )
        == res_u
    )
    with pytest.raises(e.RCAExplanationLimitError) as caught_h_lim:
        e.project_hypothesis_explanations(
            result=res_u, generation=gen_u, assembly=asm_u, expected=pins_u
        )
    assert caught_h_lim.value.reason == "LIMIT_EXCEEDED"
    assert caught_h_lim.value.failure.code == FailureCode.LIMIT_EXCEEDED
    assert caught_h_lim.value.failure.stage == "HANDOFF"
    assert caught_h_lim.value.failure.recoverable is False

    # Passing a human projection 1 byte over policy max_analysis_bytes rejects LIMIT_EXCEEDED.
    with pytest.raises(e.RCAExplanationLimitError) as caught_vh_lim:
        e.validate_human_explanation_projection(
            projection=hum_ok,
            result=res_u,
            generation=gen_u,
            assembly=asm_u,
            expected=pins_u,
        )
    assert caught_vh_lim.value.reason == "LIMIT_EXCEEDED"
    assert caught_vh_lim.value.failure.code == FailureCode.LIMIT_EXCEEDED
    assert caught_vh_lim.value.failure.stage == "HANDOFF"
    assert caught_vh_lim.value.failure.recoverable is False

    # Passing an ExplanationResult 1 byte over policy max_analysis_bytes rejects LIMIT_EXCEEDED.
    under_res_cap = copy.deepcopy(base)
    under_res_cap["admitted"]["policy"]["limits"]["max_analysis_bytes"] = res_len - 1
    _, gen_r, asm_r, pins_r = _rebuild_from_assembly_dict(under_res_cap)
    with pytest.raises(e.RCAExplanationLimitError) as caught_vr_lim:
        e.validate_hypothesis_explanations(
            result=full_res,
            generation=gen_r,
            assembly=asm_r,
            expected=pins_r,
        )
    assert caught_vr_lim.value.reason == "LIMIT_EXCEEDED"
    assert caught_vr_lim.value.failure.code == FailureCode.LIMIT_EXCEEDED
    assert caught_vr_lim.value.failure.stage == "HANDOFF"
    assert caught_vr_lim.value.failure.recoverable is False

    # Helper checks: pointer escaping (~ -> ~0, / -> ~1), empty dict/list, UTF-8 leaves, and caps.
    escaped_out: list[str] = []
    e._flatten_human_leaves({"a/b": {"c~d": {}, "empty_list": []}}, "", escaped_out)
    assert escaped_out == ["/a~1b/c~0d = {}", "/a~1b/empty_list = []"]

    # Multi-byte UTF-8 leaf within 1024 characters (>1024 UTF-8 bytes) projects and validates cleanly.
    utf8_value = "é" * 512
    utf8_out: list[str] = []
    e._flatten_human_leaves({"x": utf8_value}, "", utf8_out)
    assert len(utf8_out) == 1
    assert len(utf8_out[0]) <= e.MAX_HUMAN_LINE_CHARS
    assert len(utf8_out[0].encode("utf-8")) > e.MAX_HUMAN_LINE_CHARS
    utf8_proj = e.HumanExplanationProjection(
        schema_version="rca-explanation-human/1.0",
        result_fingerprint=full_res.result_fingerprint,
        lines=tuple(utf8_out),
    )
    assert _reconstruct_from_human_lines(utf8_proj.lines) == {"x": utf8_value}

    with pytest.raises(e.RCAExplanationLimitError):
        e._flatten_human_leaves({"x": "é" * 1020}, "", [], line_limit=1024)
    with pytest.raises(e.RCAExplanationLimitError):
        e._flatten_human_leaves({"x": "q" * 1020}, "", [], line_limit=1024)
    with pytest.raises(e.RCAExplanationLimitError):
        e._flatten_human_leaves({"a": 1, "b": 2}, "", [], max_lines=1)


def test_h1_hostile_decimal_context_and_upstream_error_adaptation_b03_b12(monkeypatch):
    result, human, generation, assembly, expected = _load_h1_bundle(REFERENCES[0])
    expected_result_bytes = canonical(REFERENCES[0]["expected"])
    expected_human_bytes = canonical(REFERENCES[0]["expected_human"])

    # B12: hostile Decimal context leaves all H1 outputs and caller Decimal state invariant.
    with localcontext() as ctx:
        ctx.prec = 1
        ctx.rounding = ROUND_UP
        ctx.Emax = 0
        ctx.Emin = 0
        ctx.traps[Inexact] = True
        ctx.flags[Inexact] = True
        before = ctx.copy()

        val = e.validate_hypothesis_explanations(
            result=result, generation=generation, assembly=assembly, expected=expected
        )
        proj = e.project_hypothesis_explanations(
            result=result, generation=generation, assembly=assembly, expected=expected
        )
        val_h = e.validate_human_explanation_projection(
            projection=human,
            result=result,
            generation=generation,
            assembly=assembly,
            expected=expected,
        )
        assert e.serialize_explanation_contract(val) == expected_result_bytes
        assert e.serialize_explanation_contract(proj) == expected_human_bytes
        assert e.serialize_explanation_contract(val_h) == expected_human_bytes
        assert ctx.flags == before.flags and ctx.traps == before.traps
        assert (ctx.prec, ctx.rounding, ctx.Emax, ctx.Emin) == (
            before.prec,
            before.rounding,
            before.Emax,
            before.Emin,
        )

    # B03: upstream SCORING_FAILURE, LIMIT_EXCEEDED, and unexpected RuntimeError adaptation.
    def raise_scoring(*, result, generation, assembly):
        raise RCARankingError(
            "secret-scoring-diag",
            failure=RCAFailure(
                stage="SCORING", code=FailureCode.SCORING_FAILURE, recoverable=False
            ),
        )

    def raise_limit(*, result, generation, assembly):
        raise RCARankingLimitError(
            "secret-limit-diag",
            failure=RCAFailure(
                stage="SCORING", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
            ),
        )

    def raise_unexpected(*, result, generation, assembly):
        raise RuntimeError("secret-internal-leak")

    h1_calls = (
        lambda: e.validate_hypothesis_explanations(
            result=result, generation=generation, assembly=assembly, expected=expected
        ),
        lambda: e.project_hypothesis_explanations(
            result=result, generation=generation, assembly=assembly, expected=expected
        ),
        lambda: e.validate_human_explanation_projection(
            projection=human,
            result=result,
            generation=generation,
            assembly=assembly,
            expected=expected,
        ),
    )

    monkeypatch.setattr(e, "validate_ranking_binding", raise_scoring)
    for call in h1_calls:
        with pytest.raises(e.RCAExplanationError) as caught:
            call()
        assert caught.value.reason == "UPSTREAM_FAILURE"
        assert caught.value.failure.code == FailureCode.SCORING_FAILURE
        assert "secret-scoring-diag" not in str(caught.value)

    monkeypatch.setattr(e, "validate_ranking_binding", raise_limit)
    for call in h1_calls:
        with pytest.raises(e.RCAExplanationLimitError) as caught_l:
            call()
        assert caught_l.value.reason == "LIMIT_EXCEEDED"
        assert "secret-limit-diag" not in str(caught_l.value)

    monkeypatch.setattr(e, "validate_ranking_binding", raise_unexpected)
    for call in h1_calls:
        with pytest.raises(e.RCAExplanationError) as caught_i:
            call()
        assert caught_i.value.reason == "INTERNAL_FAILURE"
        assert caught_i.value.failure.code == FailureCode.INVALID_HANDOFF
        assert "secret-internal-leak" not in str(caught_i.value)


def test_h1_metamorphic_m03_m06_m10_and_public_signatures():
    # M03: canonical wire round-trip of inputs yields byte-identical validated/human output.
    result, human, generation, assembly, expected = _load_h1_bundle(REFERENCES[0])
    rt_result = e.deserialize_explanation_contract(
        e.serialize_explanation_contract(result), e.ExplanationResult
    )
    rt_expected = e.deserialize_explanation_contract(
        e.serialize_explanation_contract(expected), e.ExplanationSourcePins
    )
    rt_human = e.deserialize_explanation_contract(
        e.serialize_explanation_contract(human), e.HumanExplanationProjection
    )
    val_rt = e.validate_hypothesis_explanations(
        result=rt_result,
        generation=generation,
        assembly=assembly,
        expected=rt_expected,
    )
    proj_rt = e.project_hypothesis_explanations(
        result=rt_result,
        generation=generation,
        assembly=assembly,
        expected=rt_expected,
    )
    val_h_rt = e.validate_human_explanation_projection(
        projection=rt_human,
        result=rt_result,
        generation=generation,
        assembly=assembly,
        expected=rt_expected,
    )
    assert e.serialize_explanation_contract(val_rt) == canonical(
        REFERENCES[0]["expected"]
    )
    assert e.serialize_explanation_contract(proj_rt) == canonical(
        REFERENCES[0]["expected_human"]
    )
    assert e.serialize_explanation_contract(val_h_rt) == canonical(
        REFERENCES[0]["expected_human"]
    )

    # M06: retained R01 (score 100) vs R04 (counterevidence lowers score to 70).
    res_r01, _, gen_r01, asm_r01, exp_r01 = _load_h1_bundle(REFERENCES[0])
    res_r04, _, gen_r04, asm_r04, exp_r04 = _load_h1_bundle(REFERENCES[3])
    proj_r01 = e.project_hypothesis_explanations(
        result=res_r01, generation=gen_r01, assembly=asm_r01, expected=exp_r01
    )
    proj_r04 = e.project_hypothesis_explanations(
        result=res_r04, generation=gen_r04, assembly=asm_r04, expected=exp_r04
    )
    rec_r01 = _reconstruct_from_human_lines(proj_r01.lines)
    rec_r04 = _reconstruct_from_human_lines(proj_r04.lines)
    assert Decimal(rec_r01["hypotheses"][0]["confidence"]) == Decimal("1.0000")
    assert Decimal(rec_r04["hypotheses"][0]["confidence"]) == Decimal("0.7000")
    assert "counterevidence 1;" in rec_r04["hypotheses"][0]["explanation"]

    # M10: CRLF-normalized fixture produces identical validated and human bytes.
    crlf_oracles = json.loads(
        FIXTURE.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    )
    res_c, hum_c, gen_c, asm_c, exp_c = _load_h1_bundle(
        crlf_oracles["retained_runtime_references"][0]
    )
    assert e.serialize_explanation_contract(
        e.project_hypothesis_explanations(
            result=res_c, generation=gen_c, assembly=asm_c, expected=exp_c
        )
    ) == e.serialize_explanation_contract(hum_c)

    # Public H1 signatures are truth-blind and require mandatory expected pins.
    assert set(
        e.validate_hypothesis_explanations.__code__.co_varnames[
            : e.validate_hypothesis_explanations.__code__.co_kwonlyargcount
        ]
    ) == {"result", "generation", "assembly", "expected"}
    assert set(
        e.project_hypothesis_explanations.__code__.co_varnames[
            : e.project_hypothesis_explanations.__code__.co_kwonlyargcount
        ]
    ) == {"result", "generation", "assembly", "expected"}
    assert set(
        e.validate_human_explanation_projection.__code__.co_varnames[
            : e.validate_human_explanation_projection.__code__.co_kwonlyargcount
        ]
    ) == {"projection", "result", "generation", "assembly", "expected"}
