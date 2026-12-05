"""Frozen contract, preparation and S1 production-scoring qualification."""

from __future__ import annotations

import ast
import hashlib
import json
from datetime import datetime, timedelta, timezone
from decimal import Decimal, Inexact, ROUND_UP, localcontext
from fractions import Fraction
from pathlib import Path
from typing import Any, get_args
from uuid import UUID

import pytest
from pydantic import ValidationError

from app.rca import scoring as s
from app.rca.config import SymptomCategory
from app.rca.models import ExecutionPins, FailureCode, RCAFailure, ScoreComponents

FIXTURE = Path(__file__).parent / "fixtures/rca_scoring_oracles.json"
ORACLES = json.loads(FIXTURE.read_bytes())
CID = UUID(int=1)
EID = UUID(int=2)
MEMBER = UUID(int=3)
HASH = "a" * 64
NOW = datetime(2026, 12, 4, tzinfo=timezone.utc)
WEIGHTS = {"temporal": 40, "graph": 30, "symptom": 30, "contradiction": -30}
REJECTIONS = {
    "INFER_PRIMARY_SERVICE_IS_CAUSE": "PRIMARY_SERVICE_NOT_CAUSAL",
    "INFER_TOPOLOGY_PROVES_CAUSE": "TOPOLOGY_IS_NOT_CAUSAL_PROOF",
    "INFER_DEPLOYMENT_IS_CAUSE": "DEPLOYMENT_IS_NOT_CAUSAL_PROOF",
    "INFER_MISSING_IS_HEALTHY": "MISSING_IS_NOT_HEALTHY",
    "INFER_LOG_COUNT_IS_STRENGTH": "MULTIPLICITY_IS_NOT_STRENGTH",
    "INFER_SCORE_IS_PROBABILITY": "SCORE_IS_NOT_CALIBRATED_PROBABILITY",
    "INFER_UNOBSERVED_FAULT": "NO_FAULT_FABRICATION",
}


def canonical(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()


def ledger(*, evidence: bool = False) -> s.CandidateScoreLedger:
    group = (
        s.EvidenceVoteGroup(
            group_id=hashlib.sha256(
                canonical([str(CID), "SUPPORT", "metric.cpu_saturation"])
            ).hexdigest(),
            candidate_id=CID,
            role="SUPPORT",
            category=SymptomCategory.METRIC_CPU_SATURATION,
            evidence_ids=(EID,),
            representative_evidence_id=EID,
            earliest_observed_at=NOW,
            observed_vote=1,
        )
        if evidence
        else None
    )
    disposition = (
        s.EvidenceDisposition(
            evidence_id=EID,
            candidate_id=CID,
            component_roles=("symptom", "temporal"),
            reason="OBSERVED_SUPPORT",
            group_id=group.group_id,
        )
        if group
        else None
    )
    contributions = []
    for component in sorted(WEIGHTS):
        vote = component == "graph" or (
            evidence and component in {"symptom", "temporal"}
        )
        n = int(vote)
        reason = {
            "graph": "REACHABILITY_MEASURED",
            "temporal": "OBSERVED_ONSET" if vote else "MISSING_ONSET",
            "symptom": "OBSERVED_SUPPORT" if vote else "NO_MATCHING_SUPPORT",
            "contradiction": "NO_MATCHING_COUNTEREVIDENCE",
        }[component]
        refs = [s.SourceRef(kind="POLICY", id=None, fingerprint=HASH)]
        if component == "graph":
            refs.append(s.SourceRef(kind="TOPOLOGY", id=MEMBER, fingerprint=HASH))
        if component == "temporal":
            refs.append(s.SourceRef(kind="INCIDENT", id=MEMBER, fingerprint=HASH))
        if group and component in {"temporal", "symptom"}:
            refs.append(s.SourceRef(kind="EVIDENCE", id=EID, fingerprint=HASH))
        contributions.append(
            s.ComponentContribution(
                component=component,
                value=(n, 1),
                signed_weighted_value=(WEIGHTS[component] * n, 1),
                availability="UNAVAILABLE"
                if component == "temporal" and not vote
                else "AVAILABLE",
                reason=reason,
                evidence_ids=(EID,)
                if group and component in {"temporal", "symptom"}
                else (),
                group_ids=(group.group_id,)
                if group and component in {"temporal", "symptom"}
                else (),
                source_refs=tuple(
                    sorted(refs, key=lambda r: (r.kind, str(r.id or ""), r.fingerprint))
                ),
            )
        )
    return s.CandidateScoreLedger(
        candidate_id=CID,
        components=ScoreComponents(
            candidate_id=CID,
            temporal=(int(evidence), 1),
            graph=(1, 1),
            symptom=(int(evidence), 1),
            contradiction=(0, 1),
            unavailable=() if evidence else ("temporal",),
            score=Decimal("100.00" if evidence else "30.00"),
        ),
        contributions=tuple(contributions),
        evidence_groups=(group,) if group else (),
        evidence_dispositions=(disposition,) if disposition else (),
        assumption_dispositions=tuple(
            s.AssumptionDisposition(
                key=k, disposition="REJECTED_INFERENCE", reason=v, evidence_ids=()
            )
            for k, v in sorted(REJECTIONS.items())
        ),
        graph_coverage=s.GraphCoverage(
            direction="UPSTREAM",
            max_hops=3,
            member_denominator=1,
            covered_members=(
                s.CoveredMember(member_service_id=MEMBER, minimum_depth=0),
            ),
            missing_member_ids=(),
            graph_fingerprint=HASH,
            available=True,
            unavailable_reason=None,
        ),
    )


def result(*, evidence: bool = False) -> s.ScoringResult:
    return s.ScoringResult.create(
        execution=ExecutionPins(
            policy_version="1.0",
            policy_fingerprint=HASH,
            algorithm_version="1.0",
            executed_source_bundle_sha256=HASH,
            code_revision="b" * 40,
        ),
        source_context_fingerprint=HASH,
        admitted_context_fingerprint=HASH,
        policy_fingerprint=HASH,
        generation_fingerprint=HASH,
        context_limitations=(),
        candidate_ledgers=(ledger(evidence=evidence),),
    )


def test_canonical_roundtrip_and_independent_fingerprint() -> None:
    for enabled in (False, True):
        value = result(evidence=enabled)
        raw = s.serialize_scoring_result(value)
        assert s.deserialize_scoring_result(raw) == value
        assert s.serialize_scoring_result(s.deserialize_scoring_result(raw)) == raw
        payload = json.loads(raw)
        digest = payload.pop("scoring_fingerprint")
        assert (
            hashlib.sha256(canonical(payload)).hexdigest()
            == digest
            == s.compute_scoring_fingerprint(value)
        )


@pytest.mark.parametrize("oracle", ORACLES["numeric"], ids=lambda x: x["id"])
@pytest.mark.parametrize("hostile", [False, True])
def test_frozen_numeric_captures_remain_exact(oracle: dict, hostile: bool) -> None:
    expected = oracle["expected"]
    with localcontext() as ctx:
        if hostile:
            ctx.prec = 2
            ctx.rounding = ROUND_UP
            ctx.traps[Inexact] = True
        value = ScoreComponents(
            candidate_id=CID,
            **{k: tuple(expected[k]) for k in WEIGHTS},
            unavailable=(),
            score=Decimal(expected["score"]),
        )
        assert str(value.score) == expected["score"]
        for name, weight in WEIGHTS.items():
            f = Fraction(*expected[name])
            weighted = f * weight
            c = s.ComponentContribution(
                component=name,
                value=(f.numerator, f.denominator),
                signed_weighted_value=(weighted.numerator, weighted.denominator),
                availability="AVAILABLE",
                reason={
                    "graph": "REACHABILITY_MEASURED",
                    "temporal": "OBSERVED_ONSET",
                    "symptom": "OBSERVED_SUPPORT",
                    "contradiction": "OBSERVED_CONTRADICTION",
                }[name],
                evidence_ids=(),
                group_ids=(),
                source_refs=(),
            )
            assert c.value == tuple(expected[name])


@pytest.mark.parametrize(
    "field,value",
    [
        ("value", (True, 1)),
        ("value", (1.0, 1)),
        ("value", ("1", 1)),
        ("value", (2, 2)),
        ("value", (0, 0)),
        ("value", (-1, 1)),
        ("value", (2, 1)),
        ("value", (0, 2)),
        ("value", (0, 2**64)),
        ("signed_weighted_value", (True, 1)),
        ("signed_weighted_value", (29, 1)),
        ("availability", "UNKNOWN"),
        ("reason", "arbitrary"),
        ("reason", "POLICY_DISABLED"),
        ("evidence_ids", (EID, EID)),
        ("group_ids", (HASH, HASH)),
        ("source_refs", (s.SourceRef(kind="POLICY", id=None, fingerprint=HASH),) * 2),
    ],
)
def test_component_strict_negative_boundaries(field: str, value: Any) -> None:
    original = ledger().contributions[1]
    data = {k: getattr(original, k) for k in type(original).model_fields}
    data[field] = value
    with pytest.raises(ValidationError):
        s.ComponentContribution(**data)


@pytest.mark.parametrize(
    "changes",
    [
        {"max_hops": True},
        {"member_denominator": True},
        {"available": 1},
        {"max_hops": 4},
        {"member_denominator": 0},
        {"member_denominator": 513},
        {
            "covered_members": (
                s.CoveredMember(member_service_id=MEMBER, minimum_depth=0),
            )
            * 2
        },
        {"missing_member_ids": (MEMBER,)},
        {"unavailable_reason": "TOPOLOGY_STALE"},
        {
            "max_hops": 0,
            "covered_members": (
                s.CoveredMember(member_service_id=MEMBER, minimum_depth=1),
            ),
        },
    ],
)
def test_graph_contract_negative_boundaries(changes: dict) -> None:
    original = ledger().graph_coverage
    data = {k: getattr(original, k) for k in type(original).model_fields}
    data.update(changes)
    with pytest.raises(ValidationError):
        s.GraphCoverage(**data)


@pytest.mark.parametrize(
    "field,value",
    [
        ("observed_vote", True),
        ("observed_vote", 1.0),
        ("observed_vote", 0),
        ("group_id", "0" * 64),
        ("representative_evidence_id", CID),
        ("evidence_ids", ()),
        ("evidence_ids", (EID, EID)),
        ("earliest_observed_at", datetime(2026, 12, 4)),
    ],
)
def test_group_rejects_invalid_identity_and_vote(field: str, value: Any) -> None:
    original = ledger(evidence=True).evidence_groups[0]
    data = {k: getattr(original, k) for k in type(original).model_fields}
    data[field] = value
    with pytest.raises(ValidationError):
        s.EvidenceVoteGroup(**data)


@pytest.mark.parametrize(
    "change",
    [
        "candidate",
        "duplicate_components",
        "fraction_mirror",
        "availability_mirror",
        "missing_disposition",
        "missing_group",
        "missing_inference",
        "unknown_assumption_ref",
        "graph_fraction",
        "wrong_role",
    ],
)
def test_ledger_reference_and_mirror_rejections(change: str) -> None:
    original = ledger(evidence=True)
    data = {k: getattr(original, k) for k in type(original).model_fields}
    if change == "candidate":
        data["candidate_id"] = EID
    elif change == "duplicate_components":
        data["contributions"] = (original.contributions[0],) * 4
    elif change == "fraction_mirror":
        data["components"] = original.components.model_copy(
            update={"temporal": (0, 1), "score": Decimal("60.00")}
        )
    elif change == "availability_mirror":
        data["components"] = original.components.model_copy(
            update={"unavailable": ("graph",)}
        )
    elif change == "missing_disposition":
        data["evidence_dispositions"] = ()
    elif change == "missing_group":
        data["evidence_groups"] = ()
    elif change == "missing_inference":
        data["assumption_dispositions"] = original.assumption_dispositions[1:]
    elif change == "unknown_assumption_ref":
        data["assumption_dispositions"] = (
            original.assumption_dispositions[0].model_copy(
                update={"evidence_ids": (MEMBER,)}
            ),
        ) + original.assumption_dispositions[1:]
    elif change == "graph_fraction":
        data["graph_coverage"] = original.graph_coverage.model_copy(
            update={"covered_members": ()}
        )
    else:
        data["evidence_dispositions"] = (
            original.evidence_dispositions[0].model_copy(
                update={"component_roles": ("contradiction",)}
            ),
        )
    with pytest.raises(ValidationError):
        s.CandidateScoreLedger(**data)


@pytest.mark.parametrize("field", list(s.ScoringResult.model_fields))
def test_fingerprint_covers_all_root_fields(field: str) -> None:
    payload = json.loads(s.serialize_scoring_result(result()))
    if field == "schema_version":
        payload[field] = "wrong"
    elif field == "execution":
        payload[field]["code_revision"] = "c" * 40
    elif field == "candidate_ledgers":
        payload[field] = []
    elif field == "context_limitations":
        payload[field] = [
            {"source": "PROVIDER", "key": "PROVIDER_TRUNCATED", "reference_id": "logs"}
        ]
    else:
        payload[field] = "b" * 64
    with pytest.raises(s.RCAScoringError):
        s.deserialize_scoring_result(canonical(payload))


@pytest.mark.parametrize(
    "corruption",
    [
        "extra",
        "missing",
        "bool_fraction",
        "tuple_as_list",
        "nested_extra",
        "cycle",
        "nested_wrong_type",
    ],
)
def test_unsafe_native_models_do_not_bypass_codec(corruption: str) -> None:
    original = result(evidence=True)
    item_ledger = original.candidate_ledgers[0]
    if corruption == "extra":
        altered = original.model_copy(update={"raw_exception": "secret"})
    elif corruption == "missing":
        altered = original.model_copy()
        del altered.__dict__["execution"]
    elif corruption == "bool_fraction":
        altered = original.model_copy(
            update={
                "candidate_ledgers": (
                    item_ledger.model_copy(
                        update={
                            "components": item_ledger.components.model_copy(
                                update={"temporal": (True, 1)}
                            )
                        }
                    ),
                )
            }
        )
    elif corruption == "tuple_as_list":
        altered = original.model_copy(update={"candidate_ledgers": [item_ledger]})
    elif corruption == "nested_extra":
        altered = original.model_copy(
            update={
                "candidate_ledgers": (
                    item_ledger.model_copy(
                        update={
                            "components": item_ledger.components.model_copy(
                                update={"secret": 1}
                            )
                        }
                    ),
                )
            }
        )
    elif corruption == "cycle":
        altered = original.model_copy()
        altered.__dict__["candidate_ledgers"] = (altered,)
    else:
        altered = original.model_copy(update={"candidate_ledgers": ("bad",)})
    with pytest.raises(s.RCAScoringError):
        s.serialize_scoring_result(altered)


@pytest.mark.parametrize(
    "raw",
    [
        b"{}",
        b"[]",
        b'{"a":1,"a":2}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b"\xff",
        b"null",
        "{}",
        bytearray(b"{}"),
    ],
)
def test_wire_rejections(raw: Any) -> None:
    with pytest.raises(s.RCAScoringError):
        s.deserialize_scoring_result(raw)


def test_byte_ceiling_is_typed_before_parse() -> None:
    with pytest.raises(s.RCAScoringLimitError) as exc:
        s.deserialize_scoring_result(b" " * (4 * 1024 * 1024 + 1))
    assert exc.value.failure.code == FailureCode.LIMIT_EXCEEDED


@pytest.mark.parametrize("cls", [s.RCAScoringError, s.RCAScoringLimitError])
def test_immutable_typed_failure(cls: Any) -> None:
    error = cls(
        "bounded failure",
        failure=RCAFailure(
            stage="SCORING", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
        ),
    )
    with pytest.raises(AttributeError):
        error.failure = RCAFailure(
            stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
        )
    with pytest.raises(ValidationError):
        error.failure.recoverable = True
    with pytest.raises(ValueError):
        cls(
            "bad",
            failure=RCAFailure(
                stage="INPUT", code=FailureCode.INVALID_HANDOFF, recoverable=False
            ),
        )


def test_exact_frozen_oracle_and_closed_fieldsets() -> None:
    assert (
        hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
        == "39731c65b393a6fa6f698e3da257759051c82ca567ff6fb1fcdb00946921f24b"
    )
    assert len(get_args(s.Reason)) == 30
    names = {
        "ScoringResult",
        "CandidateScoreLedger",
        "ComponentContribution",
        "EvidenceVoteGroup",
        "EvidenceDisposition",
        "AssumptionDisposition",
        "GraphCoverage",
        "CoveredMember",
        "SourceRef",
        "ContextLimitation",
        "PreparedScoringEvidence",
        "ComponentAvailability",
    }
    for name in names:
        cls = getattr(s, name)
        assert cls.model_config["frozen"] and cls.model_config["extra"] == "forbid"
        assert not set(cls.model_fields) & {
            "rank",
            "confidence",
            "causal_proof",
            "root_cause",
            "probability",
        }


@pytest.mark.parametrize(
    "source,key,ref",
    [
        ("CANDIDATES", "nonsense", None),
        ("CANDIDATES", "CANDIDATE_CAP", CID),
        ("PROVIDER", "PROVIDER_TRUNCATED", None),
        ("TOPOLOGY", "TOPOLOGY_STALE", "logs"),
        ("PROVIDER", "TOPOLOGY_STALE", "logs"),
    ],
)
def test_limitation_discriminators(source: str, key: str, ref: Any) -> None:
    with pytest.raises(ValidationError):
        s.ContextLimitation(source=source, key=key, reference_id=ref)


def test_prepared_contract_is_not_an_evidence_algorithm() -> None:
    prepared = s.PreparedScoringEvidence(
        candidate_id=CID,
        evidence_groups=(),
        evidence_dispositions=(),
        temporal_onset=None,
        unavailable_reasons=tuple(
            s.ComponentAvailability(
                component=k, available=False, reason="MISSING_PROVIDER"
            )
            for k in ("contradiction", "symptom", "temporal")
        ),
    )
    with pytest.raises(ValidationError):
        s.PreparedScoringEvidence(**{**prepared.model_dump(), "temporal_onset": NOW})
    with pytest.raises(ValidationError):
        s.PreparedScoringEvidence(
            **{
                **prepared.model_dump(),
                "unavailable_reasons": prepared.unavailable_reasons[::-1],
            }
        )
    # S1 implements pure scoring; future ranking/explanation/engine stay absent.
    assert callable(s.prepare_scoring_evidence)
    for name in (
        "score_candidate",
        "score_candidates",
        "score_candidates_from_assembly",
    ):
        assert callable(getattr(s, name))
    tree = ast.parse(Path(s.__file__).read_text())
    forbidden = {
        "httpx",
        "asyncio",
        "sqlalchemy",
        "random",
        "time",
        "subprocess",
        "socket",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not {a.name.split(".")[0] for a in node.names} & forbidden
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in forbidden


async def bound_result() -> tuple[Any, Any, Any, s.ScoringResult]:
    # Reuse approved admission fixtures, not any later scoring implementation.
    import test_rca_candidates as fixtures
    from app.rca.candidates import generate_candidates

    admitted = await fixtures._admit_canonical(member_services=("order-service",))
    context = fixtures._make_context_for_policy(admitted)
    generation = generate_candidates(admitted=admitted, context=context)
    rows = []
    for candidate in generation.candidates:
        original = ledger()
        cid = candidate.candidate_id
        contributions = []
        for c in original.contributions:
            refs = [
                s.SourceRef(
                    kind="POLICY", id=None, fingerprint=admitted.policy_fingerprint
                )
            ]
            if c.component == "temporal":
                refs.append(
                    s.SourceRef(
                        kind="INCIDENT",
                        id=context.source.incident_id,
                        fingerprint=context.source.incident_revision_fingerprint,
                    )
                )
            if c.component == "graph":
                refs.append(
                    s.SourceRef(
                        kind="TOPOLOGY",
                        id=context.source.topology.topology_id,
                        fingerprint=context.source.topology.snapshot_fingerprint,
                    )
                )
            contributions.append(
                c.model_copy(
                    update={
                        "source_refs": tuple(
                            sorted(
                                refs,
                                key=lambda r: (r.kind, str(r.id or ""), r.fingerprint),
                            )
                        )
                    }
                )
            )
        assumptions = list(original.assumption_dispositions)
        for k, text in fixtures.UNRESOLVED_ASSUMPTION_TEMPLATES.items():
            if text in candidate.unresolved_assumptions:
                assumptions.append(
                    s.AssumptionDisposition(
                        key=k.value,
                        disposition="RETAINED_LIMITATION",
                        reason="RETAINED_CANDIDATE_LIMITATION",
                        evidence_ids=(),
                    )
                )
        rows.append(
            s.CandidateScoreLedger(
                candidate_id=cid,
                components=original.components.model_copy(update={"candidate_id": cid}),
                contributions=tuple(contributions),
                evidence_groups=(),
                evidence_dispositions=(),
                assumption_dispositions=tuple(sorted(assumptions, key=lambda a: a.key)),
                graph_coverage=s.GraphCoverage(
                    direction="UPSTREAM",
                    max_hops=admitted.policy.traversal.max_hops,
                    member_denominator=1,
                    covered_members=(
                        s.CoveredMember(
                            member_service_id=context.source.member_service_ids[0],
                            minimum_depth=0,
                        ),
                    ),
                    missing_member_ids=(),
                    graph_fingerprint=context.source.topology.snapshot_fingerprint,
                    available=True,
                    unavailable_reason=None,
                ),
            )
        )
    value = s.ScoringResult.create(
        execution=admitted.rca_input.execution,
        source_context_fingerprint=context.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        generation_fingerprint=generation.generation_fingerprint,
        context_limitations=(),
        candidate_ledgers=tuple(rows),
    )
    return admitted, context, generation, value


@pytest.mark.asyncio
async def test_binding_authenticates_structural_provenance() -> None:
    admitted, context, generation, value = await bound_result()
    assert (
        s.validate_scoring_binding(
            result=value, generation=generation, admitted=admitted, context=context
        )
        == value
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutation",
    [
        "context_pin",
        "generation_pin",
        "admission_pin",
        "missing_candidate",
        "missing_assumption",
        "graph_hash",
        "graph_member",
        "missing_anchor",
        "wrong_anchor",
        "wrong_policy_ref",
        "wrong_evidence_ref",
        "wrong_hops",
        "wrong_denominator",
        "extra_limitation",
    ],
)
async def test_external_binding_rejects_re_signed_structural_mutants(
    mutation: str,
) -> None:
    admitted, context, generation, value = await bound_result()
    data = {
        k: getattr(value, k)
        for k in type(value).model_fields
        if k not in {"scoring_fingerprint", "schema_version"}
    }
    first = value.candidate_ledgers[0]
    if mutation == "context_pin":
        data["source_context_fingerprint"] = "f" * 64
    elif mutation == "generation_pin":
        data["generation_fingerprint"] = "f" * 64
    elif mutation == "admission_pin":
        data["admitted_context_fingerprint"] = "f" * 64
    elif mutation == "missing_candidate":
        data["candidate_ledgers"] = ()
    elif mutation == "extra_limitation":
        data["context_limitations"] = (
            s.ContextLimitation(
                source="PROVIDER", key="PROVIDER_TRUNCATED", reference_id="logs"
            ),
        )
    else:
        if mutation == "missing_assumption":
            first = first.model_copy(
                update={
                    "assumption_dispositions": tuple(
                        a
                        for a in first.assumption_dispositions
                        if a.disposition == "REJECTED_INFERENCE"
                    )
                }
            )
        elif mutation.startswith("graph_") or mutation in {
            "wrong_hops",
            "wrong_denominator",
        }:
            updates = {
                "graph_hash": {"graph_fingerprint": "f" * 64},
                "graph_member": {
                    "covered_members": (
                        s.CoveredMember(member_service_id=MEMBER, minimum_depth=0),
                    )
                },
                "wrong_hops": {"max_hops": 0},
                "wrong_denominator": {"member_denominator": 2},
            }[mutation]
            first = first.model_copy(
                update={
                    "graph_coverage": first.graph_coverage.model_copy(update=updates)
                }
            )
            if mutation == "wrong_denominator":
                graph = first.contributions[1].model_copy(
                    update={"value": (1, 2), "signed_weighted_value": (15, 1)}
                )
                first = first.model_copy(
                    update={
                        "contributions": (
                            first.contributions[0],
                            graph,
                            *first.contributions[2:],
                        ),
                        "components": first.components.model_copy(
                            update={"graph": (1, 2), "score": Decimal("15.00")}
                        ),
                    }
                )
        else:
            cs = list(first.contributions)
            c = cs[-1]
            refs = list(c.source_refs)
            if mutation == "missing_anchor":
                refs = [r for r in refs if r.kind != "INCIDENT"]
            elif mutation == "wrong_anchor":
                refs = [
                    r.model_copy(update={"fingerprint": "f" * 64})
                    if r.kind == "INCIDENT"
                    else r
                    for r in refs
                ]
            elif mutation == "wrong_policy_ref":
                refs = [
                    r.model_copy(update={"fingerprint": "f" * 64})
                    if r.kind == "POLICY"
                    else r
                    for r in refs
                ]
            else:
                refs.insert(0, s.SourceRef(kind="EVIDENCE", id=EID, fingerprint=HASH))
            cs[-1] = c.model_copy(update={"source_refs": tuple(refs)})
            first = first.model_copy(update={"contributions": tuple(cs)})
        data["candidate_ledgers"] = (first, *value.candidate_ledgers[1:])
    altered = s.ScoringResult.create(**data)
    with pytest.raises(s.RCAScoringError):
        s.validate_scoring_binding(
            result=altered, generation=generation, admitted=admitted, context=context
        )


@pytest.mark.parametrize(
    "cls", [s.SourceRef, s.ComponentAvailability, s.CoveredMember, s.ContextLimitation]
)
def test_unexpected_fields_are_never_ignored(cls: Any) -> None:
    with pytest.raises(ValidationError):
        cls.model_validate({"secret": "not retained"})


@pytest.mark.parametrize("field", ["value", "signed_weighted_value"])
def test_native_fraction_lists_are_rejected(field: str) -> None:
    c = ledger().contributions[1]
    data = {k: getattr(c, k) for k in type(c).model_fields}
    data[field] = list(data[field])
    with pytest.raises(ValidationError):
        s.ComponentContribution(**data)


def test_topology_limitation_survives_wire_uuid_roundtrip() -> None:
    v = result()
    data = {
        k: getattr(v, k)
        for k in type(v).model_fields
        if k not in {"schema_version", "scoring_fingerprint"}
    }
    data["context_limitations"] = (
        s.ContextLimitation(
            source="TOPOLOGY", key="TOPOLOGY_STALE", reference_id=MEMBER
        ),
    )
    bound = s.ScoringResult.create(**data)
    assert s.deserialize_scoring_result(s.serialize_scoring_result(bound)) == bound


@pytest.mark.parametrize("mutation", ["extra", "missing", "supplied_hash"])
def test_factory_rejects_undeclared_or_missing_native_fields(mutation: str) -> None:
    value = result()
    fields = {
        k: getattr(value, k)
        for k in type(value).model_fields
        if k not in {"schema_version", "scoring_fingerprint"}
    }
    if mutation == "extra":
        fields["undeclared"] = "unexpected"
    elif mutation == "missing":
        del fields["execution"]
    else:
        fields["scoring_fingerprint"] = HASH
    with pytest.raises(s.RCAScoringError):
        s.ScoringResult.create(**fields)


def test_oversized_native_capture_preserves_limit_error_type() -> None:
    value = result()
    huge = value.model_copy(
        update={"candidate_ledgers": (value.candidate_ledgers[0],) * 1500}
    )
    with pytest.raises(s.RCAScoringLimitError) as exc:
        s.serialize_scoring_result(huge)
    assert exc.value.failure.code == FailureCode.LIMIT_EXCEEDED


def test_weighted_numerator_retains_full_approved_unit_fraction_range() -> None:
    limit = 2**64 - 1
    fraction = Fraction(limit - 1, limit)
    weighted = fraction * 40
    row = s.ComponentContribution(
        component="temporal",
        value=fraction.as_integer_ratio(),
        signed_weighted_value=weighted.as_integer_ratio(),
        availability="AVAILABLE",
        reason="OBSERVED_ONSET",
        evidence_ids=(),
        group_ids=(),
        source_refs=(),
    )
    assert Fraction(*row.signed_weighted_value) == weighted


# C1-R1: these pins authenticate the five exact raw mutants retained by the
# independent C1 review. The tests reconstruct them without an external folder.
_C1_RETAINED = {
    "WIRE_UNAVAILABLE_object_values": "b5f8cfc388c2b2d0daf3d210f4a2112a574082325306bc0083756029c3fdcd47",
    "WIRE_UNAVAILABLE_empty_string": "2e628874f52522f4cd71748947296735372ee20e90919a6f762051b68ea0bfac",
    "WIRE_UNAVAILABLE_empty_object": "fca7072309b35aa5c8f02738f4bf64db7ccc6f40061bbba338c61e52b63b8f3a",
    "BOUND_FALSE_POLICY_DISABLED": "6718b8ce41e0ff99b0b11213f4d0f90baa1cafc9cc2582ac881ed15d4963a60f",
    "BOUND_FOREIGN_ASSUMPTION_ROLE": "8d222406f49f13afb5c8431bd13f03f3d6a40af1b8f4e0ec75a0dd3c34629424",
}


def _r1_fields(value: s.ScoringResult) -> dict[str, Any]:
    return {
        k: getattr(value, k)
        for k in type(value).model_fields
        if k not in {"schema_version", "scoring_fingerprint"}
    }


async def _r1_control(
    *, policy: Any = None, observation: Any = None
) -> tuple[Any, Any, Any, s.ScoringResult]:
    """Captured one-member fixtures, not an implementation of scoring features."""
    import test_rca_candidates as f
    from app.rca.candidates import generate_candidates

    admitted = await f._admit_canonical(
        member_services=("order-service",), policy=policy
    )
    context = f._make_context_for_policy(
        admitted, evidence=() if observation is None else (observation,)
    )
    generation = generate_candidates(admitted=admitted, context=context)
    assert len(generation.candidates) == 1
    candidate = generation.candidates[0]
    cid = candidate.candidate_id
    disabled = {c.value for c in admitted.policy.scoring.unavailable_components}
    observed = bool(candidate.supporting_evidence)
    groups = ()
    dispositions = ()
    roles = tuple(sorted({"symptom", "temporal"} - disabled)) if observed else ()
    if observed:
        group = s.EvidenceVoteGroup(
            group_id=hashlib.sha256(
                canonical([str(cid), "SUPPORT", observation.category])
            ).hexdigest(),
            candidate_id=cid,
            role="SUPPORT",
            category=SymptomCategory(observation.category),
            evidence_ids=(observation.evidence_id,),
            representative_evidence_id=observation.evidence_id,
            earliest_observed_at=observation.start_at,
            observed_vote=1,
        )
        groups = (group,)
    if observation is not None:
        dispositions = (
            s.EvidenceDisposition(
                evidence_id=observation.evidence_id,
                candidate_id=cid,
                component_roles=roles,
                reason="OBSERVED_SUPPORT" if observed else "NOT_CANDIDATE_SERVICE",
                group_id=groups[0].group_id if observed else None,
            ),
        )
    values = {}
    unavailable = []
    contributions = []
    for name in sorted(WEIGHTS):
        available = name not in disabled and (name == "graph" or observed)
        n = int(available and name != "contradiction")
        values[name] = (n, 1)
        if not available:
            unavailable.append(name)
            reason = "POLICY_DISABLED" if name in disabled else "NO_APPLICABLE_RULE"
        else:
            reason = {
                "graph": "REACHABILITY_MEASURED",
                "temporal": "OBSERVED_ONSET",
                "symptom": "OBSERVED_SUPPORT",
                "contradiction": "NO_MATCHING_COUNTEREVIDENCE",
            }[name]
        ids = (observation.evidence_id,) if name in roles else ()
        refs = [
            s.SourceRef(kind="POLICY", id=None, fingerprint=admitted.policy_fingerprint)
        ]
        if name == "graph":
            refs.append(
                s.SourceRef(
                    kind="TOPOLOGY",
                    id=context.source.topology.topology_id,
                    fingerprint=context.source.topology.snapshot_fingerprint,
                )
            )
        if name == "temporal":
            refs.append(
                s.SourceRef(
                    kind="INCIDENT",
                    id=context.source.incident_id,
                    fingerprint=context.source.incident_revision_fingerprint,
                )
            )
        if ids:
            refs.append(
                s.SourceRef(
                    kind="EVIDENCE",
                    id=observation.evidence_id,
                    fingerprint=observation.provenance_fingerprint,
                )
            )
        contributions.append(
            s.ComponentContribution(
                component=name,
                value=(n, 1),
                signed_weighted_value=(WEIGHTS[name] * n, 1),
                availability="AVAILABLE" if available else "UNAVAILABLE",
                reason=reason,
                evidence_ids=ids,
                group_ids=(groups[0].group_id,) if ids else (),
                source_refs=tuple(
                    sorted(refs, key=lambda r: (r.kind, str(r.id or ""), r.fingerprint))
                ),
            )
        )
    assumptions = [
        s.AssumptionDisposition(
            key=k, disposition="REJECTED_INFERENCE", reason=v, evidence_ids=()
        )
        for k, v in REJECTIONS.items()
    ]
    assumptions += [
        s.AssumptionDisposition(
            key=k.value,
            disposition="RETAINED_LIMITATION",
            reason="RETAINED_CANDIDATE_LIMITATION",
            evidence_ids=(),
        )
        for k, text in f.UNRESOLVED_ASSUMPTION_TEMPLATES.items()
        if text in candidate.unresolved_assumptions
    ]
    graph_available = "graph" not in disabled
    row = s.CandidateScoreLedger(
        candidate_id=cid,
        components=ScoreComponents(
            candidate_id=cid,
            **values,
            unavailable=tuple(unavailable),
            score=Decimal(sum(WEIGHTS[k] * v[0] for k, v in values.items())),
        ),
        contributions=tuple(contributions),
        evidence_groups=groups,
        evidence_dispositions=dispositions,
        assumption_dispositions=tuple(sorted(assumptions, key=lambda a: a.key)),
        graph_coverage=s.GraphCoverage(
            direction="UPSTREAM",
            max_hops=admitted.policy.traversal.max_hops,
            member_denominator=1,
            covered_members=(
                s.CoveredMember(
                    member_service_id=context.source.member_service_ids[0],
                    minimum_depth=0,
                ),
            )
            if graph_available
            else (),
            missing_member_ids=(),
            graph_fingerprint=context.source.topology.snapshot_fingerprint,
            available=graph_available,
            unavailable_reason=None if graph_available else "POLICY_DISABLED",
        ),
    )
    value = s.ScoringResult.create(
        execution=admitted.rca_input.execution,
        source_context_fingerprint=context.context_fingerprint,
        admitted_context_fingerprint=admitted.admitted_context_fingerprint,
        policy_fingerprint=admitted.policy_fingerprint,
        generation_fingerprint=generation.generation_fingerprint,
        context_limitations=(),
        candidate_ledgers=(row,),
    )
    assert (
        s.validate_scoring_binding(
            result=value, generation=generation, admitted=admitted, context=context
        )
        == value
    )
    return admitted, context, generation, value


@pytest.mark.parametrize(
    "case,evidence,container",
    [
        (
            "WIRE_UNAVAILABLE_object_values",
            False,
            {"temporal": {"undeclared_payload": "must not be discarded"}},
        ),
        ("WIRE_UNAVAILABLE_empty_string", True, ""),
        ("WIRE_UNAVAILABLE_empty_object", True, {}),
    ],
)
def test_r1_retained_wire_reproduction(
    case: str, evidence: bool, container: Any
) -> None:
    payload = json.loads(s.serialize_scoring_result(result(evidence=evidence)))
    payload["candidate_ledgers"][0]["components"]["unavailable"] = container
    raw = canonical(payload)
    assert hashlib.sha256(raw).hexdigest() == _C1_RETAINED[case]
    with pytest.raises(s.RCAScoringError) as exc:
        s.deserialize_scoring_result(raw)
    assert exc.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.asyncio
async def test_r1_retained_false_policy_disabled_reproduction() -> None:
    admitted, context, generation, base = await _r1_control()
    old = base.candidate_ledgers[0]
    graph = old.graph_coverage.model_copy(
        update={
            "covered_members": (),
            "available": False,
            "unavailable_reason": "POLICY_DISABLED",
        }
    )
    cs = tuple(
        c.model_copy(
            update={
                "value": (0, 1),
                "signed_weighted_value": (0, 1),
                "availability": "UNAVAILABLE",
                "reason": "POLICY_DISABLED",
            }
        )
        if c.component == "graph"
        else c
        for c in old.contributions
    )
    components = old.components.model_copy(
        update={
            "graph": (0, 1),
            "unavailable": tuple(sorted(set(old.components.unavailable) | {"graph"})),
            "score": Decimal("0.00"),
        }
    )
    data = _r1_fields(base)
    data["candidate_ledgers"] = (
        old.model_copy(
            update={
                "graph_coverage": graph,
                "contributions": cs,
                "components": components,
            }
        ),
    )
    mutant = s.ScoringResult.create(**data)
    assert (
        hashlib.sha256(s.serialize_scoring_result(mutant)).hexdigest()
        == _C1_RETAINED["BOUND_FALSE_POLICY_DISABLED"]
    )
    with pytest.raises(s.RCAScoringError, match="Invalid scoring input binding"):
        s.validate_scoring_binding(
            result=mutant, generation=generation, admitted=admitted, context=context
        )


@pytest.mark.asyncio
async def test_r1_retained_foreign_assumption_role_reproduction() -> None:
    import test_rca_candidates as f
    from app.simulator.topology.canonical import canonical_service_id

    observation = f._make_evidence(
        key="C1-independent-unrelated-counter",
        service_id=canonical_service_id("payment-service"),
        category="counter.cpu_healthy",
        observed_value=20.0,
    )
    admitted, context, generation, base = await _r1_control(observation=observation)
    old = base.candidate_ledgers[0]
    assert (
        not generation.candidates[0].supporting_evidence
        and not generation.candidates[0].contradictory_evidence
    )
    rows = tuple(
        a.model_copy(update={"evidence_ids": (observation.evidence_id,)})
        if a.key == "INFER_PRIMARY_SERVICE_IS_CAUSE"
        else a
        for a in old.assumption_dispositions
    )
    data = _r1_fields(base)
    data["candidate_ledgers"] = (
        old.model_copy(update={"assumption_dispositions": rows}),
    )
    mutant = s.ScoringResult.create(**data)
    assert (
        hashlib.sha256(s.serialize_scoring_result(mutant)).hexdigest()
        == _C1_RETAINED["BOUND_FOREIGN_ASSUMPTION_ROLE"]
    )
    with pytest.raises(s.RCAScoringError, match="Invalid scoring input binding"):
        s.validate_scoring_binding(
            result=mutant, generation=generation, admitted=admitted, context=context
        )


@pytest.mark.asyncio
async def test_r1_actual_disabled_policy_and_nonpolicy_unavailability_controls() -> (
    None
):
    from app.rca.config import build_ablation_rca_policies

    await _r1_control(policy=build_ablation_rca_policies()["ablation_time_symptom"])
    admitted, context, generation, base = await _r1_control()
    assert not admitted.policy.scoring.unavailable_components
    assert all(
        c.reason == "NO_APPLICABLE_RULE"
        for c in base.candidate_ledgers[0].contributions
        if c.component != "graph"
    )
    assert (
        s.validate_scoring_binding(
            result=base, generation=generation, admitted=admitted, context=context
        )
        == base
    )


@pytest.mark.asyncio
async def test_r1_assumption_may_reference_its_own_bound_support() -> None:
    import test_rca_candidates as f
    from app.simulator.topology.canonical import canonical_service_id

    observation = f._make_evidence(
        key="C1-R1-own-support",
        service_id=canonical_service_id("order-service"),
        category="metric.cpu_saturation",
        observed_value=94.0,
    )
    admitted, context, generation, base = await _r1_control(observation=observation)
    assert generation.candidates[0].supporting_evidence == (observation.evidence_id,)
    old = base.candidate_ledgers[0]
    rows = tuple(
        a.model_copy(update={"evidence_ids": (observation.evidence_id,)})
        if a.key == "INFER_PRIMARY_SERVICE_IS_CAUSE"
        else a
        for a in old.assumption_dispositions
    )
    data = _r1_fields(base)
    data["candidate_ledgers"] = (
        old.model_copy(update={"assumption_dispositions": rows}),
    )
    updated = s.ScoringResult.create(**data)
    assert (
        s.validate_scoring_binding(
            result=updated, generation=generation, admitted=admitted, context=context
        )
        == updated
    )


@pytest.mark.parametrize("container", [None, False, 0, "temporal", {"temporal": None}])
def test_r1_unavailable_requires_array_before_conversion(container: Any) -> None:
    payload = json.loads(s.serialize_scoring_result(result()))
    payload["candidate_ledgers"][0]["components"]["unavailable"] = container
    with pytest.raises(s.RCAScoringError):
        s.deserialize_scoring_result(canonical(payload))


async def _e1_inputs(
    *,
    evidence: tuple = (),
    policy: Any = None,
    admission: dict | None = None,
    coverage: dict | None = None,
) -> tuple[Any, Any, Any]:
    import test_rca_candidates as f
    from app.rca.candidates import generate_candidates

    admitted = await f._admit_canonical(policy=policy, **(admission or {}))
    context = f._make_context_for_policy(
        admitted, evidence=evidence, **(coverage or {})
    )
    generation = generate_candidates(admitted=admitted, context=context)
    return admitted, context, generation


def _e1_item(
    key: str,
    *,
    service: str = "order-service",
    category: str = "metric.cpu_saturation",
    **changes: Any,
) -> Any:
    import test_rca_candidates as f
    from app.simulator.topology.canonical import canonical_service_id

    defaults = {"source": "METRIC", "provider": "victoriametrics", "unit": "percent"}
    if category.startswith("log."):
        defaults.update(source="LOG", provider="opensearch_logs", unit="count")
    if category.startswith("change."):
        defaults.update(
            source="OPERATIONAL_CHANGE", provider="opensearch_changes", unit="count"
        )
    defaults.update(changes)
    return f._make_evidence(
        key=key, service_id=canonical_service_id(service), category=category, **defaults
    )


def _e1_prepare(
    inputs: tuple, category: str = "cpu_saturation", *, service: str = "order-service"
) -> s.PreparedScoringEvidence:
    from app.simulator.topology.canonical import canonical_service_id

    admitted, context, generation = inputs
    target = next(
        c
        for c in generation.candidates
        if c.category == category and c.service_id == canonical_service_id(service)
    )
    before = tuple(canonical(x.model_dump(mode="json")) for x in inputs)
    prepared = s.prepare_scoring_evidence(
        candidate_id=target.candidate_id,
        generation=generation,
        admitted=admitted,
        context=context,
    )
    assert before == tuple(canonical(x.model_dump(mode="json")) for x in inputs)
    assert tuple(d.evidence_id for d in prepared.evidence_dispositions) == tuple(
        e.evidence_id for e in context.evidence
    )
    return prepared


@pytest.mark.asyncio
async def test_e1_exact_support_contradiction_groups_and_onset() -> None:
    import test_rca_candidates as f

    support = _e1_item("E1-support")
    counter = _e1_item(
        "E1-counter",
        category="counter.cpu_healthy",
        observed_value=10.0,
        start_at=f._EPOCH + timedelta(seconds=230),
    )
    prepared = _e1_prepare(await _e1_inputs(evidence=(counter, support)))
    assert prepared.temporal_onset == support.start_at
    assert {g.role: g.evidence_ids for g in prepared.evidence_groups} == {
        "SUPPORT": (support.evidence_id,),
        "CONTRADICTION": (counter.evidence_id,),
    }
    for group in prepared.evidence_groups:
        assert (
            group.group_id
            == hashlib.sha256(
                canonical(
                    [str(prepared.candidate_id), group.role, group.category.value]
                )
            ).hexdigest()
        )
        assert group.observed_vote == 1
    assert [
        (a.component, a.available, a.reason) for a in prepared.unavailable_reasons
    ] == [
        ("contradiction", True, None),
        ("symptom", True, None),
        ("temporal", True, None),
    ]
    rows = {d.evidence_id: d for d in prepared.evidence_dispositions}
    assert rows[support.evidence_id].component_roles == ("symptom", "temporal")
    assert rows[counter.evidence_id].component_roles == ("contradiction",)


@pytest.mark.asyncio
async def test_e1_representative_uuid_is_not_temporal_onset() -> None:
    import test_rca_candidates as f

    late = _e1_item("E1-late", start_at=f._EPOCH + timedelta(seconds=245)).model_copy(
        update={"evidence_id": UUID(int=1)}
    )
    early = _e1_item("E1-early", start_at=f._EPOCH + timedelta(seconds=235)).model_copy(
        update={"evidence_id": UUID(int=9)}
    )
    prepared = _e1_prepare(await _e1_inputs(evidence=(late, early)))
    assert len(prepared.evidence_groups) == 1
    group = prepared.evidence_groups[0]
    assert group.evidence_ids == (late.evidence_id, early.evidence_id)
    assert group.representative_evidence_id == late.evidence_id
    assert group.earliest_observed_at == prepared.temporal_onset == early.start_at
    assert {d.evidence_id: d.reason for d in prepared.evidence_dispositions} == {
        late.evidence_id: "OBSERVED_SUPPORT",
        early.evidence_id: "CORRELATED_COPY",
    }


@pytest.mark.asyncio
async def test_e1_identical_physical_copy_retains_all_ids_and_one_vote() -> None:
    item = _e1_item("E1-physical-copy")
    copy = item.model_copy(update={"evidence_id": UUID(int=2)})
    single = _e1_prepare(await _e1_inputs(evidence=(item,)))
    prepared = _e1_prepare(await _e1_inputs(evidence=(item, copy)))
    assert len(prepared.evidence_groups) == len(single.evidence_groups) == 1
    assert prepared.evidence_groups[0].group_id == single.evidence_groups[0].group_id
    assert set(prepared.evidence_groups[0].evidence_ids) == {
        item.evidence_id,
        copy.evidence_id,
    }
    assert (
        prepared.evidence_groups[0].observed_vote
        == single.evidence_groups[0].observed_vote
        == 1
    )
    assert prepared.temporal_onset == single.temporal_onset
    assert prepared.unavailable_reasons == single.unavailable_reasons


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field",
    ["value", "start", "end", "provenance", "category_unit", "missing", "redaction"],
)
async def test_e1_conflicting_physical_record_rejects(field: str) -> None:
    from app.rca.models import MissingReason

    item = _e1_item("E1-conflict")
    changes = {"evidence_id": UUID(int=2)}
    if field == "value":
        changes["observed_value"] = 95.0
    elif field == "start":
        changes["start_at"] = item.start_at - timedelta(seconds=1)
    elif field == "end":
        changes["end_at"] = item.end_at + timedelta(seconds=1)
    elif field == "provenance":
        changes["provenance_fingerprint"] = "f" * 64
    elif field == "category_unit":
        changes.update(category="metric.connection_pool_saturation", unit="count")
    elif field == "missing":
        changes.update(observed_value=None, missing_reason=MissingReason.NOT_OBSERVED)
    else:
        changes.update(
            observed_value=None,
            unit=None,
            missing_reason=MissingReason.REDACTED,
            redacted=True,
        )
    altered = item.model_copy(update=changes)
    a, c, g = await _e1_inputs(evidence=(item, altered))
    with pytest.raises(s.RCAScoringError) as exc:
        s.prepare_scoring_evidence(
            candidate_id=g.candidates[0].candidate_id,
            generation=g,
            admitted=a,
            context=c,
        )
    assert exc.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.asyncio
async def test_e1_unrelated_conflict_cannot_return_partial_preparation() -> None:
    own = _e1_item("E1-own")
    unrelated = _e1_item("E1-unrelated", service="payment-service")
    corrupt = unrelated.model_copy(
        update={"evidence_id": UUID(int=2), "observed_value": 96.0}
    )
    inputs = await _e1_inputs(evidence=(own, unrelated, corrupt))
    with pytest.raises(s.RCAScoringError):
        _e1_prepare(inputs)


@pytest.mark.asyncio
async def test_e1_distinct_record_ids_and_categories_do_not_add_group_votes() -> None:
    metric = _e1_item("E1-cpu")
    logs = tuple(
        _e1_item(
            f"E1-log-{i}",
            category="log.resource_exhaustion",
            observed_value=float(i + 1),
        )
        for i in range(8)
    )
    prepared = _e1_prepare(await _e1_inputs(evidence=(metric, *logs)))
    assert {
        g.category.value: len(g.evidence_ids) for g in prepared.evidence_groups
    } == {"metric.cpu_saturation": 1, "log.resource_exhaustion": 8}
    assert all(g.observed_vote == 1 for g in prepared.evidence_groups)
    assert len(prepared.evidence_dispositions) == 9
    assert (
        sum(d.reason == "CORRELATED_COPY" for d in prepared.evidence_dispositions) == 7
    )
    assert not set(s.PreparedScoringEvidence.model_fields) & {
        "score",
        "components",
        "confidence",
        "rank",
    }


@pytest.mark.asyncio
async def test_e1_log_count_is_not_a_multiplier_or_reclassification() -> None:
    item = _e1_item("E1-count", category="log.resource_exhaustion", observed_value=1.0)
    low = _e1_prepare(await _e1_inputs(evidence=(item,)))
    high = _e1_prepare(
        await _e1_inputs(
            evidence=(item.model_copy(update={"observed_value": 10000.0}),)
        )
    )
    assert low == high


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "state,reason",
    [
        ("complete", None),
        ("missing", "MISSING_PROVIDER"),
        ("truncated", "TRUNCATED_PROVIDER"),
    ],
)
async def test_e1_approved_availability_a01_a02_a06(
    state: str, reason: str | None
) -> None:
    item = _e1_item(
        "E1-availability", category="log.resource_exhaustion", observed_value=1.0
    )
    coverage = (
        {}
        if state == "complete"
        else {"vm_available": False}
        if state == "missing"
        else {"vm_truncated": True}
    )
    prepared = _e1_prepare(await _e1_inputs(evidence=(item,), coverage=coverage))
    rows = {a.component: a for a in prepared.unavailable_reasons}
    assert rows["symptom"].available and rows["temporal"].available
    assert rows["contradiction"].available == (reason is None)
    assert rows["contradiction"].reason == reason
    assert not any(g.role == "CONTRADICTION" for g in prepared.evidence_groups)


@pytest.mark.asyncio
async def test_e1_unknown_and_redacted_records_do_not_fabricate_observations() -> None:
    from app.rca.models import MissingReason

    redacted = _e1_item(
        "E1-redacted",
        category="log.unclassified",
        observed_value=None,
        unit=None,
        missing_reason=MissingReason.REDACTED,
        redacted=True,
    )
    prepared = _e1_prepare(
        await _e1_inputs(evidence=(redacted,)), category="unknown_cause"
    )
    assert prepared.evidence_groups == () and prepared.temporal_onset is None
    assert all(
        not a.available and a.reason == "NO_APPLICABLE_RULE"
        for a in prepared.unavailable_reasons
    )
    assert prepared.evidence_dispositions[0].reason == "REDACTED"
    empty = _e1_prepare(await _e1_inputs(), category="unknown_cause")
    assert (
        empty.evidence_groups == empty.evidence_dispositions == ()
        and empty.temporal_onset is None
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutation",
    ["candidate", "context_fp", "generation_fp", "scope", "extra", "nonfinite"],
)
async def test_e1_admission_errors_fail_closed(mutation: str) -> None:
    item = _e1_item("E1-invalid")
    a, c, g = await _e1_inputs(evidence=(item,))
    cid = g.candidates[0].candidate_id
    if mutation == "candidate":
        cid = UUID(int=999)
    elif mutation == "context_fp":
        c = c.model_copy(update={"context_fingerprint": "f" * 64})
    elif mutation == "generation_fp":
        g = g.model_copy(update={"generation_fingerprint": "f" * 64})
    elif mutation == "scope":
        c = c.model_copy(
            update={"evidence": (item.model_copy(update={"environment": "other"}),)}
        )
    elif mutation == "extra":
        c = c.model_copy(update={"expected_root_cause": "forbidden"})
    else:
        c = c.model_copy(
            update={
                "evidence": (item.model_copy(update={"observed_value": float("nan")}),)
            }
        )
    with pytest.raises(s.RCAScoringError) as exc:
        s.prepare_scoring_evidence(
            candidate_id=cid, generation=g, admitted=a, context=c
        )
    assert exc.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method",
    [
        "full_topology_rca",
        "full_topology_with_changes",
        "ablation_symptom_only",
        "ablation_time_symptom",
        "ablation_no_contradiction",
        "budget_tight_variant",
    ],
)
async def test_e1_frozen_policy_availability_and_disabled_dispositions(
    method: str,
) -> None:
    from app.rca.config import build_ablation_rca_policies

    policy = build_ablation_rca_policies()[method]
    inputs = await _e1_inputs(
        policy=policy,
        evidence=(
            _e1_item("E1-ablation"),
            _e1_item("E1-healthy", category="counter.cpu_healthy", observed_value=10.0),
        ),
    )
    prepared = _e1_prepare(inputs)
    disabled = {c.value for c in policy.scoring.unavailable_components}
    for a in prepared.unavailable_reasons:
        assert a.available == (a.component not in disabled)
        assert a.reason == ("POLICY_DISABLED" if a.component in disabled else None)
    for d in prepared.evidence_dispositions:
        assert not set(d.component_roles) & disabled
        if not d.component_roles:
            assert d.reason == "POLICY_DISABLED" and d.group_id is None
    assert (prepared.temporal_onset is None) == ("temporal" in disabled)


@pytest.mark.asyncio
async def test_e1_input_permutations_replay_and_hostile_decimal_context() -> None:
    a, c, g = await _e1_inputs(evidence=(_e1_item("E1-p1"), _e1_item("E1-p2")))
    before = s.prepare_scoring_evidence(
        candidate_id=g.candidates[0].candidate_id, generation=g, admitted=a, context=c
    )
    reversed_context = c.model_copy(
        update={"evidence": c.evidence[::-1], "providers": c.providers[::-1]}
    )
    with localcontext() as ctx:
        ctx.prec = 2
        ctx.rounding = ROUND_UP
        ctx.traps[Inexact] = True
        flags = ctx.flags.copy()
        after = s.prepare_scoring_evidence(
            candidate_id=g.candidates[0].candidate_id,
            generation=g,
            admitted=a,
            context=reversed_context,
        )
        assert ctx.flags == flags
    assert canonical(before.model_dump(mode="json")) == canonical(
        after.model_dump(mode="json")
    )


@pytest.mark.asyncio
async def test_e1_unexpected_processing_failure_is_typed_without_raw_payload(
    monkeypatch: Any,
) -> None:
    a, c, g = await _e1_inputs(evidence=(_e1_item("E1-error"),))

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("sensitive-test-payload")

    monkeypatch.setattr(s, "_group_observed_evidence", fail)
    with pytest.raises(s.RCAScoringError) as exc:
        s.prepare_scoring_evidence(
            candidate_id=g.candidates[0].candidate_id,
            generation=g,
            admitted=a,
            context=c,
        )
    assert exc.value.failure.code == FailureCode.SCORING_FAILURE
    assert "sensitive-test-payload" not in str(
        exc.value
    ) and "sensitive-test-payload" not in repr(exc.value.failure.model_dump())


@pytest.mark.asyncio
async def test_e1_prepared_output_byte_ceiling_exact_boundary(monkeypatch: Any) -> None:
    a, c, g = await _e1_inputs(evidence=(_e1_item("E1-bytes"),))

    def call() -> s.PreparedScoringEvidence:
        return s.prepare_scoring_evidence(
            candidate_id=g.candidates[0].candidate_id,
            generation=g,
            admitted=a,
            context=c,
        )

    size = len(canonical(call().model_dump(mode="json")))
    monkeypatch.setattr(s, "MAX_ANALYSIS_BYTES", size)
    assert len(canonical(call().model_dump(mode="json"))) == size
    monkeypatch.setattr(s, "MAX_ANALYSIS_BYTES", size - 1)
    with pytest.raises(s.RCAScoringLimitError) as exc:
        call()
    assert exc.value.failure.code == FailureCode.LIMIT_EXCEEDED


@pytest.mark.asyncio
async def test_e1_opaque_provenance_cannot_carry_unredacted_secret_text() -> None:
    item = _e1_item("E1-secret").model_copy(
        update={"source_record_id": "sk-" + "A" * 32}
    )
    a, c, g = await _e1_inputs(evidence=(item,))
    with pytest.raises(s.RCAScoringError) as exc:
        s.prepare_scoring_evidence(
            candidate_id=g.candidates[0].candidate_id,
            generation=g,
            admitted=a,
            context=c,
        )
    assert exc.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "state,reason", [("missing", "MISSING_MEASUREMENT"), ("redacted", "REDACTED")]
)
async def test_e1_missing_measurement_is_not_a_known_zero(
    state: str, reason: str
) -> None:
    from app.rca.models import MissingReason

    support = _e1_item("E1-present")
    counter = _e1_item(
        "E1-incomplete-counter",
        category="counter.cpu_healthy",
        observed_value=None,
        missing_reason=MissingReason.REDACTED
        if state == "redacted"
        else MissingReason.NOT_OBSERVED,
        redacted=state == "redacted",
        unit=None if state == "redacted" else "percent",
    )
    prepared = _e1_prepare(await _e1_inputs(evidence=(support, counter)))
    availability = {a.component: a for a in prepared.unavailable_reasons}
    assert (
        not availability["contradiction"].available
        and availability["contradiction"].reason == reason
    )
    assert not any(g.role == "CONTRADICTION" for g in prepared.evidence_groups)
    assert {d.evidence_id: d for d in prepared.evidence_dispositions}[
        counter.evidence_id
    ].group_id is None


@pytest.mark.asyncio
async def test_e1_positive_counter_and_zero_measurement_survive_partial_coverage() -> (
    None
):
    support = _e1_item("E1-partial-support")
    counter = _e1_item(
        "E1-zero-counter", category="counter.cpu_healthy", observed_value=0.0
    )
    prepared = _e1_prepare(
        await _e1_inputs(
            evidence=(support, counter),
            coverage={"vm_truncated": True, "logs_available": False},
        )
    )
    assert all(a.available for a in prepared.unavailable_reasons)
    assert {g.role for g in prepared.evidence_groups} == {"SUPPORT", "CONTRADICTION"}


@pytest.mark.asyncio
async def test_e1_admitted_topology_failure_does_not_hide_operational_observations() -> (
    None
):
    import test_rca_candidates as f
    from app.rca.config import build_baseline_rca_policy

    age = build_baseline_rca_policy().freshness.max_topology_age_seconds + 1
    inputs = await _e1_inputs(
        evidence=(_e1_item("E1-topology-missing"),),
        admission={"topology_captured_at": f._EPOCH - timedelta(seconds=age)},
    )
    assert not inputs[0].topology_coverage.available
    prepared = _e1_prepare(inputs)
    assert all(a.available for a in prepared.unavailable_reasons)
    assert prepared.evidence_groups and not hasattr(prepared, "graph_coverage")


@pytest.mark.asyncio
async def test_e1_observed_deployment_uses_change_aware_policy_without_bonus() -> None:
    from app.rca.config import build_change_aware_rca_policy

    change = _e1_item(
        "E1-real-change", category="change.deployment_config", observed_value=1.0
    )
    counter = _e1_item(
        "E1-error-healthy",
        category="counter.error_rate_healthy",
        observed_value=0.001,
        unit="ratio",
    )
    prepared = _e1_prepare(
        await _e1_inputs(
            policy=build_change_aware_rca_policy(), evidence=(change, counter)
        ),
        category="bad_deployment_config",
    )
    assert {g.category.value for g in prepared.evidence_groups} == {
        "change.deployment_config",
        "counter.error_rate_healthy",
    }
    assert all(a.available for a in prepared.unavailable_reasons)
    assert not hasattr(prepared, "deployment_bonus")


@pytest.mark.asyncio
async def test_e1_disabled_change_provider_cannot_be_smuggled() -> None:
    a, c, g = await _e1_inputs(evidence=(_e1_item("E1-baseline"),))
    change = _e1_item(
        "E1-unapproved-change", category="change.deployment_config", observed_value=1.0
    )
    forged = c.model_copy(update={"evidence": (*c.evidence, change)})
    with pytest.raises(s.RCAScoringError) as exc:
        s.prepare_scoring_evidence(
            candidate_id=g.candidates[0].candidate_id,
            generation=g,
            admitted=a,
            context=forged,
        )
    assert exc.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.asyncio
async def test_e1_nonmember_preparation_does_not_borrow_primary_service_evidence() -> (
    None
):
    import test_rca_candidates as f

    member = _e1_item("E1-member")
    dependency = _e1_item(
        "E1-nonmember",
        service="payment-service",
        start_at=f._EPOCH + timedelta(seconds=245),
    )
    inputs = await _e1_inputs(evidence=(member, dependency))
    prepared = _e1_prepare(inputs, service="payment-service")
    assert prepared.temporal_onset == dependency.start_at
    rows = {d.evidence_id: d for d in prepared.evidence_dispositions}
    assert (
        rows[member.evidence_id].reason == "NOT_CANDIDATE_SERVICE"
        and rows[member.evidence_id].group_id is None
    )
    assert {
        eid for group in prepared.evidence_groups for eid in group.evidence_ids
    } == {dependency.evidence_id}


@pytest.mark.asyncio
async def test_e1_all_included_candidates_remain_preparable_beyond_top_k() -> None:
    evidence = tuple(
        _e1_item(
            f"E1-all-{service}",
            service=service,
            category="log.resource_exhaustion",
            observed_value=2.0,
        )
        for service in ("order-service", "payment-service")
    )
    a, c, g = await _e1_inputs(evidence=evidence)
    assert len(g.candidates) > a.policy.limits.top_k
    prepared = tuple(
        s.prepare_scoring_evidence(
            candidate_id=ca.candidate_id, generation=g, admitted=a, context=c
        )
        for ca in g.candidates
    )
    assert tuple(p.candidate_id for p in prepared) == tuple(
        ca.candidate_id for ca in g.candidates
    )
    assert all(len(p.evidence_dispositions) == len(c.evidence) for p in prepared)


@pytest.mark.asyncio
async def test_e1_full_256_id_family_does_not_drop_records() -> None:
    base = _e1_item("E1-cap")
    evidence = tuple(
        base.model_copy(update={"evidence_id": UUID(int=i + 1)}) for i in range(256)
    )
    prepared = _e1_prepare(await _e1_inputs(evidence=evidence))
    assert (
        len(prepared.evidence_groups) == 1
        and len(prepared.evidence_groups[0].evidence_ids) == 256
    )
    assert len(prepared.evidence_dispositions) == 256
    assert prepared.evidence_groups[0].representative_evidence_id == UUID(int=1)
    assert (
        sum(d.reason == "CORRELATED_COPY" for d in prepared.evidence_dispositions)
        == 255
    )


@pytest.mark.asyncio
async def test_e1_selected_evidence_budget_rejects_without_partial_result() -> None:
    import test_rca_candidates as f
    from app.rca.config import build_ablation_rca_policies

    policy = build_ablation_rca_policies()["budget_tight_variant"]
    base = _e1_item("E1-selected-cap")
    a, c, g = await _e1_inputs(policy=policy, evidence=(base,))
    over = f._make_context_for_policy(
        a,
        evidence=tuple(
            base.model_copy(update={"evidence_id": UUID(int=i + 1)}) for i in range(65)
        ),
    )
    with pytest.raises(s.RCAScoringLimitError) as exc:
        s.prepare_scoring_evidence(
            candidate_id=g.candidates[0].candidate_id,
            generation=g,
            admitted=a,
            context=over,
        )
    assert exc.value.failure.code == FailureCode.LIMIT_EXCEEDED


@pytest.mark.asyncio
async def test_e1_binds_detached_revalidated_context_snapshots(
    monkeypatch: Any,
) -> None:
    a, c, g = await _e1_inputs(evidence=(_e1_item("E1-detached"),))
    real = s.validate_candidate_generation_binding
    calls = []

    def binding(**kwargs: Any) -> Any:
        assert kwargs["context"] is not c and kwargs["admitted"] is not a
        assert kwargs["context"] == c and kwargs["admitted"] == a
        calls.append(True)
        return real(**kwargs)

    monkeypatch.setattr(s, "validate_candidate_generation_binding", binding)
    prepared = s.prepare_scoring_evidence(
        candidate_id=g.candidates[0].candidate_id, generation=g, admitted=a, context=c
    )
    assert calls == [True] and prepared.evidence_groups


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["candidate_id", "generation", "admitted", "context"])
async def test_e1_rejects_coercible_noncontract_entry_values(field: str) -> None:
    a, c, g = await _e1_inputs(evidence=(_e1_item("E1-types"),))
    kwargs = dict(
        candidate_id=g.candidates[0].candidate_id, generation=g, admitted=a, context=c
    )
    kwargs[field] = (
        str(kwargs[field]) if field == "candidate_id" else kwargs[field].model_dump()
    )
    with pytest.raises(s.RCAScoringError) as exc:
        s.prepare_scoring_evidence(**kwargs)
    assert exc.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.parametrize(
    "oracle", ORACLES["temporal_primitives"], ids=lambda o: o["id"]
)
def test_s1_temporal_primitive_frozen_oracles(oracle: dict) -> None:
    delta = oracle["delta_us"]
    onset = None if delta is None else NOW - timedelta(microseconds=delta)
    assert s._temporal_fraction(NOW, onset) == tuple(oracle["expected"])


@pytest.mark.parametrize("oracle", ORACLES["numeric"], ids=lambda o: o["id"])
def test_s1_exact_aggregation_primitive(oracle: dict) -> None:
    # These are arithmetic operands, never inputs to the runtime recipe factory.
    values = {name: tuple(oracle["expected"][name]) for name in WEIGHTS}
    with localcontext() as ctx:
        ctx.prec = 1
        ctx.rounding = ROUND_UP
        ctx.traps[Inexact] = True
        flags = ctx.flags.copy()
        assert str(s._component_score(values)) == oracle["expected"]["score"]
        assert ctx.flags == flags


def _s1_snapshot(nodes: list[str], edges: list[list[str]], external: tuple = ()) -> Any:
    from uuid import NAMESPACE_DNS, uuid5
    from app.correlation.topology import (
        DirectedTopologyEdge,
        TopologyServiceNode,
        TopologySnapshot,
        TopologyVersion,
    )
    from app.simulator.interfaces import DependencyType, ServiceType

    def sid(name: str) -> UUID:
        return uuid5(NAMESPACE_DNS, "aegisops.rca.scoring.a1/v1:" + name)

    return TopologySnapshot.create(
        version=TopologyVersion(topology_id=sid("topology"), topology_version="1.0"),
        nodes=[
            TopologyServiceNode(
                service_id=sid(n),
                name=n,
                service_type=ServiceType.EXTERNAL
                if n in external
                else ServiceType.GENERIC,
            )
            for n in nodes
        ],
        edges=[
            DirectedTopologyEdge(
                upstream_service_id=sid(a),
                downstream_service_id=sid(b),
                dependency_type=DependencyType.SYNC,
            )
            for a, b in edges
        ],
    )


@pytest.mark.parametrize("oracle", ORACLES["graph_coverage"], ids=lambda o: o["id"])
def test_s1_graph_primitives_against_independent_frozen_paths(oracle: dict) -> None:
    # Graph primitives deliberately separate missing-node/unavailable controls
    # from full-context admission. No model_construct bypass enters a public scorer.
    from types import SimpleNamespace as NS
    from uuid import NAMESPACE_DNS, uuid5

    def sid(name: str) -> UUID:
        return uuid5(NAMESPACE_DNS, "aegisops.rca.scoring.a1/v1:" + name)

    snapshot = _s1_snapshot(
        oracle["nodes"], oracle["edges"], oracle.get("external", ())
    )
    admitted = NS(
        topology_snapshot=snapshot,
        topology_staleness_reason=None,
        topology_coverage=NS(available=oracle.get("topology_available", True)),
        policy=NS(
            scoring=NS(unavailable_components=()),
            traversal=NS(max_hops=oracle["hops"], exclude_service_types=("external",)),
        ),
        rca_input=NS(
            source=NS(
                member_service_ids=tuple(sid(m) for m in oracle["members"]),
                topology=NS(snapshot_fingerprint=snapshot.snapshot_fingerprint),
            )
        ),
    )
    coverage = s._graph_coverage(
        sid(oracle["candidate"]), admitted, s._reverse_adjacency(admitted)
    )
    assert {
        row.member_service_id: row.minimum_depth for row in coverage.covered_members
    } == {sid(name): depth for name, depth in oracle["covered"].items()}
    assert coverage.missing_member_ids == tuple(
        sorted((sid(name) for name in oracle.get("missing", ())), key=str)
    )
    assert coverage.unavailable_reason == oracle.get("unavailable")
    value = (
        Fraction(len(coverage.covered_members), coverage.member_denominator)
        if coverage.available
        else Fraction(0)
    )
    assert value.as_integer_ratio() == tuple(oracle["expected"])


async def _s1_recipe(given: dict) -> tuple[Any, Any, Any, UUID]:
    """Expand ONLY declared runtime givens through real handoff/admission/generation."""
    import test_rca_candidates as f
    from app.rca.candidates import generate_candidates
    from app.rca.config import build_change_aware_rca_policy

    unknown = given.get("category") == "unknown_cause"
    count = given.get("members", 1)
    covered = given.get("covered", count)
    names = ["c"] if unknown else [f"m{i}" for i in range(count)]
    snapshot = _s1_snapshot(
        sorted(set(names + ["c"])), [[n, "c"] for n in names[:covered] if n != "c"]
    )
    category = given.get("compatible_category", "metric.cpu_saturation")
    deployment = category == "change.deployment_config"
    policy = build_change_aware_rca_policy() if deployment else None
    a = await f._admit_canonical(
        member_services=tuple(names), snapshot=snapshot, policy=policy
    )
    service = next(n.service_id for n in snapshot.nodes if n.name == "c")
    anchor = a.rca_input.source.started_at
    items = []
    if not unknown:
        start = anchor - timedelta(microseconds=given.get("onset_delta_us", 1))
        items.append(
            f._make_evidence(
                key="S1-support",
                service_id=service,
                category=category,
                start_at=start,
                end_at=start,
                source="OPERATIONAL_CHANGE" if deployment else "METRIC",
                provider="opensearch_changes" if deployment else "victoriametrics",
                unit="count" if deployment else "percent",
                observed_value=1.0 if deployment else 95.0,
            )
        )
        if given.get("healthy_counter", False) or given.get("counter_category"):
            items.append(
                f._make_evidence(
                    key="S1-counter",
                    service_id=service,
                    category="counter.error_rate_healthy"
                    if deployment
                    else "counter.cpu_healthy",
                    observed_value=0.001 if deployment else 10.0,
                    unit="ratio" if deployment else "percent",
                    start_at=anchor,
                    end_at=anchor,
                )
            )
    c = f._make_context_for_policy(a, evidence=tuple(items))
    g = generate_candidates(admitted=a, context=c)
    target = next(
        ca.candidate_id
        for ca in g.candidates
        if ca.service_id == service
        and ca.category
        == (
            "unknown_cause"
            if unknown
            else "bad_deployment_config"
            if deployment
            else "cpu_saturation"
        )
    )
    return a, c, g, target


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "oracle",
    [o for o in ORACLES["numeric"] if o["kind"] == "RUNTIME_RECIPE"],
    ids=lambda o: o["id"],
)
async def test_s1_complete_runtime_recipes_match_frozen_numeric_oracles(
    oracle: dict,
) -> None:
    a, c, g, target = await _s1_recipe(oracle["given"])
    before = tuple(canonical(x.model_dump(mode="json")) for x in (a, c, g))
    result = s.score_candidates(generation=g, admitted=a, context=c)
    row = next(row for row in result.candidate_ledgers if row.candidate_id == target)
    for name in WEIGHTS:
        assert getattr(row.components, name) == tuple(oracle["expected"][name])
    assert str(row.components.score) == oracle["expected"]["score"]
    assert row == s.score_candidate(
        candidate_id=target, generation=g, admitted=a, context=c
    )
    assert before == tuple(canonical(x.model_dump(mode="json")) for x in (a, c, g))
    raw = s.serialize_scoring_result(result)
    assert s.serialize_scoring_result(s.deserialize_scoring_result(raw)) == raw
    payload = json.loads(raw)
    fingerprint = payload.pop("scoring_fingerprint")
    assert hashlib.sha256(canonical(payload)).hexdigest() == fingerprint
    assert tuple(r.candidate_id for r in result.candidate_ledgers) == tuple(
        ca.candidate_id for ca in g.candidates
    )
    for contribution in row.contributions:
        assert Fraction(*contribution.signed_weighted_value) == WEIGHTS[
            contribution.component
        ] * Fraction(*contribution.value)
        for ref in contribution.source_refs:
            if ref.kind == "EVIDENCE":
                assert ref.fingerprint == next(
                    e.provenance_fingerprint
                    for e in c.evidence
                    if e.evidence_id == ref.id
                )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method",
    [
        "full_topology_rca",
        "full_topology_with_changes",
        "ablation_symptom_only",
        "ablation_time_symptom",
        "ablation_no_contradiction",
        "budget_tight_variant",
    ],
)
async def test_s1_policy_ablation_never_renormalizes(method: str) -> None:
    from app.rca.config import build_ablation_rca_policies

    policy = build_ablation_rca_policies()[method]
    a, c, g = await _e1_inputs(
        policy=policy,
        evidence=(
            _e1_item("S1-ablation"),
            _e1_item("S1-counter", category="counter.cpu_healthy", observed_value=10.0),
        ),
    )
    result = s.score_candidates(generation=g, admitted=a, context=c)
    assert len(result.candidate_ledgers) == 1
    row = result.candidate_ledgers[0]
    disabled = {v.value for v in policy.scoring.unavailable_components}
    values = {k: Fraction(0 if k in disabled else 1) for k in WEIGHTS}
    assert row.components.score == sum(WEIGHTS[k] * values[k] for k in WEIGHTS)
    assert set(row.components.unavailable) == disabled
    for contribution in row.contributions:
        assert (contribution.reason == "POLICY_DISABLED") == (
            contribution.component in disabled
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "coverage,reason",
    [
        ({"vm_available": False}, "MISSING_PROVIDER"),
        ({"vm_truncated": True}, "TRUNCATED_PROVIDER"),
    ],
)
async def test_s1_missing_counter_provider_preserves_positive_support(
    coverage: dict, reason: str
) -> None:
    a, c, g = await _e1_inputs(
        evidence=(
            _e1_item("S1-log", category="log.resource_exhaustion", observed_value=2.0),
        ),
        coverage=coverage,
    )
    result = s.score_candidates(generation=g, admitted=a, context=c)
    for row in result.candidate_ledgers:
        if row.components.symptom == (1, 1):
            counter = next(
                r for r in row.contributions if r.component == "contradiction"
            )
            assert counter.value == (0, 1) and counter.reason == reason
            assert row.components.score == Decimal("100.00")
    assert any(
        r.key
        == ("UNAVAILABLE" if reason == "MISSING_PROVIDER" else "PROVIDER_TRUNCATED")
        for r in result.context_limitations
    )


@pytest.mark.asyncio
async def test_s1_correlated_replay_and_contradiction_are_not_additive() -> None:
    base = _e1_item("S1-copy")
    healthy = _e1_item(
        "S1-healthy", category="counter.cpu_healthy", observed_value=10.0
    )
    values = []
    for evidence in (
        (base,),
        (base, base.model_copy(update={"evidence_id": UUID(int=1)})),
        (base, healthy),
        (base, healthy, healthy.model_copy(update={"evidence_id": UUID(int=2)})),
    ):
        a, c, g = await _e1_inputs(evidence=evidence)
        row = s.score_candidates(generation=g, admitted=a, context=c).candidate_ledgers[
            0
        ]
        values.append(row.components.score)
        assert len(row.evidence_dispositions) == len(evidence)
    assert values == [
        Decimal("100.00"),
        Decimal("100.00"),
        Decimal("70.00"),
        Decimal("70.00"),
    ]


@pytest.mark.asyncio
async def test_s1_all_candidates_beyond_top_k_and_exact_replay_bytes() -> None:
    items = tuple(
        _e1_item(
            "S1-" + service,
            service=service,
            category="log.resource_exhaustion",
            observed_value=2.0,
        )
        for service in ("order-service", "payment-service")
    )
    a, c, g = await _e1_inputs(evidence=items)
    assert len(g.candidates) > a.policy.limits.top_k
    before = s.score_candidates(generation=g, admitted=a, context=c)
    with localcontext() as ctx:
        ctx.prec = 1
        ctx.rounding = ROUND_UP
        ctx.traps[Inexact] = True
        flags = ctx.flags.copy()
        after = s.score_candidates(
            generation=g,
            admitted=a,
            context=c.model_copy(
                update={"evidence": c.evidence[::-1], "providers": c.providers[::-1]}
            ),
        )
        assert ctx.flags == flags
    assert s.serialize_scoring_result(before) == s.serialize_scoring_result(after)
    assert len(before.candidate_ledgers) == len(g.candidates)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutation", ["tenant", "policy", "generation", "physical", "type", "truth"]
)
async def test_s1_invalid_binding_and_physical_conflicts_fail_closed(
    mutation: str,
) -> None:
    base = _e1_item("S1-invalid")
    a, c, g = await _e1_inputs(evidence=(base,))
    if mutation == "tenant":
        c = c.model_copy(
            update={"source": c.source.model_copy(update={"tenant_id": UUID(int=2)})}
        )
    elif mutation == "policy":
        a = a.model_copy(update={"policy_fingerprint": "f" * 64})
    elif mutation == "generation":
        g = g.model_copy(update={"generation_fingerprint": "f" * 64})
    elif mutation == "physical":
        a, c, g = await _e1_inputs(
            evidence=(
                base,
                base.model_copy(
                    update={"evidence_id": UUID(int=1), "observed_value": 96.0}
                ),
            )
        )
    elif mutation == "type":
        c = c.model_dump()
    else:
        c = type(c).model_construct(**c.model_dump(), expected_root_cause="database")
    with pytest.raises(s.RCAScoringError) as exc:
        s.score_candidates(generation=g, admitted=a, context=c)
    assert exc.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.asyncio
async def test_s1_output_cap_and_unexpected_fault_are_typed(monkeypatch: Any) -> None:
    a, c, g = await _e1_inputs(evidence=(_e1_item("S1-cap"),))
    real = s._canonical_bytes

    def capped(payload: Any, limit: int) -> bytes:
        if isinstance(payload, dict) and "candidate_ledgers" in payload:
            raise s.BlastRadiusLimitError("test ceiling")
        return real(payload, limit)

    with monkeypatch.context() as m:
        m.setattr(s, "_canonical_bytes", capped)
        with pytest.raises(s.RCAScoringLimitError) as exc:
            s.score_candidates(generation=g, admitted=a, context=c)
        assert exc.value.failure.code == FailureCode.LIMIT_EXCEEDED

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("secret-original-error")

    monkeypatch.setattr(s, "_score_ledger", broken)
    with pytest.raises(s.RCAScoringError) as exc:
        s.score_candidates(generation=g, admitted=a, context=c)
    assert exc.value.failure.code == FailureCode.SCORING_FAILURE
    assert "secret-original-error" not in str(exc.value) and exc.value.__cause__ is None


@pytest.mark.asyncio
async def test_s1_stale_graph_retains_full_denominator_and_limitations() -> None:
    import test_rca_candidates as f

    a, c, g = await _e1_inputs(
        evidence=(_e1_item("S1-stale"),),
        admission={"topology_captured_at": f._EPOCH - timedelta(days=1)},
    )
    result = s.score_candidates(generation=g, admitted=a, context=c)
    row = result.candidate_ledgers[0]
    assert row.components.graph == (0, 1)
    assert row.graph_coverage.member_denominator == len(c.source.member_service_ids)
    assert row.graph_coverage.covered_members == ()
    assert row.graph_coverage.unavailable_reason == "TOPOLOGY_STALE"
    assert row.components.score == Decimal("70.00")
    assert any(
        r.source == "TOPOLOGY" and r.key == "TOPOLOGY_STALE"
        for r in result.context_limitations
    )


@pytest.mark.asyncio
async def test_s1_empty_generation_produces_bound_empty_result() -> None:
    a, c, g = await _e1_inputs(admission={"member_services": ("client",)})
    assert not g.candidates
    result = s.score_candidates(generation=g, admitted=a, context=c)
    assert result.candidate_ledgers == ()
    assert result.generation_fingerprint == g.generation_fingerprint
    assert result.source_context_fingerprint == c.context_fingerprint
    assert s.deserialize_scoring_result(s.serialize_scoring_result(result)) == result


@pytest.mark.asyncio
async def test_s1_assembly_entry_reuses_exact_bound_snapshot() -> None:
    from app.rca.config import RCAProviderId
    from app.rca.context import RCAContextAssemblyResult, RCAProviderDiagnostic

    a, c, g = await _e1_inputs(evidence=(_e1_item("S1-assembly"),))
    diagnostics = []
    for provider in a.policy.providers:
        topology = provider.provider == RCAProviderId.TOPOLOGY
        count = sum(e.provider == provider.provider.value for e in c.evidence)
        diagnostics.append(
            RCAProviderDiagnostic(
                provider=provider.provider,
                enabled=provider.enabled,
                requests_charged=int(provider.enabled and not topology),
                requests_dispatched=int(provider.enabled and not topology),
                raw_rows=count,
                retained_rows=count,
                response_bytes=128 if provider.enabled and not topology else 0,
                watermark_at=c.source.topology.captured_at if topology else None,
                watermark_status="FRESH" if topology else "NOT_REPORTED",
            )
        )
    assembly = RCAContextAssemblyResult(
        admitted=a,
        context=c,
        topology_source_kind="provided_snapshot",
        diagnostics=tuple(sorted(diagnostics, key=lambda d: d.provider.value)),
        failures=(),
        total_requests_charged=sum(d.requests_charged for d in diagnostics),
        total_response_bytes=sum(d.response_bytes for d in diagnostics),
        elapsed_assembly_ns=1_000_000,
    )
    expected = s.score_candidates(generation=g, admitted=a, context=c)
    assert s.score_candidates_from_assembly(generation=g, assembly=assembly) == expected
    for forged in (
        assembly.model_dump(),
        assembly.model_copy(update={"total_requests_charged": 99}),
    ):
        with pytest.raises(s.RCAScoringError) as exc:
            s.score_candidates_from_assembly(generation=g, assembly=forged)
        assert exc.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "candidate_id", ["00000000-0000-0000-0000-000000000001", UUID(int=2), None]
)
async def test_s1_single_candidate_rejects_coercion_or_missing_id(
    candidate_id: Any,
) -> None:
    a, c, g = await _e1_inputs(evidence=(_e1_item("S1-cid"),))
    with pytest.raises(s.RCAScoringError) as exc:
        s.score_candidate(
            candidate_id=candidate_id, generation=g, admitted=a, context=c
        )
    assert exc.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.asyncio
async def test_s1_full_family_retained_with_one_score_vote() -> None:
    base = _e1_item("S1-256")
    items = tuple(
        base.model_copy(update={"evidence_id": UUID(int=i + 1)}) for i in range(256)
    )
    a, c, g = await _e1_inputs(evidence=items)
    row = s.score_candidates(generation=g, admitted=a, context=c).candidate_ledgers[0]
    assert row.components.score == Decimal("100.00") and row.components.symptom == (
        1,
        1,
    )
    assert (
        len(row.evidence_dispositions)
        == len(row.evidence_groups[0].evidence_ids)
        == 256
    )
    assert all(
        len(r.evidence_ids) == 256
        for r in row.contributions
        if r.component in ("symptom", "temporal")
    )


@pytest.mark.asyncio
async def test_s1_earlier_real_onset_changes_temporal_but_representative_does_not() -> (
    None
):
    import test_rca_candidates as f

    late = _e1_item("S1-late", start_at=f._EPOCH + timedelta(seconds=250)).model_copy(
        update={"evidence_id": UUID(int=1)}
    )
    early = _e1_item("S1-early", start_at=f._EPOCH + timedelta(seconds=249)).model_copy(
        update={"evidence_id": UUID(int=2)}
    )
    scores = []
    for items in ((late,), (late, early)):
        a, c, g = await _e1_inputs(evidence=items)
        row = s.score_candidates(generation=g, admitted=a, context=c).candidate_ledgers[
            0
        ]
        scores.append(row.components.score)
        assert row.evidence_groups[0].representative_evidence_id == late.evidence_id
    assert scores == [Decimal("80.00"), Decimal("100.00")]


# ---------------------------------------------------------------------------
# Task 5.6-T1: Complete frozen numerical oracle, boundary, tie, replay,
# contradiction, missing-data, permutation, negative and metamorphic suite.
# ---------------------------------------------------------------------------

_T1_FORBIDDEN_WIRE_KEYS = frozenset(
    {
        "rank",
        "ranking",
        "confidence",
        "calibrated_probability",
        "probability",
        "causal_proof",
        "root_cause",
        "root_cause_proof",
        "expected_root_cause",
        "deployment_bonus",
        "llm_bonus",
    }
)


def _t1_hand_score(
    temporal: tuple[int, int],
    graph: tuple[int, int],
    symptom: tuple[int, int],
    contradiction: tuple[int, int],
) -> str:
    raw = (
        40 * Fraction(*temporal)
        + 30 * Fraction(*graph)
        + 30 * Fraction(*symptom)
        - 30 * Fraction(*contradiction)
    )
    clamped = max(Fraction(0), min(Fraction(100), raw))
    scaled = clamped * 100
    q, rem = divmod(scaled.numerator, scaled.denominator)
    if 2 * rem > scaled.denominator or (2 * rem == scaled.denominator and q % 2 == 1):
        q += 1
    return f"{q // 100}.{q % 100:02d}"


def _t1_walk_keys(obj: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            found.add(key)
            found.update(_t1_walk_keys(value))
    elif isinstance(obj, list):
        for item in obj:
            found.update(_t1_walk_keys(item))
    return found


def _t1_assert_complete_result(
    value: s.ScoringResult, admitted: Any, context: Any, generation: Any
) -> bytes:
    raw = s.serialize_scoring_result(value)
    assert s.serialize_scoring_result(s.deserialize_scoring_result(raw)) == raw
    payload = json.loads(raw)
    assert not (_t1_walk_keys(payload) & _T1_FORBIDDEN_WIRE_KEYS)
    digest = payload.pop("scoring_fingerprint")
    assert hashlib.sha256(canonical(payload)).hexdigest() == digest
    assert value.scoring_fingerprint == digest
    assert (
        s.validate_scoring_binding(
            result=value, generation=generation, admitted=admitted, context=context
        )
        == value
    )
    assert tuple(r.candidate_id for r in value.candidate_ledgers) == tuple(
        c.candidate_id for c in generation.candidates
    )
    for row in value.candidate_ledgers:
        assert (
            s.score_candidate(
                candidate_id=row.candidate_id,
                generation=generation,
                admitted=admitted,
                context=context,
            )
            == row
        )
        assert len(row.contributions) == 4
        assert tuple(c.component for c in row.contributions) == tuple(sorted(WEIGHTS))
        assert len(row.evidence_dispositions) == len(context.evidence)
        rejected = {
            a.key: a.reason
            for a in row.assumption_dispositions
            if a.disposition == "REJECTED_INFERENCE"
        }
        assert rejected == REJECTIONS
        expected_str = _t1_hand_score(
            row.components.temporal,
            row.components.graph,
            row.components.symptom,
            row.components.contradiction,
        )
        assert str(row.components.score) == expected_str
        for contrib in row.contributions:
            assert Fraction(*contrib.signed_weighted_value) == WEIGHTS[
                contrib.component
            ] * Fraction(*contrib.value)
    return raw


def _t1_forward_bfs_covered(
    nodes: list[str],
    edges: list[list[str]],
    external: tuple[str, ...],
    candidate: str,
    members: list[str],
    hops: int,
) -> dict[str, int]:
    """Independent forward-from-member reachability formulation."""
    from collections import deque

    allowed = set(nodes) - set(external)
    allowed_edges = [(u, v) for u, v in edges if u in allowed and v in allowed]
    covered: dict[str, int] = {}
    for member in members:
        if member not in allowed:
            continue
        queue: deque[tuple[str, int]] = deque([(member, 0)])
        seen = {member}
        while queue:
            node, depth = queue.popleft()
            if node == candidate:
                covered[member] = depth
                break
            if depth == hops:
                continue
            for u, v in allowed_edges:
                if u == node and v not in seen:
                    seen.add(v)
                    queue.append((v, depth + 1))
    return covered


@pytest.mark.parametrize("oracle", ORACLES["numeric"], ids=lambda o: o["id"])
def test_t1_hand_calculated_numeric_oracles_all_28(oracle: dict) -> None:
    expected = oracle["expected"]
    hand = _t1_hand_score(
        tuple(expected["temporal"]),
        tuple(expected["graph"]),
        tuple(expected["symptom"]),
        tuple(expected["contradiction"]),
    )
    assert hand == expected["score"]
    operands = {k: tuple(expected[k]) for k in WEIGHTS}
    assert str(s._component_score(operands)) == expected["score"]
    if "raw_graph" in oracle["given"]:
        raw_g = tuple(oracle["given"]["raw_graph"])
        with pytest.raises(ValueError, match="reduced"):
            s._component_score({**operands, "graph": raw_g})
        reduced_g = Fraction(*raw_g).as_integer_ratio()
        assert reduced_g == tuple(expected["graph"])
        assert (
            str(s._component_score({**operands, "graph": reduced_g}))
            == expected["score"]
        )


async def _t1_runtime_numeric_case(oracle_id: str) -> tuple[Any, Any, Any, UUID]:
    """Build operational inputs ONLY from declared givens/scenarios (never expected)."""
    import test_rca_candidates as f
    from app.rca.config import build_ablation_rca_policies

    by_id = {o["id"]: o for o in ORACLES["numeric"]}
    oracle = by_id[oracle_id]
    if oracle["kind"] == "RUNTIME_RECIPE":
        return await _s1_recipe(oracle["given"])

    if oracle_id == "N07":
        raise AssertionError(
            "N07 is an AGGREGATE_ARITHMETIC primitive, not a runtime recipe"
        )

    if oracle_id in {"N11", "N12", "N13", "N14", "N19", "N20", "N28"}:
        specs: dict[str, dict[str, Any]] = {
            "N11": {"onset_delta_us": -1, "members": 16, "covered": 1},
            "N12": {"onset_delta_us": -1, "members": 16, "covered": 3},
            "N13": {"onset_delta_us": -1, "members": 16, "covered": 7},
            "N14": {"onset_delta_us": -1, "members": 16, "covered": 9},
            "N19": {"onset_delta_us": 1, "members": 2, "covered": 1},
            "N20": {
                "onset_delta_us": 1,
                "members": 2,
                "covered": 1,
                "counter_category": "counter.cpu_healthy",
            },
            "N28": {"onset_delta_us": -1, "members": 6, "covered": 2},
        }
        return await _s1_recipe(specs[oracle_id])

    if oracle_id in {"N21", "N22", "N23"}:
        policy_key = {
            "N21": "ablation_symptom_only",
            "N22": "ablation_time_symptom",
            "N23": "ablation_no_contradiction",
        }[oracle_id]
        policy = build_ablation_rca_policies()[policy_key]
        items: list[Any] = [_e1_item(f"T1-{oracle_id}-support")]
        if oracle_id == "N23":
            items.append(
                _e1_item(
                    f"T1-{oracle_id}-counter",
                    category="counter.cpu_healthy",
                    observed_value=10.0,
                )
            )
        a, c, g = await _e1_inputs(policy=policy, evidence=tuple(items))
        target = next(
            ca.candidate_id for ca in g.candidates if ca.category == "cpu_saturation"
        )
        return a, c, g, target

    if oracle_id == "N26":
        a, c, g = await _e1_inputs(
            evidence=(
                _e1_item(
                    "T1-N26-log",
                    category="log.resource_exhaustion",
                    observed_value=2.0,
                ),
            ),
            coverage={"vm_available": False},
        )
        target = next(
            ca.candidate_id for ca in g.candidates if ca.category == "cpu_saturation"
        )
        return a, c, g, target

    if oracle_id == "N27":
        a, c, g = await _e1_inputs(
            admission={"topology_captured_at": f._EPOCH - timedelta(days=1)}
        )
        target = next(
            ca.candidate_id for ca in g.candidates if ca.category == "unknown_cause"
        )
        return a, c, g, target

    raise AssertionError(f"Unexpected runtime numeric oracle id: {oracle_id}")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "oracle_id",
    [
        "N01",
        "N02",
        "N03",
        "N04",
        "N05",
        "N06",
        "N08",
        "N09",
        "N10",
        "N11",
        "N12",
        "N13",
        "N14",
        "N19",
        "N20",
        "N21",
        "N22",
        "N23",
        "N24",
        "N25",
        "N26",
        "N27",
        "N28",
    ],
)
async def test_t1_runtime_numeric_oracles_complete_ledgers(oracle_id: str) -> None:
    expected = next(o["expected"] for o in ORACLES["numeric"] if o["id"] == oracle_id)
    a, c, g, target = await _t1_runtime_numeric_case(oracle_id)
    scored = s.score_candidates(generation=g, admitted=a, context=c)
    _t1_assert_complete_result(scored, a, c, g)
    row = next(r for r in scored.candidate_ledgers if r.candidate_id == target)
    for name in WEIGHTS:
        assert getattr(row.components, name) == tuple(expected[name])
    assert str(row.components.score) == expected["score"]
    if "unavailable" in expected:
        assert list(row.components.unavailable) == expected["unavailable"]
    if oracle_id == "N28":
        assert row.graph_coverage.member_denominator == 6
        assert len(row.graph_coverage.covered_members) == 2
        assert row.components.graph == (1, 3)


@pytest.mark.asyncio
async def test_t1_tie_candidates_n17_n18_preserve_identity_order_without_ranking() -> (
    None
):
    import test_rca_candidates as f
    from app.rca.candidates import generate_candidates

    # Two distinct candidates (svc-a, svc-b), each covering 1 of 2 members with simultaneous onset.
    snapshot = _s1_snapshot(
        ["m0", "m1", "svc-a", "svc-b"], [["m0", "svc-a"], ["m1", "svc-b"]]
    )
    a = await f._admit_canonical(member_services=("m0", "m1"), snapshot=snapshot)
    sid_a = next(n.service_id for n in snapshot.nodes if n.name == "svc-a")
    sid_b = next(n.service_id for n in snapshot.nodes if n.name == "svc-b")
    anchor = a.rca_input.source.started_at
    items = (
        f._make_evidence(
            key="T1-N17",
            service_id=sid_a,
            category="metric.cpu_saturation",
            start_at=anchor,
            end_at=anchor,
            observed_value=95.0,
        ),
        f._make_evidence(
            key="T1-N18",
            service_id=sid_b,
            category="metric.cpu_saturation",
            start_at=anchor,
            end_at=anchor,
            observed_value=95.0,
        ),
    )
    c = f._make_context_for_policy(a, evidence=items)
    g = generate_candidates(admitted=a, context=c)
    scored = s.score_candidates(generation=g, admitted=a, context=c)
    _t1_assert_complete_result(scored, a, c, g)
    tied = [
        r
        for r in scored.candidate_ledgers
        if r.candidate_id
        in {
            ca.candidate_id
            for ca in g.candidates
            if ca.service_id in {sid_a, sid_b} and ca.category == "cpu_saturation"
        }
    ]
    assert len(tied) == 2
    for row in tied:
        assert row.components.temporal == (1, 2)
        assert row.components.graph == (1, 2)
        assert row.components.symptom == (1, 1)
        assert row.components.contradiction == (0, 1)
        assert str(row.components.score) == "65.00"
    # Canonical identity ordering (service_id, category) is preserved without tie-break ranking.
    expected_order = [
        ca.candidate_id
        for ca in sorted(g.candidates, key=lambda ca: (str(ca.service_id), ca.category))
    ]
    assert [r.candidate_id for r in scored.candidate_ledgers] == expected_order


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "oracle", ORACLES["temporal_primitives"], ids=lambda o: o["id"]
)
async def test_t1_temporal_boundary_oracles_primitive_and_runtime(oracle: dict) -> None:
    delta = oracle["delta_us"]
    onset = None if delta is None else NOW - timedelta(microseconds=delta)
    assert s._temporal_fraction(NOW, onset) == tuple(oracle["expected"])

    if oracle["id"] == "T01":
        # T01 (>300s) is a primitive oracle; full context must reject out-of-window smuggling (X23).
        a, c, g = await _e1_inputs(evidence=(_e1_item("T1-T01-base"),))
        anchor = c.source.started_at
        stale_time = anchor - timedelta(microseconds=delta)
        stale_item = c.evidence[0].model_copy(
            update={"start_at": stale_time, "end_at": stale_time}
        )
        forged_c = c.model_copy(update={"evidence": (stale_item,)})
        with pytest.raises(s.RCAScoringError) as exc:
            s.score_candidates(generation=g, admitted=a, context=forged_c)
        assert exc.value.failure.stage == "SCORING"
        assert exc.value.failure.code == FailureCode.INVALID_HANDOFF
        return

    if delta is None:
        a, c, g, target = await _s1_recipe(
            {"category": "unknown_cause", "candidate_is_member": True, "members": 1}
        )
    else:
        a, c, g, target = await _s1_recipe(
            {"onset_delta_us": delta, "members": 1, "covered": 1}
        )
    scored = s.score_candidates(generation=g, admitted=a, context=c)
    _t1_assert_complete_result(scored, a, c, g)
    row = next(r for r in scored.candidate_ledgers if r.candidate_id == target)
    assert row.components.temporal == tuple(oracle["expected"])
    t_contrib = next(r for r in row.contributions if r.component == "temporal")
    if delta is None:
        assert t_contrib.availability == "UNAVAILABLE"
        assert t_contrib.reason == "NO_APPLICABLE_RULE"
    elif delta == 0:
        assert t_contrib.availability == "AVAILABLE"
        assert t_contrib.reason == "SIMULTANEOUS_ONSET"
    elif 0 < delta <= 300_000_000:
        assert t_contrib.availability == "AVAILABLE"
        assert t_contrib.reason == "OBSERVED_ONSET"
    else:
        assert t_contrib.availability == "AVAILABLE"
        assert t_contrib.reason == "LATE_OR_STALE_ONSET"


@pytest.mark.asyncio
@pytest.mark.parametrize("oracle", ORACLES["graph_coverage"], ids=lambda o: o["id"])
async def test_t1_graph_coverage_oracles_independent_and_runtime(oracle: dict) -> None:
    import test_rca_candidates as f
    from app.rca.candidates import generate_candidates
    from app.rca.config import (
        RCAPolicyConfig,
        RCATraversalPolicy,
        build_ablation_rca_policies,
        default_compatibility_map,
        default_symptom_rules,
        _providers_for,
    )

    # Independent forward-from-member check (alternative formulation to reverse BFS).
    if oracle.get("topology_available", True) and not oracle.get("missing"):
        ind_covered = _t1_forward_bfs_covered(
            oracle["nodes"],
            oracle["edges"],
            tuple(oracle.get("external", ())),
            oracle["candidate"],
            oracle["members"],
            oracle["hops"],
        )
        assert ind_covered == oracle["covered"]
        assert Fraction(
            len(ind_covered), len(oracle["members"])
        ).as_integer_ratio() == tuple(oracle["expected"])

    if oracle["id"] == "G07":
        # Missing member is rejected by graph admission; primitive graph coverage verifies MEMBER_ABSENT.
        return

    snapshot = _s1_snapshot(
        oracle["nodes"], oracle["edges"], tuple(oracle.get("external", ()))
    )
    hops = oracle["hops"]
    if hops == 1:
        policy = build_ablation_rca_policies()["budget_tight_variant"]
    elif hops == 0:
        policy = RCAPolicyConfig(
            policy_version="rca-policy/1.0-baseline",
            traversal=RCATraversalPolicy(max_hops=0, max_nodes_per_path=1),
            providers=_providers_for(changes_enabled=False, changes_cap=0),
            symptom_rules=default_symptom_rules(),
            compatibility_map=default_compatibility_map(),
        )
    else:
        policy = None

    captured_at = (
        f._EPOCH - timedelta(days=1)
        if not oracle.get("topology_available", True)
        else f._EPOCH
    )
    a = await f._admit_canonical(
        member_services=tuple(oracle["members"]),
        snapshot=snapshot,
        policy=policy,
        topology_captured_at=captured_at,
    )
    sid_by_name = {n.name: n.service_id for n in snapshot.nodes}
    cand_sid = sid_by_name[oracle["candidate"]]
    anchor = a.rca_input.source.started_at
    ev = f._make_evidence(
        key=f"T1-{oracle['id']}-cpu",
        service_id=cand_sid,
        category="metric.cpu_saturation",
        start_at=anchor - timedelta(seconds=1),
        end_at=anchor - timedelta(seconds=1),
        observed_value=95.0,
    )
    c = f._make_context_for_policy(a, evidence=(ev,))
    g = generate_candidates(admitted=a, context=c)
    scored = s.score_candidates(generation=g, admitted=a, context=c)
    _t1_assert_complete_result(scored, a, c, g)
    matching = [
        ca
        for ca in g.candidates
        if ca.service_id == cand_sid and ca.category == "cpu_saturation"
    ]
    if not matching:
        # When candidate is unreachable from members under the admitted topology (G02/G08/G11),
        # candidate generation rightly excludes non-eligible nonmembers; verify via _graph_coverage.
        cov = s._graph_coverage(cand_sid, a, s._reverse_adjacency(a))
        assert cov.covered_members == ()
        assert Fraction(0, cov.member_denominator).as_integer_ratio() == tuple(
            oracle["expected"]
        )
        return

    row = next(
        r
        for r in scored.candidate_ledgers
        if r.candidate_id == matching[0].candidate_id
    )
    assert row.components.graph == tuple(oracle["expected"])
    assert row.graph_coverage.member_denominator == len(oracle["members"])
    assert {
        m.member_service_id: m.minimum_depth for m in row.graph_coverage.covered_members
    } == {sid_by_name[name]: depth for name, depth in oracle["covered"].items()}
    if not oracle.get("topology_available", True):
        assert not row.graph_coverage.available
        assert row.graph_coverage.unavailable_reason == "TOPOLOGY_STALE"


@pytest.mark.asyncio
@pytest.mark.parametrize("oracle", ORACLES["availability"], ids=lambda o: o["id"])
async def test_t1_availability_oracles_a01_through_a06(oracle: dict) -> None:
    import test_rca_candidates as f
    from app.rca.config import build_ablation_rca_policies

    oid = oracle["id"]
    if oid == "A01":
        a, c, g = await _e1_inputs(evidence=(_e1_item("T1-A01-cpu"),))
        cat = "cpu_saturation"
    elif oid == "A02":
        a, c, g = await _e1_inputs(
            evidence=(
                _e1_item(
                    "T1-A02-log", category="log.resource_exhaustion", observed_value=2.0
                ),
            ),
            coverage={"vm_available": False},
        )
        cat = "cpu_saturation"
    elif oid == "A03":
        a, c, g = await _e1_inputs()
        cat = "unknown_cause"
    elif oid == "A04":
        a, c, g = await _e1_inputs(
            evidence=(_e1_item("T1-A04-cpu"),),
            admission={"topology_captured_at": f._EPOCH - timedelta(days=1)},
        )
        cat = "cpu_saturation"
    elif oid == "A05":
        a, c, g = await _e1_inputs(
            policy=build_ablation_rca_policies()["ablation_symptom_only"],
            evidence=(_e1_item("T1-A05-cpu"),),
        )
        cat = "cpu_saturation"
    elif oid == "A06":
        a, c, g = await _e1_inputs(
            evidence=(
                _e1_item(
                    "T1-A06-log", category="log.resource_exhaustion", observed_value=2.0
                ),
            ),
            coverage={"vm_truncated": True},
        )
        cat = "cpu_saturation"
    else:
        raise AssertionError(f"Unknown availability oracle {oid}")

    scored = s.score_candidates(generation=g, admitted=a, context=c)
    _t1_assert_complete_result(scored, a, c, g)
    target = next(ca.candidate_id for ca in g.candidates if ca.category == cat)
    row = next(r for r in scored.candidate_ledgers if r.candidate_id == target)
    avail = sorted(
        r.component for r in row.contributions if r.availability == "AVAILABLE"
    )
    unavail = sorted(
        r.component for r in row.contributions if r.availability == "UNAVAILABLE"
    )
    assert avail == oracle["expected_available"]
    assert unavail == oracle["expected_unavailable"]
    assert list(row.components.unavailable) == oracle["expected_unavailable"]
    if "C" in oracle:
        assert row.components.contradiction == tuple(oracle["C"])


@pytest.mark.asyncio
@pytest.mark.parametrize("oracle", ORACLES["negative_contracts"], ids=lambda o: o["id"])
async def test_t1_negative_contract_oracles_x01_through_x25(
    oracle: dict, monkeypatch: Any
) -> None:
    oid = oracle["id"]
    expected_code = FailureCode(oracle["expected_code"])
    base = _e1_item(f"T1-{oid}-base")
    a, c, g = await _e1_inputs(evidence=(base,))
    valid_scored = s.score_candidates(generation=g, admitted=a, context=c)
    valid_raw = s.serialize_scoring_result(valid_scored)

    def _run_case() -> Any:
        if oid == "X01":
            mut = c.model_copy(
                update={
                    "source": c.source.model_copy(update={"tenant_id": UUID(int=99)})
                }
            )
            return s.score_candidates(generation=g, admitted=a, context=mut)
        if oid == "X02":
            mut = c.model_copy(
                update={
                    "source": c.source.model_copy(update={"environment": "staging"})
                }
            )
            return s.score_candidates(generation=g, admitted=a, context=mut)
        if oid == "X03":
            mut = c.model_copy(update={"context_fingerprint": "f" * 64})
            return s.score_candidates(generation=g, admitted=a, context=mut)
        if oid == "X04":
            mut = g.model_copy(update={"generation_fingerprint": "f" * 64})
            return s.score_candidates(generation=mut, admitted=a, context=c)
        if oid == "X05":
            bad_policy = a.policy.model_copy(
                update={"policy_version": "rca-policy/9.9-unsupported"}
            )
            mut = a.model_copy(update={"policy": bad_policy})
            return s.score_candidates(generation=g, admitted=mut, context=c)
        if oid == "X06":
            payload = json.loads(valid_raw)
            payload["candidate_ledgers"][0]["components"]["temporal"] = [True, 1]
            return s.deserialize_scoring_result(canonical(payload))
        if oid == "X07":
            mut = c.model_copy(
                update={
                    "evidence": (
                        base.model_copy(update={"observed_value": float("nan")}),
                    )
                }
            )
            return s.score_candidates(generation=g, admitted=a, context=mut)
        if oid == "X08":
            mut = c.model_copy(
                update={
                    "evidence": (
                        base.model_copy(update={"observed_value": float("inf")}),
                    )
                }
            )
            return s.score_candidates(generation=g, admitted=a, context=mut)
        if oid == "X09":
            payload = json.loads(valid_raw)
            payload["candidate_ledgers"][0]["components"]["graph"] = [0, 0]
            return s.deserialize_scoring_result(canonical(payload))
        if oid == "X10":
            mut = c.model_copy(
                update={"evidence": (base.model_copy(update={"unit": "ratio"}),)}
            )
            return s.score_candidates(generation=g, admitted=a, context=mut)
        if oid == "X11":
            mut = c.model_copy(
                update={
                    "evidence": (
                        base.model_copy(update={"provider": "opensearch_logs"}),
                    )
                }
            )
            return s.score_candidates(generation=g, admitted=a, context=mut)
        if oid == "X12":
            mut = c.model_copy(update={"evidence": (base, base)})
            return s.score_candidates(generation=g, admitted=a, context=mut)
        if oid == "X13":
            conflict = base.model_copy(
                update={"evidence_id": UUID(int=44), "observed_value": 12.0}
            )
            mut = c.model_copy(
                update={
                    "evidence": tuple(
                        sorted((base, conflict), key=lambda e: str(e.evidence_id))
                    )
                }
            )
            return s.score_candidates(generation=g, admitted=a, context=mut)
        if oid == "X14":
            bad_cand = g.candidates[0].model_copy(
                update={"supporting_evidence": (UUID(int=777),)}
            )
            mut = g.model_copy(update={"candidates": (bad_cand,)})
            return s.score_candidates(generation=mut, admitted=a, context=c)
        if oid == "X15":
            foreign = _e1_item("T1-X15-foreign", service="payment-service")
            mut_c = c.model_copy(
                update={
                    "evidence": tuple(
                        sorted((base, foreign), key=lambda e: str(e.evidence_id))
                    )
                }
            )
            bad_cand = g.candidates[0].model_copy(
                update={"supporting_evidence": (foreign.evidence_id,)}
            )
            mut_g = g.model_copy(update={"candidates": (bad_cand,)})
            return s.score_candidates(generation=mut_g, admitted=a, context=mut_c)
        if oid == "X16":
            payload = json.loads(valid_raw)
            payload["candidate_ledgers"][0]["confidence"] = "0.99"
            return s.deserialize_scoring_result(canonical(payload))
        if oid == "X17":
            dup = b'{"schema_version":"rca-scoring/1.0","schema_version":"rca-scoring/1.0"}'
            return s.deserialize_scoring_result(dup)
        if oid == "X18":
            forged_item = type(base).model_construct(
                **{**base.model_dump(), "observed_value": float("nan")}
            )
            mut = c.model_copy(update={"evidence": (forged_item,)})
            return s.score_candidates(generation=g, admitted=a, context=mut)
        if oid == "X19":
            return s.deserialize_scoring_result(b" " * (4 * 1024 * 1024 + 1))
        if oid == "X20":
            # Drop disposition ID relative to bound context and re-sign; binding must reject.
            row = valid_scored.candidate_ledgers[0]
            dropped_contribs = tuple(
                r.model_copy(
                    update={
                        "evidence_ids": (),
                        "group_ids": (),
                        "source_refs": tuple(
                            sr for sr in r.source_refs if sr.kind != "EVIDENCE"
                        ),
                    }
                )
                for r in row.contributions
            )
            dropped_row = row.model_copy(
                update={
                    "evidence_dispositions": (),
                    "evidence_groups": (),
                    "contributions": dropped_contribs,
                }
            )
            data = _r1_fields(valid_scored)
            data["candidate_ledgers"] = (dropped_row,)
            resigned = s.ScoringResult.create(**data)
            return s.validate_scoring_binding(
                result=resigned, generation=g, admitted=a, context=c
            )
        if oid == "X21":
            payload = json.loads(valid_raw)
            payload["candidate_ledgers"][0]["contributions"] = payload[
                "candidate_ledgers"
            ][0]["contributions"][:3]
            return s.deserialize_scoring_result(canonical(payload))
        if oid == "X22":
            payload = json.loads(valid_raw)
            payload["candidate_ledgers"][0]["components"]["score"] = "-0.00"
            return s.deserialize_scoring_result(canonical(payload))
        if oid == "X23":
            old_ts = c.source.started_at - timedelta(seconds=300, microseconds=1)
            old_item = base.model_copy(update={"start_at": old_ts, "end_at": old_ts})
            mut = c.model_copy(update={"evidence": (old_item,)})
            return s.score_candidates(generation=g, admitted=a, context=mut)
        if oid == "X24":
            change = _e1_item(
                "T1-X24-smuggled-change",
                category="change.deployment_config",
                observed_value=1.0,
            )
            mut = c.model_copy(
                update={
                    "evidence": tuple(
                        sorted((base, change), key=lambda e: str(e.evidence_id))
                    )
                }
            )
            return s.score_candidates(generation=g, admitted=a, context=mut)
        if oid == "X25":

            def explode(*args: Any, **kwargs: Any) -> Any:
                raise RuntimeError("sensitive-internal-secret-x25")

            monkeypatch.setattr(s, "_score_ledger", explode)
            return s.score_candidates(generation=g, admitted=a, context=c)
        raise AssertionError(f"Unhandled negative contract {oid}")

    expected_exc = (
        s.RCAScoringLimitError
        if expected_code == FailureCode.LIMIT_EXCEEDED
        else s.RCAScoringError
    )
    with pytest.raises(expected_exc) as exc:
        _run_case()
    assert exc.value.failure.stage == oracle["expected_stage"]
    assert exc.value.failure.code == expected_code
    assert exc.value.failure.recoverable is False
    if oid == "X25":
        assert "sensitive-internal-secret-x25" not in str(exc.value)
        assert exc.value.__cause__ is None


@pytest.mark.asyncio
async def test_t1_metamorphic_m01_permutation_invariance() -> None:
    import test_rca_candidates as f
    from app.rca.candidates import generate_candidates

    snapshot = _s1_snapshot(
        ["c1", "c2", "m1", "m2"],
        [["m1", "c1"], ["m2", "c1"], ["m2", "c2"]],
    )
    a = await f._admit_canonical(member_services=("m1", "m2"), snapshot=snapshot)
    sid = {n.name: n.service_id for n in snapshot.nodes}
    anchor = a.rca_input.source.started_at
    items = (
        f._make_evidence(
            key="T1-M01-a",
            service_id=sid["c1"],
            category="metric.cpu_saturation",
            start_at=anchor - timedelta(seconds=10),
            end_at=anchor - timedelta(seconds=10),
        ),
        f._make_evidence(
            key="T1-M01-b",
            service_id=sid["c2"],
            category="metric.cpu_saturation",
            start_at=anchor - timedelta(seconds=5),
            end_at=anchor - timedelta(seconds=5),
        ),
        f._make_evidence(
            key="T1-M01-c",
            service_id=sid["c1"],
            category="log.resource_exhaustion",
            source="LOG",
            provider="opensearch_logs",
            unit="count",
            observed_value=3.0,
            start_at=anchor - timedelta(seconds=2),
            end_at=anchor - timedelta(seconds=2),
        ),
    )
    c = f._make_context_for_policy(a, evidence=items)
    g = generate_candidates(admitted=a, context=c)
    base = s.score_candidates(generation=g, admitted=a, context=c)
    raw_base = _t1_assert_complete_result(base, a, c, g)

    perm_a = a.model_copy(
        update={
            "topology_snapshot": a.topology_snapshot.model_copy(
                update={
                    "nodes": a.topology_snapshot.nodes[::-1],
                    "edges": a.topology_snapshot.edges[::-1],
                }
            )
        }
    )
    perm_c = c.model_copy(
        update={"evidence": c.evidence[::-1], "providers": c.providers[::-1]}
    )
    perm_res = s.score_candidates(generation=g, admitted=perm_a, context=perm_c)
    assert s.serialize_scoring_result(perm_res) == raw_base
    assert perm_res.scoring_fingerprint == base.scoring_fingerprint


@pytest.mark.asyncio
async def test_t1_metamorphic_m02_replay_identical_bytes() -> None:
    a, c, g, _ = await _s1_recipe(ORACLES["numeric"][0]["given"])
    first = s.serialize_scoring_result(
        s.score_candidates(generation=g, admitted=a, context=c)
    )
    second = s.serialize_scoring_result(
        s.score_candidates(generation=g, admitted=a, context=c)
    )
    reloaded = s.serialize_scoring_result(s.deserialize_scoring_result(first))
    assert first == second == reloaded


@pytest.mark.asyncio
async def test_t1_metamorphic_m03_correlated_support_copies_no_gain() -> None:
    base = _e1_item("T1-M03-copy")
    a1, c1, g1 = await _e1_inputs(evidence=(base,))
    r1 = s.score_candidates(generation=g1, admitted=a1, context=c1).candidate_ledgers[0]

    copies = tuple(
        base.model_copy(
            update={
                "evidence_id": UUID(int=100 + i),
                "source_record_id": f"rec-T1-M03-copy-{i}",
            }
        )
        for i in range(1, 6)
    )
    a2, c2, g2 = await _e1_inputs(evidence=(base, *copies))
    scored2 = s.score_candidates(generation=g2, admitted=a2, context=c2)
    _t1_assert_complete_result(scored2, a2, c2, g2)
    r2 = scored2.candidate_ledgers[0]
    for name in WEIGHTS:
        assert getattr(r2.components, name) == getattr(r1.components, name)
    assert r2.components.score == r1.components.score
    assert len(r2.evidence_groups) == 1
    assert len(r2.evidence_groups[0].evidence_ids) == 6
    assert sum(d.reason == "CORRELATED_COPY" for d in r2.evidence_dispositions) == 5


@pytest.mark.asyncio
async def test_t1_metamorphic_m04_log_count_amplification_no_gain() -> None:
    scores = []
    for count in (1.0, 10.0, 10000.0):
        item = _e1_item(
            "T1-M04-log", category="log.resource_exhaustion", observed_value=count
        )
        a, c, g = await _e1_inputs(evidence=(item,))
        row = next(
            r
            for r in s.score_candidates(
                generation=g, admitted=a, context=c
            ).candidate_ledgers
            if r.candidate_id
            == next(
                ca.candidate_id
                for ca in g.candidates
                if ca.category == "cpu_saturation"
            )
        )
        scores.append(
            (row.components.symptom, row.components.contradiction, row.components.score)
        )
    assert scores == [((1, 1), (0, 1), Decimal("100.00"))] * 3


@pytest.mark.asyncio
async def test_t1_metamorphic_m05_multi_category_provider_support_no_extra_vote() -> (
    None
):
    cpu = _e1_item("T1-M05-cpu")
    log = _e1_item(
        "T1-M05-log",
        category="log.resource_exhaustion",
        observed_value=5.0,
        start_at=cpu.start_at,
        end_at=cpu.end_at,
    )
    a1, c1, g1 = await _e1_inputs(evidence=(cpu,))
    r1 = s.score_candidates(generation=g1, admitted=a1, context=c1).candidate_ledgers[0]
    a2, c2, g2 = await _e1_inputs(evidence=(cpu, log))
    scored2 = s.score_candidates(generation=g2, admitted=a2, context=c2)
    _t1_assert_complete_result(scored2, a2, c2, g2)
    target2 = next(
        ca.candidate_id for ca in g2.candidates if ca.category == "cpu_saturation"
    )
    r2 = next(r for r in scored2.candidate_ledgers if r.candidate_id == target2)
    assert r1.components.symptom == r2.components.symptom == (1, 1)
    assert r1.components.score == r2.components.score == Decimal("100.00")
    assert len(r2.evidence_groups) == 2


@pytest.mark.asyncio
async def test_t1_metamorphic_m06_and_m07_contradiction_monotone_and_capped_once() -> (
    None
):
    from app.rca.config import build_change_aware_rca_policy

    # M06 + M07 on cpu_saturation (0 -> 1 -> 2 counters including stronger healthy value).
    cpu = _e1_item("T1-M06-cpu")
    ctr1 = _e1_item("T1-M06-ctr1", category="counter.cpu_healthy", observed_value=10.0)
    ctr2 = _e1_item("T1-M07-ctr2", category="counter.cpu_healthy", observed_value=1.0)
    cpu_scores = []
    for ev in ((cpu,), (cpu, ctr1), (cpu, ctr1, ctr2)):
        a, c, g = await _e1_inputs(evidence=ev)
        scored = s.score_candidates(generation=g, admitted=a, context=c)
        _t1_assert_complete_result(scored, a, c, g)
        row = scored.candidate_ledgers[0]
        cpu_scores.append((row.components.contradiction, row.components.score))
    assert cpu_scores == [
        ((0, 1), Decimal("100.00")),
        ((1, 1), Decimal("70.00")),
        ((1, 1), Decimal("70.00")),
    ]

    # M07 cross-category contradiction on bad_deployment_config (two distinct counter categories).
    policy = build_change_aware_rca_policy()
    chg = _e1_item(
        "T1-M07-chg", category="change.deployment_config", observed_value=1.0
    )
    err_ok = _e1_item(
        "T1-M07-err",
        category="counter.error_rate_healthy",
        observed_value=0.001,
        unit="ratio",
    )
    no_chg = _e1_item(
        "T1-M07-nochg",
        category="counter.no_operational_change",
        source="OPERATIONAL_CHANGE",
        provider="opensearch_changes",
        unit="boolean_flag",
        observed_value=1.0,
    )
    dep_scores = []
    for ev in ((chg,), (chg, err_ok), (chg, err_ok, no_chg)):
        a, c, g = await _e1_inputs(policy=policy, evidence=ev)
        scored = s.score_candidates(generation=g, admitted=a, context=c)
        _t1_assert_complete_result(scored, a, c, g)
        target = next(
            ca.candidate_id
            for ca in g.candidates
            if ca.category == "bad_deployment_config"
        )
        row = next(r for r in scored.candidate_ledgers if r.candidate_id == target)
        dep_scores.append((row.components.contradiction, row.components.score))
    assert dep_scores == [
        ((0, 1), Decimal("100.00")),
        ((1, 1), Decimal("70.00")),
        ((1, 1), Decimal("70.00")),
    ]
    assert dep_scores[1][1] <= dep_scores[0][1] and dep_scores[2][1] == dep_scores[1][1]


@pytest.mark.asyncio
async def test_t1_metamorphic_m08_and_m09_later_vs_earlier_support_onset() -> None:
    import test_rca_candidates as f

    anchor = f._EPOCH + timedelta(seconds=250)
    sim = _e1_item("T1-M08-sim", start_at=anchor, end_at=anchor)
    later = _e1_item(
        "T1-M08-later",
        start_at=anchor + timedelta(seconds=5),
        end_at=anchor + timedelta(seconds=5),
    )
    earlier = _e1_item(
        "T1-M09-earlier",
        start_at=anchor - timedelta(seconds=10),
        end_at=anchor - timedelta(seconds=10),
    )

    a0, c0, g0 = await _e1_inputs(evidence=(sim,))
    r0 = s.score_candidates(generation=g0, admitted=a0, context=c0).candidate_ledgers[0]
    # M08: adding later support leaves onset and T unchanged.
    a1, c1, g1 = await _e1_inputs(evidence=(sim, later))
    r1 = s.score_candidates(generation=g1, admitted=a1, context=c1).candidate_ledgers[0]
    assert r0.components.temporal == r1.components.temporal == (1, 2)
    assert r0.components.score == r1.components.score == Decimal("80.00")

    # M09: adding genuinely earlier support within 300s recomputes T to (1, 1).
    a2, c2, g2 = await _e1_inputs(evidence=(sim, earlier))
    r2 = s.score_candidates(generation=g2, admitted=a2, context=c2).candidate_ledgers[0]
    assert r2.components.temporal == (1, 1)
    assert r2.components.score == Decimal("100.00")


@pytest.mark.asyncio
async def test_t1_metamorphic_m10_parallel_paths_and_dependency_types() -> None:
    import test_rca_candidates as f
    from uuid import NAMESPACE_DNS, uuid5
    from app.correlation.topology import (
        DirectedTopologyEdge,
        TopologyServiceNode,
        TopologySnapshot,
        TopologyVersion,
    )
    from app.rca.candidates import generate_candidates
    from app.simulator.interfaces import DependencyType, ServiceType

    def sid(name: str) -> UUID:
        return uuid5(NAMESPACE_DNS, "aegisops.rca.scoring.t1.m10:" + name)

    single = _s1_snapshot(["c", "a", "m1"], [["a", "c"], ["m1", "a"]])
    parallel = TopologySnapshot.create(
        version=TopologyVersion(topology_id=sid("topo"), topology_version="1.0"),
        nodes=[
            TopologyServiceNode(
                service_id=sid(n), name=n, service_type=ServiceType.GENERIC
            )
            for n in ("c", "a", "b", "m1")
        ],
        edges=[
            DirectedTopologyEdge(
                upstream_service_id=sid("a"),
                downstream_service_id=sid("c"),
                dependency_type=DependencyType.SYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=sid("b"),
                downstream_service_id=sid("c"),
                dependency_type=DependencyType.ASYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=sid("m1"),
                downstream_service_id=sid("a"),
                dependency_type=DependencyType.SYNC,
            ),
            DirectedTopologyEdge(
                upstream_service_id=sid("m1"),
                downstream_service_id=sid("b"),
                dependency_type=DependencyType.ASYNC,
            ),
        ],
    )
    coverages = []
    for snap in (single, parallel):
        a = await f._admit_canonical(member_services=("m1",), snapshot=snap)
        cand_sid = next(n.service_id for n in snap.nodes if n.name == "c")
        ev = f._make_evidence(
            key="T1-M10-cpu",
            service_id=cand_sid,
            category="metric.cpu_saturation",
            start_at=a.rca_input.source.started_at - timedelta(seconds=1),
            end_at=a.rca_input.source.started_at - timedelta(seconds=1),
        )
        c = f._make_context_for_policy(a, evidence=(ev,))
        g = generate_candidates(admitted=a, context=c)
        scored = s.score_candidates(generation=g, admitted=a, context=c)
        _t1_assert_complete_result(scored, a, c, g)
        row = next(
            r
            for r in scored.candidate_ledgers
            if r.candidate_id
            == next(
                ca.candidate_id
                for ca in g.candidates
                if ca.service_id == cand_sid and ca.category == "cpu_saturation"
            )
        )
        coverages.append(
            (
                row.components.graph,
                row.components.score,
                len(row.graph_coverage.covered_members),
            )
        )
    assert coverages == [((1, 1), Decimal("100.00"), 1)] * 2


@pytest.mark.asyncio
async def test_t1_metamorphic_m11_hostile_decimal_tiny_exponent_limits() -> None:
    from decimal import Rounded

    for oid in ("N10", "N11", "N12"):
        a, c, g, _ = await _t1_runtime_numeric_case(oid)
        expected_raw = s.serialize_scoring_result(
            s.score_candidates(generation=g, admitted=a, context=c)
        )
        with localcontext() as ctx:
            ctx.prec = 2
            ctx.rounding = ROUND_UP
            ctx.Emax = 1
            ctx.Emin = -1
            ctx.traps[Inexact] = True
            ctx.traps[Rounded] = True
            flags = ctx.flags.copy()
            observed_raw = s.serialize_scoring_result(
                s.score_candidates(generation=g, admitted=a, context=c)
            )
            assert observed_raw == expected_raw
            assert ctx.flags == flags


@pytest.mark.asyncio
async def test_t1_metamorphic_m12_baseline_vs_change_aware_zero_bonus() -> None:
    from app.rca.config import build_baseline_rca_policy, build_change_aware_rca_policy

    base_a, base_c, base_g = await _e1_inputs(
        policy=build_baseline_rca_policy(), evidence=(_e1_item("T1-M12-cpu"),)
    )
    base_res = s.score_candidates(generation=base_g, admitted=base_a, context=base_c)

    chg = _e1_item(
        "T1-M12-chg", category="change.deployment_config", observed_value=1.0
    )
    chg_a, chg_c, chg_g = await _e1_inputs(
        policy=build_change_aware_rca_policy(), evidence=(chg,)
    )
    chg_res = s.score_candidates(generation=chg_g, admitted=chg_a, context=chg_c)
    _t1_assert_complete_result(base_res, base_a, base_c, base_g)
    _t1_assert_complete_result(chg_res, chg_a, chg_c, chg_g)
    assert base_res.policy_fingerprint != chg_res.policy_fingerprint
    assert base_res.candidate_ledgers[0].components.score == Decimal("100.00")
    assert chg_res.candidate_ledgers[0].components.score == Decimal("100.00")


@pytest.mark.asyncio
async def test_t1_metamorphic_m13_ablations_never_reweight() -> None:
    from app.rca.config import build_ablation_rca_policies

    policies = build_ablation_rca_policies()
    expected_scores = {
        "ablation_symptom_only": Decimal("30.00"),
        "ablation_time_symptom": Decimal("70.00"),
        "ablation_no_contradiction": Decimal("100.00"),
    }
    for name, expected_score in expected_scores.items():
        a, c, g = await _e1_inputs(
            policy=policies[name],
            evidence=(
                _e1_item(f"T1-M13-{name}-s"),
                _e1_item(
                    f"T1-M13-{name}-c",
                    category="counter.cpu_healthy",
                    observed_value=10.0,
                ),
            ),
        )
        scored = s.score_candidates(generation=g, admitted=a, context=c)
        _t1_assert_complete_result(scored, a, c, g)
        row = scored.candidate_ledgers[0]
        assert row.components.score == expected_score


@pytest.mark.asyncio
async def test_t1_metamorphic_m14_unavailable_provider_preserves_support_and_explicit_missing() -> (
    None
):
    log = _e1_item("T1-M14-log", category="log.resource_exhaustion", observed_value=4.0)
    a1, c1, g1 = await _e1_inputs(evidence=(log,))
    r1 = next(
        r
        for r in s.score_candidates(
            generation=g1, admitted=a1, context=c1
        ).candidate_ledgers
        if r.candidate_id
        == next(
            ca.candidate_id for ca in g1.candidates if ca.category == "cpu_saturation"
        )
    )
    a2, c2, g2 = await _e1_inputs(evidence=(log,), coverage={"vm_available": False})
    scored2 = s.score_candidates(generation=g2, admitted=a2, context=c2)
    _t1_assert_complete_result(scored2, a2, c2, g2)
    r2 = next(
        r
        for r in scored2.candidate_ledgers
        if r.candidate_id
        == next(
            ca.candidate_id for ca in g2.candidates if ca.category == "cpu_saturation"
        )
    )
    assert r1.components.symptom == r2.components.symptom == (1, 1)
    c_row1 = next(x for x in r1.contributions if x.component == "contradiction")
    c_row2 = next(x for x in r2.contributions if x.component == "contradiction")
    assert (
        c_row1.availability == "AVAILABLE"
        and c_row1.reason == "NO_MATCHING_COUNTEREVIDENCE"
    )
    assert c_row2.availability == "UNAVAILABLE" and c_row2.reason == "MISSING_PROVIDER"
    assert any(
        lim.source == "PROVIDER"
        and lim.key == "UNAVAILABLE"
        and lim.reference_id == "victoriametrics"
        for lim in scored2.context_limitations
    )


@pytest.mark.asyncio
async def test_t1_metamorphic_m15_dropped_display_paths_keep_full_graph_coverage() -> (
    None
):
    import test_rca_candidates as f
    from app.rca.candidates import generate_candidates
    from app.rca.config import (
        RCALimitsPolicy,
        RCAPolicyConfig,
        _providers_for,
        default_compatibility_map,
        default_symptom_rules,
    )

    snapshot = _s1_snapshot(
        ["c", "m0", "m1", "m2", "m3"],
        [["m0", "c"], ["m1", "c"], ["m2", "c"], ["m3", "c"]],
    )
    capped_policy = RCAPolicyConfig(
        policy_version="rca-policy/1.0-baseline",
        limits=RCALimitsPolicy(max_topology_paths=1),
        providers=_providers_for(changes_enabled=False, changes_cap=0),
        symptom_rules=default_symptom_rules(),
        compatibility_map=default_compatibility_map(),
    )
    results = []
    for pol in (None, capped_policy):
        a = await f._admit_canonical(
            member_services=("m0", "m1", "m2", "m3"), snapshot=snapshot, policy=pol
        )
        cand_sid = next(n.service_id for n in snapshot.nodes if n.name == "c")
        ev = f._make_evidence(
            key="T1-M15-cpu",
            service_id=cand_sid,
            category="metric.cpu_saturation",
            start_at=a.rca_input.source.started_at - timedelta(seconds=1),
            end_at=a.rca_input.source.started_at - timedelta(seconds=1),
        )
        c = f._make_context_for_policy(a, evidence=(ev,))
        g = generate_candidates(admitted=a, context=c)
        scored = s.score_candidates(generation=g, admitted=a, context=c)
        _t1_assert_complete_result(scored, a, c, g)
        target = next(
            ca
            for ca in g.candidates
            if ca.service_id == cand_sid and ca.category == "cpu_saturation"
        )
        row = next(
            r for r in scored.candidate_ledgers if r.candidate_id == target.candidate_id
        )
        results.append((g, scored, target, row))

    (g_full, s_full, ca_full, row_full), (g_cap, s_cap, ca_cap, row_cap) = results
    assert len(ca_full.topology_paths) == 4
    assert len(ca_cap.topology_paths) == 1
    assert row_full.graph_coverage == row_cap.graph_coverage
    assert row_full.components.graph == row_cap.components.graph == (1, 1)
    assert row_full.components.score == row_cap.components.score == Decimal("100.00")
    assert any(
        lim.source == "CANDIDATES" and lim.key == "GRAPH_PATH_ENUMERATION_CAP"
        for lim in s_cap.context_limitations
    )


@pytest.mark.asyncio
async def test_t1_metamorphic_m16_mutated_pins_reject_without_stale_reuse() -> None:
    a, c, g, _ = await _s1_recipe(ORACLES["numeric"][0]["given"])
    mutants = [
        (
            a.model_copy(
                update={
                    "topology_snapshot": a.topology_snapshot.model_copy(
                        update={"snapshot_fingerprint": "f" * 64}
                    )
                }
            ),
            c,
            g,
        ),
        (a, c.model_copy(update={"context_fingerprint": "f" * 64}), g),
        (
            a.model_copy(
                update={
                    "rca_input": a.rca_input.model_copy(
                        update={
                            "execution": a.rca_input.execution.model_copy(
                                update={"code_revision": "f" * 40}
                            )
                        }
                    )
                }
            ),
            c,
            g,
        ),
        (a, c, g.model_copy(update={"generation_fingerprint": "f" * 64})),
    ]
    for ma, mc, mg in mutants:
        with pytest.raises(s.RCAScoringError) as exc:
            s.score_candidates(generation=mg, admitted=ma, context=mc)
        assert exc.value.failure.stage == "SCORING"
        assert exc.value.failure.code == FailureCode.INVALID_HANDOFF


@pytest.mark.asyncio
async def test_t1_topology_only_produces_no_causal_proof_or_calibrated_probability() -> (
    None
):
    import test_rca_candidates as f
    from app.rca.candidates import generate_candidates

    # Full topology-only (1/1 -> 30.00) and partial topology-only (1/2 -> 15.00).
    for members, edges, expected_graph, expected_score in (
        (("c",), [], (1, 1), "30.00"),
        (("c", "m1"), [], (1, 2), "15.00"),
    ):
        snap = _s1_snapshot(list(members), edges)
        a = await f._admit_canonical(member_services=members, snapshot=snap)
        c = f._make_context_for_policy(a, evidence=())
        g = generate_candidates(admitted=a, context=c)
        scored = s.score_candidates(generation=g, admitted=a, context=c)
        raw = _t1_assert_complete_result(scored, a, c, g)
        assert not (_t1_walk_keys(json.loads(raw)) & _T1_FORBIDDEN_WIRE_KEYS)
        for row in scored.candidate_ledgers:
            assert row.components.graph == expected_graph
            assert row.components.temporal == (0, 1)
            assert row.components.symptom == (0, 1)
            assert row.components.contradiction == (0, 1)
            assert row.components.unavailable == (
                "contradiction",
                "symptom",
                "temporal",
            )
            assert str(row.components.score) == expected_score
            assert row.components.score <= Decimal("30.00")
            dispositions = {
                a.key: (a.disposition, a.reason) for a in row.assumption_dispositions
            }
            assert dispositions["INFER_TOPOLOGY_PROVES_CAUSE"] == (
                "REJECTED_INFERENCE",
                "TOPOLOGY_IS_NOT_CAUSAL_PROOF",
            )
            assert dispositions["INFER_SCORE_IS_PROBABILITY"] == (
                "REJECTED_INFERENCE",
                "SCORE_IS_NOT_CALIBRATED_PROBABILITY",
            )
            assert dispositions["ASSUMP_TOPOLOGY_ONLY"] == (
                "RETAINED_LIMITATION",
                "RETAINED_CANDIDATE_LIMITATION",
            )


@pytest.mark.asyncio
async def test_t1_runtime_zero_floor_when_contradiction_cancels_support() -> None:
    import test_rca_candidates as f

    anchor = f._EPOCH + timedelta(seconds=250)
    late_support = _e1_item(
        "T1-zero-late-support",
        start_at=anchor + timedelta(seconds=1),
        end_at=anchor + timedelta(seconds=1),
    )
    counter = _e1_item(
        "T1-zero-counter",
        category="counter.cpu_healthy",
        observed_value=10.0,
        start_at=anchor,
        end_at=anchor,
    )
    a, c, g = await _e1_inputs(
        evidence=(late_support, counter),
        admission={"topology_captured_at": f._EPOCH - timedelta(days=1)},
    )
    scored = s.score_candidates(generation=g, admitted=a, context=c)
    _t1_assert_complete_result(scored, a, c, g)
    row = scored.candidate_ledgers[0]
    assert row.components.temporal == (0, 1)
    assert row.components.graph == (0, 1)
    assert row.components.symptom == (1, 1)
    assert row.components.contradiction == (1, 1)
    assert row.components.unavailable == ("graph",)
    assert str(row.components.score) == "0.00"
