"""Pure in-memory Phase 6 fixture builders and read-only loaders for frozen Phase 5 handoffs."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any
from uuid import UUID

from app.agents.contracts import (
    LIMITATION_PHASE6_NOT_ASSESSED_NOT_GRANTED,
    MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS,
    ROLE_CAPABILITIES,
    ClaimKind,
    ClaimValidationStatus,
    GroundedClaimContract,
    InvestigationRecommendationContract,
    InvestigationSemanticIdentity,
    Phase6Capability,
    Phase6Role,
    Phase6TrustMechanism,
    Phase7InvestigationHandoffContract,
    TrustedPhase6Principal,
    compute_phase7_handoff_fingerprint,
    derive_investigation_id,
    derive_phase7_handoff_id,
    derive_thread_id,
)
from app.agents.validation import ValidatedPhase5HandoffAdmission
from app.knowledge.contracts import (
    KnowledgeChunkContract,
    KnowledgeCitationContract,
    KnowledgeSourceType,
)
from app.knowledge.identity import (
    compute_chunk_text_sha256,
    derive_chunk_id,
    derive_document_revision_id,
    derive_knowledge_source_id,
)
from app.rca.read_contracts import Phase6HandoffValidationPins

PHASE5_HANDOFF_INDEX_PATH = Path(
    r"D:\AegisOps\outputs\Task_5.14-F1-evidence\06_phase6_detached_handoff_index.json"
)
PHASE5_PAYLOADS_ROOT = Path(
    r"D:\AegisOps\outputs\Task_5.14-W1-evidence\05_machine_payloads"
)
BUNDLED_PHASE5_FIXTURES_PATH = (
    Path(__file__).resolve().parent / "fixtures" / "frozen_phase5_handoffs.json"
)

FROZEN_PHASE5_CASES: tuple[tuple[str, str, str, bool], ...] = (
    (
        "EX-01_supported_phase4_upstream",
        "EX-01_supported_phase4_upstream/11_phase6_handoff.json",
        "EX-01_supported_phase4_upstream/12_phase6_validation_pins.json",
        False,
    ),
    (
        "EX-02_supported_multihop_propagation",
        "EX-02_supported_multihop_propagation/11_phase6_handoff.json",
        "EX-02_supported_multihop_propagation/12_phase6_validation_pins.json",
        False,
    ),
    (
        "EX-03A_ambiguous_with_contradiction",
        "EX-03A_ambiguous_with_contradiction/11_phase6_handoff.json",
        "EX-03A_ambiguous_with_contradiction/12_phase6_validation_pins.json",
        False,
    ),
    (
        "EX-03B_insufficient_context",
        "EX-03B_insufficient_context/11_phase6_handoff.json",
        "EX-03B_insufficient_context/12_phase6_validation_pins.json",
        False,
    ),
    (
        "EX-04_multiple_cause_simultaneous",
        "EX-04_multiple_cause_simultaneous/11_phase6_handoff.json",
        "EX-04_multiple_cause_simultaneous/12_phase6_validation_pins.json",
        False,
    ),
    (
        "EX-05_rev1_superseded",
        "EX-05_live_i1_persistence_replay_recovery/rev1_superseded_05_phase6_handoff.json",
        "EX-05_live_i1_persistence_replay_recovery/rev1_superseded_06_phase6_validation_pins.json",
        True,
    ),
    (
        "EX-05_rev2_current",
        "EX-05_live_i1_persistence_replay_recovery/rev2_current_05_phase6_handoff.json",
        "EX-05_live_i1_persistence_replay_recovery/rev2_current_06_phase6_validation_pins.json",
        False,
    ),
    (
        "EX-06A_high_confidence_wrong_cause",
        "EX-06A_high_confidence_wrong_cause/11_phase6_handoff.json",
        "EX-06A_high_confidence_wrong_cause/12_phase6_validation_pins.json",
        False,
    ),
)

T_REC = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
CORPUS_GEN_SAMPLE = UUID("55555555-5555-4555-8555-555555555555")
REC_ID_SAMPLE = UUID("61616161-6161-4616-8616-616161616161")
CLAIM_FACT_ID = UUID("62626262-6262-4626-8626-626262626262")
CLAIM_ANALOGY_ID = UUID("63636363-6363-4636-8636-636363636363")
CLAIM_INTERP_ID = UUID("64646464-6464-4646-8646-646464646464")
CLAIM_NEXT_ID = UUID("65656565-6565-4656-8656-656565656565")
CLAIM_UNSUP_ID = UUID("66666666-6666-4666-8666-666666666666")


@dataclass(frozen=True)
class FrozenPhase5Case:
    case_id: str
    raw_handoff: bytes
    pins: Phase6HandoffValidationPins
    is_superseded: bool


@lru_cache(maxsize=1)
def _load_bundled_phase5_cases() -> dict[str, dict[str, Any]]:
    data = json.loads(BUNDLED_PHASE5_FIXTURES_PATH.read_text(encoding="utf-8"))
    cases = data["cases"]
    if not isinstance(cases, dict):
        raise ValueError("Bundled Phase 5 fixture catalog is malformed.")
    return cases


def _resolve_phase5_payloads_root() -> Path:
    override = os.environ.get("AEGISOPS_PHASE5_PAYLOADS_ROOT")
    if override:
        return Path(override)
    return PHASE5_PAYLOADS_ROOT


def load_frozen_phase5_case(case_id: str) -> FrozenPhase5Case:
    payloads_root = _resolve_phase5_payloads_root()
    for cid, h_rel, p_rel, is_sup in FROZEN_PHASE5_CASES:
        if cid == case_id:
            handoff_path = payloads_root / h_rel
            pins_path = payloads_root / p_rel
            if handoff_path.is_file() and pins_path.is_file():
                raw_handoff = handoff_path.read_bytes()
                raw_pins = pins_path.read_bytes()
            else:
                entry = _load_bundled_phase5_cases()[cid]
                raw_handoff = entry["handoff_raw_utf8"].encode("utf-8")
                raw_pins = entry["pins_raw_utf8"].encode("utf-8")
                if hashlib.sha256(raw_handoff).hexdigest() != entry["handoff_sha256"]:
                    raise ValueError(f"Bundled handoff SHA-256 mismatch for {cid}.")
                if hashlib.sha256(raw_pins).hexdigest() != entry["pins_sha256"]:
                    raise ValueError(f"Bundled pins SHA-256 mismatch for {cid}.")
            pins = Phase6HandoffValidationPins.model_validate_json(raw_pins)
            return FrozenPhase5Case(
                case_id=cid,
                raw_handoff=raw_handoff,
                pins=pins,
                is_superseded=is_sup,
            )
    raise KeyError(f"Unknown frozen Phase 5 case: {case_id}")


def load_all_frozen_phase5_cases() -> tuple[FrozenPhase5Case, ...]:
    return tuple(load_frozen_phase5_case(c[0]) for c in FROZEN_PHASE5_CASES)


def make_principal_for_pins(
    pins: Phase6HandoffValidationPins,
    *,
    role: Phase6Role = Phase6Role.SRE,
    authorized: bool = True,
    capabilities: tuple[Phase6Capability, ...] | None = None,
) -> TrustedPhase6Principal:
    caps = (
        ()
        if not authorized
        else (
            capabilities
            if capabilities is not None
            else tuple(ROLE_CAPABILITIES[role])
        )
    )
    return TrustedPhase6Principal(
        principal_id=f"principal-{role.value}",
        role=role,
        trusted_tenant_id=pins.expected_tenant_id,
        trusted_environment=pins.expected_environment,
        allowed_capabilities=caps,
        authorization_ref=f"authz-{role.value}-001",
        source_trust_mechanism=Phase6TrustMechanism.OPERATOR_VALIDATED_RUNTIME,
        authorized=authorized,
    )


def make_verified_tier2_chunk_and_citation(
    tenant_id: UUID,
    *,
    corpus_generation_id: UUID = CORPUS_GEN_SAMPLE,
) -> tuple[KnowledgeChunkContract, KnowledgeCitationContract]:
    content_sha = "a" * 64
    redaction_fp = "9" * 64
    chunk_policy_fp = "b" * 64
    source_id = derive_knowledge_source_id(
        tenant_id,
        KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM.value,
        "postmortem:inc-2025-441",
    )
    doc_rev_id = derive_document_revision_id(
        source_id, "rev-2025-11", content_sha, redaction_fp
    )
    chunk_text = (
        "Historical postmortem notes elevated downstream HTTP 503 retries during "
        "connection pool exhaustion on payment-gateway."
    )
    chunk_sha = compute_chunk_text_sha256(chunk_text)
    chunk_id = derive_chunk_id(
        doc_rev_id,
        chunk_policy_fp,
        0,
        0,
        len(chunk_text),
        chunk_sha,
    )
    chunk = KnowledgeChunkContract(
        chunk_id=chunk_id,
        tenant_id=tenant_id,
        source_id=source_id,
        document_revision_id=doc_rev_id,
        chunk_index=0,
        char_start=0,
        char_end=len(chunk_text),
        section_path="Timeline/Symptoms",
        chunk_text=chunk_text,
        chunk_text_sha256=chunk_sha,
        token_count=20,
        chunk_policy_fingerprint=chunk_policy_fp,
        tokenizer_revision="bge-m3-tok:1.0",
        embedding_revision="bge-m3:5617a9f6",
    )
    citation = KnowledgeCitationContract(
        tenant_id=tenant_id,
        corpus_generation_id=corpus_generation_id,
        source_id=source_id,
        source_type=KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
        source_revision="rev-2025-11",
        document_revision_id=doc_rev_id,
        chunk_id=chunk_id,
        content_sha256=content_sha,
        chunk_text_sha256=chunk_sha,
        char_start=0,
        char_end=len(chunk_text),
        section_path="Timeline/Symptoms",
        excerpt="elevated downstream HTTP 503 retries during connection pool exhaustion",
    )
    return chunk, citation


def build_semantic_identity_from_admission(
    admission: ValidatedPhase5HandoffAdmission,
    *,
    corpus_generation_id: UUID | None = CORPUS_GEN_SAMPLE,
    corpus_manifest_fingerprint: str | None = "c" * 64,
    reanalysis_discriminator: UUID | None = None,
) -> InvestigationSemanticIdentity:
    return InvestigationSemanticIdentity(
        tenant_id=admission.trusted_tenant_id,
        environment=admission.trusted_environment,
        incident_id=admission.incident_id,
        incident_revision=admission.incident_revision,
        incident_revision_fingerprint=admission.incident_revision_fingerprint,
        input_handoff_fingerprint=admission.input_handoff_fingerprint,
        analysis_id=admission.analysis_id,
        analysis_result_fingerprint=admission.analysis_result_fingerprint,
        rca_context_fingerprint=admission.rca_context_fingerprint,
        phase5_handoff_fingerprint=admission.phase5_handoff_fingerprint,
        corpus_generation_id=corpus_generation_id,
        corpus_manifest_fingerprint=corpus_manifest_fingerprint,
        policy_version="phase6-policy/1.0",
        policy_fingerprint="d" * 64,
        prompt_template_version="phase6-prompt/1.0",
        prompt_bundle_fingerprint="e" * 64,
        model_provider="openai_compatible_local",
        model_id="qwen2.5:14b-instruct",
        model_params_fingerprint="f" * 64,
        reanalysis_discriminator=reanalysis_discriminator,
    )


def build_recommendation_and_phase7_handoff(
    admission: ValidatedPhase5HandoffAdmission,
    *,
    tier1_ref: str = "prometheus:series/payment_503_rate",
    outcome_state: str = "WAITING_FOR_PHASE7",
    include_all_claim_kinds: bool = True,
) -> tuple[
    InvestigationSemanticIdentity,
    InvestigationRecommendationContract,
    Phase7InvestigationHandoffContract,
    KnowledgeChunkContract,
    frozenset[str],
]:
    sem = build_semantic_identity_from_admission(admission)
    inv_id = derive_investigation_id(sem)
    tid = derive_thread_id(admission.trusted_tenant_id, inv_id)
    chunk, citation = make_verified_tier2_chunk_and_citation(admission.trusted_tenant_id)
    verified_tier1 = frozenset({tier1_ref})

    claims: list[GroundedClaimContract] = [
        GroundedClaimContract(
            claim_id=CLAIM_FACT_ID,
            claim_kind=ClaimKind.DIAGNOSTIC_FACT,
            statement="Scoped Prometheus observation records elevated 503 rate on payment-gateway.",
            supporting_tier1_refs=(tier1_ref,),
            historical_citations=(),
            contradictory_tier1_refs=(),
            validation_status=ClaimValidationStatus.GROUNDED,
        )
    ]
    if include_all_claim_kinds:
        claims.extend(
            [
                GroundedClaimContract(
                    claim_id=CLAIM_ANALOGY_ID,
                    claim_kind=ClaimKind.HISTORICAL_ANALOGY,
                    statement="Historical postmortem inc-2025-441 reported similar 503 retry symptoms.",
                    supporting_tier1_refs=(),
                    historical_citations=(citation,),
                    contradictory_tier1_refs=(),
                    validation_status=ClaimValidationStatus.GROUNDED,
                ),
                GroundedClaimContract(
                    claim_id=CLAIM_INTERP_ID,
                    claim_kind=ClaimKind.GENERATED_INTERPRETATION,
                    statement="Connection pool saturation is a plausible contributor warranting verification.",
                    supporting_tier1_refs=(tier1_ref,),
                    historical_citations=(citation,),
                    contradictory_tier1_refs=(),
                    validation_status=ClaimValidationStatus.PARTIALLY_GROUNDED,
                ),
                GroundedClaimContract(
                    claim_id=CLAIM_NEXT_ID,
                    claim_kind=ClaimKind.PROPOSED_NEXT_STEP,
                    statement="Inspect database connection pool saturation dashboards and upstream timeout logs.",
                    supporting_tier1_refs=(tier1_ref,),
                    historical_citations=(),
                    contradictory_tier1_refs=(),
                    validation_status=ClaimValidationStatus.GROUNDED,
                ),
            ]
        )

    all_limitations = tuple(
        sorted(
            set(admission.mandatory_limitations)
            | set(MANDATORY_PHASE6_RECOMMENDATION_LIMITATIONS)
            | {LIMITATION_PHASE6_NOT_ASSESSED_NOT_GRANTED}
        )
    )
    hyp_links = tuple(
        sorted({h.candidate_id for h in admission.handoff.analysis.hypotheses}, key=str)
    )

    rec = InvestigationRecommendationContract(
        recommendation_id=REC_ID_SAMPLE,
        thread_id=tid,
        investigation_id=inv_id,
        tenant_id=admission.trusted_tenant_id,
        environment=admission.trusted_environment,
        incident_id=admission.incident_id,
        incident_revision=admission.incident_revision,
        analysis_id=admission.analysis_id,
        outcome_state=outcome_state,  # type: ignore[arg-type]
        hypothesis_links=hyp_links,
        claims=tuple(claims),
        observed_current_evidence_refs=(tier1_ref,),
        contradictory_evidence_refs=(),
        historical_citations=(citation,) if include_all_claim_kinds else (),
        competing_alternatives=(),
        diagnostic_next_steps=(
            "Inspect payment-gateway connection pool wait metrics in VictoriaMetrics.",
        ),
        validation_status=(
            ClaimValidationStatus.PARTIALLY_GROUNDED
            if include_all_claim_kinds
            else ClaimValidationStatus.GROUNDED
        ),
        historical_non_current=admission.historical_non_current,
        stale_against_latest_incident_revision=admission.stale_against_latest_incident_revision,
        limitations=all_limitations,
        generated_at_utc=T_REC,
    )

    h_base: dict[str, Any] = {
        "handoff_id": REC_ID_SAMPLE,
        "handoff_fingerprint": "0" * 64,
        "semantic_identity": sem,
        "thread_id": tid,
        "phase5_handoff_id": admission.phase5_handoff_id,
        "phase5_input_handoff_id": admission.phase5_input_handoff_id,
        "rca_policy_fingerprint": admission.rca_policy_fingerprint,
        "rca_executed_source_bundle_sha256": admission.rca_executed_source_bundle_sha256,
        "rca_code_revision": admission.rca_code_revision,
        "phase5_analysis_status": admission.phase5_analysis_status,
        "phase5_abstention_reason": admission.phase5_abstention_reason,
        "recommendation": rec,
        "historical_non_current": admission.historical_non_current,
        "stale_against_latest_incident_revision": admission.stale_against_latest_incident_revision,
        "superseded_by_analysis_id": admission.superseded_by_analysis_id,
        "supersession_reason": admission.supersession_reason,
        "limitations": all_limitations,
        "exported_at_utc": T_REC,
    }
    draft = Phase7InvestigationHandoffContract.model_construct(**h_base)
    hfp = compute_phase7_handoff_fingerprint(draft)
    h_base["handoff_fingerprint"] = hfp
    h_base["handoff_id"] = derive_phase7_handoff_id(hfp)
    p7 = Phase7InvestigationHandoffContract(**h_base)
    return sem, rec, p7, chunk, verified_tier1


def load_phase5_handoff_json(case: FrozenPhase5Case) -> dict[str, Any]:
    return json.loads(case.raw_handoff.decode("utf-8"))
