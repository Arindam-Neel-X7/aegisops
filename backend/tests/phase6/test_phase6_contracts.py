"""Task 6.2-C1 tests: Knowledge & Retrieval contracts, bindings, fixtures, and codecs.

Covers all 4 Task 6.2-C1 exit gates:
1. Citations bind to the correct source revision and chunk identity.
2. Corpus/index/model compatibility is represented explicitly.
3. Missing, empty, stale, failed, and truncated states cannot masquerade as complete retrieval.
4. Historical knowledge remains distinguishable from current observations.
"""

from __future__ import annotations

import ast
import json
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_DNS, UUID, uuid5

import pytest
from pydantic import ValidationError

from app.knowledge.contracts import (
    CORPUS_GENERATION_NAMESPACE,
    KNOWLEDGE_CHUNK_NAMESPACE,
    KNOWLEDGE_SOURCE_NAMESPACE,
    CorpusGenerationContract,
    CorpusGenerationState,
    DistanceMetric,
    EvidenceAuthorityTier,
    ExcludedHitCount,
    ExcludedHitReason,
    KnowledgeBindingError,
    KnowledgeChunkContract,
    KnowledgeCitationContract,
    KnowledgeDocumentRevisionContract,
    KnowledgeIdentityError,
    KnowledgeLimitError,
    KnowledgeSerializationError,
    KnowledgeSourceContract,
    KnowledgeSourceType,
    RetrievalDisposition,
    RetrievalFilterScope,
    RetrievalHitContract,
    RetrievalRequestContract,
    RetrievalResultContract,
    TruncationReason,
    WarmColdState,
    deserialize_knowledge_contract,
    serialize_knowledge_contract,
    verify_citation_binding,
    verify_retrieval_corpus_compatibility,
)
from app.knowledge.identity import (
    compute_chunk_text_sha256,
    compute_content_sha256,
    compute_corpus_manifest_fingerprint,
    derive_chunk_id,
    derive_corpus_generation_id,
    derive_document_revision_id,
    derive_knowledge_source_id,
)
from app.rca.identity import (
    ANALYSIS_NAMESPACE,
    CANDIDATE_NAMESPACE,
    PHASE6_NAMESPACE,
    REQUEST_NAMESPACE as RCA_REQUEST_NAMESPACE,
)

T1 = UUID("11111111-1111-4111-8111-111111111111")
T2 = UUID("22222222-2222-4222-8222-222222222222")
REQ_ID = UUID("33333333-3333-4333-8333-333333333333")
CREATED_AT = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
UPDATED_AT = datetime(2026, 12, 20, 10, 5, 0, tzinfo=timezone.utc)
ACTIVATED_AT = datetime(2026, 12, 20, 10, 10, 0, tzinfo=timezone.utc)
QUERIED_AT = datetime(2026, 12, 20, 10, 15, 0, tzinfo=timezone.utc)

REDACTION_FP = "a" * 64
CHUNK_POLICY_FP = "b" * 64
EMBED_ARTIFACT_SHA = "c" * 64
INDEX_CONFIG_FP = "d" * 64
EMBED_MODEL_ID = "BAAI/bge-m3"
EMBED_DIM = 1024
TOKENIZER_REV = "bge-m3-tok/v1"
EMBED_REV = "bge-m3:5617a9f6"


def _with_fields(model: Any, **updates: Any) -> dict[str, Any]:
    return {**dict(model.__dict__), **updates}


def _build_valid_knowledge_chain(
    *,
    tenant_id: UUID = T1,
    source_type: KnowledgeSourceType = KnowledgeSourceType.REVIEWED_RUNBOOK,
    source_key: str = "runbooks/cpu-saturation-v1",
    source_revision: str = "rev-2026-12-01",
    doc_text: str = "Historical CPU saturation note: inspect worker pool saturation and queue backlog metrics.",
    chunk_index: int = 0,
    is_deleted: bool = False,
    generation_state: CorpusGenerationState = CorpusGenerationState.ACTIVE,
    activation_epoch: int = 1,
) -> dict[str, Any]:
    source_id = derive_knowledge_source_id(tenant_id, source_type, source_key)
    source = KnowledgeSourceContract(
        source_id=source_id,
        tenant_id=tenant_id,
        source_type=source_type,
        canonical_source_key=source_key,
        title="Historical CPU Saturation Diagnostic Note",
        is_deleted=is_deleted,
        deleted_at=UPDATED_AT if is_deleted else None,
        created_at=CREATED_AT,
        updated_at=UPDATED_AT,
    )
    content_sha = compute_content_sha256(doc_text)
    doc_rev_id = derive_document_revision_id(
        source_id, source_revision, content_sha, REDACTION_FP
    )
    doc_rev = KnowledgeDocumentRevisionContract(
        document_revision_id=doc_rev_id,
        tenant_id=tenant_id,
        source_id=source_id,
        source_revision=source_revision,
        content_sha256=content_sha,
        redaction_policy_fingerprint=REDACTION_FP,
        byte_length=len(doc_text.encode("utf-8")),
        tokenizer_revision=TOKENIZER_REV,
        created_at=CREATED_AT,
    )
    chunk_sha = compute_chunk_text_sha256(doc_text)
    chunk_id = derive_chunk_id(
        doc_rev_id, CHUNK_POLICY_FP, chunk_index, 0, len(doc_text), chunk_sha
    )
    chunk = KnowledgeChunkContract(
        chunk_id=chunk_id,
        tenant_id=tenant_id,
        source_id=source_id,
        document_revision_id=doc_rev_id,
        chunk_policy_fingerprint=CHUNK_POLICY_FP,
        chunk_index=chunk_index,
        char_start=0,
        char_end=len(doc_text),
        section_path="diagnostics/cpu-saturation",
        token_count=16,
        tokenizer_revision=TOKENIZER_REV,
        embedding_revision=EMBED_REV,
        chunk_text=doc_text,
        chunk_text_sha256=chunk_sha,
    )
    revs = (doc_rev_id,)
    chunks = (chunk_id,)
    gen_id = derive_corpus_generation_id(
        tenant_id, revs, EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, INDEX_CONFIG_FP, activation_epoch
    )
    manifest_fp = compute_corpus_manifest_fingerprint(
        tenant_id, revs, chunks, EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, INDEX_CONFIG_FP
    )
    is_activated = generation_state in (
        CorpusGenerationState.ACTIVE,
        CorpusGenerationState.SUPERSEDED,
        CorpusGenerationState.RETIRED,
    )
    generation = CorpusGenerationContract(
        corpus_generation_id=gen_id,
        tenant_id=tenant_id,
        activation_epoch=activation_epoch,
        state=generation_state,
        eligible_document_revision_ids=revs,
        eligible_chunk_count=1,
        embedding_model_id=EMBED_MODEL_ID,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        embedding_dimension=EMBED_DIM,
        index_config_fingerprint=INDEX_CONFIG_FP,
        corpus_manifest_fingerprint=manifest_fp,
        created_at=CREATED_AT,
        activated_at=ACTIVATED_AT if is_activated else None,
    )
    citation = KnowledgeCitationContract(
        tenant_id=tenant_id,
        corpus_generation_id=gen_id,
        source_id=source_id,
        source_type=source_type,
        source_revision=source_revision,
        document_revision_id=doc_rev_id,
        chunk_id=chunk_id,
        content_sha256=content_sha,
        chunk_text_sha256=chunk_sha,
        char_start=0,
        char_end=len(doc_text),
        section_path="diagnostics/cpu-saturation",
        excerpt="inspect worker pool saturation and queue backlog metrics",
    )
    return {
        "source": source,
        "doc_rev": doc_rev,
        "chunk": chunk,
        "generation": generation,
        "citation": citation,
    }


def _build_valid_retrieval_pair(chain: dict[str, Any]) -> tuple[RetrievalRequestContract, RetrievalResultContract]:
    gen: CorpusGenerationContract = chain["generation"]
    cit: KnowledgeCitationContract = chain["citation"]
    req = RetrievalRequestContract(
        request_id=REQ_ID,
        scope=RetrievalFilterScope(
            trusted_tenant_id=gen.tenant_id,
            trusted_environment="production",
            corpus_generation_id=gen.corpus_generation_id,
            allowed_source_types=(
                KnowledgeSourceType.REVIEWED_RUNBOOK,
                KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
            ),
        ),
        query_text="cpu saturation worker queue backlog",
        top_k=5,
        min_relevance_score=Decimal("0.6500"),
        max_response_bytes=65536,
        expected_corpus_manifest_fingerprint=gen.corpus_manifest_fingerprint,
        expected_embedding_model_id=gen.embedding_model_id,
        expected_embedding_artifact_sha256=gen.embedding_artifact_sha256,
        expected_embedding_dimension=gen.embedding_dimension,
        expected_index_config_fingerprint=gen.index_config_fingerprint,
    )
    hit = RetrievalHitContract(
        rank=1,
        citation=cit,
        similarity_score=Decimal("0.8750"),
        distance_metric=DistanceMetric.COSINE,
        raw_distance=Decimal("0.1250"),
    )
    res = RetrievalResultContract(
        request_id=REQ_ID,
        trusted_tenant_id=gen.tenant_id,
        corpus_generation_id=gen.corpus_generation_id,
        corpus_manifest_fingerprint=gen.corpus_manifest_fingerprint,
        embedding_model_id=gen.embedding_model_id,
        embedding_artifact_sha256=gen.embedding_artifact_sha256,
        embedding_dimension=gen.embedding_dimension,
        index_config_fingerprint=gen.index_config_fingerprint,
        disposition=RetrievalDisposition.HIT,
        hits=(hit,),
        excluded_reason_counts=(
            ExcludedHitCount(reason=ExcludedHitReason.BELOW_RELEVANCE_THRESHOLD, count=2),
        ),
        truncated=False,
        truncation_reason=None,
        warm_cold_state=WarmColdState.WARM,
        attempt_count=1,
        query_elapsed_ms=Decimal("12.3400"),
        queried_at=QUERIED_AT,
    )
    return req, res


# ============================================================================
# 1. NAMESPACES, DETERMINISTIC IDENTITIES & CLOSED ENUMS
# ============================================================================


def test_knowledge_namespaces_exact_and_disjoint_from_phase5() -> None:
    assert KNOWLEDGE_SOURCE_NAMESPACE == uuid5(
        NAMESPACE_DNS, "aegisops.phase6.knowledge-source/v1"
    )
    assert KNOWLEDGE_CHUNK_NAMESPACE == uuid5(
        NAMESPACE_DNS, "aegisops.phase6.knowledge-chunk/v1"
    )
    assert CORPUS_GENERATION_NAMESPACE == uuid5(
        NAMESPACE_DNS, "aegisops.phase6.corpus-generation/v1"
    )
    all_ns = {
        KNOWLEDGE_SOURCE_NAMESPACE,
        KNOWLEDGE_CHUNK_NAMESPACE,
        CORPUS_GENERATION_NAMESPACE,
        ANALYSIS_NAMESPACE,
        RCA_REQUEST_NAMESPACE,
        CANDIDATE_NAMESPACE,
        PHASE6_NAMESPACE,
    }
    assert len(all_ns) == 7


def test_knowledge_enums_exact_closed_membership() -> None:
    assert {e.value for e in KnowledgeSourceType} == {
        "local_incident_postmortem",
        "reviewed_runbook",
        "sanitized_operational_note",
    }
    assert {e.value for e in CorpusGenerationState} == {
        "STAGING",
        "VERIFYING",
        "ACTIVE",
        "SUPERSEDED",
        "FAILED",
        "RETIRED",
    }
    assert {e.value for e in RetrievalDisposition} == {
        "HIT",
        "NO_RELEVANT_HIT",
        "EMPTY_CORPUS",
        "STALE_GENERATION",
        "PROVIDER_TIMEOUT",
        "PROVIDER_UNAVAILABLE",
        "INVALID_RESPONSE",
    }
    assert {e.value for e in ExcludedHitReason} == {
        "CROSS_TENANT",
        "SOFT_DELETED_SOURCE",
        "STALE_GENERATION",
        "ORPHANED_VECTOR",
        "SOURCE_HASH_MISMATCH",
        "BELOW_RELEVANCE_THRESHOLD",
        "DUPLICATE_CHUNK",
        "BYTE_BUDGET_TRUNCATED",
    }
    assert {e.value for e in EvidenceAuthorityTier} == {
        "TIER_0_SECURITY_CONTEXT",
        "TIER_1_CURRENT_OPERATIONAL_EVIDENCE",
        "TIER_2_HISTORICAL_ANALOGY",
        "TIER_3_UNTRUSTED_SYNTHESIS",
    }
    assert {e.value for e in DistanceMetric} == {"COSINE", "IP", "L2"}


def test_knowledge_identity_derivations_deterministic_and_mutation_sensitive() -> None:
    s1 = derive_knowledge_source_id(T1, KnowledgeSourceType.REVIEWED_RUNBOOK, "rb/a")
    assert s1 == derive_knowledge_source_id(T1, "reviewed_runbook", "rb/a")
    assert s1 != derive_knowledge_source_id(T2, "reviewed_runbook", "rb/a")
    assert s1 != derive_knowledge_source_id(T1, "sanitized_operational_note", "rb/a")
    assert s1 != derive_knowledge_source_id(T1, "reviewed_runbook", "rb/b")

    h1 = compute_content_sha256("hello")
    assert h1 == compute_content_sha256(b"hello")
    assert len(h1) == 64

    r1 = derive_document_revision_id(s1, "v1", h1, REDACTION_FP)
    assert r1 != derive_document_revision_id(s1, "v2", h1, REDACTION_FP)
    assert r1 != derive_document_revision_id(s1, "v1", compute_content_sha256("hello!"), REDACTION_FP)

    c1 = derive_chunk_id(r1, CHUNK_POLICY_FP, 0, 0, 5, compute_chunk_text_sha256("hello"))
    assert c1 != derive_chunk_id(r1, CHUNK_POLICY_FP, 1, 0, 5, compute_chunk_text_sha256("hello"))
    assert c1 != derive_chunk_id(r1, CHUNK_POLICY_FP, 0, 0, 4, compute_chunk_text_sha256("hello"))

    r2 = derive_document_revision_id(s1, "v2", h1, REDACTION_FP)
    # Order-invariant over eligible revision tuples (sorted canonically before hash)
    g_ab = derive_corpus_generation_id(T1, (r1, r2), EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, INDEX_CONFIG_FP, 1)
    g_ba = derive_corpus_generation_id(T1, (r2, r1), EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, INDEX_CONFIG_FP, 1)
    assert g_ab == g_ba
    assert g_ab != derive_corpus_generation_id(T1, (r1, r2), EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, INDEX_CONFIG_FP, 2)


def test_knowledge_identity_rejects_bool_and_malformed_inputs() -> None:
    s1 = derive_knowledge_source_id(T1, "reviewed_runbook", "rb/a")
    h1 = compute_content_sha256("abc")
    r1 = derive_document_revision_id(s1, "v1", h1, REDACTION_FP)

    with pytest.raises(KnowledgeIdentityError):
        derive_knowledge_source_id(T1, "unapproved_web_crawl", "rb/a")
    with pytest.raises(KnowledgeIdentityError):
        derive_chunk_id(r1, CHUNK_POLICY_FP, True, 0, 3, h1)  # bool-as-int
    with pytest.raises(KnowledgeIdentityError):
        derive_chunk_id(r1, CHUNK_POLICY_FP, 0, 5, 5, h1)  # char_end <= char_start
    with pytest.raises(KnowledgeIdentityError):
        derive_corpus_generation_id(T1, (r1, r1), EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, INDEX_CONFIG_FP, 1)  # dup
    with pytest.raises(KnowledgeIdentityError):
        derive_corpus_generation_id(T1, (r1,), EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, INDEX_CONFIG_FP, True)  # bool epoch
    with pytest.raises(KnowledgeIdentityError):
        compute_content_sha256("")
    with pytest.raises(KnowledgeIdentityError):
        compute_chunk_text_sha256("")


# ============================================================================
# 2. FULL-FIELD CANONICAL ROUND-TRIPS & EXIT GATE 1 (CITATION BINDING)
# ============================================================================


def test_knowledge_source_revision_chunk_citation_corpus_retrieval_roundtrip() -> None:
    chain = _build_valid_knowledge_chain()
    req, res = _build_valid_retrieval_pair(chain)

    for obj in (
        chain["source"],
        chain["doc_rev"],
        chain["chunk"],
        chain["citation"],
        chain["generation"],
        req,
        res,
    ):
        raw = serialize_knowledge_contract(obj)
        decoded = deserialize_knowledge_contract(raw, type(obj))
        assert decoded == obj
        assert serialize_knowledge_contract(decoded) == raw


def test_exit_gate_1_citation_binds_to_exact_source_revision_and_chunk() -> None:
    chain = _build_valid_knowledge_chain()
    verify_citation_binding(
        chain["citation"],
        source=chain["source"],
        document_revision=chain["doc_rev"],
        chunk=chain["chunk"],
        corpus_generation=chain["generation"],
    )

    # Soft-deleted source must fail binding
    deleted_chain = _build_valid_knowledge_chain(is_deleted=True)
    with pytest.raises(KnowledgeBindingError, match="Soft-deleted"):
        verify_citation_binding(
            deleted_chain["citation"],
            source=deleted_chain["source"],
            document_revision=deleted_chain["doc_rev"],
            chunk=deleted_chain["chunk"],
            corpus_generation=deleted_chain["generation"],
        )

    # Non-ACTIVE (STAGING) generation must fail binding
    staging_chain = _build_valid_knowledge_chain(generation_state=CorpusGenerationState.STAGING)
    with pytest.raises(KnowledgeBindingError, match="Non-ACTIVE"):
        verify_citation_binding(
            staging_chain["citation"],
            source=staging_chain["source"],
            document_revision=staging_chain["doc_rev"],
            chunk=staging_chain["chunk"],
            corpus_generation=staging_chain["generation"],
        )

    # Cross-tenant source/citation mismatch must fail
    other_tenant_chain = _build_valid_knowledge_chain(tenant_id=T2)
    with pytest.raises(KnowledgeBindingError, match="Cross-tenant"):
        verify_citation_binding(
            other_tenant_chain["citation"],
            source=chain["source"],
            document_revision=chain["doc_rev"],
            chunk=chain["chunk"],
            corpus_generation=chain["generation"],
        )

    # Forged excerpt not in chunk_text must fail
    forged_cit = chain["citation"].model_copy(update={"excerpt": "fabricated sentence not in chunk"})
    with pytest.raises(KnowledgeBindingError, match="exact substring"):
        verify_citation_binding(
            forged_cit,
            source=chain["source"],
            document_revision=chain["doc_rev"],
            chunk=chain["chunk"],
            corpus_generation=chain["generation"],
        )

    # Mutated chunk_id / content_sha256 / source_revision must fail
    for field, bad_val in (
        ("chunk_id", UUID("99999999-9999-4999-8999-999999999999")),
        ("document_revision_id", UUID("99999999-9999-4999-8999-999999999999")),
        ("content_sha256", "f" * 64),
        ("chunk_text_sha256", "e" * 64),
        ("source_revision", "rev-wrong"),
    ):
        mutated = chain["citation"].model_copy(update={field: bad_val})
        with pytest.raises(KnowledgeBindingError):
            verify_citation_binding(
                mutated,
                source=chain["source"],
                document_revision=chain["doc_rev"],
                chunk=chain["chunk"],
                corpus_generation=chain["generation"],
            )


# ============================================================================
# 3. EXIT GATE 2 (CORPUS/INDEX/MODEL COMPATIBILITY)
# ============================================================================


def test_exit_gate_2_corpus_index_model_compatibility_explicit() -> None:
    chain = _build_valid_knowledge_chain()
    req, res = _build_valid_retrieval_pair(chain)
    gen: CorpusGenerationContract = chain["generation"]
    verify_retrieval_corpus_compatibility(req, res, active_generation=gen)

    # Mismatch in embedding model, artifact SHA, dimension, index config, or manifest must fail
    for field, bad_val in (
        ("embedding_model_id", "other/model-v2"),
        ("embedding_artifact_sha256", "1" * 64),
        ("embedding_dimension", 768),
        ("index_config_fingerprint", "2" * 64),
        ("corpus_manifest_fingerprint", "3" * 64),
    ):
        bad_res = res.model_copy(update={field: bad_val})
        with pytest.raises(KnowledgeBindingError):
            verify_retrieval_corpus_compatibility(req, bad_res, active_generation=gen)

    # Non-ACTIVE generation cannot serve HIT result
    superseded_gen = gen.model_copy(update={"state": CorpusGenerationState.SUPERSEDED})
    with pytest.raises(KnowledgeBindingError, match="STALE_GENERATION"):
        verify_retrieval_corpus_compatibility(req, res, active_generation=superseded_gen)

    # Explicit STALE_GENERATION result against superseded generation passes compatibility
    stale_res = res.model_copy(
        update={"disposition": RetrievalDisposition.STALE_GENERATION, "hits": (), "excluded_reason_counts": ()}
    )
    verify_retrieval_corpus_compatibility(req, stale_res, active_generation=superseded_gen)

    # Generation state/activated_at consistency
    with pytest.raises(ValidationError, match="must have activated_at=None"):
        CorpusGenerationContract(
            **_with_fields(
                gen,
                state=CorpusGenerationState.STAGING,
                activated_at=ACTIVATED_AT,
            )
        )
    with pytest.raises(ValidationError, match="requires non-null activated_at"):
        CorpusGenerationContract(
            **_with_fields(
                gen,
                state=CorpusGenerationState.ACTIVE,
                activated_at=None,
            )
        )


# ============================================================================
# 4. EXIT GATE 3 (EMPTY, STALE, FAILED, TRUNCATED & ORDERING INVARIANTS)
# ============================================================================


@pytest.mark.parametrize(
    "disposition",
    [
        RetrievalDisposition.NO_RELEVANT_HIT,
        RetrievalDisposition.EMPTY_CORPUS,
        RetrievalDisposition.STALE_GENERATION,
        RetrievalDisposition.PROVIDER_TIMEOUT,
        RetrievalDisposition.PROVIDER_UNAVAILABLE,
        RetrievalDisposition.INVALID_RESPONSE,
    ],
)
def test_exit_gate_3_non_hit_dispositions_cannot_carry_hits_or_truncation(
    disposition: RetrievalDisposition,
) -> None:
    chain = _build_valid_knowledge_chain()
    _, hit_res = _build_valid_retrieval_pair(chain)

    # Valid explicit non-HIT outcome with empty hits round-trips cleanly
    valid_non_hit = RetrievalResultContract(
        **_with_fields(
            hit_res,
            disposition=disposition,
            hits=(),
            truncated=False,
            truncation_reason=None,
        )
    )
    assert deserialize_knowledge_contract(
        serialize_knowledge_contract(valid_non_hit), RetrievalResultContract
    ) == valid_non_hit

    # Non-HIT masquerading with hits must fail
    with pytest.raises(ValidationError, match="must return empty hits"):
        RetrievalResultContract(**_with_fields(hit_res, disposition=disposition))

    # Non-HIT setting truncated=True must fail
    with pytest.raises(ValidationError, match="cannot set truncated=True"):
        RetrievalResultContract(
            **_with_fields(
                hit_res,
                disposition=disposition,
                hits=(),
                truncated=True,
                truncation_reason=TruncationReason.TOP_K_LIMIT,
            )
        )


def test_exit_gate_3_hit_empty_truncation_and_deterministic_ordering() -> None:
    chain_a = _build_valid_knowledge_chain(source_key="rb/a", chunk_index=0)
    chain_b = _build_valid_knowledge_chain(source_key="rb/b", chunk_index=1)
    _, hit_res = _build_valid_retrieval_pair(chain_a)

    # HIT with empty hits must fail
    with pytest.raises(ValidationError, match="requires at least one"):
        RetrievalResultContract(**_with_fields(hit_res, hits=()))

    # Truncated without reason or non-truncated with reason must fail
    with pytest.raises(ValidationError, match="truncation_reason"):
        RetrievalResultContract(
            **_with_fields(hit_res, truncated=True, truncation_reason=None)
        )
    with pytest.raises(ValidationError, match="forbids setting truncation_reason"):
        RetrievalResultContract(
            **_with_fields(
                hit_res,
                truncated=False,
                truncation_reason=TruncationReason.BYTE_BUDGET_LIMIT,
            )
        )

    # Valid explicit truncated HIT round-trips cleanly
    trunc_ok = RetrievalResultContract(
        **_with_fields(
            hit_res,
            truncated=True,
            truncation_reason=TruncationReason.BYTE_BUDGET_LIMIT,
            excluded_reason_counts=(
                ExcludedHitCount(reason=ExcludedHitReason.BYTE_BUDGET_TRUNCATED, count=1),
            ),
        )
    )
    assert trunc_ok.truncated is True

    # Two hits in same generation with exact tie score: must break ties by ascending chunk_id
    cit_a: KnowledgeCitationContract = chain_a["citation"]
    cit_b = chain_b["citation"].model_copy(
        update={"corpus_generation_id": cit_a.corpus_generation_id}
    )
    low_cit, high_cit = sorted((cit_a, cit_b), key=lambda c: str(c.chunk_id))
    tied_ok = RetrievalResultContract(
        **_with_fields(
            hit_res,
            hits=(
                RetrievalHitContract(
                    rank=1,
                    citation=low_cit,
                    similarity_score=Decimal("0.8000"),
                    distance_metric=DistanceMetric.COSINE,
                    raw_distance=Decimal("0.2000"),
                ),
                RetrievalHitContract(
                    rank=2,
                    citation=high_cit,
                    similarity_score=Decimal("0.8000"),
                    distance_metric=DistanceMetric.COSINE,
                    raw_distance=Decimal("0.2000"),
                ),
            ),
        )
    )
    assert len(tied_ok.hits) == 2

    # Reversed tie order rejected
    with pytest.raises(ValidationError, match="ascending chunk_id"):
        RetrievalResultContract(
            **_with_fields(
                hit_res,
                hits=(
                    RetrievalHitContract(
                        rank=1,
                        citation=high_cit,
                        similarity_score=Decimal("0.8000"),
                        distance_metric=DistanceMetric.COSINE,
                        raw_distance=Decimal("0.2000"),
                    ),
                    RetrievalHitContract(
                        rank=2,
                        citation=low_cit,
                        similarity_score=Decimal("0.8000"),
                        distance_metric=DistanceMetric.COSINE,
                        raw_distance=Decimal("0.2000"),
                    ),
                ),
            )
        )

    # Cross-tenant or mixed-generation hit rejected
    foreign_cit = _build_valid_knowledge_chain(tenant_id=T2)["citation"]
    with pytest.raises(ValidationError, match="Cross-tenant"):
        RetrievalResultContract(
            **_with_fields(
                hit_res,
                hits=(
                    RetrievalHitContract(
                        rank=1,
                        citation=foreign_cit,
                        similarity_score=Decimal("0.9000"),
                        distance_metric=DistanceMetric.COSINE,
                        raw_distance=Decimal("0.1000"),
                    ),
                ),
            )
        )


# ============================================================================
# 5. EXIT GATE 4 (HISTORICAL ANALOGY VS CURRENT OBSERVATION) & CODEC GUARDS
# ============================================================================


def test_exit_gate_4_historical_knowledge_distinguishable_and_non_executable() -> None:
    chain = _build_valid_knowledge_chain()
    _, res = _build_valid_retrieval_pair(chain)
    assert chain["citation"].evidence_authority == "HISTORICAL_ANALOGY"
    assert res.evidence_authority == "HISTORICAL_ANALOGY"
    assert (
        EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY
        != EvidenceAuthorityTier.TIER_1_CURRENT_OPERATIONAL_EVIDENCE
    )

    # Attempting to label citation or retrieval result as CURRENT_OPERATIONAL_EVIDENCE fails
    cit_json = json.loads(serialize_knowledge_contract(chain["citation"]).decode("utf-8"))
    cit_json["evidence_authority"] = "CURRENT_OPERATIONAL_EVIDENCE"
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_contract(
            json.dumps(cit_json).encode("utf-8"), KnowledgeCitationContract
        )

    res_json = json.loads(serialize_knowledge_contract(res).decode("utf-8"))
    res_json["evidence_authority"] = "OBSERVED_FACT"
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_contract(
            json.dumps(res_json).encode("utf-8"), RetrievalResultContract
        )

    # Executable command or HTML script in excerpt rejected
    for bad_excerpt in (
        "Run kubectl delete pod api-0 immediately",
        "<script>alert(1)</script> cpu spike",
    ):
        with pytest.raises(ValidationError, match="forbidden|safety"):
            KnowledgeCitationContract(
                **_with_fields(chain["citation"], excerpt=bad_excerpt)
            )


def test_knowledge_codec_rejects_forged_objects_duplicate_keys_nan_bool_and_oversize() -> None:
    chain = _build_valid_knowledge_chain()
    req, res = _build_valid_retrieval_pair(chain)

    # Unknown field (smuggled raw filter expression on RetrievalFilterScope) rejected
    req_json = json.loads(serialize_knowledge_contract(req).decode("utf-8"))
    req_json["scope"]["filter_expression"] = "tenant_id != 'x'"
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_contract(
            json.dumps(req_json).encode("utf-8"), RetrievalRequestContract
        )

    # Duplicate JSON key rejected
    dup_raw = b'{"schema_version":"phase6-retrieval-request/1.0","schema_version":"phase6-retrieval-request/1.0"}'
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_contract(dup_raw, RetrievalRequestContract)

    # Non-finite JSON (NaN/Infinity), negative zero, bool-as-number, naive timestamp rejected
    res_dict = json.loads(serialize_knowledge_contract(res).decode("utf-8"))
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_contract(
            json.dumps(res_dict).replace('"12.3400"', "NaN").encode("utf-8"),
            RetrievalResultContract,
        )
    bad_neg_zero = {**res_dict, "query_elapsed_ms": "-0.0000"}
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_contract(
            json.dumps(bad_neg_zero).encode("utf-8"), RetrievalResultContract
        )
    bad_bool = {**res_dict, "attempt_count": True}
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_contract(
            json.dumps(bad_bool).encode("utf-8"), RetrievalResultContract
        )
    bad_naive = {**res_dict, "queried_at": "2026-12-20T10:15:00"}
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_contract(
            json.dumps(bad_naive).encode("utf-8"), RetrievalResultContract
        )

    # Forged model_construct object with bypassed validators rejected by serializer
    forged = KnowledgeSourceContract.model_construct(
        schema_version="phase6-knowledge-source/1.0",
        source_id=UUID("99999999-9999-4999-8999-999999999999"),
        tenant_id=T1,
        source_type=KnowledgeSourceType.REVIEWED_RUNBOOK,
        canonical_source_key="rb/forged",
        title="Forged",
        is_deleted=False,
        deleted_at=None,
        created_at=CREATED_AT,
        updated_at=UPDATED_AT,
    )
    with pytest.raises(KnowledgeSerializationError):
        serialize_knowledge_contract(forged)

    # Oversized wire payload fails with KnowledgeLimitError before decode
    with pytest.raises(KnowledgeLimitError):
        deserialize_knowledge_contract(b"{" + b" " * (20 * 1024) + b"}", RetrievalRequestContract)


def test_task_6_2_c1_pure_module_import_isolation_and_acyclic_dag() -> None:
    repo_backend = Path(__file__).resolve().parents[2]
    id_path = repo_backend / "app" / "knowledge" / "identity.py"
    ct_path = repo_backend / "app" / "knowledge" / "contracts.py"
    forbidden_roots = {
        "sqlalchemy",
        "asyncpg",
        "pymilvus",
        "milvus",
        "anthropic",
        "httpx",
        "requests",
        "langgraph",
        "nemoguardrails",
        "torch",
        "onnxruntime",
        "FlagEmbedding",
        "aiokafka",
        "redis",
        "fastapi",
    }

    def imported_modules(path: Path) -> set[str]:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        mods: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mods.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module)
        return mods

    id_imports = imported_modules(id_path)
    ct_imports = imported_modules(ct_path)

    # Acyclic Layer 0 -> Layer 1 check (IR62-A1-NB-01)
    assert not any(m.startswith("app.knowledge.contracts") or m.startswith("app.agents") for m in id_imports)
    assert not any(m.startswith("app.agents") for m in ct_imports)

    # Zero forbidden runtime/IO imports (REQ-6.2-15)
    for mods in (id_imports, ct_imports):
        roots = {m.split(".")[0] for m in mods}
        assert roots.isdisjoint(forbidden_roots)


def test_c1_r1_repairs_span_empty_corpus_and_max_response_bytes() -> None:
    """Explicit regression coverage for BLK-6.2-C1-01, BLK-6.2-C1-02, and BLK-6.2-C1-03."""
    chain = _build_valid_knowledge_chain()
    req, res = _build_valid_retrieval_pair(chain)
    gen: CorpusGenerationContract = chain["generation"]
    chk: KnowledgeChunkContract = chain["chunk"]

    # BLK-6.2-C1-01: impossible chunk span (char_end - char_start < len(chunk_text))
    bad_chunk_id = derive_chunk_id(
        chk.document_revision_id, CHUNK_POLICY_FP, 0, 0, 1, chk.chunk_text_sha256
    )
    with pytest.raises(ValidationError, match="len\\(chunk_text\\)"):
        KnowledgeChunkContract(
            **_with_fields(chk, chunk_id=bad_chunk_id, char_start=0, char_end=1)
        )

    # BLK-6.2-C1-01: impossible citation span (char_end - char_start < len(excerpt))
    with pytest.raises(ValidationError, match="len\\(excerpt\\)"):
        KnowledgeCitationContract(
            **_with_fields(chain["citation"], char_start=0, char_end=2)
        )

    # BLK-6.2-C1-02: zero-chunk ACTIVE generation cannot support citation, HIT, or NO_RELEVANT_HIT
    empty_gen = gen.model_copy(update={"eligible_chunk_count": 0})
    with pytest.raises(KnowledgeBindingError, match="eligible_chunk_count == 0"):
        verify_citation_binding(
            chain["citation"],
            source=chain["source"],
            document_revision=chain["doc_rev"],
            chunk=chk,
            corpus_generation=empty_gen,
        )
    with pytest.raises(KnowledgeBindingError, match="eligible_chunk_count == 0"):
        verify_retrieval_corpus_compatibility(req, res, active_generation=empty_gen)

    no_hit_res = RetrievalResultContract(
        **_with_fields(
            res,
            disposition=RetrievalDisposition.NO_RELEVANT_HIT,
            hits=(),
            excluded_reason_counts=(),
            truncated=False,
            truncation_reason=None,
        )
    )
    with pytest.raises(KnowledgeBindingError, match="eligible_chunk_count == 0"):
        verify_retrieval_corpus_compatibility(req, no_hit_res, active_generation=empty_gen)

    # Empty corpus with explicit EMPTY_CORPUS disposition passes
    empty_ok = RetrievalResultContract(
        **_with_fields(
            res,
            disposition=RetrievalDisposition.EMPTY_CORPUS,
            hits=(),
            excluded_reason_counts=(),
            truncated=False,
            truncation_reason=None,
        )
    )
    verify_retrieval_corpus_compatibility(req, empty_ok, active_generation=empty_gen)

    # BLK-6.2-C1-03: serialized result exceeding request.max_response_bytes fails closed
    tight_req = RetrievalRequestContract(**_with_fields(req, max_response_bytes=1024))
    assert len(serialize_knowledge_contract(res)) > tight_req.max_response_bytes
    with pytest.raises(KnowledgeBindingError, match="max_response_bytes"):
        verify_retrieval_corpus_compatibility(tight_req, res, active_generation=gen)

