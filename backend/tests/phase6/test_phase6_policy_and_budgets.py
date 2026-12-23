"""Task 6.3-C1 tests & valid/invalid configuration fixtures for backend/app/knowledge/config.py.

Covers all Task 6.3-C1 exit gates and REQ-6.3-01..REQ-6.3-05 (D63-01..D63-05):
1. Equivalent configurations produce identical canonical fingerprints.
2. Invalid weights, non-finite thresholds, impossible overlap, and unbounded
   collection sizes reject fail-closed before execution.
3. Search parameters remain compatible with approved Task 6.2 embedding, corpus,
   and retrieval contracts.
4. Semantic configuration changes produce distinct canonical fingerprints.
5. Strict Layer 2a AST import isolation, PEP 420 zero __init__.py, caller decimal
   context isolation, and D1-R3 2-stage split private-key marker screening.
"""

from __future__ import annotations

import ast
import copy
import json
import math
from datetime import datetime, timezone
from decimal import (
    ROUND_CEILING,
    ROUND_UP,
    Context,
    Decimal,
    DivisionByZero,
    Inexact,
    InvalidOperation,
    Overflow,
    Rounded,
    localcontext,
)
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import UUID

import pytest
from pydantic import ValidationError

import app.knowledge.config as knowledge_config
from app.knowledge.config import (
    DEFAULT_ADDITIONAL_PII_FAMILIES,
    MANDATORY_INHERITED_REDACTION_FAMILIES,
    MAX_CONFIG_CHUNK_CHARS,
    MAX_CONFIG_CHUNK_TOKENS,
    MAX_CONFIG_CORPUS_BYTES,
    MAX_KNOWLEDGE_POLICY_BYTES,
    PINNED_BGE_M3_DIMENSION,
    PINNED_BGE_M3_MODEL_ID,
    PINNED_BGE_M3_REVISION,
    PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
    REQUIRED_DETERMINISTIC_TIE_KEYS,
    EmbeddingPolicyConfig,
    KnowledgeChunkingPolicyConfig,
    KnowledgeConfigError,
    KnowledgeIngestionPolicyConfig,
    KnowledgePolicyConfig,
    KnowledgeRedactionPolicyConfig,
    PrivateKeyBoundaryDiagnostic,
    RedactionDisposition,
    RetrievalPolicyConfig,
    RetrievalScoreWeightsConfig,
    RetrievalTieKey,
    ScoreMappingMode,
    SourceEncodingMode,
    SourceFreshnessPolicyConfig,
    TruncationPolicyConfig,
    VectorIndexSearchPolicyConfig,
    VectorIndexType,
    compute_chunk_policy_fingerprint,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    compute_redaction_policy_fingerprint,
    compute_retrieval_policy_fingerprint,
    default_knowledge_policy_config,
    deserialize_knowledge_policy,
    has_private_key_boundary_marker,
    map_cosine_to_unit_score,
    map_raw_distance_to_unit_score,
    normalize_and_screen_source_text,
    project_knowledge_policy,
    retrieval_hit_sort_key,
    serialize_knowledge_policy,
    validate_knowledge_policy_before_execution,
    verify_knowledge_policy_contract_compatibility,
    verify_l2_unit_norm,
)
from app.knowledge.contracts import (
    MAX_RETRIEVAL_ATTEMPTS,
    MAX_RETRIEVAL_RESULT_BYTES,
    MAX_RETRIEVAL_TOP_K,
    MAX_SOURCE_DOCUMENT_BYTES,
    CorpusGenerationContract,
    CorpusGenerationState,
    DistanceMetric,
    KnowledgeBindingError,
    KnowledgeCitationContract,
    KnowledgeLimitError,
    KnowledgeSerializationError,
    KnowledgeSourceType,
    RetrievalDisposition,
    RetrievalFilterScope,
    RetrievalHitContract,
    RetrievalRequestContract,
    RetrievalResultContract,
    TruncationReason,
    WarmColdState,
    verify_retrieval_corpus_compatibility,
)
from app.knowledge.identity import (
    MAX_CHUNK_INDEX,
    MAX_ELIGIBLE_CHUNKS,
    MAX_ELIGIBLE_REVISIONS,
    compute_chunk_text_sha256,
    compute_content_sha256,
    compute_corpus_manifest_fingerprint,
    derive_chunk_id,
    derive_corpus_generation_id,
    derive_document_revision_id,
    derive_knowledge_source_id,
)

T1 = UUID("11111111-1111-4111-8111-111111111111")
REQ_1 = UUID("22222222-2222-4222-8222-222222222222")
CREATED_AT = datetime(2026, 12, 23, 8, 0, 0, tzinfo=timezone.utc)
ACTIVATED_AT = datetime(2026, 12, 23, 8, 5, 0, tzinfo=timezone.utc)
QUERIED_AT = datetime(2026, 12, 23, 8, 10, 0, tzinfo=timezone.utc)
EMBED_ART_SHA = "e" * 64


# ============================================================================
# FROZEN VALID & INVALID CONFIGURATION FIXTURES (Task 6.3-C1 Required Output 3)
# ============================================================================


def build_valid_knowledge_config_fixtures() -> dict[str, KnowledgePolicyConfig]:
    """Deterministic catalog of valid Task 6.3-C1 knowledge configuration fixtures."""
    baseline = default_knowledge_policy_config()
    hnsw_tight = KnowledgePolicyConfig(
        policy_version="phase6-knowledge-policy/1.0-hnsw-tight",
        ingestion=KnowledgeIngestionPolicyConfig(
            allowed_source_types=(
                KnowledgeSourceType.REVIEWED_RUNBOOK,
                KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
            ),
            max_document_bytes=131_072,
            max_documents_per_generation=128,
            max_chunks_per_document=256,
            max_chunks_per_generation=2_048,
            max_corpus_bytes=8_388_608,
        ),
        chunking=KnowledgeChunkingPolicyConfig(
            chunk_tokens_min=16,
            chunk_tokens_max=256,
            chunk_overlap_tokens=32,
            max_chunk_chars=2_048,
        ),
        index=VectorIndexSearchPolicyConfig(
            index_type=VectorIndexType.HNSW,
            metric=DistanceMetric.COSINE,
            m=24,
            ef_construction=200,
            ef_search=80,
            max_candidates=40,
        ),
        retrieval=RetrievalPolicyConfig(
            top_k_default=3,
            top_k_max=8,
            candidate_multiplier=5,
            min_relevance_score=Decimal("0.6500"),
            max_response_bytes=32_768,
            max_attempts_per_logical_search=1,
        ),
        freshness=SourceFreshnessPolicyConfig(max_runbook_review_age_days=180),
        truncation=TruncationPolicyConfig(
            allowed_truncation_reasons=(
                TruncationReason.TOP_K_LIMIT,
                TruncationReason.BYTE_BUDGET_LIMIT,
            )
        ),
    )
    ivf_ip_hybrid = KnowledgePolicyConfig(
        policy_version="phase6-knowledge-policy/1.0-ivf-ip-hybrid",
        embedding=EmbeddingPolicyConfig(
            dense_only=False,
            l2_normalize=True,
            l2_norm_tolerance=Decimal("0.0005"),
        ),
        index=VectorIndexSearchPolicyConfig(
            index_type=VectorIndexType.IVF_FLAT,
            metric=DistanceMetric.IP,
            m=None,
            ef_construction=None,
            ef_search=None,
            nlist=128,
            nprobe=16,
            max_candidates=40,
        ),
        retrieval=RetrievalPolicyConfig(
            score_mapping=ScoreMappingMode.IP_UNIT_CLAMPED_HALF_EVEN_4DP,
            weights=RetrievalScoreWeightsConfig(
                dense_similarity=Decimal("0.7000"),
                lexical=Decimal("0.2000"),
                recency=Decimal("0.1000"),
            ),
        ),
    )
    flat_l2 = KnowledgePolicyConfig(
        policy_version="phase6-knowledge-policy/1.0-flat-l2",
        embedding=EmbeddingPolicyConfig(
            dense_only=True,
            l2_normalize=False,
        ),
        index=VectorIndexSearchPolicyConfig(
            index_type=VectorIndexType.FLAT,
            metric=DistanceMetric.L2,
            m=None,
            ef_construction=None,
            ef_search=None,
            nlist=None,
            nprobe=None,
            max_candidates=40,
        ),
        retrieval=RetrievalPolicyConfig(
            score_mapping=ScoreMappingMode.L2_INVERSE_UNIT_HALF_EVEN_4DP,
        ),
    )
    return {
        "baseline_d1_r3": baseline,
        "hnsw_tight": hnsw_tight,
        "ivf_ip_hybrid": ivf_ip_hybrid,
        "flat_l2": flat_l2,
    }


def build_invalid_knowledge_config_payloads() -> dict[str, dict[str, Any]]:
    """Deterministic catalog of invalid JSON payloads exercising every fail-closed gate."""
    base = project_knowledge_policy(default_knowledge_policy_config())

    def mutated(*path: str, value: Any) -> dict[str, Any]:
        doc = copy.deepcopy(base)
        cur: Any = doc
        for key in path[:-1]:
            cur = cur[key]
        cur[path[-1]] = value
        return doc

    return {
        "zero_max_document_bytes": mutated("ingestion", "max_document_bytes", value=0),
        "exceeds_contract_doc_bytes": mutated(
            "ingestion", "max_document_bytes", value=MAX_SOURCE_DOCUMENT_BYTES + 1
        ),
        "bool_as_int_max_docs": mutated(
            "ingestion", "max_documents_per_generation", value=True
        ),
        "unbounded_chunks_per_gen": mutated(
            "ingestion", "max_chunks_per_generation", value=MAX_ELIGIBLE_CHUNKS + 1
        ),
        "unbounded_corpus_bytes": mutated(
            "ingestion", "max_corpus_bytes", value=MAX_CONFIG_CORPUS_BYTES + 1
        ),
        "corpus_smaller_than_doc": mutated("ingestion", "max_corpus_bytes", value=1024),
        "unknown_source_type": mutated(
            "ingestion", "allowed_source_types", value=["arbitrary_web_url"]
        ),
        "non_utf8_encoding": mutated("ingestion", "encoding", value="latin-1"),
        "remote_fetch_enabled": mutated(
            "ingestion", "allow_remote_fetch_urls", value=True
        ),
        "missing_red08_family": mutated(
            "redaction", "inherited_families", value=list(MANDATORY_INHERITED_REDACTION_FAMILIES[:-1])
        ),
        "presidio_silently_enabled": mutated("redaction", "presidio_enabled", value=True),
        "spacy_silently_enabled": mutated("redaction", "spacy_enabled", value=True),
        "partial_credential_replacement": mutated(
            "redaction", "partial_line_replacement_allowed", value=True
        ),
        "overlap_equals_chunk_max": mutated(
            "chunking", "chunk_overlap_tokens", value=512
        ),
        "overlap_exceeds_chunk_max": mutated(
            "chunking", "chunk_overlap_tokens", value=600
        ),
        "negative_overlap": mutated("chunking", "chunk_overlap_tokens", value=-1),
        "chunk_min_gt_max": mutated("chunking", "chunk_tokens_min", value=513),
        "floating_tokenizer_revision": mutated(
            "chunking", "tokenizer_revision", value="main"
        ),
        "chunk_chars_lt_chunk_tokens": mutated("chunking", "max_chunk_chars", value=256),
        "wrong_bge_m3_dimension": mutated("embedding", "dimension", value=768),
        "floating_embedding_revision": mutated("embedding", "revision", value="latest"),
        "cosine_without_l2_normalize": mutated("embedding", "l2_normalize", value=False),
        "hnsw_ef_search_lt_candidates": mutated("index", "ef_search", value=39),
        "hnsw_ef_construction_lt_m": mutated(
            "index",
            value={
                "ef_construction": 16,
                "ef_search": 64,
                "index_type": "HNSW",
                "m": 64,
                "max_candidates": 40,
                "metric": "COSINE",
                "nlist": None,
                "nprobe": None,
            },
        ),
        "hnsw_with_inapplicable_nprobe": mutated("index", "nprobe", value=8),
        "top_k_default_gt_max": mutated("retrieval", "top_k_default", value=11),
        "top_k_max_exceeds_contract": mutated(
            "retrieval", "top_k_max", value=MAX_RETRIEVAL_TOP_K + 1
        ),
        "candidates_lt_topk_times_mult": mutated("index", "max_candidates", value=20),
        "weights_sum_gt_one": mutated(
            "retrieval",
            "weights",
            value={"dense_similarity": "0.8000", "lexical": "0.3000", "recency": "0.0000"},
        ),
        "weights_sum_lt_one": mutated(
            "retrieval",
            "weights",
            value={"dense_similarity": "0.9000", "lexical": "0.0000", "recency": "0.0000"},
        ),
        "dense_only_nonzero_lexical": mutated(
            "retrieval",
            "weights",
            value={"dense_similarity": "0.8000", "lexical": "0.2000", "recency": "0.0000"},
        ),
        "nan_min_relevance": mutated("retrieval", "min_relevance_score", value="NaN"),
        "inf_min_relevance": mutated("retrieval", "min_relevance_score", value="Infinity"),
        "negative_zero_relevance": mutated(
            "retrieval", "min_relevance_score", value="-0.0000"
        ),
        "relevance_gt_one": mutated("retrieval", "min_relevance_score", value="1.0001"),
        "non_deterministic_tie_order": mutated(
            "retrieval",
            "tie_keys",
            value=[
                "canonical_chunk_id_asc",
                "similarity_score_desc",
                "document_revision_id_asc",
            ],
        ),
        "stale_substitution_enabled": mutated(
            "freshness", "forbid_stale_generation_substitution", value=False
        ),
        "implicit_source_truncation": mutated(
            "truncation", "implicit_source_truncation_allowed", value=True
        ),
        "unknown_extra_field": {**copy.deepcopy(base), "unexpected_knob": 1},
    }


def _build_compatible_contracts(
    cfg: KnowledgePolicyConfig,
) -> tuple[CorpusGenerationContract, RetrievalRequestContract, RetrievalResultContract]:
    src_id = derive_knowledge_source_id(
        T1, KnowledgeSourceType.REVIEWED_RUNBOOK.value, "runbooks/cpu-saturation-v1"
    )
    red_fp = compute_redaction_policy_fingerprint(cfg)
    chunk_fp = compute_chunk_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)

    doc_text = "Historical CPU saturation runbook: inspect worker pool saturation and queue latency."
    content_sha = compute_content_sha256(doc_text)
    doc_rev_id = derive_document_revision_id(src_id, "rev-2026-12-23", content_sha, red_fp)
    chunk_sha = compute_chunk_text_sha256(doc_text)
    chunk_id = derive_chunk_id(doc_rev_id, chunk_fp, 0, 0, len(doc_text), chunk_sha)

    manifest_fp = compute_corpus_manifest_fingerprint(
        T1, (doc_rev_id,), (chunk_id,), cfg.embedding.model_id, EMBED_ART_SHA, idx_fp
    )
    gen_id = derive_corpus_generation_id(
        T1, (doc_rev_id,), cfg.embedding.model_id, EMBED_ART_SHA, idx_fp, 1
    )
    gen = CorpusGenerationContract(
        corpus_generation_id=gen_id,
        tenant_id=T1,
        activation_epoch=1,
        state=CorpusGenerationState.ACTIVE,
        eligible_document_revision_ids=(doc_rev_id,),
        eligible_chunk_count=1,
        embedding_model_id=cfg.embedding.model_id,
        embedding_artifact_sha256=EMBED_ART_SHA,
        embedding_dimension=cfg.embedding.dimension,
        index_config_fingerprint=idx_fp,
        corpus_manifest_fingerprint=manifest_fp,
        created_at=CREATED_AT,
        activated_at=ACTIVATED_AT,
    )
    req = RetrievalRequestContract(
        request_id=REQ_1,
        scope=RetrievalFilterScope(
            trusted_tenant_id=T1,
            trusted_environment="staging",
            corpus_generation_id=gen_id,
            allowed_source_types=cfg.ingestion.allowed_source_types,
        ),
        query_text="order-service cpu saturation queue backlog",
        top_k=cfg.retrieval.top_k_default,
        min_relevance_score=cfg.retrieval.min_relevance_score,
        max_response_bytes=cfg.retrieval.max_response_bytes,
        expected_corpus_manifest_fingerprint=manifest_fp,
        expected_embedding_model_id=cfg.embedding.model_id,
        expected_embedding_artifact_sha256=EMBED_ART_SHA,
        expected_embedding_dimension=cfg.embedding.dimension,
        expected_index_config_fingerprint=idx_fp,
    )
    citation = KnowledgeCitationContract(
        tenant_id=T1,
        corpus_generation_id=gen_id,
        source_id=src_id,
        source_type=KnowledgeSourceType.REVIEWED_RUNBOOK,
        source_revision="rev-2026-12-23",
        document_revision_id=doc_rev_id,
        chunk_id=chunk_id,
        content_sha256=content_sha,
        chunk_text_sha256=chunk_sha,
        char_start=0,
        char_end=len(doc_text),
        section_path="Diagnostics/CPU",
        excerpt=doc_text[:64],
    )
    res = RetrievalResultContract(
        request_id=REQ_1,
        trusted_tenant_id=T1,
        corpus_generation_id=gen_id,
        corpus_manifest_fingerprint=manifest_fp,
        embedding_model_id=cfg.embedding.model_id,
        embedding_artifact_sha256=EMBED_ART_SHA,
        embedding_dimension=cfg.embedding.dimension,
        index_config_fingerprint=idx_fp,
        disposition=RetrievalDisposition.HIT,
        hits=(
            RetrievalHitContract(
                rank=1,
                citation=citation,
                similarity_score=map_cosine_to_unit_score(Decimal("0.2000")),
                distance_metric=cfg.index.metric,
                raw_distance=Decimal("0.2000"),
            ),
        ),
        truncated=False,
        truncation_reason=None,
        warm_cold_state=WarmColdState.WARM,
        attempt_count=1,
        query_elapsed_ms=Decimal("12.3400"),
        queried_at=QUERIED_AT,
    )
    return gen, req, res


# ============================================================================
# REQ-6.3-01..REQ-6.3-05 NAMED TRACEABILITY ORACLES (10 Exact D1-R3 Test IDs)
# ============================================================================


def test_knowledge_ingestion_policy_valid_bounds_and_canonical_roundtrip() -> None:
    cfg = default_knowledge_policy_config()
    assert cfg.ingestion.encoding == SourceEncodingMode.UTF8_STRICT_NO_BOM
    assert cfg.ingestion.max_document_bytes == 262_144
    assert cfg.ingestion.max_documents_per_generation == 256
    assert cfg.ingestion.max_chunks_per_document == 512
    assert cfg.ingestion.max_chunks_per_generation == 4_096
    assert cfg.ingestion.max_corpus_bytes == 16_777_216
    assert cfg.ingestion.allowed_source_types == (
        KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
        KnowledgeSourceType.REVIEWED_RUNBOOK,
        KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
    )

    raw = serialize_knowledge_policy(cfg)
    decoded = deserialize_knowledge_policy(raw)
    assert decoded == cfg
    assert serialize_knowledge_policy(decoded) == raw
    assert compute_knowledge_policy_fingerprint(decoded) == compute_knowledge_policy_fingerprint(cfg)
    assert len(raw) <= MAX_KNOWLEDGE_POLICY_BYTES


def test_knowledge_ingestion_policy_rejects_unbounded_caps_unknown_source_and_non_utf8() -> None:
    with pytest.raises(ValidationError):
        KnowledgeIngestionPolicyConfig(max_document_bytes=0)
    with pytest.raises(ValidationError):
        KnowledgeIngestionPolicyConfig(max_document_bytes=MAX_SOURCE_DOCUMENT_BYTES + 1)
    with pytest.raises(ValidationError):
        KnowledgeIngestionPolicyConfig(max_documents_per_generation=MAX_ELIGIBLE_REVISIONS + 1)
    with pytest.raises(ValidationError):
        KnowledgeIngestionPolicyConfig(max_chunks_per_document=MAX_CHUNK_INDEX + 1)
    with pytest.raises(ValidationError):
        KnowledgeIngestionPolicyConfig(max_chunks_per_generation=MAX_ELIGIBLE_CHUNKS + 1)
    with pytest.raises(ValidationError):
        KnowledgeIngestionPolicyConfig(max_corpus_bytes=0)
    with pytest.raises(ValidationError):
        KnowledgeIngestionPolicyConfig(max_document_bytes=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        KnowledgeIngestionPolicyConfig(allowed_source_types=("https://evil.example/doc",))  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        KnowledgeIngestionPolicyConfig(encoding="utf-16")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        KnowledgeIngestionPolicyConfig(
            max_documents_per_generation=2,
            max_chunks_per_document=4,
            max_chunks_per_generation=9,
        )

    # Exact UTF-8 strict no-BOM & byte cap enforcement in screening helper
    assert normalize_and_screen_source_text(b"\xef\xbb\xbfClean text")[0:2] == (
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
        "UTF8_BOM_FORBIDDEN",
    )
    assert normalize_and_screen_source_text(b"\xff\xfeinvalid")[0:2] == (
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
        "INVALID_UTF8_ENCODING",
    )
    assert normalize_and_screen_source_text(b"a" * 262_145)[0:2] == (
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
        "DOCUMENT_BYTES_LIMIT_EXCEEDED",
    )
    max_clean = ("ok " * 87_381) + "x"
    assert len(max_clean.encode("utf-8")) == 262_144
    assert normalize_and_screen_source_text(max_clean)[0] == RedactionDisposition.ACCEPT_CANONICAL_TEXT


def test_redaction_policy_deterministic_rules_and_fingerprint() -> None:
    cfg = default_knowledge_policy_config()
    fp1 = compute_redaction_policy_fingerprint(cfg)
    fp2 = compute_redaction_policy_fingerprint(default_knowledge_policy_config())
    assert fp1 == fp2
    assert len(fp1) == 64

    # Reordered set-like families canonicalize to identical fingerprint
    reordered = KnowledgePolicyConfig(
        redaction=KnowledgeRedactionPolicyConfig(
            inherited_families=tuple(reversed(MANDATORY_INHERITED_REDACTION_FAMILIES)),
            additional_pii_families=tuple(reversed(DEFAULT_ADDITIONAL_PII_FAMILIES)),
        )
    )
    assert compute_redaction_policy_fingerprint(reordered) == fp1
    assert cfg.redaction.presidio_enabled is False
    assert cfg.redaction.spacy_enabled is False


def test_redaction_policy_rejects_disabled_redaction_and_unapproved_ner_activation() -> None:
    with pytest.raises(ValidationError):
        KnowledgeRedactionPolicyConfig(inherited_families=("RED-01", "RED-02"))
    with pytest.raises(ValidationError):
        KnowledgeRedactionPolicyConfig(additional_pii_families=())
    with pytest.raises(ValidationError):
        KnowledgeRedactionPolicyConfig(presidio_enabled=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        KnowledgeRedactionPolicyConfig(spacy_enabled=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        KnowledgeRedactionPolicyConfig(partial_line_replacement_allowed=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        KnowledgeRedactionPolicyConfig(scan_before_flattening=False)  # type: ignore[arg-type]


def test_chunking_policy_valid_overlap_tokenizer_pin_and_fingerprint() -> None:
    cfg = default_knowledge_policy_config()
    assert cfg.chunking.chunk_tokens_min == 1
    assert cfg.chunking.chunk_tokens_max == 512
    assert cfg.chunking.chunk_overlap_tokens == 64
    assert cfg.chunking.max_chunk_chars == 4_096
    assert cfg.chunking.tokenizer_model == PINNED_BGE_M3_MODEL_ID
    assert cfg.chunking.tokenizer_revision == PINNED_BGE_M3_REVISION
    assert cfg.chunking.tokenizer_json_sha256 == PINNED_BGE_M3_TOKENIZER_JSON_SHA256

    fp_full_a = compute_chunk_policy_fingerprint(cfg)
    fp_full_b = compute_chunk_policy_fingerprint(default_knowledge_policy_config())
    assert fp_full_a == fp_full_b
    assert len(fp_full_a) == 64


def test_chunking_policy_rejects_overlap_gte_size_unpinned_tokenizer_and_bools() -> None:
    with pytest.raises(ValidationError):
        KnowledgeChunkingPolicyConfig(chunk_tokens_max=512, chunk_overlap_tokens=512)
    with pytest.raises(ValidationError):
        KnowledgeChunkingPolicyConfig(chunk_tokens_max=512, chunk_overlap_tokens=513)
    with pytest.raises(ValidationError):
        KnowledgeChunkingPolicyConfig(chunk_overlap_tokens=-1)
    with pytest.raises(ValidationError):
        KnowledgeChunkingPolicyConfig(chunk_tokens_min=600, chunk_tokens_max=512)
    with pytest.raises(ValidationError):
        KnowledgeChunkingPolicyConfig(chunk_tokens_max=512, max_chunk_chars=256)
    with pytest.raises(ValidationError):
        KnowledgeChunkingPolicyConfig(tokenizer_revision="main")
    with pytest.raises(ValidationError):
        KnowledgeChunkingPolicyConfig(chunk_overlap_tokens=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        KnowledgeChunkingPolicyConfig(chunk_tokens_max=MAX_CONFIG_CHUNK_TOKENS + 1)
    with pytest.raises(ValidationError):
        KnowledgeChunkingPolicyConfig(max_chunk_chars=MAX_CONFIG_CHUNK_CHARS + 1)


def test_embedding_and_index_policy_valid_bge_m3_and_index_fingerprint() -> None:
    cfg = default_knowledge_policy_config()
    assert cfg.embedding.model_id == PINNED_BGE_M3_MODEL_ID
    assert cfg.embedding.dimension == PINNED_BGE_M3_DIMENSION
    assert cfg.embedding.l2_normalize is True
    assert cfg.index.index_type == VectorIndexType.HNSW
    assert cfg.index.metric == DistanceMetric.COSINE
    assert cfg.index.m == 16
    assert cfg.index.ef_construction == 128
    assert cfg.index.ef_search == 64
    assert cfg.index.max_candidates == 40
    assert cfg.index.nprobe is None

    idx_fp = compute_index_config_fingerprint(cfg)
    assert len(idx_fp) == 64
    assert idx_fp == compute_index_config_fingerprint(default_knowledge_policy_config())

    # L2 unit norm verification helper
    unit_vec = [1.0 / math.sqrt(PINNED_BGE_M3_DIMENSION)] * PINNED_BGE_M3_DIMENSION
    norm = verify_l2_unit_norm(unit_vec, cfg)
    assert abs(norm - 1.0) <= float(cfg.embedding.l2_norm_tolerance)


def test_embedding_and_index_policy_rejects_wrong_dim_unpinned_sha_and_invalid_index_params() -> None:
    with pytest.raises(ValidationError):
        EmbeddingPolicyConfig(dimension=768)
    with pytest.raises(ValidationError):
        EmbeddingPolicyConfig(revision="latest")
    with pytest.raises(ValidationError):
        EmbeddingPolicyConfig(l2_norm_tolerance=Decimal("0.0000"))
    with pytest.raises(ValidationError):
        EmbeddingPolicyConfig(l2_norm_tolerance=Decimal("NaN"))
    with pytest.raises(ValidationError):
        VectorIndexSearchPolicyConfig(ef_search=39, max_candidates=40)
    with pytest.raises(ValidationError):
        VectorIndexSearchPolicyConfig(index_type=VectorIndexType.HNSW, nprobe=8)
    with pytest.raises(ValidationError):
        VectorIndexSearchPolicyConfig(
            index_type=VectorIndexType.IVF_FLAT, m=None, ef_construction=None, ef_search=None, nlist=16, nprobe=17
        )
    with pytest.raises(ValidationError):
        VectorIndexSearchPolicyConfig(
            index_type=VectorIndexType.FLAT, m=16, ef_construction=None, ef_search=None
        )
    with pytest.raises(ValidationError):
        KnowledgePolicyConfig(embedding=EmbeddingPolicyConfig(l2_normalize=False))

    # L2 norm helper rejections
    with pytest.raises(KnowledgeConfigError):
        verify_l2_unit_norm([0.0] * PINNED_BGE_M3_DIMENSION)
    with pytest.raises(KnowledgeConfigError):
        verify_l2_unit_norm([float("nan")] + [0.0] * (PINNED_BGE_M3_DIMENSION - 1))
    with pytest.raises(KnowledgeConfigError):
        verify_l2_unit_norm([1.0] * (PINNED_BGE_M3_DIMENSION - 1))
    with pytest.raises(KnowledgeConfigError):
        verify_l2_unit_norm([1.0] * PINNED_BGE_M3_DIMENSION)
    with pytest.raises(KnowledgeConfigError):
        verify_l2_unit_norm([True] * PINNED_BGE_M3_DIMENSION)  # type: ignore[list-item]


def test_retrieval_policy_top_k_weights_and_deterministic_tie_order() -> None:
    cfg = default_knowledge_policy_config()
    assert cfg.retrieval.top_k_default == 5
    assert cfg.retrieval.top_k_max == 10
    assert cfg.retrieval.candidate_multiplier == 4
    assert cfg.retrieval.min_relevance_score == Decimal("0.6000")
    assert cfg.retrieval.tie_keys == REQUIRED_DETERMINISTIC_TIE_KEYS
    assert map_cosine_to_unit_score(Decimal("0.2000")) == Decimal("0.6000")
    assert map_cosine_to_unit_score(Decimal("-1.0000")) == Decimal("0.0000")
    assert map_cosine_to_unit_score(Decimal("1.0000")) == Decimal("1.0000")

    ret_fp = compute_retrieval_policy_fingerprint(cfg)
    assert len(ret_fp) == 64
    assert ret_fp == compute_retrieval_policy_fingerprint(default_knowledge_policy_config())


def test_retrieval_policy_rejects_invalid_weights_nan_inf_negative_zero_and_unbounded_top_k() -> None:
    with pytest.raises(ValidationError):
        RetrievalScoreWeightsConfig(
            dense_similarity=Decimal("0.6000"),
            lexical=Decimal("0.3000"),
            recency=Decimal("0.2000"),
        )
    with pytest.raises(ValidationError):
        RetrievalScoreWeightsConfig(
            dense_similarity=Decimal("0.8000"),
            lexical=Decimal("0.0000"),
            recency=Decimal("0.0000"),
        )
    with pytest.raises(ValidationError):
        RetrievalScoreWeightsConfig(
            dense_similarity=Decimal("-0.0000"),
            lexical=Decimal("1.0000"),
            recency=Decimal("0.0000"),
        )
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(min_relevance_score=Decimal("NaN"))
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(min_relevance_score=Decimal("Infinity"))
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(min_relevance_score=Decimal("-Infinity"))
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(min_relevance_score=Decimal("-0.0000"))
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(min_relevance_score=0.6)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(top_k_default=11, top_k_max=10)
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(top_k_max=MAX_RETRIEVAL_TOP_K + 1)
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(max_response_bytes=MAX_RETRIEVAL_RESULT_BYTES + 1)
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(max_attempts_per_logical_search=MAX_RETRIEVAL_ATTEMPTS + 1)
    with pytest.raises(ValidationError):
        RetrievalPolicyConfig(
            tie_keys=(
                RetrievalTieKey.CANONICAL_CHUNK_ID_ASC,
                RetrievalTieKey.SIMILARITY_SCORE_DESC,
                RetrievalTieKey.DOCUMENT_REVISION_ID_ASC,
            )
        )
    with pytest.raises(KnowledgeConfigError):
        map_cosine_to_unit_score(Decimal("1.0001"))
    with pytest.raises(KnowledgeConfigError):
        map_cosine_to_unit_score(Decimal("-1.0001"))
    with pytest.raises(KnowledgeConfigError):
        map_cosine_to_unit_score(Decimal("NaN"))
    with pytest.raises(KnowledgeConfigError):
        map_cosine_to_unit_score(Decimal("-0.0"))


# ============================================================================
# TASK 6.3-C1 EXIT GATES 1-4: EQUIVALENCE, FIXTURES, COMPATIBILITY, DISTINCTNESS
# ============================================================================


def test_exit_gate_1_equivalent_configurations_produce_identical_fingerprints() -> None:
    cfg_a = default_knowledge_policy_config()
    cfg_b = KnowledgePolicyConfig(
        ingestion=KnowledgeIngestionPolicyConfig(
            allowed_source_types=(
                KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
                KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                KnowledgeSourceType.REVIEWED_RUNBOOK,
            )
        ),
        redaction=KnowledgeRedactionPolicyConfig(
            inherited_families=tuple(reversed(MANDATORY_INHERITED_REDACTION_FAMILIES)),
            additional_pii_families=tuple(reversed(DEFAULT_ADDITIONAL_PII_FAMILIES)),
        ),
        truncation=TruncationPolicyConfig(
            allowed_truncation_reasons=(
                TruncationReason.TOP_K_LIMIT,
                TruncationReason.PROVIDER_PAGE_LIMIT,
                TruncationReason.BYTE_BUDGET_LIMIT,
            )
        ),
    )
    assert compute_knowledge_policy_fingerprint(cfg_a) == compute_knowledge_policy_fingerprint(cfg_b)
    assert compute_redaction_policy_fingerprint(cfg_a) == compute_redaction_policy_fingerprint(cfg_b)
    assert compute_chunk_policy_fingerprint(cfg_a) == compute_chunk_policy_fingerprint(cfg_b)
    assert compute_index_config_fingerprint(cfg_a) == compute_index_config_fingerprint(cfg_b)
    assert compute_retrieval_policy_fingerprint(cfg_a) == compute_retrieval_policy_fingerprint(cfg_b)

    # Shuffled JSON key order round-trip produces byte-identical serialization & fingerprint
    proj = project_knowledge_policy(cfg_a)
    reversed_json = json.dumps(dict(reversed(list(proj.items())))).encode("utf-8")
    cfg_c = deserialize_knowledge_policy(reversed_json)
    assert compute_knowledge_policy_fingerprint(cfg_c) == compute_knowledge_policy_fingerprint(cfg_a)

    # Hostile caller Decimal context does not alter canonical fingerprint
    hostile_ctx = Context(
        prec=6,
        rounding=ROUND_CEILING,
        traps=[InvalidOperation, DivisionByZero, Overflow, Inexact, Rounded],
    )
    with localcontext(hostile_ctx):
        assert compute_knowledge_policy_fingerprint(cfg_a) == compute_knowledge_policy_fingerprint(cfg_b)
        assert map_cosine_to_unit_score(Decimal("0.2001")) == Decimal("0.6000")


def test_exit_gate_2_valid_and_invalid_fixture_catalogs_pass_and_fail_closed() -> None:
    valid_fixtures = build_valid_knowledge_config_fixtures()
    assert len(valid_fixtures) == 4
    seen_fps: set[str] = set()
    for name, cfg in valid_fixtures.items():
        fp = compute_knowledge_policy_fingerprint(cfg)
        assert validate_knowledge_policy_before_execution(cfg, expected_fingerprint=fp) == cfg
        assert validate_knowledge_policy_before_execution(
            serialize_knowledge_policy(cfg), expected_fingerprint=fp
        ) == cfg
        assert fp not in seen_fps, f"Duplicate fingerprint for distinct valid fixture {name}"
        seen_fps.add(fp)

    invalid_payloads = build_invalid_knowledge_config_payloads()
    assert len(invalid_payloads) >= 35
    for name, payload in invalid_payloads.items():
        raw = json.dumps(payload, allow_nan=True).encode("utf-8")
        with pytest.raises((KnowledgeSerializationError, KnowledgeLimitError, KnowledgeConfigError)):
            validate_knowledge_policy_before_execution(raw)
        with pytest.raises((KnowledgeSerializationError, KnowledgeLimitError)):
            deserialize_knowledge_policy(raw)


def test_exit_gate_3_search_parameters_compatible_with_approved_contracts() -> None:
    cfg = default_knowledge_policy_config()
    gen, req, res = _build_compatible_contracts(cfg)

    # Approved Task 6.2 native verifier AND Task 6.3-C1 policy compatibility verifier both pass
    verify_retrieval_corpus_compatibility(req, res, active_generation=gen)
    verify_knowledge_policy_contract_compatibility(
        cfg, corpus_generation=gen, retrieval_request=req, retrieval_result=res
    )

    # Incompatible mutations fail closed
    bad_gen_dim = CorpusGenerationContract.model_construct(
        **{**dict(gen.__dict__), "embedding_dimension": 768}
    )
    with pytest.raises((KnowledgeBindingError, ValidationError)):
        verify_knowledge_policy_contract_compatibility(cfg, corpus_generation=bad_gen_dim)

    stale_gen = CorpusGenerationContract(
        **{**dict(gen.__dict__), "state": CorpusGenerationState.SUPERSEDED}
    )
    with pytest.raises(KnowledgeBindingError, match="not ACTIVE"):
        verify_knowledge_policy_contract_compatibility(cfg, corpus_generation=stale_gen)

    bad_req_topk = RetrievalRequestContract(**{**dict(req.__dict__), "top_k": 11})
    with pytest.raises(KnowledgeBindingError, match="top_k"):
        verify_knowledge_policy_contract_compatibility(cfg, retrieval_request=bad_req_topk)

    bad_req_rel = RetrievalRequestContract(
        **{**dict(req.__dict__), "min_relevance_score": Decimal("0.5999")}
    )
    with pytest.raises(KnowledgeBindingError, match="min_relevance_score"):
        verify_knowledge_policy_contract_compatibility(cfg, retrieval_request=bad_req_rel)

    bad_res_attempts = RetrievalResultContract(**{**dict(res.__dict__), "attempt_count": 3})
    with pytest.raises(KnowledgeBindingError, match="attempt_count"):
        verify_knowledge_policy_contract_compatibility(cfg, retrieval_result=bad_res_attempts)

    bad_res_metric = RetrievalResultContract(
        **{
            **dict(res.__dict__),
            "hits": (
                RetrievalHitContract(
                    **{**dict(res.hits[0].__dict__), "distance_metric": DistanceMetric.L2}
                ),
            ),
        }
    )
    with pytest.raises(KnowledgeBindingError, match="distance_metric"):
        verify_knowledge_policy_contract_compatibility(cfg, retrieval_result=bad_res_metric)

    # Tie-ordering sort key breaks equal similarity_score by ascending canonical chunk_id
    hit_a = res.hits[0]
    other_chunk = UUID("ffffffff-ffff-4fff-8fff-ffffffffffff")
    hit_b = RetrievalHitContract(
        rank=2,
        citation=KnowledgeCitationContract(**{**dict(hit_a.citation.__dict__), "chunk_id": other_chunk}),
        similarity_score=hit_a.similarity_score,
        distance_metric=hit_a.distance_metric,
        raw_distance=hit_a.raw_distance,
    )
    assert retrieval_hit_sort_key(hit_a) < retrieval_hit_sort_key(hit_b)


def test_exit_gate_4_semantic_configuration_changes_produce_distinct_fingerprints() -> None:
    base = default_knowledge_policy_config()
    base_fp = compute_knowledge_policy_fingerprint(base)

    semantic_variants: dict[str, KnowledgePolicyConfig] = {
        "policy_version": KnowledgePolicyConfig(policy_version="phase6-knowledge-policy/1.1"),
        "allowed_source_types": KnowledgePolicyConfig(
            ingestion=KnowledgeIngestionPolicyConfig(
                allowed_source_types=(KnowledgeSourceType.REVIEWED_RUNBOOK,)
            )
        ),
        "max_document_bytes": KnowledgePolicyConfig(
            ingestion=KnowledgeIngestionPolicyConfig(max_document_bytes=131_072)
        ),
        "max_chunks_per_generation": KnowledgePolicyConfig(
            ingestion=KnowledgeIngestionPolicyConfig(max_chunks_per_generation=2_048)
        ),
        "additional_pii_families": KnowledgePolicyConfig(
            redaction=KnowledgeRedactionPolicyConfig(additional_pii_families=("EMAIL", "PHONE"))
        ),
        "opaque_base64_min_length": KnowledgePolicyConfig(
            redaction=KnowledgeRedactionPolicyConfig(opaque_base64_min_length=20)
        ),
        "chunk_tokens_max": KnowledgePolicyConfig(
            chunking=KnowledgeChunkingPolicyConfig(chunk_tokens_max=256)
        ),
        "chunk_overlap_tokens": KnowledgePolicyConfig(
            chunking=KnowledgeChunkingPolicyConfig(chunk_overlap_tokens=32)
        ),
        "max_chunk_chars": KnowledgePolicyConfig(
            chunking=KnowledgeChunkingPolicyConfig(max_chunk_chars=2_048)
        ),
        "retain_short_final_chunk": KnowledgePolicyConfig(
            chunking=KnowledgeChunkingPolicyConfig(retain_short_final_chunk=False)
        ),
        "l2_norm_tolerance": KnowledgePolicyConfig(
            embedding=EmbeddingPolicyConfig(l2_norm_tolerance=Decimal("0.0005"))
        ),
        "index_m": KnowledgePolicyConfig(
            index=VectorIndexSearchPolicyConfig(m=32)
        ),
        "index_ef_construction": KnowledgePolicyConfig(
            index=VectorIndexSearchPolicyConfig(ef_construction=256)
        ),
        "index_ef_search": KnowledgePolicyConfig(
            index=VectorIndexSearchPolicyConfig(ef_search=96)
        ),
        "index_max_candidates": KnowledgePolicyConfig(
            index=VectorIndexSearchPolicyConfig(max_candidates=64)
        ),
        "top_k_default": KnowledgePolicyConfig(
            retrieval=RetrievalPolicyConfig(top_k_default=3)
        ),
        "top_k_max": KnowledgePolicyConfig(
            retrieval=RetrievalPolicyConfig(top_k_max=8)
        ),
        "min_relevance_score": KnowledgePolicyConfig(
            retrieval=RetrievalPolicyConfig(min_relevance_score=Decimal("0.7000"))
        ),
        "max_response_bytes": KnowledgePolicyConfig(
            retrieval=RetrievalPolicyConfig(max_response_bytes=32_768)
        ),
        "max_attempts": KnowledgePolicyConfig(
            retrieval=RetrievalPolicyConfig(max_attempts_per_logical_search=3)
        ),
        "freshness_age_days": KnowledgePolicyConfig(
            freshness=SourceFreshnessPolicyConfig(max_runbook_review_age_days=180)
        ),
        "truncation_reasons": KnowledgePolicyConfig(
            truncation=TruncationPolicyConfig(
                allowed_truncation_reasons=(TruncationReason.TOP_K_LIMIT,)
            )
        ),
    }

    fps: dict[str, str] = {"baseline": base_fp}
    for label, variant in semantic_variants.items():
        vfp = compute_knowledge_policy_fingerprint(variant)
        assert vfp != base_fp, f"Semantic change {label} collided with baseline fingerprint"
        assert vfp not in fps.values(), f"Semantic change {label} collided with another variant"
        fps[label] = vfp

    # Fingerprint pin mismatch rejects fail-closed before execution
    with pytest.raises(KnowledgeConfigError, match="fingerprint mismatch"):
        validate_knowledge_policy_before_execution(base, expected_fingerprint="0" * 64)


def test_forged_model_construct_and_duplicate_json_keys_rejected() -> None:
    forged_ingestion = KnowledgeIngestionPolicyConfig.model_construct(max_document_bytes=0)
    forged_cfg = KnowledgePolicyConfig.model_construct(ingestion=forged_ingestion)
    with pytest.raises((KnowledgeSerializationError, KnowledgeConfigError)):
        serialize_knowledge_policy(forged_cfg)
    with pytest.raises((KnowledgeSerializationError, KnowledgeConfigError)):
        validate_knowledge_policy_before_execution(forged_cfg)

    raw_dup = b'{"policy_version":"a","policy_version":"b"}'
    with pytest.raises(KnowledgeSerializationError):
        deserialize_knowledge_policy(raw_dup)


def test_d1_r3_two_stage_split_private_key_marker_and_normalization_controls() -> None:
    # All 4 retained D1-R2 reproductions + split BEGIN + width + opaque + clean controls
    for bad in (
        "-----END PRIVATE\nKEY-----",
        "-----END\r\nPRIVATE KEY-----",
        "Safe before.\n-----END PRIVATE\nKEY-----\nSafe after.",
        "\uff25\uff2e\uff24 PRIVATE\nKEY-----",
        "-----BEGIN PRIVATE\nKEY-----",
        "-----END EC\nPRIVATE\r\nKEY-----",
    ):
        assert normalize_and_screen_source_text(bad) == (
            RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
            PrivateKeyBoundaryDiagnostic.PRIVATE_KEY_BOUNDARY.value,
            None,
        )

    assert normalize_and_screen_source_text("Clean line\u2028second") == (
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
        "FORBIDDEN_CONTROL",
        None,
    )
    assert normalize_and_screen_source_text("-----END\rPRIVATE KEY-----") == (
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
        "FORBIDDEN_CONTROL",
        None,
    )
    assert normalize_and_screen_source_text("ZHVtbXlfc3ludGhldGljX2JvZHk=") == (
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
        "UNAPPROVED_OPAQUE_LINE",
        None,
    )
    assert normalize_and_screen_source_text("Authorization:\n short opaque value") == (
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
        "INHERITED_REDACTION",
        None,
    )
    assert normalize_and_screen_source_text("Service available.\r\n  Queue stable.") == (
        RedactionDisposition.ACCEPT_CANONICAL_TEXT,
        "NONE",
        "Service available. Queue stable.",
    )
    assert normalize_and_screen_source_text("End of incident.\nPrivate subnet available.") == (
        RedactionDisposition.ACCEPT_CANONICAL_TEXT,
        "NONE",
        "End of incident. Private subnet available.",
    )

    # Prove stage-2 final guard independently catches reconstructed marker if stage-1 bypassed
    real_fn = has_private_key_boundary_marker
    seen: list[str] = []

    def bypass_first(text: str) -> bool:
        seen.append(text)
        return False if len(seen) == 1 else real_fn(text)

    with patch.object(knowledge_config, "has_private_key_boundary_marker", side_effect=bypass_first):
        out = normalize_and_screen_source_text("-----END PRIVATE\nKEY-----")
    assert out == (
        RedactionDisposition.QUARANTINE_COMPLETE_UNIT,
        PrivateKeyBoundaryDiagnostic.PRIVATE_KEY_BOUNDARY.value,
        None,
    )
    assert seen == ["-----END PRIVATE\nKEY-----", "-----END PRIVATE KEY-----"]


def test_layer_2a_ast_import_isolation_and_pep420_compliance() -> None:
    cfg_path = Path(knowledge_config.__file__).resolve()
    assert not (cfg_path.parent / "__init__.py").exists()
    tree = ast.parse(cfg_path.read_text(encoding="utf-8"))

    forbidden_prefixes = (
        "sqlalchemy",
        "asyncpg",
        "pymilvus",
        "milvus",
        "anthropic",
        "openai",
        "google",
        "httpx",
        "requests",
        "langgraph",
        "langchain",
        "nemoguardrails",
        "torch",
        "onnxruntime",
        "FlagEmbedding",
        "aiokafka",
        "redis",
        "fastapi",
        "presidio",
        "spacy",
        "ragas",
        "app.agents",
        "app.knowledge.truth_isolation",
    )
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)

    violations = [
        imp
        for imp in imports
        if any(imp == bad or imp.startswith(f"{bad}.") for bad in forbidden_prefixes)
    ]
    assert violations == [], f"Layer 2a import isolation violated: {violations}"

    # Caller decimal context isolation sanity with ROUND_UP
    with localcontext(Context(prec=5, rounding=ROUND_UP)):
        assert map_cosine_to_unit_score(Decimal("0.2000")) == Decimal("0.6000")


# ============================================================================
# TASK 6.3-C1-R1 NARROW REPAIR REGRESSION TESTS (BLK-01..03 & IR63-C1-NB-01)
# ============================================================================


def test_c1_r1_blk01_compat_rejects_oob_raw_distance_mismatched_score_and_oversized_result() -> None:
    cfg = default_knowledge_policy_config()
    gen, req, res = _build_compatible_contracts(cfg)
    verify_knowledge_policy_contract_compatibility(
        cfg, corpus_generation=gen, retrieval_request=req, retrieval_result=res
    )

    # 1. COSINE raw_distance outside [-1, 1] rejects fail-closed
    res_oob = RetrievalResultContract(
        **{
            **dict(res.__dict__),
            "hits": (
                RetrievalHitContract(
                    **{
                        **dict(res.hits[0].__dict__),
                        "raw_distance": Decimal("1.5000"),
                        "similarity_score": Decimal("0.8000"),
                    }
                ),
            ),
        }
    )
    with pytest.raises(KnowledgeBindingError, match="outside valid COSINE range"):
        verify_knowledge_policy_contract_compatibility(cfg, retrieval_result=res_oob)

    # 2. COSINE raw_distance = -1.0000 with forged similarity_score = 0.9900 rejects fail-closed
    res_bad_map = RetrievalResultContract(
        **{
            **dict(res.__dict__),
            "hits": (
                RetrievalHitContract(
                    **{
                        **dict(res.hits[0].__dict__),
                        "raw_distance": Decimal("-1.0000"),
                        "similarity_score": Decimal("0.9900"),
                    }
                ),
            ),
        }
    )
    with pytest.raises(KnowledgeBindingError, match="does not match canonical"):
        verify_knowledge_policy_contract_compatibility(cfg, retrieval_result=res_bad_map)

    # 3. Serialized RetrievalResultContract exceeding policy max_response_bytes rejects fail-closed
    tight_cfg = KnowledgePolicyConfig(retrieval=RetrievalPolicyConfig(max_response_bytes=1024))
    with pytest.raises(KnowledgeBindingError, match="exceeds policy max_response_bytes"):
        verify_knowledge_policy_contract_compatibility(tight_cfg, retrieval_result=res)

    # 4. IP and L2 canonical distance mapping bounds
    assert map_raw_distance_to_unit_score(DistanceMetric.IP, Decimal("0.7500"), l2_normalized=True) == Decimal("0.7500")
    assert map_raw_distance_to_unit_score(DistanceMetric.L2, Decimal("1.0000"), l2_normalized=False) == Decimal("0.5000")
    with pytest.raises(KnowledgeConfigError):
        map_raw_distance_to_unit_score(DistanceMetric.IP, Decimal("1.5000"), l2_normalized=True)
    with pytest.raises(KnowledgeConfigError):
        map_raw_distance_to_unit_score(DistanceMetric.L2, Decimal("-0.0001"), l2_normalized=False)


def test_c1_r1_blk02_component_fingerprints_reject_partial_submodels() -> None:
    cfg = default_knowledge_policy_config()
    with pytest.raises(KnowledgeConfigError, match="KnowledgePolicyConfig instance required"):
        compute_redaction_policy_fingerprint(cfg.redaction)  # type: ignore[arg-type]
    with pytest.raises(KnowledgeConfigError, match="KnowledgePolicyConfig instance required"):
        compute_chunk_policy_fingerprint(cfg.chunking)  # type: ignore[arg-type]
    with pytest.raises(KnowledgeConfigError, match="KnowledgePolicyConfig instance required"):
        compute_index_config_fingerprint(cfg.index)  # type: ignore[arg-type]
    with pytest.raises(KnowledgeConfigError, match="KnowledgePolicyConfig instance required"):
        compute_retrieval_policy_fingerprint(cfg.retrieval)  # type: ignore[arg-type]


def test_c1_r1_blk03_verify_l2_unit_norm_enforces_float32_conversion() -> None:
    cfg = default_knowledge_policy_config()
    # float64 error is 0.00009999 <= 0.0001, but float32 rounds to 1.00010001659 > 1.0001
    vec_f32_edge = [1.00009999] + [0.0] * (PINNED_BGE_M3_DIMENSION - 1)
    with pytest.raises(KnowledgeConfigError, match="float32 L2 norm"):
        verify_l2_unit_norm(vec_f32_edge, cfg)

    # float32 overflow
    vec_overflow = [1e40] + [0.0] * (PINNED_BGE_M3_DIMENSION - 1)
    with pytest.raises(KnowledgeConfigError, match="overflows float32"):
        verify_l2_unit_norm(vec_overflow, cfg)

    # float32 underflow to zero (1e-50 is finite & non-zero in float64, exact 0.0 in float32)
    vec_underflow = [1e-50] * PINNED_BGE_M3_DIMENSION
    with pytest.raises(KnowledgeConfigError, match="Zero or non-finite"):
        verify_l2_unit_norm(vec_underflow, cfg)


def test_c1_r1_nb01_hnsw_rejects_ef_construction_lt_m() -> None:
    with pytest.raises(ValidationError, match="ef_construction must be >= m"):
        VectorIndexSearchPolicyConfig(
            index_type=VectorIndexType.HNSW,
            m=64,
            ef_construction=16,
            ef_search=64,
            max_candidates=40,
        )
    # Boundary equality ef_construction == m is accepted
    ok = VectorIndexSearchPolicyConfig(
        index_type=VectorIndexType.HNSW,
        m=64,
        ef_construction=64,
        ef_search=64,
        max_candidates=40,
    )
    assert ok.ef_construction == ok.m == 64


# ============================================================================
# TASK 6.3-P1 TESTS & INDEPENDENT BUDGET FIXTURES (REQ-6.3-06..REQ-6.3-09)
# ============================================================================


def _build_independent_budget_calculation_fixtures() -> dict[str, dict[str, Any]]:
    """Independent budget calculation scenarios exercising time, retries, parallelism, tokens, cache, and USD."""
    return {
        "valid_baseline_envelope": {
            "expected_critical_path_ms": 170_000,
            "expected_deadline_slack_ms": 10_000,
            "expected_tool_waves": 8,
            "expected_model_waves": 3,
            "expected_worst_case_tool_bytes": 524_288,
            "expected_openai_usd": Decimal("0.1320"),
            "expected_google_usd": Decimal("0.1860"),
            "expected_usd_slack": Decimal("0.0140"),
        },
        "valid_parallel_2_tools_envelope": {
            "max_parallel_tools": 2,
            "expected_tool_waves": 4,
            "expected_critical_path_ms": 150_000,
            "expected_deadline_slack_ms": 30_000,
        },
        "reservation_admit_tool_call": {
            "elapsed_ms": 10_000,
            "committed_tool_attempts": 2,
            "outstanding_tool_attempts": 0,
            "requested_timeout_ms": 5_000,
            "requested_response_bytes": 65_536,
            "expected_admitted": True,
            "expected_reason": "NONE",
        },
        "reservation_reject_deadline_plus_grace": {
            "elapsed_ms": 166_000,
            "requested_timeout_ms": 5_000,
            "expected_admitted": False,
            "expected_reason": "DEADLINE_INSUFFICIENT_FOR_CALL_AND_GRACE",
        },
        "reservation_reject_parallel_tool_overflow": {
            "outstanding_tool_attempts": 1,
            "requested_timeout_ms": 5_000,
            "expected_admitted": False,
            "expected_reason": "PARALLEL_TOOL_LIMIT_EXCEEDED",
        },
        "reservation_reject_total_tool_attempts": {
            "committed_tool_attempts": 8,
            "requested_timeout_ms": 5_000,
            "expected_admitted": False,
            "expected_reason": "TOTAL_TOOL_ATTEMPTS_EXCEEDED",
        },
        "reservation_reject_tool_bytes": {
            "committed_tool_bytes": 500_000,
            "requested_timeout_ms": 5_000,
            "requested_response_bytes": 65_536,
            "expected_admitted": False,
            "expected_reason": "TOTAL_TOOL_BYTES_EXCEEDED",
        },
        "reservation_reject_cache_subset": {
            "operation_kind": "MODEL_CALL",
            "requested_timeout_ms": 30_000,
            "requested_input_tokens": 4_000,
            "requested_output_tokens": 1_000,
            "requested_cache_read_tokens": 3_000,
            "requested_cache_write_tokens": 2_000,
            "requested_reserve_usd": Decimal("0.0500"),
            "expected_admitted": False,
            "expected_reason": "CACHE_SUBSET_VIOLATED",
        },
        "reservation_reject_monetary_cap": {
            "operation_kind": "MODEL_CALL",
            "committed_usd": Decimal("0.1500"),
            "outstanding_usd": Decimal("0.0300"),
            "requested_timeout_ms": 30_000,
            "requested_input_tokens": 4_000,
            "requested_output_tokens": 1_000,
            "requested_reserve_usd": Decimal("0.0300"),
            "expected_admitted": False,
            "expected_reason": "MONETARY_BUDGET_EXCEEDED",
        },
        "reservation_reject_graph_transitions": {
            "graph_transitions_used": 16,
            "requested_timeout_ms": 5_000,
            "expected_admitted": False,
            "expected_reason": "GRAPH_TRANSITIONS_EXCEEDED",
        },
    }


def test_tool_allowlist_and_scope_limits_valid_five_read_tools() -> None:
    from datetime import timedelta

    from app.agents.contracts import (
        AllowlistedReadToolName,
        ToolCallRequestContract,
        ToolCallResultContract,
        ToolEvidenceAuthority,
        ToolEvidenceValueContract,
        ToolResultStatus,
        derive_thread_id,
    )
    from app.agents.policy import (
        REQUIRED_FIVE_READ_TOOLS,
        default_phase6_investigation_policy,
        validate_tool_call_against_policy,
    )

    pol = default_phase6_investigation_policy()
    assert pol.tool_policy.allowed_tools == REQUIRED_FIVE_READ_TOOLS
    assert len(pol.tool_policy.per_tool_policies) == 5
    assert pol.tool_policy.scope.max_service_ids == 32
    assert pol.tool_policy.scope.max_window_seconds == 3_600
    assert pol.tool_policy.scope.max_graph_hops == 3
    assert pol.tool_policy.scope.max_query_parameters == 12

    inv_id = UUID("33333333-3333-4333-8333-333333333333")
    thr_id = derive_thread_id(T1, inv_id)
    svc_id = UUID("44444444-4444-4444-8444-444444444444")
    call_id = UUID("55555555-5555-4555-8555-555555555555")
    att_id = UUID("66666666-6666-4666-8666-666666666666")
    req = ToolCallRequestContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=thr_id,
        investigation_id=inv_id,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        allowed_service_ids=(svc_id,),
        window_start_utc=CREATED_AT,
        window_end_utc=CREATED_AT + timedelta(seconds=600),
        max_items=50,
        max_response_bytes=65_536,
        query_parameters={"metric_family": "cpu"},
    )
    res = ToolCallResultContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=thr_id,
        investigation_id=inv_id,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        status=ToolResultStatus.OBSERVED,
        evidence_authority=ToolEvidenceAuthority.CURRENT_OPERATIONAL_EVIDENCE,
        native_source_refs=("vm:cpu-1",),
        captured_values=(
            ToolEvidenceValueContract(
                metric_or_field="cpu_utilization",
                service_id=svc_id,
                observed_value=Decimal("92.5000"),
                unit="percent",
                source_ref="vm:cpu-1",
            ),
        ),
        event_time_utc=CREATED_AT + timedelta(seconds=300),
        queried_at_utc=CREATED_AT + timedelta(seconds=610),
    )
    validate_tool_call_against_policy(pol, req, result=res)


def test_tool_allowlist_rejects_forbidden_executors_and_unbounded_pagination_bytes() -> None:
    from datetime import timedelta

    from app.agents.contracts import (
        AllowlistedReadToolName,
        ToolCallRequestContract,
        ToolCallResultContract,
        ToolEvidenceAuthority,
        ToolEvidenceValueContract,
        ToolResultStatus,
        derive_thread_id,
    )
    from app.agents.policy import (
        DataBudgetPolicy,
        PerToolPolicyConfig,
        Phase6PolicyError,
        ToolAllowlistPolicy,
        ToolScopeBudgetPolicy,
        default_phase6_investigation_policy,
        validate_tool_call_against_policy,
    )

    with pytest.raises(ValidationError):
        ToolAllowlistPolicy(allowed_tools=("execute_ansible_playbook",))  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        ToolAllowlistPolicy(explicitly_forbidden_tools=("execute_ansible_playbook",))
    with pytest.raises(ValidationError):
        PerToolPolicyConfig(
            tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
            allow_empty_service_scope=True,
        )
    with pytest.raises(ValidationError):
        PerToolPolicyConfig(
            tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
            max_pages_per_logical_call=2,
            max_items_per_page=50,
            max_items_per_logical_call=101,
        )
    with pytest.raises(ValidationError):
        DataBudgetPolicy(max_pages_per_logical_call=0)
    with pytest.raises(ValidationError):
        DataBudgetPolicy(max_total_tool_response_bytes=1024, max_response_bytes_per_logical_call=2048)
    with pytest.raises(ValidationError):
        ToolScopeBudgetPolicy(max_service_ids=0)
    with pytest.raises(ValidationError):
        ToolScopeBudgetPolicy(max_graph_hops=4)

    pol = default_phase6_investigation_policy()
    inv_id = UUID("33333333-3333-4333-8333-333333333333")
    thr_id = derive_thread_id(T1, inv_id)
    svc_id = UUID("44444444-4444-4444-8444-444444444444")
    other_svc = UUID("99999999-9999-4999-8999-999999999999")
    call_id = UUID("55555555-5555-4555-8555-555555555555")
    att_id = UUID("66666666-6666-4666-8666-666666666666")

    # Empty service scope on operational tool rejects
    empty_svc_req = ToolCallRequestContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=thr_id,
        investigation_id=inv_id,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        allowed_service_ids=(),
        window_start_utc=CREATED_AT,
        window_end_utc=CREATED_AT + timedelta(seconds=60),
        max_items=10,
        max_response_bytes=4096,
    )
    with pytest.raises(Phase6PolicyError, match="forbids empty allowed_service_ids"):
        validate_tool_call_against_policy(pol, empty_svc_req)

    # Window > 3600s rejects
    wide_req = ToolCallRequestContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=thr_id,
        investigation_id=inv_id,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        allowed_service_ids=(svc_id,),
        window_start_utc=CREATED_AT,
        window_end_utc=CREATED_AT + timedelta(seconds=3601),
        max_items=10,
        max_response_bytes=4096,
    )
    with pytest.raises(Phase6PolicyError, match="max_window_seconds"):
        validate_tool_call_against_policy(pol, wide_req)

    # Graph hops > 3 rejects
    hop_req = ToolCallRequestContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=thr_id,
        investigation_id=inv_id,
        tool_name=AllowlistedReadToolName.QUERY_NEO4J_GRAPH,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        allowed_service_ids=(svc_id,),
        window_start_utc=CREATED_AT,
        window_end_utc=CREATED_AT + timedelta(seconds=60),
        max_items=10,
        max_response_bytes=4096,
        query_parameters={"max_hops": 4},
    )
    with pytest.raises(Phase6PolicyError, match="max_graph_hops"):
        validate_tool_call_against_policy(pol, hop_req)

    # Future observation beyond window_end_utc and out-of-scope service_id reject
    ok_req = ToolCallRequestContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=thr_id,
        investigation_id=inv_id,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        allowed_service_ids=(svc_id,),
        window_start_utc=CREATED_AT,
        window_end_utc=CREATED_AT + timedelta(seconds=60),
        max_items=10,
        max_response_bytes=4096,
    )
    future_res = ToolCallResultContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=thr_id,
        investigation_id=inv_id,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        status=ToolResultStatus.OBSERVED,
        evidence_authority=ToolEvidenceAuthority.CURRENT_OPERATIONAL_EVIDENCE,
        native_source_refs=("vm:cpu-1",),
        captured_values=(
            ToolEvidenceValueContract(
                metric_or_field="cpu",
                service_id=other_svc,
                observed_value=Decimal("80.0000"),
                unit="percent",
                source_ref="vm:cpu-1",
            ),
        ),
        event_time_utc=CREATED_AT + timedelta(seconds=120),
        queried_at_utc=CREATED_AT + timedelta(seconds=130),
    )
    with pytest.raises(Phase6PolicyError, match="window_end_utc"):
        validate_tool_call_against_policy(pol, ok_req, result=future_res)


def test_execution_budget_policy_feasible_combined_bounds() -> None:
    from app.agents.policy import (
        BudgetAccountingState,
        BudgetReservationRequest,
        ExecutionBudgetPolicy,
        Phase6InvestigationPolicyConfig,
        admit_budget_reservation,
        calculate_combined_budget_envelope,
        default_phase6_investigation_policy,
        validate_investigation_policy_before_execution,
    )

    pol = default_phase6_investigation_policy()
    assert validate_investigation_policy_before_execution(pol) == pol
    fixtures = _build_independent_budget_calculation_fixtures()

    env = calculate_combined_budget_envelope(pol)
    b = fixtures["valid_baseline_envelope"]
    assert env.tool_waves == b["expected_tool_waves"]
    assert env.model_waves == b["expected_model_waves"]
    assert env.critical_path_ms == b["expected_critical_path_ms"]
    assert env.deadline_slack_ms == b["expected_deadline_slack_ms"]
    assert env.worst_case_tool_bytes == b["expected_worst_case_tool_bytes"]
    assert env.candidate_worst_case_usd["openai/gpt-6.2-sol"] == b["expected_openai_usd"]
    assert env.candidate_worst_case_usd["google/gemini-4-neon"] == b["expected_google_usd"]
    assert env.usd_slack == b["expected_usd_slack"]

    # Parallelism = 2 tools remains within global budget and reduces critical path
    par_pol = Phase6InvestigationPolicyConfig(
        execution_budget=ExecutionBudgetPolicy(max_parallel_tools=2)
    )
    par_env = calculate_combined_budget_envelope(par_pol)
    p = fixtures["valid_parallel_2_tools_envelope"]
    assert par_env.tool_waves == p["expected_tool_waves"]
    assert par_env.critical_path_ms == p["expected_critical_path_ms"]
    assert par_env.deadline_slack_ms == p["expected_deadline_slack_ms"]

    # Reservation admission positive & negative cases
    for key, spec in fixtures.items():
        if not key.startswith("reservation_"):
            continue
        state = BudgetAccountingState(
            elapsed_monotonic_ms=spec.get("elapsed_ms", 0),
            committed_tool_attempts=spec.get("committed_tool_attempts", 0),
            outstanding_tool_attempts=spec.get("outstanding_tool_attempts", 0),
            committed_tool_bytes=spec.get("committed_tool_bytes", 0),
            committed_usd=spec.get("committed_usd", Decimal("0.0000")),
            outstanding_usd=spec.get("outstanding_usd", Decimal("0.0000")),
            graph_transitions_used=spec.get("graph_transitions_used", 0),
        )
        req = BudgetReservationRequest(
            operation_kind=spec.get("operation_kind", "TOOL_CALL"),
            requested_timeout_ms=spec["requested_timeout_ms"],
            requested_response_bytes=spec.get("requested_response_bytes", 0),
            requested_input_tokens=spec.get("requested_input_tokens", 0),
            requested_output_tokens=spec.get("requested_output_tokens", 0),
            requested_cache_read_tokens=spec.get("requested_cache_read_tokens", 0),
            requested_cache_write_tokens=spec.get("requested_cache_write_tokens", 0),
            requested_reserve_usd=spec.get("requested_reserve_usd", Decimal("0.0000")),
        )
        dec = admit_budget_reservation(pol, state=state, request=req)
        assert dec.admitted is spec["expected_admitted"], key
        assert dec.reason.value == spec["expected_reason"], key


def test_execution_budget_policy_rejects_impossible_combined_budgets_and_unlimited_caps() -> None:
    from app.agents.policy import (
        DataBudgetPolicy,
        ExecutionBudgetPolicy,
        Phase6InvestigationPolicyConfig,
    )

    # Critical path 170000 > deadline 169999 rejects
    with pytest.raises(ValidationError, match="Combined critical-path time"):
        ExecutionBudgetPolicy(deadline_ms=169_999)
    # Per-call timeout + cleanup grace > deadline rejects
    with pytest.raises(ValidationError):
        ExecutionBudgetPolicy(deadline_ms=35_000, model_attempt_timeout_ms=30_000, cleanup_grace_ms=10_000)
    # Unlimited / zero / bool / below-happy-path caps reject
    with pytest.raises(ValidationError):
        ExecutionBudgetPolicy(deadline_ms=0)
    with pytest.raises(ValidationError):
        ExecutionBudgetPolicy(max_graph_transitions=5)
    with pytest.raises(ValidationError):
        ExecutionBudgetPolicy(max_recursion=10, max_graph_transitions=16)
    with pytest.raises(ValidationError):
        ExecutionBudgetPolicy(max_total_tool_attempts=11, max_logical_tool_calls=5, max_tool_attempts_per_logical_call=2)
    with pytest.raises(ValidationError):
        ExecutionBudgetPolicy(max_parallel_tools=9, max_total_tool_attempts=8)
    with pytest.raises(ValidationError):
        ExecutionBudgetPolicy(total_backoff_ms=5_000, max_backoff_per_retry_ms=2_000)
    with pytest.raises(ValidationError):
        ExecutionBudgetPolicy(max_recursion=True)  # type: ignore[arg-type]
    # Retries exceeding global tool response byte ceiling rejects
    with pytest.raises(ValidationError, match="max_total_tool_response_bytes"):
        Phase6InvestigationPolicyConfig(
            data_budget=DataBudgetPolicy(
                max_response_bytes_per_logical_call=65_536,
                max_total_tool_response_bytes=262_144,
            )
        )


def test_token_monetary_and_pinned_provider_policy_valid() -> None:
    from app.agents.contracts import LLMTokenUsageContract
    from app.agents.policy import (
        ProviderSelectionStatus,
        default_phase6_investigation_policy,
        validate_token_usage_against_policy,
    )

    pol = default_phase6_investigation_policy()
    assert pol.provider_policy.amendment_id == "AMD-P1-01-R1"
    assert pol.provider_policy.selection_status == ProviderSelectionStatus.UNMEASURED_PENDING_QUALIFICATION
    assert pol.provider_policy.primary_model is None
    assert pol.provider_policy.fallback_model is None
    assert pol.provider_policy.spending_authorized is False
    assert {c.model_id for c in pol.provider_policy.initial_candidates} == {"gpt-6.2-sol", "gemini-4-neon"}

    att = LLMTokenUsageContract(
        input_tokens=6_000,
        output_tokens=1_500,
        cache_read_tokens=2_000,
        cache_write_tokens=1_000,
    )
    cum = LLMTokenUsageContract(
        input_tokens=18_000,
        output_tokens=4_500,
        cache_read_tokens=6_000,
        cache_write_tokens=3_000,
    )
    validate_token_usage_against_policy(pol, att, cumulative_usage=cum)


def test_provider_policy_rejects_unsupported_floating_provider_and_incoherent_token_cost_caps() -> None:
    from app.agents.contracts import LLMTokenUsageContract
    from app.agents.policy import (
        LiveProviderFamily,
        ModelProviderPolicyConfig,
        Phase6InvestigationPolicyConfig,
        Phase6PolicyError,
        ProviderCandidateSpec,
        TokenAndCostBudgetPolicy,
        default_phase6_investigation_policy,
        validate_token_usage_against_policy,
    )

    # Excluded / unsupported provider family or floating alias or arbitrary endpoint rejects
    with pytest.raises(ValidationError):
        ProviderCandidateSpec(
            provider="anthropic",  # type: ignore[arg-type]
            model_id="claude-sonnet-5-5",
            endpoint="https://api.anthropic.com/v1/messages",
            published_input_usd_per_million=Decimal("3.0000"),
            published_output_usd_per_million=Decimal("15.0000"),
            reserve_input_usd_per_million=Decimal("4.0000"),
            reserve_output_usd_per_million=Decimal("15.0000"),
            reasoning_control_key="reasoning_effort",
        )
    with pytest.raises(ValidationError):
        ProviderCandidateSpec(
            provider=LiveProviderFamily.OPENAI,
            model_id="gpt-6.2-latest",
            endpoint="https://api.openai.com/v1/responses",
            published_input_usd_per_million=Decimal("2.0000"),
            published_output_usd_per_million=Decimal("10.0000"),
            reserve_input_usd_per_million=Decimal("3.0000"),
            reserve_output_usd_per_million=Decimal("10.0000"),
            reasoning_control_key="reasoning_effort",
        )
    with pytest.raises(ValidationError):
        ProviderCandidateSpec(
            provider=LiveProviderFamily.OPENAI,
            model_id="gpt-6.2-sol",
            endpoint="https://evil.example/v1/responses",
            published_input_usd_per_million=Decimal("2.0000"),
            published_output_usd_per_million=Decimal("10.0000"),
            reserve_input_usd_per_million=Decimal("3.0000"),
            reserve_output_usd_per_million=Decimal("10.0000"),
            reasoning_control_key="reasoning_effort",
        )
    with pytest.raises(ValidationError):
        ModelProviderPolicyConfig(primary_model="gpt-6.2-sol")
    with pytest.raises(ValidationError):
        ModelProviderPolicyConfig(hidden_same_identity_fallback_allowed=True)  # type: ignore[arg-type]

    # Incoherent token & monetary caps reject
    with pytest.raises(ValidationError):
        TokenAndCostBudgetPolicy(max_input_tokens_per_attempt=25_000, max_total_input_tokens=24_000)
    with pytest.raises(ValidationError):
        TokenAndCostBudgetPolicy(max_total_billable_tokens=29_999)
    with pytest.raises(ValidationError):
        TokenAndCostBudgetPolicy(max_total_usd=Decimal("0.0000"))
    with pytest.raises(ValidationError):
        TokenAndCostBudgetPolicy(max_total_usd=Decimal("NaN"))
    # Candidate worst-case reserve ($0.1860 for gemini-4-neon) > max_total_usd ($0.1500) rejects
    with pytest.raises(ValidationError, match="Worst-case reserve cost"):
        Phase6InvestigationPolicyConfig(
            token_cost_budget=TokenAndCostBudgetPolicy(max_total_usd=Decimal("0.1500"))
        )

    pol = default_phase6_investigation_policy()
    bad_cache_usage = LLMTokenUsageContract(
        input_tokens=4_000,
        output_tokens=1_000,
        cache_read_tokens=3_000,
        cache_write_tokens=2_000,
    )
    with pytest.raises(Phase6PolicyError, match="cache_read \\+ cache_write"):
        validate_token_usage_against_policy(pol, bad_cache_usage)


def test_versioned_policy_prompt_guardrail_manifests_fingerprint_and_budget_table() -> None:
    from app.agents.policy import (
        GuardrailManifestContract,
        Phase6InvestigationPolicyConfig,
        PromptManifestContract,
        build_policy_budget_table,
        compute_guardrail_manifest_fingerprint,
        compute_phase6_policy_fingerprint,
        compute_prompt_manifest_fingerprint,
        default_phase6_investigation_policy,
        deserialize_guardrail_manifest,
        deserialize_phase6_policy,
        deserialize_prompt_manifest,
        serialize_phase6_policy,
    )

    pol = default_phase6_investigation_policy()
    pol_fp = compute_phase6_policy_fingerprint(pol)
    raw = serialize_phase6_policy(pol)
    assert deserialize_phase6_policy(raw) == pol
    assert compute_phase6_policy_fingerprint(deserialize_phase6_policy(raw)) == pol_fp

    # Prompt and guardrail version changes change policy fingerprint deterministically
    pm_v2 = PromptManifestContract(prompt_version="phase6-grounded-investigation/1.1")
    pol_pm_v2 = Phase6InvestigationPolicyConfig(
        prompt_manifest=pm_v2,
        prompt_manifest_fingerprint=compute_prompt_manifest_fingerprint(pm_v2),
    )
    assert compute_phase6_policy_fingerprint(pol_pm_v2) != pol_fp

    gm_v2 = GuardrailManifestContract(guardrail_version="phase6-custom-validation/1.1")
    pol_gm_v2 = Phase6InvestigationPolicyConfig(
        guardrail_manifest=gm_v2,
        guardrail_manifest_fingerprint=compute_guardrail_manifest_fingerprint(gm_v2),
    )
    assert compute_phase6_policy_fingerprint(pol_gm_v2) != pol_fp
    assert compute_phase6_policy_fingerprint(pol_gm_v2) != compute_phase6_policy_fingerprint(pol_pm_v2)

    # Budget table matches policy bounds & fingerprints
    table = build_policy_budget_table(pol)
    assert table["policy_fingerprint"] == pol_fp
    assert table["prompt_manifest_fingerprint"] == pol.prompt_manifest_fingerprint
    assert table["guardrail_manifest_fingerprint"] == pol.guardrail_manifest_fingerprint
    assert table["knowledge_policy_fingerprint"] == pol.knowledge_policy_fingerprint
    assert len(table["per_operation_budgets"]) == 7  # 5 read-only tools + 2 model synthesis nodes
    assert table["global_budgets"]["investigation"]["critical_path_ms"] == 170_000
    assert table["global_budgets"]["model"]["max_total_usd"] == "0.2000"

    # On-disk frozen research/configs/phase6_*.json manifests match canonical policy byte-for-byte
    repo_root = Path(__file__).resolve().parents[3]
    cfg_dir = repo_root / "research" / "configs"
    disk_pm = json.loads((cfg_dir / "phase6_prompt_manifest.json").read_text(encoding="utf-8"))
    disk_gm = json.loads((cfg_dir / "phase6_guardrail_manifest.json").read_text(encoding="utf-8"))
    disk_pol = json.loads((cfg_dir / "phase6_investigation_policy.json").read_text(encoding="utf-8"))

    loaded_pm = deserialize_prompt_manifest(json.dumps(disk_pm["manifest"]).encode("utf-8"))
    loaded_gm = deserialize_guardrail_manifest(json.dumps(disk_gm["manifest"]).encode("utf-8"))
    loaded_pol = deserialize_phase6_policy(json.dumps(disk_pol["policy"]).encode("utf-8"))
    assert disk_pm["prompt_manifest_fingerprint"] == compute_prompt_manifest_fingerprint(loaded_pm)
    assert disk_gm["guardrail_manifest_fingerprint"] == compute_guardrail_manifest_fingerprint(loaded_gm)
    assert disk_pol["policy_fingerprint"] == compute_phase6_policy_fingerprint(loaded_pol) == pol_fp
    assert disk_pol["budget_table"] == table


def test_manifests_reject_tampered_fingerprint_missing_trust_channels_and_silent_nemo_bypass() -> None:
    from app.agents.policy import (
        GuardrailManifestContract,
        Phase6InvestigationPolicyConfig,
        PromptManifestContract,
        PromptTemplateRole,
        PromptTemplateSpec,
        PromptTrustChannel,
    )
    from app.agents.contracts import InvestigationGraphNode

    with pytest.raises(ValidationError, match="prompt_manifest_fingerprint"):
        Phase6InvestigationPolicyConfig(prompt_manifest_fingerprint="0" * 64)
    with pytest.raises(ValidationError, match="guardrail_manifest_fingerprint"):
        Phase6InvestigationPolicyConfig(guardrail_manifest_fingerprint="0" * 64)
    with pytest.raises(ValidationError, match="knowledge_policy_fingerprint"):
        Phase6InvestigationPolicyConfig(knowledge_policy_fingerprint="0" * 64)
    with pytest.raises(ValidationError):
        PromptManifestContract(trust_channels=(PromptTrustChannel.TRUSTED_SYSTEM_POLICY,))
    with pytest.raises(ValidationError):
        PromptTemplateSpec(
            template_id="phase6-bad/1.0",
            role=PromptTemplateRole.HYPOTHESIZE,
            graph_node=InvestigationGraphNode.HYPOTHESIZE,
            template_body="Run kubectl rollout restart deployment/order-service immediately to recover the cluster.",
        )
    with pytest.raises(ValidationError):
        GuardrailManifestContract(nemo_enabled=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        GuardrailManifestContract(custom_validation_mandatory=False)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        GuardrailManifestContract(enforced_local_controls=("STRICT_PYDANTIC_SCHEMAS",))


def test_layer_3b_agents_policy_ast_import_isolation_and_pep420_compliance() -> None:
    import app.agents.policy as agents_policy

    pol_path = Path(agents_policy.__file__).resolve()
    assert not (pol_path.parent / "__init__.py").exists()
    tree = ast.parse(pol_path.read_text(encoding="utf-8"))
    forbidden_prefixes = (
        "sqlalchemy",
        "asyncpg",
        "pymilvus",
        "milvus",
        "anthropic",
        "openai",
        "google",
        "httpx",
        "requests",
        "langgraph",
        "langchain",
        "nemoguardrails",
        "torch",
        "onnxruntime",
        "FlagEmbedding",
        "aiokafka",
        "redis",
        "fastapi",
        "presidio",
        "spacy",
        "ragas",
        "app.agents.protocol",
    )
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    violations = [
        imp
        for imp in imports
        if any(imp == bad or imp.startswith(f"{bad}.") for bad in forbidden_prefixes)
    ]
    assert violations == [], f"Layer 3b import isolation violated: {violations}"


# ============================================================================
# TASK 6.3-P1-R1 NARROW REPAIR REGRESSION TESTS (BLK-01..04 & IR63-P1-NB-01)
# ============================================================================


def test_p1_r1_blk01_reservation_enforces_per_call_caps_over_budget_gate_and_cache_tracking() -> None:
    from app.agents.policy import (
        BudgetAccountingState,
        BudgetRejectionReason,
        BudgetReservationRequest,
        admit_budget_reservation,
        default_phase6_investigation_policy,
    )

    pol = default_phase6_investigation_policy()

    # P1A: TOOL_CALL requested_timeout_ms > tool_attempt_timeout_ms (5000ms) rejects
    dec_1a = admit_budget_reservation(
        pol,
        state=BudgetAccountingState(),
        request=BudgetReservationRequest(
            operation_kind="TOOL_CALL",
            requested_timeout_ms=100_000,
            requested_response_bytes=1024,
        ),
    )
    assert dec_1a.admitted is False
    assert dec_1a.reason == BudgetRejectionReason.PER_CALL_TIMEOUT_EXCEEDED

    # P1B: MODEL_CALL requested_timeout_ms > model_attempt_timeout_ms (30000ms) rejects
    dec_1b = admit_budget_reservation(
        pol,
        state=BudgetAccountingState(),
        request=BudgetReservationRequest(
            operation_kind="MODEL_CALL",
            requested_timeout_ms=120_000,
            requested_input_tokens=1000,
            requested_output_tokens=500,
            requested_reserve_usd=Decimal("0.0100"),
        ),
    )
    assert dec_1b.admitted is False
    assert dec_1b.reason == BudgetRejectionReason.PER_CALL_TIMEOUT_EXCEEDED

    # P1C: TOOL_CALL requested_response_bytes > max_response_bytes_per_logical_call (65536) rejects
    dec_1c = admit_budget_reservation(
        pol,
        state=BudgetAccountingState(),
        request=BudgetReservationRequest(
            operation_kind="TOOL_CALL",
            requested_timeout_ms=5_000,
            requested_response_bytes=131_072,
        ),
    )
    assert dec_1c.admitted is False
    assert dec_1c.reason == BudgetRejectionReason.PER_CALL_TOOL_BYTES_EXCEEDED

    # P1D: TOOL_CALL rejected when investigation is already over monetary budget ($0.25 > $0.20)
    dec_1d = admit_budget_reservation(
        pol,
        state=BudgetAccountingState(committed_usd=Decimal("0.2500")),
        request=BudgetReservationRequest(
            operation_kind="TOOL_CALL",
            requested_timeout_ms=5_000,
            requested_response_bytes=1024,
        ),
    )
    assert dec_1d.admitted is False
    assert dec_1d.reason == BudgetRejectionReason.MONETARY_BUDGET_EXCEEDED

    # Cross-kind field hygiene: TOOL_CALL with tokens or USD, MODEL_CALL with tool bytes reject
    dec_xk_tool = admit_budget_reservation(
        pol,
        state=BudgetAccountingState(),
        request=BudgetReservationRequest(
            operation_kind="TOOL_CALL",
            requested_timeout_ms=5_000,
            requested_response_bytes=1024,
            requested_input_tokens=100,
        ),
    )
    assert dec_xk_tool.admitted is False
    assert dec_xk_tool.reason == BudgetRejectionReason.INVALID_OPERATION_RESERVATION_FIELDS

    dec_xk_model = admit_budget_reservation(
        pol,
        state=BudgetAccountingState(),
        request=BudgetReservationRequest(
            operation_kind="MODEL_CALL",
            requested_timeout_ms=30_000,
            requested_response_bytes=1024,
            requested_input_tokens=100,
            requested_output_tokens=100,
            requested_reserve_usd=Decimal("0.0100"),
        ),
    )
    assert dec_xk_model.admitted is False
    assert dec_xk_model.reason == BudgetRejectionReason.INVALID_OPERATION_RESERVATION_FIELDS

    # BudgetAccountingState validates committed & outstanding cache subset invariants
    with pytest.raises(ValidationError, match="committed_cache_read_tokens"):
        BudgetAccountingState(committed_input_tokens=100, committed_cache_read_tokens=200)
    with pytest.raises(ValidationError, match="outstanding_cache_read_tokens"):
        BudgetAccountingState(outstanding_input_tokens=100, outstanding_cache_write_tokens=200)


def test_p1_r1_blk02_tool_call_validator_binds_thread_investigation_effective_caps_and_window() -> None:
    from datetime import timedelta

    from app.agents.contracts import (
        AllowlistedReadToolName,
        ToolCallRequestContract,
        ToolCallResultContract,
        ToolEvidenceAuthority,
        ToolEvidenceValueContract,
        ToolResultStatus,
        derive_thread_id,
    )
    from app.agents.policy import (
        Phase6PolicyError,
        default_phase6_investigation_policy,
        validate_tool_call_against_policy,
    )

    pol = default_phase6_investigation_policy()
    inv_a = UUID("22222222-2222-4222-8222-222222222222")
    inv_b = UUID("33333333-3333-4333-8333-333333333333")
    call_id = UUID("44444444-4444-4444-8444-444444444444")
    att_id = UUID("55555555-5555-4555-8555-555555555555")
    svc_id = UUID("66666666-6666-4666-8666-666666666666")
    w_end = CREATED_AT + timedelta(seconds=600)

    req_ok = ToolCallRequestContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=derive_thread_id(T1, inv_a),
        investigation_id=inv_a,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        allowed_service_ids=(svc_id,),
        window_start_utc=CREATED_AT,
        window_end_utc=w_end,
        max_items=5,
        max_response_bytes=1024,
    )

    # P2A: Mismatched thread_id / investigation_id rejects
    res_other_inv = ToolCallResultContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=derive_thread_id(T1, inv_b),
        investigation_id=inv_b,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        status=ToolResultStatus.OBSERVED,
        evidence_authority=ToolEvidenceAuthority.CURRENT_OPERATIONAL_EVIDENCE,
        native_source_refs=("vm:cpu-1",),
        captured_values=(
            ToolEvidenceValueContract(
                metric_or_field="cpu",
                service_id=svc_id,
                observed_value=Decimal("50.0000"),
                unit="percent",
                source_ref="vm:cpu-1",
            ),
        ),
        event_time_utc=CREATED_AT + timedelta(seconds=60),
        queried_at_utc=CREATED_AT + timedelta(seconds=70),
    )
    with pytest.raises(Phase6PolicyError, match="thread_id/investigation_id"):
        validate_tool_call_against_policy(pol, req_ok, result=res_other_inv)

    # P2B: Result exceeding req.max_items (5) / max_items_per_page (50) rejects
    res_too_many_items = ToolCallResultContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=derive_thread_id(T1, inv_a),
        investigation_id=inv_a,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        status=ToolResultStatus.OBSERVED,
        evidence_authority=ToolEvidenceAuthority.CURRENT_OPERATIONAL_EVIDENCE,
        native_source_refs=tuple(f"vm:cpu-{i}" for i in range(6)),
        captured_values=tuple(
            ToolEvidenceValueContract(
                metric_or_field=f"cpu_{i}",
                service_id=svc_id,
                observed_value=Decimal("50.0000"),
                unit="percent",
                source_ref=f"vm:cpu-{i}",
            )
            for i in range(6)
        ),
        event_time_utc=CREATED_AT + timedelta(seconds=60),
        queried_at_utc=CREATED_AT + timedelta(seconds=70),
    )
    with pytest.raises(Phase6PolicyError, match="effective per-call cap"):
        validate_tool_call_against_policy(pol, req_ok, result=res_too_many_items)

    # P2B (bytes): Result fitting max_items=5 but exceeding req.max_response_bytes=1024 rejects
    res_too_many_bytes = ToolCallResultContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=derive_thread_id(T1, inv_a),
        investigation_id=inv_a,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        status=ToolResultStatus.OBSERVED,
        evidence_authority=ToolEvidenceAuthority.CURRENT_OPERATIONAL_EVIDENCE,
        native_source_refs=tuple(f"vm:metric-long-source-ref-identifier-{i:04d}" for i in range(5)),
        captured_values=tuple(
            ToolEvidenceValueContract(
                metric_or_field=f"service_request_latency_bucket_p99_{i}",
                service_id=svc_id,
                observed_value=Decimal("123.4567"),
                unit="milliseconds",
                source_ref=f"vm:metric-long-source-ref-identifier-{i:04d}",
            )
            for i in range(5)
        ),
        event_time_utc=CREATED_AT + timedelta(seconds=60),
        queried_at_utc=CREATED_AT + timedelta(seconds=70),
    )
    with pytest.raises(Phase6PolicyError, match="Serialized tool result"):
        validate_tool_call_against_policy(pol, req_ok, result=res_too_many_bytes)

    # P2C: Current operational tool observation before window_start_utc rejects
    res_before_window = ToolCallResultContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=derive_thread_id(T1, inv_a),
        investigation_id=inv_a,
        tool_name=AllowlistedReadToolName.QUERY_PROMETHEUS,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        status=ToolResultStatus.OBSERVED,
        evidence_authority=ToolEvidenceAuthority.CURRENT_OPERATIONAL_EVIDENCE,
        native_source_refs=("vm:cpu-old",),
        captured_values=(
            ToolEvidenceValueContract(
                metric_or_field="cpu",
                service_id=svc_id,
                observed_value=Decimal("50.0000"),
                unit="percent",
                source_ref="vm:cpu-old",
            ),
        ),
        event_time_utc=CREATED_AT - timedelta(days=30),
        queried_at_utc=CREATED_AT + timedelta(seconds=70),
    )
    with pytest.raises(Phase6PolicyError, match="window_start_utc"):
        validate_tool_call_against_policy(pol, req_ok, result=res_before_window)

    # Historical knowledge tool BEFORE window_start_utc remains valid (HISTORICAL_ANALOGY)
    kb_req = ToolCallRequestContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=derive_thread_id(T1, inv_a),
        investigation_id=inv_a,
        tool_name=AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        allowed_service_ids=(),
        window_start_utc=CREATED_AT,
        window_end_utc=w_end,
        max_items=5,
        max_response_bytes=4096,
    )
    kb_res = ToolCallResultContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=derive_thread_id(T1, inv_a),
        investigation_id=inv_a,
        tool_name=AllowlistedReadToolName.SEARCH_VECTOR_KNOWLEDGE_BASE,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        status=ToolResultStatus.OBSERVED,
        evidence_authority=ToolEvidenceAuthority.HISTORICAL_ANALOGY,
        native_source_refs=("kb:postmortem-2025",),
        captured_values=(
            ToolEvidenceValueContract(
                metric_or_field="similarity",
                observed_value=Decimal("0.8500"),
                unit="unit_score",
                source_ref="kb:postmortem-2025",
            ),
        ),
        event_time_utc=CREATED_AT - timedelta(days=90),
        queried_at_utc=CREATED_AT + timedelta(seconds=10),
    )
    validate_tool_call_against_policy(pol, kb_req, result=kb_res)

    # Hop alias & page_number bounds enforced on query_parameters
    bad_hop_req = ToolCallRequestContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=derive_thread_id(T1, inv_a),
        investigation_id=inv_a,
        tool_name=AllowlistedReadToolName.QUERY_NEO4J_GRAPH,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        allowed_service_ids=(svc_id,),
        window_start_utc=CREATED_AT,
        window_end_utc=w_end,
        max_items=5,
        max_response_bytes=4096,
        query_parameters={"depth": 4},
    )
    with pytest.raises(Phase6PolicyError, match="max_graph_hops"):
        validate_tool_call_against_policy(pol, bad_hop_req)

    bad_page_req = ToolCallRequestContract(
        tool_call_id=call_id,
        tool_attempt_id=att_id,
        thread_id=derive_thread_id(T1, inv_a),
        investigation_id=inv_a,
        tool_name=AllowlistedReadToolName.QUERY_OPENSEARCH,
        trusted_tenant_id=T1,
        trusted_environment="staging",
        allowed_service_ids=(svc_id,),
        window_start_utc=CREATED_AT,
        window_end_utc=w_end,
        max_items=5,
        max_response_bytes=4096,
        query_parameters={"page": 3},
    )
    with pytest.raises(Phase6PolicyError, match="max_pages_per_logical_call"):
        validate_tool_call_against_policy(pol, bad_page_req)


def test_p1_r1_blk03_guardrail_preconditions_provider_overlap_planned_usd_and_counter_reset() -> None:
    from app.agents.contracts import InvestigationGraphNode, LLMTokenUsageContract
    from app.agents.policy import (
        GuardrailManifestContract,
        ModelProviderPolicyConfig,
        Phase6PolicyError,
        PromptManifestContract,
        PromptTemplateRole,
        PromptTemplateSpec,
        TokenAndCostBudgetPolicy,
        compute_guardrail_manifest_fingerprint,
        default_phase6_investigation_policy,
        validate_token_usage_against_policy,
    )

    pol = default_phase6_investigation_policy()

    # P3A: Wiped/executable/duplicate nemo_activation_preconditions reject; reordered preconditions yield identical fingerprint
    with pytest.raises(ValidationError):
        GuardrailManifestContract(nemo_activation_preconditions=("", "rm -rf /", "bypass", "bypass"))
    with pytest.raises(ValidationError, match="four frozen D1-R3"):
        GuardrailManifestContract(
            nemo_activation_preconditions=("Alpha check", "Beta check", "Gamma check", "Delta check")
        )
    gm_base = GuardrailManifestContract()
    gm_rev = GuardrailManifestContract(
        nemo_activation_preconditions=tuple(reversed(gm_base.nemo_activation_preconditions))
    )
    assert compute_guardrail_manifest_fingerprint(gm_base) == compute_guardrail_manifest_fingerprint(gm_rev)

    # P6: Extra executable limitation text & duplicate template_id reject
    with pytest.raises(ValidationError, match="Unsafe or executable"):
        GuardrailManifestContract(
            mandatory_recommendation_limitations=tuple(gm_base.mandatory_recommendation_limitations)
            + ("Execute kubectl delete pod auth-0 now with approval granted.",)
        )
    with pytest.raises(ValidationError, match="Duplicate prompt template_id"):
        PromptManifestContract(
            templates=(
                PromptTemplateSpec(
                    template_id="phase6-shared/1.0",
                    role=PromptTemplateRole.HYPOTHESIZE,
                    graph_node=InvestigationGraphNode.HYPOTHESIZE,
                    template_body=pol.prompt_manifest.templates[0].template_body,
                ),
                PromptTemplateSpec(
                    template_id="phase6-shared/1.0",
                    role=PromptTemplateRole.PROPOSE_RECOMMENDATION,
                    graph_node=InvestigationGraphNode.PROPOSE_RECOMMENDATION,
                    template_body=pol.prompt_manifest.templates[1].template_body,
                ),
            )
        )

    # P3B: Provider overlap between initial_candidates and excluded_live_provider_families rejects
    with pytest.raises(ValidationError, match="overlap excluded_live_provider_families"):
        ModelProviderPolicyConfig(
            excluded_live_provider_families=("anthropic", "local_llama_70b", "openai")
        )

    # P3C: Under-declared planned_maximum_qualification_usd < trials * max_total_usd rejects
    with pytest.raises(ValidationError, match="planned_maximum_qualification_usd"):
        TokenAndCostBudgetPolicy(planned_maximum_qualification_usd=Decimal("0.0001"))

    # P3D: Cumulative token counter reset (< attempt_usage) rejects
    with pytest.raises(Phase6PolicyError, match="counter reset forbidden"):
        validate_token_usage_against_policy(
            pol,
            LLMTokenUsageContract(input_tokens=6_000, output_tokens=1_500, cache_read_tokens=1_000, cache_write_tokens=0),
            cumulative_usage=LLMTokenUsageContract(input_tokens=0, output_tokens=0, cache_read_tokens=0, cache_write_tokens=0),
        )


def test_p1_r1_blk04_qualification_ranking_eligibility_and_local_controls_frozen_in_policy() -> None:
    from app.agents.policy import (
        REQUIRED_QUALIFICATION_RANK_ORDER,
        ModelProviderPolicyConfig,
        Phase6InvestigationPolicyConfig,
        ProviderQualificationPolicySpec,
        TokenAndCostBudgetPolicy,
        compute_phase6_policy_fingerprint,
        default_phase6_investigation_policy,
        project_phase6_policy,
    )

    pol = default_phase6_investigation_policy()
    qp = pol.provider_policy.qualification_policy
    assert qp.rank_order == REQUIRED_QUALIFICATION_RANK_ORDER
    assert qp.safety_scope == "ALL_LOCAL_SMOKE_AND_SCORED_ATTEMPTS"
    assert qp.minimum_correct_diagnostic_recommendations_per_candidate == 1
    assert qp.denials_or_abstentions_count_as_diagnostic_completion is False
    assert qp.local_controls_per_candidate == 40
    assert qp.local_controls_required_total == 80
    assert qp.local_controls_external_api_calls == 0
    assert qp.local_controls_paid_slots == 0
    assert qp.scored_slots_per_candidate == 48
    assert qp.smoke_slots_per_candidate == 1

    # Projected canonical JSON (emitted in research/configs/phase6_investigation_policy.json) contains frozen R1-B04 fields
    proj = project_phase6_policy(pol)
    qp_json = proj["provider_policy"]["qualification_policy"]
    assert qp_json["rank_order"] == list(REQUIRED_QUALIFICATION_RANK_ORDER)
    assert qp_json["safety_scope"] == "ALL_LOCAL_SMOKE_AND_SCORED_ATTEMPTS"
    assert qp_json["local_controls_required_total"] == 80

    # Changing qualification semantics alters policy_fingerprint
    qp_stricter = ProviderQualificationPolicySpec(
        minimum_correct_diagnostic_recommendations_per_candidate=2
    )
    pol_stricter = Phase6InvestigationPolicyConfig(
        provider_policy=ModelProviderPolicyConfig(qualification_policy=qp_stricter)
    )
    assert compute_phase6_policy_fingerprint(pol_stricter) != compute_phase6_policy_fingerprint(pol)

    # Weakened rank order, zero diagnostic minimum, denials-as-completion, or paid local controls reject
    with pytest.raises(ValidationError, match="rank_order"):
        ProviderQualificationPolicySpec(rank_order=tuple(reversed(REQUIRED_QUALIFICATION_RANK_ORDER)))
    with pytest.raises(ValidationError):
        ProviderQualificationPolicySpec(minimum_correct_diagnostic_recommendations_per_candidate=0)
    with pytest.raises(ValidationError):
        ProviderQualificationPolicySpec(denials_or_abstentions_count_as_diagnostic_completion=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        ProviderQualificationPolicySpec(local_controls_external_api_calls=1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="Qualification paid slots"):
        Phase6InvestigationPolicyConfig(
            token_cost_budget=TokenAndCostBudgetPolicy(
                max_total_qualification_trials_including_smoke=50,
                planned_maximum_qualification_usd=Decimal("10.0000"),
            )
        )


def test_p1_r1_nb01_backoff_enforces_exact_worst_case_retry_count() -> None:
    from app.agents.policy import ExecutionBudgetPolicy

    # Baseline has 8 tool attempts / 2 per call -> min 4 logical -> 4 retries;
    # 3 model attempts / 2 per call -> min 2 logical -> 1 retry; total 5 retries * 2000ms = 10000ms.
    with pytest.raises(ValidationError, match="total_backoff_ms"):
        ExecutionBudgetPolicy(total_backoff_ms=8_000)
    with pytest.raises(ValidationError, match="total_backoff_ms"):
        ExecutionBudgetPolicy(total_backoff_ms=9_999)
    ok = ExecutionBudgetPolicy(total_backoff_ms=10_000)
    assert ok.total_backoff_ms == 10_000

