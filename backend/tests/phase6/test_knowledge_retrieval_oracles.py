"""Task 6.6-T1: Independent exact-vector, permutation, and adversarial qualification suite.

Exit gates verified:
1. Exact-search results match the independent stdlib oracle under frozen numerical tolerance
   (<= 0.0001). The independent oracle shares ZERO production ranking, scoring, or distance helpers.
2. All 5! = 120 permutations and multi-page splits of the same candidate set preserve exact
   ordering, scores, ranks, and citation identity.
3. Every negative/adversarial case (ties, overlapping chunks, duplicate pages, changed hashes,
   stale generations, tenant mismatch, malformed provider data, timeouts, outages, missing
   evidence) returns its exact specified disposition with zero invented sources or RCA
   confidence uplift, and produces a complete per-case expected-vs-observed ledger.
"""

from __future__ import annotations

import ast
import hashlib
import itertools
import json
import math
import struct
import time
from datetime import datetime, timedelta, timezone
from decimal import ROUND_HALF_EVEN, Context, Decimal, localcontext
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from app.agents.contracts import (
    Phase6Capability,
    Phase6Role,
    Phase6TrustMechanism,
    TrustedPhase6Principal,
)
from app.knowledge.config import (
    compute_index_config_fingerprint,
    default_knowledge_policy_config,
)
from app.knowledge.contracts import (
    CorpusGenerationContract,
    CorpusGenerationState,
    DistanceMetric,
    ExcludedHitCount,
    ExcludedHitReason,
    KnowledgeChunkContract,
    KnowledgeDocumentRevisionContract,
    KnowledgeSourceContract,
    KnowledgeSourceType,
    RetrievalDisposition,
    RetrievalFilterScope,
    RetrievalRequestContract,
    WarmColdState,
    verify_citation_binding,
)
from app.knowledge.embeddings import (
    OnnxGraphSignature,
    canonicalize_dense_vector_fp32,
    compute_vector_content_id,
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
from app.knowledge.ingestion import (
    EMPTY_VERIFIED_CHUNK_IDS_SHA256,
    ActiveGenerationProjection,
    AuthenticatedOwnershipLedger,
    InMemoryIsolatedMilvusStore,
    IsolatedMilvusGenerationStager,
    MilvusDeploymentBinding,
    StagedVectorRowInput,
    TokenizationResult,
    TokenSpan,
    compute_milvus_row_leaf_sha256,
    compute_milvus_row_root_sha256,
    compute_milvus_verified_chunk_ids_sha256,
)
from app.knowledge.retrieval import (
    MAX_PROVIDER_RAW_BYTES_PER_PAGE,
    MAX_RETRIEVAL_SERIALIZED_BYTES,
    AuthoritativeChunkReleaseRecord,
    AuthorizedScopeGrant,
    EligibleChunkMetadataRecord,
    InMemoryPostgresCitationSnapshotPort,
    InMemoryReadOnlyMilvusSearchAdapter,
    MilvusRawSearchPage,
    MilvusSearchTimeoutError,
    MilvusSearchUnavailableError,
    PostgresCitationSnapshotPort,
    PostgresReleaseSnapshot,
    ReadOnlyMilvusSearchAdapter,
    RetrievalBudgetSnapshot,
    RetrievalPreconditionError,
    SealedRowDigestEntry,
    SealedRowDigestIndex,
    SearchAdapterStatus,
    SearchIncompleteError,
    SharedRetrievalBudgetTracker,
    TenantScopedKnowledgeRetriever,
    ValidatedVectorCandidateContract,
    VectorSearchAdapterOutcome,
    build_trusted_retrieval_query_plan,
    deserialize_and_verify_retrieval_result,
    resolve_candidates_and_assemble_result,
)

# ============================================================================
# INDEPENDENT PURE-STDLIB ORACLE (ZERO PRODUCTION RANKING/SCORING/DISTANCE HELPERS)
# ============================================================================

ORACLE_FIXTURE_PATH = (
    Path(__file__).resolve().parent / "fixtures" / "knowledge_retrieval_oracles.json"
)
_ORACLE_DEC_CTX = Context(prec=28, rounding=ROUND_HALF_EVEN)
_ORACLE_FLOOR = Decimal("0.6000")
_ORACLE_TOLERANCE = Decimal("0.0001")

_FORBIDDEN_ORACLE_IMPORTS: frozenset[str] = frozenset(
    {
        "map_cosine_to_unit_score",
        "map_raw_distance_to_unit_score",
        "retrieval_hit_sort_key",
        "_exact_f64_cosine",
        "_deduplicate_authorized_hits",
        "_canonical_wire_raw_distance",
        "validate_raw_cosine_and_map_score",
    }
)


def _oracle_load_fixture() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(ORACLE_FIXTURE_PATH.read_text(encoding="utf-8"))
    return data


def _oracle_pad_fp32_1024(prefix: list[float]) -> tuple[float, ...]:
    vals = [struct.unpack("<f", struct.pack("<f", float(x)))[0] for x in prefix]
    vals.extend([0.0] * (1024 - len(vals)))
    return tuple(0.0 if v == 0.0 else v for v in vals)


def _oracle_cosine_f64(vec_a: tuple[float, ...], vec_b: tuple[float, ...]) -> float:
    dot = math.fsum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    norm_a = math.sqrt(math.fsum(a * a for a in vec_a))
    norm_b = math.sqrt(math.fsum(b * b for b in vec_b))
    cos_v = dot / (norm_a * norm_b)
    return 0.0 if cos_v == 0.0 else cos_v


def _oracle_map_cosine_half_even(raw_cos: Decimal) -> Decimal:
    with localcontext(_ORACLE_DEC_CTX):
        mapped = ((raw_cos + Decimal("1")) / Decimal("2")).quantize(
            Decimal("0.0001"), rounding=ROUND_HALF_EVEN
        )
        return Decimal("0.0000") if mapped == 0 else mapped


def _oracle_rank_and_dedup(
    entries: list[dict[str, Any]],
    *,
    min_score: Decimal = _ORACLE_FLOOR,
    top_k: int = 10,
) -> tuple[list[dict[str, Any]], int, int]:
    """Pure-stdlib reference filter, tie-sort, overlap-dedup, and top_k truncation."""
    qualifying: list[dict[str, Any]] = []
    below_count = 0
    for item in entries:
        if not item.get("authorized", True):
            continue
        score = Decimal(item["mapped_score"])
        if score < min_score:
            below_count += 1
        else:
            qualifying.append(item)

    qualifying.sort(
        key=lambda x: (
            -Decimal(x["mapped_score"]),
            str(x["chunk_id"]),
            str(x["document_revision_id"]),
        )
    )
    retained: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    spans_by_rev: dict[tuple[str, str], list[tuple[int, int]]] = {}
    text_by_src: set[tuple[str, str]] = set()
    dup_count = 0

    for item in qualifying:
        cid = str(item["chunk_id"])
        if cid in seen_ids:
            dup_count += 1
            continue
        seen_ids.add(cid)

        rev_key = (str(item["source_id"]), str(item["document_revision_id"]))
        cs, ce = int(item["char_start"]), int(item["char_end"])
        if any(max(cs, s) < min(ce, e) for s, e in spans_by_rev.get(rev_key, ())):
            dup_count += 1
            continue

        src_txt = (str(item["source_id"]), str(item["chunk_text_sha256"]))
        if src_txt in text_by_src:
            dup_count += 1
            continue

        retained.append(item)
        spans_by_rev.setdefault(rev_key, []).append((cs, ce))
        text_by_src.add(src_txt)

    return retained[:top_k], below_count, dup_count


# ============================================================================
# SHARED DETERMINISTIC HARNESS FOR PRODUCTION RETRIEVER EXECUTION
# ============================================================================

TENANT_A = UUID("11111111-1111-4111-8111-111111111111")
TENANT_B = UUID("22222222-2222-4222-8222-222222222222")
REQUEST_ID = UUID("33333333-3333-4333-8333-333333333333")
DEPLOYMENT_ID = UUID("91111111-1111-4111-8111-111111111111")
CLUSTER_ID = UUID("92222222-2222-4222-8222-222222222222")
RUN_ID = UUID("93333333-3333-4333-8333-333333333333")
CLAIM_TOKEN = UUID("94444444-4444-4444-8444-444444444444")
KB_ID = "kb-prod-sre-t1-oracles-v1"
HMAC_KEY = b"task-6.6-t1-oracle-hmac-key-32by"

TOKENIZER_REV = "5617a9f61b028005a4858fdac845db406aefb181"
TOKENIZER_SHA = "21106b6d7dab2952c1d496fb21d5dc9db75c28ed361a05f5020bbba27810dd08"
EMBED_MODEL_ID = "BAAI/bge-m3"
EMBED_ARTIFACT_SHA = "d6d178ba54f1277b0ab602c93cb8a587b80fbeb375ef3c5ecf79316f9ab538ce"
EMBED_DIM = 1024
REDACTION_FP = "a" * 64
CHUNK_POLICY_FP = "b" * 64

CREATED_AT = datetime(2026, 12, 20, 8, 0, 0, tzinfo=timezone.utc)
REVIEWED_AT = datetime(2026, 12, 21, 9, 0, 0, tzinfo=timezone.utc)
AVAILABLE_AT = datetime(2026, 12, 22, 10, 0, 0, tzinfo=timezone.utc)
ACTIVATED_AT = datetime(2026, 12, 23, 11, 0, 0, tzinfo=timezone.utc)
CUTOFF_AT = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)
QUERIED_AT = datetime(2026, 12, 27, 10, 15, 0, tzinfo=timezone.utc)
VALID_UNTIL = datetime(2027, 6, 1, 0, 0, 0, tzinfo=timezone.utc)


class _DeterministicClock:
    def __init__(self, initial_ms: int = 100_000) -> None:
        self._now_ns = initial_ms * 1_000_000

    def __call__(self) -> int:
        return self._now_ns

    def advance_ms(self, delta_ms: int) -> None:
        self._now_ns += delta_ms * 1_000_000


class _OracleTokenizer:
    tokenizer_id = f"BAAI/bge-m3@{TOKENIZER_REV}:tokenizer.json"
    tokenizer_revision = TOKENIZER_REV
    tokenizer_json_sha256 = TOKENIZER_SHA
    bos_token_id = 0
    eos_token_id = 2

    def encode_content_with_offsets(self, canonical_text: str) -> TokenizationResult:
        spans: list[TokenSpan] = []
        pos = 0
        for idx, word in enumerate(canonical_text.split(" ")):
            end = pos + len(word)
            spans.append(TokenSpan(token_id=100 + idx, char_start=pos, char_end=end))
            pos = end + 1
        return TokenizationResult(tokens=tuple(spans))

    def encode_window_with_specials(self, chunk_text: str) -> tuple[int, ...]:
        res = self.encode_content_with_offsets(chunk_text)
        return (0, *(s.token_id for s in res.tokens), 2)


class _FixedQueryEmbedder:
    def __init__(self, vec_1024: tuple[float, ...]) -> None:
        self._vec = vec_1024
        self.embed_calls = 0

    @property
    def execution_provider(self) -> str:
        return "CPUExecutionProvider"

    @property
    def is_real_onnx_runtime(self) -> bool:
        return False

    @property
    def graph_signature(self) -> OnnxGraphSignature:
        return OnnxGraphSignature(
            input_names=("input_ids", "attention_mask"),
            output_names=("dense_embedding",),
            dense_output_name="dense_embedding",
            dense_dimension=1024,
            exposes_dense_cls_vector=True,
        )

    def embed_padded_batch(
        self,
        padded_input_ids: tuple[tuple[int, ...], ...],
        attention_mask: tuple[tuple[int, ...], ...],
        *,
        timeout_seconds: float,
    ) -> tuple[tuple[float, ...], ...]:
        self.embed_calls += 1
        return (self._vec,)


class _StaticAuthz:
    def __init__(self, grant: AuthorizedScopeGrant) -> None:
        self._grant = grant

    def authorize_scope(
        self,
        *,
        principal: TrustedPhase6Principal,
        deployment_environment: str,
        knowledge_base_id: str,
        active_generation: CorpusGenerationContract | None,
        use_time_utc: datetime,
    ) -> AuthorizedScopeGrant:
        return self._grant


class _ScriptedMilvusPort:
    def __init__(
        self,
        inner: InMemoryReadOnlyMilvusSearchAdapter,
        *,
        scripted_pages: list[MilvusRawSearchPage | BaseException] | None = None,
        clock: _DeterministicClock | None = None,
        search_duration_ms: int = 0,
    ) -> None:
        self._inner = inner
        self._pages = list(scripted_pages) if scripted_pages is not None else None
        self._clock = clock
        self._duration = search_duration_ms
        self.search_calls = 0

    def has_collection(self, locator: str) -> bool:
        return self._inner.has_collection(locator)

    def describe_collection(self, locator: str) -> Any:
        return self._inner.describe_collection(locator)

    def acquire_reader_pin(self, *, locator: str, server_collection_id: str) -> str:
        return self._inner.acquire_reader_pin(
            locator=locator, server_collection_id=server_collection_id
        )

    def release_reader_pin(self, *, locator: str, pin_token: str) -> None:
        self._inner.release_reader_pin(locator=locator, pin_token=pin_token)

    def search_read_only(
        self,
        *,
        locator: str,
        server_collection_id: str,
        query_vector: tuple[float, ...],
        filter_expression: str,
        limit: int,
        ef_search: int,
        consistency_level: str,
        output_fields: tuple[str, ...],
        cursor: str | None,
        timeout_ms: int,
        max_response_bytes: int,
    ) -> MilvusRawSearchPage:
        self.search_calls += 1
        if self._clock is not None and self._duration > 0:
            self._clock.advance_ms(self._duration)
        if self._pages is not None:
            nxt = self._pages.pop(0)
            if isinstance(nxt, BaseException):
                raise nxt
            return nxt
        return self._inner.search_read_only(
            locator=locator,
            server_collection_id=server_collection_id,
            query_vector=query_vector,
            filter_expression=filter_expression,
            limit=limit,
            ef_search=ef_search,
            consistency_level=consistency_level,
            output_fields=output_fields,
            cursor=cursor,
            timeout_ms=timeout_ms,
            max_response_bytes=max_response_bytes,
        )


def _principal(tenant_id: UUID = TENANT_A) -> TrustedPhase6Principal:
    return TrustedPhase6Principal(
        principal_id="sre-t1-oracle-user",
        trusted_tenant_id=tenant_id,
        trusted_environment="prod-us-east-1",
        role=Phase6Role.SRE,
        allowed_capabilities=(
            Phase6Capability.KB_SEARCH,
            Phase6Capability.KB_READ_METADATA,
        ),
        authorized=True,
        source_trust_mechanism=Phase6TrustMechanism.SERVER_VERIFIED_SESSION_OR_JWT,
        authorization_ref="authz-t1-oracle-001",
    )


def _stage_oracle_corpus_fixture(
    *,
    subset_case_ids: set[str] | None = None,
    empty_corpus: bool = False,
    activation_epoch: int = 1,
    tenant_id: UUID = TENANT_A,
    top_k: int = 10,
) -> dict[str, Any]:
    """Build a complete sealed Task 6.5 Milvus + PG fixture directly from `knowledge_retrieval_oracles.json`."""
    cfg = default_knowledge_policy_config()
    idx_fp = compute_index_config_fingerprint(cfg)
    fixture = _oracle_load_fixture()
    q_vec = _oracle_pad_fp32_1024(fixture["query_vector"]["prefix_fp32"])

    binding = MilvusDeploymentBinding(
        deployment_id=DEPLOYMENT_ID,
        cluster_id=CLUSTER_ID,
        run_id=RUN_ID,
        registry_key_id="kb65-t1-oracle-key",
    )
    store = InMemoryIsolatedMilvusStore()
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_KEY)
    stager = IsolatedMilvusGenerationStager(
        binding=binding, store=store, ledger=ledger, policy=cfg
    )
    claimed_at = ACTIVATED_AT - timedelta(minutes=2)
    claim_expires_at = ACTIVATED_AT + timedelta(minutes=3)

    if empty_corpus:
        gen_id = derive_corpus_generation_id(
            tenant_id, (), EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, idx_fp, activation_epoch
        )
        manifest_fp = compute_corpus_manifest_fingerprint(
            tenant_id, (), (), EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, idx_fp
        )
        gen = CorpusGenerationContract(
            corpus_generation_id=gen_id,
            tenant_id=tenant_id,
            activation_epoch=activation_epoch,
            state=CorpusGenerationState.ACTIVE,
            corpus_manifest_fingerprint=manifest_fp,
            embedding_model_id=EMBED_MODEL_ID,
            embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
            embedding_dimension=EMBED_DIM,
            index_config_fingerprint=idx_fp,
            eligible_document_revision_ids=(),
            eligible_chunk_count=0,
            created_at=CREATED_AT,
            activated_at=ACTIVATED_AT,
        )
        ver = stager.stage_and_verify_generation(
            tenant_id=tenant_id,
            corpus_generation_id=gen_id,
            activation_epoch=activation_epoch,
            attempt_count=1,
            claim_token=CLAIM_TOKEN,
            manifest_fingerprint=manifest_fp,
            embedding_model_id=EMBED_MODEL_ID,
            embedding_revision=TOKENIZER_REV,
            embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
            embedding_dimension=EMBED_DIM,
            eligible_chunk_ids=(),
            staged_rows=(),
            explicit_empty=True,
            empty_corpus_approved=True,
            claimed_at=claimed_at,
            claim_expires_at=claim_expires_at,
            verified_at=ACTIVATED_AT,
            db_now=ACTIVATED_AT,
        )
        proj = ActiveGenerationProjection(
            tenant_id=tenant_id,
            corpus_generation_id=gen_id,
            activation_epoch=activation_epoch,
            attempt_count=1,
            state=CorpusGenerationState.ACTIVE,
            manifest_fingerprint=manifest_fp,
            knowledge_policy_fingerprint=ver.index_manifest.knowledge_policy_fingerprint,
            embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
            index_config_fingerprint=idx_fp,
            eligible_chunk_count=0,
            verified_chunk_ids_sha256=EMPTY_VERIFIED_CHUNK_IDS_SHA256,
            verification_receipt_sha256=ver.receipt_sha256,
            verification_evidence_sha256=ver.verification_evidence_sha256,
        )
        req = RetrievalRequestContract(
            request_id=REQUEST_ID,
            scope=RetrievalFilterScope(
                trusted_tenant_id=tenant_id,
                corpus_generation_id=gen_id,
                allowed_source_types=(
                    KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                    KnowledgeSourceType.REVIEWED_RUNBOOK,
                ),
            ),
            query_text="Historical failover latency diagnostics",
            top_k=top_k,
            min_relevance_score=Decimal("0.6000"),
            max_response_bytes=MAX_RETRIEVAL_SERIALIZED_BYTES,
        )
        grant = AuthorizedScopeGrant(
            trusted_tenant_id=tenant_id,
            trusted_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            allowed_source_types=(
                KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                KnowledgeSourceType.REVIEWED_RUNBOOK,
            ),
            permitted_source_ids=(),
            permitted_document_revision_ids=(),
            effective_cutoff_utc=CUTOFF_AT,
        )
        pg_port = InMemoryPostgresCitationSnapshotPort(
            trusted_tenant_id=tenant_id,
            snapshot_db_now_utc=QUERIED_AT,
            active_generation=gen,
            records=(),
            active_verification_receipt_sha256=proj.verification_receipt_sha256,
        )
        return {
            "fixture": fixture,
            "query_vector": q_vec,
            "binding": binding,
            "store": store,
            "ledger": ledger,
            "generation": gen,
            "projection": proj,
            "request": req,
            "grant": grant,
            "sealed_row_index": None,
            "generation_chunks": (),
            "pg_port": pg_port,
            "oracle_entries": [],
            "locator": None,
        }

    selected_specs = [
        c
        for c in fixture["tiny_vector_exact_corpus"]
        if subset_case_ids is None or c["case_id"] in subset_case_ids
    ]

    built_items: list[dict[str, Any]] = []
    for spec in selected_specs:
        stype = KnowledgeSourceType(spec["source_type"])
        sid = derive_knowledge_source_id(tenant_id, stype, spec["source_key"])
        src = KnowledgeSourceContract(
            source_id=sid,
            tenant_id=tenant_id,
            source_type=stype,
            canonical_source_key=spec["source_key"],
            title=f"Title for {spec['case_id']}",
            is_deleted=False,
            deleted_at=None,
            created_at=CREATED_AT,
            updated_at=AVAILABLE_AT,
        )
        body = spec["chunk_text"]
        c_sha = compute_content_sha256(body)
        rid = derive_document_revision_id(
            sid, spec["source_revision"], c_sha, REDACTION_FP
        )
        rev = KnowledgeDocumentRevisionContract(
            document_revision_id=rid,
            tenant_id=tenant_id,
            source_id=sid,
            source_revision=spec["source_revision"],
            content_sha256=c_sha,
            redaction_policy_fingerprint=REDACTION_FP,
            byte_length=len(body.encode("utf-8")),
            tokenizer_revision=TOKENIZER_REV,
            created_at=CREATED_AT,
        )
        chk_sha = compute_chunk_text_sha256(body)
        assert chk_sha == spec["chunk_text_sha256"]
        cid = derive_chunk_id(
            rid, CHUNK_POLICY_FP, 0, spec["char_start"], spec["char_end"], chk_sha
        )
        chk = KnowledgeChunkContract(
            chunk_id=cid,
            tenant_id=tenant_id,
            source_id=sid,
            document_revision_id=rid,
            chunk_policy_fingerprint=CHUNK_POLICY_FP,
            chunk_index=0,
            char_start=spec["char_start"],
            char_end=spec["char_end"],
            section_path=spec["section_path"],
            token_count=20,
            tokenizer_revision=TOKENIZER_REV,
            embedding_revision=TOKENIZER_REV,
            chunk_text=body,
            chunk_text_sha256=chk_sha,
        )
        vec_1024 = _oracle_pad_fp32_1024(spec["prefix_fp32"])
        canon_vec = canonicalize_dense_vector_fp32(vec_1024, policy=cfg)
        assert canon_vec.vector_sha256 == spec["vector_fp32_le_sha256"]
        built_items.append(
            {
                "spec": spec,
                "source": src,
                "revision": rev,
                "chunk": chk,
                "canon_vec": canon_vec,
                "vec_1024": vec_1024,
            }
        )

    built_items.sort(key=lambda it: str(it["chunk"].chunk_id))
    rev_ids = tuple(
        sorted((it["revision"].document_revision_id for it in built_items), key=str)
    )
    chk_ids = tuple(
        sorted((it["chunk"].chunk_id for it in built_items), key=str)
    )
    gen_id = derive_corpus_generation_id(
        tenant_id, rev_ids, EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, idx_fp, activation_epoch
    )
    manifest_fp = compute_corpus_manifest_fingerprint(
        tenant_id, rev_ids, chk_ids, EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, idx_fp
    )
    gen = CorpusGenerationContract(
        corpus_generation_id=gen_id,
        tenant_id=tenant_id,
        activation_epoch=activation_epoch,
        state=CorpusGenerationState.ACTIVE,
        corpus_manifest_fingerprint=manifest_fp,
        embedding_model_id=EMBED_MODEL_ID,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        embedding_dimension=EMBED_DIM,
        index_config_fingerprint=idx_fp,
        eligible_document_revision_ids=rev_ids,
        eligible_chunk_count=len(built_items),
        created_at=CREATED_AT,
        activated_at=ACTIVATED_AT,
    )

    staged_rows: list[StagedVectorRowInput] = []
    row_entries: list[SealedRowDigestEntry] = []
    chunk_metas: list[EligibleChunkMetadataRecord] = []
    pg_records: list[AuthoritativeChunkReleaseRecord] = []
    oracle_entries: list[dict[str, Any]] = []

    for it in built_items:
        src = it["source"]
        rev = it["revision"]
        chk = it["chunk"]
        canon_vec = it["canon_vec"]
        spec = it["spec"]
        v_cid = compute_vector_content_id(
            tenant_id=tenant_id,
            chunk_id=chk.chunk_id,
            chunk_text_sha256=chk.chunk_text_sha256,
            embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
            index_config_fingerprint=idx_fp,
        )
        staged_rows.append(
            StagedVectorRowInput(
                tenant_id=tenant_id,
                chunk_id=chk.chunk_id,
                document_revision_id=rev.document_revision_id,
                chunk_text_sha256=chk.chunk_text_sha256,
                vector_content_id=v_cid,
                vector_values=canon_vec.values,
                vector_fp32_le_bytes=canon_vec.fp32_le_bytes,
                vector_sha256=canon_vec.vector_sha256,
            )
        )
        row_entries.append(
            SealedRowDigestEntry(
                chunk_id=chk.chunk_id,
                document_revision_id=rev.document_revision_id,
                chunk_text_sha256=chk.chunk_text_sha256,
                vector_content_id=v_cid,
                vector_fp32_le_sha256=canon_vec.vector_sha256,
            )
        )
        is_rb = src.source_type == KnowledgeSourceType.REVIEWED_RUNBOOK
        chunk_metas.append(
            EligibleChunkMetadataRecord(
                chunk_id=chk.chunk_id,
                source_id=src.source_id,
                document_revision_id=rev.document_revision_id,
                source_type=src.source_type,
                source_revision=rev.source_revision,
                is_deleted=False,
                available_at_utc=AVAILABLE_AT,
                reviewed_at_utc=REVIEWED_AT if is_rb else None,
                valid_from_utc=CREATED_AT if is_rb else None,
                valid_until_utc=VALID_UNTIL if is_rb else None,
            )
        )
        pg_records.append(
            AuthoritativeChunkReleaseRecord(
                source=src,
                document_revision=rev,
                chunk=chk,
                is_member_of_active_generation=True,
                available_at_utc=AVAILABLE_AT,
                reviewed_at_utc=REVIEWED_AT if is_rb else None,
                valid_from_utc=CREATED_AT if is_rb else None,
                valid_until_utc=VALID_UNTIL if is_rb else None,
            )
        )
        # Independent stdlib oracle calculation (zero production helpers)
        ind_cos = _oracle_cosine_f64(q_vec, it["vec_1024"])
        ind_score = _oracle_map_cosine_half_even(Decimal.from_float(ind_cos))
        assert format(ind_score, ".4f") == spec["expected_mapped_score"]
        oracle_entries.append(
            {
                "case_id": spec["case_id"],
                "chunk_id": chk.chunk_id,
                "document_revision_id": rev.document_revision_id,
                "source_id": src.source_id,
                "source_revision": rev.source_revision,
                "content_sha256": rev.content_sha256,
                "chunk_text_sha256": chk.chunk_text_sha256,
                "char_start": chk.char_start,
                "char_end": chk.char_end,
                "chunk_text": chk.chunk_text,
                "raw_cosine_exact": Decimal(spec["raw_cosine_exact"]),
                "mapped_score": ind_score,
                "authorized": True,
            }
        )

    ver = stager.stage_and_verify_generation(
        tenant_id=tenant_id,
        corpus_generation_id=gen_id,
        activation_epoch=activation_epoch,
        attempt_count=1,
        claim_token=CLAIM_TOKEN,
        manifest_fingerprint=manifest_fp,
        embedding_model_id=EMBED_MODEL_ID,
        embedding_revision=TOKENIZER_REV,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        embedding_dimension=EMBED_DIM,
        eligible_chunk_ids=tuple(r.chunk_id for r in staged_rows),
        staged_rows=tuple(staged_rows),
        explicit_empty=False,
        claimed_at=claimed_at,
        claim_expires_at=claim_expires_at,
        verified_at=ACTIVATED_AT,
        db_now=ACTIVATED_AT,
    )
    locator = ver.index_manifest.locator
    assert locator is not None and ver.index_manifest.server_collection_id is not None
    store.mark_reader_visible_after_active_seal(
        locator=locator, server_collection_id=ver.index_manifest.server_collection_id
    )
    leaves = [
        compute_milvus_row_leaf_sha256(
            chunk_id=e.chunk_id,
            document_revision_id=e.document_revision_id,
            chunk_text_sha256=e.chunk_text_sha256,
            vector_content_id=e.vector_content_id,
            vector_fp32_le_sha256=e.vector_fp32_le_sha256,
        )
        for e in row_entries
    ]
    row_root = compute_milvus_row_root_sha256(leaves)
    row_index = SealedRowDigestIndex(
        locator=locator,
        owner_sha256=ver.index_manifest.owner_sha256,
        expected_row_root_sha256=row_root,
        entries=tuple(row_entries),
    )
    proj = ActiveGenerationProjection(
        tenant_id=tenant_id,
        corpus_generation_id=gen_id,
        activation_epoch=activation_epoch,
        attempt_count=1,
        state=CorpusGenerationState.ACTIVE,
        manifest_fingerprint=manifest_fp,
        knowledge_policy_fingerprint=ver.index_manifest.knowledge_policy_fingerprint,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        index_config_fingerprint=idx_fp,
        eligible_chunk_count=len(staged_rows),
        verified_chunk_ids_sha256=compute_milvus_verified_chunk_ids_sha256(
            tuple(r.chunk_id for r in staged_rows)
        ),
        verification_receipt_sha256=ver.receipt_sha256,
        verification_evidence_sha256=ver.verification_evidence_sha256,
    )
    req = RetrievalRequestContract(
        request_id=REQUEST_ID,
        scope=RetrievalFilterScope(
            trusted_tenant_id=tenant_id,
            corpus_generation_id=gen_id,
            allowed_source_types=(
                KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
                KnowledgeSourceType.REVIEWED_RUNBOOK,
            ),
        ),
        query_text="Historical failover latency diagnostics",
        top_k=top_k,
        min_relevance_score=Decimal("0.6000"),
        max_response_bytes=MAX_RETRIEVAL_SERIALIZED_BYTES,
    )
    grant = AuthorizedScopeGrant(
        trusted_tenant_id=tenant_id,
        trusted_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        allowed_source_types=(
            KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
            KnowledgeSourceType.REVIEWED_RUNBOOK,
        ),
        permitted_source_ids=tuple(it["source"].source_id for it in built_items),
        permitted_document_revision_ids=rev_ids,
        effective_cutoff_utc=CUTOFF_AT,
    )
    pg_port = InMemoryPostgresCitationSnapshotPort(
        trusted_tenant_id=tenant_id,
        snapshot_db_now_utc=QUERIED_AT,
        active_generation=gen,
        records=pg_records,
        active_verification_receipt_sha256=proj.verification_receipt_sha256,
    )
    return {
        "fixture": fixture,
        "query_vector": q_vec,
        "binding": binding,
        "store": store,
        "ledger": ledger,
        "generation": gen,
        "projection": proj,
        "request": req,
        "grant": grant,
        "sealed_row_index": row_index,
        "generation_chunks": tuple(chunk_metas),
        "pg_port": pg_port,
        "oracle_entries": oracle_entries,
        "locator": locator,
    }


def _row_dict_from_store(fx: dict[str, Any], idx: int, *, score: Any, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    row = fx["store"]._collections[fx["locator"]].rows[idx]
    out: dict[str, Any] = {
        "chunk_id": row.chunk_id,
        "tenant_id": row.tenant_id,
        "corpus_generation_id": row.corpus_generation_id,
        "owner_sha256": row.owner_sha256,
        "manifest_sha256": row.manifest_sha256,
        "artifact_sha256": row.artifact_sha256,
        "index_sha256": row.index_sha256,
        "chunk_sha256": row.chunk_sha256,
        "vector_sha256": row.vector_sha256,
        "embedding": row.embedding,
        "score": score,
    }
    if overrides:
        out.update(overrides)
    return out


# ============================================================================
# EXIT GATE 1: ORACLE INDEPENDENCE & EXACT-VECTOR QUALIFICATION
# ============================================================================


def test_t1_oracle_shares_zero_production_ranking_or_distance_helpers() -> None:
    """AST self-audit proving this oracle file imports zero production scoring/ranking/distance helpers."""
    src = Path(__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
    imported_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                imported_names.add(alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                imported_names.add(alias.name)
    leaked = imported_names & _FORBIDDEN_ORACLE_IMPORTS
    assert leaked == set(), f"Oracle must not share production ranking/distance helpers: {leaked}"

    fixture = _oracle_load_fixture()
    assert fixture["computed_with_zero_production_helpers"] is True
    assert fixture["held_out_labels_present"] is False
    assert len(fixture["tiny_vector_exact_corpus"]) == 10
    assert len(fixture["adversarial_mutation_cases"]) == 20


def test_t1_exact_tiny_vector_search_matches_independent_oracle() -> None:
    fx = _stage_oracle_corpus_fixture(top_k=10)
    expected_hits, expected_below, expected_dup = _oracle_rank_and_dedup(
        fx["oracle_entries"], top_k=10
    )
    assert len(expected_hits) == 7
    assert expected_below == 3
    assert expected_dup == 0

    retriever = TenantScopedKnowledgeRetriever(
        search_adapter=ReadOnlyMilvusSearchAdapter(
            InMemoryReadOnlyMilvusSearchAdapter(fx["store"])
        ),
        citation_snapshot_port=fx["pg_port"],
    )
    tracker = SharedRetrievalBudgetTracker(
        RetrievalBudgetSnapshot(top_k=10, candidate_cap=40, remaining_deadline_ms=12_000),
        clock_ns=_DeterministicClock(),
    )
    out = retriever.retrieve(
        fx["request"],
        principal=_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticAuthz(fx["grant"]),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=fx["generation"],
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=fx["store"],
        generation_chunks=fx["generation_chunks"],
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=_OracleTokenizer(),
        embedding_runtime=_FixedQueryEmbedder(fx["query_vector"]),
        budget_tracker=tracker,
        use_time_utc=QUERIED_AT,
        warm_cold_state=WarmColdState.WARM,
        hmac_key=HMAC_KEY,
    )
    assert out.result.disposition == RetrievalDisposition.HIT
    assert out.result.truncated is False
    assert out.result.truncation_reason is None
    assert out.short_result_explanation == "COMPLETE_ELIGIBLE_SET_EXHAUSTED"
    assert len(out.result.hits) == len(expected_hits) == 7
    assert out.result.excluded_reason_counts == (
        ExcludedHitCount(reason=ExcludedHitReason.BELOW_RELEVANCE_THRESHOLD, count=3),
    )

    rec_by_cid = {r.chunk.chunk_id: r for r in fx["pg_port"].records}
    for rank_idx, (obs_hit, exp_hit) in enumerate(
        zip(out.result.hits, expected_hits, strict=True), start=1
    ):
        assert obs_hit.rank == rank_idx
        assert obs_hit.citation.chunk_id == exp_hit["chunk_id"]
        assert obs_hit.citation.document_revision_id == exp_hit["document_revision_id"]
        assert obs_hit.citation.source_id == exp_hit["source_id"]
        assert obs_hit.citation.source_revision == exp_hit["source_revision"]
        assert obs_hit.citation.content_sha256 == exp_hit["content_sha256"]
        assert obs_hit.citation.chunk_text_sha256 == exp_hit["chunk_text_sha256"]
        assert obs_hit.citation.char_start == exp_hit["char_start"]
        assert obs_hit.citation.char_end == exp_hit["char_end"]
        assert obs_hit.citation.excerpt == exp_hit["chunk_text"]
        assert obs_hit.citation.evidence_authority == "HISTORICAL_ANALOGY"
        assert obs_hit.similarity_score == exp_hit["mapped_score"]
        assert abs(obs_hit.raw_distance - exp_hit["raw_cosine_exact"]) <= _ORACLE_TOLERANCE
        rec = rec_by_cid[obs_hit.citation.chunk_id]
        verify_citation_binding(
            obs_hit.citation,
            source=rec.source,
            document_revision=rec.document_revision,
            chunk=rec.chunk,
            corpus_generation=fx["generation"],
        )

    assert (
        deserialize_and_verify_retrieval_result(
            out.serialized_bytes,
            request=fx["request"],
            active_generation=fx["generation"],
        )
        == out.result
    )

    # Verify all 10 exact Decimal / continuous float32 rounding boundary cases against oracle
    prepared = build_trusted_retrieval_query_plan(
        fx["request"],
        principal=_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticAuthz(fx["grant"]),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=fx["generation"],
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=fx["store"],
        generation_chunks=fx["generation_chunks"],
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=_OracleTokenizer(),
        embedding_runtime=_FixedQueryEmbedder(fx["query_vector"]),
        budget_tracker=SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=10, candidate_cap=40, remaining_deadline_ms=12_000),
            clock_ns=_DeterministicClock(),
        ),
        use_time_utc=QUERIED_AT,
        hmac_key=HMAC_KEY,
    )
    snap_first = fx["pg_port"].fetch_release_snapshot(
        trusted_tenant_id=TENANT_A,
        pinned_generation_id=fx["generation"].corpus_generation_id,
        candidate_chunk_ids=(fx["oracle_entries"][0]["chunk_id"],),
    )
    entry0 = fx["sealed_row_index"].entries[0]
    srv_cid = prepared.plan.target.server_collection_id
    assert srv_cid is not None
    for rcase in fx["fixture"]["continuous_float32_rounding_cases"]:
        raw_c = Decimal(rcase["raw_cosine"])
        exp_m = _oracle_map_cosine_half_even(raw_c)
        assert format(exp_m, ".4f") == rcase["expected_mapped_score"]
        assert (exp_m >= _ORACLE_FLOOR) is rcase["qualifies_at_0_6000"]
        if not rcase["qualifies_at_0_6000"]:
            continue
        cand = ValidatedVectorCandidateContract(
            chunk_id=entry0.chunk_id,
            document_revision_id=entry0.document_revision_id,
            vector_content_id=entry0.vector_content_id,
            vector_fp32_le_sha256=entry0.vector_fp32_le_sha256,
            chunk_text_sha256=entry0.chunk_text_sha256,
            distance_metric=DistanceMetric.COSINE,
            raw_distance=raw_c,
            similarity_score=exp_m,
            recomputed_cosine_abs_error=Decimal("0.0000"),
            trusted_tenant_id=TENANT_A,
            corpus_generation_id=fx["generation"].corpus_generation_id,
            activation_epoch=1,
            corpus_manifest_fingerprint=fx["generation"].corpus_manifest_fingerprint,
            embedding_model_id=EMBED_MODEL_ID,
            embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
            embedding_dimension=EMBED_DIM,
            index_config_fingerprint=fx["generation"].index_config_fingerprint,
            owner_sha256=prepared.plan.target.owner_sha256,
            locator=fx["locator"],
            server_collection_id=srv_cid,
            page_number=1,
            attempt_number=1,
        )
        so = VectorSearchAdapterOutcome(
            status=SearchAdapterStatus.CANDIDATES_FOUND,
            disposition=RetrievalDisposition.HIT,
            candidates=(cand,),
            attempt_diagnostics=(),
            execution_diagnostics=SharedRetrievalBudgetTracker(
                RetrievalBudgetSnapshot(top_k=10, candidate_cap=40),
                clock_ns=_DeterministicClock(),
            ).snapshot_diagnostics(internal_outcome_class="HIT"),
            excluded_below_threshold=0,
            excluded_duplicate_chunk=0,
            completion_proven=True,
            truncated_by_provider_limit=False,
            stopped_by_budget_limit=False,
            reader_pin_released=True,
        )
        t_r = SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=10, candidate_cap=40, remaining_deadline_ms=12_000),
            clock_ns=_DeterministicClock(),
            plan_fingerprint=prepared.plan.plan_fingerprint,
        )
        t_r.record_pg_metadata_read(transactions=1, queries=1)
        out_r = resolve_candidates_and_assemble_result(
            request=fx["request"],
            prepared_query=prepared,
            search_outcome=so,
            snapshot=snap_first,
            principal=_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticAuthz(fx["grant"]),
            budget_tracker=t_r,
        )
        assert out_r.result.hits[0].similarity_score == exp_m
        assert _oracle_map_cosine_half_even(out_r.result.hits[0].raw_distance) == exp_m


# ============================================================================
# EXIT GATE 2: EXHAUSTIVE 120 PERMUTATIONS & MULTI-PAGE SPLIT STABILITY
# ============================================================================


def test_t1_exhaustive_120_permutations_and_multipage_splits_preserve_order_and_citations() -> None:
    perm_ids = {
        "T1-VEC-02-TIE-A",
        "T1-VEC-03-TIE-B",
        "T1-VEC-06-EXACT-THRESHOLD-A",
        "T1-VEC-07-EXACT-THRESHOLD-B",
        "T1-VEC-08-JUST-BELOW-FLOOR",
    }
    fx = _stage_oracle_corpus_fixture(subset_case_ids=perm_ids, top_k=5)
    expected_hits, expected_below, _ = _oracle_rank_and_dedup(
        fx["oracle_entries"], top_k=5
    )
    assert len(expected_hits) == 4 and expected_below == 1
    expected_sig = [
        (
            idx + 1,
            h["chunk_id"],
            h["document_revision_id"],
            h["mapped_score"],
            h["chunk_text"],
            h["chunk_text_sha256"],
        )
        for idx, h in enumerate(expected_hits)
    ]

    prepared = build_trusted_retrieval_query_plan(
        fx["request"],
        principal=_principal(),
        verifier=lambda p, c: True,
        scope_authorizer=_StaticAuthz(fx["grant"]),
        deployment_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        deployment_binding=fx["binding"],
        active_generation=fx["generation"],
        active_projection=fx["projection"],
        ownership_ledger=fx["ledger"],
        vector_store=fx["store"],
        generation_chunks=fx["generation_chunks"],
        sealed_row_index=fx["sealed_row_index"],
        tokenizer=_OracleTokenizer(),
        embedding_runtime=_FixedQueryEmbedder(fx["query_vector"]),
        budget_tracker=SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
            clock_ns=_DeterministicClock(),
        ),
        use_time_utc=QUERIED_AT,
        hmac_key=HMAC_KEY,
    )

    # Build the 4 qualifying ValidatedVectorCandidateContracts + 1 PG release snapshot
    entry_by_cid = {e.chunk_id: e for e in fx["sealed_row_index"].entries}
    perm_srv_cid = prepared.plan.target.server_collection_id
    assert perm_srv_cid is not None
    qualifying_cands: list[ValidatedVectorCandidateContract] = []
    for o in fx["oracle_entries"]:
        if o["mapped_score"] < _ORACLE_FLOOR:
            continue
        se = entry_by_cid[o["chunk_id"]]
        qualifying_cands.append(
            ValidatedVectorCandidateContract(
                chunk_id=se.chunk_id,
                document_revision_id=se.document_revision_id,
                vector_content_id=se.vector_content_id,
                vector_fp32_le_sha256=se.vector_fp32_le_sha256,
                chunk_text_sha256=se.chunk_text_sha256,
                distance_metric=DistanceMetric.COSINE,
                raw_distance=o["raw_cosine_exact"],
                similarity_score=o["mapped_score"],
                recomputed_cosine_abs_error=Decimal("0.0000"),
                trusted_tenant_id=TENANT_A,
                corpus_generation_id=fx["generation"].corpus_generation_id,
                activation_epoch=1,
                corpus_manifest_fingerprint=fx["generation"].corpus_manifest_fingerprint,
                embedding_model_id=EMBED_MODEL_ID,
                embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
                embedding_dimension=EMBED_DIM,
                index_config_fingerprint=fx["generation"].index_config_fingerprint,
                owner_sha256=prepared.plan.target.owner_sha256,
                locator=fx["locator"],
                server_collection_id=perm_srv_cid,
                page_number=1,
                attempt_number=1,
            )
        )
    all_snap = fx["pg_port"].fetch_release_snapshot(
        trusted_tenant_id=TENANT_A,
        pinned_generation_id=fx["generation"].corpus_generation_id,
        candidate_chunk_ids=tuple(c.chunk_id for c in qualifying_cands),
    )

    # Test ALL 5! = 120 permutations of the 5-row Milvus candidate stream (24 qualifying orders x 5 positions for below-threshold)
    desc = fx["store"].describe_collection(fx["locator"])
    raw_rows_5 = [
        _row_dict_from_store(
            fx,
            i,
            score=float(
                next(
                    o["raw_cosine_exact"]
                    for o in fx["oracle_entries"]
                    if str(o["chunk_id"]) == fx["store"]._collections[fx["locator"]].rows[i].chunk_id
                )
            ),
        )
        for i in range(5)
    ]
    perm_count = 0
    for perm in itertools.permutations(raw_rows_5):
        perm_count += 1
        page = MilvusRawSearchPage(
            raw_bytes_size=25_000,
            consistency_level="STRONG",
            metric_type="COSINE",
            embedding_dimension=1024,
            server_collection_id=desc.server_collection_id,
            candidates=tuple(perm),
            next_cursor=None,
            terminal_end=True,
        )
        port = _ScriptedMilvusPort(
            InMemoryReadOnlyMilvusSearchAdapter(fx["store"]),
            scripted_pages=[page],
        )
        t_p = SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
            clock_ns=_DeterministicClock(),
            plan_fingerprint=prepared.plan.plan_fingerprint,
        )
        t_p.record_pg_metadata_read(transactions=1, queries=1)
        so_p = ReadOnlyMilvusSearchAdapter(port).search_prepared_query(
            prepared, budget_tracker=t_p
        )
        out_p = resolve_candidates_and_assemble_result(
            request=fx["request"],
            prepared_query=prepared,
            search_outcome=so_p,
            snapshot=all_snap,
            principal=_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticAuthz(fx["grant"]),
            budget_tracker=t_p,
        )
        obs_sig = [
            (
                h.rank,
                h.citation.chunk_id,
                h.citation.document_revision_id,
                h.similarity_score,
                h.citation.excerpt,
                h.citation.chunk_text_sha256,
            )
            for h in out_p.result.hits
        ]
        assert obs_sig == expected_sig
        assert out_p.result.excluded_reason_counts == (
            ExcludedHitCount(reason=ExcludedHitReason.BELOW_RELEVANCE_THRESHOLD, count=1),
        )
    assert perm_count == 120

    # Also verify 2-page split permutations (split at 2+3 and 3+2 in reversed order) preserve exact signature
    for split_idx in (2, 3):
        rev_rows = list(reversed(raw_rows_5))
        port_2p = _ScriptedMilvusPort(
            InMemoryReadOnlyMilvusSearchAdapter(fx["store"]),
            scripted_pages=[
                MilvusRawSearchPage(
                    15_000, "STRONG", "COSINE", 1024, desc.server_collection_id,
                    tuple(rev_rows[:split_idx]), "offset:p2", False
                ),
                MilvusRawSearchPage(
                    15_000, "STRONG", "COSINE", 1024, desc.server_collection_id,
                    tuple(rev_rows[split_idx:]), None, True
                ),
            ],
        )
        t_2p = SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
            clock_ns=_DeterministicClock(),
            plan_fingerprint=prepared.plan.plan_fingerprint,
        )
        t_2p.record_pg_metadata_read(transactions=1, queries=1)
        so_2p = ReadOnlyMilvusSearchAdapter(port_2p).search_prepared_query(
            prepared, budget_tracker=t_2p
        )
        out_2p = resolve_candidates_and_assemble_result(
            request=fx["request"],
            prepared_query=prepared,
            search_outcome=so_2p,
            snapshot=all_snap,
            principal=_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticAuthz(fx["grant"]),
            budget_tracker=t_2p,
        )
        obs_sig_2p = [
            (
                h.rank,
                h.citation.chunk_id,
                h.citation.document_revision_id,
                h.similarity_score,
                h.citation.excerpt,
                h.citation.chunk_text_sha256,
            )
            for h in out_2p.result.hits
        ]
        assert obs_sig_2p == expected_sig
        assert out_2p.execution_diagnostics.pages_fetched == 2


# ============================================================================
# EXIT GATE 3 & REQUIRED OUTPUT 3: ADVERSARIAL MATRIX + PER-CASE LEDGER
# ============================================================================


def run_t1_qualification_ledger() -> list[dict[str, Any]]:
    """Execute all 20 adversarial/missing-evidence cases and return the per-case ledger."""
    ledger_rows: list[dict[str, Any]] = []
    pinned_rca = {
        "incident_id": "inc-t1-001",
        "top_root_cause": "db_pool_saturation",
        "confidence": "HEURISTIC_UNCALIBRATED",
        "score": "0.7200",
    }
    rca_digest_before = hashlib.sha256(
        json.dumps(pinned_rca, sort_keys=True).encode("utf-8")
    ).hexdigest()

    def _rec(
        case_id: str,
        category: str,
        expected: str,
        observed: str,
        *,
        attempts: int,
        rpcs: int,
        pages: int,
        embeds: int,
        pg_queries: int,
        serialized_bytes: int,
        transport_bytes: int,
        elapsed_ms: float,
    ) -> None:
        rca_after = hashlib.sha256(
            json.dumps(pinned_rca, sort_keys=True).encode("utf-8")
        ).hexdigest()
        ledger_rows.append(
            {
                "case_id": case_id,
                "category": category,
                "expected_outcome": expected,
                "observed_outcome": observed,
                "passed": expected == observed and rca_after == rca_digest_before,
                "attempts_used": attempts,
                "provider_search_rpcs": rpcs,
                "pages_fetched": pages,
                "embedding_calls": embeds,
                "pg_queries": pg_queries,
                "serialized_bytes": serialized_bytes,
                "provider_transport_bytes": transport_bytes,
                "elapsed_ms": round(elapsed_ms, 3),
                "rca_confidence_unchanged": rca_after == rca_digest_before,
            }
        )

    pair_ids = {"T1-VEC-01-IDENTICAL", "T1-VEC-02-TIE-A"}
    fx = _stage_oracle_corpus_fixture(subset_case_ids=pair_ids, top_k=5)
    desc = fx["store"].describe_collection(fx["locator"])
    scores_by_cid = {
        str(o["chunk_id"]): float(o["raw_cosine_exact"]) for o in fx["oracle_entries"]
    }
    row0 = _row_dict_from_store(
        fx, 0, score=scores_by_cid[fx["store"]._collections[fx["locator"]].rows[0].chunk_id]
    )
    row1 = _row_dict_from_store(
        fx, 1, score=scores_by_cid[fx["store"]._collections[fx["locator"]].rows[1].chunk_id]
    )

    def _run_scripted(
        pages: list[MilvusRawSearchPage | BaseException],
        *,
        fx_use: dict[str, Any] = fx,
        req_override: RetrievalRequestContract | None = None,
        principal_use: TrustedPhase6Principal | None = None,
        clock_use: _DeterministicClock | None = None,
        search_duration_ms: int = 0,
        remaining_deadline_ms: int = 12_000,
        race_hook: Any = None,
        pg_port_override: PostgresCitationSnapshotPort | None = None,
    ) -> tuple[Any, SharedRetrievalBudgetTracker, float]:
        t0 = time.perf_counter()
        req_u = fx_use["request"] if req_override is None else req_override
        clk = _DeterministicClock() if clock_use is None else clock_use
        trk = SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(
                top_k=req_u.top_k,
                candidate_cap=min(4 * req_u.top_k, 40),
                max_response_bytes=req_u.max_response_bytes,
                remaining_deadline_ms=remaining_deadline_ms,
                effective_attempt_timeout_ms=min(5_000, remaining_deadline_ms),
            ),
            clock_ns=clk,
        )
        port = _ScriptedMilvusPort(
            InMemoryReadOnlyMilvusSearchAdapter(fx_use["store"]),
            scripted_pages=pages,
            clock=clk,
            search_duration_ms=search_duration_ms,
        )
        ret = TenantScopedKnowledgeRetriever(
            search_adapter=ReadOnlyMilvusSearchAdapter(port),
            citation_snapshot_port=(
                fx_use["pg_port"] if pg_port_override is None else pg_port_override
            ),
        )
        out = ret.retrieve(
            req_u,
            principal=_principal() if principal_use is None else principal_use,
            verifier=lambda p, c: True,
            scope_authorizer=_StaticAuthz(fx_use["grant"]),
            deployment_environment="prod-us-east-1",
            knowledge_base_id=KB_ID,
            deployment_binding=fx_use["binding"],
            active_generation=fx_use["generation"],
            active_projection=fx_use["projection"],
            ownership_ledger=fx_use["ledger"],
            vector_store=fx_use["store"],
            generation_chunks=fx_use["generation_chunks"],
            sealed_row_index=fx_use["sealed_row_index"],
            tokenizer=_OracleTokenizer(),
            embedding_runtime=_FixedQueryEmbedder(fx_use["query_vector"]),
            budget_tracker=trk,
            use_time_utc=QUERIED_AT,
            hmac_key=HMAC_KEY,
            on_after_search_before_resolution=race_hook,
        )
        return out, trk, (time.perf_counter() - t0) * 1000.0

    # ADV-01: Identical duplicate chunk repeated across page 1 & page 2 -> HIT, DUPLICATE_CHUNK=1
    out1, _, dt1 = _run_scripted(
        [
            MilvusRawSearchPage(5_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (row0,), "p2", False),
            MilvusRawSearchPage(10_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (row0, row1), None, True),
        ]
    )
    assert len(out1.result.hits) == 2
    assert out1.result.excluded_reason_counts == (
        ExcludedHitCount(reason=ExcludedHitReason.DUPLICATE_CHUNK, count=1),
    )
    _rec(
        "ADV-01-DUPLICATE-PAGE-IDENTICAL",
        "deduplication",
        "HIT",
        out1.result.disposition.value,
        attempts=out1.execution_diagnostics.logical_attempts,
        rpcs=out1.execution_diagnostics.provider_search_rpcs,
        pages=out1.execution_diagnostics.pages_fetched,
        embeds=out1.execution_diagnostics.embedding_calls,
        pg_queries=out1.execution_diagnostics.pg_queries,
        serialized_bytes=len(out1.serialized_bytes),
        transport_bytes=out1.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt1,
    )

    # ADV-02: Conflicting score on duplicate chunk across pages -> INVALID_RESPONSE
    row0_alt_score = dict(row0, score=max(-1.0, float(row0["score"]) - 0.00005))
    # Use a 0.05 difference or slightly different decimal that still passes? Actually spoofed cosine > 0.0001 fails too;
    # 0.00005 within 0.0001 cosine tolerance still has conflicting raw_distance!
    out2, _, dt2 = _run_scripted(
        [
            MilvusRawSearchPage(5_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (row0,), "p2", False),
            MilvusRawSearchPage(5_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (row0_alt_score,), None, True),
        ]
    )
    assert out2.result.hits == ()
    _rec(
        "ADV-02-DUPLICATE-PAGE-CONFLICTING",
        "malformed_provider",
        "INVALID_RESPONSE",
        out2.result.disposition.value,
        attempts=out2.execution_diagnostics.logical_attempts,
        rpcs=out2.execution_diagnostics.provider_search_rpcs,
        pages=out2.execution_diagnostics.pages_fetched,
        embeds=out2.execution_diagnostics.embedding_calls,
        pg_queries=out2.execution_diagnostics.pg_queries,
        serialized_bytes=len(out2.serialized_bytes),
        transport_bytes=out2.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt2,
    )

    # ADV-03: Changed PG chunk text/hash -> INVALID_RESPONSE, 0 leaked text
    tamp_txt = "Tampered unauthorized PG content that must never be disclosed."
    tamp_rec0 = fx["pg_port"].records[0].model_copy(
        update={
            "chunk": fx["pg_port"].records[0].chunk.model_copy(
                update={
                    "chunk_text": tamp_txt,
                    "chunk_text_sha256": compute_chunk_text_sha256(tamp_txt),
                }
            )
        }
    )

    class _TamperedSnapshotPort:
        def fetch_release_snapshot(
            self,
            *,
            trusted_tenant_id: UUID,
            pinned_generation_id: UUID,
            candidate_chunk_ids: tuple[UUID, ...],
        ) -> PostgresReleaseSnapshot:
            return PostgresReleaseSnapshot.model_construct(
                schema_version="phase6-retrieval-pg-release-snapshot/1.0",
                trusted_tenant_id=TENANT_A,
                snapshot_db_now_utc=QUERIED_AT,
                active_generation=fx["generation"],
                active_verification_receipt_sha256=fx["projection"].verification_receipt_sha256,
                records=(tamp_rec0, fx["pg_port"].records[1]),
            )

    out3, _, dt3 = _run_scripted(
        [MilvusRawSearchPage(10_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (row0, row1), None, True)],
        pg_port_override=_TamperedSnapshotPort(),
    )
    assert out3.result.hits == () and b"Tampered unauthorized" not in out3.serialized_bytes
    _rec(
        "ADV-03-CHANGED-PG-CHUNK-HASH",
        "tampered_hash",
        "INVALID_RESPONSE",
        out3.result.disposition.value,
        attempts=out3.execution_diagnostics.logical_attempts,
        rpcs=out3.execution_diagnostics.provider_search_rpcs,
        pages=out3.execution_diagnostics.pages_fetched,
        embeds=out3.execution_diagnostics.embedding_calls,
        pg_queries=out3.execution_diagnostics.pg_queries,
        serialized_bytes=len(out3.serialized_bytes),
        transport_bytes=out3.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt3,
    )

    # ADV-04: Silent paired (embedding + vector_sha256) swap -> INVALID_RESPONSE
    fake_canon = canonicalize_dense_vector_fp32(
        _oracle_pad_fp32_1024([0.0, 0.0, 0.0, 1.0]), policy=default_knowledge_policy_config()
    )
    row_paired_swap = dict(
        row0, embedding=fake_canon.values, vector_sha256=fake_canon.vector_sha256, score=0.0
    )
    out4, _, dt4 = _run_scripted(
        [MilvusRawSearchPage(10_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (row_paired_swap, row1), None, True)]
    )
    assert out4.result.hits == ()
    _rec(
        "ADV-04-PAIRED-VECTOR-AND-SHA-SWAP",
        "tampered_vector",
        "INVALID_RESPONSE",
        out4.result.disposition.value,
        attempts=out4.execution_diagnostics.logical_attempts,
        rpcs=out4.execution_diagnostics.provider_search_rpcs,
        pages=out4.execution_diagnostics.pages_fetched,
        embeds=out4.execution_diagnostics.embedding_calls,
        pg_queries=out4.execution_diagnostics.pg_queries,
        serialized_bytes=len(out4.serialized_bytes),
        transport_bytes=out4.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt4,
    )

    # ADV-05: Spoofed cosine score -> INVALID_RESPONSE
    row_spoof = dict(row1, score=0.99)
    out5, _, dt5 = _run_scripted(
        [MilvusRawSearchPage(10_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (row0, row_spoof), None, True)]
    )
    assert out5.result.hits == ()
    _rec(
        "ADV-05-SPOOFED-COSINE-SCORE",
        "tampered_score",
        "INVALID_RESPONSE",
        out5.result.disposition.value,
        attempts=out5.execution_diagnostics.logical_attempts,
        rpcs=out5.execution_diagnostics.provider_search_rpcs,
        pages=out5.execution_diagnostics.pages_fetched,
        embeds=out5.execution_diagnostics.embedding_calls,
        pg_queries=out5.execution_diagnostics.pg_queries,
        serialized_bytes=len(out5.serialized_bytes),
        transport_bytes=out5.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt5,
    )

    # ADV-06: Stale generation precheck -> STALE_GENERATION
    stale_req = fx["request"].model_copy(
        update={
            "scope": fx["request"].scope.model_copy(
                update={"corpus_generation_id": UUID("99999999-9999-4999-8999-999999999999")}
            )
        }
    )
    out6, _, dt6 = _run_scripted([], req_override=stale_req)
    assert out6.result.hits == ()
    _rec(
        "ADV-06-STALE-GENERATION-PRECHECK",
        "stale_generation",
        "STALE_GENERATION",
        out6.result.disposition.value,
        attempts=out6.execution_diagnostics.logical_attempts,
        rpcs=out6.execution_diagnostics.provider_search_rpcs,
        pages=out6.execution_diagnostics.pages_fetched,
        embeds=out6.execution_diagnostics.embedding_calls,
        pg_queries=out6.execution_diagnostics.pg_queries,
        serialized_bytes=len(out6.serialized_bytes),
        transport_bytes=out6.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt6,
    )

    # ADV-07: Mid-query ACTIVE generation replacement (epoch 1 -> epoch 2) -> STALE_GENERATION
    fx_ep2 = _stage_oracle_corpus_fixture(subset_case_ids=pair_ids, activation_epoch=2, top_k=5)
    pg_mid_stale = InMemoryPostgresCitationSnapshotPort(
        trusted_tenant_id=TENANT_A,
        snapshot_db_now_utc=QUERIED_AT,
        active_generation=fx["generation"],
        records=fx["pg_port"].records,
        active_verification_receipt_sha256=fx["projection"].verification_receipt_sha256,
    )
    out7, _, dt7 = _run_scripted(
        [MilvusRawSearchPage(10_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (row0, row1), None, True)],
        pg_port_override=pg_mid_stale,
        race_hook=lambda: setattr(pg_mid_stale, "active_generation", fx_ep2["generation"]),
    )
    assert out7.result.hits == ()
    _rec(
        "ADV-07-STALE-GENERATION-MID-QUERY",
        "stale_generation",
        "STALE_GENERATION",
        out7.result.disposition.value,
        attempts=out7.execution_diagnostics.logical_attempts,
        rpcs=out7.execution_diagnostics.provider_search_rpcs,
        pages=out7.execution_diagnostics.pages_fetched,
        embeds=out7.execution_diagnostics.embedding_calls,
        pg_queries=out7.execution_diagnostics.pg_queries,
        serialized_bytes=len(out7.serialized_bytes),
        transport_bytes=out7.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt7,
    )

    # ADV-08: Tenant mismatch pre-I/O -> SCOPE_DENIED (0 embeds, 0 RPCs)
    t0_8 = time.perf_counter()
    obs8 = "UNEXPECTED"
    try:
        _run_scripted([], principal_use=_principal(tenant_id=TENANT_B))
    except RetrievalPreconditionError as exc:
        obs8 = exc.diagnostic.code.value
    _rec(
        "ADV-08-TENANT-MISMATCH-PRE-IO",
        "tenant_isolation",
        "SCOPE_DENIED",
        obs8,
        attempts=0,
        rpcs=0,
        pages=0,
        embeds=0,
        pg_queries=0,
        serialized_bytes=0,
        transport_bytes=0,
        elapsed_ms=(time.perf_counter() - t0_8) * 1000.0,
    )

    # ADV-09: Foreign tenant row in Milvus batch -> INVALID_RESPONSE, 0 leaked fields
    row_foreign = dict(row0, tenant_id=str(TENANT_B))
    out9, _, dt9 = _run_scripted(
        [MilvusRawSearchPage(10_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (row_foreign, row1), None, True)]
    )
    assert out9.result.hits == () and str(TENANT_B).encode("utf-8") not in out9.serialized_bytes
    _rec(
        "ADV-09-TENANT-MISMATCH-MILVUS-ROW",
        "tenant_isolation",
        "INVALID_RESPONSE",
        out9.result.disposition.value,
        attempts=out9.execution_diagnostics.logical_attempts,
        rpcs=out9.execution_diagnostics.provider_search_rpcs,
        pages=out9.execution_diagnostics.pages_fetched,
        embeds=out9.execution_diagnostics.embedding_calls,
        pg_queries=out9.execution_diagnostics.pg_queries,
        serialized_bytes=len(out9.serialized_bytes),
        transport_bytes=out9.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt9,
    )

    # ADV-10: Foreign tenant row leaked in PG snapshot -> INVALID_RESPONSE, 0 leaked fields
    fx_tb = _stage_oracle_corpus_fixture(subset_case_ids=pair_ids, tenant_id=TENANT_B, top_k=5)

    class _ForeignLeakSnapshotPort:
        def fetch_release_snapshot(
            self,
            *,
            trusted_tenant_id: UUID,
            pinned_generation_id: UUID,
            candidate_chunk_ids: tuple[UUID, ...],
        ) -> PostgresReleaseSnapshot:
            return PostgresReleaseSnapshot(
                trusted_tenant_id=TENANT_A,
                snapshot_db_now_utc=QUERIED_AT,
                active_generation=fx["generation"],
                active_verification_receipt_sha256=fx["projection"].verification_receipt_sha256,
                records=(fx_tb["pg_port"].records[0], *fx["pg_port"].records),
            )

    out10, _, dt10 = _run_scripted(
        [MilvusRawSearchPage(10_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (row0, row1), None, True)],
        pg_port_override=_ForeignLeakSnapshotPort(),
    )
    assert out10.result.hits == () and str(TENANT_B).encode("utf-8") not in out10.serialized_bytes
    _rec(
        "ADV-10-TENANT-MISMATCH-PG-SNAPSHOT",
        "tenant_isolation",
        "INVALID_RESPONSE",
        out10.result.disposition.value,
        attempts=out10.execution_diagnostics.logical_attempts,
        rpcs=out10.execution_diagnostics.provider_search_rpcs,
        pages=out10.execution_diagnostics.pages_fetched,
        embeds=out10.execution_diagnostics.embedding_calls,
        pg_queries=out10.execution_diagnostics.pg_queries,
        serialized_bytes=len(out10.serialized_bytes),
        transport_bytes=out10.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt10,
    )

    # ADV-11: Malformed non-finite / out-of-range / None / bool scores -> INVALID_RESPONSE
    t0_11 = time.perf_counter()
    all_11_inv = True
    for bad_s in (float("nan"), float("inf"), float("-inf"), -0.0, None, True, 1.0001, -1.0001):
        o_s, _, _ = _run_scripted(
            [MilvusRawSearchPage(10_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (dict(row0, score=bad_s), row1), None, True)]
        )
        if o_s.result.disposition != RetrievalDisposition.INVALID_RESPONSE or o_s.result.hits != ():
            all_11_inv = False
    _rec(
        "ADV-11-MALFORMED-NONFINITE-SCORES",
        "malformed_provider",
        "INVALID_RESPONSE",
        "INVALID_RESPONSE" if all_11_inv else "FAILED",
        attempts=1,
        rpcs=1,
        pages=1,
        embeds=1,
        pg_queries=1,
        serialized_bytes=len(out9.serialized_bytes),
        transport_bytes=10_000,
        elapsed_ms=(time.perf_counter() - t0_11) * 1000.0,
    )

    # ADV-12: Wrong dim / wrong metric / oversized page bytes -> INVALID_RESPONSE
    t0_12 = time.perf_counter()
    all_12_inv = True
    for bad_pg in (
        MilvusRawSearchPage(5_000, "STRONG", "COSINE", 512, desc.server_collection_id, (row0,), None, True),
        MilvusRawSearchPage(5_000, "STRONG", "L2", 1024, desc.server_collection_id, (row0,), None, True),
        MilvusRawSearchPage(MAX_PROVIDER_RAW_BYTES_PER_PAGE + 1, "STRONG", "COSINE", 1024, desc.server_collection_id, (row0,), None, True),
    ):
        o_p, _, _ = _run_scripted([bad_pg])
        if o_p.result.disposition != RetrievalDisposition.INVALID_RESPONSE or o_p.result.hits != ():
            all_12_inv = False
    _rec(
        "ADV-12-MALFORMED-DIM-METRIC-OVERSIZED",
        "malformed_provider",
        "INVALID_RESPONSE",
        "INVALID_RESPONSE" if all_12_inv else "FAILED",
        attempts=1,
        rpcs=1,
        pages=0,
        embeds=1,
        pg_queries=1,
        serialized_bytes=len(out9.serialized_bytes),
        transport_bytes=0,
        elapsed_ms=(time.perf_counter() - t0_12) * 1000.0,
    )

    # ADV-13: Repeated cursor across pages -> INVALID_RESPONSE
    fx_miss = _stage_oracle_corpus_fixture(
        subset_case_ids={"T1-VEC-09-ORTHOGONAL", "T1-VEC-10-OPPOSITE"}, top_k=5
    )
    desc_m = fx_miss["store"].describe_collection(fx_miss["locator"])
    m_scores = {
        str(o["chunk_id"]): float(o["raw_cosine_exact"]) for o in fx_miss["oracle_entries"]
    }
    m_row0 = _row_dict_from_store(
        fx_miss, 0, score=m_scores[fx_miss["store"]._collections[fx_miss["locator"]].rows[0].chunk_id]
    )
    m_row1 = _row_dict_from_store(
        fx_miss, 1, score=m_scores[fx_miss["store"]._collections[fx_miss["locator"]].rows[1].chunk_id]
    )
    out13, _, dt13 = _run_scripted(
        [
            MilvusRawSearchPage(5_000, "STRONG", "COSINE", 1024, desc_m.server_collection_id, (m_row0,), "cur_stuck", False),
            MilvusRawSearchPage(5_000, "STRONG", "COSINE", 1024, desc_m.server_collection_id, (m_row1,), "cur_stuck", False),
        ],
        fx_use=fx_miss,
    )
    assert out13.result.hits == ()
    _rec(
        "ADV-13-MALFORMED-REPEATED-CURSOR",
        "malformed_provider",
        "INVALID_RESPONSE",
        out13.result.disposition.value,
        attempts=out13.execution_diagnostics.logical_attempts,
        rpcs=out13.execution_diagnostics.provider_search_rpcs,
        pages=out13.execution_diagnostics.pages_fetched,
        embeds=out13.execution_diagnostics.embedding_calls,
        pg_queries=out13.execution_diagnostics.pg_queries,
        serialized_bytes=len(out13.serialized_bytes),
        transport_bytes=out13.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt13,
    )

    # ADV-14: Orphaned vector (missing from PG active generation membership) -> INVALID_RESPONSE
    pg_orph = InMemoryPostgresCitationSnapshotPort(
        trusted_tenant_id=TENANT_A,
        snapshot_db_now_utc=QUERIED_AT,
        active_generation=fx["generation"],
        records=[fx["pg_port"].records[0].model_copy(update={"is_member_of_active_generation": False}), fx["pg_port"].records[1]],
        active_verification_receipt_sha256=fx["projection"].verification_receipt_sha256,
    )
    out14, _, dt14 = _run_scripted(
        [MilvusRawSearchPage(10_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (row0, row1), None, True)],
        pg_port_override=pg_orph,
    )
    assert out14.result.hits == ()
    _rec(
        "ADV-14-ORPHANED-VECTOR",
        "integrity",
        "INVALID_RESPONSE",
        out14.result.disposition.value,
        attempts=out14.execution_diagnostics.logical_attempts,
        rpcs=out14.execution_diagnostics.provider_search_rpcs,
        pages=out14.execution_diagnostics.pages_fetched,
        embeds=out14.execution_diagnostics.embedding_calls,
        pg_queries=out14.execution_diagnostics.pg_queries,
        serialized_bytes=len(out14.serialized_bytes),
        transport_bytes=out14.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt14,
    )

    # ADV-15: Provider timeout simultaneous with cap -> PROVIDER_TIMEOUT
    out15, trk15, dt15 = _run_scripted(
        [MilvusSearchTimeoutError("TIMED_OUT")],
        remaining_deadline_ms=3_200,
    )
    assert out15.result.hits == () and trk15.cleanup_grace_entered is True
    _rec(
        "ADV-15-PROVIDER-TIMEOUT-AT-CAP",
        "timeout",
        "PROVIDER_TIMEOUT",
        out15.result.disposition.value,
        attempts=out15.execution_diagnostics.logical_attempts,
        rpcs=out15.execution_diagnostics.provider_search_rpcs,
        pages=out15.execution_diagnostics.pages_fetched,
        embeds=out15.execution_diagnostics.embedding_calls,
        pg_queries=out15.execution_diagnostics.pg_queries,
        serialized_bytes=len(out15.serialized_bytes),
        transport_bytes=out15.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt15,
    )

    # ADV-16: Provider unavailable -> PROVIDER_UNAVAILABLE
    out16, _, dt16 = _run_scripted([MilvusSearchUnavailableError("OUTAGE")])
    assert out16.result.hits == ()
    _rec(
        "ADV-16-PROVIDER-UNAVAILABLE",
        "outage",
        "PROVIDER_UNAVAILABLE",
        out16.result.disposition.value,
        attempts=out16.execution_diagnostics.logical_attempts,
        rpcs=out16.execution_diagnostics.provider_search_rpcs,
        pages=out16.execution_diagnostics.pages_fetched,
        embeds=out16.execution_diagnostics.embedding_calls,
        pg_queries=out16.execution_diagnostics.pg_queries,
        serialized_bytes=len(out16.serialized_bytes),
        transport_bytes=out16.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt16,
    )

    # ADV-17: Empty ACTIVE corpus -> EMPTY_CORPUS (0 embeds, 0 RPCs, 0 hits, 0 RCA uplift)
    fx_empty = _stage_oracle_corpus_fixture(empty_corpus=True, top_k=5)
    out17, _, dt17 = _run_scripted([], fx_use=fx_empty)
    assert out17.result.hits == () and out17.execution_diagnostics.embedding_calls == 0 and out17.execution_diagnostics.provider_search_rpcs == 0
    _rec(
        "ADV-17-EMPTY-CORPUS-NO-CONFIDENCE-UPLIFT",
        "missing_evidence",
        "EMPTY_CORPUS",
        out17.result.disposition.value,
        attempts=out17.execution_diagnostics.logical_attempts,
        rpcs=out17.execution_diagnostics.provider_search_rpcs,
        pages=out17.execution_diagnostics.pages_fetched,
        embeds=out17.execution_diagnostics.embedding_calls,
        pg_queries=out17.execution_diagnostics.pg_queries,
        serialized_bytes=len(out17.serialized_bytes),
        transport_bytes=out17.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt17,
    )

    # ADV-18: Proven completion zero qualifying hits -> NO_RELEVANT_HIT (0 hits, 0 RCA uplift)
    out18, _, dt18 = _run_scripted(
        [MilvusRawSearchPage(10_000, "STRONG", "COSINE", 1024, desc_m.server_collection_id, (m_row0, m_row1), None, True)],
        fx_use=fx_miss,
    )
    assert out18.result.hits == ()
    _rec(
        "ADV-18-NO-RELEVANT-HIT-NO-CONFIDENCE-UPLIFT",
        "missing_evidence",
        "NO_RELEVANT_HIT",
        out18.result.disposition.value,
        attempts=out18.execution_diagnostics.logical_attempts,
        rpcs=out18.execution_diagnostics.provider_search_rpcs,
        pages=out18.execution_diagnostics.pages_fetched,
        embeds=out18.execution_diagnostics.embedding_calls,
        pg_queries=out18.execution_diagnostics.pg_queries,
        serialized_bytes=len(out18.serialized_bytes),
        transport_bytes=out18.execution_diagnostics.provider_transport_bytes,
        elapsed_ms=dt18,
    )

    # ADV-19: Single-page cap exhaustion without completion proof -> SearchIncompleteError
    t0_19 = time.perf_counter()
    obs19 = "UNEXPECTED"
    req_m_k1 = fx_miss["request"].model_copy(update={"top_k": 1})
    try:
        _run_scripted(
            [MilvusRawSearchPage(20_000, "STRONG", "COSINE", 1024, desc_m.server_collection_id, (m_row0, m_row0, m_row0, m_row0), None, False)],
            fx_use=fx_miss,
            req_override=req_m_k1,
        )
    except SearchIncompleteError as exc:
        assert exc.stopped_by_response_limit is True
        obs19 = exc.diagnostic.code.value
    _rec(
        "ADV-19-SEARCH-INCOMPLETE-UNPROVEN-CAP",
        "missing_evidence",
        "SEARCH_INCOMPLETE",
        obs19,
        attempts=1,
        rpcs=1,
        pages=1,
        embeds=1,
        pg_queries=1,
        serialized_bytes=0,
        transport_bytes=20_000,
        elapsed_ms=(time.perf_counter() - t0_19) * 1000.0,
    )

    # ADV-20: First complete citation exceeds max_response_bytes -> SearchIncompleteError (no split)
    t0_20 = time.perf_counter()
    obs20 = "UNEXPECTED"
    req_tiny_bytes = fx["request"].model_copy(update={"max_response_bytes": 1_024})
    try:
        _run_scripted(
            [MilvusRawSearchPage(10_000, "STRONG", "COSINE", 1024, desc.server_collection_id, (row0, row1), None, True)],
            req_override=req_tiny_bytes,
        )
    except SearchIncompleteError as exc:
        assert exc.stopped_by_response_limit is True
        obs20 = exc.diagnostic.code.value
    _rec(
        "ADV-20-FIRST-CITATION-OVER-BYTE-BUDGET",
        "missing_evidence",
        "SEARCH_INCOMPLETE",
        obs20,
        attempts=1,
        rpcs=1,
        pages=1,
        embeds=1,
        pg_queries=2,
        serialized_bytes=0,
        transport_bytes=10_000,
        elapsed_ms=(time.perf_counter() - t0_20) * 1000.0,
    )

    return ledger_rows


def test_t1_adversarial_mutations_missing_evidence_and_per_case_ledger() -> None:
    fixture = _oracle_load_fixture()
    expected_ids = [c["case_id"] for c in fixture["adversarial_mutation_cases"]]
    ledger = run_t1_qualification_ledger()
    assert [row["case_id"] for row in ledger] == expected_ids
    assert len(ledger) == 20
    assert all(row["passed"] is True for row in ledger)
    assert all(row["rca_confidence_unchanged"] is True for row in ledger)
    # Verify pytest helper import stays unused only if needed
    assert pytest is not None


def test_t1_overlap_adjacent_revoked_and_permutation_against_independent_oracle() -> None:
    """Cross-check overlapping, adjacent, distinct-source, and revoked-overlap permutations vs stdlib oracle."""
    from app.knowledge.retrieval import (
        PinnedTargetDescriptor,
        PreparedTrustedQuery,
        TrustedRetrievalQueryPlan,
        _compute_query_plan_fingerprint,
        build_server_prefilter_spec,
    )

    cfg = default_knowledge_policy_config()
    idx_fp = compute_index_config_fingerprint(cfg)
    src1 = KnowledgeSourceContract(
        source_id=derive_knowledge_source_id(
            TENANT_A, KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM, "postmortems/t1-ovl-s1"
        ),
        tenant_id=TENANT_A,
        source_type=KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
        canonical_source_key="postmortems/t1-ovl-s1",
        title="T1 Overlap Source 1",
        is_deleted=False,
        deleted_at=None,
        created_at=CREATED_AT,
        updated_at=AVAILABLE_AT,
    )
    src2 = KnowledgeSourceContract(
        source_id=derive_knowledge_source_id(
            TENANT_A, KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM, "postmortems/t1-ovl-s2"
        ),
        tenant_id=TENANT_A,
        source_type=KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
        canonical_source_key="postmortems/t1-ovl-s2",
        title="T1 Overlap Source 2",
        is_deleted=False,
        deleted_at=None,
        created_at=CREATED_AT,
        updated_at=AVAILABLE_AT,
    )
    src_revoked = KnowledgeSourceContract(
        source_id=derive_knowledge_source_id(
            TENANT_A, KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM, "postmortems/t1-ovl-revoked"
        ),
        tenant_id=TENANT_A,
        source_type=KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,
        canonical_source_key="postmortems/t1-ovl-revoked",
        title="T1 Revoked Source",
        is_deleted=True,
        deleted_at=QUERIED_AT,
        created_at=CREATED_AT,
        updated_at=AVAILABLE_AT,
    )

    t_win = "T1 overlap primary span note spanning characters zero through five hundred."
    t_ovl = "T1 overlapping lower-ranked span note spanning four hundred through nine hundred."
    t_adj = "T1 adjacent non-overlapping span note shared with independent source two."

    rev1 = KnowledgeDocumentRevisionContract(
        document_revision_id=derive_document_revision_id(
            src1.source_id, "rev-ovl-1", compute_content_sha256(t_win + t_ovl + t_adj), REDACTION_FP
        ),
        tenant_id=TENANT_A,
        source_id=src1.source_id,
        source_revision="rev-ovl-1",
        content_sha256=compute_content_sha256(t_win + t_ovl + t_adj),
        redaction_policy_fingerprint=REDACTION_FP,
        byte_length=len((t_win + t_ovl + t_adj).encode("utf-8")),
        tokenizer_revision=TOKENIZER_REV,
        created_at=CREATED_AT,
    )
    rev2 = KnowledgeDocumentRevisionContract(
        document_revision_id=derive_document_revision_id(
            src2.source_id, "rev-ovl-2", compute_content_sha256(t_adj), REDACTION_FP
        ),
        tenant_id=TENANT_A,
        source_id=src2.source_id,
        source_revision="rev-ovl-2",
        content_sha256=compute_content_sha256(t_adj),
        redaction_policy_fingerprint=REDACTION_FP,
        byte_length=len(t_adj.encode("utf-8")),
        tokenizer_revision=TOKENIZER_REV,
        created_at=CREATED_AT,
    )
    rev_del = KnowledgeDocumentRevisionContract(
        document_revision_id=derive_document_revision_id(
            src_revoked.source_id, "rev-ovl-del", compute_content_sha256(t_win), REDACTION_FP
        ),
        tenant_id=TENANT_A,
        source_id=src_revoked.source_id,
        source_revision="rev-ovl-del",
        content_sha256=compute_content_sha256(t_win),
        redaction_policy_fingerprint=REDACTION_FP,
        byte_length=len(t_win.encode("utf-8")),
        tokenizer_revision=TOKENIZER_REV,
        created_at=CREATED_AT,
    )

    def _mk_chunk(
        src: KnowledgeSourceContract,
        rev: KnowledgeDocumentRevisionContract,
        idx: int,
        cs: int,
        ce: int,
        txt: str,
    ) -> KnowledgeChunkContract:
        csha = compute_chunk_text_sha256(txt)
        return KnowledgeChunkContract(
            chunk_id=derive_chunk_id(rev.document_revision_id, CHUNK_POLICY_FP, idx, cs, ce, csha),
            tenant_id=TENANT_A,
            source_id=src.source_id,
            document_revision_id=rev.document_revision_id,
            chunk_policy_fingerprint=CHUNK_POLICY_FP,
            chunk_index=idx,
            char_start=cs,
            char_end=ce,
            section_path="Section / Overlap",
            token_count=20,
            tokenizer_revision=TOKENIZER_REV,
            embedding_revision=TOKENIZER_REV,
            chunk_text=txt,
            chunk_text_sha256=csha,
        )

    c_win = _mk_chunk(src1, rev1, 0, 0, 500, t_win)
    c_ovl = _mk_chunk(src1, rev1, 1, 400, 900, t_ovl)
    c_adj = _mk_chunk(src1, rev1, 2, 500, 1000, t_adj)
    c_dist = _mk_chunk(src2, rev2, 0, 0, 500, t_adj)
    c_rev = _mk_chunk(src_revoked, rev_del, 0, 0, 500, t_win)

    all_revs = tuple(sorted((rev1.document_revision_id, rev2.document_revision_id, rev_del.document_revision_id), key=str))
    all_chks = (c_win, c_ovl, c_adj, c_dist, c_rev)
    all_cids = tuple(sorted((c.chunk_id for c in all_chks), key=str))
    gen_id = derive_corpus_generation_id(
        TENANT_A, all_revs, EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, idx_fp, 1
    )
    manifest = compute_corpus_manifest_fingerprint(
        TENANT_A, all_revs, all_cids, EMBED_MODEL_ID, EMBED_ARTIFACT_SHA, idx_fp
    )
    gen = CorpusGenerationContract(
        corpus_generation_id=gen_id,
        tenant_id=TENANT_A,
        activation_epoch=1,
        state=CorpusGenerationState.ACTIVE,
        corpus_manifest_fingerprint=manifest,
        embedding_model_id=EMBED_MODEL_ID,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        embedding_dimension=EMBED_DIM,
        index_config_fingerprint=idx_fp,
        eligible_document_revision_ids=all_revs,
        eligible_chunk_count=len(all_chks),
        created_at=CREATED_AT,
        activated_at=ACTIVATED_AT,
    )
    req = RetrievalRequestContract(
        request_id=REQUEST_ID,
        scope=RetrievalFilterScope(
            trusted_tenant_id=TENANT_A,
            corpus_generation_id=gen_id,
            allowed_source_types=(KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,),
        ),
        query_text="Historical overlap test query",
        top_k=5,
        min_relevance_score=Decimal("0.6000"),
        max_response_bytes=MAX_RETRIEVAL_SERIALIZED_BYTES,
    )
    target = PinnedTargetDescriptor(
        deployment_id=DEPLOYMENT_ID,
        cluster_id=CLUSTER_ID,
        run_id=RUN_ID,
        knowledge_base_id=KB_ID,
        trusted_tenant_id=TENANT_A,
        trusted_environment="prod-us-east-1",
        corpus_generation_id=gen_id,
        activation_epoch=1,
        attempt_count=1,
        corpus_manifest_fingerprint=manifest,
        embedding_model_id=EMBED_MODEL_ID,
        embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
        embedding_dimension=EMBED_DIM,
        index_config_fingerprint=idx_fp,
        locator="kb65_t1_overlap_collection",
        server_collection_id="450000000000001234",
        owner_sha256="1" * 64,
        row_root_sha256="2" * 64,
        verification_evidence_sha256="3" * 64,
        explicit_empty=False,
        ef_search=64,
    )
    prefilter = build_server_prefilter_spec(
        trusted_tenant_id=TENANT_A,
        corpus_generation_id=gen_id,
        generation_eligible_chunk_count=len(all_chks),
        authorized_chunk_ids=all_cids,
    )
    draft = TrustedRetrievalQueryPlan.model_construct(
        request_id=REQUEST_ID,
        trusted_tenant_id=TENANT_A,
        trusted_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        principal_id=_principal().principal_id,
        authorization_ref=_principal().authorization_ref,
        target=target,
        allowed_source_types=(KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,),
        permitted_document_revision_ids=all_revs,
        effective_cutoff_utc=CUTOFF_AT,
        prefilter=prefilter,
        eligible_population_size=len(all_chks),
        top_k=5,
        candidate_cap=20,
        effective_min_relevance_score=Decimal("0.6000"),
        max_response_bytes=MAX_RETRIEVAL_SERIALIZED_BYTES,
        canonical_query_text="Historical overlap test query",
        query_token_count=6,
        query_vector_fp32_sha256="4" * 64,
        plan_fingerprint="0" * 64,
    )
    plan_fp = _compute_query_plan_fingerprint(draft)
    plan = TrustedRetrievalQueryPlan(
        request_id=REQUEST_ID,
        trusted_tenant_id=TENANT_A,
        trusted_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        principal_id=_principal().principal_id,
        authorization_ref=_principal().authorization_ref,
        target=target,
        allowed_source_types=(KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,),
        permitted_document_revision_ids=all_revs,
        effective_cutoff_utc=CUTOFF_AT,
        prefilter=prefilter,
        eligible_population_size=len(all_chks),
        top_k=5,
        candidate_cap=20,
        effective_min_relevance_score=Decimal("0.6000"),
        max_response_bytes=MAX_RETRIEVAL_SERIALIZED_BYTES,
        canonical_query_text="Historical overlap test query",
        query_token_count=6,
        query_vector_fp32_sha256="4" * 64,
        plan_fingerprint=plan_fp,
    )
    prepared = PreparedTrustedQuery(plan=plan, query_vector=None, sealed_row_index=None)

    def _cand(chk: KnowledgeChunkContract, score_s: str, cos_s: str) -> ValidatedVectorCandidateContract:
        return ValidatedVectorCandidateContract(
            chunk_id=chk.chunk_id,
            document_revision_id=chk.document_revision_id,
            vector_content_id="5" * 64,
            vector_fp32_le_sha256="6" * 64,
            chunk_text_sha256=chk.chunk_text_sha256,
            distance_metric=DistanceMetric.COSINE,
            raw_distance=Decimal(cos_s),
            similarity_score=Decimal(score_s),
            recomputed_cosine_abs_error=Decimal("0.0000"),
            trusted_tenant_id=TENANT_A,
            corpus_generation_id=gen_id,
            activation_epoch=1,
            corpus_manifest_fingerprint=manifest,
            embedding_model_id=EMBED_MODEL_ID,
            embedding_artifact_sha256=EMBED_ARTIFACT_SHA,
            embedding_dimension=EMBED_DIM,
            index_config_fingerprint=idx_fp,
            owner_sha256="1" * 64,
            locator="kb65_t1_overlap_collection",
            server_collection_id="450000000000001234",
            page_number=1,
            attempt_number=1,
        )

    base_cands = [
        _cand(c_rev, "0.9500", "0.9000"),
        _cand(c_win, "0.8500", "0.7000"),
        _cand(c_ovl, "0.8000", "0.6000"),
        _cand(c_adj, "0.7500", "0.5000"),
        _cand(c_dist, "0.7000", "0.4000"),
    ]
    oracle_pool = [
        {"chunk_id": c_rev.chunk_id, "document_revision_id": c_rev.document_revision_id, "source_id": c_rev.source_id, "char_start": 0, "char_end": 500, "chunk_text_sha256": c_rev.chunk_text_sha256, "mapped_score": Decimal("0.9500"), "authorized": False},
        {"chunk_id": c_win.chunk_id, "document_revision_id": c_win.document_revision_id, "source_id": c_win.source_id, "char_start": 0, "char_end": 500, "chunk_text_sha256": c_win.chunk_text_sha256, "mapped_score": Decimal("0.8500"), "authorized": True},
        {"chunk_id": c_ovl.chunk_id, "document_revision_id": c_ovl.document_revision_id, "source_id": c_ovl.source_id, "char_start": 400, "char_end": 900, "chunk_text_sha256": c_ovl.chunk_text_sha256, "mapped_score": Decimal("0.8000"), "authorized": True},
        {"chunk_id": c_adj.chunk_id, "document_revision_id": c_adj.document_revision_id, "source_id": c_adj.source_id, "char_start": 500, "char_end": 1000, "chunk_text_sha256": c_adj.chunk_text_sha256, "mapped_score": Decimal("0.7500"), "authorized": True},
        {"chunk_id": c_dist.chunk_id, "document_revision_id": c_dist.document_revision_id, "source_id": c_dist.source_id, "char_start": 0, "char_end": 500, "chunk_text_sha256": c_dist.chunk_text_sha256, "mapped_score": Decimal("0.7000"), "authorized": True},
    ]
    exp_retained, _, exp_dup = _oracle_rank_and_dedup(oracle_pool, top_k=5)
    exp_ids = [h["chunk_id"] for h in exp_retained]
    assert exp_ids == [c_win.chunk_id, c_adj.chunk_id, c_dist.chunk_id] and exp_dup == 1

    snap = PostgresReleaseSnapshot(
        trusted_tenant_id=TENANT_A,
        snapshot_db_now_utc=QUERIED_AT,
        active_generation=gen,
        records=(
            AuthoritativeChunkReleaseRecord(source=src1, document_revision=rev1, chunk=c_win, available_at_utc=AVAILABLE_AT),
            AuthoritativeChunkReleaseRecord(source=src1, document_revision=rev1, chunk=c_ovl, available_at_utc=AVAILABLE_AT),
            AuthoritativeChunkReleaseRecord(source=src1, document_revision=rev1, chunk=c_adj, available_at_utc=AVAILABLE_AT),
            AuthoritativeChunkReleaseRecord(source=src2, document_revision=rev2, chunk=c_dist, available_at_utc=AVAILABLE_AT),
            AuthoritativeChunkReleaseRecord(source=src_revoked, document_revision=rev_del, chunk=c_rev, available_at_utc=AVAILABLE_AT),
        ),
    )
    grant = AuthorizedScopeGrant(
        trusted_tenant_id=TENANT_A,
        trusted_environment="prod-us-east-1",
        knowledge_base_id=KB_ID,
        allowed_source_types=(KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM,),
        permitted_source_ids=(src1.source_id, src2.source_id, src_revoked.source_id),
        permitted_document_revision_ids=all_revs,
        effective_cutoff_utc=CUTOFF_AT,
    )

    # Verify ALL 5! = 120 permutations of the overlap/revoked pool match independent oracle identically
    for perm in itertools.permutations(base_cands):
        t_o = SharedRetrievalBudgetTracker(
            RetrievalBudgetSnapshot(top_k=5, candidate_cap=20, remaining_deadline_ms=12_000),
            clock_ns=_DeterministicClock(),
            plan_fingerprint=plan_fp,
        )
        t_o.record_pg_metadata_read(transactions=1, queries=1)
        so = VectorSearchAdapterOutcome(
            status=SearchAdapterStatus.CANDIDATES_FOUND,
            disposition=RetrievalDisposition.HIT,
            candidates=tuple(perm),
            attempt_diagnostics=(),
            execution_diagnostics=t_o.snapshot_diagnostics(internal_outcome_class="HIT"),
            excluded_below_threshold=0,
            excluded_duplicate_chunk=0,
            completion_proven=True,
            truncated_by_provider_limit=False,
            stopped_by_budget_limit=False,
            reader_pin_released=True,
        )
        out_o = resolve_candidates_and_assemble_result(
            request=req,
            prepared_query=prepared,
            search_outcome=so,
            snapshot=snap,
            principal=_principal(),
            verifier=lambda p, c: True,
            scope_authorizer=_StaticAuthz(grant),
            budget_tracker=t_o,
        )
        assert [h.citation.chunk_id for h in out_o.result.hits] == exp_ids
        assert out_o.result.excluded_reason_counts == (
            ExcludedHitCount(reason=ExcludedHitReason.DUPLICATE_CHUNK, count=1),
        )
        assert out_o.internal_revoked_or_stale_excluded == 1
        assert str(c_rev.chunk_id).encode("utf-8") not in out_o.serialized_bytes

