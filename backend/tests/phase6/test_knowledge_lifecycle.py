"""Task 6.5-S1 tests for PostgreSQL activation, recovery, revocation, diagnostics, and bounded reconciliation.

Validates Task 6.5-S1 required outputs, exit gates, and Task 6.5-D1 controls
(KB65-08-01..11, KB65-09-01..07) under approved Option A execution mode:
1. Single short atomic PostgreSQL activation after trusted Milvus verification
   with claim, state_revision, lease, high-water epoch, and 60 s freshness checks.
2. Immutable job intent replay vs conflict, replacement supersession, reindex,
   and post-commit lost-ACK restart recognition without double activation.
3. Immediate soft-delete eligibility revocation via PostgreSQL reauthorization
   before external cleanup; runbook validity/review-age freshness barriers.
4. Pre-proof crash, post-proof crash, stale-owner/old-epoch races, bounded
   recovery (max 16) & 3-attempt exhaustion, and fail-closed ACTIVE target loss.
5. Bounded orphan reconciliation (max 16 manifests, 48 lookups, 60 s): drops ONLY
   verified own terminal/older-attempt unpinned targets with signed tombstones;
   blocks ACTIVE, in-flight expired-lease attempts, reader pins, foreign/unowned
   targets, reused server IDs, lost DB, and tampered ledgers; preserves immutable
   primary failure cause alongside separate cleanup failure and UNKNOWN_INTERRUPTION.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
from typing import Any
from uuid import UUID, uuid4, uuid5

import pytest

from app.knowledge.config import (
    PINNED_BGE_M3_DIMENSION,
    PINNED_BGE_M3_MODEL_ID,
    PINNED_BGE_M3_REVISION,
    compute_chunk_policy_fingerprint,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    default_knowledge_policy_config,
)
from app.knowledge.contracts import (
    CorpusGenerationContract,
    CorpusGenerationState,
    KnowledgeSourceType,
)
from app.knowledge.embeddings import canonicalize_dense_vector_fp32
from app.knowledge.identity import (
    compute_corpus_manifest_fingerprint,
    derive_corpus_generation_id,
)
from app.knowledge.ingestion import (
    MILVUS_PHYSICAL_SCHEMA_DIGEST,
    S1_MAX_ORPHAN_MANIFESTS_PER_PASS,
    S1_MAX_RECOVERY_BATCH,
    AuthenticatedOwnershipLedger,
    BoundedOrphanReconciler,
    DurableDiagnosticJournal,
    InMemoryIsolatedMilvusStore,
    InMemoryLifecyclePersistenceStore,
    LifecycleCoordinatorError,
    LifecycleDiagnosticRecord,
    MilvusDeploymentBinding,
    MilvusGenerationTargetTuple,
    MilvusGenerationVerificationIssuer,
    MilvusStagingError,
    MilvusStagingRejectionCode,
    OrphanCleanupCandidate,
    OrphanCleanupDisposition,
    S1FailureClassification,
    SourceLifecycleMetadata,
    StagedVectorRowInput,
    Task64ServiceLifecycleCoordinator,
    TrustedLifecycleCoordinator,
    compute_milvus_owner_sha256,
    compute_vector_content_id,
    derive_milvus_target_locator,
)
from app.knowledge.repository import (
    PersistDisposition,
    PersistedCorpusGenerationMetadata,
)
from app.knowledge.service import (
    ActivateGenerationInput,
    GenerationActivationOutcome,
    GenerationStageOutcome,
    GenerationTransitionOp,
    GenerationTransitionOutcome,
    GenerationVerificationPort,
    GenerationVerificationProof,
    GenerationVerificationRequest,
    RecoverGenerationsInput,
    StageGenerationInput,
    validate_verification_receipt,
)

HMAC_KEY = b"aegisops-phase6-s1-lifecycle-hmac-key-32bytes!!"
DEPLOYMENT_ID = UUID("00000000-0000-4000-8000-000000000001")
CLUSTER_ID = UUID("00000000-0000-4000-8000-000000000002")
TENANT_A = UUID("00000000-0000-4000-8000-000000000011")
TENANT_B = UUID("00000000-0000-4000-8000-000000000022")
RUN_ID = UUID("00000000-0000-4000-8000-000000000099")
ARTIFACT_SHA = "b" * 64
BASE_TIME = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
CUTOFF_TIME = datetime(2026, 12, 25, 11, 0, 0, tzinfo=timezone.utc)


def _binding() -> MilvusDeploymentBinding:
    return MilvusDeploymentBinding(
        deployment_id=DEPLOYMENT_ID,
        cluster_id=CLUSTER_ID,
        run_id=RUN_ID,
        registry_key_id="kb65-s1-key-01",
    )


def _setup_corpus(
    pg: InMemoryLifecyclePersistenceStore,
    *,
    tenant_id: UUID = TENANT_A,
    tag: str = "v1",
    count: int = 3,
    source_type: KnowledgeSourceType = KnowledgeSourceType.SANITIZED_OPERATIONAL_NOTE,
    valid_until_utc: datetime | None = None,
    reviewed_at_utc: datetime | None = None,
) -> tuple[
    tuple[UUID, ...],
    tuple[UUID, ...],
    tuple[UUID, ...],
    tuple[StagedVectorRowInput, ...],
]:
    """Register clean sources/revisions/chunks in PG and build matching canonical vector rows."""
    cfg = default_knowledge_policy_config()
    idx_fp = compute_index_config_fingerprint(cfg)
    ns = UUID("12345678-1234-5678-8234-567812345678")
    rev_ids: list[UUID] = []
    pairs: list[tuple[UUID, StagedVectorRowInput]] = []
    rev_time = (
        BASE_TIME - timedelta(days=10) if reviewed_at_utc is None else reviewed_at_utc
    )
    v_from = (
        BASE_TIME - timedelta(days=5)
        if source_type == KnowledgeSourceType.REVIEWED_RUNBOOK
        else None
    )
    v_until = (
        (BASE_TIME + timedelta(days=30) if valid_until_utc is None else valid_until_utc)
        if source_type == KnowledgeSourceType.REVIEWED_RUNBOOK
        else None
    )

    for i in range(count):
        sid = uuid5(ns, f"{tenant_id}-src-{tag}-{i}")
        rid = uuid5(ns, f"{tenant_id}-rev-{tag}-{i}")
        cid = uuid5(ns, f"{tenant_id}-chk-{tag}-{i}")
        c_sha = hashlib.sha256(f"chunk-text-{tag}-{i}".encode("utf-8")).hexdigest()
        pg.register_source_revision(
            SourceLifecycleMetadata(
                tenant_id=tenant_id,
                source_id=sid,
                document_revision_id=rid,
                source_type=source_type,
                is_deleted=False,
                reviewed_at_utc=rev_time,
                available_at_utc=CUTOFF_TIME - timedelta(hours=1),
                valid_from_utc=v_from,
                valid_until_utc=v_until,
                canonical_content_sha256=c_sha,
            )
        )
        pg.register_chunk_membership(
            tenant_id=tenant_id, document_revision_id=rid, chunk_id=cid
        )
        raw_v = [0.0] * PINNED_BGE_M3_DIMENSION
        raw_v[i % PINNED_BGE_M3_DIMENSION] = 1.0
        raw_v[(i + 11) % PINNED_BGE_M3_DIMENSION] = 0.5
        canon = canonicalize_dense_vector_fp32(raw_v, policy=cfg)
        vcid = compute_vector_content_id(
            tenant_id=tenant_id,
            chunk_id=cid,
            chunk_text_sha256=c_sha,
            embedding_artifact_sha256=ARTIFACT_SHA,
            index_config_fingerprint=idx_fp,
        )
        rev_ids.append(rid)
        pairs.append(
            (
                sid,
                StagedVectorRowInput(
                    tenant_id=tenant_id,
                    chunk_id=cid,
                    document_revision_id=rid,
                    chunk_text_sha256=c_sha,
                    vector_content_id=vcid,
                    vector_values=canon.values,
                    vector_fp32_le_bytes=canon.fp32_le_bytes,
                    vector_sha256=canon.vector_sha256,
                ),
            )
        )

    rev_ids.sort(key=str)
    pairs.sort(key=lambda item: str(item[1].chunk_id))
    source_ids = [sid for sid, _ in pairs]
    rows = [row for _, row in pairs]
    return (
        tuple(source_ids),
        tuple(rev_ids),
        tuple(r.chunk_id for r in rows),
        tuple(rows),
    )


def _make_stack() -> (
    tuple[
        MilvusDeploymentBinding,
        InMemoryLifecyclePersistenceStore,
        InMemoryIsolatedMilvusStore,
        AuthenticatedOwnershipLedger,
        DurableDiagnosticJournal,
        TrustedLifecycleCoordinator,
        BoundedOrphanReconciler,
    ]
):
    binding = _binding()
    pg = InMemoryLifecyclePersistenceStore(initial_clock_utc=BASE_TIME)
    store = InMemoryIsolatedMilvusStore()
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_KEY)
    journal = DurableDiagnosticJournal()
    coord = TrustedLifecycleCoordinator(
        binding=binding,
        persistence=pg,
        vector_store=store,
        ownership_ledger=ledger,
        diagnostic_journal=journal,
    )
    reconciler = BoundedOrphanReconciler(
        binding=binding,
        persistence=pg,
        vector_store=store,
        ownership_ledger=ledger,
        diagnostic_journal=journal,
    )
    return binding, pg, store, ledger, journal, coord, reconciler


# ============================================================================
# 1. ATOMIC ACTIVATION, JOB REPLAY, CONFLICT, REPLACEMENT & REINDEX
# ============================================================================


def test_s1_kb65_08_01_02_03_job_replay_conflict_replacement_and_reindex() -> None:
    """KB65-08-01..03: Single atomic activation, safe job replay, conflict rejection, replacement supersession."""
    _b, pg, store, _l, _j, coord, _r = _make_stack()
    _s1, rev1, cid1, rows1 = _setup_corpus(pg, tag="v1", count=3)
    job1 = UUID("10000000-0000-4000-8000-000000000001")

    out1 = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job1,
        claimed_by="worker-1",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev1,
        eligible_chunk_ids=cid1,
        staged_rows=rows1,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    assert out1.disposition == "ACTIVATED"
    assert out1.generation.state == CorpusGenerationState.ACTIVE
    assert out1.generation.activation_epoch == 1
    assert out1.superseded_generation_id is None
    assert pg.activation_tx_count == 1
    assert out1.verification_result is not None
    assert out1.verification_result.index_manifest.locator is not None
    assert (
        store.describe_collection(
            out1.verification_result.index_manifest.locator
        ).reader_visible
        is True
    )

    # Exact duplicate job replays safely without new epoch or second activation
    replay1 = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job1,
        claimed_by="worker-2",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev1,
        eligible_chunk_ids=cid1,
        staged_rows=rows1,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    assert replay1.disposition == "REPLAYED_COMMITTED_ACTIVE"
    assert (
        replay1.generation.corpus_generation_id == out1.generation.corpus_generation_id
    )
    assert pg.activation_tx_count == 1

    # Same tenant + job UUID with mutated cutoff -> JOB_INTENT_CONFLICT!
    with pytest.raises(LifecycleCoordinatorError) as exc_conf:
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job1,
            claimed_by="worker-2",
            eligibility_cutoff_utc=CUTOFF_TIME + timedelta(minutes=1),
            eligible_document_revision_ids=rev1,
            eligible_chunk_ids=cid1,
            staged_rows=rows1,
            embedding_artifact_sha256=ARTIFACT_SHA,
        )
    assert (
        exc_conf.value.record.classification == S1FailureClassification.MANIFEST_INVALID
    )
    assert exc_conf.value.record.detail_code == "JOB_INTENT_CONFLICT"

    # Distinct job2 replaces ACTIVE atomically -> job1 becomes SUPERSEDED
    _s2, rev2, cid2, rows2 = _setup_corpus(pg, tag="v2", count=2)
    job2 = UUID("10000000-0000-4000-8000-000000000002")
    out2 = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job2,
        claimed_by="worker-1",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev2,
        eligible_chunk_ids=cid2,
        staged_rows=rows2,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    assert out2.disposition == "ACTIVATED"
    assert out2.generation.activation_epoch == 2
    assert out2.superseded_generation_id == out1.generation.corpus_generation_id
    gen1_after = pg.get_generation(
        tenant_id=TENANT_A, corpus_generation_id=out1.generation.corpus_generation_id
    )
    assert (
        gen1_after is not None and gen1_after.state == CorpusGenerationState.SUPERSEDED
    )

    # Replaying job1 after supersession returns historical terminal, never reactivates
    replay_sup = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job1,
        claimed_by="worker-1",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev1,
        eligible_chunk_ids=cid1,
        staged_rows=rows1,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    assert replay_sup.disposition == "REPLAYED_HISTORICAL_TERMINAL"
    active_now = pg.get_active_generation(tenant_id=TENANT_A)
    assert (
        active_now is not None
        and active_now.corpus_generation_id == out2.generation.corpus_generation_id
    )


# ============================================================================
# 2. SOFT-DELETE REVOCATION & RUNBOOK FRESHNESS BARRIERS (KB65-08-04..05)
# ============================================================================


def test_s1_kb65_08_04_soft_delete_revokes_immediately_before_external_cleanup() -> (
    None
):
    """KB65-08-04: Soft deletion revokes citation eligibility immediately in PG and blocks pending activation."""
    _b, pg, store, _l, _j, coord, _r = _make_stack()
    src_ids, rev_ids, chunk_ids, rows = _setup_corpus(pg, tag="tomb", count=2)
    job1 = UUID("20000000-0000-4000-8000-000000000001")

    out1 = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job1,
        claimed_by="worker-1",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev_ids,
        eligible_chunk_ids=chunk_ids,
        staged_rows=rows,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    assert out1.verification_result is not None
    loc = out1.verification_result.index_manifest.locator
    assert loc is not None

    # Before delete: read authorization succeeds
    cap = coord.authorize_and_resolve_active_read(
        tenant_id=TENANT_A, chunk_id=chunk_ids[0]
    )
    assert cap.locator == loc

    # Soft delete source[0] -> idempotent one-way tombstone
    assert pg.soft_delete_source(tenant_id=TENANT_A, source_id=src_ids[0]) is True
    assert pg.soft_delete_source(tenant_id=TENANT_A, source_id=src_ids[0]) is False

    # External Milvus collection STILL exists, yet citation eligibility is revoked IMMEDIATELY!
    assert store.has_collection(loc)
    with pytest.raises(LifecycleCoordinatorError) as exc_rev:
        coord.authorize_and_resolve_active_read(
            tenant_id=TENANT_A, chunk_id=chunk_ids[0]
        )
    assert exc_rev.value.record.classification == S1FailureClassification.SOURCE_REVOKED
    # Non-deleted sibling source remains eligible for active read authorization
    cap_sibling = coord.authorize_and_resolve_active_read(
        tenant_id=TENANT_A, chunk_id=chunk_ids[1]
    )
    assert cap_sibling.locator == loc

    # Pending generation referencing a soft-deleted source after proof cannot activate
    src2, rev2, cid2, rows2 = _setup_corpus(pg, tag="tomb2", count=2)
    job2 = UUID("20000000-0000-4000-8000-000000000002")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_AFTER_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job2,
            claimed_by="worker-1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev2,
            eligible_chunk_ids=cid2,
            staged_rows=rows2,
            embedding_artifact_sha256=ARTIFACT_SHA,
            crash_hook_phase="AFTER_PG_PROOF_BEFORE_ACTIVATE",
        )
    pg.soft_delete_source(tenant_id=TENANT_A, source_id=src2[0])
    gen2 = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job2)
    assert gen2 is not None and gen2.state == CorpusGenerationState.VERIFYING
    with pytest.raises(LifecycleCoordinatorError) as exc_block:
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job2,
            claimed_by="worker-1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev2,
            eligible_chunk_ids=cid2,
            staged_rows=rows2,
            embedding_artifact_sha256=ARTIFACT_SHA,
            expected_claim_token=gen2.claim_token,
        )
    assert (
        exc_block.value.record.classification == S1FailureClassification.SOURCE_REVOKED
    )
    # Prior ACTIVE generation remains untouched!
    active_now = pg.get_active_generation(tenant_id=TENANT_A)
    assert (
        active_now is not None
        and active_now.corpus_generation_id == out1.generation.corpus_generation_id
    )


def test_s1_kb65_08_05_runbook_freshness_60s_buffer_blocks_activation_and_use() -> None:
    """KB65-08-05: Runbook within 60 s of valid_until blocked at activation; lapsed runbook denied at read."""
    _b, pg, _s, _l, _j, coord, _r = _make_stack()
    # Runbook valid_until is only 45 s from BASE_TIME (< 60 s buffer!)
    _src, rev, cid, rows = _setup_corpus(
        pg,
        tag="rb-expiring",
        count=1,
        source_type=KnowledgeSourceType.REVIEWED_RUNBOOK,
        valid_until_utc=BASE_TIME + timedelta(seconds=45),
    )
    job_exp = UUID("30000000-0000-4000-8000-000000000001")
    with pytest.raises(LifecycleCoordinatorError) as exc_buf:
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_exp,
            claimed_by="worker-1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256=ARTIFACT_SHA,
        )
    assert (
        exc_buf.value.record.classification == S1FailureClassification.FRESHNESS_EXPIRED
    )
    assert pg.get_active_generation(tenant_id=TENANT_A) is None

    # Runbook with 120 s headroom activates, then fails read authorization once clock passes valid_until
    _src2, rev2, cid2, rows2 = _setup_corpus(
        pg,
        tag="rb-ok",
        count=1,
        source_type=KnowledgeSourceType.REVIEWED_RUNBOOK,
        valid_until_utc=BASE_TIME + timedelta(seconds=120),
    )
    job_ok = UUID("30000000-0000-4000-8000-000000000002")
    out = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job_ok,
        claimed_by="worker-1",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev2,
        eligible_chunk_ids=cid2,
        staged_rows=rows2,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    assert out.disposition == "ACTIVATED"
    pg.advance_clock(timedelta(seconds=125))
    with pytest.raises(LifecycleCoordinatorError) as exc_read_exp:
        coord.authorize_and_resolve_active_read(tenant_id=TENANT_A, chunk_id=cid2[0])
    assert (
        exc_read_exp.value.record.classification
        == S1FailureClassification.FRESHNESS_EXPIRED
    )


# ============================================================================
# 3. CRASH RECOVERY (PRE-PROOF, POST-PROOF, LOST ACK), RACES & ACTIVE LOSS
# ============================================================================


def test_s1_kb65_08_06_07_08_crashes_recovery_and_lost_ack_after_commit() -> None:
    """KB65-08-06..08: Pre-proof crash, post-proof crash, and lost-ACK after PG commit handled cleanly."""
    binding, pg, store, _l, _j, coord, _r = _make_stack()
    _src, rev, cid, rows = _setup_corpus(pg, tag="crash1", count=2)
    job1 = UUID("40000000-0000-4000-8000-000000000001")

    # 1. Crash BEFORE PG proof commit -> remains STAGING, invisible to readers
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_BEFORE_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job1,
            claimed_by="worker-1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256=ARTIFACT_SHA,
            crash_hook_phase="BEFORE_PG_PROOF",
        )
    assert pg.get_active_generation(tenant_id=TENANT_A) is None
    g1_a1 = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job1)
    assert g1_a1 is not None and g1_a1.state == CorpusGenerationState.STAGING
    assert g1_a1.attempt_count == 1
    loc_a1 = derive_milvus_target_locator(
        MilvusGenerationTargetTuple(
            deployment_id=binding.deployment_id,
            cluster_id=binding.cluster_id,
            tenant_id=TENANT_A,
            corpus_generation_id=g1_a1.corpus_generation_id,
            activation_epoch=g1_a1.activation_epoch,
            attempt_count=1,
        )
    )
    assert (
        store.has_collection(loc_a1)
        and store.describe_collection(loc_a1).reader_visible is False
    )

    # Expire lease and reclaim -> fresh attempt_count=2, fresh claim_token, new physical target!
    pg.advance_clock(timedelta(seconds=301))
    rec = pg.recover_expired_generations(
        tenant_id=TENANT_A, claimed_by="worker-2", lease_seconds=300, max_batch=1
    )
    assert len(rec) == 1 and rec[0].action == "RECLAIMED"
    assert rec[0].generation.attempt_count == 2
    assert rec[0].generation.claim_token != g1_a1.claim_token

    # Resume on attempt 2 with crash AFTER PG commit (lost ACK!)
    with pytest.raises(RuntimeError, match="SIMULATED_LOST_ACK_AFTER_COMMIT"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job1,
            claimed_by="worker-2",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256=ARTIFACT_SHA,
            expected_claim_token=rec[0].generation.claim_token,
            crash_hook_phase="AFTER_PG_ACTIVATE_LOST_ACK",
        )
    assert pg.activation_tx_count == 1

    # Restart after lost ACK recognizes committed ACTIVE immediately without re-activating!
    restarted = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job1,
        claimed_by="worker-3",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev,
        eligible_chunk_ids=cid,
        staged_rows=rows,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    assert restarted.disposition == "REPLAYED_COMMITTED_ACTIVE"
    assert restarted.generation.state == CorpusGenerationState.ACTIVE
    assert restarted.generation.attempt_count == 2
    assert pg.activation_tx_count == 1

    # 2. Post-proof crash in VERIFYING -> expired reclaim clears proof & mandates fresh attempt!
    _src2, rev2, cid2, rows2 = _setup_corpus(pg, tag="crash2", count=2)
    job2 = UUID("40000000-0000-4000-8000-000000000002")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_AFTER_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job2,
            claimed_by="worker-1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev2,
            eligible_chunk_ids=cid2,
            staged_rows=rows2,
            embedding_artifact_sha256=ARTIFACT_SHA,
            crash_hook_phase="AFTER_PG_PROOF_BEFORE_ACTIVATE",
        )
    g2 = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job2)
    assert (
        g2 is not None
        and g2.state == CorpusGenerationState.VERIFYING
        and g2.verified_at is not None
    )

    pg.advance_clock(timedelta(seconds=301))
    rec2 = pg.recover_expired_generations(
        tenant_id=TENANT_A, claimed_by="worker-2", lease_seconds=300, max_batch=1
    )
    assert len(rec2) == 1 and rec2[0].action == "RECLAIMED"
    assert rec2[0].generation.state == CorpusGenerationState.VERIFYING
    assert rec2[0].generation.attempt_count == 2
    assert rec2[0].generation.verified_at is None  # Proof cleared!


def test_s1_kb65_08_09_10_11_races_exhaustion_high_water_and_active_loss() -> None:
    """KB65-08-09..11: Stale epoch/token races fail closed; 3 attempts exhaust; ACTIVE target loss has no fallback."""
    binding, pg, store, _l, _j, coord, _r = _make_stack()
    _src1, rev1, cid1, rows1 = _setup_corpus(pg, tag="r1", count=2)
    _src2, rev2, cid2, rows2 = _setup_corpus(pg, tag="r2", count=2)

    # Stage job1 (epoch 1) and stop after proof; stage & activate job2 (epoch 2)
    job1 = UUID("50000000-0000-4000-8000-000000000001")
    job2 = UUID("50000000-0000-4000-8000-000000000002")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_AFTER_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job1,
            claimed_by="worker-1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev1,
            eligible_chunk_ids=cid1,
            staged_rows=rows1,
            embedding_artifact_sha256=ARTIFACT_SHA,
            crash_hook_phase="AFTER_PG_PROOF_BEFORE_ACTIVATE",
        )
    out2 = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job2,
        claimed_by="worker-2",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev2,
        eligible_chunk_ids=cid2,
        staged_rows=rows2,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    assert out2.generation.activation_epoch == 2

    # Retire epoch 2 -> high-water stays 2! Older epoch 1 STILL cannot activate!
    pg.retire_generation(
        tenant_id=TENANT_A,
        corpus_generation_id=out2.generation.corpus_generation_id,
        expected_state_revision=out2.generation.state_revision,
    )
    g1 = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job1)
    assert g1 is not None and g1.claim_token is not None
    with pytest.raises(LifecycleCoordinatorError) as exc_stale_ep:
        pg.activate_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=g1.corpus_generation_id,
            expected_claim_token=g1.claim_token,
            expected_state_revision=g1.state_revision,
        )
    assert (
        exc_stale_ep.value.record.classification
        == S1FailureClassification.STALE_GENERATION
    )

    # Recovery batch cap > 16 rejected; 3 expired attempts exhaust to FAILED (ATTEMPT_EXHAUSTED)
    with pytest.raises(LifecycleCoordinatorError):
        pg.recover_expired_generations(
            tenant_id=TENANT_A,
            claimed_by="sup",
            lease_seconds=300,
            max_batch=S1_MAX_RECOVERY_BATCH + 1,
        )
    # Expire attempt 1 -> 2, attempt 2 -> 3, attempt 3 -> EXHAUSTED
    for expected_action, expected_att in (
        ("RECLAIMED", 2),
        ("RECLAIMED", 3),
        ("EXHAUSTED", 3),
    ):
        pg.advance_clock(timedelta(seconds=301))
        entries = pg.recover_expired_generations(
            tenant_id=TENANT_A, claimed_by="sup", lease_seconds=300, max_batch=16
        )
        assert len(entries) == 1
        assert entries[0].action == expected_action
        assert entries[0].generation.attempt_count == expected_att
    g1_final = pg.get_generation(
        tenant_id=TENANT_A, corpus_generation_id=g1.corpus_generation_id
    )
    assert g1_final is not None and g1_final.state == CorpusGenerationState.FAILED
    assert g1_final.failure_code == S1FailureClassification.ATTEMPT_EXHAUSTED.value

    # KB65-08-11: Loss of ACTIVE physical collection fails closed (zero fallback!)
    _src3, rev3, cid3, rows3 = _setup_corpus(pg, tag="r3", count=2)
    job3 = UUID("50000000-0000-4000-8000-000000000003")
    out3 = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job3,
        claimed_by="worker-3",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev3,
        eligible_chunk_ids=cid3,
        staged_rows=rows3,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    assert out3.verification_result is not None
    loc3 = out3.verification_result.index_manifest.locator
    sid3 = out3.verification_result.index_manifest.server_collection_id
    assert loc3 is not None and sid3 is not None
    # Simulate external physical loss of ACTIVE collection
    store.drop_collection_exact(locator=loc3, server_collection_id=sid3)
    with pytest.raises(MilvusStagingError) as exc_loss:
        coord.authorize_and_resolve_active_read(tenant_id=TENANT_A, chunk_id=cid3[0])
    assert (
        exc_loss.value.record.rejection_code
        == MilvusStagingRejectionCode.LOCATOR_OR_TARGET_MISMATCH
    )
    assert binding.deployment_id == DEPLOYMENT_ID


# ============================================================================
# 4. BOUNDED ORPHAN RECONCILIATION & DIAGNOSTIC IMMUTABILITY (KB65-09-01..07)
# ============================================================================


def test_s1_kb65_09_01_02_03_06_safe_orphan_cleanup_protects_active_inflight_foreign_and_pinned() -> (
    None
):
    """KB65-09-01..03/06: Safe exact drop + tombstone; blocks ACTIVE, in-flight expired, pinned, foreign, lost DB."""
    binding, pg, store, ledger, _j, coord, reconciler = _make_stack()

    # Create unrelated foreign sentinel collection (must NEVER be touched!)
    sentinel_loc = "kb65_" + ("f" * 64)
    sentinel_sid, _ = store.create_isolated_collection(
        locator=sentinel_loc,
        owner_sha256="e" * 64,
        schema_digest=MILVUS_PHYSICAL_SCHEMA_DIGEST,
        attempt_count=1,
    )

    # Promote epoch 1 then supersede with epoch 2 (epoch 1 becomes SUPERSEDED -> eligible for cleanup; epoch 2 ACTIVE -> protected)
    _s1, rev1, cid1, rows1 = _setup_corpus(pg, tag="c1", count=2)
    _s2, rev2, cid2, rows2 = _setup_corpus(pg, tag="c2", count=2)
    out1 = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=UUID("60000000-0000-4000-8000-000000000001"),
        claimed_by="w1",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev1,
        eligible_chunk_ids=cid1,
        staged_rows=rows1,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    out2 = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=UUID("60000000-0000-4000-8000-000000000002"),
        claimed_by="w1",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev2,
        eligible_chunk_ids=cid2,
        staged_rows=rows2,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    assert out1.verification_result is not None and out2.verification_result is not None
    m1 = out1.verification_result.index_manifest
    m2 = out2.verification_result.index_manifest
    assert (
        m1.locator
        and m1.server_collection_id
        and m2.locator
        and m2.server_collection_id
    )

    # Create an expired-lease in-flight STAGING generation (attempt 1 NOT reclaimed -> MUST NOT drop!)
    _s3, rev3, cid3, rows3 = _setup_corpus(pg, tag="c3", count=1)
    job3 = UUID("60000000-0000-4000-8000-000000000003")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_BEFORE_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job3,
            claimed_by="w1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev3,
            eligible_chunk_ids=cid3,
            staged_rows=rows3,
            embedding_artifact_sha256=ARTIFACT_SHA,
            crash_hook_phase="BEFORE_PG_PROOF",
        )
    g3 = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job3)
    assert g3 is not None
    t3 = MilvusGenerationTargetTuple(
        deployment_id=binding.deployment_id,
        cluster_id=binding.cluster_id,
        tenant_id=TENANT_A,
        corpus_generation_id=g3.corpus_generation_id,
        activation_epoch=g3.activation_epoch,
        attempt_count=1,
    )
    loc3 = derive_milvus_target_locator(t3)
    owner3 = compute_milvus_owner_sha256(
        target=t3,
        run_id=binding.run_id,
        manifest_fingerprint=g3.manifest_fingerprint,
        embedding_artifact_sha256=ARTIFACT_SHA,
        index_config_fingerprint=g3.index_config_fingerprint,
    )
    sid3 = store.describe_collection(loc3).server_collection_id
    pg.advance_clock(timedelta(seconds=350))  # Lease expired, NOT reclaimed!

    # Pin reader on superseded target m1 -> MUST defer drop while pin is active!
    store.acquire_reader_pin(m1.locator)
    cand_sup = OrphanCleanupCandidate(
        tenant_id=TENANT_A,
        corpus_generation_id=m1.corpus_generation_id,
        activation_epoch=m1.activation_epoch,
        attempt_count=m1.attempt_count,
        locator=m1.locator,
        expected_server_collection_id=m1.server_collection_id,
        expected_owner_sha256=m1.owner_sha256,
    )
    cand_active = OrphanCleanupCandidate(
        tenant_id=TENANT_A,
        corpus_generation_id=m2.corpus_generation_id,
        activation_epoch=m2.activation_epoch,
        attempt_count=m2.attempt_count,
        locator=m2.locator,
        expected_server_collection_id=m2.server_collection_id,
        expected_owner_sha256=m2.owner_sha256,
    )
    cand_inflight = OrphanCleanupCandidate(
        tenant_id=TENANT_A,
        corpus_generation_id=g3.corpus_generation_id,
        activation_epoch=g3.activation_epoch,
        attempt_count=1,
        locator=loc3,
        expected_server_collection_id=sid3,
        expected_owner_sha256=owner3,
    )
    cand_foreign = OrphanCleanupCandidate(
        tenant_id=TENANT_B,
        corpus_generation_id=UUID("99999999-0000-4000-8000-000000000001"),
        activation_epoch=1,
        attempt_count=1,
        locator=sentinel_loc,
        expected_server_collection_id=sentinel_sid,
        expected_owner_sha256="e" * 64,
    )

    rep1 = reconciler.reconcile_orphans(
        [cand_sup, cand_active, cand_inflight, cand_foreign]
    )
    disps = {r.locator: r.disposition for r in rep1.results}
    assert disps[m1.locator] == OrphanCleanupDisposition.DEFERRED_READER_PIN_ACTIVE
    assert disps[m2.locator] == OrphanCleanupDisposition.BLOCKED_ACTIVE_TARGET
    assert disps[loc3] == OrphanCleanupDisposition.BLOCKED_CURRENT_IN_FLIGHT_ATTEMPT
    assert disps[sentinel_loc] == OrphanCleanupDisposition.SKIPPED_UNOWNED_OR_FOREIGN
    assert rep1.dropped_count == 0
    assert store.has_collection(m1.locator) and store.has_collection(m2.locator)
    assert store.has_collection(loc3) and store.has_collection(sentinel_loc)

    # Release reader pin -> m1 drops cleanly & appends DESTROYED_TOMBSTONE; second pass is NOOP!
    store.release_reader_pin(m1.locator)
    rep2 = reconciler.reconcile_orphans([cand_sup])
    assert rep2.dropped_count == 1
    assert (
        rep2.results[0].disposition == OrphanCleanupDisposition.DROPPED_AND_TOMBSTONED
    )
    assert not store.has_collection(m1.locator)
    assert any(e.event_type == "DESTROYED_TOMBSTONE" for e in ledger.entries)

    rep3 = reconciler.reconcile_orphans([cand_sup])
    assert rep3.dropped_count == 0
    assert rep3.results[0].disposition == OrphanCleanupDisposition.NOOP_ALREADY_ABSENT
    # Active target, in-flight target, and unrelated sentinel all remain untouched!
    assert store.has_collection(m2.locator)
    assert store.has_collection(loc3)
    assert store.has_collection(sentinel_loc)

    # Lost PostgreSQL aborts cleanup safely without dropping anything
    pg.db_unavailable = True
    rep_db_down = reconciler.reconcile_orphans([cand_active])
    assert (
        rep_db_down.results[0].disposition
        == OrphanCleanupDisposition.ABORTED_AMBIGUOUS_DB_STATE
    )
    pg.db_unavailable = False

    # Candidate cap > 16 rejected
    with pytest.raises(LifecycleCoordinatorError) as exc_cap:
        reconciler.reconcile_orphans(
            [cand_sup] * (S1_MAX_ORPHAN_MANIFESTS_PER_PASS + 1)
        )
    assert (
        exc_cap.value.record.classification
        == S1FailureClassification.CLEANUP_BLOCKED_UNSAFE
    )


def test_s1_kb65_09_04_07_immutable_primary_failure_separate_cleanup_and_unknown_interruption() -> (
    None
):
    """KB65-09-04/07: Primary failure preserved across cleanup failure; crash without primary -> UNKNOWN_INTERRUPTION."""
    binding, pg, store, ledger, journal, coord, _r = _make_stack()
    _src, rev, cid, rows = _setup_corpus(pg, tag="diag", count=1)

    # 1. Crash before primary cause -> UNKNOWN_INTERRUPTION + last confirmed phase
    job_crash = UUID("70000000-0000-4000-8000-000000000001")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_BEFORE_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_crash,
            claimed_by="w1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256=ARTIFACT_SHA,
            crash_hook_phase="BEFORE_PG_PROOF",
        )
    unk = journal.diagnose_interrupted_job(
        tenant_id=TENANT_A, ingestion_job_id=job_crash
    )
    assert unk.classification == S1FailureClassification.UNKNOWN_INTERRUPTION
    assert unk.phase == "MILVUS_SEALED"
    assert unk.raw_text_echoed is False
    assert unk.claim_token_echoed is False

    # 2. Failure cascade: primary failure recorded, then cleanup drop RPC fails -> primary cause preserved!
    _src2, rev2, cid2, rows2 = _setup_corpus(pg, tag="cascade", count=1)
    job_fail = UUID("70000000-0000-4000-8000-000000000002")

    class _DropFailingStore(InMemoryIsolatedMilvusStore):
        def drop_collection_exact(
            self, *, locator: str, server_collection_id: str
        ) -> bool:
            raise RuntimeError("simulated milvus drop rpc timeout")

    store_f = _DropFailingStore()
    ledger_f = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_KEY)
    coord_f = TrustedLifecycleCoordinator(
        binding=binding,
        persistence=pg,
        vector_store=store_f,
        ownership_ledger=ledger_f,
        diagnostic_journal=journal,
    )
    # Stage & trigger primary failure via expired runbook freshness
    _s3, rev3, cid3, rows3 = _setup_corpus(
        pg,
        tag="cascade-rb",
        count=1,
        source_type=KnowledgeSourceType.REVIEWED_RUNBOOK,
        valid_until_utc=BASE_TIME + timedelta(seconds=10),
    )
    with pytest.raises(LifecycleCoordinatorError):
        coord_f.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_fail,
            claimed_by="w1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev3,
            eligible_chunk_ids=cid3,
            staged_rows=rows3,
            embedding_artifact_sha256=ARTIFACT_SHA,
        )
    primary = journal.get_primary_failure(tenant_id=TENANT_A, ingestion_job_id=job_fail)
    assert primary is not None
    assert primary.classification == S1FailureClassification.FRESHNESS_EXPIRED

    # Transition gen to FAILED and run reconciler whose drop RPC fails
    g_fail = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job_fail)
    assert g_fail is not None and g_fail.claim_token is not None
    pg.fail_generation(
        tenant_id=TENANT_A,
        corpus_generation_id=g_fail.corpus_generation_id,
        expected_claim_token=g_fail.claim_token,
        expected_state_revision=g_fail.state_revision,
        failure_code=S1FailureClassification.INDEX_WORK_FAILED,
    )
    t_fail = MilvusGenerationTargetTuple(
        deployment_id=binding.deployment_id,
        cluster_id=binding.cluster_id,
        tenant_id=TENANT_A,
        corpus_generation_id=g_fail.corpus_generation_id,
        activation_epoch=g_fail.activation_epoch,
        attempt_count=1,
    )
    loc_f = derive_milvus_target_locator(t_fail)
    owner_f = compute_milvus_owner_sha256(
        target=t_fail,
        run_id=binding.run_id,
        manifest_fingerprint=g_fail.manifest_fingerprint,
        embedding_artifact_sha256=ARTIFACT_SHA,
        index_config_fingerprint=g_fail.index_config_fingerprint,
    )
    sid_f = store_f.describe_collection(loc_f).server_collection_id
    reconciler_f = BoundedOrphanReconciler(
        binding=binding,
        persistence=pg,
        vector_store=store_f,
        ownership_ledger=ledger_f,
        diagnostic_journal=journal,
    )
    rep_f = reconciler_f.reconcile_orphans(
        [
            OrphanCleanupCandidate(
                tenant_id=TENANT_A,
                corpus_generation_id=g_fail.corpus_generation_id,
                activation_epoch=g_fail.activation_epoch,
                attempt_count=1,
                locator=loc_f,
                expected_server_collection_id=sid_f,
                expected_owner_sha256=owner_f,
                ingestion_job_id=job_fail,
            )
        ]
    )
    assert (
        rep_f.results[0].disposition
        == OrphanCleanupDisposition.FAILED_DROP_RECORDED_SEPARATELY
    )
    # Primary cause remained IMMUTABLE, secondary cleanup failure recorded separately!
    primary_after = journal.get_primary_failure(
        tenant_id=TENANT_A, ingestion_job_id=job_fail
    )
    assert primary_after == primary
    sec = journal.get_secondary_cleanup_failures(
        tenant_id=TENANT_A, ingestion_job_id=job_fail
    )
    assert len(sec) == 1
    assert sec[0].classification == S1FailureClassification.CLEANUP_BLOCKED_UNSAFE


def test_s1_explicit_empty_active_promotion() -> None:
    """Approved empty corpus promotes to ACTIVE with zero physical collection."""
    _b, pg, store, _l, _j, coord, _r = _make_stack()
    job_empty = UUID("80000000-0000-4000-8000-000000000001")
    out = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job_empty,
        claimed_by="w1",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=(),
        eligible_chunk_ids=(),
        staged_rows=(),
        embedding_artifact_sha256=ARTIFACT_SHA,
        explicit_empty=True,
        empty_corpus_approved=True,
    )
    assert out.disposition == "ACTIVATED"
    assert out.generation.state == CorpusGenerationState.ACTIVE
    assert out.generation.explicit_empty is True
    assert out.verification_result is not None
    assert out.verification_result.index_manifest.locator is None
    assert len(store._collections) == 0


def test_s1_foreign_caller_cannot_hijack_live_or_expired_claim_and_forged_receipt_rejected() -> (
    None
):
    """Foreign duplicate caller without claim token observes live owner, fails on expired lease; forged receipt rejected."""
    _b, pg, _s, _l, _j, coord, _r = _make_stack()
    _src, rev, cid, rows = _setup_corpus(pg, tag="hijack", count=2)
    job = UUID("90000000-0000-4000-8000-000000000001")

    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_BEFORE_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job,
            claimed_by="worker-owner",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256=ARTIFACT_SHA,
            crash_hook_phase="BEFORE_PG_PROOF",
        )
    gen = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job)
    assert gen is not None and gen.claim_token is not None

    # Foreign caller omitting expected_claim_token while lease is LIVE observes status only (zero hijack!)
    obs = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job,
        claimed_by="worker-foreign",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev,
        eligible_chunk_ids=cid,
        staged_rows=rows,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    assert obs.disposition == "OBSERVED_LIVE_FOREIGN_OWNER"
    assert pg.get_active_generation(tenant_id=TENANT_A) is None

    # Direct persistence boundary rejects forged receipt JSON bytes
    forged = b'{"schema_version":"phase6-kb-verification-receipt/1.0","forged":true}'
    with pytest.raises(LifecycleCoordinatorError) as exc_forged:
        pg.record_verification_proof(
            tenant_id=TENANT_A,
            corpus_generation_id=gen.corpus_generation_id,
            expected_claim_token=gen.claim_token,
            expected_state_revision=gen.state_revision,
            receipt_bytes=forged,
            receipt_sha256=hashlib.sha256(forged).hexdigest(),
            verified_at=BASE_TIME,
            verified_chunk_count=len(cid),
            verified_chunk_ids_sha256="a" * 64,
            verification_evidence_sha256="b" * 64,
        )
    assert (
        exc_forged.value.record.classification
        == S1FailureClassification.INDEX_PROOF_INVALID
    )

    # Once lease expires, replaying without recovery reclaim raises CLAIM_LOST
    pg.advance_clock(timedelta(seconds=301))
    with pytest.raises(LifecycleCoordinatorError) as exc_exp:
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job,
            claimed_by="worker-foreign",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev,
            eligible_chunk_ids=cid,
            staged_rows=rows,
            embedding_artifact_sha256=ARTIFACT_SHA,
        )
    assert exc_exp.value.record.classification == S1FailureClassification.CLAIM_LOST


# ============================================================================
# 5. TASK 6.5-S1-R1 REGRESSION & COVERAGE TESTS (BLK-6.5-S1-01..03, NB-01..02)
# ============================================================================


def test_s1_r1_blk01_task64_verification_port_and_service_coordinator_bridge() -> None:
    """BLK-6.5-S1-01: Concrete GenerationVerificationPort issuer & Task 6.4 service bridge."""
    binding = _binding()
    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    cp_fp = compute_chunk_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)

    store = InMemoryIsolatedMilvusStore()
    ledger = AuthenticatedOwnershipLedger(binding=binding, hmac_key=HMAC_KEY)
    journal = DurableDiagnosticJournal()
    issuer = MilvusGenerationVerificationIssuer(
        binding=binding,
        store=store,
        ledger=ledger,
        policy=cfg,
        proof_factory=GenerationVerificationProof,
        db_clock_fn=lambda: BASE_TIME,
    )
    # Must satisfy Task 6.4 runtime-checkable GenerationVerificationPort protocol!
    assert isinstance(issuer, GenerationVerificationPort)

    # Build a faithful offline Task 6.4 KnowledgeMetadataService double validating receipts verbatim
    pg_helper = InMemoryLifecyclePersistenceStore(initial_clock_utc=BASE_TIME)
    src_ids, rev_ids, chunk_ids, rows = _setup_corpus(pg_helper, tag="t64", count=2)

    class _OfflineTask64ServiceDouble:
        def __init__(self, port: GenerationVerificationPort) -> None:
            self._port = port
            self._gens: dict[tuple[UUID, UUID], PersistedCorpusGenerationMetadata] = {}
            self._by_job: dict[tuple[UUID, UUID], UUID] = {}
            self._deleted: set[tuple[UUID, UUID]] = set()
            self._epoch = 0

        async def stage_generation(
            self, *, tenant_id: UUID, request: StageGenerationInput
        ) -> GenerationStageOutcome:
            existing_gid = self._by_job.get((tenant_id, request.ingestion_job_id))
            if existing_gid is not None:
                return GenerationStageOutcome(
                    disposition=PersistDisposition.REPLAYED,
                    generation=self._gens[(tenant_id, existing_gid)],
                )
            self._epoch += 1
            mfp = compute_corpus_manifest_fingerprint(
                tenant_id=tenant_id,
                eligible_document_revision_ids=request.eligible_document_revision_ids,
                eligible_chunk_ids=request.eligible_chunk_ids,
                embedding_model_id=PINNED_BGE_M3_MODEL_ID,
                embedding_artifact_sha256=request.embedding_artifact_sha256,
                index_config_fingerprint=idx_fp,
            )
            gid = derive_corpus_generation_id(
                tenant_id=tenant_id,
                eligible_document_revision_ids=request.eligible_document_revision_ids,
                embedding_model_id=PINNED_BGE_M3_MODEL_ID,
                embedding_artifact_sha256=request.embedding_artifact_sha256,
                index_config_fingerprint=idx_fp,
                activation_epoch=self._epoch,
            )
            contract = CorpusGenerationContract(
                corpus_generation_id=gid,
                tenant_id=tenant_id,
                activation_epoch=self._epoch,
                state=CorpusGenerationState.STAGING,
                eligible_document_revision_ids=request.eligible_document_revision_ids,
                eligible_chunk_count=len(request.eligible_chunk_ids),
                corpus_manifest_fingerprint=mfp,
                embedding_model_id=PINNED_BGE_M3_MODEL_ID,
                embedding_artifact_sha256=request.embedding_artifact_sha256,
                embedding_dimension=PINNED_BGE_M3_DIMENSION,
                index_config_fingerprint=idx_fp,
                created_at=BASE_TIME,
                activated_at=None,
            )
            meta = PersistedCorpusGenerationMetadata(
                contract=contract,
                ingestion_job_id=request.ingestion_job_id,
                state_revision=0,
                eligible_chunk_ids=request.eligible_chunk_ids,
                corpus_document_bytes=128,
                corpus_chunk_bytes=64,
                knowledge_policy_fingerprint=kp_fp,
                chunk_policy_fingerprint=cp_fp,
                tokenizer_revision="bge-m3-tokenizer/1.0",
                embedding_revision=PINNED_BGE_M3_REVISION,
                eligibility_cutoff=request.eligibility_cutoff,
                eligibility_receipt_sha256="d" * 64,
                updated_at=BASE_TIME,
                attempt_count=1,
                claim_token=uuid4(),
                claimed_by=request.claimed_by,
                claimed_at=BASE_TIME,
                claim_expires_at=BASE_TIME + timedelta(seconds=request.lease_seconds),
                verified_at=None,
                verified_chunk_count=None,
                verification_receipt_sha256=None,
                failed_at=None,
                failure_code=None,
            )
            self._gens[(tenant_id, gid)] = meta
            self._by_job[(tenant_id, request.ingestion_job_id)] = gid
            return GenerationStageOutcome(
                disposition=PersistDisposition.CREATED, generation=meta
            )

        async def verify_and_record_generation(
            self,
            *,
            tenant_id: UUID,
            corpus_generation_id: UUID,
            expected_claim_token: UUID,
            expected_state_revision: int,
        ) -> GenerationTransitionOutcome:
            meta = self._gens[(tenant_id, corpus_generation_id)]
            assert meta.claim_token == expected_claim_token
            assert meta.state_revision == expected_state_revision
            assert meta.claimed_at is not None and meta.claim_expires_at is not None
            c = meta.contract
            req = GenerationVerificationRequest(
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
                activation_epoch=c.activation_epoch,
                claim_token=expected_claim_token,
                attempt_count=meta.attempt_count,
                manifest_fingerprint=c.corpus_manifest_fingerprint,
                knowledge_policy_fingerprint=meta.knowledge_policy_fingerprint,
                embedding_model_id=c.embedding_model_id,
                embedding_revision=meta.embedding_revision,
                embedding_artifact_sha256=c.embedding_artifact_sha256,
                embedding_dimension=c.embedding_dimension,
                index_config_fingerprint=c.index_config_fingerprint,
                eligible_chunk_ids=meta.eligible_chunk_ids,
                eligible_chunk_count=c.eligible_chunk_count,
                claimed_at=meta.claimed_at,
                claim_expires_at=meta.claim_expires_at,
            )
            proof = await self._port.verify_generation(req)
            assert isinstance(proof, GenerationVerificationProof)
            # Validate verbatim with Task 6.4 service.validate_verification_receipt!
            validate_verification_receipt(
                receipt_bytes=proof.receipt_bytes,
                receipt_sha256=proof.receipt_sha256,
                verified_at=proof.verified_at,
                verified_chunk_count=proof.verified_chunk_count,
                tenant_id=tenant_id,
                corpus_generation_id=corpus_generation_id,
                activation_epoch=c.activation_epoch,
                claim_token=expected_claim_token,
                attempt_count=meta.attempt_count,
                manifest_fingerprint=c.corpus_manifest_fingerprint,
                knowledge_policy_fingerprint=meta.knowledge_policy_fingerprint,
                embedding_model_id=c.embedding_model_id,
                embedding_revision=meta.embedding_revision,
                embedding_artifact_sha256=c.embedding_artifact_sha256,
                embedding_dimension=c.embedding_dimension,
                index_config_fingerprint=c.index_config_fingerprint,
                eligible_chunk_ids=meta.eligible_chunk_ids,
                claimed_at=meta.claimed_at,
                claim_expires_at=meta.claim_expires_at,
                db_now=BASE_TIME,
            )
            ver_c = CorpusGenerationContract(
                corpus_generation_id=c.corpus_generation_id,
                tenant_id=c.tenant_id,
                activation_epoch=c.activation_epoch,
                state=CorpusGenerationState.VERIFYING,
                eligible_document_revision_ids=c.eligible_document_revision_ids,
                eligible_chunk_count=c.eligible_chunk_count,
                corpus_manifest_fingerprint=c.corpus_manifest_fingerprint,
                embedding_model_id=c.embedding_model_id,
                embedding_artifact_sha256=c.embedding_artifact_sha256,
                embedding_dimension=c.embedding_dimension,
                index_config_fingerprint=c.index_config_fingerprint,
                created_at=c.created_at,
                activated_at=None,
            )
            updated = PersistedCorpusGenerationMetadata(
                contract=ver_c,
                ingestion_job_id=meta.ingestion_job_id,
                state_revision=meta.state_revision + 1,
                eligible_chunk_ids=meta.eligible_chunk_ids,
                corpus_document_bytes=meta.corpus_document_bytes,
                corpus_chunk_bytes=meta.corpus_chunk_bytes,
                knowledge_policy_fingerprint=meta.knowledge_policy_fingerprint,
                chunk_policy_fingerprint=meta.chunk_policy_fingerprint,
                tokenizer_revision=meta.tokenizer_revision,
                embedding_revision=meta.embedding_revision,
                eligibility_cutoff=meta.eligibility_cutoff,
                eligibility_receipt_sha256=meta.eligibility_receipt_sha256,
                updated_at=BASE_TIME,
                attempt_count=meta.attempt_count,
                claim_token=meta.claim_token,
                claimed_by=meta.claimed_by,
                claimed_at=meta.claimed_at,
                claim_expires_at=meta.claim_expires_at,
                verified_at=proof.verified_at,
                verified_chunk_count=proof.verified_chunk_count,
                verification_receipt_sha256=proof.receipt_sha256,
                failed_at=None,
                failure_code=None,
            )
            self._gens[(tenant_id, corpus_generation_id)] = updated
            return GenerationTransitionOutcome(
                disposition=PersistDisposition.UPDATED,
                op=GenerationTransitionOp.VERIFY_INITIAL,
                generation=updated,
            )

        async def activate_generation(
            self, *, tenant_id: UUID, request: ActivateGenerationInput
        ) -> GenerationActivationOutcome:
            meta = self._gens[(tenant_id, request.corpus_generation_id)]
            assert meta.claim_token == request.expected_claim_token
            assert meta.state_revision == request.expected_state_revision
            c = meta.contract
            act_c = CorpusGenerationContract(
                corpus_generation_id=c.corpus_generation_id,
                tenant_id=c.tenant_id,
                activation_epoch=c.activation_epoch,
                state=CorpusGenerationState.ACTIVE,
                eligible_document_revision_ids=c.eligible_document_revision_ids,
                eligible_chunk_count=c.eligible_chunk_count,
                corpus_manifest_fingerprint=c.corpus_manifest_fingerprint,
                embedding_model_id=c.embedding_model_id,
                embedding_artifact_sha256=c.embedding_artifact_sha256,
                embedding_dimension=c.embedding_dimension,
                index_config_fingerprint=c.index_config_fingerprint,
                created_at=c.created_at,
                activated_at=BASE_TIME,
            )
            activated = PersistedCorpusGenerationMetadata(
                contract=act_c,
                ingestion_job_id=meta.ingestion_job_id,
                state_revision=meta.state_revision + 1,
                eligible_chunk_ids=meta.eligible_chunk_ids,
                corpus_document_bytes=meta.corpus_document_bytes,
                corpus_chunk_bytes=meta.corpus_chunk_bytes,
                knowledge_policy_fingerprint=meta.knowledge_policy_fingerprint,
                chunk_policy_fingerprint=meta.chunk_policy_fingerprint,
                tokenizer_revision=meta.tokenizer_revision,
                embedding_revision=meta.embedding_revision,
                eligibility_cutoff=meta.eligibility_cutoff,
                eligibility_receipt_sha256=meta.eligibility_receipt_sha256,
                updated_at=BASE_TIME,
                attempt_count=meta.attempt_count,
                claim_token=None,
                claimed_by=None,
                claimed_at=None,
                claim_expires_at=None,
                verified_at=meta.verified_at,
                verified_chunk_count=meta.verified_chunk_count,
                verification_receipt_sha256=meta.verification_receipt_sha256,
                failed_at=None,
                failure_code=None,
            )
            self._gens[(tenant_id, request.corpus_generation_id)] = activated
            return GenerationActivationOutcome(
                activated=activated, superseded_generation_id=None
            )

        async def recover_expired_generations(
            self, *, tenant_id: UUID, request: RecoverGenerationsInput
        ) -> tuple[Any, ...]:
            return ()

        async def fail_generation(self, *, tenant_id: UUID, request: Any) -> Any:
            return None

        async def retire_generation(self, *, tenant_id: UUID, request: Any) -> Any:
            return None

        async def soft_delete_source(self, *, tenant_id: UUID, source_id: UUID) -> bool:
            self._deleted.add((tenant_id, source_id))
            return True

        async def get_active_generation(
            self, *, tenant_id: UUID
        ) -> PersistedCorpusGenerationMetadata | None:
            for (tid, _gid), meta in self._gens.items():
                if (
                    tid == tenant_id
                    and meta.contract.state == CorpusGenerationState.ACTIVE
                ):
                    return meta
            return None

        async def get_generation(
            self, *, tenant_id: UUID, corpus_generation_id: UUID
        ) -> PersistedCorpusGenerationMetadata | None:
            return self._gens.get((tenant_id, corpus_generation_id))

        async def reconstruct_active_citation(
            self,
            *,
            tenant_id: UUID,
            corpus_generation_id: UUID,
            chunk_id: UUID,
            excerpt: str,
            as_of: datetime | None = None,
        ) -> dict[str, str]:
            return {
                "tenant_id": str(tenant_id),
                "corpus_generation_id": str(corpus_generation_id),
                "chunk_id": str(chunk_id),
                "excerpt": excerpt,
            }

    svc = _OfflineTask64ServiceDouble(issuer)
    t64_coord = Task64ServiceLifecycleCoordinator(
        binding=binding,
        service=svc,
        issuer=issuer,
        store=store,
        ledger=ledger,
        journal=journal,
        policy=cfg,
    )
    job = UUID("a1000000-0000-4000-8000-000000000001")
    stage_req = StageGenerationInput(
        ingestion_job_id=job,
        eligible_document_revision_ids=rev_ids,
        eligible_chunk_ids=chunk_ids,
        embedding_artifact_sha256=ARTIFACT_SHA,
        eligibility_cutoff=CUTOFF_TIME,
        eligibility_evidence_sha256="e" * 64,
        claimed_by="t64-worker-1",
    )

    async def _run() -> None:
        disp, act_out = await t64_coord.stage_and_promote(
            tenant_id=TENANT_A,
            stage_request=stage_req,
            activate_input_factory=ActivateGenerationInput,
            staged_rows=rows,
        )
        assert disp == "ACTIVATED"
        assert act_out.activated.contract.state == CorpusGenerationState.ACTIVE

        # Replay returns committed ACTIVE without re-staging
        disp_rep, meta_rep = await t64_coord.stage_and_promote(
            tenant_id=TENANT_A,
            stage_request=stage_req,
            activate_input_factory=ActivateGenerationInput,
            staged_rows=rows,
        )
        assert disp_rep == "REPLAYED_COMMITTED_ACTIVE"
        assert (
            meta_rep.contract.corpus_generation_id
            == act_out.activated.contract.corpus_generation_id
        )

        # Cold read + citation reconstruction via Task 6.4 service bridge (exact Task 6.4 signature parity!)
        citation, cap = await t64_coord.authorize_and_reconstruct_citation(
            tenant_id=TENANT_A,
            chunk_id=chunk_ids[0],
            excerpt="historical excerpt",
        )
        assert citation["chunk_id"] == str(chunk_ids[0])
        assert citation["corpus_generation_id"] == str(
            act_out.activated.contract.corpus_generation_id
        )
        assert citation["excerpt"] == "historical excerpt"
        assert (
            cap.corpus_generation_id == act_out.activated.contract.corpus_generation_id
        )

        # Requested stale corpus_generation_id rejected fail-closed
        with pytest.raises(LifecycleCoordinatorError) as exc_stale_read:
            await t64_coord.authorize_and_reconstruct_citation(
                tenant_id=TENANT_A,
                chunk_id=chunk_ids[0],
                excerpt="historical excerpt",
                corpus_generation_id=uuid4(),
            )
        assert (
            exc_stale_read.value.record.detail_code == "REQUESTED_GENERATION_NOT_ACTIVE"
        )

        # Soft delete & recovery batch cap > 16 guard
        assert (
            await t64_coord.soft_delete_source(tenant_id=TENANT_A, source_id=src_ids[0])
            is True
        )
        with pytest.raises(LifecycleCoordinatorError):
            await t64_coord.recover_expired(
                tenant_id=TENANT_A,
                request=RecoverGenerationsInput(
                    claimed_by="sup", max_batch=S1_MAX_RECOVERY_BATCH + 1
                ),
            )

    asyncio.run(_run())

    # BLK-6.5-I1-01 regression: assert exact keyword parameter parity between
    # Task64MetadataServicePort.reconstruct_active_citation and real KnowledgeMetadataService!
    import inspect
    from app.knowledge.ingestion import Task64MetadataServicePort
    from app.knowledge.service import KnowledgeMetadataService

    port_params = list(
        inspect.signature(
            Task64MetadataServicePort.reconstruct_active_citation
        ).parameters.keys()
    )
    svc_params = list(
        inspect.signature(
            KnowledgeMetadataService.reconstruct_active_citation
        ).parameters.keys()
    )
    assert port_params == svc_params


def test_s1_r1_blk02_forged_receipt_pre_activate_seal_loss_and_unbound_chunk() -> None:
    """BLK-6.5-S1-02: Strict 17-key receipt validation, pre-commit seal/collection check, and chunk-revision binding."""
    binding, pg, store, _l, _j, coord, _r = _make_stack()
    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)

    # 1. Probe 2 regression: forged 18-key / wrong claim_token / bool epoch / backdated / future receipt rejected
    _s1, rev1, cid1, _rows1 = _setup_corpus(pg, tag="blk02-p2", count=1)
    mfp1 = compute_corpus_manifest_fingerprint(
        tenant_id=TENANT_A,
        eligible_document_revision_ids=rev1,
        eligible_chunk_ids=cid1,
        embedding_model_id=PINNED_BGE_M3_MODEL_ID,
        embedding_artifact_sha256=ARTIFACT_SHA,
        index_config_fingerprint=idx_fp,
    )
    _, g_p2 = pg.stage_generation(
        tenant_id=TENANT_A,
        ingestion_job_id=UUID("a2000000-0000-4000-8000-000000000001"),
        claimed_by="w1",
        lease_seconds=300,
        manifest_fingerprint=mfp1,
        knowledge_policy_fingerprint=kp_fp,
        embedding_model_id=PINNED_BGE_M3_MODEL_ID,
        embedding_revision=PINNED_BGE_M3_REVISION,
        embedding_artifact_sha256=ARTIFACT_SHA,
        embedding_dimension=PINNED_BGE_M3_DIMENSION,
        index_config_fingerprint=idx_fp,
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev1,
        eligible_chunk_ids=cid1,
        explicit_empty=False,
    )
    assert g_p2.claim_token is not None
    forged_payload = {
        "schema_version": "phase6-kb-verification-receipt/1.0",
        "tenant_id": str(TENANT_A),
        "corpus_generation_id": str(g_p2.corpus_generation_id),
        "activation_epoch": True,
        "claim_token": str(uuid4()),
        "attempt_count": True,
        "manifest_fingerprint": mfp1,
        "knowledge_policy_fingerprint": kp_fp,
        "embedding_model_id": PINNED_BGE_M3_MODEL_ID,
        "embedding_revision": PINNED_BGE_M3_REVISION,
        "embedding_artifact_sha256": ARTIFACT_SHA,
        "embedding_dimension": PINNED_BGE_M3_DIMENSION,
        "index_config_fingerprint": idx_fp,
        "verified_chunk_count": 1,
        "verified_chunk_ids_sha256": "a" * 64,
        "verified_at_utc": "1999-01-01T00:00:00Z",
        "verification_evidence_sha256": "c" * 64,
        "injected_extra_key": "UNAPPROVED_EXTENSION",
    }
    forged_bytes = json.dumps(forged_payload, indent=2).encode("utf-8")
    with pytest.raises(LifecycleCoordinatorError) as exc_p2:
        pg.record_verification_proof(
            tenant_id=TENANT_A,
            corpus_generation_id=g_p2.corpus_generation_id,
            expected_claim_token=g_p2.claim_token,
            expected_state_revision=g_p2.state_revision,
            receipt_bytes=forged_bytes,
            receipt_sha256=hashlib.sha256(forged_bytes).hexdigest(),
            verified_at=BASE_TIME + timedelta(days=365),
            verified_chunk_count=1,
            verified_chunk_ids_sha256="a" * 64,
            verification_evidence_sha256="c" * 64,
        )
    assert (
        exc_p2.value.record.classification
        == S1FailureClassification.INDEX_PROOF_INVALID
    )

    # 2. Probe 3 regression: destroying staged collection after PROOF_RECORDED blocks PG ACTIVE commit!
    _s3, rev3, cid3, rows3 = _setup_corpus(pg, tag="blk02-p3", count=1)
    job3 = UUID("a2000000-0000-4000-8000-000000000002")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_AFTER_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job3,
            claimed_by="w1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev3,
            eligible_chunk_ids=cid3,
            staged_rows=rows3,
            embedding_artifact_sha256=ARTIFACT_SHA,
            crash_hook_phase="AFTER_PG_PROOF_BEFORE_ACTIVATE",
        )
    g3 = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job3)
    assert g3 is not None and g3.claim_token is not None
    loc3 = derive_milvus_target_locator(
        MilvusGenerationTargetTuple(
            deployment_id=binding.deployment_id,
            cluster_id=binding.cluster_id,
            tenant_id=TENANT_A,
            corpus_generation_id=g3.corpus_generation_id,
            activation_epoch=g3.activation_epoch,
            attempt_count=g3.attempt_count,
        )
    )
    sid3 = store.describe_collection(loc3).server_collection_id
    store.drop_collection_exact(locator=loc3, server_collection_id=sid3)
    with pytest.raises(LifecycleCoordinatorError) as exc_p3:
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job3,
            claimed_by="w1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev3,
            eligible_chunk_ids=cid3,
            staged_rows=rows3,
            embedding_artifact_sha256=ARTIFACT_SHA,
            expected_claim_token=g3.claim_token,
        )
    assert (
        exc_p3.value.record.classification
        == S1FailureClassification.INDEX_PROOF_INVALID
    )
    assert pg.get_active_generation(tenant_id=TENANT_A) is None

    # 3. Probe 4 regression: chunk from soft-deleted unreferenced revision cannot stage under clean rev!
    src_del, _rev_del, cid_del, rows_del = _setup_corpus(pg, tag="blk02-del", count=1)
    pg.soft_delete_source(tenant_id=TENANT_A, source_id=src_del[0])
    with pytest.raises(LifecycleCoordinatorError) as exc_p4:
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=UUID("a2000000-0000-4000-8000-000000000003"),
            claimed_by="w1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev1,
            eligible_chunk_ids=cid_del,
            staged_rows=rows_del,
            embedding_artifact_sha256=ARTIFACT_SHA,
        )
    assert (
        exc_p4.value.record.classification == S1FailureClassification.MANIFEST_INVALID
    )
    assert (
        exc_p4.value.record.detail_code
        == "CHUNK_NOT_BOUND_TO_ELIGIBLE_DOCUMENT_REVISION"
    )


def test_s1_r1_blk03_unquiesced_target_pg_epoch_owner_reused_sid_tamper_and_budget() -> (
    None
):
    """BLK-6.5-S1-03 & NB-6.5-S1-02a..c: Quiescence proof, PG epoch/owner, reused sid, tampered ledger, 60s budget."""
    binding, pg, store, ledger, journal, coord, reconciler = _make_stack()
    cfg = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)
    _s1, rev1, cid1, rows1 = _setup_corpus(pg, tag="blk03-q", count=1)

    # 1. Probe 5 regression: FAILED generation with open writer (NO STOP_WRITES/SEAL/QUARANTINE) MUST NOT drop!
    mfp1 = compute_corpus_manifest_fingerprint(
        tenant_id=TENANT_A,
        eligible_document_revision_ids=rev1,
        eligible_chunk_ids=cid1,
        embedding_model_id=PINNED_BGE_M3_MODEL_ID,
        embedding_artifact_sha256=ARTIFACT_SHA,
        index_config_fingerprint=idx_fp,
    )
    job_open = UUID("a3000000-0000-4000-8000-000000000001")
    _, g_open = pg.stage_generation(
        tenant_id=TENANT_A,
        ingestion_job_id=job_open,
        claimed_by="w1",
        lease_seconds=300,
        manifest_fingerprint=mfp1,
        knowledge_policy_fingerprint=kp_fp,
        embedding_model_id=PINNED_BGE_M3_MODEL_ID,
        embedding_revision=PINNED_BGE_M3_REVISION,
        embedding_artifact_sha256=ARTIFACT_SHA,
        embedding_dimension=PINNED_BGE_M3_DIMENSION,
        index_config_fingerprint=idx_fp,
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev1,
        eligible_chunk_ids=cid1,
        explicit_empty=False,
    )
    t_open = MilvusGenerationTargetTuple(
        deployment_id=binding.deployment_id,
        cluster_id=binding.cluster_id,
        tenant_id=TENANT_A,
        corpus_generation_id=g_open.corpus_generation_id,
        activation_epoch=g_open.activation_epoch,
        attempt_count=1,
    )
    loc_open = derive_milvus_target_locator(t_open)
    owner_open = compute_milvus_owner_sha256(
        target=t_open,
        run_id=binding.run_id,
        manifest_fingerprint=mfp1,
        embedding_artifact_sha256=ARTIFACT_SHA,
        index_config_fingerprint=idx_fp,
    )
    ledger.append(
        "CREATE_INTENT",
        {"locator": loc_open, "owner_sha256": owner_open, "attempt_count": 1},
    )
    sid_open, _writer = store.create_isolated_collection(
        locator=loc_open,
        owner_sha256=owner_open,
        schema_digest=MILVUS_PHYSICAL_SCHEMA_DIGEST,
        attempt_count=1,
    )
    ledger.append(
        "COLLECTION_CREATED",
        {
            "locator": loc_open,
            "owner_sha256": owner_open,
            "server_collection_id": sid_open,
        },
    )
    assert g_open.claim_token is not None
    pg.fail_generation(
        tenant_id=TENANT_A,
        corpus_generation_id=g_open.corpus_generation_id,
        expected_claim_token=g_open.claim_token,
        expected_state_revision=g_open.state_revision,
        failure_code=S1FailureClassification.INDEX_WORK_FAILED,
    )
    cand_open = OrphanCleanupCandidate(
        tenant_id=TENANT_A,
        corpus_generation_id=g_open.corpus_generation_id,
        activation_epoch=g_open.activation_epoch,
        attempt_count=1,
        locator=loc_open,
        expected_server_collection_id=sid_open,
        expected_owner_sha256=owner_open,
        ingestion_job_id=job_open,
    )
    rep_unq = reconciler.reconcile_orphans([cand_open])
    assert (
        rep_unq.results[0].disposition
        == OrphanCleanupDisposition.BLOCKED_UNQUIESCED_TARGET
    )
    assert store.has_collection(loc_open)

    # 2. Mismatched activation_epoch rejected
    bad_ep_target = MilvusGenerationTargetTuple(
        deployment_id=binding.deployment_id,
        cluster_id=binding.cluster_id,
        tenant_id=TENANT_A,
        corpus_generation_id=g_open.corpus_generation_id,
        activation_epoch=999,
        attempt_count=1,
    )
    rep_ep = reconciler.reconcile_orphans(
        [
            OrphanCleanupCandidate(
                tenant_id=TENANT_A,
                corpus_generation_id=g_open.corpus_generation_id,
                activation_epoch=999,
                attempt_count=1,
                locator=derive_milvus_target_locator(bad_ep_target),
                expected_server_collection_id=sid_open,
                expected_owner_sha256=owner_open,
            )
        ]
    )
    assert (
        rep_ep.results[0].disposition
        == OrphanCleanupDisposition.SKIPPED_UNOWNED_OR_FOREIGN
    )

    # 3. Reused collection name with DIFFERENT server_collection_id -> ABORTED_SERVER_ID_MISMATCH
    ledger.append(
        "STOP_WRITES",
        {"locator": loc_open, "owner_sha256": owner_open, "attempt_count": 1},
    )
    store.quarantine_collection(loc_open)
    store.drop_collection_exact(locator=loc_open, server_collection_id=sid_open)
    new_sid, _ = store.create_isolated_collection(
        locator=loc_open,
        owner_sha256=owner_open,
        schema_digest=MILVUS_PHYSICAL_SCHEMA_DIGEST,
        attempt_count=1,
    )
    assert new_sid != sid_open
    rep_sid = reconciler.reconcile_orphans([cand_open])
    assert (
        rep_sid.results[0].disposition
        == OrphanCleanupDisposition.ABORTED_SERVER_ID_MISMATCH
    )
    assert store.has_collection(loc_open)

    # 4. 60 s maintenance budget exceeded -> ABORTED_CLEANUP_BUDGET_EXCEEDED
    ticks = iter([100.0, 161.5])
    reconciler_slow = BoundedOrphanReconciler(
        binding=binding,
        persistence=pg,
        vector_store=store,
        ownership_ledger=ledger,
        diagnostic_journal=journal,
        clock_monotonic=lambda: next(ticks),
    )
    rep_budget = reconciler_slow.reconcile_orphans([cand_open])
    assert (
        rep_budget.results[0].disposition
        == OrphanCleanupDisposition.ABORTED_CLEANUP_BUDGET_EXCEEDED
    )

    # 5. Strictly older quiescent attempt (attempt=1) of an ACTIVE (attempt=2) generation drops cleanly!
    _s2, rev2, cid2, rows2 = _setup_corpus(pg, tag="blk03-att", count=1)
    job_att = UUID("a3000000-0000-4000-8000-000000000002")
    with pytest.raises(RuntimeError, match="SIMULATED_CRASH_BEFORE_PG_PROOF"):
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=job_att,
            claimed_by="w1",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev2,
            eligible_chunk_ids=cid2,
            staged_rows=rows2,
            embedding_artifact_sha256=ARTIFACT_SHA,
            crash_hook_phase="BEFORE_PG_PROOF",
        )
    g_a1 = pg.get_generation_by_job(tenant_id=TENANT_A, ingestion_job_id=job_att)
    assert g_a1 is not None
    t_a1 = MilvusGenerationTargetTuple(
        deployment_id=binding.deployment_id,
        cluster_id=binding.cluster_id,
        tenant_id=TENANT_A,
        corpus_generation_id=g_a1.corpus_generation_id,
        activation_epoch=g_a1.activation_epoch,
        attempt_count=1,
    )
    loc_a1 = derive_milvus_target_locator(t_a1)
    owner_a1 = compute_milvus_owner_sha256(
        target=t_a1,
        run_id=binding.run_id,
        manifest_fingerprint=g_a1.manifest_fingerprint,
        embedding_artifact_sha256=ARTIFACT_SHA,
        index_config_fingerprint=g_a1.index_config_fingerprint,
    )
    sid_a1 = store.describe_collection(loc_a1).server_collection_id
    pg.advance_clock(timedelta(seconds=301))
    rec_a2 = pg.recover_expired_generations(
        tenant_id=TENANT_A, claimed_by="w2", lease_seconds=300, max_batch=1
    )
    out_a2 = coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=job_att,
        claimed_by="w2",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev2,
        eligible_chunk_ids=cid2,
        staged_rows=rows2,
        embedding_artifact_sha256=ARTIFACT_SHA,
        expected_claim_token=rec_a2[0].generation.claim_token,
    )
    assert (
        out_a2.generation.attempt_count == 2 and out_a2.verification_result is not None
    )
    m_a2 = out_a2.verification_result.index_manifest
    assert m_a2.locator and m_a2.server_collection_id
    rep_att = reconciler.reconcile_orphans(
        [
            OrphanCleanupCandidate(
                tenant_id=TENANT_A,
                corpus_generation_id=g_a1.corpus_generation_id,
                activation_epoch=g_a1.activation_epoch,
                attempt_count=1,
                locator=loc_a1,
                expected_server_collection_id=sid_a1,
                expected_owner_sha256=owner_a1,
            ),
            OrphanCleanupCandidate(
                tenant_id=TENANT_A,
                corpus_generation_id=m_a2.corpus_generation_id,
                activation_epoch=m_a2.activation_epoch,
                attempt_count=2,
                locator=m_a2.locator,
                expected_server_collection_id=m_a2.server_collection_id,
                expected_owner_sha256=m_a2.owner_sha256,
            ),
        ]
    )
    assert (
        rep_att.results[0].disposition
        == OrphanCleanupDisposition.DROPPED_AND_TOMBSTONED
    )
    assert (
        rep_att.results[1].disposition == OrphanCleanupDisposition.BLOCKED_ACTIVE_TARGET
    )
    assert not store.has_collection(loc_a1) and store.has_collection(m_a2.locator)

    # 6. Tampered ownership ledger aborts reconciliation cleanly (OWNERSHIP_LEDGER_INTEGRITY_FAILED)
    with pytest.raises(LifecycleCoordinatorError) as exc_tamp:
        reconciler.reconcile_orphans(
            [cand_open], hmac_key=b"wrong-tampered-key-bytes!!"
        )
    assert exc_tamp.value.record.detail_code == "OWNERSHIP_LEDGER_INTEGRITY_FAILED"


def test_s1_r1_nb01_nb02_monotonic_clock_journal_bounds_cross_tenant_and_review_age() -> (
    None
):
    """NB-6.5-S1-01 & NB-6.5-S1-02d,e: Monotonic clock, claimed_by, 2 KiB event cap, cross-tenant, review age >365d."""
    _b, pg, _s, _l, journal, coord, _r = _make_stack()

    # 1. Backward set_clock rejected (Probe 6 regression)
    with pytest.raises(ValueError, match="Clock cannot move backwards"):
        pg.set_clock(BASE_TIME - timedelta(minutes=1))

    # 2. Empty/whitespace claimed_by rejected
    _s1, rev1, cid1, rows1 = _setup_corpus(pg, tag="nb01", count=1)
    with pytest.raises(LifecycleCoordinatorError) as exc_cb:
        coord.execute_or_resume_job(
            tenant_id=TENANT_A,
            ingestion_job_id=UUID("a4000000-0000-4000-8000-000000000001"),
            claimed_by="   ",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev1,
            eligible_chunk_ids=cid1,
            staged_rows=rows1,
            embedding_artifact_sha256=ARTIFACT_SHA,
        )
    assert exc_cb.value.record.detail_code == "INVALID_CLAIMED_BY"

    # 3. Diagnostic journal rejects > 2 KiB event on primary and secondary failure records
    oversized = LifecycleDiagnosticRecord(
        classification=S1FailureClassification.INDEX_WORK_FAILED,
        detail_code="X" * 2_500,
        phase="STAGE",
        tenant_digest="0" * 16,
    )
    with pytest.raises(LifecycleCoordinatorError) as exc_2k:
        journal.record_primary_failure(
            tenant_id=TENANT_A,
            ingestion_job_id=UUID("a4000000-0000-4000-8000-000000000002"),
            record=oversized,
        )
    assert exc_2k.value.record.detail_code == "DIAGNOSTIC_EVENT_EXCEEDS_2KIB"
    with pytest.raises(LifecycleCoordinatorError) as exc_2k_sec:
        journal.record_secondary_cleanup_failure(
            tenant_id=TENANT_A,
            ingestion_job_id=UUID("a4000000-0000-4000-8000-000000000002"),
            record=oversized,
        )
    assert exc_2k_sec.value.record.detail_code == "DIAGNOSTIC_EVENT_EXCEEDS_2KIB"

    # 4. Cross-tenant isolation: TENANT_B cannot read or soft-delete TENANT_A's active corpus
    src_a, rev_a, cid_a, rows_a = _setup_corpus(
        pg, tenant_id=TENANT_A, tag="iso-a", count=1
    )
    coord.execute_or_resume_job(
        tenant_id=TENANT_A,
        ingestion_job_id=UUID("a4000000-0000-4000-8000-000000000003"),
        claimed_by="worker-a",
        eligibility_cutoff_utc=CUTOFF_TIME,
        eligible_document_revision_ids=rev_a,
        eligible_chunk_ids=cid_a,
        staged_rows=rows_a,
        embedding_artifact_sha256=ARTIFACT_SHA,
    )
    with pytest.raises(LifecycleCoordinatorError):
        coord.authorize_and_resolve_active_read(tenant_id=TENANT_B, chunk_id=cid_a[0])
    pg.soft_delete_source(tenant_id=TENANT_B, source_id=src_a[0])
    # TENANT_A's chunk remains authorized despite TENANT_B soft-deleting same UUID
    cap_a = coord.authorize_and_resolve_active_read(
        tenant_id=TENANT_A, chunk_id=cid_a[0]
    )
    assert cap_a.tenant_id == TENANT_A

    # 5. Runbook review-age expiry (> 365 days) rejected with FRESHNESS_EXPIRED
    _s_old, rev_old, cid_old, rows_old = _setup_corpus(
        pg,
        tenant_id=TENANT_B,
        tag="rb-old-review",
        count=1,
        source_type=KnowledgeSourceType.REVIEWED_RUNBOOK,
        reviewed_at_utc=BASE_TIME - timedelta(days=366),
        valid_until_utc=BASE_TIME + timedelta(days=30),
    )
    with pytest.raises(LifecycleCoordinatorError) as exc_age:
        coord.execute_or_resume_job(
            tenant_id=TENANT_B,
            ingestion_job_id=UUID("a4000000-0000-4000-8000-000000000004"),
            claimed_by="worker-b",
            eligibility_cutoff_utc=CUTOFF_TIME,
            eligible_document_revision_ids=rev_old,
            eligible_chunk_ids=cid_old,
            staged_rows=rows_old,
            embedding_artifact_sha256=ARTIFACT_SHA,
        )
    assert (
        exc_age.value.record.classification == S1FailureClassification.FRESHNESS_EXPIRED
    )
    assert (
        exc_age.value.record.detail_code
        == "RUNBOOK_REVIEW_AGE_EXPIRED_OR_WITHIN_BUFFER"
    )
